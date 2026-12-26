"""verify 流式改写(#2060)的等价与内存用例。

「改前」的尺子:`_reference_verify` 是改写前 `_store.verify` 的**原样拷贝**(它依赖的
read_raw / _hash_value / hash_key 等本票不动,所以它一直是改前的行为)。只有以后
改 verify 的口径才动它,平时不许「顺手修」。仓里先例:test_source_infra/test_textlines.py
的 _reference、test_strkeys_sorted_write.py 的 _reference_write。

等价用例 = 22 个坏法副本 + 3 个分源用例,新 verify 对参照实现比退出码和行列表。
内存两条用 tracemalloc 增量,口径照 test_case19a_first_round_seen_set_under_32mb。
"""
import gzip
import json
import os
import shutil
import struct
import tracemalloc
from datetime import date, datetime, timezone
from pathlib import Path

import pytest

from ipdb._hashretention._index import DB_EVIDENCE, DB_STATS, open_env_read
from ipdb._hashretention._layout import (
    RetentionUnavailable,
    canonical_json,
    day_from_number,
    decode_hash_key,
    decode_stats,
    encode_stats,
    hash_key,
    index_base,
    raw_dir,
    raw_path,
    read_meta,
    read_sources,
)
from ipdb._hashretention._raw import raw_line, read_raw
from ipdb._hashretention._store import (
    RetentionStore,
    _hash_value,
    _is_raw_name,
    verify,
)
from ipdb._sources import _lmdb

import lmdb


# ---------------------------------------------------------------------------
# 参照实现:改写前 verify 的原样拷贝(#2060;只当尺子用)
# ---------------------------------------------------------------------------

def _reference_verify(root: Path | str, source: str | None = None) -> tuple[int, list[str]]:
    """verify 只读校验:(退出码, 逐行输出)。0 全过;1 有不一致(含文件末尾没写完的那一段);
    2 不可用(用法错由 argparse 退出 2)(任务书 §8)。

    四件事:①原始文件每行能解、行数、文件末尾没写完的那一段;②统计表条数 = .count;③索引
    每条在原始文件里找得到出处(raw_day/raw_line 那几行的标准 JSON 与证据表
    逐字节相同,组内行序不计——证据表存的就是排序后的组,修批 P1-2);
    ④「原始文件里有、索引里没有的(哈希 × 源)」计数。

    运维命令,不进查询链:每原始文件的行缓存在内存(cache 字典)。分源跑
    (verify --source <源>)只扫这一个源的原始文件、索引也只深查它的条目,
    内存与耗时都随源数下降(P2-1 修批 3;旧说法「大库分源跑内存不降」
    不成立,已改)。"""
    root = Path(root)
    base = index_base(root)
    if not root.exists():
        return 2, [f"unavailable: no retention dir {root}"]
    ptr = _lmdb.read_ptr(base)
    if ptr is None:
        return 2, [f"unavailable: no index pointer {_lmdb.ptr_path(base)}"]
    try:
        meta = read_meta(root)
        sources = read_sources(root)
    except RetentionUnavailable as exc:
        return 2, [f"unavailable: {exc}"]
    names = sources["ids"]
    if source is not None and source not in names:
        # 备注 2(修批 3):不存在的源是用法错,退出 2(旧行为计入 problems
        # 退出 1,与任务书 §8「用法错 = 2」不符)
        return 2, [f"unavailable: source {source!r} not in sources.json"]
    sid_names = {v: k for k, v in names.items()}
    epoch_dir = _lmdb.env_dir(base, ptr)
    problems: list[str] = []
    cache: dict = {}     # 运维命令:每文件的行缓存在内存,随原始总量涨(P2-4)
    raw_pairs: set = set()

    def _read(f):
        if f not in cache:
            cache[f] = read_raw(f)
        return cache[f]

    raw_root = raw_dir(root)
    if source is not None:
        check_names = [source]
    elif raw_root.is_dir():
        check_names = sorted(p.name for p in raw_root.iterdir() if p.is_dir())
    else:
        check_names = []
    n_raw_lines = 0
    for sname in check_names:
        sid = names.get(sname)
        if sid is None:
            problems.append(f"raw source {sname!r} not in sources.json")
            continue
        sdir = raw_root / sname
        if not sdir.is_dir():
            problems.append(f"no raw files for {sname!r}")
            continue
        for f in sorted(sdir.iterdir()):
            # P2-1(修批 3):与 rebuild、_latest_prior_raw 同一把尺
            # (_is_raw_name)——.part 这类杂文件两边都不当原始文件,不再被
            # read_raw 报成 corrupt member 永久红
            if not f.is_file() or not _is_raw_name(f.name):
                continue
            rr = _read(f)
            n_raw_lines += len(rr.rows)
            if rr.tail is not None:
                kind = "corrupt member" if rr.tail_corrupt else "unfinished write"
                problems.append(f"{sname}/{f.name}: undecodable tail from byte "
                                f"{rr.tail[0]} ({rr.tail[1]}B, {kind} "
                                f"#{rr.tail_member})")
            if rr.bad_lines:
                problems.append(f"{sname}/{f.name}: {rr.bad_lines} unparsable line(s)")
            nonhash = 0
            for row in rr.rows:
                k = _hash_value(row.get("k"))
                if k is not None:
                    raw_pairs.add(hash_key(k, sid))
                else:
                    nonhash += 1
            # P2-1(修批 3):k 不是哈希的行与 rebuild 同一判据——计入
            # problems、退出 1(旧行为既不计也不报,同一份数据 verify 绿
            # rebuild 红两套尺度)
            if nonhash:
                problems.append(f"{sname}/{f.name}: {nonhash} row(s) "
                                "with k not a hash")
    try:
        env, sdb, edb = open_env_read(epoch_dir)
    except lmdb.Error as exc:
        return 2, problems + [f"unavailable: index unreadable: {exc}"]
    n_index = 0
    index_keys: set = set()
    target_sid = names.get(source) if source is not None else None
    try:
        with env.begin() as txn:
            cur = txn.cursor(db=sdb)
            for key, val in cur:
                n_index += 1
                # P2-1(修批 3):分源跑只深查这一个源的条目(条数仍全量数,
                # 与 .count 的核对保持全库口径;键尾 2 字节 = 源编号,不解码
                # 就能滤,别的源的原始文件不再进 cache)
                if source is not None and \
                        int.from_bytes(key[-2:], "big") != target_sid:
                    continue
                index_keys.add(key)
                try:
                    k, sid = decode_hash_key(key)
                    sv = decode_stats(val)
                except (ValueError, struct.error):   # 17 字节值坏是 struct.error(P2-9)
                    problems.append(f"stats key {key.hex()} undecodable")
                    continue
                ev = txn.get(key, db=edb)
                if ev is None:
                    problems.append(f"stats {k} [{sid}] has no evidence entry")
                    continue
                name = sid_names.get(sid)
                if name is None:
                    problems.append(f"stats {k} has unknown source id {sid}")
                    continue
                try:
                    ev_list = json.loads(ev)
                except ValueError:
                    problems.append(f"stats {k} [{name}]: evidence bytes unparsable")
                    continue
                f = raw_path(root, name, day_from_number(sv.raw_day))
                if not f.exists():
                    problems.append(f"stats {k} [{name}]: raw file missing {f.name}")
                    continue
                rr = _read(f)
                sl = [r.get("e") if isinstance(r, dict) else None
                      for r in rr.rows[sv.raw_line: sv.raw_line + len(ev_list)]]
                # P1-2(修批):原始文件按来序、证据表存排序后的组——比较前
                # 用同一把排序钥匙排两边,多行组来序 ≠ 排序序不再假红
                if len(sl) != len(ev_list) \
                        or canonical_json(sorted(sl, key=canonical_json)) != ev:
                    problems.append(f"stats {k} [{name}]: raw {f.name}:{sv.raw_line}"
                                    f"..{sv.raw_line + len(ev_list)} != evidence content")
        cp = _lmdb.count_path(base)
        try:
            disk = int(cp.read_text().strip())
        except (OSError, ValueError):
            disk = None
        if disk != n_index:
            problems.append(f"stats entries {n_index} != .count {disk}")
        missing = raw_pairs - index_keys
        if missing:
            problems.append(f"{len(missing)} raw (hash, source) pair(s) not in index")
    finally:
        env.close()
    summary = (f"checked: {n_index} index entries, {n_raw_lines} raw lines, "
               f"{len(raw_pairs)} raw pairs, {len(raw_pairs - index_keys)} missing")
    if problems:
        return 1, problems + [summary]
    return 0, [summary]


# ---------------------------------------------------------------------------
# 基库与坏法副本
# ---------------------------------------------------------------------------

D1 = date(2026, 11, 1)
D2 = date(2026, 11, 2)
BASE_SOURCES = ("src00", "src01", "src02")


def _hash(n: int) -> str:
    return f"sha256:{n:064x}"


def _e(n: int) -> dict:
    return {"malware_name": f"fam{n}", "confidence": n}


def _build_base(root: Path, sources=BASE_SOURCES, days=(D1, D2), per: int = 20):
    """3 源 × 2 天 × 每轮 20 个新哈希;batch_rows=8 → 每个文件 3 个 gzip 成员(8+8+4)。"""
    store = RetentionStore(root, compaction_min_bytes=1 << 40, batch_rows=8)
    for si, s in enumerate(sources):
        for di, d in enumerate(days):
            rows = [{"k": _hash(si * 10_000 + di * 100 + j), "e": _e(j)}
                    for j in range(per)]
            store.apply_round(s, datetime(d.year, d.month, d.day, 4, 10, 0,
                                          tzinfo=timezone.utc), rows)


def _build_mixed(root: Path):
    """同哈希多行、乱序、三种键长混着(md5 / sha1 / sha256)。"""
    store = RetentionStore(root, compaction_min_bytes=1 << 40, batch_rows=8)
    md5 = "md5:" + "ab" * 16
    sha1 = "sha1:" + "cd" * 20
    sha256 = "sha256:" + "ef" * 32
    t = datetime(2026, 12, 11, 4, 10, 0, tzinfo=timezone.utc)
    store.apply_round("mix", t, [
        {"k": sha256, "e": _e(3)}, {"k": sha256, "e": _e(1)}, {"k": sha256, "e": _e(2)},
        {"k": md5, "e": _e(4)}, {"k": sha1, "e": _e(5)},
    ])
    store.apply_round("mix", t.replace(hour=16), [
        {"k": sha256, "e": _e(9)}, {"k": sha256, "e": _e(3)},
        {"k": sha256, "e": _e(1)}, {"k": sha256, "e": _e(2)},
    ])
    store.apply_round("other", t, [{"k": sha256, "e": _e(7)}, {"k": md5, "e": _e(8)}])


def _rewrite(path: Path, lines: list[bytes]) -> None:
    """把一个原始文件整份重写成一个 gzip 成员(行内容由调用方给)。"""
    with gzip.GzipFile(str(path), mode="wb", mtime=0) as gz:
        gz.write(b"".join(lines))


def _lines_of(path: Path) -> list[dict]:
    return read_raw(path).rows


def _env_rw(root: Path):
    base = index_base(root)
    ptr = _lmdb.read_ptr(base)
    env = lmdb.open(str(_lmdb.env_dir(base, ptr)), subdir=True, max_dbs=2)
    return env, env.open_db(DB_STATS), env.open_db(DB_EVIDENCE)


def _first_entry(root: Path):
    base = index_base(root)
    env, sdb, edb = open_env_read(_lmdb.env_dir(base, _lmdb.read_ptr(base)))
    try:
        with env.begin() as txn:
            for key, val in txn.cursor(db=sdb):
                return key, val, txn.get(key, db=edb)
    finally:
        env.close()
    raise AssertionError("no entry")


def _restore_perms(root: Path) -> None:
    """v19 把纪元目录 chmod 000;收尾把权限放开,否则 pytest 清 tmp 目录会失败。"""
    root = Path(root)
    if not root.exists():
        return
    for p, _dirs, _files in os.walk(root, topdown=True):
        pp = Path(p)
        if not (pp.stat().st_mode & 0o700):
            pp.chmod(pp.stat().st_mode | 0o700)
    for p in root.rglob("*"):
        if not (p.stat().st_mode & 0o700):
            p.chmod(p.stat().st_mode | 0o700)


# ---- 每种坏法一个函数:只收副本根目录(源名 / 日期对准本文件的 3 源 × 2 天基库) ----

def v01_clean(root):
    pass


def v02_tail_unfinished(root):
    p = root / "raw" / "src01" / "2026-11-02.jsonl.gz"
    size = p.stat().st_size
    with open(p, "r+b") as f:
        f.truncate(size - 20)


def v03_corrupt_member(root):
    p = root / "raw" / "src00" / "2026-11-02.jsonl.gz"
    with open(p, "r+b") as f:
        f.seek(p.stat().st_size // 2)
        b = f.read(1)
        f.seek(p.stat().st_size // 2)
        f.write(bytes([b[0] ^ 0xFF]))


def v04_garbage_appended(root):
    p = root / "raw" / "src02" / "2026-11-01.jsonl.gz"
    with open(p, "ab") as f:
        f.write(b"\x1f\x8b\x08\x00garbage!")


def v05_bad_lines(root):
    p = root / "raw" / "src02" / "2026-11-02.jsonl.gz"
    rows = _lines_of(p)
    lines = [raw_line(r["k"], r["e"], "r") for r in rows]
    lines[1] = b"not json at all\n"          # 解不出 JSON
    lines.insert(3, b"\n")                    # 空行
    lines[5] = b"[1, 2, 3]\n"                 # 不是字典
    lines[-1] = lines[-1].rstrip(b"\n")       # 末行没有换行
    _rewrite(p, lines)


def v06_nonhash_k(root):
    p = root / "raw" / "src01" / "2026-11-02.jsonl.gz"
    rows = _lines_of(p)
    rows[2] = dict(rows[2], k="hello")
    _rewrite(p, [raw_line(r["k"], r["e"], "r") for r in rows])


def v07_missing_file(root):
    (root / "raw" / "src01" / "2026-11-01.jsonl.gz").unlink()


def v08_index_entry_deleted(root):
    key, _val, _ev = _first_entry(root)
    env, sdb, edb = _env_rw(root)
    with env.begin(write=True) as txn:
        txn.delete(key, db=sdb)
        txn.delete(key, db=edb)
    env.close()


def v09_stats_undecodable(root):
    key, _val, _ev = _first_entry(root)
    env, sdb, _edb = _env_rw(root)
    with env.begin(write=True) as txn:
        txn.put(key, b"\x00" * 16, db=sdb)
    env.close()


def v10_evidence_missing(root):
    key, _val, _ev = _first_entry(root)
    env, _sdb, edb = _env_rw(root)
    with env.begin(write=True) as txn:
        txn.delete(key, db=edb)
    env.close()


def v11_evidence_corrupt(root):
    key, _val, _ev = _first_entry(root)
    env, _sdb, edb = _env_rw(root)
    with env.begin(write=True) as txn:
        txn.put(key, b'{"not": "a list"', db=edb)
    env.close()


def v12_unknown_source(root):
    sp = root / "sources.json"
    sources = json.loads(sp.read_text())
    del sources["ids"]["src02"]
    sp.write_text(canonical_json(sources).decode())


def v13_count_mismatch(root):
    (root / "index.lmdb.count").write_text("999999")


def v14_evidence_changed(root):
    key, _val, ev = _first_entry(root)
    env, _sdb, edb = _env_rw(root)
    with env.begin(write=True) as txn:
        lst = json.loads(ev)
        lst[0] = dict(lst[0], malware_name="other-family")
        txn.put(key, canonical_json(lst), db=edb)
    env.close()


def v15_raw_changed_plus_strays(root):
    p = root / "raw" / "src00" / "2026-11-02.jsonl.gz"
    rows = _lines_of(p)
    rows[4] = dict(rows[4], e=dict(rows[4]["e"], confidence=1))
    _rewrite(p, [raw_line(r["k"], r["e"], "r") for r in rows])
    (root / "raw" / "src00" / "2026-11-09.jsonl.gz.part").write_bytes(b"partial")
    (root / "raw" / "src00" / "notes.txt").write_text("stray")
    (root / "raw" / "src00" / "2026-11-10.jsonl.gz").mkdir()   # 名字像原始文件,但是目录


def v16_pointer_far_away(root):
    """两条:一条行号指到文件外;一条日子指到还没有的年份。"""
    base = index_base(root)
    ep = _lmdb.env_dir(base, _lmdb.read_ptr(base))
    env_ro, sdb_ro, edb_ro = open_env_read(ep)
    with env_ro.begin() as txn:
        keys = [key for i, (key, val) in enumerate(txn.cursor(db=sdb_ro)) if i in (0, 1)]
        svs = [decode_stats(txn.get(key, db=sdb_ro)) for key in keys]
    env_ro.close()
    env, sdb, edb = _env_rw(root)
    with env.begin(write=True) as txn:
        sv = svs[0]
        txn.put(keys[0], encode_stats(type(sv)(sv.first_seen_day, sv.last_seen_day,
                                               sv.last_listed_ts, sv.rounds, sv.row_count,
                                               sv.raw_day, 0xFFFFFFF0)), db=sdb)
        sv = svs[1]
        txn.put(keys[1], encode_stats(type(sv)(sv.first_seen_day, sv.last_seen_day,
                                               sv.last_listed_ts, sv.rounds, sv.row_count,
                                               30000, sv.raw_line)), db=sdb)
    env.close()


def v17_raw_root_stray_file(root):
    """raw 根目录下多一个普通文件(不是源目录、名字也不像源)。"""
    (root / "raw" / "notes.txt").write_text("scratch\n")


def v18_empty_raw_dir(root):
    for p in (root / "raw" / "src01").iterdir():
        p.unlink()


def v19_index_unreadable(root):
    """索引目录读不了 + 原始文件里有坏行:退出码 2 的那一行前面要带着原始段的问题行。"""
    p = root / "raw" / "src02" / "2026-11-02.jsonl.gz"
    rows = _lines_of(p)
    lines = [raw_line(r["k"], r["e"], "r") for r in rows]
    lines[0] = b"broken\n"
    _rewrite(p, lines)
    (root / "raw" / "nosuch").mkdir()
    base = index_base(root)
    ep = _lmdb.env_dir(base, _lmdb.read_ptr(base))
    for sub in ep.iterdir():
        if sub.is_file():
            sub.chmod(0o000)
    ep.chmod(0o000)


def v22_no_index_pointer(root):
    (root / "index.lmdb.ptr").unlink()


def v23_raw_source_dir_missing(root):
    """源在 sources.json 里、索引里也有它的条目,但原始目录整个没了。"""
    shutil.rmtree(root / "raw" / "src02")


VARIANTS = {
    "v01_clean": v01_clean,
    "v02_tail_unfinished": v02_tail_unfinished,
    "v03_corrupt_member": v03_corrupt_member,
    "v04_garbage_appended": v04_garbage_appended,
    "v05_bad_lines": v05_bad_lines,
    "v06_nonhash_k": v06_nonhash_k,
    "v07_missing_file": v07_missing_file,
    "v08_index_entry_deleted": v08_index_entry_deleted,
    "v09_stats_undecodable": v09_stats_undecodable,
    "v10_evidence_missing": v10_evidence_missing,
    "v11_evidence_corrupt": v11_evidence_corrupt,
    "v12_unknown_source": v12_unknown_source,
    "v13_count_mismatch": v13_count_mismatch,
    "v14_evidence_changed": v14_evidence_changed,
    "v15_raw_changed_plus_strays": v15_raw_changed_plus_strays,
    "v16_pointer_far_away": v16_pointer_far_away,
    "v17_raw_root_stray_file": v17_raw_root_stray_file,
    "v18_empty_raw_dir": v18_empty_raw_dir,
    "v19_index_unreadable": v19_index_unreadable,
    "v21_mixed_keys": lambda root: None,   # v21 不在基库上动刀,自己 build_mixed
    "v22_no_index_pointer": v22_no_index_pointer,
    "v23_raw_source_dir_missing": v23_raw_source_dir_missing,
}


# ---------------------------------------------------------------------------
# 等价用例(#2060 判据 1)
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("name", sorted(VARIANTS))
def test_verify_output_matches_reference(tmp_path, name):
    root = tmp_path / name
    if name == "v21_mixed_keys":
        _build_mixed(root)
    else:
        _build_base(root)
        VARIANTS[name](root)
    try:
        assert verify(root) == _reference_verify(root)
    finally:
        _restore_perms(root)


def test_verify_source_filter_missing_file(tmp_path):
    root = tmp_path / "split1"
    _build_base(root)
    VARIANTS["v07_missing_file"](root)
    assert verify(root, source="src01") == _reference_verify(root, "src01")


def test_verify_source_filter_source_removed(tmp_path):
    root = tmp_path / "split2"
    _build_base(root)
    VARIANTS["v12_unknown_source"](root)
    assert verify(root, source="src02") == _reference_verify(root, "src02")


def test_verify_source_filter_count_mismatch(tmp_path):
    root = tmp_path / "split3"
    _build_base(root)
    VARIANTS["v13_count_mismatch"](root)
    assert verify(root, source="src00") == _reference_verify(root, "src00")


def test_raw_stream_matches_read_raw(tmp_path):
    """RawStream 直接对 read_raw:完好、末尾截掉、中间翻转 1 字节,行与四个值都相同。"""
    root = tmp_path / "rawstream"
    _build_base(root)
    p = root / "raw" / "src00" / "2026-11-01.jsonl.gz"
    states = [
        p,
        _truncate_copy(p, tmp_path / "t1", 20),
        _flip_copy(p, tmp_path / "t2"),
    ]
    from ipdb._hashretention._raw import RawStream   # 改前没有这类,先红(判据 3 的证红一并在此)
    for f in states:
        rr = read_raw(f)
        st = RawStream(f)
        assert [r for r in st.rows()] == rr.rows
        assert st.tail == rr.tail
        assert st.tail_corrupt == rr.tail_corrupt
        assert st.tail_member == rr.tail_member
        assert st.bad_lines == rr.bad_lines


def _truncate_copy(p: Path, dst: Path, n: int) -> Path:
    dst.write_bytes(p.read_bytes()[:-n])
    return dst


def test_raw_stream_tail_after_append_matches_read_raw(tmp_path):
    """迭代途中被追加:读完第一个成员后往文件追加一个没写完的成员,尾巴长度
    不能还用开头那次 stat 的 st_size(设计 §2.8 场景 B),要对 read_raw 一致。"""
    root = tmp_path / "rawstream-append"
    _build_base(root)
    p = root / "raw" / "src00" / "2026-11-01.jsonl.gz"
    dst = tmp_path / "t-append"
    shutil.copy(p, dst)
    # 半个新成员:合法 gzip 前缀 + 戊掉尾巴,同「归档轮被杀」的没写完形态
    part = tmp_path / "part.jsonl.gz"
    with gzip.GzipFile(str(part), mode="wb", mtime=0) as gz:
        gz.write(b'{"k": "x"}\n{"k": "y"}\n')
    frag = part.read_bytes()[:-6]
    from ipdb._hashretention._raw import RawStream
    st = RawStream(dst)
    it = st.members()
    first = next(it)          # 读完第一个成员
    assert first
    with open(dst, "ab") as f:
        f.write(frag)         # 迭代途中追加一个没写完的成员
    rest = list(it)           # 余下成员:缓冲里已读的旧数据 + 追加的没写完段
    assert len(rest) == 2     # 原文件本就 3 个 gzip 成员,后两个在追加后吐出
    rr = read_raw(dst)
    assert st.tail == rr.tail
    assert st.tail_corrupt == rr.tail_corrupt
    assert st.tail_member == rr.tail_member
    assert st.bad_lines == rr.bad_lines


def _flip_copy(p: Path, dst: Path) -> Path:
    data = bytearray(p.read_bytes())
    mid = len(data) // 2
    data[mid] ^= 0xFF
    dst.write_bytes(bytes(data))
    return dst


# ---------------------------------------------------------------------------
# 内存用例(#2060 判据 2;工作日志第 7 步本样本实测:多文件 改前 30,634,691 B
# (29.2 MiB)→ 改后 4,393,965 B(4.19 MiB),单文件 改前 21.3 → 改后 5.75 MiB,
# 阈值 20 MiB → 余量 4.8 倍 / 3.5 倍,现有内存用例要求 ≥ 2 倍)
# ---------------------------------------------------------------------------

def _tracemalloc_growth(root):
    tracemalloc.start()
    try:
        base0 = tracemalloc.get_traced_memory()[0]
        code, _lines = verify(root)
        growth = tracemalloc.get_traced_memory()[1] - base0
    finally:
        tracemalloc.stop()
    assert code == 0
    return growth


def test_verify_memory_multifile_under_20mb(tmp_path):
    """多文件样本(4 源 × 3 天 × 每轮 2500 行 = 30,000 条)tracemalloc 增量 < 20 MiB。

    改前实测 29.2 MiB(全量行 + 两个全量 set 留在内存);流式后实测 4.19 MiB,
    阈值 20 MiB 余量 4.8 倍(设计车道另一样本读数不同)。"""
    root = tmp_path / "mem1"
    store = RetentionStore(root, compaction_min_bytes=1 << 40)
    for si in range(4):
        for di, d in enumerate((D1, D2, date(2026, 11, 3))):
            rows = [{"k": _hash(si * 100_000 + di * 10_000 + j), "e": _e(j % 50)}
                    for j in range(2500)]
            store.apply_round(f"mem{si:02d}",
                              datetime(d.year, d.month, d.day, 4, 10, 0,
                                       tzinfo=timezone.utc), rows)
    assert _tracemalloc_growth(root) < 20 * 1024 * 1024


def test_verify_memory_single_big_file_under_20mb(tmp_path):
    """单文件样本(1 源 × 1 天 × 20,000 行,一个文件 10 个 gzip 成员)< 20 MiB。

    改前实测 21.3 MiB;流式后实测 5.75 MiB,阈值 20 MiB 余量 3.5 倍。"""
    root = tmp_path / "mem2"
    store = RetentionStore(root, compaction_min_bytes=1 << 40)
    rows = [{"k": _hash(j), "e": _e(j % 50)} for j in range(20_000)]
    store.apply_round("big", datetime(2026, 11, 1, 4, 10, 0, tzinfo=timezone.utc), rows)
    assert _tracemalloc_growth(root) < 20 * 1024 * 1024


# ---------------------------------------------------------------------------
# 进度与命令行(#2060 判据 3;R1 裁定:进度走 stderr,库代码自己不打印)
# ---------------------------------------------------------------------------

def test_verify_progress_callback(tmp_path):
    root = tmp_path / "prog"
    _build_base(root)     # 3 源 × 2 天 = 6 个文件
    msgs: list[str] = []
    code, lines = verify(root, progress=msgs.append)
    assert code == 0
    # 按文件一行 ×6、按源一行 ×3、索引小结一行、结束一行
    file_lines = [m for m in msgs if ".jsonl.gz" in m]
    assert len(file_lines) == 6
    src_lines = [m for m in msgs if m.startswith("verify: source ")]
    assert len(src_lines) == 3
    assert sum("index:" in m for m in msgs) == 1
    assert len(msgs) == 6 + 3 + 1 + 1
    for m in msgs:
        assert m.startswith("verify: ")
        assert m.endswith(" MiB)")
    assert msgs[-1].startswith("verify: done: " + lines[-1])


def test_verify_without_progress_is_quiet_and_equal(tmp_path):
    root = tmp_path / "quiet"
    _build_base(root)
    assert verify(root) == _reference_verify(root)
    assert verify(root, progress=None) == _reference_verify(root)


def test_verify_cli_stdout_only_results_stderr_progress(tmp_path, capsys):
    from ipdb._hashretention import __main__ as cli
    root = tmp_path / "cli"
    _build_base(root)
    rc = cli.main(["verify", "--root", str(root)])
    captured = capsys.readouterr()
    assert rc == 0
    assert captured.out.splitlines() == _reference_verify(root)[1]
    err_lines = captured.err.splitlines()
    assert err_lines, "stderr should carry progress lines"
    for ln in err_lines:
        assert ln.startswith("verify: ")


# ---------------------------------------------------------------------------
# 并发归档不误报(#2060 判据 4;设计报告 §2.8 探针实测的误报)
# ---------------------------------------------------------------------------

def test_verify_tolerates_archive_round_after_index_snapshot(tmp_path):
    """索引快照之后追加一轮归档:verify 仍退 0,不误报 not in index / != .count。

    新流程先读索引后读原始文件,跑的过程中归档轮追加的行靠收尾复查兜住:
    回调在第一条消息(索引小结)到达时执行一次 apply_round。"""
    root = tmp_path / "conc"
    _build_base(root)
    fired = [False]

    def hook(msg: str) -> None:
        if not fired[0]:
            fired[0] = True
            store = RetentionStore(root)
            rows = [{"k": _hash(500_000 + j), "e": _e(j)} for j in range(20)]
            store.apply_round("src00", datetime(2026, 11, 1, 16, 0, 0,
                                                tzinfo=timezone.utc), rows)

    code, lines = verify(root, progress=hook)
    assert fired[0]
    assert code == 0, lines
    assert not any("not in index" in ln for ln in lines)
    assert not any("!= .count" in ln for ln in lines)
