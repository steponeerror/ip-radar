"""#2195 原型 P2:rebuild_from_raw 流式回放(任务书 §5.3)。

等价口径:重建产物与 apply_round 逐轮写出的索引逐键逐值相同(S1);
分组、计数、清理、进度行为照旧(S2/S3/S5–S7);内存不随原始总量涨(S4)。
夹具照 tests.core.test_hashretention_store 的先例导入(test_hashretention_hook
从 tests.core.test_strkeys 导入的同款做法)。"""
import gzip
import json
import re
import shutil
import tracemalloc
from datetime import datetime, timezone

import pytest

from ipdb._hashretention import _store as store_mod
from ipdb._hashretention._layout import (
    canonical_json,
    fmt_round,
    hash_key,
    index_base,
    read_meta,
    read_sources,
)
from ipdb._hashretention._store import (
    RetentionStore,
    rebuild_from_raw,
    verify,
)
from ipdb._sources import _lmdb

from tests.core.test_hashretention_store import (
    T1,
    T2,
    T3,
    _counts,
    _dump,
    _ev,
    _k,
)

T4 = datetime(2026, 12, 12, 16, 10, 0, tzinfo=timezone.utc)


def _seed_new_changed(root):
    """两个日期、三轮+,全部「新」或「变」(原始文件只存这两类,等价可比)。

    T1: k1、k2 新;T2: k1 变、k3 新;T3(次日): k1 变、k2 变;
    T4(次日): k1 变。k1/k2/k3 跨日重复。

    T4 挑 k1(键序最小)而非 k3:排序后最后回放的组是 k3 的 T2 组,
    若 last_round 回退成无条件赋值,round_at 会被写成 T2 而非 T4,
    S1 的 round_at 断言才判别得出(#2195 P2 评审 P2-3 二轮)。"""
    store = RetentionStore(root)
    store.apply_round("s", T1, [{"k": _k(1), "e": _ev(1)},
                                {"k": _k(2), "e": _ev(2)}])
    store.apply_round("s", T2, [{"k": _k(1), "e": _ev(1, malware_name="fam1b")},
                                {"k": _k(3), "e": _ev(3)}])
    store.apply_round("s", T3, [{"k": _k(1), "e": _ev(1, malware_name="fam1c")},
                                {"k": _k(2), "e": _ev(2, malware_name="fam2b")}])
    store.apply_round("s", T4, [{"k": _k(1), "e": _ev(1, malware_name="fam1d")}])
    return store


def _raw_copy_root(tmp_path, src_root, name):
    """只拷 raw/ 和 sources.json 的新根(重建的输入就这两样)。"""
    dst = tmp_path / name
    dst.mkdir()
    shutil.copytree(src_root / "raw", dst / "raw")
    shutil.copy2(src_root / "sources.json", dst / "sources.json")
    return dst


def _ok_line(lines, prefix):
    hits = [ln for ln in lines if ln.startswith(prefix)]
    assert len(hits) == 1, hits
    return hits[0]


def _spool_dirs(root):
    base = index_base(root)
    return sorted(base.parent.glob(base.name + ".spool.*"))


# ── S1:等价(全部「新 / 变」的夹具,重建 == apply_round 逐轮写出)──

def test_s1_rebuild_equals_apply_round(tmp_path):
    a = tmp_path / "a"
    _seed_new_changed(a)
    golden = _dump(a)
    n_stats_a, n_ev_a = _counts(a)

    b = _raw_copy_root(tmp_path, a, "b")
    lines = rebuild_from_raw(b)
    ok = _ok_line(lines, "rebuild ok")
    # raw pairs = 有效行去重后的(源, 哈希)对数:k1、k2、k3
    assert re.search(r"raw pairs=3 \(invalid=0, bad rows=0\)", ok)

    assert _dump(b) == golden                    # 统计表+证据表逐键逐值相同
    assert _counts(b) == (n_stats_a, n_ev_a)
    # #2195 P2 评审 P2-3:last_round 改按 ts_number 取该源最大轮,钉住
    assert read_meta(b)["sources"]["s"]["round_at"] == fmt_round(T4)
    assert _lmdb.read_ptr(index_base(b)) is not None
    code, _vlines = verify(b, None)
    assert code == 0


# ── S2:计数口径(好行 + 坏行;含「一对算两次」的既有口径)──

def _seed_one_good_row(root):
    store = RetentionStore(root)
    store.apply_round("s", T1, [{"k": _k(1), "e": _ev(1)}])
    return store


def _append_raw(root, source, day, row):
    with gzip.open(root / "raw" / source / f"{day}.jsonl.gz", "ab") as f:
        f.write(canonical_json(row) + b"\n")


def test_s2_pair_counting_matches_old_semantics(tmp_path):
    root = tmp_path / "hr"
    _seed_one_good_row(root)
    # 同一哈希一行好一行坏(e 不是 dict)→ 该对被算两次(既有口径)。
    # 改动前实测:这对 raw pairs 的可见处只有核对失败的消息(含 dry-run:
    # dry-run 没有跳过核对的分支,核对不过同样抛 RetentionError)。
    _append_raw(root, "s", "2026-12-11",
                {"k": _k(1), "e": "not-a-dict", "round": fmt_round(T2)})
    with pytest.raises(store_mod.RetentionError,
                       match=r"raw pairs=2 \(invalid=1, bad rows=0\)"):
        rebuild_from_raw(root, dry_run=True)
    # 再加一行 k 不是字符串 → bad rows 计 1,不进任何 pairs
    _append_raw(root, "s", "2026-12-11",
                {"k": 123, "e": _ev(1), "round": fmt_round(T2)})
    with pytest.raises(store_mod.RetentionError,
                       match=r"raw pairs=2 \(invalid=1, bad rows=1\)"):
        rebuild_from_raw(root)
    assert _lmdb.read_ptr(index_base(root)) is not None
    assert not _spool_dirs(root)
    assert list(root.glob("*.rebuild.*")) == []


# ── S3:分组口径(同一轮同一哈希两段不相邻 = 两组,后一组是「变」)──

def _seed_hand_raw(root):
    """登记源 s 后清掉它的 raw,手写一个完整 gzip 成员的原始文件:
    H 两行(E1)、另一个哈希一行、H 又两行(轮同 T1,证据 E2/E3)。"""
    store = RetentionStore(root)
    store.apply_round("s", T1, [{"k": _k(99), "e": _ev(99)}])   # 只为登记源
    for p in (root / "raw" / "s").iterdir():
        p.unlink()
    e1 = _ev(1)
    rows = [
        {"k": _k(1), "e": e1, "round": fmt_round(T1)},
        {"k": _k(1), "e": e1, "round": fmt_round(T1)},
        {"k": _k(2), "e": _ev(2), "round": fmt_round(T1)},
        {"k": _k(1), "e": _ev(11), "round": fmt_round(T1)},
        {"k": _k(1), "e": _ev(12), "round": fmt_round(T1)},
    ]
    path = root / "raw" / "s" / "2026-12-20.jsonl.gz"
    with gzip.open(path, "wb") as f:
        for r in rows:
            f.write(canonical_json(r) + b"\n")
    return {"e1": e1, "e2": _ev(11), "e3": _ev(12)}


def test_s3_nonadjacent_same_round_two_groups(tmp_path):
    root = tmp_path / "hr"
    evs = _seed_hand_raw(root)
    lines = rebuild_from_raw(root, dry_run=True)
    ok = _ok_line(lines, "dry-run ok")
    assert ok.startswith("dry-run ok: raw pairs=2 (invalid=0, bad rows=0) ")

    lines = rebuild_from_raw(root)
    assert "rebuild ok" in _ok_line(lines, "rebuild ok")
    sid = read_sources(root)["ids"]["s"]
    after = _dump(root)
    hkey = hash_key(_k(1), sid)
    sv = store_mod.decode_stats(after[hkey][0])
    assert sv.rounds == 2                     # 两段 = 两轮
    assert sv.row_count == 2                  # 第二段两行
    assert sv.raw_line == 3                   # 第二段起始行号(0 起)
    got = json.loads(after[hkey][1])
    assert got == [evs["e2"], evs["e3"]]      # 证据 = 第二段
    okey = hash_key(_k(2), sid)
    assert store_mod.decode_stats(after[okey][0]).rounds == 1
    code, _vlines = verify(root, None)
    assert code == 0


# ── S4:内存(tracemalloc 峰值增量:绝对门 + 增长差门;2026-12-30 裁决)──

def _write_synth_rows(path, n):
    """按 RawWriter 的真实产出形状写 n 行合成哈希行:一个 gzip 成员 =
    一批(缺省两千行)。RawStream 按成员攒明文再拆行(docstring 明说),
    单成员巨行会让 _parse_lines 一次性解出全部行,那是在测夹具不是测
    实现。摘要前两字节随 i 摊开:全零前缀的合成键(如 md5:{i:032x} 的
    前导零)会全部落进同一个桶,同样是在测夹具不是测实现。"""
    for chunk in range(0, n, 2_000):
        with gzip.open(path, "ab") as f:
            for i in range(chunk, min(chunk + 2_000, n)):
                k = f"md5:{i % 256:02x}{(i >> 8) % 256:02x}{i:028x}"
                f.write(canonical_json({"k": k, "e": _ev(1),
                                        "round": fmt_round(T1)}) + b"\n")


def _rebuild_growth(root, n):
    tracemalloc.start()
    base, _ = tracemalloc.get_traced_memory()
    lines = rebuild_from_raw(root, dry_run=True)
    _cur, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    assert "raw pairs=%d" % n in _ok_line(lines, "dry-run ok")
    return peak - base


def test_s4_rebuild_memory_under_96mb_and_sublinear_growth(tmp_path):
    root = tmp_path / "hr"
    _seed_one_good_row(root)
    for p in (root / "raw" / "s").iterdir():
        p.unlink()
    path = root / "raw" / "s" / "2026-12-20.jsonl.gz"
    _write_synth_rows(path, 150_000)
    growth150 = _rebuild_growth(root, 150_000)
    print(f"rebuild dry-run 150000 rows: tracemalloc peak growth "
          f"{growth150 / 1048576:.1f} MiB")

    # 绝对门 96 MB:P1 评审 T8 同口径。阈值不是 32 的原因:_spool.sorted_rows
    # 第一遍一次开 256 个 gzip 句柄,每个 zlib.compressobj(compresslevel=1,
    # DEF_MEM_LEVEL=8)内部状态 ~262 KB(CPython gzip.py 建压缩器那行;zlib
    # 走 PyMem 分配,tracemalloc 计入),256 × 262 KB ≈ 65.5 MB 是与行数
    # 无关的固定成本(实测 100 行与 60k 行都约 75 MB)。分批开句柄/降
    # mem_level 属 P1 范畴的后续候选,不在本票授权面。
    assert growth150 < 96 * 1024 * 1024

    # 增长差门:绝对门证明不了「流式」(改动前 60k 行实测 85.3 MiB,也在
    # 96 MB 内)——再跑 15k 行,两次峰值增量之差必须 < 16 MB(行数驱动的
    # 部分不随行数线性涨)。旧行为(整读内存后排序)按行数线性涨,150k−15k
    # 差远超 16 MB,此断言对旧行为是红的;实测噪声 0.3 MiB,16 MB 安全。
    # (#2195 P2 评审 P2-2:32 MB 门抓不到「第二遍把一个源整读回来」量级的
    # 变异——约 400 B/行;150k/15k 两档下差 135k 行 ≈ 45 MB 才稳判红,
    # 该变异实测红见工作日志。)
    path.unlink()
    _write_synth_rows(path, 15_000)
    growth15 = _rebuild_growth(root, 15_000)
    print(f"rebuild dry-run 15000 rows: tracemalloc peak growth "
          f"{growth15 / 1048576:.1f} MiB; diff "
          f"{(growth150 - growth15) / 1048576:.1f} MiB")
    assert growth150 - growth15 < 16 * 1024 * 1024


# ── S5:进度回调(每源至少一行;暂存目录调用期间在、收尾不在)──

def test_s5_progress_per_source_and_spool_lifecycle(tmp_path):
    root = tmp_path / "hr"
    store = RetentionStore(root)
    store.apply_round("s", T1, [{"k": _k(1), "e": _ev(1)}])
    store.apply_round("t", T1, [{"k": _k(2), "e": _ev(2)}])
    msgs = []
    spool_seen = []

    def progress(msg):
        msgs.append(msg)
        spool_seen.append(_spool_dirs(root))

    lines = rebuild_from_raw(root, progress=progress)
    assert "rebuild ok" in _ok_line(lines, "rebuild ok")
    pat = re.compile(r"^replay (\S+) rows=(\d+)\(本源\) pairs=(\d+)\(全源累计\)$")
    replay = [pat.match(m) for m in msgs if pat.match(m)]
    assert {m.group(1) for m in replay} == {"s", "t"}
    assert all(spool_seen), "progress 回调期间暂存目录应存在"
    assert _spool_dirs(root) == []


# ── S6:残留清理(开头清别的 pid 留下的 .spool.* 目录)──

def test_s6_clears_stale_spool_dirs(tmp_path):
    root = tmp_path / "hr"
    _seed_one_good_row(root)
    stale = root / (index_base(root).name + ".spool.999")
    stale.mkdir()
    rebuild_from_raw(root, dry_run=True)
    assert not stale.exists()


# ── S7:三条路径收尾都不留目录 ──

def test_s7_no_spool_or_rebuild_dirs_left(tmp_path):
    root = tmp_path / "hr"
    _seed_one_good_row(root)
    rebuild_from_raw(root, dry_run=True)
    assert _spool_dirs(root) == []
    assert list(root.glob("*.rebuild.*")) == []
    rebuild_from_raw(root)
    assert _spool_dirs(root) == []
    assert list(root.glob("*.rebuild.*")) == []
    # 回放中途抛异常(progress 回调炸):目录也不留
    root2 = tmp_path / "hr2"
    _seed_one_good_row(root2)

    def progress(_msg):
        raise RuntimeError("boom")

    with pytest.raises(RuntimeError):
        rebuild_from_raw(root2, progress=progress)
    assert _spool_dirs(root2) == []
    assert list(root2.glob("*.rebuild.*")) == []


# ── S8:非标准写法 k(#2195 P2 评审 P0-1:_hash_value 宽、hash_prefix 严)──

def _hand_raw_rows():
    """同一哈希 sha256:{1:064x} 的五种写法(评审 P0-1 掉 tail 的四种 +
    不掉 tail 的大写十六进制)+ 另一哈希的两种写法,全同一轮。
    全部行 _hash_value 都认(写侧经 _valid_row 归一才落 raw,系统自己
    不写这类行;触发面是手工放入或历史遗留的 raw)。"""
    std1 = _k(1)
    hex1 = f"{1:064x}"
    std2 = _k(2)
    hex2 = f"{2:064x}"
    e1 = _ev(1)
    return [
        {"k": std1, "e": e1, "round": fmt_round(T1)},
        {"k": "SHA256:" + hex1, "e": e1, "round": fmt_round(T1)},   # 大写算法名
        {"k": hex1, "e": e1, "round": fmt_round(T1)},               # 裸十六进制
        {"k": "sha256=" + hex1, "e": e1, "round": fmt_round(T1)},   # algo= 写法
        {"k": " " + std1 + " ", "e": e1, "round": fmt_round(T1)},   # 前后空白
        {"k": "sha256:" + hex1.upper(), "e": e1, "round": fmt_round(T1)},
        {"k": std2, "e": _ev(2), "round": fmt_round(T1)},
        {"k": " " + hex2 + " ", "e": _ev(2), "round": fmt_round(T1)},
    ]


def _write_hand_raw(root, rows):
    path = root / "raw" / "s" / "2026-12-20.jsonl.gz"
    with gzip.open(path, "wb") as f:
        for r in rows:
            f.write(canonical_json(r) + b"\n")


def _hash_std(row):
    return store_mod._hash_value(row["k"])


def test_s8_nonstandard_key_spellings_product_identical(tmp_path):
    # 孪生对照:同一批行,全标准写法 vs 混非标准写法,重建产物逐键逐值相同
    a = tmp_path / "a"
    _seed_one_good_row(a)
    for p in (a / "raw" / "s").iterdir():
        p.unlink()
    rows = _hand_raw_rows()
    _write_hand_raw(a, [{"k": _hash_std(r), "e": r["e"], "round": r["round"]}
                        for r in rows])
    lines_a = rebuild_from_raw(a)
    assert "rebuild ok" in _ok_line(lines_a, "rebuild ok")

    b = tmp_path / "b"
    _seed_one_good_row(b)
    for p in (b / "raw" / "s").iterdir():
        p.unlink()
    _write_hand_raw(b, rows)
    lines = rebuild_from_raw(b)          # 改动前:RetentionError(raw pairs 虚高)
    ok = _ok_line(lines, "rebuild ok")
    assert re.search(r"raw pairs=2 \(invalid=0, bad rows=0\)", ok)
    assert _dump(b) == _dump(a)          # 两表 digest 等价(孪生件)
    assert _counts(b) == _counts(a)
    code, _vlines = verify(b, None)
    assert code == 0
    assert _spool_dirs(b) == []
    # 组不拆:同一哈希六种写法归成一组,rounds=1、6 行证据齐
    sid = read_sources(b)["ids"]["s"]
    after = _dump(b)
    sv = store_mod.decode_stats(after[hash_key(_k(1), sid)][0])
    assert sv.rounds == 1
    assert sv.row_count == 6
    assert json.loads(after[hash_key(_k(1), sid)][1]) == [_ev(1)] * 6
