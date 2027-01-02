#!/usr/bin/env python3
"""proto_keytable 的行为钉子测试(#2221)。边车自己写(键库边车 40
字节出处头 / 留档边车 16 字节锚 + ``array('Q')`` 裸字节,与
``ipdb._strkeys._strkeys_negidx.build`` 的落盘形态一致),不碰 ``backend/data``、
不开 LMDB。"""

from __future__ import annotations

import array
import json
import os
import struct
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

import proto_keytable as pk


def _write_sidecar(path: Path, digests: list[int]) -> Path:
    """按现行落盘形态写边车(#2309 起对齐):键库边车名 → 40 字节头
    ``<qqqqq``(锚 + scanned, n, entries,#2284);留档边车名 → 16 字
    节 ``<qq`` 锚。头 + 本机序 array('Q'),与 ``ipdb._strkeys._strkeys_negidx.build``
    的落盘形态一致。"""
    path.parent.mkdir(parents=True, exist_ok=True)
    ret = pk._sidecar_source_name(path) == pk.RETENTION_SOURCE
    with open(path, "wb") as f:
        if ret:
            f.write(struct.pack("<qq", 1, 2))
        else:
            f.write(struct.pack("<qqqqq", 1, 2, len(digests),
                                len(digests), len(digests)))
        array.array("Q", digests).tofile(f)
    return path


def test_sidecar_40_byte_header_verify_no_miss(tmp_path: Path):
    """#2309 钉子一:40 字节头(#2284 出处头)的键库边车,verify 全量
    对拍不得报假 miss——修前按 16 字节偏移读,把 scanned / n / entries
    当头三条摘要、真摘要整体错位,13 条对拍全红。"""
    out, sidecars = _make_small_table(tmp_path, n=50)
    for p in sidecars:
        assert struct.unpack_from("<qqqqq", p.read_bytes())[3] > 0
    side_dir = tmp_path / "neg"
    side_dir.mkdir()
    for p in sidecars:
        (side_dir / p.name).write_bytes(p.read_bytes())
    res = pk.verify(out, side_dir, seed=15)
    assert res["miss"] == 0, res["problems"]
    assert res["ok"]
    # 对拍条数 = 边车真身条数(头出处字段不计入;条数直接按 40 字节
    # 头结构算,不走 _sidecar_header_len——变异回 16 偏移时,建表与
    # verify 两边同样错读会自洽,这条才算得住红)
    total = sum(pk._sidecar_n(p, 40) for p in sidecars)
    assert res["checked"] == total


def test_sidecar_40_byte_header_merge_no_junk_keys(tmp_path: Path):
    """#2309 钉子二:build(merge_sidecars)读 40 字节头边车,keys.bin
    只含边车真身摘要——修前把头里 scanned / n / entries 当三条摘要读
    进表(生产表混入 48 条垃圾条目)。垃圾条目可辨识:头字段是小整数
    (scanned / n / entries 同数量级),真摘要是 64 位大数。"""
    out = tmp_path / "t"
    digests = [10**18, 2 * 10**18, 3 * 10**18]
    s1 = _write_sidecar(tmp_path / "a.strkeys.lmdb.negidx.1.u64", digests)
    stats = pk.merge_sidecars([s1], ["a"], out)
    keys = _read_records(out / "keys.bin")
    assert [k[0] for k in keys] == digests
    assert stats["n_keys"] == len(digests)
    assert all(k[0] >= 2**40 for k in keys)   # 头字段小整数不混入


def _read_records(path: Path) -> list[tuple[int, int]]:
    raw = path.read_bytes()
    assert len(raw) % pk.RECORD_SIZE == 0
    return [struct.unpack_from(pk.RECORD_FMT, raw, off)
            for off in range(0, len(raw), pk.RECORD_SIZE)]


def _check_idx(path: Path, data_path: Path, n: int) -> None:
    """第 i 项的记录号 == i×400、摘要 == 该条记录的摘要;末项哨兵。"""
    raw = path.read_bytes()
    items = [struct.unpack_from(pk.IDX_FMT, raw, off)
             for off in range(0, len(raw), pk.IDX_SIZE)]
    pages = (n + pk.SPARSE_EVERY - 1) // pk.SPARSE_EVERY
    assert len(items) == pages + 1
    records = _read_records(data_path)
    for i, (digest, rec) in enumerate(items[:-1]):
        assert rec == i * pk.SPARSE_EVERY
        assert digest == records[rec][0]
    assert items[-1] == (0, n)


def test_merge_dedups_and_records_extra(tmp_path: Path):
    out = tmp_path / "t"
    s1 = _write_sidecar(tmp_path / "s1.u64", [1, 2, 3])
    s2 = _write_sidecar(tmp_path / "s2.u64", [2, 4])
    s3 = _write_sidecar(tmp_path / "s3.u64", [2, 3, 5])
    stats = pk.merge_sidecars([s1, s2, s3], ["a", "b", "c"], out)
    keys = _read_records(out / "keys.bin")
    assert [k[0] for k in keys] == [1, 2, 3, 4, 5]
    assert [k[1] for k in keys] == [0, 0, 0, 1, 2]
    assert _read_records(out / "extra.bin") == [(2, 1), (2, 2), (3, 2)]
    assert stats["n_keys"] == 5
    assert stats["n_extra"] == 3
    assert stats["n_extra_digests"] == 2
    assert stats["n_by_source"] == [3, 2, 3]
    assert stats["extra_by_source"] == [0, 1, 2]


def test_sparse_index_covers_every_page(tmp_path: Path):
    out = tmp_path / "t"
    digests = list(range(3, 3 + 1001))          # 1,001 条键 → 页数 3
    s1 = _write_sidecar(tmp_path / "s1.u64", digests)
    s2 = _write_sidecar(tmp_path / "s2.u64", digests[:5])
    pk.merge_sidecars([s1, s2], ["a", "b"], out)
    keys = _read_records(out / "keys.bin")
    assert len(keys) == 1001
    assert keys[:5] == [(d, 0) for d in digests[:5]]
    _check_idx(out / "sparse.idx", out / "keys.bin", 1001)
    _check_idx(out / "eidx", out / "extra.bin", 5)   # s2 全部与 s1 重合


def test_bloom_has_every_digest(tmp_path: Path):
    from ipdb import _bloom
    out = tmp_path / "t"
    s1 = _write_sidecar(tmp_path / "s1.u64", [10, 20])
    s2 = _write_sidecar(tmp_path / "s2.u64", [20, 30])
    stats = pk.merge_sidecars([s1, s2], ["a", "b"], out)
    kbloom = _bloom.Bloom.from_bytes((out / "kbloom.bin").read_bytes())
    ebloom = _bloom.Bloom.from_bytes((out / "ebloom.bin").read_bytes())
    for d in (10, 20, 30):
        assert d in kbloom
    for d in (20,):                             # 例外摘要(30 只在 s2 → 是键不是例外)
        assert d in ebloom
    assert 10 not in ebloom
    ref = _bloom.Bloom.sized(stats["n_keys"], 10.0, 5)
    assert kbloom.nbits == ref.nbits
    ref_e = _bloom.Bloom.sized(stats["n_extra_digests"], 10.0, 5)
    assert ebloom.nbits == ref_e.nbits


def test_build_table_is_byte_identical_twice(tmp_path: Path):
    s1 = _write_sidecar(tmp_path / "s1.u64", [5, 6, 7])
    s2 = _write_sidecar(tmp_path / "s2.u64", [6])
    outs = []
    for tag in ("a", "b"):
        out = tmp_path / tag
        pk.merge_sidecars([s1, s2], ["a", "b"], out)
        outs.append(out)
    for name in pk._DATA_FILES:
        assert (outs[0] / name).read_bytes() == (outs[1] / name).read_bytes(), \
            name
    assert pk.content_digest(outs[0]) == pk.content_digest(outs[1])


def test_build_table_meta_has_bloom_params_and_source_counts(
        tmp_path: Path, monkeypatch):
    """meta.json 的键集合钉子:布隆参数(bits_per_key 文件头不存,
    建完复原不了)、逐源条数/例外数、sidecar_seconds 都得在
    (评审 #2249 r1 P1-1 / P2-4 / P2-3)。"""
    s1 = _write_sidecar(tmp_path / "s1.u64", [1, 2])
    s2 = _write_sidecar(tmp_path / "s2.u64", [2, 3, 4])
    monkeypatch.setattr(pk, "collect_key_sources", lambda d: [
        pk.KeySource(name="a", base=tmp_path / "a"),
        pk.KeySource(name="b", base=tmp_path / "b")])
    monkeypatch.setattr(pk, "ensure_sidecars",
                        lambda sources, d: ([s1, s2], [7, 8], 0.5))
    from ipdb import _bloom
    pk.build_table(tmp_path / "data", tmp_path / "out", bits_per_key=8.0)
    meta = json.loads((tmp_path / "out" / "meta.json").read_text())
    assert set(meta["bloom"]) == {"bits_per_key", "k", "nbits"}
    assert meta["bloom"] == {"bits_per_key": 8.0, "k": 5,
                             "nbits": _bloom.Bloom.sized(4, 8.0, 5).nbits}
    assert set(meta["ebloom"]) == {"bits_per_key", "k", "nbits"}
    assert meta["ebloom"]["bits_per_key"] == 10.0
    assert meta["ebloom"]["nbits"] == _bloom.Bloom.sized(1, 10.0, 5).nbits
    assert meta["n_by_source"] == {"a": 2, "b": 3}
    assert meta["extra_by_source"] == {"a": 0, "b": 1}
    assert meta["sidecar_seconds"] == 0.5
    assert "build_seconds" in meta and "content_digest" in meta


def test_ensure_sidecars_reuses_when_anchor_matches(tmp_path: Path,
                                                   monkeypatch):
    from ipdb._strkeys import _strkeys_negidx
    from ipdb._sources import _lmdb
    src = pk.KeySource(name="x", base=tmp_path / "x.strkeys.lmdb")
    calls = {"build": 0}

    monkeypatch.setattr(_strkeys_negidx, "load", lambda base: object())

    def boom(base, out_dir):
        calls["build"] += 1
        raise AssertionError("build must not be called when sidecar is fresh")

    monkeypatch.setattr(_strkeys_negidx, "build", boom)
    monkeypatch.setattr(_lmdb, "read_ptr", lambda base: 3)
    side = _write_sidecar(tmp_path / "x.u64", [1])
    monkeypatch.setattr(_strkeys_negidx, "side_path",
                        lambda base, epoch: side)

    paths, epochs, sidecar_secs = pk.ensure_sidecars([src], tmp_path / "neg")
    assert calls["build"] == 0
    assert paths == [side] and epochs == [3] and sidecar_secs >= 0

    # load 回 None(边车过期)→ 现做恰好一次;纪元与路径取 build 的返回
    monkeypatch.setattr(_strkeys_negidx, "load", lambda base: None)
    built = {"n": 0}

    def fake_build(base, out_dir):
        built["n"] += 1
        return {"epoch": 4, "n": 1}

    monkeypatch.setattr(_strkeys_negidx, "build", fake_build)
    paths, epochs, sidecar_secs = pk.ensure_sidecars([src], tmp_path / "neg")
    assert built["n"] == 1         # 恰好一次,不是「至少一次」(P2-5)
    assert epochs == [4] and paths == [side] and sidecar_secs >= 0


def test_bits_per_key_rejects_non_positive_or_non_finite():
    """OCR #2249 r2-2:nan / inf 原先漏到 Bloom.sized 才裸崩
    (ValueError / OverflowError),argparse 必须先拒并退 2。"""
    import pytest
    for v in ("0", "-1", "nan", "inf"):
        with pytest.raises(SystemExit):
            pk.main(["build", "--data-dir", "x", "--out", "y",
                     "--bits-per-key", v])


def test_bench_n_rounds_and_miss_ratio_reject_out_of_domain(capsys):
    """#2269:bench 的 --n / --rounds 合法域为正整数,非正要被 argparse 拒掉退 2,
    不 traceback;--miss-ratio 合法域已由 _ratio_float 钉住,一并复钉。
    合法值经 argparse 照旧放行(用替身 fn 只取解析结果,不真跑 bench)。"""
    import pytest
    from unittest.mock import patch
    for flag, bad in (("--n", "0"), ("--n", "-5"), ("--rounds", "0"),
                      ("--rounds", "-1"), ("--miss-ratio", "1.5")):
        with pytest.raises(SystemExit) as ei:
            pk.main(["bench", "--table", "x", flag, bad])
        assert ei.value.code == 2, f"{flag} {bad} 应由 argparse 拒掉退 2"
        assert flag in capsys.readouterr().err, f"{flag} {bad} 报错应点名 {flag}"
    with patch.object(pk, "cmd_bench", return_value=0) as fake:
        pk.main(["bench", "--table", "x", "--n", "100",
                 "--rounds", "1", "--miss-ratio", "0.5"])
    args = fake.call_args[0][0]
    assert (args.n, args.rounds, args.miss_ratio) == (100, 1, 0.5)


def test_miss_ratio_rejects_out_of_open_unit_interval(capsys):
    """review-2256-r2 P3 结转:--miss-ratio 是比例,合法域 (0, 1) 开
    区间;0 / 1 / >1 都要被 argparse 拒掉退 2,不 traceback。
    review-2256-r3 P3:退出码与每个值的报错各自钉住,不只验「抛了 SystemExit」。"""
    import pytest
    for v in ("0", "1", "1.5", "-0.1"):
        with pytest.raises(SystemExit) as ei:
            pk.main(["bench", "--table", "x", "--miss-ratio", v])
        assert ei.value.code == 2, f"--miss-ratio {v} 应由 argparse 拒掉退 2"
        assert "must be > 0 and < 1" in capsys.readouterr().err, f"--miss-ratio {v} 应打印合法域报错"


# ---- 读侧 + verify + bench(T15;先红后绿) ----

def _make_small_table(tmp_path: Path, n: int = 1201):
    """三边车、约 n 个摘要(跨 ≥3 页),含跨 2 源与跨 3 源的摘要。"""
    base = list(range(1000, 1000 + n))
    s1 = _write_sidecar(tmp_path / "a.strkeys.lmdb.negidx.1.u64", base)
    s2 = _write_sidecar(tmp_path / "b.strkeys.lmdb.negidx.1.u64",
                        base[:400] + base[800:])
    s3 = _write_sidecar(tmp_path / "c.strkeys.lmdb.negidx.1.u64",
                        base[:200] + base[400:600] + [base[-1]])
    out = tmp_path / "t"
    pk.merge_sidecars([s1, s2, s3], ["a", "b", "c"], out)
    meta = {"names": ["a", "b", "c"], "n_keys": None, "n_extra": None,
            "content_digest": pk.content_digest(out)}
    (out / "meta.json").write_text(json.dumps(meta))
    _fill_meta_counts(out)
    return out, [s1, s2, s3]


def _fill_meta_counts(out: Path):
    meta = json.loads((out / "meta.json").read_text())
    meta["n_keys"] = (out / "keys.bin").stat().st_size // pk.RECORD_SIZE
    meta["n_extra"] = (out / "extra.bin").stat().st_size // pk.RECORD_SIZE
    (out / "meta.json").write_text(json.dumps(meta))
    return meta


def test_sources_returns_first_then_rest_sorted(tmp_path: Path):
    out, _ = _make_small_table(tmp_path)
    kt = pk.KeyTable(out)
    try:
        records = _read_records(out / "keys.bin")
        extra = _read_records(out / "extra.bin")
        by_digest: dict[int, list[int]] = {}
        for d, s in records:
            by_digest.setdefault(d, []).append(s)
        for d, s in extra:
            by_digest.setdefault(d, []).append(s)
        for d, srcs in by_digest.items():
            got = kt.sources(d)
            assert got == tuple(sorted(set(srcs))), d
            assert len(got) == len(set(got))
        singles = [d for d, s in records
                   if not any(ed == d for ed, _ in extra)]
        for d in singles[:5]:
            assert len(kt.sources(d)) == 1
        # 未收录(布隆说否)→ 空元组
        assert kt.sources(1234567890123) == ()
    finally:
        kt.close()


def test_miss_touches_no_page_and_hit_reads_one_page(tmp_path: Path):
    out, _ = _make_small_table(tmp_path)
    kt = pk.KeyTable(out)
    try:
        before = kt.pages_read()
        assert kt.sources(9876543210) == ()      # 不在表中
        assert kt.pages_read() == before
        records = _read_records(out / "keys.bin")
        d_plain = next(d for d, _ in records if d not in kt.ebloom)
        d_extra = _read_records(out / "extra.bin")[0][0]
        p0 = kt.pages_read()
        assert len(kt.sources(d_plain)) == 1
        p1 = kt.pages_read()
        assert p1 - p0 == 1
        got = kt.sources(d_extra)
        p2 = kt.pages_read()
        assert p2 - p1 == 2
        assert len(got) >= 2
    finally:
        kt.close()


def test_sources_cross_page_run_head_not_skipped(tmp_path: Path):
    """OCR-2256-1(high):同摘要游程跨 400 条页界时,bisect_right 定
    位到游程尾页、头部页漏读 → sources() 少返回源号。构造:399 条
    填充例外记录把 shared 的例外游程推到跨页界(第 399 条在第 0 页末、
    第 400 条在第 1 页首),shared 落在三个源(源号 0/1/2)。修前只读到第 1 页、
    少返回源号 1;修后齐。"""
    fillers = list(range(100, 100 + 399))
    shared = 7_000_000_000
    s0 = _write_sidecar(tmp_path / "a.strkeys.lmdb.negidx.1.u64",
                        fillers + [shared])
    s1 = _write_sidecar(tmp_path / "b.strkeys.lmdb.negidx.1.u64",
                        [d for d in fillers if d % 2 == 0] + [shared])
    s2 = _write_sidecar(tmp_path / "c.strkeys.lmdb.negidx.1.u64",
                        [d for d in fillers if d % 2 == 1] + [shared])
    out = tmp_path / "t"
    pk.merge_sidecars([s0, s1, s2], ["a", "b", "c"], out)
    (out / "meta.json").write_text(json.dumps(
        {"names": ["a", "b", "c"], "n_keys": None, "n_extra": None,
         "content_digest": pk.content_digest(out)}))
    _fill_meta_counts(out)
    # shared 的例外游程恰跨页界:第 399 条(shared,1) 在第 0 页末、
    # 第 400 条(shared,2) 在第 1 页首
    extra = _read_records(out / "extra.bin")
    assert len(extra) == 401 and extra[399] == (shared, 1) \
        and extra[400] == (shared, 2)
    kt = pk.KeyTable(out)
    try:
        assert kt.sources(shared) == (0, 1, 2)   # 修前丢头部源号
        # 逐条对拍:每个摘要的源号集都要齐
        by_d: dict[int, set[int]] = {}
        for d, s in _read_records(out / "keys.bin") + extra:
            by_d.setdefault(d, set()).add(s)
        for d, srcs in by_d.items():
            assert kt.sources(d) == tuple(sorted(srcs)), d
    finally:
        kt.close()


def test_verify_extra_bin_adjacent_pairs_checked(tmp_path: Path):
    """OCR-2256-2(medium):extra.bin 严格升序校验要块内相邻记录也比,
    只比块首对上一块末会漏掉块内的乱序对。构造一个块内倒序对。"""
    out, sidecars = _make_small_table(tmp_path)
    meta = json.loads((out / "meta.json").read_text())
    raw = bytearray((out / "extra.bin").read_bytes())
    assert len(raw) >= 2 * pk.RECORD_SIZE
    a = struct.unpack_from(pk.RECORD_FMT, raw, 0)
    b = struct.unpack_from(pk.RECORD_FMT, raw, pk.RECORD_SIZE)
    # 交换前两条(同摘要不同源号 → 交换后 (摘要,源号) 降序),
    # 且确保两条在同一 64 KiB 块内(小表必然是)
    struct.pack_into(pk.RECORD_FMT, raw, 0, *b)
    struct.pack_into(pk.RECORD_FMT, raw, pk.RECORD_SIZE, *a)
    (out / "extra.bin").write_bytes(bytes(raw))
    meta["content_digest"] = pk.content_digest(out)
    (out / "meta.json").write_text(json.dumps(meta))
    side_dir = tmp_path / "neg"
    side_dir.mkdir(exist_ok=True)
    for p in sidecars:
        (side_dir / p.name).write_bytes(p.read_bytes())
    res = pk.verify(out, side_dir, seed=15)
    assert not res["structure_ok"]
    assert any("extra.bin" in p for p in res["problems"])


def test_verify_reports_missing_sidecar_source(tmp_path: Path):
    """评审 #2256 r1 P2:meta.names 里有、边车目录里没有的源不能静默,
    要进 problems 且 ok=False。"""
    out, sidecars = _make_small_table(tmp_path)
    side_dir = tmp_path / "neg"
    side_dir.mkdir()
    for p in sidecars[:-1]:                     # 少放最后一份(c 源)
        (side_dir / p.name).write_bytes(p.read_bytes())
    res = pk.verify(out, side_dir, seed=15)
    assert not res["ok"]
    assert any("缺源 c" in p for p in res["problems"])


def test_verify_checks_checked_against_n_by_source(tmp_path: Path):
    """评审 #2256 r1 P2:meta 带 n_by_source 时,对拍条数要对上逐源合计,
    对不上是 problems 且 ok=False。"""
    out, sidecars = _make_small_table(tmp_path)
    meta = json.loads((out / "meta.json").read_text())
    meta["n_by_source"] = {"a": 10**6, "b": 10**6, "c": 10**6}
    (out / "meta.json").write_text(json.dumps(meta))
    side_dir = tmp_path / "neg"
    side_dir.mkdir()
    for p in sidecars:
        (side_dir / p.name).write_bytes(p.read_bytes())
    res = pk.verify(out, side_dir, seed=15)
    assert not res["ok"]
    assert any("n_by_source" in p for p in res["problems"])


def test_verify_fp_expected_from_bloom_header_not_meta(tmp_path: Path,
                                                       monkeypatch):
    """评审 #2256 r1 P2:fp_expected 从布隆文件头 nbits/n_keys 算理论值,
    不信 meta 声明(T14 修复前的旧表 meta 没有 bloom 键,声明值也不可靠)。"""
    s1 = _write_sidecar(tmp_path / "a.strkeys.lmdb.negidx.1.u64", [1, 2])
    s2 = _write_sidecar(tmp_path / "b.strkeys.lmdb.negidx.1.u64", [2, 3, 4])
    monkeypatch.setattr(pk, "collect_key_sources", lambda d: [
        pk.KeySource(name="a", base=tmp_path / "a"),
        pk.KeySource(name="b", base=tmp_path / "b")])
    monkeypatch.setattr(pk, "ensure_sidecars",
                        lambda sources, d: ([s1, s2], [7, 8], 0.5))
    pk.build_table(tmp_path / "data", tmp_path / "out", bits_per_key=8.0)
    # 把 meta 的 bloom 声明改成 10 bit/键:期望值仍要按文件头的 8.0 算
    meta = json.loads((tmp_path / "out" / "meta.json").read_text())
    meta["bloom"] = {"bits_per_key": 10.0, "k": 5}
    (tmp_path / "out" / "meta.json").write_text(json.dumps(meta))
    side_dir = tmp_path / "neg"
    side_dir.mkdir()
    for p in (s1, s2):
        (side_dir / p.name).write_bytes(p.read_bytes())
    from ipdb import _bloom
    res = pk.verify(tmp_path / "out", side_dir, seed=15)
    assert res["ok"], res
    assert res["fp_expected"] == _bloom.theoretical_fp_rate(8.0, 5)


def test_verify_passes_and_catches_tampering(tmp_path: Path):
    out, sidecars = _make_small_table(tmp_path)
    side_dir = tmp_path / "neg"
    side_dir.mkdir()
    for p in sidecars:
        (side_dir / p.name).write_bytes(p.read_bytes())
    res = pk.verify(out, side_dir, seed=15)
    assert res["ok"], res
    assert res["miss"] == 0

    # 摘要不匹配:翻一个字节
    data = bytearray((out / "keys.bin").read_bytes())
    data[0] ^= 0xFF
    (out / "keys.bin").write_bytes(bytes(data))
    res2 = pk.verify(out, side_dir, seed=15)
    assert not res2["ok"]
    assert res2["digest_ok"] is False
    assert any("digest" in p for p in res2["problems"])
    data[0] ^= 0xFF
    (out / "keys.bin").write_bytes(bytes(data))

    # 对拍抓到少源:从 extra.bin 删一条,重算摘要并同步 n_extra
    recs = _read_records(out / "extra.bin")
    assert recs
    kept = b"".join(struct.pack(pk.RECORD_FMT, *r) for r in recs[1:])
    (out / "extra.bin").write_bytes(kept)
    meta = json.loads((out / "meta.json").read_text())
    meta["content_digest"] = pk.content_digest(out)
    meta["n_extra"] = len(recs) - 1
    (out / "meta.json").write_text(json.dumps(meta))
    # eidx 哨兵同步(否则先炸在结构项,到不了对拍)
    raw = bytearray((out / "eidx").read_bytes())
    raw[-pk.IDX_SIZE:] = struct.pack(pk.IDX_FMT, 0, len(recs) - 1)
    (out / "eidx").write_bytes(bytes(raw))
    res3 = pk.verify(out, side_dir, seed=15)
    assert not res3["ok"]
    assert res3["miss"] > 0
    assert any("miss" in p for p in res3["problems"])


def test_bench_partitions_and_counts(tmp_path: Path):
    out, sidecars = _make_small_table(tmp_path)
    side_dir = tmp_path / "neg"
    side_dir.mkdir()
    for p in sidecars:
        (side_dir / p.name).write_bytes(p.read_bytes())
    hits = pk._load_family_hits(out, side_dir)
    res = pk.bench(str(out), hits, n=500, miss_ratio=0.5, rounds=1,
                   seed=2221)
    fams = [v for v in res["families"].values()]
    total_hit = sum(f["n_hit"] for f in fams)
    total_miss = sum(f["n_miss"] for f in fams)
    assert total_hit == 250 and total_miss == 250
    assert total_hit + total_miss == 500
    for f in fams:
        assert f["miss_majflt_per_query"] == 0
        assert f["hit_p95_us"] >= f["hit_p50_us"] > 0


# ---- 留档边车 + 归并规则 + meta.retention(H1,#2261;先红后绿) ----

def _make_retention_root(tmp_path: Path, hexes: list[str], *, named=True) -> Path:
    """合成留档库:hash-retention/index.lmdb.1/data.mdb(真 LMDB,stats 表
    几条)+ index.lmdb.ptr = 1。键形照 `_layout.hash_key`:算法号 1 字节
    (sha256 = 3)+ 摘要原始字节 + 源号 2 字节;值 = 17 字节统计行占位。
    named=False 时不开命名 stats 表,行写进未命名主库(回落分支)。"""
    import hashlib
    import lmdb
    root = tmp_path / "hash-retention"
    epoch_dir = root / "index.lmdb.1"
    epoch_dir.mkdir(parents=True)
    env = lmdb.open(str(epoch_dir), subdir=True, map_size=1 << 20, max_dbs=2)
    sdb = env.open_db(b"stats") if named else None
    with env.begin(write=True) as txn:
        for i, algo in enumerate(hexes):
            raw = bytes.fromhex(hashlib.sha256(algo.encode()).hexdigest())
            key = bytes((3,)) + raw + (i % 3).to_bytes(2, "big")
            txn.put(key, b"\x00" * 17, db=sdb)
    env.close()
    (root / "index.lmdb.ptr").write_text("1\n")
    return root


def test_retention_sidecar_anchor_and_invalidation(tmp_path: Path):
    root = _make_retention_root(tmp_path, ["aa", "bb", "cc"])
    neg = tmp_path / "neg"
    path, epoch, secs = pk.ensure_retention_sidecar(root, neg)
    assert epoch == 1 and secs >= 0
    assert path is not None and path.name == "hash-retention.1.retidx.u64"
    assert path == pk.load_retention_sidecar(root, neg)
    digests = [int(x) for x in pk.load_sidecar(path)]
    assert digests == sorted(set(digests))          # 升序去重
    assert len(digests) == 3

    # 头锚沿用 load() 的比对:碰 mtime → 当没有边车;重建后头锚更新
    st = pk.load_retention_sidecar(root, neg)
    assert st is not None
    old_anchor = st.read_bytes()[:16]
    os.utime(root / "index.lmdb.1" / "data.mdb", (0, 0))
    assert pk.load_retention_sidecar(root, neg) is None
    path2, epoch2, _ = pk.ensure_retention_sidecar(root, neg)
    assert path2 == path and epoch2 == 1
    assert path2.read_bytes()[: len(old_anchor)] != old_anchor     # 头锚更新(切片长随锚长,避免写死字面量)


def test_retention_sidecar_fallback_reads_unnamed_main_db(tmp_path: Path):
    """命名 stats 表不存在(open_db(b"stats", create=False) 报
    lmdb.NotFoundError,2027-01-01 实测)时回落未命名主库,行照扫。"""
    root = _make_retention_root(tmp_path, ["dd", "ee", "ff"], named=False)
    path, epoch, secs = pk.ensure_retention_sidecar(root, tmp_path / "neg")
    assert epoch == 1 and path is not None and secs >= 0
    digests = [int(x) for x in pk.load_sidecar(path)]
    assert len(digests) == 3 and digests == sorted(set(digests))


def test_retention_sidecar_fallback_empty_returns_none(tmp_path: Path):
    """回落扫到空(未命名主库无行)= 不知道有没有留档:回 (None, None, …)
    走 covered=false,不许落一个只有头锚的空边车(评审 #2272 r1 P1)。"""
    import lmdb
    root = tmp_path / "hash-retention"
    epoch_dir = root / "index.lmdb.1"
    epoch_dir.mkdir(parents=True)
    env = lmdb.open(str(epoch_dir), subdir=True, map_size=1 << 20, max_dbs=2)
    with env.begin(write=True) as txn:   # 写了再删,只为让 data.mdb 存在
        txn.put(b"seed", b"x")
        txn.delete(b"seed")
    env.close()
    (root / "index.lmdb.ptr").write_text("1\n")
    path, epoch, secs = pk.ensure_retention_sidecar(root, tmp_path / "neg")
    assert path is None and epoch is None and secs >= 0
    assert not (tmp_path / "neg" / "hash-retention.1.retidx.u64").exists()


def test_retention_sidecar_named_db_non_notfound_error_propagates(
        tmp_path: Path, monkeypatch):
    """命名表打不开但不是 NotFoundError(坏库 / 撕页):向上抛,不许静默
    回落未命名主库(评审 #2272 r1 P1:except lmdb.Error 太宽)。"""
    import lmdb
    root = _make_retention_root(tmp_path, ["aa", "bb"])
    real_open = lmdb.open

    class _BadEnv:
        def __init__(self, env):
            self._env = env

        def begin(self):
            return self._env.begin()

        def open_db(self, *a, **k):
            raise lmdb.CorruptedError("boom")

        def close(self):
            self._env.close()

    monkeypatch.setattr(lmdb, "open",
                        lambda *a, **k: _BadEnv(real_open(*a, **k)))
    with pytest.raises(lmdb.CorruptedError):
        pk.ensure_retention_sidecar(root, tmp_path / "neg")


def test_retention_sidecar_rechecks_anchor_after_scan(tmp_path: Path,
                                                     monkeypatch):
    """lock=False 扫描期间 data.mdb 被改写(mtime 变了):扫后复核抛
    RuntimeError,不落「新鲜」边车(评审 #2272 r1 P2 [OCR-2272-3])。"""
    root = _make_retention_root(tmp_path, ["aa"])
    import lmdb
    real_open = lmdb.open

    class _TouchOnClose:
        """close() 时改写 data.mdb 的 mtime(模拟扫描期间原地提交)。"""

        def __init__(self, env):
            self._env = env

        def __getattr__(self, name):
            return getattr(self._env, name)

        def close(self):
            os.utime(root / "index.lmdb.1" / "data.mdb", (0, 0))
            return self._env.close()

    monkeypatch.setattr(lmdb, "open",
                        lambda *a, **k: _TouchOnClose(real_open(*a, **k)))
    with pytest.raises(RuntimeError, match="扫描期间被改写"):
        pk.ensure_retention_sidecar(root, tmp_path / "neg")
    assert not (tmp_path / "neg" / "hash-retention.1.retidx.u64").exists()

def test_merge_retention_orphans_in_bloom_overlap_skipped(tmp_path: Path):
    from ipdb import _bloom
    out = tmp_path / "t"
    act = _write_sidecar(tmp_path / "a.strkeys.lmdb.negidx.1.u64", [1, 2])
    ret = _write_sidecar(tmp_path / "hash-retention.1.retidx.u64", [2, 3, 4])
    stats = pk.merge_sidecars([act, ret], ["a", "retention"], out)
    keys = _read_records(out / "keys.bin")
    assert keys == [(1, 0), (2, 0), (3, 1), (4, 1)]  # 孤儿源号 = retention 下标
    assert _read_records(out / "extra.bin") == []     # 留档从不进例外表
    assert stats["n_keys"] == 4 and stats["n_extra"] == 0
    assert stats["n_by_source"] == [2, 3]             # retention 记去重全量
    assert stats["extra_by_source"] == [0, 0]
    assert stats["n_orphan"] == 2
    kbloom = _bloom.Bloom.from_bytes((out / "kbloom.bin").read_bytes())
    for d in (1, 2, 3, 4):                            # 重叠摘要 2 也进布隆
        assert d in kbloom


def test_build_table_covered_false_without_retention(tmp_path: Path,
                                                     monkeypatch):
    s1 = _write_sidecar(tmp_path / "s1.u64", [1, 2])
    s2 = _write_sidecar(tmp_path / "s2.u64", [2, 3, 4])
    monkeypatch.setattr(pk, "collect_key_sources", lambda d: [
        pk.KeySource(name="a", base=tmp_path / "a"),
        pk.KeySource(name="b", base=tmp_path / "b")])
    monkeypatch.setattr(pk, "ensure_sidecars",
                        lambda sources, d: ([s1, s2], [7, 8], 0.5))
    data_dir = tmp_path / "data"          # 没有 hash-retention/ 子目录
    stats = pk.build_table(data_dir, tmp_path / "out")
    meta = json.loads((tmp_path / "out" / "meta.json").read_text())
    assert meta["retention"]["covered"] is False
    assert meta["retention"]["n_orphan"] == 0
    assert "retention" not in meta["n_by_source"]     # 钉死一种:没有 retention
    assert stats["retention"]["covered"] is False


def test_build_table_retention_byte_identical_twice(tmp_path: Path,
                                                    monkeypatch):
    """走真 build_table 两次:六个数据文件 + meta.json(去三个计时字段)
    字节级一致;covered 接线(names / epochs / extra_by_source)有钉子
    (评审 #2272 r1 P2)。"""
    act = _write_sidecar(tmp_path / "a.strkeys.lmdb.negidx.1.u64", [5, 6, 7])
    monkeypatch.setattr(pk, "collect_key_sources", lambda d: [
        pk.KeySource(name="a", base=tmp_path / "a")])
    monkeypatch.setattr(pk, "ensure_sidecars",
                        lambda sources, d: ([act], [7], 0.5))
    _make_retention_root(tmp_path, ["aa", "bb", "cc"])   # 真留档库
    outs = []
    for tag in ("x", "y"):
        out = tmp_path / tag
        pk.build_table(tmp_path, out)
        outs.append(out)
    for name in pk._DATA_FILES:
        assert (outs[0] / name).read_bytes() == (outs[1] / name).read_bytes(), \
            name
    metas = [json.loads((o / "meta.json").read_text()) for o in outs]

    def _strip(m: dict) -> dict:      # 计时字段天然不同,摘掉再比
        m = json.loads(json.dumps(m))
        m.pop("build_seconds")
        m.pop("sidecar_seconds")
        m["retention"].pop("sidecar_seconds")
        return m

    assert _strip(metas[0]) == _strip(metas[1])
    m = metas[0]
    assert m["retention"]["covered"] is True
    assert m["names"][-1] == "retention"
    assert m["epochs"][-1] == 1
    assert m["extra_by_source"]["retention"] == 0
    assert m["n_by_source"]["retention"] == 3


def test_build_table_rejects_source_named_retention(tmp_path: Path,
                                                    monkeypatch):
    """真键库叫 retention 时与留档虚拟源撞车:build_table 直接拒绝
    (评审 #2272 r1 P3,names.index 会指错)。"""
    monkeypatch.setattr(pk, "collect_key_sources", lambda d: [
        pk.KeySource(name="retention", base=tmp_path / "r")])
    with pytest.raises(RuntimeError, match="撞车"):
        pk.build_table(tmp_path, tmp_path / "out")
