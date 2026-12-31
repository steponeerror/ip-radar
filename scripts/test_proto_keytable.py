#!/usr/bin/env python3
"""proto_keytable 的行为钉子测试(#2221)。边车自己写(16 字节头 +
``array('Q')`` 裸字节,与 ``ipdb._strkeys_negidx.build`` 的落盘形态一致),
不碰 ``backend/data``、不开 LMDB。"""

from __future__ import annotations

import array
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import proto_keytable as pk


def _write_sidecar(path: Path, digests: list[int]) -> Path:
    """16 字节头(任意锚)+ 本机序 array('Q'),与 negidx 落盘同形态。"""
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "wb") as f:
        f.write(struct.pack("<qq", 1, 2))
        array.array("Q", digests).tofile(f)
    return path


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


def test_ensure_sidecars_reuses_when_anchor_matches(tmp_path: Path,
                                                   monkeypatch):
    from ipdb import _strkeys_negidx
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

    paths, epochs = pk.ensure_sidecars([src], tmp_path / "neg")
    assert calls["build"] == 0
    assert paths == [side] and epochs == [3]

    # load 回 None(边车过期)→ 现做一次;纪元与路径取 build 的返回
    monkeypatch.setattr(_strkeys_negidx, "load", lambda base: None)
    monkeypatch.setattr(_strkeys_negidx, "build",
                        lambda base, out_dir: {"epoch": 4, "n": 1})
    paths, epochs = pk.ensure_sidecars([src], tmp_path / "neg")
    assert calls["build"] == 0          # 上面 boom 已换桩,这里不再自增
    assert epochs == [4] and paths == [side]


# ---- 读侧 + verify + bench(T15;先红后绿) ----

def _make_small_table(tmp_path: Path, n: int = 1201):
    """三边车、约 n 个摘要(跨 ≥3 页),含跨 2 源与跨 3 源的摘要。"""
    base = list(range(1000, 1000 + n))
    s1 = _write_sidecar(tmp_path / "a.strkeys.lmdb.negidx.1.u64", base)
    s2 = _write_sidecar(tmp_path / "b.strkeys.lmdb.negidx.1.u64", base[:400] + base[800:])
    s3 = _write_sidecar(tmp_path / "c.strkeys.lmdb.negidx.1.u64", base[:200] + base[400:600] + [base[-1]])
    out = tmp_path / "t"
    pk.merge_sidecars([s1, s2, s3], ["a", "b", "c"], out)
    meta = {"names": ["a", "b", "c"], "n_keys": None, "n_extra": None,
            "content_digest": pk.content_digest(out)}
    import json as _json
    (out / "meta.json").write_text(_json.dumps(meta))
    return out, [s1, s2, s3]


def _fill_meta_counts(out: Path):
    import json as _json
    meta = _json.loads((out / "meta.json").read_text())
    meta["n_keys"] = (out / "keys.bin").stat().st_size // pk.RECORD_SIZE
    meta["n_extra"] = (out / "extra.bin").stat().st_size // pk.RECORD_SIZE
    (out / "meta.json").write_text(_json.dumps(meta))
    return meta


def test_sources_returns_first_then_rest_sorted(tmp_path: Path):
    out, _ = _make_small_table(tmp_path)
    meta = _fill_meta_counts(out)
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
    _fill_meta_counts(out)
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


def test_verify_passes_and_catches_tampering(tmp_path: Path):
    out, sidecars = _make_small_table(tmp_path)
    _fill_meta_counts(out)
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
    import json as _json
    meta = _json.loads((out / "meta.json").read_text())
    meta["content_digest"] = pk.content_digest(out)
    meta["n_extra"] = len(recs) - 1
    (out / "meta.json").write_text(_json.dumps(meta))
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
    _fill_meta_counts(out)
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
