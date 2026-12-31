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
