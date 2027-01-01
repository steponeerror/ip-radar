"""密集 / 稀疏分类生产口径(#2221 T18,task-T18.md §4.4;R8 回退版 +
R9 封闭名单制,rulings-2026-12-31-1433.md 2026-12-31 裁):

1. meta 落 ``dense_rule``(规则如实可证伪);dense_names = 名单 ∩ 源名单、
   顺序同 names。
2. 位宽超 ``TUNING["max_dense"]`` → 整体回退全稀疏:meta 写 ``fallback``,
   enrich.u8 空,members 与暴力真值零差异(回退不丢成员)。
3. 回退表过 ``equiv`` 对拍子命令,``diff == 0``。
"""

import json
import random
import struct
from pathlib import Path
from types import SimpleNamespace

import lmdb
import pytest

from ipdb import _segtable as st
from ipdb._sources import _lmdb

# 与 test_segtable_format2.py 写侧夹具同口径:5 源,2 个用封闭名单里的名字
_NAMES = ("dbip_city", "firehol", "rir_org", "spamhaus_drop", "thespeedx")
_DENSE = ("dbip_city", "rir_org")
_BLOCKS = {
    "dbip_city": [(0, 2**20 - 1), (2**31, 2**32 - 1)],
    "firehol": [(2**20, 2**21 - 1), (5 * 2**28, 5 * 2**28 + 2**28 - 1)],
    "rir_org": [(2**16, 2**17 - 1), (2**28 + 2**20, 2**28 + 2**20 + 2**20 - 1)],
    "spamhaus_drop": [(2**24 - 2**12, 2**24 - 1), (2**30, 2**30 + 2**16 - 1)],
    "thespeedx": [(2**24, 2**24 + 2**12 - 1)],
}


def _make_specs(root: Path) -> list:
    from ipdb._segtable import SourceSpec

    return [
        SourceSpec(name=n, epoch_dir=root / f"{n}.lmdb.1", epoch_label="1",
                   disjoint=False, category=None, is_threat=True, is_private=False)
        for n in _NAMES
    ]


def _build_small_table(root: Path) -> tuple[Path, dict]:
    for name, blocks in _BLOCKS.items():
        d = root / f"{name}.lmdb.1"
        d.mkdir(parents=True)
        env = lmdb.open(str(d), map_size=1 << 20, subdir=True)
        with env.begin(write=True) as txn:
            for s, e in blocks:
                plen = 32 - ((e - s + 1).bit_length() - 1)
                txn.put(s.to_bytes(4, "big") + bytes([plen]), b"")
        env.close()
    meta = st.build_family("v4", root, sources=_make_specs(root))
    epoch = int(_lmdb.read_ptr(st.table_base("v4", root)))
    return st.table_base("v4", root).parent / f"segtable.v4.{epoch}", meta


def _expected_axis():
    span = 1 << (32 - st.BUCKET_BITS_DEFAULT)
    mask = span - 1
    pieces = []
    for blocks in _BLOCKS.values():
        for s, e in blocks:
            for b in range(s >> 24, (e >> 24) + 1):
                pieces.append((max(s, b << 24), min(e, (b << 24) + mask)))
    pts = {pst for pst, _ in pieces}
    piece_starts = {pst for pst, _ in pieces}
    for pst, pen in pieces:
        nxt = pen + 1
        if nxt >= 2**32:
            continue
        if nxt & mask == 0:
            if nxt not in piece_starts:
                pts.add(nxt)
        else:
            pts.add(nxt)
    return sorted(pts)


def test_dense_rule_is_recorded_in_meta(tmp_path):
    """meta 落 dense_rule = 名单制规则字面值;dense_names = 名单 ∩ 源名单
    (顺序同 names),sparse_names 是余下;未回退时不写 fallback 键。"""
    root = tmp_path / "seg"
    target, meta = _build_small_table(root)
    assert meta["dense_rule"] == "name-list"
    assert meta["dense_names"] == list(_DENSE)
    assert meta["sparse_names"] == [n for n in _NAMES if n not in _DENSE]
    assert "fallback" not in meta
    assert target.exists()


def test_dense_width_over_limit_falls_back(tmp_path, monkeypatch):
    """位宽超 TUNING["max_dense"] → 整体回退全稀疏:meta fallback = true、
    dense_names 空、enrich.u8 零字节;members 与暴力真值零差异(回退不是
    丢成员,只是换路线)。"""
    monkeypatch.setitem(st.TUNING, "max_dense", 1)
    root = tmp_path / "seg"
    target, meta = _build_small_table(root)
    assert meta["fallback"] is True
    assert meta["dense_names"] == []
    assert meta["nb_dense"] == 0
    assert (target / "enrich.u8").stat().st_size == 0
    t = st.SegTable("v4", meta, target)
    axis = _expected_axis()
    rng = random.Random(2216)
    probes = set()
    for a in axis:
        probes.update({a - 1, a, a + 1})
    while len(probes) < 5000:
        probes.add(rng.getrandbits(32))
    flat = [(n, s, e) for n, blks in _BLOCKS.items() for s, e in blks]
    diffs = 0
    try:
        for a in sorted(probes):
            addr = a & 0xFFFFFFFF
            got = set(t.members(addr))
            want = {n for n, s, e in flat if s <= addr <= e}
            if got != want:
                diffs += 1
                if diffs <= 5:
                    print(f"diff at {addr=:x}: {got=} {want=}")
    finally:
        t.close()
    assert diffs == 0


def test_equiv_after_rule_change(tmp_path, monkeypatch):
    """回退表过 equiv 子命令的函数版:对拍 diff = 0(规则切换后逐地址
    等价;抽样口径与子命令同,seed 2218)。"""
    monkeypatch.setitem(st.TUNING, "max_dense", 1)
    root = tmp_path / "seg"
    target, meta = _build_small_table(root)
    # equiv 从注册表按源名找 _lmdb_base:钉到本目录的同构布局
    # (base = root/<名>.lmdb,纪元目录 = root/<名>.lmdb.1),ptr 指 "1"
    for n in _NAMES:
        _lmdb._write_staged(_lmdb.ptr_path(root / f"{n}.lmdb"), "1")
    monkeypatch.setattr(
        _registry_default(), "find_source",
        lambda name: SimpleNamespace(_lmdb_base=str(root / f"{name}.lmdb")))
    argv = ["--table", str(target), "--n", "200000", "--seed", "2218"]
    assert st._cmd_equiv(argv) == 0


def _registry_default():
    from ipdb import _registry
    return _registry.default
