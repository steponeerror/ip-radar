"""段表格式 2 v6 读+写侧(task-T17):手造小样目录(七文件直写,不碰
``backend/data``)钉 128 位读面契约——稀疏索引 (hi, lo) 二元组定位、一页
段轴、成员对拍(含四类边界与整尾段)、``_warm`` 保温清单、build_family
v6 出格式 2。手造写法与 tests/lookup/test_segtable_format2.py 的
_write_format2_dir 同款,只换成 128 位。
"""

from __future__ import annotations

import bisect
import ipaddress
import json
import lmdb
import random
import struct
from pathlib import Path

import pytest

from ipdb import _segtable as st
from ipdb._bloom import Bloom
from ipdb._sources import _lmdb

NAMES = ("asrc", "bsrc")
DENSE = ("asrc",)
FULL = (1 << 128) - 1


def _write_format2_dir_v6(d: Path, names, dense_names, intervals,
                          every=1024) -> dict:
    """手造 v6 格式 2 目录(task-T17 §4.1 的七文件;小样不走建表写侧)。

    ``intervals`` = [(源名, start, end), …](闭区间,128 位;终点 =
    2^128−1 的整尾段照 F1 覆盖到轴尾,不造轴尾 +1 点)。字节序与布局照
    master 上原型 scripts/proto_merged.py 落盘的事实:starts.hi/lo.u64
    两个平行小端 u64 列,sparse.idx 每项 24 B(hi u64, lo u64, 段号 u32,
    保留 u32)且尾项为段号 = nseg 的哨兵,enrich.u8 字节内低位在前,
    toff.u32 是 n_tseg + 1 项前缀和。
    """
    d.mkdir(parents=True)
    axis = sorted({s for _, s, _ in intervals}
                  | {e + 1 for _, _, e in intervals if e != FULL})
    nseg = len(axis)

    def segno(a: int) -> int:
        return bisect.bisect_right(axis, a) - 1

    nb_dense = (len(dense_names) + 7) // 8
    enrich = bytearray(nseg * nb_dense)
    sparse_members: dict[int, set[int]] = {}
    for name, s, e in intervals:
        si = names.index(name)  # 成员 id = 来源号(names 下标),同格式 1 位号
        for seg in range(segno(s), segno(e) + 1):
            if name in dense_names:
                pos = dense_names.index(name)
                enrich[seg * nb_dense + (pos >> 3)] |= 1 << (pos & 7)
            else:
                sparse_members.setdefault(seg, set()).add(si)
    tseg = sorted(sparse_members)
    members: list[int] = []
    toff = [0]
    for seg in tseg:
        members.extend(sorted(sparse_members[seg]))
        toff.append(len(members))
    bloom = Bloom.sized(len(tseg))
    for seg in tseg:
        bloom.add(seg)
    (d / "starts.hi.u64").write_bytes(
        b"".join(struct.pack("<Q", a >> 64) for a in axis))
    (d / "starts.lo.u64").write_bytes(
        b"".join(struct.pack("<Q", a & ((1 << 64) - 1)) for a in axis))
    (d / "enrich.u8").write_bytes(bytes(enrich))
    (d / "members.u16").write_bytes(
        b"".join(struct.pack("<H", m) for m in members))
    (d / "tseg.u32").write_bytes(
        b"".join(struct.pack("<I", t) for t in tseg))
    (d / "toff.u32").write_bytes(
        b"".join(struct.pack("<I", t) for t in toff))
    (d / "sbloom.bin").write_bytes(bloom.to_bytes())
    items = [(axis[i * every] >> 64, axis[i * every] & ((1 << 64) - 1),
              i * every, 0) for i in range((nseg - 1) // every + 1)]
    items.append((0, 0, nseg, 0))  # 哨兵(写侧 _write_sparse_idx_v6 同款)
    (d / "sparse.idx").write_bytes(
        b"".join(struct.pack("<QQII", *it) for it in items))
    meta = {
        # 字面 2(T40 起 FORMAT = 3):本 helper 落的是格式 2 布局的目录,
        # 不能跟着缺省常量走(与 test_segtable_format2 的 _write_format2_dir 同理)
        "family": "v6", "format": 2,
        "axis_format": "hi-lo-u64", "sparse_entry_bytes": 24,
        "bucket_bits": 8,
        "names": list(names), "epochs": ["1"] * len(names),
        "nseg": nseg, "nb_dense": nb_dense,
        "dense_names": list(dense_names),
        "sparse_names": [n for n in names if n not in dense_names],
        "n_tseg": len(tseg), "n_members": len(members),
        "sparse_every": every,
        "bloom": {"bits_per_key": 10.0, "k": 5, "nbits": bloom.nbits},
    }
    (d / "meta.json").write_text(json.dumps(meta, ensure_ascii=False) + "\n")
    return meta


def _boundary_intervals():
    """四类边界(任务书 §4.4):hi 变 lo 同、lo 变 hi 同、两者都变、
    整尾段;起点跨桶(bucket_bits=8 → 桶键 = hi >> 56)。"""
    return [
        # hi 变、lo 同(5<<64 → 6<<64,lo 恒 0;跨桶 5 → 6)
        ("bsrc", 5 << 64, 6 << 64),
        # lo 变、hi 同(6<<64 → 6<<64+10)
        ("bsrc", 6 << 64, (6 << 64) + 10),
        # 两者都变(起点 (6,3),终点 (7,0);跨桶 6 → 7)
        ("asrc", (6 << 64) + 3, 7 << 64),
        # 整尾段(F1:终点 = 2^128−1,盖到轴尾)
        ("asrc", 7 << 64, FULL),
    ]


def _brute(intervals, a: int) -> set[str]:
    return {n for n, s, e in intervals if s <= a <= e}


def _load_v6(tmp_path: Path, meta: dict) -> st.SegTable:
    return st.SegTable("v6", meta, tmp_path / "segtable.v6.1")


def test_v6_locate_reads_one_axis_page_per_probe(tmp_path):
    """定位每探针只进一页段轴(hi + lo 两个视图各一页,计一次);跨桶
    记录的页选择必须走 (hi, lo) 二元组,不能只比 hi。"""
    intervals = _boundary_intervals()
    # 同页内 hi 相同、lo 不同的相邻轴点,专钓「只比 hi」的变异
    intervals.append(("bsrc", (6 << 64) + 1, (6 << 64) + 2))
    meta = _write_format2_dir_v6(tmp_path / "segtable.v6.1", NAMES, DENSE,
                                 intervals, every=4)
    t = _load_v6(tmp_path, meta)
    axis = sorted({s for _, s, _ in intervals}
                  | {e + 1 for _, _, e in intervals if e != FULL})

    def segno(a: int) -> int:
        return bisect.bisect_right(axis, a) - 1

    try:
        rng = random.Random(2217)
        probes = [a for _, s, e in intervals for a in (s, e)]
        probes += [rng.getrandbits(128) for _ in range(200)]
        for a in probes:
            before = t.axis_pages_read()
            got = t._locate(a)
            assert t.axis_pages_read() - before == 1
            if a < axis[0]:
                assert got is None
            else:
                assert got == segno(a), hex(a)
    finally:
        t.close()


def test_v6_members_equals_brute_force(tmp_path):
    """members 对拍:四类边界 ±1 + 10 万定种子随机 128 位地址,与
    区间暴力真值逐地址一致。"""
    intervals = _boundary_intervals()
    meta = _write_format2_dir_v6(tmp_path / "segtable.v6.1", NAMES, DENSE,
                                 intervals, every=1024)
    t = _load_v6(tmp_path, meta)
    try:
        rng = random.Random(2218)
        probes: set[int] = set()
        for _, s, e in intervals:
            for a in (s - 1, s, s + 1, e - 1, e, min(e + 1, FULL)):
                if 0 <= a <= FULL:
                    probes.add(a)
        while len(probes) < 100_000:
            probes.add(rng.getrandbits(128))
        for a in sorted(probes):
            assert set(t.members(a)) == _brute(intervals, a), hex(a)
    finally:
        t.close()


def test_v6_full_tail_record_reaches_axis_end(tmp_path):
    """F1:终点 = 2^128−1 的整尾段盖到轴尾——轴尾地址命中该源,
    首段之前返回空。"""
    intervals = [("asrc", 1, FULL)]
    meta = _write_format2_dir_v6(tmp_path / "segtable.v6.1", NAMES, DENSE,
                                 intervals, every=1024)
    t = _load_v6(tmp_path, meta)
    try:
        assert t.members(0) == []
        assert t.members(1) == ["asrc"]
        assert t.members(FULL) == ["asrc"]
        with pytest.raises(ValueError):
            t.members(FULL + 1)  # 越界 128 位拒
    finally:
        t.close()


def test_v6_segidx_left_right_ranks_match_brute(tmp_path):
    """``_v6_segidx`` 的 right / left 两个 rank 都要与暴力一致(left 侧
    曾把拼接序前段误标成查询,键/查询身份互换,ranks 全错——equiv 真值
    88 万假阳;此钉子防回潜)。"""
    import numpy as np

    rng = random.Random(2219)
    for _ in range(100):
        ks = [(rng.getrandbits(3), rng.getrandbits(3))
              for _ in range(rng.randrange(1, 8))]
        qs = [(rng.getrandbits(3), rng.getrandbits(3))
              for _ in range(1, rng.randrange(2, 8))]
        KH = np.array([k[0] for k in ks], dtype=np.uint64)
        KL = np.array([k[1] for k in ks], dtype=np.uint64)
        QH = np.array([q[0] for q in qs], dtype=np.uint64)
        QL = np.array([q[1] for q in qs], dtype=np.uint64)
        rr = st._v6_segidx(KH, KL, QH, QL)
        ll = st._v6_segidx(KH, KL, QH, QL, side="left")
        for i, q in enumerate(qs):
            assert int(rr[i]) == sum(1 for k in ks if k <= q)
            assert int(ll[i]) == sum(1 for k in ks if k < q)


def test_warm_lists_v6_format2_files(monkeypatch, tmp_path):
    """``_warm.segtable_files`` 对 v6 格式 2 目录列 starts.hi/lo + sparse.idx
    + enrich.u8 + sbloom.bin,不含 bitmap.u8。"""
    from ipdb import _paths, _warm

    monkeypatch.setenv("IP_RADAR_SEGTABLE", "1")
    monkeypatch.setattr(_paths, "data_dir", lambda: tmp_path)
    _write_format2_dir_v6(tmp_path / "segtable.v6.1", NAMES, DENSE, [])
    _lmdb._write_staged(_lmdb.ptr_path(st.table_base("v6", tmp_path)), "1")
    files = sorted(p.name for p in _warm.segtable_files())
    assert files == ["enrich.u8", "sbloom.bin", "sparse.idx",
                     "starts.hi.u64", "starts.lo.u64"]


# ------------------------------------------------------- build_family v6 ----

def _put(env, k, v):
    with env.begin(write=True) as txn:
        txn.put(k, v)


def _v6_new_cidr(net: str) -> tuple[bytes, bytes]:
    n = ipaddress.ip_network(net)
    start = int(n.network_address)
    return (start.to_bytes(16, "big") + bytes([n.prefixlen]),
            f'["{int(n.broadcast_address)}",{{}}]'.encode())


def _make_env(path):
    return lmdb.open(str(path), subdir=True, map_size=16 * 1024 * 1024)


def test_build_family_v6_writes_format2(tmp_path):
    """build_family("v6") 出格式 2:两列段轴 + 24 B 稀疏索引(带哨兵),
    无 bitmap.u8;表可加载,width = 16,成员与区间真值一致。"""
    root = tmp_path / "segdata"
    root.mkdir()
    da = root / "asrc.lmdb.1"
    da.mkdir()
    db = root / "bsrc.lmdb.1"
    db.mkdir()
    env = _make_env(da)
    for net in ("2001:db8::/32", "::1/128", "8000::/1"):  # 末条 = 整尾段
        _put(env, *_v6_new_cidr(net))
    env.close()
    env = _make_env(db)
    for net in ("2620:0:0::/48",):
        _put(env, *_v6_new_cidr(net))
    env.close()
    specs = [
        st.SourceSpec(name="asrc", epoch_dir=da, epoch_label="1", disjoint=True,
                      category=None, is_threat=False, is_private=False),
        st.SourceSpec(name="bsrc", epoch_dir=db, epoch_label="1", disjoint=False,
                      category="geo_asn", is_threat=False, is_private=False),
    ]
    meta = st.build_family("v6", root, sources=specs)
    target = Path(meta.get("dir", root / "segtable.v6.1"))
    if not target.exists():  # meta 不带 dir 时按 base 命名找
        cand = sorted(root.glob("segtable.v6.*"))
        target = cand[-1]
    assert meta["format"] == st.FORMAT
    assert meta["family"] == "v6"
    assert meta["axis_format"] == "hi-lo-u64"
    for n in ("starts.hi.u64", "starts.lo.u64", "sparse.idx",
              "enrich.u8", "members.u16", "tseg.u32", "toff.u32",
              "sbloom.bin"):
        assert (target / n).exists(), n
    assert not (target / "bitmap.u8").exists()
    # sparse.idx 尾项哨兵 = nseg
    raw = (target / "sparse.idx").read_bytes()
    assert len(raw) % 24 == 0
    last = struct.unpack("<QQII", raw[-24:])
    assert last[2] == meta["nseg"] and last[3] == 0
    t = st.SegTable("v6", meta, target)
    try:
        assert t.width == 16
        # 成员对拍:全部 CIDR 起点/终点 ±1 + 整尾,与区间真值一致
        cidrs = [("asrc", "2001:db8::/32"), ("asrc", "::1/128"),
                 ("asrc", "8000::/1"), ("bsrc", "2620:0:0::/48")]
        truth = [(n, int(ipaddress.ip_network(c).network_address),
                  int(ipaddress.ip_network(c).broadcast_address))
                 for n, c in cidrs]
        probes: set[int] = {FULL}
        for _, s, e in truth:
            probes |= {max(0, a) for a in (s - 1, s, s + 1, e - 1, e)}
        for a in sorted(probes):
            want = {n for n, s, e in truth if s <= a <= e}
            assert set(t.members(a)) == want, hex(a)
        assert t.members(int(ipaddress.ip_address("::2"))) == []
    finally:
        t.close()


def test_build_family_v6_dense_only_bucket_survives(tmp_path):
    """密集源独占的桶:稀疏事件流全滤空(change 为空)时建表不崩。

    OCR-2308-1:`del counts` 曾写在 `if len(change)` 块外,块没跑过时
    counts 未绑定 → UnboundLocalError。钉法 = 密集源(rir_abuse)与稀疏
    源的记录落进不同桶(bits=8 → 桶号 = hi >> 56),密集独占桶的
    change 为空,旧代码在此必红。"""
    root = tmp_path / "segdata"
    root.mkdir()
    da = root / "dense.lmdb.1"
    da.mkdir()
    db = root / "sparse.lmdb.1"
    db.mkdir()
    env = _make_env(da)
    # 8000::/1 → hi 顶字节 0x80 → 桶 0x80;只此一条,桶内全是密集源
    _put(env, *_v6_new_cidr("8000::/1"))
    env.close()
    env = _make_env(db)
    # 2001:db8::/32 → 桶 0x20,与密集桶分离
    _put(env, *_v6_new_cidr("2001:db8::/32"))
    env.close()
    specs = [
        st.SourceSpec(name="rir_abuse", epoch_dir=da, epoch_label="1",
                      disjoint=True, category=None, is_threat=False,
                      is_private=False),
        st.SourceSpec(name="bsrc", epoch_dir=db, epoch_label="1",
                      disjoint=False, category="geo_asn", is_threat=False,
                      is_private=False),
    ]
    meta = st.build_family("v6", root, sources=specs)
    target = Path(meta.get("dir", root / "segtable.v6.1"))
    if not target.exists():
        target = sorted(root.glob("segtable.v6.*"))[-1]
    t = st.SegTable("v6", meta, target)
    try:
        assert t.width == 16
        # 密集桶成员走位图:8000::/1 盖到整尾
        assert t.members(int(ipaddress.ip_address("8000::2"))) == ["rir_abuse"]
        assert t.members(int(ipaddress.ip_address("2001:db8::1"))) == ["bsrc"]
        assert t.members(int(ipaddress.ip_address("2001:db9::1"))) == []
    finally:
        t.close()


# --------------------------------------- v6 写侧 R8/R9 密集口径(#2308 r1)----

def _v6_dense_specs(root, dense=("dbip_city", "rir_org"),
                    sparse=("bsrc",), sparse_extra=None):
    """三源夹具:两个封闭名单内(密集)+ 一个名单外(稀疏),各一条 v6 记录;
    sparse_extra 给稀疏源追加一条记录(如 8000::1/128 钉同桶密集+稀疏混合)。"""
    specs = []
    for name in dense + sparse:
        d = root / f"{name}.lmdb.1"
        d.mkdir(parents=True)
        env = _make_env(d)
        net = "8000::/1" if name in dense else "2001:db8::/32"
        _put(env, *_v6_new_cidr(net))
        if name in sparse and sparse_extra:
            _put(env, *_v6_new_cidr(sparse_extra))
        env.close()
        specs.append(st.SourceSpec(
            name=name, epoch_dir=d, epoch_label="1",
            disjoint=False, category=None, is_threat=False, is_private=False))
    return specs


def test_v6_dense_over_limit_falls_back_with_rule(tmp_path, monkeypatch):
    """v6 写侧同走 R8/R9:密集位宽超 TUNING["max_dense"] → 整体回退全
    稀疏,meta 写 dense_rule / fallback / fallback_reason;成员与区间
    真值零差异(回退不丢成员)。先红:旧 v6 写侧既不回退也不写键。"""
    monkeypatch.setitem(st.TUNING, "max_dense", 1)
    root = tmp_path / "segdata"
    root.mkdir()
    specs = _v6_dense_specs(root)
    meta = st.build_family("v6", root, sources=specs)
    target = Path(meta.get("dir", root / "segtable.v6.1"))
    if not target.exists():
        target = sorted(root.glob("segtable.v6.*"))[-1]
    assert meta["dense_rule"] == "name-list"
    assert meta["fallback"] is True
    assert meta["fallback_reason"].startswith("dense width exceeds")
    assert meta["dense_names"] == []
    assert meta["nb_dense"] == 0
    assert (target / "enrich.u8").stat().st_size == 0
    t = st.SegTable("v6", meta, target)
    truth = [("dbip_city", int(ipaddress.ip_network("8000::/1").network_address),
              int(ipaddress.ip_network("8000::/1").broadcast_address)),
             ("rir_org", int(ipaddress.ip_network("8000::/1").network_address),
              int(ipaddress.ip_network("8000::/1").broadcast_address)),
             ("bsrc", int(ipaddress.ip_network("2001:db8::/32").network_address),
              int(ipaddress.ip_network("2001:db8::/32").broadcast_address))]
    probes = [int(ipaddress.ip_address(a)) for a in
              ("::1", "8000::2", "7fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
               "2001:db8::1", "2001:db9::1")]
    try:
        for a in probes:
            want = {n for n, s, e in truth if s <= a <= e}
            assert set(t.members(a)) == want, hex(a)
    finally:
        t.close()


def test_v6_dense_at_limit_does_not_fall_back(tmp_path, monkeypatch):
    """边界钉子:len(dense_idx) == max_dense 不回退(>)不(≥);
    meta 不写 fallback 键;同桶密集+稀疏混合走真写侧,成员级断言。"""
    monkeypatch.setitem(st.TUNING, "max_dense", 2)
    root = tmp_path / "segdata"
    root.mkdir()
    specs = _v6_dense_specs(root, sparse_extra="8000::1/128")
    meta = st.build_family("v6", root, sources=specs)
    assert "fallback" not in meta
    assert meta["dense_names"] == ["dbip_city", "rir_org"]
    assert meta["nb_dense"] == 1
    target = Path(meta.get("dir", root / "segtable.v6.1"))
    if not target.exists():
        target = sorted(root.glob("segtable.v6.*"))[-1]
    t = st.SegTable("v6", meta, target)
    try:
        probe = int(ipaddress.ip_address("8000::1"))
        assert set(t.members(probe)) == {"dbip_city", "rir_org", "bsrc"}
        assert set(t.members(int(ipaddress.ip_address("8000::2")))) == {
            "dbip_city", "rir_org"}
    finally:
        t.close()
