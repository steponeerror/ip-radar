"""段表 v6 读写侧(T41 起格式 3 唯一,#2221;父票 #2195 scale-1000):
真建表(build_family,缺省即格式 3)钉 128 位读面契约——稀疏索引
(hi, lo) 二元组定位、一页段轴、成员对拍(含四类边界与整尾段)、
``_warm`` 保温清单、写侧文件集(旧成员表三件与 sbloom 不再落盘)。
源库手造(做法与 test_segtable_v4 同款),不碰 ``backend/data``。
"""

from __future__ import annotations

import bisect
import ipaddress
import lmdb
import random
import struct
from pathlib import Path

import pytest

from ipdb import _segtable as st
from ipdb._sources import _lmdb

NAMES = ("asrc", "bsrc")
DENSE = ("asrc",)
FULL = (1 << 128) - 1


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


def _v6_build(root: Path, nets_by_src, dense_names) -> tuple[Path, dict, list]:
    """真建表:每源一组 CIDR → build_family("v6"),回 (目标目录, meta,
    区间真值 [(源名, start, end), …])。"""
    root.mkdir(parents=True, exist_ok=True)
    specs = []
    truth = []
    for name, nets in nets_by_src.items():
        if isinstance(nets, str):
            nets = [nets]
        d = root / f"{name}.lmdb.1"
        d.mkdir(parents=True)
        env = _make_env(d)
        for net in nets:
            _put(env, *_v6_new_cidr(net))
            n = ipaddress.ip_network(net)
            truth.append((name, int(n.network_address),
                          int(n.broadcast_address)))
        env.close()
        specs.append(st.SourceSpec(
            name=name, epoch_dir=d, epoch_label="1",
            disjoint=name in dense_names, category=None,
            is_threat=False, is_private=False))
    meta = st.build_family("v6", root, sources=specs)
    target = Path(meta.get("dir", root / "segtable.v6.1"))
    if not target.exists():  # meta 不带 dir 时按 base 命名找
        target = sorted(root.glob("segtable.v6.*"))[-1]
    return target, meta, truth


def _boundary_nets():
    """四类边界(任务书 §4.4,CIDR 对齐):hi 变 lo 同、lo 变 hi 同、
    起终 hi 都变、整尾段。"""
    return [
        ("bsrc", "5::/64"),     # 起终 hi 不同、段内 lo 同
        ("bsrc", "6::/120"),    # lo 变、hi 同
        ("asrc", "6::/16"),     # 起点与终点的 hi 都变
        ("asrc", "8000::/1"),   # 整尾段(终点 = 2^128−1,盖到轴尾)
    ]


def _expected_v6_axis(truth, bucket_bits):
    """预期段轴(写侧口径,同 v4 的 _expected_axis):每条区间按桶界
    裁片,轴点 = 片起点 ∪ 片终点+1(非桶界且 < 2^128)∪ 桶尾补点。"""
    shift = 128 - bucket_bits
    span = 1 << shift
    mask = span - 1
    pieces = []
    for _, s, e in truth:
        b0, b1 = s >> shift, e >> shift
        for b in range(b0, b1 + 1):
            pieces.append((max(s, b << shift), min(e, (b << shift) + mask)))
    pts = {pst for pst, _ in pieces}
    piece_starts = {pst for pst, _ in pieces}
    for pst, pen in pieces:
        nxt = pen + 1
        if nxt >= 1 << 128:
            continue
        if nxt & mask == 0:
            if nxt not in piece_starts:  # 桶尾伪边界:下一桶无片以此开头才补
                pts.add(nxt)
        else:
            pts.add(nxt)
    return sorted(pts)


def _brute(truth, a: int) -> set[str]:
    return {n for n, s, e in truth if s <= a <= e}


def test_v6_locate_reads_one_axis_page_per_probe(tmp_path):
    """定位每探针只进一页段轴(hi + lo 两个视图各一页,计一次);跨桶
    记录的页选择必须走 (hi, lo) 二元组,不能只比 hi。"""
    nets = _boundary_nets() + [("bsrc", "6::/127")]  # 同页 hi 同 lo 异,钓「只比 hi」
    target, meta, truth = _v6_build(tmp_path / "seg", dict(nets), DENSE)
    t = st.SegTable("v6", meta, target)
    axis = _expected_v6_axis(truth, meta["bucket_bits"])

    def segno(a: int) -> int:
        return bisect.bisect_right(axis, a) - 1

    try:
        rng = random.Random(2217)
        probes = [a for _, s, e in truth for a in (s, e)]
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
    target, meta, truth = _v6_build(tmp_path / "seg", dict(_boundary_nets()),
                                    DENSE)
    t = st.SegTable("v6", meta, target)
    try:
        rng = random.Random(2218)
        probes: set[int] = set()
        for _, s, e in truth:
            for a in (s - 1, s, s + 1, e - 1, e, min(e + 1, FULL)):
                if 0 <= a <= FULL:
                    probes.add(a)
        while len(probes) < 100_000:
            probes.add(rng.getrandbits(128))
        for a in sorted(probes):
            assert set(t.members(a)) == _brute(truth, a), hex(a)
    finally:
        t.close()


def test_v6_full_tail_record_reaches_axis_end(tmp_path):
    """F1:终点 = 2^128−1 的整尾段盖到轴尾——轴尾地址命中该源,
    首段之前返回空。"""
    target, meta, _truth = _v6_build(
        tmp_path / "seg", {"asrc": ["8000::/1"], "bsrc": []}, DENSE)
    t = st.SegTable("v6", meta, target)
    try:
        assert t.members(0) == []
        assert t.members(int(ipaddress.ip_address("8000::1"))) == ["asrc"]
        assert t.members(FULL) == ["asrc"]
        with pytest.raises(ValueError):
            t.members(FULL + 1)  # 越界 128 位拒
    finally:
        t.close()


def test_v6_segidx_left_right_ranks_match_brute():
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


def test_warm_lists_v6_registry_files(tmp_path, monkeypatch):
    """``_warm.segtable_files`` 对 v6 列 T39 登记处 ``_FORMAT3_FILES_V6``
    (含 starts.hi/lo + sparse.idx + enrich.u8 + 成员面三件),不含
    bitmap.u8 / sbloom.bin(T41 删旧四件)。"""
    from ipdb import _paths, _warm

    monkeypatch.setenv("IP_RADAR_SEGTABLE", "1")
    monkeypatch.setattr(_paths, "data_dir", lambda: tmp_path)
    target, meta, _truth = _v6_build(
        tmp_path, {"asrc": ["::/128"], "bsrc": []}, DENSE)
    _lmdb._write_staged(_lmdb.ptr_path(st.table_base("v6", tmp_path)), "1")
    files = sorted(p.name for p in _warm.segtable_files())
    assert files == sorted(st._FORMAT3_FILES_V6)
    assert "bitmap.u8" not in files and "sbloom.bin" not in files


# ------------------------------------------------------- build_family v6 ----

def test_build_family_v6_writes_member_face(tmp_path):
    """build_family("v6") 出格式 3(T41 终态):两列段轴 + 24 B 稀疏索引
    (带哨兵),成员面三件落盘、旧成员表三件与 sbloom / bitmap 不落;
    表可加载,width = 16,成员与区间真值一致。"""
    root = tmp_path / "segdata"
    nets = {"asrc": ["2001:db8::/32", "::1/128", "8000::/1"],  # 末条 = 整尾段
            "bsrc": ["2620:0:0::/48"]}
    target, meta, truth = _v6_build(root, nets, DENSE)
    assert meta["format"] == st.FORMAT
    assert meta["family"] == "v6"
    assert meta["axis_format"] == "hi-lo-u64"
    names = sorted(p.name for p in target.iterdir())
    assert names == sorted((*st._FORMAT3_FILES_V6, "meta.json"))
    assert not any(n in names for n in
                   ("members.u16", "tseg.u32", "toff.u32", "sbloom.bin",
                    "bitmap.u8"))
    for k in ("n_rows", "n_face_pages", "member_face_bytes"):
        assert k in meta
    # sparse.idx 尾项哨兵 = nseg
    raw = (target / "sparse.idx").read_bytes()
    assert len(raw) % 24 == 0
    last = struct.unpack("<QQII", raw[-24:])
    assert last[2] == meta["nseg"] and last[3] == 0
    t = st.SegTable("v6", meta, target)
    try:
        assert t.width == 16
        # 成员对拍:全部 CIDR 起点/终点 ±1 + 整尾,与区间真值一致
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
    target, meta, _truth = _v6_build(
        root, {"rir_abuse": ["8000::/1"], "bsrc": ["2001:db8::/32"]},
        ("rir_abuse",))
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
    nets = (("dbip_city", "8000::/1"), ("rir_org", "8000::/1"),
            ("bsrc", "2001:db8::/32"))
    truth = [(n, int(ipaddress.ip_network(c).network_address),
              int(ipaddress.ip_network(c).broadcast_address)) for n, c in nets]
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
