"""段表成员面格式 3 读侧(T38,#2221 / #2322):等价、写侧接线、
计数器、高格式拒载与降级、保温清单。

布局出处:design-members-compress.md §3 表 F(写侧 = T37 的
_memberface);读法 = §6;降级口径 = §7。目录手造做法与
test_segtable_format2 同款(小样不碰建表写侧的测试直改其 helper 产物:
原地转码 + 改 meta,同 R6 转码路径)。基准读数见工作日志
work-log-2221-T38.md(转码前缀,不在单测里跑)。
"""

from __future__ import annotations

import json
import random

import numpy as np
import pytest

from ipdb import _memberface
from ipdb import _segtable as st

from tests.lookup.test_segtable_format2 import (
    _BUILT_BLOCKS,
    _brute_members,
    _build_small_table,
    _make_specs,
    _write_format2_dir,
)

# 三源:一个密集 + 两个稀疏(覆盖富化位图行 ∪ 成员面的并集语义)
_NAMES = ("abuseipdb", "blocklist_de", "danmeuk_tor")
_DENSE = ("danmeuk_tor",)
_INTERVALS = [
    ("abuseipdb", 9 * 2**24, 9 * 2**24 + 2**12 - 1),
    ("blocklist_de", 5 * 2**24, 5 * 2**24 + 2**8 - 1),
    ("danmeuk_tor", 9 * 2**24, 9 * 2**24 + 2**16 - 1),
    ("blocklist_de", 2**30, 2**30 + 2**20 - 1),
]


def _to_format3_inplace(d) -> dict:
    """格式 2 目录原地转成格式 3(R6 转码路径):四件 face 落盘 +
    meta 改格式号补 n_rows / n_face_pages / member_face_bytes。"""
    meta = json.loads((d / "meta.json").read_text())
    face = _memberface.transcode(d, d)
    meta["format"] = 3
    meta["n_rows"] = face["n_rows"]
    meta["n_face_pages"] = face["n_pages"]
    meta["member_face_bytes"] = face["bytes"]
    (d / "meta.json").write_text(json.dumps(meta, ensure_ascii=False) + "\n")
    return meta


def _meta_of(d):
    return json.loads((d / "meta.json").read_text())


def _seg_pair(tmp_path):
    """同一份间隔清单的格式 2 / 格式 3 两目录(+ meta),回
    (SegTable f2, SegTable f3, meta_f3, 目录)。"""
    d2 = tmp_path / "f2"
    d3 = tmp_path / "f3"
    _write_format2_dir(d2, _NAMES, _DENSE, _INTERVALS)
    _write_format2_dir(d3, _NAMES, _DENSE, _INTERVALS)
    meta3 = _to_format3_inplace(d3)
    t2 = st.SegTable("v4", _meta_of(d2), d2)
    t3 = st.SegTable("v4", dict(meta3), d3)
    return t2, t3, meta3, d3


def _probe_addrs():
    """探针地址:每条间隔的起 / 终 / 终+1 / 终+2(末两个多为未命中)
    + 固定种子随机 300 个 u32。"""
    rng = random.Random(2221)
    out: list[int] = []
    for _, s, e in _INTERVALS:
        out += [s, s + 1, e, e + 1, e + 2]
    out += [rng.randrange(2**32) for _ in range(300)]
    return out


def test_default_build_is_format3(tmp_path):
    """T40:缺省建表 = 格式 3(FORMAT = 3;CLI 没有 --format 旗子,
    缺省即生效,任务书 §3 第 1 条)。digest 名单跟登记处走。"""
    root = tmp_path / "seg"
    target, meta = _build_small_table(root)
    assert st.FORMAT == 3
    assert meta["format"] == 3
    assert meta["content_digest"] == st._seg_content_digest(target, st._FORMAT3_FILES)
    t = st.SegTable("v4", meta, target)
    try:
        assert t.format == 3
    finally:
        t.close()


def test_format2_table_readable_when_default_is_3(tmp_path):
    """T40:FORMAT = 3 缺省下格式 2 旧表仍可读(读侧解耦,
    _FORMATS_READ 字面 (2, 3);R3:格式 2 读路径 T41 才删),
    成员查询与格式 3 表逐段相同;needs_rebuild 对格式 2 表为真
    (升级判据 = != FORMAT,T40 起格式 2 表要排一次重建升级)、
    对缺省建的格式 3 表为假。"""
    import lmdb

    from ipdb._sources import _lmdb

    root3 = tmp_path / "r3"
    d3, meta3 = _build_small_table(root3)
    t3 = st.SegTable("v4", meta3, d3)

    # 同规格显式 face_format=2 建一张(build_family 没有 face_format
    # 参数,写侧低层入口直调,与 test_build_format2_face3_write_side 同搭法)
    root2 = tmp_path / "r2"
    for name, blocks in _BUILT_BLOCKS.items():
        d = root2 / f"{name}.lmdb.1"
        d.mkdir(parents=True)
        env = lmdb.open(str(d), map_size=1 << 20, subdir=True)
        with env.begin(write=True) as txn:
            for s, e in blocks:
                plen = 32 - ((e - s + 1).bit_length() - 1)
                txn.put(s.to_bytes(4, "big") + bytes([plen]), b"")
        env.close()
    specs = _make_specs(root2)
    tmp_dir = root2 / "segtable.v4.buckets-tmp"
    tmp_dir.mkdir()
    bstats = st._write_buckets(specs, tmp_dir)
    d2 = root2 / "segtable.v4.1"
    d2.mkdir()
    meta2 = st._build_format2("v4", d2, specs, tmp_dir,
                              written_buckets=bstats["buckets"], face_format=2)
    _lmdb._write_staged(_lmdb.ptr_path(st.table_base("v4", root2)), "1")
    assert meta2["format"] == 2
    t2 = st.SegTable("v4", meta2, d2)
    try:
        for a in _probe_addrs():
            assert t2.members(a) == t3.members(a), f"addr {a}"
    finally:
        t2.close()
        t3.close()
    assert st.needs_rebuild("v4", root2) is True
    assert st.needs_rebuild("v4", root3) is False


def test_format3_members_equivalent_to_format2(tmp_path):
    """判据 ①:格式 2 vs 格式 3 每个有成员段 members 逐段相同,抽样
    未命中段为空,并与暴力真值一致(富化位图行 ∪ 成员面)。"""
    t2, t3, _meta3, _d3 = _seg_pair(tmp_path)
    for a in _probe_addrs():
        got2 = t2.members(a)
        got3 = t3.members(a)
        assert got3 == got2, f"addr {a}: {got3} != {got2}"
        assert got3 == _brute_members(_NAMES, _INTERVALS, a)


def test_format3_verify_against_member_arrays(tmp_path):
    """T37 自检:转码产物对格式 2 成员三件 mismatch == 0(等价性的
    字节级一翼)。"""
    _t2, _t3, _meta3, d3 = _seg_pair(tmp_path)
    tseg = np.fromfile(d3 / "tseg.u32", dtype="<u4")
    toff = np.fromfile(d3 / "toff.u32", dtype="<u4")
    members = np.fromfile(d3 / "members.u16", dtype="<u2")
    res = _memberface.verify(d3, tseg, toff, members)
    assert res["mismatch"] == 0
    assert res["n_members"] == int((d3 / "members.u16").stat().st_size / 2)


def test_build_format2_face3_write_side(tmp_path):
    """写侧接线:st._build_format2(face_format=3) 落 4 个 face 文件,
    meta format=3 带 n_rows / n_face_pages / member_face_bytes;同规格
    同规格显式 face_format=2 表(T40 后缺省是 3,对照臂必须写明)
    读侧逐点等价。"""
    from ipdb._segtable import SourceSpec

    root = tmp_path / "seg"
    for name, blocks in _BUILT_BLOCKS.items():
        d = root / f"{name}.lmdb.1"
        d.mkdir(parents=True)
        import lmdb

        env = lmdb.open(str(d), map_size=1 << 20, subdir=True)
        with env.begin(write=True) as txn:
            for s, e in blocks:
                plen = 32 - ((e - s + 1).bit_length() - 1)
                txn.put(s.to_bytes(4, "big") + bytes([plen]), b"")
        env.close()
    specs = _make_specs(root)
    tmp_dir = root / "segtable.v4.buckets-tmp"
    tmp_dir.mkdir()
    bstats = st._write_buckets(specs, tmp_dir)
    meta = st._build_format2("v4", root / "t3", specs, tmp_dir,
                             written_buckets=bstats["buckets"], face_format=3)
    assert meta["format"] == 3
    assert meta["n_rows"] >= 1 and meta["n_face_pages"] >= 1
    assert set(meta["member_face_bytes"]) == set(st._FORMAT3_FACE_FILES)
    for n in st._FORMAT3_FACE_FILES:
        assert (root / "t3" / n).stat().st_size == meta["member_face_bytes"][n]
    t3 = st.SegTable("v4", meta, root / "t3")
    # 对照:同规格格式 2(缺省已是 3,对照臂显式写 face_format=2)
    meta2 = st._build_format2("v4", root / "t2", specs, tmp_dir,
                              written_buckets=bstats["buckets"], face_format=2)
    assert meta2["format"] == 2
    t2 = st.SegTable("v4", meta2, root / "t2")
    rng = random.Random(2221)
    for _ in range(300):
        a = rng.randrange(2**32)
        assert t3.members(a) == t2.members(a)


def test_build_format2_bad_face_format_rejected(tmp_path):
    """face_format ∉ {2, 3} → ValueError(写侧不猜布局)。"""
    from ipdb._segtable import SourceSpec

    specs = [SourceSpec(name="dbip_city", epoch_dir=tmp_path / "no.lmdb.1",
                        epoch_label="1", disjoint=False, category=None,
                        is_threat=True, is_private=False)]
    with pytest.raises(ValueError, match="face_format"):
        st._build_format2("v4", tmp_path / "t", specs, tmp_path, face_format=4)


def test_build_format2_v6_face3_write_and_read(tmp_path):
    """v6 格式 3(T38 一审合并裁决:所有家族同一格式参数建表与读取):
    写侧落 face 四件 + meta format=3;读侧 SegTable("v6") 与同规格
    格式 2 表逐点等价。"""
    from tests.lookup.test_segtable_format2_v6 import (
        _make_env,
        _put,
        _v6_new_cidr,
    )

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
    _put(env, *_v6_new_cidr("2620:0:0::/48"))
    env.close()
    specs = [
        st.SourceSpec(name="asrc", epoch_dir=da, epoch_label="1", disjoint=True,
                      category=None, is_threat=False, is_private=False),
        st.SourceSpec(name="bsrc", epoch_dir=db, epoch_label="1", disjoint=False,
                      category=None, is_threat=False, is_private=False),
    ]
    tmp_dir = root / "buckets"
    tmp_dir.mkdir()
    bstats = st._write_buckets(specs, tmp_dir, 16)
    meta3 = st._build_format2("v6", root / "t3", specs, tmp_dir,
                              written_buckets=bstats["buckets"], face_format=3)
    assert meta3["format"] == 3
    assert meta3["n_rows"] >= 1
    for n in st._FORMAT3_FACE_FILES:
        assert (root / "t3" / n).stat().st_size == meta3["member_face_bytes"][n]
    t3 = st.SegTable("v6", meta3, root / "t3")
    # 对照臂显式 face_format=2(缺省已是 3,否则成 3 比 3 恒等式)
    meta2 = st._build_format2("v6", root / "t2", specs, tmp_dir,
                              written_buckets=bstats["buckets"], face_format=2)
    assert meta2["format"] == 2
    t2 = st.SegTable("v6", meta2, root / "t2")
    rng = random.Random(2221)
    for _ in range(200):
        a = rng.randrange(2 ** 128)
        assert t3.members(a) == t2.members(a)


def test_row_pages_counter_and_member_table_untouched(tmp_path):
    """判据 ② 的计数器翼:格式 3 每次成员面定位 row_pages +1(命中或
    未命中),member_pages 恒 0(不碰成员表)。"""
    t2, t3, _meta3, _d3 = _seg_pair(tmp_path)
    a_hit = _INTERVALS[0][1]          # abuseipdb + danmeuk_tor 段
    a_miss = _INTERVALS[0][2] + 5    # 紧邻之后的空段
    _ = t3.members(a_hit)
    assert t3.row_pages_read() == 1
    assert t3.member_pages_read() == 0
    _ = t3.members(a_miss)
    assert t3.row_pages_read() == 2
    # 格式 2 对照口径:真读成员表 +1
    _ = t2.members(a_hit)
    _ = t2.members(a_miss)
    assert t2.member_pages_read() == 1


def test_format3_does_not_trigger_rebuild(tmp_path):
    """needs_rebuild:格式 3 == FORMAT → False(不触发重建);
    变异「分派漏 3」的钉子。"""
    from ipdb._sources import _lmdb

    d3 = tmp_path / "segtable.v4.1"
    _write_format2_dir(d3, _NAMES, _DENSE, _INTERVALS)
    _to_format3_inplace(d3)
    _lmdb._write_staged(_lmdb.ptr_path(st.table_base("v4", tmp_path)), "1")
    assert st.needs_rebuild("v4", tmp_path) is False


def test_reader_rejects_format_above_known(tmp_path):
    """判据 ③ 机制翼:meta.format 高于 _FORMATS_READ → ValueError,
    调用方按族降级(设计稿 §7;各调用方的 except 接线见
    test_segtable_lookup 的降级组,工作日志有 7 调用点核对表)。"""
    d3 = tmp_path / "f4"
    _write_format2_dir(d3, _NAMES, _DENSE, _INTERVALS)
    meta = _meta_of(d3)
    meta["format"] = 4
    with pytest.raises(ValueError, match="not supported"):
        st.SegTable("v4", dict(meta), d3)


def test_load_dispatches_format3(tmp_path, monkeypatch):
    """load() 按 meta.format 分派 2/3:格式 3 目录经 load 回 SegTable
    且读数与格式 2 相同(format 4 → ValueError 冒泡,降级在调用方)。"""
    from ipdb import _paths
    from ipdb._sources import _lmdb

    d2 = tmp_path / "f2"
    d3 = tmp_path / "f3"
    _write_format2_dir(d2, _NAMES, _DENSE, _INTERVALS)
    _write_format2_dir(d3, _NAMES, _DENSE, _INTERVALS)
    _to_format3_inplace(d3)
    monkeypatch.setattr(_paths, "data_dir", lambda: tmp_path)
    monkeypatch.setattr(st, "segtable_enabled", lambda: True)
    monkeypatch.setattr(st, "table_base", lambda fam, root: tmp_path / "base")
    monkeypatch.setattr(_lmdb, "read_ptr", lambda base: 7)
    monkeypatch.setattr(_lmdb, "env_dir", lambda base, epoch: d3)
    t = st.load("v4", tmp_path)
    assert t is not None and t.format == 3
    a = _INTERVALS[0][1]
    t2 = st.SegTable("v4", _meta_of(d2), d2)
    assert t.members(a) == t2.members(a)
    monkeypatch.setattr(_lmdb, "env_dir", lambda base, epoch: d2)
    assert st.load("v4", tmp_path).members(a) == t.members(a)


def test_warm_format3_list(tmp_path, monkeypatch):
    """_warm.segtable_files 认格式 3:清单 = T39 登记处常量(一审
    P1-A:不各写一份;登记处不含 sbloom,T39 一审 P2-A 取代旧的
    Q3(a) 暂留保温口径)。"""
    from ipdb import _paths
    from ipdb import _warm
    from ipdb import _segtable
    from ipdb._sources import _lmdb

    monkeypatch.setenv("IP_RADAR_SEGTABLE", "1")
    monkeypatch.setattr(_paths, "data_dir", lambda: tmp_path)

    d3 = tmp_path / "segtable.v4.1"
    _write_format2_dir(d3, _NAMES, _DENSE, _INTERVALS)
    _to_format3_inplace(d3)
    # sbloom 在目录里(过渡期暂留,T41 删)但不进清单(登记处已不含它,
    # T39 一审 P2-A);清单跟登记处常量走
    assert (d3 / "sbloom.bin").exists()
    _lmdb._write_staged(_lmdb.ptr_path(st.table_base("v4", tmp_path)), "1")
    got = {p.name for p in _warm.segtable_files()}
    assert got == set(st._FORMAT3_FILES)


def test_warm_format2_list_unchanged(tmp_path, monkeypatch):
    """格式 2 保温清单照旧(四件,含 sbloom)——格式 3 接入不动它。"""
    from ipdb import _paths
    from ipdb import _warm
    from ipdb import _segtable
    from ipdb._sources import _lmdb

    monkeypatch.setenv("IP_RADAR_SEGTABLE", "1")
    monkeypatch.setattr(_paths, "data_dir", lambda: tmp_path)

    d2 = tmp_path / "segtable.v4.1"
    _write_format2_dir(d2, _NAMES, _DENSE, _INTERVALS)
    _lmdb._write_staged(_lmdb.ptr_path(st.table_base("v4", tmp_path)), "1")
    got = {p.name for p in _warm.segtable_files()}
    assert got == {"starts.u32", "sparse.idx", "enrich.u8", "sbloom.bin"}


def test_multipage_format3_matches_format2(tmp_path):
    """#2337 盲区堵口:段数超过一页(PAGE_SEGS = 1024)的格式 3 表,成员
    面跨页解码读侧与格式 2 逐地址等价(03:39 bench 全空的疑点之一就是
    经 SegTable 的多页路径)。合成夹具:稀疏单点区间把 axis 撑到 2600+
    段(3 页);密集源盖住前段并跨过第 1 页界(跨页稠密解码保留),
    第 2 页尾起留大片无成员段(第 3 页整页无行,r2 修 review-2337-harden
    P2:验「存在位图说无行」也跨页);探针钉每条间隔起/终两侧 + 三处
    页边界两侧 + 固定种子随机 200 个 + 无成员区三支(第 2 页一支、第 3
    页两支);fmt2 / fmt3 members 全量一致,随机子样再对暴力真值。"""
    base = 100 * 2**24
    ivs = [("abuseipdb", base + 3 * i, base + 3 * i) for i in range(1300)]
    ivs += [("blocklist_de", base + 3 * i + 1, base + 3 * i + 1)
            for i in range(0, 1300, 7)]
    # 密集源一整条(盖到段 ~1166,跨第 1 页界),之后到表尾都是无成员段
    ivs += [("danmeuk_tor", base - 500, base + 3 * 999 + 500)]
    d2, d3 = tmp_path / "f2", tmp_path / "f3"
    meta2 = _write_format2_dir(d2, _NAMES, _DENSE, ivs)
    _write_format2_dir(d3, _NAMES, _DENSE, ivs)
    meta3 = _to_format3_inplace(d3)
    assert meta2["nseg"] == meta3["nseg"] > 2 * 1024
    assert meta3["n_face_pages"] >= 3      # 夹具自证:真的多页
    t2 = st.SegTable("v4", meta2, d2)
    t3 = st.SegTable("v4", dict(meta3), d3)
    try:
        rng = random.Random(2337)
        probes: list[int] = []
        for i in range(1300):
            probes += [base + 3 * i - 1, base + 3 * i, base + 3 * i + 1]
        # 轴上第 1024 / 2048 / 2601 段两侧(页界)+ 夹具外的两侧
        axis = sorted({s for _, s, _ in ivs} | {e + 1 for _, _, e in ivs})
        probes += [axis[1023], axis[1024], axis[2047], axis[2048],
                   axis[2600], axis[2601], axis[0] - 1, axis[-1] + 1]
        # 无成员段三支(存在位图说无行的读路径):第 2 页一支、第 3 页两支
        probes += [axis[1500], axis[2200], axis[2500]]
        probes += [rng.randrange(base - 600, base + 4500) for _ in range(200)]
        for a in probes:
            assert t2.members(a) == t3.members(a), f"addr {a}"
        for a in rng.sample(probes, 100):
            assert t3.members(a) == _brute_members(_NAMES, ivs, a), f"addr {a}"
    finally:
        t2.close()
        t3.close()
def test_zero_byte_face_files_dense_family_load(tmp_path):
    """全密集族(n_tseg = 0)的格式 3 表能加载(review-T38-r1 P1-A
    P1-A):rows.bin 0 字节是合法文件,rows_len 按 0 校验;strec.bin 同况
    0 字节走 allow_empty(P3-E,与格式 2 的 test_zero_byte_member_files_load
    可加载语义对齐)。夹具同款:全密集格式 2 目录套转码。"""
    names = ["a_src", "b_src"]
    ivs = [("a_src", 100, 200), ("b_src", 150, 300)]
    d = tmp_path / "segtable.v4.1"
    meta = _write_format2_dir(d, names, names, ivs)  # 全部密集
    assert meta["n_tseg"] == 0 and meta["n_members"] == 0
    meta3 = _to_format3_inplace(d)
    assert (d / "rows.bin").stat().st_size == 0
    t = st.SegTable("v4", meta3, d)
    try:
        assert t.members(180) == ["a_src", "b_src"]
        assert t.members(120) == ["a_src"]
        assert t.members(400) == []
        # 三次查询后:P3-B(review-T38-r2)——全密集段也走成员面
        # (每查 row_pages +1,docstring「命中或未命中都 +1」),
        # 但永不碰成员表页
        assert t.row_pages_read() == 3
        assert t.member_pages_read() == 0
    finally:
        t.close()


def test_dense_only_format3_load_and_no_rebuild(tmp_path, monkeypatch):
    """全密集源表(全部源都在 DENSE_SOURCE_NAMES,n_tseg = 0)的格式 3
    读侧(review-T40-r1 P2-C / OCR-2336-1,T38 归属):write_member_face
    在 n = 0 时写 rows.bin 0 字节、rows.off 4 字节,load() 要成功、
    needs_rebuild 为 False、members() 回密集源集合——不得在 _rows is None
    上抛 TypeError(降级违约)。加载期防线见 r1 P1-A 的 rows_len 折 0。"""
    from ipdb import _paths
    from ipdb._sources import _lmdb

    names = ["a_src", "b_src"]
    ivs = [("a_src", 100, 200), ("b_src", 150, 300)]
    d = tmp_path / "segtable.v4.1"
    meta = _write_format2_dir(d, names, names, ivs)  # 全部密集
    assert meta["n_tseg"] == 0 and meta["n_members"] == 0
    meta3 = _to_format3_inplace(d)
    assert (d / "rows.bin").stat().st_size == 0
    assert (d / "rows.off").stat().st_size == 4
    monkeypatch.setattr(_paths, "data_dir", lambda: tmp_path)
    monkeypatch.setattr(st, "segtable_enabled", lambda: True)
    monkeypatch.setattr(st, "table_base", lambda fam, root: tmp_path / "base")
    monkeypatch.setattr(_lmdb, "read_ptr", lambda base: 7)
    monkeypatch.setattr(_lmdb, "env_dir", lambda base, epoch: d)
    t = st.load("v4", tmp_path)
    assert t is not None and t.format == 3
    try:
        assert st.needs_rebuild("v4", tmp_path) is False
        assert t.members(180) == ["a_src", "b_src"]
        assert t.members(120) == ["a_src"]
        assert t.members(400) == []
    finally:
        t.close()


def test_zero_byte_enrich_u8_rejected(tmp_path):
    """enrich.u8 恰 0 字节且 nb_dense > 0、nseg > 0(review-T38-r2 P2-A):
    allow_empty 折成 0 后仍要过同一条长度自检,加载期拒载(不挪到
    查询路径打栈日志)。nseg = 0 的合法 0 字节另见
    test_zero_byte_strec_loads / test_zero_byte_face_files_dense_family_load。"""
    for format3 in (False, True):
        d = tmp_path / ("f3" if format3 else "f2")
        meta = _write_format2_dir(d, _NAMES, _DENSE, _INTERVALS)
        assert meta["nseg"] > 0 and len(_DENSE) > 0
        if format3:
            meta = _to_format3_inplace(d)
        (d / "enrich.u8").write_bytes(b"")
        with pytest.raises(ValueError, match="enrich"):
            st.SegTable("v4", meta, d)


def test_zero_byte_strec_loads(tmp_path):
    """nseg = 0 时 strec.bin 0 字节(re review-T38-r1 P3-E):走
    allow_empty,与格式 2 的 0 字节可加载语义对齐,不炸 mmap。"""
    d = tmp_path / "segtable.v4.1"
    meta = _write_format2_dir(d, ["a_src"], ["a_src"], [])
    assert meta["nseg"] == 0
    meta3 = _to_format3_inplace(d)
    assert (d / "strec.bin").stat().st_size == 0
    t = st.SegTable("v4", meta3, d)
    try:
        assert t.members(12345) == []
    finally:
        t.close()


def test_sparse_every_mismatch_rejected(tmp_path):
    """sparse_every 闸(review-T38-r1 P2-A;任务书「合并顺序与归属」④):
    meta.sparse_every != 成员面页宽 1024 → ValueError 点名 sparse_every,
    不静默错位读位图。"""
    _t2, _t3, _meta3, d3 = _seg_pair(tmp_path)
    meta = _meta_of(d3)
    meta["sparse_every"] = 2048
    with pytest.raises(ValueError, match="sparse_every"):
        st.SegTable("v4", meta, d3)
