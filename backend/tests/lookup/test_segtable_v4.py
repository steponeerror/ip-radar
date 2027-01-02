"""段表 v4 读写侧(#2221,父票 #2195 scale-1000;T41 起格式 3 唯一):
真建表(build_family,缺省即格式 3)钉「稀疏索引 → 一页段轴 → 富化
位图行 ∪ 成员面」的读面契约与写侧文件集;旧格式(缺键 = 1 / meta 字面
2)拒载 + needs_rebuild 排重建一条;``_warm`` 保温清单、
``query_skip_names`` 接线语义各一条。源库手造(做法与
test_segtable_lookup.seg_env 同款),不碰 ``backend/data``。
"""

from __future__ import annotations

import bisect
import ipaddress
import json
import random
from pathlib import Path

import lmdb
import pytest

from ipdb import _registry
from ipdb import _segtable as st
from ipdb._sources import _lmdb

# 与 test_segtable_lookup.py 同三源:两个威胁类 + 一个资产类
SOURCES = ("abuseipdb", "blocklist_de", "danmeuk_tor")

V4_RECORDS = {
    "abuseipdb": [
        ("9.9.9.9", [{"classification_type": "abuse-reports",
                      "verdict": "malicious", "reliability": 0.9,
                      "first_seen": "2026-03-01", "last_seen": "2026-03-02"}]),
        ("5.6.7.8", [{"classification_type": "abuse-reports",
                      "verdict": "malicious", "reliability": 0.9,
                      "first_seen": "2026-04-01"}]),
    ],
    "blocklist_de": [
        ("9.9.9.9", [{"classification_type": "blacklist",
                      "verdict": "malicious", "reliability": 0.8,
                      "first_seen": "2026-01-01", "last_seen": "2026-05-06"}]),
    ],
    "danmeuk_tor": [
        ("9.9.9.9", [{"classification_type": "tor",
                      "verdict": "suspicious", "reliability": 0.7,
                      "first_seen": "2025-01-01"}]),
    ],
}


def _brute_members(names, intervals, a: int) -> list[str]:
    """暴力真值:任一区间含 a 的源,按 names 顺序。"""
    return [n for si, n in enumerate(names)
            if any(nm == n and s <= a <= e for nm, s, e in intervals)]


def _write_source_lmdb(d: Path, blocks) -> None:
    """单源 LMDB:每条 (start, end) CIDR 对齐区间一个 start+前缀长键。"""
    d.mkdir(parents=True)
    env = lmdb.open(str(d), map_size=1 << 20, subdir=True)
    with env.begin(write=True) as txn:
        for s, e in blocks:
            plen = 32 - ((e - s + 1).bit_length() - 1)
            txn.put(s.to_bytes(4, "big") + bytes([plen]), b"")
    env.close()


def _build_table(root: Path, names, blocks_by_src, dense) -> tuple[Path, dict]:
    """真建表:手造源 LMDB → build_family(缺省格式 3),回 (目标目录, meta)。"""
    for name in names:
        _write_source_lmdb(root / f"{name}.lmdb.1", blocks_by_src.get(name, []))
    from ipdb._segtable import SourceSpec

    specs = [
        SourceSpec(name=n, epoch_dir=root / f"{n}.lmdb.1", epoch_label="1",
                   disjoint=False, category=None, is_threat=True,
                   is_private=False)
        for n in names
    ]
    meta = st.build_family("v4", root, sources=specs)
    epoch = int(_lmdb.read_ptr(st.table_base("v4", root)))
    return st.table_base("v4", root).parent / f"segtable.v4.{epoch}", meta


# ---------------------------------------------------------------- 读侧夹具

NAMES = ("dbip_city", "firehol", "thespeedx", "unused_src")
DENSE = ("dbip_city",)


def _big_blocks():
    """跨多页段轴的 CIDR 对齐区间集:一个稀疏源铺 1200 个 /23 小块
    (~2400 轴点,3 页),密集源 ``dbip_city`` 大段盖住前半(含只有密集
    的段)+ 一段与稀疏重叠(密集 + 稀疏同段),尾部留无成员的段。"""
    blocks = {
        "dbip_city": [(2**20, 2**21 - 1), (2**21 + 1024, 2**21 + 2047)],
        "firehol": [],
        "thespeedx": [(2**21 + 1024 + i * 1024,
                       2**21 + 1024 + i * 1024 + 511) for i in range(1200)],
        "unused_src": [],
    }
    intervals = []
    for n, blks in blocks.items():
        for s, e in blks:
            intervals.append((n, s, e))
    return blocks, intervals


@pytest.fixture
def big_table(tmp_path) -> tuple[st.SegTable, list]:
    root = tmp_path / "seg"
    blocks, intervals = _big_blocks()
    target, meta = _build_table(root, NAMES, blocks, DENSE)
    t = st.SegTable("v4", meta, target)
    yield t, intervals
    t.close()


def test_locate_reads_exactly_one_axis_page(big_table):
    """每个探针地址的段号 == 暴力算法(最后一个起点 ≤ 地址);每调一次
    ``_locate`` 恰进一页段轴;首段之前回 None 且不碰段轴。"""
    t, ivs = big_table
    starts = sorted({s for _, s, _ in ivs} | {e + 1 for _, _, e in ivs})
    assert t.nseg > 2 * 1024  # 夹具自证:确实跨多页
    before = t.axis_pages_read()
    assert t._locate(starts[0] - 1) is None
    assert t.axis_pages_read() == before  # 首段之前不读页
    for s in starts[::7]:  # 抽样:起点 / 起点−1 / 段中点
        for a in (s, s - 1, s + 400):
            brute = bisect.bisect_right(starts, a) - 1
            got = t._locate(a)
            want = None if brute < 0 else brute  # 首段之前 → None
            assert got == want, f"addr {a}: locate {got} != brute {brute}"
            if got is not None:  # 首段之前只看稀疏索引,不碰段轴
                assert t.axis_pages_read() - before == 1
                before = t.axis_pages_read()


def test_members_equals_brute_force(big_table):
    """全部段起终点的 ±1 与 10,000 个随机地址:members == 暴力真值;
    覆盖四种情形各至少一针(只密集 / 只稀疏 / 两者 / 都不)。"""
    t, ivs = big_table
    starts = sorted({s for _, s, _ in ivs} | {e + 1 for _, _, e in ivs})
    probes = {a for s in starts for a in (s - 1, s, s + 1)}
    rng = random.Random(2216)
    probes.update(rng.randrange(0, 1 << 32) for _ in range(10_000))
    seen = {"dense_only": 0, "sparse_only": 0, "both": 0, "none": 0}
    for a in probes:
        want = _brute_members(NAMES, ivs, a)
        got = t.members(a)
        assert got == want, f"addr {a}: {got} != {want}"
        dense_hit = any(nm == "dbip_city" and s <= a <= e for nm, s, e in ivs)
        sparse_hit = any(nm in ("firehol", "thespeedx") and s <= a <= e
                         for nm, s, e in ivs)
        key = ("both" if dense_hit and sparse_hit else
               "dense_only" if dense_hit else
               "sparse_only" if sparse_hit else "none")
        seen[key] += 1
    for k, n in seen.items():
        assert n > 0, f"coverage case {k!r} never exercised"


def test_old_format_table_rejected_and_needs_rebuild(tmp_path):
    """旧格式拒载(T41,R3,主会话裁决 2027-01-02):meta 缺 format 键
    (= 1)或字面 2 → SegTable ValueError、load() 冒泡不崩;
    needs_rebuild 对格式 1 / 2 旧表为真(排重建,查询重建完成前降级
    退回逐源直问)、对格式 3 表为假、无 ptr 为真。"""
    d = tmp_path / "f1"
    d.mkdir()
    (d / "meta.json").write_text(json.dumps(
        {"family": "v4", "names": ["a"], "epochs": ["1"], "nseg": 1, "nb": 1}))
    meta1 = json.loads((d / "meta.json").read_text())
    with pytest.raises(ValueError, match="not supported"):
        st.SegTable("v4", meta1, d)

    d2 = tmp_path / "f2"
    d2.mkdir()
    meta2 = dict(meta1, format=2)
    (d2 / "meta.json").write_text(json.dumps(meta2))
    with pytest.raises(ValueError, match="not supported"):
        st.SegTable("v4", dict(meta2), d2)

    root1 = tmp_path / "root1"
    root1.mkdir()
    (root1 / "segtable.v4.1").mkdir(parents=True)
    (root1 / "segtable.v4.1" / "meta.json").write_text(json.dumps(meta1))
    _lmdb._write_staged(_lmdb.ptr_path(st.table_base("v4", root1)), "1")
    assert st.needs_rebuild("v4", root1) is True
    root2 = tmp_path / "root2"
    root2.mkdir()
    (root2 / "segtable.v4.1").mkdir(parents=True)
    (root2 / "segtable.v4.1" / "meta.json").write_text(json.dumps(meta2))
    _lmdb._write_staged(_lmdb.ptr_path(st.table_base("v4", root2)), "1")
    # T40:格式 2 表不再是不需要重建的「现役格式」,升级判据 = != FORMAT
    assert st.needs_rebuild("v4", root2) is True
    assert meta2["format"] == 2

    target, _meta3 = _build_table(tmp_path / "root3", ("dbip_city",),
                                  {"dbip_city": [(2**16, 2**17 - 1)]}, ())
    _lmdb._write_staged(
        _lmdb.ptr_path(st.table_base("v4", tmp_path / "root3")), "1")
    assert st.needs_rebuild("v4", tmp_path / "root3") is False
    assert st.needs_rebuild("v4", tmp_path / "root-empty") is True


def test_warm_lists_registry_files(tmp_path, monkeypatch):
    """保温清单 = T39 登记处常量(一审 P1-A:不各写一份;T41 分版清单
    删,格式 1 / 2 旧目录按登记处名单 stat 缺件 warn skip)。"""
    from ipdb import _paths, _warm

    monkeypatch.setenv("IP_RADAR_SEGTABLE", "1")
    monkeypatch.setattr(_paths, "data_dir", lambda: tmp_path)
    target, _meta = _build_table(tmp_path, ("dbip_city",),
                                 {"dbip_city": [(2**16, 2**17 - 1)]}, ())
    _lmdb._write_staged(_lmdb.ptr_path(st.table_base("v4", tmp_path)), "1")
    files = sorted(p.name for p in _warm.segtable_files())
    assert files == sorted(st._FORMAT3_FILES)
    assert "sbloom.bin" not in files and "bitmap.u8" not in files


def test_query_skip_names_unchanged_semantics(tmp_path, monkeypatch):
    """表接上 query_skip_names:「表收录 − 成员 − 过期源」照旧;不在表
    里的源永不进跳过集(T41 前后语义不变,只换格式 3 表)。"""
    from ipdb import _paths

    monkeypatch.setenv("IP_RADAR_SEGTABLE", "1")
    monkeypatch.setenv("IP_RADAR_DATA_DIR", str(tmp_path))
    proto = {}
    for s in _registry.sources():
        proto.setdefault(s.name, type(s))
    insts = [proto[name](tmp_path) for name in SOURCES]
    by_name = dict(zip(SOURCES, insts))
    envs = []
    try:
        for name in SOURCES:
            _lmdb.rebuild_lmdb(V4_RECORDS[name], by_name[name]._lmdb_base,
                               lambda e, d: envs.append(e))
        for e in envs:
            e.close()  # py-lmdb 同进程同路径禁双开
        _registry.install_sources(insts)
        st._views.clear()
        meta = st.build_family("v4", tmp_path)
        assert meta["format"] == 3
        for s in insts:
            s.load()
        specs = {sp.name: sp for sp in st.collect_sources("v4")}
        assert set(specs) == set(SOURCES)  # 夹具自证:三源都进表
        view = st.get_view("v4")
        assert view is not None and view.format == 3
        addr = ipaddress.ip_address("5.6.7.8")  # 只有 abuseipdb 是成员
        skip = st.query_skip_names(addr)
        assert skip == frozenset({"blocklist_de", "danmeuk_tor"})
        st.mark_source_stale("blocklist_de")
        skip = st.query_skip_names(addr)
        assert "blocklist_de" not in skip
        assert "danmeuk_tor" in skip
        # 全成员地址:无可跳
        assert st.query_skip_names(
            ipaddress.ip_address("9.9.9.9")) == frozenset()
        assert all(n in meta["names"] for n in skip)
    finally:
        st._timer_stop.set()
        st._timer_wake.set()
        th = st._timer_thread
        if th is not None:
            th.join(timeout=10)
        st._timer_stop.clear()
        st._timer_wake.clear()
        st._views.clear()
        with st._stale_lock:
            st._stale.clear()
            st._stale_blooms.clear()
        st._degraded.clear()
        st._degrade_counts.clear()
        st._fullskip_streak.clear()       # #2337 r2:全跳连续计数随降级态复位
        st._fullskip_streak_max.clear()
        st._fullskip_info_done.clear()
        st._fullskip_probe_inflight.clear()


def test_close_still_branch_and_retry(big_table):
    """close 的 still 分支(P2-1 钉子):持一个 ndarray 视图跨过 close()
    (np.frombuffer 持 mmap 的 buffer export,视图活着 mmap.close 抛
    BufferError)→ 该映射进 still、_close_needed 为 True;放掉视图再
    close 一次关净(可重试)。"""
    t, _ivs = big_table
    view = t._starts[0:4]  # ndarray 切片,base 链回 starts.u32 的 mmap
    t.close()
    assert len(t._mmaps) == 1
    assert t._close_needed is True
    del view
    t.close()
    assert t._mmaps == []
    assert t._close_needed is False


@pytest.mark.parametrize(
    "fname",
    ["starts.u32", "enrich.u8", "sparse.idx", "rows.off", "blk.off",
     "strec.bin"],
)
def test_length_mismatch_rejected(tmp_path, fname):
    """数据文件长度与 meta / 自身前缀和对不上 → ValueError(P2-3 +
    r2 P2-1,半写产物防静默漏源):段轴 / 富化 / 稀疏索引 / 成员面
    rows.off / blk.off / strec.bin 各一例,参数化让失败点名哪个文件。"""
    root = tmp_path / "seg"
    # 密集源用封闭名单里的名字(build_family 按名单定密集,不收参数)
    target, meta = _build_table(root, ("dbip_city", "bsrc"),
                                {"dbip_city": [(2**16, 2**17 - 1)],
                                 "bsrc": [(2**20, 2**20 + 255)]}, ("dbip_city",))
    raw = (target / fname).read_bytes()
    trim = 1 if len(raw) < 8 else 4  # enrich 小样仅 4 B,全剪掉 mmap 空文件报错点不了名
    (target / fname).write_bytes(raw[:-trim])
    with pytest.raises(ValueError, match=fname.split(".")[0]):
        st.SegTable("v4", meta, target)


# ---------------------------------------------------------------- 写侧(#2221 PR-B)

_BUILT_NAMES = (
    "dbip_city",      # 密集
    "firehol",
    "rir_org",        # 密集
    "spamhaus_drop",
    "thespeedx",
)
_BUILT_DENSE = ("dbip_city", "rir_org")
# 都按 CIDR 对齐(起点 = 2^k 边界、大小为 2 的幂),键走新格式 start+前缀长;
# spamhaus_drop 的块贴着 2^24 桶边界,专踩跨桶裁边
_BUILT_BLOCKS = {
    "dbip_city": [(0, 2**20 - 1), (2**31, 2**32 - 1)],
    "firehol": [(2**20, 2**21 - 1), (5 * 2**28, 5 * 2**28 + 2**28 - 1)],
    "rir_org": [(2**16, 2**17 - 1), (2**28 + 2**20, 2**28 + 2**20 + 2**20 - 1)],
    "spamhaus_drop": [(2**24 - 2**12, 2**24 - 1), (2**30, 2**30 + 2**16 - 1)],
    "thespeedx": [(2**24, 2**24 + 2**12 - 1)],
}


def _make_specs(root: Path) -> list:
    """5 源的 SourceSpec 快照(测试注入用,与 _BUILT_* 同口径)。"""
    from ipdb._segtable import SourceSpec

    return [
        SourceSpec(name=n, epoch_dir=root / f"{n}.lmdb.1", epoch_label="1",
                   disjoint=False, category=None, is_threat=True, is_private=False)
        for n in _BUILT_NAMES
    ]


def _build_small_table(root: Path) -> tuple[Path, dict]:
    """5 源(2 密集)小表:手造源 LMDB → build_family,回 (目标目录, meta)。"""
    for name, blocks in _BUILT_BLOCKS.items():
        _write_source_lmdb(root / f"{name}.lmdb.1", blocks)
    specs = _make_specs(root)
    meta = st.build_family("v4", root, sources=specs)
    epoch = int(_lmdb.read_ptr(st.table_base("v4", root)))
    return st.table_base("v4", root).parent / f"segtable.v4.{epoch}", meta


def _expected_axis():
    """预期段轴(原型 build_table 口径):每条记录按桶界裁片,轴点 =
    片起点 ∪ 片终点+1(非桶界且 < 2^32)∪「记录真终在桶尾而下一桶没有
    片以该点开头」的补点。补点规则与 build_family 的 pending 一致。"""
    span = 1 << (32 - st.BUCKET_BITS_DEFAULT)
    mask = span - 1
    pieces = []
    for blocks in _BUILT_BLOCKS.values():
        for s, e in blocks:
            b0, b1 = s >> 24, e >> 24
            for b in range(b0, b1 + 1):
                pieces.append((max(s, b << 24), min(e, (b << 24) + mask)))
    pts = {pst for pst, _ in pieces}
    piece_starts = {pst for pst, _ in pieces}
    for pst, pen in pieces:
        nxt = pen + 1
        if nxt >= 2**32:
            continue
        if nxt & mask == 0:
            # 桶尾伪边界:仅当下一桶没有任何片以该点开头才补
            if nxt not in piece_starts:
                pts.add(nxt)
        else:
            pts.add(nxt)
    return sorted(pts)


def test_build_family_writes_seven_files(tmp_path):
    """写侧(T41 终态口径):build_family 收回恰好 7 数据文件
    (登记处 _FORMAT3_FILES)+ meta.json;旧成员表三件与 sbloom 不再
    落盘;meta 带 format/dense_names/nseg/content_digest 与成员面三键,
    桶临时目录不残留,nseg = 起点 ∪(终点+1)。"""
    root = tmp_path / "seg"
    target, meta = _build_small_table(root)
    assert meta["format"] == 3
    assert meta["dense_names"] == list(_BUILT_DENSE)
    assert meta["sparse_names"] == ["firehol", "spamhaus_drop", "thespeedx"]
    assert meta["n_dense"] == 2 and meta["bucket_bits"] == 8
    axis = _expected_axis()
    assert meta["nseg"] == len(axis)
    assert meta["n_members"] > 0 and meta["n_tseg"] > 0
    assert meta["sparse_every"] == 1024
    assert "bloom" not in meta
    names = sorted(p.name for p in target.iterdir())
    assert names == sorted((*st._FORMAT3_FILES, "meta.json"))
    assert not any(n in names for n in
                   ("members.u16", "tseg.u32", "toff.u32", "sbloom.bin"))
    for k in ("n_rows", "n_face_pages", "member_face_bytes"):
        assert k in meta
    assert meta["content_digest"] == st._seg_content_digest(target, st._FORMAT3_FILES)
    for f in st._FORMAT3_FILES:
        assert (target / f).stat().st_size > 0
    assert not (root / "segtable.v4.buckets-tmp").exists()


def test_build_family_matches_brute_force(tmp_path):
    """写侧对拍:同小表上段表 members 与逐源区间暴力真值在段轴边界 ±1
    与随机地址上零差异(等价 equiv 子命令的封闭样,同一对拍口径)。"""
    root = tmp_path / "seg"
    target, meta = _build_small_table(root)
    t = st.SegTable("v4", meta, target)
    axis = _expected_axis()
    rng = random.Random(2216)
    probes = set()
    for a in axis:
        probes.update({a - 1, a, a + 1})
    while len(probes) < 5000:
        probes.add(rng.getrandbits(32))
    flat = [(n, s, e) for n, blks in _BUILT_BLOCKS.items() for s, e in blks]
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


def test_bad_bucket_record_rejected(tmp_path):
    """桶内记录桶号对不上 → ValueError(原型 build_table 的桶归属校验)。"""
    from ipdb._segtable import SourceSpec

    root = tmp_path / "seg"
    target, _meta = _build_small_table(root)
    specs = [SourceSpec(name="dbip_city", epoch_dir=root / "dbip_city.lmdb.1",
                        epoch_label="1", disjoint=False, category=None,
                        is_threat=True, is_private=False)]
    # 直接调第 2 遍,喂一个内容被改坏的桶文件
    tmp_dir = root / "segtable.v4.buckets-tmp"
    tmp_dir.mkdir()
    bfile = tmp_dir / "buckets" / "b0000.u32"
    st._write_buckets(specs, tmp_dir)
    corrupt = bytearray(bfile.read_bytes())
    corrupt[3] = 0xFF  # 首条起点最高字节改 0xFF(小端)→ 派到桶 255 → 归属校验炸
    bfile.write_bytes(corrupt)
    with pytest.raises(ValueError, match="outside bucket"):
        st._build_v4("v4", target, specs, tmp_dir)


def test_missing_written_bucket_rejected(tmp_path):
    """第 1 遍写过的桶文件第 2 遍缺失 → ValueError(review-T16-writer-r1
    P2-3):并发建表互删桶目录时不再静默当空桶提交缺记录的表。"""
    from ipdb._segtable import SourceSpec

    root = tmp_path / "seg"
    target, _meta = _build_small_table(root)
    specs = [SourceSpec(name="dbip_city", epoch_dir=root / "dbip_city.lmdb.1",
                        epoch_label="1", disjoint=False, category=None,
                        is_threat=True, is_private=False)]
    tmp_dir = root / "segtable.v4.buckets-tmp"
    tmp_dir.mkdir()
    bstats = st._write_buckets(specs, tmp_dir)
    assert bstats["buckets"]                      # 小表至少写过一个桶
    victim = tmp_dir / "buckets" / f"b{sorted(bstats['buckets'])[0]:04d}.u32"
    victim.unlink()
    with pytest.raises(ValueError, match="missing"):
        st._build_v4("v4", target, specs, tmp_dir,
                     written_buckets=bstats["buckets"])


def test_pass2_failure_keeps_old_table(tmp_path, monkeypatch):
    """成员面写侧中途炸(注入 write_member_face)→ 旧 ptr 不动、旧表能
    读、桶临时目录已删(两段提交不损旧证据)。"""
    import ipdb._memberface as mf

    root = tmp_path / "seg"
    target, old_meta = _build_small_table(root)
    ptr = _lmdb.ptr_path(st.table_base("v4", root))
    ptr_before = ptr.read_bytes()

    def _boom(*a, **k):
        raise RuntimeError("inject pass-2 failure")

    monkeypatch.setattr(mf, "write_member_face", _boom)
    monkeypatch.setattr(st, "collect_sources", lambda *a, **k: _make_specs(root))
    with pytest.raises(RuntimeError, match="inject"):
        st.build_family("v4", root)
    assert ptr.read_bytes() == ptr_before
    t = st.SegTable("v4", old_meta, target)
    try:
        assert set(t.members(5)) == {"dbip_city"}
    finally:
        t.close()
    assert not (root / "segtable.v4.buckets-tmp").exists()
