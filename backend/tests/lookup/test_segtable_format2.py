"""段表格式 2 读侧(#2221,父票 #2195 scale-1000):手造小样目录按
任务书 §4.1 的七文件格式直写(不碰建表写侧与 ``backend/data``),钉
「稀疏索引 → 一页段轴 → 富化位图行 ∪ 成员表」的读面契约;格式 1 读侧
与 ``needs_rebuild`` 升级钩子、``_warm`` 保温清单、``query_skip_names``
接线语义各一条。表用真源类 + rebuild_lmdb 的小库手造(做法与
test_segtable_lookup.seg_env 同款)。
"""

from __future__ import annotations

import bisect
import ipaddress
import json
import random
import struct
from pathlib import Path

import lmdb
import pytest

from ipdb import _registry
from ipdb import _segtable as st
from ipdb._bloom import Bloom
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


def _write_format2_dir(d: Path, names, dense_names, intervals, every=1024) -> dict:
    """手造格式 2 目录(任务书 T16 §4.1 的七文件;小样不走建表写侧)。

    ``intervals`` = [(源名, start, end), …](闭区间,u32,终点 < 2^32−1);
    字节序与位序照 master 上原型 scripts/proto_merged.py 落盘的事实:
    enrich.u8 字节内低位在前(1 << (pos & 7)),sparse.idx 每项两个
    小端 u32(起点, 段号),toff.u32 是 n_tseg + 1 项前缀和。
    """
    d.mkdir(parents=True)
    axis = sorted({s for _, s, _ in intervals} | {e + 1 for _, _, e in intervals})
    nseg = len(axis)

    def segno(a: int) -> int:
        return bisect.bisect_right(axis, a) - 1

    dense_ids = [names.index(n) for n in dense_names]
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
    (d / "starts.u32").write_bytes(
        b"".join(struct.pack("<I", a) for a in axis))
    (d / "enrich.u8").write_bytes(bytes(enrich))
    (d / "members.u16").write_bytes(
        b"".join(struct.pack("<H", m) for m in members))
    (d / "tseg.u32").write_bytes(
        b"".join(struct.pack("<I", t) for t in tseg))
    (d / "toff.u32").write_bytes(
        b"".join(struct.pack("<I", t) for t in toff))
    (d / "sbloom.bin").write_bytes(bloom.to_bytes())
    items = [(axis[i * every], i * every) for i in range((nseg - 1) // every + 1)]
    (d / "sparse.idx").write_bytes(
        b"".join(struct.pack("<II", s, g) for s, g in items))
    meta = {
        # 字面 2(T40 起 FORMAT = 3):本 helper 落的是格式 2 布局的目录,
        # 不能跟着缺省常量走,否则 meta 谎报格式 3 而文件是格式 2 布局
        "family": "v4", "format": 2,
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


def _brute_members(names, intervals, a: int) -> list[str]:
    """暴力真值:任一区间含 a 的源,按 names 顺序。"""
    return [n for si, n in enumerate(names)
            if any(nm == n and s <= a <= e for nm, s, e in intervals)]


def _big_intervals():
    """跨多页段轴的区间集:一个稀疏源铺 ~2400 个段(3 页),密集源
    ``dbip_city`` 大段盖住前半(含只有密集源的段),稀疏源 ``firehol``
    盖住一小段(含密集 + 稀疏同段的段),尾部留无成员的段。"""
    ivs = []
    base = 1_000_000
    for i in range(1200):  # 稀疏轴铺点:1200 个互不相邻的小区间
        s = base + i * 1000
        ivs.append(("thespeedx", s, s + 400))
    ivs.append(("dbip_city", base - 500_000, base + 600_000))  # 只密集盖前半
    ivs.append(("firehol", base + 400_000, base + 401_000))    # 密集 + 稀疏同段
    return ivs


NAMES = ("dbip_city", "firehol", "thespeedx", "unused_src")
DENSE = ("dbip_city",)


@pytest.fixture
def big_table(tmp_path) -> tuple[st.SegTable, list]:
    meta = _write_format2_dir(tmp_path / "segtable.v4.1", NAMES, DENSE,
                              _big_intervals())
    t = st.SegTable("v4", meta, tmp_path / "segtable.v4.1")
    yield t, _big_intervals()
    t.close()


def test_locate_reads_exactly_one_axis_page(big_table):
    """每个探针地址的段号 == 暴力算法(最后一个起点 ≤ 地址);每调一次
    ``_locate`` 恰进一页段轴;首段之前回 None 且不碰段轴。"""
    t, ivs = big_table
    starts = sorted({s for _, s, _ in ivs} | {e + 1 for _, _, e in ivs})
    assert t.nseg > 2 * 1024  # 夹具自证:确实跨多页
    assert t.axis_pages_read() == 0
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


def test_bloom_negative_skips_member_table(big_table):
    """无稀疏成员的段:members 回密集行、member_pages_read 不变;有稀疏
    成员的段:member_pages_read 增加(布隆说有才走成员表)。"""
    t, ivs = big_table
    base = 1_000_000
    dense_only = base - 400_000          # 只被 dbip_city 盖,无稀疏成员
    sparse_addr = base + 2               # thespeedx 第一段,有稀疏成员
    assert t.members(dense_only) == ["dbip_city"]
    n0 = t.member_pages_read()
    t.members(dense_only + 100)          # 同一片只有密集的段
    assert t.member_pages_read() == n0
    assert "thespeedx" in t.members(sparse_addr)
    assert t.member_pages_read() > n0


def test_format1_table_still_loads(tmp_path):
    """没有 format 键的目录 = 格式 1:读侧照常(位图行解成员);
    needs_rebuild:格式 1 → True,格式 2 → True(T40 起升级判据 =
    != FORMAT = 3,格式 2 表要排一次重建升级,读侧仍认它),
    无 ptr → True。"""
    from ipdb import _warm

    d = tmp_path / "f1"
    d.mkdir()
    axis = [100, 200, 300]
    names = ["a", "b"]
    meta = {"family": "v4", "names": names, "epochs": ["1", "1"],
            "nseg": 3, "nb": 1}
    (d / "starts.u32").write_bytes(b"".join(struct.pack("<I", a) for a in axis))
    # 段 0:a+b;段 1:只 b;段 2:无
    (d / "bitmap.u8").write_bytes(bytes([0b11, 0b10, 0b00]))
    t = st.SegTable("v4", meta, d)
    try:
        assert t.format == 1
        assert t.members(150) == ["a", "b"]
        assert t.members(250) == ["b"]
        assert t.members(50) == []
        assert t.members(999) == []
    finally:
        t.close()

    root1 = tmp_path / "root1"
    root1.mkdir()
    base1 = st.table_base("v4", root1)
    _lmdb._write_staged(_lmdb.ptr_path(base1), "1")
    (root1 / "segtable.v4.1").mkdir(parents=True)
    (root1 / "segtable.v4.1" / "meta.json").write_text(json.dumps(meta))
    assert st.needs_rebuild("v4", root1) is True

    root2 = tmp_path / "root2"
    root2.mkdir()
    meta2 = _write_format2_dir(root2 / "segtable.v4.1", names, (), [])
    _lmdb._write_staged(_lmdb.ptr_path(st.table_base("v4", root2)), "1")
    # T40:格式 2 表不再是不需要重建的「现役格式」,升级判据 = != FORMAT
    assert st.needs_rebuild("v4", root2) is True
    assert meta2["format"] == 2

    assert st.needs_rebuild("v4", tmp_path / "root-empty") is True
    assert _warm.segtable_files.__doc__  # 保温清单另有专测,这里只防误删


def test_warm_lists_format2_files(monkeypatch, tmp_path):
    """保温清单跟格式走:格式 2 目录列 sparse.idx / sbloom.bin /
    enrich.u8,不含 bitmap.u8;格式 1 目录只列 starts.u32 / bitmap.u8。"""
    from ipdb import _paths, _warm

    monkeypatch.setenv("IP_RADAR_SEGTABLE", "1")
    monkeypatch.setattr(_paths, "data_dir", lambda: tmp_path)

    _write_format2_dir(tmp_path / "segtable.v4.1", NAMES, DENSE, [])
    _lmdb._write_staged(_lmdb.ptr_path(st.table_base("v4", tmp_path)), "1")
    files = sorted(p.name for p in _warm.segtable_files())
    assert files == ["enrich.u8", "sbloom.bin", "sparse.idx", "starts.u32"]

    # 换成格式 1 目录(重新指 ptr)
    d1 = tmp_path / "segtable.v4.2"
    d1.mkdir()
    (d1 / "starts.u32").write_bytes(b"\0\0\0\0")
    (d1 / "bitmap.u8").write_bytes(b"\x01")
    (d1 / "meta.json").write_text(json.dumps(
        {"family": "v4", "names": ["a"], "epochs": ["1"], "nseg": 1, "nb": 1}))
    _lmdb._write_staged(_lmdb.ptr_path(st.table_base("v4", tmp_path)), "2")
    files = sorted(p.name for p in _warm.segtable_files())
    assert files == ["bitmap.u8", "starts.u32"]


def test_query_skip_names_unchanged_semantics(monkeypatch, tmp_path):
    """格式 2 表接上 query_skip_names:「表收录 − 成员 − 过期源」照旧;
    不在表里的源永不进跳过集。"""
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
        for s in insts:
            s.load()
        _registry.install_sources(insts)
        st._views.clear()
        specs = {sp.name: sp for sp in st.collect_sources("v4")}
        assert set(specs) == set(SOURCES)  # 夹具自证:三源都进表
        intervals = []
        for name in SOURCES:
            for ip, _ in V4_RECORDS[name]:
                a = int(ipaddress.ip_address(ip))
                intervals.append((name, a, a))  # /32 记录:闭区间单点
        d = tmp_path / "segtable.v4.1"
        meta = _write_format2_dir(
            d, list(specs), ("abuseipdb",), intervals)
        meta["epochs"] = [sp.epoch_label for sp in specs.values()]
        (d / "meta.json").write_text(json.dumps(meta, ensure_ascii=False) + "\n")
        _lmdb._write_staged(_lmdb.ptr_path(st.table_base("v4", tmp_path)), "1")
        view = st.get_view("v4")
        assert view is not None and view.format == 2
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
            st._stale_blooms.clear()  # T20: 布隆记录随过期集一起复位
        st._degraded.clear()
        st._degrade_counts.clear()
        st._fullskip_streak.clear()       # #2337 r2:全跳连续计数随降级态复位
        st._fullskip_streak_max.clear()
        st._fullskip_info_done.clear()
        st._fullskip_probe_inflight.clear()


class _AlwaysTrueBloom:
    """恒真替身:代替段号布隆,强制走「布隆说有」分支(布隆假阳性的
    可控复现;真布隆在小样表上几乎不假阳,钉不了 P2-2 那条不变量)。"""

    def __contains__(self, idx: int) -> bool:
        return True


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


def test_bloom_false_positive_never_adds_wrong_members(big_table):
    """布隆假阳性「tseg 真命中」不变量(P2-2 钉子,docstring 写明的那条):
    恒真布隆下,不在 tseg 的段只回密集源名(假阳性只多一次二分,不多回
    成员);在 tseg 的段结果不变,member_pages_read 各 +1。"""
    t, _ivs = big_table
    real_bloom = t._bloom
    t._bloom = _AlwaysTrueBloom()
    try:
        dense_only = 1_000_000 - 400_000      # 只被 dbip_city 盖,不在 tseg
        sparse_addr = 1_000_000 + 2           # thespeedx 第一段,在 tseg
        n0 = t.member_pages_read()
        assert t.members(dense_only) == ["dbip_city"]
        assert t.member_pages_read() == n0 + 1  # 走了成员表但 tseg 未命中
        assert t.members(sparse_addr) == ["dbip_city", "thespeedx"]
        assert t.member_pages_read() == n0 + 2
    finally:
        t._bloom = real_bloom


@pytest.mark.parametrize(
    "fname,cut",
    [
        ("starts.u32", 4),    # < nseg
        ("tseg.u32", 4),      # < n_tseg
        ("toff.u32", 4),      # != n_tseg + 1
        ("members.u16", 2),   # < n_members
        ("enrich.u8", 1),     # != nseg * nb_dense
        ("sparse.idx", 4),    # 奇数 u32 项
    ],
)
def test_format2_length_mismatch_rejected(tmp_path, fname, cut):
    """六个数据文件任一长度与 meta 对不上 → ValueError(P2-3 + r2 P2-1,
    半写产物防静默漏源):starts / tseg / toff / members / enrich /
    sparse.idx 各一例,参数化让失败直接点名哪个文件。"""
    d = tmp_path / f"segtable.v4.{fname}"
    _write_format2_dir(d, NAMES, DENSE, _big_intervals())
    raw = (d / fname).read_bytes()
    (d / fname).write_bytes(raw[:-cut])
    with pytest.raises(ValueError, match=fname.split(".")[0]):
        st.SegTable("v4", json.loads((d / "meta.json").read_text()), d)


def test_zero_byte_member_files_load(tmp_path):
    """全密集源(n_tseg = 0)时 members.u16 / tseg.u32 是合法 0 字节文件
    (OCR-2290-2):加载不炸,members 只回密集源。"""
    names = ["a_src", "b_src"]
    ivs = [("a_src", 100, 200), ("b_src", 150, 300)]
    d = tmp_path / "segtable.v4.1"
    meta = _write_format2_dir(d, names, names, ivs)  # 全部密集
    assert meta["n_tseg"] == 0 and meta["n_members"] == 0
    assert (d / "members.u16").stat().st_size == 0
    assert (d / "tseg.u32").stat().st_size == 0
    t = st.SegTable("v4", meta, d)
    try:
        assert t.members(180) == ["a_src", "b_src"]
        assert t.members(120) == ["a_src"]
        assert t.members(400) == []
    finally:
        t.close()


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
_BUILT_META_FIELDS = (
    "disjoint", "category", "is_threat", "is_private",
)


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
        d = root / f"{name}.lmdb.1"
        d.mkdir(parents=True)
        env = lmdb.open(str(d), map_size=1 << 20, subdir=True)
        with env.begin(write=True) as txn:
            for s, e in blocks:
                plen = 32 - ((e - s + 1).bit_length() - 1)
                txn.put(s.to_bytes(4, "big") + bytes([plen]), b"")
        env.close()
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


def test_build_family_writes_transition_file_set(tmp_path):
    """写侧(#2221 §4.2,T40 后过渡口径 Q3(a)):build_family 缺省出
    格式 3 表,目录 = 格式 2 全部七件(成员三件 + sbloom 暂留,T41 删)
    + 成员面四件 + meta.json;meta 带 format/dense_names/nseg/
    content_digest,桶临时目录不残留,nseg = 起点 ∪(终点+1)。
    T41 合入后的第一次重建收回恰好 7 数据文件 + meta.json。"""
    root = tmp_path / "seg"
    target, meta = _build_small_table(root)
    assert meta["format"] == 3
    assert meta["dense_names"] == list(_BUILT_DENSE)
    assert meta["sparse_names"] == ["firehol", "spamhaus_drop", "thespeedx"]
    assert meta["n_dense"] == 2 and meta["bucket_bits"] == 8
    axis = _expected_axis()
    assert meta["nseg"] == len(axis)
    assert meta["n_members"] > 0 and meta["n_tseg"] > 0
    assert meta["bloom"]["bits_per_key"] == 10.0 and meta["bloom"]["k"] == 5
    assert meta["sparse_every"] == 1024
    names = sorted(p.name for p in target.iterdir())
    # 过渡期 11 数据文件:格式 2 七件全在(读者不读成员三件与 sbloom)+ face 四件
    assert names == sorted((*st._FORMAT2_FILES, *st._FORMAT3_FACE_FILES, "meta.json"))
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
        st._build_format2("v4", target, specs, tmp_dir)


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
        st._build_format2("v4", target, specs, tmp_dir,
                          written_buckets=bstats["buckets"])


def test_pass2_failure_keeps_old_table(tmp_path, monkeypatch):
    """第 2 遍中途炸(经公开名 st.Bloom 注入)→ 旧 ptr 不动、旧表能读、
    桶临时目录已删(两段提交不损旧证据)。"""
    root = tmp_path / "seg"
    target, old_meta = _build_small_table(root)
    ptr = _lmdb.ptr_path(st.table_base("v4", root))
    ptr_before = ptr.read_bytes()

    class _Boom:
        @staticmethod
        def sized(*a, **k):
            raise RuntimeError("inject pass-2 failure")

    monkeypatch.setattr(st, "Bloom", _Boom)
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
