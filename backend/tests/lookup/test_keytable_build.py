"""键表建表测试(#2279 / T23,父票 #2221):全部合成数据,不碰真库。
先红后绿;变异红原文记工作日志 docs/reports/2026-12-29-scale-1000/
work-log-2221-T23.md。"""

from __future__ import annotations

import json
import os
import struct
import subprocess
from pathlib import Path

import pytest

from ipdb import _keytable as kt
from ipdb._sources import _lmdb


# ── 合成夹具 ────────────────────────────────────────────────────────

SIDE_HEADER_FMT = "<qq"   # 同 _strkeys_negidx._HEADER_LEN 的 16 字节头


def _make_sidecar(path, digests, anchor=(1, 100)):
    """16 字节头 + 升序小端 u64 裸字节(同 _strkeys_negidx.build 落盘形态)。"""
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "wb") as f:
        f.write(struct.pack(SIDE_HEADER_FMT, *anchor))
        f.write(b"".join(struct.pack("<Q", d) for d in sorted(digests)))


def _read_records(path, count):
    raw = open(path, "rb").read()
    assert len(raw) == count * 10
    return [struct.unpack_from(">QH", raw, i * 10) for i in range(count)]


def _make_key_lib(data_dir, name, epoch, digests, sidecar_dir):
    """一个最小键库:.ptr + 纪元目录 data.mdb + 现役边车(头锚 =
    data.mdb 的 (mtime_ns, size)),使 ensure_sidecars 走复用路径。"""
    ptr = data_dir / f"{name}.strkeys.lmdb.ptr"
    ptr.write_text(str(epoch))
    lib = _lmdb.env_dir(data_dir / f"{name}.strkeys.lmdb", epoch)
    lib.mkdir(parents=True, exist_ok=True)
    import lmdb as _lmdb_mod
    # 真 lmdb 空 env(#2280 评审 P1-2 后边车现做 0 条会核键库真身,
    # 假字节 data.mdb 打不开会被当「扫不动」拒建):entries=0 = 真 0 条。
    _lmdb_mod.open(str(lib), subdir=True, max_dbs=2).close()
    data = lib / "data.mdb"
    st = data.stat()
    _make_sidecar(sidecar_dir / f"{name}.strkeys.lmdb.negidx.{epoch}.u64",
                  digests, anchor=(st.st_mtime_ns, st.st_size))


# ── 归并去重 ────────────────────────────────────────────────────────

def test_merge_two_sidecars_dedup_and_extra(tmp_path):
    """同摘要取最小源号为首源号,其余恰一条进例外表(设计稿 §5.2)。
    两个布隆都真 add(#2280 评审 P2-2):kbloom 收 keys.bin 全部首摘要,
    ebloom 收 extra.bin 的例外摘要。"""
    sc = tmp_path / "sc"
    a = sc / "a.u64"
    b = sc / "b.u64"
    _make_sidecar(a, [0x10, 0x20])
    _make_sidecar(b, [0x20, 0x30])
    stats = kt.merge_sidecars([a, b], ["a", "b"], tmp_path / "tbl")
    d = tmp_path / "tbl"
    keys = _read_records(d / "keys.bin", stats["n_keys"])
    assert [k[0] for k in keys] == [0x10, 0x20, 0x30]     # 升序无重复
    assert [k[1] for k in keys] == [0, 0, 1]              # 首源号 = 较小者
    extras = _read_records(d / "extra.bin", stats["n_extra"])
    assert extras == [(0x20, 1)]                          # 恰一条例外
    from ipdb import _bloom
    kb = _bloom.Bloom.from_bytes((d / "kbloom.bin").read_bytes())
    eb = _bloom.Bloom.from_bytes((d / "ebloom.bin").read_bytes())
    assert 0x10 in kb and 0x20 in kb and 0x30 in kb       # 首摘要都进键布隆
    assert 0x20 in eb                                     # 例外摘要进例外布隆


def test_sparse_index_sentinel(tmp_path):
    """稀疏索引每 400 条一项、末项哨兵 (0, n);eidx 同款。"""
    sc = tmp_path / "sc"
    n = 401
    a = sc / "a.u64"
    b = sc / "b.u64"
    _make_sidecar(a, list(range(n)))
    _make_sidecar(b, list(range(n)))   # 同摘要集 → 全部进例外表
    stats = kt.merge_sidecars([a, b], ["a", "b"], tmp_path / "tbl")
    d = tmp_path / "tbl"
    assert stats["n_keys"] == n
    for name, cnt in (("sparse.idx", n), ("eidx", stats["n_extra"])):
        raw = (d / name).read_bytes()
        n_items = (n + kt.SPARSE_EVERY - 1) // kt.SPARSE_EVERY + 1  # + 哨兵
        assert len(raw) == kt.IDX_SIZE * n_items
        last = struct.unpack_from(kt.IDX_FMT, raw,
                                  len(raw) - kt.IDX_SIZE)
        assert last == (0, cnt)


# ── 摘要 ────────────────────────────────────────────────────────────

def test_content_digest_stable_and_excludes_meta(tmp_path):
    """同输入两次摘要相等;meta.json 不算摘要;数据文件一字节之差即变。"""
    sc = tmp_path / "sc"
    a = sc / "a.u64"
    _make_sidecar(a, [7, 8, 9])
    d1 = tmp_path / "t1"
    d2 = tmp_path / "t2"
    kt.merge_sidecars([a], ["a"], d1)
    kt.merge_sidecars([a], ["a"], d2)
    # 落盘字节 = 大端 >QH(字节序口径钉死,格式与原型逐字节相同)
    assert (d1 / "keys.bin").read_bytes()[:10] == struct.pack(">QH", 7, 0)
    h1 = kt.content_digest(d1)
    assert h1 == kt.content_digest(d2)
    # meta.json 改动不进摘要
    (d1 / "meta.json").write_text(json.dumps({"build_seconds": 1.0}))
    assert kt.content_digest(d1) == h1
    (d1 / "meta.json").write_text(json.dumps({"build_seconds": 2.0}))
    assert kt.content_digest(d1) == h1
    # keys.bin 一字节之差摘要变
    raw = bytearray((d1 / "keys.bin").read_bytes())
    raw[0] ^= 0xFF
    (d1 / "keys.bin").write_bytes(bytes(raw))
    assert kt.content_digest(d1) != h1


# ── 留档分支(H1,#2261,设计稿 D2)─────────────────────────────

def test_retention_digest_in_active_source_not_extra(tmp_path):
    """留档摘要已在现役源 → 只进键布隆不进例外表;孤儿摘要写 keys.bin
    首源号 = retention(#2280 评审 P2-2 补判别)。"""
    sc = tmp_path / "sc"
    a = sc / "a.u64"
    r = sc / "r.u64"
    _make_sidecar(a, [0x20])
    _make_sidecar(r, [0x20, 0xF1])
    stats = kt.merge_sidecars([a, r], ["a", "retention"], tmp_path / "tbl")
    d = tmp_path / "tbl"
    assert stats["n_extra"] == 0
    assert (d / "extra.bin").stat().st_size == 0
    assert stats["n_keys"] == 2
    keys = _read_records(d / "keys.bin", 2)
    assert dict(keys) == {0x20: 0, 0xF1: 1}   # 0xF1 孤儿:首源号 = retention
    assert stats["n_orphan"] == 1


# ── 键型声明(#2280 评审 P2-2)────────────────────────────────────

def test_key_types_from_registry(tmp_path, monkeypatch):
    """meta.key_types 按 source.filename 对回注册表声明;取不到 = []。"""
    class _FakeSource:
        filename = "alpha"
        key_types = ("ipv4", "domain")

    import ipdb._registry as reg
    monkeypatch.setattr(reg, "enabled_sources", lambda: [_FakeSource()])
    data, root, _sc = _committed_root(tmp_path)
    base = kt.table_base(root)
    epoch = _lmdb.read_ptr(base)
    meta = json.loads((_lmdb.env_dir(base, epoch) / "meta.json").read_text())
    assert meta["key_types"]["alpha"] == ["ipv4", "domain"]
    assert meta["key_types"]["beta"] == []          # 没声明的源 = []


# ── 键库扫不动时拒绝建表(#2280 评审 P1-2)───────────────────────

def test_build_rejects_unreadable_key_store(tmp_path):
    """键库 data.mdb 损坏:iter_canonical_keys 静默 yield 空 → 现做的边
    车 0 条;键库真身打不开 → RuntimeError,不落一张空表还 verify 绿。
    连建三次每轮都拒(#2280 评审 r2 P1-1:被拒那轮的空边车必须删掉,
    否则下一轮 load() 复用分支绕过探针,BUILD OK n=0 且
    needs_rebuild False);每轮清 _strkeys_negidx._CACHE(同独立子
    进程的 fresh 口径)。"""
    from ipdb._strkeys import _strkeys_negidx
    data = tmp_path / "data"
    root = tmp_path / "root"
    (data / "alpha.strkeys.lmdb.ptr").write_text("1")
    lib = _lmdb.env_dir(data / "alpha.strkeys.lmdb", 1)
    lib.mkdir(parents=True)
    (lib / "data.mdb").write_bytes(b"not an lmdb at all..............")
    side = root / "keytable-sidecars"
    for i in range(3):
        _strkeys_negidx._CACHE.clear()   # 同独立子进程的 fresh 口径
        with pytest.raises(RuntimeError, match="unreadable"):
            kt.build_table(data, root)
        assert kt.needs_rebuild(root) is True
        # 被拒轮的空边车已删(r2 P1-1),不留给下一轮复用
        assert list(side.glob("alpha.strkeys.lmdb.negidx.*")) == []


def test_build_allows_truly_empty_key_store(tmp_path):
    """源真 0 条(lmdb 环境 0 entries)照建,不误杀。"""
    import lmdb as _lmdb_mod
    data = tmp_path / "data"
    root = tmp_path / "root"
    (data / "alpha.strkeys.lmdb.ptr").write_text("1")
    lib = _lmdb.env_dir(data / "alpha.strkeys.lmdb", 1)
    lib.mkdir(parents=True)
    env = _lmdb_mod.open(str(lib), subdir=True, max_dbs=2)
    env.close()
    out = kt.build_table(data, root)
    assert out["n_keys"] == 0
    assert kt.needs_rebuild(root) is False


def test_disk_meta_retention_n_orphan_same_source(tmp_path, monkeypatch):
    """盘上 meta.json 的 retention.n_orphan 落盘前写(#2280 评审 P2-1 /
    OCR-2280-1):与返回值同源,不再晚赋值致盘上恒 0。"""
    data, root, sc = _committed_root(tmp_path)
    r = sc / "retention-1.u64"
    _make_sidecar(r, [0xF1])         # 孤儿(合成键库是真空 env,现役边车为空)
    monkeypatch.setattr(kt, "ensure_retention_sidecar",
                        lambda root_, sd: (r, 1, 0.0))
    out = kt.build_table(data, root)
    base = kt.table_base(root)
    meta = json.loads((_lmdb.env_dir(base, out["epoch"]) / "meta.json")
                      .read_text())
    assert out["retention"]["n_orphan"] == 1
    assert meta["retention"]["n_orphan"] == 1     # 盘上与返回值同源


# ── 两段提交 ────────────────────────────────────────────────────────

def _committed_root(tmp_path):
    """先真建一次表,拿一个已提交的根(两个合成键库走边车复用路径)。"""
    data = tmp_path / "data"
    root = tmp_path / "root"
    sc = tmp_path / "pre-sidecars"
    _make_key_lib(data, "alpha", 3, [0xA1, 0xA2], sc)
    _make_key_lib(data, "beta", 2, [0xA2, 0xB1], sc)
    kt.build_table(data, root)
    return data, root, sc


def test_build_table_commits_ptr_last(tmp_path, monkeypatch):
    """ptr 最后写:meta.json 之后的 fsync 抛错 → ptr 仍是旧值,旧纪元
    目录还在,失败纪元目录已拆(两段提交,§5.3)。"""
    data, root, sc = _committed_root(tmp_path)
    base = kt.table_base(root)
    old_epoch = _lmdb.read_ptr(base)
    assert old_epoch is not None

    # 参数缝(#557 私名 patch 基线口径):注入 fsync 失败,不打私名
    def boom(_p):
        raise RuntimeError("injected fsync failure")

    with pytest.raises(RuntimeError):
        kt.build_table(data, root, _fsync=boom)
    assert _lmdb.read_ptr(base) == old_epoch
    assert _lmdb.env_dir(base, old_epoch).is_dir()
    assert not _lmdb.env_dir(base, old_epoch + 1).exists()


def test_opponent_cleanup_during_build_spares_inflight(tmp_path):
    """对手进程的 cleanup_stale 落在 fsync 目录之后、写 ptr 之前(#2280
    评审 P1-1):在途 builder 的新纪元还在暂存名 .new.<pid> 下,探活后
    放过;建表照常提交,纪元目录在、needs_rebuild False。"""
    data, root, _sc = _committed_root(tmp_path)
    base = kt.table_base(root)
    old_epoch = _lmdb.read_ptr(base)
    real_fsync = kt._fsync_dir

    def opponent_then_fsync(p):
        kt.cleanup_stale(base)          # 对手在同一窗口跑清理
        real_fsync(p)

    kt.build_table(data, root, _fsync=opponent_then_fsync)
    new_epoch = _lmdb.read_ptr(base)
    assert new_epoch == old_epoch + 1
    assert _lmdb.env_dir(base, new_epoch).is_dir()
    assert kt.needs_rebuild(root) is False
    assert (root / f"keytable.keys.{new_epoch}.new.{os.getpid()}").exists() is False


# ── 孤儿目录清理 ────────────────────────────────────────────────────

def test_cleanup_stale_only_own_dirs(tmp_path):
    """只删本模块命名认得出的、且非 ptr 现役的 keytable.keys.<数字>/。"""
    base = tmp_path / "keytable.keys"
    (tmp_path / "keytable.keys.1").mkdir()
    (tmp_path / "keytable.keys.2").mkdir()
    (tmp_path / "segtable.v4.1").mkdir()
    (tmp_path / "keytable.keys.x").mkdir()
    _lmdb._write_staged(_lmdb.ptr_path(base), "2")
    kt.cleanup_stale(base)
    assert not (tmp_path / "keytable.keys.1").exists()
    assert (tmp_path / "keytable.keys.2").exists()
    assert (tmp_path / "segtable.v4.1").exists()
    assert (tmp_path / "keytable.keys.x").exists()


# ── 边车头字段读条数(#2213 一并改,#2284 40 字节头)──────────────

def test_sidecar_n_reads_40byte_header(tmp_path):
    """复用分支条数不硬编码 16:#2284 的 40 字节头(锚 + scanned, n,
    entries)从头字段读 n;16 字节旧头退回按文件长算。旧写法
    (st_size-16)//8 会把尾部三个头字段当 3 条摘要、得 8。"""
    p = tmp_path / "s.u64"
    p.write_bytes(struct.pack("<qqqqq", 1, 100, 7, 5, 9)
                  + b"".join(struct.pack("<Q", d)
                             for d in (0xA1, 0xA2, 0xA3, 0xA4, 0xA5)))
    assert kt._sidecar_n(p, 40) == 5
    old = tmp_path / "old.u64"          # 16 字节旧头 + 4 条摘要
    old.write_bytes(struct.pack("<qq", 1, 100)
                    + b"".join(struct.pack("<Q", d)
                               for d in (1, 2, 3, 4)))
    assert kt._sidecar_n(old, 16) == 4


# ── 边车头长参数(#2280 评审 r3,OCR-2280-r3-2)─────────────────

def test_merge_mixes_40_and_16_byte_headers(tmp_path):
    """键库边车(#2284 起 40 字节头 <qqqqq = 锚 + scanned, n, entries)
    与留档边车(16 字节头 <qq 锚)同一列表归并:各按头长跳头,头字段
    不当摘要;keys.bin 逐字节对拍,逐源条数与 _sidecar_n 一致。"""
    p40 = tmp_path / "k.u64"
    p40.write_bytes(struct.pack("<qqqqq", 1, 100, 7, 5, 9)
                    + b"".join(struct.pack("<Q", d)
                               for d in (0x10, 0x20, 0x30, 0x40, 0x50)))
    p16 = tmp_path / "r.u64"
    _make_sidecar(p16, [0x20, 0x60])
    stats = kt.merge_sidecars([p40, p16], ["k", "retention"],
                              tmp_path / "tbl", header_lens=[40, 16])
    assert stats["n_by_source"] == [5, 2]   # 40 头的字段没 inflate 条数
    assert stats["n_keys"] == 6             # 并集 0x10..0x50 ∪ {0x60}
    assert stats["n_orphan"] == 1           # 0x60 只在留档 → 孤儿
    assert stats["n_extra"] == 0            # 0x20 重叠但留档不进例外表
    expect = b"".join(struct.pack(">QH", d, 0 if d <= 0x50 else 1)
                      for d in (0x10, 0x20, 0x30, 0x40, 0x50, 0x60))
    assert (tmp_path / "tbl" / "keys.bin").read_bytes() == expect
    assert [int(x) for x in kt.load_sidecar(p40, 40)] == \
        [0x10, 0x20, 0x30, 0x40, 0x50]


def test_merge_sidecars_rejects_length_mismatch():
    """zip 对长度不符静默截断(#2280 r4 P3-1):header_lens 或 names
    与 sidecars 不等长时必须 raise,不许把多出的边车整份丢掉少一个源。"""
    with pytest.raises(ValueError, match="length mismatch: sidecars=2 header_lens=1 names=2"):
        kt.merge_sidecars([Path("a.u64"), Path("b.u64")], ["a", "b"],
                          Path("tbl"), header_lens=[16])
    with pytest.raises(ValueError, match="length mismatch: sidecars=2 header_lens=2 names=1"):
        kt.merge_sidecars([Path("a.u64"), Path("b.u64")], ["a"],
                          Path("tbl"), header_lens=[16, 16])


def test_build_table_wires_sidecar_header_lens(tmp_path, monkeypatch):
    """build_table 把键库边车头长(_negidx_header_len,#2284 起 =
    _HEADER_LEN2 = 40)与留档边车头长 16 传进 merge_sidecars;漏传时
    40 字节头的头字段会被当 3 条摘要(n_by_source 变 8)。"""
    from ipdb._strkeys import _strkeys_negidx
    data = tmp_path / "data"
    root = tmp_path / "root"
    (data / "alpha.strkeys.lmdb.ptr").write_text("1")
    sc = root / "pre-sidecars"
    sc.mkdir(parents=True)
    p40 = sc / "k40.u64"
    p40.write_bytes(struct.pack("<qqqqq", 1, 100, 7, 5, 9)
                    + b"".join(struct.pack("<Q", d)
                               for d in (0x10, 0x20, 0x30, 0x40, 0x50)))
    r16 = sc / "r.u64"
    _make_sidecar(r16, [0xF1])
    monkeypatch.setattr(kt, "ensure_sidecars",
                        lambda sources, sd: ([p40], [1], 0.0))
    monkeypatch.setattr(kt, "ensure_retention_sidecar",
                        lambda root_, sd: (r16, 1, 0.0))
    # _HEADER_LEN2 是 #2284 的常量(本票合入时它已在 master):临时设
    # 到模块上模拟合入后取值;不走 monkeypatch(#557 私名补丁基线只降)
    prev = getattr(_strkeys_negidx, "_HEADER_LEN2", None)
    _strkeys_negidx._HEADER_LEN2 = 40
    try:
        out = kt.build_table(data, root)
    finally:
        if prev is None:
            delattr(_strkeys_negidx, "_HEADER_LEN2")
        else:
            _strkeys_negidx._HEADER_LEN2 = prev
    assert out["n_by_source"] == {"alpha": 5, "retention": 1}
    assert out["n_keys"] == 6


def test_negidx_header_len_follows_len2(tmp_path):
    """键库边车头长取 _strkeys_negidx._HEADER_LEN2(review-2284-r1:
    40 字节头常量,#2284 合入前回落 _HEADER_LEN):_sidecar_n 读出的 n
    与头里的 n 字段(即 #2284 load() 将暴露的条数)一致。"""
    from ipdb._strkeys import _strkeys_negidx
    p = tmp_path / "s.u64"
    p.write_bytes(struct.pack("<qqqqq", 1, 100, 7, 5, 9)
                  + b"".join(struct.pack("<Q", d)
                             for d in (0xA1, 0xA2, 0xA3, 0xA4, 0xA5)))
    prev = getattr(_strkeys_negidx, "_HEADER_LEN2", None)
    try:
        _strkeys_negidx._HEADER_LEN2 = 40
        hl = kt._negidx_header_len()
        assert hl == 40
        n_hdr = struct.unpack_from("<qqqqq", p.read_bytes())[3]
        assert kt._sidecar_n(p, hl) == n_hdr == 5
        # 回落支:#2284 合入后常量本就在(=40),只能删掉模拟旧态
        delattr(_strkeys_negidx, "_HEADER_LEN2")
        assert kt._negidx_header_len() == _strkeys_negidx._HEADER_LEN
    finally:
        if prev is not None:
            _strkeys_negidx._HEADER_LEN2 = prev


def test_probe_rejection_pops_sidecar_cache(tmp_path):
    """探针拒绝删边车前先弹 _strkeys_negidx._CACHE(OCR-2280-r3-1):
    不弹的话同进程下一次 load() 命中缓存、复用分支 stat 已删边车报
    FileNotFoundError,而不是把「键库有货」的 RuntimeError 重报出来
    (仍拒绝,不算静默坏表,但错误面变了)。"""
    import lmdb as _lmdb_mod
    from ipdb._strkeys import _strkeys_negidx
    data = tmp_path / "data"
    root = tmp_path / "root"
    (data / "alpha.strkeys.lmdb.ptr").write_text("1")
    base = data / "alpha.strkeys.lmdb"
    lib = _lmdb.env_dir(base, 1)
    lib.mkdir(parents=True)
    env = _lmdb_mod.open(str(lib), subdir=True, max_dbs=2)
    with env.begin(write=True) as txn:
        txn.put(b"k", b"v")            # entries=1 → 探针必拒
    env.close()
    st = (lib / "data.mdb").stat()
    side = root / "keytable-sidecars" / "alpha.strkeys.lmdb.negidx.1.u64"
    # #2284 起头是 40 字节 <qqqqq(锚 + scanned, n, entries):缓存命中
    # 时 load() 不读盘,但复用分支 _sidecar_n 读盘头 n 字段 → 盘上放
    # n=0 的 40 字节头空边车;缓存锚按 load() 的同形 tuple 存。
    side.parent.mkdir(parents=True)
    side.write_bytes(struct.pack("<qqqqq",
                                 st.st_mtime_ns, st.st_size, 0, 0, 0))
    anchor = (st.st_mtime_ns, st.st_size)
    _strkeys_negidx._CACHE[str(base)] = (1, anchor, None,
                                         memoryview(b"").cast("Q"))
    try:
        with pytest.raises(RuntimeError, match="key store has"):
            kt.build_table(data, root)
        assert str(base) not in _strkeys_negidx._CACHE
    finally:
        _strkeys_negidx._CACHE.clear()   # 不串到别的用例


def test_reused_empty_sidecar_probed(tmp_path):
    """复用分支的空边车也走同一个探针(#2280 评审 r2 P1-1):H1 时段
    或上一轮被拒留下的空边车(头锚相符)不能被 load() 复用静默建成
    缺源表;键库打不开 → RuntimeError。"""
    data = tmp_path / "data"
    root = tmp_path / "root"
    (data / "alpha.strkeys.lmdb.ptr").write_text("1")
    lib = _lmdb.env_dir(data / "alpha.strkeys.lmdb", 1)
    lib.mkdir(parents=True)
    (lib / "data.mdb").write_bytes(b"not an lmdb at all..............")
    st = (lib / "data.mdb").stat()
    _make_sidecar(root / "keytable-sidecars"
                  / "alpha.strkeys.lmdb.negidx.1.u64", [],
                  anchor=(st.st_mtime_ns, st.st_size))
    with pytest.raises(RuntimeError, match="unreadable"):
        kt.build_table(data, root)


def test_cleanup_stale_unreadable_ptr_spares_epochs(tmp_path, caplog):
    """ptr 文件在但读不出(写垃圾字节,read_ptr 吞成 None)→ 现役纪元
    目录一支不删、只清暂存残留,WARNING 留证据(#2280 评审 r2 P2-1 /
    OCR-2280-1);ptr 文件不存在才全删(旧口径,见
    test_cleanup_stale_only_own_dirs)。"""
    import logging
    base = tmp_path / "keytable.keys"
    (tmp_path / "keytable.keys.1").mkdir()
    p = subprocess.Popen(["true"])
    p.wait()
    dead_dir = tmp_path / f"keytable.keys.6.new.{p.pid}"
    dead_dir.mkdir()
    _lmdb.ptr_path(base).write_bytes(b"not a number")
    with caplog.at_level(logging.WARNING, logger="ipdb._keytable"):
        kt.cleanup_stale(base)
    assert (tmp_path / "keytable.keys.1").exists()   # 现役表不删
    assert not dead_dir.exists()                     # 暂存残留照清
    assert any("unreadable" in r.message for r in caplog.records)
    assert _lmdb.read_ptr(base) is None


def test_cleanup_stale_staging_probe(tmp_path):
    """暂存纪元目录 / 暂存 ptr 文件按 pid 探活(#2001 先例):活 pid 的
    在途暂存不删,死 pid 的崩溃残留清掉。"""
    base = tmp_path / "keytable.keys"
    p = subprocess.Popen(["true"])
    p.wait()                                   # 拿一个确死 pid
    live_dir = tmp_path / f"keytable.keys.7.new.{os.getpid()}"
    live_dir.mkdir()
    dead_dir = tmp_path / f"keytable.keys.6.new.{p.pid}"
    dead_dir.mkdir()
    live_ptr = tmp_path / f"keytable.keys.ptr.new.{os.getpid()}"
    live_ptr.write_text("7")
    dead_ptr = tmp_path / f"keytable.keys.ptr.new.{p.pid}"
    dead_ptr.write_text("6")
    kt.cleanup_stale(base)
    assert live_dir.exists()
    assert live_ptr.exists()
    assert not dead_dir.exists()
    assert not dead_ptr.exists()


# ── 重建判定 ────────────────────────────────────────────────────────

def test_needs_rebuild(tmp_path):
    from ipdb import _strkeys
    root = tmp_path / "root"
    base = kt.table_base(root)
    assert kt.needs_rebuild(root) is True            # ptr 缺
    epoch_dir = _lmdb.env_dir(base, 1)
    epoch_dir.mkdir(parents=True)
    meta = {"format": kt.KEYS_FORMAT,
            "KEYS_FORMAT_REV": _strkeys.KEYS_FORMAT_REV}
    (epoch_dir / "meta.json").write_text(json.dumps(meta))
    _lmdb._write_staged(_lmdb.ptr_path(base), "1")
    assert kt.needs_rebuild(root) is False           # 相符
    bad = dict(meta, KEYS_FORMAT_REV=_strkeys.KEYS_FORMAT_REV + 1)
    (epoch_dir / "meta.json").write_text(json.dumps(bad))
    assert kt.needs_rebuild(root) is True            # 代戳不符
    (epoch_dir / "meta.json").write_text(
        json.dumps(dict(bad, KEYS_FORMAT_REV=_strkeys.KEYS_FORMAT_REV,
                        format=999)))
    assert kt.needs_rebuild(root) is True            # format 腿(#2280 P2-2)


# ── CLI 参数缝 ──────────────────────────────────────────────────────

def test_main_sets_priority_before_build(tmp_path, monkeypatch, caplog):
    """IO → CPU → build 的顺序在子进程入口锁死(照 _segtable.main
    的同名测试写法;参数缝同形)。"""
    order = []
    monkeypatch.setattr(kt, "BUILD_TABLE",
                        lambda data, out: order.append("build")
                        or {"sources": 0, "n_keys": 0, "n_extra": 0,
                            "n_extra_digests": 0,
                            "build_seconds_total": 0.0,
                            "peak_rss_mb": 0.0,
                            "content_digest": "0" * 64,
                            "retention": {"covered": False,
                                          "n_orphan": 0}})
    rc = kt.main(["build", "--data", str(tmp_path), "--out", str(tmp_path)],
                 _set_io_priority=lambda: order.append("io"),
                 _set_cpu_priority=lambda: order.append("cpu"))
    assert rc == 0
    assert order == ["io", "cpu", "build"]
