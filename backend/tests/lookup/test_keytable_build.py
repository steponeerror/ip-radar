"""键表建表测试(#2279 / T23,父票 #2221):全部合成数据,不碰真库。
先红后绿;变异红原文记工作日志 docs/reports/2026-12-29-scale-1000/
work-log-2221-T23.md。"""

from __future__ import annotations

import json
import struct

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
    data = lib / "data.mdb"
    data.write_bytes(b"\x00" * 64)
    st = data.stat()
    _make_sidecar(sidecar_dir / f"{name}.strkeys.lmdb.negidx.{epoch}.u64",
                  digests, anchor=(st.st_mtime_ns, st.st_size))


# ── 归并去重 ────────────────────────────────────────────────────────

def test_merge_two_sidecars_dedup_and_extra(tmp_path):
    """同摘要取最小源号为首源号,其余恰一条进例外表(设计稿 §5.2)。"""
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
