# P3 原型「键库负查找边车文件」(伞票 #2195):build / load / contains /
# read_rows 开关。合成键库照 test_strkeys_format2_read.py 的 _make_store
# 办法手工拼(不走写侧)。
from pathlib import Path
import os
import time

import lmdb
import pytest

from ipdb import _strkeys, _strkeys_negidx

# 三个域名键(一个两行)+ 200 个不存在的键候选种子源
_KEYS = ["dup.example", "third.example", "ünïcode.example"]
_ROWS = [
    ("dup.example", {"src": "x"}),
    ("dup.example", {"src": "y"}),
    ("third.example", {"src": "z"}),
    ("ünïcode.example", {"src": "w"}),
]


def _make_store(base: Path) -> None:
    epoch_dir = base.parent / f"{base.name}.1"
    env = lmdb.open(str(epoch_dir), map_size=1 << 22, subdir=True, max_dbs=2)
    seqs: dict = {}
    entries = []
    for canonical, ev in _ROWS:
        seq = seqs.get(canonical, 0)
        seqs[canonical] = seq + 1
        entries.append((_strkeys._db_key(canonical, seq),
                        _strkeys._db_value(canonical, ev)))
    entries.sort(key=lambda e: e[0])
    with env.begin(write=True) as txn:
        for k, v in entries:
            assert txn.put(k, v, append=True)
    env.sync(True)
    env.close()
    (base.parent / f"{base.name}.ptr").write_text("1\n")
    (base.parent / f"{base.name}.count").write_text(f"{len(_ROWS)}\n")


@pytest.fixture()
def store(tmp_path):
    base = tmp_path / "a.csv.strkeys.lmdb"
    _make_store(base)
    return base


def _absent_keys(n=200):
    return [f"absent-{i:04d}.example" for i in range(n)]


def test_contains_matches_scan_and_absent(store):
    _strkeys_negidx.build(store)
    _strkeys_negidx._CACHE.clear()
    scanned = _strkeys.scan_canonical_keys(store)
    for key in scanned:
        assert _strkeys_negidx.contains(store, key) is True
    for key in _absent_keys():
        assert _strkeys_negidx.contains(store, key) is False


def test_missing_or_bad_length_sidecar_is_unknown(store, monkeypatch):
    monkeypatch.setenv(_strkeys_negidx.ENV_VAR, "1")
    # 文件缺 → None,read_rows 照常返回
    assert _strkeys_negidx.contains(store, "dup.example") is None
    assert _strkeys.read_rows(store, "dup.example") is not None
    assert len(_strkeys.read_rows(store, "dup.example")) == 2
    # 长度不是 8 的倍数 → None
    _strkeys_negidx.build(store)
    p = _strkeys_negidx.side_path(store, 1)
    p.write_bytes(p.read_bytes() + b"\x01\x02\x03")
    _strkeys_negidx._CACHE.clear()
    assert _strkeys_negidx.contains(store, "dup.example") is None


def test_wrong_epoch_is_unknown_then_rebuild(store):
    _strkeys_negidx.build(store)
    good = _strkeys_negidx.side_path(store, 1)
    fake = good.parent / f"{good.name.replace('.negidx.1.', '.negidx.9.')}"
    good.rename(fake)
    _strkeys_negidx._CACHE.clear()
    assert _strkeys_negidx.contains(store, "dup.example") is None
    _strkeys_negidx.build(store)
    _strkeys_negidx._CACHE.clear()
    assert _strkeys_negidx.contains(store, "dup.example") is True


def test_read_rows_switch_on_off_identical(store, monkeypatch):
    all_keys = sorted(_strkeys.scan_canonical_keys(store)) + _absent_keys()
    monkeypatch.delenv(_strkeys_negidx.ENV_VAR, raising=False)
    off = [_strkeys.read_rows(store, k) for k in all_keys]
    monkeypatch.setenv(_strkeys_negidx.ENV_VAR, "1")
    monkeypatch.setenv(_strkeys_negidx.DIR_VAR, str(store.parent))
    _strkeys_negidx.build(store)
    _strkeys_negidx._CACHE.clear()
    on = [_strkeys.read_rows(store, k) for k in all_keys]
    assert on == off
    assert all(r == [] for k, r in zip(all_keys, on)
               if k in _absent_keys())


def test_build_removes_old_epoch_sidecar_only(store):
    p = _strkeys_negidx.side_path(store, 1)
    bystander = p.parent / "unrelated.txt"
    bystander.write_text("keep me")
    _strkeys_negidx.build(store)
    # 伪造一个旧纪元边车再重建,应被删;无关文件还在
    old = _strkeys_negidx.side_path(store, 0)
    old.write_bytes(b"\x00" * 8)
    _strkeys_negidx.build(store)
    assert not old.exists()
    assert p.exists()
    assert bystander.exists()


# ── OCR-2200-1:边车 I/O 不兜错违背「不知道就照旧问 LMDB」契约 ────────


def test_load_returns_none_when_sidecar_missing(store, monkeypatch):
    """文件缺(含被并发删除,stat ENOENT)→ None 回落。"""
    monkeypatch.setenv(_strkeys_negidx.ENV_VAR, "1")
    _strkeys_negidx._CACHE.clear()
    assert _strkeys_negidx.load(store) is None
    assert _strkeys_negidx.contains(store, "dup.example") is None  # 不知道 → 回落


@pytest.mark.skipif(hasattr(os, "geteuid") and os.geteuid() == 0,
                    reason="root 读得了 chmod 000 的文件,chmod 法不可用")
def test_load_returns_none_when_sidecar_unreadable(store, monkeypatch):
    _strkeys_negidx.build(store)
    _strkeys_negidx._CACHE.clear()
    p = _strkeys_negidx.side_path(store, 1)
    p.chmod(0o000)
    try:
        assert _strkeys_negidx.load(store) is None
    finally:
        p.chmod(0o644)
    # 回落面:LMDB 侧扫描照常给出键,contains 只回「不知道」不炸
    assert "dup.example" in _strkeys.scan_canonical_keys(store)


def test_lib_mtime_rewind_invalidates_sidecar(store, monkeypatch):
    """内容绑定(review-old-protos-r3 #2200 P1):边车文件头记建表时
    data.mdb 的 (st_mtime_ns, st_size),与现役库不等即作废——保留 mtime
    的备份还原(库被换回旧内容、纪元号没变)挡不住 mtime 比较法,必须
    比头。库 mtime 拨回边车之前 → 回 None 照旧问 LMDB,不静默丢证据。"""
    monkeypatch.setenv(_strkeys_negidx.ENV_VAR, "1")
    _strkeys_negidx.build(store)
    _strkeys_negidx._CACHE.clear()
    assert _strkeys_negidx.contains(store, "absent-0000.example") is False
    # 把 data.mdb 的 mtime 拨回边车建成之前(模拟保留 mtime 的还原)
    from ipdb._sources import _lmdb
    data_mdb = _lmdb.env_dir(store, 1) / "data.mdb"
    past = time.time() - 10
    os.utime(data_mdb, (past, past))
    _strkeys_negidx._CACHE.clear()
    assert _strkeys_negidx.contains(store, "dup.example") is None


# ── #2213:扫描失败不落可信空边车;空结果要有出处 ──────────────────────


def test_build_scan_failure_leaves_no_trusted_sidecar(store, monkeypatch):
    """扫描中途抛异常 → 删半成品、不切换指针、原样抛出(#2213);
    不落任何可信边车文件。"""
    real = _strkeys.iter_canonical_keys

    def flaky(base):
        it = real(base)
        yield next(it)
        raise RuntimeError("scan boom")

    monkeypatch.setattr(_strkeys, "iter_canonical_keys", flaky)
    with pytest.raises(RuntimeError, match="scan boom"):
        _strkeys_negidx.build(store)
    assert not _strkeys_negidx.side_path(store, 1).exists()
    assert not list(store.parent.glob("*.new.*"))          # 无半成品
    assert (store.parent / f"{store.name}.ptr").read_text().strip() == "1"


def test_build_empty_scan_with_nonempty_store_raises(store, monkeypatch):
    """iter_canonical_keys 静默 yield 空(#2280 同病)而键库有条目
    → build 拒建(同 #2279/_keytable.py 口径),不落空边车。"""
    monkeypatch.setattr(_strkeys, "iter_canonical_keys", lambda base: iter(()))
    with pytest.raises(RuntimeError, match="got 0 keys"):
        _strkeys_negidx.build(store)
    assert not _strkeys_negidx.side_path(store, 1).exists()


def test_load_rejects_empty_sidecar_when_store_nonempty(store,
                                                        monkeypatch, caplog):
    """空边车 + 键库有条目 → load 拒用(回 None 照旧问 LMDB)并告警
    一次;第二次不再重复告警。"""
    import logging
    import struct as _struct
    from ipdb._sources import _lmdb

    monkeypatch.setenv(_strkeys_negidx.ENV_VAR, "1")
    _strkeys_negidx.build(store)
    p = _strkeys_negidx.side_path(store, 1)
    st = (_lmdb.env_dir(store, 1) / "data.mdb").stat()
    # 伪造成「扫描 0 条、命中 0 条、键库 4 条」的边车(锚正确)
    p.write_bytes(_struct.pack(_strkeys_negidx._HEADER_FMT2,
                               st.st_mtime_ns, st.st_size, 0, 0, 4))
    _strkeys_negidx._CACHE.clear()
    _strkeys_negidx._WARNED.clear()
    with caplog.at_level(logging.WARNING,
                         logger="ipdb._strkeys_negidx"):
        assert _strkeys_negidx.load(store) is None
        assert _strkeys_negidx.contains(store, "dup.example") is None
        assert any("empty sidecar" in r.message for r in caplog.records)
        caplog.clear()
        assert _strkeys_negidx.load(store) is None
        assert not caplog.records                # 告警一次


def test_load_rejects_old_header_sidecar_with_warning(store, monkeypatch,
                                                      caplog):
    """旧 16 字节头(#2213 之前)= 无出处,拒用并告警一次。"""
    import logging
    import struct as _struct
    from ipdb._sources import _lmdb

    monkeypatch.setenv(_strkeys_negidx.ENV_VAR, "1")
    _strkeys_negidx.build(store)
    p = _strkeys_negidx.side_path(store, 1)
    st = (_lmdb.env_dir(store, 1) / "data.mdb").stat()
    p.write_bytes(_struct.pack(_strkeys_negidx._HEADER_FMT,
                               st.st_mtime_ns, st.st_size))
    _strkeys_negidx._CACHE.clear()
    _strkeys_negidx._WARNED.clear()
    with caplog.at_level(logging.WARNING,
                         logger="ipdb._strkeys_negidx"):
        assert _strkeys_negidx.load(store) is None
        assert any("provenance" in r.message for r in caplog.records)


def test_empty_store_allows_empty_sidecar(tmp_path, monkeypatch):
    """键库真 0 条(entries == 0)→ 允许空边车,contains 回 False。"""
    base = tmp_path / "empty.csv.strkeys.lmdb"
    epoch_dir = base.parent / f"{base.name}.1"
    env = lmdb.open(str(epoch_dir), map_size=1 << 22, subdir=True, max_dbs=2)
    env.sync(True)
    env.close()
    (base.parent / f"{base.name}.ptr").write_text("1\n")
    (base.parent / f"{base.name}.count").write_text("0\n")
    monkeypatch.setenv(_strkeys_negidx.ENV_VAR, "1")
    r = _strkeys_negidx.build(base)
    assert r["n"] == 0
    _strkeys_negidx._CACHE.clear()
    assert _strkeys_negidx.load(base) is not None
    assert _strkeys_negidx.contains(base, "absent.example") is False


def test_bad_sidecar_rejected_and_deleted_every_round(store, monkeypatch,
                                                      caplog):
    """评审通报(#2213,同 review-2280-r2 P1-1):空边车探针不能只挂
    现做分支——复用(落盘后)每轮 load 都重探、都拒用、都告警,并把
    这份空边车删掉;连建三次每次都拒绝(fresh 状态)。"""
    import logging
    import struct as _struct
    from ipdb._sources import _lmdb

    monkeypatch.setenv(_strkeys_negidx.ENV_VAR, "1")
    _strkeys_negidx.build(store)
    p = _strkeys_negidx.side_path(store, 1)
    st = (_lmdb.env_dir(store, 1) / "data.mdb").stat()
    empty_hdr = _struct.pack(_strkeys_negidx._HEADER_FMT2,
                             st.st_mtime_ns, st.st_size, 0, 0, 4)
    # 建侧:静默空扫描连建三次,每次都拒建
    monkeypatch.setattr(_strkeys, "iter_canonical_keys", lambda b: iter(()))
    for i in range(3):
        with pytest.raises(RuntimeError, match="got 0 keys"):
            _strkeys_negidx.build(store)
    monkeypatch.undo()
    monkeypatch.setenv(_strkeys_negidx.ENV_VAR, "1")
    # 读侧:同一份空边车连探三轮,每轮都拒用 + 告警 + 文件被删
    for i in range(3):
        p.write_bytes(empty_hdr)
        _strkeys_negidx._CACHE.clear()
        _strkeys_negidx._WARNED.clear()
        with caplog.at_level(logging.WARNING,
                             logger="ipdb._strkeys_negidx"):
            assert _strkeys_negidx.load(store) is None
        assert any("empty sidecar" in r.message for r in caplog.records)
        assert not p.exists()                    # 拒用时当场删掉
