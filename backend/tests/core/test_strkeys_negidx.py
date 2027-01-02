# P3 原型「键库负查找边车文件」(伞票 #2195):build / load / contains /
# read_rows 开关。合成键库照 test_strkeys_format2_read.py 的 _make_store
# 办法手工拼(不走写侧)。
from pathlib import Path
import os
import time

import lmdb
import pytest

from ipdb import _strkeys
from ipdb._strkeys import _strkeys_negidx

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
    """扫描中途抛异常 → 删半成品、原样抛出(#2213);不落任何可信边车
    文件;旧纪元边车不在回滚面里,md5 不变(review-2284-r1 P3-5:指针
    断言删——build 从不写 .ptr,恒真断言不是证据)。"""
    import hashlib
    real = _strkeys.iter_canonical_keys

    def flaky(base):
        it = real(base)
        yield next(it)
        raise RuntimeError("scan boom")

    # 旧纪元边车先落盘,记录 md5
    old = _strkeys_negidx.side_path(store, 0)
    old.write_bytes(b"\x00" * 48)
    old_md5 = hashlib.md5(old.read_bytes()).hexdigest()
    monkeypatch.setattr(_strkeys, "iter_canonical_keys", flaky)
    with pytest.raises(RuntimeError, match="scan boom"):
        _strkeys_negidx.build(store)
    assert not _strkeys_negidx.side_path(store, 1).exists()
    assert not list(store.parent.glob("*.new.*"))          # 无半成品
    assert hashlib.md5(old.read_bytes()).hexdigest() == old_md5


def test_build_write_failure_keeps_old_sidecar(store, monkeypatch):
    """写盘中抛(review-2284-r1 读数待补项;seam 用 os.fsync,array
    .tofile 不可 monkeypatch)→ 原样抛出、旧边车 md5 不变、无半成品。"""
    import hashlib

    def boom(fd):
        raise OSError(28, "No space left on device")

    _strkeys_negidx.build(store)
    p = _strkeys_negidx.side_path(store, 1)
    good_md5 = hashlib.md5(p.read_bytes()).hexdigest()
    monkeypatch.setattr(os, "fsync", boom)
    with pytest.raises(OSError, match="No space left on device"):
        _strkeys_negidx.build(store)
    assert hashlib.md5(p.read_bytes()).hexdigest() == good_md5
    assert not list(store.parent.glob("*.new.*"))


def test_build_empty_scan_with_nonempty_store_raises(store, monkeypatch):
    """iter_canonical_keys 静默 yield 空(#2280 同病)而键库有条目
    → build 拒建(同 #2279/_keytable/__init__.py 口径),不落空边车。"""
    monkeypatch.setattr(_strkeys, "iter_canonical_keys", lambda base: iter(()))
    with pytest.raises(RuntimeError, match="got 0 keys"):
        _strkeys_negidx.build(store)
    assert not _strkeys_negidx.side_path(store, 1).exists()


def test_load_rejects_empty_sidecar_when_store_nonempty(store,
                                                        monkeypatch, caplog):
    """空边车 + 键库有条目 → load 拒用(回 None 照旧问 LMDB)并告警
    一次;文件被拒用后当场删掉,第二次 load 走「文件已缺」不再告警。"""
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
                         logger="ipdb._strkeys._strkeys_negidx"):
        assert _strkeys_negidx.load(store) is None
        assert _strkeys_negidx.contains(store, "dup.example") is None
        assert any("empty sidecar" in r.message for r in caplog.records)
        caplog.clear()
        assert _strkeys_negidx.load(store) is None
        assert not p.exists()                    # 拒用时当场删档
        assert not caplog.records                # 文件已缺,不再告警


def test_load_rejects_legacy_header_with_digests(store, monkeypatch, caplog):
    """OCR-2284-1(review-2284-r1 P2-1):旧 16 字节头 + ≥3 条摘要
    (size ≥ 40)混过尺寸门,锚 16 字节相同,n_hdr 读到第一条摘要
    前 8 字节 → n 与数组长度不符。此前静默回 None 不告警;修复后拒用
    且告警恰一条("rebuild needed"),第二次不再重复。"""
    import logging
    import struct
    from ipdb._sources import _lmdb

    monkeypatch.setenv(_strkeys_negidx.ENV_VAR, "1")
    _strkeys_negidx.build(store)
    p = _strkeys_negidx.side_path(store, 1)
    st = (_lmdb.env_dir(store, 1) / "data.mdb").stat()
    # 伪造成旧头格式:锚(16 字节,与库同)+ 原数组正文(3 条摘要),
    # 总 40 字节,过尺寸门
    body = p.read_bytes()[_strkeys_negidx._HEADER_LEN2:]
    assert len(body) >= 24                 # ≥3 条摘要(≥3 键)
    p.write_bytes(struct.pack(_strkeys_negidx._HEADER_FMT,
                              st.st_mtime_ns, st.st_size) + body)
    _strkeys_negidx._CACHE.clear()
    _strkeys_negidx._WARNED.clear()
    with caplog.at_level(logging.WARNING,
                         logger="ipdb._strkeys._strkeys_negidx"):
        assert _strkeys_negidx.load(store) is None
        assert _strkeys_negidx.contains(store, "dup.example") is None
        assert sum("rebuild needed" in r.message
                   for r in caplog.records) == 1
        caplog.clear()
        assert _strkeys_negidx.load(store) is None
        assert not caplog.records                # 告警一次


def test_load_rejects_short_header_without_struct_error(store, monkeypatch,
                                                       caplog):
    """OCR-2284-2(review-2284-r1 P3-2):stat 报的 size ≥ 40(尺寸门
    通过)而真读到的头不足 40 字节(stat 之后文件被换短)→ 不穿出
    struct.error,按「头不对」拒用告警,照旧问 LMDB。16 字节旧头文件
    + 谎报 st_size 的 stat 触发。"""
    import logging
    import struct
    from pathlib import Path as _Path
    from ipdb._sources import _lmdb

    monkeypatch.setenv(_strkeys_negidx.ENV_VAR, "1")
    _strkeys_negidx.build(store)
    p = _strkeys_negidx.side_path(store, 1)
    st = (_lmdb.env_dir(store, 1) / "data.mdb").stat()
    # 真文件 = 16 字节旧头(锚正确,与锚比对那关要过)
    p.write_bytes(struct.pack(_strkeys_negidx._HEADER_FMT,
                              st.st_mtime_ns, st.st_size))
    real_stat = _Path.stat

    def lying_stat(self, *a, **kw):
        r = real_stat(self, *a, **kw)
        if self.name.endswith(".u64"):
            r = type("S", (), {"st_size": 48})()   # 只用到 st_size
        return r

    monkeypatch.setattr(_Path, "stat", lying_stat)
    _strkeys_negidx._CACHE.clear()
    _strkeys_negidx._WARNED.clear()
    with caplog.at_level(logging.WARNING,
                         logger="ipdb._strkeys._strkeys_negidx"):
        assert _strkeys_negidx.load(store) is None
        assert any("short header" in r.message for r in caplog.records)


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
                         logger="ipdb._strkeys._strkeys_negidx"):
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
    """同一份坏边车每轮 load 都拒、不是只在首轮(review-2284-r1 P3-4:
    旧写法每轮重写文件 + 清缓存,退化为测试 3 跑三遍,无判别力)。
    文件只在第一轮前写一次,三轮中间不清 _CACHE、不清 _WARNED:三轮都
    回 None 且告警恰一条(第一轮拒用时当场删档,后两轮走文件缺路径)。"""
    import logging
    import struct as _struct
    from ipdb._sources import _lmdb

    monkeypatch.setenv(_strkeys_negidx.ENV_VAR, "1")
    _strkeys_negidx.build(store)
    p = _strkeys_negidx.side_path(store, 1)
    st = (_lmdb.env_dir(store, 1) / "data.mdb").stat()
    p.write_bytes(_struct.pack(_strkeys_negidx._HEADER_FMT2,
                               st.st_mtime_ns, st.st_size, 0, 0, 4))
    _strkeys_negidx._CACHE.clear()
    _strkeys_negidx._WARNED.clear()
    with caplog.at_level(logging.WARNING,
                         logger="ipdb._strkeys._strkeys_negidx"):
        for i in range(3):
            assert _strkeys_negidx.load(store) is None
            assert _strkeys_negidx.contains(store, "dup.example") is None
        assert not p.exists()                    # 拒用时当场删掉
        assert sum("empty sidecar" in r.message
                   for r in caplog.records) == 1
