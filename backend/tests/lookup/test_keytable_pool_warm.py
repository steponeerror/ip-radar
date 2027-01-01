"""批池指纹 + 保温清单接键表(#2221 T28,父票 #2195;任务书 task-T28.md §4.4):

① `_batch_pool._epoch_fingerprint` 开关开且 ptr 有纪元时追加
`("__keytable__", <纪元>)`,开关关零副作用;`_ensure_fresh_registry`
指纹变化分支里键表同分支对账(先对账后更新锚)。② `_warm.keytable_files`
回必驻三文件;③ `_keytable._build_now` 成功分支保温收尾恰一次。
写法范本 = test_segtable_lookup.py(对账)与 test_keytable_rebuild.py
(_build_now 桩)。
"""

from __future__ import annotations

import logging
import subprocess
import threading

import pytest

from ipdb import _batch_pool as bp
from ipdb import _keytable as kt
from ipdb import _warm
from ipdb._sources import _lmdb


@pytest.fixture(autouse=True)
def _reset_fp(monkeypatch):
    """指纹缓存清空(含自动清的邻居,收尾再清一次防串测试)。"""
    monkeypatch.delenv("IP_RADAR_KEYTABLE", raising=False)
    monkeypatch.delenv(kt.DIR_VAR, raising=False)
    bp._fp_cache["entry"] = None
    yield
    bp._fp_cache["entry"] = None


def _no_current_epoch(*a, **k):
    raise AssertionError("keytable current_epoch must not be called")


# ---------------------------------------------------------------- 指纹 ----


def test_fingerprint_unchanged_when_disabled(monkeypatch):
    """开关关:指纹零副作用——current_epoch 不该被调,指纹里也没有
    __keytable__ 项(与旧口径逐字相同,任务书 §4.4 测试 1)。"""
    monkeypatch.setattr(kt, "current_epoch", _no_current_epoch)
    fp = bp._epoch_fingerprint()
    assert all(item[0] != "__keytable__" for item in fp if isinstance(item, tuple))


def test_fingerprint_includes_epoch(monkeypatch):
    """开关开:current_epoch 桩回 7 → 指纹含 ("__keytable__", "7");
    桩回 None(没建过)→ 不含(任务书 §4.4 测试 2)。"""
    monkeypatch.setenv("IP_RADAR_KEYTABLE", "1")
    monkeypatch.setattr(kt, "current_epoch", lambda root=None: 7)
    fp = bp._epoch_fingerprint()
    assert ("__keytable__", "7") in fp
    bp._fp_cache["entry"] = None
    monkeypatch.setattr(kt, "current_epoch", lambda root=None: None)
    fp = bp._epoch_fingerprint()
    assert all(item[0] != "__keytable__" for item in fp if isinstance(item, tuple))


def test_ensure_fresh_reconciles_keytable(monkeypatch):
    """指纹变化分支:键表 reconcile_all_sources 恰一次,且调用点在
    指纹锚更新之前(锚仍是旧值;变异「对账挪到更新锚之后」在此红,
    任务书 §4.4 测试 3 + 变异自查 ①)。"""
    monkeypatch.setenv("IP_RADAR_KEYTABLE", "1")
    calls = []

    def _recon():
        calls.append(bp._POOL_EPOCH_FP)   # 调用时锚应仍为旧值(None)

    monkeypatch.setattr(kt, "reconcile_all_sources", _recon)
    # 强制进变化分支:锚直赋(try/finally 还原,不走 monkeypatch——私名
    # patch 基线只许降不许升 #557;同款手法见 test_segtable_lookup 的
    # test_batch_pool_worker_reconcile_on_fingerprint_change)
    anchor_saved = bp._POOL_EPOCH_FP
    fp_cache_saved = bp._fp_cache["entry"]
    bp._POOL_EPOCH_FP = None
    bp._fp_cache["entry"] = None
    try:
        bp._ensure_fresh_registry()
    finally:
        bp._POOL_EPOCH_FP = anchor_saved
        bp._fp_cache["entry"] = fp_cache_saved
    assert calls == [None]


# ---------------------------------------------------------------- 清单 ----


def _stage_keytable(root, epoch, names):
    """tmp 数据目录里手放一个纪元目录 + ptr(_write_staged 同生产口径)。"""
    d = root / f"keytable.keys.{epoch}"
    d.mkdir(parents=True, exist_ok=True)
    for n in names:
        (d / n).write_bytes(b"")
    _lmdb._write_staged(_lmdb.ptr_path(kt.table_base(root)), str(epoch))
    return d


_KEYTABLE_FILES = ("kbloom.bin", "sparse.idx", "ebloom.bin")


def test_keytable_files(monkeypatch, tmp_path, caplog):
    """keytable_files():有表回三个存在的路径;开关关回 [];ptr 缺回
    [];少一个文件回两个 + warning(任务书 §4.4 测试 4 + 变异自查 ②
    ——清单混进 keys.bin 必红)。"""
    monkeypatch.setenv("IP_RADAR_DATA_DIR", str(tmp_path))
    # 开关关:零副作用,连 ptr 都不读。
    assert _warm.keytable_files() == []
    monkeypatch.setenv("IP_RADAR_KEYTABLE", "1")
    assert _warm.keytable_files() == []          # ptr 缺
    _stage_keytable(tmp_path, 3, _KEYTABLE_FILES + ("keys.bin",))
    files = _warm.keytable_files()
    # keys.bin 在纪元目录里真实存在,但按需 mmap、不进保温清单——混进
    # 清单的变异在此红(任务书 §4.4 变异自查 ②)。
    assert [p.name for p in files] == list(_KEYTABLE_FILES)
    assert all(p.exists() for p in files)
    (tmp_path / "keytable.keys.3" / "ebloom.bin").unlink()
    with caplog.at_level(logging.WARNING, logger="ipdb._warm"):
        files = _warm.keytable_files()
    assert [p.name for p in files] == ["kbloom.bin", "sparse.idx"]
    assert any("stat failed" in r.getMessage() for r in caplog.records)
    # DIR_VAR 把表根指到另一目录 → 清单跟过去(review-T28-r1 P1:
    # keytable_files 写死缺省数据目录的变异在此红)。
    other = tmp_path / "kt-other"
    _stage_keytable(other, 5, _KEYTABLE_FILES)
    monkeypatch.setenv(kt.DIR_VAR, str(other))
    files = _warm.keytable_files()
    assert [p.name for p in files] == list(_KEYTABLE_FILES)
    assert all(p.parent == other / "keytable.keys.5" for p in files)


def test_current_epoch_reads_dirvar_root(monkeypatch, tmp_path):
    """current_epoch() 走 _resolve_root:DIR_VAR 指表时读该根的 ptr
    (review-T28-r2 P2——写死缺省数据目录的变异在此红)。"""
    monkeypatch.setenv("IP_RADAR_DATA_DIR", str(tmp_path))
    _stage_keytable(tmp_path, 3, _KEYTABLE_FILES)
    assert kt.current_epoch() == 3
    other = tmp_path / "kt-other"
    _stage_keytable(other, 5, _KEYTABLE_FILES)
    monkeypatch.setenv(kt.DIR_VAR, str(other))
    assert kt.current_epoch() == 5


# ---------------------------------------------------------------- 收尾 ----


class _FakeProc:
    """建表子进程桩(test_keytable_rebuild.py 同款)。"""

    def __init__(self, rc=0, out=b"ok"):
        self._rc, self._out = rc, out
        self.returncode = rc

    def poll(self):
        return self.returncode

    def terminate(self):
        pass

    def kill(self):
        pass

    def wait(self, timeout=None):
        return self.returncode

    def communicate(self, timeout=None):
        return (self._out, None)


def test_build_now_warms_after_success(monkeypatch):
    """_build_now 成功分支:保温收尾恰一次、参数 = keytable_files() 的
    返回;变异「成功分支不整读」在此红(任务书 §4.4 测试 5 + 变异自查 ③)。"""
    sentinel = [object()]
    monkeypatch.setattr(kt, "get_view", lambda root=None: object())
    monkeypatch.setattr(_warm, "enabled", lambda: True)
    monkeypatch.setattr(_warm, "keytable_files", lambda: sentinel)
    warms = []
    monkeypatch.setattr(_warm, "warm_files", lambda paths: warms.append(paths))
    assert kt._build_now(threading.Event(),
                         _spawn=lambda root: _FakeProc(0, b"ok")) is True
    assert warms == [sentinel]
    with kt._pending_lock:
        assert "__retry__" not in kt._pending
