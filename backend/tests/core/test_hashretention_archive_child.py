"""#2195 原型 P3:归档轮挪到子进程车道(开关 IP_RADAR_RETENTION_ARCHIVE_SUBPROCESS,
缺省关)。钉三层:
- C1 对照:主进程开着留档写环境时,同进程 lookup_all 抛 RetentionUnavailable
  (改动前每次归档期间都发生、留档行被静默丢的病);
- C2–C5 / C9:子进程监督协议(假命令测 OK / 非 0 退 / stop 终止 / 停顿线 / stop_seed);
- C6 / C7:真子进程端到端(一轮跑完可查、SIGTERM 写死哨兵后下一轮续做);
- C8:开关缺省关 = 走进程内 archive_source_keys,行为不变。

私源、证据桩与建库写法照 tests/core/test_strkeys.py 与
test_hashretention_hook.py 的 test_streaming_archive_memory_growth_under_64mb。
"""
import logging
import subprocess
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

import psutil
import pytest

from ipdb import _revindex, _strkeys
from ipdb._hashretention import _hook
from ipdb._hashretention._layout import (MAP_SIZE_START, RetentionUnavailable,
                                         default_root, index_base, lag_path,
                                         read_meta)
from ipdb._hashretention._query import lookup_all
from ipdb._hashretention._store import RetentionStore, verify

from tests.core.test_strkeys import _Ev, _FakeSrc

FIXED_NOW = datetime(2026, 12, 29, 12, 0, tzinfo=timezone.utc)
SWITCH = "IP_RADAR_RETENTION_ARCHIVE_SUBPROCESS"


def _hash_rows(n):
    return [(f"md5:{i:032x}", _Ev({"classification_type": "c2-server",
                                   "verdict": "malicious"}))
            for i in range(n)]


def _stage(tmp_path, rows):
    monkey_src = _FakeSrc(tmp_path, rows)
    staged = _strkeys.stage_keys(monkey_src)
    assert staged is not None
    staged.commit()
    return monkey_src


@pytest.fixture(autouse=True)
def _no_revindex(monkeypatch):
    monkeypatch.setenv(_revindex.SWITCH_ENV, "0")   # 照 64MB 用例口径,关反查索引


def test_c1_write_env_blocks_same_process_lookup(tmp_path):
    """对照:写环境开着时同进程 lookup_all 抛 RetentionUnavailable;关了再查成功。"""
    src = _stage(tmp_path, _hash_rows(5))
    root = tmp_path / "hash-retention"
    rep = _hook.archive_source_keys(src, root=root, round_at=FIXED_NOW,
                                    store=RetentionStore(root))
    assert rep is not None
    key = _hash_rows(1)[0][0]
    from ipdb._sources import _lmdb as _db
    ep_dir = _db.env_dir(index_base(root), 1)
    from ipdb._hashretention._index import open_env_write
    env, _sdb, _edb = open_env_write(ep_dir, MAP_SIZE_START)
    try:
        with pytest.raises(RetentionUnavailable):
            lookup_all(root, key)
    finally:
        env.close()
    assert lookup_all(root, key)        # 关掉写环境后照常可查


def test_c2_protocol_ok_line(tmp_path):
    src = _stage(tmp_path, _hash_rows(1))
    argv = [sys.executable, "-c", "print('OK {}')"]
    rep = _hook.archive_in_subprocess(
        src, root=tmp_path / "rr", argv=argv)
    assert rep == {}


def test_c3_protocol_failure_nonzero_exit(tmp_path, caplog):
    src = _stage(tmp_path, _hash_rows(1))
    argv = [sys.executable, "-c",
            "import sys; sys.stderr.write('Traceback (most recent call "
            "last):\\nboom\\n'); sys.exit(3)"]
    with caplog.at_level(logging.ERROR,
                         logger="ipdb._hashretention._hook"):
        rep = _hook.archive_in_subprocess(
            src, root=tmp_path / "rr", argv=argv)
    assert rep is None
    assert any(r.levelno == logging.ERROR and "boom" in r.getMessage()
               for r in caplog.records)


def test_c4_stop_event_terminates_child(tmp_path):
    src = _stage(tmp_path, _hash_rows(1))
    argv = [sys.executable, "-c", "import time; time.sleep(60)"]
    stop_event = threading.Event()
    threading.Timer(0.5, stop_event.set).start()
    t0 = time.monotonic()
    rep = _hook.archive_in_subprocess(
        src, root=tmp_path / "rr", argv=argv, stop_event=stop_event)
    elapsed = time.monotonic() - t0
    assert rep is None
    assert elapsed < 5.0
    with _hook._archive_children_lock:
        pids = list(_hook._archive_children)
    assert all(not psutil.pid_exists(p) for p in pids)


def test_c5_quiet_line_kills_silent_child(tmp_path, monkeypatch, caplog):
    monkeypatch.setenv("IP_RADAR_REBUILD_QUIET_MAX_MIN", "0.02")  # ≈1.2 秒
    src = _stage(tmp_path, _hash_rows(1))
    argv = [sys.executable, "-c",
            "print('hi', flush=True); import time; time.sleep(60)"]
    with caplog.at_level(logging.ERROR,
                         logger="ipdb._hashretention._hook"):
        t0 = time.monotonic()
        rep = _hook.archive_in_subprocess(
            src, root=tmp_path / "rr", argv=argv)
        elapsed = time.monotonic() - t0
    assert rep is None
    assert elapsed < 15.0
    assert any("静默" in r.getMessage() for r in caplog.records)


def test_c6_end_to_end_subprocess_round(tmp_path, monkeypatch):
    """开关开 + 真子进程:一轮跑完、父进程查得到、verify 过、无残留登记。"""
    monkeypatch.setenv(SWITCH, "1")
    src = _stage(tmp_path, _hash_rows(20))
    root = tmp_path / "hash-retention"
    seeded = _hook.seed_unarchived_sources([src], root=root)
    assert seeded == [src.name]
    key = _hash_rows(1)[0][0]
    assert lookup_all(root, key)
    code, _lines = verify(root)
    assert code == 0
    assert not lag_path(root).exists()
    meta = read_meta(root)
    assert not meta.get("in_progress")


def test_c7_sigterm_writes_dead_sentinel_then_resume(tmp_path, monkeypatch):
    """慢轮对子进程发 stop(SIGTERM):登记写成死哨兵(pid 0)或已清,
    下一轮能续做完。"""
    monkeypatch.setenv(SWITCH, "1")
    rows = _hash_rows(30_000)
    src = _stage(tmp_path, rows)
    root = tmp_path / "hash-retention"
    stop_event = threading.Event()
    result: dict = {}

    def _run():
        result["rep"] = _hook.archive_in_subprocess(
            src, root=root, stop_event=stop_event)

    t = threading.Thread(target=_run, daemon=True)
    t.start()
    # 等子进程真的进了 apply_round(in_progress 登记落盘)再停,免得
    # 「还没开始写 meta 就被杀」把死哨兵断言空转。
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        try:
            meta = read_meta(root)
        except Exception:                # noqa: BLE001 — meta 还没落盘
            meta = {}
        if isinstance(meta.get("in_progress"), dict) \
                and src.name in meta["in_progress"]:
            break
        time.sleep(0.1)
    else:
        pytest.fail("child never wrote in_progress journal")
    stop_event.set()
    t.join(timeout=120)
    assert not t.is_alive()
    assert result["rep"] is None
    meta = read_meta(root)
    rec = (meta.get("in_progress") or {}).get(src.name)
    assert rec is None or rec.get("pid") == 0
    # 下一轮续做完:verify 过,登记清掉。
    seeded = _hook.seed_unarchived_sources([src], root=root)
    assert seeded == [src.name]
    code, _lines = verify(root)
    assert code == 0
    assert not (read_meta(root).get("in_progress") or {})


def test_c8_switch_default_off_uses_inprocess_runner(tmp_path, monkeypatch):
    """开关不设 → seed 走进程内 archive_source_keys(公开名 spy 截获);
    开关开 + runner 显式传 → runner 被调(公开关键字缝)。"""
    src = _stage(tmp_path, _hash_rows(3))
    root = tmp_path / "rr"
    calls: list = []
    real = _hook.archive_source_keys

    def _spy(s, **kw):
        calls.append(s)
        return real(s, **kw)

    monkeypatch.setattr(_hook, "archive_source_keys", _spy)
    assert _hook.seed_unarchived_sources([src], root=root) == [src.name]
    assert calls == [src]               # 走了进程内入口,没起子进程

    calls.clear()
    monkeypatch.setenv(SWITCH, "1")

    def _runner(s, *, root, round_at=None):
        calls.append(s)
        return None

    root2 = tmp_path / "rr2"
    assert _hook.seed_unarchived_sources([src], root=root2,
                                         runner=_runner) == []
    assert calls == [src]


def test_c9_stop_seed_terminates_child(tmp_path):
    src = _stage(tmp_path, _hash_rows(1))
    argv = [sys.executable, "-c", "import time; time.sleep(60)"]
    result: dict = {}

    def _run():
        result["rep"] = _hook.archive_in_subprocess(
            src, root=tmp_path / "rr", argv=argv)

    t = threading.Thread(target=_run, daemon=True)
    t.start()
    deadline = time.monotonic() + 5
    with _hook._archive_children_lock:
        while not _hook._archive_children and time.monotonic() < deadline:
            _hook._archive_children_lock.release()
            time.sleep(0.05)
            _hook._archive_children_lock.acquire()
        pids = list(_hook._archive_children)
    assert pids
    _hook.stop_seed()
    t.join(timeout=30)
    assert not t.is_alive()
    assert result["rep"] is None
    assert all(not psutil.pid_exists(p) for p in pids)
