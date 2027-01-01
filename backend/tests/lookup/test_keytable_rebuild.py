"""键表调度接线测试(#2221 T26,父票 #2195;任务书 task-T26.md §4.4):

终态钩子只登记 → 计时线程到点 → 等内存阀门 → 子进程建表(桩)→
get_view 换视图。全部走公开缝(TUNING / SPAWN_BUILD / GET_VALVE /
_build_now 的注入参数),不起真子进程(真子进程端到端归 T27 两臂冒烟 /
T29);写法范本 = test_segtable_rebuild.py。
"""

from __future__ import annotations

import io
import logging
import subprocess
import threading
import time

import pytest

from ipdb import _keytable as kt


# ---------------------------------------------------------------- 夹具 ----


@pytest.fixture(autouse=True)
def reset_state(monkeypatch):
    """登记 / 计时 / 视图 / 过期集状态复位 + 收尾停计时线程、清
    _background 里的 keytable 名字(同 test_segtable_rebuild.py 口径)。"""
    monkeypatch.setenv("IP_RADAR_KEYTABLE", "1")
    kt._views.clear()
    kt._stale.clear()
    _clear_pending()
    yield
    kt._timer_stop.set()
    kt._timer_wake.set()
    t = kt._timer_thread
    if t is not None:
        t.join(timeout=10)
    _clear_pending()
    kt._timer_stop.clear()
    kt._timer_wake.clear()
    kt._views.clear()
    kt._stale.clear()
    from ipdb import _background
    for n in [n for n in _background.names() if "keytable" in n]:
        _background.unregister(n)


def _clear_pending():
    with kt._pending_lock:
        kt._pending.clear()
        kt._pending_since = None
        kt._debounce_deadline = 0.0


class _FakeProc:
    """建表子进程桩(同 test_segtable_rebuild.py 的形状)。"""

    def __init__(self, rc=0, out=b"ok", hang=False):
        self._rc, self._out = rc, out
        self.returncode = None
        self.terminated = False
        self._done = threading.Event()
        if not hang:
            self._done.set()

    def poll(self):
        if self._done.is_set() and self.returncode is None:
            self.returncode = self._rc
        return self.returncode

    def terminate(self):
        self.terminated = True
        self._done.set()
        self.returncode = -15

    def kill(self):
        self.terminated = True
        self._done.set()
        self.returncode = -9

    def wait(self, timeout=None):
        self._done.wait(timeout)
        return self.returncode

    def communicate(self, timeout=None):
        if not self._done.wait(timeout):
            raise subprocess.TimeoutExpired(cmd="fake-proc", timeout=timeout)
        if self.returncode is None:
            self.returncode = self._rc
        return (self._out, None)

    @property
    def stdout(self):
        return io.BytesIO(self._out)


def _wait(cond, timeout=5.0, what="condition"):
    dl = time.monotonic() + timeout
    while time.monotonic() < dl:
        if cond():
            return
        time.sleep(0.02)
    assert False, f"timed out waiting for {what}"


# ---------------------------------------------------------------- 钩子 ----


def test_terminal_hook_registers_and_marks_stale(monkeypatch):
    """源任务 done:mark_source_stale 生效 + _pending 含源名 + 不起建表;
    failed / 无 source 不登记(任务书 §4.4 测试 1)。"""
    procs = []
    monkeypatch.setattr(kt, "SPAWN_BUILD",
                        lambda root: procs.append(root) or _FakeProc())
    kt.on_task_terminal({"state": "done", "source": "a"})
    with kt._pending_lock:
        assert "a" in kt._pending
    assert "a" in kt._stale          # T25 的过期集合:该源直问已生效
    assert procs == []
    for task in ({"state": "failed", "source": "b"},
                 {"state": "cancelled", "source": "b"},
                 {"state": "done", "source": ""},
                 {"state": "done"}):
        kt.on_task_terminal(task)
    with kt._pending_lock:
        assert "b" not in kt._pending
    assert "b" not in kt._stale


def test_timer_fires_at_debounce(monkeypatch):
    """登记后到点(去抖窗)建表桩恰好被调一次(任务书 §4.4 测试 2)。"""
    monkeypatch.setattr(kt, "TUNING",
                        {"debounce_s": 0.05, "max_wait_s": 1800.0,
                         "poll_s": 0.05})
    procs = []
    def _spawn(root):
        p = _FakeProc()
        procs.append(p)
        return p
    monkeypatch.setattr(kt, "SPAWN_BUILD", _spawn)
    kt.on_task_terminal({"state": "done", "source": "a"})
    _wait(lambda: len(procs) >= 1, what="build fired")
    _wait(lambda: procs[0].returncode == 0, what="build done")
    with kt._pending_lock:
        assert kt._pending == set()   # 到点快照清空,成功后无重试标记
    n = len(procs)
    time.sleep(0.15)
    assert len(procs) == n            # 不重复建


def test_debounce_extends_on_new_terminal(monkeypatch):
    """到点前再登记 → 截止顺延(桩未被调),到点才调(任务书 §4.4 测试 3)。"""
    monkeypatch.setattr(kt, "TUNING",
                        {"debounce_s": 0.6, "max_wait_s": 1800.0,
                         "poll_s": 0.05})
    procs = []
    monkeypatch.setattr(kt, "SPAWN_BUILD",
                        lambda root: procs.append(root) or _FakeProc())
    kt.on_task_terminal({"state": "done", "source": "a"})
    time.sleep(0.25)
    kt.on_task_terminal({"state": "done", "source": "b"})   # 顺延去抖窗
    assert procs == []               # 第一窗 0.6 s 内未到点(被顺延)
    _wait(lambda: len(procs) >= 1, timeout=3.0, what="build after extension")


# ---------------------------------------------------------------- 阀门 ----


def test_build_now_waits_for_valve(monkeypatch, tmp_path):
    """阀门容量不足:_build_now 轮询等待,放行后才起桩;finally 里
    on_finish / notify_valve_changed 恰一次(任务书 §4.4 测试 4)。"""
    events = []

    class _Valve:
        def __init__(self):
            self.fails = 2
            self.acquired = 0

        def try_acquire(self):
            if self.fails > 0:
                self.fails -= 1
                return False
            self.acquired += 1
            return True

        def on_finish(self):
            events.append("finish")

    class _Mgr:
        def notify_valve_changed(self):
            events.append("notify")

    valve = _Valve()
    procs = []
    result = kt._build_now(threading.Event(), _valve=valve, manager=_Mgr(),
                           _spawn=lambda root: procs.append(root)
                           or _FakeProc())
    assert result is True
    assert valve.acquired == 1       # 前两次 False 之后才放行
    assert len(procs) == 1
    assert events == ["finish", "notify"]   # 次序钉死,各恰一次


# ---------------------------------------------------------------- 成功 / 失败 / 关停 ----


def test_build_now_success_swaps_view(monkeypatch, tmp_path):
    """rc 0:返回 True、get_view 被调(换视图)、无 __retry__ 标记
    (任务书 §4.4 测试 5)。"""
    calls = []
    monkeypatch.setattr(kt, "get_view",
                        lambda root=None: calls.append(root) or object())
    assert kt._build_now(threading.Event(),
                         _spawn=lambda root: _FakeProc(0, b"ok")) is True
    assert len(calls) == 1
    with kt._pending_lock:
        assert "__retry__" not in kt._pending


def test_build_now_failure_keeps_old_table(monkeypatch, tmp_path, caplog):
    """rc ≠ 0:返回 False、__retry__ 放回待刷新、WARNING 带子进程日志尾
    400 字节(任务书 §4.4 测试 6)。"""
    with caplog.at_level(logging.WARNING, logger="ipdb._keytable"):
        assert kt._build_now(
            threading.Event(),
            _spawn=lambda root: _FakeProc(1, b"boom tail marker")) is False
    with kt._pending_lock:
        assert "__retry__" in kt._pending
    warn = [r for r in caplog.records if r.levelno == logging.WARNING]
    assert warn and "boom tail marker" in warn[-1].getMessage()


def test_build_now_shutdown_interrupts(monkeypatch, tmp_path):
    """建表中关停:桩进程收到 terminate、返回 False、get_view 不被调
    (任务书 §4.4 测试 7)。"""
    calls = []
    monkeypatch.setattr(kt, "get_view",
                        lambda root=None: calls.append(root) or object())
    procs = []
    stop_ev = threading.Event()
    result = []

    def _spawn_hang(root):
        p = _FakeProc(0, hang=True)
        procs.append(p)
        return p

    th = threading.Thread(target=lambda: result.append(kt._build_now(
        stop_ev, _spawn=_spawn_hang)), daemon=True)
    th.start()
    _wait(lambda: len(procs) == 1, what="build started")
    stop_ev.set()
    th.join(timeout=10)
    assert result == [False]
    assert procs[0].terminated is True
    assert calls == []               # 关停打断:不换视图、不换 ptr


# ---------------------------------------------------------------- startup 装配 ----


def test_ensure_keytable_registers_only_when_enabled(monkeypatch):
    """_ensure_keytable:开关关不注册;开着 manager.register_terminal_hook
    收到 _keytable.on_task_terminal,幂等(照 test_segtable_rebuild.py 的
    test_startup_wiring 写法;任务书 §4.4 测试 8)。"""
    import startup
    from ipdb._registry import manager

    monkeypatch.delenv("IP_RADAR_KEYTABLE", raising=False)
    startup._ensure_keytable(_reset_flag=True)
    before = list(manager._terminal_hooks)
    startup._ensure_keytable()
    assert manager._terminal_hooks == before          # 关:零注册
    monkeypatch.setenv("IP_RADAR_KEYTABLE", "1")
    monkeypatch.setattr(kt, "needs_startup_build", lambda root=None: False)
    try:
        startup._ensure_keytable()
        assert manager._terminal_hooks[-1] is kt.on_task_terminal
        n = len(manager._terminal_hooks)
        startup._ensure_keytable()
        assert len(manager._terminal_hooks) == n      # 幂等
    finally:
        if kt.on_task_terminal in manager._terminal_hooks:
            manager._terminal_hooks.remove(kt.on_task_terminal)
        startup._ensure_keytable(_reset_flag=True)


def test_ensure_keytable_schedules_startup_build(monkeypatch):
    """needs_startup_build 为真:启动即排一次(request_build,任务书 §4.2)。"""
    import startup
    from ipdb._registry import manager

    monkeypatch.setenv("IP_RADAR_KEYTABLE", "1")
    monkeypatch.setattr(kt, "needs_startup_build", lambda root=None: True)
    startup._ensure_keytable(_reset_flag=True)
    try:
        startup._ensure_keytable()
        with kt._pending_lock:
            assert "__startup__" in kt._pending
        assert "__startup__" not in kt._stale   # request_build 不碰过期集
    finally:
        if kt.on_task_terminal in manager._terminal_hooks:
            manager._terminal_hooks.remove(kt.on_task_terminal)
        startup._ensure_keytable(_reset_flag=True)
