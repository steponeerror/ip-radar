"""段表终态触发重建测试(#2175 / #2150 a1b;第二轮按评审 F1–F8 重排)。

触发主路(评审 F1 改法):终态钩子只登记待刷新集合 → 计时线程到点 →
串行建表(等阀门 → 起子进程轮询)。夹具做法与 tests/core/test_segtable.py
同款(合成小 LMDB,断言不钉死源数,ADR 0018)。
"""

from __future__ import annotations

import json
import ipaddress
import subprocess
import sys
import threading
import time

import lmdb
import pytest

from ipdb import _segtable as st

from _segtable_fakes import _FakeProc
from ipdb._sources import _lmdb


# ---------------------------------------------------------------- 夹具 ----


def _put(env, k, v):
    with env.begin(write=True) as txn:
        txn.put(k, v)


def _new_cidr(net: str):
    n = ipaddress.ip_network(net)
    start = int(n.network_address)
    return (start.to_bytes(4, "big") + bytes([n.prefixlen]),
            f'["{int(n.broadcast_address)}",{{}}]'.encode())


@pytest.fixture
def v4_root(tmp_path):
    """一个源的 v4 段表根目录(已提交纪元 1)。"""
    root = tmp_path / "segdata"
    root.mkdir()
    d = root / "alpha.lmdb.1"
    d.mkdir()
    env = lmdb.open(str(d), subdir=True, map_size=16 * 1024 * 1024)
    for net in ("10.0.0.0/8", "192.168.0.0/16"):
        _put(env, *_new_cidr(net))
    env.close()
    st.build_family("v4", root, sources=[
        st.SourceSpec(name="alpha", epoch_dir=d, epoch_label="1",
                      disjoint=False, category=None, is_threat=True,
                      is_private=False)])
    return root


@pytest.fixture(autouse=True)
def reset_state(monkeypatch):
    """登记 / 计时状态复位 + 收尾停计时线程、清 _background 里的 segtable 名字。"""
    monkeypatch.setenv("IP_RADAR_SEGTABLE", "1")
    # 写侧建表开关(review-T16-writer-r1 P1-2):登记/钩子用例要过建表门,
    # 缺省开;开关关的专门用例自己 setenv 覆盖
    monkeypatch.setenv("IP_RADAR_SEGTABLE_BUILD", "1")
    st._views.clear()
    _clear_pending()
    yield
    st._timer_stop.set()
    st._timer_wake.set()
    t = st._timer_thread
    if t is not None:
        t.join(timeout=10)
    _clear_pending()
    st._timer_stop.clear()
    st._timer_wake.clear()
    from ipdb import _background
    for n in [n for n in _background.names() if "segtable" in n]:
        _background.unregister(n)


def _clear_pending():
    with st._pending_lock:
        st._pending.clear()
        st._pending_since = None
        st._debounce_deadline = 0.0


def _recorder(procs, hang=False):
    """返回记录 (family, proc) 的 spawn 桩。"""
    def _spawn(family, root):
        p = _FakeProc(0, hang=hang)
        procs.append((family, p))
        return p
    return _spawn


def _wait(cond, timeout=5.0, what="condition"):
    dl = time.monotonic() + timeout
    while time.monotonic() < dl:
        if cond():
            return
        time.sleep(0.02)
    assert False, f"timed out waiting for {what}"


class _GateValve:
    """try_acquire 阀门桩(评审 F2:原子取槽,前 fails 次拒)。"""

    def __init__(self, fails=0):
        self.fails = fails
        self.acquired = 0
        self.released = 0

    def try_acquire(self):
        if self.fails > 0:
            self.fails -= 1
            return False
        self.acquired += 1
        return True

    def on_finish(self):
        self.released += 1


# ---------------------------------------------------------------- 登记半边(F1)----


def test_switch_off_noop(monkeypatch, tmp_path):
    """开关关:终态钩子不登记、不起建表(与未装本功能一样)。"""
    monkeypatch.setenv("IP_RADAR_SEGTABLE", "0")
    procs = []
    monkeypatch.setattr(st, "SPAWN_BUILD", _recorder(procs))
    st.on_task_terminal({"state": "done", "source": "x"})
    with st._pending_lock:
        assert st._pending == set()


@pytest.mark.parametrize("state", ["failed", "cancelled", "queued"])
def test_hook_filters_non_done_and_ops(state, monkeypatch):
    """非 done 终态 / 空 source / ops 轮源(评审 F8):不登记。"""
    procs = []
    monkeypatch.setattr(st, "SPAWN_BUILD", _recorder(procs))
    for task in ({"state": state, "source": "x"},
                 {"state": "done", "source": ""},
                 {"state": "done"},
                 {"state": "done", "source": "ops"}):
        st.on_task_terminal(task)
    with st._pending_lock:
        assert st._pending == set()
    assert procs == []


def test_hook_registers_pending_without_build(monkeypatch):
    """钩子只登记:去抖窗内多个 done 不起建表,_pending 含各源(F1 形态 1)。"""
    procs = []
    monkeypatch.setattr(st, "SPAWN_BUILD", _recorder(procs))
    st.on_task_terminal({"state": "done", "source": "alpha"})
    st.on_task_terminal({"state": "done", "source": "beta"})
    with st._pending_lock:
        assert st._pending == {"alpha", "beta"}
        assert st._pending_since is not None
    assert procs == []


def test_timer_fires_once_per_family_serial(monkeypatch):
    """到点每族只起一次、v4 先于 v6 串行(F1 形态 2;F11 的串行口径)。"""
    monkeypatch.setattr(st, "TUNING", {"debounce_s": 0.25, "max_wait_s": 1800.0, "poll_s": 0.05})
    procs = []
    monkeypatch.setattr(st, "SPAWN_BUILD", _recorder(procs))
    st.on_task_terminal({"state": "done", "source": "alpha"})
    _wait(lambda: not st._pending, what="pending drained")
    _wait(lambda: len(procs) >= 2, what="both families built")
    assert [f for f, _ in procs] == list(st._FAMILIES)
    _wait(lambda: all(p.returncode == 0 for _, p in procs), what="builds done")
    # 建成了判据(评审 R1,不再看 _last_built):登记被清空且无重试标记。
    with st._pending_lock:
        assert st._pending == set()
    # 计时线程继续空转,不再起建
    n = len(procs)
    time.sleep(0.15)
    assert len(procs) == n


def test_max_wait_caps_window(monkeypatch):
    """连续 done 不断顺延去抖,仍在最长等待上限处起建(F1 形态 3)。"""
    monkeypatch.setattr(st, "TUNING", {"debounce_s": 5.0, "max_wait_s": 0.6, "poll_s": 0.05})
    procs = []
    monkeypatch.setattr(st, "SPAWN_BUILD", _recorder(procs))
    t0 = time.monotonic()
    stop = threading.Event()

    def keep_registering():
        while not stop.is_set() and not procs:
            st.on_task_terminal({"state": "done", "source": "alpha"})
            time.sleep(0.1)

    th = threading.Thread(target=keep_registering, daemon=True)
    th.start()
    try:
        _wait(lambda: bool(procs), timeout=3.0, what="capped fire")
    finally:
        stop.set()
        th.join(timeout=2)
    elapsed = time.monotonic() - t0
    assert elapsed < 4.0, f"fired at {elapsed:.2f}s, cap 0.6s not honored"


def test_failure_retries_on_debounce_rhythm(monkeypatch):
    """失败放回待刷新(__retry__: 族),按去抖节奏重试,成功后清(F1 形态 4)。"""
    monkeypatch.setattr(st, "TUNING", {"debounce_s": 0.3, "max_wait_s": 1800.0, "poll_s": 0.05})
    calls = []
    lock = threading.Lock()

    def _spawn(family, root):
        with lock:
            n = sum(1 for c in calls if c[0] == family)
        rc = 1 if n == 0 else 0
        with lock:
            calls.append((family, rc, time.monotonic()))
        return _FakeProc(rc, b"boom" if rc else b"ok")

    monkeypatch.setattr(st, "SPAWN_BUILD", _spawn)
    st.on_task_terminal({"state": "done", "source": "alpha"})
    _wait(lambda: "__retry__:v4" in st._pending, what="retry marker")
    with st._pending_lock:
        retry_deadline = st._debounce_deadline
    _wait(lambda: len([c for c in calls if c[0] == "v4"]) >= 2,
          what="v4 retry success")
    with lock:
        v4_calls = [(rc, ts) for f, rc, ts in calls if f == "v4"]
    assert [rc for rc, _ in v4_calls[:2]] == [1, 0]
    # 重试间隔不短于去抖窗(评审 R3):第二次尝试不早于去抖截止。
    assert v4_calls[1][1] >= retry_deadline - 0.05, (
        f"retry at +{v4_calls[1][1] - retry_deadline:.3f}s vs debounce deadline")
    with st._pending_lock:
        assert "__retry__:v4" not in st._pending
    # v6 同样经历失败→重试成功(评审 R1:看记录器 rc,不看 _last_built)。
    with lock:
        v6_rcs = [rc for f, rc, _ in calls if f == "v6"]
    assert v6_rcs[-1] == 0 and len(v6_rcs) >= 2
    with st._pending_lock:
        assert "__retry__:v6" not in st._pending


# ---------------------------------------------------------------- 阀门(F2)----


def test_valve_gate_waits_then_builds_once(monkeypatch):
    """阀门容量不足:建表线程等待(不丢弃);放行后恰好起一次(评审 F2)。"""
    monkeypatch.setattr(st, "TUNING", {"debounce_s": 0.2, "max_wait_s": 1800.0, "poll_s": 0.05})
    valve = _GateValve(fails=2)
    monkeypatch.setattr(st, "GET_VALVE", lambda: valve)
    procs = []
    monkeypatch.setattr(st, "SPAWN_BUILD", _recorder(procs))
    st.on_task_terminal({"state": "done", "source": "alpha"})
    _wait(lambda: all(p.returncode == 0 for _, p in procs) and len(procs) == 2,
          what="both builds done after valve wait")
    assert [f for f, _ in procs] == list(st._FAMILIES)
    _wait(lambda: valve.acquired == valve.released == 2, what="valve balanced")


def test_valve_none_builds_without_gate(monkeypatch, tmp_path):
    monkeypatch.setattr(st, "GET_VALVE", lambda: None)
    procs = []
    monkeypatch.setattr(st, "SPAWN_BUILD", _recorder(procs))
    assert st._build_family_now(
        "v4", tmp_path, threading.Event(), _spawn=_recorder(procs)) is True
    assert len(procs) == 1


# ---------------------------------------------------------------- 关停 / 超时(F4)----


def test_shutdown_terminates_running_build(monkeypatch, tmp_path):
    """建表中关停:桩进程收到 terminate、on_finish 被调、notify 在其后恰一次。"""
    events = []

    class _Valve:
        def try_acquire(self):
            return True

        def on_finish(self):
            events.append("finish")

    class _Mgr:
        def notify_valve_changed(self):
            events.append("notify")

    monkeypatch.setattr(st, "TUNING", {"debounce_s": 600.0, "max_wait_s": 1800.0, "poll_s": 0.05})
    procs = []
    stop_ev = threading.Event()
    result = []
    th = threading.Thread(target=lambda: result.append(st._build_family_now(
        "v4", tmp_path, stop_ev, _spawn=_recorder(procs, hang=True),
        _valve=_Valve(), manager=_Mgr())), daemon=True)
    th.start()
    _wait(lambda: len(procs) == 1, what="build started")
    _wait(lambda: not procs[0][1].terminated and procs[0][1].poll() is None
          and th.is_alive(), timeout=2.0, what="build in flight")
    stop_ev.set()
    th.join(timeout=10)
    assert result == [False]
    assert procs[0][1].terminated is True
    assert events == ["finish", "notify"]


def test_build_wall_clock_timeout(monkeypatch, tmp_path):
    """子进程挂死:墙钟超时(与 R2 同一个 30 分钟数)terminate 按失败处理。"""
    monkeypatch.setattr(st, "TUNING", {"debounce_s": 600.0, "max_wait_s": 0.3, "poll_s": 0.05})
    valve = _GateValve()
    procs = []
    result = st._build_family_now(
        "v4", tmp_path, threading.Event(), _spawn=_recorder(procs, hang=True),
        _valve=valve)
    assert result is False
    assert procs[0][1].terminated is True
    assert (valve.acquired, valve.released) == (1, 1)
    with st._pending_lock:
        assert "__retry__:v4" in st._pending   # 旧表原样,族已放回待重试


def test_terminate_cleans_staging_epoch_dir(monkeypatch, v4_root):
    """#2329:超时 terminate 杀掉子进程后,父进程清掉子进程来不及自删的
    暂存纪元目录(子进程 build_family 的 except 只接 Python 异常,
    SIGTERM / SIGKILL 不经过);现役纪元(ptr 指的)必须原样保留。"""
    monkeypatch.setattr(st, "TUNING", {"debounce_s": 600.0, "max_wait_s": 0.3, "poll_s": 0.05})

    def _spawn(family, root):
        # 模拟子进程 build_family 已开出暂存纪元目录 + 桶临时目录后挂死。
        base = st.table_base(family, root)
        staging = root / f"{base.name}.2"
        staging.mkdir()
        (staging / "meta.json").write_text("{}")
        (root / f"{base.name}.buckets-tmp").mkdir()
        procs.append((family, _FakeProc(0, hang=True)))
        return procs[-1][1]

    procs = []
    ptr_epoch = _lmdb.read_ptr(st.table_base("v4", v4_root))
    assert ptr_epoch is not None
    result = st._build_family_now(
        "v4", v4_root, threading.Event(), _spawn=_spawn)
    assert result is False
    assert procs[0][1].terminated is True
    assert not (v4_root / "segtable.v4.2").exists()
    assert not (v4_root / "segtable.v4.buckets-tmp").exists()
    # 现役纪元 + ptr 原样(清理只删暂存,不动 ptr 指的目录)。
    assert _lmdb.read_ptr(st.table_base("v4", v4_root)) == ptr_epoch
    assert (v4_root / f"segtable.v4.{ptr_epoch}").is_dir()


def test_kill_fallback_still_cleans_staging_epoch_dir(monkeypatch, v4_root):
    """#2329 r1 P3-b:wait(grace) 抛 TimeoutExpired 逼出 kill() 兜底,
    清理仍执行(SIGKILL 路径此前只有读码证据)。"""
    class _KillPathProc(_FakeProc):
        def wait(self, timeout=None):
            self._done.wait(timeout)
            raise subprocess.TimeoutExpired(cmd="fake-proc", timeout=timeout)

    monkeypatch.setattr(st, "TUNING", {"debounce_s": 600.0, "max_wait_s": 0.3,
                                       "poll_s": 0.05})

    def _spawn(family, root):
        base = st.table_base(family, root)
        staging = root / f"{base.name}.2"
        staging.mkdir()
        (staging / "meta.json").write_text("{}")
        (root / f"{base.name}.buckets-tmp").mkdir()
        procs.append((family, _KillPathProc(0, hang=True)))
        return procs[-1][1]

    procs = []
    ptr_epoch = _lmdb.read_ptr(st.table_base("v4", v4_root))
    assert st._build_family_now(
        "v4", v4_root, threading.Event(), _spawn=_spawn) is False
    assert procs[0][1].returncode == -9
    assert not (v4_root / "segtable.v4.2").exists()
    assert not (v4_root / "segtable.v4.buckets-tmp").exists()
    assert (v4_root / f"segtable.v4.{ptr_epoch}").is_dir()


# ---------------------------------------------------------------- 管道排空(R2)----


def test_large_output_does_not_deadlock(monkeypatch, tmp_path):
    """子进程写 200 KiB(≫ 64 KiB 管道缓冲)也能正常收尾,不被超时
    (评审 R2 / OCR-2177-1:communicate 循环持续排空,不再只 poll)。"""
    monkeypatch.setattr(st, "TUNING", {"debounce_s": 600.0, "max_wait_s": 30.0,
                                       "poll_s": 0.05})

    def _spawn(family, root):
        return subprocess.Popen(
            [sys.executable, "-c", "import sys; sys.stdout.write('x' * 200 * 1024)"],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT)

    assert st._build_family_now(
        "v4", tmp_path, threading.Event(), _spawn=_spawn) is True


def test_build_timeout_warning_has_log_tail(monkeypatch, tmp_path, caplog):
    """超时 WARNING 带子进程日志尾(评审 R2:打断 / 超时也要有尾)。"""
    import logging

    class _Proc(_FakeProc):
        def __init__(self):
            super().__init__(rc=0, out=b"build log tail marker", hang=True)

    monkeypatch.setattr(st, "TUNING", {"debounce_s": 600.0, "max_wait_s": 0.3,
                                       "poll_s": 0.05})
    with caplog.at_level(logging.WARNING, logger="ipdb._segtable"):
        assert st._build_family_now(
            "v4", tmp_path, threading.Event(),
            _spawn=lambda f, r: _Proc()) is False
    warn = [r for r in caplog.records if r.levelno == logging.WARNING]
    assert warn and "timed out" in warn[-1].getMessage()
    assert "build log tail marker" in warn[-1].getMessage()


# ---------------------------------------------------------------- 线程注册 / 回滚(F5)----


def test_thread_start_failure_rolls_back_registration(monkeypatch):
    """计时线程 start 抛 RuntimeError:注销登记、不泄名字,再钩可恢复(评审 F5)。"""
    from ipdb import _background

    orig_start = threading.Thread.start

    def boom(self):
        raise RuntimeError("can't start new thread")

    threading.Thread.start = boom
    try:
        st.on_task_terminal({"state": "done", "source": "alpha"})
    finally:
        threading.Thread.start = orig_start
    assert not [n for n in _background.names() if "segtable-timer" in n]
    st.on_task_terminal({"state": "done", "source": "alpha"})
    _wait(lambda: st._timer_thread is not None and st._timer_thread.is_alive(),
          what="timer restarted")
    assert [n for n in _background.names() if "segtable-timer" in n]


# ---------------------------------------------------------------- 通知(F6)----


def test_shutdown_unregisters_timer_registration(monkeypatch):
    """关停走登记处:stop_all_and_wait 后名单里没有 segtable 名字,线程已停
    (评审 R4:计时线程退出在 finally 注销登记)。"""
    from ipdb import _background

    st.on_task_terminal({"state": "done", "source": "alpha"})
    _wait(lambda: st._timer_thread is not None and st._timer_thread.is_alive(),
          what="timer started")
    names = [n for n in _background.names() if "segtable-timer" in n]
    assert names
    t = st._timer_thread
    unfinished = _background.stop_all_and_wait(10)
    assert not [n for n in unfinished if "segtable" in n]
    assert not [n for n in _background.names() if "segtable" in n]
    assert not t.is_alive()


def test_notify_valve_changed_after_on_finish_exactly_once(monkeypatch, tmp_path):
    """成功一轮:on_finish 之后 notify_valve_changed 恰好一次(次序钉死)。"""
    events = []

    class _Valve:
        def try_acquire(self):
            return True

        def on_finish(self):
            events.append("finish")

    class _Mgr:
        def notify_valve_changed(self):
            events.append("notify")

    procs = []
    assert st._build_family_now(
        "v4", tmp_path, threading.Event(), _spawn=_recorder(procs),
        _valve=_Valve(), manager=_Mgr()) is True
    assert events == ["finish", "notify"]


# ---------------------------------------------------------------- 子进程面(F3)----


def test_popen_kwargs_no_preexec_fn(monkeypatch, tmp_path):
    """Popen 不带 preexec_fn(多线程进程 fork 后跑 Python 代码不安全,评审 F3)。"""
    captured = {}

    class _P:
        def __init__(self, *a, **k):
            captured["args"], captured["kwargs"] = a, k

    monkeypatch.setattr(st.subprocess, "Popen", _P)
    st._spawn_build("v4", tmp_path)
    assert "preexec_fn" not in captured["kwargs"]
    assert "ipdb._segtable" in captured["args"][0]


def test_main_sets_child_priorities(monkeypatch, tmp_path):
    """CLI 子进程入口设 IO / CPU 优先级(与源重建同口径),再建表(评审 F3)。"""
    order = []
    monkeypatch.setattr(st, "build_family",
                        lambda family, out: order.append("build") or {"family": family})
    rc0 = st.main(["--family", "v4", "--out", str(tmp_path)],
                  _set_io_priority=lambda: order.append("io"),
                  _set_cpu_priority=lambda: order.append("cpu"))
    assert rc0 == 0
    assert order == ["io", "cpu", "build"]


# ---------------------------------------------------------------- 原子换视图 ----


def test_get_view_swaps_after_new_commit(v4_root):
    """同一纪元取同一对象;.ptr 换纪元后取到新表(原子换视图)。"""
    t1 = st.get_view("v4", v4_root)
    assert t1 is not None
    assert st.get_view("v4", v4_root) is t1
    st.build_family("v4", v4_root, sources=[
        st.SourceSpec(name="alpha",
                      epoch_dir=v4_root / "alpha.lmdb.1", epoch_label="1",
                      disjoint=False, category=None, is_threat=True,
                      is_private=False)])
    t2 = st.get_view("v4", v4_root)
    assert t2 is not None and t2 is not t1
    assert st.get_view("v4", v4_root) is t2


def test_get_view_off_or_missing(monkeypatch, tmp_path):
    monkeypatch.setenv("IP_RADAR_SEGTABLE", "0")
    assert st.get_view("v4", tmp_path) is None
    monkeypatch.setenv("IP_RADAR_SEGTABLE", "1")
    assert st.get_view("v4", tmp_path) is None   # 没建过
    assert st.ptrs(tmp_path) == {"v4": None, "v6": None}


# ---------------------------------------------------------------- 批池感知 ----


def test_batch_pool_fingerprint_includes_segtable_ptr(monkeypatch):
    """段表 .ptr 入批池纪元指纹;没建过不入键(旧口径逐字不变)。"""
    import ipdb._batch_pool as bp

    monkeypatch.setattr(st, "ptrs", lambda root=None: {"v4": 7, "v6": None})
    monkeypatch.setattr("ipdb._registry.enabled_sources", lambda: [])
    bp._fp_cache["entry"] = None
    fp = bp._epoch_fingerprint()
    assert ("__segtable_v4__", "7") in fp
    assert ("__segtable_v6__", None) not in fp   # 没建过不入键
    bp._fp_cache["entry"] = None


# ---------------------------------------------------------------- 保温开关门(F7)----


def test_segtable_files_respects_switch(monkeypatch, tmp_path):
    """开关关:segtable_files() 返回 [] 不 stat;开关开:两文件齐(评审 F7)。"""
    from ipdb import _paths, _warm

    base = st.table_base("v4", tmp_path)
    d = tmp_path / "segtable.v4.1"
    d.mkdir()
    (d / "starts.u32").write_bytes(b"\0\0\0\0")
    (d / "bitmap.u8").write_bytes(b"\x01")
    _lmdb._write_staged(_lmdb.ptr_path(base), "1")
    monkeypatch.setattr(_paths, "data_dir", lambda: tmp_path)
    monkeypatch.setenv("IP_RADAR_SEGTABLE", "0")
    assert _warm.segtable_files() == []
    monkeypatch.setenv("IP_RADAR_SEGTABLE", "1")
    files = _warm.segtable_files()
    assert sorted(p.name for p in files) == ["bitmap.u8", "starts.u32"]


# ---------------------------------------------------------------- startup 装配 ----


def test_startup_wiring(monkeypatch):
    """_ensure_segtable:开关关不注册;开着注册一次(幂等);_reset_flag 复位。"""
    import startup
    from ipdb import _segtable as st_mod
    from ipdb._registry import manager

    monkeypatch.delenv("IP_RADAR_SEGTABLE", raising=False)
    startup._ensure_segtable(_reset_flag=True)
    before = list(manager._terminal_hooks)
    startup._ensure_segtable()
    assert manager._terminal_hooks == before          # 关:零注册
    monkeypatch.setenv("IP_RADAR_SEGTABLE", "1")
    try:
        startup._ensure_segtable()
        assert manager._terminal_hooks[-1] is st_mod.on_task_terminal
        n = len(manager._terminal_hooks)
        startup._ensure_segtable()
        assert len(manager._terminal_hooks) == n      # 幂等
    finally:
        if st_mod.on_task_terminal in manager._terminal_hooks:
            manager._terminal_hooks.remove(st_mod.on_task_terminal)
        startup._ensure_segtable(_reset_flag=True)


# ---------------------------------------------------------------- 格式升级重建(#2221 PR-B)----


def test_upgrade_rebuild_scheduled_for_format1(monkeypatch, tmp_path):
    """needs_rebuild 接线(#2221 §4.2):格式 1 表 → schedule_upgrade_rebuild
    登记该族并起去抖计时,返回 True;不碰 mark_source_stale(没有源要降级)。"""
    base = st.table_base("v4", tmp_path)
    d = tmp_path / "segtable.v4.1"
    d.mkdir()
    (d / "starts.u32").write_bytes(b"\0\0\0\0")
    (d / "bitmap.u8").write_bytes(b"\x01")
    (d / "meta.json").write_text(json.dumps({"format": 1, "family": "v4"}))
    _lmdb._write_staged(_lmdb.ptr_path(base), "1")
    assert st.needs_rebuild("v4", tmp_path) is True
    assert st.schedule_upgrade_rebuild("v4", tmp_path) is True
    with st._pending_lock:
        assert "v4" in st._pending
        assert st._pending_since is not None
    assert st._timer_thread is not None and st._timer_thread.is_alive()


def test_upgrade_rebuild_skips_current_format(v4_root):
    """缺省格式表(v4_root 由 build_family 建,T40 起即格式 3)→
    needs_rebuild False,schedule_upgrade_rebuild False,
    不登记、不起计时(启动不白建;格式 2 表要排升级,见 needs_rebuild)。"""
    assert st.needs_rebuild("v4", v4_root) is False
    assert st.schedule_upgrade_rebuild("v4", v4_root) is False
    with st._pending_lock:
        assert not st._pending
    assert st._timer_thread is None


def test_upgrade_rebuild_build_switch_off(monkeypatch, tmp_path):
    """写侧建表开关关(review-T16-writer-r1 P1-2):needs_rebuild 为真
    也不排(回 False、不登记、不起计时);终态钩子(r2 修,review-T16-writer-r2
    P0)只被读面总门 IP_RADAR_SEGTABLE 管——SEGTABLE 开 + BUILD 关时过期
    标记照记(裁决 1a 是读侧守卫,不依赖写侧开关),只是不排建表。"""
    base = st.table_base("v4", tmp_path)
    d = tmp_path / "segtable.v4.1"
    d.mkdir()
    (d / "starts.u32").write_bytes(b"\0\0\0\0")
    (d / "bitmap.u8").write_bytes(b"\x01")
    (d / "meta.json").write_text(json.dumps({"format": 1, "family": "v4"}))
    _lmdb._write_staged(_lmdb.ptr_path(base), "1")
    assert st.needs_rebuild("v4", tmp_path) is True
    monkeypatch.setenv("IP_RADAR_SEGTABLE_BUILD", "0")
    assert st.segtable_build_enabled() is False
    assert st.schedule_upgrade_rebuild("v4", tmp_path) is False
    with st._pending_lock:
        assert not st._pending
    assert st._timer_thread is None
    monkeypatch.setenv("IP_RADAR_SEGTABLE", "1")
    with st._stale_lock:
        st._stale.clear()
        st._stale_blooms.clear()  # T20: 布隆记录随过期集一起复位
    st.on_task_terminal({"source": "alpha", "state": "done"})
    with st._stale_lock:
        assert ("v4", "alpha") in st._stale
        assert ("v6", "alpha") in st._stale
    with st._pending_lock:
        assert not st._pending
    assert st._timer_thread is None


def test_upgrade_rebuild_second_call_false(monkeypatch, tmp_path):
    """已登记只顺延截止:同族二次调用回 False 不重复排(P2-2);
    登记与计时线程不受影响。"""
    base = st.table_base("v4", tmp_path)
    d = tmp_path / "segtable.v4.1"
    d.mkdir()
    (d / "starts.u32").write_bytes(b"\0\0\0\0")
    (d / "bitmap.u8").write_bytes(b"\x01")
    (d / "meta.json").write_text(json.dumps({"format": 1, "family": "v4"}))
    _lmdb._write_staged(_lmdb.ptr_path(base), "1")
    assert st.schedule_upgrade_rebuild("v4", tmp_path) is True
    assert st.schedule_upgrade_rebuild("v4", tmp_path) is False
    with st._pending_lock:
        assert st._pending == {"v4"}
    assert st._timer_thread is not None and st._timer_thread.is_alive()


def test_upgrade_rebuild_no_ptr_not_scheduled(tmp_path):
    """ptr 缺(表从未建过)→ 不排(review-T16-writer-r1 P2-5):
    needs_rebuild 为真但 schedule_upgrade_rebuild 回 False,首建留给
    终态钩子(同样受写侧建表开关门控);空数据部署不再每 10 分钟
    起两个注定失败的建表子进程。"""
    assert st.needs_rebuild("v4", tmp_path) is True
    assert st.schedule_upgrade_rebuild("v4", tmp_path) is False
    with st._pending_lock:
        assert not st._pending
    assert st._timer_thread is None
