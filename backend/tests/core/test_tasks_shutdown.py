"""UpdateManager 关停面:cancel_all / wait_idle / 自登记(卡 4 U3,#2055);
#2287 起登记的停止/等待动作 = _shutdown/_join(确定性收尾,worker 真退出)。

只走公有入口(cancel / snapshot / wait_snapshot / wait_for_state /
register_terminal_hook)与 ipdb._background 的公有名单;不 patch 私有名字、
不写固定 sleep(等待全部挂事件面或 deadline 轮询)。
"""
import threading

from ipdb import _background
from ipdb._sources._download import CancelledError
from ipdb._tasks import UpdateManager


class GateSource:
    """download 挂在 event 上:听取消则 CancelledError 离场,不听则只能
    被放行(release);load/rebuild 空转。"""

    def __init__(self, name, listen_cancel=True):
        self.name = name
        self.download_host = "h"
        self.release = threading.Event()
        self.listen_cancel = listen_cancel

    def download(self, token=None):
        while True:
            if self.release.is_set():
                return
            if self.listen_cancel and token is not None and token.is_cancelled():
                raise CancelledError()
            # event 等待(非固定 sleep):取消/放行任一到达即刻醒。
            if self.release.wait(0.05):
                return

    def load(self):
        pass

    def rebuild(self):
        pass


def _make_manager(sources, concurrency=3):
    by_name = {s.name: s for s in sources}
    locks = {}

    def lock_for(n):
        locks.setdefault(n, threading.Lock())
        return locks[n]

    return UpdateManager(resolve_source=lambda n: by_name.get(n),
                         lock_for=lock_for, concurrency=concurrency), by_name


def _states(mgr):
    return {t["id"]: t["state"] for t in mgr.snapshot()["tasks"]}


def test_empty_manager_cancel_all_zero_and_wait_idle_immediate():
    mgr, _ = _make_manager([])
    assert mgr.cancel_all() == 0
    assert mgr.wait_idle(0) is True


def test_cancel_all_cancels_inflight_and_queued():
    srcs = [GateSource("a"), GateSource("b"), GateSource("c")]
    mgr, _ = _make_manager(srcs, concurrency=1)
    ta = mgr.enqueue_one("a")
    tb = mgr.enqueue_one("b")
    tc = mgr.enqueue_one("c")
    assert mgr.wait_for_state(ta.id, ("downloading",), timeout=5) == "downloading"
    assert mgr.cancel_all() == 3
    assert mgr.wait_idle(5) is True
    states = _states(mgr)
    assert states[ta.id] == "cancelled"
    assert states[tb.id] == "cancelled"
    assert states[tc.id] == "cancelled"


def test_inflight_listening_source_finishes_cancelled():
    src = GateSource("a")
    mgr, _ = _make_manager([src], concurrency=1)
    t = mgr.enqueue_one("a")
    assert mgr.wait_for_state(t.id, ("downloading",), timeout=5) == "downloading"
    assert mgr.cancel_all() == 1
    assert mgr.wait_idle(5) is True
    assert _states(mgr)[t.id] == "cancelled"


def test_wait_idle_times_out_on_deaf_source_then_recovers():
    src = GateSource("a", listen_cancel=False)
    mgr, _ = _make_manager([src, GateSource("b")], concurrency=1)
    t = mgr.enqueue_one("a")
    assert mgr.wait_for_state(t.id, ("downloading",), timeout=5) == "downloading"
    assert mgr.wait_idle(0.2) is False
    src.release.set()
    assert mgr.wait_idle(5) is True


def test_self_registration_with_unique_names():
    mgr1, _ = _make_manager([GateSource("a")])
    mgr2, _ = _make_manager([GateSource("b")])
    names = [n for n in _background.names() if n.startswith("update-manager")]
    assert mgr1 is not None and mgr2 is not None
    assert len(names) >= 2
    assert len(set(names)) == len(names), names


def test_terminal_hook_exception_does_not_stop_cancel_all():
    def bad_hook(_snap):
        raise RuntimeError("hook boom")

    srcs = [GateSource("a"), GateSource("b"), GateSource("c")]
    mgr, _ = _make_manager(srcs, concurrency=1)
    mgr.register_terminal_hook(bad_hook)
    ta = mgr.enqueue_one("a")
    tb = mgr.enqueue_one("b")
    tc = mgr.enqueue_one("c")
    assert mgr.wait_for_state(ta.id, ("downloading",), timeout=5) == "downloading"
    assert mgr.cancel_all() == 3
    assert mgr.wait_idle(5) is True
    states = _states(mgr)
    assert states[ta.id] == "cancelled"
    assert states[tb.id] == "cancelled"
    assert states[tc.id] == "cancelled"


def test_shutdown_joins_workers_then_enqueue_restarts():
    """#2287:登记路径收尾(先停调度源 → 置停止事件 → join)后,worker
    全部退出;模块单例要跨 conftest 每测 teardown 活着(OCR-2294-1),
    下一次公有入队经 _restart_if_stopped 把线程池重建回并发数、积压任务
    被新 worker 消化;join 期间没有重新拉起路径(重启只在入队入口)。"""
    srcs = [GateSource("a"), GateSource("b")]
    mgr, _ = _make_manager(srcs)
    ta = mgr.enqueue_one("a")
    assert mgr.wait_for_state(ta.id, ("downloading",), timeout=5) == "downloading"
    assert _background.stop_all_and_wait(10) == []
    assert all(not t.is_alive() for t in mgr._workers)
    tb = mgr.enqueue_one("b")
    assert len(mgr._workers) == mgr._concurrency
    assert all(t.is_alive() for t in mgr._workers)
    assert mgr.wait_for_state(tb.id, ("downloading",), timeout=5) == "downloading"
    # 二次收尾同样确定性(重启后的线程池 join 得死)。
    assert _background.stop_all_and_wait(10) == []
    assert all(not t.is_alive() for t in mgr._workers)


def test_deaf_source_join_times_out_then_exits_after_release():
    """#2287:真停不下(不听取消的源)仍按登记处契约在收尾预算内回
    unfinished(「后台线程没在 10 秒内停下」照红,不放宽);放行后再次
    收尾即全退——停止动作幂等(_stop_event 已置),等待动作可重入。"""
    src = GateSource("a", listen_cancel=False)
    mgr, _ = _make_manager([src, GateSource("b")], concurrency=1)
    ta = mgr.enqueue_one("a")
    assert mgr.wait_for_state(ta.id, ("downloading",), timeout=5) == "downloading"
    unfinished = _background.stop_all_and_wait(0.5)
    assert unfinished and all(n.startswith("update-manager")
                              for n in unfinished), unfinished
    # 关停轮在飞(_stopping):入队只落队列,不重启线程(修复轮
    # OCR-2294-1:调度器 scan 尾的入队不得拉起新 worker)。
    tb = mgr.enqueue_one("b")   # 新源,不与在飞 deaf 任务去重
    assert len(mgr._workers) == mgr._concurrency   # 池未被重启扩编
    assert mgr._stop_event.is_set()   # 重启被 _stopping 拒绝:停位未被清
    assert _states(mgr)[tb.id] == "queued"
    src.release.set()
    assert _background.stop_all_and_wait(5) == []
    assert all(not t.is_alive() for t in mgr._workers)
    # 收口后旗已清,入队重启照常(重建回并发数)。
    tc = mgr.enqueue_one("a")
    assert len(mgr._workers) == mgr._concurrency
    assert all(t.is_alive() for t in mgr._workers)
    assert mgr.wait_for_state(tc.id, ("done",), timeout=5) == "done"
    assert _background.stop_all_and_wait(10) == []
