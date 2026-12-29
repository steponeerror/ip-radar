"""UpdateManager core: enqueue, dedup, dispatch, lock ordering."""
import json
import threading
import time

import pytest

from ipdb._tasks import UpdateManager, Task

from tests._wait import wait_until


class FakeSource:
    def __init__(self, name, host="h", slow=0.0):
        self.name = name
        self.download_host = host
        self._slow = slow
        self.download_calls = 0
        self.load_calls = 0
        self.download_concurrent = 0
        self.peak_concurrent = 0
        self._lock = threading.Lock()
    def download(self, token=None):
        self.download_calls += 1
        with self._lock:
            self.download_concurrent += 1
            self.peak_concurrent = max(self.peak_concurrent, self.download_concurrent)
        try:
            # #411 保留(bare sleep 清单 :24):模拟下载耗时的工作负载本体,
            # 非同步等待——并发/主机串行测需要真实重叠的下载时长,事件等待
            # 无法替代被测现象本身。
            time.sleep(self._slow)
            if token is not None and token.is_cancelled():
                from ipdb._sources._download import CancelledError
                raise CancelledError()
        finally:
            with self._lock:
                self.download_concurrent -= 1
    def load(self):
        self.load_calls += 1
    def rebuild(self):
        self.load_calls += 1   # rebuild 复用 load 的计数,兼容既有断言


def _make_manager(sources, concurrency=3, **kwargs):
    by_name = {s.name: s for s in sources}
    locks = {}
    def lock_for(n):
        locks.setdefault(n, threading.Lock())
        return locks[n]
    return UpdateManager(resolve_source=lambda n: by_name.get(n),
                         lock_for=lock_for, concurrency=concurrency,
                         **kwargs), by_name


def _wait_states(mgr, predicate, timeout=5):
    """#411:谓词等待挂生命周期事件面(wait_snapshot)——相位转移/终态
    记账/车道收口即时唤醒,替换原 20ms 步进 sleep 轮询(flake 家族根因
    之一;真值到达即走,调度延迟只吃 timeout 富余)。"""
    return mgr.wait_snapshot(predicate, timeout)


def _wait_true(predicate, timeout=5.0, step=0.02):
    """非生命周期谓词(valve 计数/事件列表等无事件面的观察点)的 deadline
    轮询。#411 保留:等待对象不在任务生命周期转移面上,无从挂事件唤醒
    (valve 自身无事件面——_memory_valve 不在本票可动面);带 deadline 步进,
    真值到达即走(#378),非固定窗口。"""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(step)
    return False


def test_enqueue_one_runs_download_and_load():
    mgr, by_name = _make_manager([FakeSource("a")])
    t = mgr.enqueue_one("a")
    snap = _wait_states(mgr, lambda s: all(tk["state"] in ("done","failed","cancelled") for tk in s["tasks"]))
    assert snap["tasks"][0]["state"] == "done"
    assert by_name["a"].download_calls == 1
    assert by_name["a"].load_calls == 1


def test_dedup_same_source_returns_existing_task():
    """#378:原 slow=0.3 窗口在门上下文调度延迟下,第二个 enqueue 可能落在
    任务终态之后(新建任务→ id 不等);改 Event 钉住 download 相位,窗口
    不再依赖线程调度速度。"""
    release = threading.Event()
    src = FakeSource("a")
    src.download = lambda token=None: release.wait(10)
    mgr, _ = _make_manager([src])
    t1 = mgr.enqueue_one("a")
    t2 = mgr.enqueue_one("a")
    assert t1.id == t2.id
    release.set()


def test_bounded_concurrency():
    probe = {"in_flight": 0, "peak": 0}
    lock = threading.Lock()
    srcs = []
    for i in range(5):
        s = FakeSource(f"s{i}", host=f"h{i}", slow=0.2)
        def _dl(token=None, p=probe, l=lock):
            with l:
                p["in_flight"] += 1
                p["peak"] = max(p["peak"], p["in_flight"])
            try:
                # #411 保留:0.2s 下载时长是并发度量的工作负载本体——peak≥2
                # 需两次下载真实重叠,事件等待无法替代(同 FakeSource.slow)。
                time.sleep(0.2)
            finally:
                with l:
                    p["in_flight"] -= 1
        s.download = _dl
        srcs.append(s)
    mgr, _ = _make_manager(srcs, concurrency=2)
    for s in srcs:
        mgr.enqueue_one(s.name)
    _wait_states(mgr, lambda s: all(tk["state"] in ("done","failed","cancelled") for tk in s["tasks"]), timeout=10)
    assert probe["peak"] <= 2   # global concurrency never exceeded the cap
    assert probe["peak"] >= 2   # and actually used the available parallelism


def test_per_host_serial():
    probe = {"in_flight": 0, "peak": 0}
    lock = threading.Lock()
    a = FakeSource("a", host="abuse.ch", slow=0.2)
    b = FakeSource("b", host="abuse.ch", slow=0.2)
    def _wrap(src):
        orig = src.download
        def _dl(token=None, p=probe, l=lock):
            with l:
                p["in_flight"] += 1
                p["peak"] = max(p["peak"], p["in_flight"])
            try:
                return orig(token)
            finally:
                with l:
                    p["in_flight"] -= 1
        src.download = _dl
    _wrap(a); _wrap(b)
    mgr, _ = _make_manager([a, b], concurrency=3)
    mgr.enqueue_one("a"); mgr.enqueue_one("b")
    _wait_states(mgr, lambda s: all(tk["state"] in ("done","failed","cancelled") for tk in s["tasks"]), timeout=10)
    assert probe["peak"] <= 1   # same-host sources never overlapped
    assert probe["peak"] == 1   # at least one ran (sanity)


def test_pause_stops_dispatch_then_resume():
    """#411 事件化:所有 download 用共享 gate 钉住 → 等 2 个 downloading
    (并发位占满,排队者结构上无 worker 可起跑——不需要负观察窗)→
    pause → started==2 可证 → 放行+resume → 全终态。原 0.3s 工作负载+
    0.1s 负观察窗双 sleep 赌调度快慢(flake 家族)。"""
    gate = threading.Event()   # 所有 download 阻塞于此:worker 全钉在 downloading
    srcs = [FakeSource(f"s{i}", host=f"h{i}") for i in range(5)]
    for s in srcs:
        s.download = lambda token=None: gate.wait(10)
    mgr, _ = _make_manager(srcs, concurrency=2)
    mgr.enqueue_batch([s.name for s in srcs])
    # 等 2 个 downloading:并发位满,剩余 3 个必在队列(无空闲 worker,
    # 快照形状此刻稳定——两 worker 钉在 download 内,queued 无从起跑)
    mgr.wait_snapshot(lambda s: sum(
        1 for t in s["tasks"] if t["state"] == "downloading") == 2, timeout=10)
    mgr.pause()
    states = sorted(t["state"] for t in mgr.snapshot()["tasks"])
    # 暂停后:2 个仍 downloading(gate 钉住),3 个原地 queued(派发停摆)
    assert states == ["downloading", "downloading", "queued", "queued", "queued"]
    gate.set()
    mgr.resume()
    _wait_states(mgr, lambda s: all(t["state"] in ("done", "failed", "cancelled") for t in s["tasks"]), timeout=10)


def test_cancel_running_task():
    src = FakeSource("a", host="h", slow=1.0)
    mgr, _ = _make_manager([src])
    t = mgr.enqueue_one("a")
    # #411:等真到 downloading 再取消(原 0.1s sleep 赌 worker 调度)
    assert mgr.wait_for_state(t.id, ("downloading",), timeout=5) == "downloading"
    mgr.cancel(t.id)
    snap = _wait_states(mgr, lambda s: all(tk["state"] in ("done","failed","cancelled") for tk in s["tasks"]), timeout=5)
    assert snap["tasks"][0]["state"] == "cancelled"


def test_cancel_batch_cancels_all():
    srcs = [FakeSource(f"s{i}", host=f"h{i}", slow=1.0) for i in range(4)]
    mgr, _ = _make_manager(srcs, concurrency=2)
    bid = mgr.enqueue_batch([s.name for s in srcs])
    # #411:等 2 个 downloading(并发位满,2 个在队)再整批取消——
    # queued 直写与 running token 两条取消路径都被钉住(原 0.1s sleep 赌调度)
    mgr.wait_snapshot(lambda s: sum(
        1 for t in s["tasks"] if t["state"] == "downloading") == 2, timeout=10)
    mgr.cancel_batch(bid)
    snap = _wait_states(mgr, lambda s: all(t["state"] in ("done", "failed", "cancelled") for t in s["tasks"]), timeout=5)
    states = [t["state"] for t in snap["tasks"]]
    assert all(s == "cancelled" for s in states)
    assert mgr._batches[bid].state == "done"


# --- download byte-progress (task_progress events, throttled) ---

def test_download_progress_emitted_throttled_with_final_100():
    """download_file reports byte progress via token.on_progress; the manager
    relays it as task_progress events, throttled (not one per chunk) and ending
    with the final 100%."""
    import asyncio

    class ProgSource(FakeSource):
        def download(self, token=None):
            total = 1000
            for i in range(1, 11):           # 10 chunks of 100 bytes
                if token is not None and token.is_cancelled():
                    from ipdb._sources._download import CancelledError
                    raise CancelledError()
                if token is not None and token.on_progress:
                    token.on_progress(i * 100, total)
                # #411 保留:0.05s×10 = 0.5s 分块节奏是被测现象本体——必须跨过
                # _emit_progress 的 0.15s 节流窗才能验证「节流而非逐块」,事件
                # 等待无法替代时间跨度。(bare sleep 清单 :200)
                time.sleep(0.05)

    src = ProgSource("p", host="h")
    mgr, _ = _make_manager([src])
    loop = asyncio.new_event_loop()
    q = mgr.subscribe(loop)
    try:
        mgr.enqueue_one("p")
        _wait_states(mgr, lambda s: all(t["state"] in ("done", "failed", "cancelled") for t in s["tasks"]), timeout=10)
        # 卡 4 U7:泵订阅 loop 直到终局 100% 进度事件落队(替代固定 0.1s)
        evts = []

        def _pump_until_final_progress():
            loop.run_until_complete(asyncio.sleep(0))
            while not q.empty():
                try:
                    evts.append(q.get_nowait())
                except asyncio.QueueEmpty:
                    break
            return any(e.get("type") == "task_progress"
                       and e.get("received") == 1000 and e.get("total") == 1000
                       for e in evts)

        wait_until(_pump_until_final_progress, timeout=5.0,
                   msg="终局 100% 进度事件 5s 内未落订阅队列")
        prog = [e for e in evts if e.get("type") == "task_progress"]
        assert prog, "no task_progress events emitted"
        # throttled: far fewer events than the 10 chunks (≤10 is a loose upper bound)
        assert len(prog) <= 10
        # final 100% lands
        assert any(e["received"] == 1000 and e["total"] == 1000 for e in prog), \
            f"final 100% not emitted; got {prog}"
        # monotonically increasing received
        recvs = [e["received"] for e in prog]
        assert recvs == sorted(recvs), f"non-monotonic progress: {recvs}"
    finally:
        mgr.unsubscribe(q)
        loop.close()


# --- Task 6: event bus (subscribe/unsubscribe + drop-oldest) ---

def test_subscribe_receives_events():
    import asyncio
    src = FakeSource("a", host="h")
    mgr, _ = _make_manager([src])
    loop = asyncio.new_event_loop()
    q = mgr.subscribe(loop)
    try:
        mgr.enqueue_one("a")
        _wait_states(mgr, lambda s: all(tk["state"] in ("done", "failed", "cancelled") for tk in s["tasks"]))
        got = loop.run_until_complete(asyncio.wait_for(q.get(), timeout=2))
        assert got["type"] in ("task", "batch", "done")
    finally:
        mgr.unsubscribe(q)
        loop.close()


def test_snapshot_matches_live_state():
    src = FakeSource("a", host="h")
    mgr, _ = _make_manager([src])
    mgr.enqueue_one("a")
    snap = _wait_states(mgr, lambda s: s["tasks"])
    assert snap == mgr.snapshot()


def test_finished_batch_releases_active_slot_and_single_update_is_batchless():
    """Regression: _active_batch was never cleared after a batch finished, so
    single-source updates (enqueue_one) silently attached to the stale done
    batch — accruing its done/total counter and showing bogus batch context
    (e.g. 3/2 · 150%). After a batch finishes, _active_batch must be None so
    the next single-source update runs batchless, and snapshot must not report
    a terminal batch as active."""
    srcs = [FakeSource("a", host="h1"), FakeSource("b", host="h2")]
    mgr, _ = _make_manager(srcs)
    mgr.enqueue_batch(["a", "b"])
    # #378:任务终态经 _set_state 先落,_settle 的 b.done 递增与
    # _maybe_finish_batch 清 _active_batch 均在其后——「全任务终态」为真时槽
    # 可能尚未释放(门上下文调度延迟放大窗口)。改直接轮询本测断言本身:
    # snapshot.batch 为 None ⇔ _active_batch 已清(同锁内读写,无窗口)。
    _wait_states(mgr, lambda s: s["batch"] is None, timeout=10)
    assert mgr._active_batch is None, "finished batch did not release the active slot"
    assert mgr.snapshot()["batch"] is None, "snapshot reports a terminal batch as active"
    t = mgr.enqueue_one("a")
    assert t.batch_id is None, f"single-source update attached to stale batch {t.batch_id}"


def test_snapshot_returns_one_task_per_source_after_reupdate():
    """Terminal tasks accumulate in _tasks. After a source is updated again,
    UI sees a stale terminal task and masks the current phase (regression:
    re-updating a previously-updated source showed no progress)."""
    src = FakeSource("a", host="h")
    mgr, _ = _make_manager([src])
    mgr.enqueue_one("a")
    _wait_states(mgr, lambda s: all(t["state"] in ("done", "failed", "cancelled") for t in s["tasks"]))
    # #411:第二轮终态事件等待替换 download_calls<2 轮询(终态必含二次下载)
    t2 = mgr.enqueue_one("a")  # re-enqueue now that the first task is terminal
    assert mgr.wait_for_state(t2.id, ("done", "failed", "cancelled"), timeout=5) == "done"
    snap = mgr.snapshot()
    a_tasks = [t for t in snap["tasks"] if t["source"] == "a"]
    assert len(a_tasks) == 1, f"snapshot leaked {len(a_tasks)} tasks for source a: {a_tasks}"


def test_emit_drops_oldest_when_queue_full():
    """_emit must drop the oldest event on a full subscriber queue (keep newest).
    Regression guard for the call_soon_threadsafe + QueueFull bug (T6 Part B):
    the buggy version wrapped call_soon_threadsafe in try/except QueueFull,
    which never fires because QueueFull is raised asynchronously inside the
    loop, not at the call_soon_threadsafe call site."""
    import asyncio
    src = FakeSource("a", host="h")
    mgr, _ = _make_manager([src])
    loop = asyncio.new_event_loop()
    try:
        q = mgr.subscribe(loop)            # maxsize = _queue_cap (256)
        # shrink to a bounded cap we can actually overflow in a test
        cap_q = asyncio.Queue(maxsize=2)
        with mgr._subs_lock:
            mgr._subs.add(cap_q)
        # pre-fill cap_q so the next _emit must overflow
        cap_q.put_nowait({"i": "e1"})
        cap_q.put_nowait({"i": "e2"})
        # _emit schedules _deliver(cap_q, e3) on the loop; the fixed version
        # catches QueueFull inside the loop and drops oldest.
        mgr._emit({"i": "e3"})
        # 卡 4 U7:泵 loop 直到 cap_q 落满 2 条(溢出丢弃已完成;替代固定
        # 0.05s)—— 事件不来即红。
        drained = []

        def _pump_until_overflow_settled():
            loop.run_until_complete(asyncio.sleep(0))
            while not cap_q.empty():
                drained.append(cap_q.get_nowait())
            return len(drained) >= 2

        wait_until(_pump_until_overflow_settled, timeout=5.0,
                   msg="溢出后的新队列内容 5s 内未落 cap_q")
        # e1 dropped (oldest); e2, e3 retained
        assert [d["i"] for d in drained] == ["e2", "e3"], (
            f"expected ['e2','e3'] (oldest dropped), got {[d.get('i') for d in drained]}")
        # also confirm subscribe/unsubscribe are leak-free: discarding cap_q
        # leaves only `q` in the subs set.
        mgr.unsubscribe(cap_q)
        assert cap_q not in mgr._subs
        mgr.unsubscribe(q)
        assert q not in mgr._subs
    finally:
        loop.close()


# --- Task 8: MemoryValve integration (throttled state + acquire-after-dequeue) ---

def test_throttled_state_blocks_and_resumes(monkeypatch):
    """target=0 时,task 进 throttled;target 恢复后转 loading。"""
    from ipdb._memory_valve import MemoryValve
    mgr, by_name = _make_manager([FakeSource("a")])
    valve = MemoryValve(ceiling=3)
    valve.target_capacity = 0                       # 模拟危险线
    mgr._valve = valve
    mgr.enqueue_one("a")
    snap = _wait_states(mgr, lambda s: any(t["state"] == "throttled" for t in s["tasks"]),
                       timeout=2)
    assert any(t["state"] == "throttled" for t in snap["tasks"])
    assert by_name["a"].load_calls == 0
    # 恢复容量
    valve.target_capacity = 3
    with mgr._queue_cv:
        mgr._queue_cv.notify_all()
    snap = _wait_states(mgr, lambda s: any(t["state"] == "done" for t in s["tasks"]),
                       timeout=2)
    assert any(t["state"] == "done" for t in snap["tasks"])
    assert by_name["a"].load_calls == 1


def test_batch_done_ignores_throttled():
    """throttled task 算 active,batch 不假完成(H1)。"""
    from ipdb._memory_valve import MemoryValve
    mgr, by_name = _make_manager([FakeSource("a")])
    mgr._valve = MemoryValve(ceiling=3)
    mgr._valve.target_capacity = 0
    bid = mgr.enqueue_batch(["a"])
    # #411:等真见 throttled(事件面)再断言——throttled 算 active,批必不
    # done(计数式完成:done==0 < total==1,同锁可证;原 0.3s sleep 赌窗口)
    mgr.wait_snapshot(lambda s: any(t["state"] == "throttled" for t in s["tasks"]), timeout=10)
    # batch 不该 done(throttled 算 active)
    assert mgr._batches[bid].state != "done"
    # 恢复,让它能完成
    mgr._valve.target_capacity = 3
    with mgr._queue_cv:
        mgr._queue_cv.notify_all()
    _wait_states(mgr, lambda s: mgr._batches[bid].state == "done", timeout=3)


class _TrackingValve:
    """Minimal valve mock that counts on_start/on_finish calls."""
    def __init__(self):
        self.starts = 0
        self.finishes = 0
        self.target_capacity = 99
    def can_run(self): return True
    def on_start(self): self.starts += 1
    def on_finish(self): self.finishes += 1


class _CrashSource(FakeSource):
    """Source whose download raises SystemExit (BaseException, not Exception)."""
    def download(self, token=None):
        self.download_calls += 1
        raise SystemExit(0)


@pytest.mark.thread_exception_expected(
    reason="被测现象本身就是 worker 线程里的 BaseException(SystemExit(0))——"
           "on_finish 在 SystemExit 下仍须被调用;线程随异常退出是本用例的预期,"
           "非非法转移泄漏")
def test_on_finish_called_when_run_task_raises():
    """_run_task 抛 BaseException 时,on_finish 仍须被调用。

    无 try/finally 时,SystemExit 跳过 on_finish → active_rebuilds 永久虚高,阀门卡死。
    """
    valve = _TrackingValve()
    src = _CrashSource("crash")
    by_name = {"crash": src}
    locks = {}
    mgr = UpdateManager(
        resolve_source=lambda n: by_name.get(n),
        lock_for=lambda n: locks.setdefault(n, threading.Lock()),
        concurrency=1, valve=valve,
    )
    mgr.enqueue_one("crash")
    assert _wait_true(lambda: valve.finishes >= 1, timeout=5.0), \
        "on_finish must be called even after BaseException from _run_task"
    assert valve.starts >= 1, "on_start should have been called"
    # 收尾放行(卡 4 U3):SystemExit 是 BaseException,绕过 _run_task 的
    # 状态收口,任务留在 downloading;conftest 收尾夹具会对本 manager
    # cancel_all + wait_idle,这里从写入口收进终态。
    for t in mgr._tasks.values():
        if t.state != "cancelled":
            mgr._write_state(t, "cancelled")


def test_batch_overlap_returns_existing():
    """enqueue_batch 已有活跃 batch 时返回已有 batch_id,不创建新的。"""
    mgr, _ = _make_manager([FakeSource("a"), FakeSource("b")])
    bid1 = mgr.enqueue_batch(["a", "b"])
    bid2 = mgr.enqueue_batch(["a", "b"])
    assert bid1 == bid2, "second enqueue_batch should reuse active batch"


def test_done_batches_bounded():
    """enqueue_batch 清除超过 10 个的 done batch,防止无界增长。"""
    mgr, _ = _make_manager([FakeSource("a")])
    for _ in range(15):
        bid = mgr.enqueue_batch(["a"])
        _wait_states(mgr, lambda s: all(
            tk["state"] in ("done", "failed", "cancelled") for tk in s["tasks"]),
            timeout=5)
        mgr._active_batch = None  # allow next batch
    done = [b for b in mgr._batches.values() if b.state == "done"]
    # GC retains 10 + the just-completed batch = 11 max
    assert len(done) <= 11, \
        f"done batches should be bounded (~10+1), got {len(done)}"


def test_batch_done_event_waits_for_every_settle(monkeypatch):
    """#6 done-event 计数竞态:任务在 _run_task 末尾先经 _set_state 翻终态,
    批计数 b.done 的递增落在其后的 _settle——若完成判定扫任务状态,并发的
    _settle 可在最后 1..N 个计数未落地时提前发终态 done 事件(done < total,
    在 test_batch_flows_through_manager_and_snapshot 表现为 27==28/26==28)。
    用延迟一个 settle 钉死窗口:done 事件必须 done == total。"""
    srcs = [FakeSource("a", host="h1"), FakeSource("b", host="h2")]
    mgr, _ = _make_manager(srcs, concurrency=2)
    events = []
    monkeypatch.setattr(mgr, "_emit", events.append)
    orig_settle = mgr._settle
    a_in_settle = threading.Event()
    settle_release = threading.Event()
    def _slow_settle(task):
        if task.source_name == "a":
            # #411 保留:故意拉开「终态已落、计数未记」的竞态窗口——本测的
            # 扰动本体(被测现象);换成 Event 会永久卡住 settle,所以替身
            # 只报到等放行,窗口由主线程验过后主动松开。
            a_in_settle.set()
            settle_release.wait(10)
        orig_settle(task)
    monkeypatch.setattr(mgr, "_settle", _slow_settle)
    mgr.enqueue_batch(["a", "b"])
    # 握手主侧:原 sleep(0.25) 怕错过的是「a 终态已落、批计数未记」的窗口;
    # 现在等替身报到,验过 a 确已终态再放行,窗口不靠 0.25 秒的墙钟余量。
    assert a_in_settle.wait(5), "慢结算替身未进入(settle 没跑到 a)"
    a_state = [t["state"] for t in mgr.snapshot()["tasks"] if t["source"] == "a"]
    assert a_state == ["done"], f"窗口没钉住:a 应已终态而计数未记,现 {a_state}"
    settle_release.set()
    _wait_states(mgr, lambda s: s["batch"] is None, timeout=10)
    # #378:done 事件在 _maybe_finish_batch 锁内先于清 _active_batch 发出,
    # batch 为 None 时事件必已入列;固定 0.3s 尾等改带 deadline 轮询断言本身。
    assert _wait_true(lambda: any(
        e.get("type") == "done" and e["batch"]["done"] == e["batch"]["total"] == 2
        for e in events), timeout=3.0), \
        f"terminal done event (done==total==2) not observed in events; " \
        f"batch/done events now={[(e.get('type'), e['batch'].get('done'), e['batch'].get('total')) for e in events if e.get('type') in ('batch', 'done')]}"
    done = [e for e in events if e.get("type") == "done"]
    assert done, "terminal done event never emitted"
    b = done[-1]["batch"]
    assert b["done"] == b["total"] == 2


def test_batch_total_counts_only_attached_tasks():
    """无 batch 在途任务(scheduler 的 enqueue_one_detached)吸收新 batch 中
    同源的名额:dedup 不给 batch 造任务,total 若按入参名单计,计数式完成
    判定永远到不了 total → batch 永久挂起(overlap-reject 会让后续全量更新
    一直返回死 batch id)。total 必须等于实际挂到本 batch 的任务数。"""
    release_a = threading.Event()   # #378:Event 钉住 a 的 download 相位
    a = FakeSource("a", host="h1")
    a.download = lambda token=None: release_a.wait(10)
    b = FakeSource("b", host="h2")
    mgr, _ = _make_manager([a, b], concurrency=2)
    mgr.enqueue_one_detached("a")
    assert _wait_true(lambda: any(
        t["source"] == "a" and t["state"] == "downloading"
        for t in mgr.snapshot()["tasks"]), timeout=5.0), \
        f"detached task a never reached downloading before enqueue_batch; " \
        f"tasks now={mgr.snapshot()['tasks']}"
    bid = mgr.enqueue_batch(["a", "b"])
    release_a.set()             # a 收尾,b 独占 batch
    _wait_states(mgr, lambda s: s["batch"] is None, timeout=10)
    batch = mgr._batches[bid]
    assert batch.state == "done"
    assert batch.total == 1         # 只有 b 挂到了 batch
    assert batch.done == 1


def test_late_enqueue_one_grows_running_batch_total():
    """运行中 batch 途中经 enqueue_one 挂进来的任务(set_source_enabled(enable)
    的 re-enqueue 路径)必须同步 total+1,否则其 settle 使 done 越过 total:
    batch 提前翻 done / 后续 batch 事件 done>total。"""
    release_slow = threading.Event()   # #378:Event 钉住 slow 的 download 相位
    slow = FakeSource("slow", host="h1")
    slow.download = lambda token=None: release_slow.wait(10)
    late = FakeSource("late", host="h2")
    mgr, _ = _make_manager([slow, late], concurrency=2)
    bid = mgr.enqueue_batch(["slow"])
    assert _wait_true(lambda: any(
        t["source"] == "slow" and t["state"] == "downloading"
        for t in mgr.snapshot()["tasks"]), timeout=5.0), \
        f"slow never reached downloading before late enqueue; " \
        f"tasks now={mgr.snapshot()['tasks']}"
    mgr.enqueue_one("late")         # 迟到挂载(同步读 _active_batch,无窗口)
    release_slow.set()
    _wait_states(mgr, lambda s: s["batch"] is None, timeout=10)
    b = mgr._batches[bid]
    assert b.state == "done"
    assert b.total == 2             # 迟到任务计入
    assert b.done == 2


def test_empty_batch_completes_immediately():
    """空名单 batch(全部被滤掉/空入参)按 0/0 立即完成,不挂起。"""
    mgr, _ = _make_manager([FakeSource("a")])
    bid = mgr.enqueue_batch([])
    b = mgr._batches[bid]
    assert b.state == "done"
    assert b.total == 0 and b.done == 0
    assert mgr.snapshot()["batch"] is None


class ProgressRebuildSource(FakeSource):
    """rebuild 接受 progress 并按万条节奏回调(模拟 rebuild_lmdb)。"""
    def rebuild(self, progress=None):
        assert progress is not None, "progress callback expected"
        # 末步 30000 经 min 钳到 25000:终回调恰好落在 total 上
        # (brief 原文 range(0, 25_001, ...) 终值只到 20000,断言 25000 不可达,
        # 上界改 30_001 让钳制生效——min() 钳制本就为此而设)。
        for i in range(0, 30_001, 10_000):
            progress(min(i, 25_000), 25_000)


class FailInLoadingSource(FakeSource):
    def rebuild(self, progress=None):
        if progress:
            progress(400, 1000)
        raise RuntimeError("boom")


class FailInDownloadSource(FakeSource):
    """下载相位抛非取消异常(2026-10-17 裁定:告警分报下载/构建失败)。"""
    def download(self, token=None):
        raise RuntimeError("net down")


class DownloadCountsSource(FakeSource):
    def download(self, token=None):
        if token is not None and token.on_progress:
            token.on_progress(999, 1000)

    def rebuild(self, progress=None):
        if progress:
            progress(10, 20)


def test_task_persists_counts_in_to_dict():
    t = Task(id="x", source_name="a", host=None)
    t.received, t.total = 40, 100
    d = t.to_dict()
    assert d["received"] == 40 and d["total"] == 100


def test_failed_state_carries_error_code():
    """follow-up:失败终态经 _set_state 落 error_code,序列化进事件/SSE。"""
    mgr, _ = _make_manager([])
    t = Task(id="x", source_name="a", host=None)
    mgr._set_state(t, "failed", "boom", error_code="internal")
    assert t.error_code == "internal"
    assert t.to_dict()["error_code"] == "internal"
    # #484:严格模式下转移要合法——done 只能从 loading 进。原写法从出生态
    # queued 直落 done,是测试造的场景,不是代码里的真路径。
    t2 = Task(id="y", source_name="b", host=None, state="loading")
    mgr._set_state(t2, "done")
    assert t2.to_dict()["error_code"] is None


def test_failure_sites_classify_download_vs_rebuild():
    """2026-10-17 用户裁定(源监控告警须说清挂的是哪一环):下载相位异常
    → error_code=download;构建相位异常 → error_code=rebuild;取码走
    task_failure_kind(仅 failed 态返回,其余 None)。"""
    mgr, _ = _make_manager([FailInDownloadSource("d")])
    td = mgr.enqueue_one("d")
    _wait_states(mgr, lambda s: s["tasks"] and
                 s["tasks"][0]["state"] in ("done", "failed", "cancelled"))
    tk = mgr.snapshot()["tasks"][0]
    assert tk["state"] == "failed"
    assert tk["error_code"] == "download"
    assert mgr.task_failure_kind(td.id) == "download"

    mgr2, _ = _make_manager([FailInLoadingSource("f")])
    tf = mgr2.enqueue_one("f")
    _wait_states(mgr2, lambda s: s["tasks"] and
                 s["tasks"][0]["state"] in ("done", "failed", "cancelled"))
    tk2 = mgr2.snapshot()["tasks"][0]
    assert tk2["state"] == "failed"
    assert tk2["error_code"] == "rebuild"
    assert mgr2.task_failure_kind(tf.id) == "rebuild"

    # 非 failed 态/未知 id → None(done 任务无失败分类可言)
    mgr3, _ = _make_manager([FakeSource("ok")])
    tok = mgr3.enqueue_one("ok")
    _wait_states(mgr3, lambda s: s["tasks"] and
                 s["tasks"][0]["state"] in ("done", "failed", "cancelled"))
    assert mgr3.snapshot()["tasks"][0]["state"] == "done"
    assert mgr3.task_failure_kind(tok.id) is None
    assert mgr3.task_failure_kind("does-not-exist") is None


def test_emit_progress_persists_counts_even_when_throttled():
    mgr, _ = _make_manager([])
    t = Task(id="x", source_name="a", host=None)
    mgr._emit_progress(t, 5, 100)   # pct 0→5,首跳发事件
    mgr._emit_progress(t, 6, 100)   # +1pp 且 <0.15s:事件被节流,计数仍持久化
    assert (t.received, t.total) == (6, 100)

def test_prog_info_log_carries_phase(caplog):
    """#670:PROG 落容器日志的信息行带任务相位(下载期 downloading /
    构建期 loading),数字与单位含义不变;stage 后缀仍随行。"""
    import logging
    mgr, _ = _make_manager([])
    td = Task(id="d", source_name="a", host=None, state="downloading")
    tl = Task(id="l", source_name="a", host=None, state="loading",
              stage="sync")
    with caplog.at_level(logging.INFO, logger="ipdb._tasks"):
        mgr._emit_progress(td, 5, 100)
        mgr._emit_progress(tl, 10, 100)
    msgs = {r.getMessage() for r in caplog.records}
    assert any("rebuild a: 5/100 (downloading)" in m for m in msgs)
    assert any("rebuild a: 10/100 (loading, stage sync)" in m for m in msgs)


def test_loading_progress_flows_to_snapshot():
    mgr, _ = _make_manager([ProgressRebuildSource("p")])
    mgr.enqueue_one("p")
    snap = _wait_states(mgr, lambda s: s["tasks"][0]["state"] in ("done", "failed"))
    tk = snap["tasks"][0]
    assert tk["state"] == "done"
    assert (tk["received"], tk["total"]) == (25_000, 25_000)


def test_rebuild_without_progress_kwarg_falls_back():
    mgr, _ = _make_manager([FakeSource("a")])   # FakeSource.rebuild() 无 progress 形参
    mgr.enqueue_one("a")
    snap = _wait_states(mgr, lambda s: s["tasks"][0]["state"] == "done")
    assert snap["tasks"][0]["state"] == "done"


def test_loading_failure_freezes_counts():
    mgr, _ = _make_manager([FailInLoadingSource("f")])
    mgr.enqueue_one("f")
    snap = _wait_states(mgr, lambda s: s["tasks"][0]["state"] in ("done", "failed"))
    tk = snap["tasks"][0]
    assert tk["state"] == "failed"
    assert (tk["received"], tk["total"]) == (400, 1000)


def test_phase_entry_resets_counts():
    mgr, _ = _make_manager([DownloadCountsSource("d")])
    mgr.enqueue_one("d")
    snap = _wait_states(mgr, lambda s: s["tasks"][0]["state"] in ("done", "failed"))
    tk = snap["tasks"][0]
    # 下载期 (999,1000) 必须被 loading 入口清零,终值是重建期 (10,20)
    assert (tk["received"], tk["total"]) == (10, 20)


class LoadingCountsProbeSource(FakeSource):
    """download 上报字节计数;rebuild 接受 progress 但从不回调,
    在 loading 态阻塞直到测试释放 — 使 loading 入口的清零可观察。"""
    def __init__(self, name):
        super().__init__(name)
        self.in_loading = threading.Event()
        self.release = threading.Event()
    def download(self, token=None):
        if token is not None and token.on_progress:
            token.on_progress(999, 1000)
    def rebuild(self, progress=None):
        self.in_loading.set()
        self.release.wait(timeout=5)


def test_loading_entry_zeroes_counts_before_state_event(monkeypatch):
    src = LoadingCountsProbeSource("p")
    mgr, _ = _make_manager([src])
    events = []
    monkeypatch.setattr(mgr, "_emit", events.append)
    mgr.enqueue_one("p")
    assert src.in_loading.wait(timeout=5)
    snap = mgr.snapshot()
    tk = snap["tasks"][0]
    # 下载期 (999,1000) 必须已清零:loading 状态的快照不得携带上一相位计数
    assert tk["state"] == "loading"
    assert (tk["received"], tk["total"]) == (0, 0)
    # 钉死顺序(快照不可区分):清零必须发生在 _set_state 之前。快照在 rebuild
    # 阻塞时才读,清零即使落后于 _set_state 也会归零;唯一可观察点是 loading
    # 状态事件本身 — 若它携带 999/1000,前端把下载字节当 loading 记录数,
    # 进度条假冲 ~100%(spec §4.2)。
    loading_evts = [e for e in events
                    if e.get("type") == "task" and e["task"]["state"] == "loading"]
    assert loading_evts, "loading state event never emitted"
    evt = loading_evts[0]["task"]
    assert (evt["received"], evt["total"]) == (0, 0), \
        f"loading state event carried prior-phase counts: {evt}"
    src.release.set()
    snap = _wait_states(mgr, lambda s: s["tasks"][0]["state"] in ("done", "failed"))
    assert snap["tasks"][0]["state"] == "done"


class CancellableLoadingSource(FakeSource):
    """rebuild 阻塞等待测试在 loading 态触发 cancel,验证 rebuild 返回后取消生效。"""
    def __init__(self, name):
        super().__init__(name)
        self.in_rebuild = threading.Event()
        self.release = threading.Event()
    def rebuild(self, progress=None):
        self.in_rebuild.set()
        self.release.wait(timeout=5)


def test_cancel_during_loading_takes_effect_after_rebuild():
    src = CancellableLoadingSource("c")
    mgr, _ = _make_manager([src])
    mgr.enqueue_one("c")
    assert src.in_rebuild.wait(timeout=5)
    tid = mgr.snapshot()["tasks"][0]["id"]
    mgr.cancel(tid)                    # loading 态:cancel() else 分支只置 token
    src.release.set()
    snap = _wait_states(mgr, lambda s: s["tasks"][0]["state"] in ("done", "cancelled", "failed"))
    assert snap["tasks"][0]["state"] == "cancelled"


# --- #411 转移事件面:wait_for_state / wait_snapshot(事件驱动等待)---

def test_wait_for_state_immediate_on_reached_state():
    """已到位相位零等待返回(不依赖任何窗口)。"""
    mgr, _ = _make_manager([])
    t = Task(id="x", source_name="a", host=None, state="done")
    mgr._tasks[t.id] = t
    assert mgr.wait_for_state(t.id, ("done", "failed")) == "done"


def test_wait_for_state_wakes_on_real_transition():
    """挂起任务真转移即时唤醒:下载相位钉住→放行→终态,两次等待都不靠
    固定 sleep 窗口(#411 消 bare sleep 等待的根据)。"""
    release = threading.Event()
    src = FakeSource("a")
    src.download = lambda token=None: release.wait(10)
    mgr, _ = _make_manager([src])
    t = mgr.enqueue_one("a")
    assert mgr.wait_for_state(t.id, ("downloading",), timeout=5) == "downloading"
    release.set()
    assert mgr.wait_for_state(t.id, ("done",), timeout=5) == "done"


def test_wait_for_state_timeout_returns_current_state():
    """超时不抛不挂:返回当下相位,断言可直读实际值(而非空泛超时错)。"""
    release = threading.Event()
    src = FakeSource("a")
    src.download = lambda token=None: release.wait(10)
    mgr, _ = _make_manager([src])
    t = mgr.enqueue_one("a")
    assert mgr.wait_for_state(t.id, ("downloading",), timeout=5) == "downloading"
    assert mgr.wait_for_state(t.id, ("done",), timeout=0.3) == "downloading"
    release.set()


def test_wait_for_state_unknown_task_returns_none():
    mgr, _ = _make_manager([])
    assert mgr.wait_for_state("does-not-exist", ("done",), timeout=0.1) is None


def test_wait_for_state_blocks_until_transition():
    """真阻塞语义:转移发生前等待者不返回;转移即醒。等待者进入等待面用
    Event 钉住(排除线程启动慢的假阴性),阻塞观察窗 join(0.2) 是负不变式
    观察面(等待者可运行即证明等待面没阻塞 = 被测 bug),非同步 sleep。"""
    mgr, _ = _make_manager([])
    task, _ = mgr.start_ops_round("health")
    got = {}
    entered = threading.Event()

    def _wait():
        entered.set()
        got["state"] = mgr.wait_for_state(task.id, ("done",), timeout=10)

    waiter = threading.Thread(target=_wait)
    waiter.start()
    assert entered.wait(timeout=5)
    waiter.join(timeout=0.2)
    assert waiter.is_alive(), "转移未发生,等待者必须仍阻塞(而非提前返回)"
    mgr.finish_ops_round(task.id, "done")
    waiter.join(timeout=5)
    assert not waiter.is_alive()
    assert got["state"] == "done"


def test_wait_snapshot_wakes_through_terminal_bookkeeping():
    """谓词等待面:任务终态后的批记账(_settle 的 b.done 递增与
    _maybe_finish_batch 清槽)也唤醒——「batch 释放」断言不再靠时序侥幸
    (#378 时代 test_finished_batch… 靠快照轮询兜的窗口)。"""
    srcs = [FakeSource("a", host="h1"), FakeSource("b", host="h2")]
    mgr, _ = _make_manager(srcs)
    mgr.enqueue_batch(["a", "b"])
    snap = mgr.wait_snapshot(lambda s: s["batch"] is None, timeout=10)
    assert snap["batch"] is None
    assert mgr._active_batch is None


# --- #942 重建排队:小源先跑(上次重建代价选队 + 代价账本持久化) ---
class GateSource:
    """可控起跑顺序的假源:download 记入 starts 后停在自家 gate 上,由测试
    逐个放行——单车道下排队顺序的观察点(load/rebuild 秒回,不挡观察)。"""

    def __init__(self, name, starts, gate):
        self.name = name
        self.download_host = "h"
        self._starts = starts
        self._gate = gate
        self._lock = threading.Lock()

    def download(self, token=None):
        self._starts.append(self.name)
        self._gate.wait()

    def load(self):
        pass

    def rebuild(self):
        pass


def _make_costed_manager(sources, concurrency=1, cost_path=None, clock=None):
    by_name = {s.name: s for s in sources}
    locks = {}

    def lock_for(n):
        locks.setdefault(n, threading.Lock())
        return locks[n]

    return UpdateManager(resolve_source=lambda n: by_name.get(n),
                         lock_for=lock_for, concurrency=concurrency,
                         cost_path=cost_path, clock=clock)


def _costed_sources(names, starts):
    return [GateSource(n, starts, threading.Event()) for n in names]


def test_worker_picks_cheapest_recorded_cost_first(tmp_path):
    """三个源同时入队,账本代价 81 / 0.6 / 无记录,单车道 →
    起跑顺序 0.6 → 无记录(中位数 40.8 < 81)→ 81(#942 验收①)。"""
    cost_file = tmp_path / "rebuild_cost.json"
    cost_file.write_text(json.dumps({
        "big": {"cost_s": 81.0, "ts": 1.0},
        "small": {"cost_s": 0.6, "ts": 1.0},
    }), encoding="utf-8")
    names = ("big", "small", "fresh")
    starts = []
    srcs = _costed_sources(names, starts)
    mgr = _make_costed_manager(srcs, concurrency=1, cost_path=cost_file)
    # 先停 worker 再入队:不然单车道 worker 会在 small/fresh 入队前就把
    # 队头 big 拎走,选队逻辑根本没机会看到三个任务并存(全量门下实测
    # 必现)。resume() = 公开恢复口(set _go + notify_all)。
    mgr._go.clear()
    for n in names:
        mgr.enqueue_one(n)
    mgr.resume()
    expected = ["small", "fresh", "big"]
    for i, name in enumerate(expected):
        assert _wait_true(lambda: starts[:i + 1] == expected[:i + 1]), starts
        srcs[names.index(name)]._gate.set()
    _wait_states(mgr, lambda s: all(
        t["state"] in ("done", "failed", "cancelled") for t in s["tasks"]))
    assert starts == expected


def test_worker_fifo_when_ledger_empty(tmp_path):
    """账本空(缺文件)→ 全部按无记录取 inf → 严格 min 退化回 FIFO。"""
    names = ("a", "b", "c")
    starts = []
    srcs = _costed_sources(names, starts)
    mgr = _make_costed_manager(srcs, concurrency=1,
                               cost_path=tmp_path / "rebuild_cost.json")
    mgr._go.clear()   # 同上:三任务并存后才开始选队
    for n in names:
        mgr.enqueue_one(n)
    mgr.resume()
    expected = ["a", "b", "c"]
    for i, name in enumerate(expected):
        assert _wait_true(lambda: starts[:i + 1] == expected[:i + 1]), starts
        srcs[i]._gate.set()
    _wait_states(mgr, lambda s: all(
        t["state"] in ("done", "failed", "cancelled") for t in s["tasks"]))
    assert starts == expected


def test_worker_unknown_cost_slots_at_median(tmp_path):
    """账本 5 条记录(2/4/7/8/100,中位数 7)时,无记录源排在中位数位置
    ——不在最前也不在最后;与中位数记录同价时按入队先后(票面裁定:
    没有历史的排中间)。"""
    cost_file = tmp_path / "rebuild_cost.json"
    cost_file.write_text(json.dumps({
        f"rec{c}": {"cost_s": float(c), "ts": 1.0} for c in (2, 4, 7, 8, 100)
    }), encoding="utf-8")
    # 入队序:rec2, rec4, rec7, unknown(代价=中位数 7,同价靠后), rec8, rec100
    names = ("rec2", "rec4", "rec7", "unknown", "rec8", "rec100")
    starts = []
    srcs = _costed_sources(names, starts)
    mgr = _make_costed_manager(srcs, concurrency=1, cost_path=cost_file)
    mgr._go.clear()   # 同上:六任务并存后才开始选队
    for n in names:
        mgr.enqueue_one(n)
    mgr.resume()
    expected = ["rec2", "rec4", "rec7", "unknown", "rec8", "rec100"]
    for i, name in enumerate(expected):
        assert _wait_true(lambda: starts[:i + 1] == expected[:i + 1]), starts
        srcs[names.index(name)]._gate.set()
    _wait_states(mgr, lambda s: all(
        t["state"] in ("done", "failed", "cancelled") for t in s["tasks"]))
    assert starts == expected


def test_done_records_cost_to_rebuild_cost_json(tmp_path):
    """done 后 rebuild_cost.json 里有该源的 cost_s(四段之和,数值 > 0)
    与 ts;写走原子写先例(临时文件 + rename)→ 目录不留 .tmp 残件。"""
    cost_file = tmp_path / "rebuild_cost.json"
    srcs = [FakeSource("a")]
    # 步进假钟(#901 同款公开缝 clock=):假源秒回,真钟下四段全 0.0;
    # 步进钟保证每段首尾差 ≥ 1 → cost_s(四段之和)> 0 可断言。
    ticks = iter(range(10 ** 6))
    mgr = _make_costed_manager(srcs, concurrency=1, cost_path=cost_file,
                               clock=lambda: next(ticks))
    mgr.enqueue_one("a")
    snap = _wait_states(mgr, lambda s: all(
        t["state"] in ("done", "failed", "cancelled") for t in s["tasks"]))
    assert snap["tasks"][0]["state"] == "done"
    data = json.loads(cost_file.read_text(encoding="utf-8"))
    assert data["a"]["cost_s"] > 0
    assert isinstance(data["a"]["ts"], float)
    assert list(tmp_path.glob(".*.tmp")) == []   # 原子写:rename 后无残件


# --- ops 车道让路(#1049 D3a):占道只认真跑着的源任务 + 已派发集合 ---

class _GateSource:
    """download / rebuild 各自阻在 Event 上的最小源桩(让路用例专用):
    download 阻 = 任务停在 downloading,rebuild 阻 = 停在 loading。"""

    def __init__(self, name, download_gate, rebuild_gate):
        self.name = name
        self.download_host = None
        self.download_calls = 0
        self._download_gate = download_gate
        self._rebuild_gate = rebuild_gate

    def download(self, token=None):
        self.download_calls += 1
        if not self._download_gate.wait(30):
            raise RuntimeError("test download gate never released")
        if token is not None and token.is_cancelled():
            from ipdb._sources._download import CancelledError
            raise CancelledError()

    def rebuild(self, progress=None):
        if not self._rebuild_gate.wait(30):
            raise RuntimeError("test rebuild gate never released")


def _states_by_source(snap):
    return {t["source"]: t["state"] for t in snap["tasks"]}


def test_ops_round_blocked_while_source_downloading_or_loading():
    """T10a-①:源任务真跑着(downloading / loading)→ start_ops_round 回
    (None, "sources");排队让路不放宽到放跑真重建(内存互斥保留面)。
    修批 P2-4:try/finally 释放事件门(断言失败不把 worker 卡死 30s);
    恒真断言改先接快照再显式断言目标态(修批 P1-2)。"""
    for blocking in ("download", "rebuild"):
        dl = threading.Event()
        rb = threading.Event()
        if blocking == "download":
            rb.set()               # rebuild 即返:任务停在 downloading
        else:
            dl.set()               # download 即返:任务停在 loading(rebuild 阻)
        m, by_name = _make_manager([_GateSource("a", dl, rb)], concurrency=1)
        try:
            m.enqueue_batch(["a"])
            want = "downloading" if blocking == "download" else "loading"
            snap = _wait_states(m, lambda s: _states_by_source(s).get("a") == want,
                                timeout=10)
            assert _states_by_source(snap).get("a") == want, f"任务没到 {want}"
            task, reason = m.start_ops_round("resolve")
            assert (task, reason) == (None, "sources")
        finally:
            dl.set()
            rb.set()
        snap = _wait_states(m, lambda s: _states_by_source(s).get("a") == "done",
                            timeout=10)
        assert _states_by_source(snap).get("a") == "done"


def test_ops_round_yields_to_queued_source_and_defers_dispatch():
    """T10a-②:源任务 queued(排队中,未派发)→ 解析轮占道成功;占道期间
    即使恢复派发,排队任务也不出队;finish_ops_round 后照常被取走到 done。
    同一批里钉双向互斥:轮在飞时另一轮回 (None, "round")。V5/M1(占道
    集合改回在飞四态)红在本用例占道那一步。
    修批重写(P1-1):旧版在活跃批次建立前调 pause() = 空操作,靠主线程
    抢在 worker 前面才碰巧绿;现先把 blocker 卡进下载门建起活跃批次,
    pause() 真生效后零抢时间;缺席观察改 wait_for_state 事件面(互斥被
    打破即时红,不再 sleep 干等)。"""
    blocker_dl = threading.Event()
    blocker_rb = threading.Event()
    a_dl = threading.Event()
    a_rb = threading.Event()
    m, by_name = _make_manager(
        [_GateSource("blocker", blocker_dl, blocker_rb),
         _GateSource("a", a_dl, a_rb)],
        concurrency=1)
    m.enqueue_batch(["blocker", "a"])
    try:
        snap = _wait_states(m, lambda s: _states_by_source(s).get("blocker") == "downloading",
                            timeout=10)
        assert _states_by_source(snap).get("blocker") == "downloading"
        m.pause()                  # 活跃批次已建,这次真生效(修批 P1-1)
    finally:
        # P2-2:断言失败也放行,worker 不会白卡在 download 门里 30 秒
        blocker_dl.set()
        blocker_rb.set()           # 放行 blocker 跑到 done
    snap = _wait_states(m, lambda s: _states_by_source(s).get("blocker") == "done",
                        timeout=10)
    assert _states_by_source(snap).get("blocker") == "done"
    # 无在跑源任务,worker 停摆谓词挡住派发 → "a" 稳停 queued
    snap = _wait_states(m, lambda s: _states_by_source(s).get("a") == "queued",
                        timeout=10)
    assert _states_by_source(snap).get("a") == "queued"
    a_tid = next(t["id"] for t in snap["tasks"] if t["source"] == "a")
    task, reason = m.start_ops_round("resolve")
    assert reason is None and task is not None
    # 双向:解析轮在飞,ops 轮回 (None, "round")(反之在 ③ 单独钉)
    t2, r2 = m.start_ops_round("health")
    assert (t2, r2) == (None, "round")
    m.resume()                     # 派发恢复,但轮占道 → worker 仍停摆
    # 缺席观察(修批 P2-4:sleep 改 wait_for_state,互斥被打破即时红):
    # 排队任务没被取走、没翻 downloading
    assert m.wait_for_state(a_tid, ("downloading", "loading"), timeout=0.5) == "queued"
    assert by_name["a"].download_calls == 0
    states = _states_by_source(m.snapshot())
    assert states.get("a") == "queued" and states.get("ops") == "running"
    m.finish_ops_round(task.id, "done")
    try:
        # 车道释放:排队任务被取出,download 真跑起来(此刻不放行事件门,
        # 才能钉住 downloading 这一态)
        snap = _wait_states(m, lambda s: _states_by_source(s).get("a") == "downloading",
                            timeout=10)
        assert _states_by_source(snap).get("a") == "downloading"
    finally:
        a_dl.set()
        a_rb.set()
    snap = _wait_states(m, lambda s: _states_by_source(s).get("a") == "done",
                        timeout=10)
    assert _states_by_source(snap).get("a") == "done"
    assert by_name["a"].download_calls == 1


def test_ops_round_yields_to_throttled_source_and_defers_dispatch():
    """T10a-② 补面(修批 P1-1 新增):throttled(内存阀门压住)的排队
    源任务同样让路——阀门关着入队等快照到 throttled,轮占道成功;开阀
    唤醒后轮仍占道,任务不出队;finish 后翻回 queued 跑到 done。V5/M1
    红在占道那一步。阀门桩经公开构造参数 valve= 注入(桩形照
    test_memory_valve.py:can_run / on_start / on_finish)。复审 P1-1:
    源桩换 _GateSource 并在 try/finally 里放行——0 毫秒假源盯瞬时态
    "downloading" 全靠主线程抢时间,复审实测在 finish_ops_round 末尾
    加 5ms 调度延迟该用例 100% 超时变红。"""

    class _ClosedValve:
        def __init__(self):
            self.open = False

        def can_run(self):
            return self.open

        def on_start(self):
            pass

        def on_finish(self):
            pass

    valve = _ClosedValve()
    a_dl = threading.Event()
    a_rb = threading.Event()
    m, by_name = _make_manager([_GateSource("a", a_dl, a_rb)], concurrency=1,
                               valve=valve)
    m.enqueue_batch(["a"])
    snap = _wait_states(m, lambda s: _states_by_source(s).get("a") == "throttled",
                        timeout=10)
    assert _states_by_source(snap).get("a") == "throttled"
    a_tid = next(t["id"] for t in snap["tasks"] if t["source"] == "a")
    task, reason = m.start_ops_round("resolve")
    assert reason is None and task is not None
    valve.open = True
    m.resume()                     # 开阀 + 唤醒队列:轮占道期间 worker 仍停摆
    assert m.wait_for_state(a_tid, ("downloading", "loading"), timeout=0.5) == "throttled"
    states = _states_by_source(m.snapshot())
    assert states.get("a") == "throttled" and states.get("ops") == "running"
    m.finish_ops_round(task.id, "done")
    try:
        # 车道释放 + 阀门已开:throttled 翻回 queued → downloading;
        # 此刻不放行事件门,才能钉住 downloading 这一过渡态(P1-1)
        snap = _wait_states(m, lambda s: _states_by_source(s).get("a") == "downloading",
                            timeout=10)
        assert _states_by_source(snap).get("a") == "downloading"
    finally:
        a_dl.set()
        a_rb.set()
    snap = _wait_states(m, lambda s: _states_by_source(s).get("a") == "done",
                        timeout=10)
    assert _states_by_source(snap).get("a") == "done"
    assert by_name["a"].download_calls == 1


def test_ops_round_types_share_one_lane():
    """T10a-③(反之向):health 轮在飞,解析轮回 (None, "round");收口后
    车道空出,解析轮占道成功(一轮一车道,轮类型不各占一条)。"""
    m, _ = _make_manager([], concurrency=1)
    task, reason = m.start_ops_round("health")
    assert reason is None and task is not None
    t2, r2 = m.start_ops_round("resolve")
    assert (t2, r2) == (None, "round")
    m.finish_ops_round(task.id, "done")
    t3, r3 = m.start_ops_round("resolve")
    assert r3 is None and t3 is not None
    m.finish_ops_round(t3.id, "done")


def test_ops_round_blocked_in_worker_dequeue_window():
    """T10a-④:worker 刚出队、还没翻态的窗口。公开缝构造:lock_for 返回
    一把已被持有的锁,_run_task 在翻 downloading 之前阻塞在源锁上——此刻
    任务不在 _queue 里、state 仍 queued,占道判定全靠已派发集合
    _dispatched 看见它;V4/M1b(删 _dispatched.add)红在占道被误放行。
    修批 P2-4:try/finally 释放源锁;占道断言前补前置断言钉住窗口在
    queued(翻态时机日后变化会退化成测 downloading)。"""
    dl = threading.Event(); dl.set()   # 出锁即返:本用例只钉窗口,不让任务真卡下载
    rb = threading.Event(); rb.set()
    src = _GateSource("a", dl, rb)
    dequeued = threading.Event()
    src_lock = threading.Lock()
    src_lock.acquire()             # 预持有:_run_task 取锁即阻塞在翻态前

    def lock_for(_name):
        dequeued.set()             # _run_task 取源锁 = worker 已出队并登记
        return src_lock

    m = UpdateManager(resolve_source=lambda _n: src, lock_for=lock_for,
                      concurrency=1)
    try:
        m.enqueue_one("a")
        assert dequeued.wait(10), "worker 没在时限内出队"
        assert _states_by_source(m.snapshot()).get("a") == "queued", \
            "出队窗口没钉住:任务已翻态,本用例失去信号"
        task, reason = m.start_ops_round("resolve")
        assert (task, reason) == (None, "sources"), \
            "出队未翻态窗口被误放行——_dispatched 登记缺失(M1b 靶)"
    finally:
        src_lock.release()         # 放行 worker,任务照常跑完
    snap = _wait_states(m, lambda s: _states_by_source(s).get("a") == "done",
                        timeout=10)
    assert _states_by_source(snap).get("a") == "done"


# --- 修批回归(#1049 D3a 修批 2026-12-12):死锁 / 漏锁 / 终态误挡 / 阀门异常 ---

class _LockObservedManager(UpdateManager):
    """P0-2 钉子:子类覆写写入口,记录每次调用时 self._lock 是否被当前
    线程持有(覆写观察,非替换打桩)。threading.RLock 没有公开的持有
    查询接口,标准库 C 实现(与纯 Python 后备实现)都提供 _is_owned();
    这里只读观察、不改变被测行为。"""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.write_state_lock_held: list[bool] = []

    def _write_state(self, task, state, error=None, error_code=None):
        self.write_state_lock_held.append(bool(self._lock._is_owned()))
        super()._write_state(task, state, error, error_code)


def test_ops_round_write_state_holds_manager_lock():
    """P0-2 修批钉子:start/finish_ops_round 建 ops 任务与写终态都必须在
    持有 self._lock 时经写入口落(V2 还原缩进漏锁 → start 那次 False 红)。"""
    m = _LockObservedManager(resolve_source=lambda _n: None,
                             lock_for=lambda _n: threading.Lock(),
                             concurrency=1)
    task, reason = m.start_ops_round("resolve")
    assert reason is None and task is not None
    m.finish_ops_round(task.id, "done")
    assert m.write_state_lock_held == [True, True], (
        f"写入口在未持 self._lock 时被调:{m.write_state_lock_held}"
        "(P0-2 缩进漏锁回归)")


def test_ops_round_tasks_mutation_locked_against_snapshot_stress():
    """P0-2 修批压力面:快照线程持续读 _tasks,轮次线程高频占道/收口;
    修前 start_ops_round 不持 self._lock 改字典 → RuntimeError 挂红旗。
    压力用例不要求变异必红(持锁断言用例已钉 V2),红了也记。"""
    m, _ = _make_manager([], concurrency=1)
    errors: list[Exception] = []

    def snapshotter():
        try:
            for _ in range(2000):
                m.snapshot()
        except Exception as exc:   # noqa: BLE001 - 收集给断言,不吞不报
            errors.append(exc)

    def rounder():
        try:
            for _ in range(500):
                task, reason = m.start_ops_round("resolve")
                if task is not None:
                    m.finish_ops_round(task.id, "done")
        except Exception as exc:   # noqa: BLE001 - 同上
            errors.append(exc)

    threads = [threading.Thread(target=snapshotter, daemon=True),
               threading.Thread(target=rounder, daemon=True)]  # P2-1:真死锁时进程仍能退出
    for t in threads:
        t.start()
    for t in threads:
        t.join(30)
    assert not errors, f"并发快照/轮次改字典出错:{errors!r}"
    assert all(not t.is_alive() for t in threads), "压力线程卡死"


def test_enqueue_one_and_ops_round_alternation_no_deadlock():
    """P0-1 修批钉子(确定性死锁复现):修前 enqueue_one 持 self._lock 走
    _enqueue 拿 _queue_cv,与 start/finish_ops_round 的 _queue_cv →
    self._lock 对上锁序即永久卡死。两线程各紧循环 2 秒(数千轮交替;
    隔 barrier 的锁步起跑反而不撞——临界区微秒级,先跑完的整段原子,
    只有自由紧循环才能让两把锁真正重叠),join(5) 兜底,线程未收即
    fail。V1(外层 with self._lock 加回去)在本用例红。"""
    m, _ = _make_manager([FakeSource("a")], concurrency=1)
    deadline = time.monotonic() + 2.0

    def enqueuer():
        # 每轮等终态再入队:在飞时 dedup 早退,走不到 _enqueue 的
        # _queue_cv 段(P0-1 的危险路径只在新建任务时经过)。
        while time.monotonic() < deadline:
            t = m.enqueue_one("a")
            m.wait_for_state(t.id, ("done", "failed", "cancelled"), timeout=10)

    def rounder():
        while time.monotonic() < deadline:
            task, reason = m.start_ops_round("resolve")
            if task is not None:
                m.finish_ops_round(task.id, "done")

    # P2-1:守护线程——真撞死锁时判红后 pytest 进程仍能自己退出
    te = threading.Thread(target=enqueuer, daemon=True)
    tr = threading.Thread(target=rounder, daemon=True)
    te.start()
    tr.start()
    te.join(5)
    tr.join(5)
    if te.is_alive() or tr.is_alive():
        pytest.fail("deadlock: enqueue_one 与 ops 轮交替持锁卡死(P0-1)")
    snap = _wait_states(m, lambda s: all(
        t["state"] in ("done", "failed", "cancelled") for t in s["tasks"]),
        timeout=10)
    assert all(t["state"] in ("done", "failed", "cancelled")
               for t in snap["tasks"]), "收尾仍有在飞任务"


def test_enqueue_batch_and_ops_round_high_frequency_alternation():
    """P0-1 修批钉子(高频交替):enqueue_batch 与 start/finish_ops_round
    各 300 次(每轮 cancel_batch(None) 收口批次,保证真正穿过
    enqueue_batch → enqueue_one → _enqueue;复审 P2-1:不收口则只
    触发 1 次 enqueue_one),30 秒兜底;收尾断言轮车道清空、快照全
    终态(队列排空)、快照仍可取。"""
    m, _ = _make_manager([FakeSource("a")], concurrency=1)
    errors: list[Exception] = []

    def batcher():
        try:
            for _ in range(300):
                m.enqueue_batch(["a"])
                # P2-1:每轮收口批次再建下一批;否则 enqueue_batch 见到
                # 活跃批次直接返回旧批号,300 次循环只穿过一次入队路径
                m.cancel_batch(None)
        except Exception as exc:   # noqa: BLE001 - 收集给断言
            errors.append(exc)

    def rounder():
        try:
            for _ in range(300):
                task, reason = m.start_ops_round("resolve")
                if task is not None:
                    m.finish_ops_round(task.id, "done")
        except Exception as exc:   # noqa: BLE001 - 同上
            errors.append(exc)

    tb = threading.Thread(target=batcher, daemon=True)   # P2-1:同上,真死锁不拖死进程
    tr = threading.Thread(target=rounder, daemon=True)
    tb.start()
    tr.start()
    tb.join(30)
    tr.join(30)
    assert not errors, f"高频交替出错:{errors!r}"
    assert not tb.is_alive() and not tr.is_alive(), "高频交替卡死(P0-1)"
    snap = _wait_states(m, lambda s: all(
        t["state"] in ("done", "failed", "cancelled") for t in s["tasks"]),
        timeout=10)
    assert all(t["state"] in ("done", "failed", "cancelled")
               for t in snap["tasks"]), "收尾仍有在飞任务(队列未排空)"
    assert m.ops_lane_owner() is None
    m.snapshot()                   # 快照仍可取


def test_ops_round_not_blocked_by_terminal_task_settle_window():
    """P1-3 修批钉子:任务落终态后、终态钩子(_terminal_hooks)未返 / worker
    finally 未跑完的窗口,轮次不被已派发集合误挡。V3(判定改回
    `if self._dispatched:` 一刀切)红在占道被拒;T10a-④(出队未翻态)
    仍然绿 = 收窄没放掉真正的窗口。"""
    entered = threading.Event()
    release = threading.Event()

    def slow_terminal(_snap):
        entered.set()
        release.wait(10)           # 人为拖住终态回调 = 钉住窗口

    m, _ = _make_manager([FakeSource("a")], concurrency=1)
    m.register_terminal_hook(slow_terminal)
    try:
        t = m.enqueue_one("a")
        assert m.wait_for_state(t.id, ("done",), timeout=10) == "done"
        assert entered.wait(10), "终态回调没进窗(夹具失灵)"
        # 终态已可见、回调仍卡着(worker 尚未走完 finally / discard):此刻
        # 占道必须成功——终态任务不挡轮次。
        task, reason = m.start_ops_round("resolve")
        assert reason is None and task is not None, (
            f"终态任务仍误挡轮次({reason!r})——V3 一刀切回归")
        m.finish_ops_round(task.id, "done")
    finally:
        # P2-2:断言失败也放行,worker 不卡在终态回调里等满 10 秒
        release.set()


class _ExplodeOnceValve:
    """P2-2 钉子:首次 on_finish 抛异常、之后正常的阀门桩
    (can_run / on_start 正常)。只炸一次:concurrency=2 下还能留下一个
    活 worker 跑后续任务。"""

    def __init__(self):
        self.finish_calls = 0

    def can_run(self):
        return True

    def on_start(self):
        pass

    def on_finish(self):
        self.finish_calls += 1
        if self.finish_calls == 1:
            raise RuntimeError("valve on_finish exploded (P2-2 test stub)")


@pytest.mark.thread_exception_expected(
    reason="P2-2 被测现象:阀门 on_finish 抛异常经 worker finally 外溢,"
           "线程带异常退出;本用例钉的是 discard 仍先于外溢执行")
def test_dispatched_discarded_even_when_valve_on_finish_raises():
    """P2-2 修批钉子:finally 里阀门 on_finish 抛异常不得跳过
    _dispatched.discard。V6(去掉内层 try/finally)红在占道被永久拒:
    漏 discard 的 tid 在同源再入队时被 _enqueue_one 清扫出 _tasks,此后
    占道判定查无任务对象 → 按保守处理永久拒绝轮次(单任务时终态
    已不挡轮次,P1-3 收窄后泄漏要经清扫路径才暴露)。"""
    m, _ = _make_manager([FakeSource("a")], concurrency=2,
                         valve=_ExplodeOnceValve())
    # 钉住线程退出时机:excepthook 已触发才继续断言,免 teardown 与
    # no_thread_exception_leaks 夹具赛跑(预期内异常,marker 豁免)。
    died = threading.Event()
    prev_hook = threading.excepthook

    def _spy(args):
        died.set()
        prev_hook(args)

    threading.excepthook = _spy
    try:
        t1 = m.enqueue_one("a")
        assert m.wait_for_state(t1.id, ("done",), timeout=10) == "done"
        assert died.wait(10), "worker 线程没按预期带异常退出(夹具失灵)"
        # 同源再入队:终态 t1 被清扫出 _tasks;V6 漏 discard 则其 tid 永留
        # _dispatched 且查无对象 → 轮次永久被拒。
        t2 = m.enqueue_one("a")
        assert m.wait_for_state(t2.id, ("done",), timeout=10) == "done"
    finally:
        threading.excepthook = prev_hook
    # discard 必须在异常外溢前完成(内层 try/finally):轮次此刻占道成功。
    task, reason = m.start_ops_round("resolve")
    assert reason is None and task is not None, (
        f"阀门异常跳过 _dispatched.discard,轮次被永久拒({reason!r})——V6 靶")
    m.finish_ops_round(task.id, "done")


def test_notify_valve_changed_wakes_waiting_worker():
    """notify_valve_changed(2026-12-29 主会话批,第一轮评审 F6):持 _queue_cv
    notify_all——等在队列条件变量上的线程被唤醒。"""
    m, _ = _make_manager([])
    woke = threading.Event()
    holder = threading.Event()

    def _holder():
        with m._queue_cv:
            holder.set()
            m._queue_cv.wait(timeout=10)
            woke.set()

    th = threading.Thread(target=_holder, daemon=True)
    th.start()
    assert holder.wait(5)
    time.sleep(0.05)   # 确保对方已入 wait
    m.notify_valve_changed()
    assert woke.wait(5), "notify_valve_changed 没唤醒等在 _queue_cv 的线程"
    th.join(timeout=5)
