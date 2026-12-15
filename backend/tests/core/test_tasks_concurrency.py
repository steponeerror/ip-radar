"""Concurrency regression tests for the coordinated queue/lock-protocol redesign
(#1 cancel race, #2 enqueue_batch early-done, #3 FIFO head-block). Each test
deterministically reproduces the bug against the pre-redesign code and locks
the fixed invariant. See the 9-finding code review (2026-08-12)."""
import asyncio
import json
import threading
import time

from ipdb import _task_state
from ipdb._sources._download import CancelledError
from ipdb._tasks import UpdateManager


class _Src:
    """Minimal source matching the worker's contract:
    name, download_host, download(token), rebuild()."""
    def __init__(self, name, host="h", slow=0.0):
        self.name = name
        self.download_host = host
        self._slow = slow
        self.download_calls = 0
        self.rebuild_calls = 0
    def download(self, token=None):
        self.download_calls += 1
        time.sleep(self._slow)
    def rebuild(self):
        self.rebuild_calls += 1


def _mgr(sources, concurrency=3, valve=None):
    by_name = {s.name: s for s in sources}
    locks = {}
    m = UpdateManager(
        resolve_source=lambda n: by_name.get(n),
        lock_for=lambda n: locks.setdefault(n, threading.Lock()),
        concurrency=concurrency,
        valve=valve,
    )
    return m, by_name


def _wait(mgr, predicate, timeout=5):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.01)
    return False


# ── #3 FIFO head-block ──────────────────────────────────────────────────────

class _AdmitSecondValve:
    """Valve that rejects the very first can_run check and admits everything
    after — deterministically puts the queue head into 'throttled'
    (head-of-line scenario)."""
    def __init__(self):
        self.active_rebuilds = 0
        self._blocked_once = False
    def can_run(self):
        if not self._blocked_once:
            self._blocked_once = True
            return False
        return True
    def on_start(self):
        self.active_rebuilds += 1
    def on_finish(self):
        self.active_rebuilds -= 1


def test_fifo_head_block_does_not_starve_next_task():
    """#3: a throttled task at queue[0] must NOT block tasks queued behind it.
    Pre-redesign, workers peek queue[0], see can_run=False, wait+cont without
    popping — so queue[1..N] tasks never reach any worker, defeating
    concurrency. After redesign (scan queue for an admissible task), the
    second task runs even while the head is throttled."""
    head = _Src("head")
    follower = _Src("follower", host="n")
    mgr, by_name = _mgr([head, follower], concurrency=2, valve=_AdmitSecondValve())
    mgr.enqueue_one("head")        # queue[0] = head (rejected on first check)
    mgr.enqueue_one("follower")    # queue[1] = follower (admissible)
    # The follower must run despite the head being throttled.
    ran = _wait(mgr, lambda: by_name["follower"].download_calls >= 1, timeout=3)
    # cleanup: nothing to drain (head never starts; follower is instant)
    assert ran, (
        "follower starved behind throttled head — FIFO head-block bug. "
        f"follower.download_calls={by_name['follower'].download_calls}"
    )


# ── #2 enqueue_batch early-done ─────────────────────────────────────────────

def test_enqueue_batch_no_task_orphaned_and_done_equals_total():
    """#2 invariant: every task created by enqueue_batch must carry the batch id
    and batch.done must equal batch.total. The bug (outside-lock enqueue loop +
    fast-first source nulling _active_batch mid-loop) orphans later tasks
    (batch_id=None) and leaves done < total. This locks the redesigned
    invariant. NOTE: the underlying race is timing-dependent; this test asserts
    the invariant the redesign guarantees rather than deterministically
    reproducing the race window (see #3 test for a deterministic RED)."""
    fast = _Src("fast", host="f1")
    followers = [_Src(f"s{i}", host=f"h{i}") for i in range(6)]
    mgr, by_name = _mgr([fast] + followers, concurrency=1)
    names = [s.name for s in [fast] + followers]
    bid = mgr.enqueue_batch(names)
    _wait(mgr, lambda: mgr._batches[bid].state == "done", timeout=5)
    b = mgr._batches[bid]
    orphans = [t for t in mgr._tasks.values()
               if t.source_name in set(names) and t.batch_id != bid]
    assert not orphans, f"{len(orphans)} tasks orphaned (batch_id != {bid}): {orphans}"
    assert b.done == b.total, f"done={b.done} < total={b.total}"


# ── #1 cancel race ──────────────────────────────────────────────────────────

def test_cancel_queued_task_does_not_run_and_does_not_overshoot_batch_done():
    """#1: cancel a task while it is still QUEUED (behind a worker-holding
    blocker, concurrency=1). This is the path finding #1 describes: cancel()'s
    _settle must not double-increment batch.done against _run_task's _settle if
    the worker races the cancel and runs the task anyway.

    Two invariants:
      (a) the cancelled queued task must NEVER run (download_calls == 0);
      (b) batch.done must never exceed batch.total (the double-settle symptom).

    Deterministic RED on pre-fix code: _settle had no idempotency guard, so
    cancel's settle + _run_task's settle both incremented b.done. The idempotent
    _settled flag (post-fix) closes it for every path."""
    release = threading.Event()
    blocker = _Src("blocker", host="hb")

    def hold(token=None):
        blocker.download_calls += 1
        release.wait(3)              # occupy the single worker
    blocker.download = hold
    victim = _Src("victim", host="hv")
    mgr, by_name = _mgr([blocker, victim], concurrency=1)
    bid = mgr.enqueue_batch(["blocker", "victim"])   # blocker runs, victim queued
    # let the blocker claim the worker
    _wait(mgr, lambda: by_name["blocker"].download_calls >= 1, timeout=2)
    victim_task = [t for t in mgr._tasks.values() if t.source_name == "victim"][0]
    assert victim_task.state == "queued", victim_task.state
    mgr.cancel(victim_task.id)       # cancel while QUEUED — the #1 path
    release.set()                    # let the blocker finish
    _wait(mgr, lambda: all(t.state in ("done", "failed", "cancelled")
                           for t in mgr._tasks.values()), timeout=3)
    b = mgr._batches[bid]
    assert by_name["victim"].download_calls == 0, "cancelled queued task ran anyway"
    assert b.done <= b.total, (
        f"batch.done={b.done} > total={b.total} — cancel/_run_task double-settled"
    )


# ── #488 cancel vs. start race (the wide window of #1) ─────────────────────

def _cancel_before_start_scenario():
    """搭起「victim 出队后卡在 _run_task 开头主机锁上时被取消」的场景并跑完
    (放行 blocker、两任务终态、两个 worker 都走出 _run_task),返回
    (mgr, by_name, victim_task, events)。严格/记录两模式的孪生用例共用。"""
    release = threading.Event()
    blocker = _Src("blocker", host="h488")

    def hold(token=None):
        blocker.download_calls += 1
        release.wait(3)              # 占住主机锁,把 victim 挡在起跑前
    blocker.download = hold
    victim = _Src("victim", host="h488")
    mgr, by_name = _mgr([blocker, victim], concurrency=2)
    victim_popped = threading.Event()
    locks: dict = {}

    def lock_for(n):
        # _run_task 取主机锁前调 lock_for(_enqueue_one 不调)——它在
        # victim 上被调 = victim 已出队、即将阻塞在主机锁上。
        if n == "victim":
            victim_popped.set()
        return locks.setdefault(n, threading.Lock())

    mgr._lock_for = lock_for
    events = []
    mgr._emit = events.append        # 从入队前起记录,拿全任务状态事件流
    mgr.enqueue_one("blocker")
    assert _wait(mgr, lambda: by_name["blocker"].download_calls >= 1, timeout=2), \
        "blocker 未进入 download(主机锁未被占住),前置条件不成立"
    mgr.enqueue_one("victim")
    assert victim_popped.wait(3), "victim 未出队(未进 _run_task)"
    victim_task = [t for t in mgr._tasks.values() if t.source_name == "victim"][0]
    assert victim_task.state == "queued", victim_task.state  # 卡在锁上,未翻相位
    mgr.cancel(victim_task.id)
    # #1106 修法 A(2026-12-13 所有者裁):已被工作线程领走的任务状态只由
    # 工作线程写,cancel() 对它只设标记、不代写 cancelled——旧行为钉子
    # 「cancel 刚返回即 cancelled」随之移除,改在下方放行、worker 跑到
    # _run_task 起跑预检自己补写收口后(全终态 _wait)再钉 victim 是
    # cancelled。可见后果:被主机锁卡住的排队任务,点取消后要等那把锁
    # 空出来、worker 跑到预检,状态才变 cancelled。场景其余断言
    # (事件流恰为 queued→cancelled、download_calls==0、主机锁释放)不动,
    # #488 的钉子力度不变。
    release.set()                    # 放行 blocker,让 victim 的 worker 拿到锁
    assert _wait(mgr, lambda: all(
        mgr.task_state(t.id) in ("done", "failed", "cancelled")
        for t in mgr._tasks.values()), timeout=3)
    assert mgr.task_state(victim_task.id) == "cancelled"
    # 同步点(#488 评审建议改 1,2026-11-28;口径 2026-12-14 随修法 A 更正):
    # 「全终态」等待在取消那一刻就只剩 blocker 没跑完;修法 A 后 victim 的
    # cancelled 由它自己的 worker 放行后在起跑预检补写,等到了终态也不保证
    # 该 worker 已走完 _run_task。两个 worker 都在 _run_task 的 finally 里才
    # 释放主机锁,测试线程此刻能拿到锁 = 两 worker 都走完,之后读事件流/
    # 断言不受调度时序影响(变异①的红由此钉在用例自己的断言上,记录模式
    # 孪生用例尤其依赖这一步,否则会偶发假绿)。
    hl = mgr._host_lock("h488")
    assert hl.acquire(timeout=3), "worker 未在 3s 内释放主机锁"
    hl.release()
    return mgr, by_name, victim_task, events


def _assert_victim_stays_cancelled(mgr, by_name, victim_task, events):
    """两条孪生用例共用的断言:事件流恰为 queued→cancelled(不得出现
    downloading/loading/failed),victim 没跑下载。"""
    victim_states = [e["task"]["state"] for e in events
                     if e.get("type") == "task" and e["task"]["id"] == victim_task.id]
    assert victim_states == ["queued", "cancelled"], \
        f"取消后状态被翻回在飞: {victim_states}"
    assert by_name["victim"].download_calls == 0, \
        "已取消的任务在起跑窗口之后照样跑了下载"


def test_cancel_of_task_blocked_before_start_never_flips_in_flight():
    """#488:取消一个「已出队、卡在 _run_task 开头主机锁上」的任务,状态必须
    停在 cancelled,事件流里不得出现过 downloading/loading/failed。

    确定性复现:两个源同 download_host → 共享主机锁;blocker 先起跑、在
    download 里阻塞事件;victim 出队(以 lock_for("victim") 被调为界——
    _run_task 在取主机锁前最后一站)后必阻塞在主机锁上,状态仍是 queued。
    此时取消,再放行 blocker:pre-fix worker 拿到锁照样翻 downloading(本
    用例红);post-fix 起跑前查 token 直接返回(finally 收尾幂等)。
    断言走任务状态事件流(转移序列),不只看终态;严格模式(测试缺省)。"""
    mgr, by_name, victim_task, events = _cancel_before_start_scenario()
    _assert_victim_stays_cancelled(mgr, by_name, victim_task, events)


def test_cancel_of_task_blocked_before_start_record_mode_never_flips(monkeypatch):
    """记录模式(生产形态)孪生用例(#488 评审建议改 1):全套件 autouse 的
    严格模式在这里翻回 False,验证生产形态下取消也不被翻回在飞。变异①
    (去掉 _run_task 起跑前的提前返回)在这条上红在用例自己的断言(取消后
    状态被翻回在飞 / 已取消的任务照样跑了下载),不靠线程异常夹具「碰上」。"""
    monkeypatch.setattr(_task_state, "_strict", False)
    mgr, by_name, victim_task, events = _cancel_before_start_scenario()
    _assert_victim_stays_cancelled(mgr, by_name, victim_task, events)


# ── pause/abort without active batch (batchless single-source updates) ──────

def test_pause_without_active_batch_does_not_wedge_workers():
    """pause() 在无 active batch(batchless 单源更新在飞)时不得清 _go:
    否则 worker 全体 cv-wait,新任务永远 queued,且无任何 batch 事件可
    供前端渲染 Resume — 永久卡死,只能重启后端恢复。"""
    src = _Src("solo")
    mgr, by_name = _mgr([src], concurrency=1)
    mgr.pause()                                  # batchless 状态下 pause
    mgr.enqueue_one("solo")
    ran = _wait(mgr, lambda: by_name["solo"].rebuild_calls >= 1, timeout=3)
    assert ran, "pause() without an active batch must not block workers"


def test_cancel_batch_none_without_active_batch_cancels_batchless_task():
    """cancel_batch(None) 在无 active batch 时应清掉在飞的 batchless 任务
    (前端 Abort 按钮对单源更新是真实按钮,不是摆设)。"""
    src = _Src("slow", slow=2.0)
    mgr, by_name = _mgr([src], concurrency=1)
    task = mgr.enqueue_one("slow")
    started = _wait(mgr, lambda: by_name["slow"].download_calls >= 1, timeout=3)
    assert started
    mgr.cancel_batch(None)                       # 无 active batch 的 abort
    done = _wait(mgr, lambda: mgr.task_state(task.id) in
                 ("cancelled", "failed", "done"), timeout=3)
    assert done and mgr.task_state(task.id) != "done", \
        "batchless task must be cancelled, not run to completion"


# ── #1106 UpdateManager 六项并发缺陷(修法 A/B/C,2026-12-13 所有者定)───
# 第 3 项(resume/pause 交错)与第 5 项(批次计数倒挂)的窗口贴着两把锁
# 之间或清扫时机上,公开接口卡不住,不写假测试:由 TLA+ 模型全状态检查
# 与技能复现脚本负责(任务书 §三)。


def _pinned_manager(sources, concurrency=1):
    """造一个把 worker 钉在「起跑预检之后、相位写之前」的 UpdateManager:
    用公开注入缝 clock= 构造(#901 同款,不 patch 私名),worker 线程第一次
    读钟(_run_task 的 t_run0 = self._clock(),紧跟 token 预检)时停在事件上。
    返回 (mgr, by_name, pinned, let_worker_go, release)。"""
    pinned = threading.Event()
    let_worker_go = threading.Event()
    release = threading.Event()
    hit = []
    real_clock = time.monotonic

    def clock():
        # 只钉 worker 线程的第一次读钟(= t_run0,预检之后);主线程入队
        # 读钟与 worker 后续读钟照常直通。
        if threading.current_thread() is not threading.main_thread() and not hit:
            hit.append(1)
            pinned.set()
            let_worker_go.wait(5)
        return real_clock()

    by_name = {s.name: s for s in sources}
    locks: dict = {}
    mgr = UpdateManager(
        resolve_source=lambda n: by_name.get(n),
        lock_for=lambda n: locks.setdefault(n, threading.Lock()),
        concurrency=concurrency,
        clock=clock,
    )
    return mgr, by_name, pinned, let_worker_go, release


def test_cancel_of_dispatched_task_keeps_ops_lane_blocked():
    """#1106 第 1 项(SerialLaneExclusion)+ 修法 A:已被 worker 领走(出队进
    _dispatched)但还没翻相位的任务,cancel() 只设取消标记、不写状态——
    worker 自己收口前,串行车道(start_ops_round)必须继续被占。

    确定性缝:_pinned_manager 把 worker 钉在起跑预检之后( finding 1 的
    取消窗)。pre-fix:cancel() 无锁读到 queued 就代写 cancelled,
    start_ops_round 见「终态」放行轮次(红);post-fix:任务仍 queued 且在
    _dispatched,轮次被拒(绿),放行后 worker 自己以 cancelled 收口。"""
    def dl(token=None):
        # 放行或取消任一到达即走:取消按契约抛 CancelledError(收口 cancelled);
        # release 是后绑定的闭包名,指 _pinned_manager 返回的放行事件
        while not release.wait(0.05):
            if token.is_cancelled():
                raise CancelledError()

    src = _Src("victim")
    src.download = dl
    mgr, by_name, pinned, let_worker_go, release = _pinned_manager([src])
    try:
        t = mgr.enqueue_one("victim")
        assert pinned.wait(5), "worker 未被钉到起跑预检之后(夹具失灵)"
        mgr.cancel(t.id)
        # 修法 A 的核心断言:领走的任务未被 worker 收口前,轮次必须被占
        ops_task, busy = mgr.start_ops_round("health")
        assert ops_task is None and busy == "sources", (
            f"已领走任务的取消被代写成终态,轮次被放行(busy={busy!r})")
        let_worker_go.set()
        assert mgr.wait_for_state(t.id, ("cancelled",), timeout=5) == "cancelled"
    finally:
        let_worker_go.set()
        release.set()


def test_worker_survives_cancel_before_phase_write():
    """#1106 第 4 项(NoIllegalStateTransitions)+ 修法 A 的领走后不代写态:
    cancel() 落在 worker 起跑预检之后、相位写之前的窗里,pre-fix 代写的
    cancelled 会被 worker 的 downloading 相位写打出非法转移——严格模式下
    工作线程当场炸死,之后再入队的任务永远没人跑。post-fix:cancel 只设
    标记,worker 正常翻 downloading、源正常返回后按取消收口,线程活着,
    同源再入队能跑完。(起跑预检「先自写 cancelled 再返回」的收口路径由
    _cancel_before_start_scenario 覆盖——本用例把 worker 钉在预检之后,
    cancel 到达时预检已过。)"""
    def dl(token=None):
        # 源不感知取消:放行后正常返回、不抛异常(测的是相位写合法性);
        # release 是后绑定的闭包名,指 _pinned_manager 返回的放行事件
        calls.append(1)
        release.wait(3)

    calls: list = []
    src = _Src("victim")
    src.download = dl
    mgr, by_name, pinned, let_worker_go, release = _pinned_manager([src])
    try:
        t = mgr.enqueue_one("victim")
        assert pinned.wait(5), "worker 未被钉到起跑预检之后(夹具失灵)"
        mgr.cancel(t.id)
        let_worker_go.set()
        release.set()
        assert mgr.wait_for_state(
            t.id, ("done", "failed", "cancelled"), timeout=5) == "cancelled"
        # 工作线程没被打崩:同源再入队,新任务正常跑完
        nxt = mgr.enqueue_one("victim")
        assert mgr.wait_for_state(nxt.id, ("done", "failed"), timeout=5) == "done"
        assert len(calls) == 2, "新任务应真跑一次下载(两次起跑都被预检/收口放行)"
    finally:
        let_worker_go.set()
        release.set()


def test_cancel_wins_over_download_exception(tmp_path, monkeypatch):
    """#1106 第 6 项(取消优先,修法 B):下载中取消,下载随后抛普通异常
    (OSError)→ cancelled 收口,不落 failed、不进下载失败账本
    (rebuild-log.ndjson 无 download_failed 行)。"""
    monkeypatch.setenv("IP_RADAR_DATA_DIR", str(tmp_path))
    from ipdb._rebuild_log import LOG_NAME

    release = threading.Event()

    def dl(token=None):
        release.wait(3)
        raise OSError("boom")

    src = _Src("dlsrc")
    src.download = dl
    mgr, _ = _mgr([src])
    t = mgr.enqueue_one("dlsrc")
    assert mgr.wait_for_state(t.id, ("downloading",), timeout=5) == "downloading"
    mgr.cancel(t.id)
    release.set()
    assert mgr.wait_for_state(
        t.id, ("done", "failed", "cancelled"), timeout=5) == "cancelled"
    log = tmp_path / LOG_NAME
    rows = ([json.loads(ln) for ln in log.read_text(encoding="utf-8").splitlines()
             if ln] if log.exists() else [])
    assert not [r for r in rows
                if r.get("event") == "download_failed" and r.get("source") == "dlsrc"], \
        "已取消任务的下载异常不得进下载失败账本"


def test_cancel_wins_over_rebuild_exception(tmp_path, monkeypatch):
    """#1106 第 6 项(取消优先,修法 B)进程内重建同款:重建中取消,重建
    抛普通异常(OSError)→ cancelled 收口,不落 failed(rebuild-only 车道
    跳过下载直进 loading,子进程车道不设开关 = 进程内)。"""
    # 外部环境若导出 IP_RADAR_REBUILD_SUBPROCESS 会把本用例推进子进程车道,
    # 假源的 rb() 永远调不到(#1106 评审 P2):显式清掉。
    monkeypatch.delenv("IP_RADAR_REBUILD_SUBPROCESS", raising=False)
    raw = tmp_path / "rbsrc.raw"
    raw.write_text("x")
    entered, release = threading.Event(), threading.Event()

    def rb():
        entered.set()
        release.wait(3)
        raise OSError("boom")

    src = _Src("rbsrc")
    src._path = str(raw)
    src.rebuild = rb
    mgr, _ = _mgr([src])
    t = mgr.enqueue_one_detached("rbsrc", rebuild_only=True)
    assert entered.wait(5), "worker 未进重建(夹具失灵)"
    mgr.cancel(t.id)
    release.set()
    assert mgr.wait_for_state(
        t.id, ("done", "failed", "cancelled"), timeout=5) == "cancelled"


def test_paused_batch_finishing_reopens_dispatch():
    """#1106 第 2 项(NoWedgedWorkers,修法 C):暂停中的批次跑完收 done 后,
    派发闸必须重开——pre-fix _go 永远关着,之后排队的单源更新永久卡死且
    无 Resume 入口(红)。排队的任务是 enqueue_one_detached(公开口,
    scheduler 同款):不挂暂停中的批次,批次才能先收尾。"""
    gate = threading.Event()

    def hold(token=None):
        gate.wait(3)

    s1 = _Src("first")
    s1.download = hold
    s2 = _Src("second")
    mgr, by_name = _mgr([s1, s2], concurrency=1)
    mgr.enqueue_batch(["first"])
    snap = mgr.wait_snapshot(
        lambda s: s["batch"] is not None and any(
            t["state"] == "downloading" for t in s["tasks"]), timeout=5)
    mgr.pause()
    assert mgr.snapshot()["batch"]["state"] == "paused"
    t2 = mgr.enqueue_one_detached("second")
    assert mgr.task_state(t2.id) == "queued", "派发闸应关着,新任务停在排队"
    gate.set()                       # 放行首批任务 → 批次在暂停态收 done
    assert mgr.wait_snapshot(lambda s: s["batch"] is None, timeout=5)["batch"] is None, \
        "暂停中的批次未收尾"
    assert mgr.wait_for_state(
        t2.id, ("done", "failed", "cancelled"), timeout=5) == "done", (
        "批次收 done 后派发闸未重开,排队的单源更新被永久卡死")


def test_batch_event_stream_gets_real_total_before_first_settle_and_mid_batch():
    """#1106 评审 P1(修法 D 收尾):建批首条 batch 事件 total=0,填充期
    逐源入队只涨内存计数、不发 batch 事件——首个源结算前,订阅端会一直
    停在 0/0。修后:填充结束(enqueue_batch 的 finally)补推一条带实际
    total 的 batch 事件;批运行中途 enqueue_one 挂进新源也即时推 batch
    事件。只走公开 API(subscribe/enqueue_batch/enqueue_one);源用阻塞
    下载钉住,两条断言都在任一源结算前做出。"""
    release = threading.Event()

    def hold(token=None):
        release.wait(5)

    s1 = _Src("slow1")
    s1.download = hold
    s2 = _Src("slow2")
    s2.download = hold
    third = _Src("third")
    mgr, by_name = _mgr([s1, s2, third], concurrency=2)
    loop = asyncio.new_event_loop()
    q = mgr.subscribe(loop)

    def wait_for_event(predicate, seconds):
        """逐条读事件,谓词命中即返回该事件;窗口耗尽未命中返回 None
        (断言必须钉在「谓词真命中」上,不能数「收集到了几条 batch」)。"""
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            remaining = deadline - time.monotonic()
            try:
                ev = loop.run_until_complete(
                    asyncio.wait_for(q.get(), timeout=remaining))
            except asyncio.TimeoutError:
                return None
            if predicate(ev):
                return ev
        return None

    try:
        mgr.enqueue_batch(["slow1", "slow2"])
        # 建批返回(填充已结束)即读:两个源都还阻塞在 download 里,批内
        # 零结算。修前事件流只有首条 total=0 的 batch 事件(红);修后必有
        # 一条 total==2、done==0 的。
        ev = wait_for_event(
            lambda e: e.get("type") == "batch"
            and e["batch"]["total"] == 2 and e["batch"]["done"] == 0, 2)
        assert ev is not None, (
            "填充结束后事件流里没有 total==2/done==0 的 batch 事件,"
            "订阅端停在 0/0")
        # 批运行中途再挂一个新源(third):事件流要立即拿到 total==3 的
        # batch 事件(源仍全阻塞,done 恒为 0)。
        mgr.enqueue_one("third")
        ev = wait_for_event(
            lambda e: e.get("type") == "batch"
            and e["batch"]["total"] == 3 and e["batch"]["done"] == 0, 2)
        assert ev is not None, "中途挂批没有即时推送 total==3 的 batch 事件"
    finally:
        release.set()
        _wait(mgr, lambda: all(
            t["state"] in ("done", "failed", "cancelled")
            for t in mgr.snapshot()["tasks"]), timeout=5)
        mgr.unsubscribe(q)
        loop.close()


class _FreezeOnEmitLoop:
    """不跑事件的假 event loop,只当 subscribe() 的公开注入缝用:armed 期间
    第 2 次 call_soon_threadsafe 冻在闸上——第 1 次是 cancel 排队分支的
    task 事件,第 2 次是 _settle 的批计数 batch 事件,正好冻在「cancel 的
    预通知已发、_maybe_finish_batch 的 _go.set() 还没跑」之间。没有这道
    冻结,收尾线程会一路跑完 _go.set() 才让出 GIL,被预通知唤醒的 worker
    复查时 _go 已开,锁外 notify_all 的变异抓不住(实测绿)。冻结窗里
    worker 复查确定读到 _go 关着、重新睡下;随后 _go.set() 若无锁外
    notify_all(#1106 修法 C 的锁外 notify 段)它再也不会醒。"""

    def __init__(self):
        self.armed = False
        self._seen = 0
        self.arrived = threading.Event()
        self.gate = threading.Event()

    def call_soon_threadsafe(self, fn, *args):
        if not self.armed:
            return None
        self._seen += 1
        if self._seen < 2:
            return None
        self.arrived.set()
        assert self.gate.wait(5), "收尾线程冻结闸未放行(夹具失灵)"
        return None


def test_paused_batch_closed_by_cancel_wakes_sleeping_worker():
    """#1106 评审 P1(第 5 条测试的补强钉子):工作线程全体因暂停睡在
    _queue_cv.wait() 上时,批次由调用方线程收尾——cancel 掉暂停批次里最后
    一个还在排队的任务,_maybe_finish_batch 结批、重开 _go 后靠锁外的
    _queue_cv.notify_all() 唤醒睡眠 worker(删掉这段 notify 这条测试确定性
    红;原第 5 条测试里 worker 自己在跑,删了照样绿)。场景:concurrency=1,
    first 跑完收口后唯一 worker 睡在循环头;second 留在批内排队;detached
    的 third 也在排队;测试主线程 cancel(second) 同步结批,third 必须被
    唤醒跑完。确定性靠 _FreezeOnEmitLoop 把收尾线程冻在预通知与 _go.set()
    之间(公开缝 subscribe(loop),不 patch 私名)。"""
    gate = threading.Event()

    def hold(token=None):
        gate.wait(3)

    s1 = _Src("first")
    s1.download = hold
    s2 = _Src("second")
    third = _Src("third")
    mgr, by_name = _mgr([s1, s2, third], concurrency=1)
    mgr.enqueue_batch(["first", "second"])
    assert mgr.wait_snapshot(
        lambda s: s["batch"] is not None and any(
            t["state"] == "downloading" for t in s["tasks"]), timeout=5)
    mgr.pause()
    assert mgr.snapshot()["batch"]["state"] == "paused"
    t_first = [t for t in mgr.snapshot()["tasks"]
               if t["source"] == "first"][0]
    t_second = [t for t in mgr.snapshot()["tasks"]
                if t["source"] == "second"][0]
    assert t_second["state"] == "queued"
    gate.set()                       # 放行 first → 唯一 worker 跑完回到循环头睡
    assert mgr.wait_for_state(t_first["id"], ("done",), timeout=5) == "done"
    snap = mgr.snapshot()
    assert snap["batch"]["state"] == "paused", snap["batch"]
    assert (snap["batch"]["done"], snap["batch"]["total"]) == (1, 2), snap["batch"]
    assert [t for t in snap["tasks"]
            if t["source"] == "second"][0]["state"] == "queued"
    # 再挂一个 batchless 单源:派发闸关着,和 second 一起留在队列里
    t3 = mgr.enqueue_one_detached("third")
    assert mgr.task_state(t3.id) == "queued", "派发闸应关着,新任务停在排队"
    # 布防冻结闸 + 看守线程:cancel 冻在预通知后、_go.set() 前时撤防放行
    freeze = _FreezeOnEmitLoop()
    mgr.subscribe(freeze)
    freeze_ok: list = []

    def _release_freeze():
        freeze_ok.append(freeze.arrived.wait(5))
        freeze.armed = False
        # 冻结期间 cancel() 的 notify_all 会先叫醒睡着的 worker;它要重新拿到
        # _queue_cv、看到派发闸还关着,才睡回去。留出这段时间再放行,保证变异
        # (删掉锁外 notify_all)时 worker 确实还睡着,而不是恰好被前一次唤醒
        # 带着跑完 third(#1106 第三步评审 P2-1)。
        time.sleep(0.05)
        freeze.gate.set()

    keeper = threading.Thread(target=_release_freeze, daemon=True)
    freeze.armed = True
    keeper.start()
    # 测试主线程(非工作线程)取消批内最后一个排队任务:cancel() 同步走
    # _settle → _maybe_finish_batch 结束暂停批次、重开 _go 并锁外 notify_all
    mgr.cancel(t_second["id"])
    keeper.join(5)
    assert freeze_ok and freeze_ok[0], "收尾线程未到达冻结点(夹具失灵)"
    assert mgr.wait_snapshot(lambda s: s["batch"] is None, timeout=5)[
        "batch"] is None, "暂停中的批次未收尾"
    assert mgr.wait_for_state(
        t3.id, ("done", "failed", "cancelled"), timeout=5) == "done", (
        "调用方线程结批后睡眠 worker 未被唤醒,排队的单源更新被永久卡死")
