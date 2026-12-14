#!/usr/bin/env python
"""Regression checks for the five UpdateManager findings (plus the finding-6
cancel-beats-exception path) of spec/UpdateManager.tla, asserted against the
real UpdateManager (backend/ipdb/_tasks.py) in the current working tree.

History: all five findings were found by TLC (scripts/check.sh) at sync commit
1525a2ce and reproduced here against the then-buggy code. #1106 step 1 fixed
the code; this script now asserts the FIXED behavior per finding — it is a
regression check, not a repro. The thread-ordering hooks still pin threads at
the exact windows the TLC counterexamples used (the windows are private-name
staging on purpose; this script is not part of the pytest patch-count gate).

Run from the repository root:

    backend/.venv/bin/python .pi/skills/verify-update-manager/scripts/repro_findings.py

Each check prints "[... OK]" on the fixed behavior. Degraded behavior prints
"[... REGRESSION] <what slipped>" and the script exits 1 at the end. Exit 0 =
all six checks hold on the current code.
"""
from __future__ import annotations

import inspect
import os
import sys
import tempfile
import threading
import time
from pathlib import Path

REPO_ROOT = Path(inspect.getsourcefile(lambda: 0)).resolve().parents[4]
sys.path.insert(0, str(REPO_ROOT / "backend"))

from ipdb import _task_state  # noqa: E402
from ipdb._tasks import UpdateManager  # noqa: E402


class Src:
    """Stand-in source: download()/rebuild() run the given callback."""

    def __init__(self, name, on_download=None, on_rebuild=None):
        self.name = name
        self.download_host = None
        self._on_dl = on_download
        self._on_rb = on_rebuild
        self._path = None

    def download(self, token=None):
        if self._on_dl:
            self._on_dl(token)

    def rebuild(self):
        if self._on_rb:
            self._on_rb()


def make_mgr(sources, concurrency=1):
    by = {s.name: s for s in sources}
    locks = {}
    return UpdateManager(
        resolve_source=lambda n: by.get(n),
        lock_for=lambda n: locks.setdefault(n, threading.Lock()),
        concurrency=concurrency,
    )


def temp_raw_file():
    f = tempfile.NamedTemporaryFile(delete=False)
    f.close()
    return f.name


def run_in_thread(fn, timeout=5.0):
    """Run fn in a thread; wait up to timeout; return (thread, exception_or_None)."""
    box = {}

    def body():
        try:
            fn()
        except BaseException as e:  # noqa: BLE001 — the test wants to see any failure
            box["exc"] = e

    t = threading.Thread(target=body, daemon=True)
    t.start()
    t.join(timeout)
    return t, box.get("exc")


def wake_dispatch(m):
    """_go.set() plus the cv notify the code always pairs with it."""
    m._go.set()
    with m._queue_cv:
        m._queue_cv.notify_all()


# ---------------------------------------------------------------- Finding 2
def finding_2_paused_batch_finishing_reopens_dispatch():
    """NoWedgedWorkers. FIXED (fix C): when a paused batch finishes,
    _maybe_finish_batch re-opens _go and notifies, so a task queued afterwards
    runs instead of sleeping on _go forever."""
    gate = threading.Event()
    s = Src("s1", on_download=lambda tok: gate.wait(5))
    m = make_mgr([s])
    m.enqueue_batch(["s1"])
    m.wait_snapshot(lambda snap: snap["tasks"][0]["state"] == "downloading", timeout=5)
    m.pause()
    assert m.snapshot()["batch"]["state"] == "paused"
    gate.set()  # the only task finishes while the batch is paused
    m.wait_snapshot(lambda snap: snap["batch"] is None, timeout=5)
    t2 = m.enqueue_one("s1")
    snap = m.wait_snapshot(
        lambda s: s["tasks"][-1]["state"] == "done", timeout=5)
    assert snap["tasks"][-1]["state"] == "done", \
        f"queued task after finished paused batch still {snap['tasks'][-1]['state']!r} — dispatch stayed closed"
    assert m._go.is_set()
    print("[Finding 2 NoWedgedWorkers OK] paused batch finished -> batch closed, "
          f"_go re-opened, follow-up task {t2.id} ran to done")


# ---------------------------------------------------------------- Finding 1 + 4
def finding_1_and_4_cancel_of_dispatched_task_writes_nothing():
    """SerialLaneExclusion + NoIllegalStateTransitions. FIXED (fix A): cancel()
    of a task the worker already dequeued only sets the token — it writes no
    state (the worker's checkpoints own the terminal write), so start_ops_round
    is refused while rebuild() runs and no cancelled -> loading rewrite
    happens (checked here in record mode; finding_1b covers strict mode)."""
    _task_state._strict = False
    before = _task_state.illegal_transition_count()
    entered, release = threading.Event(), threading.Event()
    s = Src("s2", on_rebuild=lambda: (entered.set(), release.wait(5)))
    s._path = temp_raw_file()  # rebuild-only lane: skip download, go straight to loading
    m = make_mgr([s])
    real_clock = m._clock
    worker_after_precheck, let_worker_go = threading.Event(), threading.Event()
    hit = []

    def clock_hook():
        # First _clock() call on a worker thread = _run_task's t_run0 read
        # (line 1488), right after the pre-start token check (1479).
        if threading.current_thread() is not threading.main_thread() and not hit:
            hit.append(1)
            worker_after_precheck.set()
            let_worker_go.wait(5)
        return real_clock()

    m._clock = clock_hook
    try:
        t = m.enqueue_one_detached("s2", rebuild_only=True)
        assert worker_after_precheck.wait(5), "worker did not pass the pre-start check"
        m.cancel(t.id)
        assert m.task_state(t.id) == "queued", (
            f"cancel wrote state {m.task_state(t.id)!r} for a dispatched task "
            "— fix A slipped: dispatched tasks must only get the token set")
        let_worker_go.set()
        assert entered.wait(5), "worker did not enter rebuild()"
        ops_task, busy = m.start_ops_round("health")
        assert ops_task is None and busy is not None, (
            f"ops round admitted (busy={busy!r}) while rebuild() is running "
            "for a dispatched task — SerialLaneExclusion slipped")
        release.set()
        m.wait_snapshot(lambda s: s["tasks"][-1]["state"] == "cancelled", timeout=5)
        assert m.task_state(t.id) == "cancelled", m.task_state(t.id)
        after = _task_state.illegal_transition_count()
        assert after == before, f"illegal transitions {before} -> {after}"
        print("[Finding 1+4 SerialLaneExclusion + NoIllegalStateTransitions OK] "
              "cancel of dispatched task set the token only (state stayed "
              "'queued'), ops round refused while rebuild() ran, task settled "
              f"'cancelled' with 0 illegal transitions (worker wrote the terminal state)")
    finally:
        let_worker_go.set()
        release.set()
        os.unlink(s._path)


# ---------------------------------------------------------------- Finding 1b (strict mode)
def finding_1b_cancel_during_loading_worker_survives_strict_mode():
    """SerialLaneExclusion, strict mode. FIXED (fix A): cancel() while the
    worker is inside rebuild() (state 'loading') sets the token only; the
    worker survives strict mode, writes the legal loading -> cancelled itself,
    and start_ops_round stays refused the whole time with 0 illegal writes."""
    _task_state._strict = True
    before = _task_state.illegal_transition_count()
    in_rebuild, release = threading.Event(), threading.Event()
    s = Src("s3", on_rebuild=lambda: (in_rebuild.set(), release.wait(5)))
    s._path = temp_raw_file()
    m = make_mgr([s])
    m._go.clear()  # hold dispatch until the task is staged
    t = m.enqueue_one_detached("s3", rebuild_only=True)
    try:
        wake_dispatch(m)
        assert in_rebuild.wait(5), "worker did not enter rebuild()"
        m.cancel(t.id)  # dispatched -> token only (fix A contract)
        state_after_cancel = m.task_state(t.id)
        assert state_after_cancel == "loading", (
            f"cancel wrote state {state_after_cancel!r} for a dispatched task "
            "— fix A slipped")
        ops_task, busy = m.start_ops_round("resolve")
        assert ops_task is None and busy is not None, (
            f"ops round admitted (busy={busy!r}) while rebuild() is running")
        release.set()
        m.wait_snapshot(lambda s: s["tasks"][-1]["state"] == "cancelled", timeout=5)
        assert m.task_state(t.id) == "cancelled", m.task_state(t.id)
        assert _task_state.illegal_transition_count() == before, "illegal transition in strict mode"
        print("[Finding 1b SerialLaneExclusion OK, strict mode] cancel during "
              "rebuild() set the token only, worker survived strict mode and "
              "wrote loading -> cancelled itself, ops round stayed refused, "
              "0 illegal transitions")
    finally:
        release.set()
        os.unlink(s._path)


# ---------------------------------------------------------------- Finding 3
def finding_3_pause_cannot_slip_into_resume():
    """PauseHonorsGo. FIXED (fix C): resume() writes the batch back to running
    and sets _go under one _lock section, so a pause() from another thread can
    no longer land in between and be overwritten by the stale set. The probe
    fires pause() from a side thread right at _go.set() time and watches where
    it lands: on the fixed code the side pause blocks on _lock for the whole
    probe window (the set provably runs under the lock) and only takes effect
    after resume() returned — batch paused with _go cleared, which is
    consistent; on the old code shape the side pause completes inside the
    window and the stale set re-opens dispatch over a paused batch."""
    gate = threading.Event()
    s = Src("s3b", on_download=lambda tok: gate.wait(5))
    m = make_mgr([s])
    m.enqueue_batch(["s3b"])
    m.wait_snapshot(lambda snap: snap["tasks"][0]["state"] == "downloading", timeout=5)
    m.pause()
    real_set = m._go.set
    probe = {}
    side_pause = threading.Thread(target=m.pause, daemon=True)

    def set_with_interleaved_pause():
        side_pause.start()
        side_pause.join(0.5)
        if side_pause.is_alive():
            probe["pause_blocked_on_lock"] = True  # set runs with _lock held (fixed shape)
        return real_set()

    m._go.set = set_with_interleaved_pause
    m.resume()
    m._go.set = real_set  # un-hook: the later batch close must hit the real setter
    side_pause.join(5)  # the blocked side pause lands right after resume() returns
    b = m._batches[m._active_batch] if m._active_batch else None
    assert not (b is not None and b.state == "paused" and m._go.is_set()), (
        "batch.state == 'paused' while _go.is_set() — the resume-pause race "
        "window is back (PauseHonorsGo)")
    assert probe.get("pause_blocked_on_lock"), (
        "the side pause completed inside resume()'s _go.set() — fix C slipped: "
        "the state write and the set must share the lock")
    gate.set()
    print("[Finding 3 PauseHonorsGo OK] side pause blocked on _lock until "
          "resume() returned; the stale set cannot re-open a paused batch")


# ---------------------------------------------------------------- Finding 5
def finding_5_batch_ledger_balances_across_populate_sweep():
    """BatchAccountingSound. FIXED (fix D): every task that joins the active
    batch bumps total at attach time (populate included), and the end-of-loop
    re-stamp is gone — so cancelling a batch task mid-populate leaves the
    ledger balanced: no premature close, done == total at the end."""
    s = Src("s4")
    m = make_mgr([s])
    m._go.clear()  # keep tasks queued while the race is staged
    real_enqueue_one, real_settle = m.enqueue_one, m._settle
    stage = {}

    def settle_hook(task):
        if task is stage.get("t_old"):
            stage["cancel_wrote"].set()
            stage["let_cancel_settle"].wait(5)
        return real_settle(task)

    def enqueue_one_hook(name):
        if "t_old" not in stage:
            stage["cancel_wrote"], stage["let_cancel_settle"] = threading.Event(), threading.Event()
            stage["t_old"] = real_enqueue_one(name)  # concurrent single-source update
            th, exc = run_in_thread(lambda: m.cancel(stage["t_old"].id), timeout=0.01)
            stage["thread"] = th
            assert exc is None, exc
            assert stage["cancel_wrote"].wait(5)
        return real_enqueue_one(name)  # enqueue_batch's own call for this source

    m._settle, m.enqueue_one = settle_hook, enqueue_one_hook
    bid = m.enqueue_batch(["s4"])
    stage["let_cancel_settle"].set()
    stage["thread"].join(5)
    b = m._batches[bid]
    t_new = m._tasks[m._by_source["s4"]]
    assert (b.done, b.total) == (1, 2), (
        f"batch ledger ({b.done}/{b.total}) after mid-populate cancel — fix D "
        "slipped: total must count every task that attached (t_old + t_new)")
    assert b.state != "done" and m._active_batch == bid, (
        f"batch closed early (state={b.state!r}) with its replacement task "
        "still unsettled — premature close is back")
    assert t_new.state == "queued" and not t_new._settled, (
        f"replacement task state {t_new.state!r} settled={t_new._settled}")
    wake_dispatch(m)
    m.wait_snapshot(lambda snap: snap["tasks"][-1]["state"] == "done", timeout=5)
    assert (b.state, b.done, b.total) == ("done", 2, 2), (
        f"final ledger ({b.state}, {b.done}/{b.total}) != done 2/2 — done > total is back")
    print("[Finding 5 BatchAccountingSound OK] mid-populate cancel kept the "
          "ledger balanced: batch stayed open until its replacement task "
          "finished, closed at 2/2")


# ---------------------------------------------------------------- Finding 6
def finding_6_cancel_beats_download_exception():
    """New path fixed in #1106 step 1 (fix B): a plain exception raised while
    the cancel token is already set settles the task as 'cancelled' — not
    'failed' — and the download-failure ledger (rebuild-log.ndjson) gets no
    download_failed row for it."""
    old_data_dir = os.environ.get("IP_RADAR_DATA_DIR")
    data_dir = tempfile.mkdtemp(prefix="um-finding6-")
    os.environ["IP_RADAR_DATA_DIR"] = data_dir  # lazy resolve: monkeypatch-style switch works
    entered, release = threading.Event(), threading.Event()

    def on_download(tok):
        entered.set()
        release.wait(5)
        # raise only after the cancel landed: exactly the window fix B guards
        deadline = time.monotonic() + 5
        while not tok.is_cancelled() and time.monotonic() < deadline:
            time.sleep(0.01)
        raise RuntimeError("plain download exception after cancel")

    s = Src("s6", on_download=on_download)
    m = make_mgr([s])
    try:
        t = m.enqueue_one("s6")
        assert entered.wait(5), "worker did not enter download()"
        m.cancel(t.id)
        release.set()
        m.wait_snapshot(lambda snap: snap["tasks"][-1]["state"] == "cancelled", timeout=5)
        assert m.task_state(t.id) == "cancelled", (
            f"task settled {m.task_state(t.id)!r} — fix B slipped: a plain "
            "exception with the token set must settle 'cancelled'")
        from ipdb import _rebuild_log
        log = _rebuild_log.rebuild_log_path()
        rows = log.read_text(encoding="utf-8").splitlines() if log.exists() else []
        assert not any('"download_failed"' in r for r in rows), (
            f"download-failure ledger got a row for a cancelled task: {rows!r}")
        print("[Finding 6 cancel-beats-exception OK] download raised a plain "
              "exception after cancel; task settled 'cancelled', "
              "rebuild-log.ndjson has no download_failed row")
    finally:
        release.set()
        if old_data_dir is None:
            os.environ.pop("IP_RADAR_DATA_DIR", None)
        else:
            os.environ["IP_RADAR_DATA_DIR"] = old_data_dir


def main() -> int:
    strict_before = _task_state._strict
    worker_errors = []
    threading.excepthook = lambda args: worker_errors.append(args.exc_value)
    checks = [
        ("finding 2", finding_2_paused_batch_finishing_reopens_dispatch),
        ("finding 1+4", finding_1_and_4_cancel_of_dispatched_task_writes_nothing),
        ("finding 1b", finding_1b_cancel_during_loading_worker_survives_strict_mode),
        ("finding 3", finding_3_pause_cannot_slip_into_resume),
        ("finding 5", finding_5_batch_ledger_balances_across_populate_sweep),
        ("finding 6", finding_6_cancel_beats_download_exception),
    ]
    regressions = []
    try:
        for name, fn in checks:
            try:
                fn()
            except AssertionError as e:
                regressions.append(name)
                print(f"[{name} REGRESSION] {e}")
            except Exception as e:  # noqa: BLE001 — staging broke, still a red gate
                regressions.append(name)
                print(f"[{name} ERROR] {type(e).__name__}: {e}")
        time.sleep(0.3)  # let released workers reach their finally blocks
        if worker_errors:
            regressions.append("worker-threads")
            print(f"[worker-threads REGRESSION] background worker raised: {worker_errors!r}")
    finally:
        _task_state._strict = strict_before
    if regressions:
        print(f"REGRESSION: {len(regressions)} check(s) failed on the current "
              f"code: {', '.join(regressions)}")
        return 1
    print("ALL 6 CHECKS OK — the five #1106 findings plus the "
          "cancel-beats-exception path hold on backend/ipdb/_tasks.py")
    return 0


if __name__ == "__main__":
    sys.exit(main())
