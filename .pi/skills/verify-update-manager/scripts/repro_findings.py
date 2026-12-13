#!/usr/bin/env python
"""Reproducers for the five findings of spec/UpdateManager.tla, run against the real
UpdateManager (backend/ipdb/_tasks.py) at the sync commit recorded in spec/SYNC_COMMIT.

Run from the repository root:

    backend/.venv/bin/python .pi/skills/verify-update-manager/scripts/repro_findings.py

Each function replays one TLC counterexample (scripts/check.sh --trace <InvariantName>)
with real threads. No line of backend/ipdb/ is edited: the interleavings are forced by
blocking a thread at the line named in the finding, through hook points the code already
exposes (UpdateManager._clock, CancelToken.cancel, UpdateManager._settle,
UpdateManager.enqueue_one, threading.Event.set). Sources are stand-ins whose
download()/rebuild() block on an event.

Exit code 0 = every finding reproduced (the defects are still present).
An AssertionError means the behavior changed: re-run scripts/check.sh and compare.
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


# ---------------------------------------------------------------- Finding 2
def finding_2_paused_batch_finishes_and_leaves_dispatch_off():
    """NoWedgedWorkers. pause() clears _go (line 699); the in-flight task then finishes
    and _maybe_finish_batch marks the paused batch done and drops _active_batch (670-677)
    without setting _go again. Every task enqueued afterwards stays queued."""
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
    time.sleep(0.5)
    assert m._active_batch is None
    assert not m._go.is_set()
    assert m.task_state(t2.id) == "queued"
    print("[Finding 2 NoWedgedWorkers] paused batch finished -> _active_batch=None, "
          "_go.is_set()=False, next task stays 'queued'")


# ---------------------------------------------------------------- Finding 1 + 4
def finding_1_and_4_cancel_lands_after_the_token_check():
    """SerialLaneExclusion + NoIllegalStateTransitions (production record mode).
    The worker passes `if task.token.is_cancelled(): return` (1448) and is at 1454;
    cancel() then writes "cancelled" (733-734); the worker's phase write at 1614 is an
    illegal cancelled -> loading (refused, logged) and the worker enters rebuild()
    anyway. start_ops_round() now sees only terminal/queued tasks and admits a round
    while rebuild() is running."""
    _task_state._strict = False
    before = _task_state.illegal_transition_count()
    entered, release = threading.Event(), threading.Event()
    s = Src("s2", on_rebuild=lambda: (entered.set(), release.wait(5)))
    s._path = temp_raw_file()  # rebuild-only lane: skip download, go straight to loading
    m = make_mgr([s])
    real_clock = m._clock
    worker_at_1454, let_worker_go = threading.Event(), threading.Event()
    hit = []

    def clock_hook():
        # First _clock() call on a worker thread = _run_task line 1454 (right after 1448).
        if threading.current_thread() is not threading.main_thread() and not hit:
            hit.append(1)
            worker_at_1454.set()
            let_worker_go.wait(5)
        return real_clock()

    m._clock = clock_hook
    try:
        t = m.enqueue_one_detached("s2", rebuild_only=True)
        assert worker_at_1454.wait(5), "worker did not reach line 1454"
        m.cancel(t.id)
        assert m.task_state(t.id) == "cancelled"
        let_worker_go.set()
        assert entered.wait(5), "cancelled worker did not enter rebuild()"
        ops_task, busy = m.start_ops_round("health")
        after = _task_state.illegal_transition_count()
        assert ops_task is not None and busy is None
        assert after == before + 1, (before, after)
        m.finish_ops_round(ops_task.id, "done")
        print("[Finding 1+4 SerialLaneExclusion + NoIllegalStateTransitions] rebuild() "
              "running for a task whose state is 'cancelled'; start_ops_round() admitted "
              f"a round (busy={busy!r}); illegal-transition counter {before} -> {after}")
    finally:
        let_worker_go.set()
        release.set()
        os.unlink(s._path)


# ---------------------------------------------------------------- Finding 1 (strict mode)
def finding_1b_cancel_lands_before_the_phase_write_strict_mode():
    """SerialLaneExclusion with zero illegal transitions. cancel() reads state
    'queued' (715) and is delayed inside token.cancel() (720) while the worker starts
    and enters rebuild(); cancel() then writes cancelled from 'loading' (733-734, a
    legal transition) and settles the task. start_ops_round() admits a round while
    rebuild() is still running."""
    _task_state._strict = True
    before = _task_state.illegal_transition_count()
    in_rebuild, release = threading.Event(), threading.Event()
    s = Src("s3", on_rebuild=lambda: (in_rebuild.set(), release.wait(5)))
    s._path = temp_raw_file()
    m = make_mgr([s])
    m._go.clear()  # hold dispatch until cancel() is inside line 720
    t = m.enqueue_one_detached("s3", rebuild_only=True)
    real_cancel = t.token.cancel

    def delayed_cancel():
        m._go.set()
        with m._queue_cv:
            m._queue_cv.notify_all()
        assert in_rebuild.wait(5)  # worker: dequeue, pass 1448, write loading (1614), rebuild()
        real_cancel()

    t.token.cancel = delayed_cancel
    try:
        th, exc = run_in_thread(lambda: m.cancel(t.id))
        assert not th.is_alive(), "cancel() did not return"
        assert exc is None, f"cancel() raised: {exc!r}"
        assert _task_state.illegal_transition_count() == before
        ops_task, busy = m.start_ops_round("resolve")
        assert ops_task is not None and busy is None
        assert in_rebuild.is_set() and m.task_state(t.id) == "cancelled"
        m.finish_ops_round(ops_task.id, "done")
        print("[Finding 1b SerialLaneExclusion, strict mode] task state 'cancelled', "
              f"rebuild() still running, start_ops_round() admitted a round (busy={busy!r}), "
              "0 illegal transitions")
    finally:
        release.set()
        os.unlink(s._path)


# ---------------------------------------------------------------- Finding 3
def finding_3_pause_between_resume_unlock_and_go_set():
    """PauseHonorsGo. resume() writes the batch back to running under _lock (702-706),
    then calls self._go.set() outside the lock (707). A pause() that lands in that gap
    marks the batch paused and clears _go, and the stale _go.set() then re-opens
    dispatch: the batch shows paused while workers keep taking tasks."""
    s = Src("s3b", on_download=lambda tok: time.sleep(1.0))
    m = make_mgr([s])
    m.enqueue_batch(["s3b"])
    m.pause()
    real_set = m._go.set

    def set_with_interleaved_pause():
        m.pause()  # the whole pause() runs between line 706 (lock released) and 707
        return real_set()

    m._go.set = set_with_interleaved_pause
    m.resume()
    b = m._batches[m._active_batch]
    assert b.state == "paused"
    assert m._go.is_set()
    print("[Finding 3 PauseHonorsGo] batch.state='paused' while _go.is_set()=True "
          "(dispatch stays open after resume()+pause() race)")


# ---------------------------------------------------------------- Finding 5
def finding_5_batch_done_count_passes_total():
    """BatchAccountingSound. During enqueue_batch's loop a concurrent enqueue_one(s)
    attaches t_old to the batch (total not bumped while populating, 462-464); cancel()
    marks t_old cancelled but has not settled it; the loop's own enqueue_one(s) evicts
    t_old (444-447) and the finally block re-stamps total without it (620-621); cancel's
    _settle(t_old) then increments b.done (1778-1780) to total and the batch is closed
    done while the replacement task is still queued; its own settle pushes done to 2/1."""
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
    assert (b.state, b.done, b.total) == ("done", 1, 1), (b.state, b.done, b.total)
    assert m._active_batch is None
    assert t_new.state == "queued" and not t_new._settled
    m._go.set()
    with m._queue_cv:
        m._queue_cv.notify_all()
    m.wait_snapshot(lambda snap: snap["tasks"][-1]["state"] == "done", timeout=5)
    time.sleep(0.2)
    assert (b.state, b.done, b.total) == ("done", 2, 1), (b.state, b.done, b.total)
    print("[Finding 5 BatchAccountingSound] batch closed done at 1/1 with its replacement "
          "task still queued; after that task finished: done/total = 2/1")


def main() -> int:
    strict_before = _task_state._strict
    worker_errors = []
    threading.excepthook = lambda args: worker_errors.append(args.exc_value)
    try:
        finding_2_paused_batch_finishes_and_leaves_dispatch_off()
        finding_1_and_4_cancel_lands_after_the_token_check()
        finding_1b_cancel_lands_before_the_phase_write_strict_mode()
        finding_3_pause_between_resume_unlock_and_go_set()
        finding_5_batch_done_count_passes_total()
        time.sleep(0.3)  # let released workers reach their finally blocks
        assert not worker_errors, f"worker thread raised: {worker_errors!r}"
    except AssertionError:
        raise
    finally:
        _task_state._strict = strict_before
    print("ALL 5 FINDINGS REPRODUCED against unmodified backend/ipdb/_tasks.py")
    return 0


if __name__ == "__main__":
    sys.exit(main())
