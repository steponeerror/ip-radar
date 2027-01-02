---------------------------- MODULE UpdateManager ----------------------------
(*
 * Formal model of IP Radar's UpdateManager concurrency protocol.
 *
 * Covered source files (at sync commit 00d4d391, the #1106 step-1 fix commit):
 *   - backend/ipdb/_tasks/__init__.py (UpdateManager: enqueue_one, enqueue_one_detached,
 *                                    enqueue_batch, _enqueue_one, _enqueue, _worker,
 *                                    _run_task, cancel, pause, resume, start_ops_round,
 *                                    finish_ops_round, _settle, _maybe_finish_batch,
 *                                    _write_state, _write_batch_state)
 *   - backend/ipdb/_task_state.py   (TASK_TRANSITIONS, BATCH_TRANSITIONS, NO_WRITE_FROM,
 *                                    enforce_task_transition, enforce_batch_transition)
 *   - backend/ipdb/_memory_valve.py (MemoryValve: can_run, on_start, on_finish,
 *                                    update_from_sample)
 *
 * #1106 step-1 rework (2026-12-13/14, owner-approved; the four fixes A-D in
 * brief-1 §二 are mirrored here so every invariant below now PASSES):
 *   A. cancel() (_tasks.py:734-772): the whole dispatched-vs-waiting decision
 *      moved inside `with self._queue_cv`. A task already dequeued by a worker
 *      (tid in _dispatched) or not in a waiting state only gets its token
 *      cancelled — no state write, no settle; the worker's own checkpoints
 *      (_run_task pre-start check :1479, post-download :1612, post-rebuild
 *      :1723) write the terminal "cancelled". Only a queued, undispatched
 *      task is cancelled synchronously (token + state + queue purge under
 *      _queue_cv; _settle outside).
 *   B. _run_task exception handlers (:1517-1527 download, :1700-1710 rebuild):
 *      a plain exception with the cancel token already set settles the task
 *      as "cancelled", not "failed" (and never enters the download-failure
 *      ledger).
 *   C. resume() (_tasks.py:717-731): the batch state write and self._go.set()
 *      now share _lock — one atomic step. _maybe_finish_batch()
 *      (:649-702) re-opens dispatch (_go.set()) inside the same _lock section
 *      that closes the batch. Invariant preserved: _go cleared <=> some active
 *      batch is "paused".
 *   D. Batch accounting: enqueue_batch (:592-601) no longer pre-fills total
 *      and no longer re-stamps it in the finally block (:618-622); the only
 *      increment is _enqueue_one (:461-462) when a new task attaches to the
 *      active batch (also while populating).
 *
 * Atomicity rule:
 *   - Every critical section protected by a lock (_lock, _queue_cv, or _queue_cv -> _lock)
 *     is modeled as one indivisible TLA+ step.
 *   - Every gap where the real Python code releases a lock or reads/writes task.state
 *     without a lock is modeled as separate steps so TLC explores all real interleavings:
 *       * _enqueue_one (_lock, lines 431-463) -> _enqueue (_queue_cv, line 469)
 *       * enqueue_batch setup (_lock, 579-607) -> loop (608-613) -> finally (614-622)
 *         -> _maybe_finish_batch (623)
 *       * cancel() _queue_cv section (740-766, one atomic step incl. the sync
 *         cancelled write + queue purge) -> _settle outside _queue_cv (772)
 *       * _worker dequeue (_queue_cv, 959-1030) -> _run_task acquire src_lock (1440)
 *         -> pre-start token check (1479) -> _set_state("downloading"|"loading") (1495|1657)
 *         -> download/rebuild body -> _settle (1811) -> worker finally (1031-1052)
 *
 * Exact (bisimilar) abstractions used to keep model checking fast:
 *   1. _queue is modeled as a set rather than a sequence: _worker picks any admissible
 *      element (cost ledger can induce any priority order) and cancel removes by id.
 *   2. MemoryValve.target_capacity is driven asynchronously by a daemon thread across
 *      0..ValveCeiling and only observed via can_run() (active_rebuilds < target_capacity);
 *      modeling can_run() as nondeterministically FALSE (throttle) or TRUE (when
 *      activeRebuilds < ValveCeiling) is bisimilar to sampling any target_capacity.
 *   3. Task._rebuild_only is only read once at _tasks.py:1493; modeling it as a
 *      nondeterministic branch at WorkerCheckTokenPre is bisimilar.
 *   4. Unreferenced evicted Task records (not in _tasks, queue, pendingEnqueue,
 *      dispatched, or cancel's local ref) are garbage-collected to EmptyTask.
 *)

EXTENDS Integers, FiniteSets, TLC

CONSTANTS
    Sources,        \* Model values, e.g. {s1, s2}
    Workers,        \* Model values, e.g. {w1, w2}
    MaxTasks,       \* Bound on source tasks allocated
    MaxBatches,     \* Bound on batches allocated
    ValveCeiling    \* MemoryValve ceiling (>= 1)

ASSUME /\ Sources # {}
       /\ Workers # {}
       /\ MaxTasks \in Nat /\ MaxTasks >= 1
       /\ MaxBatches \in Nat /\ MaxBatches >= 1
       /\ ValveCeiling \in Nat /\ ValveCeiling >= 1

TaskIds == 1..MaxTasks
BatchIds == 1..MaxBatches

Sym == Permutations(Sources) \cup Permutations(Workers)

(* Exact state vocabularies from backend/ipdb/_task_state.py:40-84 *)
TASK_STATES_WAITING == {"queued", "throttled"}
TASK_STATES_RUNNING_SOURCE == {"downloading", "loading"}
TASK_STATES_IN_FLIGHT == TASK_STATES_WAITING \cup TASK_STATES_RUNNING_SOURCE
TASK_STATES_TERMINAL == {"done", "failed", "cancelled"}
NO_WRITE_FROM == {"done", "failed", "cancelled"}

(* Exact TASK_TRANSITIONS for source tasks (backend/ipdb/_task_state.py:91-130, 184) *)
LegalSourceTransition(old, new) ==
    \/ (old = "queued"      /\ new \in {"throttled", "downloading", "loading", "failed", "cancelled"})
    \/ (old = "throttled"   /\ new \in {"queued", "cancelled"})
    \/ (old = "downloading" /\ new \in {"loading", "failed", "cancelled"})
    \/ (old = "loading"     /\ new \in {"done", "failed", "cancelled"})

(* Exact BATCH_TRANSITIONS (backend/ipdb/_task_state.py:132-145) *)
LegalBatchTransition(old, new) ==
    \/ (old = "running" /\ new \in {"paused", "done"})
    \/ (old = "paused"  /\ new \in {"running", "paused", "done"})

VARIABLES
    (* Task table: self._tasks (_tasks.py:306) & self._by_source (_tasks.py:307) *)
    nextTid,
    tasks,              \* [TaskIds -> [present, src, state, batch, tokenCancelled, settled]]
    bySource,           \* [Sources -> 0..MaxTasks]

    (* Batch state: self._batches, _active_batch, _populating_batch (_tasks.py:308-315) *)
    nextBid,
    activeBatch,        \* 0..MaxBatches (0 = None)
    batchState,         \* [BatchIds -> {"none", "running", "paused", "done"}]
    batchTotal,         \* [BatchIds -> 0..(MaxTasks + 2)]
    batchDone,          \* [BatchIds -> 0..(MaxTasks + 2)]
    popRem,             \* SUBSET Sources: remaining sources in enqueue_batch loop
    popPc,              \* {"idle", "loop", "finalize", "finish_check"}

    (* Queue, dispatch & pause/ops coordination (_tasks.py:343, 354-364, 379) *)
    pendingEnqueue,     \* SUBSET TaskIds: inserted in _tasks under _lock, pending _enqueue()
    queue,              \* SUBSET TaskIds (self._queue)
    dispatched,         \* SUBSET TaskIds (self._dispatched)
    go,                 \* BOOLEAN (self._go.is_set())
    opsActive,          \* BOOLEAN (self._ops_active is not None)

    (* MemoryValve active count (_memory_valve.py:21) *)
    activeRebuilds,     \* 0..Cardinality(Workers)

    (* Per-worker execution state (_tasks.py:959-1052, 1441-1812) *)
    wPc,                \* [Workers -> WorkerPCs]
    wTid,               \* [Workers -> 0..MaxTasks]
    srcLockHolder,      \* [Sources -> Workers \cup {"none"}]

    (* Cancel caller state (_tasks.py:734-772). #1106 fix A collapsed the old
     * lockless multi-step path into one _queue_cv-held step; only the trailing
     * _settle runs outside the cv, so two program points remain. *)
    cPc,                \* {"idle", "wait_settle"}
    cTid,               \* 0..MaxTasks

    (* Record-mode enforcement audit (_task_state.py:187-215) *)
    hadIllegalTransition

vars == <<
    nextTid, tasks, bySource,
    nextBid, activeBatch, batchState, batchTotal, batchDone, popRem, popPc,
    pendingEnqueue, queue, dispatched, go, opsActive,
    activeRebuilds, wPc, wTid, srcLockHolder, cPc, cTid,
    hadIllegalTransition
>>

EmptyTask == [
    present        |-> FALSE,
    src            |-> "none",
    state          |-> "none",
    batch          |-> 0,
    tokenCancelled |-> FALSE,
    settled        |-> FALSE,
    stg            |-> FALSE,
    laneDrop       |-> FALSE
]

WorkerPCs == {
    "idle",
    "wait_src_lock",
    "check_token_pre",
    "to_downloading",
    "downloading",
    "to_loading",
    "loading",
    "failing_drop",
    "failing_terminal",
    "release_and_settle",
    "worker_finally"
}

(* Derived equivalent of self._populating_batch (_tasks.py:315, 606, 619) *)
PopulatingBatch == popPc \in {"loop", "finalize"}

(* Garbage-collect task records that have been evicted from self._tasks AND have no
 * live reference in pendingEnqueue, queue, dispatched, or cancel()'s local variable. *)
GcTasks(tmap, pend, q, disp, ct) ==
    [i \in TaskIds |->
        IF ~tmap[i].present /\ i \notin pend /\ i \notin q /\ i \notin disp /\ i # ct
        THEN EmptyTask
        ELSE tmap[i]]

(* -------------------------------------------------------------------------- *)
(* Helpers matching _write_state, _write_batch_state, _settle, _maybe_finish  *)
(* -------------------------------------------------------------------------- *)

(* Record-mode task state write (_tasks.py:1050-1070 + _task_state.py:198-236). *)
ApplyTaskWrite(t, newState) ==
    LET oldState == tasks[t].state
        legal == LegalSourceTransition(oldState, newState)
        allowWrite == legal \/ (oldState \notin NO_WRITE_FROM)
    IN /\ tasks' = IF allowWrite
                   THEN [tasks EXCEPT ![t].state = newState]
                   ELSE tasks
       /\ hadIllegalTransition' = (hadIllegalTransition \/ ~legal)

(* Record-mode batch state write (_tasks.py:1071-1080 + _task_state.py:239-243). *)
ApplyBatchWrite(b, newState) ==
    LET oldState == batchState[b]
        legal == LegalBatchTransition(oldState, newState)
        allowWrite == legal \/ (oldState \notin NO_WRITE_FROM)
    IN /\ batchState' = IF allowWrite
                        THEN [batchState EXCEPT ![b] = newState]
                        ELSE batchState
       /\ hadIllegalTransition' = (hadIllegalTransition \/ ~legal)

(* _maybe_finish_batch (_tasks.py:649-702).
 * #1106 fix C (2026-12-13 owner ruling): the batch-closing branch now also
 * re-opens worker dispatch (self._go.set() at :686, inside the same _lock
 * section that writes the batch done and clears _active_batch) — otherwise a
 * batch finishing while paused leaves _go cleared forever with no Resume
 * entry (NoWedgedWorkers). The early-return branches (no batch, populating,
 * already done, done < total) leave _go untouched, as in the code. *)
MaybeFinishBatch(bDoneMap, bTotalMap) ==
    IF activeBatch # 0
       /\ ~PopulatingBatch
       /\ batchState[activeBatch] # "done"
       /\ bDoneMap[activeBatch] >= bTotalMap[activeBatch]
    THEN /\ ApplyBatchWrite(activeBatch, "done")
         /\ activeBatch' = 0
         /\ go' = TRUE
    ELSE /\ UNCHANGED <<batchState, activeBatch, go, hadIllegalTransition>>

(* _settle(t) + _maybe_finish_batch() (_tasks.py:1813-1852). *)
SettleTask(t, nextPend, nextQ, nextDisp, nextCTid) ==
    LET tk == tasks[t]
        terminal == tk.state \in TASK_STATES_TERMINAL
        doSettle == ~tk.settled /\ terminal
        b == tk.batch
        newDone == IF doSettle /\ b # 0 /\ batchState[b] # "none"
                   THEN [batchDone EXCEPT ![b] = @ + 1]
                   ELSE batchDone
        rawTasks == IF doSettle
                    THEN [tasks EXCEPT ![t].settled = TRUE]
                    ELSE tasks
    IN /\ tasks' = GcTasks(rawTasks, nextPend, nextQ, nextDisp, nextCTid)
       /\ bySource' = IF doSettle /\ bySource[tk.src] = t
                      THEN [bySource EXCEPT ![tk.src] = 0]
                      ELSE bySource
       /\ batchDone' = newDone
       /\ MaybeFinishBatch(newDone, batchTotal)

(* Core of _enqueue_one lock section (_tasks.py:431-463): dedup, evict terminal
 * tasks for src, insert new Task, bump batch.total when the new task attaches
 * to the active batch. #1106 fix D (2026-12-13 owner ruling): the bump at
 * :461-462 is total's ONLY increment and also fires while the batch is
 * populating (the old populate-skip + end-of-loop re-stamp undercounted when
 * a task was swept mid-populate -> done > total / premature close,
 * BatchAccountingSound). Dedup early-return does not bump — matches :435-436. *)
EnqueueOneLockBody(src, attachActive) ==
    LET bid == IF attachActive THEN activeBatch ELSE 0
        existing == bySource[src]
        dedup == existing # 0 /\ tasks[existing].present
                 /\ tasks[existing].state \in TASK_STATES_IN_FLIGHT
    IN IF dedup
       THEN UNCHANGED <<nextTid, tasks, bySource, batchTotal, pendingEnqueue>>
       ELSE /\ nextTid <= MaxTasks
            /\ LET tid == nextTid
                   newTask == [
                       present        |-> TRUE,
                       src            |-> src,
                       state          |-> "queued",
                       batch          |-> bid,
                       tokenCancelled |-> FALSE,
                       settled        |-> FALSE,
                       stg            |-> FALSE,
                       laneDrop       |-> FALSE
                   ]
                   nextPend == pendingEnqueue \cup {tid}
                   evicted == [i \in TaskIds |->
                       IF i = tid THEN newTask
                       ELSE IF tasks[i].present
                               /\ tasks[i].src = src
                               /\ tasks[i].state \in TASK_STATES_TERMINAL
                       THEN [tasks[i] EXCEPT !.present = FALSE]
                       ELSE tasks[i]]
               IN /\ nextTid' = nextTid + 1
                  /\ tasks' = GcTasks(evicted, nextPend, queue, dispatched, cTid)
                  /\ bySource' = [bySource EXCEPT ![src] = tid]
                  /\ batchTotal' = IF bid # 0 /\ bid = activeBatch
                                   THEN [batchTotal EXCEPT ![bid] = @ + 1]
                                   ELSE batchTotal
                  /\ pendingEnqueue' = nextPend

(* -------------------------------------------------------------------------- *)
(* Initial state                                                              *)
(* -------------------------------------------------------------------------- *)

Init ==
    /\ nextTid = 1
    /\ tasks = [t \in TaskIds |-> EmptyTask]
    /\ bySource = [s \in Sources |-> 0]
    /\ nextBid = 1
    /\ activeBatch = 0
    /\ batchState = [b \in BatchIds |-> "none"]
    /\ batchTotal = [b \in BatchIds |-> 0]
    /\ batchDone = [b \in BatchIds |-> 0]
    /\ popRem = {}
    /\ popPc = "idle"
    /\ pendingEnqueue = {}
    /\ queue = {}
    /\ dispatched = {}
    /\ go = TRUE
    /\ opsActive = FALSE
    /\ activeRebuilds = 0
    /\ wPc = [w \in Workers |-> "idle"]
    /\ wTid = [w \in Workers |-> 0]
    /\ srcLockHolder = [s \in Sources |-> "none"]
    /\ cPc = "idle"
    /\ cTid = 0
    /\ hadIllegalTransition = FALSE

(* -------------------------------------------------------------------------- *)
(* Actions: Enqueue & Batch lifecycle (_tasks.py:404-623)                     *)
(* -------------------------------------------------------------------------- *)

(* enqueue_one(src) or enqueue_one_detached(src): _lock section (_tasks.py:404-470). *)
EnqueueOneStart(src, attachActive) ==
    /\ EnqueueOneLockBody(src, attachActive)
    /\ UNCHANGED <<nextBid, activeBatch, batchState, batchDone, popRem, popPc,
                   queue, dispatched, go, opsActive,
                   activeRebuilds, wPc, wTid, srcLockHolder, cPc, cTid,
                   hadIllegalTransition>>

(* _enqueue(tid): _queue_cv push (_tasks.py:469, 900-908). *)
EnqueuePushToQueue(tid) ==
    /\ tid \in pendingEnqueue
    /\ pendingEnqueue' = pendingEnqueue \ {tid}
    /\ queue' = queue \cup {tid}
    /\ UNCHANGED <<nextTid, tasks, bySource,
                   nextBid, activeBatch, batchState, batchTotal, batchDone, popRem, popPc,
                   dispatched, go, opsActive,
                   activeRebuilds, wPc, wTid, srcLockHolder, cPc, cTid,
                   hadIllegalTransition>>

(* enqueue_batch Step A (_tasks.py:579-607 under self._lock).
 * #1106 fix D: total is NOT pre-filled any more (:592-601) — Batch starts at
 * total=0 and only _enqueue_one's attach bump (:461-462) grows it, one +1 per
 * task that actually joins the batch. *)
EnqueueBatchStart(subset) ==
    /\ popPc = "idle"
    /\ activeBatch = 0
    /\ nextBid <= MaxBatches
    /\ subset \subseteq Sources
    /\ subset # {}
    /\ LET bid == nextBid
       IN /\ nextBid' = nextBid + 1
          /\ activeBatch' = bid
          /\ batchState' = [batchState EXCEPT ![bid] = "running"]
          /\ batchTotal' = [batchTotal EXCEPT ![bid] = 0]
          /\ batchDone' = [batchDone EXCEPT ![bid] = 0]
          /\ popRem' = subset
          /\ popPc' = "loop"
    /\ UNCHANGED <<nextTid, tasks, bySource,
                   pendingEnqueue, queue, dispatched, go, opsActive,
                   activeRebuilds, wPc, wTid, srcLockHolder, cPc, cTid,
                   hadIllegalTransition>>

(* enqueue_batch Step B1: one loop iteration's enqueue_one(src) lock section (_tasks.py:608-613
 * -> _enqueue_one 431-463 under self._lock). The task is registered in _tasks and bumps
 * batch.total (fix D) but is not yet pushed to _queue; Step B2 (EnqueuePushToQueue) is the
 * separate _enqueue() step. *)
EnqueueBatchStep(src) ==
    /\ popPc = "loop"
    /\ src \in popRem
    /\ EnqueueOneLockBody(src, TRUE)
    /\ popRem' = popRem \ {src}
    /\ popPc' = IF popRem \ {src} = {} THEN "finalize" ELSE "loop"
    /\ UNCHANGED <<nextBid, activeBatch, batchState, batchDone,
                   queue, dispatched, go, opsActive,
                   activeRebuilds, wPc, wTid, srcLockHolder, cPc, cTid,
                   hadIllegalTransition>>

(* enqueue_batch Step C: finally block clearing _populating_batch (_tasks.py:614-622
 * under self._lock). #1106 fix D: the old re-stamp of b.total by counting the
 * tasks still present in _tasks is DELETED (:618-622) — it undercounted when a
 * batch task was swept mid-populate, and could even shrink total below done. *)
EnqueueBatchFinalize ==
    /\ popPc = "finalize"
    /\ popPc' = "finish_check"
    /\ UNCHANGED <<nextTid, tasks, bySource,
                   nextBid, activeBatch, batchState, batchTotal, batchDone, popRem,
                   pendingEnqueue, queue, dispatched, go, opsActive,
                   activeRebuilds, wPc, wTid, srcLockHolder, cPc, cTid,
                   hadIllegalTransition>>

(* enqueue_batch Step D: trailing _maybe_finish_batch() (_tasks.py:623).
 * May set go' = TRUE via MaybeFinishBatch (fix C), hence go not in UNCHANGED. *)
EnqueueBatchFinishCheck ==
    /\ popPc = "finish_check"
    /\ MaybeFinishBatch(batchDone, batchTotal)
    /\ popPc' = "idle"
    /\ UNCHANGED <<nextTid, tasks, bySource,
                   nextBid, batchTotal, batchDone, popRem,
                   pendingEnqueue, queue, dispatched, opsActive,
                   activeRebuilds, wPc, wTid, srcLockHolder, cPc, cTid>>

(* -------------------------------------------------------------------------- *)
(* Actions: Pause / Resume (_tasks.py:704-731)                                *)
(* -------------------------------------------------------------------------- *)

(* pause() (_tasks.py:705-715 under self._lock). The batch state write and
 * _go.clear() share the lock in the code and are one atomic step here.
 * Guard skips pure no-op repeat pause when batch is already paused and _go is cleared. *)
Pause ==
    /\ activeBatch # 0
    /\ (batchState[activeBatch] # "paused" \/ go)
    /\ ApplyBatchWrite(activeBatch, "paused")
    /\ go' = FALSE
    /\ UNCHANGED <<nextTid, tasks, bySource,
                   nextBid, activeBatch, batchTotal, batchDone, popRem, popPc,
                   pendingEnqueue, queue, dispatched, opsActive,
                   activeRebuilds, wPc, wTid, srcLockHolder, cPc, cTid>>

(* resume() (_tasks.py:717-731, ONE atomic step).
 * #1106 fix C (2026-12-13 owner ruling): the batch write-back to "running"
 * and self._go.set() now share _lock (:730), so a pause() can no longer slip
 * between them and get overwritten by a stale _go.set() (PauseHonorsGo).
 * The lock-free trailing _queue_cv.notify_all() (:732-733) only wakes cv
 * waiters and is not modeled. Guard ~go skips the stuttering no-op resume
 * (go already set, batch not paused). resume() sets _go unconditionally,
 * also with no active batch (:727-729 old-behavior comment in the code). *)
Resume ==
    /\ ~go
    /\ IF activeBatch # 0 /\ batchState[activeBatch] = "paused"
       THEN ApplyBatchWrite(activeBatch, "running")
       ELSE UNCHANGED <<batchState, hadIllegalTransition>>
    /\ go' = TRUE
    /\ UNCHANGED <<nextTid, tasks, bySource,
                   nextBid, activeBatch, batchTotal, batchDone, popRem, popPc,
                   pendingEnqueue, queue, dispatched, opsActive,
                   activeRebuilds, wPc, wTid, srcLockHolder, cPc, cTid>>

(* -------------------------------------------------------------------------- *)
(* Actions: Cancel (_tasks.py:734-772)                                        *)
(* -------------------------------------------------------------------------- *)

(* cancel(tid): the whole decision + effect under _queue_cv (_tasks.py:740-766,
 * ONE atomic step — #1106 fix A, 2026-12-13 owner ruling).
 * Branch "token only": the task was already taken by a worker (tid in
 * _dispatched, checked under the same cv the worker dequeues under) or is not
 * in a waiting state — only task.token.cancel() runs (:752-762): no state
 * write, no settle; the worker's own checkpoints own the terminal write. This
 * kills the old lockless read/write window where cancel stamped
 * "cancelled" onto a dispatched task (SerialLaneExclusion / illegal
 * cancelled -> downloading/loading transitions).
 * Branch "sync cancel": queued/throttled and undispatched — token first
 * (:764), then the "cancelled" state write unless already cancelled
 * (:765-766 — unreachable from a waiting state, kept for fidelity as the
 * guard below), queue purge + notify (:767-768). queued/throttled ->
 * "cancelled" is always in TASK_TRANSITIONS, so the record-mode audit stays
 * clean. cPc moves on: the trailing _settle runs outside _queue_cv (:772) and
 * is the separate CancelSettle step.
 * Guard notes: task absent -> return (:742-744); terminal-state tasks are
 * skipped entirely (their token flag has no remaining reader — same effect
 * as the code's token.cancel() no-op). *)
CancelStart(tid) ==
    /\ cPc = "idle"
    /\ tasks[tid].present
    /\ tasks[tid].state \in TASK_STATES_IN_FLIGHT
    /\ IF tid \in dispatched \/ tasks[tid].state \notin TASK_STATES_WAITING
       THEN /\ ~tasks[tid].tokenCancelled
            /\ tasks' = [tasks EXCEPT ![tid].tokenCancelled = TRUE]
            /\ UNCHANGED <<cPc, cTid, queue>>
       ELSE /\ ~tasks[tid].tokenCancelled
            /\ tasks' = [tasks EXCEPT ![tid].tokenCancelled = TRUE,
                                        ![tid].state = "cancelled"]
            /\ queue' = queue \ {tid}
            /\ cPc' = "wait_settle"
            /\ cTid' = tid
    /\ UNCHANGED <<nextTid, bySource,
                   nextBid, activeBatch, batchState, batchTotal, batchDone, popRem, popPc,
                   pendingEnqueue, dispatched, go, opsActive,
                   activeRebuilds, wPc, wTid, srcLockHolder,
                   hadIllegalTransition>>

(* cancel(tid) trailing _settle(task), outside _queue_cv (_tasks.py:772).
 * May set go' = TRUE via SettleTask -> MaybeFinishBatch (fix C). *)
CancelSettle ==
    /\ cPc = "wait_settle"
    /\ SettleTask(cTid, pendingEnqueue, queue, dispatched, 0)
    /\ cPc' = "idle"
    /\ cTid' = 0
    /\ UNCHANGED <<nextTid, nextBid, batchTotal, popRem, popPc,
                   pendingEnqueue, queue, dispatched, opsActive,
                   activeRebuilds, wPc, wTid, srcLockHolder>>

(* -------------------------------------------------------------------------- *)
(* Actions: Ops / DNS-resolve serial lane (_tasks.py:794-899)                 *)
(* -------------------------------------------------------------------------- *)

(* start_ops_round() (_tasks.py:796-851 under _queue_cv -> _lock). *)
StartOpsRound ==
    /\ ~opsActive
    /\ \A tid \in dispatched:
           tasks[tid].present /\ tasks[tid].state \in TASK_STATES_TERMINAL
    /\ \A tid \in TaskIds:
           ~(tasks[tid].present /\ tasks[tid].state \in TASK_STATES_RUNNING_SOURCE)
    /\ opsActive' = TRUE
    /\ UNCHANGED <<nextTid, tasks, bySource,
                   nextBid, activeBatch, batchState, batchTotal, batchDone, popRem, popPc,
                   pendingEnqueue, queue, dispatched, go,
                   activeRebuilds, wPc, wTid, srcLockHolder, cPc, cTid,
                   hadIllegalTransition>>

(* finish_ops_round() (_tasks.py:853-899 under _queue_cv -> _lock). *)
FinishOpsRound ==
    /\ opsActive
    /\ opsActive' = FALSE
    /\ UNCHANGED <<nextTid, tasks, bySource,
                   nextBid, activeBatch, batchState, batchTotal, batchDone, popRem, popPc,
                   pendingEnqueue, queue, dispatched, go,
                   activeRebuilds, wPc, wTid, srcLockHolder, cPc, cTid,
                   hadIllegalTransition>>

(* -------------------------------------------------------------------------- *)
(* Actions: Worker loop & _run_task (_tasks.py:959-1052, 1441-1812)           *)
(* -------------------------------------------------------------------------- *)

(* #2287: _worker now also exits when UpdateManager._stop_event is set — a
 * teardown-only path (registered stop action _shutdown sets it; pause/resume
 * and the go valve never touch it). The model never sets _stop_event, so
 * worker processes here never terminate; dequeue/throttle/execute actions
 * and all lock boundaries are unchanged. Newly modeled surface: _shutdown
 * (cancel_all then set stop + notify) and _join (join each worker thread,
 * equal-split budget via _background.join_thread) live outside the modeled
 * task lifecycle. *)

(* _worker throttling a queued task when valve.can_run() returns False (966-1000,
 * can_run at 978). *)
WorkerThrottle(w, tid) ==
    /\ wPc[w] = "idle"
    /\ go /\ ~opsActive
    /\ tid \in queue
    /\ tasks[tid].present
    /\ tasks[tid].state = "queued"
    /\ ApplyTaskWrite(tid, "throttled")
    /\ UNCHANGED <<nextTid, bySource,
                   nextBid, activeBatch, batchState, batchTotal, batchDone, popRem, popPc,
                   pendingEnqueue, queue, dispatched, go, opsActive,
                   activeRebuilds, wPc, wTid, srcLockHolder, cPc, cTid>>

(* _worker purging a non-waiting entry from _queue (1012-1014). *)
WorkerPurgeDead(w, tid) ==
    /\ wPc[w] = "idle"
    /\ go /\ ~opsActive
    /\ tid \in queue
    /\ (~tasks[tid].present \/ tasks[tid].state \notin TASK_STATES_WAITING)
    /\ LET nextQ == queue \ {tid}
       IN /\ queue' = nextQ
          /\ tasks' = GcTasks(tasks, pendingEnqueue, nextQ, dispatched, cTid)
    /\ UNCHANGED <<nextTid, bySource,
                   nextBid, activeBatch, batchState, batchTotal, batchDone, popRem, popPc,
                   pendingEnqueue, dispatched, go, opsActive,
                   activeRebuilds, wPc, wTid, srcLockHolder, cPc, cTid,
                   hadIllegalTransition>>

(* _worker dequeueing an admissible task under _queue_cv (1014-1030). *)
WorkerDequeue(w, tid) ==
    /\ wPc[w] = "idle"
    /\ go /\ ~opsActive
    /\ tid \in queue
    /\ activeRebuilds < ValveCeiling
    /\ tasks[tid].present
    /\ tasks[tid].state \in TASK_STATES_WAITING
    /\ IF tasks[tid].state = "throttled"
       THEN ApplyTaskWrite(tid, "queued")
       ELSE UNCHANGED <<tasks, hadIllegalTransition>>
    /\ activeRebuilds' = activeRebuilds + 1
    /\ queue' = queue \ {tid}
    /\ dispatched' = dispatched \cup {tid}
    /\ wPc' = [wPc EXCEPT ![w] = "wait_src_lock"]
    /\ wTid' = [wTid EXCEPT ![w] = tid]
    /\ UNCHANGED <<nextTid, bySource,
                   nextBid, activeBatch, batchState, batchTotal, batchDone, popRem, popPc,
                   pendingEnqueue, go, opsActive,
                   srcLockHolder, cPc, cTid>>

(* _run_task acquiring src_lock (_tasks.py:1465-1468). *)
WorkerAcquireSrcLock(w) ==
    /\ wPc[w] = "wait_src_lock"
    /\ LET src == tasks[wTid[w]].src
       IN /\ srcLockHolder[src] = "none"
          /\ srcLockHolder' = [srcLockHolder EXCEPT ![src] = w]
    /\ wPc' = [wPc EXCEPT ![w] = "check_token_pre"]
    /\ UNCHANGED <<nextTid, tasks, bySource,
                   nextBid, activeBatch, batchState, batchTotal, batchDone, popRem, popPc,
                   pendingEnqueue, queue, dispatched, go, opsActive,
                   activeRebuilds, wTid, cPc, cTid,
                   hadIllegalTransition>>

(* _run_task pre-start cancel check + rebuild_only branch (_tasks.py:1479-1493).
 * #1106 fix A: the worker owns the terminal write here — it self-writes
 * "cancelled" when the token is already set (:1479-1484). *)
WorkerCheckTokenPre(w, nextPhase) ==
    /\ wPc[w] = "check_token_pre"
    /\ LET t == wTid[w]
       IN IF tasks[t].tokenCancelled
          THEN nextPhase = "release_and_settle"
          ELSE nextPhase \in {"to_downloading", "to_loading"}
    /\ wPc' = [wPc EXCEPT ![w] = nextPhase]
    /\ UNCHANGED <<nextTid, tasks, bySource,
                   nextBid, activeBatch, batchState, batchTotal, batchDone, popRem, popPc,
                   pendingEnqueue, queue, dispatched, go, opsActive,
                   activeRebuilds, wTid, srcLockHolder, cPc, cTid,
                   hadIllegalTransition>>

(* _run_task entering downloading phase (_tasks.py:1495). *)
WorkerEnterDownloading(w) ==
    /\ wPc[w] = "to_downloading"
    /\ ApplyTaskWrite(wTid[w], "downloading")
    /\ wPc' = [wPc EXCEPT ![w] = "downloading"]
    /\ UNCHANGED <<nextTid, bySource,
                   nextBid, activeBatch, batchState, batchTotal, batchDone, popRem, popPc,
                   pendingEnqueue, queue, dispatched, go, opsActive,
                   activeRebuilds, wTid, srcLockHolder, cPc, cTid>>

(* _run_task finishing download (_tasks.py:1495-1574 area).
 * #1106 fix B (2026-12-13 owner ruling, :1517-1527): a plain exception with
 * the cancel token already set is settled as "cancelled" (worker's own
 * terminal write, no download-failure ledger row), not "failed" — the extra
 * "failed" disjunct below models exactly that guard. The "cancelled" outcome
 * is the except-CancelledError branch (:1512-1516). *)
WorkerDownloadFinish(w, outcome) ==
    /\ wPc[w] = "downloading"
    /\ LET t == wTid[w]
       IN \/ (/\ outcome = "ok"
              /\ ~tasks[t].tokenCancelled
              /\ wPc' = [wPc EXCEPT ![w] = "to_loading"]
              /\ UNCHANGED <<tasks, hadIllegalTransition>>)
          \/ (/\ outcome = "cancelled"
              /\ tasks[t].tokenCancelled
              /\ IF tasks[t].state # "cancelled"
                 THEN ApplyTaskWrite(t, "cancelled")
                 ELSE UNCHANGED <<tasks, hadIllegalTransition>>
              /\ wPc' = [wPc EXCEPT ![w] = "release_and_settle"])
          \/ (/\ outcome = "failed"
              /\ ~tasks[t].tokenCancelled
              /\ ApplyTaskWrite(t, "failed")
              /\ wPc' = [wPc EXCEPT ![w] = "release_and_settle"])
          \/ (/\ outcome = "failed"
              /\ tasks[t].tokenCancelled
              /\ IF tasks[t].state # "cancelled"
                 THEN ApplyTaskWrite(t, "cancelled")
                 ELSE UNCHANGED <<tasks, hadIllegalTransition>>
              /\ wPc' = [wPc EXCEPT ![w] = "release_and_settle"])
    /\ UNCHANGED <<nextTid, bySource,
                   nextBid, activeBatch, batchState, batchTotal, batchDone, popRem, popPc,
                   pendingEnqueue, queue, dispatched, go, opsActive,
                   activeRebuilds, wTid, srcLockHolder, cPc, cTid>>

(* _run_task entering loading/rebuild phase (_tasks.py:1657). *)
WorkerEnterLoading(w) ==
    /\ wPc[w] = "to_loading"
    /\ tasks' = [tasks EXCEPT ![wTid[w]].state = "loading",
                    ![wTid[w]].stg = TRUE]
    /\ wPc' = [wPc EXCEPT ![w] = "loading"]
    /\ UNCHANGED <<nextTid, bySource,
                   hadIllegalTransition,
                   nextBid, activeBatch, batchState, batchTotal, batchDone, popRem, popPc,
                   pendingEnqueue, queue, dispatched, go, opsActive,
                   activeRebuilds, wTid, srcLockHolder, cPc, cTid>>

(* #1759: subprocess-lane failure ordering -----------------
 * TerminalWriteKeepLane(t, s): record-mode terminal write, marks the lane as
 *   owing a staging drop (the four in-lane terminals: cancelled / stalled /
 *   reader-error / pipe-exception all end with _drop_child_staging).
 * LaneDropMark(t): mark the owing flag without writing state (mB pre-drop).
 * FailedVisibleWhileStaged: no task may be terminal AND still have staging
 *   when its lane owes a drop -- the #1759 window as a state predicate.
 *   Holds under the shipped mB order (drop staging BEFORE the terminal write);
 *   under the pre-#1759 order TLC reaches the window in 8 steps
 *   (facts-1759-tlc.md, variant mA). *)

TerminalWriteKeepLane(t, newState) ==
    LET oldState == tasks[t].state
        legal == LegalSourceTransition(oldState, newState)
        allowWrite == legal \/ (oldState \notin NO_WRITE_FROM)
    IN /\ tasks' = [tasks EXCEPT ![t].state = (IF allowWrite THEN newState ELSE @),
                    ![t].laneDrop = TRUE]
       /\ hadIllegalTransition' = (hadIllegalTransition \/ ~legal)

LaneDropMark(t) ==
    /\ tasks' = [tasks EXCEPT ![t].laneDrop = TRUE]
    /\ hadIllegalTransition' = hadIllegalTransition

FailedVisibleWhileStaged ==
    ~\E t \in TaskIds:
        tasks[t].present /\ tasks[t].laneDrop
        /\ tasks[t].stg
        /\ tasks[t].state \in TASK_STATES_TERMINAL

(* _run_task finishing rebuild (_tasks.py:1657-1755 area).
 * #1759 (shipped mB order): drop staging FIRST, then the terminal write.
 * The failure decision is fixed when the lane breaks out of the read loop;
 * the state write happens only after the staging step. failed_rc unchanged
 * (terminal write only, staging left for later cleanup). *)
WorkerLoadingFinish(w, outcome) ==
    /\ wPc[w] = "loading"
    /\ LET t == wTid[w]
       IN \/ (/\ outcome = "done"
              /\ ~tasks[t].tokenCancelled
              /\ ApplyTaskWrite(t, "done")
              /\ wPc' = [wPc EXCEPT ![w] = "release_and_settle"])
          \/ (/\ outcome = "cancelled"
              /\ tasks[t].tokenCancelled
              /\ LaneDropMark(t)
              /\ wPc' = [wPc EXCEPT ![w] = "failing_drop"])
          \/ (/\ outcome = "failed"
              /\ ~tasks[t].tokenCancelled
              /\ LaneDropMark(t)
              /\ wPc' = [wPc EXCEPT ![w] = "failing_drop"])
          \/ (/\ outcome = "failed"
              /\ tasks[t].tokenCancelled
              /\ LaneDropMark(t)
              /\ wPc' = [wPc EXCEPT ![w] = "failing_drop"])
          \/ (/\ outcome = "failed_rc"
              /\ ApplyTaskWrite(t, "failed")
              /\ wPc' = [wPc EXCEPT ![w] = "release_and_settle"])
    /\ UNCHANGED <<nextTid, bySource,
                   nextBid, activeBatch, batchState, batchTotal, batchDone, popRem, popPc,
                   pendingEnqueue, queue, dispatched, go, opsActive,
                   activeRebuilds, wTid, srcLockHolder, cPc, cTid>>

(* mB step 1: _drop_child_staging while the task is still "loading" --
 * cancel() on a dispatched task can only set the token here, never write
 * state (#1106 fix A), so the worker still owns the terminal write. *)
WorkerFailCleanup(w) ==
    /\ wPc[w] = "failing_drop"
    /\ tasks' = [tasks EXCEPT ![wTid[w]].stg = FALSE]
    /\ wPc' = [wPc EXCEPT ![w] = "failing_terminal"]
    /\ UNCHANGED <<nextTid, bySource,
                   nextBid, activeBatch, batchState, batchTotal, batchDone, popRem, popPc,
                   pendingEnqueue, queue, dispatched, go, opsActive,
                   activeRebuilds, wTid, srcLockHolder, cPc, cTid,
                   hadIllegalTransition>>

(* mB step 2: the terminal write, after staging is gone. *)
WorkerFailTerminal(w) ==
    /\ wPc[w] = "failing_terminal"
    /\ LET t == wTid[w]
           newState == IF tasks[t].tokenCancelled THEN "cancelled" ELSE "failed"
       IN ApplyTaskWrite(t, newState)
    /\ wPc' = [wPc EXCEPT ![w] = "release_and_settle"]
    /\ UNCHANGED <<nextTid, bySource,
                   nextBid, activeBatch, batchState, batchTotal, batchDone, popRem, popPc,
                   pendingEnqueue, queue, dispatched, go, opsActive,
                   activeRebuilds, wTid, srcLockHolder, cPc, cTid>>

(* _run_task finally: release src_lock + _settle(task) (_tasks.py:1808-1812). *)
WorkerReleaseAndSettle(w) ==
    /\ wPc[w] = "release_and_settle"
    /\ LET t == wTid[w]
           src == tasks[t].src
       IN /\ srcLockHolder' = [srcLockHolder EXCEPT ![src] = "none"]
          /\ SettleTask(t, pendingEnqueue, queue, dispatched, cTid)
    /\ wPc' = [wPc EXCEPT ![w] = "worker_finally"]
    /\ UNCHANGED <<nextTid, nextBid, batchTotal, popRem, popPc,
                   pendingEnqueue, queue, dispatched, go, opsActive,
                   activeRebuilds, wTid, cPc, cTid>>

(* _worker finally: valve.on_finish() + _dispatched.discard(tid) (_tasks.py:1031-1052). *)
WorkerFinally(w) ==
    /\ wPc[w] = "worker_finally"
    /\ LET nextDisp == dispatched \ {wTid[w]}
       IN /\ activeRebuilds' = IF activeRebuilds > 0 THEN activeRebuilds - 1 ELSE 0
          /\ dispatched' = nextDisp
          /\ tasks' = GcTasks(tasks, pendingEnqueue, queue, nextDisp, cTid)
    /\ wPc' = [wPc EXCEPT ![w] = "idle"]
    /\ wTid' = [wTid EXCEPT ![w] = 0]
    /\ UNCHANGED <<nextTid, bySource,
                   nextBid, activeBatch, batchState, batchTotal, batchDone, popRem, popPc,
                   pendingEnqueue, queue, go, opsActive,
                   srcLockHolder, cPc, cTid, hadIllegalTransition>>

(* -------------------------------------------------------------------------- *)
(* Next-state relation                                                        *)
(* -------------------------------------------------------------------------- *)

Next ==
    \/ \E src \in Sources, att \in BOOLEAN: EnqueueOneStart(src, att)
    \/ \E tid \in TaskIds: EnqueuePushToQueue(tid)
    \/ \E subset \in SUBSET Sources: EnqueueBatchStart(subset)
    \/ \E src \in Sources: EnqueueBatchStep(src)
    \/ EnqueueBatchFinalize
    \/ EnqueueBatchFinishCheck
    \/ Pause
    \/ Resume
    \/ \E tid \in TaskIds: CancelStart(tid)
    \/ CancelSettle
    \/ StartOpsRound
    \/ FinishOpsRound
    \/ \E w \in Workers, tid \in TaskIds:
           WorkerThrottle(w, tid) \/ WorkerPurgeDead(w, tid) \/ WorkerDequeue(w, tid)
    \/ \E w \in Workers:
           \/ WorkerAcquireSrcLock(w)
           \/ \E p \in {"release_and_settle", "to_downloading", "to_loading"}:
                  WorkerCheckTokenPre(w, p)
           \/ WorkerEnterDownloading(w)
           \/ \E o \in {"ok", "cancelled", "failed"}: WorkerDownloadFinish(w, o)
           \/ WorkerEnterLoading(w)
           \/ \E o \in {"done", "cancelled", "failed", "failed_rc"}: WorkerLoadingFinish(w, o)
           \/ WorkerFailCleanup(w)
           \/ WorkerFailTerminal(w)
           \/ WorkerReleaseAndSettle(w)
           \/ WorkerFinally(w)

Spec == Init /\ [][Next]_vars

(* -------------------------------------------------------------------------- *)
(* Safety invariants — the promises UpdateManager makes                       *)
(* -------------------------------------------------------------------------- *)

TypeOK ==
    /\ nextTid \in 1..(MaxTasks + 1)
    /\ nextBid \in 1..(MaxBatches + 1)
    /\ activeBatch \in 0..MaxBatches
    /\ go \in BOOLEAN
    /\ opsActive \in BOOLEAN
    /\ activeRebuilds \in 0..Cardinality(Workers)
    /\ \A w \in Workers: wPc[w] \in WorkerPCs

(* Promise 1 (OOM serial lane, _tasks.py:341, 796):
 * An ops / DNS-resolve round never runs while any worker is actively
 * executing download() or rebuild().
 * Guards #1106 fix A: cancel() no longer stamps "cancelled" onto a task a
 * worker already dequeued, so start_ops_round's "all dispatched tasks are
 * terminal" scan can no longer be fooled while rebuild() is running. *)
SerialLaneExclusion ==
    opsActive => \A w \in Workers: wPc[w] \notin {"downloading", "loading"}

(* Promise 2 (No permanently wedged worker pool, _tasks.py:649-702):
 * Worker dispatch (_go) is only ever cleared while a paused active batch
 * exists that can expose a Resume action (or be finished, which re-opens it).
 * Guards #1106 fix C: _maybe_finish_batch re-opens _go when it closes a batch
 * (:686), even when the batch was paused. *)
NoWedgedWorkers ==
    ~go =>
        (activeBatch # 0 /\ batchState[activeBatch] = "paused")

(* Promise 3 (Pause/resume consistency, _tasks.py:704-731):
 * Whenever the active batch is marked paused, worker dispatch (_go) is cleared.
 * Guards #1106 fix C: resume() writes "running" and sets _go under one lock,
 * so no pause() can slip between them and be overwritten by a stale set. *)
PauseHonorsGo ==
    (activeBatch # 0 /\ batchState[activeBatch] = "paused") => ~go

(* Promise 4 (State-machine legality, _task_state.py:91-145, #484, #488):
 * No task or batch state write ever violates TASK_TRANSITIONS / BATCH_TRANSITIONS
 * or attempts to leave a terminal state.
 * Guards #1106 fixes A+B: a dispatched task's state is written only by its
 * worker, and an exception with the cancel token set settles as "cancelled",
 * so no cancelled -> downloading/loading rewrite can happen. *)
NoIllegalStateTransitions ==
    ~hadIllegalTransition

(* Promise 5 (Batch accounting conservation, _tasks.py:431-463, 578-624, 649-702):
 * Every batch's done count stays <= total, and a batch marked done has no
 * unsettled present tasks still attached to it.
 * Guards #1106 fix D: total grows only when a task attaches to the batch
 * (:461-462) and is never re-stamped, so it can only undercount via nothing. *)
BatchAccountingSound ==
    \A b \in BatchIds:
        batchState[b] # "none" =>
            /\ batchDone[b] <= batchTotal[b]
            /\ (batchState[b] = "done" =>
                    \A t \in TaskIds:
                        (tasks[t].present /\ tasks[t].batch = b) => tasks[t].settled)

(* Promise 6 (MemoryValve counter integrity, _memory_valve.py:21-36):
 * active_rebuilds always matches the exact count of non-idle workers.
 * 开关(IP_RADAR_SEGTABLE)打开时 Promise 6 只对 worker 侧成立:段表建表
 * (_segtable)经 try_acquire 是模型之外的外部持槽方,现实里 active_rebuilds
 * 会比非 idle worker 数多 1(评审 R6 / #2175)。*)
ValveCountMatchesWorkers ==
    activeRebuilds = Cardinality({w \in Workers : wPc[w] # "idle"})

(* Promise 7 (Per-source execution mutex, _tasks.py:1465-1468):
 * Two workers never execute _run_task's body for the same source at once. *)
SingleSourceMutex ==
    \A w1, w2 \in Workers:
        (w1 # w2
         /\ wPc[w1] \in {"check_token_pre", "to_downloading", "downloading", "to_loading", "loading"}
         /\ wPc[w2] \in {"check_token_pre", "to_downloading", "downloading", "to_loading", "loading"})
        => tasks[wTid[w1]].src # tasks[wTid[w2]].src

=============================================================================
