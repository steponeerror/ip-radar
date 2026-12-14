---------------------------- MODULE UpdateManager ----------------------------
(*
 * Formal model of IP Radar's UpdateManager concurrency protocol.
 *
 * Covered source files (at sync commit 1525a2ce8658136ce00116c9e0e0705ab78666c4):
 *   - backend/ipdb/_tasks.py        (UpdateManager: enqueue_one, enqueue_one_detached,
 *                                    enqueue_batch, _enqueue_one, _enqueue, _worker,
 *                                    _run_task, cancel, pause, resume, start_ops_round,
 *                                    finish_ops_round, _settle, _maybe_finish_batch,
 *                                    _write_state, _write_batch_state)
 *   - backend/ipdb/_task_state.py   (TASK_TRANSITIONS, BATCH_TRANSITIONS, NO_WRITE_FROM,
 *                                    enforce_task_transition, enforce_batch_transition)
 *   - backend/ipdb/_memory_valve.py (MemoryValve: can_run, on_start, on_finish,
 *                                    update_from_sample)
 *
 * Atomicity rule:
 *   - Every critical section protected by a lock (_lock, _queue_cv, or _queue_cv -> _lock)
 *     is modeled as one indivisible TLA+ step.
 *   - Every gap where the real Python code releases a lock or reads/writes task.state
 *     without a lock is modeled as separate steps so TLC explores all real interleavings:
 *       * _enqueue_one (_lock, lines 431-465) -> _enqueue (_queue_cv, line 471)
 *       * enqueue_batch setup (_lock, 580-600) -> loop (602-606) -> finally (611-621)
 *         -> _maybe_finish_batch (622)
 *       * resume() _lock section (702-706) -> self._go.set() outside _lock (707)
 *       * cancel() lockless state read (715) -> lockless token+_write_state (720-734)
 *         -> _queue_cv purge (735-737) -> _settle (742)
 *       * _worker dequeue (_queue_cv, 948-1003) -> _run_task acquire src_lock (1440)
 *         -> pre-start token check (1448) -> _set_state("downloading"|"loading") (1462|1614)
 *         -> download/rebuild body -> _settle (1760) -> worker finally (1011-1020)
 *
 * Exact (bisimilar) abstractions used to keep model checking fast:
 *   1. _queue is modeled as a set rather than a sequence: _worker picks any admissible
 *      element (cost ledger can induce any priority order) and cancel removes by id.
 *   2. MemoryValve.target_capacity is driven asynchronously by a daemon thread across
 *      0..ValveCeiling and only observed via can_run() (active_rebuilds < target_capacity);
 *      modeling can_run() as nondeterministically FALSE (throttle) or TRUE (when
 *      activeRebuilds < ValveCeiling) is bisimilar to sampling any target_capacity.
 *   3. Task._rebuild_only is only read once at _tasks.py:1460; modeling it as a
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

    (* Queue, dispatch & pause/ops coordination (_tasks.py:343, 361-379) *)
    pendingEnqueue,     \* SUBSET TaskIds: inserted in _tasks under _lock, pending _enqueue()
    queue,              \* SUBSET TaskIds (self._queue)
    dispatched,         \* SUBSET TaskIds (self._dispatched)
    go,                 \* BOOLEAN (self._go.is_set())
    resumePending,      \* BOOLEAN: resume() between releasing _lock (706) and _go.set() (707)
    opsActive,          \* BOOLEAN (self._ops_active is not None)

    (* MemoryValve active count (_memory_valve.py:21) *)
    activeRebuilds,     \* 0..Cardinality(Workers)

    (* Per-worker execution state (_tasks.py:931-1020, 1413-1760) *)
    wPc,                \* [Workers -> WorkerPCs]
    wTid,               \* [Workers -> 0..MaxTasks]
    srcLockHolder,      \* [Sources -> Workers \cup {"none"}]

    (* Cancel caller state (_tasks.py:711-745) *)
    cPc,                \* {"idle", "wait_cancel_tok", "wait_purge_queue", "wait_settle"}
    cTid,               \* 0..MaxTasks

    (* Record-mode enforcement audit (_task_state.py:187-215) *)
    hadIllegalTransition

vars == <<
    nextTid, tasks, bySource,
    nextBid, activeBatch, batchState, batchTotal, batchDone, popRem, popPc,
    pendingEnqueue, queue, dispatched, go, resumePending, opsActive,
    activeRebuilds, wPc, wTid, srcLockHolder, cPc, cTid,
    hadIllegalTransition
>>

EmptyTask == [
    present        |-> FALSE,
    src            |-> "none",
    state          |-> "none",
    batch          |-> 0,
    tokenCancelled |-> FALSE,
    settled        |-> FALSE
]

WorkerPCs == {
    "idle",
    "wait_src_lock",
    "check_token_pre",
    "to_downloading",
    "downloading",
    "to_loading",
    "loading",
    "release_and_settle",
    "worker_finally"
}

(* Derived equivalent of self._populating_batch (_tasks.py:315, 599, 612) *)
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

(* Record-mode task state write (_tasks.py:1022-1041 + _task_state.py:198-236). *)
ApplyTaskWrite(t, newState) ==
    LET oldState == tasks[t].state
        legal == LegalSourceTransition(oldState, newState)
        allowWrite == legal \/ (oldState \notin NO_WRITE_FROM)
    IN /\ tasks' = IF allowWrite
                   THEN [tasks EXCEPT ![t].state = newState]
                   ELSE tasks
       /\ hadIllegalTransition' = (hadIllegalTransition \/ ~legal)

(* Record-mode batch state write (_tasks.py:1043-1051 + _task_state.py:239-243). *)
ApplyBatchWrite(b, newState) ==
    LET oldState == batchState[b]
        legal == LegalBatchTransition(oldState, newState)
        allowWrite == legal \/ (oldState \notin NO_WRITE_FROM)
    IN /\ batchState' = IF allowWrite
                        THEN [batchState EXCEPT ![b] = newState]
                        ELSE batchState
       /\ hadIllegalTransition' = (hadIllegalTransition \/ ~legal)

(* _maybe_finish_batch (_tasks.py:648-685).
 * Notice: in HEAD 1525a2ce, _maybe_finish_batch does NOT call self._go.set(). *)
MaybeFinishBatch(bDoneMap, bTotalMap) ==
    IF activeBatch # 0
       /\ ~PopulatingBatch
       /\ batchState[activeBatch] # "done"
       /\ bDoneMap[activeBatch] >= bTotalMap[activeBatch]
    THEN /\ ApplyBatchWrite(activeBatch, "done")
         /\ activeBatch' = 0
    ELSE /\ UNCHANGED <<batchState, activeBatch, hadIllegalTransition>>

(* _settle(t) + _maybe_finish_batch() (_tasks.py:1762-1798). *)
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

(* Core of _enqueue_one lock section (_tasks.py:431-465): dedup, evict terminal
 * tasks for src, insert new Task, bump batch.total if attached & not populating. *)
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
                       settled        |-> FALSE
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
                  /\ batchTotal' = IF bid # 0 /\ bid = activeBatch /\ ~PopulatingBatch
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
    /\ resumePending = FALSE
    /\ opsActive = FALSE
    /\ activeRebuilds = 0
    /\ wPc = [w \in Workers |-> "idle"]
    /\ wTid = [w \in Workers |-> 0]
    /\ srcLockHolder = [s \in Sources |-> "none"]
    /\ cPc = "idle"
    /\ cTid = 0
    /\ hadIllegalTransition = FALSE

(* -------------------------------------------------------------------------- *)
(* Actions: Enqueue & Batch lifecycle (_tasks.py:404-685)                     *)
(* -------------------------------------------------------------------------- *)

(* enqueue_one(src) or enqueue_one_detached(src): _lock section (_tasks.py:404-465). *)
EnqueueOneStart(src, attachActive) ==
    /\ EnqueueOneLockBody(src, attachActive)
    /\ UNCHANGED <<nextBid, activeBatch, batchState, batchDone, popRem, popPc,
                   queue, dispatched, go, resumePending, opsActive,
                   activeRebuilds, wPc, wTid, srcLockHolder, cPc, cTid,
                   hadIllegalTransition>>

(* _enqueue(tid): _queue_cv push (_tasks.py:471, 872-875). *)
EnqueuePushToQueue(tid) ==
    /\ tid \in pendingEnqueue
    /\ pendingEnqueue' = pendingEnqueue \ {tid}
    /\ queue' = queue \cup {tid}
    /\ UNCHANGED <<nextTid, tasks, bySource,
                   nextBid, activeBatch, batchState, batchTotal, batchDone, popRem, popPc,
                   dispatched, go, resumePending, opsActive,
                   activeRebuilds, wPc, wTid, srcLockHolder, cPc, cTid,
                   hadIllegalTransition>>

(* enqueue_batch Step A (_tasks.py:580-600 under self._lock). *)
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
          /\ batchTotal' = [batchTotal EXCEPT ![bid] = Cardinality(subset)]
          /\ batchDone' = [batchDone EXCEPT ![bid] = 0]
          /\ popRem' = subset
          /\ popPc' = "loop"
    /\ UNCHANGED <<nextTid, tasks, bySource,
                   pendingEnqueue, queue, dispatched, go, resumePending, opsActive,
                   activeRebuilds, wPc, wTid, srcLockHolder, cPc, cTid,
                   hadIllegalTransition>>

(* enqueue_batch Step B1: one loop iteration's enqueue_one(src) lock section (_tasks.py:602-606
 * -> _enqueue_one 431-465 under self._lock). The task is registered in _tasks but not yet
 * pushed to _queue; Step B2 (EnqueuePushToQueue) is the separate _enqueue() step. *)
EnqueueBatchStep(src) ==
    /\ popPc = "loop"
    /\ src \in popRem
    /\ EnqueueOneLockBody(src, TRUE)
    /\ popRem' = popRem \ {src}
    /\ popPc' = IF popRem \ {src} = {} THEN "finalize" ELSE "loop"
    /\ UNCHANGED <<nextBid, activeBatch, batchState, batchDone,
                   queue, dispatched, go, resumePending, opsActive,
                   activeRebuilds, wPc, wTid, srcLockHolder, cPc, cTid,
                   hadIllegalTransition>>

(* enqueue_batch Step C: finally block clearing _populating_batch & re-stamping
 * b.total (_tasks.py:611-621 under self._lock). *)
EnqueueBatchFinalize ==
    /\ popPc = "finalize"
    /\ LET bid == activeBatch
           attached == Cardinality({t \in TaskIds :
                           tasks[t].present /\ tasks[t].batch = bid})
       IN batchTotal' = IF bid # 0 /\ batchState[bid] # "done"
                        THEN [batchTotal EXCEPT ![bid] = attached]
                        ELSE batchTotal
    /\ popPc' = "finish_check"
    /\ UNCHANGED <<nextTid, tasks, bySource,
                   nextBid, activeBatch, batchState, batchDone, popRem,
                   pendingEnqueue, queue, dispatched, go, resumePending, opsActive,
                   activeRebuilds, wPc, wTid, srcLockHolder, cPc, cTid,
                   hadIllegalTransition>>

(* enqueue_batch Step D: trailing _maybe_finish_batch() (_tasks.py:622). *)
EnqueueBatchFinishCheck ==
    /\ popPc = "finish_check"
    /\ MaybeFinishBatch(batchDone, batchTotal)
    /\ popPc' = "idle"
    /\ UNCHANGED <<nextTid, tasks, bySource,
                   nextBid, batchTotal, batchDone, popRem,
                   pendingEnqueue, queue, dispatched, go, resumePending, opsActive,
                   activeRebuilds, wPc, wTid, srcLockHolder, cPc, cTid>>

(* -------------------------------------------------------------------------- *)
(* Actions: Pause / Resume (_tasks.py:688-709)                                *)
(* -------------------------------------------------------------------------- *)

(* pause() (_tasks.py:688-699 under self._lock).
 * Guard skips pure no-op repeat pause when batch is already paused and _go is cleared. *)
Pause ==
    /\ activeBatch # 0
    /\ (batchState[activeBatch] # "paused" \/ go)
    /\ ApplyBatchWrite(activeBatch, "paused")
    /\ go' = FALSE
    /\ UNCHANGED <<nextTid, tasks, bySource,
                   nextBid, activeBatch, batchTotal, batchDone, popRem, popPc,
                   pendingEnqueue, queue, dispatched, resumePending, opsActive,
                   activeRebuilds, wPc, wTid, srcLockHolder, cPc, cTid>>

(* resume() Step 1 (_tasks.py:701-706 under self._lock). *)
ResumeStep1 ==
    /\ ~resumePending
    /\ (~go \/ (activeBatch # 0 /\ batchState[activeBatch] = "paused"))
    /\ IF activeBatch # 0 /\ batchState[activeBatch] = "paused"
       THEN ApplyBatchWrite(activeBatch, "running")
       ELSE UNCHANGED <<batchState, hadIllegalTransition>>
    /\ resumePending' = TRUE
    /\ UNCHANGED <<nextTid, tasks, bySource,
                   nextBid, activeBatch, batchTotal, batchDone, popRem, popPc,
                   pendingEnqueue, queue, dispatched, go, opsActive,
                   activeRebuilds, wPc, wTid, srcLockHolder, cPc, cTid>>

(* resume() Step 2 (_tasks.py:707 outside self._lock: self._go.set()). *)
ResumeStep2 ==
    /\ resumePending
    /\ go' = TRUE
    /\ resumePending' = FALSE
    /\ UNCHANGED <<nextTid, tasks, bySource,
                   nextBid, activeBatch, batchState, batchTotal, batchDone, popRem, popPc,
                   pendingEnqueue, queue, dispatched, opsActive,
                   activeRebuilds, wPc, wTid, srcLockHolder, cPc, cTid,
                   hadIllegalTransition>>

(* -------------------------------------------------------------------------- *)
(* Actions: Cancel (_tasks.py:711-745)                                        *)
(* -------------------------------------------------------------------------- *)

(* cancel(tid) Step C1: lockless check of task.state in TASK_STATES_WAITING (715). *)
CancelStart(tid) ==
    /\ cPc = "idle"
    /\ tasks[tid].present
    /\ tasks[tid].state \in TASK_STATES_IN_FLIGHT
    /\ IF tasks[tid].state \in TASK_STATES_WAITING
       THEN /\ cPc' = "wait_cancel_tok"
            /\ cTid' = tid
            /\ UNCHANGED tasks
       ELSE /\ ~tasks[tid].tokenCancelled
            /\ tasks' = [tasks EXCEPT ![tid].tokenCancelled = TRUE]
            /\ UNCHANGED <<cPc, cTid>>
    /\ UNCHANGED <<nextTid, bySource,
                   nextBid, activeBatch, batchState, batchTotal, batchDone, popRem, popPc,
                   pendingEnqueue, queue, dispatched, go, resumePending, opsActive,
                   activeRebuilds, wPc, wTid, srcLockHolder,
                   hadIllegalTransition>>

(* cancel(tid) Step C2-C3: token.cancel() + lockless _write_state(task, "cancelled")
 * (_tasks.py:720, 733-734). *)
CancelWriteCancelled ==
    /\ cPc = "wait_cancel_tok"
    /\ LET t == cTid
           oldState == tasks[t].state
           needWrite == oldState # "cancelled"
           legal == (~needWrite) \/ LegalSourceTransition(oldState, "cancelled")
           allowWrite == needWrite /\ (legal \/ (oldState \notin NO_WRITE_FROM))
       IN /\ tasks' = [tasks EXCEPT
                ![t].tokenCancelled = TRUE,
                ![t].state = IF allowWrite THEN "cancelled" ELSE @]
          /\ hadIllegalTransition' = (hadIllegalTransition \/ ~legal)
    /\ cPc' = "wait_purge_queue"
    /\ UNCHANGED <<nextTid, bySource,
                   nextBid, activeBatch, batchState, batchTotal, batchDone, popRem, popPc,
                   pendingEnqueue, queue, dispatched, go, resumePending, opsActive,
                   activeRebuilds, wPc, wTid, srcLockHolder, cTid>>

(* cancel(tid) Step C4: remove from _queue under _queue_cv (_tasks.py:735-737). *)
CancelPurgeQueue ==
    /\ cPc = "wait_purge_queue"
    /\ queue' = queue \ {cTid}
    /\ cPc' = "wait_settle"
    /\ UNCHANGED <<nextTid, tasks, bySource,
                   nextBid, activeBatch, batchState, batchTotal, batchDone, popRem, popPc,
                   pendingEnqueue, dispatched, go, resumePending, opsActive,
                   activeRebuilds, wPc, wTid, srcLockHolder, cTid,
                   hadIllegalTransition>>

(* cancel(tid) Step C5: self._settle(task) (_tasks.py:742). *)
CancelSettle ==
    /\ cPc = "wait_settle"
    /\ SettleTask(cTid, pendingEnqueue, queue, dispatched, 0)
    /\ cPc' = "idle"
    /\ cTid' = 0
    /\ UNCHANGED <<nextTid, nextBid, batchTotal, popRem, popPc,
                   pendingEnqueue, queue, dispatched, go, resumePending, opsActive,
                   activeRebuilds, wPc, wTid, srcLockHolder>>

(* -------------------------------------------------------------------------- *)
(* Actions: Ops / DNS-resolve serial lane (_tasks.py:768-844)                 *)
(* -------------------------------------------------------------------------- *)

(* start_ops_round() (_tasks.py:785-821 under _queue_cv -> _lock). *)
StartOpsRound ==
    /\ ~opsActive
    /\ \A tid \in dispatched:
           tasks[tid].present /\ tasks[tid].state \in TASK_STATES_TERMINAL
    /\ \A tid \in TaskIds:
           ~(tasks[tid].present /\ tasks[tid].state \in TASK_STATES_RUNNING_SOURCE)
    /\ opsActive' = TRUE
    /\ UNCHANGED <<nextTid, tasks, bySource,
                   nextBid, activeBatch, batchState, batchTotal, batchDone, popRem, popPc,
                   pendingEnqueue, queue, dispatched, go, resumePending,
                   activeRebuilds, wPc, wTid, srcLockHolder, cPc, cTid,
                   hadIllegalTransition>>

(* finish_ops_round() (_tasks.py:834-843 under _queue_cv -> _lock). *)
FinishOpsRound ==
    /\ opsActive
    /\ opsActive' = FALSE
    /\ UNCHANGED <<nextTid, tasks, bySource,
                   nextBid, activeBatch, batchState, batchTotal, batchDone, popRem, popPc,
                   pendingEnqueue, queue, dispatched, go, resumePending,
                   activeRebuilds, wPc, wTid, srcLockHolder, cPc, cTid,
                   hadIllegalTransition>>

(* -------------------------------------------------------------------------- *)
(* Actions: Worker loop & _run_task (_tasks.py:931-1020, 1413-1760)           *)
(* -------------------------------------------------------------------------- *)

(* _worker throttling a queued task when valve.can_run() returns False (950-959). *)
WorkerThrottle(w, tid) ==
    /\ wPc[w] = "idle"
    /\ go /\ ~opsActive
    /\ tid \in queue
    /\ tasks[tid].present
    /\ tasks[tid].state = "queued"
    /\ ApplyTaskWrite(tid, "throttled")
    /\ UNCHANGED <<nextTid, bySource,
                   nextBid, activeBatch, batchState, batchTotal, batchDone, popRem, popPc,
                   pendingEnqueue, queue, dispatched, go, resumePending, opsActive,
                   activeRebuilds, wPc, wTid, srcLockHolder, cPc, cTid>>

(* _worker purging a non-waiting entry from _queue (971-975, 984-986). *)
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
                   pendingEnqueue, dispatched, go, resumePending, opsActive,
                   activeRebuilds, wPc, wTid, srcLockHolder, cPc, cTid,
                   hadIllegalTransition>>

(* _worker dequeueing an admissible task under _queue_cv (948-1003). *)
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
                   pendingEnqueue, go, resumePending, opsActive,
                   srcLockHolder, cPc, cTid>>

(* _run_task acquiring src_lock (_tasks.py:1437-1440). *)
WorkerAcquireSrcLock(w) ==
    /\ wPc[w] = "wait_src_lock"
    /\ LET src == tasks[wTid[w]].src
       IN /\ srcLockHolder[src] = "none"
          /\ srcLockHolder' = [srcLockHolder EXCEPT ![src] = w]
    /\ wPc' = [wPc EXCEPT ![w] = "check_token_pre"]
    /\ UNCHANGED <<nextTid, tasks, bySource,
                   nextBid, activeBatch, batchState, batchTotal, batchDone, popRem, popPc,
                   pendingEnqueue, queue, dispatched, go, resumePending, opsActive,
                   activeRebuilds, wTid, cPc, cTid,
                   hadIllegalTransition>>

(* _run_task pre-start cancel check + rebuild_only branch (_tasks.py:1448-1460). *)
WorkerCheckTokenPre(w, nextPhase) ==
    /\ wPc[w] = "check_token_pre"
    /\ LET t == wTid[w]
       IN IF tasks[t].tokenCancelled
          THEN nextPhase = "release_and_settle"
          ELSE nextPhase \in {"to_downloading", "to_loading"}
    /\ wPc' = [wPc EXCEPT ![w] = nextPhase]
    /\ UNCHANGED <<nextTid, tasks, bySource,
                   nextBid, activeBatch, batchState, batchTotal, batchDone, popRem, popPc,
                   pendingEnqueue, queue, dispatched, go, resumePending, opsActive,
                   activeRebuilds, wTid, srcLockHolder, cPc, cTid,
                   hadIllegalTransition>>

(* _run_task entering downloading phase (_tasks.py:1462). *)
WorkerEnterDownloading(w) ==
    /\ wPc[w] = "to_downloading"
    /\ ApplyTaskWrite(wTid[w], "downloading")
    /\ wPc' = [wPc EXCEPT ![w] = "downloading"]
    /\ UNCHANGED <<nextTid, bySource,
                   nextBid, activeBatch, batchState, batchTotal, batchDone, popRem, popPc,
                   pendingEnqueue, queue, dispatched, go, resumePending, opsActive,
                   activeRebuilds, wTid, srcLockHolder, cPc, cTid>>

(* _run_task finishing download (_tasks.py:1475-1574). *)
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
              /\ ApplyTaskWrite(t, "failed")
              /\ wPc' = [wPc EXCEPT ![w] = "release_and_settle"])
    /\ UNCHANGED <<nextTid, bySource,
                   nextBid, activeBatch, batchState, batchTotal, batchDone, popRem, popPc,
                   pendingEnqueue, queue, dispatched, go, resumePending, opsActive,
                   activeRebuilds, wTid, srcLockHolder, cPc, cTid>>

(* _run_task entering loading/rebuild phase (_tasks.py:1614). *)
WorkerEnterLoading(w) ==
    /\ wPc[w] = "to_loading"
    /\ ApplyTaskWrite(wTid[w], "loading")
    /\ wPc' = [wPc EXCEPT ![w] = "loading"]
    /\ UNCHANGED <<nextTid, bySource,
                   nextBid, activeBatch, batchState, batchTotal, batchDone, popRem, popPc,
                   pendingEnqueue, queue, dispatched, go, resumePending, opsActive,
                   activeRebuilds, wTid, srcLockHolder, cPc, cTid>>

(* _run_task finishing rebuild (_tasks.py:1653-1755). *)
WorkerLoadingFinish(w, outcome) ==
    /\ wPc[w] = "loading"
    /\ LET t == wTid[w]
       IN \/ (/\ outcome = "done"
              /\ ~tasks[t].tokenCancelled
              /\ ApplyTaskWrite(t, "done")
              /\ wPc' = [wPc EXCEPT ![w] = "release_and_settle"])
          \/ (/\ outcome = "cancelled"
              /\ tasks[t].tokenCancelled
              /\ IF tasks[t].state # "cancelled"
                 THEN ApplyTaskWrite(t, "cancelled")
                 ELSE UNCHANGED <<tasks, hadIllegalTransition>>
              /\ wPc' = [wPc EXCEPT ![w] = "release_and_settle"])
          \/ (/\ outcome = "failed"
              /\ ApplyTaskWrite(t, "failed")
              /\ wPc' = [wPc EXCEPT ![w] = "release_and_settle"])
    /\ UNCHANGED <<nextTid, bySource,
                   nextBid, activeBatch, batchState, batchTotal, batchDone, popRem, popPc,
                   pendingEnqueue, queue, dispatched, go, resumePending, opsActive,
                   activeRebuilds, wTid, srcLockHolder, cPc, cTid>>

(* _run_task finally: release src_lock + _settle(task) (_tasks.py:1758-1760). *)
WorkerReleaseAndSettle(w) ==
    /\ wPc[w] = "release_and_settle"
    /\ LET t == wTid[w]
           src == tasks[t].src
       IN /\ srcLockHolder' = [srcLockHolder EXCEPT ![src] = "none"]
          /\ SettleTask(t, pendingEnqueue, queue, dispatched, cTid)
    /\ wPc' = [wPc EXCEPT ![w] = "worker_finally"]
    /\ UNCHANGED <<nextTid, nextBid, batchTotal, popRem, popPc,
                   pendingEnqueue, queue, dispatched, go, resumePending, opsActive,
                   activeRebuilds, wTid, cPc, cTid>>

(* _worker finally: valve.on_finish() + _dispatched.discard(tid) (_tasks.py:1011-1020). *)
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
                   pendingEnqueue, queue, go, resumePending, opsActive,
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
    \/ ResumeStep1
    \/ ResumeStep2
    \/ \E tid \in TaskIds: CancelStart(tid)
    \/ CancelWriteCancelled
    \/ CancelPurgeQueue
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
           \/ \E o \in {"done", "cancelled", "failed"}: WorkerLoadingFinish(w, o)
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
    /\ resumePending \in BOOLEAN
    /\ opsActive \in BOOLEAN
    /\ activeRebuilds \in 0..Cardinality(Workers)
    /\ \A w \in Workers: wPc[w] \in WorkerPCs

(* Promise 1 (OOM serial lane, _tasks.py:341, 769):
 * An ops / DNS-resolve round never runs while any worker is actively
 * executing download() or rebuild(). *)
SerialLaneExclusion ==
    opsActive => \A w \in Workers: wPc[w] \notin {"downloading", "loading"}

(* Promise 2 (No permanently wedged worker pool, _tasks.py:691-697):
 * Worker dispatch (_go) is never left cleared when there is no paused active
 * batch that can expose a Resume action. *)
NoWedgedWorkers ==
    (~go /\ ~resumePending) =>
        (activeBatch # 0 /\ batchState[activeBatch] = "paused")

(* Promise 3 (Pause/resume consistency, _tasks.py:688-709):
 * Whenever the active batch is marked paused, worker dispatch (_go) is cleared. *)
PauseHonorsGo ==
    (activeBatch # 0 /\ batchState[activeBatch] = "paused") => ~go

(* Promise 4 (State-machine legality, _task_state.py:91-145, #484, #488):
 * No task or batch state write ever violates TASK_TRANSITIONS / BATCH_TRANSITIONS
 * or attempts to leave a terminal state. *)
NoIllegalStateTransitions ==
    ~hadIllegalTransition

(* Promise 5 (Batch accounting conservation, _tasks.py:456-464, 616-620, 662-677):
 * Every batch's done count stays <= total, and a batch marked done has no
 * unsettled present tasks still attached to it. *)
BatchAccountingSound ==
    \A b \in BatchIds:
        batchState[b] # "none" =>
            /\ batchDone[b] <= batchTotal[b]
            /\ (batchState[b] = "done" =>
                    \A t \in TaskIds:
                        (tasks[t].present /\ tasks[t].batch = b) => tasks[t].settled)

(* Promise 6 (MemoryValve counter integrity, _memory_valve.py:21-36):
 * active_rebuilds always matches the exact count of non-idle workers. *)
ValveCountMatchesWorkers ==
    activeRebuilds = Cardinality({w \in Workers : wPc[w] # "idle"})

(* Promise 7 (Per-source execution mutex, _tasks.py:1437-1440):
 * Two workers never execute _run_task's body for the same source at once. *)
SingleSourceMutex ==
    \A w1, w2 \in Workers:
        (w1 # w2
         /\ wPc[w1] \in {"check_token_pre", "to_downloading", "downloading", "to_loading", "loading"}
         /\ wPc[w2] \in {"check_token_pre", "to_downloading", "downloading", "to_loading", "loading"})
        => tasks[wTid[w1]].src # tasks[wTid[w2]].src

=============================================================================
