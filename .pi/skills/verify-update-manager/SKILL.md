---
name: verify-update-manager
description: Use when changing UpdateManager task scheduling, locking, pause/resume, cancel, batch accounting, ops-round serial exclusion, or memory-valve admission in backend/ipdb/_tasks.py, backend/ipdb/_task_state.py, or backend/ipdb/_memory_valve.py. Runs a TLC model check over the real lock boundaries and state-transition guards to catch concurrency races before merging.
---

# Verify UpdateManager

Formal model check (TLA+ / TLC 2.19) for the concurrent task scheduler in `UpdateManager` (`backend/ipdb/_tasks.py`), its transition guard (`backend/ipdb/_task_state.py`), and its admission counter (`backend/ipdb/_memory_valve.py`).

## When to run this check

Run this skill whenever a change touches any covered file or method listed in the Coverage record below — in particular:

- Lock acquisition/release order or lock boundaries in `UpdateManager` (`_lock`, `_queue_cv`, `_go`, `_lock_for(source)`, `_host_lock(host)`).
- Enqueue, deduplication, eviction, batch populate, or `_maybe_finish_batch` / `_settle`.
- `pause()`, `resume()`, `cancel()`, `cancel_batch()`, `start_ops_round()`, or `finish_ops_round()`.
- Worker dequeue, memory-valve admission (`on_start` / `on_finish` / `throttled`), or `_run_task` phase transitions and cancel checks.
- Transition tables or enforcement semantics in `backend/ipdb/_task_state.py` (`TASK_TRANSITIONS`, `BATCH_TRANSITIONS`, `NO_WRITE_FROM`, `_enforce`).
- Admission counters in `backend/ipdb/_memory_valve.py` (`can_run`, `on_start`, `on_finish`).

## Coverage record and sync commit

- **Sync commit**: recorded in `spec/SYNC_COMMIT` (line 1 = the commit SHA the model was last confirmed against, then one git blob SHA-1 per covered file; the advance notes inside explain what was re-checked at each move — #1106 step 3, then #1759, #1987, #2055, #2014 follow-ups).
- **Covered files and functions**:
  - `backend/ipdb/_tasks.py`
    - Enqueue & batch: `enqueue_one`, `enqueue_one_detached`, `_enqueue_one`, `enqueue_batch`, `_enqueue`
    - Lifecycle control: `pause`, `resume`, `cancel`, `cancel_batch`, `_maybe_finish_batch`, `_settle`
    - Ops-round exclusion: `start_ops_round`, `finish_ops_round`
    - State writes: `_write_state`, `_write_batch_state`, `_set_state`
    - Worker loop & execution: `_worker`, `_run_task`
  - `backend/ipdb/_task_state.py`
    - `TASK_TRANSITIONS`, `BATCH_TRANSITIONS`, `TASK_STATES_WAITING`, `TASK_STATES_RUNNING_SOURCE`, `TASK_STATES_IN_FLIGHT`, `TASK_STATES_TERMINAL`, `NO_WRITE_FROM`, `enforce_task_transition`, `enforce_batch_transition`, `_enforce`
  - `backend/ipdb/_memory_valve.py`
    - `MemoryValve.can_run`, `MemoryValve.on_start`, `MemoryValve.on_finish` (modeled as a nondeterministic gate bounded by `ValveCeiling`, covering every real memory sampler schedule)

## One-command run

From the repository root:

```bash
.pi/skills/verify-update-manager/scripts/check.sh --all
```

Options:

- `--all` (default, ~10 s wall on the dev box): sync gate + all 9 invariants in one TLC job over the full state space. If the job reports a violation, each invariant is re-run solo to name the culprit.
- `--passing` (~5 s): sync gate + the 3 structural invariants (`TypeOK`, `ValveCountMatchesWorkers`, `SingleSourceMutex`).
- `--quick` (~5 s): sync gate + the 5 finding invariants — one per defect class fixed in #1106 (serial lane, wedged dispatch, pause/resume, illegal terminal rewrite, batch accounting). Because all invariants now pass, any subset must still explore the whole state space, so `--quick` saves only the 3 structural invariants' per-state checks, not an order of magnitude.
- `--invariant NAME`: check a single invariant and print its counterexample trace if violated.
- `--trace NAME`: print the full raw TLC trace for one invariant.
- `--sync`: compare the covered files in your working tree against `spec/SYNC_COMMIT` without running TLC.

Exit codes:

- `0`: every requested invariant passes.
- `1`: an invariant failed (the model found a real interleaving that breaks a promise), or a tool error. There is no known-fail baseline anymore — any FAIL is a regression to take to a human. For `--sync`, `--quick` and `--all`, also when the sync gate is STALE: the script exits 1 and `--all` does not run TLC (hard gate, #2034). `--passing`, `--invariant` and `--trace` do not consult the sync gate.

### Reading results with `/statechart`

Read every TLC result with the pstack `/statechart` skill: when TLC reports an invariant violation, `/statechart` turns the counterexample into the shortest path in plain words; when a check passes, `/statechart` draws how the system moves between states. Refer to `/statechart` by name (if `/statechart` is not installed in the current environment, use `--trace NAME` and read the sequence of actions and changed variables directly, mapping each action name back to the line-numbered header comment in `spec/UpdateManager.tla`).

### Regression checks on real code

```bash
backend/.venv/bin/python .pi/skills/verify-update-manager/scripts/repro_findings.py
```

Runs against `backend/ipdb/_tasks.py` in the current working tree in ~1 second (uses lightweight test doubles and thread-ordering hooks; touches no disk state or network). Each check asserts the FIXED behavior for one #1106 finding (plus a sixth for the cancel-beats-exception path): it prints `OK` per finding, or `REGRESSION` and exits 1 when the behavior has slipped back. Use it after touching the scheduler, and as the mutation oracle when you want to see a check fail on purpose.

### Tooling requirements

- Java 21+: checked in `$JAVA_HOME`, `$PATH`, or `~/.local/opt/tla/jre21/bin/java`.
- `tla2tools.jar` v1.7.4 (TLC 2.19): checked in `$TLA2TOOLS_JAR` or `~/.local/opt/tla/tla2tools.jar` (SHA-256 verified by `check.sh`: `936a262061c914694dfd669a543be24573c45d5aa0ff20a8b96b23d01e050e88`).

If missing, install Java 21+ and download `tla2tools.jar` from `https://github.com/tlaplus/tlaplus/releases/download/v1.7.4/tla2tools.jar` into `~/.local/opt/tla/tla2tools.jar`.

## Verified properties and bounds

Model bounds in `spec/UpdateManager.cfg`:

- `Sources = {s1, s2}`, `Workers = {w1, w2}`, `MaxTasks = 2`, `MaxBatches = 1`, `ValveCeiling = 2`, with `SYMMETRY Sym` (`Permutations(Sources) \cup Permutations(Workers)`).
- Full state space at these bounds (at `00d4d391`, after the #1106 model rework): 622,126 states generated, 92,472 distinct states, exhausted in ~6 s. (At the older sync commit `1525a2ce` it was 20,040,018 / 3,075,753 — the #1106 fixes collapsed the cancel and resume interleavings the old code exposed.)

| Invariant | Plain-language promise | Harm if broken | Status at `00d4d391` |
|---|---|---|---|
| `TypeOK` | Every scheduler variable stays in its valid domain and lock/worker bindings stay consistent. | Corrupted book-keeping or uncaught crashes in the scheduler. | **PASS** |
| `ValveCountMatchesWorkers` | `MemoryValve.active_rebuilds` equals the exact count of workers currently past `on_start()` and before `on_finish()`. | Memory valve drifts high (permanent throttling / starvation) or low (over-admitting rebuilds until OOM). | **PASS** |
| `SingleSourceMutex` | At most one worker is inside download/rebuild for the same source at any moment. | Concurrent writes to the same source's raw file or LMDB staging directory corrupt the dataset. | **PASS** |
| `SerialLaneExclusion` | An ops round (`_ops_active`) never overlaps with a worker actively downloading or rebuilding a source. | Ops health round reads half-swapped LMDB files or contends for memory/IO with an active rebuild. | **PASS (guards #1106 fix A)** |
| `NoWedgedWorkers` | When no batch is active (`_active_batch` is `None`), worker dispatch is enabled (`_go.is_set()` is `True`). | All future single-source updates stay stuck in `queued` forever with no UI Resume button to recover. | **PASS (guards #1106 fix C)** |
| `PauseHonorsGo` | While the active batch is `paused`, worker dispatch is disabled (`_go.is_set()` is `False`). | The admin UI shows the batch as paused while workers keep draining the queue. | **PASS (guards #1106 fix C)** |
| `NoIllegalStateTransitions` | No transition triggers `enforce_task_transition` / `enforce_batch_transition` violation. | In strict mode (tests), worker thread crashes; in record mode (prod), `_illegal_count` climbs and state/work diverge. | **PASS (guards #1106 fixes A+B)** |
| `BatchAccountingSound` | Every batch satisfies `done <= total`; a `done` batch has `done == total` and zero unsettled member tasks. | Batch finishes early (firing premature full SSD-cache warmups via `on_batch_done`) and later reports `done > total`. | **PASS (guards #1106 fix D)** |
| `FailedVisibleWhileStaged` | A subprocess-lane failure that owes a `_drop_child_staging` runs the staging drop before its terminal write (#1759 mB order: evidence/ledger → staging drop → terminal write; the real code is best-effort — a failed drop only logs `drop staging failed` and never blocks the terminal state). | `failed` becomes visible to SSE/waiters before the staging dir is removed — the load-spike race behind the flaky stall test (#1756). | **PASS (guards #1759 mB reorder)** |

## The 5 findings TLC caught, and their fixes (all closed at `00d4d391`)

All five were discovered by TLC at sync commit `1525a2ce` and reproduced against the then-unmodified `backend/ipdb/_tasks.py` via `scripts/repro_findings.py`. Step 1 of #1106 fixed the code; each entry below states what the defect was, what the fixed code does now, and which invariant keeps it closed. `scripts/repro_findings.py` asserts the fixed behavior per finding (regression check, exit 1 on slip-back).

1. **Finding 1 — Ops round ran alongside an active download/rebuild (guarded by `SerialLaneExclusion`)**
   - Before: `cancel()` checked `task.state in TASK_STATES_WAITING` outside any lock and wrote `"cancelled"` even when a worker had already dequeued the task. `start_ops_round()` excuses tasks once their state is terminal, so a health round could start while `rebuild()` was still running on the same sources.
   - After (fix A): the dispatched-vs-waiting decision lives entirely inside `with self._queue_cv` (`cancel()`, `_tasks.py:734-772`). A dequeued (in `_dispatched`) or non-waiting task only gets its token cancelled — no state write, no settle; the worker's own checkpoints write the terminal `"cancelled"`. Since a dispatched task's state is now terminal only after its worker really finished, `start_ops_round()`'s "all dispatched tasks terminal" scan is sound.
2. **Finding 2 — Paused batch finishing left `_go` cleared forever (guarded by `NoWedgedWorkers`)**
   - Before: `pause()` cleared `_go`; if the batch then finished while paused, `_maybe_finish_batch()` marked it done and dropped `_active_batch` without re-opening `_go`. With no active batch there is no Resume action, and every later queued task waited on `_go` forever (until process restart).
   - After (fix C): `_maybe_finish_batch()` calls `self._go.set()` inside the same `_lock` section that closes the batch (`_tasks.py:686`), and notifies `_queue_cv` waiters outside the lock — a paused batch finishing re-opens dispatch.
3. **Finding 3 — `pause()` slipping between `resume()`'s state write and `_go.set()` (guarded by `PauseHonorsGo`)**
   - Before: `resume()` wrote `batch.state = "running"` under `_lock`, released it, then called `self._go.set()`. A `pause()` landing in that window wrote `"paused"` + cleared `_go`, and the stale `_go.set()` then re-opened dispatch while the batch showed paused.
   - After (fix C): the state write and `self._go.set()` share `_lock` in `resume()` (`_tasks.py:717-731`) — one atomic step, no window left to interleave.
4. **Finding 4 — Illegal transition out of `"cancelled"` (guarded by `NoIllegalStateTransitions`)**
   - Before: same race window as Finding 1 — `cancel()` stamped `"cancelled"` onto a task whose worker had already passed the pre-phase token check, and the worker's next `_set_state(task, "downloading"|"loading")` hit `cancelled -> downloading` / `cancelled -> loading`. In record mode the illegal counter climbed; in strict mode the worker thread died.
   - After (fixes A+B): a dispatched task's state is written only by its worker (fix A), and a download/rebuild exception with the token already set settles the task as `"cancelled"` itself (fix B, `_tasks.py:1517-1527` / `:1700-1710`) — no write from `"cancelled"` can happen.
5. **Finding 5 — Batch closed prematurely, later reported `done > total` (guarded by `BatchAccountingSound`)**
   - Before: `enqueue_batch()` pre-filled `total` and re-stamped it at the end of the populate loop by counting tasks still in `_tasks`, while `_enqueue_one` skipped the per-task increment during populate. A task cancelled/swept mid-populate made the re-stamp undercount, so the batch closed early (firing `on_batch_done` warmups) and later settles pushed `done` past `total`.
   - After (fix D): `total` starts at 0 and the only increment is `_enqueue_one`'s attach bump (`_tasks.py:461-462`), which fires for every task that joins the active batch — populate included; the end-of-loop re-stamp is deleted (`_tasks.py:592-601`, `:618-622`). Attach and settle each count once under `_lock`, so the ledger balances without recomputation.

## Workflow when you change covered code

1. **Check sync status first:**
   ```bash
   .pi/skills/verify-update-manager/scripts/check.sh --sync
   ```
   If any covered file shows `STALE`, the model does not yet reflect your working tree.
2. **Audit your diff against `spec/UpdateManager.tla`:**
   - Every action in `spec/UpdateManager.tla` has a header comment naming the exact Python function and line range it models.
   - If your change altered lock scope, step ordering, preconditions, state transitions, or counters in a covered function, update the matching TLA+ action so that every atomic step in TLA+ still matches one lock-held / indivisible step in Python. Do not weaken any invariant to make a failing check pass.
   - If your change only touched unmodeled code (logging, metrics, SSE payload formatting, error strings, raw file paths, subprocess wiring), confirm that none of the modeled actions changed semantics before moving the sync commit.
3. **Run the model check:**
   ```bash
   .pi/skills/verify-update-manager/scripts/check.sh --all
   ```
   Read any violation using `/statechart` (or `--trace NAME`).
4. **Distinguish a real bug from a modeling error:**
   - Walk each step of the counterexample trace against the real Python lines cited in `spec/UpdateManager.tla`.
   - Ask two questions for every transition in the trace:
     1. *Can this step actually interleave here?* Check which locks (`_lock`, `_queue_cv`, `src_lock`, `host_lock`) are held in Python at that exact line. If Python holds a lock that makes the interleaving impossible, the TLA+ model is too coarse — tighten the model to match the real lock and rerun.
     2. *Can the real code produce this state?* Write a tiny forcing test (like `scripts/repro_findings.py`) that pauses threads at the trace's exact lines. If it reproduces on real Python, it is a real bug — fix the product code, not the invariant.
5. **If your change intentionally fixes a defect the model caught:**
   - Update `spec/UpdateManager.tla` to reflect your fix in `backend/ipdb/_tasks.py`, keeping the atomicity rule (one lock-held Python step = one TLA+ action).
   - Run `check.sh --all` until every invariant passes again; prove the old model actually failed on the old code first (a temporary model mutation, like the four recorded in the #1106 step-2 work log) so you know the invariant has teeth.
   - Update the affected case in `scripts/repro_findings.py` to assert the fixed behavior, and update the status table and findings section in this `SKILL.md`. There is no known-fail list in `check.sh` anymore — after a fix, `check.sh --all` must exit `0`.
6. **Advance `spec/SYNC_COMMIT` last — and only after confirming fidelity:**
   - Never bump `spec/SYNC_COMMIT` before your code changes are committed and you have confirmed that `spec/UpdateManager.tla` accurately describes the covered functions at the new commit.
   - Update `spec/SYNC_COMMIT` with the new commit SHA and the blob hashes from:
     ```bash
     git rev-parse HEAD
     git hash-object backend/ipdb/_tasks.py backend/ipdb/_task_state.py backend/ipdb/_memory_valve.py
     ```
   - Verify `.pi/skills/verify-update-manager/scripts/check.sh --sync` prints `RESULT: IN SYNC`.

## Scope and limitations

**What is verified** (within `Sources={s1,s2}`, `Workers={w1,w2}`, `MaxTasks=2`, `MaxBatches=1`, `ValveCeiling=2`):

- Exhaustive interleavings of concurrent enqueue (single + batch), worker dequeue/throttle/execution/settle, cancel, pause/resume, and ops-round start/finish across the real lock boundaries (`_lock`, `_queue_cv`, `src_lock`).
- Exact transition-table enforcement from `_task_state.py` (record mode, including `NO_WRITE_FROM`).
- Every possible `MemoryValve` open/close sequence up to `ValveCeiling`.

**What is NOT covered by this model:**

- Larger bounds (`MaxTasks >= 3` or `MaxBatches >= 2` — state space exceeds 46M distinct states and does not finish within interactive budgets). A bug that requires 3 simultaneous tasks or 2 sequential batches is outside this bound.
- Liveness / fairness (e.g. starvation under an adversarial OS scheduler or a `MemoryValve` stuck at `target_capacity = 0`). TLC runs with `-deadlock` because bounded `MaxTasks` / `MaxBatches` naturally reach a quiet state where no new tasks can be spawned.
- `host_lock` sharing across distinct sources (`_host_lock`), subprocess rebuild workers (`_run_rebuild_subprocess`), the bodies inside `download()`/`rebuild()` themselves (only their start/finish outcomes are modeled, including the #1106 cancel-beats-exception guard in the `except Exception:` handlers), startup warmup (`_startup_warm`), and SSE event ordering (`_emit` / subscriber queues).
- Filesystem / LMDB atomicity inside individual source `rebuild()` implementations.
