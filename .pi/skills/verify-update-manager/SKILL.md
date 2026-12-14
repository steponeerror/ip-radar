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

- **Sync commit**: `1525a2ce8658136ce00116c9e0e0705ab78666c4` (recorded in `spec/SYNC_COMMIT` with the git blob SHA-1 of each covered file).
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

- `--all` (default, ~39 s): sync gate + all 8 invariants (5 individual failing checks + the 3 passing invariants together over the full state space).
- `--passing` (~30 s): sync gate + exhaustive check of the 3 passing invariants (`TypeOK`, `ValveCountMatchesWorkers`, `SingleSourceMutex`).
- `--quick` (~3 s): sync gate + the 5 known-failing invariants only (useful while fixing one of the open findings).
- `--invariant NAME`: check a single invariant and print its counterexample trace if violated.
- `--trace NAME`: print the full raw TLC trace for one invariant.
- `--sync`: compare the covered files in your working tree against `spec/SYNC_COMMIT` without running TLC.

Exit codes:

- `0`: all 8 invariants pass (every known finding has been fixed and verified).
- `2`: baseline reproduced — the 3 passing invariants still pass and only the 5 documented open findings fail.
- `1`: regression (`NEW-FAIL` on a passing invariant), an open finding stopped failing without updating `KNOWN_FAIL` (`NEW-PASS`), or a tool error.

### Reading results with `/statechart`

Read every TLC result with the pstack `/statechart` skill: when TLC reports an invariant violation, `/statechart` turns the counterexample into the shortest path in plain words; when a check passes, `/statechart` draws how the system moves between states. Refer to `/statechart` by name (if `/statechart` is not installed in the current environment, use `--trace NAME` and read the sequence of actions and changed variables directly, mapping each action name back to the line-numbered header comment in `spec/UpdateManager.tla`).

### Reproducing the 5 open findings on real code

```bash
backend/.venv/bin/python .pi/skills/verify-update-manager/scripts/repro_findings.py
```

Runs against unmodified `backend/ipdb/_tasks.py` in ~1 second (uses lightweight test doubles and thread-ordering hooks; touches no disk state or network). Exit 0 means all 5 findings still reproduce on the current code.

### Tooling requirements

- Java 21+: checked in `$JAVA_HOME`, `$PATH`, or `~/.local/opt/tla/jre21/bin/java`.
- `tla2tools.jar` v1.7.4 (TLC 2.19): checked in `$TLA2TOOLS_JAR` or `~/.local/opt/tla/tla2tools.jar` (SHA-256 verified by `check.sh`: `936a262061c914694dfd669a543be24573c45d5aa0ff20a8b96b23d01e050e88`).

If missing, install Java 21+ and download `tla2tools.jar` from `https://github.com/tlaplus/tlaplus/releases/download/v1.7.4/tla2tools.jar` into `~/.local/opt/tla/tla2tools.jar`.

## Verified properties and bounds

Model bounds in `spec/UpdateManager.cfg`:

- `Sources = {s1, s2}`, `Workers = {w1, w2}`, `MaxTasks = 2`, `MaxBatches = 1`, `ValveCeiling = 2`, with `SYMMETRY Sym` (`Permutations(Sources) \cup Permutations(Workers)`).
- Full state space at these bounds: 20,040,018 states generated, 3,075,753 distinct states, diameter 37, exhausted in ~30 seconds.

| Invariant | Plain-language promise | Harm if broken | Status at `1525a2ce` |
|---|---|---|---|
| `TypeOK` | Every scheduler variable stays in its valid domain and lock/worker bindings stay consistent. | Corrupted book-keeping or uncaught crashes in the scheduler. | **PASS** |
| `ValveCountMatchesWorkers` | `MemoryValve.active_rebuilds` equals the exact count of workers currently past `on_start()` and before `on_finish()`. | Memory valve drifts high (permanent throttling / starvation) or low (over-admitting rebuilds until OOM). | **PASS** |
| `SingleSourceMutex` | At most one worker is inside download/rebuild for the same source at any moment. | Concurrent writes to the same source's raw file or LMDB staging directory corrupt the dataset. | **PASS** |
| `SerialLaneExclusion` | An ops round (`_ops_active`) never overlaps with a worker actively downloading or rebuilding a source. | Ops health round reads half-swapped LMDB files or contends for memory/IO with an active rebuild. | **FAIL (Finding 1)** |
| `NoWedgedWorkers` | When no batch is active (`_active_batch` is `None`), worker dispatch is enabled (`_go.is_set()` is `True`). | All future single-source updates stay stuck in `queued` forever with no UI Resume button to recover. | **FAIL (Finding 2)** |
| `PauseHonorsGo` | While the active batch is `paused`, worker dispatch is disabled (`_go.is_set()` is `False`). | The admin UI shows the batch as paused while workers keep draining the queue. | **FAIL (Finding 3)** |
| `NoIllegalStateTransitions` | No transition triggers `enforce_task_transition` / `enforce_batch_transition` violation. | In strict mode (tests), worker thread crashes; in record mode (prod), `_illegal_count` climbs and state/work diverge. | **FAIL (Finding 4)** |
| `BatchAccountingSound` | Every batch satisfies `done <= total`; a `done` batch has `done == total` and zero unsettled member tasks. | Batch finishes early (firing premature full SSD-cache warmups via `on_batch_done`) and later reports `done > total`. | **FAIL (Finding 5)** |

## Open findings at sync commit `1525a2ce`

All five findings were discovered by TLC and reproduced against unmodified `backend/ipdb/_tasks.py` via `scripts/repro_findings.py`:

1. **Finding 1 — Ops round runs alongside an active download/rebuild (`SerialLaneExclusion`)**
   - `_tasks.py:715,734` (`cancel`) checks `task.state in TASK_STATES_WAITING` outside `_lock`, then writes `"cancelled"` even if a worker has already dequeued the task, acquired `src_lock`, and passed the pre-phase `token.is_cancelled()` check at `:1448`.
   - Under `_task_state._strict = False` (production default), the worker's `_set_state(task, "downloading")` (`:1462`) or `_set_state(task, "loading")` (`:1614`) is refused by `NO_WRITE_FROM` (`_task_state.py:178`), so the task's state remains `"cancelled"` while the worker proceeds into `download()` / `rebuild()`.
   - `start_ops_round` (`:794-800`) treats any task whose state is terminal (`"cancelled"`) as idle even while its ID is still in `_dispatched`, so it admits an ops round concurrently with the running rebuild.
   - Note: even if the worker is stopped before writing the phase state (or in strict mode when `cancel` lands between `:1448` and `:1459` on a rebuild-only task that hits `_set_state` or between `:1462` and download), the core race is that `cancel()` transitions a dequeued task to `"cancelled"` without holding `_lock` across the check-and-write and `start_ops_round()` excuses `_dispatched` tasks once their state is terminal.
2. **Finding 2 — Paused batch finishes and leaves `_go` cleared forever (`NoWedgedWorkers`)**
   - `pause()` (`:688-699`) clears `_go` (`_go.clear()`). A batch can finish while paused (either its last task settles, or `enqueue_batch` finishes populating 0 net tasks while paused).
   - `_maybe_finish_batch()` (`:648-685`) transitions the batch to `"done"` and sets `_active_batch = None`, without calling `_go.set()`.
   - Once `_active_batch` is `None`, `resume()` (`:701-709`) returns `False` immediately without setting `_go`, and the admin UI (`frontend/src/admin/BatchPanel.tsx:136-142`) hides the Resume button. Every subsequent queued task waits on `_go` forever until process restart.
3. **Finding 3 — `pause()` races with `resume()` and leaves `_go` set while batch is `"paused"` (`PauseHonorsGo`)**
   - `resume()` writes `batch.state = "running"` inside `_lock` (`:703-706`), releases `_lock`, and then calls `self._go.set()` outside `_lock` (`:707`).
   - If `pause()` acquires `_lock` in that window, `pause()` writes `"paused"` and calls `self._go.clear()`, and then the resuming thread executes `self._go.set()`, leaving `batch.state == "paused"` with `_go.is_set() == True`.
4. **Finding 4 — Illegal transition out of `"cancelled"` (`NoIllegalStateTransitions`)**
   - Same race window as Finding 1: `cancel()` takes the waiting-task branch outside `_lock`, writes `"cancelled"` after the worker passed `:1448`, and the worker then calls `_set_state(task, "downloading")` (`:1462`) or `_set_state(task, "loading")` (`:1614`), hitting `cancelled -> downloading` / `cancelled -> loading`.
   - In production (record mode), `illegal-state-transition` is logged and `_illegal_count` increments while the worker still runs `download()`/`rebuild()`; in strict mode (tests), the worker thread raises `ValueError` and dies inside `_run_task` (its `finally` still releases locks and valve).
5. **Finding 5 — Batch closes prematurely and later reaches `done > total` (`BatchAccountingSound`)**
   - `enqueue_batch()` creates tasks under `_lock` with `_populating_batch = True`, so `_enqueue_one` (`:462-464`) does not increment `batch.total` per task; instead `enqueue_batch` re-stamps `b.total` at the end of the loop by counting the tasks still in `_tasks` whose `batch_id == b.id` (`:620-621`), so a task evicted from `_tasks` before that point is no longer counted.
   - Worse, if a task in the batch is cancelled and settled *during* the populate loop — or if `cancel()` cancels a task before `enqueue_batch` computes `total`, or a single-source `enqueue_one` attaches a replacement task during/around populate (`:432-464`) — `batch.total` undercounts the live tasks carrying `task.batch_id == batch.id`:
     - Shortest TLC trace (9 states): `enqueue_batch` creates task 1 (`batch=1`); before `enqueue_batch` finalizes, `cancel(1)` marks task 1 `"cancelled"` (`_by_source` cleared or overwritten by `enqueue_one` creating task 2 attached to `batch=0` or `batch=1`, and task 1 gets evicted from `_tasks` when `enqueue_one` runs GC at `:444-449`); `enqueue_batch` counts surviving `t.id in _tasks` and sets `batch.total = 0`; then `cancel(1)` calls `_settle(1)` which increments `batch.done` to `1` → `done=1, total=0` (`done > total`).
     - Real-code repro also hits `done=2, total=1` when `enqueue_one` attaches a new task to the still-populating batch (`_populating_batch=True` skips `batch.total += 1` at `:462`), the first task settles to close the batch at `1/1`, and the second task later settles to `2/1`.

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
5. **If your change intentionally fixes one of the 5 open findings:**
   - Update `spec/UpdateManager.tla` to reflect your fix in `backend/ipdb/_tasks.py`.
   - Run `check.sh --all`; you should see `NEW-PASS` on the fixed invariant.
   - Move that invariant from `KNOWN_FAIL` into `PASSING_GROUP` inside `scripts/check.sh`, update the status table and findings section in this `SKILL.md`, and remove/update the corresponding case in `scripts/repro_findings.py`.
   - Confirm `check.sh --all` exits `2` (if other findings remain) or `0` (if all 5 are fixed).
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
- `host_lock` sharing across distinct sources (`_host_lock`), subprocess rebuild workers (`_run_rebuild_subprocess`), exception handlers inside `download()`/`rebuild()` (notably the asymmetric `except Exception:` at `_tasks.py:1490` / `:1664` which lacks a `task.state != "cancelled"` guard), startup warmup (`_startup_warm`), and SSE event ordering (`_emit` / subscriber queues).
- Filesystem / LMDB atomicity inside individual source `rebuild()` implementations.
