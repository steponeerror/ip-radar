"""SSE + snapshot endpoints.

`/api/tasks` is tested via TestClient (simple JSON response).

`/api/events` is tested by calling the endpoint function directly and
iterating its body generator. We can't use ``TestClient.stream()`` here because
httpx 0.28's ``ASGITransport.handle_async_request`` runs the entire ASGI app to
completion before returning the response — an infinite SSE generator therefore
deadlocks the transport. Calling the endpoint directly still exercises the real
StreamingResponse attributes (media_type, headers) and the real body generator
(initial snapshot event, unsubscribe on close).
"""
import asyncio
import json
import threading
import time
from contextlib import contextmanager
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from tests._wait import wait_until


@pytest.fixture(autouse=True)
def _pin_data_dir(tmp_path, monkeypatch):
    """#606 十写者显式化(取证 data_writes.md):本文件多条用例跑真
    lifespan(_client 只打桩 _startup;init_auth_db 之外 _recover_ops_rounds
    /_ensure_refresh_scheduler 照跑),ops 树/状态文件落点跟
    IP_RADAR_DATA_DIR —— 显式钉 tmp,不依赖 conftest 兜底与 ambient。"""
    monkeypatch.setenv("IP_RADAR_DATA_DIR", str(tmp_path / "data"))


@pytest.fixture(autouse=True)
def _reset_manager():
    """Reset the shared UpdateManager before each test so tests are isolated.

    The manager is a process-wide singleton wired into ``ipdb`` at import time;
    without this reset, tasks/batches queued by one test leak into the next.
    ``test_update_db_enqueues_returns_batch_id`` used to leak a real
    ``_active_batch`` into ``test_pause_resume_cancel_are_noop_without_batch``;
    it now stubs ``manager.enqueue_batch``, so no side effects leak — the reset
    remains to isolate tests that enqueue real in-process batches (e2e below).
    """
    import main
    m = main.manager
    with m._lock:
        m._tasks.clear()
        m._by_source.clear()
        m._batches.clear()
        m._active_batch = None
    yield


@contextmanager
def _client(admin=False):
    """TestClient with ``_startup`` patched out (no cold-start downloads).

    admin=True 时(Task 3 起管理端点要超管;调用方必须同时请求 auth_env
    fixture 钉 env,否则登录会 fail-closed 503 而炸):https base_url 让
    Secure cookie 可回发;lifespan(startup.py)用 auth_env 钉的 tmp
    auth db init+bootstrap,进入 with 后登录超管。"""
    import main
    import startup
    with patch.object(startup, "_startup"):
        with TestClient(main.app, base_url="https://testserver") as c:
            if admin:
                r = c.post("/api/auth/jwt/login",
                           data={"username": "admin@ipradar.local",
                                 "password": "s3cret-pass-123"})
                assert r.status_code == 204
            yield c


def test_tasks_snapshot_shape(auth_env):
    """GET /api/tasks returns {tasks: [...], batch: ...}(超管)。"""
    with _client(admin=True) as c:
        r = c.get("/api/tasks")
    assert r.status_code == 200
    data = r.json()
    assert "tasks" in data and "batch" in data
    assert isinstance(data["tasks"], list)


def test_events_streams_sse():
    """GET /api/events returns a StreamingResponse with SSE headers whose
    body generator yields an initial snapshot ``data:`` line on connect."""
    import main
    import routers.service as service_router

    async def _probe():
        sr = await service_router.events()
        # StreamingResponse attributes (becomes HTTP status/headers)
        assert sr.media_type == "text/event-stream"
        assert sr.headers.get("x-accel-buffering") == "no"
        assert sr.headers.get("cache-control") == "no-cache"
        # The initial snapshot event must arrive on connect (reconnect resync)
        first = None
        async for chunk in sr.body_iterator:
            first = chunk.decode() if isinstance(chunk, (bytes, bytearray)) else chunk
            break
        await sr.body_iterator.aclose()
        return first

    first = asyncio.run(_probe())
    assert first is not None, "body generator yielded nothing"
    assert first.startswith("data:"), f"expected SSE data: line, got {first!r}"
    # Validate the snapshot event payload shape
    payload = json.loads(first[len("data:"):].strip())
    assert payload["type"] == "snapshot"
    assert "tasks" in payload["data"] and "batch" in payload["data"]


# ── Task 10: enqueue / control endpoints ──


def test_update_db_enqueues_returns_batch_id(monkeypatch, auth_env):
    """POST /api/update-db enqueues a batch and returns its id."""
    import main
    # 打桩:避免真网络批更新与真实 data 目录写(CI 竞态根因,2026-09-27)
    monkeypatch.setattr(main.manager, "enqueue_batch",
                        lambda names: "test-batch-1")
    with _client(admin=True) as c:
        r = c.post("/api/update-db")
    assert r.status_code == 200
    assert "batch_id" in r.json()
    assert r.json()["batch_id"] == "test-batch-1"


def test_update_source_unknown_404(auth_env):
    """POST /api/sources/{name}/update returns 404 for unknown sources."""
    with _client(admin=True) as c:
        r = c.post("/api/sources/nope/update")
    assert r.status_code == 404


def test_pause_resume_cancel_are_noop_without_batch(auth_env):
    """pause/resume/cancel return 200 {ok: true} even with no active batch."""
    with _client(admin=True) as c:
        assert c.post("/api/update-db/pause").status_code == 200
        assert c.post("/api/update-db/resume").status_code == 200
        assert c.post("/api/update-db/cancel").status_code == 200


class _SlowSrc:
    """源形状的最小假对象(同 test_tasks_concurrency._Src 契约):
    download 慢,让任务真进 in-flight。"""

    name = "slowsrc"
    download_host = "h"

    def __init__(self):
        self.download_calls = 0
        self.release = threading.Event()

    def download(self, token=None):
        # 用 Event 钉住在飞窗口(同 test_ssd_cache_warm._BlockedSource):
        # 客户端准备(lifespan、登录)超过固定 sleep 时任务已出 in-flight,
        # cancel 无事可做,终态变 done 假红(P2-1 review-2019-r2)。
        self.download_calls += 1
        self.release.wait(10)

    def rebuild(self):
        pass


def test_cancel_without_active_batch_cancels_inflight_single_source_task(
        tmp_path, auth_env):
    """#2014 评审 P1-1:无活跃批时 POST /api/update-db/cancel 仍调
    manager.cancel_batch()(batchless abort 分支),在飞的单源任务被真
    取消——前端 Abort 对单源更新是真实按钮,不是摆设。路由读的是 main
    模块级 manager 名字,换本地 manager 不摸私名(patch 基线只许降,#557)。"""
    import main
    from ipdb._tasks import UpdateManager
    src = _SlowSrc()
    local = UpdateManager(resolve_source=lambda n: src,
                          lock_for=lambda n: threading.Lock(),
                          concurrency=1, cost_path=tmp_path / "none.json")
    with patch.object(main, "manager", local):
        task = local.enqueue_one("slowsrc")
        task_id = task.id
        assert local.wait_for_state(task_id, ("downloading",)) == "downloading", \
            "task must reach in-flight before cancel"
        try:
            # 先让任务进 downloading、再开客户端(P2-1:客户端准备耗时
            # 不再挤占在飞窗口,download 卡在 release 上等取消)。
            with _client(admin=True) as c:
                assert c.post("/api/update-db/cancel").json() == {"ok": True}
        finally:
            # 取消是协作式的:worker 在 download 返回后才查 token,先把
            # download 放出来,再等终态(同 _BlockedSource 的 finally 口径)。
            src.release.set()
        assert local.wait_for_state(task_id,
                                    {"cancelled", "failed", "done"}) \
            in {"cancelled", "failed", "done"}, \
            "cancel must terminate the in-flight task"
    assert local.task_state(task_id) == "cancelled", \
        "batchless task must be cancelled, not run to completion"


def test_update_source_known_returns_task_id(monkeypatch, auth_env):
    """POST /api/sources/{name}/update on a known offline source returns a task id."""
    import main
    from ipdb import _registry
    # Pick any enabled offline source known to the registry.
    offline = main._offline_enabled_names()
    if not offline:
        pytest.skip("no enabled offline sources in this environment")
    name = offline[0]
    # #606 十写者显式化:真源真下载会用源对象自带的真路径写
    # <backend>/data(本断言只验「返回 task id」);照同文件 e2e 的
    # network-independent 口径把这条源的 download/rebuild 打成 no-op。
    src = _registry.find_source(name)
    monkeypatch.setattr(src, "download", lambda token=None: None)
    monkeypatch.setattr(src, "rebuild", lambda: 0)
    # 只 stub rebuild 不够(#678 B2):重建入口是 _strkeys.rebuild_with_keys,
    # 先 stage_keys → harvest_keys 收集键库;数据目录里有原始文件的带键源
    # (threatfox / tweetfeed / urlhaus)会把真键库写进配置的数据目录
    # (2026-12-08 测试隔离回归,终审修批第 6 条)。
    monkeypatch.setattr(src, "harvest_keys", lambda: iter(()))
    with _client(admin=True) as c:
        r = c.post(f"/api/sources/{name}/update")
    assert r.status_code == 200
    assert "task_id" in r.json()
    # #1260:download/rebuild 的 no-op 桩挂在 monkeypatch 上,比 autouse
    # 在飞守卫(no_inflight_leaks)先卸载——卸桩后 daemon worker 会走真
    # 下载真重建。所以必须在断言之后、用例结束之前,趁桩还生效把任务
    # cancel 并轮询到终态(照 test_inflight_leak_canary._wait_terminal
    # 的收口口径),然后让守卫自己盯这条用例(不再打 allow_in_flight)。
    from ipdb._tasks import TASK_STATES_IN_FLIGHT
    tid = r.json()["task_id"]
    _registry.manager.cancel(tid)
    deadline = time.monotonic() + 10.0
    while True:
        state = _registry.manager.task_state(tid)
        if state is not None and state not in TASK_STATES_IN_FLIGHT:
            break
        assert time.monotonic() < deadline, f"task {tid} 10s 未收口"
        time.sleep(0.05)
    # 还在队列里被 cancel → cancelled;cancel 前 worker 已跑完 no-op 桩 → done。
    assert state in {"cancelled", "done"}, f"task {tid} 终态意外: {state}"


def test_cancel_unknown_task_is_noop(auth_env):
    """POST /api/tasks/{task_id}/cancel returns 200 {ok: true} for unknown id."""
    with _client(admin=True) as c:
        r = c.post("/api/tasks/doesnotexist/cancel")
    assert r.status_code == 200
    assert r.json() == {"ok": True}


# ── Task 15: end-to-end integration smoke ──


def test_batch_flows_through_manager_and_snapshot(monkeypatch, auth_env):
    """Network-independent end-to-end smoke: POST /api/update-db → manager
    workers → SSE event bus → /api/tasks snapshot.

    Every offline source's download+load is monkeypatched to a no-op so the
    batch completes deterministically without touching the network (the source
    implementations have their own unit tests; this proves the WIRING).

    Asserts the full plumbing chain:
      1. POST /api/update-db returns {batch_id}.
      2. Polling GET /api/tasks shows the batch reaching state==done with
         done==total (internally consistent snapshot).
      3. All task states are terminal.
      4. An SSE subscriber (subscribed directly to the manager's event bus)
         receives the terminal ``done`` event. We can't use
         TestClient.stream("/api/events") because httpx 0.28's ASGI transport
         deadlocks on infinite SSE generators (T9 limitation, documented in the
         module docstring above); subscribing directly exercises the same
         ``_emit → call_soon_threadsafe → subscriber queue`` path.
    """
    import main
    from ipdb._registry import sources as _sources_read   # #556 9b:私名已撤

    # Stub every offline source: download = no-op, rebuild = return 0.
    # Instance-attribute assignment shadows the class method; the manager calls
    # source.download(token=...) / source.rebuild() without self.
    # 只 stub rebuild 不够(#678 B2):重建入口是 _strkeys.rebuild_with_keys,
    # 先 stage_keys → harvest_keys 收集键库(先于 IP 重建);数据目录里有
    # 原始文件的带键源(threatfox / tweetfeed / urlhaus)会把真键库
    # (约 220 MB)写进配置的数据目录——2026-12-08 测试隔离回归
    # (终审修批第 6 条),harvest_keys 也一并 stub 掉。
    offline = list(_sources_read())
    assert offline, "no offline sources discovered — registry misconfigured"
    for s in offline:
        monkeypatch.setattr(s, "download", lambda token=None: None)
        monkeypatch.setattr(s, "rebuild", lambda: 0)
        monkeypatch.setattr(s, "harvest_keys", lambda: iter(()))

    # /api/update-db now enqueues ALL enabled offline sources (the MemoryValve
    # gates rebuild concurrency, so a full batch no longer risks OOM). Patch
    # _offline_enabled_names so the batch is deterministic regardless of which
    # sources happen to be enabled in the test environment.
    monkeypatch.setattr(main, "_offline_enabled_names", lambda: [s.name for s in offline])

    mgr = main.manager
    # This smoke test verifies wiring (endpoint → manager → workers → snapshot),
    # NOT the valve. Stub can_run to admit everything so the batch completes
    # deterministically.
    if mgr._valve is not None:
        monkeypatch.setattr(mgr._valve, "can_run", lambda: True)
    sub_loop = asyncio.new_event_loop()
    q = mgr.subscribe(sub_loop)
    received: list[dict] = []
    try:
        with _client(admin=True) as c:
            before = c.get("/api/tasks").json()
            assert before["batch"] is None, "stale batch leaked past _reset_manager"

            r = c.post("/api/update-db")
            assert r.status_code == 200
            bid = r.json()["batch_id"]

            # Poll until every task has settled. A terminal batch releases the
            # active slot, so snapshot stops reporting it; completion is confirmed
            # via tasks reaching terminal plus the SSE `done` event (asserted below).
            terminal = {"done", "failed", "cancelled"}
            # Real-network e2e: dbip_city's ~83MB monthly dump needs >10s on a
            # slow pipe — the poll must absorb the slowest real download.
            deadline = time.monotonic() + 150
            snap = before
            while time.monotonic() < deadline:
                snap = c.get("/api/tasks").json()
                states = {t["state"] for t in snap["tasks"]}
                if states and states <= terminal and snap["batch"] is None:
                    # all settled AND the batch slot released: the last task's
                    # state turns terminal first, the batch is released right
                    # after in on_task_terminal — a snapshot taken in between
                    # shows terminal tasks with a still-running batch
                    # (CI 2026-11-29 run 46239053608: {'done': 70, 'state':
                    # 'running', 'total': 71}). Waiting for both keeps the
                    # `snap["batch"] is None` assertion below race-free.
                    # Then let the `done` event land on the bus before draining.
                    time.sleep(0.05)
                    break
                time.sleep(0.02)

        # --- snapshot consistency ---
        # snapshot must NOT report the now-terminal batch as active
        assert snap["batch"] is None
        assert snap["tasks"], "no tasks observed for the batch"
        task_states = {t["state"] for t in snap["tasks"]}
        assert task_states <= terminal, f"non-terminal tasks remain: {task_states}"

        # --- SSE event bus delivery ---
        # Pump the subscriber loop until the terminal `done` event has landed
        # (the _deliver calls from worker threads run via call_soon_threadsafe;
        # 卡 4 U7:等条件替代固定 sleep —— 事件不来就在时限处红)。
        def _pump_until_done():
            sub_loop.run_until_complete(asyncio.sleep(0))
            while not q.empty():
                try:
                    received.append(q.get_nowait())
                except asyncio.QueueEmpty:
                    break
            return any(e.get("type") == "done" for e in received)

        wait_until(_pump_until_done, timeout=5.0,
                   msg="SSE bus never enqueued the terminal done event")
    finally:
        mgr.unsubscribe(q)
        sub_loop.close()

    evt_types = {e.get("type") for e in received}
    assert "done" in evt_types, \
        f"SSE bus never delivered a terminal `done` event; got types={evt_types}"
    assert "task" in evt_types or "batch" in evt_types, \
        f"SSE bus delivered no task/batch progress events; got types={evt_types}"

    # The terminal `done` event carries the finished batch (snapshot no longer
    # does); assert it is internally consistent (the property previously checked
    # on the snapshot).
    done_batch = next(e["batch"] for e in received if e.get("type") == "done")
    assert done_batch["id"] == bid
    assert done_batch["state"] == "done"
    assert done_batch["done"] == done_batch["total"]
    assert done_batch["total"] >= 1
