"""任务与更新服务端点(任务快照、/api/events、/api/version、应用内更新 /api/update 与 /api/update/status)。从 backend/main.py 原样搬来(架构评审卡 6);路径、依赖、响应声明都不变。"""
import asyncio
import json
import os

from fastapi import APIRouter, HTTPException, Header, Request
from fastapi.responses import JSONResponse, StreamingResponse

from ipdb import manager
from ipdb import _ratelimit as _ipdb_ratelimit  # noqa: F401  (Task 7 限流;装饰器用在下面的 api_version 上)
from ipdb import _update as _ipdb_update
from ipdb import _version as _ipdb_version
from ipdb._api_models import (
    AckOut,
    ErrorEnvelope,
    TasksSnapshotOut,
    UpdateAcceptedOut,
    UpdateStateOut,
    VersionOut,
)

from .deps import (
    _ADMIN_DEPS, _ERRS_422_500, public_demo_enabled, _is_demo_admin,
    _carries_admin_credentials,
)

router = APIRouter()


@router.post("/api/tasks/{task_id}/cancel", response_model=AckOut,
           dependencies=[*_ADMIN_DEPS],
           responses=_ERRS_422_500)
async def cancel_task_route(task_id: str):
    manager.cancel(task_id)
    return {"ok": True}


@router.get("/api/tasks", response_model=TasksSnapshotOut,
          dependencies=[*_ADMIN_DEPS],
          responses=_ERRS_422_500)
async def tasks_snapshot():
    """Point-in-time snapshot of in-flight tasks + active batch."""
    return manager.snapshot()


# SSE 空闲心跳周期(秒)。Cloudflare 对空闲连接约 100 秒起掐、线上实测约 130 秒
# 一断(票 #1376),EventSource 断线重连后重拉快照,Caddy 日志稳定出 warn。
# 15 秒留足余量,每条空闲连接 15 秒才写 8 个字节。
SSE_HEARTBEAT_SECONDS = 15.0


@router.get("/api/events",
          dependencies=[*_ADMIN_DEPS],
          summary="SSE task/batch event stream",
          description="Server-Sent Events: `data: <json>` per event. First "
          "event is {type:'snapshot', data:{tasks,batch}}; then task/batch "
          "lifecycle events ({type:'task'|'batch', ...}). task events in the "
          "failed state carry a machine-readable error_code (e.g. \"download\", "
          "\"rebuild\", \"source_not_found\"). No response_model — "
          "event payloads are documented here, not as a JSON schema.")
async def events():
    """SSE stream of task/batch events. Yields an initial snapshot event on
    connect so reconnects resync, then one `data: <json>` line per event.
    When no event arrives within SSE_HEARTBEAT_SECONDS, yields an SSE comment
    line (`: ping`) to keep idle connections alive through proxies (#1376)."""
    loop = asyncio.get_running_loop()
    q = manager.subscribe(loop)

    async def gen():
        try:
            yield f"data: {json.dumps({'type': 'snapshot', 'data': manager.snapshot()})}\n\n"
            while True:
                try:
                    evt = await asyncio.wait_for(q.get(), timeout=SSE_HEARTBEAT_SECONDS)
                    # 超时取消不丢事件:wait_for 取消的是 q.get() 这个 future,
                    # asyncio.Queue.get 被取消时在CancelledError 处理里把自己
                    # 从等待者集合摘掉,事件不会射入已取消的 getter——它留在
                    # 队列里,下一轮循环立即取到(出处 CPython Lib/asyncio/queues.py)。
                except asyncio.TimeoutError:
                    yield ": ping\n\n"
                    continue
                yield f"data: {json.dumps(evt)}\n\n"
        finally:
            manager.unsubscribe(q)

    return StreamingResponse(
        gen(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


# ── In-app update endpoints (spec: 2026-08-23-in-app-update-design.md) ──

_UPDATE_BG_TASKS: set = set()  # 持引用防 create_task 被 GC 中途回收


def _spawn_update() -> None:
    """触发即忘:更新成功时本进程会被 compose recreate 杀死(F2 对账收尾)。"""
    task = asyncio.create_task(asyncio.to_thread(_ipdb_update.run_update))
    _UPDATE_BG_TASKS.add(task)
    task.add_done_callback(_UPDATE_BG_TASKS.discard)


@router.get("/api/version", response_model=VersionOut,
          responses=_ERRS_422_500)
@_ipdb_ratelimit.version_refresh_limit()
async def api_version(request: Request, refresh: bool = False):
    # #1615(#744 探索 45 摩擦点 2):refresh 只对带管理凭据的请求生效
    # (口径同 _carries_admin_credentials + _is_demo_admin 旁路);匿名
    # 请求忽略 refresh 走 1h TTL 缓存,堵「匿名 force 绕缓存驱动无上限
    # 出站拉 GitHub release」的放大面。限流桶只计带 refresh 的请求
    # (见 _ratelimit.version_refresh_limit),按 IP 6/min,装饰器必须
    # 在路由装饰器之下(main.py Task 7 注:实证见 task-7-report)。
    force = refresh and (_carries_admin_credentials(request)
                         or _is_demo_admin(request))
    latest = await _ipdb_version.fetch_latest(force=force)
    tag = latest["tag"] if latest else None
    demo = public_demo_enabled() and not _is_demo_admin(request)
    return {
        "current": _ipdb_version.VERSION,
        "latest": tag,
        "update_available": _ipdb_version.update_available(_ipdb_version.VERSION, tag),
        "summary": latest["summary"] if latest else None,
        "release_url": latest["url"] if latest else "https://github.com/steponeerror/ip-radar/releases/latest",
        "self_update_enabled": _ipdb_update.self_update_enabled(),
        "public_demo": demo,
    }


@router.post("/api/update", status_code=202, response_model=UpdateAcceptedOut,
           responses={"403": {"model": ErrorEnvelope,
                             "description": "token missing/invalid or disabled"},
                     "409": {"model": ErrorEnvelope,
                             "description": "update already in progress"},
                     **_ERRS_422_500})
async def api_update(authorization: str = Header(default="")):
    import hmac
    token = os.environ.get("IP_RADAR_UPDATE_TOKEN", "")
    if not token or not authorization.startswith("Bearer ") or \
       not hmac.compare_digest(authorization[7:].encode(), token.encode()):
        raise HTTPException(403, detail="update token missing or invalid")
    if not _ipdb_update.self_update_enabled():
        raise HTTPException(403, detail="self-update not enabled")
    if _ipdb_update.state()["state"] == "updating":
        raise HTTPException(409, detail="update already in progress")
    _ipdb_update.mark_updating()
    _spawn_update()
    return JSONResponse(status_code=202, content={"status": "accepted"})


@router.get("/api/update/status", response_model=UpdateStateOut,
          dependencies=[*_ADMIN_DEPS],
          responses={"401": {"model": ErrorEnvelope,
                             "description": "not authenticated"},
                     "403": {"model": ErrorEnvelope,
                             "description": "authenticated but not superuser"},
                     **_ERRS_422_500})
async def api_update_status():
    return _ipdb_update.state()
