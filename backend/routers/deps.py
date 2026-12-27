"""本仓 HTTP 层共享的依赖,从 backend/main.py 原样搬来(架构评审卡 6);被 main.py 和 routers/ 下各 router 文件共用。"""
from fastapi import Depends, HTTPException, Request
from ipdb._errors import ApiError, ErrorCode
from ipdb._api_models import ErrorEnvelope
from ipdb import manager, _coldstart
from ipdb import _registry as _ipdb_registry
from ipdb import _auth as _ipdb_auth
from ipdb import _apikeys as _ipdb_apikeys
import os
import time

# #1740(facts-1740 读数,2026-12-21):近 6 天观测合法最大体 4.96MB
# (/api/query/stream max,p99 482KB),16MiB 盖住全部观测合法流量留 3 倍
# 余量,50→16 收紧 OOM 面(2026-12-21 所有者裁 16MiB)。状态码保持
# 既有 400 bad_request 口径 → #1769 换 413 payload_too_large(文案不变,
# 信封同形;客户端/网关对 413 处理无差异,待人裁项随 PR)。
MAX_UPLOAD_BYTES = 16 * 1024 * 1024  # 16MB


# OpenAPI 错误信封声明(实际响应体由全局 exception handler 统一产出)。
# 按路由真实可达的状态码子集声明,不做全码大杂烩。
_ERRS_422_500 = {
    "422": {"model": ErrorEnvelope, "description": "request validation failed"},
    "500": {"model": ErrorEnvelope, "description": "internal server error"},
}
_ERRS_READY = {**_ERRS_422_500,
               "503": {"model": ErrorEnvelope, "description": "database warming up"}}
_ERRS_SOURCE = {**_ERRS_422_500,
                "404": {"model": ErrorEnvelope, "description": "unknown source"}}


# ── admin 门依赖(spec 2026-09-21 §6;路由 mount 与管理端点锁共用)──
# admin 未配置 → 503 admin_disabled(fail-closed)。依赖顺序约定:
# require_admin_configured → current_superuser → 路由自己的 require_ready,
# 即 503 优先于 401/403,认证优先于 warming 503(plan Global Constraint)。
def require_admin_configured():
    if not _ipdb_auth.admin_configured():
        raise ApiError(
            ErrorCode.admin_disabled,
            "admin not configured: set IP_RADAR_ADMIN_PASSWORD and restart")
    return None


# Task 3:管理端点(含 /api/events SSE)全部要求超管 cookie。
_ADMIN_DEPS = [Depends(require_admin_configured),
               Depends(_ipdb_auth.current_superuser)]


# ── #294 冷启动门:状态机住 ipdb._coldstart,main 只留接线 ──
# 门的历史形态 = main.py 模块级全局变量(_BUILD_DEADLINE/_coverage_episode
# + _coverage_building/_db_ready,规则与裁决记录见 ipdb/_coldstart.py)。
# 状态驱动按构造覆盖全部入队门(cold-start thread、banner Retry via
# /api/update-db、single-source update、registry PATCH-enable、scheduler
# refresh)——deadline 只界窗不逐门设臂,免逐门显式臂窗的论证靠这份枚举
# (论证与裁决记录见 ipdb/_coldstart.py)。
# 探针全部调用点解析:db_loaded/enabled_sources 经 lambda 走 registry 模块
# 属性(单点 patch 同时到达本门与 lookup() 内部检查);tasks_active 接
# manager 活跃口径(queued/downloading/loading/throttled + paused 批保活
# 语义照旧)。require_ready 与 db-status 的 warming_up 共用同一扇门实例
# 的单一真相。
def _compute_window_sec() -> float:
    """窗口秒 = 内存分档策略(env 覆盖,住 _coldstart);psutil 惰性导入。"""
    import psutil
    return _coldstart._cold_start_timeout(
        psutil.virtual_memory().total / 1e9)


_cold_gate = _coldstart.ColdStartGate(
    now=time.time,
    tasks_active=manager.has_active_offline_tasks,
    db_loaded=lambda: _ipdb_registry.db_loaded(),
    enabled_sources=lambda: _ipdb_registry.enabled_sources(),
    compute_window_sec=_compute_window_sec)


def require_ready():
    """Gate query endpoints during DB construction. Zero enabled sources is
    reported honestly via a machine-readable header (that state is not
    "warming"); otherwise delegates to the gate so this gate and db-status's
    warming_up field share a single source of truth for "is the DB
    queryable" — both read _cold_gate.blocking_reason().

    The gate's db_loaded/enabled_sources probes resolve the registry module
    attributes at call time (not names bound at import) so a single patched
    reference reaches both this gate and lookup()'s internal check
    identically."""
    reason = _cold_gate.blocking_reason()
    if reason is _coldstart.REASON_NO_SOURCES:
        raise HTTPException(
            503, detail="no data sources enabled",
            headers={"X-IPRadar-Reason": _coldstart.REASON_NO_SOURCES})
    if reason is _coldstart.REASON_WARMING:
        raise HTTPException(
            503, detail="database is warming up",
            headers={"X-IPRadar-Reason": _coldstart.REASON_WARMING})


def public_demo_enabled() -> bool:
    return os.environ.get("IP_RADAR_PUBLIC_DEMO") == "1"


def _demo_admin_ips() -> set[str]:
    # 直连 peer 白名单：仅适用于应用端口直接暴露的部署。反代后 peer 恒为代理 IP，
    # 而 X-Forwarded-For 客户端可伪造且 CF/Caddy 链会透传（实测可穿透），勿恢复 XFF 匹配。
    return {s.strip() for s in
            os.environ.get("IP_RADAR_DEMO_ADMIN_IPS", "").split(",") if s.strip()}


def _is_demo_admin(request) -> bool:
    # 维护者旁路:直连 peer 命中,或(显式声明信任反代后)首跳 XFF 命中。
    # XFF 信任必须配套网关保证(见部署文档:Caddy 剥非 CF 直连的 Cf-Connecting-Ip
    # 并 header_up 覆写;否则客户端可伪造)。默认不信任任何头。
    ips = _demo_admin_ips()
    if not ips:
        return False
    if request.client and request.client.host in ips:
        return True
    if os.environ.get("IP_RADAR_DEMO_TRUST_XFF") == "1":
        first = request.headers.get("x-forwarded-for", "").split(",")[0].strip()
        if first in ips:
            return True
    return False


def _carries_admin_credentials(request) -> bool:
    # 三层鉴权(PR #63)后:带管理员 cookie 或 Authorization 头的请求交由路由
    # 依赖层做真校验(superuser / api_key_dep)。守卫只对匿名访客维持
    # "接口不存在"的展示形态;伪凭据在依赖层得到 401/403,不存在绕过。
    # 完整豁免链 = _is_demo_admin(ADMIN_IPS 直连 peer,可选 TRUST_XFF)+
    # 本函数 + preflight 形状的 OPTIONS(见 main.py 的 public_demo_guard)。
    if request.cookies.get(_ipdb_auth._ADMIN_COOKIE):
        return True
    return bool(request.headers.get("authorization"))


# Task 6:查询端点鉴权依赖(Q1-B:GET lookup/stix 与 batch 同规,无 GET 匿名
# 分支)。顺序即语义:api_key_dep(401 跨源无 key / 403 吊销 / 503-admin)
# 优先于 require_ready 的 warming 503 —— 与 _ADMIN_DEPS 同原则(认认证先于门)。
_QUERY_AUTH_DEPS = [Depends(_ipdb_apikeys.api_key_dep), Depends(require_ready)]


# ── Task 5(key-source-sets):查询端点 scope 口径 ──
def _scope_fset(request: Request) -> frozenset[str]:
    """查询端点硬口径:api_scope(list|None)→ allowed_sources
    (None=全部公开源语义,私源必须显式点名)。"""
    return _ipdb_registry.resolve_allowed(
        getattr(request.state, "api_scope", None))


def _offline_enabled_names():
    """Names of enabled offline sources (candidates for batch update)."""
    from ipdb._registry import enabled_sources
    return [s.name for s in enabled_sources()]


