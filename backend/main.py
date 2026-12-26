import asyncio
import csv
import dataclasses
import io
import ipaddress
import json
import logging
from typing import Literal
import math
from contextlib import asynccontextmanager

from fastapi import FastAPI, UploadFile, File, HTTPException, Depends, Header, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, StreamingResponse
from fastapi.routing import iter_route_contexts
from fastapi.staticfiles import StaticFiles
from starlette.exceptions import HTTPException as StarletteHTTPException
from pydantic import BaseModel
import jiter

import os
import sys
import threading
import time

# Release runs `uvicorn app.main:app` from the package root, so this file's
# directory (holding the sibling `ipdb/` package) isn't on sys.path. Dev runs
# `main:app` from backend/, where cwd already covers it. Insert the dir so
# `from ipdb import ...` resolves in both layouts.
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from ipdb import (
    load_db, get_status,
    list_sources, set_source_enabled,
    manager, stale_source_names,
)
from ipdb import _batch_pool
from ipdb import _background   # 卡 4:关停时 stop_all_and_wait(#2055 / ADR 0032)
from ipdb import _coldstart
from ipdb import _stream
from ipdb import _warm as _ipdb_warm  # lifespan 起/停保温线程(#620)
from ipdb import _dns_obs as _ipdb_dns_obs     # #1048 D2:折索引线程 dns-index
from ipdb import _dns_round as _ipdb_dns_round  # #1048 D2:探活线程 dns-probe
from ipdb._cidr import expand_inputs
from ipdb import _registry as _ipdb_registry
from ipdb import _hashretention as _ipdb_hashretention
from ipdb import _purge_removed_source as _ipdb_purge   # #1799:已移除源清盘入口
from ipdb import _keys as _ipdb_keys   # #678 B3:单键识别
from ipdb import _related as _ipdb_related  # #1054 R2:统一关系查询层
from ipdb import _psl as _ipdb_psl     # #678 B3:公共后缀表预热(B1 评审 E)
from ipdb import _revindex as _ipdb_revindex   # #1032:反查读侧入口名归类判定
from ipdb._sources import _lmdb as _ipdb_src_lmdb   # #909 读者句柄关闭口(lifespan shutdown 调)
from ipdb import _auth as _ipdb_auth
from ipdb import _apikeys as _ipdb_apikeys  # noqa: F401  (ApiKeyMeta 注册进 Base.metadata,lifespan init_auth_db 建表)
from ipdb import _ratelimit as _ipdb_ratelimit  # noqa: F401  (Task 7 限流;装饰器引用见各查询端点)
from ipdb import _tokens as _ipdb_tokens
from ipdb import _alert_channels as _ipdb_alert_channels   # 通知渠道读写口(#741)
from ipdb import _lark as _ipdb_lark   # Lark 协议 adapter(#741 渠道测试卡片腿)
from ipdb import _ops_rounds as _ipdb_ops_rounds
from ipdb import _ops_read as _ipdb_ops_read
from ipdb import _ops_config as _ipdb_ops_config
from ipdb import _alerts as _ipdb_alerts   # lark_events 幂等读/写(#741 回调)
from ipdb import _ops_review as _ipdb_ops_review
from ipdb import _ops_store as _ipdb_ops_store
from ipdb import _ops_items as _ipdb_ops_items
from ipdb import _ops_autoclose as _ipdb_ops_autoclose   # #1218 自动关编排
from slowapi.errors import RateLimitExceeded
from ipdb import _update as _ipdb_update
from ipdb import _paths as _ipdb_paths
from ipdb import _version as _ipdb_version
from ipdb._eval_manager import EvalManager, EvalBusyError
from ipdb._eval_reader import read_model, read_overview, read_source
from ipdb._api_models import (
    AckOut, ApiKeyCreateIn, ApiKeyCreatedOut, ApiKeyOut, ApiKeyPatchIn,
    BatchOut, DbStatusOut,
    ErrorEnvelope, EvalDetailOut, EvalJobAcceptedOut, EvalModelOut,
    EvalOverviewOut, LookupResultOut, KeyTypesStateOut, OpsAgentConfigIn, OpsAgentConfigOut,
    AlertChannelPutIn, AlertChannelsOut, AlertChannelTestOut,
    LarkCallbackOut, LarkAppTestOut,
    LarkAppCredentialsIn,
    OpsFileTextOut, OpsPackagesOut,
    OpsLedgerRecordsOut, OpsRoundsSummaryOut,
    OpsItemReviewIn, OpsItemReviewOut, OpsItemDecideIn, OpsItemDecideOut,
    OpsPackageOut, OpsPrecedentsOut, OpsRoundIn, OpsRulingIn, OpsRulingOut,
    OpsItemOut, OpsItemsOut,
    OpsClosedItemOut, OpsCloseRecoveredOut,
    OpsSourceGroupOut, OpsSourceGroupsOut,
    SourceInfoOut, ScannedFileOut, PoolRecycleOut, RescanResultOut,
    PurgeIn, PurgeOut, ResidueListOut,
    KeyRefOut, LookupKeyOut, RelationRefOut, ResolutionsOut, ResolverOut,
    PslVersionOut, RelatedLookupOut, ReverseGroupOut, ReverseLookupOut,
    TaskAcceptedOut,
    TasksSnapshotOut, TokenSetIn, TokenStatusOut,
    UpdateAcceptedOut, UpdateDbOut, UpdateStateOut, VersionOut,
)
from ipdb._errors import (
    ApiError, ErrorCode, RETRY_AFTER_WARMING, envelope,
)
from pathlib import Path

# ── 容器日志可读性(#1626,#744 探索 44)────────────────
# stdlib 缺省格式无 asctime(探索 44 实测容器日志整篇无时间戳,
# 事故无法对时),补含 %(asctime)s 的 format;时区 = 容器 TZ
# (缺省 UTC,与 ops 台账口径一致)。uvicorn 的 access/error
# logger 自带 handler、不走 basicConfig 的 format,由
# _apply_timestamped_logging() 逐个换 formatter(uvicorn 先配置
# 日志再装载 app,import main 时 handlers 已在)。
_IPRADAR_LOG_FORMAT = "%(asctime)s %(levelname)s %(name)s %(message)s"
_IPRADAR_LOG_DATEFMT = "%Y-%m-%dT%H:%M:%S%z"


def is_healthcheck_access(client_addr: str, method: str, full_path: str) -> bool:
    """compose healthcheck 的探活请求(#1626):容器内 urlopen 打
    GET /api/db-status,Interval=30s,实测占容器日志 58% 行。健康轮
    固定来自 127.0.0.1;人/前端查 db-status 经 Caddy 反代,uvicorn
    看到的 client_addr 是网关地址,不命中,不会被吞。"""
    host = client_addr.rsplit(":", 1)[0].strip("[]")
    path = full_path.split("?", 1)[0]
    return host == "127.0.0.1" and method == "GET" and path == "/api/db-status"


class _HealthcheckAccessFilter(logging.Filter):
    """uvicorn.access 过滤:吞健康轮的 db-status access 行;
    4xx/5xx 保留(事故信号;warming 期 db-status 返 200,无信号损失)。
    边缘(#1636 评审 P3-3):开 IP_RADAR_PROXY_HEADERS=1 时,在服务器本机
    经 Caddy(--resolve 指 127.0.0.1)人工核对 db-status,XFF 也是
    127.0.0.1,会被当成健康轮吞掉——只影响本机人工核对。"""

    def filter(self, record):
        # record.args 形状 = (client_addr, method, full_path,
        # http_version, status_code),uvicorn AccessFormatter 同源;
        # 非 access 记录(args 五元组不齐)原样放行。
        args = record.args
        return not (
            isinstance(args, tuple) and len(args) == 5
            and is_healthcheck_access(args[0], args[1], args[2])
            and args[4] < 400  # 只吞 2xx/3xx;4xx(鉴权/路由变动)+5xx 保留在 access 日志(#1636 P2-1)
        )


def _apply_timestamped_logging() -> None:
    """给 root basicConfig 与 uvicorn 自带 handler 换带时间戳的
    formatter(uvicorn.access 另挂健康轮过滤器)。可重复调用。"""
    fmt = logging.Formatter(_IPRADAR_LOG_FORMAT, datefmt=_IPRADAR_LOG_DATEFMT)
    logging.basicConfig(level=logging.INFO, format=_IPRADAR_LOG_FORMAT,
                        datefmt=_IPRADAR_LOG_DATEFMT)
    for name in ("uvicorn", "uvicorn.error", "uvicorn.access"):
        for handler in logging.getLogger(name).handlers:
            handler.setFormatter(fmt)
    logging.getLogger("uvicorn.access").addFilter(_HealthcheckAccessFilter())


_apply_timestamped_logging()

# #1740(facts-1740 读数,2026-12-21):近 6 天观测合法最大体 4.96MB
# (/api/query/stream max,p99 482KB),16MiB 盖住全部观测合法流量留 3 倍
# 余量,50→16 收紧 OOM 面(2026-12-21 所有者裁 16MiB)。状态码保持
# 既有 400 bad_request 口径 → #1769 换 413 payload_too_large(文案不变,
# 信封同形;客户端/网关对 413 处理无差异,待人裁项随 PR)。
MAX_UPLOAD_BYTES = 16 * 1024 * 1024  # 16MB

# eval 单槽任务管理(spec §5.2):子进程隔离,消融不碰主进程 _disabled
eval_manager = EvalManager()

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


async def _read_upload_capped(file: UploadFile, cap: int) -> bytes:
    """分块读上传体,累计超 cap 立即 413(#1769,原 400;chunked 传输不带
    Content-Length,中间件挡不到这条路)。"""
    chunks = []
    size = 0
    while True:
        chunk = await file.read(8 * 1024 * 1024)
        if not chunk:
            break
        size += len(chunk)
        if size > cap:
            raise HTTPException(
                413, f"File exceeds {cap // (1024*1024)}MB limit")
        chunks.append(chunk)
    return b"".join(chunks)


async def _read_body_capped(request: Request, cap: int) -> bytes:
    """流式读 JSON body 并封顶:chunked 传输无 Content-Length,中间件挡不到,
    这里逐块累计、超 cap 即 413(#1769,与 _read_upload_capped 同剖面)。"""
    chunks = []
    size = 0
    async for chunk in request.stream():
        if not chunk:
            continue
        size += len(chunk)
        if size > cap:
            raise HTTPException(
                413, f"Request body exceeds {cap // (1024*1024)}MB limit")
        chunks.append(chunk)
    return b"".join(chunks)
ENRICH_CHUNK = 100

# ── #294 冷启动门:状态机住 ipdb._coldstart,main 只留接线 ──
# 门的历史形态 = 本文件模块级全局变量(_BUILD_DEADLINE/_coverage_episode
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


class SourceEnabledPatch(BaseModel):
    enabled: bool


class KeyTypePatchIn(BaseModel):
    """PATCH /api/sources/key-types 请求体(#1371,decisions.md 接口约定
    3):type 不在三值里 → 422 validation_error 信封(Literal 由 FastAPI
    自动校验)。"""
    type: Literal["domain", "url", "hash"]
    enabled: bool


def _ensure_key_type_enabled(key_type: str) -> None:
    """按类型总开关拦截面(#1371,decisions.md D8):单查五路由在 recognize
    之后路由层判;Registry 抛出的 KeyTypeDisabled(直调方防线,以及
    路由层判过之后、执行期才拨开关的竞态)由 _key_type_disabled_handler
    转成同一款信封,这里不重复转换。关着 → 403 key_type_disabled 信封,
    detail 带 {"key_type": ...} 供前端横幅翻类型名。"""
    if not _ipdb_registry.is_key_type_enabled(key_type):
        raise ApiError(
            ErrorCode.key_type_disabled,
            f"{key_type} queries are disabled by the site administrator",
            detail={"key_type": key_type})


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


def _cleanup_orphan_tmp(data_dir: Path) -> None:
    """lifespan 最早期:删 OOM kill / SIGKILL 残留。此时无 worker 在跑。

    LMDB 时代:_write_staged 的暂存文件(``<name>.lmdb.{count,cov,ptr,disjoint}.new.<pid>``,
    换名前被 SIGKILL/OOM 杀掉则永留 —— 异常路径由 _write_staged 自清、
    cleanup_stale 也按 *.new.<纯数字> 形制补扫(#1939),这里照旧多兜一层)。
    一次性迁移清洁工:MMDB 时代的 ``*.mmdb.*.tmp`` / ``*.mmdb.new.*`` 旧文件
    还在用户机器上,一并清掉。
    """
    orphans = list(data_dir.glob("*.lmdb.count.new.*")) \
        + list(data_dir.glob("*.lmdb.cov.new.*")) \
        + list(data_dir.glob("*.lmdb.ptr.new.*")) \
        + list(data_dir.glob("*.lmdb.disjoint.new.*"))
    orphans += list(data_dir.glob("*.mmdb.*.tmp")) + list(data_dir.glob("*.mmdb.new.*"))
    orphans += list(data_dir.glob("*.mmdb.count.new.*")) + list(data_dir.glob("*.mmdb.cov.new.*"))
    for tmp in orphans:
        try:
            tmp.unlink()
        except OSError:
            pass


_valve_stop: threading.Event | None = None

# 卡 4 / ADR 0032:关停时 stop_all_and_wait 的总时限。5 秒的来历:docker
# 缺省宽限 10 秒,一半给登记处的停+等,一半留给进程自然退出(所有者
# 2026-12-26 Q18;登记处内部按剩余条数均分这条时限)。
_SHUTDOWN_WAIT_S = 5.0


def _ensure_valve_sampler() -> None:
    """Start the memory-valve sampler thread once per process (#2014:
    采样线程经 manager.start_valve_sampler 起,cv 由 manager 自带,
    本处不再直摸队列条件变量)。"""
    global _valve_stop
    if _valve_stop is not None:
        return
    _valve_stop = threading.Event()
    manager.start_valve_sampler(_valve_stop, interval=2.0)


_refresh_scheduler = None


def _auto_refresh_status() -> dict:
    """「服务会不会自动刷新」查询口(#478:/api/db-status 响应的
    auto_refresh 段)。

    enabled = 配置上开没开:IPRADAR_AUTO_REFRESH=0 时调度器根本不装配
    (见 _ensure_refresh_scheduler)→ False;装配了的四项经
    RefreshScheduler.auto_refresh_status() 公开方法出,本函数不碰
    调度器的私有名。"""
    if _refresh_scheduler is None:
        return {"enabled": False, "running": False,
                "interval_s": None, "last_scan_age_s": None,
                "scheduler_age_s": None}
    return _refresh_scheduler.auto_refresh_status()


_ops_detectors_installed = False


def _ensure_ops_detectors(manager=None, *, _reset_flag: bool = False) -> None:
    """P1 T2 确定性探测器装配(票 #154,spec #152 §2;生产启动单点,幂等)。

    下载失败探测器 → manager.register_terminal_hook(_tasks._settle 终态缝,
    只读旁挂:异常全吞,任务状态机零语义变化,#2014 注册制取代单槽属性
    ——make_download_fail_detector() 每调产生新闭包,幂等靠本模块旗标);
    超龄探测器 → RefreshScheduler 的 on_scan(在 _ensure_refresh_scheduler
    构造时装配,扫描节律即探测节律)。装配在 lifespan 而非 import 侧效应:
    测试进程 import main/_registry 零激活,既有套件位等价;探测面故障经
    挂点独立兑错,不碰查询门/串行车道。注册顺序在 _ensure_warm_hooks 之前
    (lifespan 装配序),终态钩子按注册序调用 = 探测器先于保温,行为不变。
    manager / _reset_flag 是只给测试用的参数缝(私名 patch 基线只许降,
    #557):manager 缺省取注册表单例;_reset_flag 仅供测试复位旗标。
    """
    global _ops_detectors_installed
    if _reset_flag:
        _ops_detectors_installed = False
        return
    if _ops_detectors_installed:
        return
    from ipdb import _ops_detectors
    if manager is None:
        from ipdb._registry import manager as _registry_manager
        manager = _registry_manager
    manager.register_terminal_hook(_ops_detectors.make_download_fail_detector())
    _ops_detectors_installed = True


def _ensure_ssd_cache_warm() -> None:
    """#620 缓存盘保温接线(lifespan 单点;2026-11-29)。

    总开关 IP_RADAR_DISK_CACHE_TIER 恰好 =1 才起后台线程和钩子(默认关:
    不起线程、不装钩子、不读任何文件,与未装本功能完全一样;总开关的
    读数函数 ipdb._disk_tier.enabled 归并行工单 #619,本处只经
    _ipdb_warm.enabled() 间接调)。
    三个触发点:①暖启动在 _startup() 的 load_db() 之后线程首跑整读;
    冷启动在整批 done 后经批完成钩子整读;②单源重建 done 后经终态钩子
    只读该源;③定期 IP_RADAR_WARM_INTERVAL_H 整读。
    装配在 lifespan 而非 import 侧效应(与探测器同模式,测试进程
    import 零激活)。"""
    _ensure_warm_hooks()
    _ipdb_warm.start_background()


def _ensure_hash_retention_seed() -> None:
    """#1043 H2:启动加载完成后起后台守护线程,对未归档且已有证据索引纪元的
    启用带证据索引的源做一次首次播种(设计稿 §3.4 用例 15)。空数据目录 / 冷启动
    无已提交键库时线程零写盘秒退;放在启动段末尾,不挡任何启动步骤。"""
    from ipdb import _hashretention
    from ipdb._hashretention._layout import default_root
    # #1995 二审:目录在这里(起线程的线程)解析一次定死,线程内不再
    # 运行期重读环境变量。
    _hashretention.start_seed_background(root=default_root())


def _ensure_dns_obs() -> None:
    """#1048 切法二 D2:lifespan 末尾起折索引线程 dns-index;
    仅在 IP_RADAR_RESOLVER 配置合法时再起探活线程 dns-probe;
    #1049 D3:configured 时最后起 dns-round 调度线程(顺序固定:
    dns-index → dns-probe → dns-round,调度器起跑前先等孤儿回收完成)。
    默认未配置(或空串)时零线程零 DNS 包,resolver.state 报 "off";
    磁盘上有旧解析记录时 dns-index 照常把最近窗口折进内存供后续
    D4 / D5 读取。放在启动段末尾,不挡任何启动步骤。"""
    idx = _ipdb_dns_obs.start_background()
    st = _ipdb_dns_round.start_background()
    _ipdb_dns_round.start_scheduler_background(manager=manager, index=idx,
                                               state=st)


def _ensure_warm_hooks() -> None:
    """#620 触发点 1/2 的任务系统接线(总开关关着时整个不装,brief §2.4)。

    #2014 注册制:保温腿直接 register_terminal_hook / register_batch_done_hook
    (_tasks._settle / _maybe_finish_batch 锁外消费,按注册序调用、异常各自
    隔离)。探测器在 lifespan 更早装配(#154),注册序即调用序——探测器
    先于保温,与旧链式包装行为一致,35 行链式包装删除。开关未开时早退,
    manager 一个钩子都不注册——与未装本功能完全一样。幂等:register_*
    对同一函数对象去重,同进程 lifespan 跑两次(测试里多个 TestClient)
    不叠加。"""
    if not _ipdb_warm.enabled():
        return
    from ipdb._registry import manager
    manager.register_terminal_hook(_ipdb_warm.on_task_terminal)
    manager.register_batch_done_hook(_ipdb_warm.on_batch_done)


def _recover_ops_rounds() -> None:
    """boot 孤儿扫描(lifespan 单点;#558 切桥;v1 恢复面已随 #559 票 B 删)。

    新引擎(agent-v2)孤儿轮的只读扫描与台账留痕(如实显示,不判死不续跑)
    全在 ipdb/_ops_rounds.recover_inflight_rounds;此处只接线 + 失败不阻塞
    启动(扫描自身失败当没有孤儿,下次启动再扫)。
    """
    from ipdb import _ops_rounds
    from ipdb._registry import manager
    try:
        _ops_rounds.recover_inflight_rounds(manager)
    except Exception:
        logging.getLogger(__name__).warning(
            "ops boot 孤儿扫描接线失败(当没有孤儿,下次启动再扫)", exc_info=True)


def _materialize_ops_derived_files() -> None:
    """boot 派生文件物化(lifespan 单点;#977,2026-12-08)。

    web-search.json/auth.json 的写口原本只有 spawn(_ops_rounds._round_env)
    一条路,而生产定时轮(#364 起)cron 脚本 docker exec 直跑引擎不经后端——
    后端长期不拉轮时页面配置的搜索链/key 对定时轮不生效、删掉的 key 留旧
    auth.json 继续生效。启动时与配置写后(main 两个 handler)同调
    materialize_derived_files 补齐写口;safe 版吞异常只告警不阻塞启动
    (与 _recover_ops_rounds 同模式)。"""
    from ipdb import _ops_rounds
    _ops_rounds.materialize_derived_files_safe(logging.getLogger(__name__))


def _ensure_refresh_scheduler() -> None:
    """Start the background auto-refresh scheduler once per process.

    Mirrors _ensure_valve_sampler. Disabled entirely when
    IPRADAR_AUTO_REFRESH=0 (/api/db-status 的 auto_refresh 段如实报
    enabled=False,#478;本函数旧注释指向的 /api/scheduler/status 端点
    已不存在,查询口就是 db-status).
    """
    global _refresh_scheduler
    if os.environ.get("IPRADAR_AUTO_REFRESH", "1") == "0":
        return
    if _refresh_scheduler is not None:
        return
    from ipdb._scheduler import RefreshScheduler
    from ipdb._registry import (
        enabled_offline_sources, keys_rebuild_reason, _needs_rebuild_of)
    # P1 T2(票 #154):超龄探测器搭 scheduler 扫描节律(on_scan 只读旁挂,
    # 扫描尾独立兑错);探测器装配统一见 _ensure_ops_detectors。
    from ipdb import _ops_detectors
    interval = int(os.environ.get("IPRADAR_REFRESH_INTERVAL_SEC", "1800"))
    _refresh_scheduler = RefreshScheduler(
        manager=manager,
        enabled_offline_sources=enabled_offline_sources,
        needs_rebuild_of=_needs_rebuild_of,
        interval=interval,
        on_scan=_ops_detectors.run_staleness_detector,
        keys_rebuild_reason_of=keys_rebuild_reason)
    _start_refresh_scheduler_thread(_refresh_scheduler, threading.Event())
    logging.getLogger(__name__).info(
        "auto-refresh scheduler started (interval=%ds)", interval)


def _start_refresh_scheduler_thread(sched, stop_ev) -> None:
    """起 refresh-scheduler 线程并登记进登记处(卡 4 U4,#2055)。
    线程创建和登记不读模块全局,测试可拿假调度器直接调。"""
    name = _background.unique_name("refresh-scheduler")
    t = threading.Thread(target=_run_refresh_scheduler, args=(name, sched, stop_ev),
                         daemon=True, name="refresh-scheduler")
    # 先登记再 start(U4 §11-1):start() 抛异常留下的登记无害,等待
    # 动作对没起过的线程直接回「已结束」。
    _background.register(name, stop_ev.set,
                         lambda limit: _background.join_thread(t, limit))
    t.start()


def _run_refresh_scheduler(name, sched, stop_ev) -> None:
    """线程体小包装:正常返回、抛异常、被叫停三种退出都注销(U4)。"""
    try:
        sched.start(stop_ev)
    finally:
        _background.unregister(name)


def _is_cold_start() -> bool:
    """True if NO enabled offline source has an existing data file on disk.

    All sources are offline file-backed (online enrichers removed, spec 2026-08-19 §4.1 D1).
    A source missing the ``_path`` attribute entirely is treated as having no
    data (defensive; real offline sources always set it in IpListSource.__init__).
    """
    from ipdb._registry import enabled_sources
    return not any(getattr(s, "_path", None) and Path(s._path).exists()
                   for s in enabled_sources())


def _cold_start_background():
    """Cold start reduced to enqueueing the build batch: the integral gate
    (_cold_gate.db_ready) is driven by live task state, so this thread needs no
    blocking waits — settle and deadline handling live in the gate itself.
    An exception here only abandons the build attempt: zero sources loaded
    → gate holds → WarmupBanner shows failure/retry, with a log record."""
    try:
        _ensure_valve_sampler()
        names = _offline_enabled_names()
        if not names:
            return  # 全在线源部署:db_loaded() 恒 True,require_ready 直放行
        manager.enqueue_batch(names)
    except Exception:
        logging.getLogger(__name__).exception(
            "cold-start background thread failed")


def _catchup_footprint(source) -> int:
    """补账排序键:数据足迹(字节)升序——小/新源先收敛,未加载源的覆盖
    门早清(2026-10-11 demo 机实测:peeringdb 类未加载源在队即持查询门);
    大源(dbip/firehol 6M 级)殿后,撞低内存中止也不拖累小源完成。
    目录源(firehol 多 netset)按递归文件和;缺失=0 最前(快速失败放行)。"""
    p = Path(getattr(source, "_path", "") or "")
    try:
        if not p.exists():
            return 0
        if p.is_file():
            return p.stat().st_size
        return sum(f.stat().st_size for f in p.rglob("*") if f.is_file())
    except OSError:
        return 0


def _startup_warm():
    """Warm path: load all sources from disk immediately, then refresh any stale
    ones in the background (non-blocking — the whole point of the warm branch)."""
    from ipdb._registry import keys_rebuild_reason, sources_needing_rebuild
    load_db()
    _ensure_valve_sampler()
    needs_rebuild = sources_needing_rebuild()
    stale = stale_source_names()
    # 键库补建(#989):指针缺失/旧于原始文件的带证据索引的源并入补账批,首次
    # 部署多源同判时靠现有串行源锁与内存阀门逐个推进,不新写并发控制。
    enabled = _ipdb_registry.enabled_sources()
    keys_rebuild = []
    for s in enabled:
        reason = keys_rebuild_reason(s)
        if reason is not None:
            keys_rebuild.append(s.name)
            logging.getLogger(__name__).info(
                "startup_warm: enqueueing %s for key-store rebuild (reason=%s)",
                s.name, reason)
    merge = list(dict.fromkeys(needs_rebuild + keys_rebuild + stale))
    if merge:
        by_name = {s.name: s for s in enabled}
        merge.sort(key=lambda n: _catchup_footprint(by_name.get(n)))
        manager.enqueue_stale(merge)


def _run_cold_start(name: str) -> None:
    try:
        _cold_start_background()
    finally:
        _background.unregister(name)


def _startup():
    _ipdb_update.reconcile_on_startup()  # F2:启动对账上次更新结果
    # 孤儿库一行 WARNING(只报不删,#1970,#1968 裁决 B)。挂在启动处:
    # warm / 冷启两条路的 pending 统计(sources_needing_rebuild 等)都只
    # 按注册表源逐个查,从不列数据目录一层,孤儿库在任何 pending 读数
    # 里都不可见;这里一次一层扫描补上可见性(缺省路径实测 118.6 ms /
    # 生产镜像,含 guard_filenames 静态解析,2026-12-25 只读计时),不另
    # 设常驻扫描。冷启分支也要报(冷启恰是孤儿库最多见的场景之一)。
    _ipdb_registry.warn_orphan_stores()
    if _is_cold_start():
        _cold_gate.arm_from_now()  # 冷启预臂:窗锚进程起点(慢启动兜底)
        name = _background.unique_name("cold-start")
        t = threading.Thread(target=_run_cold_start, args=(name,),
                             daemon=True, name="cold-start")
        # 没有停止动作:它只往 manager 排活,排进去的活由 manager 那条的停法叫停。
        _background.register(name, None,
                             lambda limit: _background.join_thread(t, limit))
        t.start()
    else:
        _startup_warm()


def _warn_unknown_private_sources() -> None:
    """R2 修波 F2：env 私源名单拼错/大小写不匹配时 exact-match 静默失效
    （该源照常公开，零信号）——启动点名告警；不 fail-fast（错配不该
    brick 启动）。已知对照集 = known_source_names。"""
    unknown = (_ipdb_registry.private_source_names()
               - set(_ipdb_registry.known_source_names()))
    if unknown:
        logging.getLogger(__name__).warning(
            "IP_RADAR_PRIVATE_SOURCES has unknown source names "
            "(exact match, check spelling/case): %s", ", ".join(sorted(unknown)))


# A6(#900):重启通知状态文件(在 <data_dir> 下,与 source_state.json 同层)
_SERVICE_STATE_NAME = "service-state.json"


def _read_service_state(path: Path) -> dict:
    """读 service-state.json(#900 A6)。文件缺 → {};坏 JSON → {} +
    warning(状态文件损坏不该挡启动,与 _recover_ops_rounds 同律);
    合法 JSON 但非对象(null/[]/数字,修批 S-1)→ {}:否则 prev.get 在
    调用方抛 AttributeError 被吞,永不自愈。"""
    try:
        state = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {}
    except Exception:
        logging.getLogger(__name__).warning(
            "service-state.json 不可读(当无上次记录)", exc_info=True)
        return {}
    return state if isinstance(state, dict) else {}


def _write_service_state(path: Path, state: dict) -> None:
    """原子写(先 tmp 后 replace;半截 JSON 会被 _read_service_state 当 {})。"""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(state, ensure_ascii=False), encoding="utf-8")
    tmp.replace(path)


def _fmt_duration_h(hours: float) -> str:
    """重启通知时长档(修批 S-7):<1h 走「N 分钟」(不足 1 分钟
    「不到 1 分钟」),≥1h 沿用 _alerts._fmt_hours(小时/天档不动)——
    40 秒的抖动重启不再显成「启动于 1h前」。"""
    if hours < 1.0:
        minutes = hours * 60.0
        if minutes < 1.0:
            return "不到 1 分钟"
        return f"{math.ceil(minutes)} 分钟"
    return _ipdb_alerts._fmt_hours(hours)


def _notify_service_restart(now_fn=time.time) -> None:
    """A6 容器重启通知(#900;lifespan 启动单点)。

    读 <data_dir>/service-state.json:无记录 → 「首次启动/无上次运行
    记录」;有 started_at + last_stopped_at → 「上次运行 X,正常退出」;
    有 started_at 无 last_stopped_at → 「上次未正常退出(启动于 X 前)」。
    推一条「服务已重启(版本 V,…)」后写本次 started_at(清 stopped_at)。
    推送出口沿用 _alerts.push 的装配门(IP_RADAR_ALERT_URLS 未配 = 纯
    no-op,False;pytest 里不会真发);状态文件照写(数据目录本就是运行
    态面,顶层 conftest 已把它兑到 pytest tmp)。时长经 _fmt_duration_h
    (一个拼写;≥1h 档转 _alerts._fmt_hours)。now_fn:测试缝(钉死
    「X 前」的算术;本次 started_at 同用它,修批 S-8)。任何异常只 log
    不阻塞启动。
    """
    try:
        path = _ipdb_paths.data_dir() / _SERVICE_STATE_NAME
        prev = _read_service_state(path)
        started = prev.get("started_at")
        stopped = prev.get("last_stopped_at")
        now = now_fn()
        if not isinstance(started, (int, float)):
            detail = "首次启动/无上次运行记录。"
        elif isinstance(stopped, (int, float)) and stopped >= started:
            detail = (f"上次运行 {_fmt_duration_h((stopped - started) / 3600.0)},"
                      "正常退出。")
        else:
            # 修批 S-6:崩溃循环节流轻做——上次启动距今 <10 分钟且无
            # last_stopped_at(docker restart 退避封顶 1 分钟,稳态可达
            # 1 条/分钟)文案前标「短时间内反复重启」,仍每启动推一条
            # (是否抑制推送达本身归人裁,本票不做)。
            loop = ("短时间内反复重启;"
                    if not isinstance(stopped, (int, float))
                    and now - started < 600 else "")
            detail = (f"{loop}上次未正常退出(启动于 "
                      f"{_fmt_duration_h(max(0.0, now - started) / 3600.0)}前)。")
        _ipdb_alerts.push(
            f"ipradar: 服务已重启(版本 {_ipdb_version.VERSION})", detail)
        _write_service_state(path, {"started_at": now})
    except Exception:
        logging.getLogger(__name__).warning(
            "服务重启通知失败(不阻塞启动)", exc_info=True)


def _mark_service_stopped() -> None:
    """A6 优雅停机(#900):lifespan shutdown 写 last_stopped_at。
    没有本次 started_at(如旧版升级后的首次停机)不写悬空 stopped_at;
    失败只 log——停机路径不可被告警状态卡住。"""
    try:
        path = _ipdb_paths.data_dir() / _SERVICE_STATE_NAME
        state = _read_service_state(path)
        if not isinstance(state.get("started_at"), (int, float)):
            return
        state["last_stopped_at"] = time.time()
        _write_service_state(path, state)
    except Exception:
        logging.getLogger(__name__).warning(
            "service-state.json 停机写失败", exc_info=True)


def _log_eval_dir_startup(legacy_eval_dir: Path | None = None) -> None:
    """#1700:启动打实际评估目录路径;旧缺省目录有内容且与新缺省不同址时
    提示一次(不自动搬家,口径见 _paths.legacy_eval_dir_hint)。失败只
    log 不阻塞启动。独立函数(#1754 评审 P2-5:原来内联在 lifespan 里,
    拆出后 caplog 才有缝可钉;行为不变)。legacy_eval_dir 是测试参数缝
    (#1754 追加:私名 patch 计数门 #557,透传 legacy_eval_dir_hint,
    缺省 None = 生产行为不变)。"""
    _log = logging.getLogger(__name__)
    _log.info("eval report dir: %s", _ipdb_paths.eval_dir())
    if (hint := _ipdb_paths.legacy_eval_dir_hint(legacy_eval_dir)) is not None:
        _log.warning(hint)


@asynccontextmanager
async def lifespan(app: FastAPI):
    _warn_unknown_private_sources()
    _warn_public_demo_misconfig()
    _cleanup_orphan_tmp(_ipdb_paths.data_dir())
    # #1700:启动打实际评估目录路径;旧缺省目录有内容且与新缺省不同址时
    # 提示一次(不自动搬家,口径见 _paths.legacy_eval_dir_hint)。失败只
    # log 不阻塞启动。
    _log_eval_dir_startup()
    _ipdb_tokens.load()   # tokens.json → env(UI 优先裁决;须先于任何下载任务)
    _ipdb_alert_channels.load()   # 渠道列表 → IP_RADAR_ALERT_URLS(UI 优先;#741)
    _startup()
    _notify_service_restart()   # A6 容器重启通知(#900;读旧状态→推→写本次 started_at)
    _ensure_ops_detectors()
    _recover_ops_rounds()
    _materialize_ops_derived_files()
    _ensure_refresh_scheduler()
    _ensure_ssd_cache_warm()
    cpu, ram = _batch_pool.detect_host()
    env = os.environ
    # 公共后缀表预热(#678 B3,B1 评审 E):首次用表约 20ms 加载窗,
    # 别让它落在 fork 之前(池子是 spawn,这是零成本保险),第一个带
    # 域名的请求也不付这笔钱。数据文件缺了在 import 期就炸(_psl.py
    # 模块级 _read_version 直读文件,修批 P2-6 更正旧注「related 自然
    # 为空」);查询期加载失败 _load() 会重试并抛成 500。告警不挡启动。
    try:
        _ipdb_psl._load()
    except Exception as e:
        logging.getLogger(__name__).warning(f"public suffix list preload failed: {e}")
    # #1797 T4a-1:建池逻辑提成 _batch_pool.build_pools(recycle_pools 共用
    # 同一入口;换池后 worker 是 spawn 的,新池自己把注册表建全)。这里只
    # 调用 + set_pool/set_key_pool + 更新 _ACTIVE_LAYOUT + 打日志。
    pools = _batch_pool.build_pools(cpu, ram, env)
    _ACTIVE_LAYOUT.update(n_workers=pools.n, m_pool=pools.m,
                          source=pools.layout_source)
    _batch_pool.set_pool(pools.pool)
    # #1197:键行批执行器。共享池没建出来(M=1,如演示站 2 核)时,
    # build_pools 内部按主机形态补一个 1 worker 的键行专用池。
    _batch_pool.set_key_pool(pools.key_pool)
    logging.getLogger(__name__).info(
        "key rows executor: %s (%s)",
        "process pool" if pools.key_pool is not None else "inline threads",
        pools.key_reason)
    # admin 认证层(spec 2026-09-21 §6):幂等建表 + 引导 admin(无密码环境变量
    # 则不建,路由层 fail-closed 503)。放在启动段末尾,不阻塞查询门。
    await _ipdb_auth.init_auth_db()
    await _ipdb_apikeys.migrate_sources_column()
    await _ipdb_apikeys.ensure_demo_row()
    await _ipdb_auth.bootstrap_admin()
    _ensure_dns_obs()   # #1048 D2:最后起,不挡启动
    _ensure_hash_retention_seed()   # #1043 H2:首次播种(守护线程,不挡启动)
    try:
        yield
    finally:
        _mark_service_stopped()   # A6(#900):优雅停机写 last_stopped_at
        # 卡 4 / ADR 0032:关停时按登记倒序先停全部、再限时等。总 5 秒按条均分
        # (所有者 2026-12-26 Q18);docker 缺省宽限 10 秒,一半给停一半给进程退。
        unfinished = _background.stop_all_and_wait(_SHUTDOWN_WAIT_S)
        if unfinished:
            logging.getLogger(__name__).error(
                "后台线程没在 %g 秒内停下: %s", _SHUTDOWN_WAIT_S, unfinished)
        # 顺序 = 登记先后倒过来,和旧注释写的 调度器 → 探活 → 折索引 一致
        # (启动段 dns-index → dns-probe → dns-round 的调用顺序倒过来);
        # 长驻件各自在起线程处登记(U4)。
        # #1797 T4a-1:关停现读 get_pool()——运行期换过池后,启动时的
        # 局部变量指的已是旧池,不能再靠它关新池(测试 27)。测试往
        # get_pool 塞的假池没有 shutdown,只关真执行器。
        pool = _batch_pool.get_pool()
        if pool is not None and hasattr(pool, "shutdown"):
            pool.shutdown(wait=False)
        _batch_pool.set_pool(None)
        # #1197:键行池对称关停。
        key_pool = _batch_pool.get_key_pool()
        if key_pool is not None and hasattr(key_pool, "shutdown"):
            key_pool.shutdown(wait=False)
        _batch_pool.set_key_pool(None)
        # #909:退出前释放查询侧只读 LMDB 句柄(open_env_read 的进程内
        # 复用表按设计不显式 close;关口定义见 _sources._lmdb.close_read_envs)。
        _ipdb_src_lmdb.close_read_envs()


_ACTIVE_LAYOUT: dict = {"n_workers": 1, "m_pool": 1, "source": "auto"}


def get_active_layout() -> dict:
    return dict(_ACTIVE_LAYOUT)

# docs 门控(审计 F3):/docs /redoc /openapi.json 默认关闭——完整 API schema
# (含 admin 面)不向匿名暴露;IP_RADAR_ENABLE_DOCS=1 显式开启。模块级读,
# 运行中不可翻转(文档级开关,重启生效)。
_docs_enabled = os.environ.get("IP_RADAR_ENABLE_DOCS") == "1"
app = FastAPI(title="IP Lookup Tool", lifespan=lifespan,
              docs_url="/docs" if _docs_enabled else None,
              redoc_url="/redoc" if _docs_enabled else None,
              openapi_url="/openapi.json" if _docs_enabled else None)

# slowapi 约定(Task 7):装饰器限流不强制需要,但 app.state.limiter 是
# 官方挂载点(中间件/扩展发现用),保持惯例。
app.state.limiter = _ipdb_ratelimit.limiter

# ── 全局错误信封(spec 2026-08-28 §5.3)──
# 所有 HTTP 错误统一 {"error":{code,message,detail?,retry_after?}},status 透传。
# 普通 HTTPException 按状态映射通用码;require_ready 的 X-IPRadar-Reason
# 头映射语义码(warming 带 retry_after)。
_HTTP_FALLBACK_CODE = {
    400: "bad_request", 401: "unauthorized", 403: "forbidden",
    404: "not_found", 405: "method_not_allowed", 409: "conflict",
    413: "payload_too_large", 415: "unsupported_media_type",
    422: "validation_error", 429: "rate_limited",
    501: "not_implemented", 503: "not_ready",
}

# fastapi_users.router.common.ErrorCode 的 LOGIN_* 成员名 → 可读 message
# (#885 T2 后半;key 是成员 .name,value 拼进信封 message)。wire 形态是
# "<原码>: <可读句>"(#885 修批 P1-1:纯可读句会让前端按 LOGIN_BAD_CREDENTIALS
# 子串的识别永不命中;原码留在响应里,规范 D-05「title 层不得翻译」才有锚)。
# 前端识别式见 frontend/src/pages/AdminPage.tsx 的 BAD_CREDENTIALS_RE——
# 改这边必须同步那边(同一契约的两端,backend/tests/auth/test_login.py 钉死)。
# LOGIN_USER_NOT_VERIFIED 是防御性映射,当前不可达(requires_verification
# 缺省 False,main.py 未开验证/注册/重置路由)。
_LOGIN_DETAIL_MESSAGE = {
    "LOGIN_BAD_CREDENTIALS": "email or password is incorrect",
    "LOGIN_USER_NOT_VERIFIED": "account email is not verified",
}

# ── #1616:admin 登录失败审计日志(票面选项 a:只加日志,不接告警)──
# 挂在全局 HTTP 异常 handler 汇合而不是包装 login 端点:端点包装会破坏
# test_ratelimit.test_limit_decorators_below_route_decorators 钉的「路由持有
# 包了限流的那一层」红线(#482 的 __wrapped__ 同一性断言),而 handler 汇合
# 天然覆盖两条失败路径(400 凭据错走 _http_error_handler,429 限流踢走
# _rate_limit_handler);成功响应不经过任何 handler = 成功不记一行。审计行
# 只读表单 username 字段与来源地址,credentials 其余字段(密码)永不入日志。
_login_audit_logger = logging.getLogger("ipradar.admin_login")
# 账号标识的安全预算(评审 r2 P1-2):超过即记 <malformed>,原文不进日志;
# 截断线同值,脱敏输出兜底截断。400 路径每 IP 每分钟 5 行,不限长会把
# json-file 50m×3 的轮转预算打穿(Starlette 每字段 1MiB 缺省上限)。
_LOGIN_ID_MAX_CHARS = 64
_LOGIN_ID_ALLOWED = frozenset(
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-@")


def _mask_login_id(username: str) -> str:
    """账号标识脱敏(评审 r2 P1-2 二次回修):username 是匿名端点上的
    攻击者可控输入,先过整条安全闸——含不可打印字符(控制字符/日志注入)
    或超 _LOGIN_ID_MAX_CHARS 的直接记 "<malformed>",原文一字不进日志;
    过闸后只保留 [A-Za-z0-9._-@],允许集外字符(含空格/引号/分号等
    可打印字符——否则 `x@a reason=rate_limited` 能伪造审计行字段,
    评审 r3 P2-1)一律替换成 "?";再按 localpart 规则脱敏(长度 >2
    留前 2 字符 + "***",≤2 整段打码,不半泄露);域保留(运维能分辨
    撞的是哪个账号面)但同样过滤;最后整条截到 _LOGIN_ID_MAX_CHARS
    加 "…" 兜底。"""
    if len(username) > _LOGIN_ID_MAX_CHARS or \
            any(not ch.isprintable() for ch in username):
        return "<malformed>"

    def _clean(s: str) -> str:
        return "".join(
            ch if ch in _LOGIN_ID_ALLOWED else "?"
            for ch in s)

    if "@" in username:
        local, _, domain = username.partition("@")
        local, domain = _clean(local), _clean(domain)
        masked = (local[:2] + "***@" + domain if len(local) > 2
                  else "***@" + domain)
    else:
        whole = _clean(username)
        masked = whole[:2] + "***" if len(whole) > 2 else "***"
    if len(masked) > _LOGIN_ID_MAX_CHARS:
        return masked[:_LOGIN_ID_MAX_CHARS] + "…"
    return masked


def _login_fail_reason(status: int, detail_name: str | None = None) -> str:
    """失败原因闭集类别(审计检索用):400 且 detail 是 fastapi-users 的
    LOGIN_* 枚举 = 凭据错;400 其余 detail = 表单本身解析不了
    (malformed_form,评审 r2 P2);429 = 限流踢;其余状态码留
    http_<code> 兑底——实际不可达:admin 未配置走 ApiError handler、
    缺字段走校验 handler,都不经过这里(写明审计只盖 400 / 429)。"""
    if status == 400:
        return ("bad_credentials"
                if detail_name and detail_name.startswith("LOGIN_")
                else "malformed_form")
    if status == 429:
        return "rate_limited"
    return f"http_{status}"


async def _audit_login_failure(request: Request, status: int,
                               detail_name: str | None = None) -> None:
    """POST /api/auth/jwt/login 的失败响应汇合点,记一条 WARNING;
    其余路径/方法直接返回(判空先行,零开销)。"""
    if not (request.method == "POST"
            and request.url.path == "/api/auth/jwt/login"):
        return
    username = ""
    if status == 400:
        # 400(凭据错/表单解析失败)读表单取 username:体已被 FastAPI 路由
        # 层读过(路由签名摊平表单字段,先于限流与依赖),Starlette 缓存
        # _form,这里再调只是缓存命中零 IO(r1 评审的「第二读」前提有误,
        # r2 评审订正)。429 分支不碰体——不为读体,只为让 429 行不携带
        # 攻击者输入,id 记 "-"(限流桶计所有尝试,不代表该账号存在、
        # 不代表凭据对错;暴力探测与管理员连错靠 ip 字段区分)。
        try:
            form = await request.form()
            username = str(form.get("username") or "")
        except Exception:
            username = ""
    _login_audit_logger.warning(
        "admin login failed: id=%s ip=%s reason=%s",
        _mask_login_id(username) if username else "-",
        request.client.host if request.client else "unknown",
        _login_fail_reason(status, detail_name),
    )



def _reason_code(headers: dict | None):
    """X-IPRadar-Reason 头 → (语义码, retry_after);无头返回 None。"""
    reason = (headers or {}).get("X-IPRadar-Reason")
    if reason == _coldstart.REASON_WARMING:
        return "warming", RETRY_AFTER_WARMING
    if reason == _coldstart.REASON_NO_SOURCES:
        return "no_sources", None
    return None


@app.exception_handler(ApiError)
async def _api_error_handler(request, exc: ApiError):
    return JSONResponse(status_code=exc.status, content=exc.envelope())


@app.exception_handler(_ipdb_registry.KeyTypeDisabled)
async def _key_type_disabled_handler(request, exc: _ipdb_registry.KeyTypeDisabled):
    # #1371 评审 P2-3:路由层判完开关、to_thread 里 Registry 再抛的毫秒级
    # 竞态,落到这里而不是 500 internal。信封与 _ensure_key_type_enabled
    # 同款(403 key_type_disabled,detail 带 key_type)。
    err = ApiError(
        ErrorCode.key_type_disabled,
        f"{exc.key_type} queries are disabled by the site administrator",
        detail={"key_type": exc.key_type})
    return JSONResponse(status_code=err.status, content=err.envelope())


@app.exception_handler(StarletteHTTPException)
async def _http_error_handler(request, exc: StarletteHTTPException):
    from http import HTTPStatus
    headers = dict(exc.headers) if exc.headers else None
    retry_after = None
    mapped = _reason_code(headers)
    if mapped is not None:
        code, retry_after = mapped
    else:
        code = _HTTP_FALLBACK_CODE.get(exc.status_code, "internal")
        ra = (headers or {}).get("Retry-After")
        if exc.status_code == 429 and ra is not None:
            try:
                retry_after = int(ra)
            except ValueError:
                retry_after = None  # HTTP-date 形式不解析,只留头
    # fastapi-users 抛 HTTPException(400, detail=ErrorCode.LOGIN_BAD_CREDENTIALS):
    # detail 是库枚举成员,str() 序列化成 "ErrorCode.LOGIN_BAD_CREDENTIALS" 直出
    # (#885 T2 后半:前端旧正则 /^LOGIN_[A-Z_]+$/ 漏过,库原话上屏)。message
    # 翻成 "<原码>: <可读句>"(#885 修批 P1-1:原码必须留在 wire 上,前端按
    # LOGIN_BAD_CREDENTIALS 子串识别才命中,见 _LOGIN_DETAIL_MESSAGE 表注),
    # 状态码与 code(400→bad_request)不变;枚举成员有 .name,str detail 没有
    # 该属性,据此区分两种形态。
    detail_name = getattr(exc.detail, "name", None)
    readable = _LOGIN_DETAIL_MESSAGE.get(detail_name, None) if detail_name else None
    if readable is not None:
        message = f"{detail_name}: {readable}"
    else:
        message = str(exc.detail) if exc.detail else \
            HTTPStatus(exc.status_code).phrase
    await _audit_login_failure(request, exc.status_code,
                               detail_name=detail_name)
    return JSONResponse(
        status_code=exc.status_code,
        content=envelope(code, message, retry_after=retry_after),
        headers=headers,
    )


@app.exception_handler(RequestValidationError)
async def _validation_error_handler(request, exc: RequestValidationError):
    from fastapi.encoders import jsonable_encoder
    return JSONResponse(
        status_code=422,
        content=envelope("validation_error", "request validation failed",
                         detail=jsonable_encoder(exc.errors())),
    )


# ── 429 限流信封(Task 7;spec §8)──
# RateLimitExceeded 是 StarletteHTTPException 子类,starlette 按 MRO 找
# handler,先命中本 handler,不会落入上面的通用 HTTP handler。
@app.exception_handler(RateLimitExceeded)
async def _rate_limit_handler(request, exc: RateLimitExceeded):
    # retry 从失败窗口算:slowapi __evaluate_limits 在 raise 前已把
    # request.state.view_rate_limit 设为 (RateLimitItem, [key, scope]),
    # get_window_stats 回 (reset epoch, remaining)——与 slowapi 自家
    # Retry-After 同一算法。计划草图的 exc.limit.reset_at 在 slowapi
    # 0.1.10 / limits 4.x 上不存在(实证),故走 view_rate_limit。
    retry = 1
    _vrl = getattr(request.state, "view_rate_limit", None)
    if _vrl is not None:
        try:
            _stats = _ipdb_ratelimit.limiter.limiter.get_window_stats(
                _vrl[0], *_vrl[1])
            retry = max(int(_stats[0] - time.time()) + 1, 1)
        except Exception:
            retry = 1
    await _audit_login_failure(request, 429)
    return JSONResponse(
        status_code=429,
        content=envelope(ErrorCode.rate_limited.value, "rate limit exceeded",
                         retry_after=retry),
        headers={"Retry-After": str(retry)},
    )


@app.exception_handler(Exception)
async def _unhandled_error_handler(request, exc: Exception):
    # #1187:结构化子串 code":"internal 与流内 internal done-error 同一口径,
    # ops 健康轮 grep 容器日志计数才闭合;traceback 仍由本行承载,不另开行。
    logging.exception('unhandled error on %s %s '
                      '{"code":"internal", "route": "%s %s"}',
                      request.method, request.url.path,
                      request.method, request.url.path)
    return JSONResponse(
        status_code=500,
        content=envelope("internal", "internal server error"),
    )


# ── CORS 白名单(#761,#19 公网暴露面加固,2026-12-02)──────────
# 旧值 allow_origins=["*"]:任何网站都能带 Origin 跨源打查询接口(现状
# allow_credentials=False 无实际洞,但「*」是一旦改凭据策略就要出事的暗雷)。
# 白名单从 IP_RADAR_CORS_ORIGINS(逗号分隔)读;缺省 = 演示站域 + 桌面端
# (Tauri v2 webview 的 origin 三形:macOS/Linux = tauri://localhost,
# Windows WebView2 = http://tauri.localhost)+ 前端开发源(桌面端 devUrl
# 1420、vite 缺省 5173)。桌面端主链路走 Rust reqwest(native 请求不发
# Origin,根本不进 CORS),留 tauri 源是给 webview 内直 fetch 的旁路留位。
# allow_credentials 维持缺省 False:与显式白名单共存无冲突,改 True 是
# 将来单独的裁决。env 置了但过滤后为空(手滑如 ";" 一串标点)→ 回落缺省,
# 不让部署手误把演示站 CORS 全灭。import 期定型(Starlette 中间件参数面);
# 测试走 configure_cors 造 fresh app 复用同一份入口(test_cors_origins.py)。
_DEFAULT_CORS_ORIGINS = (
    "https://ipradar.huxiao0207.dpdns.org",
    "tauri://localhost",
    "http://tauri.localhost",
    "http://localhost:1420",
    "http://localhost:5173",
)


def _cors_origins() -> list[str]:
    """IP_RADAR_CORS_ORIGINS(逗号分隔)→ 白名单;未设/无有效源 → 缺省表。

    有效源 = 带 scheme("://")的 token;裸域名/标点垃圾逐个 warning 后丢弃,
    丢完为空 → 回落缺省,不让部署手误把演示站 CORS 全灭。"""
    raw = os.environ.get("IP_RADAR_CORS_ORIGINS")
    if raw is not None:
        origins = [o for o in (t.strip() for t in raw.split(",")) if o]
        bad = [o for o in origins if "://" not in o]
        for o in bad:
            logging.warning("IP_RADAR_CORS_ORIGINS: dropping %r (no scheme; "
                            "entries must look like https://host)", o)
        origins = [o for o in origins if o not in bad]
        if origins:
            return origins
    return list(_DEFAULT_CORS_ORIGINS)


def configure_cors(app) -> None:
    """CORS 挂中间件的唯一入口(现网 app 与测试的 fresh app 同源)。"""
    app.add_middleware(
        CORSMiddleware,
        allow_origins=_cors_origins(),
        allow_methods=["*"],
        allow_headers=["*"],
    )


configure_cors(app)


# ---- 公共 demo 模式（docs/superpowers/specs/2026-08-23-public-demo-mode-design.md）----
# 开启后: 内部接口对匿名访客 404(信封 not_found,当作不存在);查询读接口需
# x-ipradar-client: web(缺失 403 信封 forbidden)。豁免面:回环 healthcheck、
# /api/version。预检形状的 OPTIONS(Origin + Access-Control-Request-Method
# 两头齐全;裸 OPTIONS 不豁免)只在命中可见路由时放行给 CORS,隐藏或无路由
# 匹配由守卫直接 404——「隐藏」与「不存在」在任何部署形态下同形。维护者
# 旁路 = ADMIN_IPS 直连 peer 白名单
# (_is_demo_admin,可选 TRUST_XFF,须配套网关保证);带管理员 cookie 或
# Authorization 的请求交给三层鉴权依赖层真校验(见 _carries_admin_credentials)。
# env 每请求动态读(测试 monkeypatch 依赖)。
#
# 「内部接口」的判定(票 #482,2026-11-27):不再手抄路径前缀表——旧表两条
# 前缀(/api/scheduler/status、/api/perf/layout)指向早已删除的端点,而四族
# 活接口(/api/ops、/api/admin、/api/users、/api/auth/jwt)漏网,对匿名自报
# 存在(401/503 代替 404),且没有任何检查逼新内部路由进表。现在隐藏与否从
# 路由自己的管理员依赖推导(_demo_hidden_route_table):依赖树里带
# require_admin_configured 或 current_superuser 之一的路由,匿名一律 404——
# 新内部路由挂上管理员依赖即自动进面具,无表可漏。两条明写的例外:
#   /api/update              自带令牌校验在函数体内,依赖树推不出来 → 明写隐藏;
#   POST /api/auth/jwt/login 主人不在白名单地址上时靠它登录 → 必须可达
#                            (例外只对这条路由生效,同路径其他路由照推导规则
#                             计入取或——面具往严处走,评审返工裁)。
# 注意(fastapi-users 15):用户路由器自建的超管检查是另一个对象
# (fastapi_users/router/users.py 的 get_current_superuser 闭包),与
# _ipdb_auth.current_superuser 身份对不上,锚比不到;/api/users/{id} 三条
# 今天靠挂 include_router 的路由器级 require_admin_configured 被隐藏,若有人
# 去掉那层依赖,安全矩阵冻结表(test_security_matrix.FROZEN)会转红兜底。
_DEMO_ADMIN_DEPS = frozenset({
    require_admin_configured,
    _ipdb_auth.current_superuser,  # fastapi-users 闭包,__name__ 是
                                   # current_user_dependency,只能按对象比
})
# 路径级例外:键 = (路径, 方法|None)。True(/api/update)对整条路径所有方法
# 生效——令牌校验在函数体内,依赖树推不出来,只能明写;False(login)只对
# 声明它的那条路由生效(主人不在白名单地址上也要能登录),同一路径其他路由
# 照推导规则计入取或(评审返工·建议改 4:例外不得豁免同路径新增的管理员
# 路由;今天该路径只有 POST 一法,无行为差)。
_DEMO_PATH_EXCEPTIONS: dict[tuple[str, str | None], bool] = {
    ("/api/update", None): True,
    ("/api/auth/jwt/login", "POST"): False,
}


def _route_has_admin_dep(dependant) -> bool:
    """依赖树全走一遍:装饰器 dependencies=[...]、路由器级依赖、各参数自己的
    Depends——fastapi 把三层都收进 dependant.dependencies(参数级也是带
    .call/.dependencies 的 Dependant),递归遍历即全覆盖。"""
    for sub in getattr(dependant, "dependencies", ()) or ():
        if sub.call in _DEMO_ADMIN_DEPS or _route_has_admin_dep(sub):
            return True
    return False


def _demo_hidden_route_table(app) -> list:
    """路径正则 → 是否隐藏 的清单;首用构建,缓存在 app.state 上,路由数量
    变了就重建。fastapi 0.141 起 include_router 不摊平进 app.routes(出现
    _IncludedRouter 嵌套节点),平面视图经 iter_route_contexts 还原(同
    test_security_matrix)。同路径多方法各算各的再取并:任一带管理员依赖 →
    整条路径隐藏(匹配只看路径不看方法,不给方法级探测通道)。"""
    routes = app.routes
    cached = getattr(app.state, "_demo_hidden_routes", None)
    if cached is not None and cached[0] == len(routes):
        return cached[1]
    by_path: dict[str, tuple] = {}
    for ctx in iter_route_contexts(routes):
        path = getattr(ctx, "path", None)
        if not path or not path.startswith("/api/"):
            continue
        hidden = _route_has_admin_dep(ctx.dependant)
        route_methods = getattr(ctx, "methods", ()) or ()
        for (exc_path, exc_method), verdict in _DEMO_PATH_EXCEPTIONS.items():
            if exc_path == path and (exc_method is None
                                     or exc_method in route_methods):
                hidden = verdict
        prev = by_path.get(path)
        by_path[path] = (ctx.path_regex, hidden or (prev[1] if prev else False))
    table = list(by_path.values())
    app.state._demo_hidden_routes = (len(routes), table)
    return table


def _demo_path_hidden(app, path: str) -> bool | None:
    """按推导表判路径:True=隐藏(404 面具),False=可见(放行),None=没有
    任何路由匹配(放行,路由器自己回 404)。只看路径不看方法:隐藏路径上
    方法不对也是 404(方法级差异的 405 口子只存在于可见路径)。
    精确匹配不中还要镜像 starlette Router.app 的 307 跳转候选再判一次
    (评审返工·必须改 1):路由器无命中时会把路径去掉全部尾斜杠或补一个
    斜杠重匹配,命中就 307 写出规范路径——不镜像的话 /api/tasks/ 一类
    变形会穿透面具被 307 跳到规范路径,Location 自报存在性。"""
    table = _demo_hidden_route_table(app)
    for regex, hidden in table:
        if regex.match(path):
            return hidden
    # 镜像两个方向,缺一不可:starlette/routing.py:2749 用 rstrip("/")(去掉
    # 全部尾斜杠——只去一个对 /api/tasks// 得 /api/tasks/ 仍不命中、照样漏);
    # 补斜杠方向今天没有以 / 结尾的路由,是空操作,照抄进镜像防有人日后
    # 声明带尾斜杠的路由时又漏。候选命中可见路由时回 False 与 None 对守卫
    # 无差(放行,后面只有 header 门)。
    alt = path.rstrip("/") if path.endswith("/") else path + "/"
    for regex, hidden in table:
        if regex.match(alt):
            return hidden
    return None

_DEMO_HEADER_PREFIXES = (
    "/api/lookup", "/api/query/stream", "/api/upload/stream", "/api/db-status",
    "/api/stix",   # #678 B4:键 STIX 导出(与老 STIX 端点同鉴权面)
)


def public_demo_enabled() -> bool:
    return os.environ.get("IP_RADAR_PUBLIC_DEMO") == "1"


def source_purge_enabled() -> bool:
    """已移除源清盘的三态开关(#1799 R2,判法只写这一处):
    IP_RADAR_SOURCE_PURGE_ENABLED 恰好等于 "1" 全开;恰好等于 "0" 全关
    (命令行不受它管);其余(含不设)→ 公开演示模式关、其他部署开。
    裁决回来只改本函数与对应的一条测试。"""
    v = os.environ.get("IP_RADAR_SOURCE_PURGE_ENABLED")
    if v == "0":
        return False
    if v == "1":
        return True
    return not public_demo_enabled()


def _warn_public_demo_misconfig() -> None:
    # 唯一生效值是 "1"(public_demo_enabled 精确比对)。"true"/"yes" 看似开了
    # 实则没开——守卫沉默、内部接口裸奔。启动时告警一次;绝不阻断启动。
    raw = os.environ.get("IP_RADAR_PUBLIC_DEMO")
    if raw and raw != "1":
        logging.warning(
            'IP_RADAR_PUBLIC_DEMO=%s has no effect; the only value that '
            'enables public demo mode is exactly "1"', raw)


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
    # 本函数 + preflight 形状的 OPTIONS(见 public_demo_guard)。
    if request.cookies.get(_ipdb_auth._ADMIN_COOKIE):
        return True
    return bool(request.headers.get("authorization"))


# 拒超大请求体只覆盖这三条可见/公开接口(它们的 body 无声明上限即 OOM 面);
# 提成模块常量是为了让 test_middleware_order.py 能 monkeypatch 把隐藏端点
# 临时加进来,钉「守卫先于大小检查」的顺序(评审返工·必须改 2:行为腿
# 要有牙——写死在函数体里时那条用例对叠放顺序不敏感)。
_SIZE_CHECKED_PATHS = ("/api/upload/stream", "/api/query/stream",
                       # S-1(修批):lark 回调验签前整读 body,匿名可打的 OOM 面
                       "/api/ops/lark/callback")
# lark 回调体真实上限(回调卡动作 JSON ≤几 KB;>16MB 已由上面中间层拒,
# 这里再收 64KB 紧帽,验签前就拒 —— S-1 修批裁决)
_LARK_CALLBACK_MAX_BODY = 64 * 1024


# ── #1710:登录路径请求体 64KiB 紧帽 ──
# 正常登录表单体实测 55 字节(facts-1710);登录端点在读表单时就整读体,
# 且读体先于 503/422/429 三道门——把体摊成 ≤1000×1MiB 字段可让 ~1GiB 进
# 内存(单 worker 恒 N=1,RSS ≈ 已收字节,实测 950MiB 体 → +953.8MB)。
# 声明 Content-Length 超限在此直接拒(不读体);有 Transfer-Encoding 头
# (任何值)或无 CL 时由这里带上限逐块缓冲(超过 64KiB 即拒,不许先整读
# 再判),缓冲写回 request._body 后,跨层复用靠 starlette
# _CachedRequest.wrapped_receive 的 _body 回放交给路由的 form()——
# 不是中间件那个 Request 自己的 stream()。CL 纯数字且 ≤ 帽时不缓冲,
# 是因为服务器最多只交 CL 字节(h11 ContentLengthReader;httptools 侧
# 未核),多出的字节归下一条请求,不进本次体。只要出现
# transfer-encoding 头(头名在就算,值任意)就无视 CL 的数字:h11 规范
# T-E 优先于 C-L,首条 TE 值为空串时 get_comma_header 丢空 token 仍按
# chunked 取帧(httptools 路径未核,靠解析器层挡不是本层的保证)。畸形请求
# 不计限流额度是既有口径,本票不改。前门 Caddy 已有同值局部帽(2026-12-21
# 服务器实施,docs 仓 server-change-1710.md + Caddyfile.template),这里是
# 绕过 Caddy 直连后端的第二道。
_LOGIN_MAX_BODY = 64 * 1024


@app.middleware("http")
async def cap_login_body(request, call_next):
    """登录路径请求体帽 #1710:64KiB,超限 413(payload_too_large)。
    定义在 public_demo_guard 之前 = 守卫仍是最外层(test_middleware_order
    钉「守卫先于大小检查」的次序不动)。

    出口判定表(r2 回修;TE 判「头名在就算」不看值;CL 非纯数字 = 无声明):
    | TE 头在? | CL?                    | 走向                          | why |
    | 是       | 任意(含纯数字/逗号串) | 带帽缓冲,>64KiB 413          | h11 T-E 优先于 C-L;首条 TE 空值经 get_comma_header 丢空后仍按 chunked 取帧,「TE 空值 + chunked TE + 小 CL」是可绕过形状(r2 P1-A) |
    | 否       | 纯数字 ≤ 帽            | 不缓冲直通                    | 服务器最多交 CL 字节(h11 ContentLengthReader 按帧切),多出字节归下一条请求 |
    | 否       | 纯数字 > 帽            | 不读体直接 413                | 声明即超限,零读 |
    | 否       | 非纯数字 / 缺          | 带帽缓冲,>64KiB 413          | h11 对 CL 也切逗号取第一段,单行 `99999999, 10` 按 99MB 取帧;本层不信任任何非规范 CL(r2 P1-B) |

    评审确认不构成绕过、用例钉住的组合:多 CL 同值、CL 头名大小写、
    TE identity、TE chunked+gzip、查询串 / 大小写路径
    (backend/tests/auth/test_login_body_cap.py)。
    """
    if request.method == "POST" and request.url.path == "/api/auth/jwt/login":
        te = "transfer-encoding" in request.headers
        cl_raw = request.headers.get("content-length")
        # CL 非纯数字当「无声明」:h11 get_comma_header 取逗号首段,
        # `99999999, 10` 按第一段 99MB 取帧——本层不信任任何非规范 CL。
        cl = cl_raw if cl_raw and cl_raw.isdigit() else None
        # 头名在就算:starlette Headers 的 in 按头名匹配、大小写不敏感,
        # 不取首值(空值也算 TE 在,见 docstring 判定表第①行)。
        if te:
            over = False
        else:
            over = cl is not None and int(cl) > _LOGIN_MAX_BODY
        if not over and (te or cl is None):
            # chunked / 无声明:逐块累计封顶(_read_body_capped 同剖面)
            size = 0
            chunks = []
            async for chunk in request.stream():
                size += len(chunk)
                if size > _LOGIN_MAX_BODY:
                    over = True
                    break
                chunks.append(chunk)
            else:
                request._body = b"".join(chunks)
        if over:
            return JSONResponse(
                status_code=413,
                content=envelope(
                    "payload_too_large",
                    "Login request body exceeds 64KB limit"))
    return await call_next(request)


@app.middleware("http")
async def reject_oversized_bodies(request, call_next):
    """信任边界:大 body 在被读进内存之前拒绝(未认证可打的 OOM 面)。
    挡 Content-Length 声明的超限;chunked 传输的洞由路由内分块读再堵。"""
    if request.method == "POST" and request.url.path in _SIZE_CHECKED_PATHS:
        cl = request.headers.get("content-length")
        if cl and cl.isdigit() and int(cl) > MAX_UPLOAD_BYTES:
            # 直接响应不走 exception handler → 手写信封(与全局信封同形状);
            # #1769:400 bad_request → 413 payload_too_large(与登录帽同码)
            return JSONResponse(
                status_code=413,
                content=envelope(
                    "payload_too_large",
                    f"Request body exceeds {MAX_UPLOAD_BYTES // (1024*1024)}MB limit"))
    return await call_next(request)


# 守卫必须在最外层(票 #482):@app.middleware 与 add_middleware 都插到栈最
# 前,后定义者在最外。放在 reject_oversized_bodies 之后定义 = 守卫先跑,
# 任何其他中间件的应答都排在 404 面具之后。这是防御性顺序,不是「隐藏端点
# 此前被 400 穿帮」的修复——按代码,拒超大请求体只覆盖 _SIZE_CHECKED_PATHS
# 两条可见接口,隐藏端点的超大请求体此前与现在都拿不到 400(大小检查根本
# 不拦它们);但日后谁把隐藏端点加进 _SIZE_CHECKED_PATHS,面具仍先于 400
# 出现(tests/auth/test_middleware_order.py 用 monkeypatch 钉住该部署)。
@app.middleware("http")
async def public_demo_guard(request, call_next):
    if (not public_demo_enabled() or _is_demo_admin(request)
            or _carries_admin_credentials(request)):
        return await call_next(request)
    path = request.url.path
    if not path.startswith("/api/"):
        return await call_next(request)
    # 非 /api 路径全放;/api/version 由推导表判可见后自然放行。隐藏判定先算
    # 一次;预检形状的 OPTIONS(Origin + Access-Control-Request-Method 两头
    # 齐全,真 CORS 预检)不再是整体豁免(评审返工·必须改 1):隐藏或没有
    # 任何路由匹配都由守卫回 404 信封——「隐藏」与「不存在」在任何部署形态
    # 下同形;命中可见路由才放行给 CORS,可见面(查询接口)的预检行为不变。
    # 裸 OPTIONS 照旧按路径走既有判定,不留免验探测通道。
    hidden = _demo_path_hidden(request.app, path)
    if (request.method == "OPTIONS"
            and request.headers.get("origin")
            and request.headers.get("access-control-request-method")):
        if hidden is not False:
            # 信封与下方的 404 面具同形状(手工构造,理由同下方注释)
            return JSONResponse(
                envelope(ErrorCode.not_found.value, "Not Found"), status_code=404)
        return await call_next(request)
    if hidden:
        # 中间件在全局 exception handler 之外 → 手工构造信封(与全局信封同形状;
        # not_found 与 _HTTP_FALLBACK_CODE[404] 同串,与路由器真 404 不可区分)
        return JSONResponse(
            envelope(ErrorCode.not_found.value, "Not Found"), status_code=404)
    if path.startswith(_DEMO_HEADER_PREFIXES):
        # STIX 已改 fetch+blob(apiFetch 带 web header),与其他查询同规;
        # 跨源/无 header 的匿名 /stix 由路由层 api_key_dep(Q1-B)兑底。
        client_host = request.client.host if request.client else ""
        if client_host in ("127.0.0.1", "::1"):  # docker healthcheck 豁免
            return await call_next(request)
        if request.headers.get("x-ipradar-client") != "web":
            return JSONResponse(
                envelope(ErrorCode.forbidden.value, "Forbidden"), status_code=403)
    return await call_next(request)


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


async def _soft_scope(request: Request) -> frozenset[str]:
    """db-status 软解析:无效凭证不拒,只降级公开底线(计数条非鉴权面
    ——查询面已由 api_key_dep fail-closed,这里只保证私源计数不泄露)。"""
    if _ipdb_apikeys.keys_enabled():
        try:
            cred = await _ipdb_apikeys._bearer(request)
            if cred is not None:
                info = await _ipdb_apikeys.verify_key(cred.credentials)
                return _ipdb_registry.resolve_allowed(info.get("sources"))
        except ApiError:
            pass
        if _ipdb_apikeys._same_origin(request):
            try:
                info = await _ipdb_apikeys.resolve_web_identity()
                return _ipdb_registry.resolve_allowed(info["sources"])
            except ApiError:
                pass   # 种子行禁用:查询面已 fail-closed,计数条降公开底线
    return _ipdb_registry.resolve_allowed(None)


# Task 7 限流装饰器注:装饰器必须在路由装饰器**之下**(最靠近函数):
# @app.post 返回原函数,若 limit 放在路由装饰器之上,路由持有的是未包装
# 函数,限流永不生效(实证见 task-7-report)。两个 limit 装饰器叠放均生效
# (同名函数名下 slowapi 注册两套 Limit,最外层包装器一次检查全部);依赖先于
# 端点体执行,exempt_when/_sub_key 读 api_key_sub 时 api_key_dep 已设置完。
@app.post("/api/query/stream", dependencies=[*_QUERY_AUTH_DEPS],
          responses={"429": {"model": ErrorEnvelope,
                             "description": "rate limit exceeded"},
                     **_ERRS_READY},
          summary="Batch IP lookup (NDJSON stream)",
          description="Streaming NDJSON: one JSON object per input IP or "
          "recognized non-IP key line (domain/URL/hash, #678 B3), same "
          "shape as GET /api/lookup/{ip} (fields: ip/country/city/asn/as_name/"
          "ip_range/is_isp/threat/classifications/attributes/is_reserved,"
          "merged fields carry value+confidence+algorithm+sources). Each line "
          "is a complete lookup event; malformed input lines count as error "
          "events (error field set). HTTP-level errors (400/413/503) return the "
          "JSON error envelope instead of a stream. Terminal done events that "
          "carry an error string also carry a machine-readable code field "
          "(e.g. \"internal\").")
@_ipdb_ratelimit.keyed_query_limit()
@_ipdb_ratelimit.anon_batch_limit()
async def query_ips_stream(request: Request):
    # body 不走 FastAPI 自动解析(dict 形参会整包缓冲,chunked 无 CL 时
    # 中间件也挡不到)——流式封顶读完后自行解析,语义与原 body:dict 一致。
    body = await _read_body_capped(request, MAX_UPLOAD_BYTES)
    try:
        # jiter.from_json,不用 orjson:此路由曾是唯一用 orjson.loads 解析
        # 不可信输入(JSON 请求体)的点,PYSEC-2026-4403(loads 键哈希碰撞
        # 可绕鉴权)与 4405(loads 已释放 memoryview)当时在此成立;#1409(#1286 Q23 所有者
        # 裁:loads 面局部换 jiter、dumps 面保持 orjson;读数 docs/reports/
        # 2026-12-18-1286-serializer-bench/report.md)。jiter 0.20.1 pip-audit
        # 0 条公告;4403/4405 豁免保留(orjson 仍在依赖里,loads 面已不解析
        # 不可信输入)。体量小(≤ MAX_UPLOAD_BYTES 且只取 ips 字段),解析器
        # 速度差异可忽略;其余 orjson.dumps 出口(_stream/_lmdb)不在本票范围。
        # 语义对齐(#1409 工作日志逐项实测,2026-12-19,jiter 0.20.1):
        # NaN/Infinity 两边缺省都收、大整数都精确、非 str 键都拒——与
        # 上一版标准库 json.loads 一致;差异:无效 JSON/深嵌套/非法 UTF-8
        # 尾字节/孤立代理对转义,标准库抛 JSONDecodeError/UnicodeDecode
        # Error/RecursionError,jiter 统一抛 ValueError(嵌套上限 ~200 层
        # 即拒,比标准库早),都在下面的 except 里回 400,对外状态与文案
        # 不变。
        parsed = jiter.from_json(body)
    # jiter 各种坏输入统一 ValueError(含上一版 JSONDecodeError 覆盖的
    # 情形与深嵌套);UnicodeDecodeError/RecursionError 保留接 #1154 时代的
    # 路径,全部回 400。
    except (ValueError, UnicodeDecodeError, RecursionError):
        raise HTTPException(400, "Request body must be valid JSON")
    if not isinstance(parsed, dict):
        raise HTTPException(400, "Request body must be a JSON object")
    raw = parsed.get("ips", [])
    if not isinstance(raw, list):
        raise HTTPException(400, "'ips' must be a list")
    if not raw:
        raise HTTPException(400, "No IPs provided")
    if len(raw) > 100000:
        raise HTTPException(400, "Max 100,000 input lines per request")
    expansion = expand_inputs([str(x) for x in raw])
    if expansion.total > 500_000:
        raise HTTPException(
            400, f"Expanded size {expansion.total:,} exceeds 500,000 limit")
    return StreamingResponse(
        _stream._stream_lookup(expansion, _scope_fset(request),
                               route="/api/query/stream"),
        media_type="application/x-ndjson",
    )


def _decode_upload_text(content: bytes) -> str:
    """utf-8-sig = utf-8 并去掉开头 BOM(#1152:带 BOM 的 CSV 首键曾被判
    无效)。errors="ignore" 与原行为一致。
    (#1175 评审 P2-3:upload 路由只解码一次,text 同时喂行数检查和
    _upload_first_cols,不再解两遍。)"""
    return content.decode("utf-8-sig", errors="ignore")


def _decode_upload_lines(content: bytes) -> list[str]:
    return _decode_upload_text(content).strip().splitlines()


def _upload_first_cols(text: str, filename: str | None) -> tuple[list[str], int]:
    """take first CSV column if .csv (suffix compare case-insensitive,
    #1152:大写 .CSV 曾走整行路径), else whole line.
    返回 (首列或整行, csv_truncated_lines)。
    #991:.csv 用标准库 csv.reader 逐行解析(引号字段内的逗号不截断),
    不再 .split(",")[0] 硬切;首列之外仍有非空列的行计数,经 done 事件
    的可选字段 csv_truncated_lines 下发(纯单列批次 None,字节不变)。"""
    is_csv = bool(filename) and filename.lower().endswith(".csv")
    first_cols: list[str] = []
    csv_truncated_lines = 0
    if is_csv:
        # #991 评审 P1 引入;实测(#1175 收尾,2026-12-16,本仓 venv
        # Python 3.12)去掉 replace("\0", "") 后 NUL 用例仍 200——csv.reader
        # 已不再抛 NUL 错。去掉 NUL 仍保留:NUL 会混进键值,去掉后行为
        # 与旧逗号硬切时代一致;「NUL 不混进键值」由
        # test_upload_csv_nul_stripped_from_first_key 钉住。
        csv_content = text.replace("\0", "")
        try:
            # 直接迭代,不 list() 物化(#1175 修批 P1):16MB 匿名上传
            # 上限内全打逗号的 CSV 物化成列表会撑爆 2GB 内存;逐行处理,
            # csv.Error 抛出时已累计的计数丢弃、整单回 400。
            # 异常接住范围(#1175):csv.Error 含单字段超 131072 字符上限
            # 与未加引号字段里出现换行(裸 \r 二进制体,#1186 同族)等
            # 解析失败,原先没人接、匿名上传接口变 500。
            for row in csv.reader(io.StringIO(csv_content)):
                if not row:
                    continue
                key = row[0].strip()
                # #991 评审 P2-b:首列为空、余列非空的行也计数,
                # 与手册「第一列之后还有非空列的行随 csv_truncated_lines 报告」一致,
                # 不能先 continue 跳过导致漏计。
                if any(col.strip() for col in row[1:]):
                    csv_truncated_lines += 1
                if not key:
                    continue
                first_cols.append(key)
        except csv.Error:
            # 不带原因的通用文案(#1175 修批 P2):csv.Error 既含字段超长
            # 也含「未加引号字段里出现换行」(裸 \r 二进制体),指引缩短
            # 字段解决不了后者。
            raise HTTPException(
                400, "CSV could not be parsed: field too large or "
                "malformed line") from None
    else:
        for line in text.strip().splitlines():
            line = line.strip()
            if line:
                first_cols.append(line)
    return first_cols, csv_truncated_lines


@app.post("/api/upload/stream", dependencies=[*_QUERY_AUTH_DEPS],
          responses={"429": {"model": ErrorEnvelope,
                             "description": "rate limit exceeded"},
                     **_ERRS_READY},
          summary="Batch IP lookup from uploaded file (NDJSON stream)",
          description="Streaming NDJSON: same per-line lookup event shape as "
          "POST /api/query/stream (one JSON object per extracted IP or "
          "recognized non-IP key line, #678 B3). "
          "HTTP-level errors (400/413/503) return the JSON error envelope. "
          "Terminal done events that carry an error string also carry a "
          "machine-readable code field (e.g. \"internal\").")
@_ipdb_ratelimit.keyed_query_limit()
@_ipdb_ratelimit.anon_batch_limit()
async def upload_file_stream(request: Request, file: UploadFile = File(...)):
    content = await _read_upload_capped(file, MAX_UPLOAD_BYTES)
    text = _decode_upload_text(content)
    if len(text.strip().splitlines()) > 100000:
        raise HTTPException(400, "File exceeds 100,000 lines")
    # 首列 / 整行的解析在 _upload_first_cols(#991 + #1152 合流):
    # .csv 走标准库 csv.reader 取首列并计 csv_truncated_lines,其余取整行。
    first_cols, csv_truncated_lines = _upload_first_cols(text, file.filename)
    expansion = expand_inputs(first_cols)
    if expansion.total > 500_000:
        raise HTTPException(
            400, f"Expanded size {expansion.total:,} exceeds 500,000 limit")
    return StreamingResponse(
        _stream._stream_lookup(expansion, _scope_fset(request),
                               csv_truncated_lines=csv_truncated_lines or None,
                               route="/api/upload/stream"),
        media_type="application/x-ndjson",
    )


@app.get("/api/db-status", response_model=DbStatusOut,
          responses=_ERRS_422_500)
async def db_status(request: Request):
    # 软收窄(Task 5):计数条非鉴权面 —— 匿名/无效凭证降级公开底线,
    # 合法凭证按其集合;私源计数绝不向未点名者泄露。
    scope = await _soft_scope(request)
    status = await asyncio.to_thread(get_status, scope)
    # 全源禁用不是 warming:报 False 隐藏横幅,查询走 require_ready 的诚实报错
    status["warming_up"] = _cold_gate.blocking_reason() == _coldstart.REASON_WARMING
    status["auto_refresh"] = _auto_refresh_status()
    # #860:「(过期)」挂在整库更新时间后像整库旧了 → 前端改报「N 个源
    # 过期(名单)」。名单与 is_stale 同谓词、同收窄面 —— get_status 在
    # allowed 集合上一趟 health() 顺手算出(修批 P2-3;名单若取全注册表,
    # 私源名会向未点名者泄露)。这里只做截断([:5])与总数,不再跑 health()。
    stale_full = status["stale_sources"]
    status["stale_source_count"] = len(stale_full)
    status["stale_sources"] = stale_full[:5]
    # #1985:物化落后源数(谓词 needs_convert:ptr 缺失 / .rev 过代 /
    # 数据变;与 stale_source_count 的下载鲜度口径不同,也不等于
    # warming_up 的冷启动门和任务 done 计数)。与 stale_source_count /
    # failure_source_count_7d 同一道软收窄 —— 按 scope 过滤,私源计数
    # 不向未点名者泄露(review-1990 P1-1)。只回计数不回名单:队列名单
    # 信息价值低(逐源标记归源状态页另票)。评审 P2-2:公开端点、容器
    # 健康检查地址(docker healthcheck 每 30 秒打一次),判定每源 3–9 次
    # 文件系统调用,读侧 OSError 不降级成 500 —— to_thread + 兜错,失败
    # 打 WARNING、字段回 null(前端按「不显」处理),其余 status 面不受
    # 影响(同下方 failure_summary 段的理由)。成本实测:开发机(i9/32GB)
    # 100 次中位 3.7 ms、p90 4.5 ms、max 23.1 ms(量时 96 启用源中 70 个
    # 待重建,多数在 ptr.exists() 早退 —— 稳态全路径只会更贵);生产机
    # (机械盘)未量。
    try:
        status["rebuild_pending_count"] = await asyncio.to_thread(
            lambda: sum(1 for s in _ipdb_registry.enabled_sources()
                        if s.name in scope
                        and _ipdb_registry.needs_rebuild_of(s)))
    except Exception:
        logging.getLogger("uvicorn.error").warning(
            "db_status: sources_needing_rebuild read failed; reporting null",
            exc_info=True)
        status["rebuild_pending_count"] = None
    # #1564:近 7 天失败面(与 stale_sources 同一道软收窄 —— allowed=
    # scope,私源失败不向未点名者泄露;名单截前 20 条,总数单列)。读数
    # 来自 alerts.db 的 failure_events 持久账(默认只数硬失败 soft=0)。
    import time as _time
    # 评审 P2-3:公开端点、前端每 5 分钟轮询,读侧撞锁/库错不降级成 500
    # ——按「无证据即无话」回空,警告留容器日志。仅这一段兑错,其余
    # status 面不受影响。
    try:
        summary = await asyncio.to_thread(
            _ipdb_alerts.failure_summary, _time.time(), 7 * 86400, scope)
    except Exception:
        logging.getLogger("uvicorn.error").warning(
            "db_status: failure_summary read failed; reporting empty",
            exc_info=True)
        summary = {"recent_failures": [], "failure_source_count_7d": 0,
                   "failure_ledger_since": None}
    status["recent_failures"] = summary["recent_failures"][:20]
    status["failure_source_count_7d"] = summary["failure_source_count_7d"]
    # 评审 P2-4:账的起点(部署后头几天窗口不完整,0 ≠ 满窗零失败)。
    status["failure_ledger_since"] = summary.get("failure_ledger_since")
    # #1048 D2:解析器与折索引状态块(纯读内存;模型见 _api_models.ResolverStatusOut)
    status["resolver"] = _ipdb_dns_round.current_status_snapshot()
    return status


def _offline_enabled_names():
    """Names of enabled offline sources (candidates for batch update)."""
    from ipdb._registry import enabled_sources
    return [s.name for s in enabled_sources()]


@app.post("/api/update-db", response_model=UpdateDbOut,
           dependencies=[*_ADMIN_DEPS],
           responses=_ERRS_422_500)
async def update_db():
    """Refresh ALL enabled offline sources, regardless of staleness.

    Every source is re-downloaded and rebuilt. The MemoryValve gates rebuild
    concurrency (target_capacity adapts to available memory), so a full batch
    no longer risks OOM the way it did before the valve. Returns
    ``refreshed=0`` only when there are no enabled offline sources at all.
    """
    names = _offline_enabled_names()
    if not names:
        return {"batch_id": None, "refreshed": 0}
    bid = manager.enqueue_batch(names)
    return {"batch_id": bid, "refreshed": len(names)}


@app.post("/api/update-db/cancel", response_model=AckOut,
           dependencies=[*_ADMIN_DEPS],
           responses=_ERRS_422_500)
async def update_db_cancel():
    # #2014 评审 P1-1:取消路由仍调公开的 cancel_batch()(缺省 None =
    # 活跃批;无活跃批 = batchless abort,清在飞单源任务)——前端 Abort
    # 对单源更新是真实按钮,行为与改造前逐位一致。
    manager.cancel_batch()
    return {"ok": True}


@app.post("/api/update-db/pause", response_model=AckOut,
           dependencies=[*_ADMIN_DEPS],
           responses=_ERRS_422_500)
async def update_db_pause():
    manager.pause()
    return {"ok": True}


@app.post("/api/update-db/resume", response_model=AckOut,
           dependencies=[*_ADMIN_DEPS],
           responses=_ERRS_422_500)
async def update_db_resume():
    manager.resume()
    return {"ok": True}


# ── 反查(#1032 K2)─────────────────────────────────────────────
# 两个路由必须写在 /api/lookup/{ip} 之前:Starlette 按声明顺序匹配,
# 写在后面会被动态段吃掉(by-family 被当 IP,回 400 invalid_ip)。

def _paging_window(request: Request) -> tuple[int, int]:
    """统一关系端点与反查两路由共用的 offset / limit 解析(#1054 R2
    抽出;_reverse_paging 在它上面加 exclude,不复制)。
    每页上限按「这次请求带没带 key」在路由层夹:匿名 50、带 key 200
    (2026-12-10 裁决第四轮第 7 条);Registry.reverse_lookup 只守硬上
    限 200。limit 超上限夹到上限不报错;<1 / 非整数 400 invalid_key;
    offset 缺省 0,<0 / 非整数 400 invalid_key。回应里的 limit 恒为夹
    后的值。"""
    cap = 50 if getattr(request.state, "api_key_sub", None) is None else 200
    raw = request.query_params.get("limit")
    if raw is None:
        limit = cap
    else:
        try:
            limit = int(raw, 10)
        except ValueError:
            raise ApiError(ErrorCode.invalid_key,
                           f"invalid limit: {raw}") from None
        if limit < 1:
            raise ApiError(ErrorCode.invalid_key,
                           f"invalid limit: {raw}")
        limit = min(limit, cap)
    raw = request.query_params.get("offset")
    if raw is None:
        offset = 0
    else:
        try:
            offset = int(raw, 10)
        except ValueError:
            raise ApiError(ErrorCode.invalid_key,
                           f"invalid offset: {raw}") from None
        if offset < 0:
            raise ApiError(ErrorCode.invalid_key,
                           f"invalid offset: {raw}")
    return offset, limit


def _reverse_paging(request: Request) -> tuple[int, int, str | None]:
    """反查两个路由共用的 offset / limit / exclude 解析(#1032 §6.5;
    #1054 起分页半段抽到 _paging_window 与统一关系端点共用)。exclude
    必须是规范键(recognize 后 value 原样回来)。"""
    offset, limit = _paging_window(request)
    raw = request.query_params.get("exclude")
    if raw is None:
        return offset, limit, None
    k = _ipdb_keys.recognize(raw)
    if k is None or k.value != raw:
        raise ApiError(ErrorCode.invalid_key,
                       f"exclude must be a canonical key: {raw}")
    return offset, limit, k.value


@app.get("/api/lookup/by-family", response_model=ReverseLookupOut,
          response_model_exclude_none=True,
          dependencies=[*_QUERY_AUTH_DEPS],
          responses={"400": {"model": ErrorEnvelope,
                             "description": "missing or invalid name / "
                                            "offset / limit / exclude"},
                     "429": {"model": ErrorEnvelope,
                             "description": "rate limit exceeded"},
                     **_ERRS_READY})
@_ipdb_ratelimit.keyed_query_limit()
@_ipdb_ratelimit.anon_reverse_limit()
async def lookup_by_family(request: Request):
    """按家族名反查(#1032):列出带这个恶意软件家族名的键。入口名 =
    请求原串一字不差(不去空白、不改大小写,规则一);只回键、键型、
    来源、末见,不带判定。数据来自各带证据索引的源的反查索引(K1,#1031)。"""
    name = request.query_params.get("name")
    if not name:
        raise ApiError(ErrorCode.invalid_key,
                       "missing or empty name parameter")
    # 这两种名字建索引时就没收(规则十措施一),提前 400,不碰库。
    if "\x00" in name or len(name.encode("utf-8")) > \
            _ipdb_revindex._MAX_NAME_BYTES:
        raise ApiError(ErrorCode.invalid_key,
                       "name contains NUL or exceeds 65535 bytes")
    offset, limit, exclude = _reverse_paging(request)
    # 键库读走线程(与 lookup_by_key 同款,不堵事件循环)
    result = await asyncio.to_thread(
        _ipdb_registry.reverse_lookup, "family", name,
        offset=offset, limit=limit,
        allowed_sources=_scope_fset(request), exclude=exclude)
    result.pop("dropped", None)     # 只写日志,不进回应(#1032 §4.1)
    result["mode"] = "family"
    result["group"] = {"name": name}
    return result


@app.get("/api/lookup/by-domain", response_model=ReverseLookupOut,
          response_model_exclude_none=True,
          dependencies=[*_QUERY_AUTH_DEPS],
          responses={"400": {"model": ErrorEnvelope,
                             "description": "q is not a domain or URL, or "
                                            "invalid offset / limit / exclude"},
                     "429": {"model": ErrorEnvelope,
                             "description": "rate limit exceeded"},
                     **_ERRS_READY})
@_ipdb_ratelimit.keyed_query_limit()
@_ipdb_ratelimit.anon_reverse_limit()
async def lookup_by_domain(request: Request):
    """按主域名反查(#1032):列出 q 的主域名名下被检举过的全部键。
    两个端点都不接受 IP 地址(设计稿 §3.1);q 算不出主域名回 200
    no_domain(不碰库)。算主域名只此一处调 host_registrable(规则四:
    算主域名的函数只此一份),结果原样传给 Registry。"""
    q = (request.query_params.get("q") or "").strip()
    if not q:
        raise ApiError(ErrorCode.invalid_key,
                       "missing or empty q parameter")
    try:
        ipaddress.ip_address(q)
    except ValueError:
        pass
    else:
        raise ApiError(ErrorCode.invalid_key,
                       "IP addresses are not accepted for reverse lookup")
    key = _ipdb_keys.recognize(q)
    if key is None:
        raise ApiError(ErrorCode.invalid_key, f"unrecognized key: {q}")
    if key.type == "hash":
        raise ApiError(ErrorCode.invalid_key,
                       "hash keys have no hostname")
    # #1371:按类型总开关——by-domain 按域名类型判(decisions.md 接口约定
    # 4:输入是 URL 也算域名查询),输入不判 url 开关。
    _ensure_key_type_enabled("domain")
    offset, limit, exclude = _reverse_paging(request)
    domain, why = _ipdb_revindex.host_registrable(key.type, key.value)
    if why != "ok" or domain is None:
        # 入口名算不出来:告诉调用方「查的是这个键」(q 的规范形),
        # 不碰任何库(#1032 §6.2 第 4 步)。
        return ReverseLookupOut(
            mode="registrable_domain",
            group=ReverseGroupOut(name=key.value),
            status="no_domain",
            total=0, offset=offset, limit=limit, returned=0,
            items=[], sources=[],
            psl_version=PslVersionOut(current=_ipdb_psl.PSL_VERSION))
    result = await asyncio.to_thread(
        _ipdb_registry.reverse_lookup, "domain", domain,
        offset=offset, limit=limit,
        allowed_sources=_scope_fset(request), exclude=exclude)
    result.pop("dropped", None)
    result["mode"] = "registrable_domain"
    result["group"] = {"name": domain}
    return result


@app.get("/api/lookup/related", response_model=RelatedLookupOut,
          response_model_exclude_none=True,
          dependencies=[*_QUERY_AUTH_DEPS],
          responses={"400": {"model": ErrorEnvelope,
                             "description": "missing or invalid q / kind / "
                                            "offset / limit"},
                     "429": {"model": ErrorEnvelope,
                             "description": "rate limit exceeded"},
                     **_ERRS_READY})
@_ipdb_ratelimit.keyed_query_limit()
@_ipdb_ratelimit.anon_reverse_limit()
async def lookup_related(request: Request):
    """统一关系端点(#678 关系层 R2,#1054;设计
    docs/reports/2026-12-11-678-design-backlog/relations/design.md §4,
    查询层 ipdb/_related.py)。四种查询对象同一个入口,一次回所有适用的
    关系种类(各带状态与一页条目);要翻某一种的后续页带 kind=/offset=/
    limit=。关系不传判决,条目上的对象都能直接喂给 GET /api/lookup?q=;
    限流与两个反查端点共用桶(匿名 6/min、带 key 60/min),不新开。
    路由必须声明在 /api/lookup/{ip} 之前(Starlette 按声明序匹配,
    写在后面会被动态段吃掉,同 by-family / by-domain 两路由的注释)。"""
    q = request.query_params.get("q")
    target = _ipdb_related.recognize_target(q)
    if target is None:
        raise ApiError(ErrorCode.invalid_key, f"unrecognized key: {q}")
    # #1371:按类型总开关——按识别出的目标类型判;ipv4/ipv6 永不拦
    # (decisions.md 接口约定 4)。
    if target.type not in ("ipv4", "ipv6"):
        _ensure_key_type_enabled(target.type)
    kind = request.query_params.get("kind")
    if kind is None:
        # 概览模式不带翻页参数(每组固定回一页前 20 条);带了就拒,
        # 免得调用方误以为翻的是全部种类的合并清单。
        if "offset" in request.query_params or "limit" in request.query_params:
            raise ApiError(ErrorCode.invalid_key,
                           "offset and limit require kind")
        offset, limit = 0, _ipdb_related.DEFAULT_GROUP_LIMIT
    else:
        kind = kind.strip()
        if not kind or kind not in _ipdb_related.applicable_kinds(target):
            raise ApiError(ErrorCode.invalid_key,
                           f"kind not applicable: {kind}")
        offset, limit = _paging_window(request)
    return await asyncio.to_thread(
        _ipdb_related.query_related, target, kind=kind, offset=offset,
        limit=limit, allowed_sources=_scope_fset(request))


@app.get("/api/lookup/{ip}", response_model=LookupResultOut,
          dependencies=[*_QUERY_AUTH_DEPS],
          responses={"400": {"model": ErrorEnvelope,
                            "description": "invalid IP address"},
                     "429": {"model": ErrorEnvelope,
                             "description": "rate limit exceeded"},
                     **_ERRS_READY})
@_ipdb_ratelimit.keyed_query_limit()
@_ipdb_ratelimit.anon_lookup_limit()
async def lookup_single(request: Request, ip: str):
    """Single IP lookup — same shape as POST /api/query results[0].

    confidence (0-100) is a log-odds posterior: per-source reliability becomes a
    symmetric logit coefficient, decays with a 60-day half-life, and coefficients
    fuse additively within each classification_type group
    (design: docs/superpowers/specs/2026-08-29-scoring-fusion-design.md §3).
    confidence == 0 on a field means no source reported it — absence of
    evidence, not proof of innocence. Qualifiers: scalar fields (country/asn)
    have no first_seen → no decay and fuse per candidate value with a
    background mass; city/ip_range keep legacy semantics.
    """
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        raise ApiError(ErrorCode.invalid_ip, f"invalid IP address: {ip}")
    # #934:GET 单查走批次同一个缓存入口 _batch_pool.single_lookup(同一份
    # LRU、同一套键与新鲜度语义);owner 裁 2026-12-06:单查允许返回缓存值。
    result = await asyncio.to_thread(_batch_pool.single_lookup, ip,
                                     _scope_fset(request))
    # #940:缓存键已归一化(见 single_lookup),缓存对象的 ip 是首次算出时
    # 的规范形式;对外回显保留请求原串(owner 裁 ①)。
    out = result.to_dict()
    out["ip"] = ip
    return out


def _key_related(key) -> list[dict]:
    """related 列表(#678 契约 §3,切法一只有 0 或 1 条):键是域名
    → 取键本身当主机名;键是 URL → 取 URL 的主机名。文件哈希恒 []。
    主机名 / IP / 各段全数字的排除与主域名计算在 _related.subdomain_parent
    (规则四「算主域名的函数只此一份」;#1054 R2 起本函数只是把判定
    抽到 _related.py,与统一关系端点的 subdomain-of 组共用同一份,
    test_parity_with_key_related 照旧钉着两处一致);那里也管「注册域
    等于主机名本身就是没有关系」这一条。"""
    parent = _ipdb_related.subdomain_parent(key.type, key.value)
    if parent is None:
        return []
    # 时间/观察数/触发器切法一恒 null(关系层存储是切法二)
    return [{"type": "domain", "value": parent,
             "relation": "subdomain-of", "first_seen": None,
             "last_seen": None, "observations": None, "trigger": None}]


def build_lookup_key_out(*, key_type: str, key_value: str, raw: str,
                         result: dict, related: list[dict],
                         related_objects: list[dict],
                         resolver: ResolverOut | None = None,
                         resolutions: ResolutionsOut | None = None,
                         ) -> LookupKeyOut:
    """GET /api/lookup?q= 的响应体(#678 B3);老端点和新端点共用(设计 6.6,
    A2 抽出,任务书 §4.4)。result:IP 键 = LookupResult.to_dict() 且已把
    ip 换成请求原串;非 IP 键 = lookup_key 返回的字典且已填 key_type / raw。
    resolver(#1048 D4 并入时加):GET /api/lookup?q= 传真状态(_resolver_out);
    不传 = 解析器没接入时的占位(off 态七键,见 _resolver_off_placeholder;
    两个端点现在都传真状态,走 _lookup_key_out)。resolutions:只对
    域名 / URL 传;None = 不带这个键(路由上 exclude_unset,传 None 会出
    "resolutions": null)。"""
    fields = dict(
        key=KeyRefOut(type=key_type, value=key_value, raw=raw),
        result=result,
        related=related,
        related_objects=related_objects,
        resolver=(resolver if resolver is not None
                  else _resolver_off_placeholder()),
    )
    if resolutions is not None:
        fields["resolutions"] = resolutions
    return LookupKeyOut(**fields)


def _lookup_key_out(key_type: str, key_value: str, raw: str, result: dict,
                     related: list[dict], related_objects: list[dict],
                     key=None,
                     allowed_sources: frozenset[str] | None = None
                     ) -> LookupKeyOut:
    """GET /api/lookup?q= 与 GET /api/stix/bundle 共用的装配(#1048 D4 并入
    master 时定,设计 6.6「原样块 = 接口 JSON 整份」):解析器状态取同一份
    快照;resolutions 只在给了识别出的查询对象(域名 / URL)时构造,IP 键
    与文件哈希不带这个键。快照与名单查询纯读内存;resolutions 落到
    not_in_scope 时慢路可能问键库(修批2 建议改1),调用方一律放
    asyncio.to_thread,不堵事件循环;allowed_sources 传请求的源范围
    (_scope_fset),盖满匿名可见源时慢路直接不问(同修批2)。"""
    snap = _ipdb_dns_round.current_status_snapshot()
    resolutions = None if key is None else _key_resolutions(
        key, result, snap, allowed_sources)
    return build_lookup_key_out(
        key_type=key_type, key_value=key_value, raw=raw, result=result,
        related=related, related_objects=related_objects,
        resolver=_resolver_out(snap), resolutions=resolutions)


def lookup_key_out_dict(out: LookupKeyOut) -> dict:
    """LookupKeyOut → JSON 形状的字典;值与 FastAPI 的响应体相等(门 6a
    钉),键序同模型字段序。路由上是 response_model_exclude_unset=True
    (#1048 D4:没构造的键不出),这里也按「只输出赋过值的字段」转——否则
    IP 键会多出一个 "resolutions": null,原样块就和接口 JSON 不相等了。"""
    return json.loads(out.model_dump_json(exclude_unset=True))


def _resolver_out(snap: dict) -> ResolverOut:
    """解析器状态快照 → GET /api/lookup?q= 的 resolver 块(#1048 D4,
    主会话裁定①):旧两键由 state 推出(configured = state 不属
    {off, invalid};reachable 仅 ok→true、unreachable→false,其余
    null),后五键原样透传——去掉前两键后与 /api/db-status 的
    resolver 逐键相等(同源,不另算一份)。纯读内存。"""
    state = snap.get("state", "off")
    reachable = {"ok": True, "unreachable": False}.get(state)
    return ResolverOut(
        configured=state not in ("off", "invalid"),
        reachable=reachable,
        state=state,
        checked_at=snap.get("checked_at"),
        next_round_at=snap.get("next_round_at"),
        index=snap.get("index"),
        last_round=snap.get("last_round"),
    )


def _resolver_off_placeholder() -> ResolverOut:
    """解析器没接入时 build_lookup_key_out 的占位(修批2 建议改3;
    #1100 建议改1,2026-12-15):off 态七键。index 必须给合法字典——
    ResolverOut.index 是必填的 ResolverIndexOut,传 None 构造就抛
    ValidationError(评审人实测,修批2 建议改3)。index 与 last_round
    取自同一个折索引的实时值,和 _dns_round.status_snapshot 取这两样
    的两行写法一致,所以同一部署下与 /api/db-status 的 off 态逐键
    相同;以前 last_round 写死 None,盘上有旧轮记录时两处对不上
    (D4 复审 review-report-D4-fix2 §8 建议改1)。索引还没读完就
    照实报 loading,不冒充 ready。纯读内存(stats / last_round_summary
    都是 O(1)),不读盘。"""
    idx = _ipdb_dns_obs.get_default_index()
    return _resolver_out({"state": "off", "checked_at": None,
                          "next_round_at": None,
                          "index": idx.stats(),
                          "last_round": idx.last_round_summary()})


def _result_has_evidence(result: dict) -> bool:
    """单查结果里有没有证据(#1048 D4)。任务书 §3.2 写
    result.get("evidence"),但单查结果的证据键是 classifications(没有
    顶层 evidence 键)——按前端证据段的同一判据(detected / details /
    malware_names 任一非空)算;「证据命中但不在上轮名单 → pending」
    由变异 M3 的用例钉住。注意:这个结果已按调用方密钥的源范围过滤,
    resolutions 的 pending 判据不能直接用它(修批 P1-2,见
    _key_in_evidence)。"""
    for ca in (result.get("classifications") or {}).values():
        if ca.get("detected") or ca.get("details") or ca.get("malware_names"):
            return True
    return False


def _key_in_evidence(key, result: dict, host: str | None,
                     allowed_sources: frozenset[str] | None = None) -> bool:
    """「证据在不在」存在性检查(#1048 D4 修批 P1-2):resolutions 的
    pending 判据只问证据在不在,不走打分融合,也不看按调用方密钥源
    范围过滤后的结果——解析轮收集名单扫的是「启用且不是私源」的带证据索引的源(_dns_round._default_sources_fn,D3b 7e4979b3 起两边同口径;
    对齐出处 = D4 复审建议改第 4 条,2026-12-12),不按某把密钥的
    范围裁剪;只授权了部分源的密钥,查别的公开源有证据的名字也该报
    pending(而不是 not_in_scope)。源集合 = 匿名访客能看到的源
    (resolve_allowed(None),自然不含私源——私源的名字不会经 pending
    泄露)里 has_keys 为真的,逐个 query_key,任一返回非空即在。URL
    用原 URL 和提取出的主机域名各问一遍(源可能只记了域名没记完整
    URL)。调用方 result 里已有证据时直接算在,省一遍源循环;只有没有
    证据时才走这条慢路。

    修批2(D4 复审,2026-12-12)两处加固:①query_key 抛异常记
    warning、当这个源没命中,继续问下一个——与主结果路
    (_registry.lookup_key_with_input)同待遇,展示用的附加块不能弄丢
    整份响应;②调用方源范围已盖满全部匿名可见源时(allowed_sources
    ⊇ resolve_allowed(None),即无范围限制的匿名访客)不再问——主结果
    已把同一批源问过一遍,没证据时慢路只可能回「不在」,白跑。例外:
    URL 键且主机与原串不同——主路只拿 URL 原串问过,慢路还要拿主机
    域名问一遍(修批 P1-2② 的钉子用例 test_pending_via_url_host_
    evidence 就是这条),这种情况照旧问——只问主机域名,范围盖满时
    主路已拿原串问过同一批源;范围受限的调用方原串照旧问
    (#1100 建议改2)。allowed_sources=None =
    旧调用方(不跳过,照旧问)。"""
    if _result_has_evidence(result):
        return True
    anon_visible = _ipdb_registry.resolve_allowed(None)
    url_host_extra = (key.type == "url" and host is not None
                      and host != key.value)
    full_scope = (allowed_sources is not None
                  and anon_visible <= allowed_sources)
    if full_scope and not url_host_extra:
        return False
    # 范围盖满时主路已拿原键问过下面这批源里的每一个
    # (_registry.lookup_key_with_input 用同一个过滤),再问是同一个
    # 查询,只补主机名;范围受限或 allowed_sources=None 的调用方,
    # 主路可能没问过带证据的源,原键照旧问(#1100 建议改2)
    keys = [] if full_scope else [key.value]
    if url_host_extra:
        keys.append(host)
    for s in _ipdb_registry.enabled_sources():
        if not getattr(s, "has_keys", False) or s.name not in anon_visible:
            continue
        for k in keys:
            try:
                hit = s.query_key(k)
            except Exception as e:
                logging.getLogger(__name__).warning(
                    f"{s.name} query_key failed for {k}: {e}")
                continue
            if hit:
                return True
    return False


def _key_resolutions(key, result: dict, resolver_snap: dict,
                     allowed_sources: frozenset[str] | None = None
                     ) -> ResolutionsOut | None:
    """域名 / URL 的 resolutions 块(#1048 D4,任务书 §3.2):读逻辑
    直接调 DnsObsIndex.query_name,不新写一份。文件哈希与 IP 返回 None
    (响应不带 resolutions 键)。URL 主机取不出(IP 字面量等)→
    not_applicable,照原键问;问得到的七态原样透传(含第七态 error),
    next_round_at 从解析器状态快照插到 last_round_at 之后,拼定死
    九键序。pending 判据(证据在不在)走 _key_in_evidence(修批
    P1-2:不看调用方源范围过滤后的结果;URL 主机域名一并问)。

    慢路惰性(D4 修批2 建议改1,2026-12-12):in_evidence_store 只在
    七态落到 not_in_scope 时才可能改判 pending(有记录 / loading /
    error / not_applicable / 名单命中都不看它),所以先不带它判一遍,
    只有真落到 not_in_scope 才去问源——那四种情况一次都不问。"""
    if key.type not in ("domain", "url"):
        return None
    not_applicable = False
    host = None
    if key.type == "domain":
        target = key.value
    else:
        host, _why = _ipdb_revindex.host_of("url", key.value)
        if host is None:                  # 主机直接是 IP 字面量等
            target = key.value
            not_applicable = True
        else:
            target = host
    idx = _ipdb_dns_obs.get_default_index()
    q = idx.query_name(target, not_applicable=not_applicable,
                       history_limit=50)
    if q["state"] == "not_in_scope" and _key_in_evidence(
            key, result, host, allowed_sources):
        q = idx.query_name(target, in_evidence_store=True,
                           not_applicable=not_applicable, history_limit=50)
    return ResolutionsOut(
        name=q["name"],
        state=q["state"],
        last_round_at=q.get("last_round_at"),
        next_round_at=resolver_snap.get("next_round_at"),
        window_days=q["window_days"],
        total=q["total"],
        history_total=q["history_total"],
        records=q["records"],
        # 显式传参:exclude_unset 下 None 也恒输出第九键 "resolver": null
        # (与 last_round_at / next_round_at 同口径;#1051 D5)
        resolver=q.get("resolver"),
    )


@app.get("/api/lookup", response_model=LookupKeyOut,
          response_model_exclude_unset=True,
          dependencies=[*_QUERY_AUTH_DEPS],
          responses={"400": {"model": ErrorEnvelope,
                            "description": "unrecognized key"},
                     "429": {"model": ErrorEnvelope,
                             "description": "rate limit exceeded"},
                     **_ERRS_READY})
@_ipdb_ratelimit.keyed_query_limit()
@_ipdb_ratelimit.anon_lookup_limit()
async def lookup_by_key(request: Request):
    """单键查询(#678 切法一 B3,契约 cut1/api-contract.md §3):通吃
    ipv4/ipv6/domain/url/hash 五种键。IP 键 result 与 GET /api/lookup/{ip}
    同形(同一条 _batch_pool.single_lookup 路,#940 同款回显原串);
    其他键走 Registry.lookup_key(B2),key_type/raw 由本层填。鉴权、
    限流、演示站前缀(/api/lookup 已在 _DEMO_HEADER_PREFIXES)与老单查
    端点相同。"""
    q = (request.query_params.get("q") or "").strip()
    if not q:
        raise ApiError(ErrorCode.invalid_key, "missing or empty q parameter")
    scope = _scope_fset(request)   # 只算一次,后面处处用它(#1100 建议改3)
    try:
        addr = ipaddress.ip_address(q)
    except ValueError:
        key = _ipdb_keys.recognize(q)
        if key is None:
            raise ApiError(ErrorCode.invalid_key, f"unrecognized key: {q}")
        _ensure_key_type_enabled(key.type)   # #1371:按类型总开关(403)
        # 键库读走线程(与 IP 单查同款,不堵事件循环)
        result = await asyncio.to_thread(_ipdb_registry.lookup_key, key.value,
                                         allowed_sources=scope)
        result["key_type"] = key.type
        result["raw"] = key.raw
        # 关系对象同样走线程(#1017 B2):首次调用要读一份原始文件建内存
        # 索引,不能堵事件循环;related_objects 恒在,没有就是 []。
        rel_objects = await asyncio.to_thread(_ipdb_registry.related_objects,
                                              result,
                                              allowed_sources=scope)
        # 解析器状态与解析记录(#1048 D4)走 _lookup_key_out(与新端点同一份);
        # 慢路可能读键库,放线程(同上,不堵事件循环;修批2 建议改1)
        return await asyncio.to_thread(
            _lookup_key_out, key.type, key.value, key.raw, result,
            _key_related(key), rel_objects, key=key,
            allowed_sources=scope)
    key_type = "ipv6" if addr.version == 6 else "ipv4"
    result = await asyncio.to_thread(_batch_pool.single_lookup, q, scope)
    out = result.to_dict()
    out["ip"] = q   # #940 同款:回显请求原串
    rel_objects = await asyncio.to_thread(_ipdb_registry.related_objects, out,
                                          allowed_sources=scope)
    # IP 键不带 resolutions(慢路不存在),装配同样放线程(同函数内其他
    # 键库读取同待遇;修批2 建议改1)
    return await asyncio.to_thread(_lookup_key_out, key_type, addr.compressed,
                                   q, out, [], rel_objects)


def _related_stix_fetcher(
        allowed_sources: frozenset[str] | None = None):
    """STIX 导出追加对象用的取数回调(#1017 B2):合成声明了
    has_related_objects 的启用源的 stix_objects(ids);allowed_sources
    限定本次请求的源范围(fix-B2 ③:取数不越过请求范围,与查询同口径);
    端点不认识 extra.group_stix_id 这类键名,键名只存在于源模块里(设计
    §5)。"""
    srcs = [s for s in _ipdb_registry.enabled_sources()
            if getattr(s, "has_related_objects", False)
            and (allowed_sources is None or s.name in allowed_sources)]

    def fetch(ids):
        out: dict[str, dict] = {}
        for s in srcs:
            for oid, obj in s.stix_objects(ids).items():
                out.setdefault(oid, obj)
        return out

    return fetch


async def _stix_by_ip(ip: str, request: Request) -> dict:
    """IP 键 STIX 导出主体(#678 B4:从 lookup_stix 提出的无装饰器内部
    函数,老端点与 GET /api/stix 的 IP 分支共用;行为与原函数体逐字
    相同,老端点对外不变)。"""
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        raise ApiError(ErrorCode.invalid_ip, f"invalid IP address: {ip}")
    from ipdb._stix_export import to_stix_bundle

    # #934:同 lookup_single —— 走批次缓存入口(STIX 需要 typed result 的
    # .error/.is_reserved,缓存对象即 LookupResult)。
    result = await asyncio.to_thread(_batch_pool.single_lookup, ip,
                                     _scope_fset(request))
    # #940:同 lookup_single —— 缓存键归一化、导出回显本次请求串;
    # dataclasses.replace 浅拷贝,不碰共享缓存对象。
    result = dataclasses.replace(result, ip=ip)
    if result.error:
        raise HTTPException(400, result.error)
    if result.is_reserved:
        raise HTTPException(400, "reserved address: no threat intel")

    bundle = to_stix_bundle(result)
    if bundle is None:
        raise HTTPException(
            501,
            "STIX export unavailable: stix2 missing from this trimmed build "
            "(the image ships it pre-installed)",
        )
    return bundle


@app.get("/api/lookup/{ip}/stix", response_model=dict,
          dependencies=[*_QUERY_AUTH_DEPS],
          responses={"400": {"model": ErrorEnvelope,
                            "description": "invalid/reserved IP"},
                     "429": {"model": ErrorEnvelope,
                             "description": "rate limit exceeded"},
                     "501": {"model": ErrorEnvelope,
                             "description": "stix2 missing from a trimmed build "
                                            "(the image ships it pre-installed)"},
                     **_ERRS_READY})
@_ipdb_ratelimit.keyed_query_limit()
@_ipdb_ratelimit.anon_lookup_limit()
async def lookup_stix(request: Request, ip: str):
    """Single IP STIX 2.1 Bundle export."""
    return await _stix_by_ip(ip, request)


@app.get("/api/stix", response_model=dict,
          dependencies=[*_QUERY_AUTH_DEPS],
          responses={"400": {"model": ErrorEnvelope,
                            "description": "missing or unrecognized key / "
                                           "reserved IP"},
                     "429": {"model": ErrorEnvelope,
                             "description": "rate limit exceeded"},
                     "501": {"model": ErrorEnvelope,
                             "description": "stix2 missing from a trimmed build "
                                            "(the image ships it pre-installed)"},
                     **_ERRS_READY})
@_ipdb_ratelimit.keyed_query_limit()
@_ipdb_ratelimit.anon_lookup_limit()
async def stix_by_key(request: Request):
    """键 STIX 2.1 Bundle 导出(#678 B4,契约 cut1/api-contract.md §4):
    IP 键 = 老端点 GET /api/lookup/{ip}/stix 的输出,再在有 Ransomware.live
    证据时追加发布者对象与我们产的关系(B2);域名 / URL / 文件哈希走
    Registry.lookup_key(B2)+ to_stix_bundle_for_key(键对象用库规范
    确定性 id;注册域关系一条 related-to),同样追加。鉴权、限流、
    演示站前缀与老 STIX 端点同构。"""
    q = (request.query_params.get("q") or "").strip()
    if not q:
        raise ApiError(ErrorCode.invalid_key, "missing or empty q parameter")
    try:
        addr = ipaddress.ip_address(q)
    except ValueError:
        addr = None
    else:
        # IP 键:老结果字典拿到后再追加(#1017 B2)。_stix_by_ip 本身不动
        #(老端点 GET /api/lookup/{ip}/stix 字节不变;非法 / 保留地址仍由
        # 它先执 400),这里单独再取一次 result —— 走同一份 LRU 缓存,只
        # 是 to_dict 现造一份;related_objects 为空时 append 原样返回,
        # 输出与老端点相同。
        bundle = await _stix_by_ip(q, request)
        result = await asyncio.to_thread(_batch_pool.single_lookup, q,
                                         _scope_fset(request))
        out = result.to_dict()   # fix-B2 ⑩:to_dict 只算一次
        rel_objects = await asyncio.to_thread(
            _ipdb_registry.related_objects, out,
            allowed_sources=_scope_fset(request))
        if rel_objects:
            from ipdb._stix_export import append_related_objects
            # 整个追加(含取数)放进线程(fix-B2 ⑦ 裁定:bundle 是本次
            # 请求独有的,放线程安全);关系 id 种子用 addr.compressed
            # (fix-B2 ④:与 lookup_by_key 的 IP 键一致,同一地址两种
            # 写法导出同一关系 id)。
            try:
                await asyncio.to_thread(
                    append_related_objects,
                    bundle, "ipv6" if addr.version == 6 else "ipv4",
                    addr.compressed, out, rel_objects,
                    _related_stix_fetcher(_scope_fset(request)))
            except Exception as e:
                # fix-B2 ⑨:导出不因为关系查不出来而失败(宁少算):
                # 记 warning,原样返回没追加的 bundle。
                logging.getLogger(__name__).warning(
                    f"append_related_objects failed for {q}: {e}")
        return bundle
    key = _ipdb_keys.recognize(q)
    if key is None:
        raise ApiError(ErrorCode.invalid_key, f"unrecognized key: {q}")
    _ensure_key_type_enabled(key.type)   # #1371:按类型总开关(403)
    # 键库读走线程(与 lookup_by_key 同款,不堵事件循环)
    result = await asyncio.to_thread(_ipdb_registry.lookup_key, key.value,
                                     allowed_sources=_scope_fset(request))
    from ipdb._stix_export import to_stix_bundle_for_key, append_related_objects
    bundle = to_stix_bundle_for_key(key.type, key.value, result,
                                    _key_related(key))
    if bundle is None:
        raise HTTPException(
            501,
            "STIX export unavailable: stix2 missing from this trimmed build "
            "(the image ships it pre-installed)",
        )
    # 发布者对象与关系追加(#1017 B2):无证据时 append 原样返回,输出
    # 与改前相同;整个追加(含取数与关系查)都走线程,不堵事件循环
    # (fix-B2 ⑦ 裁定);出错 warning 后原样返回(fix-B2 ⑨,宁少算)。
    rel_objects = await asyncio.to_thread(_ipdb_registry.related_objects,
                                          result,
                                          allowed_sources=_scope_fset(request))
    if rel_objects:
        try:
            await asyncio.to_thread(
                append_related_objects, bundle, key.type, key.value, result,
                rel_objects, _related_stix_fetcher(_scope_fset(request)))
        except Exception as e:
            logging.getLogger(__name__).warning(
                f"append_related_objects failed for {key.value}: {e}")
    return bundle


def _bundle_endpoint_payload(key_out, inp, groups, rel_objects, scope,
                             asof: float) -> dict:
    """新端点 GET /api/stix/bundle 的整个装配(A2,任务书 §4.5 第 7 步):
    在线程里跑。source_updated 只对本次证据行出现过的源各 stat 一次(设计
    6.8);republishes 取源类声明;发布者对象 + 我们产的关系各自可失败
    (记 warning、当空,宁少算 —— 照 stix_by_key 追加段的做法)。"""
    from ipdb._stix_build import bundle_for, publisher_indicates
    from ipdb._stix_model import publisher_objects
    present = {row.source for row in inp.observations}
    source_updated = {s.name: s.health().last_updated
                      for s in _ipdb_registry.enabled_sources()
                      if s.name in present}
    republishes = {s.name: tuple(s.republishes)
                   for s in _ipdb_registry.enabled_sources()
                   if getattr(s, "republishes", ())}
    raw = {}
    publisher_relations = []
    try:
        raw = publisher_objects(rel_objects, inp.observations,
                                _related_stix_fetcher(scope))
        publisher_relations = publisher_indicates(
            key_out["key"]["type"], key_out["key"]["value"],
            key_out["result"]["classifications"], inp.observations,
            rel_objects, raw, asof=asof)
    except Exception as e:
        # 导出不因为发布者对象 / 关系查不出来而失败(宁少算)
        logging.getLogger(__name__).warning(
            f"publisher objects/relations failed for "
            f"{key_out['key']['value']}: {e}")
        raw, publisher_relations = {}, []
    return bundle_for(key_out, inp.observations, groups, source_updated,
                      asof=asof, republishes=republishes,
                      raw_objects=raw,
                      publisher_relations=publisher_relations)


@app.get("/api/stix/bundle", response_model=dict,
          dependencies=[*_QUERY_AUTH_DEPS],
          responses={"400": {"model": ErrorEnvelope,
                            "description": "missing or unrecognized key / "
                                           "reserved IP"},
                     "429": {"model": ErrorEnvelope,
                             "description": "rate limit exceeded"},
                     "501": {"model": ErrorEnvelope,
                             "description": "stix2 missing from a trimmed build "
                                            "(the image ships it pre-installed)"},
                     **_ERRS_READY})
@_ipdb_ratelimit.keyed_query_limit()
@_ipdb_ratelimit.anon_lookup_limit()
async def stix_bundle_by_key(request: Request):
    """新模型 STIX 2.1 Bundle 导出(A2,任务书 §4.5,设计 6.6):一次
    lookup_with_input / lookup_key_with_input 拿对象 + 原样块 + 分组(不走
    _batch_pool —— 进程池缓存的是 LookupResult,没有证据行),related_objects
    与发布者对象同用请求的源范围;bundle_for 装配(确定性 id、时间锚)。
    鉴权、限流(与 /api/stix 同桶)、演示站前缀(/api/stix 前缀覆盖)
    与老端点同构。"""
    q = (request.query_params.get("q") or "").strip()
    if not q:
        raise ApiError(ErrorCode.invalid_key, "missing or empty q parameter")
    scope = _scope_fset(request)          # 只算一次,后面处处用它
    asof = time.time()                    # 每请求一次(设计 6.6;不收时间锚参数)
    try:
        addr = ipaddress.ip_address(q)
    except ValueError:
        addr = None
    if addr is not None:
        # IP 键:不走 _batch_pool(坑 4);短路结果不出 bundle
        result, inp, groups = await asyncio.to_thread(
            _ipdb_registry.lookup_with_input, addr.compressed, scope)
        if result.error:
            raise HTTPException(400, result.error)
        if result.is_reserved:
            raise HTTPException(400, "reserved address: no threat intel")
        out = result.to_dict()
        out["ip"] = q                     # #940 同款:回显请求原串
        key_type = "ipv6" if addr.version == 6 else "ipv4"
        key_value = addr.compressed
        raw_input = q
        related = []
        result_dict = out
        res_key = None
    else:
        key = _ipdb_keys.recognize(q)
        if key is None:
            raise ApiError(ErrorCode.invalid_key, f"unrecognized key: {q}")
        _ensure_key_type_enabled(key.type)   # #1371:按类型总开关(403)
        result, inp, groups = await asyncio.to_thread(
            _ipdb_registry.lookup_key_with_input, key.value,
            allowed_sources=scope)
        result["key_type"] = key.type
        result["raw"] = key.raw
        key_type = key.type
        key_value = key.value
        raw_input = key.raw
        related = _key_related(key)
        result_dict = result
        res_key = key
    rel_objects = await asyncio.to_thread(_ipdb_registry.related_objects,
                                          result_dict, allowed_sources=scope)
    # 原样块 = 接口 JSON 整份(设计 6.6):和 GET /api/lookup?q= 同一份装配,
    # 解析器状态与解析记录一并带上(#1048 D4);慢路可能读键库,放线程
    # (不堵事件循环;修批2 建议改1)
    key_out = lookup_key_out_dict(await asyncio.to_thread(
        _lookup_key_out, key_type, key_value, raw_input, result_dict,
        related, rel_objects, key=res_key, allowed_sources=scope))
    try:
        bundle = await asyncio.to_thread(_bundle_endpoint_payload, key_out,
                                         inp, groups, rel_objects, scope,
                                         asof)
    except RuntimeError as e:
        if "stix2 not installed" in str(e):
            raise HTTPException(
                501,
                "STIX export unavailable: stix2 missing from this trimmed "
                "build (the image ships it pre-installed)",
            )
        raise      # 别的 RuntimeError(例如库没加载)原样往上抛,不吞成 501
    return bundle


# ── 运行期加减源(#1797 T4a-4;设计 design-T4 §E)──────────────
# 重新扫描锁:串行化连点(同一进程内 rescan_data_sources 自带 _rescan_lock,
# 这把锁额外把「搬文件 → 重扫 → 放回」的 DELETE 序列也圈住)。
_RESCAN_LOCK = threading.Lock()


def _default_rescan_lock() -> threading.Lock:
    """依赖缺省:取当次请求的重新扫描锁(参数缝,#557:测试直接调路由时
    传锁替身,不 patch 私名)。POST rescan(#1799 补缝)与 DELETE 同用。"""
    return _RESCAN_LOCK


def _rescan_and_recycle_locked() -> dict:
    """重扫 + 按需换池(调用方已持 _RESCAN_LOCK)。applied 为真才调
    recycle_pools(建新池 → 换指针 → 关旧池;新池 worker spawn 时自己
    清点源);recycle_pools 抛错不换指针不关旧池,结果里 pool.rebuilt
    为假带原因(旧池继续用,服务不停)。"""
    result = _ipdb_registry.rescan_data_sources()
    if result["applied"]:
        try:
            pool = _batch_pool.recycle_pools()
        except Exception as e:
            # P2-4(review-1797-t4a-4):抛错时旧池还在用,mode 取当前池
            # 形态,与 recycle_pools 自己的失败分支同口径。
            pool = {"attempted": True, "rebuilt": False,
                    "mode": _batch_pool._pools_mode(
                        _batch_pool.get_pool(), _batch_pool.get_key_pool()),
                    "reason": str(e)}
        # 只取契约四键(_batch_pool 的 n/m/layout_source 是内部读数,
        # 不进接口契约;RescanResultOut.pool 照 design-T4 §E 定形)。
        result["pool"] = {"attempted": pool.get("attempted", False),
                          "rebuilt": pool.get("rebuilt", False),
                          "mode": pool.get("mode", "none"),
                          "reason": pool.get("reason")}
        if pool.get("rebuilt"):
            _ACTIVE_LAYOUT.update(n_workers=pool.get("n"),
                                  m_pool=pool.get("m"),
                                  source=pool.get("layout_source"))
    else:
        result["pool"] = {"attempted": False, "rebuilt": False,
                          "mode": _batch_pool._pools_mode(
                              _batch_pool.get_pool(),
                              _batch_pool.get_key_pool()),
                          "reason": None}
    return result


def _rescan_and_recycle(_rescan_lock=None) -> dict:
    """拿重新扫描锁(阻塞)后重扫换池;POST /api/sources/rescan 用。
    锁参数缝(#557/#1799):测试直接调路由时传替身,不 patch 私名;
    生产缺省取 _RESCAN_LOCK。"""
    lock = _rescan_lock if _rescan_lock is not None else _RESCAN_LOCK
    with lock:
        return _rescan_and_recycle_locked()


def _attach_retention_lag(infos: list[dict], objs: list) -> list[dict]:
    """给 source_info 行补留档状态(#1999)。objs = 这些行的源对象;
    lag_rows 永不抛,名单里有、行表里没有的源落 None。"""
    rows = _ipdb_hashretention.lag_rows(objs)
    for it in infos:
        it["retention_lag"] = rows.get(it["name"])
    return infos


@app.get("/api/sources", response_model=list[SourceInfoOut],
          dependencies=[*_ADMIN_DEPS],
          responses=_ERRS_422_500)
async def list_sources_route():
    items = list_sources()
    # eval verdict 聚合(spec §5.2):agent 查目录一次拿到 健康+类别+权重+
    # 最近考分;无报告 → null。不加缓存,登记源数量级可接受。
    # 2026-09-22 审计 F5:公开 SPA 已不渲染源目录页,收进 admin 面。
    _ev = {v["source"]: v for v in read_overview()}
    for it in items:
        v = _ev.get(it["name"])
        it["eval"] = {"verdict": v["verdict"], "at": v["at"]} if v else None
    # #1999:每行带留档状态。名单本来就只对超管可见(权限不动,私源口径
    # 同 #1990),行上多一个状态块不新增泄露面。
    return _attach_retention_lag(items, _ipdb_registry.sources())


@app.get("/api/sources/key-types", response_model=KeyTypesStateOut,
          dependencies=[*_ADMIN_DEPS],
          responses=_ERRS_422_500)
async def get_key_types_route():
    """按类型总开关读面(#1371,decisions.md 接口约定 3):三键齐全、
    bool;状态块缺失 = 全开。声明在 /api/sources/{name} 之前——否则
    PATCH 会被动态段吃掉(Starlette 按声明序匹配,同 by-domain 注释)。"""
    return {"enabled": _ipdb_registry.key_types_state()}


@app.patch("/api/sources/key-types", response_model=KeyTypesStateOut,
           dependencies=[*_ADMIN_DEPS],
           responses=_ERRS_422_500)
async def set_key_type_route(patch: KeyTypePatchIn):
    """拨按类型总开关(#1371,decisions.md D4/D8):立刻生效、不排重建
    (开关只拦查询,数据与刷新不动);回拨动后的完整状态。"""
    return {"enabled": await asyncio.to_thread(
        _ipdb_registry.set_key_type_enabled, patch.type, patch.enabled)}


@app.post("/api/sources/rescan", response_model=RescanResultOut,
          dependencies=[*_ADMIN_DEPS],
          responses=_ERRS_422_500)
async def rescan_sources_route(
        _rescan_lock=Depends(_default_rescan_lock)):
    """扫描数据目录并按合并算法切换(#1797 T4a-3 的合并算法定案):
    文件有错也回 200(错误在 files 里逐文件一条)。声明紧挨
    key-types、在 /{name} 动态段之前,否则被吃掉(同 key-types 注释)。
    锁段整体放进 to_thread 线程(P0-1 review-1797-t4a-4 同款:#1799
    顺手给本路由补上锁参数缝与线程化,与 DELETE 同口径)。"""
    return await asyncio.to_thread(_rescan_and_recycle, _rescan_lock)


# ── 已移除源的残留清单与清盘(#1799 T5);声明在 /{name} 动态段之前,
#    与 key-types 并排,否则被吃掉(同 key-types 注释)。两条路都挂
#    admin 依赖,演示站隐藏口径自动套上(_demo_hidden_route_table)。──

@app.get("/api/sources/residue", response_model=ResidueListOut,
         dependencies=[*_ADMIN_DEPS],
         responses=_ERRS_422_500)
async def list_residue_route():
    """列已移除源留在数据目录的库族(#1799):开关关着不扫盘,回空
    清单(页面凭 enabled 决定要不要渲染这一节);开着在线程里扫
    (列清单是同步文件操作,不堵事件循环;保护集合的计算也进线程,
    review-1799-u1 P2:静态解析在循环线程上跑会卡住所有请求)。
    保护集合 = 注册表 ∪ 仓内源静态解析 ∪ 数据目录 sources.d/*.py
    静态解析,由 guard_filenames 现算;算出空集拒 500(review P2:
    空集会把活源列成残留)。"""
    if not source_purge_enabled():
        return {"enabled": False, "residue": []}
    root = _ipdb_paths.data_dir()   # 请求时现取,不在 import 期定死

    def _list_residue():
        guard = _ipdb_purge.guard_filenames()
        if not guard:
            raise _ipdb_purge.LiveSetEmpty(
                "live source set is empty — the guard parse produced no "
                "filenames; the residue list would be wrong")
        # 声明错误闸与 POST 同一判法(review-1799-u1-r2 P2:坏声明下
        # 不再列清单误导管理员去点一个永远 500 的清盘)。
        errs = _ipdb_purge.data_decl_errors_for(root)
        if errs:
            raise _ipdb_purge.LiveSetEmpty(
                f"data-dir declarations under {root} have "
                f"{len(errs)} error(s); the residue list would be "
                "incomplete and purge is locked — fix the declarations")
        return _ipdb_purge.residue_items(root, guard)

    try:
        items = await asyncio.to_thread(_list_residue)
    except _ipdb_purge.LiveSetEmpty as e:
        raise ApiError(ErrorCode.internal, str(e))
    return {"enabled": True, "residue": items}


@app.post("/api/sources/residue/{name}/purge", response_model=PurgeOut,
          dependencies=[*_ADMIN_DEPS],
          responses={**_ERRS_422_500,
                     "400": {"model": ErrorEnvelope,
                             "description": "invalid source name"},
                     "403": {"model": ErrorEnvelope,
                             "description": "purge switch disabled"},
                     "404": {"model": ErrorEnvelope,
                             "description": "no such residue"},
                     "409": {"model": ErrorEnvelope,
                             "description": "source still registered"},
                     "500": {"model": ErrorEnvelope,
                             "description": "purge left entries behind"}})
async def purge_residue_route(name: str, payload: PurgeIn | None = None):
    """清盘一个已移除源的库族(#1799):缺省(无体/apply=false)只列
    不删,apply=true 才删。删除集合永远由 purge_targets 在执行时现算,
    客户端传来的条目清单一律不信;保护集合在 purge_residue 里现算。"""
    if not source_purge_enabled():
        raise ApiError(
            ErrorCode.forbidden,
            "source purge is disabled on this deployment "
            "(IP_RADAR_SOURCE_PURGE_ENABLED)")
    apply = bool(payload.apply) if payload is not None else False
    root = _ipdb_paths.data_dir()
    try:
        out = await asyncio.to_thread(
            _ipdb_purge.purge_residue, name, root, apply)
    except (_ipdb_purge.LiveSetEmpty, _ipdb_purge.LiveSource,
            _ipdb_purge.NotResidue) as e:
        # 三个拒因都是 ValueError 子类,先按语义码分派,再兜 ValueError。
        if isinstance(e, _ipdb_purge.LiveSetEmpty):
            raise ApiError(ErrorCode.internal, str(e))
        if isinstance(e, _ipdb_purge.LiveSource):
            raise ApiError(
                ErrorCode.source_still_registered,
                f"{name} is a live registered source filename; refusing "
                "to purge")
        raise ApiError(ErrorCode.not_found, str(e))
    except ValueError as e:
        # validate_source_name 的拒因原话透传(400)。
        raise HTTPException(400, str(e))
    except _ipdb_purge.PurgeLeftoverError as e:
        remaining = await asyncio.to_thread(
            lambda: [t.name for t in _ipdb_purge.purge_targets(name, root)
                     if t.exists() or t.is_symlink()])
        raise ApiError(ErrorCode.internal, str(e),
                       detail={"remaining": remaining})
    return out


class _RemovalRejected(Exception):
    """DELETE 移除被跨文件约束拒绝的内部信号(reason 透传给接口的 409
    detail,与前端 T4a-4b 的 P1-1 契约字段一致)。"""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


def _remove_data_source_locked(name: str, *,
                               _rescan_lock=None) -> dict:
    """移除数据目录源的同步主体,路由只 asyncio.to_thread 一次(P0-1
    review-1797-t4a-4:锁段绝不上事件循环线程——循环线程等锁会让重叠
    的 DELETE 死锁、让在飞的 POST 重扫冻结整个循环)。拿锁后对源再核
    一次存在性与 declared_in(P2-5:等锁期间注册表可能已被别的重扫顶
    替);orig 已不在盘上就跳过搬文件直接重扫(P2-1:源文件被手工删掉
    时不再是 500,而是走重扫标 removed);搬走后的重扫抛错先放回再抛,
    不留「注册表说有、盘上没有」的半残态。拒绝时抛 _RemovalRejected,
    由路由转 409 source_not_removable。"""
    lock = _rescan_lock if _rescan_lock is not None else _RESCAN_LOCK
    with lock:
        src = _ipdb_registry.find_source(name)
        if src is None:
            raise ApiError(ErrorCode.source_not_found,
                           f"unknown source: {name}")
        if getattr(src, "declared_in", None) != "data":
            raise ApiError(
                ErrorCode.source_not_removable,
                f"source {name} is not a data-dir declaration; "
                "nothing to remove")
        from ipdb._declarations import move_data_source_aside
        orig = Path(getattr(src, "declaration_path", ""))
        data_dir = _ipdb_paths.data_dir()

        def _restore():
            """放回备份文件(P2-5,review-1797-t4a-4-r3):放回自己失败
            只打日志,不吞原始异常/不把拒绝丢成 500——目录同盘,触发面窄。"""
            try:
                os.replace(aside, orig)
            except OSError as e:
                logging.getLogger(__name__).error(
                    f"restore of {aside} to {orig} failed: "
                    f"{type(e).__name__}: {e}; declaration left in "
                    "sources.d.removed/")

        aside = (move_data_source_aside(orig, data_dir)
                 if orig.exists() else None)
        try:
            result = _rescan_and_recycle_locked()
        except BaseException:
            if aside is not None:
                _restore()   # 放回再抛,盘上不留半残状态
            raise
        if not result["applied"] and result.get("not_applied_reason"):
            if aside is not None:
                _restore()   # 放回,盘上不留半残状态
            raise _RemovalRejected(result["not_applied_reason"])
        elif not result["applied"] and aside is not None:
            # P2-5 顺带:重扫说没变却不给原因时也放回,不让文件留在
            # removed/ 里而注册表还认它。
            _restore()
        return result


@app.delete("/api/sources/{name}", response_model=RescanResultOut,
            dependencies=[*_ADMIN_DEPS],
            responses={**_ERRS_422_500,
                       "404": {"model": ErrorEnvelope,
                               "description": "unknown source"},
                       "409": {"model": ErrorEnvelope,
                               "description": "source not removable"}})
async def remove_data_source_route(name: str,
                                   _rescan_lock=Depends(_default_rescan_lock)):
    """运行期移除数据目录源(#1797 T4a-4):把声明文件搬进
    sources.d.removed/(UTC 时间戳前缀)再走一遍重扫;文件还在的话
    下次重启又会被扫进来,所以「移除」必须动盘。跨文件约束不过 →
    文件放回原处、回 409 带原因,盘上不留「重启起不来」的状态。
    一个 .py 文件多个源时搬走整个文件,同文件源一并移除。清盘(删
    原始数据与库)是 T5,这里不碰。锁段整体在 to_thread 线程里跑
    (P0-1 review-1797-t4a-4),拒绝经 _RemovalRejected 带 409。"""
    try:
        return await asyncio.to_thread(_remove_data_source_locked, name,
                                       _rescan_lock=_rescan_lock)
    except _RemovalRejected as e:
        raise ApiError(
            ErrorCode.source_not_removable,
            f"removal of {name} rejected; declaration file restored",
            detail=e.reason)


@app.patch("/api/sources/{name}", response_model=SourceInfoOut,
           dependencies=[*_ADMIN_DEPS],
           responses=_ERRS_SOURCE)
async def set_source_enabled_route(name: str, patch: SourceEnabledPatch):
    try:
        info = await asyncio.to_thread(set_source_enabled, name, patch.enabled)
    except ValueError as e:
        # #1747 评审 P1-2:许可停用(代码钉死)源启用被拒,单独语义码
        # (带原因,来源页 toast 直显;不是「源不存在」,不得回 404)。
        if isinstance(e, _ipdb_registry.LicenseDisabledError):
            raise ApiError(ErrorCode.source_license_disabled, str(e))
        raise ApiError(ErrorCode.source_not_found, f"unknown source: {name}")
    # #1999:PATCH 响应与 GET 同一行模型,retention_lag 同一个帮手填
    # (帮手回单元素表,这里拆出单行;response_model 是单个 SourceInfoOut,
    # 与 GET 的 list[SourceInfoOut] 不同,不能整表回)。
    src = _ipdb_registry.find_source(name)
    return _attach_retention_lag([info], [src] if src is not None else [])[0]


@app.post("/api/sources/{name}/update", response_model=TaskAcceptedOut,
           dependencies=[*_ADMIN_DEPS],
           responses=_ERRS_SOURCE)
async def update_source_route(name: str):
    src = _ipdb_registry.find_source(name)
    if src is None:
        raise ApiError(ErrorCode.source_not_found, f"unknown source: {name}")
    # #1747 评审 P2-7(既有旁路,顺手拦上):停用源不再受理手动刷新 ——
    # 刷新调度/启动预热都不碰停用源,单源刷新路由此前只查 find_source,
    # 是唯一还能给停用源触发下载的入口。
    if not _ipdb_registry.is_enabled(name):
        raise ApiError(ErrorCode.source_disabled,
                       f"source {name} is disabled; enable it first")
    try:
        t = manager.enqueue_one(name)
    except ValueError:
        raise ApiError(ErrorCode.source_not_found, f"unknown source: {name}")
    return {"task_id": t.id}


# ── eval 端点(spec 2026-08-28 §5.2:成绩单上墙)──
# 三条 GET 2026-09-22 审计 F2 收进 admin 面(源可靠性模型不对外);仍是
# 纯文件读(历史报告),不碰 LMDB → 不挂 require_ready(warming 期仍能
# 诚实报告过往 verdict);POST run 会起子进程对当前 DB 做消融评估,
# warming 期评估无意义 → 与 lookup 同门。PR③ 统一错误信封。

@app.get("/api/eval", response_model=EvalOverviewOut,
          dependencies=[*_ADMIN_DEPS],
          responses=_ERRS_422_500)
async def eval_overview_route():
    """全源最新 eval verdict 摘要 + 当前 eval 任务状态(current_job)。"""
    return {"current_job": eval_manager.current, "verdicts": read_overview()}


@app.get("/api/eval/model", response_model=EvalModelOut,
          dependencies=[*_ADMIN_DEPS],
          responses=_ERRS_422_500)
async def eval_model_route():
    """源池 corroboration-contrast 模型报告(advisory 只读;θ̂/CI/below-market
    永远是 corroboration 语义不是 accuracy;SOURCE_RELIABILITY 不由它派生)。
    注册在 /api/eval/{source} 之前 —— 否则 "model" 被当源名吃掉。"""
    return {"latest": read_model()}


@app.get("/api/eval/{source}", response_model=EvalDetailOut,
          dependencies=[*_ADMIN_DEPS],
          responses=_ERRS_SOURCE)
async def eval_detail_route(source: str):
    """单源 eval 历史 + 最新详情;源存在但无报告 → latest null。"""
    src = _ipdb_registry.find_source(source)
    if src is None:
        raise ApiError(ErrorCode.source_not_found, f"unknown source: {source}")
    return read_source(source)


@app.post("/api/eval/{source}/run", status_code=202,
          response_model=EvalJobAcceptedOut,
          dependencies=[*_ADMIN_DEPS, Depends(require_ready)],
          responses={"404": {"model": ErrorEnvelope,
                            "description": "unknown source"},
                     "409": {"model": ErrorEnvelope,
                             "description": "another eval job is running"},
                     **_ERRS_READY})
async def eval_run_route(source: str):
    """触发单源 eval(子进程 CLI --json);单槽,busy → 409。"""
    src = _ipdb_registry.find_source(source)
    if src is None:
        raise ApiError(ErrorCode.source_not_found, f"unknown source: {source}")
    try:
        job = eval_manager.run(source)
    except EvalBusyError as e:
        raise ApiError(ErrorCode.eval_busy, str(e))
    return {"job_id": job["job_id"]}


@app.post("/api/eval/jobs/{job_id}/cancel", response_model=AckOut,
          dependencies=[*_ADMIN_DEPS],
          responses=_ERRS_422_500)
async def eval_cancel_job_route(job_id: str):
    """取消在跑的 eval job(#778):杀评测进程组,job 落 cancelled 终态。
    job 不在跑/不存在时同样 ack(tasks cancel 同款幂等语义;路由不用返回
    值区分)。路径是静态段 jobs + 动态尾,不会被 /api/eval/{source} 吃掉
    (后者只一段)。"""
    eval_manager.cancel(job_id)
    return {"ok": True}


@app.post("/api/tasks/{task_id}/cancel", response_model=AckOut,
           dependencies=[*_ADMIN_DEPS],
           responses=_ERRS_422_500)
async def cancel_task_route(task_id: str):
    manager.cancel(task_id)
    return {"ok": True}


@app.get("/api/tasks", response_model=TasksSnapshotOut,
          dependencies=[*_ADMIN_DEPS],
          responses=_ERRS_422_500)
async def tasks_snapshot():
    """Point-in-time snapshot of in-flight tasks + active batch."""
    return manager.snapshot()


# SSE 空闲心跳周期(秒)。Cloudflare 对空闲连接约 100 秒起掐、线上实测约 130 秒
# 一断(票 #1376),EventSource 断线重连后重拉快照,Caddy 日志稳定出 warn。
# 15 秒留足余量,每条空闲连接 15 秒才写 8 个字节。
SSE_HEARTBEAT_SECONDS = 15.0


@app.get("/api/events",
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


class SpaStaticFiles(StaticFiles):
    """StaticFiles with a two-step fallback for html-mode gaps:
    1. Extensionless pretty paths (e.g. /admin) retry `path + ".html"` first
       — starlette 0.46 html mode resolves only real files and
       dir/index.html, never the .html suffix (verified empirically), so MPA
       entries like admin.html would otherwise 404.
    2. Remaining unknown non-/api paths serve index.html (SPA fallback) so the
       client router handles deep links on direct hit / refresh.
    /api/* 404s always propagate untouched."""

    async def get_response(self, path: str, scope):
        resp = await self._resolve(path, scope)
        # #811(2026-12-03):HTML 壳(index.html / admin.html / 回退壳)只许
        # 「缓存但每次校验」。此前没有 Cache-Control,浏览器按 Last-Modified
        # 启发式缓存,部署后老壳子引用的老带哈希资源(Caddy 给 assets 的
        # max-age=14400)能一起再活几小时——#810 部署 23 分钟后所有者仍看到
        # 旧页面。带哈希的 assets 不动,照旧长缓存。
        if resp.headers.get("content-type", "").startswith("text/html"):
            resp.headers["Cache-Control"] = "no-cache"
        return resp

    async def _resolve(self, path: str, scope):
        try:
            return await super().get_response(path, scope)
        except StarletteHTTPException as exc:
            if exc.status_code == 404 and not scope["path"].startswith("/api"):
                # 仅无扩展名路径探 .html(路径已带 .html 时重试只会双重后缀,噪音)
                if not path.endswith(".html"):
                    try:
                        return await super().get_response(path + ".html", scope)
                    except StarletteHTTPException as exc2:
                        if exc2.status_code != 404:
                            raise  # 非 404(权限/500 等)不得压平成 200 首页(审计 F6)
                return await super().get_response("index.html", scope)
            raise


# ── Static file serving for production frontend ──
# In development: run `npm run dev` separately (port 5173) for hot-reload.
# In production: build first — cd frontend && npm run build — then access :8000.
_static_dir = Path(__file__).parent.parent / "frontend" / "dist"


# ── In-app update endpoints (spec: 2026-08-23-in-app-update-design.md) ──

_UPDATE_BG_TASKS: set = set()  # 持引用防 create_task 被 GC 中途回收


def _spawn_update() -> None:
    """触发即忘:更新成功时本进程会被 compose recreate 杀死(F2 对账收尾)。"""
    task = asyncio.create_task(asyncio.to_thread(_ipdb_update.run_update))
    _UPDATE_BG_TASKS.add(task)
    task.add_done_callback(_UPDATE_BG_TASKS.discard)


@app.get("/api/version", response_model=VersionOut,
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


@app.post("/api/update", status_code=202, response_model=UpdateAcceptedOut,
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


@app.get("/api/update/status", response_model=UpdateStateOut,
          dependencies=[*_ADMIN_DEPS],
          responses={"401": {"model": ErrorEnvelope,
                             "description": "not authenticated"},
                     "403": {"model": ErrorEnvelope,
                             "description": "authenticated but not superuser"},
                     **_ERRS_422_500})
async def api_update_status():
    return _ipdb_update.state()

# ── admin 认证路由(spec 2026-09-21 §6;必须在静态 mount 之前挂)──
# POST /api/auth/jwt/login|logout + /api/users/*(me 与库默认的 /{id} 管理,
# /{id} 自带超管门)。require_admin_configured 定义见上方 admin 门依赖块。
# fastapi-users 自抛的裸 HTTPException(400 错误密码/401 未登录)由全局
# StarletteHTTPException handler 落信封(_HTTP_FALLBACK_CODE 已覆盖)。
#
# Task 7:登录挂 5/min 爆破守卫。auth router 是库现成 router,装饰器进不去,
# 改在构建后包装 login 端点函数(计划首选形状,实证成立:库 login handler
# 首参即 request: Request,slowapi 签名检查通过;include_router 从
# route.endpoint 重建路由,包装真正生效;r.dependant.call 同步作兜底)。
# 包装在 authenticate 之前检查 → 计所有尝试(含失败),见 _ratelimit.LOGIN。
_jwt_auth_router = _ipdb_auth.app_users.get_auth_router(_ipdb_auth.auth_backend)
for _r in _jwt_auth_router.routes:
    if _r.path == "/login":
        _r.endpoint = _ipdb_ratelimit.login_limit()(_r.endpoint)
        _r.dependant.call = _r.endpoint
app.include_router(
    _jwt_auth_router,
    prefix="/api/auth/jwt",
    dependencies=[Depends(require_admin_configured)],
)
app.include_router(
    _ipdb_auth.app_users.get_users_router(
        _ipdb_auth.UserRead, _ipdb_auth.UserUpdate),
    prefix="/api/users",
    dependencies=[Depends(require_admin_configured)],
)


# ── admin API key 管理(spec 2026-09-21 §7;契约对 Task 9 前端 FROZEN)──
# keys-disabled 语义(spec §7.1):仅 POST(签发)503 admin_disabled ——
# issue_key 内部 _require_keys_enabled 托底;GET/PATCH/DELETE 照常工作:
# 吊销/清理在 keys 禁用时仍须可用,元数据查看无害。完整 JWT 仅 POST 201
# 响应出现一次;list/PATCH 只回元数据,绝不回 token 本体。


def _validate_sources(names: list[str] | None) -> list[str] | None:
    """None=全部公开源(直通);空列表/未知源名 422(spec 2026-09-21 §7.4);非空:去重+registry 序。"""
    if names is None:
        return None
    if not names:
        raise HTTPException(
            422, "sources must be a non-empty list or null (null = all public sources)")
    order = {n: i for i, n in enumerate(_ipdb_registry.known_source_names())}
    unknown = sorted(set(names) - set(order))
    if unknown:
        raise HTTPException(422, f"unknown source names: {', '.join(unknown)}")
    return sorted(set(names), key=lambda n: order[n])


async def _key_meta_by_sub(sub: str) -> dict | None:
    """按 sub 取元数据行(list_keys 过滤;key 量级 = 管理员手签,全表扫可接受)。"""
    return next((k for k in await _ipdb_apikeys.list_keys() if k["sub"] == sub),
                None)


@app.post("/api/admin/keys", status_code=201, response_model=ApiKeyCreatedOut,
          dependencies=[*_ADMIN_DEPS],
          responses={"503": {"model": ErrorEnvelope,
                             "description": "API keys disabled (secret unset/<32B)"},
                     **_ERRS_422_500})
async def admin_create_key(payload: ApiKeyCreateIn):
    meta, token = await _ipdb_apikeys.issue_key(
        payload.name, expires_days=payload.expires_days or 180,
        sources=_validate_sources(payload.sources))
    # issue_key 的 meta 只有 {sub,name};201 契约要完整行 → 插入后按 sub 取回
    return {"key": token, "meta": await _key_meta_by_sub(meta["sub"])}


@app.get("/api/admin/keys", response_model=list[ApiKeyOut],
          dependencies=[*_ADMIN_DEPS],
          responses=_ERRS_422_500)
async def admin_list_keys():
    """全量密钥元数据,created_at 倒序。"""
    return await _ipdb_apikeys.list_keys()


@app.patch("/api/admin/keys/{sub}", response_model=ApiKeyOut,
           dependencies=[*_ADMIN_DEPS],
           responses={"404": {"model": ErrorEnvelope,
                              "description": "unknown API key"},
                      **_ERRS_422_500})
async def admin_patch_key(sub: str, patch: ApiKeyPatchIn):
    if await _key_meta_by_sub(sub) is None:
        raise ApiError(ErrorCode.api_key_not_found, f"unknown API key: {sub}")
    if "sources" in patch.model_fields_set:
        validated = _validate_sources(patch.sources)
        # 私源∩web 种子行硬拒(P2 sweep Item A):demoweb 身份代表同源网页
        # 访客,私源只能授予普通 key;null(重置)/公源不受影响。
        if (sub == _ipdb_apikeys.DEMO_SUB and validated is not None
                and set(validated) & _ipdb_registry.private_source_names()):
            raise HTTPException(
                422, "private sources cannot be granted to the web seed row")
        await _ipdb_apikeys.set_sources(sub, validated)
    if patch.disabled is not None:   # 省略/显式 null 都不动 disabled(只改 sources 的 PATCH 不得把列写 NULL)
        await _ipdb_apikeys.set_disabled(sub, patch.disabled)
    row = await _key_meta_by_sub(sub)
    if row is None:  # 极窄并发窗:检查后被删 —— 回 404 而非验证 500
        raise ApiError(ErrorCode.api_key_not_found, f"unknown API key: {sub}")
    return row


@app.delete("/api/admin/keys/{sub}", status_code=204,
            dependencies=[*_ADMIN_DEPS],
            responses={"403": {"model": ErrorEnvelope,
                               "description": "demo web seed row cannot be deleted"},
                       "404": {"model": ErrorEnvelope,
                               "description": "unknown API key"},
                       **_ERRS_422_500})
async def admin_delete_key(sub: str):
    if sub == _ipdb_apikeys.DEMO_SUB:
        raise ApiError(ErrorCode.forbidden, "demo web seed row cannot be deleted")
    if await _key_meta_by_sub(sub) is None:
        raise ApiError(ErrorCode.api_key_not_found, f"unknown API key: {sub}")
    await _ipdb_apikeys.delete_key(sub)


# ── token 界面配置(sources-redesign T1;grill 裁决 4,2026-10-17)──
# 存储与即时生效语义见 ipdb/_tokens.py;出参仅 configured+tail4 ——
# token 完整值永不回显(硬约束)。

@app.get("/api/admin/tokens", response_model=list[TokenStatusOut],
          dependencies=[*_ADMIN_DEPS],
          responses=_ERRS_422_500)
async def admin_list_tokens():
    return _ipdb_tokens.status()


@app.put("/api/admin/tokens/{env_var}", status_code=204,
         dependencies=[*_ADMIN_DEPS],
         responses=_ERRS_422_500)
async def admin_set_token(env_var: str, payload: TokenSetIn):
    try:
        _ipdb_tokens.set_token(env_var, payload.value)
    except ValueError as e:
        raise HTTPException(422, str(e))   # 通用 handler 收敛为 validation_error 信封


@app.delete("/api/admin/tokens/{env_var}", status_code=204,
            dependencies=[*_ADMIN_DEPS],
            responses=_ERRS_422_500)
async def admin_clear_token(env_var: str):
    if env_var not in _ipdb_tokens.MANAGED:
        raise HTTPException(422, f"unknown managed env var: {env_var}")
    _ipdb_tokens.clear_token(env_var)


# ── 通知渠道列表(#741;照 token 面形态:UI 优先覆盖 env/write-only/尾 4)──
# 存储与加载语义见 ipdb/_alert_channels.py;完整值永不回显(硬约束)。
# lark-app 静态段路由必须先于 /{cid}(FastAPI 按声明序匹配)。

@app.get("/api/admin/alert-channels", response_model=AlertChannelsOut,
         dependencies=[*_ADMIN_DEPS], responses=_ERRS_422_500)
async def admin_list_alert_channels():
    return _ipdb_alert_channels.status()


@app.put("/api/admin/alert-channels", response_model=AlertChannelsOut,
         dependencies=[*_ADMIN_DEPS], responses=_ERRS_422_500)
async def admin_set_alert_channels(payload: AlertChannelPutIn):
    """channels 整表替换(id 有 = 改该行 value,value 缺 = 保持;省略
    channels = 整表替换成空 = 清空 UI 列表、回落 env)+ lark_app 五凭据
    同一 PUT(#743 前端契约,修批 P0-3a)。每次落盘后 load() 重写
    IP_RADAR_ALERT_URLS(UI 优先裁决,即时生效)。"""
    try:
        if payload.lark_app is not None:
            _ipdb_alert_channels.set_lark_app(payload.lark_app.model_dump())
        # exclude_unset(#814):行入参的 name 缺省与显式 null 必须区分 ——
        # 缺省 = 保持现名,显式 null/空串 = 清名;裸 model_dump 会给所有未带
        # name 的行塞 name=None,把整表未动行的名字顺手清光
        _ipdb_alert_channels.set_all(
            [it.model_dump(exclude_unset=True) for it in payload.channels])
    except ValueError as e:
        raise HTTPException(422, str(e))
    return _ipdb_alert_channels.status()


@app.put("/api/admin/alert-channels/lark-app", response_model=AlertChannelsOut,
         dependencies=[*_ADMIN_DEPS], responses=_ERRS_422_500)
async def admin_set_lark_app(payload: LarkAppCredentialsIn):
    """应用机器人五凭据整存(write-only;#739 §12 第 5 点)。"""
    try:
        _ipdb_alert_channels.set_lark_app(payload.model_dump())
    except ValueError as e:
        raise HTTPException(422, str(e))
    return _ipdb_alert_channels.status()


@app.delete("/api/admin/alert-channels/lark-app", status_code=204,
            dependencies=[*_ADMIN_DEPS], responses=_ERRS_422_500)
async def admin_clear_lark_app():
    _ipdb_alert_channels.clear_lark_app()


@app.post("/api/admin/alert-channels/lark-app/test",
          response_model=LarkAppTestOut, dependencies=[*_ADMIN_DEPS],
          responses=_ERRS_422_500)
async def admin_test_lark_app():
    """应用机器人发张测试卡片(#768 §4.2):五凭据未配置 → 422;send_card
    拿到 message_id = sent=True。静态段路由,必须声明在 /{cid}/test 之前
    (FastAPI 按声明序匹配,同上方 lark-app PUT/DELETE 注释同律)。"""
    try:
        return await asyncio.to_thread(_ipdb_alert_channels.test_lark_app)
    except ValueError as e:
        raise HTTPException(422, str(e))


@app.delete("/api/admin/alert-channels/{cid}", status_code=204,
            dependencies=[*_ADMIN_DEPS], responses=_ERRS_422_500)
async def admin_delete_alert_channel(cid: str):
    try:
        _ipdb_alert_channels.delete_channel(cid)
    except ValueError as e:
        raise HTTPException(422, str(e))


@app.post("/api/admin/alert-channels/{cid}/test",
          response_model=AlertChannelTestOut, dependencies=[*_ADMIN_DEPS],
          responses=_ERRS_422_500)
async def admin_test_alert_channel(cid: str):
    """单渠道测试发送(文本走 _alerts.push urls= 单条;kind=lark 且 https 形
    webhook 时同时发一张测试卡片;返回 {ok, card_sent(True/False/None)}）。"""
    try:
        return await asyncio.to_thread(_ipdb_alert_channels.test_channel, cid)
    except ValueError as e:
        raise HTTPException(422, str(e))


# ── ops 轮次端点（P2，票 #134；产品化批 Task P2）──
# 串行车道（裁①闸二）：源更新在飞/ops 轮在飞 → 409 eval_busy（一轮一车道，
# 拒绝不排队——重活互斥，admin 见状可重试）；围栏/zai key/轮次信封/台账语义
# 见 ipdb/_ops_rounds.py 模块头；SSE 进度复用 /api/events（task/task_log 事件，
# stderr [turn]/[tool] 行透传）；取消复用 POST /api/tasks/{task_id}/cancel。

@app.post("/api/ops/rounds", status_code=202, response_model=TaskAcceptedOut,
          dependencies=[*_ADMIN_DEPS],
          responses={"409": {"model": ErrorEnvelope,
                             "description": "serial lane busy (source update or ops round in flight)"},
                     **_ERRS_422_500})
async def start_ops_round(payload: OpsRoundIn):
    if payload.type not in ("health", "discover"):
        raise HTTPException(422, "type must be one of: health, discover")
    # #558 切桥:input 不再要求非空——参数保留成可选、忽略(接口形状不变,前端
    # 先发后不发都不报错)。新引擎(run-health/run-discover)提示词自含基准面,
    # 不收输入文本,发现轮自由文本框已下线;轮号由桥生成,argv 只带轮号一位。
    task, busy = manager.start_ops_round(payload.type)
    if busy == "sources":
        raise ApiError(ErrorCode.eval_busy,
                       "source update tasks in flight; retry after they finish")
    if busy == "round":
        raise ApiError(ErrorCode.eval_busy, "an ops round is already in flight")
    name = _background.unique_name(f"ops-round-{task.id}")
    t = threading.Thread(target=_run_ops_round,
                         args=(name, manager, task, payload.type, payload.input),
                         daemon=True, name=f"ops-round-{task.id}")
    _background.register(name, lambda: manager.cancel(task.id),
                         lambda limit: _background.join_thread(t, limit))
    t.start()
    return {"task_id": task.id}


def _run_ops_round(name, mgr, task, round_type: str, input_text: str) -> None:
    try:
        # run_round 按名字现取(不另 import 一份):测试把它换成假轮。
        # 停止动作走 manager.cancel 现有取消链(ops 轮的 cancel 只设取消
        # 标记,轮子自己收口);子进程 SIGTERM 到退最多约 10 秒,5 秒预算下
        # 这条多半被记「没等完」,所有者 2026-12-26 Q18 接受。
        _ipdb_ops_rounds.run_round(mgr, task, round_type, input_text)
    finally:
        _background.unregister(name)


# ── ops 读 API + 人裁写回（P3，票 #135；产品化批 Task P3）──
# 全部 admin 面（沿 P2 _ADMIN_DEPS 惯例）；只读端点零写入（读缺失树 =
# _ops_read 内 init 幂等建形状，空是真实态）；export.zip 声明序先于
# /{name} 动态段；写回四律/裁⑦清单维护语义见 ipdb/_ops_store.write_ruling。


@app.get("/api/ops/packages", response_model=OpsPackagesOut,
         dependencies=[*_ADMIN_DEPS], responses=_ERRS_422_500)
async def list_ops_packages():
    return {"packages": _ipdb_ops_read.list_packages()}


@app.get("/api/ops/packages/{name}", response_model=OpsFileTextOut,
         dependencies=[*_ADMIN_DEPS],
         responses={**_ERRS_422_500,
                    "404": {"model": ErrorEnvelope,
                            "description": "unknown package"}})
async def read_ops_package(name: str):
    try:
        return {"text": _ipdb_ops_read.read_package(name)}
    except ValueError as e:
        raise HTTPException(422, str(e))
    except FileNotFoundError:
        raise ApiError(ErrorCode.not_found, f"unknown package: {name}")


@app.get("/api/ops/ledger", response_model=OpsFileTextOut,
         dependencies=[*_ADMIN_DEPS], responses=_ERRS_422_500)
async def read_ops_ledger():
    return {"text": _ipdb_ops_read.read_ledger()}


@app.get("/api/ops/ledger/records", response_model=OpsLedgerRecordsOut,
         dependencies=[*_ADMIN_DEPS], responses=_ERRS_422_500)
async def read_ops_ledger_records():
    """台账结构化记录(档案页历史执行 T1 解析 + T2 聚合/折叠;设计 §2.1/§2.2)。

    解析/折叠/聚合单源 = _ops_read.ledger_overview(前端不再切列不再算数);
    n = 缺省筛选行数(裁决 4);other_records 缺省不进 records(裁决 3)。
    全文接口(/api/ops/ledger)保留给「看原始文件」与外部脚本。"""
    return _ipdb_ops_read.ledger_overview(_ipdb_ops_read.read_ledger())


@app.get("/api/ops/rounds/summary", response_model=OpsRoundsSummaryOut,
         dependencies=[*_ADMIN_DEPS], responses=_ERRS_422_500)
def read_ops_rounds_summary(ids: str):
    """轮次汇总(档案页历史执行 T2;设计 §2.3):按请求 ID 批读
    rounds/<ID>/state.json(各步 dur_ms 之和)+ 09-budget.json(墙钟/调用量
    /花费),进程内 mtime 缓存(不变不重读)。

    同步 def 刻意不用 async:冷盘上每 ID 两次 stat + 读文件,async 会卡
    事件循环(FastAPI 把同步路由放线程池);/api/ops/ledger 是 async 但只读
    一个小文件,不照抄。目录不存在/缺文件的 ID 回全 None 项(非 404);
    ids 空 / 超 100 / 形状非法(含路径穿越面)→ 422。"""
    try:
        round_ids = _ipdb_ops_read.parse_round_summary_ids(ids)
    except ValueError as e:
        raise HTTPException(422, str(e))
    return {"rounds": _ipdb_ops_read.rounds_summary(round_ids)}


@app.get("/api/ops/precedents", response_model=OpsPrecedentsOut,
         dependencies=[*_ADMIN_DEPS], responses=_ERRS_422_500)
async def list_ops_precedents(kws: str = ""):
    """无 kws = 全量倒序；kws = 词法检索（逗号/空白分隔多词，rg OR；
    rc≥2 基础设施故障 500 不伪装空——T2 Minor-3 判例，经 P1 rg 助手）。"""
    parts = _ipdb_ops_read.parse_kws(kws)
    try:
        names = (_ipdb_ops_read.search_precedents(parts) if parts
                 else _ipdb_ops_read.list_precedents())
    except RuntimeError as e:
        raise ApiError(ErrorCode.internal, str(e))
    return {"precedents": names}


@app.get("/api/ops/precedents/export.zip",
         dependencies=[*_ADMIN_DEPS],
         responses={"200": {"description": "zip archive: precedents/*.md（含 _schema.md，库自描述）+ ledger.md",
                            "content": {"application/zip": {"schema": {}}}},
                    **_ERRS_422_500})
async def export_ops_precedents():
    """导出 = 全量判例 + 台账；固定 zip 时间戳 → 同树字节恒同（可回算）。"""
    data = _ipdb_ops_read.export_zip_bytes()
    return StreamingResponse(
        iter([data]), media_type="application/zip",
        headers={"Content-Disposition":
                 'attachment; filename="ops-precedents-export.zip"'})


@app.get("/api/ops/precedents/{name}", response_model=OpsFileTextOut,
         dependencies=[*_ADMIN_DEPS],
         responses={**_ERRS_422_500,
                    "404": {"model": ErrorEnvelope,
                            "description": "unknown precedent"}})
async def read_ops_precedent(name: str):
    try:
        return {"text": _ipdb_ops_read.read_precedent(name)}
    except ValueError as e:
        raise HTTPException(422, str(e))
    except FileNotFoundError:
        raise ApiError(ErrorCode.not_found, f"unknown precedent: {name}")


@app.post("/api/ops/ruling", response_model=OpsRulingOut,
          dependencies=[*_ADMIN_DEPS],
          responses={**_ERRS_422_500,
                     "404": {"model": ErrorEnvelope,
                             "description": "unknown package"}})
async def create_ops_ruling(payload: OpsRulingIn):
    """人裁三动作（同意/否决/修正）落判例：新建条目或 superseded_by 链；
    幂等（重复同裁零副作用）；production_delta 恒 null（30 天写回独立后续批）。"""
    try:
        return _ipdb_ops_store.write_ruling(
            payload.package, payload.suggestion, payload.verdict,
            payload.amendment)
    except ValueError as e:
        raise HTTPException(422, str(e))
    except FileNotFoundError as e:
        raise ApiError(ErrorCode.not_found, str(e))


# ── ops 待审条目读面(P1 §1,票 #153 T1;四键审阅写面 = T3,见下方
# review 路由)── 列表序 = active 先见 → severity 降序 → cause_group 升序
# → 新条目先见(排序真源 = _ops_items.list_items,路由不复制);空库 =
# 空列表(空是真实态,沿 _ops_read 同判例);条目库坏文件 → 500 显式失败
# 不伪装空(无证据≠清白)。


@app.get("/api/ops/items", response_model=OpsItemsOut,
         dependencies=[*_ADMIN_DEPS], responses=_ERRS_422_500)
async def list_ops_items():
    try:
        return {"items": _ipdb_ops_items.list_items()}
    except ValueError as e:
        raise ApiError(ErrorCode.internal, str(e))


# ── #1218 运营告警治理三件(编排本体见 ipdb/_ops_autoclose.py 模块头)──
# 全部 admin 面(_ADMIN_DEPS 同律);错误分诊沿 review/decide 先例:坏条目
# 文件/存储意外 → 500 显式失败(无证据≠清白),分步提交语义在编排层。
# 注意路由序:close-recovered/by-source 是字面段,必须挂在下方 /{item_id}
# 形状路由之前——FastAPI 按注册序匹配,放后面会被 {item_id} 吃掉。

@app.post("/api/ops/items/close-recovered",
          response_model=OpsCloseRecoveredOut,
          dependencies=[*_ADMIN_DEPS], responses=_ERRS_422_500)
async def close_recovered_ops_items():
    """一键关已恢复项(#1218 ①):恢复证据 = 源当前不 stale(复用
    _alerts staleness 数学)+ 无在飞坏键(宁少算);只关 active,
    逐条判例 agreed 留痕(自动动作可审计可翻案)。"""
    try:
        return await asyncio.to_thread(_ipdb_ops_autoclose.close_recovered)
    except FileNotFoundError as e:
        raise ApiError(ErrorCode.not_found, str(e))
    except ValueError as e:
        raise ApiError(ErrorCode.internal, str(e))


@app.get("/api/ops/items/by-source", response_model=OpsSourceGroupsOut,
         dependencies=[*_ADMIN_DEPS], responses=_ERRS_422_500)
async def list_ops_items_by_source():
    """按源聚合读面(#1218 ③):38 条折 23 行的读法;纯读,写面
    dedup_key 三元组去重键不动(真源 = _ops_items.aggregate_by_source)。"""
    try:
        return {"groups": _ipdb_ops_items.aggregate_by_source(
            _ipdb_ops_items.list_items())}
    except ValueError as e:
        raise ApiError(ErrorCode.internal, str(e))


@app.get("/api/ops/items/{item_id}", response_model=OpsFileTextOut,
         dependencies=[*_ADMIN_DEPS],
         responses={**_ERRS_422_500,
                    "404": {"model": ErrorEnvelope,
                            "description": "unknown item"}})
async def read_ops_item(item_id: str):
    try:
        return {"text": _ipdb_ops_items.read_item(item_id)}
    except ValueError as e:
        raise HTTPException(422, str(e))
    except FileNotFoundError:
        raise ApiError(ErrorCode.not_found, f"unknown item: {item_id}")


# ── ops 审阅四键写面(P1 §3,票 #155,spec #152 §3)── 全部 admin 面
# (沿 _ADMIN_DEPS 惯例);编排/裁记(可逆闭集、集外仅立项、失败分步
# 自愈、snooze 惰性唤醒、终态拒审)见 ipdb/_ops_review.py 模块头,路由
# 不复制。错误面分诊:请求面校验 → 422(validation_error 信封);未知
# 条目 → 404;执行失败/坏条目文件 → 500 显式不吞(无证据≠清白)。


@app.post("/api/ops/items/{item_id}/review", response_model=OpsItemReviewOut,
          dependencies=[*_ADMIN_DEPS],
          responses={**_ERRS_422_500,
                     "404": {"model": ErrorEnvelope,
                             "description": "unknown item"}})
async def review_ops_item(item_id: str, payload: OpsItemReviewIn):
    """四键审阅(spec #152 §3):agree/modify(可逆闭集直接执行,集外判例
    only+待集成清单既有闭集语义「仅立项」)/ ignore(reason 必填,判例
    overruled)/ snooze(wake_at 到期回 active = 读取面惰性判定,无定时器);
    判例落盘沿用 write_ruling 四律(item_id 关联);条目状态经 set_status
    合法迁移闭集(终态拒审:复开 = 新条目链指)。"""
    try:
        return await asyncio.to_thread(
            _ipdb_ops_review.review_item, item_id, payload.verdict,
            args=payload.args, reason=payload.reason, wake_at=payload.wake_at)
    except _ipdb_ops_review.ReviewValidationError as e:
        raise HTTPException(422, str(e))
    except FileNotFoundError as e:
        raise ApiError(ErrorCode.not_found, str(e))
    except _ipdb_ops_review.ExecutionError as e:
        raise ApiError(ErrorCode.internal, str(e))
    except ValueError as e:
        # 坏条目文件/存储层意外:500 显式失败,不伪装空(无证据≠清白)
        raise ApiError(ErrorCode.internal, str(e))


@app.post("/api/ops/items/{item_id}/decide", response_model=OpsItemDecideOut,
          dependencies=[*_ADMIN_DEPS],
          responses={**_ERRS_422_500,
                     "404": {"model": ErrorEnvelope,
                             "description": "unknown item"}})
async def decide_ops_item(item_id: str, payload: OpsItemDecideIn):
    """二键直裁(#741;design #739 §3.3):Lark 卡片与待处理页两端同经
    _ops_review.decide(同一份状态)。disable = 可逆闭集直接执行 + 判例
    agreed + 停源连带关同源条目(分叉 F);watch = snooze days 天不落判例;
    已终态 → already_done 200(design §3.4 语义幂等,Lark 重试不炸 4xx)。"""
    try:
        return await asyncio.to_thread(
            _ipdb_ops_review.decide, item_id, payload.decision,
            days=payload.days, origin="web")   # 溯源固定 web,不收客户端自报(S-3)
    except _ipdb_ops_review.ReviewValidationError as e:
        raise HTTPException(422, str(e))
    except FileNotFoundError as e:
        raise ApiError(ErrorCode.not_found, str(e))
    except _ipdb_ops_review.ExecutionError as e:
        raise ApiError(ErrorCode.internal, str(e))
    except ValueError as e:
        raise ApiError(ErrorCode.internal, str(e))


# ── ops agent 配置面（票 #140 立：选模型 + 填 key；票 #143 多供应商扩面：
# 动态目录 + api_keys + qualified 模型值）── 全部 admin 面（沿 P2/P3
# _ADMIN_DEPS 惯例）；出参永不回显完整 key（configured+tail4，沿 token 面先例）；
# 优先级链/目录兜底/坏文件语义见 ipdb/_ops_config.py 模块头；每次 spawn 现读 →
# 改完即生效无需重启。status/update 在 to_thread 里跑：目录缓存 miss 时要
# 子调用 node dump（~0.3s，不能堵事件循环；TTL 窗外罕见）。

@app.get("/api/ops/agent-config", response_model=OpsAgentConfigOut,
         dependencies=[*_ADMIN_DEPS], responses=_ERRS_422_500)
async def read_ops_agent_config():
    try:
        return await asyncio.to_thread(_ipdb_ops_config.status)
    except RuntimeError as e:  # 坏文件显式失败，不伪装未配置（无证据≠清白）
        raise ApiError(ErrorCode.internal, str(e))


# agent-config 写口互斥(评审 P2-6,#977 修批 2026-12-08):两个 handler 各自
# 在 to_thread 里「读-改-写配置 + 物化」,前端「一家的保存中不禁用别家」
# (SettingsProviderRow.tsx:15-16),无锁时 A 的读-改-写可被 B 的删键插入,
# 把含已删 key 的旧 auth.json 写回(已删凭证重新生效)。拉轮路径不持锁,
# 靠下一个触发点自愈。
_ops_agent_config_lock = threading.Lock()


def _update_ops_agent_config_sync(payload: OpsAgentConfigIn) -> dict:
    """PUT 写盘 + 派生文件重物化(同一线程;#977,2026-12-08):页面上改
    模型 / 配 key 后,定时 cron 轮(docker exec 直跑引擎,只读 ops 树文件)
    下一窗即生效,不必等后端拉起一轮。物化异常走既有 500 路径:RuntimeError
    → ApiError internal,OSError 落未处理兜底;500 可能晚于配置落盘,
    重试即可(输入保留,再点一次保存即自愈)。"""
    with _ops_agent_config_lock:
        status = _ipdb_ops_config.update(
            payload.model_health, payload.model_discover, payload.api_keys,
            payload.tool_keys)
        # 默认 prune_stale_auth=False(#977 评审 P1 修订):PUT 不能删 key,
        # 走到零 key 分支说明本路径从没写过 auth.json,手工件不能删。
        _ipdb_ops_rounds.materialize_derived_files()
        return status


@app.put("/api/ops/agent-config", response_model=OpsAgentConfigOut,
         dependencies=[*_ADMIN_DEPS], responses=_ERRS_422_500)
async def update_ops_agent_config(payload: OpsAgentConfigIn):
    """字段缺省 = 保持不改；api_keys 值空串 = 该家保持不改（无清除面）；
    tool_keys 值空串/槽外 id = 422（非空校验，PR3a）；
    目录外模型 422（消息不带 key 值）。"""
    try:
        return await asyncio.to_thread(_update_ops_agent_config_sync, payload)
    except ValueError as e:
        raise HTTPException(422, str(e))
    except RuntimeError as e:
        raise ApiError(ErrorCode.internal, str(e))


def _delete_ops_agent_config_key_sync(kind: str, key_id: str) -> dict:
    """DELETE 删键 + 派生文件重物化(同一线程;#977,2026-12-08):删最后一
    个 api key 后 auth.json 随物化被删(引擎不再读到已删除的凭证),失败
    路径同 PUT(RuntimeError → ApiError internal;OSError 落未处理兜底;
    500 可能晚于配置落盘,重试即 422——键已不在盘上)。"""
    with _ops_agent_config_lock:
        status = _ipdb_ops_config.delete_key(kind, key_id)
        # 只在删 api_keys 时 prune(#977 评审 P1 修订):这条路配置刚有过 key,
        # 且新代码下每次产生配置 key 的 PUT 都已立即重物化,盘上文件是我们
        # 写的;可接受残留:key 手改盘放进且自部署以来没触发过任何物化时,
        # 会删掉内容更丰富的手工件(部署后首次启动已重写过,窗口极窄)。
        # DELETE tool_keys 不碰 api_keys,零 key 分支的文件只可能是手工件。
        _ipdb_ops_rounds.materialize_derived_files(
            prune_stale_auth=(kind == "api_keys"))
        return status


@app.delete("/api/ops/agent-config/keys/{kind}/{key_id}", status_code=204,
            dependencies=[*_ADMIN_DEPS], responses=_ERRS_422_500)
async def delete_ops_agent_config_key(kind: str, key_id: str):
    """删单家 key(主会话追加裁,#741 批):从 agent-config.json 删该键,
    之后回落 env / 显示未配置;kind/id 闭集外或不在盘上 422;校验与原子写
    同 PUT(语义见 _ops_config.delete_key)。"""
    try:
        await asyncio.to_thread(_delete_ops_agent_config_key_sync, kind, key_id)
    except ValueError as e:
        raise HTTPException(422, str(e))
    except RuntimeError as e:
        raise ApiError(ErrorCode.internal, str(e))



@app.post("/api/ops/lark/callback", response_model=LarkCallbackOut,
          response_model_exclude_none=True,
          responses={"401": {"model": ErrorEnvelope,
                             "description": "验签/解密/token 不符"},
                     "404": {"model": ErrorEnvelope,
                             "description": "lark_app 未配置(不泄露配置态,运维看日志)"},
                     "503": {"model": ErrorEnvelope,
                             "description": "lark_app 缺 encrypt_key(明文降级钉死,防御面)"}})
async def ops_lark_callback(request: Request):
    """Lark 卡片回调(#741;design #739 §3.2/§3.4)。**无 _ADMIN_DEPS**
    (Lark 服务器没有管理员会话),鉴权 = 验签三件套(签名/时间戳窗 5min/
    verification token);加密策略与解密在 _lark.verify_headers。

    - url_verification → 原样回 challenge(开发者在 Lark 后台填回调地址用);
    - card.action.trigger → lark_events 按 event_id 幂等(design §3.4:同 id
      重放回存过的响应副本),动作经 _ops_review.decide(与待处理页同一份
      状态),3 秒内同响应回 toast + 新卡片(Lark 原位回写);
    - 非法 decision / 条目缺失 / 执行失败 → 200 + error toast,卡片不回写
      (§3.5:不在 4xx/5xx 上让 Lark 反复重试;卡片保留两键可重点)。
    """
    # S-1(修批):验签前先拒超大 body —— 回调体实际 ≤几 KB,64KB 紧帽
    # (>16MB 已被 _SIZE_CHECKED_PATHS 中间层拒,这里收紧到回调语义的真实上限)
    cl = request.headers.get("content-length")
    if cl and cl.isdigit() and int(cl) > _LARK_CALLBACK_MAX_BODY:
        raise HTTPException(413, "lark callback body too large")
    raw = await request.body()
    cfg = _ipdb_alert_channels.lark_app_credentials()
    if cfg is None:
        # D4/S-9:404 通用信封,不向匿名调用方泄露「通知配了没」;运维看日志
        logging.getLogger("uvicorn.error").warning(
            "lark_app 未配置,回调被调用(通用 404 信封返回)")
        raise ApiError(ErrorCode.not_found, "Not Found")
    if not cfg.get("encrypt_key"):
        # S-8:明文降级钉死 —— 生产五值任缺本就 lark_app_credentials()=None,
        # 这里只是防御(手工改盘出半套凭据时不走无验签明文路)
        raise HTTPException(503, "lark 回调不可用")
    try:
        event = _ipdb_lark.verify_headers(request.headers, raw, cfg)
    except _ipdb_lark.LarkAuthError:
        raise HTTPException(401, "lark 回调校验失败")   # 不回显 body(含 open_id)
    if event.get("type") == "url_verification":
        return {"challenge": event.get("challenge", "")}
    header = event.get("header") or {}
    if header.get("event_type") != "card.action.trigger":
        return {}   # 未订阅的事件类型:200 空回(免 Lark 重试)
    event_id = header.get("event_id") or ""
    seen = _ipdb_alerts.lark_event_seen(event_id)
    if seen is not None:
        return seen

    def _error_toast(text: str) -> dict:
        return {"toast": {"type": "error", "content": text}}

    action = (event.get("event") or {}).get("action") or {}
    value = action.get("value") or {}
    operator = ((event.get("event") or {}).get("operator") or {}).get("open_id")
    if not isinstance(value.get("item"), str) \
            or value.get("decision") not in _ipdb_ops_review.DECIDE_DECISIONS:
        return _error_toast("按钮数据不合法;去运营页→待处理处理")
    try:
        result = await asyncio.to_thread(
            _ipdb_ops_review.decide, value["item"], value["decision"],
            origin=f"lark:{operator or 'unknown'}")
    except _ipdb_ops_review.ReviewValidationError as e:
        return _error_toast(f"操作被拒:{e}")
    except FileNotFoundError:
        return _error_toast("条目不存在(可能已清理);去运营页→待处理处理")
    except Exception:   # ExecutionError/存储面故障:不吞成 5xx(Lark 重试风暴)
        logging.getLogger("uvicorn.error").warning(
            "lark 回调 decide 执行失败 event_id=%s", event_id, exc_info=True)
        return _error_toast("停用失败:执行面故障;去运营页→待处理处理")
    if result.get("already_done"):
        toast = "已处理过(停用/观察),无需重复操作。"
    elif result["decision"] == "disable":
        toast = f"已停用 {result.get('source', '?')}"
    else:
        toast = f"继续观察 {(result.get('wake_at') or '?')[:10]}"
    resp = {"toast": {"type": "success", "content": toast},
            "card": {"type": "raw", "data": _ipdb_lark.decided_card(result)}}
    _ipdb_alerts.lark_event_record(event_id, resp)
    return resp


# SPA 静态挂载：必须最后注册——starlette 按声明序匹配，Mount("/") 在前会拦截
# 之后才注册的 API 路由：StaticFiles 对非 GET/HEAD 回 405 Method Not Allowed，
# CI 有 dist 的 job（#1225 起只剩 frontend / contrast 供 dist；旧 backend_toplevel
# 供 dist 形态下 test_lark_callback 九条 405 即此根因，run 46686997245；本地无
# dist 不挂载而假绿，#741 CI 修批）。挪到全部
# API 路由之后：API 先匹配，静态只兜剩余路径；对既有的 GET/静态行为面不变。
# frontend/dist 存在才挂（docker 镜像/CI 供 dist；纯 API 环境不挂）。
_env_static = _ipdb_paths.static_dir()
if _env_static:
    _static_dir = _env_static
if _static_dir.exists():
    app.mount("/", SpaStaticFiles(directory=str(_static_dir), html=True), name="frontend")
    logging.info("Serving frontend from %s", _static_dir)
else:
    logging.info("No frontend build at %s — API only", _static_dir)
