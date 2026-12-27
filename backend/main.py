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
from ipdb import _ratelimit as _ipdb_ratelimit  # noqa: F401  (Task 7 限流;批量/版本/登录装饰器在本文件,查询端点的在 routers/query.py)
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

from routers.deps import (
    MAX_UPLOAD_BYTES,
    _ERRS_422_500, _ERRS_READY, _ERRS_SOURCE,
    require_admin_configured, _ADMIN_DEPS,
    _compute_window_sec, _cold_gate, require_ready,
    public_demo_enabled, _demo_admin_ips, _is_demo_admin,
    _carries_admin_credentials, _QUERY_AUTH_DEPS, _scope_fset,
    _offline_enabled_names,
)
from routers.stream import router as stream_router
from routers.query import router as query_router
from routers.sources import router as sources_router
from routers.eval import router as eval_router
from routers.service import router as service_router
from routers.admin import router as admin_router
from routers.ops import router as ops_router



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
    # 竞态,落到这里而不是 500 internal。信封与 routers/query.py 的
    # _ensure_key_type_enabled 同款(403 key_type_disabled,detail 带 key_type)。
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


def _warn_public_demo_misconfig() -> None:
    # 唯一生效值是 "1"(public_demo_enabled 精确比对)。"true"/"yes" 看似开了
    # 实则没开——守卫沉默、内部接口裸奔。启动时告警一次;绝不阻断启动。
    raw = os.environ.get("IP_RADAR_PUBLIC_DEMO")
    if raw and raw != "1":
        logging.warning(
            'IP_RADAR_PUBLIC_DEMO=%s has no effect; the only value that '
            'enables public demo mode is exactly "1"', raw)


# 拒超大请求体只覆盖这三条可见/公开接口(它们的 body 无声明上限即 OOM 面);
# 提成模块常量是为了让 test_middleware_order.py 能 monkeypatch 把隐藏端点
# 临时加进来,钉「守卫先于大小检查」的顺序(评审返工·必须改 2:行为腿
# 要有牙——写死在函数体里时那条用例对叠放顺序不敏感)。
_SIZE_CHECKED_PATHS = ("/api/upload/stream", "/api/query/stream",
                       # S-1(修批):lark 回调验签前整读 body,匿名可打的 OOM 面
                       "/api/ops/lark/callback")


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
            # chunked / 无声明:逐块累计封顶(同剖面助手见 routers/stream.py)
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


app.include_router(stream_router)  # 放在 query_ips_stream 原来的位置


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


app.include_router(query_router)  # 放在 lookup_by_family 原来的位置

app.include_router(sources_router)  # 放在 list_sources_route 原来的位置


app.include_router(eval_router)  # 放在 eval 桶第一条路由原来的位置
app.include_router(service_router)  # 放在 cancel_task_route 原来的位置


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


app.include_router(admin_router)  # 放在 admin_create_key 原来的位置

app.include_router(ops_router)  # 放在 start_ops_round 原来的位置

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
