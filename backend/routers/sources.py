"""数据源管理端点(/api/sources:列表、开关、重扫、清盘等)。从 backend/main.py 原样搬来(架构评审卡 6);路径、依赖、响应声明都不变。"""
import asyncio
import logging
import os
import threading
from pathlib import Path
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel

from ipdb import (
    list_sources, set_source_enabled,
    manager,
)
from ipdb import _batch_pool
from ipdb import _registry as _ipdb_registry
from ipdb import _hashretention as _ipdb_hashretention
from ipdb import _purge_removed_source as _ipdb_purge   # #1799:已移除源清盘入口
from ipdb import _paths as _ipdb_paths
from ipdb._eval_reader import read_overview
from ipdb._api_models import (
    ErrorEnvelope, KeyTypesStateOut,
    SourceInfoOut, RescanResultOut,
    PurgeIn, PurgeOut, ResidueListOut,
    TaskAcceptedOut,
)
from ipdb._errors import ApiError, ErrorCode

from .deps import _ADMIN_DEPS, _ERRS_422_500, _ERRS_SOURCE, public_demo_enabled

router = APIRouter()


class SourceEnabledPatch(BaseModel):
    enabled: bool


class KeyTypePatchIn(BaseModel):
    """PATCH /api/sources/key-types 请求体(#1371,decisions.md 接口约定
    3):type 不在三值里 → 422 validation_error 信封(Literal 由 FastAPI
    自动校验)。"""
    type: Literal["domain", "url", "hash"]
    enabled: bool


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
            # 布局状态字典住在 main.py(启动期代码也读它)。本包不许在
            # 顶层 import main(会循环),这是全包唯一一处函数体内 import,
            # tests/core/test_routers_layout.py 的白名单钉着。原地 .update,
            # main.py 读到的还是同一个字典。
            from main import _ACTIVE_LAYOUT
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


@router.get("/api/sources", response_model=list[SourceInfoOut],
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


@router.get("/api/sources/key-types", response_model=KeyTypesStateOut,
          dependencies=[*_ADMIN_DEPS],
          responses=_ERRS_422_500)
async def get_key_types_route():
    """按类型总开关读面(#1371,decisions.md 接口约定 3):三键齐全、
    bool;状态块缺失 = 全开。声明在 /api/sources/{name} 之前——否则
    PATCH 会被动态段吃掉(Starlette 按声明序匹配,同 by-domain 注释)。"""
    return {"enabled": _ipdb_registry.key_types_state()}


@router.patch("/api/sources/key-types", response_model=KeyTypesStateOut,
           dependencies=[*_ADMIN_DEPS],
           responses=_ERRS_422_500)
async def set_key_type_route(patch: KeyTypePatchIn):
    """拨按类型总开关(#1371,decisions.md D4/D8):立刻生效、不排重建
    (开关只拦查询,数据与刷新不动);回拨动后的完整状态。"""
    return {"enabled": await asyncio.to_thread(
        _ipdb_registry.set_key_type_enabled, patch.type, patch.enabled)}


@router.post("/api/sources/rescan", response_model=RescanResultOut,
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

@router.get("/api/sources/residue", response_model=ResidueListOut,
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


@router.post("/api/sources/residue/{name}/purge", response_model=PurgeOut,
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


@router.delete("/api/sources/{name}", response_model=RescanResultOut,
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


@router.patch("/api/sources/{name}", response_model=SourceInfoOut,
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


@router.post("/api/sources/{name}/update", response_model=TaskAcceptedOut,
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
