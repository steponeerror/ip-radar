"""eval 评测端点(/api/eval:概览、模型、明细、执行与取消)。"""
from fastapi import APIRouter, Depends
from ipdb import _registry as _ipdb_registry
from ipdb._eval_manager import EvalManager, EvalBusyError
from ipdb._eval_reader import read_model, read_overview, read_source
from ipdb._api_models import (
    AckOut,
    ErrorEnvelope, EvalDetailOut, EvalJobAcceptedOut, EvalModelOut,
    EvalOverviewOut,
)
from ipdb._errors import (
    ApiError, ErrorCode,
)

from .deps import _ADMIN_DEPS, _ERRS_422_500, _ERRS_READY, _ERRS_SOURCE, require_ready

router = APIRouter()

# eval 单槽任务管理(spec §5.2):子进程隔离,消融不碰主进程 _disabled
eval_manager = EvalManager()

# ── eval 端点(spec 2026-08-28 §5.2:成绩单上墙)──
# 三条 GET 2026-09-22 审计 F2 收进 admin 面(源可靠性模型不对外);仍是
# 纯文件读(历史报告),不碰 LMDB → 不挂 require_ready(warming 期仍能
# 诚实报告过往 verdict);POST run 会起子进程对当前 DB 做消融评估,
# warming 期评估无意义 → 与 lookup 同门。PR③ 统一错误信封。

@router.get("/api/eval", response_model=EvalOverviewOut,
          dependencies=[*_ADMIN_DEPS],
          responses=_ERRS_422_500)
async def eval_overview_route():
    """全源最新 eval verdict 摘要 + 当前 eval 任务状态(current_job)。"""
    return {"current_job": eval_manager.current, "verdicts": read_overview()}


@router.get("/api/eval/model", response_model=EvalModelOut,
          dependencies=[*_ADMIN_DEPS],
          responses=_ERRS_422_500)
async def eval_model_route():
    """源池 corroboration-contrast 模型报告(advisory 只读;θ̂/CI/below-market
    永远是 corroboration 语义不是 accuracy;SOURCE_RELIABILITY 不由它派生)。
    注册在 /api/eval/{source} 之前 —— 否则 "model" 被当源名吃掉。"""
    return {"latest": read_model()}


@router.get("/api/eval/{source}", response_model=EvalDetailOut,
          dependencies=[*_ADMIN_DEPS],
          responses=_ERRS_SOURCE)
async def eval_detail_route(source: str):
    """单源 eval 历史 + 最新详情;源存在但无报告 → latest null。"""
    src = _ipdb_registry.find_source(source)
    if src is None:
        raise ApiError(ErrorCode.source_not_found, f"unknown source: {source}")
    return read_source(source)


@router.post("/api/eval/{source}/run", status_code=202,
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


@router.post("/api/eval/jobs/{job_id}/cancel", response_model=AckOut,
          dependencies=[*_ADMIN_DEPS],
          responses=_ERRS_422_500)
async def eval_cancel_job_route(job_id: str):
    """取消在跑的 eval job(#778):杀评测进程组,job 落 cancelled 终态。
    job 不在跑/不存在时同样 ack(tasks cancel 同款幂等语义;路由不用返回
    值区分)。路径是静态段 jobs + 动态尾,不会被 /api/eval/{source} 吃掉
    (后者只一段)。"""
    eval_manager.cancel(job_id)
    return {"ok": True}
