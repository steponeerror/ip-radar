"""运营端点(/api/ops:运营轮、台账、裁决、事项与 agent 配置)。"""
import asyncio
import logging
import threading

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import StreamingResponse

from ipdb import manager
from ipdb import _background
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
from ipdb._api_models import (
    ErrorEnvelope,
    OpsAgentConfigIn, OpsAgentConfigOut,
    LarkCallbackOut,
    OpsFileTextOut, OpsPackagesOut,
    OpsLedgerRecordsOut, OpsRoundsSummaryOut,
    OpsItemReviewIn, OpsItemReviewOut, OpsItemDecideIn, OpsItemDecideOut,
    OpsPrecedentsOut, OpsRoundIn, OpsRulingIn, OpsRulingOut,
    OpsItemsOut,
    OpsCloseRecoveredOut,
    OpsSourceGroupsOut,
    TaskAcceptedOut,
)
from ipdb._errors import (
    ApiError, ErrorCode,
)

from .deps import _ADMIN_DEPS, _ERRS_422_500

router = APIRouter()

# lark 回调体真实上限(回调卡动作 JSON ≤几 KB;>16MB 已由 main.py 的 _SIZE_CHECKED_PATHS 中间层拒,
# 这里再收 64KB 紧帽,验签前就拒 —— S-1 修批裁决)
_LARK_CALLBACK_MAX_BODY = 64 * 1024

# ── ops 轮次端点（P2，票 #134；产品化批 Task P2）──
# 串行车道（裁①闸二）：源更新在飞/ops 轮在飞 → 409 eval_busy（一轮一车道，
# 拒绝不排队——重活互斥，admin 见状可重试）；围栏/zai key/轮次信封/台账语义
# 见 ipdb/_ops_rounds.py 模块头；SSE 进度复用 /api/events（task/task_log 事件，
# stderr [turn]/[tool] 行透传）；取消复用 POST /api/tasks/{task_id}/cancel。

@router.post("/api/ops/rounds", status_code=202, response_model=TaskAcceptedOut,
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


@router.get("/api/ops/packages", response_model=OpsPackagesOut,
         dependencies=[*_ADMIN_DEPS], responses=_ERRS_422_500)
async def list_ops_packages():
    return {"packages": _ipdb_ops_read.list_packages()}


@router.get("/api/ops/packages/{name}", response_model=OpsFileTextOut,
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


@router.get("/api/ops/ledger", response_model=OpsFileTextOut,
         dependencies=[*_ADMIN_DEPS], responses=_ERRS_422_500)
async def read_ops_ledger():
    return {"text": _ipdb_ops_read.read_ledger()}


@router.get("/api/ops/ledger/records", response_model=OpsLedgerRecordsOut,
         dependencies=[*_ADMIN_DEPS], responses=_ERRS_422_500)
async def read_ops_ledger_records():
    """台账结构化记录(档案页历史执行 T1 解析 + T2 聚合/折叠;设计 §2.1/§2.2)。

    解析/折叠/聚合单源 = _ops_read.ledger_overview(前端不再切列不再算数);
    n = 缺省筛选行数(裁决 4);other_records 缺省不进 records(裁决 3)。
    全文接口(/api/ops/ledger)保留给「看原始文件」与外部脚本。"""
    return _ipdb_ops_read.ledger_overview(_ipdb_ops_read.read_ledger())


@router.get("/api/ops/rounds/summary", response_model=OpsRoundsSummaryOut,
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


@router.get("/api/ops/precedents", response_model=OpsPrecedentsOut,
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


@router.get("/api/ops/precedents/export.zip",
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


@router.get("/api/ops/precedents/{name}", response_model=OpsFileTextOut,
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


@router.post("/api/ops/ruling", response_model=OpsRulingOut,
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


@router.get("/api/ops/items", response_model=OpsItemsOut,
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

@router.post("/api/ops/items/close-recovered",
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


@router.get("/api/ops/items/by-source", response_model=OpsSourceGroupsOut,
         dependencies=[*_ADMIN_DEPS], responses=_ERRS_422_500)
async def list_ops_items_by_source():
    """按源聚合读面(#1218 ③):38 条折 23 行的读法;纯读,写面
    dedup_key 三元组去重键不动(真源 = _ops_items.aggregate_by_source)。"""
    try:
        return {"groups": _ipdb_ops_items.aggregate_by_source(
            _ipdb_ops_items.list_items())}
    except ValueError as e:
        raise ApiError(ErrorCode.internal, str(e))


@router.get("/api/ops/items/{item_id}", response_model=OpsFileTextOut,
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


@router.post("/api/ops/items/{item_id}/review", response_model=OpsItemReviewOut,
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


@router.post("/api/ops/items/{item_id}/decide", response_model=OpsItemDecideOut,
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

@router.get("/api/ops/agent-config", response_model=OpsAgentConfigOut,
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


@router.put("/api/ops/agent-config", response_model=OpsAgentConfigOut,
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


@router.delete("/api/ops/agent-config/keys/{kind}/{key_id}", status_code=204,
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



@router.post("/api/ops/lark/callback", response_model=LarkCallbackOut,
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
