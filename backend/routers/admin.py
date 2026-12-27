"""管理端点(/api/admin:密钥、令牌、告警渠道与 Lark 应用)。"""
import asyncio

from fastapi import APIRouter, HTTPException

from ipdb import _registry as _ipdb_registry
from ipdb import _tokens as _ipdb_tokens
from ipdb import _alert_channels as _ipdb_alert_channels   # 通知渠道读写口(#741)
from ipdb import _apikeys as _ipdb_apikeys  # noqa: F401  (ApiKeyMeta 注册进 Base.metadata,lifespan init_auth_db 建表)
from ipdb._api_models import (
    AlertChannelPutIn, AlertChannelsOut, AlertChannelTestOut,
    ApiKeyCreateIn, ApiKeyCreatedOut, ApiKeyOut, ApiKeyPatchIn,
    ErrorEnvelope, LarkAppCredentialsIn, LarkAppTestOut,
    TokenSetIn, TokenStatusOut,
)
from ipdb._errors import ApiError, ErrorCode

from .deps import _ADMIN_DEPS, _ERRS_422_500

router = APIRouter()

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


@router.post("/api/admin/keys", status_code=201, response_model=ApiKeyCreatedOut,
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


@router.get("/api/admin/keys", response_model=list[ApiKeyOut],
          dependencies=[*_ADMIN_DEPS],
          responses=_ERRS_422_500)
async def admin_list_keys():
    """全量密钥元数据,created_at 倒序。"""
    return await _ipdb_apikeys.list_keys()


@router.patch("/api/admin/keys/{sub}", response_model=ApiKeyOut,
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


@router.delete("/api/admin/keys/{sub}", status_code=204,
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

@router.get("/api/admin/tokens", response_model=list[TokenStatusOut],
          dependencies=[*_ADMIN_DEPS],
          responses=_ERRS_422_500)
async def admin_list_tokens():
    return _ipdb_tokens.status()


@router.put("/api/admin/tokens/{env_var}", status_code=204,
         dependencies=[*_ADMIN_DEPS],
         responses=_ERRS_422_500)
async def admin_set_token(env_var: str, payload: TokenSetIn):
    try:
        _ipdb_tokens.set_token(env_var, payload.value)
    except ValueError as e:
        raise HTTPException(422, str(e))   # 通用 handler 收敛为 validation_error 信封


@router.delete("/api/admin/tokens/{env_var}", status_code=204,
            dependencies=[*_ADMIN_DEPS],
            responses=_ERRS_422_500)
async def admin_clear_token(env_var: str):
    if env_var not in _ipdb_tokens.MANAGED:
        raise HTTPException(422, f"unknown managed env var: {env_var}")
    _ipdb_tokens.clear_token(env_var)


# ── 通知渠道列表(#741;照 token 面形态:UI 优先覆盖 env/write-only/尾 4)──
# 存储与加载语义见 ipdb/_alert_channels.py;完整值永不回显(硬约束)。
# lark-app 静态段路由必须先于 /{cid}(FastAPI 按声明序匹配)。

@router.get("/api/admin/alert-channels", response_model=AlertChannelsOut,
         dependencies=[*_ADMIN_DEPS], responses=_ERRS_422_500)
async def admin_list_alert_channels():
    return _ipdb_alert_channels.status()


@router.put("/api/admin/alert-channels", response_model=AlertChannelsOut,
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


@router.put("/api/admin/alert-channels/lark-app", response_model=AlertChannelsOut,
         dependencies=[*_ADMIN_DEPS], responses=_ERRS_422_500)
async def admin_set_lark_app(payload: LarkAppCredentialsIn):
    """应用机器人五凭据整存(write-only;#739 §12 第 5 点)。"""
    try:
        _ipdb_alert_channels.set_lark_app(payload.model_dump())
    except ValueError as e:
        raise HTTPException(422, str(e))
    return _ipdb_alert_channels.status()


@router.delete("/api/admin/alert-channels/lark-app", status_code=204,
            dependencies=[*_ADMIN_DEPS], responses=_ERRS_422_500)
async def admin_clear_lark_app():
    _ipdb_alert_channels.clear_lark_app()


@router.post("/api/admin/alert-channels/lark-app/test",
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


@router.delete("/api/admin/alert-channels/{cid}", status_code=204,
            dependencies=[*_ADMIN_DEPS], responses=_ERRS_422_500)
async def admin_delete_alert_channel(cid: str):
    try:
        _ipdb_alert_channels.delete_channel(cid)
    except ValueError as e:
        raise HTTPException(422, str(e))


@router.post("/api/admin/alert-channels/{cid}/test",
          response_model=AlertChannelTestOut, dependencies=[*_ADMIN_DEPS],
          responses=_ERRS_422_500)
async def admin_test_alert_channel(cid: str):
    """单渠道测试发送(文本走 _alerts.push urls= 单条;kind=lark 且 https 形
    webhook 时同时发一张测试卡片;返回 {ok, card_sent(True/False/None)}）。"""
    try:
        return await asyncio.to_thread(_ipdb_alert_channels.test_channel, cid)
    except ValueError as e:
        raise HTTPException(422, str(e))

