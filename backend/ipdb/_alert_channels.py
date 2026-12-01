"""通知渠道列表存取(#741;照 _tokens.py 形态:UI 值优先、write-only、0600)。

形态裁决(design.md §4/§12,#739 全按推荐):
- UI 列表非空 → load() **覆盖** os.environ["IP_RADAR_ALERT_URLS"](逗号拼串;
  让 _alerts.push 与 node 侧 finding-exit.mjs 零改动——两处都读同一 env 键,
  _SPAWN_ENV_EXACT 已透传);列表空/文件缺 → 回落启动快照(= 生产 override
  里的 Lark webhook),与 token 面「清除回落 .env 启动值」同语义。
- 完整值永不回显:status() 只出 kind/scheme/tail4;日志不打值。
- scheme 白名单:apprise 通用形 lark:// feishu:// https:// mailto:// json://
  form://;长度 ≤512(同 _tokens.MAX_TOKEN_LEN 口径)。
- lark_app(#739 §12 第 5 点):应用机器人五凭据(app_id/app_secret/
  verification_token/encrypt_key/chat_id)同文件同写法落盘(write-only,
  尾 4 回显,可整体清除);带按钮的交互卡片走这条腿,URL 渠道继续走
  apprise 纯文本(apprise lark 插件无卡片无 sign,lark-protocol-check.md ④)。
"""
import json
import logging
import os
import secrets

from . import _alerts, _paths

logger = logging.getLogger(__name__)

# scheme 白名单(design §4;feishu:// = apprise 国内版兄弟插件,lark-protocol-check ④)
_SCHEMES = ("lark://", "feishu://", "https://", "mailto://", "json://", "form://")
MAX_URL_LEN = 512
# 应用机器人五凭据(#739 §12;write-only,整存整取)
LARK_APP_FIELDS = ("app_id", "app_secret", "verification_token",
                   "encrypt_key", "chat_id")
_LARK_APP_KEY = "lark_app"          # 渠道列表 JSON 里的保留键
_ENV_FALLBACK = "lark_app"          # 路由段保留 id(env 兜底无 UI 行,不可删)

# 启动快照:模块导入期捕获(_tokens._BOOT_SNAPSHOT 同律)。「列表清空」回落
# .env/compose 注入的启动值;无启动值(None)→ 清空即从 environ 移除。
_BOOT_SNAPSHOT: str | None = os.environ.get("IP_RADAR_ALERT_URLS")


def _store_path():
    # 调用期解析(_tokens._tokens_path 同律):测试逐用例换 DATA_DIR
    return _paths.data_dir() / "alert_channels.json"


def _read_store() -> dict:
    path = _store_path()
    if not path.exists():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:   # 坏 JSON/不可读:不炸启动(_tokens 同裁)
        logger.warning("alert_channels.json unreadable (%s); ignoring", e)
        return {}
    return data if isinstance(data, dict) else {}


def _write_store(data: dict) -> None:
    """原子写 0600(_tokens._write_store 同款:fchmod 定死权限,umask 不参与)。"""
    path = _store_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.parent / (path.name + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.fchmod(fd, 0o600)
        os.write(fd, json.dumps(data, indent=2).encode("utf-8"))
    finally:
        os.close(fd)
    os.replace(tmp, path)


def _validate_value(value: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError("渠道值必须是非空字符串")
    if len(value) > MAX_URL_LEN:
        raise ValueError(f"渠道值超长(>{MAX_URL_LEN} 字符)")
    if not value.startswith(_SCHEMES):
        raise ValueError(
            f"scheme 白名单外:{value.split('://', 1)[0] if '://' in value else value[:6]!r}"
            f"(只认 {' '.join(_SCHEMES)})")
    return value


def _channels_of(data: dict) -> list[dict]:
    raw = data.get("channels")
    return raw if isinstance(raw, list) else []


_FROM_MODULE = object()   # boot_snapshot 哨兵:缺省 = 用导入期捕获的快照


def load(boot_snapshot=_FROM_MODULE) -> None:
    """lifespan 早期调用(#741 接线表 main.py lifespan 一行)。

    UI 列表非空 → 覆盖 env(UI 优先裁决);列表空/文件缺 → 回落启动快照
    (部署零变化门槛:文件不存在 = 环境与现状逐字节等价)。防御:非 dict
    行/空白值跳过(手工改过的文件不得 brick 启动)。
    boot_snapshot:测试注入缝(显式传值/None 免私有名 patch;#615 纪律),
    生产一律缺省 = 导入期捕获的 _BOOT_SNAPSHOT。"""
    channels = _channels_of(_read_store())
    values = []
    for ch in channels:
        if isinstance(ch, dict) and isinstance(ch.get("value"), str) \
                and ch["value"].strip():
            values.append(ch["value"])
    if values:
        os.environ["IP_RADAR_ALERT_URLS"] = ",".join(values)
        return
    snap = _BOOT_SNAPSHOT if boot_snapshot is _FROM_MODULE else boot_snapshot
    if snap is not None:
        os.environ["IP_RADAR_ALERT_URLS"] = snap
    else:
        os.environ.pop("IP_RADAR_ALERT_URLS", None)


def set_all(items: list[dict]) -> list[dict]:
    """整表替换(design §4:少一个路由,与设置页「保存全部」同习惯;#743
    评审必改①契约钉死):列表里没带的 id → 删;行带已有 id 且 value 缺省 →
    **保持现值**(前端只回尾 4,不可能重填原值,这条是硬约束);带已有 id
    且 value 在 → 改;行不带 id → 增(value 必填,缺 = 422);未知 id =
    ValueError(路由 422)。先全量校验再落盘(写前门,坏入参零写);每次
    落盘后 load() 重写 env(即时生效)。返回 status() 行。"""
    if not isinstance(items, list):
        raise ValueError("channels 必须是数组(整表替换)")
    data = _read_store()
    channels = [ch for ch in _channels_of(data) if isinstance(ch, dict)]
    current = {ch["id"]: ch.get("value") for ch in channels if ch.get("id")}
    validated: list[dict] = []
    for it in items:
        if not isinstance(it, dict):
            raise ValueError("channels 行必须是映射 {id?, value}")
        value = it.get("value")
        cid = it.get("id")
        if cid is None:
            if value is None:
                raise ValueError("新增行必须带 value(行不带 id = 新增;value 缺 = 422)")
            validated.append({"id": secrets.token_hex(4),
                              "value": _validate_value(value)})
        elif cid in current:
            # 带已有 id、value 缺省 = 保持现值(前端不可能重填原值;#743 ①)
            validated.append({"id": cid, "value": _validate_value(value)
                              if value is not None else current[cid]})
        else:
            raise ValueError(f"未知渠道 id(只能改已有行或省略 id 新增): {cid!r}")
    data["channels"] = validated
    _write_store(data)
    load()
    return status()["channels"]


def delete_channel(cid: str) -> None:
    if cid == _ENV_FALLBACK:
        raise ValueError("env 兜底行不可删(清空 UI 列表即回到 env 值)")
    data = _read_store()
    channels = _channels_of(data)
    kept = [ch for ch in channels
            if not (isinstance(ch, dict) and ch.get("id") == cid)]
    if len(kept) == len(channels):
        raise ValueError(f"未知渠道 id: {cid!r}")
    data["channels"] = kept
    _write_store(data)
    load()


def _kind_of(value: str) -> str:
    scheme, _, rest = value.partition("://")
    if scheme in ("lark", "feishu"):
        return "lark"
    if scheme == "mailto":
        return "email"
    if scheme == "https" and ("larksuite" in rest or "feishu" in rest):
        return "lark"   # https 形的飞书 webhook(自定义机器人)
    return "generic"


def status() -> dict:
    """UI 列表逐行 + env 兜底值(脱敏)+ lark_app 五凭据(脱敏)。

    硬约束:完整值永不回显;tail4 = 尾 4 字符(_alerts._redact_url 同口径)。"""
    channels = []
    for ch in _channels_of(_read_store()):
        if not isinstance(ch, dict):
            continue
        value = ch.get("value") or ""
        scheme = value.split("://", 1)[0] + "://" if "://" in value else "?"
        channels.append({
            "id": ch.get("id", ""),
            "kind": _kind_of(value),
            "scheme": scheme,
            "tail4": value[-4:] if value else None,
            "configured_from": "ui",
        })
    env = (os.environ.get("IP_RADAR_ALERT_URLS") or "").strip()
    lark_app = _read_store().get(_LARK_APP_KEY)
    lark_app_out: dict = {}
    if isinstance(lark_app, dict):
        for field in LARK_APP_FIELDS:
            v = lark_app.get(field)
            if isinstance(v, str) and v.strip():
                lark_app_out[field] = {"configured": True, "tail4": v[-4:]}
            else:
                lark_app_out[field] = {"configured": False, "tail4": None}
    else:
        lark_app_out = {f: {"configured": False, "tail4": None}
                        for f in LARK_APP_FIELDS}
    return {
        "channels": channels,
        "effective_env": (f"…{env[-4:]}" if env else None),
        "lark_app": lark_app_out,
    }


def lark_app_credentials() -> dict | None:
    """应用机器人五凭据(_lark 发卡/回调验签消费;未配置 None)。"""
    raw = _read_store().get(_LARK_APP_KEY)
    if not isinstance(raw, dict):
        return None
    out = {f: raw.get(f) for f in LARK_APP_FIELDS}
    if not all(isinstance(v, str) and v.strip() for v in out.values()):
        return None   # 五值任缺 = 视同未配置(不拿半套凭据发卡,宁少算)
    return out


def set_lark_app(values: dict) -> dict:
    """五凭据整存(write-only);任一字段缺/空 = ValueError(路由 422)。"""
    if not isinstance(values, dict):
        raise ValueError("lark_app 凭据必须是映射")
    cleaned = {}
    for field in LARK_APP_FIELDS:
        v = values.get(field)
        if not isinstance(v, str) or not v.strip():
            raise ValueError(f"lark_app.{field} 必须是非空字符串")
        if len(v) > MAX_URL_LEN:
            raise ValueError(f"lark_app.{field} 超长(>{MAX_URL_LEN} 字符)")
        cleaned[field] = v
    data = _read_store()
    data[_LARK_APP_KEY] = cleaned
    _write_store(data)
    return status()["lark_app"]


def clear_lark_app() -> None:
    data = _read_store()
    data.pop(_LARK_APP_KEY, None)
    _write_store(data)


def test_channel(cid: str) -> dict:
    """单渠道测试发送(design §4):文本走 _alerts.push(urls=[该条]);
    kind==lark 且是 https 形 webhook 时同时发一张测试卡片(验证 webhook 腿
    能收 interactive——按钮回调不可用是协议事实,卡片本身能收到即算通,
    lark-protocol-check ①)。返回 {ok, card_sent(True/False/None)}。"""
    target = None
    for ch in _channels_of(_read_store()):
        if isinstance(ch, dict) and ch.get("id") == cid:
            target = ch.get("value")
            break
    if target is None:
        raise ValueError(f"未知渠道 id: {cid!r}")
    ok = _alerts.push("ipradar: 测试通知", "通知渠道测试(#741);收到即通。",
                      urls=[target])
    card_sent: bool | None = None
    if _kind_of(target) == "lark" and target.startswith("https://"):
        from . import _lark   # 惰性:协议 adapter 独立可测
        card_sent = _lark.send_webhook_card(
            target, _lark.test_card()) is not None
    return {"ok": ok, "card_sent": card_sent}
