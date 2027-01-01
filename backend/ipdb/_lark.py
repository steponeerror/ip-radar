"""Lark(飞书)协议 adapter(#741;设计 = docs/reports/2026-12-01-ops-cockpit-ui/
design.md §3/§12,协议事实 = 同目录 lark-protocol-check.md 直读官方文档)。

两条腿(§12 核实结论):
- webhook 自定义机器人(lark:///feishu:///https 形 apprise URL):纯文本 +
  测试卡片;卡片按钮收不到回调(协议事实①),发出去拿不到 message_id。
- 应用机器人(五凭据存 _alert_channels):im/v1/messages 发交互卡片,
  订阅 card.action.trigger 回调;本模块提供发卡/验签/解密/回写卡/PATCH 改卡。

协议要点(adapter 注释记档,出处 lark-protocol-check.md):
- 验签(除 url_verification 外):X-Lark-Signature = sha256(timestamp+nonce+
  encrypt_key+原始 body) hexdigest;时间戳偏差 >5 分钟拒绝是本实现自选防线
  (文档只要求比对,防重放保留并注明)。url_verification 是否带签名官方文档
  口径拿不准(lark-protocol-check.md ② 引文写「除 url_verification 外」),
  拿真机核后回填;此处按**不带签名**处理:解密后 type==url_verification
  跳过签名/时间戳窗(仍比 verification token),否则开发者后台回调地址校验
  会被我们自己的验签挡死(P1-2 修批)。比对一律 hmac.compare_digest
  (常数时间;签名/token 都是远程可比对秘密,P1-1 修批)。
- 加密:AES-256-CBC,key = SHA256(Encrypt Key),IV = base64 解码后前 16 字节,
  余下为密文;PKCS7 padding。url_verification 同样 {"encrypt":…} 进来、
  解密后明文回 {"challenge":…}(1 秒内)。
- 回写:3 秒内 HTTP 200 {"toast":…, "card":{"type":"raw","data":…}} 原位回写;
  卡片可交互 30 天、回写改卡 14 天(运营条目天然 <14 天,无实际风险)。
- PATCH /im/v1/messages/{id} 事后改卡:仅发卡身份可用(应用机器人);
  webhook 腿无 message_id 不能 PATCH。
- AES 解密用 cryptography(REQ 依声明加入 requirements,#741)。

网络面:真实 HTTP 经 _http_json 单缝;测试 monkeypatch 此缝,不发真网。
"""
import base64
import hashlib
import hmac
import json
import logging
import os
import urllib.request
from datetime import datetime, timezone

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

logger = logging.getLogger(__name__)

LARK_BASE = "https://open.feishu.cn/open-apis"
# 盘账本待裁卡片尾巴(#2221;_ops_notify 同引此串,单拼写不登记 roster——
# 四审 OCR-2321-1:两处字面量并成一处引用)
DISK_LEDGER_TAIL = "机器不自动删,去运营页看类别表再定。"
# 验签时间戳自选防线:偏差超此值 401(防重放;文档不要求,adapter 自裁记)
_MAX_TS_DRIFT_S = 300


class LarkAuthError(Exception):
    """回调验签/解密/Token 不符 → 路由 401(不回显 body,可能含 open_id)。"""


def _http_json(method: str, url: str, *, payload: dict | None = None,
               headers: dict | None = None) -> tuple[int, dict]:
    """HTTP 单缝(测试 monkeypatch 点):返回 (status, 解析后的 JSON)。"""
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(url, data=data, method=method,
                                 headers={"Content-Type": "application/json",
                                          **(headers or {})})
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        try:
            body = json.loads(e.read().decode("utf-8"))
        except Exception:
            body = {}
        return e.code, body


# ── 加密/验签原语(纯函数,直测)─────────────────────────────────────────

def compute_signature(timestamp: str, nonce: str, encrypt_key: str,
                      raw_body: bytes) -> str:
    """官方样例逐字同形:b1 = (timestamp+nonce+encrypt_key).utf8;b = b1+body;
    sha256(b).hexdigest()(lark-protocol-check ② 引文一)。"""
    b1 = (timestamp + nonce + encrypt_key).encode("utf-8")
    return hashlib.sha256(b1 + raw_body).hexdigest()


def decrypt_payload(encrypt_b64: str, encrypt_key: str) -> bytes:
    """AES-256-CBC 解密:key=SHA256(encrypt_key),iv=base64 解码前 16 字节,
    余下为密文;PKCS7 去 padding(lark-protocol-check ② 引文二)。坏密文
    ValueError(路由 401 面,不半解)。"""
    raw = base64.b64decode(encrypt_b64)
    if len(raw) <= 16:
        raise ValueError("encrypt 载荷过短(<16B IV)")
    key = hashlib.sha256(encrypt_key.encode("utf-8")).digest()
    dec = Cipher(algorithms.AES(key), modes.CBC(raw[:16])).decryptor()
    padded = dec.update(raw[16:]) + dec.finalize()
    if not padded or padded[-1] < 1 or padded[-1] > 16:
        raise ValueError("PKCS7 padding 非法")
    return padded[:-padded[-1]]


def verify_headers(headers, raw_body: bytes, cfg: dict, now_ts: float | None = None
                   ) -> dict:
    """回调入口校验 → 解析后的事件 dict(lark-protocol-check ①②③ 的落地)。

    headers = 请求头映射(大小写不敏感取值);cfg = _alert_channels.
    lark_app_credentials() 形(app_id/app_secret/verification_token/
    encrypt_key/chat_id)。流程:设了 encrypt_key → 先解密;解密后
    type==url_verification → 只比 token 直接返回(签名是否随
    url_verification 发送拿不准,按不带处理,见模块头 P1-2 修批注);
    其余事件 → 验签 + 时间戳窗(常数时间比对)。未设 encrypt_key → 明文
    直解(生产五值任缺即 None 走不到这,路由 503 钉死)。token 与
    verification_token 比对(url_verification 也查,官方样例 body 自带
    token)。任一不符 / 坏 JSON → LarkAuthError(401)。
    """
    def _h(name: str) -> str:
        for k, v in headers.items():
            if k.lower() == name:
                return v or ""
        return ""

    encrypt_key = cfg.get("encrypt_key") or ""
    token = cfg.get("verification_token") or ""
    if encrypt_key:
        try:
            text = decrypt_payload(
                json.loads(raw_body.decode("utf-8")).get("encrypt", ""),
                encrypt_key).decode("utf-8")
            body = json.loads(text)
        except Exception as e:
            raise LarkAuthError(f"解密失败: {e}") from None
    else:
        try:
            body = json.loads(raw_body.decode("utf-8"))
        except Exception as e:
            raise LarkAuthError(f"body 非合法 JSON: {e}") from None
    if not isinstance(body, dict):
        raise LarkAuthError("回调 body 非映射")
    if body.get("type") == "url_verification":
        # P1-2(修批):签名是否随 url_verification 发送拿不准,按不带
        # 处理;只比 token,challenge 回显无副作用,跳过验签无安全代价
        if not hmac.compare_digest(str(body.get("token") or ""), token):
            raise LarkAuthError("verification token 不符")
        return body
    if encrypt_key:
        ts, nonce = _h("x-lark-request-timestamp"), _h("x-lark-request-nonce")
        sig = _h("x-lark-signature")
        now = now_ts if now_ts is not None else datetime.now(timezone.utc).timestamp()
        try:
            if abs(now - float(ts)) > _MAX_TS_DRIFT_S:
                raise LarkAuthError("时间戳偏差超窗(防重放,实现自选)")
        except (TypeError, ValueError) as e:
            raise LarkAuthError(f"时间戳头非法: {ts!r}") from e
        # P1-1(修批):常数时间比对(前缀短路可逐字节恢复合法摘要)
        if not hmac.compare_digest(sig.encode("utf-8"),
                                   compute_signature(ts, nonce, encrypt_key,
                                                     raw_body).encode("utf-8")):
            raise LarkAuthError("签名不符")
    if not hmac.compare_digest(
            str(body.get("token")
                or (body.get("header") or {}).get("token") or ""), token):
        raise LarkAuthError("verification token 不符")
    return body


# ── 发卡(两条腿)与改卡 ────────────────────────────────────────────────

def tenant_access_token(cfg: dict, *, transport=None) -> str:
    """应用 tenant_access_token(2h 有效;本实现不缓存——发卡/改卡频率极低,
    每次现取,免缓存失效面)。失败 RuntimeError(调用方退化为文本腿)。"""
    status, body = (transport or _http_json)(
        "POST", f"{LARK_BASE}/auth/v3/tenant_access_token/internal",
        payload={"app_id": cfg["app_id"], "app_secret": cfg["app_secret"]})
    token = (body or {}).get("tenant_access_token")
    if status != 200 or not token:
        raise RuntimeError(f"tenant_access_token 获取失败: status={status}")
    return token


def _auth_headers(cfg: dict, *, transport=None) -> dict:
    return {"Authorization": f"Bearer {tenant_access_token(cfg, transport=transport)}"}


def send_card(cfg: dict, card: dict, *, transport=None) -> str | None:
    """应用机器人发交互卡片(im/v1/messages;receive_id_type=chat_id),
    返回 message_id(回写/PATCH 的锚);失败 None(调用方退化文本腿,
    design §3.5)。transport:HTTP 缝显式注入(测试用,免私有名 patch,
    #615 纪律;缺省 = _http_json)。"""
    try:
        status, body = (transport or _http_json)(
            "POST", f"{LARK_BASE}/im/v1/messages?receive_id_type=chat_id",
            payload={"receive_id": cfg["chat_id"], "msg_type": "interactive",
                     "content": json.dumps(card, ensure_ascii=False)},
            headers=_auth_headers(cfg, transport=transport))
        mid = ((body or {}).get("data") or {}).get("message_id")
        return mid if status in (200, 201) and mid else None
    except Exception:
        logger.warning("lark send_card 失败", exc_info=True)
        return None


def patch_card(cfg: dict, message_id: str, card: dict, *,
               transport=None) -> bool:
    """事后无条件改卡(PATCH /im/v1/messages/{id};仅发卡身份、14 天内、
    5 QPS——lark-protocol-check ③)。失败 False 不抛。transport 同 send_card。"""
    try:
        status, _ = (transport or _http_json)(
            "PATCH", f"{LARK_BASE}/im/v1/messages/{message_id}",
            payload={"content": json.dumps(card, ensure_ascii=False)},
            headers=_auth_headers(cfg, transport=transport))
        return status == 200
    except Exception:
        logger.warning("lark patch_card 失败(message_id=%s)", message_id,
                       exc_info=True)
        return False


def send_webhook_card(url: str, card: dict) -> str | None:
    """webhook 腿发卡片(自定义机器人;仅渠道测试面用——按钮回调收不到,
    协议事实①;无 message_id 出口)。失败 None 不抛。"""
    try:
        status, body = _http_json(
            "POST", url, payload={"msg_type": "interactive", "card": card})
        # 自定义机器人成功回 {"StatusCode":0,...}/{"code":0,...} 两种代际
        code = (body or {}).get("code", (body or {}).get("StatusCode"))
        return "webhook" if status == 200 and code == 0 else None
    except Exception:
        logger.warning("lark webhook 卡片发送失败", exc_info=True)
        return None


# ── 卡片文案(固定形,两键;design §3.7,文案规范 ui-guidelines §四:
# 问句式待办 + 后果随键)──────────────────────────────────────────────

def decide_card(item: dict) -> dict:
    """条目 → 待裁卡片(通用两键:value={item, decision};disk_usage 条目
    例外只陈述不带键,见分支)。item = 条目
    frontmatter(dedup_key/impact/id);正文 = 后果随键一句(停用/观察各自
    写清会提交什么)。"""
    dk = item.get("dedup_key") or {}
    source = dk.get("source", "?")
    sig = dk.get("error_signature", "?")
    if dk.get("probe_class") == "disk_usage":
        # PR #2321 评审 OCR-2321-3:盘账本条目没有「停用源」语义
        #(机器只报不删),卡片只陈述不带两键。
        return {
            "config": {"wide_screen_mode": True},
            "header": {"template": "orange",
                       "title": {"tag": "plain_text",
                                 "content": f"待裁:{source} 数据目录对 60 GB 线"}},
            "elements": [{"tag": "div", "text": {"tag": "lark_md",
                          "content": (f"{item.get('impact', '')}\n"
                                      + DISK_LEDGER_TAIL)}}],
        }
    title = f"待裁:{source} 连续探测异常({sig})"
    body_text = (
        f"{item.get('impact', '')}\n"
        f"**停用** = 这个源不再下载、查询里不再有它(可随时在源页重新启用);"
        f"**继续观察** = 7 天内不再提醒,源照常重试。"
    )
    return {
        "config": {"wide_screen_mode": True},
        "header": {"template": "orange",
                   "title": {"tag": "plain_text", "content": title}},
        "elements": [
            {"tag": "div", "text": {"tag": "lark_md", "content": body_text}},
            {"tag": "action", "actions": [
                {"tag": "button", "text": {"tag": "plain_text", "content": "停用"},
                 "type": "primary",
                 "value": {"item": item.get("id"), "decision": "disable"}},
                {"tag": "button", "text": {"tag": "plain_text", "content": "继续观察"},
                 "value": {"item": item.get("id"), "decision": "watch"}},
            ]},
        ],
    }


def decided_card(result: dict) -> dict:
    """裁决回执卡(原位回写;design §3.7 固定形)。result = decide() 返回
    (status/decision/wake_at/already_done/related_closed)。"""
    if result.get("already_done"):
        text = "已处理过(停用/观察),无需重复操作。"
        template = "blue"
    elif result["decision"] == "disable":
        text = (f"已停用 {result.get('source', '?')} · 在源页可重新启用"
                + (f";连带关闭同源条目 {result['related_closed']} 条"
                   if result.get("related_closed") else ""))
        template = "green"
    else:
        # wake_at = UTC ISO(decide 返回面);取日期 10 字符 = 本地语义粗粒度
        # (toast/卡片文案精度足够,不引时区面)
        wake_day = (result.get("wake_at") or "?")[:10]
        text = f"继续观察到 {wake_day} · 期间不提醒"
        template = "green"
    return {
        "config": {"wide_screen_mode": True},
        "header": {"template": template,
                   "title": {"tag": "plain_text", "content": "裁决完成"}},
        "elements": [{"tag": "div",
                      "text": {"tag": "lark_md", "content": text}}],
    }


def test_card() -> dict:
    """渠道测试卡片(无按钮——webhook 腿收不到回调,按钮发了也白发)。"""
    return {
        "config": {"wide_screen_mode": True},
        "header": {"template": "green",
                   "title": {"tag": "plain_text", "content": "ipradar 渠道测试"}},
        "elements": [{"tag": "div",
                      "text": {"tag": "lark_md",
                               "content": "收到即通(#741 渠道测试面)。"}}],
    }
