# backend/tests/alerts/test_lark.py — #741 Lark 协议 adapter
"""协议原语直测(签名/解密/验签链)+ 发卡缝(monkeypatch _http_json,零真网)。
协议事实真源 = lark-protocol-check.md(官方文档引文),断言不从被测模块抄。"""
import base64
import hashlib
import json
import os

import pytest
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from ipdb import _lark

CFG = {"app_id": "cli_a", "app_secret": "s3", "verification_token": "vtok",
       "encrypt_key": "ek", "chat_id": "oc_x"}


def _encrypt(plaintext: bytes, encrypt_key: str) -> str:
    """官方加密原理的测试侧对偶实现(key=SHA256(ek), 随机 IV, PKCS7)。"""
    key = hashlib.sha256(encrypt_key.encode()).digest()
    iv = os.urandom(16)
    pad = 16 - len(plaintext) % 16
    data = plaintext + bytes([pad]) * pad
    enc = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    return base64.b64encode(iv + enc.update(data) + enc.finalize()).decode()


def _signed_body(payload: dict, encrypt_key: str | None = None):
    body = json.dumps(payload).encode()
    headers = {"X-Lark-Request-Timestamp": "1700000000",
               "X-Lark-Request-Nonce": "n1", "X-Lark-Signature": ""}
    if encrypt_key:
        headers["X-Lark-Signature"] = _lark.compute_signature(
            "1700000000", "n1", encrypt_key, body)
    return headers, body


def test_signature_matches_official_formula():
    """官方样例逐字:b = (ts+nonce+encrypt_key).utf8 + body;sha256 hexdigest。"""
    b1 = ("1700000000" + "n1" + "ek").encode("utf-8")
    expect = hashlib.sha256(b1 + b'{"a":1}').hexdigest()
    assert _lark.compute_signature("1700000000", "n1", "ek", b'{"a":1}') == expect


def test_verify_plain_url_verification_and_token():
    """未配 encrypt_key:明文 url_verification 原样带出;token 不符 401 面。"""
    plain_cfg = {k: v for k, v in CFG.items() if k != "encrypt_key"}
    headers, body = _signed_body(
        {"type": "url_verification", "challenge": "ch-1", "token": "vtok"})
    ev = _lark.verify_headers(headers, body, plain_cfg)
    assert ev["challenge"] == "ch-1"
    with pytest.raises(_lark.LarkAuthError):
        _lark.verify_headers(headers, body,
                             {**plain_cfg, "verification_token": "x"})


def test_verify_encrypted_event_and_challenge():
    """加密场景:url_verification 加密但**不带签名**也过(P1-2 修批:签名
    是否随 url_verification 发送拿不准,按不带处理,只比 token);token 错
    仍 401 面;坏 padding 401 面。(签名/时间戳窗行为钉在卡事件用例)。"""
    payload = {"type": "url_verification", "challenge": "ch-2", "token": "vtok"}
    enc = _encrypt(json.dumps(payload).encode(), "ek")
    body = json.dumps({"encrypt": enc}).encode()
    headers = {"X-Lark-Request-Timestamp": "1700000000",
               "X-Lark-Request-Nonce": "n1"}   # 无签名头
    ev = _lark.verify_headers(headers, body, CFG, now_ts=1700000000.0)
    assert ev["challenge"] == "ch-2"
    bad_token = {**CFG, "verification_token": "x"}
    with pytest.raises(_lark.LarkAuthError):
        _lark.verify_headers(headers, body, bad_token, now_ts=1700000000.0)
    bad_pad = json.dumps({"encrypt": _encrypt(b"not-json", "ek")}).encode()
    with pytest.raises(_lark.LarkAuthError):
        _lark.verify_headers(headers, bad_pad, CFG, now_ts=1700000000.0)


def test_verify_encrypted_card_action_event():
    """card.action.trigger 事件端到端(加密):解密出 action.value/operator;
    签名不符/时间戳超窗各自 401 面(卡事件必须验签——与 url_verification
    的豁免相对照,P1-2 修批)。"""
    event = {"header": {"event_type": "card.action.trigger", "event_id": "e1",
                        "token": "vtok"},
             "event": {"action": {"value": {"item": "it", "decision": "disable"}},
                       "operator": {"open_id": "ou_1"},
                       "context": {"open_message_id": "om_1"}}}
    enc = _encrypt(json.dumps(event).encode(), "ek")
    body = json.dumps({"encrypt": enc}).encode()
    headers = {"X-Lark-Request-Timestamp": "1700000000", "X-Lark-Request-Nonce": "n1",
               "X-Lark-Signature": _lark.compute_signature("1700000000", "n1", "ek", body)}
    ev = _lark.verify_headers(headers, body, CFG, now_ts=1700000000.0)
    assert ev["event"]["action"]["value"] == {"item": "it", "decision": "disable"}
    assert ev["event"]["operator"]["open_id"] == "ou_1"
    bad_sig = dict(headers, **{"X-Lark-Signature": "0" * 64})
    with pytest.raises(_lark.LarkAuthError):
        _lark.verify_headers(bad_sig, body, CFG, now_ts=1700000000.0)
    with pytest.raises(_lark.LarkAuthError):
        _lark.verify_headers(headers, body, CFG, now_ts=1700000000.0 + 301)


def test_send_card_and_patch_via_http_seam(monkeypatch):
    """发卡走 im/v1/messages(receive_id_type=chat_id)拿 message_id;
    PATCH 同身份改卡;失败面返回 None/False 不抛(design §3.5 退化律)。"""
    calls = []

    def fake_http(method, url, payload=None, headers=None):
        calls.append((method, url, payload))
        if "tenant_access_token" in url:
            return 200, {"tenant_access_token": "t-1"}
        if method == "POST":
            return 200, {"data": {"message_id": "om_9"}}
        return 200, {}

    # transport 缝显式注入(#615 纪律:免私有名 patch)
    assert _lark.send_card(CFG, {"elements": []}, transport=fake_http) == "om_9"
    assert calls[-1][1].endswith("/im/v1/messages?receive_id_type=chat_id")
    assert json.loads(calls[-1][2]["content"]) == {"elements": []}
    assert _lark.patch_card(CFG, "om_9", {"elements": []},
                            transport=fake_http) is True

    def boom(*a, **k):
        raise RuntimeError("net")

    assert _lark.send_card(CFG, {}, transport=boom) is None
    assert _lark.patch_card(CFG, "om_9", {}, transport=boom) is False


def test_decide_card_disk_usage_no_buttons():
    """PR #2321 评审 OCR-2321-3:盘账本条目没有「停用源」语义
    (机器只报不删),decide_card 只陈述不带两键。"""
    item = {"id": "2027-01-01-item-disk",
            "impact": "数据目录已分配 61.0 GiB,已超 60 GB 线 1.0 GiB",
            "dedup_key": {"source": "disk_ledger",
                          "probe_class": "disk_usage",
                          "error_signature": "data_over_limit"}}
    card = _lark.decide_card(item)
    assert not any(el.get("tag") == "action" for el in card["elements"])
    text = json.dumps(card, ensure_ascii=False)
    assert "停用" not in text and "继续观察" not in text
    assert "60 GB 线" in text
    assert "机器不自动删,去运营页看类别表再定。" in text  # DISK_LEDGER_TAIL 钉子


def test_webhook_card_and_cards_shapes():
    """webhook 卡片腿(仅测试面);三张卡形:待裁两键/回执/测试(无按钮)。"""
    card = _lark.decide_card({"id": "2026-12-01-item-ab",
                              "dedup_key": {"source": "greensnow",
                                            "probe_class": "download",
                                            "error_signature": "http_503"},
                              "impact": "覆盖面收缩"})
    vals = [b["value"] for b in card["elements"][1]["actions"]]
    assert vals == [{"item": "2026-12-01-item-ab", "decision": "disable"},
                    {"item": "2026-12-01-item-ab", "decision": "watch"}]
    done = _lark.decided_card({"decision": "disable", "source": "greensnow",
                               "already_done": False, "related_closed": 2})
    assert "已停用 greensnow" in done["elements"][0]["text"]["content"]
    watch = _lark.decided_card({"decision": "watch", "already_done": False,
                                "wake_at": "2026-12-08T07:00:00+00:00"})
    assert "继续观察到 2026-12-08" in watch["elements"][0]["text"]["content"]
    again = _lark.decided_card({"already_done": True})
    assert "已处理过" in again["elements"][0]["text"]["content"]
    assert not any("actions" in e for e in _lark.test_card()["elements"])
