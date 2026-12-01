"""POST /api/ops/lark/callback 回调端点测试(#741;design #739 §3.2/§3.4)。

无 _ADMIN_DEPS,鉴权 = 验签三件套(签名/时间戳/token);Lark 重试幂等靠
lark_events(event_id PK);语义幂等靠 decide already_done。网络零真发:
decide 走 _execute_action stub(同 test_ops_decide 先例)。
"""
import base64
import hashlib
import json
import os
import time

import pytest
from fastapi.testclient import TestClient

from ipdb import _alerts, _lark, _ops_store
from ipdb._lark import compute_signature

CFG = {"app_id": "cli_a", "app_secret": "s", "verification_token": "vtok",
       "encrypt_key": "", "chat_id": "oc_x"}


@pytest.fixture
def ops_env(tmp_path, monkeypatch):
    monkeypatch.setenv("IP_RADAR_DATA_DIR", str(tmp_path))
    _ops_store.init_ops_tree()
    monkeypatch.setattr("ipdb._alert_channels.lark_app_credentials",
                        lambda: dict(CFG))
    return tmp_path


@pytest.fixture
def client(ops_env):
    os.environ.setdefault("IP_RADAR_ALERTS_DB", str(ops_env / "alerts.db"))
    from main import app
    return TestClient(app)


@pytest.fixture
def no_execute(monkeypatch):
    """路由/回调面测不到 decide 的 execute= 缝(HTTP 位置实参透传),改经
    registry 正门 find_source(公有名,#615 口径不计数)让条目源名被认得:
    真 _execute_action 走通但只落 tmp state(autouse registry_snapshot_restore
    兜底还原);顺带记录被停的源名供断言。"""
    calls: list[str] = []
    from ipdb import _registry
    from ipdb._types import SourceHealth

    class _FakeSrc:
        def __init__(self, name):
            self.name = name

        def health(self):
            return SourceHealth(name=self.name, loaded=False, record_count=0,
                                last_updated=None, is_stale=False)

    def fake_find(name):
        calls.append(name)
        return _FakeSrc(name)

    monkeypatch.setattr(_registry.default, "find_source", fake_find)
    return calls


def _item_id(source: str = "greensnow") -> str:
    from ipdb import _ops_items
    res = _ops_items.create_item(
        source=source, probe_class="download", error_signature="http_503",
        action="retry_download", args={"source": source},
        evidence={"consecutive_failures": 2}, impact="停更",
        rollback="重下", severity="medium", cause_group="download_failure",
        summary=f"# 待审:源 {source} 下载失败\n")
    return res["item"]   # create_item 返回 {created, item:<id>, supersedes}


def _card_event(item_id: str, decision: str, event_id: str = "ev1",
                token: str = "vtok") -> dict:
    return {
        "token": token,
        "header": {"event_id": event_id, "event_type": "card.action.trigger"},
        "event": {
            "operator": {"open_id": "ou_human"},
            "action": {"value": {"item": item_id, "decision": decision}},
            "context": {"open_message_id": "om_1"},
        },
    }


def _post_plain(client, payload: dict):
    return client.post("/api/ops/lark/callback", json=payload)


# ── url_verification ──

def test_url_verification_echoes_challenge(client):
    r = _post_plain(client, {"type": "url_verification", "token": "vtok",
                             "challenge": "ajls384kdd"})
    assert r.status_code == 200
    assert r.json() == {"challenge": "ajls384kdd"}


# ── 鉴权 ──

def test_rejects_bad_token(client):
    r = _post_plain(client, {"header": {"event_type": "card.action.trigger"},
                             "token": "wrong"})
    assert r.status_code == 401


def test_rejects_when_unconfigured(ops_env, monkeypatch):
    monkeypatch.setattr("ipdb._alert_channels.lark_app_credentials",
                        lambda: None)
    from main import app
    r = TestClient(app).post("/api/ops/lark/callback", json={})
    assert r.status_code == 503


# ── 卡片动作 → decide(加密全链)──

def _encrypted_body(event: dict, encrypt_key: str, nonce: str = "n1") -> tuple:
    """lark-protocol-check ② 的反向:明文 JSON → AES-256-CBC(key=SHA256(ek),
    iv=随机 16B,PKCS7)→ base64;签名 = sha256(ts+nonce+ek+raw_body)。"""
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from cryptography.hazmat.primitives import padding
    iv = os.urandom(16)
    key = hashlib.sha256(encrypt_key.encode()).digest()
    p = padding.PKCS7(128).padder()
    padded = p.update(json.dumps(event).encode()) + p.finalize()
    enc = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    payload = base64.b64encode(iv + enc.update(padded) + enc.finalize()).decode()
    raw = json.dumps({"encrypt": payload}).encode()
    ts = str(int(time.time()))
    sig = compute_signature(ts, nonce, encrypt_key, raw)
    headers = {"X-Lark-Signature": sig, "X-Lark-Request-Timestamp": ts,
               "X-Lark-Request-Nonce": nonce}
    return raw, headers


def test_card_click_disable_end_to_end(client, ops_env, no_execute):
    item_id = _item_id()
    ek = "ek123"
    import ipdb._alert_channels as ac
    orig = ac.lark_app_credentials
    # 换带 encrypt_key 的配置
    import main as _main  # noqa: F401  (确认 app 可导入)
    cfg = dict(CFG, encrypt_key=ek)
    from ipdb import _alert_channels
    import pytest as _pytest
    _pytest.MonkeyPatch().setattr(_alert_channels, "lark_app_credentials",
                                  lambda: dict(cfg))
    raw, headers = _encrypted_body(_card_event(item_id, "disable"), ek)
    r = client.post("/api/ops/lark/callback", content=raw, headers=headers)
    assert r.status_code == 200
    body = r.json()
    assert body["toast"]["type"] == "success"
    assert "已停用" in body["toast"]["content"]
    assert body["card"]["type"] == "raw"
    assert no_execute == ["greensnow"]
    # 判例落了 agreed(带 origin 溯源)
    from ipdb import _ops_store
    precedents = list((_ops_store.ops_root() / "precedents").glob("*.md"))
    assert any("origin=lark:ou_human" in p.read_text(encoding="utf-8")
               for p in precedents)


def test_event_id_replay_returns_same_response(client, ops_env, no_execute):
    item_id = _item_id()
    r1 = _post_plain(client, _card_event(item_id, "disable", event_id="ev9"))
    assert r1.status_code == 200
    r2 = _post_plain(client, _card_event(item_id, "disable", event_id="ev9"))
    assert r2.status_code == 200
    assert r1.json() == r2.json()
    assert len(no_execute) == 1   # decide 只跑一次


def test_already_done_toast(client, ops_env, no_execute):
    item_id = _item_id()
    _post_plain(client, _card_event(item_id, "disable", event_id="evA"))
    r = _post_plain(client, _card_event(item_id, "watch", event_id="evB"))
    assert r.status_code == 200
    body = r.json()
    assert "已处理过" in body["toast"]["content"]


def test_watch_decision_snoozes(client, ops_env, no_execute):
    item_id = _item_id()
    r = _post_plain(client, _card_event(item_id, "watch", event_id="evC"))
    assert r.status_code == 200
    assert r.json()["toast"]["type"] == "success"
    assert no_execute == []   # watch 不执行停源


def test_bad_value_error_toast_not_5xx(client, ops_env, no_execute):
    # 非法 decision / 缺 item:200 + error toast(Lark 重试风暴防护,§3.4)
    r = _post_plain(client, _card_event("nope", "explode", event_id="evD"))
    assert r.status_code == 200
    assert r.json()["toast"]["type"] == "error"
    r = _post_plain(client, _card_event("missing-item", "disable",
                                        event_id="evE"))
    assert r.status_code == 200
    assert r.json()["toast"]["type"] == "error"


def test_unknown_event_type_ack_200(client):
    r = _post_plain(client, {"token": "vtok",
                             "header": {"event_id": "evF",
                                        "event_type": "im.message.receive_v1"}})
    assert r.status_code == 200
