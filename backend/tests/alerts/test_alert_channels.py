# backend/tests/alerts/test_alert_channels.py — #741 通知渠道列表读写口
"""照 _tokens 形态的契约钉:env 覆盖/回落、整表替换、write-only 回显、
0600 落盘、lark_app 五凭据、单渠道测试(push(urls=) 单发)。

env 隔离:IP_RADAL_ALERT_URLS 兜底快照是模块导入期捕获的,monkeypatch
setenv/delenv 后必须调 load()/set_all() 走被测面还原;用例自持。
"""
import json
import os
import stat

import pytest

from ipdb import _alert_channels as ac


@pytest.fixture()
def chan_env(tmp_path, monkeypatch):
    monkeypatch.setenv("IP_RADAR_DATA_DIR", str(tmp_path))
    monkeypatch.delenv("IP_RADAR_ALERT_URLS", raising=False)
    monkeypatch.setattr(ac, "_BOOT_SNAPSHOT", None)
    return tmp_path


def _store(tmp_path):
    p = tmp_path / "alert_channels.json"
    return json.loads(p.read_text(encoding="utf-8")) if p.exists() else {}


def test_load_absent_file_restores_boot_snapshot(chan_env, monkeypatch):
    """文件缺 → 回落启动快照(部署零变化门槛);快照 None → env 移除。"""
    monkeypatch.setattr(ac, "_BOOT_SNAPSHOT", "lark://boot-token-abcd")
    ac.load()
    assert os.environ["IP_RADAR_ALERT_URLS"] == "lark://boot-token-abcd"
    monkeypatch.setattr(ac, "_BOOT_SNAPSHOT", None)
    ac.load()
    assert "IP_RADAR_ALERT_URLS" not in os.environ


def test_set_all_overrides_env_and_writes_0600(chan_env):
    """UI 列表非空 → env 被逗号拼串覆盖;文件 0600(_tokens 同律)。"""
    rows = ac.set_all([{"value": "lark://token-1234"},
                       {"id": None, "value": "mailto://a@b.c"}])
    assert os.environ["IP_RADAR_ALERT_URLS"] == \
        "lark://token-1234,mailto://a@b.c"
    assert len(rows) == 2 and all(r["configured_from"] == "ui" for r in rows)
    mode = stat.S_IMODE((chan_env / "alert_channels.json").stat().st_mode)
    assert mode == 0o600


def test_set_all_replace_and_delete_and_id_semantics(chan_env):
    """id 有 = 改该行 value(行数不增),id 无 = 增;未知 id 拒;
    DELETE 后 env 重算;清空 → 回落快照。"""
    rows = ac.set_all([{"value": "lark://aaaa"}, {"value": "lark://bbbb"}])
    cid = rows[0]["id"]
    rows = ac.set_all([{"id": cid, "value": "lark://cccc"},
                       {"value": "lark://dddd"}])
    assert len(rows) == 2   # 改不增行
    assert {r["id"] for r in rows} >= {cid}
    assert os.environ["IP_RADAR_ALERT_URLS"].count("lark://") == 2
    with pytest.raises(ValueError):
        ac.set_all([{"id": "no-such", "value": "lark://x"}])
    ac.delete_channel(rows[1]["id"])
    assert os.environ["IP_RADAR_ALERT_URLS"] == "lark://cccc"
    with pytest.raises(ValueError):
        ac.delete_channel("no-such")
    with pytest.raises(ValueError):
        ac.delete_channel("lark_app")   # env 兜底行不可删
    ac.set_all([])   # 清空 → 回落快照(None → 移除)
    assert "IP_RADAR_ALERT_URLS" not in os.environ


def test_set_all_id_without_value_keeps_current(chan_env):
    """#743 评审必改①契约钉:带已有 id、value 缺省 = 保持现值(前端只回
    尾 4,不可能重填原值,硬约束);行不带 id 且 value 缺 = 422。"""
    cid = ac.set_all([{"value": "lark://keep-9999"}])[0]["id"]
    rows = ac.set_all([{"id": cid}, {"value": "lark://added-2"}])
    assert len(rows) == 2
    kept = [r for r in rows if r["id"] == cid][0]
    assert kept["tail4"] == "9999"   # 原值保持,未被空值清掉
    assert "lark://added-2" in os.environ["IP_RADAR_ALERT_URLS"]
    with pytest.raises(ValueError):
        ac.set_all([{"value": None}])   # 新增行缺 value


def test_validation_whitelist_and_len(chan_env):
    """scheme 白名单外 / 超长 → ValueError;先全量校验再落盘(坏入参零写)。"""
    for bad in ("ftp://x", "", "lark://" + "x" * 600):
        with pytest.raises(ValueError):
            ac.set_all([{"value": "lark://ok"}, {"value": bad}])
    assert _store(chan_env) == {}   # 零写


def test_status_redaction_and_kind(chan_env):
    """出参只 kind/scheme/tail4,完整值永不出现;kind 推导闭集。"""
    ac.set_all([{"value": "lark://token-abcd"},
                {"value": "mailto://a@bcd"},
                {"value": "https://open.feishu.cn/open-apis/bot/v2/hook/xyz9"}])
    st = ac.status()
    kinds = {r["kind"] for r in st["channels"]}
    assert kinds == {"lark", "email"}
    for r in st["channels"]:
        assert set(r) == {"id", "kind", "scheme", "tail4", "configured_from"}
        assert r["tail4"] in ("abcd", "@bcd", "xyz9")
    assert st["effective_env"] is None or st["effective_env"].startswith("…")
    raw = json.dumps(st)
    assert "token-abcd" not in raw   # 完整值不回显


def test_lark_app_credentials_write_only_and_0600(chan_env):
    """五凭据整存:缺任一 → ValueError;status 只 tail4;credentials() 全值
    出口(仅 _lark 消费);清除后视同未配置;半套凭据 = None(宁少算)。"""
    with pytest.raises(ValueError):
        ac.set_lark_app({"app_id": "cli_a", "app_secret": "s"})
    vals = {"app_id": "cli_pid", "app_secret": "sec0000",
            "verification_token": "vtok0000", "encrypt_key": "ekey0000",
            "chat_id": "oc_chat00"}
    out = ac.set_lark_app(vals)
    assert out["app_id"] == {"configured": True, "tail4": "_pid"}
    assert ac.lark_app_credentials() == vals
    mode = stat.S_IMODE((chan_env / "alert_channels.json").stat().st_mode)
    assert mode == 0o600
    ac.clear_lark_app()
    assert ac.lark_app_credentials() is None
    vals.pop("chat_id")
    (chan_env / "alert_channels.json").write_text(json.dumps(
        {"lark_app": vals}), encoding="utf-8")
    assert ac.lark_app_credentials() is None   # 半套 = 未配置


def test_load_lark_app_only_does_not_touch_env(chan_env, monkeypatch):
    """文件只有 lark_app、无渠道行 → 回落快照语义(渠道面空 = env 兜底)。"""
    monkeypatch.setattr(ac, "_BOOT_SNAPSHOT", "lark://boot-abcd")
    ac.set_lark_app({"app_id": "a", "app_secret": "b",
                     "verification_token": "c", "encrypt_key": "d",
                     "chat_id": "e"})
    ac.load()
    assert os.environ["IP_RADAR_ALERT_URLS"] == "lark://boot-abcd"


def test_test_channel_pushes_single_url(chan_env, monkeypatch):
    """测试发送只发该一条 URL(push(urls=) 单发;卡片腿仅 https lark 形)。"""
    rows = ac.set_all([{"value": "mailto://a@b.c"}])
    cid = rows[0]["id"]
    sent = {}
    import ipdb._alerts as alerts

    def fake_push(title, body, urls=None):
        sent["urls"] = urls
        return True

    monkeypatch.setattr(alerts, "push", fake_push)
    res = ac.test_channel(cid)
    assert res == {"ok": True, "card_sent": None}
    assert sent["urls"] == ["mailto://a@b.c"]
    with pytest.raises(ValueError):
        ac.test_channel("no-such")


def test_test_channel_lark_card_leg(chan_env, monkeypatch):
    """https 形 lark webhook → 同时发测试卡片(_lark.send_webhook_card 缝)。"""
    rows = ac.set_all([{"value": "https://open.feishu.cn/open-apis/bot/v2/hook/xyz9"}])
    import ipdb._alerts as alerts
    import ipdb._lark as lark
    monkeypatch.setattr(alerts, "push", lambda *a, **k: True)
    cards = {}
    monkeypatch.setattr(lark, "send_webhook_card",
                        lambda url, card: cards.setdefault("card", card) and None or "webhook")
    res = ac.test_channel(rows[0]["id"])
    assert res["card_sent"] is True
    assert cards["card"]["elements"]   # 测试卡片是合法卡形(无按钮——webhook 收不到回调)
    monkeypatch.setattr(lark, "send_webhook_card", lambda *a, **k: None)
    assert ac.test_channel(rows[0]["id"])["card_sent"] is False
