# backend/tests/alerts/test_alert_channels.py — #741 通知渠道列表读写口
"""照 _tokens 形态的契约钉:env 覆盖/回落、整表替换、write-only 回显、
0600 落盘、lark_app 五凭据、单渠道测试(push(urls=) 单发)。

env 隔离:IP_RADAR_ALERT_URLS 兜底快照是模块导入期捕获的,monkeypatch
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
    return tmp_path


def _store(tmp_path):
    p = tmp_path / "alert_channels.json"
    return json.loads(p.read_text(encoding="utf-8")) if p.exists() else {}


def test_load_absent_file_restores_boot_snapshot(chan_env, monkeypatch):
    """文件缺 → 回落启动快照(部署零变化门槛);快照 None → env 移除。"""
    ac.load(boot_snapshot="lark://boot-token-abcd")
    assert os.environ["IP_RADAR_ALERT_URLS"] == "lark://boot-token-abcd"
    ac.load(boot_snapshot=None)
    assert "IP_RADAR_ALERT_URLS" not in os.environ


def test_set_all_overrides_env_and_writes_0600(chan_env):
    """UI 列表非空 → env 被逗号拼串覆盖;文件 0600(_tokens 同律)。"""
    rows = ac.set_all([{"value": "lark://token-1234"},
                       {"id": None, "value": "mailto://a@b.c"}])
    assert os.environ["IP_RADAR_ALERT_URLS"] == \
        "lark://token-1234,mailto://a@b.c"
    ui = [r for r in rows if r["id"] not in ("env", "lark_app")]
    assert len(ui) == 2 and all(r["from"] == "ui" for r in ui)
    mode = stat.S_IMODE((chan_env / "alert_channels.json").stat().st_mode)
    assert mode == 0o600


def test_set_all_replace_and_delete_and_id_semantics(chan_env):
    """id 有 = 改该行 value(行数不增),id 无 = 增;未知 id 拒;
    DELETE 后 env 重算;清空 → 回落快照。"""
    rows = ac.set_all([{"value": "lark://aaaa"}, {"value": "lark://bbbb"}])
    cid = rows[0]["id"]
    rows = ac.set_all([{"id": cid, "value": "lark://cccc"},
                       {"value": "lark://dddd"}])
    ui = [r for r in rows if r["id"] not in ("env", "lark_app")]
    assert len(ui) == 2   # 改不增行
    assert {r["id"] for r in ui} >= {cid}
    assert os.environ["IP_RADAR_ALERT_URLS"].count("lark://") == 2
    with pytest.raises(ValueError):
        ac.set_all([{"id": "no-such", "value": "lark://x"}])
    ac.delete_channel(rows[1]["id"])
    assert os.environ["IP_RADAR_ALERT_URLS"] == "lark://cccc"
    with pytest.raises(ValueError):
        ac.delete_channel("no-such")
    # lark_app 合成行的「清除」= 清五凭据(修批 P0-3c;#743 前端
    # deleteAlertChannel("lark_app") 走通用 /{cid} 路由,不再 422)
    ac.set_lark_app({"app_id": "a", "app_secret": "b",
                     "verification_token": "c", "encrypt_key": "d",
                     "chat_id": "e"})
    ac.delete_channel("lark_app")
    assert ac.lark_app_credentials() is None
    ac.set_all([])   # 清空 → 回落快照(None → 移除)
    assert "IP_RADAR_ALERT_URLS" not in os.environ


def test_set_all_id_without_value_keeps_current(chan_env):
    """#743 评审必改①契约钉:带已有 id、value 缺省 = 保持现值(前端只回
    尾 4,不可能重填原值,硬约束);行不带 id 且 value 缺 = 422。"""
    cid = ac.set_all([{"value": "lark://keep-9999"}])[0]["id"]
    rows = ac.set_all([{"id": cid}, {"value": "lark://added-2"}])
    assert len([r for r in rows
                if r["id"] not in ("env", "lark_app")]) == 2
    kept = [r for r in rows if r["id"] == cid][0]
    assert kept["tail4"] == "9999"   # 原值保持,未被空值清掉
    assert "lark://added-2" in os.environ["IP_RADAR_ALERT_URLS"]
    with pytest.raises(ValueError):
        ac.set_all([{"value": None}])   # 新增行缺 value


def test_validation_whitelist_and_len(chan_env):
    """scheme 白名单外 / 超长 → ValueError;先全量校验再落盘(坏入参零写)。"""
    for bad in ("ftp://x", "", "lark://" + "x" * 600, "xml://nope"):
        with pytest.raises(ValueError):
            ac.set_all([{"value": "lark://ok"}, {"value": bad}])
    assert _store(chan_env) == {}   # 零写


def test_whitelist_jsons_forms_generic_kind(chan_env):
    """#768 §4.1:通用 webhook 的 https / 表单编码变体 jsons:// forms://
    入白名单;_kind_of 不动,jsons/forms 落 generic;反例(xml://)照旧拒。"""
    ac.set_all([{"value": "jsons://h.example.com:8443/x?-token=a"},
                {"value": "forms://h.example.com/hook?-b=c"}])
    st = ac.status()
    generic = [r for r in st["channels"] if r["kind"] == "generic"]
    assert {r["scheme"] for r in generic} == {"jsons://", "forms://"}
    with pytest.raises(ValueError):
        ac.set_all([{"value": "xml://nope"}])


def test_status_redaction_and_kind(chan_env):
    """出参只 kind/scheme/tail4/from,完整值永不出现;kind 推导闭集;
    lark_app 合成行恒在尾部(fields 逐字段)。"""
    ac.set_all([{"value": "lark://token-abcd"},
                {"value": "mailto://a@bcd"},
                {"value": "https://open.feishu.cn/open-apis/bot/v2/hook/xyz9"}])
    st = ac.status()
    kinds = {r["kind"] for r in st["channels"]}
    assert kinds == {"lark", "email", "lark_app"}
    for r in st["channels"]:
        assert set(r) == {"id", "kind", "scheme", "tail4", "from", "fields"} or \
            set(r) == {"id", "kind", "scheme", "tail4", "from"}
        assert r["tail4"] in ("abcd", "@bcd", "xyz9", None)
    assert st["effective_env"] is None or st["effective_env"].startswith("…")
    raw = json.dumps(st)
    assert "token-abcd" not in raw   # 完整值不回显
    lark_row = [r for r in st["channels"] if r["kind"] == "lark_app"][0]
    assert lark_row["id"] == "lark_app" and lark_row["from"] == "ui"
    assert all(f["configured"] is False for f in lark_row["fields"].values())
    assert st["channels"][-1]["id"] == "lark_app"   # 合成行恒在末尾


def test_status_env_fallback_row(chan_env, monkeypatch):
    """env 兜底行(修批 P0-3d):env 有值时 channels[] 出 from=env 只读行;
    env 无值时不发(无可展示的生效值)。"""
    monkeypatch.setenv("IP_RADAR_ALERT_URLS", "lark://env-hook-8888")
    st = ac.status()
    env_rows = [r for r in st["channels"] if r["id"] == "env"]
    assert len(env_rows) == 1
    row = env_rows[0]
    assert row["from"] == "env" and row["kind"] == "lark"
    assert row["tail4"] == "8888" and row["scheme"] == "lark://"
    monkeypatch.delenv("IP_RADAR_ALERT_URLS")
    assert [r for r in ac.status()["channels"] if r["id"] == "env"] == []


def test_set_all_ignores_reserved_ids(chan_env):
    """保留 id 行(env/lark_app 合成行)PUT 收到一律忽略不写(修批 P0-3d
    只读行):不报错、不落盘、不顶掉真渠道。"""
    first = ac.set_all([{"value": "lark://real-0001"}])
    cid = [r for r in first if r["id"] not in ("env", "lark_app")][0]["id"]
    rows = ac.set_all([{"id": "env"}, {"id": "lark_app"},
                       {"id": cid}, {"value": "lark://added-02"}])
    real = [r for r in rows if r["id"] not in ("env", "lark_app")]
    assert len(real) == 2
    assert "lark://added-02" in os.environ["IP_RADAR_ALERT_URLS"]
    assert not any(r["id"] == "env" for r in real)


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
    ac.set_lark_app({"app_id": "a", "app_secret": "b",
                     "verification_token": "c", "encrypt_key": "d",
                     "chat_id": "e"})
    ac.load(boot_snapshot="lark://boot-abcd")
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


def test_test_lark_app_unconfigured_valueerror(chan_env):
    """#768 §4.2:五凭据未配置 → ValueError(路由 422,与 test_channel
    未知 id 同形)。"""
    with pytest.raises(ValueError):
        ac.test_lark_app()


def test_test_lark_app_sends_test_card(chan_env):
    """#768 §4.2:凭据配置后 test_lark_app 走 _lark.send_card(transport 缝
    显式注入,免私有名 patch,#615 纪律);message_id 拿到 = True,
    拿不到 = False;收件人是第 3 组的 chat_id。"""
    ac.set_lark_app(LARK_VALS)
    import ipdb._lark as lark
    seen = {}

    def fake_transport(method, url, *, payload=None, headers=None):
        seen["url"] = url
        seen["payload"] = payload
        if "/auth/v3/tenant_access_token" in url:
            return 200, {"tenant_access_token": "tt-fake"}
        return 200, {"data": {"message_id": "om_test"}}

    def null_transport(*_a, **_k):
        return 200, {"data": {}}

    assert ac.test_lark_app(transport=fake_transport) == {"sent": True}
    assert "/im/v1/messages" in seen["url"]
    assert seen["payload"]["receive_id"] == LARK_VALS["chat_id"]
    assert seen["payload"]["msg_type"] == "interactive"
    assert ac.test_lark_app(transport=null_transport) == {"sent": False}


# ── HTTP 级 PUT(修批 P0-1/P0-3:pydantic 面在直调 set_all 时绕过,必须钉)──

LARK_VALS = {"app_id": "cli_pid", "app_secret": "sec0000",
             "verification_token": "vtok0000", "encrypt_key": "ekey0000",
             "chat_id": "oc_chat00"}


def test_http_put_id_without_value_keeps_current(chan_env, client_as_admin):
    """P0-1 修批契约钉(HTTP 层):带已有 id、不带 value 的行 pydantic 不再
    422,走「保持现值」;同 PUT 里带 value 的行正常改。"""
    rows = ac.set_all([{"value": "lark://keep-7777"}])
    cid = rows[0]["id"]
    r = client_as_admin.put("/api/admin/alert-channels", json={
        "channels": [{"id": cid}, {"id": None, "value": "lark://new-9999"}]})
    assert r.status_code == 200
    body = r.json()
    kept = [c for c in body["channels"] if c["id"] == cid][0]
    assert kept["tail4"] == "7777"   # 原值保持
    assert kept["from"] == "ui"      # 序列化名 = from(#743 前端契约,D1)
    assert "lark://keep-7777,lark://new-9999" == os.environ["IP_RADAR_ALERT_URLS"]


def test_http_put_lark_app_without_channels(chan_env, client_as_admin):
    """P0-3a/e 修批契约钉:同一 PUT 带 lark_app 五值、省略 channels(= 整表
    替换成空,清 UI 列表回落 env)→ 200;status channels 有 kind=lark_app
    合成行且五字段 configured。"""
    monkey_free_env = "lark://boot-abcd"
    ac.load(boot_snapshot=monkey_free_env)
    r = client_as_admin.put("/api/admin/alert-channels",
                            json={"lark_app": LARK_VALS})
    assert r.status_code == 200
    body = r.json()
    row = [c for c in body["channels"] if c["kind"] == "lark_app"][0]
    assert row["id"] == "lark_app" and row["from"] == "ui"
    assert all(f["configured"] for f in row["fields"].values())
    assert ac.lark_app_credentials() == LARK_VALS
    # 省略 channels = UI 列表清空 → 回落 boot 快照;本进程快照 None →
    # env 移除、env 兕底行不发(无可展示的生效值;env 行在场见单测)
    assert [c for c in body["channels"] if c["id"] not in ("lark_app",)] == []
    assert "IP_RADAR_ALERT_URLS" not in os.environ


def test_http_put_lark_app_half_values_422(chan_env, client_as_admin):
    """五值任缺 → 422 且说清缺哪个(set_lark_app 逐字段校验);零写。"""
    bad = dict(LARK_VALS)
    bad.pop("chat_id")
    r = client_as_admin.put("/api/admin/alert-channels",
                            json={"lark_app": bad})
    assert r.status_code == 422
    assert "chat_id" in r.text   # 信封说清缺哪个字段;值不回显
    assert _store(chan_env) == {}


def test_http_delete_lark_app_clears(chan_env, client_as_admin):
    """DELETE /api/admin/alert-channels/lark_app → 204 且五值清空(P0-3e)。"""
    ac.set_lark_app(LARK_VALS)
    r = client_as_admin.delete("/api/admin/alert-channels/lark_app")
    assert r.status_code == 204
    assert ac.lark_app_credentials() is None
    row = [c for c in ac.status()["channels"] if c["kind"] == "lark_app"][0]
    assert all(f["configured"] is False for f in row["fields"].values())


def test_http_lark_app_test_route(chan_env, client_as_admin):
    """#768 §4.2 HTTP 层:静态段 /lark-app/test 先于 /{cid}/test 匹配
    (声明序)。序的证明 = 422 原因话术:静态路由回「未配置」;若被
    /{cid}/test 吃掉(cid="lark-app"),test_channel 会回「未知渠道 id」。
    发卡成功腿在单测(transport 缝),HTTP 层不再私有名 patch。"""
    r = client_as_admin.post("/api/admin/alert-channels/lark-app/test")
    assert r.status_code == 422
    # S-1(#773 评审):话术去实现名;「飞书应用/还没配置」仍能区分「未知渠道 id」
    assert "飞书应用" in r.text and "还没配置" in r.text


def test_http_put_env_row_readonly(chan_env, client_as_admin, monkeypatch):
    """env 行只读(修批 P0-3d):PUT 带 id=env 的行被忽略不写(200 非 422)。"""
    monkeypatch.setenv("IP_RADAR_ALERT_URLS", "lark://env-only-4321")
    r = client_as_admin.put("/api/admin/alert-channels",
                            json={"channels": [{"id": "env"}]})
    assert r.status_code == 200
    assert _store(chan_env).get("channels", []) == []   # 零写
    # 忽略后 UI 列表为空 → 回落本进程 None 快照 → env 移除(env 值不被
    # UI 行顶掉,也不被写入盘 —— 只读行语义)
    assert "IP_RADAR_ALERT_URLS" not in os.environ


# ── 显示名 name(#814)──

def test_set_all_name_write_keep_clear(chan_env):
    """#814 name 契约:写名(strip 落盘);键缺省 = 保持现名;空串/None = 清名
    且盘上不落 name 键。"""
    rows = ac.set_all([{"value": "lark://tok-1111", "name": "  运维群 "}])
    assert rows[0]["name"] == "运维群"
    assert _store(chan_env)["channels"][0]["name"] == "运维群"
    cid = rows[0]["id"]
    # 键缺省 = 保持现名(前端未动行只回 {id},不能被顺手清名)
    rows = ac.set_all([{"id": cid}])
    assert rows[0]["name"] == "运维群"
    # 空串清名;盘上/出参都不带 name 键(老文件形状不变)
    ac.set_all([{"id": cid, "name": ""}])
    assert "name" not in _store(chan_env)["channels"][0]
    assert "name" not in ac.status()["channels"][0]
    # 显式 None 同空串
    ac.set_all([{"id": cid, "name": None}])
    assert "name" not in _store(chan_env)["channels"][0]
    # 纯空格同空串 = 清名(#816 评审 S-4:_clean_name strip 后为空;直调 API
    # 也送得进来,不回 422——「空串 = 清」的意图覆盖它)
    ac.set_all([{"id": cid, "name": "  运维群 "}])
    assert _store(chan_env)["channels"][0]["name"] == "运维群"
    ac.set_all([{"id": cid, "name": "   "}])
    assert "name" not in _store(chan_env)["channels"][0]


def test_set_all_name_too_long_rejected_zero_write(chan_env):
    """strip 后 >40 字 → ValueError;先全量校验再落盘(坏入参零写)。"""
    with pytest.raises(ValueError):
        ac.set_all([{"value": "lark://ok", "name": "x" * 41}])
    assert _store(chan_env) == {}


def test_http_put_name_target_row_only(chan_env, client_as_admin):
    """HTTP 层(#814):未动行 {id}(无 name 键)名字保持;目标行改值带新名
    生效;路由 model_dump(exclude_unset=True) 保住缺省/显式 null 的区分。"""
    rows = ac.set_all([{"value": "lark://aaa-1111", "name": "A"},
                       {"value": "lark://bbb-2222", "name": "B"}])
    id0, id1 = rows[0]["id"], rows[1]["id"]
    r = client_as_admin.put("/api/admin/alert-channels", json={
        "channels": [{"id": id0},
                     {"id": id1, "value": "lark://ccc-3333", "name": "B2"}]})
    assert r.status_code == 200
    body = {c["id"]: c for c in r.json()["channels"]}
    assert body[id0]["name"] == "A"          # 未动行:名字保持
    assert body[id1]["name"] == "B2"         # 目标行:新名回显
    store_rows = _store(chan_env)["channels"]
    assert [c["name"] for c in store_rows] == ["A", "B2"]


def test_http_put_name_too_long_422(chan_env, client_as_admin):
    """41 字名字 → 422(信封带原因);零写。"""
    r = client_as_admin.put("/api/admin/alert-channels", json={
        "channels": [{"value": "lark://ok", "name": "x" * 41}]})
    assert r.status_code == 422
    assert "40" in r.text
    assert _store(chan_env) == {}


def test_legacy_file_without_name_roundtrip(chan_env, client_as_admin):
    """老文件(无 name)读写不变:status() 行不带 name 键;PUT 未动行
    ({id}) 落盘字节不变(#814 兼容门槛)。"""
    data = {"channels": [{"id": "old1", "value": "lark://old-9999"}]}
    (chan_env / "alert_channels.json").write_text(
        json.dumps(data, indent=2), encoding="utf-8")
    row = [c for c in ac.status()["channels"] if c["id"] == "old1"][0]
    assert "name" not in row
    # HTTP 层同钉(#816 评审 S-8):响应经 AlertChannelOut(extra=allow 透传),
    # 无名行也不许凭空造出 name 键
    r = client_as_admin.get("/api/admin/alert-channels")
    assert r.status_code == 200
    http_row = [c for c in r.json()["channels"] if c["id"] == "old1"][0]
    assert "name" not in http_row
    before = (chan_env / "alert_channels.json").read_text(encoding="utf-8")
    r = client_as_admin.put("/api/admin/alert-channels",
                            json={"channels": [{"id": "old1"}]})
    assert r.status_code == 200
    assert (chan_env / "alert_channels.json").read_text(encoding="utf-8") == before


def test_test_channel_env_row(chan_env, monkeypatch):
    """#814:env 合成行可发条测试(值 = 当前生效 env 值第一条);无生效值
    → ValueError。"""
    import ipdb._alerts as alerts
    sent = {}
    monkeypatch.setattr(alerts, "push", lambda t, b, urls=None: sent.update(urls=urls) or True)
    monkeypatch.setenv("IP_RADAR_ALERT_URLS",
                       "mailto://a@b.c,lark://second")
    assert ac.test_channel("env") == {"ok": True, "card_sent": None}
    assert sent["urls"] == ["mailto://a@b.c"]   # 只测第一条
    # 空白分隔同源切分(#816 评审 P2-1:与 _alerts.push 同用 split_urls,
    # 自写 split(",") 会把整串当一条 URL 假报发送失败)
    monkeypatch.setenv("IP_RADAR_ALERT_URLS",
                       "mailto://a@b.c lark://second")
    assert ac.test_channel("env") == {"ok": True, "card_sent": None}
    assert sent["urls"] == ["mailto://a@b.c"]   # 只发首条
    monkeypatch.delenv("IP_RADAR_ALERT_URLS")
    with pytest.raises(ValueError):
        ac.test_channel("env")
