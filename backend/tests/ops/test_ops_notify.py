"""_ops_notify 编排面测试(#741;design #739 §1/§2/§3)。

状态机本体的判定细则(挂起窗/恢复/跨产源抑制)在本文件 evaluate_ops
直测四用例(S-5 修批,原 docstring 指向不存在的 tests/alerts/test_ops_
alerts_state.py 已纠);本文件钉编排接线:事件入口 →
键形 → 推送次序。deliver 经各公开函数的 deliver= 缝注入(不真发网络)。
"""
import json
import time
from contextlib import closing
from datetime import datetime
from zoneinfo import ZoneInfo

import pytest

from ipdb import _alerts, _ops_items, _ops_notify, _ops_store

KEY403 = "spamhaus_drop|download|http_403"
KEYGEN = "uribl|probe|timeout"   # 要裁类(非缺 key 族)
KEYDISK = "disk_ledger|disk_usage|data_gt_80pct"   # 盘账本条目(PR #2321)


@pytest.fixture
def ops_env(tmp_path, monkeypatch):
    monkeypatch.setenv("IP_RADAR_DATA_DIR", str(tmp_path))
    _ops_store.init_ops_tree()
    return tmp_path


class _DeliverCalls(list):
    """可调用的推送清单:当 deliver= 缝的注入件,同时当断言用的列表
    (#615 纪律:免私有名 patch)。卡片腿未配置形态:返回 None 不回写
    message_id。"""

    def __call__(self, key, kind, msg):
        self.append((key, kind, msg["title"]))
        return None


@pytest.fixture
def delivered():
    return _DeliverCalls()


def _write_manifest(round_id: str, rows: list[dict], suppressed: int = 0) -> None:
    d = _ops_store.ops_root() / "rounds" / round_id
    d.mkdir(parents=True, exist_ok=True)
    (d / _ops_notify._ITEMIZE_MANIFEST).write_text(
        json.dumps({"created": 0, "reopened": 0, "deduped": 0,
                    "suppressed": suppressed, "rows": rows}),
        encoding="utf-8")


def _row(key: str, outcome: str, echo: bool = False) -> dict:
    source = key.split("|")[0]
    return {"hid": "h", "source": source, "dedup_key": key,
            "outcome": outcome, "echo": echo}


def _write_suppressed(round_id: str, rows: list[dict]) -> None:
    """抑制工件 02-verify-suppressed.json 夹具(真形状 = steps.mjs VERIFY
    writeJson:{suppressed: [...], rules_version: n})。"""
    d = _ops_store.ops_root() / "rounds" / round_id
    d.mkdir(parents=True, exist_ok=True)
    (d / _ops_notify._VERIFY_SUPPRESSED).write_text(
        json.dumps({"suppressed": rows, "rules_version": 1}),
        encoding="utf-8")


def _sup_row(source: str, rule_id: str) -> dict:
    """工件行真形状(steps.mjs VERIFY:{...flag, dedup_key, rule_id};
    dedup_key = 全签串 source|probe_class|error_signature)。"""
    return {"source": source, "bucket": "frozen",
            "dedup_key": f"{source}|probe|timeout", "rule_id": rule_id}


# ── after_round(manifest 接线)──

def test_after_round_deduped_pushes_on_second_sighting(ops_env, delivered):
    _write_manifest("r1", [_row(KEYGEN, "created")])
    assert _ops_notify.after_round("r1", "health", deliver=delivered) == []   # 首见不推
    _write_manifest("r2", [_row(KEYGEN, "deduped")])
    pushed = _ops_notify.after_round("r2", "health", deliver=delivered)
    assert [(c[0], c[1]) for c in delivered] == [(KEYGEN, "event")]
    assert pushed[0]["dedup_key"] == KEYGEN
    # 已推永不重发(design 分叉 C)
    _write_manifest("r3", [_row(KEYGEN, "deduped")])
    assert _ops_notify.after_round("r3", "health", deliver=delivered) == []
    assert len(delivered) == 1


def test_after_round_echo_rows_not_fed(ops_env, delivered):
    # replay 回声行不喂状态机(design §1.2):即便两轮同键也不推
    _write_manifest("r1", [_row(KEYGEN, "created", echo=True)])
    _write_manifest("r2", [_row(KEYGEN, "deduped", echo=True)])
    assert _ops_notify.after_round("r1", "health", deliver=delivered) == []
    assert _ops_notify.after_round("r2", "health", deliver=delivered) == []
    assert delivered == []


def test_after_round_in_flight_rows_keep_pending_without_push(
        ops_env, delivered):
    """#1604 ①(评审回修后):in_flight 行在「条目 snoozed」时按 created
    喂——挂起键保留、永不推(零推只对 snoozed/无条目成立,design §3.3)。"""
    from ipdb import _ops_items
    _write_manifest("r1", [_row(KEYGEN, "created")])
    _ops_notify.after_round("r1", "health", deliver=delivered)   # 首见挂起
    # 建条目并 snooze(未来的唤醒时间,读取面惰性回 active 不会提前翻)
    res = _ops_items.create_item(
        source="uribl", probe_class="probe", error_signature="timeout",
        action="retry_download", args={"source": "uribl"},
        evidence={"observed_at": "2026-12-20T00:00:00Z",
                  "error_family": "timeout"},
        impact="i", rollback="r", severity="medium",
        cause_group="download_failure", summary="s\n")
    _ops_items.snooze_item(res["item"], "2099-01-01T00:00:00+00:00")
    # 第二轮:清单空(同签被压进抑制工件)——旧行为会把挂起键静默删掉
    _write_manifest("r2", [], suppressed=1)
    _write_suppressed("r2", [_sup_row("uribl", "in_flight")])
    assert _ops_notify.after_round("r2", "health", deliver=delivered) == []
    assert _alerts.list_ops_keys(
        _ops_notify.ITEMIZE_SCOPE_PREFIX + "health") == [KEYGEN]
    # 第三轮:还是只有抑制行 —— snoozed 按 created 喂,继续不推
    _write_manifest("r3", [], suppressed=1)
    _write_suppressed("r3", [_sup_row("uribl", "in_flight")])
    assert _ops_notify.after_round("r3", "health", deliver=delivered) == []
    assert delivered == []   # 全程零推(snoozed 按 created 喂,design §3.3)
    assert _alerts.list_ops_keys(
        _ops_notify.ITEMIZE_SCOPE_PREFIX + "health") == [KEYGEN]


def test_after_round_in_flight_active_item_pushes_on_second_sighting(
        ops_env, delivered):
    """#1604 ① 评审 P1:观察期到条目成 active 后,in_flight 抑制行按
    deduped 喂——第 2 见推一次(不然 active 条目永远推不出,design §3.4
    预期第二轮推「待裁 vps_geofeeds」)。"""
    from ipdb import _ops_items
    _write_manifest("r1", [_row(KEYGEN, "created")])
    _ops_notify.after_round("r1", "health", deliver=delivered)   # 首见挂起
    # 同签条目在场(active,观察期已过由第 2 见表达)
    _ops_items.create_item(
        source="uribl", probe_class="probe", error_signature="timeout",
        action="retry_download", args={"source": "uribl"},
        evidence={"observed_at": "2026-12-20T00:00:00Z",
                  "error_family": "timeout"},
        impact="i", rollback="r", severity="medium",
        cause_group="download_failure", summary="s\n")
    _write_manifest("r2", [], suppressed=1)
    _write_suppressed("r2", [_sup_row("uribl", "in_flight")])
    pushed = _ops_notify.after_round("r2", "health", deliver=delivered)
    assert [(c[0], c[1]) for c in delivered] == [(KEYGEN, "event")]
    assert pushed[0]["dedup_key"] == KEYGEN
    # 已推永不重发
    _write_manifest("r3", [], suppressed=1)
    _write_suppressed("r3", [_sup_row("uribl", "in_flight")])
    assert _ops_notify.after_round("r3", "health", deliver=delivered) == []
    assert len(delivered) == 1


def test_after_round_echo_round_zero_feed(ops_env, delivered):
    """#1604 ②:清单含回声行的轮整轮不喂 evaluate_ops——已有挂起键
    不被空集恢复分支删掉,也不推任何东西。"""
    _write_manifest("r1", [_row(KEYGEN, "created")])
    _ops_notify.after_round("r1", "health", deliver=delivered)
    assert _alerts.list_ops_keys(
        _ops_notify.ITEMIZE_SCOPE_PREFIX + "health") == [KEYGEN]
    _write_manifest("r2", [_row(KEYGEN, "deduped", echo=True)])
    assert _ops_notify.after_round("r2", "health", deliver=delivered) == []
    assert delivered == []
    assert _alerts.list_ops_keys(
        _ops_notify.ITEMIZE_SCOPE_PREFIX + "health") == [KEYGEN]


def test_render_event_disk_usage_plain_text_buttonless_card(ops_env):
    """PR #2321 评审 OCR-2321-3(#2178 R3 先例)+ r2 OCR-2321-1:盘账本
    条目不是「源持续异常」,文案单独分支;卡照附但无两键(decide_card
    对这类条目只陈述——不附卡则该分支生产不可达)。"""
    from ipdb import _lark, _ops_items
    _ops_items.create_item(
        source="disk_ledger", probe_class="disk_usage",
        error_signature="data_gt_80pct", action="review_disk_ledger",
        args={"ratio": 0.85, "headroom_bytes": 100},
        evidence={"observed_at": "2027-01-01T00:00:00Z"},
        impact="i", rollback="r", severity="medium",
        cause_group="capacity", summary="s\n")
    msg = _ops_notify._render_event(KEYDISK, "event", None)
    assert msg["title"] == "ipradar: 待裁 disk_ledger(数据目录对 60 GB 线)"
    assert "到预警档" in msg["body"]
    assert "机器不自动删,去运营页看类别表再定。" in msg["body"]
    assert "停用" not in msg["body"] and "持续异常" not in msg["body"]
    card = msg.get("card")
    assert card is not None
    assert not any(el.get("tag") == "action" for el in card["elements"])
    assert "60 GB 线" in json.dumps(card, ensure_ascii=False)


def test_render_event_disk_usage_over_limit_not_warn_word(ops_env):
    """PR #2321 二审 P2(= OCR-2321-2):data_over_limit 档不再低报成
    「到预警档」,写「已超 60 GB 线」。"""
    _ops_items.create_item(
        source="disk_ledger", probe_class="disk_usage",
        error_signature="data_over_limit", action="review_disk_ledger",
        args={"ratio": 1.2, "headroom_bytes": -100},
        evidence={"observed_at": "2027-01-01T00:00:00Z"},
        impact="i", rollback="r", severity="high",
        cause_group="capacity", summary="s\n")
    msg = _ops_notify._render_event(
        "disk_ledger|disk_usage|data_over_limit", "event", None)
    assert "已超 60 GB 线" in msg["body"]
    assert "预警档" not in msg["body"]


def test_render_event_copy_forks_on_card_leg(ops_env):
    """#1604 ③:「 或 Lark 卡片上裁」只在飞书应用凭据齐时说;没配时
    文本只指运营页(文本里承诺一张发不出的卡,design §2.5)。"""
    from ipdb import _alert_channels, _ops_items
    res = _ops_items.create_item(
        source="uribl", probe_class="probe", error_signature="timeout",
        action="retry_download", args={"source": "uribl"},
        evidence={"observed_at": "2026-12-20T00:00:00Z",
                  "error_family": "timeout"},
        impact="i", rollback="r", severity="medium",
        cause_group="download_failure", summary="s\n")
    seen: list[dict] = []
    _ops_notify.item_created(res, {"dedup_key": {"source": "uribl",
                                                 "probe_class": "probe",
                                                 "error_signature": "timeout"}},
                             deliver=lambda k, kind, msg:
                             seen.append(msg) or None)
    assert seen == []   # 要裁类首见不推,还没到文案面
    seen.clear()
    _ops_notify.item_created({"created": False},
                             {"dedup_key": {"source": "uribl",
                                            "probe_class": "probe",
                                            "error_signature": "timeout"}},
                             deliver=lambda k, kind, msg:
                             seen.append(msg) or None)
    assert "Lark 卡片" not in seen[0]["body"]   # 未配飞书:只指运营页
    _alert_channels.set_lark_app({f: "x" for f in
                                  _alert_channels.LARK_APP_FIELDS})
    seen.clear()
    res2 = _ops_items.create_item(
        source="cn_isp", probe_class="probe", error_signature="timeout",
        action="retry_download", args={"source": "cn_isp"},
        evidence={"observed_at": "2026-12-20T00:00:00Z",
                  "error_family": "timeout"},
        impact="i", rollback="r", severity="medium",
        cause_group="download_failure", summary="s\n")
    _ops_notify.item_created(res2, {"dedup_key": {"source": "cn_isp",
                                                  "probe_class": "probe",
                                                  "error_signature": "timeout"}},
                             deliver=lambda k, kind, msg:
                             seen.append(msg) or None)
    seen.clear()
    _ops_notify.item_created({"created": False},
                             {"dedup_key": {"source": "cn_isp",
                                            "probe_class": "probe",
                                            "error_signature": "timeout"}},
                             deliver=lambda k, kind, msg:
                             seen.append(msg) or None)
    assert "Lark 卡片上裁" in seen[0]["body"]   # 凭据齐:卡上裁照说


def test_deliver_warns_when_text_leg_fails(ops_env, monkeypatch, caplog):
    """#1604 ④(评审 P2):文本腿 False 分两句——未配置推送地址 = 跳过
    (不是发送失败,push 在 env 空时静默 False);已配置仍 False 才是
    发送失败 → 按 #1579 契约返回 False(evaluate_ops 据此不刷
    last_notified、退避重发)。均不落 URL。"""
    monkeypatch.setattr(_alerts, "push", lambda t, b: False)
    monkeypatch.setenv("IP_RADAR_ALERT_URLS", "")
    with caplog.at_level("WARNING", logger="ipdb._ops_notify"):
        assert _ops_notify._deliver(KEYGEN, "event",
                                    {"title": "t", "body": "b"}) is None
    assert "未配置推送地址" in caplog.text
    assert "发送失败" not in caplog.text
    caplog.clear()
    monkeypatch.setenv("IP_RADAR_ALERT_URLS", "json://localhost/test")
    with caplog.at_level("WARNING", logger="ipdb._ops_notify"):
        assert _ops_notify._deliver(KEYGEN, "event",
                                    {"title": "t", "body": "b"}) is False
    assert "文本腿发送失败" in caplog.text
    assert "json://localhost/test" not in caplog.text


def test_after_round_missing_key_recovers(ops_env, delivered):
    _write_manifest("r1", [_row(KEYGEN, "created")])
    _ops_notify.after_round("r1", "health", deliver=delivered)
    _write_manifest("r2", [_row(KEYGEN, "deduped")])
    _ops_notify.after_round("r2", "health", deliver=delivered)
    _write_manifest("r3", [])   # 本轮缺席
    pushed = _ops_notify.after_round("r3", "health", deliver=delivered)
    assert [(c[1], c[2]) for c in delivered[-1:]] == [("recovered",
                                                       "ipradar: uribl 已恢复")]
    assert pushed[0]["kind"] == "recovered"


def test_after_round_no_manifest_silent(ops_env, delivered):
    assert _ops_notify.after_round("absent", "health", deliver=delivered) == []


# ── item_created(后端探测器接线)──

def test_item_created_key_family_pushes_first_sighting(ops_env, delivered):
    # 即时·缺 key(design §1.2):首见即推、纯文本指路不带卡片
    res = _ops_notify.item_created(
        {"created": True, "item": None},
        {"dedup_key": {"source": "spamhaus_drop", "probe_class": "download",
                       "error_signature": "http_403"}}, deliver=delivered)
    assert len(delivered) == 1
    assert delivered[0][0] == KEY403
    assert "401/403" in delivered[0][2] or "要 key" in delivered[0][2]
    assert res[0]["dedup_key"] == KEY403
    # 同族在飞不重推
    _ops_notify.item_created(
        {"created": False}, {"dedup_key": {"source": "spamhaus_drop",
                                           "probe_class": "download",
                                           "error_signature": "http_403"}}, deliver=delivered)
    assert len(delivered) == 1


def test_item_created_judgment_class_second_sighting(ops_env, delivered):
    _ops_notify.item_created({"created": True},
                             {"dedup_key": {"source": "uribl",
                                            "probe_class": "probe",
                                            "error_signature": "timeout"}}, deliver=delivered)
    assert delivered == []   # 首见不推
    _ops_notify.item_created({"created": False},
                             {"dedup_key": {"source": "uribl",
                                            "probe_class": "probe",
                                            "error_signature": "timeout"}}, deliver=delivered)
    assert len(delivered) == 1


def test_item_created_supersedes_is_reopened(ops_env, delivered):
    # 裁过又坏:supersedes 非空 → reopened 新键直接推
    _ops_notify.item_created(
        {"created": True, "supersedes": "x"},
        {"dedup_key": {"source": "uribl", "probe_class": "probe",
                       "error_signature": "timeout"}}, deliver=delivered)
    assert len(delivered) == 1


# ── #1606:snoozed 观察期内同键事件不重推 ──

def _make_snoozed_item(source: str, probe_class: str, error_signature: str,
                       wake_at: str = "2099-01-01T00:00:00Z") -> str:
    res = _ops_items.create_item(
        source=source, probe_class=probe_class, error_signature=error_signature,
        action="retry_download", args={"source": source},
        evidence={"feeds": ["a"]}, impact="i", rollback="r",
        severity="medium", cause_group="download_failure", summary="s")
    _ops_items.snooze_item(res["item"], wake_at)
    return res["item"]


def test_item_created_snoozed_item_never_repushes(ops_env, delivered):
    """#1606(读数 2026-12-20:修复前重发):人点「继续观察」后,同键
    事件在观察期内无论来几次都不推(wake_at 未到,list_items 呈现
    snoozed);观察期结束(惰性唤醒成 active)恢复正常口径。

    评审 review-1609 P2:修复前 delivered 长度 1(第二见按 deduped 推了一次);
    「不建状态行」也要钉死——否则换成「snoozed 按 created 喂」本用例照样绿。"""
    _make_snoozed_item("uribl", "probe", "timeout")
    dk = {"dedup_key": {"source": "uribl", "probe_class": "probe",
                        "error_signature": "timeout"}}
    _ops_notify.item_created({"created": False}, dk, deliver=delivered)
    _ops_notify.item_created({"created": False}, dk, deliver=delivered)
    assert delivered == []   # 观察期内:不重发
    assert _alerts.count_ops_state(_ops_notify.DETECTOR_SCOPE) == 0   # 不建状态行


def test_item_created_snoozed_key_family_no_push_first(ops_env, delivered):
    """#1606:缺 key 族即时类(push_first)在观察期内同样不推——否则
    snooze 关状态行后下一次 401/403 事件立即重发。"""
    _make_snoozed_item("spamhaus_drop", "download", "http_403")
    _ops_notify.item_created(
        {"created": False},
        {"dedup_key": {"source": "spamhaus_drop", "probe_class": "download",
                       "error_signature": "http_403"}}, deliver=delivered)
    assert delivered == []
    assert _alerts.count_ops_state(_ops_notify.DETECTOR_SCOPE) == 0   # 不建状态行


def test_item_created_snooze_wake_resumes_normal_flow(ops_env, delivered):
    """#1606:观察期结束(wake_at 已过,list_items 惰性呈现 active)后,
    同键事件恢复正常口径:首见不推、第二见推。"""
    _make_snoozed_item("uribl", "probe", "timeout",
                       wake_at="2020-01-01T00:00:00Z")
    dk = {"dedup_key": {"source": "uribl", "probe_class": "probe",
                        "error_signature": "timeout"}}
    _ops_notify.item_created({"created": False}, dk, deliver=delivered)
    assert delivered == []   # 唤醒后首见不推
    _ops_notify.item_created({"created": False}, dk, deliver=delivered)
    assert len(delivered) == 1   # 第二见推(正常口径)


# ── source_recovered(done 终态定点恢复)──

def test_source_recovered_keep_keys_spares_partial_families(ops_env, delivered):
    """#880 修批(P2-3):keep_keys 只关非本轮族——同源 timeout 整源失败键
    在 partial(http_403)在飞时照常「已恢复」,http_403 键不关(坏家
    还挂着不是恢复,每日摘要「当前异常键」不长期虚高)。"""
    def _item(sig, created):
        return _ops_notify.item_created(
            {"created": created},
            {"dedup_key": {"source": "cn_isp", "probe_class": "download",
                           "error_signature": sig}}, deliver=delivered)
    _item("timeout", True)
    _item("timeout", False)          # 第 2 见 → 推送
    _item("http_403", True)          # partial 族条目(KEY 族首见即推)
    assert len(delivered) == 2
    _ops_notify.source_recovered("cn_isp", keep_keys={"http_403"},
                                 deliver=delivered)
    rec = [c for c in delivered if c[1] == "recovered"]
    assert [c[0] for c in rec] == ["cn_isp|download|timeout"]
    # 本轮族键仍在状态里(未关);timeout 键已关
    assert _alerts.list_ops_keys(_ops_notify.DETECTOR_SCOPE, "cn_isp") \
        == ["cn_isp|download|http_403"]


def test_partial_item_immediate_push_uses_partial_copy(ops_env):
    """#880 修批(P1-1):partial 条目沿用 http_403 签名(KEY 族)首见即推,
    但文案必须走 partial 专属分支——标题带坏家名、正文「整源没挂」,不落
    「源要 key」缺令牌方向(证据不支撑,指令不可行动);照附 decide_card。"""
    from ipdb import _ops_items
    res = _ops_items.create_item(
        source="vps_geofeeds", probe_class="download",
        error_signature="http_403", action="retry_download",
        args={"source": "vps_geofeeds"},
        evidence={"partial_feeds": ["InterServer"],
                  "errors": {"InterServer": "HTTP Error 403: Forbidden"},
                  "error_family": "http_403",
                  "observed_at": "2026-12-05T00:00:00Z"},
        impact="i", rollback="r", severity="medium",
        cause_group="download_failure", summary="s\n")
    seen: list[dict] = []
    _ops_notify.item_created(res, {"dedup_key": {"source": "vps_geofeeds",
                                                 "probe_class": "download",
                                                 "error_signature": "http_403"}},
                             deliver=lambda k, kind, msg:
                             seen.append(msg) or None)
    [msg] = seen
    assert "InterServer" in msg["title"]
    assert "要 key" not in msg["title"]
    assert "整源没挂" in msg["body"]
    assert msg["card"] is not None   # partial 走「要裁」卡,非纯文本指路


def test_partial_item_copy_forks_on_card_leg(ops_env):
    """#1604 ③ 评审 P2:partial 分支文案与通用分支同改——「 或 Lark 卡片上裁」
    只在飞书凭据齐时说;凭据缺时 partial 文本只指运营页。"""
    from ipdb import _alert_channels, _ops_items
    res = _ops_items.create_item(
        source="vps_geofeeds", probe_class="download",
        error_signature="http_403", action="retry_download",
        args={"source": "vps_geofeeds"},
        evidence={"partial_feeds": ["InterServer"],
                  "errors": {"InterServer": "HTTP Error 403: Forbidden"},
                  "error_family": "http_403",
                  "observed_at": "2026-12-05T00:00:00Z"},
        impact="i", rollback="r", severity="medium",
        cause_group="download_failure", summary="s\n")
    key = "vps_geofeeds|download|http_403"
    seen: list[dict] = []
    deliver = lambda k, kind, msg: seen.append(msg) or None  # noqa: E731
    _ops_notify.item_created(res, {"dedup_key": {"source": "vps_geofeeds",
                                                 "probe_class": "download",
                                                 "error_signature": "http_403"}},
                             deliver=deliver)
    assert "Lark 卡片" not in seen[0]["body"]   # 未配飞书:partial 也只指运营页
    _alert_channels.set_lark_app({f: "x" for f in
                                  _alert_channels.LARK_APP_FIELDS})
    seen.clear()
    msg = _ops_notify._render_any(key, "event", None)
    assert "Lark 卡片上裁" in msg["body"] and "InterServer" in msg["title"]


def test_source_recovered_targeted(ops_env, delivered):
    _ops_notify.item_created({"created": True},
                             {"dedup_key": {"source": "uribl",
                                            "probe_class": "probe",
                                            "error_signature": "timeout"}}, deliver=delivered)
    _ops_notify.item_created({"created": True},
                             {"dedup_key": {"source": "other_src",
                                            "probe_class": "probe",
                                            "error_signature": "timeout"}}, deliver=delivered)
    _ops_notify.item_created({"created": False},
                             {"dedup_key": {"source": "uribl",
                                            "probe_class": "probe",
                                            "error_signature": "timeout"}}, deliver=delivered)
    _ops_notify.source_recovered("uribl", deliver=delivered)
    rec = [c for c in delivered if c[1] == "recovered"]
    assert len(rec) == 1 and rec[0][0] == "uribl|probe|timeout"
    # 他源键不受牵连(定点,不整表清)
    with _alerts._connect() as conn:
        left = conn.execute(
            "SELECT COUNT(*) FROM ops_alert_state WHERE dedup_key LIKE"
            " 'other_src|%'", ).fetchone()[0]
    assert left == 1
    # 挂起未推过的键:静默删,不推恢复
    _ops_notify.source_recovered("other_src", deliver=delivered)
    assert len([c for c in delivered if c[1] == "recovered"]) == 1


# ── round_failed / round_ok(轮次事件)──

def test_round_failed_then_ok(ops_env, delivered):
    _ops_notify.round_failed("health", "G_DEEP", deliver=delivered)
    assert [(c[0], c[1]) for c in delivered] == [("health|G_DEEP", "event")]
    # 同 (轮型, 错误码) 不重发
    _ops_notify.round_failed("health", "G_DEEP", deliver=delivered)
    assert len(delivered) == 1
    # 换错误码 = 新事件,再推
    _ops_notify.round_failed("health", "G_SYNTH", deliver=delivered)
    assert len(delivered) == 2
    # ok → 失败键推恢复并关
    _ops_notify.round_ok("health", deliver=delivered)
    rec = [c for c in delivered if c[1] == "recovered"]
    assert len(rec) == 2
    _ops_notify.round_ok("health", deliver=delivered)   # 已空:零操作
    assert len(delivered) == 4


# ── sweep_round_recovery(#1562:轮事实驱动恢复扫,两条车道共用)──

def _write_round_state(round_id: str, status: str, rtype: str = "health") -> None:
    """rounds/<id>/state.json 镜像夹具(形状 = round-state.mjs writeTerminalRoundState
    产物子集:schema/round_id/type/status;终态词表 done/failed/aborted)。"""
    d = _ops_store.ops_root() / "rounds" / round_id
    d.mkdir(parents=True, exist_ok=True)
    (d / "state.json").write_text(
        json.dumps({"schema": 1, "round_id": round_id, "type": rtype,
                    "status": status}),
        encoding="utf-8")


@pytest.fixture
def fresh_sweep_marker():
    """sweep 的进程内 marker 每测清零(模块级 dict 跨测泄漏;原地 clear
    不用 monkeypatch.setattr——#557 patch 基线只降不升)。"""
    _ops_notify._swept_terminal.clear()


def _ops_row_count(scope: str) -> int:
    import sqlite3
    with sqlite3.connect(_alerts._db_path()) as conn:
        return conn.execute(
            "SELECT COUNT(*) FROM ops_alert_state WHERE scope = ?", (scope,)
        ).fetchone()[0]


def test_round_fail_cleared_by_node_lane_done_state(ops_env, delivered, fresh_sweep_marker):
    """#1562 主用例:backend 车道失败告警在挂,cron node 直跑车道(不经 backend,
    只落 rounds/<id>/state.json 镜像)成功一轮 → 恢复扫清行。变异锚:扫内
    round_ok 调用去掉 → 本测红。"""
    _ops_notify.round_failed("health", "infra", deliver=delivered)
    assert _ops_row_count("round_fail:health") == 1
    # 失败终态的最新轮:不清(恢复语义 = done 才清;创建条件不动)
    _write_round_state("2026-12-18-0337-health", "failed")
    assert _ops_notify.sweep_round_recovery(deliver=delivered) == []
    assert _ops_row_count("round_fail:health") == 1
    # cron 车道 done 一轮(node 只写镜像,无任何 backend round_ok 调用)→ 清
    _write_round_state("2026-12-19-0722-health", "done")
    pushed = _ops_notify.sweep_round_recovery(deliver=delivered)
    assert [(p["dedup_key"], p["kind"]) for p in pushed] == [
        ("health|infra", "recovered")]
    assert _ops_row_count("round_fail:health") == 0
    # 同一终态轮只判一次(进程内 marker):再扫零操作
    assert _ops_notify.sweep_round_recovery(deliver=delivered) == []
    assert len(delivered) == 2   # 1 失败事件 + 1 恢复,无重复推


def test_sweep_running_round_ignored_and_types_isolated(ops_env, delivered, fresh_sweep_marker):
    """在飞轮(无终态镜像)不判;轮型隔离:done 的 discover 轮不碰 health 键。
    #1562:恢复判定只认最新终态轮,不把在飞轮当恢复证据(宁少算)。"""
    _ops_notify.round_failed("health", "G_SYNTH", deliver=delivered)
    _write_round_state("2026-12-20-0330-health", "running")
    _write_round_state("2026-12-19-1200-discover", "done", rtype="discover")
    assert _ops_notify.sweep_round_recovery(deliver=delivered) == []
    assert _ops_row_count("round_fail:health") == 1
    # health 最新终态转 done → 只清 health 键
    _write_round_state("2026-12-20-0722-health", "done")
    pushed = _ops_notify.sweep_round_recovery(deliver=delivered)
    assert [p["dedup_key"] for p in pushed] == ["health|G_SYNTH"]


# ── evaluate_ops 状态机直测(S-5 修批:两个 design mandated 分支补钉)──
# 36h 重记窗(_alerts._OPS_REARM_S)与跨产源抑制(ops_state_notified_elsewhere);
# 经 _ops_notify 各入口已间接走到的分支在这里直接钉判定细则。

_T0 = 1_800_000_000.0


def _rend(key, kind, outcome):
    return {"title": f"t {key}", "body": "b"}


def _sink(key, kind, msg):
    return "mid-1"   # 卡片腿 message_id 形(测试不真发)


def _read_state(scope, key, cols="active_since, last_notified"):
    import sqlite3
    with sqlite3.connect(_alerts._db_path()) as conn:
        return conn.execute(
            f"SELECT {cols} FROM ops_alert_state"
            " WHERE scope = ? AND dedup_key = ?", (scope, key)).fetchone()


def test_evaluate_ops_within_window_pushes_once_keeps_active_since(ops_env):
    """36h 窗内再見:第 2 见推一次,active_since 不重记;已推永不重发。"""
    key = KEYGEN
    assert _alerts.evaluate_ops("detector", {key: "created"}, _T0,
                                _rend, deliver=_sink) == []   # 首见不推
    pushed = _alerts.evaluate_ops("detector", {key: "deduped"}, _T0 + 3600,
                                  _rend, deliver=_sink)
    assert len(pushed) == 1
    active_since, last_notified = _read_state("detector", key)
    assert active_since == _T0            # 窗内不重记
    assert last_notified == _T0 + 3600
    assert _alerts.evaluate_ops("detector", {key: "deduped"}, _T0 + 7200,
                                _rend, deliver=_sink) == []   # 永不重发


def test_evaluate_ops_beyond_window_rerecords_active_since(ops_env):
    """超 36h 再見:重记 active_since 当新事件(不推),新窗第 2 见才推。"""
    key = KEYGEN
    _alerts.evaluate_ops("detector", {key: "created"}, _T0, _rend, deliver=_sink)
    _t2 = _T0 + 37 * 3600   # > 36h(active_since 仍 _T0)
    assert _alerts.evaluate_ops("detector", {key: "deduped"}, _t2,
                                _rend, deliver=_sink) == []   # 超窗不推
    assert _read_state("detector", key)[0] == _t2   # 重记首见时刻
    pushed = _alerts.evaluate_ops("detector", {key: "deduped"}, _t2 + 3600,
                                  _rend, deliver=_sink)
    assert len(pushed) == 1   # 新窗第 2 见才推


def test_evaluate_ops_cross_scope_suppression_when_notified_elsewhere(ops_env):
    """跨产源抑制:他 scope 已推过同键 → 本 scope 只记不推(宁少算勿多算)。"""
    key = KEYGEN
    _alerts.evaluate_ops("detector", {key: "created"}, _T0, _rend, deliver=_sink)
    assert len(_alerts.evaluate_ops("detector", {key: "deduped"}, _T0 + 1,
                                   _rend, deliver=_sink)) == 1   # detector 推
    assert _alerts.evaluate_ops("itemize:health", {key: "deduped"}, _T0 + 2,
                                _rend, deliver=_sink) == []   # 本 scope 被抑制
    assert _read_state("itemize:health", key)[1] is None   # 只记,未推


def test_evaluate_ops_no_suppression_when_elsewhere_unnotified(ops_env):
    """他 scope 只挂起未推(last_notified NULL)→ 不构成抑制,本 scope 照推
    (reopened 新键推前查跨产源抑制;对照上一用例的抑制分支)。"""
    key = KEYGEN
    _alerts.evaluate_ops("detector", {key: "created"}, _T0, _rend, deliver=_sink)
    pushed = _alerts.evaluate_ops("itemize:health", {key: "reopened"}, _T0 + 1,
                                  _rend, deliver=_sink)
    assert len(pushed) == 1


# ── #1579 发送结果回写:成功才刷 last_notified,失败保留挂起退避重发 ──

def test_evaluate_ops_send_failure_keeps_pending_and_backs_off(ops_env):
    """发送失败(deliver 返回 False)→ 不刷 last_notified,meta 记失败账;
    退避窗内再评估不重发;窗后重发成功才刷、失败账清。变异锚:去掉
    evaluate_ops 的「成功才刷」分支本用例红(失败也会刷)。"""
    key = KEYGEN
    _alerts.evaluate_ops("detector", {key: "created"}, _T0,
                         _rend, deliver=_sink)   # 首见挂起
    t1 = _T0 + 3600
    assert _alerts.evaluate_ops("detector", {key: "deduped"}, t1,
                                _rend, deliver=lambda k, kind, m: False) == []
    row = _read_state("detector", key, "last_notified, meta_json")
    assert row[0] is None                       # 失败:状态保留
    fail = json.loads(row[1])["send_fail"]
    assert fail["count"] == 1 and fail["at"] == t1
    # 退避窗内(30 分钟,常量出处 = 调度扫描周期):不重发、状态不动
    assert _alerts.evaluate_ops("detector", {key: "deduped"}, t1 + 60,
                                _rend, deliver=_sink) == []
    assert _read_state("detector", key, "last_notified")[0] is None
    # 退避窗后重发,成功 → 刷 last_notified、meta 回 outcome 串
    pushed = _alerts.evaluate_ops("detector", {key: "deduped"},
                                  t1 + _alerts._OPS_SEND_RETRY_BASE_S + 1,
                                  _rend, deliver=_sink)
    assert len(pushed) == 1
    row = _read_state("detector", key, "last_notified, meta_json")
    assert row[0] == t1 + _alerts._OPS_SEND_RETRY_BASE_S + 1
    assert row[1] == "deduped"
    # 已推 → 永不重发(分叉 C 不受失败账影响)
    assert _alerts.evaluate_ops("detector", {key: "deduped"}, t1 + 99999,
                                _rend, deliver=_sink) == []


def test_evaluate_ops_send_failure_backoff_doubles(ops_env):
    """退避指数翻倍:第 1 败后 30 分钟窗,过窗重发再败 → 计数 2,
    下次窗 1 小时(base × 2)。"""
    key = KEYGEN
    _alerts.evaluate_ops("detector", {key: "created"}, _T0,
                         _rend, deliver=_sink)
    t1 = _T0 + 3600
    _alerts.evaluate_ops("detector", {key: "deduped"}, t1,
                         _rend, deliver=lambda k, kind, m: False)
    t2 = t1 + _alerts._OPS_SEND_RETRY_BASE_S + 1   # 过第 1 窗
    assert _alerts.evaluate_ops("detector", {key: "deduped"}, t2,
                                _rend, deliver=lambda k, kind, m: False) == []
    fail = json.loads(_read_state(
        "detector", key, "meta_json")[0])["send_fail"]
    assert fail["count"] == 2
    assert _alerts.evaluate_ops("detector", {key: "deduped"},
                                t2 + _alerts._OPS_SEND_RETRY_BASE_S + 1,
                                _rend, deliver=_sink) == []   # 第 2 窗 = 1h,未到
    assert _alerts.evaluate_ops("detector", {key: "deduped"},
                                t2 + 2 * _alerts._OPS_SEND_RETRY_BASE_S + 1,
                                _rend, deliver=_sink) != []   # 到窗重发成功


def test_send_retry_at_caps_at_max():
    """1589 评审 P3:封顶窗。count 大时延迟恒等于 _OPS_SEND_RETRY_MAX_S。"""
    assert _alerts._send_retry_at({"at": 0, "count": 5}) == \
        _alerts._OPS_SEND_RETRY_MAX_S
    assert _alerts._send_retry_at({"at": 0, "count": 50}) == \
        _alerts._OPS_SEND_RETRY_MAX_S


def test_evaluate_ops_beyond_window_clears_send_fail_account(ops_env):
    """1589 评审 P3:超 36h 重记新事件时清旧失败账,否则退避接旧数涨。"""
    key = KEYGEN
    _alerts.evaluate_ops("detector", {key: "created"}, _T0,
                         _rend, deliver=_sink)
    t1 = _T0 + 3600
    _alerts.evaluate_ops("detector", {key: "deduped"}, t1,
                         _rend, deliver=lambda k, kind, m: False)
    _alerts.evaluate_ops("detector", {key: "deduped"},
                         t1 + _alerts._OPS_SEND_RETRY_BASE_S + 1,
                         _rend, deliver=lambda k, kind, m: False)   # count=2
    _t2 = t1 + 37 * 3600   # > 36h(active_since 仍 _T0)
    assert _alerts.evaluate_ops("detector", {key: "deduped"}, _t2,
                                _rend, deliver=_sink) == []   # 超窗重记不推
    assert _read_state("detector", key, "meta_json")[0] is None   # 失败账已清


def test_evaluate_ops_recovery_send_failure_keeps_row(ops_env):
    """恢复通知发送失败 → 行保留,下次评估重发恢复;成功后才删行。"""
    key = KEYGEN
    _alerts.evaluate_ops("detector", {key: "created"}, _T0,
                         _rend, deliver=_sink)
    assert _alerts.evaluate_ops("detector", {key: "deduped"}, _T0 + 1,
                                _rend, deliver=_sink) != []   # 已推
    kinds = []
    assert _alerts.evaluate_ops("detector", {}, _T0 + 2, _rend,
                                deliver=lambda k, kind, m: kinds.append(kind) or False
                                ) == []   # 恢复推送失败
    assert kinds == ["recovered"]
    assert _read_state("detector", key) is not None   # 行保留
    assert _alerts.evaluate_ops("detector", {}, _T0 + 3, _rend,
                                deliver=_sink) != []   # 重发恢复成功
    assert _read_state("detector", key) is None       # 成功才删行


def test_evaluate_ops_send_failure_new_key_first_push(ops_env):
    """新键首推(push_first 即时类)失败:行已 INSERT 但不刷
    last_notified,记失败账;退避窗内不重发,过窗重发成功才刷。"""
    key = KEYGEN
    assert _alerts.evaluate_ops("detector", {key: "created"}, _T0, _rend,
                                deliver=lambda k, kind, m: False,
                                push_first=True) == []
    row = _read_state("detector", key, "last_notified, meta_json")
    assert row[0] is None                       # 行已 INSERT,状态挂起
    fail = json.loads(row[1])["send_fail"]
    assert fail["count"] == 1 and fail["at"] == _T0
    assert _alerts.evaluate_ops("detector", {key: "deduped"}, _T0 + 60,
                                _rend, deliver=_sink) == []   # 退避窗内不重发
    pushed = _alerts.evaluate_ops(
        "detector", {key: "deduped"},
        _T0 + _alerts._OPS_SEND_RETRY_BASE_S + 1, _rend, deliver=_sink)
    assert len(pushed) == 1                     # 过窗重发成功才刷
    assert _read_state("detector", key,
                       "last_notified")[0] == _T0 + _alerts._OPS_SEND_RETRY_BASE_S + 1

# ── daily_digest_tick(digest_on 重开 autouse 熄火)──

# autouse ops_digest_off(conftest)把 daily_digest_tick 换成了 no-op;
# digest 用例经本 fixture 换回真身(模块收集期捕获,先于任何 patch)。
_ORIG_DIGEST_TICK = _ops_notify.daily_digest_tick


@pytest.fixture
def digest_on(monkeypatch):
    monkeypatch.setattr(_ops_notify, "daily_digest_tick", _ORIG_DIGEST_TICK)


def test_daily_digest_once_per_day(ops_env, monkeypatch, digest_on):
    from ipdb import _ops_read
    sent: list[tuple] = []
    monkeypatch.setattr(_alerts, "push",
                        lambda title, body: sent.append((title, body)))
    monkeypatch.setattr(_ops_read, "read_ledger",
                        lambda: "| 2026-11-30 | 1100-health | glm | in=1 out=2 total=3 cost=0.05000000 | pipeline:2026-11-30-1100-health |\n"
                                "| 2026-11-30 | 1500-health | glm | in=1 out=2 total=3 cost=0.10000000 | pipeline:2026-11-30-1500-health |\n"
                                "| 2026-11-30 | health | — | — | memory_peak_bytes=819200000(=轮始基线,轮内未破) |\n"
                                "| 2026-11-30 | health | glm-5.3-flash | in=1 out=2 total=3 cost=0.01000000 | tools=2 sdk=pi-agent-core |\n"
                                "| 2026-11-30 | discover | pipeline-real | in=1 out=2 total=3 cost=0.02000000 | pipeline-failed:2026-11-30-1600-discover error_code=model_face |\n"
                                "| 2026-11-30 | health | — | — | spawn error_code=infra |\n"
                                "| 2026-11-30 | health | — | — | spawn 拒跑:轮号 2026-11-30-1900-health 已被占用(同分钟多次启动,#558 撞号守卫) |\n"
                                "| 2026-11-30 | health | — | — | budget_monthly refused est=0.05 cap=30 |\n"
                                "| 2026-11-30 | health | — | — | admin 取消 round=2026-11-30-1700-health(无轮次信封;已花用量未知,九裁决 9 留痕) |\n"
                                "| 2026-11-30 | 2026-11-30-1800-discover | — | — | breaker_opened channel=web_read code=channel_auth consec=3(OPS_BREAKER_THRESHOLD=3) |\n")
    # 2026-12-01 10:00 Europe/Berlin(已过 09:00)
    from datetime import datetime
    from zoneinfo import ZoneInfo
    now = datetime(2026, 12, 1, 10, 0,
                   tzinfo=ZoneInfo("Europe/Berlin")).timestamp()
    assert _ops_notify.daily_digest_tick(now) is True
    assert len(sent) == 1
    # 裁决点 6(2026-12-07):只数真轮次——夹具四类行齐全(修批 P2-3):
    # round_ok×2 + round_failed + spawn_error + cancelled = 5;
    # 内存峰值行、早期直跑行、断路器行不算轮;spawn 拒跑 / 预算拒跑没真跑,
    # 按 event 排除(修批 steering ③)也都不计(计入 5 即钉住全部排除)
    assert "昨日轮次 5 轮" in sent[0][1]
    assert "¥0.1800" in sent[0][1]  # 花费仍按当日全部有 cost 的行合计(口径不变)
    # #1605 空态:ops_alert_state 零行时摘要写「无在挂告警」(无证据即无话)
    assert "无在挂告警" in sent[0][1]
    assert _ops_notify.daily_digest_tick(now) is False   # 今日已发
    # 次日再判到
    now2 = now + 24 * 3600
    assert _ops_notify.daily_digest_tick(now2) is True
    assert len(sent) == 2


def test_daily_digest_not_due_before_9am(ops_env, monkeypatch, digest_on):
    sent: list[tuple] = []
    monkeypatch.setattr(_alerts, "push",
                        lambda title, body: sent.append((title, body)))
    from datetime import datetime
    from zoneinfo import ZoneInfo
    now = datetime(2026, 12, 1, 5, 0,
                   tzinfo=ZoneInfo("Europe/Berlin")).timestamp()
    assert _ops_notify.daily_digest_tick(now) is False
    assert sent == []


# ── #1605(design-1580 §4.1 变体):摘要「异常键 N 个」→ 按作用域键清单 ──

def _seed_ops_state(rows: list[tuple]) -> None:
    """直插 ops_alert_state(#1605 只读读口测试夹具;表结构不动)。
    rows = (scope, dedup_key, active_since, last_notified[, meta_json])。"""
    with closing(_alerts._connect()) as conn, conn:
        for row in rows:
            scope, key, since, notified = row[:4]
            meta = row[4] if len(row) > 4 else None
            conn.execute(
                "INSERT INTO ops_alert_state"
                " (scope, dedup_key, active_since, last_notified, meta_json)"
                " VALUES (?,?,?,?,?)", (scope, key, since, notified, meta))


_DIGEST_NOW = datetime(2026, 12, 1, 10, 0,
                       tzinfo=ZoneInfo("Europe/Berlin")).timestamp()


def test_daily_digest_lists_keys_by_scope(ops_env, monkeypatch, digest_on):
    """有状态行 → 按作用域分组列键,带挂起时长与推没推过(#1605)。"""
    sent: list[tuple] = []
    monkeypatch.setattr(_alerts, "push",
                        lambda title, body: sent.append((title, body)))
    _seed_ops_state([
        ("detector", "uribl|probe|timeout", _DIGEST_NOW - 3600 * 5, None),
        ("itemize:health", "vt|feed|stale", _DIGEST_NOW - 3600 * 30,
         _DIGEST_NOW - 3600 * 20),
        ("round_fail:discover", "discover|model_face", _DIGEST_NOW - 600, None),
    ])
    assert _ops_notify.daily_digest_tick(_DIGEST_NOW) is True
    body = sent[0][1]
    assert "[源探测器] uribl|probe|timeout(挂起 5 小时,未推送)" in body
    assert "[健康轮条目(health)] vt|feed|stale(挂起 30 小时,已推送)" in body
    assert "[轮次失败(discover)] discover|model_face(挂起 不足 1 小时,未推送)" in body
    assert "无在挂告警" not in body


def test_daily_digest_send_fail_backoff_distinct(ops_env, monkeypatch, digest_on):
    """#1658(review-1607 P3):last_notified IS NULL 两态分清——首见挂起印
    「未推送」,meta_json 带失败账的印「发送失败 N 次,退避中」;list_ops_state
    带出 send_fail_count(无账/坏形态 = 0,证据不灭失)。"""
    sent: list[tuple] = []
    monkeypatch.setattr(_alerts, "push",
                        lambda title, body: sent.append((title, body)))
    fail_meta = json.dumps({"send_fail": {"at": _DIGEST_NOW - 600, "count": 3}},
                           ensure_ascii=False)
    # 过期样本(评审 P1-A):at 3 小时前、count 3 → 退避窗 30min×2²=2h 已过,
    # 印「待重发」不再声称退避中
    expired_meta = json.dumps(
        {"send_fail": {"at": _DIGEST_NOW - 3600 * 3, "count": 3}},
        ensure_ascii=False)
    _seed_ops_state([
        ("detector", "uribl|probe|timeout", _DIGEST_NOW - 3600 * 5, None),          # 首见挂起
        ("detector", "spamhaus|probe|timeout", _DIGEST_NOW - 3600 * 2, None, fail_meta),  # 退避中(至 11:50)
        ("detector", "zen|probe|timeout", _DIGEST_NOW - 3600, _DIGEST_NOW - 60),   # 已推送
        ("detector", "badjson|probe|timeout", _DIGEST_NOW - 3600, None, "not-json"),  # 坏形态=无账
        ("detector", "old|probe|timeout", _DIGEST_NOW - 3600 * 4, None, expired_meta),  # 窗已过→待重发
    ])
    # 读口面:send_fail_count 只在带账行为非零;send_fail_at 带出失败时刻
    rows = {r["dedup_key"]: r for r in _alerts.list_ops_state()}
    assert rows["spamhaus|probe|timeout"]["send_fail_count"] == 3
    assert rows["spamhaus|probe|timeout"]["send_fail_at"] == _DIGEST_NOW - 600
    assert rows["uribl|probe|timeout"]["send_fail_count"] == 0
    assert rows["uribl|probe|timeout"]["send_fail_at"] is None
    assert rows["badjson|probe|timeout"]["send_fail_at"] is None
    assert _ops_notify.daily_digest_tick(_DIGEST_NOW) is True
    body = sent[0][1]
    assert "[源探测器] uribl|probe|timeout(挂起 5 小时,未推送)" in body
    # 退避窗内:at=-10min, count=3 → retry = +110min → 11:50(Berlin)
    assert ("[源探测器] spamhaus|probe|timeout(挂起 2 小时,"
            "发送失败 3 次,退避中(至 11:50))") in body
    assert "[源探测器] zen|probe|timeout(挂起 1 小时,已推送)" in body
    # 坏 JSON 形态 = 无账 → 回落「未推送」(宁少算,不编失败次数)
    assert "[源探测器] badjson|probe|timeout(挂起 1 小时,未推送)" in body
    # 退避窗已过(评审 P1-A):不再声称退避中
    assert ("[源探测器] old|probe|timeout(挂起 4 小时,"
            "发送失败 3 次,待重发)") in body


def test_daily_digest_caps_keys_per_scope(ops_env, monkeypatch, digest_on):
    """超每作用域上限(_DIGEST_KEY_CAP=10)→ 只列 10 行 + 「还有 N 个」
    (#1605,宁少算,不往 Lark 倒几百行)。"""
    sent: list[tuple] = []
    monkeypatch.setattr(_alerts, "push",
                        lambda title, body: sent.append((title, body)))
    _seed_ops_state([
        ("detector", f"src{i:02d}|probe|timeout", _DIGEST_NOW - 3600, None)
        for i in range(12)
    ])
    assert _ops_notify.daily_digest_tick(_DIGEST_NOW) is True
    body = sent[0][1]
    assert "[源探测器] src09|probe|timeout" in body      # 第 10 行还在
    assert "src10|probe|timeout" not in body              # 超上限的不列
    assert "[源探测器] 还有 2 个" in body


def test_daily_digest_empty_state_says_no_alerts(ops_env):
    """空态用例(#1605):零状态行 → 「无在挂告警」。"""
    msg = _ops_notify._render_digest(_DIGEST_NOW)
    assert "无在挂告警" in msg["body"]


# ── #1218 ②B:after_round → 连续 N 轮健康自动关(轮转挂点接线)──

def test_after_round_counts_only_health_rounds(ops_env, monkeypatch):
    """计数只在 health 轮(评审修批 P2):health/discover 共用一张
    ops_health_streak 会把「连续 3 轮」稀释成混轮。discover 轮即使
    清单为空(表面健康)也不计 streak——删 round_type 守卫必红。"""
    from ipdb import _ops_items
    monkeypatch.setenv("IP_RADAR_OPS_AUTO_CLOSE_STREAK", "2")
    item = _ops_items.create_item(
        source="uribl", probe_class="probe", error_signature="timeout",
        action="human_ruling", args={"source": "uribl"},
        evidence={"consecutive_failures": 2},
        impact="uribl 数据停更", rollback="重新启用即可恢复",
        severity="high", cause_group="staleness",
        summary="# 待审:源 uribl 探测超时\n\n详见 evidence。\n")
    _write_manifest("r1", [_row(KEYGEN, "created")])
    _ops_notify.after_round("r1", "health")            # 坏键轮:入表,streak=0
    _write_manifest("r2", [])
    _ops_notify.after_round("r2", "discover")          # 发现轮:不计数
    _write_manifest("r3", [])
    _ops_notify.after_round("r3", "health")            # streak = 1(若误计则已=2)
    assert _ops_items.load_item(item["item"])["status"] == "active"
    _write_manifest("r4", [])
    _ops_notify.after_round("r4", "health")            # streak = 2 = N → 关
    assert _ops_items.load_item(item["item"])["status"] == "done"


def test_after_round_wires_health_tick_autoclose(ops_env, monkeypatch):
    """状态件轮转挂点:坏键轮进跟踪,连续 N 轮无坏键后该源 active 条目
    被自动置 done + 判例「自动关:连续 N 轮健康」(N 环境旋钮)。"""
    from ipdb import _ops_items
    monkeypatch.setenv("IP_RADAR_OPS_AUTO_CLOSE_STREAK", "2")
    item = _ops_items.create_item(
        source="uribl", probe_class="probe", error_signature="timeout",
        action="human_ruling", args={"source": "uribl"},
        evidence={"consecutive_failures": 2},
        impact="uribl 数据停更", rollback="重新启用即可恢复",
        severity="high", cause_group="staleness",
        summary="# 待审:源 uribl 探测超时\n\n详见 evidence。\n")
    _write_manifest("r1", [_row(KEYGEN, "created")])
    _ops_notify.after_round("r1", "health")            # 坏键轮:归零跟踪
    assert _ops_items.load_item(item["item"])["status"] == "active"
    _write_manifest("r2", [])
    _ops_notify.after_round("r2", "health")            # streak = 1
    _write_manifest("r3", [])
    _ops_notify.after_round("r3", "health")            # streak = 2 = N → 关
    assert _ops_items.load_item(item["item"])["status"] == "done"
    prec = _ops_store.ops_root() / "precedents"
    assert any("自动关:连续 2 轮健康" in p.read_text(encoding="utf-8")
               for p in prec.glob("*.md"))


def _mk_stale_item(_ops_items, source="uribl"):
    return _ops_items.create_item(
        source=source, probe_class="probe", error_signature="timeout",
        action="human_ruling", args={"source": source},
        evidence={"consecutive_failures": 2},
        impact=f"{source} 数据停更", rollback="重新启用即可恢复",
        severity="high", cause_group="staleness",
        summary=f"# 待审:源 {source} 探测超时\n\n详见 evidence。\n")


def test_after_round_suppressed_in_flight_zeroes_rule_hit_counts(ops_env, monkeypatch):
    """#1243 乙案精确版:suppressed>0 不再整轮跳 tick——抑制工件里
    rule_id=in_flight 的源当坏键喂 tick(归零:条目在飞还有未决问题,
    不是健康);规则命中(rule 压制)的源不算坏键,照常 +1。
    删 in_flight 喂入必红(uribl 被当健康凑满 N 误关)。"""
    from ipdb import _ops_items
    monkeypatch.setenv("IP_RADAR_OPS_AUTO_CLOSE_STREAK", "2")
    it_f = _mk_stale_item(_ops_items, "uribl")      # 在飞源
    it_r = _mk_stale_item(_ops_items, "rule_src")   # 规则抑制源
    _write_manifest("r1", [_row("uribl|probe|timeout", "created"),
                           _row("rule_src|probe|timeout", "created")])
    _ops_notify.after_round("r1", "health")            # 双源入表,streak=0
    _write_manifest("r2", [], suppressed=2)
    _write_suppressed("r2", [_sup_row("uribl", "in_flight"),
                             _sup_row("rule_src", "R1")])
    _ops_notify.after_round("r2", "health")   # uribl 归零;rule_src +1
    assert _ops_items.load_item(it_f["item"])["status"] == "active"
    assert _ops_items.load_item(it_r["item"])["status"] == "active"
    _write_manifest("r3", [], suppressed=1)
    _write_suppressed("r3", [_sup_row("rule_src", "R1")])
    _ops_notify.after_round("r3", "health")   # rule_src streak=2=N → 关;uribl=1
    assert _ops_items.load_item(it_f["item"])["status"] == "active"
    assert _ops_items.load_item(it_r["item"])["status"] == "done"


def test_after_round_inflight_entry_never_autoclosed(ops_env, monkeypatch):
    """评审 P1-B 的假健康循环场景(#1243 修后不再出现):源还冻着、条目
    active,每轮清单空 + suppressed≥1——in_flight 源被归零,永不凑满 N,
    条目不被误关、无假判例、无「下轮复活重开」循环。"""
    from ipdb import _ops_items
    monkeypatch.setenv("IP_RADAR_OPS_AUTO_CLOSE_STREAK", "2")
    item = _mk_stale_item(_ops_items, "frozen_src")
    _write_manifest("r1", [_row("frozen_src|probe|timeout", "created")])
    _ops_notify.after_round("r1", "health")            # 入表,streak=0
    for rid in ("r2", "r3", "r4"):
        _write_manifest(rid, [], suppressed=1)
        _write_suppressed(rid, [_sup_row("frozen_src", "in_flight")])
        _ops_notify.after_round(rid, "health")         # 每轮归零,不凑满
    assert _ops_items.load_item(item["item"])["status"] == "active"
    assert not any("自动关" in p.read_text(encoding="utf-8")
                   for p in (_ops_store.ops_root() / "precedents").glob("*.md"))


def test_after_round_suppressed_without_artifact_skips_tick(ops_env, monkeypatch):
    """抑制工件缺席/不可解析 → 退回整轮不计数(不 +1 也不归零,
    无证据不计数;gates 钉 manifest.suppressed = 工件条数,正常轮不会
    走到这,防半程崩溃的轮留半套工件)。"""
    from ipdb import _ops_items
    monkeypatch.setenv("IP_RADAR_OPS_AUTO_CLOSE_STREAK", "2")
    item = _mk_stale_item(_ops_items)
    _write_manifest("r1", [_row(KEYGEN, "created")])
    _ops_notify.after_round("r1", "health")            # 坏键轮:入表,streak=0
    _write_manifest("r2", [], suppressed=1)             # 无 02-verify-suppressed.json
    _ops_notify.after_round("r2", "health")             # 整轮不计数
    _write_manifest("r3", [])
    _ops_notify.after_round("r3", "health")             # streak = 1(若 r2 误计已=2 关)
    assert _ops_items.load_item(item["item"])["status"] == "active"


@pytest.mark.parametrize("bad_body", ["not-json{", "[]"],
                         ids=["bad_json", "top_level_array"])
def test_after_round_suppressed_degraded_artifact_skips_tick(
        ops_env, monkeypatch, bad_body):
    """抑制工件降级面:坏 JSON(不可解析)与顶层非 dict(如 [])都按
    「工件读不到」退回整轮不计数(不 +1 也不归零,无证据不计数)。"""
    from ipdb import _ops_items
    monkeypatch.setenv("IP_RADAR_OPS_AUTO_CLOSE_STREAK", "2")
    item = _mk_stale_item(_ops_items)
    _write_manifest("r1", [_row(KEYGEN, "created")])
    _ops_notify.after_round("r1", "health")            # 坏键轮:入表,streak=0
    d = _ops_store.ops_root() / "rounds" / "r2"
    d.mkdir(parents=True, exist_ok=True)
    _write_manifest("r2", [], suppressed=1)
    (d / _ops_notify._VERIFY_SUPPRESSED).write_text(bad_body, encoding="utf-8")
    _ops_notify.after_round("r2", "health")             # 降级:整轮不计数
    _write_manifest("r3", [])
    _ops_notify.after_round("r3", "health")             # streak = 1(若 r2 误计已=2 关)
    assert _ops_items.load_item(item["item"])["status"] == "active"


def test_after_round_echo_manifest_skips_health_tick(ops_env, monkeypatch):
    """空清单≠健康(二轮修批 P1-B):含 echo 行的清单 = resume/replay 轮
    回声,非健康证据,不调 health tick——streak 不 +1 也不归零。
    删 echo 守卫必红(echo 轮被当健康凑满 N 误关)。"""
    from ipdb import _ops_items
    monkeypatch.setenv("IP_RADAR_OPS_AUTO_CLOSE_STREAK", "2")
    item = _mk_stale_item(_ops_items)
    _write_manifest("r1", [_row(KEYGEN, "created")])
    _ops_notify.after_round("r1", "health")            # 坏键轮:入表,streak=0
    _write_manifest("r2", [])
    _ops_notify.after_round("r2", "health")            # streak = 1
    _write_manifest("e1", [_row(KEYGEN, "deduped", echo=True)])
    _ops_notify.after_round("e1", "health")             # echo 轮:不计数
    assert _ops_items.load_item(item["item"])["status"] == "active"
    _write_manifest("r3", [])
    _ops_notify.after_round("r3", "health")             # streak = 2 = N → 关
    assert _ops_items.load_item(item["item"])["status"] == "done"


def test_after_round_suppressed_fixture_2026_12_05_shape(ops_env, monkeypatch):
    """2026-12-05-1900-health 真轮形状(frontend/src/__fixtures__/
    ops-reports/2026-12-05-1900-health.md 门表:survivors=0 suppressed=3、
    规则 v0 共 0 条、在飞源几十个;ITEMIZE rows=0 suppressed=3)。工件行
    抄自真留存工件 ops/pipeline-core/tests/fixtures/round-report/
    2026-12-05-1900-health/02-verify-suppressed.json(greensnow 一行、
    vps_geofeeds 两行,in_flight_items 全非空,rules_version 0):三条全是
    rule_id=in_flight,在飞源归零、active 条目不被误关;同轮健康源照常
    +1 凑满 N 照关。"""
    from ipdb import _ops_items
    monkeypatch.setenv("IP_RADAR_OPS_AUTO_CLOSE_STREAK", "2")
    item = _mk_stale_item(_ops_items, "vps_geofeeds")
    it_ok = _mk_stale_item(_ops_items, "calm_src")
    _write_manifest("r1", [_row("vps_geofeeds|staleness|age_gt_2x_refresh",
                                "created"),
                           _row("calm_src|probe|timeout", "created")])
    _ops_notify.after_round("r1", "health")            # 双源入表
    # 三行逐字段抄自真工件(见 docstring 路径),未改任何字段
    rows = [
        {"signal_id": "https://blocklist.greensnow.co/greensnow.txt",
         "url": "https://blocklist.greensnow.co/greensnow.txt",
         "bucket": "unreachable", "source": "greensnow",
         "error_family": "http_503",
         "dedup_key": "greensnow|download|http_5xx",
         "rule_id": "in_flight",
         "in_flight_items": ["2026-10-24-item-0c36611898"]},
        {"signal_id": "https://hosteons.com/hosteons.geofeed.txt",
         "url": "https://hosteons.com/hosteons.geofeed.txt",
         "bucket": "frozen", "source": "vps_geofeeds", "age_days": 675,
         "last_modified": "Wed, 29 Jan 2025 10:53:47 GMT",
         "dedup_key": "vps_geofeeds|staleness|age_gt_2x_refresh",
         "rule_id": "in_flight",
         "in_flight_items": ["2026-12-04-item-acf3cb899c"]},
        {"signal_id": "https://spartanhost.org/includes/spartanhost-geofeed.csv",
         "url": "https://spartanhost.org/includes/spartanhost-geofeed.csv",
         "bucket": "frozen", "source": "vps_geofeeds", "age_days": 292,
         "last_modified": "Sun, 15 Feb 2026 21:31:51 GMT",
         "dedup_key": "vps_geofeeds|staleness|age_gt_2x_refresh",
         "rule_id": "in_flight",
         "in_flight_items": ["2026-12-04-item-acf3cb899c"]},
    ]
    _write_manifest("r2", [], suppressed=len(rows))
    _write_suppressed("r2", rows)
    _ops_notify.after_round("r2", "health")   # greensnow/vps_geofeeds 归零;calm_src +1
    assert _ops_items.load_item(item["item"])["status"] == "active"
    assert _ops_items.load_item(it_ok["item"])["status"] == "active"
    _write_manifest("r3", [], suppressed=len(rows))
    _write_suppressed("r3", rows)
    _ops_notify.after_round("r3", "health")   # calm_src streak=2=N → 关
    assert _ops_items.load_item(item["item"])["status"] == "active"
    assert _ops_items.load_item(it_ok["item"])["status"] == "done"


# ── #1580:after_round 幂等闸(itemize-alert.json 标记;两车道共闸)──

def test_after_round_same_round_idempotent_second_call_skips(ops_env, delivered):
    # cron 补喂(#1580)会带着同一轮号重入:第二调不重喂(否则 autoclose
    # streak 双计、状态机重复评估)。首调喂,落标记;重调零喂。
    _write_manifest("r1", [_row(KEYGEN, "created")])
    assert _ops_notify.after_round("r1", "health", deliver=delivered) == []
    assert _ops_notify.after_round("r1", "health", deliver=delivered) == []
    assert delivered == []   # 首见不推;同轮重调不重喂(否则 r2 会算第 2 见双计)
    _write_manifest("r2", [_row(KEYGEN, "deduped")])
    pushed = _ops_notify.after_round("r2", "health", deliver=delivered)
    assert [(c[0], c[1]) for c in delivered] == [(KEYGEN, "event")]
    assert pushed[0]["dedup_key"] == KEYGEN
    assert _ops_notify.after_round("r2", "health", deliver=delivered) == []
    assert len(delivered) == 1   # r2 重调:不重喂不重推


def test_after_round_marker_gate_blocks_feed_and_tick(ops_env, delivered, monkeypatch):
    # #1712 评审 P1-2:闸读侧能红的用例——删掉 after_round 入口的标记检查,
    # 本用例必红(挂起键 deduped 行首见不推,推送断言挡不住;真正漏的是
    # round_health_tick 被重喂双计)。标记在场 = 本轮已喂过:零推、零喂、零计数。
    tick_calls = []
    monkeypatch.setattr(_ops_notify._ops_autoclose, "round_health_tick",
                        lambda *a, **k: tick_calls.append(a) or [])
    _write_manifest("r1", [_row(KEYGEN, "deduped")])
    (_ops_store.ops_root() / "rounds" / "r1"
     / _ops_notify._ITEMIZE_ALERT_MARKER).write_text(
        '{"phase": "emitted", "note": "fed:0"}', encoding="utf-8")
    assert _ops_notify.after_round("r1", "health", deliver=delivered) == []
    assert delivered == []
    assert tick_calls == []   # 删标记检查 → 清单行喂进 tick 双计,本断言红


def test_after_round_echo_round_also_marks_fed(ops_env, delivered):
    # 回声轮零喂但也落标记:cron 补喂面不会每窗重解析同一回声轮(#1604 ②
    # 「replay 不重推」口径不变,标记只记「已处理」不构成喂证据)
    _write_manifest("r1", [_row(KEYGEN, "created", echo=True)])
    assert _ops_notify.after_round("r1", "health", deliver=delivered) == []
    marker = (_ops_store.ops_root() / "rounds" / "r1"
              / _ops_notify._ITEMIZE_ALERT_MARKER)
    assert marker.is_file()
    assert delivered == []


def test_after_round_no_manifest_no_marker(ops_env, delivered):
    # 清单缺席不落标记:清单可能晚到(收口与写盘非原子),晚到仍可喂
    assert _ops_notify.after_round("absent", "health", deliver=delivered) == []
    assert not (_ops_store.ops_root() / "rounds" / "absent"
                / _ops_notify._ITEMIZE_ALERT_MARKER).exists()


# ── #1727(design-1714 §4b):每日摘要失败面半句 ─────────────────────

def _digest_ledger_stub():
    return ("| 2026-11-30 | 1100-health | glm | in=1 out=2 total=3 "
            "cost=0.05000000 | pipeline:2026-11-30-1100-health |\n")


def test_daily_digest_failure_face_line(ops_env, monkeypatch, digest_on):
    """有失败:摘要带失败面半句,逐字「近 7 天刷新失败 N 源(最多 <源>
    <类别> M 次);」——top 行取 count_7d 最大者(改行文案或键名本断言红)。"""
    sent: list[tuple] = []
    monkeypatch.setattr(_alerts, "push",
                        lambda title, body: sent.append((title, body)))
    monkeypatch.setattr(_ops_read_mod(), "read_ledger",
                        lambda: _digest_ledger_stub())
    now = time.time()
    _alerts.record_failure("foo", "download", at=now - 10,
                           exc_type="HTTPError",
                           error_text="HTTP Error 403: Forbidden")
    _alerts.record_failure("foo", "download", at=now - 5,
                           exc_type="HTTPError",
                           error_text="HTTP Error 403: Forbidden")
    _alerts.record_failure("bar", "rebuild", at=now - 3, error_text="boom")
    assert _ops_notify.daily_digest_tick(_DIGEST_NOW)
    assert "近 7 天刷新失败 2 源(最多 foo http_status 2 次);" in sent[0][1]


def test_daily_digest_failure_face_unavailable(ops_env, monkeypatch, digest_on):
    """读账抛异常:兑成「(失败面读数不可用);」,不编数字(无证据即无话)。"""
    sent: list[tuple] = []
    monkeypatch.setattr(_alerts, "push",
                        lambda title, body: sent.append((title, body)))
    monkeypatch.setattr(_ops_read_mod(), "read_ledger",
                        lambda: _digest_ledger_stub())

    def boom(*_a, **_k):
        raise RuntimeError("ledger boom")

    monkeypatch.setattr(_alerts, "failure_summary", boom)
    assert _ops_notify.daily_digest_tick(_DIGEST_NOW)
    assert "(失败面读数不可用);" in sent[0][1]


def _ops_read_mod():
    from ipdb import _ops_read
    return _ops_read
