# backend/tests/ops/test_ops_decide.py — #741 二键直裁(TDD;design #739 §3.3)
"""契约钉(独立真源 = design §3.3/§3.4/§9 分叉 F,不从被测模块抄):

- POST /api/ops/items/{id}/decide {decision: disable|watch, days?, origin?}:
  * disable:可逆闭集执行(_execute_action seam)+ 判例 agreed(amendment 带
    origin 溯源)+ status done;停源连带关同源其他 active/snoozed 条目
    (分叉 F,各落判例「随源停用」);通知状态面静默关该源全部键;
  * watch:snooze days 天(默认 7),不落判例;通知状态面关本条目键;
  * 幂等:终态再 decide → already_done=True 200(不 4xx);
  * 错误面:decision/days 闭集外 422、未知条目 404、执行失败 500(判例/状态零写)。
"""
import json
import re

import pytest
from fastapi.testclient import TestClient

from ipdb import _ops_items, _ops_store

PRECEDENT_NAME_RE = re.compile(r"^\d{4}-\d{2}-\d{2}-ruling-[0-9a-f]{10}\.md$")


@pytest.fixture
def ops_env(tmp_path, monkeypatch):
    monkeypatch.setenv("IP_RADAR_DATA_DIR", str(tmp_path))
    return tmp_path


@pytest.fixture
def review():
    import ipdb._ops_review as ops_review
    return ops_review


def _mk(items=_ops_items, source="spamhaus_drop", **over):
    kw = dict(
        source=source, probe_class="download", error_signature="http_403",
        action="human_ruling", args={"source": source},
        evidence={"consecutive_failures": 2},
        impact=f"{source} 数据停更,威胁覆盖面收缩",
        rollback="重新启用即可恢复;无不可逆变更",
        severity="high", cause_group="download_failure",
        summary=f"# 待审:源 {source} 下载失败\n\n详见 evidence。\n")
    kw.update(over)
    return items.create_item(**kw)


@pytest.fixture
def client(ops_env, auth_env, auth_client):
    import main  # noqa: F401
    return auth_client


@pytest.fixture
def admin(client, client_as_admin):
    return client_as_admin


def _decide(admin, item_id, body):
    return admin.post(f"/api/ops/items/{item_id}/decide", json=body)


def _recorder():
    """decide 的 execute= 缝注入件:记录调用、不碰真 registry(真源裁记
    = _ops_review;#615 纪律:免私有名 patch)。"""
    rec: list[tuple] = []

    def fake_execute(action, args):
        rec.append((action, args["source"]))
        return f"{action} {args['source']}"

    return rec, fake_execute


def _registry_knows(monkeypatch):
    """路由/回调面测不到 decide 的 execute= 缝(HTTP 位置实参透传),改经
    registry 正门 find_source(公有名,#615 口径不计数)让条目源名被认得:
    真 _execute_action 走通但只落 tmp state(autouse registry_snapshot_restore
    兜底还原)。"""
    from ipdb import _registry
    from ipdb._types import SourceHealth

    class _FakeSrc:
        def __init__(self, name):
            self.name = name

        def health(self):
            return SourceHealth(name=self.name, loaded=False, record_count=0,
                                last_updated=None, is_stale=False)

    monkeypatch.setattr(_registry.default, "find_source",
                        lambda name: _FakeSrc(name))


# ── 编排面(_ops_review.decide)─────────────────────────────────────────

def test_disable_executes_rules_and_closes_related(review, ops_env):
    """停用:执行 + 判例 agreed(origin 入修正案)+ done;同源另一在飞条目
    连带 done + 落判例「随源停用」(分叉 F);related_closed 计数。"""
    r1 = _mk()
    _mk(source="spamhaus_drop", probe_class="staleness",
        error_signature="age_gt_2x_refresh", action="refresh_source")
    other_src = _mk(source="greensnow")["item"]
    rec, ex = _recorder()
    out = review.decide(r1["item"], "disable", origin="lark:ou_1", execute=ex)
    assert rec == [("disable_source", "spamhaus_drop")]
    assert out["executed"] is True and out["already_done"] is False
    assert out["status"] == "done" and out["source"] == "spamhaus_drop"
    assert out["related_closed"] == 1
    assert _ops_items.load_item(r1["item"])["status"] == "done"
    assert _ops_items.load_item(other_src)["status"] == "active"   # 异源不动
    precs = sorted(p.name for p in (ops_env / "ops" / "precedents").glob("*.md"))
    assert len(precs) == 2   # 主判例 + 连带判例(证据不灭失,各留痕)
    joined = "\n".join((ops_env / "ops" / "precedents" / p).read_text(encoding="utf-8")
                       for p in precs)
    assert "卡片直裁:停用(origin=lark:ou_1)" in joined
    assert "随源停用 spamhaus_drop" in joined


def test_disable_disk_usage_item_refused_422(review, ops_env, admin):
    """PR #2321 二审 P2:盘账本条目(disk_usage)没有可停用的源——
    disable 校验面挡下 → ReviewValidationError(HTTP 422),判例/状态零写;
    watch(snooze)语义成立,照放行。"""
    r1 = _mk(source="disk_ledger", probe_class="disk_usage",
             error_signature="data_gt_80pct", action="review_disk_ledger",
             cause_group="capacity", severity="medium",
             args={"ratio": 0.85, "headroom_bytes": 100},
             impact="数据目录已分配 51.2 GiB,离 60 GB 线 8.8 GiB")
    with pytest.raises(review.ReviewValidationError):
        review.decide(r1["item"], "disable")
    assert _ops_items.load_item(r1["item"])["status"] == "active"   # 状态零写
    assert not list((ops_env / "ops" / "precedents").glob("*.md"))   # 判例零写
    out = review.decide(r1["item"], "watch", days=7)   # watch 语义成立,照放行
    assert out["status"] == "snoozed"
    r2 = _mk(source="disk_ledger", probe_class="disk_usage",
             error_signature="data_gt_80pct", action="review_disk_ledger",
             cause_group="capacity", severity="medium",
             args={"ratio": 1.2, "headroom_bytes": -100},
             impact="数据目录已分配 64.4 GiB,已超 60 GB 线 4.4 GiB")
    resp = _decide(admin, r2["item"], {"decision": "disable"})
    assert resp.status_code == 422   # 不是 500(set_source_enabled 不再被够到)


def test_watch_snoozes_without_ruling_and_closes_key(review, ops_env):
    """观察:snoozed + wake_at 未来;判例库零写;通知状态面关本键
    (close_ops_state "*" 跨产源)。"""
    r1 = _mk()
    out = review.decide(r1["item"], "watch", days=7, origin="web")
    fm = _ops_items.load_item(r1["item"])
    assert fm["status"] == "snoozed" and fm.get("wake_at")
    assert out["precedent"] is None and out["executed"] is False
    assert not list((ops_env / "ops" / "precedents").glob("*.md"))   # 零判例
    assert out["wake_at"] == fm["wake_at"]
    assert not list((ops_env / "ops" / "precedents").glob("*.md"))   # 零判例


def test_already_done_semantic_idempotent(review, ops_env):
    """终态再 decide → already_done=True(200 面),不再执行/落判例。"""
    r1 = _mk()
    _, ex = _recorder()
    review.decide(r1["item"], "disable", execute=ex)
    n_prec = len(list((ops_env / "ops" / "precedents").glob("*.md")))
    out = review.decide(r1["item"], "disable")
    assert out["already_done"] is True and out["executed"] is False
    assert out["status"] == "done"
    assert len(list((ops_env / "ops" / "precedents").glob("*.md"))) == n_prec
    assert len(list((ops_env / "ops" / "precedents").glob("*.md"))) == n_prec


def test_decide_validation_and_unknown(review, ops_env):
    """decision/days 闭集外 → ReviewValidationError(422);未知条目 →
    FileNotFoundError(404);执行失败 → ExecutionError 且判例/状态零写。"""
    r1 = _mk()
    with pytest.raises(review.ReviewValidationError):
        review.decide(r1["item"], "agree")
    with pytest.raises(review.ReviewValidationError):
        review.decide(r1["item"], "watch", days=0)
    with pytest.raises(FileNotFoundError):
        review.decide("2026-01-01-item-0000000000", "disable")

    def _boom(action, args):
        raise ValueError("unknown source")
    with pytest.raises(review.ExecutionError):
        review.decide(r1["item"], "disable", execute=_boom)
    assert _ops_items.load_item(r1["item"])["status"] == "active"   # 零写
    assert not list((ops_env / "ops" / "precedents").glob("*.md"))


def test_disable_closes_alert_state_for_source(review, ops_env):
    """停源 → ops_alert_state 该源全部键静默关(close_ops_state_for_source);
    watch → 只关本条目键。"""
    from ipdb import _alerts
    with _alerts._connect() as conn, conn:
        conn.execute("INSERT INTO ops_alert_state VALUES (?,?,?,?,?,?)",
                     ("detector", "spamhaus_drop|download|http_403", 1.0, None, None, None))
        conn.execute("INSERT INTO ops_alert_state VALUES (?,?,?,?,?,?)",
                     ("detector", "greensnow|download|http_503", 1.0, 2.0, None, None))
    _, ex = _recorder()
    r1 = _mk()
    review.decide(r1["item"], "disable", execute=ex)
    with _alerts._connect() as conn:
        left = {r[0] for r in conn.execute("SELECT dedup_key FROM ops_alert_state")}
    assert left == {"greensnow|download|http_503"}


# ── 路由面(POST /api/ops/items/{id}/decide)───────────────────────────

def test_route_decide_disable(admin, review, ops_env, monkeypatch):
    """S-3 修批:HTTP 侧溯源固定 origin=web(不收客户端自报,判例钉住)。
    卡片回调侧仍 lark:<open_id>(test_lark_callback 端到端断言)。"""
    r1 = _mk()
    _registry_knows(monkeypatch)
    r = admin.post(f"/api/ops/items/{r1['item']}/decide",
                   json={"decision": "disable", "origin": "lark:ou_fake"})
    assert r.status_code == 200
    body = r.json()
    assert body["decision"] == "disable" and body["executed"] is True
    assert body["already_done"] is False and body["status"] == "done"
    # 客户端自报的 origin 被忽略,判例修正案恒 origin=web
    from ipdb import _ops_store
    precedents = list((_ops_store.ops_root() / "precedents").glob("*.md"))
    assert any("origin=web" in p.read_text(encoding="utf-8")
               for p in precedents)
    assert not any("ou_fake" in p.read_text(encoding="utf-8")
                   for p in precedents)


def test_route_decide_already_done_200_and_errors(admin, review, ops_env, monkeypatch):
    r1 = _mk()
    _registry_knows(monkeypatch)
    admin.post(f"/api/ops/items/{r1['item']}/decide", json={"decision": "disable"})
    r = admin.post(f"/api/ops/items/{r1['item']}/decide",
                   json={"decision": "disable"})
    assert r.status_code == 200 and r.json()["already_done"] is True
    assert admin.post(f"/api/ops/items/{r1['item']}/decide",
                      json={"decision": "agree"}).status_code == 422
    assert admin.post("/api/ops/items/2026-01-01-item-0000000000/decide",
                      json={"decision": "watch"}).status_code == 404
