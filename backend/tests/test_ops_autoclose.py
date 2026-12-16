# backend/tests/test_ops_autoclose.py — #1218 运营告警治理三件(TDD)
"""契约钉(独立真源 = docs/reports/2026-12-16-ops-nag/design-1218.md,
不从被测模块抄):

- ①POST /api/ops/items/close-recovered:恢复证据 = 「该源当前不 stale」
  + 该源无在飞坏键(宁少算);只关 active(snoozed = 人裁观察期,红线);
  逐条判例 agreed 留痕(自动动作可审计可翻案);幂等:已终态不再关。
- ②连续 N 轮健康自动关:N = IP_RADAR_OPS_AUTO_CLOSE_STREAK,缺省 3,
  0 = 关闭;坏键轮归零、无坏键轮 +1(先坏后好,连续 N 轮才关);窄口径
  只关 download_failure / staleness 两族;判例写明「自动关:连续 N 轮健康」。
- ③GET /api/ops/items/by-source:按源聚合读面,active 压 snoozed、severity
  取最凶、终态不进组;写面 dedup_key 三元组不动(单测不触 ops-items.mjs)。
- 错误面:坏条目文件 → 500(无证据≠清白);admin 面。
"""
import pytest

from ipdb import _alerts, _ops_autoclose, _ops_items, _ops_store

PRE = "一键关已恢复项"


@pytest.fixture
def ops_env(tmp_path, monkeypatch):
    monkeypatch.setenv("IP_RADAR_DATA_DIR", str(tmp_path))
    return tmp_path


@pytest.fixture
def client(ops_env, auth_env, auth_client):
    import main  # noqa: F401
    return auth_client


@pytest.fixture
def admin(client, client_as_admin):
    return client_as_admin


def _mk(source="spamhaus_drop", **over):
    kw = dict(
        source=source, probe_class="download", error_signature="http_403",
        action="human_ruling", args={"source": source},
        evidence={"consecutive_failures": 2},
        impact=f"{source} 数据停更,威胁覆盖面收缩",
        rollback="重新启用即可恢复;无不可逆变更",
        severity="high", cause_group="download_failure",
        summary=f"# 待审:源 {source} 下载失败\n\n详见 evidence。\n")
    kw.update(over)
    return _ops_items.create_item(**kw)


def _all_healthy(sources, now=None):
    return set(sources)


def _none_healthy(sources, now=None):
    return set()


def _precedents(ops_env):
    root = _ops_store.ops_root() / "precedents"
    return "\n".join(p.read_text(encoding="utf-8") for p in root.glob("*.md"))


def _inflight_key(source, probe="download", sig="http_403",
                  scope="itemize:health"):
    with _alerts._connect() as conn, conn:
        conn.execute("INSERT INTO ops_alert_state VALUES (?,?,?,?,?,?)",
                     (scope, f"{source}|{probe}|{sig}", 1.0, None, None, None))


# ── ①一键关已恢复项(编排面)───────────────────────────────────────────

def test_close_recovered_closes_healthy_active(ops_env):
    r1 = _mk()
    r2 = _mk(source="greensnow", probe_class="staleness",
             error_signature="age_gt_2x_refresh", action="refresh_source",
             cause_group="staleness")
    out = _ops_autoclose.close_recovered(health=_all_healthy)
    assert out["checked"] == 2
    assert {(c["item"], c["source"]) for c in out["closed"]} == {
        (r1["item"], "spamhaus_drop"), (r2["item"], "greensnow")}
    assert _ops_items.load_item(r1["item"])["status"] == "done"
    assert _ops_items.load_item(r2["item"])["status"] == "done"
    prec = _precedents(ops_env)
    assert prec.count(PRE) == 2                              # 逐条判例留痕
    assert "源当前不 stale" in prec


def test_close_recovered_skips_unhealthy_inflight_and_snoozed(ops_env):
    r1 = _mk()                                               # 源不健康 → 跳过
    r2 = _mk(source="greensnow")                             # 健康,但源挂坏键
    r3 = _mk(source="cisa_kev", probe_class="staleness",
             error_signature="age_gt_2x_refresh", action="refresh_source",
             cause_group="staleness")                        # 健康 → 关
    _inflight_key("greensnow")
    out = _ops_autoclose.close_recovered(
        health=lambda sources, now=None: {"greensnow", "cisa_kev"})
    closed = {c["item"] for c in out["closed"]}
    assert closed == {r3["item"]}
    assert _ops_items.load_item(r1["item"])["status"] == "active"
    assert _ops_items.load_item(r2["item"])["status"] == "active"
    assert _ops_items.load_item(r3["item"])["status"] == "done"
    assert out["checked"] == 3


def test_close_recovered_snoozed_never_touched(ops_env):
    """snoozed = 人裁观察期(decide watch),一键关不碰(红线:人裁终局)。"""
    r1 = _mk()
    _ops_items.snooze_item(r1["item"], "2099-01-01T00:00:00+00:00")
    out = _ops_autoclose.close_recovered(health=_all_healthy)
    assert out["closed"] == [] and out["checked"] == 0
    assert _ops_items.load_item(r1["item"])["status"] == "snoozed"
    assert _precedents(ops_env) == ""                        # 零判例


def test_close_recovered_empty_tree(ops_env):
    assert _ops_autoclose.close_recovered(health=_all_healthy) == {
        "checked": 0, "closed": []}


# ── 路由面 ────────────────────────────────────────────────────────────

def test_route_close_recovered(admin, ops_env, monkeypatch):
    """HTTP 面:health 缝经模块公有名注入(#615:免私有名 patch)。"""
    monkeypatch.setattr(_ops_autoclose, "stale_free_sources", _all_healthy)
    r1 = _mk()
    r = admin.post("/api/ops/items/close-recovered")
    assert r.status_code == 200
    body = r.json()
    assert body["checked"] == 1
    assert [c["item"] for c in body["closed"]] == [r1["item"]]
    assert _ops_items.load_item(r1["item"])["status"] == "done"
    assert "源当前不 stale" in _precedents(ops_env)


def test_route_empty_tree_shapes(admin, ops_env):
    assert admin.post("/api/ops/items/close-recovered").json() == {
        "checked": 0, "closed": []}


def test_route_bad_item_file_500(admin, ops_env):
    """坏条目文件 → 500 显式失败,不伪装空(无证据≠清白)。"""
    items = _ops_store.ops_root() / "items"
    items.mkdir(parents=True, exist_ok=True)
    (items / "2026-01-01-item-0000000000.md").write_text("not-frontmatter", "utf-8")
    assert admin.post("/api/ops/items/close-recovered").status_code == 500
