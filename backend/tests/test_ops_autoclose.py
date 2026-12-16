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
- ②连续 N 轮健康自动关:N = IP_RADAR_OPS_AUTO_CLOSE_STREAK,缺省 3,
  0 = 关闭;坏键轮归零、无坏键轮 +1(先坏后好,连续 N 轮才关);窄口径
  只关 download_failure / staleness 两族;判例写明「自动关:连续 N 轮健康」。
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


# ── ②旋钮:IP_RADAR_OPS_AUTO_CLOSE_STREAK ──────────────────────────────

def test_streak_default_and_env(ops_env, monkeypatch):
    assert _ops_autoclose.auto_close_streak() == 3          # 缺省保守 3
    monkeypatch.setenv("IP_RADAR_OPS_AUTO_CLOSE_STREAK", "2")
    assert _ops_autoclose.auto_close_streak() == 2
    monkeypatch.setenv("IP_RADAR_OPS_AUTO_CLOSE_STREAK", "0")
    assert _ops_autoclose.auto_close_streak() == 0          # 0 = 显式关闭
    for bad in ("abc", "-1"):
        monkeypatch.setenv("IP_RADAR_OPS_AUTO_CLOSE_STREAK", bad)
        assert _ops_autoclose.auto_close_streak() == 3      # 死值回落缺省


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


# ── ③按源聚合读面(aggregate_by_source + 路由)─────────────────────────

def test_aggregate_by_source_groups_and_ranks(ops_env):
    _mk(source="spamhaus_drop", probe_class="staleness",
        error_signature="age_gt_2x_refresh", action="refresh_source",
        cause_group="staleness")
    ru = _mk(source="uribl", probe_class="probe", error_signature="timeout",
             action="human_ruling", args={"source": "uribl"},
             cause_group="staleness")
    _ops_items.set_status(ru["item"], "done")   # 终态不入组
    _mk(source="spamhaus_drop", probe_class="probe", error_signature="http_403",
        action="human_ruling", args={"source": "spamhaus_drop"},
        cause_group="download_failure")
    rg = _mk(source="greensnow", probe_class="probe", error_signature="http_401",
             action="human_ruling", args={"source": "greensnow"},
             cause_group="download_failure")
    _ops_items.snooze_item(rg["item"], "2099-01-01T00:00:00+00:00")
    groups = _ops_items.aggregate_by_source(_ops_items.list_items())
    assert [g["source"] for g in groups] == ["spamhaus_drop", "greensnow"]
    g0 = groups[0]
    assert g0["status"] == "active" and g0["severity"] == "high"
    assert g0["open_count"] == 2
    assert g0["cause_groups"] == ["download_failure", "staleness"]
    assert len(g0["items"]) == 2
    assert groups[1]["status"] == "snoozed"


def test_route_by_source(admin, ops_env):
    _mk(source="spamhaus_drop", probe_class="staleness",
        error_signature="age_gt_2x_refresh", action="refresh_source",
        cause_group="staleness")
    r = admin.get("/api/ops/items/by-source")
    assert r.status_code == 200
    g = r.json()["groups"][0]
    assert g["source"] == "spamhaus_drop"
    assert g["status"] == "active" and g["open_count"] == 1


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
    assert admin.get("/api/ops/items/by-source").json() == {"groups": []}


def test_route_bad_item_file_500(admin, ops_env):
    """坏条目文件 → 500 显式失败,不伪装空(无证据≠清白)。"""
    items = _ops_store.ops_root() / "items"
    items.mkdir(parents=True, exist_ok=True)
    (items / "2026-01-01-item-0000000000.md").write_text("not-frontmatter", "utf-8")
    assert admin.post("/api/ops/items/close-recovered").status_code == 500
    assert admin.get("/api/ops/items/by-source").status_code == 500


# ── ②连续 N 轮健康自动关(round_health_tick)────────────────────────────

def test_round_tick_closes_at_n(ops_env, monkeypatch):
    monkeypatch.setenv("IP_RADAR_OPS_AUTO_CLOSE_STREAK", "2")
    r1 = _mk()
    src = "spamhaus_drop"
    out = _ops_autoclose.round_health_tick({src}, 1000.0)   # 坏键轮:归零,不关
    assert out == []
    assert _ops_items.load_item(r1["item"])["status"] == "active"
    assert _ops_autoclose.round_health_tick(set(), 2000.0) == []   # streak 1
    assert _ops_items.load_item(r1["item"])["status"] == "active"
    closed = _ops_autoclose.round_health_tick(set(), 3000.0)       # streak 2 = N
    assert [c["item"] for c in closed] == [r1["item"]]
    assert _ops_items.load_item(r1["item"])["status"] == "done"
    assert "自动关:连续 2 轮健康" in _precedents(ops_env)


def test_round_tick_streak_resets_on_bad_round(ops_env, monkeypatch):
    monkeypatch.setenv("IP_RADAR_OPS_AUTO_CLOSE_STREAK", "2")
    r1 = _mk()
    src = "spamhaus_drop"
    _ops_autoclose.round_health_tick({src}, 1000.0)
    _ops_autoclose.round_health_tick(set(), 2000.0)          # streak = 1
    _ops_autoclose.round_health_tick({src}, 3000.0)          # 又坏 → 归零
    assert _ops_autoclose.round_health_tick(set(), 4000.0) == []
    assert _ops_items.load_item(r1["item"])["status"] == "active"


def test_round_tick_narrow_scope_and_snoozed(ops_env, monkeypatch):
    """窄口径:digest_ignore 族不在这条路上;never-bad 源不被跟踪;
    snoozed 不碰。"""
    monkeypatch.setenv("IP_RADAR_OPS_AUTO_CLOSE_STREAK", "1")
    rd = _mk(source="uribl", probe_class="digest", error_signature="digest",
             action="digest_ignore",
             summary="# 待审:源 uribl 摘要异常\n\n详见 evidence。\n",
             cause_group="digest_ignore")
    rs = _mk(source="cisa_kev", probe_class="staleness",
             error_signature="age_gt_2x_refresh", action="refresh_source",
             cause_group="staleness")
    _ops_items.snooze_item(rs["item"], "2099-01-01T00:00:00+00:00")
    _ops_autoclose.round_health_tick(set(), 1000.0)
    assert _ops_items.load_item(rd["item"])["status"] == "active"
    assert _ops_items.load_item(rs["item"])["status"] == "snoozed"


def test_round_tick_zero_disables(ops_env, monkeypatch):
    monkeypatch.setenv("IP_RADAR_OPS_AUTO_CLOSE_STREAK", "0")
    r1 = _mk()
    src = "spamhaus_drop"
    _ops_autoclose.round_health_tick({src}, 1000.0)
    for t in (2000.0, 3000.0, 4000.0):
        assert _ops_autoclose.round_health_tick(set(), t) == []
    assert _ops_items.load_item(r1["item"])["status"] == "active"
    assert _precedents(ops_env) == ""
