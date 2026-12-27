# backend/tests/ops/test_ops_autoclose.py — #1218 运营告警治理三件(TDD)
"""契约钉(独立真源 = docs/reports/2026-12-16-ops-nag/design-1218.md,
不从被测模块抄):

- ①POST /api/ops/items/close-recovered:恢复证据 = 「该源当前不 stale」
  + 该源无在飞坏键(宁少算);窄口径 = 只关 cause_group ∈
  download_failure / staleness 两族,且 action=digest_ignore 一律不碰
  (所有者 Q7 裁:digest 归档不落判例;二轮修批改按动作——digest_ignore
  是 refuted 的动作字段不是族,线上 refuted 条目 cause_group 恰落这两族);
  只关 active(snoozed = 人裁观察期,红线);逐条判例 agreed 留痕
  (写明未执行条目建议动作);幂等:已终态不再关。
- ③GET /api/ops/items/by-source:按源聚合读面,active 压 snoozed、severity
  取最凶、终态不进组;写面 dedup_key 三元组不动(单测不触 ops-items.mjs)。
- ②连续 N 轮健康自动关:N = IP_RADAR_OPS_AUTO_CLOSE_STREAK,缺省 3,
  0 = 关闭;坏键轮归零、无坏键轮 +1(先坏后好,连续 N 轮才关);窄口径
  只关 download_failure / staleness 两族;判例写明「自动关:连续 N 轮健康」。
- 错误面:坏条目文件 → 500(无证据≠清白);admin 面。
"""
import os
import pytest
import time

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
    """窄口径(真跟踪路径:先坏键入表,再健康轮走到关单面):线上 refuted
    条目真形状 = action=digest_ignore + cause_group=staleness +
    severity=low(二轮修批改),这类条目不在这条路上;普通 staleness 条目
    照关(证明不是关单面坏了);snoozed 不碰。#1486 起:非终态条目的源
    也入表,所以 never_bad_src 会入表并在 N=1 时照常关(旧断言「从未坏过
    的源不建账」只对无条目的源成立,改由
    test_round_tick_terminal_items_not_tracked 钉)。
    删 _ops_autoclose 的 action 过滤或 active 限制,本测试必红。"""
    monkeypatch.setenv("IP_RADAR_OPS_AUTO_CLOSE_STREAK", "1")
    rd = _mk(source="uribl", probe_class="staleness",
             error_signature="age_gt_2x_refresh", action="digest_ignore",
             summary="# 待审:源 uribl 摘要异常\n\n详见 evidence。\n",
             cause_group="staleness", severity="low")
    rs = _mk(source="cisa_kev", probe_class="staleness",
             error_signature="age_gt_2x_refresh", action="refresh_source",
             cause_group="staleness", severity="low")
    rn = _mk(source="blocklist_de", probe_class="download",
             error_signature="http_403", action="human_ruling",
             cause_group="download_failure")
    nb = _mk(source="never_bad_src", probe_class="download",
             error_signature="http_403", action="human_ruling",
             cause_group="download_failure")
    _ops_items.snooze_item(rs["item"], "2099-01-01T00:00:00+00:00")
    _ops_autoclose.round_health_tick({"uribl", "cisa_kev", "blocklist_de"},
                                     1000.0)                          # 入表
    _ops_autoclose.round_health_tick(set(), 2000.0)   # 健康轮,streak=1=N
    assert _ops_items.load_item(rd["item"])["status"] == "active"
    assert _ops_items.load_item(rs["item"])["status"] == "snoozed"
    assert _ops_items.load_item(rn["item"])["status"] == "done"
    assert _ops_items.load_item(nb["item"])["status"] == "done"  # #1486 起照常跟踪+关
    with _alerts._connect() as conn:
        tracked = {r[0] for r in conn.execute(
            "SELECT source FROM ops_health_streak")}
    assert "never_bad_src" in tracked   # #1486:非终态条目的源入表


# ── ② #1486:计数表建立之前就开着的条目(非终态条目源入表跟踪)─────────

def test_round_tick_tracks_legacy_item_without_bad_history(ops_env):
    """旧条目:条目先于计数表存在(表为空),源此后一直健康 → 连续 3 轮
    (N 缺省 3)后自动关,判例「自动关:连续 3 轮健康」。去掉
    round_health_tick 传 also_track 的改动,本测试必红。"""
    r1 = _mk()
    with _alerts._connect() as conn:
        assert conn.execute(
            "SELECT COUNT(*) FROM ops_health_streak").fetchone()[0] == 0
    for t in (1000.0, 2000.0):
        assert _ops_autoclose.round_health_tick(set(), t) == []
        assert _ops_items.load_item(r1["item"])["status"] == "active"
    closed = _ops_autoclose.round_health_tick(set(), 3000.0)
    assert [c["item"] for c in closed] == [r1["item"]]
    assert _ops_items.load_item(r1["item"])["status"] == "done"
    assert "自动关:连续 3 轮健康" in _precedents(ops_env)


def test_round_tick_counts_during_watch_then_closes_after_wake(ops_env):
    """观察期照常计数:条目 snoozed 且 wake_at 在未来,3 轮健康 → 条目仍
    snoozed(没被关),表里 streak = 3;到期后的下一轮(wake_at 改到过去,
    list_items 惰性唤醒呈现 active)→ 关。把关单循环改成也关 snoozed,
    本测试必红。"""
    r1 = _mk()
    _ops_items.snooze_item(r1["item"], "2099-01-01T00:00:00+00:00")
    for t in (1000.0, 2000.0):
        _ops_autoclose.round_health_tick(set(), t)
    assert _ops_items.load_item(r1["item"])["status"] == "snoozed"
    _ops_autoclose.round_health_tick(set(), 3000.0)
    with _alerts._connect() as conn:
        row = conn.execute(
            "SELECT streak FROM ops_health_streak WHERE source = ?",
            ("spamhaus_drop",)).fetchone()
    assert row is not None and row[0] == 3
    assert _ops_items.load_item(r1["item"])["status"] == "snoozed"  # 观察期不动
    _ops_items.snooze_item(r1["item"], "1970-01-01T00:00:00+00:00")  # 到期
    closed = _ops_autoclose.round_health_tick(set(), 4000.0)
    assert [c["item"] for c in closed] == [r1["item"]]
    assert _ops_items.load_item(r1["item"])["status"] == "done"


def test_round_tick_watch_reset_then_full_streak_after_wake(ops_env):
    """观察期内复发归零:snoozed 条目 1 轮健康后一轮含坏键 → streak 归 0;
    到期后 streak 1 < N 不关,再满 3 轮健康才关。"""
    r1 = _mk()
    _ops_items.snooze_item(r1["item"], "2099-01-01T00:00:00+00:00")
    _ops_autoclose.round_health_tick(set(), 1000.0)               # streak 1
    _ops_autoclose.round_health_tick(
        {"spamhaus_drop"}, 2000.0)                                # 复发 → 归 0
    _ops_items.snooze_item(r1["item"], "1970-01-01T00:00:00+00:00")  # 到期
    assert _ops_autoclose.round_health_tick(set(), 3000.0) == []  # streak 1
    # 惰性唤醒在 list_items 呈现面(load_item 读文件仍是 snoozed)
    assert [it["status"] for it in _ops_items.list_items()
            if it["id"] == r1["item"]] == ["active"]
    _ops_autoclose.round_health_tick(set(), 4000.0)               # streak 2
    closed = _ops_autoclose.round_health_tick(set(), 5000.0)      # streak 3 = N
    assert [c["item"] for c in closed] == [r1["item"]]


def test_round_tick_terminal_items_not_tracked(ops_env):
    """只有终态(done / dismissed)条目的源,表为空时不被拉进表
    (#1486 跟踪范围 = 非终态;终态不该因旧条目复活计数)。"""
    r1 = _mk()
    _ops_items.set_status(r1["item"], "done")
    r2 = _mk(source="greensnow")
    _ops_items.set_status(r2["item"], "dismissed")
    _ops_autoclose.round_health_tick(set(), 1000.0)
    with _alerts._connect() as conn:
        tracked = {r[0] for r in conn.execute(
            "SELECT source FROM ops_health_streak")}
    assert tracked == set()


def test_round_tick_zero_disables(ops_env, monkeypatch):
    monkeypatch.setenv("IP_RADAR_OPS_AUTO_CLOSE_STREAK", "0")
    r1 = _mk()
    src = "spamhaus_drop"
    _ops_autoclose.round_health_tick({src}, 1000.0)
    for t in (2000.0, 3000.0, 4000.0):
        assert _ops_autoclose.round_health_tick(set(), t) == []
    assert _ops_items.load_item(r1["item"])["status"] == "active"
    assert _precedents(ops_env) == ""


# ── 评审修批 P1-1:stale_free_sources 真测试(删函数体必红)──

class _FakeRegistry:
    def __init__(self, sources):
        self._sources = sources

    def enabled_sources(self):
        return self._sources


def _fake_source(tmp_path, name, *, age_h, stale_days=7, refresh_exempt=False,
                 missing=False, refresh_period_h=None):
    """最小真实属性面:_path(真临时文件,缺失面=指向不存在路径)、
    stale_days、refresh_exempt、refresh_period_h(可选声明,#1169 源面)
    ——均 _read_mtime / staleness 判定实读。"""
    import types
    from pathlib import Path
    p = tmp_path / f"{name}.dat"
    if not missing:
        p.write_bytes(b"x")
        mtime = (time.time() if age_h is None else time.time() - age_h * 3600)
        os.utime(p, (mtime, mtime))
    return types.SimpleNamespace(
        name=name, _path=Path(p), stale_days=stale_days,
        refresh_exempt=refresh_exempt, refresh_period_h=refresh_period_h)


def test_stale_free_sources_real(ops_env):
    """真跑判定路径:mtime 新鲜 → 进;过老 / 数据文件缺席 / refresh_exempt
    → 不进(宁少算)。把函数体改成 return set(sources) 本测试必红。"""
    now = time.time()
    reg = _FakeRegistry([
        _fake_source(ops_env, "fresh_src", age_h=1.0),
        _fake_source(ops_env, "old_src", age_h=15 * 24.0, stale_days=7),
        _fake_source(ops_env, "gone_src", age_h=1.0, missing=True),
        _fake_source(ops_env, "exempt_src", age_h=1.0, refresh_exempt=True),
    ])
    got = _ops_autoclose.stale_free_sources(
        {"fresh_src", "old_src", "gone_src", "exempt_src", "unknown_src"},
        now=now, registry=reg)
    assert got == {"fresh_src"}
    # old_src = 15 天旧 > #1703 回修后的线 max(7×24, 0, 2×168) = 336h
    # (#1703 回修后三参同口径,2×stale_days 档位周期参与;8 天旧已在新线内,
    # 与 Lark 告警线一致)


def test_stale_free_sources_observed_interval_tightens(ops_env):
    """observed_interval_h 有账面时阈值 = max(stale_days*24, observed*4):
    账面 30 天间隔的源,mtime 8 天旧也算 stale-free(不复制公式,单源点)。"""
    now = time.time()
    reg = _FakeRegistry([_fake_source(ops_env, "steady_src", age_h=8 * 24.0)])
    # 造 5 条间隔 10 天的更新账,全部落在 90 天窗口内
    # (_alerts.observed_interval_h:事件 <5 → None;间隔中位数 240h,
    # 阈值 = max(stale_days*24=168h, 240*4=960h) → 8 天旧算新鲜)
    for i in range(5):
        _alerts.record_event("steady_src", now - (80 - i * 10) * 86400)
    assert _ops_autoclose.stale_free_sources(
        {"steady_src"}, now=now, registry=reg) == {"steady_src"}


def test_stale_free_sources_declared_period_matches_lark_line(ops_env):
    """#1703 回修(facts-1747):声明 refresh_period_h 的源,自动关闭线与
    Lark 告警线同口径——stall_threshold_h 传三参(声明周期进封顶)。
    az0_vpn_ip 一类「声明 24h 实测 10 天」的源,Lark 线封在 72h:文件
    8 天旧 → 自动关闭不视为健康(否则「Lark 正在报停更、工单却被自动
    关掉」)。修前只传两参、线 = max(168, 960) = 960h,本测试必红。"""
    now = time.time()
    reg = _FakeRegistry([
        _fake_source(ops_env, "declared_src", age_h=8 * 24.0,
                     refresh_period_h=24)])
    # 5 条间隔 10 天的更新账 → 实测中位数 240h
    for i in range(5):
        _alerts.record_event("declared_src", now - (80 - i * 10) * 86400)
    # Lark 线 = max(168, min(240×4, 3×24), 48) = 72h < 文件年龄 192h
    assert _ops_autoclose.stale_free_sources(
        {"declared_src"}, now=now, registry=reg) == set()


def test_stale_free_sources_undeclared_period_matches_lark_line(ops_env):
    """#1747:没声明 refresh_period_h 的源,第三参必须是 None(Lark 同款
    getattr 口径)。#1745 回修误传 _period_of(stale_days, None)/3600
    = stale_days×24,凭空多出 2×周期项:caida_asorg 一类「未声明周期、
    实测为空」的源自动关闭线被放宽一倍(45 天 → 90 天),Lark 正在报
    停更、工单却被自动关掉。修前:线 = max(1080, 0, 2160) = 2160h,
    60 天旧的文件判健康,本测试必红;修后线 = 1080h,判不健康。"""
    now = time.time()
    reg = _FakeRegistry([
        _fake_source(ops_env, "undeclared_src", age_h=60 * 24.0,
                     stale_days=45)])
    # 无更新账 → observed=None;Lark 线 = max(45×24, 0, 0) = 1080h
    # < 文件年龄 1440h → 与 Lark 同判:不健康
    assert _ops_autoclose.stale_free_sources(
        {"undeclared_src"}, now=now, registry=reg) == set()


# ── 评审修批 裁决①:一键关限定族,digest_ignore 一律不碰 ──

def test_close_recovered_narrow_scope_digest(ops_env):
    """refuted 条目(线上真形状:action=digest_ignore +
    cause_group=staleness + severity=low,二轮修批改)即使源已恢复也不被
    一键关(Q7 裁:digest 归档不落判例);同轮普通 staleness 条目照常关——
    证明不是恢复面坏了。删 action 过滤必红。"""
    rd = _mk(source="uribl", probe_class="staleness",
             error_signature="age_gt_2x_refresh", action="digest_ignore",
             summary="# 待审:源 uribl 摘要异常\n\n详见 evidence。\n",
             cause_group="staleness", severity="low")
    rs = _mk(source="cisa_kev", probe_class="staleness",
             error_signature="age_gt_2x_refresh", action="refresh_source",
             cause_group="staleness", severity="low")
    r = _ops_autoclose.close_recovered(health=_all_healthy)
    assert sorted(c["item"] for c in r["closed"]) == [rs["item"]]
    assert _ops_items.load_item(rd["item"])["status"] == "active"


# ── #2054 卡7 U2:性质测试(自动关闭结论 ≡ 告警的过期条件)──────────────

import sqlite3
from contextlib import closing

T0 = 1_700_000_000.0
H = 3600.0


def _fake_source_at(tmp_path, name, *, mtime, stale_days=7,
                    refresh_period_h=None):
    """_fake_source 同形,修改时间直接给(mtime=None = 不造文件)。"""
    import types
    from pathlib import Path
    p = tmp_path / f"{name}.dat"
    if mtime is not None:
        p.write_bytes(b"x")
        os.utime(p, (mtime, mtime))
    return types.SimpleNamespace(
        name=name, _path=Path(p), stale_days=stale_days,
        refresh_exempt=False, refresh_period_h=refresh_period_h)


def _alert_conditions(db_path, snap, now):
    """独立一侧:不调 _freshness,手铺快照走 _alerts.evaluate,直读
    alert_state 拿该源的条件集合(键照 RefreshScheduler.scan 铺快照)。"""
    with closing(_alerts._connect()) as conn, conn:
        conn.execute("DELETE FROM alert_state")
    _alerts.evaluate([snap], now)
    with closing(sqlite3.connect(str(db_path))) as conn:
        return {r[0] for r in conn.execute(
            "SELECT condition FROM alert_state WHERE source = ?",
            (snap["name"],))}


def _snap_at(name, stale_days, age_h, refresh_period_h):
    return {"name": name, "stale_days": stale_days,
            "content_age_h": age_h, "fail_count": 0, "fail_kind": "",
            "fail_kind_count": 0, "fail_error": "",
            "refresh_period_h": refresh_period_h,
            "content_unchanged_h": None, "content_same_fetches": 0,
            "content_stall_days": None, "reader_error": False}


# (组, stale_days, 声明周期, 实测节奏种子(小时,None=不记), 告警线, 文件年龄小时)
_GROUP_BASE = [
    ("a", 7, None, None, 168.0),      # 线 = stale_days × 24
    ("b", 45, None, None, 1080.0),    # #1747 放宽过的那一类(未声明周期)
    ("c", 7, None, 240.0, 960.0),     # 实测项:线 = 4 × 实测
    ("d", 1, 24, 240.0, 72.0),        # 封顶 3 倍声明周期
    ("e", 1, None, None, 24.0),       # 日更源:线是 24 小时
]
# 时刻(每组五个):线前 1 秒、恰等于线、线后 1 秒、线的一半、线的两倍。
_GROUP_CASES = [
    (key, stale_days, period_h, seed_gap_h, line, age_h)
    for key, stale_days, period_h, seed_gap_h, line in _GROUP_BASE
    for age_h in (line - 1 / H, line, line + 1 / H, line / 2, line * 2)
]


@pytest.mark.parametrize(
    "key,stale_days,period_h,seed_gap_h,line,age_h", _GROUP_CASES)
def test_stale_free_matches_alert_line(ops_env, tmp_path, monkeypatch, key,
                                       stale_days, period_h, seed_gap_h,
                                       line, age_h):
    """自动关闭说一个源健康,当且仅当告警说它不过期(两边期望线都是
    本表写死的数字,和被测的两边实现无关)。want = 年龄 <= 告警线。"""
    db = tmp_path / "alerts.db"
    monkeypatch.setenv("IP_RADAR_ALERTS_DB", str(db))
    name = f"probe_{key}"
    if seed_gap_h is not None and _alerts.observed_interval_h(
            name, T0, min_interval_s=stale_days * 86400 / 4) is None:
        for k in range(5, -1, -1):
            _alerts.record_event(name, at=T0 - k * seed_gap_h * H)
    want = age_h <= line
    src = _fake_source_at(tmp_path, name, mtime=T0 - age_h * H,
                          stale_days=stale_days, refresh_period_h=period_h)
    got = name in _ops_autoclose.stale_free_sources(
        {name}, now=T0, registry=_FakeRegistry([src]))
    assert got == want, f"组 {key} 年龄 {age_h}h(线 {line}h)"
    conds = _alert_conditions(db, _snap_at(name, stale_days, age_h,
                                           period_h), T0)
    assert got == ("stale" not in conds), \
        f"组 {key} 年龄 {age_h}h:自动关闭={got},告警条件={conds}"


def test_stale_free_missing_file_matches_alert(ops_env, tmp_path, monkeypatch):
    """没有数据文件的源:自动关闭不入集合,告警含 stale(两个时刻)。"""
    db = tmp_path / "alerts.db"
    monkeypatch.setenv("IP_RADAR_ALERTS_DB", str(db))
    src = _fake_source_at(tmp_path, "probe_gone", mtime=None)
    reg = _FakeRegistry([src])
    for now in (T0, T0 + 400 * 24 * H):
        assert _ops_autoclose.stale_free_sources(
            {"probe_gone"}, now=now, registry=reg) == set()
        conds = _alert_conditions(
            db, _snap_at("probe_gone", 7, None, None), now)
        assert "stale" in conds
