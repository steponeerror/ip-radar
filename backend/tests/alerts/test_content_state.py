# backend/tests/alerts/test_content_state.py — #1677 内容停更检测(方案甲)
"""content_state 表(design-1677 §2/§3):observe_update 同事务更新、
一次性回填、判定线 content_stall_threshold_h、frozen 状态机、
#1703 实测项封顶、迁移幂等。循 test_content_hash.py 的 tmp db + 直读
sqlite 断言惯例;状态机部分循 test_evaluate.py 的快照直调写法。
"""
import os
import sqlite3
import time
from contextlib import closing

import pytest


@pytest.fixture()
def alerts_db(tmp_path, monkeypatch):
    """逐用例独立 db 文件(循 test_storage.py 同名 fixture)。"""
    p = tmp_path / "alerts.db"
    monkeypatch.setenv("IP_RADAR_ALERTS_DB", str(p))
    return p


def _columns(db, table):
    with closing(sqlite3.connect(str(db))) as conn:
        return {row[1] for row in conn.execute(f"PRAGMA table_info({table})")}


def _state_rows(db):
    with closing(sqlite3.connect(str(db))) as conn:
        return conn.execute(
            "SELECT source, content_hash, first_seen, same_fetches,"
            " last_seen, size_bytes FROM content_state"
            " ORDER BY source").fetchall()


def _observe(source, mtime, hash_val, size=None):
    """直调存储原语:同哈希拉取序列的最小驱动(不经调度器)。"""
    from ipdb import _alerts
    _alerts.observe_update(
        source, mtime, record_count=None,
        content_hash_of=lambda: hash_val,
        size_of=(lambda: size) if size is not None else None)


# ── observe_update 同事务更新 content_state ──

def test_same_hash_run_increments_fetches_first_seen_stable(alerts_db):
    """同一份字节反复重拉(mtime 推进,模拟上游 200 回同字节、本地照常
    重写——本票要抓的场景):事件条数递增;首见不变、次数递增。"""
    t0 = 1_000_000.0
    _observe("s", t0, "h1")
    _observe("s", t0 + 3600, "h1")
    _observe("s", t0 + 7200, "h1")
    with closing(sqlite3.connect(str(alerts_db))) as conn:
        n = conn.execute(
            "SELECT COUNT(*) FROM update_events WHERE source='s'").fetchone()[0]
    assert n == 3
    rows = _state_rows(alerts_db)
    assert rows == [("s", "h1", t0, 3, t0 + 7200, None)]


def test_hash_change_resets_run(alerts_db):
    t0 = 1_000_000.0
    _observe("s", t0, "h1")
    _observe("s", t0 + 3600, "h1")
    _observe("s", t0 + 7200, "h2")   # 新内容:首见重置、次数归 1
    assert _state_rows(alerts_db) == [("s", "h2", t0 + 7200, 1, t0 + 7200, None)]


def test_unreadable_fingerprint_clears_state(alerts_db):
    """指纹读不到(None)不算「相同」:状态行清空,下次拿到指纹重新起算
    (design-1677 §2)。"""
    t0 = 1_000_000.0
    _observe("s", t0, "h1")
    _observe("s", t0 + 3600, "h1")
    _observe("s", t0 + 7200, None)
    assert _state_rows(alerts_db) == []
    _observe("s", t0 + 10800, "h1")
    assert _state_rows(alerts_db) == [("s", "h1", t0 + 10800, 1, t0 + 10800, None)]


def test_no_new_event_leaves_state_untouched(alerts_db):
    """mtime 不前进(= 水位)不落事件,content_state 原样不动。"""
    t0 = 1_000_000.0
    _observe("s", t0, "h1")
    _observe("s", t0, "h1")   # 回退/相等:什么都不做
    assert _state_rows(alerts_db) == [("s", "h1", t0, 1, t0, None)]


def test_size_bytes_recorded(alerts_db):
    _observe("s", 1_000_000.0, "h1", size=1234)
    _observe("s", 1_000_360.0, "h1", size=1234)
    rows = _state_rows(alerts_db)
    assert rows[0][5] == 1234
    with closing(sqlite3.connect(str(alerts_db))) as conn:
        (sz,) = conn.execute(
            "SELECT size_bytes FROM update_events WHERE source='s'").fetchone()
    assert sz == 1234


# ── 迁移与一次性回填 ──

_OLD_SCHEMA = """
CREATE TABLE IF NOT EXISTS update_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  source TEXT NOT NULL, at REAL NOT NULL, record_count INTEGER,
  content_hash TEXT);
CREATE INDEX IF NOT EXISTS ix_update_events_source_at ON update_events(source, at);
CREATE TABLE IF NOT EXISTS source_watermark (
  source TEXT PRIMARY KEY, mtime REAL NOT NULL);
"""


def test_legacy_db_grows_size_bytes_and_content_state(tmp_path, monkeypatch):
    """存量库(#467 后、#1677 前):首次连接长出 size_bytes 列与
    content_state 表,并按事件尾巴回填;旧行原样。"""
    db = tmp_path / "alerts.db"
    with closing(sqlite3.connect(str(db))) as conn:
        conn.executescript(_OLD_SCHEMA)
        # 尾巴 = 同哈希 3 条(首见 100.0);前面隔一条不同哈希,不参与
        conn.executemany(
            "INSERT INTO update_events (source, at, content_hash)"
            " VALUES (?, ?, ?)",
            [("legacy", 10.0, "h0"), ("legacy", 100.0, "h1"),
             ("legacy", 200.0, "h1"), ("legacy", 300.0, "h1"),
             ("nulltail", 50.0, None)])
        conn.commit()
    monkeypatch.setenv("IP_RADAR_ALERTS_DB", str(db))
    from ipdb import _alerts
    _alerts.record_event("x", at=400.0)   # 触发建库迁移 + 回填
    assert "size_bytes" in _columns(db, "update_events")
    with closing(sqlite3.connect(str(db))) as conn:
        assert conn.execute(
            "SELECT name FROM sqlite_master WHERE name='content_state'").fetchone()
    rows = _state_rows(db)
    assert rows == [("legacy", "h1", 100.0, 3, 300.0, None)]


def test_backfill_idempotent_and_never_overwrites_live_state(tmp_path,
                                                             monkeypatch):
    """重跑无副作用(只给没有行的源补);observe_update 落过状态的源
    不被回填盖掉。"""
    db = tmp_path / "alerts.db"
    monkeypatch.setenv("IP_RADAR_ALERTS_DB", str(db))
    from ipdb import _alerts
    _observe("live", 100.0, "h1")
    _observe("live", 200.0, "h1")          # live:次数 2
    with closing(sqlite3.connect(str(db))) as conn:
        conn.execute("INSERT INTO update_events (source, at, content_hash)"
                     " VALUES ('late', 50.0, 'h9')")
        conn.commit()
    _alerts.record_event("x", at=300.0)    # 首次建库 → 回填(late 补行)
    # 第二个「回填」轮:直接调回填原语(工厂的每库一次守卫挡住同进程
    # 重跑,幂等性由「只补没有行的源」保证,这里直调验证)。
    with closing(sqlite3.connect(str(db))) as conn:
        conn.execute("DELETE FROM content_state WHERE source='late'")
        conn.commit()
        conn = _alerts._connect()
        with conn:
            _alerts._backfill_content_state(conn)
        rows = dict((r[0], r) for r in _state_rows(db))
    assert rows["live"][3] == 2            # 有行的不动
    assert rows["late"][1] == "h9"         # 缺行的重补


# ── 判定线(design-1677 §3 表)──

@pytest.mark.parametrize("stale_days,period_h,expect_h", [
    (1, None, 72.0),     # 一天两刷:12h 周期 → max(36, 72) = 72
    (7, 24, 72.0),       # 声明 24h(#1639 七源):max(72, 72)
    (2, None, 144.0),    # 2 天档
    (3, None, 216.0),    # 3 天档
    (4, None, 288.0),    # myip_ms
    (7, None, 504.0),    # 7 天档(protonvpn/cdn_edges/root_servers)
    (14, None, 1008.0),  # 14 天档(iptoasn)
])
def test_default_threshold_tiers(alerts_db, stale_days, period_h, expect_h):
    from ipdb import _alerts
    assert _alerts.content_stall_threshold_h(
        stale_days, period_h, None) == expect_h


def test_declared_window_wins_even_when_tighter(alerts_db):
    """声明容忍窗口直接用声明值(允许收紧;design-1677 §3)。"""
    from ipdb import _alerts
    assert _alerts.content_stall_threshold_h(7, None, 60) == 60 * 24
    assert _alerts.content_stall_threshold_h(14, None, 21) == 21 * 24
    assert _alerts.content_stall_threshold_h(7, None, 36500) == 36500 * 24


# ── frozen 状态机(design-1677 §4;循 test_evaluate.py 直调写法)──

def _snap(name, unchanged_h=None, fetches=0, stale_days=7,
          declared=None, period_h=None):
    s = {"name": name, "stale_days": stale_days, "content_age_h": 1.0,
         "content_unchanged_h": unchanged_h,
         "content_same_fetches": fetches}
    if declared is not None:
        s["content_stall_days"] = declared
    if period_h is not None:
        s["refresh_period_h"] = period_h
    return s


def test_frozen_fires_past_line_with_two_fetches(alerts_db):
    from ipdb import _alerts
    msg = _alerts.evaluate(
        [_snap("myip_ms", unchanged_h=21.1 * 24, fetches=7, stale_days=4)],
        now=time.time())
    assert msg is not None
    assert "上游冻结" in msg["body"] and "myip_ms" in msg["body"]
    assert "7 次" in msg["body"] and "21.1d" in msg["body"]


def test_frozen_never_fires_with_single_fetch(alerts_db):
    """前提 N ≥ 2:内容刚换新的源(次数 1)永不点名(design-1677 §3)。"""
    from ipdb import _alerts
    assert _alerts.evaluate(
        [_snap("s", unchanged_h=10_000.0, fetches=1)], now=time.time()) is None


def test_frozen_silent_below_line(alerts_db):
    from ipdb import _alerts
    now = time.time()
    # 7 天档缺省线 504h;13h 未变 → 不触发(stale 也不触发:age 1h < 168h)
    assert _alerts.evaluate(
        [_snap("s", unchanged_h=13.0, fetches=2)], now=now) is None


def test_frozen_declared_window_blocks(alerts_db):
    """root_servers 声明永不:22 天未变也不触发。"""
    from ipdb import _alerts
    assert _alerts.evaluate(
        [_snap("root_servers", unchanged_h=22 * 24.0, fetches=5,
               declared=36500)], now=time.time()) is None


def test_frozen_recovers_when_content_changes(alerts_db):
    from ipdb import _alerts
    now = time.time()
    assert _alerts.evaluate(
        [_snap("s", unchanged_h=600.0, fetches=5)], now=now) is not None
    with closing(sqlite3.connect(str(alerts_db))) as conn:
        conn.execute("UPDATE content_state SET first_seen = ? WHERE source='s'",
                     (now - 5 * 3600,))   # 内容换了:未变时长骤降
        conn.commit()
    msg = _alerts.evaluate([_snap("s", unchanged_h=5.0, fetches=1)], now=now + 1)
    assert msg is not None and "已恢复" in msg["title"]
    with closing(sqlite3.connect(str(alerts_db))) as conn:
        assert conn.execute(
            "SELECT COUNT(*) FROM alert_state WHERE condition='frozen'"
        ).fetchone()[0] == 0


def test_frozen_absent_snapshot_keys_position_equivalent(alerts_db):
    """旧快照(无 #1677 三键)位等价:恒不触发 frozen。"""
    from ipdb import _alerts
    assert _alerts.evaluate(
        [{"name": "s", "stale_days": 7, "content_age_h": 1.0}],
        now=time.time()) is None


# ── #1703:声明源的实测项封顶(facts-1703 选项②)──

def test_stall_threshold_declared_source_caps_observed_term():
    from ipdb import _alerts
    # firehol(#1614)12h→24h 后:实测中位 24h → 实测×4 = 96h,封到 3×24 = 72h
    assert _alerts.stall_threshold_h(7, 24.0, 24) == 7 * 24   # stale_days 主导
    assert _alerts.stall_threshold_h(1, 24.0, 24) == max(24, 72.0, 48.0)
    # 实测项低于封顶时不变
    assert _alerts.stall_threshold_h(1, 10.0, 24) == max(24, 40.0, 48.0)


def test_stall_threshold_undeclared_source_unchanged():
    """未声明 refresh_period_h 的源位等价(实测×4 不封)。"""
    from ipdb import _alerts
    assert _alerts.stall_threshold_h(1, 100.0, None) == 400.0
    assert _alerts.stall_threshold_h(7, None, None) == 7 * 24


# ── 状态面三键(registry source_info)──

def test_health_fields_content_keys(tmp_path, alerts_db, monkeypatch):
    """source_info health 并三键;读不到 = None / 0 / False,不 500。"""
    from ipdb._sources._base import IpListSource
    import ipdb._registry as reg

    class ListSrc(IpListSource):
        name = "ipinfo_lite"
        url = "https://example.com/x.txt"
        filename = "x.txt"
        fields = ("country_code",)
        reliability = 0.8
        authoritative_for = ["country_code"]

    src = ListSrc(data_dir=tmp_path)
    reg.install_sources([src])
    reg.set_disabled(set())
    f = tmp_path / "x.txt"
    f.write_text("1.2.3.4\n")

    h = reg.list_sources()[0]["health"]
    assert h["content_unchanged_h"] is None    # 无状态行 → None
    assert h["content_same_fetches"] == 0
    assert h["content_stalled"] is False

    _observe("ipinfo_lite", time.time() - 700 * 3600, "h1")
    _observe("ipinfo_lite", time.time() - 600 * 3600, "h1")
    h = reg.list_sources()[0]["health"]
    # 7 天档缺省线 504h;≈700h 未变(首见 = 第一次拉到) + 2 次 → 过线
    assert h["content_unchanged_h"] == pytest.approx(700.0, abs=1.0)
    assert h["content_same_fetches"] == 2
    assert h["content_stalled"] is True


# ── 回放对拍(工单门「同数据重跑比对」;镜像缺席跳过)──

_MIRROR = os.path.join(os.path.dirname(__file__), "..", "..", "..",
                       "..", ".eval-prod-data", "alerts.db")


@pytest.mark.skipif(not os.path.exists(_MIRROR), reason="生产镜像不在本机")
def test_replay_mirror_events_reproduces_ledger_and_backfill(tmp_path,
                                                             monkeypatch):
    """把镜像 update_events 的 (source, at, record_count, content_hash)
    逐条经 record_event 回放进新库:事件账与水位逐行一致(改记录不改变
    现有输出,工单门);content_state 首见/次数等于独立尾巴计算
    (内容无关)与水位逐行一致(改记录不改变
    现有输出,工单门);content_state 首见/次数等于独立尾巴计算
    (tier_summary3 算法:尾部连续同非空哈希,verify-1677 口径)。"""
    from ipdb import _alerts
    mirror = sqlite3.connect(f"file:{_MIRROR}?mode=ro", uri=True)
    events = mirror.execute(
        "SELECT source, at, record_count, content_hash FROM update_events"
        " ORDER BY at, id").fetchall()
    mirror.close()
    db = tmp_path / "alerts.db"
    monkeypatch.setenv("IP_RADAR_ALERTS_DB", str(db))
    for src, at, rc, h in events:
        _alerts.record_event(src, at, record_count=rc, content_hash=h)
    with closing(sqlite3.connect(str(db))) as conn:
        replay = conn.execute(
            "SELECT source, at, record_count, content_hash FROM update_events"
            " ORDER BY at, id").fetchall()
        wm = dict(conn.execute(
            "SELECT source, mtime FROM source_watermark"))
    assert replay == events
    mirror2 = sqlite3.connect(f"file:{_MIRROR}?mode=ro", uri=True)
    wm_mirror = dict(mirror2.execute(
        "SELECT source, mtime FROM source_watermark"))
    mirror2.close()
    assert wm == wm_mirror
    # 回填对拍:record_event 不写 content_state;先清空再按工厂同款
    # 逻辑(清守卫 + 直调回填)从事件尾巴补,等价于上线时的一次性回填。
    with closing(sqlite3.connect(str(db))) as conn:
        conn.execute("DELETE FROM content_state")
        conn.commit()
    _alerts._backfilled_dbs.clear()
    conn = _alerts._connect()
    with conn:
        _alerts._backfill_content_state(conn)
    # 独立尾巴计算逐源对拍(只比镜像里带哈希的源)
    mirror3 = sqlite3.connect(f"file:{_MIRROR}?mode=ro", uri=True)
    rows = mirror3.execute(
        "SELECT source, at, content_hash FROM update_events"
        " ORDER BY source, at DESC, id DESC").fetchall()
    mirror3.close()
    expect = {}
    for src, at, h in rows:
        if src not in expect:
            if h is None:
                expect[src] = None
                continue
            expect[src] = (h, at, 1)
        elif expect[src] is not None and expect[src][0] == h:
            hh, fs, n = expect[src]
            expect[src] = (hh, at, n + 1)
    with closing(sqlite3.connect(str(db))) as conn:
        got = {r[0]: (r[1], r[2], r[3]) for r in conn.execute(
            "SELECT source, content_hash, first_seen, same_fetches"
            " FROM content_state")}
    for src, exp in expect.items():
        if exp is None:
            assert src not in got, src
        else:
            assert got[src] == exp, src
