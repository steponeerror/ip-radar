"""退役线探测器(#2157,父票 #2150;设计 design-admission 第一部分最小切片)。

钉住契约(独立真源 = doc/SOURCE-ADMISSION.md §3.2 的 90 天退役线字面,
不从被测模块导入常量,防套套逻辑):

- alert_state 的 stale 行 active_since 距今 > 90 天 → 产条
  (probe_class=retire_line / error_signature=stale_90d / action=
  disable_source / severity=high / cause_group=staleness),证据带天数;
  89 天(差一天)不产;
- content_state:内容首见距今 > 90 天且同一份字节连续拉到 ≥ 2 次 → 产条
  (error_signature=content_90d);91 天但只拉到 1 次不产(同字节前提);
  89 天不产;
- 表读不出来 = 未知 → 零写、不抛(无证据即无话,读失败不当清白也不当病)。

行为面测试:喂状态 → 有没有条目、证据里有什么;不测内部函数。
"""
import sqlite3
from contextlib import closing
from types import SimpleNamespace

import pytest
import yaml


@pytest.fixture
def ops_env(tmp_path, monkeypatch):
    """ops 树 + alerts.db 落 tmp(test_ops_detectors.ops_env 同型)。"""
    monkeypatch.setenv("IP_RADAR_DATA_DIR", str(tmp_path))
    monkeypatch.setenv("IP_RADAR_ALERTS_DB", str(tmp_path / "alerts.db"))
    return tmp_path


@pytest.fixture
def mod():
    import ipdb._ops_detectors as ops_detectors
    return ops_detectors


def _read_items(ops_env) -> list[dict]:
    d = ops_env / "ops" / "items"
    if not d.is_dir():
        return []
    out = []
    for p in sorted(d.glob("*.md")):
        text = p.read_text(encoding="utf-8")
        assert text.startswith("---\n")
        end = text.find("\n---\n", 4)
        out.append(yaml.safe_load(text[4:end]))
    return out


def _seed_alerts_db(alerts_path):
    """触碰一次读口让 _alerts 建好表,再返回连接路径。"""
    from ipdb import _alerts
    _alerts.content_status("seed", 0.0)   # 首连即建表
    return str(alerts_path)


def _insert_alert_state(alerts_path, source, condition, active_since):
    with closing(sqlite3.connect(str(alerts_path))) as conn, conn:
        conn.execute(
            "INSERT INTO alert_state (source, condition, active_since,"
            " last_notified) VALUES (?, ?, ?, 0)",
            (source, condition, active_since))


def _insert_content_state(alerts_path, source, first_seen, same_fetches):
    with closing(sqlite3.connect(str(alerts_path))) as conn, conn:
        conn.execute(
            "INSERT INTO content_state (source, content_hash, first_seen,"
            " same_fetches, last_seen) VALUES (?, 'h', ?, ?, ?)",
            (source, first_seen, same_fetches, first_seen))


def _src(name):
    return SimpleNamespace(name=name, stale_days=7, _path=None)


DAY = 86400.0
NOW = 1_800_000_000.0


# ══ alert_state 90 天线 ═════════════════════════════════════════════════

def test_stale_91d_creates_item(mod, ops_env):
    p = _seed_alerts_db(ops_env / "alerts.db")
    _insert_alert_state(p, "stale_src", "stale", NOW - 91 * DAY)
    mod.run_retire_line_detector([_src("stale_src")], now=NOW)
    [fm] = _read_items(ops_env)
    assert fm["dedup_key"] == {
        "source": "stale_src", "probe_class": "retire_line",
        "error_signature": "stale_90d"}
    assert fm["action"] == "disable_source"
    assert fm["args"] == {"source": "stale_src"}
    assert fm["severity"] == "high"
    assert fm["cause_group"] == "staleness"
    assert fm["status"] == "active"
    # 证据带天数(stale 行距今天数 > 90)+ 观测时间
    assert fm["evidence"]["stale_active_days"] > 90
    assert "observed_at" in fm["evidence"]


def test_stale_89d_creates_nothing(mod, ops_env):
    p = _seed_alerts_db(ops_env / "alerts.db")
    _insert_alert_state(p, "ok_src", "stale", NOW - 89 * DAY)
    mod.run_retire_line_detector([_src("ok_src")], now=NOW)
    assert _read_items(ops_env) == []


# ══ content_state 90 天线 ═══════════════════════════════════════════════

def test_content_91d_same_fetches_2_creates_item(mod, ops_env):
    p = _seed_alerts_db(ops_env / "alerts.db")
    _insert_content_state(p, "frozen_src", NOW - 91 * DAY, 2)
    mod.run_retire_line_detector([_src("frozen_src")], now=NOW)
    [fm] = _read_items(ops_env)
    assert fm["dedup_key"]["error_signature"] == "content_90d"
    assert fm["action"] == "disable_source"
    assert fm["severity"] == "high"
    assert fm["evidence"]["content_days"] > 90
    assert fm["evidence"]["same_fetches"] == 2


def test_content_91d_single_fetch_creates_nothing(mod, ops_env):
    """首见 91 天但只拉到 1 次 = 没有「同一字节反复拉到」的证据,不产
    (design-1677 frozen 前提 N ≥ 2 同款;变异靶:去掉 ≥2 前提这条要红)。"""
    p = _seed_alerts_db(ops_env / "alerts.db")
    _insert_content_state(p, "once_src", NOW - 91 * DAY, 1)
    mod.run_retire_line_detector([_src("once_src")], now=NOW)
    assert _read_items(ops_env) == []


def test_content_89d_creates_nothing(mod, ops_env):
    p = _seed_alerts_db(ops_env / "alerts.db")
    _insert_content_state(p, "young_src", NOW - 89 * DAY, 5)
    mod.run_retire_line_detector([_src("young_src")], now=NOW)
    assert _read_items(ops_env) == []


def test_both_lines_open_two_items(mod, ops_env):
    """两条线同时过线:各开各的条目(不同 error_signature,不共用键)。"""
    p = _seed_alerts_db(ops_env / "alerts.db")
    _insert_alert_state(p, "both_src", "stale", NOW - 91 * DAY)
    _insert_content_state(p, "both_src", NOW - 91 * DAY, 3)
    mod.run_retire_line_detector([_src("both_src")], now=NOW)
    sigs = {fm["dedup_key"]["error_signature"] for fm in _read_items(ops_env)}
    assert sigs == {"stale_90d", "content_90d"}


def test_idempotent_second_scan_no_double_open(mod, ops_env):
    p = _seed_alerts_db(ops_env / "alerts.db")
    _insert_alert_state(p, "dup_src", "stale", NOW - 91 * DAY)
    mod.run_retire_line_detector([_src("dup_src")], now=NOW)
    mod.run_retire_line_detector([_src("dup_src")], now=NOW)
    assert len(_read_items(ops_env)) == 1


# ══ 读失败 = 未知 ═══════════════════════════════════════════════════════

def test_unreadable_db_skips_quietly(mod, ops_env, monkeypatch):
    """alerts.db 路径指向一个目录 → 连接必败:零写、不抛(未知不是清白)。"""
    monkeypatch.setenv("IP_RADAR_ALERTS_DB", str(ops_env))   # 目录,非文件
    mod.run_retire_line_detector([_src("x_src")], now=NOW)   # 不许抛
    assert _read_items(ops_env) == []


# ══ 接线:scheduler 扫描并排调两个探测器(#2157) ═══════════════════════

def test_on_scan_calls_all_three_detectors(monkeypatch):
    """_ensure_refresh_scheduler 装出的 on_scan 对同一份源列表调
    run_staleness_detector、run_retire_line_detector 与 run_disk_detector
    各一次(改名 r2 评审 P3:三探测器,旧名 both 已过期)。"""
    import startup

    saved_sched = startup._refresh_scheduler
    startup._refresh_scheduler = None
    try:
        # 线程起跑走参数缝(私名 patch 基线只许降,#557),不起真线程。
        startup._ensure_refresh_scheduler(lambda sched, stop_ev: None)
        on_scan = startup._refresh_scheduler._on_scan
    finally:
        startup._refresh_scheduler = saved_sched

    calls = {"staleness": 0, "retire": 0, "disk": 0}
    import ipdb._ops_detectors as ops_detectors

    def _fake_staleness(sources, now=None):
        calls["staleness"] += 1

    def _fake_retire(sources, now=None):
        calls["retire"] += 1

    def _fake_disk():
        calls["disk"] += 1

    monkeypatch.setattr(ops_detectors, "run_staleness_detector", _fake_staleness)
    monkeypatch.setattr(ops_detectors, "run_retire_line_detector", _fake_retire)
    monkeypatch.setattr(ops_detectors, "run_disk_detector", _fake_disk)

    on_scan([_src("x_src")])
    assert calls == {"staleness": 1, "retire": 1, "disk": 1}
