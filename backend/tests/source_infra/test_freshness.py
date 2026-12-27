"""#465 卡16:_freshness 单源点的判别测试(伞票 #451)。

只加有判别力的:算法被改坏时必须转红——
① freshness 三分支(文件齐 / 缺一个 / 全缺);② feed_health 每家停更线
不同(同一家 14 天 vs 7 天,同一时刻一个过期一个没过期);③ 目录型源
覆写 _data_files 后 health() 看子文件不看目录(目录比文件旧)。
"""
import os
import time
import types

import pytest

from ipdb import _alerts
from ipdb._sources import _freshness


def test_freshness_all_files_present_takes_newest(tmp_path):
    a, b = tmp_path / "a.txt", tmp_path / "b.txt"
    a.write_text("x")
    b.write_text("x")
    now = time.time()
    t_old, t_fresh = now - 100, now - 10
    os.utime(a, (t_old, t_old))
    os.utime(b, (t_fresh, t_fresh))
    last_updated, is_stale = _freshness.freshness(
        [a, b], stale_days=1, now=now)
    assert last_updated == time.strftime(
        "%Y-%m-%dT%H:%M:%SZ", time.gmtime(t_fresh))
    assert is_stale is False


def test_freshness_one_file_missing_uses_remaining(tmp_path):
    a = tmp_path / "a.txt"
    a.write_text("x")
    now = time.time()
    t_old = now - 2 * 86400                # 超 stale_days=1 → stale
    os.utime(a, (t_old, t_old))
    last_updated, is_stale = _freshness.freshness(
        [a, tmp_path / "ghost.txt"], stale_days=1, now=now)
    assert last_updated == time.strftime(
        "%Y-%m-%dT%H:%M:%SZ", time.gmtime(t_old))
    assert is_stale is True


def test_freshness_all_files_missing(tmp_path):
    last_updated, is_stale = _freshness.freshness(
        [tmp_path / "ghost.txt"], stale_days=1, now=1_700_000_000.0)
    assert last_updated is None
    assert is_stale is True


def test_feed_health_per_feed_stale_lines(tmp_path):
    """每家停更线不同:同一时刻、同一 mtime,14 天线未过期、7 天线过期
    (cloud_ranges _FEEDS 表形状:阈值逐家查表,health 不硬编码)。"""
    now = time.time()
    azure, aws = tmp_path / "azure.txt", tmp_path / "aws.txt"
    t_age = now - 10 * 86400               # 两家都是 10 天前
    for p in (azure, aws):
        p.write_text("x")
        os.utime(p, (t_age, t_age))
    feeds = _freshness.feed_health(
        [("Azure", azure, 14), ("AWS", aws, 7)], now=now)
    by_name = {f.name: f for f in feeds}
    assert by_name["Azure"].is_stale is False      # 10 天 < 14 天线
    assert by_name["AWS"].is_stale is True         # 10 天 > 7 天线
    assert (by_name["Azure"].last_updated
            == by_name["AWS"].last_updated)


def test_feed_health_missing_file(tmp_path):
    feeds = _freshness.feed_health(
        [("Ghost", tmp_path / "ghost.txt", 7)], now=1_700_000_000.0)
    assert feeds[0].last_updated is None
    assert feeds[0].is_stale is True


def test_dir_source_health_reads_child_files(tmp_path):
    """③ 目录型源覆写 _data_files 后,health() 看子文件不看目录:
    目录 mtime 停在 30 天前,最新子文件 1 小时前刚写(stale_days=1)——
    last_updated 取最新文件的 mtime,is_stale 由文件算出为 False。
    (回归三重判别:改看目录 / 取最小 / 任一退化都转红。)"""
    from ipdb._sources.blocklist_de import BlocklistDeSource
    d = tmp_path / "blocklist_de"
    d.mkdir(parents=True)
    now = time.time()
    fresh, older = d / "ssh.txt", d / "mail.txt"
    fresh.write_text("1.2.3.4\n")
    older.write_text("5.6.7.8\n")
    t_dir, t_older, t_fresh = now - 30 * 86400, now - 2 * 86400, now - 3600
    os.utime(older, (t_older, t_older))
    os.utime(fresh, (t_fresh, t_fresh))
    os.utime(d, (t_dir, t_dir))            # 目录比全部子文件旧
    h = BlocklistDeSource(data_dir=tmp_path).health()
    assert h.last_updated == time.strftime(
        "%Y-%m-%dT%H:%M:%SZ", time.gmtime(t_fresh))
    assert h.is_stale is False


def test_directory_sources_override_data_files():
    """#501:目录型源(数据文件是一个目录的源)必须各自覆写 _data_files()。
    不覆写时基类默认钩子返回的是 [self._path](目录本身),不是「退回
    目录内全部文件」——health() 的新鲜度读到的是目录自身的 mtime(改
    目录内文件不动它,会误判过期);#509 起调度器对这种「清单里出现
    目录」的情况记 warning 并退回目录内普通文件(暂存件照算,回到
    #501 之前的旧口径),health() 面不经过该守卫。新增目录型源时在
    这里登记类名。"""
    from ipdb._sources._base import SourceBase
    from ipdb._sources import (blocklist_de, echelon, firehol, cn_isp,
                               rir_abuse, rir_delegated, cloud_ranges,
                               rir_org)

    classes = [
        blocklist_de.BlocklistDeSource, echelon.EchelonSource,
        firehol.FireholBlocklistSource, cn_isp.ChineseISPSource,
        rir_abuse.RirAbuseSource, rir_delegated.RirDelegatedSource,
        cloud_ranges.CloudRangesSource, rir_org.RirOrgSource,
    ]
    for cls in classes:
        assert cls._data_files is not SourceBase._data_files, cls.__name__


# ── #2054 卡7 U1:判定模块(observe / observe_interval / observe_content_state /
#    observe_history / judge / from_snapshot)──
# 时间基准固定,不取当前时间;库走 conftest 的 autouse 隔离告警库。
T0 = 1_700_000_000.0
H = 3600.0


def _stub(tmp_path, name, *, mtime=None, missing=False, stale_days=7,
          refresh_period_h=None, content_stall_days=None,
          as_dir=False):
    """最小真实属性面(照 tests/ops/test_ops_autoclose.py 的 _fake_source 做法):
    _path 是真临时路径,_read_mtime 实读。"""
    import types
    from pathlib import Path
    if as_dir:
        d = tmp_path / f"{name}.d"
        d.mkdir()
        p = d
    else:
        p = tmp_path / f"{name}.dat"
        if not missing:
            p.write_bytes(b"x")
    if mtime is not None:
        os.utime(p, (mtime, mtime))
    return types.SimpleNamespace(
        name=name, _path=Path(p), stale_days=stale_days,
        refresh_period_h=refresh_period_h,
        content_stall_days=content_stall_days)


# ── observe(必做 5 条)──

def test_observe_reads_mtime_and_age(tmp_path):
    src = _stub(tmp_path, "obs1", mtime=T0 - 10 * H)
    obs = _freshness.observe(src, T0)
    assert obs.mtime == T0 - 10 * H
    assert obs.age_h == 10.0
    assert obs.now == T0


def test_observe_missing_file_gives_none(tmp_path):
    src = _stub(tmp_path, "obs2", missing=True)
    obs = _freshness.observe(src, T0)
    assert obs.mtime is None
    assert obs.age_h is None


def test_observe_dir_source_takes_newest_child(tmp_path):
    d = tmp_path / "obs3.d"
    d.mkdir()
    old, new = d / "old.txt", d / "new.txt"
    old.write_bytes(b"a")
    new.write_bytes(b"b")
    t_old, t_new = T0 - 20 * H, T0 - 2 * H
    os.utime(old, (t_old, t_old))
    os.utime(new, (t_new, t_new))
    src = types.SimpleNamespace(
        name="obs3", _path=d, stale_days=7,
        refresh_period_h=None, content_stall_days=None)
    obs = _freshness.observe(src, T0)
    assert obs.mtime == t_new


def test_observe_stale_days_defaults_to_seven(tmp_path):
    src = _stub(tmp_path, "obs4a", missing=True)
    del src.stale_days                # 桩源没有 stale_days 属性
    assert _freshness.observe(src, T0).stale_days == 7
    src2 = _stub(tmp_path, "obs4b", missing=True, stale_days=0)
    assert _freshness.observe(src2, T0).stale_days == 7


def test_observe_declared_period_and_stall_days(tmp_path):
    none_src = _stub(tmp_path, "obs5a", missing=True)
    del none_src.refresh_period_h
    del none_src.content_stall_days
    obs = _freshness.observe(none_src, T0)
    assert obs.declared_period_h is None
    assert obs.content_stall_days is None
    declared = _stub(tmp_path, "obs5b", missing=True,
                     refresh_period_h=24, content_stall_days=36500)
    obs2 = _freshness.observe(declared, T0)
    assert obs2.declared_period_h == 24
    assert obs2.content_stall_days == 36500


# ── observe_interval(必做 3 条)──

def _record_48h_events(name, n=6):
    for i in range(n):
        _alerts.record_event(name, T0 - (240 - i * 48) * H)


def test_observe_interval_median_of_48h_gaps(tmp_path):
    _record_48h_events("oi1")
    src = _stub(tmp_path, "oi1", mtime=T0 - 10 * H)
    obs = _freshness.observe(src, T0)
    got = _freshness.observe_interval(obs)
    assert got.observed_h == 48.0
    assert got.mtime == obs.mtime
    assert got.age_h == obs.age_h


def test_observe_interval_passes_storm_floor(tmp_path):
    """风暴数据:10 条事件,下限 stale_days×86400/4 传出去——
    stale_days=1 → 6h 下限,短间隔被滤掉,中位数回到 24h。"""
    offsets_h = [0, -24, -48, -72, -96, -97, -98, -99, -100, -101]
    for off in offsets_h:
        _alerts.record_event("oi2", T0 + off * H)
    src = _stub(tmp_path, "oi2", missing=True, stale_days=1)
    obs = _freshness.observe(src, T0)
    assert _freshness.observe_interval(obs).observed_h == 24.0


def test_observe_interval_too_few_events_is_none(tmp_path):
    for i in range(4):
        _alerts.record_event("oi3", T0 - (96 - i * 24) * H)
    src = _stub(tmp_path, "oi3", missing=True)
    assert _freshness.observe_interval(
        _freshness.observe(src, T0)).observed_h is None


# ── observe_content_state(必做 1 条)──

def _same_hash_fetch(name, mtime):
    _alerts.observe_update(
        name, mtime, record_count=None,
        content_hash_of=lambda: "h1", size_of=lambda: 10)


def test_observe_content_state_same_hash_run(tmp_path):
    _same_hash_fetch("ocs1", T0 - 100 * H)
    _same_hash_fetch("ocs1", T0 - 50 * H)
    src = _stub(tmp_path, "ocs1", missing=True)
    obs = _freshness.observe_content_state(_freshness.observe(src, T0))
    assert obs.same_fetches == 2
    assert obs.unchanged_h == 100.0     # now 传的是 T0,首见 T0−100h


# ── 合成与「不互相覆盖」(必做 2 条)──

def test_observe_interval_leaves_content_state_alone(tmp_path):
    obs = _freshness.Observation(
        name="oi4", now=T0, stale_days=7, declared_period_h=None,
        content_stall_days=None, mtime=None, age_h=None,
        unchanged_h=21.0, same_fetches=7)   # 库里没有它的任何行
    got = _freshness.observe_interval(obs)
    assert got.unchanged_h == 21.0
    assert got.same_fetches == 7


def test_observe_history_matches_manual_composition(tmp_path):
    # 自定(与任务书第 11 条的组合不同):observe_update 有水位——先拉
    # 一次(-48h,零事件零水位 → 作种子事件落账),再补 4 条 record_event
    # (-240..-96h,存储原语,不碰水位与 content_state),再同哈希拉一次
    # (T0,比水位新 → 落账,same_fetches 计 2)。事件间隔仍全为 48h。
    _same_hash_fetch("oh1", T0 - 48 * H)
    for i in range(4):
        _alerts.record_event("oh1", T0 - (240 - i * 48) * H)
    _same_hash_fetch("oh1", T0)
    src = _stub(tmp_path, "oh1", mtime=T0 - 10 * H)
    base = _freshness.observe(src, T0)
    via_history = _freshness.observe_history(base)
    via_manual = _freshness.observe_interval(
        _freshness.observe_content_state(base))
    for f in ("observed_h", "unchanged_h", "same_fetches",
              "mtime", "age_h", "now"):
        assert getattr(via_history, f) == getattr(via_manual, f)
    assert via_history.observed_h == 48.0
    assert via_history.same_fetches == 2


# ── 不吞异常(必做 2 条)──

def _unbuildable_db(monkeypatch, tmp_path):
    blocker = tmp_path / "blocker"
    blocker.write_bytes(b"x")            # 普通文件当「父目录」
    monkeypatch.setenv("IP_RADAR_ALERTS_DB", str(blocker / "alerts.db"))


def test_observe_interval_does_not_swallow(monkeypatch, tmp_path):
    _unbuildable_db(monkeypatch, tmp_path)
    obs = _freshness.Observation(
        name="oe1", now=T0, stale_days=7, declared_period_h=None,
        content_stall_days=None, mtime=None, age_h=None)
    with pytest.raises(Exception):
        _freshness.observe_interval(obs)


def test_observe_content_state_fail_soft_passthrough(monkeypatch, tmp_path):
    """库读失败时 content_status 自己回 (None, 0),这里只钉原样传出。"""
    _unbuildable_db(monkeypatch, tmp_path)
    obs = _freshness.Observation(
        name="oe2", now=T0, stale_days=7, declared_period_h=None,
        content_stall_days=None, mtime=None, age_h=None)
    got = _freshness.observe_content_state(obs)
    assert got.unchanged_h is None
    assert got.same_fetches == 0


# ── judge(必做 5 条 + 选做 4 条)──

def _bare_obs(**kw):
    fields = dict(name="j", now=T0, stale_days=7, declared_period_h=None,
                  content_stall_days=None, mtime=None, age_h=None)
    fields.update(kw)
    return _freshness.Observation(**fields)


def test_judge_undeclared_alert_line_boundaries(tmp_path):
    for age_s, expected in ((168 * H - 1, False), (168 * H, False),
                            (168 * H + 1, True)):
        obs = _bare_obs(mtime=T0 - age_s, age_h=age_s / H)
        v = _freshness.judge(obs)
        assert v.alert_line_h == 168.0
        assert v.period_h == 168.0
        assert v.past_alert_line is expected


def test_judge_observed_interval_raises_and_declared_caps():
    _record_48h_events("j_obs")
    v = _freshness.judge(_bare_obs(observed_h=48.0))
    assert v.alert_line_h == 192.0
    v2 = _freshness.judge(_bare_obs(
        stale_days=1, declared_period_h=24, observed_h=240.0))
    assert v2.alert_line_h == 72.0       # 实测项封顶 3×声明周期
    assert v2.period_h == 24.0


def test_judge_no_data_file(tmp_path):
    v = _freshness.judge(_bare_obs())
    assert v.past_alert_line is True
    assert v.past_detector_line is None


def test_judge_detector_line_by_seconds():
    v0 = _freshness.judge(_bare_obs(stale_days=1, mtime=T0 - 86400,
                                    age_h=86400 / H))
    assert v0.period_h == 12.0
    assert v0.past_detector_line is False
    v1 = _freshness.judge(_bare_obs(stale_days=1, mtime=T0 - 86401,
                                    age_h=86401 / H))
    assert v1.past_detector_line is True


def test_judge_frozen_line_boundaries():
    for unchanged_h, expected in ((504 * H / H - 1 / H, False),
                                  (504.0, False), (504.0 + 1 / H, True)):
        v = _freshness.judge(_bare_obs(same_fetches=2,
                                       unchanged_h=unchanged_h))
        assert v.frozen_line_h == 504.0
        assert v.frozen is expected
    assert _freshness.judge(_bare_obs(same_fetches=1,
                                      unchanged_h=600.0)).frozen is False
    assert _freshness.judge(_bare_obs(same_fetches=2,
                                      unchanged_h=None)).frozen is False
    v3 = _freshness.judge(_bare_obs(same_fetches=2, unchanged_h=600.0,
                                    content_stall_days=36500))
    assert v3.frozen_line_h == 876000.0


def test_judge_rejects_off_grid_declared_period():
    with pytest.raises(ValueError):
        _freshness.judge(_bare_obs(declared_period_h=30))


def test_from_snapshot_missing_keys_default():
    obs = _freshness.Observation.from_snapshot({"name": "s", "stale_days": 7},
                                               T0)
    assert obs.name == "s"
    assert obs.stale_days == 7
    assert obs.now == T0
    assert obs.declared_period_h is None
    assert obs.content_stall_days is None
    assert obs.age_h is None
    assert obs.unchanged_h is None
    assert obs.same_fetches == 0
    assert obs.mtime is None


def test_from_snapshot_full_keys_passthrough():
    snap = {"name": "s", "stale_days": 3, "refresh_period_h": 24,
            "content_stall_days": 60, "content_age_h": 5.5,
            "content_unchanged_h": 80.0, "content_same_fetches": 4}
    obs = _freshness.Observation.from_snapshot(snap, T0)
    assert obs.declared_period_h == 24
    assert obs.content_stall_days == 60
    assert obs.age_h == 5.5
    assert obs.unchanged_h == 80.0
    assert obs.same_fetches == 4


def test_observation_and_verdict_are_frozen():
    import dataclasses
    obs = _bare_obs()
    with pytest.raises(dataclasses.FrozenInstanceError):
        obs.now = 0.0
    v = _freshness.judge(_bare_obs())
    with pytest.raises(dataclasses.FrozenInstanceError):
        v.period_h = 0.0
