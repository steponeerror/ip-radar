# backend/tests/alerts/test_scheduler_hook.py — Task 4:scheduler 挂钩
"""RefreshScheduler ↔ _alerts 接通:内容更新事件记账(#455 observe_update)、快照/评估/推送。

循 tests/core/test_scheduler.py 的 fake manager + 真实 tmp 文件源模式
(scan() 直调,无线程)。db 经 IP_RADAR_ALERTS_DB 指 tmp(顶层 conftest
的 autouse 已兜底;本文件 alerts_db 再显式钉同一路径),直读 sqlite 断言
update_events 落库形状(种子 record_count NULL、前进事件 at=文件 mtime 带
health 计数)。#455 起记账收到 scan() 开头的 observe_update(水位落库):
谁触发的落盘都算、at 用文件修改时间、重启不丢不重记、mtime 回退不记。
消息字面以 Task 2 报告裁决为准(None-age → 「从未」)。
"""
import hashlib
import logging
import os
import sqlite3
from contextlib import closing
from pathlib import Path

import pytest

import ipdb._alerts as _ipdb_alerts   # 导入期捕获真 check_disk_free(autouse disk_alert_off 之前)

NOW = 2_000_000.0   # 挂钩不关心 due 与否;只求与 mtime 差值可预期
OLD = NOW - 86400   # 日级源一天前的 mtime:首扫即 slot-due(会入队)


class HookSource:
    """scheduler 挂钩测试用源:.name/.stale_days/.health()/_path 齐全,
    真实 tmp 文件支撑 _read_mtime;set_mtime 控制内容变化,record_count
    可变(reconcile 落事件时读 health())。"""

    def __init__(self, name, path, stale_days=1, record_count=0, mtime=None):
        self.name = name
        self.stale_days = stale_days
        self._record_count = record_count
        self._path = Path(path)
        self._path.write_text("x")
        if mtime is not None:
            self.set_mtime(mtime)

    def health(self):
        from ipdb._types import SourceHealth
        return SourceHealth(name=self.name, loaded=True,
                            record_count=self._record_count, last_updated=None,
                            is_stale=False, covered_ips=0)

    def set_mtime(self, ts):
        os.utime(str(self._path), (ts, ts))


class UnloadedSource(HookSource):
    """OL-4 测试源:reader 未加载(epoch 损坏后 load_db 的残留形态)。"""

    def health(self):
        from ipdb._types import SourceHealth
        return SourceHealth(name=self.name, loaded=False, record_count=0,
                            last_updated=None, is_stale=False, covered_ips=0)


class FakeManager:
    """Stand-in UpdateManager:记录 detached enqueue,task_state 可脚本化。"""

    def __init__(self):
        self.enqueued = []
        self._states = {}
        self._kinds = {}       # task_id -> failure kind(镜像真 manager,仅 failed 态读)
        self._errors = {}      # task_id -> failure error text(#371,仅 failed 态读)
        self._rebuild_only = {}   # task_id -> bool(#1564 评审 P1 用例模拟收敛批)
        self._next = 0

    def enqueue_one_detached(self, name, rebuild_only=False):
        # rebuild_only:收敛批(2026-10-14)调度器以 kwarg 调用;fake 只记账
        tid = f"t{self._next}"
        self._next += 1
        self.enqueued.append(name)
        self._states.setdefault(tid, "queued")
        from ipdb._tasks import Task
        return Task(id=tid, source_name=name, host=None, batch_id=None)

    def task_state(self, task_id):
        return self._states.get(task_id)

    def task_failure_kind(self, task_id):
        # 镜像 UpdateManager.task_failure_kind 语义:仅 failed 态返回分类码
        if self._states.get(task_id) != "failed":
            return None
        return self._kinds.get(task_id)

    def task_error(self, task_id):
        # 镜像 UpdateManager.task_error 语义(#371):仅 failed 态返回失败文本
        if self._states.get(task_id) != "failed":
            return None
        return self._errors.get(task_id)

    def task_rebuild_only(self, task_id):
        # 镜像 UpdateManager.task_rebuild_only 语义(2026-10-14 收敛批):
        # done 态且该任务走 rebuild-only 车道(mtime 不变是预期)
        return self._rebuild_only.get(task_id, False)


def _make_scheduler(sources, needs_rebuild=lambda s: False):
    from ipdb._scheduler import RefreshScheduler
    mgr = FakeManager()
    sch = RefreshScheduler(
        manager=mgr,
        enabled_offline_sources=lambda: list(sources),
        needs_rebuild_of=needs_rebuild,
        interval=1800)
    return sch, mgr


def _make_src(name, tmp_path, mtime=None, stale_days=1, record_count=0):
    return HookSource(name, tmp_path / f"fake_{name}", stale_days=stale_days,
                      record_count=record_count, mtime=mtime)


@pytest.fixture()
def alerts_db(tmp_path, monkeypatch):
    """逐用例独立 db 文件(与 conftest autouse 同值,显式可读)。"""
    p = tmp_path / "alerts.db"
    monkeypatch.setenv("IP_RADAR_ALERTS_DB", str(p))
    return p


def _events(db):
    """直读 sqlite 验证 update_events(绕开被测 API,断言才独立)。"""
    with closing(sqlite3.connect(str(db))) as conn:
        return conn.execute(
            "SELECT source, at, record_count FROM update_events"
            " ORDER BY at, id").fetchall()


def _alert_state(db):
    """直读 sqlite 验证 alert_state(OL-4:reader 条件经 scheduler 落行)。"""
    with closing(sqlite3.connect(str(db))) as conn:
        return conn.execute(
            "SELECT source, condition FROM alert_state"
            " ORDER BY source, condition").fetchall()


# ── 种子事件(#455:并入 observe_update,零水位+零事件 → 按 mtime 种)──

def test_seed_event_first_scan_and_no_duplicate(alerts_db, tmp_path):
    """种子:源有 mtime 且事件表零行 → 落 (name, mtime, NULL)
    (=首次观测到此内容);再扫 mtime 未变、水位同值 → 不重复种。"""
    src = _make_src("x", tmp_path, mtime=OLD)
    sch, mgr = _make_scheduler([src])
    sch.scan(now=NOW)
    assert _events(alerts_db) == [("x", OLD, None)]
    sch.scan(now=NOW + 60.0)
    assert _events(alerts_db) == [("x", OLD, None)]
    assert mgr.enqueued == ["x"]      # 调度行为照常


def test_seed_skipped_when_no_mtime(alerts_db, tmp_path):
    """无文件(mtime None)不种事件——没有可观测的内容。"""
    src = _make_src("gone", tmp_path, mtime=NOW)
    src._path.unlink()
    sch, mgr = _make_scheduler([src])
    sch.scan(now=NOW)
    assert _events(alerts_db) == []


def test_seed_failure_does_not_block_scheduling(
        alerts_db, tmp_path, monkeypatch, caplog):
    """observe_update 抛异常 → 独立兜错只 log,该源本轮调度照常入队。"""
    from ipdb import _alerts
    src = _make_src("x", tmp_path, mtime=OLD)
    sch, mgr = _make_scheduler([src])

    def boom(source, mtime, record_count=None):
        raise RuntimeError("observe boom")

    monkeypatch.setattr(_alerts, "observe_update", boom)
    with caplog.at_level(logging.ERROR):
        sch.scan(now=NOW)             # must not raise
    assert mgr.enqueued == ["x"]
    # 兜错真的发生了(把 scan() 里的观察块整块删掉,下面这行会红)
    assert any("update observation failed" in r.getMessage()
               for r in caplog.records)


# ── 内容变化事件(#455:记账只认文件事实,谁触发的落盘都算)──

def test_content_change_records_event_with_record_count(alerts_db, tmp_path):
    """mtime 前进(调度器自己的任务落地)→ 下轮扫描 observe_update 记一条,
    at=文件修改时间(不是扫描时刻),record_count 取 health()。"""
    src = _make_src("x", tmp_path, mtime=OLD, record_count=4242)
    sch, mgr = _make_scheduler([src])
    sch.scan(now=NOW)                 # 种子 + 入队 t0
    src.set_mtime(NOW + 100.0)        # download 落地:文件被改写
    sch.scan(now=NOW + 1000.0)        # 观察:mtime > 水位 → 落事件
    assert _events(alerts_db) == [
        ("x", OLD, None), ("x", NOW + 100.0, 4242)]


def test_external_rewrite_recorded_next_scan_at_file_mtime(
        alerts_db, tmp_path):
    """#455 验收:文件在调度器之外被重写(页面手动/脚本触发同形)→ 下一轮
    扫描后 update_events 多一条,at 等于文件 mtime。首扫文件是新的(mtime=NOW,
    未到期),全程没有调度任务入队——记这条账的不是调度器任务落地。"""
    src = _make_src("x", tmp_path, mtime=NOW, record_count=7)
    sch, mgr = _make_scheduler([src])
    sch.scan(now=NOW)
    assert mgr.enqueued == []          # 未到期:调度器没碰这个源
    assert _events(alerts_db) == [("x", NOW, None)]
    src._path.write_text("y")         # 外部落盘(mtime 随之前进,再钉准)
    src.set_mtime(NOW + 500.0)
    sch.scan(now=NOW + 600.0)          # 无任务在途,纯扫描观察
    assert mgr.enqueued == []
    assert _events(alerts_db) == [
        ("x", NOW, None), ("x", NOW + 500.0, 7)]


def test_restart_same_db_no_rerecord_and_catches_up(
        alerts_db, tmp_path):
    """#455 验收:重启不丢、不重记——新建调度器实例指向同一 alerts.db,
    同一 mtime 不再记;停机期间落下的新文件在第一轮扫描补记一条。"""
    src = _make_src("x", tmp_path, mtime=OLD, record_count=3)
    sch1, _ = _make_scheduler([src])
    sch1.scan(now=NOW)                # 种子 (x, OLD)
    src.set_mtime(NOW + 100.0)        # 停机期间文件被重写
    src._record_count = 99            # 新内容计数(health() 取新值)
    sch2, _ = _make_scheduler([src])  # 「重启」:全新实例,同一 alerts.db
    sch2.scan(now=NOW + 200.0)
    assert _events(alerts_db) == [
        ("x", OLD, None), ("x", NOW + 100.0, 99)]   # 恰补一条,at=文件 mtime
    sch2.scan(now=NOW + 300.0)        # 同一 mtime 不重记
    assert _events(alerts_db) == [
        ("x", OLD, None), ("x", NOW + 100.0, 99)]


def test_mtime_regress_ignored_watermark_never_moves_back(
        alerts_db, tmp_path):
    """#455 验收:mtime 往回退不记、水位不下调;回退后再前进到仍低于旧
    水位 → 不记;超过旧水位 → 记。"""
    src = _make_src("x", tmp_path, mtime=OLD, record_count=1)
    sch, _ = _make_scheduler([src])
    sch.scan(now=NOW)                          # 水位=种子=OLD
    src.set_mtime(OLD - 100.0)                 # 往回退(旧文件搬回/时钟回拨)
    sch.scan(now=NOW + 60.0)
    assert _events(alerts_db) == [("x", OLD, None)]
    src.set_mtime(OLD - 50.0)                  # 仍低于旧水位:不记
    sch.scan(now=NOW + 120.0)
    assert _events(alerts_db) == [("x", OLD, None)]
    src.set_mtime(OLD + 100.0)                 # 超过旧水位:记
    sch.scan(now=NOW + 180.0)
    assert _events(alerts_db) == [
        ("x", OLD, None), ("x", OLD + 100.0, 1)]


def test_health_failure_still_records_event_without_count(
        alerts_db, tmp_path):
    """record_count 尽力取:health() 抛异常(如 epoch 损坏)→ 事件照记,
    计数留空(None),记账不因 health 失败而丢。"""
    src = _make_src("x", tmp_path, mtime=OLD)
    src._record_count = 5
    sch, _ = _make_scheduler([src])
    sch.scan(now=NOW)                 # 种子(record_count NULL,不看 health)
    src._path.write_text("y")
    src.set_mtime(NOW + 100.0)

    def broken_health():
        raise RuntimeError("epoch corrupt")

    src.health = broken_health
    sch.scan(now=NOW + 200.0)
    assert _events(alerts_db) == [
        ("x", OLD, None), ("x", NOW + 100.0, None)]


def test_scan_same_bytes_run_grows_content_state(alerts_db, tmp_path):
    """#1677(design §5 第 1 条必写面):sch.scan + os.utime 回同一份字节
    ——文件被重写成同样内容、utime 推 mtime,第二轮 scan 落新事件
    (mtime 前进)而指纹相同 → content_state 次数加一、首见不动。
    与直调 observe_update 的用例互补:走真调度入口。"""
    src = _make_src("x", tmp_path, mtime=OLD)
    sch, _ = _make_scheduler([src])
    sch.scan(now=NOW)                       # 种子(首见 = OLD)
    src._path.write_text("x")               # 同字节重写(真重写文件)
    src.set_mtime(OLD + 3600.0)             # os.utime 推 mtime
    sch.scan(now=NOW + 60.0)
    with closing(sqlite3.connect(str(alerts_db))) as conn:
        row = conn.execute(
            "SELECT first_seen, same_fetches FROM content_state"
            " WHERE source = 'x'").fetchone()
    assert row == (OLD, 2)                  # 首见不迁,次数 +1


# ── 轮末告警周期:快照 / evaluate / push / prune ──

def test_snapshots_passed_to_evaluate(alerts_db, tmp_path, monkeypatch):
    """轮末快照 = enabled 源全集,逐源含 name/stale_days/content_age_h
    (now-mtime,无文件 None)/fail_count(_backoff 缺省 0);evaluate
    返回 None → push 不调。eval_heartbeat(S6):env 未设 → None;
    env 给路径则透传(scheduler 每轮解析)。"""
    from ipdb import _alerts
    from ipdb._scheduler import _Backoff
    monkeypatch.delenv("IP_RADAR_EVAL_HEARTBEAT", raising=False)
    a = _make_src("a", tmp_path, mtime=NOW - 20 * 86400, stale_days=3)
    b = _make_src("b", tmp_path, mtime=NOW)
    b._path.unlink()                  # 无文件 → content_age_h None
    sch, mgr = _make_scheduler([a, b])
    # kind=download 随梯子入快照(2026-10-17 裁定:告警分报;×N 口径 =
    # 逐 kind 计数 fail_kind_count);当次失败原因随梯子入快照(#371:
    # fail_error,空白折叠单空格);无梯子 → ""/0/""。
    # #1574:scan 的槽位到期分支会 pop「文件新、未到期」的退避(文件被
    # 成功重写即恢复),所以这里 a 的 mtime 要老到真到期,#1574 前 24h
    # 档那种「未到期」形态会把人工种的退避 pop 掉、快照 fail_count=0。
    sch._backoff["a"] = _Backoff(fail_count=2, next_attempt=0.0,
                                 kind="download", kind_count=2,
                                 error="HTTP 503 service unavailable")
    seen, pushes = [], []

    def fake_evaluate(snapshots, now, eval_heartbeat=None):
        seen.append((snapshots, now, eval_heartbeat))
        return None

    def fake_push(title, body):
        pushes.append((title, body))
        return True

    monkeypatch.setattr(_alerts, "evaluate", fake_evaluate)
    monkeypatch.setattr(_alerts, "push", fake_push)
    sch.scan(now=NOW)
    assert seen == [([
        {"name": "a", "stale_days": 3, "content_age_h": 480.0, "fail_count": 2,
         "fail_kind": "download", "fail_kind_count": 2,
         "fail_error": "HTTP 503 service unavailable",
         "refresh_period_h": None, "reader_error": False,
         "content_unchanged_h": 480.0, "content_same_fetches": 1,
         "content_stall_days": None},
        {"name": "b", "stale_days": 1, "content_age_h": None, "fail_count": 0,
         "fail_kind": "", "fail_kind_count": 0, "fail_error": "",
         "refresh_period_h": None, "reader_error": False,
         "content_unchanged_h": None, "content_same_fetches": 0,
         "content_stall_days": None},
    ], NOW, None)]
    assert pushes == []
    # S6 接线:env 给路径则透传给 evaluate(未设已验 None)
    seen.clear()
    hb = tmp_path / "eval-heartbeat"
    monkeypatch.setenv("IP_RADAR_EVAL_HEARTBEAT", str(hb))
    sch.scan(now=NOW)
    assert seen[0][2] == hb


def test_scan_alert_snapshot_skips_refresh_exempt(alerts_db, tmp_path):
    """表即代码豁免源不进告警快照(P1 修,#826 评审):无数据文件 +
    refresh_exempt=True → mtime None → content_age_h None,会被
    _alerts.evaluate 当「从未更新」必触发 stale 并每 24h 重发——
    不入快照、不入队、不落 (name, "stale")。"""
    src = _make_src("table", tmp_path, mtime=NOW)
    src._path.unlink()                    # 表即代码源:无数据文件
    src.refresh_exempt = True
    sch, mgr = _make_scheduler([src])
    sch.scan(now=NOW)
    assert mgr.enqueued == []
    assert _alert_state(alerts_db) == []  # 不落 (table, "stale")


def test_scan_alert_no_file_without_exempt_still_lands_stale(
        alerts_db, tmp_path):
    """对照:同形源不带 refresh_exempt 属性 → 无文件仍走「从未更新」
    车道落 (name, "stale")(P1 跳过行的变异对照,删跳过行本条也红)。"""
    src = _make_src("table", tmp_path, mtime=NOW)
    src._path.unlink()
    sch, mgr = _make_scheduler([src])
    sch.scan(now=NOW)
    assert _alert_state(alerts_db) == [("table", "stale")]


def test_evaluate_exception_does_not_kill_scan(
        alerts_db, tmp_path, monkeypatch, caplog):
    """evaluate 抛异常 → 独立 try/except 吞掉(logger.exception),
    scan 照常完成且调度不受影响(scheduler 永不因告警死)。"""
    from ipdb import _alerts
    src = _make_src("x", tmp_path, mtime=OLD)
    sch, mgr = _make_scheduler([src])

    def boom(snapshots, now):
        raise RuntimeError("boom")

    monkeypatch.setattr(_alerts, "evaluate", boom)
    with caplog.at_level(logging.ERROR):
        sch.scan(now=NOW)             # must not raise
    assert mgr.enqueued == ["x"]
    assert any("alert" in r.getMessage().lower() for r in caplog.records)


def test_push_called_with_evaluate_msg_shape(alerts_db, tmp_path, monkeypatch):
    """真实 evaluate 产消息(无文件 → ∞ 必触发)→ push(title, body) 恰一
    次,参数与 Task 2 钉死字面一致(标题 ipradar 前缀、None-age=从未)。"""
    from ipdb import _alerts
    src = _make_src("gone", tmp_path, mtime=NOW)
    src._path.unlink()
    sch, mgr = _make_scheduler([src])
    pushes = []

    def fake_push(title, body):
        pushes.append((title, body))
        return True

    monkeypatch.setattr(_alerts, "push", fake_push)
    sch.scan(now=NOW)
    assert pushes == [("ipradar: 1 源异常",
                       "gone: 内容太久没更新——上次内容更新 从未,告警线 24h。下一步:服务不会自动修,先看上游是否还在发布,再由人决定这个源留还是撤。")]


def test_push_not_called_when_evaluate_returns_none(
        alerts_db, tmp_path, monkeypatch):
    """一切正常(新鲜 mtime、零失败)→ evaluate None → push 不调。"""
    from ipdb import _alerts
    src = _make_src("fresh", tmp_path, mtime=NOW)
    sch, mgr = _make_scheduler([src])
    pushes = []

    def fake_push(title, body):
        pushes.append((title, body))
        return True

    monkeypatch.setattr(_alerts, "push", fake_push)
    sch.scan(now=NOW)
    assert pushes == []


def test_kind_switch_mid_failure_no_false_recovery(
        alerts_db, tmp_path, monkeypatch):
    """双计数走查(2026-10-17 裁定修;#371 阈值 3→2):download 连败到
    total 2 → 告警「连续 2 次下载失败(原因)」(#383 大白话行);total 3 同行 24h 内不重发;
    随后下载成功但构建挂(kind 切换,total 4/kind_count 1)→ 行仍活、
    24h 内无任何消息(不下假「已恢复」——恢复只认真成功);24h 到点
    重发渲染「连续 1 次构建失败」(done 任务无 error → 无原因段)。计时梯
    跟总数走(第 4 级 8h)。"""
    from ipdb import _alerts
    monkeypatch.delenv("IP_RADAR_EVAL_HEARTBEAT", raising=False)
    # partial 车道:last_partial_failure 常立 → 每轮退避到期即重试不等
    # slot(mtime 可全程保持新鲜,stale 不掺和本走查)
    src = _make_src("x", tmp_path, mtime=NOW - 3600.0)
    src.last_partial_failure = ["dead"]
    needs = {"flag": False}
    sch, mgr = _make_scheduler([src], needs_rebuild=lambda s: needs["flag"])
    pushes = []

    def fake_push(title, body):
        pushes.append((title, body))
        return True

    monkeypatch.setattr(_alerts, "push", fake_push)

    def _fail(kind, error=None):
        mgr._states[sch._last_task["x"]] = "failed"
        mgr._kinds[sch._last_task["x"]] = kind
        if error is not None:
            mgr._errors[sch._last_task["x"]] = error

    # ── 第 1-3 轮:download 连败(退避到期 → partial 车道重试)──
    sch.scan(now=NOW)                  # 入队 t0;轮末 fail_count 0 无消息
    _fail("download", "connection reset by peer")
    sch.scan(now=NOW + 4000.0)         # reconcile:total 1 / kind 1(1h 梯)<2 不告
    sch.scan(now=NOW + 8000.0)         # 过 1h:重试入队
    _fail("download", "connection reset by peer")
    sch.scan(now=NOW + 12000.0)        # total 2 ≥2(#371)→ 落行 + push 带原因
    assert pushes == [("ipradar: 1 源异常",
                       "x: 连续 2 次下载失败(数据拉不下来)(connection reset by peer)。下一步:不用动手,服务会自动重试;持续失败的话这条告警每 24h 重发一次。")]
    assert _alert_state(alerts_db) == [("x", "fail")]
    sch.scan(now=NOW + 20000.0)        # 过 2h:重试入队
    _fail("download", "connection reset by peer")
    sch.scan(now=NOW + 24000.0)        # total 3:行活、24h 内不重发
    assert pushes == [("ipradar: 1 源异常",
                       "x: 连续 2 次下载失败(数据拉不下来)(connection reset by peer)。下一步:不用动手,服务会自动重试;持续失败的话这条告警每 24h 重发一次。")]
    assert _alert_state(alerts_db) == [("x", "fail")]

    # ── 第 4 轮:下载成功但构建挂(kind 切换)──
    sch.scan(now=NOW + 40000.0)        # 过 4h 梯:重试入队 t3
    src.set_mtime(NOW + 40100.0)       # 下载落地(mtime 前进)
    src.last_partial_failure = []      # 家家都成了
    needs["flag"] = True               # …但 ptr 冻结(构建未成)
    mgr._states[sch._last_task["x"]] = "done"
    sch.scan(now=NOW + 41000.0)        # reconcile:mtime 前进 + ptr 冻 → rebuild
    b = sch._backoff["x"]
    assert (b.fail_count, b.kind, b.kind_count) == (4, "rebuild", 1)
    assert b.error == ""              # done 任务无失败文本 → 原因段清空
    # 计时梯跟总数走:第 4 级 8h(若误按 kind_count 落梯会回首级 1h)
    assert b.next_attempt == NOW + 41000.0 + 28800
    # 24h 内:行仍活、无任何消息(尤其无「已恢复」——kind 切换 ≠ 成功)
    assert pushes == [("ipradar: 1 源异常",
                       "x: 连续 2 次下载失败(数据拉不下来)(connection reset by peer)。下一步:不用动手,服务会自动重试;持续失败的话这条告警每 24h 重发一次。")]
    assert _alert_state(alerts_db) == [("x", "fail")]

    # ── 24h 到点重发:文案按当前 kind 渲染 ×1 ──
    sch.scan(now=NOW + 24000.0 + 86401.0)
    assert pushes[1:] == [("ipradar: 1 源异常", "x: 连续 1 次构建失败(数据拉下来了,装进本地库这一步挂了)。下一步:原因段没带出来——人工核对构建日志与上游数据形状,交代理分诊。")]
    assert _alert_state(alerts_db) == [("x", "fail")]   # 行未清,恢复只认真成功
    assert not any("已恢复" in body for _, body in pushes)


def test_scan_fail_alert_carries_reason_with_drift_label(
        alerts_db, tmp_path, monkeypatch):
    """#371 端到端:重建失败文本(#369 判例 "zero records parsed but
    previous count was 41867")经 manager.task_error → _Backoff.error →
    快照 fail_error → 告警行追加原因段,格式漂移关键词命中 →「疑似
    上游格式变动」标签;阈值 2 = 两连败即告。stderr 尾带换行 → 折叠
    单空格不炸行。"""
    from ipdb import _alerts
    monkeypatch.delenv("IP_RADAR_EVAL_HEARTBEAT", raising=False)
    # partial 车道常立(退避到期即重试,不等 slot;mtime 全程新鲜,
    # stale 不掺和本走查)
    src = _make_src("anycast_census", tmp_path, mtime=NOW - 3600.0)
    src.last_partial_failure = ["dead"]
    sch, mgr = _make_scheduler([src])
    pushes = []

    def fake_push(title, body):
        pushes.append((title, body))
        return True

    monkeypatch.setattr(_alerts, "push", fake_push)

    err = ("Traceback (most recent call last):\n"
           "ValueError: zero records parsed but previous count was 41867\n")

    def _fail_rebuild():
        tid = sch._last_task["anycast_census"]
        mgr._states[tid] = "failed"
        mgr._kinds[tid] = "rebuild"
        mgr._errors[tid] = err

    sch.scan(now=NOW)                  # 入队 t0
    _fail_rebuild()
    sch.scan(now=NOW + 4000.0)         # total 1 <2 不告
    assert pushes == []
    sch.scan(now=NOW + 8000.0)         # 过 1h 梯:重试入队
    _fail_rebuild()
    sch.scan(now=NOW + 12000.0)        # total 2 ≥2 → 告警带原因+标签
    assert pushes == [("ipradar: 1 源异常",
        "anycast_census: 连续 2 次构建失败(数据拉下来了,装进本地库这一步挂了)(疑似上游格式变动: "
        "Traceback (most recent call last): ValueError: zero records"
        " parsed but previous count was 41867)。下一步:括号里标了「疑似上游格式变动」的,多半是上游改了数据格式,人工核对格式;其余按括号里的原因判断。")]
    assert _alert_state(alerts_db) == [("anycast_census", "fail")]
    # 快照面独立验证:fail_error 已折叠单空格入 _Backoff.error
    assert sch._backoff["anycast_census"].error == (
        "Traceback (most recent call last): ValueError: zero records"
        " parsed but previous count was 41867")


def test_prune_runs_each_scan(alerts_db, tmp_path):
    """同轮 prune:90d 窗口外的旧事件被清(种子因事件非零不触发)。"""
    from ipdb import _alerts
    src = _make_src("x", tmp_path, mtime=OLD)
    sch, mgr = _make_scheduler([src])
    _alerts.record_event("x", at=NOW - 91 * 86400)   # 窗口外旧事件
    sch.scan(now=NOW)
    assert _events(alerts_db) == []


# ── #900 A5 挂点钉(修批 P2-2):scan 尾告警周期真调 check_disk_free ──

# 真 check_disk_free 在模块导入期捕获(autouse disk_alert_off 每测换桩,
# 导入期属性还是真函数);挂点钉子用它换回,见下。
_REAL_CHECK_DISK_FREE = _ipdb_alerts.check_disk_free


def test_scan_tail_runs_disk_free_alert_hook(alerts_db, tmp_path, monkeypatch):
    """删 _scheduler.py 扫描尾 check_disk_free 行本用例红:阈值 101 =
    恒告(pct ≤100 < 101,与宿主盘状态无关),空源 scan 后 digest_state
    的 disk_free_alert 行 sent_at == NOW(顺带钉透传的是 now 不是
    time.time())。"""
    import ipdb._alerts as _alerts
    monkeypatch.setattr(_alerts, "check_disk_free", _REAL_CHECK_DISK_FREE)
    monkeypatch.setattr(_alerts, "push", lambda t, b: True)   # #1579 发送成功才 mark,钉接线须真推成功
    monkeypatch.setenv("IP_RADAR_DISK_FREE_ALERT_PCT", "101")
    sch, _mgr = _make_scheduler([_make_src("hook_disk", tmp_path)])
    sch.scan(now=NOW)
    with closing(sqlite3.connect(str(alerts_db))) as conn:
        row = conn.execute(
            "SELECT sent_at FROM digest_state WHERE digest_id = ?",
            (_alerts.DISK_FREE_ALERT_KEY,)).fetchone()
    assert row is not None and row[0] == NOW


# ── OL-4:epoch 损坏不再静默(轮末告警查 loaded 态)──

def test_scan_alerts_reader_error_for_corrupt_epoch(
        alerts_db, tmp_path, monkeypatch):
    """ptr 在(库已建成)而 health().loaded=False(load 抛/epoch 损坏)
    → 轮末快照记 reader_error → alert_state 落 reader 行 + push 消息含
    降级行;调度面不自动 rebuild(宁少算,rebuild 人裁)——mtime 新鲜
    且 needs_rebuild=False 时不得入队。"""
    from ipdb import _alerts
    src = UnloadedSource("dbip", tmp_path / "fake_dbip", mtime=NOW)
    ptr = tmp_path / "fake_dbip.lmdb.ptr"
    ptr.write_text("42\n")                    # 库已建成(ptr 在)
    src._mmdb_path = ptr
    sch, mgr = _make_scheduler([src])
    pushes = []

    def fake_push(title, body):
        pushes.append((title, body))
        return True

    monkeypatch.setattr(_alerts, "push", fake_push)
    sch.scan(now=NOW)
    assert mgr.enqueued == []                 # 不自动 rebuild(人裁不变)
    assert _alert_state(alerts_db) == [("dbip", "reader")]
    assert len(pushes) == 1
    assert pushes[0][0] == "ipradar: 1 源异常"
    assert "dbip: 数据库文件在,但查询端没能加载它" in pushes[0][1]  # #383 大白话行
    # 人裁 rebuild 完成 reader 回来(loaded=True)→ 下一轮恢复,状态自清
    fixed = _make_src("dbip", tmp_path, mtime=NOW)   # HookSource: loaded=True
    fixed._mmdb_path = ptr
    sch2, _ = _make_scheduler([fixed])
    sch2.scan(now=NOW + 60.0)
    assert _alert_state(alerts_db) == []


def test_scan_no_reader_alert_when_never_built(
        alerts_db, tmp_path, monkeypatch):
    """ptr 缺失(库从未建成/冷启动未建)→ reader_error False,不告
    reader——只有「库已建成却加载不上」才算降级。"""
    from ipdb import _alerts
    src = UnloadedSource("fresh", tmp_path / "fake_fresh", mtime=NOW)
    src._mmdb_path = tmp_path / "fake_fresh.lmdb.ptr"   # 不存在
    sch, mgr = _make_scheduler([src])
    pushes = []

    def fake_push(title, body):
        pushes.append((title, body))
        return True

    monkeypatch.setattr(_alerts, "push", fake_push)
    sch.scan(now=NOW)
    assert mgr.enqueued == []                 # mtime 新鲜,非 slot 到期
    assert _alert_state(alerts_db) == []
    assert pushes == []


# ── #467:记账带内容指纹(content_hash_of 延迟传入,只在新事件时算)──

def _events_with_hash(db):
    """直读 sqlite:事件行带指纹列(与 _events 同惯例,断言才独立)。"""
    with closing(sqlite3.connect(str(db))) as conn:
        return conn.execute(
            "SELECT source, at, record_count, content_hash FROM update_events"
            " ORDER BY at, id").fetchall()


class DirSource(HookSource):
    """目录型测试源(_path 是目录,镜像 cn_isp isp/、cloud_ranges/ 的数据
    形状):目录内两个文件;set_contents 改写文件内容。health() 继承。"""

    def __init__(self, name, path, stale_days=1):
        self.name = name
        self.stale_days = stale_days
        self._record_count = 0
        self._path = Path(path)
        self._path.mkdir(parents=True, exist_ok=True)
        (self._path / "a.csv").write_text("1")
        (self._path / "b.csv").write_text("2")

    def set_contents(self, a, b):
        (self._path / "a.csv").write_text(a)
        (self._path / "b.csv").write_text(b)


def test_fingerprint_computed_only_on_new_event(alerts_db, tmp_path,
                                                monkeypatch):
    """#467 验收「平时不算指纹」(调度侧):mtime 未推进的扫描轮,指纹
    函数零调用(会记数的假函数钉住);种子轮算一次,后续空转轮不再算。"""
    src = _make_src("x", tmp_path, mtime=OLD)
    sch, _ = _make_scheduler([src])
    calls = []

    def fake_fp(s):
        calls.append(1)
        return "fake-hash"

    monkeypatch.setattr(type(sch), "_content_fingerprint_of",
                        staticmethod(fake_fp))
    sch.scan(now=NOW)                 # 种子:算一次
    assert calls == [1]
    sch.scan(now=NOW + 60.0)          # 同一 mtime:不重记,不再算
    sch.scan(now=NOW + 120.0)
    assert calls == [1]


def test_content_change_records_different_hash(alerts_db, tmp_path):
    """端到端(单文件源):种子记 v1 指纹;内容改写 + mtime 前进 → 新事件
    记 v2 指纹、两者不同;同一版本不重复记(既有行为,带指纹列复钉)。"""
    src = _make_src("x", tmp_path, mtime=OLD)
    sch, _ = _make_scheduler([src])
    sch.scan(now=NOW)                 # 种子:内容 "x"
    h1 = hashlib.sha256(b"x").hexdigest()
    src._path.write_text("y")
    src.set_mtime(NOW + 100.0)
    sch.scan(now=NOW + 1000.0)
    h2 = hashlib.sha256(b"y").hexdigest()
    assert h1 != h2
    # 种子分支不消费 record_count(恒 NULL);前进事件带 health() 的 0
    assert _events_with_hash(alerts_db) == [
        ("x", OLD, None, h1), ("x", NOW + 100.0, 0, h2)]
    sch.scan(now=NOW + 1100.0)        # 同一版本再扫:不重记
    assert _events_with_hash(alerts_db) == [
        ("x", OLD, None, h1), ("x", NOW + 100.0, 0, h2)]


def test_dir_source_swap_changes_fingerprint(alerts_db, tmp_path):
    """端到端(目录型源):两个文件互换内容 → 新事件指纹必变(文件名参与
    拼接),且与 _alerts.content_fingerprint 的拼接规则逐字一致。"""
    src = DirSource("d", tmp_path / "d")
    os.utime(str(src._path / "a.csv"), (OLD, OLD))
    os.utime(str(src._path / "b.csv"), (OLD, OLD))
    sch, _ = _make_scheduler([src])
    sch.scan(now=NOW)                 # 种子:目录指纹 v1
    rows = _events_with_hash(alerts_db)
    assert len(rows) == 1
    fp1 = rows[0][3]
    src.set_contents("2", "1")        # 互换内容
    os.utime(str(src._path / "a.csv"), (OLD + 100.0, OLD + 100.0))
    sch.scan(now=NOW + 1000.0)
    rows = _events_with_hash(alerts_db)
    assert len(rows) == 2
    fp2 = rows[1][3]
    assert fp1 != fp2
    combined = hashlib.sha256()
    combined.update(b"a.csv\x00" + hashlib.sha256(b"2").hexdigest().encode("ascii"))
    combined.update(b"b.csv\x00" + hashlib.sha256(b"1").hexdigest().encode("ascii"))
    assert fp2 == combined.hexdigest()   # 拼接规则(文件名 \x00 sha,按文件名排)逐字钉住


@pytest.mark.skipif(hasattr(os, "geteuid") and os.geteuid() == 0,
                    reason="root 列目录不受 chmod 000 限制")
def test_dir_source_unreadable_hashes_null_event_recorded(
        alerts_db, tmp_path):
    """目录型源真读不了:目录 chmod 000(循 test_tokens.py 的 root 跳过)
    → 真 _content_fingerprint_of 走到列目录的 OSError 分支 → 指纹 None、
    事件照记(#467 issue 第 4 条)。chmod 藏在 health() 里:scan() 先
    读 mtime 再取 health,列表失败只打指纹,不打断记账(真函数、真
    OSError,不换假函数)。"""
    src = DirSource("d", tmp_path / "d")
    os.utime(str(src._path / "a.csv"), (OLD, OLD))
    os.utime(str(src._path / "b.csv"), (OLD, OLD))
    sch, _ = _make_scheduler([src])
    real_health = src.health

    def health_then_lock():
        src._path.chmod(0o000)       # mtime 已读过;接下来列目录必失败
        return real_health()

    src.health = health_then_lock
    sch.scan(now=NOW)
    src._path.chmod(0o755)           # 还原,保 tmp 清理
    assert _events_with_hash(alerts_db) == [("d", OLD, None, None)]


# ── #501:指纹输入改走 _data_files() 声明清单(还 #465 卡16 挂账)──

class DataFilesDirSource(DirSource):
    """DirSource + _data_files() 覆写(#501):声明式数据文件清单只含
    a.csv/b.csv(镜像 cn_isp _ISP_FILES、cloud_ranges _FEEDS 的形状);
    add_staging 往目录里放下载暂存件(x.dl.tmp),不进清单。"""

    def _data_files(self):
        return [self._path / "a.csv", self._path / "b.csv"]

    def add_staging(self):
        (self._path / "x.dl.tmp").write_text("partial")


def test_data_files_hook_excludes_staging_file(tmp_path):
    """#501 验收 1:声明 _data_files() 的目录型源,指纹 = 清单文件的
    content_fingerprint;同目录的下载暂存件(x.dl.tmp)不进指纹(≠
    把暂存件算进去的值;#455 评审 R-2 的窗口里「暂存件进指纹」的那一半
    关掉,"_read_mtime" 那一半不在这条用例里)。"""
    from ipdb import _alerts
    from ipdb._scheduler import RefreshScheduler
    src = DataFilesDirSource("d", tmp_path / "d")
    src.add_staging()
    listed = src._data_files()
    fp = RefreshScheduler._content_fingerprint_of(src)
    assert fp == _alerts.content_fingerprint(listed)
    assert fp != _alerts.content_fingerprint(
        listed + [src._path / "x.dl.tmp"])


def test_data_files_missing_file_returns_none(tmp_path):
    """#501 验收 2(缺席裁决):声明清单里一个文件不存在 → 整次指纹
    None——None 读数按「不可比」剔除,永远不会被算成「没变」(宁少算)。"""
    from ipdb._scheduler import RefreshScheduler
    src = DataFilesDirSource("d", tmp_path / "d")
    (src._path / "b.csv").unlink()
    assert RefreshScheduler._content_fingerprint_of(src) is None


def test_source_without_data_files_hook_keeps_legacy_paths(tmp_path):
    """#501 验收 3:无 _data_files() 的源(自定义源/测试桩)退回旧口径,
    与改前一致:单文件 = 单文件指纹;目录 = 目录内全部普通文件
    (旧口径不认清单,目录里的暂存件照吃——原样保留的旧行为)。"""
    from ipdb import _alerts
    from ipdb._scheduler import RefreshScheduler
    single = HookSource("s", tmp_path / "s")
    assert RefreshScheduler._content_fingerprint_of(single) == \
        _alerts.content_fingerprint([single._path])
    d = DirSource("d", tmp_path / "d")
    (d._path / "y.dl.tmp").write_text("partial")
    legacy = [c for c in d._path.iterdir() if c.is_file()]
    assert RefreshScheduler._content_fingerprint_of(d) == \
        _alerts.content_fingerprint(legacy)


def test_data_files_hook_raise_falls_back_with_warning(tmp_path, caplog):
    """#501 验收 4:_data_files() 抛异常 → 退回旧口径结果(目录内全部
    文件)且记 warning(带源名与异常类型);指纹不因钩子故障硬丢。"""
    from ipdb import _alerts
    from ipdb._scheduler import RefreshScheduler
    src = DataFilesDirSource("d", tmp_path / "d")
    (src._path / "y.dl.tmp").write_text("partial")

    def boom():
        raise RuntimeError("hook exploded")

    src._data_files = boom
    with caplog.at_level(logging.WARNING, logger="ipdb._scheduler"):
        fp = RefreshScheduler._content_fingerprint_of(src)
    legacy = [c for c in src._path.iterdir() if c.is_file()]
    assert fp == _alerts.content_fingerprint(legacy)
    assert "for d (RuntimeError)" in caplog.text
    assert any(r.levelno == logging.WARNING for r in caplog.records)


# ── #509:_read_mtime 目录分支改走同一份数据文件清单(R-2 窗口的另
# ── 一半;暂存件不再被当成「源刚更新过」)──

def test_read_mtime_staging_only_dir_returns_none(tmp_path):
    """#509 验收 1:目录里只有下载暂存件、声明清单里的正式文件一个都
    不在 → _read_mtime 返回 None(与「下载失败的残缺」同一处理:None
    = 立即到期,见 scan() 的 slot 注释;不拿暂存件的 mtime 冒充新鲜
    度,宁少算)。"""
    from ipdb._scheduler import RefreshScheduler
    src = DataFilesDirSource("d", tmp_path / "d")
    (src._path / "a.csv").unlink()
    (src._path / "b.csv").unlink()
    src.add_staging()
    assert RefreshScheduler._read_mtime(src) is None


def test_read_mtime_staging_file_not_counted(tmp_path):
    """#509 验收 2:正式文件 2 小时前、暂存件刚刚写入 → 返回正式文件
    的 mtime(暂存件不参与;旧口径会返回暂存件的「刚写入」读数)。"""
    from ipdb._scheduler import RefreshScheduler
    src = DataFilesDirSource("d", tmp_path / "d")
    old = NOW - 7200.0
    os.utime(str(src._path / "a.csv"), (old, old))
    os.utime(str(src._path / "b.csv"), (old, old))
    src.add_staging()                 # 暂存件 mtime = 创建时刻(远新于 old)
    m = RefreshScheduler._read_mtime(src)
    assert m == old                   # 声明清单里最新正式文件的时间
    assert m < os.path.getmtime(src._path / "x.dl.tmp")


def test_read_mtime_hook_raise_falls_back_with_warning(tmp_path, caplog):
    """#509 验收 3:_data_files() 抛异常 → 退回旧口径(目录内全部普通
    文件取最新,暂存件参与——旧行为)并记 warning(带源名与异常类型),
    与指纹侧同一处理。"""
    from ipdb._scheduler import RefreshScheduler
    src = DataFilesDirSource("d", tmp_path / "d")
    old = NOW - 7200.0
    os.utime(str(src._path / "a.csv"), (old, old))
    os.utime(str(src._path / "b.csv"), (old, old))
    src.add_staging()

    def boom():
        raise RuntimeError("hook exploded")

    src._data_files = boom
    with caplog.at_level(logging.WARNING, logger="ipdb._scheduler"):
        m = RefreshScheduler._read_mtime(src)
    # 旧口径:目录内最新 = 刚写入的暂存件
    assert m == os.path.getmtime(src._path / "x.dl.tmp")
    assert "for d (RuntimeError)" in caplog.text
    assert any(r.levelno == logging.WARNING for r in caplog.records)


def test_read_mtime_dir_listing_hook_guard_falls_back_to_files(tmp_path, caplog):
    """#509 返工(评审记一笔 8 的守卫):目录型桩的 _data_files() 返回
    目录自己(镜像基类默认钩子对目录型 _path 的形状)→ 助手记 warning
    (带源名与目录项)并退回旧口径:读到的是目录内文件的修改时间,不是
    目录自身的(改目录内文件不动目录 mtime,只看目录会把新鲜源误判
    过期,#465 卡16)。"""
    from ipdb._scheduler import RefreshScheduler
    src = DataFilesDirSource("d", tmp_path / "d")
    src._data_files = lambda: [src._path]   # 基类默认钩子的形状:清单=目录
    os.utime(str(src._path / "a.csv"), (OLD, OLD))
    os.utime(str(src._path / "b.csv"), (OLD, OLD))
    # 目录 mtime 保持创建时的真实时钟(远新于 OLD):守卫若失效,读到
    # 的是目录自己的 mtime 而不是 OLD
    with caplog.at_level(logging.WARNING, logger="ipdb._scheduler"):
        m = RefreshScheduler._read_mtime(src)
    assert m == OLD               # 目录内文件 max,不是目录自身 mtime
    assert "lists directory item(s)" in caplog.text
    assert "for d " in caplog.text
    assert any(r.levelno == logging.WARNING for r in caplog.records)


def test_scan_reconcile_ignores_staging_file_landing(alerts_db, tmp_path):
    """#509 验收 4(端到端):目录型源在飞(上一轮已入队、基线已记),
    下载途中暂存件刚落地 → 下一轮 scan() 的 _reconcile 不把它判成
    「下载落地」(任务跟踪与基线保留,退避不被清),更新账本也不多记
    (水位不动,只有种子一条)。改前:_read_mtime 把暂存件算进去,
    mtime 假前进 → reconcile 走「下载落地」分支清跟踪。"""
    src = DataFilesDirSource("d", tmp_path / "d")
    os.utime(str(src._path / "a.csv"), (OLD, OLD))
    os.utime(str(src._path / "b.csv"), (OLD, OLD))
    sch, mgr = _make_scheduler([src])
    # 预置一条已过期的退避(next_attempt=0.0 < now:不拦入队),钉住
    # 「reconcile 不清退避」——旧写法 assert "d" not in sch._backoff 在
    # 变异①(「下载落地」分支做 pop)下也成立,没有判别力(#509 评审
    # 建议改 3)。
    from ipdb._scheduler import _Backoff
    sch._backoff["d"] = _Backoff(fail_count=1, next_attempt=0.0)
    sch.scan(now=NOW)                 # baseline = 声明清单 mtime,入队 t0
    assert "d" in sch._last_task
    src.add_staging()                 # 下载途中:暂存件刚落地
    sch.scan(now=NOW + 1000.0)
    assert "d" in sch._last_task      # 没判成「下载落地」:跟踪保留
    assert "d" in sch._baseline_mtime
    assert "d" in sch._backoff        # 在飞分支不碰退避(变异①会把它 pop 掉)
    assert len(_events_with_hash(alerts_db)) == 1   # 账本只有种子一条


# ── #1574:重启不得对未真成功的源发假「已恢复」──

def test_restart_does_not_fake_recover_fail_alert(alerts_db, tmp_path, monkeypatch):
    """#1574:源连续两次失败、alert_state 登上 (源, 'fail') 后进程重启
    (= 新 RefreshScheduler、内存 _backoff 归零),下一轮扫描里源没有任何
    成功事件——不得判「已恢复」:不发恢复段通知、(源, 'fail') 仍在。"""
    from ipdb import _alerts
    src = _make_src("x", tmp_path, mtime=NOW - 3 * 86400)  # 久未更新:持续 due
    sch, mgr = _make_scheduler([src])
    pushed: list[tuple[str, str]] = []
    monkeypatch.setattr(
        _alerts, "push", lambda title, body, urls=None: pushed.append((title, body)))
    sch.scan(now=NOW)                    # 种子事件 + 入队 t0
    mgr._states["t0"] = "failed"
    sch.scan(now=NOW + 7200.0)           # reconcile:连败 1;退避闸挡住重试
    sch.scan(now=NOW + 14400.0)          # 退避期满:再入队 t1
    mgr._states["t1"] = "failed"
    sch.scan(now=NOW + 28800.0)          # reconcile:连败 2 → 登 (x, 'fail')
    assert ("x", "fail") in _alert_state(alerts_db)

    # ── 重启:同一 alerts db,新调度器,_backoff 全空 ──
    n_pre = len(pushed)                  # 重启前登记轮的推送数
    sch2, mgr2 = _make_scheduler([src])
    sch2.scan(now=NOW + 36000.0)         # 无成功事件(任务未落地、mtime 未变)
    assert ("x", "fail") in _alert_state(alerts_db), \
        "重启后未真成功即删 fail 告警 = #1574 假恢复"
    assert not any("恢复" in title + body for title, body in pushed[n_pre:]), \
        f"重启后发了假恢复通知: {pushed[n_pre:]}"

    # ── #1574 评审 P1:重启后文件被成功重写(预热/手动/批量都算)→
    # 未到期分支 pop 退避,告警清、推「已恢复」,不等调度器自己的任务 ──
    # 用第三个调度器:它对 x 没有在飞跟踪任务,才会走到 scan 的未到期
    # 分支(sch2 上一段刚入队过 t0,会先走 _reconcile 成功路径,测不到
    # 新分支);alert_state 里 fail 行还在,构造时重新播种,next_attempt=0
    # 过得了退避闸。
    n_pre2 = len(pushed)
    sch3, mgr3 = _make_scheduler([src])
    src.set_mtime(NOW + 36000.0 + 600.0)   # 一次真重写:文件变新、未到期
    sch3.scan(now=NOW + 36000.0 + 600.0)
    assert "x" not in sch3._backoff, "未到期分支未 pop 播种退避 = P1 盲区未修"
    assert ("x", "fail") not in _alert_state(alerts_db), \
        "文件被成功重写后 fail 告警仍挂着 = P1 盲区未修"
    assert any("恢复" in title + body for title, body in pushed[n_pre2:]), \
        f"文件被成功重写后未推恢复: {pushed[n_pre2:]}"


def test_restart_then_scheduler_task_success_clears_alert(alerts_db, tmp_path, monkeypatch):
    """#1574 评审 P2-2:重启后调度器自己的任务真成功(文件重写)→ 退避
    整项 pop、(源,'fail') 清、推「已恢复」。"""
    from ipdb import _alerts
    src = _make_src("x", tmp_path, mtime=NOW - 3 * 86400)
    sch, mgr = _make_scheduler([src])
    pushed: list[tuple[str, str]] = []
    monkeypatch.setattr(
        _alerts, "push", lambda title, body, urls=None: pushed.append((title, body)))
    sch.scan(now=NOW)
    mgr._states["t0"] = "failed"
    sch.scan(now=NOW + 7200.0)
    sch.scan(now=NOW + 14400.0)
    mgr._states["t1"] = "failed"
    sch.scan(now=NOW + 28800.0)
    assert ("x", "fail") in _alert_state(alerts_db)

    # 重启:播种后走调度器自己的任务成功路径(_reconcile 成功 pop)
    sch2, mgr2 = _make_scheduler([src])
    n_pre = len(pushed)
    sch2.scan(now=NOW + 36000.0)          # 文件旧、仍 due:入队 t0(新实例)
    mgr2._states["t0"] = "done"
    src.set_mtime(NOW + 36000.0 + 100.0)  # 下载落地:mtime 前进
    sch2.scan(now=NOW + 36000.0 + 600.0)
    assert "x" not in sch2._backoff
    assert ("x", "fail") not in _alert_state(alerts_db)
    assert any("恢复" in title + body for title, body in pushed[n_pre:]), \
        f"调度器任务真成功后未推恢复: {pushed[n_pre:]}"


def test_restart_then_failure_lands_on_4h_ladder(alerts_db, tmp_path, monkeypatch):
    """#1574 评审 P2-1/P2-2:重启 → 再失败 → 播种 2 + 1 = 3,退避落
    4h 梯(_BACKOFF_SECONDS[2]=14400)而非 1h(「重启不清梯」取舍),
    告警仍在、不发恢复。"""
    from ipdb import _alerts
    from ipdb._scheduler import _BACKOFF_SECONDS
    src = _make_src("x", tmp_path, mtime=NOW - 3 * 86400)
    sch, mgr = _make_scheduler([src])
    pushed: list[tuple[str, str]] = []
    monkeypatch.setattr(
    _alerts, "push", lambda title, body, urls=None: pushed.append((title, body)))
    sch.scan(now=NOW)
    mgr._states["t0"] = "failed"
    sch.scan(now=NOW + 7200.0)
    sch.scan(now=NOW + 14400.0)
    mgr._states["t1"] = "failed"
    sch.scan(now=NOW + 28800.0)
    assert ("x", "fail") in _alert_state(alerts_db)

    sch2, mgr2 = _make_scheduler([src])   # 重启:播种 fail_count=2
    sch2.scan(now=NOW + 36000.0)          # 仍 due:入队 t0(新实例)
    mgr2._states["t0"] = "failed"
    sch2.scan(now=NOW + 36000.0 + 600.0)
    b = sch2._backoff["x"]
    assert b.fail_count == 3
    assert b.next_attempt == NOW + 36000.0 + 600.0 + _BACKOFF_SECONDS[2]
    assert ("x", "fail") in _alert_state(alerts_db), \
        "重启后再失败却清了告警 = 假恢复"
    assert not any("恢复" in title + body for title, body in pushed)


# ── #1564 评审 P1 回修:rebuild-only 成功后旧账行不得把源钉在告警线上 ──

def test_rebuild_only_success_clears_fail_alert_despite_ledger_rows(
        alerts_db, tmp_path, monkeypatch):
    """下载成功 → 建库失败×2(账里两条硬失败行,alert_state 登 (x,'fail'))
    → 退避期满 rebuild-only 成功收敛(文件不重写)→ 下一轮快照不得改读
    持久账把旧失败行算成「还在连败」:(x,'fail') 应删、发恢复。
    改前:快照在内存退避 pop 后读 consecutive_failures——「上次成功」锚在
    update_events 的文件重写时刻,而 rebuild-only 成功零新证据不落事件,
    账里仍是 2,恢复分支永不走,每 24h 重发「连续 2 次更新失败」。"""
    from ipdb import _alerts
    src = _make_src("x", tmp_path, mtime=NOW - 3600)   # 文件新鲜(下载已成功)
    flag = {"needs": True}
    sch, mgr = _make_scheduler([src], needs_rebuild=lambda s: flag["needs"])
    pushed: list[tuple[str, str]] = []
    monkeypatch.setattr(
        _alerts, "push", lambda title, body, urls=None: pushed.append((title, body)))
    sch.scan(now=NOW)                        # 种子更新事件 + 建库车道入队 t0
    tid0 = f"t{mgr._next - 1}"
    mgr._states[tid0] = "done"
    mgr._rebuild_only[tid0] = True
    _alerts.record_failure("x", "rebuild", at=NOW + 10, error_text="boom")
    sch.scan(now=NOW + 7200)                 # 建库失败 1(rebuild-only 未收敛)
    sch.scan(now=NOW + 14400)                # 退避期满:入队 t1
    tid1 = f"t{mgr._next - 1}"
    mgr._states[tid1] = "done"
    mgr._rebuild_only[tid1] = True
    _alerts.record_failure("x", "rebuild", at=NOW + 14500, error_text="boom")
    sch.scan(now=NOW + 21600)                # 建库失败 2 → (x, 'fail')
    assert ("x", "fail") in _alert_state(alerts_db)

    n_pre = len(pushed)
    flag["needs"] = False                    # rebuild 收敛 = rebuild-only 成功
    sch.scan(now=NOW + 28800)
    assert "x" not in sch._backoff, "收敛后未清退避"
    assert ("x", "fail") not in _alert_state(alerts_db), \
        "rebuild-only 成功后旧账行把源钉在告警线上 = 评审 P1 回归"
    assert any("恢复" in title + body for title, body in pushed[n_pre:]), \
        f"恢复后未发恢复通知: {pushed[n_pre:]}"


def test_failure_summary_dirty_survives_failed_write(alerts_db, tmp_path, monkeypatch):
    """评审 P2-2:派生件写盘失败不清脏标记——下一轮扫描要重试,而不是
    等下一次新失败/物化触发点。写成功才清(P2-1 同批:无新失败但文件
    超龄也要重写,由 failure_summary_stale 的龄期分支在账测里钉)。"""
    from ipdb import _alerts, _ops_rounds
    monkeypatch.setenv("IP_RADAR_DATA_DIR", str(tmp_path / "data"))
    src = _make_src("y", tmp_path, mtime=NOW)
    sch, mgr = _make_scheduler([src])
    _alerts.record_failure("y", "download", at=NOW, error_text="boom")

    def _boom(*_a, **_k):
        raise RuntimeError("disk full")
    monkeypatch.setattr(_ops_rounds, "write_failure_summary_file", _boom)
    sch.scan(now=NOW + 10)
    assert _alerts.failure_summary_stale() is True, \
        "写盘失败后脏标记被清 = 下一轮不会重试(评审 P2-2 回归)"

    written = []
    monkeypatch.setattr(_ops_rounds, "write_failure_summary_file",
                        lambda *a, **k: written.append(a) or "p")
    sch.scan(now=NOW + 20)
    assert written, "脏标记在位却没重写派生件"
    assert _alerts.failure_summary_stale() is False, "写盘成功后脏标记未清"


# ── #1727:重启播种高度跟账走(设计件 design-1714 §1)──────────────

def test_restart_seeds_height_from_failure_ledger(alerts_db, tmp_path, monkeypatch):
    """#1727(设计件 §1):账里有 4 行硬失败 → 重启播种高度是 4(而非
    下限 2);再败一次落 12h 封顶档,不发假恢复。既有三条重启用例的
    FakeManager 不写账,只盖了「下限 2 + 不发假恢复」——把播种里的
    consecutive_failures 换成恒 0(退回 #1574 写法)时本用例必红。
    """
    from ipdb import _alerts
    from ipdb._scheduler import _BACKOFF_SECONDS
    src = _make_src("x", tmp_path, mtime=NOW - 3 * 86400)  # 久未更新:持续 due
    sch, mgr = _make_scheduler([src])
    pushed: list[tuple[str, str]] = []
    monkeypatch.setattr(
        _alerts, "push", lambda title, body, urls=None: pushed.append((title, body)))
    sch.scan(now=NOW)                    # 种子事件(水位=OLD)+ 入队 t0
    mgr._states["t0"] = "failed"
    sch.scan(now=NOW + 7200.0)
    sch.scan(now=NOW + 14400.0)
    mgr._states["t1"] = "failed"
    sch.scan(now=NOW + 28800.0)          # 连败 2 → 登 (x, 'fail')
    assert ("x", "fail") in _alert_state(alerts_db)

    # 账里写 4 行硬失败(4 个不同 task_id,at 晚于该源最后一条
    # update_events 的种子水位 OLD —— consecutive_failures 的「上次成功」
    # 锚是 update_events 末行)
    for i in range(4):
        _alerts.record_failure("x", "rebuild", at=NOW + 100.0 + i,
                               error_text="rebuild stalled",
                               task_id=f"ledger-{i}")

    # 重启:播种高度 = max(下限 2, 账 4 行) = 4
    sch2, mgr2 = _make_scheduler([src])
    b = sch2._backoff["x"]
    assert b.fail_count == 4, \
        f"播种高度未跟账走(得 {b.fail_count},账里 4 行)——播种读数被改回 0 时本行红"
    assert b.next_attempt == 0.0         # 不改重试节奏:首轮立即到期

    # 再败一次:5 → 落 12h 封顶档(_BACKOFF_SECONDS[-1]),告警仍在、无恢复
    n_pre = len(pushed)
    sch2.scan(now=NOW + 36000.0)         # 仍 due:入队 t0(新实例)
    mgr2._states["t0"] = "failed"
    sch2.scan(now=NOW + 36000.0 + 600.0)
    b2 = sch2._backoff["x"]
    assert b2.fail_count == 5
    assert b2.next_attempt == NOW + 36000.0 + 600.0 + _BACKOFF_SECONDS[-1]
    assert ("x", "fail") in _alert_state(alerts_db), "再失败却清了告警 = 假恢复"
    assert not any("恢复" in title + body for title, body in pushed[n_pre:])
