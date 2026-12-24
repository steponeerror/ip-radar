"""#1987 / #1988:重建子进程静默长段的心跳行、停顿线 kill 留痕、失败归类。

- #1987 心跳节流:`heartbeat_stage` 时间节流(≥30s 一行,测试里把间隔
  调短),payload 带阶段名与累计行数;无 sink(非子进程车道)为 no-op。
- #1987 停顿线:心跳行 `STAGE <name> <rows>`(三词)被父进程当成进度
  (task.stage 落阶段名);kill 时留痕一行(stage / 最后一条输出 / 距今)。
- #1987 归类:「重建停顿」从 memory 挪进 timeout(慢而合法被杀 ≠ 内存
  问题,facts-1987:9 次中止没有一次是真卡死)。
- #1988 归类:OTX / ransomware_live 新文案 `payload lacks` 与
  `not a valid payload` 落 parse(review-1986 P2-5,同 #1965 类)。
"""
import subprocess
import sys
import time

from ipdb._fail_classify import classify_failure
from ipdb._sources import _lmdb

from tests._declared_helpers import declared_cls
from tests.core.test_rebuild_subprocess import (
    _make_manager,
    _PopenIntercept,
    _wait_terminal,
)

GreensnowSource = declared_cls("greensnow")


def test_heartbeat_stage_throttles_and_carries_stage_and_rows(monkeypatch):
    """节流:间隔内至多一行;payload = 「<阶段名> <累计行数>」,经 sink
    发出后在子进程里成为 `STAGE <阶段名> <行数>`(修前两段循环零输出)。"""
    seen = []
    prev = _lmdb.set_stage_sink(seen.append)
    try:
        _lmdb.heartbeat_stage("keys-spill", 10, interval_s=0.05)
        _lmdb.heartbeat_stage("keys-spill", 11, interval_s=0.05)  # 间隔内:吞掉
        time.sleep(0.06)
        _lmdb.heartbeat_stage("keys-spill", 12, interval_s=0.05)  # 过间隔:再发
    finally:
        _lmdb.set_stage_sink(prev)
    assert seen == ["keys-spill 10", "keys-spill 12"]


def test_heartbeat_stage_silent_without_sink(capsys):
    """无 sink(父进程车道 / pool worker)= no-op,不污染 stdout。"""
    _lmdb.set_stage_sink(None)
    try:
        _lmdb.heartbeat_stage("archive", 5)
    finally:
        _lmdb.set_stage_sink(None)
    assert capsys.readouterr().out == ""


def test_stage_heartbeat_line_is_progress_and_kill_trace_logged(
        tmp_path, monkeypatch, caplog):
    """假子进程先打一行心跳 `STAGE keys-spill 123` 再永眠,静默线 0.1 分
    触发 failed。断言:①心跳行被当成进度(task.stage = keys-spill;
    修前三词 STAGE 行被解析器无视 → 红);②kill 留痕一行含最后一条输出
    原文与静默秒数(修前只有「重建停顿:…」一行 → 红)。"""
    monkeypatch.setenv("IP_RADAR_REBUILD_SUBPROCESS", "1")
    monkeypatch.setenv("IP_RADAR_REBUILD_QUIET_MAX_MIN", "0.1")
    icpt = _PopenIntercept([
        sys.executable, "-c",
        "print('STAGE keys-spill 123', flush=True); "
        "import time; time.sleep(600)"])
    monkeypatch.setattr(subprocess, "Popen", icpt)
    raw = tmp_path / "greensnow.txt"
    raw.write_text("x")
    mgr = _make_manager({"greensnow": GreensnowSource(tmp_path)})
    task = mgr.enqueue_one_detached("greensnow", rebuild_only=True)
    try:
        assert _wait_terminal(mgr, task, timeout=30) == "failed"
        assert task.stage == "keys-spill"
        trace = [r.getMessage() for r in caplog.records
                 if "last_output=" in r.getMessage()]
        assert any("stage=keys-spill" in m
                   and "last_output='STAGE keys-spill 123'" in m
                   and "quiet=" in m for m in trace), trace
    finally:
        for p in icpt.procs:
            if p.poll() is None:
                p.kill()


# ── #1987:失败归类 ──


def test_rebuild_stall_classified_timeout_not_memory():
    """「重建停顿」= 超过静默阈值被杀(慢而合法),不再落 memory 假冒
    内存问题(facts-1987 §1:db-status 两条 category=memory 误导)。"""
    assert classify_failure("rebuild", None, "rebuild",
                            "重建停顿:最后一条输出在 60 分钟前") \
        == ("timeout", None)


def test_rebuild_aborted_still_memory():
    """同类别既有文案不受影响:RebuildAborted(真内存守卫)仍归 memory。"""
    assert classify_failure("rebuild", "RebuildAborted", "rebuild",
                            "rebuild aborted: low memory") == ("memory", None)


# ── #1988:OTX / ransomware_live 新文案 ──


def test_payload_lacks_and_not_a_valid_payload_classified_parse():
    assert classify_failure(
        "download", None, "download",
        "otx: page 1 failed — payload lacks 'results' "
        "(bad OTX_API_KEY / WAF / outage)") == ("parse", None)
    assert classify_failure(
        "download", None, "download",
        "otx: page 3 not a valid payload after retry (payload lacks "
        "'results'); nothing written, next run refetches the same "
        "window") == ("parse", None)
    assert classify_failure(
        "download", None, "download",
        "ransomware_live: payload lacks an 'objects' list") == ("parse", None)
