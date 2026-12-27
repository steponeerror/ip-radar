"""_ops_cron_feed(cron 车道 itemize 推送补喂 CLI)测试(#1580)。

编排面(#1580 C3;所有者 2026-12-20 裁「先补推送」):生产定时轮由
deploy/ops-cron-v2.sh 直跑 node 引擎,不经 backend → after_round 唯一挂点
(backend 车道 round_ok)在生产不生效。本模块 = cron 尾步补喂:找最新已
收口 health 轮调 after_round(幂等闸在 after_round 内,两车道共闸)。
钉面:最新轮选择律 / 标记幂等跳过 / 无清单跳过 / dry-run 零落盘 /
fail-open 恒 exit 0。
"""
import json

from ipdb import _ops_cron_feed, _ops_store, _ops_notify

import pytest

from test_ops_notify import KEYGEN, _write_manifest, _row


@pytest.fixture
def ops_env(tmp_path, monkeypatch):
    monkeypatch.setenv("IP_RADAR_DATA_DIR", str(tmp_path))
    _ops_store.init_ops_tree()
    return tmp_path


def _write_state(ops_root, round_id: str, status: str) -> None:
    d = _ops_store.ops_root() / "rounds" / round_id
    d.mkdir(parents=True, exist_ok=True)
    (d / "state.json").write_text(
        json.dumps({"round_id": round_id, "status": status}), encoding="utf-8")


def _latest(ops_root):
    return _ops_cron_feed.latest_completed_health_round(
        _ops_store.ops_root() / "rounds")


# ── 最新轮选择律 ──

def test_latest_completed_health_round_picks_lexicographic_latest(ops_env):
    root = ops_env / "rounds"
    _write_state(ops_env, "2026-12-19-0330-health", "failed")
    _write_state(ops_env, "2026-12-20-0330-health", "completed")
    assert _latest(ops_env) == "2026-12-20-0330-health"


def test_latest_completed_skips_failed_and_replay_suffix_ok(ops_env):
    root = ops_env / "rounds"
    _write_state(ops_env, "2026-12-20-0330-health-r2", "completed")
    _write_state(ops_env, "2026-12-20-1130-health", "failed")
    assert _latest(ops_env) == "2026-12-20-0330-health-r2"


def test_latest_completed_none_when_no_health_rounds(ops_env):
    root = ops_env / "rounds"
    _write_state(ops_env, "2026-12-20-0330-discover", "completed")
    assert _latest(ops_env) is None


def test_latest_completed_missing_state_mirror_skipped(ops_env):
    # round-fail-alert latestHealthRound 同律:只认终态镜像在场的轮
    (ops_env / "rounds" / "2026-12-20-0330-health").mkdir(parents=True)
    assert _latest(ops_env) is None


# ── main 编排(fail-open 恒 0;输出一行可读)──

def _run_main(monkeypatch, dry=None):
    lines = []
    if dry is not None:
        monkeypatch.setenv("IP_RADAR_ITEMIZE_FEED_DRY_RUN", dry)
    else:
        monkeypatch.delenv("IP_RADAR_ITEMIZE_FEED_DRY_RUN", raising=False)
    rc = _ops_cron_feed.main(log=lines.append)
    return rc, lines


def test_main_feeds_latest_round_and_reports_one_line(ops_env, monkeypatch):
    _write_state(ops_env, "2026-12-20-0330-health", "completed")
    _write_manifest("2026-12-20-0330-health", [_row(KEYGEN, "created")])
    rc, lines = _run_main(monkeypatch)
    assert rc == 0
    assert len(lines) == 1
    assert "2026-12-20-0330-health" in lines[0]
    # 补喂真的发生:标记已落(after_round 幂等闸)
    assert (_ops_store.ops_root() / "rounds" / "2026-12-20-0330-health"
            / _ops_notify._ITEMIZE_ALERT_MARKER).is_file()


def test_main_skips_marker_present(ops_env, monkeypatch):
    rid = "2026-12-20-0330-health"
    _write_state(ops_env, rid, "completed")
    _write_manifest(rid, [_row(KEYGEN, "created")])
    (_ops_store.ops_root() / "rounds" / rid
     / _ops_notify._ITEMIZE_ALERT_MARKER).write_text(
        '{"phase": "emitted"}', encoding="utf-8")
    rc, lines = _run_main(monkeypatch)
    assert rc == 0
    assert "skip" in lines[0] and rid in lines[0]


def test_main_skips_without_manifest(ops_env, monkeypatch):
    rid = "2026-12-20-0330-health"
    _write_state(ops_env, rid, "completed")
    rc, lines = _run_main(monkeypatch)
    assert rc == 0
    assert "skip" in lines[0]


def test_main_dry_run_reports_without_feeding(ops_env, monkeypatch):
    rid = "2026-12-20-0330-health"
    _write_state(ops_env, rid, "completed")
    _write_manifest(rid, [_row(KEYGEN, "created"),
                          _row(KEYGEN, "deduped", echo=True)])
    rc, lines = _run_main(monkeypatch, dry="1")
    assert rc == 0
    assert "dry-run" in lines[0] and rid in lines[0]
    # dry-run 零落盘:无标记、无状态面写
    assert not (_ops_store.ops_root() / "rounds" / rid
                / _ops_notify._ITEMIZE_ALERT_MARKER).exists()


def test_main_no_completed_round_reports_skip(ops_env, monkeypatch):
    rc, lines = _run_main(monkeypatch)
    assert rc == 0
    assert len(lines) == 1


def test_main_fail_open_on_internal_error(ops_env, monkeypatch):
    # 内部故障(找轮抛错)不外抛:一行留痕 + 恒 exit 0(fail-open,#1578 判例)
    monkeypatch.setattr(_ops_cron_feed, "latest_completed_health_round",
                        lambda *a, **k: (_ for _ in ()).throw(RuntimeError("boom")))
    rc, lines = _run_main(monkeypatch)
    assert rc == 0
    assert len(lines) == 1 and "boom" in lines[0]


# ── 日志按标记实况分路径(#1712 评审 P1-1:不再无条件报 fed)──

def test_main_reports_missing_marker_when_after_round_silent(ops_env, monkeypatch):
    # after_round 内部异常被吞后返回 [] 且不落标记 → 日志必须报「未落标记」,
    # 不能冒充 fed(评审给的证红路径:让 after_round 静默空返)
    rid = "2026-12-20-0330-health"
    _write_state(ops_env, rid, "completed")
    _write_manifest(rid, [_row(KEYGEN, "created")])
    monkeypatch.setattr(_ops_cron_feed._ops_notify, "after_round",
                        lambda *a, **k: [])
    rc, lines = _run_main(monkeypatch)
    assert rc == 0
    assert "未落标记" in lines[0]


def test_main_reports_echo_round_zero_feed(ops_env, monkeypatch):
    rid = "2026-12-20-0330-health"
    _write_state(ops_env, rid, "completed")
    _write_manifest(rid, [_row(KEYGEN, "created", echo=True)])
    rc, lines = _run_main(monkeypatch)
    assert rc == 0
    assert "回声轮零喂" in lines[0]
    # 标记已落(回声轮也落,后续窗 skip)
    assert (_ops_store.ops_root() / "rounds" / rid
            / _ops_notify._ITEMIZE_ALERT_MARKER).is_file()


def test_main_reports_zero_push_send_fail_face(ops_env, monkeypatch):
    # 推后标记 note=fed:0(推送 0 条:发送失败退避或真零推)→ 日志如实报
    # 「推 0 条」并指向 warning,不写「推送 0 条(幂等闸已落)」式含混面
    rid = "2026-12-20-0330-health"
    _write_state(ops_env, rid, "completed")
    _write_manifest(rid, [_row(KEYGEN, "created")])

    def _fake_after_round(round_id, round_type, *, deliver=None):
        # 模拟「推送 0 条但标记已落 fed:0」:发送失败退避/真零推都落这相
        (_ops_store.ops_root() / "rounds" / rid
         / _ops_notify._ITEMIZE_ALERT_MARKER).write_text(
            '{"phase": "emitted", "note": "fed:0"}', encoding="utf-8")
        return []
    monkeypatch.setattr(_ops_cron_feed._ops_notify, "after_round",
                        _fake_after_round)
    rc, lines = _run_main(monkeypatch)
    assert rc == 0
    assert "推 0 条" in lines[0] and "退避" in lines[0]
