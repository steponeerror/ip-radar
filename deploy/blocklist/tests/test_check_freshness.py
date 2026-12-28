"""#2135 U1b —— 断更告警改读 status.json。

判旧规则:读不出来 / available 假 / last_attempt.error 非空 /
finished_at 超 --max-age-h → 告警;正在扫(started_at 不到 8h)不告警,
超 8h 告警。注入缝 notify / now_fn / run_fn 都不打下划线,monkeypatch
即叮。state 文件当天不重发、原子写(沿用公开仓 #448 的逻辑)。"""
import json
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

import check_freshness as cf     # noqa: E402

NOW = datetime(2026, 12, 28, 23, 30, tzinfo=timezone.utc)


def _iso(dt):
    return dt.isoformat()


def _doc(*, available=True, error=None, started_ago_h=0.5,
         finished_ago_h=None):
    last = {"started_at": _iso(NOW - timedelta(hours=started_ago_h)),
            "finished_at": None if finished_ago_h is None else
            _iso(NOW - timedelta(hours=finished_ago_h)),
            "ok": error is None and finished_ago_h is not None,
            "stage": "status", "error": error}
    return {"schema": 1, "available": available, "error": None,
            "last_attempt": last, "table": {"date": "2026-12-28"}}


@pytest.fixture
def env(monkeypatch, tmp_path):
    """钉住钟与推送;run_fn 缺省不给(docker 不该被真调)。"""
    monkeypatch.setattr(cf, "now_fn", lambda: NOW)
    sent = []
    monkeypatch.setattr(cf, "notify",
                        lambda title, body: sent.append((title, body))
                        or True)
    return {"sent": sent, "state": tmp_path / "state.json"}


def _write_status(tmp_path, doc):
    p = tmp_path / "blocklist-units" / "status.json"
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(doc), encoding="utf-8")
    return p


# ── 新鲜:不告警 ──

def test_fresh_status_stays_silent(env, tmp_path):
    rc = cf.main(["--status", str(_write_status(tmp_path, _doc())),
                  "--state", str(env["state"])])
    assert rc == 0
    assert env["sent"] == []
    assert not env["state"].exists()


def test_finished_within_max_age_stays_silent(env, tmp_path):
    doc = _doc(finished_ago_h=10)
    rc = cf.main(["--status", str(_write_status(tmp_path, doc)),
                  "--state", str(env["state"]), "--max-age-h", "36"])
    assert rc == 0 and env["sent"] == []


# ── 过期 / 残缺:告警 ──

def test_finished_too_old_alerts(env, tmp_path):
    doc = _doc(finished_ago_h=40)
    rc = cf.main(["--status", str(_write_status(tmp_path, doc)),
                  "--state", str(env["state"])])
    assert rc == 0
    (title, body) = env["sent"][0]
    assert title == "IP 清单表断更"
    assert "40.0h" in body and "管理后台的导出会拿到旧表" in body
    assert "journalctl -u ipradar-blocklist-scan.service" in body
    assert "systemctl start ipradar-blocklist-scan.service" in body
    assert env["state"].exists()


def test_unreadable_status_counts_as_stale(env, tmp_path):
    rc = cf.main(["--status", str(tmp_path / "nope" / "status.json"),
                  "--state", str(env["state"])])
    assert rc == 0
    assert "读不到" in env["sent"][0][1]


def test_corrupt_json_counts_as_stale(env, tmp_path):
    p = tmp_path / "blocklist-units" / "status.json"
    p.parent.mkdir(parents=True)
    p.write_text("{broken", encoding="utf-8")
    rc = cf.main(["--status", str(p), "--state", str(env["state"])])
    assert rc == 0 and "解析不了" in env["sent"][0][1]


def test_last_attempt_null_alerts_instead_of_crashing(env, tmp_path):
    # review-2145 F2 / OCR-2145-2:last_attempt=null 不得炸出 traceback,
    # 按「读不出来 = 过期」告警
    doc = {"schema": 1, "available": True, "error": None,
           "last_attempt": None, "table": None}
    rc = cf.main(["--status", str(_write_status(tmp_path, doc)),
                  "--state", str(env["state"])])
    assert rc == 0
    assert "解析不了" in env["sent"][0][1]


def test_available_false_alerts(env, tmp_path):
    doc = _doc(available=False, started_ago_h=2)
    rc = cf.main(["--status", str(_write_status(tmp_path, doc)),
                  "--state", str(env["state"])])
    assert rc == 0
    assert "available 是假" in env["sent"][0][1]


def test_last_attempt_error_alerts_with_reason(env, tmp_path):
    doc = _doc(available=False, error="[scan] 内存超了", started_ago_h=2)
    rc = cf.main(["--status", str(_write_status(tmp_path, doc)),
                  "--state", str(env["state"])])
    assert rc == 0
    assert "上一轮失败:[scan] 内存超了" in env["sent"][0][1]


# ── 正在扫:8 小时线 ──

def test_scanning_under_eight_hours_stays_silent(env, tmp_path):
    doc = _doc(started_ago_h=3, finished_ago_h=None)
    rc = cf.main(["--status", str(_write_status(tmp_path, doc)),
                  "--state", str(env["state"])])
    assert rc == 0 and env["sent"] == []


def test_scanning_over_eight_hours_alerts(env, tmp_path):
    doc = _doc(started_ago_h=9, finished_ago_h=None)
    rc = cf.main(["--status", str(_write_status(tmp_path, doc)),
                  "--state", str(env["state"])])
    assert rc == 0
    assert "疑似卡住" in env["sent"][0][1]


# ── 当天不重发 / 推送失败不写 state ──

def test_same_day_no_resent(env, tmp_path):
    p = _write_status(tmp_path, _doc(finished_ago_h=40))
    argv = ["--status", str(p), "--state", str(env["state"])]
    assert cf.main(argv) == 0
    assert len(env["sent"]) == 1
    assert cf.main(argv) == 0          # 第二次:已告警过,不再发
    assert len(env["sent"]) == 1


def test_push_failure_returns_1_and_keeps_state_unset(env, monkeypatch,
                                                      tmp_path):
    _write_status(tmp_path, _doc(finished_ago_h=40))
    monkeypatch.setattr(cf, "notify", lambda title, body: False)
    rc = cf.main(["--status", str(tmp_path / "blocklist-units" / "status.json"),
                  "--state", str(env["state"])])
    assert rc == 1
    assert not env["state"].exists()


# ── 状态文件原子写 ──

def test_state_written_atomically(env, tmp_path, monkeypatch):
    p = _write_status(tmp_path, _doc(finished_ago_h=40))
    seen = {}

    real_replace = os.replace

    def spy_replace(src, dst):
        seen["tmp"] = Path(src)
        seen["dst"] = Path(dst)
        return real_replace(src, dst)

    monkeypatch.setattr(cf.os, "replace", spy_replace)
    cf.main(["--status", str(p), "--state", str(env["state"])])
    assert seen["dst"] == env["state"]
    assert seen["tmp"].suffix == ".tmp"        # 经临时文件换名,不是直写
    assert json.loads(env["state"].read_text())["last_alert"] == "2026-12-28"


# ── --status 缺省:run_fn 取挂载点 ──

class _Proc:
    def __init__(self, rc=0, out="", err=""):
        self.returncode, self.stdout, self.stderr = rc, out, err


def test_default_status_path_via_run_fn(env, tmp_path, monkeypatch):
    mount = tmp_path          # 挂载点恰好就是 tmp_path,拼出来的路径能读到
    doc_path = _write_status(tmp_path, _doc())
    commands = []

    def fake_run(cmd):
        commands.append(cmd)
        if cmd[0] == "docker":
            return _Proc(out=f"{mount}\n")
        if cmd[0] == "journalctl":
            return _Proc(out="Dec 28 line1\n")
        raise AssertionError(cmd)

    monkeypatch.setattr(cf, "run_fn", fake_run)
    rc = cf.main(["--state", str(env["state"])])
    assert rc == 0
    assert commands[0][:2] == ["docker", "volume"]
    assert "ip-lookup-tool_ipradar-data" in commands[0]
    # 挂载点 + blocklist-units/status.json 拼出来的正是那份文件
    assert commands[0][-2] == "--format"
    assert doc_path == mount / "blocklist-units" / "status.json"
    # 状态新鲜,连 journalctl 都不用调
    assert len(commands) == 1


def test_run_fn_failure_alerts_with_reason(env, tmp_path, monkeypatch):
    def fake_run(cmd):
        if cmd[0] == "docker":
            return _Proc(rc=1, err="No such volume")
        raise AssertionError(cmd)

    monkeypatch.setattr(cf, "run_fn", fake_run)
    rc = cf.main(["--state", str(env["state"])])
    assert rc == 0
    assert "docker volume inspect 退出 1" in env["sent"][0][1]
    assert "No such volume" in env["sent"][0][1]


def test_run_fn_timeout_alerts_with_reason(env, tmp_path, monkeypatch):
    def fake_run(cmd):
        raise TimeoutError("10s")

    monkeypatch.setattr(cf, "run_fn", fake_run)
    rc = cf.main(["--state", str(env["state"])])
    assert rc == 0
    assert "docker volume inspect 失败" in env["sent"][0][1]


def test_env_volume_override(env, tmp_path, monkeypatch):
    seen = {}
    _write_status(tmp_path, _doc())          # status 新鲜,不触发 journalctl

    def fake_run(cmd):
        seen["cmd"] = cmd
        return _Proc(out=f"{tmp_path}\n")     # 挂载点 = tmp_path

    monkeypatch.setattr(cf, "run_fn", fake_run)
    monkeypatch.setenv("IPRADAR_DATA_VOLUME", "other-volume")
    cf.main(["--state", str(env["state"])])
    assert "other-volume" in seen["cmd"]
