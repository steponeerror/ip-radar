"""rebuild_log_export 的行为钉子测试(#2220):两族配对取主腿、无 event
老式行按 committed、失败事件只计数不进源、时区分桶、坏行忽略、空日志
报零并带 J8 线。

跑法:cwd=backend(或仓根跑 pytest scripts)。
"""
import calendar
import importlib.util
import json
import sys
import time
from pathlib import Path

_SCRIPTS = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location(
    "rebuild_log_export", _SCRIPTS / "rebuild_log_export.py")
rle = importlib.util.module_from_spec(_spec)
sys.modules.setdefault("rebuild_log_export", rle)
_spec.loader.exec_module(rle)


def _ts_utc(y, m, d, hh, mm=0, ss=0) -> float:
    return calendar.timegm((y, m, d, hh, mm, ss, 0, 0, 0))


def _write_log(tmp_path: Path, lines: list) -> str:
    p = tmp_path / "rebuild-log.ndjson"
    p.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return str(p)


def _fixture_lines() -> list:
    # 源 a 一次重建两族(同 run);源 b 老式行无 event;源 c/d 失败事件;末尾半行
    t_a = _ts_utc(2026, 12, 8, 12, 0, 0)
    return [
        json.dumps({"event": "committed", "source": "a", "store": "a.lmdb", "run": 100.0,
                    "family": 4, "epoch": 7, "records": 10, "keys": 9,
                    "ts": t_a + 30.0, "elapsed_s": 30.0, "build_s": 20.0, "commit_s": 5.0}),
        json.dumps({"event": "committed", "source": "a", "store": "a.v6.lmdb", "run": 100.0,
                    "family": 6, "epoch": 5, "records": 4, "keys": 4,
                    "ts": t_a + 40.0, "elapsed_s": 40.0, "build_s": 12.0, "commit_s": 3.0}),
        json.dumps({"source": "b", "store": "b.lmdb", "run": 200.0,
                    "family": 4, "epoch": 3, "records": 2, "keys": 2,
                    "ts": _ts_utc(2026, 12, 8, 23, 30, 0),
                    "elapsed_s": 10.0, "build_s": 6.0, "commit_s": 2.0}),
        json.dumps({"event": "download_failed", "source": "c", "host": "h", "status": "E",
                    "retries": 3, "ts": _ts_utc(2026, 12, 9, 1, 0, 0)}),
        json.dumps({"event": "rebuild_failed", "source": "d", "status": "ValueError",
                    "exit_code": None, "ts": _ts_utc(2026, 12, 9, 2, 0, 0)}),
        '{"event": "committed", "source": "e", "run": 3',
    ]


def _run_export(log: str, tmp_path: Path, tz: str = "UTC"):
    out = tmp_path / "export.json"
    md = tmp_path / "export.md"
    rle.main(["summary", "--log", log, "--tz", tz,
              "--out", str(out), "--md", str(md)])
    return json.loads(out.read_text(encoding="utf-8")), md.read_text(encoding="utf-8")


def test_run_pairs_families_and_uses_main_leg(tmp_path):
    lines = _fixture_lines()
    log = _write_log(tmp_path, [lines[0], lines[1]])
    summary, _md = _run_export(log, tmp_path)
    assert summary["sources"]["a"]["runs"] == 1
    assert summary["sources"]["a"]["build_s_total"] == 20.0  # 主腿,不是 20 + 12
    assert summary["sources"]["a"]["commit_s_total"] == 8.0
    assert summary["sources"]["a"]["wall_s_total"] == 40.0  # 取最大,不相加
    assert summary["sources"]["a"]["other_s_total"] == 30.0  # v4: 5;v6: 25
    assert summary["sources"]["a"]["records_last"] == 14 and summary["sources"]["a"]["keys_last"] == 13


def test_rows_without_event_count_as_committed(tmp_path):
    lines = _fixture_lines()
    log = _write_log(tmp_path, [lines[2]])
    summary, _md = _run_export(log, tmp_path)
    assert "b" in summary["sources"] and summary["sources"]["b"]["runs"] == 1


def test_failed_events_counted_not_summed(tmp_path):
    lines = _fixture_lines()
    log = _write_log(tmp_path, [lines[0], lines[1], lines[2], lines[3], lines[4]])
    summary, _md = _run_export(log, tmp_path)
    assert summary["events"] == {"committed": 3, "download_failed": 1, "rebuild_failed": 1}
    assert "c" not in summary["sources"] and "d" not in summary["sources"]


def test_daily_buckets_follow_tz(tmp_path):
    lines = _fixture_lines()
    log = _write_log(tmp_path, [lines[2]])
    utc, _ = _run_export(log, tmp_path, tz="UTC")
    assert list(utc["daily"]) == ["2026-12-08"]
    berlin, _ = _run_export(log, tmp_path, tz="Europe/Berlin")
    assert list(berlin["daily"]) == ["2026-12-09"]  # 12 月柏林 = UTC+1
    fixed, _ = _run_export(log, tmp_path, tz="+01:00")
    assert list(fixed["daily"]) == list(berlin["daily"])


def test_bad_lines_counted_and_ignored(tmp_path):
    lines = _fixture_lines()
    log = _write_log(tmp_path, lines)
    summary, _md = _run_export(log, tmp_path)
    assert summary["bad_lines"] == 1
    assert summary["events"]["committed"] == 3
    assert "e" not in summary["sources"]


def test_empty_log_reports_zero_and_j8_line(tmp_path):
    log = _write_log(tmp_path, [])
    summary, md = _run_export(log, tmp_path)
    assert summary["runs"] == 0 and summary["sources"] == {}
    assert summary["peak_day_ratio"] == 0.0
    assert summary["j8_ok"] is True
    assert "43,200" in md
