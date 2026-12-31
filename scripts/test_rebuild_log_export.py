"""rebuild_log_export 的行为钉子测试(#2220):两族配对取主腿、无 event
老式行按 committed、失败事件只计数不进源、时区分桶(--tz 坏值退 2、负偏移
分桶)、坏行忽略(半行 / 非对象 / event null 计 bad_lines)、空日志报零并带
J8 线(stdout 也带「j8_ok=None(无数据)」)、--lanes 非正退 2、stdout 每车道
ratio 与 JSON 的 peak_day_ratio 两个量、--since/--until 严格 %Y-%m-%d 校验退 2
与非定宽日期归一后再筛、--until 一侧同样有钉。

跑法:cwd=backend(或仓根跑 pytest scripts)。
"""
import calendar
import importlib.util
import json
import sys
from pathlib import Path

import pytest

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


def _run_export(log: str, tmp_path: Path, tz: str = "UTC", lanes: str | None = None):
    out = tmp_path / "export.json"
    md = tmp_path / "export.md"
    argv = ["summary", "--log", log, "--tz", tz]
    if lanes is not None:
        argv += ["--lanes", lanes]
    argv += ["--out", str(out), "--md", str(md)]
    rle.main(argv)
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


def test_empty_log_reports_zero_and_j8_line(tmp_path, capsys):
    # 无数据不许报清白(AGENTS 原语 2):j8_ok = None,不是 True;stdout 的
    # 回退文案要带「(无数据)」括注,不许裸打 None
    log = _write_log(tmp_path, [])
    summary, md = _run_export(log, tmp_path)
    assert summary["runs"] == 0 and summary["sources"] == {}
    assert summary["peak_day_ratio"] == 0.0
    assert summary["j8_ok"] is None
    assert "43,200" in md
    assert "j8_ok=None(无数据)" in capsys.readouterr().out


def test_lanes_rejects_non_positive(tmp_path):
    log = _write_log(tmp_path, [])
    out = tmp_path / "o.json"
    for v in ("0", "-1", "abc"):
        with pytest.raises(SystemExit) as ei:
            rle.main(["summary", "--log", log, "--tz", "UTC", "--lanes", v,
                      "--out", str(out)])
        assert ei.value.code == 2


def test_bad_tz_exits_2_and_negative_offset_buckets(tmp_path):
    # ts = 2026-12-09 03:00 UTC;UTC 分到 12-09,−05:00 分到 12-08(前一日 22:00)
    line = json.dumps({"event": "committed", "source": "x", "store": "x.lmdb", "run": 1.0,
                       "family": 4, "epoch": 1, "records": 1, "keys": 1,
                       "ts": _ts_utc(2026, 12, 9, 3, 0, 0),
                       "elapsed_s": 10.0, "build_s": 6.0, "commit_s": 2.0})
    log = _write_log(tmp_path, [line])
    out = tmp_path / "o.json"
    for bad in ("+ab:00", "NoSuch/Zone_Xyz"):
        with pytest.raises(SystemExit) as ei:
            rle.main(["summary", "--log", log, "--tz", bad, "--out", str(out)])
        assert ei.value.code == 2
    utc, _ = _run_export(log, tmp_path, tz="UTC")
    assert list(utc["daily"]) == ["2026-12-09"]
    out2 = tmp_path / "o2.json"
    rle.main(["summary", "--log", log, "--tz=-05:00", "--out", str(out2)])
    fixed = json.loads(out2.read_text(encoding="utf-8"))
    assert list(fixed["daily"]) == ["2026-12-08"]


def test_bad_since_exits_2(tmp_path):
    # --since 与 --until 走同一个校验循环,两侧都得有钉
    log = _write_log(tmp_path, [])
    out = tmp_path / "o.json"
    for flag in ("--since", "--until"):
        for bad in ("2026/12/01", "20261231", "2026-W01-1"):
            # 严格 %Y-%m-%d:紧凑式 / 周日期不许静默穿透去和 %Y-%m-%d 字符串比字典序
            with pytest.raises(SystemExit) as ei:
                rle.main(["summary", "--log", log, "--tz", "UTC",
                          flag, bad, "--out", str(out)])
            assert ei.value.code == 2


def test_stdout_ratio_is_per_lane_and_matches_json(tmp_path, capsys):
    # peak_wall = 60,000,lanes=2:stdout 的每车道折算 = 60000/2/43200;JSON 的
    # peak_day_ratio 不除 lanes(任务书 §4.2.5),两个量不同名不同值
    big = json.dumps({"event": "committed", "source": "big", "store": "b.lmdb", "run": 1.0,
                      "family": 4, "epoch": 1, "records": 1, "keys": 1,
                      "ts": _ts_utc(2026, 12, 8, 12), "elapsed_s": 60000.0,
                      "build_s": 1000.0, "commit_s": 500.0})
    log = _write_log(tmp_path, [big])
    summary, _md = _run_export(log, tmp_path, lanes="2")
    text = capsys.readouterr().out
    want = 60000.0 / 2 / 43200.0
    assert f"peak_per_lane_ratio={want:.3f}" in text
    assert "j8_ok=True" in text
    assert summary["peak_day_ratio"] == 60000.0 / 43200.0


def test_loose_since_date_is_normalized_not_silent(tmp_path):
    # strptime 收非定宽「2026-1-5」;必须归一到定宽再去字典序筛,
    # 否则 2026-01-06 的行会被静默丢掉(OCR-2238-r2-1)
    line = json.dumps({"event": "committed", "source": "n", "store": "n.lmdb", "run": 1.0,
                       "family": 4, "epoch": 1, "records": 1, "keys": 1,
                       "ts": _ts_utc(2026, 1, 6, 12),
                       "elapsed_s": 10.0, "build_s": 6.0, "commit_s": 2.0})
    log = _write_log(tmp_path, [line])
    out = tmp_path / "o.json"
    rle.main(["summary", "--log", log, "--tz", "UTC",
              "--since", "2026-1-5", "--out", str(out)])
    assert json.loads(out.read_text(encoding="utf-8"))["runs"] == 1
    # --until 同样要归一(行 ts = 2026-01-06,被 01-05 的 until 筛掉 → 0,
    # 不归一会被字典序静默放行 → 1)
    out2 = tmp_path / "o2.json"
    rle.main(["summary", "--log", log, "--tz", "UTC",
              "--until", "2026-1-5", "--out", str(out2)])
    assert json.loads(out2.read_text(encoding="utf-8"))["runs"] == 0


def test_non_object_and_null_event_lines_counted_bad(tmp_path):
    # 合法 JSON 但非对象(null / 数字)、event 为 null:计 bad_lines,不许崩
    log = _write_log(tmp_path, ["null", "42", '{"event": null}'])
    summary, _md = _run_export(log, tmp_path)
    assert summary["bad_lines"] == 3
    assert summary["events"] == {}
