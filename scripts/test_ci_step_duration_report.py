"""ci_step_duration_report 纯函数单测(#1594;API 调用 mock,保持轻)。"""

import ci_step_duration_report as m


def test_step_seconds_parses_start_end():
    step = {"name": "npm ci", "started_at": "2026-12-20T00:00:00Z",
            "completed_at": "2026-12-20T00:01:30Z"}
    assert m.step_seconds(step) == 90.0


def test_step_seconds_missing_timing_returns_none():
    # skipped / 未跑到的 step 没有起止时间,不记(无证据即无话)
    assert m.step_seconds({"name": "x", "conclusion": "skipped"}) is None
    assert m.step_seconds({"name": "x", "started_at": None, "completed_at": None}) is None


def test_job_step_durations_skips_untimed_and_sums_same_name():
    job = {"steps": [
        {"name": "a", "started_at": "2026-12-20T00:00:00Z", "completed_at": "2026-12-20T00:00:10Z"},
        {"name": "a", "started_at": "2026-12-20T00:01:00Z", "completed_at": "2026-12-20T00:01:05Z"},
        {"name": "b", "conclusion": "skipped"},
    ]}
    assert m.job_step_durations(job) == {"a": 15.0}


def test_summarize_steps_sorted_and_formatted():
    table = m.summarize_steps({"slow": [100.0], "fast": [1.0, 2.0]})
    lines = table.splitlines()
    assert lines[0].startswith("| step |")
    assert "slow" in lines[2] and "fast" in lines[3]


def test_summarize_steps_empty_window():
    assert "无证据即无话" in m.summarize_steps({})
