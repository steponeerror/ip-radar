"""ci_step_duration_report 单测(#1594):纯函数直测;build_report 经
monkeypatch 替掉 fetch_runs / fetch_jobs_many(API 不出网,保持轻)。"""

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


def test_build_report_empty_window(monkeypatch):
    # 窗口内没有 success/failure run:不编数字,文案直说(无证据即无话)
    monkeypatch.setattr(m, "fetch_runs", lambda days, now, repo: [])
    monkeypatch.setattr(m, "fetch_jobs_many", lambda ids, repo: {})
    text = m.build_report(30, "frontend", m.datetime(2026, 12, 20, tzinfo=m.timezone.utc), "o/r")
    assert "matched 0" in text
    assert "没有可用的 step 计时" in text


def test_build_report_name_match_and_step_merge(monkeypatch):
    # job 名精确匹配才计入;同名步合并进同一桶;不匹配的 job 不入表
    runs = [{"id": 1, "conclusion": "success"}, {"id": 2, "conclusion": "success"}]

    def fake_jobs(ids, repo):
        return {
            1: {"jobs": [{"name": "frontend", "steps": [
                {"name": "npm test", "started_at": "2026-12-20T00:00:00Z", "completed_at": "2026-12-20T00:01:00Z"},
                {"name": "npm test", "started_at": "2026-12-20T00:02:00Z", "completed_at": "2026-12-20T00:02:05Z"},
                {"name": "lint", "started_at": "2026-12-20T00:03:00Z", "completed_at": "2026-12-20T00:03:01Z"},
            ]}]},
            2: {"jobs": [{"name": "backend", "steps": [
                {"name": "npm test", "started_at": "2026-12-20T00:00:00Z", "completed_at": "2026-12-20T00:09:00Z"},
            ]}]},
        }

    monkeypatch.setattr(m, "fetch_runs", lambda days, now, repo: runs)
    monkeypatch.setattr(m, "fetch_jobs_many", fake_jobs)
    text = m.build_report(30, "frontend", m.datetime(2026, 12, 20, tzinfo=m.timezone.utc), "o/r")
    assert "matched 1" in text
    lines = text.splitlines()
    assert "| npm test | 1 | 65 | 65 | 65 |" in lines  # 同名步 60s + 5s 合并进同一桶
    assert "| lint | 1 | 1 | 1 | 1 |" in lines
    assert lines.index("| npm test | 1 | 65 | 65 | 65 |") < lines.index("| lint | 1 | 1 | 1 | 1 |")  # median 降序
