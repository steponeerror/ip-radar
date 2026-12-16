#!/usr/bin/env python3
"""ci_duration_report.py 纯函数单测(API 面 mock,不触网;Q5 任务书)。"""

import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import ci_duration_report as cdr  # noqa: E402

YML = (
    "jobs:\n"
    "  frontend:\n"
    "    needs: []\n"
    "  contrast:\n"
    "    name: Contrast scan gate (#842) — visible text ≥ 4.5:1\n"
    "    needs: [frontend]\n"
    "  backend:\n"
    "    needs: [changes]\n"
    "  changes:\n"
    "    needs: []\n"
    "  ci_budget:\n"
    "    needs: [frontend, backend, contrast]\n"
)


def _job(name, conclusion="success", start="2026-12-16T00:00:00Z", secs=60):
    from datetime import timedelta
    end = (datetime.strptime(start, cdr.TS_FMT) + timedelta(seconds=secs)).strftime(cdr.TS_FMT)
    return {"name": name, "conclusion": conclusion, "status": "completed",
            "started_at": start, "completed_at": end}


def test_percentile():
    assert cdr.percentile([], 50) == 0.0
    assert cdr.percentile([5.0], 90) == 5.0
    # 线性插值:10 个值,p50 = 5、p90 = 8.1(索引 8.1 → 8 + 0.1×1)
    vals = [float(i) for i in range(10)]
    assert cdr.percentile(vals, 50) == 4.5
    assert abs(cdr.percentile(vals, 90) - 8.1) < 1e-9


def test_job_durations_display_name_mapping_and_skip():
    graph = cdr.parse_needs_graph(YML)
    disp = {v: k for k, v in cdr.parse_job_display_names(YML).items()}
    jobs = [
        _job("frontend", secs=100),
        _job("Contrast scan gate (#842) — visible text ≥ 4.5:1", secs=471),
        _job("changes", conclusion="skipped", secs=999),
    ]
    d = cdr.job_durations({"jobs": jobs}, disp)
    assert d["contrast"] == 471.0 and d["frontend"] == 100.0 and d["changes"] == 0.0
    total, chain = cdr.run_chain_seconds(graph, d)
    # frontend→contrast = 571;ci_budget 记 0 计 571 持平,链并列取先到者(零尾 job 不涨链)
    assert total == 571.0 and chain == ["frontend", "contrast"], (total, chain)


def test_run_chain_skipped_job_counts_zero():
    graph = cdr.parse_needs_graph(YML)
    d = {"frontend": 100.0, "contrast": 0.0, "ci_budget": 30.0}
    total, chain = cdr.run_chain_seconds(graph, d)
    # ci_budget 30s 使其侧链 130 > frontend→contrast(100);并列时取先遍历者
    assert total == 130.0 and chain == ["frontend", "ci_budget"]


def test_window_cut_and_wow():
    now = datetime(2026, 12, 16, 12, 0, 0, tzinfo=timezone.utc)
    runs = [
        ("1", "2026-12-16T00:00:00Z", 500.0, []),
        ("2", "2026-12-05T00:00:00Z", 400.0, []),
        ("3", "2026-12-02T00:00:00Z", 300.0, []),
        ("4", "2026-11-26T00:00:00Z", 900.0, []),  # 20 天前:不进 older(P1-1)
    ]
    line = cdr.wow_compare(runs, now)
    assert "最近 7 天 1 runs(链 median 500s)" in line
    # older = 第 8–14 天:12-05 在内;12-02 距 now 恰 14 天整已过 lo 出窗,
    # 11-26(20 天前)出窗 —— 缺省 30 天下不再把第 15 天以前算进「之前 7 天」
    assert "之前 7 天 1 runs(链 median 400s)" in line


def test_summarize_flags():
    runs = [("r1", "2026-12-15T00:00:00Z", 700.0, ["a", "b"])]
    per_job = {"a": [400.0, 380.0], "b": [60.0], "c": [10.0]}
    text = cdr.summarize(runs, per_job)
    assert "窗口内 run 数(success/failure):**1**" in text
    assert "a(median 390s)" in text
    assert "700s" in text  # >600s 的链点名
    # 无超速 job 的空点名
    text2 = cdr.summarize([("r2", "2026-12-15T00:00:00Z", 100.0, ["c"])], {"c": [100.0]})
    assert "> 600s 的链:** 无" in text2 and "> 120s 的 job:** 无" in text2


def test_summarize_empty_window():
    text = cdr.summarize([], {})
    assert "没有 conclusion 为 success/failure 的 run" in text


def test_build_report_with_mocked_api():
    """build_report 全链路,gh 面 mock 成本地夹具(不触网)。"""
    now = datetime(2026, 12, 16, 12, 0, 0, tzinfo=timezone.utc)
    runs_page = {"total_count": 2, "workflow_runs": [
        {"id": 1, "conclusion": "success", "created_at": "2026-12-15T00:00:00Z"},
        {"id": 2, "conclusion": "cancelled", "created_at": "2026-12-15T01:00:00Z"},  # 应被滤掉
    ]}
    jobs_doc = {"jobs": [
        _job("frontend", secs=100),
        _job("Contrast scan gate (#842) — visible text ≥ 4.5:1", secs=471),
        _job("backend", secs=200),
        _job("changes", secs=5),
        _job("ci_budget", secs=30),
    ]}
    calls = []

    def fake_gh(path):
        calls.append(path)
        if "/runs?" in path:
            return runs_page
        return jobs_doc

    orig = cdr._gh_api
    cdr._gh_api = fake_gh
    try:
        text = cdr.build_report(14, now, "acme/repo")
    finally:
        cdr._gh_api = orig
    assert "窗口内 run 数(success/failure):**1**" in text
    assert "acme/repo" in text
    assert any("/actions/runs/1/jobs" in c for c in calls)
    assert not any("/actions/runs/2/jobs" in c for c in calls)  # cancelled run 不拉 jobs


if __name__ == "__main__":
    test_percentile()
    test_job_durations_display_name_mapping_and_skip()
    test_run_chain_skipped_job_counts_zero()
    test_window_cut_and_wow()
    test_summarize_flags()
    test_summarize_empty_window()
    test_build_report_with_mocked_api()
    print("ok: 7 tests")
