#!/usr/bin/env python3
"""CI 分步耗时读数(#1594,#744 探索 36 F3):frontend job 的 p90 尾巴
(median 127s / p90 431s)没有分步分账,尾巴在哪一步只是猜测;本脚本用
jobs API 自带的 step `started_at/completed_at`(GitHub 已在记,无须在
ci.yml 里加打点)出一张 30 天分步耗时表(median/p90/max),定位尾巴。

与 ci_duration_report.py 同风格:数据面走 `gh api` 子进程,纯函数与 API
调用分开;run 窗口/分页/并发拉 jobs 复用 ci_duration_report(单一真源)。
step 的 API 字段是 started_at/completed_at(conclusion 为 skipped 的 step
没有起止时间,跳过不记——无证据即无话)。

用法:python scripts/ci_step_duration_report.py [--days 30] [--job frontend]
[--out FILE]。仓库 = GITHUB_REPOSITORY env,否则从 origin remote 推导。
"""

from __future__ import annotations

import json
import os
import statistics
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
# 复用 run 窗口/并发拉 jobs/百分位(resolve_repo 也在那边;单一真源,不复制)
from ci_duration_report import (  # noqa: E402
    fetch_jobs_many,
    fetch_runs,
    percentile,
    resolve_repo,
)

TS_FMT = "%Y-%m-%dT%H:%M:%SZ"


# ── 纯函数 ──────────────────────────────────────────────────────

def step_seconds(step: dict) -> float | None:
    """一个 step 的起止时间 → 秒;没有起止(未跑到 / skipped)返 None。"""
    start, end = step.get("started_at"), step.get("completed_at")
    if not start or not end:
        return None
    delta = (
        datetime.strptime(end, TS_FMT) - datetime.strptime(start, TS_FMT)
    ).total_seconds()
    return max(delta, 0.0)


def job_step_durations(job: dict) -> dict[str, float]:
    """一个 job 的 steps → {step 名: 秒}(没起止时间的 step 跳过)。"""
    out: dict[str, float] = {}
    for step in job.get("steps") or []:
        secs = step_seconds(step)
        if secs is not None:
            name = step.get("name") or f"step#{step.get('number', '?')}"
            # 同名步并发出现(改动期 ci.yml 前后同名)合并到同一桶,无害。
            out[name] = out.get(name, 0.0) + secs
    return out


def summarize_steps(per_step: dict[str, list[float]]) -> str:
    """分步耗时表(markdown,按 median 降序)。"""
    lines: list[str] = []
    if not per_step:
        lines.append("(窗口内没有可用的 step 计时 —— 无证据即无话)")
        return "\n".join(lines)
    lines.append("| step | n | median s | p90 s | max s |")
    lines.append("|---|---|---|---|---|")
    for name in sorted(per_step, key=lambda k: -percentile(per_step[k], 50)):
        vals = per_step[name]
        lines.append(
            f"| {name} | {len(vals)} | {percentile(vals, 50):.0f} "
            f"| {percentile(vals, 90):.0f} | {max(vals):.0f} |"
        )
    return "\n".join(lines)


# ── 主流程 ──────────────────────────────────────────────────────

def build_report(days: int, job_id: str, now: datetime, repo: str) -> str:
    runs = fetch_runs(days, now, repo)
    runs = [r for r in runs if (r.get("conclusion") or "").lower() in ("success", "failure")]
    jobs_by_run = fetch_jobs_many([r["id"] for r in runs], repo)
    per_step: dict[str, list[float]] = {}
    matched_jobs = 0
    for run in runs:
        for job in jobs_by_run[run["id"]].get("jobs") or []:
            if job.get("name") != job_id:
                continue
            matched_jobs += 1
            for name, secs in job_step_durations(job).items():
                per_step.setdefault(name, []).append(secs)
    head = (
        f"# CI step duration report\n\n"
        f"- window: last {days} days (>= "
        f"{(now - timedelta(days=days)).strftime('%Y-%m-%d')})\n"
        f"- repo: {repo}\n"
        f"- job: {job_id}(matched {matched_jobs} runs)\n"
        f"- generated: `python scripts/ci_step_duration_report.py "
        f"--days {days} --job {job_id}`\n\n"
    )
    return head + summarize_steps(per_step)


def main(argv: list[str]) -> int:
    days, job, out = 30, "frontend", None
    args = argv[:]
    while args:
        a = args.pop(0)
        if a == "--days":
            days = int(args.pop(0))
        elif a == "--job":
            job = args.pop(0)
        elif a == "--out":
            out = args.pop(0)
        else:
            print(f"unknown arg {a!r}; usage: ci_step_duration_report.py [--days N] [--job NAME] [--out FILE]", file=sys.stderr)
            return 2
    repo = resolve_repo()
    now = datetime.now(timezone.utc)
    text = build_report(days, job, now, repo)
    if out:
        Path(out).write_text(text, encoding="utf-8")
        print(f"written: {out}")
    else:
        print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
