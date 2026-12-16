#!/usr/bin/env python3
"""月度 CI 时长读数脚本(Q5,2026-12-16 grilling 会话裁决)。

配合 scripts/ci_budget_gate.py(软门)做月度回顾:软门只看单次 run 的关键路径,
本脚本拉一段窗口(缺省 30 天,--days 可调)内全部 CI workflow run,给出:

- 窗口内 run 数(只统计 conclusion in (success, failure) 的 run——cancelled/
  stale/skipped 的 run 不反映时长事实);
- 每 job 时长 median/p90 表(skipped job 按 0 记,同 ci_budget_gate 口径);
- 每次 run 的最长链(job 依赖从 ci.yml needs 读,解析函数 import 自
  ci_budget_gate——单一真源,不复制);
- 周环比:窗口内最后 7 天 vs 之前 7 天的 run 数/最长链中位数;
- >120s 的 job 与 >600s 的链单独点名(CONTEXT.md 三条纪律的读数化)。

数据面走 `gh api` 子进程(仓库公开,不需要 token)。纯函数(解析/百分位/
链计算)与 API 调用分开,纯函数配单测 scripts/test_ci_duration_report.py
(API 调用 mock;CI 的 `pytest ../scripts` 会跑它,保持轻)。

用法:python scripts/ci_duration_report.py [--days 30] [--out FILE]
(缺省打 stdout;--out 写文件)。仓库 = GITHUB_REPOSITORY env,否则从
origin remote 推导。
"""

from __future__ import annotations

import json
import os
import statistics
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
# 复用软门的解析与链计算(单一真源;不复制——Q5 任务书明令)
from ci_budget_gate import (  # noqa: E402
    check_graph,
    job_seconds,
    longest_chain,
    parse_job_display_names,
    parse_needs_graph,
)

CI_YML = Path(__file__).resolve().parent.parent / ".github" / "workflows" / "ci.yml"
SLOW_JOB_SECONDS = 120.0   # CONTEXT.md 三条纪律之一:单 job > 2 分钟点名
SLOW_CHAIN_SECONDS = 600.0  # 同 ci_budget_gate 软门预算(600s)
TS_FMT = "%Y-%m-%dT%H:%M:%SZ"


# ── 纯函数 ──────────────────────────────────────────────────────

def percentile(values: list[float], pct: float) -> float:
    """线性插值百分位(与 numpy 默认 linear 同口径;空表返 0.0)。"""
    if not values:
        return 0.0
    s = sorted(values)
    if len(s) == 1:
        return s[0]
    idx = (len(s) - 1) * pct / 100.0
    lo = int(idx)
    hi = min(lo + 1, len(s) - 1)
    frac = idx - lo
    return s[lo] + (s[hi] - s[lo]) * frac


def job_durations(run: dict, display_to_id: dict[str, str]) -> dict[str, float]:
    """一次 run 的 jobs 列表 → {job_id: 秒}(API 显示名经映射回 job id;
    skipped 记 0;未完成记 0——读数脚本同样不许被 in_progress 绊倒)。"""
    out: dict[str, float] = {}
    for job in run.get("jobs") or []:
        api_name = job.get("name", "?")
        out[display_to_id.get(api_name, api_name)] = job_seconds(job)
    return out


def run_chain_seconds(graph: dict[str, list[str]], durations: dict[str, float]) -> tuple[float, list[str]]:
    """一次 run 的最长链(总时长口径;图断裂检查同软门)。"""
    check_graph(graph)
    return longest_chain(graph, durations)


def window_cut(created_iso: str, now: datetime) -> str:
    """run created_at(ISO)是否落在 now-7d 之后(周环比的『最近一周』侧)。"""
    created = datetime.strptime(created_iso, TS_FMT).replace(tzinfo=timezone.utc)
    return created >= now - timedelta(days=7)


def summarize(
    runs_chains: list[tuple[str, str, float, list[str]]],
    per_job: dict[str, list[float]],
) -> str:
    """读数正文(markdown;无 run 时给一句空窗说明,不装数)。"""
    lines: list[str] = []
    if not runs_chains:
        lines.append("(窗口内没有 conclusion 为 success/failure 的 run —— 无证据即无话)")
        return "\n".join(lines)

    chains = [c for _, _, c, _ in runs_chains]
    lines.append(f"- 窗口内 run 数(success/failure):**{len(runs_chains)}**")
    lines.append(f"- 最长链:max **{max(chains):.0f}s**,median {statistics.median(chains):.0f}s")
    lines.append("")

    lines.append("| job | n | median s | p90 s |")
    lines.append("|---|---|---|---|")
    slow_jobs: list[str] = []
    for name in sorted(per_job, key=lambda k: -percentile(per_job[k], 50)):
        vals = per_job[name]
        med = percentile(vals, 50)
        p90 = percentile(vals, 90)
        lines.append(f"| {name} | {len(vals)} | {med:.0f} | {p90:.0f} |")
        if med > SLOW_JOB_SECONDS:
            slow_jobs.append(f"{name}(median {med:.0f}s)")
    lines.append("")

    if slow_jobs:
        lines.append(f"**> {SLOW_JOB_SECONDS:.0f}s 的 job(median 口径):** " + "; ".join(slow_jobs))
    else:
        lines.append(f"**> {SLOW_JOB_SECONDS:.0f}s 的 job:** 无")
    slow_runs = [(rid, c) for rid, _, c, _ in runs_chains if c > SLOW_CHAIN_SECONDS]
    if slow_runs:
        lines.append(
            f"**> {SLOW_CHAIN_SECONDS:.0f}s 的链:** {len(slow_runs)}/{len(runs_chains)} 次 run — "
            + "; ".join(f"{rid}={c:.0f}s" for rid, c in slow_runs[:10])
        )
    else:
        lines.append(f"**> {SLOW_CHAIN_SECONDS:.0f}s 的链:** 无")
    return "\n".join(lines)


def wow_compare(runs_chains: list[tuple[str, str, float, list[str]]], now: datetime) -> str:
    """周环比:最近 7 天 vs 之前 7 天(= 第 8–14 天;窗口不足 14 天时
    older 侧是其余全部;再早的不计入,免得缺省 30 天下标签失实
    #1242 评审 P1-1)。"""
    recent = [c for _, created, c, _ in runs_chains if window_cut(created, now)]
    lo = now - timedelta(days=14)
    older = [c for _, created, c, _ in runs_chains
             if not window_cut(created, now)
             and datetime.strptime(created, TS_FMT).replace(tzinfo=timezone.utc) >= lo]
    med = lambda xs: f"{statistics.median(xs):.0f}s" if xs else "n/a"  # noqa: E731
    return (
        f"- 周环比:最近 7 天 {len(recent)} runs(链 median {med(recent)})"
        f" vs 之前 7 天 {len(older)} runs(链 median {med(older)})"
    )


# ── API 面(gh api 子进程;测试里 mock)──────────────────────────

def _gh_api(path: str) -> dict | list:
    """gh api 单发,JSON 解析;失败抛 CalledProcessError(读数脚本不许静默)。"""
    proc = subprocess.run(
        ["gh", "api", path], capture_output=True, text=True, timeout=60
    )
    if proc.returncode != 0:
        raise RuntimeError(f"gh api {path} failed: {proc.stderr.strip()}")
    return json.loads(proc.stdout)


def fetch_runs(days: int, now: datetime, repo: str) -> list[dict]:
    """窗口内 ci.yml workflow 的全部 run,分页取全。"""
    created = (now - timedelta(days=days)).strftime("%Y-%m-%d")
    runs: list[dict] = []
    page = 1
    while True:
        payload = _gh_api(
            f"repos/{repo}/actions/workflows/ci.yml/runs"
            f"?per_page=100&page={page}&created=>={created}"
        )
        runs.extend(payload.get("workflow_runs") or [])
        total = payload.get("total_count") or 0
        if len(runs) >= total or not payload.get("workflow_runs"):
            return runs
        page += 1


GH_WORKERS = 8  # 并发拉 jobs:14 天窗口实测 ~800 runs,串行单发超分钟级×800 不可用


def fetch_run_jobs(run_id: int, repo: str) -> dict:
    """一次 run 的 jobs(本仓 9 个 job,一页够;仍按 per_page=100 兜底)。"""
    return _gh_api(f"repos/{repo}/actions/runs/{run_id}/jobs?per_page=100")


def fetch_jobs_many(run_ids: list[int], repo: str) -> dict[int, dict]:
    """批量并发拉多 run 的 jobs(gh api 子进程,读-only;失败由 _gh_api 抛)。"""
    with ThreadPoolExecutor(max_workers=GH_WORKERS) as pool:
        futs = {rid: pool.submit(fetch_run_jobs, rid, repo) for rid in run_ids}
        return {rid: fut.result() for rid, fut in futs.items()}


def resolve_repo() -> str:
    repo = os.environ.get("GITHUB_REPOSITORY")
    if repo:
        return repo
    proc = subprocess.run(
        ["git", "remote", "get-url", "origin"], capture_output=True, text=True
    )
    url = proc.stdout.strip()
    for cand in url.replace("git@github.com:", "https://github.com/").split("github.com/"):
        cand = cand.removesuffix(".git").strip("/")
        if cand and "/" in cand:
            return cand
    raise RuntimeError("cannot determine repository (set GITHUB_REPOSITORY)")


# ── 主流程 ──────────────────────────────────────────────────────

def build_report(days: int, now: datetime, repo: str) -> str:
    yml_text = CI_YML.read_text(encoding="utf-8")
    graph = parse_needs_graph(yml_text)
    display_to_id = {v: k for k, v in parse_job_display_names(yml_text).items()}

    per_job: dict[str, list[float]] = {}
    out_jobs: dict[str, int] = {}
    runs_chains: list[tuple[str, str, float, list[str]]] = []
    runs = fetch_runs(days, now, repo)
    runs = [r for r in runs if (r.get("conclusion") or "").lower() in ("success", "failure")]
    jobs_by_run = fetch_jobs_many([r["id"] for r in runs], repo)
    for run in runs:
        rid = run["id"]
        created = run.get("created_at") or ""
        durations = job_durations(jobs_by_run[rid], display_to_id)
        for name, secs in durations.items():
            per_job.setdefault(name, []).append(secs)
            if name not in graph:
                out_jobs[name] = out_jobs.get(name, 0) + 1
        total, chain = run_chain_seconds(graph, durations)
        runs_chains.append((str(rid), created, total, chain))

    head = (
        f"# CI duration monthly report\n\n"
        f"- window: last {days} days (>= "
        f"{(now - timedelta(days=days)).strftime('%Y-%m-%d')})\n"
        f"- repo: {repo}\n"
        f"- generated: `python scripts/ci_duration_report.py --days {days}`\n"
        f"- graph: current ci.yml applied to all runs"
        f"(窗口内改过 ci.yml 时,改前的 run 链不可与改后同看;"
        f"图外 job 不计链,#1242 评审 P2-1)\n\n"
    )
    body = summarize(runs_chains, per_job)
    wow = wow_compare(runs_chains, now) if runs_chains else ""
    outside = ""
    if out_jobs:
        items = ", ".join(
            f"{k}(n={v})" for k, v in sorted(out_jobs.items(), key=lambda kv: -kv[1]))
        outside = f"\n\n**不在现役图、不计链的 job:** {items}\n"
    return head + body + ("\n\n" + wow + "\n" if wow else "\n") + outside


def main(argv: list[str]) -> int:
    days, out = 30, None
    args = argv[:]
    while args:
        a = args.pop(0)
        if a == "--days":
            days = int(args.pop(0))
        elif a == "--out":
            out = args.pop(0)
        else:
            print(f"unknown arg {a!r}; usage: ci_duration_report.py [--days N] [--out FILE]", file=sys.stderr)
            return 2
    repo = resolve_repo()
    now = datetime.now(timezone.utc)
    text = build_report(days, now, repo)
    if out:
        Path(out).write_text(text, encoding="utf-8")
        print(f"written: {out}")
    else:
        print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
