#!/usr/bin/env python3
"""CI 时长预算软门(2026-12-16 会话裁决)。

读 ci.yml 的 job → needs 图 + GitHub Actions API 的各 job 耗时,对成功(非 skipped)
job 按图求最长链(critical path),与预算(CI_BUDGET_SECONDS,缺省 600)比对:

- 超预算 = 退出 0,只打一行 ``::warning::``——软门,永不把 run 弄红;
  Q2 结论「硬门会把 runner 抖动变成假红,先软两周再议硬化」;不进分支保护必需检查。
- 算不出(API 失败 / ci.yml 解析失败 / 图断裂)= 非 0,基础设施问题不许静默。

用法:python scripts/ci_budget_gate.py <ci.yml 路径> <run_id>(CI 里由 ci_budget job
传入;GH_TOKEN/GITHUB_TOKEN 供 API 鉴权)。自检:--self-test(内置串联/并行/skip 记 0
三种夹具,不触网)。
"""

from __future__ import annotations

import json
import os
import sys
import urllib.request

BUDGET_DEFAULT_SECONDS = 600


def parse_needs_graph(ci_yml_text: str) -> dict[str, list[str]]:
    """从 ci.yml 文本解析 job → needs 图(只认字面列表,不吃表达式)。"""
    import yaml  # PyYAML:runner 与本机都有

    jobs = yaml.safe_load(ci_yml_text).get("jobs") or {}
    graph: dict[str, list[str]] = {}
    for name, spec in jobs.items():
        needs = (spec or {}).get("needs") or []
        if isinstance(needs, str):
            needs = [needs]
        graph[name] = [str(n) for n in needs]
    return graph


def fetch_run_jobs(run_id: str, token: str) -> list[dict]:
    """拉 repos/:owner/:repo/actions/runs/<run_id>/jobs,分页取全。"""
    repo = os.environ.get("GITHUB_REPOSITORY", "")
    if not repo:
        raise RuntimeError("GITHUB_REPOSITORY not set; cannot locate the run")
    jobs: list[dict] = []
    page = 1
    while True:
        url = (
            f"https://api.github.com/repos/{repo}/actions/runs/{run_id}/jobs"
            f"?per_page=100&page={page}"
        )
        req = urllib.request.Request(url, headers={"Accept": "application/vnd.github+json"})
        if token:
            req.add_header("Authorization", f"Bearer {token}")
        with urllib.request.urlopen(req, timeout=30) as resp:
            payload = json.load(resp)
        jobs.extend(payload.get("jobs") or [])
        if len(payload.get("jobs") or []) < 100:
            return jobs
        page += 1


def job_seconds(job: dict) -> float:
    """单个 job 的墙钟秒数;skipped 按 0 记(它没占关键路径)。"""
    if (job.get("conclusion") or "").lower() == "skipped":
        return 0.0
    started = job.get("started_at")
    completed = job.get("completed_at")
    if not started or not completed:
        raise RuntimeError(f"job {job.get('name')} has no start/complete timestamps")
    from datetime import datetime

    fmt = "%Y-%m-%dT%H:%M:%SZ"
    delta = datetime.strptime(completed, fmt) - datetime.strptime(started, fmt)
    return max(0.0, delta.total_seconds())


def longest_chain(
    graph: dict[str, list[str]], durations: dict[str, float]
) -> tuple[float, list[str]]:
    """按 needs 图求最长链(总时长口径,记忆化 DFS;图很小)。

    返回 (最长链总秒数, 明细链)。图里出现未在 durations 的 job(如 skipped 没出现在
    API 返回里)按 0 记。图断裂(needs 指向不存在的 job)由调用方先检查。
    """
    best: dict[str, tuple[float, list[str]]] = {}
    visiting: set[str] = set()

    def walk(name: str) -> tuple[float, list[str]]:
        if name in best:
            return best[name]
        if name in visiting:
            raise RuntimeError(f"needs cycle detected at {name!r}")
        visiting.add(name)
        total, chain = 0.0, []
        for dep in graph.get(name, []):
            d_total, d_chain = walk(dep)
            if d_total > total:
                total, chain = d_total, d_chain
        result = (total + durations.get(name, 0.0), chain + [name])
        visiting.discard(name)
        best[name] = result
        return result

    top = (0.0, [])
    for name in graph:
        t, c = walk(name)
        if t > top[0]:
            top = (t, c)
    return top


def check_graph(graph: dict[str, list[str]]) -> None:
    """图断裂检查:needs 指向不存在的 job = 解析面坏了,报错非 0。"""
    for name, deps in graph.items():
        for dep in deps:
            if dep not in graph:
                raise RuntimeError(f"job {name!r} needs unknown job {dep!r}")


def render_summary(
    durations: dict[str, float], chain: list[str], budget: float
) -> str:
    lines = ["## CI duration budget (soft gate)", "", "| job | seconds |", "|---|---|"]
    for name, secs in sorted(durations.items(), key=lambda kv: -kv[1]):
        lines.append(f"| {name} | {secs:.0f} |")
    lines += ["", f"critical path: {' -> '.join(chain)} = {sum(durations.get(n, 0.0) for n in chain):.0f}s",
              f"budget: {budget:.0f}s"]
    return "\n".join(lines)


def self_test() -> int:
    """内置三夹具:串联、并行、skip 记 0。唯一要求的测试。"""
    # 串联 a -> b -> c = 10+20+30 = 60,链 = [a, b, c]
    g1 = {"a": [], "b": ["a"], "c": ["b"]}
    d1 = {"a": 10.0, "b": 20.0, "c": 30.0}
    t1, c1 = longest_chain(g1, d1)
    assert (t1, c1) == (60.0, ["a", "b", "c"]), (t1, c1)

    # 并行:a -> b 与 a -> c,分叉后无汇合;最长链走 b 侧 = 10+20 = 30
    g2 = {"a": [], "b": ["a"], "c": ["a"]}
    d2 = {"a": 10.0, "b": 20.0, "c": 5.0}
    t2, c2 = longest_chain(g2, d2)
    assert (t2, c2) == (30.0, ["a", "b"]), (t2, c2)

    # skip 记 0:中位 job skipped,时长按 0 计但仍在链上
    g3 = {"a": [], "b": ["a"], "c": ["b"]}
    d3 = {"a": 10.0, "b": 0.0, "c": 30.0}
    t3, c3 = longest_chain(g3, d3)
    assert (t3, c3) == (40.0, ["a", "b", "c"]), (t3, c3)

    # 图断裂应报错
    try:
        check_graph({"a": ["ghost"]})
    except RuntimeError:
        pass
    else:
        raise AssertionError("dangling needs must raise")
    print("self-test: 4/4 ok")
    return 0


def main(argv: list[str]) -> int:
    if "--self-test" in argv:
        return self_test()
    args = [a for a in argv if not a.startswith("--")]
    if len(args) < 2:
        print("usage: ci_budget_gate.py <ci.yml> <run_id> | --self-test", file=sys.stderr)
        return 2
    ci_path, run_id = args[0], args[1]
    budget = float(os.environ.get("CI_BUDGET_SECONDS") or BUDGET_DEFAULT_SECONDS)

    try:
        with open(ci_path, encoding="utf-8") as fh:
            graph = parse_needs_graph(fh.read())
        check_graph(graph)
        token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN") or ""
        jobs = fetch_run_jobs(run_id, token)
        if not jobs:
            raise RuntimeError("API returned no jobs for this run")
        durations = {}
        for job in jobs:
            durations[job.get("name", "?")] = job_seconds(job)
    except Exception as exc:  # 基础设施问题不许静默
        print(f"::error::ci_budget_gate could not compute: {exc}", file=sys.stderr)
        return 1

    total, chain = longest_chain(graph, durations)
    summary = render_summary(durations, chain, budget)
    print(summary)
    summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary_path:
        with open(summary_path, "a", encoding="utf-8") as fh:
            fh.write(summary + "\n")

    if total > budget:
        # 软门:超预算只告警,退出 0,永不动红 run
        print(
            f"::warning::CI critical path {total:.0f}s > budget {budget:.0f}s "
            f"(chain: {' -> '.join(chain)})"
        )
    else:
        print(f"ok: critical path {total:.0f}s within budget {budget:.0f}s")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
