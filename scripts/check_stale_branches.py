#!/usr/bin/env python3
r"""check_stale_branches.py — 远端分支积压检查门(#2094,只读)。

背景(事实包 docs/reports/2026-12-27-branch-bloat/facts.md):merge_pr.py 的
gh --delete-branch 从未在远端可靠生效,12-25 起又没有人工补删,71 个已合并
分支堆在远端;另有 7 个分支推了不开 PR,没有任何机制管。本门每天(CI 定时
+ 手动)把没人管的远端分支报出来,不做任何删除。

管两类:
  (a) 分支对应的所有 PR 都是 MERGED 或 CLOSED(合并完/关了没删的);
  (b) 没有任何 PR、且最后提交早于 --max-age-days(缺省 3 天)的
      (推了没开 PR 的滞留分支)。

不管:master;还有开着的 PR 的分支(在途,属正常)。

退出码(review-2096 P1 三分:干净 / 命中 / 不可信):干净 = 无命中;
命中 = 有命中(逐行打印);不可信 = 数据读取失败(git/gh 报错走 stderr)
或分支数异常(>60)或 PR 名单达到 --limit 可能被截断,或未捕获异常
(报错只在 stderr;review-2096-r2 P3:不再和「命中」同退 1)。不可信≠命中:
调用方(CI workflow)对退 2 只红步骤、不开工单,防止把读失败当成
「有分支要删」开出假票(无证据即无话)。--json 输出机器可读清单
(不受人读格式影响;读失败时 stdout 保持空,报错只在 stderr)。

现成实现候选(#2094 任务书「现成实现」行):GitHub 仓库设置
delete_branch_on_merge 只管「经 PR 合并」;第三方 stale-branch action
(cbrgm/cleanup-stale-branches-action 等)需要额外授予第三方写权限且本仓
仓库门都是 scripts/check_*.py + CI 步的形状,六十行能兜住就不多引。
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
from datetime import datetime, timezone

# 分支数超过这个数 = 远端积压已经失控(或枚举面异常),退 2 并提示;
# 阈值本身是「积压失控的信号」(review-2096 P3:真实配额是带 token
# 5000/小时,逐分支 gh api 打不爆 API,这里不是配额理由)
MAX_BRANCHES = 60

# gh pr list 的 --limit(有 token 时配额 5000/小时,一次全量名单足够);
# 取回条数达到它 = 名单可能被截断,最老的 PR 掉出名单会把仍开着的 PR
# 分支误判成「无 PR 且陈旧」,不可信退 2(review-2096 P2)
PR_LIST_LIMIT = 10000


def _run(cmd: list[str]) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, capture_output=True, text=True)


def _remote_branches() -> list[str]:
    r = _run(["git", "ls-remote", "--heads", "origin"])
    if r.returncode != 0:
        # 报错走 stderr(review-2096 P1:--json 模式的 stdout 会被 workflow
        # 原样贴进工单,混入报错文本就会开出「有分支要删」的假票),退 2
        print(f"git ls-remote --heads origin 失败:{(r.stderr or '').strip()[:200]}", file=sys.stderr)
        sys.exit(2)
    out = []
    for line in r.stdout.splitlines():
        ref = line.split("\t", 1)[1] if "\t" in line else ""
        if ref.startswith("refs/heads/"):
            out.append(ref.removeprefix("refs/heads/"))
    return out


def _pr_index() -> dict[str, list[dict]]:
    """headRefName → 该分支名下的全部 PR(任意状态)。"""
    r = _run(["gh", "pr", "list", "--state", "all", "--limit", str(PR_LIST_LIMIT),
              "--json", "number,state,headRefName"])
    if r.returncode != 0:
        print(f"gh pr list 失败:{(r.stderr or '').strip()[:200]}", file=sys.stderr)
        sys.exit(2)
    idx: dict[str, list[dict]] = {}
    all_prs = json.loads(r.stdout or "[]")
    if len(all_prs) >= PR_LIST_LIMIT:
        # 静默截断会把最老的 PR 掉出名单:它们的分支若还在会被当成「无 PR
        # 且陈旧」误报,仍开着的 PR 分支也被打破豁免(review-2096 P2)
        print(f"gh pr list 返回 {len(all_prs)} 条,达到 --limit {PR_LIST_LIMIT}:",
              "PR 名单可能被截断,结果不可信", file=sys.stderr)
        sys.exit(2)
    for pr in all_prs:
        idx.setdefault(pr.get("headRefName", ""), []).append(pr)
    return idx


def _repo_slug() -> str:
    r = _run(["gh", "repo", "view", "--json", "nameWithOwner",
              "-q", ".nameWithOwner"])
    if r.returncode != 0 or not r.stdout.strip():
        print(f"gh repo view 失败:{(r.stderr or '').strip()[:200]}", file=sys.stderr)
        sys.exit(2)
    return r.stdout.strip()


def _last_commit_age_days(branch: str, slug: str, now: datetime) -> int | None:
    """分支最后提交距今天数(整除向下);查不到(分支头对象缺失等)回 None,
    按无证据不判不算命中。"""
    r = _run(["gh", "api", f"repos/{slug}/commits/{branch}",
              "--jq", ".commit.committer.date"])
    if r.returncode != 0:
        return None
    try:
        dt = datetime.fromisoformat(r.stdout.strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    return max(0, int((now - dt).total_seconds()) // 86400)


def collect(*, max_age_days: int, now: datetime | None = None) -> tuple[list[dict], list[str]]:
    """返回 (命中清单, 人读行)。命中条目:{branch, reason, pr, age_days}。"""
    now = now or datetime.now(timezone.utc)
    branches = _remote_branches()
    if len(branches) > MAX_BRANCHES:
        return [], [f"分支数异常:远端 {len(branches)} 个分支,超过 {MAX_BRANCHES},"
                    "先人工清一批再跑本门(逐分支 gh api 会打爆 API)。"]
    slug = _repo_slug()
    prs = _pr_index()
    hits: list[dict] = []
    lines: list[str] = []
    for b in branches:
        if b == "master":
            continue
        rel = prs.get(b, [])
        open_prs = [p for p in rel if p.get("state") == "OPEN"]
        if open_prs:
            continue  # 开着 PR 的分支属在途,不管
        if rel:
            # 无开着的 PR:全 MERGED / CLOSED → 没人管的滞留分支。
            # 按分支聚合一条 hit(review-2096 P3:同分支先关再重开挂多个
            # PR 是常见动作,旧写法按 PR 数重复计,hits 里同 branch 重复)
            nums = [(p.get("number"), p.get("state", "")) for p in rel]
            why = "、".join(
                ("PR #%d 已合并" % n if s == "MERGED" else "PR #%d 关闭未合并" % n)
                for n, s in nums)
            hits.append({"branch": b, "reason": why,
                         "pr": [n for n, _ in nums], "age_days": None})
            lines.append(f"{b} — {why}")
            continue
        age = _last_commit_age_days(b, slug, now)
        if age is None:
            continue
        if age >= max_age_days:
            hits.append({"branch": b, "reason": "没有 PR,最后提交 %d 天前" % age,
                         "pr": None, "age_days": age})
            lines.append(f"{b} — 没有 PR,最后提交 {age} 天前(超过 {max_age_days} 天)")
    return hits, lines


def main() -> int:
    # 未捕获异常(gh 输出非合法 JSON、非列表 JSON 等)不许以退码 1(命中)
    # 漏出:统一收成退 2,与「读失败退 2」同一口径(review-2096 r2 P3)。
    # workflow 对退 2 只红不开票。
    try:
        return _main()
    except SystemExit:
        raise
    except Exception as e:
        print(f"check_stale_branches 未捕获异常:{type(e).__name__}: {e}",
              file=sys.stderr)
        return 2


def _main() -> int:
    ap = argparse.ArgumentParser(description="远端分支积压检查门(#2094,只读)")
    ap.add_argument("--max-age-days", type=int, default=3,
                    help="没有 PR 的分支,最后提交早于这么多天算命中(缺省 3)")
    ap.add_argument("--json", action="store_true", help="输出机器可读 JSON 清单")
    args = ap.parse_args()

    hits, lines = collect(max_age_days=args.max_age_days)
    if args.json:
        # 机器可读模式只输出 JSON:人读行不混进来(JSON 解析器要能直接吃)
        payload = {"hits": hits, "count": len(hits)}
        if lines:
            payload["anomaly"] = lines
        print(json.dumps(payload, ensure_ascii=False, indent=2))
        # 三分退出码(review-2096 P1):命中 1、异常 2、干净 0
        if hits:
            return 1
        return 2 if lines else 0
    if not hits and not lines:
        print("远端分支积压检查:无命中(所有非 master 远端分支都有开着的 PR 或足够新)。")
        return 0
    for ln in lines:
        print(ln)
    if not hits:
        # lines 非空而 hits 为空 = 分支数异常(见 collect),退 2 不是命中,
        # workflow 对退 2 不开票(review-2096 P1)
        return 2
    print(f"共 {len(hits)} 个没人管的远端分支;逐个人工确认后"
          "`git push origin --delete <分支>` 或重开 PR。")
    return 1


if __name__ == "__main__":
    sys.exit(main())
