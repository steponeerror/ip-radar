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

退出码:0 = 无命中;1 = 有命中(逐行打印)或分支数异常(>60,防 API 打爆)
或数据读取失败。--json 输出机器可读清单(不受人读格式影响)。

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

# 分支数超过这个数 = 远端积压已经失控(或枚举面异常),同样退 1 并提示,
# 不逐个查提交时间(每分支一次 gh api,打爆 API)
MAX_BRANCHES = 60


def _run(cmd: list[str]) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, capture_output=True, text=True)


def _remote_branches() -> list[str]:
    r = _run(["git", "ls-remote", "--heads", "origin"])
    if r.returncode != 0:
        print(f"git ls-remote --heads origin 失败:{(r.stderr or '').strip()[:200]}")
        sys.exit(1)
    out = []
    for line in r.stdout.splitlines():
        ref = line.split("\t", 1)[1] if "\t" in line else ""
        if ref.startswith("refs/heads/"):
            out.append(ref.removeprefix("refs/heads/"))
    return out


def _pr_index() -> dict[str, list[dict]]:
    """headRefName → 该分支名下的全部 PR(任意状态)。"""
    r = _run(["gh", "pr", "list", "--state", "all", "--limit", "1000",
              "--json", "number,state,headRefName"])
    if r.returncode != 0:
        print(f"gh pr list 失败:{(r.stderr or '').strip()[:200]}")
        sys.exit(1)
    idx: dict[str, list[dict]] = {}
    for pr in json.loads(r.stdout or "[]"):
        idx.setdefault(pr.get("headRefName", ""), []).append(pr)
    return idx


def _repo_slug() -> str:
    r = _run(["gh", "repo", "view", "--json", "nameWithOwner",
              "-q", ".nameWithOwner"])
    if r.returncode != 0 or not r.stdout.strip():
        print(f"gh repo view 失败:{(r.stderr or '').strip()[:200]}")
        sys.exit(1)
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
            # 无开着的 PR:全 MERGED / CLOSED → 没人管的滞留分支
            for p in rel:
                state = p.get("state", "")
                n = p.get("number")
                why = "PR #%d 已合并" % n if state == "MERGED" else "PR #%d 关闭未合并" % n
                hits.append({"branch": b, "reason": why, "pr": n, "age_days": None})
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
        return 1 if (hits or lines) else 0
    if not hits and not lines:
        print("远端分支积压检查:无命中(所有非 master 远端分支都有开着的 PR 或足够新)。")
        return 0
    for ln in lines:
        print(ln)
    if not hits:
        # lines 非空而 hits 为空 = 分支数异常(见 collect),同样退 1
        return 1
    print(f"共 {len(hits)} 个没人管的远端分支;逐个人工确认后"
          "`git push origin --delete <分支>` 或重开 PR。")
    return 1


if __name__ == "__main__":
    sys.exit(main())
