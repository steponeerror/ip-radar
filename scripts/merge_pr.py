#!/usr/bin/env python3
r"""merge_pr.py — 合并 PR 的唯一受支持路径(#1337,2026-12-18)。

来源:correct 技能 2026-12-18 盘点,错误类「合并 PR 的手工序列出错」已发生 ≥8 次
——SKIPPED 被当未过空等(#1322/#1324)、退码 1 其实已合(#1304/#1306/#1324)、
CHANGELOG 顶冲突每张手解、工作树占分支导致退码 1。判定 / 冲突 / 顺序三件事
一处写死,调用方(子代理任务书)不再各写各的口径。

用法:python3 scripts/merge_pr.py <PR 号> [--dry-run]

判定(decide,纯函数):
- statusCheckRollup:FAILURE / ERROR / CANCELLED / TIMED_OUT = 败;
  SUCCESS / SKIPPED / NEUTRAL / 缺 conclusion = 过(SKIPPED 空等教训 #1322/#1324);
- mergeStateStatus:CLEAN = 过;CONFLICTING / DIRTY = 需解冲突;
  UNKNOWN = 过——合并完的 PR 一律回 UNKNOWN(真实夹具
  scripts/fixtures/merge_pr_1324_skipped_ok.json 即 UNKNOWN;判「需解冲突」
  会让所有已合 PR 的复查误报);其余(BLOCKED 等)= 败;
- mergeable:CONFLICTING = 需解冲突;MERGEABLE / UNKNOWN = 过(UNKNOWN 同上,
  轮询字符串全等匹配写错 `CLEAN True` vs `CLEAN MERGEABLE` 的教训 #1328)。

退出码:0 = 成功 / 可合(dry-run);2 = 判定不可合;3 = 需先建该分支工作树;
4 = 非 CHANGELOG 文件冲突(已 abort,列出文件);其余非零 = 某步执行失败。
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
CHANGELOG = "doc/CHANGELOG.md"
BAD_CONCLUSIONS = {"FAILURE", "ERROR", "CANCELLED", "TIMED_OUT"}
# 2026-12-18 真实夹具 #1324:11 SUCCESS + 1 SKIPPED,mergeable/mergeStateStatus
# 都是 UNKNOWN(已合 PR 的终态),三个字段一致判「可合」。
OK_STATES = {"CLEAN", "UNKNOWN"}
OK_MERGEABLE = {"MERGEABLE", "UNKNOWN"}
CONFLICT_STATES = {"CONFLICTING", "DIRTY"}


def decide(pr: dict) -> tuple[bool, str]:
    """纯判定:gh pr view 的 JSON → (可合, 原因)。不做任何 IO。"""
    bad = [
        c.get("name", "?")
        for c in pr.get("statusCheckRollup") or []
        if c.get("conclusion") in BAD_CONCLUSIONS
    ]
    if bad:
        return False, "检查未过:" + ", ".join(bad)
    state = pr.get("mergeStateStatus")
    if state in CONFLICT_STATES:
        return False, f"需解冲突(mergeStateStatus={state})"
    if state not in OK_STATES:
        return False, f"mergeStateStatus={state} 不在可合集合"
    mergeable = pr.get("mergeable")
    if mergeable == "CONFLICTING":
        return False, "需解冲突(mergeable=CONFLICTING)"
    if mergeable not in OK_MERGEABLE:
        return False, f"mergeable={mergeable} 不在可合集合"
    return True, "可合"


def _run(cmd: list[str], cwd: Path | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, cwd=cwd, capture_output=True, text=True)


def _step(label: str, r: subprocess.CompletedProcess) -> bool:
    ok = r.returncode == 0
    print(f"[步骤] {label} / {'OK' if ok else 'FAIL'}")
    if not ok:
        tail = (r.stderr or r.stdout or "").strip().splitlines()
        if tail:
            print(f"       {tail[-1][:200]}")
    return ok


def _worktree_for(branch: str) -> Path | None:
    r = _run(["git", "worktree", "list", "--porcelain"])
    if r.returncode != 0:
        return None
    cur_path = None
    cur_branch = None
    found = None
    for line in r.stdout.splitlines() + [""]:
        if line.startswith("worktree "):
            cur_path, cur_branch = line.split(" ", 1)[1], None
        elif line.startswith("branch "):
            cur_branch = line.split(" ", 1)[1].rsplit("/", 1)[-1]
        elif line == "" and cur_path is not None:
            if cur_branch == branch:
                found = Path(cur_path)
                break
            cur_path, cur_branch = None, None
    return found


def main() -> int:
    ap = argparse.ArgumentParser(description="合并 PR 的唯一受支持路径(#1337)")
    ap.add_argument("pr", type=int, help="PR 号")
    ap.add_argument("--dry-run", action="store_true", help="只打印判定与计划,不动任何东西")
    args = ap.parse_args()

    r = _run(["gh", "pr", "view", str(args.pr), "--json",
              "number,title,mergeable,mergeStateStatus,statusCheckRollup,headRefName,baseRefName,state"])
    if r.returncode != 0:
        print(f"gh pr view {args.pr} 失败:{(r.stderr or '').strip()[:300]}")
        return 1
    pr = json.loads(r.stdout)
    ok, reason = decide(pr)
    branch = pr.get("headRefName", "")
    print(f"PR #{pr.get('number')} {pr.get('title', '')!r} branch={branch}")
    print(f"[判定] {reason}")

    if args.dry_run:
        if ok:
            print("[计划] 删工作树(如有)→ 删本地分支(如有)→ gh pr merge --squash --delete-branch → 主检出 git pull --ff-only → 结构闸")
            return 0
        print("[计划] 不执行(dry-run)")
        return 2

    if not ok:
        if reason.startswith("需解冲突"):
            return _conflict_flow(pr, branch)
        print("下一步建议:等 CI 或修检查后重跑;不要绕过判定直接 gh pr merge。")
        return 2

    return _merge_flow(args.pr, branch)


def _conflict_flow(pr: dict, branch: str) -> int:
    """CONFLICTING / DIRTY:在该分支工作树里并 master、解 CHANGELOG、推回等 CI。"""
    wt = _worktree_for(branch)
    if wt is None:
        print(f"下一步建议:先建工作树——git worktree add .worktrees/{branch.split('/')[-1]} -b {branch} origin/master,然后重跑本脚本。")
        return 3
    if not _step(f"git fetch origin master({wt})", _run(["git", "fetch", "origin", "master"], cwd=wt)):
        print("下一步建议:网络问题,重跑本脚本。")
        return 1
    r = _run(["git", "merge", "origin/master"], cwd=wt)
    if r.returncode != 0:
        conflicts = [l.split(":", 1)[-1].strip() for l in (r.stdout or "").splitlines()
                     if l.startswith("CONFLICT")]
        if not conflicts:
            print(f"git merge 失败且无冲突清单:{(r.stderr or r.stdout or '').strip()[:300]}")
            return 1
        non_changelog = [f for f in conflicts if f != CHANGELOG]
        if non_changelog:
            _run(["git", "merge", "--abort"], cwd=wt)
            print("[步骤] git merge --abort / OK(有非 CHANGELOG 冲突,留给人工)")
            print("冲突文件:" + ", ".join(conflicts))
            print("下一步建议:人工解冲突后重跑本脚本。")
            return 4
        if not _step(f"resolve_changelog_keep_both({wt})", _run(
                ["python3", str(Path(__file__).resolve().parent / "resolve_changelog_keep_both.py")], cwd=wt)):
            print("下一步建议:解冲突脚本失败,人工看该工作树里的 CHANGELOG。")
            return 1
        chk = _run(["python3", str(Path(__file__).resolve().parent / "check_changelog_structure.py"), CHANGELOG], cwd=wt)
        if not _step("check_changelog_structure", chk):
            print("下一步建议:结构闸红,人工改 CHANGELOG 后 git add + commit + push,再重跑本脚本。")
            return 1
        if not (_step("git add", _run(["git", "add", CHANGELOG], cwd=wt))
                and _step("git commit --no-edit", _run(["git", "commit", "--no-edit"], cwd=wt))
                and _step("git push", _run(["git", "push"], cwd=wt))):
            print("下一步建议:提交/推送失败,人工进该工作树处理后重跑本脚本。")
            return 1
    else:
        # 并 master 干净合上:也要推回去等 CI(与解冲突腿同一出口)
        if not _step("git push", _run(["git", "push"], cwd=wt)):
            print("下一步建议:推送失败,人工处理后重跑本脚本。")
            return 1
    print("冲突已解,等 CI 后重跑本脚本(它会走可合路径完成合并)。")
    return 0


def _merge_flow(pr_number: int, branch: str) -> int:
    """可合路径:删工作树 → 删本地分支 → squash merge(退码 1 复查 state)→ pull → 结构闸。"""
    wt = _worktree_for(branch)
    if wt is not None:
        # 工作树占着分支时 gh pr merge --delete-branch 退码 1(其实已合)×3 的教训
        if not _step(f"git worktree remove --force({wt})", _run(["git", "worktree", "remove", "--force", str(wt)])):
            print("下一步建议:工作树删不掉(可能有未提交改动),人工 `git worktree remove --force <路径>` 后重跑。")
            return 1
    _run(["git", "branch", "-D", branch])  # 本地分支没有就算了,不算失败
    print(f"[步骤] git branch -D {branch}(存在则删,不存在跳过)")
    r = _run(["gh", "pr", "merge", str(pr_number), "--squash", "--delete-branch"])
    if r.returncode != 0:
        # 12-17/12-18 三次退码 1 其实已合的教训:复查 state
        v = _run(["gh", "pr", "view", str(pr_number), "--json", "state"])
        if v.returncode == 0 and json.loads(v.stdout).get("state") == "MERGED":
            print("[步骤] gh pr merge / OK(退码非零但 state=MERGED,视为成功)")
        else:
            print(f"gh pr merge 失败:{(r.stderr or '').strip()[:300]}")
            print("下一步建议:人工 `gh pr view` 看状态;若未合,排除原因后重跑本脚本。")
            return 1
    else:
        print("[步骤] gh pr merge --squash --delete-branch / OK")
    if not _step("git pull --ff-only origin master(主检出)", _run(["git", "pull", "--ff-only", "origin", "master"], cwd=REPO)):
        print("下一步建议:主检出 pull 失败(本地领先或脏),人工处理后手动 git pull --ff-only。")
        return 1
    if not _step("check_changelog_structure(主检出)", _run(
            ["python3", str(Path(__file__).resolve().parent / "check_changelog_structure.py"), CHANGELOG], cwd=REPO)):
        print("下一步建议:合并后 CHANGELOG 结构闸红,跑 scripts/install-git-hooks.sh post-merge 的自动解流程或人工修。")
        return 1
    print(f"PR #{pr_number} 合并完成。")
    return 0


if __name__ == "__main__":
    sys.exit(main())
