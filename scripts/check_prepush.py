#!/usr/bin/env python3
"""pre-push 钩子的三道快闸(#557 两撞 + 链 u 教训,2026-12-21)。

被 .githooks/pre-push 调用;也可手工跑:
  python3 scripts/check_prepush.py <仓根> [local_ref local_sha remote_ref remote_sha]
  python3 scripts/check_prepush.py --conflict-only <仓根> <local_ref> <local_sha> \
      <remote_ref> <remote_sha>
      (--conflict-only 只跑闸 3:一次推送多个分支时,钩子对首条分支行跑全量、
       其余分支行各跑一次闸 3——闸 3 按被推 sha 比对,不能只查第一条,#1782 评审 P2-1)

闸(见 .githooks/pre-push 头注的背景与限界):
  1. check_patch_baseline.py --base-ref refs/remotes/origin/master
     —— 私名 patch 计数基线只许降(#1754/#1761 两次在 CI 才红,1.7 秒本地可拦);
  2. check_changelog_structure.py doc/CHANGELOG.md
     —— CHANGELOG 结构闸(CI「Changelog structure gate」同命令);
  3. git merge-tree --write-tree <被推 sha> refs/remotes/origin/master
     —— 与 origin/master 有冲突 → 拒推(冲突时 GitHub 不起 pull_request
        run,合并链会白等;合并链 #1744)。git 太旧 / 取不到 origin/master
        时打说明跳过;绿时也打印对比的是哪个 origin/master 提交——远端跟踪
        ref 过期时绿是假绿,得能看出比对基准(#1782 评审 P2-2)。推 master
        时跳过本闸。

退出码:0 = 三闸全绿;1 = 任一红(三闸都跑完,一次性报全);2 = 用法错。
纯标准库;目标全程 <10 秒(实测:闸1 ≈1.7s,闸2/3 毫秒级)。

测试参数缝:三道闸各是一个独立函数,仓根、ref、解释器都是显式参数
(缺省值 = 钩子真实用法),scripts/test_check_prepush.py 在临时仓里
分别钉绿路和红路,不依赖本仓状态。
"""
from __future__ import annotations

import subprocess
import sys
from pathlib import Path

ZERO_SHA = "0000000000000000000000000000000000000000"
BASE_REF = "refs/remotes/origin/master"

FIX_PATCH = (
    "修法: 私名 patch 基线只许降不许升(#557)——新测试改用参数缝"
    "(被测函数加只给测试用的参数,缺省 None = 生产行为不变)或假源对象;"
    "不许改大 scripts/patch_baseline.json。"
)
FIX_CHANGELOG = (
    "修法: 按上面 check_changelog_structure.py 的输出修 doc/CHANGELOG.md"
    " 小节结构(小节名、条目格式照邻近条目)。"
)
FIX_CONFLICT = (
    "修法: 先并 master 再推——git merge origin/master 解掉冲突后重推;"
    "带冲突的 PR 不会触发 GitHub 的 pull_request CI run,合并链会白等。"
)


def _run(cmd: list[str], cwd: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, cwd=str(cwd), capture_output=True, text=True, timeout=120)


def _run_guarded(cmd: list[str], cwd: Path, gate: str) -> tuple[subprocess.CompletedProcess[str] | None, str]:
    """跑子命令,把 timeout=120 的 TimeoutExpired 接住(#1782 评审 P2-7:
    不接会 traceback + 退 1,挡推但难看)。返回 (结果, 超时说明);超时则
    结果为 None,说明文字由调用方决定当红(闸 1/2)还是当跳过(闸 3)。"""
    try:
        return _run(cmd, cwd), ""
    except subprocess.TimeoutExpired:
        return None, f"闸超时(>120s): {gate} 跑了 120 秒还没完,大概率是盘/网络卡住"


def check_patch_gate(repo: Path, base_ref: str = BASE_REF, python: str = sys.executable) -> tuple[int, str]:
    """闸 1:私名 patch 计数基线门。返回 (退出码, 输出)。
    闸脚本在当前检出里不存在(功能合入前的旧提交)时打说明按绿处理——
    CI 里的同名门兜底,pre-push 不因旧检出误伤。"""
    if not (repo / "scripts" / "check_patch_baseline.py").is_file():
        return 0, "说明: 当前检出不带 scripts/check_patch_baseline.py,跳过闸 1"
    r, timeout_note = _run_guarded(
        [python, "scripts/check_patch_baseline.py", "--base-ref", base_ref], repo, "闸 1")
    if r is None:
        return 1, timeout_note
    return r.returncode, (r.stdout + r.stderr).strip()


def check_changelog_gate(repo: Path, python: str = sys.executable) -> tuple[int, str]:
    """闸 2:CHANGELOG 结构门。返回 (退出码, 输出)。闸脚本缺席同闸 1 放行。"""
    if not (repo / "scripts" / "check_changelog_structure.py").is_file():
        return 0, "说明: 当前检出不带 scripts/check_changelog_structure.py,跳过闸 2"
    r, timeout_note = _run_guarded(
        [python, "scripts/check_changelog_structure.py", "doc/CHANGELOG.md"], repo, "闸 2")
    if r is None:
        return 1, timeout_note
    return r.returncode, (r.stdout + r.stderr).strip()


def check_merge_conflict(
    repo: Path, ours: str = "HEAD", theirs: str = BASE_REF
) -> tuple[int, str]:
    """闸 3:merge-tree 冲突探测。返回 (退出码, 输出)。
    ours/theirs 是显式参数(参数缝):钩子传被推 sha 与 origin/master,
    测试在临时仓里传自造分支。取不到任一 ref(git rev-parse --verify
    失败)或 git 不支持 --write-tree 时打说明按绿处理(0),不挡推。
    注:git 2.43 对「不可合并的 ref」也退 1(消息 "not something we can
    merge"),与冲突同码,所以先逐个 rev-parse 验 ref,把这类情况挡在
    merge-tree 之前。"""
    for ref in (ours, theirs):
        r, _ = _run_guarded(["git", "rev-parse", "--verify", "--quiet", f"{ref}^{{commit}}"], repo, "ref 校验")
        if r is None or r.returncode != 0:
            return 0, f"说明: 取不到 {ref},跳过冲突探测"
    r, timeout_note = _run_guarded(
        ["git", "merge-tree", "--write-tree", ours, theirs], repo, "merge-tree")
    if r is None:
        return 0, f"说明: {timeout_note},跳过冲突探测(不挡推)"
    if r.returncode == 0:
        # 绿也要报出比的是哪个提交:远端跟踪 ref 在工作树间共享但也可能过期,
        # 过期时这里是假绿,得能看到基准(#1782 评审 P2-2)。
        s, _ = _run_guarded(["git", "rev-parse", "--short", theirs], repo, "short sha")
        shown = s.stdout.strip() if s is not None and s.returncode == 0 else "?"
        return 0, f"对比 {theirs} = {shown}"
    if r.returncode == 1:
        # --write-tree 模式:stdout 首行是树 OID,其后是冲突消息(可能夹空行)。
        lines = [ln for ln in (r.stdout + r.stderr).splitlines() if ln.strip()]
        detail = "\n".join(lines[1:]) if len(lines) > 1 else "(git 未给出冲突明细)"
        return 1, detail
    return 0, f"说明: merge-tree 用不了(退出码 {r.returncode}),跳过冲突探测"


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if not args:
        print(__doc__.strip().splitlines()[0], file=sys.stderr)
        print("用法: check_prepush.py <仓根> [local_ref local_sha remote_ref remote_sha]", file=sys.stderr)
        return 2
    conflict_only = False
    if args[0] == "--conflict-only":
        conflict_only = True
        args = args[1:]
    repo = Path(args[0])
    local_ref = args[1] if len(args) > 1 else "refs/heads/x"
    local_sha = args[2] if len(args) > 2 else "HEAD"
    remote_ref = args[3] if len(args) > 3 else "refs/heads/master"
    ours = local_sha if local_sha != ZERO_SHA and not local_sha.startswith("0000") else "HEAD"

    if conflict_only:
        # 只跑闸 3(一次推多个分支时,钩子对首条分支行之后的每条各调一次)。
        if remote_ref == "refs/heads/master" or ours == "HEAD" and local_ref == "refs/heads/master":
            print(f"[pre-push] 冲突探测({local_ref}): 说明 推 master / 删分支,跳过")
            return 0
        code, out = check_merge_conflict(repo, ours=ours)
        print(f"[pre-push] 冲突探测({local_ref}): {'绿' if code == 0 else '红'}")
        if out:
            print(out)
        if code != 0:
            print(FIX_CONFLICT)
            return 1
        return 0

    codes: list[tuple[str, int, str]] = []
    codes.append(("私名 patch 基线门", *check_patch_gate(repo)))
    codes.append(("CHANGELOG 结构门", *check_changelog_gate(repo)))
    if remote_ref == "refs/heads/master":
        codes.append(("merge-tree 冲突探测", 0, "说明: 推 master,跳过冲突探测(推不上 git 会以 non-ff 拒)"))
    else:
        codes.append(("merge-tree 冲突探测", *check_merge_conflict(repo, ours=ours)))

    red = False
    for name, code, out in codes:
        print(f"[pre-push] {name}: {'绿' if code == 0 else '红'}")
        if out:
            print(out)
        if code != 0:
            red = True
            fix = {
                "私名 patch 基线门": FIX_PATCH,
                "CHANGELOG 结构门": FIX_CHANGELOG,
                "merge-tree 冲突探测": FIX_CONFLICT,
            }[name]
            print(fix)
    if red:
        print("[pre-push] 已拒绝这次推送(红闸见上)。本地修好后重推;要跳过用 git push --no-verify(不建议)。")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
