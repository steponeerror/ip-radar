#!/usr/bin/env python3
r"""merge_pr.py — 合并 PR 的唯一受支持路径(#1337,2026-12-18)。

来源:correct 技能 2026-12-18 盘点,错误类「合并 PR 的手工序列出错」已发生 ≥8 次
——SKIPPED 被当未过空等(#1322/#1324)、退码 1 其实已合(#1304/#1306/#1324)、
CHANGELOG 顶冲突每张手解、工作树占分支导致退码 1。判定 / 冲突 / 顺序三件事
一处写死,调用方(子代理任务书)不再各写各的口径。

用法:python3 scripts/merge_pr.py <PR 号> [--dry-run]

判定(decide,2026-12-18 评审 P1-2 后「失败即拒绝」;豁免条目由
_check_classifications 打印,不是纯函数):
- state:MERGED → 「已合并」类别(先清理工作树 / 本地 / 远端分支,主检出再拉取 + 结构闸;#2094 起见下文);CLOSED 等非
  OPEN → 拒;只有 OPEN 继续;
- 结论走白名单 {SUCCESS, SKIPPED, NEUTRAL}(SKIPPED 空等教训 #1322/#1324);
  白名单外一律败(含 STARTUP_FAILURE / ACTION_REQUIRED),唯 `NON_GATING_WORKFLOWS`
  里的不持门工作流(#2263,CodeQL)与 Code scanning 自建的 `NON_GATING_CHECK_RUNS`
  检查(r5 P2-1)整条豁免——未完成 / 被取消 / 白名单外结论
  都只打印不计入,其余工作流照旧;rollup 条目先归一化
  (二审 P2-3):CheckRun 看 status / conclusion,StatusContext(字段是
  context / state)看 state——SUCCESS 算过,PENDING / EXPECTED 算未完成,
  ERROR / FAILURE 算未过;statusCheckRollup 为空算未就绪;
- mergeStateStatus / mergeable:UNKNOWN = GitHub 还在算可合性,拒绝并提示
  几秒后重跑(开放 PR 在刚推送或基分支刚移动时同样回 UNKNOWN,放行
  GitHub 会拒绝合并,退 1,#1324 夹具其实是已合并 PR 的终态);
  CONFLICTING / DIRTY / BEHIND → 需并 master 或解冲突(BEHIND 的解法就是
  把 origin/master 并进该分支);其余拒绝。#1383(评审回修 P2-5,2026-12-18):
  只在 mergeStateStatus=BLOCKED 且非 dry-run 时才由 main() 用 git fetch
  origin master + git merge-base --is-ancestor 算分支是否落后传进来
  (dry-run 零副作用保持为真,CLEAN/MERGED 不白付网络)——落后且真有没过
  的检查 = 归冲突腿(并 master 等 CI 重跑,2026-12-18 #1379/#1382 两次
  都是这个形态:分支落后 1–2 笔,红在一个 master 已修好的用例上);
  落后但 rollup 全绿(多半缺必需评审,评审回修 P2-1)= 维持拒绝,提示
  等 CI 或看分支保护,不白并 master;不落后 = 维持拒绝但点名没过的检查;
  没算出(fetch 失败、merge-base 补拉分支头后仍失败等)= 与旧输出一致,
  并打一行「落后判断算不出:<git 尾行>」(评审回修 P2-2)。rollup 里没过
  的检查按 #1367 的分组口径取代表条目后再点名;
- rollup 结论:同名检查按 (workflowName, name) 分组、取最新一轮非
  CANCELLED 的结果(#1367,PR 改 base 后旧 run 被取消);整组只有
  CANCELLED 算「未完成」而不是「未过」。

合并收尾(已合并出口 _merged_pull)在结构闸之后自动调
scripts/sync_github_about.py --apply 同步 GitHub About 源数字(#1378);
同步失败只打「跳过(不影响退出码)」,不改退出码。

#1494(2026-12-20)起合并收尾在结构闸之后还跑
scripts/check_conflict_markers.py 全仓冲突标记扫描——结构闸只看
CHANGELOG,别的文件带标记进来它看不见;红走既有「某步执行失败」退码 1,
退出码表不加新义。

合并收尾(2026-12-27 #2094):合并确认成功后的清理抽成 cleanup_after_merge,
顺序固定「删工作树 → 删本地分支 → 查远端(git ls-remote --exit-code)还在就
git push origin --delete」,主合并腿与 CAT_MERGED 重跑出口都走它。不再给
gh pr merge 传 --delete-branch:gh 先删本地分支,分支被工作树占用时本地
删除报错、远端删除就不执行(事实包 docs/reports/2026-12-27-branch-bloat/
facts.md §3:12-19~12-20 合并日志 5 处「脚本没删远端,手工补」,12-26
merge-2039.md 的 ls-remote 读数同证),改为脚本显式逐行删并打印。
GitHub 的 delete_branch_on_merge 设置只管「经 PR 合并」这一类,兜不住
CAT_MERGED 重跑出口与推了不开 PR 的分支,不能只靠它。

退出码:0 = PR 已合并且主检出已更新;1 = 某步执行失败;2 = 判定不可合;
3 = 需先建该分支工作树;4 = 非 CHANGELOG 文件冲突(已 abort,列出文件);
5 = 冲突已解并推送,等 CI 后重跑;6 = 工作树有未提交改动(含未跟踪文件),拒删;
7 = 调用方 cwd 在该 PR 的工作树内,拒绝执行(先 cd 到主检出再跑;dry-run
不拦——它不删任何东西)。
dry-run 不执行任何操作:0 = 判定可合或已合并(打印将走的计划),其余非零同 2
(二审 P2-2: dry-run 的退出码补进表,不再在表外自洽)。

#1817(2026-12-22):合并收尾(删工作树之后的结构闸、冲突标记扫描、About
同步)一律在主检出里执行、脚本路径从主检出根目录解析——从工作树跑本脚本
时工作树已在收尾前被删掉,按本脚本所在目录取路径会 No such file 误报 1。
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

# REPO 只在本脚本自己的检出还存在时有意义(__file__ 推出,#1817 教训:
# 合并收尾阶段工作树可能已被脚本自己删掉,那时的脚本路径一律从
# _merged_pull 的 main_checkout 参数解析,不得用 REPO)。
REPO = Path(__file__).resolve().parent.parent
CHANGELOG = "doc/CHANGELOG.md"
# 2026-12-18 评审 P1-2:结论改白名单(失败即拒绝),不再维护坏结论黑名单
# ——黑名单漏 STARTUP_FAILURE / ACTION_REQUIRED,且 StatusContext 缺
# conclusion 时会被当「过」。
GOOD_CONCLUSIONS = {"SUCCESS", "SKIPPED", "NEUTRAL"}
CONFLICT_STATES = {"CONFLICTING", "DIRTY"}

# 不持门工作流豁免名单(按工作流身份,不按 job 名子串猜;#2263):
# CodeQL(工作流文件 .github/workflows/codeql.yml 的 name:)红了只进
# Code scanning,不挡合并(所有者裁决 2026-12-31 Q8 + 2027-01-01 选 B)。
# 只有这一条;其余工作流失败照旧拒合。
NON_GATING_WORKFLOWS = {"CodeQL (weekly, non-gating)"}

# 同一豁免的第二条名单(按检查名;#2263 r5 P2-1):Code scanning 在 PR 上
# 自建的检查(有新告警时红)不是工作流的 job,workflowName 为空 / None,
# 没有工作流身份可查,只能按名字豁免。
NON_GATING_CHECK_RUNS = {"CodeQL"}

# decide() 返回类别(P2-4:main 按类别分发,不按中文原因字符串 startswith)
CAT_OK = "ok"
CAT_CONFLICT = "conflict"
CAT_FAIL = "fail"
CAT_MERGED = "merged"


def _latest_runs(rollup: list[dict]) -> list[dict]:
    """(#1367)把 statusCheckRollup 压成每组检查一个代表条目。

    PR 改 base(或叠放的 PR 底层合入后改指 master)会在同一 head 上重跑
    一轮,旧 run 被并发策略取消,但 conclusion=CANCELLED 的旧条目仍留在
    rollup 里;逐条判定会把它们判「未过」,而 GitHub 显示全绿。所以按
    CheckRun 的 (workflowName, name) 分组(二审 P2-2:不同工作流的同名
    检查是两组,不能只按 name 并)。组内:有任一条 status != COMPLETED
    (在跑/排队,可能没有 startedAt)就拿最后一条这样的条目当代表,不看
    startedAt(二审 P2-1);否则按 startedAt 从旧到新排(缺的当最旧,
    相等保持原顺序),取最新的那条非 CANCELLED 作代表;整组只有
    CANCELLED 时保留一条作占位,让调用方提示「只有被取消的旧运行」。
    StatusContext 条目(有 context 字段)不参与分组,原样返回。
    """
    by_key: dict[tuple[str, str], list[dict]] = {}
    passthrough: list[dict] = []
    for c in rollup:
        if c.get("context") is not None:
            passthrough.append(c)
            continue
        by_key.setdefault((c.get("workflowName") or "",
                           c.get("name") or "?"), []).append(c)
    picked: list[dict] = []
    for runs in by_key.values():
        # 二审 P2-1:在跑/排队的条目可能没有 startedAt,按 startedAt 排
        # 会把它沉到最旧、拿旧结果放行——优先当代表,不看 startedAt。
        running = [c for c in runs if c.get("status") != "COMPLETED"]
        if running:
            picked.append(running[-1])
            continue
        runs.sort(key=lambda c: c.get("startedAt") or "")
        non_cancelled = [c for c in runs if c.get("conclusion") != "CANCELLED"]
        if non_cancelled:
            picked.append(non_cancelled[-1])
        else:
            picked.append(runs[-1])
    return passthrough + picked


def _check_classifications(rollup: list[dict]) -> tuple[list[str], list[str], list[str], bool]:
    """归一化后的逐条分类(#1383 抽出,decide 与 BLOCKED 点名共用):
    返回 (未完成, 未过, 只有被取消的旧运行, 是否见过持门条目)。
    gating_seen(#2263 r5 P3-3):只要出现任何非豁免的 CheckRun /
    StatusContext 条目即为真——decide 用它把「rollup 非空但只剩不持门
    条目」判成持门检查未就绪,而不是「可合」。"""
    incomplete: list[str] = []
    bad: list[str] = []
    only_cancelled: list[str] = []
    gating_seen = False
    # 二审 P2-3:归一化 CheckRun / StatusContext 两种形态——StatusContext
    # 的字段是 context / state,没有 name / status / conclusion,旧写法对它
    # 恒取 name="?" 且 status 恒缺,一个通过的提交状态检查会永久挡住合并。
    # #1367:同名重复条目(CANCELLED 旧 run + 新 run)先由 _latest_runs
    # 压成每组一个代表条目再逐条分类;StatusContext 原样照旧处理。
    for c in _latest_runs(rollup):
        name = c.get("name") or c.get("context") or "?"
        if c.get("context") is not None:
            gating_seen = True
            st = c.get("state")
            if st == "SUCCESS":
                continue
            if st in ("PENDING", "EXPECTED"):
                incomplete.append(name)
            else:
                bad.append(name)
            continue
        # #2263 r4(P2-1,裁决 B「真不持门」):豁免盖整条——未完成
        # (IN_PROGRESS 等)与被取消同样不挡合并,不只豁免红;明写
        # status / conclusion 放行,证据不静默。r5 P2-1:Code scanning
        # 自建的 CodeQL 检查(无工作流身份,workflowName 空 / None)按
        # 检查名走同一豁免。
        if (c.get("workflowName") in NON_GATING_WORKFLOWS
                or (not c.get("workflowName") and name in NON_GATING_CHECK_RUNS)):
            print(f"忽略了 {c.get('workflowName') or name}(不持门):{name} "
                  f"status={c.get('status')} conclusion={c.get('conclusion')}")
            continue
        gating_seen = True
        if c.get("status") != "COMPLETED":
            incomplete.append(name)
            continue
        if c.get("conclusion") == "CANCELLED":
            # #1367:这一组的所有 run 都被取消(通常是改 base 触发重跑),
            # 不是「未过」——等新结果或手动重跑。
            only_cancelled.append(name)
            continue
        if c.get("conclusion") not in GOOD_CONCLUSIONS:
            bad.append(name)
    return incomplete, bad, only_cancelled, gating_seen


def decide(pr: dict, behind: bool | None = None) -> tuple[str, str]:
    """判定:gh pr view 的 JSON → (类别, 原因)。类别见 CAT_* 常量。
    有 IO 副作用:不持门工作流(#2263 NON_GATING_WORKFLOWS)的条目经
    _check_classifications 打印豁免明细,不再只算不算。

    #1367:rollup 里同名 CheckRun 会因改 base 重跑而出现多条
    (旧条目 conclusion=CANCELLED),先由 _latest_runs 按
    (workflowName, name) 分组取最新非 CANCELLED 的一条作代表再分类;
    整组只有 CANCELLED 记「未完成」而不是「未过」。注意「最新一条
    CANCELLED、旧的一条 SUCCESS → 可合」是有意行为:它依赖前面可合性
    闸(mergeable / mergeStateStatus)先拒掉未就绪的分支,这里不再
    重复挡(二审 P3-3 钉子用例)。#1383 新参 behind:main() 判定前 fetch 后
    用 merge-base 算的「分支是否落后于 origin/master」;None = 没算出
    (fetch 失败等),BLOCKED 口回到旧输出。
    """
    state = pr.get("state")
    if state == "MERGED":
        return CAT_MERGED, "PR 已合并,直接拉取主检出并过结构闸与冲突标记补查"
    if state != "OPEN":
        return CAT_FAIL, f"state={state},不可合"
    bad_state = pr.get("mergeStateStatus")
    mergeable = pr.get("mergeable")
    if "UNKNOWN" in (bad_state, mergeable):
        return CAT_FAIL, "GitHub 还在算可合性(UNKNOWN),几秒后重跑本脚本"
    if bad_state in CONFLICT_STATES or mergeable == "CONFLICTING":
        return CAT_CONFLICT, f"需解冲突(mergeStateStatus={bad_state}, mergeable={mergeable})"
    if bad_state == "BEHIND" or mergeable == "BEHIND":
        return CAT_CONFLICT, "分支落后于 master(BEHIND),把 origin/master 并进该分支后重跑"
    if bad_state == "BLOCKED":
        # #1383:BLOCKED 的真实形态多半是「分支落后 + 分支头检查红在旧代码
        # 上」,光说「不在可合集合」得让人自己想明白;先分类 rollup 拿没过
        # 的检查名,再按落后与否分三支。
        _, bad, only_cancelled, _ = _check_classifications(pr.get("statusCheckRollup") or [])
        if behind is True:
            # 评审回修 P2-1(2026-12-18):只有真有没过的检查(红多半在旧
            # 代码上)才值得白并一次 master;全绿 BLOCKED 多半是缺必需评审,
            # 并了也不会变绿——无证据即无话,退 fail 提示等 CI / 看分支保护。
            if bad:
                names = bad
                reason = ("分支落后于 master,且分支头上的检查没过(多半红在旧代码上)"
                      + (":" + ", ".join(names) if names else "(rollup 里没拿到具体检查名)"))
                return CAT_CONFLICT, reason + ";先把 origin/master 并进分支等 CI 重跑"
            detail = ", ".join(only_cancelled) if only_cancelled else "(空)"
            return CAT_FAIL, (f"分支落后 master,但 rollup 里没有没过的检查:{detail}"
                              ";先等 CI 跑完,或看分支保护/必需评审")
        if behind is False:
            suffix = (":" + ", ".join(bad)) if bad else "(rollup 里没拿到具体检查名)"
            return CAT_FAIL, f"mergeStateStatus=BLOCKED,分支不落后,检查未过{suffix}"
        return CAT_FAIL, f"mergeStateStatus={bad_state} 不在可合集合"
    if bad_state != "CLEAN":
        return CAT_FAIL, f"mergeStateStatus={bad_state} 不在可合集合"
    if mergeable != "MERGEABLE":
        return CAT_FAIL, f"mergeable={mergeable} 不在可合集合"
    rollup = pr.get("statusCheckRollup") or []
    if not rollup:
        return CAT_FAIL, "statusCheckRollup 为空,检查未就绪"
    # 二审 P2-3:归一化 CheckRun / StatusContext 两种形态——StatusContext
    # 的字段是 context / state,没有 name / status / conclusion,旧写法对它
    # 恒取 name="?" 且 status 恒缺,一个通过的提交状态检查会永久挡住合并。
    # #1383:分类循环抽到 _check_classifications(BLOCKED 点名复用),这里只调它。
    incomplete, bad, only_cancelled, gating_seen = _check_classifications(rollup)
    if incomplete:
        return CAT_FAIL, "检查未完成:" + ", ".join(incomplete)
    if only_cancelled:
        return CAT_FAIL, ("检查未完成:" + ", ".join(only_cancelled)
                          + "(只有被取消的旧运行,等新结果或手动重跑)")
    if bad:
        return CAT_FAIL, "检查未过:" + ", ".join(bad)
    # #2263 r5(P3-3):豁免之后若没有任何持门条目(CodeQL 的 check run
    # 先于 CI 登记的几秒窗口),不能拿「没有红」当「可合」——无证据即无话。
    if not gating_seen:
        return CAT_FAIL, "只剩不持门条目,持门检查未就绪"
    return CAT_OK, "可合"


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


def _worktree_for(branch: str, cwd: Path) -> Path | None:
    """按分支名找工作树。cwd 由调用方传(二审 P2-6:其余 git/gh 调用都带
    cwd,这里漏了会让「git 失败」被当成「没找到」——冲突腿误报退 3、合并腿
    静默跳过清理)。git 失败不是没找到:打印 stderr 尾行并退 1。"""
    r = _run(["git", "worktree", "list", "--porcelain"], cwd=cwd)
    if r.returncode != 0:
        tail = (r.stderr or r.stdout or "").strip().splitlines()
        print("git worktree list 失败:" + (tail[-1][:200] if tail else "(无输出)"))
        sys.exit(1)
    cur_path = None
    cur_branch = None
    found = None
    for line in r.stdout.splitlines() + [""]:
        if line.startswith("worktree "):
            cur_path, cur_branch = line.split(" ", 1)[1], None
        elif line.startswith("branch "):
            # 评审 P1-1:按整段 refs/heads/ 前缀剥;rsplit 截短会让
            # fix/xxx 这类带斜杠分支永远匹配不上(本仓分支几乎都带斜杠)
            cur_branch = line.split(" ", 1)[1].removeprefix("refs/heads/")
        elif line == "" and cur_path is not None:
            if cur_branch == branch:
                found = Path(cur_path)
                break
            cur_path, cur_branch = None, None
    return found


def _main_checkout() -> Path:
    """主检出路径(P2-6):从工作树里跑本脚本时 REPO 是工作树,「主检出
    pull」会落错地方。git rev-parse --git-common-dir 从任何工作树都指向
    主仓的 .git,其父目录即主检出;在主检出里跑则回自身。"""
    r = _run(["git", "rev-parse", "--git-common-dir"], cwd=REPO)
    if r.returncode == 0 and r.stdout.strip():
        p = Path(r.stdout.strip())
        if not p.is_absolute():
            p = REPO / p
        return p.parent.resolve()
    return REPO


def _ensure_main_on_master(main_checkout: Path) -> bool:
    """主检出必须在 master(二审 P2-4:原只在合并腿开头查,已合并出口漏查
    ——重跑已合并 PR 时若主检出在别的分支,ff 拉取会把那个分支快进到
    master 还报「已更新」。两个出口共用同一份校验)。"""
    head = _run(["git", "rev-parse", "--abbrev-ref", "HEAD"], cwd=main_checkout)
    if head.returncode != 0 or head.stdout.strip() != "master":
        print(f"主检出不在 master({(head.stdout or head.stderr).strip() or '未知'}),"
              "拒绝对非 master 的主检出做合并收尾。")
        return False
    return True


def _merge_base_check(pr: dict, cwd: Path) -> tuple[bool | None, str]:
    """(#1383)merge-base 落后判断,返回(是否落后, git 尾行):origin/master
    是分支头祖先 = 不落后(退 0);不是 = 落后(退 1);其他退出码 = 分支头
    对象本地多半没有(网页端改过 PR 头等)——先 git fetch origin
    <headRefName>(绝不带 --depth,2026-12-18 仓规)再算一次;仍失败 =
    算不出(None + git 尾行),由 main() 打「落后判断算不出」(评审回修
    P2-2)。"""
    head = pr.get("headRefOid")
    if not head:
        return None, "(pr 没有 headRefOid)"

    def _once() -> tuple[bool | None, str]:
        r = _run(["git", "merge-base", "--is-ancestor", "origin/master", head], cwd=cwd)
        if r.returncode == 0:
            return False, ""
        if r.returncode == 1:
            return True, ""
        tail = (r.stderr or r.stdout or "").strip().splitlines()
        return None, (tail[-1][:200] if tail else "(无输出)")

    behind, tail = _once()
    if behind is not None:
        return behind, tail
    head_ref = pr.get("headRefName", "")
    if head_ref:
        _run(["git", "fetch", "origin", head_ref], cwd=cwd)
        behind, tail = _once()
    return behind, tail


def _cwd_inside(target: Path) -> bool:
    """(#1854,2026-12-22)调用方 cwd 是否在 target 之下(含相等)。
    cwd 拿不到(目录已被删)算不在,交给后续步骤自己报错。"""
    try:
        cwd = Path.cwd()
    except OSError:
        return False
    return cwd == target or target in cwd.parents


def _behind_master(pr: dict, cwd: Path) -> bool | None:
    """(#1383)分支头是否落后于 origin/master:origin/master 是分支头的祖先
    = 不落后(退 0);不是 = 落后(退 1);git 失败 = 算不出(退其他码)。
    由 main() 在 fetch 成功后调(评审回修 P3-3);重试与 git 尾行见
    _merge_base_check。"""
    return _merge_base_check(pr, cwd)[0]


def main() -> int:
    ap = argparse.ArgumentParser(description="合并 PR 的唯一受支持路径(#1337)")
    ap.add_argument("pr", type=int, help="PR 号")
    ap.add_argument("--dry-run", action="store_true", help="只打印判定与计划,不动任何东西")
    args = ap.parse_args()

    main_checkout = _main_checkout()
    r = _run(["gh", "pr", "view", str(args.pr), "--json",
              "number,title,mergeable,mergeStateStatus,statusCheckRollup,headRefName,headRefOid,baseRefName,state"],
             cwd=main_checkout)  # P2-6:gh 调用显式 cwd;#1383 补 headRefOid 供落后判断
    if r.returncode != 0:
        print(f"gh pr view {args.pr} 失败:{(r.stderr or '').strip()[:300]}")
        return 1
    pr = json.loads(r.stdout)
    # #1383(评审回修 P2-5,2026-12-18):只有 BLOCKED 且非 dry-run 才需要
    # 「落后/不落后」之分;其余情形不 fetch——dry-run 零副作用保持为真,
    # CLEAN/MERGED 不白付网络。fetch 失败只提示不中断,behind=None 让
    # BLOCKED 回旧口径;算不出(评审回修 P2-2)打一行尾行,不与「不落后」混淆。
    behind = None
    if pr.get("mergeStateStatus") == "BLOCKED" and not args.dry_run:
        fr = _run(["git", "fetch", "origin", "master"], cwd=main_checkout)
        if fr.returncode != 0:
            tail = (fr.stderr or fr.stdout or "").strip().splitlines()
            print("git fetch origin master 失败,跳过「分支落后」判断:"
                  + (tail[-1][:200] if tail else "(无输出)"))
        else:
            behind, mb_tail = _merge_base_check(pr, main_checkout)
            if behind is None:
                print("落后判断算不出:" + (mb_tail or "(无输出)"))
    cat, reason = decide(pr, behind=behind)
    branch = pr.get("headRefName", "")
    print(f"PR #{pr.get('number')} {pr.get('title', '')!r} branch={branch}")
    print(f"[判定] {reason}")

    # #1854(2026-12-22):调用方 cwd 若在该 PR 的工作树里,合并成功后工作树
    # 被删,调用方的 bash 会被钉死在已删目录(链 B 每条命令报 Working
    # directory does not exist,#1839 只能重派)。在动任何东西之前拒绝退 7;
    # 主检出里跑(正常路径)不受影响——主检出不是分支工作树。dry-run 不删
    # 任何东西,不拦。
    if not args.dry_run and cat in (CAT_OK, CAT_CONFLICT, CAT_MERGED) and branch:
        wt_gate = _worktree_for(branch, main_checkout)
        if wt_gate is not None and _cwd_inside(wt_gate):
            print(f"当前目录 {Path.cwd()} 在待删工作树 {wt_gate} 之内,拒绝执行(退 7)。")
            print("先 cd 到主检出再跑本脚本(可合路径会删该工作树;本脚本一律从主检出跑)。")
            return 7

    if args.dry_run:
        # 二审 P2-2:dry-run 退出码入表——可合 / 已合并退 0(只打印计划),
        # 遇已合并 PR 打印将走的拉取 + 结构闸计划
        if cat == CAT_OK:
            print("[计划] gh pr merge --squash → 删工作树(如有)→ 删本地分支(如有)→ 删远端分支(如还在)"
                  " → 主检出 git pull --ff-only → 结构闸 → 冲突标记扫描 → About 源数字同步")
            return 0
        if cat == CAT_MERGED:
            print("[计划] 删工作树(如有)→ 删本地分支(如有)→ 删远端分支(如还在)"
                  " → 主检出 git pull --ff-only origin master → 结构闸 → 冲突标记扫描 → About 源数字同步")
            return 0
        if cat == CAT_CONFLICT:
            # P1-5:dry-run 打印将要走的冲突计划
            wt = _worktree_for(branch, main_checkout)
            short = branch.split("/")[-1]
            if wt is None:
                print("[冲突计划] 无工作树——本地有分支则"
                      f" git worktree add .worktrees/{short} {branch};"
                      f"没有则 git fetch origin {branch} 后"
                      f" git worktree add .worktrees/{short} -b {branch} origin/{branch}")
                wt_hint = f".worktrees/{short}"
            else:
                wt_hint = str(wt)
            print(f"[冲突计划] 在 {wt_hint} 里:git fetch origin master → git merge origin/master"
                  f" → 冲突清单用 git diff --name-only --diff-filter=U →"
                  f" 只有 CHANGELOG 冲突时 python3 scripts/resolve_changelog_conflict.py {CHANGELOG}"
                  f"(结构闸内含)→ git add/commit/push → 退 5 等 CI")
        print("[计划] 不执行(dry-run)")
        return 2

    if cat == CAT_CONFLICT:
        return _conflict_flow(pr, branch, main_checkout)
    if cat == CAT_MERGED:
        # #2094:重跑出口同样走合并收尾——真实合并常落在「首跑 UNKNOWN、
        # 重跑时 PR 已 MERGED」这条路,旧出口什么都不删,71 个滞留分支的次因。
        # review-2096 P2:清理之前先校验主检出在 master(与 _merge_flow 对齐)
        # ——主检出若正检出着该 PR 分支,_worktree_for 会把主检出本身当工作树
        # 返回,worktree remove 直接指向主检出。
        if not _ensure_main_on_master(main_checkout):
            return 1
        rc = cleanup_after_merge(branch, main_checkout)
        if rc != 0:
            # review-2096 P2:清理失败挡住了主检出拉取,必须明说,不能让调用
            # 方看退出码表反推「主检出还是旧的」
            print("注意:PR 已合并,但主检出尚未拉取(清理未完成);排除上面的问题后重跑本脚本。")
            return rc
        return _merged_pull(main_checkout)
    if cat != CAT_OK:
        print("下一步建议:按上面原因处理;UNKNOWN 几秒后重跑,BEHIND 把 origin/master 并进分支。"
              "不要绕过判定直接 gh pr merge。")
        return 2

    return _merge_flow(args.pr, branch, main_checkout)


def _merged_pull(main_checkout: Path) -> int:
    """PR 已合并的复查出口:主检出 ff 拉取 + 结构闸 + 冲突标记补查。"""
    # 二审 P2-4:与合并腿共用主检出在 master 的校验
    if not _ensure_main_on_master(main_checkout):
        return 1
    if not _step("git pull --ff-only origin master(主检出)", _run(["git", "pull", "--ff-only", "origin", "master"], cwd=main_checkout)):
        print("下一步建议:主检出 pull 失败(本地领先或脏),人工处理后手动 git pull --ff-only。")
        return 1
    # #1817(2026-12-22):结构闸脚本路径必须取 main_checkout——从工作树跑
    # 本脚本时 REPO 是工作树,合并腿删掉工作树后这一步还活着,再用 REPO 拼
    # 路径得 No such file,退出码误报 1(实际已合且主检出已更新)。同函数
    # 里冲突标记扫描与 About 同步早已是 main_checkout 口径,此处补齐。
    if not _step("check_changelog_structure(主检出)", _run(
            ["python3", str(main_checkout / "scripts" / "check_changelog_structure.py"), CHANGELOG], cwd=main_checkout)):
        print("下一步建议:合并后 CHANGELOG 结构闸红,跑 scripts/install-git-hooks.sh post-merge 的自动解流程或人工修。")
        return 1
    # #1494:合并补查加全仓冲突标记扫描(结构闸只看 CHANGELOG;#1431 里
    # 带标记的手册正是从这道盲区进 master 的)。红同走退码 1,退出码表不加新义。
    # 一审 P1-A:脚本路径与仓库根参数都必须取 main_checkout——检查器缺省用
    # __file__ 推自己的仓库根,cwd 不起作用,从工作树跑本脚本时会把工作树
    # 分支当成「刚拉下来的 master」来扫(同 #1378 About 同步的先例;
    # #1817 后本函数所有脚本路径统一走 main_checkout 口径)。
    cm = _run(["python3", str(main_checkout / "scripts" / "check_conflict_markers.py"),
               str(main_checkout)], cwd=main_checkout)
    if not _step("check_conflict_markers(主检出)", cm):
        # 一审 P2-D:检查器先打「共 N 处」再逐条 file:line 点名,_step 只留
        # 最后一行会丢掉全部命中,红时把完整输出原样打出。
        print((cm.stdout or cm.stderr or "").rstrip())
        print("下一步建议:合并后的 master 带冲突标记,按上面点名的 file:line 人工修掉后推回。")
        return 1
    # #1378:合并收尾顺手同步 GitHub About 里的源数字。合并本身已成功,
    # 同步失败只跳过(不影响退出码),留提示给人工。一审 P2-1:路径必须取
    # main_checkout——从工作树跑本脚本时 REPO 是工作树,同步脚本自己的读数
    # 跟脚本路径走,取错树会把工作树分支的旧数字写进 About。
    sync = _run(["python3", str(main_checkout / "scripts" / "sync_github_about.py"), "--apply"], cwd=main_checkout)
    if sync.returncode == 0:
        print("[步骤] GitHub About 源数字同步 / OK")
        # 一审 P2-2:About 是仓外对象没有 diff 可回看,同步脚本的输出
        # (现读数/「将改成」/「已一致」)要带进合并日志,证据不灭失。
        for line in (sync.stdout or "").strip().splitlines():
            print(f"  {line}")
    else:
        # 一审 P2-2:同步脚本报错打在 stdout,stderr 非空才用 stderr
        src = sync.stderr if (sync.stderr or "").strip() else (sync.stdout or "")
        tail = src.strip().splitlines()
        print(f"[步骤] GitHub About 源数字同步 / 跳过(不影响退出码):{tail[-1][:200] if tail else ''}")
    print("PR 已合并,主检出已更新。")
    return 0


def _conflict_flow(pr: dict, branch: str, main_checkout: Path) -> int:
    """CONFLICTING / DIRTY / BEHIND:在该分支工作树里并 master、解 CHANGELOG、推回等 CI。
    出口退 5(P1-5:与「已合并」区分,等 CI 后重跑本脚本走可合路径)。"""
    wt = _worktree_for(branch, main_checkout)
    if wt is None:
        # P2-1:建议命令分「本地有分支 / 没有」两种,原写法从 master 新建
        # 分支会丢掉 PR 的提交
        short = branch.split("/")[-1]
        local = _run(["git", "rev-parse", "--verify", f"refs/heads/{branch}"], cwd=main_checkout)
        if local.returncode == 0:
            print(f"下一步建议:本地已有该分支——git worktree add .worktrees/{short} {branch},然后重跑本脚本。")
        else:
            print(f"下一步建议:git fetch origin {branch} && "
                  f"git worktree add .worktrees/{short} -b {branch} origin/{branch},然后重跑本脚本。")
        return 3
    if not _step(f"git fetch origin master({wt})", _run(["git", "fetch", "origin", "master"], cwd=wt)):
        print("下一步建议:网络问题,重跑本脚本。")
        return 1
    # 二审 P2-9:按建议命令建的工作树本地分支可能没上游,裸 git push 会退 1;
    # 显式推 HEAD 到 origin 同名分支
    push_cmd = ["git", "push", "origin", f"HEAD:refs/heads/{branch}"]
    r = _run(["git", "merge", "origin/master"], cwd=wt)
    if r.returncode != 0:
        # P2-2:冲突清单用 git diff --name-only --diff-filter=U,
        # 不再解析 merge stdout(modify/delete 行截出来不是纯路径)
        u = _run(["git", "diff", "--name-only", "--diff-filter=U"], cwd=wt)
        conflicts = [l.strip() for l in (u.stdout or "").splitlines() if l.strip()]
        if not conflicts:
            print(f"git merge 失败且无冲突清单:{((r.stderr or '') + (r.stdout or '')).strip()[:300]}")
            return 1
        non_changelog = [f for f in conflicts if f != CHANGELOG]
        if non_changelog:
            _run(["git", "merge", "--abort"], cwd=wt)
            print("[步骤] git merge --abort / OK(有非 CHANGELOG 冲突,留给人工)")
            print("冲突文件:" + ", ".join(conflicts))
            print("下一步建议:人工解冲突后重跑本脚本。")
            return 4
        # P1-4:复用已入库的 resolver(带结构闸,退出码 0/1/2/3),
        # 删掉了重复且更弱的 resolve_changelog_keep_both.py
        res = _run(["python3", str(REPO / "scripts" / "resolve_changelog_conflict.py"), CHANGELOG], cwd=wt)
        if not _step(f"resolve_changelog_conflict({wt})", res):
            if res.returncode == 1:
                print("CHANGELOG 没有冲突块(可能已被解过)——人工核对后 git add + commit + push。")
            elif res.returncode == 2:
                print("遇到不认识的冲突风格(diff3 残留?)——人工看该工作树里的 CHANGELOG。")
            elif res.returncode == 3:
                print("冲突已解但结构闸红——人工改 CHANGELOG 后 git add + commit + push。")
            else:
                print("解冲突失败,人工看该工作树里的 CHANGELOG。")
            return 1
        if not (_step("git add", _run(["git", "add", CHANGELOG], cwd=wt))
                and _step("git commit --no-edit", _run(["git", "commit", "--no-edit"], cwd=wt))
                and _step("git push", _run(push_cmd, cwd=wt))):
            print("下一步建议:提交/推送失败,人工进该工作树处理后重跑本脚本。")
            return 1
        print("冲突已解并推送,等 CI 后重跑本脚本(它会走可合路径完成合并)。")
        return 5
    # 并 master 干净合上(BEHIND 走到这):也要推回去等 CI
    # 二审 P2-9:与冲突支分开措辞——这支没有解过冲突
    if not _step("git push", _run(push_cmd, cwd=wt)):
        print("下一步建议:推送失败,人工处理后重跑本脚本。")
        return 1
    print("已并入 origin/master 并推送,等 CI 后重跑本脚本(它会走可合路径完成合并)。")
    return 5


def _merge_flow(pr_number: int, branch: str, main_checkout: Path) -> int:
    """可合路径(P1-3:不可逆操作后置)——先 gh pr merge 确认成功
    (退码 1 复查 state),再删工作树 / 本地分支,最后 pull + 结构闸。"""
    # P2-6:合并前校验主检出在 master(与已合并出口共用同一份,二审 P2-4)
    if not _ensure_main_on_master(main_checkout):
        return 1
    # #2094:不再传 --delete-branch(远端删除改由 cleanup_after_merge 显式
    # 做;gh 先删本地、分支被工作树占用时报错,远端删除就不执行,事实包 §3)。
    r = _run(["gh", "pr", "merge", str(pr_number), "--squash"], cwd=main_checkout)
    if r.returncode != 0:
        # 12-17/12-18 三次退码 1 其实已合的教训:复查 state
        v = _run(["gh", "pr", "view", str(pr_number), "--json", "state"], cwd=main_checkout)
        if v.returncode == 0 and json.loads(v.stdout).get("state") == "MERGED":
            print("[步骤] gh pr merge / OK(退码非零但 state=MERGED,视为成功)")
        else:
            print(f"gh pr merge 失败:{(r.stderr or '').strip()[:300]}")
            print("下一步建议:人工 `gh pr view` 看状态;若未合,排除原因后重跑本脚本。")
            return 1
    else:
        print("[步骤] gh pr merge --squash / OK")

    # 合并确认成功之后才动清理(#2094:工作树/本地/远端三步收进
    # cleanup_after_merge,与 CAT_MERGED 重跑出口共用同一套)
    rc = cleanup_after_merge(branch, main_checkout)
    if rc != 0:
        # review-2096 P2:同 CAT_MERGED 出口——清理失败挡住了拉取,要明说
        print("注意:PR 已合并,但主检出尚未拉取(清理未完成);排除上面的问题后重跑本脚本。")
        return rc
    return _merged_pull(main_checkout)


def cleanup_after_merge(branch: str, main_checkout: Path) -> int:
    """合并成功后的固定收尾(#2094):删工作树 → 删本地分支 → 删远端分支,
    每步逐行打印。远端删除不再依赖 gh --delete-branch(见模块头注 #2094 段):
    先 `git ls-remote --exit-code origin refs/heads/<分支>` 查(退 0 = 还在,
    退 2 = 已不在),还在就 `git push origin --delete`。返回 0 = 清理完成
    (或无可清理);返回 1/6 = 需人工,合并本身已成功、不回滚。"""
    # 工作树:脏工作树拒删,不缺省 --force(P1-3)
    wt = _worktree_for(branch, main_checkout)
    if wt is not None:
        st = _run(["git", "status", "--porcelain"], cwd=wt)
        if st.returncode != 0:
            print(f"git status(工作树 {wt})失败:{(st.stderr or '').strip()[:200]}")
            return 1
        if st.stdout.strip():
            print(f"工作树 {wt} 有未提交改动,拒删(退码 6)。文件:")
            for line in st.stdout.splitlines():
                print(f"       {line}")
            # 二审 P2-5:退 6 时 PR 已合,重跑走的是已合并出口,原「重跑或手动
            # remove」的说法与行为不符;#2094 起重跑出口也走本函数,能清理
            print("下一步建议:清理工作树需手动 `git worktree remove <路径>` + `git branch -D <分支>`;"
                  "或先在别处提交/清理这些改动后重跑本脚本(已合并出口现在会走同一套收尾)。")
            return 6
        if not _step(f"git worktree remove({wt})", _run(["git", "worktree", "remove", str(wt)])):
            print(f"下一步建议:工作树 {wt} 删不掉,人工 `git worktree remove <路径>` 后重跑。")
            return 1
    # 本地分支
    b = _run(["git", "branch", "-D", branch], cwd=main_checkout)
    if b.returncode == 0:
        print(f"[步骤] git branch -D {branch} / OK")
    else:
        print(f"[步骤] git branch -D {branch} / 跳过(本地分支不存在或删失败:{(b.stderr or '').strip()[:120]})")
    # 远端分支(#2094 主修:显式查 + 显式删,不再赌 gh 的 --delete-branch)
    ls = _run(["git", "ls-remote", "--exit-code", "origin", f"refs/heads/{branch}"], cwd=main_checkout)
    if ls.returncode == 2:
        print(f"[步骤] 远端分支 {branch} / 已不在远端,跳过删除")
        return 0
    if ls.returncode != 0:
        print(f"git ls-remote origin refs/heads/{branch} 失败:{(ls.stderr or ls.stdout or '').strip()[:200]}")
        print("下一步建议:网络/权限问题人工排除后,`git push origin --delete <分支>` 补删。")
        return 1
    p = _run(["git", "push", "origin", "--delete", branch], cwd=main_checkout)
    if p.returncode == 0:
        print(f"[步骤] git push origin --delete {branch} / OK")
        return 0
    print(f"git push origin --delete {branch} 失败:{(p.stderr or '').strip()[:200]}")
    # review-2096 P2:与 GitHub delete_branch_on_merge 的竞态——查的时
    # 侯还在、push 的瞬间 GitHub 恰好删掉,报 remote ref does not exist。
    # 再查一次:退 2 = 已被自动删,不算失败(旧写法退 1,merge_chain.sh
    # 只对 rc=2 重试,这一单直接以失败收场)
    ls2 = _run(["git", "ls-remote", "--exit-code", "origin", f"refs/heads/{branch}"], cwd=main_checkout)
    if ls2.returncode == 2:
        print(f"[步骤] 远端分支 {branch} / 已被删(push 时 GitHub 自动删,竞态窗口),跳过")
        return 0
    print("下一步建议:人工 `git push origin --delete <分支>` 补删(GitHub 侧可能还有分支保护拦删除)。")
    return 1


if __name__ == "__main__":
    sys.exit(main())
