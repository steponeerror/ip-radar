"""scripts/merge_pr.py 测试(#1337;2026-12-18 评审 P1×5 + P2×8 后重写)。

跑法(仓根):<venv-python> -m pytest scripts/test_merge_pr.py -q

钉什么(每条写明在什么变异下会红;括号里是评审条目号):
- 「SKIPPED 算过」(P1-2)红在 test_decide_open_skipped_fixture:真实抓取
  (#1324,11 SUCCESS + 1 SKIPPED)只把 state 改成 OPEN,判定把 SKIPPED
  当败时必红;
- 「失败即拒绝」(P1-2)红在 test_decide_* 系列:UNKNOWN(state 还在算)、
  IN_PROGRESS(status 非 COMPLETED)、rollup 为空、STARTUP_FAILURE /
  ACTION_REQUIRED(白名单外)、state=CLOSED 全部拒绝;
- 「已合并 PR 走已合并类别」(P1-2)红在 test_decide_merged_fixture:
  #1324 真实抓取补 state=MERGED,decide 必须归「已合并」而不是判可合;
- 「BEHIND 归需并 master」(P2-5)红在 test_decide_behind_conflict 类;
- 「带斜杠分支找得到工作树」(P1-1)红在 test_worktree_for_slashed_branch:
  porcelain 行按整段 refs/heads/ 前缀剥,截短实现必红;
- 「冲突腿复用已有 resolver、退 5」(P1-4/P1-5)红在
  test_conflict_flow_changelog_only_leg:假 _run 走完 CHANGELOG-only 腿,
  命令清单里必须是 resolve_changelog_conflict.py 且退出码为 5;
- 「非 CHANGELOG 冲突退 4」(P1-1)红在 test_conflict_flow_non_changelog_leg;
- 「不可逆操作后置、脏工作树拒删」(P1-3)红在
  test_merge_flow_merge_before_cleanup / test_merge_flow_dirty_worktree_exit6;
- 「dry-run 不真打 gh、不动任何东西」(P2-3)红在
  test_dry_run_unknown_pr_no_side_effects:spy 对 gh 直接返回退码 1,
  不发网络请求;断言没有任何会改状态的命令;
- 「dry-run 打印冲突计划」(P1-5)红在 test_dry_run_conflict_prints_plan;
- 「CHANGELOG 冲突自动解」红在 test_changelog_conflict_resolved:临时仓两
  分支各在「新增」顶部加一行制造真冲突,resolve_changelog_conflict.py +
  结构闸都要绿且两侧条目都在——解法改成只留一侧或丢条目时必红。

monkeypatch 纪律(#557 补丁基线门):只 patch 公开名(subprocess.run、
merge_pr._run、sys.argv),不碰实例私有属性。
"""
from __future__ import annotations

import json
import pathlib
import subprocess
import sys

import pytest

_REPO = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_REPO / "scripts"))
import merge_pr  # noqa: E402

FIXTURE_MERGED = _REPO / "scripts" / "fixtures" / "merge_pr_1324_skipped_ok.json"
FIXTURE_OPEN = _REPO / "scripts" / "fixtures" / "merge_pr_open_skipped_ok.json"
FIXTURE_FAIL = _REPO / "scripts" / "fixtures" / "merge_pr_failure.json"


def _git(repo: pathlib.Path, *args: str) -> subprocess.CompletedProcess:
    # 与 test_post_merge_hook.py 同律:core.hooksPath= 空掉,不吃开发机全局钩子
    return subprocess.run(
        ["git", "-c", "core.hooksPath=", "-C", str(repo), *args], capture_output=True, text=True)


def _open_pr() -> dict:
    return json.loads(FIXTURE_OPEN.read_text(encoding="utf-8"))


# ---------- decide(P1-2 / P2-5) ----------

def test_decide_merged_fixture() -> None:
    """#1324 真实抓取(已合并 PR):归「已合并」类别,不判可合。"""
    pr = json.loads(FIXTURE_MERGED.read_text(encoding="utf-8"))
    cat, reason = merge_pr.decide(pr)
    assert cat == "merged", reason


def test_decide_open_skipped_fixture() -> None:
    """同一份真实检查组合(11 SUCCESS + 1 SKIPPED)在 OPEN 态:UNKNOWN 先拒,
    但拒因只点名可合性、不点名 SKIPPED(P1-2:SKIPPED 不再是拒因);
    UNKNOWN 换成 CLEAN/MERGEABLE 后必须判可合(钉「SKIPPED 算过」)。"""
    pr = _open_pr()
    cat, reason = merge_pr.decide(pr)
    assert cat == "fail" and "还在算" in reason and "SKIPPED" not in reason, reason
    pr["mergeStateStatus"] = "CLEAN"
    pr["mergeable"] = "MERGEABLE"
    cat, reason = merge_pr.decide(pr)
    assert cat == "ok", reason


def _ready_open_pr() -> dict:
    """OPEN 且可合性已算完(CLEAN/MERGEABLE)的基线,给 rollup 类用例用。"""
    pr = _open_pr()
    pr["mergeStateStatus"] = "CLEAN"
    pr["mergeable"] = "MERGEABLE"
    return pr


def test_decide_failure_fixture() -> None:
    """FAILURE 夹具必须判不可合,且原因点名那一项检查。"""
    pr = json.loads(FIXTURE_FAIL.read_text(encoding="utf-8"))
    pr["mergeStateStatus"] = "CLEAN"
    pr["mergeable"] = "MERGEABLE"  # 真实抓取里是 UNKNOWN,先排除 UNKNOWN 口,专钉结论检查
    cat, reason = merge_pr.decide(pr)
    assert cat == "fail"
    failed_name = next(c["name"] for c in pr["statusCheckRollup"] if c["conclusion"] == "FAILURE")
    assert failed_name in reason


@pytest.mark.parametrize("conclusion", ["ERROR", "CANCELLED", "TIMED_OUT",
                                        "STARTUP_FAILURE", "ACTION_REQUIRED"])
def test_decide_conclusion_whitelist(conclusion: str) -> None:
    """结论走白名单:白名单外(SUCCESS/SKIPPED/NEUTRAL 之外)一律败。"""
    pr = _ready_open_pr()
    pr["statusCheckRollup"][0]["conclusion"] = conclusion
    cat, reason = merge_pr.decide(pr)
    assert cat == "fail", reason
    assert "检查未过" in reason


def test_decide_in_progress_not_completed() -> None:
    """status != COMPLETED(IN_PROGRESS / QUEUED)算未完成,不放行。"""
    pr = _ready_open_pr()
    pr["statusCheckRollup"][0]["status"] = "IN_PROGRESS"
    pr["statusCheckRollup"][0]["conclusion"] = None
    cat, reason = merge_pr.decide(pr)
    assert cat == "fail", reason
    assert "未完成" in reason


def test_decide_empty_rollup_not_ready() -> None:
    """rollup 为空 = 检查未就绪,不放行。"""
    pr = _ready_open_pr()
    pr["statusCheckRollup"] = []
    cat, reason = merge_pr.decide(pr)
    assert cat == "fail", reason
    assert "就绪" in reason or "空" in reason


def test_decide_open_unknown_rejected() -> None:
    """OPEN + UNKNOWN:GitHub 还在算可合性,必须拒绝而不是放行。"""
    pr = _open_pr()
    pr["mergeStateStatus"] = "UNKNOWN"
    cat, reason = merge_pr.decide(pr)
    assert cat == "fail"
    assert "还在算" in reason


def test_decide_closed_state_rejected() -> None:
    pr = _open_pr()
    pr["state"] = "CLOSED"
    cat, reason = merge_pr.decide(pr)
    assert cat == "fail"
    assert "CLOSED" in reason


def test_decide_conflicting() -> None:
    pr = _open_pr()
    pr["mergeStateStatus"] = "CONFLICTING"
    pr["mergeable"] = "MERGEABLE"  # 真实抓取里是 UNKNOWN,先排除 UNKNOWN 口
    cat, reason = merge_pr.decide(pr)
    assert cat == "conflict" and "需解冲突" in reason


def test_decide_behind_conflict_class() -> None:
    """BEHIND 归入「需要并 master」(P2-5),建议里点名把 origin/master 并进分支。"""
    pr = _open_pr()
    pr["mergeStateStatus"] = "BEHIND"
    pr["mergeable"] = "MERGEABLE"  # 真实抓取里是 UNKNOWN,先排除 UNKNOWN 口
    cat, reason = merge_pr.decide(pr)
    assert cat == "conflict", reason
    assert "master" in reason


# ---------- _worktree_for(P1-1) ----------

def test_worktree_for_slashed_branch(tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """带斜杠分支名(fix/x-y)必须找得到工作树——截短实现把 refs/heads/
    fix/x-y 截成 x-y,恒不相等,本仓分支几乎都带斜杠。"""
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q", "-b", "master")
    _git(repo, "config", "user.name", "steponeerror")
    _git(repo, "config", "user.email", "huxiao0207@qq.com")
    (repo / "f.txt").write_text("x", encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "base")
    r = _git(repo, "worktree", "add", ".worktrees/x", "-b", "fix/x-y")
    assert r.returncode == 0, r.stderr
    monkeypatch.chdir(repo)
    wt = merge_pr._worktree_for("fix/x-y")
    assert wt is not None and wt.name == "x", f"带斜杠分支找不到工作树:{wt}"
    assert merge_pr._worktree_for("fix/not-there") is None


class _ScriptedRun:
    """假 _run:按谓词返回脚本化结果,记录全部调用(测流程顺序)。"""

    def __init__(self, rules: list[tuple[object, subprocess.CompletedProcess]]) -> None:
        # rules: [(谓词 cmd->bool 或 None 通配, 结果), ...];命中即返回,不命中报错
        self.rules = rules
        self.calls: list[tuple[list[str], pathlib.Path | None]] = []

    def __call__(self, cmd: list[str], cwd: pathlib.Path | None = None) -> subprocess.CompletedProcess:
        self.calls.append(([str(c) for c in cmd], cwd))
        for pred, res in self.rules:
            if pred is None or pred([str(c) for c in cmd]):
                return res
        raise AssertionError(f"假 _run 没有匹配的规则:{cmd}")


WT = "/tmp/fake-wt"
BRANCH = "fix/1337-merge-pr"


def _porcelain() -> str:
    return f"worktree /main\nbranch refs/heads/master\n\nworktree {WT}\nbranch refs/heads/{BRANCH}\n"


# ---------- _conflict_flow(P1-1 / P1-4 / P1-5 / P2-2) ----------

def test_conflict_flow_changelog_only_leg(monkeypatch: pytest.MonkeyPatch) -> None:
    """CHANGELOG-only 冲突:复用已有 resolver(P1-4)、退 5(P1-5)、
    冲突清单用 diff --diff-filter=U(P2-2)。"""
    runner = _ScriptedRun([
        (lambda c: c[:3] == ["git", "worktree", "list"], subprocess.CompletedProcess([], 0, _porcelain(), "")),
        (lambda c: c[:2] == ["git", "fetch"], subprocess.CompletedProcess([], 0, "", "")),
        (lambda c: c[:2] == ["git", "merge"] and "diff-filter" not in " ".join(c),
         subprocess.CompletedProcess([], 1, "CONFLICT (content): Merge conflict in doc/CHANGELOG.md\n", "")),
        (lambda c: c[:3] == ["git", "diff", "--name-only"],
         subprocess.CompletedProcess([], 0, "doc/CHANGELOG.md\n", "")),
        (lambda c: c[0] == "python3" and c[1].endswith("resolve_changelog_conflict.py"),
         subprocess.CompletedProcess([], 0, "resolved 1 hunk(s)\n", "")),
        (lambda c: c[:2] == ["git", "add"], subprocess.CompletedProcess([], 0, "", "")),
        (lambda c: c[:2] == ["git", "commit"], subprocess.CompletedProcess([], 0, "", "")),
        (lambda c: c[:2] == ["git", "push"], subprocess.CompletedProcess([], 0, "", "")),
    ])
    monkeypatch.setattr(merge_pr, "_run", runner)
    rc = merge_pr._conflict_flow({"headRefName": BRANCH}, BRANCH, pathlib.Path("/main"))
    assert rc == 5, f"冲突腿应退 5(等 CI 后重跑),实际 {rc}"
    cmds = [" ".join(c) for c, _ in runner.calls]
    assert any("resolve_changelog_conflict.py" in c for c in cmds), f"未复用已有 resolver:{cmds}"
    assert not any("resolve_changelog_keep_both" in c for c in cmds)
    assert any("--diff-filter=U" in c for c in cmds), f"冲突清单未用 diff-filter=U:{cmds}"
    assert not any("--force" in c for c in cmds)


def test_conflict_flow_non_changelog_leg(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture) -> None:
    """非 CHANGELOG 冲突:abort 后退 4 并列出文件(P1-1 冲突腿可用性)。"""
    runner = _ScriptedRun([
        (lambda c: c[:3] == ["git", "worktree", "list"], subprocess.CompletedProcess([], 0, _porcelain(), "")),
        (lambda c: c[:2] == ["git", "fetch"], subprocess.CompletedProcess([], 0, "", "")),
        (lambda c: c[:2] == ["git", "merge"] and "diff-filter" not in " ".join(c),
         subprocess.CompletedProcess([], 1, "CONFLICT (modify/delete): backend/x.py\n", "")),
        (lambda c: c[:3] == ["git", "diff", "--name-only"],
         subprocess.CompletedProcess([], 0, "backend/x.py\ndoc/CHANGELOG.md\n", "")),
        (lambda c: c[:3] == ["git", "merge", "--abort"], subprocess.CompletedProcess([], 0, "", "")),
    ])
    monkeypatch.setattr(merge_pr, "_run", runner)
    rc = merge_pr._conflict_flow({"headRefName": BRANCH}, BRANCH, pathlib.Path("/main"))
    assert rc == 4
    out = capsys.readouterr().out
    assert "backend/x.py" in out, "冲突文件清单应来自 diff --diff-filter=U 并列出"


def test_conflict_flow_exit5_on_clean_merge(monkeypatch: pytest.MonkeyPatch) -> None:
    """干净并上 master 那支也退 5(P1-5:不再与「已合并」共用退码 0)。"""
    runner = _ScriptedRun([
        (lambda c: c[:3] == ["git", "worktree", "list"], subprocess.CompletedProcess([], 0, _porcelain(), "")),
        (lambda c: c[:2] == ["git", "fetch"], subprocess.CompletedProcess([], 0, "", "")),
        (lambda c: c[:2] == ["git", "merge"], subprocess.CompletedProcess([], 0, "Already up to date.\n", "")),
        (lambda c: c[:2] == ["git", "push"], subprocess.CompletedProcess([], 0, "", "")),
    ])
    monkeypatch.setattr(merge_pr, "_run", runner)
    assert merge_pr._conflict_flow({"headRefName": BRANCH}, BRANCH, pathlib.Path("/main")) == 5


def test_conflict_flow_missing_worktree_suggests_correct_commands(
        monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture) -> None:
    """无工作树时的建议命令要分「本地有分支 / 没有」两种(P2-1),且退 3。"""
    empty = "worktree /main\nbranch refs/heads/master\n\n"
    # 本地有分支:建议 worktree add <branch>(不带 -b origin/master)
    runner = _ScriptedRun([
        (lambda c: c[:3] == ["git", "worktree", "list"], subprocess.CompletedProcess([], 0, empty, "")),
        (lambda c: c[:2] == ["git", "rev-parse"], subprocess.CompletedProcess([], 0, "", "")),
    ])
    monkeypatch.setattr(merge_pr, "_run", runner)
    rc = merge_pr._conflict_flow({"headRefName": BRANCH}, BRANCH, pathlib.Path("/main"))
    assert rc == 3
    out = capsys.readouterr().out
    assert f"git worktree add .worktrees/{BRANCH.split('/')[-1]} {BRANCH}" in out
    assert "-b" not in out
    # 本地没有:建议 fetch + worktree add -b origin/<branch>
    runner = _ScriptedRun([
        (lambda c: c[:3] == ["git", "worktree", "list"], subprocess.CompletedProcess([], 0, empty, "")),
        (lambda c: c[:2] == ["git", "rev-parse"], subprocess.CompletedProcess([], 1, "", "fatal: not found")),
    ])
    monkeypatch.setattr(merge_pr, "_run", runner)
    rc = merge_pr._conflict_flow({"headRefName": BRANCH}, BRANCH, pathlib.Path("/main"))
    assert rc == 3
    out = capsys.readouterr().out
    assert f"git fetch origin {BRANCH}" in out
    assert f"git worktree add .worktrees/{BRANCH.split('/')[-1]} -b {BRANCH} origin/{BRANCH}" in out
    assert f"-b {BRANCH} origin/master" not in out


# ---------- _merge_flow(P1-3 / P2-6) ----------

def _merge_runner(*, dirty: bool, wt_present: bool) -> _ScriptedRun:
    porcelain = _porcelain() if wt_present else "worktree /main\nbranch refs/heads/master\n\n"
    status_out = " M progress.md\n" if dirty else ""
    return _ScriptedRun([
        (lambda c: c[:3] == ["git", "worktree", "list"], subprocess.CompletedProcess([], 0, porcelain, "")),
        (lambda c: c[:3] == ["git", "rev-parse", "--git-common-dir"], subprocess.CompletedProcess([], 0, "/main/.git\n", "")),
        (lambda c: c[:2] == ["git", "rev-parse"], subprocess.CompletedProcess([], 0, "master\n", "")),
        (lambda c: c[:3] == ["gh", "pr", "merge"], subprocess.CompletedProcess([], 0, "", "")),
        (lambda c: c[:2] == ["gh", "pr"], subprocess.CompletedProcess([], 0, json.dumps({"state": "OPEN"}), "")),
        (lambda c: c[:2] == ["git", "status"], subprocess.CompletedProcess([], 0, status_out, "")),
        (lambda c: c[:3] == ["git", "worktree", "remove"], subprocess.CompletedProcess([], 0, "", "")),
        (lambda c: c[:2] == ["git", "branch"], subprocess.CompletedProcess([], 0, "", "")),
        (lambda c: c[:2] == ["git", "pull"], subprocess.CompletedProcess([], 0, "", "")),
        (lambda c: c[0] == "python3" and c[1].endswith("check_changelog_structure.py"), subprocess.CompletedProcess([], 0, "", "")),
    ])


def test_merge_flow_merge_before_cleanup(monkeypatch: pytest.MonkeyPatch) -> None:
    """不可逆操作后置(P1-3):gh pr merge 必须发生在 worktree remove /
    branch -D 之前;主检出校验在 master(P2-6)。"""
    runner = _merge_runner(dirty=False, wt_present=True)
    monkeypatch.setattr(merge_pr, "_run", runner)
    rc = merge_pr._merge_flow(1, BRANCH, pathlib.Path("/main"))
    assert rc == 0
    order = [" ".join(c) for c, _ in runner.calls]
    idx = {name: next(i for i, c in enumerate(order) if c.startswith(name))
           for name in ("gh pr merge", "git worktree remove", "git branch")}
    assert idx["gh pr merge"] < idx["git worktree remove"], "删除动作被排到了合并之前"
    assert idx["gh pr merge"] < idx["git branch"], "删分支被排到了合并之前"
    pull_cwd = next(cwd for c, cwd in runner.calls if c[:2] == ["git", "pull"])
    assert pull_cwd is not None and str(pull_cwd) == "/main", f"pull 应落在主检出,实际 {pull_cwd}"


def test_merge_flow_dirty_worktree_exit6(monkeypatch: pytest.MonkeyPatch) -> None:
    """工作树有未提交改动:拒删(退 6)、列出文件、不用 --force(P1-3)。"""
    runner = _merge_runner(dirty=True, wt_present=True)
    monkeypatch.setattr(merge_pr, "_run", runner)
    rc = merge_pr._merge_flow(1, BRANCH, pathlib.Path("/main"))
    assert rc == 6, f"脏工作树应拒删退 6,实际 {rc}"
    all_cmds = " ".join(" ".join(c) for c, _ in runner.calls)
    assert "--force" not in all_cmds, "缺省不得用 --force"
    assert not any(c[0].startswith("git worktree remove") for c, _ in runner.calls)
    assert "gh pr merge" in all_cmds  # 合并本身已成功,清理失败不回滚合并


# ---------- main / dry-run(P1-5 / P2-3 / P2-4) ----------

def test_dry_run_unknown_pr_no_side_effects(monkeypatch: pytest.MonkeyPatch) -> None:
    """不存在的 PR 号:dry-run 退出非零、不真打 gh(P2-3)、不发任何会改
    状态的命令。"""
    calls: list[list[str]] = []

    def spy(cmd, cwd=None, **kw):  # noqa: ANN001, ANN003
        cmds = [str(c) for c in cmd]
        calls.append(cmds)
        if cmds[:1] == ["gh"]:
            return subprocess.CompletedProcess(cmd, 1, "", "gh: no pull requests found")
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr(merge_pr, "_run", spy)
    monkeypatch.setattr(sys, "argv", ["merge_pr.py", "999999999", "--dry-run"])
    rc = merge_pr.main()
    assert rc != 0
    mutating = {"worktree", "branch", "merge", "pull", "push", "commit"}
    for cmd in calls:
        if cmd[:1] == ["gh"] and cmd[1:2] == ["pr"]:
            assert cmd[2:3] in (["view"],), f"状态改动命令泄漏:{cmd}"
        else:
            assert not (set(cmd) & mutating), f"状态改动命令泄漏:{cmd}"


def test_dry_run_conflict_prints_plan(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture) -> None:
    """dry-run 遇冲突 PR 要打印将要走的冲突计划(P1-5),退码非零。"""
    pr = _open_pr()
    pr["mergeStateStatus"] = "CONFLICTING"
    pr["mergeable"] = "MERGEABLE"  # 真实抓取里是 UNKNOWN,先排除 UNKNOWN 口
    runner = _ScriptedRun([
        (lambda c: c[:3] == ["git", "rev-parse", "--git-common-dir"], subprocess.CompletedProcess([], 0, "/main/.git\n", "")),
        (lambda c: c[:3] == ["gh", "pr", "view"], subprocess.CompletedProcess([], 0, json.dumps(pr), "")),
        (lambda c: c[:3] == ["git", "worktree", "list"], subprocess.CompletedProcess([], 0, "", "")),
    ])
    monkeypatch.setattr(merge_pr, "_run", runner)
    monkeypatch.setattr(sys, "argv", ["merge_pr.py", "1", "--dry-run"])
    rc = merge_pr.main()
    assert rc != 0
    out = capsys.readouterr().out
    assert "冲突" in out and "resolve_changelog_conflict" in out, f"dry-run 未打印冲突计划:{out}"


def test_main_dispatches_on_category_not_reason(monkeypatch: pytest.MonkeyPatch) -> None:
    """main 按类别分发,不按中文原因字符串 startswith(P2-4):
    把原因里的措辞改掉,腿照样走对。"""
    pr = _open_pr()
    pr["mergeStateStatus"] = "CONFLICTING"
    pr["mergeable"] = "MERGEABLE"  # 真实抓取里是 UNKNOWN,先排除 UNKNOWN 口
    pr["headRefName"] = BRANCH  # 对齐假 porcelain 里的分支名
    runner = _ScriptedRun([
        (lambda c: c[:3] == ["git", "rev-parse", "--git-common-dir"], subprocess.CompletedProcess([], 0, "/main/.git\n", "")),
        (lambda c: c[:3] == ["gh", "pr", "view"], subprocess.CompletedProcess([], 0, json.dumps(pr), "")),
        (lambda c: c[:3] == ["git", "worktree", "list"], subprocess.CompletedProcess([], 0, _porcelain(), "")),
        (lambda c: c[:2] == ["git", "fetch"], subprocess.CompletedProcess([], 0, "", "")),
        (lambda c: c[:2] == ["git", "merge"], subprocess.CompletedProcess([], 0, "", "")),
        (lambda c: c[:2] == ["git", "push"], subprocess.CompletedProcess([], 0, "", "")),
    ])
    monkeypatch.setattr(merge_pr, "_run", runner)
    monkeypatch.setattr(sys, "argv", ["merge_pr.py", "1", "--dry-run"])
    assert merge_pr.main() != 0  # dry-run 先走一遍确认判定正常
    runner.calls.clear()
    monkeypatch.setattr(sys, "argv", ["merge_pr.py", "1"])
    rc = merge_pr.main()
    assert rc == 5 and any(c[:2] == ["git", "push"] for c, _ in runner.calls)


# ---------- 临时仓真实冲突(P1-4 复用已有 resolver) ----------

def test_changelog_conflict_resolved(tmp_path: pathlib.Path) -> None:
    """临时仓造一次真实 CHANGELOG 冲突(两分支各在「新增」顶部加一行),
    已入库的 resolve_changelog_conflict.py + 结构闸都要过,且两侧条目都保留。"""
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "doc").mkdir()
    cl = repo / "doc" / "CHANGELOG.md"
    cl.write_text(
        "# Changelog\n\n## Unreleased\n\n### 新增 Added\n\n"
        "  - **基础条目(#0,2026-12-18)**:中文。\n\n### 修复 Fixed\n\n"
        "  - **基础修复(#1,2026-12-18)**:中文。\n",
        encoding="utf-8")
    _git(repo, "init", "-q", "-b", "master")
    _git(repo, "config", "user.name", "steponeerror")
    _git(repo, "config", "user.email", "huxiao0207@qq.com")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "base")
    _git(repo, "checkout", "-qb", "feature")
    cl.write_text(cl.read_text(encoding="utf-8").replace(
        "### 新增 Added\n",
        "### 新增 Added\n\n  - **分支条目(#9,2026-12-18)**:来自 feature。\n", 1), encoding="utf-8")
    _git(repo, "commit", "-qam", "feature entry")
    _git(repo, "checkout", "-q", "master")
    cl.write_text(cl.read_text(encoding="utf-8").replace(
        "### 新增 Added\n",
        "### 新增 Added\n\n  - **主干条目(#8,2026-12-18)**:来自 master。\n", 1), encoding="utf-8")
    _git(repo, "commit", "-qam", "master entry")
    m = _git(repo, "merge", "feature")
    assert m.returncode != 0, "夹具没造出冲突"
    assert "<<<<<<<" in cl.read_text(encoding="utf-8")

    resolver = _REPO / "scripts" / "resolve_changelog_conflict.py"
    checker = _REPO / "scripts" / "check_changelog_structure.py"
    r = subprocess.run([sys.executable, str(resolver), "doc/CHANGELOG.md"],
                       cwd=repo, capture_output=True, text=True)
    assert r.returncode == 0, r.stdout + r.stderr
    c = subprocess.run([sys.executable, str(checker), "doc/CHANGELOG.md"],
                       cwd=repo, capture_output=True, text=True)
    assert c.returncode == 0, c.stdout + c.stderr
    text = cl.read_text(encoding="utf-8")
    assert "<<<<<<<" not in text
    assert "分支条目" in text and "主干条目" in text, "keep-both 丢了一侧条目"
