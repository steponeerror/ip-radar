"""scripts/merge_pr.py 测试(#1337)。

跑法(仓根):<venv-python> -m pytest scripts/test_merge_pr.py -q

钉什么(每条写明在什么变异下会红):
- 「SKIPPED 算过」红在 test_decide_real_fixture_1324:12-18 真实夹具(#1324,
  11 SUCCESS + 1 SKIPPED)曾被子代理当未过空等到时间帽 ×3,判定改回把
  SKIPPED 当败时必红;
- 「FAILURE 算败且点名」红在 test_decide_failure_fixture:夹具由真实 #1324
  只改一处(SKIPPED→FAILURE),判定放行任何 BAD_CONCLUSIONS 成员时必红;
- 「dry-run 不动任何东西」红在 test_dry_run_unknown_pr_no_side_effects:
  对不存在的 PR 号,monkeypatch subprocess.run 记录全部调用——断言没有任何
  会改状态的命令(worktree remove / branch -D / gh pr merge / pull / push);
- 「CHANGELOG 冲突自动解」红在 test_changelog_conflict_resolved:临时仓两
  分支各在「新增」顶部加一行制造真冲突,resolve_changelog_keep_both.py +
  check_changelog_structure.py 两条腿都要绿且两侧条目都在——解法改成
  只留一侧或丢条目时必红。

monkeypatch 纪律(#557 补丁基线门):只 patch 公开名(subprocess.run),
不碰模块私有属性。
"""
from __future__ import annotations

import json
import pathlib
import shutil
import subprocess
import sys

import pytest

_REPO = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_REPO / "scripts"))
import merge_pr  # noqa: E402

FIXTURE_OK = _REPO / "scripts" / "fixtures" / "merge_pr_1324_skipped_ok.json"
FIXTURE_FAIL = _REPO / "scripts" / "fixtures" / "merge_pr_failure.json"


def _git(repo: pathlib.Path, *args: str) -> subprocess.CompletedProcess:
    # 与 test_post_merge_hook.py 同律:core.hooksPath= 空掉,不吃开发机全局钩子
    return subprocess.run(
        ["git", "-c", "core.hooksPath=", "-C", str(repo), *args], capture_output=True, text=True)


def test_decide_real_fixture_1324() -> None:
    """12-18 真实夹具(#1324,11 SUCCESS + 1 SKIPPED)必须判可合。"""
    pr = json.loads(FIXTURE_OK.read_text(encoding="utf-8"))
    ok, reason = merge_pr.decide(pr)
    assert ok, reason


def test_decide_failure_fixture() -> None:
    """FAILURE 夹具必须判不可合,且原因点名那一项检查。"""
    pr = json.loads(FIXTURE_FAIL.read_text(encoding="utf-8"))
    ok, reason = merge_pr.decide(pr)
    assert not ok
    failed_name = next(c["name"] for c in pr["statusCheckRollup"] if c["conclusion"] == "FAILURE")
    assert failed_name in reason


@pytest.mark.parametrize("conclusion", ["ERROR", "CANCELLED", "TIMED_OUT"])
def test_decide_other_bad_conclusions(conclusion: str) -> None:
    pr = json.loads(FIXTURE_OK.read_text(encoding="utf-8"))
    pr["statusCheckRollup"][0]["conclusion"] = conclusion
    ok, reason = merge_pr.decide(pr)
    assert not ok
    assert conclusion in reason or "检查未过" in reason


def test_decide_conflicting() -> None:
    pr = json.loads(FIXTURE_OK.read_text(encoding="utf-8"))
    pr["mergeStateStatus"] = "CONFLICTING"
    ok, reason = merge_pr.decide(pr)
    assert not ok and "需解冲突" in reason


def test_dry_run_unknown_pr_no_side_effects(monkeypatch: pytest.MonkeyPatch, tmp_path: pathlib.Path) -> None:
    """不存在的 PR 号:dry-run 退出非零,且不发出任何会改状态的命令。"""
    calls: list[list[str]] = []
    real_run = subprocess.run

    def spy(cmd, **kw):  # noqa: ANN001, ANN003
        calls.append([str(c) for c in cmd])
        return real_run(cmd, **kw)

    monkeypatch.setattr(merge_pr.subprocess, "run", spy)
    monkeypatch.setattr(sys, "argv", ["merge_pr.py", "999999999", "--dry-run"])
    rc = merge_pr.main()
    assert rc != 0
    mutating = {"worktree", "branch", "merge", "pull", "push", "commit"}
    for cmd in calls:
        if cmd[:1] == ["gh"] and cmd[1:2] == ["pr"]:
            assert cmd[2:3] in (["view"],), f"状态改动命令泄漏:{cmd}"
        else:
            assert not (set(cmd) & mutating), f"状态改动命令泄漏:{cmd}"


def test_changelog_conflict_resolved(tmp_path: pathlib.Path) -> None:
    """临时仓造一次真实 CHANGELOG 冲突(两分支各在「新增」顶部加一行),
    解法脚本 + 结构闸都要过,且两侧条目都保留。"""
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "doc").mkdir()
    (repo / "scripts").mkdir()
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
    # 分支与 master 各在「新增」顶部加一行 → 合并必冲突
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

    resolver = _REPO / "scripts" / "resolve_changelog_keep_both.py"
    checker = _REPO / "scripts" / "check_changelog_structure.py"
    r = subprocess.run([sys.executable, str(resolver)], cwd=repo, capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    c = subprocess.run([sys.executable, str(checker), "doc/CHANGELOG.md"], cwd=repo, capture_output=True, text=True)
    assert c.returncode == 0, c.stdout + c.stderr
    text = cl.read_text(encoding="utf-8")
    assert "<<<<<<<" not in text
    assert "分支条目" in text and "主干条目" in text, "keep-both 丢了一侧条目"


def test_resolver_scripts_exist() -> None:
    assert (shutil.copy is not None)  # keep import used
    assert (_REPO / "scripts" / "resolve_changelog_keep_both.py").exists()
    assert (_REPO / "scripts" / "merge_pr.py").exists()
