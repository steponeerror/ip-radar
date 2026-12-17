"""scripts/.githooks/post-merge 三态自动化测试(2026-12-17 评审 #1252)。

跑法(工作树 backend/ 下,主检出 venv 解释器):
    <venv-python> -m pytest ../scripts/test_post_merge_hook.py -q

钉什么(每条写明在什么变异下会红):
- 「worktree 里永不触发(P1)」红在 test_worktree_merge_triggers_and_amends:
  临时仓目录名以 pi-ip-lookup-tool 结尾 + 关联 worktree 放在 .worktrees/ 子目录,
  真起 `git -c core.hooksPath=<临时> merge` 驱动 post-merge——旧版用
  `--show-toplevel` 匹配 */pi-ip-lookup-tool,在 worktree 根下静默 exit 0,
  此用例断言标记被解、合并提交被 amend,旧版必红;
- 「非本仓放行」红在 test_non_project_repo_passes_through:
  缺 doc/GLOSSARY.md / resolver 的仓库,钩子必须 rc 0 且一字不改;
- 「非合并提交不 amend(评审①a)」红在 test_non_merge_commit_not_amended;
- 「HEAD 已推不 amend(评审①b)」红在 test_pushed_head_not_amended;
- 「有上游、未推、正常放行 amend 且保双父(评审③)」红在 test_push_then_merge_amends_with_two_parents;
- 「暂存区有别的东西不 amend(评审④)」红在 test_dirty_index_not_amended。

钩子副本拷自本仓 .githooks/post-merge(被测物就是仓里那份的拷贝,
防止测试读运行中的 worktree 文件)。
"""

from __future__ import annotations

import pathlib
import shutil
import subprocess

import pytest

_REPO = pathlib.Path(__file__).resolve().parent.parent
_HOOK_SRC = _REPO / ".githooks" / "post-merge"
_RESOLVER_SRC = _REPO / "scripts" / "resolve_changelog_conflict.py"
_CHECKER_SRC = _REPO / "scripts" / "check_changelog_structure.py"

_BASE_CHANGELOG = """# Changelog

## Unreleased

### 新增 Added

  - **基础条目(#0,2026-12-17)**:中文。

### 修复 Fixed

  - **基础修复(#1,2026-12-17)**:中文。
"""

_MARKERS = (
    "<<<<<<< HEAD\n"
    "  - **我方条目(#2,2026-12-17)**:中文。\n"
    "=======\n"
    "  - **对方条目(#2,2026-12-17)**:中文。\n"
    ">>>>>>> branch\n"
)


def _git(repo: pathlib.Path, *args: str, env_hooks: pathlib.Path | None = None) -> subprocess.CompletedProcess[bytes]:
    # 缺省 -c core.hooksPath=(2026-12-17 评审 P2:建仓、提交、push 都不走
    # 开发机全局钩子,否则换一台机器会假红);env_hooks 显式给出时用那份。
    cmd = ["git"]
    if env_hooks is not None:
        cmd += ["-c", f"core.hooksPath={env_hooks}"]
    else:
        cmd += ["-c", "core.hooksPath="]
    cmd += ["-C", str(repo), *args]
    return subprocess.run(cmd, capture_output=True)


def _make_repo(root: pathlib.Path, *, ours: bool) -> pathlib.Path:
    """建一个最小 git 仓;ours=True 时带齐钩子认仓的三件判据。"""
    repo = root
    repo.mkdir(parents=True)
    _git(repo, "init", "-q", "-b", "master")
    _git(repo, "config", "user.name", "steponeerror")
    _git(repo, "config", "user.email", "huxiao0207@qq.com")
    (repo / "doc").mkdir()
    (repo / "scripts").mkdir()
    (repo / "doc" / "CHANGELOG.md").write_text(_BASE_CHANGELOG, encoding="utf-8")
    if ours:
        (repo / "doc" / "GLOSSARY.md").write_text("# Glossary\n", encoding="utf-8")
        shutil.copy(_RESOLVER_SRC, repo / "scripts" / "resolve_changelog_conflict.py")
        shutil.copy(_CHECKER_SRC, repo / "scripts" / "check_changelog_structure.py")
    hooks = repo / ".githooks"
    hooks.mkdir()
    shutil.copy(_HOOK_SRC, hooks / "post-merge")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "base")
    return repo


def _diverge_with_markers(target: pathlib.Path, main_branch: str = "master") -> None:
    """b-markers 分支提交带冲突标记的条目,主干分支再提交尾部净增条目(两个提交
    的文本改动不相交,合并能自动生成双父合并提交且树里带标记)。所有 git 操作
    都 -C target(主仓或 worktree 皆可),文件路径也取自 target。"""
    cl = target / "doc" / "CHANGELOG.md"
    _git(target, "checkout", "-qb", "b-markers", main_branch)
    text = cl.read_text(encoding="utf-8").replace(
        "### 新增 Added\n", "### 新增 Added\n\n" + _MARKERS
    )
    cl.write_text(text, encoding="utf-8")
    _git(target, "commit", "-qam", "markers on b")
    _git(target, "checkout", "-q", main_branch)
    cl.write_text(cl.read_text(encoding="utf-8") + "\n  - **净增条目(#3,2026-12-17)**:中文。\n", encoding="utf-8")
    _git(target, "commit", "-qam", "clean tail on master")
    assert "clean tail" in _git(target, "log", "--oneline", "-1").stdout.decode()


def test_worktree_merge_triggers_and_amends(tmp_path: pathlib.Path) -> None:
    # 目录名以 pi-ip-lookup-tool 结尾 + worktree 在 .worktrees/ 子目录 = P1 场景
    repo = _make_repo(tmp_path / "proj-pi-lookup-tool-x" / "pi-ip-lookup-tool", ours=True)
    r = _git(repo, "worktree", "add", "-q", ".worktrees/wt")
    assert r.returncode == 0, r.stderr
    wt = repo / ".worktrees" / "wt"
    _diverge_with_markers(wt, main_branch="wt")  # worktree add 造的分支就叫 wt;分支操作全在 worktree 里做(P1 场景)
    before = _git(wt, "rev-parse", "HEAD").stdout
    # 在 worktree 里真起一次带 hooksPath 的 merge(b-markers 不相交,自动合并成功)
    r = _git(wt, "merge", "-q", "--no-edit", "b-markers", env_hooks=repo / ".githooks")
    assert r.returncode == 0, (r.stdout + r.stderr).decode()
    cl_wt = (wt / "doc" / "CHANGELOG.md").read_text(encoding="utf-8")
    assert "<<<<<<<" not in cl_wt  # 标记被钩子解掉(P1:旧版在 worktree 静默放行,这里必红)
    after = _git(wt, "rev-parse", "HEAD").stdout
    assert after != before  # 钩子真 amend 了(git 在钩子跑完才清 MERGE_HEAD,钩子不摘它 amend 必被拒,这里必红)
    committed = _git(wt, "show", "HEAD:doc/CHANGELOG.md").stdout.decode()
    assert "<<<<<<<" not in committed  # 合并提交里不带标记(amend 没落上时树里仍是被合并进来的标记,这里必红)
    heads = _git(wt, "log", "--format=%P | %s", "-1").stdout.decode()
    # %P 在「|」左边:两个空格分隔的父提交 = amend 保留了合并性(旧 -o 部分提交会丢第二父,这里必红)
    assert len(heads.split("|")[0].split()) == 2


def test_non_project_repo_passes_through(tmp_path: pathlib.Path) -> None:
    repo = _make_repo(tmp_path / "some-other-project", ours=False)  # 缺 GLOSSARY/resolver
    cl = repo / "doc" / "CHANGELOG.md"
    cl.write_text(_BASE_CHANGELOG + _MARKERS, encoding="utf-8")
    before = _git(repo, "rev-parse", "HEAD").stdout
    r = subprocess.run(["sh", str(repo / ".githooks" / "post-merge")], cwd=repo, capture_output=True)
    assert r.returncode == 0
    assert "<<<<<<<" in cl.read_text(encoding="utf-8")  # 一字未动
    assert _git(repo, "rev-parse", "HEAD").stdout == before


def test_non_merge_commit_not_amended(tmp_path: pathlib.Path) -> None:
    repo = _make_repo(tmp_path / "pi-ip-lookup-tool", ours=True)
    cl = repo / "doc" / "CHANGELOG.md"
    cl.write_text(_BASE_CHANGELOG + _MARKERS, encoding="utf-8")
    _git(repo, "commit", "-qam", "plain commit with markers")  # 单父普通提交
    before = _git(repo, "rev-parse", "HEAD").stdout
    r = subprocess.run(["sh", str(repo / ".githooks" / "post-merge")], cwd=repo, capture_output=True)
    assert r.returncode == 3
    assert "不是合并提交".encode() in r.stderr
    assert _git(repo, "rev-parse", "HEAD").stdout == before  # 不 amend


def test_pushed_head_not_amended(tmp_path: pathlib.Path) -> None:
    repo = _make_repo(tmp_path / "pi-ip-lookup-tool", ours=True)
    _diverge_with_markers(repo)
    # 合并时挂空 hooksPath:不让本机全局 post-merge 插手,树里的标记保持原样,
    # 留给下面的手工调钩子验「已推不 amend」闸
    nohooks = tmp_path / "nohooks"
    nohooks.mkdir()
    r = _git(repo, "merge", "-q", "--no-edit", "b-markers", env_hooks=nohooks)
    assert r.returncode == 0, r.stderr
    assert "<<<<<<<" in (repo / "doc" / "CHANGELOG.md").read_text(encoding="utf-8")
    remote = tmp_path / "remote.git"
    subprocess.run(["git", "init", "-q", "--bare", "-b", "master", str(remote)], check=True)
    assert _git(repo, "remote", "add", "origin", str(remote)).returncode == 0
    assert _git(repo, "push", "-q", "-u", "origin", "master").returncode == 0  # 已推
    before = _git(repo, "rev-parse", "HEAD").stdout
    r = subprocess.run(["sh", str(repo / ".githooks" / "post-merge")], cwd=repo, capture_output=True)
    assert r.returncode == 3
    assert "已在上游".encode() in r.stderr
    assert _git(repo, "rev-parse", "HEAD").stdout == before


def test_push_then_merge_amends_with_two_parents(tmp_path: pathlib.Path) -> None:
    # 评审③:先推到裸仓(b-markers 之前),再合并带标记分支——正常路径
    # 应当 amend 且保留双父。:72-73 的 && 改 || 会让这条红(已推分支上
    # 二次合并被拒,HEAD 不动)。
    repo = _make_repo(tmp_path / "pi-ip-lookup-tool", ours=True)
    remote = tmp_path / "remote.git"
    subprocess.run(["git", "init", "-q", "--bare", "-b", "master", str(remote)], check=True)
    assert _git(repo, "remote", "add", "origin", str(remote)).returncode == 0
    assert _git(repo, "push", "-q", "-u", "origin", "master").returncode == 0
    nohooks = tmp_path / "nohooks"
    nohooks.mkdir()
    _diverge_with_markers(repo)
    r = _git(repo, "merge", "-q", "--no-edit", "b-markers", env_hooks=nohooks)
    assert r.returncode == 0, r.stderr
    assert "<<<<<<<" in (repo / "doc" / "CHANGELOG.md").read_text(encoding="utf-8")
    before = _git(repo, "rev-parse", "HEAD").stdout
    r = subprocess.run(["sh", str(repo / ".githooks" / "post-merge")], cwd=repo, capture_output=True)
    assert r.returncode == 0, r.stderr
    after = _git(repo, "rev-parse", "HEAD").stdout
    assert after != before  # 合并提交被 amend
    heads = _git(repo, "log", "--format=%P", "-1").stdout.decode()
    assert len(heads.split()) == 2  # 双父保留
    assert "<<<<<<<" not in (repo / "doc" / "CHANGELOG.md").read_text(encoding="utf-8")


def test_dirty_index_not_amended(tmp_path: pathlib.Path) -> None:
    # 评审④:暂存区干净闸(post-merge 删掉这段所有用例仍绿,这条钉住它)。
    repo = _make_repo(tmp_path / "pi-ip-lookup-tool", ours=True)
    _diverge_with_markers(repo)
    nohooks = tmp_path / "nohooks"
    nohooks.mkdir()
    r = _git(repo, "merge", "-q", "--no-edit", "b-markers", env_hooks=nohooks)
    assert r.returncode == 0, r.stderr
    # 暂存区里放一个别的东西
    (repo / "doc" / "GLOSSARY.md").write_text("# Glossary\n\nchanged\n", encoding="utf-8")
    _git(repo, "add", "doc/GLOSSARY.md")
    before = _git(repo, "rev-parse", "HEAD").stdout
    r = subprocess.run(["sh", str(repo / ".githooks" / "post-merge")], cwd=repo, capture_output=True)
    assert r.returncode == 3
    assert "暂存区".encode() in r.stderr
    assert _git(repo, "rev-parse", "HEAD").stdout == before  # 不 amend
