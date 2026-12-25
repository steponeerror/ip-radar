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
- 「暂存区有别的东西不 amend(评审④)」红在 test_dirty_index_not_amended;
- 「干净合并出重复小节也拦(#1276)」红在
  test_clean_merge_duplicate_section_gate_red:无标记早退改回 exit 0 时必红
  (钩子放行,rc 0)。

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
  - **Base entry (#0, 2026-12-17)**: en.

### 修复 Fixed

  - **基础修复(#1,2026-12-17)**:中文。
  - **Base fix (#1, 2026-12-17)**: en.
"""

_MARKERS = (
    "<<<<<<< HEAD\n"
    "  - **我方条目(#2,2026-12-17)**:中文。\n"
    "  - **Our entry (#2, 2026-12-17)**: en.\n"
    "=======\n"
    "  - **对方条目(#2,2026-12-17)**:中文。\n"
    "  - **Their entry (#2, 2026-12-17)**: en.\n"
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
    cl.write_text(cl.read_text(encoding="utf-8") + "\n  - **净增条目(#3,2026-12-17)**:中文。\n"
                  + "  - **Extra entry (#3, 2026-12-17)**: en.\n", encoding="utf-8")
    _git(target, "commit", "-qam", "clean tail on master")
    assert "clean tail" in _git(target, "log", "--oneline", "-1").stdout.decode()


def _diverge_dup_section(target: pathlib.Path, main_branch: str = "master") -> None:
    """b-dup 分支在 新增 与 修复 之间插一个同名「### 新增 Added」小节,主干分支
    再提交尾部条目——两处文本改动不相交,git 能干净合并出重复小节、零冲突标记
    (#1276 的目标场景:检查器会报「同名小节第二次出现」)。"""
    cl = target / "doc" / "CHANGELOG.md"
    _git(target, "checkout", "-qb", "b-dup", main_branch)
    text = cl.read_text(encoding="utf-8").replace(
        "### 修复 Fixed\n",
        "### 新增 Added\n\n  - **重复小节条目(#5,2026-12-17)**:中文。\n\n### 修复 Fixed\n",
    )
    cl.write_text(text, encoding="utf-8")
    _git(target, "commit", "-qam", "dup section on b")
    _git(target, "checkout", "-q", main_branch)
    cl.write_text(cl.read_text(encoding="utf-8") + "\n  - **净增条目(#6,2026-12-17)**:中文。\n", encoding="utf-8")
    _git(target, "commit", "-qam", "clean tail on master")


def test_clean_merge_duplicate_section_gate_red(tmp_path: pathlib.Path) -> None:
    # #1276:两分支在不相邻位置各加同名小节 → git 干净合并(零标记)出重复
    # 小节。钩子必须在无标记时也过结构闸:rc 3、打指引、不 amend、文件一字未动。
    # 无标记早退改回 exit 0 时,本用例红(钩子放行 rc 0)。
    repo = _make_repo(tmp_path / "pi-ip-lookup-tool", ours=True)
    _diverge_dup_section(repo)
    nohooks = tmp_path / "nohooks"
    nohooks.mkdir()
    r = _git(repo, "merge", "-q", "--no-edit", "b-dup", env_hooks=nohooks)
    assert r.returncode == 0, r.stderr
    cl = repo / "doc" / "CHANGELOG.md"
    merged = cl.read_text(encoding="utf-8")
    assert "<<<<<<<" not in merged  # 干净合并:零标记(旧判据只认标记,所以放行过)
    assert merged.count("### 新增 Added") == 2  # 重复小节在
    before = _git(repo, "rev-parse", "HEAD").stdout
    # #1282 评审 P2:MERGE_HEAD 在场时走「合并」那句(amend 指引)。干净合并后
    # git 已清掉 MERGE_HEAD,手工放回第二父的 sha 模拟合并进行中;这支不做 amend。
    second_parent = _git(repo, "rev-parse", "HEAD^2").stdout
    (repo / ".git" / "MERGE_HEAD").write_bytes(second_parent)  # _git 回 bytes,自带换行
    r = subprocess.run(["sh", str(repo / ".githooks" / "post-merge")], cwd=repo, capture_output=True)
    assert r.returncode == 3
    assert b"--amend --no-edit" in r.stderr  # 合并进行中:给 amend 指引
    assert _git(repo, "rev-parse", "HEAD").stdout == before  # 闸红不 amend
    (repo / ".git" / "MERGE_HEAD").unlink()
    # MERGE_HEAD 不在场(ff 拉取 / 已完成的合并):只报不改,指引去分支修,不 amend。
    r = subprocess.run(["sh", str(repo / ".githooks" / "post-merge")], cwd=repo, capture_output=True)
    assert r.returncode == 3
    assert b"--amend --no-edit" not in r.stderr
    assert "无冲突标记,但结构闸红".encode() in r.stderr
    assert "第二次出现".encode() in r.stderr  # 检查器的重复小节点名透传
    assert _git(repo, "rev-parse", "HEAD").stdout == before  # 不 amend
    assert cl.read_text(encoding="utf-8") == merged  # 文件一字未动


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
    # 两道闸排在 resolver 之前:拒绝时文件还一字未动(闸挪到 resolver 之后
    # 会先被 resolver 改写,这条必红)
    assert cl.read_text(encoding="utf-8") == _BASE_CHANGELOG + _MARKERS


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
    # 两道闸排在 resolver 之前:拒绝时文件还一字未动(闸挪到 resolver 之后
    # 会先被 resolver 改写,这条必红)
    assert "<<<<<<<" in (repo / "doc" / "CHANGELOG.md").read_text(encoding="utf-8")


def test_push_then_merge_amends_with_two_parents(tmp_path: pathlib.Path) -> None:
    # 评审③:先推到裸仓(b-markers 之前),再合并带标记分支——正常路径
    # 应当 amend 且保留双父。「HEAD 已在上游(已推)」那道闸的 && 改 ||
    # 会让这条红(已推分支上二次合并被拒,HEAD 不动)。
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


def test_stale_merge_head_not_removed_amend_fails(tmp_path: pathlib.Path) -> None:
    # 评审修批3:摘 MERGE_HEAD 前必须验内容是本次合并的第二父。造真合并提交
    # 后手动把 .git/MERGE_HEAD 改写成假 sha(模拟别的合并残留),钩子必须
    # 不摘它——amend 因此被「middle of a merge」拒,rc 3,合并提交原样
    # (树里标记未 amend 上)。删掉钩子里的 grep 条件,这里 MERGE_HEAD 被
    # 盲摘、amend 成功,rc 变 0,必红。
    repo = _make_repo(tmp_path / "pi-ip-lookup-tool", ours=True)
    _diverge_with_markers(repo)
    nohooks = tmp_path / "nohooks"
    nohooks.mkdir()
    r = _git(repo, "merge", "-q", "--no-edit", "b-markers", env_hooks=nohooks)
    assert r.returncode == 0, r.stderr
    merge_head = repo / ".git" / "MERGE_HEAD"
    merge_head.write_text("0" * 40 + "\n", encoding="utf-8")  # 手动放假 sha(模拟别的合并残留)
    assert merge_head.is_file()
    before = _git(repo, "rev-parse", "HEAD").stdout
    r = subprocess.run(["sh", str(repo / ".githooks" / "post-merge")], cwd=repo, capture_output=True)
    assert r.returncode == 3  # amend 失败那一档
    assert merge_head.is_file()  # 假 MERGE_HEAD 未被摘
    assert _git(repo, "rev-parse", "HEAD").stdout == before  # 合并提交原样
    committed = _git(repo, "show", "HEAD:doc/CHANGELOG.md").stdout.decode()
    assert "<<<<<<<" in committed  # 没把解好的文件 amend 进合并提交


def test_orphan_equals_line_gets_manual_guidance(tmp_path: pathlib.Path) -> None:
    # 孤行等号那支(post-merge「两头标记已被删」提示):CHANGELOG 只剩一行
    # =======,resolver 解不了,钩子必须 rc 3 且给手工指引、文件一字未动。
    # 删掉钩子里的孤行等号分支,这条会落进通用失败指引、提示语断言必红。
    repo = _make_repo(tmp_path / "pi-ip-lookup-tool", ours=True)
    _diverge_with_markers(repo)
    nohooks = tmp_path / "nohooks"
    nohooks.mkdir()
    r = _git(repo, "merge", "-q", "--no-edit", "b-markers", env_hooks=nohooks)
    assert r.returncode == 0, r.stderr
    cl = repo / "doc" / "CHANGELOG.md"
    # 手工把两头标记删掉,只剩孤行七个等号(半解状态)
    stripped = "\n".join(
        line for line in cl.read_text(encoding="utf-8").splitlines()
        if not line.startswith(("<<<<<<<", ">>>>>>>"))
    ) + "\n"
    cl.write_text(stripped, encoding="utf-8")
    assert "=======" in stripped and "<<<<<<<" not in stripped
    before = _git(repo, "rev-parse", "HEAD").stdout
    r = subprocess.run(["sh", str(repo / ".githooks" / "post-merge")], cwd=repo, capture_output=True)
    assert r.returncode == 3
    combined = r.stdout + r.stderr
    assert "两头标记已被删".encode() in combined
    assert cl.read_text(encoding="utf-8") == stripped  # 文件一字未动
