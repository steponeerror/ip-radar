"""scripts/.githooks/pre-commit 合并进行中解 CHANGELOG 冲突测试(#1263)。

跑法(工作树 backend/ 下,主检出 venv 解释器):
    <venv-python> -m pytest ../scripts/test_pre_commit_hook.py -q

钉什么(每条写明在什么变异下会红):
- 「真冲突路径:冲突 → git add → git commit,钩子解好暂存」红在
  test_conflicted_merge_commit_resolves_and_stages:git 2.43 下手工完成
  合并提交不跑 post-merge(#1263 真机验证),pre-commit 缺位时合并提交
  树里仍带 3 个标记,断言 `git show HEAD:doc/CHANGELOG.md` 零标记、
  两条条目都在、stderr 含 `[pre-commit]`,旧状态必红;
- 「resolver 解不了(孤行等号)挡下提交」红在 test_orphan_equals_blocks_commit:
  rc≠0、HEAD 不动、文件一字未动;钩子改成 exit 0 必红(提交会成);
- 「非合并提交不折腾」红在 test_non_merge_commit_passes_through:钩子
  exit 0 且 CHANGELOG 一字未动;
- 「MERGE_HEAD 守卫把结构闸限制在合并进行中(#1282 P2-4)」红在
  test_non_merge_commit_dup_section_guard_blocks_gate:守卫两行被删时,
  普通提交的重复小节会撞上结构闸 exit 1,提交被挡下,必红;
- 「合并进行中无标记也过结构闸(#1276)」红在
  test_merge_in_progress_no_markers_gate_blocks:无标记早退改回 exit 0 时
  必红(提交会成,rc 0)。
"""

from __future__ import annotations

import pathlib
import shutil
import subprocess

_REPO = pathlib.Path(__file__).resolve().parent.parent
_HOOK_SRC = _REPO / ".githooks" / "pre-commit"
_RESOLVER_SRC = _REPO / "scripts" / "resolve_changelog_conflict.py"
_CHECKER_SRC = _REPO / "scripts" / "check_changelog_structure.py"

_BASE_CHANGELOG = """# Changelog

## Unreleased

### 新增 Added

  - **基础条目(#0,2026-12-17)**:中文。

### 修复 Fixed

  - **基础修复(#1,2026-12-17)**:中文。
  - **Base fix (#1, 2026-12-17)**: en.
"""


def _git(repo: pathlib.Path, *args: str, env_hooks: pathlib.Path | None = None) -> subprocess.CompletedProcess[bytes]:
    # 缺省 -c core.hooksPath=(同 test_post_merge_hook 口径):建仓、提交都
    # 不走开发机全局钩子;env_hooks 显式给出时用那份(被测钩子就在里面)。
    cmd = ["git"]
    if env_hooks is not None:
        cmd += ["-c", f"core.hooksPath={env_hooks}"]
    else:
        cmd += ["-c", "core.hooksPath="]
    cmd += ["-C", str(repo), *args]
    return subprocess.run(cmd, capture_output=True)


def _make_repo(root: pathlib.Path) -> pathlib.Path:
    """建一个最小 git 仓,带齐钩子认仓的三件判据 + 被测 pre-commit 副本。"""
    repo = root
    repo.mkdir(parents=True)
    _git(repo, "init", "-q", "-b", "master")
    _git(repo, "config", "user.name", "steponeerror")
    _git(repo, "config", "user.email", "huxiao0207@qq.com")
    (repo / "doc").mkdir()
    (repo / "scripts").mkdir()
    (repo / "doc" / "CHANGELOG.md").write_text(_BASE_CHANGELOG, encoding="utf-8")
    (repo / "doc" / "GLOSSARY.md").write_text("# Glossary\n", encoding="utf-8")
    shutil.copy(_RESOLVER_SRC, repo / "scripts" / "resolve_changelog_conflict.py")
    shutil.copy(_CHECKER_SRC, repo / "scripts" / "check_changelog_structure.py")
    hooks = repo / ".githooks"
    hooks.mkdir()
    hook_copy = hooks / "pre-commit"
    shutil.copy(_HOOK_SRC, hook_copy)
    hook_copy.chmod(0o755)  # git 只跑可执行的钩子文件
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "base")
    return repo


def _conflict_two_branches(repo: pathlib.Path) -> None:
    """两条分支改同一行(基础条目那条)成不同文本 → merge 必冲突。"""
    cl = repo / "doc" / "CHANGELOG.md"
    _git(repo, "checkout", "-qb", "b-ours")
    cl.write_text(
        cl.read_text(encoding="utf-8").replace(
            "  - **基础条目(#0,2026-12-17)**:中文。",
            "  - **我方条目(#2,2026-12-17)**:中文。\n  - **Our entry (#2, 2026-12-17)**: en.",
        ),
        encoding="utf-8",
    )
    _git(repo, "commit", "-qam", "ours entry")
    _git(repo, "checkout", "-q", "master")
    _git(repo, "checkout", "-qb", "b-theirs")
    cl.write_text(
        cl.read_text(encoding="utf-8").replace(
            "  - **基础条目(#0,2026-12-17)**:中文。",
            "  - **对方条目(#2,2026-12-17)**:中文。\n  - **Their entry (#2, 2026-12-17)**: en.",
        ),
        encoding="utf-8",
    )
    _git(repo, "commit", "-qam", "theirs entry")
    _git(repo, "checkout", "-q", "master")
    # 先合掉 b-ours(真合并提交),再合 b-theirs 才撞同一行 → 冲突。
    r = _git(repo, "merge", "--no-edit", "--no-ff", "b-ours")
    assert r.returncode == 0, r.stderr
    r = _git(repo, "merge", "--no-edit", "--no-ff", "b-theirs")  # 冲突,rc != 0
    assert r.returncode != 0
    assert "<<<<<<<" in cl.read_text(encoding="utf-8")


def test_conflicted_merge_commit_resolves_and_stages(tmp_path: pathlib.Path) -> None:
    # 真冲突路径:merge 冲突 → 带标记 git add → git commit 完成合并。
    # 钩子解好 + 过闸 + 暂存,提交成功;合并提交里零标记、两条条目都在。
    repo = _make_repo(tmp_path / "pi-ip-lookup-tool")
    _conflict_two_branches(repo)
    _git(repo, "add", "doc/CHANGELOG.md")  # 带着标记 add(git 默认就这么提示)
    r = _git(repo, "commit", "-m", "merge with changelog conflict", env_hooks=repo / ".githooks")
    assert r.returncode == 0, (r.stdout + r.stderr).decode()
    assert "[pre-commit]".encode() in r.stderr
    committed = _git(repo, "show", "HEAD:doc/CHANGELOG.md").stdout.decode()
    assert "<<<<<<<" not in committed and "=======" not in committed and ">>>>>>>" not in committed
    assert "我方条目" in committed and "对方条目" in committed  # 两边都留
    heads = _git(repo, "log", "--format=%P", "-1").stdout.decode()
    assert len(heads.split()) == 2  # 合并提交双父


def test_orphan_equals_blocks_commit(tmp_path: pathlib.Path) -> None:
    # 孤行等号(半解状态):resolver 解不了,钩子 exit 1 挡下提交,
    # HEAD 不动、文件一字未动。钩子改成 exit 0 时提交会成,这里必红。
    repo = _make_repo(tmp_path / "pi-ip-lookup-tool")
    _conflict_two_branches(repo)
    cl = repo / "doc" / "CHANGELOG.md"
    stripped = "\n".join(
        line for line in cl.read_text(encoding="utf-8").splitlines()
        if not line.startswith(("<<<<<<<", ">>>>>>>"))
    ) + "\n"
    cl.write_text(stripped, encoding="utf-8")
    assert "=======" in stripped and "<<<<<<<" not in stripped
    _git(repo, "add", "doc/CHANGELOG.md")
    before = _git(repo, "rev-parse", "HEAD").stdout
    r = _git(repo, "commit", "-m", "merge half-resolved", env_hooks=repo / ".githooks")
    assert r.returncode != 0  # 提交被挡下
    assert "孤行等号".encode() in r.stderr
    assert _git(repo, "rev-parse", "HEAD").stdout == before  # HEAD 不动
    assert cl.read_text(encoding="utf-8") == stripped  # 文件一字未动


def _diverge_dup_section(target: pathlib.Path, main_branch: str = "master") -> None:
    """同 test_post_merge_hook 的同名助手:b-dup 在 新增 与 修复 之间插同名
    「### 新增 Added」小节,主干提交尾部条目;不相交改动 → 干净合并出重复
    小节、零冲突标记(#1276)。"""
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


def test_merge_in_progress_no_markers_gate_blocks(tmp_path: pathlib.Path) -> None:
    # #1276:合并进行中(MERGE_HEAD 在)但 CHANGELOG 零标记、结构闸红
    # (重复小节)→ 钩子 exit 1 挡下合并提交、HEAD 不动、文件一字未动。
    # 无标记早退改回 exit 0 时,提交会成、本用例红。
    repo = _make_repo(tmp_path / "pi-ip-lookup-tool")
    _diverge_dup_section(repo)
    nohooks = tmp_path / "nohooks"
    nohooks.mkdir()
    r = _git(repo, "merge", "-q", "--no-edit", "--no-commit", "b-dup", env_hooks=nohooks)
    assert r.returncode == 0, r.stderr
    assert (repo / ".git" / "MERGE_HEAD").is_file()  # 合并进行中
    cl = repo / "doc" / "CHANGELOG.md"
    merged = cl.read_text(encoding="utf-8")
    assert "<<<<<<<" not in merged and merged.count("### 新增 Added") == 2
    _git(repo, "add", "doc/CHANGELOG.md")
    before = _git(repo, "rev-parse", "HEAD").stdout
    r = _git(repo, "commit", "-m", "clean merge with dup section", env_hooks=repo / ".githooks")
    assert r.returncode != 0  # 提交被挡下
    assert "无冲突标记,但结构闸红".encode() in r.stderr
    assert "第二次出现".encode() in r.stderr  # 检查器的重复小节点名透传
    assert _git(repo, "rev-parse", "HEAD").stdout == before  # HEAD 不动
    assert cl.read_text(encoding="utf-8") == merged  # 文件一字未动


def test_non_merge_commit_dup_section_guard_blocks_gate(tmp_path: pathlib.Path) -> None:
    # #1282 评审 P2-4:普通提交(MERGE_HEAD 不在)+ CHANGELOG 带重复小节
    # (结构闸必红)也必须 exit 0——MERGE_HEAD 守卫把结构闸限制在合并进行中。
    # 守卫那两行被删时,钩子会过闸并 exit 1 挡下提交,本用例红。
    repo = _make_repo(tmp_path / "pi-ip-lookup-tool")
    cl = repo / "doc" / "CHANGELOG.md"
    cl.write_text(
        cl.read_text(encoding="utf-8").replace(
            "### 修复 Fixed\n",
            "### 新增 Added\n\n  - **重复小节条目(#7,2026-12-17)**:中文。\n\n### 修复 Fixed\n",
        ),
        encoding="utf-8",
    )
    assert cl.read_text(encoding="utf-8").count("### 新增 Added") == 2  # 结构闸必红
    _git(repo, "add", "doc/CHANGELOG.md")
    before = _git(repo, "rev-parse", "HEAD").stdout
    r = _git(repo, "commit", "-m", "plain commit with dup section", env_hooks=repo / ".githooks")
    assert r.returncode == 0, (r.stdout + r.stderr).decode()  # 守卫放行,提交照常
    assert _git(repo, "rev-parse", "HEAD").stdout != before  # HEAD 前进
    committed = _git(repo, "show", "HEAD:doc/CHANGELOG.md").stdout.decode()
    assert committed.count("### 新增 Added") == 2  # 钩子一字未动


def test_non_merge_commit_passes_through(tmp_path: pathlib.Path) -> None:
    # 非合并提交(MERGE_HEAD 不在):钩子 exit 0,不碰 CHANGELOG。
    # 钩子误把非合并也当冲突处理时,这里 rc 或文件内容会变,必红。
    repo = _make_repo(tmp_path / "pi-ip-lookup-tool")
    cl = repo / "doc" / "CHANGELOG.md"
    cl.write_text(
        cl.read_text(encoding="utf-8") + "\n  - **普通条目(#4,2026-12-17)**:中文。\n",
        encoding="utf-8",
    )
    _git(repo, "add", "doc/CHANGELOG.md")
    r = _git(repo, "commit", "-m", "plain commit", env_hooks=repo / ".githooks")
    assert r.returncode == 0, (r.stdout + r.stderr).decode()
    assert b"[pre-commit]" not in r.stderr  # 钩子一句话没说
    committed = _git(repo, "show", "HEAD:doc/CHANGELOG.md").stdout.decode()
    assert committed == cl.read_text(encoding="utf-8")  # 一字未动
