"""scripts/install-git-hooks.sh 的 pre-commit 安装面测试(#1267 P1)。

背景:旧版安装器缺省把 `.githooks/pre-commit` 拷进全局
`~/.config/git/hooks/pre-commit`,2026-12-17 14:06 把本机 ident-guard 的
包装脚本(那里再串仓内 `.git/hooks/<同名>`)整个盖掉,10 分钟里全局身份
校验 + 仓内禁词/密钥钩全断。新版:pre-commit 只装仓本地
`$(git rev-parse --git-common-dir)/hooks/pre-commit`,任何情况下不碰全局;
别人已有的 pre-commit 只追加托管块。

跑法(工作树 backend/ 下,主检出 venv 解释器):
    <venv-python> -m pytest ../scripts/test_install_git_hooks.py -q

钉什么(每条写明在什么变异下会红):
- 「全局 pre-commit 一字节未动」红在 test_global_pre_commit_untouched:
  把安装器换回旧做法(全局拷贝)时这里必红;
- 「本地不存在时被创建」红在 test_local_created_when_missing:旧做法只写
  全局,仓本地钩子目录是空的,这里必红;
- 「别人的 pre-commit 追加块、装两次块只出现一次、原内容逐字保留」红在
  test_foreign_pre_commit_gets_block_once:旧做法直接覆盖,块计数 0、
  原内容没了,这里必红;
- 「真冲突路径走通且全局假钩子的 trace 有记录」红在
  test_real_conflict_commit_resolves_and_traces:旧做法把全局槽也换成
  仓内钩子,只会写 trace 的假钩子被盖,trace 空,这里必红。

证红法:环境变量 IP_RADAR_INSTALLER_UNDER_TEST 指到旧版脚本副本
(见仓库根 dev/ 下留存的 install-git-hooks.sh.old-20261217),
缺省测仓内 scripts/install-git-hooks.sh 本体。
"""

from __future__ import annotations

import os
import pathlib
import shutil
import subprocess

import pytest

_REPO = pathlib.Path(__file__).resolve().parent.parent
_HOOK_SRC = _REPO / ".githooks" / "pre-commit"
_POST_MERGE_SRC = _REPO / ".githooks" / "post-merge"
_RESOLVER_SRC = _REPO / "scripts" / "resolve_changelog_conflict.py"
_CHECKER_SRC = _REPO / "scripts" / "check_changelog_structure.py"
_INSTALLER = pathlib.Path(
    os.environ.get("IP_RADAR_INSTALLER_UNDER_TEST", str(_REPO / "scripts" / "install-git-hooks.sh"))
)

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

# 模拟开发机被覆盖前的全局 pre-commit:ident-guard 的包装(串完守卫再串
# 仓内 .git/hooks/<同名>),一字节都不能被安装器碰。
_GLOBAL_IDENT_GUARD = """#!/bin/sh
# ident-guard wrapper — 提交者身份必须是 steponeerror <huxiao0207@qq.com>。
bash "$HOME/.config/git/ident-guard.sh" || exit 1
_here="$(git rev-parse --git-common-dir 2>/dev/null)/hooks/pre-commit"
if [ -f "$_here" ]; then exec "$_here" "$@"; fi
exit 0
"""


def _git(repo: pathlib.Path, *args: str, env: dict[str, str] | None = None, hooks: pathlib.Path | None = None) -> subprocess.CompletedProcess[bytes]:
    # 缺省 -c core.hooksPath=(测试建仓、提交不走开发机全局钩子);
    # env 里可再加 HOME 等覆盖;hooks 显式给出时用那份 hooksPath
    # (用例 d 指全局槽,复刻真机「全局包装先跑、再串仓本地」)。
    if hooks is not None:
        hp = str(hooks)
    else:
        hp = ""
    cmd = ["git", "-c", f"core.hooksPath={hp}", "-C", str(repo), *args]
    e = dict(os.environ)
    e.pop("XDG_CONFIG_HOME", None)  # 别读到开发机 $XDG 下的全局 git 配置
    e.update(env or {})
    return subprocess.run(cmd, capture_output=True, env=e)


def _run_installer(repo: pathlib.Path, tmp_home: pathlib.Path, *args: str) -> subprocess.CompletedProcess[bytes]:
    e = dict(os.environ)
    e["HOME"] = str(tmp_home)
    e.pop("GIT_CONFIG_GLOBAL", None)
    e.pop("XDG_CONFIG_HOME", None)
    return subprocess.run(["sh", str(_INSTALLER), *args], cwd=repo, capture_output=True, env=e)


def _tmp_home(tmp_path: pathlib.Path) -> pathlib.Path:
    home = tmp_path / "home"
    (home / ".config" / "git" / "hooks").mkdir(parents=True)
    return home


def _make_repo(root: pathlib.Path, *, ours: bool) -> pathlib.Path:
    """最小 git 仓;ours=True 时带齐钩子认仓的三件判据(照 test_post_merge_hook.py)。"""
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
    shutil.copy(_HOOK_SRC, hooks / "pre-commit")
    shutil.copy(_POST_MERGE_SRC, hooks / "post-merge")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "base")
    return repo


def _local_pre_commit(repo: pathlib.Path) -> pathlib.Path:
    common = _git(repo, "rev-parse", "--git-common-dir").stdout.decode().strip()
    assert common, "not a git repo?"
    if not common.startswith("/"):
        common = str(repo / common)
    return pathlib.Path(common) / "hooks" / "pre-commit"


def _diverge_with_conflict(repo: pathlib.Path) -> None:
    """两个分支改同一条基础条目(真冲突);合并后工作树带 git 自己生成的
    冲突标记,走「撞冲突 → git add → git commit」这条 pre-commit 管的路。"""
    cl = repo / "doc" / "CHANGELOG.md"
    base = cl.read_text(encoding="utf-8")
    # 两侧各换成完整的中英一对(R8 中英配对闸要求解完仍交替成对)。
    line = "  - **基础条目(#0,2026-12-17)**:中文。\n  - **Base entry (#0, 2026-12-17)**: en."
    assert line in base
    _git(repo, "checkout", "-qb", "b-conflict")
    cl.write_text(base.replace(line, "  - **分支条目(#0,2026-12-17)**:中文。\n  - **Branch entry (#0, 2026-12-17)**: en."), encoding="utf-8")
    _git(repo, "commit", "-qam", "branch side")
    _git(repo, "checkout", "-q", "master")
    cl.write_text(base.replace(line, "  - **主干条目(#0,2026-12-17)**:中文。\n  - **Master entry (#0, 2026-12-17)**: en."), encoding="utf-8")
    _git(repo, "commit", "-qam", "master side")


def test_global_pre_commit_untouched(tmp_path: pathlib.Path) -> None:
    home = _tmp_home(tmp_path)
    gdst = home / ".config" / "git" / "hooks" / "pre-commit"
    gdst.write_text(_GLOBAL_IDENT_GUARD, encoding="utf-8")
    gdst.chmod(0o755)
    before = gdst.read_bytes()
    repo = _make_repo(tmp_path / "pi-ip-lookup-tool", ours=True)
    r = _run_installer(repo, home)
    assert r.returncode == 0, r.stderr
    assert gdst.read_bytes() == before  # 旧做法在这里把这份覆盖掉,必红
    assert gdst.stat().st_mode & 0o111  # 权限也没被动过


def test_local_created_when_missing(tmp_path: pathlib.Path) -> None:
    home = _tmp_home(tmp_path)
    repo = _make_repo(tmp_path / "pi-ip-lookup-tool", ours=True)
    dst = _local_pre_commit(repo)
    assert not dst.exists()
    r = _run_installer(repo, home)
    assert r.returncode == 0, r.stderr
    assert dst.exists()  # 旧做法只写全局,这里必红
    assert dst.read_bytes() == _HOOK_SRC.read_bytes()  # 槽是空的,整份拷贝
    assert dst.stat().st_mode & 0o111


def test_foreign_pre_commit_gets_block_once(tmp_path: pathlib.Path) -> None:
    home = _tmp_home(tmp_path)
    repo = _make_repo(tmp_path / "pi-ip-lookup-tool", ours=True)
    dst = _local_pre_commit(repo)
    dst.parent.mkdir(parents=True, exist_ok=True)
    foreign = "#!/bin/sh\necho foreign-hook-ran\n"
    dst.write_text(foreign, encoding="utf-8")
    dst.chmod(0o755)
    r1 = _run_installer(repo, home)
    assert r1.returncode == 0, r1.stderr
    text1 = dst.read_text(encoding="utf-8")
    # 原内容逐字保留(旧做法整个覆盖,这里必红)
    assert text1.startswith(foreign)
    # 托管块恰好一段(装两次不重复追加)
    r2 = _run_installer(repo, home)
    assert r2.returncode == 0, r2.stderr
    text2 = dst.read_text(encoding="utf-8")
    assert text2.count("# >>> ip-radar changelog-pre-commit") == 1
    assert text2.count("# <<< ip-radar changelog-pre-commit") == 1
    assert text2.startswith(foreign)


def test_real_conflict_commit_resolves_and_traces(tmp_path: pathlib.Path) -> None:
    _MARKERS  # 保留给文档口径;真冲突由 _diverge_with_conflict 造
    home = _tmp_home(tmp_path)
    ghooks = home / ".config" / "git" / "hooks"
    trace = tmp_path / "trace.log"
    # 全局 pre-commit:只写 trace 的假钩子,再串仓本地那份(照真机 ident-guard
    # 包装的形状)。旧做法会把它整个换成仓内钩子,trace 空,这里必红。
    (ghooks / "pre-commit").write_text(
        "#!/bin/sh\n"
        f'echo "global pre-commit $*" >> "{trace}"\n'
        '_local="$(git rev-parse --git-common-dir 2>/dev/null)/hooks/pre-commit"\n'
        'if [ -f "$_local" ]; then "$_local" "$@" || exit 1; fi\n'
        "exit 0\n",
        encoding="utf-8",
    )
    (ghooks / "pre-commit").chmod(0o755)
    repo = _make_repo(tmp_path / "pi-ip-lookup-tool", ours=True)
    _diverge_with_conflict(repo)
    r = _run_installer(repo, home)
    assert r.returncode == 0, r.stderr
    # core.hooksPath 指全局槽(真机形状:全局包装先跑,再串仓本地)。
    e = {"HOME": str(home)}
    m = _git(repo, "merge", "--no-edit", "b-conflict", env=e, hooks=ghooks)
    assert m.returncode != 0  # 自动合并撞冲突
    _git(repo, "add", "doc/CHANGELOG.md", env=e)
    c = _git(repo, "commit", "-qm", "merge with conflict", env=e, hooks=ghooks)
    assert c.returncode == 0, c.stderr
    committed = _git(repo, "show", "HEAD:doc/CHANGELOG.md").stdout.decode()
    assert "<<<<<<<" not in committed  # 托管块把仓内钩子串进来,合并提交零标记
    assert "分支条目" in committed and "主干条目" in committed  # 两条都在
    assert len(_git(repo, "log", "--format=%P", "-1").stdout.decode().split()) == 2
    assert trace.exists() and trace.read_text().strip()  # 假钩子真跑过(trace 有记录)
