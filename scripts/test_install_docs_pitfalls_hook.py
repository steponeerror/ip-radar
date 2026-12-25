"""install_docs_pitfalls_hook.sh 的门(2026-12-25 correct,#2005 错类 4)。

在临时目录建一个假文档仓,装钩子后:
- 托管块进 .git/hooks/pre-commit,别人的原有内容逐字保留(首次追加前有 .bak-*);
- 装两次块只出现一次(幂等);
- 暂存区里的踩坑表结构坏 → git commit 被挡下;结构好 → 提交通过;踩坑表没进暂存区 → 不查;
- 目标不是 git 仓 → 打一句 skip、退 0。
"""

import os
import pathlib
import subprocess
import sys

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
INSTALLER = REPO_ROOT / "scripts" / "install_docs_pitfalls_hook.sh"
sys.path.insert(0, str(REPO_ROOT / "scripts"))
import check_tool_pitfalls_table as c  # noqa: E402

FOREIGN = "#!/bin/sh\n# 别人的钩子\necho foreign-ran\n"


def _git(repo: pathlib.Path, *args: str) -> subprocess.CompletedProcess:
    env = dict(os.environ)
    env.pop("XDG_CONFIG_HOME", None)
    # 不读开发机全局配置(core.hooksPath 指向全局槽),这样仓本地 .git/hooks/pre-commit 才是生效的那份
    env["GIT_CONFIG_GLOBAL"] = os.devnull
    return subprocess.run(
        ["git", "-c", "user.name=steponeerror", "-c", "user.email=huxiao0207@qq.com",
         "-C", str(repo), *args],
        capture_output=True, text=True, env=env)


def _install(docs: pathlib.Path) -> subprocess.CompletedProcess:
    return subprocess.run(["sh", str(INSTALLER), str(docs)], capture_output=True, text=True)


def _write_table(docs: pathlib.Path, text: str) -> None:
    (docs / "agents").mkdir(exist_ok=True)
    (docs / c.REL).write_text(text, encoding="utf-8")


def test_block_installed_once_foreign_kept_and_commit_gated(tmp_path):
    docs = tmp_path / "docs"
    docs.mkdir()
    _git(docs, "init", "-q")
    hooks = docs / ".git" / "hooks"
    hooks.mkdir(exist_ok=True)
    (hooks / "pre-commit").write_text(FOREIGN)
    _write_table(docs, c.BAD)

    r = _install(docs)
    assert r.returncode == 0, r.stderr
    hook = (hooks / "pre-commit").read_text()
    assert hook.startswith(FOREIGN), "别人的内容要逐字保留在前面"
    assert hook.count("# >>> ip-radar pitfalls-table") == 1
    assert list(hooks.glob("pre-commit.bak-*")), "首次追加前要备份"

    _install(docs)
    assert (hooks / "pre-commit").read_text().count("# >>> ip-radar pitfalls-table") == 1, "装两次不能重复"

    # 没进暂存区:不查,别的文件照常提交
    (docs / "README.md").write_text("x")
    assert _git(docs, "add", "README.md").returncode == 0
    assert _git(docs, "commit", "-q", "-m", "plain").returncode == 0

    # 坏表进暂存区:挡下
    assert _git(docs, "add", c.REL).returncode == 0
    bad = _git(docs, "commit", "-q", "-m", "bad table")
    assert bad.returncode != 0
    assert "结构红" in bad.stdout + bad.stderr

    # 改成好表:通过
    _write_table(docs, c.GOOD)
    assert _git(docs, "add", c.REL).returncode == 0
    assert _git(docs, "commit", "-q", "-m", "good table").returncode == 0


def test_not_a_repo_skips(tmp_path):
    empty = tmp_path / "nope"
    empty.mkdir()
    r = _install(empty)
    assert r.returncode == 0 and "skip" in r.stderr


def test_relative_docs_path_is_baked_as_absolute(tmp_path):
    # 首次真装踩的坑:传相对路径 docs,钩子里就写成 --docs docs,git 跑钩子时 cwd = 文档仓根,
    # 找 docs/agents/… 找不到,静默跳过(2026-12-25)
    docs = tmp_path / "work" / "docs"
    docs.mkdir(parents=True)
    _git(docs, "init", "-q")
    _write_table(docs, c.BAD)
    r = subprocess.run(["sh", str(INSTALLER), "docs"], cwd=str(tmp_path / "work"), capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    hook = (docs / ".git" / "hooks" / "pre-commit").read_text()
    assert f'--docs "{docs}" --staged' in hook, "钩子里要烘绝对路径"
    assert _git(docs, "add", c.REL).returncode == 0
    blocked = _git(docs, "commit", "-q", "-m", "bad")
    assert blocked.returncode != 0 and "结构红" in blocked.stdout + blocked.stderr
