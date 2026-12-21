"""scripts/.githooks/pre-push 与 scripts/check_prepush.py 测试(2026-12-21)。

跑法(工作树 backend/ 下,主检出 venv 解释器):
    <venv-python> -m pytest ../scripts/test_check_prepush.py -q

钉什么(每条写明在什么变异下会红):
- 「闸 1 私名 patch 基线超了要红」红在 test_patch_gate_red_over_baseline:
  临时仓 baseline total 比实际私名 patch 少时 check_patch_gate 非零、
  输出含「比基线」;钩子把闸 1 改成恒绿(或跳过)必红;
- 「闸 1 基线够时绿」红在 test_patch_gate_green:恒红变异必红;
- 「闸 3 冲突要红、干净要绿」红在 test_merge_conflict_detect /
  test_merge_conflict_clean:两个分支各改 CHANGELOG 同一行,merge-tree
  探测非零;闸 3 改成恒绿(漏掉链 u 那类白等)必红;
- 「闸 3 取不到比对对象时放行(不挡推)」红在
  test_merge_conflict_missing_ref_passes:恒红变异必红;
- 「闸 3 绿时报出对比基准短 sha(远端跟踪 ref 过期时绿是假绿,得能看出)」
  红在 test_merge_conflict_green_reports_base(#1782 评审 P2-2):
  去掉报基准那行必红;
- 「钩子跳过 tag 推送与删分支(全零 sha 不进闸)」红在
  test_hook_skips_tags_and_deletes:临时仓 backend/tests 缺失(闸 1 必红
  的构造),钩子仍 exit 0;钩子去掉跳过逻辑必红;
- 「main 的闸 3 红路真的会判红」红在 test_main_conflict_red(#1782 评审
  P2-4:旧版临时仓没有 refs/remotes/origin/master,闸 3 走跳过支,
  把 main 里的闸 3 换成恒绿照样全绿):update-ref origin/master 到冲突侧,
  main 返回 1、输出含修法;
- 「推 master 跳过闸 3」红在 test_main_push_master_skips_conflict:
  去掉跳过分支必红(remote_ref=master 时闸 3 改真跑会因 HEAD 分支名不
  是 master 而误报或误绿——这里用远端 ref 指向冲突侧证红);
- 「一次推多个分支时闸 3 逐条分支行都查,不能只查第一条」红在
  test_hook_second_branch_line_conflict_rejects(#1782 评审 P2-1):
  钩子去掉 --conflict-only 分支必红;
- 「检出不带 check_prepush.py 时放行(fail-open)且经真 git push +
  core.hooksPath 指向别处验证」红在
  test_hook_failopen_real_push_via_hookspath(2026-12-21 实发缺陷:
  全局槽里的旧版钩子没这条 fail-open,别的 worktree 推送全部被拒,
  memlock 路被迫 --no-verify;这条把「临时仓 + core.hooksPath 指向
  别处 + 无 check_prepush.py」的组合钉住,恒拒变异必红);
- 「main 三闸全绿 exit 0、汇总判红 exit 1」红在 test_main_aggregates。

临时仓造法同 test_pre_commit_hook.py:core.hooksPath= 避开开发机全局钩子,
身份写 steponeerror;/tmp 下的仓 ident-guard 本来也不校验。
"""

from __future__ import annotations

import pathlib
import shutil
import subprocess
import sys

import pytest

_REPO = pathlib.Path(__file__).resolve().parent.parent
_HOOK_SRC = _REPO / ".githooks" / "pre-push"
_CHECKER_SRC = _REPO / "scripts" / "check_changelog_structure.py"
sys.path.insert(0, str(_REPO / "scripts"))
import check_prepush as cpp  # noqa: E402

_BASE_CHANGELOG = """# Changelog

## Unreleased

### 新增 Added

  - **基础条目(#0,2026-12-21)**:中文。
"""


def _git(repo: pathlib.Path, *args: str) -> subprocess.CompletedProcess[bytes]:
    cmd = ["git", "-c", "core.hooksPath=", "-C", str(repo), *args]
    r = subprocess.run(cmd, capture_output=True)
    assert r.returncode == 0, r.stderr
    return r


def _make_repo(root: pathlib.Path, with_backend: bool = True) -> pathlib.Path:
    """最小本仓:钩子认仓三件 + 被测脚本副本;(可选)私名 patch 基线一套。"""
    repo = root
    repo.mkdir(parents=True)
    _git(repo, "init", "-q", "-b", "master")
    _git(repo, "config", "user.name", "steponeerror")
    _git(repo, "config", "user.email", "huxiao0207@qq.com")
    (repo / "doc").mkdir()
    (repo / "scripts").mkdir()
    (repo / "doc" / "CHANGELOG.md").write_text(_BASE_CHANGELOG, encoding="utf-8")
    (repo / "doc" / "GLOSSARY.md").write_text("# Glossary\n", encoding="utf-8")
    shutil.copy(_CHECKER_SRC, repo / "scripts" / "check_changelog_structure.py")
    shutil.copy(_REPO / "scripts" / "resolve_changelog_conflict.py",
                repo / "scripts" / "resolve_changelog_conflict.py")
    shutil.copy(_REPO / "scripts" / "check_patch_baseline.py",
                repo / "scripts" / "check_patch_baseline.py")
    shutil.copy(_REPO / "scripts" / "check_prepush.py",
                repo / "scripts" / "check_prepush.py")
    if with_backend:
        tests = repo / "backend" / "tests"
        tests.mkdir(parents=True)
        # 一处私名 patch(写法 2,字符串形式):实际计数 = 1
        (tests / "test_probe_priv.py").write_text(
            "def test_p(monkeypatch):\n    monkeypatch.setattr('ipdb._x', 1)\n", encoding="utf-8")
        (repo / "scripts" / "patch_baseline.json").write_text(
            '{"total": 5, "by_form": {}, "registry_group": 0, "by_target": {}}',
            encoding="utf-8")
    hooks = repo / ".githooks"
    hooks.mkdir()
    hook_copy = hooks / "pre-push"
    shutil.copy(_HOOK_SRC, hook_copy)
    hook_copy.chmod(0o755)
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "base")
    return repo


def _diverge_conflict(repo: pathlib.Path) -> None:
    """从 base 分出两支各改 CHANGELOG 同一行,让 merge-tree 必出冲突。"""
    _git(repo, "checkout", "-q", "-b", "side-a")
    (repo / "doc" / "CHANGELOG.md").write_text(
        _BASE_CHANGELOG.replace("中文。", "甲侧。"), encoding="utf-8")
    _git(repo, "commit", "-qam", "a")
    _git(repo, "checkout", "-q", "-b", "side-b", "master")
    (repo / "doc" / "CHANGELOG.md").write_text(
        _BASE_CHANGELOG.replace("中文。", "乙侧。"), encoding="utf-8")
    _git(repo, "commit", "-qam", "b")


def test_patch_gate_red_over_baseline(tmp_path: pathlib.Path) -> None:
    repo = _make_repo(tmp_path / "r")
    # 要红就得让基线小于实际(实际 = 1 处),构造基线 total 0。
    (repo / "scripts" / "patch_baseline.json").write_text(
        '{"total": 0, "by_form": {}, "registry_group": 0, "by_target": {}}',
        encoding="utf-8")
    code, out = cpp.check_patch_gate(repo, python=sys.executable)
    assert code != 0
    assert "比基线" in out


def test_patch_gate_green(tmp_path: pathlib.Path) -> None:
    repo = _make_repo(tmp_path / "r")
    code, out = cpp.check_patch_gate(repo, python=sys.executable)
    assert code == 0, out


def test_merge_conflict_detect(tmp_path: pathlib.Path) -> None:
    repo = _make_repo(tmp_path / "r")
    _diverge_conflict(repo)
    code, out = cpp.check_merge_conflict(repo, ours="side-b", theirs="side-a")
    assert code == 1
    assert out  # 有冲突明细


def test_merge_conflict_clean(tmp_path: pathlib.Path) -> None:
    repo = _make_repo(tmp_path / "r")
    code, _ = cpp.check_merge_conflict(repo, ours="master", theirs="master")
    assert code == 0


def test_merge_conflict_missing_ref_passes(tmp_path: pathlib.Path) -> None:
    repo = _make_repo(tmp_path / "r")
    code, out = cpp.check_merge_conflict(repo, ours="master", theirs="refs/heads/nope")
    assert code == 0
    assert "说明" in out


def test_hook_skips_tags_and_deletes(tmp_path: pathlib.Path) -> None:
    # 直接把钩子当脚本跑(pre-push 收 stdin 的 ref 行):tag 行与全零 sha 的
    # 删分支行都不进闸;再给一条普通分支行做红探针,证明钩子不是空转。
    repo = _make_repo(tmp_path / "r", with_backend=False)
    hook = tmp_path / "hookdir" / "pre-push"
    hook.parent.mkdir()
    shutil.copy(_HOOK_SRC, hook)
    hook.chmod(0o755)
    env = {"PATH": "/usr/bin:/bin:/usr/local/bin"}
    stdin = ("refs/tags/v1 abc refs/tags/v1 def\n"
             "refs/heads/gone 0000000000000000000000000000000000000000 refs/heads/gone 111\n")
    r = subprocess.run([str(hook)], cwd=repo, input=stdin.encode(),
                       capture_output=True, env=env)
    assert r.returncode == 0, r.stderr  # 两行都跳过,钩子放行
    r_red = subprocess.run([str(hook)], cwd=repo,
                           input=b"refs/heads/x abc refs/heads/x 111\n",
                           capture_output=True, env=env)
    # 普通行进闸;此仓闸 2 的脚本副本在但 backend/tests 缺失,红来自
    # check_patch_baseline.main 的「找不到测试目录」,证明不是恒绿。
    assert r_red.returncode == 1


def test_merge_conflict_green_reports_base(tmp_path: pathlib.Path) -> None:
    """#1782 评审 P2-2:绿时也报出对比基准短 sha(过期远端跟踪 ref 下的假绿要能看出来)。"""
    repo = _make_repo(tmp_path / "r")
    code, out = cpp.check_merge_conflict(repo, ours="master", theirs="master")
    assert code == 0
    assert "对比" in out and "master" in out


def test_main_conflict_red(tmp_path: pathlib.Path, capsys: pytest.CaptureFixture[str]) -> None:
    """#1782 评审 P2-4:main 的闸 3 红路——旧版临时仓没有 origin/master,闸 3 走跳过支,
    把 main 里的闸 3 换成恒绿全部用例照样绿;这条把它钉死。"""
    repo = _make_repo(tmp_path / "r")
    _diverge_conflict(repo)
    _git(repo, "update-ref", "refs/remotes/origin/master", "side-a")
    rc = cpp.main([str(repo), "refs/heads/side-b", "side-b", "refs/heads/side-b", "abc"])
    assert rc == 1
    assert "先并 master" in capsys.readouterr().out


def test_main_push_master_skips_conflict(tmp_path: pathlib.Path, capsys: pytest.CaptureFixture[str]) -> None:
    """推 master 跳过闸 3:remote_ref=master 时即使比对对象是冲突侧也放行。"""
    repo = _make_repo(tmp_path / "r")
    _diverge_conflict(repo)
    _git(repo, "update-ref", "refs/remotes/origin/master", "side-a")
    rc = cpp.main([str(repo), "refs/heads/master", "master", "refs/heads/master", "abc"])
    assert rc == 0
    assert "推 master" in capsys.readouterr().out


def test_hook_second_branch_line_conflict_rejects(tmp_path: pathlib.Path) -> None:
    """#1782 评审 P2-1:一次推两个分支,首行(master,对 origin/master 快进)绿,
    第二行(与 origin/master 各改 CHANGELOG 同一行)也要被闸 3 拦下。"""
    repo = _make_repo(tmp_path / "r")
    _diverge_conflict(repo)
    _git(repo, "update-ref", "refs/remotes/origin/master", "side-a")
    master_sha = _git(repo, "rev-parse", "master").stdout.decode().strip()
    side_b_sha = _git(repo, "rev-parse", "side-b").stdout.decode().strip()
    hook = tmp_path / "hookdir3" / "pre-push"
    hook.parent.mkdir()
    shutil.copy(_HOOK_SRC, hook)
    hook.chmod(0o755)
    env = {"PATH": "/usr/bin:/bin:/usr/local/bin"}
    stdin = (f"refs/heads/x {master_sha} refs/heads/x 111\n"
             f"refs/heads/y {side_b_sha} refs/heads/y 111\n")
    r = subprocess.run([str(hook)], cwd=repo, input=stdin.encode(),
                       capture_output=True, env=env)
    assert r.returncode == 1, r.stderr
    # 闸输出走 stdout(python print),拒推主因走 stderr。
    assert "冲突探测(refs/heads/y)" in r.stdout.decode()


def test_hook_failopen_real_push_via_hookspath(tmp_path: pathlib.Path) -> None:
    """2026-12-21 实发缺陷钉子:临时仓(检出无 scripts/check_prepush.py)+
    core.hooksPath 指向别处的钩子副本 + 真 git push → 必须放行(fail-open)。
    事故版钩子(合入前的 4c166dcf0 拷进全局槽的那版)没有这条 fail-open,
    python3 跑不存在的脚本退 2 → 拒推,别的 worktree 全部被迫 --no-verify。
    钩子改成恒拒(删掉 fail-open 分支)此用例必红。"""
    repo = _make_repo(tmp_path / "r")
    (repo / "scripts" / "check_prepush.py").unlink()
    ext_hooks = tmp_path / "ext-hooks"
    ext_hooks.mkdir()
    hook_copy = ext_hooks / "pre-push"
    shutil.copy(_HOOK_SRC, hook_copy)
    hook_copy.chmod(0o755)
    _git(repo, "config", "core.hooksPath", str(ext_hooks))
    remote = tmp_path / "remote.git"
    _git(tmp_path / "r", "init", "-q", "--bare", str(remote))
    r = subprocess.run(["git", "-C", str(repo), "push", str(remote), "HEAD:refs/heads/x"],
                       capture_output=True)
    assert r.returncode == 0, r.stderr
    assert "旧提交" in r.stderr.decode()


def test_main_aggregates(tmp_path: pathlib.Path) -> None:
    repo = _make_repo(tmp_path / "r")
    # 全绿
    assert cpp.main([str(repo), "refs/heads/fix", "HEAD", "refs/heads/fix", "abc"]) == 0
    # 闸 1 打红(基线 0)→ 汇总 exit 1
    (repo / "scripts" / "patch_baseline.json").write_text(
        '{"total": 0, "by_form": {}, "registry_group": 0, "by_target": {}}',
        encoding="utf-8")
    assert cpp.main([str(repo), "refs/heads/fix", "HEAD", "refs/heads/fix", "abc"]) == 1


def test_hook_skips_old_checkout_without_script(tmp_path: pathlib.Path) -> None:
    """检出的是没有本闸的旧提交(check_prepush.py 缺席)→ 钩子放行不崩。"""
    repo = _make_repo(tmp_path / "r")
    (repo / "scripts" / "check_prepush.py").unlink()
    hook = tmp_path / "hookdir2" / "pre-push"
    hook.parent.mkdir()
    shutil.copy(_HOOK_SRC, hook)
    hook.chmod(0o755)
    env = {"PATH": "/usr/bin:/bin:/usr/local/bin"}
    r = subprocess.run([str(hook)], cwd=repo,
                       input=b"refs/heads/x abc refs/heads/x 111\n",
                       capture_output=True, env=env)
    assert r.returncode == 0, r.stderr
    assert "旧提交" in r.stderr.decode()


@pytest.mark.parametrize("attr", ["check_patch_gate", "check_changelog_gate", "check_merge_conflict"])
def test_seams_have_defaults(attr: str) -> None:
    """参数缝:三个闸函数的关键参数都有缺省(钩子真实用法),测试可显式覆写。"""
    import inspect
    sig = inspect.signature(getattr(cpp, attr))
    params = list(sig.parameters.values())
    assert len(params) >= 2
    assert all(p.default is not inspect.Parameter.empty for p in params[1:])  # 首参仓根外全有缺省
