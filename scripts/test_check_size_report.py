"""scripts/check_size_report.py 单测(#2385)。

跑法(工作树根,主检出 backend venv 解释器):
    cd .worktrees/2385-gates && <venv-python> -m pytest -q scripts/test_check_size_report.py

钉什么:
- 本门只报告不红:超长文件 / 超长新函数都在报告里列出,但 main 恒退 0
  (把退码改成 1 的变异,会让 test_report_only_exit_zero 红)。
- 名单正确:1600 行文件进「超长文件」节;相对基线新增的 130 行函数
  进「新函数」节;基线里已有的函数、短函数不进。
"""
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "scripts"))

import check_size_report as csr


def make_git_repo(tmp_path: Path) -> Path:
    """微型 git 仓库:base 提交一个小文件,再提交 130 行新函数 + 1600 行文件。"""
    git = ["-c", "user.name=t", "-c", "user.email=t@t"]

    def run(*args: str) -> None:
        proc = subprocess.run(["git", *git, *args], cwd=tmp_path,
                              capture_output=True, text=True)
        assert proc.returncode == 0, proc.stderr

    (tmp_path / "backend").mkdir()
    # base 里就放一个 200 行的函数:它超长但不是新增,不得进「新函数」节
    old_long = "def old_long():\n" + "".join("    y = 2\n" for _ in range(199))
    (tmp_path / "backend" / "small.py").write_text("def tiny():\n    return 1\n" + old_long)
    run("init", "-q")
    run("add", "-A")
    run("commit", "-qm", "base")
    run("tag", "base")
    big_fn = "def long_one():\n" + "".join("    x = 1\n" for _ in range(129))
    (tmp_path / "backend" / "newmod.py").write_text(
        big_fn + "\ndef short():\n    return 2\n"
    )
    (tmp_path / "backend" / "huge.py").write_text("\n" * 1600)
    # 改写基线已有的 small.py 保留 tiny/old_long(OCR-2391-8):不改它的话
    # diff 里只有 A 文件,M 文件的基线逐名比对分支不执行,old_long 断言是虚的。
    (tmp_path / "backend" / "small.py").write_text("def tiny():\n    return 1\n" + old_long + "\n# touched\n")
    run("add", "-A")
    run("commit", "-qm", "big")
    return tmp_path


def test_report_only_exit_zero(tmp_path, capsys, monkeypatch):
    repo = make_git_repo(tmp_path)
    monkeypatch.setattr(csr, "REPO", repo)
    monkeypatch.setattr(csr, "BACKEND", repo / "backend")
    assert csr.main(["--base-ref", "base"]) == 0
    out = capsys.readouterr().out
    assert "huge.py: 1600" in out
    assert "newmod.py:long_one: 130" in out
    assert "short" not in out and "tiny" not in out
    assert "old_long" not in out.split("超长函数")[1]  # 基线已有的函数不算新增


def test_baseline_functions_not_listed(tmp_path, monkeypatch):
    """基线里已有的函数即使超长也不算「新增」。small.py 在第二次提交被改写
    (M 文件),真走 base_text 非空的逐名比对分支(OCR-2391-8 同源)。"""
    repo = make_git_repo(tmp_path)
    assert not any(
        "old_long" in l for l in csr.oversized_new_functions(repo, "base")
    )


def test_self_test():
    assert csr.main(["--self-test"]) == 0
