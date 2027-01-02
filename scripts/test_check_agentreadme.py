"""scripts/check_agentreadme.py 单测(#2385)。

跑法(工作树根,主检出 backend venv 解释器):
    cd .worktrees/2385-gates && <venv-python> -m pytest -q scripts/test_check_agentreadme.py

钉什么:
- 只报告不红:缺 AGENTREADME.md、死链都列出,main 恒退 0。
- 子包判定:有 .py 的目录才算(含无 __init__.py 的 namespace package);
  纯数据目录、__pycache__ 不算——漏判子包的变异会让 test_missing_readme_listed 红。
"""
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "scripts"))

import check_agentreadme as car


def test_missing_readme_listed(tmp_path, capsys, monkeypatch):
    ipdb = tmp_path / "ipdb"
    (ipdb / "bare").mkdir(parents=True)
    (ipdb / "bare" / "__init__.py").write_text("")
    (ipdb / "nspkg").mkdir()
    (ipdb / "nspkg" / "mod.py").write_text("")  # namespace package 也要算
    (ipdb / "_data").mkdir()
    (ipdb / "_data" / "x.dat").write_text("")  # 纯数据目录不算
    (ipdb / "__pycache__").mkdir()
    (ipdb / "__pycache__" / "junk.py").write_text("")
    monkeypatch.setattr(car, "IPDB", ipdb)
    assert car.main([]) == 0
    out = capsys.readouterr().out
    assert "子包共 2 个" in out
    assert "bare" in out and "nspkg" in out
    assert "_data" not in out and "__pycache__" not in out


def test_dead_links_listed(tmp_path, capsys, monkeypatch):
    ipdb = tmp_path / "ipdb"
    pkg = ipdb / "documented"
    pkg.mkdir(parents=True)
    (pkg / "__init__.py").write_text("")
    (pkg / "AGENTREADME.md").write_text(
        "入口 [a](main.py) 外链 [b](https://e.com) 锚 [c](#sec) 死链 [d](gone.py)\n"
    )
    (pkg / "main.py").write_text("")
    monkeypatch.setattr(car, "IPDB", ipdb)
    assert car.main([]) == 0
    out = capsys.readouterr().out
    assert "gone.py" in out
    assert "main.py" not in out.split("死链")[-1]  # 活链不进死链名单
    assert "https://e.com" not in out


def test_self_test():
    assert car.main(["--self-test"]) == 0
