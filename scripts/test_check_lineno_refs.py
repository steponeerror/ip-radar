"""test_check_lineno_refs.py — 行号引用门单测(#correct 第三刀)。

覆盖三面:新增坏引用红(越界行/空行)、存量引用不红(基线内)、
--update-baseline 重写基线。全程用 tmp_path 夹具,不碰真仓基线。
"""
from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

import pytest

_SCRIPT = Path(__file__).resolve().parent / "check_lineno_refs.py"
_spec = importlib.util.spec_from_file_location("check_lineno_refs", _SCRIPT)
mod = importlib.util.module_from_spec(_spec)
sys.modules["check_lineno_refs"] = mod
_spec.loader.exec_module(mod)


@pytest.fixture()
def gate(tmp_path, monkeypatch):
    """把 REPO 指到临时目录,返回 (baseline_path, run) 助手。"""
    repo = tmp_path / "repo"
    (repo / "doc").mkdir(parents=True)
    (repo / "backend" / "ipdb").mkdir(parents=True)
    (repo / "backend" / "ipdb" / "_target.py").write_text(
        "def real():\n    return 1\n\n\ndef other():\n    return 2\n", encoding="utf-8")
    (repo / "scripts").mkdir()
    script = repo / "scripts" / "check_lineno_refs.py"
    script.write_text(_SCRIPT.read_text(encoding="utf-8"), encoding="utf-8")
    monkeypatch.setattr(mod, "REPO", repo)
    monkeypatch.setattr(mod, "BASELINE", repo / "scripts" / "baseline.json")
    baseline = mod.BASELINE

    def run(*args):
        return mod.main(list(args))

    return baseline, run


def _write_doc(repo: Path, text: str) -> None:
    (repo / "doc" / "GUIDE.md").write_text(text, encoding="utf-8")


def test_new_bad_ref_out_of_range_is_red(gate):
    baseline, run = gate
    repo = mod.REPO
    _write_doc(repo, "见 backend/ipdb/_target.py:99999 的说明。\n")
    assert run("--update-baseline") == 0
    # 再造一条基线外坏引用(不存在的行)
    _write_doc(repo, "见 backend/ipdb/_target.py:99999 的说明。\n"
                     "另见 backend/ipdb/_target.py:99998。\n")
    assert run() == 1


def test_new_ref_to_blank_line_is_red(gate):
    baseline, run = gate
    repo = mod.REPO
    (repo / "backend" / "ipdb" / "_target.py").write_text(
        "def real():\n    return 1\n\n\ndef other():\n    return 2\n", encoding="utf-8")
    _write_doc(repo, "见 backend/ipdb/_target.py:3(空行)。\n")
    assert run("--update-baseline") == 0
    _write_doc(repo, "见 backend/ipdb/_target.py:3(空行)。\n"
                     "另见 backend/ipdb/_target.py:4。\n")
    assert run() == 1


def test_existing_refs_stay_green(gate):
    baseline, run = gate
    repo = mod.REPO
    _write_doc(repo, "存量引用 backend/ipdb/_target.py:1 指向 def real。\n")
    assert run("--update-baseline") == 0
    # 同一批引用重复跑,基线内不红;引用条数减少(删一行)也不红
    assert run() == 0
    _write_doc(repo, "存量引用删掉一半,只剩 backend/ipdb/_target.py:1。\n")
    assert run() == 0


def test_baseline_update_picks_up_new_refs(gate):
    baseline, run = gate
    repo = mod.REPO
    _write_doc(repo, "见 backend/ipdb/_target.py:1。\n")
    run("--update-baseline")
    first = json.loads(baseline.read_text(encoding="utf-8"))
    assert "backend/ipdb/_target.py:1" in first["refs"]
    _write_doc(repo, "见 backend/ipdb/_target.py:1。\n另见 backend/ipdb/_target.py:3。\n")
    run("--update-baseline")
    second = json.loads(baseline.read_text(encoding="utf-8"))
    assert "backend/ipdb/_target.py:3" in second["refs"]


def test_python_comment_ref_scanned_docstring_only(gate):
    """py 文件里只有注释与 docstring 行算引用面;字符串字面量不扫(宁少算)。"""
    baseline, run = gate
    repo = mod.REPO
    (repo / "backend" / "ipdb" / "_probe.py").write_text(
        'def f():\n'
        '    """见 _target.py:1 docstring 引用。"""\n'
        '    msg = "见 _target.py:99999 字符串里,不扫"\n'
        '    # 见 _target.py:1 注释引用\n'
        '    return msg\n',
        encoding="utf-8")
    assert run("--update-baseline") == 0
    saved = json.loads(mod.BASELINE.read_text(encoding="utf-8"))["refs"]
    # docstring 与注释里的好引用进了基线;字符串里的坏引用没进
    assert "_target.py:1" in saved
    assert not any("99999" in r for r in saved)


def test_missing_target_file_is_not_red(gate):
    """目标文件验不了 → 宁少算,放过。"""
    baseline, run = gate
    repo = mod.REPO
    _write_doc(repo, "见 gone/nowhere.py:3 的说明。\n")
    assert run("--update-baseline") == 0
    _write_doc(repo, "见 gone/nowhere.py:3 的说明。\n另见 gone/nowhere.py:4。\n")
    assert run() == 0


def test_base_ref_baseline_growth_is_red(monkeypatch):
    """P1-1:头上基线比 --base-ref 的基线多引用 → 红(--update-baseline 洗白在此拦)。"""
    current = {"backend/x.py:1": 1, "backend/x.py:5": 2}
    assert mod.check_base_subset(current, "refs/remotes/origin/master", current) == []
    assert mod.check_base_subset(current, "refs/remotes/origin/master",
                                 {"backend/x.py:1": 1}) != []
    assert mod.check_base_subset(current, "refs/remotes/origin/master", None) == []


def test_norm_baseline_accepts_old_list_format():
    """旧格式 refs 是 list:归一成每条计 1(P2-2 兼容合并前 master 的基线)。"""
    assert mod._norm_baseline({"refs": ["a.py:1", "a.py:2"]}) == {"a.py:1": 1, "a.py:2": 1}
    assert mod._norm_baseline({"refs": {"a.py:1": 3}}) == {"a.py:1": 3}


def test_occurrence_growth_beyond_baseline_is_new(gate):
    """P2-2:同引用串出现次数超出基线次数 → 超出部分算新增并校验。"""
    baseline, run = gate
    repo = mod.REPO
    (repo / "backend" / "ipdb" / "_target.py").write_text(
        "def a():\n    return 1\n\n\ndef b():\n    return 2\n\n\ndef c():\n    return 3\n",
        encoding="utf-8")
    # 同一引用写两遍,基线记次数 2
    _write_doc(repo, "见 backend/ipdb/_target.py:3。\n另见 backend/ipdb/_target.py:3。\n")
    assert run("--update-baseline") == 0
    assert run() == 0
    # 再多写一遍(第三次)→ 超出基线次数,且指向的是 def c 上一行(空行)→ 红
    _write_doc(repo, "见 backend/ipdb/_target.py:3。\n另见 backend/ipdb/_target.py:3。\n"
                     "再见 backend/ipdb/_target.py:3。\n")
    assert run() == 1


def test_baseline_reduction_stays_green_with_base_ref(monkeypatch):
    """基线删掉几条(改小)→ --base-ref 腿不红(只减不增,减是允许的)。"""
    monkeypatch.setattr(mod, "_git_show_base",
                        lambda ref: ({"a.py:1": 1, "a.py:2": 1, "a.py:3": 1}, ""))
    assert mod.check_base_subset({"a.py:1": 1}, "refs/remotes/origin/master",
                                 {"a.py:1": 1, "a.py:2": 1, "a.py:3": 1}) == []


def test_base_ref_count_inflation_is_red():
    """修批评审 P1:基线 dict 格式下,已有引用的出现次数被调大 → --base-ref 腿红
    (调大次数再新写同一条引用,超出部分会逃过新增校验,也是洗白)。"""
    current = {"backend/main.py:227-228": 3, "backend/x.py:1": 1}
    base = {"backend/main.py:227-228": 2, "backend/x.py:1": 1}
    problems = mod.check_base_subset(current, "refs/remotes/origin/master",
                                     base, base_is_dict=True)
    assert problems and "出现次数被调大" in "".join(problems)
    assert "backend/main.py:227-228" in "".join(problems)
    # 次数没变或变小 → 不红;list 格式基线不做次数比对(合并前分支,宁少算)
    assert mod.check_base_subset(current, "r", base | {"backend/main.py:227-228": 3},
                                 base_is_dict=True) == []
    assert mod.check_base_subset(current, "r", base, base_is_dict=False) == []
