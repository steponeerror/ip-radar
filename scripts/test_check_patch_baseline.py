"""check_patch_baseline.py 的单测(#557 注册表 9c-2 私名 patch 计数闸,工单 #615)。

跑法(仓根): python3 -m pytest scripts/test_check_patch_baseline.py -q
(CI 随 backend 档 `python -m pytest ../scripts -q` 整目录入闸,同 ADR 0018 源数闸做法)

覆盖(任务书变异 M5 + 口径钉死):合成临时小树,不碰真文件——
- 加一处私名 patch → 红(总数腿,消息点名目标与文件:行);
- 减一处 → 绿并提示可降基线;
- `monkeypatch.setattr(self, "_x", 1)` / `setattr(cls, …)` 不计;
- 字符串字面量里的 patch 文本不计;
- 三种写法全数(monkeypatch 对象/字符串、patch/patch.object),by_form 小计入基线;
- 注册表组(reg/_registry/registry/R/reg_mod/_reg 根名,含 reg.default._x 写法)涨 → 红;
- mock.patch / mock.patch.object 前缀形计数(#615 评审建议 4);
- --base-ref 腿(裁决④):头上基线 total 比基 ref 大 → 红;ref 取不到 → 按没有比较对象放行;
- _git_show_base 本体走真 git 验取不到 ref(#615 评审建议 5)。
"""
import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check_patch_baseline as cpb   # noqa: E402


def _make_tree(root: Path, files: dict[str, str]) -> Path:
    tests = root / "tests"
    for rel, src in files.items():
        p = tests / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(src, encoding="utf-8")
    return tests


def _baseline(total: int, registry_group: int = 0, by_target: dict | None = None) -> dict:
    return {"total": total, "by_form": {}, "registry_group": registry_group,
            "by_target": by_target or {}, "updated": "synthetic"}


BASE_SRC = '''import pytest

def test_one(monkeypatch):
    monkeypatch.setattr(_task_state, "_strict", True)

def test_two(monkeypatch):
    monkeypatch.setattr("ipdb._download.urlopen", lambda *a: None)
'''


# ── 口径:什么算、什么不算 ────────────────────────────────────────

def test_counts_three_forms_and_skips_public_names(tmp_path):
    tests = _make_tree(tmp_path, {
        "core/test_a.py": '''import pytest
from unittest.mock import patch   # patch.object 走属性访问(python 不许 from x import patch.object)

def test_obj(monkeypatch):
    monkeypatch.setattr(_task_state, "_strict", True)          # 写法1

def test_str(monkeypatch):
    monkeypatch.setattr("ipdb._task_state._strict", True)      # 写法2

def test_patch_obj():
    with patch.object(_task_state, "_strict", True):           # 写法3a
        pass

def test_patch_str():
    with patch("ipdb._task_state._strict", True):              # 写法3b
        pass

def test_public_not_counted(monkeypatch):
    monkeypatch.setattr(mod, "load_db", f)                     # 公有名带下划线不算
    monkeypatch.setattr("ipdb._download.urlopen", g)           # 字符串公有名不算
''',
    })
    r = cpb.collect(tests)
    assert r["total"] == 4
    assert r["by_form"] == {"monkeypatch_setattr_obj": 1, "monkeypatch_setattr_str": 1, "patch": 2}
    assert r["by_target"]["_task_state._strict"] == [f"tests/core/test_a.py:{n}" for n in (5, 8, 11, 15)]   # 字符串形倒二段根名归并到同一目标


def test_self_cls_and_string_literals_not_counted(tmp_path):
    tests = _make_tree(tmp_path, {
        "core/test_b.py": '''import pytest

def test_self(monkeypatch):
    monkeypatch.setattr(self, "_x", 1)        # self 根名不算

def test_cls(monkeypatch):
    monkeypatch.setattr(cls, "_x", 1)         # cls 根名不算

SAMPLE = "monkeypatch.setattr(reg, '_x', {})"  # 字符串字面量里的文本不算

def test_normal(monkeypatch):
    monkeypatch.setattr(obj, "_y", 2)         # 计 1
''',
    })
    r = cpb.collect(tests)
    assert r["total"] == 1
    assert r["registry_group"] == 0


# ── 比对腿:加红/减绿/组红 ───────────────────────────────────────

def _run_compare(tests, baseline):
    actual = cpb.collect(tests)
    return actual, cpb.compare(actual, baseline)


def test_add_one_patch_turns_red_and_names_target(tmp_path):
    tests = _make_tree(tmp_path, {"core/test_c.py": BASE_SRC})
    _, errors = _run_compare(tests, _baseline(0))   # 合成树实有 1 处(_strict),基线 0 → 多 1 处必红
    assert any("多 1 处" in e for e in errors)
    assert any("tests/core/test_c.py" in e for e in errors)
    assert any("_task_state._strict" in e for e in errors)


def test_remove_one_patch_green_with_lower_hint(tmp_path, capsys):
    tests = _make_tree(tmp_path, {"core/test_d.py": "def test_x(monkeypatch):\n    monkeypatch.setattr(m, '_a', 1)\n"})
    baseline = _baseline(2, by_target={"m._a": 2})   # 基线 2 处、实际 1 处 → 逐项提示 2 → 1(#615 评审建议 2/6)
    _, errors = _run_compare(tests, baseline)
    assert errors == []
    out = capsys.readouterr().out
    assert "可以把基线降到 1(" in out   # 钉住「降到 1」原话(#615 评审建议 6)
    assert "by_target.m._a: 2 → 1" in out   # 钉住逐项同步提示,删掉即红(门变异二)


def test_mock_prefixed_patch_forms_counted(tmp_path):
    tests = _make_tree(tmp_path, {
        "core/test_mock.py": '''import unittest.mock as mock

def test_a():
    with mock.patch("ipdb._task_state._strict", True):
        pass

def test_b():
    with mock.patch.object(_task_state, "_strict", True):
        pass
''',
    })
    r = cpb.collect(tests)
    # 实现者口径:mock.patch(字符串)与 mock.patch.object 均入 patch 形式,与裸 patch 同型
    # (#615 评审建议 4;真树 rg 该写法 0 处,此用例防改坏 mock. 前缀分支时无感)
    assert r["total"] == 2
    assert r["by_form"] == {"monkeypatch_setattr_obj": 0, "monkeypatch_setattr_str": 0, "patch": 2}
    assert r["by_target"]["_task_state._strict"] == [f"tests/core/test_mock.py:{n}" for n in (4, 8)]


def test_registry_group_rise_turns_red(tmp_path):
    tests = _make_tree(tmp_path, {"core/test_e.py": "def test_g(monkeypatch):\n    monkeypatch.setattr(reg.default, '_zz', 1)\n"})
    _, errors = _run_compare(tests, _baseline(1, registry_group=0))
    assert errors
    assert any("注册表组" in e for e in errors)


def test_registry_group_roots_and_string_forms(tmp_path):
    tests = _make_tree(tmp_path, {"core/test_f.py": '''import pytest

def test_a(monkeypatch):
    monkeypatch.setattr(R, "_a", 1)                        # 根名 R

def test_b(monkeypatch):
    monkeypatch.setattr("registry_mod.default._b", 2)      # 字符串倒数第二段——不算

def test_c(monkeypatch):
    monkeypatch.setattr("registry._c", 3)                  # 字符串首段——算

def test_d(monkeypatch):
    monkeypatch.setattr(reg_mod, "_d", 4)                  # 根名 reg_mod
''', "core/test_g.py": "def test_h(monkeypatch):\n    monkeypatch.setattr(_registry, '_e', 5)\n"})
    r = cpb.collect(tests)
    # 5 处私名 patch:R._a、default._b(根名 registry_mod 不在表 → 只入总数)、
    # registry._c、reg_mod._d、_registry._e;组 = 4。
    assert r["total"] == 5
    assert r["registry_group"] == 4
    assert {t.split(".")[0] for t in r["by_target"]} == {"R", "default", "registry", "reg_mod", "_registry"}


# ── --base-ref 腿(裁决④:基线只降不升) ─────────────────────────

def test_base_ref_total_raised_turns_red(monkeypatch):
    monkeypatch.setattr(cpb, "_git_show_base", lambda ref: (190, ""))
    errors = cpb.check_base_ref(193, "origin/master")
    assert errors
    assert any("基线被改大了" in e for e in errors)


def test_base_ref_lower_or_equal_green(monkeypatch):
    monkeypatch.setattr(cpb, "_git_show_base", lambda ref: (193, ""))
    assert cpb.check_base_ref(193, "origin/master") == []
    monkeypatch.setattr(cpb, "_git_show_base", lambda ref: (200, ""))
    assert cpb.check_base_ref(193, "origin/master") == []


def test_base_ref_unreadable_skips(monkeypatch, capsys):
    monkeypatch.setattr(cpb, "_git_show_base", lambda ref: (None, "取不到 origin/ghost 的基线文件"))
    assert cpb.check_base_ref(193, "origin/ghost") == []
    assert "取不到" in capsys.readouterr().out


def test_git_show_base_real_git_missing_ref():
    # 走真 git、不碰仓:不存在的 ref → git show 报 bad revision → 取不到分支(#615 评审建议 5)
    base, note = cpb._git_show_base("no-such-ref-615")
    assert base is None and "取不到" in note


def test_git_show_base_json_without_total_treated_as_unreadable(monkeypatch):
    # JSON 合法但没有 total 字段:按取不到处理,否则 check_base_ref 比较会 TypeError(#615 评审建议 5)
    class _FakeCompleted:
        stdout = '{"by_form": {}, "by_target": {}}'
    monkeypatch.setattr(cpb.subprocess, "run", lambda *a, **k: _FakeCompleted())
    base, note = cpb._git_show_base("someref")
    assert base is None and "取不到" in note


# ── 真树自洽(不在 CI 里断言字面量,只断言结构与基线一致) ─────────

def test_real_tree_matches_baseline():
    if not cpb.TESTS_DIR.is_dir():
        pytest.skip("本检出无 backend/tests")
    actual = cpb.collect()
    baseline = json.loads(cpb.BASELINE_PATH.read_text(encoding="utf-8"))
    # by_target 明细数与总数对账(宁少算,勿多算:同一份证据只数一次)
    assert actual["total"] == sum(actual["by_form"].values())
    assert actual["total"] == sum(len(v) for v in actual["by_target"].values())
    assert baseline["total"] == actual["total"]
    assert baseline["registry_group"] == actual["registry_group"]
