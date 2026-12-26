"""守卫(#2055,U10):读真镜像的测试必须打 ``real_mirror`` 标。

读真镜像 = 测试(含装饰器段)引用了源头带真镜像字面量的名字闭包,或
自己带真镜像字面量。真镜像字面量 = 字符串常量含 ``.eval-gate-mirror`` /
``.eval-prod-data``、含 ``1931/real``、或等于 ``"1931"``;不看 docstring。

判法是「名字闭包」:模块顶层赋值 / 函数定义 / 装饰器的源码段里带真镜像
字面量的名字是源头;源头互相引用直至不再增加;测试函数引用了任一入选
名字即判读真镜像。镜像路径写在模块级常量里的用例(如
test_source_family_download_guard.py 的 replay 七条)靠闭包兜住。

带标记的用例缺省被 conftest 的 ``pytest_collection_modifyitems`` 跳过
(设 IP_RADAR_TEST_REAL_MIRROR=1 打开)。放行名单豁免「名字像但不读」的
用例;名单函数不存在即报错(防名单烂掉)。另外钉下限:打了
``real_mirror`` 的测试函数 ≥ 16。

探针三条照 test_conftest_pins_data_dir.py 的 ``_run_probe_child``:最小
pytest 子进程 ``-p conftest`` 加载仓里 conftest,验证缺省 skip / 显式
打开 / network 变量开着也不放行(钩子段必须在 network 段提前 return
之前)。
"""
import ast
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest

_TESTS_DIR = Path(__file__).resolve().parent.parent  # backend/tests
_REPO_ROOT = _TESTS_DIR.parent.parent                # 仓根

# 真镜像字面量判据(#2055):路径目录名 / dev 下真文件副本 / 其目录名。
_MIRROR_SUBSTRINGS = (".eval-gate-mirror", ".eval-prod-data", "1931/real")
_MIRROR_EXACT = ("1931",)

# 放行名单(每条一句理由;函数必须存在,否则报错防名单烂掉):
_ALLOWLIST = {
    "tests/core/test_eval_cli_json.py::test_gate_report_in_mirror_warns":
        "用假路径 /tmp/x/.eval-gate-mirror,只测告警",
    "tests/core/test_purge_removed_source.py::test_invalid_name_rejected":
        "把 .eval-prod-data 当点开头的坏名字喂校验,不读目录",
    "tests/core/test_purge_removed_source.py::test_dot_prefixed_name_rejected":
        "同上,点开头坏名字校验",
    "tests/eval/test_gen_keyed_control.py::test_default_mirror_is_main_checkout_gate_mirror":
        "只比缺省路径的名字",
    "tests/source_infra/test_default_download_guarantee.py::test_file_fingerprint_deterministic_and_absent":
        "指纹目录是 tmp",
    "tests/source_infra/test_default_download_guarantee.py::test_mirror_file_fingerprints_empty_dir_absent_distinct":
        "用临时目录",
    "tests/source_infra/test_default_download_guarantee.py::test_sample_table_content_sha256_reproducible":
        "只读仓里提交的期望表",
    "tests/source_infra/test_default_download_guarantee.py::test_freeze_aborts_when_mirror_file_absent":
        "把 MIRROR_DIR 换成空目录",
    "tests/source_infra/test_default_download_guarantee.py::test_freeze_aborts_on_cell_count_change":
        "把 MIRROR_DIR 换成 tmp",
    "tests/source_infra/test_default_download_guarantee.py::test_content_guard_constructed_samples":
        "拆出来的构造样本,不读镜像",
}

_MIN_MARKED = 16


def _has_mirror_literal(node) -> bool:
    """节点里是否出现真镜像字面量;模块/函数的第一个纯字符串语句
    (docstring)不算。"""
    body = getattr(node, "body", None)
    docstring_val = None
    if body and isinstance(body[0], ast.Expr) \
            and isinstance(body[0].value, ast.Constant) \
            and isinstance(body[0].value.value, str):
        docstring_val = body[0].value
    found = False
    for sub in ast.walk(node):
        if sub is docstring_val:
            continue
        if isinstance(sub, ast.Constant) and isinstance(sub.value, str):
            v = sub.value
            if any(s in v for s in _MIRROR_SUBSTRINGS) \
                    or v in _MIRROR_EXACT:
                found = True
                break
    return found


def _segment(source: str, node) -> str:
    """节点源码段(装饰器含在内;ast.get_source_segment 不含装饰器)。"""
    start = min(
        [d.lineno for d in getattr(node, "decorator_list", [])]
        + [node.lineno])
    end = node.end_lineno
    lines = source.splitlines()
    return "\n".join(lines[start - 1:end])


def _test_module_paths():
    self_path = Path(__file__).resolve()
    return sorted(p for p in _TESTS_DIR.rglob("test_*.py")
                  if p.resolve() != self_path)


def _helper_has_mirror_literal(mod_name: str) -> bool:
    """backend/tests 下的辅助模块是否自带真镜像字面量(供 import 别名
    判定;现在只有 content_guard_samples)。"""
    hits = sorted(_TESTS_DIR.rglob(mod_name.split(".")[-1] + ".py"))
    p = next((h for h in hits
              if h.as_posix().endswith(mod_name.replace(".", "/") + ".py")),
             None)
    if p is None:
        pkg = _TESTS_DIR / mod_name.replace(".", "/") / "__init__.py"
        if not pkg.exists():
            return False
        p = pkg
    tree = ast.parse(p.read_text(encoding="utf-8"))
    return _has_mirror_literal(tree)


def _marked_with_real_mirror(fn_node, module_source: str) -> bool:
    for dec in getattr(fn_node, "decorator_list", []):
        seg = ast.get_source_segment(module_source, dec) or ""
        if "real_mirror" in seg:
            return True
    return False


def _module_pytestmark_real_mirror(tree, module_source: str) -> bool:
    for node in tree.body:
        if isinstance(node, ast.Assign):
            seg = ast.get_source_segment(module_source, node) or ""
            if any(t.id == "pytestmark" for t in node.targets
                   if isinstance(t, ast.Name)) and "real_mirror" in seg:
                return True
    return False


def _analyze():
    """返回 (violations, marked_count)。

    violations: 应打 ``real_mirror`` 而没打的 ``<相对路径>::<函数名>``。
    """
    violations = []
    marked_total = 0
    for path in _test_module_paths():
        rel = path.relative_to(_TESTS_DIR.parent).as_posix()  # tests/...
        source = path.read_text(encoding="utf-8")
        tree = ast.parse(source)
        # 源头名字:顶层赋值 / 函数定义 / 装饰器段带真镜像字面量。
        selected = set()
        candidates = {}
        for node in tree.body:
            seg = _segment(source, node)
            names = []
            if isinstance(node, ast.Assign):
                names = [t.id for t in node.targets
                         if isinstance(t, ast.Name)]
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                names = [node.name]
            elif isinstance(node, ast.AnnAssign) \
                    and isinstance(node.target, ast.Name):
                names = [node.target.id]
            for n in names:
                candidates[n] = seg
                if _has_mirror_literal(node):
                    selected.add(n)
            # import 别名:backend/tests 下自带真镜像字面量的辅助模块。
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.asname and _helper_has_mirror_literal(
                            alias.name):
                        selected.add(alias.asname)
                        candidates[alias.asname] = seg
        # 闭包:引用已入选名字的顶层候选也入选,直至不再增加。
        changed = True
        while changed:
            changed = False
            for name, seg in candidates.items():
                if name in selected:
                    continue
                if any(re.search(rf"\b{re.escape(s)}\b", seg)
                       for s in selected if s != name):
                    selected.add(name)
                    changed = True
        module_marked = _module_pytestmark_real_mirror(tree, source)
        for node in tree.body:
            if not isinstance(node, (ast.FunctionDef,
                                     ast.AsyncFunctionDef)):
                continue
            if not node.name.startswith("test"):
                continue
            seg = _segment(source, node)
            reads_mirror = _has_mirror_literal(node) or any(
                re.search(rf"\b{re.escape(s)}\b", seg) for s in selected)
            if not reads_mirror:
                continue
            if module_marked or _marked_with_real_mirror(node, source):
                marked_total += 1
                continue
            key = f"{rel}::{node.name}"
            reason = _ALLOWLIST.get(key)
            if reason is None:
                violations.append(key)
            else:
                # 名单里的必须存在:走到这里 = 存在,已在豁免分支。
                pass
    return violations, marked_total


def test_real_mirror_marking_is_complete():
    violations, _ = _analyze()
    assert not violations, (
        "以下测试读真镜像但没打 real_mirror 标"
        "(缺省会被 conftest 跳过,需显式打标):\n"
        + "\n".join(violations))


def test_real_mirror_marked_floor():
    _, marked = _analyze()
    assert marked >= _MIN_MARKED, (
        f"打了 real_mirror 的测试函数只有 {marked} 条,低于下限 "
        f"{_MIN_MARKED};打标名单缩水了,查是哪条被去标")


def test_allowlist_functions_still_exist():
    """放行名单防烂:名单里的函数必须在对应文件里仍存在。"""
    existing = set()
    for path in _test_module_paths():
        rel = path.relative_to(_TESTS_DIR.parent).as_posix()
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                existing.add(f"{rel}::{node.name}")
    missing = [k for k in _ALLOWLIST if k not in existing]
    assert not missing, (
        "放行名单里有已不存在的函数(名单烂了,请清理):\n"
        + "\n".join(missing))


# ── 探针三条:最小 pytest 子进程验证 conftest 钩子的三种环境 ──────

def _run_probe_child(env_setup) -> tuple[int, str]:
    with tempfile.TemporaryDirectory(prefix="2055-guard-") as td:
        probe = Path(td) / "test_real_mirror_probe.py"
        probe.write_text(
            "import pytest\n\n\n"
            "@pytest.mark.real_mirror\n"
            "def test_probe():\n"
            "    assert True\n"
        )
        env = dict(os.environ)
        env["PYTHONPATH"] = os.pathsep.join(
            [str(_TESTS_DIR), str(_TESTS_DIR.parent)])
        env.pop("IP_RADAR_TEST_REAL_MIRROR", None)
        env.pop("IP_RADAR_E2E_NETWORK", None)
        env_setup(env)
        r = subprocess.run(
            [sys.executable, "-m", "pytest", str(probe),
             "-p", "conftest", "-p", "no:cacheprovider", "-q", "-rs"],
            cwd=td, env=env, capture_output=True, text=True, timeout=300,
            check=False)
        return r.returncode, r.stdout + r.stderr


def test_probe_real_mirror_skips_by_default():
    code, out = _run_probe_child(lambda env: None)
    assert code == 0, out
    assert "1 skipped" in out
    assert "real_mirror" in out


def test_probe_real_mirror_runs_when_env_set():
    def _set(env):
        env["IP_RADAR_TEST_REAL_MIRROR"] = "1"
    code, out = _run_probe_child(_set)
    assert code == 0, out
    assert "1 passed" in out


def test_probe_network_env_does_not_unlock_real_mirror():
    """CI 预置 IP_RADAR_E2E_NETWORK=1;real_mirror 段必须不受它影响
    (钩子段在 network 段提前 return 之前)。"""
    def _set(env):
        env["IP_RADAR_E2E_NETWORK"] = "1"
    code, out = _run_probe_child(_set)
    assert code == 0, out
    assert "1 skipped" in out
    assert "real_mirror" in out
