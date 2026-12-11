"""物化驱动回归门(#1071 修批 P1-2):scripts/materialize_source.sh 的
内联 driver 必须经 ipdb._strkeys.rebuild_with_keys 建键库 —— 带键源走
src.rebuild() 会漏建键库,键探针验收随后 NO-KEYS(复现读数见 #1071 修批
任务书第 0 节 P1-2)。本文件只读生产脚本文本做 AST 断言(照
test_registry_front_door.py 读生产文件的写法),不执行脚本。
"""
import ast
import re
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
SCRIPT = REPO / "scripts" / "materialize_source.sh"


def _driver_source() -> str:
    """取脚本里 DRIVER=' 到下一个单引号行之间的内联 Python。"""
    text = SCRIPT.read_text(encoding="utf-8")
    m = re.search(r"^DRIVER='\n(.*?)^'$", text, re.S | re.M)
    assert m, "DRIVER block not found in materialize_source.sh"
    return m.group(1)


def _driver_tree() -> ast.Module:
    return ast.parse(_driver_source())


def test_driver_imports_rebuild_with_keys():
    imports = {
        alias.name
        for node in ast.walk(_driver_tree())
        if isinstance(node, ast.ImportFrom)
        for alias in node.names
        if node.module == "ipdb._strkeys"
    }
    assert "rebuild_with_keys" in imports


def test_driver_calls_rebuild_with_keys_not_src_rebuild():
    calls_rebuild_with_keys = False
    src_rebuild_calls = []
    for node in ast.walk(_driver_tree()):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        if isinstance(func, ast.Name) and func.id == "rebuild_with_keys":
            calls_rebuild_with_keys = True
        if (isinstance(func, ast.Attribute) and func.attr == "rebuild"
                and isinstance(func.value, ast.Name) and func.value.id == "src"):
            src_rebuild_calls.append(node.lineno)
    assert calls_rebuild_with_keys, "driver must call rebuild_with_keys(src)"
    assert not src_rebuild_calls, \
        f"driver must not call src.rebuild() (found at lines {src_rebuild_calls})"
