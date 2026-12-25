"""带键源声明契约(#1058 加源流程 T5,设计稿 §6 第 1 条):类体声明
``has_keys = True`` 的源必须在同一类体定义非空 ``harvest_keys()``;
对称地,定义了 ``harvest_keys()`` 的源必须在同一类体声明
``has_keys = True``——防「写了采集器忘翻开关」静默不执行
(rebuild_with_keys 只认类体 has_keys 缺省 False)与「翻了开关没写
采集器」静默零行两条失效面;配对失效面(stage_keys 首建零行告警,
设计稿 §6 第 3 条)钉在 tests/core/test_strkeys.py 的
test_zero_rows_no_history_returns_none_with_warning。

AST 面检查(不 import,数类体里自己的声明与定义):登记判据与
_registry._discover_sources 同款(类体自带 name+fields 赋值),与
test_infra_noise_filter_contract.py 同一做法。
"""
import ast
from pathlib import Path

SOURCES_DIR = Path(__file__).resolve().parents[2] / "ipdb" / "_sources"

# 防空转:现役带键源必须出现在 keyed_classes 里(子集而非相等,
# 未来合并 #1069 netapi_domains 自动通过)
KNOWN_KEYED_FILES = {"threatfox.py", "tweetfeed.py", "urlhaus.py",
                     "ransomware_live.py", "threatcluster.py",  # #1459
                     "sgitf_ai_agents.py", "phishdestroy.py",
                     "validin_phish_feed.py"}   # #1804


def _class_attrs(cls: ast.ClassDef) -> set[str]:
    """类体里自己声明的属性名(纯赋值 + 注解赋值)。"""
    names: set[str] = set()
    for st in cls.body:
        if isinstance(st, ast.Assign):
            names |= {t.id for t in st.targets if isinstance(t, ast.Name)}
        elif isinstance(st, ast.AnnAssign) and isinstance(st.target, ast.Name):
            names.add(st.target.id)
    return names


def _is_registered(cls: ast.ClassDef) -> bool:
    """登记判据与 _discover_sources 对齐:类体自带 name 与 fields。"""
    attrs = _class_attrs(cls)
    return "name" in attrs and "fields" in attrs


def _declared_has_keys(cls: ast.ClassDef) -> bool | None:
    """类体里 ``has_keys`` 的字面布尔值(纯赋值或带值注解赋值,值必须是
    布尔常量);没写或值不是布尔常量(名字引用 / 非布尔)→ None,
    不误伤(非字面声明走不了运行时布尔闸,交给评审把关)。"""
    for st in cls.body:
        hit = ((isinstance(st, ast.Assign) and any(
                isinstance(t, ast.Name) and t.id == "has_keys"
                for t in st.targets))
               or (isinstance(st, ast.AnnAssign)
                   and isinstance(st.target, ast.Name)
                   and st.target.id == "has_keys" and st.value is not None))
        if hit:
            v = st.value
            return v.value if (isinstance(v, ast.Constant)
                               and isinstance(v.value, bool)) else None
    return None


def _harvest_keys_def(cls: ast.ClassDef):
    """类体直接定义的名为 ``harvest_keys`` 的方法(不含继承)。"""
    for st in cls.body:
        if isinstance(st, (ast.FunctionDef, ast.AsyncFunctionDef)) \
                and st.name == "harvest_keys":
            return st
    return None


def _is_stub_body(fn) -> bool:
    """跳过首位 docstring 后,方法体为空或只由 ``pass`` / ``...`` 组成
    判为空架子(True)——空架子采集器等于没写。"""
    body = list(fn.body)
    if (body and isinstance(body[0], ast.Expr)
            and isinstance(body[0].value, ast.Constant)
            and isinstance(body[0].value.value, str)):
        body = body[1:]
    if not body:
        return True
    return all(
        (isinstance(st, ast.Pass))
        or (isinstance(st, ast.Expr) and isinstance(st.value, ast.Constant)
            and st.value.value is ...)
        for st in body)


def check_source_tree(tree: ast.AST, filename: str) -> tuple[list, list]:
    """扫一棵源模块 AST,返回 ``(keyed_classes, violations)``:
    keyed_classes 形如 ``["<filename>:<ClassName>", …]``;violations
    每条 ``"<filename>:<lineno>:<ClassName>: <问题>"``。"""
    keyed: list[str] = []
    violations: list[str] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.ClassDef) or not _is_registered(node):
            continue
        decl = _declared_has_keys(node)
        fn = _harvest_keys_def(node)
        if decl is True:
            keyed.append(f"{filename}:{node.name}")
            if fn is None or _is_stub_body(fn):
                violations.append(
                    f"{filename}:{node.lineno}:{node.name}: declares "
                    "has_keys=True without non-empty harvest_keys()")
        elif fn is not None:
            violations.append(
                f"{filename}:{node.lineno}:{node.name}: defines "
                "harvest_keys() without has_keys=True")
    return keyed, violations


def test_keyed_source_declaration_contract():
    """双向声明契约(#1058 设计稿 §6 第 1 条):扫全仓现役源,违规
    必须为空;四个带键源必须进 keyed_classes(防空转)。"""
    keyed_all: list[str] = []
    violations: list[str] = []
    for p in sorted(SOURCES_DIR.glob("*.py")):
        if p.stem.startswith("_"):        # 私有基类/工具模块不登记
            continue
        tree = ast.parse(p.read_bytes())  # 按源文件编码读(带中文注释)
        keyed, bad = check_source_tree(tree, p.name)
        keyed_all += keyed
        violations += bad
    assert not violations, (
        "带键源声明契约(#1058)违反:声明 has_keys=True 必须在同一类体"
        "定义非空 harvest_keys(),写了 harvest_keys() 必须声明 "
        "has_keys = True——" + ", ".join(violations))
    assert (KNOWN_KEYED_FILES
            <= {k.split(":")[0] for k in keyed_all}), (
        f"防空转失败:现役带键源没全被认出 keyed={sorted(keyed_all)}")


# ── 合成源码单测(纯 AST,不落盘不 import)──────────────────

def _check(src: str) -> tuple[list, list]:
    return check_source_tree(ast.parse(src), "synthetic.py")


_BASE = ("class S:\n"
         "    name = 's'\n"
         "    fields = ()\n")


def test_has_keys_true_without_harvest_violates():
    keyed, bad = _check(_BASE + "    has_keys = True\n")
    assert keyed == ["synthetic.py:S"] and len(bad) == 1
    assert "declares has_keys=True" in bad[0]


def test_has_keys_annotated_true_without_harvest_violates():
    keyed, bad = _check(_BASE + "    has_keys: bool = True\n")
    assert keyed == ["synthetic.py:S"] and len(bad) == 1


def test_stub_harvest_body_violates():
    for tail in ("    has_keys = True\n"
                 "    def harvest_keys(self):\n"
                 "        pass\n",
                 "    has_keys = True\n"
                 "    def harvest_keys(self):\n"
                 "        \"\"\"doc\"\"\"\n"
                 "        ...\n"):
        keyed, bad = _check(_BASE + tail)
        assert keyed == ["synthetic.py:S"] and len(bad) == 1, tail


def test_harvest_without_has_keys_true_violates():
    for tail in ("    def harvest_keys(self):\n"
                 "        yield 'a.example', {}\n",
                 "    has_keys = False\n"
                 "    def harvest_keys(self):\n"
                 "        yield 'a.example', {}\n"):
        keyed, bad = _check(_BASE + tail)
        assert keyed == [] and len(bad) == 1, tail
        assert "defines harvest_keys()" in bad[0]


def test_declared_and_defined_is_clean():
    keyed, bad = _check(_BASE + "    has_keys = True\n"
                        "    def harvest_keys(self):\n"
                        "        yield 'a.example', {}\n")
    assert keyed == ["synthetic.py:S"] and bad == []


def test_plain_ip_source_is_clean():
    for tail in ("", "    has_keys = False\n",
                 "    has_keys = 1  # 非布尔常量 → None,不误伤\n"):
        keyed, bad = _check(_BASE + tail)
        assert keyed == [] and bad == [], tail
