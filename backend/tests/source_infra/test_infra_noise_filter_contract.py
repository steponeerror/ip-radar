"""元数据契约(#531 裁决 2026-11-28):每个登记的源类必须在类体里显式
声明 ``infra_noise_filter``,不许继承缺省。

背景:基类缺省已翻为 True(新接入的源默认打开载入期基础设施过滤);
存量源行为不变靠 61 个显式 False + 10 个事故源显式 True 钉住。谁新加源
忘了声明,这里红(启动面 _registry._discover_sources 不查这条——缺省
继承不炸,只有契约测试能把「忘了写」变成可见失败)。

AST 面检查(不 import,数类体里自己的赋值):登记判据与
_registry._discover_sources 同款(类体自带 name+fields 赋值)。
"""
import ast
from pathlib import Path

SOURCES_DIR = Path(__file__).resolve().parents[2] / "ipdb" / "_sources"


def _class_attrs(cls: ast.ClassDef) -> set[str]:
    """类体里自己声明的属性名(纯赋值 + 注解赋值)。"""
    names: set[str] = set()
    for st in cls.body:
        if isinstance(st, ast.Assign):
            names |= {t.id for t in st.targets if isinstance(t, ast.Name)}
        elif isinstance(st, ast.AnnAssign) and isinstance(st.target, ast.Name):
            names.add(st.target.id)
    return names


def _declares_infra_noise_filter(cls: ast.ClassDef) -> bool:
    """类体里有带值的 `infra_noise_filter = ...`(纯赋值,或带值的注解赋值)。
    只写注解不带值(`infra_noise_filter: bool`)不算:运行时没有这个属性,
    源实际继承基类缺省,正是契约不许的情形。"""
    for st in cls.body:
        if isinstance(st, ast.Assign) and any(
                isinstance(t, ast.Name) and t.id == "infra_noise_filter"
                for t in st.targets):
            return True
        if (isinstance(st, ast.AnnAssign) and isinstance(st.target, ast.Name)
                and st.target.id == "infra_noise_filter" and st.value is not None):
            return True
    return False


def _registered_classes():
    """(文件名, 类名, 行号, 是否声明 infra_noise_filter)——登记判据与
    _discover_sources 对齐:模块内定义、类体自带 name 与 fields。"""
    found = []
    for p in sorted(SOURCES_DIR.glob("*.py")):
        if p.stem.startswith("_"):        # 私有基类/工具模块不登记
            continue
        tree = ast.parse(p.read_bytes())   # 让解析器按 UTF-8 读(源文件带中文注释)
        for node in ast.walk(tree):
            if not isinstance(node, ast.ClassDef):
                continue
            attrs = _class_attrs(node)
            if "name" in attrs and "fields" in attrs:
                found.append((p.name, node.name, node.lineno,
                              _declares_infra_noise_filter(node)))
    return found


def test_every_registered_source_declares_infra_noise_filter():
    missing = [f"{fname}:{lineno}:{cls}" for fname, cls, lineno, declared
               in _registered_classes() if not declared]
    assert not missing, (
        "infra_noise_filter 契约(#531)违反:以下源类类体缺带值的显式声明"
        "(不许继承基类缺省)——想开写 infra_noise_filter = True;要关写 "
        "infra_noise_filter = False 并注明理由(只写注解不算声明):"
        + ", ".join(missing))


def _declared_infra_value(cls: ast.ClassDef):
    """类体里 ``infra_noise_filter`` 的声明值(True/False);没声明 → None。
    值不是字面常量(名字引用等)→ "?"(当非 True 处理,不误伤)。"""
    for st in cls.body:
        target_hit = (
            (isinstance(st, ast.Assign) and any(
                isinstance(t, ast.Name) and t.id == "infra_noise_filter"
                for t in st.targets))
            or (isinstance(st, ast.AnnAssign)
                and isinstance(st.target, ast.Name)
                and st.target.id == "infra_noise_filter"
                and st.value is not None))
        if target_hit:
            v = st.value
            return v.value if isinstance(v, ast.Constant) else "?"
    return None


def _gate_wire_status(fn: ast.FunctionDef) -> tuple[bool, str | None,
                                                    bool, bool, bool]:
    """rebuild() 体里(含嵌套 factory,ast.walk)的载入期基础设施过滤
    接线情况(#567):(是否按本名构造 InfraNoiseGate, 构造赋给的名字
    (无则 None), 是否调 super().rebuild(), 名字上是否调 .blocks,
    名字上是否调 .flush)。构造判「按本名」(仓内源文件无别名 import
    判例);构造判据看赋值语句的值,blocks/flush 判属性调用,两遍各走
    一次 ast.walk(名字先于调用发现,与源内顺序无关)。"""
    constructed = False
    gate_name = None
    uses_super = False
    for node in ast.walk(fn):
        if (isinstance(node, ast.Assign) and isinstance(node.value, ast.Call)
                and isinstance(node.value.func, ast.Name)
                and node.value.func.id == "InfraNoiseGate"):
            constructed = True
            gate_name = next((t.id for t in node.targets
                              if isinstance(t, ast.Name)), gate_name)
        elif isinstance(node, ast.Call):
            f = node.func
            if (isinstance(f, ast.Attribute) and f.attr == "rebuild"
                    and isinstance(f.value, ast.Call)
                    and isinstance(f.value.func, ast.Name)
                    and f.value.func.id == "super"):
                uses_super = True
    blocks = flush = False
    if gate_name is not None:
        for node in ast.walk(fn):
            if (isinstance(node, ast.Call)
                    and isinstance(node.func, ast.Attribute)
                    and isinstance(node.func.value, ast.Name)
                    and node.func.value.id == gate_name):
                if node.func.attr == "blocks":
                    blocks = True
                elif node.func.attr == "flush":
                    flush = True
    return constructed, gate_name, uses_super, blocks, flush


def test_true_declarer_rebuild_wires_infra_gate():
    """#567 契约:声明 ``infra_noise_filter = True`` 且自己覆写
    ``rebuild()`` 的源,覆写体里必须构造 ``InfraNoiseGate`` **并且真用它**
    ——或调 ``super().rebuild()`` 走基类车道,否则开关写了也不生效——
    下一个把开关打开的人会被骗。判据三段(缺哪段报哪段):按本名构造
    ``InfraNoiseGate``(或 super().rebuild() 兜底);构造赋给的名字上
    要有 ``.blocks(...)`` 调用;同一名字上要有 ``.flush()`` 调用
    (ast.walk 含嵌套 factory——firehol 的 blocks 在工厂里,照样走到;
    走 super().rebuild() 路的不查 blocks/flush 两项)。只查「构造了」
    不查「用了」的口径漏过真实变异:只摘 gate.blocks 两行、构造和 flush
    留着,六个源全绿(评审 R-1)。口径与加源技能 SKILL.md「自己覆写
    rebuild() 的源必须调 super().rebuild() 或自己构造 InfraNoiseGate」
    一致。继承基类 rebuild() 的源不经此处:三处基类构造点已接线。"""
    offenders = []
    for p in sorted(SOURCES_DIR.glob("*.py")):
        if p.stem.startswith("_"):        # 与 _registered_classes 同口径
            continue
        tree = ast.parse(p.read_bytes())
        for node in ast.walk(tree):
            if not isinstance(node, ast.ClassDef):
                continue
            attrs = _class_attrs(node)
            if not ("name" in attrs and "fields" in attrs):
                continue                  # 非登记类
            if _declared_infra_value(node) is not True:
                continue
            rb = next((st for st in node.body
                       if isinstance(st, ast.FunctionDef)
                       and st.name == "rebuild"), None)
            if rb is None:
                continue
            constructed, _name, uses_super, blocks, flush = \
                _gate_wire_status(rb)
            missing = []
            if not (constructed or uses_super):
                missing.append("构造")
            if constructed and not uses_super:   # super 车道不查这两项
                if not blocks:
                    missing.append("blocks")
                if not flush:
                    missing.append("flush")
            if missing:
                offenders.append(
                    f"{p.name}:{rb.lineno}:{node.name} (缺{missing})")
    assert not offenders, (
        "infra_noise_filter = True 的源自己覆写了 rebuild() 却没接载入期"
        "基础设施过滤(#567;开关写了也不生效)——缺的一项写在括号里"
        "(构造 / blocks / flush):构造 InfraNoiseGate 并在构造赋给的名字"
        "上调 blocks(...) 与 flush(),或调 super().rebuild():"
        + ", ".join(offenders))


# #1516 源级声明字段表:采样面消费方(corpus.py sample_source_ips /
# _csv_indicator_cells)按 getattr 读这两个类属性,声明形式的契约在这里
# 钉——类体字面量声明才是「源级声明」;方法体里赋值(getattr 读不到,
# 除非实例已构造)或非字面量(依赖 import 顺序 / 运行时求值)都让声明
# 不可静态审计,与 infra_noise_filter 契约同一判法(只认类体带值声明)。
_DECL_FIELDS = {"cidr_rows": bool, "indicator_columns": tuple}


def _decl_form_error(cls: ast.ClassDef):
    """类体里 cidr_rows / indicator_columns 声明的形式检查;违例返回
    描述串,合规返回 None。未声明不报(两字段有安全缺省,#1515/#1516)。"""
    for st in cls.body:
        targets = []
        if isinstance(st, ast.Assign):
            targets = [t for t in st.targets if isinstance(t, ast.Name)]
        elif (isinstance(st, ast.AnnAssign)
              and isinstance(st.target, ast.Name)
              and st.value is not None):
            targets = [st.target]
        for t in targets:
            if t.id not in _DECL_FIELDS:
                continue
            v = st.value
            if _DECL_FIELDS[t.id] is bool:
                if not (isinstance(v, ast.Constant)
                        and isinstance(v.value, bool)):
                    return f"cidr_rows = {ast.dump(v)}(须为 True/False 字面量)"
            else:
                if not (isinstance(v, ast.Tuple)
                        and all(isinstance(e, ast.Constant)
                                and isinstance(e.value, str) for e in v.elts)):
                    return ("indicator_columns 非 (str, ...) 字面量元组")
    return None


def _method_body_assigns_decl_fields(cls: ast.ClassDef):
    """方法体里(含 __init__)对声明字段的赋值——声明必须留在类体,
    挪进方法体 getattr(source, ...) 在类上读不到,采样面会静默走缺省。
    #1528 评审 P2-1:目标补 ast.Attribute(self.xxx = ...) 形,只在
    ast.Name 上漏接 __init__ 里的实例属性赋值。"""
    hits = []
    for st in cls.body:
        if not isinstance(st, ast.FunctionDef):
            continue
        for node in ast.walk(st):
            if isinstance(node, ast.Assign):
                for t in node.targets:
                    if ((isinstance(t, ast.Name) and t.id in _DECL_FIELDS)
                            or (isinstance(t, ast.Attribute)
                                and t.attr in _DECL_FIELDS)):
                        name = t.id if isinstance(t, ast.Name) else t.attr
                        hits.append(f"{st.name}():{node.lineno}:{name}")
            elif isinstance(node, ast.AnnAssign) and (
                    (isinstance(node.target, ast.Name)
                     and node.target.id in _DECL_FIELDS)
                    or (isinstance(node.target, ast.Attribute)
                        and node.target.attr in _DECL_FIELDS)):
                name = (node.target.id if isinstance(node.target, ast.Name)
                        else node.target.attr)
                hits.append(f"{st.name}():{node.lineno}:{name}")
    return hits


def test_decl_fields_are_class_body_literals():
    """#1516 源级声明字段(cidr_rows / indicator_columns)契约:登记源类
    若声明,必须是类体里的字面量(bool / str 元组),且不挪进方法体——
    形式走样时此处先红(采样面 getattr 按类属性读,走样 = 静默缺省)。"""
    offenders = []
    for p in sorted(SOURCES_DIR.glob("*.py")):
        if p.stem.startswith("_"):        # 与 _registered_classes 同口径
            continue
        tree = ast.parse(p.read_bytes())
        for node in ast.walk(tree):
            if not isinstance(node, ast.ClassDef):
                continue
            attrs = _class_attrs(node)
            if not ("name" in attrs and "fields" in attrs):
                continue                  # 非登记类
            form = _decl_form_error(node)
            if form:
                offenders.append(f"{p.name}:{node.name} {form}")
            for hit in _method_body_assigns_decl_fields(node):
                offenders.append(f"{p.name}:{node.name} 方法体赋值 {hit}")
    assert not offenders, (
        "源级声明字段形式契约(#1516)违反:cidr_rows / indicator_columns "
        "必须以字面量声明在类体里(采样面按类属性 getattr 读,形式走样 "
        "= 静默落缺省):" + "; ".join(offenders))


def test_ast_registration_matches_runtime_discovery():
    """登记判据漂移哨兵:AST 面找到的登记类集合与运行时发现集合一致
    (#531 时点 71)。判据变了(name/fields 之外的新登记途径)这里红。
    不关日志:某个源 __init__ 抛错被跳过时,原因只在那条 warning 里。"""
    import ipdb._registry as reg
    import tempfile
    with tempfile.TemporaryDirectory() as td:
        runtime = {type(s).__name__ for s in reg._discover_sources(Path(td))}
    ast_found = {cls for _, cls, _, _ in _registered_classes()}
    assert ast_found == runtime, (
        f"AST 登记判据与 _discover_sources 不一致:仅 AST 有 "
        f"{sorted(ast_found - runtime)},仅运行时有 {sorted(runtime - ast_found)}")
