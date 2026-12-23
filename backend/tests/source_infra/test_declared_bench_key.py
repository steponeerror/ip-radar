# #1910 声明型打分钥匙契约面:钥匙渲染(declared_key_source)、名单导出
# (declared_pinned_names)、对拍函数(declared_attr_mismatches)三件的红绿面。
# 契约 = 任务书 S1:名单完备且读空即炸;等价规则只有对拍函数一份;钥匙
# 自足(不 import tests.*)、16 个函数、判得出错(逐属性变异必红)。
# 私名 patch 纪律(#557):本文件零 monkeypatch.setattr 打私有名——读表面
# 走 declared_pinned_names 的显式参数缝(yaml_dir/baseline/urls,缺省 None
# = 生产行为),类变异走子类覆写,不动私有全局。
import ast
import types

import pytest

from tests._declared_helpers import declared_cls

import tests.source_infra.test_source_decls as td


# ── 名单导出 ─────────────────────────────────────────────────────────────

def test_declared_pinned_names_is_complete():
    names = td.declared_pinned_names()
    assert len(names) == 12
    assert "siberkapan" in names
    assert set(names) == set(td._DECL_BASELINE) == set(td._BASE_URL_FILENAME)
    assert "hookzof" in names
    assert names == list(td._DECL_BASELINE)  # 顺序即文件顺序


def test_declared_pinned_names_fails_loud(tmp_path):
    # 空表 → 炸(读空即名单与现实分叉,禁静默空集——review-1907 P1-3)
    with pytest.raises(RuntimeError):
        td.declared_pinned_names(baseline={})
    with pytest.raises(RuntimeError):
        td.declared_pinned_names(urls={})
    # 两表键集不同 → 炸
    with pytest.raises(RuntimeError):
        td.declared_pinned_names(baseline={"a_feed": ("x",) * 12},
                                 urls={"b_feed": ("u", "f")})
    # 某名没有对应 YAML → 炸(参数缝:指向空目录)
    with pytest.raises(RuntimeError):
        td.declared_pinned_names(yaml_dir=tmp_path)


# ── 对拍函数等价规则 ─────────────────────────────────────────────────────

def test_attr_mismatches_equivalences():
    # derived:缺属性 ↔ 期望 False;真值 ↔ 期望 True
    assert td.declared_attr_mismatches(
        types.SimpleNamespace(), {"derived": False}, ["derived"]) == []
    assert td.declared_attr_mismatches(
        types.SimpleNamespace(derived=True), {"derived": True}, ["derived"]) == []
    assert td.declared_attr_mismatches(
        types.SimpleNamespace(derived=True), {"derived": False}, ["derived"])
    # honeypot:假值(含编译出的 False)↔ 期望 None;真值须 is True
    assert td.declared_attr_mismatches(
        types.SimpleNamespace(honeypot_methodology=False),
        {"honeypot_methodology": None}, ["honeypot_methodology"]) == []
    assert td.declared_attr_mismatches(
        types.SimpleNamespace(), {"honeypot_methodology": None},
        ["honeypot_methodology"]) == []
    assert td.declared_attr_mismatches(
        types.SimpleNamespace(honeypot_methodology=False),
        {"honeypot_methodology": True}, ["honeypot_methodology"])
    # cidr_rows:缺(基类缺省 True)↔ 期望 None;期望 False 须 is False
    assert td.declared_attr_mismatches(
        types.SimpleNamespace(), {"cidr_rows": None}, ["cidr_rows"]) == []
    assert td.declared_attr_mismatches(
        types.SimpleNamespace(cidr_rows=True), {"cidr_rows": None},
        ["cidr_rows"]) == []
    assert td.declared_attr_mismatches(
        types.SimpleNamespace(cidr_rows=True), {"cidr_rows": False},
        ["cidr_rows"])
    # refresh_period_h:None 与 0 都 ↔ 期望 None;期望 24 须真值且周期=日
    assert td.declared_attr_mismatches(
        types.SimpleNamespace(refresh_period_h=None),
        {"refresh_period_h": None}, ["refresh_period_h"]) == []
    assert td.declared_attr_mismatches(
        types.SimpleNamespace(refresh_period_h=0),
        {"refresh_period_h": None}, ["refresh_period_h"]) == []
    assert td.declared_attr_mismatches(
        types.SimpleNamespace(stale_days=3, refresh_period_h=24),
        {"refresh_period_h": 24}, ["refresh_period_h"]) == []
    assert td.declared_attr_mismatches(
        types.SimpleNamespace(stale_days=3, refresh_period_h=48),
        {"refresh_period_h": 24}, ["refresh_period_h"])
    # republishes:按元组比,顺序算;不写 = ()
    assert td.declared_attr_mismatches(
        types.SimpleNamespace(), {"republishes": ()}, ["republishes"]) == []
    assert td.declared_attr_mismatches(
        types.SimpleNamespace(republishes=("a", "b")),
        {"republishes": ("a", "b")}, ["republishes"]) == []
    assert td.declared_attr_mismatches(
        types.SimpleNamespace(republishes=("b", "a")),
        {"republishes": ("a", "b")}, ["republishes"])
    # 逐值相等面(抽样:url / reliability)
    assert td.declared_attr_mismatches(
        types.SimpleNamespace(url="u"), {"url": "u"}, ["url"]) == []
    assert td.declared_attr_mismatches(
        types.SimpleNamespace(url="u"), {"url": "v"}, ["url"])
    # 失败项带字段名(打分报表指位面)
    bad = td.declared_attr_mismatches(
        types.SimpleNamespace(reliability=0.1), {"reliability": 0.5},
        ["reliability"])
    assert bad and bad[0][0] == "reliability"


def test_table_test_still_passes():
    """表测试循环改调对拍函数后,全部声明源逐名空失配(等价规则只有一份的
    回归锚:对拍函数改坏,这里先红)。"""
    for name in td.declared_pinned_names():
        bad = td.declared_attr_mismatches(declared_cls(name),
                                          td.declared_want(name))
        assert not bad, f"{name}: {bad}"


# ── 钥匙文本 ─────────────────────────────────────────────────────────────

def test_key_source_compiles():
    for name in td.declared_pinned_names():
        src = td.declared_key_source(name)
        compile(src, f"<key:{name}>", "exec")
        assert src.count("def test_") == 16, name
        assert not any(line.lstrip().startswith("import tests")
                       or line.lstrip().startswith("from tests")
                       for line in src.splitlines()), name


def test_key_has_no_empty_tests():
    """钥匙无空转函数(ast 面,M6 变异的永久锚):每个 test_* 函数体不得
    只有 pass / return / 文档字符串。"""
    for name in td.declared_pinned_names():
        tree = ast.parse(td.declared_key_source(name))
        for node in tree.body:
            if not (isinstance(node, ast.FunctionDef) and node.name.startswith("test_")):
                continue
            body = list(node.body)
            if body and isinstance(body[0], ast.Expr) and isinstance(body[0].value, ast.Constant):
                body = body[1:]  # 文档字符串不算实体语句
            assert body, f"{name}.{node.name}: 钥匙函数体空转"
            for stmt in body:
                assert not (isinstance(stmt, ast.Pass)), f"{name}.{node.name}: pass 空转"
                if isinstance(stmt, ast.Return):
                    assert stmt.value is not None, f"{name}.{node.name}: 裸 return 空转"


def _exec_key(name):
    ns = {}
    exec(compile(td.declared_key_source(name), f"<key:{name}>", "exec"), ns)
    return ns


def test_key_passes_on_true_repo():
    """钥匙在真仓上逐函数通过(16/16):exec 进命名空间,逐个调用。"""
    for name in td.declared_pinned_names():
        ns = _exec_key(name)
        fns = [v for k, v in ns.items()
               if k.startswith("test_") and callable(v)]
        assert len(fns) == 16, name
        for fn in fns:
            fn()  # 任一抛 = 钥匙与真仓现实分叉


def _wrong_value(field, want):
    """逐属性变异值:对期望值取「必不等/必不满足」的合法形状。"""
    if field == "refresh_period_h":
        return 24 if want is None else 0
    if field == "cidr_rows":
        return False if want is None else True  # want None = 基类缺省 True,错值取 False
    if field in ("derived", "honeypot_methodology", "infra_noise_filter"):
        return not bool(want)
    if field == "republishes":
        w2 = tuple(want or ())
        return w2[1:] + w2[:1] if len(w2) > 1 else w2 + ("__wrong__",)
    if isinstance(want, (int, float)):
        return want + 0.01
    return (want or "") + "x"


def test_key_catches_wrong_attribute():
    """14 个属性逐个证红:对真仓编译类以子类覆写该属性为错值,调钥匙里
    对应的测试函数必须抛(M5 变异的永久锚);交付形态函数对
    declaration_path=None 也红。"""
    for name in td.declared_pinned_names():
        real = declared_cls(name)
        want = td.declared_want(name)
        for field, w in want.items():
            ns = _exec_key(name)

            class Patched(real):  # noqa: N801(测试内局部覆写类)
                pass

            setattr(Patched, field, _wrong_value(field, w))
            ns["_cls"] = lambda p=Patched: p
            fn = ns[f"test_{field}"]
            with pytest.raises(AssertionError):
                fn()
        # 交付形态:declaration_path 抹掉 → test_delivered_as_declaration 红
        ns = _exec_key(name)

        class NoDecl(real):
            declaration_path = None

        ns["_cls"] = lambda p=NoDecl: p
        with pytest.raises(AssertionError):
            ns["test_delivered_as_declaration"]()
