"""#555 守卫:注册表状态只许走正门,生产代码绕过入口直写私有全局 = 红。

2026-11-25 架构评审 round4 q4 审计:master 上 `_registry._sources` 等四处
私有全局被 monkeypatch 直写 122 处(测试侧)+ 生产代码 9 文件借道私名读。
#555 9a 在 _registry 开了公开读/写门(sources()/disabled_names()/
strategies()/install_sources()/set_disabled()/set_private_names()/
swap_strategies()),写语义与旧直写逐点一致(含缓存失效),生产借道清零。
本文件把「不许再借道」钉成 CI 门:扫描 backend/main.py 与 backend/ipdb/**
(不含 _registry.py 本体),出现对被监护名的赋值/rebinding/setattr 即红。

被监护名 = 四个状态全局(_sources/_disabled/_PRIVATE/_strategies)+
六个函数名(读门 sources/disabled_names/strategies 与函数 enabled_sources/
db_loaded/find_source/source_info/valve;后五者 #555 已去私名前缀,生产
rebinding = 绕过门)。旧私名 _enabled_sources 等一并列入:重新引入即红。
`self._xxx`/`cls._xxx` 实例属性不在此列(别处类同名属性是合法命名)。
测试侧 patch 一律走 conftest 的 registry_snapshot_restore 夹具 + 公开门,
不在本扫描面(tests/ 目录不扫)。
"""
import ast
from pathlib import Path

import pytest

BACKEND = Path(__file__).resolve().parents[2]
WATCHED = frozenset({
    # 状态全局(#555 前被 monkeypatch 直写的四处)
    "_sources", "_disabled", "_PRIVATE", "_strategies",
    # 函数名:现公开名(#555 改名)+ 旧私名(重新引入即红)
    "sources", "disabled_names", "strategies",
    "enabled_sources", "db_loaded", "find_source", "source_info", "valve",
    "_enabled_sources", "_db_loaded", "_find_source", "_source_info",
    "_valve",
})
# 指向注册表模块的常见根名;根不在此列(如 self/cls/局部对象)不算
REGISTRY_ROOTS = frozenset({"reg", "_registry", "registry", "_ipdb_registry",
                            "reg_mod"})
# 已改名、没留别名的旧私名:读或写都算借道
RETIRED = frozenset({"_enabled_sources", "_db_loaded", "_find_source",
                     "_source_info", "_valve"})
# 裸名重绑定只盯状态全局:别的模块里局部变量恰好叫 sources 是合法命名
WATCHED_STATE = frozenset({"_sources", "_disabled", "_PRIVATE", "_strategies"})


def _production_files():
    files = [BACKEND / "main.py"]
    files += sorted(p for p in (BACKEND / "ipdb").rglob("*.py")
                    if p.name != "_registry.py")
    # 主会话补(2026-11-29):以子进程方式跑的脚本不在上面两面里——
    # scripts/fusion_replay_gate.py:303 读旧私名 reg._enabled_sources(),
    # 进程内测试全绿,CI 的 core 逐文件跑它才红(AttributeError → rc 1)。
    for d in (BACKEND / "scripts", BACKEND.parent / "scripts"):
        if d.exists():
            files += sorted(d.rglob("*.py"))
    return [p for p in files if p.exists() and "tests" not in p.parts]


def _root_name(node):
    """属性链最深处的 Name id;纯 Name 返回自身,解析不出返回 None。"""
    while isinstance(node, ast.Attribute):
        node = node.value
    return node.id if isinstance(node, ast.Name) else None


def _bypass_offenders(tree):
    out = []
    for node in ast.walk(tree):
        targets = []
        if isinstance(node, (ast.Assign, ast.AugAssign)):
            targets = node.targets if isinstance(node, ast.Assign) \
                else [node.target]
        elif isinstance(node, ast.AnnAssign):
            targets = [node.target]
        # 读旧私名同样算借道(主会话补,2026-11-29):改名没留别名,读到即
        # AttributeError;fusion_replay_gate.py 那次就是读
        if (isinstance(node, ast.Attribute) and node.attr in RETIRED
                and _root_name(node.value) in REGISTRY_ROOTS):
            out.append((node.lineno, f"读已改名的私名 {node.attr}(走公开门)"))
        for t in targets:
            if isinstance(t, ast.Name) and t.id in WATCHED_STATE:
                out.append((node.lineno, f"重绑定全局名 {t.id}"))
            elif (isinstance(t, ast.Attribute) and t.attr in WATCHED
                    and _root_name(t.value) in REGISTRY_ROOTS):
                out.append((node.lineno,
                            f"直写注册表全局 {t.attr}(走 _registry 正门)"))
        if (isinstance(node, ast.Call)
                and ((isinstance(node.func, ast.Name)
                      and node.func.id == "setattr")
                     or (isinstance(node.func, ast.Attribute)
                         and node.func.attr == "setattr"))):
            for arg in node.args[1:2]:
                if (isinstance(arg, ast.Constant) and arg.value in WATCHED):
                    out.append((node.lineno,
                                f"setattr 直写 {arg.value}(走公开门)"))
    return out


def test_no_registry_global_bypass_writes_outside_registry_module():
    """生产代码(main.py + ipdb/**,不含 _registry.py)对被监护名零写入。

    变异判据:往任意生产文件加一行 ``reg._sources = []`` / ``setattr(
    reg, "_disabled", frozenset())`` 本条必须红(#555 验收用)。
    """
    offenders = []
    for path in _production_files():
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for line, why in _bypass_offenders(tree):
            offenders.append(f"{path.relative_to(BACKEND)}:{line} {why}")
    assert not offenders, (
        "注册表状态绕过正门直写(#555;q4 审计口径): \n  "
        + "\n  ".join(offenders))


def test_watchlist_catches_synthetic_bypass():
    """守卫自检:合成 AST 样本必须命中,防扫描器静默失效。"""
    samples = [
        "reg._sources = []\n",
        "_registry._disabled = frozenset()\n",
        "x = _registry._PRIVATE\n_PRIVATE = ()\n",
        "for s in reg._enabled_sources():\n    pass\n",
        "monkeypatch.setattr(reg, '_strategies', {})\n",
        "setattr(_registry, 'enabled_sources', lambda: [])\n",
    ]
    for src in samples:
        assert _bypass_offenders(ast.parse(src)), f"守卫漏报: {src!r}"
    # 合法形态不得误报:self 属性、普通读、别的类同名方法
    legal = [
        "self._sources = []\n",
        "y = reg.sources()\n",
        "obj._disabled = True\n",      # 根不是注册表模块名
        "reg.lookup('1.2.3.4')\n",
    ]
    for src in legal:
        assert not _bypass_offenders(ast.parse(src)), f"守卫误报: {src!r}"


@pytest.mark.parametrize("path", _production_files(), ids=lambda p: p.name)
def test_production_files_parse(path):
    """扫描面文件全部可 AST 解析(防守卫静默漏扫新文件编码/语法面)。"""
    ast.parse(path.read_text(encoding="utf-8"))
