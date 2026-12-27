"""#555 守卫:注册表状态只许走正门,生产代码绕过入口直写私有全局 = 红。

2026-11-25 架构评审 round4 q4 审计:master 上 `_registry._sources` 等四处
私有全局被 monkeypatch 直写 122 处(测试侧)+ 生产代码 9 文件借道私名读。
#555 9a 在 _registry 开了公开读/写门(sources()/disabled_names()/
strategies()/install_sources()/set_disabled()/set_private_names()/
swap_strategies()),写语义与旧直写逐点一致(含缓存失效),生产借道清零。
本文件把「不许再借道」钉成 CI 门。扫描面 = backend/main.py、backend/startup.py、
backend/ipdb/**(不含 _registry.py 本体)、backend/scripts/、仓根 scripts/
(#555 返工:前两版漏了两个 scripts/ 面,子进程脚本进程内测试看不见,
CI core 逐文件跑才红)。出现对被监护名的赋值/rebinding/setattr/getattr、
别名导入注册表私名、del 与原地改方法即红。

#556 9b 口径:运行时状态已搬进 Registry 实例,模块上不再存在
_sources/_disabled/_PRIVATE/_strategies/_loaded_cache/_enabled_cache/
_org_hooks_cache/_asset_hooks_cache 这些名字——升级为「读即红」
(进 RETIRED:生产代码读到即报,不等运行时 AttributeError);新增监护
缺省实例把手 default(生产代码换 default 即红;测试侧用
monkeypatch.setattr 换不在本扫描面)。

被监护名 = 四个状态全局(_sources/_disabled/_PRIVATE/_strategies)+
六个函数名(读门 sources/disabled_names/strategies 与函数 enabled_sources/
db_loaded/find_source/source_info/valve;后五者 #555 已去私名前缀,生产
rebinding = 绕过门)。旧私名 _enabled_sources 等一并列入:重新引入即红。
`self._xxx`/`cls._xxx` 实例属性不在此列(别处类同名属性是合法命名)。
测试侧 patch 一律走 conftest 的 registry_snapshot_restore 夹具 + 公开门,
不在本扫描面(tests/ 目录不扫)。
"""
import ast
import re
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
    # #556 9b:缺省实例把手——生产代码赋值/setattr 换 default 即红
    # (换实例是测试和装配的事;读 reg.default.X 不在本条范围,读门合法)
    "default",
})
# 指向注册表模块的常见根名;根不在此列(如 self/cls/局部对象)不算
REGISTRY_ROOTS = frozenset({"reg", "_registry", "registry", "_ipdb_registry",
                            "reg_mod"})
# 对四个状态全局的原地改方法名(del / append 等整表替换之外的改写)
MUTATORS = frozenset({"append", "extend", "insert", "remove", "pop",
                      "clear", "update", "setdefault"})
# 已改名、没留别名的旧私名 + 实例私有名:读或写都算借道(#556 返工:
# 写分支同样查本表——此前只有读分支查,RETIRED 成员写不红,注释却已
# 声称「读或写都算借道」)。#556 9b 起四个状态全局与四只缓存在此列:
# 搬家后模块上这些名字已不存在,生产代码读到即红(报「走公开门」,
# 比运行时 AttributeError 早一步给出文件:行号)。返工 S2 收编 Registry
# 实例的私有状态名(_version/_state_path/_enqueue/_ctx_slots/_state_lock/
# _update_locks/_update_locks_guard):reg._version = 0 这类直改从生产面
# 摸得到,读/写都拦;四只缓存已在表里,不重复登记。
RETIRED = frozenset({"_enabled_sources", "_db_loaded", "_find_source",
                     "_source_info", "_valve",
                     "_sources", "_disabled", "_PRIVATE", "_strategies",
                     "_loaded_cache", "_enabled_cache",
                     "_org_hooks_cache", "_asset_hooks_cache",
                     "_version", "_state_path", "_enqueue", "_ctx_slots",
                     "_state_lock", "_update_locks", "_update_locks_guard"})
# 裸名重绑定只盯状态全局:别的模块里局部变量恰好叫 sources 是合法命名
WATCHED_STATE = frozenset({"_sources", "_disabled", "_PRIVATE", "_strategies"})

# #556 第二轮返工(2026-11-29,判例 = PR #613 CI ops_unit 红):ops/agent-v2
# 的 bench 脚本把 Python 嵌在 JS 字符串里跑子进程(score.mjs DUMP_URLS_SCRIPT /
# gen-universe.mjs DUMP_META_SCRIPT 读 _registry._sources),上面的 AST 面
# 只扫 .py,看不见它——运行时 AttributeError 到 CI 的 ops_unit 档才炸。
# 补文本字面量面:ops/**/*.mjs|js|sh + deploy/**(排除 node_modules),按
# 同一份 RETIRED 名单做字面量匹配(_registry\.<私名> / reg\._<私名> /
# from ipdb._registry import <私名>)。豁免口径与 .py 面一致:无豁免槽,
# 命中即红(要豁免先改回公开门,判例进本文件 docstring)。
EMBEDDED_PATTERNS = (
    re.compile(rf"\b(?:_registry|reg)\.({ '|'.join(sorted(RETIRED, key=len, reverse=True)) })\b"),
    re.compile(rf"from\s+ipdb\._registry\s+import\s+.*\b({ '|'.join(sorted(RETIRED)) })\b"),
)


def _embedded_script_files():
    """嵌字面量扫描面:ops/ 下三类脚本 + deploy/ 全文件(排除 node_modules)。"""
    root = BACKEND.parent
    files: list[Path] = []
    for d, patterns in ((root / "ops", ("*.mjs", "*.js", "*.sh")),
                        (root / "deploy", ("*",))):
        if not d.exists():
            continue
        for pattern in patterns:
            files += sorted(p for p in d.rglob(pattern)
                            if p.is_file() and "node_modules" not in p.parts)
    return files


def _production_files():
    files = [BACKEND / "main.py", BACKEND / "startup.py"]
    files += sorted((BACKEND / "routers").glob("*.py"))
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


def _registry_roots(tree):
    """REGISTRY_ROOTS + 本文件内跟踪到的注册表别名(#555 评审 S4):
    import ipdb._registry as R / from ipdb import _registry as R 之后,
    R._sources 和 reg._sources 是同一条借道,别名根名一并按注册表根对待。
    文件级近似:不追踪函数作用域重绑定(生产代码不会给模块别名重新赋值)。"""
    roots = set(REGISTRY_ROOTS)
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                if a.name == "ipdb._registry" and a.asname:
                    roots.add(a.asname)
        elif isinstance(node, ast.ImportFrom) and node.module == "ipdb":
            for a in node.names:
                if a.name == "_registry" and a.asname:
                    roots.add(a.asname)
        elif isinstance(node, ast.ImportFrom) and node.module == "ipdb._registry":
            # #556 9b:from ipdb._registry import default as X 之后,X 和 reg
            # 是同一把把手,X._disabled 同样算借道,别名根名一并登记。
            # 返工 S1:不带 asname 的「from ipdb._registry import default」
            # 同样登记根名 default——随后 default._sources = [] 是同一条
            # 借道(此前只在 asname 存在时登记,漏这条形状)。
            for a in node.names:
                if a.name == "default":
                    roots.add(a.asname or a.name)
    return frozenset(roots)


def _bypass_offenders(tree):
    roots = _registry_roots(tree)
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
                and _root_name(node.value) in roots):
            out.append((node.lineno, f"读已改名的私名 {node.attr}(走公开门)"))
        # getattr 对称口径(#555 评审 S4):读状态全局/已改名私名同算借道;
        # getattr(reg, "sources") 取的是公开门本体,不算(与 setattr 不同,
        # getattr 读公开函数名不是 rebinding)
        if (isinstance(node, ast.Call)
                and isinstance(node.func, ast.Name)
                and node.func.id == "getattr"
                and isinstance(node.args[1], ast.Constant)
                and node.args[1].value in (WATCHED_STATE | RETIRED)
                and _root_name(node.args[0]) in roots):
            out.append((node.lineno,
                        f"getattr 读注册表私名 {node.args[1].value}(走公开门)"))
        for t in targets:
            if isinstance(t, ast.Name) and t.id in WATCHED_STATE:
                out.append((node.lineno, f"重绑定全局名 {t.id}"))
            elif (isinstance(t, ast.Attribute)
                    and t.attr in (WATCHED | RETIRED)  # 返工:RETIRED 也拦写
                    and _root_name(t.value) in roots):
                out.append((node.lineno,
                            f"直写注册表全局 {t.attr}(走 _registry 正门)"))
        # del reg._sources(#555 评审 S4):整表替换之外的改写同样绕门
        if isinstance(node, ast.Delete):
            for t in node.targets:
                if (isinstance(t, ast.Attribute) and t.attr in WATCHED_STATE
                        and _root_name(t.value) in roots):
                    out.append((node.lineno,
                                f"del 注册表状态 {t.attr}(走 _registry 正门)"))
        # reg._sources.append(x) 等原地改(#555 评审 S4)
        if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                and node.func.attr in MUTATORS
                and isinstance(node.func.value, ast.Attribute)
                and node.func.value.attr in WATCHED_STATE
                and _root_name(node.func.value) in roots):
            out.append((node.lineno,
                        f"原地改注册表状态 .{node.func.attr}(走 _registry 正门)"))
        # 别名导入注册表私名(#555 评审 S4):from ipdb._registry import
        # _sources 拿到的是同一个状态对象,读它即借道;公开名(如 sources
        # 本体)不在此列
        if isinstance(node, ast.ImportFrom) and node.module == "ipdb._registry":
            for a in node.names:
                if a.name in (WATCHED_STATE | RETIRED):
                    out.append((node.lineno,
                                f"import 注册表私名 {a.name}(走公开门)"))
        if (isinstance(node, ast.Call)
                and ((isinstance(node.func, ast.Name)
                      and node.func.id == "setattr")
                     or (isinstance(node.func, ast.Attribute)
                         and node.func.attr == "setattr"))):
            for arg in node.args[1:2]:
                if (isinstance(arg, ast.Constant) and arg.value in WATCHED
                        and node.args
                        and _root_name(node.args[0]) in roots):
                    out.append((node.lineno,
                                f"setattr 直写 {arg.value}(走公开门)"))
    return out


def test_no_registry_global_bypass_writes_outside_registry_module():
    """生产代码(main.py + ipdb/** + 两个 scripts/,不含 _registry.py)
    对被监护名零写入零借道读。

    变异判据:往任意生产文件加一行 ``reg._sources = []`` / ``setattr(
    reg, "_disabled", frozenset())`` 本条必须红(#555 验收用)。
    """
    offenders = []
    for path in _production_files():
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for line, why in _bypass_offenders(tree):
            # 统一以仓根为基准(#555 评审 S3):仓根 scripts/ 不在 backend/
            # 下,relative_to(BACKEND) 对它会抛 ValueError,报错变成
            # traceback 而不是「哪个文件哪一行借道」
            offenders.append(f"{path.relative_to(BACKEND.parent)}:{line} {why}")
    assert not offenders, (
        "注册表状态绕过正门直写(#555;q4 审计口径): \n  "
        + "\n  ".join(offenders))


def test_no_retired_names_in_embedded_scripts():
    """嵌字符串里的 Python(ops 脚本/deploy)不得出现注册表私名字面量。

    判例:PR #613 头 eb01e47e/2be25d84 的 ops_unit 档红——
    add-round.test.mjs:689 撞卡复算起子进程跑 DUMP_META_SCRIPT,里面
    `for s in _registry._sources:` 报 AttributeError(#556 已把该名搬进
    Registry 实例),进程内 AST 守卫全绿,CI 跑到 ops 才红。"""
    offenders = []
    for path in _embedded_script_files():
        for lineno, line in enumerate(
                path.read_text(encoding="utf-8").splitlines(), 1):
            for pat in EMBEDDED_PATTERNS:
                m = pat.search(line)
                if m:
                    offenders.append(
                        f"{path.relative_to(BACKEND.parent)}:{lineno} "
                        f"{m.group(0)}(走公开门)")
                    break  # 同一行一条足够定位,不重复计(宁少算)
    assert not offenders, (
        "嵌脚本私名借道(#556 返工 2;子进程 AttributeError 早一步报):\n  "
        + "\n  ".join(offenders))


def test_embedded_scanner_catches_string_samples():
    """守卫自检:字符串样本必须命中(含必红样本 _registry._sources),
    合法形态(公开门)不得误报。"""
    for sample in (
        "for s in _registry._sources:\n    pass\n",   # 必红样本(#613 判例原形)
        "x = reg._disabled\n",
        "from ipdb._registry import _sources\n",
    ):
        assert any(p.search(sample) for p in EMBEDDED_PATTERNS), \
            f"嵌面守卫漏报: {sample!r}"
    for sample in (
        "for s in _registry.sources():\n    pass\n",  # 公开门
        "from ipdb import _registry\n",               # 导入模块本体合法
        "reg.lookup('1.2.3.4')\n",
    ):
        assert not any(p.search(sample) for p in EMBEDDED_PATTERNS), \
            f"嵌面守卫误报: {sample!r}"


def test_offender_message_works_for_repo_root_scripts_paths():
    """评审 S3 自检:仓根 scripts/ 下的命中,报错必须是
    「相对路径:行号 + 原因」三段,不得抛 ValueError。"""
    # #556 9b:reg._sources 同时命中「直写 WATCHED」与「读 RETIRED」两条,
    # 取首条做三段报错格式检查
    (line, why), = _bypass_offenders(ast.parse("reg._sources = []\n"))[:1]
    path = BACKEND.parent / "scripts" / "fusion_replay_gate.py"
    msg = f"{path.relative_to(BACKEND.parent)}:{line} {why}"
    assert msg.startswith("scripts/")          # 仓根相对路径
    assert ":1 " in msg                        # 行号段
    assert "走 _registry 正门" in msg          # 原因段


def test_watchlist_catches_synthetic_bypass():
    """守卫自检:合成 AST 样本必须命中,防扫描器静默失效。"""
    samples = [
        "reg._sources = []\n",
        "_registry._disabled = frozenset()\n",
        "x = _registry._PRIVATE\n_PRIVATE = ()\n",
        "for s in reg._enabled_sources():\n    pass\n",
        "monkeypatch.setattr(reg, '_strategies', {})\n",
        "setattr(_registry, 'enabled_sources', lambda: [])\n",
        # --- #555 返工新增四类(评审 S4),每类各有必红样本 ---
        "getattr(reg, '_sources')\n",                            # getattr 读
        "import ipdb._registry as R\nR._sources = []\n",         # 别名根直写
        "from ipdb._registry import _sources\n",                 # ImportFrom 私名
        "from ipdb import _registry as R\nR._disabled = frozenset()\n",
        "del reg._sources\n",                                    # del
        "reg._sources.append(x)\n",                              # 原地改
        "reg._strategies.update({'city': s})\n",                 # 原地改(dict.update 形状)
        # --- #556 9b 新增三类 ---
        "reg.default = Registry()\n",                            # 生产侧换缺省实例(WATCHED default)
        "from ipdb._registry import default as D\n"
        "D._disabled = frozenset()\n",                           # default 别名根直写
        "y = reg._sources\n",                                    # 读已消失的状态私名(RETIRED 读即红)
        # --- #556 返工新增(S1/S2),每类各有必红样本 ---
        "from ipdb._registry import default\n"
        "default._sources = []\n",                               # S1:裸导入 default 后直写(根名登记不依赖 asname)
        "reg._version = 0\n",                                    # S2:实例私有名直写(RETIRED 写即红)
        "z = _registry.default._state_lock\n",                   # S2:实例私有名读(RETIRED 读即红)
    ]
    for src in samples:
        assert _bypass_offenders(ast.parse(src)), f"守卫漏报: {src!r}"
    # 合法形态不得误报:self 属性、普通读、别的类同名方法
    legal = [
        "self._sources = []\n",
        "setattr(self, '_sources', [])\n",   # setattr 分支加根名判断后与赋值口径一致
        "getattr(reg, 'sources')\n",          # getattr 取公开门本体合法
        "y = reg.sources()\n",
        "obj._disabled = True\n",      # 根不是注册表模块名
        "reg.lookup('1.2.3.4')\n",
        "from ipdb._registry import sources\n",   # 导入公开名合法
        "import ipdb._registry as R\ny = R.sources()\n",
        # --- #556 9b 合法形态 ---
        "reg.default.lookup('1.1.1.1')\n",        # 经把手走公开门(读 default 合法)
        "from ipdb._registry import default\n",   # 直接导入缺省实例合法
    ]
    for src in legal:
        assert not _bypass_offenders(ast.parse(src)), f"守卫误报: {src!r}"


@pytest.mark.parametrize("path", _production_files(), ids=lambda p: p.name)
def test_production_files_parse(path):
    """扫描面文件全部可 AST 解析(防守卫静默漏扫新文件编码/语法面)。"""
    ast.parse(path.read_text(encoding="utf-8"))
