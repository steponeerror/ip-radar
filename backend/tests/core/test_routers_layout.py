"""卡 6 的布局边界:router 文件怎么写、main.py 怎么挂;设计见文档仓 design-card6-routers.md §5.2。

八个用例分别钉:
1. router 文件顶层不 import main(循环 import 防线);
2. 函数体内的 import main 一律不许(#2111 起白名单清空,sources.py
   改经 _batch_pool.set_active_layout);
3. router 对象只许两种构造:无参,或只带 dependencies=[*_ADMIN_DEPS](管理员门提到
   router 级的四个桶里有且只有一个带门的 router,同文件别的 router 必须无参);
4. main.py 只从各桶模块 import router 对象(不为测试转发桶内名字);
5. 每个 router 对象的路由在平面视图里是一段连续区间;同文件的多个 router 对象
   按定义顺序首尾相接;router 之间按固定次序。
6. ipdb/** 任何层级、任何形式都不许 import main(库层不许
依赖应用层;唯一历史违例 incident_replay.py 已随 #2111 收口);
7. startup.py(卡 6 R3 起启动接线住这里)任何层级、任何形式都不许 import main;
8. main.py 只许从 startup 拿 lifespan 和 auto_refresh_status 两个名字。
"""
import ast
import importlib
from pathlib import Path

import main
from fastapi import APIRouter
from fastapi.routing import iter_route_contexts

BACKEND = Path(main.__file__).resolve().parent
ROUTERS_DIR = BACKEND / "routers"
BUCKET_ORDER = ["stream", "query", "sources", "eval", "service", "admin", "ops", "export"]

# 设计 §5.2:函数体内不许 import main(#2111 起白名单清空)。
MAIN_IMPORT_WHITELIST: set = set()
# 卡 6 R2:管理员门(require_admin_configured + current_superuser)挂在 router 构造上
# 的四个桶。读 main.py 的 include 行时要知道:挂这四个 router 就等于带上管理员门。
GATED_BUCKETS = {"sources", "eval", "admin", "ops", "export"}
# main.py 可以从桶模块 import 的 router 对象(卡 6 R2:ops 桶多一个不带门的
# lark_callback_router,飞书回调挂在它上面)。
ALLOWED_ROUTER_OBJECTS = {"router", "lark_callback_router"}


def _api_router_calls(tree):
    return [n for n in ast.walk(tree)
            if isinstance(n, ast.Call)
            and isinstance(n.func, ast.Name) and n.func.id == "APIRouter"]


def _is_admin_gate(keyword):
    """关键字参数是不是 dependencies=[*_ADMIN_DEPS]。"""
    if keyword.arg != "dependencies" or not isinstance(keyword.value, ast.List):
        return False
    elts = keyword.value.elts
    return (len(elts) == 1 and isinstance(elts[0], ast.Starred)
            and isinstance(elts[0].value, ast.Name)
            and elts[0].value.id == "_ADMIN_DEPS")


def _module_routers(mod):
    """模块里的 router 对象,按定义顺序(vars 保持模块体的执行顺序)。"""
    return [(name, value) for name, value in vars(mod).items()
            if isinstance(value, APIRouter)]


def _router_files():
    return sorted(ROUTERS_DIR.glob("*.py"))


def _ipdb_files():
    return sorted((BACKEND / "ipdb").rglob("*.py"))


def test_ipdb_modules_never_import_main_any_level():
    """库层(ipdb/**)任何层级、任何形式都不许 import 应用层 main。"""
    offenders = []
    for path in _ipdb_files():
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if _stmt_targets(node, "main"):
                offenders.append(path.relative_to(BACKEND).as_posix())
    assert not offenders, offenders


def _bucket_files():
    return [ROUTERS_DIR / f"{b}.py" for b in BUCKET_ORDER]


def _stmt_targets(stmt, module):
    """判定一条 import 语句是否指向 module(「module」「module.xxx」或相对导入到 module)。

    ast.Import:alias 名等于 module 或以「module.」开头(覆盖 `import main.app`)。
    ast.ImportFrom:node.module 等于 module 或以「module.」开头;
    或 node.level 非零(`from . import main`,
    此时 node.module 为 None)且导入名里有 module。
    """
    if isinstance(stmt, ast.Import):
        return any(a.name == module or a.name.startswith(module + ".")
                   for a in stmt.names)
    if isinstance(stmt, ast.ImportFrom):
        # module 或 module.xxx:`from routers.<桶> import …` 的 node.module 是
        # 「routers.<桶>」,只比等号会让这类语句整条漏掉(2026-12-27 探针实测)。
        return (stmt.module == module
                or (stmt.module or "").startswith(module + ".")
                or (stmt.level and any(a.name == module for a in stmt.names)))
    return False


def _iter_main_imports_from_routers(tree):
    """吐 (模块名, [导入名]) 二元组:main.py 里指向 routers 或 routers.<桶> 的 import 语句。

    除 routers.deps(main 只许经它拿共享依赖)外,一切指向 routers 的语句都必须是
    「from routers.<桶> import router」这种形式——`import routers.<桶>`、
    `from routers import <桶>` 之类都能让 main 摸到桶内名字,一律判违规。
    """
    buckets = {f"routers.{b}" for b in BUCKET_ORDER}
    for node in tree.body:
        if not _stmt_targets(node, "routers"):
            continue
        if isinstance(node, ast.ImportFrom) and node.module == "routers.deps":
            continue
        assert isinstance(node, ast.ImportFrom) and node.module in buckets, \
            f"main.py 里指向 routers 的语句不合形式:{ast.dump(node)[:80]}"
        yield node.module, [a.name for a in node.names]


def test_router_modules_do_not_import_main_at_top_level():
    for path in _router_files():
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in tree.body:
            assert not _stmt_targets(node, "main"), \
                f"{path.name} 顶层 import main"


def test_function_level_main_import_is_whitelisted():
    offenders = []
    for path in _router_files():
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            for sub in ast.walk(node):
                if _stmt_targets(sub, "main"):
                    offenders.append((path.name, node.name))
    assert set(offenders) <= MAIN_IMPORT_WHITELIST, offenders


def test_routers_are_built_with_only_the_admin_gate():
    for path in _bucket_files():
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        calls = _api_router_calls(tree)
        assert calls, f"{path.name} 没有 APIRouter() 调用"
        gated = 0
        for call in calls:
            assert not call.args, f"{path.name} APIRouter 带位置参数"
            if call.keywords:
                assert len(call.keywords) == 1 and _is_admin_gate(call.keywords[0]), \
                    f"{path.name} APIRouter 带了别的关键字参数:{ast.dump(call)[:80]}"
                gated += 1
        if path.stem in GATED_BUCKETS:
            assert gated == 1, \
                f"{path.stem}.py 应有且只有一个带管理员门的 router,实有 {gated}"
        else:
            assert gated == 0, f"{path.stem}.py 不该带管理员门,实有 {gated}"


def test_main_imports_only_router_objects_from_bucket_modules():
    src = (BACKEND / "main.py").read_text(encoding="utf-8")
    tree = ast.parse(src, filename="main.py")
    # 同一个桶可以拆成几条语句 import(main.py 现在是一桶一行),按模块合并后再判。
    imported = {}
    for module, names in _iter_main_imports_from_routers(tree):
        imported.setdefault(module, []).extend(names)
    assert imported, "main.py 没有任何指向 routers 的 import 语句,守卫没东西可查"
    for module, names in imported.items():
        assert "router" in names, f"main.py 没从 {module} import router"
        assert set(names) <= ALLOWED_ROUTER_OBJECTS, \
            f"main.py 从 {module} import 了 {names}"


def test_each_router_is_one_contiguous_block_in_route_order():
    flat = [c.path for c in iter_route_contexts(main.app.routes)
            if getattr(c, "path", "") and c.path.startswith("/api/")]
    blocks = []
    for bucket in BUCKET_ORDER:
        mod = importlib.import_module(f"routers.{bucket}")
        first = last = None
        for name, router in _module_routers(mod):
            idxs = [i for i, p in enumerate(flat) if p in
                    {r.path for r in router.routes}]
            if not idxs:
                continue
            assert idxs == list(range(min(idxs), max(idxs) + 1)), \
                f"routers/{bucket}.py 的 {name} 路由在平面视图里不连续"
            if last is not None:
                assert min(idxs) == last + 1, \
                    f"routers/{bucket}.py 的 {name} 没有紧跟同一个文件的上一个 router"
            first = min(idxs) if first is None else first
            last = max(idxs)
        if first is not None:
            blocks.append((bucket, first))
    # 有路由的 router 之间按固定次序出现
    seen_order = [b for b, _ in sorted(blocks, key=lambda x: x[1])]
    assert seen_order == [b for b in BUCKET_ORDER if b in seen_order], seen_order
    assert flat  # 平面视图非空,守卫有牙


def test_startup_module_never_imports_main_any_level():
    """卡 6 R3:startup.py 是 main.py 的下游(启动接线住在那里,main.py 从它
    import lifespan)。它任何层级、任何形式都不许 import main,否则
    main → startup → main 成环,import 期拿到半初始化的 main。和上一条
    (ipdb/** 不 import main)是同一个防线,查的面是新文件。"""
    path = BACKEND / "startup.py"
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    offenders = [(n.lineno, ast.unparse(n)) for n in ast.walk(tree)
                 if _stmt_targets(n, "main")]
    assert not offenders, f"startup.py 不许 import main:{offenders}"


def test_main_imports_only_lifespan_and_status_from_startup():
    """卡 6 R3:main.py 只许从 startup 拿两个名字——lifespan(FastAPI 构造用)
    和 auto_refresh_status(db_status 路由用)。多拿一个就是在替测试转发
    startup 的私有名字(同「main.py 只从各桶模块 import router 对象」那条)。"""
    path = BACKEND / "main.py"
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    got = set()
    for n in ast.walk(tree):
        if isinstance(n, ast.ImportFrom) and n.module == "startup":
            got |= {a.name for a in n.names}
        elif isinstance(n, ast.Import):
            got |= {a.name for a in n.names if a.name == "startup"}
    assert got == {"lifespan", "auto_refresh_status"}, got
