"""卡 6 的布局边界:router 文件怎么写、main.py 怎么挂;设计见文档仓 design-card6-routers.md §5.2。

五个用例分别钉:
1. router 文件顶层不 import main(循环 import 防线);
2. 函数体内的 import main 一律不许(#2111 起白名单清空,sources.py
   改经 _batch_pool.set_active_layout);
3. 每个 router 都是无参构造(不传 prefix=/dependencies=,第一轮规矩);
4. main.py 只从各桶模块 import router 这一个名字(不为测试转发桶内名字);
5. 每个 router 的路由在平面视图里是一段连续区间,router 之间按固定次序。
另加一条:ipdb/** 任何层级、任何形式都不许 import main(库层不许
依赖应用层;唯一历史违例 incident_replay.py 已随 #2111 收口)。
"""
import ast
import importlib
from pathlib import Path

import main
from fastapi.routing import iter_route_contexts

BACKEND = Path(main.__file__).resolve().parent
ROUTERS_DIR = BACKEND / "routers"
BUCKET_ORDER = ["stream", "query", "sources", "eval", "service", "admin", "ops"]

# 设计 §5.2:函数体里读启动期状态只许这一处(U3 落地 sources 桶时生效)。
MAIN_IMPORT_WHITELIST: set = set()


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
    ast.ImportFrom:node.module == module;或 node.level 非零(`from . import main`,
    此时 node.module 为 None)且导入名里有 module。
    """
    if isinstance(stmt, ast.Import):
        return any(a.name == module or a.name.startswith(module + ".")
                   for a in stmt.names)
    if isinstance(stmt, ast.ImportFrom):
        return stmt.module == module or (
            stmt.level and any(a.name == module for a in stmt.names))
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


def test_routers_are_built_without_arguments():
    for path in _bucket_files():
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        calls = [n for n in ast.walk(tree)
                 if isinstance(n, ast.Call)
                 and isinstance(n.func, ast.Name) and n.func.id == "APIRouter"]
        assert calls, f"{path.name} 没有 APIRouter() 调用"
        for call in calls:
            assert not call.args, f"{path.name} APIRouter 带位置参数"
            assert not call.keywords, f"{path.name} APIRouter 带关键字参数"


def test_main_imports_only_router_objects_from_bucket_modules():
    src = (BACKEND / "main.py").read_text(encoding="utf-8")
    tree = ast.parse(src, filename="main.py")
    for module, names in _iter_main_imports_from_routers(tree):
        assert names == ["router"], f"main.py 从 {module} import 了 {names}"


def test_each_router_is_one_contiguous_block_in_route_order():
    flat = [c.path for c in iter_route_contexts(main.app.routes)
            if getattr(c, "path", "") and c.path.startswith("/api/")]
    flat_set = set(flat)
    blocks = []
    for bucket in BUCKET_ORDER:
        mod = importlib.import_module(f"routers.{bucket}")
        idxs = [i for i, p in enumerate(flat) if p in
                {r.path for r in mod.router.routes}]
        if not idxs:
            continue
        assert idxs == list(range(min(idxs), max(idxs) + 1)), \
            f"routers/{bucket}.py 的路由在平面视图里不连续"
        blocks.append((bucket, min(idxs)))
    # 有路由的 router 之间按固定次序出现
    seen_order = [b for b, _ in sorted(blocks, key=lambda x: x[1])]
    assert seen_order == [b for b in BUCKET_ORDER if b in seen_order], seen_order
    assert flat_set  # 平面视图非空,守卫有牙
