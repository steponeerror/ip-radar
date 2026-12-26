"""卡 6 的布局边界:router 文件怎么写、main.py 怎么挂;设计见文档仓 design-card6-routers.md §5.2。

五个用例分别钉:
1. router 文件顶层不 import main(循环 import 防线);
2. 函数体内的 import main 只许出现在设计写明白名单的那一处;
3. 每个 router 都是无参构造(不传 prefix=/dependencies=,第一轮规矩);
4. main.py 只从各桶模块 import router 这一个名字(不为测试转发桶内名字);
5. 每个 router 的路由在平面视图里是一段连续区间,router 之间按固定次序。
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
MAIN_IMPORT_WHITELIST = {("sources.py", "_rescan_and_recycle_locked")}


def _router_files():
    return sorted(ROUTERS_DIR.glob("*.py"))


def _bucket_files():
    return [ROUTERS_DIR / f"{b}.py" for b in BUCKET_ORDER]


def _iter_main_imports_from_routers(tree):
    """吐 (模块名, [导入名]) 二元组:main.py 里 from routers.<桶> import … 的语句。"""
    buckets = {f"routers.{b}" for b in BUCKET_ORDER}
    for node in tree.body:
        if isinstance(node, ast.ImportFrom) and node.module in buckets:
            yield node.module, [a.name for a in node.names]


def test_router_modules_do_not_import_main_at_top_level():
    for path in _router_files():
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in tree.body:
            bad = (isinstance(node, ast.Import)
                   and any(a.name == "main" for a in node.names)) or \
                  (isinstance(node, ast.ImportFrom) and node.module == "main")
            assert not bad, f"{path.name} 顶层 import main"


def test_function_level_main_import_is_whitelisted():
    offenders = []
    for path in _router_files():
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            for sub in ast.walk(node):
                if isinstance(sub, ast.Import) and any(
                        a.name == "main" for a in sub.names):
                    offenders.append((path.name, node.name))
                elif isinstance(sub, ast.ImportFrom) and sub.module == "main":
                    offenders.append((path.name, node.name))
    assert set(offenders) <= MAIN_IMPORT_WHITELIST, offenders
    # 白名单里的 U3 落点可以暂时还不存在(U0 时 sources 桶还没搬家),
    # 但只要出现就必须在白名单里。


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
