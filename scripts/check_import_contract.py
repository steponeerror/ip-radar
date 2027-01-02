#!/usr/bin/env python3
"""check_import_contract.py — import 合同棘轮(issue #2385)。

背景(docs/reports/2027-01-02-restructure/rulings-2027-01-03-slim-round1.md Q3/Q4):
22 个待搬模块(backend/ipdb/_*.py 大九件 + 卫星 13)在瘦身期会被搬进子包,
裁决是「只减不增」——tests 与 scripts 照旧直连私模块(存量不追溯),
但**不许新增**直连。本脚本用 ast 数 tests / scripts 里对这些模块的
私名 import 条数,与基线 scripts/import_contract_baseline.json 比:
条数比基线多 → 红(退出码 1);少于或等于 → 绿。`--update-baseline`
重写基线(搬完一个子包、公开名替换完成后由人手动跑,不许拿它洗红)。

什么算一条「私名 import」(ast 判定,不用正则):
- `import ipdb._registry` / `import ipdb._registry as reg`(模块路径含
  `ipdb._<name>`);
- `from ipdb._registry import Registry`(from 的模块路径含 `ipdb._<name>`);
- `from ipdb import _registry`(从 ipdb 包私名导入,即该模块本体);
- `import backend.ipdb._registry`(带 backend 前缀的等价形式)。
同一条 import 语句只记一条(一行 `from x import a, b` 算一条语句),
同模块被多条语句引用则各记各的。

统计范围(scope,定义在基线 JSON 的 _meta.scopes):
- tests  = backend/tests/**;
- scripts = 仓根 scripts/** + backend/scripts/**。
生产侧(backend/ipdb 内部互引、routers、main)旧归评审纪律管(裁决 Q4),
自第二节(#2388)起同归本门棘轮,旧说法作废。

退出码:0 = 绿;1 = 某个已登记模块条数超基线;2 = 用法错/文件缺失/基线坏。
自检:`--self-test` 在临时目录里造一个微型仓库全流程跑一遍。

第二节(#2388,task-gate-section2):生产侧按包记账,三个数全部只减不增——
- 生产语句(§2.2):生产范围(backend/ipdb/** 含 22 个顶文件 + backend/*.py
  + backend/routers/**)里第一书口径的私名 import 语句,减去根绑定形态
  (from ipdb import _m / from backend.ipdb import _m,三待裁 ①);
  22 模块本体的语句不算生产语句、只算边(任务书 §2.1 明令剔除,
  review-2399-r1 P1-1);按最终包映射(package_map,三待裁 ③)记进
  目标包桶,同一语句命中同包多个成员名只记一次(防
  from ipdb._strkeys import _strkeys_negidx 式双计,波次实测);
  旧名语句经映射落进目标包桶,搬家前后同一个桶。
- 包间边(§2.3):语句源属于某包、目标解析后属于另一包,相对导入解析到底;
  同包互引不算。源按文件认:文件名是 22 模块之一的按 package_map 归包;
  大文件搬家后原样变 <包>/__init__.py(stem 不再是模块名),包内成员
  一律按父目录归包(review-2399-r1 P1-2,判定见 _source_bucket)。
- 伸包(§2.4):生产代码 import 某包的成员模块(跨过包根),相对导入
  解析到底(L1、L2 及更深都查;review-2399-r1 P1-3:深度文件的
  from .._otherpkg._m 是跨包,按 level 切会漏);存量三个子包
  (_eval / _hashretention / _sources,三待裁 ②)的旧账逐条登记进基线
  「存量」节(伸包登记的唯一落点,review-2399-r1 P2-4),未登记出现即红。
"""

from __future__ import annotations

import argparse
import ast
import json
import sys
import tempfile
import warnings
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
BASELINE_PATH = REPO / "scripts" / "import_contract_baseline.json"

# 统计范围;--update-baseline 时原样写进基线 JSON 的 _meta.scopes。
SCOPE_DIRS = {
    "tests": ["backend/tests"],
    "scripts": ["scripts", "backend/scripts"],
}


def _iter_py_files(repo: Path, scope: str) -> list[Path]:
    roots = [repo / d for d in SCOPE_DIRS[scope]]
    files: list[Path] = []
    for root in roots:
        if not root.is_dir():
            continue
        files.extend(sorted(p for p in root.rglob("*.py") if "__pycache__" not in p.parts))
    return files


def _parse(path: Path) -> ast.Module:
    # 与 check_patch_baseline.py 同一口径:非 UTF-8 / 语法错当场炸,
    # 静默跳过会把少数进红变假绿。
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        return ast.parse(path.read_text(encoding="utf-8"), filename=str(path))


def _module_refs_private(node: ast.stmt, module: str) -> bool:
    """一条 import 语句是否构成对 `ipdb.<module>`(module 形如 `_registry`)
    的私名 import。module 必须以 _ 开头,公开名 import 不计入。"""
    if not module.startswith("_"):
        return False

    def _top_and_module(dotted: str) -> str | None:
        parts = dotted.split(".")
        # 形如 ipdb._x / backend.ipdb._x / ipdb._pkg._x(子包深处的私名路径也算,
        # OCR-2391-3:判定按本注释意图,不要求 module 直接挂在 ipdb 下,
        # 否则模块搬进子包后新路径绕过棘轮、基线重生成后旧门失效)
        if "ipdb" in parts[:-1] and parts[-1] == module:
            return dotted
        return None

    if isinstance(node, ast.Import):
        for alias in node.names:
            if _top_and_module(alias.name):
                return True
        # from ipdb import _registry 走 ImportFrom,这里只管 import x.y
        return False
    if isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
        parts = node.module.split(".")
        # from ipdb._registry import Registry;from ipdb._pkg._registry import X
        # (子包深处同口径,OCR-2391-3)
        if parts[-1] == module and "ipdb" in parts[:-1]:
            return True
        # from ipdb.<任意子包> import _registry(裸名形态;P1-1:只认
        # ipdb / backend.ipdb 两种 module 时,模块搬进子包后的
        # from ipdb._pkg import _registry 会绕过棘轮)
        if "ipdb" in parts:
            return any(alias.name == module for alias in node.names)
    return False


def count_all(repo: Path, modules: list[str]) -> dict[str, dict[str, int]]:
    """一次遍历数全部 modules(每文件每 scope 只 parse 一遍;22 个模块
    分头数会把全仓 parse 22 遍,#2385 首跑实测超时后才改成一趟)。"""
    counts = {m: dict.fromkeys(SCOPE_DIRS, 0) for m in modules}
    for scope in SCOPE_DIRS:
        for path in _iter_py_files(repo, scope):
            tree = _parse(path)
            for node in ast.walk(tree):
                if not isinstance(node, (ast.Import, ast.ImportFrom)):
                    continue
                for m in modules:
                    if _module_refs_private(node, m):
                        counts[m][scope] += 1
    return counts


def load_baseline(path: Path) -> dict:
    if not path.is_file():
        # 退 2 = 用法错/文件缺失(docstring 约定;SystemExit(字符串) 退 1 会与
        # 棘轮真红混在一起,OCR-2391-4)
        print(f"基线缺失:{path}(先跑 --update-baseline 生成)", file=sys.stderr)
        raise SystemExit(2)
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as e:
        # 坏 JSON 同退 2(OCR-2391-2):裸 json.loads 抛 JSONDecodeError 退 1,
        # 和棘轮真红同码,收不进口径
        print(f"基线坏 JSON:{path}({e})", file=sys.stderr)
        raise SystemExit(2)
    missing = [k for k in ("counts", "package_map", "production", "edges", "存量") if k not in data]
    if missing:
        # 第二节键缺失同退 2:老格式基线不收(口径收紧,不许部分节比对)
        print(f"基线格式不对:{path}(缺键: {', '.join(missing)};"
              f"第二节基线随 #2388 引入,重跑 --update-baseline 生成)", file=sys.stderr)
        raise SystemExit(2)
    # package_map 值域校验(P2-1 / OCR-2399-1):键必须是 counts 键、
    # production 桶名必须与 package_map 推导的最终包一致——错了 scan/compare
    # 会裸 KeyError 退 1,与棘轮真红同码;退 2 带明白话
    counts_keys = set(data["counts"])
    stray = sorted(set(data["package_map"]) - counts_keys)
    if stray:
        print(f"基线 package_map 有 counts 里没有的键: {', '.join(stray)}"
              f"(人工核过再改,重跑 --update-baseline 生成)", file=sys.stderr)
        raise SystemExit(2)
    buckets = {data["package_map"].get(m, m) for m in counts_keys}
    if set(data["production"]) != buckets:
        print(f"基线 production 桶名({', '.join(sorted(data['production']))})与 "
              f"package_map 推导的最终包({', '.join(sorted(buckets))})不一致"
              f"(production 按最终包名建桶;重跑 --update-baseline 生成)", file=sys.stderr)
        raise SystemExit(2)
    return data


def compare(baseline: dict, counts: dict[str, dict[str, int]]) -> list[str]:
    """返回红项列表(空 = 绿)。只增不减:条数 > 基线才红。
    counts 由调用方用 count_all 现数(P3-3:绿行报现值,不报基线加总)。"""
    errors: list[str] = []
    for module, base_counts in sorted(baseline["counts"].items()):
        now = counts[module]
        for scope, base_n in base_counts.items():
            if now[scope] > base_n:
                errors.append(
                    f"{module}: {scope} 私名 import {now[scope]} 条 > 基线 {base_n} 条"
                    f"(裁决 Q3 只减不增;确需新增请走公开名,或人工跑 --update-baseline 并写明理由)"
                )
    return errors


def compare_section2(baseline: dict, scan: dict) -> list[str]:
    """第二节红项(空 = 绿)。三个数全部只减不增:超基线才红;
    基线没有的边 / 未登记的伸包条目直接红(没有余地可言)。"""
    errors: list[str] = []
    base_prod = baseline["production"]
    scan_prod = scan["production"]
    for module in sorted(set(base_prod) | {m for m, n in scan_prod.items() if n}):
        if module not in base_prod:
            errors.append(f"{module}: 生产语句 {scan_prod[module]} 条,基线没登记此模块")
            continue
        base_n = base_prod[module].get("stmts", 0)
        now = scan_prod[module]
        if now > base_n:
            errors.append(
                f"{module}: 生产语句 {now} 条 > 基线 {base_n} 条(只减不增;"
                f"根绑定形态不计,task-gate-section2 三待裁 ①)"
            )
    base_edges = baseline["edges"]
    for (src, dst), now in sorted(scan["edges"].items()):
        base_n = base_edges.get(src, {}).get(dst)
        if base_n is None:
            errors.append(f"包间边 {src}→{dst}: 基线没有(只减不增;同包互引不算,三待裁 ③)")
        elif now > base_n:
            errors.append(f"包间边 {src}→{dst}: {now} 条 > 基线 {base_n} 条(只减不增)")
    reach_pairs = {(t, f) for _, t, f in scan["reachins"]}
    registered = _registered_reachins(baseline)
    for target, file in sorted(reach_pairs - registered):
        errors.append(
            f"伸包未登记: {target} <- {file}"
            f"(伸包先经人裁登记进基线;不许拿 --update-baseline 洗红)"
        )
    return errors


def _registered_reachins(baseline: dict) -> set[tuple[str, str]]:
    """基线里已登记的伸包 (target, file) 集合。「存量」节是唯一登记处
    (P2-4:production[*].legacy 第二登记处已删,compare 与 hints 共用)。"""
    return {(row["target"], row["file"])
            for rows in baseline.get("存量", {}).values() for row in rows}


def hints_section2(baseline: dict, scan: dict) -> list[str]:
    """只减之后的下调提示(绿时随行打印;红时也带上,人一并核)。"""
    hints: list[str] = []
    for module, info in sorted(baseline["production"].items()):
        now = scan["production"].get(module, 0)
        if now < info.get("stmts", 0):
            hints.append(f"{module} 生产语句可下调到 {now}")
    for src, targets in sorted(baseline["edges"].items()):
        for dst, base_n in sorted(targets.items()):
            now = scan["edges"].get((src, dst), 0)
            if now < base_n:
                hints.append(f"包间边 {src}→{dst} 可下调到 {now}")
    reach_pairs = {(t, f) for _, t, f in scan["reachins"]}
    for target, file in sorted(_registered_reachins(baseline) - reach_pairs):
        hints.append(f"伸包旧账行可删: {target} <- {file}")
    return hints


def update_baseline(repo: Path, path: Path, note: str, force: bool = False) -> None:
    # 名单与映射一律从现有 JSON 读(P1-4:与检查路径同源，不许退回脚本内置名单;
    # JSON 缺就退 2——首份基线由人备好 counts / package_map 再生成)
    old = load_baseline(path)
    modules = list(old["counts"])
    package_map = dict(old["package_map"])
    counts = count_all(repo, modules)
    scan = scan_section2(repo, modules, package_map)
    # P2-3:红着不许洗——先按现基线比对，有红项拒绝重生成；显式 --force 才放行
    errors = compare(old, counts) + compare_section2(old, scan)
    if errors and not force:
        for e in errors:
            print(f"红: {e}", file=sys.stderr)
        print(f"当前门红({len(errors)} 处)，拒绝重生成基线(不许拿 --update-baseline 洗红);"
              f"确要洗，加 --force 并在 --note 写明理由", file=sys.stderr)
        raise SystemExit(2)
    # production 按最终包名建桶(P1-4:按模块名建会留六个恒 0 旧名桶)
    production = {pkg: {"stmts": n} for pkg, n in sorted(scan["production"].items())}
    # 「存量」节是伸包登记的唯一落点(P2-4)
    stock: dict[str, list[dict[str, str]]] = {}
    for pkg, target, file in scan["reachins"]:
        stock.setdefault(pkg, []).append({"target": target, "file": file})
    data = {
        "_meta": {
            "note": note,
            "scopes": SCOPE_DIRS,
            "rule": "tests/scripts 私名 import 条数只减不增(rulings-2027-01-03 Q3);超出基线即红。"
                    "第二节(#2388 按包记账):生产语句 / 包间边 / 伸包登记全部只减不增,"
                    "根绑定不计生产语句(三待裁 ①),按 package_map 记账、同包互引不算(三待裁 ③)",
        },
        "counts": counts,
        "package_map": package_map,
        "production": production,
        "edges": {},
        "存量": stock,
    }
    for (src, dst), n in scan["edges"].items():
        data["edges"].setdefault(src, {})[dst] = n
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def _source_bucket(path: Path, modules: list[str],
                   package_map: dict[str, str]) -> str | None:
    """语句源文件 → 所属最终包；不属 22 模块(含其包)返回 None。
    P1-1 与 P1-2 共用这一段:源文件名是 22 模块之一的按 package_map 归包;
    大文件搬家后原样变 <包>/__init__.py(stem 不再是模块名)，包内成员
    (父目录名是 package_map 的一个值，即最终包名)一律按父目录归包，
    否则搬家后包间边会整批消失(review-2399-r1 P1-2)。"""
    if path.stem in modules:
        return package_map.get(path.stem, path.stem)
    parent = path.parent.name
    if parent in package_map.values():
        return parent
    return None


def _iter_production_files(repo: Path) -> list[Path]:
    """生产范围(§2.2):backend/ipdb/**(含 22 个顶文件)+ backend/*.py
    + backend/routers/**。tests/scripts 是第一节的对象,这里不含。"""
    files: list[Path] = []
    for sub in ("ipdb", "routers"):
        d = repo / "backend" / sub
        if d.is_dir():
            files.extend(sorted(p for p in d.rglob("*.py") if "__pycache__" not in p.parts))
    files.extend(sorted((repo / "backend").glob("*.py")))
    return files


def _is_root_binding(node: ast.stmt) -> bool:
    """根绑定形态:from ipdb import _m / from backend.ipdb import _m。
    是搬家后的合法入口(三待裁 ①),不计生产语句。顶层 `from . import _m`
    是 level≥1 相对导入,第一节口径本就看不见,无需另判。"""
    return (isinstance(node, ast.ImportFrom) and node.level == 0
            and node.module in ("ipdb", "backend.ipdb"))


def _production_hits(node: ast.stmt, modules: list[str]) -> set[str]:
    """一条 import 语句在生产口径下命中的模块集:第一节的私名判定,
    减去根绑定形态(三待裁 ①)。"""
    if _is_root_binding(node):
        return set()
    return {m for m in modules if _module_refs_private(node, m)}


def _after_ipdb(segs: list[str]) -> list[str] | None:
    """模块路径分段 → ipdb 之后的分段;不含 ipdb(公开名路径)返回 None。"""
    if "ipdb" in segs:
        return segs[segs.index("ipdb") + 1:]
    return None


def _resolve_base_segs(path: Path, node: ast.ImportFrom, ipdb_dir: Path) -> list[str] | None:
    """把 from 语句的模块路径解析成 ipdb 之后的分段列表。
    L0 直接拆 node.module;相对导入按文件位置上溯 level-1 层
    (相对 base 已经是 ipdb 相对坐标,不再过 _after_ipdb)。
    解析不出(不在 ipdb 下 / 上出 ipdb)返回 None——超出合同范围,不记。"""
    if node.level == 0:
        if not node.module:
            return None
        return _after_ipdb(node.module.split("."))
    try:
        rel = path.relative_to(ipdb_dir)
    except ValueError:
        return None
    pkg_parts = list(rel.parts[:-1])
    up = node.level - 1
    if up > len(pkg_parts):
        return None
    base = pkg_parts[: len(pkg_parts) - up]
    if node.module:
        base += node.module.split(".")
    return base


def _slim_edge_targets(node: ast.stmt, path: Path, modules: list[str],
                       ipdb_dir: Path) -> set[str]:
    """一条语句指向的瘦身模块集(§2.3:相对导入解析到底)。
    import x.y 取尾段;from 的 base 按解析后的绝对路径判尾段,
    裸名形态(from ipdb.<pkg> import _m)判 alias——与第一节
    _module_refs_private 两分支同口径,推广到解析后的绝对 base。"""
    targets: set[str] = set()
    modset = set(modules)
    if isinstance(node, ast.Import):
        for alias in node.names:
            segs = _after_ipdb(alias.name.split("."))
            if segs and segs[-1] in modset:
                targets.add(segs[-1])
        return targets
    if not isinstance(node, ast.ImportFrom):
        return targets
    base = _resolve_base_segs(path, node, ipdb_dir)
    if base is None:
        return targets
    if base and base[-1] in modset:
        targets.add(base[-1])
    targets.update(a.name for a in node.names if a.name in modset)
    return targets


def _member_target(segs: list[str], ipdb_dir: Path) -> tuple[str, str] | None:
    """沿分段走包结构:段是目录就下钻,段有同名 .py 文件即成员目标。
    兼容深路径与命名空间包 _sources(无 __init__.py)。
    到头还是目录(裸包 import)或中途断头(属性名)不算成员。"""
    if not segs:
        return None
    pkg = segs[0]
    if not (ipdb_dir / pkg).is_dir():
        return None  # 首段不是包 → 普通模块 import,不是伸包
    cur = ipdb_dir / pkg
    for seg in segs[1:]:
        if (cur / seg).is_dir():
            cur = cur / seg
        elif (cur / (seg + ".py")).is_file():
            rel = (cur / (seg + ".py")).relative_to(ipdb_dir)
            return pkg, "ipdb." + ".".join(rel.with_suffix("").parts)
        else:
            return None
    return None


def _reachin_hits(node: ast.stmt, path: Path, ipdb_dir: Path,
                  source_pkg: str | None) -> list[tuple[str, str]]:
    """伸包检测(§2.4):生产代码 import 某包的成员模块(跨过包根)。
    相对导入解析到底——L1、L2 及更深都查(review-2399-r1 P1-3:深度文件的
    from .._otherpkg._m 是跨包，按 level 切会漏，波次实测存量九行);
    根绑定形态是合法入口(三待裁 ①)不查；包内互引(source_pkg 相同)不算。
    返回 (包名， 成员完整目标) 列表。"""
    hits: list[tuple[str, str]] = []
    seen: set[tuple[str, str]] = set()
    seg_forms: list[list[str]] = []  # 候选模块路径分段
    if isinstance(node, ast.Import):
        for alias in node.names:
            segs = _after_ipdb(alias.name.split("."))
            if segs:
                seg_forms.append(segs)
    elif isinstance(node, ast.ImportFrom):
        base = _resolve_base_segs(path, node, ipdb_dir)
        if base is None:
            return hits
        if not base:
            return hits  # 根绑定形态(from ipdb import _m),不查伸包
        seg_forms.append(base)
        for alias in node.names:
            # 裸名/深层形态:base 是目录链时,成员模块经 alias 拼在 base 之后
            # (from ipdb._sources import _base / from ._sources._download import _lmdb);
            # base 本身是文件时 walk 会在文件段停下,与 base 命中同目标,去重后无害
            seg_forms.append(base + [alias.name])
    for segs in seg_forms:
        walked = _member_target(segs, ipdb_dir)
        if walked is None:
            continue
        pkg, target = walked
        if pkg == source_pkg:
            continue
        if (pkg, target) not in seen:
            seen.add((pkg, target))
            hits.append((pkg, target))
    return hits


def scan_section2(repo: Path, modules: list[str],
                  package_map: dict[str, str]) -> dict:
    """第二节的现数:生产语句按最终包映射记账(三待裁 ③),包间边按
    (源包, 目标包) 对计,伸包按 (包, 成员目标, 文件) 记。"""
    production = {pkg: 0 for pkg in sorted({package_map.get(m, m) for m in modules})}
    edges: dict[tuple[str, str], int] = {}
    reachins: set[tuple[str, str, str]] = set()
    ipdb_dir = repo / "backend" / "ipdb"
    for path in _iter_production_files(repo):
        try:
            rel = path.relative_to(ipdb_dir)
        except ValueError:
            rel = None
        source_pkg = rel.parts[0] if rel is not None and len(rel.parts) >= 2 else None
        src_bucket = _source_bucket(path, modules, package_map)
        rel_str = path.relative_to(repo).as_posix()
        for node in ast.walk(_parse(path)):
            if not isinstance(node, (ast.Import, ast.ImportFrom)):
                continue
            if src_bucket is None:
                # 生产语句按最终包映射记账(三待裁 ③ + 波次实测):同一语句命中
                # 同包多个成员名只记一次，防 from ipdb._strkeys import
                # _strkeys_negidx 式双计；旧名语句经映射落进目标包桶
                for pkg in {package_map.get(m, m) for m in _production_hits(node, modules)}:
                    production[pkg] += 1
            else:
                # 22 模块本体(搬家后含包内成员)的语句只计边、不计生产语句
                # (P1-1，任务书 §2.1；源按父目录归包见 _source_bucket)
                targets = {package_map.get(t, t)
                           for t in _slim_edge_targets(node, path, modules, ipdb_dir)}
                for dst_pkg in targets:
                    if dst_pkg != src_bucket:
                        edges[(src_bucket, dst_pkg)] = edges.get((src_bucket, dst_pkg), 0) + 1
            for pkg, target in _reachin_hits(node, path, ipdb_dir, source_pkg):
                reachins.add((pkg, target, rel_str))
    return {"production": production, "edges": edges, "reachins": sorted(reachins)}


def self_test() -> int:
    """在临时目录造一个微型仓库:基线 1 条,造第 2 条必须红,减到 1 条绿,
    --update-baseline 落盘可读。覆盖计数、棘轮比较、基线写读三条主路径。"""
    ok = 0
    total = 0

    def check(name: str, cond: bool) -> None:
        nonlocal ok, total
        total += 1
        if cond:
            ok += 1
        else:
            print(f"self-test: FAIL {name}")

    with tempfile.TemporaryDirectory() as td:
        repo = Path(td)
        (repo / "backend" / "ipdb").mkdir(parents=True)
        (repo / "backend" / "ipdb" / "_demo.py").write_text("X = 1\n")
        # 真公开名也要造(OCR-2391-5):_nope 形态的私名守卫删了也计 0,
        # 钉「公开名不算」必须有一个不带下划线的模块被 import。
        (repo / "backend" / "ipdb" / "demo.py").write_text("Y = 1\n")
        (repo / "backend" / "tests").mkdir(parents=True)
        (repo / "backend" / "tests" / "t.py").write_text(
            "from ipdb import _demo\nimport ipdb._demo as d\nfrom ipdb import demo\n"
        )
        (repo / "scripts").mkdir(parents=True)
        (repo / "scripts" / "s.py").write_text("from ipdb._demo import X\n")

        check("count tests=2", count_all(repo, ["_demo"])["_demo"]["tests"] == 2)
        check("count scripts=1", count_all(repo, ["_demo"])["_demo"]["scripts"] == 1)
        check("public name not counted",
              count_all(repo, ["demo"]) == {"demo": {"tests": 0, "scripts": 0}})

        baseline = {
            "counts": {"_demo": {"tests": 2, "scripts": 1}},
        }
        check("at baseline green", compare(baseline, count_all(repo, ["_demo"])) == [])

        over = {"counts": {"_demo": {"tests": 1, "scripts": 1}}}
        errs = compare(over, count_all(repo, ["_demo"]))
        check("over baseline red", len(errs) == 1 and "_demo: tests" in errs[0])

        out = repo / "scripts" / "import_contract_baseline.json"
        # 名单与映射从现有 JSON 读(P1-4):先手写一份种子基线再重生成
        out.write_text(json.dumps({
            "counts": {"_demo": {"tests": 2, "scripts": 1}},
            "package_map": {"_demo": "_demo"},
            "production": {"_demo": {"stmts": 1}},
            "edges": {}, "存量": {},
        }, ensure_ascii=False), encoding="utf-8")
        update_baseline(repo, out, "self-test")
        loaded = load_baseline(out)
        check("baseline roundtrip", loaded["counts"]["_demo"]["scripts"] == 1)

        # 形态补充:from backend.ipdb._demo import X(带 backend 前缀)
        (repo / "backend" / "tests" / "t2.py").write_text(
            "from backend.ipdb._demo import X\n"
        )
        check("backend.ipdb prefix counted", count_all(repo, ["_demo"])["_demo"]["tests"] == 3)

        # ---- 第二节(#2388):三个数各一条红路径 + 登记绿路径 ----
        (repo / "backend" / "routers").mkdir()
        # q.py:直连一条(计生产语句)+ 根绑定一条(不计,三待裁 ①)
        (repo / "backend" / "routers" / "q.py").write_text(
            "from ipdb._demo import X\nfrom ipdb import _demo\n"
        )
        (repo / "backend" / "ipdb" / "_demo2.py").write_text("from . import _demo\n")
        # 伸包子包借用存量子包名 _sources,登记路由进「存量」节(三待裁 ②)
        (repo / "backend" / "ipdb" / "_sources").mkdir()
        (repo / "backend" / "ipdb" / "_sources" / "_inner.py").write_text("I = 1\n")
        (repo / "backend" / "routers" / "p.py").write_text("from ipdb._sources._inner import I\n")
        modules2 = ["_demo", "_demo2"]
        pmap = {m: m for m in modules2}
        scan = scan_section2(repo, modules2, pmap)
        check("section2 root-bind not counted", scan["production"]["_demo"] == 1)
        check("section2 relative edge counted", scan["edges"].get(("_demo2", "_demo")) == 1)
        check("section2 reachin detected",
              ("_sources", "ipdb._sources._inner", "backend/routers/p.py") in set(scan["reachins"]))
        empty = {"production": {m: {"stmts": 0} for m in modules2},
                 "edges": {}, "存量": {}}
        errs = compare_section2(empty, scan)
        check("section2 three red paths", len(errs) == 3
              and "生产语句" in errs[0] and "包间边" in errs[1] and "伸包未登记" in errs[2])
        registered = {
            "production": {m: {"stmts": scan["production"][m]} for m in modules2},
            "edges": {"_demo2": {"_demo": scan["edges"][("_demo2", "_demo")]}},
            "存量": {"_sources": [{"target": "ipdb._sources._inner",
                                  "file": "backend/routers/p.py"}]},
        }
        check("section2 registered green", compare_section2(registered, scan) == [])
        gone = compare_section2(registered, {"production": scan["production"],
                                             "edges": {}, "reachins": []})
        check("section2 rows gone hint-only", gone == [])
        out2 = repo / "scripts" / "import_contract_baseline2.json"
        # 现量先造红(routers/q.py 直连一条 > 种子 0)，红时拒绝重生成(P2-3)
        out2.write_text(json.dumps({
            "counts": count_all(repo, modules2),
            "package_map": pmap,
            "production": {m: {"stmts": 0} for m in modules2},
            "edges": {}, "存量": {},
        }, ensure_ascii=False), encoding="utf-8")
        try:
            update_baseline(repo, out2, "self-test §2")
            check("red refuses update", False)
        except SystemExit as e:
            check("red refuses update exits 2", e.code == 2)
        update_baseline(repo, out2, "self-test §2", force=True)
        loaded2 = load_baseline(out2)
        check("section2 baseline roundtrip",
              loaded2["production"]["_demo"]["stmts"] == 1
              and loaded2["edges"] == {"_demo2": {"_demo": 1}}
              and loaded2["存量"]["_sources"] == [{"target": "ipdb._sources._inner",
                                                  "file": "backend/routers/p.py"}])
        # P1-2:大文件挪成 <包>/__init__.py,边按父目录归包仍在
        d3 = repo / "backend" / "ipdb" / "_demo3"
        d3.mkdir()
        (d3 / "__init__.py").write_text("from ipdb._demo import X\n")
        pmap3 = {**pmap, "_demo3": "_demo3"}
        scan3 = scan_section2(repo, [*modules2, "_demo3"], pmap3)
        check("P1-2 init edge by parent dir", scan3["edges"].get(("_demo3", "_demo")) == 1)
        # P1-3:L2 深相对也查伸包(包内文件 from .._sources._inner import I)
        (repo / "backend" / "ipdb" / "_pkg").mkdir()
        (repo / "backend" / "ipdb" / "_pkg" / "_deeper.py").write_text(
            "from .._sources._inner import I\n")
        scan4 = scan_section2(repo, modules2, pmap)
        check("P1-3 L2 reachin detected",
              ("_sources", "ipdb._sources._inner", "backend/ipdb/_pkg/_deeper.py")
              in set(scan4["reachins"]))

    print(f"self-test: {ok}/{total} ok")
    return 0 if ok == total else 1


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        description="import 合同棘轮(#2385 tests/scripts 私名 import 只减不增;"
                    "#2388 第二节:生产侧三数按包记账只减不增)")
    parser.add_argument("--update-baseline", action="store_true",
                        help="按当前实况重写基线(人工操作，写明理由;名单与映射从现有 JSON 读，当前红时拒绝)")
    parser.add_argument("--force", action="store_true",
                        help="--update-baseline 时:当前门红也强制重生成(洗红；默认拒绝)")
    parser.add_argument("--note", default="initial baseline #2385",
                        help="--update-baseline 时写进基线 _meta.note 的理由")
    parser.add_argument("--self-test", action="store_true", help="内置自检")
    args = parser.parse_args(argv)

    if args.self_test:
        return self_test()

    if args.update_baseline:
        update_baseline(REPO, BASELINE_PATH, args.note, force=args.force)
        print(f"基线已重写:{BASELINE_PATH}(note: {args.note})")
        return 0

    baseline = load_baseline(BASELINE_PATH)
    modules = list(baseline["counts"])
    counts = count_all(REPO, modules)
    scan = scan_section2(REPO, modules, baseline["package_map"])
    errors = compare(baseline, counts) + compare_section2(baseline, scan)
    hints = hints_section2(baseline, scan)
    if errors:
        for e in errors:
            print(f"红: {e}")
        for h in hints:
            print(f"提示: {h}")
        print(f"红: import 合同棘轮 {len(errors)} 处超出基线(含第二节)")
        return 1
    total = sum(sum(v.values()) for v in counts.values())
    print(f"绿: {len(counts)} 个模块 tests/scripts 私名 import 共 {total} 条,未超基线(只减不增)")
    print(f"绿: 第二节 生产语句 {sum(scan['production'].values())} 条 / "
          f"包间边 {sum(scan['edges'].values())} 条 / "
          f"伸包 {len(scan['reachins'])} 处,未超基线(只减不增)")
    for h in hints:
        print(f"提示: {h}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
