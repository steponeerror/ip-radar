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
范围外的(backend/ipdb 内部互引、routers、main)不是本门对象——
生产侧的合同是「组合根走公开名」,由评审纪律管(裁决 Q4)。

退出码:0 = 绿;1 = 某个已登记模块条数超基线;2 = 用法错/文件缺失/基线坏。
自检:`--self-test` 在临时目录里造一个微型仓库全流程跑一遍。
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
    if "counts" not in data:
        print(f"基线格式不对:{path}(缺 counts)", file=sys.stderr)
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


def update_baseline(repo: Path, path: Path, modules: list[str], note: str) -> None:
    counts = count_all(repo, modules)
    data = {
        "_meta": {
            "note": note,
            "scopes": SCOPE_DIRS,
            "rule": "tests/scripts 私名 import 条数只减不增(rulings-2027-01-03 Q3);超出基线即红",
        },
        "counts": counts,
    }
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8")


SLIM_MODULES = [
    "_declarations", "_segtable", "_registry", "_tasks", "_strkeys",
    "_alerts", "_dns_obs", "_keytable", "_stix_model",
    "_task_state", "_rebuild_child", "_rebuild_log", "_source_base",
    "_source_categories", "_source_state", "_dns_resolve", "_dns_round",
    "_stix_build", "_stix_export", "_strkeys_negidx", "_bloom", "_memberface",
]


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
        update_baseline(repo, out, ["_demo"], "self-test")
        loaded = load_baseline(out)
        check("baseline roundtrip", loaded["counts"]["_demo"]["scripts"] == 1)

        # 形态补充:from backend.ipdb._demo import X(带 backend 前缀)
        (repo / "backend" / "tests" / "t2.py").write_text(
            "from backend.ipdb._demo import X\n"
        )
        check("backend.ipdb prefix counted", count_all(repo, ["_demo"])["_demo"]["tests"] == 3)

    print(f"self-test: {ok}/{total} ok")
    return 0 if ok == total else 1


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description="import 合同棘轮(#2385):tests/scripts 私名 import 只减不增")
    parser.add_argument("--update-baseline", action="store_true",
                        help="按当前实况重写基线(人工操作,写明理由)")
    parser.add_argument("--note", default="initial baseline #2385",
                        help="--update-baseline 时写进基线 _meta.note 的理由")
    parser.add_argument("--self-test", action="store_true", help="内置自检")
    args = parser.parse_args(argv)

    if args.self_test:
        return self_test()

    if args.update_baseline:
        update_baseline(REPO, BASELINE_PATH, SLIM_MODULES, args.note)
        print(f"基线已重写:{BASELINE_PATH}(note: {args.note})")
        return 0

    baseline = load_baseline(BASELINE_PATH)
    counts = count_all(REPO, list(baseline["counts"]))
    errors = compare(baseline, counts)
    if errors:
        for e in errors:
            print(f"红: {e}")
        print(f"红: import 合同棘轮 {len(errors)} 处超出基线")
        return 1
    total = sum(sum(v.values()) for v in counts.values())
    print(f"绿: {len(counts)} 个模块 tests/scripts 私名 import 共 {total} 条,未超基线(只减不增)")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
