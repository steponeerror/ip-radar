#!/usr/bin/env python3
"""私有名字 patch 计数闸(#557 注册表 9c-2,工单 #615)。

数 backend/tests/**/*.py 里「patch 到带下划线名字」的调用,与 scripts/patch_baseline.json
比对:总数比基线多 → 红;「注册表组」(根名 reg/_registry/registry/R/reg_mod 的私名 patch,
含 reg.default._x 写法)比基线里的组小计多 → 红。基线只能降不能升(裁决 ④):
--base-ref <git ref> 再取一份基线文件,头上的 total 比它大 → 红(基线被改大了)。

口径(任务书 #557 9c-2;AST,stdlib-only,不 import 项目模块,秒级):
  1. monkeypatch.setattr(<对象>, "_x", …)   —— 目标根名是 self/cls 的不算
  2. monkeypatch.setattr("a.b._x", …)
  3. patch("a.b._x") / patch.object(<模块>, "_x")   —— patch 可带 mock. 前缀
目标归并键 = 「根名.名字」:对象形式取目标表达式的根名(源码写法,不猜别名);
字符串形式取倒数第二段.最后一段。名字以一个下划线开头即算私名(公有名带下划线
不算,如 reg.load_db;设计稿 §1.4 的量级 157–159 与 q4 的 104 同此口径)。字符串字面量里出现的
patch 文本不算(AST 天然如此;守卫 backend/tests/core/test_registry_front_door.py
的样本就是这种)。已知盲区:名字不是字面量的 setattr(obj, name_var, v) 与 getattr/
字符串拼出来的 patch 静态扫不到(master 上 rg 均为 0 处,#557 设计稿 §3.5);
注册表组靠根名表认别名,新起别名(如 import ipdb._registry as Z)会漏出组检查,
但仍计入总数,总数那道照样拦。

跑法(仓根): python3 scripts/check_patch_baseline.py [--base-ref <git ref>]
退出码 0=绿,1=红。
"""
from __future__ import annotations

import argparse
import ast
import json
import subprocess
import sys
import warnings
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]   # 仓根,不靠当前目录(同 check_source_counts.py)
TESTS_DIR = REPO / "backend" / "tests"
BASELINE_PATH = REPO / "scripts" / "patch_baseline.json"


# 注册表组根名(#557 任务书 + #615 评审建议 3;与守卫 test_registry_front_door.py 的
# REGISTRY_ROOTS 同源的子集:那边多一个 _ipdb_registry,这边按任务书口径收 R;
# 多收只会让组更严,少收由总数兜底)。_reg 按 #615 评审补入(真树在用:
# backend/tests/source_infra/test_registry_roster.py:44)。
# 已知漏项:根名 r(from ipdb import _registry as r,backend/tests/core/test_db_loaded.py:5、
# backend/tests/core/test_metadata_derivation.py:6)——名字太通用不收,写 r._x 会漏出组腿、
# 总数腿仍拦;重绑定别名(reg2 = reg.default)是 AST 固有边界,同样由总数兜底。
REGISTRY_ROOTS = frozenset({"reg", "_registry", "registry", "R", "reg_mod", "_reg"})
SELF_CLS = frozenset({"self", "cls"})   # setattr(self, "_x", …) 是测试夹具自有状态,不算


def _dotted_name(node: ast.AST) -> str | None:
    """把 Name/Attribute 链还原成点分名(a.b.c);不是纯链返回 None。"""
    parts: list[str] = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
        return ".".join(reversed(parts))
    return None


def _root_name(node: ast.AST) -> str:
    """目标表达式的根名:Name → id;Attribute → 链底 Name 的 id;
    其余(下标/调用等罕见写法)→ 源码原文截断,保证仍计入总数。"""
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        root = node
        while isinstance(root, ast.Attribute):
            root = root.value
        if isinstance(root, ast.Name):
            return root.id
    return ast.unparse(node)[:60]


def _form_and_target(call: ast.Call) -> tuple[str, str, list[str]] | None:
    """识别一次 patch 调用。返回 (写法, 目标名「根名.名字」, 目标路径段) 或 None。
    目标路径段 = 字符串形式的完整点分段(对象形式为 [根名]),供注册表组判定。"""
    func = call.func
    # patch 可带 mock. 前缀(Attribute),也可 from unittest.mock import patch 直接用(Name);
    # 其余 .patch( 方法调用(如 FastAPI TestClient 的 client.patch(url))不在本口径。
    name = _dotted_name(func) if isinstance(func, (ast.Attribute, ast.Name)) else None
    if name is None:
        return None

    def _name_arg(idx: int) -> str | None:
        if len(call.args) <= idx:
            return None
        arg = call.args[idx]
        if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
            return arg.value
        return None

    def _target(root: str, attr: str, segments: list[str]) -> tuple[str, str, list[str]]:
        return ("target", f"{root}.{attr}", segments)

    if name.endswith("monkeypatch.setattr"):
        arg0 = call.args[0] if call.args else None
        if isinstance(arg0, ast.Constant) and isinstance(arg0.value, str):
            # 写法 2:monkeypatch.setattr("a.b._x", …);根名 = 倒数第二段
            segs = arg0.value.split(".")
            if len(segs) < 2 or not segs[-1].startswith("_"):
                return None
            return _target(segs[-2], segs[-1], segs)
        if arg0 is not None:
            root = _root_name(arg0)
            if root in SELF_CLS:
                return None   # 写法 1 例外:setattr(self/cls, …) 不算
            attr = _name_arg(1)
            if attr is None or not attr.startswith("_"):
                return None
            return _target(root, attr, [root])
        return None
    if name == "patch.object" or name.endswith("mock.patch.object"):
        # 写法 3a:patch.object(<模块>, "_x")
        arg0 = call.args[0] if call.args else None
        if arg0 is None:
            return None
        root = _root_name(arg0)
        if root in SELF_CLS:
            return None
        attr = _name_arg(1)
        if attr is None or not attr.startswith("_"):
            return None
        return _target(root, attr, [root])
    if name == "patch" or name.endswith("mock.patch"):
        # 写法 3b:patch("a.b._x")(mock.patch 同型;patch.object 上面已接走)
        arg0 = call.args[0] if call.args else None
        if isinstance(arg0, ast.Constant) and isinstance(arg0.value, str):
            segs = arg0.value.split(".")
            if len(segs) < 2 or not segs[-1].startswith("_"):
                return None
            return _target(segs[-2], segs[-1], segs)
        return None
    return None


def _in_registry_group(segments: list[str]) -> bool:
    """注册表组判定:对象形式根名在表里(含 reg.default._x 写法,#557 任务书 M4);
    字符串形式除最后一段(私名本身)外任一段在表里就算(#615 评审建议 3,
    覆盖 reg._x、reg.default._x、ipdb._registry.default._x 全路径)。"""
    if segments[0] in REGISTRY_ROOTS:
        return True
    return any(s in REGISTRY_ROOTS for s in segments[1:-1])


def collect(tests_dir: Path = TESTS_DIR) -> dict:
    """AST 扫 tests_dir/**/*.py,按目标归并。返回:
    total / by_form / registry_group / by_target{目标: ["文件:行", …]}
    (文件相对 backend/ 根,如 tests/core/test_x.py;#615 评审记一笔 14 改注释措辞)。"""
    by_form = {"monkeypatch_setattr_obj": 0, "monkeypatch_setattr_str": 0, "patch": 0}
    by_target: dict[str, list[str]] = {}
    registry_group = 0
    files = sorted(tests_dir.rglob("*.py"))
    for path in files:
        rel = path.relative_to(tests_dir.parent).as_posix()   # 真树 → tests/core/test_x.py(任务书 M2 的点名格式)
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")   # 仓里既有文件的无害 escape 警告不进闸输出
                tree = ast.parse(path.read_text(encoding="utf-8"))
        except (OSError, SyntaxError) as e:   # 坏文件 fail-loud,不静默跳过
            print(f"无法解析 {rel}: {e}", file=sys.stderr)
            raise
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            hit = _form_and_target(node)
            if hit is None:
                continue
            _, target, segments = hit
            if isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str):
                form = "monkeypatch_setattr_str" if _dotted_name(node.func).endswith("monkeypatch.setattr") else "patch"
            elif _dotted_name(node.func).endswith("monkeypatch.setattr"):
                form = "monkeypatch_setattr_obj"
            else:
                form = "patch"
            by_form[form] += 1
            by_target.setdefault(target, []).append(f"{rel}:{node.lineno}")
            if _in_registry_group(segments):
                registry_group += 1
    return {
        "total": sum(by_form.values()),
        "by_form": by_form,
        "registry_group": registry_group,
        "by_target": by_target,
    }


def compare(actual: dict, baseline: dict) -> list[str]:
    """实际数 vs 基线。返回错误消息列表(空 = 绿)。"""
    errors: list[str] = []
    total, base_total = actual["total"], baseline.get("total", 0)
    base_targets = baseline.get("by_target", {})
    base_len = lambda v: len(v) if isinstance(v, list) else v   # 基线存处数(int),实际存文件:行(list)
    if total > base_total:
        errors.append(
            f"私有名字 patch 总数 {total} 比基线 {base_total} 多 {total - base_total} 处(#557:基线只能降)")
        grew = {t: locs for t, locs in sorted(actual["by_target"].items())
                if len(locs) > base_len(base_targets.get(t, 0))}
        for t, locs in grew.items():
            errors.append(f"  涨了的目标 {t}(现 {len(locs)} 处,基线 {base_len(base_targets.get(t, 0))} 处):")
            errors.extend(f"    {loc}" for loc in locs)
    group, base_group = actual["registry_group"], baseline.get("registry_group", 0)
    if group > base_group:
        errors.append(
            f"注册表组私名 patch {group} 处比基线 {base_group} 处多 {group - base_group} 处"
            "(#557:注册表私有名字一律走公开门,本组只降不升)")
    if total < base_total:
        # 降基线要 total / by_form / by_target / registry_group 一起同步,否则下一次红时
        # 逐目标比对落空、丢「文件:行」(#615 评审建议 2):要改的项逐条打出旧值 → 新值。
        print(f"提示: 实际 {total} 比基线 {base_total} 少 {base_total - total} 处,"
              f"可以把基线降到 {total}(scripts/patch_baseline.json,以下各项一起同步)")
        base_form = baseline.get("by_form", {})
        for form, n in actual["by_form"].items():
            if n < base_form.get(form, 0):
                print(f"  by_form.{form}: {base_form.get(form)} → {n}")
        for t in sorted(set(base_targets) | set(actual["by_target"])):
            b, n = base_len(base_targets.get(t, 0)), len(actual["by_target"].get(t, []))
            if n < b:
                print(f"  by_target.{t}: {b} → {n}")
        if actual["registry_group"] < baseline.get("registry_group", 0):
            print(f"  registry_group: {baseline['registry_group']} → {actual['registry_group']}")
    return errors


def _git_show_base(ref: str) -> tuple[int | None, str]:
    """git show <ref>:scripts/patch_baseline.json 取基线 total。
    返回 (total 或 None, 说明消息);取不到按没有比较对象处理(任务书 --base-ref 条)。"""
    try:
        out = subprocess.run(
            ["git", "-C", str(REPO), "show", f"{ref}:{BASELINE_PATH.relative_to(REPO).as_posix()}"],
            capture_output=True, text=True, timeout=30, check=True)
        total = json.loads(out.stdout).get("total")
        if total is None:   # JSON 合法但没有 total 字段:按取不到处理,否则比较腿会 TypeError(#615 评审建议 5)
            return None, f"取不到 {ref} 的基线文件(JSON 无 total 字段),跳过「基线只降不升」比对"
        return total, ""
    except (subprocess.SubprocessError, json.JSONDecodeError, KeyError) as e:
        return None, f"取不到 {ref} 的基线文件({e}),跳过「基线只降不升」比对"


def check_base_ref(baseline_total: int, ref: str) -> list[str]:
    """--base-ref 腿(裁决 ④):头上基线 total 比 ref 上的大 → 红。"""
    base_total, note = _git_show_base(ref)
    if note:
        print(f"说明: {note}")
        return []
    if baseline_total > base_total:
        return [f"基线被改大了: scripts/patch_baseline.json total {baseline_total}"
                f" > {ref} 上的 {base_total}(#557 裁决④:基线只能降不能升,要改大请所有者点头并说明理由)"]
    return []


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--base-ref", default=None,
                        help="再取该 git ref 上的基线 total,头上更大则红(基线只降不升)")
    args = parser.parse_args(argv)

    if not TESTS_DIR.is_dir():
        print(f"找不到测试目录 {TESTS_DIR}", file=sys.stderr)
        return 1
    actual = collect()
    baseline = json.loads(BASELINE_PATH.read_text(encoding="utf-8"))
    errors = compare(actual, baseline)
    if args.base_ref:
        errors.extend(check_base_ref(baseline.get("total", 0), args.base_ref))
    print(f"私有名字 patch 计数: 总 {actual['total']}"
          f"(monkeypatch 对象 {actual['by_form']['monkeypatch_setattr_obj']}"
          f" / monkeypatch 字符串 {actual['by_form']['monkeypatch_setattr_str']}"
          f" / patch·patch.object {actual['by_form']['patch']})"
          f",注册表组 {actual['registry_group']},基线 total {baseline.get('total')}")
    if errors:
        for e in errors:
            print(e)
        return 1
    print("绿: 未超基线")
    return 0


if __name__ == "__main__":
    sys.exit(main())
