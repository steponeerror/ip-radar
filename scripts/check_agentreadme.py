#!/usr/bin/env python3
"""check_agentreadme.py — 子包说明页覆盖门(issue #2385,只报告不红)。

瘦身轮会把 backend/ipdb 顶层的大模块搬进子包。约定:每个子包目录
(目录里有 .py 的 backend/ipdb/<pkg>/)必须有一页 AGENTREADME.md,
页里引用的相对路径必须真实存在——agent 按说明页找入口,死链比没有
说明页更害人。

检查两条,违例只列出、不拦合并(退出码恒 0;唯一会红的是 import
合同棘轮 check_import_contract.py,裁决 Q3):
1. 子包缺 AGENTREADME.md;
2. AGENTREADME.md 里的 markdown 链接目标(](path) 形式)不存在。
   跳过 http(s)/mailto/纯锚点/`/` 开头;路径相对该 AGENTREADME.md 所在目录;
   路径里的 URL 百分号转义不展开(本仓文档用不到,宁少算)。

现状(facts-inventory):backend/ipdb 已有 _hashretention/_eval/_sources
三个子包,都还没写 AGENTREADME.md——本门会把它们列出来,属预期读数。
自检:`--self-test` 在临时目录里造缺页/死链/齐全三种子包各跑一遍。
"""

from __future__ import annotations

import argparse
import re
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
IPDB = REPO / "backend" / "ipdb"

_LINK_RE = re.compile(r"\]\(([^)\s]+)\)")
_SKIP_PREFIXES = ("http://", "https://", "mailto:", "#")


def subpackages(ipdb: Path) -> list[Path]:
    """backend/ipdb 下的 Python 子包目录,不含 __pycache__。
    判定 = 目录里有 .py 文件(递归):_sources 是无 __init__.py 的
    namespace package,按「有 __init__.py 才算」会漏掉它(#2385 首跑实测)。"""
    if not ipdb.is_dir():
        return []
    return sorted(
        p for p in ipdb.iterdir()
        if p.is_dir() and p.name != "__pycache__" and any(p.rglob("*.py"))
    )


def dead_links(readme: Path) -> list[str]:
    """AGENTREADME.md 里指向不存在路径的 markdown 链接目标(相对 readme 目录)。"""
    text = readme.read_text(encoding="utf-8")
    base = readme.parent
    dead = []
    for target in _LINK_RE.findall(text):
        if target.startswith(_SKIP_PREFIXES) or target.startswith("/"):
            continue
        target = target.split("#", 1)[0]  # 页内锚点段去掉
        if not target:
            continue
        if not (base / target).exists():
            dead.append(target)
    return dead


def build_report(ipdb: Path) -> list[str]:
    pkgs = subpackages(ipdb)
    lines = [f"backend/ipdb 子包共 {len(pkgs)} 个"]
    if not pkgs:
        # P3-5:子包为 0 大多是路径扫错了,不能说成「所有子包都有页」
        # (无证据≠清白)
        lines.append("(没找到任何子包,检查路径)")
        return lines
    missing = [p.name for p in pkgs if not (p / "AGENTREADME.md").is_file()]
    if missing:
        lines.append(f"缺 AGENTREADME.md({len(missing)}):" + " ".join(missing))
    else:
        lines.append("(所有子包都有 AGENTREADME.md)")
    for pkg in pkgs:
        readme = pkg / "AGENTREADME.md"
        if not readme.is_file():
            continue
        dead = dead_links(readme)
        if dead:
            lines.append(f"{pkg.name}/AGENTREADME.md 死链({len(dead)}):" + " ".join(dead))
    return lines


def self_test() -> int:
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
        root = Path(td)
        bare = root / "bare"
        bare.mkdir()
        (bare / "__init__.py").write_text("")
        documented = root / "documented"
        documented.mkdir()
        (documented / "__init__.py").write_text("")
        (documented / "AGENTREADME.md").write_text(
            "入口见 [main](main.py) 与 [notes](notes.md)\n"
        )
        (documented / "main.py").write_text("")
        (documented / "notes.md").write_text("")
        broken = root / "broken"
        broken.mkdir()
        (broken / "__init__.py").write_text("")
        (broken / "AGENTREADME.md").write_text(
            "看 [x](gone.py) 和 [站](https://example.com/a) 以及 [锚](#节)\n"
        )
        (root / "notpkg").mkdir()  # 无 .py 文件,不算子包
        (root / "nspkg").mkdir()   # 无 __init__.py 但有 .py:namespace package,算子包
        (root / "nspkg" / "mod.py").write_text("")
        (root / "empty").mkdir()   # 空 ipdb:子包 0 个,要提示检查路径而不是「都有页」

        check("4 subpackages found", len(subpackages(root)) == 4)
        empty_report = build_report(root / "empty")
        check("empty ipdb warns", any("没找到任何子包" in l for l in empty_report))
        report = build_report(root)
        joined = "\n".join(report)
        check("bare flagged", "bare" in joined)
        check("dead link flagged", "gone.py" in joined)
        check("url/anchor skipped", "https://example.com" not in joined and "节" not in joined)
        check("documented not flagged",
              "documented" not in next((l for l in report if l.startswith("缺")), ""))

    print(f"self-test: {ok}/{total} ok")
    return 0 if ok == total else 1


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        description="子包说明页覆盖门(#2385):每个子包要有 AGENTREADME.md 且无死链,只报告不红"
    )
    parser.add_argument("--self-test", action="store_true", help="内置自检")
    args = parser.parse_args(argv)

    if args.self_test:
        return self_test()

    for line in build_report(IPDB):
        print(line)
    return 0  # 只报告,恒绿


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
