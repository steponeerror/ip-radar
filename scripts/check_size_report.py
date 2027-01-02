#!/usr/bin/env python3
"""check_size_report.py — 大小报告门(issue #2385,只报告不红)。

瘦身期(#2385 之前的 slim 轮)盯着两件事别再长回去:
1. 文件超长:backend/**/*.py 超过 1500 行的,逐个列出(现状大九件都在
   1300–3400 行之间,见 docs/reports/2027-01-02-slim/facts-inventory.md);
2. 新函数超长:相对补丁基线(--base-ref,默认 origin/master)在
   backend/ 下新增(A/M)文件里,不在基线版本里的函数超过 120 行的,列出。
   「新增」按函数限定名(含类嵌套)不在基线同名集合判断;改名等于旧消新长,
   也会被列出来——这正是想看的。

**退出码恒为 0**:本门只报告,不拦合并;红绿由人看报告裁。
(唯一会红的是 import 合同棘轮 check_import_contract.py,裁决 Q3。)

git 依赖:在仓内跑 `git diff --name-only` 与 `git show <ref>:<path>`;
找不到 base ref、路径不存在等 git 侧意外直接报错退出(退出码 2),不静默。
自检:`--self-test` 在临时 git 仓库里造超长文件与超长新函数,全流程跑一遍。
"""

from __future__ import annotations

import argparse
import ast
import subprocess
import sys
import tempfile
import warnings
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
BACKEND = REPO / "backend"
FILE_LINE_LIMIT = 1500
FUNC_LINE_LIMIT = 120


def _run_git(args: list[str], cwd: Path) -> str:
    proc = subprocess.run(
        ["git"] + args, cwd=cwd, capture_output=True, text=True
    )
    if proc.returncode != 0:
        # 退 2 = git 侧意外(docstring 约定;SystemExit(字符串) 退 1 会与其它退码
        # 混在一起,OCR-2391-6)
        print(f"git {' '.join(args)} 失败:{proc.stderr.strip()}", file=sys.stderr)
        raise SystemExit(2)
    return proc.stdout


def _iter_backend_py(root: Path) -> list[Path]:
    return sorted(
        p for p in root.rglob("*.py")
        if not {"__pycache__", ".venv", "data"} & set(p.relative_to(root).parts)
    )


def _parse(text: str, filename: str) -> ast.Module:
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        return ast.parse(text, filename=filename)


def collect_functions(tree: ast.Module) -> dict[str, int]:
    """函数限定名 → 行数(end_lineno - lineno + 1),含类嵌套与 async。"""
    out: dict[str, int] = {}

    def walk(node: ast.AST, prefix: str) -> None:
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                name = f"{prefix}{child.name}"
                out[name] = (child.end_lineno or child.lineno) - child.lineno + 1
                walk(child, name + ".")
            elif isinstance(child, ast.ClassDef):
                walk(child, f"{prefix}{child.name}.")

    walk(tree, "")
    return out


def oversized_files(root: Path) -> list[str]:
    """超 FILE_LINE_LIMIT 行的文件,相对 root 的路径 + 行数。"""
    found = []
    for path in _iter_backend_py(root):
        n = sum(1 for _ in path.open("rb"))
        if n > FILE_LINE_LIMIT:
            found.append(f"{path.relative_to(root)}: {n} 行 > {FILE_LINE_LIMIT}")
    return found


def oversized_new_functions(git_root: Path, base_ref: str) -> list[str]:
    """相对 base_ref 在 backend/ 下新增(A/M)文件里的新函数,超 FUNC_LINE_LIMIT 的列出。
    git_root 是 git 命令的 cwd 与文件根(自检时是临时仓库;真实跑法 = 仓根,
    OCR-2391-7:backend_root 参数从未被用到,删)。"""
    changed = _run_git(
        ["diff", "--name-only", "--diff-filter=AM", base_ref, "--", "backend"],
        cwd=git_root,
    ).splitlines()
    found: list[str] = []
    for rel in sorted(changed):
        path = git_root / rel
        if not path.is_file() or path.suffix != ".py":
            continue
        try:
            base_text = _run_git(["show", f"{base_ref}:{rel}"], cwd=git_root)
        except SystemExit:
            base_text = ""  # 新文件:全部函数都算新增
        now = collect_functions(_parse(path.read_text(encoding="utf-8"), rel))
        old = collect_functions(_parse(base_text, rel)) if base_text else {}
        for name, lines in sorted(now.items()):
            if name not in old and lines > FUNC_LINE_LIMIT:
                found.append(f"{rel}:{name}: {lines} 行(新增函数 > {FUNC_LINE_LIMIT})")
    return found


def build_report(git_root: Path, backend_root: Path, base_ref: str) -> list[str]:
    """两节报告行。git_root 供 git 命令用,backend_root 是扫描根(真实跑法:
    git_root = 仓根、backend_root = backend/;自检里两者同为一个临时仓库)。"""
    lines = [f"## 超长文件(> {FILE_LINE_LIMIT} 行)"]
    files = oversized_files(backend_root)
    lines += files if files else [f"(无:backend/ 下没有超过 {FILE_LINE_LIMIT} 行的文件)"]
    lines.append(f"## 相对 {base_ref} 新增的超长函数(> {FUNC_LINE_LIMIT} 行)")
    funcs = oversized_new_functions(git_root, base_ref)
    lines += funcs if funcs else [f"(无:相对 {base_ref} 没有超过 {FUNC_LINE_LIMIT} 行的新函数)"]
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
        repo = Path(td)
        env_git = ["-c", "user.name=t", "-c", "user.email=t@t"]
        (repo / "backend").mkdir()

        def git(*args: str) -> str:
            proc = subprocess.run(["git", *env_git, *args], cwd=repo,
                                  capture_output=True, text=True)
            assert proc.returncode == 0, proc.stderr
            return proc.stdout

        git("init", "-q")
        small = repo / "backend" / "small.py"
        # 基线里就放一个 130 行的 old_big(P2-2 / OCR-2391-3):它超长但不是新增,
        # 第二次提交原样保留——这样逐名比对分支真的被走到,「基线已有函数
        # 不进报告」才是真断言(tiny 只有 2 行,永远不超限,是虚断言)。
        old_big = "def old_big():\n" + "".join("    y = 2\n" for _ in range(129))
        small.write_text("def tiny():\n    return 1\n" + old_big)
        git("add", "-A")
        git("commit", "-qm", "base")
        git("tag", "base")

        # 新增:130 行的函数 + 1600 行的文件 + 未超限的函数;
        # 第二次提交改写基线已有的 small.py,old_big 原样保留(OCR-2391-8):
        # 不改它的话 diff 里只有 A 文件,M 文件的基线逐名比对分支永远不执行。
        big_fn = "def long_one():\n" + "".join("    x = 1\n" for _ in range(129))
        (repo / "backend" / "newmod.py").write_text(big_fn + "\ndef short():\n    return 2\n")
        (repo / "backend" / "huge.py").write_text("\n" * 1600)
        small.write_text("def tiny():\n    return 1\n" + old_big + "\n# touched\n")
        git("add", "-A")
        git("commit", "-qm", "big")

        funcs = collect_functions(_parse(small.read_text(), "small.py"))
        check("collect_functions", funcs == {"tiny": 2, "old_big": 130})
        check("file limit flagged", any("huge.py: 1600" in l for l in oversized_files(repo)))
        new = oversized_new_functions(repo, "base")
        check("new long fn flagged", any("newmod.py:long_one: 130" in l for l in new))
        check("short fn not flagged", not any("short" in l for l in new))
        # OCR-2391-3:基线已有且原样保留的 130 行 old_big 不得报成新增。
        check("baseline fn in M file not flagged", not any("old_big" in l for l in new))
        report = build_report(repo, repo, "base")
        check("report has both sections",
              sum(1 for l in report if l.startswith("## ")) == 2)

    print(f"self-test: {ok}/{total} ok")
    return 0 if ok == total else 1


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        description="大小报告门(#2385):超长文件与超长新函数,只报告不红"
    )
    parser.add_argument("--base-ref", default="origin/master",
                        help="新函数对比的补丁基线 ref(默认 origin/master)")
    parser.add_argument("--self-test", action="store_true", help="内置自检")
    args = parser.parse_args(argv)

    if args.self_test:
        return self_test()

    for line in build_report(REPO, BACKEND, args.base_ref):
        print(line)
    return 0  # 只报告,恒绿


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
