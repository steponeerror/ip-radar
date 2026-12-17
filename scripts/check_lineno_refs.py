#!/usr/bin/env python3
r"""check_lineno_refs.py — 文档/注释行号引用门(correct 技能第三刀,类 4 层②窄门)。

背景(docs 仓 reviews/2026-12-17-correct/01-mistake-classes.md 类 4):
- 118f65c3e(#1223)README 行号笔误 :105-108 → :106-:109;
- f37aaede0(#1197 复核)退路注释写死行号「会漂」,改按函数与异常类型指路;
- d349f3275(#1192)行号注释错。

策略(保守,只拦新增):
- 扫描范围:doc/*.md、backend/tests/README.md、deploy/*.md、scripts/*.py,
  以及 backend/ipdb/**/*.py 的注释(# …)与 docstring;文档整行都算文本。
- 只认 `file.py:NNN` / `file.py:NN-NNN` / `file.md:NNN` 形态(带路径限定,
  裸 `:\d+`、`L\d+`、`第 N 行` 不扫——误报面大,评审裁定先不收)。
- 基线 scripts/check_lineno_refs_baseline.json 记录现存全部引用;改动只能
  减少或保持基线集合;**新增**引用才校验:目标文件存在且行号越界或该行为
  空/纯注释 → 红,点名 file:line,修法 = 改成函数名/小节名不带行号。
  目标文件不存在时验不了 → 放过(宁少算);「行号存在但指错内容」本门
  不拦(语义判断写不出规则),如实写进 PR 说明。

跑法(仓根):python3 scripts/check_lineno_refs.py          # 0=绿,1=红
            python3 scripts/check_lineno_refs.py --update-baseline
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import warnings
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
BASELINE = Path(__file__).resolve().parent / "check_lineno_refs_baseline.json"

# 引用形态:路径以 .py 或 .md 结尾,后跟 :行号 或 :起-止 行号
REF_RE = re.compile(r"(?<![\w./-])((?:[\w.-]+/)*[\w.-]+\.(?:py|md)):(\d+)(?:-(\d+))?")

DOC_GLOBS = ("doc/*.md", "backend/tests/README.md", "deploy/*.md")


def _scan_targets() -> list[Path]:
    targets: list[Path] = []
    for pat in DOC_GLOBS:
        targets.extend(sorted(REPO.glob(pat)))
    targets.extend(sorted((REPO / "scripts").glob("*.py")))
    targets.extend(sorted((REPO / "backend" / "ipdb").rglob("*.py")))
    return [p for p in targets if p != Path(__file__)]


def _py_text_spans(text: str) -> list[tuple[int, int]]:
    """返回 py 文件里注释与 docstring 所在行的 1-based 行号区间列表。"""
    import tokenize
    import io

    spans: list[tuple[int, int]] = []
    try:
        tokens = tokenize.generate_tokens(io.StringIO(text).readline)
        for tok in tokens:
            if tok.type == tokenize.COMMENT:
                spans.append((tok.start[0], tok.end[0]))
            # docstring 由 _docstring_lines 另行收集(只认模块/类/函数首语句),
            # 其余字符串字面量(错误消息、SQL)不算引用面,宁少算。
    except tokenize.TokenError:
        pass  # 语法残缺的夹具:放过,不红
    return spans


def _docstring_lines(tree) -> set[int]:
    import ast

    lines: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            doc = ast.get_docstring(node, clean=False)
            if doc is None:
                continue
            first = node.body[0]
            if isinstance(first, ast.Expr) and isinstance(first.value, ast.Constant) \
                    and isinstance(first.value.value, str):
                lines.update(range(first.value.lineno, first.value.end_lineno + 1))
    return lines


def collect_refs(root: Path | None = None) -> dict[str, list[int]]:
    """收集全部行号引用。返回 {引用串: [出现行号]}(引用串 = path:line)。"""
    root = root or REPO
    out: dict[str, list[int]] = {}
    for path in _scan_targets():
        rel = str(path.relative_to(root))
        text = path.read_text(encoding="utf-8")
        if path.suffix == ".py":
            import ast
            try:
                with warnings.catch_warnings():
                    warnings.simplefilter("ignore", SyntaxWarning)
                    tree = ast.parse(text)
                doc_lines = _docstring_lines(tree)
            except SyntaxError:
                doc_lines = set()
            ok_lines = set()
            for lo, hi in _py_text_spans(text):
                ok_lines.update(range(lo, hi + 1))
            ok_lines |= doc_lines
            for i, line in enumerate(text.splitlines(), 1):
                if i not in ok_lines:
                    continue
                for m in REF_RE.finditer(line):
                    ref = m.group(0)
                    out.setdefault(ref, []).append(f"{rel}:{i}")
        else:
            for i, line in enumerate(text.splitlines(), 1):
                for m in REF_RE.finditer(line):
                    ref = m.group(0)
                    out.setdefault(ref, []).append(f"{rel}:{i}")
    return out


def _resolve_target(ref_path: str, from_file: Path) -> Path | None:
    for base in (REPO, from_file.parent):
        cand = (base / ref_path).resolve()
        if cand.exists():
            return cand
    return None


def check_new_refs(new_refs: dict[str, list[int]]) -> list[str]:
    """校验新增引用,返回红行列表(含修法提示)。"""
    problems: list[str] = []
    for ref, ats in sorted(new_refs.items()):
        # 引用串形如 path:NNN 或 path:NN-NNN;取首行做校验
        ref_path, tail = ref.rsplit(":", 1)
        lineno = int(tail.split("-", 1)[0])
        target = _resolve_target(ref_path, REPO / ats[0].rsplit(":", 1)[0])
        if target is None:
            continue  # 目标文件验不了,宁少算
        lines = target.read_text(encoding="utf-8").splitlines()
        if lineno > len(lines):
            problems.append(
                f"{ats[0]}: 新增行号引用 {ref} 越界(文件共 {len(lines)} 行)——"
                "改成函数名/小节名,不带行号")
            continue
        content = lines[lineno - 1].strip()
        if not content or content.startswith("#"):
            problems.append(
                f"{ats[0]}: 新增行号引用 {ref} 指向空行/注释行——"
                "改成函数名/小节名,不带行号")
    return problems


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="文档/注释行号引用门(只拦新增)")
    parser.add_argument("--update-baseline", action="store_true",
                        help="重写基线文件为当前全部引用(PR 说明需写明)")
    args = parser.parse_args(argv)

    refs = collect_refs()
    if args.update_baseline:
        BASELINE.write_text(
            json.dumps({"refs": sorted(refs)}, ensure_ascii=False, indent=1,
                       sort_keys=True) + "\n", encoding="utf-8")
        print(f"baseline updated: {len(refs)} refs -> {BASELINE.name}")
        return 0

    baseline = set(json.loads(BASELINE.read_text(encoding="utf-8"))["refs"]) \
        if BASELINE.exists() else set()
    new_refs = {r: ats for r, ats in refs.items() if r not in baseline}
    problems = check_new_refs(new_refs)
    if problems:
        for p in problems:
            print(f"lineno-gate RED: {p}", file=sys.stderr)
        print(f"check_lineno_refs: {len(problems)} red (新增行号引用 {len(new_refs)} 条)",
              file=sys.stderr)
        return 1
    print(f"check_lineno_refs: ok (存量 {len(refs)} 条,新增 {len(new_refs)} 条)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
