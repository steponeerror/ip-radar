#!/usr/bin/env python3
r"""check_lineno_refs.py — 文档/注释行号引用门(correct 技能第三刀,类 4 层②门,T2 升级版)。

背景(docs 仓 reviews/2026-12-17-correct/01-mistake-classes.md 类 4):
- 118f65c3e(#1223)README 行号笔误 `:105-108` → `:106-:109`;
- f37aaede0(#1197 复核)退路注释写死行号「IP 行批 :248/:290」会漂;
- d349f3275(#1192)行号注释错。

策略(#1287/T2,所有者 2026-12-17 点头:语义从「只红坏引用」改为
「新增一律红带豁免」):
- 扫描面:doc/*.md、backend/tests/README.md、deploy/*.md 整行;scripts/*.py
  与 backend/ipdb/**/*.py 只取注释(# 与 docstring),字符串字面量不扫;
  frontend/src/**/*.{ts,tsx} 与 ops/**/*.{ts,tsx,js,mjs} 只取注释
  (整行 //、行尾 //、块注释 /* */),字符串不扫——各通道都不扫字符串,宁少算。
- 引用形态两类:
  ① 带文件名:REF_RE,目标扩展名白名单 py|md|ts|tsx|js|mjs(T2 第 2 步扩面;
     不放开成 \w+,否则 4.5:1、127.0.0.1:8000 这类数字扩展名假命中进基线,
     盘点实测 500 命中里 73 处是这类,facts-T2-lineno-inventory.md §1b);
  ② 不带文件名的裸行号:BARE_RE。`:NNN`、`:NNN-NNN`、`:NNN-:NNN` 收
     (118f65c3e 就是 `:106-:109` 写法);`:NNN/:NNN` 也收(f37aaede0 写法)。
     `行 NNN`、`LNNN` 不收——盘点 141 处抽样误报率 ~100%(facts 包 §2)。
- 语义:基线外引用(基线没有的引用串,或同文件内出现次数超出基线次数;
  引用挪到另一个文件也算新增——基线按文件嵌套,新文件里就是新键)
  **一律红**,不论目标行好坏;豁免 = 同一行带「行号引用豁免」标记
  (md 用 <!-- … -->、py 用 #、js/ts 用 //,字段:理由 · 到期 YYYY-MM-DD ·
  批准 人)。缺任一字段红;到期日早于当天红,提示重新核对。门只查字段在
  不在与日期,批没批准靠评审。
- 基线 scripts/check_lineno_refs_baseline.json 第二版(scope=2):按引用所在
  文件嵌套 {文件: {引用串: 出现次数}},键从裸文件名升级成仓内相对路径
  (计划 §2 第 5 步 / 1251-5 同名文件撞键)。--base-ref 腿:头上 (文件,引用)
  键集合是远端基线的子集且每个键次数不大于远端;两边 scope 不同就跳过子集
  比对并打一行说明(只在第一版升第二版那一次出现)。
- 目标校验(叠加在「新增一律红」上,给红行更具体的修法提示):越界、空行红;
  md 目标不按 # 判空(# 是 md 正文,T2 第 6 步);路径以仓内顶级目录名开头而
  文件不存在就红(docs/ 例外,嵌套私有仓;盘上不存在的文件谈不上未跟踪,
  存在而未跟踪的文件走正常存在性检查);裸文件名(不带 /)在仓内命中多个
  同名文件就跳过校验(判不了目标,宁少算);其余目标文件不存在 → 放过。

跑法(仓根):python3 scripts/check_lineno_refs.py          # 0=绿,1=红
            python3 scripts/check_lineno_refs.py --update-baseline
            python3 scripts/check_lineno_refs.py --base-ref refs/remotes/origin/master
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import warnings
from datetime import date
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
BASELINE = Path(__file__).resolve().parent / "check_lineno_refs_baseline.json"
BASELINE_SCOPE = 2

# 引用形态①:目标扩展名白名单(py|md 原有 + T2 新增 ts|tsx|js|mjs)。
# 白名单不是 \w+ 的原因见 docstring(数字扩展名假命中,盘点 §1b)。
REF_RE = re.compile(
    r"(?<![\w./-])((?:[\w.-]+/)*[\w.-]+\.(?:py|md|ts|tsx|js|mjs)):(\d+)(?:-(\d+))?")

# 引用形态②:不带文件名的裸行号。`:NNN-:NNN`(118f65c3e)、`:NNN-NNN`、
# `:NNN/:NNN`(f37aaede0)、单 `:NNN` 都认。前看一步:前面紧挨 \w / . / / / -
# 的不认(file.py:123 的 :123 由形态①收,12:30 这类时间、4.5:1 这类比值被挡)。
# `行 NNN`/`LNNN` 不收(盘点 §2 误报 ~100%)。
BARE_RE = re.compile(r"(?<![\w./-]):\d+(?:-(?:\d+|:\d+))?(?:/:\d+(?:-\d+)?)?")

# 豁免标记:理由 · 到期 YYYY-MM-DD · 批准 人,三个字段一个不能少。
EXEMPT_MARK = "行号引用豁免"
EXEMPT_RE = re.compile(
    EXEMPT_MARK + r":\s*([^·]+?)\s*·\s*到期\s*(\d{4}-\d{2}-\d{2})\s*·\s*批准\s*(\S.*?)\s*(?:-->)?\s*$")

DOC_GLOBS = ("doc/*.md", "backend/tests/README.md", "deploy/*.md")
# T2 第 2 步扩面:frontend/src 与 ops 的四种扩展名,只取注释。
JS_TS_DIRS = ("frontend/src", "ops")
JS_TS_EXTS = {".ts", ".tsx", ".js", ".mjs"}


class BadRefPath(Exception):
    """引用路径以仓内顶级目录名开头但文件不存在(笔误路径,T2 第 6 步)。"""


def _scan_targets() -> list[Path]:
    targets: list[Path] = []
    for pat in DOC_GLOBS:
        targets.extend(sorted(REPO.glob(pat)))
    targets.extend(sorted((REPO / "scripts").glob("*.py")))
    targets.extend(sorted((REPO / "backend" / "ipdb").rglob("*.py")))
    for d in JS_TS_DIRS:
        base = REPO / d
        if base.exists():
            targets.extend(p for p in sorted(base.rglob("*"))
                           if p.is_file() and p.suffix in JS_TS_EXTS)
    return [p for p in targets
            if p != Path(__file__) and "node_modules" not in p.parts]


def _py_text_lines(text: str) -> set[int]:
    """py 文件里注释与 docstring 所在行的 1-based 行号集合。"""
    import tokenize
    import io
    import ast

    lines: set[int] = set()
    try:
        tokens = tokenize.generate_tokens(io.StringIO(text).readline)
        for tok in tokens:
            if tok.type == tokenize.COMMENT:
                lines.add(tok.start[0])
    except (tokenize.TokenError, SyntaxError):
        pass  # 语法残缺的夹具:放过,不红(T2 第 6 步:SyntaxError 也接)
    # docstring 只认模块/类/函数首语句;其余字符串字面量(错误消息、SQL)不算
    # 引用面,宁少算。
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", SyntaxWarning)
            tree = ast.parse(text)
        for node in ast.walk(tree):
            if isinstance(node, (ast.Module, ast.ClassDef,
                                 ast.FunctionDef, ast.AsyncFunctionDef)):
                first = node.body[0] if node.body else None
                if isinstance(first, ast.Expr) and isinstance(first.value, ast.Constant) \
                        and isinstance(first.value.value, str):
                    lines.update(range(first.value.lineno, first.value.end_lineno + 1))
    except (SyntaxError, ValueError):
        pass
    return lines


def _js_comment_texts(text: str) -> dict[int, str]:
    """js/ts 文件里注释所在行 → 注释文本。整行 //、行尾 //、块注释 /* */;
    字符串(" ' ` 模板,含转义与跨行模板)里出现的 // 或 /* 不算注释。"""
    out: dict[int, str] = {}
    quote: str | None = None
    escape = False
    in_block = False
    for i, line in enumerate(text.splitlines(), 1):
        buf: list[str] = []
        j = 0
        while j < len(line):
            c = line[j]
            if quote is not None:
                if escape:
                    escape = False
                elif c == "\\":
                    escape = True
                elif c == quote:
                    quote = None
                j += 1
                continue
            if in_block:
                if line.startswith("*/", j):
                    in_block = False
                    j += 2
                    continue
                buf.append(c)
                j += 1
                continue
            if line.startswith("//", j):
                buf.append(line[j + 2:])
                break
            if line.startswith("/*", j):
                in_block = True
                j += 2
                continue
            if c in "\"'`":
                quote = c
            j += 1
        if buf:
            out[i] = "".join(buf)
    return out


def collect_refs(root: Path | None = None) -> dict[str, dict[str, list[str]]]:
    """收集全部行号引用,按引用所在文件嵌套。

    返回 {引用所在文件(仓内相对路径): {引用串: [出现位置 "文件:行"]}}。
    引用串 = 带文件名的 `path:NNN(-NNN)` 或裸行号 `:NNN(-NNN| -:NNN|/:NNN)`。
    """
    root = root or REPO
    out: dict[str, dict[str, list[str]]] = {}

    def _record(rel: str, lineno: int, line_text: str) -> None:
        found = [m.group(0) for m in REF_RE.finditer(line_text)]
        file_spans = [(m.start(), m.end()) for m in REF_RE.finditer(line_text)]
        for m in BARE_RE.finditer(line_text):
            # 形态①命中的文件引用里的 :NNN 不再按裸行号记一遍
            if not any(lo <= m.start() < hi for lo, hi in file_spans):
                found.append(m.group(0))
        if not found:
            return
        slot = out.setdefault(rel, {})
        for ref in found:
            slot.setdefault(ref, []).append(f"{rel}:{lineno}")

    for path in _scan_targets():
        rel = str(path.relative_to(root))
        text = path.read_text(encoding="utf-8")
        if path.suffix == ".py":
            ok_lines = _py_text_lines(text)
            for i, line in enumerate(text.splitlines(), 1):
                if i in ok_lines:
                    _record(rel, i, line)
        elif path.suffix == ".md":
            for i, line in enumerate(text.splitlines(), 1):
                _record(rel, i, line)
        else:
            for i, ctext in _js_comment_texts(text).items():
                _record(rel, i, ctext)
    return out


def _repo_top_dirs() -> set[str]:
    return {p.name for p in REPO.iterdir()
            if p.is_dir() and not p.name.startswith(".") and p.name != "docs"}


def _resolve_target(ref_path: str, from_file: Path) -> Path | None:
    """引用路径 → 目标文件。返回 None = 验不了(宁少算);
    抛 BadRefPath = 顶级目录开头而文件不存在(要红)。"""
    for base in (REPO, from_file.parent):
        cand = (base / ref_path).resolve()
        if cand.exists():
            return cand
    if "/" not in ref_path:
        # 裸文件名:仓内命中多个同名文件判不了目标 → 跳过校验(T2 第 6 步)
        hits = [p for p in REPO.rglob(Path(ref_path).name) if p.is_file()
                and "node_modules" not in p.parts][:2]
        return hits[0] if len(hits) == 1 else None
    top = ref_path.split("/", 1)[0]
    if top in _repo_top_dirs():
        raise BadRefPath(ref_path)
    return None


def _check_exempt(line: str) -> str | None:
    """该行是否带合规豁免标记。None = 没有标记;"" = 合规豁免;
    非空串 = 标记坏了(缺字段/过期)的红原因。"""
    if EXEMPT_MARK not in line:
        return None
    m = EXEMPT_RE.search(line)
    if m is None:
        return (f"{EXEMPT_MARK} 标记缺字段/格式不对——要三个字段:"
                "「理由 · 到期 YYYY-MM-DD · 批准 人」")
    try:
        until = date.fromisoformat(m.group(2))
    except ValueError:
        return f"{EXEMPT_MARK} 标记到期日 {m.group(2)} 解析不了(要 YYYY-MM-DD)"
    if until < date.today():
        return (f"{EXEMPT_MARK} 标记已过期({m.group(2)} 早于今天)"
                "——重新核对,引用仍需要就续期或改写成函数名/小节名")
    return ""


def check_new_refs(new_refs: dict[str, dict[str, list[str]]]) -> list[str]:
    """校验基线外引用,返回红行列表。语义(#1287):新增一律红,
    同一行带合规豁免标记才绿;红行点名每一个新的出现处。"""
    problems: list[str] = []
    for rel, refs in sorted(new_refs.items()):
        for ref, ats in sorted(refs.items()):
            if ref.startswith(":"):
                # 裸行号(无文件名):只取首个行号做提示,没有目标可校验
                ref_path = None
                lineno = int(re.match(r":(\d+)", ref).group(1))
            else:
                ref_path, tail = ref.rsplit(":", 1)
                lineno = int(tail.split("-", 1)[0])
            # 豁免检查先行:同文件内同一引用串所有出现共享同一目标,豁免判在
            # 出现行上——只要有任一出现行带合规豁免,该次出现绿;全都不豁免
            # 才继续做目标校验拚红行。BadRefPath 不能抢在豁免前红(#1287 收尾
            # 实测:夹具行带合规标记仍被「路径不存在」抢先红)。
            exemptions = {at: _check_exempt((REPO / at.rsplit(":", 1)[0])
                                            .read_text(encoding="utf-8")
                                            .splitlines()[int(at.rsplit(":", 1)[1]) - 1])
                          for at in ats}
            if any(why == "" for why in exemptions.values()):
                continue  # 至少一处合规豁免,这些出现绿
            if all(why for why in exemptions.values()):
                for at in ats:
                    problems.append(f"{at}: {exemptions[at]}(引用 {ref})")
                continue
            detail = ""
            if ref_path is None:
                pass  # 裸行号无目标文件,不做越界/空行校验
            else:
                try:
                    target = _resolve_target(ref_path, REPO / rel)
                except BadRefPath:
                    problems.append(
                        f"{ats[0]}: 基线外行号引用 {ref} 的目标路径不存在(仓内顶级目录开头)"
                        "——检查路径拼写,或改成函数名/小节名不带行号")
                    continue
                if target is not None:
                    tlines = target.read_text(encoding="utf-8").splitlines()
                    if lineno > len(tlines):
                        detail = f"(越界,文件共 {len(tlines)} 行)"
                    elif target.suffix != ".md" and not tlines[lineno - 1].strip():
                        # py 目标的 # 行是注释行,同样算没内容;md 的 # 是正文,不判空
                        # (T2 第 6 步:md 目标不按 # 判空)
                        detail = "(指向空行)"
                    elif target.suffix != ".md" and tlines[lineno - 1].strip().startswith("#"):
                        detail = "(指向注释行)"
            for at in ats:
                src_path, src_no = at.rsplit(":", 1)
                src_line = (REPO / src_path).read_text(
                    encoding="utf-8").splitlines()[int(src_no) - 1]
                why = _check_exempt(src_line)
                if why == "":
                    continue  # 合规豁免,绿
                if why:
                    problems.append(f"{at}: {why}(引用 {ref})")
                    continue
                problems.append(
                    f"{at}: 新增行号引用 {ref}{detail} 一律红(#1287 语义:行号会漂,"
                    "案底 #1223/#1197)——改成函数名/小节名,确需保留就同一行加豁免"
                    f"标记「{EXEMPT_MARK}: 理由 · 到期 YYYY-MM-DD · 批准 人」")
    return problems


def _norm_baseline(raw: dict) -> dict[str, dict[str, int]]:
    """基线归一成按文件嵌套 {文件: {引用串: 次数}}。
    第一版(scope 缺省 = 1)是扁平 {引用串: 次数}:归一进 {"": {...}} 桶,
    只用于 scope 比对与跳过说明,不参与子集比对(两边 scope 不同就跳过)。"""
    files = raw.get("files")
    if isinstance(files, dict):
        return {f: {r: int(n) for r, n in refs.items()}
                for f, refs in files.items()}
    refs = raw.get("refs", {})
    if isinstance(refs, list):
        refs = {r: 1 for r in refs}
    return {"": {r: int(n) for r, n in refs.items()}}


def load_baseline(path: Path | None = None) -> tuple[dict[str, dict[str, int]], int]:
    """返回 (嵌套基线, scope)。文件不存在 → ({}, 0)。"""
    p = path or BASELINE
    if not p.exists():
        return {}, 0
    raw = json.loads(p.read_text(encoding="utf-8"))
    return _norm_baseline(raw), int(raw.get("scope", 1))


def _git_show_base(ref: str) -> tuple[dict[str, dict[str, int]] | None, int, str]:
    """git show <ref>:scripts/check_lineno_refs_baseline.json 取基线。
    返回 (嵌套基线或 None, scope, 说明行)。取不到按没有比较对象处理
    (先例 check_patch_baseline.py)。"""
    rel = BASELINE.relative_to(REPO).as_posix()
    try:
        out = subprocess.run(
            ["git", "-C", str(REPO), "show", f"{ref}:{rel}"],
            capture_output=True, text=True, timeout=30, check=True)
        raw = json.loads(out.stdout)
        return _norm_baseline(raw), int(raw.get("scope", 1)), ""
    except (subprocess.SubprocessError, json.JSONDecodeError, KeyError, OSError) as e:
        return None, 0, f"取不到 {ref} 的基线文件({e}),跳过「基线只减不增」比对"


def check_base_subset(current: dict[str, dict[str, int]], ref: str,
                      base: dict[str, dict[str, int]] | None) -> list[str]:
    """--base-ref 腿(T2 第 5 步第二版语义):头上的 (文件,引用) 键集合是
    ref 上基线的子集,且每个键的次数不大于远端 → 绿;否则红
    (防 --update-baseline 洗白,先例 check_patch_baseline.py)。"""
    if base is None:
        return []
    cur_flat = {(f, r): n for f, refs in current.items() for r, n in refs.items()}
    base_flat = {(f, r): n for f, refs in base.items() for r, n in refs.items()}
    extra = sorted(cur_flat.keys() - base_flat.keys())
    grew = sorted(k for k in cur_flat.keys() & base_flat.keys()
                  if cur_flat[k] > base_flat[k])
    if extra or grew:
        out = [
            f"基线被改大了: {BASELINE.name} 比 {ref}"
            f"(基线只能减不能增,--update-baseline 洗白在此拦;"
            f"新增的坏引用应修掉而不是进基线,要扩基线请所有者点头并说明理由):"
        ]
        if extra:
            out.append(f"  多了 {len(extra)} 条引用:")
            out.extend(f"  {f}: {r}" for f, r in extra[:20])
        if grew:
            out.append(f"  {len(grew)} 条引用的出现次数被调大:")
            for f, r in [k for _, k in sorted(
                    ((cur_flat[k], k) for k in grew))][:20]:
                key = (f, r)
                out.append(
                    f"  {f}: {r}: 基线 {base_flat[key]} → 头上 {cur_flat[key]}")
        return out
    return []


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="文档/注释行号引用门(新增一律红带豁免)")
    parser.add_argument("--update-baseline", action="store_true",
                        help="重写基线文件为当前全部引用(PR 说明需写明)")
    parser.add_argument("--base-ref", default=None,
                        help="再取该 git ref 上的基线比对「基线只减不增」")
    args = parser.parse_args(argv)

    if args.update_baseline:
        refs = collect_refs()
        payload = {
            "scope": BASELINE_SCOPE,
            "files": {f: {r: len(ats) for r, ats in sorted(per.items())}
                      for f, per in sorted(refs.items())},
        }
        BASELINE.write_text(
            json.dumps(payload, ensure_ascii=False, indent=1, sort_keys=True) + "\n",
            encoding="utf-8")
        total = sum(len(per) for per in refs.values())
        print(f"baseline updated: scope {BASELINE_SCOPE}, "
              f"{total} refs in {len(refs)} files -> {BASELINE.name}")
        return 0

    baseline, scope = load_baseline()
    refs = collect_refs()
    flat_refs = {r: ats for per in refs.values() for r, ats in per.items()}
    notes: list[str] = []
    problems: list[str] = []
    if args.base_ref:
        base, base_scope, note = _git_show_base(args.base_ref)
        if note:
            notes.append(note)
        elif base is not None and base_scope != BASELINE_SCOPE:
            # 两边 scope 不同:跳过子集比对,打一行说明(只在第一版升第二版
            # 那一次出现,T2 第 5 步)
            notes.append(
                f"说明: {args.base_ref} 的基线是第一版(scope={base_scope}),"
                f"头上是第二版(scope={BASELINE_SCOPE}),格式不同,"
                "跳过「基线只减不增」比对(合并后 master 换成第二版即恢复比对)")
        else:
            problems.extend(check_base_subset(baseline, args.base_ref, base))
    # 基线外 = 基线没有的 (文件,引用串),或同文件内出现次数超出基线次数
    new_refs: dict[str, dict[str, list[str]]] = {}
    for f, per in refs.items():
        f_base = baseline.get(f, {})
        for r, ats in per.items():
            extra = ats[f_base.get(r, 0):]
            if extra:
                new_refs.setdefault(f, {})[r] = extra
    problems.extend(check_new_refs(new_refs))
    for n in notes:
        print(n)
    if problems:
        for p in problems:
            print(f"lineno-gate RED: {p}", file=sys.stderr)
        print(f"check_lineno_refs: {len(problems)} red "
              f"(基线 {sum(len(p_) for p_ in baseline.values())} 条,"
              f"基线外 {sum(len(p_) for p_ in new_refs.values())} 条)",
              file=sys.stderr)
        return 1
    print(f"check_lineno_refs: ok (基线 {sum(len(p_) for p_ in baseline.values())} 条,"
          f"基线外 {sum(len(p_) for p_ in new_refs.values())} 条,新增 0 条)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
