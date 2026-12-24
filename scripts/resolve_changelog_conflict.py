#!/usr/bin/env python3
"""CHANGELOG.md 两路合并冲突一键解:两边条目都留,本分支(ours)在前。

为什么要有它(2026-12-05/06 运维批实测):每次合并都在 `### 变更 Changed`
顶部各加中英两条,并 master 时几乎必冲突;手工解十几次,口径只有一种
——两边都留、新合入的在前。本脚本把这一口径固化,解错的风险从
「每次手改」降到「脚本有单测」。

只认两路冲突块(`<<<<<<<` / `=======` / `>>>>>>>`),即 git 的缺省
merge 风格;diff3 / zdiff3 风格多出的 `|||||||` 段会让解后的文本残留
冲突标记,脚本同样拒绝落盘(退出码 2),避免把 base 段也当成条目
留在 CHANGELOG 里。残留判断按行首匹配(#1960,2026-12-24):正文
中间字面写着标记(如 CHANGELOG #1494 条目里的反引号 `|||||||`)
不是标记,不挡落盘;块匹配正则同样锚定行首——theirs 条目正文里的
行中字面 `>>>>>>> ` 不再截断匹配;口径与 check_conflict_markers.py
的 scan_text 一致(有对照测试钉住)。

用法(仓根):
    python3 scripts/resolve_changelog_conflict.py doc/CHANGELOG.md

退出码:0 = 解了至少一块;1 = 一块都没有(文件原样不动);2 = 遇到
不认识的冲突风格或解完后仍有标记(文件原样不动,先写临时文件再替换);
3 = 解完但 check_changelog_structure.py 结构检查红了——此时文件已经
解好落盘,与 1/2 的「文件原样不动」不同;重复小节 / 条目落错段
都要人回头改,不能让脚本替你把冲突「解」成结构错误(#1207,
2026-12-16 起,解完自动跑一遍)。
"""

from __future__ import annotations

import importlib.util
import pathlib
import re
import sys

# 两路块:ours 段、theirs 段都非贪婪匹配,逐块处理;三处标记都锚定行首
# (#1960 评审 P1,2026-12-24):不锚行首时,theirs 条目正文里的行中字面
# `>>>>>>> ` 会提前截断懒惰匹配——git 的真闭合标记行残留在解后文本里,更
# 糟的是真闭合行连同前面的正文被替换吃掉,输出静默损坏而 rc 仍是 0;
# re.M 让 ^ 逐行生效。
_TWO_WAY = re.compile(
    r"^<<<<<<< [^\n]*\n(.*?)^=======\n(.*?)^>>>>>>> [^\n]*\n", re.S | re.M
)
# 行首标记口径与 check_conflict_markers.py 的 scan_text 一致(#1960):
# 正文中间的字面写法(如 CHANGELOG #1494 条目里的反引号 `|||||||`)不算。
_OPEN_LINE_MARKS = ("<<<<<<< ", ">>>>>>> ", "||||||| ")
_SEP_LINE = "======="


def _marker_lines(text: str) -> list[str]:
    """返回解后文本里的行首冲突标记(每处一段截断原文)。

    行首 `<<<<<<< `/`>>>>>>> `/`||||||| `(diff3 段)直接算;孤行
    `=======` 只在文本里已有开标记时才算(markdown setext 标题与
    `====` 分隔线合法,宁少算)。这一支与 scan_text 字面同形,只为
    口径一致;`has_open` 为真时开标记本身已入列,所以孤行 `=======`
    对退出码没有额外影响(#1960 评审 P3)。
    """
    lines = text.splitlines()
    has_open = any(line.startswith(_OPEN_LINE_MARKS) for line in lines)
    return [
        line[:12]
        for line in lines
        if line.startswith(_OPEN_LINE_MARKS)
        or (line.rstrip("\r") == _SEP_LINE and has_open)
    ]


def resolve_text(text: str) -> tuple[str, int]:
    """返回(解后的文本, 解掉的块数)。一块都没有原样返回。

    顺序:ours 在前、theirs 在后——并 master 时 ours = 本分支的新条目,
    theirs = master 上刚合入的条目;CHANGELOG 惯例新的在上,而本分支
    尚未合入,算更新的那条。
    """
    blocks = _TWO_WAY.findall(text)
    if not blocks:
        return text, 0
    out = _TWO_WAY.sub(lambda m: m.group(1) + m.group(2), text)
    return out, len(blocks)


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print("usage: resolve_changelog_conflict.py doc/CHANGELOG.md", file=sys.stderr)
        return 2
    path = pathlib.Path(argv[1])
    original = path.read_text(encoding="utf-8")
    resolved, n = resolve_text(original)
    if n == 0:
        print(f"{path}: 没有冲突块,不动", file=sys.stderr)
        return 1
    hits = _marker_lines(resolved)
    if hits:
        hint = (
            "(残留 `|||||||` = diff3/zdiff3 风格,请先统一 "
            "merge.conflictStyle=merge)"
            if any(h.startswith("||||||| ") for h in hits)
            else ""
        )
        print(f"{path}: 解完后仍有冲突标记,不动(请手工看){hint}", file=sys.stderr)
        return 2
    tmp = path.with_name(path.name + ".resolve-tmp")
    tmp.write_text(resolved, encoding="utf-8")
    tmp.replace(path)
    print(f"resolved {n} block(s) in {path}")

    # #1207:解完跑一遍结构检查(同目录,importlib 按文件路径载入,脚本可单跑)。
    checker = pathlib.Path(__file__).with_name("check_changelog_structure.py")
    spec = importlib.util.spec_from_file_location("check_changelog_structure", checker)
    assert spec is not None and spec.loader is not None
    ccs = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(ccs)
    structure_problems = ccs.check_text(resolved)
    if structure_problems:
        for p in structure_problems:
            print(f"{path}:{p}", file=sys.stderr)
        print(
            "resolve_changelog_conflict: 解完但结构检查红(见上),请手工并小节/移条目",
            file=sys.stderr,
        )
        return 3
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
