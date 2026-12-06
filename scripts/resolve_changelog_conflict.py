#!/usr/bin/env python3
"""CHANGELOG.md 两路合并冲突一键解:两边条目都留,本分支(ours)在前。

为什么要有它(2026-12-05/06 运维批实测):每次合并都在 `### 变更 Changed`
顶部各加中英两条,并 master 时几乎必冲突;手工解十几次,口径只有一种
——两边都留、新合入的在前。本脚本把这一口径固化,解错的风险从
「每次手改」降到「脚本有单测」。

只认两路冲突块(`<<<<<<<` / `=======` / `>>>>>>>`),即 git 的缺省
merge 风格;diff3 / zdiff3 风格多出的 `|||||||` 块说明.mergegitattributes
或 merge.conflictStyle 变了,脚本拒绝处理(退出码 2),避免把 base 段
也当成条目留下来。

用法(仓根):
    python3 scripts/resolve_changelog_conflict.py CHANGELOG.md

退出码:0 = 解了至少一块;1 = 一块都没有(文件原样不动);2 = 遇到
不认识的冲突风格或解完后仍有标记(文件原样不动,先写临时文件再替换)。
"""

from __future__ import annotations

import pathlib
import re
import sys

# 两路块:ours 段、theirs 段都非贪婪匹配,逐块处理。
_TWO_WAY = re.compile(
    r"<<<<<<< [^\n]*\n(.*?)=======\n(.*?)>>>>>>> [^\n]*\n", re.S
)
_MARKERS = ("<<<<<<<", "|||||||", "=======", ">>>>>>>")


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
        print("usage: resolve_changelog_conflict.py CHANGELOG.md", file=sys.stderr)
        return 2
    path = pathlib.Path(argv[1])
    original = path.read_text(encoding="utf-8")
    if "|||||||" in original:
        print(
            f"{path}: 发现 diff3/zdiff3 风格的 `|||||||` 块,不是两路冲突;"
            "请先统一 merge.conflictStyle=merge 再跑",
            file=sys.stderr,
        )
        return 2
    resolved, n = resolve_text(original)
    if n == 0:
        print(f"{path}: 没有冲突块,不动", file=sys.stderr)
        return 1
    if any(m in resolved for m in _MARKERS):
        print(f"{path}: 解完后仍有冲突标记,不动(请手工看)", file=sys.stderr)
        return 2
    tmp = path.with_name(path.name + ".resolve-tmp")
    tmp.write_text(resolved, encoding="utf-8")
    tmp.replace(path)
    print(f"resolved {n} block(s) in {path}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
