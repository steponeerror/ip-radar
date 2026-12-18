#!/usr/bin/env python3
r"""resolve_changelog_keep_both.py — doc/CHANGELOG.md 冲突块「两侧都保留」解法(#1337 迁入 scripts/)。

出处:主检出 dev/resolve_changelog_keep_both.py(untracked,2026-12-16 教训⑥;#1337 工单
迁成受管脚本,dev/ 原件留待主会话处置)。规则:CHANGELOG 顶部「新增」段的冲突块一律
「HEAD 侧在前、master 侧在后」两侧都保留,然后过结构闸(check_changelog_structure.py)。
只处理 CHANGELOG;别的文件冲突留给人工(merge_pr.py 的退出 4 分支)。

用法:在有冲突的工作树/仓根下跑:python3 scripts/resolve_changelog_keep_both.py
退出码:0 = 无冲突或已解;1 = 解后仍残留标记(不应发生,断言兜底)。
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

P = "doc/CHANGELOG.md"


def main() -> int:
    s = Path(P).read_text(encoding="utf-8")
    n = len(re.findall(r"^<<<<<<< ", s, re.M))
    if n == 0:
        print("no conflict markers in CHANGELOG")
        return 0
    s2 = re.sub(
        r"<<<<<<< HEAD\n(.*?)=======\n(.*?)>>>>>>> [^\n]+\n",
        lambda m: m.group(1) + m.group(2),
        s,
        flags=re.S,
    )
    if "<<<<<<<" in s2:
        print("unresolved markers remain after keep-both pass")
        return 1
    Path(P).write_text(s2, encoding="utf-8")
    print(f"resolved {n} hunk(s) keep-both")
    return 0


if __name__ == "__main__":
    sys.exit(main())
