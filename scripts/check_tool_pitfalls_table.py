#!/usr/bin/env python3
r"""踩坑表结构闸:docs/agents/tool-pitfalls.md 的新行必须落在表格里。

用法:
  check_tool_pitfalls_table.py [--docs <文档仓根>] [--staged] [--self-test]

为什么(2026-12-25 correct,#2005 错类 4):表末「维护规矩」写明「新行加在表格末尾、出处说明之前,
别追加在文件尾」,可 2026-12-19 ~ 12-20 有 7 行、12-23 ~ 12-24 又有 5 行被追加到出处说明后面——
渲染时不进表格,新会话查表查不到。同一个坑第二次出现,光靠写在表里的规矩拦不住,这里立一道门。

规则:从表头 `| 症状 | 修法 | 判例日期 + 出处 |` 起到第一个非表格行为止是表;每个表格行只许 4 个未转义的竖线
(三列;单元格里的竖线写 `\|`,反引号里也要转义,不然后面的列错位——2026-12-25 盘点时第 25 / 35 行就是);
表后只允许两段——「出处说明」一段、「维护规矩」一段(各一行),此外任何非空行都红:以 `|` 开头的是掉在表外的行,
以 `- ` 开头的是没进表的条目。报错写行号和该怎么做。

- --docs <根>:文档仓根(缺省 = 本文件上两级的 docs/,主检出里它是嵌套私有仓;工作树里没有就退 0 跳过)。
- --staged:只在 `agents/tool-pitfalls.md` 出现在暂存区时才查(给文档仓的 pre-commit 钩子用;cwd = 文档仓)。
- --self-test:拿两段合成文本证红证绿(好文本退 0、坏文本退 1 并点出行号),给 CI 步先跑。
退出码:0 = 绿或跳过;1 = 红;2 = 用法错。
"""
import argparse
import pathlib
import re
import subprocess
import sys

DEFAULT_DOCS = pathlib.Path(__file__).resolve().parent.parent / "docs"
REL = "agents/tool-pitfalls.md"
ALLOWED_AFTER = ("出处说明", "维护规矩")


def check_text(text: str) -> list[str]:
    """返回问题清单(空 = 绿)。每个元素是一行报错,带 1 起的行号。"""
    lines = text.split("\n")
    try:
        start = next(i for i, ln in enumerate(lines) if ln.startswith("| 症状 |"))
    except StopIteration:
        return ["找不到表头 `| 症状 | 修法 | 判例日期 + 出处 |`,表结构坏了"]
    i = start
    while i < len(lines) and lines[i].startswith("|"):
        i += 1
    problems = []
    # 表格行只该有 4 个未转义的竖线(三列);多出来的会把单元格切开、后面的列错位(2026-12-25 盘点时
    # 第 25 / 35 行就是这样,命令里的 `| tail` 没转义)。单元格里的竖线写成 \| ,渲染时仍是 |。
    for j in range(start + 2, i):
        n = len(re.findall(r"(?<!\\)\|", lines[j]))
        if n != 4:
            problems.append(f"第 {j + 1} 行:表格行有 {n} 个竖线(应为 4 个,三列)——单元格里的竖线要写成 \\| "
                            f"(反引号里也要转义),不然这一行后面的列会错位")
    seen_paras = []
    for j in range(i, len(lines)):
        ln = lines[j]
        if not ln.strip():
            continue
        head = next((p for p in ALLOWED_AFTER if ln.startswith(p)), None)
        if head is not None and head not in seen_paras:
            seen_paras.append(head)
            continue
        if ln.startswith("|"):
            problems.append(f"第 {j + 1} 行:表格行掉在表外(表格在第 {j} 行之前就结束了)——新行要加在表格末尾、"
                            f"「出处说明」之前,和上一行紧挨着,中间不留空行")
        else:
            problems.append(f"第 {j + 1} 行:表外多出内容——新坑要写成表格行(`| 症状 | 修法 | 判例日期 + 出处 |` 三列)"
                            f"加在表格末尾,不要追加在「维护规矩」后面")
    return problems


GOOD = "\n".join([
    "# 工具坑清单",
    "",
    "说明一段。",
    "",
    "| 症状 | 修法 | 判例日期 + 出处 |",
    "| --- | --- | --- |",
    "| a | b | c |",
    "| d | e | f |",
    "",
    "出处说明:某某。",
    "维护规矩:某某。",
])

BAD = GOOD + "\n- 2026-12-24 又一条追加在文件尾的坑\n| 掉在外面的一行 | x | y |"
BAD_PIPES = GOOD.replace("| a | b | c |", "| a | `x | y` | c |")


def self_test() -> int:
    ok = check_text(GOOD)
    bad = check_text(BAD)
    pipes = check_text(BAD_PIPES)
    if ok or len(bad) != 2 or "第 12 行" not in bad[0] or "第 13 行" not in bad[1] \
            or len(pipes) != 1 or "第 7 行" not in pipes[0] or "5 个竖线" not in pipes[0]:
        print("self-test 失败:", {"good": ok, "bad": bad, "pipes": pipes}, file=sys.stderr)
        return 1
    print("check_tool_pitfalls_table: self-test ok")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--docs", default=str(DEFAULT_DOCS))
    ap.add_argument("--staged", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    a = ap.parse_args()
    if a.self_test:
        return self_test()
    docs = pathlib.Path(a.docs)
    target = docs / REL
    if not target.exists():
        print(f"check_tool_pitfalls_table: 没有 {target}(工作树没有嵌套文档仓),跳过")
        return 0
    if a.staged:
        r = subprocess.run(["git", "diff", "--cached", "--name-only"], capture_output=True, text=True, cwd=str(docs))
        if r.returncode != 0:
            print(f"check_tool_pitfalls_table: 读暂存区失败:{r.stderr.strip()}", file=sys.stderr)
            return 2
        if REL not in r.stdout.split():
            return 0
    problems = check_text(target.read_text(encoding="utf-8"))
    if problems:
        print(f"check_tool_pitfalls_table: {target} 结构红({len(problems)} 处):", file=sys.stderr)
        for p in problems:
            print("  " + p, file=sys.stderr)
        return 1
    print(f"check_tool_pitfalls_table: ok({target})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
