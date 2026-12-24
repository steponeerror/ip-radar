#!/usr/bin/env python3
"""check_changelog_structure.py — CHANGELOG.md 结构闸(只读,issue #1207)。

起因(2026-12-16 合并波复盘,两张 PR 各踩一次):
- PR #1195(#1192)手工解冲突把「### 修复 Fixed」头取成了文件里最后一个,
  两条条目落进 v1.1.0(2026-08-21)老版本段(f71dbe23 改回);
- PR #1200(#1169)在 Unreleased 顶上新开第二个「### 变更 Changed」。

规则(退出码 0 = 绿,1 = 红,红时逐条 `file:line` 点名):

R1 同段同名小节:Unreleased 段里 Keep a Changelog 的六个小节名
   (新增 Added / 变更 Changed / 调整 Changed / 修复 Fixed / 移除 Removed /
   安全 Security / 弃用 Deprecated)各最多出现一个 `###` 头。**只管 Unreleased**:历史已发布
   段(v2.0.0 起的几版)本来就按主题多次列「新增 Added」,是既有排版事实,
   本票不追溯;合并热点全在 Unreleased 顶部。
R2 条目日期晚于上方版本段日期:已发布段标题带 `— YYYY-MM-DD`。段内条目
   (`- ` 开头行)标注的日期若晚于「文件中上方最近一个带日期版本段」的日期,
   说明这条属于更新的版本(文件新的在上),即 #1195 的落错段形态
   (重复小节规则看不见,因为落进去的段恰好只有一个「修复 Fixed」头)。
   文件最顶上的带日期段上方没有别的带日期段,改比「本段自己的日期」
   (2026-12-16 评审 P2-1:master 头 v2.1.0 — 2026-12-12 段内条目日期
   最大 12-12,无一晚于段日期,收紧后 master 仍绿)。
   中间的段不比所在段日期:v1.4.2(10-09)里有 6 条 10-11 的历史回填,
   严格比会误红;只比「上方段日期」时这类回填绿。跳过不比日期的:
   Unreleased 段、无日期的条目,以及不带日期又不是 Unreleased 的段
   (如发版前先写 `## v2.2.0` 还没填日期;2026-12-16 评审 P2-2 起
   该段上方段日期置空,条目不沿用旧段日期,宁少算)。
R3 冲突标记(2026-12-17 评审 #1252 起):行首 `<<<<<<<`、`>>>>>>>`,
   或孤行 `=======`(恰好七个等号独占一行)。带标记的提交不进 master,
   也堵住 post-merge 钩子误 amend 已推提交的二阶路径的源头。
R5 同一版本头全文件唯一(#1396,2026-12-18):`## Unreleased`、`## [x.y.z]`
   等版本段头(去方括号归一后)全文件只许出现一次。起因 = PR #1394 评审
   P3-3:手工解冲突把 `## Unreleased` 插坏成两份时,两段各自只有一套小节、
   一套条目,R1/R4 段内查重全部失效——每段各查各的,重复头本身没人看。
   故本条是全文件级查重,不看段内。
R4 Unreleased 内条目标题查重(#1272,2026-12-17):同一段里同一个
   `**…(#NNNN…)**` 条目标题(加粗头部整体,含工单号)出现两次即红——
   中英两条标题不同,各一次是正常形态;同标题重复出现(如 #1197 那次
   解冲突把整条贴了两遍,一对带纪元指纹句、一对不带)是重复粘贴。

R6 同一行内粘住的重复正文(#1934,2026-12-24):两条形态——
   ① 行内出现两段完全相同的长子串(≥ _DUP_SPAN 字,阈值与余量依据见
      _DUP_SPAN 处注释);② 同一工单编号一行出现两次且其后 _PR_TAIL 字
      逐字相同。R4 只拿每行第一个加粗标题当键,看不见行内后半段粘住的
      残句(起因 = review-1923.md P1-1 引的解冲突现场行)。

工单提到的「同一条件目中英两条要相邻」第一版不做(工单允许),此处写明。

跑法(仓根或传任意路径;不传参数时按脚本位置找 doc/CHANGELOG.md,
2026-12-17 评审 P0 起不再依赖 cwd——CI backend job 在 backend/ 下跑):
    python3 scripts/check_changelog_structure.py doc/CHANGELOG.md
    git show <sha>:doc/CHANGELOG.md > /tmp/cl.md && \
        python3 scripts/check_changelog_structure.py /tmp/cl.md
只读诊断模式(2026-12-24 评审 P2-2:阈值声明可证伪的口径,不出问题表、
恒退 0;退出前打印全文最长重复子串前三名,行号 1 起):
    python3 scripts/check_changelog_structure.py --max-repeat [路径]
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

# Keep a Changelog 六个小节名(与 doc/CHANGELOG.md 现用写法逐字一致)。
# 「调整 Changed」是历史段的既有写法(v2.0.0 段、v1.4.2 段在用),
# 2026-12-16 评审 P2-3 起同样进查重清单。
_CANONICAL = (
    "新增 Added",
    "变更 Changed",
    "调整 Changed",
    "修复 Fixed",
    "移除 Removed",
    "安全 Security",
    "弃用 Deprecated",
)

_SECTION = re.compile(r"^## (.+?)\s*$")
_SUBSECTION = re.compile(r"^###\s+(.+?)\s*$")
# 版本段标题尾部日期:`## v2.1.0 — 2026-12-12`(破折号两侧空格数不限)。
_SECTION_DATE = re.compile(r"[-–—]\s*(\d{4}-\d{2}-\d{2})\s*$")
# 条目行里的标注日期:括号式 `(...2026-12-16)` 或逗号式 `, 2026-12-16)`。
_ENTRY_DATE = re.compile(r"(\d{4}-\d{2}-\d{2})")
# R3 冲突标记:行首两头,或孤行恰好七个等号(2026-12-17 评审⑥照实写:恰好
# 七个等号独占一行就红——git 标准冲突分隔符,但 markdown 里它也是合法的
# 标题下划线写法;有意取舍,宁可偶尔误红也不放过半解状态)。
_MARKER_HEAD = re.compile(r"^(<<<<<<<|>>>>>>>)")
_MARKER_LONE_EQ = re.compile(r"^=======$")
# R4 条目标题(加粗头部整体):`**标题(#123,日期)**`——以整段标题为键,
# 中英两条标题不同不互撞;同标题两次即红(#1272)。
_ENTRY_HEADING = re.compile(r"\*\*[^*]+\*\*")
# R5 版本头归一:`## [Unreleased]` / `## [2.0.0] — 2026-12-08` 官方写法里的
# 方括号去掉后再查重,与无括号写法同一把尺(P2-3 同思路)。
_SECTION_KEY = re.compile(r"[\[\]]")
# R6 同一行内粘住的重复正文(#1934):合并 / 冲突处理可能把一行前半段粘住
# 重复一遍再接后半段,R4 只拿每行第一个加粗标题当键,看不见它。两条形态:
# ① 行内出现两段完全相同的长子串,判红线 = 行内最长重复子串 ≥ _DUP_SPAN。
#    合法行内重复的实测口径 = --max-repeat 开关;2026-12-24 对 446 个 touch
#    过 doc/CHANGELOG.md 的历史提交逐版量(全文最长 75 字,行内重复判定 0
#    命中;裁定 M ≤ 85 → 保持 100),读数见工作日志
#    docs/reports/2026-12-20-batch-1200/work-log-changelog-gate.md。
# ② 同一工单编号一行出现两次且其后紧跟 _PR_TAIL 字逐字相同(尾随不同即
#    不红,合法的多次引用不误伤;子串长度阈值盖不住这种短重复)。
_DUP_SPAN = 100
_PR_TAIL = 20
_PR_NUM = re.compile(r"#\d+")


def _repeated_fragment(line: str) -> str | None:
    """R6①:行内出现过两段完全相同的 _DUP_SPAN 字子串则返回其中一段。"""
    if len(line) < _DUP_SPAN * 2:
        return None
    seen: set[str] = set()
    for j in range(len(line) - _DUP_SPAN + 1):
        frag = line[j : j + _DUP_SPAN]
        if frag in seen:
            return frag
        seen.add(frag)
    return None


def _longest_repeated_length(line: str) -> int:
    """行内最长重复子串长度(二分窗长 + 滑窗集合,与 _repeated_fragment 同判据)。"""
    n = len(line)

    def has(L: int) -> bool:
        seen: set[str] = set()
        for j in range(len(line) - L + 1):
            frag = line[j : j + L]
            if frag in seen:
                return True
            seen.add(frag)
        return False

    lo, hi = 0, n // 2
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if has(mid):
            lo = mid
        else:
            hi = mid - 1
    return lo


def _pr_num_pasted(line: str) -> str | None:
    """R6②:同一工单编号一行出现两次且尾随 _PR_TAIL 字逐字相同则返回摘录。"""
    tails: dict[str, list[str]] = {}
    for m in _PR_NUM.finditer(line):
        tails.setdefault(m.group(0), []).append(line[m.end() : m.end() + _PR_TAIL])
    for num, after in tails.items():
        if len(after) > len(set(after)):
            return f"{num} 后接「{after[0]}」出现两次"
    return None


def check_text(text: str) -> list[str]:
    """返回问题列表(每条已含行号,不含文件名)。无问题返回空表。"""
    problems: list[str] = []
    section = ""  # 当前段标题原文;"" = 文件头(第一个 ## 之前)
    prev_dated: str | None = None  # 本段上方最近一个带日期版本段的日期(新的在上)
    above_date: str | None = None  # 当前段条目要比对的「上方段日期」
    unreleased = False
    seen_subsections: dict[str, int] = {}
    seen_entry_issues: dict[str, int] = {}  # R4:工单号 → 首现行
    seen_sections: dict[str, tuple[int, int]] = {}  # R5:归一版本头 → (首现行, 已见次数)

    for lineno, line in enumerate(text.splitlines(), 1):
        if _MARKER_HEAD.match(line) or _MARKER_LONE_EQ.match(line):
            problems.append(
                f"{lineno}: 文件里残留冲突标记 —— 带标记的提交不进 master,"
                "请先解冲突再提交"
            )
            continue
        # R6(#1934):行内粘住的重复正文,任何形态的行都查(残句不挑小节)。
        frag = _repeated_fragment(line)
        if frag is not None:
            problems.append(
                f"{lineno}: 同一行内粘住了重复正文(重复片段 ≥{_DUP_SPAN} 字,"
                f"如「{frag[:40]}…」)—— 多半是解冲突 / 合并时把前半段粘住又"
                "接了一遍后半段,删掉多余的那段"
            )
        pasted = _pr_num_pasted(line)
        if pasted is not None:
            problems.append(
                f"{lineno}: 同一行内同一工单编号粘住重复({pasted})—— "
                "行内重复正文,删掉多余的那段"
            )
        m = _SECTION.match(line)
        if m:
            section = m.group(1).strip()
            # `## Unreleased` 与 Keep a Changelog 官方的 `## [Unreleased]`
            # 两种写法都认(P2-3:只认前者时官方写法让 R1 静默失效)。
            unreleased = section.lstrip("[").rstrip("]") == "Unreleased"
            # R5(#1396):版本头归一(去方括号)后全文件查重。同一版本
            # 头出现两次即红,#1394 那次插坏(两份 Unreleased)R1/R4 都
            # 看不见——它们只在段内查重。
            key = _SECTION_KEY.sub("", section)
            first = seen_sections.get(key)
            if first is not None:
                # 次数记真实值(评审 P3-1):同一头第三次出现时不再写死「2 次」。
                seen_sections[key] = (first[0], first[1] + 1)
                total = first[1] + 1
                problems.append(
                    f"{lineno}: 版本头「## {section}」第二次出现"
                    f"(第一次在第 {first[0]} 行)—— 同一版本头全文件只许一个，"
                    f"本文件 {key} 出现 {total} 次，"
                    "多半是解冲突时插坏了，请把两段并成一段"
                )
            else:
                seen_sections[key] = (lineno, 1)
            seen_subsections = {}
            seen_entry_issues = {}
            dm = _SECTION_DATE.search(section)
            if dm:
                # 本段条目仍要和「上方段」比(prev_dated 此刻还没被本段覆盖);
                # 文件最顶上的带日期段没有上方段,退回比本段自己的日期
                # (P2-1:否则整条 R2 对最顶段静默失效)。比完再把本段日期
                # 变成后续段的「上方段」。
                above_date = prev_dated if prev_dated is not None else dm.group(1)
                prev_dated = dm.group(1)
            else:
                # 无日期又不是 Unreleased 的段(如发版前先写 ## v2.2.0 还没填
                # 日期):置空上方段日期,该段条目不沿用旧段日期进 R2
                # (宁少算,2026-12-16 评审 P2-2)。
                above_date = None
            continue

        sub = _SUBSECTION.match(line)
        if sub and unreleased:
            name = sub.group(1).strip()
            if name in _CANONICAL:
                first = seen_subsections.get(name)
                if first is not None:
                    problems.append(
                        f"{lineno}: Unreleased 段里「### {name}」第二次出现"
                        f"(第一次在第 {first} 行)—— 同一版本段同名小节只许一个,"
                        "请把条目并进已有的小节"
                    )
                else:
                    seen_subsections[name] = lineno
            continue

        if unreleased and line.lstrip().startswith("- "):
            hm = _ENTRY_HEADING.search(line)
            if hm:
                title = hm.group(0)
                first = seen_entry_issues.get(title)
                if first is not None:
                    problems.append(
                        f"{lineno}: Unreleased 段里条目标题 {title[:40]}… 第二次出现"
                        f"(第一次在第 {first} 行)—— 同一条目在 Unreleased 里只许"
                        "中英一对,再出现即重复条目,删掉多余的那对"
                    )
                else:
                    seen_entry_issues[title] = lineno

        if above_date and not unreleased and line.lstrip().startswith("- "):
            for date in _ENTRY_DATE.findall(line):
                if date > above_date:
                    problems.append(
                        f"{lineno}: 条目日期 {date} 晚于上方版本段日期 {above_date}"
                        " —— 条目属于更新的版本段,多半是解冲突时落错了段,"
                        "请移回对应版本段"
                    )
                    break  # 同一行报一次即可(中英各一条是两行)
    return problems


def main(argv: list[str]) -> int:
    # 只读诊断模式(2026-12-24 评审 P2-2):每行量最长重复子串,报全文前三名,
    # 恒退 0——给 _DUP_SPAN 阈值一个可重跑的实测口径,不出问题表。
    if "--max-repeat" in argv[1:]:
        paths = [Path(p) for p in argv[2:] if p != "--max-repeat"] or [
            Path(__file__).resolve().parent.parent / "doc/CHANGELOG.md"
        ]
        for path in paths:
            try:
                text = path.read_text(encoding="utf-8")
            except OSError as exc:
                print(f"{path}: 读不了({exc})", file=sys.stderr)
                return 2
            top: list[tuple[int, int, str]] = []  # (长度, 行号, 片段开头)
            for lineno, line in enumerate(text.splitlines(), 1):
                best = _longest_repeated_length(line)
                if best > 0:
                    top.append((best, lineno, line))
            top.sort(key=lambda t: t[0], reverse=True)
            print(f"{path}: 最长行内重复子串前三名(阈值 _DUP_SPAN={_DUP_SPAN})")
            for length, lineno, line in top[:3]:
                print(f"  {length} 字 (行 {lineno}): {line[:60]}")
        return 0

    # 缺省按脚本位置定位仓根的 doc/CHANGELOG.md(2026-12-17 评审 P0:CI backend
    # job 的 cwd 是 backend/,相对 cwd 的路径会「读不了」退出 2;与
    # check_source_counts.py:66 同写法)。
    default = Path(__file__).resolve().parent.parent / "doc/CHANGELOG.md"
    paths = [Path(p) for p in argv[1:]] or [default]
    problems: list[str] = []
    for path in paths:
        try:
            text = path.read_text(encoding="utf-8")
        except OSError as exc:
            print(f"{path}: 读不了({exc})", file=sys.stderr)
            return 2
        problems.extend(f"{path}:{p}" for p in check_text(text))
    if problems:
        for p in problems:
            print(p, file=sys.stderr)
        print(f"check_changelog_structure: {len(problems)} 处结构问题", file=sys.stderr)
        return 1
    print("check_changelog_structure: ok")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
