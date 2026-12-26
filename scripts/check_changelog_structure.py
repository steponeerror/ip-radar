#!/usr/bin/env python3
"""check_changelog_structure.py — CHANGELOG.md 结构闸(只读,issue #1207)。

起因(2026-12-16 合并波复盘,两张 PR 各踩一次):
- PR #1195(#1192)手工解冲突把「### 修复 Fixed」头取成了文件里最后一个,
  两条条目落进 v1.1.0(2026-08-21)老版本段(f71dbe23 改回);
- PR #1200(#1169)在 Unreleased 顶上新开第二个「### 变更 Changed」。

规则(退出码 0 = 绿,1 = 红,红时逐条 `file:line` 点名):

R1 同段同名小节:Unreleased 段里的九个小节名(Keep a Changelog 的
   新增 Added / 变更 Changed / 调整 Changed / 修复 Fixed / 移除 Removed /
   安全 Security / 弃用 Deprecated 七个,加 #2049 并段亲手并过的
   「文档 Documentation」「内部 Internal」两个,全表见 _CANONICAL)各最多出现一个 `###` 头。**只管 Unreleased**:历史已发布
   段(v2.0.0 起的几版)本来就按主题多次列「新增 Added」,是既有排版事实,
   本票不追溯;合并热点全在 Unreleased 顶部。
   小节名比对不分中英先后(#2049,2026-12-26):`### Added 新增` 与
   `### 新增 Added` 都算 Added 类——2026-12-19 起活文件实际写入英文在前,
   旧表只认中文在前,重复小节在活文件上空转。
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
R4 Unreleased 内条目标题查重(#1272,2026-12-17):同一段里同一个
   `**…(#NNNN…)**` 条目标题(加粗头部整体,含工单号)出现两次即红——
   中英两条标题不同,各一次是正常形态;同标题重复出现(如 #1197 那次
   解冲突把整条贴了两遍,一对带纪元指纹句、一对不带)是重复粘贴。
R5 同一版本头全文件唯一(#1396,2026-12-18):`## Unreleased`、`## [x.y.z]`
   等版本段头(去方括号归一后)全文件只许出现一次。起因 = PR #1394 评审
   P3-3:手工解冲突把 `## Unreleased` 插坏成两份时,两段各自只有一套小节、
   一套条目,R1/R4 段内查重全部失效——每段各查各的,重复头本身没人看。
   故本条是全文件级查重,不看段内。
R6 同一行内粘住的重复正文(#1934,2026-12-24):两条形态——
   ① 行内出现两段完全相同的长子串(≥ _DUP_SPAN 字,阈值与余量依据见
      _DUP_SPAN 处注释);② 同一工单编号一行出现两次且其后 _PR_TAIL 字
      逐字相同。R4 只拿每行第一个加粗标题当键,看不见行内后半段粘住的
      残句(起因 = review-1923.md P1-1 引的解冲突现场行)。
R7 同行第二个列表项开头(#1997,2026-12-25):Unreleased 段内某行是列表项,
   行内(剥掉反引号代码段后)再出现 `- **` 或 `- "` 开头的第二个列表项 → 红。
   起因 = PR #1995 解冲突把英文条 (#1989) 和下一条中文条 (#1985) 粘成一行
   (review-1995 P2-3),R4 只认每行第一个加粗标题、R6 只认重复正文,都看
   不见这种「两条并成一行」。裸 `- ` 不收(现网行文连字符实测必误红,见
   _SWALLOWED_ITEM 处注释);历史已发布段不查(R1/R4 同一热点口径)。
R8 Unreleased 条目中英配对(#1997,2026-12-25;基线制 2026-12-25 主会话裁):
   判法按「票号 + 内容对应」不按相邻(先全部中文再全部英文的合法排法不误
   伤;语种按开头形状判,review-2003 P1-1:含 CJK 判中文会把正文引中文词
   的英文条判错)——同一工单号集合下中文条与英文条数量相等即配成,
   多出来的一侧 = 没配成;无票号条目无法对应,也算没配成。误报防线:围栏
   代码块与引用块里的行不参与;Unreleased 只有一个非空小节时不强制(单
   条目刚起草的窗口期);R1 重复小节或 R5 重复版本头已红时整文件不叠报
   (段边界不可信,宁少算)。**基线制**:现网存量不配对条目登记在
   scripts/changelog_pairing_baseline.json(归一化哈希 = 去列表符与首尾空白
   后 sha1 前 12 位,按小节分组);基线外新增不配对条目 → 红并点名行号,
   基线内命中 → 不红,只在 --report 模式列出(基线清理另票)。基线生成:
   python3 scripts/check_changelog_structure.py --write-baseline——写入带
   棘轮(review-2003 P1-3,先例 check_lineno_refs.py check_base_subset):
   出现旧基线没有的新增哈希即拒绝(退 2)并点名条目,基线只能减不能增;
   确要扩基线带 --allow-grow "<理由>",理由打进输出留痕。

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

import hashlib
import json
import re
import sys
from pathlib import Path

# 小节名全表九个(2026-12-26 评审 P2-3 起与实数一致;#2049 并段前是
# Keep a Changelog 的七个)。
# 「调整 Changed」是历史段的既有写法(v2.0.0 段、v1.4.2 段在用),
# 2026-12-16 评审 P2-3 起同样进查重清单。
# 「文档 Documentation」「内部 Internal」是 #2049 并段(commit 5ff50f17)
# 亲手并过的两个非 Keep-a-Changelog 小节名——活文件未发版段就在用,
# 却不参与查重(2026-12-26 评审 P2-2):补进来。
_CANONICAL = (
    "新增 Added",
    "变更 Changed",
    "调整 Changed",
    "修复 Fixed",
    "移除 Removed",
    "安全 Security",
    "弃用 Deprecated",
    "文档 Documentation",
    "内部 Internal",
)

# #2049(2026-12-26):小节名比对不分中英先后——2026-12-19 起活文件实际写入
# 「英文在前」(如 `### Added 新增`),上表只认「中文在前」,R1 对活文件空转
# (未发版段 Added 出现 5 次、Changed 3 次、Fixed 3 次都没报,见事实包
# docs/reports/2026-12-26-changelog-survey/facts-towncrier.md §10)。
# 归一 = 按词集合比对:`Added 新增` 与 `新增 Added` 同属 Added 类;
# 「变更 Changed」与「调整 Changed」同属 Changed 类(历史段既有写法照旧)。
_SECTION_CLASS: dict[frozenset[str], str] = {}
for _entry in _CANONICAL:
    _en = next(t for t in _entry.split() if t[0].isascii() and t[0].isalpha())
    _SECTION_CLASS[frozenset(_entry.split())] = _en


def _section_class(name: str) -> str | None:
    """小节头名 → 规范类名(不分中英先后,#2049);不在清单里返回 None
    (#2049 评审 P2-2 起清单含「文档 Documentation」「内部 Internal」,
    活文件在用的非 KaC 小节名同样查重)。"""
    return _SECTION_CLASS.get(frozenset(name.split()))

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

# R7(#1997)同行第二个列表项开头:本仓 CHANGELOG 条目只有两种开头形状
# —— 中文条 `- **`、英文条 `- "`。行内再出现这两种形状之一,只能是解
# 冲突 / 合并时把下一条吞成了尾巴(PR #1995 真实案例,review-1995 P2-3:
# 英文条 `(#1989 …)` 行尾粘住 `- **db-status…(#1985…`)。裸 `- ` 不算
# —— 现网正文里「 - 」散布在行文与命令行引文里(2026-12-25 对现网
# doc/CHANGELOG.md 实测 40+ 处裸 `- ` 命中、全是行文连字符,收进来必然
# 误红);行内反引号代码段先剥掉再找,防代码引文里的形状字符误红。
_SWALLOWED_ITEM = re.compile(r"- (\*\*|\")")
_CODE_SPAN = re.compile(r"`[^`]*`")
# R8(#1997)中英配对。语种不再按整行含 CJK 判(review-2003 P1-1:引号英文条
# 正文引中文词——UI 文案、术语——会被判成中文条,假红五处入口);判法用
# 混合(2026-12-25 主会话代裁,票 #1997):`- "` 起头 = 英文条(形状判);
# 加粗条按标题段含不含 CJK 判;其余(无标题段的行)退回整行 CJK。纯形状判
# (review-2003 P1-1 原案)在现网会出 +139 新增——存量加粗英文条(如
# `- **reportedip upstream codes…(#1132)**`)会被判成中文条、与各自中文
# 条同侧落单,故采混合判。
_CJK = re.compile(r"[\u4e00-\u9fff]")


def _zh_or_en(line: str) -> str:
    """R8:条目语种混合判(2026-12-25 主会话代裁)——`- "` 起头 = 英文条
    (形状判,P1-1 要治的病);加粗条按标题段含不含 CJK 判(存量加粗英文
    条靠这条保住配对);其余退回整行 CJK。"""
    s = line.lstrip()
    if s.startswith('- "'):
        return "英"
    m = re.match(r"- \*\*(.*?)\*\*", s)
    if m:
        return "中" if _CJK.search(m.group(1)) else "英"
    return "中" if _CJK.search(line) else "英"


def _entry_tickets(line: str) -> tuple[str, ...]:
    """R8 配对键只取标题段的票号(review-2003 P2-5):`- **…**` 条取加粗头部
    内的票号,`- "…":` 条取第一个 `":` 之前的票号;正文里顺带引到的票号
    (中文条多引一个、英文条没引)不算,否则两侧集合不等、双双误判落单。"""
    s = line.strip()
    if s.startswith("- **"):
        m = re.match(r"\*\*(.*?)\*\*", s[2:])
        span = m.group(1) if m else s
    elif s.startswith('- "'):
        # 标题段票号只在规范形状「- "标题 (#N)": 正文」下取(第一个 `":`
        # 之前);整行引文的英文条(收口引号在行尾,标题与正文同引号)没有
        # 可靠的标题段,退回整行(2026-12-25 主会话代裁;正文顺带引到的
        # 票号会跟进来,这类条目若与中文条标题票号集合不等会判落单、进基线)。
        end = s.find('":')
        span = s[2:end] if end >= 0 else s
    else:
        span = s
    return tuple(sorted(set(_PR_NUM.findall(span))))


def _collect_unreleased_items(
    text: str,
) -> list[tuple[str, list[tuple[int, str]]]]:
    """「Unreleased 段 → 小节 → 条目行」的收集(review-2003 P2-4:check_text、
    _scan 与 --write-baseline 三处共用同一份,谓词统一走 _SECTION /
    _SUBSECTION,不再各写一份 startswith("## ") 的分段)。返回按出现顺序的
    (小节名, [(行号, 行原文)]) 列表。误报防线在此收口:围栏代码块与引用
    块里的行不参与;条目 = 与本小节首个列表项同缩进的 `- ` 行(P2-2:条目
    正文下更深的嵌套子列表行不当条目,否则任何用这种现成写法的新条目必红,
    现网行 931–949 实况)。"""
    groups: list[tuple[str, list[tuple[int, str]]]] = []
    in_un = False
    in_fence = False
    cur_sec = ""
    cur: list[tuple[int, str]] | None = None
    base_indent = -1  # 本小节首个列表项的缩进;更深的行不当条目(P2-2)

    def flush() -> None:
        nonlocal cur
        if cur is not None:
            groups.append((cur_sec, cur))
            cur = None

    for lineno, line in enumerate(text.splitlines(), 1):
        if line.lstrip().startswith("```"):
            in_fence = not in_fence
            continue
        if in_fence:
            continue
        m = _SECTION.match(line)
        if m:
            flush()
            in_un = m.group(1).strip().lstrip("[").rstrip("]") == "Unreleased"
            cur_sec = ""
            base_indent = -1
            continue
        if not in_un:
            continue
        sub = _SUBSECTION.match(line)
        if sub:
            flush()
            cur_sec = sub.group(1).strip()
            cur = []
            base_indent = -1
            continue
        stripped = line.lstrip()
        if stripped.startswith(">"):
            continue
        if stripped.startswith("- ") and cur is not None:
            indent = len(line) - len(stripped)
            if base_indent < 0:
                base_indent = indent
            if indent != base_indent:
                continue
            cur.append((lineno, line))
    flush()
    return groups


def _buried_indent_items(text: str) -> list[tuple[str, int, int, int]]:
    """#2051 回修(review-2049 P1):未发版段里「空行之后、缩进不等于本小节
    基线的 `- ` 行」= 被缩进藏起来的条目——深于基线渲染挂成上一条的子列表,
    浅于基线(review-2049-r3 P2-1:并段顺序反转、小节首块才是缩进浅的那块时,
    基线 = 首块的缩进,顶格块整块掉出收集)同样整块掉出 R8。返回
    (小节名, 行号, 缩进, 基线缩进) 列表。紧跟上一条目行(无空行)的深
    `- ` 行是合法嵌套子列表,不算(2026-12-25 评审 P2-2 现成写法);
    但父条目与子列表之间夹空行的松散列表仍是嵌套,会被报红——修法是删掉
    中间的空行(review-2049-r3 P3)。只报空行后每块的第一行(整块同错)。"""
    out: list[tuple[str, int, int, int]] = []
    in_un = False
    in_fence = False
    cur_sec = ""
    base_indent = -1
    prev_blank = True
    for lineno, line in enumerate(text.splitlines(), 1):
        if line.lstrip().startswith("```"):
            in_fence = not in_fence
            prev_blank = False
            continue
        if in_fence:
            continue
        m = _SECTION.match(line)
        if m:
            in_un = m.group(1).strip().lstrip("[").rstrip("]") == "Unreleased"
            cur_sec = ""
            base_indent = -1
            prev_blank = False
            continue
        if not in_un:
            continue
        sub = _SUBSECTION.match(line)
        if sub:
            cur_sec = sub.group(1).strip()
            base_indent = -1
            prev_blank = False
            continue
        stripped = line.lstrip()
        if stripped.startswith(">"):
            continue
        if not stripped:
            prev_blank = True
            continue
        if stripped.startswith("- ") and cur_sec:
            indent = len(line) - len(stripped)
            if base_indent < 0:
                base_indent = indent
            elif prev_blank and indent != base_indent:
                out.append((cur_sec, lineno, indent, base_indent))
        prev_blank = False
    return out


def _unpaired_items(items: list[tuple[int, str]]) -> list[tuple[int, str]]:
    """R8:按票号 + 内容对应判配对(2026-12-25 主会话裁:不按相邻判,先全部
    中文再全部英文的合法排法不误伤)——同一个工单号集合(只取标题段票号,
    P2-5 见 _entry_tickets)下,中文条与英文条数量相等即全部配成;多出来的
    那侧条目 = 没配成对。无票号条目无法对应,一律算没配成(基线兑底)。
    返回未配成的 (行号, 行原文),按行号排序。注意:同票号多条时多出的
    一侧记在后出现的那条上,报的行未必是真落单的那条(报错文案里写明)。
    """
    buckets: dict[tuple[str, ...], dict[str, list[tuple[int, str]]]] = {}
    unpaired: list[tuple[int, str]] = []
    for ln, line in items:
        ts = _entry_tickets(line)
        if not ts:
            unpaired.append((ln, line))
            continue
        side = _zh_or_en(line)
        buckets.setdefault(ts, {"中": [], "英": []})[side].append((ln, line))
    for b in buckets.values():
        zs, es = b["中"], b["英"]
        n = min(len(zs), len(es))
        unpaired.extend(zs[n:])
        unpaired.extend(es[n:])
    return sorted(unpaired)


def _pair_hash(line: str) -> str:
    """R8 基线的条目归一化哈希:去列表符与首尾空白后 sha1 前 12 位。"""
    norm = line.strip()
    if norm.startswith("- "):
        norm = norm[2:]
    return hashlib.sha1(norm.encode("utf-8")).hexdigest()[:12]


_BASELINE_DEFAULT = Path(__file__).resolve().parent / "changelog_pairing_baseline.json"


def _load_baseline(path: Path | None = None) -> dict[str, list[str]]:
    """读中英配对基线(缺省 scripts/changelog_pairing_baseline.json);
    文件不存在 = 空基线(所有不配对条目都算基线外新增)。"""
    p = path or _BASELINE_DEFAULT
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
        return data.get("sections", {})
    except (OSError, ValueError):
        return {}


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


def check_text(text: str, pairing_baseline: dict[str, list[str]] | None = None) -> list[str]:
    """返回问题列表(每条已含行号,不含文件名)。无问题返回空表。

    pairing_baseline = R8 中英配对基线(小节名 → 归一化哈希表);None 时读
    缺省基线文件(scripts/changelog_pairing_baseline.json,不存在 = 空基线)。
    """
    problems: list[str] = []
    section = ""  # 当前段标题原文;"" = 文件头(第一个 ## 之前)
    prev_dated: str | None = None  # 本段上方最近一个带日期版本段的日期(新的在上)
    above_date: str | None = None  # 当前段条目要比对的「上方段日期」
    unreleased = False
    seen_subsections: dict[str, int] = {}
    seen_entry_issues: dict[str, int] = {}  # R4:工单号 → 首现行
    seen_sections: dict[str, tuple[int, int]] = {}  # R5:归一版本头 → (首现行, 已见次数)
    in_fence = False  # R7 误报防线:围栏代码块里的行不参与
    r1_dup = False  # R8:本 Unreleased 段里已出现重复小节(R1 已红,配对不再叠报)
    dup_header = False  # R8:全文件已有重复版本头(R5 已红,配对不再叠报)

    for lineno, line in enumerate(text.splitlines(), 1):
        if line.lstrip().startswith("```"):
            in_fence = not in_fence
            continue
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
                dup_header = True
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

        # R7(#1997):同行第二个列表项开头(只在 Unreleased,历史段不追溯)。
        if (
            unreleased
            and not in_fence
            and not line.lstrip().startswith(">")
            and line.lstrip().startswith("- ")
        ):
            probe = _CODE_SPAN.sub("…", line.lstrip()[2:])
            swallow = _SWALLOWED_ITEM.search(probe)
            # `- "` 形状双重防误报(2026-12-25 现网实测:行文引住的报文
            # `("…- "…")` 会撞形状,如 SHORTLIST 门引文那两行):①匹配点前
            # `"` 数为奇 = 在未闭合引文里,不算;②标题形状判(review-2003
            # P1-4:旧的「匹配点后 100 字内须有票号」会放过真吞行——#1846
            # 那条长标题票号在匹配点后第 137 字,构造「英文吞英文」照样绿):
            # 真英文条的标题从匹配点到第一个 `":` 为止必含票号;行 455/456
            # 那种行文引住的 `(" - ",…` 闭合引号后接逗号、或整段没有 `":`
            # 收尾,都不算(`- **` 形状无此歧义,不设防)。
            if swallow and probe[swallow.start() + 2] == '"':
                if probe[: swallow.start()].count('"') % 2:
                    swallow = None
                else:
                    title_end = probe.find('":', swallow.start())
                    if title_end < 0 or not _PR_NUM.search(
                            probe[swallow.start() : title_end]):
                        swallow = None
            if swallow:
                # P3-2:报「两个票号」的第一个号也从 probe 取(原写法拿 probe
                # 的偏移去切原 line,匹配点前有代码段时会切短、报成 ?)。
                head = probe[: swallow.start()]
                first = _PR_NUM.findall(head)
                second = _PR_NUM.findall(probe[swallow.start() :])
                tail = probe[swallow.start() : swallow.start() + 30]
                problems.append(
                    f"{lineno}: 同一行在首个列表项之后又出现第二个列表项开头"
                    f"(「{tail}…」)—— 多半是解冲突时把下一条吞成了尾巴"
                    f"(两个票号:{first[0] if first else '?'} /"
                    f"{second[0] if second else '?'}),"
                    "把粘住的后一条拆回独立一行"
                )

        sub = _SUBSECTION.match(line)
        if sub and unreleased:
            name = sub.group(1).strip()
            cls = _section_class(name)
            if cls is not None:
                first = seen_subsections.get(cls)
                if first is not None:
                    # #2049:查重按规范类(不分中英先后),报错保留文件里的
                    # 原样写法,并点名第一次出现的行号与所在版本段(Unreleased)。
                    problems.append(
                        f"{lineno}: Unreleased 段里「### {name}」第二次出现"
                        f"(第一次在第 {first} 行)—— 同一版本段同名小节只许一个"
                        f"(中英先后两种写法都算「{cls}」),"
                        "请把条目并进已有的小节"
                    )
                    # R8:重复小节 = 段结构已坏(R1 已红),小节边界不可信,
                    # 本文件不再叠报配对问题(宁少算)。
                    r1_dup = True
                else:
                    seen_subsections[cls] = lineno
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
    # R8:配对检查走共用收集器(_collect_unreleased_items,P2-4);只有一个
    # 非空小节时不强制(单条目刚起草、只有中文条的窗口期,宁少算);R1 重复
    # 小节或 R5 重复版本头已红时段 / 小节边界不可信,整文件不再叠报配对问题。
    # 基线制:不在基线里的未配对条目才红,基线内命中不红(--report 模式列)。
    nonempty = [g for g in _collect_unreleased_items(text) if g[1]]
    if len(nonempty) >= 2 and not dup_header and not r1_dup:
        base = pairing_baseline if pairing_baseline is not None else _load_baseline()
        for sec, items in nonempty:
            for ln, line in _unpaired_items(items):
                if _pair_hash(line) in base.get(sec, ()):
                    continue
                problems.append(
                    f"{ln}: Unreleased 小节「{sec}」有一条{_zh_or_en(line)}文条"
                    "没配成中英一对(不在基线里的未配对条目,新写或改过字)"
                    "—— 中英两条按票号对应补齐,或核对是不是贴错了条"
                    "(按票号对应,点名行未必是落单那条)"
                )
    # #2051 回修(review-2049 P1):缩进闸——空行之后缩进不等于小节基线
    # (深于或浅于,review-2049-r3 P2-1 补浅向)的 `- ` 行逐块点名。R1
    # 重复小节 / R5 重复版本头已红时不再叠报(段边界不可信,宁少算,
    # 与 R8 同一口径)。
    if not dup_header and not r1_dup:
        for sec, ln, indent, base in _buried_indent_items(text):
            direction = "深于" if indent > base else "浅于"
            problems.append(
                f"{ln}: Unreleased 小节「{sec}」有一条被缩进藏起来的条目"
                f"(缩进 {indent} 格,{direction}该小节基线 {base} 格)—— 渲染"
                "与配对检查都看不见它;把这一块条目(含续行)去掉多余前导"
                "空格(或补齐缺失的前导空格),齐到本小节其余条目的缩进"
            )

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

    # R8 基线三态(2026-12-25 主会话裁):--write-baseline 生成基线文件后退 0;
    # --report 列出基线内命中的存量不配对条目(只读诊断,恒退 0);
    # 缺省检查 = 不在基线里的未配对条目才红。--baseline 显式给基线路径(缺省
    # 脚本同目录 changelog_pairing_baseline.json),其余非旗标参数 = 待查文件。
    # 读不了的路径退 2(review-2003 P1-2:2026-12-17 评审 P0 契约「读不了要红」
    # ——旧版把读败静默成空问题表、退 0 打 ok,五处入口共用此脚本);旗标
    # 作末参缺值同样退 2 并点明「缺值」,不许被当成待查路径退 0。
    baseline_path: Path | None = None
    allow_grow: str | None = None  # P1-3 棘轮的扩基线理由(见 --write-baseline)
    rest: list[str] = []
    i = 1
    while i < len(argv):
        if argv[i] == "--baseline":
            if i + 1 >= len(argv):
                print("--baseline 缺值(末参须带基线文件路径)", file=sys.stderr)
                return 2
            baseline_path = Path(argv[i + 1])
            i += 2
        elif argv[i] == "--allow-grow":
            # 缺值(末参或紧跟另一个旗标)退 2,不许把旗标当理由吞掉、
            # 把基线路径当待查文件(2026-12-25 单测踩过一次)。
            if i + 1 >= len(argv) or argv[i + 1].startswith("--"):
                print("--allow-grow 缺值(须带理由,如 --allow-grow \"判定变严导致的老条目新哈希\")",
                      file=sys.stderr)
                return 2
            allow_grow = argv[i + 1]
            i += 2
        else:
            rest.append(argv[i])
            i += 1
    baseline = _load_baseline(baseline_path)

    def _read(p: Path) -> str | None:
        try:
            return p.read_text(encoding="utf-8")
        except OSError as exc:
            print(f"{p}: 读不了({exc})", file=sys.stderr)
            return None

    def _scan(p: Path) -> list[tuple[str, list[tuple[int, str]], list[str]]] | None:
        """逐文件返回 (路径, 基线内未配对条目, 基线外红行);读不了 = None
        (P1-2:由调用方退 2,不再静默成空问题表)。"""
        text = _read(p)
        if text is None:
            return None
        problems = check_text(text, pairing_baseline=baseline)
        # 基线内命中只给 --report:重算一遍未配对条目,哈希在基线里的挑出来。
        # 收集走共用 _collect_unreleased_items(P2-4),与检查路径同一把尺。
        listed: list[tuple[int, str]] = []
        nonempty = [g for g in _collect_unreleased_items(text) if g[1]]
        if len(nonempty) >= 2:
            for sec, items in nonempty:
                for ln, line in _unpaired_items(items):
                    if _pair_hash(line) in baseline.get(sec, ()):
                        listed.append((ln, line))
        return [(str(p), listed, problems)]

    if "--write-baseline" in rest:
        default = Path(__file__).resolve().parent.parent / "doc/CHANGELOG.md"
        paths = [Path(x) for x in rest
                 if x not in ("--write-baseline", "--report")] or [default]
        sections: dict[str, set[str]] = {}
        named: dict[str, tuple[str, str]] = {}  # 哈希 → (小节, 行原文摘录,棘轮点名用)
        for path in paths:
            text = _read(path)
            if text is None:
                return 2
            # 收集走共用 _collect_unreleased_items(P2-4):围栏 / 引用块跳过、
            # 嵌套子列表不当条目,与检查路径同一把尺;单非空小节不强制。
            nonempty = [g for g in _collect_unreleased_items(text) if g[1]]
            if len(nonempty) >= 2:
                for sec, items in nonempty:
                    for _ln, line in _unpaired_items(items):
                        h = _pair_hash(line)
                        sections.setdefault(sec, set()).add(h)
                        named.setdefault(h, (sec, line.strip()[:70]))
        # 棘轮(review-2003 P1-3,先例 check_lineno_refs.py 的 check_base_subset):
        # 基线只能减不能增——出现旧基线没有的新增哈希即拒绝写入并点名条目,
        # 不许 --write-baseline 顺手把假红 / 新写落单条洗进基线;确要扩基线
        # 带 --allow-grow "<理由>",理由打进输出留痕。
        old_path = baseline_path or _BASELINE_DEFAULT
        has_old = old_path.exists()  # 首次生成(无旧基线文件)不经棘轮
        old = _load_baseline(baseline_path) if has_old else {}
        old_hashes = {h for hs in old.values() for h in hs}
        new_hashes = {h for hs in sections.values() for h in hs}
        added = new_hashes - old_hashes if has_old else set()
        removed = old_hashes - new_hashes if has_old else set()
        if added and allow_grow is None:
            print(
                "基线出现新增条目,拒绝写入(基线只能减不能增,"
                "--write-baseline 洗白在此拦;新增的落单条应补对偶或修掉,"
                "确要扩基线请所有者点头并带 --allow-grow \"<理由>\"):",
                file=sys.stderr,
            )
            for h in sorted(added):
                sec, snippet = named.get(h, ("?", "?"))
                print(f"  [{sec}] {h}: {snippet}", file=sys.stderr)
            return 2
        out = baseline_path or _BASELINE_DEFAULT
        payload = {
            "_comment": (
                "R8 中英配对基线(#1997):存量不配对条目的归一化哈希"
                "(去列表符与首尾空白后 sha1 前 12 位,按小节分组)。"
                "生成:python3 scripts/check_changelog_structure.py --write-baseline"
                "(带棘轮:出现旧基线没有的新增哈希即拒绝,基线只能减不能增,"
                "确要扩基线带 --allow-grow \"<理由>\");"
                "不在基线里的未配对条目才红,基线内命中只在 --report 列出;基线清理另票。"
                "语种判法 = 混合(引号条按形状、加粗条按标题段 CJK,2026-12-25 主会话代裁;"
                "纯形状判在现网出 +139 新增)。2026-12-25 一审回修重生成读数:209 → 65 条"
                "(+46 / -190,理由见 --allow-grow 留痕与 PR 正文)。"
                "2026-12-26 并段回修读数(review-2049-r3 P2-2):65 → 75 条(+10 / -0),"
                "10 条全部是 master 未发版段两格缩进块掉出 R8 收集的中英成对条目"
                "(Added 八条 + Changed 两条,五对齐全,并段去缩进后现形;"
                "逐条来路见 PR #2051 正文「基线 65 → 75 的读数」节),非新落单条,"
                "不补对偶、不删条目,扩基线由所有者裁。"
            ),
            "sections": {k: sorted(v) for k, v in sorted(sections.items())},
        }
        out.write_text(json.dumps(payload, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
        note = f"(--allow-grow 理由:{allow_grow})" if added else (
            "" if has_old else "(首次生成,无旧基线可比)")
        print(f"check_changelog_structure: 基线已写 {out}"
              f"({sum(len(v) for v in payload['sections'].values())} 条哈希,"
              f"比旧基线 +{len(added)} / -{len(removed)} 条){note}")
        return 0

    default = Path(__file__).resolve().parent.parent / "doc/CHANGELOG.md"
    paths = [Path(x) for x in rest if x != "--report"] or [default]
    report_mode = "--report" in rest
    problems: list[str] = []
    listed_all: list[str] = []
    for path in paths:
        scanned = _scan(path)
        if scanned is None:  # P1-2:读不了退 2(报错行 _read 已打)
            return 2
        for pstr, listed, probs in scanned:
            problems.extend(f"{pstr}:{p}" for p in probs)
            listed_all.extend(f"{pstr}:{ln}: (基线内,不红) {line.strip()[:70]}"
                              for ln, line in listed)
    if report_mode:
        for line in listed_all:
            print(line)
        print(f"check_changelog_structure: 基线内存量不配对条目 {len(listed_all)} 条(不红)")
        return 0
    if problems:
        for p in problems:
            print(p, file=sys.stderr)
        print(f"check_changelog_structure: {len(problems)} 处结构问题", file=sys.stderr)
        return 1
    print("check_changelog_structure: ok")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
