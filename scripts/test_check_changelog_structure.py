"""scripts/check_changelog_structure.py 单测(issue #1207,2026-12-16)。

跑法(工作树 backend/ 下,主检出 venv 解释器):
    <venv-python> -m pytest ../scripts/test_check_changelog_structure.py -q

钉什么(每条写明在什么变异下会红):
- 「重复小节不报」红在 test_duplicate_subsection_red:
  Unreleased 里两个「### 变更 Changed」必须报且两行都点名(#1200/#1169 形态);
- 「无脑全文件查重(把历史段也当热点)」红在
  test_historical_section_duplicates_green:历史已发布段同名小节是既有排版
  事实,v2.0.0 式多次「新增 Added」必须绿;
- 「跨段同名误报」红在 test_same_name_in_two_sections_green;
- 「条目日期规则不报」红在 test_future_dated_entry_in_old_section_red:
  #1195/#1192 形态(条目带 2026-12-16 落进 v1.1.0 — 2026-08-21)必须红;
- 「历史回填误红」红在 test_old_dated_entry_green:
  v1.4.2(10-09)里的 10-11 回填夹在 v1.5.0(10-20)之下,必须绿;
  夹具两个带日期段,缺上方位的空夹具下删比较代码也绿(P1-1);
  换回第一版「比所在段日期」会红:`13: 条目日期 2026-10-11 晚于所在段日期 2026-10-09`;
- 「正常文件误红」红在 test_clean_changelog_green。

- 「同一行内粘住的重复正文不报」红在 test_pasted_duplicate_body_red:
  #1934 形态(合并残句,一行前半段粘住重复一遍再接后半段,R4 看不见)
  必须红;合法的短重复(同一路径一行出现两次)与同一工单号尾随文字不同
  的合法多次引用必须绿(test_repeated_path_in_line_green /
  test_pr_number_twice_different_tail_green)。

没钉的(备案):中英条目相邻检查第一版不做(工单允许,脚本 docstring 已写明)。
"""

from __future__ import annotations

import importlib.util
import pathlib

import pytest

_SCRIPT = pathlib.Path(__file__).with_name("check_changelog_structure.py")
_spec = importlib.util.spec_from_file_location("check_changelog_structure", _SCRIPT)
assert _spec is not None and _spec.loader is not None
ccs = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ccs)


def _write(tmp_path: pathlib.Path, text: str) -> pathlib.Path:
    p = tmp_path / "CHANGELOG.md"
    p.write_text(text, encoding="utf-8")
    return p


_UNRELEASED_DUP = """# Changelog

## Unreleased

### 新增 Added

  - **一件事(#1,2026-12-16)**:中文条目。
  - **One thing (#1, 2026-12-16)**: English entry.

### 变更 Changed

  - **另一件事(#2,2026-12-16)**:中文条目。
  - **Another thing (#2, 2026-12-16)**: English entry.

### 变更 Changed

  - **重复小节里的条目(#3,2026-12-16)**:中文条目。
  - **Entry in duplicate section (#3, 2026-12-16)**: English entry.
"""


def test_duplicate_subsection_red(tmp_path) -> None:
    p = _write(tmp_path, _UNRELEASED_DUP)
    problems = ccs.check_text(p.read_text(encoding="utf-8"))
    assert len(problems) == 1
    lines = [int(part.split(":")[0]) for part in problems]
    assert lines == [15]  # 重复头所在行
    assert "第 10 行" in problems[0]  # 第一次出现的位置也要点名


def test_clean_changelog_green(tmp_path) -> None:
    p = _write(tmp_path, _UNRELEASED_DUP.replace("### 变更 Changed\n\n  - **重复小节里的条目(#3,2026-12-16)**:中文条目。\n  - **Entry in duplicate section (#3, 2026-12-16)**: English entry.\n", ""))
    assert ccs.check_text(p.read_text(encoding="utf-8")) == []


def test_same_name_in_two_sections_green(tmp_path) -> None:
    text = (
        "# Changelog\n\n"
        "## Unreleased\n\n### 修复 Fixed\n\n  - **修了(#4,2026-12-16)**:中文。\n"
        "  - **Fixed (#4, 2026-12-16)**: en.\n\n"
        "## v2.1.0 — 2026-12-12\n\n### 修复 Fixed\n\n  - **早先修的(#5,2026-12-10)**:中文。\n"
        "  - **Earlier fix (#5, 2026-12-10)**: en.\n"
    )
    p = _write(tmp_path, text)
    assert ccs.check_text(p.read_text(encoding="utf-8")) == []


def test_historical_section_duplicates_green(tmp_path) -> None:
    # 历史已发布段同名小节是既有排版事实(v2.0.0 实况),规则只管 Unreleased。
    text = (
        "# Changelog\n\n"
        "## v2.0.0 — 2026-12-08\n\n### 新增 Added\n\n  - **A(#6,2026-12-01)**:中文。\n\n"
        "### 新增 Added\n\n  - **B(#7,2026-11-20)**:中文。\n\n"
        "### 新增 Added\n\n  - **C(#8,2026-11-05)**:中文。\n\n"
        "## Unreleased\n\n### 新增 Added\n\n  - **新(#9,2026-12-16)**:中文。\n"
    )
    p = _write(tmp_path, text)
    assert ccs.check_text(p.read_text(encoding="utf-8")) == []


def test_future_dated_entry_in_old_section_red(tmp_path) -> None:
    # #1195/#1192 形态:解冲突把新条目落进老版本段(段日期 2026-08-21,
    # 条目日期 2026-12-16)——重复小节规则看不见,靠日期规则点名行号。
    text = (
        "# Changelog\n\n"
        "## Unreleased\n\n### 修复 Fixed\n\n  - **别的修复(#10,2026-12-16)**:中文。\n\n"
        "## v1.2.0 — 2026-08-24\n\n### 修复 Fixed\n\n  - **再早的修复(#11,2026-08-23)**:中文。\n\n"
        "## v1.1.0 — 2026-08-21\n\n### 修复 Fixed\n\n  - **老修复(#12,2026-08-20)**:中文。\n"
        "  - **落错段的条目(#13,2026-12-16)**:中文。\n"
        "  - **Misplaced entry (#13, 2026-12-16)**: en.\n"
    )
    p = _write(tmp_path, text)
    problems = ccs.check_text(p.read_text(encoding="utf-8"))
    lines = [int(part.split(":")[0]) for part in problems]
    assert lines == [20, 21]  # 中文行与英文行各点一次


def test_top_section_entry_after_own_date_red(tmp_path) -> None:
    # P2-1:文件最顶上的带日期段上方没有别的带日期段,老逻辑 here 比对值
    # 为空、整条 R2 对最顶段静默失效。收紧成比本段自己的日期后,
    # v2.1.0 — 2026-12-12 里落一条 12-16 必须红(master 头该段条目日期
    # 最大 12-12,收紧后 master 仍绿,2026-12-16 实数)。
    text = (
        "# Changelog\n\n"
        "## v2.1.0 — 2026-12-12\n\n### 修复 Fixed\n\n  - **落错最顶段的条目(#15,2026-12-16)**:中文。\n"
        "  - **Misplaced in top section (#15, 2026-12-16)**: en.\n"
    )
    p = _write(tmp_path, text)
    problems = ccs.check_text(p.read_text(encoding="utf-8"))
    lines = [int(part.split(":")[0]) for part in problems]
    assert lines == [7, 8]


def test_top_section_historical_backfill_green(tmp_path) -> None:
    # 最顶段内「早于段日期」的回填仍绿(宁少算)。
    text = (
        "# Changelog\n\n"
        "## v2.1.0 — 2026-12-12\n\n### 修复 Fixed\n\n  - **回填(#16,2026-11-01)**:中文。\n"
    )
    p = _write(tmp_path, text)
    assert ccs.check_text(p.read_text(encoding="utf-8")) == []


def test_old_dated_entry_green(tmp_path) -> None:
    # v1.4.2(10-09)里的 2026-10-11 历史回填实况:现行规则比「上方最近带日期
    # 段」(v1.5.0 — 2026-10-20),回填绿;第一版「比所在段日期」会把这条误红
    # (红:`13: 条目日期 2026-10-11 晚于所在段日期 2026-10-09`,退出码 1)。
    # 夹具必须有两个带日期段——只有一段时上方段为空、日期规则整条跳过,
    # 删掉比较代码也照样绿(评审 P1-1 指出的空测试形态)。
    text = (
        "# Changelog\n\n"
        "## v1.5.0 — 2026-10-20\n\n### 修复 Fixed\n\n  - **正常条目(#20,2026-10-18)**:中文。\n\n"
        "## v1.4.2 — 2026-10-09\n\n### 修复 Fixed\n\n  - **回填的旧条目(#13,2026-10-11)**:中文。\n"
    )
    p = _write(tmp_path, text)
    assert ccs.check_text(p.read_text(encoding="utf-8")) == []


def test_bracketed_unreleased_header_red(tmp_path) -> None:
    # P2-3:`## [Unreleased]`(Keep a Changelog 官方写法)也要进 R1;
    # 只认 `## Unreleased` 时这条夹具会静默绿(评审点名的失效形态)。
    text = (
        "# Changelog\n\n"
        "## [Unreleased]\n\n"
        "### 变更 Changed\n\n  - **A(#17,2026-12-16)**:中文。\n\n"
        "### 变更 Changed\n\n  - **B(#18,2026-12-16)**:中文。\n"
    )
    p = _write(tmp_path, text)
    problems = ccs.check_text(p.read_text(encoding="utf-8"))
    lines = [int(part.split(":")[0]) for part in problems]
    assert lines == [9]


def test_adjust_changed_subsection_pinned(tmp_path) -> None:
    # P2-3:「调整 Changed」是历史段既有写法(v2.0.0/v1.4.2 段在用),
    # 进查重清单——Unreleased 里两个「### 调整 Changed」必须红;
    # 历史段里重复「调整 Changed」仍绿(R1 只管 Unreleased)。
    text = (
        "# Changelog\n\n"
        "## Unreleased\n\n"
        "### 调整 Changed\n\n  - **A(#19,2026-12-16)**:中文。\n\n"
        "### 调整 Changed\n\n  - **B(#20,2026-12-16)**:中文。\n"
    )
    p = _write(tmp_path, text)
    problems = ccs.check_text(p.read_text(encoding="utf-8"))
    lines = [int(part.split(":")[0]) for part in problems]
    assert lines == [9]


def test_undated_non_unreleased_section_entries_green(tmp_path) -> None:
    # P2-2:发版前先写 `## v2.2.0` 还没填日期,这种「无日期又不是 Unreleased」
    # 的段,条目不许沿用上方段日期进 R2(宁少算)。不改代码时这条红:
    # above_date 留着 v2.1.0 的 2026-12-12,12-16 的条目被报
    # `13: 条目日期 2026-12-16 晚于上方版本段日期 2026-12-12`。
    text = (
        "# Changelog\n\n"
        "## v2.1.0 — 2026-12-12\n\n### 修复 Fixed\n\n  - **早的(#21,2026-12-10)**:中文。\n\n"
        "## v2.2.0\n\n### 修复 Fixed\n\n  - **待填日期段的条目(#22,2026-12-16)**:中文。\n"
    )
    p = _write(tmp_path, text)
    assert ccs.check_text(p.read_text(encoding="utf-8")) == []


def test_cli_exit_codes(tmp_path) -> None:
    bad = _write(tmp_path, _UNRELEASED_DUP)
    assert ccs.main(["check_changelog_structure.py", str(bad)]) == 1
    good = tmp_path / "good.md"
    good.write_text("# Changelog\n\n## Unreleased\n\n### 新增 Added\n\n  - **x(#14,2026-12-16)**:中文。\n", encoding="utf-8")
    assert ccs.main(["check_changelog_structure.py", str(good)]) == 0


# R3 冲突标记(2026-12-17 评审 #1252 起):带标记的提交不进 master。
# 「只删了一头的半解状态」也红在第二段(评审「其他 P2」最后一条:手工删了
# `<<<<<<<`/`>>>>>>>`、留下孤行 `=======` 的情况不许当正常放行)。
def test_conflict_markers_red(tmp_path) -> None:
    both = (
        "# Changelog\n\n## Unreleased\n\n### 新增 Added\n\n"
        "  - **一件事(#1,2026-12-17)**:中文。\n"
        "<<<<<<< ours\n"
        "  - **我的条目(#2,2026-12-17)**:中文。\n"
        "=======\n"
        "  - **对方条目(#2,2026-12-17)**:中文。\n"
        ">>>>>>> theirs\n"
    )
    problems = ccs.check_text(_write(tmp_path, both).read_text(encoding="utf-8"))
    assert len(problems) == 3  # <<<<<<< / ======= / >>>>>>> 各一行
    lines = [int(part.split(":")[0]) for part in problems]
    assert lines == [8, 10, 12]


def test_lone_equals_line_red(tmp_path) -> None:
    half = (
        "# Changelog\n\n## Unreleased\n\n### 新增 Added\n\n"
        "  - **一件事(#1,2026-12-17)**:中文。\n"
        "=======\n"  # 手工只删了两头标记,留孤行等号
        "  - **对方条目(#2,2026-12-17)**:中文。\n"
    )
    problems = ccs.check_text(_write(tmp_path, half).read_text(encoding="utf-8"))
    assert len(problems) == 1
    assert problems[0].startswith("8:")


def test_longer_equals_rule_not_flagged(tmp_path) -> None:
    ok = (
        "# Changelog\n\n## Unreleased\n\n### 新增 Added\n\n"
        "  - **一件事(#1,2026-12-17)**:中文。\n"
        "========\n"  # 八个等号 = 分隔线,不在 R3 口径内
    )
    assert ccs.check_text(_write(tmp_path, ok).read_text(encoding="utf-8")) == []


# R4 重复条目标题(#1272,2026-12-17):Unreleased 里同一 `**…(#NNNN…)**` 标题
# 第二次出现即红。「同标题整条重复粘贴」红在 test_duplicate_entry_heading_red
# (#1197 形态:解冲突把整条贴两遍,一对带纪元指纹句、一对不带);「中英一对
# 各一次」绿在 test_zh_en_pair_green(同工单号、标题不同,不许互撞);「历史段
# 重复不红」绿在 test_historical_duplicate_entry_green(R4 只管 Unreleased)。
def test_duplicate_entry_heading_red(tmp_path) -> None:
    dup = (
        "# Changelog\n\n## Unreleased\n\n### 新增 Added\n\n"
        "  - **大批走进程池(#1197,2026-12-16)**:中文条目,带纪元指纹句。\n"
        "  - **Key-row batches (#1197, 2026-12-16)**: English entry with fingerprint.\n"
        "  - **大批走进程池(#1197,2026-12-16)**:中文条目,不带指纹句的重复粘贴。\n"
        "  - **Key-row batches (#1197, 2026-12-16)**: English duplicate without it.\n"
    )
    problems = ccs.check_text(_write(tmp_path, dup).read_text(encoding="utf-8"))
    assert len(problems) == 2
    lines = [int(part.split(":")[0]) for part in problems]
    assert lines == [9, 10]  # 1 文件头、2 空、3 ## Unreleased、5 ### 小节


def test_zh_en_pair_green(tmp_path) -> None:
    pair = (
        "# Changelog\n\n## Unreleased\n\n### 新增 Added\n\n"
        "  - **一件事(#1,2026-12-17)**:中文条目。\n"
        "  - **One thing (#1, 2026-12-17)**: English entry.\n"
    )
    assert ccs.check_text(_write(tmp_path, pair).read_text(encoding="utf-8")) == []


def test_historical_duplicate_entry_green(tmp_path) -> None:
    hist = (
        "# Changelog\n\n## Unreleased\n\n### 新增 Added\n\n"
        "  - **一件事(#1,2026-12-17)**:中文条目。\n"
        "  - **One thing (#1, 2026-12-17)**: English entry.\n"
        "\n## v1.0.0 — 2026-01-01\n\n### 新增 Added\n\n"
        "  - **一件事(#1,2026-01-01)**:中文条目。\n"
        "  - **一件事(#1,2026-01-01)**:同号重复,历史段是既有事实,R4 不追溯。\n"
    )
    assert ccs.check_text(_write(tmp_path, hist).read_text(encoding="utf-8")) == []


# R5 同一版本头全文件唯一(#1396,2026-12-18;PR #1394 评审 P3-3 起因):
# `## Unreleased` 被解冲突插坏成两份时,R1/R4 段内查重各查各的、全部失效。
# 「重复版本头不报」红在 test_duplicate_version_header_red(夹具 = 提交
# 81eeedbd1 里真坏 doc/CHANGELOG.md 的最小片段,#1394 评审 P1-1 那次的
# 插坏现场;整份原件留档在文档仓,不进主仓);
# 「归一去方括号也查重」红在 test_bracketed_dup_header_red;
# 「master 现役文件误红」红在 test_master_changelog_green。
_BAD_FIXTURE = pathlib.Path(__file__).with_name("testdata") / (
    "changelog-bad-dup-unreleased-81eeedbd1.md"
)


def test_duplicate_version_header_red() -> None:
    problems = ccs.check_text(_BAD_FIXTURE.read_text(encoding="utf-8"))
    # 恰好 1 处:夹具只保留 R5 看得见的形态,R1-R4 对这个片段零报警(评审 P1-1)。
    assert len(problems) == 1, f"应恰好 1 处问题,实得:{problems}"
    assert "Unreleased 出现 2 次" in problems[0]
    assert "第 5 行" in problems[0]  # 第一份 Unreleased 在第 5 行(夹具前四行照抄原件)


def test_bracketed_dup_header_red(tmp_path) -> None:
    # P2-1(2026-12-18 评审):第二个头用无括号写法,钉住方括号归一——
    # 两个头逐字相同时删掉 _SECTION_KEY 归一这条也照样绿。
    dup = (
        "# Changelog\n\n## [1.0.0] — 2026-01-01\n\n### 新增 Added\n\n"
        "  - **一件事(#1,2026-01-01)**:中文条目。\n"
        "\n## 1.0.0 — 2026-01-01\n\n### 修复 Fixed\n\n"
        "  - **另一件事(#2,2026-01-01)**:中文条目。\n"
    )
    problems = ccs.check_text(_write(tmp_path, dup).read_text(encoding="utf-8"))
    assert len(problems) == 1
    assert "第二次出现" in problems[0] and "出现 2 次" in problems[0]


_PASTED_DUP_FIXTURE = pathlib.Path(__file__).with_name("testdata") / (
    "changelog-pasted-dup-line-83c1b357.md"
)


def test_pasted_duplicate_body_red() -> None:
    # #1934:残句逐字取自 fix/1920-content-guard-sample-sha 分支 7455dbbb9
    # 之前的 doc/CHANGELOG.md(review-1923.md P1-1 引的那行)。
    problems = ccs.check_text(_PASTED_DUP_FIXTURE.read_text(encoding="utf-8"))
    assert problems, "行内粘住重复正文必须红"
    assert all("粘住" in p for p in problems)


def test_repeated_path_in_line_green() -> None:
    # 合法形态:同一路径一行出现两次(约 40 字重复),低于 _DUP_SPAN=100
    # 阈值必须绿——钉住阈值不被调低到误伤正常行。
    text = (
        "# Changelog\n\n## Unreleased\n\n### 新增 Added\n\n"
        "  - **文档搬迁(#1934,2026-12-24)**:报告迁到 docs repo reports/2026-12-20-batch-1200/ 下,"
        "工作日志也在 docs repo reports/2026-12-20-batch-1200/ 里。\n"
    )
    assert ccs.check_text(text) == []


def test_pr_number_twice_same_tail_red() -> None:
    # #1934 形态②:同一工单号两次且尾随 20 字逐字相同(长子串阈值盖不住
    # 这种短重复)。
    text = (
        "# Changelog\n\n## Unreleased\n\n### 修复 Fixed\n\n"
        "  - **一件事(#1914,#1859 附录 C.2 完整演练查出)**:开头,"
        "但后来 (#1914,#1859 附录 C.2 完整演练查出)又接了一遍。\n"
    )
    problems = ccs.check_text(text)
    assert any("粘住" in p for p in problems), problems


def test_pr_number_twice_different_tail_green() -> None:
    # 合法多次引用:同一工单号两次但尾随文字不同,不得误伤。
    text = (
        "# Changelog\n\n## Unreleased\n\n### 修复 Fixed\n\n"
        "  - **一件事(#1909,2026-12-01)回归**:修法见 #1909 与其回修记录。\n"
    )
    assert ccs.check_text(text) == []


def test_master_changelog_green() -> None:
    # 2026-12-25 主会话裁:现网 4 处真吞行已拆开(R7 = 0),存量不配对条目
    # 进 scripts/changelog_pairing_baseline.json(基线内不红),本测试回归绿。
    # 基线清理另票。
    master_doc = _SCRIPT.parent.parent / "doc" / "CHANGELOG.md"
    assert ccs.check_text(master_doc.read_text(encoding="utf-8")) == []


def test_max_repeat_flag_readonly(tmp_path, capsys) -> None:
    # 2026-12-24 评审 P2-2:--max-repeat 是只读诊断开关,恒退 0,报最长
    # 重复子串;对含粘住重复的夹具也要能读出实际长度。
    bad = _PASTED_DUP_FIXTURE.read_text(encoding="utf-8")
    path = tmp_path / "cl.md"
    path.write_text(bad, encoding="utf-8")
    rc = ccs.main(["ccs", "--max-repeat", str(path)])
    assert rc == 0
    out = capsys.readouterr().out
    assert "前三名" in out
    assert "字 (行" in out


# R7 同行第二个列表项开头(#1997,2026-12-25;PR #1995 真实案例,review-1995
# P2-3):英文条行尾把下一条中文条吞成尾巴,R4(只认每行第一个加粗标题)与
# R6(只认重复正文)都看不见。「真实行不报」红在 test_swallowed_line_546f187b_red
# (夹具 = 546f187b:doc/CHANGELOG.md 第 9 行原文,#1989 英文条尾粘住
# - **db-status…(#1985);修前 check_text 为空,2026-12-25 实测留档工作日志);
# 「代码段 / 引用块里的形状字符不误红」绿在 test_swallowed_false_positive_guards。
_SWALLOWED_FIXTURE = pathlib.Path(__file__).with_name("testdata") / (
    "changelog-swallowed-line-546f187b.md"
)


def test_swallowed_line_546f187b_red() -> None:
    problems = ccs.check_text(_SWALLOWED_FIXTURE.read_text(encoding="utf-8"))
    assert len(problems) == 1, f"应恰好 1 处,实得:{problems}"
    assert problems[0].startswith("7:")  # 夹具第 7 行 = 原件第 9 行
    assert "#1989" in problems[0] and "#1985" in problems[0]  # 两个票号都点名
    assert "第二个列表项开头" in problems[0]


def test_swallowed_false_positive_guards(tmp_path) -> None:
    # 裸 `- `(行文连字符)、反引号代码段里的 `- **`、引用块里的行都不算
    # 第二个列表项开头;只有一个小节非空时中英配对也不强制(单条目起草窗)。
    text = (
        "# Changelog\n\n## Unreleased\n\n### 新增 Added\n\n"
        "  - **中文条(#1,2026-12-25)**:行文连字符 - 与代码段 `- **` 都不是条目开头。\n"
        "  - **One (#1, 2026-12-25)**: prose hyphen - and code span `- \"` are not items.\n"
        "  - **引文条(#4,2026-12-25)**:行文里引住的报文 (\"…- \" 未收,引号没闭合\")"
        "不是条目开头。\n"
        "  - **Quoted (#4, 2026-12-25)**: prose (\"…- \" unclosed quote\") is not an item.\n"
    )
    assert ccs.check_text(text) == []
    quoted = (
        "# Changelog\n\n## Unreleased\n\n### 修复 Fixed\n\n"
        "> - **引用块里的条目(#9,2026-12-25)**:不参与 R7/R8。\n"
        "> - \"Quoted item in blockquote (#9, 2026-12-25)\": not collected.\n"
    )
    assert ccs.check_text(quoted) == []


def test_swallowed_inside_fence_green(tmp_path) -> None:
    # 围栏代码块里的行不参与 R7/R8(误报防线)。夹具有判别力(review-2003
    # P2-3:旧夹具围栏内两行恰好配成,删掉围栏防线仍旧绿):围栏内放一条
    # 「英文吞英文」吞行 + 一条无对偶的中文条——去掉 in_fence 防线后
    # 吞行撞 R7、中文条撞 R8,双双变红。
    text = (
        "# Changelog\n\n## Unreleased\n\n### 新增 Added\n\n"
        "- **围栏外成对的(#31,2026-12-25)**:中文。\n"
        "- \"Outside-fence paired (#31, 2026-12-25)\": en.\n"
        "```text\n"
        "- \"artex (#1870)\": Tests.- \"Data-dir declaration republishes "
        "referencing unregistered source names are now reported per file "
        "instead of taking the service down (#1846)\": body.\n"
        "- **围栏内落单的中文条(#32,2026-12-25)**:没配对也不红。\n"
        "```\n"
        "\n### 修复 Fixed\n\n"
        "- **另一对(#33,2026-12-25)**:中文。\n"
        "- \"Another pair (#33, 2026-12-25)\": en.\n"
    )
    assert ccs.check_text(text, pairing_baseline={}) == []


# R8 Unreleased 小节中英配对(#1997):「两条中文相邻无英文」红在
# test_zh_without_en_pair_red(夹具 = scripts/testdata/
# changelog-zh-without-en-pair.md,一个配对好的小节 + 一个两条都是中文条
# 的小节;修前 check_text 为空);「票号不一致」红在
# test_pair_ticket_mismatch_red;「末尾落单」红在 test_pair_orphan_tail_red;
# 「只有一个非空小节不强制」绿在 test_swallowed_false_positive_guards(第一段
# 断言)与 test_single_section_lone_zh_green。
_ZH_NO_EN_FIXTURE = pathlib.Path(__file__).with_name("testdata") / (
    "changelog-zh-without-en-pair.md"
)


def test_zh_without_en_pair_red() -> None:
    # P3-3:与其余 R8 测试统一,显式传 pairing_baseline={},不依赖缺省基线
    # 文件恰好不含夹具哈希。
    problems = ccs.check_text(_ZH_NO_EN_FIXTURE.read_text(encoding="utf-8"),
                              pairing_baseline={})
    assert problems, "两条中文无英文对必须红"
    assert any("12:" in p and "没配成中英一对" in p for p in problems), problems
    assert any("13:" in p and "没配成中英一对" in p for p in problems), problems


def test_pair_ticket_mismatch_red() -> None:
    # 票号错开 = 各自都配不上对(按票号对应判,不按相邻判)。
    text = (
        "# Changelog\n\n## Unreleased\n\n### 新增 Added\n\n"
        "  - **一件事(#1,2026-12-25)**:中文条目。\n"
        "  - **One thing (#2, 2026-12-25)**: English entry with the wrong ticket.\n"
        "\n### 修复 Fixed\n\n"
        "  - **修好的(#4,2026-12-25)**:中文条目。\n"
        "  - **Fixed (#4, 2026-12-25)**: en.\n"
    )
    problems = ccs.check_text(text, pairing_baseline={})
    assert any("7:" in p and "没配成中英一对" in p for p in problems), problems
    assert any("8:" in p and "没配成中英一对" in p for p in problems), problems


def test_all_zh_then_all_en_layout_green() -> None:
    # 2026-12-25 主会话裁:配对按票号 + 内容对应判,不按相邻判——同一小节
    # 「先全部中文再全部英文」的排法(票号两两对应)不许误红。
    text = (
        "# Changelog\n\n## Unreleased\n\n### 新增 Added\n\n"
        "  - **一件事(#1,2026-12-25)**:中文条目。\n"
        "  - **另一件事(#2,2026-12-25)**:中文条目。\n"
        "  - **One thing (#1, 2026-12-25)**: English entry.\n"
        "  - **Another thing (#2, 2026-12-25)**: English entry.\n"
        "\n### 修复 Fixed\n\n"
        "  - **修好的(#4,2026-12-25)**:中文条目。\n"
        "  - **Fixed (#4, 2026-12-25)**: en.\n"
    )
    assert ccs.check_text(text, pairing_baseline={}) == []


def test_pair_orphan_tail_red() -> None:
    text = (
        "# Changelog\n\n## Unreleased\n\n### 新增 Added\n\n"
        "  - **一件事(#1,2026-12-25)**:中文条目。\n"
        "  - **One thing (#1, 2026-12-25)**: English entry.\n"
        "\n### 修复 Fixed\n\n"
        "  - **修好的(#4,2026-12-25)**:中文条目。\n"
        "  - **Fixed (#4, 2026-12-25)**: en.\n"
        "  - **落单的(#5,2026-12-25)**:英文条没写。\n"
    )
    problems = ccs.check_text(text, pairing_baseline={})
    assert any("14:" in p and "没配成中英一对" in p for p in problems), problems


# R8 基线制(2026-12-25 主会话裁):基线外新增不配对条目才红,基线内命中
# 不红、只在 --report 列出;--write-baseline 生成基线文件。
def test_pairing_baseline_outside_red() -> None:
    text = (
        "# Changelog\n\n## Unreleased\n\n### 新增 Added\n\n"
        "  - **一件事(#1,2026-12-25)**:中文条目。\n"
        "  - **One thing (#1, 2026-12-25)**: English entry.\n"
        "\n### 修复 Fixed\n\n"
        "  - **修好的(#4,2026-12-25)**:中文条目。\n"
        "  - **Fixed (#4, 2026-12-25)**: en.\n"
        "  - **新落单的(#9,2026-12-25)**:英文条没写,基线里没有。\n"
    )
    problems = ccs.check_text(text, pairing_baseline={})
    assert any("14:" in p and "不在基线里的未配对条目" in p for p in problems), problems
    assert any("点名行未必是落单那条" in p for p in problems), problems  # P2-5 文案
    empty_baseline_hit = {"修复 Fixed": [ccs._pair_hash(
        "- **新落单的(#9,2026-12-25)**:英文条没写,基线里没有。")]}
    assert ccs.check_text(text, pairing_baseline=empty_baseline_hit) == []


def test_pairing_baseline_cli(tmp_path, capsys) -> None:
    text = (
        "# Changelog\n\n## Unreleased\n\n### 新增 Added\n\n"
        "  - **一件事(#1,2026-12-25)**:中文条目。\n"
        "  - **One thing (#1, 2026-12-25)**: English entry.\n"
        "\n### 修复 Fixed\n\n"
        "  - **修好的(#4,2026-12-25)**:中文条目。\n"
        "  - **Fixed (#4, 2026-12-25)**: en.\n"
        "  - **落单的(#5,2026-12-25)**:英文条没写。\n"
    )
    cl = tmp_path / "CHANGELOG.md"
    cl.write_text(text, encoding="utf-8")
    bl = tmp_path / "baseline.json"
    # 无基线 → 红;--write-baseline 生成后 → 绿;--report 列出基线内条目。
    assert ccs.main(["ccs", "--baseline", str(bl), str(cl)]) == 1
    assert ccs.main(["ccs", "--write-baseline", "--baseline", str(bl), str(cl)]) == 0
    assert bl.exists()
    assert ccs.main(["ccs", "--baseline", str(bl), str(cl)]) == 0
    assert ccs.main(["ccs", "--baseline", str(bl), "--report", str(cl)]) == 0
    out = capsys.readouterr().out
    assert "基线内存量不配对条目 1 条" in out


def test_single_section_lone_zh_green() -> None:
    # 只有(唯一)一个非空小节时不强制配对:单条目刚起草、只有中文条的窗口期。
    text = (
        "# Changelog\n\n## Unreleased\n\n### 新增 Added\n\n"
        "  - **刚起草的中文条(#1,2026-12-25)**:英文条还没写。\n"
    )
    assert ccs.check_text(text) == []


# P1-1(review-2003)语种混合判(2026-12-25 主会话代裁):引号英文条正文引
# 中文词不再被判成中文条(形状判);存量加粗英文条按标题段 CJK 兜底、与各自
# 加粗中文条保住配对(纯形状判会在现网出 +139 新增,读数见工作日志)。
def test_quote_en_with_cjk_body_pairs_green() -> None:
    text = (
        "# Changelog\n\n## Unreleased\n\n### 新增 Added\n\n"
        "- **一件事(#1,2026-12-25)**:中文条目。\n"
        "- \"One thing (#1, 2026-12-25)\": the UI shows 「N 个源等待重建」 "
        "when sources queue for rebuild.\n"
        "\n### 修复 Fixed\n\n"
        "- **另一件(#2,2026-12-25)**:中文条目。\n"
        "- \"Another (#2, 2026-12-25)\": en.\n"
    )
    assert ccs.check_text(text, pairing_baseline={}) == []


def test_bold_en_pairs_with_bold_zh_hybrid_green() -> None:
    # 加粗英文条(标题无 CJK)× 加粗中文条:混合判下配成对;旧整行 CJK 判
    # 同样配成(本条钉住混合判不退化),纯形状判则双双落单(对照 P1-1 读数)。
    text = (
        "# Changelog\n\n## Unreleased\n\n### 新增 Added\n\n"
        "- **一件事(#1,2026-12-25)**:中文条目。\n"
        "- **One thing (#1, 2026-12-25)**: English entry.\n"
        "\n### 修复 Fixed\n\n"
        "- **另一件(#2,2026-12-25)**:中文条目。\n"
        "- **Another (#2, 2026-12-25)**: en.\n"
    )
    assert ccs.check_text(text, pairing_baseline={}) == []


# P1-2(review-2003):读不了的路径退 2(2026-12-17 评审 P0 契约「读不了要
# 红」);--baseline 作末参缺值同样退 2 并点明「缺值」,不许被当成待查路径
# 退 0 打 ok。
def test_unreadable_path_exit_2(tmp_path) -> None:
    prog = "check_changelog_structure.py"
    assert ccs.main([prog, str(tmp_path / "nope.md")]) == 2
    assert ccs.main([prog, "--baseline"]) == 2


# P1-3(review-2003):--write-baseline 棘轮(先例 check_lineno_refs.py 的
# check_base_subset)——写入前对比旧基线,新增哈希 > 0 拒绝(退 2)并点名
# 条目;--allow-grow "<理由>" 才放行,理由打进输出留痕;缺理由的 --allow-grow
# 退 2。
def test_write_baseline_ratchet(tmp_path, capsys) -> None:
    base_text = (
        "# Changelog\n\n## Unreleased\n\n### 新增 Added\n\n"
        "- **一件事(#1,2026-12-25)**:中文条目。\n"
        "- **One thing (#1, 2026-12-25)**: English entry.\n"
        "\n### 修复 Fixed\n\n"
        "- **另一件(#2,2026-12-25)**:中文条目。\n"
        "- **Another (#2, 2026-12-25)**: en.\n"
        "- **落单的(#5,2026-12-25)**:英文条没写。\n"
    )
    grown_text = base_text.replace(
        "- **落单的(#5,2026-12-25)**:英文条没写。\n",
        "- **落单的(#5,2026-12-25)**:英文条没写。\n"
        "- **新落单的(#9,2026-12-25)**:又一条没配对,基线里没有。\n")
    cl = tmp_path / "CHANGELOG.md"
    bl = tmp_path / "baseline.json"
    prog = "check_changelog_structure.py"
    cl.write_text(base_text, encoding="utf-8")
    # 首次写入(无旧基线)放行;
    assert ccs.main([prog, "--write-baseline", "--baseline", str(bl), str(cl)]) == 0
    # 撞红后新增一条落单条再写:棘轮拒绝(退 2)并点名新条目;
    cl.write_text(grown_text, encoding="utf-8")
    assert ccs.main([prog, "--write-baseline", "--baseline", str(bl), str(cl)]) == 2
    err = capsys.readouterr().err
    assert "基线只能减不能增" in err and "新落单的(#9" in err
    # 缺理由的 --allow-grow 退 2;
    assert ccs.main([prog, "--write-baseline", "--allow-grow",
                     "--baseline", str(bl), str(cl)]) == 2
    # 带理由放行,理由进输出留痕,打印「比旧基线 +N / −M 条」。
    assert ccs.main([prog, "--write-baseline", "--allow-grow", "评审裁决理由",
                     "--baseline", str(bl), str(cl)]) == 0
    out = capsys.readouterr().out
    assert "评审裁决理由" in out and "+1 /" in out


# P1-4(review-2003):R7 对 `- "` 的防误报②改标题形状判——「英文吞英文」
# 真吞行(#1846 长标题,票号在匹配点后 137 字,旧的 100 字窗压不住)修后
# 必须红;修前该样 NO R7 HIT(2026-12-25 实测留档工作日志)。
def test_en_swallows_en_red() -> None:
    swallowed = ('- "artex (#1870)": Tests.- "Data-dir declaration republishes '
                 "referencing unregistered source names are now reported per file "
                 'instead of taking the service down (#1846)": body.')
    text = (
        "# Changelog\n\n## Unreleased\n\n### Changed 变更\n\n"
        "- **甲(#1,2026-12-25)**:中。\n"
        "- \"A (#1, 2026-12-25)\": en.\n"
        + swallowed + "\n"
        "\n### Fixed 修复\n\n"
        "- **乙(#2,2026-12-25)**:中。\n"
        "- \"B (#2, 2026-12-25)\": en.\n"
    )
    problems = ccs.check_text(text, pairing_baseline={
        "Changed 变更": [ccs._pair_hash(swallowed)]})
    assert any("第二个列表项开头" in p and "#1870" in p and "#1846" in p
               for p in problems), problems


# P1-4 防误报不回退:行文引住的 `(" - ",…`(现网行 455/456 的 SHORTLIST 门
# 引文形态,闭合引号后接逗号、整段没有 `":` 收尾)在标题形状判下照样压掉,
# 且该对中英条照常配成(R7 与 R8 互不干扰)。
def test_r7_prose_quote_still_suppressed() -> None:
    text = (
        "# Changelog\n\n## Unreleased\n\n### Fixed 修复\n\n"
        "- **SHORTLIST 门 quote 两阶段比对(#1129,2026-12-20)**:剥平后保留"
        "列表连字符(\" - \",行首规则不覆盖,加宽会碰散文连字符,未做)"
        "+ 1 条幽灵 URL。\n"
        "- \"SHORTLIST gate two-stage quote comparison (#1129, 2026-12-20)\": "
        "two keep flattened list hyphens (\" - \" after stripping, not covered "
        "by the line-start rule).\n"
        "\n### 新增 Added\n\n"
        "- **另一件(#2,2026-12-25)**:中文条目。\n"
        "- **Another (#2, 2026-12-25)**: en.\n"
    )
    assert ccs.check_text(text, pairing_baseline={}) == []


# P2-2(review-2003):条目正文下更深的嵌套子列表行(无票号)不当条目——
# 不改时该行落单必红;只收与本小节首个列表项同缩进的行。
def test_nested_sublist_not_entry_green() -> None:
    text = (
        "# Changelog\n\n## Unreleased\n\n### 新增 Added\n\n"
        "- **一件事(#1,2026-12-25)**:中文条目。\n"
        "     - 嵌套子项:五空格缩进,无票号,不当条目。\n"
        "- **One thing (#1, 2026-12-25)**: English entry.\n"
        "\n### 修复 Fixed\n\n"
        "- **另一件(#2,2026-12-25)**:中文条目。\n"
        "- **Another (#2, 2026-12-25)**: en.\n"
    )
    assert ccs.check_text(text, pairing_baseline={}) == []


# P2-5(review-2003):配对键只取标题段票号——中文条正文多引 #9/#10、英文条
# 没引,不得双双落单;同票号多条时点名行未必是落单那条(文案已注明)。
def test_pair_by_title_tickets_not_body_green() -> None:
    text = (
        "# Changelog\n\n## Unreleased\n\n### 新增 Added\n\n"
        "- **一件事(#1,2026-12-25)**:中文条目,详见 #9 与 #10。\n"
        "- \"One thing (#1, 2026-12-25)\": English entry.\n"
        "\n### 修复 Fixed\n\n"
        "- **另一件(#2,2026-12-25)**:中文条目。\n"
        "- **Another (#2, 2026-12-25)**: en.\n"
    )
    assert ccs.check_text(text, pairing_baseline={}) == []


# ---- #2049:小节名比对不分中英先后 + 同名小节判重(报错带段名) ----

def _en_first_dup_fixture() -> str:
    # 夹具 A:英文在前的小节头(2026-12-19 起活文件实际写法),含重复 Added。
    return (
        "# Changelog\n\n"
        "## Unreleased\n\n"
        "### Added 新增\n\n"
        "  - **一件事(#1,2026-12-16)**:中文条目。\n"
        "  - \"One thing (#1, 2026-12-16)\": English entry.\n\n"
        "### Changed 变更\n\n"
        "  - **另一件事(#2,2026-12-16)**:中文条目。\n"
        "  - \"Another thing (#2, 2026-12-16)\": English entry.\n\n"
        "### Added 新增\n\n"
        "  - **重复小节里的条目(#3,2026-12-16)**:中文条目。\n"
        "  - \"Entry in duplicate section (#3, 2026-12-16)\": English entry.\n"
    )


def test_en_first_duplicate_subsection_red(tmp_path) -> None:
    # #2049 夹具 A:英文在前的小节头也要进查重——修前 R1 对这种写法空转(绿),
    # 修后红并点名第一次出现的行号。
    text = _en_first_dup_fixture()
    _write(tmp_path, text)
    problems = ccs.check_text(text)
    assert len(problems) == 1
    assert problems[0].startswith("15:")  # 重复头所在行
    assert "第 5 行" in problems[0]  # 第一次出现的位置
    assert "Unreleased" in problems[0]  # 报错写清所在版本段


def test_mixed_ordering_each_once_green(tmp_path) -> None:
    # #2049 夹具 B:中英混合两种先后写法,但每类小节只有一个 → 仍绿。
    text = (
        "# Changelog\n\n"
        "## Unreleased\n\n"
        "### Added 新增\n\n"
        "  - **一件事(#1,2026-12-16)**:中文条目。\n"
        "  - \"One thing (#1, 2026-12-16)\": English entry.\n\n"
        "### 变更 Changed\n\n"
        "  - **另一件事(#2,2026-12-16)**:中文条目。\n"
        "  - \"Another thing (#2, 2026-12-16)\": English entry.\n\n"
        "### 修复 Fixed\n\n"
        "  - **第三件事(#4,2026-12-16)**:中文条目。\n"
        "  - \"Third thing (#4, 2026-12-16)\": English entry.\n"
    )
    _write(tmp_path, text)
    assert ccs.check_text(text) == []


def test_zh_first_duplicate_subsection_still_red(tmp_path) -> None:
    # #2049 夹具 C:中文在前的重复小节(原有行为)——改前改后都红,不退化。
    text = (
        "# Changelog\n\n"
        "## Unreleased\n\n"
        "### 新增 Added\n\n"
        "  - **一件事(#1,2026-12-16)**:中文条目。\n"
        "  - \"One thing (#1, 2026-12-16)\": English entry.\n\n"
        "### 新增 Added\n\n"
        "  - **重复小节里的条目(#3,2026-12-16)**:中文条目。\n"
        "  - \"Entry in duplicate section (#3, 2026-12-16)\": English entry.\n"
    )
    _write(tmp_path, text)
    problems = ccs.check_text(text)
    assert len(problems) == 1
    assert problems[0].startswith("10:")
    assert "第 5 行" in problems[0]
    assert "Unreleased" in problems[0]


# ---- #2051 回修(review-2049 P1:并段缩进闸;P2-2 / P2-3 补用例) ----

def _buried_fixture() -> str:
    # review-2049 P1 实况形态:并段把后续块的条目留在两格缩进,接在顶格
    # 块之后——渲染成上一条的子列表,并整块掉出 R8 配对收集。
    return (
        "# Changelog\n\n"
        "## Unreleased\n\n"
        "### Fixed 修复\n\n"
        "- **取消时序钉测(#1,2026-12-19)**:中文条目。\n"
        "- \"Flaky cancel-timing test (#1, 2026-12-19)\": English entry.\n"
        "\n"
        "  - **被缩进藏起来的条目(#2,2026-12-19)**:中文条目。\n"
        "  - \"A buried entry (#2, 2026-12-19)\": English entry.\n"
    )


def test_buried_indent_block_red() -> None:
    # 缩进闸:小节内「空行之后、缩进深于基线的 `- ` 行」= 被缩进藏起来的
    # 条目,必须逐行点名。修前没有任何检查 → problems 为空,本测试红。
    problems = ccs.check_text(_buried_fixture(), pairing_baseline={})
    linenos = [int(p.split(":")[0]) for p in problems]
    assert linenos == [10]  # 闸点名块首行;第二行无空行紧跟属同一块,不单独报
    assert all("缩进" in p for p in problems)


def test_buried_block_dedent_restores_green_and_collects_entries() -> None:
    # 并段后的正确形态:后续块条目齐到小节基线 → 缩进闸绿;收集器条目数
    # 与写出的条目总数相等(坏形态里深块条目不被收集,差的就是藏起来的
    # 那两条)。
    bad = _buried_fixture()
    good = bad.replace("  - **被缩进藏起来的条目",
                       "- **被缩进藏起来的条目").replace(
        "  - \"A buried entry", "- \"A buried entry")
    assert ccs.check_text(good, pairing_baseline={}) == []
    bad_count = sum(len(items) for _sec, items in ccs._collect_unreleased_items(bad))
    good_count = sum(len(items) for _sec, items in ccs._collect_unreleased_items(good))
    assert bad_count == 2
    assert good_count == 4


def test_nested_sublist_after_parent_not_buried_green() -> None:
    # 合法嵌套子列表(P2-2 现成写法):深 `- ` 行紧跟上条目行、中间无空行
    # ——是上一条的子项,不是被藏起来的条目,不红。
    text = (
        "# Changelog\n\n## Unreleased\n\n### Fixed 修复\n\n"
        "- **OTX 九条整改(#3,2026-12-18)**:清单:\n"
        "  - 子项一。\n"
        "  - 子项二。\n"
        "- \"OTX nine fixes (#3, 2026-12-18)\": list:\n"
        "  - item one.\n"
        "  - item two.\n"
    )
    assert ccs.check_text(text, pairing_baseline={}) == []


def test_shallow_indent_block_after_deeper_first_red() -> None:
    # review-2049-r3 P2-1:并段顺序反转(小节首块 = 两格缩进的那块)时,
    # 基线跟着首块 = 2,后续顶格块渲染正常但整块掉出 R8 收集。修前闸只
    # 拦「深于基线」,这种浅向块不报 → 本测试红;修后点名顶格块首行,
    # 且收集器只收首块两条(顶格两条掉出收集,行为层证盲区真实存在)。
    text = (
        "# Changelog\n\n"
        "## Unreleased\n\n"
        "### Added 新增\n\n"
        "  - **先起草的两格块(#1,2026-12-19)**:中文条目。\n"
        "  - \"First two-space block (#1, 2026-12-19)\": English entry.\n"
        "\n"
        "- **并段后块才顶格(#2,2026-12-19)**:中文条目。\n"
        "- \"Top-level after merge (#2, 2026-12-19)\": English entry.\n"
    )
    problems = ccs.check_text(text, pairing_baseline={})
    linenos = [int(p.split(":")[0]) for p in problems]
    assert linenos == [10]  # 顶格块首行;块内第二行无空行紧跟不单独报
    assert any("浅于该小节基线" in p for p in problems), problems
    collected = {sec: len(items) for sec, items in ccs._collect_unreleased_items(text)}
    assert collected == {"Added 新增": 2}  # 顶格两条掉出收集 = 闸要拦的盲区


def test_shallow_then_dedent_to_first_block_indent_green() -> None:
    # 同形态的正确修法:顶格块补齐到首块的两格缩进(基线一致)→ 绿,
    # 四条全进 R8 收集(钉住闸不是逼人把首块去缩进、两种修法只认一种)。
    text = (
        "# Changelog\n\n"
        "## Unreleased\n\n"
        "### Added 新增\n\n"
        "  - **先起草的两格块(#1,2026-12-19)**:中文条目。\n"
        "  - \"First two-space block (#1, 2026-12-19)\": English entry.\n"
        "\n"
        "  - **补齐缩进的后块(#2,2026-12-19)**:中文条目。\n"
        "  - \"Indented to match (#2, 2026-12-19)\": English entry.\n"
    )
    assert ccs.check_text(text, pairing_baseline={}) == []
    collected = {sec: len(items) for sec, items in ccs._collect_unreleased_items(text)}
    assert collected == {"Added 新增": 4}


def test_doc_and_internal_subsection_duplicates_red() -> None:
    # review-2049 P2-2:「文档 Documentation」「内部 Internal」此前不在查重
    # 清单,本 PR 却并了文档块——进清单后未发版段同名(同类)重复必须红。
    for name in ("文档 Documentation", "内部 Internal"):
        text = (
            "# Changelog\n\n## Unreleased\n\n"
            f"### {name}\n\n  - **文档条目甲(#1,2026-12-26)**:中文。\n"
            "  - \"Alpha (#1, 2026-12-26)\": English.\n\n"
            f"### {name}\n\n  - **文档条目乙(#2,2026-12-26)**:中文。\n"
            "  - \"Beta (#2, 2026-12-26)\": English.\n"
        )
        problems = ccs.check_text(text)
        assert len(problems) == 1, (name, problems)
        assert name in problems[0]


def test_bian_and_adjust_changed_same_class_red() -> None:
    # review-2049 P2-3:「变更 Changed」与「调整 Changed」同类判重此前只有
    # 注释声明没有用例——两个写法各出现一次也必须红(R1 点第二次那行)。
    text = (
        "# Changelog\n\n"
        "## Unreleased\n\n"
        "### 变更 Changed\n\n  - **备注条目甲(#1,2026-12-16)**:中文。\n\n"
        "### 调整 Changed\n\n  - **备注条目乙(#2,2026-12-16)**:中文。\n"
    )
    problems = ccs.check_text(text)
    assert [int(p.split(":")[0]) for p in problems] == [9]


def test_non_roster_subsection_not_deduped_green() -> None:
    # review-2049 P2-3:清单外小节名 _section_class 返回 None,不参与 R1
    # 查重(未发版段同名两次也绿,宁少算)。
    text = (
        "# Changelog\n\n"
        "## Unreleased\n\n"
        "### 备注 Notes\n\n  - **备注条目甲(#1,2026-12-16)**:中文。\n"
        "  - \"Alpha (#1, 2026-12-16)\": English.\n\n"
        "### 备注 Notes\n\n  - **备注条目乙(#2,2026-12-16)**:中文。\n"
        "  - \"Beta (#2, 2026-12-16)\": English.\n"
    )
    assert ccs.check_text(text) == []


def test_live_unreleased_subsections_pinned() -> None:
    # review-2049 P2-3:本 PR 对活文件并段的唯一回归保护——未发版段恰好
    # 5 个小节,名字逐字钉住。
    master_doc = _SCRIPT.parent.parent / "doc" / "CHANGELOG.md"
    text = master_doc.read_text(encoding="utf-8")
    lines = text.splitlines()
    start = next(i for i, l in enumerate(lines)
                 if l.startswith("## ") and l.strip()[3:].strip() == "Unreleased") + 1
    end = next((i for i in range(start, len(lines)) if lines[i].startswith("## ")),
               len(lines))
    subs = [l.strip()[4:] for l in lines[start:end] if l.startswith("### ")]
    assert subs == ["Added 新增", "Changed 变更", "Fixed 修复", "Removed 移除",
                    "文档 Documentation"]
