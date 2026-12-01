"""#727 漂移钉:调度模型特例清单(review round4 卡 13 的 11 项)。

代码侧枚举 = ``ipdb._scheduler.SCHEDULING_SPECIAL_CASES``(键名 + 相对
backend/ 的源文件路径 + 锚字符串);文档侧 = 文档仓
``docs/ops/scheduling-special-cases.md``(嵌套私有仓,主检出有、worktree
缺)。三个断言:

①文档 ``### N.`` 条目数 == ``len(SCHEDULING_SPECIAL_CASES)``——新增/收掉
  特例必须两头同改,清单漂移即红;
②文档全文含每个枚举键名(键名漂移即红);
③剥掉常量块后,每个锚字符串仍能在对应源文件里找到(实现被挪走/改名
  即红;剥块是防止常量表自己的字符串把断言③喂成自证)。

worktree 里跑(缺文档仓时①② skip,只跑③;跑法见本文件尾部):
    IP_RADAR_DOCS_REPO=/home/huxiao/dev/pi-ip-lookup-tool/docs \\
      backend/.venv/bin/python -m pytest \\
      backend/tests/core/test_scheduling_special_cases.py

主检出不设 IP_RADAR_DOCS_REPO 也能跑全量(文档仓按 repo 根的 ``docs/``
解析)。
"""
import os
import re
from pathlib import Path

import pytest

import ipdb
from ipdb._scheduler import SCHEDULING_SPECIAL_CASES

BACKEND_DIR = Path(ipdb.__file__).resolve().parent.parent
DOC_REL = ("ops", "scheduling-special-cases.md")
# 常量块在源码里的头尾标记:剥掉后再 grep 锚,防止表内字符串自证。
_PIN_HEADER = "#727 漂移钉"
_PIN_FOOT = "}"


def _doc_path() -> Path | None:
    env = os.environ.get("IP_RADAR_DOCS_REPO")
    root = Path(env) if env else BACKEND_DIR.parent / "docs"
    p = root.joinpath(*DOC_REL)
    return p if p.is_file() else None


def _strip_pin_block(text: str) -> str:
    """Drop the SCHEDULING_SPECIAL_CASES block (header comment .. closing
    brace) so needle checks look at real implementation code only."""
    out: list[str] = []
    in_block = False
    for ln in text.splitlines():
        if _PIN_HEADER in ln:
            in_block = True
            continue
        if in_block:
            if ln.rstrip() == _PIN_FOOT:
                in_block = False
            continue
        out.append(ln)
    return "\n".join(out)


def test_doc_entry_count_matches_code_enumeration() -> None:
    doc = _doc_path()
    if doc is None:
        pytest.skip(
            "文档仓不在(worktree 缺嵌套 docs 仓);全量跑法:"
            "IP_RADAR_DOCS_REPO=<主检出>/docs pytest "
            "backend/tests/core/test_scheduling_special_cases.py")
    text = doc.read_text(encoding="utf-8")
    headings = re.findall(r"^### \d+\. ", text, flags=re.M)
    assert len(headings) == len(SCHEDULING_SPECIAL_CASES), (
        f"特例清单漂移:文档 {len(headings)} 条 vs 代码枚举 "
        f"{len(SCHEDULING_SPECIAL_CASES)} 条;新增/收掉特例必须文档 "
        f"({doc})与 _scheduler.SCHEDULING_SPECIAL_CASES 同改")


def test_doc_contains_every_key() -> None:
    doc = _doc_path()
    if doc is None:
        pytest.skip(
            "文档仓不在(worktree 缺嵌套 docs 仓);全量跑法:"
            "IP_RADAR_DOCS_REPO=<主检出>/docs pytest "
            "backend/tests/core/test_scheduling_special_cases.py")
    text = doc.read_text(encoding="utf-8")
    for key in SCHEDULING_SPECIAL_CASES:
        assert key in text, (
            f"特例键 {key!r} 在文档 {doc} 找不到——键名漂移,文档条目与 "
            f"_scheduler.SCHEDULING_SPECIAL_CASES 必须同名")


def test_code_anchor_still_greppable() -> None:
    for key, (rel, needle) in SCHEDULING_SPECIAL_CASES.items():
        src = (BACKEND_DIR / rel).read_text(encoding="utf-8")
        assert needle in _strip_pin_block(src), (
            f"特例 {key!r} 的锚 {needle!r} 在 {rel} 找不到——实现被挪走/"
            f"改名,同步改 _scheduler.SCHEDULING_SPECIAL_CASES 与文档仓 "
            f"docs/ops/scheduling-special-cases.md")
