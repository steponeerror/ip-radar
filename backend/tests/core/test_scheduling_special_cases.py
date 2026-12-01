"""#727 漂移钉:调度模型特例清单(review round4 卡 13 的 11 项)。

代码侧枚举 = ``ipdb._scheduler.SCHEDULING_SPECIAL_CASES``(键名 + 相对
backend/ 的源文件路径 + 锚字符串);文档侧 = 文档仓
``docs/ops/scheduling-special-cases.md``(嵌套私有仓,主检出有、worktree
缺)。三个断言:

①文档 ``### N.`` 条目数 == ``len(SCHEDULING_SPECIAL_CASES)``——新增/收掉
  特例必须两头同改,清单漂移即红;
②文档 ``### N. <key>`` 标题键序列 == 枚举键序列(同名同序,键名漂移
  即红;钉标题而非全文子串,后缀改名也红);
③剥掉常量块后,每个锚字符串仍能在对应源文件里找到(实现被挪走/改名
  即红;剥块是防止常量表自己的字符串把断言③喂成自证,剥块是否真的
  发生有显式断言,头标记措辞漂移即红)。

CI 上永远 skip ①②(嵌套 docs 仓不入 CI checkout,ci.yml 既有静默 skip
判例),CI 只跑③;①②是本地/主检出门,合并前跑一次带
``IP_RADAR_DOCS_REPO`` 的全量。

跑法(cwd 必须 = backend/:``import ipdb`` 靠 ``python -m`` 把 cwd 放进
sys.path,从仓根跑会 ModuleNotFoundError: No module named 'ipdb'):
    cd backend && IP_RADAR_DOCS_REPO=<主检出>/docs \
      <主检出>/backend/.venv/bin/python -m pytest \
      tests/core/test_scheduling_special_cases.py

主检出不设 IP_RADAR_DOCS_REPO 也能跑全量(文档仓按 backend 上级的
``docs/`` 解析;cwd 仍须 = backend/)。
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
            "cd backend && IP_RADAR_DOCS_REPO=<主检出>/docs "
            "<主检出>/backend/.venv/bin/python -m pytest "
            "tests/core/test_scheduling_special_cases.py")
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
            "cd backend && IP_RADAR_DOCS_REPO=<主检出>/docs "
            "<主检出>/backend/.venv/bin/python -m pytest "
            "tests/core/test_scheduling_special_cases.py")
    text = doc.read_text(encoding="utf-8")
    # 钉 `### N. <key>` 标题本身,不是全文子串:全文含键名挡不住
    # 「标题改名 + 正文残留旧键」式漂移(评审建议改 5)。
    heads = re.findall(r"^### \d+\. ([a-z0-9-]+)", text, flags=re.M)
    assert heads == list(SCHEDULING_SPECIAL_CASES), (
        f"特例键漂移:文档标题键序列 {heads} vs 代码枚举 "
        f"{list(SCHEDULING_SPECIAL_CASES)}(须同名同序)——文档 ({doc}) "
        f"与 _scheduler.SCHEDULING_SPECIAL_CASES 必须同改")


def test_code_anchor_still_greppable() -> None:
    for key, (rel, needle) in SCHEDULING_SPECIAL_CASES.items():
        src = (BACKEND_DIR / rel).read_text(encoding="utf-8")
        stripped = _strip_pin_block(src)
        # 防呆:头标记一次都没命中时剥块原样返回全文,锚断言会拿常量
        # 表自己的字符串自证、恒绿零信号(评审必改 4)。模块 docstring
        # 只含 ``SCHEDULING_SPECIAL_CASES,``对拍``,不含 ``: dict``,
        # 不会误伤。
        assert "SCHEDULING_SPECIAL_CASES: dict" not in stripped, (
            "剥块失效:头标记 _PIN_HEADER 与 _scheduler.py 常量块头注释"
            "不一致——先同步两处措辞,否则锚断言③退化为自证")
        assert needle in stripped, (
            f"特例 {key!r} 的锚 {needle!r} 在 {rel} 找不到——实现被挪走/"
            f"改名,同步改 _scheduler.SCHEDULING_SPECIAL_CASES 与文档仓 "
            f"docs/ops/scheduling-special-cases.md")
