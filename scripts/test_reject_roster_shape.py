"""拒收名册文件形状闸(#1478 / #1527 评审 P3-7)。

名册文件 `reject-roster.json` 在嵌套 docs 仓(`docs/ops/rounds/`),主仓 CI 看不到它;
本测试 = 文件在场时的形状闸:缺 candidate、重复 candidate、issue 非数、date 格式坏
都当场红。文件不在场(裸检出 / CI 没有 docs 仓)就 skip——形状闸只属开发机与本地。
路径解析:`IP_RADAR_DOCS_ROOT` env 优先,回落仓根 `docs/`;两处都无文件即 skip。
内联回放表比对(#1527 评审 P2-4):文件在场时还与
`ops/agent-v2/tests/enqueue-issues.test.mjs` 的回放内联名册逐值比对(正则抽出
`const roster = [...]` 常量后 json.loads),防两份静默漂移。
"""

import json
import os
import re
from pathlib import Path

import pytest

_REPO_ROOT = Path(__file__).resolve().parents[1]


def _roster_path() -> Path | None:
    env = os.environ.get("IP_RADAR_DOCS_ROOT")
    candidates = [Path(env)] if env else [_REPO_ROOT / "docs"]
    for root in candidates:
        p = root / "ops" / "rounds" / "reject-roster.json"
        if p.is_file():
            return p
    return None


def test_reject_roster_shape():
    p = _roster_path()
    if p is None:
        pytest.skip("reject-roster.json 不在场(裸检出/CI 无 docs 仓;形状闸只属本地)")
    raw = json.loads(p.read_text(encoding="utf-8"))
    rows = raw.get("rejected")
    assert isinstance(rows, list) and rows, "顶层 rejected 必须是非空数组"
    seen: set[str] = set()
    for i, r in enumerate(rows):
        ctx = f"rejected[{i}]"
        cand = r.get("candidate")
        assert isinstance(cand, str) and cand.strip(), f"{ctx}.candidate 缺失或空"
        assert cand == cand.lower(), f"{ctx}.candidate 须小写 slug(loadRejectRoster 键归一口径)"
        assert cand not in seen, f"{ctx}.candidate 重复:{cand}"
        seen.add(cand)
        issue = r.get("issue")
        assert issue is None or isinstance(issue, int), f"{ctx}.issue 非数(字符串票号留痕会掉票号,#1527 评审 P3-7):{issue!r}"
        date = r.get("date")
        assert isinstance(date, str) and re.fullmatch(r"\d{4}-\d{2}-\d{2}", date), f"{ctx}.date 非 YYYY-MM-DD:{date!r}"
        assert isinstance(r.get("reason"), str) and r["reason"].strip(), f"{ctx}.reason 缺失或空"
        assert r.get("source"), f"{ctx}.source 缺失(留痕须有出处)"


def _replay_inline_roster() -> list | None:
    """从 enqueue-issues.test.mjs 抽回放用例的内联名册(P1-2 整份真名册);抽不到= None。"""
    p = _REPO_ROOT / "ops" / "agent-v2" / "tests" / "enqueue-issues.test.mjs"
    if not p.is_file():
        return None
    text = p.read_text(encoding="utf-8")
    for m in re.finditer(r"const roster = (\[\n.*?\n  \]);", text, re.S):
        if "alice39s_ipinfo_csv_lite" not in m.group(1):  # 回放用例才内联整份交付名册
            continue
        # JS 对象字面量 → JSON:键无引号补引号;末行尾逗号去掉(仅限本平铺对象形状)
        body = re.sub(r"([{,]\s*)([A-Za-z_]\w*)(\s*:)", r'\1"\2"\3', m.group(1))
        return json.loads(re.sub(r",\s*\]", "]", body))
    return None


def test_reject_roster_matches_replay_inline():
    """#1527 评审 P2-4:docs 仓名册与回放内联表同值同序——回放钉的就是交付名册,漂移当场红。"""
    p = _roster_path()
    if p is None:
        pytest.skip("reject-roster.json 不在场(裸检出/CI 无 docs 仓;形状闸只属本地)")
    inline = _replay_inline_roster()
    if inline is None:
        pytest.skip("回放内联名册抽不到(测试文件不在场或已重构)")
    delivered = json.loads(p.read_text(encoding="utf-8")).get("rejected")
    assert delivered == inline, (
        "docs 仓名册与 enqueue-issues.test.mjs 回放内联表漂移——"
        "改名册请同步改回放内联表(或反之),两者必须同值同序"
    )
