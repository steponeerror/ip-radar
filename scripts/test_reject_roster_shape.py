"""拒收名册文件形状闸(#1478 / #1527 评审 P3-7)。

名册文件 `reject-roster.json` 在嵌套 docs 仓(`docs/ops/rounds/`),主仓 CI 看不到它;
本测试 = 文件在场时的形状闸:缺 candidate、重复 candidate、issue 非数、date 格式坏
都当场红。文件不在场(裸检出 / CI 没有 docs 仓)就 skip——形状闸只属开发机与本地。
路径解析:`IP_RADAR_DOCS_ROOT` env 优先,回落仓根 `docs/`;两处都无文件即 skip。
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
