#!/usr/bin/env python3
"""test_check_copy_sync.py — 文案多落点同步门自身的单测。

三件事:
① 名单 schema 校验(全绿仓上 validate_schema 应零问题;坏名单应逐条点名);
② 对真仓跑一遍 check 应绿(红即真仓已漂,不许静默);
③ 造一个「改 zh 不改 contrast 串」的临时 fixture 应红 —— 用 PR #1249 首轮
   CI 红的事实形状(7971ee34e 之前:#1246 空态文案统一后 contrast_scan.py
   的 page.wait_for_text 等待串没跟着改)。

跑法: /home/huxiao/dev/pi-ip-lookup-tool/backend/.venv/bin/python -m pytest scripts/test_check_copy_sync.py -q
"""
from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

import pytest

SCRIPTS = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location("check_copy_sync", SCRIPTS / "check_copy_sync.py")
ccs = importlib.util.module_from_spec(_spec)
sys.modules["check_copy_sync"] = ccs
_spec.loader.exec_module(ccs)

REPO_ROOT = SCRIPTS.parent
ZH = REPO_ROOT / "frontend/src/i18n/locales/zh-CN.json"
EN = REPO_ROOT / "frontend/src/i18n/locales/en.json"


# ---------- ① schema ----------

def test_roster_schema_clean_on_real_repo():
    assert ccs.validate_schema() == []
    assert len(ccs.ROSTER) >= 4  # 近 7 天四组至少都登记了


def test_roster_schema_rejects_unknown_policy_and_missing_why():
    bad = [
        {"id": "x1", "why": "没写 PR 号",
         "canonical": {"path": ccs.ZH_LOCALE, "key": "csvExport.truncatedLines"},
         "mirrors": []},
        {"id": "x2", "why": "#991 测试",
         "canonical": {"path": ccs.ZH_LOCALE, "key": "csvExport.truncatedLines"},
         "mirrors": [{"path": ccs.EN_LOCALE, "policy": "bogus", "key": "k"}]},
    ]
    problems = ccs.validate_schema(bad)
    assert any("PR 号" in p for p in problems)
    assert any("未知策略" in p for p in problems)
    assert any("id 重复" in p for p in ccs.validate_schema(bad + [bad[0]]))


def test_roster_schema_rejects_missing_canonical_key():
    bad = [{"id": "x", "why": "#999 演练",
            "canonical": {"path": ccs.ZH_LOCALE, "key": "no.such.key"},
            "mirrors": []}]
    assert any("不存在" in p for p in ccs.validate_schema(bad))


# ---------- ② 真仓绿 ----------

def test_real_repo_green():
    assert ccs.check(REPO_ROOT) == []


# ---------- ③ fixture 红(#1249 首轮形状) ----------

def _fixture_repo(tmp_path: Path) -> Path:
    """最小夹具:双语 locale + contrast 等待串 + 测试断言,五落点齐。"""
    root = tmp_path / "repo"
    (root / "frontend/src/i18n/locales").mkdir(parents=True)
    (root / "scripts").mkdir()
    (root / "frontend/src/components/__tests__").mkdir(parents=True)
    (root / "doc").mkdir()
    zh = {"result.relations.status.nonePointHere": "未查询到关联数据"}
    en = {"result.relations.status.nonePointHere": "No related data found"}
    (root / ccs.ZH_LOCALE).write_text(json.dumps(zh, ensure_ascii=False), encoding="utf-8")
    (root / ccs.EN_LOCALE).write_text(json.dumps(en, ensure_ascii=False), encoding="utf-8")
    (root / "scripts/contrast_scan.py").write_text(
        'page.wait_for_text("未查询到关联数据", timeout=5000)\n', encoding="utf-8"
    )
    (root / "frontend/src/components/__tests__/RelationsSection.test.tsx").write_text(
        'expect(await screen.findByText(/No related data found|未查询到关联数据/))\n',
        encoding="utf-8",
    )
    (root / "doc/MANUAL.zh-CN.md").write_text("状态行写「未查询到关联数据」。\n", encoding="utf-8")
    (root / "doc/MANUAL.md").write_text('the status line says "No related data found".\n',
                                        encoding="utf-8")
    return root


def test_stale_contrast_wait_string_goes_red(tmp_path):
    """#1249 首轮形状:zh 改了,contrast_scan.py 的等待串没跟。"""
    root = _fixture_repo(tmp_path)
    zh = json.loads((root / ccs.ZH_LOCALE).read_text(encoding="utf-8"))
    zh["result.relations.status.nonePointHere"] = "有这类数据，但没有一条指向它；这不等于它没有"
    (root / ccs.ZH_LOCALE).write_text(json.dumps(zh, ensure_ascii=False), encoding="utf-8")
    failures = ccs.check(root, roster=[
        e for e in ccs.ROSTER if e["id"] == "relations-none-point-here"
    ])
    joined = "\n".join(failures)
    assert "scripts/contrast_scan.py" in joined, joined
    assert "RelationsSection.test.tsx" in joined, joined
    assert "doc/MANUAL" in joined, joined
    assert "修法" in joined


def test_no_op_when_everything_synced(tmp_path):
    root = _fixture_repo(tmp_path)
    assert ccs.check(root, roster=[
        e for e in ccs.ROSTER if e["id"] == "relations-none-point-here"
    ]) == []


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-q"]))
