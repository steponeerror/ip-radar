#!/usr/bin/env python3
"""test_check_conflict_markers.py — 冲突标记闸自身的单测(#1494)。

① 真仓干净树退 0(红即真仓已带标记,不许静默);
② 带标记的临时文件退 1 且输出点名 file:line;
③ 只有孤行 `=======` 的 markdown(setext 标题)不算命中——开标记缺席时
   分隔线合法,宁少算。

跑法: /home/huxiao/dev/pi-ip-lookup-tool/backend/.venv/bin/python -m pytest scripts/test_check_conflict_markers.py -q
"""
from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location(
    "check_conflict_markers", SCRIPTS / "check_conflict_markers.py")
ccm = importlib.util.module_from_spec(_spec)
sys.modules["check_conflict_markers"] = ccm
_spec.loader.exec_module(ccm)

REPO_ROOT = SCRIPTS.parent


def test_clean_repo_exit_0(capsys):
    assert ccm.main([str(REPO_ROOT)]) == 0
    out = capsys.readouterr().out
    assert "无冲突标记" in out


def test_marked_file_exit_1_and_reports_path(tmp_path, capsys):
    f = tmp_path / "manual.md"
    f.write_text("intro\n<<<<<<< HEAD\nours\n=======\ntheirs\n>>>>>>> origin/master\n",
                 encoding="utf-8")
    assert ccm.main([str(tmp_path)]) == 1
    out = capsys.readouterr().out
    assert str(f) in out
    assert "3 处" in out  # 开标记、孤行分隔线、闭标记各点一处
    assert out.count(str(f)) == 3  # 三处命中逐条点名同一路径


def test_markdown_setext_equals_alone_is_clean(tmp_path):
    f = tmp_path / "readme.md"
    f.write_text("Title\n=======\nbody text\n", encoding="utf-8")
    assert ccm.scan_text(f.read_text(encoding="utf-8")) == []


def test_fixture_exclusion_narrowed_to_test_paths(tmp_path):
    """#1494 一审 P2-C:fixtures 豁免收窄到测试路径;非测试路径下
    叫 fixtures 的目录照扫(ops/pipeline-core/fixtures/precedents/ 活
    判例文档是 #1431 同形态,不许整段放过)。"""
    (tmp_path / "backend/tests/x/fixtures").mkdir(parents=True)
    (tmp_path / "ops/pipeline-core/fixtures/precedents").mkdir(parents=True)
    marked = "a\n<<<<<<< HEAD\nb\n"
    (tmp_path / "backend/tests/x/fixtures/sample.md").write_text(marked, encoding="utf-8")
    live = tmp_path / "ops/pipeline-core/fixtures/precedents/ruling.md"
    live.write_text(marked, encoding="utf-8")
    files = ccm.collect_files(tmp_path)
    assert live in files, "非测试路径下 fixtures 目录要照扫"
    assert not any("tests" in p.parts for p in files), "测试路径下 fixtures 不扫"
    # 点名腿:真仓扫到非测试路径 fixtures 里的标记要报红
    assert ccm.main([str(tmp_path)]) == 1
