"""scripts/resolve_changelog_conflict.py 单测(2026-12-06,运维批合并工具转正)。

跑法(工作树根,主检出 backend venv 解释器):
    <venv-python> -m pytest -q scripts/test_resolve_changelog_conflict.py

钉什么(每条写明在什么变异下会红):
- 「ours/theirs 顺序对调」红在 test_resolves_one_block_ours_first
  (口径:本分支条目在前);
- 「块数统计写死 1」红在 test_resolves_two_blocks;
- 「没有冲突块也写文件」红在 test_no_block_leaves_file_untouched
  (文件字节不变、不留临时文件、退出码 1);
- 「去掉解后标记复查」红在 test_diff3_style_refused:没有复查时两路正则
  会把 `||||||| base` 段也当成条目静默写进文件;
- 「解后标记复查用全文子串」红在 test_literal_marker_in_body_resolves
  (#1960:正文里字面写着反引号包住的 `|||||||`——如 CHANGELOG #1494 条目
  ——不是行首标记,不该挡落盘;判断口径与 check_conflict_markers.py 的
  scan_text 一致,按行首);
- 「行首判断放过真 diff3 段」红在 test_line_anchored_marker_still_refused:
  两路块 ours 段里真有行首 `||||||| base`,解后残留行首标记必须仍退 2
  且文件原样不动;
- 「解完不跑结构检查」红在 test_structure_check_exit_3:解完的文件里
  Unreleased 有两个「### 变更 Changed」时退出码必须是 3(#1207,评审
  P1-2 指出这段此前零测试);
- 「块匹配正则不锚行首」红在 test_theirs_literal_closer_resolves 与
  test_ours_literal_opener_resolves(#1960 评审 P1:theirs/ours 条目
  正文里的行中字面 `>>>>>>> `/`<<<<<<< ` 会提前截断懒惰匹配——
  不锚行首时真闭合标记行残留在解后文本里、甚至被替换吃掉,输出静默
  损坏,条目必须逐字保留);
- 「与 scan_text 口径漂移」红在 test_marker_lines_matches_scan_text
  (#1960 评审 P2-a:对照一组含正常块、diff3 块、行中字面、setext
  下划线、CRLF 的文本,两边布尔结果必须一致);
- 「混着一块 diff3 放行」红在 test_mixed_normal_and_diff3_refused
  (#1960 评审 P2-b:一块正常 + 一块 diff3 必须整体退 2 且文件不动)。

没钉的(备案):「先写临时文件再替换」这条写法没有单测——它防的是
写一半被杀留下半截 CHANGELOG,属防御性写法,行为上与直接覆盖等价。
"""

from __future__ import annotations

import importlib.util
import pathlib

import pytest

_SCRIPT = pathlib.Path(__file__).with_name("resolve_changelog_conflict.py")
_spec = importlib.util.spec_from_file_location("resolve_changelog_conflict", _SCRIPT)
assert _spec is not None and _spec.loader is not None
rcc = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(rcc)


def _conflict(ours: str, theirs: str) -> str:
    return (
        "### 变更 Changed\n\n"
        f"<<<<<<< HEAD\n{ours}=======\n{theirs}>>>>>>> origin/master\n"
        "  - older\n"
    )


def test_resolves_one_block_ours_first() -> None:
    text = _conflict("  - ours-zh\n  - ours-en\n", "  - theirs-zh\n")
    out, n = rcc.resolve_text(text)
    assert n == 1
    assert out == (
        "### 变更 Changed\n\n"
        "  - ours-zh\n  - ours-en\n  - theirs-zh\n  - older\n"
    )


def test_resolves_two_blocks() -> None:
    text = _conflict("  - a\n", "  - b\n") + _conflict("  - c\n", "  - d\n")
    out, n = rcc.resolve_text(text)
    assert n == 2
    assert "a\n  - b\n" in out and "c\n  - d\n" in out
    assert not rcc._marker_lines(out)


def test_no_block_leaves_file_untouched(tmp_path: pathlib.Path) -> None:
    p = tmp_path / "CHANGELOG.md"
    p.write_text("### 变更 Changed\n\n  - only\n", encoding="utf-8")
    rc = rcc.main(["x", str(p)])
    assert rc == 1
    assert p.read_text(encoding="utf-8") == "### 变更 Changed\n\n  - only\n"
    assert list(tmp_path.iterdir()) == [p]


def test_diff3_style_refused(tmp_path: pathlib.Path) -> None:
    p = tmp_path / "CHANGELOG.md"
    text = (
        "<<<<<<< HEAD\n  - ours\n||||||| base\n  - base\n=======\n"
        "  - theirs\n>>>>>>> origin/master\n"
    )
    p.write_text(text, encoding="utf-8")
    rc = rcc.main(["x", str(p)])
    assert rc == 2
    assert p.read_text(encoding="utf-8") == text
    assert list(tmp_path.iterdir()) == [p]


def test_literal_marker_in_body_resolves(tmp_path: pathlib.Path) -> None:
    # #1960:ours 条目正文里字面含反引号包住的 `|||||||`(照 CHANGELOG
    # #1494 条目的写法),不在行首,解完不得被当成残留标记退 2。
    p = tmp_path / "CHANGELOG.md"
    ours = "  - 正文里写着 diff3 / zdiff3 风格多出的 `|||||||` 段(#1494)\n"
    p.write_text(_conflict(ours, "  - theirs\n"), encoding="utf-8")
    rc = rcc.main(["x", str(p)])
    assert rc == 0, "正文里的字面 `|||||||` 被误判为残留冲突标记"
    resolved = p.read_text(encoding="utf-8")
    assert "`|||||||`" in resolved
    assert not rcc._marker_lines(resolved)


def test_theirs_literal_closer_resolves(tmp_path: pathlib.Path) -> None:
    # #1960 评审 P1:theirs 条目正文里行中字面 `>>>>>>> `(照本 PR 写进
    # CHANGELOG 的条目)不得截断块匹配——不锚行首时,懒惰分组停在字面处,
    # 真闭合标记行残留(甚至被替换吃掉),输出静默损坏。条目必须逐字保留。
    p = tmp_path / "CHANGELOG.md"
    theirs = "  - master 条目\n  - 行首 `<<<<<<< ` / `>>>>>>> ` / `||||||| ` 算\n"
    text = _conflict("  - ours\n", theirs)
    p.write_text(text, encoding="utf-8")
    rc = rcc.main(["x", str(p)])
    assert rc == 0, "theirs 正文里的字面 `>>>>>>> ` 截断了块匹配"
    resolved = p.read_text(encoding="utf-8")
    assert resolved == "### 变更 Changed\n\n  - ours\n" + theirs + "  - older\n"
    assert not rcc._marker_lines(resolved)
    assert list(tmp_path.iterdir()) == [p]


def test_ours_literal_opener_resolves(tmp_path: pathlib.Path) -> None:
    # #1960 评审 P1 同族缺口:ours 条目正文里行中字面 `<<<<<<< ` 不得让
    # 块匹配提前起跑(同族症状:退 2 或输出损坏)。
    p = tmp_path / "CHANGELOG.md"
    ours = "  - 行首 `<<<<<<< ` 算标记,行中 `<<<<<<< ` 字面不算\n"
    p.write_text(_conflict(ours, "  - theirs\n"), encoding="utf-8")
    rc = rcc.main(["x", str(p)])
    assert rc == 0, "ours 正文里的字面 `<<<<<<< ` 截断了块匹配"
    resolved = p.read_text(encoding="utf-8")
    assert resolved == "### 变更 Changed\n\n" + ours + "  - theirs\n  - older\n"
    assert not rcc._marker_lines(resolved)
    assert list(tmp_path.iterdir()) == [p]


def test_mixed_normal_and_diff3_refused(tmp_path: pathlib.Path) -> None:
    # #1960 评审 P2-b:一块正常 + 一块 diff3,残留判断对整份解后文本做,
    # 必须整体退 2 且文件原样不动。
    p = tmp_path / "CHANGELOG.md"
    normal = _conflict("  - a\n", "  - b\n")
    diff3 = (
        "<<<<<<< HEAD\n  - ours\n||||||| base\n  - base\n=======\n"
        "  - theirs\n>>>>>>> origin/master\n"
    )
    text = normal + diff3
    p.write_text(text, encoding="utf-8")
    rc = rcc.main(["x", str(p)])
    assert rc == 2
    assert p.read_text(encoding="utf-8") == text
    assert list(tmp_path.iterdir()) == [p]


def test_marker_lines_matches_scan_text() -> None:
    # #1960 评审 P2-a:把「_marker_lines 与 check_conflict_markers.py 的
    # scan_text 口径一致」从注释变成可证伪——任一边漂移这条就红。
    ccm_spec = importlib.util.spec_from_file_location(
        "check_conflict_markers",
        pathlib.Path(__file__).with_name("check_conflict_markers.py"),
    )
    assert ccm_spec is not None and ccm_spec.loader is not None
    ccm = importlib.util.module_from_spec(ccm_spec)
    ccm_spec.loader.exec_module(ccm)
    samples = [
        "正常文本,没有标记\n",
        _conflict("  - a\n", "  - b\n"),
        "<<<<<<< HEAD\n  - a\n||||||| base\n  - b\n=======\n  - c\n>>>>>>> m\n",
        "行中字面 `<<<<<<< ` / `>>>>>>> ` / `||||||| ` 不算\n",
        "<<<<<<< HEAD\n行中 `>>>>>>> ` 字面\n=======\n  - b\n>>>>>>> m\n",
        "setext 标题\n=========\n正文\n",
        "孤行分隔线\n=======\n后文\n",
        _conflict("  - a\n", "  - b\n").replace("\n", "\r\n"),
        "<<<<<<< HEAD\r\n  - a\r\n=======\r\n  - b\r\n>>>>>>> m\r\n",
    ]
    for t in samples:
        assert bool(rcc._marker_lines(t)) == bool(ccm.scan_text(t)), (
            f"口径漂移:\n{t!r}\n_marker_lines={rcc._marker_lines(t)!r} "
            f"scan_text={ccm.scan_text(t)!r}"
        )


def test_line_anchored_marker_still_refused(tmp_path: pathlib.Path) -> None:
    # 行首 `||||||| `(diff3 段)是真标记:解后残留仍退 2 且文件原样不动。
    p = tmp_path / "CHANGELOG.md"
    text = _conflict("||||||| base\n  - ours\n", "  - theirs\n")
    p.write_text(text, encoding="utf-8")
    rc = rcc.main(["x", str(p)])
    assert rc == 2
    assert p.read_text(encoding="utf-8") == text
    assert list(tmp_path.iterdir()) == [p]


def test_main_writes_resolved_file(tmp_path: pathlib.Path) -> None:
    p = tmp_path / "CHANGELOG.md"
    p.write_text(_conflict("  - ours\n", "  - theirs\n"), encoding="utf-8")
    rc = rcc.main(["x", str(p)])
    assert rc == 0
    assert p.read_text(encoding="utf-8") == (
        "### 变更 Changed\n\n  - ours\n  - theirs\n  - older\n"
    )
    assert list(tmp_path.iterdir()) == [p]


def test_wrong_usage_exit_2(capsys: pytest.CaptureFixture[str]) -> None:
    assert rcc.main(["x"]) == 2
    assert "usage:" in capsys.readouterr().err


def test_structure_check_exit_3(tmp_path: pathlib.Path) -> None:
    # 解完落盘后结构检查红:Unreleased 里两个「### 变更 Changed」→ 退出码 3,
    # 且文件已经解好落盘(与退出码 1/2 的「原样不动」不同,见 docstring)。
    p = tmp_path / "CHANGELOG.md"
    inner = _conflict("  - ours\n", "  - theirs\n")
    text = f"## Unreleased\n\n{inner}### 变更 Changed\n\n  - dup\n"
    p.write_text(text, encoding="utf-8")
    rc = rcc.main(["x", str(p)])
    assert rc == 3
    resolved = p.read_text(encoding="utf-8")
    assert "<<<" not in resolved
    assert resolved.count("### 变更 Changed") == 2
    assert list(tmp_path.iterdir()) == [p]
