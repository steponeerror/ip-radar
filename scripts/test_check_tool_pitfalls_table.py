"""check_tool_pitfalls_table.py 的门(2026-12-25 correct,#2005 错类 4)。

- 合成文本:好文本绿;「维护规矩」后面追加条目 / 表格行掉在表外 → 红并点出行号;
- --self-test 子进程退 0;
- --staged:临时 git 仓里,踩坑表没进暂存区时退 0,进了且结构坏时退 1;
- 真实文件(主检出有嵌套文档仓时才跑,CI 与工作树没有就 skip):必须绿。
"""

import pathlib
import subprocess
import sys

import pytest

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
SCRIPT = REPO_ROOT / "scripts" / "check_tool_pitfalls_table.py"
sys.path.insert(0, str(SCRIPT.parent))
import check_tool_pitfalls_table as c  # noqa: E402


def test_good_text_is_green():
    assert c.check_text(c.GOOD) == []


def test_bullet_appended_after_maintenance_paragraph_is_red_with_lineno():
    problems = c.check_text(c.GOOD + "\n- 2026-12-24 又一条")
    assert len(problems) == 1
    assert "第 12 行" in problems[0] and "表格行" in problems[0]


def test_table_row_falling_outside_table_is_red():
    problems = c.check_text(c.GOOD + "\n| a | b | c |")
    assert len(problems) == 1
    assert "掉在表外" in problems[0]


def test_missing_table_header_is_red():
    assert c.check_text("# 没有表\n\n一些字\n")


def test_row_with_unescaped_pipe_inside_cell_is_red_with_count():
    problems = c.check_text(c.BAD_PIPES)
    assert len(problems) == 1
    assert "第 7 行" in problems[0] and "5 个竖线" in problems[0]
    escaped = c.BAD_PIPES.replace("`x | y`", "`x \\| y`")
    assert c.check_text(escaped) == []


def test_self_test_subprocess():
    r = subprocess.run([sys.executable, str(SCRIPT), "--self-test"], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    assert "self-test ok" in r.stdout


def test_staged_mode_only_checks_when_file_is_staged(tmp_path):
    docs = tmp_path / "docs"
    (docs / "agents").mkdir(parents=True)
    (docs / c.REL).write_text(c.BAD, encoding="utf-8")
    subprocess.run(["git", "init", "-q", str(docs)], check=True)
    plain = subprocess.run([sys.executable, str(SCRIPT), "--docs", str(docs)],
                           capture_output=True, text=True)
    assert plain.returncode == 1 and "第 12 行" in plain.stderr
    unstaged = subprocess.run([sys.executable, str(SCRIPT), "--docs", str(docs), "--staged"],
                              capture_output=True, text=True)
    assert unstaged.returncode == 0, unstaged.stderr          # 没进暂存区:不查
    subprocess.run(["git", "-C", str(docs), "add", c.REL], check=True)
    staged = subprocess.run([sys.executable, str(SCRIPT), "--docs", str(docs), "--staged"],
                            capture_output=True, text=True)
    assert staged.returncode == 1 and "结构红" in staged.stderr


def test_missing_docs_dir_is_skip_not_red(tmp_path):
    r = subprocess.run([sys.executable, str(SCRIPT), "--docs", str(tmp_path / "nope")],
                       capture_output=True, text=True)
    assert r.returncode == 0 and "跳过" in r.stdout


def test_real_pitfalls_table_is_well_formed():
    target = pathlib.Path(c.DEFAULT_DOCS) / c.REL
    if not target.exists():
        pytest.skip("没有嵌套文档仓(工作树 / CI),主检出才查")
    problems = c.check_text(target.read_text(encoding="utf-8"))
    assert problems == [], "\n".join(problems)
