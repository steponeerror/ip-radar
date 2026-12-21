"""memlock.sh 只读副本与真身的一致性及口径门(2026-12-21,review-1776 回修)。

管两件事:
1. 仓内 scripts/memlock.sh 是本机真身 ~/.pi/agent/scripts/memlock.sh 的只读副本,
   两处必须字节级一致(真身不在的机器——例如 CI——自动跳过这条)。
2. 脚本口径钉死:不做「孤儿」判定、无自动退出(P0-1/P2-1:后台起法父恒死,按父杀会误杀
   活实现者的排队门)、状态文件不许 source 解析(P1-1)、--kill 只接受显式 pid(P0-1②)。
"""

import os
import subprocess
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPT = REPO_ROOT / "scripts" / "memlock.sh"
LIVE = Path.home() / ".pi" / "agent" / "scripts" / "memlock.sh"


def _run(args, **kw):
    return subprocess.run(
        ["bash", str(SCRIPT), *args], capture_output=True, text=True, **kw
    )


def test_bash_syntax():
    r = subprocess.run(["bash", "-n", str(SCRIPT)], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr


def test_copy_matches_live_script():
    if not LIVE.exists():
        pytest.skip("真身不在本机(CI 等),跳过一致性检查")
    assert SCRIPT.read_bytes() == LIVE.read_bytes()


def test_no_orphan_verdict_and_no_auto_exit():
    text = SCRIPT.read_text()
    # 自动退出整段移除(review-1776 P0-1③/P2-1)
    assert "orphan_exit_min" not in text
    assert "orphan-exit-min" not in text
    assert "exit 76" not in text
    # 清单输出不做「孤儿」判定(P0-1①):输出行只描述事实,不下归属结论
    assert "孤儿(等锁中" not in text
    assert "不是孤儿" not in text
    assert "归属要看票号日志" in text


def test_state_file_not_sourced():
    text = SCRIPT.read_text()
    # P1-1:source 状态文件会把 name 的第二个词当命令执行,绕开锁跑被包命令
    assert '. "$st"' not in text
    assert "state_get" in text


def test_kill_requires_clean_mode_and_explicit_pids():
    assert _run(["--kill", "123"]).returncode == 77          # 不带 --clean-orphans
    assert _run(["--clean-orphans", "--kill"]).returncode == 77   # 不给 pid
    assert _run(["--clean-orphans", "--kill", "abc"]).returncode == 77  # 非数字
    assert _run(["--clean-orphans", "pytest"]).returncode == 77   # 清单不包命令
    assert _run(["--nonsense"]).returncode == 77


def test_clean_listing_never_prints_orphan_verdict():
    # 对当前机器真实状态跑一遍清单(只读),输出里不许出现「孤儿」判定字样
    r = _run(["--clean-orphans"])
    assert r.returncode == 0, r.stderr
    assert "孤儿" not in r.stdout


def test_header_notes_readonly_copy():
    text = SCRIPT.read_text()
    assert "只读副本" in text
    assert "~/.pi/agent/scripts/memlock.sh" in text
