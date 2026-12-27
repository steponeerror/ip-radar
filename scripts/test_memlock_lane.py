"""memlock.sh 车道上限的门(2026-12-25 correct,#2005 错类 2)。

锁目录用 MEMLOCK_DIR 注入到临时目录,内存用假 meminfo 顶高,不碰真车道、不起真内存压力:
- 同一车道(--lane 同名)两条重命令串行:第二条的日志里有「等本车道」,且等第一条结束才起;
- 不同车道互不等待:第二条日志里没有「等本车道」,在第一条跑着的时候就起;
- 不给 --lane 的调用同属 default 车道,彼此串行(忘写 --lane 只是退化成排队,不会绕开锁);
- 车道名带非法字符时换掉字符照常工作;--clean-orphans 清单带车道名。
"""

import os
import subprocess
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPT = REPO_ROOT / "scripts" / "memlock.sh"


def _env(tmp_path: Path) -> dict:
    meminfo = tmp_path / "meminfo"
    meminfo.write_text("MemTotal:       16000000 kB\nMemAvailable:   12000000 kB\n")
    env = dict(os.environ)
    env["MEMLOCK_DIR"] = str(tmp_path / "lock")
    env["MEMLOCK_MEMINFO_FILE"] = str(meminfo)
    return env


def _spawn(tmp_path: Path, tag: str, inner: str, lane: str | None) -> subprocess.Popen:
    """起一条 memlock;被包命令往 marks 里追加 tag;memlock 自己的日志落到 err-<tag>。"""
    pre = ["--lane", lane] if lane else []
    err = open(tmp_path / f"err-{tag}", "wb")
    return subprocess.Popen(
        ["bash", str(SCRIPT), "--watchdog", "off", "--min-free-gb", "0", "--wait", "30", *pre, "--",
         "bash", "-c", f"echo {tag} >> '{tmp_path / 'marks'}'; {inner}"],
        env=_env(tmp_path), stdout=subprocess.DEVNULL, stderr=err)


def _stderr(tmp_path: Path, tag: str) -> str:
    return (tmp_path / f"err-{tag}").read_text()


def _marks(tmp_path: Path) -> list[str]:
    p = tmp_path / "marks"
    return p.read_text().split() if p.exists() else []


def _wait_until(pred, timeout: float = 25.0):
    t0 = time.monotonic()
    while time.monotonic() - t0 < timeout:
        if pred():
            return True
        time.sleep(0.2)
    return pred()


def test_same_lane_second_command_waits_for_first(tmp_path):
    a = _spawn(tmp_path, "first", "sleep 2", lane="t1")
    assert _wait_until(lambda: "first" in _marks(tmp_path))
    b = _spawn(tmp_path, "second", "true", lane="t1")      # 同车道:必须等 a 结束
    time.sleep(1.0)
    assert "second" not in _marks(tmp_path), "同车道第二条不应在第一条跑着时起跑"
    b.wait(timeout=20); a.wait(timeout=20)
    assert b.returncode == 0, _stderr(tmp_path, "second")
    assert "等本车道(t1)" in _stderr(tmp_path, "second")
    assert _marks(tmp_path) == ["first", "second"]


def test_different_lanes_do_not_wait(tmp_path):
    a = _spawn(tmp_path, "first", "sleep 2", lane="t2")
    assert _wait_until(lambda: "first" in _marks(tmp_path))
    b = _spawn(tmp_path, "third", "true", lane="t3")       # 不同车道:a 跑着就能起
    b.wait(timeout=20)
    assert b.returncode == 0, _stderr(tmp_path, "third")
    assert "等本车道" not in _stderr(tmp_path, "third")
    assert _marks(tmp_path) == ["first", "third"]
    a.wait(timeout=20)


def test_missing_lane_flag_shares_default_lane(tmp_path):
    a = _spawn(tmp_path, "d1", "sleep 2", lane=None)
    assert _wait_until(lambda: "d1" in _marks(tmp_path))
    b = _spawn(tmp_path, "d2", "true", lane=None)          # 都没写 --lane:同属 default,串行
    time.sleep(1.0)
    assert "d2" not in _marks(tmp_path)
    b.wait(timeout=20); a.wait(timeout=20)
    assert "等本车道(default)" in _stderr(tmp_path, "d2")
    assert _marks(tmp_path) == ["d1", "d2"]


def test_unsafe_lane_name_is_sanitized(tmp_path):
    r = subprocess.run(
        ["bash", str(SCRIPT), "--watchdog", "off", "--wait", "10", "--lane", "a b/c",
         "--min-free-gb", "0", "--", "true"],
        env=_env(tmp_path), capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, r.stderr
    assert (tmp_path / "lock" / "lane.a_b_c").exists()


def test_clean_orphans_lists_lane(tmp_path):
    a = _spawn(tmp_path, "t4", "sleep 2", lane="t4")
    try:
        assert _wait_until(lambda: "t4" in _marks(tmp_path))
        r = subprocess.run(["bash", str(SCRIPT), "--clean-orphans"],
                           env=_env(tmp_path), capture_output=True, text=True, timeout=30)
        assert r.returncode == 0, r.stderr
        assert "[车道 t4]" in r.stdout
    finally:
        a.wait(timeout=20)
