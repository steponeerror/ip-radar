"""memlock.sh 运行期内存看门狗的门(#1952)。

用假 meminfo(MEMLOCK_MEMINFO_FILE 注入)驱动,不起真内存压力:
- 连续 3 次(约 6 秒)低于 --kill-below → 杀被包命令进程组、rc=78;
- 高值不触发;alert 只告警;off 不起看门狗;
- 命令结束后看门狗子壳不留孤儿。
真机压力一条可选:仅 MemAvailable ≥ 6 GB 时跑,bytearray 涨到 1.5 GB 上限,
阈值 = 起跑 avail − 800 MB,绝不把机器真压到缺省 350 MB 线以下(别的车道在用 memlock)。
"""

import os
import subprocess
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPT = REPO_ROOT / "scripts" / "memlock.sh"
KILLED_LINE = "已杀被包命令"


def _fake_meminfo(tmp_path: Path, avail_kb: int) -> Path:
    f = tmp_path / "meminfo"
    f.write_text(
        f"MemTotal:       16000000 kB\nMemFree:        {avail_kb} kB\n"
        f"MemAvailable:   {avail_kb} kB\n"
    )
    return f


def _run_memlock(args, meminfo: Path | None = None, timeout: float = 60) -> subprocess.CompletedProcess:
    env = dict(os.environ)
    if meminfo is not None:
        env["MEMLOCK_MEMINFO_FILE"] = str(meminfo)
    return subprocess.run(
        ["bash", str(SCRIPT), "--min-avail", "0", *args],
        capture_output=True, text=True, env=env, timeout=timeout,
    )


def test_kill_mode_low_memory_kills_and_exits_78(tmp_path):
    m = _fake_meminfo(tmp_path, 300000)
    t0 = time.monotonic()
    r = _run_memlock(["--kill-below", "350000", "--", "sleep", "30"], m)
    elapsed = time.monotonic() - t0
    assert r.returncode == 78, (r.returncode, r.stderr)
    assert 6 <= elapsed <= 12, elapsed
    assert KILLED_LINE in r.stderr


def test_high_memory_no_alarm_rc0(tmp_path):
    m = _fake_meminfo(tmp_path, 7000000)
    r = _run_memlock(["--", "sleep", "0.2"], m)
    assert r.returncode == 0, (r.returncode, r.stderr)
    assert "memlock:" not in r.stderr or "开跑" in r.stderr
    assert "告警" not in r.stderr and KILLED_LINE not in r.stderr


def test_alert_mode_warns_but_passes_through(tmp_path):
    # 任务书原文写 sleep 1,与「连续 3 次 ≈ 6 秒才告警」矛盾(告警来不及发生);
    # 按规格的 6 秒判据取 sleep 8 让告警窗口真的走到。
    m = _fake_meminfo(tmp_path, 300000)
    r = _run_memlock(["--watchdog", "alert", "--kill-below", "350000", "--", "sleep", "8"], m)
    assert r.returncode == 0, (r.returncode, r.stderr)
    assert "告警" in r.stderr
    assert KILLED_LINE not in r.stderr


def test_off_mode_no_watchdog(tmp_path):
    m = _fake_meminfo(tmp_path, 300000)
    r = _run_memlock(["--watchdog", "off", "--", "sleep", "0.2"], m)
    assert r.returncode == 0, (r.returncode, r.stderr)
    assert "告警" not in r.stderr and KILLED_LINE not in r.stderr


def test_no_watchdog_orphans_after_command(tmp_path):
    # 命令结束后,本条 memlock(用唯一标记识别)及其看门狗子壳都不能残留。
    # 等价检查(任务书口径「pgrep -f memlock 为空或等价」):pgrep 找含唯一标记的进程行,
    # 避免把别的车道正在跑的 memlock 也算进来。
    marker = "wd1952-orphan-probe"
    m = _fake_meminfo(tmp_path, 7000000)
    r = _run_memlock(["--name", marker, "--", "sleep", "0.2"], m)
    assert r.returncode == 0, r.stderr
    time.sleep(1.0)
    pg = subprocess.run(["pgrep", "-f", marker], capture_output=True, text=True)
    leftovers = [p for p in pg.stdout.split() if p.strip()]
    assert not leftovers, f"残留进程: {leftovers}"


def _read_avail_kb() -> int:
    return int(subprocess.run(
        ["awk", "/^MemAvailable:/ {print $2}", "/proc/meminfo"],
        capture_output=True, text=True,
    ).stdout.strip())


def test_real_machine_pressure_watchdog_kills(tmp_path):
    # 真机一条(可选,#1952):仅起跑 MemAvailable ≥ 6 GB 才跑;bytearray 每步 +100 MB
    # 到 1.5 GB 上限,--kill-below = 起跑 avail − 800 MB —— 绝不把机器真压到缺省 350 MB 线
    # 以下,别的车道正在用 memlock,它们的看门狗会被一起触发。条件不满足就 skip。
    avail0 = _read_avail_kb()
    if avail0 < 6_000_000:
        pytest.skip(f"起跑 MemAvailable {avail0} KB < 6000000 KB,跳过真机压力条")
    kill_below = avail0 - 800_000
    payload = (
        "import time\n"
        "buf = bytearray()\n"
        "for _ in range(15):\n"
        "    buf += bytearray(100 * 1024 * 1024)\n"
        "    time.sleep(0.5)\n"
        "    if len(buf) >= 1500 * 1024 * 1024:\n"
        "        break\n"
        "time.sleep(60)\n"
    )
    r = _run_memlock(
        ["--kill-below", str(kill_below), "--", "python3", "-c", payload],
        timeout=60,
    )
    assert r.returncode == 78, (r.returncode, r.stderr[-500:])
    assert KILLED_LINE in r.stderr


def test_bad_watchdog_mode_and_threshold_exit_77(tmp_path):
    m = _fake_meminfo(tmp_path, 7000000)
    assert _run_memlock(["--watchdog", "bogus", "--", "true"], m).returncode == 77
    assert _run_memlock(["--kill-below", "abc", "--", "true"], m).returncode == 77
    r = _run_memlock(["--watchdog", "kill", "--kill-below", "350000", "--", "true"], m)
    assert r.returncode == 0
