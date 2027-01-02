"""memlock.sh 运行期内存看门狗的门(#1952)。

用假 meminfo(MEMLOCK_MEMINFO_FILE 注入)驱动,不起真内存压力:
- 连续 3 次(约 6 秒)低于 --kill-below → 杀被包命令进程组、rc=78;
- 高值不触发;alert 只告警;off 不起看门狗;
- 命令结束后看门狗子壳不留孤儿;
- memlock 父进程被杀时被包命令连带死,不留无锁孤儿(review-1969 P1-2);
- 信号退出码透传(143)与 stdin 管道继承(review-1969 P2-5)。
真机压力一条可选:仅 MemAvailable ≥ 6 GB 时跑,bytearray 涨到 1.5 GB 上限,
阈值 = 起跑 avail − 800 MB,绝不把机器真压到缺省 350 MB 线以下(别的车道在用 memlock);
被包 python 起跑时再读一次 avail,< 5 GB 直接退 0 让测试 skip(等槽期间内存可能被别的车道吃掉,
review-1969 P2-3),读数(avail0 / 第几秒杀 / kill_below)用 record_property + print 留痕。
"""

import os
import subprocess
import time
from pathlib import Path

import pytest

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


def _run_memlock(args, meminfo: Path | None = None, timeout: float = 90) -> subprocess.CompletedProcess:
    env = dict(os.environ)
    if meminfo is not None:
        env["MEMLOCK_MEMINFO_FILE"] = str(meminfo)
    r = subprocess.run(
        # --wait 20(review-1969 P2-2):等锁超时退 75 时 skip 而不是 TimeoutExpired 整份红——
        # 两条全量门占着槽时本文件七条不该全红;--min-free-gb 0:不测盘门(#2040),别让盘余量决定这些测试的红绿
        ["bash", str(SCRIPT), "--min-avail", "0", "--peak-mb", "0", "--min-free-gb", "0", "--wait", "20", *args],
        capture_output=True, text=True, env=env, timeout=timeout,
    )
    if r.returncode == 75:
        pytest.skip("槽位被占(等锁超时退 75),跳过本条")
    return r


def test_kill_mode_low_memory_kills_and_exits_78(tmp_path):
    m = _fake_meminfo(tmp_path, 300000)
    t0 = time.monotonic()
    r = _run_memlock(["--kill-below", "350000", "--", "sleep", "30"], m)
    elapsed = time.monotonic() - t0
    assert r.returncode == 78, (r.returncode, r.stderr)
    # 3 次读数 ≈6 秒 + TERM 后 5 秒宽限窗(review-1969 P1-3),上限放宽到 16 秒
    assert 6 <= elapsed <= 16, elapsed
    assert KILLED_LINE in r.stderr


def test_high_memory_no_alarm_rc0(tmp_path):
    m = _fake_meminfo(tmp_path, 7000000)
    r = _run_memlock(["--", "sleep", "0.2"], m)
    assert r.returncode == 0, (r.returncode, r.stderr)
    # review-1969 P3-6:原断言恒真(or 短路);改成「stderr 里没有告警/已杀/超时类异常行」,
    # 生命周期行(拿到槽位/开跑/结束)不限制
    lines = [ln for ln in r.stderr.splitlines() if ln.strip()]
    assert lines, r.stderr
    bad = [ln for ln in lines if ("告警" in ln or KILLED_LINE in ln or "超时" in ln or "integer expression" in ln)]
    assert not bad, bad


def test_alert_mode_warns_but_passes_through(tmp_path):
    # 任务书原文写 sleep 1,与「连续 3 次 ≈ 6 秒才告警」矛盾(告警来不及发生);
    # 按规格的 6 秒判据取 sleep 8 让告警窗口真的走到。
    m = _fake_meminfo(tmp_path, 300000)
    r = _run_memlock(["--watchdog", "alert", "--kill-below", "350000", "--", "sleep", "8"], m)
    assert r.returncode == 0, (r.returncode, r.stderr)
    assert "告警" in r.stderr
    assert KILLED_LINE not in r.stderr


def test_off_mode_no_watchdog(tmp_path):
    # review-1969 P3-6:sleep 0.2 本来就到不了 3 次读数,证明不了「没起子壳」;改 sleep 7
    m = _fake_meminfo(tmp_path, 300000)
    r = _run_memlock(["--watchdog", "off", "--", "sleep", "7"], m)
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


def test_memlock_parent_death_kills_wrapped_command(tmp_path):
    # review-1969 P1-2:memlock 自己被 TERM 时,被包命令(setsid 独立会话)不能变成
    # 无锁、无看门狗的孤儿——1 秒内必须死。
    m = _fake_meminfo(tmp_path, 7000000)
    sleep_arg = "29.7"  # 唯一参数,避免 pgrep 撞上别的车道的 sleep

    def find_sleep() -> list[str]:
        out = []
        for pid in os.listdir("/proc"):
            if not pid.isdigit():
                continue
            try:
                parts = open(f"/proc/{pid}/cmdline", "rb").read().split(b"\0")
            except OSError:
                continue
            if len(parts) >= 2 and parts[0] == b"sleep" and parts[1] == sleep_arg.encode():
                out.append(pid)
        return out

    p = subprocess.Popen(
        ["bash", str(SCRIPT), "--min-avail", "0", "--peak-mb", "0", "--wait", "20", "--min-free-gb", "0",
         "--name", "wd1952-parent-kill", "--", "sleep", sleep_arg],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        env={**os.environ, "MEMLOCK_MEMINFO_FILE": str(m)},
    )
    try:
        for _ in range(125):  # 等 sleep 真的起起来(最多 25 秒)
            if find_sleep() or p.poll() is not None:
                break
            time.sleep(0.2)
        # 槽位被占(review-1969 P2-2 同口径):memlock 等锁超时退 75,sleep 永远起不来 → skip
        if p.poll() is not None and p.returncode == 75:
            pytest.skip("槽位被占(等锁超时退 75),跳过本条")
        assert find_sleep(), f"sleep 没起来(memlock rc={p.poll()})"
        assert p.poll() is None, "sleep 起来了但 memlock 已退出"
        t0 = time.monotonic()
        p.terminate()  # 只 TERM memlock 本身
        while time.monotonic() - t0 < 1.0 and find_sleep():
            time.sleep(0.05)
        leftover = find_sleep()
        assert not leftover, f"memlock 父进程死后 sleep 仍存活: {leftover}"
    finally:
        p.wait(timeout=15)
        p.stdout.close(); p.stderr.close()


def test_signal_exit_code_passthrough(tmp_path):
    # review-1969 P3-6:wait 对被信号杀死的子进程返回 128+N,memlock 要原样透传
    m = _fake_meminfo(tmp_path, 7000000)
    r = _run_memlock(["--", "sh", "-c", "kill -TERM $$"], m)
    assert r.returncode == 143, (r.returncode, r.stderr)


def test_stdin_pipe_inherited(tmp_path):
    # review-1969 P2-5:非交互 shell 的后台命令 stdin 恒被 bash 换成 /dev/null(POSIX 口径,
    # CI 实测管道输入进不去、stdout 空、rc 0)——钉住这个行为,需要 stdin 的命令要自己显式重定向
    env = dict(os.environ)
    r = subprocess.run(
        # --min-free-gb 0(review-2081 P2-2):真身装上新脚本后,盘余量低于缺省 20 GB 不能让本条退 79
        ["bash", str(SCRIPT), "--min-avail", "0", "--peak-mb", "0", "--wait", "20", "--min-free-gb", "0", "--", "cat"],
        input="x", capture_output=True, text=True, env=env, timeout=90,
    )
    if r.returncode == 75:
        pytest.skip("槽位被占(等锁超时退 75),跳过本条")
    assert r.returncode == 0, (r.returncode, r.stderr)
    assert r.stdout == "", repr(r.stdout)  # 管道输入没到 cat:stdin 已是 /dev/null


def test_empty_kill_below_rejected(tmp_path):
    # review-1969 P3-5:--kill-below "" 之前通过校验、之后永不杀,现在参数错退 77
    m = _fake_meminfo(tmp_path, 7000000)
    assert _run_memlock(["--kill-below", "", "--", "true"], m).returncode == 77


def test_bad_watchdog_mode_and_threshold_exit_77(tmp_path):
    m = _fake_meminfo(tmp_path, 7000000)
    assert _run_memlock(["--watchdog", "bogus", "--", "true"], m).returncode == 77
    assert _run_memlock(["--kill-below", "abc", "--", "true"], m).returncode == 77
    r = _run_memlock(["--watchdog", "kill", "--kill-below", "350000", "--", "true"], m)
    assert r.returncode == 0


def _read_avail_kb() -> int:
    return int(subprocess.run(
        ["awk", "/^MemAvailable:/ {print $2}", "/proc/meminfo"],
        capture_output=True, text=True,
    ).stdout.strip())


def test_real_machine_pressure_watchdog_kills(tmp_path, record_property):
    # 真机一条(可选,#1952):仅起跑 MemAvailable ≥ 6 GB 才跑;bytearray 每步 +100 MB
    # 到 1.5 GB 上限,--kill-below = 起跑 avail − 800 MB —— 绝不把机器真压到缺省 350 MB 线
    # 以下,别的车道正在用 memlock,它们的看门狗会被一起触发。条件不满足就 skip。
    avail0 = _read_avail_kb()
    if avail0 < 6_000_000:
        pytest.skip(f"起跑 MemAvailable {avail0} KB < 6000000 KB,跳过真机压力条")
    kill_below = avail0 - 800_000
    # 被包 python 起跑时再读一次 avail(review-1969 P2-3):等槽期间内存可能被别的车道吃掉,
    # < 5 GB 就直接退 0,测试看到 rc 0 转 skip,留一句读数
    payload = (
        "import sys, time\n"
        "avail = int(next(l.split()[1] for l in open('/proc/meminfo') if l.startswith('MemAvailable')))\n"
        "if avail < 5_000_000:\n"
        "    print(f'payload skip: avail={avail} KB < 5 GB')\n"
        "    sys.exit(0)\n"
        "buf = bytearray()\n"
        "for _ in range(15):\n"
        "    buf += bytearray(100 * 1024 * 1024)\n"
        "    time.sleep(0.5)\n"
        "    if len(buf) >= 1500 * 1024 * 1024:\n"
        "        break\n"
        "time.sleep(60)\n"
    )
    t0 = time.monotonic()
    r = _run_memlock(
        ["--kill-below", str(kill_below), "--", "python3", "-c", payload],
        timeout=90,
    )
    elapsed = time.monotonic() - t0
    if r.returncode == 0:
        pytest.skip(f"被包 python 起跑时 MemAvailable < 5 GB(avail0={avail0} KB),跳过真机压力条: {r.stdout.strip()}")
    assert r.returncode == 78, (r.returncode, r.stderr[-500:])
    assert KILLED_LINE in r.stderr
    # review-1969 P2-3:读数留痕(起跑 avail / 第几秒杀 / 阈值),进工作日志
    record_property("avail0_kb", str(avail0))
    record_property("killed_at_s", f"{elapsed:.1f}")
    record_property("kill_below_kb", str(kill_below))
    print(f"real-machine readings: avail0={avail0} KB killed_at={elapsed:.1f}s kill_below={kill_below} KB "
          f"(峰值≈起跑avail−杀时avail≥800 MB,阈值设计上限 1.5 GB)")
