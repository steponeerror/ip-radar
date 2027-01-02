"""scripts/memlock.sh 实时预留准入(--peak-mb / --floor-pct / --print-budget)的行为测试(r2,2027-01-02 所有者两令)。

只测仓内副本 scripts/memlock.sh,不碰真身 ~/.pi/agent/scripts/memlock.sh。
注入写法照 test_memlock_free.py / test_memlock_lane.py,外加 MEMLOCK_PROC_ROOT 指到一棵假进程树:
- MEMLOCK_MEMINFO_FILE 造 meminfo(MemTotal / MemAvailable);
- MEMLOCK_DIR 造锁目录,手工写 waiter.<pid> 状态文件(status=acquired / peak_mb / cmd_pid)
  模拟「其他车道在跑的命令」;
- MEMLOCK_PROC_ROOT 造假进程树,<pid>/stat 的 pgrp 字段与 <pid>/status 的 VmRSS 手写
  (真身按 /proc/<pid>/stat 的 pgrp 配对进程组、按 status 的 VmRSS 合计;kill -0 活性查的是真 /proc,
  所以假状态文件里的 cmd_pid 用真的活进程 pid);
- 准入条件:可用 − 在跑预留 ≥ 底线 + 本命令峰值;底线 = 20% × MemTotal(--floor-pct 可改),
  显式 --min-avail 则整体替代为绝对底线;在跑预留 = Σ max(0, peak_i − rss_i),
  旧格式状态文件(无 cmd_pid)或读不到 RSS 按满额预留(保守),cmd_pid 已死不算。
"""

import os
import subprocess
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPT = REPO_ROOT / "scripts" / "memlock.sh"

TOTAL_KB = 16_000_000   # → 15625 MB
AVAIL_OK_KB = 12_000_000  # → 11718 MB,充足
FLOOR_MB = 3125         # 20% × 15625
PEAK_MB = 3000          # 缺省峰值


def _env(tmp_path: Path, total_kb: int = TOTAL_KB, avail_kb: int = AVAIL_OK_KB) -> dict:
    meminfo = tmp_path / "meminfo"
    meminfo.write_text(f"MemTotal:       {total_kb} kB\nMemAvailable:   {avail_kb} kB\n")
    env = dict(os.environ)
    env["MEMLOCK_DIR"] = str(tmp_path / "lock")
    env["MEMLOCK_MEMINFO_FILE"] = str(meminfo)
    env["MEMLOCK_PROC_ROOT"] = str(tmp_path / "proc")
    return env


def _set_avail(tmp_path: Path, avail_kb: int) -> None:
    (tmp_path / "meminfo").write_text(
        f"MemTotal:       {TOTAL_KB} kB\nMemAvailable:   {avail_kb} kB\n")


def _fake_proc(tmp_path: Path, pid: int, pgrp: int, rss_kb: int, comm: str = "bash") -> None:
    d = tmp_path / "proc" / str(pid)
    d.mkdir(parents=True, exist_ok=True)
    # stat:pid (comm) state ppid pgrp …(comm 可含空格与括号,真身取「最后一个 ) 」之后第 3 个字段 = pgrp)
    (d / "stat").write_text(f"{pid} ({comm}) S 1 {pgrp} {pgrp} 0 0 0 0\n")
    (d / "status").write_text(f"Name:\t{comm}\nVmRSS:\t{rss_kb} kB\n")


def _fake_cmdline(tmp_path: Path, pid: int, *args: str) -> None:
    # 活性锚的 cmdline 核对(review-2351 F4)读的是 MEMLOCK_PROC_ROOT 下的假进程树,这里造 cmdline
    d = tmp_path / "proc" / str(pid)
    d.mkdir(parents=True, exist_ok=True)
    (d / "cmdline").write_bytes("\0".join(args).encode() + b"\0")


def _fill_proc_tree(tmp_path: Path, n: int) -> None:
    # 拉长 running_reserve_mb 扫描窗(给 ⑩):n 个 pgrp 永远配不上的幌子进程目录,让每条车道的
    # 「读账」阶段拉到几百毫秒,互斥拆掉后后来者在先到者的读账窗内就能读到同一组数(变异红可复现)
    root = tmp_path / "proc"
    root.mkdir(parents=True, exist_ok=True)
    for i in range(n):
        d = root / str(700000 + i)
        d.mkdir(parents=True, exist_ok=True)
        (d / "stat").write_text(f"{700000 + i} (decoy{i}) S 1 {i} {i} 0 0 0 0\n")


def _ghost_state(tmp_path: Path, pid: int, peak_mb: int, *, with_cmd_pid: bool = True) -> None:
    lock = tmp_path / "lock"
    lock.mkdir(parents=True, exist_ok=True)
    lines = [f"ppid=1", f"start_ep={int(time.time())}", "status=acquired",
             "name=ghost cmd", "lane=ghost", f"peak_mb={peak_mb}"]
    if with_cmd_pid:
        lines.append(f"cmd_pid={pid}")
    (lock / f"waiter.{pid}").write_text("\n".join(lines) + "\n")


def _spawn(tmp_path: Path, tag: str, inner: str, env: dict, extra: tuple = ()) -> subprocess.Popen:
    err = open(tmp_path / f"err-{tag}", "wb")
    return subprocess.Popen(
        ["bash", str(SCRIPT), "--watchdog", "off", "--min-free-gb", "0", "--wait", "60", *extra, "--",
         "bash", "-c", f"echo {tag} >> '{tmp_path / 'marks'}'; {inner}"],
        env=env, stdout=subprocess.DEVNULL, stderr=err)


def _stderr(tmp_path: Path, tag: str) -> str:
    return (tmp_path / f"err-{tag}").read_text()


def _marks(tmp_path: Path) -> list[str]:
    p = tmp_path / "marks"
    return p.read_text().split() if p.exists() else []


def _wait_until(pred, timeout: float = 40.0) -> bool:
    t0 = time.monotonic()
    while time.monotonic() - t0 < timeout:
        if pred():
            return True
        time.sleep(0.2)
    return pred()


def _alive_pid() -> subprocess.Popen:
    return subprocess.Popen(["bash", "-c", "sleep 60"], stdout=subprocess.DEVNULL)


def test_admit_no_running_floor_is_20pct(tmp_path):
    # ① 无在跑、可用充足 → 立刻放行;日志的底线 = 20% × MemTotal(15625 MB → 3125 MB)
    p = _spawn(tmp_path, "a", "true", _env(tmp_path))
    p.wait(timeout=30)
    assert p.returncode == 0, _stderr(tmp_path, "a")
    err = _stderr(tmp_path, "a")
    assert f"底线 {FLOOR_MB}MB" in err, err
    assert "开跑" in err, err


def test_reserve_blocks_then_releases(tmp_path):
    # ② 在跑命令 peak 3000、RSS 500 → 预留 2500;可用 7812MB:7812 − 2500 = 5312 < 3125 + 3000 → 等
    # (日志有「在跑预留 2500」);把可用改高后 → 放行。ghost 的 memlock 进程(文件名 pid)要过 cmdline
    # 活性锚(r3 R1:新旧两处锚同口径),所以假进程树里给它一份以 memlock.sh 结尾的 cmdline
    alive = _alive_pid()
    try:
        _fake_cmdline(tmp_path, alive.pid, "bash", "/home/x/.pi/agent/scripts/memlock.sh", "--watchdog", "off")
        _fake_proc(tmp_path, alive.pid, alive.pid, rss_kb=512_000)  # 500 MB
        _ghost_state(tmp_path, alive.pid, peak_mb=3000)
        env = _env(tmp_path, avail_kb=8_000_000)  # 7812 MB
        p = _spawn(tmp_path, "b", "true", env, extra=("--peak-mb", "3000"))
        assert _wait_until(lambda: "在跑预留 2500MB" in _stderr(tmp_path, "b")), _stderr(tmp_path, "b")
        assert ",等" in _stderr(tmp_path, "b")   # r3 R2:放行日志「开跑(等了 0s)」也含「等」,永真断言钉尾逗号
        assert "b" not in _marks(tmp_path)  # 没起跑(变异一是等 40 秒超时才红;改成 "b" 后看到等日志立刻断言)
        _set_avail(tmp_path, AVAIL_OK_KB)       # 放宽可用 → 下一轮放行
        p.wait(timeout=40)
        assert p.returncode == 0, _stderr(tmp_path, "b")
        assert "b" in _marks(tmp_path)
    finally:
        alive.kill(); alive.wait()


def test_reserve_zero_when_rss_ge_peak(tmp_path):
    # ③ 在跑 RSS(3417 MB)≥ peak 3000 → 预留 0;可用 7000MB:7000 − 0 = 7000 ≥ 6125 → 放行
    alive = _alive_pid()
    try:
        _fake_cmdline(tmp_path, alive.pid, "bash", "/home/x/.pi/agent/scripts/memlock.sh", "--watchdog", "off")
        _fake_proc(tmp_path, alive.pid, alive.pid, rss_kb=3_500_000)
        _ghost_state(tmp_path, alive.pid, peak_mb=3000)
        env = _env(tmp_path, avail_kb=7_000_000)  # 6835 MB
        p = _spawn(tmp_path, "c", "true", env)
        p.wait(timeout=30)
        assert p.returncode == 0, _stderr(tmp_path, "c")
        assert "在跑预留 0MB" in _stderr(tmp_path, "c"), _stderr(tmp_path, "c")
    finally:
        alive.kill(); alive.wait()


def test_old_format_state_reserves_full_peak(tmp_path):
    # ④ 旧格式状态文件(无 cmd_pid)→ 按满额 peak 预留(锚 = 文件名里的 memlock 进程号,这里用真活 ghost 当文件名,
    # fake proc 树里给它一份以 memlock.sh 结尾的 cmdline——锚现在要过 cmdline 核对,review-2351 F4);
    # 7812 − 3000 = 4812 < 6125 → 等;放宽后放行。memlock 进程已死的 stale 孤儿不算(production dir 实测会积)
    alive = _alive_pid()
    try:
        _fake_cmdline(tmp_path, alive.pid, "bash", "/home/x/.pi/agent/scripts/memlock.sh", "--watchdog", "off")
        _ghost_state(tmp_path, alive.pid, peak_mb=3000, with_cmd_pid=False)
        env = _env(tmp_path, avail_kb=8_000_000)
        p = _spawn(tmp_path, "d", "true", env)
        assert _wait_until(lambda: "在跑预留 3000MB" in _stderr(tmp_path, "d")), _stderr(tmp_path, "d")
        _set_avail(tmp_path, AVAIL_OK_KB)
        p.wait(timeout=40)
        assert p.returncode == 0, _stderr(tmp_path, "d")
    finally:
        alive.kill(); alive.wait()


def test_old_format_owner_cmdline_checked(tmp_path):
    # ④c 旧格式锚加 cmdline 核对(review-2351 F4):文件名 pid 活着但 cmdline 里没有 memlock.sh
    # (pid 回绕到别的进程)→ 不算,不按满额记假预留
    alive = _alive_pid()
    try:
        _fake_cmdline(tmp_path, alive.pid, "vim", "notes.md")
        _ghost_state(tmp_path, alive.pid, peak_mb=3000, with_cmd_pid=False)
        p = _spawn(tmp_path, "d3", "true", _env(tmp_path))
        p.wait(timeout=30)
        assert p.returncode == 0, _stderr(tmp_path, "d3")
        assert "在跑预留 0MB" in _stderr(tmp_path, "d3"), _stderr(tmp_path, "d3")
    finally:
        alive.kill(); alive.wait()


def test_stale_old_format_state_ignored(tmp_path):
    # ④b 旧格式但 memlock 进程(文件名 pid)已死 → stale 孤儿,不算(不然 production 目录积的孤儿会把新车道永久挡死)
    assert not Path("/proc/999003").exists()   # r3 R4:钉住 999003 确实是死号,别让用例靠巧合过
    _ghost_state(tmp_path, 999003, peak_mb=3000, with_cmd_pid=False)
    p = _spawn(tmp_path, "d2", "true", _env(tmp_path))
    p.wait(timeout=30)
    assert p.returncode == 0, _stderr(tmp_path, "d2")
    assert "在跑预留 0MB" in _stderr(tmp_path, "d2"), _stderr(tmp_path, "d2")


def test_dead_cmd_pid_ignored(tmp_path):
    # ⑤ cmd_pid 已死 → 不算预留(可用充足 → 立刻放行,预留 0)
    dead = 999002
    assert not Path(f"/proc/{dead}").exists()
    _fake_proc(tmp_path, dead, dead, rss_kb=2_000_000)
    _ghost_state(tmp_path, dead, peak_mb=3000)
    p = _spawn(tmp_path, "e", "true", _env(tmp_path))
    p.wait(timeout=30)
    assert p.returncode == 0, _stderr(tmp_path, "e")
    assert "在跑预留 0MB" in _stderr(tmp_path, "e"), _stderr(tmp_path, "e")


def test_cmd_pid_cmdline_checked(tmp_path):
    # ⑤b 活性锚 cmdline 核对(review-2351 F4 / r3 R1 改口径):文件名 pid(memlock 进程)活着但 cmdline
    # 里没有 memlock.sh(pid 回绕到别家进程)→ 不算,不按 peak − 别家 RSS 记假预留
    alive = _alive_pid()
    try:
        _fake_proc(tmp_path, alive.pid, alive.pid, rss_kb=512_000)
        _fake_cmdline(tmp_path, alive.pid, "vim", "notes.md")
        _ghost_state(tmp_path, alive.pid, peak_mb=3000)
        p = _spawn(tmp_path, "e2", "true", _env(tmp_path))
        p.wait(timeout=30)
        assert p.returncode == 0, _stderr(tmp_path, "e2")
        assert "在跑预留 0MB" in _stderr(tmp_path, "e2"), _stderr(tmp_path, "e2")
    finally:
        alive.kill(); alive.wait()


def test_named_lane_not_erased(tmp_path):
    # ⑤c --name 任意文本的在跑车道不被抹掉(r3 R1 回归钉):r2 的锚拿 name 首词(任意文本)比
    # cmd_pid 的 argv0,--name <票号>-full 的全量门写法(impl.md 等三份)与 shebang 命令(argv0 是
    # 解释器)都会被当死的抹掉 → 预留记 0 超放;r3 改锚 memlock 进程(文件名 pid)的 cmdline。
    # 对 r2 头(511b5632)此用例红:cmdline 首参 python ≠ name 首词 → 预留 0 → 立即开跑、无「2500」。
    owner = _alive_pid()   # ghost 的 memlock 进程(状态文件名 pid),过 memlock.sh cmdline 锚
    cmd = _alive_pid()     # ghost 的 cmd_pid,被包命令 argv0(python)与 name 首词对不上
    try:
        _fake_cmdline(tmp_path, owner.pid, "bash", "/home/x/.pi/agent/scripts/memlock.sh",
                      "--name", "myticket-full", "--watchdog", "off")
        _fake_proc(tmp_path, cmd.pid, cmd.pid, rss_kb=512_000)   # 500 MB
        _fake_cmdline(tmp_path, cmd.pid, "python", "-m", "pytest", "tests")
        lock = tmp_path / "lock"
        lock.mkdir(parents=True, exist_ok=True)
        (lock / f"waiter.{owner.pid}").write_text(
            f"ppid=1\nstart_ep={int(time.time())}\nstatus=acquired\n"
            f"name=myticket-full -- python -m pytest tests\nlane=myticket\npeak_mb=3000\ncmd_pid={cmd.pid}\n")
        env = _env(tmp_path, avail_kb=8_000_000)   # 7812 − 2500 = 5312 < 3125 + 3000 → 等
        p = _spawn(tmp_path, "e3", "true", env, extra=("--peak-mb", "3000"))
        assert _wait_until(lambda: "在跑预留 2500MB" in _stderr(tmp_path, "e3")), _stderr(tmp_path, "e3")
        assert ",等" in _stderr(tmp_path, "e3")
        _set_avail(tmp_path, AVAIL_OK_KB)   # 放宽可用 → 放行
        p.wait(timeout=40)
        assert p.returncode == 0, _stderr(tmp_path, "e3")
        assert "e3" in _marks(tmp_path)
    finally:
        owner.kill(); owner.wait()
        cmd.kill(); cmd.wait()


def test_unreadable_memavailable_fails_closed(tmp_path):
    # ⑪ meminfo 缺 MemAvailable 行 → fail-closed 退 75,不起跑(review-2351 F3:老写法空串按 0 算,
    # --peak-mb 0 且底线为 0 时会静默放行)。被包命令会落 marks,marks 为空才是真断言(r3 R3:
    # 原来包的是 true 从不写 marks,永真)
    env = _env(tmp_path)
    (tmp_path / "meminfo").write_text("MemTotal:       16000000 kB\nSwapTotal:       0 kB\n")
    r = subprocess.run(
        ["bash", str(SCRIPT), "--peak-mb", "0", "--watchdog", "off", "--min-free-gb", "0",
         "--wait", "5", "--", "bash", "-c", f"echo ran >> '{tmp_path / 'marks'}'"],
        env=env, capture_output=True, text=True, timeout=30)
    assert r.returncode == 75, r.stderr
    assert "读不到 meminfo" in r.stderr, r.stderr
    assert _marks(tmp_path) == []


def test_unreadable_memtotal_fails_closed(tmp_path):
    # ⑪b meminfo 缺 MemTotal 行、底线走 --floor-pct → floor_mb 退 1 → fail-closed 退 75(review-2351 F3);
    # --print-budget 同口径(退 75 + 同句报错),不再打「底线 0MB」假账
    env = _env(tmp_path)
    (tmp_path / "meminfo").write_text("MemAvailable:   12000000 kB\n")
    r = subprocess.run(
        ["bash", str(SCRIPT), "--watchdog", "off", "--min-free-gb", "0", "--wait", "5", "--",
         "bash", "-c", f"echo ran >> '{tmp_path / 'marks'}'"],
        env=env, capture_output=True, text=True, timeout=30)
    assert r.returncode == 75, r.stderr
    assert "读不到 meminfo" in r.stderr, r.stderr
    assert _marks(tmp_path) == []   # r3 R3:被包命令落 marks,这里空 = fail-closed 真的没起跑
    r = subprocess.run(
        ["bash", str(SCRIPT), "--print-budget"], env=env, capture_output=True, text=True, timeout=30)
    assert r.returncode == 75, r.stderr
    assert "读不到 meminfo" in r.stderr, r.stderr
    assert "底线" not in r.stdout


def test_concurrent_admission_is_mutually_exclusive(tmp_path):
    # ⑩ 同秒齐发的一批(review-2351 F1):「读账 → 判定 → 翻 acquired」在一把 flock 内互斥、判定过了当场翻。
    # 预算恰好只够一条(7812 − 3000 = 4812 < 6125);互斥拆掉时三条在同一轮询瞬间读到同一组数
    # (幌子进程树把读账窗拉到几百毫秒)各放一条 → 第一条命令(sleep 5)还在跑第二条就起跑 → 本用例红
    _fill_proc_tree(tmp_path, 1500)
    env = _env(tmp_path, avail_kb=5_500_000)   # 5371MB:一条都不够(需 6125),三条先都等
    ps = [_spawn(tmp_path, tag, "sleep 5", env, extra=("--peak-mb", "3000", "--lane", tag))
          for tag in ("c1", "c2", "c3")]
    try:
        time.sleep(2.0)                        # 让三条都进等准入循环
        _set_avail(tmp_path, 8_000_000)        # 7812MB:预算恰好一条
        assert _wait_until(lambda: len(_marks(tmp_path)) >= 1), (
            "放宽后应有恰好一条车道起跑: " + "\n".join(_stderr(tmp_path, t) for t in ("c1", "c2", "c3")))
        t0 = time.monotonic()
        while time.monotonic() - t0 < 3.0:
            assert len(_marks(tmp_path)) <= 1, (
                f"第一条命令(sleep 5)还在跑,第二条车道不应起跑: {_marks(tmp_path)}")
            time.sleep(0.1)
        for i, p in enumerate(ps):
            p.wait(timeout=70)
            assert p.returncode == 0, _stderr(tmp_path, f"c{i + 1}")
        assert sorted(_marks(tmp_path)) == ["c1", "c2", "c3"]
    finally:
        for p in ps:
            if p.poll() is None:
                p.kill(); p.wait()


def test_floor_pct_override(tmp_path):
    # ⑥ --floor-pct 10 → 底线 = 10% × 15625 = 1562 MB
    p = _spawn(tmp_path, "f", "true", _env(tmp_path), extra=("--floor-pct", "10"))
    p.wait(timeout=30)
    assert p.returncode == 0, _stderr(tmp_path, "f")
    assert "底线 1562MB" in _stderr(tmp_path, "f"), _stderr(tmp_path, "f")


def test_min_avail_absolute_floor(tmp_path):
    # ⑦ --min-avail 4500 → 绝对底线 4500,替代百分比底线
    p = _spawn(tmp_path, "g", "true", _env(tmp_path), extra=("--min-avail", "4500"))
    p.wait(timeout=30)
    assert p.returncode == 0, _stderr(tmp_path, "g")
    assert "底线 4500MB" in _stderr(tmp_path, "g"), _stderr(tmp_path, "g")
    assert f"底线 {FLOOR_MB}MB" not in _stderr(tmp_path, "g")


def test_slots_hard_cap_still_works(tmp_path):
    # ⑧ --slots 2 机器硬帽仍生效:两条在跑,第三条等槽,有命令结束才起
    e1 = _spawn(tmp_path, "s1", "sleep 2", _env(tmp_path), extra=("--slots", "2", "--lane", "x"))
    assert _wait_until(lambda: "s1" in _marks(tmp_path))
    e2 = _spawn(tmp_path, "s2", "sleep 2", _env(tmp_path), extra=("--slots", "2", "--lane", "y"))
    assert _wait_until(lambda: "s2" in _marks(tmp_path))
    e3 = _spawn(tmp_path, "s3", "true", _env(tmp_path), extra=("--slots", "2", "--lane", "z"))
    time.sleep(1.0)
    assert "s3" not in _marks(tmp_path), "第三条不应在两条在跑时起跑"
    e1.wait(timeout=30); e2.wait(timeout=30)
    e3.wait(timeout=30)
    assert e1.returncode == e2.returncode == e3.returncode == 0, (
        _stderr(tmp_path, "s1"), _stderr(tmp_path, "s2"), _stderr(tmp_path, "s3"))
    assert "拿到槽位" in _stderr(tmp_path, "s3"), _stderr(tmp_path, "s3")
    assert _marks(tmp_path) == ["s1", "s2", "s3"]


def test_print_budget_four_numbers(tmp_path):
    # ⑨ --print-budget:四个数 = 底线 / 可用 / 在跑预留 / 本命令需 ≥
    r = subprocess.run(
        ["bash", str(SCRIPT), "--print-budget"],
        env=_env(tmp_path), capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, r.stderr
    assert f"底线 {FLOOR_MB}MB" in r.stdout
    assert "可用 11718MB" in r.stdout
    assert "在跑预留 0MB" in r.stdout
    assert f"本命令需 ≥ {FLOOR_MB + PEAK_MB}MB" in r.stdout
    # 有在跑预留时四个数跟着变(ghost peak 3000 / RSS 500 → 预留 2500)
    alive = _alive_pid()
    try:
        _fake_cmdline(tmp_path, alive.pid, "bash", "/home/x/.pi/agent/scripts/memlock.sh", "--watchdog", "off")
        _fake_proc(tmp_path, alive.pid, alive.pid, rss_kb=512_000)
        _ghost_state(tmp_path, alive.pid, peak_mb=3000)
        r = subprocess.run(
            ["bash", str(SCRIPT), "--print-budget"],
            env=_env(tmp_path), capture_output=True, text=True, timeout=30)
        assert r.returncode == 0, r.stderr
        assert "在跑预留 2500MB" in r.stdout, r.stdout
    finally:
        alive.kill(); alive.wait()


def test_print_budget_rejects_command(tmp_path):
    # --print-budget 不包命令:后面跟 -- 与命令 → 退 77
    r = subprocess.run(
        ["bash", str(SCRIPT), "--print-budget", "--", "true"],
        env=_env(tmp_path), capture_output=True, text=True, timeout=30)
    assert r.returncode == 77, r.stderr
    assert r.stdout == ""
    assert "不包命令" in r.stderr


def test_default_no_slot_cap(tmp_path):
    # 缺省(不给 --slots)没有机器硬帽:三条并发各走各的,stderr 无「拿到槽位」
    ps = [_spawn(tmp_path, f"n{i}", "true", _env(tmp_path), extra=("--lane", f"n{i}"))
          for i in range(3)]
    for i, p in enumerate(ps):
        p.wait(timeout=30)
        assert p.returncode == 0, _stderr(tmp_path, f"n{i}")
        assert "拿到槽位" not in _stderr(tmp_path, f"n{i}"), _stderr(tmp_path, f"n{i}")


def test_peak_mb_rejects_non_numeric(tmp_path):
    r = subprocess.run(
        ["bash", str(SCRIPT), "--peak-mb", "abc", "--", "true"],
        env=_env(tmp_path), capture_output=True, text=True, timeout=30)
    assert r.returncode == 77, r.stderr
    assert "--peak-mb" in r.stderr


def test_floor_pct_rejects_out_of_range(tmp_path):
    r = subprocess.run(
        ["bash", str(SCRIPT), "--floor-pct", "0", "--", "true"],
        env=_env(tmp_path), capture_output=True, text=True, timeout=30)
    assert r.returncode == 77, r.stderr
    assert "--floor-pct" in r.stderr
