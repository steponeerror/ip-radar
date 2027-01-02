"""scripts/memlock.sh `--free-bytes` 行为测试(#2040 u2a)。

只测仓内副本 scripts/memlock.sh 的行为(退出码 / stdout / stderr),
不碰真身 ~/.pi/agent/scripts/memlock.sh。
"""

import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

EXIT_DISK = 79  # 盘门拒绝起跑的退出码,与 memlock.sh 里 exit_disk 一行对应(#2040)

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPT = REPO_ROOT / "scripts" / "memlock.sh"

# 本机 reg.exe query 原文(2026-12-26 13:03 抄;每行结尾 \r\n 由 tr -d '\r' 处理)
LXSS_ONE = (
    "HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Lxss\r\n"
    "    DefaultVersion    REG_DWORD    0x2\r\n"
    "    NatIpAddress    REG_SZ    172.22.183.87\r\n"
    "    DefaultDistribution    REG_SZ    {2f5ed100-fd45-42bd-9e3e-bf75583759de}\r\n"
    "\r\n"
    "HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Lxss\\{2f5ed100-fd45-42bd-9e3e-bf75583759de}\r\n"
    "    State    REG_DWORD    0x1\r\n"
    "    DistributionName    REG_SZ    Ubuntu\r\n"
    "    Version    REG_DWORD    0x2\r\n"
    "    BasePath    REG_SZ    \\\\?\\G:\\wsl\\Ubuntu\r\n"
    "    Flags    REG_DWORD    0xf\r\n"
    "    DefaultUid    REG_DWORD    0x3e8\r\n"
    "    Flavor    REG_SZ    ubuntu\r\n"
    "    OsVersion    REG_SZ    24.04\r\n"
    "\r\n"
)


def run_script(env, *args):
    return subprocess.run(
        ["bash", str(SCRIPT), *args],
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
    )


def _bytes_file(tmp_path, n) -> Path:
    """写一个整数的文件,给 MEMLOCK_FREE_FILE 注入盘余量读数。"""
    p = tmp_path / "free.txt"
    p.write_text(str(n))
    return p


def _run(args, env_extra):
    """跑 memlock.sh 盘门测试专用:env_extra 里带 _tmp_path,其余叠在 base_env 上。"""
    tmp_path = env_extra["_tmp_path"]
    env = base_env(tmp_path)
    env.update({k: v for k, v in env_extra.items() if k != "_tmp_path"})
    return subprocess.run(
        ["bash", str(SCRIPT), *args], env=env, capture_output=True, text=True, timeout=120
    )


def base_env(tmp_path):
    env = os.environ.copy()
    env["MEMLOCK_FREE_FILE"] = str(tmp_path / "free.txt")
    env["MEMLOCK_DIR"] = str(tmp_path)  # 测试不碰真车道(/tmp/ipradar-memlock)的状态文件
    env.pop("MEMLOCK_FREE_PATH", None)
    env.pop("WSL_DISTRO_NAME", None)
    return env


def test_free_bytes_prints_injected_number(tmp_path):
    env = base_env(tmp_path)
    (tmp_path / "free.txt").write_text("25000000000")
    r = run_script(env, "--free-bytes")
    assert r.returncode == 0, r.stderr
    assert r.stdout == "25000000000\n"
    # 不包命令:--free-bytes 后面跟命令 → 退 77
    r2 = run_script(env, "--free-bytes", "--", "true")
    assert r2.returncode == 77, r2.stderr
    assert r2.stdout == ""


def test_free_bytes_exits_3_when_unreadable(tmp_path):
    env = base_env(tmp_path)
    env["MEMLOCK_FREE_FILE"] = "/nonexistent"
    r = run_script(env, "--free-bytes")
    assert r.returncode == 3, r.stderr
    assert r.stdout == ""
    assert "读不到真实盘余量" in r.stderr


def test_free_bytes_exits_3_non_wsl_bad_path(tmp_path):
    # 非 WSL,host_disk_free 原样给出 MEMLOCK_FREE_PATH(非 WSL 分支恒 return 0 + 打印路径),
    # 指向不存在的目录 → stat 失败 → free_bytes 退 1 → 脚本退 3
    env = base_env(tmp_path)
    env.pop("MEMLOCK_FREE_FILE", None)  # 走真实探针路径,不用注入文件
    env["MEMLOCK_FREE_PATH"] = "/nonexistent"
    r = run_script(env, "--free-bytes")
    assert r.returncode == 3, r.stderr
    assert r.stdout == ""
    assert "读不到真实盘余量" in r.stderr


def test_free_bytes_exits_3_wsl_no_reg_exe(tmp_path):
    # WSL 但 PATH 上没有 reg.exe(WSL_DISTRO_NAME 设了假值、PATH 只留系统目录)→
    # host_disk_free 三次全败退 1 → 脚本退 3;CI 上也能跑(WSL 环境、
    # PATH 里没有 reg.exe,重试循环三次全败、两次间隔 sleep 共 ≥2 秒)
    env = base_env(tmp_path)
    env.pop("MEMLOCK_FREE_FILE", None)  # 走真实探针路径,不用注入文件
    env["WSL_DISTRO_NAME"] = "x"
    env["PATH"] = "/usr/bin:/bin"
    r = run_script(env, "--free-bytes")
    assert r.returncode == 3, r.stderr
    assert r.stdout == ""
    assert "读不到真实盘余量" in r.stderr


def test_lxss_basepath_parses_registry_output():
    text = SCRIPT.read_text(encoding="utf-8")
    m = re.search(r"^lxss_basepath\(\) \{.*?^\}", text, re.S | re.M)
    assert m, "memlock.sh 里抽不到 lxss_basepath 函数(M7 红)"
    fn = m.group(0)

    def call(fixture, distro):
        return subprocess.run(
            ["bash", "-c", f'{fn}\nlxss_basepath "{distro}"'],
            input=fixture,
            capture_output=True,
            text=True,
            timeout=30,
        )

    # 1. 本机原文,一个发行版 Ubuntu
    r = call(LXSS_ONE, "Ubuntu")
    assert r.returncode == 0, r.stderr
    assert r.stdout == "\\\\?\\G:\\wsl\\Ubuntu\n"

    # 2. 两个发行版,按名字取(只换 GUID 和 DistributionName,别动 BasePath 里的 Ubuntu)
    other = LXSS_ONE.replace(
        "{2f5ed100-fd45-42bd-9e3e-bf75583759de}", "{aaaa1111-0000-0000-0000-000000000000}"
    ).replace("REG_SZ    Ubuntu", "REG_SZ    Ubuntu-22.04")
    two = other + LXSS_ONE
    r = call(two, "Ubuntu")
    assert r.returncode == 0, r.stderr
    assert r.stdout == "\\\\?\\G:\\wsl\\Ubuntu\n"

    # 3. 名字对不上但只有一个发行版 → 用它(原型的规则)
    r = call(LXSS_ONE, "Debian")
    assert r.returncode == 0, r.stderr
    assert r.stdout == "\\\\?\\G:\\wsl\\Ubuntu\n"

    # 4. 乱码 → 退 1、stdout 空;空输入 → 退 1
    r = call("garbage\r\nnothing here\r\n", "Ubuntu")
    assert r.returncode == 1
    assert r.stdout == ""
    r = call("", "Ubuntu")
    assert r.returncode == 1
    assert r.stdout == ""

    # 5. 两个发行版、名字都对不上 → 退 1(防止读错盘的那条分支;单个发行版才允许兜底)
    r = call(two, "Debian")
    assert r.returncode == 1
    assert r.stdout == ""


def test_free_bytes_reads_local_disk_off_wsl(tmp_path):
    env = os.environ.copy()
    env["MEMLOCK_DIR"] = str(tmp_path)  # 测试不碰真车道
    env.pop("WSL_DISTRO_NAME", None)
    env.pop("MEMLOCK_FREE_FILE", None)
    env["MEMLOCK_FREE_PATH"] = str(tmp_path)
    r = run_script(env, "--free-bytes")
    assert r.returncode == 0, r.stderr
    got = int(r.stdout.strip())
    st = os.statvfs(tmp_path)
    want = st.f_bavail * st.f_frsize
    assert abs(got - want) < want * 0.02, f"{got} vs statvfs {want}"


def test_real_wsl_probe_reads_host_disk(tmp_path):
    if (
        "WSL_DISTRO_NAME" not in os.environ
        or shutil.which("wslpath") is None
        or shutil.which("reg.exe") is None
    ):
        pytest.skip("非 WSL 或缺 reg.exe / wslpath")
    distro = os.environ["WSL_DISTRO_NAME"]
    # python 一侧独立实现:自己调 reg.exe 找本发行版的 BasePath
    q = subprocess.run(
        ["reg.exe", "query", r"HKCU\Software\Microsoft\Windows\CurrentVersion\Lxss", "/s"],
        capture_output=True, text=True, timeout=20,
    )
    base_win = None
    cur_name = None
    for line in q.stdout.splitlines():
        s = line.strip()
        if s.startswith("HKEY_") and "\\Lxss\\" in s:
            cur_name = None
        elif s.startswith("DistributionName"):
            cur_name = s.split("REG_SZ")[-1].strip()
        elif s.startswith("BasePath") and cur_name == distro:
            base_win = s.split("REG_SZ")[-1].strip()
            break
    assert base_win, f"reg.exe 里找不到 {distro} 的 BasePath"
    wslp = subprocess.run(["wslpath", "-u", base_win], capture_output=True, text=True, timeout=20)
    base = wslp.stdout.strip()
    st = os.statvfs(base)
    want = st.f_bavail * st.f_frsize
    env = os.environ.copy()
    env["MEMLOCK_DIR"] = str(tmp_path)  # 测试不碰真车道
    env.pop("MEMLOCK_FREE_FILE", None)
    env.pop("MEMLOCK_FREE_PATH", None)
    r = run_script(env, "--free-bytes")
    assert r.returncode == 0, r.stderr
    got = int(r.stdout.strip())
    assert abs(got - want) < want * 0.02, f"{got} vs statvfs {want}"


# ---------- 盘门(#2040 u2b) ----------


def test_gate_refuses_below_min_free(tmp_path):
    # 第一次门在等锁排队之前就判,所以不依赖机器上有没有空槽
    env = {"_tmp_path": tmp_path}
    _bytes_file(tmp_path, 10_000_000_000)
    ran = tmp_path / "ran"
    r = _run(
        ["--min-free-gb", "20", "--wait", "20", "--min-avail", "0", "--peak-mb", "0",
         "--", "bash", "-c", f"echo RAN > '{ran}'"],
        env,
    )
    assert r.returncode == EXIT_DISK, r.stderr
    assert not ran.exists()
    assert f"退出 {EXIT_DISK}" in r.stderr
    assert "python3 scripts/dev_scratch.py plan" in r.stderr
    assert "python3 scripts/dev_scratch.py apply --yes" in r.stderr


def test_reserve_gb_raises_floor(tmp_path):
    env = {"_tmp_path": tmp_path}
    _bytes_file(tmp_path, 25_000_000_000)
    ran = tmp_path / "ran"
    r = _run(
        ["--min-free-gb", "20", "--reserve-gb", "10",
         "--", "bash", "-c", f"echo RAN > '{ran}'"],
        env,
    )
    assert r.returncode == EXIT_DISK, r.stderr
    assert not ran.exists()
    assert "其中预计写入 10.0G" in r.stderr


def test_bad_min_free_or_reserve_exit_77(tmp_path):
    env = {"_tmp_path": tmp_path}
    for bad in (
        ["--min-free-gb", "abc", "--", "true"],
        ["--min-free-gb", "", "--", "true"],
        ["--reserve-gb", "-1", "--", "true"],
    ):
        r = _run(bad, env)
        assert r.returncode == 77, f"{bad}: {r.stderr}"


def test_reserve_gb_within_headroom_runs(tmp_path):
    env = {"_tmp_path": tmp_path}
    _bytes_file(tmp_path, 25_000_000_000)
    ran = tmp_path / "ran"
    r = _run(
        ["--min-free-gb", "20", "--reserve-gb", "4", "--wait", "20", "--min-avail", "0", "--peak-mb", "0",
         "--watchdog", "off", "--lane", f"t2040-{os.getpid()}",
         "--", "bash", "-c", f"echo RAN > '{ran}'"],
        env,
    )
    if r.returncode == 75:
        pytest.skip("槽位被占(等锁超时退 75),跳过本条")
    assert r.returncode == 0, r.stderr
    assert ran.read_text() == "RAN\n"
    # 钉住两次 disk_gate 调用都在(review-2081 P2-1:拿掉第二次调用,本条红在缺「拿到槽后」);
    # 两个阶段名都由 disk_gate 的 log 打到 stderr
    assert "(起跑前)" in r.stderr, r.stderr
    assert "(拿到槽后)" in r.stderr, r.stderr


def test_min_free_zero_disables_gate(tmp_path):
    env = {"_tmp_path": tmp_path}
    _bytes_file(tmp_path, 1)
    ran = tmp_path / "ran"
    r = _run(
        ["--min-free-gb", "0", "--wait", "20", "--min-avail", "0", "--peak-mb", "0",
         "--watchdog", "off", "--lane", f"t2040-{os.getpid()}",
         "--", "bash", "-c", f"echo RAN > '{ran}'"],
        env,
    )
    if r.returncode == 75:
        pytest.skip("槽位被占(等锁超时退 75),跳过本条")
    assert r.returncode == 0, r.stderr
    assert ran.read_text() == "RAN\n"


def test_min_free_zero_runs_even_when_free_unreadable(tmp_path):
    # review-2081 P2-1:Q51 逃生口——盘读不到 + --min-free-gb 0 照常起跑。
    # 钉住 disk_gate 开头的守卫行(拿掉守卫 → 退 79,本条红)。
    # 注意:守卫在盘门打任何日志之前就 return 0,所以本条不钉「(起跑前)/(拿到槽后)」
    # (评审建议给 M4 加这两句,M4 即本条同类场景,实测 stderr 里没有这两行——见 fix-2081-r2.md)
    env = {"_tmp_path": tmp_path, "MEMLOCK_FREE_FILE": "/nonexistent"}
    ran = tmp_path / "ran"
    r = _run(
        ["--min-free-gb", "0", "--wait", "20", "--min-avail", "0", "--peak-mb", "0",
         "--watchdog", "off", "--lane", f"t2040-{os.getpid()}",
         "--", "bash", "-c", f"echo RAN > '{ran}'"],
        env,
    )
    if r.returncode == 75:
        pytest.skip("槽位被占(等锁超时退 75),跳过本条")
    assert r.returncode == 0, r.stderr
    assert ran.read_text() == "RAN\n"


def test_leading_zero_reserve_counts_as_decimal(tmp_path):
    # review-2081 P2-3 / OCR-1:--reserve-gb 010 曾按八进制判成 8,29 GB 会误判够(20+8=28<29)
    # 起跑;修后按十进制 30,20+30=50 > 29 → 退 79。
    env = {"_tmp_path": tmp_path}
    _bytes_file(tmp_path, 29_000_000_000)
    ran = tmp_path / "ran"
    r = _run(
        ["--min-free-gb", "20", "--reserve-gb", "010", "--wait", "20", "--min-avail", "0", "--peak-mb", "0",
         "--", "bash", "-c", f"echo RAN > '{ran}'"],
        env,
    )
    assert r.returncode == EXIT_DISK, r.stderr
    assert not ran.exists()


def test_gate_refuses_when_free_unreadable(tmp_path):
    env = {"_tmp_path": tmp_path, "MEMLOCK_FREE_FILE": "/nonexistent"}
    ran = tmp_path / "ran"
    r = _run(
        ["--min-free-gb", "20", "--wait", "20", "--min-avail", "0", "--peak-mb", "0",
         "--", "bash", "-c", f"echo RAN > '{ran}'"],
        env,
    )
    assert r.returncode == EXIT_DISK, r.stderr
    assert not ran.exists()
    assert "读不到真实盘余量" in r.stderr
