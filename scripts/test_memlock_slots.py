"""scripts/memlock.sh 缺省槽位按总内存推算 + `--print-slots` 的行为测试(2027-01-02 所有者令)。

只测仓内副本 scripts/memlock.sh,不碰真身 ~/.pi/agent/scripts/memlock.sh。
假 meminfo 用 MEMLOCK_MEMINFO_FILE 注入(同 test_memlock_free.py / test_memlock_lane.py 的写法):
- 缺省(不给 --slots)按 MemTotal 推算:(total_mb + 2000) / 4000 整数除法 = 四舍五入到最近的整槽
  (r1 订正:floor 口径 16 GB 实测 15993 MB 只得 3,四舍五入才是 4,对齐「每 4 GB 一个槽」约定),
  夹在 [2, 5];
- 显式 --slots N 仍覆盖推算;< 1(含 0)退 77(OCR-2351-1:0 伪装成假超时);
- --print-slots 只打印算出的槽数就退 0,不包命令、不拿锁;
- 推算路径在 stderr 留一行依据日志,显式 --slots 不打。
"""

import os
import subprocess
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPT = REPO_ROOT / "scripts" / "memlock.sh"


def _env(tmp_path: Path, total_kb: int) -> dict:
    meminfo = tmp_path / "meminfo"
    meminfo.write_text(f"MemTotal:       {total_kb} kB\nMemAvailable:   {total_kb // 2} kB\n")
    env = dict(os.environ)
    env["MEMLOCK_DIR"] = str(tmp_path / "lock")
    env["MEMLOCK_MEMINFO_FILE"] = str(meminfo)
    return env


def _print_slots(tmp_path: Path, total_kb: int, *extra: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["bash", str(SCRIPT), "--print-slots", *extra],
        env=_env(tmp_path, total_kb), capture_output=True, text=True, timeout=60,
    )


def test_print_slots_2gb_clamps_to_two(tmp_path):
    # 2 GB → total_mb ≈ 2048 → (2048+2000)/4000 = 1 → 下限夹住 2(也是变异钉子:拿掉下限夹住,本条红)
    r = _print_slots(tmp_path, 2 * 1024 * 1024)
    assert r.returncode == 0, r.stderr
    assert r.stdout == "2\n"


def test_print_slots_5_9gb_still_two(tmp_path):
    # 5.9 GB → total_mb ≈ 6041 → (6041+2000)/4000 = 2(整除);再小就下限夹住 2
    r = _print_slots(tmp_path, 6185984)
    assert r.returncode == 0, r.stderr
    assert r.stdout == "2\n"


def test_print_slots_7_7gb_still_two(tmp_path):
    # 7.7 GB → total_mb ≈ 7884 → (7884+2000)/4000 = 2(12-20 事故的 8 GB 机器口径)
    r = _print_slots(tmp_path, 8074539)
    assert r.returncode == 0, r.stderr
    assert r.stdout == "2\n"


def test_print_slots_10gb_gives_three(tmp_path):
    # 10 GB → total_mb = 10240 → (10240+2000)/4000 = 3
    r = _print_slots(tmp_path, 10 * 1024 * 1024)
    assert r.returncode == 0, r.stderr
    assert r.stdout == "3\n"


def test_print_slots_14gb_gives_four(tmp_path):
    # 14 GB → total_mb = 14336 → (14336+2000)/4000 = 4
    r = _print_slots(tmp_path, 14 * 1024 * 1024)
    assert r.returncode == 0, r.stderr
    assert r.stdout == "4\n"


def test_print_slots_16gb_real_machine_gives_four(tmp_path):
    # 16 GB 机 MemTotal 实测 15993 MB(2026-12-29 扩容后)→ (15993+2000)/4000 = 4。
    # 本票主变异钉子:floor 口径(total_mb/4000)这里只得 3,四舍五入才是 4——
    # 摘掉 +2000 那一项,本条红(期望 4 实际 3),对齐所有者口径「每 4 GB 一个槽,16 GB 机器 = 4」
    r = _print_slots(tmp_path, 15993 * 1024)
    assert r.returncode == 0, r.stderr
    assert r.stdout == "4\n"


def test_print_slots_16gb_nominal_gives_four(tmp_path):
    # 16 GB 标称值 16384 MB → (16384+2000)/4000 = 4(与实测口径同槽,顺带钉住整除上沿)
    r = _print_slots(tmp_path, 16 * 1024 * 1024)
    assert r.returncode == 0, r.stderr
    assert r.stdout == "4\n"


def test_print_slots_24gb_clamps_to_ceiling(tmp_path):
    # 24 GB → total_mb = 24576 → (24576+2000)/4000 = 6 → 上限夹住 5
    r = _print_slots(tmp_path, 24 * 1024 * 1024)
    assert r.returncode == 0, r.stderr
    assert r.stdout == "5\n"


def test_print_slots_48gb_clamps_to_ceiling(tmp_path):
    # 48 GB → total_mb = 49152 → (49152+2000)/4000 = 12 → 上限夹住 5(远超上限也夹住)
    r = _print_slots(tmp_path, 48 * 1024 * 1024)
    assert r.returncode == 0, r.stderr
    assert r.stdout == "5\n"


def test_print_slots_tiny_memory_still_two(tmp_path):
    # 500 MB 极端小内存:推算 (500+2000)/4000 = 0,下限夹住 2(锁自己几乎不占内存,太小也不许降到 1)
    r = _print_slots(tmp_path, 500 * 1024)
    assert r.returncode == 0, r.stderr
    assert r.stdout == "2\n"


def test_explicit_slots_overrides_derivation(tmp_path):
    # 显式 --slots 3 仍覆盖推算(2027-01-02 所有者令:显式可覆盖)
    r = _print_slots(tmp_path, 16 * 1024 * 1024, "--slots", "3")
    assert r.returncode == 0, r.stderr
    assert r.stdout == "3\n"
    assert "槽位缺省按总内存" not in r.stderr  # 显式给值不走推算,不打推算日志


def test_slots_rejects_zero(tmp_path):
    # 显式 --slots 0 → 退 77(OCR-2351-1:0 落到抢槽循环会伪装成「1 个槽都没有」的假超时,
    # 必须在参数校验就拒绝,而不是让它装作等锁)
    r = _print_slots(tmp_path, 16 * 1024 * 1024, "--slots", "0")
    assert r.returncode == 77, r.stderr
    assert r.stdout == ""
    assert "--slots" in r.stderr


def test_slots_rejects_non_numeric(tmp_path):
    # 显式 --slots 传非数字 → 退 77(缺省改空串后,显式值必须自证是正整数)
    r = _print_slots(tmp_path, 16 * 1024 * 1024, "--slots", "abc")
    assert r.returncode == 77, r.stderr
    assert r.stdout == ""
    assert "--slots" in r.stderr


def test_print_slots_does_not_wrap_command(tmp_path):
    # --print-slots 不包命令:后面跟 -- 与命令 → 退 77(同 --free-bytes 的口径)
    r = _print_slots(tmp_path, 16 * 1024 * 1024, "--", "true")
    assert r.returncode == 77, r.stderr
    assert r.stdout == ""
    assert "不包命令" in r.stderr


def test_default_derivation_logs_basis_line(tmp_path):
    # 推算路径在 stderr 留依据日志(槽数、MemTotal、每 4000 MB 一个、四舍五入、夹取范围)
    r = _print_slots(tmp_path, 15993 * 1024)
    assert r.returncode == 0, r.stderr
    assert "槽位缺省按总内存取 4" in r.stderr
    assert "MemTotal 15993 MB" in r.stderr
    assert "每 4000 MB 一个" in r.stderr
    assert "四舍五入" in r.stderr
    assert "夹在 2–5" in r.stderr
