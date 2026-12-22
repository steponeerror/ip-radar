"""scripts/mem_ticket.py 单测(#1864,物化内存预算量具)。

钉什么:
- 超线清单 LIMITS 纪律:不许新增行(键集合 ⊆ 冻结基线)、已有值不许调高
  (值上限冻结;调低、删行放行,#1868 P2-6)。注意测试常数与 LIMITS 同批
  可改——「只许变小」的最终把关仍靠评审,测试只是绊线。
- 预算解析顺序:env IP_RADAR_MEM_BUDGET_MB > LIMITS > --budget-mb > 500
  (LIMITS 优先于源属性:清单是治理面,清单内源改预算走清单评审);
  清单外 --budget-mb 钳到 ≤ 500(#1868 P2-9),env 非整数报人话不 traceback
  (#1868 P2-10)。
- 真进程测量:子进程分配已知内存,量到的 K3' 峰在容差内;超预算以
  独立退出码 4 结束(rc=4 与哨兵红的 rc=1 分开),小票 JSON 字段齐全、
  over 与 budget 记账一致;量不到(有效采样不足 / degraded)以独立退出码 5
  结束,预算 0 时不判(#1868 P1-2);外壳进程单次采样不算量到
  (#1868 P1-A,MIN_EFFECTIVE_SAMPLES = 2:同一进程在相邻两轮都被读到
  内存数据才算有效采样);不传 --stdout-file 时被测命令 stdout
  继承调用方(#1868 P1-1,哨兵 20/20 报告要进物化日志)。
- 缺省自适应周期(#1868 第四轮 P1-C):不设 IP_RADAR_MEM_TICKET_INTERVAL_S
  时头 2 秒 0.1s 密采、之后 0.5s——0.3s 快命令缺省下量得到(rc=0),
  0.1s 级舜退外壳仍判 rc=5;物化脚本级用例在 backend/tests/core/
  test_materialize_driver.py(真量具过脚本两段)。

跑法(与 CI repo_gates 同款,cwd=backend):
    python -m pytest ../scripts/test_mem_ticket.py -q
"""
from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPT = REPO_ROOT / "scripts" / "mem_ticket.py"

_spec = importlib.util.spec_from_file_location("mem_ticket", SCRIPT)
mem_ticket = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(mem_ticket)

# 清单冻结基线(#1864 落地时的初版 = facts-anon-survey 的两行)。新增越线
# 源不许走这里——走 SOURCE-ADMISSION 准入;存量源修好后把行删掉或调低
# (只许变小)。
_FROZEN_KEYS: frozenset[str] = frozenset({"phishdestroy", "phishing_database"})
_FROZEN_MAX: dict[str, int] = {"phishdestroy": 1290, "phishing_database": 1175}


def test_limits_no_new_rows():
    """清单不许新增行:键集合必须是冻结基线的子集(删行放行,#1868 P2-6:
    存量源修好后把行删掉是文件头注明文允许的,集合相等判会误红)。"""
    assert set(mem_ticket.LIMITS) <= set(_FROZEN_KEYS)


def test_limits_values_may_only_shrink():
    """已有值不许调高(调低放行)。"""
    for name, cap in _FROZEN_MAX.items():
        assert mem_ticket.LIMITS[name] <= cap, (
            f"LIMITS[{name}]={mem_ticket.LIMITS[name]} 超过冻结上限 {cap}")


def test_budget_resolution_precedence(monkeypatch):
    monkeypatch.delenv("IP_RADAR_MEM_BUDGET_MB", raising=False)
    # 缺省 500
    assert mem_ticket.resolve_budget_mb("no-such-source", None) == 500
    # --budget-mb(源属性透传)> 500
    assert mem_ticket.resolve_budget_mb("no-such-source", 300) == 300
    # LIMITS > 源属性(治理面优先,清单内源改预算走清单评审)
    monkeypatch.setattr(mem_ticket, "LIMITS", {"legacy": 900})
    assert mem_ticket.resolve_budget_mb("legacy", 300) == 900
    assert mem_ticket.resolve_budget_mb("legacy", None) == 900
    # env > 一切
    monkeypatch.setenv("IP_RADAR_MEM_BUDGET_MB", "250")
    assert mem_ticket.resolve_budget_mb("legacy", 300) == 250
    # env 0 = 关闸
    monkeypatch.setenv("IP_RADAR_MEM_BUDGET_MB", "0")
    assert mem_ticket.resolve_budget_mb("legacy", None) == 0


def test_budget_mb_above_default_clamped_outside_limits(monkeypatch):
    """清单外源属性透传 > 500 钳到 500(#1868 P2-9):新源写
    mem_budget_mb = 800 绕不过线;清单内源不受影响;env 整体覆盖是
    所有者勘误阀,不钳。"""
    monkeypatch.delenv("IP_RADAR_MEM_BUDGET_MB", raising=False)
    assert mem_ticket.resolve_budget_mb("some-new-source", 800) == 500
    assert mem_ticket.resolve_budget_mb("some-new-source", 499) == 499
    monkeypatch.setattr(mem_ticket, "LIMITS", {"legacy": 900})
    assert mem_ticket.resolve_budget_mb("legacy", 800) == 900
    monkeypatch.setenv("IP_RADAR_MEM_BUDGET_MB", "800")
    assert mem_ticket.resolve_budget_mb("some-new-source", 800) == 800


def test_budget_env_non_integer_exits_with_message(monkeypatch):
    """env 非整数:报人话并退出(#1868 P2-10),不 traceback。"""
    monkeypatch.setenv("IP_RADAR_MEM_BUDGET_MB", "abc")
    try:
        mem_ticket.resolve_budget_mb("x", None)
        raise AssertionError("expected SystemExit")
    except SystemExit as e:
        assert "IP_RADAR_MEM_BUDGET_MB" in str(e)


def test_gate_rc_unmeasured_fails_closed():
    """量不到 = 独立码 5(#1868 P1-2 / P1-A):有效采样不足(proc_samples
    < 2)或 degraded 都判红;预算 0(关闸/普查)不判,rc 原样透传;
    超预算 = 4,量不到优先于超预算。"""
    g = mem_ticket._gate_rc
    assert g(0, {"proc_samples": 0, "k3p_kb": 0, "degraded": 0}, 500) == 5
    # 只采到外壳进程单轮(samples=1)不算量到(#1868 P1-A 全池假读数)。
    assert g(0, {"proc_samples": 1, "k3p_kb": 6, "degraded": 0}, 500) == 5
    assert g(0, {"proc_samples": 3, "k3p_kb": 1, "degraded": 1}, 500) == 5
    assert g(0, {"proc_samples": 3, "k3p_kb": 600 * 1024, "degraded": 0}, 500) == 4
    assert g(0, {"proc_samples": 3, "k3p_kb": 1, "degraded": 0}, 500) == 0
    assert g(7, {"proc_samples": 0, "k3p_kb": 0, "degraded": 0}, 0) == 7
    assert mem_ticket.EXIT_UNMEASURED == 5
    assert mem_ticket.EXIT_UNMEASURED != mem_ticket.EXIT_OVER_BUDGET
    assert mem_ticket.MIN_EFFECTIVE_SAMPLES == 2


def test_child_stdout_inherited_without_stdout_file(tmp_path):
    """不传 --stdout-file:被测命令 stdout 继承调用方(#1868 P1-1,
    哨兵 20/20 报告与失败原因要实时进物化日志,不能掉进 /dev/null)。"""
    r = subprocess.run(
        [sys.executable, str(SCRIPT), "--source", "fixture",
         "--budget-mb", "500", "--out", str(tmp_path / "t.json"),
         "--", sys.executable, "-c",
         "import sys, time; print('SENTINEL-MARKER-1868'); time.sleep(1.2)"],
        capture_output=True, text=True, timeout=60)
    assert r.returncode == 0
    assert "SENTINEL-MARKER-1868" in r.stdout


_ALLOC_CHILD = (
    "import sys, time\n"
    "blob = bytearray(80 * 1024 * 1024)\n"
    "blob[0] = 1\n"          # 触碰页面,确保真实落匿名页
    "time.sleep(2.5)\n"
)


def _run_ticket(tmp_path: Path, budget_mb: int | None) -> tuple[int, dict]:
    out = tmp_path / "ticket.json"
    cmd = [sys.executable, str(SCRIPT), "--source", "fixture",
           "--segment", "driver", "--out", str(out)]
    if budget_mb is not None:
        cmd += ["--budget-mb", str(budget_mb)]
    cmd += ["--", sys.executable, "-c", _ALLOC_CHILD]
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
    assert out.exists(), r.stderr
    return r.returncode, json.loads(out.read_text())


def test_measures_known_allocation_within_tolerance(tmp_path):
    """80 MiB 子进程:K3' 峰落在分配量 + 解释器基线的容差窗内。"""
    rc, ticket = _run_ticket(tmp_path, budget_mb=None)
    assert rc == 0
    k3p_mb = ticket["peaks"]["k3p_kb"] / 1024.0
    # 下界:分配的 80 MiB 必须被看见;上界:分配量 + 解释器/采样余量
    # (子进程基线 ~15–25 MiB,tick 间隙波动留宽)。
    assert 80 <= k3p_mb <= 200, f"k3p={k3p_mb:.1f}MB out of tolerance"
    assert ticket["peaks"]["samples"] >= 2
    assert ticket["source"] == "fixture"
    assert ticket["segment"] == "driver"
    assert ticket["over"] is False
    assert ticket["budget_mb"] == 500
    assert ticket["elapsed_s"] >= 2.0
    assert ticket["peaks"]["rss_kb"] >= ticket["peaks"]["k3p_kb"]


def test_over_budget_independent_exit_code(tmp_path):
    """预算 20MB < 分配 80MB:rc=4(独立超预算码),小票 over=true。"""
    rc, ticket = _run_ticket(tmp_path, budget_mb=20)
    assert rc == mem_ticket.EXIT_OVER_BUDGET == 4
    assert ticket["over"] is True
    assert ticket["budget_mb"] == 20
    assert ticket["rc"] == 4


def test_budget_zero_disables_gate(tmp_path):
    """预算 0 = 关闸:超线也放行(rc 透传 0)。"""
    out = tmp_path / "ticket.json"
    cmd = [sys.executable, str(SCRIPT), "--source", "fixture",
           "--budget-mb", "0", "--out", str(out),
           "--", sys.executable, "-c", _ALLOC_CHILD]
    env = dict(os.environ, IP_RADAR_MEM_BUDGET_MB="0")
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=60, env=env)
    assert r.returncode == 0
    assert json.loads(out.read_text())["over"] is False


def test_dense_interval_catches_fast_command(tmp_path):
    """加密采样(#1868 P1-A):IP_RADAR_MEM_TICKET_INTERVAL_S=0.05 下,
    0.3s 的快命令也能凑满有效采样(proc_samples ≥ 2)正常放行 —— 小源
    重建 0.2–0.5s 的真实工作面靠这个量到,不能永远「未量」。"""
    out = tmp_path / "ticket.json"
    cmd = [sys.executable, str(SCRIPT), "--source", "fixture",
           "--budget-mb", "500", "--out", str(out),
           "--", sys.executable, "-c",
           "import time; time.sleep(0.3)"]
    env = dict(os.environ, IP_RADAR_MEM_TICKET_INTERVAL_S="0.05")
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=60, env=env)
    assert r.returncode == 0, r.stdout + r.stderr
    assert json.loads(out.read_text())["peaks"]["proc_samples"] >= 2


def test_interval_env_non_positive_exits_with_message(monkeypatch):
    monkeypatch.setenv("IP_RADAR_MEM_TICKET_INTERVAL_S", "0")
    try:
        mem_ticket.sample_interval_s()
        raise AssertionError("expected SystemExit")
    except SystemExit as e:
        assert "IP_RADAR_MEM_TICKET_INTERVAL_S" in str(e)


def test_shell_only_single_sample_is_unmeasured(tmp_path):
    """#1868 P1-A 钉住:舜间退出的被测命令只给外壳进程一次采样时,不算
    量到 —— 预算 > 0 判 rc=5,小票 proc_samples=0(旧行为 samples=1 就
    放行,全池普查 17 源因此出过假读数)。N=2 的理由见
    MIN_EFFECTIVE_SAMPLES 注。"""
    out = tmp_path / "ticket.json"
    cmd = [sys.executable, str(SCRIPT), "--source", "fixture",
           "--budget-mb", "500", "--out", str(out),
           "--", sys.executable, "-c", "pass"]
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
    assert r.returncode == mem_ticket.EXIT_UNMEASURED == 5
    ticket = json.loads(out.read_text())
    # 契约判据是有效采样不足;机器满载时舜退命令也可能被拖过一两个采样
    # 点,断言不比契约严(#1868 第四轮 P2-5)。
    assert ticket["peaks"]["proc_samples"] < mem_ticket.MIN_EFFECTIVE_SAMPLES
    assert ticket["child_rc"] == 0   # 被测命令自身成功,红的是量不到


def test_child_failure_rc_passthrough(tmp_path):
    """被测命令自己的退出码原样透传(不与超预算码混淆)。子进程睡过
    有效采样窗(≥2 轮,#1868 P1-A)再退,否则量不到判 5 会盖住 7
    (旧版几十毫秒就退,靠采样竞态碰巧过)。"""
    out = tmp_path / "ticket.json"
    cmd = [sys.executable, str(SCRIPT), "--source", "fixture",
           "--budget-mb", "500", "--out", str(out),
           "--", sys.executable, "-c",
           "import sys, time; time.sleep(1.2); sys.exit(7)"]
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
    assert r.returncode == 7
    assert json.loads(out.read_text())["rc"] == 7
