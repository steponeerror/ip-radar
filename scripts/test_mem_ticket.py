"""scripts/mem_ticket.py 单测(#1864,物化内存预算量具)。

钉什么:
- 超线清单 LIMITS 纪律:不许新增行(键集合冻结)、已有值不许调高
  (值上限冻结;调低放行)。清单语义见 mem_ticket.py 模块头注。
- 预算解析顺序:env IP_RADAR_MEM_BUDGET_MB > LIMITS > --budget-mb > 500
  (LIMITS 优先于源属性:清单是治理面,清单内源改预算走清单评审)。
- 真进程测量:子进程分配已知内存,量到的 K3' 峰在容差内;超预算以
  独立退出码 4 结束(rc=4 与哨兵红的 rc=1 分开),小票 JSON 字段齐全、
  over 与 budget 记账一致。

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
    """清单不许新增行:键集合必须与冻结基线一致。"""
    assert set(mem_ticket.LIMITS) == set(_FROZEN_KEYS)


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


def test_child_failure_rc_passthrough(tmp_path):
    """被测命令自己的退出码原样透传(不与超预算码混淆)。"""
    out = tmp_path / "ticket.json"
    cmd = [sys.executable, str(SCRIPT), "--source", "fixture",
           "--budget-mb", "500", "--out", str(out),
           "--", sys.executable, "-c", "import sys; sys.exit(7)"]
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
    assert r.returncode == 7
    assert json.loads(out.read_text())["rc"] == 7
