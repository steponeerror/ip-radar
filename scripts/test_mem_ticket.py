"""scripts/mem_ticket.py 单测(#1864,物化内存预算量具)。

钉什么:
- 限额表 LIMITS 纪律:钉行数与精确值(全等)——加行、删行、调高、调低
  都会红;改动须带所有者裁决出处(加行、调高)或重量读数(调低、删行)。
  注意测试常数与 LIMITS 同批可改——最终把关靠评审,测试是绊线。
- 预算解析顺序:env IP_RADAR_MEM_BUDGET_MB > LIMITS > --budget-mb > 500
  (LIMITS 优先于源属性:清单是治理面,清单内源改预算走清单评审);
  清单外 --budget-mb 钳到 ≤ 500(#1868 P2-9),env 非整数报人话不 traceback
  (#1868 P2-10)。
- 真进程测量:子进程分配已知内存,量到的 K3' 峰在容差内;超预算以
  独立退出码 4 结束(rc=4 与哨兵红的 rc=1 分开),小票 JSON 字段齐全、
  over 与 budget 记账一致;量不到(重建子进程未被读到 / degraded)以
  独立退出码 5 结束,预算 0 时不判(#1868 P1-2);非 shell 进程(comm 属
  {bash, sh, dash, zsh, ash} 的不算)被读到 ≥1 次即量到(#1868 第五/六轮
  判据);不传 --stdout-file
  时被测命令 stdout 继承调用方(#1868 P1-1,哨兵 20/20 报告要进物化日志)。
- 时长矩阵(#1868 第五轮判据,所有者裁):量到 = 重建子进程被读到
  ≥1 次,进程活多久不进判据——0.1 / 0.15 / 0.2 / 0.3 / 0.6 / 0.9 /
  1.5 / 3 s 每格要么 rc=0 且记录指向子进程,要么 rc=5 且子进程未被读到,
  永远不许 rc=4;其中 0.2 s 与 0.3 s 两格必须 rc=0(各跑 3 遍);
  物化脚本级用例在 backend/tests/core/test_materialize_driver.py。

跑法(与 CI repo_gates 同款,cwd=backend):
    python -m pytest ../scripts/test_mem_ticket.py -q
"""
from __future__ import annotations

import importlib.util
import re
import json
import os
import shlex
import subprocess
import sys
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPT = REPO_ROOT / "scripts" / "mem_ticket.py"

_spec = importlib.util.spec_from_file_location("mem_ticket", SCRIPT)
mem_ticket = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(mem_ticket)

# 清单冻结基线(2026-12-23 所有者裁,rulings.md 第三轮 Q1,#1864):
# 七行(iptoasn 行随 #1845 撤源出列、rir_org 行随 #1981 出列),口径 =
# 实测峰值上浮 5% 向上取整
# (判线 2026-12-24 改 K3'(匿名内存)后,dbip_city 行已按 K3' 重算 = 622;
# 其余行仍是 VmHWM 口径旧线,K3' 判线下偏松、不会误拒,待各源全路径
# K3' 读数后重算;读数出处 pool-table-1868 与 rulings.md 2026-12-24 条目
# Q3/#1973。新增一行 = 所有者裁决一个新源进限额表(SOURCE-ADMISSION §1.7「合并前量内存」;
# #1884 批条文);新增越线源不许走这里——走 SOURCE-ADMISSION 准入;
# 存量源修好后把行删掉或调低(只许变小)。测试常数与 LIMITS 同批可改,
# 改动须带裁决出处。
_FROZEN_KEYS: frozenset[str] = frozenset({
    "dbip_city", "phishdestroy", "phishing_database", "smet_nrd",
    "geolite_city", "urlhaus", "sapics_origin_asn",
})
_FROZEN_MAX: dict[str, int] = {
    # dbip_city 622 = K3' 判线口径(E-1 全路径小票实测 591.8 × 1.05 上取整;
    # 2026-12-24 所有者裁,rulings.md 2026-12-24 条目 Q3/#1973)
    "dbip_city": 622,
    "phishdestroy": 1344,
    "phishing_database": 1305,
    "smet_nrd": 1294,
    "geolite_city": 842,
    "urlhaus": 614,
    "sapics_origin_asn": 875,
}


def test_sapics_origin_asn_in_roster():
    """sapics_origin_asn 在表里(所有者 2026-12-23 裁,
    rulings-add-sources-20261223.md Q17:实测 VmHWM 833 MB 上浮 5% 取整
    = 875,裁后放行合并);精确值由 test_limits_exact_values 钉。"""
    assert "sapics_origin_asn" in mem_ticket.LIMITS
    assert mem_ticket.LIMITS["sapics_origin_asn"] == 875


def test_limits_no_new_rows():
    """限额表不许新增行(新源进表 = 所有者裁决,同批改这里的基线并带裁决出处):键集合必须是冻结基线的子集(存量源修好后删行时,
    这条仍绿,由行数那条和精确值那条负责变红)。"""
    assert set(mem_ticket.LIMITS) <= set(_FROZEN_KEYS)


def test_limits_row_count():
    """钉行数:当前口径正好七行(rulings 第三轮 Q1,#1864;sapics_origin_asn
    按所有者 2026-12-23 Q17 裁、rulings-add-sources-20261223.md;iptoasn 行
    随 #1845 撤源出列、rir_org 行随 #1981 出列——减行同批改这里的基线);
    再加行须同批改这里的基线并带裁决出处。"""
    assert len(mem_ticket.LIMITS) == len(_FROZEN_KEYS)


def test_limits_exact_values():
    """钉当前口径下的精确值(实测峰值 × 1.05 向上取整;2026-12-24 起
    判线按 K3'(匿名内存),dbip_city 行已按 K3' 重算,其余行仍是 VmHWM
    口径旧线待重算),漂一即红——清单是治理面,任何变动都该被测试看见、
    走评审。"""
    assert mem_ticket.LIMITS == _FROZEN_MAX


def test_print_limits_renders_table(capsys):
    """--print-limits 打印 LIMITS 表(#2181,doc/SOURCE-ADMISSION.md 现表块
    的生成口):逐行 `    "名": 值,`,dict 插入序,首尾 LIMITS = { / }。"""
    rc = mem_ticket.main(["--print-limits"])
    out = capsys.readouterr().out
    assert rc == 0
    want = "LIMITS = {\n" + "".join(
        f'    "{k}": {v},\n' for k, v in mem_ticket.LIMITS.items()) + "}\n"
    assert out == want


def test_print_limits_matches_source_admission_block():
    """文档「限额表现表」块与 --print-limits 输出逐字一致(#2181 验收门 4):
    doc 里围栏代码块内容 == 生成口输出;漂一字符即红,提醒重生成而非手抄。"""
    doc = (Path(__file__).resolve().parent.parent
           / "doc" / "SOURCE-ADMISSION.md").read_text(encoding="utf-8")
    m = re.search(r"```\n(LIMITS = \{\n(?:    \"[^\"]+\": \d+,\n)+})\n```", doc)
    assert m, "doc/SOURCE-ADMISSION.md 里没找到 LIMITS 生成块"
    want = "LIMITS = {\n" + "".join(
        f'    "{k}": {v},\n' for k, v in mem_ticket.LIMITS.items()) + "}\n"
    assert m.group(1) + "\n" == want


def test_limits_values_may_only_shrink():
    """已有值不许调高(调低放行)。"""
    for name, cap in _FROZEN_MAX.items():
        assert mem_ticket.LIMITS[name] <= cap, (
            f"LIMITS[{name}]={mem_ticket.LIMITS[name]} 超过冻结上限 {cap}")


def test_budget_resolution_precedence(monkeypatch):
    monkeypatch.delenv("IP_RADAR_MEM_BUDGET_MB", raising=False)
    # 缺省 500
    assert mem_ticket.resolve_budget_mb("no-such-source", None) == 500
    # rir_org 行随 #1981 出列后回到通用线(钉住:有人把豁免行加回来这里红)
    assert mem_ticket.resolve_budget_mb("rir_org", None) == 500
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
    """量不到 = 独立码 5(#1868 P1-2 / 第五轮判据):树内没读到非 shell 工作进程
    (proc_samples < 1)或 degraded 都判红;超预算(2026-12-24 裁,
    rulings.md 2026-12-24 条目 Q3/#1973)= 证据工作进程 K3'(匿名内存)
    > 预算 → 4(与轮数无关),VmHWM 只记录不判;预算 0(关闸/普查)不判,
    rc 原样透传。"""
    g = mem_ticket._gate_rc
    # 没读到任何子进程:proc_samples=0,measured_pid=None
    assert g(0, {"proc_samples": 0, "measured_hwm_kb": 0,
                 "measured_pid": None, "k3p_kb": 0, "degraded": 0}, 500) == 5
    # 子进程被读到 1 次即量到(第五轮判据:活多久不进判据)
    assert g(0, {"proc_samples": 1, "measured_hwm_kb": 6 * 1024,
                 "measured_pid": 42, "k3p_kb": 6 * 1024,
                 "degraded": 0}, 500) == 0
    # 读了进程但 smaps_rollup 一次都没读到 → K3' 证据不全 → 5
    assert g(0, {"proc_samples": 3, "measured_hwm_kb": 1024,
                 "measured_pid": 42, "k3p_kb": 0, "degraded": 1}, 500) == 5
    # K3' 超预算 → 4,与轮数无关(哪怕只被读到 1 次)
    assert g(0, {"proc_samples": 1, "measured_hwm_kb": 600 * 1024,
                 "measured_pid": 42, "k3p_kb": 600 * 1024,
                 "degraded": 0}, 500) == 4
    # VmHWM 超预算而 K3' 不超 → 0(K3' 判线,VmHWM 只记录不判;dbip_city
    # 类形状:文件映射页抬 VmHWM,不可回收内存线内)
    assert g(0, {"proc_samples": 9, "measured_hwm_kb": 600 * 1024,
                 "measured_pid": 42, "k3p_kb": 100 * 1024,
                 "degraded": 0}, 500) == 0
    assert g(0, {"proc_samples": 9, "measured_hwm_kb": 1,
                 "measured_pid": 42, "k3p_kb": 1, "degraded": 0}, 500) == 0
    assert g(7, {"proc_samples": 0, "measured_hwm_kb": 0,
                 "measured_pid": None, "k3p_kb": 0, "degraded": 0}, 0) == 7
    assert mem_ticket.EXIT_UNMEASURED == 5
    assert mem_ticket.EXIT_UNMEASURED != mem_ticket.EXIT_OVER_BUDGET
    assert mem_ticket.MIN_EFFECTIVE_SAMPLES == 1


def test_child_stdout_inherited_without_stdout_file(tmp_path):
    """不传 --stdout-file:被测命令 stdout 继承调用方(#1868 P1-1,
    哨兵 20/20 报告与失败原因要实时进物化日志,不能掉进 /dev/null)。
    生产调用形状 = 根是外壳 bash、工作面是子进程,测试同形。"""
    r = subprocess.run(
        [sys.executable, str(SCRIPT), "--source", "fixture",
         "--budget-mb", "500", "--out", str(tmp_path / "t.json"),
         "--", "bash", "-c",
         f":; {shlex.quote(sys.executable)} -c "
         "'import sys, time; print(\"SENTINEL-MARKER-1868\"); time.sleep(1.2)'"],
        capture_output=True, text=True, timeout=60)
    assert r.returncode == 0
    assert "SENTINEL-MARKER-1868" in r.stdout


_ALLOC_CHILD = (
    "import sys, time\n"
    "blob = bytearray(80 * 1024 * 1024)\n"
    "blob[0] = 1\n"          # 触碰页面,确保真实落匿名页
    "time.sleep(2.5)\n"
)


def _run_ticket(tmp_path: Path, budget_mb: int | None,
                inner: str | None = None,
                extra_env: dict[str, str] | None = None) -> tuple[int, dict]:
    """生产调用形状:根 = 外壳 bash,工作面 = 子进程(#1868 第五/六轮判据:
    非 shell 进程被读到 ≥1 次即算证据,直接把工作进程当根也测得到)。"""
    out = tmp_path / "ticket.json"
    cmd = [sys.executable, str(SCRIPT), "--source", "fixture",
           "--segment", "driver", "--out", str(out)]
    if budget_mb is not None:
        cmd += ["--budget-mb", str(budget_mb)]
    code = inner if inner is not None else _ALLOC_CHILD
    cmd += ["--", "bash", "-c",
            f"{shlex.quote(sys.executable)} -c {shlex.quote(code)}"]
    env = dict(os.environ, **(extra_env or {}))
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=120,
                       env=env)
    assert out.exists(), r.stderr
    return r.returncode, json.loads(out.read_text())


def test_measures_known_allocation_within_tolerance(tmp_path):
    """80 MiB 子进程:K3' 峰落在分配量 + 解释器基线的容差窗内;判据字段
    指向子进程(#1868 第五轮:measured_pid / measured_hwm_kb / proc_samples)。"""
    rc, ticket = _run_ticket(tmp_path, budget_mb=None)
    assert rc == 0
    k3p_mb = ticket["peaks"]["k3p_kb"] / 1024.0
    # 下界:分配的 80 MiB 必须被看见;上界:分配量 + 解释器/采样余量
    # (子进程基线 ~15–25 MiB,tick 间隙波动留宽)。
    assert 80 <= k3p_mb <= 200, f"k3p={k3p_mb:.1f}MB out of tolerance"
    assert ticket["peaks"]["samples"] >= 2
    assert ticket["peaks"]["proc_samples"] >= 1
    assert isinstance(ticket["peaks"]["measured_pid"], int)
    assert ticket["peaks"]["measured_hwm_kb"] >= ticket["peaks"]["k3p_kb"]
    assert ticket["source"] == "fixture"
    assert ticket["segment"] == "driver"
    assert ticket["over"] is False
    assert ticket["budget_mb"] == 500
    assert ticket["elapsed_s"] >= 2.0
    assert ticket["peaks"]["rss_kb"] >= ticket["peaks"]["k3p_kb"]


def test_over_budget_independent_exit_code(tmp_path):
    """预算 20MB < 分配 80MB:rc=4(独立超预算码),小票 over=true。
    判线按 K3'(2026-12-24 裁,#1973):K3' 峰超线,VmHWM 照记不判。"""
    rc, ticket = _run_ticket(tmp_path, budget_mb=20)
    assert rc == mem_ticket.EXIT_OVER_BUDGET == 4
    assert ticket["over"] is True
    assert ticket["budget_mb"] == 20
    assert ticket["rc"] == 4
    assert ticket["peaks"]["k3p_kb"] > 20 * 1024


def test_over_field_reads_k3p_not_vmhwm(tmp_path):
    """小票 over 字段钉住判线口径(#1975 评审 P2:改回 VmHWM 时这条红):
    子进程只读 mmap 扫一个约 300 MiB 的文件——文件页进常驻(VmHWM)与
    RSS,但不进 Anonymous / Private_Dirty,共享脏页也不涨。预期
    VmHWM > 200 线而 K3' < 200 线 → rc=0、over=False(形状 2026-12-25
    开发机实测:k3p 4.1 MB / hwm 309.5 MB;注意子进程自己写这个文件会
    把页算进它的 Shared_Dirty、K3' 同涨,所以文件由测试进程先写好)。"""
    big = tmp_path / "big.bin"
    with open(big, "wb") as f:
        f.truncate(300 * 1024 * 1024)
        for i in range(0, 300 * 1024 * 1024, 1 << 20):
            f.seek(i)
            f.write(b"x")
    code = (
        "import mmap, sys, time\n"
        f"f = open({str(big)!r}, 'rb')\n"
        "m = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)\n"
        "s = 0\n"
        "for i in range(0, len(m), 4096): s += m[i]\n"
        "time.sleep(1.5)\n"
    )
    rc, ticket = _run_ticket(tmp_path, budget_mb=200, inner=code)
    assert rc == 0
    assert ticket["over"] is False
    peaks = ticket["peaks"]
    # 形状自证:VmHWM 真的在预算线之上、K3' 真在线下,不是两边都空
    assert peaks["hwm_kb"] > 200 * 1024
    assert peaks["k3p_kb"] < 200 * 1024
    assert peaks["rss_kb"] > 200 * 1024


def test_budget_zero_disables_gate(tmp_path):
    """预算 0 = 关闸:超线也放行(rc 透传 0)。"""
    out = tmp_path / "ticket.json"
    cmd = [sys.executable, str(SCRIPT), "--source", "fixture",
           "--budget-mb", "0", "--out", str(out),
           "--", "bash", "-c",
           f":; {shlex.quote(sys.executable)} -c {shlex.quote(_ALLOC_CHILD)}"]
    env = dict(os.environ, IP_RADAR_MEM_BUDGET_MB="0")
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=120, env=env)
    assert r.returncode == 0
    assert json.loads(out.read_text())["over"] is False


def test_dense_interval_catches_fast_command(tmp_path):
    """加密采样(#1868 第五轮判据):IP_RADAR_MEM_TICKET_INTERVAL_S=0.05 下,
    0.3s 的快命令的子进程被读到 ≥1 次即量到,正常放行 —— 小源重建的真实
    工作面靠这个量到,不能永远「未量」。"""
    rc, ticket = _run_ticket(
        tmp_path, budget_mb=500,
        inner="import time; time.sleep(0.3)",
        extra_env={"IP_RADAR_MEM_TICKET_INTERVAL_S": "0.05"})
    assert rc == 0, ticket
    assert ticket["peaks"]["proc_samples"] >= 1
    assert ticket["peaks"]["measured_pid"] is not None


def test_interval_env_non_positive_exits_with_message(monkeypatch):
    monkeypatch.setenv("IP_RADAR_MEM_TICKET_INTERVAL_S", "0")
    try:
        mem_ticket.sample_interval_s()
        raise AssertionError("expected SystemExit")
    except SystemExit as e:
        assert "IP_RADAR_MEM_TICKET_INTERVAL_S" in str(e)


def test_shell_only_single_sample_is_unmeasured(tmp_path):
    """#1868 P1-A 钉住(第五轮判据):树内只读到过 shell(纯 bash 内建
    循环,无任何非 shell 子进程、根也不被 exec 换掉)时不算量到 —— 预算
    > 0 判 rc=5,小票 proc_samples=0 / measured_pid=None / shell_only=1,
    未量行写明「只读到 shell」。判据理由见 MIN_EFFECTIVE_SAMPLES 注与
    模块头注「采样口径」。"""
    out = tmp_path / "ticket.json"
    # 按时长空转(bash 内建 SECONDS),不按迭代次数:机器慢时 2000 万次循环
    # 会撑过 60 秒超时(2026-12-23 CI runner 实发 subprocess.TimeoutExpired)。
    busy = "end=$((SECONDS+3)); while [ $SECONDS -lt $end ]; do :; done; exit 0"
    cmd = [sys.executable, str(SCRIPT), "--source", "fixture",
           "--budget-mb", "500", "--out", str(out),
           "--", "bash", "-c", busy]
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
    assert r.returncode == mem_ticket.EXIT_UNMEASURED == 5
    ticket = json.loads(out.read_text())
    peaks = ticket["peaks"]
    assert peaks["proc_samples"] < mem_ticket.MIN_EFFECTIVE_SAMPLES
    assert peaks["measured_pid"] is None
    assert peaks["shell_only"] == 1
    assert ticket["child_rc"] == 0   # 被测命令自身成功,红的是量不到


def test_exec_into_worker_root_counts_as_evidence(tmp_path):
    """#1868 第五轮判据(按身份判,不按位置判):bash 对 -c 最后一条简单
    命令做 exec 优化,`cd X && $PY -c …` 的根直接变成工作进程 —— 根也是
    非 shell 进程,算证据:rc=0 且 measured_pid == root_pid。实测例子见
    模块头注「采样口径」。"""
    out = tmp_path / "ticket.json"
    inner = shlex.quote(sys.executable) + " -c " + shlex.quote(
        "import time; time.sleep(0.8)")
    cmd = [sys.executable, str(SCRIPT), "--source", "fixture",
           "--budget-mb", "500", "--out", str(out),
           "--", "bash", "-c", f"cd /tmp && {inner}"]
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stdout + r.stderr
    peaks = json.loads(out.read_text())["peaks"]
    assert peaks["measured_pid"] is not None
    assert peaks["measured_pid"] == peaks["root_pid"]
    assert peaks["proc_samples"] >= 1


def test_shell_root_with_worker_child_points_at_child(tmp_path):
    """#1868 第五轮判据另一形状:尾部加 `; exit $?` 让 bash 保留为根、
    工作进程是子节点 —— 仍量到(rc=0),判据进程指向子进程而不是根
    (不依赖调用方怎么写命令,按 comm 身份判)。"""
    out = tmp_path / "ticket.json"
    inner = shlex.quote(sys.executable) + " -c " + shlex.quote(
        "import time; time.sleep(0.8)")
    cmd = [sys.executable, str(SCRIPT), "--source", "fixture",
           "--budget-mb", "500", "--out", str(out),
           "--", "bash", "-c", f"cd /tmp && {inner}; exit $?"]
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stdout + r.stderr
    peaks = json.loads(out.read_text())["peaks"]
    assert peaks["measured_pid"] is not None
    assert peaks["measured_pid"] != peaks["root_pid"]
    assert peaks["proc_samples"] >= 1


def test_duration_matrix_child_read_criterion(tmp_path):
    """#1868 第五轮判据矩阵:0.1 / 0.15 / 0.2 / 0.3 / 0.6 / 0.9 / 1.5 / 3 s
    每格要么 rc=0 且记录指向非 shell 进程(measured_pid 非空、
    proc_samples ≥ 1),要么 rc=5 且没有非 shell 进程被读到(measured_pid
    =None);永远不许 rc=4。0.2 s 与 0.3 s 两格必须 rc=0,各跑 3 遍都成立
    (真小源 0.2–0.3s 级重建必须量到,不能靠运气)。"""
    matrix = [0.1, 0.15, 0.2, 0.3, 0.6, 0.9, 1.5, 3.0]
    readings: list[str] = []
    for dur in matrix:
        runs = 3 if dur in (0.2, 0.3) else 1
        for i in range(runs):
            out = tmp_path / f"t-{dur}-{i}.json"
            cmd = [sys.executable, str(SCRIPT), "--source", "fixture",
                   "--budget-mb", "500", "--out", str(out),
                   "--", "bash", "-c", f":; sleep {dur}"]
            r = subprocess.run(cmd, capture_output=True, text=True,
                               timeout=60)
            peaks = json.loads(out.read_text())["peaks"]
            readings.append(f"{dur}s run{i}: rc={r.returncode} "
                            f"pid={peaks['measured_pid']} "
                            f"reads={peaks['proc_samples']} "
                            f"hwm={peaks['measured_hwm_kb']}")
            assert r.returncode != mem_ticket.EXIT_OVER_BUDGET, readings[-1]
            assert r.returncode in (0, mem_ticket.EXIT_UNMEASURED), readings[-1]
            if r.returncode == 0:
                assert peaks["measured_pid"] is not None, readings[-1]
                assert peaks["proc_samples"] >= 1, readings[-1]
            else:
                assert peaks["measured_pid"] is None, readings[-1]
            if dur in (0.2, 0.3):
                assert r.returncode == 0, readings[-1]
    print("\n" + "\n".join(readings))


def test_child_failure_rc_passthrough(tmp_path):
    """被测命令自己的退出码原样透传(不与超预算码混淆)。子进程睡过采样
    窗(被读到 ≥1 次)再退,否则量不到判 5 会盖住 7(#1868 P2-3:门槛内
    自己 rc=1 退出的命令会被报成未量,看 FAIL 行 child_rc 分辨)。"""
    rc, ticket = _run_ticket(
        tmp_path, budget_mb=500,
        inner="import sys, time; time.sleep(1.2); sys.exit(7)")
    assert rc == 7
    assert ticket["rc"] == 7
    assert ticket["child_rc"] == 7
