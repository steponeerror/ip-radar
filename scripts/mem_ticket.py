#!/usr/bin/env python3
"""mem_ticket.py — 每源物化内存量具(#1864,设计稿 docs/reports/2026-12-20-batch-1200/design-mem-budget-500.md §1.4)。

包一层任意命令,采样它的整棵进程树(子进程算在内),量三个峰加耗时与
退出前 VmHWM,写一份「小票」JSON:

  python3 scripts/mem_ticket.py --source <名> --budget-mb 500 \
      --out <小票路径> -- <命令...>

判线数(rulings.md 2026-12-24 条目 Q3,所有者 2026-12-24 裁,#1973) =
**K3'(匿名页 + 脏页取大,不可回收内存)**;VmHWM(内核常驻峰值,
文件映射页算在内)与 RSS 照量照记、只进台账不判(文件映射页会把线内的
不可回收内存抬成误红,1975 MB 硬线口径不动)。

采样口径(#1868 第五轮改判据,所有者 2026-12-23 裁):**量到的条件 =
树内被读到的进程里至少有一个不是 shell(comm 不在 {bash, sh, dash,
zsh, ash}),且读到的 K3' 不超预算。按进程身份判,不按树的位置判**:
bash 对 -c 脚本最后一条简单命令做 exec 优化(实测:`bash -c "cd X &&
$PY -c …"`、`bash -c ":; sleep 1"`、甚至单条简单命令三种形状,根进程
comm 都变成工作进程本身),所以「根 = 外壳」不成立、根不能一律排除;
而 shell 进程的 VmHWM 永远不是重建的读数,所以 shell 一律不算——两句
合起来同时盖住「根被 exec 成工作进程」与「根是真 bash、工作进程在
子节点」两种形状,不依赖调用方怎么写命令。一次非 shell 进程都没读到
→ 判未量 rc=5;K3' 超预算 → rc=4(与轮数无关)。VmHWM 只记录不判
(文件映射页算在内,#1866 E-1 演练 rc=4 十源全是 VmHWM 口径误红,
已豁免,rulings 2026-12-24 条目 Q5);K3' 是瞬时读数按采样取最大,
两轮之间隙里的短峰看不到,抓短峰严格弱于 VmHWM 口径(内核峰值读一次
就拿到截至当时的峰),一次 K3' 读数只是弱证据、不是「不越线」的充分
证据(裁决 rulings 2026-12-24 条目 Q3);进程活多久不进判据(前四轮
「凑采样轮数」判据每轮都冒出更短的源,整前提作废)。周期仍是缺省
自适应:起跑头 2 秒 0.1s 密采、之后 0.5s 一轮(IP_RADAR_MEM_TICKET_
INTERVAL_S 可覆盖为固定周期)——密采只为让短命子进程被读到至少一次,
不再承担「凑轮数」的判据职责。
  - 每进程读 /proc/<pid>/status(RssAnon / VmRSS / VmHWM)与
    /proc/<pid>/smaps_rollup(Anonymous / Private_Dirty / Shared_Dirty);
  - 单进程 K3' = max(Anonymous, Private_Dirty) + Shared_Dirty
    (匿名页与私有脏页是同一批页的两种属性,取大者不重复算;
    Anonymous 不含进程间共享映射,补上共享脏页);
  - 峰值与证据都只取**非 shell 进程**(comm 不在 {bash, sh, dash,
    zsh, ash} 的才算,见上「采样口径」;不跨进程求和:求和会把 fork 后
    写时复制的共享匿名页算两遍,#1868 P2-1);三个峰(RSS / K3')随时间
    取最大,证据 pid 取 VmHWM 最大的非 shell 进程。

已知局限(P2-3 记一笔):子命令在门槛内以 rc=1 自己退出时,它可能还没
被采样到就没了,量具报「未量」rc=5 盖住它自己的失败码——看 FAIL 行的
child_rc 分辨,别把命令失败读成内存超预算。

采样局限(#1868 第六轮 P2-4 记两笔,③ 2026-12-25 #1975 评审 P2 记):
① 时长矩阵的 0.1 s 与 0.15 s
两格测试允许 rc=5(进程可能还没被读到就退出;实现者的 rc=0 是实测,
不是测试钉住的);② 进程退出后 /proc 读不到,长源重建段按 0.5 s 采,
退出前最后一轮采样之后的峰值增长(含 VmHWM)会漏;③ K3' 是瞬时读数
按采样取最大,两轮之间隙里的短峰看不到——采样抓短峰弱于 VmHWM 内核
峰值口径,这是判线换 K3'(rulings 2026-12-24 条目 Q3)的已知代价。

退出码:被测命令原样透传;新增两个独立码(与哨兵红的 rc=1 分开,rulings Q8):
  **4 = 超预算**(证据进程 K3' > 预算;2026-12-24 起判线按 K3' 匿名
  内存,VmHWM 只记录不判,rulings.md 2026-12-24 条目 Q3/#1973,与轮数
  无关);**5 = 量不到**(预算 > 0 时
  树内一次都没读到非 shell 进程,或读到进程却读不到 smaps_rollup → K3'
  证据不全;无证据即无话,判红中止,#1868 P1-2 / P1-A。预算 0 = 关闸,
  量不到不判红,普查量读数用,小票仍如实记 proc_samples 供台账判「未量」)。
  预算解析顺序:
IP_RADAR_MEM_BUDGET_MB 环境变量 > 限额表 LIMITS(存量越线源,治理纪律
见下)> --budget-mb(源类属性 mem_budget_mb 透传)> 500(缺省)。预算
0 = 关闸(全池普查对越线存量源量读数用,不判红)。

限额表 LIMITS:存量越线源的显式上限,口径 = 实测峰值上浮 5% 向上
取整(2026-12-23 所有者裁,rulings.md 第三轮 Q1,#1864)。判线数
2026-12-24 起改按 K3'(匿名内存,rulings.md 2026-12-24 条目 Q3,
#1973):dbip_city 行已按 K3' 全路径读数重算,其余行仍是 VmHWM 口径
的旧线,K3' 判线下偏松(判线不再读 VmHWM,旧线只对新读数偏松、不会
误拒),待各源全路径 K3' 读数后重算(只许变小,纪律不变)。不 +1 MB
的理由:同日 urlhaus 三次 500 / 521 / 522、数据每天在长,+1 MB 会误拒;
5% 余量口径沿 rulings 第三轮 Q1。

小票 JSON 字段:source / segment / budget_mb / code_version(git 短 sha)/
ts / rc / elapsed_s / peaks{anon_kb, dirty_kb(参考,= Private_Dirty +
Shared_Dirty;内核把匿名页计入 Private_Dirty,不是纯文件页分量), k3p_kb,
rss_kb, hwm_kb, samples, proc_samples(判据进程被读到的次数,判据见
MIN_EFFECTIVE_SAMPLES), measured_pid(判据用的非 shell 进程 pid),
measured_hwm_kb(该 pid 的 VmHWM), root_pid(被测命令进程),
shell_only(树内只读到过 shell 时为 1), degraded} / over。
"""
from __future__ import annotations

import argparse
import datetime as _dt
import json
import os
import re
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path

SAMPLE_INTERVAL_S = 0.5
DENSE_INTERVAL_S = 0.1
DENSE_WINDOW_S = 2.0
# 采样周期可用环境变量覆盖为固定周期(#1868 P1-A/P2-1:普查重测小源曾用
# IP_RADAR_MEM_TICKET_INTERVAL_S=0.05)。缺省不设 = 自适应(头
# DENSE_WINDOW_S 秒 DENSE_INTERVAL_S 密采,之后 SAMPLE_INTERVAL_S;见
# 模块头注「采样口径」)。非正数/非浮点报人话。
INTERVAL_ENV = "IP_RADAR_MEM_TICKET_INTERVAL_S"


def sample_interval_s() -> float | None:
    """固定采样周期;env 未设返回 None(= 调用方走自适应周期)。"""
    raw = os.environ.get(INTERVAL_ENV, "").strip()
    if not raw:
        return None
    try:
        v = float(raw)
    except ValueError:
        raise SystemExit(INTERVAL_ENV + " 不是浮点数: " + raw)
    if not (0 < v <= 60):
        raise SystemExit(INTERVAL_ENV + " 必须在 (0, 60] 秒内: " + raw)
    return v


EXIT_OVER_BUDGET = 4
EXIT_UNMEASURED = 5   # 量不到(树内没读到非 shell 工作进程,或 smaps_rollup 读不到):fail-closed
DEFAULT_BUDGET_MB = 500
# 「量到」的判据下限(#1868 第五轮改判据):树内被读到的进程里至少有
# 一个不是 shell(comm ∈ {bash, sh, dash, zsh, ash} 的不算),被读到
# ≥1 次即量到。按身份判不按位置判的理由与实测例子见模块头注
# 「采样口径」;shell 进程的 VmHWM 永远不是重建读数(全池普查首轮 17
# 个小源的假读数 = 预算预读进程,#1868 P1-A)。一次非 shell 都没读到
# → rc=5;预算 0(普查)不判红,台账按 proc_samples < 1 记「未量」。
MIN_EFFECTIVE_SAMPLES = 1
# shell 身份表(#1868 第五轮判据):comm 在此集合内的进程一律不算证据
# 与峰值。可执行的名字就这五个,不够用再按实测补。
_SHELL_COMMS = frozenset({"bash", "sh", "dash", "zsh", "ash"})

# 限额表 LIMITS:存量越线源的显式上限。口径(2026-12-23 所有者裁,
# rulings.md 第三轮 Q1,#1864):**每行 = 实测峰值上浮 5% 向上取整**。
# 判线数 2026-12-24 起改按 K3'(匿名内存;rulings.md 2026-12-24 条目
# Q3,#1973):dbip_city 行已按 K3' 全路径读数重算,其余行仍是 VmHWM
# 口径的旧线,K3' 判线下偏松(判线不再读 VmHWM,旧线只对新读数偏松、
# 不会误拒),待各源全路径 K3' 读数后重算(只许变小,纪律不变)。
# 不按 +1 MB 给余量:同日 urlhaus 三次实测 500 / 521 / 522(同日波动
# 22 MB,约 4.4%),+1 MB 会误拒;5% 余量口径沿 rulings 第三轮 Q1。
# 纪律:平时只许变小;加行或调高必须带所有者裁决出处(如 rulings 第三轮
# Q1)——test_mem_ticket.py 钉行数和精确值,任何变动都会红、走评审;
# 新源缺省不进表;越线由所有者裁一条限额进表(SOURCE-ADMISSION §1.7「合并前量内存」)。
# 各源列在表里即各有自己的线,超各自线才拒(rc=4),不再是统一 500。
LIMITS: dict[str, int] = {
    # dbip_city:K3' 全路径实测 591.8 MB × 1.05 上取整(#1866 E-1 演练
    # 全路径小票 2026-12-24,新代码 36141684;rulings.md 2026-12-24 条目
    # Q3;旧 VmHWM 线 1554 作废,VmHWM 实测 1515.8 照记不判)
    "dbip_city": 622,
    # phishdestroy:VmHWM 峰 1280 MB(两遍写键库后重测,原 1684)
    "phishdestroy": 1344,
    # phishing_database:VmHWM 峰 1242 MB(两遍写键库后重测,原 1764)
    "phishing_database": 1305,
    # smet_nrd:VmHWM 峰 1232 MB(#1868 第七轮)
    "smet_nrd": 1294,
    # iptoasn 行随 #1845 撤源出列(原 1022 = 峰 973 上浮 5%)
    # geolite_city:VmHWM 峰 801 MB(量具修好之前量的,还没重测)
    "geolite_city": 842,
    # urlhaus:VmHWM 峰 584 MB(#1888 整合头 2026-12-23 读数,598,344 kB
    # 归一前 ticket hwm;格式 2 + 上游行数 +26.5% 所致,同镜像 master
    # #1883 版 694 MB——继承非回归)。所有者 2026-12-22 规矩:存量超线
    # 不撤不挡线上、表里记行、改建库方式后往低调;584 × 1.05 取整 = 614。
    # 后续可试调桶数压峰值(后续票)。原 522(三次 521/500/522)作废。
    "urlhaus": 614,
    # rir_org 行随 #1981 出列(载荷拷等长 bytes 后全路径 K3′ 峰回到通用
    # 500 线以内;删行时读数见 PR perf/1981-rir-org-bytes 提交说明)
    # sapics_origin_asn:VmHWM 峰 833 MB(tickets-1803/driver.json,实测
    # 833,176 KB;上浮 5% 取整 = 875。所有者 2026-12-23 裁,
    # rulings-add-sources-20261223.md Q17;与 geolite_city / dbip_city
    # 同类地理源,#1865 第二阶段 IP 两步合入后重量,降了就往低调)
    "sapics_origin_asn": 875,
}


def resolve_budget_mb(source: str, arg_budget: int | None) -> int:
    """预算解析顺序:env > LIMITS > --budget-mb(源属性透传)> 500。

    LIMITS 优先于源属性:清单是所有者治理面(只许变小,test_mem_ticket.py
    钉),清单内源改预算 = 改清单走评审,不靠源类属性绕过。0 = 关闸。"""
    env = os.environ.get("IP_RADAR_MEM_BUDGET_MB", "").strip()
    if env:
        try:
            return int(env)
        except ValueError:
            # fail-closed 且说人话(#1868 P2-10):不 traceback,物化脚本能
            # 把这行原样带到 FAIL 输出。
            raise SystemExit("IP_RADAR_MEM_BUDGET_MB 不是整数: " + env)
    if source in LIMITS:
        return LIMITS[source]
    if arg_budget is not None:
        # 清单外钳到缺省线(#1868 P2-9):源类属性写 mem_budget_mb = 800
        # 想绕 500 不行——抬高只走两条路:进 LIMITS(评审)或 env 整体覆盖
        # (所有者勘误阀)。钳制只对 --budget-mb 那一档生效。
        return min(arg_budget, DEFAULT_BUDGET_MB)
    return DEFAULT_BUDGET_MB


_STATUS_KEYS = ("RssAnon", "VmRSS", "VmHWM")
_ROLLUP_KEYS = ("Anonymous", "Private_Dirty", "Shared_Dirty")


def _read_kv(path: str, keys: tuple[str, ...]) -> dict[str, int] | None:
    """读 /proc 键值;打不开(OSError)返回 None——调用方据此记 degraded
    (#1868 P1-2):量不到不能当合格,零证据 ≠ 清白。"""
    vals: dict[str, int] = {}
    try:
        with open(path) as f:
            for ln in f:
                k = ln.split(":", 1)[0]
                if k in keys:
                    try:
                        vals[k] = int(ln.split()[1])
                    except (IndexError, ValueError):
                        pass
    except OSError:
        return None
    return vals


def _proc_tree(root_pid: int) -> set[int]:
    """root 的后代进程集合(含 root)。/proc 扫一遍父指针,能读到的算数。"""
    ppid: dict[int, int] = {}
    for e in os.listdir("/proc"):
        if not e.isdigit():
            continue
        try:
            with open(f"/proc/{e}/stat", "rb") as f:
                blob = f.read()
            rp = blob.rfind(b")")
            ppid[int(e)] = int(blob[rp + 2:].split()[1])
        except (OSError, IndexError, ValueError):
            continue
    tree: set[int] = set()
    stack = [root_pid]
    while stack:
        q = stack.pop()
        if q in tree:
            continue
        tree.add(q)
        stack += [c for c, p in ppid.items() if p == q]
    return tree


def _comm_of(pid: int) -> str | None:
    """读 /proc/<pid>/comm;打不开(进程已退)返回 None。"""
    try:
        with open(f"/proc/{pid}/comm") as f:
            return f.read().strip()
    except OSError:
        return None


def _sampler(root_pid: int, stop: threading.Event, peaks: dict[str, int],
             interval_s: float | None) -> None:
    """周期采样;峰值随时间取峰(脏页参考分量单独记,台账读数;判线数 =
    K3'(匿名内存)见头注,VmHWM 照记不判)。

    interval_s None = 缺省自适应(头 DENSE_WINDOW_S 秒 DENSE_INTERVAL_S
    密采、之后 SAMPLE_INTERVAL_S,见模块头注);数值 = 固定周期
    (IP_RADAR_MEM_TICKET_INTERVAL_S 覆盖档)。"""
    t0 = time.monotonic()

    def _wait_s() -> float:
        if interval_s is not None:
            return interval_s
        return (DENSE_INTERVAL_S
                if time.monotonic() - t0 < DENSE_WINDOW_S
                else SAMPLE_INTERVAL_S)

    # 证据记账(#1868 第五轮判据):按进程身份判,不按树的位置判——
    # comm 是 shell 的一律不算证据与峰值;非 shell 进程记「被读到次数」
    # 与「VmHWM 峰」。判据进程 = VmHWM 最大的非 shell 进程(并列取读到
    # 次数多者),收尾写进 peaks。树内只读到过 shell 时 shell_only=1,
    # 未量行据此写明是「只读到 shell」还是「没读到任何进程」。
    child_reads: dict[int, int] = {}
    child_hwm: dict[int, int] = {}
    saw_any = False
    while not stop.is_set():
        try:
            seen_nonshell = False
            for q in _proc_tree(root_pid):
                comm = _comm_of(q)
                if comm is not None and comm in _SHELL_COMMS:
                    saw_any = True
                    continue   # shell 进程:不算证据与峰值(见函数头注)
                st = _read_kv(f"/proc/{q}/status", _STATUS_KEYS)
                roll = _read_kv(f"/proc/{q}/smaps_rollup", _ROLLUP_KEYS)
                if not st and not roll:
                    continue
                saw_any = True
                seen_nonshell = True
                if roll is not None:
                    # 成功读到过一次就算全有证据;进程退出瞬间的不动读
                    # (文件消失 → OSError)不算 degraded,否则每轮收尾
                    # 都会误报(#1868 实测)。
                    peaks["rollup_seen"] = 1
                child_reads[q] = child_reads.get(q, 0) + 1
                priv_dirty = roll.get("Private_Dirty", 0)
                shared_dirty = roll.get("Shared_Dirty", 0)
                anon_page = roll.get("Anonymous", (st or {}).get("RssAnon", 0))
                # 单进程 K3' = max(匿名页, 私有脏页) + 共享脏页:匿名页与
                # 私有脏页是同一批页的两种属性,取大者不重复算。
                _this_k3p = max(anon_page, priv_dirty) + shared_dirty
                if _this_k3p > peaks["k3p_kb"]:
                    peaks["k3p_kb"] = _this_k3p
                    peaks["k3p_pid"] = q   # 判定数出处(#1975 评审 P3,原语 1)
                peaks["anon_kb"] = max(peaks["anon_kb"], anon_page)
                # 脏页参考分量 = Private_Dirty + Shared_Dirty;内核把匿名页
                # 计入 Private_Dirty,这不是纯文件页分量(真文件页 ≈
                # dirty_kb − anon_kb,#1868 P1-4 列名订正)。
                peaks["dirty_kb"] = max(
                    peaks["dirty_kb"], priv_dirty + shared_dirty)
                peaks["rss_kb"] = max(peaks["rss_kb"], (st or {}).get("VmRSS", 0))
                peaks["hwm_kb"] = max(peaks["hwm_kb"], (st or {}).get("VmHWM", 0))
                child_hwm[q] = max(child_hwm.get(q, 0),
                                   (st or {}).get("VmHWM", 0))
            peaks["samples"] += 1 if seen_nonshell else 0
        except Exception:
            pass
        stop.wait(_wait_s())
    # 判据进程(#1868 第五轮):VmHWM 最大的非 shell 进程;小票写清用的
    # 是哪个 pid、被读到几次、VmHWM 多少(峰值同判据口径,只取非 shell
    # 进程)。
    if child_hwm:
        pid = max(child_hwm,
                  key=lambda p: (child_hwm[p], child_reads.get(p, 0)))
        peaks["measured_pid"] = pid
        peaks["measured_hwm_kb"] = child_hwm[pid]
        peaks["proc_samples"] = child_reads.get(pid, 0)
    elif saw_any:
        peaks["shell_only"] = 1


def git_code_version(repo: Path) -> str:
    try:
        r = subprocess.run(
            ["git", "rev-parse", "--short", "HEAD"], cwd=repo,
            capture_output=True, text=True, timeout=10)
        if r.returncode == 0:
            return r.stdout.strip()
    except (OSError, subprocess.TimeoutExpired):
        pass
    return "unknown"


def _over_budget(peaks: dict, budget_mb: int) -> bool:
    """判线式唯一出处(2026-12-24 起按 K3' 匿名内存判,rulings.md
    2026-12-24 条目 Q3/#1973):预算 > 0 且证据 K3'(树内非 shell 进程
    峰值)> 预算 = 超预算;预算 0 = 关闸不判。VmHWM 只记录不判——
    文件映射页算在内,会把线内的不可回收内存抬成误红(#1866 E-1 演练
    rc=4 十源即此形状)。_gate_rc 与小票 over 字段共用,防两处漂移
    (#1975 评审 P3)。"""
    return bool(budget_mb) and peaks.get("k3p_kb", 0) > budget_mb * 1024


def _gate_rc(rc: int, peaks: dict, budget_mb: int) -> int:
    """判线(fail-closed,#1868 P1-2;判据 #1868 第五轮所有者裁,判线数
    2026-12-24 改按 K3' 匿名内存,rulings.md 2026-12-24 条目 Q3/#1973):
    预算 > 0 时——树内一次都没读到非 shell 进程(comm 属 shell 的不算)
    → 独立码 5;证据进程 K3' 超预算 → 独立码 4(**与轮数无关**;
    VmHWM 只记录不判——文件映射页算在内,会把线内的不可回收内存抬成
    误红,#1866 E-1 演练 rc=4 十源即此形状);读到进程却读不到
    smaps_rollup(degraded,K3' 证据不全)→ 独立码 5;否则 rc 原样透传。
    预算 0(关闸/普查)不判,量具读不到也放行。"""
    if not budget_mb:
        return rc
    if _over_budget(peaks, budget_mb):
        return EXIT_OVER_BUDGET
    if (peaks.get("proc_samples", 0) < MIN_EFFECTIVE_SAMPLES
            or peaks.get("degraded")):
        return EXIT_UNMEASURED
    return rc


def run_and_measure(cmd: list[str], *, source: str, segment: str,
                    budget_mb: int, out_path: Path, cwd: Path | None = None,
                    env_extra: dict[str, str] | None = None,
                    timeout_s: int = 0,
                    stdout_file: Path | None = None,
                    interval_s: float | None = None) -> tuple[int, dict]:
    """跑 cmd 并采样;写小票 JSON;返回 (rc, peaks)。

    stdout_file 给出时被测命令的 stdout+stderr 落该文件(物化脚本的驱动
    段要解析 filename=/has_keys= 等键值行);缺省继承调用方 stdout(哨兵
    段的 20/20 报告与失败原因要实时进物化日志,#1868 P1-1)。

    预算 > 0 且证据工作进程(树内被读到的非 shell 进程)K3' 超预算
    时,rc 改写为 4(独立超预算码,与轮数无关,#1868 第五轮判据;判线数
    2026-12-24 改按 K3' 匿名内存,VmHWM 只记录不判,#1973),被测
    进程已自然结束、产物留在原地待人裁(物化脚本据此拒绝生效);预算 > 0
    且树内一次都没读到非 shell 工作进程(或 smaps_rollup 读不到)时,rc 改写为 5(独立「未量到」码,#1868 P1-2 /
    P1-A:无证据即无话,量具自身失败 = 中止)。"""
    env = dict(os.environ, **(env_extra or {}))
    # interval_s 显式给定优先;否则 env 覆盖档,再否则 None = 自适应缺省。
    interval = interval_s if interval_s is not None else sample_interval_s()
    peaks = {"anon_kb": 0, "dirty_kb": 0, "k3p_kb": 0, "rss_kb": 0,
             "hwm_kb": 0, "samples": 0, "proc_samples": 0,
             "rollup_seen": 0, "degraded": 0, "shell_only": 0,
             "measured_pid": None, "measured_hwm_kb": 0,
             "k3p_pid": None}
    t0 = time.time()
    out_fh = open(stdout_file, "wb") if stdout_file is not None else None
    proc = subprocess.Popen(cmd, cwd=cwd, env=env,
                            stdout=out_fh,
                            stderr=subprocess.STDOUT if out_fh is not None else None,
                            start_new_session=True)
    stop = threading.Event()
    th = threading.Thread(target=_sampler,
                          args=(proc.pid, stop, peaks, interval),
                          daemon=True)
    th.start()
    peaks["root_pid"] = proc.pid   # 被测命令进程(判据见 MIN_EFFECTIVE_SAMPLES)
    rc: int
    try:
        rc = proc.wait(timeout=timeout_s or None)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except OSError:
            pass
        proc.wait()
        rc = 124
    except KeyboardInterrupt:
        # 子进程在新会话里收不到终端 SIGINT(#1868 P2-5):Ctrl-C 落在本进程,
        # 必须显式 killpg,否则重建成为孤儿继续跑。收尾照常写小票(rc=130),
        # 再把 KeyboardInterrupt 交回调用方。
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except OSError:
            pass
        proc.wait()
        stop.set()
        th.join(timeout=3)
        if out_fh is not None:
            out_fh.close()
        elapsed = round(time.time() - t0, 1)
        if out_path is not None:
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(json.dumps({
                "child_rc": None, "source": source, "segment": segment,
                "budget_mb": budget_mb,
                "code_version": git_code_version(cwd or Path.cwd()),
                "ts": _dt.datetime.now().strftime("%Y-%m-%dT%H:%M:%S"),
                "rc": 130, "elapsed_s": elapsed, "peaks": peaks,
                "over": False, "interrupted": True,
            }, ensure_ascii=False) + "\n")
        raise
    stop.set()
    th.join(timeout=3)
    if out_fh is not None:
        out_fh.close()
    elapsed = round(time.time() - t0, 1)
    peaks["elapsed_s"] = elapsed   # 摘要行用真实墙钟(自适应周期下 samples×周期不再成立)
    # degraded(#1868 P1-2):读到过子进程但整轮一次子进程 smaps_rollup
    # 都没读到过 → K3' 证据不全(只剩 RssAnon 兜底),预算 > 0 时判 rc=5。
    # 瞬间读失败不算(见 _sampler 内注)。判据字段语义见
    # MIN_EFFECTIVE_SAMPLES(#1868 第五轮:非 shell 进程被读到 ≥1 次即量到)。
    if peaks["proc_samples"] and not peaks["rollup_seen"]:
        peaks["degraded"] = 1
    over = _over_budget(peaks, budget_mb)
    child_rc = rc
    # _gate_rc:先判超预算(rc=4),再判量不到(rc=5);被测命令自己的退出码
    # 留档 child_rc(#1868 P2-3 物化脚本 FAIL 行要带上它)。
    rc = _gate_rc(rc, peaks, budget_mb)
    ticket = {
        "child_rc": child_rc,
        "source": source,
        "segment": segment,
        "budget_mb": budget_mb,
        "code_version": git_code_version(cwd or Path.cwd()),
        "ts": _dt.datetime.now().strftime("%Y-%m-%dT%H:%M:%S"),
        "rc": rc,
        "elapsed_s": elapsed,
        "peaks": peaks,
        "over": over,
    }
    if out_path is not None:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(ticket, ensure_ascii=False) + "\n")
    return rc, peaks


def render_limits() -> str:
    """LIMITS 表的生成文本(#2181,#2150 堆二):doc/SOURCE-ADMISSION.md
    「限额表现表」围栏块的逐字内容由这里出(--print-limits);LIMITS 仍是
    单主人,文档块是它的投影,漂了重生成、不手抄。dict 插入序即行序。"""
    return "LIMITS = {\n" + "".join(
        f'    "{name}": {val},\n' for name, val in LIMITS.items()) + "}\n"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="包一层命令采样进程树内存峰值,写小票 JSON(#1864)")
    ap.add_argument("--print-limits", action="store_true",
                    help="打印 LIMITS 表(doc/SOURCE-ADMISSION.md 现表块的"
                         "生成口,#2181)后退出,不量任何命令")
    ap.add_argument("--source", help="源名(进小票)")
    ap.add_argument("--segment", default="driver",
                    help="段名(driver / sentinel,进小票)")
    ap.add_argument("--budget-mb", type=int, default=None,
                    help="预算 MB;缺省按 env > LIMITS > 500 解析;0 = 关闸")
    ap.add_argument("--out", help="小票 JSON 路径")
    ap.add_argument("--timeout", type=int, default=0, help="秒;0 = 不限")
    ap.add_argument("--stdout-file", default="",
                    help="被测命令 stdout+stderr 落此文件(物化驱动段解析用)")
    ap.add_argument("cmd", nargs=argparse.REMAINDER,
                    help="-- <命令...>")
    args = ap.parse_args(argv)
    if args.print_limits:
        sys.stdout.write(render_limits())
        return 0
    if not args.source or not args.out:
        ap.error("--source 与 --out 必填(或用 --print-limits 只打印限额表)")
    if args.cmd and args.cmd[0] == "--":
        args.cmd = args.cmd[1:]
    if not args.cmd:
        ap.error("需要 -- <命令...>")
    budget = resolve_budget_mb(args.source, args.budget_mb)
    interval = sample_interval_s()
    rc, peaks = run_and_measure(
        args.cmd, source=args.source, segment=args.segment,
        budget_mb=budget, out_path=Path(args.out), timeout_s=args.timeout,
        stdout_file=Path(args.stdout_file) if args.stdout_file else None,
        interval_s=interval)
    mb = peaks["k3p_kb"] / 1024.0
    verdict = ""
    if rc == EXIT_OVER_BUDGET:
        verdict = " OVER-BUDGET"
    elif rc == EXIT_UNMEASURED:
        if peaks.get("shell_only"):
            why = ("树内只读到过 shell 进程(comm 属 shell 的不算证据;"
                   "工作进程可能还没起或已退)" if peaks.get("root_pid") is not None
                   else "树内只读到过 shell 进程")
        else:
            why = "树内没读到过任何非 shell 进程"
        verdict = (f" UNMEASURED({why},或 smaps_rollup 读不到;"
                   "无证据即无话,fail-closed #1868 P1-2/P1-A)")
    print(f"[mem_ticket] {args.source}/{args.segment} k3p={mb:.0f}MB "
          f"hwm={peaks['measured_hwm_kb'] / 1024:.0f}MB "
          f"pid={peaks['measured_pid']} reads={peaks['proc_samples']} "
          f"rss={peaks['rss_kb'] / 1024:.0f}MB budget={budget}MB "
          f"rc={rc} elapsed={peaks.get('elapsed_s', 0):.1f}s"
          + verdict, flush=True)
    return rc


if __name__ == "__main__":
    sys.exit(main())
