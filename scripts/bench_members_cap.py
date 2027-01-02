#!/usr/bin/env python3
"""千源成员面内存帽量测(#2221 T43,父票 #2195「提速 100 倍」;只量不改)。

在 cgroup 内存帽下量段表 members() 读侧:五臂(空载 idle / 保温 warm /
扫描 scan / 重建 rebuild / 三件同跑 all,沿用 bench_query_yield 的活动类)
× 两格式(3 / 2,同一夹具目录的两份 meta)× 两档帽(1.5 GB 主档 /
8 GB 对照)。每臂一个新 systemd-run --user --scope(页缓存也计入帽,
MemorySwapMax=0 对页缓存最不利);开跑前由帽外驱动进程 sync -f +
posix_fadvise 清页并 mincore 核对成员面常驻页为 0,常驻比不是 0 就不起
这一臂(不清就是裸跑:cgroup 删掉以后页留在页缓存里,2027-01-02 探针
实测,任务书 §3.2)。探针直开 SegTable 调 members()(不经过
Registry.collect:夹具只有段表没有源库),逐轮记 µs 分位、缺页
(ru_majflt 差)、页数(axis / member / row 计数差)、三格计数与 cgroup
读数;重建 / 三件同跑臂到窗口(缺省 180 秒)截断活动,记「窗口」不算
失败(T33 的截断 = 退码 1,两件事)。量测行为与判据出处:任务书
docs/reports/2026-12-29-scale-1000/tasks/task-T43.md §3,判据线 =
rulings-2027-01-02-0455.md(Q1(a):常驻比 ≥ 95%、每查缺页 ≤ 0.05、
p95 ≤ 0.5 ms;(b) p95 ≤ 150 µs 备查)。

现成实现(任务书 §1,2027-01-02 查过):帽 = systemd-run(本机 systemd
255,cgroup v2,探针实测 memory.max / peak / events 可读);清页与常驻
读数 = bench_query_speed 的 _drop_page_cache / _resident_stats /
_mincore_resident_map(补 sync -f:脏页不先落盘 fadvise 丢不掉);活动
类、轮循环、守卫、ptr 读数 = bench_query_yield;纪元指纹与 git 头 =
bench_equiv。benchexec / py-spy 不用(为一顶帽子拖整套框架 / 采样剖析
cProfile 够用),psutil 不用(/proc 自给)。

用法(在工作树 backend/ 下跑,PY = backend/.venv/bin/python):
  # 驱动(帽外):采样 + 预核 → 逐臂「清页 → 核对 → systemd-run 起 run」
  $PY ../scripts/bench_members_cap.py run-all \
      --fixture /home/huxiao/dev/pi-ip-lookup-tool/dev/2221-T40/measure-prefix \
      --data /tmp/2221-T29/data --out /home/huxiao/dev/pi-ip-lookup-tool/dev/2221-T43
  # 汇总(任意处):结果目录 → summary.md + verdict.json
  $PY ../scripts/bench_members_cap.py summarize --out <同上>
退出码:run = 0 正常 / 2 不在帽下(或 empty_members 哨兵响);run-all =
0 全部臂落盘且无跳臂 / 1 有臂被跳(清页核对不过)、中途停(哨兵两响 /
超硬线)或臂 JSON 没写出(看 arms 里 json_written: False)/ 2 预检不过
(preflight、夹具、采样);summarize = 0。
量具不替读数找理由,读数报告由 summarize 之后的分析写。
"""
from __future__ import annotations

import argparse
import array
import hashlib
import ipaddress
import json
import os
import random
import resource
import statistics
import subprocess
import sys
import time
from pathlib import Path

_SCRIPTS = Path(__file__).resolve().parent
sys.path.insert(0, str(_SCRIPTS))
_REPO = _SCRIPTS.parent  # 仓根:子进程脚本路径按量具自己的位置解析(同 bench_query_yield 的判例)
sys.path.insert(0, str(_REPO / "backend"))

import bench_query_speed as bqs  # noqa: E402  (复用清页 / 常驻读数 / MemAvailable)
import bench_query_yield as qy  # noqa: E402  (复用活动类 / _probe_rounds / ptr 读数)
import bench_equiv as be  # noqa: E402  (复用 _git_head / _epochs_fingerprint)

SCHEMA = "bench-members-cap-v1"

ARM_ORDER = qy.ARM_ORDER  # ("idle", "warm", "scan", "rebuild", "all")
WINDOW_ARMS = ("rebuild", "all")  # 到窗口截断活动不算失败(裁决 Q4(a))

CAP_MAIN = 1500  # 主档 MB(比生产 available 1037 MB 还宽,任务书 §2 Q3)
CAP_C8 = 8192  # 对照档 MB:整表装得下,复现无帽读数
N_FMT3 = 100_000
N_FMT2 = 2_000  # 取格式 3 那份样本的前 N 个(裁决 Q5(a))
REBUILD_WINDOW_S = 180.0  # 重建 / 三件同跑臂的窗口(裁决 Q4(a))
IDLE_ROUNDS = 6  # 冷 + 5 热轮(空载臂判据数到 idle_rounds 即停)
BUDGET_S = 1620.0  # 预算线:任一臂开跑前累计已超 → 按固定顺序缩
HARD_S = 1800.0  # 硬线:超 → 跳过余下的臂
SEED = 2221
# 超预算线的收缩目标(任务书 §3.6「一步」口径;目标值幂等,评审 r1 P2-1:
# 每过一臂重调一次不许连着减半)
SHRINK_WINDOW_S = 120.0  # 窗口臂的目标窗口
SHRINK_N_FMT3 = 50_000   # 格式 3 样本的目标(100,000 → 50,000,只一步)
SHRINK_N_FMT2 = 1_000    # 格式 2 样本的目标(下限 1,000)
FMT2_IDLE_WALL_S = 90.0  # 格式 2 空载臂 wall_s 阈值:超过才自动减半余下
# 格式 2 臂(任务书 §3.6「若它的 wall_s > 90 秒」;评审 r2 F2:≤ 90 不缩)

SAMPLE_FILE = "sample.u32"

# 成员面 + 段轴:常驻比核对与清页的文件清单(按格式;meta 不算,常驻它
# 只影响加载不影响查询热路径)
MEMBER_FACE_FILES = {
    3: ("strec.bin", "rows.bin", "rows.off", "blk.off"),
    2: ("members.u16", "tseg.u32", "toff.u32", "sbloom.bin"),
}
AXIS_FILES = ("sparse.idx", "starts.u32")
META_FILES = {3: "meta.json", 2: "meta.format2.json"}


def _fixture_files(table_dir, fmt: int) -> list[Path]:
    """某格式臂要清页并核对常驻比的文件(成员面 + 段轴)。"""
    d = Path(table_dir)
    return [d / n for n in MEMBER_FACE_FILES[fmt] + AXIS_FILES]


def _load_meta(table_dir, fmt: int) -> dict:
    return json.loads((Path(table_dir) / META_FILES[fmt]).read_text())


def _open_table(table_dir, fmt: int):
    """直开段表的唯一入口(测试打这条缝换假表)。"""
    from ipdb._segtable import SegTable
    return SegTable("v4", _load_meta(table_dir, fmt), Path(table_dir))


# ── 采样与预核(驱动进程,帽外)────────────────────────────────────


def sample_addrs(table_dir, n_membered: int, *, n: int,
                 seed: int) -> list[int]:
    """只抽段号 < n_membered 的段(尾段地址 locate 回前缀最后一段、
    members() 回空,是假未命中,裁决 rulings-2027-01-01-2203 Q2–Q4);
    一半样本取段起点、一半在段内随机,种子固定可复现。starts.u32 用
    只读 np.memmap(页可回收;不用 np.fromfile,任务书 §3.4)。"""
    import numpy as np
    starts = np.memmap(Path(table_dir) / "starts.u32", dtype="<u4", mode="r")
    rng = random.Random(seed)
    out = []
    for k in range(n):
        i = rng.randrange(n_membered)
        lo = int(starts[i])
        hi = int(starts[i + 1])  # i < n_membered ≤ nseg-1,右邻必在
        if k % 2 == 0 or hi <= lo:
            out.append(lo)
        else:
            out.append(rng.randrange(lo, hi))
    return out


def verify_sample(table_dir, addrs: list[int], *, n: int | None = None,
                  resample=None, max_attempts: int = 8) -> tuple[list[int], int]:
    """格式 3 表直开预核:members() 回空的样本丢掉;给 n 与 resample 时
    边抽边补到 n(上限 max_attempts 轮补抽,防夹具退化死循环)。返回
    (留下的样本, 原始样本里回空的个数)。"""
    tb = _open_table(table_dir, 3)
    try:
        kept = [a for a in addrs if tb.members(a)]
        dropped = len(addrs) - len(kept)
        attempt = 0
        while (n is not None and resample is not None
               and len(kept) < n and attempt < max_attempts):
            more = resample(n - len(kept))
            kept.extend(a for a in more if tb.members(a))
            attempt += 1
    finally:
        tb.close()
    return kept, dropped


def _write_sample(path: Path, addrs: list[int]) -> str:
    a = array.array("I", addrs)
    with open(path, "wb") as f:
        a.tofile(f)
    return hashlib.sha256(a.tobytes()).hexdigest()


def _load_sample(path: Path, n: int) -> list[int]:
    a = array.array("I")
    with open(path, "rb") as f:
        a.fromfile(f, n)
    return a.tolist()


# ── 清页与 cgroup 读数 ────────────────────────────────────────────


def evict_and_check(files, dirs, extra_files=None) -> dict:
    """sync -f 每个目录(脏页不先落盘 fadvise 丢不掉,任务书 §1 对
    _drop_page_cache 的补一步)→ fadvise DONTNEED → mincore 核对 files
    的常驻比。extra_files(如 base 数据目录)只清不核对。"""
    for d in dirs:
        subprocess.run(["sync", "-f", str(d)], check=False,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    all_files = [Path(p) for p in files] + [Path(p) for p in (extra_files or [])]
    n = bqs._drop_page_cache(all_files)
    return {"fadvise_files": n, **bqs._resident_stats([Path(p) for p in files])}


def _data_dir_files(data) -> list[Path]:
    d = Path(data)
    if not d.is_dir():
        return []
    return [p for p in d.rglob("*") if p.is_file()]


def cgroup_dir() -> "Path | None":
    """/proc/self/cgroup 的 v2 行(0::…)→ /sys/fs/cgroup 下的绝对路径;
    不在 cgroup v2 里或目录读不到回 None。"""
    try:
        for line in Path("/proc/self/cgroup").read_text().splitlines():
            if line.startswith("0::"):
                p = line.split(":", 2)[2]
                cg = Path("/sys/fs/cgroup") / p.lstrip("/")
                return cg if cg.is_dir() else None
    except OSError:
        return None
    return None


def read_cgroup(cg) -> dict:
    """memory.{max,current,peak,swap.max,stat,events} 一次读全;读不到的
    键记 None / 空表,不猜。memory.peak 是 cgroup 一生的高点(含子进程、
    含页缓存),memory.events 的 max 是撞帽次数、oom_kill 是被杀次数。"""
    def _read(name: str) -> "str | None":
        try:
            return (Path(cg) / name).read_text().strip()
        except OSError:
            return None

    def _kv(name: str) -> dict:
        txt = _read(name)
        out = {}
        if txt:
            for line in txt.splitlines():
                k, _, v = line.partition(" ")
                try:
                    out[k] = int(v)
                except ValueError:
                    pass
        return out

    mx = _read("memory.max")
    cur = _read("memory.current")
    peak = _read("memory.peak")
    return {
        "cgroup_path": str(cg),
        "memory_max": mx,
        "memory_max_bytes": int(mx) if mx and mx.isdigit() else None,
        "memory_current_bytes": int(cur) if cur and cur.isdigit() else None,
        "memory_peak_bytes": int(peak) if peak and peak.isdigit() else None,
        "memory_swap_max": _read("memory.swap.max"),
        "memory_stat": {k: v for k, v in _kv("memory.stat").items()
                        if k in ("file", "anon", "pgscan", "pgsteal")},
        "memory_events": _kv("memory.events"),
    }


def _vm_hwm_mb() -> "float | None":
    try:
        for line in Path("/proc/self/status").read_text().splitlines():
            if line.startswith("VmHWM:"):
                return round(int(line.split()[1]) / 1024, 1)
    except OSError:
        pass
    return None


def _loadavg() -> "str | None":
    try:
        return Path("/proc/loadavg").read_text().strip()
    except OSError:
        return None


# ── 探针(members() 计时外的计数都挂在这里)────────────────────────


class TableProbe:
    """对直开的 SegTable 调 members()(样本预先转成整数,省每次解析);
    数三格(0 个 / ≤ 2 个 / > 2 个成员)、平均成员数与 empty_members
    哨兵(members() 回空 = 视图加载了但全空的那种状态,该臂作废,
    任务书 §0)。lookup(ip, allowed=None) 签名同 registry.lookup,直接
    喂给 qy._probe_rounds 的轮循环。"""

    def __init__(self, tb, ip_to_int: dict):
        self._tb = tb
        self._m = ip_to_int
        self.queries = 0
        self.members_sum = 0
        self.empty_members = 0
        self.cells = {"miss": 0, "few": 0, "many": 0}

    def lookup(self, ip, allowed=None):
        n = len(self._tb.members(self._m[ip]))
        self.queries += 1
        self.members_sum += n
        if n == 0:
            self.empty_members += 1
            self.cells["miss"] += 1
        elif n <= 2:
            self.cells["few"] += 1
        else:
            self.cells["many"] += 1
        return None

    def snapshot(self) -> dict:
        return {
            "queries": self.queries,
            "members_sum": self.members_sum,
            "empty_members": self.empty_members,
            "cells": dict(self.cells),
            "axis_pages": self._tb.axis_pages_read(),
            "member_pages": self._tb.member_pages_read(),
            "row_pages": self._tb.row_pages_read(),
        }


def _round_extra(probe: TableProbe, cg, face_files, mem=None):
    """qy._probe_rounds 的 extra 回调:每轮计时段结束后调一次,返回该轮
    的差值读数(缺页 / 页数 / 三格 / cgroup);第 1 轮之后顺带量一次成员
    面常驻比(冷轮后读数)。"""
    mem = mem or bqs._mem_available_mb
    state = {"snap": probe.snapshot(),
             "majflt": resource.getrusage(resource.RUSAGE_SELF).ru_majflt,
             "cold_done": False}

    def extra() -> dict:
        snap = probe.snapshot()
        majflt = resource.getrusage(resource.RUSAGE_SELF).ru_majflt
        q = max(1, snap["queries"] - state["snap"]["queries"])
        cgd = read_cgroup(cg)
        entry = {
            "faults": majflt - state["majflt"],
            "faults_per_query": round((majflt - state["majflt"]) / q, 4),
            "pages_axis_per_query": round(
                (snap["axis_pages"] - state["snap"]["axis_pages"]) / q, 4),
            "pages_member_per_query": round(
                (snap["member_pages"] - state["snap"]["member_pages"]) / q, 4),
            "pages_row_per_query": round(
                (snap["row_pages"] - state["snap"]["row_pages"]) / q, 4),
            "cells": {k: snap["cells"][k] - state["snap"]["cells"][k]
                      for k in ("miss", "few", "many")},
            "mean_members": round(
                (snap["members_sum"] - state["snap"]["members_sum"]) / q, 4),
            "mem_avail_mb": mem(),
            "cgroup_current_mb": round(cgd["memory_current_bytes"] / (1024 * 1024), 1)
            if cgd["memory_current_bytes"] is not None else None,
            # 读不到 max 记 None,不记 0(评审 r2 F6:0 = 撞帽 0 次 =
            # 「帽没起作用」,把「读不到」说成「没撞」是假清白)
            "cgroup_events_max": cgd["memory_events"].get("max"),
        }
        if not state["cold_done"]:
            entry["resident_after_cold"] = bqs._resident_stats(face_files)
            state["cold_done"] = True
        state["snap"], state["majflt"] = snap, majflt
        return entry

    return extra


def _rounds_to_us(rounds: list[dict]) -> list[dict]:
    """共用轮循环吐的是 ms(口径钉死在 qy._round_stats);T43 的 JSON 以
    µs 落盘(只换单位与键名,不改分位口径)。"""
    out = []
    for r in rounds:
        d = {}
        for k, v in r.items():
            if k.endswith("_ms") and isinstance(v, (int, float)):
                d[k[:-3] + "_us"] = round(v * 1000, 2)
            else:
                d[k] = v
        out.append(d)
    return out


def _cap_activity_cell(doc: dict) -> str:
    """汇总表「活动结果」格:窗口截断标「窗口」(T43 是设计,T33 的
    截断 = 失败,任务书 §3.6);其余沿用 T33 的口径。"""
    if doc.get("truncated_by_window"):
        # 打实际活动耗时(activity_wall_s),不是名义窗口(评审 r1 P2-2:
        # 装注册表那几秒不算活动,名义 180 秒实际活动窗短几秒)
        w = doc.get("activity_wall_s")
        return f"窗口 {w:.0f} 秒(活动未完)" if w else "窗口(活动未完)"
    # qy._activity_cell 读的是 T33 键名 truncated;本量具的臂 JSON 用
    # rounds_truncated(轮循环截断)与 truncated_by_window(窗口截断)两个键
    cell = qy._activity_cell({
        "truncated": doc.get("rounds_truncated", False),
        "activity": doc.get("activity"),
    })
    return cell


# ── run(帽内,跑一个臂)──────────────────────────────────────────


def cmd_run(arm, fixture, data, out, *, fmt: int, cap_mb: int, n: int,
            idle_rounds: int = IDLE_ROUNDS, window_s: "float | None" = None,
            scan_pace: float = 2.0, scan_limit: "int | None" = None,
            rebuild_family: str = "v4", max_min: float = 10.0,
            round_gap_s: float = 0.5, registry=None, tb=None,
            activity=None) -> int:
    """跑一个臂:自检帽 → 装 base 注册表(活动臂要它;装完记读数)→
    开表 → 起 activity → 轮循环(带 extra)→ 停活动 → 写
    <臂>-f<格式>-c<帽MB>.json。退码:0 正常;2 不在帽下或 empty_members
    响了(JSON 照写,驱动据此重跑一次)。"""
    if arm not in ARM_ORDER:
        raise SystemExit(f"未知臂 {arm}(可选:{','.join(ARM_ORDER)})")
    cg = cgroup_dir()
    cg_doc = read_cgroup(cg) if cg is not None else None
    if cg_doc is None or cg_doc.get("memory_max") in (None, "max"):
        print("bench-members-cap: 不在内存帽下(memory.max 读不到或为 "
              "max),拒绝裸跑;用 run-all(它经 systemd-run 起 run)",
              file=sys.stderr)
        return 2
    face_files = _fixture_files(fixture, fmt)
    # 评审 r1 P1:resident_ratio_before 必须是 run 进程开表前的独立读数
    # (此刻还没碰夹具页缓存),不许抄冷轮后的;冷轮后的读数只在 extra
    # 里另测一次,两键来自不同读数 —— 这是 §0 判据「开跑前常驻比 0.0」
    # 的唯一证据键,抄数 = 冷启动证据灭失
    resident_before = bqs._resident_stats(face_files)
    os.environ["IP_RADAR_DISK_CACHE_TIER"] = "1"  # 保温臂要它,同 T33 口径
    injected_registry = registry is not None
    if registry is None:
        reg_t0 = time.monotonic()
        registry = qy._load_registry(data)
        registry_load_s = round(time.monotonic() - reg_t0, 3)
    else:
        registry_load_s = 0.0
    # VmHWM(进程峰值 RSS,非当下 RSS;键名照实,评审 r1 顺手项)
    vm_hwm_after_registry_mb = _vm_hwm_mb()
    table = tb if tb is not None else _open_table(fixture, fmt)
    addrs = _load_sample(Path(out) / SAMPLE_FILE, n)
    ip_to_int = {str(ipaddress.IPv4Address(a)): a for a in addrs}
    probe = TableProbe(table, ip_to_int)
    fixture_bytes = {p.name: p.stat().st_size
                     for p in face_files if p.is_file()}
    started = time.strftime("%Y-%m-%dT%H:%M:%S")
    env_start = {"loadavg": _loadavg(), "mem_avail_mb": bqs._mem_available_mb()}
    ptr_before = qy._read_segtable_ptr(data, rebuild_family)
    epochs_before = None
    if callable(getattr(registry, "enabled_sources", None)):
        epochs_before = be._epochs_fingerprint(registry)[0]

    if activity is None:
        activity = qy._build_activity(
            arm, data=Path(data), spill=None, asof=None,
            scan_pace=scan_pace, scan_limit=scan_limit,
            rebuild_family=rebuild_family, base_env=dict(os.environ))
    done_count = {"n": 0}
    window_hit = {"v": False}

    def _activity_done():
        if arm == "idle":
            done_count["n"] += 1
            return done_count["n"] > max(1, idle_rounds)
        if arm in WINDOW_ARMS and window_s is not None:
            if activity.done():
                return True
            if time.monotonic() - act_t0 >= window_s:
                window_hit["v"] = not activity.done()
                return True
            return False
        return activity.done()

    # 窗口臂至少探 1 轮(窗口极小也不许 0 轮);保温臂补探到 3 轮,同 T33。
    min_rounds = 3 if arm == "warm" else (1 if arm in WINDOW_ARMS else 0)
    # 活动窗口从 activity.start() 起算(评审 r1 P2-2:装注册表、开表、
    # 读样本那几秒不算活动,名义窗口不许被它们吃掉)
    act_t0 = time.monotonic()
    activity.start()
    try:
        rounds, truncated = qy._probe_rounds(
            probe, list(ip_to_int),
            activity_done=_activity_done,
            max_min=max_min, round_gap_s=round_gap_s,
            min_rounds=min_rounds,
            extra=_round_extra(probe, cg, face_files))
    finally:
        activity.stop()
    activity_wall_s = round(time.monotonic() - act_t0, 3)
    env_end = {"loadavg": _loadavg(), "mem_avail_mb": bqs._mem_available_mb()}
    resident_end = bqs._resident_stats(face_files)
    ptr_after = qy._read_segtable_ptr(data, rebuild_family)
    epochs_after = None
    if callable(getattr(registry, "enabled_sources", None)):
        epochs_after = be._epochs_fingerprint(registry)[0]
    cg_end = read_cgroup(cg)
    # 冷轮后的读数(extra 第 1 轮测的),与开表前的 resident_before 是
    # 两次独立读数,不许互抄(评审 r1 P1)
    resident_cold = next((r["resident_after_cold"]
                          for r in rounds
                          if "resident_after_cold" in r), None)
    doc = {
        "schema": SCHEMA, "kind": "members-cap-arm",
        "arm": arm, "fmt": fmt, "cap_mb": cap_mb,
        "created": started, "git_head": be._git_head(),
        "fixture": str(fixture), "data_dir": str(data),
        "memory_max_bytes": cg_doc["memory_max_bytes"],
        "memory_swap_max": cg_doc["memory_swap_max"],
        "cgroup": cg_end,
        "sample_n": n, "sample_file": SAMPLE_FILE,
        "registry_load_s": registry_load_s,
        "vm_hwm_after_registry_mb": vm_hwm_after_registry_mb,
        "rss_peak_mb": _vm_hwm_mb(),
        # 顶层放 before / after_cold:§0 判据直接看这两个键;before = 开表
        # 前读数,after_cold = 冷轮后读数(两次独立读数,评审 r1 P1)
        "resident_ratio_before": (resident_before or {}).get("resident_ratio"),
        "resident_ratio_after_cold": (resident_cold or {}).get("resident_ratio"),
        "resident_before": resident_before,
        "resident_end": resident_end,
        "resident_files": [p.name for p in face_files],
        "fixture_bytes": fixture_bytes,
        "rounds": _rounds_to_us(rounds),
        "rounds_truncated": truncated,
        "truncated_by_window": window_hit["v"],
        "window_s": window_s,
        "idle_rounds": idle_rounds if arm == "idle" else None,
        "activity": activity.report(),
        "activity_wall_s": activity_wall_s,
        "empty_members": probe.empty_members,
        "cells_total": probe.cells,
        "epochs_before": epochs_before, "epochs_after": epochs_after,
        "segtable_ptr_before": ptr_before, "segtable_ptr_after": ptr_after,
        "env_start": env_start, "env_end": env_end,
        "ip_radar_env": qy._ipradar_env_snapshot(),
        "python": sys.version.split()[0],
        "injected_registry": injected_registry,
    }
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    name = f"{arm}-f{fmt}-c{cap_mb}"
    (out / f"{name}.json").write_text(
        json.dumps(doc, indent=1, ensure_ascii=False) + "\n")
    print(f"bench-members-cap: {name} rounds={len(rounds)} "
          f"empty_members={probe.empty_members} "
          f"p95_hot_med_us={_hot_med(doc, 'p95_us')}")
    return 2 if probe.empty_members else 0


def _hot_med(doc: dict, key: str) -> "float | None":
    vals = [r[key] for r in doc["rounds"][1:] if r.get(key) is not None]
    return round(statistics.median(vals), 2) if vals else None


# ── run-all(帽外驱动)─────────────────────────────────────────────


def _systemd_argv(unit: str, cap_mb: int, run_args: list[str]) -> list[str]:
    """每臂一个新 scope:--unit 带序号免撞名;MemorySwapMax=0 = 对页缓存
    最不利的一档(生产有 3 GB swap,报告写明差别,任务书 §3.3)。"""
    return ["systemd-run", "--user", "--scope", "--quiet", f"--unit={unit}",
            f"-pMemoryMax={cap_mb}M", "-pMemorySwapMax=0", "--",
            sys.executable, str(_SCRIPTS / "bench_members_cap.py"), "run",
            *run_args]


def _systemd_runner(argv: list[str]) -> tuple[int, float]:
    t0 = time.monotonic()
    rc = subprocess.run(argv, stdin=subprocess.DEVNULL).returncode
    return rc, time.monotonic() - t0


def _cap_preflight() -> bool:
    """开跑探针(任务书 §3.3 末条):拿 64 MB 的帽读 memory.max,读数必须等于
    设定值;systemd 用户级不可用就停,不改裸跑。"""
    unit = f"t43-capcheck-{int(time.time())}"
    # 只起一个内联探针读 memory.max,不拼 run 参数(评审 r1 顺手项:
    # 原来先拼一套没人用的 run_args 再切掉)
    argv = ["systemd-run", "--user", "--scope", "--quiet", f"--unit={unit}",
            "-pMemoryMax=64M", "-pMemorySwapMax=0", "--", sys.executable, "-c",
            "import sys,json,os;"
            # OCR-2343-1(critical):行尾 '\n' 不去会进 cg 路径,
            # open(cg+'/memory.max') 打到带换行的假路径必 FileNotFoundError
            # → 探针恒退 1 → preflight 恒 False → run-all 恒退 2;
            # .strip() 与同文件 cgroup_dir() 的 splitlines() 口径对齐
            "p=[l for l in open('/proc/self/cgroup') if l.startswith('0::')][0].strip();"
            "cg='/sys/fs/cgroup/'+p.split(':',2)[2].lstrip('/');"
            "mx=open(cg+'/memory.max').read().strip();"
            "sys.exit(0 if mx=='67108864' else 3)"]
    try:
        return subprocess.run(argv, stdin=subprocess.DEVNULL,
                              capture_output=True).returncode == 0
    except OSError:
        return False


def _plan(n_fmt3: int, n_fmt2: int, window_s: float) -> list[dict]:
    """跑数计划(任务书 §3.6):先 8 GB 对照档,再 1.5 GB 主档逐臂交错。"""
    plan = [
        {"arm": "idle", "fmt": 3, "cap_mb": CAP_C8, "n": n_fmt3},
        {"arm": "idle", "fmt": 2, "cap_mb": CAP_C8, "n": n_fmt3},
        {"arm": "idle", "fmt": 3, "cap_mb": CAP_MAIN, "n": n_fmt3},
        {"arm": "idle", "fmt": 2, "cap_mb": CAP_MAIN, "n": n_fmt2},
        {"arm": "warm", "fmt": 3, "cap_mb": CAP_MAIN, "n": n_fmt3},
        {"arm": "warm", "fmt": 2, "cap_mb": CAP_MAIN, "n": n_fmt2},
        {"arm": "scan", "fmt": 3, "cap_mb": CAP_MAIN, "n": n_fmt3},
        {"arm": "scan", "fmt": 2, "cap_mb": CAP_MAIN, "n": n_fmt2},
        {"arm": "rebuild", "fmt": 3, "cap_mb": CAP_MAIN, "n": n_fmt3,
         "window_s": window_s},
        {"arm": "rebuild", "fmt": 2, "cap_mb": CAP_MAIN, "n": n_fmt2,
         "window_s": window_s},
        {"arm": "all", "fmt": 3, "cap_mb": CAP_MAIN, "n": n_fmt3,
         "window_s": window_s},
        {"arm": "all", "fmt": 2, "cap_mb": CAP_MAIN, "n": n_fmt2,
         "window_s": window_s},
    ]
    return plan


def _shrink_specs(specs: list[dict], shrunk: list[dict]) -> list[dict]:
    """超预算线的收缩(任务书 §3.6,顺序固定;8 GB 对照档不缩):窗口
    180 → 120、格式 3 样本 → 50,000、格式 2 样本 → 1,000。目标值幂等
    (评审 r1 P2-1:每过一臂拿剩余臂重调一次,不许连着减半)。"""
    out = []
    for s in specs:
        s = dict(s)
        if s["cap_mb"] == CAP_C8:
            out.append(s)
            continue
        if s["arm"] in WINDOW_ARMS and s.get("window_s", 0) > SHRINK_WINDOW_S:
            s["window_s"] = SHRINK_WINDOW_S
            shrunk.append({"spec": _spec_name(s), "what": "window_s->120"})
        target = {3: SHRINK_N_FMT3, 2: SHRINK_N_FMT2}.get(s["fmt"])
        if target is not None and s["n"] > target:
            shrunk.append({"spec": _spec_name(s), "what": f"n->{target}"})
            s["n"] = target
        out.append(s)
    return out


def _spec_name(s: dict) -> str:
    return f"{s['arm']}-f{s['fmt']}-c{s['cap_mb']}"


def cmd_run_all(fixture, data, out, *, only: "str | None" = None,
                n_fmt3: int = N_FMT3, n_fmt2: int = N_FMT2, seed: int = SEED,
                budget_s: float = BUDGET_S, hard_s: float = HARD_S,
                window_s: float = REBUILD_WINDOW_S, scan_pace: float = 2.0,
                scan_limit: "int | None" = None, rebuild_family: str = "v4",
                idle_rounds: int = IDLE_ROUNDS, max_min: float = 10.0,
                round_gap_s: float = 0.5, runner=None, evict=None,
                preflight=True) -> int:
    """驱动:采样 + 预核 → 逐臂「清页 → 核对常驻为 0 → systemd-run 起
    run」→ 收尾 cleanup_stale → 写 run-all.json。预算线内按固定顺序缩,
    硬线外跳过;缩与跳全部记档。退码:0 全部臂落盘且无跳臂;1 有臂被跳、
    中途停或臂 JSON 没写出(run-all.json 照写;跳与停看 skipped /
    stop_reason,没写出看 arms 里 json_written: False);2 预检不过。
    runner / evict 是测试缝。"""
    fixture, data, out = Path(fixture), Path(data), Path(out)
    if only:
        only_set = {s.strip() for s in only.split(",") if s.strip()}
    else:
        only_set = None
    if preflight and not _cap_preflight():
        print("bench-members-cap: systemd-run 帽预检不过(64 MB 帽里 "
              "memory.max 读数不符),停,不裸跑", file=sys.stderr)
        return 2
    meta3 = _load_meta(fixture, 3)
    meta2 = _load_meta(fixture, 2)
    if int(meta3.get("format", 0)) != 3 or int(meta2.get("format", 0)) != 2:
        print("bench-members-cap: 夹具 meta 格式不对(要 meta.json=3 / "
              "meta.format2.json=2)", file=sys.stderr)
        return 2
    n_membered = int(meta3["n_tseg"])
    for p in _fixture_files(fixture, 3) + _fixture_files(fixture, 2):
        if not p.is_file():
            print(f"bench-members-cap: 夹具缺文件 {p}", file=sys.stderr)
            return 2
    for fam in ("v4", "v6"):
        if not (data / f"segtable.{fam}.ptr").is_file():
            print(f"bench-members-cap: 活动数据目录缺 segtable.{fam}.ptr",
                  file=sys.stderr)
            return 2
    # 别的车道在用 base 数据目录就停:清页会让别人重新读盘(任务书 §3.4);
    # 自己这条车道不算——memlock 包装链靠 setsid 起独立进程组,进程组判不出,
    # 改走进程树:候选进程的祖先链撞上自己或自己的祖先 = 同一条车道,排除。
    # 漏判面(已知局限,保守方向):pgrep -f 只匹配命令行里带数据目录路径
    # 的进程,别的车道用 cwd / 环境变量指向该目录时看不见——放行只影响
    # 那一条车道自己重新读盘,量测本身不拦(评审 r1 P2-6)
    def _ppid(pid: int) -> "int | None":
        try:
            with open(f"/proc/{pid}/stat", "rb") as f:
                stat = f.read()
        except OSError:
            return None
        try:
            after = stat[stat.rindex(b')') + 2:].split()
        except ValueError:
            # stat 解析不出:按「别人的进程」保守处理,不许静默失效
            # (评审 r1 P2-6:祖先链算错守卫就瞎 = 更危险)
            return None
        try:
            return int(after[1])
        except (IndexError, ValueError):
            return None

    mine = os.getpid()
    my_ancestors = {mine}
    cur = mine
    for _ in range(64):
        cur = _ppid(cur)
        if cur is None or cur <= 1:
            break
        my_ancestors.add(cur)

    def _same_lane(pid: int) -> bool:
        cur = pid
        for _ in range(64):
            if cur in my_ancestors:
                return True
            cur = _ppid(cur)
            if cur is None or cur <= 1:
                return False
        return False

    try:
        # try 只包 pgrep 这一次调用(评审 r1 P2-6):pgrep 本身不可用才
        # 放行;祖先链计算不许吞异常
        pg = subprocess.run(["pgrep", "-f", str(data)], capture_output=True,
                            text=True)
    except OSError:
        pg = None  # pgrep 不可用:放行,清页只影响自己
    if pg is not None:
        others = [int(x) for x in pg.stdout.split() if x.strip().isdigit()
                  and not _same_lane(int(x))]
        if others:
            # 打出 pid + cmdline,人才知道拦的是谁
            for pid in others[:5]:
                try:
                    cl = (Path(f"/proc/{pid}/cmdline").read_bytes()
                          .replace(b"\x00", b" ").decode("utf-8", "replace"))
                except OSError:
                    cl = "?"
                print(f"bench-members-cap:   pid {pid} cmdline: {cl}",
                      file=sys.stderr)
            print(f"bench-members-cap: 数据目录 {data} 有别的进程在用 "
                  f"({others[:5]}),停,不清别人的页", file=sys.stderr)
            return 2

    # 采样 + 预核(帽外直开格式 3 表;之后关表,再清页)
    sample_path = out / SAMPLE_FILE
    out.mkdir(parents=True, exist_ok=True)
    attempt = {"n": 0}

    def _resample(k: int) -> list[int]:
        attempt["n"] += 1
        return sample_addrs(fixture, n_membered, n=k, seed=seed + attempt["n"])

    addrs = sample_addrs(fixture, n_membered, n=n_fmt3, seed=seed)
    kept, dropped = verify_sample(fixture, addrs, n=n_fmt3, resample=_resample)
    if len(kept) < n_fmt3:
        print(f"bench-members-cap: 预核后样本只剩 {len(kept)} < {n_fmt3},停",
              file=sys.stderr)
        return 2
    sample_sha = _write_sample(sample_path, kept)
    evict_fn = evict or evict_and_check
    runner_fn = runner or _systemd_runner

    plan = _plan(n_fmt3, n_fmt2, window_s)
    seq = {"n": 0}
    arm_rows: list[dict] = []
    shrunk: list[dict] = []
    skipped: list[dict] = []
    stop_reason = None
    elapsed = 0.0
    fmt2_idle_wall = None

    for idx, spec in enumerate(plan):
        name = _spec_name(spec)
        if only_set is not None and name not in only_set:
            continue
        rest = plan[idx:]
        if elapsed >= hard_s:
            for s in rest:
                if only_set is None or _spec_name(s) in only_set:
                    skipped.append({"spec": _spec_name(s),
                                    "reason": f"累计 {elapsed:.0f}s 超硬线 {hard_s:.0f}s"})
            stop_reason = "hard-budget"
            break
        if elapsed >= budget_s:
            shrunk_plan = _shrink_specs(rest, shrunk)
            plan = plan[:idx] + shrunk_plan
            spec = plan[idx]
        spec = dict(spec)
        # 自动规则:格式 2 @ 1.5 GB 空载臂 wall_s > 90 才把余下格式 2 臂
        # 样本减半(评审 r2 F2:wall ≤ 90 不缩,条件照任务书 §3.6 原文)
        if (fmt2_idle_wall is not None
                and fmt2_idle_wall > FMT2_IDLE_WALL_S
                and spec["fmt"] == 2 and spec["cap_mb"] == CAP_MAIN):
            half = max(1000, spec["n"] // 2)
            if half < spec["n"]:
                spec["n"] = half
                shrunk.append({"spec": name, "what": f"auto fmt2 n->{half}"})
        files = _fixture_files(fixture, spec["fmt"])
        stats = evict_fn(files, [fixture, data], extra_files=_data_dir_files(data))
        ratio = stats.get("resident_ratio")
        if ratio != 0.0:
            skipped.append({"spec": name,
                            "reason": f"常驻比 {ratio} ≠ 0(清页核对不过)"})
            continue
        seq["n"] += 1
        run_args = ["--arm", spec["arm"], "--fixture", str(fixture),
                    "--data", str(data), "--out", str(out),
                    "--fmt", str(spec["fmt"]), "--cap-mb",
                    str(spec["cap_mb"]), "--n", str(spec["n"]),
                    "--idle-rounds", str(idle_rounds),
                    "--scan-pace", str(scan_pace), "--rebuild-family",
                    rebuild_family, "--max-min", str(max_min),
                    "--round-gap-s", str(round_gap_s)]
        if spec.get("window_s") is not None:
            run_args += ["--window-s", str(spec["window_s"])]
        if scan_limit is not None:
            run_args += ["--scan-limit", str(scan_limit)]
        unit = f"t43-{name}-{seq['n']}"
        argv = _systemd_argv(unit, spec["cap_mb"], run_args)
        row = {"spec": name, "unit": unit, "n": spec["n"],
               "window_s": spec.get("window_s")}
        rc, wall = runner_fn(argv)
        row["rc"] = rc
        row["wall_s"] = round(wall, 3)
        elapsed += wall
        jp = out / f"{name}.json"
        doc = None
        if jp.is_file():
            try:
                doc = json.loads(jp.read_text())
            except json.JSONDecodeError:
                doc = None
        row["json_written"] = doc is not None
        if doc is None:
            # OCR-2343-1:按退码分开写,不把拒跑(2)和 OOM(137 常见)混成一句
            row["error"] = (f"run 退码 {rc},臂 JSON 没写出来"
                            if rc != 0 else
                            "run 退 0 但臂 JSON 没写出来")
            # scope 一退 cgroup 就删了,oom_kill 读不到是真的(任务书 §3.6
            # 要记 systemd-run 退码和 oom_kill):写明 null 与取证途径,
            # 不留「可能」给读数人猜(评审 r1 P2-4)
            row["oom_kill"] = None
            row["note"] = "scope 已退,cgroup 读不到;看 journalctl --user -u <unit>"
            arm_rows.append(row)
            if rc != 0:
                continue
        else:
            row["empty_members"] = doc.get("empty_members")
            arm_rows.append(row)
            if doc.get("empty_members"):
                # 哨兵响:重跑一次;再响就停(任务书 §0)
                stats2 = evict_fn(files, [fixture, data],
                                  extra_files=_data_dir_files(data))
                if stats2.get("resident_ratio") != 0.0:
                    skipped.append({"spec": name,
                                    "reason": "重跑前清页核对不过"})
                    continue
                seq["n"] += 1
                unit = f"t43-{name}-r-{seq['n']}"
                argv = _systemd_argv(unit, spec["cap_mb"], run_args)
                rc2, wall2 = runner_fn(argv)
                row["rerun"] = {"unit": unit, "rc": rc2,
                                "wall_s": round(wall2, 3)}
                elapsed += wall2
                doc2 = None
                if jp.is_file():
                    try:
                        doc2 = json.loads(jp.read_text())
                    except json.JSONDecodeError:
                        doc2 = None
                row["rerun"]["empty_members"] = (doc2 or {}).get("empty_members")
                if doc2 is None or doc2.get("empty_members"):
                    stop_reason = "empty_members 哨兵两响,停(任务书 §0)"
                    break
                # 重跑成功:顶层 empty_members 同步成新值(评审 r2 F7:
                # 旧值只该活在首跑读数里,新值不许只藏在 rerun 子键)
                row["empty_members"] = doc2.get("empty_members")
            if name == f"idle-f2-c{CAP_MAIN}":
                fmt2_idle_wall = wall
    if not only_set:
        try:
            from ipdb._segtable import cleanup_stale
            removed = cleanup_stale(data)
            stale_removed = len(removed)
        except Exception as e:  # 收尾清扫失败不遮蔽读数,记档即可
            stale_removed = None
            cleanup_error = str(e)
        else:
            cleanup_error = None
    else:
        stale_removed = None
        cleanup_error = None  # only 模式没跑收尾清扫,无错可记
    run_doc = {
        "schema": SCHEMA, "kind": "members-cap-run-all",
        "created": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "git_head": be._git_head(),
        "fixture": str(fixture), "data_dir": str(data),
        "n_fmt3": n_fmt3, "n_fmt2": n_fmt2, "seed": seed,
        "budget_s": budget_s, "hard_s": hard_s, "window_s": window_s,
        "sample_n": len(kept), "sample_dropped": dropped,
        "sample_sha256": sample_sha,
        "wall_s": round(elapsed, 3),
        "arms": arm_rows, "skipped": skipped, "shrunk": shrunk,
        "stop_reason": stop_reason,
        "cleanup_stale_removed": stale_removed,
        "cleanup_error": cleanup_error,
    }
    (out / "run-all.json").write_text(
        json.dumps(run_doc, indent=1, ensure_ascii=False) + "\n")
    print(f"bench-members-cap: run-all wall_s={run_doc['wall_s']} "
          f"skipped={len(skipped)} shrunk={len(shrunk)} "
          f"stop_reason={stop_reason}")
    # 评审 r1 P2-3 + OCR-2343-1(high):全跳 / 中途停 / 臂没落盘都不许报 0
    # (调度方看退码以为跑完);退 1 = 有臂被跳、停或 JSON 没写出,2 留给预检不过
    not_written = [r["spec"] for r in arm_rows if not r.get("json_written")]
    return 1 if (skipped or stop_reason or not_written) else 0


# ── summarize(任意处)─────────────────────────────────────────────


def _fmt_cap_key(doc: dict) -> tuple[int, int]:
    return (int(doc["fmt"]), int(doc["cap_mb"]))


def cmd_summarize(out) -> int:
    """结果目录的臂 JSON → summary.md(每「格式 × 帽」表 A 延迟 / 表 B
    内存 + 空载并排主结论表,结论句留空位人写)+ verdict.json(Q1(a) 三
    条 + (b) 备查,各带读数;只对格式 3 的空载 / 保温臂热轮中位算)。"""
    out = Path(out)
    docs = []
    for p in sorted(out.glob("*-f*-c*.json")):
        try:
            d = json.loads(p.read_text())
        except json.JSONDecodeError:
            continue
        if d.get("kind") == "members-cap-arm":
            docs.append(d)
    if not docs:
        print(f"bench-members-cap: {out} 下没有臂 JSON", file=sys.stderr)
        return 2
    lines = ["# bench_members_cap 汇总", "",
             f"- 生成时间:{time.strftime('%Y-%m-%dT%H:%M:%S')}",
             "", "> 结论句留空位,人写(summarize 不替读数找理由)。", ""]
    groups: dict[tuple[int, int], list[dict]] = {}
    for d in docs:
        groups.setdefault(_fmt_cap_key(d), []).append(d)
    for (fmt, cap) in sorted(groups, reverse=True):
        rows = groups[(fmt, cap)]
        lines += [f"## 格式 {fmt} @ 帽 {cap} MB", ""]
        lines += ["### 表 A 延迟(热轮 = 第 2 轮起;延迟中位取热轮,最差 p95 同取热轮)",
                  ""]
        lines.append("| 臂 | 轮数 | 热轮数 | p50 中位 µs | p95 中位 µs "
                     "| 最差轮 p95 µs | 每查缺页 | 每查页数 轴/成员/行 "
                     "| 活动耗时 s | 活动结果 |")
        lines.append("|" + "---|" * 10)
        for d in rows:
            hot = [r for r in d["rounds"][1:]]
            p50s = [r["p50_us"] for r in hot if r.get("p50_us") is not None]
            p95s = [r["p95_us"] for r in hot if r.get("p95_us") is not None]
            fqs = [r["faults_per_query"] for r in hot
                   if r.get("faults_per_query") is not None]
            pax = [r.get("pages_axis_per_query") for r in hot]
            pme = [r.get("pages_member_per_query") for r in hot]
            pro = [r.get("pages_row_per_query") for r in hot]
            med = lambda xs: round(statistics.median(xs), 2) if xs else "—"
            lines.append(
                "| {} | {} | {} | {} | {} | {} | {} | {}/{}/{} | {} | {} |".format(
                    d["arm"], len(d["rounds"]), len(hot),
                    med(p50s), med(p95s),
                    max(p95s) if p95s else "—", med(fqs),
                    med([x for x in pax if x is not None]),
                    med([x for x in pme if x is not None]),
                    med([x for x in pro if x is not None]),
                    round(d.get("activity_wall_s", 0.0), 1),
                    _cap_activity_cell(d)))
        lines.append("")
        lines += ["(结论:待填)", "", "### 表 B 内存", ""]
        lines.append("| 臂 | 常驻比 冷轮后→结束 | RSS 峰值 MB | cgroup 峰值 MB "
                     "| 撞帽次数 | OOM 杀 | MemAvailable 最低 MB |")
        lines.append("|" + "---|" * 7)
        for d in rows:
            cg = d.get("cgroup") or {}
            mems = [r.get("mem_avail_mb") for r in d["rounds"]
                    if r.get("mem_avail_mb") is not None]
            ev = d.get("env_start", {}).get("mem_avail_mb")
            if ev is not None:
                mems.append(ev)
            ratio_cold = d.get("resident_ratio_after_cold")
            ratio_end = (d.get("resident_end") or {}).get("resident_ratio")
            lines.append(
                "| {} | {}→{} | {} | {} | {} | {} | {} |".format(
                    d["arm"], ratio_cold, ratio_end,
                    d.get("rss_peak_mb"),
                    round(cg["memory_peak_bytes"] / (1024 * 1024), 1)
                    if cg.get("memory_peak_bytes") is not None else "—",
                    (cg.get("memory_events") or {}).get("max", "—"),
                    (cg.get("memory_events") or {}).get("oom_kill", "—"),
                    min(mems) if mems else "—"))
        lines += ["", "(结论:待填)", ""]
    lines += ["## 空载臂并排(T43 主结论表;热轮中位)", "",
              "| 格式 @ 帽 | p50 µs | p95 µs | 每查缺页 | 常驻比(冷轮后) |"]
    lines.append("|" + "---|" * 5)
    for (fmt, cap) in sorted(groups, key=lambda k: (k[1], -k[0]), reverse=True):
        idle = next((d for d in groups[(fmt, cap)] if d["arm"] == "idle"), None)
        if idle is None:
            continue
        hot = idle["rounds"][1:]
        p50s = [r["p50_us"] for r in hot if r.get("p50_us") is not None]
        p95s = [r["p95_us"] for r in hot if r.get("p95_us") is not None]
        fqs = [r["faults_per_query"] for r in hot
               if r.get("faults_per_query") is not None]
        med = lambda xs: round(statistics.median(xs), 2) if xs else "—"
        lines.append("| f{} @ {} MB | {} | {} | {} | {} |".format(
            fmt, cap, med(p50s), med(p95s), med(fqs),
            idle.get("resident_ratio_after_cold")))
    lines += ["", "(结论:待填)", ""]

    # verdict:Q1(a) 三条 + (b) 备查;只对格式 3 的空载 / 保温臂热轮中位
    verdict = {"schema": "bench-members-cap-verdict-v1",
               "note": "判据出处 rulings-2027-01-02-0455 Q1:(a) 常驻比 ≥ 95%、"
                       "每查缺页 ≤ 0.05、p95 ≤ 500 µs 三条一起判;(b) p95 ≤ 150 µs "
                       "备查。只对格式 3 的空载 / 保温臂热轮中位算。缺任一臂 "
                       "a_line_all_pass 记 null 并列 missing_arms(评审 r1 P1:无证据 ≠ 清白);在盘上 "
                       "但作废的臂(哨兵响 / 开跑前常驻比非 0 / 帽不符)同记 missing_arms 带原因,"
                       "不进 a 线(评审 r2 F3)。",
               "arms": {}, "a_line_all_pass": None, "missing_arms": []}
    a_arms = {}
    invalid_arms = []  # 在盘上但有效性前提不过的臂(评审 r2 F3:作废臂
    # 不许进 a 线判定 —— 哨兵两响停掉后的旧 JSON、--only 冒烟覆盖后残留
    # 的旧臂,都算「无证据 ≠ 清白」的反面:有证据但证据作废)
    for d in docs:
        if d["fmt"] != 3 or d["arm"] not in ("idle", "warm"):
            continue
        name = f"{d['arm']}-f{d['fmt']}-c{d['cap_mb']}"
        cap_bytes = int(d["cap_mb"]) * 1024 * 1024
        bad = []
        if d.get("empty_members"):
            bad.append(f"empty_members={d.get('empty_members')}(哨兵响,任务书 §0 作废)")
        if d.get("resident_ratio_before") != 0.0:
            bad.append(f"resident_ratio_before={d.get('resident_ratio_before')} ≠ 0.0(开跑前成员面已在页缓存)")
        if d.get("memory_max_bytes") != cap_bytes:
            bad.append(f"memory_max_bytes={d.get('memory_max_bytes')} ≠ cap_mb×1024²={cap_bytes}(帽不符)")
        if bad:
            invalid_arms.append({"arm": name, "reason": "; ".join(bad)})
            continue
        hot = d["rounds"][1:]
        p95s = [r["p95_us"] for r in hot if r.get("p95_us") is not None]
        fqs = [r["faults_per_query"] for r in hot
               if r.get("faults_per_query") is not None]
        p95_med = round(statistics.median(p95s), 2) if p95s else None
        fq_med = round(statistics.median(fqs), 4) if fqs else None
        ratio = d.get("resident_ratio_after_cold")
        b = {
            "resident_ratio_before": d.get("resident_ratio_before"),
            "resident_ratio_after_cold": ratio, "resident_ge_95":
            ratio is not None and ratio >= 0.95,
            "faults_per_query_median": fq_med, "faults_le_0_05":
            fq_med is not None and fq_med <= 0.05,
            "p95_us_median": p95_med, "p95_le_500us":
            p95_med is not None and p95_med <= 500.0,
            "p95_le_150us": p95_med is not None and p95_med <= 150.0,
        }
        b["pass_a"] = (b["resident_ge_95"] and b["faults_le_0_05"]
                       and b["p95_le_500us"])
        verdict["arms"][f"{d['arm']}-f{d['fmt']}-c{d['cap_mb']}"] = b
        if d["cap_mb"] == CAP_MAIN:
            a_arms[d["arm"]] = b
    # 评审 r1 P1:两臂(空载 + 保温)都在才判 all;缺一臂 = 证据不全,
    # 不许把「只有一臂」当全过(保温臂被跳 / 探针被 OOM 杀 / 哨兵两响停
    # 都会只剩空载臂)。评审 r2 F3:作废臂同记进 missing_arms,带原因。
    missing = [{"arm": f"{a}-f3-c{CAP_MAIN}", "reason": "臂 JSON 不在盘上"}
               for a in ("idle", "warm") if a not in a_arms]
    verdict["missing_arms"] = missing + invalid_arms
    if missing or invalid_arms:
        verdict["a_line_all_pass"] = None
    else:
        verdict["a_line_all_pass"] = all(a_arms[a]["pass_a"]
                                         for a in ("idle", "warm"))
    (out / "verdict.json").write_text(
        json.dumps(verdict, indent=1, ensure_ascii=False) + "\n")
    (out / "summary.md").write_text("\n".join(lines) + "\n")
    print(f"bench-members-cap: summarize → {out / 'summary.md'} + verdict.json")
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run", help="帽内跑一个臂(由 run-all 经 systemd-run 起)")
    r.add_argument("--arm", required=True, help="臂名(idle/warm/scan/rebuild/all)")
    r.add_argument("--fixture", required=True, help="千源前缀表目录(只读)")
    r.add_argument("--data", required=True, help="base 数据目录(活动用)")
    r.add_argument("--out", required=True, help="结果目录(含 sample.u32)")
    r.add_argument("--fmt", type=int, required=True, choices=(2, 3))
    r.add_argument("--cap-mb", type=int, required=True)
    r.add_argument("--n", type=int, required=True, help="本轮样本数")
    r.add_argument("--idle-rounds", type=int, default=IDLE_ROUNDS)
    r.add_argument("--window-s", type=float, default=None)
    r.add_argument("--scan-pace", type=float, default=2.0)
    r.add_argument("--scan-limit", type=int, default=None)
    r.add_argument("--rebuild-family", default="v4")
    r.add_argument("--max-min", type=float, default=10.0)
    r.add_argument("--round-gap-s", type=float, default=0.5)
    ra = sub.add_parser("run-all", help="帽外驱动:采样 + 逐臂清页 + systemd-run")
    ra.add_argument("--fixture", required=True)
    ra.add_argument("--data", required=True)
    ra.add_argument("--out", required=True)
    ra.add_argument("--only", default=None, help="只跑这些臂(逗号分隔,自检用)")
    ra.add_argument("--n-fmt3", type=int, default=N_FMT3)
    ra.add_argument("--n-fmt2", type=int, default=N_FMT2)
    ra.add_argument("--seed", type=int, default=SEED)
    ra.add_argument("--budget-s", type=float, default=BUDGET_S)
    ra.add_argument("--hard-s", type=float, default=HARD_S)
    ra.add_argument("--window-s", type=float, default=REBUILD_WINDOW_S)
    ra.add_argument("--scan-pace", type=float, default=2.0)
    ra.add_argument("--scan-limit", type=int, default=None)
    ra.add_argument("--rebuild-family", default="v4")
    ra.add_argument("--idle-rounds", type=int, default=IDLE_ROUNDS)
    ra.add_argument("--max-min", type=float, default=10.0)
    ra.add_argument("--round-gap-s", type=float, default=0.5)
    ra.add_argument("--no-preflight", action="store_true",
                    help="跳过 systemd 帽预检(测试用;正式跑不许)")
    s = sub.add_parser("summarize", help="结果目录 → summary.md + verdict.json")
    s.add_argument("--out", required=True)
    a = ap.parse_args(argv)
    if a.cmd == "run":
        return cmd_run(a.arm, a.fixture, a.data, a.out, fmt=a.fmt,
                       cap_mb=a.cap_mb, n=a.n, idle_rounds=a.idle_rounds,
                       window_s=a.window_s, scan_pace=a.scan_pace,
                       scan_limit=a.scan_limit,
                       rebuild_family=a.rebuild_family, max_min=a.max_min,
                       round_gap_s=a.round_gap_s)
    if a.cmd == "run-all":
        return cmd_run_all(a.fixture, a.data, a.out, only=a.only,
                           n_fmt3=a.n_fmt3, n_fmt2=a.n_fmt2, seed=a.seed,
                           budget_s=a.budget_s, hard_s=a.hard_s,
                           window_s=a.window_s, scan_pace=a.scan_pace,
                           scan_limit=a.scan_limit,
                           rebuild_family=a.rebuild_family,
                           idle_rounds=a.idle_rounds, max_min=a.max_min,
                           round_gap_s=a.round_gap_s,
                           preflight=not a.no_preflight)
    return cmd_summarize(a.out)


if __name__ == "__main__":
    raise SystemExit(main())
