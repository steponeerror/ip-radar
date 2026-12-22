#!/usr/bin/env python3
"""mem_ticket.py — 每源物化内存量具(#1864,设计稿 docs/reports/2026-12-20-batch-1200/design-mem-budget-500.md §1.4)。

包一层任意命令,采样它的整棵进程树(子进程算在内),量三个峰加耗时与
退出前 VmHWM,写一份「小票」JSON:

  python3 scripts/mem_ticket.py --source <名> --budget-mb 500 \
      --out <小票路径> -- <命令...>

判线数(rulings.md Q1,所有者 2026-12-22 裁) = **K3' = 匿名页 + 脏文件页**,
不可回收内存;RSS 照量照记、只进台账(1975 MB 硬线口径不动)。

采样口径(0.5s 一轮):
  - 每进程读 /proc/<pid>/status(RssAnon / VmRSS / VmHWM)与
    /proc/<pid>/smaps_rollup(Anonymous / Private_Dirty / Shared_Dirty);
  - 单进程 K3' = max(Anonymous, Private_Dirty) + Shared_Dirty
    (匿名页与私有脏页是同一批页的两种属性,取大者不重复算;
    Anonymous 不含进程间共享映射,补上共享脏页);
  - 树值 = 树内进程求和;三个峰(RSS / K3')随时间取最大,VmHWM 取树内单进程最大。

退出码:被测命令原样透传;唯一新增独立码 **4 = 超预算**(K3' 峰 > 预算;
与哨兵红的 rc=1 分开,rulings.md Q8)。预算解析顺序:
IP_RADAR_MEM_BUDGET_MB 环境变量 > 超线清单 LIMITS(存量越线源,治理纪律
见下)> --budget-mb(源类属性 mem_budget_mb 透传)> 500(缺省)。预算
0 = 关闸(全池普查对越线存量源量读数用,不判红)。

超线清单 LIMITS:存量越线源的显式上限(峰值向上取整,注释带票号 #1864),
只许变小——scripts/test_mem_ticket.py 钉「不许新增行、已有值不许调高」。

小票 JSON 字段:source / segment / budget_mb / code_version(git 短 sha)/
ts / rc / elapsed_s / peaks{anon_kb, dirty_file_kb(参考), k3p_kb, rss_kb, hwm_kb, samples} / over。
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
EXIT_OVER_BUDGET = 4
DEFAULT_BUDGET_MB = 500

# 存量越线源显式上限(#1864;K3' = 匿名页 + 脏文件页,峰值 MB 向上取整;
# 初值 = docs 仓 reports/2026-12-22-mem-budget 与
# reports/2026-12-20-batch-1200/facts-anon-survey.md 的匿名页现读,第一轮
# 全池 32 源里匿名页 > 500 MB 的只有这两个 + 已撤源的 codelake_hashes
# 1286(判例,不入表);其余七个 RSS 超线源匿名页都 ≤ 475 MB。
# 处置 = 等 #1865 第②步(序号不驻留)修下来再收 500,不是豁免。
# 纪律:只许变小不许变大——test_mem_ticket.py 钉「不许新增行、已有值
# 不许调高」;新源不许进表(缺省 500,越线不收,SOURCE-ADMISSION §1.7)。
LIMITS: dict[str, int] = {
    # phishdestroy:匿名页峰 1290 MB(facts-anon-survey,2026-12-22;
    # 带 123 万域名键行,反查归类驻留是大头)
    "phishdestroy": 1290,
    # phishing_database:匿名页峰 1175 MB(facts-anon-survey,2026-12-22;
    # 域名 + 网址 157 万键行,反查索引 122 万条目)
    "phishing_database": 1175,
}


def resolve_budget_mb(source: str, arg_budget: int | None) -> int:
    """预算解析顺序:env > LIMITS > --budget-mb(源属性透传)> 500。

    LIMITS 优先于源属性:清单是所有者治理面(只许变小,test_mem_ticket.py
    钉),清单内源改预算 = 改清单走评审,不靠源类属性绕过。0 = 关闸。"""
    env = os.environ.get("IP_RADAR_MEM_BUDGET_MB", "").strip()
    if env:
        return int(env)
    if source in LIMITS:
        return LIMITS[source]
    if arg_budget is not None:
        return arg_budget
    return DEFAULT_BUDGET_MB


_STATUS_KEYS = ("RssAnon", "VmRSS", "VmHWM")
_ROLLUP_KEYS = ("Anonymous", "Private_Dirty", "Shared_Dirty")


def _read_kv(path: str, keys: tuple[str, ...]) -> dict[str, int]:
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
        pass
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


def _sampler(root_pid: int, stop: threading.Event, peaks: dict[str, int]) -> None:
    """每 0.5s 采一轮;树值随时间取峰(脏文件页单独记,判线数 K3' 见下)。"""
    while not stop.is_set():
        try:
            tree: set[int] = set()
            for q in _proc_tree(root_pid):
                tree.add(q)
                st = _read_kv(f"/proc/{q}/status", _STATUS_KEYS)
                roll = _read_kv(f"/proc/{q}/smaps_rollup", _ROLLUP_KEYS)
                if not st and not roll:
                    continue
                priv_dirty = roll.get("Private_Dirty", 0)
                shared_dirty = roll.get("Shared_Dirty", 0)
                anon_page = roll.get("Anonymous", st.get("RssAnon", 0))
                # 单进程 K3' = max(匿名页, 私有脏页) + 共享脏页:匿名页与
                # 私有脏页是同一批页的两种属性,取大者不重复算。
                peaks["k3p_kb"] = max(
                    peaks["k3p_kb"], max(anon_page, priv_dirty) + shared_dirty)
                peaks["anon_kb"] = max(peaks["anon_kb"], anon_page)
                peaks["dirty_file_kb"] = max(
                    peaks["dirty_file_kb"], priv_dirty + shared_dirty)
                peaks["rss_kb"] = max(peaks["rss_kb"], st.get("VmRSS", 0))
                peaks["hwm_kb"] = max(peaks["hwm_kb"], st.get("VmHWM", 0))
            peaks["samples"] += 1 if tree else 0
        except Exception:
            pass
        stop.wait(SAMPLE_INTERVAL_S)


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


def run_and_measure(cmd: list[str], *, source: str, segment: str,
                    budget_mb: int, out_path: Path, cwd: Path | None = None,
                    env_extra: dict[str, str] | None = None,
                    timeout_s: int = 0,
                    stdout_file: Path | None = None) -> tuple[int, dict]:
    """跑 cmd 并采样;写小票 JSON;返回 (rc, peaks)。

    stdout_file 给出时被测命令的 stdout+stderr 落该文件(物化脚本的驱动
    段要解析 filename=/has_keys= 等键值行);缺省继承调用方 stdout。

    预算 > 0 且 K3' 峰超预算时,rc 改写为 4(独立超预算码),被测进程
    已自然结束、产物留在原地待人裁(物化脚本据此拒绝生效)。"""
    env = dict(os.environ, **(env_extra or {}))
    peaks = {"anon_kb": 0, "dirty_file_kb": 0, "k3p_kb": 0, "rss_kb": 0,
             "hwm_kb": 0, "samples": 0}
    t0 = time.time()
    out_fh = open(stdout_file, "wb") if stdout_file is not None else None
    proc = subprocess.Popen(cmd, cwd=cwd, env=env,
                            stdout=out_fh or subprocess.DEVNULL,
                            stderr=subprocess.STDOUT,
                            start_new_session=True)
    stop = threading.Event()
    th = threading.Thread(target=_sampler, args=(proc.pid, stop, peaks),
                          daemon=True)
    th.start()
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
    stop.set()
    th.join(timeout=3)
    if out_fh is not None:
        out_fh.close()
    elapsed = round(time.time() - t0, 1)
    over = bool(budget_mb) and peaks["k3p_kb"] > budget_mb * 1024
    child_rc = rc
    if over:
        # 被测命令自己的退出码留档 child_rc;对外只报独立超预算码 4
        # (fail-closed:超预算拒绝生效,即使命令本身也失败了)。
        rc = EXIT_OVER_BUDGET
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


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="包一层命令采样进程树内存峰值,写小票 JSON(#1864)")
    ap.add_argument("--source", required=True, help="源名(进小票)")
    ap.add_argument("--segment", default="driver",
                    help="段名(driver / sentinel,进小票)")
    ap.add_argument("--budget-mb", type=int, default=None,
                    help="预算 MB;缺省按 env > LIMITS > 500 解析;0 = 关闸")
    ap.add_argument("--out", required=True, help="小票 JSON 路径")
    ap.add_argument("--timeout", type=int, default=0, help="秒;0 = 不限")
    ap.add_argument("--stdout-file", default="",
                    help="被测命令 stdout+stderr 落此文件(物化驱动段解析用)")
    ap.add_argument("cmd", nargs=argparse.REMAINDER,
                    help="-- <命令...>")
    args = ap.parse_args(argv)
    if args.cmd and args.cmd[0] == "--":
        args.cmd = args.cmd[1:]
    if not args.cmd:
        ap.error("需要 -- <命令...>")
    budget = resolve_budget_mb(args.source, args.budget_mb)
    rc, peaks = run_and_measure(
        args.cmd, source=args.source, segment=args.segment,
        budget_mb=budget, out_path=Path(args.out), timeout_s=args.timeout,
        stdout_file=Path(args.stdout_file) if args.stdout_file else None)
    mb = peaks["k3p_kb"] / 1024.0
    print(f"[mem_ticket] {args.source}/{args.segment} k3p={mb:.0f}MB "
          f"rss={peaks['rss_kb'] / 1024:.0f}MB budget={budget}MB "
          f"rc={rc} elapsed={peaks['samples'] * SAMPLE_INTERVAL_S:.0f}s"
          + (" OVER-BUDGET" if rc == EXIT_OVER_BUDGET else ""), flush=True)
    return rc


if __name__ == "__main__":
    sys.exit(main())
