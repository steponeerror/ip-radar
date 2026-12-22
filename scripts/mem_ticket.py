#!/usr/bin/env python3
"""mem_ticket.py — 每源物化内存量具(#1864,设计稿 docs/reports/2026-12-20-batch-1200/design-mem-budget-500.md §1.4)。

包一层任意命令,采样它的整棵进程树(子进程算在内),量三个峰加耗时与
退出前 VmHWM,写一份「小票」JSON:

  python3 scripts/mem_ticket.py --source <名> --budget-mb 500 \
      --out <小票路径> -- <命令...>

判线数(rulings.md Q1,所有者 2026-12-22 裁) = **K3' = 匿名页 + 脏页取大**
(不可回收内存;内核把匿名页计入 Private_Dirty,故取大不重复算;RSS 照量
照记、只进台账,1975 MB 硬线口径不动)。

采样口径(缺省自适应周期:起跑头 2 秒 0.1s 密采、之后 0.5s 一轮;
IP_RADAR_MEM_TICKET_INTERVAL_S 可覆盖为固定周期。密采的理由:小源
重建全程只有 0.2–0.8s,固定 0.5s 周期凑不满两轮有效采样会把健康小源
判成 rc=5 拒生效(#1868 第四轮 P1-C);密采取 0.1s 不取更密,是任务
矩阵的判据线——0.1s 级舜退外壳要判「未量」,0.2s 级真小源要量到):
  - 每进程读 /proc/<pid>/status(RssAnon / VmRSS / VmHWM)与
    /proc/<pid>/smaps_rollup(Anonymous / Private_Dirty / Shared_Dirty);
  - 单进程 K3' = max(Anonymous, Private_Dirty) + Shared_Dirty
    (匿名页与私有脏页是同一批页的两种属性,取大者不重复算;
    Anonymous 不含进程间共享映射,补上共享脏页);
  - 树值 = 树内**单进程最大**(不跨进程求和:求和会把 fork 后写时复制的
    共享匿名页算两遍,#1868 P2-1;当前重建路径无多进程,哪天有源用 worker
    再裁求和口径);三个峰(RSS / K3')随时间取最大,VmHWM 取树内单进程最大。

退出码:被测命令原样透传;新增两个独立码(与哨兵红的 rc=1 分开,rulings Q8):
  **4 = 超预算**(K3' 峰 > 预算);**5 = 量不到**(预算 > 0 时有效采样
  不足 MIN_EFFECTIVE_SAMPLES 轮,或采到进程却读不到 smaps_rollup → K3'
  证据不全;无证据即无话,判红中止,#1868 P1-2 / P1-A。预算 0 = 关闸,
  量不到不判红,普查量读数用,小票仍如实记 proc_samples 供台账判「未量」)。
  预算解析顺序:
IP_RADAR_MEM_BUDGET_MB 环境变量 > 超线清单 LIMITS(存量越线源,治理纪律
见下)> --budget-mb(源类属性 mem_budget_mb 透传)> 500(缺省)。预算
0 = 关闸(全池普查对越线存量源量读数用,不判红)。

超线清单 LIMITS:存量越线源的显式上限(初值 = 匿名页轮读数向上取整,
facts-anon-survey 2026-12-22;注释带票号 #1864)。K3' 口径(匿名页与私有
脏页取大再加共享脏页)12-23 重测现读高于这两行(phishdestroy 1498 /
phishing_database 1484,向上取整 1498 / 1485,#1868 第四轮 P2-2),清单值
是否改按 K3' 口径待人裁——在此之前这两源每次物化都会 rc=4 被拒生效,
处置 = #1865 第②步已合入(cd26ab4b0),重测读数见文档仓
pool-table-1868.md,不是豁免。

小票 JSON 字段:source / segment / budget_mb / code_version(git 短 sha)/
ts / rc / elapsed_s / peaks{anon_kb, dirty_kb(参考,= Private_Dirty +
Shared_Dirty;内核把匿名页计入 Private_Dirty,不是纯文件页分量), k3p_kb,
rss_kb, hwm_kb, samples, proc_samples(有效采样轮数,判据见
MIN_EFFECTIVE_SAMPLES), degraded} / over。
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
EXIT_UNMEASURED = 5   # 量不到(有效采样不足或 smaps_rollup 读不到):fail-closed
DEFAULT_BUDGET_MB = 500
# 「量到」的有效采样下限(#1868 P1-A):单轮采样只能证明「起跑瞬间树里有
# 进程」——外壳 bash(或舜间退出的包装进程)活不过一个采样周期就会被算成
# 一次读数,全池普查 17 个小源因此出现过 samples=1 / RSS 5 MB 的假读数。
# N=2:同一进程在相邻两轮(≥0.5s 区间)都被读到内存数据,才证明被测工作
# 存活并被持续观察到,峰值才可能是工作段的峰。缺省自适应周期(头 2 秒
# 0.1s 密采)下凑满两轮的代价 ≈ 存活跨 3 个采样点 ≈ 0.11s——小源重建
# 0.2–0.5s 是常态、量得到(第四轮 P1-C 任务矩阵:0.1s 判未量、0.3s 起
# 量到),0.1s 级舜退外壳仍判 rc=5;预算 0(普查)不判红,台账按
# proc_samples < 2 记「未量」。
MIN_EFFECTIVE_SAMPLES = 2

# 超线清单 LIMITS:存量越线源的显式上限(初值 = 匿名页轮读数向上取整,
# facts-anon-survey 2026-12-22;注释带票号 #1864)。K3' 口径(匿名页与
# 私有脏页取大再加共享脏页)12-23 重测现读高于这两行(phishdestroy 1498 /
# phishing_database 1484,向上取整 1498 / 1485,#1868 第四轮 P2-2):
# 清单值是否改按 K3' 口径待人裁——在此之前这两源每次物化都会 rc=4 被拒
# 生效,处置 = #1865 第②步已合入(cd26ab4b0),重测读数见文档仓
# pool-table-1868.md,不是豁免。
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


def _sampler(root_pid: int, stop: threading.Event, peaks: dict[str, int],
             interval_s: float | None) -> None:
    """周期采样;树值随时间取峰(脏页参考分量单独记,判线数 K3' 见下)。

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

    # proc_samples(#1868 P1-A)= 「读到过内存数据的进程在相邻两轮都活着」
    # 的轮数:本轮读到的 pid 与上一轮读到的 pid 有交集才计一轮。外壳 /
    # 舜间包装进程活不过两轮,单次采样不算量到(MIN_EFFECTIVE_SAMPLES
    # 同注)。
    prev_read: set[int] = set()
    while not stop.is_set():
        try:
            tree: set[int] = set()
            read_pids: set[int] = set()
            for q in _proc_tree(root_pid):
                tree.add(q)
                st = _read_kv(f"/proc/{q}/status", _STATUS_KEYS)
                roll = _read_kv(f"/proc/{q}/smaps_rollup", _ROLLUP_KEYS)
                if roll is not None:
                    # 成功读到过一次就算全有证据;进程退出舜间的不动读
                    # (文件消失 → OSError)不算 degraded,否则每轮收尾
                    # 都会误报(#1868 实测)。
                    peaks["rollup_seen"] = 1
                if not st and not roll:
                    continue
                read_pids.add(q)
                roll = roll or {}
                priv_dirty = roll.get("Private_Dirty", 0)
                shared_dirty = roll.get("Shared_Dirty", 0)
                anon_page = roll.get("Anonymous", (st or {}).get("RssAnon", 0))
                # 单进程 K3' = max(匿名页, 私有脏页) + 共享脏页:匿名页与
                # 私有脏页是同一批页的两种属性,取大者不重复算。
                peaks["k3p_kb"] = max(
                    peaks["k3p_kb"], max(anon_page, priv_dirty) + shared_dirty)
                peaks["anon_kb"] = max(peaks["anon_kb"], anon_page)
                # 脏页参考分量 = Private_Dirty + Shared_Dirty;内核把匿名页
                # 计入 Private_Dirty,这不是纯文件页分量(真文件页 ≈
                # dirty_kb − anon_kb,#1868 P1-4 列名订正)。
                peaks["dirty_kb"] = max(
                    peaks["dirty_kb"], priv_dirty + shared_dirty)
                peaks["rss_kb"] = max(peaks["rss_kb"], (st or {}).get("VmRSS", 0))
                peaks["hwm_kb"] = max(peaks["hwm_kb"], (st or {}).get("VmHWM", 0))
            peaks["samples"] += 1 if tree else 0
            # 有效采样:与上一轮读到的进程有交集才算(见函数头注)。
            if read_pids & prev_read:
                peaks["proc_samples"] += 1
            prev_read = read_pids
        except Exception:
            pass
        stop.wait(_wait_s())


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


def _gate_rc(rc: int, peaks: dict, budget_mb: int) -> int:
    """判线(fail-closed,#1868 P1-2 / P1-A):预算 > 0 时量不到 = 中止——
    有效采样不足(proc_samples < MIN_EFFECTIVE_SAMPLES:零采样,或只采到
    起跑前外壳进程的单次采样)或 degraded(整轮都没成功读到过
    smaps_rollup,K3' 证据不全)→ 独立码 5;超预算 → 独立码 4;否则
    rc 原样透传。预算 0(关闸/普查)不判,量具读不到也放行。"""
    if not budget_mb:
        return rc
    if (peaks.get("proc_samples", 0) < MIN_EFFECTIVE_SAMPLES
            or peaks.get("degraded")):
        return EXIT_UNMEASURED
    if peaks["k3p_kb"] > budget_mb * 1024:
        return EXIT_OVER_BUDGET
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

    预算 > 0 且 K3' 峰超预算时,rc 改写为 4(独立超预算码),被测进程
    已自然结束、产物留在原地待人裁(物化脚本据此拒绝生效);预算 > 0
    且量不到(有效采样不足或 smaps_rollup 读不到)时,rc 改写为 5(独立
    「未量到」码,#1868 P1-2 / P1-A:无证据即无话,量具自身失败 = 中止)。"""
    env = dict(os.environ, **(env_extra or {}))
    # interval_s 显式给定优先;否则 env 覆盖档,再否则 None = 自适应缺省。
    interval = interval_s if interval_s is not None else sample_interval_s()
    peaks = {"anon_kb": 0, "dirty_kb": 0, "k3p_kb": 0, "rss_kb": 0,
             "hwm_kb": 0, "samples": 0, "proc_samples": 0,
             "rollup_seen": 0, "degraded": 0}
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
    # degraded(#1868 P1-2):采到进程但整轮一次 smaps_rollup 都没读到过 →
    # K3' 证据不全(只剩 RssAnon 兜底),预算 > 0 时判 rc=5。舜间读失败
    # 不算(见 _sampler 内注)。proc_samples 语义见 MIN_EFFECTIVE_SAMPLES
    # (#1868 P1-A:外壳进程单次采样不算量到)。
    if peaks["samples"] and not peaks["rollup_seen"]:
        peaks["degraded"] = 1
    over = bool(budget_mb) and peaks["k3p_kb"] > budget_mb * 1024
    child_rc = rc
    # _gate_rc:量不到(rc=5)优先于超预算(rc=4);被测命令自己的退出码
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
        verdict = (f" UNMEASURED(有效采样 {peaks['proc_samples']} 轮不足"
                   f" {MIN_EFFECTIVE_SAMPLES},或 smaps_rollup 读不到;"
                   "无证据即无话,fail-closed #1868 P1-2/P1-A)")
    print(f"[mem_ticket] {args.source}/{args.segment} k3p={mb:.0f}MB "
          f"rss={peaks['rss_kb'] / 1024:.0f}MB budget={budget}MB "
          f"rc={rc} elapsed={peaks.get('elapsed_s', 0):.1f}s"
          + verdict, flush=True)
    return rc


if __name__ == "__main__":
    sys.exit(main())
