#!/usr/bin/env python3
"""让路实测量具(#2221 T33,父票 #2195「提速 100 倍」;只量不改)。

量「重建 + 保温 + 扫描同跑时的查询 p50 / p95」:进程内装注册表,固定一批
查询样本(随机公网 IPv4 + 真实命中 IP,命中在前、随机在后),按轮反复计时
查询;五个臂——空载 idle、保温 warm、扫描 scan(步调可配)、重建
rebuild(段表 v4 / v6,--rebuild segtable-v6 走 --family v6)、三件同跑
all;每臂一份 JSON(逐轮 p50 / p95 / p99 /
max + MemAvailable),外加一张汇总表(summary.md)。运行时一行不动
(_warm.py / _scan.py / _registry.py / _segtable.py),读数暴露问题另开票。

现成实现(任务书 §0,2027-01-01 查过):抽样、计时、分位数、内存读数全
复用 bench_query_speed(sample_random_ips / sample_hit_ips / _timed_lookups /
_stats_from_ns / _percentile / _mem_available_mb);装注册表与纪元指纹、
git 头复用 bench_family_baseline._load_registry 口径与 bench_equiv
(_git_head / _epochs_fingerprint);扫描臂驱动 backend/scripts/bench_scan.py
子进程、重建臂 python -m ipdb._segtable 子进程。pytest-benchmark / pyperf
不在依赖表里,自写的只有五个臂的起停 + 轮循环 + 汇总表。

用法(在工作树 backend/ 下跑,PY = backend/.venv/bin/python):
  IP_RADAR_SEGTABLE=1 PYTHONHASHSEED=0 $PY ../scripts/bench_query_yield.py run \
      --data /tmp/2221-T29/data --out /tmp/2221-T33/out --seed 2233 \
      --n-random 300 --n-hit 100 --round-gap-s 0.5 --scan-pace 2 \
      --scan-limit 200000 --rebuild segtable-v4
退出码:0 = 所有臂没截断、子进程都退 0;否则 1。量具不替活动找理由。

口径(任务书 §4):查询 = registry.lookup(ip) 串行,一轮 = 样本每个 IP 查
一次;分位数 = bench_query_speed._percentile(排序后取整下标);量具进程
自设 IP_RADAR_DISK_CACHE_TIER=1(保温臂要它,不影响单查询路径);其余
IP_RADAR_* 开关原样继承并记进 run.json。守卫:--data 是仓内 backend/data
(工作树里跑时连主检出的 backend/data 一起拒)或 --out 在 --data 里面 →
SystemExit(重建臂会写 ptr)。
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import random
import statistics
import subprocess
import sys
import time
from pathlib import Path

_SCRIPTS = Path(__file__).resolve().parent
sys.path.insert(0, str(_SCRIPTS))
_REPO = _SCRIPTS.parent  # 仓根:子进程脚本路径按量具自己的位置解析(parents[1] 会指到 .worktrees,2027-01-02 五臂 rc=2 判例)
sys.path.insert(0, str(_REPO / "backend"))

import bench_query_speed as bqs  # noqa: E402  (复用抽样 / 计时 / 分位数 / 内存读数)
import bench_equiv as be  # noqa: E402  (复用 _git_head / _epochs_fingerprint)

SCHEMA = "bench-query-yield-v1"

ARM_ORDER = ("idle", "warm", "scan", "rebuild", "all")

SUMMARY_HEADER = ("| 臂 | 轮数 | p50 中位 ms | p95 中位 ms | p95 最差轮 ms "
                  "| max ms | MemAvailable 最低 MB | 活动耗时 s | 活动结果 |")


def _load_registry(data) -> object:
    """装真注册表的唯一入口(cmd_run 的 registry=None 缺省路径)。
    测试打这条缝换假注册表(同 bench_family_baseline._load_registry 口径)。"""
    os.environ["IP_RADAR_DATA_DIR"] = str(data)
    from ipdb import _registry as reg
    reg.load_db()
    return reg


# ── 抽样与计时 ─────────────────────────────────────────────────────


def _sample(registry, rng: "object", *, n_random: int,
            n_hit: int) -> tuple[list[str], str]:
    """固定样本:命中在前、随机在后;返回样本与 sha256。"""
    hit, _sources, _fallback = bqs.sample_hit_ips(registry, rng, total=n_hit)
    rand = bqs.sample_random_ips(rng, n_random)
    ips = hit + rand
    sha = hashlib.sha256(json.dumps(ips).encode()).hexdigest()
    return ips, sha


def _round_stats(samples_ns: list[int]) -> dict:
    """bqs._stats_from_ns 加 p95(同一取整下标口径,别换 statistics.quantiles)。"""
    s = sorted(samples_ns)
    ms = [ns / 1e6 for ns in s]
    out = bqs._stats_from_ns(s)
    out["p95_ms"] = round(bqs._percentile(ms, 0.95), 4)
    return out


def _probe_rounds(registry, ips: list[str], *, activity_done,
                  max_min: float = 60.0, round_gap_s: float = 0.5,
                  mem=None, min_rounds: int = 0,
                  extra=None) -> tuple[list[dict], bool]:
    """轮循环:每轮 bqs._timed_lookups → _round_stats,加 t_s(臂开始起的
    秒)与 mem_avail_mb;activity_done() 为真且已满 min_rounds 就停(不满
    就继续探到 min_rounds——保温臂在 base 规模一轮只活 0.92 秒,轮间隔
    0.5 秒下结构上到不了 3 轮,任务书「每臂至少 3 轮」;补探轮在活动结束
    之后计,不代表活动期);超过 max_min 停
    并标 truncated。mem 可注入(测试替身),缺省 bqs._mem_available_mb。
    extra 可注入(bench_members_cap T43 加):每轮计时段结束后恰调一次,
    返回的字典并进该轮 entry——调用在计时段之外,不影响样本。"""
    mem = mem or bqs._mem_available_mb
    t0 = time.monotonic()
    deadline = t0 + max_min * 60.0
    rounds: list[dict] = []
    i = 0
    while True:
        # 活动判据每轮恰问一次(轮前):活动已完成就不开新一轮。
        if activity_done() and len(rounds) >= min_rounds:
            return rounds, False
        ns = bqs._timed_lookups(registry, ips)
        entry = {"i": i, "t_s": round(time.monotonic() - t0, 3),
                 **_round_stats(ns), "mem_avail_mb": mem()}
        if extra is not None:
            entry.update(extra())
        rounds.append(entry)
        i += 1
        if time.monotonic() >= deadline:
            return rounds, True
        if round_gap_s:
            time.sleep(round_gap_s)


# ── 活动(三个小类,同一个面:start / done / stop / report)────────


class NullActivity:
    """空载臂:永远不 done,轮数由 --idle-rounds 定(经 max_min 不截断时
    由调用方按 idle_rounds 掐)。"""

    def start(self) -> None:
        pass

    def done(self) -> bool:
        return False

    def stop(self) -> None:
        pass

    def report(self) -> dict:
        return {}


class WarmActivity:
    """保温臂:公开入口 _warm.start_background()(IP_RADAR_DISK_CACHE_TIER
    恰好 "1" 才开);判一轮结束 = last_round() 的 ended_at 晚于臂开始墙钟
    (T31 §4 口径)。"""

    def __init__(self):
        self._t0: float | None = None
        self._started = False

    def start(self) -> None:
        from ipdb import _warm
        self._t0 = time.time()
        self._started = _warm.start_background()

    def done(self) -> bool:
        from ipdb import _warm
        lr = _warm.last_round()
        return bool(lr) and lr.get("ended_at", 0) > (self._t0 or 0)

    def stop(self) -> None:
        from ipdb import _warm
        _warm.stop()
        _warm.join()

    def report(self) -> dict:
        from ipdb import _warm
        return {"started": self._started, **_warm.last_round()}


class SubprocessActivity:
    """子进程臂(扫描 / 重建):Popen;done = poll() 非 None;stop = 没退
    就 terminate 再等 5 秒、不行 kill;report = 退码 + 末行能解析就解析成
    JSON(bench_scan.py 末尾打一行 JSON)。"""

    def __init__(self, argv: list[str], env: dict | None = None,
                 cwd: str | None = None):
        self._argv = argv
        self._env = env
        self._cwd = cwd
        self._proc: subprocess.Popen | None = None

    def start(self) -> None:
        self._proc = subprocess.Popen(
            self._argv, env=self._env, cwd=self._cwd,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT)

    def done(self) -> bool:
        return self._proc is not None and self._proc.poll() is not None

    def stop(self) -> None:
        p = self._proc
        if p is None or p.poll() is not None:
            return
        p.terminate()
        try:
            p.wait(timeout=5)
        except subprocess.TimeoutExpired:
            p.kill()
            p.wait()

    def report(self) -> dict:
        p = self._proc
        if p is None:
            return {"returncode": None}
        out = b""
        if p.stdout is not None:
            try:
                out = p.stdout.read()
            except Exception:
                out = b""
        rc = p.poll()
        tail_json = None
        lines = [l for l in out.decode(errors="replace").splitlines() if l.strip()]
        if lines:
            try:
                tail_json = json.loads(lines[-1])
            except Exception:
                tail_json = None
        return {"returncode": rc, "tail_json": tail_json,
                "tail_line": (lines[-1][:500] if lines and tail_json is None
                              else None)}


class CompositeActivity:
    """三件同跑(all 臂):三个活动一起 start,done = 三个都 done。"""

    def __init__(self, members: dict):
        self._members = members

    def start(self) -> None:
        for a in self._members.values():
            a.start()

    def done(self) -> bool:
        return all(a.done() for a in self._members.values())

    def stop(self) -> None:
        for a in self._members.values():
            a.stop()

    def report(self) -> dict:
        return {name: a.report() for name, a in self._members.items()}


# ── 臂的拼装 ───────────────────────────────────────────────────────


def scan_argv(data: str, spill: str | None, asof: float | None,
              limit: int | None) -> list[str]:
    """扫描臂子进程命令行(脚本路径按量具自己的位置解析,不依赖 cwd)。"""
    argv = [sys.executable, str(_REPO / "backend" / "scripts" / "bench_scan.py"),
            "--data-dir", str(data)]
    if spill:
        argv += ["--spill-dir", str(spill)]
    if asof is not None:
        argv += ["--asof", str(asof)]
    if limit is not None:
        argv += ["--limit", str(limit)]
    return argv


def scan_env(pace: float, base_env: dict) -> dict:
    """扫描臂环境:步调 IP_RADAR_SCAN_PACE_S(T32)叠在继承环境上。"""
    env = dict(base_env)
    env["IP_RADAR_SCAN_PACE_S"] = str(pace)
    return env


def rebuild_argv(data: str, family: str = "v4",
                 base_env: dict | None = None) -> tuple[list[str], dict]:
    """重建臂(python -m ipdb._segtable --family F --out D)的 argv 与环境
    (IP_RADAR_DATA_DIR=D 指向副本,叠在继承环境上)。"""
    argv = [sys.executable, "-m", "ipdb._segtable",
            "--family", family, "--out", str(data)]
    env = dict(base_env or {})
    env["IP_RADAR_DATA_DIR"] = str(data)
    return argv, env


def _rebuild_family(value: str | None) -> str:
    """--rebuild 取值(segtable-v4 / v4)归一到 ipdb._segtable 的 --family。"""
    if value in (None, "segtable-v4", "v4"):
        return "v4"
    if value in ("segtable-v6", "v6"):
        return "v6"
    raise SystemExit(f"--rebuild 不认识的值 {value}(可选 segtable-v4 / segtable-v6)")


def _scan_activity(data: Path, spill: str | None, asof,
                   scan_pace: float, scan_limit: int | None,
                   base_env: dict) -> SubprocessActivity:
    """扫描臂构造(scan 臂与 all 臂同源,不各抄一份)。"""
    return SubprocessActivity(
        scan_argv(str(data), spill, asof, scan_limit),
        env=scan_env(scan_pace, base_env), cwd=str(_REPO / "backend"))


def _rebuild_activity(data: Path, rebuild_family: str | None,
                      base_env: dict) -> SubprocessActivity:
    """重建臂构造(rebuild 臂与 all 臂同源,不各抄一份)。"""
    argv, env = rebuild_argv(str(data), family=rebuild_family or "v4",
                             base_env=base_env)
    return SubprocessActivity(argv, env=env, cwd=str(_REPO / "backend"))


def _build_activity(arm: str, *, data: Path, spill: str | None, asof,
                    scan_pace: float, scan_limit: int | None,
                    rebuild_family: str | None, base_env: dict):
    if arm == "idle":
        return NullActivity()
    if arm == "warm":
        return WarmActivity()
    if arm == "scan":
        return _scan_activity(data, spill, asof, scan_pace, scan_limit,
                              base_env)
    if arm == "rebuild":
        return _rebuild_activity(data, rebuild_family, base_env)
    if arm == "all":
        return CompositeActivity({
            "warm": WarmActivity(),
            "scan": _scan_activity(data, spill, asof, scan_pace, scan_limit,
                                   base_env),
            "rebuild": _rebuild_activity(data, rebuild_family, base_env),
        })
    raise SystemExit(f"未知臂 {arm}(可选:{','.join(ARM_ORDER)})")


# ── 守卫 ───────────────────────────────────────────────────────────


def _main_repo_root() -> "Path | None":
    """主检出仓根(git rev-parse --git-common-dir 的上一级;工作树里它指
    回主检出,主检出里指向自己)。git 不可用或不在仓里返回 None,守卫退回
    只比 _REPO 自己那份。"""
    try:
        r = subprocess.run(["git", "rev-parse", "--git-common-dir"],
                           cwd=str(_SCRIPTS), capture_output=True, text=True,
                           timeout=10)
    except Exception:
        return None
    if r.returncode != 0 or not r.stdout.strip():
        return None
    p = Path(r.stdout.strip())
    if not p.is_absolute():
        p = _SCRIPTS / p
    return p.resolve().parent


def _refuse(data, out) -> None:
    """重建臂会在数据目录里写新纪元并推进 ptr:仓内 backend/data 拒绝;
    out 在 data 里面同样拒绝(跑数会踩自己的输出)。"""
    d = Path(data).resolve()
    if d == (_REPO / "backend" / "data").resolve():
        raise SystemExit("--data 指向仓内 backend/data:重建臂会写段表 ptr,"
                         "主检出数据目录一个字节不碰")
    main_root = _main_repo_root()
    if main_root is not None and d == (main_root / "backend" / "data").resolve():
        raise SystemExit("--data 指向主检出的 backend/data:量具跑在工作树里"
                         "时 _REPO 只护得住自己那份,主检出同样拒绝")
    o = Path(out).resolve()
    if o == d or d in o.parents:
        raise SystemExit("--out 在 --data 里面:跑数会写数据目录,拒绝")


# ── 汇总表 ─────────────────────────────────────────────────────────


def _activity_cell(arm_doc: dict) -> str:
    if arm_doc["truncated"]:
        return "截断"
    act = arm_doc.get("activity") or {}
    if "returncode" in act:
        rc = act.get("returncode")
        return f"rc={rc}"
    # all 臂是嵌套字典:先看子臂退码,不能拿顶层 started 当 ok(OCR-2332-2)。
    if act and all(isinstance(v, dict) for v in act.values()):
        bad = [v.get("returncode") for v in act.values()
               if v.get("returncode") not in (0, None)]
        return f"rc={bad[0]}" if bad else "ok"
    if act:
        return "ok" if act.get("started", True) else "未起"
    return "—"


def _summary_md(arm_docs: list[dict]) -> str:
    """汇总表列固定;空载臂取后 3 轮的中位(头几轮是首触,不代表热态),
    其余臂取全部轮;同一行各列取同一组轮(OCR-2332-3),「p95 最差轮」=
    同组各轮 p95 的最大值——两列都报。"""
    lines = [SUMMARY_HEADER, "|" + "---|" * 9]
    for doc in arm_docs:
        rounds = doc["rounds"]
        use = rounds[-3:] if doc["arm"] == "idle" and len(rounds) > 3 else rounds
        p50s = [r["p50_ms"] for r in use]
        p95s = [r["p95_ms"] for r in use]
        maxs = [r["max_ms"] for r in use]
        mems = [r["mem_avail_mb"] for r in rounds if r["mem_avail_mb"] is not None]
        lines.append(
            "| {} | {} | {} | {} | {} | {} | {} | {} | {} |".format(
                doc["arm"], len(rounds),
                round(statistics.median(p50s), 4) if p50s else "—",
                round(statistics.median(p95s), 4) if p95s else "—",
                max(p95s) if p95s else "—",
                max(maxs) if maxs else "—",
                min(mems) if mems else "—",
                round(doc.get("wall_s", 0.0), 1),
                _activity_cell(doc)))
    return "\n".join(lines) + "\n"


# ── run ────────────────────────────────────────────────────────────


def _ipradar_env_snapshot() -> dict:
    """运行时快照的 IP_RADAR_* 环境(含 _load_registry 自设的
    IP_RADAR_DATA_DIR,名字里不写「继承」——快照里也有自设键)。"""
    return {k: v for k, v in os.environ.items()
            if k.startswith("IP_RADAR_") and k != "IP_RADAR_DISK_CACHE_TIER"}


def _read_segtable_ptr(data, family: str = "v4") -> "str | None":
    """读 <data>/segtable.<族>.ptr 的当前指向(重建臂推进的纪元在这里);
    族跟 --rebuild 走(v4 / v6),文件不在返回 None(记缺失,不猜)。"""
    p = Path(data) / f"segtable.{family}.ptr"
    try:
        return p.read_text().strip()
    except OSError:
        return None


def cmd_run(data, out, *, arms: str, seed: int, n_random: int, n_hit: int,
            round_gap_s: float, idle_rounds: int, max_min: float,
            scan_pace: float, scan_limit: int | None, rebuild: str | None,
            asof: float | None = None, spill: str | None = None,
            registry=None) -> int:
    """守卫 → 设 IP_RADAR_DISK_CACHE_TIER=1 → 装注册表 → 抽样 → 逐臂跑 →
    写每臂 JSON + run.json + summary.md。退码见模块 docstring。"""
    _refuse(data, out)
    os.environ["IP_RADAR_DISK_CACHE_TIER"] = "1"
    if registry is None:
        registry = _load_registry(data)
    rng = random.Random(seed)
    ips, sample_sha = _sample(registry, rng, n_random=n_random, n_hit=n_hit)
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    epochs_before, epochs_md5_before = be._epochs_fingerprint(registry)
    base_env = dict(os.environ)

    arm_docs: list[dict] = []
    any_truncated = False
    bad_rc = False
    arm_names = [a for a in arms.split(",") if a]
    seg_family = _rebuild_family(rebuild)
    # 臂名先验:轮到才在 _build_activity 里 SystemExit 会白跑前几臂且不落
    # run.json / summary.md(OCR-2332-5)。
    for a in arm_names:
        if a not in ARM_ORDER:
            raise SystemExit(f"未知臂 {a}(可选:{','.join(ARM_ORDER)})")
    ptr_before = _read_segtable_ptr(data, seg_family)
    for arm in arm_names:
        activity = _build_activity(
            arm, data=Path(data), spill=spill, asof=asof,
            scan_pace=scan_pace, scan_limit=scan_limit,
            rebuild_family=seg_family, base_env=base_env)
        started = time.strftime("%Y-%m-%dT%H:%M:%S")
        t0 = time.monotonic()
        activity.start()
        # 空载臂由 --idle-rounds 定轮数:活动判据每轮恰问一次(轮前),
        # 数到 idle_rounds 即停。
        done_count = {"n": 0}

        def _activity_done():
            if arm == "idle":
                done_count["n"] += 1
                return done_count["n"] > max(1, idle_rounds)
            return activity.done()

        # 保温臂补探到 3 轮:base 规模一轮只活 0.92 秒,轮间隔 0.5 秒下
        # 结构上到不了任务书「每臂至少 3 轮」(评审 P2-K;补探轮在活动结束后计)。
        min_rounds = 3 if arm == "warm" else 0
        try:
            rounds, truncated = _probe_rounds(
                registry, ips,
                activity_done=_activity_done,
                max_min=max_min, round_gap_s=round_gap_s,
                min_rounds=min_rounds)
        finally:
            activity.stop()
        report = activity.report()
        doc = {"arm": arm, "started_at": started,
               "wall_s": round(time.monotonic() - t0, 3),
               "truncated": truncated, "activity": report, "rounds": rounds}
        (out / f"{arm}.json").write_text(
            json.dumps(doc, indent=1, ensure_ascii=False) + "\n")
        arm_docs.append(doc)
        if truncated:
            any_truncated = True
        if isinstance(report, dict) and "returncode" in report \
                and report["returncode"] not in (0, None):
            bad_rc = True
        if arm == "all" and isinstance(report, dict):
            for sub in report.values():
                if isinstance(sub, dict) and sub.get("returncode") not in (0, None):
                    bad_rc = True

    epochs_after, epochs_md5_after = be._epochs_fingerprint(registry)
    ptr_after = _read_segtable_ptr(data, seg_family)
    run_doc = {
        "schema": SCHEMA, "kind": "yield-run",
        "created": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "git_head": be._git_head(),
        "data_dir": str(data), "seed": seed,
        "n_random": n_random, "n_hit": n_hit,
        "sample_sha256": sample_sha,
        "round_gap_s": round_gap_s, "idle_rounds": idle_rounds,
        "max_min": max_min, "scan_pace": scan_pace,
        "scan_limit": scan_limit, "rebuild": rebuild,
        "arms": arm_names,
        "ip_radar_env": _ipradar_env_snapshot(),
        "python": sys.version.split()[0],
        "epochs_before": epochs_before, "epochs_md5_before": epochs_md5_before,
        "epochs_after": epochs_after, "epochs_md5_after": epochs_md5_after,
        # 段表纪元推进只写 ptr,_epochs_fingerprint 只走各源 LMDB(P2-D);
        # 族跟 --rebuild 走(评审 P2-A):
        "segtable_ptr_family": seg_family,
        "segtable_ptr_before": ptr_before, "segtable_ptr_after": ptr_after,
        "truncated_any": any_truncated,
    }
    (out / "run.json").write_text(
        json.dumps(run_doc, indent=1, ensure_ascii=False) + "\n")
    (out / "summary.md").write_text(_summary_md(arm_docs))
    print(_summary_md(arm_docs))
    return 1 if (any_truncated or bad_rc) else 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run", help="五臂让路实测")
    r.add_argument("--data", required=True, help="数据目录(T29 副本;只读"
                   "除重建臂写新段表纪元)")
    r.add_argument("--out", required=True, help="结果目录(每臂一个 JSON + "
                   "run.json + summary.md)")
    r.add_argument("--arms", default=",".join(ARM_ORDER))
    r.add_argument("--seed", type=int, default=2233)
    r.add_argument("--n-random", type=int, default=300)
    r.add_argument("--n-hit", type=int, default=100)
    r.add_argument("--round-gap-s", type=float, default=0.5)
    r.add_argument("--idle-rounds", type=int, default=5)
    r.add_argument("--max-min", type=float, default=60.0,
                   help="单臂墙钟保险(分钟),触发即 truncated")
    r.add_argument("--scan-pace", type=float, default=2.0)
    r.add_argument("--scan-limit", type=int, default=None)
    r.add_argument("--rebuild", default="segtable-v4",
                   help="重建臂族(可选 segtable-v4 / segtable-v6,缺省 "
                        "segtable-v4)")
    r.add_argument("--asof", type=float, default=None)
    r.add_argument("--spill", default=None, help="扫描臂 spill 目录")
    a = ap.parse_args(argv)
    return cmd_run(a.data, a.out, arms=a.arms, seed=a.seed,
                   n_random=a.n_random, n_hit=a.n_hit,
                   round_gap_s=a.round_gap_s, idle_rounds=a.idle_rounds,
                   max_min=a.max_min, scan_pace=a.scan_pace,
                   scan_limit=a.scan_limit, rebuild=a.rebuild,
                   asof=a.asof, spill=a.spill)


if __name__ == "__main__":
    raise SystemExit(main())
