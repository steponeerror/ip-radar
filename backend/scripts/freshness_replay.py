"""卡 7「源新鲜度判定收成一个」(#2054)的录放量具:对一个只读数据镜像,
在一串时刻上录制四个新鲜度判定通道的输出(只存哈希),供改代码前后逐字节
比对(design-card7-freshness §7、§7.1;所有者裁决 2026-12-26 Q10:脚本入
git、基线 JSON 放 dev/、改前改后 cmp 无差异)。

做什么:四个通道,每个时刻各录一次,记法照原型
freshness_replay_proto.py(docs 仓 card7-scripts/):
  D = _ops_autoclose.stale_free_sources(全部启用源名, now, registry) → 排序源名列表
  F = _ops_detectors.run_staleness_detector(替身接住 _ops_items.create_item,
      不写真条目库) → [源名, content_age_h, refresh_period_h, stale_days, summary]
  G = _registry.default.source_info(s)(time.time 用 mock 钉住)→ 页面六字段
      + is_stale + last_updated
  C = 按 RefreshScheduler.scan 铺告警快照(fail_* 全 0,reader_error 照 scan
      原式),清空拷贝库的 alert_state 后 _alerts.evaluate → (源, 条件) 中
      stale / frozen 的集合
每通道输出经 digest()(json.dumps sort_keys 后 sha256)落进结果文件:
  {"meta": {sources_enabled, refresh_exempt, mtime_none, grid_full, grid_used,
            t0, sample, limit}, "points": {"<t>": {"D": "<sha256>", ...}}}
meta 只放决定网格与比对结果的输入;耗时与代码版本每次都变,会让改前改后
cmp 必红,只打到日志的 [meta] / [done] 行(自定,design §7.1 清单的偏离,
理由见任务书 #2054 第 1 节)。

怎么跑(cwd = 工作树 backend/,解释器用主检出的 backend/.venv):
  nohup ~/.pi/agent/scripts/memlock.sh --lane <票号> -- \
    <venv>/bin/python scripts/freshness_replay.py \
    --data-dir <镜像目录> --out <结果 json> [--sample N] [--limit N] \
    [--full <目录>] [--self-check <md>] > <日志> 2>&1 &
满网格约 12–15 分钟;--sample/--limit 给自检与试跑。--full <目录> 另落
全量记录 full.jsonl(调试用)。--self-check <md> 先按给定网格录基线,再做
四种人为改动(M1–M4,只重录受影响通道),把「几个时刻不同」写成表落盘;
任何一种报 0 个不同退 1(M1 找不到锚点行时记「不适用(代码已改)」,不算红)。

输出放哪:--out 指定的 json(几十 KB 量级,只含哈希);基线约定放
dev/freshness-replay/(untracked)。日志里的 [meta] / [done] 行供 PR 正文抄读数。

只读纪律:镜像只经符号链接被 stat(alerts.db 除外,单独拷到临时目录,
IP_RADAR_ALERTS_DB 指拷贝;IP_RADAR_DATA_DIR 指临时符号链接农场);
F 的 create_item 用替身接住;不下载、不重构建、不加载任何库。

录不到的东西(design-card7 §7.5,如实列出):
  - 库读失败的分支(录放不造库故障,靠既有测试钉);
  - 告警的失败条件与读取器条件之外的条件(快照 fail_* 全 0,reader_error
    照 scan 原式取;本卡不改这两条);
  - 排期(_due_at、退避梯、入队;退避梯的时刻只作为网格点出现);
  - 唯一 refresh_exempt 源:D 与 C 按代码跳过,G 与 F 照录;
  - 无数据文件的源:四个通道都只录到「空」结果。
"""
import argparse
import hashlib
import inspect
import json
import os
import shutil
import sqlite3
import sys
import tempfile
import time
from contextlib import ExitStack
from pathlib import Path
from unittest import mock

G_KEYS = ("content_age_h", "observed_interval_h", "refresh_period_h",
          "content_unchanged_h", "content_same_fetches", "content_stalled",
          "is_stale", "last_updated")

CHANNELS = ("D", "F", "G", "C")

# M1 的锚点行(#1747 的原形:把 _period_of 换算值当声明周期传进
# stall_threshold_h);U2 落地后这一行被换成声明值直读,找不到 → 不适用。
M1_NEEDLE = 'period_h = getattr(source, "refresh_period_h", None)'
M1_REPLACEMENT = (
    'period_h = _m1_period_of(source.stale_days,'
    ' getattr(source, "refresh_period_h", None)) / 3600.0')


def digest(obj) -> str:
    """通道结果的指纹:json.dumps(sort_keys, ensure_ascii=False) 后 sha256。"""
    return hashlib.sha256(json.dumps(
        obj, sort_keys=True, ensure_ascii=False).encode("utf-8")).hexdigest()


def diff_points(a: dict, b: dict) -> dict:
    """逐时刻、逐通道数差异;输入是两份 points 映射
    {"<t>": {"D": ..., "F": ..., "G": ..., "C": ...}}(值为可比较对象)。
    返回 {通道: {"points_differing": n, "first": 首个不同时刻或 None}}。"""
    res = {}
    for ch in CHANNELS:
        n = 0
        first = None
        for t in a:
            if ch not in a[t] or ch not in b[t]:
                continue
            if a[t][ch] != b[t][ch]:
                n += 1
                if first is None:
                    first = t
        res[ch] = {"points_differing": n, "first": first}
    return res


def time_grid(t0: float, sources, *, read_mtime, period_of,
              observed_interval_h, stall_threshold_h, content_status,
              content_stall_threshold_h, slot_grid) -> list:
    """时刻网格(照原型;量具直接调公式函数算网格,四个通道本身只调产品入口):
    每源 mtime + {1h, 2h, 4h, 8h, 12h, 槽宽, 刷新周期, 2×周期} 各前后 1 秒;
    mtime + 告警线 ±1 秒与线本身;内容首见 + 冻结线 ±1 秒与线本身(T4;
    原型只录 ±1,加中心点是任务书测试计划的显式要求)。全局:镜像时点、
    UTC 零点 ±1 秒(前后各 10 天)、12h 槽边界 ±1 秒(前后各 20 格)。"""
    pts = {t0}
    for s in sources:
        m = read_mtime(s)
        sd = int(getattr(s, "stale_days", 7) or 7)
        decl = getattr(s, "refresh_period_h", None)
        period_s = period_of(sd, decl)
        obs = observed_interval_h(s.name, t0, min_interval_s=sd * 86400 / 4)
        thr = stall_threshold_h(sd, obs, decl)
        unch, _ = content_status(s.name, t0)
        thr_f = content_stall_threshold_h(sd, decl, getattr(s, "content_stall_days", None))
        first_seen = None if unch is None else t0 - unch * 3600.0
        for off in (3600, 7200, 14400, 28800, 43200, slot_grid, period_s, 2 * period_s):
            if m is not None:
                pts.add(m + off - 1)
                pts.add(m + off + 1)
        if m is not None:
            pts.add(m + thr * 3600.0 - 1)
            pts.add(m + thr * 3600.0)
            pts.add(m + thr * 3600.0 + 1)
        if first_seen is not None:
            pts.add(first_seen + thr_f * 3600.0 - 1)
            pts.add(first_seen + thr_f * 3600.0)
            pts.add(first_seen + thr_f * 3600.0 + 1)
    day = 86400
    utc_mid = (t0 // day) * day
    for d in range(-10, 11):
        pts.add(utc_mid + d * day - 1)
        pts.add(utc_mid + d * day + 1)
    slot = int(slot_grid)
    slot_base = (t0 // slot) * slot
    for k in range(-20, 21):
        pts.add(slot_base + k * slot - 1)
        pts.add(slot_base + k * slot + 1)
    return sorted(pts)


def m1_buggy_stale_free_sources(orig, period_of):
    """M1(#1747 原形):把 stale_free_sources 源码里的声明周期直读行换成
    _period_of 换算值。锚点行不在源码里(代码已改)→ 返回 None,由调用方
    记「不适用(代码已改)」,不算 0 个不同的红。"""
    src = inspect.getsource(orig)
    if M1_NEEDLE not in src:
        return None

    def _m1_period_of(stale_days, declared):
        return period_of(stale_days, declared)

    buggy_globals = dict(orig.__globals__)
    buggy_globals["_m1_period_of"] = _m1_period_of
    ns = {}
    exec(compile(src.replace(M1_NEEDLE, M1_REPLACEMENT), "<m1>", "exec"),
         buggy_globals, ns)
    return ns["stale_free_sources"]


class Recorder:
    """四个通道的录制器;全部输出可 json 序列化(D/C 已排序,集合转列表)。"""

    def __init__(self, reg, alerts_db: Path, autoclose, detectors, ops_items,
                 alerts, scheduler, read_mtime):
        self.reg = reg
        self.sources = list(reg.enabled_sources())
        self.names = {s.name for s in self.sources}
        self.db = alerts_db
        self._autoclose = autoclose
        self._detectors = detectors
        self._ops_items = ops_items
        self._alerts = alerts
        self._scheduler = scheduler
        self._read_mtime = read_mtime
        self.t_all = {k: 0.0 for k in CHANNELS}

    def record(self, now: float, channels=CHANNELS, d_fn=None) -> dict:
        out = {}
        marks = [time.perf_counter()]
        if "D" in channels:
            fn = d_fn or self._autoclose.stale_free_sources
            out["D"] = sorted(fn(set(self.names), now=now, registry=self.reg))
        marks.append(time.perf_counter())
        items = []

        def stub(**kw):
            ev = kw["evidence"]
            items.append([kw["source"], ev["content_age_h"], ev["refresh_period_h"],
                          ev["stale_days"], kw["summary"]])

        if "F" in channels:
            with mock.patch.object(self._ops_items, "create_item", stub):
                self._detectors.run_staleness_detector(self.sources, now=now)
            out["F"] = items
        marks.append(time.perf_counter())
        if "G" in channels:
            g = {}
            with mock.patch.object(time, "time", lambda: now):
                for s in self.sources:
                    info = self.reg.source_info(s)
                    h = info.get("health") if isinstance(info.get("health"), dict) else info
                    g[s.name] = {k: h.get(k) for k in G_KEYS}
            out["G"] = g
        marks.append(time.perf_counter())
        if "C" in channels:
            snaps = []
            for s in self.sources:
                if getattr(s, "refresh_exempt", False):
                    continue
                mtime = self._read_mtime(s)
                unchanged_h, same_fetches = self._alerts.content_status(s.name, now)
                ptr = getattr(s, "_mmdb_path", None)
                snaps.append({
                    "name": s.name,
                    "stale_days": s.stale_days,
                    "content_age_h": None if mtime is None else (now - mtime) / 3600.0,
                    "fail_count": 0, "fail_kind": "", "fail_kind_count": 0,
                    "fail_error": "",
                    "refresh_period_h": getattr(s, "refresh_period_h", None),
                    "content_unchanged_h": unchanged_h,
                    "content_same_fetches": same_fetches,
                    "content_stall_days": getattr(s, "content_stall_days", None),
                    "reader_error": ptr is not None and ptr.exists() and not s.health().loaded,
                })
            truncate_alert_state(self.db)
            self._alerts.evaluate(snaps, now)
            out["C"] = read_alert_state(self.db)
        marks.append(time.perf_counter())
        for k, a, b in zip(CHANNELS, marks[0:4], marks[1:5]):
            if k in channels:
                self.t_all[k] += b - a
        return out


def truncate_alert_state(db: Path) -> None:
    con = sqlite3.connect(db)
    try:
        con.execute("DELETE FROM alert_state")
        con.commit()
    finally:
        con.close()


def read_alert_state(db: Path) -> list:
    con = sqlite3.connect(db)
    try:
        return [list(r) for r in con.execute(
            "SELECT source, condition FROM alert_state"
            " WHERE condition IN ('stale','frozen') ORDER BY 1, 2")]
    finally:
        con.close()


def _build_workdir(data_dir: Path, work: Path) -> Path:
    """符号链接农场 + alerts.db 拷贝;alerts.db 必须跳过链接(后拷会穿链接
    写进镜像)。返回拷贝路径。"""
    work.mkdir(parents=True, exist_ok=True)  # main() 传 mkdtemp 已建好的目录
    n = 0
    for entry in sorted(data_dir.iterdir()):
        if entry.name == "alerts.db":
            continue
        os.symlink(entry, work / entry.name)
        n += 1
    alerts_copy = work / "alerts.db"
    shutil.copy2(data_dir / "alerts.db", alerts_copy)
    os.chmod(alerts_copy, 0o644)
    print(f"[setup] symlinked {n} entries -> {work};"
          f" alerts.db copy {alerts_copy.stat().st_size} bytes", flush=True)
    return alerts_copy


def _run_self_check(rec: Recorder, base: dict, grid: list, md_path: str,
                    period_of, detectors, alerts, freshness_mods) -> int:
    """四种人为改动,只重录受影响通道;写读数表,返回退出码(0=都看得出)。"""
    rows = []

    def _diff(channels, patches=(), d_fn=None):
        """patches = [(module, attr, replacement)];只重录受影响通道,与基线的
        每通道指纹逐时刻比对。"""
        mut = {}
        with ExitStack() as stack:
            for mod_obj, attr, replacement in patches:
                stack.enter_context(mock.patch.object(mod_obj, attr, replacement))
            for t in grid:
                got = rec.record(t, channels=channels, d_fn=d_fn)
                mut[repr(t)] = {ch: digest(v) for ch, v in got.items()}
        res = {}
        for ch in channels:
            n = sum(1 for t in grid if mut[repr(t)][ch] != base[repr(t)][ch])
            first = next((repr(t) for t in grid
                          if mut[repr(t)][ch] != base[repr(t)][ch]), None)
            res[ch] = {"points_differing": n, "first": first}
        return res

    # M1:#1747 原形(D 里的声明周期换成 _period_of 换算值)
    buggy = m1_buggy_stale_free_sources(rec._autoclose.stale_free_sources, period_of)
    if buggy is None:
        rows.append(("M1", "#1747 原形:声明周期换成 _period_of 换算值",
                     ["D"], "不适用(代码已改)", "-"))
    else:
        m = _diff(("D",), d_fn=buggy)
        rows.append(("M1", "#1747 原形:声明周期换成 _period_of 换算值", ["D"],
                     m["D"]["points_differing"], repr(m["D"]["first"])))
    # M2:超龄系数 2 → 3(F);U1 之后系数搬到判定模块,两处都找,找哪处用哪处
    fact_mod = next((m for m in freshness_mods if hasattr(m, "STALENESS_FACTOR")), None)
    if fact_mod is None:
        rows.append(("M2", "超龄系数 2 → 3", ["F"], "不适用(未找到系数定义)", "-"))
    else:
        m = _diff(("F",), patches=[(fact_mod, "STALENESS_FACTOR", 3)])
        rows.append(("M2", "超龄系数 2 → 3", ["F"],
                     m["F"]["points_differing"], repr(m["F"]["first"])))
    # M3:告警线 ×1.000001(D、C)
    orig_thr = alerts.stall_threshold_h
    m = _diff(("D", "C"), patches=[(
        alerts, "stall_threshold_h",
        lambda sd, obs, p=None: orig_thr(sd, obs, p) * 1.000001)])
    rows.append(("M3", "告警线 × 1.000001", ["D", "C"],
                 " / ".join(str(m[ch]["points_differing"]) for ch in ("D", "C")),
                 " / ".join(repr(m[ch]["first"]) for ch in ("D", "C"))))
    # M4:冻结线 ×1.000001(G、C)
    orig_frozen = alerts.content_stall_threshold_h
    m = _diff(("G", "C"), patches=[(
        alerts, "content_stall_threshold_h",
        lambda sd, p, d: orig_frozen(sd, p, d) * 1.000001)])
    rows.append(("M4", "冻结线 × 1.000001", ["G", "C"],
                 " / ".join(str(m[ch]["points_differing"]) for ch in ("G", "C")),
                 " / ".join(repr(m[ch]["first"]) for ch in ("G", "C"))))

    lines = [
        "# freshness_replay 自检读数(#2054 卡 7 U0)",
        "",
        "| 改动 | 改的是什么 | 通道 | 时刻不同数 | 第一个不同时刻 |",
        "|---|---|---|---|---|",
    ]
    for rid, what, chs, counts, firsts in rows:
        lines.append(f"| {rid} | {what} | {' / '.join(chs)} | {counts} | {firsts} |")
    Path(md_path).write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("[selfcheck]", json.dumps(
        [{"id": r[0], "channels": r[2], "differing": r[3]} for r in rows],
        ensure_ascii=False), flush=True)
    bad = [r for r in rows if isinstance(r[3], int) and r[3] == 0]
    return 1 if bad else 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        description="卡 7 新鲜度录放量具(#2054):只读镜像上的四通道时刻网格录制,"
                    "详见模块 docstring。")
    ap.add_argument("--data-dir", required=True, help="只读数据镜像目录")
    ap.add_argument("--out", required=True, help="结果 json(只含哈希 + meta)")
    ap.add_argument("--sample", type=int, default=0, help=">1: 每 K 个时刻取 1 个")
    ap.add_argument("--limit", type=int, default=0, help=">0: 只取前 N 个时刻")
    ap.add_argument("--full", default="", help="另落全量记录的目录(调试用)")
    ap.add_argument("--self-check", default="", help="自检读数表的输出 md 路径")
    args = ap.parse_args(argv)

    backend_dir = Path(__file__).resolve().parents[1]
    if str(backend_dir) not in sys.path:
        sys.path.insert(0, str(backend_dir))
    data_dir = Path(args.data_dir)
    work = Path(tempfile.mkdtemp(prefix="2054-card7-u0-replay-"))
    alerts_copy = _build_workdir(data_dir, work)
    os.environ["IP_RADAR_DATA_DIR"] = str(work)
    os.environ["IP_RADAR_ALERTS_DB"] = str(alerts_copy)

    try:
        from ipdb import _alerts, _ops_autoclose, _ops_detectors, _ops_items
        from ipdb import _registry, _scheduler
        from ipdb._scheduler import RefreshScheduler, _period_of
        try:
            from ipdb._sources import _freshness as _freshness_mod
        except ImportError:
            _freshness_mod = None
    except BaseException:
        shutil.rmtree(work, ignore_errors=True)
        raise

    rec = Recorder(_registry.default, alerts_copy, _ops_autoclose,
                   _ops_detectors, _ops_items, _alerts, _scheduler,
                   RefreshScheduler._read_mtime)
    t0 = os.stat(data_dir / "alerts.db").st_mtime
    grid = time_grid(
        t0, rec.sources,
        read_mtime=RefreshScheduler._read_mtime,
        period_of=_period_of,
        observed_interval_h=_alerts.observed_interval_h,
        stall_threshold_h=_alerts.stall_threshold_h,
        content_status=_alerts.content_status,
        content_stall_threshold_h=_alerts.content_stall_threshold_h,
        slot_grid=_scheduler.SLOT_GRID)
    meta = {
        "sources_enabled": len(rec.sources),
        "refresh_exempt": sum(1 for s in rec.sources
                              if getattr(s, "refresh_exempt", False)),
        "mtime_none": sum(1 for s in rec.sources
                          if RefreshScheduler._read_mtime(s) is None),
        "grid_full": len(grid),
        "t0": t0,
        "sample": args.sample,
        "limit": args.limit,
    }
    if args.sample > 1:
        grid = grid[::args.sample]
    if args.limit > 0:
        grid = grid[:args.limit]
    meta["grid_used"] = len(grid)
    print("[meta]", json.dumps(meta), flush=True)

    full_fh = None
    if args.full:
        full_dir = Path(args.full)
        full_dir.mkdir(parents=True, exist_ok=True)
        full_fh = (full_dir / "full.jsonl").open("w", encoding="utf-8")

    base = {}
    wall0 = time.perf_counter()
    for i, now in enumerate(grid):
        raw = rec.record(now)
        base[repr(now)] = {ch: digest(v) for ch, v in raw.items()}
        if full_fh is not None:
            full_fh.write(json.dumps({"t": repr(now), **raw},
                                     sort_keys=True, ensure_ascii=False) + "\n")
        if (i + 1) % 50 == 0:
            print(f"[base] {i + 1}/{len(grid)}"
                  f" elapsed {time.perf_counter() - wall0:.1f}s", flush=True)
    if full_fh is not None:
        full_fh.close()
    wall = time.perf_counter() - wall0
    out = {"meta": meta,
           "points": {t: base[t] for t in sorted(base, key=float)}}
    Path(args.out).write_text(json.dumps(out, sort_keys=True, indent=0),
                              encoding="utf-8")
    print("[out]", args.out, f"bytes={Path(args.out).stat().st_size}", flush=True)
    print("[done]", json.dumps({
        "wall_s": round(wall, 2),
        "per_point_ms": {k: round(v / len(grid) * 1000, 2)
                         for k, v in rec.t_all.items()},
    }), flush=True)

    if not args.self_check:
        shutil.rmtree(work, ignore_errors=True)
        return 0
    rc = _run_self_check(
        rec, base, grid, args.self_check, _period_of, _ops_detectors,
        _alerts, [m for m in (_ops_detectors, _freshness_mod) if m is not None])
    shutil.rmtree(work, ignore_errors=True)
    return rc


if __name__ == "__main__":
    sys.exit(main())
