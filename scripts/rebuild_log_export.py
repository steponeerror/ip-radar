#!/usr/bin/env python3
"""重建日志导出(只量不改,#2220,父票「提速 100 倍」#2195)。

读 `<数据目录>/rebuild-log.ndjson`(行型与「末尾半行按坏行忽略」的口径
见 backend/ipdb/_rebuild_log.py 模块头;本脚本只读,不 import 其写函数),
把每次重建的三段秒数按源、按天汇总,对照设计稿 §10 刷新线 J8 的
43,200 秒(12 小时)线。

三段口径(任务书 §4.1;ndjson 里只有 build_s / commit_s 两个原始段):
- 建库 = build_s,取主腿(v4;没有 v4 行取 v6,照容器日志 done 行的主腿口径)
- 提交 = commit_s,各族相加
- 其余 = elapsed_s − build_s − commit_s,各族相加,负数按 0 记并计数
  (近似排队 + 准备;download_s 不在 ndjson 里,gaps 如实报缺口)

J8 的「Σ」读法(所有者 2026-12-31 裁 Q4 点头;download 段缺口由 #2242 补):
一天里所有重建的墙钟秒数之和,每次重建的墙钟 = 各族 elapsed_s 的最大值
(两族车道同时从建表起点起跑,取长者,不相加);j8_ok = peak_day_wall_s /
lanes <= 43,200。

两个 ratio(不要混):JSON/MD 的 peak_day_ratio = peak_day_wall_s /
43,200,不除 lanes(任务书 §4.2.5 口径);stdout 的
peak_per_lane_ratio = peak_day_wall_s / lanes / 43,200,是同一峰值
折算到每条车道的 J8 对照。无数据时 j8_ok = None(None ≠ 清白,
AGENTS 原语 2)。

已知偏差:按源表的「其余 Σ」在双族一遍路径会偏大——两行的 build_s
量同一段交错窗口,按 §4.2.2 相加会把另一族在建库的那段墙钟再计一次
(任务书口径问题,J8 用 wall_s 不受影响);待所有者裁是否改口径。

确定性:同输入同参数输出逐字节相同;排序一律按键的字母序/日期序,
不依赖 PYTHONHASHSEED。输出先写 .tmp 再 os.replace。

用法:
    python scripts/rebuild_log_export.py summary --log <ndjson> \
        [--since YYYY-MM-DD] [--until YYYY-MM-DD] [--tz Europe/Berlin] \
        [--lanes 1] --out <json> [--md <md>]
"""
import argparse
import json
import os
import sys
from collections import defaultdict
from datetime import datetime, timedelta, timezone

SCHEMA = "rebuild-log-export-v1"
J8_LIMIT_S = 43200.0

GAPS = [
    "download 段不在 ndjson(只在容器日志 done 行与 rebuild_cost.json;后者每源只有最近一次)",
    "prep 段不是原始字段,是从 elapsed_s 减出来的近似(排队 + 准备混在一起)",
    "rebuild_cost.json 只有每源最近一次,拼不出历史",
]


def _positive_int(v: str) -> int:
    n = int(v)
    if n < 1:
        raise argparse.ArgumentTypeError(f"--lanes 须为正整数,得到 {v!r}")
    return n


def parse_tz(name: str):
    """UTC / IANA 名(zoneinfo)/ +HH:MM 固定偏移;拿不到退 2 并提示。"""
    if name.upper() == "UTC":
        return timezone.utc
    if name.startswith("+") or name.startswith("-"):
        sign = 1 if name[0] == "+" else -1
        body = name[1:]
        hh, _, mm = body.partition(":")
        try:
            return timezone(sign * timedelta(hours=int(hh), minutes=int(mm)))
        except ValueError:
            print(f"rebuild-log-export: 解析不了固定偏移 {name!r}(形如 +01:00;负偏移请写 --tz=-05:00)",
                  file=sys.stderr)
            raise SystemExit(2)
    try:
        import zoneinfo
        return zoneinfo.ZoneInfo(name)
    except Exception:
        print(f"rebuild-log-export: 拿不到时区 {name!r};用 --tz UTC 或 --tz +01:00 这类固定偏移",
              file=sys.stderr)
        raise SystemExit(2)


def local_date(ts: float, tz) -> str:
    return datetime.fromtimestamp(ts, tz).strftime("%Y-%m-%d")


def parse_log(path: str):
    """逐行读;返回 (事件计数, committed 行列表, bad_lines)。空行跳过。"""
    events: dict = defaultdict(int)
    rows: list = []
    bad_lines = 0
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except ValueError:
                bad_lines += 1
                continue
            # 合法 JSON 但非对象(null / 数字)、event 为 null:都是坏行,
            # 不许在 obj.get / dict(sorted(events.items())) 上崩
            if not isinstance(obj, dict) or not isinstance(obj.get("event", "committed"), str):
                bad_lines += 1
                continue
            event = obj.get("event", "committed")
            events[event] += 1
            if event == "committed":
                rows.append(obj)
    return events, rows, bad_lines


def pair_runs(rows: list):
    """committed 行按 (source, run) 归成一次重建。返回 (run dict 列表, skipped_rows, negative_other)。

    每次重建:wall_s = 各族 elapsed_s 最大值;build_s_main = v4 行的
    build_s(无 v4 取 v6);commit_s_total = 各族相加;other_s_total =
    各族 max(0, elapsed − build − commit) 相加;records / keys 取各族
    最大纪元那行的值相加。缺字段的行跳过并计数。
    """
    by_key: dict = defaultdict(list)
    skipped = 0
    for r in rows:
        if not all(k in r for k in ("source", "run", "family", "ts",
                                    "elapsed_s", "build_s", "commit_s")):
            skipped += 1
            continue
        by_key[(r["source"], r["run"])].append(r)
    negative_other = 0
    runs = []
    for (source, _run), fam_rows in by_key.items():
        wall_s = max(r["elapsed_s"] for r in fam_rows)
        v4 = [r for r in fam_rows if r["family"] == 4]
        main_rows = v4 if v4 else fam_rows
        build_s_main = main_rows[0]["build_s"]
        commit_s_total = sum(r["commit_s"] for r in fam_rows)
        other_s_total = 0.0
        for r in fam_rows:
            seg = r["elapsed_s"] - r["build_s"] - r["commit_s"]
            if seg < 0:
                negative_other += 1
                seg = 0.0
            other_s_total += seg
        best: dict = {}
        for r in fam_rows:
            cur = best.get(r["family"])
            if cur is None or r.get("epoch", -1) >= cur.get("epoch", -1):
                best[r["family"]] = r
        records = sum(r.get("records", 0) for r in best.values())
        keys = sum(r.get("keys", 0) for r in best.values())
        ts = max(r["ts"] for r in fam_rows)
        runs.append({
            "source": source,
            "ts": ts,
            "wall_s": wall_s,
            "build_s_main": build_s_main,
            "commit_s_total": commit_s_total,
            "other_s_total": other_s_total,
            "records": records,
            "keys": keys,
        })
    return runs, skipped, negative_other


def summarize(runs: list, tz, since: str, until: str, lanes: int):
    """按源汇总 + 按天分桶 + J8 对照。runs 先按 --since/--until(本地日期)筛。"""
    if since or until:
        kept = []
        for r in runs:
            d = local_date(r["ts"], tz)
            if since and d < since:
                continue
            if until and d > until:
                continue
            kept.append(r)
        runs = kept

    sources: dict = {}
    by_source: dict = defaultdict(list)
    for r in runs:
        by_source[r["source"]].append(r)
    for source, sruns in by_source.items():
        sruns.sort(key=lambda r: (r["ts"], r["wall_s"]))
        intervals = [b["ts"] - a["ts"] for a, b in zip(sruns, sruns[1:])]
        sources[source] = {
            "runs": len(sruns),
            "build_s_total": sum(r["build_s_main"] for r in sruns),
            "commit_s_total": sum(r["commit_s_total"] for r in sruns),
            "other_s_total": sum(r["other_s_total"] for r in sruns),
            "wall_s_total": sum(r["wall_s"] for r in sruns),
            "max_wall_s": max(r["wall_s"] for r in sruns),
            "records_last": sruns[-1]["records"],
            "keys_last": sruns[-1]["keys"],
            "first_ts": sruns[0]["ts"],
            "last_ts": sruns[-1]["ts"],
            "mean_interval_h": (sum(intervals) / len(intervals) / 3600.0) if intervals else 0.0,
        }

    daily: dict = defaultdict(lambda: {"wall_s": 0.0, "busy_s": 0.0, "runs": 0, "sources": set()})
    for r in runs:
        d = local_date(r["ts"], tz)
        daily[d]["wall_s"] += r["wall_s"]
        daily[d]["busy_s"] += r["build_s_main"] + r["commit_s_total"]
        daily[d]["runs"] += 1
        daily[d]["sources"].add(r["source"])
    daily_out = {}
    for d in sorted(daily):
        bucket = daily[d]
        daily_out[d] = {
            "wall_s": bucket["wall_s"],
            "busy_s": bucket["busy_s"],
            "runs": bucket["runs"],
            "sources": len(bucket["sources"]),
        }

    peak_day = max(daily_out, key=lambda d: (daily_out[d]["wall_s"], d)) if daily_out else None
    peak_wall = daily_out[peak_day]["wall_s"] if peak_day else 0.0
    top10 = sorted(sources.items(), key=lambda kv: (-kv[1]["wall_s_total"], kv[0]))[:10]
    return {
        "schema": SCHEMA,
        "runs": len(runs),
        "sources": sources,
        "daily": daily_out,
        "top10_sources_by_wall_s": [s for s, _ in top10],
        "peak_day": peak_day,
        "peak_day_wall_s": peak_wall,
        "peak_day_ratio": (peak_wall / J8_LIMIT_S) if peak_day else 0.0,
        "j8_limit_s": J8_LIMIT_S,
        "lanes": lanes,
        "j8_ok": (peak_wall / lanes <= J8_LIMIT_S) if peak_day else None,
        "gaps": list(GAPS),
    }


def write_md(summary: dict, out_path: str):
    lines = ["# 重建日志导出(只量不改,#2220)", ""]
    lines.append("## 按源(建库 = 主腿 build_s;其余 = elapsed_s − build_s − commit_s,近似)")
    lines.append("")
    lines.append("| 源 | 次数 | 建库 Σs | 提交 Σs | 其余 Σs | 墙钟 Σs | 最长一次 s | 平均间隔 h |")
    lines.append("|---|---|---|---|---|---|---|---|")
    for source in sorted(summary["sources"]):
        s = summary["sources"][source]
        lines.append(
            f"| {source} | {s['runs']} | {s['build_s_total']:.1f} | {s['commit_s_total']:.1f} "
            f"| {s['other_s_total']:.1f} | {s['wall_s_total']:.1f} | {s['max_wall_s']:.1f} "
            f"| {s['mean_interval_h']:.2f} |")
    lines.append("")
    lines.append("## 按日(墙钟 = 各族 elapsed_s 取长者;忙碌 = 建库 + 提交)")
    lines.append("")
    lines.append("| 日期 | 次数 | 墙钟 Σs | 忙碌 Σs | 动过的源数 | 占 43,200 秒的比例 |")
    lines.append("|---|---|---|---|---|---|")
    for d in sorted(summary["daily"]):
        b = summary["daily"][d]
        lines.append(
            f"| {d} | {b['runs']} | {b['wall_s']:.1f} | {b['busy_s']:.1f} "
            f"| {b['sources']} | {b['wall_s'] / J8_LIMIT_S:.3f} |")
    lines.append("")
    lines.append("## 缺口(读数时的口径限制)")
    lines.append("")
    lines.append("| 缺口 |")
    lines.append("|---|")
    for g in summary["gaps"]:
        lines.append(f"| {g} |")
    lines.append("")
    tmp = out_path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))
    os.replace(tmp, out_path)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="重建日志导出(只量不改,#2220)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sp = sub.add_parser("summary", help="按源 / 按天汇总并对照 J8 线")
    sp.add_argument("--log", required=True, help="rebuild-log.ndjson 路径")
    sp.add_argument("--since", default=None, help="起始日期 YYYY-MM-DD(按 --tz 的本地日期)")
    sp.add_argument("--until", default=None, help="结束日期 YYYY-MM-DD(含)")
    sp.add_argument("--tz", default="Europe/Berlin", help="分桶时区:IANA 名 / UTC / +HH:MM")
    sp.add_argument("--lanes", type=_positive_int, default=1, help="重建车道数(J8 折算用)")
    sp.add_argument("--out", required=True, help="输出 JSON 路径")
    sp.add_argument("--md", default=None, help="输出 Markdown 路径(可选)")
    args = ap.parse_args(argv)

    for flag in ("since", "until"):
        v = getattr(args, flag)
        if v is not None:
            try:
                # 严格定宽 %Y-%m-%d:strptime 对 %m/%d 宽松(2026-1-5 也过),
                # 而 summarize 拿原始字符串比字典序,必须归一后再回写(OCR-2238-r2-1)
                setattr(args, flag, datetime.strptime(v, "%Y-%m-%d").strftime("%Y-%m-%d"))
            except ValueError:
                print(f"rebuild-log-export: --{flag} 要 YYYY-MM-DD,得到 {v!r}",
                      file=sys.stderr)
                raise SystemExit(2)

    tz = parse_tz(args.tz)
    events, rows, bad_lines = parse_log(args.log)
    runs, skipped_rows, negative_other = pair_runs(rows)
    summary = summarize(runs, tz, args.since, args.until, args.lanes)
    summary["log"] = args.log
    summary["lines"] = sum(events.values()) + bad_lines
    summary["bad_lines"] = bad_lines
    summary["skipped_rows"] = skipped_rows
    summary["negative_other"] = negative_other
    summary["events"] = dict(sorted(events.items()))

    tmp = args.out + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(summary, f, ensure_ascii=False, sort_keys=True, indent=1)
        f.write("\n")
    os.replace(tmp, args.out)
    if args.md:
        write_md(summary, args.md)

    committed = events.get("committed", 0)
    print(f"rebuild-log-export: lines={summary['lines']} bad_lines={bad_lines} "
          f"committed={committed} download_failed={events.get('download_failed', 0)} "
          f"rebuild_failed={events.get('rebuild_failed', 0)}")
    ratio = (summary["peak_day_wall_s"] / args.lanes / J8_LIMIT_S) if summary["peak_day"] else 0.0
    j8_txt = summary["j8_ok"] if summary["j8_ok"] is not None else "None(无数据)"
    print(f"rebuild-log-export: runs={summary['runs']} sources={len(summary['sources'])} "
          f"peak_day={summary['peak_day']} wall_s={summary['peak_day_wall_s']:.1f} "
          f"peak_per_lane_ratio={ratio:.3f} (墙钟 ÷ lanes {args.lanes} ÷ J8 线 {int(J8_LIMIT_S)} 秒) "
          f"j8_ok={j8_txt}")
    print("rebuild-log-export: gaps " + ";".join(g.split("(")[0].strip() for g in GAPS))
    written = args.out + (" " + args.md if args.md else "")
    print(f"rebuild-log-export: written {written}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
