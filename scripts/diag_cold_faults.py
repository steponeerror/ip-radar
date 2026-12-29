#!/usr/bin/env python3
"""冷缺页分解诊断(#2195 P1 原型,只量不改产品代码)。

回答三个问题(#2195「提速 100 倍」伞票):
1. 一次冷查询的缺页落在哪些库(per-store);
2. 一次冷查询里每个源各贡献多少主缺页(attribute);
3. 把最缺页的几个库常驻(整读进页缓存且不 DONTNEED)后,
   冷查询还剩多少(pin)。

只读:开 `_registry.load_db()` 读侧挂载,查询走 `_registry.lookup(ip)`
(不走 `_batch_pool` 的 LRU),绝不调 rebuild / download / 源加载。
冷态靠 `_drop_page_cache`(fadvise DONTNEED)逐页缓存;DONTNEED 清不
干净是已知的服务器事实(facts-server-profile 的 valid=false),读数
旁都带 mincore 常驻比例,如实记录。

复用 bench_query_speed 的现成实现(现成实现闸:抽样、mincore、
IO 快照、DONTNEED 都不重写),引用方式照抄 bench_equiv.py。

用法(工作树根,backend/.venv 解释器):
  python scripts/diag_cold_faults.py <子命令> --data <数据目录> --out <JSON 路径>
子命令:per-store / attribute / pin(--help 看各自参数)。
"""
from __future__ import annotations

import argparse
import json
import os
import random
import resource
import sys
import time
from pathlib import Path

_SCRIPTS = Path(__file__).resolve().parent
sys.path.insert(0, str(_SCRIPTS))
_BACKEND = _SCRIPTS.parent / "backend"
sys.path.insert(0, str(_BACKEND))

import bench_query_speed as bqs  # noqa: E402  (复用抽样/mincore/IO/DONTNEED)

SCHEMA = "diag-cold-faults-v1"

DEFAULT_STORES = ("geolite_city.mmdb,dbip_city.csv.gz,ipinfo_lite.csv,"  # noqa: E501
                  "rir_org,rir_delegated,sapics_origin_asn.csv,firehol,"  # noqa: E501
                  "stopforumspam.csv")  # noqa: E501  # 任务书原文;匹配时剥掉文件扩展名归一成注册表源名


# ── 公共小件 ─────────────────────────────────────────────────────


def _load_registry(data_dir: Path):
    os.environ["IP_RADAR_DATA_DIR"] = str(data_dir)
    from ipdb import _registry as reg
    reg.load_db()
    return reg


def _enabled_sources(reg):
    return sorted(reg.enabled_sources(), key=lambda s: s.name)


def _source_mdb(source) -> Path | None:
    """一个源的 v4 活动 data.mdb;取不到(非 LMDB / 没建库)回 None。"""
    from ipdb._sources._lmdb import active_v4_data_files
    got = active_v4_data_files([source])
    return got[0][0] if got else None


def _all_v4_mdbs(reg) -> dict[str, Path]:
    out = {}
    for s in _enabled_sources(reg):
        p = _source_mdb(s)
        if p is not None:
            out[s.name] = p
    return out


def _pctl(vals: list[float], q: float) -> float | None:
    if not vals:
        return None
    return round(bqs._percentile(sorted(vals), q), 4)


def _mean(vals: list[float]) -> float | None:
    return round(sum(vals) / len(vals), 4) if vals else None


def _write(out: Path, doc: dict, table_lines: list[str]) -> None:
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(doc, ensure_ascii=False, indent=2) + "\n")
    md = out.with_suffix(".md")
    md.write_text("\n".join(table_lines) + "\n")
    print(f"written: {out}")
    print(f"written: {md}")


def _member_ips(source, rng: random.Random, want: int,
                scan: int = 2000) -> list[str]:
    """抽随机公网地址、筛出该源 query 命中的前 want 个(命中不了就少回)。"""
    ips = bqs.sample_random_ips(rng, scan)
    hits: list[str] = []
    for ip in ips:
        try:
            if bool(source.query(ip)):
                hits.append(ip)
        except Exception:
            continue
        if len(hits) >= want:
            break
    return hits


def _timed_lookup(reg, ip: str, drop_paths: list[Path],
                  resident_paths: list[Path]) -> dict:
    """单地址冷查计时:DONTNEED → 记常驻比例 → 快照 → lookup → 快照。"""
    bqs._drop_page_cache(drop_paths)
    res = bqs._resident_stats(resident_paths)
    io0 = bqs._io_snapshot()
    t0 = time.perf_counter_ns()
    reg.lookup(ip)
    ms = (time.perf_counter_ns() - t0) / 1e6
    io1 = bqs._io_snapshot()
    return {
        "ip": ip,
        "ms": round(ms, 4),
        "majflt": io1["majflt"] - io0["majflt"],
        "minflt": io1["minflt"] - io0["minflt"],
        "read_bytes": ((io1.get("read_bytes") - io0.get("read_bytes"))
                       if io0.get("read_bytes") is not None
                       and io1.get("read_bytes") is not None else None),
        "resident_ratio_before": res["resident_ratio"],
    }


def _rows_table(title: str, rows: list[dict], env_note: str = "") -> list[str]:
    head = ("| store | condition | n | p50_ms | p95_ms | majflt_mean "
            "| ms_per_majflt | read_bytes_mean | resident_ratio_before_mean |")
    lines = [f"# {title}", ""]
    if env_note:
        lines += [env_note, ""]
    lines += [head, "|---|---|---|---|---|---|---|---|---|"]
    for r in rows:
        lines.append(
            "| {store} | {condition} | {n} | {p50_ms} | {p95_ms} "
            "| {majflt_mean} | {ms_per_majflt} | {read_bytes_mean} "
            "| {resident_ratio_before_mean} |".format(**r))
    return lines


def _summarize(rows: list[dict]) -> list[dict]:
    out = []
    for r in rows:
        out.append({
            "store": r["store"],
            "condition": r["condition"],
            "n": len(r["samples"]),
            "p50_ms": _pctl([s["ms"] for s in r["samples"]], 0.50),
            "p95_ms": _pctl([s["ms"] for s in r["samples"]], 0.95),
            "majflt_mean": _mean([float(s["majflt"]) for s in r["samples"]]),
            "ms_per_majflt": None,
            "read_bytes_mean": _mean(
                [float(s["read_bytes"]) for s in r["samples"]
                 if s["read_bytes"] is not None]),
            "resident_ratio_before_mean": _mean(
                [s["resident_ratio_before"] for s in r["samples"]
                 if s["resident_ratio_before"] is not None]),
        })
    for r, raw in zip(out, rows):
        if r["majflt_mean"]:
            r["ms_per_majflt"] = round(r["p50_ms"] / r["majflt_mean"], 4)
        r["samples"] = raw["samples"]  # 原始逐地址数保留进 JSON
    return out


# ── per-store ────────────────────────────────────────────────────


def _normalize_store(name: str) -> str:
    """任务书给的缺省清单带文件扩展名(geolite_city.mmdb 这类),注册表
    源名不带;匹配前剥掉扩展名,两种写法都能对上。"""
    for suf in (".csv.gz", ".csv", ".mmdb"):
        if name.endswith(suf):
            return name[: -len(suf)]
    return name


def _resolve_names(names, known: dict | set) -> list[str]:
    """源名归一 + 校验(review-old-protos-r2 #2201 P2):剥扩展名后必须
    在已知集合里,否则报错退出并列出已知名——不校验会无声退化成全冷,
    JSON 的 keep 还原样写着,读者会当成钉住后的归因。"""
    known_set = set(known)
    out = []
    for n in names:
        canon = _normalize_store(n.strip())
        if canon not in known_set:
            raise SystemExit(
                f"未知源名 {n!r}(归一为 {canon!r});已知名: "
                + ", ".join(sorted(known_set)))
        out.append(canon)
    return out


def cmd_per_store(args) -> int:
    reg = _load_registry(args.data)
    by_name = {s.name: s for s in _enabled_sources(reg)}
    rng = random.Random(args.seed)
    rows: list[dict] = []
    skipped: list[dict] = []
    for name in [s.strip() for s in args.stores.split(",") if s.strip()]:
        source = by_name.get(_normalize_store(name))
        mdb = _source_mdb(source) if source is not None else None
        if mdb is None:
            skipped.append({"store": name, "reason": "无数据(非 LMDB 或没建库)"})
            continue
        n_warm = min(args.n_warm, args.n)
        hits = _member_ips(source, rng, args.n + n_warm)
        if len(hits) < args.n:
            skipped.append({"store": name,
                            "reason": f"成员地址不够({len(hits)} < {args.n})"})
            continue
        cond_a_ips = hits[:args.n]
        cond_b_ips = hits[args.n:args.n + n_warm]
        a_samples = [_timed_lookup(reg, ip, [mdb], [mdb])
                     for ip in cond_a_ips]
        # 条件乙:整读后 DONTNEED,只给服务商 SSD 缓存层留副本;查之前
        # 页缓存确实是冷的,逐地址记常驻比例证明。
        bqs._drop_page_cache([mdb])
        from ipdb import _warm
        warmed = _warm.warm_files([mdb])
        b_samples = [_timed_lookup(reg, ip, [], [mdb])
                     for ip in cond_b_ips]
        rows.append({"store": name, "condition": "cold-drop", "samples": a_samples})
        rows.append({"store": name, "condition": "cold-warm+drop",
                     "samples": b_samples,
                     "warm_files": warmed[:2] if warmed else None})
    out_rows = _summarize(rows)
    doc = {"schema": SCHEMA, "cmd": "per-store", "seed": args.seed,
           "data": str(args.data), "rows": out_rows, "skipped": skipped}
    note = "冷态数旁的 resident_ratio_before_mean 是查前 mincore 常驻比例"
    _write(args.out, doc, _rows_table("per-store(逐库冷查缺页)", out_rows, note))
    for s in skipped:
        print(f"skip: {s['store']}: {s['reason']}")
    return 0


# ── attribute ────────────────────────────────────────────────────


def _patch_queries(sources, acc: dict):
    """逐源实例套 query 包装器(实例属性遮蔽类方法,子类覆写的 query 也
    记得到);返回还原函数。缺页取 RUSAGE_SELF 的 ru_majflt 差。"""
    patched = []
    for s in sources:
        orig = s.query

        def wrapped(ip, _orig=orig, _name=s.name):
            t0 = time.perf_counter_ns()
            f0 = resource.getrusage(resource.RUSAGE_SELF).ru_majflt
            try:
                return _orig(ip)
            finally:
                f1 = resource.getrusage(resource.RUSAGE_SELF).ru_majflt
                rec = acc.setdefault(_name, {"asks": 0, "majflt": 0,
                                             "ms": 0.0})
                rec["asks"] += 1
                rec["majflt"] += f1 - f0
                rec["ms"] += (time.perf_counter_ns() - t0) / 1e6
        s.query = wrapped  # type: ignore[method-assign]
        patched.append((s, orig))
    return patched


def _drop_for(mdbs: dict[str, Path], keep) -> list[Path]:
    """keep 里点名的源不做查前 DONTNEED(钉住常驻时用);其余全清。
    OCR-2201-1:--keep 原先根本没接进 run_attribute,形同虚设。"""
    keep_set = set(keep or ())
    return [p for name, p in mdbs.items() if name not in keep_set]


def _attribute_once(reg, ips: list[str], drop_paths: list[Path],
                    all_paths: list[Path]) -> dict:
    acc: dict = {}
    sources = _enabled_sources(reg)
    patched = _patch_queries(sources, acc)
    per_ip: list[dict] = []
    try:
        for ip in ips:
            r = _timed_lookup(reg, ip, drop_paths, all_paths)
            r["per_source"] = {k: dict(v) for k, v in acc.items()}
            # 上一地址的累计已带走,清零重新记本地址
            acc.clear()
            per_ip.append(r)
    finally:
        for s, orig in patched:
            try:
                del s.__dict__["query"]  # 还原:删实例属性,回到类方法
            except KeyError:
                s.query = orig  # type: ignore[method-assign]
    # OCR-2201-2:acc 每地址用完即清,函数末尾恒空、无调用方读,不再返回
    return {"per_ip": per_ip}


def _attribute_summary(per_ip: list[dict]) -> list[dict]:
    """按源汇总:被问次数、每次主缺页均值、每次毫秒均值、主缺页占比。"""
    tot: dict[str, dict] = {}
    grand = 0
    for r in per_ip:
        for name, rec in r["per_source"].items():
            t = tot.setdefault(name, {"asks": 0, "majflt": 0, "ms": 0.0})
            t["asks"] += rec["asks"]
            t["majflt"] += rec["majflt"]
            t["ms"] += rec["ms"]
            grand += rec["majflt"]
    rows = []
    for name, t in tot.items():
        rows.append({
            "source": name,
            "asks": t["asks"],
            "asked_ratio": round(t["asks"] / len(per_ip), 4),
            "majflt_per_ask": round(t["majflt"] / t["asks"], 2),
            "ms_per_ask": round(t["ms"] / t["asks"], 4),
            "majflt_total": t["majflt"],
            "majflt_share": round(t["majflt"] / grand, 4) if grand else None,
        })
    rows.sort(key=lambda r: r["majflt_total"], reverse=True)
    return rows


def run_attribute(reg, rng: random.Random, n: int,
                  keep: list[str] | None = None) -> dict:
    mdbs = _all_v4_mdbs(reg)
    paths = list(mdbs.values())
    if keep:
        keep = _resolve_names(keep, mdbs)
    ips = bqs.sample_random_ips(rng, n)
    res = _attribute_once(reg, ips, _drop_for(mdbs, keep), paths)
    per_source = _attribute_summary(res["per_ip"])
    # keep 写进输出:钉住集与读数同落 JSON,免得全冷数被误读成钉住后归因
    return {"n": len(ips), "keep": sorted(keep or ()), "per_source": per_source,
            "per_ip": [{k: v for k, v in r.items() if k != "per_source"}
                       for r in res["per_ip"]],
            "mdb_names": sorted(mdbs)}


def cmd_attribute(args) -> int:
    reg = _load_registry(args.data)
    doc = {"schema": SCHEMA, "cmd": "attribute", "seed": args.seed,
           "data": str(args.data)}
    doc.update(run_attribute(reg, random.Random(args.seed), args.n,
                             keep=args.keep))
    rows = doc["per_source"]
    lines = ["# attribute(一次冷查询的缺页按源分解)", "",
             "| source | asks | asked_ratio | majflt_per_ask | ms_per_ask "
             "| majflt_total | majflt_share |",
             "|---|---|---|---|---|---|---|"]
    for r in rows:
        lines.append("| {source} | {asks} | {asked_ratio} | {majflt_per_ask} "
                     "| {ms_per_ask} | {majflt_total} | {majflt_share} |"
                     .format(**r))
    _write(args.out, doc, lines)
    return 0


# ── pin ──────────────────────────────────────────────────────────


def _read_whole(paths: list[Path]) -> int:
    """os.read 循环整读(不做 DONTNEED,页缓存留着 = 常驻)。"""
    total = 0
    for p in paths:
        fd = os.open(p, os.O_RDONLY)
        try:
            while True:
                got = os.read(fd, 1 << 20)
                if not got:
                    break
                total += len(got)
        finally:
            os.close(fd)
    return total


def cmd_pin(args) -> int:
    import psutil
    reg = _load_registry(args.data)
    mdbs = _all_v4_mdbs(reg)
    paths = list(mdbs.values())
    rng = random.Random(args.seed)
    attr = run_attribute(reg, rng, args.n)
    sizes = {name: p.stat().st_size for name, p in mdbs.items()}
    pin_set: list[str] = []
    pin_mb = 0.0
    if args.pin_stores:
        # --pin-stores 显式指定,按给名顺序逐个加(归一 + 校验,不在读集
        # 直接退非 0;自动候选仍可能含非 LMDB 源,循环里 continue 跳过)
        candidates = _resolve_names(args.pin_stores, mdbs)
    else:
        candidates = [row["source"] for row in attr["per_source"]]  # 已按主缺页总和降序
    for name in candidates:
        if name not in sizes:
            continue  # 非 LMDB 源(没有 v4 data.mdb),没东西可常驻
        mb = sizes[name] / (1024 * 1024)
        if pin_mb + mb > args.pin_max_mb:
            continue
        pin_set.append(name)
        pin_mb += mb
    pin_paths = [mdbs[n] for n in pin_set]
    other_paths = [p for n, p in mdbs.items() if n not in pin_set]
    avail_mb = psutil.virtual_memory().available / (1024 * 1024)
    doc = {"schema": SCHEMA, "cmd": "pin", "seed": args.seed,
           "data": str(args.data),
           "pin_set": pin_set, "pin_total_mb": round(pin_mb, 1),
           "available_mb": round(avail_mb, 1),
           "attribute_n": attr["n"], "per_source": attr["per_source"]}
    note = "冷态数旁的 resident_ratio_before 是查前 mincore 常驻比例"
    rows: list[dict] = []
    cond_a = [_timed_lookup(reg, ip, paths, paths)
              for ip in bqs.sample_random_ips(rng, args.n)]
    rows.append({"store": "all", "condition": "cold-drop-all",
                 "samples": cond_a})
    if avail_mb - pin_mb < args.min_free_mb:
        doc["cond_b_skipped"] = (
            f"available({avail_mb:.0f}MB) - pin_set({pin_mb:.0f}MB) "
            f"< min_free({args.min_free_mb}MB),跳过条件乙")
    else:
        bqs._drop_page_cache(paths)
        read_bytes = _read_whole(pin_paths)
        res = bqs._resident_stats(pin_paths)
        doc["pin_read_bytes"] = read_bytes
        doc["pin_resident_after_read"] = res
        doc["pin_resident_ok"] = bool(
            res["resident_ratio"] is not None
            and res["resident_ratio"] >= 0.95)
        cond_b = []
        for ip in bqs.sample_random_ips(rng, args.n):
            r = _timed_lookup(reg, ip, other_paths, pin_paths)
            cond_b.append(r)
        rows.append({"store": "+".join(pin_set) or "none",
                     "condition": "pin+drop-others", "samples": cond_b})
        doc["pin_resident_ratio_min"] = min(
            (r["resident_ratio_before"] for r in cond_b
             if r["resident_ratio_before"] is not None), default=None)
    out_rows = _summarize(rows)
    doc["rows"] = out_rows
    lines = _rows_table("pin(常驻最缺页的库后还剩多少)", out_rows, note)
    lines += ["", f"pin_set: {', '.join(pin_set) or '(空)'} "
              f"({pin_mb:.1f} MB, cap {args.pin_max_mb} MB)"]
    if "cond_b_skipped" in doc:
        lines.append(f"条件乙跳过:{doc['cond_b_skipped']}")
    _write(args.out, doc, lines)
    return 0


# ── CLI ──────────────────────────────────────────────────────────


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        description="冷缺页分解诊断(#2195 P1 原型,只读)")
    sub = ap.add_subparsers(dest="cmd", required=True)

    def common(p):
        p.add_argument("--data", type=Path, required=True)
        p.add_argument("--out", type=Path, required=True)
        p.add_argument("--seed", type=int, default=2195)

    p = sub.add_parser("per-store", help="逐库冷查缺页(条件甲 DONTNEED,"
                       "条件乙 warm+DONTNEED)")
    common(p)
    p.add_argument("--stores", default=DEFAULT_STORES)
    p.add_argument("--n", type=int, default=20)
    p.add_argument("--n-warm", type=int, default=10)
    p.set_defaults(fn=cmd_per_store)

    p = sub.add_parser("attribute", help="一次冷查询的缺页按源分解")
    common(p)
    p.add_argument("--n", type=int, default=60)
    p.add_argument("--keep", nargs="+", default=None,
                   help="这些源的库不做查前 DONTNEED(钉住常驻时用,缺省全清)")
    p.set_defaults(fn=cmd_attribute)

    p = sub.add_parser("pin", help="常驻最缺页的库后再量冷查")
    common(p)
    p.add_argument("--n", type=int, default=60)
    p.add_argument("--pin-max-mb", type=int, default=600)
    p.add_argument("--pin-stores", nargs="+", default=None,
                   help="显式指定要常驻的源(缺省按归因缺页降序自动选)")
    p.add_argument("--min-free-mb", type=int, default=600)
    p.set_defaults(fn=cmd_pin)

    args = ap.parse_args(argv)
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())
