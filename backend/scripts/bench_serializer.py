"""Serializer bench + byte-identity survey (#1286 research, no product change).

Measures orjson / stdlib json / jiter over REAL payloads from the live local
LMDB epoch (IP_RADAR_DATA_DIR, same resolution as production via _paths):
  - batch-query result objects (registry lookup .to_dict())
  - NDJSON stream line objects (_stream._row_event shape: {"type":"row",...})

jiter fact: jiter is a PARSE-ONLY Rust JSON library (no dumps) — it cannot
serialize, so it is measured on the loads side only and skipped on dumps with
an explicit note (brief #1286 §3 anticipated "platform may lack wheels"; the
actual limitation is API surface, not installation).

Usage (from the worktree root, main-checkout venv):
  IP_RADAR_DATA_DIR=/path/to/main/backend/data \
    /path/to/main/backend/.venv/bin/python backend/scripts/bench_serializer.py [--rounds 5] \
    [--sample 1200] [--json-out OUT]

Byte-diff taxonomy (brief §4): key order / float repr / non-ASCII escaping /
separators; each row records whether parameters can align it
(ensure_ascii=False, separators=(',',':')) and at what throughput cost.
"""
import argparse
import json
import math
import os
import statistics
import sys
import time
from pathlib import Path

# Same hash-seed discipline as bench_lookup.py (#1122): lookup output ordering
# iterates source-name sets; pin before any ipdb import.
if os.environ.get("PYTHONHASHSEED") != "0":
    os.environ["PYTHONHASHSEED"] = "0"
    os.execv(sys.executable, [sys.executable, *sys.argv])

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import orjson

try:
    import jiter  # optional; PYTHONPATH to dev/1286-serializer-bench/py
except ImportError:
    jiter = None

# stdlib json aligned to orjson's compact shape (the parameters a migration
# would use): compact separators + raw UTF-8, insertion key order is default.
JSON_ALIGNED = dict(ensure_ascii=False, separators=(",", ":"))


def candidate_ips(n):
    """Deterministic candidate pool: bench_lookup's curated 60 + a spread over
    populated ranges; we keep only IPs whose lookup actually returned source
    hits so the sample is real evidence, not empty skeletons."""
    from bench_lookup import IPS  # reuse the same curated list
    pool = list(dict.fromkeys(IPS))
    # spread candidates deterministically across likely-populated space
    for a in range(1, 30):
        for b in (0, 17, 45, 92, 130, 200, 251):
            for c in range(0, 250, 37):
                pool.append(f"{a}.{b}.{c}.7")
                if len(pool) >= n * 4:
                    break
            if len(pool) >= n * 4:
                break
        if len(pool) >= n * 4:
            break
    return pool[: n * 4]


def build_sample(target):
    """Query the live registry and keep real (non-empty) results."""
    from ipdb import load_db, lookup

    load_db()
    rows = []
    seen = set()
    for ip in candidate_ips(target):
        if ip in seen:
            continue
        seen.add(ip)
        d = lookup(ip).to_dict()
        # empty skeleton = no evidence row for this ip; not real payload
        if d.get("classifications") or d.get("attributes") or d.get("threat"):
            rows.append((ip, d))
        if len(rows) >= target:
            break
    return rows


def feature_stats(records):
    """Count payload feature classes (brief §2: 非ASCII/浮点/空值/嵌套/大字段)."""

    def walk(obj, acc):
        if isinstance(obj, dict):
            acc["nested"] += 1
            for v in obj.values():
                walk(v, acc)
        elif isinstance(obj, list):
            acc["nested"] += 1
            for v in obj:
                walk(v, acc)
        elif isinstance(obj, float):
            acc["float"] += 1
        elif obj is None:
            acc["null"] += 1
        elif isinstance(obj, str):
            if any(ord(ch) > 127 for ch in obj):
                acc["non_ascii"] += 1

    out = {"records": len(records), "non_ascii": 0, "float": 0,
           "null": 0, "nested": 0, "big_field": 0}
    for _ip, d in records:
        acc = {"non_ascii": 0, "float": 0, "null": 0, "nested": 0}
        walk(d, acc)
        for k in ("non_ascii", "float", "null", "nested"):
            if acc[k]:
                out[k] += 1
        if len(orjson.dumps(d)) > 2000:
            out["big_field"] += 1
    return out


def time_rounds(fn, rounds):
    """Return list of per-round durations (seconds)."""
    out = []
    for _ in range(rounds):
        t0 = time.perf_counter()
        fn()
        out.append(time.perf_counter() - t0)
    return out


def _has_non_ascii(d):
    """记录里任一 str 值含非 ASCII 字符(判「非 ASCII 转义」差异的前提)。"""
    stack = [d]
    while stack:
        v = stack.pop()
        if isinstance(v, str):
            if any(ord(ch) > 127 for ch in v):
                return True
        elif isinstance(v, dict):
            stack.extend(v.values())
        elif isinstance(v, (list, tuple)):
            stack.extend(v)
    return False


def med_p95(xs):
    # 评审批 P2:最近秩法 p95 = ceil(n*0.95)-1(5 轮时取最大值;旧式 int(n*0.95)-1
    # 只在 n*0.95 为整数时才对,5 轮时报的是第二大值)。
    idx = max(0, math.ceil(len(xs) * 0.95) - 1)
    return statistics.median(xs), sorted(xs)[idx]


def fmt(recs, xs, total_bytes):
    med, p95 = med_p95(xs)
    per = med / len(recs)
    return (f"{len(recs) / med:>12,.0f} rec/s | p95 {len(recs) / p95:>12,.0f} "
            f"| {total_bytes / med / 1e6:8.1f} MB/s")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--sample", type=int, default=1200)
    ap.add_argument("--rounds", type=int, default=5)
    ap.add_argument("--json-out")
    args = ap.parse_args()

    records = build_sample(args.sample)
    if len(records) < 1000:
        print(f"WARNING: only {len(records)} real records (target {args.sample})")
    # NDJSON line objects: _stream._row_event shape (read-side fact, not a
    # product import — keeps the product-code diff at zero per the brief).
    line_objs = [{"type": "row", "idx": i, "result": d}
                 for i, (_ip, d) in enumerate(records)]

    stats = feature_stats(records)
    print("== sample composition (real LMDB epoch payloads) ==")
    for k, v in stats.items():
        print(f"  {k}: {v}")

    print("\n== pure dumps throughput (records/s, median of "
          f"{args.rounds} rounds) ==")
    dump_results = {}
    rec_bytes = sum(len(orjson.dumps(d)) for _i, d in records)
    line_bytes = sum(len(orjson.dumps(o)) for o in line_objs)
    rows = []
    rows.append(("orjson   result", records,
                 time_rounds(lambda: [orjson.dumps(d) for _i, d in records], args.rounds),
                 rec_bytes))
    rows.append(("orjson   ndjson", line_objs,
                 time_rounds(lambda: [orjson.dumps(o) for o in line_objs], args.rounds),
                 line_bytes))
    rows.append(("json     result", records,
                 time_rounds(lambda: [json.dumps(d) for _i, d in records], args.rounds),
                 rec_bytes))
    rows.append(("json     ndjson", line_objs,
                 time_rounds(lambda: [json.dumps(o) for o in line_objs], args.rounds),
                 line_bytes))
    rows.append(("json-aln result", records,
                 time_rounds(lambda: [json.dumps(d, **JSON_ALIGNED) for _i, d in records],
                             args.rounds),
                 rec_bytes))
    rows.append(("json-aln ndjson", line_objs,
                 time_rounds(lambda: [json.dumps(o, **JSON_ALIGNED) for o in line_objs],
                             args.rounds),
                 line_bytes))
    if jiter is None:
        print("  jiter: NOT MEASURED on dumps — jiter is parse-only (no dumps API)")
    else:
        print(f"  jiter: version {jiter.__version__} — parse-only, no dumps; "
              "skipped on serialization (API limitation, not install failure)")
    for name, objs, xs, total in rows:
        print(f"  {name}: {fmt(objs, xs, total)}")

    print("\n== pure loads throughput (bytes in, records/s) ==")
    blobs = [orjson.dumps(o) for o in line_objs]
    total_in = sum(len(b) for b in blobs)
    loads_rows = []
    loads_rows.append(("orjson.loads", time_rounds(
        lambda: [orjson.loads(b) for b in blobs], args.rounds)))
    loads_rows.append(("json.loads  ", time_rounds(
        lambda: [json.loads(b) for b in blobs], args.rounds)))
    if jiter is not None:
        loads_rows.append(("jiter.from_json", time_rounds(
            lambda: [jiter.from_json(b) for b in blobs], args.rounds)))
    else:
        print("  jiter: unavailable (import failed) — see header note")
    for name, xs in loads_rows:
        med, p95 = med_p95(xs)
        print(f"  {name}: {len(blobs) / med:>12,.0f} rec/s | p95 "
              f"{len(blobs) / p95:>12,.0f} | in {total_in / med / 1e6:8.1f} MB/s")

    print("\n== pipeline throughput (lookup + dumps injected, "
          "bench_lookup loop shape) ==")
    from ipdb import lookup
    ips = [ip for ip, _d in records]
    for ip in ips:            # warm mmap
        lookup(ip)
    for name, dumps in (("orjson", lambda o: orjson.dumps(o)),
                        ("json   ", lambda o: json.dumps(o)),
                        ("json-aln", lambda o: json.dumps(o, **JSON_ALIGNED))):
        def one_round():
            for ip in ips:
                dumps(lookup(ip).to_dict())
        one_round()   # warmup round: page cache must be hot for EVERY
                      # serializer, otherwise run order biases the medians
        xs = time_rounds(one_round, args.rounds)
        med, p95 = med_p95(xs)
        per = med / len(ips) * 1000
        print(f"  {name}: median {per:.3f} ms/rec | p95 "
              f"{p95 / len(ips) * 1000:.3f} | {len(ips) / med:,.0f} rec/s")

    print("\n== byte-identity survey (orjson vs stdlib json) ==")
    diff_default = []
    diff_aligned = []
    kinds = {}
    for ip, d in records:
        b_o = orjson.dumps(d)
        b_d = json.dumps(d).encode()
        b_a = json.dumps(d, **JSON_ALIGNED).encode()
        if b_o != b_d:
            diff_default.append(ip)
            # classify first difference kind per record
            # 评审批 P2:旧判据看 json.dumps 输出里有没有 >127 的字符——缺省
            # ensure_ascii=True 时恒为假,这一支永远走不到。改成看记录本身是否含
            # 非 ASCII 字符串(照 feature_stats 的遍历),并按 orjson 原样输出 vs
            # 标准库 \uXXXX 转义的长度差判。
            if _has_non_ascii(d) and len(b_o) != len(b_d):
                kinds["non_ascii_escaping"] = kinds.get("non_ascii_escaping", 0) + 1
            elif b", " in b_d or b'": ' in b_d:
                kinds["separators"] = kinds.get("separators", 0) + 1
            else:
                kinds["other"] = kinds.get("other", 0) + 1
        if b_o != b_a:
            diff_aligned.append(ip)
            kinds.setdefault("after_align", {})
            kinds["after_align"][ip] = b_o[:120] + b" || " + b_a[:120]
    print(f"  records compared: {len(records)}")
    print(f"  orjson vs json DEFAULT : {len(diff_default)} differ")
    print(f"  orjson vs json ALIGNED : {len(diff_aligned)} differ "
          "(ensure_ascii=False + compact separators)")
    for k, v in kinds.items():
        if k == "after_align":
            for ip, frag in list(v.items())[:5]:
                print(f"    aligned-diff {ip}: {frag!r}")
        else:
            print(f"  diff kind {k}: {v}")
    print(f"  alignment verdict: "
          f"{'ALIGNED — orjson and json.dumps(**JSON_ALIGNED) byte-equal on all records'
             if not diff_aligned else 'NOT fully aligned; residual diffs above'}")

    if args.json_out:
        Path(args.json_out).write_bytes(orjson.dumps({
            "sample_stats": stats,
            "diff_default": len(diff_default),
            "diff_aligned": len(diff_aligned),
            "jiter": jiter.__version__ if jiter else None,
        }))
        print(f"\nsummary -> {args.json_out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
