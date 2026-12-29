#!/usr/bin/env python3
"""读系统调用计数门(P2 原型「ptr 文件读缓存」,伞票 #2195)。

热态量 Registry.lookup / lookup_key 的读系统调用(/proc/self/io 的
syscr 差),证明 read_ptr 缓存真的少读了。热态 = 先整批预热一轮(缓存
和页缓存都建立),再计时计量。抽样复用 bench_query_speed 的函数
(同 bench_equiv.py 的引用写法)。

输出一行 JSON:
  ip_syscr_per_1000 / ip_minor_faults_per_1000 / ip_p50_ms
  key_syscr_per_100 / key_minor_faults_per_100 / key_p50_ms
  (加 data_dir / seed / 各轮明细)

用法:
  python3 scripts/diag_query_counters.py --data <数据目录> --out c.json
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

import bench_query_speed as bqs  # noqa: E402  (复用抽样)


def _syscr() -> int:
    with open("/proc/self/io") as f:
        for line in f:
            if line.startswith("syscr:"):
                return int(line.split()[1])
    return -1


def _minor_faults() -> int:
    return resource.getrusage(resource.RUSAGE_SELF).ru_minflt


def _key_error_doc(kt: dict, key_type: str) -> dict:
    """sample_key_type 抽不到键时的错误明细(OCR-2199-2)。只取类型键的
    *_reason,不把 *_reason / key_source_errors 本身当键型产出噪音;
    key_source_errors(哪个源、什么异常)原样带出,运维才看得到明细。"""
    types = [k for k in kt
             if k[0].islower() and not k.endswith("_reason")
             and k != "key_source_errors"]
    doc = {"error": f"no {key_type} keys",
           "key_type_reasons": {k: kt.get(f"{k}_reason") for k in types}}
    if kt.get("key_source_errors"):
        doc["key_source_errors"] = kt["key_source_errors"]
    return doc


def _p50(vals: list[float]) -> float:
    vals = sorted(vals)
    return vals[len(vals) // 2] if vals else 0.0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--data", type=Path, required=True)
    ap.add_argument("--ips", type=int, default=300)
    ap.add_argument("--rounds", type=int, default=4)
    ap.add_argument("--keys", type=int, default=50)
    ap.add_argument("--key-type", default="domain")
    ap.add_argument("--seed", type=int, default=2195)
    ap.add_argument("--out", type=Path, required=True)
    args = ap.parse_args(argv)

    os.environ["IP_RADAR_DATA_DIR"] = str(args.data)
    from ipdb import _registry as registry

    registry.load_db()
    rng = random.Random(args.seed)

    ips = bqs.sample_random_ips(rng, args.ips)

    # 预热一轮(丢弃):缓存 + 页缓存建立
    for ip in ips:
        registry.lookup(ip)
    kt = bqs.sample_key_type(registry, [], [], rng, per_type=args.keys)
    entry = kt.get(args.key_type)
    if not entry:
        print(json.dumps(_key_error_doc(kt, args.key_type),
                         ensure_ascii=False))
        return 2
    keys = entry["keys"]
    for key in keys:
        registry.lookup_key(key, enforce_key_types=False)

    ip_rounds = []
    for _ in range(args.rounds):
        t = []
        s0, m0 = _syscr(), _minor_faults()
        for ip in ips:
            t0 = time.perf_counter_ns()
            registry.lookup(ip)
            t.append((time.perf_counter_ns() - t0) / 1e6)
        ip_rounds.append({"syscr": _syscr() - s0,
                          "minor_faults": _minor_faults() - m0,
                          "p50_ms": _p50(t)})

    key_rounds = []
    for _ in range(2):
        t = []
        s0, m0 = _syscr(), _minor_faults()
        for key in keys:
            t0 = time.perf_counter_ns()
            registry.lookup_key(key, enforce_key_types=False)
            t.append((time.perf_counter_ns() - t0) / 1e6)
        key_rounds.append({"syscr": _syscr() - s0,
                           "minor_faults": _minor_faults() - m0,
                           "p50_ms": _p50(t)})

    ip_n = args.rounds * args.ips
    key_n = 2 * len(keys)
    doc = {
        "data_dir": str(args.data),
        "seed": args.seed,
        "ips": args.ips,
        "rounds": args.rounds,
        "keys": len(keys),
        "key_type": args.key_type,
        "ip_rounds": ip_rounds,
        "key_rounds": key_rounds,
        "ip_syscr_per_1000": round(sum(r["syscr"] for r in ip_rounds)
                                   / ip_n * 1000, 1),
        "ip_minor_faults_per_1000": round(sum(r["minor_faults"]
                                              for r in ip_rounds)
                                          / ip_n * 1000, 1),
        "ip_p50_ms": round(_p50([r["p50_ms"] for r in ip_rounds]), 3),
        "key_syscr_per_100": round(sum(r["syscr"] for r in key_rounds)
                                   / key_n * 100, 1),
        "key_minor_faults_per_100": round(sum(r["minor_faults"]
                                              for r in key_rounds)
                                         / key_n * 100, 1),
        "key_p50_ms": round(_p50([r["p50_ms"] for r in key_rounds]), 3),
    }
    args.out.write_text(json.dumps(doc, ensure_ascii=False, indent=1))
    print(json.dumps({k: doc[k] for k in
                      ("ip_syscr_per_1000", "ip_p50_ms",
                       "key_syscr_per_100", "key_p50_ms")}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
