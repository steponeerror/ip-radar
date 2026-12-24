"""Bench + bit-identical acceptance for the lookup pipeline.

Usage (from repo root, worktree or main):
  backend/.venv/bin/python backend/scripts/bench_lookup.py                # numbers
  backend/.venv/bin/python backend/scripts/bench_lookup.py --snapshot OUT # baseline
  backend/.venv/bin/python backend/scripts/bench_lookup.py --compare BASE # accept

Exit codes for --compare: 0 zero diff, 1 diff or data drift, 2 snapshot
missing generated_at.

Gate semantics (#1122): same instant + same data -> same output. The
snapshot records generated_at and both sides compute with asof=generated_at,
so time decay cannot cross a rounding boundary between snapshot and compare.

--allow-epoch-change (#1866 phase a): one-shot migration switch — lets
"source epochs differ" through so per-IP output is still compared across a
storage-format migration (epochs change because the store is rewritten).
Bring it only for that manual migration compare; day-to-day acceptance
runs without it (behavior identical to before when absent).
"""
import argparse
import os
import sys
import time
from pathlib import Path

# Bit-identical contract: the classification assessment iterates a set of
# source names (_merge.py distinct_sources), so Python's default hash
# randomization makes lookup() output ordering vary per process. Pin the
# seed before anything is imported — effective only in a fresh interpreter,
# hence the one-shot execv re-launch.
if os.environ.get("PYTHONHASHSEED") != "0":
    os.environ["PYTHONHASHSEED"] = "0"
    os.execv(sys.executable, [sys.executable, *sys.argv])

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import orjson

from ipdb import load_db, lookup, _registry
from ipdb._sources._lmdb import read_ptr

IPS = [
    "1.9.164.197", "1.15.52.154", "1.71.91.53", "2.57.121.25",
    "1.12.48.131", "1.20.150.200", "1.27.251.252", "1.255.171.167",
    "3.10.17.128", "3.11.53.0", "1.12.229.231", "1.15.14.29",
    "1.1.8.0", "1.2.4.0", "1.0.219.84", "1.1.130.23",
    "1.10.16.0", "1.19.0.0", "3.77.221.157", "3.85.190.121",
    "1.0.164.165", "1.9.211.178", "1.0.1.0", "1.0.2.0",
    "1.12.48.131", "1.12.55.42", "1.0.0.1", "1.1.1.1",
    "1.0.19.240", "1.0.20.14", "1.0.0.0", "1.0.1.0",
    "1.0.164.165", "1.24.16.27", "1.0.0.0", "1.0.4.0",
    "5.11.249.16", "5.189.168.104", "1.1.220.100", "1.231.81.166",
    "1.4.221.22", "1.9.203.73", "1.10.16.0", "1.19.0.0",
    "2.59.220.0", "5.9.182.96", "1.7.147.211", "1.12.42.37",
    "2.56.10.36", "5.2.67.226", "1.0.0.4", "1.0.2.0",
    "1.92.101.221", "1.92.136.152", "2.26.157.0", "2.26.164.0",
    "10.0.0.1", "127.0.0.1", "192.168.1.1", "999.999.1.1",
    "not-an-ip",
    # 回修 P2-S2:v6 样本(至少盖一个 v6 族的可推导源; sapics_origin_asn /
    # ipinfo_lite 等都有 v6 纪元)+ 带尾部原串的地址(主机位非零,读侧
    # 还原走尾部原串而非键规范串;1.0.168.172 = ipinfo_lite 裸地址行,
    # _net 尾部原串(≠ 规范串 /32)实测命中(dev/mem-budget/1866d/new)。
    "2001:4860:4860::8888", "2606:4700:4700::1111",
    "2a00:1450:4001:81b::200e",
    "1.0.168.172",
]

# 公开名字(不带下划线,#557 基线不许测试打私名 patch):各源当前 LMDB 纪元。
def source_epochs() -> dict[str, int | None]:
    out = {}
    for s in _registry.sources():
        base = getattr(s, "_lmdb_base", None)
        out[s.name] = read_ptr(base) if base is not None else None
    return out

def _results(asof: int) -> dict[str, dict]:
    return {ip: lookup(ip, asof=asof).to_dict() for ip in IPS}

# 快照超过这个天数只警告不拒绝:置信度衰减半衰期 60 天,秒级 asof 误差无害,
# 但太久远的基线数据本身可能已漂移(#1122 修法 (c) 护栏)。
SNAPSHOT_MAX_AGE_DAYS = 7

def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--snapshot", metavar="OUT")
    p.add_argument("--compare", metavar="BASE")
    p.add_argument("--allow-epoch-change", action="store_true",
                   help="migration mode: let source-epoch differences through "
                        "and still compare per-IP output (#1866 phase a; only "
                        "for the one-shot storage-format migration)")
    args = p.parse_args()
    load_db()

    if args.snapshot:
        generated_at = int(time.time())
        Path(args.snapshot).write_bytes(orjson.dumps(
            {"generated_at": generated_at, "epochs": source_epochs(),
             "results": _results(generated_at)}))
        print(f"snapshot -> {args.snapshot}")
        return 0

    if args.compare:
        snap_path = Path(args.compare)
        base = orjson.loads(snap_path.read_bytes())
        generated_at = base.get("generated_at")
        if not isinstance(generated_at, int):
            print("SNAPSHOT TOO OLD FORMAT: snapshot missing/invalid "
                  "generated_at; re-run --snapshot to regenerate it (#1122)")
            return 2
        # 用快照记录的生成时刻算年龄:mtime 会被 cp/mv/检出改写,
        # generated_at 才是结果真正计算的时刻(#1122 P1-1)。
        age_days = (time.time() - generated_at) / 86400
        if age_days > SNAPSHOT_MAX_AGE_DAYS:
            print(f"WARNING: snapshot is {age_days:.1f} days old "
                  f"(> {SNAPSHOT_MAX_AGE_DAYS}); data may have drifted")
        now_epochs = source_epochs()
        if now_epochs != base["epochs"]:
            if not args.allow_epoch_change:
                print("DATA DRIFT: source epochs differ from snapshot; "
                      "re-run --snapshot on the pre-optimization commit")
                return 1
            n = sum(1 for k in set(now_epochs) | set(base["epochs"])
                    if now_epochs.get(k) != base["epochs"].get(k))
            print(f"EPOCH CHANGE ALLOWED: {n} source(s) differ; "
                  "per-IP output still compared")
        diffs = [ip for ip in IPS
                 if orjson.dumps(lookup(ip, asof=generated_at).to_dict())
                 != orjson.dumps(base["results"][ip])]
        if diffs:
            print(f"DIFF ({len(diffs)}): {diffs[:10]}")
            return 1
        print("bit-identical: zero diff")
        return 0

    n = 200
    for ip in IPS:            # warm mmap
        lookup(ip)
    t0 = time.perf_counter()
    for _ in range(n):
        for ip in IPS:
            lookup(ip)
    dt = time.perf_counter() - t0
    per = dt / (n * len(IPS)) * 1000
    print(f"{len(IPS)} ips x {n} rounds: mean {per:.3f} ms "
          f"({1 / (per / 1000):,.0f} QPS single-thread)")
    return 0

if __name__ == "__main__":
    sys.exit(main())
