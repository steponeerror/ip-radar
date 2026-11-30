#!/usr/bin/env python3
"""registry.lookup 查询速度门(#658 补充①,主人裁 2026-11-30;返工
建议 3 加固):同一批样本 IP,字典化纪元对内联纪元各跑 7 轮取中位,
内联 p50/总耗时慢过 5% 判门红;p99 只记录不判(1500 样本的 p99 =
最慢 15 个,轮间 130–313µs 噪声,1.05 门对它过严)。门判读口径:
单次红先重跑,三次里两次过才算过(2026-11-30 评审口径;#658 第一轮
的「快一倍」读数就是负载污染下的单次红误读,评审同机复测为持平)。

背景:ipinfo_lite 不字典化后主库值从 17B 的 [end, ref] 变 ~280-400B 的
[end, evidence],但查询少一次 payloads 解引用;净变化原先只有推测,本
脚本把它变成门(G5 升级)。

为什么不是 scripts/bench_lmdb.py:那个名字已被「构建 + 万次 lookup()
对基线 JSON」的冒烟闸占用(scripts/baseline-linux.json 的消费方),改
掉会废掉既有基线;本脚本是另一个口径(registry.lookup 全链、1500 样
本、双纪元对拍),另起一名。

用法(两个数据目录各一次 measure,再一次 compare):
  PYRADAR_DATA_DIR 无关——直接传:
  python scripts/bench_lookup_gate.py measure --data <字典化纪元目录> \
      --csv <ipinfo_lite.csv> --out /tmp/master.json
  python scripts/bench_lookup_gate.py measure --data <内联纪元目录> \
      --csv <ipinfo_lite.csv> --out /tmp/branch.json
  python scripts/bench_lookup_gate.py compare --master /tmp/master.json \
      --branch /tmp/branch.json        # 退出码 0 过 / 1 门红

measure 侧经 ipdb._registry.load_db() 加载 --data(IP_RADAR_DATA_DIR 由
本进程内设好再导入);样本 = lookup_dump.py 同款(random.seed(658),CSV
行 0.06% 抽样,取前 1500 个网段的首地址),保证两个纪元测的是同一批 IP。
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import os
import random
import statistics
import sys
import time
from pathlib import Path

_BACKEND = Path(__file__).resolve().parent.parent / "backend"
sys.path.insert(0, str(_BACKEND))

SAMPLE_N = 1500


def sample_ips(csv_path: Path) -> list[str]:
    """lookup_dump.py 同款抽样(seed 658):同一批 IP,两纪元可比。"""
    random.seed(658)
    nets: list[str] = []
    with open(csv_path, "rb") as f:
        for line in f:
            if random.random() < 0.0006:
                nets.append(line.decode().split(",")[0])
            if len(nets) >= SAMPLE_N:
                break
    ips = []
    for n in nets:
        try:
            ips.append(str(ipaddress.ip_network(n)[0]))
        except (ValueError, ipaddress.AddressValueError):
            continue
    return ips


def measure(data_dir: Path, csv_path: Path, rounds: int) -> dict:
    os.environ["IP_RADAR_DATA_DIR"] = str(data_dir)
    import dataclasses

    import ipdb._registry as registry

    registry.load_db()
    ips = sample_ips(csv_path)
    miss = 0
    for ip in ips:
        r = registry.lookup(ip)
        if r is None or (dataclasses.is_dataclass(r) and
                         all(v in (None, [], {}) for v in
                             dataclasses.asdict(r).values())):
            miss += 1
    # 预热一轮(页缓存 + 代码路径),不计入
    for ip in ips:
        registry.lookup(ip)
    runs = []
    for _ in range(rounds):
        per = []
        t0 = time.perf_counter()
        for ip in ips:
            t = time.perf_counter()
            registry.lookup(ip)
            per.append((time.perf_counter() - t) * 1e6)
        total_ms = (time.perf_counter() - t0) * 1e3
        per.sort()
        runs.append({
            "total_ms": round(total_ms, 1),
            "p50_us": round(per[len(per) // 2], 1),
            "p99_us": round(per[min(len(per) - 1, int(len(per) * 0.99))], 1),
        })
    return {
        "data_dir": str(data_dir),
        "ips": len(ips),
        "empty_results": miss,
        "rounds": runs,
        "median": {k: statistics.median(r[k] for r in runs)
                   for k in ("total_ms", "p50_us", "p99_us")},
    }


def compare(master: dict, branch: dict, gate: float) -> bool:
    # 返工建议 3(b):两边样本必须同批 —— ips 或 empty_results 不等说明
    # 一边少加载了源/数据目录不对,直接红,不进比值。
    if (master["ips"] != branch["ips"]
            or master["empty_results"] != branch["empty_results"]):
        print(f"  FAIL 两边样本不一致: ips {master['ips']} vs {branch['ips']}, "
              f"empty_results {master['empty_results']} vs "
              f"{branch['empty_results']} —— 先查数据目录/源加载再重测")
        return False
    ok = True
    print(f"master(字典化) {master['data_dir']}: ips={master['ips']} "
          f"median={master['median']}")
    print(f"branch(内联)   {branch['data_dir']}: ips={branch['ips']} "
          f"median={branch['median']}")
    for stat in ("p50_us", "total_ms"):
        m = master["median"][stat]
        b = branch["median"][stat]
        r = b / m if m else float("inf")
        flag = "OK " if r <= gate else "FAIL"
        ok &= r <= gate
        print(f"  {flag} {stat}: master {m:.1f} vs branch {b:.1f} = "
              f"{r:.3f}x (门 ≤{gate})")
    # p99 只记录不判(返工建议 3(c):轮间噪声大,门限过严;判读口径
    # 见文件头「单次红先重跑」)
    m99 = master["median"]["p99_us"]
    b99 = branch["median"]["p99_us"]
    r99 = b99 / m99 if m99 else float("inf")
    print(f"  rec p99_us: master {m99:.1f} vs branch {b99:.1f} = "
          f"{r99:.3f}x (只记录不判)")
    return ok


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    m = sub.add_parser("measure", help="一个数据目录跑 N 轮取样基准(缺省 7)")
    m.add_argument("--data", required=True)
    m.add_argument("--csv", required=True, help="抽样用原始 CSV(只读)")
    m.add_argument("--rounds", type=int, default=7)
    m.add_argument("--out", required=True)
    c = sub.add_parser("compare", help="两份 measure JSON 对拍判门")
    c.add_argument("--master", required=True)
    c.add_argument("--branch", required=True)
    c.add_argument("--gate", type=float, default=1.05,
                   help="内联慢过此倍数判红(缺省 1.05)")
    a = ap.parse_args(argv)
    if a.cmd == "measure":
        out = measure(Path(a.data), Path(a.csv), a.rounds)
        Path(a.out).write_text(json.dumps(out, indent=1) + "\n")
        print(json.dumps(out["median"]))
        return 0
    ok = compare(json.loads(Path(a.master).read_text()),
                 json.loads(Path(a.branch).read_text()), a.gate)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
