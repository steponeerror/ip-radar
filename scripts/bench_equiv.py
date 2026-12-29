#!/usr/bin/env python3
"""固定样本逐字节一致门(#2196,父票 #2195「提速 100 倍」)。

同一批固定种子样本在改动前后的库上各 dump 一次,规范化后逐行比:
一致 = 改动没碰查询语义;不一致 = 逐键报到字段路径。查询路径与生产
相同:IP 走 `_registry.lookup(ip, allowed_sources).to_dict()`(批池
worker `_dedup_lookup` 的同一调用),键走 `_stream.py` 键行执行器的
`_registry.lookup_key(key, allowed_sources, enforce_key_types=False)`
——不许重写逻辑。

规范化:json.dumps(sort_keys=True, ensure_ascii=False,
separators=(",", ":")),浮点走 repr(默认),按 (type, key) 排序;
末行摘要 {schema, kind, n, sha256, per_type, seed, git_head}。

用法:
  python3 bench_equiv.py dump --data <数据目录> --n 100000 --seed 2196 --out a.jsonl
  python3 bench_equiv.py compare a.jsonl b.jsonl
"""
from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import os
import random
import subprocess
import sys
import time
from pathlib import Path

_SCRIPTS = Path(__file__).resolve().parent
sys.path.insert(0, str(_SCRIPTS))
_BACKEND = _SCRIPTS.parent / "backend"
sys.path.insert(0, str(_BACKEND))

import bench_query_speed as bqs  # noqa: E402  (复用抽样与 _is_public_v4)

SCHEMA = "bench-equiv-v1"

# 固定配比(任务书 #2196 第 4 步):v4 70% / v6 10% / 命中 10% / 键 10%
_PROPORTIONS = {"ipv4_random": 0.7, "ipv6_random": 0.1, "ip_hit": 0.1,
                "keys": 0.1}


def sample_random_v6(rng: random.Random, n: int) -> list[str]:
    """2000::/3 内随机公网 IPv6(全球单播;回环/链路本地不在段内,
    无需再滤)。"""
    out = []
    seen: set[str] = set()
    while len(out) < n:
        bits = rng.getrandbits(128)
        bits = (bits & ((1 << 125) - 1)) | (0b001 << 125)  # 首 3 位 = 001
        ip = str(ipaddress.IPv6Address(bits))
        if ip not in seen:
            seen.add(ip)
            out.append(ip)
    return out


def _canonical(obj) -> str:
    """规范化一行(#2196):键排序、无空白分隔、ensure_ascii=False;
    浮点走 repr(json.dumps 默认)。变异自检:去掉 sort_keys 测试必红。"""
    return json.dumps(obj, sort_keys=True, ensure_ascii=False,
                      separators=(",", ":"))


def _sorted_records(records: list[dict]) -> list[dict]:
    return sorted(records, key=lambda r: (r["type"], r["key"]))


def _sha256_of_lines(lines: list[str]) -> str:
    return hashlib.sha256(("\n".join(lines) + "\n").encode()).hexdigest()


def _diff_paths(a, b, prefix: str = "$"):
    """递归找两个规范化对象的字段路径差异;路径 + 两边值。"""
    if isinstance(a, dict) and isinstance(b, dict):
        for k in sorted(set(a) | set(b)):
            yield from _diff_paths(a.get(k), b.get(k), f"{prefix}.{k}")
    elif isinstance(a, list) and isinstance(b, list):
        if len(a) != len(b):
            yield f"{prefix}: 列表长度 {len(a)} != {len(b)}"
        else:
            for i, (x, y) in enumerate(zip(a, b)):
                yield from _diff_paths(x, y, f"{prefix}[{i}]")
    elif a != b:
        yield f"{prefix}: {a!r} != {b!r}"


def _git_head() -> str | None:
    try:
        return subprocess.run(["git", "rev-parse", "HEAD"], cwd=_BACKEND,
                              capture_output=True, text=True,
                              timeout=10).stdout.strip() or None
    except Exception:
        return None


def cmd_dump(data: Path, n: int, seed: int, out: Path) -> int:
    os.environ["IP_RADAR_DATA_DIR"] = str(data)
    from ipdb import _registry as registry

    registry.load_db()
    rng = random.Random(seed)

    n_v4 = int(n * _PROPORTIONS["ipv4_random"])
    n_v6 = int(n * _PROPORTIONS["ipv6_random"])
    n_hit = int(n * _PROPORTIONS["ip_hit"])
    n_keys = int(n * _PROPORTIONS["keys"])
    per_type: dict[str, int] = {}

    records: list[dict] = []

    v4 = bqs.sample_random_ips(rng, n_v4)
    per_type["ipv4_random"] = len(v4)
    records += [{"type": "ipv4_random", "key": ip} for ip in v4]

    v6 = sample_random_v6(rng, n_v6)
    per_type["ipv6_random"] = len(v6)
    records += [{"type": "ipv6_random", "key": ip} for ip in v6]

    hit_ips, _sources, _fallback = bqs.sample_hit_ips(registry, rng,
                                                      total=n_hit)
    per_type["ip_hit"] = len(hit_ips)
    records += [{"type": "ip_hit", "key": ip} for ip in hit_ips]

    # 键 10k:域名/网址/哈希按 sample_key_type 的取法(等距游标、扫键库),
    # 某种键没数据就记 0 并写明原因
    key_type = bqs.sample_key_type(registry, [], [], rng,
                                   per_type=max(1, n_keys // 3))
    for t in ("domain", "url", "hash"):
        raw = key_type.get(t)
        if raw is None:
            per_type[t] = 0
            reason = key_type.get(f"{t}_reason", "")
            print(f"equiv: 键型 {t} 没数据,记 0({reason})")
            continue
        keys = raw["keys"]
        per_type[t] = len(keys)
        records += [{"type": t, "key": k} for k in keys]

    records = _sorted_records(records)
    lines = []
    for rec in records:
        if rec["type"] in ("domain", "url", "hash"):
            # 键走 _stream 键行执行器的同一函数(#2196;不许重写逻辑)
            result = registry.lookup_key(rec["key"], None,
                                         enforce_key_types=False)
        else:
            # IP 走批池 worker _dedup_lookup 的同一调用
            result = registry.lookup(rec["key"], None).to_dict()
        lines.append(_canonical({"type": rec["type"], "key": rec["key"],
                                 "result": result}))
    summary = {"schema": SCHEMA, "kind": "equiv-dump-summary",
               "n": len(records), "sha256": _sha256_of_lines(lines),
               "per_type": per_type, "seed": seed,
               "git_head": _git_head()}
    out.write_text("\n".join(lines + [_canonical(summary)]) + "\n")
    print(f"equiv dump: {len(records)} 样本 → {out}")
    print(f"per_type: {per_type}")
    print(f"sha256: {summary['sha256']}")
    return 0


def cmd_compare(a_path: Path, b_path: Path) -> int:
    a_lines = a_path.read_text().splitlines()
    b_lines = b_path.read_text().splitlines()
    if not a_lines or not b_lines:
        print("空文件,没法比", file=sys.stderr)
        return 2
    a_sum = json.loads(a_lines[-1])
    b_sum = json.loads(b_lines[-1])
    a_rec, b_rec = a_lines[:-1], b_lines[:-1]
    if len(a_rec) != len(b_rec):
        print(f"样本数不同:{len(a_rec)} vs {len(b_rec)}(n 变了或"
              f"键库缺数据;两份 dump 必须同一 --n --seed)")
        return 1
    diffs = []
    for i, (la, lb) in enumerate(zip(a_rec, b_rec)):
        if la == lb:
            continue
        ja, jb = json.loads(la), json.loads(lb)
        paths = list(_diff_paths(ja, jb)) or ["整行不同"]
        for p in paths[:3]:
            diffs.append(f"[{i}] {ja['type']} {ja['key']} → {p}")
        if len(diffs) >= 20:
            break
    if diffs:
        print(f"不一致:{len(diffs)}+ 条差异(前 20)")
        for d in diffs[:20]:
            print(d)
        if a_sum.get("sha256") != b_sum.get("sha256"):
            print(f"sha256: {a_sum.get('sha256')} != {b_sum.get('sha256')}")
        return 1
    print(f"一致:sha256 {a_sum.get('sha256')}(n={a_sum.get('n')})")
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    d = sub.add_parser("dump", help="固定种子样本 dump 一致性基准 JSONL")
    d.add_argument("--data", required=True, help="数据目录(只读)")
    d.add_argument("--n", type=int, default=100_000)
    d.add_argument("--seed", type=int, default=2196)
    d.add_argument("--out", required=True)
    c = sub.add_parser("compare", help="两份 dump JSONL 逐行对拍")
    c.add_argument("a")
    c.add_argument("b")
    a = ap.parse_args(argv)
    if a.cmd == "dump":
        return cmd_dump(Path(a.data), a.n, a.seed, Path(a.out))
    return cmd_compare(Path(a.a), Path(a.b))


if __name__ == "__main__":
    sys.exit(main())
