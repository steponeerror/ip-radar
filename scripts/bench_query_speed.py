#!/usr/bin/env python3
"""只读查询速度基准(#2151,父票 #2150;所有者三规矩第一条的落点)。

量的数与用法见文件尾 argparse help 与 docs/reports/2026-12-28-arch-review/
task-impl-2150-benchmark.md 的「脚本要量的数」表;键名固定,前后对比靠它
对齐。只读:数据目录零写入(writes_seen 自证),只读 LMDB 句柄走
open_env_read(readonly + lock=False);批量进程池是唯一允许的子进程,
收尾查 /proc/self/task/*/children 必须为 0。

现成实现(任务书 §现成实现,2026-12-28 查过):bench_lookup.py(61 个固定
地址均值 + 逐位一致门)、bench_scan.py(只量扫描)、bench_serializer.py
(只量序列化)、scripts/bench_lmdb.py(单源原始库)、scripts/
bench_lookup_gate.py(1500 地理网段首地址对拍两份数据目录)——都不量
「威胁命中样本、冷态、批量、非 IP 键、每多一个源的代价」,故新写;
退出码 0/1/2 与 JSON 落盘约定照抄 bench_lookup_gate.py。只用标准库。

确定性策略:全部迭代先 sorted;抽样只用模块内 random.Random(seed) 实例
(不动全局);不设 PYTHONHASHSEED 重启(避免测试进程里 execv 意外)。
数据每天在变,跨天比较必须 --reuse-samples 钉同一批样本。

用法:
  python scripts/bench_query_speed.py measure --data <数据目录> \
      --out <json> [--rounds 3] [--cold-rounds 1] [--no-cold] \
      [--seed 2150] [--reuse-samples 旧.json]
  python scripts/bench_query_speed.py compare --before a.json b.json \
      --after c.json d.json [--gate 1.10]
退出码:measure 0 正常;compare 0 没有变慢 / 1 至少一项变慢 /
2 用法错误或两边样本 / 数据指纹不一致。
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import random
import socket
import statistics
import subprocess
import sys
import time
from pathlib import Path

SCHEMA = "bench_query_speed/1"

# 逐 IP 计时的五个键(批查与键型等另有专项节);限制因素按任务书口径写死。
LATENCY_KEYS = {
    "warm_single_hit_ms": "热态 = CPU 与页缓存(样本整批预热后计时)",
    "warm_single_random_ms": "热态 = CPU 与页缓存(样本整批预热后计时)",
    "warm_cpu_ms_per_lookup": "热态 = 纯 CPU(process_time 差值 / 次数)",
    "coldsim_single_hit_ms": "冷态模拟 = 磁盘(fadvise 逐出后计时;清不干净"
                             "时 cold_sim.valid=false,数偏热)",
    "coldsim_single_random_ms": "冷态模拟 = 磁盘(同上)",
}

_BACKEND = Path(__file__).resolve().parent.parent / "backend"
sys.path.insert(0, str(_BACKEND))  # ipdb 一律用本仓 backend/ 的包

# ── 纯抽样(不碰 ipdb,测试直接调)────────────────────────────────


def _is_public_v4(ip) -> bool:
    return not (ip.is_private or ip.is_reserved or ip.is_loopback
                or ip.is_link_local or ip.is_multicast or ip.is_unspecified)


def sample_random_ips(rng: random.Random, n: int = 300) -> list[str]:
    """n 个随机公网 IPv4(排除保留段);确定性只由 rng 决定。"""
    import ipaddress
    out = []
    seen = set()
    while len(out) < n:
        v = rng.getrandbits(32)
        ip = ipaddress.IPv4Address(v)
        if not _is_public_v4(ip) or str(ip) in seen:
            continue
        seen.add(str(ip))
        out.append(str(ip))
    return out


def _key_to_ip(key: bytes) -> str | None:
    """LMDB 主库键 → IP 串。4/5 字节 = IPv4(新格式尾字节非地址),
    16/17 字节 = IPv6;其余(反查登记等)不是地址行,给 None。"""
    import ipaddress
    if len(key) in (4, 5):
        return str(ipaddress.IPv4Address(key[:4]))
    if len(key) in (16, 17):
        return str(ipaddress.IPv6Address(key[:16]))
    return None


# ── measure ────────────────────────────────────────────────────────

def _percentile(sorted_vals: list[float], q: float) -> float:
    """分位数 = 排序后取整下标(本脚本固定口径;len=0 不会发生,守一手)。"""
    if not sorted_vals:
        return 0.0
    idx = min(len(sorted_vals) - 1, int(q * len(sorted_vals)))
    return sorted_vals[idx]


def _stats_from_ns(samples_ns: list[int], floor_ms: float = 0.0) -> dict:
    """逐次 perf_counter_ns 采样 → n/p50/p90/p99/max/mean(毫秒,4 位)。"""
    s = sorted(samples_ns)
    ms = [max(floor_ms, ns / 1e6) for ns in s]
    return {
        "n": len(ms),
        "p50_ms": round(_percentile(ms, 0.50), 4),
        "p90_ms": round(_percentile(ms, 0.90), 4),
        "p99_ms": round(_percentile(ms, 0.99), 4),
        "max_ms": round(ms[-1], 4),
        "mean_ms": round(sum(ms) / len(ms), 4),
    }


def _round_entry(samples_ns: list[int]) -> dict:
    st = _stats_from_ns(samples_ns)
    st["min_p50_ms"] = st["p50_ms"]      # 单轮 min/max 由 compare 聚合
    st["max_p50_ms"] = st["p50_ms"]
    return st


def _timed_lookups(registry, ips: list[str],
                   allowed=None) -> list[int]:
    """逐 IP 计时一次 lookup(perf_counter_ns),返回纳秒采样列。"""
    out = []
    for ip in ips:
        t0 = time.perf_counter_ns()
        registry.lookup(ip, allowed)
        out.append(time.perf_counter_ns() - t0)
    return out


def _read_envs(registry, source) -> tuple[object, int]:
    from ipdb._sources._lmdb import env_dir, open_env_read, read_ptr
    epoch = read_ptr(source._lmdb_base)
    return open_env_read(env_dir(source._lmdb_base, epoch)), epoch


def sample_hit_ips(registry, rng: random.Random, total: int = 100,
                   min_sources: int = 5, max_sources: int = 6,
                   cap_scan: int = 5_000_000) -> tuple[list[str], list[str], bool]:
    """等距游标取真实库键当命中样本。优先威胁类源 ≥5 个;不够就回落到
    任何有纪元的源(返回 fallback=True,measure 记 caveat)。游标逐键
    步进,每 step 个收一个;不整库扫(cap_scan 封顶)。"""
    from ipdb._sources._lmdb import read_ptr

    def _readable(s) -> bool:
        base = getattr(s, "_lmdb_base", None)
        return base is not None and read_ptr(base) is not None

    threats = sorted((s for s in registry.enabled_sources()
                      if getattr(s, "category", "") == "threat" and _readable(s)),
                     key=lambda s: s.name)
    fallback = len(threats) < min_sources
    pool = threats if not fallback else sorted(
        (s for s in registry.enabled_sources() if _readable(s)),
        key=lambda s: s.name)
    chosen = pool[:max_sources]
    per = max(1, -(-total // max(1, len(chosen))))
    ips: list[str] = []
    for s in chosen:
        env, _epoch = _read_envs(registry, s)
        entries = env.stat().get("entries", 0)
        step = max(1, entries // per)
        got = scanned = 0
        with env.begin() as txn:
            cur = txn.cursor()
            if cur.first():
                while cur.next() and got < per and scanned < cap_scan:
                    scanned += 1
                    if scanned % step:
                        continue
                    ip = _key_to_ip(cur.key())
                    if ip is not None:
                        ips.append(ip)
                        got += 1
        # 句柄留在 open_env_read 的复用表里(仓内「旧 env 不显式 close」约定)
    rng.shuffle(ips)
    return ips[:total], [s.name for s in chosen], fallback


def _has_evidence(r) -> bool:
    """lookup 结果里有没有真证据:classifications / attributes 非空,或
    country / asn 这类合并字段带来源归属(回落到地理类源时证据在这里)。"""
    if r is None or getattr(r, "is_reserved", False):
        return False
    if getattr(r, "classifications", None) or getattr(r, "attributes", None):
        return True
    for fname in ("country", "asn"):
        mf = getattr(r, fname, None)
        if mf is not None and getattr(mf, "sources", None):
            return True
    return False


def sample_key_type(registry, v4_pool: list[str], v6_pool: list[str],
                    per_type: int = 50, cap_scan: int = 3_000_000) -> dict:
    """五类键各取真实键热态测 p50。IPv4/IPv6 用已抽样本;域名/网址/哈希
    从带键源 keys_base 等距游标取。库里没有 → null + reason。"""
    from ipdb import _revindex
    from ipdb._strkeys import iter_canonical_keys
    out: dict = {
        "IPv4": {"n": min(per_type, len(v4_pool)),
                 "keys": v4_pool[:per_type]} if v4_pool else None,
        "IPv6": {"n": min(per_type, len(v6_pool)),
                 "keys": v6_pool[:per_type]} if v6_pool else None,
    }
    want = {"domain": [], "url": [], "hash": []}
    remaining = {k: per_type for k in want}
    scanned = 0
    key_sources = sorted((s for s in registry.enabled_sources()
                          if getattr(s, "has_keys", False)),
                         key=lambda s: s.name)
    for s in key_sources:
        if not any(remaining.values()):
            break
        try:
            for key in iter_canonical_keys(s.keys_base):
                scanned += 1
                if scanned > cap_scan:
                    break
                kt = _revindex.key_type_of(key)
                if kt in remaining and remaining[kt] > 0:
                    want[kt].append(key)
                    remaining[kt] -= 1
                    if not any(remaining.values()):
                        break
        except Exception as e:  # 坏键库:该源跳过,不拖死整项
            out.setdefault("key_source_errors", []).append(
                {"source": s.name, "error": type(e).__name__})
    for kt, keys in want.items():
        out[kt] = {"n": len(keys), "keys": keys} if keys else None
        out[f"{kt}_reason"] = None if keys else (
            "无带键源" if not key_sources else "键库抽样不足(扫描封顶)")
    if out["IPv4"] is None:
        out["IPv4_reason"] = "无 IPv4 样本"
    if out["IPv6"] is None:
        out["IPv6_reason"] = "无 IPv6 样本"
    return out


def _run_key_type_round(registry, key_type: dict) -> dict:
    rows = []
    for name in ("IPv4", "IPv6", "domain", "url", "hash"):
        entry = key_type.get(name)
        if entry is None:
            continue
        ns = _timed_lookups(registry, entry["keys"])
        st = _stats_from_ns(ns)
        rows.append({"type": name, "n": st["n"], "p50_ms": st["p50_ms"]})
    p50s = [r["p50_ms"] for r in rows if r["n"]]
    return {"per_type": rows,
            "p50_ms": round(statistics.median(p50s), 4) if p50s else None}


def _timed_key_type(registry, key_type: dict, rounds: int) -> dict:
    """键型查询热态计时:键型间混跑 rounds 轮,汇总各型 p50 与整项中位。"""
    per_round = [_run_key_type_round(registry, key_type) for _ in range(rounds)]
    p50s = [r["p50_ms"] for r in per_round if r["p50_ms"] is not None]
    by_type: dict[str, list[float]] = {}
    for r in per_round:
        for row in r["per_type"]:
            by_type.setdefault(row["type"], []).append(row["p50_ms"])
    per_type_agg = {t: {"n": key_type[t]["n"],
                        "p50_ms": round(statistics.median(v), 4)}
                    for t, v in by_type.items()}
    return {"median_p50_ms": (round(statistics.median(p50s), 4)
                              if p50s else None),
            "per_type": per_type_agg,
            "rounds": per_round}


def _meminfo_cached_kb() -> int | None:
    for line in Path("/proc/meminfo").read_text().splitlines():
        if line.startswith("Cached:"):
            return int(line.split()[1])
    return None


def _data_mdb_paths(data_dir: Path) -> list[Path]:
    return [p for p in sorted(data_dir.rglob("data.mdb")) if p.is_file()]


def _drop_page_cache(paths: list[Path]) -> int:
    n = 0
    for p in paths:
        try:
            fd = os.open(p, os.O_RDONLY)
            try:
                os.posix_fadvise(fd, 0, 0, os.POSIX_FADV_DONTNEED)
            finally:
                os.close(fd)
            n += 1
        except OSError:
            continue
    return n


def _run_cold_round(registry, hit_ips: list[str], random_ips: list[str],
                    rng: random.Random, data_dir: Path,
                    total_data_mb: float) -> dict:
    """close_read_envs + fadvise 逐出 → 冷态计时两组样本(种子打乱顺序)。"""
    from ipdb._sources._lmdb import close_read_envs
    closed = close_read_envs()
    cached_before = _meminfo_cached_kb()
    evicted = _drop_page_cache(_data_mdb_paths(data_dir))
    cached_after = _meminfo_cached_kb()
    evicted_mb = ((cached_before - cached_after) / 1024.0
                  if cached_before is not None and cached_after is not None
                  else None)
    valid = bool(evicted_mb is not None
                 and evicted_mb >= total_data_mb / 2.0)
    hit_order = hit_ips[:]
    rand_order = random_ips[:]
    rng.shuffle(hit_order)
    rng.shuffle(rand_order)
    hit_ns = _timed_lookups(registry, hit_order)
    rand_ns = _timed_lookups(registry, rand_order)
    return {
        "closed_envs": closed,
        "fadvise_files": evicted,
        "evicted_mb": (round(evicted_mb, 1) if evicted_mb is not None else None),
        "valid": valid,
        "warm_single_hit_ms": _round_entry(hit_ns),
        "warm_single_random_ms": _round_entry(rand_ns),
    }


def _batch_once(registry, batch_pool, ips: list[str], pool,
                allowed=None) -> int:
    """一批 301 走生产批量路径的同一分片函数;pool 为空 = 单进程内联。"""
    if pool is None or len(ips) <= batch_pool.INLINE_THRESHOLD:
        rows = batch_pool._work_chunk(ips, allowed)
    else:
        chunks = [ips[i:i + batch_pool.CHUNK]
                  for i in range(0, len(ips), batch_pool.CHUNK)]
        futures = [pool.submit(batch_pool._work_chunk, c, allowed)
                   for c in chunks]
        rows = [r for f in futures for r in f.result()]
    return len(rows)


def count_child_processes() -> int:
    """在跑的子进程数。不计 multiprocessing 的 resource_tracker:spawn 语境
    自带的记账进程(#2151 基线实测:它会活到解释器退出),不是查询 worker,
    算进去池模式恒不为 0、自证永远过不了。"""
    total = 0
    tasks = Path("/proc/self/task")
    if not tasks.exists():
        return 0
    for t in tasks.iterdir():
        children = t / "children"
        if children.exists():
            for name in children.read_text().split():
                try:
                    cmd = Path(f"/proc/{name}/cmdline").read_text(
                        errors="replace")
                except OSError:
                    cmd = ""
                if "resource_tracker" not in cmd:
                    total += 1
    return total


def _mem_available_mb() -> int | None:
    for line in Path("/proc/meminfo").read_text().splitlines():
        if line.startswith("MemAvailable:"):
            return int(line.split()[1]) // 1024
    return None


def _env_section(repo_dir: Path) -> dict:
    def _git(args):
        try:
            return subprocess.run(["git", *args], cwd=repo_dir,
                                  capture_output=True, text=True,
                                  timeout=10).stdout.strip() or None
        except Exception:
            return None
    return {
        "nproc": os.cpu_count(),
        "loadavg": (Path("/proc/loadavg").read_text().strip()
                    if Path("/proc/loadavg").exists() else None),
        "mem_available_mb_start": _mem_available_mb(),
        "kernel": platform.release(),
        "hostname": socket.gethostname(),
        "git_head": _git(["rev-parse", "HEAD"]),
        "git_dirty": _git(["status", "--porcelain"]) is not None
                     and bool(_git(["status", "--porcelain"])),
    }


def _data_section(registry, data_dir: Path, marker: Path) -> dict:
    from ipdb._sources._lmdb import read_ptr
    libs = _data_mdb_paths(data_dir)
    total_bytes = sum(p.stat().st_size for p in libs)
    epochs = {}
    for s in sorted(registry.enabled_sources(), key=lambda s: s.name):
        base = getattr(s, "_lmdb_base", None)
        epochs[s.name] = read_ptr(base) if base is not None else None
    epochs_md5 = hashlib.md5(
        json.dumps(epochs, sort_keys=True).encode()).hexdigest()
    try:
        # LMDB 只读环境打开时也会更新 lock.mdb(读者表),不算写;数据
        # 本体 data.mdb 的 mtime 才是写信号
        out = subprocess.run(
            ["find", str(data_dir), "-newer", str(marker), "-type", "f",
             "!", "-name", "lock.mdb"],
            capture_output=True, text=True, timeout=60)
        newer = [l for l in out.stdout.splitlines() if l]
    except Exception:
        newer = ["find 失败"]
    return {
        "lib_dir_count": len({p.parent for p in libs}),
        "data_mdb_bytes": total_bytes,
        "epochs_md5": epochs_md5,
        "writes_seen": len(newer),
        "writes_seen_files": newer[:20],
    }


def run_measure(data_dir: Path, out_dir: Path, *, rounds: int = 3,
                cold_rounds: int = 1, seed: int = 2150,
                reuse_samples: Path | None = None,
                inline_batch: bool = False) -> dict:
    """跑一轮完整测量,返回 measure 文档(不落盘;CLI 层负责写 JSON)。"""
    os.environ["IP_RADAR_DATA_DIR"] = str(data_dir)
    from ipdb import _registry as registry
    from ipdb import _batch_pool

    out_dir.mkdir(parents=True, exist_ok=True)
    marker = out_dir / f".bench-query-marker-{os.getpid()}"
    marker.write_text("")
    mem_start = _mem_available_mb()

    registry.load_db()
    rng = random.Random(seed)

    # 抽样(命中 / 随机)
    if reuse_samples is not None:
        old = json.loads(Path(reuse_samples).read_text())
        hit_ips = old["samples"]["hit_ips"]
        random_ips = old["samples"]["random_ips"]
        sampling = {"sources": old.get("sampling", {}).get("sources"),
                    "fallback": None, "reused_from": str(reuse_samples)}
        # 复用样本时不再重判 fallback;hit_count 照实重数
    else:
        hit_ips, hit_sources, fallback = sample_hit_ips(registry, rng)
        random_ips = sample_random_ips(rng, 300)
        sampling = {"sources": hit_sources, "fallback": fallback,
                    "reused_from": None}
    threat_names = sorted(s.name for s in registry.enabled_sources()
                          if getattr(s, "category", "") == "threat")
    # hit_count 的口径 = 至少命中一个「有纪元的威胁类源」;回落抽样时
    # 改按命中样本自己的来源源名单数(小数据 / CI 里威胁源没数据)。
    from ipdb._sources._lmdb import read_ptr
    readable_threat = frozenset(
        s.name for s in registry.enabled_sources()
        if getattr(s, "category", "") == "threat"
        and getattr(s, "_lmdb_base", None) is not None
        and read_ptr(s._lmdb_base) is not None)
    hit_allowed = readable_threat or frozenset(sampling["sources"] or [])
    threat_set = hit_allowed

    # hit_count:命中样本里至少命中一个威胁类源的个数(定义即口径)
    hit_count = 0
    for ip in hit_ips:
        if _has_evidence(registry.lookup(ip, threat_set)):
            hit_count += 1
    caveats: list[str] = []
    if sampling.get("fallback"):
        caveats.append("威胁类源不足 5 个,命中样本回落到任何有纪元的源")
    if hit_count < 80:
        caveats.append(f"hit_count={hit_count} < 80:命中样本可能不纯")

    # 热态:先整批预热,再计时 rounds 轮
    for ip in hit_ips + random_ips:
        registry.lookup(ip)
    metrics: dict[str, dict] = {}
    for key, ips in (("warm_single_hit_ms", hit_ips),
                     ("warm_single_random_ms", random_ips)):
        round_entries = [_round_entry(_timed_lookups(registry, ips))
                         for _ in range(rounds)]
        p50s = [r["p50_ms"] for r in round_entries]
        metrics[key] = {"limit": LATENCY_KEYS[key],
                        "median_p50_ms": round(statistics.median(p50s), 4),
                        "rounds": round_entries}
    # CPU 口径:process_time 差值 / 次数, rounds 轮取中位
    cpu_ms_rounds = []
    for _ in range(rounds):
        c0 = time.process_time_ns()
        for ip in random_ips:
            registry.lookup(ip)
        cpu_ms_rounds.append({"n": len(random_ips),
                              "p50_ms": round(
                                  (time.process_time_ns() - c0) / 1e6
                                  / len(random_ips), 4)})
    metrics["warm_cpu_ms_per_lookup"] = {
        "limit": LATENCY_KEYS["warm_cpu_ms_per_lookup"],
        "median_p50_ms": round(statistics.median(
            r["p50_ms"] for r in cpu_ms_rounds), 4),
        "rounds": cpu_ms_rounds}

    # 批量(301 = 随机 300 + 命中[0]);生产缺省并发布局,失败退内联
    batch_ips = random_ips + [hit_ips[0]]
    cpu, ram_avail = _batch_pool.detect_host()
    layout = _batch_pool.resolve_layout(cpu, ram_avail, dict(os.environ))
    # inline(冒烟/CI)不建池:build_pools 的 spawn 池一建就有子进程,
    # 违背「收尾子进程数为 0」的自证(#2151 定向测试钉了这条)。
    pool = None if inline_batch else _batch_pool.build_pools(
        cpu, ram_avail, dict(os.environ)).pool
    batch_mode = "inline" if pool is None else f"pool_m{layout[1]}"
    batch_rows = []
    seq_rows = []
    for _ in range(max(1, rounds)):
        t0 = time.perf_counter()
        nrows = _batch_once(registry, _batch_pool, batch_ips, pool)
        batch_rows.append(round(time.perf_counter() - t0, 4))
        t0 = time.perf_counter()
        _batch_once(registry, _batch_pool, batch_ips, None)
        seq_rows.append(round(time.perf_counter() - t0, 4))
    if pool is not None:
        pool.shutdown(wait=True)
    batch = {
        "ips": len(batch_ips),
        "rows": nrows,
        "mode": batch_mode,
        "layout_n": layout[0],
        "layout_m": layout[1],
        "batch_301_s": round(statistics.median(batch_rows), 4),
        "batch_301_ips_per_s": round(
            len(batch_ips) / statistics.median(batch_rows), 1),
        "batch_301_seq_s": round(statistics.median(seq_rows), 4),
        "rounds_s": batch_rows,
        "seq_rounds_s": seq_rows,
    }

    # 非 IP 键
    v6_pool = [ip for ip in hit_ips + random_ips if ":" in ip]
    v4_pool = [ip for ip in hit_ips + random_ips if ":" not in ip]
    key_type = sample_key_type(registry, v4_pool, v6_pool)
    key_timed = _timed_key_type(registry, key_type, rounds)
    key_section = {"median_p50_ms": key_timed["median_p50_ms"],
                   "rounds": key_timed["rounds"]}
    for t in ("IPv4", "IPv6", "domain", "url", "hash"):
        raw = key_type[t]
        if raw is None:
            key_section[t] = None
            key_section[f"{t}_reason"] = key_type[f"{t}_reason"]
        else:
            agg = key_timed["per_type"].get(t, {})
            key_section[t] = {"n": raw["n"],
                              "p50_ms": agg.get("p50_ms")}

    # 每多一个源的代价:全部「有数据的源」vs 偶数位那一半(没数据的源
    # 每查零代价,算进去只会加噪声)
    from ipdb._sources._lmdb import read_ptr as _read_ptr
    all_names = sorted(
        s.name for s in registry.enabled_sources()
        if getattr(s, "_lmdb_base", None) is not None
        and _read_ptr(s._lmdb_base) is not None)
    half_names = all_names[0::2]
    full_p50 = metrics["warm_single_random_ms"]["median_p50_ms"]
    if sorted(half_names) == all_names or len(all_names) < 2:
        sources_marginal = {
            "sources_full": len(all_names), "sources_half": len(half_names),
            "p50_full_ms": full_p50, "p50_half_ms": None,
            "ms_per_source": None,
            "note": "源数为 1 或偶数位名单=全名单,差值不可算"}
    else:
        round_entries = [
            _round_entry(_timed_lookups(
                registry, random_ips, frozenset(half_names)))
            for _ in range(rounds)]
        half_p50 = round(
            statistics.median([r["p50_ms"] for r in round_entries]), 4)
        ms_per_source = ((full_p50 - half_p50)
                         / (len(all_names) - len(half_names)))
        sources_marginal = {
            "sources_full": len(all_names), "sources_half": len(half_names),
            "p50_full_ms": full_p50, "p50_half_ms": half_p50,
            "ms_per_source": round(ms_per_source, 4),
            "rounds": round_entries}

    # 冷态模拟
    if cold_rounds > 0:
        total_data_mb = sum(
            p.stat().st_size for p in _data_mdb_paths(data_dir)) / (1024 * 1024)
        cold_round_entries = [
            _run_cold_round(registry, hit_ips, random_ips, rng, data_dir,
                            total_data_mb)
            for _ in range(cold_rounds)]
        all_valid = all(r["valid"] for r in cold_round_entries)
        cold_sim = {
            "data_mb": round(total_data_mb, 1),
            "valid": all_valid,
            "skipped": False,
            "evicted_mb": [r["evicted_mb"] for r in cold_round_entries],
            "rounds": cold_round_entries,
        }
        for key in ("coldsim_single_hit_ms", "coldsim_single_random_ms"):
            src = "warm_single_hit_ms" if key.endswith("hit_ms") \
                else "warm_single_random_ms"
            p50s = [r[src]["p50_ms"] for r in cold_round_entries]
            metrics[key] = {
                "limit": LATENCY_KEYS[key] + ("" if all_valid
                                              else "(本次没清干净,数偏热)"),
                "median_p50_ms": round(statistics.median(p50s), 4),
                "rounds": [r[src] for r in cold_round_entries]}
        if not all_valid:
            caveats.append("冷态模拟没把页缓存清到数据体积的一半,冷态数偏热")
    else:
        cold_sim = {"skipped": True, "valid": None, "rounds": []}

    children = count_child_processes()

    env_sec = _env_section(_BACKEND)
    env_sec["mem_available_mb_end"] = _mem_available_mb()
    data_sec = _data_section(registry, data_dir, marker)

    doc = {
        "schema": SCHEMA,
        "kind": "measure",
        "created": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "env": env_sec,
        "data": data_sec,
        "samples": {"hit_ips": hit_ips, "random_ips": random_ips,
                    "seed": seed},
        "sampling": {**sampling, "hit_count": hit_count,
                     "threat_source_count": len(threat_names)},
        "metrics": metrics,
        "batch": batch,
        "key_type": {**key_section,
                     "available": {k: key_type[k] is not None
                                   for k in ("IPv4", "IPv6", "domain",
                                             "url", "hash")}},
        "sources_marginal": sources_marginal,
        "cold_sim": cold_sim,
        "caveats": caveats,
        "self_proof": {"children_at_exit": children,
                       "writes_seen": data_sec["writes_seen"]},
    }
    marker.unlink(missing_ok=True)
    print_measure_table(doc)
    return doc


def print_measure_table(doc: dict) -> None:
    rows = []
    for key, entry in doc["metrics"].items():
        r = entry["rounds"][-1] if entry["rounds"] else {}
        note = ""
        if key.startswith("coldsim") and not doc["cold_sim"].get("valid", True):
            note = "冷态没清干净"
        rows.append((key, entry.get("median_p50_ms"), r.get("p90_ms"),
                     r.get("p99_ms"), r.get("max_ms"), r.get("n"),
                     entry["limit"], note))
    print("| 键 | p50(ms) | p90 | p99 | max | n | 限制因素 | 备注 |")
    print("|---|---|---|---|---|---|---|---|")
    for row in rows:
        cells = ["" if v is None else str(v) for v in row]
        print("| " + " | ".join(cells) + " |")
    b = doc["batch"]
    print(f"\nbatch: {b['batch_301_s']}s / 301 IP(mode={b['mode']}, "
          f"{b['batch_301_ips_per_s']} IP/s;单进程参照 "
          f"{b['batch_301_seq_s']}s)")
    sm = doc["sources_marginal"]
    print(f"sources_marginal: 全 {sm['sources_full']} 源 "
          f"p50 {sm['p50_full_ms']}ms vs 半 {sm['sources_half']} 源 "
          f"p50 {sm['p50_half_ms']}ms → "
          f"{sm['ms_per_source']} ms/源")
    for c in doc["caveats"]:
        print(f"caveat: {c}")
    sp = doc["self_proof"]
    print(f"self_proof: writes_seen={sp['writes_seen']} "
          f"children_at_exit={sp['children_at_exit']}")


# ── compare ────────────────────────────────────────────────────────

def _flatten_median(doc: dict, key: str) -> dict | None:
    """一个键在前/后文档里的聚合:各轮 p50 的中位 + 各轮 p50 的范围。
    metrics 键走 rounds;batch 的秒/键型 p50 走专项节。"""
    if key in doc.get("metrics", {}):
        p50s = [r["p50_ms"] for r in doc["metrics"][key]["rounds"]]
    elif key == "batch_301_s":
        p50s = doc.get("batch", {}).get("rounds_s") or []
        if not p50s:
            p50s = [doc["batch"]["batch_301_s"]] \
                if "batch" in doc else []
    elif key == "key_type_ms":
        v = doc.get("key_type", {}).get("median_p50_ms")
        p50s = [v] if v is not None else []
    elif key == "sources_marginal_ms_per_source":
        v = doc.get("sources_marginal", {}).get("ms_per_source")
        p50s = [v] if v is not None else []
    else:
        return None
    if not p50s:
        return None
    # 范围 = 各轮 p50 的最小到最大,并入每轮自带的噪声端点(min/max_p50)
    los = [r.get("min_p50_ms", r["p50_ms"]) for r in
           (doc["metrics"][key]["rounds"] if key in doc.get("metrics", {})
            else [])] if key in doc.get("metrics", {}) else []
    his = [r.get("max_p50_ms", r["p50_ms"]) for r in
           (doc["metrics"][key]["rounds"] if key in doc.get("metrics", {})
            else [])] if key in doc.get("metrics", {}) else []
    vals = [statistics.median(p50s)]
    lo = min(vals + los) if los else min(vals)
    hi = max(vals + his) if his else max(vals)
    return {"median": statistics.median(p50s), "min": lo, "max": hi}


COMPARE_KEYS = list(LATENCY_KEYS) + ["batch_301_s", "key_type_ms",
                                     "sources_marginal_ms_per_source"]


def _fingerprint(doc: dict) -> tuple:
    s = doc.get("samples", {})
    return (json.dumps(s.get("hit_ips") + s.get("random_ips"),
                       sort_keys=True),
            doc.get("data", {}).get("epochs_md5"))


def cmd_compare(befores: list[dict], afters: list[dict],
                gate: float) -> int:
    """比较并打 Markdown 表;返回退出码(0/1/2)。"""
    if not befores or not afters:
        print("用法错误:--before / --after 至少要一份 JSON", file=sys.stderr)
        return 2
    fps_b = {_fingerprint(d) for d in befores}
    fps_a = {_fingerprint(d) for d in afters}
    if len(fps_b) != 1 or len(fps_a) != 1 or fps_b != fps_a:
        print("两边样本 / 数据指纹不一致,不比(先对齐 --reuse-samples 与"
              "数据目录再重测)", file=sys.stderr)
        return 2

    def _side(docs):
        return {"runs": len(docs),
                "machines": sorted({d.get("env", {}).get("hostname", "?")
                                    for d in docs}),
                "shas": sorted({str(d.get("env", {}).get("git_head"))
                                for d in docs})}
    b_side, a_side = _side(befores), _side(afters)
    print(f"前:{b_side['runs']} 轮 @ {','.join(b_side['machines'])} "
          f"(git {','.join(b_side['shas'])});后:{a_side['runs']} 轮 @ "
          f"{','.join(a_side['machines'])} (git {','.join(a_side['shas'])});"
          f"gate={gate}")
    print("| 键 | 前 p50 中位 | 后 p50 中位 | 前范围 | 后范围 | 比值 | 结论 |")
    print("|---|---|---|---|---|---|---|")
    any_slower = False
    for key in COMPARE_KEYS:
        b = _flatten_median(befores[0], key)
        a = _flatten_median(afters[0], key)
        if b is None or a is None:
            continue
        overlap = a["min"] <= b["max"] and b["min"] <= a["max"]
        ratio = (a["median"] / b["median"]) if b["median"] else float("inf")
        if overlap:
            verdict = "没有可测的差别"
        elif ratio > gate:
            verdict = "变慢"
            any_slower = True
        elif ratio < 1 / gate:
            verdict = "变快"
        else:
            verdict = "有差别,没过门槛"
        print(f"| {key} | {b['median']:.4f} | {a['median']:.4f} | "
              f"{b['min']:.4f}–{b['max']:.4f} | {a['min']:.4f}–"
              f"{a['max']:.4f} | {ratio:.3f} | {verdict} |")
    return 1 if any_slower else 0


# ── CLI ────────────────────────────────────────────────────────────

def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    m = sub.add_parser("measure", help="一个数据目录跑 N 轮取样基准")
    m.add_argument("--data", required=True, help="数据目录(只读)")
    m.add_argument("--out", required=True, help="结果 JSON 落盘路径")
    m.add_argument("--rounds", type=int, default=3)
    m.add_argument("--cold-rounds", type=int, default=1)
    m.add_argument("--no-cold", action="store_true",
                   help="跳过冷态模拟(--cold-rounds 0)")
    m.add_argument("--seed", type=int, default=2150)
    m.add_argument("--reuse-samples", metavar="OLD_JSON", default=None,
                   help="复用旧 measure JSON 的样本(跨天可比)")
    c = sub.add_parser("compare", help="前 / 后 measure JSON 对拍出表")
    c.add_argument("--before", nargs="+", required=True)
    c.add_argument("--after", nargs="+", required=True)
    c.add_argument("--gate", type=float, default=1.10,
                   help="不重叠且慢过此倍数判「变慢」(缺省 1.10)")
    a = ap.parse_args(argv)
    if a.cmd == "measure":
        doc = run_measure(
            Path(a.data), Path(a.out).resolve().parent,
            rounds=a.rounds,
            cold_rounds=0 if a.no_cold else a.cold_rounds,
            seed=a.seed,
            reuse_samples=Path(a.reuse_samples) if a.reuse_samples else None)
        Path(a.out).write_text(json.dumps(doc, indent=1, ensure_ascii=False)
                               + "\n")
        sp = doc["self_proof"]
        if sp["writes_seen"] != 0 or sp["children_at_exit"] != 0:
            print("自证不过:数据目录出现新文件或有子进程残留,把清单写进"
                  " impl-report,不许改库代码迁就", file=sys.stderr)
            return 2
        return 0
    befores = [json.loads(Path(p).read_text()) for p in a.before]
    afters = [json.loads(Path(p).read_text()) for p in a.after]
    return cmd_compare(befores, afters, a.gate)


if __name__ == "__main__":
    sys.exit(main())
