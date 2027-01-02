#!/usr/bin/env python3
"""只读查询速度基准(#2151,父票 #2150;所有者三规矩第一条的落点)。

量的数与用法见文件尾 argparse help 与 docs/reports/2026-12-28-arch-review/
task-impl-2150-benchmark.md 的「脚本要量的数」表;键名固定,前后对比靠它
对齐。只读:数据目录零写入(writes_seen 自证),只读 LMDB 句柄走
open_env_read(readonly + lock=False);批量进程池是唯一允许的子进程,
收尾查 /proc/self/task/*/children 必须为 0(批量池与键行池收尾都要
shutdown,M=1 布局只建键行池,同样要收,#2153 评审 F5)。

现成实现(任务书 §现成实现,2026-12-28 查过):bench_lookup.py(61 个固定
地址均值 + 逐位一致门)、bench_scan.py(只量扫描)、bench_serializer.py
(只量序列化)、scripts/bench_lmdb.py(单源原始库)、scripts/
bench_lookup_gate.py(1500 地理网段首地址对拍两份数据目录)——都不量
「威胁命中样本、冷态、批量、非 IP 键、每多一个源的代价」,故新写;
退出码 0/1/2 与 JSON 落盘约定照抄 bench_lookup_gate.py。只用标准库。

确定性策略:全部迭代先 sorted;抽样只用模块内 random.Random(seed) 实例
(不动全局);不设 PYTHONHASHSEED 重启(避免测试进程里 execv 意外)。
换数据目录重跑时用 --reuse-samples 沿用同一批样本(样本指纹单独校验:
纪元号变了它是救不了的,见 compare 的报错文案,#2153 评审 F11)。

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
import ctypes
import hashlib
import json
import mmap
import os
import resource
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

KEY_TYPES = ("IPv4", "IPv6", "domain", "url", "hash")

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


def _equidistant_idx(total: int, n: int) -> list[int]:
    """从 total 个里等距取 n 个的下标(升序、去重、含首尾);total ≤ n
    时全取;n == 1 时单点取中(除零在源头避开,#2153 评审 R2)。"""
    if total <= 0 or n <= 0:
        return []
    if n == 1:
        return [total // 2]
    if total <= n:
        return list(range(total))
    seen: dict[int, None] = {}
    for i in range(n):
        seen[round(i * (total - 1) / (n - 1))] = None
    return list(seen)


# ── measure ────────────────────────────────────────────────────────

def _percentile(sorted_vals: list[float], q: float) -> float:
    """分位数 = 排序后取整下标(本脚本固定口径)。"""
    idx = min(len(sorted_vals) - 1, int(q * len(sorted_vals)))
    return sorted_vals[idx]


def _stats_from_ns(samples_ns: list[int]) -> dict:
    """逐次 perf_counter_ns 采样 → n/p50/p90/p99/max/mean(毫秒,4 位)。"""
    s = sorted(samples_ns)
    ms = [ns / 1e6 for ns in s]
    return {
        "n": len(ms),
        "p50_ms": round(_percentile(ms, 0.50), 4),
        "p90_ms": round(_percentile(ms, 0.90), 4),
        "p99_ms": round(_percentile(ms, 0.99), 4),
        "max_ms": round(ms[-1], 4),
        "mean_ms": round(sum(ms) / len(ms), 4),
    }


def _timed_lookups(registry, ips: list[str],
                   allowed=None) -> list[int]:
    """逐 IP 计时一次 lookup(perf_counter_ns),返回纳秒采样列。"""
    out = []
    for ip in ips:
        t0 = time.perf_counter_ns()
        registry.lookup(ip, allowed)
        out.append(time.perf_counter_ns() - t0)
    return out


def _timed_key_lookups(registry, keys: list[str]) -> list[int]:
    """逐键计时一次 lookup_key(非 IP 键真正的查询路径,#2153 评审 F1:
    Registry.lookup 只收 IP,喂非 IP 键量到的是地址解析失败的短路)。"""
    out = []
    for key in keys:
        t0 = time.perf_counter_ns()
        registry.lookup_key(key)
        out.append(time.perf_counter_ns() - t0)
    return out


def sample_hit_ips(registry, rng: random.Random, total: int = 100,
                   min_sources: int = 5, max_sources: int = 6,
                   cap_scan: int = 5_000_000) -> tuple[list[str], list[str], bool]:
    """等距游标取真实库键当命中样本。优先威胁类源 ≥5 个;不够就回落到
    任何有纪元的源(返回 fallback=True,measure 记 caveat)。游标逐键
    步进,每 step 个收一个;不整库扫(cap_scan 封顶)。"""
    from ipdb._sources._lmdb import (
        read_ptr, env_dir, open_env_read)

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
        env = open_env_read(env_dir(s._lmdb_base, read_ptr(s._lmdb_base)))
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
                    rng: random.Random, per_type: int = 50,
                    cap_scan: int = 3_000_000,
                    reuse: dict | None = None) -> dict:
    """五类键各取真实键热态测 p50。IPv4/IPv6 用已抽样本;域名/网址/哈希
    从带键源 keys_base 两遍扫:第一遍按源数各型键数(cap_scan 按源各自
    封顶),第二遍等距游标取,顺序用 rng 打乱(受种子控制)。抽出的键
    会写进 measure 文档 samples.key_type,--reuse-samples 原样沿用
    (#2153 评审 F10)。库里没有 → null + reason。"""
    from ipdb import _revindex
    from ipdb._strkeys import iter_canonical_keys
    out: dict = {
        "IPv4": {"n": min(per_type, len(v4_pool)),
                 "keys": v4_pool[:per_type]} if v4_pool else None,
        "IPv6": {"n": min(per_type, len(v6_pool)),
                 "keys": v6_pool[:per_type]} if v6_pool else None,
    }
    if reuse is not None:
        for kt in ("domain", "url", "hash"):
            keys = list(reuse.get(kt) or [])
            out[kt] = {"n": len(keys), "keys": keys} if keys else None
            out[f"{kt}_reason"] = None if keys else "复用样本里没有这一型"
        if out["IPv4"] is None:
            out["IPv4_reason"] = "无 IPv4 样本"
        if out["IPv6"] is None:
            out["IPv6_reason"] = "无 IPv6 样本"
        return out
    want: dict[str, list[str]] = {"domain": [], "url": [], "hash": []}
    key_sources = sorted((s for s in registry.enabled_sources()
                          if getattr(s, "has_keys", False)),
                         key=lambda s: s.name)
    for s in key_sources:
        if all(len(want[kt]) >= per_type for kt in want):
            break
        try:
            # 第一遍:该源各型键的条数(cap_scan 按源各自封顶)
            counts = {kt: 0 for kt in want}
            scanned = 0
            for key in iter_canonical_keys(s.keys_base):
                scanned += 1
                if scanned > cap_scan:
                    break
                kt = _revindex.key_type_of(key)
                if kt in counts:
                    counts[kt] += 1
            # 第二遍:等距游标取缺额
            targets = {kt: _equidistant_idx(
                counts[kt], max(0, per_type - len(want[kt])))
                for kt in want}
            picks = {kt: 0 for kt in want}
            seen = {kt: 0 for kt in want}
            scanned = 0
            for key in iter_canonical_keys(s.keys_base):
                scanned += 1
                if scanned > cap_scan:
                    break
                kt = _revindex.key_type_of(key)
                if kt not in seen:
                    continue
                seen[kt] += 1
                if (picks[kt] < len(targets[kt])
                        and seen[kt] - 1 == targets[kt][picks[kt]]):
                    want[kt].append(key)
                    picks[kt] += 1
        except Exception as e:  # 坏键库:该源跳过,不拖死整项;报出来是哪个源、什么原因
            out.setdefault("key_source_errors", []).append(
                {"source": s.name,
                 "error": f"{type(e).__name__}: {e}"})
    for kt, keys in want.items():
        rng.shuffle(keys)
        out[kt] = {"n": len(keys), "keys": keys} if keys else None
        out[f"{kt}_reason"] = None if keys else (
            "无带键源" if not key_sources else
            ("键库抽样出错(见 key_type.source_errors)"
             if out.get("key_source_errors")
             else "键库抽样不足(扫描封顶)"))
    if out["IPv4"] is None:
        out["IPv4_reason"] = "无 IPv4 样本"
    if out["IPv6"] is None:
        out["IPv6_reason"] = "无 IPv6 样本"
    return out


def _timed_key_type(registry, key_type: dict, rounds: int) -> dict:
    """键型查询热态计时 rounds 轮。IPv4/IPv6 是地址,走 lookup;其余键
    走键库真正的查询路径 lookup_key(批量键行走的就是它,#2153 评审 F1)。
    每型各出一行 p50 与逐轮值,compare 不再取跨型中位。"""
    per_type_p50s: dict[str, list[float]] = {}
    for _ in range(rounds):
        for name in KEY_TYPES:
            entry = key_type.get(name)
            if entry is None:
                continue
            if name in ("IPv4", "IPv6"):
                ns = _timed_lookups(registry, entry["keys"])
            else:
                ns = _timed_key_lookups(registry, entry["keys"])
            per_type_p50s.setdefault(name, []).append(
                _stats_from_ns(ns)["p50_ms"])
    return {t: {"n": key_type[t]["n"],
                "p50_ms": round(statistics.median(v), 4),
                "rounds": v}
            for t, v in per_type_p50s.items()}


def _meminfo_cached_kb() -> int | None:
    for line in Path("/proc/meminfo").read_text().splitlines():
        if line.startswith("Cached:"):
            return int(line.split()[1])
    return None


def _active_data_mdb_paths(registry) -> list[Path]:
    """启用源现役纪元的 data.mdb(逐源 read_ptr → env_dir)。查询真实
    走到的只有这些;数据目录 rglob 会把 gate/ 子树、hash-retention、
    旧纪元目录都算进来,冷态分母因此虚高(#2153 评审 F8)。"""
    from ipdb._sources._lmdb import env_dir, read_ptr
    paths = []
    for s in sorted(registry.enabled_sources(), key=lambda s: s.name):
        for attr in ("_lmdb_base", "_lmdb6_base"):
            base = getattr(s, attr, None)
            if base is None:
                continue
            base = Path(base)
            epoch = read_ptr(base)
            if epoch is None:
                continue
            p = env_dir(base, epoch) / "data.mdb"
            if p.is_file():
                paths.append(p)
    return paths


# resource 有意留在模块顶部 fail-loud(Linux/macOS 都有 getrusage;
# 连它都没有的平台,CPU/IO 口径整个不成立,基准不该半残地跑下去)。
# _LIBC 则相反:mincore 是加分项读数,缺了降级为 None(P2-9)。
try:
    _LIBC = ctypes.CDLL(None, use_errno=True)
    _LIBC.mmap.restype = ctypes.c_void_p  # 缺省 c_int 会截断 64 位地址(#2196 实测)
    # 参数类型必须显式声明:mmap 的 length 裸传 Python int 会被 ctypes
    # 按 32 位截断——2027-01-02 T43 正式量测中,4.8 GB 的 members.u16
    # 实际只映射了低 32 位(507 MB),随后全长 munmap/mincore 越 4.3 GB,
    # WSL2 内核对越界 unmap 回 SIGSEGV 而非 EINVAL,量具直接段错误
    # (dmesg 死点 ORIG_RAX=11)。文件 < 2 GB 时低 32 位不截断,所以
    # 此前从未踩到;回归测试见 test_mincore_resident_map_over_2gb_sparse。
    _LIBC.mmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int,
                           ctypes.c_int, ctypes.c_int, ctypes.c_long]
    _LIBC.munmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
    _LIBC.munmap.restype = ctypes.c_int
    _LIBC.mincore.argtypes = [ctypes.c_void_p, ctypes.c_size_t,
                              ctypes.POINTER(ctypes.c_ubyte)]
    _LIBC.mincore.restype = ctypes.c_int
except (OSError, AttributeError):
    _LIBC = None  # 无 mmap/mincore 的平台:驻留读数回 None,其余功能照常


def _mincore_resident_map(path: Path) -> list[bool] | None:
    """mincore(2) 逐页查一个文件的页缓存驻留位(#2196;现成实现闸:标准
    库 ctypes 直调,psutil 不提供按文件常驻页,fincore/vmtouch 容器里
    没有宿主才有)。MAP_SHARED 只读映射与 LMDB 共用同一份页缓存;映射
    用 libc.mmap 直调拿地址(Python mmap 对象是只读缓冲,ctypes 取不
    到起始地址)。读不了(权限/文件没了)回 None;平台没有 mmap/mincore
    (_LIBC 为 None)同样回 None。"""
    if _LIBC is None:
        return None
    try:
        fd = os.open(path, os.O_RDONLY)
        try:
            size = os.fstat(fd).st_size
            if size == 0:
                return []
            page = mmap.PAGESIZE
            aligned = (size + page - 1) // page * page
            addr = _LIBC.mmap(None, aligned, 0x1, 0x01, fd, 0)  # PROT_READ, MAP_SHARED
            if addr in (ctypes.c_void_p(-1).value, -1):
                return None
            try:
                npages = aligned // page
                vec = (ctypes.c_ubyte * npages)()
                if _LIBC.mincore(ctypes.c_void_p(addr),
                                 ctypes.c_size_t(aligned), vec) != 0:
                    return None
                return [bool(b & 1) for b in vec]
            finally:
                _LIBC.munmap(ctypes.c_void_p(addr), ctypes.c_size_t(aligned))
        finally:
            os.close(fd)
    except (OSError, ValueError, TypeError):
        return None


def _resident_stats(paths: list[Path]) -> dict:
    """一组 data.mdb 的常驻页统计(mb 与比例);全部读不出时各项 None。"""
    total_bytes = 0
    resident_bytes = 0
    readable = False
    page = mmap.PAGESIZE
    for p in paths:
        m = _mincore_resident_map(p)
        if m is None:
            continue
        readable = True
        total_bytes += p.stat().st_size
        resident_bytes += sum(m) * page
    if not readable:
        return {"resident_mb": None, "total_mb": None,
                "resident_ratio": None}
    return {"resident_mb": round(resident_bytes / (1024 * 1024), 1),
            "total_mb": round(total_bytes / (1024 * 1024), 1),
            "resident_ratio": (round(resident_bytes / total_bytes, 4)
                               if total_bytes else None)}


def _io_snapshot() -> dict:
    """进程 IO/缺页计数快照(#2196)。minflt/majflt 取 SELF + CHILDREN 之和
    ——池模式批量的缺页大多记在 worker 子进程账上(RUSAGE_CHILDREN);
    rchar/read_bytes 只读本进程(/proc/self/io 无子进程账,批量口径
    如实标注只含主进程)。读不到 /proc/self/io 的平台这些键为 None。"""
    ru_self = resource.getrusage(resource.RUSAGE_SELF)
    ru_ch = resource.getrusage(resource.RUSAGE_CHILDREN)
    out = {"minflt": ru_self.ru_minflt + ru_ch.ru_minflt,
           "majflt": ru_self.ru_majflt + ru_ch.ru_majflt}
    try:
        with open("/proc/self/io") as f:
            for line in f:
                if line.startswith(("rchar:", "read_bytes:")):
                    k, v = line.split(":")
                    out[k] = int(v)
    except OSError:
        out["rchar"] = None
        out["read_bytes"] = None
    return out


def _io_per_lookup_totals(acc: dict, n: int) -> dict:
    """累计 IO 差值平摊到每次查询(#2196)。某键没采到(平台不支持
    /proc/self/io)透传 None,不当 0 报(P2-8)。"""
    return {k: (round(acc[k] / n, 2) if n and acc.get(k) is not None else None)
            for k in ("minflt", "majflt", "rchar", "read_bytes")}


def _io_mean_skip_warmup(per_round: list[dict],
                         per_round_n: int) -> dict:
    """逐轮 IO 差值的均值弃预热首轮(同 _median_skip_warmup 口径,
    P1-3),再平摊到 per_round_n 次查询(R2-1/OCR-2197-2:批量一轮的
    差值覆盖整批 len(batch_ips) 个 IP,不除会放大整批倍数);某键只要
    有一轮没采到就整键透传 None,不拿半截数据当读数。"""
    use = per_round[1:] if len(per_round) > 1 else per_round
    out = {}
    for k in ("minflt", "majflt", "rchar", "read_bytes"):
        vals = [r.get(k) for r in use]
        mean = (sum(vals) / len(vals)
                if vals and all(v is not None for v in vals) else None)
        # 保留 4 位(R3-4:平摊后小读数两位小数会抹成 0,如 301 个
        # IP 一轮 1 次缺页 = 0.0033)。
        out[k] = (round(mean / per_round_n, 4)
                  if mean is not None else None)
    return out


def _cold_round_checks(evicted_mb: float | None, total_data_mb: float,
                       resident_ratio_after_drop: float | None) -> tuple[bool, bool]:
    """冷态两条判据各算各的(R2-7/OCR-2197-5:阈值只写这一处,
    valid 与 caveat / 表备注共用,不会各抄一份后漂移):
    ①系统 Cached 下降量 ≥ 现役数据体积一半(旧口径,#2153 评审 F8);
    ②fadvise 后 mincore 实测常驻比例 ≤ 0.5。返回 (evict_ok, resident_ok)。"""
    evict_ok = (evicted_mb is not None
                and evicted_mb >= total_data_mb / 2.0)
    resident_ok = (resident_ratio_after_drop is not None
                   and resident_ratio_after_drop <= 0.5)
    return evict_ok, resident_ok


def _cold_round_valid(evicted_mb: float | None, total_data_mb: float,
                      resident_ratio_after_drop: float | None) -> bool:
    """冷态有效判据,两条并列(#2196),判据本体在 _cold_round_checks。
    任一条不满足 = 数偏热,valid=False。"""
    evict_ok, resident_ok = _cold_round_checks(
        evicted_mb, total_data_mb, resident_ratio_after_drop)
    return evict_ok and resident_ok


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
                    rng: random.Random, paths: list[Path],
                    total_data_mb: float) -> dict:
    """close_read_envs + fadvise 逐出现役库 → 冷态计时两组样本(种子打乱
    顺序)。valid 两条并列(#2196,`_cold_round_valid`):旧的「Cached 下降
    量 ≥ 现役数据体积一半」是间接信号(两台目标机都够不着,valid=False
    是常态,#2153 评审 R4),新增第二条 mincore 实测常驻比例 ≤ 0.5 直接
    量「热态碰过的页是否被逐出」。False = 数偏热,不是「必假冷」。"""
    from ipdb._sources._lmdb import close_read_envs
    closed = close_read_envs()
    before_stats = _resident_stats(paths)
    cached_before = _meminfo_cached_kb()
    evicted = _drop_page_cache(paths)
    cached_after = _meminfo_cached_kb()
    evicted_mb = ((cached_before - cached_after) / 1024.0
                  if cached_before is not None and cached_after is not None
                  else None)
    after_stats = _resident_stats(paths)
    resident_ratio_after_drop = after_stats["resident_ratio"]
    valid = _cold_round_valid(evicted_mb, total_data_mb,
                              resident_ratio_after_drop)
    # 两条判据分开记(P2-6):caveat 与表备注要能说清哪条没过;
    # 阈值本体只在 _cold_round_checks 一处(R2-7)。
    evict_ok, resident_ok = _cold_round_checks(
        evicted_mb, total_data_mb, resident_ratio_after_drop)
    hit_order = hit_ips[:]
    rand_order = random_ips[:]
    rng.shuffle(hit_order)
    rng.shuffle(rand_order)
    io0 = _io_snapshot()
    hit_ns = _timed_lookups(registry, hit_order)
    io1 = _io_snapshot()
    io2 = _io_snapshot()
    rand_ns = _timed_lookups(registry, rand_order)
    io3 = _io_snapshot()

    def _cold_io(a, b, n):
        return {k: (round((b[k] - a[k]) / n, 2)
                    if n and a.get(k) is not None and b.get(k) is not None
                    else None)
                for k in ("minflt", "majflt", "rchar", "read_bytes")}

    return {
        "closed_envs": closed,
        "fadvise_files": evicted,
        "evicted_mb": (round(evicted_mb, 1) if evicted_mb is not None else None),
        "resident_mb_before": before_stats["resident_mb"],
        "resident_mb_after_drop": after_stats["resident_mb"],
        "total_mb": after_stats["total_mb"],
        "resident_ratio_after_drop": resident_ratio_after_drop,
        "valid": valid,
        "evict_ok": evict_ok,
        "resident_ok": resident_ok,
        # 冷态两块的每查询 IO(#2196):逐组前后取差平摊
        "io_per_lookup_hit": _cold_io(io0, io1, len(hit_order)),
        "io_per_lookup_random": _cold_io(io2, io3, len(rand_order)),
        "warm_single_hit_ms": _stats_from_ns(hit_ns),
        "warm_single_random_ms": _stats_from_ns(rand_ns),
    }


def _batch_once(batch_pool, ips: list[str], pool) -> int:
    """一批 301 走生产批量路径的同一分片函数;pool 为空 = 单进程内联。"""
    if pool is None or len(ips) <= batch_pool.INLINE_THRESHOLD:
        rows = batch_pool._work_chunk(ips, None)
    else:
        chunks = [ips[i:i + batch_pool.CHUNK]
                  for i in range(0, len(ips), batch_pool.CHUNK)]
        futures = [pool.submit(batch_pool._work_chunk, c, None)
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
        "git_dirty": bool(_git(["status", "--porcelain"])),
    }


def _data_section(registry, data_dir: Path, marker: Path) -> dict:
    from ipdb._sources._lmdb import read_ptr
    libs = _active_data_mdb_paths(registry)
    total_bytes = sum(p.stat().st_size for p in libs)
    epochs = {}
    for s in sorted(registry.enabled_sources(), key=lambda s: s.name):
        base = getattr(s, "_lmdb_base", None)
        epochs[s.name] = read_ptr(base) if base is not None else None
    epochs_md5 = hashlib.md5(
        json.dumps(epochs, sort_keys=True).encode()).hexdigest()
    try:
        out = subprocess.run(
            ["find", str(data_dir), "-newer", str(marker), "-type", "f"],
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


def measure_probe_impact(registry, ips, *, rounds: int = 2) -> dict:
    """#2176:量准入探针对单查的影响。探针常驻线程跑 exclusive.run
    (纯读),不碰查询路径;本段同一进程里边跑探针边计时同一批 IP,
    与探针关闭时的同键读数并列。预期无感;有感(>10%)就报主会话。
    对照源缺 binarydefense raw / 无其他可用 feed 时不跑,如实记原因。
    只读:exclusive.run 不写盘,writes_seen 自证不破。"""
    import threading
    from ipdb._eval.exclusive import run as exclusive_run
    from ipdb._admission_probe import pool_lookup
    have = [s for s in registry.enabled_sources()
            if getattr(s, "_path", None) and Path(s._path).is_file()]
    ctrl = next((s for s in have if s.name == "binarydefense"), None)
    feed = max((s for s in have if s is not ctrl),
               key=lambda s: Path(s._path).stat().st_size, default=None)
    if ctrl is None or feed is None:
        return {"ran": False,
                "note": "binarydefense raw 或候选 feed 缺失,探针段未跑"}
    off = [_stats_from_ns(_timed_lookups(registry, ips))
           for _ in range(rounds)]
    off_p50 = round(statistics.median(r["p50_ms"] for r in off), 4)
    err: list[str] = []

    def _probe():
        try:
            # OCR-2178-r1-2:与 probe_source 同口径,enabled 减私源。
            exclusive_run(feed._path, pool_lookup(
                feed.name, lookup=registry.lookup,
                enabled_names=registry.resolve_allowed(None)),
                control_path=ctrl._path)
        except Exception as e:   # 探针段失败不掩盖计时读数,如实记
            err.append(str(e))

    t = threading.Thread(target=_probe, daemon=True,
                         name="bench-probe-impact")
    on = []
    t.start()
    while t.is_alive():
        on.append(_stats_from_ns(_timed_lookups(registry, ips)))
    t.join()
    on_p50 = (round(statistics.median(r["p50_ms"] for r in on), 4)
              if on else None)
    return {"ran": not err, "error": err or None,
            "feed": feed.name, "control": ctrl.name,
            "probe_off_p50_ms": off_p50, "probe_on_p50_ms": on_p50,
            "on_rounds": len(on), "rounds": on}


def run_measure(data_dir: Path, out_dir: Path, *, rounds: int = 3,
                cold_rounds: int = 1, seed: int = 2150,
                reuse_samples: Path | None = None,
                inline_batch: bool = False,
                probe_impact: bool = False) -> dict:
    """跑一轮完整测量,返回 measure 文档(不落盘;CLI 层负责写 JSON)。"""
    os.environ["IP_RADAR_DATA_DIR"] = str(data_dir)
    from ipdb import _registry as registry
    from ipdb import _batch_pool

    out_dir.mkdir(parents=True, exist_ok=True)
    marker = out_dir / f".bench-query-marker-{os.getpid()}"
    marker.write_text("")
    try:

        registry.load_db()
        rng = random.Random(seed)

        # 抽样(命中 / 随机 / 键型)
        kt_reuse = None
        if reuse_samples is not None:
            old = json.loads(Path(reuse_samples).read_text())
            hit_ips = old["samples"]["hit_ips"]
            random_ips = old["samples"]["random_ips"]
            kt_reuse = old.get("samples", {}).get("key_type")
            sampling = {"sources": old.get("sampling", {}).get("sources"),
                        "fallback": None, "reused_from": str(reuse_samples)}
            # 复用样本时不再重判 fallback;hit_count 照实重数
        else:
            hit_ips, hit_sources, fallback = sample_hit_ips(registry, rng)
            random_ips = sample_random_ips(rng, 300)
            sampling = {"sources": hit_sources, "fallback": fallback,
                        "reused_from": None}
        if not hit_ips:
            raise SystemExit("数据目录没有有纪元的源,抽不出命中样本——"
                             "确认 --data 指向建过库的数据目录")
        # hit_count 的口径 = 至少命中一个「有纪元的威胁类源」(#2153 评审 R1:
        # threat_names / readable_threat / threat_set 三个名字并成一个)。
        from ipdb._sources._lmdb import read_ptr
        readable_threat = frozenset(
            s.name for s in registry.enabled_sources()
            if getattr(s, "category", "") == "threat"
            and getattr(s, "_lmdb_base", None) is not None
            and read_ptr(s._lmdb_base) is not None)
        threat_set = readable_threat or frozenset(sampling["sources"] or [])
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
            round_entries = []
            io_acc = {k: None for k in ("minflt", "majflt", "rchar", "read_bytes")}
            for _ in range(rounds):
                io0 = _io_snapshot()
                ns = _timed_lookups(registry, ips)
                io1 = _io_snapshot()
                round_entries.append(_stats_from_ns(ns))
                for k in io_acc:
                    if io0.get(k) is not None and io1.get(k) is not None:
                        io_acc[k] = (io_acc[k] or 0) + io1[k] - io0[k]
            p50s = [r["p50_ms"] for r in round_entries]
            metrics[key] = {"limit": LATENCY_KEYS[key],
                            "median_p50_ms": round(statistics.median(p50s), 4),
                            "rounds": round_entries,
                            # 每查询 IO 代价(#2196):热态逐轮取差后累计平摊
                            "io_per_lookup": _io_per_lookup_totals(
                                io_acc, rounds * len(ips))}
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
        # 池句柄整组留在 poolset 里:M=1 时 .pool 是 None、键行池在
        # .key_pool,只关 .pool 会把键行 worker 留在进程表里(#2153 评审 F5,
        # 2 核生产机正是 M=1)。收尾对两个执行器各 shutdown 一次。
        poolset = None if inline_batch else _batch_pool.build_pools(
            cpu, ram_avail, dict(os.environ))
        pool = poolset.pool if poolset is not None else None
        batch_mode = "inline" if pool is None else f"pool_m{layout[1]}"
        batch_rows = []
        seq_rows = []
        # 批量块 IO 两路分开取快照(P2-7):池路径(缺页大多记在 worker
        # 子进程账上,经 RUSAGE_CHILDREN 计入)与单进程内联参照路径各量
        # 各的,逐轮取差,由 _io_mean_skip_warmup 弃预热首轮后按整批
        # IP 数平摊(R2-1);不再把两路之和除一次总次数。
        batch_io_rounds = []
        seq_io_rounds = []
        _IO_KEYS = ("minflt", "majflt", "rchar", "read_bytes")
        for _ in range(max(1, rounds)):
            io0 = _io_snapshot()
            t0 = time.perf_counter()
            nrows = _batch_once(_batch_pool, batch_ips, pool)
            batch_rows.append(round(time.perf_counter() - t0, 4))
            io1 = _io_snapshot()
            batch_io_rounds.append(
                {k: (io1[k] - io0[k] if io0.get(k) is not None
                     and io1.get(k) is not None else None)
                 for k in _IO_KEYS})
            io0 = _io_snapshot()
            t0 = time.perf_counter()
            _batch_once(_batch_pool, batch_ips, None)
            seq_rows.append(round(time.perf_counter() - t0, 4))
            io1 = _io_snapshot()
            seq_io_rounds.append(
                {k: (io1[k] - io0[k] if io0.get(k) is not None
                     and io1.get(k) is not None else None)
                 for k in _IO_KEYS})
        if poolset is not None:
            for executor in (poolset.pool, poolset.key_pool):
                if executor is not None:
                    executor.shutdown(wait=True)

        def _median_skip_warmup(vals: list[float]) -> float:
            # 池模式首轮含 spawn 与 worker 里的 load_db,是预热(#2151 实测
            # 首轮 0.8s、后两轮 0.12–0.15s);多轮弃首轮取中位,单轮如实保留。
            use = vals[1:] if len(vals) > 1 else vals
            return statistics.median(use)

        batch = {
            "ips": len(batch_ips),
            "rows": nrows,
            "mode": batch_mode,
            "layout_n": layout[0],
            "layout_m": layout[1],
            "batch_301_s": round(_median_skip_warmup(batch_rows), 4),
            "batch_301_ips_per_s": round(
                len(batch_ips) / _median_skip_warmup(batch_rows), 1),
            "batch_301_seq_s": round(_median_skip_warmup(seq_rows), 4),
            "warmup_round_discarded": len(batch_rows) > 1,
            "rounds_s": batch_rows,
            "seq_rounds_s": seq_rows,
            # 批量每 IP 的 IO 代价(P2-7 / R2-1):池路径与内联参照路径
            # 分开,各自弃预热首轮后按 len(batch_ips) 平摊成每 IP;池
            # worker 的缺页经 CHILDREN 计入(#2196);rchar/read_bytes 无
            # 子进程账,只含主进程,读数时注意口径。
            "io_per_lookup": _io_mean_skip_warmup(batch_io_rounds,
                                                   per_round_n=len(batch_ips)),
            "io_per_lookup_seq": _io_mean_skip_warmup(seq_io_rounds,
                                                       per_round_n=len(batch_ips)),
        }

        # 非 IP 键(域名/网址/哈希走 lookup_key;样本落盘可跨天复用)
        v6_pool = [ip for ip in hit_ips + random_ips if ":" in ip]
        v4_pool = [ip for ip in hit_ips + random_ips if ":" not in ip]
        key_type = sample_key_type(registry, v4_pool, v6_pool, rng,
                                   reuse=kt_reuse)
        key_timed = _timed_key_type(registry, key_type, rounds)
        key_section: dict = {}
        for t in KEY_TYPES:
            raw = key_type[t]
            if raw is None:
                key_section[t] = None
                key_section[f"{t}_reason"] = key_type[f"{t}_reason"]
            else:
                key_section[t] = {"n": raw["n"],
                                  "p50_ms": key_timed[t]["p50_ms"],
                                  "rounds": key_timed[t]["rounds"]}
        for err in key_type.get("key_source_errors", []):
            caveats.append(f"键库抽样跳过源 {err['source']}: "
                           f"{err['error']}(见 key_type.source_errors)")

        # 每多一个源的代价:全部「有数据的源」vs 偶数位那一半(没数据的源
        # 每查零代价,算进去只会加噪声)
        all_names = sorted(
            s.name for s in registry.enabled_sources()
            if getattr(s, "_lmdb_base", None) is not None
            and read_ptr(s._lmdb_base) is not None)
        half_names = all_names[0::2]
        full_p50 = metrics["warm_single_random_ms"]["median_p50_ms"]
        if len(all_names) < 2:  # 偶数位名单 = 全名单,差值不可算
            sources_marginal = {
                "sources_full": len(all_names), "sources_half": len(half_names),
                "p50_full_ms": full_p50, "p50_half_ms": None,
                "ms_per_source": None,
                "note": "源数为 1 或偶数位名单=全名单,差值不可算"}
        else:
            round_entries = [
                _stats_from_ns(_timed_lookups(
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

        # 热态常驻比例(#2196):趁页缓存还热时量一次,写进 data 段;
        # 冷态轮会把它逐出,之后量就不是热态值了。
        warm_resident_ratio = _resident_stats(
            _active_data_mdb_paths(registry))["resident_ratio"]

        # 冷态模拟(逐出与分母都只算启用源的现役纪元库,F8)
        if cold_rounds > 0:
            cold_paths = _active_data_mdb_paths(registry)
            total_data_mb = sum(
                p.stat().st_size for p in cold_paths) / (1024 * 1024)
            cold_round_entries = [
                _run_cold_round(registry, hit_ips, random_ips, rng, cold_paths,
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
                io_src = "io_per_lookup_hit" if key.endswith("hit_ms") \
                    else "io_per_lookup_random"
                p50s = [r[src]["p50_ms"] for r in cold_round_entries]
                warm_p50 = metrics[src]["median_p50_ms"]
                metrics[key] = {
                    "limit": LATENCY_KEYS[key] + ("" if all_valid
                                                  else "(本次没清干净,数偏热)"),
                    "median_p50_ms": round(statistics.median(p50s), 4),
                    # 冷态相对热态的倍数(#2153 评审 R4);warm p50 为 0 时
                    # 不算比值,如实置 None。
                    "ratio_to_warm": (round(statistics.median(p50s) / warm_p50, 3)
                                      if warm_p50 else None),
                    "rounds": [r[src] for r in cold_round_entries],
                    # 冷态每查询 IO:各轮平摊值取平均(#2196)
                    "io_per_lookup": {
                        k: (round(statistics.mean(
                            r[io_src][k] for r in cold_round_entries), 2)
                            if all(r[io_src][k] is not None
                                   for r in cold_round_entries) else None)
                        for k in ("minflt", "majflt", "rchar", "read_bytes")}}
            if not all(r["evict_ok"] for r in cold_round_entries):
                caveats.append("冷态模拟:系统 Cached 下降不足现役数据体积"
                               "的一半(旧判据没过),冷态数偏热")
            if not all(r["resident_ok"] for r in cold_round_entries):
                caveats.append("冷态模拟:mincore 实测常驻比例 > 0.5"
                               "(热页没被逐出),冷态数偏热")
        else:
            cold_sim = {"skipped": True, "valid": None, "rounds": []}

        probe_sec = None
        if probe_impact:
            probe_sec = measure_probe_impact(registry, random_ips)

        children = count_child_processes()

        env_sec = _env_section(_BACKEND)
        env_sec["mem_available_mb_end"] = _mem_available_mb()
        data_sec = _data_section(registry, data_dir, marker)
        data_sec["resident_ratio_warm"] = warm_resident_ratio

        doc = {
            "schema": SCHEMA,
            "kind": "measure",
            "created": time.strftime("%Y-%m-%dT%H:%M:%S"),
            "env": env_sec,
            "data": data_sec,
            "samples": {"hit_ips": hit_ips, "random_ips": random_ips,
                        "key_type": {t: key_type[t]["keys"] for t in KEY_TYPES
                                     if key_type[t] is not None},
                        "seed": seed},
            "sampling": {**sampling, "hit_count": hit_count,
                         "threat_source_count": len(readable_threat)},
            "metrics": metrics,
            "batch": batch,
            "key_type": {**key_section,
                         "available": {k: key_type[k] is not None
                                       for k in KEY_TYPES},
                         "source_errors": key_type.get(
                             "key_source_errors", [])},
            "sources_marginal": sources_marginal,
            "data_dir": str(data_dir),
            "cold_sim": cold_sim,
            "caveats": caveats,
            "self_proof": {"children_at_exit": children,
                           "writes_seen": data_sec["writes_seen"]},
        }
        if probe_sec is not None:
            doc["probe_impact"] = probe_sec
    finally:
        marker.unlink(missing_ok=True)
    print_measure_table(doc)
    return doc


def print_measure_table(doc: dict) -> None:
    rows = []
    cold_valid = doc["cold_sim"].get("valid", True)
    cold_ratio = None
    for entry in doc["cold_sim"].get("rounds") or []:
        if entry.get("resident_ratio_after_drop") is not None:
            cold_ratio = entry["resident_ratio_after_drop"]
    for key, entry in doc["metrics"].items():
        r = entry["rounds"][-1] if entry["rounds"] else {}
        note = ""
        if key.startswith("coldsim") and not cold_valid:
            # 冷态无效时不打冷态数字(#2196):它们偏热,当有效数读会误导;
            # 两条判据分开说哪条没过(P2-6),不再只报常驻比例。
            rs = doc["cold_sim"].get("rounds") or []
            reasons = []
            if not all(r.get("evict_ok", True) for r in rs):
                reasons.append("Cached 下降不足半量")
            if not all(r.get("resident_ok", True) for r in rs):
                reasons.append(f"常驻比例 "
                               f"{cold_ratio if cold_ratio is not None else '未知'}")
            note = "冷态无效:" + ("、".join(reasons) if reasons else "原因未知")
            rows.append((key, None, None, None, None, None,
                         entry["limit"], note))
            continue
        io = entry.get("io_per_lookup") or {}
        rows.append((key, entry.get("median_p50_ms"), r.get("p90_ms"),
                     r.get("p99_ms"), r.get("max_ms"), r.get("n"),
                     io.get("majflt"), entry["limit"], note))
    print("| 键 | p50(ms) | p90 | p99 | max | n | 主缺页/查 | 限制因素 | 备注 |")
    print("|---|---|---|---|---|---|---|---|---|")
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

def _round_p50s(doc: dict, key: str) -> list[float]:
    """一份 measure 文档里,一个对比键的逐轮 p50;没有 → 空表。
    metrics 键走 rounds;batch 走 rounds_s;键型按键型各一行;
    sources_marginal 用逐轮半源 p50 换算成 ms/源。"""
    if key in doc.get("metrics", {}):
        return [r["p50_ms"] for r in doc["metrics"][key]["rounds"]]
    if key == "batch_301_s":
        b = doc.get("batch", {})
        p50s = list(b.get("rounds_s") or [])
        # 池模式首轮是 spawn 预热(#2153 评审 R3):measure 侧的中位已弃
        # 首轮,compare 的范围/中位同样不把它算进去;单轮时如实保留。
        if b.get("warmup_round_discarded") and len(p50s) > 1:
            p50s = p50s[1:]
        if not p50s and "batch" in doc:
            p50s = [doc["batch"]["batch_301_s"]]
        return p50s
    if key.startswith("key_type_") and key.endswith("_ms"):
        t = key[len("key_type_"):-3]
        entry = doc.get("key_type", {}).get(t)
        if entry is None:
            return []
        rounds = entry.get("rounds")
        if rounds:
            return list(rounds)
        return [entry["p50_ms"]] if entry.get("p50_ms") is not None else []
    if key == "sources_marginal_ms_per_source":
        sm = doc.get("sources_marginal", {})
        if sm.get("ms_per_source") is None:
            return []
        rounds = sm.get("rounds") or []
        full = sm.get("p50_full_ms")
        denom = sm.get("sources_full", 0) - sm.get("sources_half", 0)
        if rounds and full is not None and denom > 0:
            return [(full - r["p50_ms"]) / denom for r in rounds]
        return [sm["ms_per_source"]]
    return []


def _flatten_median(docs: list[dict], key: str) -> dict | None:
    """一个键在一侧全部文档里的聚合:逐轮 p50 拼成一份取中位与最小到
    最大(#2153 评审 F2/F3:每侧用全部轮次,范围对非指标键同样成立)。"""
    p50s: list[float] = []
    for doc in docs:
        p50s += _round_p50s(doc, key)
    if not p50s:
        return None
    return {"median": statistics.median(p50s), "min": min(p50s),
            "max": max(p50s)}


KEY_TYPE_COMPARE_KEYS = [f"key_type_{t}_ms" for t in KEY_TYPES]

COMPARE_KEYS = list(LATENCY_KEYS) + ["batch_301_s",
                                     "sources_marginal_ms_per_source"] \
    + KEY_TYPE_COMPARE_KEYS


def _fingerprint_parts(doc: dict) -> tuple[str, str]:
    """(样本指纹, 数据纪元指纹)。分开返回:#2153 评审 F11——跨天时
    纪元号必变,报错要把两种不一致分开说。"""
    s = doc.get("samples", {})
    samples_fp = json.dumps(
        {"hit_ips": s.get("hit_ips"), "random_ips": s.get("random_ips"),
         "key_type": s.get("key_type")}, sort_keys=True)
    return samples_fp, str(doc.get("data", {}).get("epochs_md5"))


def _cold_valid(docs: list[dict]) -> bool:
    return all(d.get("cold_sim", {}).get("valid") is True for d in docs)


def _noise_per_key(docs: list[dict]) -> dict:
    """各键逐轮 p50 序列(#2196)。预热首轮在本函数内部丢弃(R2-D:
    丢弃是噪声口径的一部分,写死在这里,调用方传全量 docs,把切片
    改回调用侧时测试会红);对余下 docs 逐份取中位。"""
    docs = docs[1:] if len(docs) > 1 else docs
    per_key = {}
    for key in COMPARE_KEYS:
        series = [statistics.median(vals) for vals in
                  (_round_p50s(d, key) for d in docs) if vals]
        if series:
            per_key[key] = series
    return per_key


# 带符号近零键(R2-2/评审「噪声下限」节):两个自身抖 1.4–1.9× 的中位
# 相减,分母一贴近零 max/min 比值就无意义(r2 实测 sources_marginal
# 下限炸到 40.7×),不出比值下限,改出加性带宽。
SIGNED_NOISE_KEYS = {"sources_marginal_ms_per_source"}


def _noise_summary(per_key_p50s: dict) -> dict:
    """噪声汇总(#2196):同数据同样本连跑 N 轮,每键各轮 p50 →
    values / median / spread_ratio(=max/min)与 mde_factor(=
    spread_ratio,即这套装置在本机能分辩的最小变化倍数)。带符号
    近零键(SIGNED_NOISE_KEYS,或 min(values) ≤ 0 的键)比值无意义
    (R2-2):不出 spread_ratio / mde_factor,改出加性带宽
    band = max − min,compare 对它用带宽判。零中位同入带宽口径;
    空序列不进表。"""
    out: dict = {}
    for key, vals in per_key_p50s.items():
        if not vals:
            continue
        lo, hi = min(vals), max(vals)
        if lo <= 0 or key in SIGNED_NOISE_KEYS:
            out[key] = {"values": [round(v, 4) for v in vals],
                        "median": round(statistics.median(vals), 4),
                        "spread_ratio": None, "mde_factor": None,
                        "band": round(hi - lo, 4)}
        else:
            out[key] = {"values": [round(v, 4) for v in vals],
                        "median": round(statistics.median(vals), 4),
                        "spread_ratio": round(hi / lo, 3),
                        "mde_factor": round(hi / lo, 3)}
    return out


def _noise_floor(noise: dict | None, key: str) -> float | None:
    if not noise:
        return None
    entry = noise.get("keys", noise).get(key)
    return entry.get("mde_factor") if entry else None


def _noise_band(noise: dict | None, key: str) -> float | None:
    """加性带宽(R2-2):带符号近零键没有比值下限时的豁免判据。"""
    if not noise:
        return None
    entry = noise.get("keys", noise).get(key)
    return entry.get("band") if entry else None


def cmd_noise(data: Path, out: Path, rounds: int, seed: int,
              cold_rounds: int = 0) -> int:
    """同一数据目录连跑 N 轮 measure(首轮后全部沿用首轮样本,#2196),
    汇总 COMPARE_KEYS 各轮 p50 的噪声带宽,写 JSON。多跑一轮并丢弃首轮
    (P1-3):首轮含 spawn 与库里初次建索引的预热漂移,与批量路径的
    warmup_round_discarded 同一口径;JSON 记 hostname / data_dir /
    epochs_md5,compare --noise 发现与前后文档不同机器或不同数据就退 2。
    中间轮文档落在 out 同目录的 .noise-rounds-<pid>/ 临时目录,收尾删除。"""
    if rounds < 2:
        print("噪声至少要 2 轮才有带宽", file=sys.stderr)
        return 2
    tmp = out.resolve().parent / f".noise-rounds-{os.getpid()}"
    tmp.mkdir(parents=True, exist_ok=True)
    docs = []
    try:
        for i in range(rounds + 1):  # 首轮预热,丢弃(P1-3)
            reuse = tmp / "round0.json" if i else None
            doc = run_measure(data, tmp, rounds=1,
                              cold_rounds=cold_rounds, seed=seed,
                              reuse_samples=reuse)
            (tmp / f"round{i}.json").write_text(
                json.dumps(doc, indent=1, ensure_ascii=False) + "\n")
            docs.append(doc)
        per_key = _noise_per_key(docs)
        git_head = None
        try:
            git_head = subprocess.run(
                ["git", "rev-parse", "HEAD"], cwd=_BACKEND,
                capture_output=True, text=True, timeout=10
            ).stdout.strip() or None
        except Exception:
            pass
        summary = {
            "schema": "bench-noise-v1", "kind": "noise",
            "created": time.strftime("%Y-%m-%dT%H:%M:%S"),
            "env": {"git_head": git_head},
            "hostname": socket.gethostname(),
            "data_dir": str(data), "epochs_md5":
                docs[-1].get("data", {}).get("epochs_md5"),
            "rounds": rounds, "seed": seed,
            "cold_rounds": cold_rounds,
            "warmup_round_discarded": True,
            "keys": _noise_summary(per_key)}
        out.write_text(json.dumps(summary, indent=1, ensure_ascii=False)
                       + "\n")
        print(f"noise: {rounds} 轮 → {out}")
        for key, e in summary["keys"].items():
            print(f"| {key} | {e['median']} | "
                  f"{min(e['values'])}–{max(e['values'])} | "
                  f"mde={e['mde_factor']} |")
        return 0
    finally:
        import shutil
        shutil.rmtree(tmp, ignore_errors=True)


def cmd_compare(befores: list[dict], afters: list[dict],
                gate: float, noise: dict | None = None) -> int:
    """比较并打 Markdown 表;返回退出码(0/1/2)。noise(#2196)是
    cmd_noise 的输出:某键变慢但倍数小于该键 mde_factor(噪声下限)时
    标「噪声内」并豁免退 1——低于装置噪声带宽的变慢不可复现,不算回归;
    退出码语义不变(0/1/2)。"""
    if not befores or not afters:
        print("用法错误:--before / --after 至少要一份 JSON", file=sys.stderr)
        return 2
    if noise is not None:
        # noise 文件绑定机器与数据(P1-3):hostname / data_dir /
        # epochs_md5 任一与任一文档不同 → 退 2,噪声下限不可跨机器
        # 或跨数据纪元套用。逐份都验(R2-6/OCR-2197-4:只验首份会放
        # 过同侧混机 / after 侧不匹配);epochs_md5 一维另被样本指纹
        # 检查兜住,这里照查双保险。
        # R3-3:真实文档没有 tag 键,报文按侧序号点名(不读 tag)。
        for side_name, docs in (("before", befores), ("after", afters)):
            for i, d in enumerate(docs, 1):
                binds = (("hostname", noise.get("hostname"),
                          d.get("env", {}).get("hostname")),
                         ("data_dir", noise.get("data_dir"),
                          d.get("data_dir")),
                         ("epochs_md5", noise.get("epochs_md5"),
                          d.get("data", {}).get("epochs_md5")))
                bad = [n for n, nv, dv in binds
                       if dv is not None and nv != dv]
                if bad:
                    print(f"noise 文件与本侧不匹配({side_name} 第 {i} 份,"
                          f"两侧逐份都验):{','.join(bad)};"
                          "噪声下限不可跨机器或跨数据纪元套用,同机同数据重跑 "
                          "noise 子命令", file=sys.stderr)
                    return 2
    fps_b = {_fingerprint_parts(d) for d in befores}
    fps_a = {_fingerprint_parts(d) for d in afters}
    if len(fps_b) != 1 or len(fps_a) != 1 or fps_b != fps_a:
        # 两个维度分开判、分开说(#2153 评审 F11 / OCR-2153-3):某维度的
        # 不一致只在「跨侧不同」或「同侧内部就有多份不同」时才报,不把人
        # 引向不相关的修法。
        def _dim(fps, i):
            return {p[i] for p in fps}
        samples_cross = _dim(fps_b, 0) != _dim(fps_a, 0)
        epochs_cross = _dim(fps_b, 1) != _dim(fps_a, 1)
        samples_mixed = len(_dim(fps_b, 0)) != 1 or len(_dim(fps_a, 0)) != 1
        epochs_mixed = len(_dim(fps_b, 1)) != 1 or len(_dim(fps_a, 1)) != 1
        msgs = []
        if samples_cross:
            msgs.append("样本不一致(两边抽的不是同一批地址/键;重测时带 "
                        "--reuse-samples <旧json>)")
        elif samples_mixed:
            msgs.append("同侧内部混入了样本不一致的多份文档(同一 --before "
                        "/ --after 名单里既有不同样本的 measure JSON)")
        if epochs_cross:
            msgs.append("数据纪元不一致(源每天重建、纪元号变了;"
                        "--reuse-samples 救不了这一半,同一时段重测前侧)")
        elif epochs_mixed:
            msgs.append("同侧内部混入了数据纪元不一致的多份文档(不同时段 "
                        "的 measure JSON 不能同侧合并)")
        if not msgs:
            msgs.append("两边样本 / 数据指纹不一致,不比")
        print(";".join(msgs), file=sys.stderr)
        return 2

    def _side(docs):
        return {"runs": len(docs),
                "machines": sorted({d.get("env", {}).get("hostname", "?")
                                    for d in docs}),
                "shas": sorted({str(d.get("env", {}).get("git_head"))
                                for d in docs})}
    b_side, a_side = _side(befores), _side(afters)
    any_slower = False

    def _fmt(side):
        return f"{side['median']:.4f}" if side else "—"

    def _rng(side):
        return f"{side['min']:.4f}–{side['max']:.4f}" if side else "—"

    def _noise_cell(verdict: str) -> str:
        if noise is None:
            return "—"
        return "是" if verdict.startswith("变慢但在噪声内") else "否"

    signed_seen = False
    print("| 键 | 前 p50 中位 | 后 p50 中位 | 前范围 | 后范围 | 比值 | "
          "噪声内? | 结论 |")
    print("|---|---|---|---|---|---|---|---|")
    for key in COMPARE_KEYS:
        b = _flatten_median(befores, key)
        a = _flatten_median(afters, key)
        if b is None and a is None:
            continue
        if b is None or a is None:
            print(f"| {key} | {_fmt(b)} | {_fmt(a)} | "
                  f"{_rng(b)} | {_rng(a)} | — | — | 另一侧没有这一项 |")
            continue
        note = ""
        # 比值只算一次,表格与判定共用(OCR-2153-2:前侧中位为 0 时
        # 打表那行绕开了零保护会除零)。
        ratio = ((a["median"] / b["median"])
                 if b["median"] else None)
        if key == "sources_marginal_ms_per_source" \
                and (b["median"] <= 0 or a["median"] <= 0):
            # 带符号量(全源比半源快时为负),两侧有一侧非正时比值与
            # 「变快/变慢」没有意义(#2153 评审 R8/r3 N2):只看范围是否
            # 重叠,比值列打「—」;两侧都为正时比值门照常判。
            signed_seen = True
            ratio = None
            overlap = a["min"] <= b["max"] and b["min"] <= a["max"]
            verdict = "没有可测的差别" if overlap else "有差别,没过门槛"
        elif key.startswith("coldsim") and not (_cold_valid(befores)
                                                and _cold_valid(afters)):
            # 冷态没清干净的那侧数偏热,不进变慢判定(F4)
            note = "冷态没清干净"
            verdict = note
        else:
            overlap = a["min"] <= b["max"] and b["min"] <= a["max"]
            if overlap:
                verdict = "没有可测的差别"
            elif ratio is not None and ratio > gate:
                # R3-1/R3-2:名单键只认加性带宽,不取比值下限(旧形状
                # 噪声文件的 mde_factor 对带符号键不豁免);带宽豁免也
                # 只限名单键,普通键 min ≤ 0 出的 band 只当参考数。
                nf = (_noise_floor(noise, key)
                      if key not in SIGNED_NOISE_KEYS else None)
                band = (_noise_band(noise, key)
                        if key in SIGNED_NOISE_KEYS else None)
                if nf is not None and ratio < nf:
                    # 变慢幅度在噪声带宽内(#2196):这台机器本来就会抖出
                    # 这个幅度,不可复现,不算回归、不退 1。
                    verdict = f"变慢但在噪声内(下限 {nf:.2f}×)"
                elif band is not None and (a["median"] - b["median"]) <= band:
                    # 带符号近零键(R2-2):没有比值下限,改用加性带宽判
                    # 绝对变慢量;超带宽照旧退 1,不无裁决整键豁免。
                    verdict = f"变慢但在噪声内(带宽 {band:.4f})"
                else:
                    verdict = "变慢"
                    any_slower = True
            elif ratio is not None and ratio < 1 / gate:
                verdict = "变快"
            else:
                verdict = "有差别,没过门槛"
        print(f"| {key} | {b['median']:.4f} | {a['median']:.4f} | "
              f"{b['min']:.4f}–{b['max']:.4f} | {a['min']:.4f}–"
              f"{a['max']:.4f} | "
              f"{('%.3f' % ratio) if ratio is not None else '—'} "
              f"| {_noise_cell(verdict)} | {verdict} |")
    if signed_seen:
        print("\n(sources_marginal_ms_per_source 是带符号量:有一侧中位 "
              "≤ 0 时(全源比半源快时为负),比值与「变快/变慢」结论对它 "
              "没有意义,只看范围是否重叠;两侧都为正时比值门照常判)")
    print(f"\n(前:{b_side['runs']} 轮 @ {','.join(b_side['machines'])} "
          f"git {','.join(b_side['shas'])};后:{a_side['runs']} 轮 @ "
          f"{','.join(a_side['machines'])} git "
          f"{','.join(a_side['shas'])};gate={gate})")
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
                   help="换数据目录重跑时沿用同一批样本;跨天 compare 仍会"
                        "被数据纪元指纹挡下(源每天重建,纪元号必变)")
    m.add_argument("--probe-impact", action="store_true",
                   help="附加段:#2176 独占率探针开着时边跑探针边计单查, "
                        "与关闭读数并列(缺省不跑,文档无 probe_impact 键)")
    c = sub.add_parser("compare", help="前 / 后 measure JSON 对拍出表")
    c.add_argument("--before", nargs="+", required=True)
    c.add_argument("--after", nargs="+", required=True)
    c.add_argument("--gate", type=float, default=1.10,
                   help="不重叠且慢过此倍数判「变慢」(缺省 1.10)")
    c.add_argument("--noise", metavar="NOISE_JSON", default=None,
                   help="noise 子命令的输出(#2196):变慢幅度小于该键的"
                        "噪声下限(mde_factor)时标「噪声内」并豁免退 1")
    n = sub.add_parser("noise",
                       help="同数据同种子连跑 N 轮,量各键噪声带宽")
    n.add_argument("--data", required=True, help="数据目录(只读)")
    n.add_argument("--out", required=True, help="噪声 JSON 落盘路径")
    n.add_argument("--rounds", type=int, default=5)
    n.add_argument("--cold-rounds", type=int, default=0,
                   help="每轮附带的冷态轮数(缺省 0,量热态键即可)")
    n.add_argument("--seed", type=int, default=2150)
    a = ap.parse_args(argv)
    if a.cmd == "measure":
        doc = run_measure(
            Path(a.data), Path(a.out).resolve().parent,
            rounds=a.rounds,
            cold_rounds=0 if a.no_cold else a.cold_rounds,
            seed=a.seed,
            reuse_samples=Path(a.reuse_samples) if a.reuse_samples else None,
            probe_impact=a.probe_impact)
        Path(a.out).write_text(json.dumps(doc, indent=1, ensure_ascii=False)
                               + "\n")
        sp = doc["self_proof"]
        if sp["writes_seen"] != 0 or sp["children_at_exit"] != 0:
            print("自证不过:数据目录出现新文件或有子进程残留,把清单写进"
                  " impl-report,不许改库代码迁就", file=sys.stderr)
            return 2
        return 0
    if a.cmd == "noise":
        return cmd_noise(Path(a.data), Path(a.out), a.rounds, a.seed,
                         cold_rounds=a.cold_rounds)
    befores = [json.loads(Path(p).read_text()) for p in a.before]
    afters = [json.loads(Path(p).read_text()) for p in a.after]
    noise_doc = None
    if a.noise:
        noise_doc = json.loads(Path(a.noise).read_text())
    return cmd_compare(befores, afters, a.gate, noise=noise_doc)


if __name__ == "__main__":
    sys.exit(main())
