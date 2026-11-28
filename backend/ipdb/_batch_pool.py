"""S1 batch process-pool: auto-sized fan-out for big batch queries.

compute_layout() apportions a total process budget P between N uvicorn workers
(parallelism across requests) and M pool workers per uvicorn worker
(parallelism within one big batch). Constants are measurement-calibrated; see
docs/superpowers/specs/2026-08-06-batch-process-pool-design.md.
"""
import json
import logging
import os
import time
from pathlib import Path
from concurrent.futures import ProcessPoolExecutor
import functools

_log = logging.getLogger(__name__)

# ── Measurement-calibrated constants (do NOT change without re-measuring) ──
PER_PROC_MB = 90        # private RSS per process (Pss_Anon ~87 MB + headroom)
RESERVE_MB = 512        # OS + app + shared-mmap headroom
M_CAP = 6              # K>6 diminishing (measured K=8 slower than K=6)
INLINE_THRESHOLD = 200  # <= this many IPs -> inline, no IPC
CHUNK = 200            # fan-out task granularity


def _split_budget(P: int) -> tuple[int, int]:
    """Split total process budget P into (N uvicorn workers, M pool per worker)."""
    # 恒 N=1(grill Q4 裁决 2026-10-11,P1-2):N=2 时每个 uvicorn worker
    # 进程各起一个 refresh-scheduler 双开互踩;加锁防重=加机械被否,
    # 预算全给批内池。
    # IPRADAR_WORKERS≥2 手动 env 覆写(resolve_layout :89-90 直接采纳)
    # 会复活双开 scheduler 竞态(P1-2),勿覆写。
    if P >= 3:
        M = min(M_CAP, P - 1)
    else:
        M = 1
    return 1, M


def compute_layout(cpu: int, ram_avail_mb: int) -> tuple[int, int]:
    """Return (N uvicorn workers, M pool workers per uvicorn worker) for the host."""
    P = min(cpu, max(2, (ram_avail_mb - RESERVE_MB) // PER_PROC_MB))
    return _split_budget(P)


def detect_host() -> tuple[int, int]:
    """Return (cpu_count, ram_available_mb). psutil 是硬依赖(requirements)."""
    cpu = os.cpu_count() or 2
    import psutil
    return cpu, psutil.virtual_memory().available // (1024 * 1024)


def _env_int(env: dict, key: str, default: int) -> int:
    """Parse env var as int. Returns ``default`` on missing/non-numeric; logs a
    warning on non-numeric so typos surface without crashing startup."""
    raw = env.get(key)
    if not raw:
        return default
    try:
        return int(raw)
    except (TypeError, ValueError):
        _log.warning(
            "ignoring non-integer env %s=%r (using default %d)", key, raw, default)
        return default


def resolve_layout(cpu: int, ram_avail_mb: int, env: dict) -> tuple[int, int]:
    """Compute (N, M) layout with precedence: env var > auto formula.
    (The 2026-08-06 batch-pool spec's perf_config.json tier — its D8 — was
    never implemented; env vars + auto formula are the only inputs.)

    Precedence order:
    1. IPRADAR_TOTAL_PROCS env var (re-splits budget via _split_budget)
    2. Otherwise compute_layout(cpu, ram_avail_mb) formula
    3. IPRADAR_WORKERS/IPRADAR_BATCH_POOL env overrides (if present)
    4. Final values floored at 1 (minimum 1 worker, 1 pool per worker)

    Env overrides tolerate non-numeric values (e.g. IPRADAR_WORKERS=foo)
    by falling back to the value that would have been used without the override;
    a warning is logged so typos are visible. Missing/empty values are ignored.
    """
    auto_n, auto_m = compute_layout(cpu, ram_avail_mb)
    if "IPRADAR_TOTAL_PROCS" in env and env["IPRADAR_TOTAL_PROCS"]:
        P = _env_int(env, "IPRADAR_TOTAL_PROCS", 0)
        if P >= 2:
            N, M = _split_budget(P)
        else:
            N, M = auto_n, auto_m
    else:
        N, M = auto_n, auto_m
    if env.get("IPRADAR_WORKERS"):
        N = _env_int(env, "IPRADAR_WORKERS", N)
    if env.get("IPRADAR_BATCH_POOL"):
        M = _env_int(env, "IPRADAR_BATCH_POOL", M)
    return max(1, N), max(1, M)


# ── Process pool worker functions (spawn-safe: module-level, not under __main__) ──
def _init_worker():
    """ProcessPoolExecutor initializer: load the DB once per worker process.
    Spawn-safe: this module is imported as ipdb._batch_pool in the child."""
    global _IN_POOL_WORKER
    _IN_POOL_WORKER = True
    # 子进程永不跑启动清理(cleanup_stale 见此旗标即退):懒孵化的 worker
    # 首次批查询就会 load_db,不得 rmtree 主进程在途的 .new.<pid> staging。
    os.environ["IP_RADAR_POOL_CHILD"] = "1"
    from ipdb import _registry
    _registry.load_db()


# Task 4(grill 候选3,2026-10-11 剖析):指纹 5s TTL——每 inline 批前对
# 每启用源 read_ptr 的系统调用串实测 1,164µs/次,小批占比骤增。
# 失效面:①后台换 epoch 后 ≤5s 内 LRU 键/池 worker 重载判定用旧指纹
# (最终一致;300s 桶本就整桶冻结,语义同向,grill 候选3 已裁可接受);
# ②PATCH enable/disable(set_source_enabled,#556 返工:只重绑 _disabled
# 也走写门 _invalidate_caches)与换表/换实例 → 写门 _invalidate_caches 使
# _version 加一 → 指纹重算(#556 提交 2:键从「sources()/disabled_names()
# 对象 is 比对」改「default 实例身份 + _version」——sources() 改返副本后
# 表身份比对不再可行;只比版本号会在换 default 后碰巧同号,故带实例身份);
# ③桶跨越延迟 ≤5s。单键整体替换(元组一次赋值,线程竞争最坏多算一次)。
# 与 _org_hooks_cache 不对称(不键 enabled_sources 函数身份):生产永不
# 换函数本体,唯测试 stub 它——凡 stub 处必配本缓存清理/时钟推进
# (test_batch_dedup autouse),故无 stale 面(终审 Minor,2026-10-11)。
_FP_TTL_S = 5.0
_fp_cache: dict = {"entry": None}   # (ts, registry_ref, version, fp);测试清理 = 置 None


def _epoch_fingerprint():
    """离线源 epoch 指纹 + 5 分钟时间桶。

    指纹: 任一源后台刷新换 epoch → 失效。时间桶: 瞬态降质(mid-reload 空贡献)
    结果的冻结窗口从 epoch 长度(≤30min+)封顶到 ≤5min, 在线源数据时效同封顶。
    只含离线源(有 _lmdb_base 者)——全部源均为离线(在线 enricher 已删, spec 2026-08-19 §4.1 D1)。
    """
    from ipdb import _registry
    from ipdb._sources._lmdb import read_ptr
    now = time.time()
    entry = _fp_cache["entry"]
    if (entry is not None
            and entry[1] is _registry.default
            and entry[2] == _registry.default.version()
            and now - entry[0] < _FP_TTL_S):
        return entry[3]
    fp = tuple(
        (s.name, read_ptr(s._lmdb_base))
        for s in _registry.enabled_sources()
        if hasattr(s, "_lmdb_base")
    )
    fp = fp + (int(now) // 300,)
    _fp_cache["entry"] = (now, _registry.default, _registry.default.version(), fp)
    return fp


@functools.lru_cache(maxsize=2048)
def _cached_lookup(ip: str, epoch_fp: tuple,
                   allowed: frozenset | None = None) -> dict:
    """有界 LRU: 只读契约 —— 返回 dict 不 mutate。epoch_fp 进键保时效;
    allowed 进键防同 IP 跨 key 集合共享条目(审计 I2 泄露面)。"""
    from ipdb import _registry
    return _registry.lookup(ip, allowed_sources=allowed).to_dict()


def _dedup_lookup(ips: list[str],
                  allowed: frozenset[str] | None = None) -> list[dict]:
    """Chunk 级去重:唯一 IP 只走一次全管线,结果按输入顺序展开。
    返回长度 == 输入长度(协议不变)。主进程 inline 路径(无池全量 + 有池
    ≤200 小批,顺序 chunk)走 LRU;池 worker(_IN_POOL_WORKER)直查零驻留。
    allowed 贯穿到 lookup(spec §5,审计 I2:scope 到最后一米)。"""
    from ipdb import _registry
    if _IN_POOL_WORKER:
        # P1-1(grill 2026-10-11):worker 孵化后主进程 rebuild 换代并 prune 旧
        # epoch,子进程 mmap 挂未链接 inode 仍可读、不报错、永不触发 _base 的
        # 重开重试——批查恒旧代直到重启。进 chunk 前比对指纹,变化即重载跟随
        # 轮转(load_db 幂等,open_env_read 按路径缓存,仅真换代源开新 env;
        # 主进程 inline 路径本有下方 LRU 指纹键护着,单查/批查从此同代)。
        global _POOL_EPOCH_FP
        fp = _epoch_fingerprint()
        if fp != _POOL_EPOCH_FP:
            _registry.load_db()
            _POOL_EPOCH_FP = fp
        def _get(ip):
            return _registry.lookup(ip, allowed_sources=allowed).to_dict()
    else:
        epoch_fp = _epoch_fingerprint()
        def _get(ip):
            return _cached_lookup(ip, epoch_fp, allowed)
    unique: list[str] = []
    seen: dict[str, int] = {}
    for ip in ips:
        if ip not in seen:
            seen[ip] = len(unique)
            unique.append(ip)
    results = [_get(ip) for ip in unique]
    return [results[seen[ip]] for ip in ips]


def _work_chunk(ips: list[str],
                allowed: frozenset[str] | None = None) -> list[dict]:
    """Worker: lookup + to_dict for a chunk of IPs (deduped). Returns plain dicts."""
    return _dedup_lookup(ips, allowed)


# ── Module-level pool handle (managed by lifespan) ──
_POOL: ProcessPoolExecutor | None = None
_IN_POOL_WORKER = False
_POOL_EPOCH_FP: tuple | None = None  # 池 worker 已装载的 epoch 指纹(None=未锚定)


def set_pool(pool: ProcessPoolExecutor | None) -> None:
    global _POOL
    _POOL = pool


def get_pool() -> ProcessPoolExecutor | None:
    return _POOL


# fan_out_lookup 已删(grill Q7 裁决 2026-10-11:零生产调用 + 签名丢 allowed
# 的 I2 per-key scope 陷阱)。池入口必须带 allowed —— 现行示范 = main.py
# 直调 _work_chunk(ips, allowed)(inline: asyncio.to_thread;pooled:
# loop.run_in_executor)。


def _cli(argv: list[str]) -> None:
    """CLI entry for start scripts: `python -m ipdb._batch_pool n-workers`."""
    cpu, ram = detect_host()
    N, M = resolve_layout(cpu, ram, os.environ)
    if argv and argv[0] == "n-workers":
        print(N)
    elif argv and argv[0] == "m-pool":
        print(M)
    else:
        print(f"n_workers={N} m_pool={M}")


if __name__ == "__main__":
    import sys
    _cli(sys.argv[1:])
