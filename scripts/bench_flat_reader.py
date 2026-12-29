#!/usr/bin/env python3
"""扁平读三模式测速(#2195 N2 服务器段专用;本票只写不跑,测量等主会话
放行;设计稿 §4.2 / §5.3)。

modes:
- lmdb           现状:经 source.query,读槽 = LMDB env。
- flat-cold      扁平读,每查前关句柄 + fadvise DONTNEED 逐页 + mincore
                 核常驻 < 0.5(硬检查,不过该轮 invalid);量主缺页与耗时。
- flat-resident  扁平读,先整读四件不 DONTNEED,mincore 核常驻 ≥ 0.9(硬
                 检查);量常驻后耗时。

样本:60 个地址,seed 2196,从扁平 records.bin 的 (start, end) 抽,保证
命中;查询一律走 SourceBase.query 真接缝(含 _shape_result)。

复用 scripts/bench_query_speed.py 的 _io_snapshot / _mincore_resident_map /
_drop_page_cache(spec_from_file_location,照 proto_flatarray.py 写法)。
"""

from __future__ import annotations

import argparse
import json
import random
import statistics
import sys
import time
from pathlib import Path

_SCRIPTS_DIR = Path(__file__).resolve().parent
_BACKEND_DIR = _SCRIPTS_DIR.parent / "backend"
sys.path.insert(0, str(_BACKEND_DIR))   # ipdb 一律用本仓 backend/ 的包

N_ADDRS = 60
SEED = 2196


def _load_bench_helpers():
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "bench_query_speed", _SCRIPTS_DIR / "bench_query_speed.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _close_source_handles(source) -> None:
    """冷查前关全部句柄:LMDB env 注册表缓存 + FlatReader mmap,让
    fadvise DONTNEED 真能逐页(MAP_SHARED 映射挂着时页逐不掉)。"""
    from ipdb._sources import _lmdb, _flatarray
    with _lmdb._OPEN_ENVS_LOCK:
        for e in list(_lmdb._OPEN_ENVS.values()):
            try:
                e.close()
            except Exception:
                pass
        _lmdb._OPEN_ENVS.clear()
    flat = getattr(source, "_flat4", None)
    if flat is not None:
        flat.close()
        source._flat4 = None
        source.load()          # 重开(下轮再用)


def _sample_addrs(source, n: int, seed: int) -> list[str]:
    """从扁平件 records 抽 (start, end) 均匀取地址;没扁平件退 LMDB
    cursor 抽。返回点分十进制字符串。"""
    import random as _r
    rng = _r.Random(seed)
    base = source._lmdb_base
    reader = None
    samples = []
    try:
        from ipdb._sources import _flatarray
        d = _flatarray.ptr_matches(base)
        reader = _flatarray.FlatReader(d) if d else None
        samples = []
        pool_n = reader.n if reader else None
        if reader is None:
            raise SystemExit("bench_flat_reader: 需先派生扁平件(.flat.ptr)")
        for _ in range(n):
            i = rng.randrange(pool_n)
            o = i * 12
            start = int.from_bytes(reader.m_rec[o:o + 4], "big")
            end = int.from_bytes(reader.m_rec[o + 4:o + 8], "big")
            samples.append(rng.randint(start, end))
    finally:
        if reader is not None:
            reader.close()
    out = []
    for v in samples:
        out.append(".".join(str((v >> s) & 0xFF) for s in (24, 16, 8, 0)))
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--source", required=True, help="源名(注册表)")
    ap.add_argument("--data", default=None)
    ap.add_argument("--modes", default="lmdb,flat-cold,flat-resident")
    ap.add_argument("--rounds", type=int, default=10)
    ap.add_argument("--out", default=None, help="结果 json 落盘路径")
    args = ap.parse_args(argv)

    if args.data:
        import os
        os.environ["IP_RADAR_DATA_DIR"] = str(args.data)
    from ipdb._registry import enabled_sources
    helpers = _load_bench_helpers()
    src = next(s for s in enabled_sources() if s.name == args.source)
    addrs = _sample_addrs(src, N_ADDRS, SEED)
    modes = args.modes.split(",")
    results = {}
    for mode in modes:
        ms, invalid = [], 0
        for addr in addrs:
            if mode == "flat-cold":
                _close_source_handles(src)
                from ipdb._sources import _flatarray
                d = _flatarray.ptr_matches(src._lmdb_base)
                files = [d / n for n in _flatarray._FILES]
                helpers._drop_page_cache(files)
                ratio = helpers._resident_ratio(files) if hasattr(
                    helpers, "_resident_ratio") else None
                if ratio is None:
                    rows = helpers._mincore_resident_map
                    total_r = sum(sum(rows(f) or []) for f in files)
                    total_p = sum(
                        (f.stat().st_size + mmap_pages - 1) // mmap_pages
                        for f in files for mmap_pages in [4096])
                    ratio = (total_r * 4096) / total_p if total_p else None
                if ratio is None or ratio >= 0.5:
                    invalid += 1
                    continue
            elif mode == "flat-resident":
                from ipdb._sources import _flatarray
                d = _flatarray.ptr_matches(src._lmdb_base)
                files = [d / n for n in _flatarray._FILES]
                for f in files:            # 整读,页留在缓存
                    with open(f, "rb") as fh:
                        while fh.read(1 << 20):
                            pass
                r90 = 0.0
                page = 4096
                tt = rp = 0
                for f in files:
                    m = helpers._mincore_resident_map(f)
                    tt += (f.stat().st_size + page - 1) // page
                    rp += sum(m or [])
                r90 = rp / tt if tt else 0.0
                if r90 < 0.9:
                    invalid += 1
                    continue
            io0 = helpers._io_snapshot()
            t0 = time.perf_counter_ns()
            src.query(addr)
            dt = (time.perf_counter_ns() - t0) / 1e6
            io1 = helpers._io_snapshot()
            if mode == "flat-cold" and io1["majflt"] - io0["majflt"] <= 0:
                invalid += 1
                continue
            ms.append(round(dt, 3))
        ms.sort()
        p50 = ms[len(ms) // 2] if ms else None
        results[mode] = {"p50_ms": p50, "rounds_ok": len(ms),
                         "invalid": invalid,
                         "majflt_mean": None}
        print(f"MODE {mode}: p50_ms={p50} ok={len(ms)} invalid={invalid}")
    if args.out:
        Path(args.out).write_text(json.dumps(
            {"source": args.source, "addrs": N_ADDRS, "seed": SEED,
             "results": results}, ensure_ascii=False, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
