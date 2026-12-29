#!/usr/bin/env python3
"""扁平读三模式测速(#2195 N2 服务器段专用;测量等主会话放行;
设计稿 §4.2 / §5.3;评审 P1-3:基准先 load()、常驻比用现成的
bench_query_speed._resident_stats、页大小用 mmap.PAGESIZE)。

modes:
- lmdb           现状:经 source.query,读槽 = LMDB env。
- flat-cold      扁平读,每查前关句柄 + fadvise DONTNEED 逐页 + mincore
                 核常驻 < 0.5(硬检查,不过该轮 invalid);量主缺页与耗时。
- flat-resident  扁平读,先整读四件不 DONTNEED,mincore 核常驻 ≥ 0.9(硬
                 检查);量常驻后耗时。

样本:默认 60 个地址,seed 2196,从扁平 records.bin 的 (start, end) 抽,
保证命中;查询一律走 SourceBase.query 真接缝(含 _shape_result)。
--flat-dir 给了就用该目录直接建 FlatReader(服务器 :ro 数据卷实验,
评审 P1-4 口径:数据卷只读、扁平件写别处)。

复用 scripts/bench_query_speed.py 的 _io_snapshot / _mincore_resident_map /
_drop_page_cache / _resident_stats(spec_from_file_location,照
proto_flatarray.py 写法)。
"""

from __future__ import annotations

import argparse
import json
import mmap
import sys
import time
from pathlib import Path

_SCRIPTS_DIR = Path(__file__).resolve().parent
_BACKEND_DIR = _SCRIPTS_DIR.parent / "backend"
sys.path.insert(0, str(_BACKEND_DIR))   # ipdb 一律用本仓 backend/ 的包

DEFAULT_N = 60
DEFAULT_SEED = 2196


def _load_bench_helpers():
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "bench_query_speed", _SCRIPTS_DIR / "bench_query_speed.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _close_source_handles(source) -> None:
    """冷查前关全部句柄,让 fadvise DONTNEED 真能逐页(MAP_SHARED 映射
    挂着时页逐不掉)。LMDB env 走现成的 _lmdb.close_read_envs
    (评审 P1-7:不手写登记表遍历);FlatReader 直接 close。"""
    from ipdb._sources import _lmdb
    _lmdb.close_read_envs()
    flat = getattr(source, "_flat4", None)
    if flat is not None:
        flat.close()
        source._flat4 = None
        source.load()          # 重开(下轮再用)


def _sample_addrs(base, n: int, seed: int) -> list[str]:
    """从扁平件 records 抽 (start, end) 均匀取地址。返回点分十进制。"""
    import random as _r
    from ipdb._sources import _flatarray
    rng = _r.Random(seed)
    d = _flatarray.ptr_matches(base)
    if d is None:
        raise SystemExit("bench_flat_reader: 需先派生扁平件(.flat.ptr)")
    reader = _flatarray.FlatReader(d)
    try:
        samples = []
        for _ in range(n):
            i = rng.randrange(reader.n)
            o = i * 12
            start = int.from_bytes(reader.m_rec[o:o + 4], "big")
            end = int.from_bytes(reader.m_rec[o + 4:o + 8], "big")
            samples.append(rng.randint(start, end))
    finally:
        reader.close()
    return [".".join(str((v >> s) & 0xFF) for s in (24, 16, 8, 0))
            for v in samples]


def _flat_files(flat_dir: Path, helpers) -> list[Path]:
    from ipdb._sources import _flatarray
    return [flat_dir / n for n in _flatarray._FILES]


def _cold_ratio(files, helpers) -> float:
    """逐页 DONTNEED 后的常驻比(mincore)。"""
    helpers._drop_page_cache(files)
    total = resident = 0
    page = mmap.PAGESIZE
    for f in files:
        m = helpers._mincore_resident_map(f)
        total += (f.stat().st_size + page - 1) // page
        resident += sum(m or [])
    return resident / total if total else 0.0


def _warm_ratio(files, helpers) -> float:
    """整读四件(页留缓存)后的常驻比。"""
    for f in files:
        with open(f, "rb") as fh:
            while fh.read(1 << 20):
                pass
    return helpers._resident_stats(files)["resident_ratio"]


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--source", required=True, help="源名(注册表)")
    ap.add_argument("--data", default=None)
    ap.add_argument("--flat-dir", default=None,
                    help="外部扁平目录(P1-4 :ro 数据卷口径;缺省 = "
                         "<base>.lmdb.flat.<纪元>)")
    ap.add_argument("--modes", default="lmdb,flat-cold,flat-resident")
    ap.add_argument("--n", type=int, default=DEFAULT_N)
    ap.add_argument("--seed", type=int, default=DEFAULT_SEED)
    ap.add_argument("--out", default=None, help="结果 json 落盘路径")
    args = ap.parse_args(argv)

    if args.data:
        import os
        os.environ["IP_RADAR_DATA_DIR"] = str(args.data)
    from ipdb._registry import enabled_sources
    helpers = _load_bench_helpers()
    src = next(s for s in enabled_sources() if s.name == args.source)
    src.load()                     # 评审 P1-3:先 load,lmdb 模式才有读槽
    addrs = _sample_addrs(src._lmdb_base, args.n, args.seed)
    if args.flat_dir:
        # 外部扁平目录:直接建 FlatReader 接上(该目录的 meta 不与数据卷
        # ptr 联动,ptr_matches 找不到它)。
        from ipdb._sources import _flatarray
        src._flat4 = _flatarray.FlatReader(Path(args.flat_dir))
    modes = args.modes.split(",")
    results = {}
    for mode in modes:
        ms = []
        invalid = 0
        read_bytes = 0
        for addr in addrs:
            if mode == "flat-cold":
                if args.flat_dir:
                    src._flat4.close()
                    src._flat4 = _flatarray_flat_reader(args.flat_dir)
                else:
                    _close_source_handles(src)
                files = _flat_files(_current_flat_dir(src), helpers)
                if _cold_ratio(files, helpers) >= 0.5:
                    invalid += 1
                    continue
            elif mode == "flat-resident":
                files = _flat_files(_current_flat_dir(src), helpers)
                if _warm_ratio(files, helpers) < 0.9:
                    invalid += 1
                    continue
            io0 = helpers._io_snapshot()
            t0 = time.perf_counter_ns()
            src.query(addr)
            dt = (time.perf_counter_ns() - t0) / 1e6
            io1 = helpers._io_snapshot()
            read_bytes += io1["read_bytes"] - io0["read_bytes"]
            if mode == "flat-cold" and io1["majflt"] - io0["majflt"] <= 0:
                invalid += 1
                continue
            ms.append(round(dt, 3))
        ms.sort()
        p50 = ms[len(ms) // 2] if ms else None
        p95 = ms[min(len(ms) - 1, int(len(ms) * 0.95))] if ms else None
        results[mode] = {"p50_ms": p50, "p95_ms": p95,
                         "rounds_ok": len(ms), "invalid": invalid,
                         "read_bytes": read_bytes}
        print(f"MODE {mode}: p50_ms={p50} p95_ms={p95} ok={len(ms)} "
              f"invalid={invalid} read_bytes={read_bytes}")
    if args.out:
        Path(args.out).write_text(json.dumps(
            {"source": args.source, "n": args.n, "seed": args.seed,
             "results": results}, ensure_ascii=False, indent=1))
    return 0


def _flatarray_flat_reader(flat_dir: str):
    from ipdb._sources import _flatarray
    return _flatarray.FlatReader(Path(flat_dir))


def _current_flat_dir(src) -> Path:
    flat = getattr(src, "_flat4", None)
    if flat is None:
        raise SystemExit("bench_flat_reader: 扁平读槽没接上(ptr 不匹配?)")
    return flat.d


if __name__ == "__main__":
    sys.exit(main())
