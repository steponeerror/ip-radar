"""Acceptance: RSS stays bounded after loading all sources; query stays fast.

Measures STEADY-STATE RSS (after load + gc), not the transient conversion
peak. With cached MMDB files (daily restart) RSS is ~30MB; after a fresh
conversion it retains ~480MB until the writer arenas release. Either way
it must stay well under the old pytricia linear footprint (~2.4GB).

Gated behind RUN_MEMORY_SMOKE — slow (first run converts all raw files)
and needs the real data files present in backend/data. The tests install
that real data themselves (fix batch #909 P2-1): the conftest module-top
fallback now points the default registry at a temp dir before any ipdb
import, so without self-installation both cases would read an empty store
and the assertions (rss < 600 / 1k lookups < 1s) would pass vacuously.
"""
import gc
import os
import time
from pathlib import Path

import pytest


def _real_data_dir() -> Path | None:
    """真实本地样本目录(与 tests/sources/test_dedup_ratio_inline_gate.py
    的 _real_data_dir 同口径):向上找第一份含 *.lmdb.ptr 的 backend/data;
    CI / 空 worktree 无真数据时返回 None → 用例 skip(修批 #909 P2-1)。"""
    for anc in Path(__file__).resolve().parents:
        cand = anc / "backend" / "data"
        if cand.is_dir() and any(cand.glob("*.lmdb.ptr")):
            return cand
    return None


def _install_real_data(monkeypatch):
    """把默认注册表装到真数据上(#909 修批 P2-1):setenv 真目录 +
    install_sources(discover_sources(real)) 再 load_db();卸载由 conftest
    的 registry_snapshot_restore 夹具按原表恢复(不新增 setattr 打桩,
    #557 棘轮 191 不动)。"""
    real = _real_data_dir()
    if real is None:
        pytest.skip("no real backend/data with *.lmdb.ptr found (#909 P2-1)")
    from ipdb import _registry
    monkeypatch.setenv("IP_RADAR_DATA_DIR", str(real))
    _registry.install_sources(_registry.discover_sources(real))
    _registry.load_db()


def _vm_rss_mb() -> int:
    with open("/proc/self/status") as f:
        for line in f:
            if line.startswith("VmRSS:"):
                return int(line.split()[1]) // 1024
    return -1


@pytest.mark.skipif(not os.environ.get("RUN_MEMORY_SMOKE"),
                    reason="loads full datasets; set RUN_MEMORY_SMOKE=1 to run")
def test_steady_state_rss_bounded(monkeypatch):
    from ipdb._registry import load_db

    _install_real_data(monkeypatch)

    t0 = time.perf_counter()
    load_db()
    load_secs = time.perf_counter() - t0
    gc.collect()
    rss = _vm_rss_mb()
    print(f"\n[smoke] load_db {load_secs:.1f}s; steady-state VmRSS = {rss} MB")
    # Cached restart: ~30MB. Post-conversion retained: ~480MB.
    # Old pytricia steady-state was ~2.4GB — this catches that regression.
    assert rss < 600, f"steady-state RSS too high: {rss} MB"


@pytest.mark.skipif(not os.environ.get("RUN_MEMORY_SMOKE"),
                    reason="loads full datasets")
def test_query_latency_submillisecond(monkeypatch):
    from ipdb._registry import load_db, lookup

    _install_real_data(monkeypatch)

    load_db()
    lookup("8.8.8.8")  # warm a region
    t0 = time.perf_counter()
    for _ in range(1000):
        lookup("8.8.8.8")
    elapsed_ms = (time.perf_counter() - t0) * 1000
    print(f"\n[smoke] 1000 lookups took {elapsed_ms:.1f} ms total")
    assert elapsed_ms < 1000, f"query too slow: {elapsed_ms:.1f} ms/1k"
