"""bench_query_speed #2196 扩展的行为钉子:mincore 常驻页统计、冷态
valid 两条并列判据、IO/缺页平摊、噪声汇总与 compare 的「噪声内」豁免。

跑法:cwd=scripts(或 backend 跑 pytest ../scripts)。夹具的页级行为先
在本机实测(#2196 任务书要求断言写实测到的行为):fadvise DONTNEED 后
16 页全不驻留;POSIX_FADV_RANDOM + pread 两页后恰前两页驻留(顺序读会
触发预读,预读页也算驻留,不能用作选择性断言)。
"""
import importlib.util
import io
import os
import sys
from pathlib import Path

_SCRIPTS = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location(
    "bench_query_speed", _SCRIPTS / "bench_query_speed.py")
bench_query_speed = importlib.util.module_from_spec(_spec)
sys.modules.setdefault("bench_query_speed", bench_query_speed)
_spec.loader.exec_module(bench_query_speed)

_PAGE = os.sysconf("SC_PAGE_SIZE")


def _make_file(path: Path, npages: int) -> None:
    with open(path, "wb") as f:
        f.write(bytes(bytearray(_PAGE * npages)))
        f.flush()
        os.fsync(f.fileno())


# ── 1. mincore 常驻页统计 ─────────────────────────────────────────

def test_mincore_after_drop_zero_resident(tmp_path):
    p = tmp_path / "data.mdb"
    _make_file(p, 16)
    assert bench_query_speed._drop_page_cache([p]) == 1
    m = bench_query_speed._mincore_resident_map(p)
    assert m is not None and len(m) == 16 and not any(m)


def test_mincore_random_read_two_pages_resident(tmp_path):
    p = tmp_path / "data.mdb"
    _make_file(p, 16)
    bench_query_speed._drop_page_cache([p])
    fd = os.open(p, os.O_RDONLY)
    try:
        os.posix_fadvise(fd, 0, 0, os.POSIX_FADV_RANDOM)  # 关预读
        _ = os.pread(fd, _PAGE * 2, 0)
    finally:
        os.close(fd)
    m = bench_query_speed._mincore_resident_map(p)
    assert m[:2] == [True, True]
    assert sum(m) == 2  # RANDOM 模式无预读,只有碰过的两页驻留


def test_mincore_missing_file_returns_none(tmp_path):
    assert bench_query_speed._mincore_resident_map(
        tmp_path / "nope.mdb") is None


def test_resident_stats_ratio(tmp_path):
    p = tmp_path / "data.mdb"
    _make_file(p, 16)
    bench_query_speed._drop_page_cache([p])
    fd = os.open(p, os.O_RDONLY)
    try:
        os.posix_fadvise(fd, 0, 0, os.POSIX_FADV_RANDOM)
        _ = os.pread(fd, _PAGE * 4, 0)
    finally:
        os.close(fd)
    stats = bench_query_speed._resident_stats([p])
    assert stats["total_mb"] > 0
    assert stats["resident_ratio"] == 0.25  # 4/16 页驻留
    assert stats["resident_mb"] == round(4 * _PAGE / (1024 * 1024), 1)


def test_resident_stats_unreadable_paths_all_none(tmp_path):
    stats = bench_query_speed._resident_stats([tmp_path / "nope.mdb"])
    assert stats == {"resident_mb": None, "total_mb": None,
                     "resident_ratio": None}


# ── 2. 冷态 valid 两条并列判据 ────────────────────────────────────

def test_cold_valid_both_conditions_pass():
    assert bench_query_speed._cold_round_valid(100.0, 100.0, 0.1) is True


def test_cold_valid_evicted_half_blocked():
    # 只逐出一半以下 → 旧口径挡(#2153 评审 F8 保留)
    assert bench_query_speed._cold_round_valid(10.0, 100.0, 0.1) is False


def test_cold_valid_resident_ratio_blocked():
    # 逐出够多但 mincore 实测仍过半驻留 → 新口径挡(#2196)
    assert bench_query_speed._cold_round_valid(100.0, 100.0, 0.9) is False


def test_cold_valid_none_evicted_blocked():
    assert bench_query_speed._cold_round_valid(None, 100.0, 0.1) is False


def test_cold_valid_none_ratio_blocked():
    assert bench_query_speed._cold_round_valid(100.0, 100.0, None) is False


# ── 3. IO/缺页快照与平摊 ──────────────────────────────────────────

def test_io_snapshot_has_four_keys():
    snap = bench_query_speed._io_snapshot()
    assert set(("minflt", "majflt", "rchar", "read_bytes")) <= set(snap)
    assert snap["minflt"] > 0 and snap["read_bytes"] > 0


def test_io_snapshot_counts_children_faults():
    # 池 worker 的缺页记在 CHILDREN 账上:fork 一个子进程做大量缺页,
    # 子进程退出后快照的 minflt 必须包含它(RUSAGE_SELF 不含)。
    import subprocess as sp
    before = bench_query_speed._io_snapshot()["minflt"]
    code = ("import resource,sys\n"
            "data=bytearray(64*1024*1024)\n"
            "ru=resource.getrusage(resource.RUSAGE_SELF)\n"
            "print(ru.ru_minflt)\n")
    out = sp.run([sys.executable, "-c", code], capture_output=True,
                 text=True)
    child_faults = int(out.stdout.strip())
    after = bench_query_speed._io_snapshot()["minflt"]
    assert child_faults > 4096
    assert after - before >= child_faults  # SELF+CHILDREN 合计


def test_io_per_lookup_totals_averages():
    acc = {"minflt": 10, "majflt": 4, "rchar": 100, "read_bytes": 50}
    assert bench_query_speed._io_per_lookup_totals(acc, 4) == {
        "minflt": 2.5, "majflt": 1.0, "rchar": 25.0, "read_bytes": 12.5}


def test_io_per_lookup_totals_zero_division_guard():
    acc = {"minflt": 10, "majflt": 4, "rchar": 100, "read_bytes": 50}
    out = bench_query_speed._io_per_lookup_totals(acc, 0)
    assert out["minflt"] is None


# ── 4. 噪声汇总(#2196 noise 子命令) ─────────────────────────────

def test_noise_summary_spread_and_mde():
    # 同键多轮 p50:spread_ratio = max/min,mde_factor = spread_ratio
    vals = [1.0, 2.0, 1.0, 1.0, 2.0]
    out = bench_query_speed._noise_summary({"k": vals})
    entry = out["k"]
    assert entry["n"] == 5
    assert entry["median_p50_ms"] == 1.0
    assert entry["min_p50_ms"] == 1.0 and entry["max_p50_ms"] == 2.0
    assert entry["spread_ratio"] == 2.0
    assert entry["mde_factor"] == 2.0


def test_noise_summary_zero_guard():
    out = bench_query_speed._noise_summary({"k": [0.0, 0.0, 0.0]})
    assert out["k"]["spread_ratio"] is None
    assert out["k"]["mde_factor"] is None


def test_noise_summary_empty_series_skipped():
    out = bench_query_speed._noise_summary({"k": []})
    assert out == {}


# ── 5. compare 的「噪声内」豁免 ──────────────────────────────────

def _doc(hit_p50s, rand_p50s, tag, sha="a" * 12):
    """与 test_bench_query_speed.py 同款夹具:真实 measure 文档形状。"""
    def _rounds(p50s):
        return [{"p50_ms": v, "p90_ms": v, "p99_ms": v, "max_ms": v,
                 "n": 300, "mean_ms": v} for v in p50s]

    def _metric(p50s):
        import statistics
        med = statistics.median(p50s)
        return {"limit": "", "median_p50_ms": med, "rounds": _rounds(p50s)}

    return {
        "schema": "bench-measure-v3", "kind": "measure", "tag": tag,
        "env": {"git_head": "deadbee", "hostname": "t"},
        "data": {"epochs_md5": sha, "marker_writes_seen": 0},
        "samples": {"hit_ips": ["1.2.3.4"], "random_ips": ["5.6.7.8"],
                    "key_type": {}, "seed": 2150},
        "sampling": {"hit_count": 90},
        "metrics": {"warm_single_hit_ms": _metric(hit_p50s),
                    "warm_single_random_ms": _metric(rand_p50s)},
        "batch": {"batch_301_s": 0.1, "rounds_s": [0.1, 0.1],
                  "seq_rounds_s": [0.5, 0.5], "warmup_round_discarded": False,
                  "ips": 301, "rows": 301, "mode": "inline",
                  "layout_n": 2, "layout_m": 1, "batch_301_ips_per_s": 3000.0,
                  "batch_301_seq_s": 0.5},
        "key_type": {},
        "sources_marginal": {"sources_full": 2, "sources_half": 1,
                              "p50_full_ms": 1.0, "p50_half_ms": 0.9,
                              "ms_per_source": 0.1,
                              "rounds": [{"p50_ms": 0.9}]},
        "cold_sim": {"skipped": True, "valid": None, "rounds": []},
        "caveats": [], "self_proof": {"children_at_exit": 0,
                                      "writes_seen": 0},
    }


def _run_compare(befores, afters, gate=1.10, noise=None):
    import contextlib
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = bench_query_speed.cmd_compare(befores, afters, gate,
                                           noise=noise)
    return rc, buf.getvalue()


def test_compare_noise_floor_exempts_small_slowdown():
    # 变慢 1.2x < 噪声下限 2.0x → 标「噪声内」,不退 1
    before = [_doc([1.0] * 3, [1.0] * 3, "b")]
    after = [_doc([1.2] * 3, [1.0] * 3, "a")]
    noise = bench_query_speed._noise_summary({
        "warm_single_hit_ms": [1.0, 2.0, 1.0, 1.0, 2.0]})
    rc, out = _run_compare(before, after, noise=noise)
    assert rc == 0
    assert "噪声内" in out


def test_compare_noise_floor_not_exceeding_still_exits_1():
    # 变慢 3x 超过噪声下限 2x → 照常退 1,无「噪声内」标记
    before = [_doc([1.0] * 3, [1.0] * 3, "b")]
    after = [_doc([3.0] * 3, [1.0] * 3, "a")]
    noise = bench_query_speed._noise_summary({
        "warm_single_hit_ms": [1.0, 2.0, 1.0, 1.0, 2.0]})
    rc, out = _run_compare(before, after, noise=noise)
    assert rc == 1
    assert "变慢但在噪声内" not in out
    assert "| 否 | 变慢 |" in out  # 噪声文件在、但这键超下限,不豁免


def test_compare_without_noise_keeps_exit_codes():
    before = [_doc([1.0] * 3, [1.0] * 3, "b")]
    after = [_doc([1.2] * 3, [1.0] * 3, "a")]
    rc, out = _run_compare(before, after)
    assert rc == 1  # 1.2 > gate 1.10,无噪声文件时不豁免
