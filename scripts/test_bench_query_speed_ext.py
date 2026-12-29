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
    # 4 页 = 16 KiB,换算成 mb 保留一位小数恒 0.0——原 resident_mb 断言
    # 是近恒真(P2-2),判别力已在 resident_ratio 上,这行删掉。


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


def test_cold_round_checks_returns_both_flags():
    # R2-7:阈值本体只写 _cold_round_checks 一处,返回两条分项,
    # valid 与 caveat / 表备注共用,不会各抄一份后漂移。
    assert bench_query_speed._cold_round_checks(100.0, 100.0, 0.4) == (
        True, True)
    assert bench_query_speed._cold_round_checks(10.0, 100.0, 0.4) == (
        False, True)
    assert bench_query_speed._cold_round_checks(100.0, 100.0, 0.9) == (
        True, False)


# ── 3. IO/缺页快照与平摊 ──────────────────────────────────────────

def test_io_snapshot_has_four_keys():
    snap = bench_query_speed._io_snapshot()
    assert set(("minflt", "majflt", "rchar", "read_bytes")) <= set(snap)
    assert snap["minflt"] > 0
    # read_bytes 是环境断言(P2-9):进程起跑以来没从盘上取过字节就是 0;
    # 无 /proc/self/io 的平台是 None,跳过而不是 TypeError。
    if snap["read_bytes"] is not None:
        assert snap["read_bytes"] >= 0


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


def test_io_per_lookup_totals_none_passthrough():
    # 没采到的键透传 None,不当 0 报(P2-8)
    acc = {"minflt": 10, "majflt": 4, "rchar": None, "read_bytes": None}
    out = bench_query_speed._io_per_lookup_totals(acc, 4)
    assert out["minflt"] == 2.5 and out["rchar"] is None


def test_io_mean_skip_warmup_drops_first_round():
    # 逐轮 IO 均值弃预热首轮(P1-3 同口径),再按 per_round_n 平摊到
    # 每 IP(R2-1:批量一轮差值覆盖整批,不除会放大整批倍数)
    rounds = [{"minflt": 1000, "majflt": None, "rchar": 100, "read_bytes": 100},
              {"minflt": 10, "majflt": 2, "rchar": 100, "read_bytes": 100},
              {"minflt": 20, "majflt": 4, "rchar": None, "read_bytes": 100}]
    out = bench_query_speed._io_mean_skip_warmup(rounds, per_round_n=10)
    assert out["minflt"] == 1.5   # 首轮 1000 不进均值;15/10 = 每 IP
    assert out["majflt"] == 0.3
    assert out["rchar"] is None   # 有一轮没采到 → 整键 None
    single = [{"minflt": 100, "majflt": 4, "rchar": 8, "read_bytes": 8}]
    assert bench_query_speed._io_mean_skip_warmup(single, per_round_n=4)[
        "minflt"] == 25.0


def test_io_mean_skip_warmup_four_decimals():
    # 4 位小数(R3-4):平摊后小读数两位会被抹成 0——301 个 IP 一轮
    # 1 次缺页 = 0.0033,两位小数打成 0.0。
    one = [{"minflt": 1.0, "majflt": 0, "rchar": 0, "read_bytes": 0}]
    out = bench_query_speed._io_mean_skip_warmup(one, per_round_n=301)
    assert out["minflt"] == 0.0033


def test_mincore_returns_none_without_libc(tmp_path, monkeypatch):
    # 平台无 mmap/mincore(_LIBC 为 None,P2-9)→ 读数回 None
    p = tmp_path / "data.mdb"
    _make_file(p, 2)
    monkeypatch.setattr(bench_query_speed, "_LIBC", None)
    assert bench_query_speed._mincore_resident_map(p) is None
    assert bench_query_speed._resident_stats([p]) == {
        "resident_mb": None, "total_mb": None, "resident_ratio": None}


def test_noise_per_key_skips_warmup_round():
    # 首轮不进 spread(P1-3;R2-D):丢弃预热轮写在 _noise_per_key 内部,
    # 调用方传全量 docs——切片若被改回调用侧,这里直接变红。
    def _doc1(key, p50):
        return {"metrics": {key: {"rounds": [{"p50_ms": p50}]}}}

    docs = [_doc1("warm_single_hit_ms", 5.0),   # 预热轮(函数内部丢弃)
            _doc1("warm_single_hit_ms", 1.0),
            _doc1("warm_single_hit_ms", 2.0)]
    series = bench_query_speed._noise_per_key(docs)[
        "warm_single_hit_ms"]
    assert series == [1.0, 2.0]  # 5.0 不在:函数自己丢了首轮
    single = [_doc1("warm_single_hit_ms", 5.0)]
    assert bench_query_speed._noise_per_key(single)[
        "warm_single_hit_ms"] == [5.0]  # 只有一轮时不丢(如实保留)


def test_print_measure_table_cold_invalid_names_failed_check(capsys):
    # 冷态无效时表备注分开说哪条判据没过(P2-6);AND 判据不变。
    doc = {
        "metrics": {"coldsim_single_hit_ms": {
            "limit": "", "median_p50_ms": 9.9,
            "rounds": [{"p50_ms": 9.9}]},
            "warm_single_hit_ms": {"limit": "", "median_p50_ms": 1.0,
                                   "rounds": [{"p50_ms": 1.0}]}},
        "batch": {"batch_301_s": 0.1, "mode": "inline", "rounds_s": [0.1],
                  "batch_301_ips_per_s": 1.0, "batch_301_seq_s": 0.1,
                  "warmup_round_discarded": False},
        "sources_marginal": {"sources_full": 1, "sources_half": 1,
                             "p50_full_ms": 1.0, "p50_half_ms": 1.0,
                             "ms_per_source": 0.0},
        "caveats": [],
        "self_proof": {"writes_seen": 0, "children_at_exit": 0},
        "cold_sim": {"valid": False, "skipped": False, "data_mb": 10.0,
                     "evicted_mb": [0.1], "rounds": [
                         {"evict_ok": False, "resident_ok": True,
                          "resident_ratio_after_drop": 0.4}]},
    }
    bench_query_speed.print_measure_table(doc)
    out = capsys.readouterr().out
    assert "冷态无效:Cached 下降不足半量" in out
    assert "常驻比例" not in out.split("冷态无效")[1].split("\n")[0]  # 那条过了不提
    doc["cold_sim"]["rounds"][0]["resident_ok"] = False
    bench_query_speed.print_measure_table(doc)
    out2 = capsys.readouterr().out
    assert "常驻比例 0.4" in out2


# ── 4. 噪声汇总(#2196 noise 子命令) ─────────────────────────────

def test_noise_summary_spread_and_mde():
    # 同键多轮 p50:spread_ratio = max/min,mde_factor = spread_ratio
    vals = [1.0, 2.0, 1.0, 1.0, 2.0]
    out = bench_query_speed._noise_summary({"k": vals})
    entry = out["k"]
    assert entry["values"] == [1.0, 2.0, 1.0, 1.0, 2.0]
    assert entry["median"] == 1.0
    assert entry["spread_ratio"] == 2.0
    assert entry["mde_factor"] == 2.0


def test_noise_summary_zero_guard():
    # 全零键:比值无意义(min ≤ 0,R2-2 口径),spread/mde 空,带宽 0
    out = bench_query_speed._noise_summary({"k": [0.0, 0.0, 0.0]})
    assert out["k"]["spread_ratio"] is None
    assert out["k"]["mde_factor"] is None
    assert out["k"]["band"] == 0.0


def test_noise_summary_signed_near_zero_band_no_ratio():
    # 带符号近零键(R2-2):max/min 比值无意义(r2 实测 40.7×),
    # 不出 spread_ratio / mde_factor,改出加性带宽 band = max − min。
    vals = [0.0114, 0.006, 0.0144, 0.0006, 0.0237]
    out = bench_query_speed._noise_summary(
        {"sources_marginal_ms_per_source": vals})
    entry = out["sources_marginal_ms_per_source"]
    assert entry["spread_ratio"] is None
    assert entry["mde_factor"] is None
    assert entry["band"] == 0.0231  # 0.0237 − 0.0006
    # 同值走普通键仍算比值,不受名单影响
    ok = bench_query_speed._noise_summary({"warm_single_hit_ms": vals})
    assert ok["warm_single_hit_ms"]["mde_factor"] is not None
    assert "band" not in ok["warm_single_hit_ms"]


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
    buf, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(err):
        rc = bench_query_speed.cmd_compare(befores, afters, gate,
                                           noise=noise)
    return rc, buf.getvalue() + err.getvalue()


def _noise_doc(keys_summary):
    """真 noise 文件形状:{schema, ..., hostname/data_dir/epochs_md5,
    keys: {...}}(#2196 评审 P2-5);绑定字段与 _doc 夹具对齐
    (hostname=t、data_dir 可无——夹具文档无此键则不校验)。"""
    return {"schema": "bench-noise-v1", "kind": "noise",
            "hostname": "t", "data_dir": None, "epochs_md5": "a" * 12,
            "rounds": 5, "seed": 2150, "warmup_round_discarded": True,
            "keys": keys_summary}


def test_compare_noise_floor_exempts_small_slowdown():
    # 变慢 1.2x < 噪声下限 2.0x → 标「噪声内」,不退 1
    before = [_doc([1.0] * 3, [1.0] * 3, "b")]
    after = [_doc([1.2] * 3, [1.0] * 3, "a")]
    noise = _noise_doc(bench_query_speed._noise_summary({
        "warm_single_hit_ms": [1.0, 2.0, 1.0, 1.0, 2.0]}))
    rc, out = _run_compare(before, after, noise=noise)
    assert rc == 0
    assert "变慢但在噪声内" in out  # 表头恒有「噪声内」三字,断言用整词(P2-2)


def test_compare_noise_floor_not_exceeding_still_exits_1():
    # 变慢 3x 超过噪声下限 2x → 照常退 1,无「噪声内」标记
    before = [_doc([1.0] * 3, [1.0] * 3, "b")]
    after = [_doc([3.0] * 3, [1.0] * 3, "a")]
    noise = _noise_doc(bench_query_speed._noise_summary({
        "warm_single_hit_ms": [1.0, 2.0, 1.0, 1.0, 2.0]}))
    rc, out = _run_compare(before, after, noise=noise)
    assert rc == 1
    assert "变慢但在噪声内" not in out
    assert "| 否 | 变慢 |" in out  # 噪声文件在、但这键超下限,不豁免


def test_compare_noise_binding_mismatch_exit_2():
    # hostname / data_dir / epochs_md5 与 before 文档不同 → 退 2(P1-3)
    before = [_doc([1.0] * 3, [1.0] * 3, "b")]
    after = [_doc([1.2] * 3, [1.0] * 3, "a")]
    noise = _noise_doc(bench_query_speed._noise_summary({
        "warm_single_hit_ms": [1.0, 2.0]}))
    noise["hostname"] = "别的机器"
    rc, out = _run_compare(before, after, noise=noise)
    assert rc == 2 and "不匹配" in out
    noise2 = _noise_doc(bench_query_speed._noise_summary({}))
    noise2["epochs_md5"] = "b" * 12  # 纪元指纹不同 → 退 2
    rc, _ = _run_compare(before, after, noise=noise2)
    assert rc == 2
    # after 侧不匹配同样退 2(R2-6:只验 befores[0] 会放过 after 侧)
    noise3 = _noise_doc(bench_query_speed._noise_summary({}))
    after2 = [_doc([1.2] * 3, [1.0] * 3, "a")]
    after2[0]["env"]["hostname"] = "另一台机器"
    rc, out = _run_compare(before, after2, noise=noise3)
    assert rc == 2 and "不匹配" in out
    # 同侧混机也退 2:两份 before 一份本机一份别机
    before2 = [_doc([1.0] * 3, [1.0] * 3, "b"),
               _doc([1.0] * 3, [1.0] * 3, "b2")]
    before2[1]["env"]["hostname"] = "另一台机器"
    rc, out = _run_compare(before2, after, noise=noise3)
    assert rc == 2 and "不匹配" in out


def test_compare_without_noise_keeps_exit_codes():
    before = [_doc([1.0] * 3, [1.0] * 3, "b")]
    after = [_doc([1.2] * 3, [1.0] * 3, "a")]
    rc, out = _run_compare(before, after)
    assert rc == 1  # 1.2 > gate 1.10,无噪声文件时不豁免


def test_compare_noise_band_exempts_signed_key():
    # 带符号近零键(R2-2、R3-2):无比值下限、只有加性带宽,且带宽
    # 豁免只限名单键 → 变慢量 ≤ 带宽豁免,超带宽照旧退 1。
    def _band_noise(key, band):
        return _noise_doc({key: {"values": [], "median": 0.01,
                                 "spread_ratio": None,
                                 "mde_factor": None, "band": band}})
    before = [_doc([1.0] * 3, [1.0] * 3, "b")]
    after = [_doc([1.0] * 3, [1.0] * 3, "a")]
    # 带符号键的 ms/源从 0.1 变 0.6(变慢 0.5);warm 两边持平,
    # 不干扰判定(R3-2:旧测试用的 warm 键是普通键,换成名单键)。
    after[0]["sources_marginal"]["rounds"] = [{"p50_ms": 0.4}]
    rc, out = _run_compare(before, after, noise=_band_noise(
        "sources_marginal_ms_per_source", 0.6))
    assert rc == 0 and "变慢但在噪声内" in out
    rc, out = _run_compare(before, after, noise=_band_noise(
        "sources_marginal_ms_per_source", 0.3))
    assert rc == 1 and "变慢但在噪声内" not in out


def test_compare_old_shape_noise_not_exempt_signed_key():
    # R3-1:旧形状噪声条目(mde_factor 40.732、无 band,schema 仍是
    # bench-noise-v1 的老文件)对名单键不豁免(比值下限不取),对
    # 普通键照旧豁免。
    def _old_shape(key):
        return _noise_doc({key: {"values": [], "median": 0.01,
                                 "spread_ratio": None,
                                 "mde_factor": 40.732}})
    before = [_doc([1.0] * 3, [1.0] * 3, "b")]
    after = [_doc([1.0] * 3, [1.0] * 3, "a")]
    after[0]["sources_marginal"]["rounds"] = [{"p50_ms": 0.4}]  # 变慢 0.5
    rc, out = _run_compare(before, after, noise=_old_shape(
        "sources_marginal_ms_per_source"))
    assert rc == 1 and "变慢但在噪声内" not in out
    assert "| 否 | 变慢 |" in out
    # 普通键老形状照旧:变慢 1.2x < 40.732 → 豁免退 0
    before2 = [_doc([1.0] * 3, [1.0] * 3, "b")]
    after2 = [_doc([1.2] * 3, [1.0] * 3, "a")]
    rc, out = _run_compare(before2, after2,
                           noise=_old_shape("warm_single_hit_ms"))
    assert rc == 0 and "变慢但在噪声内" in out


def test_compare_band_not_exempt_normal_key_with_zero_min():
    # R3-2:普通键 min ≤ 0 时 _noise_summary 出 band(参考数),但
    # compare 不豁免——带宽豁免只限名单键。
    noise = _noise_doc(bench_query_speed._noise_summary({
        "warm_single_hit_ms": [0.0, 0.7, 0.1, 0.7, 0.1]}))
    assert "band" in noise["keys"]["warm_single_hit_ms"]
    before = [_doc([1.0] * 3, [1.0] * 3, "b")]
    after = [_doc([1.5] * 3, [1.0] * 3, "a")]  # 变慢 0.5 ≤ band 0.7
    rc, out = _run_compare(before, after, noise=noise)
    assert rc == 1 and "变慢但在噪声内" not in out
