"""bench_query_speed 的行为钉子测试(#2151,父票 #2150)。

三条规矩(所有者 2026-12-28):只测会变红的行为——抽样种子确定性、
compare 的结论与退出码、measure 在自带小数据上的冒烟(必需键、
n>0、延迟非负、writes_seen=0)。已有测试文件一个字不动。

跑法:cwd=scripts(或 repo_gates 的 cwd=backend 跑 pytest ../scripts)。
"""
import importlib.util
import io
import json
import random
import sys
from contextlib import redirect_stdout
from pathlib import Path

_SCRIPTS = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location(
    "bench_query_speed", _SCRIPTS / "bench_query_speed.py")
bench_query_speed = importlib.util.module_from_spec(_spec)
sys.modules.setdefault("bench_query_speed", bench_query_speed)
_spec.loader.exec_module(bench_query_speed)


# ── 1. 抽样种子确定性 ──────────────────────────────────────────────

def test_sample_random_ips_same_seed_identical():
    a = bench_query_speed.sample_random_ips(random.Random(2150), 40)
    b = bench_query_speed.sample_random_ips(random.Random(2150), 40)
    assert a == b
    assert len(a) == 40


def test_sample_random_ips_different_seed_differs():
    a = bench_query_speed.sample_random_ips(random.Random(2150), 40)
    c = bench_query_speed.sample_random_ips(random.Random(2151), 40)
    assert a != c


def test_sample_random_ips_all_public_ipv4():
    import ipaddress
    a = bench_query_speed.sample_random_ips(random.Random(2150), 60)
    for ip in a:
        obj = ipaddress.ip_address(ip)
        assert obj.version == 4
        assert not (obj.is_private or obj.is_reserved or obj.is_loopback
                    or obj.is_link_local or obj.is_multicast
                    or obj.is_unspecified)


# ── 2. compare 的结论与退出码 ─────────────────────────────────────

def _round(p50, lo=None, hi=None, n=100):
    lo = lo if lo is not None else p50
    hi = hi if hi is not None else p50
    return {"n": n, "p50_ms": p50, "p90_ms": p50, "p99_ms": p50,
            "max_ms": p50, "mean_ms": p50, "min_ms": lo, "max_p50_ms": hi}


def _doc(hit_p50s, rand_p50s, tag):
    """手写小 measure 文档:rounds 的 p50 直接给,范围用 min/max 表达。"""
    return {
        "schema": bench_query_speed.SCHEMA,
        "env": {"hostname": f"host-{tag}", "git_sha": "a" * 12,
                "nproc": 4},
        "data": {"epochs_md5": "e" * 32},
        "samples": {"hit_ips": ["8.8.8.8"], "random_ips": ["1.2.3.4"],
                    "seed": 2150},
        "metrics": {
            "warm_single_hit_ms": {"rounds": [
                {"n": 100, "p50_ms": p, "p90_ms": p, "p99_ms": p,
                 "max_ms": p, "mean_ms": p, "min_p50_ms": p * 0.99,
                 "max_p50_ms": p * 1.01} for p in hit_p50s]},
            "warm_single_random_ms": {"rounds": [
                {"n": 300, "p50_ms": p, "p90_ms": p, "p99_ms": p,
                 "max_ms": p, "mean_ms": p, "min_p50_ms": p * 0.99,
                 "max_p50_ms": p * 1.01} for p in rand_p50s]},
        },
    }


def _run_compare(befores, afters, gate=1.10):
    buf, err = io.StringIO(), io.StringIO()
    import contextlib
    with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(err):
        rc = bench_query_speed.cmd_compare(
            [json.loads(json.dumps(b)) for b in befores],
            [json.loads(json.dumps(a)) for a in afters], gate)
    return rc, buf.getvalue() + err.getvalue()


def test_compare_disjoint_threefold_is_slowdown():
    before = _doc([1.0, 1.0], [1.0, 1.0], "b")
    after = _doc([3.0, 3.0], [3.0, 3.0], "a")
    rc, out = _run_compare([before], [after])
    assert rc == 1
    assert "变慢" in out


def test_compare_overlapping_is_no_measurable_difference():
    before = _doc([1.0], [1.0], "b")
    # 后项中位 1.05、范围 [0.9, 1.2] 与前项 [0.99, 1.01] 重叠
    after = _doc([1.05], [1.05], "a")
    for key in ("warm_single_hit_ms", "warm_single_random_ms"):
        after["metrics"][key]["rounds"][0]["min_p50_ms"] = 0.9
        after["metrics"][key]["rounds"][0]["max_p50_ms"] = 1.2
    rc, out = _run_compare([before], [after])
    assert rc == 0
    assert "没有可测的差别" in out


def test_compare_sample_mismatch_exits_2():
    before = _doc([1.0], [1.0], "b")
    after = _doc([1.0], [1.0], "a")
    after["samples"]["random_ips"] = ["9.9.9.9"]
    rc, out = _run_compare([before], [after])
    assert rc == 2
    assert "不一致" in out


# ── 3. measure 在自带小数据上的进程内冒烟 ─────────────────────────

def _build_tiny_sources(tmp_path):
    """照 backend/tests/conftest.py tiny_db_v6 的做法(不 import 那个测试
    文件):rebuild_lmdb 建一小一大两族,commit 句柄先关(同进程禁双开)。"""
    from ipdb._sources._lmdb import rebuild_lmdb
    envs = []
    rebuild_lmdb(
        [("8.8.8.0/24", {"country_code": "US", "_net": "8.8.8.0/24",
                         "has_asn": False, "asn": "N/A"}),
         ("1.1.1.0/24", {"country_code": "US", "_net": "1.1.1.0/24",
                         "has_asn": False, "asn": "N/A"})],
        tmp_path / "ipinfo_lite.csv.lmdb", lambda e, d: envs.append(e))
    rebuild_lmdb(
        [("2a00:1450:4001::/48", {"country_code": "DE",
                                  "_net": "2a00:1450:4001::/48",
                                  "has_asn": False, "asn": "N/A"})],
        tmp_path / "ipinfo_lite.csv.v6.lmdb", lambda e, d: envs.append(e),
        ip_version=6)
    for e in envs:
        e.close()
    # infra_services 源在 load 时会把内嵌 _DATA 投影物化成 csv(自愈
    # 语义,见 ipdb/_sources/infra_services.py);预物化免得它写数据目录
    from ipdb._sources.infra_services import _DATA  # type: ignore[attr-defined]
    (tmp_path / "infra_services.csv").write_text(_DATA, encoding="utf-8")


def test_measure_smoke_on_tiny_data(tmp_path, monkeypatch):
    _build_tiny_sources(tmp_path)
    monkeypatch.setenv("IP_RADAR_DATA_DIR", str(tmp_path))
    from ipdb import _registry
    _registry.install_sources(_registry.discover_sources(tmp_path))
    out_dir = tmp_path / "bench-out"
    out_dir.mkdir()
    buf = io.StringIO()
    with redirect_stdout(buf):
        doc = bench_query_speed.run_measure(
            tmp_path, out_dir, rounds=1, cold_rounds=0, seed=2150,
            inline_batch=True)
    # 无威胁类源 → 命中抽样必须走「任何有纪元的源」回落并记录下来
    assert doc["sampling"]["fallback"] is True
    assert doc["sampling"]["hit_count"] > 0
    for key in ("warm_single_hit_ms", "warm_single_random_ms",
                "warm_cpu_ms_per_lookup"):
        assert key in doc["metrics"], key
        entry = doc["metrics"][key]
        assert entry["rounds"], key
        rnd = entry["rounds"][0]
        assert rnd["n"] > 0
        assert rnd["p50_ms"] >= 0.0
    assert doc["batch"]["batch_301_s"] > 0
    assert doc["batch"]["batch_301_seq_s"] > 0
    assert doc["batch"]["batch_301_ips_per_s"] > 0
    assert doc["key_type"]["IPv4"]["n"] > 0
    assert doc["key_type"]["IPv4"]["p50_ms"] >= 0.0
    for missing in ("domain", "url", "hash"):
        assert doc["key_type"][missing] is None
        assert doc["key_type"][f"{missing}_reason"]
    assert doc["sources_marginal"]["ms_per_source"] is None  # 单源不可算
    assert doc["cold_sim"]["skipped"] is True
    assert doc["data"]["writes_seen"] == 0
    # 自证:进程内跑完无子进程残留
    assert bench_query_speed.count_child_processes() == 0
    assert "warm_single_hit_ms" in buf.getvalue()  # Markdown 表打到屏幕
