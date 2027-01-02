"""bench_query_speed 的行为钉子测试(#2151,父票 #2150;#2153 评审 r1
F1–F12 修复轮重写:夹具照 run_measure 的真实输出形状,不再手写
min_p50_ms / max_p50_ms——生产数据里这两个字段已删,逐轮 p50 与跨轮
范围全部由实现计算)。

跑法:cwd=scripts(或 repo_gates 的 cwd=backend 跑 pytest ../scripts)。
"""
import importlib.util
import io
import json
import os
import random
import subprocess
import sys
import time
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


def test_equidistant_idx_spans_and_dedups():
    pick = bench_query_speed._equidistant_idx
    a = pick(10, 3)
    assert a == sorted(a) and a[0] == 0 and a[-1] == 9 and len(set(a)) == 3
    assert pick(4, 10) == [0, 1, 2, 3]  # total ≤ n 全取
    idx = pick(1_000_000, 50)
    assert len(idx) == len(set(idx)) == 50
    assert idx == sorted(idx)
    assert idx[0] == 0 and idx[-1] == 999_999
    assert pick(0, 5) == []
    # n == 1:单点取中,不许除零(#2153 评审 R2)
    assert pick(100, 1) == [50]
    assert pick(1, 1) == [0]
    assert pick(7, 1) == [3]


class _FakeKeyedSource:
    """sample_key_type 抽样路径的假源:只暴露它读的两个属性。"""

    def __init__(self, name, keys):
        self.name = name
        self.has_keys = True
        self._keys = keys
        self.keys_base = Path(name)  # 只当字典键比对用,不开真库


class _FakeKeyedRegistry:
    def __init__(self, sources):
        self._sources = sources

    def enabled_sources(self):
        return self._sources


def test_sample_key_type_two_pass_equidistant_seed_controlled(
        monkeypatch):
    """R2:#2153 评审点名的抽样路径测试。两源,前源恰好给 49 个
    domain 键 → 后源补缺额时 n==1,老实现在此除零、整源被吞掉跳过
    (key_source_errors + 三型不足额)。改后:三型足额、无
    key_source_errors、同种子两次结果一致、换种子顺序不同、补取的键
    落在前源没给的部分(等距游标真走到后源)。"""
    import ipdb._strkeys as sk
    dom = [f"evil{i}.example" for i in range(60)]
    url = [f"http://bad{i}.example/a" for i in range(60)]
    hsh = [f"sha256:{i:064x}" for i in range(60)]
    src_a = _FakeKeyedSource("a.strkeys.lmdb",
                             dom[:49] + url + hsh)
    src_b = _FakeKeyedSource("b.strkeys.lmdb",
                             dom[49:] + url + hsh)

    def fake_iter(base):
        for s in (src_a, src_b):
            if s.keys_base == base:
                yield from s._keys
                return
    monkeypatch.setattr(sk, "iter_canonical_keys", fake_iter)
    reg = _FakeKeyedRegistry([src_a, src_b])

    def run(seed):
        return bench_query_speed.sample_key_type(
            reg, ["1.2.3.4"], [], random.Random(seed), per_type=50)

    out = run(2150)
    assert not out.get("key_source_errors"), out.get("key_source_errors")
    for kt in ("domain", "url", "hash"):
        assert out[kt] is not None and out[kt]["n"] == 50, kt
    # 补取的那 1 个 domain 必须来自后源(前源只有 49 个)
    assert any(k in set(dom[49:]) for k in out["domain"]["keys"])
    out2 = run(2150)
    assert {k: out[k]["keys"] for k in ("domain", "url", "hash")} == \
        {k: out2[k]["keys"] for k in ("domain", "url", "hash")}
    out3 = run(2151)
    assert out["domain"]["keys"] != out3["domain"]["keys"]


# ── 2. compare 的结论与退出码 ─────────────────────────────────────

def _round(p50, n=100):
    """run_measure 真实输出的逐轮形状(没有 min/max_p50_ms 字段)。"""
    return {"n": n, "p50_ms": p50, "p90_ms": p50, "p99_ms": p50,
            "max_ms": p50, "mean_ms": p50}


def _doc(hit_p50s, rand_p50s, tag, sha="a" * 12):
    return {
        "schema": bench_query_speed.SCHEMA,
        "env": {"hostname": f"host-{tag}", "git_head": sha, "nproc": 4},
        "data": {"epochs_md5": "e" * 32},
        "samples": {"hit_ips": ["8.8.8.8"], "random_ips": ["1.2.3.4"],
                    "seed": 2150},
        "metrics": {
            "warm_single_hit_ms": {"rounds": [_round(p) for p in hit_p50s]},
            "warm_single_random_ms": {"rounds": [_round(p) for p in rand_p50s]},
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
    # 真实形状:范围 = 同侧逐轮 p50 的最小到最大;前 [0.98,1.02]、
    # 后 [0.99,1.10] 重叠 → 没有可测的差别
    before = _doc([0.98, 1.02], [0.98, 1.02], "b")
    after = _doc([0.99, 1.10], [0.99, 1.10], "a")
    rc, out = _run_compare([before], [after])
    assert rc == 0
    assert "没有可测的差别" in out


def test_compare_aggregates_all_rounds_per_side():
    """F2:每侧三份文档(各一轮),中位必须用全部 9 个 p50。三份前值
    1.0 / 2.0 / 3.0 → 侧中位 2.0;只取第一份的老实现会算 1.0。"""
    befores = [_doc([v], [v], f"b{i}") for i, v in enumerate((1.0, 2.0, 3.0))]
    afters = [_doc([v], [v], f"a{i}") for i, v in enumerate((1.0, 2.0, 3.0))]
    rc, out = _run_compare(befores, afters)
    assert rc == 0
    assert "| warm_single_hit_ms | 2.0000 | 2.0000 |" in out


def test_compare_batch_uses_all_rounds_range():
    """F3:batch 对比键的范围取逐轮 rounds_s 的最小到最大。后侧第二轮
    3s 是离群值 → 范围重叠,不算变慢(老实现只取第一轮 → 必红)。"""
    def _with_batch(doc, rounds_s):
        doc["batch"] = {"rounds_s": rounds_s,
                        "batch_301_s": 1.0, "mode": "inline"}
        return doc
    before = _with_batch(_doc([1.0], [1.0], "b"), [1.0, 1.0, 1.0])
    after = _with_batch(_doc([1.0], [1.0], "a"), [1.0, 3.0, 3.0])
    rc, out = _run_compare([before], [after])
    assert rc == 0
    row = [l for l in out.splitlines() if l.startswith("| batch_301_s |")]
    assert row and "1.0000–3.0000" in row[0], row


def test_compare_marks_cold_not_clean_and_exempts_verdict():
    """F4:cold_sim.valid=false 的冷态数偏热,表里要标出来,且不进变慢
    判定(后侧冷态慢 5 倍也不给 rc1)。"""
    before = _doc([1.0], [1.0], "b")
    after = _doc([1.0], [1.0], "a")  # 热态不变,只有冷态数偏热
    for doc in (before, after):
        doc["cold_sim"] = {"valid": False, "skipped": False,
                           "evicted_mb": [1.0], "rounds": []}
        doc["metrics"]["coldsim_single_hit_ms"] = {
            "limit": "冷态模拟 = 磁盘", "rounds": [_round(1.0 if doc is before
                                                        else 5.0)]}
    rc, out = _run_compare([before], [after])
    assert rc == 0
    assert "冷态没清干净" in out
    assert "| coldsim_single_hit_ms | 1.0000 | 5.0000 |" in out


def test_compare_cold_valid_slowdown_still_reports():
    # 对照:冷态 valid 都为 true 时,同样 5 倍要老实报变慢
    before = _doc([1.0], [1.0], "b")
    after = _doc([5.0], [5.0], "a")
    for doc in (before, after):
        doc["cold_sim"] = {"valid": True, "skipped": False,
                           "evicted_mb": [100.0], "rounds": []}
        doc["metrics"]["coldsim_single_hit_ms"] = {
            "limit": "冷态模拟 = 磁盘",
            "rounds": [_round(1.0 if doc is before else 5.0)]}
    rc, out = _run_compare([before], [after])
    assert rc == 1


def test_compare_missing_key_on_one_side_is_a_row():
    """F4:一侧没有的键打「另一侧没有这一项」行,占位 —,不静默。"""
    before = _doc([1.0], [1.0], "b")
    before["metrics"]["coldsim_single_hit_ms"] = {
        "limit": "冷态模拟 = 磁盘", "rounds": [_round(1.0)]}
    before["cold_sim"] = {"valid": True, "skipped": False, "rounds": []}
    after = _doc([1.0], [1.0], "a")
    rc, out = _run_compare([before], [after])
    assert rc == 0
    assert "另一侧没有这一项" in out


def test_compare_batch_skips_discarded_warmup_round():
    """R3:warmup_round_discarded 为真时 batch 的范围弃首轮——后侧首轮
    50s 离群(池 spawn 预热)不进范围,也不抬高范围;老实现全量入表
    → 范围里带 50 → 必红。"""
    def _with_batch(doc, rounds_s, discarded):
        doc["batch"] = {"rounds_s": rounds_s, "batch_301_s": 1.0,
                        "mode": "inline",
                        "warmup_round_discarded": discarded}
        return doc
    before = _with_batch(_doc([1.0], [1.0], "b"), [1.0, 1.0], True)
    after = _with_batch(_doc([1.0], [1.0], "a"), [50.0, 1.0, 1.0], True)
    rc, out = _run_compare([before], [after])
    assert rc == 0
    row = [l for l in out.splitlines()
           if l.startswith("| batch_301_s |")]
    assert row and "1.0000–1.0000" in row[0] and "50" not in row[0], row


def test_compare_sources_marginal_signed_gets_no_ratio_or_speedup():
    """R8:sources_marginal_ms_per_source 是带符号量(全源比半源快时为
    负)。两边都是负数且范围不重叠时,老实现负/负的比值 > gate 会打
    「变慢」——比值与「变快/变慢」对它没有意义,比值列打「—」,
    结论只看范围,表下注明原因。"""
    def _with_sm(doc, rounds):
        # rounds 是半源逐轮 p50;half 比 full 慢 → 每源边际为负
        doc["sources_marginal"] = {
            "sources_full": 10, "sources_half": 5,
            "p50_full_ms": 0.5, "p50_half_ms": rounds[0],
            "ms_per_source": (0.5 - rounds[0]) / 5, "rounds": [
                {"n": 100, "p50_ms": p, "p90_ms": p, "p99_ms": p,
                 "max_ms": p, "mean_ms": p} for p in rounds]}
        return doc
    before = _with_sm(_doc([1.0], [1.0], "b"), [0.6, 0.61])
    after = _with_sm(_doc([1.0], [1.0], "a"), [0.7, 0.71])
    rc, out = _run_compare([before], [after])
    assert rc == 0
    row = [l for l in out.splitlines()
           if l.startswith("| sources_marginal_ms_per_source |")]
    assert row, out
    assert "变快" not in row[0] and "变慢" not in row[0]
    assert "| — |" in row[0]
    assert "带符号" in out


def test_compare_sources_marginal_positive_sides_keep_ratio_gate():
    """r3 N2:两侧都为正时,这个键的比值门照常判——范围不重叠且比值过
    门槛要打「变慢」并退 1,不能因为带符号量的范围判定而退 0。"""
    def _with_sm(doc, rounds):
        doc["sources_marginal"] = {
            "sources_full": 10, "sources_half": 5,
            "p50_full_ms": 0.5, "p50_half_ms": None,
            "ms_per_source": rounds[0], "rounds": [
                {"n": 100, "p50_ms": p, "p90_ms": p, "p99_ms": p,
                 "max_ms": p, "mean_ms": p} for p in rounds]}
        return doc
    before = _with_sm(_doc([1.0], [1.0], "b"), [0.475, 0.475])
    after = _with_sm(_doc([1.0], [1.0], "a"), [0.25, 0.25])
    rc, out = _run_compare([before], [after])
    assert rc == 1
    row = [l for l in out.splitlines()
           if l.startswith("| sources_marginal_ms_per_source |")]
    assert row, out
    assert "变慢" in row[0]
    assert "0.0050" in row[0] and "0.0500" in row[0]


def test_compare_internal_inconsistency_names_it():
    """OCR-2153-3:前侧自己内部就有两份不同纪元的文档时,只报纪元这
    一条;样本其实一致,不该把人引向 --reuse-samples。老实现两条都打
    → 必红。"""
    b1 = _doc([1.0], [1.0], "b")
    b2 = _doc([1.0], [1.0], "b")
    b2["data"]["epochs_md5"] = "f" * 32
    after = _doc([1.0], [1.0], "a")
    rc, out = _run_compare([b1, b2], [after])
    assert rc == 2
    assert "纪元不一致" in out
    assert "样本不一致" not in out


def test_compare_sample_mismatch_exits_2():
    before = _doc([1.0], [1.0], "b")
    after = _doc([1.0], [1.0], "a")
    after["samples"]["random_ips"] = ["9.9.9.9"]
    rc, out = _run_compare([before], [after])
    assert rc == 2
    assert "样本不一致" in out


def test_compare_epoch_mismatch_names_the_right_cause():
    """F11:样本一致但纪元号变了,报错要说「纪元」,与样本不一致分开。"""
    before = _doc([1.0], [1.0], "b")
    after = _doc([1.0], [1.0], "a")
    after["data"]["epochs_md5"] = "f" * 32
    rc, out = _run_compare([before], [after])
    assert rc == 2
    assert "纪元不一致" in out
    assert "样本不一致" not in out


# ── 3. 自证原语 ────────────────────────────────────────────────────

def test_count_child_processes_sees_and_clears():
    p = subprocess.Popen(["sleep", "5"])
    try:
        assert bench_query_speed.count_child_processes() >= 1
    finally:
        p.kill()
        p.wait()
    assert bench_query_speed.count_child_processes() == 0


# ── 4. measure 在自带小数据上的进程内冒烟 ─────────────────────────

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


def _install_tiny(tmp_path):
    from ipdb import _registry
    _registry.install_sources(_registry.discover_sources(tmp_path))


def _run_measure(tmp_path, monkeypatch, **kw):
    monkeypatch.setenv("IP_RADAR_DATA_DIR", str(tmp_path))
    out_dir = tmp_path / "bench-out"
    out_dir.mkdir(exist_ok=True)
    buf = io.StringIO()
    with redirect_stdout(buf):
        doc = bench_query_speed.run_measure(
            tmp_path, out_dir, rounds=1, cold_rounds=0, seed=2150,
            inline_batch=True, **kw)
    return doc, buf.getvalue()


def test_measure_smoke_on_tiny_data(tmp_path, monkeypatch):
    _build_tiny_sources(tmp_path)
    _install_tiny(tmp_path)
    doc, out = _run_measure(tmp_path, monkeypatch)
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
    assert doc["batch"]["warmup_round_discarded"] is False  # 单轮不弃
    # 键型:IPv4 走逐轮计时;非 IP 键给 null + reason
    ipv4 = doc["key_type"]["IPv4"]
    assert ipv4["n"] > 0
    assert ipv4["p50_ms"] >= 0.0
    assert ipv4["rounds"]  # F1:键型是逐型一行,带逐轮值
    for missing in ("domain", "url", "hash"):
        assert doc["key_type"][missing] is None
        assert doc["key_type"][f"{missing}_reason"]
    # F10:抽样出的键落盘(samples.key_type),--reuse-samples 可复用
    assert doc["samples"]["key_type"]["IPv4"]
    assert doc["sources_marginal"]["ms_per_source"] is None  # 单源不可算
    assert doc["cold_sim"]["skipped"] is True
    assert doc["data"]["writes_seen"] == 0
    # 自证:进程内跑完无子进程残留
    assert bench_query_speed.count_child_processes() == 0
    assert "warm_single_hit_ms" in out  # Markdown 表打到屏幕


def test_measure_no_epoch_sources_exits_with_message(tmp_path, monkeypatch):
    """F9:抽不出命中样本要给明确报错,不能 IndexError。"""
    _build_tiny_sources(tmp_path)
    _install_tiny(tmp_path)
    monkeypatch.setattr(bench_query_speed, "sample_hit_ips",
                        lambda *a, **k: ([], [], False))
    import pytest
    with pytest.raises(SystemExit, match="有纪元的源"):
        _run_measure(tmp_path, monkeypatch)


def test_measure_reuse_samples_roundtrip(tmp_path, monkeypatch):
    """F10 reuse 路径:复用旧文档的样本时不再重抽,键沿用同一批。"""
    _build_tiny_sources(tmp_path)
    _install_tiny(tmp_path)
    doc, _ = _run_measure(tmp_path, monkeypatch)
    old = tmp_path / "old.json"
    old.write_text(json.dumps(doc))

    def _no_resample(*a, **k):
        raise AssertionError("--reuse-samples 不该重抽样本")
    monkeypatch.setattr(bench_query_speed, "sample_hit_ips", _no_resample)
    seen_reuse = {}
    _real_sample_key_type = bench_query_speed.sample_key_type

    def _spy(registry, v4_pool, v6_pool, rng, **kw):
        out = _real_sample_key_type(registry, v4_pool, v6_pool, rng, **kw)
        seen_reuse["kw"] = kw.get("reuse")
        return out
    monkeypatch.setattr(bench_query_speed, "sample_key_type", _spy)
    doc2, _ = _run_measure(tmp_path, monkeypatch, reuse_samples=old)
    assert seen_reuse["kw"] == doc["samples"]["key_type"]  # 键批次真传了进去
    assert doc2["samples"]["hit_ips"] == doc["samples"]["hit_ips"]
    assert doc2["sampling"]["reused_from"] == str(old)
    assert doc2["samples"]["key_type"] == doc["samples"]["key_type"]
    # F11:同一份旧文档能过指纹(样本与纪元都不变)
    s_fp, e_fp = bench_query_speed._fingerprint_parts(doc)
    s_fp2, e_fp2 = bench_query_speed._fingerprint_parts(doc2)
    assert (s_fp, e_fp) == (s_fp2, e_fp2)


def test_measure_writes_seen_counts_new_files(tmp_path, monkeypatch):
    """F12:数据目录里比标记新的文件必须进 writes_seen(自证有牙)。"""
    _build_tiny_sources(tmp_path)
    _install_tiny(tmp_path)
    future = time.time() + 3600
    stray = tmp_path / "stray.bin"
    stray.write_text("x")
    os.utime(stray, (future, future))
    doc, _ = _run_measure(tmp_path, monkeypatch)
    assert doc["data"]["writes_seen"] == 1
    assert any("stray.bin" in f for f in doc["data"]["writes_seen_files"])


# ── 5. 键型查询路径(F1)──────────────────────────────────────────

class _RecordingRegistry:
    def __init__(self):
        self.calls = []

    def lookup(self, ip, allowed=None):
        self.calls.append(("lookup", ip))

    def lookup_key(self, key):
        self.calls.append(("lookup_key", key))


def test_timed_key_type_routes_non_ip_keys_through_lookup_key():
    """F1:域名/网址/哈希走 lookup_key(键库真正的查询路径),IPv4/IPv6
    仍走 lookup;老实现全部走 lookup → 必红。"""
    reg = _RecordingRegistry()
    key_type = {"IPv4": {"n": 1, "keys": ["1.2.3.4"]},
                "IPv6": None,
                "domain": {"n": 1, "keys": ["evil.example"]},
                "url": {"n": 1, "keys": ["http://evil.example/a"]},
                "hash": {"n": 1, "keys": ["deadbeef"]}}
    out = bench_query_speed._timed_key_type(reg, key_type, rounds=1)
    called = set(reg.calls)
    assert ("lookup_key", "evil.example") in called
    assert ("lookup_key", "http://evil.example/a") in called
    assert ("lookup_key", "deadbeef") in called
    assert ("lookup", "1.2.3.4") in called
    assert not any(k == "lookup" and v != "1.2.3.4" for k, v in called)
    for t in ("IPv4", "domain", "url", "hash"):
        assert out[t]["rounds"] and out[t]["n"] == 1


# ── 6. 强制 M=1 的池布局:收尾无子进程残留(F5/F12)───────────────

# 注意:spawn 池在 pytest 进程内起不活(spawn 的 __main__ 修正会撞
# pytest 的入口),worker 一出生就死,「残留子进程」根本观察不到——
# 所以这两条测试用真实子进程驱动跑 measure / 建池。

_DRIVER_TMPL = '''
import os, sys, time
from pathlib import Path
sys.path.insert(0, {backend!r})
os.environ["IP_RADAR_DATA_DIR"] = str(Path({data!r}))
import importlib.util
_spec = importlib.util.spec_from_file_location("bench_query_speed", {bench!r})
bq = importlib.util.module_from_spec(_spec)
sys.modules["bench_query_speed"] = bq
_spec.loader.exec_module(bq)


{body}


if __name__ == "__main__":
    main()
# spawn 子进程按 __mp_main__ 重导入本文件:只定义不执行,main 由门卫调;
# 传给池的函数必须在模块层,main 里定义的嵌套函数 pickle 不出去。
'''


def _run_driver(tmp_path, body):
    import subprocess
    driver = tmp_path / "_m1_driver.py"
    driver.write_text(_DRIVER_TMPL.format(
        backend=str(Path(__import__("ipdb").__file__).resolve().parent.parent),
        data=str(tmp_path), bench=str(_SCRIPTS / "bench_query_speed.py"),
        body=body))
    return subprocess.run([sys.executable, str(driver)], capture_output=True,
                          text=True, timeout=120, cwd=str(_SCRIPTS.parent))


def test_measure_m1_layout_shuts_down_key_pool(tmp_path):
    """M=1(生产服务器形态)时 build_pools 只建键行池。收尾必须对
    poolset.pool 和 poolset.key_pool 都 shutdown,否则键行 worker 留在
    进程表 → children_at_exit=1 → 自证挂。"""
    _build_tiny_sources(tmp_path)
    _install_tiny(tmp_path)
    body = '''
import multiprocessing
from concurrent.futures import ProcessPoolExecutor
from ipdb import _batch_pool
_batch_pool.resolve_layout = lambda c, r, e: (c, 1)  # 强制共享池 M=1
_POOL = None


def _force_key_pool(cpu, ram, env):
    global _POOL
    if _POOL is None:
        ctx = multiprocessing.get_context("spawn")
        _POOL = ProcessPoolExecutor(max_workers=1, mp_context=ctx)
    return (_POOL, "test: forced key pool (M=1 host shape)")


def main():
    _batch_pool.maybe_key_pool = _force_key_pool
    key_pool = _force_key_pool(4, 8000, dict())[0]
    # worker 是首个 submit 才 spawn 的(py3.12):先热一下,让键行池真的
    # 有一个活子进程,才能观察到「没 shutdown 就残留」;工厂缓存同一
    # 池对象,run_measure 里 build_pools 拿到的就是它
    key_pool.submit(int, "7").result()
    time.sleep(0.5)
    assert bq.count_child_processes() == 1, bq.count_child_processes()
    doc = bq.run_measure(Path({data!r}), Path({out!r}), rounds=1,
                         cold_rounds=0, seed=2150, inline_batch=False)
    assert doc["batch"]["mode"] == "inline", doc["batch"]["mode"]
    assert doc["self_proof"]["children_at_exit"] == 0, doc["self_proof"]
    assert bq.count_child_processes() == 0
    print("M1-POOL-CLEAN")
'''.format(data=str(tmp_path), out=str(tmp_path / "bench-out"))
    r = _run_driver(tmp_path, body)
    assert r.returncode == 0, r.stdout + r.stderr
    assert "M1-POOL-CLEAN" in r.stdout


def test_count_child_processes_excludes_resource_tracker(tmp_path):
    """spawn 语境自带的 resource_tracker 记账进程不计入(否则池模式
    恒不为 0);真 worker 算 1 个,收尾归零。"""
    body = '''
import multiprocessing
from concurrent.futures import ProcessPoolExecutor


def main():
    ctx = multiprocessing.get_context("spawn")
    pool = ProcessPoolExecutor(max_workers=1, mp_context=ctx)
    pool.submit(int, "7").result()
    time.sleep(0.5)
    assert bq.count_child_processes() == 1, bq.count_child_processes()
    pool.shutdown(wait=True)
    time.sleep(0.3)
    assert bq.count_child_processes() == 0
    print("TRACKER-EXCLUDED")
'''
    r = _run_driver(tmp_path, body)
    assert r.returncode == 0, r.stdout + r.stderr
    assert "TRACKER-EXCLUDED" in r.stdout


# ── N. mincore 对 > 2 GB 文件的长度截断回归(T43,#2221)────────────

def test_mincore_resident_map_over_2gb_sparse(tmp_path):
    """T43 正式量测 rc=139 的回归钉子:_mincore_resident_map 调
    libc.mmap 时 length 参数裸传 Python int、未设 argtypes,会被 ctypes
    按 32 位截断——4.8 GB 的 members.u16 实际只映射了低 32 位(约
    507 MB),随后按全长 c_size_t 调 munmap/mincore 越过实际映射约
    4.3 GB,WSL2 内核对越界 unmap 回 SIGSEGV 而非 EINVAL,进程段错误。
    文件 < 2 GB 时低 32 位不截断,所以 #2196 落地以来从未踩到。修复 =
    给 mmap / munmap / mincore 显式设 argtypes;本测试用 5 GiB 稀疏文件
    (os.truncate,不占盘)走同一路径,断言返回的页数 = 对齐后全长。
    带 bug 时 `finally` 的全长 munmap 先把进程打死(2027-01-02 变异实测:
    摘掉 mmap.argtypes 后本测试 rc=139 段错误,pytest 无任何报告输出,
    stderr 空;WSL2 内核对越界 unmap 回 SIGSEGV 而非 EINVAL);不死的
    内核上才以 None 落到下面的断言。"""
    p = tmp_path / "sparse-over-2gb.bin"
    fd = os.open(p, os.O_WRONLY | os.O_CREAT)
    try:
        os.truncate(fd, 5 * 1024 ** 3)  # 5 GiB 稀疏,盘上不占空间
    finally:
        os.close(fd)
    m = bench_query_speed._mincore_resident_map(p)
    assert m is not None, ("mincore 在 > 2 GB 文件上返回 None(mmap 长度"
                           "被截断;带 bug 时更常见的形态是全长 munmap 先"
                           "段错误 rc=139)")
    import mmap

    page = mmap.PAGESIZE
    aligned_pages = (5 * 1024 ** 3 + page - 1) // page
    assert len(m) == aligned_pages
