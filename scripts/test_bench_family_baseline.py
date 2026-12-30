"""bench_family_baseline 的行为钉子测试(#2220,父票 #2195「提速 100 倍」)。

夹具:假注册表(带 .name / .query() 的假源)+ monkeypatch 换掉随机地址与
候选地址两个来源;不碰真数据目录。
"""
from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import sys
from pathlib import Path

_SCRIPTS = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location(
    "bench_family_baseline", _SCRIPTS / "bench_family_baseline.py")
fb = importlib.util.module_from_spec(_spec)
sys.modules.setdefault("bench_family_baseline", fb)
_spec.loader.exec_module(fb)


class _Src:
    def __init__(self, name, hits=(), fail=()):
        self.name = name
        self._hits = frozenset(hits)
        self._fail = frozenset(fail)

    def query(self, ip):
        if ip in self._fail:
            raise RuntimeError("boom")
        return [{"s": 1}] if ip in self._hits else None


class _Reg:
    def __init__(self, sources):
        self._sources = sources

    def enabled_sources(self):
        return self._sources


def _run(tmp_path, reg, *, families="ipv4,ipv6", n_miss=5, n_hit=2,
         n_candidates=10, seed=2220, name="o.json"):
    data = tmp_path / "data"    # out 不在数据目录里,免得自证计到自己的输出
    data.mkdir(exist_ok=True)
    out = tmp_path / name
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = fb.cmd_sample(data, families, n_miss=n_miss, n_hit=n_hit,
                           n_candidates=n_candidates, seed=seed, out=out,
                           registry=reg)
    return rc, buf.getvalue(), out


# ── 1. 分格 ──────────────────────────────────────────────────────

def test_cell_of():
    assert fb.cell_of(0) == "miss"
    assert fb.cell_of(1) == "few"
    assert fb.cell_of(2) == "few"
    assert fb.cell_of(3) == "many"
    assert fb.cell_of(7) == "many"


# ── 2. 分类:非富化源命中数,异常按未命中 ─────────────────────────

def test_classify_counts_sparse_not_all():
    dense = sorted(fb.DENSE_NAMES)
    reg = _Reg([_Src(dense[0], hits=["a", "b"]),
                _Src(dense[1], hits=["a", "b"]),
                _Src("zz_sparse", hits=["a"], fail=["d"]),
                _Src("aa_sparse", hits=["a", "d"])])
    a = fb.classify(reg, "a")
    assert a["n_all"] == 4 and a["n_dense"] == 2 and a["n_sparse"] == 2
    assert a["sparse_hits"] == ["aa_sparse", "zz_sparse"]  # 按源名排序
    b = fb.classify(reg, "b")
    assert b["n_all"] == 2 and b["n_sparse"] == 0 and b["sparse_hits"] == []
    c = fb.classify(reg, "c")
    assert c["n_all"] == 0 and c["n_sparse"] == 0
    d = fb.classify(reg, "d")
    # 抛异常的源按未命中算:n_all 不计 zz_sparse(抛了),只算 aa_sparse
    assert d["n_all"] == 1 and d["n_sparse"] == 1
    assert d["sparse_hits"] == ["aa_sparse"]


# ── 3. 确定性:固定来源同种子逐字节相同;many 格全 ≥3 ────────────

def test_sample_is_deterministic(tmp_path, monkeypatch):
    dense = sorted(fb.DENSE_NAMES)
    reg = _Reg([_Src(dense[0]), _Src(dense[1]),
                _Src("s1", hits=["8.8.8.8"]),
                _Src("s2", hits=["8.8.8.8"]),
                _Src("s3", hits=["8.8.8.8", "9.9.9.9"]),
                _Src("s4", hits=["9.9.9.9"]),
                _Src("s5", hits=["9.9.9.9"]),
                _Src("s6", hits=["7.7.7.7"]),
                _Src("s7", hits=["7.7.7.7"])])
    monkeypatch.setattr(fb.bqs, "sample_random_ips",
                        lambda rng, n=300: [f"10.{i}.0.1" for i in range(n)])
    monkeypatch.setattr(fb.be, "sample_random_v6",
                        lambda rng, n: [f"2001:db8::{i}" for i in range(n)])
    monkeypatch.setattr(fb, "scan_candidate_ips",
                        lambda registry, family, per_source=200,
                        cap_scan=200000: ["8.8.8.8", "9.9.9.9", "7.7.7.7"])
    rc1, _, out1 = _run(tmp_path, reg, name="a.json")
    rc2, _, out2 = _run(tmp_path, reg, name="b.json")
    assert rc1 == 0 and rc2 == 0
    assert out1.read_bytes() == out2.read_bytes()
    doc = json.loads(out1.read_text())
    many = doc["families"]["ipv4"]["many"]
    assert len(many) == 2
    assert all(s["n_sparse"] >= 3 for s in many)
    assert {s["key"] for s in doc["families"]["ipv4"]["few"]} == {"7.7.7.7"}
    assert len(doc["families"]["ipv4"]["miss"]) == 5


# ── 4. short:凑不够要写明 ────────────────────────────────────────

def test_short_is_reported(tmp_path, monkeypatch):
    dense = sorted(fb.DENSE_NAMES)
    reg = _Reg([_Src(dense[0]), _Src(dense[1]),
                _Src("s1", hits=["5.5.5.5", "6.6.6.6"]),
                _Src("s2", hits=["5.5.5.5", "6.6.6.6"])])
    monkeypatch.setattr(fb.bqs, "sample_random_ips",
                        lambda rng, n=300: [f"10.{i}.0.1" for i in range(n)])
    monkeypatch.setattr(fb.be, "sample_random_v6", lambda rng, n: [])
    monkeypatch.setattr(fb, "scan_candidate_ips",
                        lambda registry, family, per_source=200,
                        cap_scan=200000: ["5.5.5.5", "6.6.6.6"])
    rc, _, out = _run(tmp_path, reg, n_hit=2, name="c.json")
    assert rc == 0
    doc = json.loads(out.read_text())
    short = doc["families"]["ipv4"]["short"]
    assert isinstance(short["many"], str) and short["many"]
    assert short["miss"] is None and short["few"] is None
    assert len(doc["families"]["ipv4"]["few"]) == 2
    assert doc["families"]["ipv4"]["many"] == []


# ── 5. 只读自证:中途写数据目录 → 退 1 ───────────────────────────

def test_writes_seen_guard(tmp_path, monkeypatch):
    data = tmp_path / "data"
    data.mkdir()
    (data / "seed.bin").write_text("x")
    reg = _Reg([_Src("s1")])
    monkeypatch.setattr(fb.bqs, "sample_random_ips",
                        lambda rng, n=300: ["1.2.3.4"] * n)
    monkeypatch.setattr(fb, "scan_candidate_ips",
                        lambda registry, family, per_source=200,
                        cap_scan=200000: [])
    orig = fb.classify

    def sneaky(registry, ip, errors=None):
        result = orig(registry, ip, errors)
        p = data / "midway.bin"
        p.write_text("w")
        return result

    monkeypatch.setattr(fb, "classify", sneaky)
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = fb.cmd_sample(data, "ipv4", n_miss=3, n_hit=1, n_candidates=5,
                           seed=1, out=tmp_path / "d.json", registry=reg)
    assert rc == 1
    assert "writes_seen=1" in buf.getvalue()
