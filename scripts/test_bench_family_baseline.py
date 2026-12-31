"""bench_family_baseline 的行为钉子测试(#2220,父票 #2195「提速 100 倍」)。

夹具:假注册表(带 .name / .query() 的假源)+ monkeypatch 换掉随机地址与
候选地址两个来源;不碰真数据目录。
"""
from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import os
import sys
from pathlib import Path

import pytest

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
        self.query_calls = 0

    def query(self, ip):
        self.query_calls += 1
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

def test_key_family_short_no_none_prefix(tmp_path, monkeypatch):
    # 键族候选空 + 坏源:reason 是 None 时别拼出字面量 "None(...)"
    # (OCR-2245-r5-3)
    reg = _Reg([_Src(sorted(fb.DENSE_NAMES)[0])])
    monkeypatch.setattr(fb.be, "gen_miss_keys",
                        lambda rng, n, fam: [f"k{i}.invalid" for i in range(n)])
    monkeypatch.setattr(fb.bqs, "sample_key_type",
                        lambda *a, **k: {"key_source_errors":
                                         [{"source": "badsrc"}],
                                         "domain_reason": "无带键源",
                                         "domain": {"keys": []}})
    rc, _, out = _run(tmp_path, reg, families="domain", n_hit=2,
                      name="k.json")
    assert rc == 0
    doc = json.loads(out.read_text())
    short = doc["families"]["domain"]["short"]
    assert short["few"] and "坏源: badsrc" in short["few"]
    # sample_key_type 带的 {fam}_reason 要进 short(评审 P2-1③)
    assert "无带键源(坏源: badsrc)" in short["few"]
    assert not any("None(" in (s or "") for s in short.values())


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


# ── 4b. 每格上限:候选 5 个全落 many、n-hit=2 → many 截到 2,且
#    classified.candidates 记实际分类数(不是候选池大小) ─────────────

def test_n_hit_caps_cells_and_classified_counts_real(tmp_path, monkeypatch):
    dense = sorted(fb.DENSE_NAMES)
    reg = _Reg([_Src(dense[0]), _Src(dense[1]),
                _Src("s1", hits=["8.8.8.8"]),
                _Src("s2", hits=["8.8.8.8"]),
                _Src("s3", hits=["8.8.8.8"])])
    monkeypatch.setattr(fb.bqs, "sample_random_ips", lambda rng, n=300: [])
    monkeypatch.setattr(fb.be, "sample_random_v6", lambda rng, n: [])
    monkeypatch.setattr(fb, "scan_candidate_ips",
                        lambda registry, family, per_source=200,
                        cap_scan=200000: ["8.8.8.8"] * 5)
    rc, _, out = _run(tmp_path, reg, families="ipv4", n_hit=2,
                      name="cap.json")
    assert rc == 0
    doc = json.loads(out.read_text())
    f = doc["families"]["ipv4"]
    assert len(f["many"]) == 2 and f["few"] == []
    # many 满后不再入列,但 few 还没凑够 → 剩下 3 个仍逐个分类去找 few,
    # 实际分类数 = 5(旧代码 many 会堆到 5,且无截断)
    assert f["classified"]["candidates"] == 5
    assert isinstance(f["short"]["few"], str) and "5" in f["short"]["few"]
    assert f["short"]["many"] is None


# ── 4c. 确定性:真随机函数,同种子逐字节相同、换种子 miss 首个不同 ──

def test_same_seed_byte_identical_and_seed_changes_sample(tmp_path,
                                                          monkeypatch):
    dense = sorted(fb.DENSE_NAMES)
    reg = _Reg([_Src(dense[0]), _Src(dense[1]), _Src("s1", hits=["9.9.9.9"])])
    monkeypatch.setattr(fb, "scan_candidate_ips",
                        lambda registry, family, per_source=200,
                        cap_scan=200000: [])
    rc1, _, out1 = _run(tmp_path, reg, families="ipv4", n_miss=20, seed=7,
                        name="s7.json")
    rc2, _, out2 = _run(tmp_path, reg, families="ipv4", n_miss=20, seed=7,
                        name="s7b.json")
    assert rc1 == 0 and rc2 == 0
    assert out1.read_bytes() == out2.read_bytes()
    rc3, _, out3 = _run(tmp_path, reg, families="ipv4", n_miss=20, seed=8,
                        name="s8.json")
    assert rc3 == 0
    m7 = json.loads(out1.read_text())["families"]["ipv4"]["miss"]
    m8 = json.loads(out3.read_text())["families"]["ipv4"]["miss"]
    assert m7[0]["key"] != m8[0]["key"]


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
    # 自证不过时样本文件不落盘
    assert not (tmp_path / "d.json").exists()


# ── 5b. 只读自证:中途删数据目录文件 → 也退 1 ─────────────────────

def test_writes_seen_counts_deletions(tmp_path, monkeypatch):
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
        (data / "seed.bin").unlink(missing_ok=True)
        return result

    monkeypatch.setattr(fb, "classify", sneaky)
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = fb.cmd_sample(data, "ipv4", n_miss=3, n_hit=1, n_candidates=5,
                           seed=1, out=tmp_path / "e.json", registry=reg)
    assert rc == 1
    assert "writes_seen=1" in buf.getvalue()
    assert not (tmp_path / "e.json").exists()


# ── T02 run:假时钟骨架(计时入口可替换)──────────────────────────


class _Tick:
    """假时钟:每次读都前进,lookup 可按样本再推进。"""

    def __init__(self, start=0):
        self.now = start

    def advance(self, ns):
        self.now += ns


def _mk_run_reg():
    """run 用的假注册表:lookup 按样本末字推进假时钟(毫秒数 = 末字)。"""
    clock = _Tick()

    class _RunReg:
        # 源表放实例属性(#555 正门审计:变量名 reg 是静态注册表根,
        # 不能对它 setattr 受监护名 enabled_sources;测试要换源表改 _srcs)
        _srcs: list = []

        def enabled_sources(self):
            return self._srcs

        def lookup(self, key):
            clock.advance(int(key[-1]) * 1_000_000)
            return []

    return _RunReg(), clock


_RUN_KEYS = {"miss": [{"key": f"10.0.0.{i}"} for i in range(5)],
             "few": [{"key": "10.0.0.3"}],
             "many": [{"key": "10.0.0.7"}]}


def _run_cmd(tmp_path, monkeypatch, reg, samples, *, tiers="hot,first-touch",
             arm="today", extra=(), out_name="r.json"):
    """走 CLI 入口跑 run;cmd_run 缺省经 fb._load_registry 装真注册表,
    这里打同一条缝直接回假注册表(不在测试里 setattr 注册表模块的
    受监护名,#555 正门审计)。数据目录里只放一个无关文件,不装真库。"""
    data = tmp_path / "data"
    data.mkdir(exist_ok=True)
    (data / "keep.bin").write_text("x")
    monkeypatch.setenv("IP_RADAR_DATA_DIR", str(data))
    monkeypatch.setattr(fb, "_load_registry", lambda _data: reg)
    sp = tmp_path / "samples.json"
    sp.write_text(json.dumps(samples))
    out = tmp_path / out_name
    argv = ["run", "--data", str(data), "--samples", str(sp),
            "--tiers", tiers, "--seed", "2220", "--out", str(out),
            "--arm", arm, *extra]
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = fb.main(argv)
    return rc, buf.getvalue(), out


def _samples_doc(reg):
    """样本文件骨架:epochs_md5 用现算的,免得撞保鲜检查。"""
    _, md5 = fb.be._epochs_fingerprint(reg)
    return {"schema": fb.SCHEMA, "seed": 2220, "epochs_md5": md5,
            "families": {"ipv4": dict(_RUN_KEYS),
                         "ipv6": {"miss": [], "few": [], "many": []}}}


# ── 6. 热态:只留后两轮 ──────────────────────────────────────────

def test_run_hot_keeps_last_two_rounds(tmp_path, monkeypatch):
    reg, clock = _mk_run_reg()
    samples = _samples_doc(reg)
    # _perf_ns 读同一只 lookup 推进的钟:墙钟差 = 每次 lookup 的推进量
    monkeypatch.setattr(fb, "_perf_ns", lambda: clock.now)
    monkeypatch.setattr(fb, "_cpu_ns", lambda: clock.now)
    # 样本 10.0.0.0..4 末字 0..4 → 每次 lookup 推进 i ms;5 样本两轮
    rc, out_s, out = _run_cmd(tmp_path, monkeypatch, reg, samples, tiers="hot",
                              out_name="hot.json")
    assert rc == 0, out_s
    doc = json.loads(out.read_text())
    hot = doc["results"]["ipv4"]["miss"]["hot"]
    # 键集与 _empty_stats 对齐(OCR-2240-r4-1):空格与非空格同形状
    assert set(hot) == set(fb._empty_stats())
    vals = sorted([0, 1, 2, 3, 4] * 2)
    assert hot["n"] == 10
    assert hot["p50_ms"] == vals[int(0.5 * len(vals))]
    assert hot["cpu_p50_ms"] == hot["p50_ms"]
    # 第 1 轮被吃掉:总时钟推进 = 3 轮 ×(miss 0+1+2+3+4 = 10ms
    # + few 3ms + many 7ms) = 60ms
    assert clock.now == 60 * 1_000_000
    # 每轮种子随轮次派生,三轮不同序(OCR-2240-r3-3:同 seed 同序等于没重排)
    seeds = []
    orig_random = fb.random.Random
    monkeypatch.setattr(fb.random, "Random",
                        lambda s: seeds.append(s) or orig_random(s))
    rc, out_s, _ = _run_cmd(tmp_path, monkeypatch, reg, samples,
                            tiers="hot", out_name="hot2.json")
    assert rc == 0
    # miss / few / many 各族 3 轮:种子 = base + 轮次
    assert seeds == [2220, 2221, 2222] * 3


# ── 7. 分母口径:--arm today 关 SEGTABLE,merged 不动 ─────────────

def test_run_today_arm_forces_segtable_off(tmp_path, monkeypatch):
    reg, _ = _mk_run_reg()
    samples = _samples_doc(reg)
    monkeypatch.setattr(fb, "_perf_ns", lambda: 0)
    monkeypatch.setattr(fb, "_cpu_ns", lambda: 0)
    monkeypatch.setenv("IP_RADAR_SEGTABLE", "1")
    rc, _, out = _run_cmd(tmp_path, monkeypatch, reg, samples, tiers="hot", arm="today",
                          out_name="today.json")
    assert rc == 0
    assert os.environ["IP_RADAR_SEGTABLE"] == "0"
    doc = json.loads(out.read_text())
    assert doc["env"]["IP_RADAR_SEGTABLE"] == "0"
    monkeypatch.setenv("IP_RADAR_SEGTABLE", "1")
    rc, _, out = _run_cmd(tmp_path, monkeypatch, reg, samples, tiers="hot", arm="merged",
                          out_name="merged.json")
    assert rc == 0
    assert os.environ["IP_RADAR_SEGTABLE"] == "1"
    assert json.loads(out.read_text())["env"]["IP_RADAR_SEGTABLE"] == "1"


# ── 8. 首触:每查前清一次页缓存,缺页差值入均值 ───────────────────

def test_first_touch_drops_before_every_query(tmp_path, monkeypatch):
    reg, _ = _mk_run_reg()
    samples = _samples_doc(reg)
    events = []
    monkeypatch.setattr(fb, "_perf_ns", lambda: 0)
    monkeypatch.setattr(fb, "_cpu_ns", lambda: 0)
    monkeypatch.setattr(fb.bqs, "_active_data_mdb_paths",
                        lambda registry: ["/fake/a/data.mdb", "/fake/b/data.mdb"])
    # 扁平派生件进清页缓存清单(OCR-2245-r4-1):flat_files 假返回一枚,
    # drop 时记录实际收到的清单
    import ipdb._warm as _warmmod
    monkeypatch.setattr(_warmmod, "flat_files",
                        lambda sources: ["/fake/flat/flat.bin"])
    dropped = []
    from ipdb._sources import _lmdb as _lmdb_mod
    monkeypatch.setattr(_lmdb_mod, "close_read_envs",
                        lambda: events.append("close") or 0)
    monkeypatch.setattr(_lmdb_mod, "open_env_read",
                        lambda p: events.append("open"))
    monkeypatch.setattr(fb.bqs, "_drop_page_cache",
                        lambda paths: events.append("drop")
                        or dropped.append(list(paths)) or 2)
    monkeypatch.setattr(fb.bqs, "_resident_stats",
                        lambda paths: {"resident_ratio": 0.1})
    io_counter = _Tick()

    def fake_io():
        io_counter.advance(2)
        return {"majflt": io_counter.now, "minflt": 0,
                "rchar": None, "read_bytes": None}

    monkeypatch.setattr(fb.bqs, "_io_snapshot", fake_io)
    # refresh 只刷槽不走 load()(OCR-2240-r5-2):重开 env 与槽刷新都在
    # refresh 里做,read_ptr / read_disjoint_flag / open_reader 假实现,
    # 槽刷新记 events
    loads = []
    class _LmdbSrc:
        name = "fake"
        filename = "fake"
        _lmdb_base = Path("/fake")
        _lmdb6_base = Path("/fake/a6")
        flat_array = ("v4",)
        # FlatReader 解映射在 drop 前(OCR-2245-r5-1):close 记进 events
        class _flat4:
            @staticmethod
            def close():
                events.append("flatclose")
        def load(self):
            loads.append(self.filename)
        def _set_reader4(self, env, disjoint):
            events.append("slot")

        def _set_reader6(self, env, disjoint):
            events.append("slot6")
    # 评审一轮 P2-4:无 _lmdb_base / _lmdb6_base、flat_array = () 的源
    # 不产生任何事件,也不该被 flat_sources 计入——旧 is not None 判法
    # 会把它算成第 2 个扁平源
    class _BareSrc:
        name = "bare"
        filename = "bare"
        flat_array = ()
    # refresh 只刷槽不走 load()(OCR-2240-r5-2):read_ptr /
    # read_disjoint_flag / open_reader 假实现,槽刷新记 events
    monkeypatch.setattr(_lmdb_mod, "read_ptr", lambda base: 1)
    monkeypatch.setattr(_lmdb_mod, "read_disjoint_flag",
                        lambda base, epoch: False)
    import ipdb._sources._flatarray as _farr_mod
    monkeypatch.setattr(_farr_mod, "open_reader",
                        lambda base, source_name=None: _LmdbSrc._flat4())
    reg._srcs = [_LmdbSrc(), _BareSrc()]
    # epochs 指纹也要跟 enabled_sources 一致,免得撞保鲜检查
    monkeypatch.setattr(fb.be, "_epochs_fingerprint",
                        lambda _reg: ({"fake": 1}, "fake-md5"))
    samples = _samples_doc(reg)
    rc, out_s, out = _run_cmd(tmp_path, monkeypatch, reg, samples,
                              tiers="first-touch", out_name="ft.json")
    assert rc == 0, out_s
    doc = json.loads(out.read_text())
    fam = doc["results"]["ipv4"]
    assert set(fam["miss"]["first-touch"]) == set(fb._empty_stats())
    # 每个样本查之前清一次:miss 5 + few 1 + many 1 = 7;且每次 drop 前先
    # 解 env 映射(OCR-2240-1,否则 DONTNEED 逐不掉已映射热页)
    drops = [i for i, e in enumerate(events) if e == "drop"]
    assert len(drops) == 7
    assert all(events[i - 1] == "flatclose" and events[i - 2] == "close"
                   for i in drops)
    # 每样本 close → flatclose → drop → refresh 重开 env + 刷槽(旧
    # r2-1 独立重开循环已删:与 refresh 打开的目录集合相同,纯平行旧路径;
    # v6 槽同刷,OCR-2240-r6-1)
    assert events == ["close", "flatclose", "drop", "open", "slot",
                      "open", "slot6"] * 7
    # 清页缓存清单 = data.mdb ×2 + 扁平派生件(OCR-2245-r4-1)
    assert sorted(dropped[0]) == ["/fake/a/data.mdb", "/fake/b/data.mdb",
                                  "/fake/flat/flat.bin"]
    assert events.count("slot") == 7  # 每样本一次槽刷新,不整走 load()
    assert events.count("slot6") == 7  # v6 槽同口径(OCR-2240-r6-1)
    assert loads == []  # refresh 不碰 load()(cleanup_stale 会 rmtree)
    # flat_sources 按真值判(flat_array 缺省空元组,不是 None;OCR-2240-r3-1)
    assert doc["flat_sources"] == 1
    ft_miss = fam["miss"]["first-touch"]
    assert ft_miss["majflt_mean"] == 2.0
    assert ft_miss["valid_ratio"] == 1.0


def test_first_touch_resident_stats_receives_paths(tmp_path, monkeypatch):
    """OCR-2256-1:清页缓存清单里的扁平件保持 Path(修前 cmd_run 把
    flat_files 结果转 str,_resident_stats 对 str 调 .stat() 报
    AttributeError)。_resident_stats 不替身,只替身 mincore 那层,
    顺手记下 stat 到的字节数断言等于夹具文件大小。"""
    reg, _ = _mk_run_reg()
    samples = _samples_doc(reg)
    monkeypatch.setattr(fb, "_perf_ns", lambda: 0)
    monkeypatch.setattr(fb, "_cpu_ns", lambda: 0)
    fixture = tmp_path / "flat.bin"
    fixture.write_bytes(b"x" * 123)
    import ipdb._warm as _warmmod
    monkeypatch.setattr(_warmmod, "flat_files", lambda sources: [fixture])
    monkeypatch.setattr(fb.bqs, "_active_data_mdb_paths", lambda registry: [])
    monkeypatch.setattr(fb, "_active_key_mdb_paths", lambda registry: [])
    from ipdb._sources import _lmdb as _lmdb_mod
    monkeypatch.setattr(_lmdb_mod, "close_read_envs", lambda: 0)
    monkeypatch.setattr(_lmdb_mod, "open_env_read", lambda p: None)
    monkeypatch.setattr(fb.bqs, "_drop_page_cache", lambda paths: 2)
    sizes = []

    def fake_mincore(p):
        sizes.append(p.stat().st_size)
        return [0]

    monkeypatch.setattr(fb.bqs, "_mincore_resident_map", fake_mincore)
    io_counter = _Tick()

    def fake_io():
        io_counter.advance(2)
        return {"majflt": io_counter.now, "minflt": 0,
                "rchar": None, "read_bytes": None}

    monkeypatch.setattr(fb.bqs, "_io_snapshot", fake_io)
    rc, out_s, out = _run_cmd(tmp_path, monkeypatch, reg, samples,
                              tiers="first-touch", out_name="ft.json")
    assert rc == 0, out_s
    # 每个被 mincore 的路径都 stat 到夹具文件大小(其余路径不在这层被调)
    assert sizes and set(sizes) == {123}
    doc = json.loads(out.read_text())
    ft = doc["results"]["ipv4"]["miss"]["first-touch"]
    assert ft["valid_ratio"] == 1.0


# ── 9. v6-only 源刷槽:v4 ptr 缺失不跳过 v6(OCR-2240-r7-1)────

def test_refresh_reaches_v6_even_when_v4_ptr_missing(tmp_path, monkeypatch):
    """OCR-2240-r7-1:refresh 的 v6 判定独立于 v4 分支——v4 ptr 缺失
    (epoch None)时置空 v4 槽但不跳过 v6;v6-only 源(v4 缺 ≠ v6 缺,
    load() 契约)不重开 v6 env 的话,ipv6 冷档重开开销落回计时窗。"""
    reg, _ = _mk_run_reg()
    events = []
    monkeypatch.setattr(fb, "_perf_ns", lambda: 0)
    monkeypatch.setattr(fb, "_cpu_ns", lambda: 0)
    monkeypatch.setattr(fb.bqs, "_active_data_mdb_paths", lambda registry: [])
    from ipdb._sources import _lmdb as _lmdb_mod
    monkeypatch.setattr(_lmdb_mod, "close_read_envs",
                        lambda: events.append("close") or 0)
    monkeypatch.setattr(_lmdb_mod, "open_env_read",
                        lambda p: events.append("open"))
    monkeypatch.setattr(fb.bqs, "_drop_page_cache", lambda paths: 2)
    monkeypatch.setattr(fb.bqs, "_resident_stats",
                        lambda paths: {"resident_ratio": 0.1})
    monkeypatch.setattr(fb.bqs, "_io_snapshot",
                        lambda: {"majflt": 0, "minflt": 0,
                                 "rchar": None, "read_bytes": None})

    class _V6OnlySrc:
        name = "fake"
        filename = "fake"
        _lmdb_base = Path("/fake/v4")
        _lmdb6_base = Path("/fake/v6")
        flat_array = ()

        def load(self):
            events.append("load")

        def _set_reader4(self, env, disjoint):
            events.append("slot4")

        def _set_reader6(self, env, disjoint):
            events.append("slot6")

    # v4 ptr 缺失(epoch None)、v6 ptr 在场(1)——分路径假 read_ptr
    monkeypatch.setattr(_lmdb_mod, "read_ptr",
                        lambda base: None if str(base).endswith("v4") else 1)
    monkeypatch.setattr(_lmdb_mod, "read_disjoint_flag",
                        lambda base, epoch: False)
    reg._srcs = [_V6OnlySrc()]
    monkeypatch.setattr(fb.be, "_epochs_fingerprint",
                        lambda _reg: ({"fake": 1}, "fake-md5"))
    samples = _samples_doc(reg)
    rc, out_s, _out = _run_cmd(tmp_path, monkeypatch, reg, samples,
                               tiers="first-touch", out_name="v6only.json")
    assert rc == 0, out_s
    # 每样本:close → v4 置空(slot4,无重开)→ v6 重开 + slot6;
    # 旧实现 v4 continue 跳过 v6 时,这里看不到 slot6
    assert events == ["close", "slot4", "open", "slot6"] * 7
    assert "load" not in events

def test_run_rejects_wrong_schema_and_unknown_family(tmp_path, monkeypatch):
    """OCR-2240-2 / OCR-2240-3:--samples 指到 run 自己的 result JSON
    (schema 不同但 epochs_md5 同名)和 --families 拼错族名,都不许静默
    过去——前者裸 KeyError、后者落盘空 results 退 0。"""
    reg, _ = _mk_run_reg()
    samples = _samples_doc(reg)
    monkeypatch.setattr(fb, "_perf_ns", lambda: 0)
    monkeypatch.setattr(fb, "_cpu_ns", lambda: 0)
    samples["schema"] = fb.RUN_SCHEMA
    with pytest.raises(SystemExit) as ei:
        _run_cmd(tmp_path, monkeypatch, reg, samples,
                 tiers="hot", out_name="badschema.json")
    assert "schema" in str(ei.value)
    samples["schema"] = fb.SCHEMA
    with pytest.raises(SystemExit) as ei:
        _run_cmd(tmp_path, monkeypatch, reg, samples,
                 tiers="hot", extra=("--families", "ip4"),
                 out_name="badfam.json")
    assert "unknown family" in str(ei.value)
    # OCR-2245-4:--tiers 为空同一类「空产出退 0」;统一拦在 cmd_run
    # 开头的 stderr + 退 2(OCR-2240-r6-2),专测 test_run_rejects_empty_tiers

def test_stale_samples_are_refused(tmp_path, monkeypatch):
    """样本保鲜:纪元对不上退 2;带 --allow-epoch-drift 照跑。"""
    reg, _ = _mk_run_reg()
    samples = _samples_doc(reg)
    samples["epochs_md5"] = "0" * 32
    monkeypatch.setattr(fb, "_perf_ns", lambda: 0)
    monkeypatch.setattr(fb, "_cpu_ns", lambda: 0)
    rc, _, out = _run_cmd(tmp_path, monkeypatch, reg, samples, tiers="hot",
                          out_name="stale.json")
    assert rc == 2
    assert not out.exists()
    rc, _, out = _run_cmd(tmp_path, monkeypatch, reg, samples, tiers="hot",
                          extra=("--allow-epoch-drift",),
                          out_name="stale2.json")
    assert rc == 0
    assert json.loads(out.read_text())["epoch_drift"] is True


# ── 10. 键三族:未命中键生成 import 自 bench_equiv.gen_miss_keys
#    (#2230 同口径,评审 P1-1;规范性由 test_bench_equiv.py 钉,经 dump 路径)──


# ── 11. 键三族分类:只数带键源,不带键的源根本不被调 ─────────────

def test_classify_key_counts_has_keys_sources_only():
    class _KSrc:
        def __init__(self, name, hits=()):
            self.name = name
            self.has_keys = True
            self._hits = frozenset(hits)
            self.calls = 0

        def query_key(self, key):
            self.calls += 1
            return [{"x": 1}] if key in self._hits else []

    a = _KSrc("ka", hits=["k1", "k2", "k3"])
    b = _KSrc("kb", hits=["k1"])
    c = _KSrc("kc")
    plain = _Src("plain", hits=["k1"])   # has_keys 缺省 False
    reg = _Reg([c, a, b, plain])
    r1 = fb.classify_key(reg, "k1")
    assert r1["n_all"] == 2 and r1["n_sparse"] == 2 and r1["n_dense"] == 0
    assert r1["key"] == "k1"
    r2 = fb.classify_key(reg, "k2")
    assert r2["n_all"] == 1
    r3 = fb.classify_key(reg, "k3")
    assert r3["n_all"] == 1
    r4 = fb.classify_key(reg, "kx")
    assert r4["n_all"] == 0
    assert a.calls == 4 and b.calls == 4 and c.calls == 4
    assert plain.query_calls == 0  # 不带键的源不被调


def test_classify_key_records_query_errors():
    """OCR-2245-2:query_key 抛错要记进 query_errors,与「未命中」分得
    开(IP 族 classify 同律)。"""
    class _KSrc:
        def __init__(self, name, broken=False):
            self.name = name
            self.has_keys = True
            self._broken = broken

        def query_key(self, key):
            if self._broken:
                raise RuntimeError("boom")
            return []

    ok, bad, plain = _KSrc("ok"), _KSrc("bad", broken=True), _Src("plain")
    errs: list[str] = []
    r = fb.classify_key(_Reg([bad, ok, plain]), "kx", query_errors=errs)
    assert r["n_all"] == 0 and errs == ["bad"]
    r2 = fb.classify_key(_Reg([bad, ok, plain]), "kx")
    assert r2["n_all"] == 0  # 不传也照跑,只是不留名


def test_env_section_filters_secrets(monkeypatch):
    """OCR-2245-1:IP_RADAR_ 前缀里的密钥类变量不许进结果文件。"""
    monkeypatch.setenv("IP_RADAR_DATA_DIR", "/d")
    monkeypatch.setenv("IP_RADAR_SEGTABLE", "0")
    monkeypatch.setenv("IP_RADAR_API_JWT_SECRET", "s3cret")
    monkeypatch.setenv("IP_RADAR_ADMIN_PASSWORD", "pw")
    # KEY 词根太宽会把 KEY_REVERSE_INDEX 这类非密钥开关剔掉(OCR-2245-r5-2)
    monkeypatch.setenv("IP_RADAR_KEY_REVERSE_INDEX", "1")
    env = fb._env_section()
    assert env["IP_RADAR_DATA_DIR"] == "/d" and env["IP_RADAR_SEGTABLE"] == "0"
    assert env["IP_RADAR_KEY_REVERSE_INDEX"] == "1"
    assert not any("SECRET" in k or "PASSWORD" in k for k in env)


# ── 12. 缓存层档:清 → 保温 → 清,每样本只查一次 ─────────────────

def test_cache_tier_warms_then_drops_and_queries_once(tmp_path, monkeypatch):
    import ipdb._warm as warmmod
    reg, _ = _mk_run_reg()
    samples = _samples_doc(reg)
    # run 把样本 short 抄进结果 sample_meta(评审 P2-1②;PR-A 旧结果没有
    # 这个键,report 容忍)
    samples["families"]["ipv4"]["short"] = {"few": "凑不够", "many": None}
    monkeypatch.setattr(fb, "_perf_ns", lambda: 0)
    monkeypatch.setattr(fb, "_cpu_ns", lambda: 0)
    # data.mdb 文件名才是 env 重开的判据(OCR-2240-r5-1)
    monkeypatch.setattr(fb.bqs, "_active_data_mdb_paths",
                        lambda registry: ["/fake/a/data.mdb"])
    events = []
    from ipdb._sources import _lmdb as _lmdb_mod
    monkeypatch.setattr(_lmdb_mod, "open_env_read",
                        lambda p: events.append("open"))
    monkeypatch.setattr(fb.bqs, "_drop_page_cache",
                        lambda paths: events.append(("drop", list(paths))))
    monkeypatch.setattr(warmmod, "warm_files",
                        lambda paths: events.append(("warm", list(paths))))
    monkeypatch.setattr(fb.bqs, "_resident_stats",
                        lambda paths: {"resident_ratio": 0.1})
    monkeypatch.setattr(fb.bqs, "_io_snapshot",
                        lambda: {"majflt": 0, "minflt": 0, "rchar": None,
                                 "read_bytes": None})
    lookups = []
    orig_lookup = reg.lookup
    monkeypatch.setattr(reg, "lookup", lambda k: lookups.append(k)
                        or orig_lookup(k))
    rc, out_s, out = _run_cmd(tmp_path, monkeypatch, reg, samples,
                              tiers="cache", out_name="cache.json")
    assert rc == 0, out_s
    doc = json.loads(out.read_text())
    # 保温三步(清 → 预读 → 清)在每个格开头各跑一次:3 格 = 3 组;
    # 之后每样本 drop + open(重开现役 env,OCR-2240-r2-1)+ 查
    assert [e[0] for e in events[:3]] == ["drop", "warm", "drop"]
    warm_starts = [i for i, e in enumerate(events)
                   if e[0] == "warm"]
    assert warm_starts == [1, 9, 13]  # miss 5 + few 1 → 后两组起点;每样本只有 drop(refresh 的 read_ptr 真实现对 /fake 回 None,不重开)
    assert all(events[i - 1][0] == "drop" and events[i + 1][0] == "drop"
               for i in warm_starts)  # 每组保温都是清 → 预读 → 清
    # 之后每样本一次清 + 一次查:miss 5 + few 1 + many 1 = 7
    assert len(events) == 3 * 3 + 7 * 1
    assert len(lookups) == 7
    assert doc["results"]["ipv4"]["sample_meta"] == {
        "short": {"few": "凑不够", "many": None}}
    assert doc["results"]["ipv4"]["miss"]["cache"]["n"] == 5


# ── 12b. 键库槽窗外复活:refresh 对键库纪元目录调 _strkeys._key_env
#    (评审 P2-2:close_read_envs 只关 _OPEN_ENVS,_KEY_ENVS 留已关旧
#    env,不窗外复活的话键族冷档每样本窗内付复活路径)────────────────

def test_refresh_reopens_key_env_slots_outside_window(tmp_path, monkeypatch):
    import ipdb._strkeys as _sk
    reg, _ = _mk_run_reg()
    samples = _samples_doc(reg)
    monkeypatch.setattr(fb, "_perf_ns", lambda: 0)
    monkeypatch.setattr(fb, "_cpu_ns", lambda: 0)
    monkeypatch.setattr(fb.bqs, "_active_data_mdb_paths", lambda registry: [])
    monkeypatch.setattr(fb, "_active_key_mdb_paths",
                        lambda registry: ["/fake/ka/base.7/data.mdb",
                                          "/fake/kb/base.9/data.mdb",
                                          "/fake/ka/base.7/data.mdb"])
    from ipdb._sources import _lmdb as _lmdb_mod
    monkeypatch.setattr(_lmdb_mod, "close_read_envs", lambda: 0)
    monkeypatch.setattr(_lmdb_mod, "open_env_read", lambda p: None)
    monkeypatch.setattr(fb.bqs, "_drop_page_cache", lambda paths: 2)
    monkeypatch.setattr(fb.bqs, "_resident_stats",
                        lambda paths: {"resident_ratio": 0.1})
    monkeypatch.setattr(fb.bqs, "_io_snapshot",
                        lambda: {"majflt": 0, "minflt": 0,
                                 "rchar": None, "read_bytes": None})
    seq = []
    monkeypatch.setattr(_sk, "_key_env",
                        lambda d: seq.append(("keyenv", str(d))))
    monkeypatch.setattr(reg, "lookup",
                        lambda k: seq.append(("lookup", k)) or None)
    rc, out_s, out = _run_cmd(tmp_path, monkeypatch, reg, samples,
                              tiers="first-touch", out_name="keyenv.json")
    assert rc == 0, out_s
    doc = json.loads(out.read_text())
    n_queries = sum(doc["results"]["ipv4"][c]["first-touch"]["n"]
                    for c in fb.CELL_ORDER)
    assert n_queries == 7
    keyenvs = [e for e in seq if e[0] == "keyenv"]
    # 每样本窗外复活一次:去重后共两个纪元目录 → 2 × 7
    assert len(keyenvs) == 2 * n_queries
    assert {d for _, d in keyenvs} == {"/fake/ka/base.7", "/fake/kb/base.9"}
    # 复活先于当样本的 lookup(refresh 在 io0 / t0 之前)
    for i, e in enumerate(seq):
        if e[0] == "lookup":
            assert any(k[0] == "keyenv" for k in seq[max(0, i - 2):i])


# ── 13. report:行数、拆两份、分母两位小数、ipv6 无基线 ───────────

def _tier_stats():
    return {"n": 2, "p50_ms": 0.5, "p90_ms": 0.9, "p99_ms": 1.0,
            "max_ms": 1.0, "mean_ms": 0.6, "cpu_p50_ms": 0.4}


def _result_doc(fams, tiers=None):
    tiers = list(tiers or fb.TIER_ORDER)
    return {"schema": fb.RUN_SCHEMA, "results": {
        fam: {cell: {tier: dict(_tier_stats()) for tier in tiers}
              for cell in fb.CELL_ORDER} for fam in fams}}


def test_report_rows_denominators_and_split_files(tmp_path):
    a = tmp_path / "a.json"
    # ipv6 只跑了 hot:cache / first-touch 两档照列,值写 —
    a.write_text(json.dumps(_result_doc(["ipv4", "ipv6"], tiers=["hot"])))
    b = tmp_path / "b.json"
    b.write_text(json.dumps(_result_doc(["domain", "url", "hash"])))
    md = tmp_path / "r.md"
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = fb.cmd_report([str(a), str(b)], md=str(md))
    assert rc == 0
    assert "report rows=45 md=" in buf.getvalue()  # 5 族 × 3 格 × 3 档
    text = md.read_text()
    rows = [l for l in text.splitlines()
            if l.startswith("| ") and "---" not in l
            and not l.startswith("| 族 |")]
    assert len(rows) == 45
    # 没跑的档也列,值写 —
    assert any("| ipv6 | miss | first-touch | — | — | — | — |" in r
               for r in rows)
    # 分母:ipv4 = 248 → 2.48 / 8.27(手算);hash 257 带「暂定」
    assert any("| ipv4 |" in r and "| 248|2.48|8.27 |" in r for r in rows)
    assert any("| hash |" in r and "257(暂定)" in r for r in rows)
    assert any("| ipv6 |" in r and "无基线|—|—" in r for r in rows)
    # 每行 10 列(11 个竖杠):无基线行也补齐三格,不然 pandas / awk 读表错位
    assert all(r.count("|") == 11 for r in rows)
    # 拆两份、同族后覆盖先:再来一份新的 ipv4(p50=9.5),行数不变且用新值
    c = tmp_path / "c.json"
    doc_c = _result_doc(["ipv4"])
    for cell in fb.CELL_ORDER:
        for tier in fb.TIER_ORDER:
            doc_c["results"]["ipv4"][cell][tier]["p50_ms"] = 9.5
    c.write_text(json.dumps(doc_c))
    md2 = tmp_path / "r2.md"
    buf2 = io.StringIO()
    with contextlib.redirect_stdout(buf2):
        rc = fb.cmd_report([str(a), str(b), str(c)], md=str(md2))
    assert rc == 0
    assert "report rows=45" in buf2.getvalue()
    assert "note ipv4" in buf2.getvalue()  # 同族后覆盖先的 note 行
    text2 = md2.read_text()
    assert any("| ipv4 |" in r and "| 9.50 |" in r for r in
               text2.splitlines())
    assert not any("| ipv4 |" in r and "| 0.50 |" in r for r in
                   text2.splitlines())


def test_report_rejects_non_run_schema(tmp_path):
    # --result 喂非 run 结果文件会静默出空表退 0,校验挡住(OCR-2245-r4-2)
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps({"schema": fb.SCHEMA, "families": {}}))
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf), pytest.raises(SystemExit) as ei:
        fb.cmd_report([str(bad)], md=str(tmp_path / "r.md"))
    # SystemExit(str) 的消息在 code 里(stderr),code 带文件名
    assert ei.value.code != 0
    assert "bad.json" in str(ei.value.code)
    assert "只收 run 子命令的结果文件" in str(ei.value.code)


def test_report_meta_follows_last_file(tmp_path):
    # 后面的文件没带 sample_meta 就清空 short,不借前一份的说明
    # (OCR-2245-r2-3:混用 PR-A 旧结果时不把旧 n 贴错 short)
    a = tmp_path / "a.json"
    doc_a = _result_doc(["domain"])
    doc_a["results"]["domain"]["sample_meta"] = {"short": {"few": "候选不够"}}
    a.write_text(json.dumps(doc_a))
    b = tmp_path / "b.json"
    b.write_text(json.dumps(_result_doc(["domain"])))
    md = tmp_path / "r.md"
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = fb.cmd_report([str(a), str(b)], md=str(md))
    assert rc == 0
    rows = [l for l in md.read_text().splitlines()
            if l.startswith("| ") and "---" not in l
            and not l.startswith("| 族 |")]
    assert not any("候选不够" in r for r in rows)


def test_report_short_lands_after_n(tmp_path):
    # short 落到 n 后括号(评审 P2-1①):单份结果带 sample_meta,
    # 报表该行出现 n(short);只标带 short 的格,别的格 n 原样
    a = tmp_path / "a.json"
    doc = _result_doc(["domain"])
    doc["results"]["domain"]["sample_meta"] = {"short": {"few": "候选不够"}}
    a.write_text(json.dumps(doc))
    md = tmp_path / "r.md"
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = fb.cmd_report([str(a)], md=str(md))
    assert rc == 0
    rows = [l for l in md.read_text().splitlines()
            if l.startswith("| ") and "---" not in l
            and not l.startswith("| 族 |")]
    assert any("| domain | few | hot | 2(候选不够) |" in r for r in rows)
    assert any("| domain | miss | hot | 2 |" in r for r in rows)


# ── 16. --tiers 空串不静默退 0(OCR-2240-r6-2)──────────────────────

def test_run_rejects_empty_tiers(tmp_path, monkeypatch):
    reg, _ = _mk_run_reg()
    rc, out_s, out = _run_cmd(tmp_path, monkeypatch, reg,
                              _samples_doc(reg), tiers=",",
                              out_name="empty.json")
    assert rc == 2, out_s
    assert not out.exists()


def test_run_rejects_nonpositive_limit(tmp_path, monkeypatch):
    """--limit 下界:0 或负数没有意义(空切片 / 怪切片语义),
    argparse 拒(T07 _bounded_int 先例)。"""
    reg, _ = _mk_run_reg()
    for bad in ("0", "-3"):
        with pytest.raises(SystemExit) as ei:
            _run_cmd(tmp_path, monkeypatch, reg, _samples_doc(reg),
                     tiers="hot", extra=("--limit", bad),
                     out_name="badlimit.json")
        assert ei.value.code == 2
