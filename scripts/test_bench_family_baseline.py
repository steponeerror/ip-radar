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
