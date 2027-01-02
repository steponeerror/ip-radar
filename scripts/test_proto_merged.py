"""proto_merged 的行为钉子(#2221):复制、边界扰动、段轴点数、CLI 只读、切桶落盘。

跑法:cwd=backend(或工作树根跑 pytest scripts)。
"""
import importlib.util
import ipaddress
import json
import math
import random
import sys
from pathlib import Path

import numpy as np
import pytest

_SCRIPTS = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location(
    "proto_merged", _SCRIPTS / "proto_merged.py")
proto_merged = importlib.util.module_from_spec(_spec)
sys.modules.setdefault("proto_merged", proto_merged)
_spec.loader.exec_module(proto_merged)


def _src(name, pairs):
    st = np.array([p[0] for p in pairs], dtype=np.uint32)
    en = np.array([p[1] for p in pairs], dtype=np.uint32)
    return proto_merged.SourceRecords(
        name=name, st=st, en=en, category=None,
        is_threat=False, is_private=False, epoch_label="1")


# ── 1. copy 模式:数量精确、数组共享 ──────────────────────────────

def test_replicate_copy_hits_exact_count_and_shares_arrays():
    base = [_src("a", [(0, 9), (20, 29)]), _src("b", [(100, 109)]),
            _src("c", [(200, 209)])]
    out = list(proto_merged.replicate(base, 7, "copy", seed=2221))
    assert len(out) == 7
    # 前一个基源 3 份、后两个各 2 份(k=2, r=1)
    names = [s.name for s in out]
    assert len(set(names)) == 7
    per_base = {}
    for s in out:
        key = s.name.split("__")[0]
        per_base.setdefault(key, []).append(s)
    assert [len(v) for v in per_base.values()] == [3, 2, 2]
    # 副本的 st/en 与基源是同一个对象(不拷贝)
    for s in out:
        b = per_base[s.name.split("__")[0]][0]
        assert s.st is b.st and s.en is b.en


# ── 2. jitter 模式:可复现、只放宽、有序 ─────────────────────────

def test_replicate_jitter_reproducible_and_only_widens():
    # 50 条互不相交的记录,间隔 1000 >> jitter_hosts=3
    pairs = [(i * 1000, i * 1000 + 100) for i in range(50)]
    base = [_src("a", pairs)]
    r1 = list(proto_merged.replicate(base, 3, "jitter", seed=7, jitter_hosts=3))
    r2 = list(proto_merged.replicate(base, 3, "jitter", seed=7, jitter_hosts=3))
    assert len(r1) == 3
    for s1, s2 in zip(r1, r2):
        assert np.array_equal(s1.st, s2.st) and np.array_equal(s1.en, s2.en)
    other_seed_differs = False
    for s in r1:
        b = base[0]
        assert np.all(s.st <= b.st) and np.all(s.en >= b.en)
        assert np.all(s.st <= s.en)
        assert np.all(s.st[1:] >= s.st[:-1])  # 升序
    r3 = list(proto_merged.replicate(base, 3, "jitter", seed=8, jitter_hosts=3))
    for s1, s3 in zip(r1, r3):
        if not (np.array_equal(s1.st, s3.st) and np.array_equal(s1.en, s3.en)):
            other_seed_differs = True
    assert other_seed_differs


# ── 3. 段轴点数:小例子 ──────────────────────────────────────────

def test_count_axis_points_small_examples():
    # 起点 {10, 15} ∪ 终点+1 {21, 31} = 4
    s = _src("a", [(10, 20), (15, 30)])
    assert proto_merged.count_axis_points([s], width_bits=16) == 4
    # 终点 = 2^16-1 不产生回绕边界 → 只有起点 1 个点
    s2 = _src("b", [(0, 65535)])
    assert proto_merged.count_axis_points([s2], width_bits=16) == 1
    # 两份相同的 (10,20) 只算一次 → {10, 21} = 2
    a = _src("a", [(10, 20)])
    b = _src("b", [(10, 20)])
    assert proto_merged.count_axis_points([a, b], width_bits=16) == 2
    # 字节步长钉子(#2241 一轮评审 P2-1):位图下标按字节寻址(idx >> 3),
    # 三个相邻字节各置一个位 → 起点 {0,8,16} ∪ 终点+1 {8,16,24} 去重 = 4;
    # 步长若错成按 16 位字寻址(>> 4),此例只聚出 2 个置位字节
    s3 = _src("c", [(0, 7), (8, 15), (16, 23)])
    assert proto_merged.count_axis_points([s3], width_bits=32) == 4


# ── 4. CLI synth:注入小基源,打印计数且不写文件 ─────────────────

def test_cli_synth_on_small_fixture_prints_count_and_writes_nothing(
        tmp_path, monkeypatch, capsys):
    import os

    small_base = [_src("a", [(0, 9), (20, 29)]), _src("b", [(100, 109)])]
    monkeypatch.setattr(
        proto_merged, "load_base_sources",
        lambda data_dir, family="v4": small_base)
    rc = proto_merged.main([
        "synth", "--data", str(tmp_path), "--family", "v4",
        "--n-sources", "7", "--mode", "copy", "--seed", "2221"])
    assert rc == 0
    out = capsys.readouterr().out
    assert "mode=copy" in out and "sources=7" in out
    base_line = [l for l in out.splitlines() if "axis_points_base=" in l][-1]
    bv = int(base_line.split("axis_points_base=")[1].split()[0])
    cv = int(base_line.split("axis_points_check=")[1].split()[0])
    assert bv == cv
    assert os.listdir(tmp_path) == []


def test_cli_synth_jitter_mode_prints_jitter_hosts_and_writes_nothing(
        tmp_path, monkeypatch, capsys):
    import os

    small_base = [_src("a", [(0, 9), (20, 29)]), _src("b", [(100, 109)])]
    monkeypatch.setattr(
        proto_merged, "load_base_sources",
        lambda data_dir, family="v4": small_base)
    rc = proto_merged.main([
        "synth", "--data", str(tmp_path), "--family", "v4",
        "--n-sources", "7", "--mode", "jitter", "--jitter-hosts", "3",
        "--seed", "2221"])
    assert rc == 0
    out = capsys.readouterr().out
    # 首行报出 jitter_hosts,末行报出计数且不小于基线(只放宽不收窄)
    assert "jitter_hosts=3" in out.splitlines()[0]
    tail = [l for l in out.splitlines() if "axis_points_synth=" in l][-1]
    bv = int(tail.split("axis_points_base=")[1].split()[0])
    sv = int(tail.split("axis_points_synth=")[1].split()[0])
    assert sv >= bv
    assert os.listdir(tmp_path) == []


# ── 5. 退码与参数下界(#2241 一轮评审 P3-1 / P3-3)────────────────

def test_cli_synth_lmdb_error_returns_2(tmp_path, monkeypatch, capsys):
    import lmdb

    def boom(data_dir, family="v4"):
        raise lmdb.Error("mock: bad data dir")
    monkeypatch.setattr(proto_merged, "load_base_sources", boom)
    rc = proto_merged.main(["synth", "--data", str(tmp_path)])
    assert rc == 2
    assert "cannot read data dir" in capsys.readouterr().err


def test_cli_synth_negative_seed_rejected_with_exit_2(tmp_path):
    with pytest.raises(SystemExit) as ei:
        proto_merged.main(["synth", "--data", str(tmp_path), "--seed", "-1"])
    assert ei.value.code == 2


def test_load_base_sources_rejects_unknown_family_with_value_error():
    # family 不在 ("v4", "v6") 走 ValueError(cmd_synth 捕获后退 2),
    # 不再 raise SystemExit(退 1);T13a 起 v6 是合法 family,换 v7 钉
    with pytest.raises(ValueError):
        proto_merged.load_base_sources("/nonexistent", family="v7")


def test_cli_synth_passes_jitter_hosts_to_replicate(tmp_path, monkeypatch, capsys):
    # 漏传 args.jitter_hosts 时 replicate 的缺省 256 顶上,首行照打 jitter_hosts=3、
    # 不等式照成立——只钉输出钉不住参数接线,读数会被打错标签(#2241 二轮评审 P2-2)
    small_base = [_src("a", [(0, 9), (20, 29)]), _src("b", [(100, 109)])]
    monkeypatch.setattr(
        proto_merged, "load_base_sources",
        lambda data_dir, family="v4": small_base)
    seen = {}
    real = proto_merged.replicate

    def record(base, n_sources, mode, seed, jitter_hosts=None, coverage=None):
        seen.update(n_sources=n_sources, mode=mode, seed=seed,
                    jitter_hosts=jitter_hosts, coverage=coverage)
        return real(base, n_sources, mode, seed, jitter_hosts, coverage)

    monkeypatch.setattr(proto_merged, "replicate", record)
    rc = proto_merged.main([
        "synth", "--data", str(tmp_path), "--family", "v4",
        "--n-sources", "7", "--mode", "jitter", "--jitter-hosts", "3",
        "--seed", "2221"])
    assert rc == 0
    assert seen == {"n_sources": 7, "mode": "jitter", "seed": 2221,
                    "jitter_hosts": 3, "coverage": 1.0}


# ── 5b. coverage 子集口径(#2276,R10-②)───────────────────────────

def test_replicate_coverage_subsets_reproducibly_and_keeps_pairs():
    # 200 条互不相交的记录;coverage 只删记录,留下的 (st, en) 对必须原样来自基源
    pairs = [(i * 1000, i * 1000 + 100) for i in range(200)]
    base = [_src("a", pairs)]
    pair_set = set(pairs)
    r1 = list(proto_merged.replicate(base, 3, "copy", seed=7, coverage=0.5))
    r2 = list(proto_merged.replicate(base, 3, "copy", seed=7, coverage=0.5))
    for s1, s2 in zip(r1, r2):
        assert np.array_equal(s1.st, s2.st) and np.array_equal(s1.en, s2.en)
    for s in r1:
        got = set(zip(s.st.tolist(), s.en.tolist()))
        assert got <= pair_set and 0 < len(got) < 200
    # 不同种子选到不同子集(确定性 ≠ 恒同)
    r3 = list(proto_merged.replicate(base, 3, "copy", seed=8, coverage=0.5))
    assert any(not np.array_equal(a.st, b.st) for a, b in zip(r1, r3))
    # coverage=1.0 走旧口径:copy 副本与基源共享同一个数组对象
    r4 = list(proto_merged.replicate(base, 3, "copy", seed=7))
    assert all(s.st is base[0].st and s.en is base[0].en for s in r4)
    # 选记录流钉死:独立 rng [seed, i, j, 0x63A0],random(n) < coverage 保留
    # (变异自证:换种子分量或反转比较都会让这条红)
    exp_rng = np.random.default_rng([7, 0, 0, 0x63A0])
    exp_keep = exp_rng.random(200) < 0.5
    got = list(zip(r1[0].st.tolist(), r1[0].en.tolist()))
    assert got == [pairs[k] for k in np.flatnonzero(exp_keep).tolist()]


def test_replicate_coverage_applies_before_jitter_and_is_reproducible():
    pairs = [(i * 1000, i * 1000 + 100) for i in range(200)]
    base = [_src("a", pairs)]
    kept = list(proto_merged.replicate(base, 1, "copy", seed=7, coverage=0.5))[0]
    j = list(proto_merged.replicate(base, 1, "jitter", seed=7,
                                    jitter_hosts=3, coverage=0.5))[0]
    # jitter 版的记录条数 = coverage 选出的条数,且逐条只放宽
    assert len(j.st) == len(kept.st)
    assert np.all(j.st <= kept.st) and np.all(j.en >= kept.en)
    assert np.all(j.st[1:] >= j.st[:-1])
    # 判别力钉死(评审 P3-3):从 kept 用同一 rng [seed, i, j] 重算期望的
    # jitter 结果(选在 jitter 之前才会逐字节对上;先 jitter 后选会重排),
    # 与 replicate 的实现逐字同式。
    n = len(kept.st)
    exp_rng = np.random.default_rng([7, 0, 0])
    u = exp_rng.integers(0, 4, size=n).astype(np.int64)
    v = exp_rng.integers(0, 4, size=n).astype(np.int64)
    exp_st = np.maximum(kept.st.astype(np.int64) - u, 0).astype(np.uint32)
    exp_en = np.minimum(kept.en.astype(np.int64) + v, 2**32 - 1).astype(np.uint32)
    order = np.argsort(exp_st, kind="stable")
    assert np.array_equal(j.st, exp_st[order])
    assert np.array_equal(j.en, exp_en[order])


def test_cli_synth_passes_coverage_to_replicate(tmp_path, monkeypatch, capsys):
    small_base = [_src("a", [(i * 10, i * 10 + 5) for i in range(50)])]
    monkeypatch.setattr(
        proto_merged, "load_base_sources",
        lambda data_dir, family="v4": small_base)
    seen = {}
    real = proto_merged.replicate

    def record(base, n_sources, mode, seed, jitter_hosts=None, coverage=None):
        seen["coverage"] = coverage
        return real(base, n_sources, mode, seed, jitter_hosts, coverage)

    monkeypatch.setattr(proto_merged, "replicate", record)
    rc = proto_merged.main([
        "synth", "--data", str(tmp_path), "--n-sources", "3",
        "--mode", "copy", "--coverage", "0.5"])
    assert rc == 0
    assert seen["coverage"] == 0.5
    assert "coverage=0.5" in capsys.readouterr().out.splitlines()[0]


def test_cli_coverage_out_of_range_rejected_with_exit_2(tmp_path, capsys):
    # argparse type 报错走 p.error → SystemExit(2),synth 与 bucket 两口都拦
    with pytest.raises(SystemExit) as ei:
        proto_merged.main(["synth", "--data", str(tmp_path), "--coverage", "1.5"])
    assert ei.value.code == 2
    assert "must be in (0, 1]" in capsys.readouterr().err
    with pytest.raises(SystemExit) as ei2:
        proto_merged.main(["bucket", "--data", str(tmp_path),
                           "--out", str(tmp_path / "o"), "--coverage", "0"])
    assert ei2.value.code == 2
    assert "must be in (0, 1]" in capsys.readouterr().err


def test_cli_bucket_passes_coverage_to_replicate(tmp_path, monkeypatch, capsys):
    # bucket 的 --coverage 接线(评审 P3-3):replicate 收到值 + 首行报 coverage=
    small_base = [_src("a", [(i * 10, i * 10 + 5) for i in range(50)])]
    monkeypatch.setattr(
        proto_merged, "load_base_sources",
        lambda data_dir, family="v4": small_base)
    seen = {}
    real = proto_merged.replicate

    def record(base, n_sources, mode, seed, jitter_hosts=None, coverage=None):
        seen["coverage"] = coverage
        return real(base, n_sources, mode, seed, jitter_hosts, coverage)

    monkeypatch.setattr(proto_merged, "replicate", record)
    rc = proto_merged.main([
        "bucket", "--data", str(tmp_path), "--out", str(tmp_path / "o"),
        "--n-sources", "3", "--mode", "jitter", "--coverage", "0.5"])
    assert rc == 0
    assert seen["coverage"] == 0.5
    assert "coverage=0.5" in capsys.readouterr().out.splitlines()[0]


def test_cli_bucket_n_sources_0_with_coverage_rejected_exit_2(
        tmp_path, monkeypatch, capsys):
    # --n-sources 0 走基源直通不进 replicate(评审 P3-2):配 --coverage < 1
    # 不许静默忽略,退 2 点名
    small_base = [_src("a", [(i * 10, i * 10 + 5) for i in range(50)])]
    monkeypatch.setattr(
        proto_merged, "load_base_sources",
        lambda data_dir, family="v4": small_base)
    rc = proto_merged.main([
        "bucket", "--data", str(tmp_path), "--out", str(tmp_path / "o"),
        "--n-sources", "0", "--coverage", "0.5"])
    assert rc == 2
    assert "--coverage only applies with --n-sources >= 1" in capsys.readouterr().err


# ── 6. bucket:切桶落盘(T08 第 1 遍)──────────────────────────────

def test_write_buckets_splits_crossing_record_and_clips_to_bucket(tmp_path):
    a = _src("a", [(0, 2**24 + 5)])
    stats = proto_merged.write_buckets([a], tmp_path, n_buckets_bits=8)
    r0 = np.fromfile(tmp_path / "buckets" / "b0000.u32", dtype="<u4").reshape(-1, 3)
    r1 = np.fromfile(tmp_path / "buckets" / "b0001.u32", dtype="<u4").reshape(-1, 3)
    assert r0.tolist() == [[0, 2**24 - 1, 0]]
    assert r1.tolist() == [[2**24, 2**24 + 5, 0]]
    assert stats.records == 1
    assert stats.split_records == 2
    assert stats.nonempty == 2
    assert stats.bytes_ == 24
    assert not (tmp_path / "buckets" / "b0002.u32").exists()


def test_write_buckets_is_byte_reproducible(tmp_path):
    import hashlib

    pairs = [(i * 100, i * 100 + 50) for i in range(5)]
    pairs[2] = (200, 2**24 + 9)  # 一条跨桶
    base = [_src("a", pairs), _src("b", [(500, 600)])]
    copies = list(proto_merged.replicate(base, 4, "copy", seed=2221))
    d1, d2 = tmp_path / "one", tmp_path / "two"
    s1 = proto_merged.write_buckets(copies, d1)
    s2 = proto_merged.write_buckets(copies, d2)
    assert sorted(p.name for p in (d1 / "buckets").iterdir()) == \
        sorted(p.name for p in (d2 / "buckets").iterdir())
    for p in sorted((d1 / "buckets").iterdir()):
        h = hashlib.sha256(p.read_bytes()).hexdigest()
        h2 = hashlib.sha256((d2 / "buckets" / p.name).read_bytes()).hexdigest()
        assert h == h2
    assert (d1 / "names.json").read_bytes() == (d2 / "names.json").read_bytes()
    # 桶内来源号必须是流序号全集:漏钉这个,「来源号写成基源序号」的变异不红
    # (copy 模式同一基源的各份副本会共用一个号,与 names.json 对不上)
    seen_ids = set()
    for p in (d1 / "buckets").glob("b*.u32"):
        seen_ids.update(np.fromfile(p, dtype="<u4").reshape(-1, 3)[:, 2].tolist())
    assert sorted(seen_ids) == list(range(len(copies)))
    names = json.loads((d1 / "names.json").read_text(encoding="utf-8"))
    assert len(names) == 4
    assert names[1]["base"] == names[1]["name"].split("__")[0]
    assert names[1]["base"] == "a"
    assert s1.bytes_ == s2.bytes_ == s1.split_records * 12


def test_readback_bucket_records_are_in_bounds(tmp_path):
    rng = np.random.default_rng(1)
    cap = 2**28
    sources = []
    for i in range(3):
        st = rng.integers(0, cap - 10, size=100).astype(np.uint32)
        st.sort()
        en = np.minimum(st + rng.integers(0, 5000, size=100), cap - 1).astype(np.uint32)
        sources.append(_src(f"s{i}", list(zip(st.tolist(), en.tolist()))))
    bits = 4
    shift = 32 - bits
    stats = proto_merged.write_buckets(sources, tmp_path, n_buckets_bits=bits)
    total = 0
    names = json.loads((tmp_path / "names.json").read_text(encoding="utf-8"))
    assert len(names) == 3
    for p in sorted((tmp_path / "buckets").glob("b*.u32")):
        b = int(p.stem[1:])
        bstart = b << shift
        bend = bstart + (1 << shift) - 1
        rec = np.fromfile(p, dtype="<u4").reshape(-1, 3)
        total += len(rec)
        assert np.all(rec[:, 0] >= bstart)
        assert np.all(rec[:, 1] <= bend)
        assert np.all(rec[:, 0] <= rec[:, 1])
        assert np.all(rec[:, 2] < 3)
        # 桶内起点按源内升序(设计稿 §5.1:第 1 遍只逐源追加,全局排序在第 2 遍);
        # 来源号相同 = 同一源的连续段,段内必须升序
        for sid in range(3):
            run = rec[rec[:, 2] == sid]
            assert np.all(run[1:, 0] >= run[:-1, 0])
    assert total == stats.split_records
    assert stats.nonempty == len(list((tmp_path / "buckets").iterdir()))


def test_cli_bucket_on_small_fixture_writes_only_out_dir(tmp_path, monkeypatch, capsys):
    import os

    small_base = [_src("a", [(0, 9), (20, 29)]), _src("b", [(100, 109)])]
    monkeypatch.setattr(
        proto_merged, "load_base_sources",
        lambda data_dir, family="v4": small_base)
    out = tmp_path / "out"
    rc = proto_merged.main([
        "bucket", "--data", str(tmp_path), "--out", str(out),
        "--n-sources", "0"])
    assert rc == 0
    out_text = capsys.readouterr().out
    assert "base_sources=2" in out_text and "bucket out=" in out_text
    names = json.loads((out / "names.json").read_text(encoding="utf-8"))
    assert [n["name"] for n in names] == ["a", "b"]
    assert os.listdir(tmp_path) == [out.name]
    rc2 = proto_merged.main([
        "bucket", "--data", str(tmp_path), "--out", str(out),
        "--n-sources", "0"])
    assert rc2 == 2


def test_write_buckets_chunk_boundary_does_not_change_bytes(tmp_path):
    # 分片边界(缺省 2^21 条)钉死:chunk=3 把同一输入切在记录中间,桶文件
    # 必须与缺省 chunk 逐字节相同——分片只是控内存,不是另一种写法
    import hashlib

    pairs = [(i * 100, i * 100 + 50) for i in range(5)]
    pairs[2] = (200, 2**24 + 9)  # 一条跨桶
    base = [_src("a", pairs), _src("b", [(500, 600)])]
    copies = list(proto_merged.replicate(base, 4, "copy", seed=2221))
    d1, d2 = tmp_path / "def", tmp_path / "c3"
    proto_merged.write_buckets(copies, d1)
    proto_merged.write_buckets(copies, d2, chunk=3)
    for p in sorted((d1 / "buckets").iterdir()):
        h = hashlib.sha256(p.read_bytes()).hexdigest()
        h2 = hashlib.sha256((d2 / "buckets" / p.name).read_bytes()).hexdigest()
        assert h == h2


def test_cli_bucket_passes_args_to_replicate(tmp_path, monkeypatch):
    # 照 test_cli_synth_passes_jitter_hosts_to_replicate 的记录器写法:只钉输出
    # 钉不住参数接线,漏传 jitter_hosts 时 replicate 的缺省 256 顶上,读数会被
    # 打错标签(#2241 二轮评审 P2-2 同款漏法)
    small_base = [_src("a", [(0, 9), (20, 29)]), _src("b", [(100, 109)])]
    monkeypatch.setattr(
        proto_merged, "load_base_sources",
        lambda data_dir, family="v4": small_base)
    seen = {}
    real = proto_merged.replicate

    def record(base, n_sources, mode, seed, jitter_hosts=None, coverage=None):
        seen.update(n_sources=n_sources, mode=mode, seed=seed,
                    jitter_hosts=jitter_hosts, coverage=coverage)
        return real(base, n_sources, mode, seed, jitter_hosts, coverage)

    monkeypatch.setattr(proto_merged, "replicate", record)
    out = tmp_path / "out"
    rc = proto_merged.main([
        "bucket", "--data", str(tmp_path), "--out", str(out),
        "--n-sources", "7", "--mode", "jitter", "--jitter-hosts", "3",
        "--seed", "2221"])
    assert rc == 0
    assert seen == {"n_sources": 7, "mode": "jitter", "seed": 2221,
                    "jitter_hosts": 3, "coverage": 1.0}


def test_cli_bucket_rejects_non_power_of_two_buckets(tmp_path, capsys):
    # argparse type 报错走 p.error → SystemExit(2),不是返回码
    with pytest.raises(SystemExit) as ei:
        proto_merged.main([
            "bucket", "--data", str(tmp_path), "--out", str(tmp_path / "out"),
            "--buckets", "3"])
    assert ei.value.code == 2
    assert "must be a power of two in [1, 1024]" in capsys.readouterr().err


def test_cli_bucket_two_buckets_split_record_across_half_address_space(tmp_path, monkeypatch):
    # --buckets 2 = 按 2^31 切;一条跨 2**31 的记录必须两桶各留裁边段
    import os

    small_base = [_src("a", [(2**31 - 5, 2**31 + 5)])]
    monkeypatch.setattr(
        proto_merged, "load_base_sources",
        lambda data_dir, family="v4": small_base)
    out = tmp_path / "out"
    rc = proto_merged.main([
        "bucket", "--data", str(tmp_path), "--out", str(out),
        "--n-sources", "0", "--buckets", "2"])
    assert rc == 0
    assert os.path.exists(out / "buckets" / "b0000.u32")
    assert os.path.exists(out / "buckets" / "b0001.u32")
# ── 7. build:段轴 / 稀疏索引 / 富化位图(T09 第 2 遍上半)──────────

def _make_buckets(tmp_path, sources, bits=2):
    d = tmp_path / "bk"
    proto_merged.write_buckets(sources, d, n_buckets_bits=bits)
    return d


def test_build_axis_matches_brute_force_and_sparse_idx(tmp_path):
    # 三个源各 1000 条 (i*7, i*7+3) 一类记录;部分源用终点 + 1 恰等于
    # 下一条起点的记录,让事件重合被 unique 去重
    sources = []
    for si in range(3):
        pairs = [(i * 7, i * 7 + 3) for i in range(1000)]
        if si == 1:
            pairs = [(i * 7, i * 7 + 6) for i in range(1000)]  # en+1 == 下一条 st
        sources.append(_src(f"s{si}", pairs))
    # 一条终点正好落在桶边界上的记录:en+1 == 桶终点 + 1 被当裁剪伪边界丢
    # 弃,但桶 1 无文件、没有延续记录,这是真轴点(P1-1)→ 建表补回 2**31
    sources[0] = _src("s0", list(zip(sources[0].st.tolist(),
                                     sources[0].en.tolist()))
                      + [(2**31 - 4, 2**31 - 1)])
    bdir = _make_buckets(tmp_path, sources, bits=1)
    out = tmp_path / "out"
    stats, n_items = proto_merged.build_table(bdir, out, {"s0", "s1"},
                                              n_buckets_bits=1)
    brute = sorted(set().union(
        *[set(s.st.tolist()) | {e + 1 for e in s.en.tolist()} for s in sources]))
    brute = [v for v in brute if v != 2**32]  # 2^32 是回绕,不进轴;2**31 是真轴点
    assert stats.nseg == len(brute)
    got = np.fromfile(out / "starts.u32", dtype="<u4")
    assert got.tolist() == brute
    assert (out / "enrich.u8").stat().st_size == stats.nseg * stats.nb_dense
    assert (out / "starts.u32").stat().st_size == stats.nseg * 4
    # 补回的桶尾点 2**31 开的段没有成员:末段位图整行全零
    if stats.nb_dense:
        bm = np.fromfile(out / "enrich.u8", dtype=np.uint8)
        assert not bm[(stats.nseg - 1) * stats.nb_dense:].any()
    # 稀疏索引:项数与内容逐项对拍
    items = np.fromfile(out / "sparse.idx", dtype="<u4").reshape(-1, 2)
    assert n_items == (stats.nseg - 1) // 1024 + 1
    assert len(items) == n_items
    for j in range(n_items):
        assert items[j].tolist() == [brute[1024 * j], 1024 * j]


def test_enrich_bitmap_bits_match_brute_force(tmp_path):
    import bisect

    rng = np.random.default_rng(9)
    sources = []
    for name in ("a", "b", "c"):
        st = rng.integers(0, 2**20 - 10, size=60).astype(np.uint32)
        st.sort()
        en = np.minimum(st + rng.integers(0, 500, size=60), 2**20 - 1)
        sources.append(_src(name, list(zip(st.tolist(), en.tolist()))))
    # 钉住「终点正好等于另一个源的段起点」:a 终点 1000 = b 起点 1000
    sources[0] = _src("a", list(zip(sources[0].st[:-2].tolist(),
                                    sources[0].en[:-2].tolist())) + [(500, 1000)])
    sources[1] = _src("b", list(zip(sources[1].st[:-2].tolist(),
                                    sources[1].en[:-2].tolist())) + [(1000, 1500)])
    sources[2] = _src("c", list(zip(sources[2].st[:-2].tolist(),
                                    sources[2].en[:-2].tolist())) + [(500, 1500)])
    bdir = _make_buckets(tmp_path, sources)
    out = tmp_path / "out"
    stats, _ = proto_merged.build_table(bdir, out, {"a", "b"})
    assert stats.dense == 2 and stats.nb_dense == 1
    starts = np.fromfile(out / "starts.u32", dtype="<u4").tolist()
    bitmap = np.fromfile(out / "enrich.u8", dtype=np.uint8).tolist()
    # 暴力:每条记录用 bisect 在段轴上算覆盖的段号区间,逐段逐位对拍
    covered = {name: set() for name in ("a", "b")}
    for si, name in enumerate(("a", "b", "c")):
        if name not in covered:
            continue
        s = sources[si]
        for st, en in zip(s.st.tolist(), s.en.tolist()):
            lo = bisect.bisect_right(starts, st) - 1
            hi = bisect.bisect_right(starts, en) - 1
            covered[name].update(range(lo, hi + 1))
    nseg, nb = stats.nseg, stats.nb_dense
    for seg in range(nseg):
        for d, name in enumerate(("a", "b")):
            bit = (bitmap[seg * nb + (d >> 3)] >> (d & 7)) & 1
            assert bit == (1 if seg in covered[name] else 0)
    # 非密集源 c 在位图里没有位:nb_dense 只有两个密集源


def test_build_bucket_tail_cross_bucket_continuation_is_b_class(tmp_path):
    # B 类(评审 P1-1):记录真的跨桶,下一桶的起点补上被丢的伪边界,不重复
    # 补点也不产生多余轴点
    sources = [_src("s0", [(2**31 - 4, 2**31)])]
    bdir = _make_buckets(tmp_path, sources, bits=1)
    out = tmp_path / "out"
    stats, _ = proto_merged.build_table(bdir, out, set(), n_buckets_bits=1)
    got = np.fromfile(out / "starts.u32", dtype="<u4")
    assert got.tolist() == [2**31 - 4, 2**31, 2**31 + 1]
    assert stats.nseg == 3


def test_cli_build_bucket_bits_wiring_pin(tmp_path, capsys):
    # --bucket-bits 接线钉子(评审 P2-2):删掉 cmd_build 的
    # n_buckets_bits=args.bucket_bits 实参后,缺省 8 会把 b0001 的桶终点读成
    # 2**25、桶尾点不丢弃也不补,轴多出重复点(nseg=4 而不是 3)
    sources = [_src("s0", [(2**30 - 5, 2**30 + 5)])]
    bdir = _make_buckets(tmp_path, sources, bits=2)
    out = tmp_path / "out"
    rc = proto_merged.main([
        "build", "--buckets", str(bdir), "--out", str(out),
        "--bucket-bits", "2", "--dense-names", ""])
    assert rc == 0
    tail = [l for l in capsys.readouterr().out.splitlines() if "nseg=" in l][-1]
    nv = int(tail.split("nseg=")[1].split()[0])
    assert nv == 3
    got = np.fromfile(out / "starts.u32", dtype="<u4").tolist()
    # 轴上多出 2**30(B 类桶尾延续点)
    assert got == [2**30 - 5, 2**30, 2**30 + 6]


def test_cli_build_rejects_bucket_files_beyond_bits_and_missing_bdir(
        tmp_path, capsys):
    # 桶文件号超出 --bucket-bits 退 2(P2-1);buckets/ 目录缺失退 2(P3-3)
    sources = [_src("s0", [(0, 2**25)])]  # 跨桶,写出 b0000 + b0001 + b0002
    bdir = _make_buckets(tmp_path, sources, bits=8)
    rc = proto_merged.main([
        "build", "--buckets", str(bdir), "--out", str(tmp_path / "o1"),
        "--bucket-bits", "1", "--dense-names", ""])
    assert rc == 2
    assert "exceed" in capsys.readouterr().err
    empty = tmp_path / "only-names"
    empty.mkdir()
    (empty / "names.json").write_text("[]", encoding="utf-8")
    rc = proto_merged.main([
        "build", "--buckets", str(empty), "--out", str(tmp_path / "o2"),
        "--dense-names", ""])
    assert rc == 2
    assert "buckets/ missing" in capsys.readouterr().err


def test_dense_base_or_name_match_pins_suffix_name(tmp_path):
    # 密集源匹配 = base 或 name 二者命中其一(主会话裁,T12 copy1000-b 只传
    # 后缀名);只匹配 base 时按 name 点名不生效
    sources = [_src("w__c00", [(0, 9)]), _src("w__c01", [(100, 109)]),
               _src("plain", [(200, 209)])]
    bdir = _make_buckets(tmp_path, sources)
    _, _ = proto_merged.build_table(
        bdir, tmp_path / "o1", {"w__c01"})
    # T10 起过渡件改正式 meta.json;旧件的 "dense" 个数键改由 dense_names 推
    p1 = json.loads((tmp_path / "o1" / "meta.json").read_text(
        encoding="utf-8"))
    assert len(p1["dense_names"]) == 1
    bm = np.fromfile(tmp_path / "o1" / "enrich.u8", dtype=np.uint8)
    assert bm.sum() == 1  # 只有 w__c01 的记录段有位(六段里仅一段)
    proto_merged.build_table(bdir, tmp_path / "o2", {"w"})
    p2 = json.loads((tmp_path / "o2" / "meta.json").read_text(
        encoding="utf-8"))
    assert len(p2["dense_names"]) == 2  # base 命中两份副本


def test_dense_bitmap_bits_beyond_one_byte_are_per_bit_correct(tmp_path):
    # 位号 ≥ 8(P2-3):逐位验证;每源一条 (i*10, i*10+5),源 i 只覆盖段号 2i;
    # 逐位验 bitmap[2*i*3 + (i>>3)] 的第 (i&7) 位为 1,其余位全 0
    sources = [_src(f"s{i}", [(i * 10, i * 10 + 5)]) for i in range(17)]
    bdir = _make_buckets(tmp_path, sources)
    out = tmp_path / "out"
    stats, _ = proto_merged.build_table(
        bdir, out, {f"s{i}" for i in range(17)}, max_dense=17)
    assert stats.dense == 17 and stats.nb_dense == 3
    bitmap = np.fromfile(out / "enrich.u8", dtype=np.uint8).tolist()
    assert sum(bin(b).count("1") for b in bitmap) == 17
    for i in range(17):
        for byte in range(3):
            idx = 2 * i * 3 + byte
            val = (bitmap[idx] >> (i & 7)) & 1 if byte == i >> 3 else 0
            assert val == (1 if byte == i >> 3 else 0), (i, byte)


def test_dense_cap_falls_back_to_all_sparse(tmp_path, capsys):
    sources = [_src(f"s{i}", [(i * 10, i * 10 + 5)]) for i in range(17)]
    bdir = _make_buckets(tmp_path, sources)
    out = tmp_path / "out"
    rc = proto_merged.main([
        "build", "--buckets", str(bdir), "--out", str(out),
        "--dense-names", ",".join(f"s{i}" for i in range(17)),
        "--bucket-bits", "2"])
    assert rc == 0
    out_line = [l for l in capsys.readouterr().out.splitlines() if "nseg=" in l][-1]
    assert "fallback=1" in out_line and "nb_dense=0" in out_line
    assert (out / "enrich.u8").stat().st_size == 0
    # T10 起过渡件 build.partial.json 改正式 meta.json;旧件的 "dense"
    # 个数键改由 dense_names 推(与 meta 键集一致)
    partial = json.loads((out / "meta.json").read_text(encoding="utf-8"))
    assert partial["fallback"] == 1 and len(partial["dense_names"]) == 0
    assert partial["nb_dense"] == 0
    # fallback=1 时密集源也全走稀疏成员表(P2-3):来源号 0(s0)要出现在 members
    members = np.fromfile(out / "members.u16", dtype="<u2").tolist()
    assert 0 in members
    toff = np.fromfile(out / "toff.u32", dtype="<u4").tolist()
    assert len(toff) == len(np.fromfile(out / "tseg.u32", dtype="<u4")) + 1
    assert toff[-1] == len(members) == partial["n_members"]
    # 同一输入放宽位宽上限 → 正常进位图,17 位要 3 字节
    out2 = tmp_path / "out2"
    rc = proto_merged.main([
        "build", "--buckets", str(bdir), "--out", str(out2),
        "--dense-names", ",".join(f"s{i}" for i in range(17)),
        "--max-dense", "17", "--bucket-bits", "2"])
    assert rc == 0
    partial2 = json.loads((out2 / "meta.json").read_text(encoding="utf-8"))
    assert partial2["fallback"] == 0 and len(partial2["dense_names"]) == 17
    assert partial2["nb_dense"] == 3
    assert (out2 / "enrich.u8").stat().st_size == partial2["nseg"] * 3


def test_cli_build_on_small_fixture_writes_only_out_dir(tmp_path, capsys):
    import os

    sources = [_src("a", [(0, 9), (20, 29)]), _src("b", [(100, 109)])]
    bdir = _make_buckets(tmp_path, sources)
    out = tmp_path / "out"
    out.mkdir()  # 预建空目录可跑(P2-4:mkdir 加 exist_ok=True)
    rc = proto_merged.main([
        "build", "--buckets", str(bdir), "--out", str(out),
        "--dense-names", "a", "--bucket-bits", "2"])
    assert rc == 0
    out_text = capsys.readouterr().out
    # T10 起过渡件改正式 meta.json(本票唯一许动的旧断言,工作日志有记)
    partial = json.loads((out / "meta.json").read_text(encoding="utf-8"))
    tail = [l for l in out_text.splitlines() if "nseg=" in l][-1]
    nv = int(tail.split("nseg=")[1].split()[0])
    assert partial["nseg"] == nv
    assert sorted(os.listdir(tmp_path)) == sorted([bdir.name, out.name])
    rc2 = proto_merged.main([
        "build", "--buckets", str(bdir), "--out", str(out),
        "--dense-names", "a", "--bucket-bits", "2"])
    assert rc2 == 2


# ── 8. build 下半:成员表 / 段号布隆 / meta 摘要(T10 第 2 遍下半)──────

def test_members_table_matches_brute_force(tmp_path, monkeypatch):
    import bisect

    rng = np.random.default_rng(11)
    sources = [
        _src("dense_a", [(0, 2**32 - 1)]),
        _src("dense_b", [(5, 2**32 - 1)]),
    ]
    for si, name in enumerate(("s0", "s1", "s2")):
        st = np.sort(rng.integers(0, 2**24, size=200).astype(np.uint32))
        en = st + rng.integers(1, 300, size=200).astype(np.uint32)
        pairs = list(zip(st.tolist(), en.tolist()))
        if si == 0:
            # 同一来源两条相邻 / 重叠记录:同段同源只出现一次
            pairs += [(pairs[0][0], pairs[0][1] + 40),
                      (pairs[1][0] + 1, pairs[1][1] + 10)]
            # 跨桶全局段号钉子(评审 P2-3):这条落桶 1(bits=2,段号全局编号
            # = 本桶局部号 + 进桶前的段数 nseg_before),没有它 nseg_before 恒 0,
            # 把 mseg 的 + nseg_before 去掉测试也绿
            pairs += [(2**30 + 7, 2**30 + 9)]
        sources.append(_src(name, pairs))
    bdir = _make_buckets(tmp_path, sources)
    out = tmp_path / "out"
    # 守卫接线钉子(r3 P3):_check_toff_u32 必须真在 build_table 里被调用,
    # 以成员数为参数、恰好一次——把调用行删掉这条要红
    guard_calls = []
    real_guard = proto_merged._check_toff_u32

    def spy_guard(n):
        guard_calls.append(n)
        return real_guard(n)

    monkeypatch.setattr(proto_merged, "_check_toff_u32", spy_guard)
    stats, _ = proto_merged.build_table(bdir, out, {"dense_a", "dense_b"},
                             n_buckets_bits=2)
    assert guard_calls == [stats.n_members]
    starts = np.fromfile(out / "starts.u32", dtype="<u4").tolist()
    members = np.fromfile(out / "members.u16", dtype="<u2").tolist()
    tseg = np.fromfile(out / "tseg.u32", dtype="<u4").tolist()
    toff = np.fromfile(out / "toff.u32", dtype="<u4").tolist()
    src_names = [s.name for s in sources]
    sparse_ids = {i for i, n in enumerate(src_names)
                  if not n.startswith("dense")}
    # 暴力:每条稀疏记录用 bisect 算覆盖段号,收集 (段号, 来源号) 对
    pairs_seen = set()
    for si, s in enumerate(sources):
        if si not in sparse_ids:
            continue
        for st, en in zip(s.st.tolist(), s.en.tolist()):
            lo = bisect.bisect_right(starts, st) - 1
            hi = bisect.bisect_right(starts, en) - 1
            pairs_seen.update((seg, si) for seg in range(lo, hi + 1))
    brute_segs = sorted({seg for seg, _ in pairs_seen})
    assert tseg == brute_segs  # 升序、去重
    assert stats.n_tseg == len(tseg)
    assert len(toff) == len(tseg) + 1 and toff[-1] == stats.n_members
    assert stats.n_members == len(members)
    brute = {seg: sorted(si for s2, si in pairs_seen if s2 == seg)
             for seg in brute_segs}
    for i, seg in enumerate(tseg):
        got = [src_names[j] for j in members[toff[i]:toff[i + 1]]]
        assert got == [src_names[j] for j in brute[seg]]
    # 不在 tseg 里的段没有稀疏成员
    assert set(range(len(starts))) - set(tseg) == (
        set(range(len(starts)))
        - {seg for seg, _ in pairs_seen})


def test_members_scan_matches_pair_lexsort_reference(tmp_path):
    """扫段式成员表(T19 #2259)与独立暴力参照逐字节相同:参照不用产线
    代码,自己按「物化 (段, 源) 对再排序」的旧口径用 bisect 收集——夹具
    含 bits=1 两桶、跨桶延续、桶尾真终点、下一桶同点开始、同源重叠、密集源。"""
    import bisect

    rng = np.random.default_rng(19)
    sources = [_src("d0", [(100, 2**31 + 5000)]), _src("d1", [(0, 2**32 - 1)])]
    for i, name in enumerate(("s0", "s1", "s2")):
        st = np.sort(rng.integers(0, 2**31 - 10, size=700)).astype(np.uint32)
        en = st + rng.integers(1, 40_000, size=700).astype(np.uint32)
        pairs = list(zip(st.tolist(), en.tolist()))
        if i == 1:
            # 桶尾真终点 + 跨桶延续 + 下一桶同点开始 + 同源重叠记录
            pairs += [(2**31 - 4, 2**31 + 3), (2**31, 2**31 + 9),
                      (pairs[0][0], pairs[0][1] + 5)]
        sources.append(_src(name, pairs))
    bdir = _make_buckets(tmp_path, sources, bits=1)
    out = tmp_path / "out"
    stats, _ = proto_merged.build_table(bdir, out, {"d0", "d1"}, n_buckets_bits=1)
    starts = np.fromfile(out / "starts.u32", dtype="<u4").tolist()
    dense_ids = {i for i, s in enumerate(sources) if s.name.startswith("d")}
    pairs_seen = set()
    for si, s in enumerate(sources):
        if si in dense_ids:
            continue
        for st, en in zip(s.st.tolist(), s.en.tolist()):
            lo = bisect.bisect_right(starts, st) - 1
            hi = bisect.bisect_right(starts, en) - 1
            pairs_seen.update((seg, si) for seg in range(lo, hi + 1))
    by_seg = {}
    for seg, si in pairs_seen:
        by_seg.setdefault(seg, []).append(si)
    tseg_ref = sorted(by_seg)
    members_ref, toff_ref = [], []
    for seg in tseg_ref:
        toff_ref.append(len(members_ref))
        members_ref.extend(sorted(by_seg[seg]))
    toff_ref.append(len(members_ref))
    assert np.asarray(members_ref, dtype="<u2").tobytes() == \
        (out / "members.u16").read_bytes()
    assert np.asarray(tseg_ref, dtype="<u4").tobytes() == \
        (out / "tseg.u32").read_bytes()
    assert np.asarray(toff_ref, dtype="<u4").tobytes() == \
        (out / "toff.u32").read_bytes()
    assert stats.n_tseg == len(tseg_ref) and stats.n_members == len(members_ref)


def test_members_scan_handles_bucket_tail(tmp_path):
    """记录恰在桶尾结束、下一桶同点开始:成员不漏不多(T19;P1-1 语义,
    手算期望值钉死)。s0 桶尾裁边后真终点 2**31 由桶 1 的裁后记录补回轴点;
    s0 覆盖段 0、1(桶 1 裁片 2**31..2**31),s1 覆盖段 1、2。"""
    sources = [_src("s0", [(2**31 - 4, 2**31)]), _src("s1", [(2**31, 2**31 + 5)])]
    bdir = _make_buckets(tmp_path, sources, bits=1)
    out = tmp_path / "out"
    stats, _ = proto_merged.build_table(bdir, out, set(), n_buckets_bits=1)
    assert np.fromfile(out / "starts.u32", dtype="<u4").tolist() == [
        2**31 - 4, 2**31, 2**31 + 1, 2**31 + 6]
    assert np.fromfile(out / "members.u16", dtype="<u2").tolist() == [0, 0, 1, 1]
    assert np.fromfile(out / "tseg.u32", dtype="<u4").tolist() == [0, 1, 2]
    assert np.fromfile(out / "toff.u32", dtype="<u4").tolist() == [0, 1, 3, 4]
    assert stats.n_tseg == 3 and stats.n_members == 4


def test_bloom_add_many_equals_pure_add_and_has_no_false_negative(tmp_path):
    from ipdb import _bloom

    rng = np.random.default_rng(3)
    keys = rng.integers(0, 2**64, size=2000, dtype=np.uint64)
    keys[:5] = [2**64 - 1, 2**64 - 2, 2**64 - 3, 2**64 - 10, 2**63]
    b1 = _bloom.Bloom.sized(3000, 10, 5)
    proto_merged._bloom_add_many(b1, keys)
    b2 = _bloom.Bloom.sized(3000, 10, 5)
    for k in keys.tolist():
        b2.add(k)
    assert b1.to_bytes() == b2.to_bytes()
    # 无假阴性:建出的表里 tseg 的每个段号都在布隆里
    sources = [_src(f"s{i}", [(i * 10, i * 10 + 5)]) for i in range(5)]
    bdir = _make_buckets(tmp_path, sources)
    out = tmp_path / "out"
    stats, _ = proto_merged.build_table(bdir, out, set(), n_buckets_bits=2)
    bloom = _bloom.Bloom.from_bytes((out / "sbloom.bin").read_bytes())
    tseg = np.fromfile(out / "tseg.u32", dtype="<u4")
    assert len(tseg) == stats.n_tseg
    for seg in tseg.tolist():
        assert seg in bloom
    # sbloom.bin 字节数 == 14 + nbits / 8
    assert (out / "sbloom.bin").stat().st_size == 14 + bloom.nbits // 8


def test_rebuild_same_input_same_digest_and_meta_fields(tmp_path):
    import hashlib

    sources = [_src("d", [(0, 2**32 - 1)]),
               _src("s0", [(10, 20)]), _src("s1", [(15, 25)])]
    bdir = _make_buckets(tmp_path, sources)
    o1, o2 = tmp_path / "o1", tmp_path / "o2"
    proto_merged.build_table(bdir, o1, {"d"}, n_buckets_bits=2)
    proto_merged.build_table(bdir, o2, {"d"}, n_buckets_bits=2)
    m1 = json.loads((o1 / "meta.json").read_text(encoding="utf-8"))
    m2 = json.loads((o2 / "meta.json").read_text(encoding="utf-8"))
    assert m1["content_digest"] == m2["content_digest"]
    for n in proto_merged._DATA_FILES:
        h1 = hashlib.sha256((o1 / n).read_bytes()).hexdigest()
        h2 = hashlib.sha256((o2 / n).read_bytes()).hexdigest()
        assert h1 == h2, n
    assert set(m1) == {
        "format", "family", "names", "epochs", "dense_names", "sparse_names",
        "nseg", "nb_dense", "n_tseg", "n_members", "bloom", "max_dense",
        "fallback", "sparse_every", "build_seconds", "content_digest"}
    assert m1["format"] == 2 and m1["family"] == "v4"
    # 桶里再加一个源重建 → digest 不同
    sources2 = sources + [_src("s2", [(30, 35)])]
    bdir2 = tmp_path / "bk2"
    proto_merged.write_buckets(sources2, bdir2, n_buckets_bits=2)
    o3 = tmp_path / "o3"
    proto_merged.build_table(bdir2, o3, {"d"}, n_buckets_bits=2)
    m3 = json.loads((o3 / "meta.json").read_text(encoding="utf-8"))
    assert m3["content_digest"] != m1["content_digest"]


def test_cli_build_prints_members_and_digest(tmp_path, capsys):
    sources = [_src("a", [(0, 9), (20, 29)]), _src("b", [(100, 109)])]
    bdir = _make_buckets(tmp_path, sources)
    out = tmp_path / "out"
    rc = proto_merged.main(["build", "--buckets", str(bdir), "--out", str(out),
                            "--bucket-bits", "2"])
    assert rc == 0
    out_text = capsys.readouterr().out
    assert "n_tseg=" in out_text and "n_members=" in out_text
    tail = [l for l in out_text.splitlines() if "content_digest=" in l][-1]
    digest = tail.split("content_digest=")[1].split()[0]
    assert len(digest) == 64 and int(digest, 16) >= 0
    assert not (out / "build.partial.json").exists()
    assert (out / "meta.json").is_file()


def test_toff_u32_guard_rejects_overflow():
    # toff u32 守卫钉子(P2-1):夹具造不出 2^32 个成员对,守卫抽成
    # _check_toff_u32 小函数,直接钉值域——超界退 1 由 cmd_build 的
    # except ValueError 接住,这里钉函数本身的抛错与边界值
    with pytest.raises(ValueError, match="exceed u32 toff offsets"):
        proto_merged._check_toff_u32(2**32)
    proto_merged._check_toff_u32(0xFFFFFFFF)  # 边界内不抛


def test_build_last_bucket_wrap_still_dropped_and_bits_bounds(tmp_path, capsys):
    # bits=1 的末桶(2^32 是桶终点 + 1)照旧丢回绕;--bucket-bits 上界 10(OCR-2248-1)
    sources = [_src("s0", [(2**31, 2**32 - 1)])]
    bdir = _make_buckets(tmp_path, sources, bits=1)
    out = tmp_path / "out"
    rc = proto_merged.main([
        "build", "--buckets", str(bdir), "--out", str(out),
        "--bucket-bits", "1", "--dense-names", ""])
    assert rc == 0
    got = np.fromfile(out / "starts.u32", dtype="<u4").tolist()
    assert got == [2**31]  # en+1 = 2^32 回绕,不进轴
    with pytest.raises(SystemExit) as ei:
        proto_merged.main([
            "build", "--buckets", str(bdir), "--out", str(tmp_path / "o2"),
            "--bucket-bits", "11", "--dense-names", ""])
    assert ei.value.code == 2


def test_cli_build_ignores_non_bucket_files_in_buckets_dir(tmp_path, capsys):
    # 杂散文件名(b backup.u32 之类)不是桶文件,跳过不炸(OCR r2 跟修)
    sources = [_src("s0", [(0, 9)])]
    bdir = _make_buckets(tmp_path, sources, bits=2)
    (bdir / "buckets" / "backup.u32").write_bytes(b"")
    out = tmp_path / "out"
    rc = proto_merged.main([
        "build", "--buckets", str(bdir), "--out", str(out),
        "--bucket-bits", "2", "--dense-names", ""])
    assert rc == 0


def test_cli_build_rejects_records_outside_claimed_bucket(tmp_path, capsys):
    # 位宽与 bucket --buckets 不一致(桶比声称的少)时按坏输入退 1,
    # 不再静默写坏 starts.u32(OCR r2 跟修三)
    sources = [_src("s0", [(2**30 - 5, 2**30 + 5)])]  # bits=2 下横跨桶 0/1
    bdir = _make_buckets(tmp_path, sources, bits=2)
    rc = proto_merged.main([
        "build", "--buckets", str(bdir), "--out", str(tmp_path / "out"),
        "--bucket-bits", "1", "--dense-names", ""])
    assert rc == 1
    assert "outside bucket" in capsys.readouterr().err


def test_cli_build_broken_pool_leaves_no_partial_out(tmp_path, monkeypatch, capsys):
    """worker 池坏了(submit 抛 BrokenProcessPool)也要走既有坏输入契约:
    rc=1、--out 里不留半成品(review-2286-r1 P1-2;变异自查:摘掉
    cmd_build 里的 BrokenProcessPool → OSError 转换,本条红)。"""
    import concurrent.futures.process

    sources = [_src("s0", [(0, 9)])]
    bdir = _make_buckets(tmp_path, sources, bits=2)
    out = tmp_path / "out"

    class BrokenPool:
        def __init__(self, max_workers=None):
            pass

        def submit(self, *a, **k):
            raise concurrent.futures.process.BrokenProcessPool()

        def shutdown(self, *a, **k):
            pass

    monkeypatch.setattr(proto_merged.concurrent.futures, "ProcessPoolExecutor",
                        BrokenPool)
    rc = proto_merged.main([
        "build", "--buckets", str(bdir), "--out", str(out),
        "--bucket-bits", "2", "--dense-names", "", "--jobs", "2"])
    assert rc == 1
    assert "build worker pool broken" in capsys.readouterr().err
    assert not any(out.iterdir())


def test_cli_build_failure_cleans_partial_out_dir(tmp_path, capsys):
    # 桶内记录越界退 1 时清掉半成品输出件,重跑不再撞「out dir not empty」
    sources = [_src("s0", [(2**30 - 5, 2**30 + 5)])]
    bdir = _make_buckets(tmp_path, sources, bits=2)
    out = tmp_path / "out"
    assert proto_merged.main([
        "build", "--buckets", str(bdir), "--out", str(out),
        "--bucket-bits", "1", "--dense-names", ""]) == 1
    assert not any(out.iterdir())
    # 清场后改对位宽即可重跑成功
    rc = proto_merged.main([
        "build", "--buckets", str(bdir), "--out", str(out),
        "--bucket-bits", "2", "--dense-names", ""])
    assert rc == 0

# ── 9. 读侧:locate / members + verify + equiv(T11)─────────────────

def _make_read_side_table(tmp_path, seed=4, n_records=800):
    """约 2,500 段的小表(地址 < 2^20,bits=2;两个密集源、三个稀疏源)。"""
    rng = np.random.default_rng(seed)
    sources = [
        _src("dense_a", [(3, 2**32 - 1)]),
        _src("dense_b", [(7, 2**32 - 1)]),
    ]
    # 三源共用一条同区间记录,保证夹具上有 many 格(非密集成员 ≥ 3)的段,
    # 否则 bench 格测试的 many 支永不执行(review-2289-r1 P3-1)
    for name in ("s0", "s1", "s2"):
        st = np.sort(rng.integers(0, 2**20, size=n_records).astype(np.uint32))
        en = np.minimum(st + rng.integers(1, 50, size=n_records).astype(np.uint32),
                        2**20 - 1)
        sources.append(_src(name, [(900_000, 900_500)]
                            + list(zip(st.tolist(), en.tolist()))))
    bdir = _make_buckets(tmp_path, sources, bits=2)
    out = tmp_path / "tbl"
    proto_merged.build_table(bdir, out, {"dense_a", "dense_b"}, n_buckets_bits=2)
    return bdir, out, sources


def _read_addrs(seed=1):
    r = random.Random(seed)
    return list(range(0, 2**20, 97)) + [r.randrange(0, 2**20) for _ in range(500)]


def test_locate_equals_bisect_over_whole_axis_and_reads_one_page(tmp_path):
    import bisect

    _bdir, out, _sources = _make_read_side_table(tmp_path)
    mt = proto_merged.MergedTable(out)
    starts = np.fromfile(out / "starts.u32", dtype="<u4").tolist()
    try:
        assert mt.locate(1) is None  # 首段(起点 3)之前
        try:
            mt.locate(-1)
            raise AssertionError("negative address must raise")
        except ValueError:
            pass
        assert mt.axis_pages_read == 0  # 首段之前不碰段轴,不计页
        for a in _read_addrs():
            before = mt.axis_pages_read
            exp = bisect.bisect_right(starts, a) - 1
            got = mt.locate(a)
            assert got == (None if exp < 0 else exp)
            if got is not None:
                assert mt.axis_pages_read == before + 1  # 恒读一页
            else:
                assert mt.axis_pages_read == before
    finally:
        mt.close()


def test_members_equals_brute_force_including_bloom_false_positive_path(tmp_path):
    import bisect

    _bdir, out, sources = _make_read_side_table(tmp_path)
    starts = np.fromfile(out / "starts.u32", dtype="<u4").tolist()
    # 暴力:逐条记录 bisect 算 lo..hi 收集来源号
    covered: dict[int, set[int]] = {}
    names = [s.name for s in sources]
    for si, s in enumerate(sources):
        for st, en in zip(s.st.tolist(), s.en.tolist()):
            lo = bisect.bisect_right(starts, st) - 1
            hi = bisect.bisect_right(starts, en) - 1
            for seg in range(lo, hi + 1):
                covered.setdefault(seg, set()).add(si)
    sample = _read_addrs()[::4][:300]
    mt = proto_merged.MergedTable(out)
    try:
        got = {a: set(mt.members(a)) for a in sample}
    finally:
        mt.close()
    for a in sample:
        seg = bisect.bisect_right(starts, a) - 1
        assert got[a] == covered.get(seg, set())
    # 假阳性路径:把 sbloom.bin 换成「所有段号都在里面」的布隆(位数不变),
    # 结果必须不变——tseg 二次确认拦住假阳性,不许多回成员
    from ipdb import _bloom

    old = _bloom.Bloom.from_bytes((out / "sbloom.bin").read_bytes())
    full = _bloom.Bloom(bytearray(len(old.bits)), old.k, old.nbits)
    for seg in np.fromfile(out / "tseg.u32", dtype="<u4").tolist():
        full.add(seg)
    (out / "sbloom.bin").write_bytes(full.to_bytes())
    mt2 = proto_merged.MergedTable(out)
    try:
        for a in sample:
            assert set(mt2.members(a)) == got[a]
    finally:
        mt2.close()


def test_verify_passes_then_catches_corruption(tmp_path, capsys):
    _bdir, out, _sources = _make_read_side_table(tmp_path)
    rc = proto_merged.main([
        "verify", "--table", str(out), "--buckets", str(_bdir),
        "--sample", "100000", "--seed", "2221"])
    assert rc == 0
    assert "verify ok" in capsys.readouterr().out
    # 改 members.u16 一个字节 → 摘要先红(stderr 含 digest)
    data = bytearray((out / "members.u16").read_bytes())
    data[0] ^= 0xFF
    (out / "members.u16").write_bytes(bytes(data))
    capsys.readouterr()
    rc = proto_merged.main([
        "verify", "--table", str(out), "--buckets", str(_bdir),
        "--sample", "100000", "--seed", "2221"])
    assert rc == 1
    assert "digest" in capsys.readouterr().err
    # 绕过摘要:digest 改成重算值 → 仍退 1,报 seg_mismatch 与 brute 现场
    meta = json.loads((out / "meta.json").read_text(encoding="utf-8"))
    meta["content_digest"] = proto_merged.content_digest(out,
                                                         proto_merged._DATA_FILES)
    (out / "meta.json").write_text(json.dumps(meta, ensure_ascii=False),
                                    encoding="utf-8")
    capsys.readouterr()
    rc = proto_merged.main([
        "verify", "--table", str(out), "--buckets", str(_bdir),
        "--sample", "100000", "--seed", "2221"])
    assert rc == 1
    captured = capsys.readouterr()
    assert "seg_mismatch=" in captured.err and "brute=" in captured.err


def _fake_segtable_module(monkeypatch, sources, names=None, extra_at=None):
    """塞一个假 ipdb._segtable:load 返回带 names 与 members(ip) 的假对象,
    成员由暴力算法给。extra_at = 故意多报一个源的地址。"""
    import bisect
    import ipdb
    import types

    def make_view(starts, covered):
        view_names = list(names if names is not None else
                          (s.name for s in sources))

        class FakeView:
            names = view_names

            def members(self, ip):
                seg = bisect.bisect_right(starts, ip) - 1
                got = sorted(covered.get(seg, set()), reverse=True)
                if ip == extra_at:
                    return got + ["zzz"]
                return got
        return FakeView()

    def load(family, root=None):
        assert family == "v4"
        return holder["view"]

    fake = types.ModuleType("ipdb._segtable")
    fake.load = load
    holder: dict[str, object] = {"view": None}

    def install(out):
        import numpy as _np

        starts = _np.fromfile(out / "starts.u32", dtype="<u4").tolist()
        covered: dict[int, set[str]] = {}
        for s in sources:
            for st, en in zip(s.st.tolist(), s.en.tolist()):
                lo = bisect.bisect_right(starts, st) - 1
                hi = bisect.bisect_right(starts, en) - 1
                for seg in range(lo, hi + 1):
                    covered.setdefault(seg, set()).add(s.name)
        holder["view"] = make_view(starts, covered)
    fake._install = install
    monkeypatch.setattr(ipdb, "_segtable", fake, raising=False)
    monkeypatch.setitem(sys.modules, "ipdb._segtable", fake)
    return fake


def test_locate_reads_sparse_every_from_meta_not_magic_1024(tmp_path):
    # 页宽读 meta["sparse_every"](OCR-2277-1):写侧 every 改成 1500 建表
    # (不整除 1024,旧读侧的 >>10 页窗罩不住答案,必红),读侧若写死 1024
    # 会定位到错页——本测试在旧读侧上红
    import bisect

    real_every = proto_merged._SPARSE_EVERY
    proto_merged._SPARSE_EVERY = 1500
    try:
        _bdir, out, _sources = _make_read_side_table(tmp_path, seed=7,
                                                     n_records=300)
    finally:
        proto_merged._SPARSE_EVERY = real_every
    meta = json.loads((out / "meta.json").read_text(encoding="utf-8"))
    assert meta["sparse_every"] == 1500
    sparse = np.fromfile(out / "sparse.idx", dtype="<u4").reshape(-1, 2)
    assert len(sparse) > 1  # 多项稀疏索引才有定位可言
    mt = proto_merged.MergedTable(out)
    starts = np.fromfile(out / "starts.u32", dtype="<u4").tolist()
    try:
        for a in _read_addrs():
            exp = bisect.bisect_right(starts, a) - 1
            got = mt.locate(a)
            assert got == (None if exp < 0 else exp)
    finally:
        mt.close()


def test_brute_pairs_by_seg_only_expands_intersection(tmp_path):
    # 暴力算法只展开「记录与抽样段的交集」(P2-1):np.repeat 物化的元素总数
    # 有界(≤ 记录数 × 抽样段数),远小于整桶 span 展开——旧实现整桶展开,
    # copy1000 密集副本单条横跨整桶,本测试在旧实现上红
    real_repeat = proto_merged.np.repeat
    sizes: list[int] = []

    def _repeat(*a, **kw):
        arr = a[0]
        n = a[1].sum() if hasattr(a[1], "sum") else a[1]
        sizes.append(int(n) * len(arr) if hasattr(arr, "__len__") else 0)
        return real_repeat(*a, **kw)

    _bdir, out, _sources = _make_read_side_table(tmp_path, seed=8,
                                                 n_records=100)
    starts = np.fromfile(out / "starts.u32", dtype="<u4")
    nseg = len(starts)
    seg = int(nseg // 2)
    proto_merged.np.repeat = _repeat
    try:
        locals_ = list(proto_merged._brute_pairs_by_seg(
            _bdir, starts, np.array([seg], dtype=np.int64)))
    finally:
        proto_merged.np.repeat = real_repeat
    # 结果与读侧一致(交集过滤不丢成员;逐桶 yield,单桶 = 单字典;
    # 字典值是来源位掩码,与读侧集合比时转回集合)
    got: dict[int, int] = {}
    for local in locals_:
        for k, v in local.items():
            got[k] = got.get(k, 0) | v
    mt = proto_merged.MergedTable(out)
    try:
        want = 0
        for i in mt.members(int(starts[seg])):
            want |= 1 << i
        assert got.get(seg, 0) == want
    finally:
        mt.close()
    # 密集副本横跨整轴:单条记录 span = nseg,抽样交集 = 1;物化总量必须
    # 有界,旧实现的 span 展开在 100 条密集记录上 ≈ 100 × nseg
    assert len(sizes)
    assert max(sizes) <= 100 * 1 * 3  # repeat 三次(src / aa / cum),每次 ≤ 100


def test_members_at_raises_after_close(tmp_path):
    # close() 后查询抛 ValueError(P3-3):_members_at 与 locate 对称守卫
    _bdir, out, _sources = _make_read_side_table(tmp_path, seed=9,
                                                 n_records=50)
    mt = proto_merged.MergedTable(out)
    mt.close()
    with pytest.raises(ValueError, match="closed"):
        mt._members_at(0)
    with pytest.raises(ValueError, match="closed"):
        mt.locate(0)


def test_equiv_compares_against_format1_segtable(tmp_path, monkeypatch, capsys):
    _bdir, out, sources = _make_read_side_table(tmp_path, seed=5, n_records=200)
    fake = _fake_segtable_module(monkeypatch, sources)
    fake._install(out)
    argv = ["equiv", "--table", str(out), "--buckets", str(_bdir),
            "--data", str(tmp_path), "--n-random", "20", "--seed", "2221"]
    assert proto_merged.main(argv) == 0
    assert "diff=0 family=v4 stale=0" in capsys.readouterr().out
    # 假对象故意在一个地址上多报一个源 → 退 1、diff=1
    fake2 = _fake_segtable_module(monkeypatch, sources, extra_at=3)
    fake2._install(out)
    capsys.readouterr()
    assert proto_merged.main(argv) == 1
    assert "diff=1" in capsys.readouterr().out
    # 假对象的 names 少一个 → 该源记 stale、剔掉后照常一致,退 0
    short_names = [s.name for s in sources if s.name != "s0"]
    fake3 = _fake_segtable_module(monkeypatch, sources, names=short_names)
    fake3._install(out)
    capsys.readouterr()
    assert proto_merged.main(argv) == 0
    assert "stale=1" in capsys.readouterr().out


# ── 2286:build_table 按桶并行,产物逐字节一致 ─────────────────────

def _jobs_equivalence_sources():
    """跨桶夹具:桶尾真终点 + 下一桶不同点开始(走 prepend 补点)+
    密集源 + 同源重叠,bits=3(8 桶;300 条随机起点均匀覆盖,无空桶——
    空桶在 jobs > 1 下经进程池回传的路径暂无专门夹具,review-2286-r1
    P2-6;桶 0 末记录的 pending 补点覆盖 prepend 主路径)。"""
    rng = np.random.default_rng(28)
    sources = [_src("d0", [(100, 2**31 + 5000)]), _src("d1", [(0, 2**32 - 1)])]
    for i, name in enumerate(("s0", "s1", "s2")):
        st = np.sort(rng.integers(0, 2**32 - 20, size=300)).astype(np.uint32)
        en = st + rng.integers(1, 40_000, size=300).astype(np.uint32)
        pairs = list(zip(st.tolist(), en.tolist()))
        if i == 0:
            # 桶 0 末记录恰在桶尾前一点结束(en=2**31-1 → pending 2**31),
            # 桶 1 最小起点 2**31+5 ≠ 它 → prepend 补轴点(注意:用 en=2**31
            # 会被 write_buckets 裁成桶 1 的 (2**31, 2**31) 延续片,min_st 恰等
            # 于 pending,prepend 不触发——那样夹具测不到补点路径)
            pairs += [(2**31 - 4, 2**31 - 1), (2**31 + 5, 2**31 + 9)]
        sources.append(_src(name, pairs))
    return sources


def _cmp_tables(dir_a, dir_b):
    """七个数据文件字节级一致;meta.json 除耗时字段全同。"""
    for name in proto_merged._DATA_FILES:
        assert (dir_a / name).read_bytes() == (dir_b / name).read_bytes(), name
    meta_a = json.loads((dir_a / "meta.json").read_text(encoding="utf-8"))
    meta_b = json.loads((dir_b / "meta.json").read_text(encoding="utf-8"))
    meta_a.pop("build_seconds")
    meta_b.pop("build_seconds")
    assert meta_a == meta_b


def test_build_jobs_1_2_4_outputs_are_byte_identical(tmp_path):
    bdir = _make_buckets(tmp_path, _jobs_equivalence_sources(), bits=3)
    outs = []
    for jobs in (1, 2, 4):
        out = tmp_path / f"out-j{jobs}"
        stats, _ = proto_merged.build_table(bdir, out, {"d0", "d1"},
                                            n_buckets_bits=3, jobs=jobs)
        outs.append(out)
        assert stats.n_tseg > 0 and stats.n_members > 0
    _cmp_tables(outs[0], outs[1])
    _cmp_tables(outs[0], outs[2])


def test_parallel_path_pending_prepend_is_load_bearing(tmp_path, monkeypatch):
    """变异自证①:prepass 把桶尾真终点丢掉(prepend 补点消失)产物必须
    变红——证明并行路径真的消费 pending/prepend,不是碰巧同字节。"""
    sources = [_src("s0", [(2**31 - 4, 2**31 - 1)]),
               _src("s1", [(2**31 + 5, 2**31 + 9)])]
    bdir = _make_buckets(tmp_path, sources, bits=1)
    out_ref = tmp_path / "ref"
    proto_merged.build_table(bdir, out_ref, set(), n_buckets_bits=1, jobs=2)
    real = proto_merged._bucket_prepass

    def drop_pending(*a, **k):
        return [(h, m, None) for h, m, _ in real(*a, **k)]

    monkeypatch.setattr(proto_merged, "_bucket_prepass", drop_pending)
    out_mut = tmp_path / "mut"
    proto_merged.build_table(bdir, out_mut, set(), n_buckets_bits=1, jobs=2)
    # prepend 补的轴点落在 starts.u32(members 两版恰好同为 [0,1])
    assert (out_mut / "starts.u32").read_bytes() != \
        (out_ref / "starts.u32").read_bytes()


def test_bucket_fragment_order_is_load_bearing(tmp_path):
    """变异自证②:把桶片段按倒序拼接,结果与正序产物不同——桶序不是
    无关紧要的,任何打乱拼接顺序的实现都会被等价测试抓住。"""
    bdir = _make_buckets(tmp_path, _jobs_equivalence_sources(), bits=3)
    out = tmp_path / "out"
    proto_merged.build_table(bdir, out, {"d0", "d1"}, n_buckets_bits=3, jobs=2)
    # 全部 8 个桶的片段按倒序拼 members / tseg,对比正序文件;再断言正序拼
    # 恰等于 build 产物(P2-7:让本条对 build 真用的拼接顺序敏感,不只是
    # 「倒序不同」的夹具性质断言)
    shift = 32 - 3
    # prepend 链与 build 同式从 prepass 展开(随机夹具多个桶有 pending,
    # 硬编码单点会对不上局部段号)
    info = proto_merged._bucket_prepass(bdir / "buckets", 8, shift)
    prepends = []
    prev_pending = None
    for has_rec, min_st, pending_end in info:
        prepends.append(
            prev_pending if prev_pending is not None
            and (not has_rec or min_st != prev_pending) else None)
        prev_pending = pending_end
    # 与 build 同一套密集参数(d0/d1 密集,成员表只含稀疏源),否则正序拼
    # 对不上产物
    frags = [proto_merged._bucket_job(
        b, bdir / "buckets", shift, prepends[b], [0, 1], 1, 5)
        for b in range(8)]
    assert any(f["members"] for f in frags)
    forward_members = b"".join(f["members"] for f in frags)
    assert forward_members == (out / "members.u16").read_bytes()
    forward_tseg_parts = []
    nseg_before = 0
    for f in frags:
        forward_tseg_parts.append((f["tseg"] + nseg_before).astype("<u4"))
        nseg_before += f["nseg"]
    assert b"".join(forward_tseg_parts) == (out / "tseg.u32").read_bytes()
    assert b"".join(f["members"] for f in reversed(frags)) != \
        (out / "members.u16").read_bytes()
    assert np.concatenate(
        [f["tseg"] for f in reversed(frags)]).astype("<u4").tobytes() != \
        (out / "tseg.u32").read_bytes()

# ── 10. bench(T12,设计稿 §10 量法)────────────────────────────────

def test_bench_cells_partition_by_non_dense_member_count(tmp_path):
    """机读件里每个地址的格标签 == 用 MergedTable.members 直接算出的格
    (非密集成员数:0 → miss、1–2 → few、≥ 3 → many)。"""
    bdir, out, _sources = _make_read_side_table(tmp_path)
    jpath = tmp_path / "bench.json"
    argv = ["bench", "--table", str(out), "--n", "300",
            "--rounds", "1", "--seed", "2221", "--json", str(jpath)]
    assert proto_merged.main(argv) == 0
    res = json.loads(jpath.read_text(encoding="utf-8"))
    mt = proto_merged.MergedTable(out)
    try:
        dense = set(mt._dense_ids)
        for s in res["samples"]:
            a, cell = s["addr"], s["cell"]
            nd = len(set(mt.members(a)) - dense)
            want = ("miss" if nd == 0 else "few" if nd <= 2 else "many")
            assert cell == want, f"addr={a} want={want} got={cell}"
            if cell == "miss":
                assert nd == 0
            if cell == "many":
                assert nd >= 3
    finally:
        mt.close()
    # 夹具上随机样本落在三重重叠段的概率低,many 支多半不执行;
    # 分界规则直接钉死(0→miss、1–2→few、≥3→many,review-2289-r1 P3-1)
    assert [proto_merged._bench_cell(i) for i in (0, 1, 2, 3)] == \
        ["miss", "few", "few", "many"]
    assert len(res["samples"]) == 300


def test_bench_reports_all_cells_and_null_for_empty(tmp_path, capsys):
    """stdout 三格都出一行(空格也出 n=0),n 三格之和 == 样本数,
    axis_pages 每查 ≤ 1,有样本的格缺页每查为有限数,没样本的格机读件
    写 null(review-2289-r1 P2-2),--json 能 json.load。"""
    bdir, out, _sources = _make_read_side_table(tmp_path)
    jpath = tmp_path / "bench.json"
    argv = ["bench", "--table", str(out), "--n", "500", "--rounds", "2",
            "--seed", "2221", "--json", str(jpath)]
    assert proto_merged.main(argv) == 0
    lines = [ln for ln in capsys.readouterr().out.splitlines()
             if ln.startswith("proto-merged: bench table=")
             and "cell=" in ln]
    assert len(lines) == 3
    res = json.loads(jpath.read_text(encoding="utf-8"))
    # 空格支必须真跑到:夹具 + 种子 2221 + n=500 下恰好一个格为空,
    # None 改回 0.0(变异)由下面的 null 断言接住(review-2289-r2 P3-2)
    assert any(res["cells"][c]["n"] == 0 for c in ("miss", "few", "many"))
    total = 0
    row = {ln.split("cell=")[1].split()[0]: ln for ln in lines}
    for c in ("miss", "few", "many"):
        cell = res["cells"][c]
        total += cell["n"]
        if cell["n"] == 0:
            for k in ("hot_p50_us", "hot_p95_us", "hot_mean_us",
                      "cold_p50_us", "cold_p95_us", "cold_majflt_per_query"):
                assert cell[k] is None, f"{c}.{k} must be null for n=0"
            assert "=nan" in row[c], f"stdout cell={c} must print nan for n=0"
        else:
            assert math.isfinite(cell["hot_majflt_per_query"])
            assert math.isfinite(cell["cold_majflt_per_query"])
            assert math.isfinite(cell["hot_p50_us"])
            assert math.isfinite(cell["cold_p50_us"])
    assert total == 500
    assert res["axis_pages_per_query"] <= 1.000001
    for c, ln in row.items():
        assert f"n={res['cells'][c]['n']} " in ln


# ── T13a:v6 写侧(synth 轴 / 切桶 / build) ─────────────────────

def _src_v6(name, triples):
    """triples: (st_hi, st_lo, en_hi, en_lo) 元组序列 → v6 SourceRecords。"""
    st = np.array([t[0] for t in triples], dtype=np.uint64)
    st_lo = np.array([t[1] for t in triples], dtype=np.uint64)
    en = np.array([t[2] for t in triples], dtype=np.uint64)
    en_lo = np.array([t[3] for t in triples], dtype=np.uint64)
    return proto_merged.SourceRecords(
        name=name, st=st, en=en, category=None,
        is_threat=False, is_private=False, epoch_label="1",
        st_lo=st_lo, en_lo=en_lo)


def _v6_axis_bruteforce(sources):
    """独立参照:轴点 = 全部起点 ∪(终点+1 不回绕者),Python 整数去重计数。"""
    pts = set()
    mask = (1 << 64) - 1
    for s in sources:
        for sh, sl, eh, el in zip(s.st.tolist(), s.st_lo.tolist(),
                                  s.en.tolist(), s.en_lo.tolist()):
            pts.add((sh << 64) | sl)
            e1h, e1l = eh, el + 1
            if e1l > mask:
                e1h, e1l = eh + 1, 0
            if e1h > mask:  # F1 回绕:轴尾闭区间,不造合成轴尾点
                continue
            pts.add((e1h << 64) | e1l)
    return len(pts)


def test_v6_count_axis_points_dedup_wrap_and_jitter_keeps_hi():
    mask = (1 << 64) - 1
    a = _src_v6("a", [
        (0x20, 0, 0x20, 100),            # 与 b 首条同起点 → 去重
        (0x20, 200, mask, mask),         # F1 回绕终点
    ])
    b = _src_v6("b", [
        (0x20, 0, 0x21, 5),
        (0x3f, mask - 10, mask, 9),      # 终点 +1 进位不回绕(hi+1)
    ])
    sources = [a, b]
    assert proto_merged.count_axis_points(sources, 128) == \
        _v6_axis_bruteforce(sources)
    # jitter:hi 全保持,lo 只平移不进位,条数精确(replicate 按 n_sources 分
    # 配副本:2 源 × 每源 2 份 = 4 条,name = <源>__c<份>)
    rep = list(proto_merged.replicate(sources, 4, "jitter", 2221, 2))
    assert len(rep) == 4
    assert [r.name for r in rep] == ["a__c00", "a__c01", "b__c00", "b__c01"]
    for base in sources:
        for jit in (r for r in rep if r.name.startswith(base.name + "__")):
            assert np.array_equal(jit.st, base.st)          # hi 不动
            assert np.all(jit.st_lo <= base.st_lo)          # 只向左平移
            assert np.all(jit.en_lo >= base.en_lo)          # 终点向右平移
    axis = proto_merged.count_axis_points(rep, 128)
    assert axis == _v6_axis_bruteforce(rep)
    assert axis >= proto_merged.count_axis_points(sources, 128)


def test_v6_buckets_roundtrip_and_34byte_records(tmp_path):
    mask = (1 << 64) - 1
    b = 1 << 56  # 桶基址:bucket = hi >> 56,hi = 桶号<<56 + 桶内偏移
    sources = [
        _src_v6("a", [(b * 0x20 + 0x100, 0, b * 0x20 + 0x9000, 7),   # 单桶
                      (b * 0x2f + 0xffff0000, 0, b * 0x31 + 5, 0)]),  # 跨 3 桶
        _src_v6("b", [(mask, mask, mask, mask),         # 末桶 + F1 回绕终点
                      (b * 0x20, 0, b * 0x20 + 0xff, 0)]),
    ]
    stats = proto_merged.write_buckets(sources, tmp_path, family="v6")
    assert stats.records == 4
    assert stats.split_records == 1 + 3 + 1 + 1
    assert stats.bytes_ == stats.split_records * 34
    bdir = tmp_path / "buckets"
    # 桶号 = hi >> 56,b 名十进制(与 v4 的 b%04d.u32 同格式);0x20 即 32、0x2f 即 47
    files = sorted(p.name for p in bdir.glob("b*.v6"))
    assert files == ["b0032.v6", "b0047.v6", "b0048.v6", "b0049.v6",
                     "b0255.v6"]
    # 逐桶回读:每条 34 B、桶号一致、起终裁边符合预期行集合
    expect = {
        32: {(b * 0x20 + 0x100, 0, b * 0x20 + 0x9000, 7, 0),
             (b * 0x20, 0, b * 0x20 + 0xff, 0, 1)},
        47: {(b * 0x2f + 0xffff0000, 0, b * 0x30 - 1, mask, 0)},  # 裁剪到桶尾
        48: {(b * 0x30, 0, b * 0x31 - 1, mask, 0)},  # 裁剪到桶尾
        49: {(b * 0x31, 0, b * 0x31 + 5, 0, 0)},
        255: {(mask, mask, mask, mask, 1)},
    }
    for fn in files:
        bk = int(fn[1:5])                     # 桶名十进制
        rec = np.fromfile(bdir / fn, dtype=proto_merged._DT_REC_V6)
        assert rec.itemsize == 34
        assert ((rec["sh"] >> np.uint64(56)) == bk).all()
        assert ((rec["eh"] >> np.uint64(56)) == bk).all()
        got = set(map(tuple, rec.tolist()))
        assert got == expect[bk]


def test_v6_build_wrapped_tail_sparse_sentinel_and_nseg(tmp_path):
    mask = (1 << 64) - 1
    sources = [
        _src_v6("a", [(0x20, 0x100, 0x20, 0x9000),
                      (0x2f, 0xffff0000, mask, mask)]),   # F1 回绕终点
        _src_v6("b", [(0x20, 0, 0x21, 5)]),
    ]
    bstat = proto_merged.write_buckets(sources, tmp_path, family="v6")
    bstat2, n_items = proto_merged.build_table_v6(
        tmp_path, tmp_path / "tbl", [], n_buckets_bits=8)
    out = tmp_path / "tbl"
    meta = json.loads((out / "meta.json").read_text(encoding="utf-8"))
    assert meta["family"] == "v6"
    assert meta["axis_format"] == "hi-lo-u64"
    assert meta["sparse_entry_bytes"] == 24
    assert meta["bucket_record"] == "<QQQQH"
    # nseg = 段轴点数(独立参照同口径):真实轴点之外,跨桶记录被桶裁剪出的
    # 尾桶/中间桶伪起点(桶基址)也算轴点——与 v4 build_table 同语义
    # (实测:v4 一条跨 33 桶记录产出 34 个轴点,T12 v4 equiv 与生产 diff=0)
    mask = (1 << 64) - 1
    pts = set()
    for s in sources:
        for sh, sl, eh, el in zip(s.st.tolist(), s.st_lo.tolist(),
                                  s.en.tolist(), s.en_lo.tolist()):
            pts.add((sh, sl))
            if (eh, el) != (mask, mask):            # en+1 非 F1 回绕者进轴
                lo1 = el + 1
                pts.add((eh + (lo1 > mask), lo1 & mask))
            if not (sh == mask and sl == mask):     # 后续桶的裁剪伪起点
                for bb in range((sh >> 56) + 1, (eh >> 56) + 1):
                    pts.add((bb << 56, 0))
    nseg = len(pts)
    assert bstat2.nseg == nseg
    hi = np.fromfile(out / "starts.hi.u64", dtype="<u8")
    lo = np.fromfile(out / "starts.lo.u64", dtype="<u8")
    assert len(hi) == len(lo) == nseg
    assert list(zip(hi.tolist(), lo.tolist())) == \
        sorted(zip(hi.tolist(), lo.tolist()))            # 段轴升序
    # F1:轴上没有 2^128−1 的合成轴尾点
    assert not ((hi == mask) & (lo == mask)).any()
    # sparse.idx:24 B 一项,末项哨兵 (0, 0, nseg, 0)
    sparse = np.fromfile(out / "sparse.idx", dtype=proto_merged._DT_SPARSE_V6)
    pages = (nseg - 1) // 1024 + 1
    assert n_items == pages + 1
    assert (out / "sparse.idx").stat().st_size == 24 * (pages + 1)
    assert tuple(sparse[-1].tolist()) == (0, 0, nseg, 0)
    assert (out / "starts.u32").exists() is False        # v6 不写 v4 文件名


# ── T13b:v6 读侧(MergedTableV6 + query / verify / equiv / bench)──────

def _build_v6_table(tmp_path, sources, dense=()):
    """写侧两遍跑完,返回表目录路径。"""
    proto_merged.write_buckets(sources, tmp_path, family="v6")
    stats, _ = proto_merged.build_table_v6(
        tmp_path, tmp_path / "tbl", list(dense) or
        [s.name for s in sources], n_buckets_bits=8)
    return tmp_path / "tbl"


def test_v6_read_side_locate_members_match_bruteforce(tmp_path):
    # OCR 2292 第一轮评论 1(f0ae5cde 修)的读侧端到端:locates/members 对 Python 区间覆盖独立参照;
    # 含 F1 回绕尾段、hi 相同 lo 不同的相邻段、首段之前的地址
    b = 1 << 56
    mask = (1 << 64) - 1
    sources = [
        _src_v6("a", [(b * 0x20, 0, b * 0x20 + 0x4000, 0)]),
        _src_v6("b", [(b * 0x20 + 0x100, 0, b * 0x21 + 0x200, 7)]),
        _src_v6("c", [(b * 0x30, 0, mask, mask)]),  # F1 回绕涂轴尾
        # 同 hi 不同 lo 的相邻段(d 起点 lo=0x2000,夹在 a 起点与
        # a 终点之间,页内二分必须比字典序 (hi, lo),只比 hi 会错到
        # d 的终点段)
        _src_v6("d", [(b * 0x20, 0x2000, b * 0x20, 0x3000)]),
    ]
    out = _build_v6_table(tmp_path, sources)
    mt = proto_merged.MergedTableV6(out)
    try:
        recs = {0: [((b * 0x20) << 64, ((b * 0x20 + 0x4000) << 64) + 1)],
                1: [(((b * 0x20 + 0x100) << 64),
                     ((b * 0x21 + 0x200) << 64) + 8)],
                2: [((b * 0x30) << 64, 1 << 128)],
                3: [(((b * 0x20) << 64) + 0x2000,
                     ((b * 0x20) << 64) + 0x3001)]}
        def brute(addr):
            return sorted(src.name for i, src in enumerate(sources)
                          if any(lo <= addr < hi for lo, hi in recs[i]))
        axis = list(zip(mt._starts_hi.tolist(), mt._starts_lo.tolist()))
        pts: set[int] = set()
        for k, (h, l) in enumerate(axis):
            pts.add((h << 64) | l)
            nxt = ((axis[k + 1][0] << 64) | axis[k + 1][1]
                   if k + 1 < len(axis) else 1 << 128)
            pts.add(((h << 64) | l + (nxt - ((h << 64) | l)) // 2))
        rng = random.Random(2288)
        for _ in range(2000):
            pts.add(rng.randrange(1, 1 << 128))
        pts.add(0)  # 首段之前
        pts.add((1 << 128) - 1)  # F1 轴尾
        diff = 0
        for p in sorted(pts):
            got = mt.member_names(p)
            if got != brute(p):
                diff += 1
                if diff <= 5:
                    print(f"addr={hex(p)} got={got}", file=sys.stderr)
        assert diff == 0, f"member mismatch {diff}/{len(pts)}"
        assert mt.locate(0) is None  # 首段 (b*0x20<<64) 之前
        assert mt.axis_pages_read > 0
    finally:
        mt.close()


def test_v6_verify_ok_and_red_on_corruption(tmp_path):
    b = 1 << 56
    sources = [_src_v6("a", [(b * 0x20, 0, b * 0x20 + 0x4000, 0)]),
               _src_v6("b", [(b * 0x20 + 0x100, 0, b * 0x21 + 0x200, 7)])]
    proto_merged.write_buckets(sources, tmp_path, family="v6")
    rc = proto_merged.main(["build", "--buckets", str(tmp_path),
                            "--out", str(tmp_path / "tbl"),
                            "--family", "v6"])
    assert rc == 0
    rc = proto_merged.main(["verify", "--table", str(tmp_path / "tbl"),
                            "--buckets", str(tmp_path), "--family", "v6",
                            "--sample", "500"])
    assert rc == 0
    # 变异:翻一个成员字节 → 摘要失配退 1
    mpath = tmp_path / "tbl" / "members.u16"
    data = bytearray(mpath.read_bytes())
    data[0] ^= 0xFF
    mpath.write_bytes(bytes(data))
    rc = proto_merged.main(["verify", "--table", str(tmp_path / "tbl"),
                            "--buckets", str(tmp_path), "--family", "v6",
                            "--sample", "500"])
    assert rc == 1


# ── 格式 3 verify(cmd_verify face 分支;T39 一审 P2-B)────────────


def _make_face_table(tmp_path, family, dense=None):
    """原型 format-2 三件(小表)→ write_member_face 出成员面 → 删成员
    三件 → meta format=3 + 按登记处重算 digest(过渡期目录里 sbloom.bin
    暂留但不在 digest 名单)。返回 (表目录, 桶目录)。两个源:段上成员
    集合有 {a} / {b} / {a,b} 三种,行字典 ≥ 2 行且存在单源行
    (seg_mismatch 变异用)。"""
    import numpy as np

    from ipdb import _memberface
    from ipdb._segtable import _FORMAT3_FILES, _FORMAT3_FILES_V6
    b = 1 << 56
    if family == "v6":
        sources = [_src_v6("a", [(b * 0x20, 0, b * 0x20 + 0x4000, 0)]),
                   _src_v6("b", [(b * 0x20 + 0x100, 0, b * 0x20 + 0x200, 0)])]
        extra = ["--family", "v6"]
    else:
        sources = [_src("a", [(0x20, 0x4000)]), _src("b", [(0x100, 0x200)])]
        extra = []
    bdir = tmp_path / "bkt"
    proto_merged.write_buckets(sources, bdir, family=family)
    out = tmp_path / "tbl"
    if dense is not None:  # 三审 OCR-2334-1:密集源夹具(nb_dense > 0)
        extra += ["--dense-names", dense]
    assert proto_merged.main(["build", "--buckets", str(bdir),
                              "--out", str(out)] + extra) == 0
    # T41 删了 transcode 子命令(Q2 裁):夹具直接调 write_member_face
    # 从原型 format-2 三件产成员面,再删三件
    tseg = np.fromfile(out / "tseg.u32", dtype="<u4")
    toff = np.fromfile(out / "toff.u32", dtype="<u4")
    members = np.fromfile(out / "members.u16", dtype="<u2")
    nseg = int(json.loads((out / "meta.json").read_text(encoding="utf-8"))["nseg"])
    _memberface.write_member_face(tseg, toff, members, nseg, out)
    for f in ("members.u16", "tseg.u32", "toff.u32"):
        (out / f).unlink()
    meta = json.loads((out / "meta.json").read_text(encoding="utf-8"))
    meta["format"] = 3
    files = _FORMAT3_FILES_V6 if family == "v6" else _FORMAT3_FILES
    meta["content_digest"] = proto_merged.content_digest(out, files)
    (out / "meta.json").write_text(json.dumps(meta, ensure_ascii=False),
                                   encoding="utf-8")
    return out, bdir


def _face_verify_args(out, bdir, family):
    extra = ["--family", family] if family == "v6" else []
    return (["verify", "--table", str(out), "--buckets", str(bdir),
             "--sample", "100000"] + extra)


def _rewrite_meta(out, mut):
    meta = json.loads((out / "meta.json").read_text(encoding="utf-8"))
    mut(meta)
    (out / "meta.json").write_text(json.dumps(meta, ensure_ascii=False),
                                   encoding="utf-8")


@pytest.mark.parametrize("family", ["v4", "v6"])
def test_verify_format3_face_ok_then_structure_red(tmp_path, capsys, family):
    out, bdir = _make_face_table(tmp_path, family)
    capsys.readouterr()
    rc = proto_merged.main(_face_verify_args(out, bdir, family))
    assert rc == 0
    assert "face=1" in capsys.readouterr().out
    # meta n_tseg 虚报 +1 → popcount 核对红(变异把 popcount 核对删掉则此例转绿)
    _rewrite_meta(out, lambda m: m.__setitem__("n_tseg", m["n_tseg"] + 1))
    capsys.readouterr()
    rc = proto_merged.main(_face_verify_args(out, bdir, family))
    assert rc == 1
    assert "verify structure" in capsys.readouterr().err
    # meta n_members 虚报 +1(同时把 n_tseg 改回去,单独打这条核对;
    # 变异把核对删掉则此例转绿)
    def _bump_n_members(m):
        m["n_members"] += 1
        m["n_tseg"] -= 1
    _rewrite_meta(out, _bump_n_members)
    capsys.readouterr()
    rc = proto_merged.main(_face_verify_args(out, bdir, family))
    assert rc == 1
    assert "verify structure" in capsys.readouterr().err


@pytest.mark.parametrize("family", ["v4", "v6"])
def test_verify_format3_row_content_red_is_seg_mismatch(tmp_path, capsys, family):
    out, bdir = _make_face_table(tmp_path, family)
    from ipdb._segtable import _FORMAT3_FILES, _FORMAT3_FILES_V6
    # 改行字典里一条单源行的来源号字节(等长改写,长度与计数不变):
    # 该行映射的段成员表变 → 对拍 seg_mismatch,结构自证仍绿
    roff = np.fromfile(out / "rows.off", dtype="<u4")
    data = bytearray((out / "rows.bin").read_bytes())
    flipped = False
    for r in range(len(roff) - 1):
        pos = int(roff[r])
        if data[pos] == 1 and data[pos + 1] != 1:  # k=1 的单源行,来源号 != 1
            data[pos + 1] = 1
            flipped = True
            break
    assert flipped, "夹具应有 k=1 且来源号 != 1 的行"
    (out / "rows.bin").write_bytes(bytes(data))
    meta = json.loads((out / "meta.json").read_text(encoding="utf-8"))
    files = _FORMAT3_FILES_V6 if family == "v6" else _FORMAT3_FILES
    meta["content_digest"] = proto_merged.content_digest(out, files)
    (out / "meta.json").write_text(json.dumps(meta, ensure_ascii=False),
                                   encoding="utf-8")
    capsys.readouterr()
    rc = proto_merged.main(_face_verify_args(out, bdir, family))
    assert rc == 1
    assert "seg_mismatch=" in capsys.readouterr().err


def test_verify_format3_empty_off_file_is_structure_error(tmp_path, capsys):
    # rows.off 截成 0 字节 → 干净的 structure 行,不回溯(一审 P3-B)
    out, bdir = _make_face_table(tmp_path, "v4")
    from ipdb._segtable import _FORMAT3_FILES
    (out / "rows.off").write_bytes(b"")
    meta = json.loads((out / "meta.json").read_text(encoding="utf-8"))
    meta["content_digest"] = proto_merged.content_digest(out, _FORMAT3_FILES)
    (out / "meta.json").write_text(json.dumps(meta, ensure_ascii=False),
                                   encoding="utf-8")
    capsys.readouterr()
    rc = proto_merged.main(_face_verify_args(out, bdir, "v4"))
    assert rc == 1
    assert "verify structure" in capsys.readouterr().err


@pytest.mark.parametrize("family", ["v4", "v6"])
@pytest.mark.parametrize("victim",
                         ["strec.bin", "rows.bin", "rows.off", "blk.off"])
def test_verify_format3_meta3_but_face_files_missing(tmp_path, capsys,
                                                     family, victim):
    # meta.format=3 但成员面缺件 → 结构错,不靠文件嗅探(一审 P3-A);
    # 四件各缺一次(二审 P3-A:守卫按登记处名单逐件嗅探,缺 rows.off /
    # blk.off 也进守卫文案而不是裸 FileNotFoundError)
    out, bdir = _make_face_table(tmp_path, family)
    (out / victim).unlink()
    capsys.readouterr()
    rc = proto_merged.main(_face_verify_args(out, bdir, family))
    assert rc == 1
    err = capsys.readouterr().err
    assert "缺文件" in err
    assert victim in err


def test_v6_equiv_against_production_view(tmp_path, monkeypatch):
    # equiv v6 管道:抽样(随机 128 位 / 桶记录中点 / 每源首条)对拍;
    # 生产段表用替身实现(真库要 LMDB 纪元,由 #2288 读数 PR 用真表对拍)
    from ipdb import _segtable
    b = 1 << 56
    sources = [_src_v6("a", [(b * 0x20, 0, b * 0x20 + 0x4000, 0)]),
               _src_v6("b", [(b * 0x20 + 0x100, 0, b * 0x21 + 0x200, 7)])]
    proto_merged.write_buckets(sources, tmp_path, family="v6")
    out = _build_v6_table(tmp_path / "bkt", sources)

    class FakeView:
        names = ["a", "b"]

        def members(self, addr):
            rngs = (((b * 0x20) << 64, ((b * 0x20 + 0x4000) << 64) + 1),
                    (((b * 0x20 + 0x100) << 64,
                      ((b * 0x21 + 0x200) << 64) + 8)))
            got = {n for i, n in enumerate(("a", "b"))
                   if any(lo <= addr < hi for lo, hi in (rngs[i],))}
            return sorted(got)

    monkeypatch.setattr(_segtable, "load",
                        lambda family, root=None: FakeView())
    rc = proto_merged.main(["equiv", "--table", str(out),
                            "--buckets", str(tmp_path / "bkt"),
                            "--data", str(tmp_path), "--family", "v6",
                            "--n-random", "500", "--seed", "2288"])
    assert rc == 0


def test_v6_bench_smoke(tmp_path, capsys):
    b = 1 << 56
    sources = [_src_v6("a", [(b * 0x20, 0, b * 0x20 + 0x4000, 0)]),
               _src_v6("b", [(b * 0x20 + 0x100, 0, b * 0x21 + 0x200, 7)])]
    proto_merged.write_buckets(sources, tmp_path / "bkt", family="v6")
    out = _build_v6_table(tmp_path / "bkt", sources)
    rc = proto_merged.main(["bench", "--table", str(out), "--family", "v6",
                            "--n", "60", "--rounds", "2", "--seed", "2288",
                            "--json", str(tmp_path / "bench.json")])
    assert rc == 0
    j = json.loads((tmp_path / "bench.json").read_text())
    assert set(j["cells"]) == {"miss", "few", "many"}
    assert j["cells"]["miss"]["n"] + j["cells"]["few"]["n"] \
        + j["cells"]["many"]["n"] == 60


def test_v6_query_cli_prints_ipv6(tmp_path, capsys):
    b = 1 << 56
    sources = [_src_v6("a", [(b * 0x20, 0, b * 0x20 + 0x4000, 0)])]
    proto_merged.write_buckets(sources, tmp_path / "bkt", family="v6")
    out = _build_v6_table(tmp_path / "bkt", sources)
    ip = ipaddress.IPv6Address((b * 0x20 + 0x200) << 64)
    rc = proto_merged.main(["query", "--table", str(out), "--family", "v6",
                            "--addr", str(ip), "--count-pages"])
    assert rc == 0
    out_line = capsys.readouterr().out
    assert "members=1 names=a" in out_line and "axis_pages_read=" in out_line


def test_bench_fadvise_evicts_data_files_but_not_bloom(tmp_path, monkeypatch):
    """首次触盘逐出六个数据文件、一次也不碰 sbloom.bin(布隆必驻;
    review-2289-r1 P1-1/OCR-2289-1:逐出名单曾错含布隆)。探针包住
    os.posix_fadvise,按 /proc/self/fd 对回文件名;摘掉 fadvise 调用
    (变异 ②)此测试红。"""
    bdir, out, _sources = _make_read_side_table(tmp_path)
    import os
    calls: list[tuple[str, int]] = []
    real_fadvise = os.posix_fadvise

    def probe(fd, offset, length, advice):
        path = os.readlink(f"/proc/self/fd/{fd}")
        calls.append((os.path.basename(path), advice))
        return real_fadvise(fd, offset, length, advice)

    monkeypatch.setattr(os, "posix_fadvise", probe)
    argv = ["bench", "--table", str(out), "--n", "100",
            "--rounds", "1", "--seed", "2221"]
    assert proto_merged.main(argv) == 0
    evicted = [n for n, a in calls if a == os.POSIX_FADV_DONTNEED]
    # 逐字面对照,不用常量:把 sbloom.bin 加回名单的变异也红
    assert sorted(evicted) == sorted(
        ["starts.u32", "sparse.idx", "enrich.u8", "members.u16",
         "tseg.u32", "toff.u32"]), evicted


def test_v6_segidx_returns_in_input_order(tmp_path):
    # OCR 2292 第一轮评论 1(f0ae5cde 修):_v6_segidx 必须按入参顺序返回(与 np.searchsorted 契约一致);
    # 查询点乱序时若不散回原下标,结果按位错配
    mask = (1 << 64) - 1
    bs_h = np.array([0, 10, 20, mask], dtype=np.uint64)
    bs_l = np.array([0, 0, 0, mask], dtype=np.uint64)
    q_h = np.array([15, 5, 25], dtype=np.uint64)      # 乱序
    q_l = np.array([7, 3, 9], dtype=np.uint64)
    got = proto_merged._v6_segidx(bs_h, bs_l, q_h, q_l)
    want = np.array([2, 1, 3], dtype=np.int64)
    assert got.tolist() == want.tolist()
    # 同键时 start 稳定排在 query 前(side='right')
    got2 = proto_merged._v6_segidx(bs_h, bs_l,
                                   np.array([10, 0], dtype=np.uint64),
                                   np.array([0, 0], dtype=np.uint64))
    assert got2.tolist() == [2, 1]


def test_v6_build_enrich_bitmap_survives_reversed_en_order(tmp_path):
    # OCR 2292 第一轮评论 1(f0ae5cde 修)端到端:两源起点序与终点序相反(b 先开、a 先收),
    # _v6_segidx 不散回原下标时两条记录的 hi 互换 → 位图错
    mask = (1 << 64) - 1
    b = 1 << 56
    sources = [
        _src_v6("a", [(b * 0x20 + 0x100, 0, b * 0x20 + 0x9000, 7)]),
        _src_v6("b", [(b * 0x20, 0, b * 0x21 + 5, 0)]),
    ]
    proto_merged.write_buckets(sources, tmp_path, family="v6")
    stats, _ = proto_merged.build_table_v6(tmp_path, tmp_path / "tbl",
                                           ["a", "b"], n_buckets_bits=8)
    out = tmp_path / "tbl"
    hi = np.fromfile(out / "starts.hi.u64", dtype="<u8")
    lo = np.fromfile(out / "starts.lo.u64", dtype="<u8")
    bm = np.fromfile(out / "enrich.u8", dtype=np.uint8).reshape(-1, 1)
    # 独立参照:轴点 = 全部起点 ∪ 非回绕终点+1,段内覆盖恒定 → 取段起点
    # (h, l) 本身点查即可(128 位整数比较)
    axis = sorted(set((h, l) for h, l in zip(hi.tolist(), lo.tolist())))
    recs = {0: [(b * 0x20 + 0x100, 0, b * 0x20 + 0x9000, 7)],
            1: [(b * 0x20, 0, b * 0x21 + 5, 0)]}
    r128 = {si: [((sh << 64) | sl, ((eh << 64) | el) + 1)
                 for sh, sl, eh, el in rr] for si, rr in recs.items()}

    for k in range(len(axis)):
        h, l = axis[k]
        p = (h << 64) | l
        want = {si for si, rr in r128.items()
                if any(a <= p < z for a, z in rr)}
        gotbits = {d for d in (0, 1) if bm[k, 0] & (1 << d)}
        assert gotbits == want, (k, hex(h), hex(l), gotbits, want)


def test_v6_build_prepends_pending_when_next_bucket_starts_past_it(tmp_path):
    # OCR 2292 第一轮评论 3(f0ae5cde 修):桶尾真终点挂起后,下一桶最小 hi 恰为 pending 但最小 lo
    # 来自另一条记录(min 拼对误判)→ 真轴点被丢;逐行比对要接住
    mask = (1 << 64) - 1
    b = 1 << 56
    sources = [_src_v6("a", [(b * 0x20 + 0x100, 0, b * 0x21 - 1, mask),
                             (b * 0x21, 5, b * 0x21 + 0x10, 0),
                             (b * 0x21 + 8, 0, b * 0x21 + 0x20, 0)])]
    proto_merged.write_buckets(sources, tmp_path, family="v6")
    stats, _ = proto_merged.build_table_v6(tmp_path, tmp_path / "tbl",
                                           [], n_buckets_bits=8)
    hi = np.fromfile(tmp_path / "tbl" / "starts.hi.u64", dtype="<u8")
    lo = np.fromfile(tmp_path / "tbl" / "starts.lo.u64", dtype="<u8")
    pts = set(zip(hi.tolist(), lo.tolist()))
    # 桶尾真终点 (b*0x21, 0) 必须在轴上(记录 1 以 (b*0x21, 5) 开头,
    # min-lo 拼对 (b*0x21, 0) 与 pending 形似,靠它跳过 prepend 就丢点)
    assert (b * 0x21, 0) in pts
    # T13 评审 r1 P1-1(OCR 2292 第二轮评论 1,已复现):prepend 拼接若把
    # u64 轴降成 float64,0x…0101 类非 float64 精确值被舍到 2^9/2^10 粒度;
    # 逐点比对 Python 整数参照,精度降级当场红
    expect = sorted({(b * 0x20 + 0x100, 0),      # r0 起点
                     (b * 0x21, 0),              # pending 挂回
                     (b * 0x21, 5),              # r1 起点
                     (b * 0x21 + 8, 0),          # r2 起点
                     (b * 0x21 + 0x10, 1),       # r1 终点 +1
                     (b * 0x21 + 0x20, 1)})      # r2 终点 +1
    assert pts == set(expect)
    # 轴上的点查得到:起点 (b*0x21+8, 0) 与 en1 点 (b*0x21+0x10, 1) 都落
    # 在某条记录覆盖内(member 非 None;轴点丢了会查成 None/错段)
    mt = proto_merged.MergedTableV6(tmp_path / "tbl")
    try:
        assert mt.member_names(((b * 0x21 + 8) << 64)) == ["a"]
        assert mt.member_names((((b * 0x21 + 0x10) << 64) + 1)) == ["a"]
    finally:
        mt.close()


def test_cli_synth_v6_selfcheck_uses_width_128(tmp_path, monkeypatch):
    # OCR 2292 第一轮评论 2(f0ae5cde 修):synth --family v6 的两处 count_axis_points 必须传 128,
    # 缺省 32 会把 hi 当 u32 位图越界(真实数据)或漏 lo(小值)→ 自检退 1
    mask = (1 << 64) - 1
    v6_base = [_src_v6("a", [(0x20, 0x100, 0x20, 0x9000),
                             (0x2f, 0xffff0000, mask, mask)])]
    monkeypatch.setattr(
        proto_merged, "load_base_sources",
        lambda data_dir, family="v6": v6_base)
    rc = proto_merged.main([
        "synth", "--data", str(tmp_path), "--family", "v6",
        "--n-sources", "3", "--mode", "copy"])
    assert rc == 0


def test_cli_build_rejects_family_bucket_dir_mismatch(tmp_path):
    # OCR 2292 第一轮评论 5(f0ae5cde 修):对 v4 桶目录跑 build --family v6 会 glob 零个桶文件、
    # 静默写出 nseg=0 的表;发现另一族后缀的桶文件必须退 2
    bdir = tmp_path / "b"
    (bdir / "buckets").mkdir(parents=True)
    (bdir / "names.json").write_text(json.dumps(
        [{"name": "a", "base": "a", "epoch_label": "1"}]), encoding="utf-8")
    (bdir / "buckets" / "b0000.u32").write_bytes(b"\x00" * 12)
    rc = proto_merged.main([
        "build", "--buckets", str(bdir), "--out", str(tmp_path / "out"),
        "--family", "v6", "--bucket-bits", "8"])
    assert rc == 2


def test_cli_v6_rejects_buckets_1_exit_2(tmp_path, capsys):
    # T13 评审 r1 P2-1(OCR 2292 第一轮评论 2):bits=0 → shift_hi = 64,
    # u64 越界移位在 numpy 里无定义;v6 必须在解析层退 2,不进写盘
    with pytest.raises(SystemExit) as ei:
        proto_merged.main([
            "bucket", "--data", str(tmp_path), "--out", str(tmp_path / "out"),
            "--family", "v6", "--buckets", "1"])
    assert ei.value.code == 2
    assert "bits=0" in capsys.readouterr().err
    with pytest.raises(SystemExit) as ei:
        proto_merged.main([
            "build", "--buckets", str(tmp_path), "--out", str(tmp_path / "o2"),
            "--family", "v6", "--bucket-bits", "0"])
    assert ei.value.code == 2
    # CLI 之外,直调方也要被护住(写侧两处各有 raise ValueError)
    with pytest.raises(ValueError, match="n_buckets_bits >= 1"):
        proto_merged.write_buckets(
            [_src_v6("a", [(1, 0, 1, 5)])], tmp_path / "wb",
            n_buckets_bits=0, family="v6")
    with pytest.raises(ValueError, match="n_buckets_bits >= 1"):
        proto_merged.build_table_v6(
            tmp_path, tmp_path / "tbl", [], n_buckets_bits=0)


def test_v6_synth_selfcheck_not_a_tautology(tmp_path, monkeypatch):
    # T13 评审 r1 P2-2:count_axis_points(128) 与 _merge_axis_base 的生产
    # 去重必须不同源,否则自检同义反复。变异生产 _v6_merge_base_starts
    # (原 _segtable._merge_v6_starts 同款,T17 删格式 1 后内联到这里)
    # 丢终点事件:base 轴错、count 轴仍对 → synth 自检必须退 1(若两者同源,
    # 变异后两边一起错,rc=0 = 本测试红)
    orig = proto_merged._v6_merge_base_starts

    def broken(st_pts, en_pts):
        return orig(st_pts, en_pts[:len(st_pts) // 2])

    monkeypatch.setattr(proto_merged, "_v6_merge_base_starts", broken)
    mask = (1 << 64) - 1
    v6_base = [_src_v6("a", [(0x20, 0x100, 0x20, 0x9000),
                             (0x2f, 0xffff0000, mask, mask)])]
    monkeypatch.setattr(
        proto_merged, "load_base_sources",
        lambda data_dir, family="v6": v6_base)
    rc = proto_merged.main([
        "synth", "--data", str(tmp_path), "--family", "v6",
        "--n-sources", "3", "--mode", "copy"])
    assert rc == 1


def test_v6_read_side_address_zero_is_a_record_start(tmp_path):
    # T13 评审 r1 P3-6:地址 0 是某条记录起点(此前夹具没有 (0, 0) 起点,
    # 首段之前/首段自身的定位边界没被钉住)
    sources = [_src_v6("a", [(0, 0, 0, 5)]),
               _src_v6("b", [(0, 10, 0x20, 0)])]
    out = _build_v6_table(tmp_path, sources)
    mt = proto_merged.MergedTableV6(out)
    try:
        assert mt.member_names(0) == ["a"]          # 起点 0 本身
        assert mt.member_names(5) == ["a"]          # 终点含端(半开区间内)
        assert mt.member_names(6) == []             # 段间隙
        assert mt.member_names(10) == ["b"]
        assert mt.locate(0) is not None             # 首段之前不存在了
    finally:
        mt.close()


def test_cli_synth_v6_copy_coverage_counts_128(tmp_path, monkeypatch, capsys):
    # OCR-2296-1:copy + coverage < 1 分支漏传 width,v6 缺省 32 位会
    # 分 512 MiB 位图再越界 IndexError(与 OCR 2292 第一轮评论 2 的 width 缺省 32 同款;T13 侧 246df3f6 已同修);钉住 rc=0
    # 且轴点数按 128 位口径。种子 2221,结果确定(当前种子下 90,
    # coverage 1.0 时为 100,仅作参考值),断言写成与同种子同参参照的
    # 等式,免得「传了 width 但 coverage 没生效」的变异体靠 <= 100 存活。
    hi = 0x20 << 56
    small_base = [_src_v6("a", [(hi, i * 10, hi, i * 10 + 5)
                                for i in range(50)])]
    monkeypatch.setattr(
        proto_merged, "load_base_sources",
        lambda data_dir, family="v6": small_base)
    rc = proto_merged.main([
        "synth", "--family", "v6", "--data", str(tmp_path), "--n-sources", "3",
        "--mode", "copy", "--coverage", "0.5"])
    assert rc == 0
    out = capsys.readouterr().out
    axis_base = int(next(l for l in out.splitlines()
                         if "axis_points_base=" in l).split("axis_points_base=")[1].split()[0])
    axis_synth = int(next(l for l in out.splitlines()
                          if "axis_points_synth=" in l).split("axis_points_synth=")[1].split()[0])
    # 128 位口径能算出轴点数(32 位位图会在 bitwise_or.at 越界 / 位图错位);
    # 基源 50 条 → 100 点。synth 走 copy + coverage 0.5 + 缺省种子 2221,
    # 与同种子同参的 replicate 独立参照(_v6_axis_bruteforce)逐点一致,
    # 且 coverage 子集必须真的降点(< axis_base),免得「coverage 未生效」
    # 的变异体靠等于基源点数存活(参照不绑 numpy Generator 的随机流承诺)
    assert axis_base == 100
    assert axis_synth == _v6_axis_bruteforce(
        list(proto_merged.replicate(small_base, 3, "copy", 2221,
                                    coverage=0.5)))
    assert axis_synth < axis_base



@pytest.mark.parametrize("family", ["v4", "v6"])
def test_verify_format3_with_dense_source_is_seg_mismatch_zero(tmp_path, capsys,
                                                               family):
    # 三审 OCR-2334-1:face 模式写侧把密集源滤出成员表(~np.isin),
    # 暴力侧读桶文件不过滤 → nb_dense > 0 时被密集源盖到的抽样段
    # mismatch;face 模式 table_mask 要并上密集源 enrich 位图(读 meta
    # dense_names + enrich.u8,按 idx × nb_dense 切行置位后 OR,
    # v6 格式 2 的 MergedTableV6.members 同款)。期望 mismatch 0。
    out, bdir = _make_face_table(tmp_path, family, dense="a")
    assert json.loads((out / "meta.json").read_text())["nb_dense"] > 0
    capsys.readouterr()
    rc = proto_merged.main(_face_verify_args(out, bdir, family))
    assert rc == 0
    assert "seg_mismatch=0" in capsys.readouterr().out
