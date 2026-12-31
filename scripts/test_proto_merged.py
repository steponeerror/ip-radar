"""proto_merged 的行为钉子(#2221):复制、边界扰动、段轴点数、CLI 只读。

跑法:cwd=backend(或工作树根跑 pytest scripts)。
"""
import importlib.util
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


def test_load_base_sources_rejects_non_v4_with_value_error():
    # family != "v4" 走 ValueError(cmd_synth 捕获后退 2),不再 raise SystemExit(退 1)
    with pytest.raises(ValueError):
        proto_merged.load_base_sources("/nonexistent", family="v6")


def test_cli_synth_passes_jitter_hosts_to_replicate(tmp_path, monkeypatch, capsys):
    # 漏传 args.jitter_hosts 时 replicate 的缺省 256 顶上,首行照打 jitter_hosts=3、
    # 不等式照成立——只钉输出钉不住参数接线,读数会被打错标签(#2241 二轮评审 P2-2)
    small_base = [_src("a", [(0, 9), (20, 29)]), _src("b", [(100, 109)])]
    monkeypatch.setattr(
        proto_merged, "load_base_sources",
        lambda data_dir, family="v4": small_base)
    seen = {}
    real = proto_merged.replicate

    def record(base, n_sources, mode, seed, jitter_hosts=None):
        seen.update(n_sources=n_sources, mode=mode, seed=seed,
                    jitter_hosts=jitter_hosts)
        return real(base, n_sources, mode, seed, jitter_hosts)

    monkeypatch.setattr(proto_merged, "replicate", record)
    rc = proto_merged.main([
        "synth", "--data", str(tmp_path), "--family", "v4",
        "--n-sources", "7", "--mode", "jitter", "--jitter-hosts", "3",
        "--seed", "2221"])
    assert rc == 0
    assert seen == {"n_sources": 7, "mode": "jitter", "seed": 2221,
                    "jitter_hosts": 3}
