"""bench_query_yield 的行为钉子测试(#2221 T33,父票 #2195)。

写法照 scripts/test_bench_family_baseline.py:按路径加载脚本;假注册表走
_load_registry 缝;不碰真数据目录,不起真子进程。
"""
from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest

_SCRIPTS = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location(
    "bench_query_yield", _SCRIPTS / "bench_query_yield.py")
qy = importlib.util.module_from_spec(_spec)
sys.modules.setdefault("bench_query_yield", qy)
_spec.loader.exec_module(qy)


class _CountingRegistry:
    """假注册表:lookup 计数、回 None(样本只有 IP,量的是计时不是结果)。"""

    def __init__(self):
        self.calls = 0

    def lookup(self, ip, allowed=None):
        self.calls += 1
        return None


# ── 1. p95 口径:bqs._percentile 同款(排序后取整下标)────────────

def test_round_stats_has_p95():
    # 20 个已知值:取整下标 int(0.95*20)=19 → 第 20 个(最大 40.0)
    ns = [int(v * 1e6) for v in [1.0 + i for i in range(19)] + [40.0]]
    st = qy._round_stats(ns)
    assert st["p95_ms"] == 40.0
    assert st["n"] == 20
    assert "p50_ms" in st and "p99_ms" in st


# ── 2. 轮循环:活动 done 即停 ─────────────────────────────────────

def test_probe_rounds_stops_when_activity_done():
    reg = _CountingRegistry()
    ips = ["1.2.3.4", "5.6.7.8", "9.10.11.12"]
    flags = iter([False, False, True, True])
    rounds, truncated = qy._probe_rounds(
        reg, ips, activity_done=lambda: next(flags),
        max_min=60, round_gap_s=0, mem=lambda: 1234)
    # 有界断言(防回归:停轮判据一旦失效,这里是 max_min=60 的紧循环,
    # rounds 无限堆、吃 GB 级内存 —— 2027-01-02 五次派发四次 OOM 的根因)
    assert len(rounds) < 10
    assert len(rounds) == 2
    assert reg.calls == 2 * len(ips)
    assert truncated is False
    assert all(r["mem_avail_mb"] == 1234 for r in rounds)
    assert [r["i"] for r in rounds] == [0, 1]


# ── 3. 轮循环:墙钟帽截断 ─────────────────────────────────────────

def test_probe_rounds_truncates_at_cap():
    reg = _CountingRegistry()
    rounds, truncated = qy._probe_rounds(
        reg, ["1.2.3.4"], activity_done=lambda: False,
        max_min=0, round_gap_s=0, mem=lambda: 1)
    assert len(rounds) == 1
    assert truncated is True


# ── 4. 扫描臂:argv 与步调环境 ────────────────────────────────────

def test_scan_activity_argv_and_pace_env():
    argv = qy.scan_argv("/d", "/s", None, 200000, 2)
    joined = " ".join(argv)
    assert "backend/scripts/bench_scan.py" in joined
    # 路径解析回归:必须落在量具自己的仓根(曾解析到 .worktrees/ 上一层,2027-01-02)
    assert Path(argv[1]) == qy._BACKEND / "scripts" / "bench_scan.py"
    assert "--data-dir" in argv and "/d" in argv
    assert "--limit" in argv and "200000" in argv
    env = qy.scan_env(2, {"A": "1"})
    assert env["IP_RADAR_SCAN_PACE_S"] == "2"
    assert env["A"] == "1"
    # 无 limit / 有 asof 的形状
    argv2 = qy.scan_argv("/d", None, 1700000000.0, None, 0)
    assert "--limit" not in argv2 and "--asof" in argv2


# ── 5. 重建臂:argv 与数据目录环境 ────────────────────────────────

def test_rebuild_activity_argv():
    argv, env = qy.rebuild_argv("/d", family="v4", base_env={"B": "2"})
    assert argv == [sys.executable, "-m", "ipdb._segtable",
                    "--family", "v4", "--out", "/d"]
    assert env["IP_RADAR_DATA_DIR"] == "/d"
    assert env["B"] == "2"
    # --rebuild 取值归一:segtable-v4 → --family v4(曾整串透传,2027-01-02)
    assert qy._rebuild_family("segtable-v4") == "v4"
    assert qy._rebuild_family(None) == "v4"
    assert qy._rebuild_family("segtable-v6") == "v6"
    try:
        qy._rebuild_family("bogus")
        raise AssertionError("bogus 应被拒绝")
    except SystemExit:
        pass


# ── 6. 守卫:主检出 backend/data 与 out 在 data 里面都拒绝 ─────────

def test_refuses_main_checkout_data(tmp_path, monkeypatch):
    called = []
    monkeypatch.setattr(qy, "_load_registry",
                        lambda data: called.append(data) or object())
    repo_backend_data = qy._REPO / "backend" / "data"
    with pytest.raises(SystemExit):
        qy.cmd_run(repo_backend_data, tmp_path / "out", arms="idle",
                   seed=1, n_random=1, n_hit=1, round_gap_s=0,
                   idle_rounds=1, max_min=1, scan_pace=0, scan_limit=None,
                   rebuild=None)
    assert called == []
    data = tmp_path / "d"
    data.mkdir()
    with pytest.raises(SystemExit):
        qy.cmd_run(data, data / "out", arms="idle", seed=1, n_random=1,
                   n_hit=1, round_gap_s=0, idle_rounds=1, max_min=1,
                   scan_pace=0, scan_limit=None, rebuild=None)
    assert called == []


# ── 7. 汇总表:列名固定、空载取后 3 轮 ────────────────────────────

def _fake_arm(name, n_rounds):
    return {"arm": name, "truncated": False,
            "activity": {"returncode": 0} if name != "idle" else {},
            "wall_s": 1.0,
            "rounds": [{"i": i, "t_s": float(i), "n": 3,
                        "p50_ms": 1.0 + i, "p95_ms": 2.0 + i,
                        "p99_ms": 3.0, "max_ms": 4.0,
                        "mem_avail_mb": 4000 - i}
                       for i in range(n_rounds)]}


def test_summary_table_columns():
    md = qy._summary_md([_fake_arm("idle", 5), _fake_arm("warm", 3)])
    assert "p95 中位" in md and "p95 最差轮" in md
    assert "MemAvailable 最低 MB" in md
    data_rows = [l for l in md.splitlines()
                 if l.startswith("| ") and "臂" not in l.split("|")[1]
                 and "—" not in l.split("|")[1]]
    assert len(data_rows) == 2
    # 空载臂取后 3 轮的中位:p50s of rounds 2..4 = [3.0, 4.0, 5.0] → 4.0
    idle_row = next(l for l in data_rows if l.startswith("| idle "))
    assert "4.0" in idle_row
