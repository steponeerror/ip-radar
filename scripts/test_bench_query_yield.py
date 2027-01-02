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
        max_min=0.02, round_gap_s=0, mem=lambda: 1234)
    # 有界断言(防回归:停轮判据一旦失效,这里是 max_min=0.02 的紧循环,
    # rounds 无限堆、吃 GB 级内存 —— 2027-01-02 五次派发四次 OOM 的根因)
    assert len(rounds) < 10
    assert len(rounds) == 2
    assert reg.calls == 2 * len(ips)
    assert truncated is False
    assert all(r["mem_avail_mb"] == 1234 for r in rounds)
    assert [r["i"] for r in rounds] == [0, 1]


# ── 2b. 轮循环:min_rounds 保温臂补探 ───────────────────────────

def test_probe_rounds_min_rounds_keeps_probing():
    reg = _CountingRegistry()
    # 活动立即 done:没有 min_rounds 就 0 轮;有 min_rounds=3 就探满 3 轮
    rounds, truncated = qy._probe_rounds(
        reg, ["1.2.3.4"], activity_done=lambda: True,
        max_min=0.02, round_gap_s=0, mem=lambda: 1, min_rounds=3)
    assert len(rounds) == 3
    assert truncated is False
    assert reg.calls == 3
    zero, _ = qy._probe_rounds(
        reg, ["1.2.3.4"], activity_done=lambda: True,
        max_min=0.02, round_gap_s=0, mem=lambda: 1)
    assert zero == []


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
    argv = qy.scan_argv("/d", "/s", None, 200000)
    joined = " ".join(argv)
    assert "backend/scripts/bench_scan.py" in joined
    # 路径解析回归:必须落在量具自己的仓根(曾解析到 .worktrees/ 上一层,2027-01-02)
    assert Path(argv[1]) == qy._REPO / "backend" / "scripts" / "bench_scan.py"
    assert "--data-dir" in argv and "/d" in argv
    assert "--limit" in argv and "200000" in argv
    env = qy.scan_env(2, {"A": "1"})
    assert env["IP_RADAR_SCAN_PACE_S"] == "2"
    assert env["A"] == "1"
    # 无 limit / 有 asof 的形状
    argv2 = qy.scan_argv("/d", None, 1700000000.0, None)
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
    with pytest.raises(SystemExit):
        qy._rebuild_family("bogus")


def test_read_segtable_ptr_follows_family(tmp_path):
    """ptr 按族读(评审 P2-A:--rebuild segtable-v6 曾读 v4 的 ptr)。"""
    (tmp_path / "segtable.v6.ptr").write_text("epoch-7\n")
    assert qy._read_segtable_ptr(tmp_path, "v6") == "epoch-7"
    assert qy._read_segtable_ptr(tmp_path, "v4") is None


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


def test_refuses_main_repo_data_from_worktree(tmp_path, monkeypatch):
    """守卫也要拒主检出的 backend/data:工作树里跑时 _REPO 只护自己那份,
    主检出路径经 _main_repo_root 推出一起比(评审 P1-B)。"""
    called = []
    monkeypatch.setattr(qy, "_load_registry",
                        lambda data: called.append(data) or object())
    monkeypatch.setattr(qy, "_main_repo_root", lambda: tmp_path)
    with pytest.raises(SystemExit):
        qy.cmd_run(tmp_path / "backend" / "data", tmp_path / "out",
                   arms="idle", seed=1, n_random=1, n_hit=1, round_gap_s=0,
                   idle_rounds=1, max_min=1, scan_pace=0, scan_limit=None,
                   rebuild=None)
    assert called == []
    # _main_repo_root 返回 None(git 不可用)不误伤:别的目录照过守卫
    monkeypatch.setattr(qy, "_main_repo_root", lambda: None)
    ok_dir = tmp_path / "ok"
    ok_dir.mkdir()
    qy._refuse(ok_dir, tmp_path / "out2")  # 不 SystemExit 即过


def test_main_repo_root_resolves():
    """真 git 环境下 _main_repo_root 指向含 backend/ipdb/_segtable.py 的仓。"""
    root = qy._main_repo_root()
    if root is None:
        pytest.skip("git 不可用")
    assert (root / "backend" / "ipdb" / "_segtable.py").is_file()


# ── 7. 汇总表:列名固定、空载取后 3 轮 ────────────────────────────

def _fake_arm(name, n_rounds):
    return {"arm": name, "truncated": False,
            "activity": {"returncode": 0} if name != "idle" else {},
            "wall_s": 1.0,
            "rounds": [{"i": i, "t_s": float(i), "n": 3,
                        "p50_ms": 1.0 + i, "p95_ms": 2.0 + i,
                        "p99_ms": 3.0, "max_ms": 40.0 - i,
                        "mem_avail_mb": 4000 - i}
                       for i in range(n_rounds)]}


def test_summary_table_columns():
    md = qy._summary_md([_fake_arm("idle", 5), _fake_arm("warm", 3),
                         _fake_arm("all", 2)])
    assert "p95 中位" in md and "p95 最差轮" in md
    assert "MemAvailable 最低 MB" in md
    data_rows = [l for l in md.splitlines()
                 if l.startswith("| ") and "臂" not in l.split("|")[1]
                 and "—" not in l.split("|")[1]]
    assert len(data_rows) == 3
    # 空载臂取后 3 轮的中位:p50s of rounds 2..4 = [3.0, 4.0, 5.0] → 4.0
    idle_row = next(l for l in data_rows if l.startswith("| idle "))
    assert "4.0" in idle_row
    # 同行各列取同一组轮(OCR-2332-3):idle 的 max 列也取后 3 轮
    # max_ms = 40-i,后 3 轮 max = 38.0(全轮 max 是 40.0,取错组就露馅)
    assert "| 38.0 |" in idle_row
    # all 臂嵌套 activity:子臂 rc≠0 要显出来,不能恒 ok(OCR-2332-2)
    all_doc = _fake_arm("all", 2)
    all_doc["activity"] = {"warm": {"started": True},
                           "scan": {"returncode": 0},
                           "rebuild": {"returncode": 2}}
    md2 = qy._summary_md([all_doc])
    assert "rc=2" in md2
    all_ok = _fake_arm("all", 2)
    all_ok["activity"] = {"warm": {"started": True},
                          "scan": {"returncode": 0},
                          "rebuild": {"returncode": 0}}
    assert "| ok |" in qy._summary_md([all_ok])


# ── 12. extra 每轮回调:计时段外恰调一次,返回值并进 entry(T43)────


def test_probe_rounds_extra_once_per_round_outside_timing():
    reg = _CountingRegistry()
    ips = ["1.2.3.4", "5.6.7.8"]
    n_done = {"n": 0}

    def _done():
        n_done["n"] += 1
        return n_done["n"] > 2  # 探 2 轮后停

    seen = []

    def _extra():
        # extra 在每轮计时段之外调用:此刻本轮样本已全部收集完,reg.calls
        # 恰是「已收集的查询样本数」(评审 r1 P2-5:原断言数的是 extra
        # 自己被调几次,extra 挪到计时前照样绿 —— 名不副实,改成数真样本)
        seen.append(reg.calls)
        return {"x": seen[-1]}

    rounds, truncated = qy._probe_rounds(reg, ips, activity_done=_done,
                                         max_min=1.0, round_gap_s=0.0,
                                         mem=lambda: 1.0, extra=_extra)
    assert truncated is False
    assert len(rounds) == 2
    # 第 i 次调用时已收集 i 轮 × 每 ip 一样本 = [len(ips), 2*len(ips)]
    assert seen == [len(ips), 2 * len(ips)]
    assert [r["x"] for r in rounds] == [len(ips), 2 * len(ips)]  # 返回值并进 entry
    assert "p50_ms" in rounds[0]  # 原有计时键不丢
