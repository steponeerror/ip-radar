"""bench_members_cap 的行为钉子测试(#2221 T43,父票 #2195)。

写法照 scripts/test_bench_query_yield.py:按路径加载脚本;假表走
_open_table 缝,假活动走 activity 缝,假 runner / evict 走 cmd_run_all 的
同名参数;不碰真数据目录,不起真子进程,不需要 systemd。
"""
from __future__ import annotations

import array
import bisect
import importlib.util
import inspect
import json
import sys
from pathlib import Path

import pytest


_SCRIPTS = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location(
    "bench_members_cap", _SCRIPTS / "bench_members_cap.py")
bcm = importlib.util.module_from_spec(_spec)
sys.modules.setdefault("bench_members_cap", bcm)
_spec.loader.exec_module(bcm)


# ── 夹具:小段轴目录(只有 starts.u32)与全量小夹具目录 ───────────────


def _write_starts(table_dir: Path, nseg: int = 100, step: int = 100) -> None:
    """段 i = [i*step, (i+1)*step),严格递增。"""
    a = array.array("I", [i * step for i in range(nseg)])
    with open(table_dir / "starts.u32", "wb") as f:
        a.tofile(f)


def _mk_fixture(table_dir: Path, data: Path) -> None:
    """run-all 要的文件都在:两份 meta + 两格式的成员面与段轴文件;
    base 数据目录放两份 ptr。"""
    table_dir.mkdir(parents=True, exist_ok=True)
    (table_dir / "meta.json").write_text(
        json.dumps({"format": 3, "nseg": 100, "n_tseg": 60}))
    (table_dir / "meta.format2.json").write_text(
        json.dumps({"format": 2, "nseg": 100, "n_tseg": 60}))
    for name in bcm.MEMBER_FACE_FILES[3] + bcm.MEMBER_FACE_FILES[2] \
            + bcm.AXIS_FILES:
        (table_dir / name).write_bytes(b"")
    data.mkdir(parents=True, exist_ok=True)
    for fam in ("v4", "v6"):
        (data / f"segtable.{fam}.ptr").write_text("segtable.v4.1")


# ── 1. 采样:避开尾段、确定可复现、一半取段起点 ─────────────────────


def test_sample_avoids_tail_and_is_deterministic(tmp_path):
    _write_starts(tmp_path, nseg=100, step=100)
    starts = list(array.array("I", (tmp_path / "starts.u32").read_bytes()))
    n_membered = 60
    a1 = bcm.sample_addrs(tmp_path, n_membered, n=1000, seed=7)
    a2 = bcm.sample_addrs(tmp_path, n_membered, n=1000, seed=7)
    assert a1 == a2
    assert len(a1) == 1000
    start_ok = 0
    for k, addr in enumerate(a1):
        i = bisect.bisect_right(starts, addr) - 1
        assert 0 <= i < n_membered  # 段号 < n_tseg:尾段一个不抽
        assert starts[i] <= addr < starts[i + 1]
        if k % 2 == 0:
            assert addr == starts[i]  # 偶数位恰取段起点
            start_ok += 1
    assert start_ok == 500


# ── 2. 预核:回空的丢掉,补抽到 N,表要关 ───────────────────────────


class _FakeTable:
    def __init__(self, empty):
        self.empty = set(empty)
        self.closed = False

    def members(self, addr):
        return [] if addr in self.empty else ["a", "b", "c"]

    def close(self):
        self.closed = True


def test_verify_sample_drops_empty_and_tops_up(tmp_path, monkeypatch):
    fake = _FakeTable(empty=[3])
    monkeypatch.setattr(bcm, "_open_table", lambda d, fmt: fake)
    addrs = [1, 2, 3]  # 3 回空
    kept, dropped = bcm.verify_sample(tmp_path, addrs, n=4,
                                      resample=lambda k: [5] * k)
    assert dropped == 1
    assert kept == [1, 2, 5, 5]  # 回空的丢了,补抽补到 N(补抽的也过预核)
    assert fake.closed


# ── 3. 探针:三格计数、哨兵、平均成员数 ────────────────────────────


class _SizeTable:
    def __init__(self, size_for):
        self.size_for = dict(size_for)
        self.pages = 0

    def members(self, addr):
        self.pages += 1
        return ["m"] * self.size_for.get(addr, 0)

    def axis_pages_read(self):
        return self.pages

    def member_pages_read(self):
        return self.pages

    def row_pages_read(self):
        return self.pages


def test_table_probe_counts_cells_and_empty():
    tb = _SizeTable({1: 0, 2: 1, 3: 5})
    probe = bcm.TableProbe(tb, {"10.0.0.1": 1, "10.0.0.2": 2, "10.0.0.3": 3})
    for ip in ("10.0.0.1", "10.0.0.2", "10.0.0.3"):
        probe.lookup(ip)
    snap = probe.snapshot()
    assert snap["cells"] == {"miss": 1, "few": 1, "many": 1}
    assert snap["empty_members"] == 1  # 哨兵:回空即计
    assert snap["members_sum"] == 6


# ── 4. run:不在帽下拒跑,且拒在装注册表之前 ────────────────────────


def test_run_refuses_without_cap(tmp_path, monkeypatch):
    monkeypatch.setattr(bcm, "cgroup_dir", lambda: tmp_path)
    monkeypatch.setattr(bcm, "read_cgroup",
                        lambda cg: {"memory_max": "max",
                                    "memory_max_bytes": None,
                                    "memory_swap_max": None,
                                    "memory_stat": {}, "memory_events": {}})
    import bench_query_yield as qy
    loaded = {"n": 0}

    def _boom(data):
        loaded["n"] += 1
        return object()

    monkeypatch.setattr(qy, "_load_registry", _boom)
    rc = bcm.cmd_run("idle", tmp_path, tmp_path, tmp_path, fmt=3,
                     cap_mb=1500, n=10)
    assert rc == 2
    assert loaded["n"] == 0  # 拒跑在装注册表之前
    assert not list(tmp_path.glob("*.json"))


# ── 5. run-all:清页核对不过跳臂,不起 systemd-run ──────────────────


def test_run_all_skips_arm_when_not_evicted(tmp_path, monkeypatch):
    fixture = tmp_path / "table"
    data = tmp_path / "data"
    out = tmp_path / "out"
    _mk_fixture(fixture, data)
    monkeypatch.setattr(bcm, "sample_addrs", lambda *a, **k: [1, 2, 3])
    monkeypatch.setattr(bcm, "verify_sample",
                        lambda *a, **k: ([1, 2, 3], 0))
    monkeypatch.setattr(bcm, "evict_and_check",
                        lambda *a, **k: {"resident_ratio": 0.3,
                                         "fadvise_files": 6})
    calls = {"n": 0}

    def _runner(argv):
        calls["n"] += 1
        return 0, 1.0

    rc = bcm.cmd_run_all(fixture, data, out, n_fmt3=3, preflight=False,
                         runner=_runner)
    assert rc == 1  # 评审 r1 P2-3:全跳不许退 0,调度方要能看出没跑完
    doc = json.loads((out / "run-all.json").read_text())
    assert calls["n"] == 0  # 一臂都没起
    assert doc["arms"] == []
    assert doc["skipped"], "12 个臂都要记 skipped"
    assert all("常驻比" in s["reason"] for s in doc["skipped"])
    assert any(s["spec"] == "idle-f3-c8192" for s in doc["skipped"])


# ── 6. run-all:超预算按固定顺序缩(窗口 180→120 记档)───────────────


def test_run_all_shrinks_window_over_budget(tmp_path, monkeypatch):
    fixture = tmp_path / "table"
    data = tmp_path / "data"
    out = tmp_path / "out"
    _mk_fixture(fixture, data)
    monkeypatch.setattr(bcm, "sample_addrs", lambda *a, **k: [1, 2, 3])
    monkeypatch.setattr(bcm, "verify_sample",
                        lambda *a, **k: ([1, 2, 3], 0))
    monkeypatch.setattr(bcm, "evict_and_check",
                        lambda *a, **k: {"resident_ratio": 0.0,
                                         "fadvise_files": 6})

    def _runner(argv):
        unit = next(a for a in argv if a.startswith("--unit="))
        name = unit[len("--unit=t43-"):].rsplit("-", 1)[0]
        wall = 900.0 if name == "rebuild-f3-c1500" else 10.0
        # 真 run 落盘臂 JSON;假 runner 也写,不然 OCR-2343-1 的新退码口径
        # (臂没落盘 = 退 1)会把这条「收缩非失败」测试误红
        (out / f"{name}.json").write_text(json.dumps({"empty_members": 0}))
        return 0, wall

    rc = bcm.cmd_run_all(fixture, data, out, n_fmt3=3, preflight=False,
                         runner=_runner, budget_s=900.0, hard_s=100000.0)
    assert rc == 0
    doc = json.loads((out / "run-all.json").read_text())
    shrunk = {(s["spec"], s["what"]) for s in doc["shrunk"]}
    # rebuild-f3 跑到 900 秒跨过预算线 → 余下的重建 / 三件臂窗口全缩 120
    assert ("rebuild-f2-c1500", "window_s->120") in shrunk
    assert ("all-f3-c1500", "window_s->120") in shrunk
    assert ("all-f2-c1500", "window_s->120") in shrunk
    assert doc["stop_reason"] is None  # 缩不是停,硬线才是停
    # 评审 r2 F2:idle-f2 的 wall 是 10 秒(≤ FMT2_IDLE_WALL_S),格式 2 臂
    # 不许自动减半(缩的只许是预算线那几条窗口 / 样本收缩)
    assert all(not s["what"].startswith("auto fmt2") for s in doc["shrunk"])


# ── 6e. run-all:格式 2 自动减半只在 wall_s > 90 时发生(评审 r2 F2)──


def test_run_all_fmt2_auto_halve_only_over_wall_threshold(tmp_path, monkeypatch):
    """评审 r2 F2:格式 2 空载臂 wall_s > 90 才把余下格式 2 臂样本减半
    (任务书 §3.6 原文带条件);wall ≤ 90 不缩。"""
    fixture = tmp_path / "table"
    data = tmp_path / "data"
    out = tmp_path / "out"
    _mk_fixture(fixture, data)
    monkeypatch.setattr(bcm, "sample_addrs", lambda *a, **k: [1, 2, 3])
    monkeypatch.setattr(bcm, "verify_sample",
                        lambda *a, **k: ([1, 2, 3], 0))
    monkeypatch.setattr(bcm, "evict_and_check",
                        lambda *a, **k: {"resident_ratio": 0.0,
                                         "fadvise_files": 6})

    def _runner(argv):
        unit = next(a for a in argv if a.startswith("--unit="))
        name = unit[len("--unit=t43-"):].rsplit("-", 1)[0]
        # idle-f2-c1500 跑 91 秒(> 90):跨过阈值,余下格式 2 臂要减半
        wall = (bcm.FMT2_IDLE_WALL_S + 1.0 if name == "idle-f2-c1500"
                else 1.0)
        (out / f"{name}.json").write_text(json.dumps({"empty_members": 0}))
        return 0, wall

    rc = bcm.cmd_run_all(fixture, data, out, n_fmt3=3, preflight=False,
                         runner=_runner)
    assert rc == 0
    doc = json.loads((out / "run-all.json").read_text())
    autos = [(s["spec"], s["what"]) for s in doc["shrunk"]
             if s["what"].startswith("auto fmt2")]
    assert autos, "wall 91 跨过阈值,格式 2 臂要记自动减半"
    assert all("-f2-" in spec for spec, _ in autos)  # 只减格式 2,不动格式 3
    warm2 = next(r for r in doc["arms"] if r["spec"] == "warm-f2-c1500")
    assert warm2["n"] == 1000  # 2000 → 1000


# ── 6f. run-all:重跑成功后行顶层 empty_members 同步成新值(评审 r2 F7)─


def test_run_all_rerun_success_syncs_top_level_empty_members(tmp_path, monkeypatch):
    fixture = tmp_path / "table"
    data = tmp_path / "data"
    out = tmp_path / "out"
    _mk_fixture(fixture, data)
    monkeypatch.setattr(bcm, "sample_addrs", lambda *a, **k: [1, 2, 3])
    monkeypatch.setattr(bcm, "verify_sample",
                        lambda *a, **k: ([1, 2, 3], 0))
    monkeypatch.setattr(bcm, "evict_and_check",
                        lambda *a, **k: {"resident_ratio": 0.0,
                                         "fadvise_files": 6})
    empties = [1, 0]  # 首跑哨兵响 1 次,重跑干净

    def _runner(argv):
        unit = next(a for a in argv if a.startswith("--unit="))
        base = unit[len("--unit=t43-"):]
        # 重跑 unit 带 -r- 序号(如 t43-idle-f3-c8192-r-2),先拆掉
        name = (base.rsplit("-r-", 1)[0] if "-r-" in base
                else base.rsplit("-", 1)[0])
        value = empties.pop(0) if empties else 0  # 余下臂都干净
        (out / f"{name}.json").write_text(
            json.dumps({"empty_members": value}))
        return 0, 1.0

    rc = bcm.cmd_run_all(fixture, data, out, n_fmt3=3, preflight=False,
                         runner=_runner)
    assert rc == 0
    doc = json.loads((out / "run-all.json").read_text())
    row = doc["arms"][0]
    assert row["empty_members"] == 0  # 顶层同步成重跑的新值
    assert row["rerun"]["empty_members"] == 0
    assert doc["stop_reason"] is None


# ── 6b. _shrink_specs 目标值幂等:二次调用不再减半(评审 r1 P2-1)─────


def test_shrink_specs_idempotent_targets():
    specs = [
        {"arm": "rebuild", "fmt": 3, "cap_mb": bcm.CAP_MAIN, "n": 100_000,
         "window_s": 180.0},
        {"arm": "all", "fmt": 3, "cap_mb": bcm.CAP_MAIN, "n": 100_000,
         "window_s": 180.0},
        {"arm": "all", "fmt": 2, "cap_mb": bcm.CAP_MAIN, "n": 8_000},
    ]
    shrunk: list[dict] = []
    once = bcm._shrink_specs(specs, shrunk)
    assert [s["n"] for s in once] == [50_000, 50_000, 1_000]  # 一步到位
    assert all(s["window_s"] == 120.0 for s in once[:2])
    assert len(shrunk) == 5  # 2 窗口 + 3 n,一次收缩记满
    twice = bcm._shrink_specs(once, shrunk)
    assert [s["n"] for s in twice] == [50_000, 50_000, 1_000]
    assert len(shrunk) == 5  # 二次调用零新增(原实现每过一臂连着减半再记 3 条)


# ── 6c. run-all:探针被杀(无臂 JSON)行记 oom_kill null + 取证途径 ──


def test_run_all_oom_row_notes_scope_gone(tmp_path, monkeypatch):
    fixture = tmp_path / "table"
    data = tmp_path / "data"
    out = tmp_path / "out"
    _mk_fixture(fixture, data)
    monkeypatch.setattr(bcm, "sample_addrs", lambda *a, **k: [1, 2, 3])
    monkeypatch.setattr(bcm, "verify_sample",
                        lambda *a, **k: ([1, 2, 3], 0))
    monkeypatch.setattr(bcm, "evict_and_check",
                        lambda *a, **k: {"resident_ratio": 0.0,
                                         "fadvise_files": 6})

    def _runner(argv):
        return 137, 1.0  # OOM 杀典型退码;scope 退了,臂 JSON 没写出来

    rc = bcm.cmd_run_all(fixture, data, out, n_fmt3=3, preflight=False,
                         runner=_runner)
    assert rc == 1  # OCR-2343-1:臂 JSON 没落盘也不许退 0,调度方要能看出没跑完
    doc = json.loads((out / "run-all.json").read_text())
    row = doc["arms"][0]
    assert row["json_written"] is False
    assert row["oom_kill"] is None  # scope 已退,cgroup 读不到,写明 null
    assert "scope 已退" in row["note"]
    assert "journalctl" in row["note"]


# ── 6d. 守卫:pgrep 之外的错不许静默放行(评审 r1 P2-6)────────────


def test_data_dir_guard_does_not_swallow_unexpected_errors(tmp_path, monkeypatch):
    fixture = tmp_path / "table"
    data = tmp_path / "data"
    out = tmp_path / "out"
    _mk_fixture(fixture, data)
    real_run = bcm.subprocess.run

    def _boom(*a, **k):
        if a and a[0] and a[0][0] == "pgrep":
            raise ValueError("pgrep 之外的错不许吞(祖先链算错要响)")
        return real_run(*a, **k)

    monkeypatch.setattr(bcm.subprocess, "run", _boom)
    # 臂机器缝全关掉(runner / evict):别让后面环节的偶发异常(如 mmap)
    # 顶替守卫的 ValueError,变异才红得干净(r1 自查,2027-01-02)
    monkeypatch.setattr(bcm, "evict_and_check",
                        lambda *a, **k: {"resident_ratio": 0.3,
                                         "fadvise_files": 6})
    with pytest.raises(ValueError, match="pgrep 之外的错不许吞"):
        bcm.cmd_run_all(fixture, data, out, n_fmt3=3, preflight=False,
                        runner=lambda argv: (0, 1.0))


# ── 7. run:重建臂窗口截断记「窗口」,不是失败 ───────────────────────


class _NeverDoneActivity:
    def start(self):
        pass

    def done(self):
        return False

    def stop(self):
        pass

    def report(self):
        return {"rc": None}


class _OnePageTable:
    def members(self, addr):
        return ["m"]

    def axis_pages_read(self):
        return 0

    def member_pages_read(self):
        return 0

    def row_pages_read(self):
        return 0


def test_rebuild_window_is_not_failure(tmp_path, monkeypatch):
    fixture = tmp_path / "table"
    data = tmp_path / "data"
    out = tmp_path / "out"
    out.mkdir()
    fixture.mkdir()
    for name in bcm.MEMBER_FACE_FILES[3] + bcm.AXIS_FILES:
        (fixture / name).write_bytes(b"")
    a = array.array("I", [0x01020304, 0x05060708, 0x090A0B0C])
    with open(out / bcm.SAMPLE_FILE, "wb") as f:
        a.tofile(f)
    monkeypatch.setattr(bcm, "cgroup_dir", lambda: tmp_path)
    monkeypatch.setattr(bcm, "read_cgroup",
                        lambda cg: {"memory_max": "1572864000",
                                    "memory_max_bytes": 1572864000,
                                    "memory_current_bytes": 0,
                                    "memory_peak_bytes": 0,
                                    "memory_swap_max": "0",
                                    "memory_stat": {}, "memory_events": {}})
    rc = bcm.cmd_run("rebuild", fixture, data, out, fmt=3, cap_mb=1500,
                     n=3, window_s=0.001, round_gap_s=0.0,
                     registry=object(), tb=_OnePageTable(),
                     activity=_NeverDoneActivity())
    assert rc == 0  # 窗口截断不是失败
    doc = json.loads((out / "rebuild-f3-c1500.json").read_text())
    assert doc["truncated_by_window"] is True
    assert "窗口" in bcm._cap_activity_cell(doc)
    assert len(doc["rounds"]) >= 1  # 窗口臂至少探 1 轮
    assert doc["empty_members"] == 0


# ── 7b. 活动格打实际活动耗时,不是名义窗口(评审 r1 P2-2)────────────


def test_cap_activity_cell_reports_activity_wall_s():
    doc = {"truncated_by_window": True, "window_s": 180.0,
           "activity_wall_s": 177.4}
    cell = bcm._cap_activity_cell(doc)
    assert "177" in cell
    assert "180" not in cell


# ── 8. summarize:三张表 + verdict 四布尔(带读数)──────────────────


def _arm_doc(arm, fmt, cap):
    return {
        "schema": bcm.SCHEMA, "kind": "members-cap-arm",
        "arm": arm, "fmt": fmt, "cap_mb": cap,
        "rounds": [
            {"i": 0, "p50_us": 100.0, "p95_us": 200.0,
             "faults_per_query": 2.0, "mem_avail_mb": 8000,
             "resident_after_cold": {"resident_ratio": 0.5}},
            {"i": 1, "p50_us": 12.0, "p95_us": 400.0,
             "faults_per_query": 0.01, "mem_avail_mb": 7900},
            {"i": 2, "p50_us": 10.0, "p95_us": 300.0,
             "faults_per_query": 0.01, "mem_avail_mb": 7800},
        ],
        "resident_ratio_after_cold": 0.97,
        "resident_end": {"resident_ratio": 0.98},
        # 评审 r2 F3:有效性前提三键(作废臂判据要看)
        "empty_members": 0,
        "resident_ratio_before": 0.0,
        "memory_max_bytes": cap * 1024 * 1024,
        "rss_peak_mb": 900.0,
        "cgroup": {"memory_peak_bytes": 1_000_000_000,
                   "memory_events": {"max": 1, "oom_kill": 0}},
        "activity_wall_s": 5.0, "activity": {},
        "truncated_by_window": False, "truncated": False,
    }


def test_summarize_tables_and_verdict(tmp_path):
    (tmp_path / "idle-f3-c1500.json").write_text(
        json.dumps(_arm_doc("idle", 3, 1500)))
    (tmp_path / "warm-f3-c1500.json").write_text(
        json.dumps(_arm_doc("warm", 3, 1500)))
    rc = bcm.cmd_summarize(tmp_path)
    assert rc == 0
    md = (tmp_path / "summary.md").read_text()
    assert md.count("### 表 A") == 1
    assert md.count("### 表 B") == 1
    assert "空载臂并排" in md
    assert md.count("(结论:待填)") == 3  # 每张表下一句,人写
    v = json.loads((tmp_path / "verdict.json").read_text())
    idle = v["arms"]["idle-f3-c1500"]
    assert idle["resident_ratio_after_cold"] == 0.97
    assert idle["resident_ge_95"] is True
    assert idle["faults_per_query_median"] == 0.01
    assert idle["faults_le_0_05"] is True
    assert idle["p95_us_median"] == 350.0  # 热轮 (400 + 300) / 2,冷轮不计
    assert idle["p95_le_500us"] is True
    assert idle["p95_le_150us"] is False  # (b) 线备查
    assert idle["pass_a"] is True
    assert v["a_line_all_pass"] is True
    assert v["missing_arms"] == []


# ── 8b. verdict 缺保温臂:a_line_all_pass 记 null + missing_arms ─────


def test_summarize_verdict_missing_warm_arm(tmp_path):
    """评审 r1 P1:两臂(空载 + 保温)都在才判 all;只剩空载臂(保温臂被
    跳 / 探针被 OOM 杀 / 哨兵两响停)不许报 a_line_all_pass: true。"""
    (tmp_path / "idle-f3-c1500.json").write_text(
        json.dumps(_arm_doc("idle", 3, 1500)))
    assert bcm.cmd_summarize(tmp_path) == 0
    v = json.loads((tmp_path / "verdict.json").read_text())
    assert v["a_line_all_pass"] is None
    assert v["missing_arms"] == [{"arm": "warm-f3-c1500",
                                  "reason": "臂 JSON 不在盘上"}]
    # 臂级布尔照算,只是合判不许报
    assert v["arms"]["idle-f3-c1500"]["pass_a"] is True


# ── 9. run:resident_ratio_before 是开表前的独立读数,不抄冷轮后 ────


def test_resident_before_measured_before_opening_table(tmp_path, monkeypatch):
    """评审 r1 P1:开跑前常驻比必须由 run 进程在开表前真量一次(此刻还没
    碰夹具页缓存);冷轮后的读数只在 extra 里另测,两键来自不同读数。
    冒烟件两键同为 0.9958 就是抄数病的读数。"""
    fixture = tmp_path / "table"
    data = tmp_path / "data"
    out = tmp_path / "out"
    out.mkdir()
    fixture.mkdir()
    for name in bcm.MEMBER_FACE_FILES[3] + bcm.AXIS_FILES:
        (fixture / name).write_bytes(b"")
    a = array.array("I", [0x01020304, 0x05060708])
    with open(out / bcm.SAMPLE_FILE, "wb") as f:
        a.tofile(f)
    monkeypatch.setattr(bcm, "cgroup_dir", lambda: tmp_path)
    monkeypatch.setattr(bcm, "read_cgroup",
                        lambda cg: {"memory_max": "1572864000",
                                    "memory_max_bytes": 1572864000,
                                    "memory_current_bytes": 0,
                                    "memory_peak_bytes": 0,
                                    "memory_swap_max": "0",
                                    "memory_stat": {}, "memory_events": {}})
    calls = {"n": 0}

    def _fake_stats(files):
        calls["n"] += 1
        return {"resident_ratio": 0.0 if calls["n"] == 1 else 0.9}

    monkeypatch.setattr(bcm.bqs, "_resident_stats", _fake_stats)
    rc = bcm.cmd_run("idle", fixture, data, out, fmt=3, cap_mb=1500,
                     n=2, idle_rounds=1, registry=object(),
                     tb=_OnePageTable(), activity=_NeverDoneActivity())
    assert rc == 0
    doc = json.loads((out / "idle-f3-c1500.json").read_text())
    assert calls["n"] >= 3  # 开表前 + 冷轮后(extra)+ 结束,至少三次独立读数
    assert doc["resident_ratio_before"] == 0.0  # 开表前那次
    assert doc["resident_ratio_after_cold"] == 0.9  # 冷轮后那次,不是抄 before


# ── 8c. verdict 跳过作废臂(评审 r2 F3)──────────────────────────


@pytest.mark.parametrize("field,value", [
    ("empty_members", 5),
    ("resident_ratio_before", 0.4),
    ("memory_max_bytes", 1),
])
def test_summarize_verdict_skips_invalid_arm(tmp_path, field, value):
    """评审 r2 F3:作废臂(哨兵响 / 开跑前常驻比非 0 / 帽不符)在盘上时
    不进 a 线判定:a_line_all_pass 为 None,missing_arms 记臂名与原因,
    verdict.arms 不收它。"""
    bad = _arm_doc("idle", 3, 1500)
    bad[field] = value
    (tmp_path / "idle-f3-c1500.json").write_text(json.dumps(bad))
    (tmp_path / "warm-f3-c1500.json").write_text(
        json.dumps(_arm_doc("warm", 3, 1500)))
    assert bcm.cmd_summarize(tmp_path) == 0
    v = json.loads((tmp_path / "verdict.json").read_text())
    assert v["a_line_all_pass"] is None
    assert v["arms"].get("idle-f3-c1500") is None  # 作废臂不进 arms
    assert any(m["arm"] == "idle-f3-c1500" and field in m["reason"]
               for m in v["missing_arms"])
    # 好臂照常算臂级布尔,只是合判不给(同缺臂口径)
    assert v["arms"]["warm-f3-c1500"]["pass_a"] is True


# ── 8d. 常驻比 before 写进各臂 b 记录(评审 r2 F3 顺手项)──────────


def test_verdict_arm_record_carries_resident_ratio_before(tmp_path):
    (tmp_path / "idle-f3-c1500.json").write_text(
        json.dumps(_arm_doc("idle", 3, 1500)))
    assert bcm.cmd_summarize(tmp_path) == 0
    v = json.loads((tmp_path / "verdict.json").read_text())
    assert v["arms"]["idle-f3-c1500"]["resident_ratio_before"] == 0.0


# ── 4b. 每查撞帽读数:events max 读不到记 None,不记 0(评审 r2 F6)─


def test_round_extra_events_max_missing_is_none(monkeypatch):
    monkeypatch.setattr(bcm, "read_cgroup",
                        lambda cg: {"memory_current_bytes": None,
                                    "memory_events": {}})
    monkeypatch.setattr(bcm.bqs, "_resident_stats",
                        lambda files: {"resident_ratio": 0.0})
    tb = _SizeTable({1: 1})
    probe = bcm.TableProbe(tb, {"10.0.0.1": 1})
    probe.lookup("10.0.0.1")  # 计时段内至少一次查询,q ≥ 1
    extra = bcm._round_extra(probe, "/sys/fs/cgroup/fake", [],
                             mem=lambda: 8000)
    entry = extra()
    assert entry["cgroup_events_max"] is None


def test_cap_preflight_probe_strips_cgroup_line():
    # OCR-2343-1(critical):探针里 /proc/self/cgroup 行尾 '\n' 不 strip 会
    # 进 cg 路径,open(cg+'/memory.max') 恒 FileNotFoundError → preflight
    # 恒 False → run-all 恒退 2;钉住探针串必须带 .strip()
    src = inspect.getsource(bcm._cap_preflight)
    assert "].strip();" in src
