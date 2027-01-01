"""扫描接段表(#2150 a3 / 工单 #2193):开关 ``IP_RADAR_SEGTABLE=1`` 时
UnitScanner 取证阶段按「表纪元 == 扫描器钉住纪元」跳过非成员源;
开关关时执行路径逐字不变。红线:每一条跳过都必须等价于「问了也空」。

夹具做法沿用 test_segtable_lookup.py 的 seg_env(真源类 + rebuild_lmdb
临时小库 + 进程内 build_family);扫描臂走 open_unit_scanner 全迭代,
点查次数用 open_unit_scanner(probe_counter=…) 参数缝计数(跳过 = 不进
问证)。
"""

from __future__ import annotations

import dataclasses
import logging

import orjson
import pytest

from ipdb import _registry, _scan
from ipdb import _segtable as st
from ipdb._scan import open_unit_scanner
from ipdb._sources import _lmdb


ASOF = 1_765_000_000.0
SOURCES = ("abuseipdb", "blocklist_de", "danmeuk_tor")

EV_A = {"classification_type": "abuse-reports", "verdict": "malicious",
        "reliability": 0.9}
EV_B = {"classification_type": "blacklist", "verdict": "malicious",
        "reliability": 0.8}
EV_T = {"classification_type": "tor", "verdict": "suspicious",
        "reliability": 0.7}

RECORDS = {
    "abuseipdb": [("9.9.9.9", dict(EV_A)), ("5.6.7.8", dict(EV_A)),
                  ("1.0.0.0/16", dict(EV_A))],
    "blocklist_de": [("9.9.9.9", dict(EV_B))],
    "danmeuk_tor": [("9.9.9.9", dict(EV_T))],
}


def _reset_state():
    st._views.clear()
    with st._stale_lock:
        st._stale.clear()
        st._stale_blooms.clear()  # T20: 布隆记录随过期集一起复位
    st._degraded.clear()
    st._degrade_counts.clear()
    st._fullskip_streak.clear()       # #2337 r2:全跳连续计数随降级态一起复位
    st._fullskip_streak_max.clear()
    st._fullskip_info_done.clear()
    st._fullskip_probe_inflight.clear()


def _build_table(root, insts):
    """进程内建 v4 表:先收起读方句柄(py-lmdb 同路径单句柄),建完换回。"""
    for s in insts:
        s._set_reader4(None, False)
        s._set_reader6(None, False)
    try:
        st.build_family("v4", root, sources=st.collect_sources("v4"))
    finally:
        for s in insts:
            s.load()


def _setup(tmp_path, monkeypatch, table_before_tor=False):
    """三源小库 + v4 段表;table_before_tor=True 时表建在 tor 有纪元之前
    (tor 成表外源,永远直问)。"""
    monkeypatch.setenv("IP_RADAR_SEGTABLE", "1")
    monkeypatch.setenv("IP_RADAR_DATA_DIR", str(tmp_path))
    proto = {}
    for s in _registry.sources():
        proto.setdefault(s.name, type(s))
    insts = [proto[n](tmp_path) for n in SOURCES]
    by_name = dict(zip(SOURCES, insts))
    first = ("abuseipdb", "blocklist_de") if table_before_tor else SOURCES
    for name in first:
        _lmdb.rebuild_lmdb(RECORDS[name], by_name[name]._lmdb_base,
                           lambda e, d: e.close())
    _registry.install_sources(insts)
    if table_before_tor:
        _build_table(tmp_path, insts)
        _lmdb.rebuild_lmdb(RECORDS["danmeuk_tor"],
                           by_name["danmeuk_tor"]._lmdb_base,
                           lambda e, d: e.close())
    else:
        _build_table(tmp_path, insts)
    for s in insts:
        s.load()
    _reset_state()
    return tmp_path, insts


def _seg_teardown():
    st._timer_stop.set()
    st._timer_wake.set()
    t = st._timer_thread
    if t is not None:
        t.join(timeout=10)
    st._timer_stop.clear()
    st._timer_wake.clear()
    _reset_state()


@pytest.fixture
def scan_seg_env(tmp_path, monkeypatch):
    yield _setup(tmp_path, monkeypatch)
    _seg_teardown()


def _new_counts() -> dict:
    """问证计数器:#2193 的参数缝(open_unit_scanner(probe_counter=…)),
    键 (源名, 族),值 = 进入问证(未被段表跳过)的次数;不走
    monkeypatch patch 私有名(#557 基线门只许降)。"""
    return {}


def _bump(counts: dict):
    def cb(name, fam):
        counts[(name, fam)] = counts.get((name, fam), 0) + 1
    return cb


def _open_scan(insts, counts=None):
    for s in insts:
        s._set_reader4(None, False)
        s._set_reader6(None, False)
    return open_unit_scanner(sources=insts, asof=ASOF,
                             probe_counter=None if counts is None
                             else _bump(counts))


def _snapshot(sc):
    """一次扫描的确定性快照:单元全字段 + stats(除 timings)+ 钉住纪元。"""
    units = [dataclasses.asdict(u) for u in sc]
    stats = {k: v for k, v in sc.stats.items() if k != "timings"}
    return orjson.dumps(
        {"units": units, "stats": stats,
         "epochs": {k: list(v) for k, v in sc.epochs.items()}},
        option=orjson.OPT_SORT_KEYS,
        default=lambda o: o.decode("utf-8", "replace"))


def _run_arm(monkeypatch, insts, on, counts=None):
    if on:
        monkeypatch.setenv("IP_RADAR_SEGTABLE", "1")
    else:
        monkeypatch.delenv("IP_RADAR_SEGTABLE", raising=False)
    st._views.clear()
    counts = _new_counts() if counts is None else counts
    counts.clear()
    with _open_scan(insts, counts=counts) as sc:
        return _snapshot(sc)


# ---------------------------------------------------------------- 门 ----


def test_switch_off_never_touches_segtable(tmp_path, monkeypatch):
    """开关关:连 get_view 都不许碰(执行路径逐字不变)。"""
    _, insts = _setup(tmp_path, monkeypatch)
    try:
        _run_switch_off(tmp_path, monkeypatch, insts)
    finally:
        _seg_teardown()


def _run_switch_off(tmp_path, monkeypatch, insts):
    monkeypatch.delenv("IP_RADAR_SEGTABLE")
    monkeypatch.setattr(st, "get_view",
                        lambda *a, **k: (_ for _ in ()).throw(
                            AssertionError("switch off must not call get_view")))
    with _open_scan(insts) as sc:
        assert len(list(sc)) == 3


def test_switch_on_probes_members_only(scan_seg_env, monkeypatch):
    """开关开:非成员源的点查次数 = 0(关臂 ≥1);成员源两臂相等;
    两臂产出逐字节相同。"""
    _, insts = scan_seg_env
    off_counts = _new_counts()
    off = _run_arm(monkeypatch, insts, on=False, counts=off_counts)
    # 关臂:三个单元(5.6.7.8 / 9.9.9.9 / 1.0.0.0/16)每个源都问
    assert off_counts[("blocklist_de", 4)] == 3
    assert off_counts[("danmeuk_tor", 4)] == 3
    on_counts = _new_counts()
    on = _run_arm(monkeypatch, insts, on=True, counts=on_counts)
    # 开臂:两源只在成员单元 9.9.9.9 问一次,两个非成员单元整段跳过
    # (缝计数 = 进入问证的次数;红线「跳过 = 问了也空」的直接证据)
    assert on_counts.get(("blocklist_de", 4), 0) == 1
    assert on_counts.get(("danmeuk_tor", 4), 0) == 1
    # 成员源两臂相等(成员单元照问)
    assert on_counts.get(("abuseipdb", 4), 0) \
        == off_counts.get(("abuseipdb", 4), 0)
    assert on == off


def test_table_outer_source_always_asked(tmp_path, monkeypatch):
    """表外源(建表后才加的源,不在 meta 名单)永远直问,点查次数两臂
    相等且 ≥1,产出逐字节相同。"""
    _, insts = _setup(tmp_path, monkeypatch, table_before_tor=True)
    try:
        _run_table_outer(tmp_path, monkeypatch, insts)
    finally:
        _seg_teardown()


def _run_table_outer(tmp_path, monkeypatch, insts):
    st._views.clear()
    view = st.get_view("v4")
    assert view is not None
    assert "danmeuk_tor" not in view.names
    off_counts = _new_counts()
    off = _run_arm(monkeypatch, insts, on=False, counts=off_counts)
    assert off_counts[("danmeuk_tor", 4)] >= 1
    on_counts = _new_counts()
    on = _run_arm(monkeypatch, insts, on=True, counts=on_counts)
    assert on_counts[("danmeuk_tor", 4)] == off_counts[("danmeuk_tor", 4)]
    assert on == off


def test_lagging_table_epoch_direct_ask_then_swap_skips(scan_seg_env,
                                                        monkeypatch):
    """表纪元落后(源已换新纪元、表还是旧纪元):视图纪元 != 钉住纪元
    → 直问(宁少算);表换新追平后新扫描器恢复跳过。"""
    _, insts = scan_seg_env
    by_name = {s.name: s for s in insts}
    # 源原数据先重建一遍:纪元号 +1,内容不变 → 表(meta 里 label=旧纪元)
    # 落后于两臂都将钉住的新纪元(重建放两臂之前,快照 epochs 才逐字节可比)
    _lmdb.rebuild_lmdb(RECORDS["blocklist_de"], by_name["blocklist_de"]._lmdb_base,
                       lambda e, d: e.close())
    by_name["blocklist_de"].load()
    off_counts = _new_counts()
    off = _run_arm(monkeypatch, insts, on=False, counts=off_counts)
    off_n = off_counts[("blocklist_de", 4)]
    assert off_n >= 1
    on_counts = _new_counts()
    on = _run_arm(monkeypatch, insts, on=True, counts=on_counts)
    assert on_counts[("blocklist_de", 4)] == off_n    # 纪元不等 → 直问
    assert on == off
    # 表换新追平 → 新扫描器(钉住纪元 == 表纪元)恢复跳过
    _build_table(_data_root(insts), insts)
    on2_counts = _new_counts()
    _run_arm(monkeypatch, insts, on=True, counts=on2_counts)
    # 恢复跳过:只剩成员单元 9.9.9.9 那一次
    assert on2_counts.get(("blocklist_de", 4), 0) == 1


def _data_root(insts):
    """夹具数据根(段表与源库都在这底下;_lmdb_base 直接挂在根下)。"""
    from pathlib import Path
    return Path(insts[0]._lmdb_base).parent


def test_midscan_source_rebuild_and_table_swap(scan_seg_env, monkeypatch):
    """扫描中途源重建 + 表换新(无钩子、无周期对账,裁决 1a):视图整场
    持有(get_view 中途不再取),本用例对应「整场持有」实现。换进来的新表
    只有新地址 9.9.9.10、没有旧地址 9.9.9.9(不是旧 coverage 的超集):
    持旧视图的正确实现照问 9.9.9.9、快照等于关臂;重取视图的错实现会按新
    表跳掉它 → 快照相等与问证计数两条都红。新地址 9.9.9.10 排在
    9.9.9.9 之后、只属于 blocklist_de,不进产出。"""
    _, insts = scan_seg_env
    off = _run_arm(monkeypatch, insts, on=False)
    by_name = {s.name: s for s in insts}
    get_view_calls = []
    orig_get_view = st.get_view

    def counting(*a, **k):
        get_view_calls.append(a)
        return orig_get_view(*a, **k)

    monkeypatch.setattr(st, "get_view", counting)
    monkeypatch.setenv("IP_RADAR_SEGTABLE", "1")
    st._views.clear()
    on_counts = _new_counts()
    rebuilt = {"done": False}

    def rebuild_midway():
        # 新纪元内容只有新地址、没有旧地址(评审 ⑤ 加强:旧写法是旧
        # coverage 的超集,重取视图的错实现也能过)
        _lmdb.rebuild_lmdb(
            [("9.9.9.10", dict(EV_B))],
            by_name["blocklist_de"]._lmdb_base, lambda e, d: e.close())
        by_name["blocklist_de"].load()
        # 换表走子进程(纪律 2:py-lmdb 同路径同进程单句柄;扫描器还开着
        # 源库句柄,进程内建表必撞)。子进程里重建同一批临时源(CLI 不能用:
        # 它走生产注册表,认不得测试装进去的源)。
        import os
        import subprocess
        import sys
        from pathlib import Path
        root = _data_root(insts)
        driver = (
            "import sys\n"
            "from pathlib import Path\n"
            "from ipdb import _registry, _segtable as st\n"
            f"root = Path({str(root)!r})\n"
            "protos = {}\n"
            "for s in _registry.sources():\n"
            "    protos.setdefault(s.name, type(s))\n"
            f"names = {SOURCES!r}\n"
            "insts = [protos[n](root) for n in names]\n"
            "for s in insts:\n"
            "    s.load()\n"
            "    s._set_reader4(None, False)\n"
            "    s._set_reader6(None, False)\n"
            "_registry.install_sources(insts)\n"
            "st.build_family('v4', root, sources=st.collect_sources('v4'))\n"
        )
        proc = subprocess.run(
            [sys.executable, "-c", driver],
            env=dict(os.environ, IP_RADAR_DATA_DIR=str(root)),
            cwd=str(Path(__file__).resolve().parents[2]),
            capture_output=True, text=True)
        if proc.returncode != 0:
            raise AssertionError(
                f"segtable CLI failed: {proc.returncode} "
                f"{proc.stdout[-400:]} {proc.stderr[-400:]}")
        rebuilt["done"] = True

    with _open_scan(insts, counts=on_counts) as sc:
        it = iter(sc)
        first = next(it)                     # 5.6.7.8(key 序最前)
        assert not rebuilt["done"]
        rebuild_midway()                     # 中途换源纪元 + 换表
        calls_at_midpoint = len(get_view_calls)
        rest = [dataclasses.asdict(u) for u in it]
        assert len(get_view_calls) == calls_at_midpoint   # 视图整场持有
    ips = [first.ip] + [u["ip"] for u in rest]
    assert "5.6.7.8" in ips                  # abuseipdb(钉旧纪元)有单地址
    # 持旧视图:9.9.9.9 仍被问一次(新表说它非成员也不改口),
    # 9.9.9.10 不进产出;错实现(重取视图)这里 = 0 次问证 + 快照不等
    assert on_counts.get(("blocklist_de", 4), 0) == 1
    assert "9.9.9.10" not in ips
    # 新纪元的 9.9.9.10 记录不在任何一臂的产出里(扫描器钉旧纪元句柄 + 持旧视图)
    on_snap = orjson.dumps(
        {"units": [dataclasses.asdict(first)] + rest,
         "stats": {k: v for k, v in sc.stats.items() if k != "timings"},
         "epochs": {k: list(v) for k, v in sc.epochs.items()}},
        option=orjson.OPT_SORT_KEYS,
        default=lambda o: o.decode("utf-8", "replace"))
    assert on_snap == off


def test_bad_meta_degrades_all_asked(scan_seg_env, monkeypatch, caplog):
    """坏 meta(epochs 形状不对):开臂降级全问,产出与关臂逐字节相同,
    warning 每族只一条。"""
    import json as _json
    from pathlib import Path
    _, insts = scan_seg_env
    base = _data_root(insts) / "segtable.v4"
    # 读 ptr 找纪元目录
    ptr = Path(str(base) + ".ptr").read_text().strip()
    d = Path(f"{base}.{ptr}")
    meta = _json.loads((d / "meta.json").read_text())
    meta["epochs"] = []                      # 形状坏:长度与 names 不齐
    (d / "meta.json").write_text(_json.dumps(meta) + "\n")
    st._views.clear()
    off_counts = _new_counts()
    off = _run_arm(monkeypatch, insts, on=False, counts=off_counts)
    off_n = off_counts[("blocklist_de", 4)]
    on_counts = _new_counts()
    with caplog.at_level(logging.WARNING, logger="ipdb._segtable"):
        on = _run_arm(monkeypatch, insts, on=True, counts=on_counts)
    assert on_counts[("blocklist_de", 4)] == off_n   # 降级 → 全问
    assert on == off
    warns = [r for r in caplog.records
             if r.levelno == logging.WARNING and "segtable v4" in r.getMessage()]
    assert len(warns) == 1


def test_table_newer_epoch_direct_ask(scan_seg_env, monkeypatch):
    """表比扫描器新(meta 里源纪元 = 钉住纪元 + 1):纪元全等不过 → 直问
    (宁少算,裁决 1 补「新或旧都不跳」);若全等被改成大小比较,这条红。
    手法照 test_bad_meta_degrades_all_asked:开扫前改 meta.json。"""
    import json as _json
    from pathlib import Path
    _, insts = scan_seg_env
    base = _data_root(insts) / "segtable.v4"
    ptr = Path(str(base) + ".ptr").read_text().strip()
    d = Path(f"{base}.{ptr}")
    meta = _json.loads((d / "meta.json").read_text())
    idx = meta["names"].index("blocklist_de")
    meta["epochs"][idx] = int(meta["epochs"][idx]) + 1
    (d / "meta.json").write_text(_json.dumps(meta) + "\n")
    st._views.clear()
    off_counts = _new_counts()
    off = _run_arm(monkeypatch, insts, on=False, counts=off_counts)
    off_n = off_counts[("blocklist_de", 4)]
    assert off_n >= 1
    on_counts = _new_counts()
    on = _run_arm(monkeypatch, insts, on=True, counts=on_counts)
    assert on_counts[("blocklist_de", 4)] == off_n    # 纪元不等 → 直问
    assert on == off


def test_scan_view_raises_cleans_spill(scan_seg_env, monkeypatch, tmp_path):
    """取视图逃出未捕获异常(OCR-2194-1 修复的钉子):__init__ 清理守卫
    要走同一套 close() 收尾——open_unit_scanner 抛出,且指定 spill 目录
    里的临时 sqlite 被删。"""
    _, insts = scan_seg_env
    spill = tmp_path / "spill"

    def boom(family):
        raise RuntimeError(f"segtable boom {family}")

    monkeypatch.setattr(st, "scan_view", boom)
    for s in insts:
        s._set_reader4(None, False)
        s._set_reader6(None, False)
    with pytest.raises(RuntimeError, match="segtable boom v4"):
        open_unit_scanner(sources=insts, asof=ASOF, spill_dir=spill)
    assert not (spill / "cidr.sqlite3").exists()


def test_byte_identical_units_and_stats(scan_seg_env, monkeypatch):
    """逐字节门(合成库钉):两臂 ScannedUnit 全字段 + stats + 单元数
    相等;真库两臂见 dev/2193-a3-scan-segtable/ 的 dump diff。"""
    _, insts = scan_seg_env
    off = _run_arm(monkeypatch, insts, on=False)
    on = _run_arm(monkeypatch, insts, on=True)
    assert on == off
    snap = __import__("orjson").loads(off)
    assert len(snap["units"]) == 3
    ips = {u["ip"]: u for u in snap["units"]}
    assert "1.0.0.0/16" in ips               # cidr 单元仍在(covering 不动)
    assert ips["1.0.0.0/16"]["is_cidr"] is True


def test_scan_view_degraded_family_returns_none(scan_seg_env):
    """OCR-2336-1 六跑:降级族 scan_view 返 None(与 query_skip_names
    同款降级门)——探针命中是第一个「视图仍在缓存、members() 又不抛错」
    的降级原因,没有这门扫描会按空成员集静默变少;返 None →
    _seg_skippable 空 → 全问(宁多问)。"""
    _, insts = scan_seg_env
    st._views.clear()
    assert st.scan_view("v4") is not None        # 正常态有视图
    st._note_degrade("v4", ValueError("probe hit"))
    try:
        assert st.scan_view("v4") is None        # 降级门
    finally:
        st._degraded.discard("v4")
    assert st.scan_view("v4") is not None        # 门复位后恢复
