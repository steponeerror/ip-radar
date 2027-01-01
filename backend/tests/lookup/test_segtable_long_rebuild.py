"""长表夜间才整表重建(#2221 T21,设计 §7 规则 2 / §13)。

上次整表用时 > 600 秒的长表,只在「过期源 ≥ 64 / 过期布隆 ≥ 32 MiB /
夜间低谷窗口 02:00–06:00 Europe/Berlin」三者之一时整表重建,其余时候
让路(复用 _requeue_retry,按去抖节奏复查)。三阈值、窗口、时区与
墙钟帽倍数进 TUNING;meta 新增 build_seconds_total(与键表同名)。
"""

from __future__ import annotations

import datetime as dt
import ipaddress
import logging
import lmdb
import pytest
import threading
import time
import types
from zoneinfo import ZoneInfo

from ipdb import _segtable as st

from ipdb._sources import _lmdb

from _segtable_fakes import _FakeProc


# ---------------------------------------------------------------- 夹具 ----

def _put(env, k, v):
    with env.begin(write=True) as txn:
        txn.put(k, v)


def _new_cidr(net: str):
    n = ipaddress.ip_network(net)
    start = int(n.network_address)
    return (start.to_bytes(4, "big") + bytes([n.prefixlen]),
            f'["{int(n.broadcast_address)}",{{}}]'.encode())


def _make_env(path):
    return lmdb.open(str(path), subdir=True, map_size=16 * 1024 * 1024)


def _fake_view(total_s: float, names: list[str]):
    """假视图(不建真表):meta 带 build_seconds_total。"""
    return types.SimpleNamespace(
        meta={"build_seconds": 1.0, "build_seconds_total": total_s},
        names=list(names), family="v4")


def _long_view(names: list[str] | None = None):
    return _fake_view(900.0, names if names is not None else ["alpha"])


@pytest.fixture(autouse=True)
def reset_state(monkeypatch):
    """登记 / 计时 / 让路状态复位 + 收尾停计时线程。"""
    monkeypatch.setenv("IP_RADAR_SEGTABLE", "1")
    monkeypatch.setenv("IP_RADAR_SEGTABLE_BUILD", "1")
    st._views.clear()
    st._long_deferred.clear()
    with st._stale_lock:
        st._stale.clear()
        st._stale_blooms.clear()
    with st._pending_lock:
        st._pending.clear()
        st._pending_since = None
        st._debounce_deadline = 0.0
    yield
    st._timer_stop.set()
    st._timer_wake.set()
    t = st._timer_thread
    if t is not None:
        t.join(timeout=10)
    st._timer_stop.clear()
    st._timer_wake.clear()
    st._views.clear()
    st._long_deferred.clear()
    with st._stale_lock:
        st._stale.clear()
        st._stale_blooms.clear()
    with st._pending_lock:
        st._pending.clear()
        st._pending_since = None
        st._debounce_deadline = 0.0
    from ipdb import _background
    for n in [n for n in _background.names() if "segtable" in n]:
        _background.unregister(n)


def _wait(cond, timeout=5.0, what="condition"):
    dl = time.monotonic() + timeout
    while time.monotonic() < dl:
        if cond():
            return
        time.sleep(0.02)
    raise AssertionError(f"timeout waiting: {what}")


# ---------------------------------------------------------- 1 meta 键 ----

def test_build_family_meta_has_total(tmp_path):
    """v4 / v6 建表 meta 都带 build_seconds_total,且 ≥ 第 2 遍的 build_seconds。"""
    for family in ("v4", "v6"):
        root = tmp_path / f"segdata-{family}"
        root.mkdir()
        d = root / f"alpha.lmdb.1"
        d.mkdir()
        env = _make_env(d)
        if family == "v4":
            for net in ("10.0.0.0/8", "192.168.0.0/16"):
                _put(env, *_new_cidr(net))
        else:
            key = (int(ipaddress.ip_address("2001:db8::")).to_bytes(16, "big")
                   + bytes([32]))
            _put(env, key, f'["{2**128 - 1}",{{}}]'.encode())
        env.close()
        meta = st.build_family(family, root, sources=[
            st.SourceSpec(name="alpha", epoch_dir=d, epoch_label="1",
                          disjoint=False, category=None, is_threat=True,
                          is_private=False)])
        assert "build_seconds_total" in meta, family
        assert meta["build_seconds_total"] >= meta["build_seconds"], family
        # meta.json 落盘的同一份也带(口径:让路判定读视图 meta)
        import json
        from pathlib import Path
        base = st.table_base(family, root)
        epoch = _lmdb.read_ptr(base)
        on_disk = json.loads((_lmdb.env_dir(base, epoch) / "meta.json")
                             .read_text())
        assert "build_seconds_total" in on_disk, family


# ------------------------------------------------------- 2 夜间窗口 ----

@pytest.mark.parametrize("iso,expected", [
    ("2027-01-01T01:59:59+01:00", False),
    ("2027-01-01T02:00:00+01:00", True),
    ("2027-01-01T05:59:59+01:00", True),
    ("2027-01-01T06:00:00+01:00", False),
])
def test_in_night_window(iso, expected):
    t = dt.datetime.fromisoformat(iso)
    epoch = t.timestamp()
    assert st._in_night_window(epoch) is expected


def test_in_night_window_uses_tuning_tz():
    """2027-01-01 01:30 UTC = 柏林 02:30 → 窗口内;night_tz 换 UTC → 窗口外。"""
    epoch = dt.datetime.fromisoformat("2027-01-01T01:30:00+00:00").timestamp()
    assert st._in_night_window(epoch) is True
    old = dict(st.TUNING)
    st.TUNING["night_tz"] = "UTC"
    try:
        assert st._in_night_window(epoch) is False
    finally:
        st.TUNING.clear()
        st.TUNING.update(old)


def test_in_night_window_wraps_midnight():
    """跨午夜窗口 23:00–02:00:00:30 在内、03:00 在外。"""
    old = dict(st.TUNING)
    st.TUNING["night_start"] = "23:00"
    st.TUNING["night_end"] = "02:00"
    try:
        in_t = dt.datetime.fromisoformat("2027-01-01T00:30:00+01:00")
        out_t = dt.datetime.fromisoformat("2027-01-01T03:00:00+01:00")
        assert st._in_night_window(in_t.timestamp()) is True
        assert st._in_night_window(out_t.timestamp()) is False
    finally:
        st.TUNING.clear()
        st.TUNING.update(old)


# --------------------------------------------------------- 4 让路判定 ----

_BERLIN_NOON = dt.datetime.fromisoformat(
    "2027-01-01T12:00:00+01:00").timestamp()


def test_long_table_deferred_outside_window():
    st._views["v4"] = ("1", _long_view())
    with st._stale_lock:
        st._stale.add(("v4", "alpha"))   # 1 个过期源 < 64
    assert st._long_rebuild_reason("v4", now=_BERLIN_NOON) is None


def test_short_table_not_deferred():
    st._views["v4"] = ("1", _fake_view(600.0, ["alpha"]))
    with st._stale_lock:
        st._stale.add(("v4", "alpha"))
    # 边界:上次总用时 ≤ 600 秒算短表,不让路
    assert st._long_rebuild_reason("v4", now=_BERLIN_NOON) is not None


def test_stale_threshold_forces_rebuild():
    names = [f"src{i}" for i in range(64)]
    st._views["v4"] = ("1", _long_view(names))
    with st._stale_lock:
        st._stale.update(("v4", n) for n in names)
    assert st._long_rebuild_reason("v4", now=_BERLIN_NOON) is not None
    # 63 个 → 仍让路
    with st._stale_lock:
        st._stale.discard(("v4", "src63"))
    assert st._long_rebuild_reason("v4", now=_BERLIN_NOON) is None


def test_bloom_threshold_forces_rebuild(monkeypatch):
    st._views["v4"] = ("1", _long_view())
    monkeypatch.setattr(st, "stale_bloom_bytes",
                        lambda family=None: 32 << 20)
    assert st._long_rebuild_reason("v4", now=_BERLIN_NOON) is not None
    monkeypatch.setattr(st, "stale_bloom_bytes",
                        lambda family=None: (32 << 20) - 1)
    assert st._long_rebuild_reason("v4", now=_BERLIN_NOON) is None


# -------------------------------------------------------- 7 计时线程 ----

def _recorder(procs):
    """返回记录族名的 spawn 桩(公开名 SPAWN_BUILD,不占私名 patch 基线 #557)。"""
    def _spawn(family, root):
        procs.append(family)
        return _FakeProc()
    return _spawn


def _small_tuning(monkeypatch):
    monkeypatch.setitem(st.TUNING, "debounce_s", 0.25)
    monkeypatch.setitem(st.TUNING, "max_wait_s", 1800.0)
    monkeypatch.setitem(st.TUNING, "poll_s", 0.05)


def _night_window(monkeypatch, *, inside):
    """用 TUNING 摆夜间窗口,不 patch _in_night_window(私名 patch 基线
    只许降 #557):窗时间点取当前柏林时间的相对偏移,窗内判定随时可跑。
    inside=True → 现在落在窗内(start=now−1min,end=now+5min);
    inside=False → 整窗都在未来(start=now+2min,end=now+3min),现在判外。
    余量 60–120 秒:strftime 整分截断后,窗起点离现在最少 60 秒,
    不给「采样窗内窗刚打开」留偶发红空间。"""
    now = dt.datetime.now(ZoneInfo("Europe/Berlin"))
    if inside:
        a, b = now - dt.timedelta(minutes=1), now + dt.timedelta(minutes=5)
    else:
        a, b = now + dt.timedelta(minutes=2), now + dt.timedelta(minutes=3)
    monkeypatch.setitem(st.TUNING, "night_start", a.strftime("%H:%M"))
    monkeypatch.setitem(st.TUNING, "night_end", b.strftime("%H:%M"))


def test_timer_defers_and_requeues(monkeypatch, tmp_path):
    """长表白天到点:桩不被调,两族进 __retry__,复查落在去抖节奏上。"""
    _small_tuning(monkeypatch)
    monkeypatch.setenv("IP_RADAR_DATA_DIR", str(tmp_path))
    monkeypatch.setattr(st, "ensure_stale_blooms", lambda family, root: {})
    procs = []
    monkeypatch.setattr(st, "SPAWN_BUILD", _recorder(procs))
    _night_window(monkeypatch, inside=False)
    for family in st._FAMILIES:
        st._views[family] = ("1", _long_view())
    st.on_task_terminal({"state": "done", "source": "alpha"})
    # 让路是循环态(复查每到点又让路,_pending 会被短暂清空再填回),
    # 连续采样两个以上去抖周期,任一样本满足即算过,断言用同一样本。
    deadline = time.monotonic() + 3.0
    sample = None
    while time.monotonic() < deadline:
        with st._pending_lock:
            sample = (list(procs), set(st._pending), st._pending_since,
                      st._debounce_deadline)
        if sample[1] == {"__retry__:v4", "__retry__:v6"} and not sample[0]:
            break
        time.sleep(0.02)
    procs_snap, pending, since, dl = sample
    assert procs_snap == []
    assert pending == {"__retry__:v4", "__retry__:v6"}
    assert since is not None
    gap = dl - time.monotonic()
    assert 0 < gap <= 0.25


def test_timer_builds_long_table_at_night(monkeypatch, tmp_path):
    """夜间窗口:同一长表视图到点真建,两族都放行。"""
    _small_tuning(monkeypatch)
    monkeypatch.setenv("IP_RADAR_DATA_DIR", str(tmp_path))
    monkeypatch.setattr(st, "ensure_stale_blooms", lambda family, root: {})
    procs = []
    monkeypatch.setattr(st, "SPAWN_BUILD", _recorder(procs))
    _night_window(monkeypatch, inside=True)
    for family in st._FAMILIES:
        st._views[family] = ("1", _long_view())
    st.on_task_terminal({"state": "done", "source": "alpha"})
    _wait(lambda: len(procs) >= 2, what="both families built")
    assert sorted(procs) == sorted(st._FAMILIES)


# ---------------------------------------------------------- 9 墙钟帽 ----

def test_wall_clock_cap():
    st._views["v4"] = ("1", _long_view())
    assert st._wall_clock_cap("v4", 1800.0) == 2700.0
    st._views["v4"] = ("1", _fake_view(600.0, ["alpha"]))
    assert st._wall_clock_cap("v4", 1800.0) == 1800.0
    st._views.clear()
    assert st._wall_clock_cap("v4", 1800.0) == 1800.0
    # 整字典替换 TUNING(不含 long_build_wall_mult)仍走 .get 默认
    st._views["v4"] = ("1", _long_view())
    old = dict(st.TUNING)
    st.TUNING.clear()
    st.TUNING.update({"debounce_s": 0.25, "max_wait_s": 1800.0,
                      "poll_s": 0.05})
    try:
        assert st._wall_clock_cap("v4", 1800.0) == 2700.0
    finally:
        st.TUNING.clear()
        st.TUNING.update(old)


# ------------------------------------------------------- 10 日志一次 ----

def test_deferred_logs_once(caplog, monkeypatch):
    """连着让路只记一条 info;真建之后下次让路再记一条。"""
    st._views["v4"] = ("1", _long_view())
    with st._stale_lock:
        st._stale.add(("v4", "alpha"))
    with caplog.at_level(logging.INFO, logger=st.logger.name):
        st._defer_long_rebuild("v4")
        st._defer_long_rebuild("v4")
        deferred = [r for r in caplog.records if "deferred" in r.message
                    and "v4" in r.message]
        assert len(deferred) == 1
        # 真建(短表语义模拟 = 直接放行)之后复位,下次让路再记一条
        st._long_deferred.discard("v4")
        st._defer_long_rebuild("v4")
        deferred = [r for r in caplog.records if "deferred" in r.message
                    and "v4" in r.message]
        assert len(deferred) == 2
    # 让路复用 _requeue_retry:复查登记在 _pending
    with st._pending_lock:
        assert "__retry__:v4" in st._pending


# ------------------------------------------------- r1 修复(review-T21-r1)----

def test_pure_retry_round_spares_sibling_short_table(monkeypatch, tmp_path):
    """P1(OCR-2323-1):长表窗外让路的复查轮(._pending 里只有
    __retry__ 标记)不重建兄弟短表——否则长表让路自成稳态,短表每个
    去抖周期整表重建一次。首轮真登记(短表有真变更)照常建一次。"""
    _small_tuning(monkeypatch)
    monkeypatch.setenv("IP_RADAR_DATA_DIR", str(tmp_path))
    monkeypatch.setattr(st, "ensure_stale_blooms", lambda family, root: {})
    procs = []
    monkeypatch.setattr(st, "SPAWN_BUILD", _recorder(procs))
    _night_window(monkeypatch, inside=False)
    st._views["v4"] = ("1", _long_view())                    # 长表 → 让路
    st._views["v6"] = ("1", _fake_view(600.0, ["alpha"]))    # 短表
    st.on_task_terminal({"state": "done", "source": "alpha"})
    # 首轮短表建一次;之后复查轮短表零重建。采样跨 3 个以上去抖周期,
    # 若短表被复查轮反复重建(bug 形态)提前退出。
    deadline = time.monotonic() + 3 * 0.25 + 1.5
    while time.monotonic() < deadline:
        if procs.count("v6") >= 3:
            break
        time.sleep(0.02)
    assert [f for f in procs if f == "v4"] == []
    assert procs.count("v6") == 1
    # 让路几轮之后再来一次真登记:短表有真变更仍要重建(v6 第 2 次)。
    st.on_task_terminal({"state": "done", "source": "beta"})
    _wait(lambda: procs.count("v6") == 2, what="short table rebuilt on real registration")
    assert [f for f in procs if f == "v4"] == []


def test_last_build_total_reads_disk_meta_without_view(monkeypatch, tmp_path):
    """P2-a:进程重启后视图未载入,_last_build_total 退回读盘上 meta.json
    ——盘上长表不会被当短表无条件整表重建一次。"""
    monkeypatch.setenv("IP_RADAR_DATA_DIR", str(tmp_path))
    from ipdb._sources import _lmdb
    base = st.table_base("v4", tmp_path)
    d = _lmdb.env_dir(base, 1)
    d.mkdir(parents=True)
    (d / "meta.json").write_text('{"build_seconds_total": 900.0}')
    _lmdb.ptr_path(base).write_text("1")
    assert st._last_build_total("v4") == 900.0
    assert st._long_rebuild_reason("v4", now=_BERLIN_NOON) is None
    # 旧 meta 没有这个键 → 0.0
    (d / "meta.json").write_text('{"other": 1}')
    assert st._last_build_total("v4") == 0.0
    # 坏 JSON(半写)→ 0.0
    (d / "meta.json").write_text('{"build_seconds_tot')
    assert st._last_build_total("v4") == 0.0
    # 对照:盘上没有表(首建)= 短表,不被让路
    assert st._last_build_total("v6") == 0.0
    assert st._long_rebuild_reason("v6", now=_BERLIN_NOON) == "short"


def test_build_family_now_uses_wall_clock_cap(monkeypatch, tmp_path, caplog):
    """P3:_build_family_now 的 max_wait_s 走 _wall_clock_cap(R15)。
    长表视图 + 挂起的桩 + max_wait_s=0.05:帽应为 3 × 900 = 2700,
    0.3 秒后关停不是 timed_out;若直接用短帽会先按 0.05 秒超时。"""
    monkeypatch.setitem(st.TUNING, "max_wait_s", 0.05)
    monkeypatch.setitem(st.TUNING, "poll_s", 0.05)
    st._views["v4"] = ("1", _long_view())
    valve = types.SimpleNamespace(try_acquire=lambda: True,
                                  on_finish=lambda: None)

    class _Mgr:
        def notify_valve_changed(self):
            pass

    procs = []
    stop_ev = threading.Event()
    result = []

    def _spawn(family, root):
        procs.append(family)
        return _FakeProc(hang=True)

    with caplog.at_level(logging.INFO, logger=st.logger.name):
        th = threading.Thread(target=lambda: result.append(
            st._build_family_now("v4", tmp_path, stop_ev, _spawn=_spawn,
                                 _valve=valve, manager=_Mgr())), daemon=True)
        th.start()
        _wait(lambda: len(procs) == 1, what="build started")
        time.sleep(0.3)
        stop_ev.set()
        th.join(timeout=10)
    assert result == [False]
    timed_out = [r for r in caplog.records if "timed out" in r.getMessage()]
    assert timed_out == []
    with st._pending_lock:
        assert "__retry__:v4" in st._pending


def test_timer_night_release_resets_deferred_log(caplog, monkeypatch, tmp_path):
    """P3:夜间放行走 _long_deferred.discard 后,下一次窗外让路要再记
    一条 deferred info(此前 discard 分支没有测试走到)。"""
    _small_tuning(monkeypatch)
    monkeypatch.setenv("IP_RADAR_DATA_DIR", str(tmp_path))
    monkeypatch.setattr(st, "ensure_stale_blooms", lambda family, root: {})
    procs = []
    monkeypatch.setattr(st, "SPAWN_BUILD", _recorder(procs))
    for family in st._FAMILIES:
        st._views[family] = ("1", _long_view())

    def _deferred_count():
        return sum(1 for r in caplog.records
                   if "deferred" in r.getMessage() and "v4" in r.getMessage())

    with caplog.at_level(logging.INFO, logger=st.logger.name):
        _night_window(monkeypatch, inside=False)
        st.on_task_terminal({"state": "done", "source": "alpha"})
        _wait(lambda: _deferred_count() >= 1, what="first deferred log")
        assert len(procs) == 0
        # 夜间放行:两族真建(discard 分支走到)
        _night_window(monkeypatch, inside=True)
        st.on_task_terminal({"state": "done", "source": "beta"})
        _wait(lambda: len(procs) >= 2, what="both families built")
        # 再窗外让路:第二条 deferred info 要出现
        _night_window(monkeypatch, inside=False)
        st.on_task_terminal({"state": "done", "source": "gamma"})
        _wait(lambda: _deferred_count() >= 2, what="second deferred log")
        assert _deferred_count() == 2
