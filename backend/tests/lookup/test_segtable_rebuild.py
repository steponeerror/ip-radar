"""段表终态触发重建测试(#2175 / #2150 a1b)。

覆盖任务书验证门 3(阀门联测)与 4(换表失败注入);夹具做法与
tests/core/test_segtable.py 同款(合成小 LMDB,断言不钉死源数,ADR 0018)。
"""

from __future__ import annotations

import ipaddress
import threading
import time

import lmdb
import pytest

from ipdb import _segtable as st
from ipdb._sources import _lmdb


# ---------------------------------------------------------------- 夹具 ----


def _put(env, k, v):
    with env.begin(write=True) as txn:
        txn.put(k, v)


def _new_cidr(net: str):
    n = ipaddress.ip_network(net)
    start = int(n.network_address)
    return (start.to_bytes(4, "big") + bytes([n.prefixlen]),
            f'["{int(n.broadcast_address)}",{{}}]'.encode())


@pytest.fixture
def v4_root(tmp_path):
    """一个源的 v4 段表根目录(已提交纪元 1)。"""
    root = tmp_path / "segdata"
    root.mkdir()
    d = root / "alpha.lmdb.1"
    d.mkdir()
    env = lmdb.open(str(d), subdir=True, map_size=16 * 1024 * 1024)
    for net in ("10.0.0.0/8", "192.168.0.0/16"):
        _put(env, *_new_cidr(net))
    env.close()
    st.build_family("v4", root, sources=[
        st.SourceSpec(name="alpha", epoch_dir=d, epoch_label="1",
                      disjoint=False, category=None, is_threat=True,
                      is_private=False)])
    return root


@pytest.fixture(autouse=True)
def reset_state(monkeypatch):
    """重建状态复位(模块级 dict 跨测污染)+ 收尾等线程退完。"""
    monkeypatch.setenv("IP_RADAR_SEGTABLE", "1")
    st._last_built.update({f: 0.0 for f in st._FAMILIES})
    st._TRIGGER_TS.update({f: 0.0 for f in st._FAMILIES})
    st._views.clear()
    yield
    for t in list(st._rebuild_state.values()):
        if t is not None:
            t.join(timeout=5)
    st._rebuild_state.update({f: None for f in st._FAMILIES})
    st._last_built.update({f: 0.0 for f in st._FAMILIES})
    st._TRIGGER_TS.update({f: 0.0 for f in st._FAMILIES})
    st._views.clear()


class _FakeProc:
    def __init__(self, rc=0, out=b"ok"):
        self._rc, self._out, self.returncode = rc, out, None

    def communicate(self):
        self.returncode = self._rc
        return (self._out, b"")


def _wait_done(family):
    t = st._rebuild_state[family]
    assert t is not None
    t.join(timeout=10)
    assert not t.is_alive()


# ---------------------------------------------------------------- 门 3:阀门联测 ----


class _FakeValve:
    def __init__(self, open_):
        self.open = open_
        self.started = 0
        self.finished = 0

    def can_run(self):
        return self.open

    def on_start(self):
        assert self.can_run()
        self.started += 1

    def on_finish(self):
        self.finished += 1


def test_valve_blocked_skips_build(v4_root, monkeypatch):
    """低内存(阀门不放行)时钩子不起建表;下一次终态触发照常(门 3)。"""
    valve = _FakeValve(open_=False)
    monkeypatch.setattr(st, "_get_valve", lambda: valve)
    spawns = []
    assert st.maybe_rebuild("v4", v4_root,
                            _spawn=lambda f, r: spawns.append((f, r))) is False
    assert spawns == [] and valve.started == 0
    # 阀门放行后同一终态再来一次就起了(不因上次被压而卡死)
    valve.open = True
    assert st.maybe_rebuild("v4", v4_root,
                            _spawn=lambda f, r: spawns.append((f, r))) is True
    _wait_done("v4")
    assert spawns == [("v4", v4_root)]
    assert (valve.started, valve.finished) == (1, 1)


def test_valve_acquire_release_paired(v4_root, monkeypatch):
    """成功一轮:on_start / on_finish 各一次,阀门读数归零。"""
    valve = _FakeValve(open_=True)
    monkeypatch.setattr(st, "_get_valve", lambda: valve)
    assert st.maybe_rebuild("v4", v4_root,
                            _spawn=lambda f, r: _FakeProc(0)) is True
    _wait_done("v4")
    assert (valve.started, valve.finished) == (1, 1)


# ---------------------------------------------------------------- 门 4:换表失败注入 ----


def test_failure_keeps_old_table_and_retries(v4_root):
    """建表失败:旧表仍在、.ptr 不变、下一次触发照常(门 4)。"""
    epoch_before = _lmdb.read_ptr(st.table_base("v4", v4_root))
    old = st.load("v4", v4_root)
    assert old is not None and old.members(int(ipaddress.ip_address("10.1.2.3"))) == ["alpha"]
    calls = []
    assert st.maybe_rebuild("v4", v4_root, _spawn=lambda f, r: calls.append(r)
                            or _FakeProc(1, b"boom\ntraceback")) is True
    _wait_done("v4")
    assert _lmdb.read_ptr(st.table_base("v4", v4_root)) == epoch_before
    again = st.load("v4", v4_root)
    assert again.members(int(ipaddress.ip_address("10.1.2.3"))) == ["alpha"]
    # 失败不推进去抖(_last_built 只记成功):下一次触发立即再起
    assert st._last_built["v4"] == 0.0
    assert st.maybe_rebuild("v4", v4_root,
                            _spawn=lambda f, r: _FakeProc(0)) is True
    _wait_done("v4")
    assert st._last_built["v4"] > 0.0
    assert old.members(int(ipaddress.ip_address("10.1.2.3"))) == ["alpha"]


# ---------------------------------------------------------------- 去抖 / 触发面 ----


def test_switch_off_noop(monkeypatch, tmp_path):
    """开关关:maybe_rebuild 与终态钩子都不做事(与未装本功能一样)。"""
    monkeypatch.setenv("IP_RADAR_SEGTABLE", "0")
    spawns = []
    assert st.maybe_rebuild("v4", tmp_path,
                            _spawn=lambda f, r: spawns.append(f)) is False
    st.on_task_terminal({"state": "done", "source": "x"})
    assert spawns == []


@pytest.mark.parametrize("state", ["failed", "cancelled", "queued"])
def test_hook_filters_non_done_and_empty_source(state, monkeypatch):
    """非 done 终态 / 空 source 键:钩子不触重建;done + 有源键才触(两族)。"""
    seen = []
    monkeypatch.setattr(st, "maybe_rebuild",
                        lambda f, root=None, **kw: seen.append(f) or True)
    st.on_task_terminal({"state": state, "source": "x"})
    st.on_task_terminal({"state": "done", "source": ""})
    st.on_task_terminal({"state": "done"})
    assert seen == []
    st.on_task_terminal({"state": "done", "source": "alpha"})
    assert seen == list(st._FAMILIES)


def test_done_task_triggers_all_families(monkeypatch, tmp_path):
    """源任务 done → 两族各起一轮,成功后 _last_built 推进(去抖窗生效)。"""
    monkeypatch.setenv("IP_RADAR_DATA_DIR", str(tmp_path))
    spawns = []
    monkeypatch.setattr(st, "_spawn_build",
                        lambda f, r: spawns.append(f) or _FakeProc(0))
    st.on_task_terminal({"state": "done", "source": "alpha"})
    for fam in st._FAMILIES:
        _wait_done(fam)
    assert spawns == list(st._FAMILIES)
    assert st._last_built["v4"] > 0.0 and st._last_built["v6"] > 0.0
    # 紧接着的终态落在去抖窗内:零重建
    st.on_task_terminal({"state": "done", "source": "alpha"})
    for fam in st._FAMILIES:
        _wait_done(fam)
    assert spawns == list(st._FAMILIES)


def test_debounce_window_skips(v4_root, monkeypatch):
    """去抖窗内(上次成功刚过)跳过;窗过了(或窗长 0)再起。"""
    spawns = []
    st._last_built["v4"] = time.monotonic()
    assert st.maybe_rebuild("v4", v4_root,
                            _spawn=lambda f, r: spawns.append(f)) is False
    assert spawns == []
    monkeypatch.setattr(st, "_REBUILD_DEBOUNCE_S", 0.0)
    assert st.maybe_rebuild("v4", v4_root,
                            _spawn=lambda f, r: spawns.append(f)) is True
    _wait_done("v4")
    assert spawns == ["v4"]


def test_same_family_running_skips(v4_root):
    """同族已有一轮在跑:跳过(下一轮终态兜底),另一族不受影响。"""
    block = threading.Event()
    held = []

    def _hang(f, r):
        held.append(f)
        block.wait(timeout=10)
        return _FakeProc(0)

    assert st.maybe_rebuild("v4", v4_root, _spawn=_hang) is True
    assert st.maybe_rebuild("v4", v4_root, _spawn=_hang) is False
    block.set()
    _wait_done("v4")
    assert held == ["v4"]


# ---------------------------------------------------------------- 原子换视图 ----


def test_get_view_swaps_after_new_commit(v4_root):
    """同一纪元取同一对象;.ptr 换纪元后取到新表(原子换视图)。"""
    t1 = st.get_view("v4", v4_root)
    assert t1 is not None
    assert st.get_view("v4", v4_root) is t1
    st.build_family("v4", v4_root, sources=[
        st.SourceSpec(name="alpha",
                      epoch_dir=v4_root / "alpha.lmdb.1", epoch_label="1",
                      disjoint=False, category=None, is_threat=True,
                      is_private=False)])
    t2 = st.get_view("v4", v4_root)
    assert t2 is not None and t2 is not t1
    assert st.get_view("v4", v4_root) is t2


def test_get_view_off_or_missing(monkeypatch, tmp_path):
    monkeypatch.setenv("IP_RADAR_SEGTABLE", "0")
    assert st.get_view("v4", tmp_path) is None
    monkeypatch.setenv("IP_RADAR_SEGTABLE", "1")
    assert st.get_view("v4", tmp_path) is None   # 没建过
    assert st.ptrs(tmp_path) == {"v4": None, "v6": None}


# ---------------------------------------------------------------- 批池感知 ----


def test_batch_pool_fingerprint_includes_segtable_ptr(monkeypatch):
    """段表 .ptr 入批池纪元指纹;没建过不入键(旧口径逐字不变)。"""
    import ipdb._batch_pool as bp

    monkeypatch.setattr(st, "ptrs", lambda root=None: {"v4": 7, "v6": None})
    monkeypatch.setattr("ipdb._registry.enabled_sources", lambda: [])
    bp._fp_cache["entry"] = None
    fp = bp._epoch_fingerprint()
    assert ("__segtable_v4__", "7") in fp
    assert ("__segtable_v6__", None) not in fp   # 没建过不入键
    bp._fp_cache["entry"] = None


# ---------------------------------------------------------------- startup 装配 ----


def test_startup_wiring(monkeypatch):
    """_ensure_segtable:开关关不注册;开着注册一次(幂等);_reset_flag 复位。"""
    import startup
    from ipdb import _segtable as st_mod
    from ipdb._registry import manager

    monkeypatch.delenv("IP_RADAR_SEGTABLE", raising=False)
    startup._ensure_segtable(_reset_flag=True)
    before = list(manager._terminal_hooks)
    startup._ensure_segtable()
    assert manager._terminal_hooks == before          # 关:零注册
    monkeypatch.setenv("IP_RADAR_SEGTABLE", "1")
    try:
        startup._ensure_segtable()
        assert manager._terminal_hooks[-1] is st_mod.on_task_terminal
        n = len(manager._terminal_hooks)
        startup._ensure_segtable()
        assert len(manager._terminal_hooks) == n      # 幂等
    finally:
        if st_mod.on_task_terminal in manager._terminal_hooks:
            manager._terminal_hooks.remove(st_mod.on_task_terminal)
        startup._ensure_segtable(_reset_flag=True)
