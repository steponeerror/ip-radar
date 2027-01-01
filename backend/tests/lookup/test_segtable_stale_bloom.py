"""过期源布隆过滤器(#2221 T20,设计 §3.3 / §5.4 / §6):建(计时线程,
经源已开的读方环境读,py-lmdb 3.0.0 禁同进程双开)、读(query_skip_names
先问布隆,说「不在」才跳)、释放(reconcile_view 追平即弃)、status()
两个只读数。

夹具直接复用 test_segtable_lookup.py 的 seg_env(同型源表与逐字节门)。
"""

from __future__ import annotations

import ipaddress
import threading
import time
from pathlib import Path

import lmdb

from ipdb import _registry
from ipdb import _segtable as st
from ipdb._bloom import Bloom
from ipdb._sources import _lmdb
from tests.lookup.test_segtable_lookup import (
    BLOCKLIST_568_RECORDS,
    V4_RECORDS,
    _new_cidr,
    _query_spy,
    _rebuild_source_records,
    _run_arm,
    _seg_snapshot,
    seg_env,
)


def _wait(cond, timeout=5.0, what="condition"):
    dl = time.monotonic() + timeout
    while time.monotonic() < dl:
        if cond():
            return
        time.sleep(0.02)
    assert False, f"timed out waiting for {what}"


def _block_of_ip(ip: str) -> int:
    return st._block_of(int(ipaddress.ip_address(ip)), "v4")


# ------------------------------------------------------------ 建前置 ---


def test_interval_of_matches_read_records(tmp_path):
    """`_interval_of` 与 `_read_records` 的键解析逐条等价(两代键格式 +
    非数据键两边都跳)。直接手搭一个小库,键格式全造出来。"""
    d = tmp_path / "mini"
    env = lmdb.open(str(d), map_size=1 << 20, subdir=True, max_dbs=2)
    with env.begin(write=True) as txn:
        # 新格式:start(4B) + 前缀长(1B)
        txn.put(_new_cidr("5.6.0.0/16")[0], _new_cidr("5.6.0.0/16")[1])
        txn.put(_new_cidr("9.9.9.9/32")[0], _new_cidr("9.9.9.9/32")[1])
        # 旧格式:4B 键,end 在值里(JSON 行首字节 `[`)
        txn.put(int(200).to_bytes(4, "big"), b'["200",{}]')
        # 非数据键(sub-db 描述符):两边都跳
        txn.put(b"payloads", b"whatever")
    # py-lmdb 3.0.0 禁同进程双开:写完先关,让 _read_records 自己 open
    env.close()
    st_arr, en_arr, _bad = st._read_records(d, 4)
    env = lmdb.open(str(d), readonly=True, lock=False, subdir=True,
                    max_dbs=2)
    try:
        got = {}
        with env.begin() as txn:
            for k, v in txn.cursor():
                got[k] = st._interval_of(k, v, 4)
        seen = 0
        for i in range(len(st_arr)):
            key_st = st_arr[i]
            # 按起点找键(起点唯一)
            hit = [k for k, iv in got.items()
                   if iv is not None and len(k) in (4, 5)
                   and int.from_bytes(k[:4], "big") == key_st]
            assert len(hit) == 1
            assert got[hit[0]] == (st_arr[i], en_arr[i])
            seen += 1
        assert seen == 3
        assert got[b"payloads"] is None
    finally:
        env.close()


def test_block_of():
    """v4 /24 块 = ip >> 8;v6 /48 块 = 高 80 位(addr >> 48,
    超 uint64 键域的部分入布隆前经 _fold_block 折叠)。"""
    assert _block_of_ip("5.6.7.8") == 0x050607
    assert _block_of_ip("5.6.7.0") == 0x050607
    assert _block_of_ip("5.6.8.0") == 0x050608
    a = int(ipaddress.ip_address("2a00:1450:4001:0813::200e"))
    assert st._block_of(a, "v6") == a >> 48


# ------------------------------------------------------------ 建 ------


def test_build_stale_bloom_via_reader(seg_env):
    """源刷新入过期集后,build_stale_bloom 经源已开的读方环境建出布隆:
    覆盖块在、未覆盖块不在。"""
    root, insts = seg_env
    by_name = {s.name: s for s in insts}
    _rebuild_source_records(
        by_name["blocklist_de"],
        V4_RECORDS["blocklist_de"] + [("5.6.7.0/24", BLOCKLIST_568_RECORDS)])
    st.on_task_terminal({"source": "blocklist_de", "state": "done"})
    env, bloom = st.build_stale_bloom("v4", "blocklist_de")
    assert isinstance(bloom, Bloom)
    assert env is st._reader_env_of(by_name["blocklist_de"], "v4")
    assert _block_of_ip("5.6.7.8") in bloom
    assert _block_of_ip("200.1.2.3") not in bloom


def test_bloom_inert_after_reader_swap(seg_env):
    """读方换了环境(源又刷新一次)→ 旧布隆记录作废:
    换环境前布隆说「不在」(真可跳);换环境后同一块必须回 False
    (= 仍直问,R12 判据)——哪怕旧布隆本身没变。"""
    root, insts = seg_env
    by_name = {s.name: s for s in insts}
    _rebuild_source_records(
        by_name["blocklist_de"],
        V4_RECORDS["blocklist_de"])
    st.on_task_terminal({"source": "blocklist_de", "state": "done"})
    assert st.ensure_stale_blooms("v4", root)["built"] == ["blocklist_de"]
    blk = _block_of_ip("5.6.7.8")
    # 5.6.7.0/24 不在源里 → 布隆说「不在」→ 可跳
    assert st._bloom_says_absent("v4", "blocklist_de", blk) is True
    # 读方换环境(源刷新,把 /24 加回来):旧布隆记录作废,
    # _bloom_says_absent 回 False(= 仍直问,R12 判据)
    _rebuild_source_records(
        by_name["blocklist_de"],
        V4_RECORDS["blocklist_de"] + [("5.6.7.0/24", BLOCKLIST_568_RECORDS)])
    assert st._bloom_says_absent("v4", "blocklist_de", blk) is False


def test_build_skips_when_reader_epoch_ne_ptr(seg_env):
    """读方开的纪元 ≠ ptr → 不建(回 None)。"""
    root, insts = seg_env
    by_name = {s.name: s for s in insts}
    _rebuild_source_records(
        by_name["blocklist_de"],
        V4_RECORDS["blocklist_de"] + [("5.6.7.0/24", BLOCKLIST_568_RECORDS)])
    st.on_task_terminal({"source": "blocklist_de", "state": "done"})
    base = by_name["blocklist_de"]._lmdb_base
    _lmdb._write_staged(_lmdb.ptr_path(base), "999")
    assert st.build_stale_bloom("v4", "blocklist_de") is None


def test_build_skips_over_caps(seg_env, monkeypatch):
    """覆盖块 > max_blocks 或记录数 > max_records → 不建。"""
    root, insts = seg_env
    by_name = {s.name: s for s in insts}
    _rebuild_source_records(
        by_name["blocklist_de"],
        V4_RECORDS["blocklist_de"] + [("5.6.0.0/16", BLOCKLIST_568_RECORDS)])
    st.on_task_terminal({"source": "blocklist_de", "state": "done"})
    monkeypatch.setitem(st.TUNING, "stale_bloom_max_blocks", 4)
    assert st.build_stale_bloom("v4", "blocklist_de") is None
    monkeypatch.setitem(st.TUNING, "stale_bloom_max_blocks",
                        st._STALE_BLOOM_MAX_BLOCKS)
    monkeypatch.setitem(st.TUNING, "stale_bloom_max_records", 1)
    assert st.build_stale_bloom("v4", "blocklist_de") is None


# ------------------------------------------------------------ 批量 ----


def test_budget_cap(seg_env, monkeypatch):
    """预算见底:第一个源把字节用起来后,后续源全部记 skipped["budget"]。
    预算判据是「已用字节 ≥ 上限」,空手起步不拦第一个源。"""
    root, insts = seg_env
    by_name = {s.name: s for s in insts}
    _rebuild_source_records(
        by_name["abuseipdb"],
        V4_RECORDS["abuseipdb"] + [("5.5.0.0/24", BLOCKLIST_568_RECORDS)])
    _rebuild_source_records(
        by_name["blocklist_de"],
        V4_RECORDS["blocklist_de"] + [("5.6.7.0/24", BLOCKLIST_568_RECORDS)])
    st.on_task_terminal({"source": "abuseipdb", "state": "done"})
    st.on_task_terminal({"source": "blocklist_de", "state": "done"})
    monkeypatch.setitem(st.TUNING, "stale_bloom_budget_bytes", 1)
    out = st.ensure_stale_blooms("v4", root)
    assert out["built"] == ["abuseipdb"]   # 字母序在前,起步时字节 = 0
    assert out["skipped"].get("blocklist_de") == "budget"
    assert ("v4", "blocklist_de") not in st._stale_blooms


# ------------------------------------------------------------ 读 ------


def test_query_skip_names_consults_bloom(seg_env):
    """注册表级:过期源有布隆 → 覆盖块内被问、覆盖块外不问;
    on / off 两臂对 500 地址逐字节相同(逐字节门)。

    #2337 加固后成员面回空的地址会被全跳哨兵退全源直问,布隆的「不在
    → 跳」必须在成员面非空的地址上观察:两个过期源各建布隆,探针
    5.6.7.8(成员面 = abuseipdb)上 blocklist_de 的块内/块外各验一支。"""
    root, insts = seg_env
    by_name = {s.name: s for s in insts}
    _rebuild_source_records(
        by_name["blocklist_de"],
        V4_RECORDS["blocklist_de"] + [("5.6.7.0/24", BLOCKLIST_568_RECORDS)])
    _rebuild_source_records(
        by_name["danmeuk_tor"],
        V4_RECORDS["danmeuk_tor"] + [("200.1.0.0/16", BLOCKLIST_568_RECORDS)])
    st.on_task_terminal({"source": "blocklist_de", "state": "done"})
    st.on_task_terminal({"source": "danmeuk_tor", "state": "done"})
    out = st.ensure_stale_blooms("v4", root)
    assert sorted(out["built"]) == ["blocklist_de", "danmeuk_tor"]
    calls = _query_spy(insts)
    _registry_lookup("5.6.7.8")
    assert "blocklist_de" in calls          # 布隆说「在」→ 直问
    assert "danmeuk_tor" not in calls       # 布隆说「不在」→ 跳(块外)
    calls = _query_spy(insts)
    _registry_lookup("200.1.2.3")
    assert calls == ["danmeuk_tor"]         # blocklist_de 布隆说「不在」→ 跳;
    # danmeuk_tor 布隆说「在」→ 直问(abuseipdb 表视非成员照跳)
    # 逐字节门(复用 test_byte_identical_on_vs_off 的比法)
    from tests.lookup.test_segtable_lookup import _500_ips
    off_results = [_run_arm("off", ip) for ip in _500_ips()]
    on = [_run_arm("on", ip) for ip in _500_ips()]
    assert off_results == on


def _registry_lookup(ip):
    from ipdb import _registry
    return _registry.lookup_with_input(ip)


# ------------------------------------------------------------ 计时 ----


class _FakeProc:
    def __init__(self, rc):
        self.returncode = None
        self._rc = rc
        self._done = threading.Event()
        self._done.set()

    def poll(self):
        if self._done.is_set() and self.returncode is None:
            self.returncode = self._rc
        return self.returncode

    def wait(self, timeout=None):
        self._done.wait(timeout)
        return self.returncode

    def terminate(self):
        self.returncode = -15

    def kill(self):
        self.returncode = -9


def test_timer_fire_builds_blooms_for_still_stale(monkeypatch):
    """计时线程到点:建表失败(rc=1)后,ensure_stale_blooms 对 v4、v6
    各被调一次,不抛(BUILD 开关开着;§2 第 4 条契约)。"""
    monkeypatch.setenv("IP_RADAR_SEGTABLE", "1")
    monkeypatch.setenv("IP_RADAR_SEGTABLE_BUILD", "1")
    monkeypatch.setattr(st, "TUNING", {"debounce_s": 0.25,
                                       "max_wait_s": 1800.0,
                                       "poll_s": 0.05})
    procs = []

    def _spawn(family, root):
        p = _FakeProc(1)   # 建表失败 → 源仍过期 → 走布隆
        procs.append((family, p))
        return p
    monkeypatch.setattr(st, "SPAWN_BUILD", _spawn)
    called = []
    monkeypatch.setattr(st, "ensure_stale_blooms",
                        lambda family, root=None: called.append(family))
    st.on_task_terminal({"state": "done", "source": "alpha"})
    _wait(lambda: len(called) >= 2, what="ensure_stale_blooms both families")
    assert called == ["v4", "v6"]


# ------------------------------------------------------------ 释放 ----


def test_reconcile_releases_bloom(seg_env):
    """对账追平(表侧 label = 源当前 ptr):出集的同时释放布隆记录,
    字节数归零。追平用 meta epochs 改写模拟(不重开读方环境,py-lmdb
    禁同进程双开)。"""
    root, insts = seg_env
    by_name = {s.name: s for s in insts}
    _rebuild_source_records(
        by_name["blocklist_de"],
        V4_RECORDS["blocklist_de"] + [("5.6.7.0/24", BLOCKLIST_568_RECORDS)])
    st.on_task_terminal({"source": "blocklist_de", "state": "done"})
    out = st.ensure_stale_blooms("v4", root)
    assert out["built"] == ["blocklist_de"]
    assert st.stale_bloom_bytes() > 0
    # 追平:把表侧 label 改成源当前 ptr,reconcile_view 即走 discard 分支
    from ipdb._sources import _lmdb as src_lmdb
    view = st.get_view("v4", root)
    view.meta["epochs"] = [
        str(src_lmdb.read_ptr(Path(by_name[n]._lmdb_base)))
        for n in view.names]
    st.reconcile_view(view)
    with st._stale_lock:
        assert ("v4", "blocklist_de") not in st._stale
        assert ("v4", "blocklist_de") not in st._stale_blooms
    assert st.stale_bloom_bytes() == 0


def test_status_has_bloom_counts(seg_env):
    """status() 只读数:建一个布隆后 stale_bloom_n=1、bytes>0。"""
    root, insts = seg_env
    by_name = {s.name: s for s in insts}
    _rebuild_source_records(
        by_name["blocklist_de"],
        V4_RECORDS["blocklist_de"] + [("5.6.7.0/24", BLOCKLIST_568_RECORDS)])
    st.on_task_terminal({"source": "blocklist_de", "state": "done"})
    assert st.ensure_stale_blooms("v4", root)["built"] == ["blocklist_de"]
    s = st.status()
    assert s["stale_bloom_n"] == 1
    assert s["stale_bloom_bytes"] == st.stale_bloom_bytes() > 0


# ------------------------------------------------------------ v6(P0 钉子)---


def _new_cidr6(net: str):
    n = ipaddress.ip_network(net)
    start = int(n.network_address)
    return (start.to_bytes(16, "big") + bytes([n.prefixlen]),
            f'["{int(n.broadcast_address)}",{{}}]'.encode())


def _rebuild_source_records_v6(inst, records):
    """单源 v6 侧重建到新纪元并换上读方(同 _rebuild_source_records 的
    v6 版,rebuild_lmdb ip_version=6)。"""
    _lmdb.rebuild_lmdb(records, inst._lmdb6_base,
                       lambda e, d: e.close(), ip_version=6)
    inst.load()


V6_RECORDS = {
    "blocklist_de": [
        ("2a00:1450:4001::/64", BLOCKLIST_568_RECORDS),
    ],
}


def test_v6_bloom_built_and_lookup_does_not_raise(seg_env, monkeypatch):
    """P0 钉子(一审 2027-01-01):v6 源真建布隆——/48 块号 80 位经
    _fold_block 折进 uint64 键域。旧 bug:建侧宽度传 6,所有 v6 源建成
    空布隆,普通全球单播地址 lookup 在 query_skip_names 抛 ValueError。
    断言:布隆非空、覆盖块在 / 未覆盖块不在、普通 v6 地址 lookup 不抛、
    覆盖块内地址 on == off 逐字节相同。
    记录用 /64(/128):块号 = 地址 >> 48(80 位),/16 记录跨 2^32 个块
    超 stale_bloom_max_blocks 会被宁少算拒建,/64 跨 2^16 块在预算内。
    次序:先建 v6 表(表里只有 /64 纪元),再刷源加 /128 新纪元
    ——表落后于源,对账才把源留在过期集(与 v4 各测试同一前提)。"""
    root, insts = seg_env
    by_name = {s.name: s for s in insts}
    inst = by_name["blocklist_de"]
    _rebuild_source_records_v6(inst, V6_RECORDS["blocklist_de"])
    # 建 v6 段表(收读方句柄再建,同 _build_table 口径;夹具只建了 v4)
    for s in insts:
        s._set_reader6(None, False)
    try:
        st.build_family("v6", root, sources=st.collect_sources("v6"))
    finally:
        for s in insts:
            s.load()
    # 源 v6 侧再刷一纪元,新增 /128 记录:表(epoch 1)落后于源(epoch 2)
    _rebuild_source_records_v6(
        inst, V6_RECORDS["blocklist_de"]
        + [("2a00:1450:4001:0813::200e/128", BLOCKLIST_568_RECORDS)])
    st.on_task_terminal({"source": "blocklist_de", "state": "done"})
    st._views.clear()
    out = st.ensure_stale_blooms("v6", root)
    assert out["built"] == ["blocklist_de"], out
    with st._stale_lock:
        bloom = st._stale_blooms[("v6", "blocklist_de")][2]
    assert len(bloom.bits) > 1   # 非空(旧 bug 建出 1 字节全零布隆)
    covered = st._block_of(
        int(ipaddress.ip_address("2a00:1450:4001:0813::200e")), "v6")
    assert st._fold_block(covered) in bloom
    outside = st._block_of(int(ipaddress.ip_address("2001:db8::1")), "v6")
    assert st._fold_block(outside) not in bloom
    # 普通 v6 地址 lookup 不抛(旧 bug 在这里 ValueError)
    res, inp, _groups = _registry.lookup_with_input(
        "2a00:1450:4001:0813::200e")
    assert any(o.source == "blocklist_de" for o in inp.observations)
    # 覆盖块内地址 on == off 逐字节(含块内非记录地址与块外地址)
    ips = ["2a00:1450:4001:0813::200e", "2a00:1450:4001:9999::1",
           "2a00:1450:4001::1", "2a00:1450:4002::1", "2400:cb00::1"]
    monkeypatch.delenv("IP_RADAR_SEGTABLE")
    st._views.clear()
    off_results = [_seg_snapshot(*_registry.lookup_with_input(ip))
                   for ip in ips]
    monkeypatch.setenv("IP_RADAR_SEGTABLE", "1")
    st._views.clear()   # 两臂同进程,清掉关臂留下的缓存视图
    on_results = [_seg_snapshot(*_registry.lookup_with_input(ip))
                  for ip in ips]
    assert off_results == on_results


def test_build_and_read_share_fold_function(seg_env):
    """P2 钉子(二审 2027-01-01):建侧与读侧必须同一折叠函数。把
    _fold_block 整体换成另一合法折叠(uint64 截断)后,建灌的键与问的
    键应一起跟着变——旧实现建侧是内联手抄的 XOR 折叠、只读侧走
    _fold_block,换函数后覆盖块的键错位,布隆也说「不在」(会误跳)。"""
    root, insts = seg_env
    by_name = {s.name: s for s in insts}
    inst = by_name["blocklist_de"]
    _rebuild_source_records_v6(inst, V6_RECORDS["blocklist_de"])
    for s in insts:
        s._set_reader6(None, False)
    try:
        st.build_family("v6", root, sources=st.collect_sources("v6"))
    finally:
        for s in insts:
            s.load()
    _rebuild_source_records_v6(
        inst, V6_RECORDS["blocklist_de"]
        + [("2a00:1450:4001:0813::200e/128", BLOCKLIST_568_RECORDS)])
    st.on_task_terminal({"source": "blocklist_de", "state": "done"})
    st._views.clear()
    # 两侧共用的折叠函数在建之前整体换成截断(uint64 键域内的另一合法折叠)
    # ——建灌的键与问的键都应跟着变;旧实现建侧是内联手抄的 XOR 折叠,
    # 不受换函数影响,覆盖块的键错位,布隆也说「不在」(会误跳)。
    # 直接重绑不用 monkeypatch(#557 私名 patch 基线只能降)。
    orig_fold = st._fold_block
    st._fold_block = lambda b: b & ((1 << 64) - 1)
    try:
        assert st.ensure_stale_blooms("v6", root)["built"] == ["blocklist_de"]
        covered = st._block_of(
            int(ipaddress.ip_address("2a00:1450:4001:0813::200e")), "v6")
        # 建读同一函数 ⇒ 换函数后覆盖块键仍在布隆里 ⇒ 说「在」照直问
        # (回 True = 说「不在」= 建灌的键与问的键错位,两侧折叠不一致)
        assert st._bloom_says_absent("v6", "blocklist_de", covered) is False
    finally:
        st._fold_block = orig_fold


def test_build_refuses_when_reader_swaps_mid_scan(seg_env, monkeypatch):
    """OCR-2320-2 钉子(TOCTOU):扫描中途读方换环境 → build_stale_bloom
    回 None、不入表(旧实现入表环境是建完重读的槽,A 的布隆配 B 的
    环境,B 新增块被静默漏查)。注入点用公开的 Bloom.sized(扫完后、
    复核前触发换环境;不走 _blocks_of_env 私名 patch,#557 基线只能降)。"""
    root, insts = seg_env
    by_name = {s.name: s for s in insts}
    _rebuild_source_records(
        by_name["blocklist_de"],
        V4_RECORDS["blocklist_de"] + [("5.6.7.0/24", BLOCKLIST_568_RECORDS)])
    st.on_task_terminal({"source": "blocklist_de", "state": "done"})
    real_sized = Bloom.sized

    def sized_then_swap(n, bpk, k):
        # 扫描完成后、复核前源刷新一次(读方环境换新、ptr 前进)
        _rebuild_source_records(
            by_name["blocklist_de"],
            V4_RECORDS["blocklist_de"]
            + [("5.6.8.0/24", BLOCKLIST_568_RECORDS)])
        return real_sized(n, bpk, k)

    monkeypatch.setattr(st.Bloom, "sized", sized_then_swap)
    out = st.ensure_stale_blooms("v4", root)
    assert out["built"] == []
    assert out["skipped"].get("blocklist_de") == "build_refused"
    assert st._bloom_says_absent("v4", "blocklist_de",
                                 _block_of_ip("5.6.7.8")) is False


def test_bloom_false_positive_direct_ask(seg_env):
    """假阳性钉子(确定性):布隆位图灌成全 1 → 未覆盖块也说「在」
    → 照直问(False = 不跳,宁少算)。"""
    root, insts = seg_env
    by_name = {s.name: s for s in insts}
    _rebuild_source_records(
        by_name["blocklist_de"],
        V4_RECORDS["blocklist_de"] + [("5.6.7.0/24", BLOCKLIST_568_RECORDS)])
    st.on_task_terminal({"source": "blocklist_de", "state": "done"})
    assert st.ensure_stale_blooms("v4", root)["built"] == ["blocklist_de"]
    fake = Bloom.sized(1, 10.0, 5)
    for i in range(len(fake.bits)):
        fake.bits[i] = 0xFF
    src = by_name["blocklist_de"]
    with st._stale_lock:
        st._stale_blooms[("v4", "blocklist_de")] = (
            src, st._reader_env_of(src, "v4"), fake)
    assert st._bloom_says_absent("v4", "blocklist_de",
                                 _block_of_ip("200.1.2.3")) is False


def test_reconcile_pops_bloom_for_names_not_in_view(seg_env):
    """reconcile_view 的残留释放分支:名字已不在视图里的布隆记录
    (换表缩编)对账时一并释放。"""
    root, insts = seg_env
    by_name = {s.name: s for s in insts}
    _rebuild_source_records(
        by_name["blocklist_de"],
        V4_RECORDS["blocklist_de"] + [("5.6.7.0/24", BLOCKLIST_568_RECORDS)])
    st.on_task_terminal({"source": "blocklist_de", "state": "done"})
    assert st.ensure_stale_blooms("v4", root)["built"] == ["blocklist_de"]
    assert st.stale_bloom_bytes() > 0
    from types import SimpleNamespace
    from ipdb._sources import _lmdb as src_lmdb
    kept = [n for n in ("abuseipdb", "danmeuk_tor")]
    fake = SimpleNamespace(
        family="v4", names=kept,
        meta={"epochs": [str(src_lmdb.read_ptr(
            Path(by_name[n]._lmdb_base))) for n in kept]})
    st.reconcile_view(fake)
    assert st.stale_bloom_bytes() == 0
    with st._stale_lock:
        assert ("v4", "blocklist_de") not in st._stale_blooms
