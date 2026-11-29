"""#630:源重载时 reader 与 disjoint 一次换完(槽 + 兼容属性)。

并发用例的构造(照 tests/core/test_lmdb_disjoint.py 的建库写法):两个真
LMDB 库,不相交库 D(disjoint=True)与嵌套库 N(10.0.0.0/8 +
10.1.0.0/16,disjoint=False),探测地址 10.255.0.9 两库都命中(N 里只有
父段 /8 覆盖)。于是:(D, True) 命中;(N, False) 命中(走前缀探测);
错配 (N, True) 返回 {}(漏报);错配 (D, False) 命中(慢)。断言恒为
「结果非 {}」——旧实现分两次写,读线程撞上「新 reader + 旧 flag」或反向
就会撕开,这里抓的就是它。
"""
import os
import shutil
import sys
import threading
import time

import pytest

from ipdb._sources._base import IpListSource
from ipdb._sources._lmdb import load_v6_side_state, rebuild_lmdb
from ipdb._sources.cn_isp import ChineseISPSource
from ipdb._sources.ipinfo_lite import IPinfoLiteSource

PROBE = "10.255.0.9"          # 两库都命中;N 里只有父段 /8 覆盖
PROBE6 = "2001:db8::9"        # v6 同款:嵌套库 6 里只有父段 /32 覆盖

_DISJOINT = [("10.0.0.0/8", {"a": 1}), ("20.0.0.0/16", {"a": 2})]
_NESTED = [("10.0.0.0/8", {"a": 1}), ("10.1.0.0/16", {"a": 2})]
_DISJOINT6 = [("2001:db8::/32", {"a": 1}), ("2001:db8:2::/48", {"a": 2})]
_NESTED6 = [("2001:db8::/32", {"a": 1}), ("2001:db8:1::/48", {"a": 2})]


class _S(IpListSource):
    name, filename, url, fields = "t630", "t630.csv", "http://x", ("a",)


@pytest.fixture
def fast_switch():
    """sys.setswitchinterval 调到最小(必须还原:source_infra 目录单进程
    合跑,别污染同进程的其它用例)。"""
    old = sys.getswitchinterval()
    sys.setswitchinterval(1e-6)
    yield
    sys.setswitchinterval(old)


def _build_env(tmp_path, records, tag, ip_version=4):
    """建一个真 LMDB 库并按 read_ptr 打开 env,返回 (base, env)。
    env 不显式 close(与 test_lmdb_disjoint 的用法一致,进程收尾回收)。"""
    from ipdb._sources._lmdb import open_env_read, read_ptr
    base = tmp_path / f"{tag}.lmdb"
    rebuild_lmdb(iter(records), base, reader_setter=lambda e: None,
                 ip_version=ip_version)
    env = open_env_read(base.parent / f"{base.name}.{read_ptr(base)}")
    return base, env


def _run_stress(switch_pair, query, probe, tmp_path, ip_version,
                rounds=4, seconds=1.0, readers=3):
    """应力骨架:写线程在 (D, True) 与 (N, False) 之间交替写槽,读线程
    循环 query(probe) 断言非 {}。reader 断言失败经 errors 传回主线程
    (线程内 assert 不会自己 fail 测试)。

    多轮机制:撕开窗口(写线程换对的间隙落在读线程取 reader 与取
    disjoint 之间)被 GIL 派发粒度稀释,单轮 2 读者 ×1s 实测约 1/6 次才
    撞见(M1 变异实测);4 轮 × 3 读者 ×1.5s 把累计撞见率推到 >95%。
    修复后的代码单次解包是原子的,不可能假红,轮数只加检测力。"""
    d_base, d_env = _build_env(tmp_path, _DISJOINT if ip_version == 4
                               else _DISJOINT6, f"{probe}-d",
                               ip_version=ip_version)
    n_base, n_env = _build_env(tmp_path, _NESTED if ip_version == 4
                               else _NESTED6, f"{probe}-n",
                               ip_version=ip_version)
    for rnd in range(rounds):
        stop = threading.Event()
        errors: list[BaseException] = []
        writes = 0

        def writer():
            nonlocal writes
            use_d = True
            while not stop.is_set():
                switch_pair(d_env, True) if use_d else switch_pair(n_env, False)
                writes += 1
                use_d = not use_d

        def reader():
            while not stop.is_set():
                try:
                    if query(probe) == {}:
                        errors.append(AssertionError(
                            f"查询 {probe} 返回空:配对撕开了"))
                        stop.set()
                        return
                except BaseException as e:      # noqa: BLE001 — 原样传回主线程
                    errors.append(e)
                    stop.set()
                    return

        switch_pair(d_env, True)               # 起点先放完整一对,别让读线程见 (None, False)
        wt = threading.Thread(target=writer)
        rts = [threading.Thread(target=reader) for _ in range(readers)]
        wt.start()
        for rt in rts:
            rt.start()
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:   # 时长是下限:撞见窗口靠采样量
            time.sleep(0.01)
        stop.set()
        wt.join(timeout=10)
        for rt in rts:
            rt.join(timeout=10)
        assert writes > 1000, f"第 {rnd} 轮写线程没真在换:writes={writes}"
        assert not errors, errors[:3]


def test_reader_pair_swap_never_tears_v4(tmp_path, fast_switch):
    s = _S(tmp_path)
    _run_stress(s._set_reader4, s.query, PROBE, tmp_path, ip_version=4)


def test_reader_pair_swap_never_tears_v6(tmp_path, fast_switch):
    s = _S(tmp_path)
    _run_stress(s._set_reader6, s.query, PROBE6, tmp_path, ip_version=6)


# ── 真 load 对 query(端到端;不用私有写入口)──
# 两个纪元目录(D 不相交 / N 嵌套)挂在同一 base 下,写线程按生产提交
# 同序(先 sidecar 后 ptr)交替换向,每轮调 s.load();读线程循环 query
# 断言非 {}。master 上必红(测得到「新 reader + 旧 disjoint」窗口),改后绿。

def test_load_swap_never_tears_query(tmp_path, fast_switch):
    from ipdb._sources._lmdb import disjoint_path, open_env_read, read_ptr

    s = _S(tmp_path)
    base = s._lmdb_base
    # 8 个纪元目录(偶数位 = 不相交 D,奇数位 = 嵌套 N),轮换写 ptr:
    # 被换下的旧 env 在槽被替换后由引用计数立刻 GC-close,而 py-lmdb 的
    # 「同进程已打开」注册表要等 close() 走完才注销;若只有 2 个纪元来回
    # 切,下一次 open 同路径会撞进这个 GC-close 窗口(实测偶发
    # "already open in this process"——与被测的撕裂窗口无关的 py-lmdb
    # 注册表竞态)。8 路轮换让同路径重现隔 >10ms,竞态实际不可达。
    # 每个纪元目录独立构建一份(rebuild_lmdb 每 base 只保留最新纪元,
    # 同一 base 连建会把老纪元 prune 掉);建完把纪元目录改名挂到源自己
    # 的 _lmdb_base 名下(load() 按 filename 派生的 base 找 ptr/纪元目录)。
    EPOCHS = [101, 202, 303, 404, 505, 606, 707, 808]
    for i, ep in enumerate(EPOCHS):
        b, _ = _build_env(tmp_path,
                          _DISJOINT if i % 2 == 0 else _NESTED,
                          f"swap-{i}")
        shutil.move(str(b.parent / f"{b.name}.{read_ptr(b)}"),
                    str(tmp_path / f"{base.name}.{ep}"))
    ptr, side = base.parent / f"{base.name}.ptr", disjoint_path(base)
    flags = {ep: (i % 2 == 0) for i, ep in enumerate(EPOCHS)}

    # cleanup_stale 会把 ptr 不指向的纪元目录当垃圾删掉(IP_RADAR_POOL_CHILD
    # 下是 no-op,批查询 worker 同款豁免)——测试里两端纪元都要活,借用同款旗标。
    old_flag = os.environ.get("IP_RADAR_POOL_CHILD")
    os.environ["IP_RADAR_POOL_CHILD"] = "1"
    try:
        stop = threading.Event()
        errors: list[BaseException] = []
        loads = 0

        def writer():
            nonlocal loads
            idx = 0
            while not stop.is_set():
                epoch = EPOCHS[idx % len(EPOCHS)]
                side.write_text(f"{epoch} {int(flags[epoch])}")   # 先 sidecar
                ptr.write_text(str(epoch))                        # 后 ptr(生产同序)
                try:
                    s.load()
                except BaseException as e:     # noqa: BLE001 — 原样传回主线程
                    errors.append(e)
                    stop.set()
                    return
                loads += 1
                idx += 1

        def reader():
            # 单读线程:两个自旋读者会把写线程饿到 ~200 load/s(GIL 实测),
            # 一个读者下写线程 ~700 load/s,窗口采样密度反而更高。
            while not stop.is_set():
                try:
                    if s.query(PROBE) == {}:
                        errors.append(AssertionError(
                            f"查询 {PROBE} 返回空:load 换向撕开了"))
                        stop.set()
                        return
                except BaseException as e:     # noqa: BLE001
                    errors.append(e)
                    stop.set()
                    return

        ptr.write_text(str(EPOCHS[0]))         # 起点先落盘上状态
        side.write_text(f"{EPOCHS[0]} 1")
        s.load()
        wt = threading.Thread(target=writer)
        rt = threading.Thread(target=reader)
        wt.start()
        rt.start()
        deadline = time.monotonic() + 2.0
        while time.monotonic() < deadline and loads <= 200:
            time.sleep(0.01)
        stop.set()
        wt.join(timeout=30)
        rt.join(timeout=30)
        # 先看 errors(读者抓到撕裂时的第一手证据),再看写线程活着
        assert not errors, errors[:3]
        assert loads > 200, f"写线程没真在 load:loads={loads}"
    finally:
        if old_flag is None:
            os.environ.pop("IP_RADAR_POOL_CHILD", None)
        else:
            os.environ["IP_RADAR_POOL_CHILD"] = old_flag


# ── 兼容属性回环 ──

def test_compat_properties_roundtrip(tmp_path):
    import lmdb
    s = _S(tmp_path)
    env = lmdb.open(str(tmp_path / "raw4.lmdb"), map_size=1 << 20)
    # 逐个赋值
    s._reader = env
    s._disjoint = True
    assert s._reader is env
    assert s._disjoint is True
    assert s.health().loaded is True
    # 置 None:loaded 翻 False,_disjoint 不变
    s._reader = None
    assert s.health().loaded is False
    assert s._disjoint is True
    # 元组赋值写法(tests/core/test_same_start_store_both.py:254 同款)
    s._reader, s._disjoint = env, False
    assert s._reader is env and s._disjoint is False
    env.close()
    # v6 同款
    env6 = lmdb.open(str(tmp_path / "raw6.lmdb"), map_size=1 << 20)
    s._reader6 = env6
    s._disjoint6 = True
    assert s._reader6 is env6 and s._disjoint6 is True
    s._reader6 = None
    assert s._disjoint6 is True
    env6.close()


# ── _load_v6_side 的落点 ──

def test_load_v6_side_lands_in_slot(tmp_path):
    _build_env(tmp_path, _NESTED6, "v6side", ip_version=6)
    s = _S(tmp_path)
    s._load_v6_side()
    r6, d6, _, _ = load_v6_side_state(s._lmdb6_base)
    assert s._reader6 is r6
    assert s._disjoint6 == d6
    assert s._pair6 == (r6, d6)


# ── 不许拷贝回来(先例 tests/source_infra/test_source_query_shapes.py:26-32)──

def test_no_copied_lifecycle_overrides():
    assert "load" not in ChineseISPSource.__dict__
    assert "query" not in ChineseISPSource.__dict__
    assert "query" not in IPinfoLiteSource.__dict__
    assert "_query6" not in IPinfoLiteSource.__dict__
