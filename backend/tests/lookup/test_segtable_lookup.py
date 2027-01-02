"""查询接段表(#2150 a2 / 工单 #2188):开关 IP_RADAR_SEGTABLE=1 时 collect
先在段表定位一次,只问成员源 + 待刷新源(stale 集)+ 不在表里的源;
开关关时执行路径与接线前逐字相同。

夹具做法与 test_lookup_split.py 同款(真源类 + rebuild_lmdb 临时小库,
install_sources 公开门换源表),段表用 build_family 在进程内建(读方句柄
先收起再建,py-lmdb 同路径同进程单句柄)。逐字节门(设计 §7 步骤 2):
500 个真实地址 lookup_with_input 开关两臂的结果与观察列表逐字节相同。
"""

from __future__ import annotations

import dataclasses
import ipaddress
import logging
import random

import orjson
import pytest

from ipdb import _registry
from ipdb import _segtable as st
from ipdb._sources import _lmdb


# 与 test_lookup_split.py 同三源:两个威胁类 + 一个资产类
SOURCES = ("abuseipdb", "blocklist_de", "danmeuk_tor")

V4_RECORDS = {
    "abuseipdb": [
        ("9.9.9.9", [{"classification_type": "abuse-reports",
                      "verdict": "malicious", "reliability": 0.9,
                      "first_seen": "2026-03-01", "last_seen": "2026-03-02"}]),
        ("5.6.7.8", [{"classification_type": "abuse-reports",
                      "verdict": "malicious", "reliability": 0.9,
                      "first_seen": "2026-04-01"}]),
    ],
    "blocklist_de": [
        ("9.9.9.9", [{"classification_type": "blacklist",
                      "verdict": "malicious", "reliability": 0.8,
                      "first_seen": "2026-01-01", "last_seen": "2026-05-06"}]),
    ],
    "danmeuk_tor": [
        ("9.9.9.9", [{"classification_type": "tor",
                      "verdict": "suspicious", "reliability": 0.7,
                      "first_seen": "2025-01-01"}]),
    ],
}

BLOCKLIST_568_RECORDS = [
    {"classification_type": "blacklist",
     "verdict": "malicious", "reliability": 0.8},
]


def _new_cidr(net: str):
    n = ipaddress.ip_network(net)
    start = int(n.network_address)
    return (start.to_bytes(4, "big") + bytes([n.prefixlen]),
            f'["{int(n.broadcast_address)}",{{}}]'.encode())


def _seg_snapshot(res, inp, groups):
    """lookup_with_input 三元组 → 字节序列(逐字节门的对拍形状)。"""
    # 记录载荷与结果 dict 里都有 bytes 字段,统一解码后对拍(确定性)
    default = lambda o: o.decode("utf-8", "replace")
    obs = [orjson.dumps(dataclasses.asdict(o), option=orjson.OPT_SORT_KEYS,
                        default=default) for o in inp.observations]
    return (orjson.dumps(res.to_dict(), option=orjson.OPT_SORT_KEYS,
                         default=default),
            orjson.dumps(obs, option=orjson.OPT_SORT_KEYS, default=default),
            orjson.dumps([(c, list(ix)) for c, ix in (groups or [])],
                         option=orjson.OPT_SORT_KEYS, default=default))


def _query_spy(insts):
    """给每个源实例挂 query 间谍,返回记录列表(直接 append 源名)。"""
    calls: list[str] = []
    for s in insts:
        orig = s.query

        def make(orig, name):
            def q(ip):
                calls.append(name)
                return orig(ip)
            return q
        object.__setattr__(s, "query", make(orig, s.name))
    return calls


def _rebuild_source_records(inst, records):
    """单源重建到新纪元并换上读方(查侧能看到新数据)。"""
    _lmdb.rebuild_lmdb(records, inst._lmdb_base, lambda e, d: e.close())
    inst.load()


def _build_table(root, insts):
    """进程内建 v4 表:先收起读方句柄(py-lmdb 同路径单句柄),建完换回。"""
    for s in insts:
        s._set_reader4(None, False)
    try:
        st.build_family("v4", root, sources=st.collect_sources("v4"))
    finally:
        for s in insts:
            s.load()


@pytest.fixture
def seg_env(tmp_path, monkeypatch):
    monkeypatch.setenv("IP_RADAR_SEGTABLE", "1")
    # 写侧建表开关(review-T16-writer-r1 P1-2;r2 修:过期标记在建表门之前,
    # 不受此开关控制;这里开它是因为钩子测试还要走登记建表的路)
    monkeypatch.setenv("IP_RADAR_SEGTABLE_BUILD", "1")
    monkeypatch.setenv("IP_RADAR_DATA_DIR", str(tmp_path))
    proto = {}
    for s in _registry.sources():
        proto.setdefault(s.name, type(s))
    insts = [proto[name](tmp_path) for name in SOURCES]
    by_name = dict(zip(SOURCES, insts))
    envs = []
    for name in SOURCES:
        _lmdb.rebuild_lmdb(V4_RECORDS[name], by_name[name]._lmdb_base,
                           lambda e, d: envs.append(e))
    for e in envs:
        e.close()   # py-lmdb 同进程同路径禁双开
    _registry.install_sources(insts)
    _reset_segtable_state()
    _build_table(tmp_path, insts)
    for s in insts:
        s.load()
    yield tmp_path, insts
    st._timer_stop.set()
    st._timer_wake.set()
    t = st._timer_thread
    if t is not None:
        t.join(timeout=10)
    st._timer_stop.clear()
    st._timer_wake.clear()
    _reset_segtable_state()


def _reset_segtable_state():
    st._views.clear()
    with st._stale_lock:
        st._stale.clear()
        st._stale_blooms.clear()  # T20: 布隆记录随过期集一起复位
    st._long_deferred.clear()  # T21: 让路标记随过期集一起复位
    st._degraded.clear()
    st._degrade_counts.clear()
    st._noread_warned.clear()   # T41 r2:停读告知随降级态一起复位(否则
    # 同进程先跑的拒载测试会吞掉后续用例的 caplog 断言)
    st._fullskip_streak.clear()       # #2337 r2:全跳连续计数随降级态一起复位
    st._fullskip_streak_max.clear()
    st._fullskip_info_done.clear()
    st._fullskip_probe_inflight.clear()


def _run_arm(arm, ip):
    """单臂跑一次 lookup_with_input 对拍快照;arm="off" 先关开关清视图。"""
    if arm == "off":
        st._views.clear()
    return _seg_snapshot(*_registry.lookup_with_input(ip))


def _500_ips():
    """确定性 500 地址(seed=2150,#2151 样本生成法同款):固定命中/脱靶
    钉样本 + 随机公网 v4。"""
    rng = random.Random(2150)
    ips = ["9.9.9.9", "5.6.7.8", "8.8.8.8"]
    while len(ips) < 500:
        ip = f"{rng.randrange(1, 224)}.{rng.randrange(0, 256)}." \
             f"{rng.randrange(0, 256)}.{rng.randrange(1, 255)}"
        addr = ipaddress.ip_address(ip)
        if addr.is_global and not addr.is_multicast:   # 跳过保留段(走守卫短路,不进 collect)
            ips.append(ip)
    return ips


# ---------------------------------------------------------------- 门 ----


def test_byte_identical_on_vs_off(seg_env, monkeypatch):
    """逐字节门(#2188 硬门):同一批 500 地址,开关关/开两臂的
    lookup_with_input(结果, 观察列表, 分组)逐字节相同。"""
    root, insts = seg_env
    monkeypatch.delenv("IP_RADAR_SEGTABLE")
    off = [_run_arm("off", ip) for ip in _500_ips()]
    monkeypatch.setenv("IP_RADAR_SEGTABLE", "1")
    st._views.clear()   # 两臂同进程,清掉关臂留下的缓存视图
    on = [_run_arm("on", ip) for ip in _500_ips()]
    assert off == on


def test_switch_on_queries_members_only(seg_env, monkeypatch):
    """开关开:非成员源不问(跳过等价于「问了也空」,任务书要点 1);
    5.6.7.8 只有 abuseipdb 有区间,且两臂逐字节相同。"""
    root, insts = seg_env
    calls = _query_spy(insts)
    on = _run_arm("on", "5.6.7.8")
    assert calls == ["abuseipdb"]
    monkeypatch.delenv("IP_RADAR_SEGTABLE")
    off = _run_arm("off", "5.6.7.8")
    assert on == off


def test_switch_off_never_touches_segtable(seg_env, monkeypatch):
    """开关关:collect 短路在最前面,连 get_view 都不许碰(任务书要点 5)。"""
    root, insts = seg_env
    monkeypatch.delenv("IP_RADAR_SEGTABLE")
    monkeypatch.setattr(st, "get_view",
                        lambda *a, **k: (_ for _ in ()).throw(
                            AssertionError("switch off must not call get_view")))
    res, inp, groups = _registry.lookup_with_input("9.9.9.9")
    assert res.classifications  # 三源都有记录,正常取数


def test_stale_source_asked_despite_nonmember(seg_env, monkeypatch):
    """裁决 1a:源重建终态入 stale 集;表未换新之前该源照旧直问,
    新纪元新增覆盖不被漏问(宁少算),两臂逐字节相同。"""
    root, insts = seg_env
    by_name = {s.name: s for s in insts}
    # blocklist_de 加新覆盖 5.6.7.8(新纪元),段表仍是旧纪元
    _rebuild_source_records(
        by_name["blocklist_de"],
        V4_RECORDS["blocklist_de"] + [("5.6.7.8", BLOCKLIST_568_RECORDS)])
    # 终态钩子:源任务 done → 入 stale 集(两族各记一条 (族, 源名))
    st.on_task_terminal({"source": "blocklist_de", "state": "done"})
    assert ("v4", "blocklist_de") in st._stale
    calls = _query_spy(insts)
    on = _run_arm("on", "5.6.7.8")
    assert "blocklist_de" in calls      # 非成员但在集里 → 直问
    monkeypatch.delenv("IP_RADAR_SEGTABLE")
    off = _run_arm("off", "5.6.7.8")
    assert on == off                    # 开臂不漏新覆盖


def test_reconcile_after_table_swap_removes_stale(seg_env):
    """裁决 1b:源纪元领先表纪元时在集里(非成员也直问);换表追平后
    对账出集,非成员恢复跳过。"""
    root, insts = seg_env
    by_name = {s.name: s for s in insts}
    _rebuild_source_records(
        by_name["blocklist_de"],
        V4_RECORDS["blocklist_de"] + [("5.6.7.8", BLOCKLIST_568_RECORDS)])
    st._views.clear()                    # 首取视图即对账:纪元落后 → 进集
    calls = _query_spy(insts)
    _registry.lookup_with_input("8.8.8.8")
    assert calls == ["blocklist_de"]     # 表视它非成员,纪元落后 → 直问
    with st._stale_lock:
        assert ("v4", "blocklist_de") in st._stale
    # 换表(表纪元追平源纪元)→ get_view 换视图 → 对账 → 出集
    _build_table(root, insts)
    calls2 = _query_spy(insts)
    _registry.lookup_with_input("8.8.8.8")   # 这次 get_view 才换视图并对账
    with st._stale_lock:
        assert ("v4", "blocklist_de") not in st._stale
    # 8.8.8.8 无任何源覆盖 → 合法全跳照跳、零直问(#2337 r2:地址可以
    # 无覆盖,哨兵旧语义已废);「出集恢复跳过」契约恢复原样。
    assert calls2 == []


def test_startup_reconcile_puts_lagging_source_in_set(seg_env):
    """裁决 1c:进程重启(_views 清空)后第一次拿到视图即对账,
    纪元仍落后的源进集(直问),不被表漏掉。"""
    root, insts = seg_env
    by_name = {s.name: s for s in insts}
    _rebuild_source_records(
        by_name["blocklist_de"],
        V4_RECORDS["blocklist_de"] + [("5.6.7.8", BLOCKLIST_568_RECORDS)])
    # 模拟重启:视图缓存与 stale 集全空;表 meta 纪元落后于源当前纪元
    st._views.clear()
    with st._stale_lock:
        st._stale.clear()
        st._stale_blooms.clear()  # T20: 布隆记录随过期集一起复位
    st._long_deferred.clear()  # T21: 让路标记随过期集一起复位
    calls = _query_spy(insts)
    _registry.lookup_with_input("5.6.7.8")
    with st._stale_lock:
        assert ("v4", "blocklist_de") in st._stale
    assert "blocklist_de" in calls


def test_bad_meta_degrades_warn_once_then_recovers(seg_env, caplog):
    """裁决 2:load 抛错 → 该族降级全源直问,warning 每族每进程一次,
    恢复时 info 一次;计数器只进一。"""
    root, insts = seg_env
    epoch_dir = root / f"segtable.v4.{_lmdb.read_ptr(root / 'segtable.v4')}"
    meta = epoch_dir / "meta.json"
    good = meta.read_text()
    meta.write_text("{broken")
    try:
        with caplog.at_level(logging.WARNING, logger="ipdb._segtable"):
            calls = _query_spy(insts)
            _registry.lookup_with_input("5.6.7.8")
            assert sorted(calls) == sorted(SOURCES)   # 降级 = 全源直问
            warnings = [r for r in caplog.records if r.levelno == logging.WARNING]
            assert len(warnings) == 1
            assert st._degrade_counts.get("v4") == 1
            calls2 = _query_spy(insts)
            _registry.lookup_with_input("5.6.7.8")
            warnings2 = [r for r in caplog.records if r.levelno == logging.WARNING]
            assert len(warnings2) == 1                # 不刷屏
            assert st._degrade_counts.get("v4") == 2  # 计数照记,告警只一次
    finally:
        meta.write_text(good)
    with caplog.at_level(logging.INFO, logger="ipdb._segtable"):
        calls3 = _query_spy(insts)
        _registry.lookup_with_input("5.6.7.8")
        assert calls3 == ["abuseipdb"]                # 恢复成员跳过
        assert any(r.levelno == logging.INFO for r in caplog.records)


@pytest.mark.parametrize("mutate", ["format2", "no-format-key"])
def test_old_format_table_degrades_and_warns_once(seg_env, caplog, mutate):
    """T41 r2(P2-A):格式 2 表(及缺键 = 格式 1 旧表)拒载 → 查询与
    扫描都降级:全源直问 / scan_view 回 None;停读告知每 (family,
    format) 每进程恰一条(P1-C 去重),降级 warning 也只一条。"""
    import json
    root, insts = seg_env
    epoch_dir = root / f"segtable.v4.{_lmdb.read_ptr(root / 'segtable.v4')}"
    meta = epoch_dir / "meta.json"
    good = meta.read_text()
    d = json.loads(good)
    if mutate == "format2":
        d["format"] = 2
    else:
        d.pop("format")   # 缺键 = 格式 1(旧口径,同下场)
    meta.write_text(json.dumps(d))
    st._views.clear()   # 缓存里的格式 3 视图作废,逼下一次查询重 load
    try:
        with caplog.at_level(logging.WARNING, logger="ipdb._segtable"):
            calls = _query_spy(insts)
            _registry.lookup_with_input("5.6.7.8")
            assert sorted(calls) == sorted(SOURCES)   # 拒载 = 全源直问
            assert st.scan_view("v4") is None          # 扫描侧同款降级
            calls2 = _query_spy(insts)
            _registry.lookup_with_input("5.6.7.8")    # 连查两次
            assert sorted(calls2) == sorted(SOURCES)
            noread = [r for r in caplog.records
                      if "no longer read" in r.getMessage()]
            assert len(noread) == 1                    # 停读告知恰一条
            degrade = [r for r in caplog.records
                       if "falls" in r.getMessage()]
            assert len(degrade) == 1                   # 降级 warning 不刷屏
            # 计数按接线各记一条:查询×2 + 扫描×1 = 3(拒载视图不进
            # 缓存,每条接线都重 load;评审件写 == 1 是按降级门短路
            # 估计,实际门在取视图之后,如实钉实测值)
            assert st._degrade_counts.get("v4") == 3
    finally:
        meta.write_text(good)
    st._views.clear()


def test_v6_query_with_v4_table_only_asks_all(seg_env):
    """v6 侧没建表(本夹具只建 v4)→ v6 查询全源直问,不受 v4 表影响。"""
    root, insts = seg_env
    calls = _query_spy(insts)
    _registry.lookup_with_input("2a00:1450:4001::1")
    assert sorted(calls) == sorted(SOURCES)


def test_valid_json_missing_keys_degrades_not_crashes(seg_env, caplog):
    """OCR-2192-1/2:meta.json 合法 JSON 但缺键(nseg)→ 降级全源直问,
    不许把整条 lookup 打挂(KeyError 穿透 = 接线新引入的崩法)。"""
    import json
    root, insts = seg_env
    epoch_dir = root / f"segtable.v4.{_lmdb.read_ptr(root / 'segtable.v4')}"
    meta = epoch_dir / "meta.json"
    good = meta.read_text()
    d = json.loads(good)
    d.pop("nseg")
    meta.write_text(json.dumps(d))
    with caplog.at_level(logging.WARNING, logger="ipdb._segtable"):
        calls = _query_spy(insts)
        res, inp, groups = _registry.lookup_with_input("5.6.7.8")   # 不抛
        assert sorted(calls) == sorted(SOURCES)
        assert len([r for r in caplog.records
                    if r.levelno == logging.WARNING]) == 1
    # 恢复表文件后查询路径照常;不验证跳过恢复语义(OCR-2192-3 另测)


def test_members_bug_warns_once_across_queries(seg_env, caplog, monkeypatch):
    """OCR-2192-3:members() 意外抛错的降级路径,连续多次查询 warning
    仍只一次(恢复判定不许把 degraded 清掉再告警,日志无界增长)。"""
    root, insts = seg_env
    _registry.lookup_with_input("5.6.7.8")   # 先把视图装进缓存
    monkeypatch.setattr(st.SegTable, "members",
                        lambda self, ip: (_ for _ in ()).throw(
                            ValueError("bug: members on collect path")))
    with caplog.at_level(logging.WARNING, logger="ipdb._segtable"):
        for _ in range(3):
            calls = _query_spy(insts)
            _registry.lookup_with_input("5.6.7.8")
            assert sorted(calls) == sorted(SOURCES)
        warnings = [r for r in caplog.records if r.levelno == logging.WARNING]
        assert len(warnings) == 1
        # #2337 r2 后第一次 members 抛错即降级,后续查询走降级门
        # (query_skip_names 开头直接 None,不再到 members)→ 计数只 1;
        # calls 断言不变(两态都是全源直问)。
        assert st._degrade_counts.get("v4") == 1


def test_fullskip_streak_probe_hits_degrades(seg_env, caplog, monkeypatch):
    """#2337 r2 裁决 ②探针命中支:members() 静默回空(不抛,正是
    #2337 bench 全空的形态)+ 直问真有源(9.9.9.9)→ 达阈值前的查询
    照旧全跳零直问(行为与哨兵引入前一致);达阈值探针问表内源,有
    命中 → 走既有降级(本查询退全源直问,WARNING 一条带原因),之后
    查询走降级门全源直问。"""
    root, insts = seg_env
    monkeypatch.setattr(st, "FULLSKIP_PROBE_STREAK", 3)
    with caplog.at_level(logging.INFO, logger="ipdb._segtable"):
        _registry.lookup_with_input("5.6.7.8")   # 首取:载入 + INFO
        assert any("view loaded" in r.getMessage() for r in caplog.records)
    monkeypatch.setattr(st.SegTable, "members", lambda self, ip: [])
    with caplog.at_level(logging.WARNING, logger="ipdb._segtable"):
        for _ in range(2):                        # 未达阈值:全跳零直问
            calls = _query_spy(insts)
            _registry.lookup_with_input("9.9.9.9")
            assert calls == []
        assert st._fullskip_streak.get("v4") == 2
        calls = _query_spy(insts)                 # 第 3 条:探针 + 降级
        _registry.lookup_with_input("9.9.9.9")
        assert "abuseipdb" in calls               # 探针真问过且命中
        assert sorted(set(calls)) == sorted(SOURCES)  # 本查询退全源直问
        warnings = [r for r in caplog.records if r.levelno == logging.WARNING]
        assert len(warnings) == 1
        assert "fullskip streak" in warnings[0].getMessage()
    assert st._degraded == {"v4"}
    assert st._degrade_counts == {"v4": 1}
    assert st.status()["degrade_count"] == {"v4": 1}
    # 之后查询:降级门关闭跳过,全源直问
    calls = _query_spy(insts)
    _registry.lookup_with_input("9.9.9.9")
    assert sorted(calls) == sorted(SOURCES)
    assert st._fullskip_streak_max == {"v4": 3}   # 本进程最大连续值留档


def test_fullskip_streak_probe_misses_legit(seg_env, caplog, monkeypatch):
    """#2337 r2 裁决 ②探针无命中支:members() 恒回空 + 地址无任何源
    覆盖(8.8.8.8)→ 合法无覆盖:不降级、INFO 每进程每族一次、连续
    计数清零,查询行为与哨兵引入前完全一致(每条都零直问;探针那一条
    只有探针自己的表内源问询,collect 不多问)。"""
    root, insts = seg_env
    monkeypatch.setattr(st, "FULLSKIP_PROBE_STREAK", 3)
    _registry.lookup_with_input("5.6.7.8")   # 首取视图
    monkeypatch.setattr(st.SegTable, "members", lambda self, ip: [])
    with caplog.at_level(logging.INFO, logger="ipdb._segtable"):
        for _ in range(2):                        # 未达阈值:零直问
            calls = _query_spy(insts)
            _registry.lookup_with_input("8.8.8.8")
            assert calls == []
        calls = _query_spy(insts)                 # 第 3 条:探针无命中
        _registry.lookup_with_input("8.8.8.8")
        # 探针问过表内源(真问了一次),但 collect 不多问:探针问的源名
        # 就是 spy 记下的全部调用
        assert sorted(calls) == sorted(SOURCES)
        legit = [r for r in caplog.records
                 if r.levelno == logging.INFO
                 and "probe threshold" in r.getMessage()]
        assert len(legit) == 1
        assert not st._degraded and not st._degrade_counts
    assert st._fullskip_streak == {}              # 计数清零
    assert st._fullskip_streak_max == {"v4": 3}
    calls = _query_spy(insts)                     # 行为不变:又全跳零直问
    _registry.lookup_with_input("8.8.8.8")
    assert calls == []


def test_fullskip_probe_respects_allowed_sources(seg_env, caplog, monkeypatch):
    """OCR-2336-2(r2 二跑):探针直问源集与本次请求 allowed_sources
    求交——未授权请求不以它的名义对名单外源发起真问(名单外源零 IO);
    命中判据 = 「本次请求本可问的源有数据而表说没有」。夹具三源都盖
    9.9.9.9:名单只给 blocklist_de → 探针只问它、照样命中 → 降级
    (授权门未绕过且证据仍成立);之后降级门全源直问也仍名单内。"""
    root, insts = seg_env
    monkeypatch.setattr(st, "FULLSKIP_PROBE_STREAK", 3)
    _registry.lookup_with_input("5.6.7.8")   # 首取视图
    monkeypatch.setattr(st.SegTable, "members", lambda self, ip: [])
    allowed = frozenset({"blocklist_de"})
    with caplog.at_level(logging.WARNING, logger="ipdb._segtable"):
        for _ in range(2):                        # 未达阈值:零直问
            calls = _query_spy(insts)
            _registry.lookup_with_input("9.9.9.9", allowed_sources=allowed)
            assert calls == []
        calls = _query_spy(insts)                 # 第 3 条:探针 + 降级
        _registry.lookup_with_input("9.9.9.9", allowed_sources=allowed)
        # 名单外源(abuseipdb / danmeuk_tor,同样真覆盖 9.9.9.9)探针
        # 零问询——授权门未绕过;名单内 blocklist_de 有数据而表说没有
        # → 命中 → 降级(探针 + collect 各问一次 blocklist_de)
        assert "abuseipdb" not in calls and "danmeuk_tor" not in calls
        assert calls.count("blocklist_de") == 2
        warnings = [r for r in caplog.records if r.levelno == logging.WARNING]
        assert len(warnings) == 1
        assert "fullskip streak" in warnings[0].getMessage()
    assert st._degraded == {"v4"}
    calls = _query_spy(insts)                     # 之后:降级门,仍名单内直问
    _registry.lookup_with_input("9.9.9.9", allowed_sources=allowed)
    assert calls == ["blocklist_de"]


# ------------------------------------------------- r2 修复用例(4 条)----

def test_stale_keys_are_family_scoped(seg_env):
    """R1 双族洗白堵口:r2 前置红文(扁平集)——
    assert ("v4", "blocklist_de") in st._stale → Failed: set 内只有 "blocklist_de"。
    集合元素 = (族, 源名);v4 对账追平只出 v4 键,v6 键留在集里(本用例夹具只建
    v4 表,只断言集合成员:v6 键不会被 v4 对账摘掉),v4 不得洗白 v6。"""
    root, insts = seg_env
    _registry.lookup_with_input("8.8.8.8")   # v4 首取:对账一次,集空
    assert st._stale == set()
    by_name = {s.name: s for s in insts}
    _rebuild_source_records(by_name["blocklist_de"],
                            V4_RECORDS["blocklist_de"]
                            + [("5.6.7.8", BLOCKLIST_568_RECORDS)])
    st.on_task_terminal({"source": "blocklist_de", "state": "done"})
    with st._stale_lock:
        assert ("v4", "blocklist_de") in st._stale
        assert ("v6", "blocklist_de") in st._stale
    # v4 表重建追平新纪元 → 换表首取对账只清 v4 键
    _build_table(root, insts)
    st._views.clear()
    _registry.lookup_with_input("8.8.8.8")
    with st._stale_lock:
        assert ("v4", "blocklist_de") not in st._stale
        assert ("v6", "blocklist_de") in st._stale


def test_batch_pool_worker_reconcile_on_fingerprint_change(seg_env):
    """R2 worker 漏问堵口:worker spawn 不跑 UpdateManager、终态钩子不触发;
    r2 前置红文——_ensure_fresh_registry 只 load_db,重建过的源不入集:
    assert ('v4', 'blocklist_de') in st._stale → AssertionError: assert ... in set()。
    指纹变化分支里 load_db 后同分支全源对账,该源被直问。"""
    from ipdb import _batch_pool
    root, insts = seg_env
    by_name = {s.name: s for s in insts}
    _registry.lookup_with_input("8.8.8.8")   # 预热视图缓存(建表纪元)
    # worker 场景:只改数据 + 指纹锚,不走 on_task_terminal
    _rebuild_source_records(by_name["blocklist_de"],
                            V4_RECORDS["blocklist_de"]
                            + [("5.6.7.8", BLOCKLIST_568_RECORDS)])
    fp_saved = _batch_pool._POOL_EPOCH_FP
    try:
        _batch_pool._POOL_EPOCH_FP = None   # 强制进指纹变化分支
        _batch_pool._fp_cache["entry"] = None
        calls = _query_spy(insts)
        _batch_pool._ensure_fresh_registry()
        with st._stale_lock:
            assert ("v4", "blocklist_de") in st._stale
        _registry.lookup_with_input("5.6.7.8")
        # 5.6.7.8 是表内成员(abuseipdb)→ 必问;blocklist_de 新覆盖但非
        # 成员,r2 修后因 stale 留在集里也问(r2 前被跳过 → 红)。
        assert "blocklist_de" in calls
    finally:
        _batch_pool._POOL_EPOCH_FP = fp_saved
        _batch_pool._fp_cache["entry"] = None


def test_table_swap_with_lagging_epochs_keeps_stale(seg_env):
    """R4 守卫用例「换表但纪元仍落后仍在集里」:r2 前置红文(扁平集)——
    assert ("v4", "blocklist_de") in st._stale → Failed。伪造换表(新纪元
    目录 + ptr 指过去,meta 仍记建表时的源纪元),对账发现源纪元超前 →
    该源留在集里,查询直问不跳。"""
    import shutil
    root, insts = seg_env
    _registry.lookup_with_input("8.8.8.8")   # 首取对账,集空
    assert st._stale == set()
    by_name = {s.name: s for s in insts}
    _rebuild_source_records(by_name["blocklist_de"],
                            V4_RECORDS["blocklist_de"]
                            + [("5.6.7.8", BLOCKLIST_568_RECORDS)])
    st.on_task_terminal({"source": "blocklist_de", "state": "done"})
    base = st.table_base("v4", root)
    old_epoch = _lmdb.read_ptr(base)
    new_epoch = old_epoch + 1
    shutil.copytree(root / f"segtable.v4.{old_epoch}",
                    root / f"segtable.v4.{new_epoch}")
    base.write_text(str(new_epoch))   # 换表:ptr 换新纪元,meta 仍是旧纪元
    st._views.clear()
    calls = _query_spy(insts)
    _registry.lookup_with_input("5.6.7.8")
    with st._stale_lock:
        assert ("v4", "blocklist_de") in st._stale
    assert "blocklist_de" in calls


def test_reconcile_before_publish_bad_meta_never_cached(seg_env):
    """R3 对账先于发布:r2 前置红文——第二次查询缓存命中坏视图、恢复跳过:
    assert sorted(calls2) == sorted(SOURCES) → Failed: calls2 == []。
    meta["epochs"] 长度不齐 → 对账 ValueError,视图不入缓存,两次查询都
    降级全源直问,坏视图不滞留缓存。"""
    root, insts = seg_env
    base = st.table_base("v4", root)
    epoch = _lmdb.read_ptr(base)
    meta_path = _lmdb.env_dir(base, epoch) / "meta.json"
    meta = orjson.loads(meta_path.read_bytes())
    meta["epochs"] = meta["epochs"][:-1]   # 合法 JSON、长度与 names 不齐
    meta_path.write_bytes(orjson.dumps(meta))
    st._views.clear()
    calls1 = _query_spy(insts)
    _registry.lookup_with_input("8.8.8.8")
    assert sorted(calls1) == sorted(SOURCES)
    assert "v4" not in st._views
    calls2 = _query_spy(insts)
    _registry.lookup_with_input("8.8.8.8")
    assert sorted(calls2) == sorted(SOURCES)


def test_fullskip_probe_no_askable_keeps_streak(seg_env, caplog, monkeypatch):
    """OCR-2336-1 三跑:askable 空(表内源全 stale / 全被名单排除)=
    零证据——探针零直问,不消耗每族一次的 INFO,不降级;计数退回
    阈值以下(OCR-2336-3 五跑:重试按阈值节拍,不逐条跑探针装配)。"""
    root, insts = seg_env
    monkeypatch.setattr(st, "FULLSKIP_PROBE_STREAK", 3)
    _registry.lookup_with_input("5.6.7.8")
    monkeypatch.setattr(st.SegTable, "members", lambda self, ip: [])
    with caplog.at_level(logging.INFO, logger="ipdb._segtable"):
        for _ in range(4):            # 第 3 条起触发探针,但 askable 全空
            calls = _query_spy(insts)
            _registry.lookup_with_input("9.9.9.9",
                                        allowed_sources=frozenset({"ghost"}))
            assert calls == []        # 零直问
        assert not st._degraded and not st._degrade_counts
        # 条 3 探针零证据后计数退回阈值以下(OCR-2336-3 五跑:重试按
        # 阈值节拍,不逐条跑探针装配),条 4 从 0 重计 → 终值 1
        assert st._fullskip_streak == {"v4": 1}
        info = [r for r in caplog.records if r.levelno == logging.INFO]
        assert info == []             # 「直问无命中」的 INFO 不许出现


def test_fullskip_probe_all_queries_raised(seg_env, caplog, monkeypatch):
    """OCR-2336-1 五跑:探针单源全抛错 = 一次都没问成(asked 0)=
    零证据——不清零成 legit、不消耗 INFO、不降级,计数退回阈值以下。"""
    root, insts = seg_env
    monkeypatch.setattr(st, "FULLSKIP_PROBE_STREAK", 3)
    _registry.lookup_with_input("5.6.7.8")
    monkeypatch.setattr(st.SegTable, "members", lambda self, ip: [])
    for s in insts:                   # 探针装配可达,但每次 query 都抛
        object.__setattr__(s, "query",
                           lambda ip, _n=s.name: (_ for _ in ()).throw(
                               RuntimeError("probe boom")))
    with caplog.at_level(logging.INFO, logger="ipdb._segtable"):
        for i in range(3):            # 条 3 达阈值 → 探针全抛错
            calls = _query_spy(insts)
            _registry.lookup_with_input("9.9.9.9")
            if i < 2:
                assert calls == []    # 未达阈值:零直问
            else:
                # 探针自身各问一次(spy 记到);全抛错 → asked 0 →
                # 零证据,collect 不再问(spy 无第 4 条记录)
                assert sorted(calls) == sorted(SOURCES)
        assert not st._degraded and not st._degrade_counts
        assert st._fullskip_streak == {"v4": 0}   # 退回阈值以下
        info = [r for r in caplog.records if r.levelno == logging.INFO]
        assert info == []


def test_fullskip_probe_inflight_single_probe(monkeypatch):
    """OCR-2336-2 三跑:在飞标记——占到了才探;占不到的并发请求照旧
    全跳,不各自再发一轮探针(阈值跨越一次只探一次)。"""
    assert st._try_begin_fullskip_probe("v4") is True
    assert st._try_begin_fullskip_probe("v4") is False
    assert st._try_begin_fullskip_probe("v6") is True
    st._end_fullskip_probe("v4")
    assert st._try_begin_fullskip_probe("v4") is True
    st._end_fullskip_probe("v4")
    st._end_fullskip_probe("v6")
