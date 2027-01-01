# backend/tests/lookup/test_scan_units.py
"""#444 A 步:按键序扫描(_scan.py)的一致性钉。

核心合同(规格 §4.2):扫描单元的 result 与「在同一地址上调查询接口」
逐字段相同——期望值一律走真查询接口(夹具源 load 进 _registry 后
lookup(ip, asof=T)),不用手搓期望形状。

夹具数据布局(四威胁源 + 一资产类源):
- abuseipdb(威胁,嵌套库):大网段 1.0.0.0/16 套小网段 1.0.2.0/24、
  单地址 1.0.2.9(小网段内,钉「单地址优先于覆盖网段」)、9.9.9.9(多源
  同址);v6 族 2606:4700::1 单地址 + 2a00:1450:4001::/48 网段。
- blocklist_de(威胁,不相交库):9.9.9.9 单地址 + 10.0.0.0/8(保留
  网络地址的网段单元)。
- firehol(威胁,不相交库):1.0.1.0/24、3.3.0.0/16、6.9.0.0/16 网段 +
  4.4.4.4 单地址。
- greensnow(威胁,手搭库):3.3.3.3 单地址带字典引用证据
  (encode_value_ref)、1.0.9.9 单地址(嵌套大网段内、小网段外)、
  8.0.0.0→8.0.0.10 非对齐范围(不恰为一个 CIDR → 跳过计数)。
- danmeuk_tor(资产类):9.9.9.9(有威胁源,该地址仍产单元)、5.5.5.5
  (只有资产类 → 不产单元)。

相位纪律(py-lmdb 同进程同路径禁双开):建库(rebuild 后关 env)→
夹具源 load + 算 oracle → 关读句柄 → 开扫描器 → close → 再 load_db。
"""
from pathlib import Path

import orjson
import pytest
import lmdb

import ipaddress
from datetime import datetime, timezone

from ipdb import _registry
from ipdb._scan import open_unit_scanner
from ipdb._sources._lmdb import (
    HARVEST_REV,
    detect_disjoint,
    encode_key,
    encode_key6,
    encode_value,
    encode_value_ref,
)


@pytest.fixture(autouse=True)
def _unquarantine_greensnow():
    """#1747:greensnow 在默认注册表被许可停用·代码钉死(_LICENSE_DISABLED);
    本文件夹具刻意拿它做扫描一致性钉,测试里开回来(内存态,
    conftest 的 registry_snapshot_restore 逐测还原)。"""
    _registry.set_disabled(set(_registry.disabled_names())
                           - _registry._LICENSE_DISABLED)

ASOF = 1_765_000_000.0

ABUSEIPDB_V4 = [
    ("1.0.0.0/16", [{"classification_type": "abuse-reports",
                     "verdict": "malicious", "reliability": 0.9,
                     "first_seen": "2026-01-01", "last_seen": "2026-02-01"}]),
    ("1.0.2.0/24", [{"classification_type": "abuse-reports",
                     "verdict": "malicious", "reliability": 0.95,
                     "first_seen": "2026-01-05", "last_seen": "2026-02-10"}]),
    ("1.0.2.128/25", [{"classification_type": "abuse-reports",
                       "verdict": "malicious", "reliability": 0.97,
                       "first_seen": "2026-01-06"}]),
    ("1.0.2.9", [{"classification_type": "abuse-reports",
                  "verdict": "malicious", "reliability": 0.99,
                  "first_seen": "2026-03-01"}]),
    ("9.9.9.9", [{"classification_type": "abuse-reports",
                  "verdict": "malicious", "reliability": 0.9,
                  "first_seen": "2026-01-05", "last_seen": "2026-02-10"}]),
]
ABUSEIPDB_V6 = [
    ("2a00:1450:4001::/48", [{"classification_type": "abuse-reports",
                              "verdict": "malicious", "reliability": 0.9}]),
    ("2606:4700::1", [{"classification_type": "abuse-reports",
                       "verdict": "malicious", "reliability": 0.9}]),
]
BLOCKLIST_DE_V4 = [
    ("9.9.9.9", [{"classification_type": "blacklist",
                  "verdict": "malicious", "reliability": 0.8,
                  "first_seen": "2026-01-01", "last_seen": "2026-03-03"}]),
    ("10.0.0.0/8", [{"classification_type": "blacklist",
                     "verdict": "malicious", "reliability": 0.8}]),
    ("1.0.1.0", [{"classification_type": "blacklist",
                  "verdict": "malicious", "reliability": 0.8}]),
    ("3.3.3.4", [{"classification_type": "blacklist",
                  "verdict": "malicious", "reliability": 0.8}]),
    ("1.0.2.130", [{"classification_type": "blacklist",
                    "verdict": "malicious", "reliability": 0.8}]),
]
FIREHOL_V4 = [
    ("1.0.1.0/24", [{"classification_type": "blacklist",
                     "verdict": "malicious", "reliability": 0.7,
                     "first_seen": "2026-01-02", "last_seen": "2026-01-20"}]),
    ("3.3.0.0/16", [{"classification_type": "blacklist",
                     "verdict": "malicious", "reliability": 0.7}]),
    ("6.9.0.0/16", [{"classification_type": "blacklist",
                     "verdict": "malicious", "reliability": 0.7}]),
    ("4.4.4.4", [{"classification_type": "blacklist",
                  "verdict": "malicious", "reliability": 0.7}]),
]
DANMEUK_TOR_V4 = [
    ("9.9.9.9", [{"classification_type": "tor", "verdict": "suspicious",
                  "reliability": 0.7,
                  "first_seen": "2020-01-01", "last_seen": "2026-06-01"}]),
    ("5.5.5.5", [{"classification_type": "tor", "verdict": "suspicious",
                  "reliability": 0.7}]),
]

GREENSNOW_REF_EV = {"classification_type": "blacklist",
                    "verdict": "malicious", "reliability": 0.6,
                    "first_seen": "2026-04-01", "last_seen": "2026-04-05"}
GREENSNOW_INLINE_EV = {"classification_type": "blacklist",
                       "verdict": "malicious", "reliability": 0.6,
                       "first_seen": "2026-05-01"}

# oracle 地址:扫描有单元的地址 + 网段单元的网络地址(期望值全走查询接口)
ORACLE_IPS = (
    "9.9.9.9", "4.4.4.4", "3.3.3.3", "1.0.2.9", "1.0.9.9", "1.0.2.130",
    "1.0.1.0", "1.0.2.0", "1.0.0.0", "6.9.0.0", "10.0.0.0", "3.3.3.4",
    "2606:4700::1", "2a00:1450:4001::",
)


def _int4(ip):
    return int(ipaddress.IPv4Address(ip))



def _hand_build_old_lib(inst, records, ip_version: int = 4) -> None:
    """手搭旧格式库(#575 步 2 部署耦合):扫描器六处归步 3,新格式键尾
    (5B/17B)扫描器的 4B/16B 点查必 miss;旧 epoch 由引擎镜像长期持有、
    双形态常驻,故扫描器单元测试继续钉旧格式读取面。键 = 4B/16B(无
    plen 尾字节),载荷 = orjson.dumps(证据列表) 内联;ptr/.count/
    .disjoint/.rev sidecar 手写,disjoint 用 detect_disjoint 现算。"""
    enc = encode_key6 if ip_version == 6 else encode_key
    base = inst._lmdb6_base if ip_version == 6 else inst._lmdb_base
    d = base.parent / f"{base.name}.1"
    d.mkdir(parents=True)
    env = lmdb.open(str(d), map_size=1 << 20, max_dbs=2, subdir=True)
    pay = env.open_db(b"payloads")
    n = 0
    ref_id = 0
    with env.begin(write=True) as txn:
        for cidr, ev in records:
            if "/" in cidr:
                nets = [ipaddress.ip_network(cidr)]
            else:
                bits = "128" if ip_version == 6 else "32"
                nets = [ipaddress.ip_network(f"{cidr}/{bits}")]
            payload = orjson.dumps(ev)
            for net in nets:
                ref_id += 1
                txn.put(ref_id.to_bytes(8, "big"), payload, db=pay)
                # 主库值 = [end, ref_id](encode_value_ref 同构,end 前缀
                # 供 _end_int/detect_disjoint 免解码读)
                txn.put(enc(int(net.network_address)),
                        encode_value_ref(int(net.broadcast_address), ref_id))
                n += 1
    disjoint = detect_disjoint(env)
    env.close()
    (base.parent / f"{base.name}.ptr").write_text("1")
    (base.parent / f"{base.name}.count").write_text(str(n))
    (base.parent / f"{base.name}.disjoint").write_text(
        f"1 {1 if disjoint else 0}")
    (base.parent / f"{base.name}.rev").write_text(str(HARVEST_REV))


def _hand_build_greensnow(tmp_path, inst):
    """手搭 greensnow 的 epoch 1 库:3.3.3.3 走字典引用证据
    (encode_value_ref + payloads 子库),1.0.9.9 内联字典,
    8.0.0.0→8.0.0.10 非对齐范围(两边界非对齐,summarize 出 3 个 CIDR)。
    ptr/.count/.disjoint sidecar 手写(rebuild 路径不走)。"""
    base = inst._lmdb_base
    d = base.parent / f"{base.name}.1"
    d.mkdir(parents=True)
    env = lmdb.open(str(d), map_size=1 << 20, max_dbs=2, subdir=True)
    pay = env.open_db(b"payloads")
    with env.begin(write=True) as txn:
        payload = orjson.dumps([GREENSNOW_REF_EV])
        txn.put((1).to_bytes(8, "big"), payload, db=pay)
        txn.put(encode_key(_int4("3.3.3.3")),
                encode_value_ref(_int4("3.3.3.3"), 1))
        txn.put(encode_key(_int4("1.0.9.9")),
                encode_value(_int4("1.0.9.9"), GREENSNOW_INLINE_EV))
        txn.put(encode_key(_int4("8.0.0.0")),
                encode_value(_int4("8.0.0.10"),
                             dict(GREENSNOW_INLINE_EV)))
    env.close()
    (base.parent / f"{base.name}.ptr").write_text("1")
    (base.parent / f"{base.name}.count").write_text("3")
    (base.parent / f"{base.name}.disjoint").write_text("1 1")
    (base.parent / f"{base.name}.rev").write_text(str(HARVEST_REV))


@pytest.fixture
def scan_env(tmp_path, monkeypatch):
    proto = {}
    for s in _registry.sources():
        proto.setdefault(s.name, type(s))
    categories = sorted({s.category for s in _registry.sources()})
    names = ("abuseipdb", "blocklist_de", "firehol", "greensnow",
             "danmeuk_tor")
    insts = [proto[n](tmp_path) for n in names]
    by_name = dict(zip(names, insts))
    # 旧格式手搭库(步 2 部署耦合,见 _hand_build_old_lib docstring)
    _hand_build_old_lib(by_name["abuseipdb"], ABUSEIPDB_V4)
    _hand_build_old_lib(by_name["abuseipdb"], ABUSEIPDB_V6, ip_version=6)
    _hand_build_old_lib(by_name["blocklist_de"], BLOCKLIST_DE_V4)
    _hand_build_old_lib(by_name["firehol"], FIREHOL_V4)
    _hand_build_old_lib(by_name["danmeuk_tor"], DANMEUK_TOR_V4)
    _hand_build_greensnow(tmp_path, by_name["greensnow"])
    # oracle 相位:夹具源 load 进 _registry,期望值走真查询接口
    _registry.install_sources(insts)
    for s in insts:
        s.load()
    oracle = {ip: _registry.lookup(ip, asof=ASOF).to_dict() for ip in ORACLE_IPS}
    # 关读句柄(引用计数即关 env),扫描器才能开同路径句柄
    for s in insts:
        s._set_reader4(None, False)
        s._set_reader6(None, False)
    yield {"insts": insts, "by_name": by_name, "oracle": oracle,
           "proto": proto, "categories": categories}


def _patch_wall_clock(monkeypatch):
    """把 ipdb._logodds 的 datetime 换成会留痕的假钟:每次 now() 调用
    记一笔(计数留给断言),返回假钟时刻固定在 2036 年(离夹具时间戳
    足够远,真被调用就会把 conf 推离钉锚值)。#1519 红测的探针。"""
    import ipdb._logodds as _lo
    calls = []

    class _FakeDateTime(datetime):
        @classmethod
        def now(cls, tz=None):
            calls.append(1)
            return datetime(2036, 1, 1, tzinfo=tz or timezone.utc)

    monkeypatch.setattr(_lo, "datetime", _FakeDateTime)
    return calls


def _unit_ips(sc):
    return [u.ip for u in sc]


def _collect(sc):
    return {u.ip: u for u in sc}


def test_scan_default_pins_clock_once(scan_env, monkeypatch):
    """⑯缺省不传 asof:打开扫描器时把墙钟钉一次,整个扫描期共用同一
    钟锚,衰减不再逐单元吃墙钟(#1519:各单元各自取墙钟,两跑钟差
    几分钟就把恰好压在 round 边界上的 conf 推过 68↔67;钉锚后同一次
    扫描内钟恒定,跨进程可比对靠 stats["asof"] 回放)。拆掉钉锚
    (改回 asof=None 透传)即红:_age_days 的墙钟分支会在扫描期被
    逐单元调用,假钟留痕非空。"""
    calls = _patch_wall_clock(monkeypatch)
    with open_unit_scanner(sources=scan_env["insts"]) as sc:
        units = _collect(sc)
        stats = dict(sc.stats)
    assert calls == []              # 扫描期零墙钟调用:钟只来自钉锚
    assert "9.9.9.9" in units       # 夹具确实产出了带衰减证据的单元
    assert isinstance(stats["asof"], float) and stats["asof"] > 0


def test_scan_explicit_asof_unchanged(scan_env, monkeypatch):
    """⑰显式传 asof:行为与缺省前逐位不变——stats["asof"] 就是传入
    值、墙钟零调用、单元 result 与 lookup(asof=同值) 同字节
    (#1519 钉测:钉锚只接管缺省面,不动显式锚面)。"""
    calls = _patch_wall_clock(monkeypatch)
    with open_unit_scanner(sources=scan_env["insts"], asof=ASOF) as sc:
        units = _collect(sc)
        stats = dict(sc.stats)
    assert calls == []
    assert stats["asof"] == ASOF
    assert orjson.dumps(units["9.9.9.9"].result.to_dict()) == \
        orjson.dumps(scan_env["oracle"]["9.9.9.9"])


def test_multi_source_same_address_matches_lookup(scan_env):
    """①多源同址(两威胁源+一资产类源都有 9.9.9.9 单地址)→ 扫描单元的
    result 与 lookup() 同字节。拆掉 _gather_items 的单地址命中分支
    (让单地址记录也让位给覆盖探测)即红。"""
    with open_unit_scanner(
            sources=scan_env["insts"], asof=ASOF,
            spill_dir=str(scan_env["insts"][0]._lmdb_base.parent)) as sc:
        units = _collect(sc)
    got = units["9.9.9.9"]
    assert orjson.dumps(got.result.to_dict()) == \
        orjson.dumps(scan_env["oracle"]["9.9.9.9"])
    assert got.is_cidr is False and got.is_v6 is False


def test_disjoint_cidr_and_single_precedence(scan_env):
    """②不相交库:3.3.3.3 在 firehol 3.3.0.0/16 内、自己带 greensnow
    单地址记录——单元证据 = greensnow 单地址 + firehol 覆盖网段,与
    lookup() 同字节(单地址优先 + 覆盖网段同路取齐)。1.0.2.9 钉
    「单地址优先」:同源(嵌套库)有覆盖网段也有单地址,取单地址。
    拆掉 find_covering 的 disjoint 二分分支即红(3.3.3.3 缺 firehol
    证据)。"""
    with open_unit_scanner(sources=scan_env["insts"], asof=ASOF) as sc:
        units = _collect(sc)
    assert orjson.dumps(units["3.3.3.3"].result.to_dict()) == \
        orjson.dumps(scan_env["oracle"]["3.3.3.3"])
    assert orjson.dumps(units["1.0.2.9"].result.to_dict()) == \
        orjson.dumps(scan_env["oracle"]["1.0.2.9"])


def test_nested_cidr_selection(scan_env):
    """③嵌套库:1.0.9.9(大网段 1.0.0.0/16 内、小网段 1.0.2.0/24 外)
    的证据取大网段;9.9.9.9(两条网段外)两条都取不到;1.0.2.0 的
    网段单元取小网段;1.0.2.130(blocklist_de 单地址,落在 abuseipdb
    三层嵌套 /16⊃/24⊃/25 的最内层)跨源探针取 /25——嵌套覆盖选择的
    「从长到短」经 find_covering 真跑。全部与 lookup() 同字节。拆掉
    find_covering 的嵌套前缀探测、把排序改粗优先,或 plens 收集漏掉
    单地址的 /32,任一即红。"""
    with open_unit_scanner(sources=scan_env["insts"], asof=ASOF) as sc:
        units = _collect(sc)
    for ip in ("1.0.9.9", "9.9.9.9", "1.0.2.130"):
        assert orjson.dumps(units[ip].result.to_dict()) == \
            orjson.dumps(scan_env["oracle"][ip]), ip
    assert orjson.dumps(units["1.0.2.0/24"].result.to_dict()) == \
        orjson.dumps(scan_env["oracle"]["1.0.2.0"])
    assert orjson.dumps(units["1.0.0.0/16"].result.to_dict()) == \
        orjson.dumps(scan_env["oracle"]["1.0.0.0"])


def test_cidr_units_text_and_skip_anomaly(scan_env):
    """④网段单元:文本是 CIDR、判定在网络地址上算(与 lookup(网络地址)
    同字节,6.9.0.0/16);非对齐范围 8.0.0.0→8.0.0.10 summarize 出 3 个
    CIDR → 跳过并计数。拆掉 _phase_cidr 的 len(nets)!=1 分支(产残单元)
    或 skipped 计数行即红。"""
    with open_unit_scanner(sources=scan_env["insts"], asof=ASOF) as sc:
        units = _collect(sc)
        stats = dict(sc.stats)
    cidr = units["6.9.0.0/16"]
    assert cidr.is_cidr is True and cidr.is_v6 is False
    assert orjson.dumps(cidr.result.to_dict()) == \
        orjson.dumps(scan_env["oracle"]["6.9.0.0"])
    assert stats["skipped_anomalies"] == 1


def test_v6_family(scan_env):
    """⑤v6 族一套:单地址单元 2606:4700::1 与网段单元
    2a00:1450:4001::/48 都与 lookup() 同字节(is_v6=True)。
    拆掉 _open_envs 的 v6 腿(read_ptr(_lmdb6_base))即红。"""
    with open_unit_scanner(sources=scan_env["insts"], asof=ASOF) as sc:
        units = _collect(sc)
    for ip, oip in (("2606:4700::1", "2606:4700::1"),
                    ("2a00:1450:4001::/48", "2a00:1450:4001::")):
        assert units[ip].is_v6 is True, ip
        assert orjson.dumps(units[ip].result.to_dict()) == \
            orjson.dumps(scan_env["oracle"][oip]), ip


def test_asset_only_address_produces_no_unit(scan_env):
    """⑥只有资产类源记录、没有威胁类源记录的地址(5.5.5.5,tor 资产类)
    不产生单元;9.9.9.9(威胁+资产混合)仍产单元。拆掉 _phase_single
    的「组内要有威胁单地址」判空(改成任何记录都产单元)即红。"""
    with open_unit_scanner(sources=scan_env["insts"], asof=ASOF) as sc:
        ips = _unit_ips(sc)
    assert "5.5.5.5" not in ips
    assert "9.9.9.9" in ips


def test_disabled_and_private_sources_not_read(scan_env, monkeypatch):
    """⑦被禁用的源(firehol 进 _disabled)与私源(greensnow 进
    IP_RADAR_PRIVATE_SOURCES)在 sources=None 时都不读:其单元与证据
    不出现。拆掉 _scan.__init__ 的 enabled/_PRIVATE 过滤即红。"""
    reg = _registry
    reg.set_private_names(frozenset({"greensnow"}))
    reg.set_disabled({"firehol"})
    with open_unit_scanner(asof=ASOF) as sc:
        ips = _unit_ips(sc)
        stats = dict(sc.stats)
    assert "3.3.3.3" not in ips          # 私源的单地址不产单元
    assert "1.0.1.0/24" not in ips       # 禁用源的网段不产单元
    assert "4.4.4.4" not in ips
    assert "greensnow" not in stats["records"]
    assert "firehol" not in stats["records"]
    # 证据面:3.3.3.4 落在禁用源 firehol 的 3.3.0.0/16 内,自己带 blocklist_de
    # 单地址记录——单元证据里不许有 firehol,且与查询接口(同样跳过禁用源)
    # 同字节。期望值在这里现算:夹具的 oracle 是 firehol 还启用时算的。
    for s in scan_env["insts"]:
        s.load()
    expected = _registry.lookup("3.3.3.4", asof=ASOF).to_dict()
    assert "firehol" not in orjson.dumps(expected).decode()
    for s in scan_env["insts"]:
        s._set_reader4(None, False)
        s._set_reader6(None, False)
    with open_unit_scanner(asof=ASOF) as sc:
        units = _collect(sc)
    assert orjson.dumps(units["3.3.3.4"].result.to_dict()) == \
        orjson.dumps(expected)
    assert "firehol" not in \
        orjson.dumps(units["3.3.3.4"].result.to_dict()).decode()


def test_reserved_network_cidr_unit(scan_env):
    """⑧网络地址是保留地址(10.0.0.0/8 的网络地址 10.0.0.0)→ 单元
    result 与 lookup() 一样走保留地址短路。拆掉 fuse_items 的 v4
    is_reserved_addr 守卫(或扫描侧改绕过 fuse_items)即红。"""
    with open_unit_scanner(sources=scan_env["insts"], asof=ASOF) as sc:
        units = _collect(sc)
    assert orjson.dumps(units["10.0.0.0/8"].result.to_dict()) == \
        orjson.dumps(scan_env["oracle"]["10.0.0.0"])


def test_ref_evidence_resolves_like_inline(scan_env):
    """⑨字典引用证据(greensnow 3.3.3.3 经 encode_value_ref 写)解出来
    和内联一样:单元 result 与 lookup() 同字节(查询路径同走
    resolve_evidence)。拆掉 _decode 的 int 解引用分支即红。"""
    with open_unit_scanner(sources=scan_env["insts"], asof=ASOF) as sc:
        units = _collect(sc)
    assert orjson.dumps(units["3.3.3.3"].result.to_dict()) == \
        orjson.dumps(scan_env["oracle"]["3.3.3.3"])


def test_first_last_seen_threat_only(scan_env):
    """⑩最早最晚时间只从威胁类源取、文本序 min/max:9.9.9.9 威胁源给
    first 2026-01-01 / last 2026-03-03,资产类 tor 给 2020-01-01/2026-06-01
    不计入;firehol 1.0.1.0/24 网段单元取自己组记录的 2026-01-02/2026-01-20。
    拆掉 seen 收集里的 threat 过滤(把资产类也算进去)即红。"""
    with open_unit_scanner(sources=scan_env["insts"], asof=ASOF) as sc:
        units = _collect(sc)
    u = units["9.9.9.9"]
    assert u.first_seen == "2026-01-01"
    assert u.last_seen == "2026-03-03"
    c = units["1.0.1.0/24"]
    assert c.first_seen == "2026-01-02"
    assert c.last_seen == "2026-01-20"


def test_epochs_pinned(scan_env):
    """⑪epochs 原样给出纪元号:各源 (v4 纪元, v6 纪元),没建 v6 族的源
    v6 位是 None。拆掉 _open_envs 的 epochs 填充(或 v6 位误填 v4 值)即红。"""
    from ipdb._sources._lmdb import read_ptr
    with open_unit_scanner(sources=scan_env["insts"], asof=ASOF) as sc:
        epochs = dict(sc.epochs)
    for name in ("abuseipdb", "blocklist_de", "firehol", "greensnow",
                 "danmeuk_tor"):
        base = scan_env["by_name"][name]._lmdb_base
        assert epochs[name][0] == read_ptr(base), name
    for name in ("blocklist_de", "firehol", "greensnow", "danmeuk_tor"):
        assert epochs[name][1] is None, name
    assert epochs["abuseipdb"][1] == \
        read_ptr(scan_env["by_name"]["abuseipdb"]._lmdb6_base)


def test_scanner_opens_readahead_envs(scan_env, monkeypatch):
    """⑫扫描句柄开了预读(readahead=True;查询侧 open_env_read 是 False,
    顺序扫描要预读)。monkeypatch lmdb.open 记 kwargs,拆掉 _open_envs
    的 readahead=True(换成 False)即红。只看落在夹具目录下的调用:全量
    门里别的线程(更新管理器的后台线程等)也可能在这时开别的库,那些
    不归本测试管(2026-11-24 全量门里因此红过一次)。"""
    calls = []
    real_open = lmdb.open

    def spy_open(path, **kw):
        calls.append((str(path), dict(kw)))
        return real_open(path, **kw)

    root = str(scan_env["insts"][0]._lmdb_base.parent)
    monkeypatch.setattr(lmdb, "open", spy_open)
    with open_unit_scanner(sources=scan_env["insts"], asof=ASOF) as sc:
        list(sc)
    calls = [c for c in calls if c[0].startswith(root)]
    assert calls, "scanner opened no envs"
    assert all(kw.get("readahead") is True for _, kw in calls)
    assert all(kw.get("readonly") is True for _, kw in calls)
    assert all(kw.get("lock") is False for _, kw in calls)


def test_close_then_load_db_reopens(scan_env):
    """⑬扫描 close 后同进程 load_db() 重开同路径不报 already open
    (py-lmdb 同进程同路径禁双开;close 必须真关掉全部 env)。
    拆掉 close() 的 env.close 循环即红。"""
    sc = open_unit_scanner(sources=scan_env["insts"], asof=ASOF)
    list(sc)                     # 跑完一遍(建事务、写 spill)
    sc.close()
    _registry.load_db()          # 不抛 lmdb.Error: already open 即过
    assert any(s.health().loaded for s in scan_env["insts"])


def test_cidr_unit_takes_other_source_record_at_network_address(scan_env):
    """⑭网段单元的网络地址上,别的源有自己的记录(firehol 1.0.1.0/24 的
    网络地址 1.0.1.0 上,blocklist_de 有单地址记录)→ 网段单元的证据也要
    带上它,与 lookup(网络地址) 同字节。此前组外的源只做覆盖探测,漏掉
    这种单地址记录(#444 评审 P1-1)。拆掉 _gather_items 网段遍里的
    键相等点查(回到只做覆盖探测)即红。"""
    with open_unit_scanner(sources=scan_env["insts"], asof=ASOF) as sc:
        units = _collect(sc)
    assert "1.0.1.0" in units      # 这条单地址记录自己也产单元
    assert orjson.dumps(units["1.0.1.0/24"].result.to_dict()) == \
        orjson.dumps(scan_env["oracle"]["1.0.1.0"])
    assert "blocklist_de" in \
        orjson.dumps(units["1.0.1.0/24"].result.to_dict()).decode()


def test_scanner_iterates_once(scan_env):
    """⑮同一个扫描器只能迭代一遍:第二遍会把网段记录重复追加进数组、
    stats 重复累加(#444 评审 P3-7),所以直接抛 RuntimeError。
    拆掉 __iter__ 开头的已迭代检查即红。"""
    with open_unit_scanner(sources=scan_env["insts"], asof=ASOF) as sc:
        list(sc)
        with pytest.raises(RuntimeError):
            list(sc)


def _hand_build_nested(cls, data_dir, records):
    """手搭一个标记为嵌套的 v4 库(不走 rebuild_lmdb,所以能放进不对齐的
    范围)。records=[(起点, 终点, 证据 dict)]。"""
    extra = cls(data_dir)
    base = extra._lmdb_base
    d = base.parent / f"{base.name}.1"
    d.mkdir(parents=True)
    env = lmdb.open(str(d), map_size=1 << 20, max_dbs=2, subdir=True)
    with env.begin(write=True) as txn:
        for lo, hi, ev in records:
            txn.put(encode_key(_int4(lo)), encode_value(_int4(hi), dict(ev)))
    env.close()
    (base.parent / f"{base.name}.ptr").write_text("1")
    (base.parent / f"{base.name}.count").write_text(str(len(records)))
    (base.parent / f"{base.name}.disjoint").write_text("1 0")   # 嵌套
    (base.parent / f"{base.name}.rev").write_text(str(HARVEST_REV))
    return extra


def test_unaligned_range_in_nested_lib(scan_env, monkeypatch):
    """⑯嵌套库里出现不对齐的范围时(写侧 rebuild_lmdb 把记录归一成对齐
    CIDR,只有旧纪元或手搭库才会有),覆盖探测退回和查询接口一样的逐
    前缀长探测。spamhaus 手搭库标记为嵌套,记 1.0.3.4→1.0.3.10(不对齐,
    长度 7);binarydefense 在 1.0.3.5 有单地址记录(单元由此产生)。
    lookup(1.0.3.5) 按 /30 探到对齐起点 1.0.3.4 取到 spamhaus 这条;扫描
    的单元 1.0.3.5 必须与它同字节,anomalous_records 计 1。只探「按记录
    长度算出的前缀长」时会算出 /29,对齐起点 1.0.3.0 ≠ 记录起点 1.0.3.4,
    取不到(#444 评审 P2-1)。拆掉 _iter_family 的不对齐判定、或
    find_covering 的 anomalous 分支即红。"""
    ev = {"classification_type": "blacklist", "verdict": "malicious",
          "reliability": 0.8}
    data_dir = scan_env["insts"][0]._lmdb_base.parent
    rng_src = _hand_build_nested(scan_env["proto"]["spamhaus"], data_dir,
                                 [("1.0.3.4", "1.0.3.10", ev)])
    sgl_src = _hand_build_nested(scan_env["proto"]["binarydefense"],
                                 data_dir, [("1.0.3.5", "1.0.3.5", ev)])
    insts = scan_env["insts"] + [rng_src, sgl_src]
    _registry.install_sources(insts)
    for s in insts:
        s.load()
    want = _registry.lookup("1.0.3.5", asof=ASOF).to_dict()
    want_text = orjson.dumps(want).decode()     # 前提:查询接口自己取到了
    assert '"spamhaus"' in want_text and '"binarydefense"' in want_text
    for s in insts:
        s._set_reader4(None, False)
        s._set_reader6(None, False)
    with open_unit_scanner(sources=insts, asof=ASOF) as sc:
        units = _collect(sc)
        stats = dict(sc.stats)
    assert orjson.dumps(units["1.0.3.5"].result.to_dict()) == \
        orjson.dumps(want)
    assert stats["anomalous_records"] == 1


def test_equiv_check_tool_on_fixture(scan_env, monkeypatch, capsys, tmp_path):
    """⑰对拍工具 backend/scripts/scan_equiv_check.py 在夹具上走一遍:
    collect(全收)→ compare 必须 0 不一致、退出 0;--mutate-first 3 把存下
    来的结果改坏 3 条,必须恰好比出 3 处(对拍工具自己也要能红:拆掉
    compare 里的逐字节比即红);asof 对不上、样本的纪元号对不上都退出 2。"""
    import importlib.util
    import json as _json
    from pathlib import Path as _P
    spec = importlib.util.spec_from_file_location(
        "scan_equiv_check",
        _P(__file__).resolve().parents[2] / "scripts" / "scan_equiv_check.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    monkeypatch.setenv("IP_RADAR_POOL_CHILD", "1")
    out = str(tmp_path / "sample.jsonl.gz")

    def last_json():
        return _json.loads(capsys.readouterr().out.strip().splitlines()[-1])

    rc = mod.main(["collect", "--asof", str(ASOF), "--single-every", "1",
                   "--out", out, "--spill-dir", str(tmp_path / "spill")])
    assert rc == 0
    got = last_json()
    n_sampled = got["sampled_single"] + got["sampled_cidr"]
    assert got["sampled_cidr"] > 0 and n_sampled >= 10

    assert mod.main(["compare", "--asof", str(ASOF), "--sample", out]) == 0
    got = last_json()
    assert got["sampled"] == n_sampled and got["mismatches"] == 0

    assert mod.main(["compare", "--asof", str(ASOF), "--sample", out,
                     "--mutate-first", "3"]) == 0
    got = last_json()
    assert got["mismatches"] == 3
    assert got["examples"][0]["differing_keys"] == ["ip"]

    assert mod.main(["compare", "--asof", str(ASOF + 1),
                     "--sample", out]) == 2          # asof 对不上
    head_path = _P(out + ".head.json")
    head = _json.loads(head_path.read_bytes())
    head["epochs"]["abuseipdb"][0] = (head["epochs"]["abuseipdb"][0] or 0) + 1
    head_path.write_text(_json.dumps(head))
    assert mod.main(["compare", "--asof", str(ASOF),
                     "--sample", out]) == 2          # 样本的纪元号对不上
    for s in scan_env["insts"]:
        s._set_reader4(None, False)
        s._set_reader6(None, False)


def test_keyset_snapshot_tool_on_fixture(scan_env, monkeypatch, tmp_path):
    """⑲每源全量键集快照工具(#569)在夹具上走一遍:指控口径(detail 级
    verdict ∈ _ACCUSING,#529)归账、非指控明细不进任何源文件(M1)、资产
    源不产单元的地址不进集、纪元对 == read_ptr 独立读数(验收②)、行排序
    后写、同输入两遍跨进程逐文件字节相同(S1:同进程集合序本就相同,对去
    排序不敏感;子进程 PYTHONHASHSEED 1 vs 2,拆掉写前排序必红)、
    --limit 冒烟能停。"""
    import importlib.util
    import gzip
    import os
    import subprocess
    import sys
    from pathlib import Path as _P
    from ipdb._sources._lmdb import read_ptr
    spec = importlib.util.spec_from_file_location(
        "keyset_snapshot",
        _P(__file__).resolve().parents[2] / "scripts" / "keyset_snapshot.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    monkeypatch.setenv("IP_RADAR_POOL_CHILD", "1")

    # 指控过滤的钉(M1,评审 2026-11-28):夹具常量里每条明细都是指控,
    # 那条 `if not is_accusation(d): continue` 没有东西能让它红——这里自己
    # 搭两条非指控记录(不动共享夹具常量):verdict=informational 的威胁类
    # 记录(spamhaus)放 7.7.7.7(无其他源指控);非指控记录(cloudzy,
    # verdict="" 弃权拼写 R17A-1)放 9.9.9.9(已有三源指控)。字面上的
    # 「缺 verdict 键」构造不出来:读路径 ingest 对缺键兑底 malicious
    # (_registry.py 旧快照兼容),快照手里的明细恒带 verdict 键;空串是
    # 管线里真实存在的非指控拼写,同落 is_accusation 的「不算指控」分支。
    # 两种都必须不进任何源文件;7.7.7.7 的非指控明细照样产单元,算进
    # units_total。
    info_ev = {"classification_type": "blacklist", "verdict": "informational",
               "reliability": 0.5}
    noverdict_ev = {"classification_type": "blacklist", "verdict": "",
                    "reliability": 0.5}
    info_src = _hand_build_nested(scan_env["proto"]["spamhaus"], tmp_path,
                                  [("7.7.7.7", "7.7.7.7", info_ev)])
    noverdict_src = _hand_build_nested(scan_env["proto"]["cloudzy"], tmp_path,
                                       [("9.9.9.9", "9.9.9.9", noverdict_ev)])
    insts = scan_env["insts"] + [info_src, noverdict_src]
    _registry.install_sources(insts)
    # #1747:greensnow 被许可停用(代码钉死),子进程的默认注册表照常并集停用
    # (状态文件盖不回去),快照里不会有它的纪元/单元;对账与独立计数
    # 都用子进程可见集(余下夹具源),greensnow 的扫描机制由上面进程内
    # 用例(已 un-quarantine)覆盖。
    snap_insts = [s for s in insts if s.name != "greensnow"]

    # 两遍快照都另起进程跑(S1):夹具库都在 tmp_path,子进程经
    # IP_RADAR_DATA_DIR 独立发现同一批库(tiny_db 夹具同款环境继承方式);
    # PYTHONHASHSEED 1 vs 2,集合序随种子变,字节比对才有判别力。
    script = _P(__file__).resolve().parents[2] / "scripts" / "keyset_snapshot.py"

    def _snap_run(out, seed):
        env = dict(os.environ, PYTHONHASHSEED=str(seed),
                   IP_RADAR_DATA_DIR=str(tmp_path), IP_RADAR_POOL_CHILD="1")
        r = subprocess.run(
            [sys.executable, str(script), "collect", "--asof", str(ASOF),
             "--out-dir", str(out), "--spill-dir", str(tmp_path / "spill")],
            env=env, capture_output=True, text=True, timeout=300)
        assert r.returncode == 0, r.stderr
        return r

    out_dir = tmp_path / "snap"
    _snap_run(out_dir, seed=1)
    run_id = datetime.fromtimestamp(ASOF, tz=timezone.utc).strftime(
        "%Y%m%dT%H%M%SZ")   # run_id 由 asof 推(UTC)
    run_dir = out_dir / run_id
    sys.path.insert(0, str(_P(__file__).resolve().parents[2] / "scripts"))
    from keyset_reader import load_keyset, load_keyset_pairs, load_meta  # noqa: E402

    meta = load_meta(run_dir)
    # 纪元对 == 扫描器看到的纪元(验收②):独立经 read_ptr 读 ptr 文件。
    # 子进程读集是 IP_RADAR_DATA_DIR 下发现的全部源,有数据的恰是夹具源
    # (含手搭两源);其余源无 ptr → [None, None],只对有数据源断言。
    want_epochs = {s.name: [read_ptr(s._lmdb_base), read_ptr(s._lmdb6_base)]
                   for s in snap_insts}
    # 评审 P2-1:恢复封闭世界断言 —— 有数据的源必须恰为 want_epochs,
    # 快照多出别的有数据源(含许可停用源)照样红;许可停用表成员豁免
    # (子进程快照本就不含它们),并另钉 greensnow 纪元项缺席或空。
    assert {k: v for k, v in meta["epochs"].items()
            if v != [None, None]
            and k not in _registry._LICENSE_DISABLED} == want_epochs
    assert meta["epochs"].get("greensnow") in (None, [None, None])
    # 指控口径:9.9.9.9 三源(abuseipdb malicious + blocklist_de malicious
    # + danmeuk_tor suspicious)各成一队;verdict 全指控 → 全进
    for src, ctype in (("abuseipdb", "abuse-reports"),
                       ("blocklist_de", "blacklist"),
                       ("danmeuk_tor", "tor")):
        assert ("9.9.9.9", ctype) in load_keyset_pairs(run_dir, src), src
    # 资产类源不产单元:5.5.5.5 只有 danmeuk_tor 断言 → 不进任何队
    assert "5.5.5.5" not in load_keyset(run_dir, "danmeuk_tor", "tor")
    # 指控过滤(M1):两条非指控记录各成一源,都零条目缺源文件;
    # informational 那条的 7.7.7.7 也不进任何源文件
    assert not (run_dir / "spamhaus.txt.gz").exists(), \
        "非指控明细不得归账(spamhaus 应零条目缺源)"
    assert not (run_dir / "cloudzy.txt.gz").exists(), \
        "非指控明细不得归账(cloudzy 应零条目缺源)"
    for gz_path in run_dir.glob("*.txt.gz"):
        src = gz_path.name.removesuffix(".txt.gz")
        assert "7.7.7.7" not in load_keyset(run_dir, src), src
    # 非指控明细照样产单元:7.7.7.7 在扫描单元里,units_total 与扫描器
    # 独立计数一致(M1 的「前一个地址照样算进 units_total」)。
    with open_unit_scanner(sources=snap_insts, asof=ASOF,
                           spill_dir=str(tmp_path / "spill-scan")) as sc:
        unit_ips = [u.ip for u in sc]
    assert "7.7.7.7" in unit_ips
    assert meta["units_total"] == len(unit_ips)
    # 四栏进同一文件,v6 网段单元用网络地址文本
    assert "2a00:1450:4001::/48" in load_keyset(run_dir, "abuseipdb",
                                                "abuse-reports")
    # 行排序后写:读回序列 == sorted 自身(拆掉写前排序即红,变异 B;
    # 不靠 PYTHONHASHSEED —— 测试进程内集合序不保证同种子两轮同序)
    with gzip.open(run_dir / "abuseipdb.txt.gz", "rt") as gz:
        lines = [ln.rstrip("\n") for ln in gz]
    assert lines == sorted(lines)
    # 同输入两遍字节相同(验收③夹具级,S1):两遍都另起进程、种子 1 vs 2,
    # 全部产物逐文件比字节(含 meta.json——两个子进程对同一 tmp_path 的
    # 源发现结果相同;gz mtime=0 + 排序 + meta sort_keys 进字节,时间只进
    # stdout 的 seconds)。
    out2 = tmp_path / "snap2"
    _snap_run(out2, seed=2)
    run2 = out2 / run_dir.name
    names = sorted(p.name for p in run_dir.iterdir())
    assert names == sorted(p.name for p in run2.iterdir())
    for name in names:
        assert (run_dir / name).read_bytes() == (run2 / name).read_bytes(), name
    # --limit 冒烟:按明细粒度封顶(可越过 limit 一个明细的条数,
    # 同 scan-equiv --limit 的粒度),必须早停(≪ 全量 26 条;进程内跑
    # mod.main 即可,limit 行为与确定性无关)
    out3 = tmp_path / "snap3"
    assert mod.main(["collect", "--asof", str(ASOF), "--out-dir", str(out3),
                     "--spill-dir", str(tmp_path / "spill"), "--limit", "5"]) == 0
    meta3 = load_meta(out3 / run_dir.name)
    assert 0 < sum(meta3["counts"].values()) < 26
    for s in insts:
        s._set_reader4(None, False)
        s._set_reader6(None, False)


def test_bench_scan_tool_smoke(scan_env, tmp_path):
    """bench_scan.py 冒烟(#2115):#444 扫描器的量具在夹具库上从命令行
    跑起来,输出钉形状——退出 0、恰好一行 JSON、12 个键、--limit 3 封顶
    恰好 3 单元(夹具上实量 ≥3 个单元),units 四栏之和 == units_total。
    不断言耗时与内存读数。工具代码一行不改;归属登记在
    tests/core/test_scripts_tool_roster.py。"""
    import json
    import os
    import subprocess
    import sys
    from pathlib import Path as _P
    script = _P(__file__).resolve().parents[2] / "scripts" / "bench_scan.py"
    env = dict(os.environ, PYTHONHASHSEED="0",
               IP_RADAR_DATA_DIR=str(tmp_path), IP_RADAR_POOL_CHILD="1")
    r = subprocess.run(
        [sys.executable, str(script), "--data-dir", str(tmp_path),
         "--asof", str(ASOF), "--limit", "3"],
        env=env, capture_output=True, text=True, timeout=300)
    assert r.returncode == 0, r.stderr[-800:]
    line = r.stdout.strip()
    assert len(line.splitlines()) == 1, line
    got = json.loads(line)
    assert set(got) == {"units_total", "units", "total_s", "per_unit_ms",
                        "phase_split_s", "peak_rss_anon_kb", "sources_read",
                        "records", "cidr_records", "skipped_anomalies",
                        "anomalous_records", "epochs"}
    assert got["units_total"] == 3
    assert sum(got["units"].values()) == got["units_total"]


def test_bench_serializer_tool_smoke(scan_env, tmp_path):
    """bench_serializer.py 冒烟(#2115,Q19 裁决:补冒烟,不删):#1286 的
    orjson/json 对比量具在夹具库上从命令行跑起来——退出 0、五个小节标题
    都打到、--json-out 的 JSON 恰好四个键、至少一条真实记录。不断言吞吐
    和差异数。已知坑(不修,别踩):WARNING 门槛写死 1000 条,--sample 300
    拿满也照样打 WARNING,属正常;空数据目录会 ZeroDivisionError,别对着
    空库跑。--sample 300 而非更小:候选 IP 池铺到 sample×4,300 时含
    8.0.0.7,落在夹具 greensnow 的 8.0.0.0–8.0.0.10 里。子进程必带
    PYTHONHASHSEED=0:在 pytest 进程里 import 这个工具时,只要种子不是 0
    它会 os.execv 重启自己,把 pytest 进程整个重启掉,所以它只许起子进程跑;
    子进程带上 0 是为了少一次自重启、顺序确定。"""
    import json
    import os
    import subprocess
    import sys
    from pathlib import Path as _P
    script = _P(__file__).resolve().parents[2] / "scripts" / "bench_serializer.py"
    env = dict(os.environ, PYTHONHASHSEED="0",
               IP_RADAR_DATA_DIR=str(tmp_path))
    out = tmp_path / "serializer-summary.json"
    r = subprocess.run(
        [sys.executable, str(script), "--sample", "300", "--rounds", "1",
         "--json-out", str(out)],
        env=env, cwd=str(_P(__file__).resolve().parents[2]),
        capture_output=True, text=True, timeout=300)
    assert r.returncode == 0, r.stderr[-800:]
    for head in ("== sample composition", "== pure dumps throughput",
                 "== pure loads throughput", "== pipeline throughput",
                 "== byte-identity survey"):
        assert head in r.stdout, head
    j = json.loads(out.read_text())
    assert set(j) == {"sample_stats", "diff_default", "diff_aligned", "jiter"}
    assert j["sample_stats"]["records"] >= 1


def _swap_sources(scan_env, monkeypatch, extra):
    """把 extra 源并进登记表,重新取查询接口的答案(要先关扫描前留下的
    句柄),再把读句柄关掉——扫描器才能开同路径的库。返回 (全部源, oracle)。"""
    insts = scan_env["insts"] + list(extra)
    _registry.install_sources(insts)
    for s in insts:
        s.load()
    return insts


def test_payload_level_classification_source_is_read(scan_env, monkeypatch):
    """⑱读集按「非地理类的源全读」定,不按类属性有没有 classification_type
    定:一条记录算不算证人,是记录自己带不带 classification_type 决定的
    (查询接口 ingest 同一判据)。现实里 infra_services 的类属性没有
    classification_type、记录里却带着 dns/ntp 的良性断言;旧纪元的
    ip2proxy 载荷也还带着 proxy 指控(2026-11-24 对拍时 20 万单元里九成
    的 threat 字段因此不同)。cloudzy(资产类,类属性无分类)手搭库在
    1.0.2.130 放一条带 classification_type 的记录:lookup() 把它算进
    proxy 组,扫描出的单元必须同字节。只读「类属性声明了分类的源」即红。"""
    ev = {"classification_type": "proxy", "verdict": "suspicious",
          "reliability": 0.7}
    data_dir = scan_env["insts"][0]._lmdb_base.parent
    extra = _hand_build_nested(scan_env["proto"]["cloudzy"], data_dir,
                               [("1.0.2.130", "1.0.2.130", ev)])
    insts = _swap_sources(scan_env, monkeypatch, [extra])
    want = _registry.lookup("1.0.2.130", asof=ASOF).to_dict()
    want_text = orjson.dumps(want).decode()     # 前提:查询接口自己取到了
    assert '"cloudzy"' in want_text
    for s in insts:
        s._set_reader4(None, False)
        s._set_reader6(None, False)
    with open_unit_scanner(sources=insts, asof=ASOF) as sc:
        units = _collect(sc)
    assert orjson.dumps(units["1.0.2.130"].result.to_dict()) == \
        orjson.dumps(want)


def test_geo_sources_are_not_read(scan_env):
    """⑲地理类的源不读(规格 Q4:地理库占数据量八成多,排名后只给进榜 IP
    经 lookup() 补查);传进来也跳过,记进 stats。源类别是闭集(asset /
    threat / geo_asn):新添一个类别,这里先红,当场定它读不读。"""
    from ipdb._scan import _ALL_CATEGORIES
    assert set(scan_env["categories"]) <= _ALL_CATEGORIES
    geo = scan_env["proto"]["metowolf_iplist"](
        scan_env["insts"][0]._lmdb_base.parent)
    with open_unit_scanner(sources=scan_env["insts"] + [geo]) as sc:
        _collect(sc)
        stats = dict(sc.stats)
    assert stats["skipped_geo_sources"] == ["metowolf_iplist"]
    assert "metowolf_iplist" not in stats["records"]


def test_keyset_snapshot_empty_db_refuses(tmp_path, monkeypatch):
    """⑳空库(一个纪元都没有 = 数据目录没指对)拒绝落空快照:rc=2、
    不建 run 目录、尾行 JSON 不吐(2026-11-28 实测漏 --data-dir 曾静默
    落空件,无证据即无话)。"""
    import importlib.util
    import sys
    from pathlib import Path as _P
    spec = importlib.util.spec_from_file_location(
        "keyset_snapshot",
        _P(__file__).resolve().parents[2] / "scripts" / "keyset_snapshot.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    proto = {s.name: type(s) for s in _registry.sources()}["abuseipdb"]
    inst = proto(tmp_path / "empty-db")     # 不建库:无 ptr → 无纪元
    _registry.install_sources([inst])
    out_dir = tmp_path / "snap-empty"
    rc = mod.main(["collect", "--asof", str(ASOF), "--out-dir", str(out_dir),
                   "--spill-dir", str(tmp_path / "spill")])
    assert rc == 2
    assert not out_dir.exists(), "拒绝时不得落 run 目录"


# ── #575 步 3:新格式(键 5/17B)读取面 ─────────────────────────

ABUSEIPDB_NEW_V4 = [
    ("1.0.0.0/16", [{"classification_type": "abuse-reports",
                     "verdict": "malicious", "reliability": 0.9,
                     "first_seen": "2026-01-01", "last_seen": "2026-02-01"}]),
    ("1.0.0.0/24", [{"classification_type": "abuse-reports",
                     "verdict": "malicious", "reliability": 0.95,
                     "first_seen": "2026-01-05", "last_seen": "2026-02-10"}]),
    ("1.0.0.99", [{"classification_type": "abuse-reports",
                   "verdict": "malicious", "reliability": 0.99,
                   "first_seen": "2026-03-01"}]),
]
ABUSEIPDB_NEW_V6 = [
    ("2a00:1450::/32", [{"classification_type": "abuse-reports",
                         "verdict": "malicious", "reliability": 0.9}]),
    ("2a00:1450::/48", [{"classification_type": "abuse-reports",
                         "verdict": "malicious", "reliability": 0.95}]),
]
FIREHOL_NEW_V4 = [
    # /32 单地址恰在 /24 单元的网络地址上:网段相位组外点查(精确键
    # 起点+plen=32)必须取到——任务书 D.4 变异 (a) 的靶子
    ("1.0.0.0", [{"classification_type": "blacklist",
                  "verdict": "malicious", "reliability": 0.7,
                  "first_seen": "2026-01-02"}]),
    ("1.0.0.0/16", [{"classification_type": "blacklist",
                     "verdict": "malicious", "reliability": 0.7}]),
]
DANMEUK_TOR_NEW_V4 = [
    ("1.0.0.0/20", [{"classification_type": "tor", "verdict": "suspicious",
                     "reliability": 0.7}]),
]


def _rebuild_new_lib(inst, records, ip_version: int = 4) -> None:
    """真建新格式库(#575 步 3 验收 D.1;第二步返工 6:新格式用例走
    rebuild_lmdb,让「写 → 扫」两端对得上。旧格式夹具保留手搭——写侧
    已不再产旧格式,手搭是唯一能造出旧 epoch 的口,docstring 见
    _hand_build_old_lib)。键 5/17B、.plens 旁表随提交落盘(扫描器不
    消费它;lookup 侧用例在 test_lmdb_dual_key_width.py);disjoint/
    rev/count 旁表由 rebuild 提交段写,不经手。"""
    from ipdb._sources._lmdb import rebuild_lmdb
    base = inst._lmdb6_base if ip_version == 6 else inst._lmdb_base
    rebuild_lmdb(iter(records), base, on_commit=lambda e, d: None,
                 ip_version=ip_version)


@pytest.fixture
def scan_env_new_format(tmp_path):
    """新格式夹具(与 scan_env 同构,库全走 _rebuild_new_lib 真建):
    - abuseipdb(威胁,嵌套):同起点 1.0.0.0/16 + /24(两条都进 spill、
      各自成网段单元)+ 单地址 1.0.0.99(/24 内);v6 同起点 /32 + /48。
    - firehol(威胁,嵌套):单地址 1.0.0.0 恰在网段单元网络地址上 +
      覆盖 /16(同起点异形态跨源对)。
    - danmeuk_tor(资产类):1.0.0.0/20 覆盖,只经覆盖探测进证据。
    """
    proto = {}
    for s in _registry.sources():
        proto.setdefault(s.name, type(s))
    names = ("abuseipdb", "firehol", "danmeuk_tor")
    insts = [proto[n](tmp_path) for n in names]
    by_name = dict(zip(names, insts))
    _rebuild_new_lib(by_name["abuseipdb"], ABUSEIPDB_NEW_V4)
    _rebuild_new_lib(by_name["abuseipdb"], ABUSEIPDB_NEW_V6, ip_version=6)
    _rebuild_new_lib(by_name["firehol"], FIREHOL_NEW_V4)
    _rebuild_new_lib(by_name["danmeuk_tor"], DANMEUK_TOR_NEW_V4)
    _registry.install_sources(insts)
    for s in insts:
        s.load()
    oracle = {ip: _registry.lookup(ip, asof=ASOF).to_dict()
              for ip in ("1.0.0.0", "1.0.0.99", "2a00:1450::")}
    for s in insts:
        s._set_reader4(None, False)
        s._set_reader6(None, False)
    yield {"insts": insts, "by_name": by_name, "oracle": oracle}


def test_new_format_same_start_both_cidr_units_match_lookup(scan_env_new_format):
    """新格式 D.2:同起点 /16+/24 各自成网段单元,每个单元的证据带齐
    「覆盖该网络地址的全部记录」——本源两条 + 跨源 firehol /16 + firehol
    /32 点查件 + tor /20;两个单元与 lookup("1.0.0.0") 同字节。
    变异靶:D.4 (a) 点查去 plen(firehol /32 丢)、(b) spill 主键缺
    end_hex(同起点第二条被吞)、(c) find_covering_all 只返回第一条
    (宽条/跨源覆盖丢)。"""
    with open_unit_scanner(sources=scan_env_new_format["insts"],
                           asof=ASOF) as sc:
        units = _collect(sc)
    for uip, oip in (("1.0.0.0/24", "1.0.0.0"),
                     ("1.0.0.0/16", "1.0.0.0"),
                     ("1.0.0.0", "1.0.0.0"),
                     ("1.0.0.99", "1.0.0.99")):
        assert orjson.dumps(units[uip].result.to_dict()) == \
            orjson.dumps(scan_env_new_format["oracle"][oip]), uip
    srcs = [d["source"]
            for c in units["1.0.0.0/24"].result.to_dict()["classifications"].values()
            for d in c["details"]]
    assert srcs.count("abuseipdb") == 2      # 本源 /24 + /16 两条都在
    assert srcs.count("firehol") == 2        # /32 点查件 + 覆盖 /16


def test_new_format_same_start_same_length_last_write_wins(tmp_path):
    """D.1 同起点 /20+/20(同键两条,后写胜):真建(rebuild_lmdb)后
    库里该起点恰一条(值指向后写的载荷),扫描器单元证据与 lookup 同
    字节——不因新格式多记录契约把同键覆盖的前一条 resurrect。"""
    from ipdb._sources._lmdb import rebuild_lmdb
    proto = {s.name: type(s) for s in _registry.sources()}
    inst = proto["abuseipdb"](tmp_path)
    rebuild_lmdb(iter([
        ("1.0.0.0/20", [{"classification_type": "abuse-reports",
                         "verdict": "malicious", "reliability": 0.9}]),
        ("1.0.0.0/20", [{"classification_type": "abuse-reports",
                         "verdict": "malicious", "reliability": 0.95}]),
        # 威胁类单地址记录(单元生产前提),落在 /20 内
        ("1.0.0.5", [{"classification_type": "abuse-reports",
                      "verdict": "malicious", "reliability": 0.99,
                      "first_seen": "2026-03-01"}]),
    ]), inst._lmdb_base, on_commit=lambda e, d: None)
    _registry.install_sources([inst])
    inst.load()
    oracle = _registry.lookup("1.0.0.5", asof=ASOF).to_dict()
    inst._set_reader4(None, False)
    inst._set_reader6(None, False)
    with open_unit_scanner(sources=[inst], asof=ASOF) as sc:
        units = _collect(sc)
    assert orjson.dumps(units["1.0.0.5"].result.to_dict()) == \
        orjson.dumps(oracle)
    # detail 的 reliability 随 abuseipdb.reliability 源表(0.65),不回
    # 显载荷原值——同键先写的 0.9 与后写的 0.95 在 detail 里不可分,
    # 用「条数 + first_seen 有无」钉覆盖结果:恰两条(点查件带
    # first_seen,网段件不带),不被新格式多记录契约 resurrect 成三条。
    det = [d for c in units["1.0.0.5"].result.to_dict()["classifications"].values()
           for d in c["details"]]
    assert len(det) == 2
    assert {d.get("first_seen") for d in det} == {None, "2026-03-01"}
    assert all(d["source"] == "abuseipdb" and d["verdict"] == "malicious"
               for d in det)


def test_new_format_v6_pair_and_overlap(scan_env_new_format):
    """新格式 v6(D.1):17B 键同起点 /32+/48,两个网段单元各自与
    lookup("2a00:1450::") 同字节(交叠覆盖互相带齐)。"""
    with open_unit_scanner(sources=scan_env_new_format["insts"],
                           asof=ASOF) as sc:
        units = _collect(sc)
    oracle = scan_env_new_format["oracle"]["2a00:1450::"]
    for uip in ("2a00:1450::/32", "2a00:1450::/48"):
        assert units[uip].is_v6 is True, uip
        assert orjson.dumps(units[uip].result.to_dict()) == \
            orjson.dumps(oracle), uip


def test_new_format_spill_batching_keeps_same_start_pair(
        scan_env_new_format, monkeypatch):
    """D.2 spill 路径:攒批阈值调小(_SPILL_COMMIT_EVERY=1,每条 INSERT
    即 commit)下同起点两条仍都在、单元证据不丢——spill 批内落盘边界
    不吃记录。「攒批」真可观测(#617 评审建议 3):第一个单元出队后用
    第二个 sqlite 连接看 spill 文件——扫描连接的已提交行数 > 0(阈值=1
    才成立),再经第二连接插入一条夹具里没有的 abuseipdb 1.0.0.128/25
    网段记录(raw 复用已落盘行),继续迭代后该行落成自己的单元:第二
    连接已提交的行被扫描器读回,单连接下攒批不可见的问题两面都钉住。"""
    import ipdb._scan as scan_mod
    import sqlite3
    monkeypatch.setattr(scan_mod, "_SPILL_COMMIT_EVERY", 1)
    with open_unit_scanner(sources=scan_env_new_format["insts"],
                           asof=ASOF) as sc:
        it = iter(sc)
        first = next(it)
        conn = sqlite3.connect(str(sc._spill_path))
        try:
            assert conn.execute(
                "SELECT COUNT(*) FROM cidr").fetchone()[0] > 0
            # #1866 PR-3:cidr 表加 key 列(可推导字段还原要库键),
            # 重插行带上原行的键
            (raw, key) = conn.execute(
                "SELECT raw, key FROM cidr WHERE source='abuseipdb' "
                "AND family=4 LIMIT 1").fetchone()
            conn.execute("INSERT OR REPLACE INTO cidr VALUES (?,?,?,?,?,?)",
                         ("abuseipdb", 4, "01000080", "010000ff", raw, key))
            conn.commit()
        finally:
            conn.close()
        units = {u.ip: u for u in it}
        units[first.ip] = first
    oracle = scan_env_new_format["oracle"]["1.0.0.0"]
    for uip in ("1.0.0.0/24", "1.0.0.0/16"):
        assert orjson.dumps(units[uip].result.to_dict()) == \
            orjson.dumps(oracle), uip
    assert "1.0.0.128/25" in units           # 只可能来自第二连接的插入


def test_family_state_compact_arrays_bisect_and_none_semantics():
    """#1517:_FamilyState 三个 list 换紧凑数组后的行为钉。v4 starts/ends
    = array('Q');v6 = _HiLoInts(hi/lo 平行 array('Q'),128 位);rec_plens =
    _PlenArray(array('B') + None 位图)。要求:bisect 在三种容器上语义与
    list 一致;rec_plens[i] in (plen, None) 判断对 None 与真值两种存储逐
    字不变(规则 6「唯一允许常驻内存的东西」的形态变了,语义不变形——
    哲学 6 改实现过等价面)。"""
    import bisect
    from ipdb._scan import _FamilyState

    st4 = _FamilyState(None, 1, True, 32)
    assert type(st4.starts).__name__ == "array" \
        and type(st4.ends).__name__ == "array"
    assert type(st4.rec_plens).__name__ == "_PlenArray"
    starts4 = [0x01000000, 0x01000200, 0x01010000]
    ends4 = [0x0100FFFF, 0x010002FF, 0x0101FFFF]
    plens4 = [16, 24, None]
    for s, e, p in zip(starts4, ends4, plens4):
        st4.starts.append(s)
        st4.ends.append(e)
        st4.rec_plens.append(p)
    for addr, want in ((0x01000000, 1), (0x01000201, 2), (0x0101FFFF, 3),
                       (0x01020000, 3)):
        assert bisect.bisect_right(st4.starts, addr) == \
            bisect.bisect_right(starts4, addr) == want, addr
    assert st4.starts[1] == 0x01000200 and st4.ends[1] == 0x010002FF
    assert st4.rec_plens[0] == 16 and st4.rec_plens[2] is None
    assert st4.rec_plens[2] in (24, None)   # 逐字不变的判断面

    st6 = _FamilyState(None, 1, False, 128)
    starts6 = [1 << 127, (1 << 127) | (1 << 64), (1 << 127) | (1 << 64) | 5]
    for s in starts6:
        st6.starts.append(s)
        st6.ends.append((1 << 128) - 1)
        st6.rec_plens.append(None)
    assert len(st6.starts) == 3 and (not st6.starts) is False
    for addr in (0, 1 << 127, (1 << 127) | 3, (1 << 127) | (1 << 64),
                 (1 << 128) - 1):
        assert bisect.bisect_left(st6.starts, addr) == \
            bisect.bisect_left(starts6, addr), addr
        assert bisect.bisect_right(st6.starts, addr) == \
            bisect.bisect_right(starts6, addr), addr
    assert st6.starts[1] == starts6[1]
    assert st6.ends[2] == (1 << 128) - 1
    assert st6.rec_plens[1] is None
    # P3-5(1518 评审):空容器为假值(「快速排除」分支的 not self.starts);
    # 前缀长 0 不是 None(位图/值槽分流);带 lo 的二分分支真走到。
    st_empty = _FamilyState(None, 1, False, 128)
    assert not st_empty.starts and not st_empty.ends \
        and not st_empty.rec_plens
    st4.rec_plens.append(0)
    assert st4.rec_plens[3] == 0 and st4.rec_plens[3] is not None
    st6.plens = {64}
    st6.plens_sorted = [-64]
    st6.max_end = (1 << 128) - 1   # 快速排除分支的 max_end 由扫描期维护,手搭补上
    assert st6.find_covering_all((1 << 127) | 5) == [0]
    # 同起点组外:lo 落在下标 1 的带 lo 二分,命中下一条
    assert st6.find_covering_all(((1 << 127) | (1 << 64)) | 3) == [1]


# ── 扫描让路(#2221 T32):按族放页缓存 + 可配步调 ─────────────

def _probe_fadvise(monkeypatch):
    """探针 os.posix_fadvise(公有名字,check_patch_baseline 不记):把每次
    调用记成 (flag, Path 参数),其余放行。样板 scripts/test_proto_merged.py。"""
    import os
    from pathlib import Path
    calls = []
    real = os.posix_fadvise

    def fake(fd, offset, length, flag):
        # fd → 路径(_fadvise_dontneed 只传 fd,不传路径)
        calls.append((flag, Path(os.readlink(f"/proc/self/fd/{fd}"))))
        return real(fd, offset, length, flag)

    monkeypatch.setattr(os, "posix_fadvise", fake)
    return calls


def test_family_envs_released_after_full_iteration(scan_env):
    """全量迭代结束后,这一族全部 env 已关、_fam 清空;epochs 只读不动。"""
    with open_unit_scanner(sources=scan_env["insts"], asof=ASOF) as sc:
        envs = {key: st.env for key, st in sc._fam.items()}
        assert envs
        epochs = dict(sc.epochs)
        list(sc)
        assert sc._fam == {}
        assert sc.epochs == epochs
        for env in envs.values():
            try:
                env.begin()
            except lmdb.Error:
                pass
            else:
                raise AssertionError("env not closed after release")


def test_release_happens_after_family_cidr_phase(scan_env, monkeypatch):
    """放页缓存的时点 = 每族两个相位都结束:v4 源的 fadvise 在最后一个
    v4 单元之后、第一个 v6 单元之前;v6 源的在最后一个单元之后
    (裁决 2027-01-01 16:50 R1:粒度按地址族)。"""
    import os
    from pathlib import Path
    events = []          # ("unit", ScannedUnit) 与 ("fadvise", Path) 的时间序
    real = os.posix_fadvise

    def fake(fd, offset, length, flag):
        events.append(("fadvise",
                       Path(os.readlink(f"/proc/self/fd/{fd}"))))
        return real(fd, offset, length, flag)

    monkeypatch.setattr(os, "posix_fadvise", fake)
    with open_unit_scanner(sources=scan_env["insts"], asof=ASOF) as sc:
        v4_files = {Path(st.env.path()) / "data.mdb"
                    for (name, fam), st in sc._fam.items() if fam == 4}
        v6_files = {Path(st.env.path()) / "data.mdb"
                    for (name, fam), st in sc._fam.items() if fam == 6}
        for u in sc:
            events.append(("unit", u))
        # fadvise 必须真的发过(一审 P3:M1 下空过——fadvise 缺席时下面
        # 两条 if 恒假,时点断言全空转)
        assert {p for kind, p in events if kind == "fadvise"} == \
            v4_files | v6_files
        units = [payload for kind, payload in events if kind == "unit"]
        assert units
        # 夹具里 v4 有网段单元(放早一个相位会因 env 已关而把它们整个
        # 弄丢,本断言就是那发变异的钉子)
        assert any(u.is_cidr and not u.is_v6 for u in units)
        last_v4 = max(i for i, u in enumerate(units) if not u.is_v6)
        # 把 fadvise 事件换算到单元计数轴:它前面已吐出的单元数
        unit_i = -1
        for kind, payload in events:
            if kind == "unit":
                unit_i += 1
                continue
            if payload in v4_files:
                # 最后一个 v4 单元已出、第一个 v6 单元未出
                assert unit_i == last_v4, \
                    f"v4 fadvise at unit {unit_i}, last v4 unit {last_v4}"
            if payload in v6_files:
                assert unit_i == len(units) - 1


def test_dontneed_once_per_source_file(scan_env, monkeypatch):
    import os
    calls = _probe_fadvise(monkeypatch)
    with open_unit_scanner(sources=scan_env["insts"], asof=ASOF) as sc:
        envs = {key: st.env for key, st in sc._fam.items()}
        expected = {Path(env.path()) / "data.mdb"
                    for env in envs.values()}
        list(sc)
        dn = [p for flag, p in calls if flag == os.POSIX_FADV_DONTNEED]
        assert set(dn) == expected
        assert len(dn) == len(expected)      # 每条恰好一次
        assert all(flag == os.POSIX_FADV_DONTNEED for flag, _ in calls)


def test_early_break_releases_everything(scan_env, monkeypatch):
    calls = _probe_fadvise(monkeypatch)
    sc = open_unit_scanner(sources=scan_env["insts"], asof=ASOF)
    envs = {key: st.env for key, st in sc._fam.items()}
    expected = {Path(env.path()) / "data.mdb" for env in envs.values()}
    for i, _u in enumerate(sc):
        if i == 1:
            break
    sc.close()
    assert sc._fam == {}
    for env in envs.values():
        try:
            env.begin()
        except lmdb.Error:
            pass
        else:
            raise AssertionError("env not closed after early close")
    import os
    assert set(p for flag, p in calls
               if flag == os.POSIX_FADV_DONTNEED) == expected


def test_pace_sleep_counted_outside_timings(scan_env, monkeypatch):
    """步调秒数另起 pace_sleep_s 键,且从相位值里扣掉(一审 P1):假 sleep
    真睡 0.03 秒/次,若不扣,phase_single_v4_s 会把睡眠算进相位值 → 红。"""
    monkeypatch.setenv("IP_RADAR_SCAN_PACE_S", "0.03")
    import time as _time
    sleeps: list[float] = []
    real_sleep = _time.sleep

    def fake_sleep(s):
        sleeps.append(s)
        real_sleep(0.03)     # 真睡,让相位计时窗口能观测到它

    monkeypatch.setattr(_time, "sleep", fake_sleep)
    with open_unit_scanner(sources=scan_env["insts"], asof=ASOF) as sc:
        list(sc)
        assert sc.stats["pace_sleep_s"] >= \
            0.03 * len(sc.stats["records"])
        # 真的停过(变异 M3:_pace 不 sleep → 红在断言这一条)
        assert len(sleeps) >= len(sc.stats["records"])
        assert all(s == 0.03 for s in sleeps)
        assert "pace_sleep_s" not in sc.stats["timings"]
        assert set(sc.stats["timings"]) == {
            "phase_single_v4_s", "phase_cidr_v4_s",
            "phase_single_v6_s", "phase_cidr_v6_s"}
        # 相位值不吞步调秒数(一审 P1 变异:__iter__ 不扣 _pace_in → 红:
        # 不扣时相位至少含一次 0.03 的睡眠;扣掉后 = 纯扫描耗时,小夹具
        # 在毫秒级,必须小于一步调 0.03)
        assert sc.stats["timings"]["phase_single_v4_s"] < 0.03
        assert sc.stats["timings"]["phase_single_v6_s"] < 0.03


def test_early_break_does_not_pace(scan_env, monkeypatch):
    """提前中止不停(任务书 §4 口径 2):消费者 break 后 _pace 不再睡。
    提前 break:break 后未读完的源不再补睡
    (变异:finally 里不看 done 就 _pace → 关生成器时逐源补睡,红)。"""
    monkeypatch.setenv("IP_RADAR_SCAN_PACE_S", "0.01")
    import time as _time
    sleeps: list[float] = []
    real_sleep = _time.sleep
    monkeypatch.setattr(_time, "sleep",
                        lambda s: (sleeps.append(s), real_sleep(0))[-1])
    sc = open_unit_scanner(sources=scan_env["insts"], asof=ASOF)
    # 钉子按族数(v4 二审):break 后未读完的 v4 生成器若在关生成器时
    # 逐源补睡,睡的次数会追平 v4 源数 → 与 n_v4 相比才红;跟全量次数
    # full_n 比会因 v6 从没起相位而恒真(二审 P3② 空过判例)。
    n_v4 = sum(1 for (_s, fam) in sc._fam if fam == 4)
    assert n_v4 > 2
    for n_units, _u in enumerate(sc, start=1):
        if n_units == 2:
            break
    sc.close()
    assert len(sleeps) < n_v4
    assert sc.stats["pace_sleep_s"] == 0.01 * len(sleeps)


def test_pace_knob_parsing(scan_env, monkeypatch, caplog):
    import logging
    from ipdb._scan import scan_pace_s
    with caplog.at_level(logging.WARNING, logger="ipdb._scan"):
        monkeypatch.delenv("IP_RADAR_SCAN_PACE_S", raising=False)
        assert scan_pace_s() == 0.0
        monkeypatch.setenv("IP_RADAR_SCAN_PACE_S", "2")
        assert scan_pace_s() == 2.0
        monkeypatch.setenv("IP_RADAR_SCAN_PACE_S", "abc")
        assert scan_pace_s() == 0.0
        assert any("IP_RADAR_SCAN_PACE_S" in r.message for r in caplog.records)
        monkeypatch.setenv("IP_RADAR_SCAN_PACE_S", "-1")
        assert scan_pace_s() == 0.0
        # 非有限值也拦(OCR-2315-1):inf 经 time.sleep 抛 OverflowError,
        # nan 比较恒假静默不停;"1e999" 经 float() 得 inf,同一条分支。
        # 有限巨值走上限分支(二审 OCR-2315-1):1e10 过 isfinite,
        # time.sleep(1e10) 抛 OverflowError 炸扫描;= 上限的值合法,
        # 恰好越界的不行(三审 P3:判据变异成 >= 时此断言会红)。
        monkeypatch.setenv("IP_RADAR_SCAN_PACE_S", "3600")
        assert scan_pace_s() == 3600.0
        for bad in ("inf", "1e999", "nan", "1e10", "3600.01"):
            caplog.clear()
            monkeypatch.setenv("IP_RADAR_SCAN_PACE_S", bad)
            assert scan_pace_s() == 0.0, bad
            assert any("IP_RADAR_SCAN_PACE_S" in r.message
                       for r in caplog.records), bad
