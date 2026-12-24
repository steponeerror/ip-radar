# backend/tests/core/test_lmdb_derivable_fields.py
"""#1866 PR-3 I-P3:剥可推导字段(R6)与翻字典化。

可推导字段(_net / ip_range)能由库键算出规范串:写库时剥成 None(载荷
里占位)、原串(≠ 规范串时)进行值尾部,读侧 read_row 按键原位填回。
尾部编码(掩码 u16 + [长度 u8 + 原串 UTF-8])见 _lmdb.ROW_* 常量组注释
(全仓唯一一份)。字段名唯一主人 = 源类属性 derivable_fields(R-D1 路 A,
裁决 rulings-20261223-delegated.md 2026-12-24 03:50 段)。

回落:可推导字段的值不是字符串(显式 None / 整数等)→ 该行当回落行
处理——写 JSON 行、载荷用未剥原样、不带尾部;读侧 JSON 行不还原,
原值逐字节保住(T14)。
"""
import ipaddress
import struct

import lmdb
import orjson
import pytest

from ipdb._sources._lmdb import (
    ROW_JSON_FIRST,
    _restore_derivable,
    _strip_derivable,
    encode_key,
    encode_key6,
    rebuild_lmdb,
    read_row,
)


def _int4(ip):
    return int(ipaddress.IPv4Address(ip))


def _key4(ip, plen=None):
    return encode_key(_int4(ip)) if plen is None else encode_key(_int4(ip), plen)


def _key6(net, plen=None):
    n = ipaddress.ip_network(net) if "/" in net else ipaddress.ip_network(net + "/128")
    return encode_key6(int(n.network_address), n.prefixlen if plen is None else plen)


# ── T12 剥:规范串 → 不带尾部 ─────────────────────────────────

def test_strip_canonical_no_tail():
    import ipaddress as _ia
    net = _ia.ip_network("1.2.3.0/24")
    ev = {"country_code": "US", "ip_range": "1.2.3.0/24"}
    payload, tail, full = _strip_derivable(ev, net, ("ip_range",))
    assert orjson.loads(payload)["ip_range"] is None
    assert tail == b""
    # full = 未剥原样载荷(回落行与对照都要用)
    assert orjson.loads(full) == ev
    # 键序保住:剥后载荷的键序与原证据一致
    assert list(orjson.loads(payload)) == list(ev)


# ── T13 剥:裸地址 / 主机位没清零 → 带尾部,读回逐字节相同 ──────

def test_strip_raw_address_keeps_tail():
    import ipaddress as _ia
    # ipinfo_lite 形状:CSV 裸地址,入库是 /32;_net 原串 ≠ 规范串
    net = _ia.ip_network("1.2.3.4/32")
    ev = {"country_code": "US", "_net": "1.2.3.4"}
    payload, tail, _full = _strip_derivable(ev, net, ("_net",))
    assert orjson.loads(payload)["_net"] is None
    # 掩码第 0 位置位 + 长度 u8 + 原串
    assert tail == struct.pack(">H", 1) + bytes([7]) + b"1.2.3.4"

    # 主机位没清零的原串(2.0.3.7/24 的规范串是 2.0.3.0/24)
    net24 = _ia.ip_network("2.0.3.0/24")
    ev24 = {"ip_range": "2.0.3.7/24"}
    p24, t24, _ = _strip_derivable(ev24, net24, ("ip_range",))
    assert orjson.loads(p24)["ip_range"] is None
    assert t24[2:] == bytes([10]) + b"2.0.3.7/24"


def test_strip_roundtrip_via_read_row_byte_identical(tmp_path):
    """剥 + 尾部 → 手写进库 → read_row(derivable=…) 读回,证据与未剥时
    orjson.dumps 逐字节相同(v4 与 v6 各一)。"""
    import ipaddress as _ia

    def _build_and_read(records, base, key_fn, derivable, ip_version, tmp_path):
        envs = []
        rebuild_lmdb(records, base, lambda e, d: envs.append(e),
                     derivable_fields=derivable, ip_version=ip_version)
        env = envs[0]
        out = {}
        try:
            pay = env.open_db(b"payloads", create=False)
        except lmdb.NotFoundError:
            pay = None
        with env.begin() as txn:
            cur = txn.cursor()
            for k, v in cur:
                if len(k) not in (5, 17):   # 子库描述符键,非数据行
                    continue
                _, ev = read_row(txn, k, v, derivable=derivable, pay_db=pay)
                out[k] = ev
        env.close()
        return out

    # v4:规范串 + 裸地址 + 主机位没清零,三行
    recs4 = [
        ("1.2.3.0/24", {"country_code": "US", "_net": "1.2.3.0/24"}),
        ("5.6.7.8/32", {"country_code": "US", "_net": "5.6.7.8"}),
        ("2.0.3.7/24", {"country_code": "US", "_net": "2.0.3.7/24"}),
    ]
    got4 = _build_and_read(recs4, tmp_path / "t4df4.lmdb", _key4, ("_net",), 4, tmp_path)
    for cidr, ev in recs4:
        k = None
        n = ipaddress.ip_network(cidr, strict=False)
        k = encode_key(int(n.network_address), n.prefixlen)
        assert orjson.dumps(got4[k]) == orjson.dumps(ev), (cidr, got4[k])

    # v6:规范串 + 主机位没清零
    recs6 = [
        ("2001:db8::/32", {"ip_range": "2001:db8::/32"}),
        ("2001:db8::1/128", {"ip_range": "2001:db8::1"}),
    ]
    got6 = _build_and_read(recs6, tmp_path / "t4df6.lmdb", _key6, ("ip_range",), 6, tmp_path)
    for cidr, ev in recs6:
        n = ipaddress.ip_network(cidr, strict=False)
        k = encode_key6(int(n.network_address), n.prefixlen)
        assert orjson.dumps(got6[k]) == orjson.dumps(ev), (cidr, got6[k])


def test_two_field_mask_both_cases():
    """两位掩码:一位带原串一位规范串,读回逐字节相同。"""
    import ipaddress as _ia
    net = _ia.ip_network("1.2.3.0/24")
    ev = {"ip_range": "1.2.3.0/24", "_net": "1.2.3.7/24"}
    payload, tail, _ = _strip_derivable(ev, net, ("ip_range", "_net"))
    loaded = orjson.loads(payload)
    assert loaded["ip_range"] is None and loaded["_net"] is None
    # 还原:键 = 1.2.3.0/24 的键,ip_range 填规范串,_net 用尾部原串
    k = encode_key(int(net.network_address), net.prefixlen)
    restored = _restore_derivable(orjson.loads(payload), tail, k,
                                  ("ip_range", "_net"))
    assert orjson.dumps(restored) == orjson.dumps(ev)


# ── T14 非字符串值 → 回落(JSON 行,原样)──────────────────────

def test_non_string_value_falls_back_to_json_row(tmp_path):
    import ipaddress as _ia
    net = _ia.ip_network("1.2.3.0/24")
    for bad in (None, 7):
        ev = {"country_code": "US", "ip_range": bad}
        payload, tail, full = _strip_derivable(ev, net, ("ip_range",))
        assert payload == full          # 未剥(回落标记)
        assert tail == b""
        assert orjson.loads(payload) == ev
    # 写库回路:回落行走 JSON 行、内容原样
    envs = []
    rebuild_lmdb([("1.2.3.0/24", {"country_code": "US", "ip_range": None})],
                 tmp_path / "t14fb.lmdb", lambda e, d: envs.append(e),
                 derivable_fields=("ip_range",))
    env = envs[0]
    with env.begin() as txn:
        cur = txn.cursor()
        assert cur.first()
        k, v = cur.key(), cur.value()
        assert v[0] == ROW_JSON_FIRST           # JSON 行
        end, out = read_row(txn, k, v, derivable=("ip_range",))
    assert out == {"country_code": "US", "ip_range": None}   # 原样,不填规范串
    env.close()


# ── T15 ipinfo_lite 形状端到端:结果与改前逐字节相同 ────────────

def test_ipinfo_lite_shape_result_unchanged(tmp_path):
    from ipdb._sources.ipinfo_lite import IPinfoLiteSource
    header = ("network,country,country_code,continent,continent_code,"
              "asn,as_name,as_domain\n")
    rows = (
        "1.0.0.0/24,Australia,AU,Oceania,OC,AS13335,Cloudflare,cloudflare.com\n"
        "5.6.7.8,United States,US,,,AS0,,\n"
        "2.0.3.7/24,Japan,JP,,,AS0,,\n"
        "2001:db8::/32,United States,US,,,AS0,,\n"
        "2001:db8::5,United States,US,,,AS0,,\n")
    (tmp_path / "ipinfo_lite.csv").write_text(header + rows)
    s = IPinfoLiteSource(tmp_path)
    assert s.intern_payloads is True            # 翻回字典化(I-P3)
    assert s.derivable_fields == ("_net",)
    assert s.rebuild() == 3                     # v4 键数(v6 两行走 _pair6)
    # 规范串行、裸地址(/32)行、主机位没清零行:ip_range 与原始串逐字节相同
    assert s.query("1.0.0.1")["ip_range"] == "1.0.0.0/24"
    assert s.query("5.6.7.8")["ip_range"] == "5.6.7.8"
    assert s.query("2.0.3.9")["ip_range"] == "2.0.3.7/24"
    # v6 产品路径(回修 P2-S2:经 _query6 的 query,不只 read_row 直读):
    # 规范串行与带尾部原串(裸地址)行各一条
    assert s.query("2001:db8::1")["ip_range"] == "2001:db8::/32"
    assert s.query("2001:db8::5")["ip_range"] == "2001:db8::5"
    s._reader.close()
    s._reader6.close()


# ── T16 注册表:六个源声明,其余空 ─────────────────────────────

def test_six_sources_declare_derivable_fields():
    from ipdb._registry import sources
    expect = {
        "ipinfo_lite": ("_net",),
        "cn_isp": ("_net",),
        "sapics_origin_asn": ("ip_range",),
        "voipbl": ("ip_range",),
        "gaoyifan_china_operator_ip": ("ip_range",),
        "metowolf_iplist": ("ip_range",),
    }
    got = {s.name: s.derivable_fields for s in sources()
           if s.derivable_fields}
    assert got == expect, got


# ── 字典化翻回后的行形状(引用行 + 尾部)───────────────────────

def test_interned_derivable_rows_are_ref_rows_with_tail(tmp_path):
    """字典化源(缺省 intern_payloads=True)带 derivable_fields:规范串
    行与原串行都写引用行,载荷里字段是 None;原串在尾部。"""
    base = tmp_path / "refrows.lmdb"
    envs = []
    rebuild_lmdb(
        [("1.2.3.0/24", {"country_code": "US", "ip_range": "1.2.3.0/24"}),
         ("5.6.7.8/32", {"country_code": "US", "ip_range": "5.6.7.8"})],
        base, lambda e, d: envs.append(e),
        derivable_fields=("ip_range",))
    env = envs[0]
    try:
        pay = env.open_db(b"payloads", create=False)
        with env.begin() as txn:
            payloads_n = txn.stat(db=pay)["entries"]
            # 两行剥后载荷相同(None 占位)→ 字典只 1 条
            assert payloads_n == 1
            cur = txn.cursor()
            seen = {}
            for k, v in cur:
                if len(k) != 5:        # payloads 子库描述符键,非数据行
                    continue
                _, ev = read_row(txn, k, v,
                                 derivable=("ip_range",), pay_db=pay)
                seen[k] = ev
        import ipaddress as _ia
        n = _ia.ip_network("1.2.3.0/24")
        k1 = encode_key(int(n.network_address), n.prefixlen)
        n2 = _ia.ip_network("5.6.7.8/32")
        k2 = encode_key(int(n2.network_address), n2.prefixlen)
        assert seen[k1] == {"country_code": "US", "ip_range": "1.2.3.0/24"}
        assert seen[k2] == {"country_code": "US", "ip_range": "5.6.7.8"}
    finally:
        env.close()


# ── A 家族存盘形状(恰一个 dict 的 list)──────────────────────

def test_strip_and_restore_single_element_list(tmp_path):
    """Source 家族 rebuild 把证据装成 [dict] 存盘(voipbl/gaoyifan/
    metowolf/sapics 同形):剥与还原都穿透这一层,外层形状不变。"""
    import ipaddress as _ia
    net = _ia.ip_network("1.2.3.0/24")
    ev = [{"classification_type": "blocklist", "ip_range": "1.2.3.7/24"}]
    payload, tail, full = _strip_derivable(ev, net, ("ip_range",))
    loaded = orjson.loads(payload)
    assert isinstance(loaded, list) and len(loaded) == 1
    assert loaded[0]["ip_range"] is None
    assert tail[2:] == bytes([10]) + b"1.2.3.7/24"
    # 读回:v4 键 → 还原出原串,逐字节相同
    envs = []
    rebuild_lmdb([("1.2.3.0/24", ev)], tmp_path / "lst.lmdb",
                 lambda e, d: envs.append(e), derivable_fields=("ip_range",))
    env = envs[0]
    pay = env.open_db(b"payloads", create=False)
    with env.begin() as txn:
        cur = txn.cursor(); cur.first()
        k, v = cur.key(), cur.value()
        _, out = read_row(txn, k, v, derivable=("ip_range",), pay_db=pay)
    assert out == ev
    env.close()
    # 多元素 list = 没有「那一行的那一个值」,回落 JSON 行原样
    ev2 = [{"ip_range": "1.2.3.0/24"}, {"ip_range": "1.2.3.0/24"}]
    payload2, tail2, full2 = _strip_derivable(ev2, net, ("ip_range",))
    assert payload2 == full2 and tail2 == b""
