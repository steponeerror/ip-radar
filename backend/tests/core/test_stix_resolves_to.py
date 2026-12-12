"""#1051 切法二 D5:解析记录的 STIX 出口「resolves-to」。

钉什么:域名 / URL 键带解析记录时一条索引记录一条 resolves-to(A/AAAA/
CNAME 且 rcode==0 且值非空;NXDOMAIN / NODATA 不产关系、原样留在
x_ipradar_lookup.resolutions);目标对象不传显式 id、由库算规范 UUIDv5
(与 IP 键 bundle 里的地址对象同号);start_time = 记录首见,stop_time 仅
「不再 current 且 last_seen 可解析且严格大于 first_seen」时写(stix2
3.0.2 强制 stop_time > start_time,单次观测历史记录省略);四个自定义属性
x_ipradar_resolver / _observations / _ttl(0 照写)/ _window_days,作者
ip-radar,不写 confidence 与判定属性;x_ipradar_resolver 读索引按名记的
行级真值,不许写死;门 2h 两道证明(每条关系有对应记录且属性时间作者
合规;每条可产记录恰有一条关系);URL 键补主机 domain-name 作 source;
零可产记录 / 无 resolutions 时除原样块外逐字节不变;冷折 == commit_round
的 resolver、驱逐后回 None;端点 /api/lookup 第九键 resolver 与
/api/stix/bundle 原样块相等往返。1 / 20 / 200 条装配耗时只打印不断言上限。
零外网、tmp_path 自造按天文件、零新增私名 patch(索引经
DnsObsIndex(data_dir=…) 公有构造,不 patch 私有符号)。
"""
import copy
import json
import logging
import statistics
import sys
import time

sys.path.insert(0, __file__.rsplit("tests", 1)[0])

import pytest
from fastapi.testclient import TestClient

import main
from conftest import SAME_ORIGIN
from ipdb import _dns_obs
from ipdb._stix_build import bundle_for, canonical_json, target_object
from ipdb._stix_model import (RELATION_DESTINATIONS, check_against_envelope,
                              identity_id)

try:
    import stix2 as _stix2  # noqa: F401
    _HAS_STIX2 = True
except ImportError:
    _HAS_STIX2 = False

ASOF = 1796860800.0   # 语料同一锚
DOMAIN = "www.example.com"


def _minimal_key_out(key_type, value, *, resolutions=None, related=()):
    result = {
        "key": value, "key_type": key_type, "raw": value,
        "classifications": {}, "attributes": {},
        "threat": {"verdict": "benign", "confidence": 0, "types": []},
        "error": None,
    }
    if key_type in ("ipv4", "ipv6"):
        # target_object 的 IP 分支要求这五个合并标量键齐备
        result.update({"country": "N/A", "city": None, "asn": 0,
                       "as_name": None, "ip_range": None})
    return {
        "key": {"type": key_type, "value": value, "raw": value},
        "result": result,
        "related": list(related),
        "related_objects": [],
        "resolutions": resolutions,
    }


def _rec(rtype="A", value="1.2.3.4", rcode=0, ttl=300,
         first="2026-12-10T07:15:00Z", last="2026-12-11T07:15:00Z",
         observations=3, current=True):
    return {"rtype": rtype, "value": value, "rcode": rcode, "ttl": ttl,
            "first_seen": first, "last_seen": last,
            "observations": observations, "current": current}


def _res(records, name=DOMAIN, resolver="unbound", state="current",
         window_days=30):
    return {"name": name, "state": state, "last_round_at":
            "2026-12-11T07:20:00Z", "next_round_at": None,
            "window_days": window_days, "total": len(records),
            "history_total": sum(1 for r in records if not r["current"]),
            "records": records, "resolver": resolver}


def _rels(bundle):
    return [o for o in bundle["objects"]
            if o.get("type") == "relationship"
            and o.get("relationship_type") == "resolves-to"]


def _report(bundle):
    return next(o for o in bundle["objects"] if o["type"] == "report")


def _assert_all_refs_resolve(bundle):
    ids = {o["id"] for o in bundle["objects"]}
    refs = set(_report(bundle)["object_refs"])
    dangling = []
    for o in bundle["objects"]:
        for k in ("created_by_ref", "source_ref", "target_ref"):
            if o.get(k) is not None and o[k] not in ids:
                dangling.append(f"{o['id']} {k} -> {o[k]}")
    assert not dangling, "; ".join(dangling)
    assert refs <= ids, "object_refs 有对象不在 bundle 里"


# ── 1/2: A / AAAA 关系、目标对象库规范 id ─────────────────────────

@pytest.mark.skipif(not _HAS_STIX2, reason="stix2 未安装")
def test_resolves_to_a_record_and_target_addr_id():
    key_out = _minimal_key_out("domain", DOMAIN,
                               resolutions=_res([_rec(value="9.9.9.9")]))
    bundle = bundle_for(key_out, [], [], {}, asof=ASOF)
    rels = _rels(bundle)
    assert len(rels) == 1
    rel = rels[0]
    assert rel["relationship_type"] == "resolves-to"
    assert rel["created_by_ref"] == identity_id("ip-radar")
    assert "confidence" not in rel and "x_verdict" not in rel \
        and "x_ipradar_verdict" not in rel
    tgt = [o for o in bundle["objects"] if o.get("type") == "ipv4-addr"]
    assert len(tgt) == 1 and rel["target_ref"] == tgt[0]["id"]
    # 库规范确定性 UUIDv5:与 IP 键 bundle 的地址对象同号
    ip_key_out = _minimal_key_out("ipv4", "9.9.9.9")
    ip_target = target_object("ipv4", "9.9.9.9", ip_key_out)
    assert tgt[0]["id"] == ip_target["id"]
    assert rel["source_ref"] == next(
        o["id"] for o in bundle["objects"]
        if o.get("type") == "domain-name" and o["value"] == DOMAIN)
    _assert_all_refs_resolve(bundle)
    _stix2.parse(bundle, allow_custom=True)


@pytest.mark.skipif(not _HAS_STIX2, reason="stix2 未安装")
def test_resolves_to_aaaa_record_compressed_v6():
    key_out = _minimal_key_out(
        "domain", DOMAIN,
        resolutions=_res([_rec(rtype="AAAA",
                               value="2001:0db8:0000:0000:0000:0000:0000:0001")]))
    bundle = bundle_for(key_out, [], [], {}, asof=ASOF)
    rels = _rels(bundle)
    assert len(rels) == 1
    v6 = [o for o in bundle["objects"] if o.get("type") == "ipv6-addr"]
    assert len(v6) == 1 and v6[0]["value"] == "2001:db8::1"
    assert rels[0]["target_ref"] == v6[0]["id"]
    _assert_all_refs_resolve(bundle)
    _stix2.parse(bundle, allow_custom=True)


# ── 3: CNAME 目标对象按 id 去重(与 subdomain-of 补的主域名同号) ──

@pytest.mark.skipif(not _HAS_STIX2, reason="stix2 未安装")
def test_resolves_to_cname_and_target_dedup():
    related = [{"type": "domain", "value": "example.com",
                "relation": "subdomain-of", "first_seen": "2026-01-05",
                "last_seen": None, "observations": 3, "trigger": "psl"}]
    records = [_rec(rtype="CNAME", value="cdn.example.net"),
               _rec(rtype="CNAME", value="example.com"),
               _rec(rtype="CNAME", value=DOMAIN)]
    key_out = _minimal_key_out("domain", DOMAIN, resolutions=_res(records),
                               related=related)
    bundle = bundle_for(key_out, [], [], {}, asof=ASOF)
    rels = _rels(bundle)
    assert len(rels) == 3
    objs = bundle["objects"]
    assert len({o["id"] for o in objs}) == len(objs), "bundle 有重复 id"
    report = next(o for o in objs if o["type"] == "report")
    for value in ("example.com", DOMAIN):
        hits = [o for o in objs if o.get("type") == "domain-name"
                and o["value"] == value]
        assert len(hits) == 1, f"{value} 出现 {len(hits)} 次"
        assert sum(1 for r in report["object_refs"] if r == hits[0]["id"]) == 1
    _assert_all_refs_resolve(bundle)
    _stix2.parse(bundle, allow_custom=True)


# ── 4: stop_time 规则(历史写、单次观测省、倒置告警) ───────────────

@pytest.mark.skipif(not _HAS_STIX2, reason="stix2 未安装")
def test_historical_record_writes_stop_time_and_single_obs_safe(caplog):
    records = [
        _rec(value="1.1.1.1", first="2026-12-10T07:15:00Z",
             last="2026-12-11T07:15:00Z", current=True),           # 多轮当前
        _rec(value="2.2.2.2", first="2026-12-10T07:15:00Z",
             last="2026-12-11T07:15:00Z", current=False),          # 多轮历史
        _rec(value="3.3.3.3", first="2026-12-10T07:15:00Z",
             last="2026-12-10T07:15:00Z", current=False),          # 单次观测
        _rec(value="4.4.4.4", first="2026-12-11T07:15:00Z",
             last="2026-12-10T07:15:00Z", current=False),          # 倒置
    ]
    key_out = _minimal_key_out("domain", DOMAIN, resolutions=_res(records))
    with caplog.at_level(logging.WARNING, logger="ipdb._stix_build"):
        bundle = bundle_for(key_out, [], [], {}, asof=ASOF)
    by_val = {}
    for rel in _rels(bundle):
        tgt = next(o for o in bundle["objects"]
                   if o["id"] == rel["target_ref"])
        by_val[tgt["value"]] = rel
    assert set(by_val) == {"1.1.1.1", "2.2.2.2", "3.3.3.3", "4.4.4.4"}
    assert "stop_time" not in by_val["1.1.1.1"]          # 当前不写
    assert by_val["2.2.2.2"]["start_time"] == "2026-12-10T07:15:00Z"
    assert by_val["2.2.2.2"]["stop_time"] == "2026-12-11T07:15:00Z"
    assert "stop_time" not in by_val["3.3.3.3"]          # 相等不写(不捏造)
    assert "stop_time" not in by_val["4.4.4.4"]          # 倒置省略
    warnings = [r for r in caplog.records if r.levelno == logging.WARNING
                and "4.4.4.4" in r.getMessage()]
    assert warnings, "倒置历史应打 WARNING"
    _assert_all_refs_resolve(bundle)
    _stix2.parse(bundle, allow_custom=True)


# ── 5: NXDOMAIN / NODATA / 缺首见不产关系,记录原样留在原样块 ──────

@pytest.mark.skipif(not _HAS_STIX2, reason="stix2 未安装")
def test_nxdomain_nodata_and_missing_start_time_produce_no_relation(caplog):
    records = [
        _rec(rtype="A", value=None, rcode=3, ttl=None),           # NXDOMAIN
        _rec(rtype="A", value=None, rcode=0, ttl=None),           # NODATA
        _rec(value="5.5.5.5", first=None, last=None),             # 缺 first_seen
        _rec(value="6.6.6.6", first="2026-12-10", last=None),     # 仅日期
        _rec(value="7.7.7.7", rcode=False),                       # P2-2:布尔 rcode
    ]
    key_out = _minimal_key_out("domain", DOMAIN, resolutions=_res(records))
    with caplog.at_level(logging.WARNING, logger="ipdb._stix_build"):
        bundle = bundle_for(key_out, [], [], {}, asof=ASOF)
    assert _rels(bundle) == []
    assert not [o for o in bundle["objects"]
                if o.get("type") in ("ipv4-addr", "ipv6-addr")]
    # NXDOMAIN / NODATA 原样留在原样块(布尔 rcode 记录也原样保留)
    env_records = (_report(bundle)["x_ipradar_lookup"]["resolutions"]
                   ["records"])
    assert [r["rcode"] for r in env_records] == [3, 0, 0, 0, False]
    assert [r["value"] for r in env_records[:2]] == [None, None]
    warns = [r.getMessage() for r in caplog.records
             if r.levelno == logging.WARNING]
    assert any("5.5.5.5" in m for m in warns), "缺 first_seen 应打 WARNING"
    assert any("2026-12-10" in m for m in warns), "仅日期应打 WARNING"
    _stix2.parse(bundle, allow_custom=True)


# ── 6: 四个自定义属性与 resolver 真值 ─────────────────────────────

@pytest.mark.skipif(not _HAS_STIX2, reason="stix2 未安装")
def test_four_custom_properties_and_resolver_from_index():
    import re as _re
    rel_dest = RELATION_DESTINATIONS["domain_resolves_to"]
    attrs = [d.attr for d in rel_dest if d.attr.startswith("x_")]
    assert {"x_ipradar_resolver", "x_ipradar_observations",
            "x_ipradar_ttl", "x_ipradar_window_days"} <= set(attrs)
    for name in attrs:
        assert _re.fullmatch(r"x_ipradar_[a-z0-9_]+", name), name

    # resolver 写死 "unbound" 会红:索引真值是 custom-unbound
    key_out = _minimal_key_out(
        "domain", DOMAIN,
        resolutions=_res([_rec(value="9.9.9.9", ttl=0, observations=7)],
                         resolver="custom-unbound"))
    bundle = bundle_for(key_out, [], [], {}, asof=ASOF)
    rel = _rels(bundle)[0]
    assert rel["x_ipradar_resolver"] == "custom-unbound"
    assert rel["x_ipradar_observations"] == 7
    assert rel["x_ipradar_ttl"] == 0              # 0 是合法存活时间照写
    assert rel["x_ipradar_window_days"] == 30

    # resolutions.resolver 为空时不写 x_ipradar_resolver
    key_out_none = _minimal_key_out(
        "domain", DOMAIN,
        resolutions=_res([_rec(value="9.9.9.9")], resolver=None))
    bundle_none = bundle_for(key_out_none, [], [], {}, asof=ASOF)
    rel = _rels(bundle_none)[0]
    assert "x_ipradar_resolver" not in rel
    # P1-2 修批(测试 6):两个 bundle 都要过门 2h
    assert check_against_envelope(bundle, key_out["result"], [], []) == []
    assert check_against_envelope(
        bundle_none, key_out_none["result"], [], []) == []


# ── 7: 门 2h 两道证明 ─────────────────────────────────────────────

@pytest.mark.skipif(not _HAS_STIX2, reason="stix2 未安装")
def test_two_proofs_gate_2h_catches_extra_and_missing():
    from ipdb._stix_build import relationship_id, RADAR_NAME
    from ipdb import _stix_model as m  # noqa: F401  (bogus target id 种子用)
    records = [_rec(value="9.9.9.9"),
               _rec(rtype="AAAA", value="2001:db8::1"),
               _rec(rtype="CNAME", value="cdn.example.net"),
               _rec(rtype="A", value=None, rcode=3, ttl=None),   # NXDOMAIN
               _rec(rtype="A", value=None, rcode=0, ttl=None)]   # NODATA
    key_out = _minimal_key_out("domain", DOMAIN, resolutions=_res(records))
    bundle = bundle_for(key_out, [], [], {}, asof=ASOF)
    result = key_out["result"]
    assert check_against_envelope(bundle, result, [], []) == []

    dn_id = next(o["id"] for o in bundle["objects"]
                 if o.get("type") == "domain-name"
                 and o["value"] == DOMAIN)
    bogus_target = {"type": "domain-name",
                    "id": "domain-name--" + m.seed_uuid(
                        "domain-name", "no-such-host.example"),
                    "value": "no-such-host.example"}
    extra_rel = {"type": "relationship",
                 "id": relationship_id("resolves-to", dn_id,
                                       bogus_target["id"], RADAR_NAME),
                 "created_by_ref": m.identity_id("ip-radar"),
                 "relationship_type": "resolves-to",
                 "source_ref": dn_id, "target_ref": bogus_target["id"],
                 "start_time": "2026-12-10T07:15:00Z"}
    with_extra = dict(bundle, objects=bundle["objects"]
                      + [bogus_target, extra_rel])
    errs = check_against_envelope(with_extra, result, [], [])
    assert any(e.startswith("2h:") for e in errs), errs

    # 删掉一条应产关系 → 证明②
    trimmed = dict(bundle, objects=[o for o in bundle["objects"]
                                    if o["id"] != _rels(bundle)[0]["id"]])
    errs = check_against_envelope(trimmed, result, [], [])
    assert any(e.startswith("2h:") for e in errs), errs


# ── 7b: 门 2h 核对段篡改表(P1-2 修批:打坏每一项都必须红) ───────

def _copy_bundle(bundle):
    # 深拷:篡改表用例会改 report 原样块嵌套 dict,浅拷会漏回基底 bundle
    return dict(bundle, objects=copy.deepcopy(bundle["objects"]))


def _rel_for(bundle, value):
    tgt = next(o for o in bundle["objects"]
               if o.get("type") in ("ipv4-addr", "ipv6-addr", "domain-name")
               and o.get("value") == value)
    return next(r for r in _rels(bundle) if r["target_ref"] == tgt["id"])


@pytest.mark.skipif(not _HAS_STIX2, reason="stix2 未安装")
def test_gate_2h_tamper_table():
    from ipdb._stix_build import relationship_id, RADAR_NAME
    from ipdb import _stix_model as m
    records = [
        _rec(value="9.9.9.9", first="2026-12-10T07:15:00Z",
             last="2026-12-11T07:15:00Z", current=True),      # 当前多轮
        _rec(rtype="AAAA", value="2001:db8::1",
             first="2026-12-10T07:15:00Z", last="2026-12-11T07:15:00Z",
             current=False),                                   # 历史多轮
        _rec(rtype="CNAME", value="cdn.example.net",
             first="2026-12-10T07:15:00Z", last="2026-12-10T07:15:00Z",
             current=False),                                   # 单次观测
        _rec(value="5.5.5.5", first="2026-12-11T07:15:00Z",
             last="2026-12-10T07:15:00Z", current=False),      # 倒置历史
        _rec(value="6.6.6.6", ttl=None),                       # ttl=null
        _rec(rtype="A", value=None, rcode=3, ttl=None),        # NXDOMAIN
        _rec(rtype="A", value=None, rcode=0, ttl=None),        # NODATA
    ]
    key_out = _minimal_key_out("domain", DOMAIN, resolutions=_res(records))
    bundle = bundle_for(key_out, [], [], {}, asof=ASOF)
    result = key_out["result"]
    assert check_against_envelope(bundle, result, [], []) == []

    def add_stop(bundle, value, ts="2026-12-11T08:00:00Z"):
        _rel_for(bundle, value)["stop_time"] = ts

    bogus_src = "domain-name--" + m.seed_uuid(
        "domain-name", "other.example")

    def wrong_source(bundle):
        bundle["objects"].append({"type": "domain-name", "id": bogus_src,
                                  "value": "other.example"})
        _rel_for(bundle, "9.9.9.9")["source_ref"] = bogus_src

    cases = [
        ("禁用属性 confidence",
         lambda b: _rel_for(b, "9.9.9.9").update(confidence=50),
         ["2h:", "confidence"]),
        ("禁用属性 x_verdict",
         lambda b: _rel_for(b, "9.9.9.9").update(x_verdict="malicious"),
         ["2h:", "verdict"]),
        ("禁用属性 x_ipradar_verdict",
         lambda b: _rel_for(b, "9.9.9.9").update(x_ipradar_verdict="benign"),
         ["2h:", "verdict"]),
        ("created_by_ref 错主",
         lambda b: _rel_for(b, "9.9.9.9").update(
             created_by_ref=identity_id("some-other-source")),
         ["2h:", "author"]),
        ("source_ref 指错域名", wrong_source, ["2h:", "source_ref"]),
        ("重复目标关系",
         lambda b: b["objects"].append(
             dict(_rel_for(b, "9.9.9.9"),
                  id=relationship_id("resolves-to",
                                     _rel_for(b, "9.9.9.9")["source_ref"],
                                     _rel_for(b, "9.9.9.9")["target_ref"],
                                     "dup-seed"))),
         ["2h:", "duplicate"]),
        ("start_time 与 first_seen 不一致",
         lambda b: _rel_for(b, "9.9.9.9").update(
             start_time="2026-12-09T07:15:00Z"),
         ["2h:", "start_time"]),
        ("current=True 错带 stop_time",
         lambda b: add_stop(b, "9.9.9.9"),
         ["2h:", "stop_time on a current record"]),
        ("current=False 历史漏写 stop_time",
         lambda b: _rel_for(b, "2001:db8::1").pop("stop_time"),
         ["2h:", "stop_time"]),
        ("单次观测错带 stop_time",
         lambda b: add_stop(b, "cdn.example.net"),
         ["2h:", "stop_time but record has none"]),
        ("倒置历史错带 stop_time",
         lambda b: add_stop(b, "5.5.5.5"),
         ["2h:", "stop_time but record has none"]),
        ("x_ipradar_observations 错值",
         lambda b: _rel_for(b, "9.9.9.9").update(x_ipradar_observations=99),
         ["2h:", "x_ipradar_observations"]),
        ("x_ipradar_ttl 错值",
         lambda b: _rel_for(b, "9.9.9.9").update(x_ipradar_ttl=999),
         ["2h:", "x_ipradar_ttl"]),
        ("ttl=null 记录错写 x_ipradar_ttl",
         lambda b: _rel_for(b, "6.6.6.6").update(x_ipradar_ttl=300),
         ["2h:", "x_ipradar_ttl"]),
        ("x_ipradar_window_days 错值",
         lambda b: _rel_for(b, "9.9.9.9").update(x_ipradar_window_days=999),
         ["2h:", "x_ipradar_window_days"]),
    ]
    for name, mut, needles in cases:
        tb = _copy_bundle(bundle)
        mut(tb)
        errs = check_against_envelope(tb, result, [], [])
        assert any(all(n in e for n in needles) for e in errs), (name, errs)

    # resolver 篡改为 "unbound"(原样块是 custom-unbound):门 2a 与
    # 门 2h 同时打红
    cu = _minimal_key_out(
        "domain", DOMAIN,
        resolutions=_res([_rec(value="9.9.9.9")], resolver="custom-unbound"))
    cu_bundle = bundle_for(cu, [], [], {}, asof=ASOF)
    assert check_against_envelope(cu_bundle, cu["result"], [], []) == []
    tb = _copy_bundle(cu_bundle)
    _rel_for(tb, "9.9.9.9")["x_ipradar_resolver"] = "unbound"
    errs = check_against_envelope(tb, cu["result"], [], [])
    assert any(e.startswith("2h:") and "x_ipradar_resolver" in e
               for e in errs), errs
    assert any(e.startswith("2a:") for e in errs), errs

    # 在 state=not_applicable 下强塞 resolves-to 关系 → 门 2h 打红
    tb = _copy_bundle(bundle)
    _report(tb)["x_ipradar_lookup"]["resolutions"]["state"] \
        = "not_applicable"
    errs = check_against_envelope(tb, result, [], [])
    assert any("no applicable resolutions block" in e for e in errs), errs

    # 在 IP 键下强塞 resolves-to 关系 → 门 2h 打红(把 report 原样块的
    # key 换成 ipv4,门按 key_type 判定不适用)
    tb = _copy_bundle(bundle)
    _report(tb)["x_ipradar_lookup"]["key"] = {"type": "ipv4",
                                              "value": "9.9.9.9",
                                              "raw": "9.9.9.9"}
    errs = check_against_envelope(tb, result, [], [])
    assert any("no applicable resolutions block" in e for e in errs), errs


# ── 8: URL 键主机 source;零可产记录逐字节不变 ────────────────────

@pytest.mark.skipif(not _HAS_STIX2, reason="stix2 未安装")
def test_url_key_host_source_and_no_records_byte_identical():
    url = "https://www.example.com/login"
    key_out = _minimal_key_out("url", url,
                               resolutions=_res([_rec(value="9.9.9.9")]))
    bundle = bundle_for(key_out, [], [], {}, asof=ASOF)
    rels = _rels(bundle)
    assert len(rels) == 1
    host = [o for o in bundle["objects"] if o.get("type") == "domain-name"
            and o["value"] == DOMAIN]
    assert len(host) == 1 and rels[0]["source_ref"] == host[0]["id"]
    _assert_all_refs_resolve(bundle)
    _stix2.parse(bundle, allow_custom=True)
    assert check_against_envelope(
        bundle, key_out["result"], [], []) == []

    # 零可产记录(无 resolutions 块 / not_applicable / state=current
    # 但全 NXDOMAIN / NODATA):仅剔除 report 里的 x_ipradar_lookup 键后
    # 逐字节相等(P1-2 修批测试 8:保留 report 与 object_refs 比对)
    for key_type, value in (("domain", DOMAIN), ("url", url)):
        base = _minimal_key_out(key_type, value)
        no_res = {k: v for k, v in base.items() if k != "resolutions"}
        empty_res = _minimal_key_out(
            key_type, value,
            resolutions=_res([_rec(rtype="A", value=None, rcode=3,
                                   ttl=None)], state="not_applicable"))
        dead_res = _minimal_key_out(
            key_type, value,
            resolutions=_res([_rec(rtype="A", value=None, rcode=3, ttl=None),
                              _rec(rtype="A", value=None, rcode=0,
                                   ttl=None)]))
        b1 = bundle_for(base, [], [], {}, asof=ASOF)
        b2 = bundle_for(no_res, [], [], {}, asof=ASOF)
        b3 = bundle_for(empty_res, [], [], {}, asof=ASOF)
        b4 = bundle_for(dead_res, [], [], {}, asof=ASOF)

        def strip(b):
            objs = []
            for o in b["objects"]:
                if o["type"] == "report":
                    o = {k: v for k, v in o.items()
                         if k != "x_ipradar_lookup"}
                objs.append(o)
            return {**b, "objects": objs}

        assert strip(b1) == strip(b2) == strip(b3) == strip(b4)
        assert _rels(b4) == []
        assert canonical_json(b1) == canonical_json(bundle_for(
            base, [], [], {}, asof=ASOF))

    # URL 键 state=current 但零可产记录:不多补主机 domain-name,
    # report["object_refs"] 不变
    dead_url = _minimal_key_out(
        "url", url,
        resolutions=_res([_rec(rtype="A", value=None, rcode=3, ttl=None),
                          _rec(rtype="A", value=None, rcode=0, ttl=None)]))
    b_dead = bundle_for(dead_url, [], [], {}, asof=ASOF)
    assert not [o for o in b_dead["objects"]
                if o.get("type") == "domain-name" and o["value"] == DOMAIN]
    plain_url = {k: v for k, v in _minimal_key_out("url", url).items()
                 if k != "resolutions"}
    assert _report(b_dead)["object_refs"] == _report(
        bundle_for(plain_url, [], [], {}, asof=ASOF))["object_refs"]


# ── 9: 索引端到端(冷折==commit_round、驱逐、真端点往返) ──────────

def _dns_row(ts, name, rtype="A", value="1.2.3.4", ttl=300, rcode=0,
             resolver="unbound"):
    return {"ts": ts, "name": name, "rtype": rtype, "value": value,
            "ttl": ttl, "rcode": rcode, "resolver": resolver}


def _write_round(root, day, round_id, rows):
    w = _dns_obs.RoundRowWriter(root, day, round_id)
    for r in rows:
        w.write_row(r)
    w.commit()
    _dns_obs.append_round_record(root, _dns_obs.make_round_record(
        round_id=round_id,
        started_at=f"{day[:4]}-{day[4:6]}-{day[6:]}T07:10:00Z",
        finished_at=f"{day[:4]}-{day[4:6]}-{day[6:]}T07:20:00Z",
        state="done", duration_s=600, rows=len(rows)))


def test_resolver_index_cold_fold_commit_round_evict(tmp_path):
    from datetime import datetime, timezone
    root = tmp_path / "dns-obs"
    root.mkdir()
    _write_round(root, "20261210", "20261210-071000", [
        _dns_row("2026-12-10T07:15:00Z", "multi.example",
                 resolver="round1-dns"),
        _dns_row("2026-12-10T07:15:01Z", "gone.example",
                 value="8.8.8.8", resolver="round1-dns"),
        _dns_row("2026-12-10T07:15:02Z", "multi.example", rtype="AAAA",
                 value="2001:db8::1", resolver="round1-dns"),
    ])
    _write_round(root, "20261211", "20261211-071000", [
        _dns_row("2026-12-11T07:15:00Z", "multi.example",
                 resolver="round2-dns"),
        _dns_row("2026-12-11T07:15:01Z", "multi.example", rtype="CNAME",
                 value="cdn.example.net", resolver="round2-dns"),
        _dns_row("2026-12-11T07:15:02Z", "nx.example", value=None, ttl=None,
                 rcode=3, resolver="round2-dns"),
    ])
    now = datetime(2026, 12, 11, 8, 0, tzinfo=timezone.utc)
    cold = _dns_obs.DnsObsIndex(data_dir=tmp_path, window_days=30,
                                now_fn=lambda: now)
    cold.load_window()
    online = _dns_obs.DnsObsIndex(data_dir=tmp_path, window_days=30,
                                  now_fn=lambda: now)
    for day, round_id, rows in (
            ("20261210", "20261210-071000", [
                _dns_row("2026-12-10T07:15:00Z", "multi.example",
                         resolver="round1-dns"),
                _dns_row("2026-12-10T07:15:01Z", "gone.example",
                         value="8.8.8.8", resolver="round1-dns"),
                _dns_row("2026-12-10T07:15:02Z", "multi.example",
                         rtype="AAAA", value="2001:db8::1",
                         resolver="round1-dns")]),
            ("20261211", "20261211-071000", [
                _dns_row("2026-12-11T07:15:00Z", "multi.example",
                         resolver="round2-dns"),
                _dns_row("2026-12-11T07:15:01Z", "multi.example",
                         rtype="CNAME", value="cdn.example.net",
                         resolver="round2-dns"),
                _dns_row("2026-12-11T07:15:02Z", "nx.example", value=None,
                         ttl=None, rcode=3, resolver="round2-dns")])):
        online.commit_round(
            rows,
            round_record=_dns_obs.make_round_record(
                round_id=round_id,
                started_at=f"{day[:4]}-{day[4:6]}-{day[6:]}T07:10:00Z",
                finished_at=f"{day[:4]}-{day[4:6]}-{day[6:]}T07:20:00Z",
                state="done", duration_s=600, rows=len(rows)),
            now_utc=now)
    qc = cold.query_name("multi.example")
    qo = online.query_name("multi.example")
    assert qc == qo                      # 冷折 == commit_round(含 resolver)
    assert qc["resolver"] == "round2-dns"   # 最新一轮行级真值
    assert online.query_name("gone.example")["resolver"] == "round1-dns"
    assert online.query_name("nx.example")["resolver"] == "round2-dns"
    # 驱逐后 resolver 回 None(now 拨到窗口外:窗口 30 天,last_ts
    # 2026-12-11 → cutoff 需晚于 2027-01-10)
    later = datetime(2027, 1, 15, 8, 0, tzinfo=timezone.utc)
    online.evict_older_than(now_utc=later)
    assert online.query_name("multi.example")["resolver"] is None


@pytest.fixture(autouse=True)
def _hermetic_gate(monkeypatch):
    monkeypatch.setattr(main._cold_gate, "coverage_building", lambda: False)


@pytest.fixture(autouse=True)
def _no_startup_warm(monkeypatch):
    """同 test_lookup_resolutions:启动暖刷新在 tmp 数据目录下会把缺档
    源排进后台任务,冷启门停在「覆盖构建中」;本文件只读内存索引,关掉。"""
    monkeypatch.setattr(main.manager, "enqueue_stale", lambda merge: None)


@pytest.fixture()
def client(tmp_path, tiny_db):
    # P2-1(#1051 修批):日期动态生成(now-2 天 / now-1 天),不写死,
    # 30 天后不过期;行内 07:15 定锚恒在过去,且都落在 30 天窗口内
    from datetime import datetime, timedelta, timezone
    day1 = datetime.now(timezone.utc) - timedelta(days=2)
    day2 = datetime.now(timezone.utc) - timedelta(days=1)
    d1, d2 = day1.strftime("%Y%m%d"), day2.strftime("%Y%m%d")
    _write_round(tmp_path / "dns-obs", d1, f"{d1}-071000", [
        _dns_row(f"{day1:%Y-%m-%dT}07:15:00Z", "hist.example",
                 value="6.6.6.6"),
        _dns_row(f"{day1:%Y-%m-%dT}07:15:01Z", DOMAIN, value="6.6.6.6"),
    ])
    _write_round(tmp_path / "dns-obs", d2, f"{d2}-071000", [
        _dns_row(f"{day2:%Y-%m-%dT}07:15:00Z", DOMAIN, value="9.9.9.9"),
        _dns_row(f"{day2:%Y-%m-%dT}07:15:01Z", DOMAIN, rtype="AAAA",
                 value="2001:db8::1"),
        _dns_row(f"{day2:%Y-%m-%dT}07:15:02Z", DOMAIN, rtype="CNAME",
                 value="cdn.example.net"),
        _dns_row(f"{day2:%Y-%m-%dT}07:15:03Z", DOMAIN, value=None,
                 ttl=None, rcode=0),   # P2-3:NODATA 原样保留不产关系
        _dns_row(f"{day2:%Y-%m-%dT}07:15:04Z", "nx.example", value=None,
                 ttl=None, rcode=3),
    ])
    _dns_obs.write_names_file(tmp_path / "dns-obs", f"{d2}-071000",
                              [DOMAIN])
    with TestClient(main.app, headers=SAME_ORIGIN) as c:
        deadline = time.monotonic() + 10.0
        while _dns_obs.get_default_index().stats()["state"] != "ready":
            assert time.monotonic() < deadline, "index not ready"
            time.sleep(0.05)
        yield c


@pytest.mark.skipif(not _HAS_STIX2, reason="stix2 未安装")
def test_endpoint_resolutions_ninth_key_evict_and_bundle_roundtrip(client):
    look = client.get("/api/lookup", params={"q": DOMAIN}).json()
    res = look["resolutions"]
    assert list(res) == ["name", "state", "last_round_at", "next_round_at",
                         "window_days", "total", "history_total", "records",
                         "resolver"]
    assert res["resolver"] == "unbound"
    assert res["state"] == "current" and res["total"] == 5

    resp = client.get("/api/stix/bundle", params={"q": DOMAIN})
    assert resp.status_code == 200, resp.text
    bundle = resp.json()
    report = next(o for o in bundle["objects"] if o["type"] == "report")
    assert report["x_ipradar_lookup"]["resolutions"] == res   # 原样块 == 接口
    rels = _rels(bundle)
    # 历史 A(6.6.6.6)+ 当前 A(9.9.9.9)/ AAAA / CNAME 各一条;DOMAIN 的
    # NODATA 与 nx.example 的 NXDOMAIN 不产关系(P2-3:注释与记录数对齐)
    assert len(rels) == 4
    assert all(r.get("x_ipradar_resolver") == "unbound" for r in rels)
    result = report["x_ipradar_lookup"]["result"]
    assert check_against_envelope(bundle, result, [], []) == []
    _assert_all_refs_resolve(bundle)
    _stix2.parse(bundle, allow_custom=True)


# ── 9b: 边界用例(P1-2 修批测试 9)──

@pytest.mark.skipif(not _HAS_STIX2, reason="stix2 未安装")
def test_resolves_to_duplicate_canonical_target_ttl_null_target_ids():
    # ① 同一规范目标重复出现两条记录(大小写域名 / 压缩与非压缩 IPv6):
    #   seen_resolves 与门 2h expected.setdefault 同口径保留首条,整包过门
    # ② ttl=None 的合法回答记录省略 x_ipradar_ttl
    # ③ IPv6 / CNAME 目标对象 id 与 target_object 同号
    records = [
        _rec(rtype="CNAME", value="CDN.EXAMPLE.NET.",
             first="2026-12-10T07:15:00Z"),
        _rec(rtype="CNAME", value="cdn.example.net",
             first="2026-12-10T09:00:00Z"),
        _rec(rtype="AAAA", value="2001:0db8:0000:0000:0000:0000:0000:0001",
             first="2026-12-10T07:15:00Z"),
        _rec(rtype="AAAA", value="2001:db8::1",
             first="2026-12-10T09:00:00Z"),
        _rec(value="7.7.7.7", ttl=None),
    ]
    key_out = _minimal_key_out("domain", DOMAIN, resolutions=_res(records))
    bundle = bundle_for(key_out, [], [], {}, asof=ASOF)
    rels = _rels(bundle)
    assert len(rels) == 3     # 5 条记录去重到 3 个规范目标
    v6 = next(o for o in bundle["objects"]
              if o.get("type") == "ipv6-addr")
    cname = next(o for o in bundle["objects"]
                 if o.get("type") == "domain-name"
                 and o["value"] == "cdn.example.net")
    assert v6["value"] == "2001:db8::1"
    assert v6["id"] == target_object(
        "ipv6", "2001:db8::1",
        _minimal_key_out("ipv6", "2001:db8::1"))["id"]
    assert cname["id"] == target_object(
        "domain", "cdn.example.net",
        _minimal_key_out("domain", "cdn.example.net"))["id"]
    by_tgt = {r["target_ref"]: r for r in rels}
    assert len(by_tgt) == 3
    assert by_tgt[cname["id"]]["start_time"] == "2026-12-10T07:15:00Z"
    assert by_tgt[v6["id"]]["start_time"] == "2026-12-10T07:15:00Z"
    v4 = next(o for o in bundle["objects"]
              if o.get("type") == "ipv4-addr")
    assert "x_ipradar_ttl" not in by_tgt[v4["id"]]
    assert check_against_envelope(bundle, key_out["result"], [], []) == []
    _stix2.parse(bundle, allow_custom=True)


@pytest.mark.skipif(not _HAS_STIX2, reason="stix2 未安装")
def test_non_current_missing_or_date_only_last_seen_warns_no_stop_time(
        caplog):
    # ④ current=False 且 last_seen 缺 / 仅日期:WARNING 并省略 stop_time
    records = [
        _rec(value="8.8.8.8", current=False, last=None),
        _rec(value="9.9.9.10", current=False, last="2026-12-10"),
    ]
    key_out = _minimal_key_out("domain", DOMAIN, resolutions=_res(records))
    with caplog.at_level(logging.WARNING, logger="ipdb._stix_build"):
        bundle = bundle_for(key_out, [], [], {}, asof=ASOF)
    rels = _rels(bundle)
    assert len(rels) == 2
    assert all("stop_time" not in r for r in rels)
    warns = [r.getMessage() for r in caplog.records
             if r.levelno == logging.WARNING]
    assert any("8.8.8.8" in m for m in warns), warns
    assert any("9.9.9.10" in m for m in warns), warns
    _stix2.parse(bundle, allow_custom=True)


def test_parse_full_ts_lowercase_t_and_z():
    # P2-2(#1051 修批):parse_full_ts 放宽小写 t 分隔与 z 尾标
    from ipdb._stix_model import parse_full_ts
    dt = parse_full_ts("2026-12-10t07:15:00z")
    assert dt is not None
    assert dt == parse_full_ts("2026-12-10T07:15:00Z")
    assert parse_full_ts("2026-12-10") is None
    assert parse_full_ts("") is None


# ── 10: 装配耗时读数(1 / 20 / 200 条;不断言上限) ─────────────────

@pytest.mark.skipif(not _HAS_STIX2, reason="stix2 未安装")
@pytest.mark.parametrize("n", [1, 20, 200])
def test_resolves_to_assembly_timing_1_20_200(n, capsys):
    records = [_rec(value=f"10.{i // 256}.{i % 256}.7",
                    first="2026-12-10T07:15:00Z",
                    last="2026-12-11T07:15:00Z") for i in range(n)]
    key_out = _minimal_key_out("domain", DOMAIN, resolutions=_res(records))
    times = []
    bundle = None
    for _ in range(20):
        t0 = time.perf_counter()
        bundle = bundle_for(key_out, [], [], {}, asof=ASOF)
        times.append((time.perf_counter() - t0) * 1000.0)
    assert len(_rels(bundle)) == n
    _stix2.parse(bundle, allow_custom=True)   # 最后一轮,计时外
    p50 = statistics.median(times)
    print(f"\nresolves-to assembly n={n}: p50={p50:.2f}ms "
          f"max={max(times):.2f}ms over {len(times)} runs")
