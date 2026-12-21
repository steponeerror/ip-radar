"""#1747 许可冲突三源处置第一步的钉住测试(Q27 待裁,draft PR)。

- greensnow / ip2proxy:许可冲突停用(_registry._LICENSE_QUARANTINE_DISABLED,
  doc/SOURCE-ADMISSION.md §3.5 ①「先停用,数据留盘」)——默认注册表里
  两源 enabled=False,刷新调度、查询、导出都自然不碰它们。
- ipinfo_lite:条款禁再分发、允许展示 —— 查询结果不动(查询路径零改动,
  本文件不测),导出面(STIX bundle)不再出现该源的逐源字段。
  条款摘录与查证过程见文档仓 facts-1741-licenses.md。
"""
import json

import stix2 as _stix2  # noqa: F401  # 生产依赖(#1596):导入失败就该红

from ipdb import _registry
from ipdb._stix_build import bundle_for
from ipdb._stix_export import (_EXPORT_EXCLUDED_SOURCES, _stmt_source,
                               _strip_excluded_result, to_stix_bundle)
from ipdb._types import (
    LookupResult, MergedField, ClassificationAssessment, SourceAttribution,
    AssetStatement,
)


def test_quarantined_sources_disabled_by_default():
    """greensnow / ip2proxy 在默认注册表里停用(重启后仍停用:并集语义)。"""
    assert _registry._LICENSE_QUARANTINE_DISABLED == frozenset(
        {"greensnow", "ip2proxy"})
    for name in ("greensnow", "ip2proxy"):
        assert not _registry.default.is_enabled(name), name


def test_ipinfo_lite_stays_enabled():
    """ipinfo_lite 展示允许,查询面不停用;摘除只发生在导出面。"""
    assert _registry.default.is_enabled("ipinfo_lite")
    assert _EXPORT_EXCLUDED_SOURCES == frozenset({"ipinfo_lite"})


def _lr():
    return LookupResult(
        ip="8.8.8.8",
        country=MergedField("US", 85, "voting", [
            SourceAttribution("ipinfo_lite", "US", 0.95, False),
        ]),
        city=MergedField("N/A", 0, "voting", []),
        asn=MergedField(15169, 85, "voting", [
            SourceAttribution("iptoasn", 15169, 0.90, False),
        ]),
        as_name=MergedField("Google", 50, "authority", [
            SourceAttribution("ipinfo_lite", "Google", 0.95, False),
        ]),
        ip_range=MergedField("8.8.8.0/24", 50, "specificity", [
            SourceAttribution("ipinfo_lite", "8.8.8.0/24", 0.95, False),
        ]),
        is_isp=False,
        classifications={
            "c2-server": ClassificationAssessment(
                "c2-server", "malicious", False, 0, "corroboration", [],
                corroborated=False),
        },
        attributes={
            "is_vpn": [AssetStatement("ipinfo_lite", True, "VPN")],
        },
    )


def test_ip_stix_bundle_drops_ipinfo_lite_keeps_rest():
    """老 IP STIX 端点(_stix_by_ip → to_stix_bundle):ipinfo_lite 不再
    出现在 bundle 的任何角落;其余源(iptoasn)与融合值(country=US、
    Location SDO)原样保留 —— 展示允许、摘除只到逐源字段。"""
    bundle = to_stix_bundle(_lr())
    assert bundle is not None
    blob = json.dumps(bundle)
    assert "ipinfo_lite" not in blob
    assert "iptoasn" in blob
    # 融合值不被拆:Location 仍在、值仍是 US;属性袋仍带 is_vpn 键
    locs = [o for o in bundle["objects"] if o["type"] == "location"]
    assert len(locs) == 1 and locs[0]["country"] == "US"
    addr = next(o for o in bundle["objects"]
                if o["type"] in ("ipv4-addr", "ipv6-addr"))
    assert addr["x_ipradar_attributes"]["is_vpn"] == []


def test_key_stix_bundle_for_key_drops_ipinfo_lite():
    """键 STIX 老端点(to_stix_bundle_for_key 入口):先过导出投影再装配。"""
    from ipdb._stix_export import to_stix_bundle_for_key
    result = _strip_excluded_result({
        "classifications": {},
        "attributes": {"carrier": [
            {"source": "ipinfo_lite", "value": "x", "native_type": None},
            {"source": "iptoasn", "value": "y", "native_type": None},
        ]},
    })
    bundle = to_stix_bundle_for_key("domain", "example.com", result, [])
    assert bundle is not None
    assert "ipinfo_lite" not in json.dumps(bundle)
    assert "iptoasn" in json.dumps(bundle)


def test_new_bundle_path_strips_excluded_source_from_verbatim_block():
    """新端点 GET /api/stix/bundle(bundle_for):report 的 x_ipradar_lookup
    原样块里的逐源字段也被摘(投影在装配入口做,入参不改)。"""
    key_out = {
        "key": {"type": "ipv4", "value": "8.8.8.8", "raw": "8.8.8.8"},
        "result": {
            "ip": "8.8.8.8",
            "country": {"value": "US", "confidence": 85, "sources": [
                {"source": "ipinfo_lite", "value": "US", "reliability": 0.95,
                 "authoritative": False},
            ]},
            "city": {"value": "N/A", "confidence": 0, "sources": []},
            "asn": {"value": 0, "confidence": 0, "sources": []},
            "as_name": {"value": "N/A", "confidence": 0, "sources": []},
            "ip_range": {"value": "N/A", "confidence": 0, "sources": []},
            "classifications": {},
            "attributes": {},
        },
    }
    bundle = bundle_for(key_out, [], [], {}, asof=1.0)
    assert "ipinfo_lite" not in json.dumps(bundle)
    # 入参不被改(对入参只读契约)
    assert key_out["result"]["country"]["sources"][0]["source"] == "ipinfo_lite"


def test_strip_excluded_result_identity_without_excluded_source():
    """不含被摘源的结果投影逐字节不变(老 bundle 契约不漂)。"""
    result = {
        "country": {"value": "US", "confidence": 85, "sources": [
            {"source": "iptoasn", "value": "US", "reliability": 0.9,
             "authoritative": False}]},
        "classifications": {"blacklist": {"verdict": "malicious", "sources": [
            {"source": "firehol", "value": "x", "reliability": 0.6,
             "authoritative": False}],
            "details": [{"source": "firehol", "verdict": "malicious"}]}},
        "attributes": {"is_vpn": [{"source": "x4bnet_vpn", "value": True}]},
    }
    assert _strip_excluded_result(result) == result


def test_stmt_source_handles_dict_and_object():
    assert _stmt_source({"source": "a"}) == "a"
    assert _stmt_source(AssetStatement("b", True)) == "b"
    assert _stmt_source("junk") is None
