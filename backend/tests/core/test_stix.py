"""Tests for STIX 2.1 export adapter."""
import json

import pytest
from ipdb._stix_export import to_stix_bundle
from ipdb._types import (
    LookupResult, MergedField, ClassificationAssessment, SourceAttribution,
)

# NOTE: These tests only verify the export logic when stix2 is not installed.
# stix2 tests require the dev requirements (pip install -r requirements-dev.txt).


def _result():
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
    )


class TestStixUnavailable:
    def test_returns_none_when_stix2_not_installed(self, monkeypatch):
        """If stix2 is not installed, to_stix_bundle returns None."""
        import sys
        monkeypatch.setitem(sys.modules, "stix2", None)  # force ImportError
        result = to_stix_bundle(_result())
        assert result is None


import stix2 as _stix2  # noqa: F401  # 生产依赖(#1596):导入失败就该红,不再静默 skip


def test_stix_surfaces_extra_details_malware_names_verdict_conflict():
    """Field-loss point #5: extra/details/malware_names/verdict_conflict must
    reach the STIX bundle via the extension-definition bag (NOT new x_* props)."""
    ca = ClassificationAssessment(
        type="spam", verdict="malicious", detected=True, confidence=85,
        algorithm="corroboration",
        sources=[SourceAttribution("reportedip", True, 0.7, False),
                 SourceAttribution("stopforumspam", True, 0.8, False)],
        corroborated=False, reporter_total=2,
        # 非良性混场(malicious+informational)无真对立 → conflict=False(spec 2026-09-06)
        verdict_conflict=False,
        has_archive=True,   # informational 在场 → 存档章(merge 同款语义)
        malware_names=["win.vidar"],
        details=[
            {"source": "reportedip", "verdict": "malicious",
             "reliability": 0.7,
             "extra": {"port": 443, "native_type": "spam"}},
            {"source": "stopforumspam", "verdict": "informational",
             "reliability": 0.8, "extra": {}},
        ],
    )
    lr = LookupResult(
        ip="1.2.3.4",
        country=MergedField("N/A", 0, "voting", []),
        city=MergedField("N/A", 0, "voting", []),
        asn=MergedField(0, 0, "voting", []),
        as_name=MergedField("N/A", 0, "voting", []),
        ip_range=MergedField("N/A", 0, "voting", []),
        is_isp=False,
        classifications={"spam": ca},
    )
    bundle = to_stix_bundle(lr)
    assert bundle is not None
    blob = str(bundle)
    assert "443" in blob                 # details[].extra.port surfaced
    assert "win.vidar" in blob           # malware_names surfaced
    assert "verdict_conflict" in blob    # verdict_conflict key present
    # spec 2026-09-06: details 逐条携带 verdict(STIX 透传)
    # spam 组应为 {"reportedip": "malicious", "stopforumspam": "informational"}
    ind = next(o for o in bundle["objects"] if o["type"] == "indicator")
    ext = ind["extensions"][next(iter(ind["extensions"]))]
    assert ext["verdict_conflict"] is False   # 非良性混场无真对立(值断言)
    assert {d["source"]: d["verdict"] for d in ext["details"]} == {
        "reportedip": "malicious", "stopforumspam": "informational"}


def test_stix_benign_opposition_verdict_conflict_round_trip():
    """#188 三锚点①:真实对立数据(benign 断言 × 指控同场,经合并面
    _assess_classification 真实产出)→ STIX Indicator extension 的
    verdict_conflict=True 序列化往返(json 文本)不灭——真对立出海链路锚。"""
    from ipdb._merge import _assess_classification
    from ipdb._types import EvidenceObservation
    # 223.5.5.5 生产形状(tweetfeed 指控 × infra_services 良性断言同场)
    group = [
        EvidenceObservation(source="tweetfeed", classification_type="other",
                            verdict="malicious", reliability=0.5),
        EvidenceObservation(source="infra_services", classification_type="dns",
                            verdict="benign", reliability=0.95),
    ]
    ca = _assess_classification(group)
    assert ca.verdict_conflict is True          # 合并面真对立成立(前置)
    assert ca.verdict == "malicious"            # 良性断言不压制指控(宁少算)
    assert ca.confidence == 50                  # 池=指控源,良性证人不计分
    lr = _result()
    lr.classifications = {"other": ca}
    parsed = to_stix_bundle(lr)          # 返回值即 JSON 化 dict(文本面)
    assert parsed is not None
    parsed = json.loads(json.dumps(parsed))   # 文本往返模拟下游消费
    ind = next(o for o in parsed["objects"] if o["type"] == "indicator")
    ext = ind["extensions"][next(iter(ind["extensions"]))]
    assert ext["verdict_conflict"] is True      # 真对立标记出海且往返不灭
    assert {d["source"]: d["verdict"] for d in ext["details"]} == {
        "tweetfeed": "malicious", "infra_services": "benign"}


def test_stix_indicator_summary_block_round_trip():
    """票 5(ADR 0027 决策 5):指控 Indicator 的 labels 追加归一家族
    词元、external_references 带 ipradar-detail-summary 汇总条目
    (description 一句 + 自定义键 first_seen/last_seen)。汇总只取指
    控行(评审 #948 S-5;2026-12-07 裁 B = verdict ∈ _ACCUSING):
    存档行(informational)的家族与更早首见不得进块;可疑行参与。
    逐源原始 details 照旧全量透传(证据不灭失)。"""
    ca = ClassificationAssessment(
        type="spam", verdict="malicious", detected=True, confidence=85,
        algorithm="corroboration",
        sources=[SourceAttribution("reportedip", True, 0.7, False)],
        corroborated=False,
        details=[
            # 指控行(malicious):家族 emotet + 首见/末见 → 进汇总块
            # (源用首见语义源,别踩五家 last_seen 语义源的 first_seen 口径)
            {"source": "urlhaus", "verdict": "malicious",
             "reliability": 0.7, "malware_name": "win.emotet",
             "first_seen": "2026-01-15", "last_seen": "2026-02-01"},
            # 可疑行:可疑家族也参与(裁 B = _ACCUSING 口径)
            {"source": "spamhaus", "verdict": "suspicious",
             "reliability": 0.8, "malware_name": "mirai"},
            # 存档行(informational):家族与更早首见不进汇总块,
            # 原始行仍透传进 extension details
            {"source": "urlhaus", "verdict": "informational",
             "reliability": 0.9, "malware_name": "archfamily",
             "first_seen": "2020-01-01"},
        ],
    )
    lr = _result()
    lr.classifications = {"spam": ca}
    bundle = to_stix_bundle(lr)
    assert bundle is not None
    parsed = json.loads(json.dumps(bundle))   # 文本往返模拟下游消费
    ind = next(o for o in parsed["objects"] if o["type"] == "indicator")
    # labels = 归一家族词元(去重、首现序;win. 前缀已剥)
    assert ind["labels"] == ["emotet", "mirai"]
    refs = ind["external_references"]
    assert len(refs) == 1
    ref = refs[0]
    assert ref["source_name"] == "ipradar-detail-summary"
    assert ref["description"] == ("families: emotet, mirai; "
                                  "first seen 2026-01-15T00:00:00+00:00; "
                                  "last seen 2026-02-01T00:00:00+00:00")
    assert ref["first_seen"] == "2026-01-15T00:00:00+00:00"
    assert ref["last_seen"] == "2026-02-01T00:00:00+00:00"
    # 存档行不进汇总,但原始证据仍透传(细节全量在 extension details)
    ext = ind["extensions"][next(iter(ind["extensions"]))]
    assert "archfamily" in {d.get("malware_name") for d in ext["details"]}
    assert "archfamily" not in ref["description"]


def test_stix_accusing_group_without_accusing_details_has_no_block():
    """指控组但 details 只有存档行 → 汇总为空:不加块、不加 labels。"""
    ca = ClassificationAssessment(
        type="spam", verdict="malicious", detected=True, confidence=85,
        algorithm="corroboration",
        sources=[SourceAttribution("abuseipdb", True, 0.9, False)],
        corroborated=False,
        details=[
            {"source": "urlhaus", "verdict": "informational",
             "reliability": 0.9, "malware_name": "archfamily",
             "first_seen": "2020-01-01"},
        ],
    )
    lr = _result()
    lr.classifications = {"spam": ca}
    bundle = to_stix_bundle(lr)
    assert bundle is not None
    ind = next(o for o in bundle["objects"] if o["type"] == "indicator")
    assert "labels" not in ind
    assert "external_references" not in ind


def test_stix_bundle_with_real_country_and_asn():
    """Regression: Location/AutonomousSystem ids must be <type>--<UUID>.
    Bare slugs like `location--US` / `autonomous-system--15169` are rejected
    by stix2's identifier validation → the endpoint 500s for ANY ip that has
    a country or ASN. _result() carries country=US, asn=15169 — exactly the
    shape the old test suite never exercised."""
    import re
    bundle = to_stix_bundle(_result())
    assert bundle is not None
    uuid_re = re.compile(r"^[0-9a-f-]{36}$")
    locs = [o for o in bundle["objects"] if o["type"] == "location"]
    asns = [o for o in bundle["objects"] if o["type"] == "autonomous-system"]
    assert len(locs) == 1 and len(asns) == 1
    assert uuid_re.match(locs[0]["id"].split("--", 1)[1]), locs[0]["id"]
    assert uuid_re.match(asns[0]["id"].split("--", 1)[1]), asns[0]["id"]
    assert locs[0]["country"] == "US"
    assert asns[0]["number"] == 15169


def test_stix_addr_sco_carries_cdn_and_attributes():
    from ipdb._types import AssetStatement
    ca = ClassificationAssessment(
        type="proxy", verdict="suspicious", detected=True, confidence=60,
        algorithm="corroboration",
        sources=[SourceAttribution("x4bnet_vpn", True, 0.7, False)],
        corroborated=False,
    )
    lr = _result()
    lr.attributes = {
        "is_vpn": [AssetStatement("x4bnet_vpn", True, "VPN")],
        "service": [AssetStatement("cdn_edges", "cdn", "Cloudflare")],
    }
    bundle = to_stix_bundle(lr)
    assert bundle is not None
    blob = str(bundle)
    assert "x_ipradar_is_cdn" in blob
    assert "x_ipradar_attributes" in blob
    assert "Cloudflare" in blob and "VPN" in blob


def test_stix_identity_carries_attribution_for_declaring_sources():
    """#1792 评审 P1-1:#1791 的 attribution/license_note 要真正到输出面 ——
    声明了 attribution 的源(x4bnet_vpn)identity 带 x_ipradar_attribution
    (url + 含 IPLocate 与许可链接的 description);未声明的源(feodo 真实
    无声明)不加键。这是 bundle 级署名出口
    (_stix_export._identity_attribution_kw),不是 indicates 关系路径
    (#1742,只覆盖 has_related_objects 源)。"""
    ca = ClassificationAssessment(
        type="proxy", verdict="suspicious", detected=True, confidence=60,
        algorithm="corroboration",
        sources=[SourceAttribution("x4bnet_vpn", True, 0.7, False),
                 SourceAttribution("feodo", True, 0.7, False)],
        corroborated=False,
    )
    lr = _result()
    lr.classifications = {"proxy": ca}
    bundle = to_stix_bundle(lr)
    assert bundle is not None
    ident = {o["name"]: o for o in bundle["objects"]
             if o["type"] == "identity"}
    attr = ident["x4bnet_vpn"]["x_ipradar_attribution"]
    assert attr["url"] == "https://github.com/X4BNet/lists_vpn"
    assert "IPLocate" in attr["description"]
    assert "https://creativecommons.org/licenses/by-sa/4.0/" in attr["description"]
    assert "x_ipradar_attribution" not in ident["feodo"]


def test_stix_bundle_for_carries_attribution():
    """#1792 评审 P1-1(r3)与 P2-1(r4):新模型 bundle_for(界面实际走的
    GET /api/stix/bundle 的装配入口 → identity_objects → _stix_build._identity)
    → identity_objects → _stix_build._identity)也要带署名 —— 声明源
    (x4bnet_vpn)identity 出 x_ipradar_attribution 键,feodo 对照组不出;
    与两条老 bundle 路径共用同一个 _identity_attribution_kw 出口。"""
    from ipdb._stix_build import bundle_for
    from ipdb._types import EvidenceObservation
    key_out = {
        "key": {"type": "ipv4", "value": "8.8.8.8", "raw": "8.8.8.8"},
        "result": {
            "ip": "8.8.8.8",
            "country": {"value": "US", "confidence": 85, "sources": []},
            "city": {"value": "N/A", "confidence": 0, "sources": []},
            "asn": {"value": 0, "confidence": 0, "sources": []},
            "as_name": {"value": "N/A", "confidence": 0, "sources": []},
            "ip_range": {"value": "N/A", "confidence": 0, "sources": []},
            "classifications": {}, "attributes": {},
        },
    }
    observations = [
        EvidenceObservation(source="x4bnet_vpn", classification_type="proxy",
                            verdict="suspicious"),
        EvidenceObservation(source="feodo", classification_type="c2-server",
                            verdict="malicious"),
    ]
    bundle = bundle_for(key_out, observations, [], {}, asof=1.0)
    ident = {o["name"]: o for o in bundle["objects"]
             if o["type"] == "identity"}
    attr = ident["x4bnet_vpn"]["x_ipradar_attribution"]
    assert attr["url"] == "https://github.com/X4BNet/lists_vpn"
    assert "IPLocate" in attr["description"]
    assert "x_ipradar_attribution" not in ident["feodo"]


def test_stix_archive_verdict_produces_no_indicator():
    """AS-1:存档/弃权章不产 STIX Indicator —— verdict ∈ 指控章
    (malicious/suspicious) 才出海;informational(存档)不产。旧守卫
    (not ca.detected) 在生产路径恒 False,形同虚设,已换 verdict 轴。"""
    def _ca(verdict, ctype="spam"):
        return ClassificationAssessment(
            type=ctype, verdict=verdict, detected=True, confidence=42,
            algorithm="corroboration",
            sources=[SourceAttribution("stopforumspam", True, 0.8, False)],
            corroborated=False)

    lr = _result()
    lr.classifications = {
        "spam": _ca("informational"),       # 存档章:存证不计控
        "c2-server": _ca("malicious", "c2-server"),
    }
    bundle = to_stix_bundle(lr)
    assert bundle is not None
    inds = [o for o in bundle["objects"] if o["type"] == "indicator"]
    x_ctypes = {i["x_classification_type"] for i in inds}
    assert "spam" not in x_ctypes          # informational-only → 无 Indicator
    assert x_ctypes == {"c2-server"}       # 指控章照产


def test_stix_v6_bundle_uses_ipv6_addr_sco():
    lr = _result()
    lr.ip = "2a00:1450:4001::42"
    # c2-server(指控章)已产 Indicator(AS-1 后 _result 的 malicious 组
    # 不再被 detected=False 守卫拦下);再添一个恶意组验 pattern 家族
    lr.classifications["blacklist"] = ClassificationAssessment(
        "blacklist", "malicious", True, 90, "corroboration",
        [SourceAttribution("spamhaus", True, 0.9, True)],
        corroborated=False, reporter_total=1,
    )
    bundle = to_stix_bundle(lr)
    assert bundle is not None
    blob = str(bundle)
    assert "ipv6-addr--" in blob        # SCO id 前缀
    assert "'ipv6-addr:value'" not in blob  # pattern 是 [ipv6-addr:value = '…'] 非键名引号
    assert "[ipv6-addr:value = '2a00:1450:4001::42']" in blob
    assert "ipv4-addr--" not in blob    # 不再产 v4 SCO


def test_stix_offensive_ai_agent_indicator_type():
    """#1348:offensive-ai-agent 组的 Indicator indicator_types 必须显式
    映射(裁决 Q17 = malicious-activity);缺映射会静默落 unknown。"""
    lr = _result()
    lr.classifications["offensive-ai-agent"] = ClassificationAssessment(
        "offensive-ai-agent", "malicious", True, 60, "corroboration",
        [SourceAttribution("threatbook_aiagent", True, 0.6, True)],
        corroborated=False, reporter_total=1,
    )
    bundle = to_stix_bundle(lr)
    assert bundle is not None
    inds = [o for o in bundle["objects"]
            if o.get("type") == "indicator"
            and o.get("x_classification_type") == "offensive-ai-agent"]
    assert inds, "offensive-ai-agent group must produce an Indicator"
    assert inds[0]["indicator_types"] == ["malicious-activity"]
