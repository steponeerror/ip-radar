"""Tests for typed internal model dataclasses and serialization."""
import itertools
import math
from datetime import datetime, timezone

from ipdb import _logodds as _lo
from ipdb._merge import _assess_classification
from ipdb._types import (
    AssetStatement, EvidenceObservation, SourceAttribution, MergedField,
    ClassificationAssessment, LookupResult, _attribution_to_dict,
    _field_to_dict,
)


class TestSourceAttribution:
    def test_equality(self):
        a = SourceAttribution("ip2proxy", True, 0.80, True)
        b = SourceAttribution("ip2proxy", True, 0.80, True)
        assert a == b

    def test_defaults(self):
        a = SourceAttribution("ipsum", False)
        assert a.reliability == 0.0
        assert a.authoritative is False


class TestMergedField:
    def test_empty(self):
        mf = MergedField("N/A", 0, "voting", [])
        assert mf.value == "N/A"
        assert mf.confidence == 0
        assert mf.algorithm == "voting"
        assert mf.sources == []

    def test_with_attributions(self):
        attrs = [SourceAttribution("s1", "CN", 0.95, False)]
        mf = MergedField("CN", 85, "voting", attrs)
        assert len(mf.sources) == 1


class TestClassificationAssessment:
    def test_construction(self):
        attrs = [SourceAttribution("threatfox", True, 0.85, False)]
        ca = ClassificationAssessment(
            type="c2-server", verdict="malicious", detected=True,
            confidence=85, algorithm="corroboration", sources=attrs,
            corroborated=False, reporter_total=0)
        assert ca.detected is True
        assert ca.confidence == 85
        assert ca.corroborated is False


class TestLookupResultToDict:
    def test_full_result(self):
        country_mf = MergedField("CN", 85, "voting", [
            SourceAttribution("ipinfo_lite", "CN", 0.95, False),
        ])
        asn_mf = MergedField(4134, 85, "voting", [
            SourceAttribution("iptoasn", 4134, 0.90, False),
        ])
        as_name_mf = MergedField("China Telecom", 90, "authority", [
            SourceAttribution("cn_isp", "中国电信", 0.85, False),
        ])
        range_mf = MergedField("1.2.3.0/24", 50, "specificity", [
            SourceAttribution("ipinfo_lite", "1.2.3.0/24", 0.95, False),
        ])
        c2_ca = ClassificationAssessment(
            "c2-server", "malicious", True, 85, "corroboration",
            [SourceAttribution("threatfox", True, 0.85, False)],
            corroborated=False)

        r = LookupResult(
            ip="1.2.3.4",
            country=country_mf,
            city=_mf("N/A"),
            asn=asn_mf,
            as_name=as_name_mf,
            ip_range=range_mf,
            is_isp=False,
            classifications={"c2-server": c2_ca},
        )

        d = r.to_dict()

        assert d["ip"] == "1.2.3.4"
        assert d["country"]["value"] == "CN"
        assert d["country"]["confidence"] == 85
        assert d["country"]["sources"][0]["source"] == "ipinfo_lite"
        assert d["classifications"]["c2-server"]["detected"] is True
        assert d["classifications"]["c2-server"]["confidence"] == 85
        assert d["classifications"]["c2-server"]["verdict"] == "malicious"
        assert d["classifications"]["c2-server"]["has_archive"] is c2_ca.has_archive
        assert d["is_isp"] is False
        assert "error" not in d

    def test_threat_summary_confidence_is_group_max(self):
        """证据级重融合后,无 details 的旧载荷(指控组在但明细池空)仍走选角
        逻辑:worst-first 组内 max。回归:66.132.186.179 桌面 threat 65 vs
        网页 threatSummary 94 —— min() 取字典序第一成员是任意值;空池回退
        分支必须与网页 threatDisplay.threatSummary 的组内 max 对齐。"""
        def ca(name, conf):
            return ClassificationAssessment(
                name, "malicious", True, conf, "corroboration", [],
                corroborated=True)

        r = LookupResult(
            ip="66.132.186.179",
            country=MergedField("US", 85, "voting", []),
            city=MergedField("N/A", 0, "voting", []),
            asn=MergedField(0, 0, "voting", []),
            as_name=MergedField("N/A", 0, "voting", []),
            ip_range=MergedField("N/A", 0, "voting", []),
            is_isp=False,
            classifications={
                "abuse-reports": ca("abuse-reports", 65),
                "scanner": ca("scanner", 94),
            },
        )
        assert r.threat_summary()["confidence"] == 94

    def test_error_result(self):
        r = LookupResult(
            ip="bad",
            country=MergedField("N/A", 0, "voting", []),
            city=MergedField("N/A", 0, "voting", []),
            asn=MergedField(0, 0, "voting", []),
            as_name=MergedField("N/A", 0, "voting", []),
            ip_range=MergedField("N/A", 0, "voting", []),
            is_isp=False,
            classifications={},
            error="invalid IP format",
        )
        d = r.to_dict()
        assert d["error"] == "invalid IP format"
        assert d["country"]["confidence"] == 0
        assert d["classifications"] == {}


# ── AssetStatement + LookupResult.attributes ──


def _mf(v):
    return MergedField(v, 0, "voting", [])


def test_asset_statement_construction():
    s = AssetStatement(source="ip2proxy", value=True, native_type="VPN")
    assert s.source == "ip2proxy"
    assert s.value is True
    assert s.native_type == "VPN"


def test_asset_statement_native_type_defaults_none():
    s = AssetStatement(source="cn_isp", value="中国电信")
    assert s.native_type is None


def test_lookup_result_attributes_defaults_empty():
    r = LookupResult(
        ip="1.2.3.4", country=_mf("N/A"), city=_mf("N/A"), asn=_mf(0), as_name=_mf("N/A"),
        ip_range=_mf("N/A"), is_isp=False, classifications={})
    assert r.attributes == {}


def test_to_dict_serializes_attributes():
    r = LookupResult(
        ip="1.2.3.4", country=_mf("US"), city=_mf("N/A"), asn=_mf(13335), as_name=_mf("Cloudflare"),
        ip_range=_mf("1.2.3.0/24"), is_isp=False, classifications={},
        attributes={
            "is_proxy": [AssetStatement(source="ip2proxy", value=True, native_type="VPN")],
            "carrier": [AssetStatement(source="cn_isp", value="中国电信")],
        })
    d = r.to_dict()
    assert d["attributes"] == {
        "is_proxy": [{"source": "ip2proxy", "value": True, "native_type": "VPN"}],
        "carrier": [{"source": "cn_isp", "value": "中国电信", "native_type": None}],
    }


def test_to_dict_attributes_empty_when_unset():
    r = LookupResult(
        ip="1.2.3.4", country=_mf("US"), city=_mf("N/A"), asn=_mf(0), as_name=_mf("N/A"),
        ip_range=_mf("N/A"), is_isp=False, classifications={})
    assert r.to_dict()["attributes"] == {}


def test_lookup_result_to_dict_contains_city():
    from ipdb._types import LookupResult, MergedField
    r = LookupResult(
        ip="1.2.3.4",
        country=MergedField("US", 80, "voting", []),
        city=MergedField("Milan", 50, "voting", []),
        asn=MergedField(13335, 80, "voting", []),
        as_name=MergedField("Cloudflare", 80, "voting", []),
        ip_range=MergedField("1.0.0.0/24", 50, "voting", []),
        is_isp=False,
        classifications={},
    )
    d = r.to_dict()
    assert d["city"]["value"] == "Milan"


# ── threat_summary 证据级重融合(spec 2026-10-04-refusion;共识 2026-10-04)──

def _ca(ctype, verdict, conf, details, detected=True):
    return ClassificationAssessment(
        ctype, verdict, detected, conf, "logodds", [],
        corroborated=len(details) >= 2, details=details)


def _lr(classifications, attributes=None):
    return LookupResult(
        ip="1.2.3.4",
        country=_mf("US"), city=_mf("N/A"), asn=_mf(0), as_name=_mf("N/A"),
        ip_range=_mf("N/A"), is_isp=False,
        classifications=classifications, attributes=attributes or {})


class TestThreatSummaryFusion:
    """顶层 confidence 改证据级重融合:池化全部指控组证人明细后重算后验。
    本组测试一律省略 first_seen = 不衰减(coefficient 全强度),
    期望数字全部手算钉死,不随时钟漂移。"""

    def test_disjoint_sources_fuse_above_group_max(self):
        """C1(新语义,修前必红):两组不相交独立源 → 融合分 > max(两组组内分)。
        σ(2×logit(0.9)) = 99;旧选角只会给 90。"""
        g1 = _ca("scanner", "malicious", 90, [
            {"source": "threatfox", "verdict": "malicious", "reliability": 0.9}])
        g2 = _ca("abuse-reports", "malicious", 90, [
            {"source": "abuseipdb", "verdict": "malicious", "reliability": 0.9}])
        t = _lr({"scanner": g1, "abuse-reports": g2}).threat_summary()
        assert t["confidence"] > max(g1.confidence, g2.confidence)
        assert t["confidence"] == 99

    def test_single_group_degenerate_identity(self):
        """C2 专门测试:单指控组退化恒等——融合分必须恰好等于该组 confidence
        (数字相等,不是近似),因为两者走同一条 coefficient→dedup→σ 流水线。"""
        details = [
            {"source": "threatfox", "verdict": "malicious", "reliability": 0.85},
            {"source": "cisco_umbrella", "verdict": "malicious", "reliability": 0.75},
            {"source": "urlhaus", "verdict": "informational", "reliability": 0.9},
        ]
        expected = _lo.assertion_confidence(
            [c for _, c in _lo.dedup_lineage([
                ("threatfox", _lo.coefficient(0.85, None, "c2-server")),
                ("cisco_umbrella", _lo.coefficient(0.75, None, "c2-server")),
            ])])
        g = _ca("c2-server", "malicious", expected, details)
        t = _lr({"c2-server": g}).threat_summary()
        assert t["confidence"] == g.confidence
        assert t["confidence"] == 94   # σ(logit(0.85)+logit(0.75)) 手算钉死

    def test_shared_source_not_double_counted(self):
        """同源跨组不双计:融合分 == 该源单组结果 σ(logit(0.9)) = 90;
        朴素拼接会得 σ(2×logit(0.9)) = 99。"""
        g1 = _ca("scanner", "malicious", 90, [
            {"source": "abuseipdb", "verdict": "malicious", "reliability": 0.9}])
        g2 = _ca("abuse-reports", "malicious", 90, [
            {"source": "abuseipdb", "verdict": "malicious", "reliability": 0.9}])
        t = _lr({"scanner": g1, "abuse-reports": g2}).threat_summary()
        assert t["confidence"] == 90

    def test_pure_archive_groups_keep_selection_logic(self):
        """detected 非空但无指控组(全 informational/存档)→ 沿用现行选角
        (worst-first 组内 max,informational 组参与);绝不让空池 σ(0)=50 泄漏。"""
        g1 = _ca("vpn-proxy", "informational", 40, [
            {"source": "ip2location", "verdict": "informational", "reliability": 0.8}])
        g2 = _ca("datacenter", "informational", 70, [
            {"source": "ipinfo_lite", "verdict": "informational", "reliability": 0.9}])
        t = _lr({"vpn-proxy": g1, "datacenter": g2}).threat_summary()
        assert t["verdict"] == "informational"
        assert t["confidence"] == 70

    def test_suspicious_group_enters_pool(self):
        """指控章 = {malicious, suspicious}:suspicious 组证人也进后验。
        σ(2×logit(0.75)) = 90;suspicious 不入池则只会是 75。(新语义,修前必红)"""
        gm = _ca("scanner", "malicious", 75, [
            {"source": "abuseipdb", "verdict": "malicious", "reliability": 0.75}])
        gs = _ca("recon", "suspicious", 75, [
            {"source": "greynoise", "verdict": "suspicious", "reliability": 0.75}])
        t = _lr({"scanner": gm, "recon": gs}).threat_summary()
        assert t["verdict"] == "malicious"
        assert t["confidence"] == 90

    def test_verdict_types_is_cdn_keys_regression(self):
        """verdict(worst-first)、types(sorted detected)、is_cdn 三者原样保留。"""
        gm = _ca("scanner", "malicious", 90, [
            {"source": "threatfox", "verdict": "malicious", "reliability": 0.9}])
        ga = _ca("vpn-proxy", "informational", 60, [
            {"source": "ip2location", "verdict": "informational", "reliability": 0.8}])
        r = _lr({"scanner": gm, "vpn-proxy": ga},
                attributes={"is_cdn": [AssetStatement(source="ipinfo_lite", value=True)]})
        t = r.threat_summary()
        assert t["verdict"] == "malicious"
        assert t["types"] == ["scanner", "vpn-proxy"]
        assert t["is_cdn"] is True

    def test_no_detected_groups_still_benign_zero(self):
        """detected 为空 → 维持现行早退(benign/0);未 detected 组的指控 detail 不泄漏。"""
        g = _ca("scanner", "malicious", 90,
                [{"source": "threatfox", "verdict": "malicious", "reliability": 0.9}],
                detected=False)
        t = _lr({"scanner": g}).threat_summary()
        assert t == {"verdict": "benign", "confidence": 0, "types": [],
                     "is_cdn": False, "first_hand_source_count": 0}


class TestThreatSummaryFirstHandSourceCount:
    """first_hand_source_count(#521;#576 返工起与印证旗同一条流水线,
    2026-11-29 主会话裁):逐 detected 指控组 first_hand_votes
    (accuser_pool → dedup_lineage → 非派生且系数 > 0)后取源名并集
    计数。期望值手算钉死,变异:把 threat_summary 改回不调
    first_hand_votes(直接数非派生源)→ 本组用例与属性用例红。"""

    def test_two_first_hand_plus_one_derived_counts_two(self):
        g = _ca("scanner", "malicious", 90, [
            {"source": "threatfox", "verdict": "malicious", "reliability": 0.9},
            {"source": "abuseipdb", "verdict": "malicious", "reliability": 0.9},
            {"source": "firehol", "verdict": "malicious", "reliability": 0.9}])
        t = _lr({"scanner": g}).threat_summary()
        assert t["first_hand_source_count"] == 2

    def test_only_derived_sources_count_zero(self):
        g = _ca("scanner", "malicious", 90, [
            {"source": "firehol", "verdict": "malicious", "reliability": 0.9},
            {"source": "ipsum", "verdict": "malicious", "reliability": 0.9}])
        t = _lr({"scanner": g}).threat_summary()
        assert t["first_hand_source_count"] == 0

    def test_benign_witnesses_and_groups_do_not_count(self):
        """良性证人不算:informational 组(benign 方向证人)与指控组里的
        informational detail 都不进第一手指控源数。"""
        gb = _ca("vpn-proxy", "informational", 60, [
            {"source": "ip2location", "verdict": "informational", "reliability": 0.8}])
        ga = _ca("scanner", "malicious", 90, [
            {"source": "threatfox", "verdict": "malicious", "reliability": 0.9},
            {"source": "urlhaus", "verdict": "informational", "reliability": 0.9}])
        t = _lr({"scanner": ga, "vpn-proxy": gb}).threat_summary()
        assert t["first_hand_source_count"] == 1

    def test_shared_source_across_groups_deduped(self):
        """同源跨组去重:abuseipdb 在两组都指控 → 只算 1。"""
        g1 = _ca("scanner", "malicious", 90, [
            {"source": "abuseipdb", "verdict": "malicious", "reliability": 0.9}])
        g2 = _ca("abuse-reports", "malicious", 90, [
            {"source": "abuseipdb", "verdict": "malicious", "reliability": 0.9}])
        t = _lr({"scanner": g1, "abuse-reports": g2}).threat_summary()
        assert t["first_hand_source_count"] == 1

    def test_declared_republisher_chain_counts_once(self):
        """#576 返工口径:emerging_threats 声明转载 spamhaus,同组同
        系数时 dedup_lineage 现行取舍「锚不弱于 target 即剔」→
        emerging_threats 被剔,该链只算一票。变异:threat_summary 不调
        first_hand_votes(直接数非派生源)→ 1 变 2 转红。"""
        g = _ca("blacklist", "malicious", 90, [
            {"source": "spamhaus", "verdict": "malicious", "reliability": 0.9},
            {"source": "emerging_threats", "verdict": "malicious", "reliability": 0.9}])
        t = _lr({"blacklist": g}).threat_summary()
        assert t["first_hand_source_count"] == 1

    def test_two_unrelated_republish_chains_each_count_one(self):
        """#576 返工:两条不相干的转载链各算一票 —— 组内 dedup_lineage
        现行取舍把弱转载者剔掉(ET 0.85 < 锚 spamhaus 0.9;danmeuk_tor
        0.85 < 锚 tor_exits 0.9;protonvpn 锚对随 #1768 撤源退场,换
        tor 链),强原创各留一票,合计 2(变异:
        threat_summary 不调 first_hand_votes → 4 转红)。"""
        g = _ca("blacklist", "malicious", 90, [
            {"source": "spamhaus", "verdict": "malicious", "reliability": 0.9},
            {"source": "emerging_threats", "verdict": "malicious", "reliability": 0.85},
            {"source": "tor_exits", "verdict": "malicious", "reliability": 0.9},
            {"source": "danmeuk_tor", "verdict": "malicious", "reliability": 0.85}])
        t = _lr({"blacklist": g}).threat_summary()
        assert t["first_hand_source_count"] == 2

    def test_zero_coeff_source_plus_one_normal_counts_one(self):
        """r=0.5 源(hookzof,系数恒 0)+ 一个正常第一手源 → 徽标 1、
        印证旗假。#576 返工起系数 0 源不再算「第一手指控源」(#522:
        负/零系数不是一票;旧行为徽标 2 与旗错位,评审实跑
        badge=2 flag=False 的那个形状)。旗走真实产旗路径
        (_assess_classification 真产的 ClassificationAssessment)。"""
        ca = _assess_classification([
            EvidenceObservation(source="hookzof", classification_type="scanner",
                                verdict="malicious", reliability=0.5),
            EvidenceObservation(source="threatfox", classification_type="scanner",
                                verdict="malicious", reliability=0.9)])
        t = _lr({"scanner": ca}).threat_summary()
        assert t["first_hand_source_count"] == 1
        assert not ca.corroborated

    def test_republisher_stronger_than_original_counts_two(self):
        """转载者强于原创:emerging_threats 0.9 > 锚 spamhaus 0.55 →
        dedup_lineage 现行取舍两个都留 → 徽标 2、旗亮(裁决明说
        允许的「按 dedup_lineage 现行取舍」;评审实跑 badge=1 flag=True
        的旧形状由本返工消灭)。旗走真实产旗路径。"""
        ca = _assess_classification([
            EvidenceObservation(source="spamhaus", classification_type="blacklist",
                                verdict="malicious", reliability=0.55),
            EvidenceObservation(source="emerging_threats",
                                classification_type="blacklist",
                                verdict="malicious", reliability=0.9)])
        t = _lr({"blacklist": ca}).threat_summary()
        assert t["first_hand_source_count"] == 2
        assert ca.corroborated

    def test_property_badge_matches_flag_single_group(self):
        """属性等价(#576 返工验收,最重要):单分类组地址恒有
        「first_hand_source_count >= 2 ⇔ 印证旗为真」。第二轮返工起
        旗与徽标都走生产路径:旗 = _merge._assess_classification 真产的
        ClassificationAssessment.corroborated(生产产旗行
        backend/ipdb/_merge.py:333:voters 挑选 → accuser_pool →
        corroborated_after_dedup),徽标 = 同一 assessment 喂
        LookupResult(...).threat_summary()["first_hand_source_count"]。
        源池 = 生产声明面非派生转载链成员七员(spamhaus /emerging_threats
        /ustc_blackip/tor_exits/danmeuk_tor/protonvpn/x4bnet_vpn)+
        两个无关源(threatfox/abuseipdb),枚举 2–4 源子集 × 每源系数
        {0, 0.3, 1.0}(r = 0.5 / expit(0.3) / expit(1.0),first_seen
        省略 = 不衰减,asof 锚钉死)全部组合逐个断言;旧实现(整链一票)
        在本属性上有 28 种「徽标 <2 且旗真」反例(评审枚举),故本用例
        在旧实现上必红。另加纯存档组陷阱(见下);评审变异 C(_merge.py
        产旗行去掉 bool(voters) and)与变异 D(产旗行改直接数指控源,
        不去重不滤派生)都让本用例红。"""
        asof = datetime(2026, 8, 2, tzinfo=timezone.utc).timestamp()
        pool = ["spamhaus", "emerging_threats", "ustc_blackip",
                "tor_exits", "danmeuk_tor", "protonvpn", "x4bnet_vpn",
                "threatfox", "abuseipdb"]
        coeffs = (0.0, 0.3, 1.0)

        def rel(x: float) -> float:
            # logit(expit(x)) = x(first_seen 省略 = 无衰减,系数恰为 x);
            # x=0 → r=0.5 → 系数恒 0(#522:不算一票)
            return 1 / (1 + math.exp(-x))

        def badge_and_flag(obs):
            # 旗与徽标同源:一个真 assessment 产旗,同一 assessment 喂徽标
            ca = _assess_classification(obs, asof=asof)
            lr = LookupResult(
                ip="1.2.3.4", country=_mf("US"), city=_mf("N/A"),
                asn=_mf(0), as_name=_mf("N/A"), ip_range=_mf("N/A"),
                is_isp=False, classifications={"blacklist": ca}, asof=asof)
            return lr.threat_summary()["first_hand_source_count"], ca.corroborated

        checked = 0
        for size in (2, 3, 4):
            for combo in itertools.combinations(pool, size):
                for xs in itertools.product(coeffs, repeat=size):
                    obs = [EvidenceObservation(
                               source=s, classification_type="blacklist",
                               verdict="malicious", reliability=rel(x))
                           for s, x in zip(combo, xs)]
                    badge, flag = badge_and_flag(obs)
                    assert (badge >= 2) == flag, (combo, xs, badge, flag)
                    checked += 1
        # 纯存档组陷阱(评审必改 1 的 C 变异捕获面):voters 空 → 真旗
        # 恒假、徽标 0;若去掉 bool(voters) and,回退池里两个系数 > 0 的
        # 存档章观测会被当旗票,flag 翻真而徽标仍 0 → 红。三个存档源
        # (ip2location/ip2proxy/urlhaus)均非派生、互不声明 republishes,
        # dedup_lineage 不会剔掉任何一个。
        for pair in itertools.combinations(
                ("ip2location", "ip2proxy", "urlhaus"), 2):
            obs = [EvidenceObservation(source=s, classification_type="blacklist",
                                       verdict="informational", reliability=0.8)
                   for s in pair]
            badge, flag = badge_and_flag(obs)
            assert badge == 0 and not flag, (pair, badge, flag)
            checked += 1
        assert checked == 12801   # C(9,2)*9 + C(9,3)*27 + C(9,4)*81 + C(3,2),自查枚举完备


def test_to_dict_carries_detail_summary_keys_details_untouched():
    """详情汇总三键随 to_dict 出海(详情增量票 2,ADR 0027 决策 2),
    逐源 details 列表原样透传不改写。"""
    from ipdb._types import LookupResult, MergedField, SourceAttribution
    per_source = [{"source": "threatfox", "malware_name": "win.emotet",
                   "first_seen": "2026-01-15T00:00:00Z"}]
    ca = ClassificationAssessment(
        type="c2-server", verdict="malicious", detected=True,
        confidence=85, algorithm="logodds",
        sources=[SourceAttribution("threatfox", True, 0.8, False)],
        corroborated=False, reporter_total=0,
        malware_names=["win.emotet"], details=per_source,
        detail_families=["emotet"],
        detail_first_seen="2026-01-15T00:00:00+00:00",
        detail_last_seen="2026-02-01T00:00:00+00:00")
    r = LookupResult(
        ip="1.2.3.4", country=MergedField("N/A", 0, "voting", []),
        city=MergedField("N/A", 0, "voting", []),
        asn=MergedField("N/A", 0, "voting", []),
        as_name=MergedField("N/A", 0, "voting", []),
        ip_range=MergedField("N/A", 0, "voting", []),
        is_isp=False,
        classifications={"c2-server": ca})
    d = r.to_dict()
    c = d["classifications"]["c2-server"]
    assert c["detail_families"] == ["emotet"]
    assert c["detail_first_seen"] == "2026-01-15T00:00:00+00:00"
    assert c["detail_last_seen"] == "2026-02-01T00:00:00+00:00"
    assert c["details"] == per_source               # 逐源记录一个字不动


def test_to_dict_detail_summary_defaults_when_unset():
    """未设汇总时三键仍出海为缺省(空列表/None),与 malware_names 同例。"""
    from ipdb._types import LookupResult, MergedField, SourceAttribution
    ca = ClassificationAssessment(
        type="scanner", verdict="malicious", detected=True,
        confidence=60, algorithm="logodds",
        sources=[SourceAttribution("a", True, 0.5, False)],
        corroborated=False)
    r = LookupResult(
        ip="1.2.3.4", country=MergedField("N/A", 0, "voting", []),
        city=MergedField("N/A", 0, "voting", []),
        asn=MergedField("N/A", 0, "voting", []),
        as_name=MergedField("N/A", 0, "voting", []),
        ip_range=MergedField("N/A", 0, "voting", []),
        is_isp=False, classifications={"scanner": ca})
    c = r.to_dict()["classifications"]["scanner"]
    assert c["detail_families"] == []
    assert c["detail_first_seen"] is None
    assert c["detail_last_seen"] is None


def test_detail_summary_keys_survive_api_response_model():
    """评审 #948 P2-2:三键经 LookupResultOut(响应模型)出海不丢——
    ClassificationOut 显式声明后 model_dump 仍逐键可见(写法同
    tests/lookup/test_scanner_ranges_label.py 的出海面用例,不依赖真纪元)。"""
    from ipdb._api_models import LookupResultOut
    from ipdb._types import LookupResult, MergedField, SourceAttribution

    per_source = [{"source": "threatfox", "malware_name": "win.emotet",
                   "first_seen": "2026-01-15T00:00:00Z"}]
    ca = ClassificationAssessment(
        type="c2-server", verdict="malicious", detected=True,
        confidence=85, algorithm="logodds",
        sources=[SourceAttribution("threatfox", True, 0.8, False)],
        corroborated=False, reporter_total=0,
        malware_names=["win.emotet"], details=per_source,
        detail_families=["emotet"],
        detail_first_seen="2026-01-15T00:00:00+00:00",
        detail_last_seen="2026-02-01T00:00:00+00:00")
    r = LookupResult(
        ip="1.2.3.4", country=MergedField("N/A", 0, "voting", []),
        city=MergedField("N/A", 0, "voting", []),
        asn=MergedField("N/A", 0, "voting", []),
        as_name=MergedField("N/A", 0, "voting", []),
        ip_range=MergedField("N/A", 0, "voting", []),
        is_isp=False, classifications={"c2-server": ca})
    out = LookupResultOut.model_validate(r.to_dict())
    dumped = out.model_dump()["classifications"]["c2-server"]
    assert dumped["detail_families"] == ["emotet"]
    assert dumped["detail_first_seen"] == "2026-01-15T00:00:00+00:00"
    assert dumped["detail_last_seen"] == "2026-02-01T00:00:00+00:00"
    # 未设汇总的缺省形状也经模型出海(与 to_dict 恒出三键一致)
    ca0 = ClassificationAssessment(
        type="scanner", verdict="malicious", detected=True, confidence=60,
        algorithm="logodds",
        sources=[SourceAttribution("a", True, 0.5, False)], corroborated=False)
    r0 = LookupResult(
        ip="1.2.3.4", country=MergedField("N/A", 0, "voting", []),
        city=MergedField("N/A", 0, "voting", []),
        asn=MergedField("N/A", 0, "voting", []),
        as_name=MergedField("N/A", 0, "voting", []),
        ip_range=MergedField("N/A", 0, "voting", []),
        is_isp=False, classifications={"scanner": ca0})
    d0 = LookupResultOut.model_validate(r0.to_dict()).model_dump()["classifications"]["scanner"]
    assert d0["detail_families"] == [] and d0["detail_first_seen"] is None and d0["detail_last_seen"] is None
