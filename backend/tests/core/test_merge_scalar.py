"""Tests for attribution builder, scalar strategies, and confidence helpers.

Deterministic test values use controlled SOURCE_RELIABILITY/AUTHORITATIVE_SOURCES
monkeypatched in each test.
"""
import pytest
from ipdb._merge import (
    _to_attributions,
    FactualVoting, NamingAuthority, RangeSpecificity, LogOddsVoting,
)
from ipdb._types import _field_to_dict
from ipdb._types import SourceAttribution, MergedField
import ipdb._merge as _merge


def test_to_attributions(monkeypatch):
    monkeypatch.setattr(_merge, "SOURCE_RELIABILITY",
                        {"ipinfo_lite": 0.95, "ipsum": 0.55})
    monkeypatch.setattr(_merge, "AUTHORITATIVE_SOURCES",
                        {"is_proxy": ["ip2proxy"]})
    result = _to_attributions(
        {"ipinfo_lite": True, "ipsum": False}, "is_proxy"
    )
    assert result == [
        SourceAttribution("ipinfo_lite", True, 0.95, False),
        SourceAttribution("ipsum", False, 0.55, False),
    ]


def test_to_attributions_authoritative(monkeypatch):
    monkeypatch.setattr(_merge, "SOURCE_RELIABILITY",
                        {"ip2proxy": 0.80, "ipsum": 0.55})
    monkeypatch.setattr(_merge, "AUTHORITATIVE_SOURCES",
                        {"is_proxy": ["ip2proxy"]})
    result = _to_attributions(
        {"ip2proxy": True, "ipsum": False}, "is_proxy"
    )
    assert result == [
        SourceAttribution("ip2proxy", True, 0.80, True),
        SourceAttribution("ipsum", False, 0.55, False),
    ]


def test_to_attributions_unknown_source_defaults(monkeypatch):
    monkeypatch.setattr(_merge, "SOURCE_RELIABILITY", {})
    monkeypatch.setattr(_merge, "AUTHORITATIVE_SOURCES", {})
    result = _to_attributions({"unknown_src": True}, "is_proxy")
    assert result[0].reliability == 0.5
    assert result[0].authoritative is False


class TestFactualVoting:
    """Returns MergedField. Controlled via monkeypatched SOURCE_RELIABILITY.

    Weighted voting (spec 2026-08-16): vote weight = reliability; winner =
    highest Σ reliability (ties: higher max single rel, then lexicographically
    smallest source name); confidence = half-up(Σwin/Σall*100); single=50.
    """

    def test_no_sources(self):
        fv = FactualVoting(default="N/A")
        result = fv.merge({}, {})
        assert result == MergedField("N/A", 0, "voting", [])

    def test_single_source_confidence_50(self, monkeypatch):
        monkeypatch.setattr(_merge, "SOURCE_RELIABILITY", {"ipinfo_lite": 0.95})
        monkeypatch.setattr(_merge, "AUTHORITATIVE_SOURCES", {})
        fv = FactualVoting(default="N/A")
        result = fv.merge({"ipinfo_lite": "CN"}, {"ip": "1.2.3.4"})
        assert result.value == "CN"
        assert result.confidence == 50

    def test_all_agree_two_sources_100(self, monkeypatch):
        monkeypatch.setattr(_merge, "SOURCE_RELIABILITY",
                            {"ipinfo_lite": 0.95, "iptoasn": 0.90})
        monkeypatch.setattr(_merge, "AUTHORITATIVE_SOURCES", {})
        fv = FactualVoting(default="N/A")
        result = fv.merge({"ipinfo_lite": "CN", "iptoasn": "CN"}, {})
        assert result.value == "CN"
        assert result.confidence == 100

    def test_all_agree_six_sources_100(self, monkeypatch):
        monkeypatch.setattr(_merge, "SOURCE_RELIABILITY",
                            {f"s{i}": 0.8 for i in range(1, 7)})
        monkeypatch.setattr(_merge, "AUTHORITATIVE_SOURCES", {})
        fv = FactualVoting(default="N/A")
        result = fv.merge({f"s{i}": "CN" for i in range(1, 7)}, {})
        assert result.value == "CN"
        assert result.confidence == 100

    def test_majority_2_of_3_equal_rel_67(self, monkeypatch):
        """ΣCN=1.6, Σall=2.4 → 1.6/2.4=66.67 → half-up 67"""
        monkeypatch.setattr(_merge, "SOURCE_RELIABILITY",
                            {"s1": 0.80, "s2": 0.80, "s3": 0.80})
        monkeypatch.setattr(_merge, "AUTHORITATIVE_SOURCES", {})
        fv = FactualVoting(default="N/A")
        result = fv.merge({"s1": "CN", "s2": "CN", "s3": "US"}, {})
        assert result.value == "CN"
        assert result.confidence == 67

    def test_weight_beats_headcount(self, monkeypatch):
        """US 0.95 一票 (Σ0.95) 胜 CN 两票 (0.45+0.45=0.90)；conf=0.95/1.85=51.35→51"""
        monkeypatch.setattr(_merge, "SOURCE_RELIABILITY",
                            {"heavy": 0.95, "light1": 0.45, "light2": 0.45})
        monkeypatch.setattr(_merge, "AUTHORITATIVE_SOURCES", {})
        fv = FactualVoting(default="N/A")
        result = fv.merge(
            {"heavy": "US", "light1": "CN", "light2": "CN"}, {})
        assert result.value == "US"
        assert result.confidence == 51

    def test_tie_math_equal_multisets_breaks_by_max_rel(self, monkeypatch):
        """0.95+0.85 vs 0.90+0.90: raw float 1.7999999999999998 ≠ 1.8 —
        round(Σ,9) makes them tie; group A max single rel 0.95 > 0.90 wins.
        conf = 1.8/3.6 = 50."""
        monkeypatch.setattr(_merge, "SOURCE_RELIABILITY",
                            {"a1": 0.95, "a2": 0.85, "b1": 0.90, "b2": 0.90})
        monkeypatch.setattr(_merge, "AUTHORITATIVE_SOURCES", {})
        fv = FactualVoting(default="N/A")
        result = fv.merge({"a1": "JP", "a2": "JP", "b1": "SG", "b2": "SG"}, {})
        assert result.value == "JP"
        assert result.confidence == 50

    def test_tie_full_breaks_by_source_name(self, monkeypatch):
        monkeypatch.setattr(_merge, "SOURCE_RELIABILITY",
                            {"aaa": 0.80, "zzz": 0.80})
        monkeypatch.setattr(_merge, "AUTHORITATIVE_SOURCES", {})
        fv = FactualVoting(default="N/A")
        result = fv.merge({"zzz": "US", "aaa": "CN"}, {})
        assert result.value == "CN"          # aaa < zzz 字典序
        assert result.confidence == 50

    def test_half_up_rounding(self, monkeypatch):
        """ΣCN=1.25 (0.9+0.35), ΣUS=0.75 (0.45+0.30) → 62.5 → half-up 63"""
        monkeypatch.setattr(_merge, "SOURCE_RELIABILITY",
                            {"c1": 0.90, "c2": 0.35, "u1": 0.45, "u2": 0.30})
        monkeypatch.setattr(_merge, "AUTHORITATIVE_SOURCES", {})
        fv = FactualVoting(default="N/A")
        result = fv.merge({"c1": "CN", "c2": "CN", "u1": "US", "u2": "US"}, {})
        assert result.value == "CN"
        assert result.confidence == 63

    def test_asn_all_agree_100(self, monkeypatch):
        monkeypatch.setattr(_merge, "SOURCE_RELIABILITY",
                            {"iptoasn": 0.90, "ipinfo_lite": 0.95})
        monkeypatch.setattr(_merge, "AUTHORITATIVE_SOURCES", {})
        fv = FactualVoting(default=0)
        result = fv.merge({"iptoasn": 4134, "ipinfo_lite": 4134}, {})
        assert result.value == 4134
        assert result.confidence == 100

    def test_filters_empty_and_zero(self):
        fv = FactualVoting(default="N/A")
        result = fv.merge({"s1": "", "s2": "N/A", "s3": "CN"}, {})
        assert result.value == "CN"
        assert result.confidence == 50


class TestLogOddsVoting:
    """country/ASN 融合的源名场景(spec 2026-08-29 §3.2/§4)。

    conf = round(P(MAP)·100);P(v)=exp(Σ logit r)/(Σ exp + 1)。"""

    def test_single_source_conf_equals_r(self, monkeypatch):
        monkeypatch.setattr(_merge, "SOURCE_RELIABILITY", {"ipinfo_lite": 0.95})
        monkeypatch.setattr(_merge, "AUTHORITATIVE_SOURCES", {})
        lv = LogOddsVoting(default="N/A")
        result = lv.merge({"ipinfo_lite": "CN"}, {"ip": "1.2.3.4"})
        assert result.value == "CN"
        assert result.confidence == 95
        assert result.algorithm == "logodds"

    def test_two_sources_agree_compound(self, monkeypatch):
        monkeypatch.setattr(_merge, "SOURCE_RELIABILITY",
                            {"ipinfo_lite": 0.95, "iptoasn": 0.90})
        monkeypatch.setattr(_merge, "AUTHORITATIVE_SOURCES", {})
        lv = LogOddsVoting(default="N/A")
        result = lv.merge({"ipinfo_lite": "CN", "iptoasn": "CN"}, {})
        assert result.confidence == 99          # Σ=5.142 → P=0.994

    def test_weight_beats_headcount(self, monkeypatch):
        """US 0.95 一票 vs CN 两票 0.45:r<0.5 logit 为负,两人头反拖后腿。"""
        monkeypatch.setattr(_merge, "SOURCE_RELIABILITY",
                            {"heavy": 0.95, "light1": 0.45, "light2": 0.45})
        monkeypatch.setattr(_merge, "AUTHORITATIVE_SOURCES", {})
        lv = LogOddsVoting(default="N/A")
        result = lv.merge(
            {"heavy": "US", "light1": "CN", "light2": "CN"}, {})
        assert result.value == "US"
        assert result.confidence == 92          # 19.0/(19.0+0.669+1)

    def test_tie_breaks_by_value_string(self, monkeypatch):
        monkeypatch.setattr(_merge, "SOURCE_RELIABILITY",
                            {"aaa": 0.80, "zzz": 0.80})
        monkeypatch.setattr(_merge, "AUTHORITATIVE_SOURCES", {})
        lv = LogOddsVoting(default="N/A")
        result = lv.merge({"zzz": "US", "aaa": "CN"}, {})
        assert result.value == "CN"          # 等率 → 值字典序(不再看源名)
        assert result.confidence == 44        # 4.0/(4.0+4.0+1)

    def test_asn_zero_filtered_single_valid(self, monkeypatch):
        monkeypatch.setattr(_merge, "SOURCE_RELIABILITY", {"s1": 0.80, "s2": 0.80})
        monkeypatch.setattr(_merge, "AUTHORITATIVE_SOURCES", {})
        lv = LogOddsVoting(default=0)
        result = lv.merge({"s1": 0, "s2": 4134}, {})
        assert result.value == 4134
        assert result.confidence == 80


class TestNamingAuthority:
    """Returns MergedField with 'authority' algorithm; conf = r×100 (spec §4)."""

    def test_no_sources(self, monkeypatch):
        monkeypatch.setattr(_merge, "SOURCE_RELIABILITY", {})
        monkeypatch.setattr(_merge, "AUTHORITATIVE_SOURCES", {})
        na = NamingAuthority()
        result = na.merge({}, {"country": {}, "ip": "1.2.3.4"})
        assert result.value == "N/A"
        assert result.confidence == 0
        assert result.algorithm == "authority"

    def test_single_source(self, monkeypatch):
        monkeypatch.setattr(_merge, "SOURCE_RELIABILITY",
                            {"ipinfo_lite": 0.85})
        monkeypatch.setattr(_merge, "AUTHORITATIVE_SOURCES", {})
        na = NamingAuthority()
        result = na.merge(
            {"ipinfo_lite": "Cloudflare"}, {"country": {}, "ip": "1.2.3.4"})
        assert result.value == "Cloudflare"
        assert result.confidence == 85          # r×100(was 50)

    def test_single_source_half_up_825(self, monkeypatch):
        """单源 conf=r 公理:r=.825 → 83(half-up;round() 银行家 82.5→82)。grill Q3。"""
        monkeypatch.setattr(_merge, "SOURCE_RELIABILITY", {"s": 0.825})
        monkeypatch.setattr(_merge, "AUTHORITATIVE_SOURCES", {})
        na = NamingAuthority()
        result = na.merge({"s": "Acme"}, {"country": {}, "ip": "1.2.3.4"})
        assert result.confidence == 83

    def test_half_boundary_625_rounds_up(self, monkeypatch):
        monkeypatch.setattr(_merge, "SOURCE_RELIABILITY", {"s": 0.625})
        monkeypatch.setattr(_merge, "AUTHORITATIVE_SOURCES", {})
        na = NamingAuthority()
        result = na.merge({"s": "Acme"}, {"country": {}, "ip": "1.2.3.4"})
        assert result.confidence == 63          # 62.5 → half-up 63(银行家 62)

    def test_multi_source_best_r_wins_half_up(self, monkeypatch):
        """多源路径不变:最高 r 胜,conf 仍 = 胜者 r×100(同 half-up 口径)。"""
        monkeypatch.setattr(_merge, "SOURCE_RELIABILITY",
                            {"a": 0.825, "b": 0.80})
        monkeypatch.setattr(_merge, "AUTHORITATIVE_SOURCES", {})
        na = NamingAuthority()
        result = na.merge(
            {"a": "Acme", "b": "Beta"}, {"country": {}, "ip": "1.2.3.4"})
        assert result.value == "Acme"
        assert result.confidence == 83

    def test_abuse_contact_single_witness_and_empty(self, monkeypatch):
        """abuse_contact 槽(类 3 所有权与联系,rir_abuse 单源占位同 as_org 例):
        单证人 value + conf=int(0.85*100+0.5)=85、algorithm "authority";空值回 N/A。"""
        monkeypatch.setattr(_merge, "SOURCE_RELIABILITY", {"rir_abuse": 0.85})
        monkeypatch.setattr(_merge, "AUTHORITATIVE_SOURCES", {})
        na = NamingAuthority(field="abuse_contact")
        hit = na.merge({"rir_abuse": "abuse@ripe.net"},
                       {"country": {}, "ip": "1.2.3.4"})
        assert hit.value == "abuse@ripe.net"
        assert hit.confidence == 85          # int(0.85*100+0.5)
        assert hit.algorithm == "authority"
        miss = na.merge({}, {"country": {}, "ip": "1.2.3.4"})
        assert miss.value == "N/A"
        assert miss.confidence == 0

    def test_org_name_single_witness_and_empty(self, monkeypatch):
        """org_name 槽(注册组织名,rir_abuse 同 dump 扩展,单源占位同 as_org 例):
        单证人 value + conf=int(0.85*100+0.5)=85、algorithm "authority";空值回 N/A。"""
        monkeypatch.setattr(_merge, "SOURCE_RELIABILITY", {"rir_abuse": 0.85})
        monkeypatch.setattr(_merge, "AUTHORITATIVE_SOURCES", {})
        na = NamingAuthority(field="org_name")
        hit = na.merge({"rir_abuse": "RIPE Network Coordination Center"},
                       {"country": {}, "ip": "1.2.3.4"})
        assert hit.value == "RIPE Network Coordination Center"
        assert hit.confidence == 85          # int(0.85*100+0.5)
        assert hit.algorithm == "authority"
        miss = na.merge({}, {"country": {}, "ip": "1.2.3.4"})
        assert miss.value == "N/A"
        assert miss.confidence == 0

    def test_org_name_tie_rir_abuse_wins_by_source_name(self, monkeypatch):
        """org_name 双证人平局(评审 P2-1:rir_abuse/rir_org 均 r=0.85,
        NamingAuthority 字段上第一对同可靠性证人):平局按源名排序
        rir_abuse 胜(排序键 (-reliability, source)),conf = 85,
        证人归因顺序 [rir_abuse, rir_org]——今天已显示的组织名一个不变。"""
        monkeypatch.setattr(_merge, "SOURCE_RELIABILITY",
                            {"rir_abuse": 0.85, "rir_org": 0.85})
        monkeypatch.setattr(_merge, "AUTHORITATIVE_SOURCES", {})
        na = NamingAuthority(field="org_name")
        result = na.merge(
            {"rir_abuse": "A", "rir_org": "B"}, {"country": {}, "ip": "1.2.3.4"})
        assert result.value == "A"
        assert result.confidence == 85
        assert [a.source for a in result.sources] == ["rir_abuse", "rir_org"]

    def test_abuse_contact_context_whitelist_passthrough(self, monkeypatch):
        """登记声明下挂行(abuse-context 批,2026-10-18):单证人时
        context_fields 白名单键自 witness extra 透传(登记声明,非融合,
        不进 conf);白名单外键(mnt_by/registry)与缺席键一律不造。"""
        monkeypatch.setattr(_merge, "SOURCE_RELIABILITY", {"rir_abuse": 0.85})
        monkeypatch.setattr(_merge, "AUTHORITATIVE_SOURCES", {})
        na = NamingAuthority(
            field="abuse_contact",
            context_fields=("contact_name", "notify", "created", "last_modified"))
        hit = na.merge(
            {"rir_abuse": "abuse@ripe.net"},
            {"ip": "1.2.3.4",
             "field_extras": {"abuse_contact": {"rir_abuse": {
                 "contact_name": "Outer Abuse Role",
                 "notify": "abuse-notify@ripe.example",
                 "created": "2002-06-19T09:53:29Z",
                 "last_modified": "2025-02-13T15:47:12Z",
                 "mnt_by": ["RIPE-NCC-HM-MNT"],   # 白名单外:不透传
                 "registry": "ripe",              # 同上
             }}}})
        assert hit.context == {
            "contact_name": "Outer Abuse Role",
            "notify": "abuse-notify@ripe.example",
            "created": "2002-06-19T09:53:29Z",
            "last_modified": "2025-02-13T15:47:12Z",
        }

    def test_abuse_contact_context_absent_keys_not_fabricated(self, monkeypatch):
        """缺席键不造(宁少算):witness extra 只有部分白名单键 → 只透传
        在场的;无 extra → context None(None 不序列化,非空字典判例)。"""
        monkeypatch.setattr(_merge, "SOURCE_RELIABILITY", {"rir_abuse": 0.85})
        monkeypatch.setattr(_merge, "AUTHORITATIVE_SOURCES", {})
        na = NamingAuthority(
            field="abuse_contact", context_fields=("contact_name", "notify"))
        hit = na.merge(
            {"rir_abuse": "abuse@ripe.net"},
            {"ip": "1.2.3.4",
             "field_extras": {"abuse_contact": {"rir_abuse": {
                 "notify": "abuse-notify@ripe.example"}}}})
        assert hit.context == {"notify": "abuse-notify@ripe.example"}
        none = na.merge(
            {"rir_abuse": "abuse@ripe.net"}, {"ip": "1.2.3.4"})
        assert none.value == "abuse@ripe.net"
        assert none.context is None

    def test_context_none_without_context_fields(self, monkeypatch):
        """context_fields 默认 ()(org_name/现行全部注册):即便 witness
        extra 在场,context 恒 None——既有槽位语义零变化。"""
        monkeypatch.setattr(_merge, "SOURCE_RELIABILITY", {"rir_abuse": 0.85})
        monkeypatch.setattr(_merge, "AUTHORITATIVE_SOURCES", {})
        na = NamingAuthority(field="org_name")
        hit = na.merge(
            {"rir_abuse": "RIPE NCC"},
            {"ip": "1.2.3.4",
             "field_extras": {"org_name": {"rir_abuse": {"created": "2002"}}}})
        assert hit.value == "RIPE NCC"
        assert hit.context is None

    def test_context_none_multi_witness(self, monkeypatch):
        """多证人守卫:证人 ≠1 → context 恒 None(防御性,当前单源——
        下来日第二证人入场时下挂行声明归属不再无歧义)。"""
        monkeypatch.setattr(_merge, "SOURCE_RELIABILITY", {"a": 0.85, "b": 0.80})
        monkeypatch.setattr(_merge, "AUTHORITATIVE_SOURCES", {})
        na = NamingAuthority(field="abuse_contact",
                             context_fields=("notify",))
        m = na.merge(
            {"a": "x@ripe.net", "b": "y@afrinic.net"},
            {"ip": "1.2.3.4",
             "field_extras": {"abuse_contact": {
                 "a": {"notify": "n1"}, "b": {"notify": "n2"}}}})
        assert m.value == "x@ripe.net"     # 融合主值照常(最高 r 胜)
        assert m.context is None

    def test_abuse_contact_context_descr_passthrough_to_dict(self, monkeypatch):
        """descr 出口(详情增量 1,2026-12-06,brief-t1):单证人且记录带
        descr → 下挂行 context 含 descr,且 to_dict() 序列化带出(前端
        ABUSE_CTX 同名键渲染)。非白名单键(mnt_by)仍不透传。"""
        monkeypatch.setattr(_merge, "SOURCE_RELIABILITY", {"rir_abuse": 0.85})
        monkeypatch.setattr(_merge, "AUTHORITATIVE_SOURCES", {})
        na = NamingAuthority(
            field="abuse_contact",
            context_fields=("contact_name", "notify", "descr",
                            "created", "last_modified"))
        hit = na.merge(
            {"rir_abuse": "abuse@ripe.net"},
            {"ip": "1.2.3.4",
             "field_extras": {"abuse_contact": {"rir_abuse": {
                 "descr": "Research and development network",
                 "mnt_by": ["RIPE-NCC-HM-MNT"],   # 白名单外:不透传
             }}}})
        assert hit.context["descr"] == "Research and development network"
        assert "mnt_by" not in hit.context
        d = _field_to_dict(hit)
        assert d["context"]["descr"] == "Research and development network"

    def test_abuse_contact_context_descr_list_joined_in_order(self, monkeypatch):
        """descr 值形归一(详情增量 1):纪元里今天恒为 str(rir_abuse
        取首见非空单值),通道按白名单键防御——list → 保序 "; " 连成
        一行展示,不丢条目。"""
        monkeypatch.setattr(_merge, "SOURCE_RELIABILITY", {"rir_abuse": 0.85})
        monkeypatch.setattr(_merge, "AUTHORITATIVE_SOURCES", {})
        na = NamingAuthority(field="abuse_contact",
                             context_fields=("descr",))
        hit = na.merge(
            {"rir_abuse": "abuse@ripe.net"},
            {"ip": "1.2.3.4",
             "field_extras": {"abuse_contact": {"rir_abuse": {
                 "descr": ["first line", "second line"]}}}})
        assert hit.context["descr"] == "first line; second line"

    def test_abuse_contact_context_descr_blank_treated_as_absent(self, monkeypatch):
        """descr 空串/仅空白 → 当没有(宁少算):全缺时 context 仍 None,
        非空字典判例不因空白键被破坏。"""
        monkeypatch.setattr(_merge, "SOURCE_RELIABILITY", {"rir_abuse": 0.85})
        monkeypatch.setattr(_merge, "AUTHORITATIVE_SOURCES", {})
        na = NamingAuthority(field="abuse_contact",
                             context_fields=("descr", "notify"))
        blank = na.merge(
            {"rir_abuse": "abuse@ripe.net"},
            {"ip": "1.2.3.4",
             "field_extras": {"abuse_contact": {"rir_abuse": {
                 "descr": "   ", "notify": "abuse-notify@ripe.example"}}}})
        assert blank.context == {"notify": "abuse-notify@ripe.example"}
        all_blank = na.merge(
            {"rir_abuse": "abuse@ripe.net"},
            {"ip": "1.2.3.4",
             "field_extras": {"abuse_contact": {"rir_abuse": {
                 "descr": ""}}}})
        assert all_blank.context is None

    def test_abuse_contact_context_descr_none_multi_witness(self, monkeypatch):
        """descr 在白名单内也守多证人规则(既有规则不变,详情增量 1):
        证人 ≥2 → context 恒 None,声明归属才无歧义。"""
        monkeypatch.setattr(_merge, "SOURCE_RELIABILITY",
                            {"a": 0.85, "b": 0.80})
        monkeypatch.setattr(_merge, "AUTHORITATIVE_SOURCES", {})
        na = NamingAuthority(field="abuse_contact",
                             context_fields=("descr",))
        m = na.merge(
            {"a": "x@ripe.net", "b": "y@afrinic.net"},
            {"ip": "1.2.3.4",
             "field_extras": {"abuse_contact": {
                 "a": {"descr": "A net"}, "b": {"descr": "B net"}}}})
        assert m.context is None

    def test_no_authoritative_falls_back(self, monkeypatch):
        monkeypatch.setattr(_merge, "SOURCE_RELIABILITY",
                            {"ipinfo_lite": 0.95, "iptoasn": 0.90})
        monkeypatch.setattr(_merge, "AUTHORITATIVE_SOURCES", {})
        na = NamingAuthority()
        result = na.merge(
            {"ipinfo_lite": "Cloudflare", "iptoasn": "CLOUDFLARENET"},
            {"country": {}, "ip": "1.2.3.4"})
        assert result.value == "Cloudflare"     # 最高 r 胜(与 docstring 一致)
        assert result.confidence == 95


class TestRangeSpecificity:
    """Returns MergedField with 'specificity' algorithm."""

    def test_no_sources(self, monkeypatch):
        monkeypatch.setattr(_merge, "SOURCE_RELIABILITY", {})
        monkeypatch.setattr(_merge, "AUTHORITATIVE_SOURCES", {})
        rs = RangeSpecificity()
        result = rs.merge({}, {"ip": "1.2.3.4"})
        assert result.value == "N/A"
        assert result.confidence == 0
        assert result.algorithm == "specificity"

    def test_single_valid(self, monkeypatch):
        monkeypatch.setattr(_merge, "SOURCE_RELIABILITY",
                            {"ipinfo_lite": 0.95})
        monkeypatch.setattr(_merge, "AUTHORITATIVE_SOURCES", {})
        rs = RangeSpecificity()
        result = rs.merge(
            {"ipinfo_lite": "1.2.3.0/24"}, {"ip": "1.2.3.4"})
        assert result.value == "1.2.3.0/24"
        assert result.confidence == 50

    def test_picks_most_specific(self, monkeypatch):
        monkeypatch.setattr(_merge, "SOURCE_RELIABILITY",
                            {"s1": 0.80, "s2": 0.80})
        monkeypatch.setattr(_merge, "AUTHORITATIVE_SOURCES", {})
        rs = RangeSpecificity()
        result = rs.merge(
            {"s1": "1.2.0.0/16", "s2": "1.2.3.0/24"},
            {"ip": "1.2.3.4"})
        assert result.value == "1.2.3.0/24"
        assert result.confidence == 85


class TestCityMerge:
    def test_single_source_city_direct_pick(self):
        """唯一来源时 FactualVoting 退化为直取，带 attribution。"""
        from ipdb._merge import FactualVoting
        from ipdb._types import SourceAttribution  # 若类名不同以 _merge.py 实际为准
        strategy = FactualVoting(default="N/A")
        merged = strategy.merge({"proxyscrape": "Milan"}, {"ip": "1.2.3.4"})
        assert merged.value == "Milan"
        assert merged.confidence > 0
        assert any(a.source == "proxyscrape" for a in merged.sources)

    def test_city_absent_returns_default(self):
        from ipdb._merge import FactualVoting
        strategy = FactualVoting(default="N/A")
        merged = strategy.merge({}, {"ip": "1.2.3.4"})
        assert merged.value == "N/A"


def test_range_specificity_v6():
    from ipdb._merge import RangeSpecificity
    import ipaddress
    rs = RangeSpecificity()
    ctx = {"ip": "2001:db8::1", "addr": ipaddress.IPv6Address("2001:db8::1")}
    m = rs.merge({"a": "2001:db8::/32", "b": "2001:db8::/48"}, ctx)
    assert m.value == "2001:db8::/48"           # 最具体


def test_range_specificity_cross_family_excluded():
    """v4 范围对 v6 查询地址:addr not in net → 过滤(stdlib 跨族 False)。"""
    from ipdb._merge import RangeSpecificity
    import ipaddress
    rs = RangeSpecificity()
    ctx = {"ip": "2001:db8::1", "addr": ipaddress.IPv6Address("2001:db8::1")}
    m = rs.merge({"a": "10.0.0.0/8"}, ctx)
    assert m.value == "N/A"


# ── 详情归一汇总层 summarize_details(详情增量票 2;ADR 0027 决策 2,
#    设计稿 detail-increment-design.md §2.2 归一规则 v0、§3 方案甲)──


def test_summarize_family_union_first_occurrence_order():
    """并集按首次出现顺序;同一家族转载多少次只占一格(设计稿 §3)。"""
    from ipdb._detail_summary import summarize_details
    s = summarize_details([
        {"source": "threatfox", "malware_name": "win.vidar"},
        {"source": "urlhaus", "malware_name": "mirai"},
        {"source": "threatfox", "malware_name": "win.vidar"},  # 回声不添格
    ])
    assert s["detail_families"] == ["vidar", "mirai"]
    assert s["detail_first_seen"] is None
    assert s["detail_last_seen"] is None


def test_summarize_prefix_stripped_once():
    """前缀剥一次:win.mirai 与 mirai 合一;win.win.x 只剥一层剩 win.x
    (不迭代的语义钉子);大小写与首尾空白先归一再剥。"""
    from ipdb._detail_summary import summarize_details
    s = summarize_details([
        {"source": "a", "malware_name": "  Win.Mirai "},
        {"source": "b", "malware_name": "mirai"},
    ])
    assert s["detail_families"] == ["mirai"]
    s2 = summarize_details([{"source": "a", "malware_name": "win.win.x"}])
    assert s2["detail_families"] == ["win.x"]
    # 评审 #948 S-4:8 个前缀逐个钉(删任一条即红)
    from ipdb._detail_summary import _FAMILY_PREFIXES  # 公开读常量表
    assert len(_FAMILY_PREFIXES) == 8
    for p in _FAMILY_PREFIXES:
        s3 = summarize_details([{"source": "a", "malware_name": p + "zig"}])
        assert s3["detail_families"] == ["zig"], p


def test_summarize_prefix_edges_empty_or_placeholder_after_strip():
    """评审 #948 S-2:剥后为空(win.)或剩占位(win.unknown)都不进并集。"""
    from ipdb._detail_summary import summarize_details
    s = summarize_details([
        {"source": "a", "malware_name": "win."},
        {"source": "b", "malware_name": "win.unknown"},
    ])
    assert s["detail_families"] == []


def test_summarize_drops_unknown_placeholder():
    """占位词 unknown(#503 口径,复用 _merge 判定)不进并集。"""
    from ipdb._detail_summary import summarize_details
    s = summarize_details([
        {"source": "threatfox", "malware_name": "unknown"},
        {"source": "x", "malware_name": "  UNKNOWN "},
        {"source": "y"},                                     # 缺 malware_name
    ])
    assert s["detail_families"] == []


def test_summarize_first_seen_excludes_last_seen_semantics_sources():
    """首见只在「首见语义」源里比:abuseipdb 真实声明
    single_timestamp_means="last_seen"(真注册表,不打桩),它的
    first_seen 是「最近见到」——不进首见、进末见。"""
    from ipdb._detail_summary import summarize_details
    s = summarize_details([
        {"source": "threatfox", "first_seen": "2026-01-01T00:00:00Z"},
        {"source": "abuseipdb", "first_seen": "2025-01-01T00:00:00Z"},
    ])
    assert s["detail_first_seen"] == "2026-01-01T00:00:00+00:00"
    assert s["detail_last_seen"] == "2025-01-01T00:00:00+00:00"


def test_summarize_last_seen_takes_latest_across_sources():
    """末见任意源取最晚;dataplane(last_seen 语义)的 first_seen 参与。"""
    from ipdb._detail_summary import summarize_details
    s = summarize_details([
        {"source": "a", "last_seen": "2026-04-01T00:00:00Z"},
        {"source": "dataplane", "first_seen": "2026-06-01T00:00:00Z"},
        {"source": "b", "last_seen": "2026-03-01T00:00:00Z"},
    ])
    assert s["detail_last_seen"] == "2026-06-01T00:00:00+00:00"


def test_summarize_skips_unparseable_timestamps():
    """不可解析的时间戳不参与(宁少算);可解析的另一源照常出键。"""
    from ipdb._detail_summary import summarize_details
    s = summarize_details([
        {"source": "a", "first_seen": "not-a-date", "last_seen": ""},
        {"source": "b", "first_seen": "2026-02-01T00:00:00Z"},
    ])
    assert s["detail_first_seen"] == "2026-02-01T00:00:00+00:00"
    assert s["detail_last_seen"] is None


def test_summarize_empty_details_all_none():
    """全无详情 → 空列表 + 两个 None。"""
    from ipdb._detail_summary import summarize_details
    assert summarize_details([]) == {
        "detail_families": [], "detail_first_seen": None,
        "detail_last_seen": None}
    assert summarize_details([{"source": "a"}]) == {
        "detail_families": [], "detail_first_seen": None,
        "detail_last_seen": None}


def test_assess_classification_populates_summary_multi_witness():
    """真路径(多证人):_assess_classification 带出三键,且逐源原始记录
    一个字不动——malware_names 原列表、details 各字段照旧(ADR 0027
    决策 2「逐源原始记录永不合并或删减」)。"""
    from ipdb._merge import _assess_classification
    from ipdb._types import EvidenceObservation
    obs = [
        EvidenceObservation(
            source="threatfox", classification_type="c2-server",
            verdict="malicious", reliability=0.8,
            malware_name="win.emotet",
            first_seen="2026-01-15T00:00:00Z",
            last_seen="2026-02-01T00:00:00Z"),
        EvidenceObservation(
            source="abuseipdb", classification_type="c2-server",
            verdict="malicious", reliability=0.7,
            first_seen="2025-06-01T00:00:00Z"),   # last_seen 语义 → 只进末见
    ]
    ca = _assess_classification(obs)
    assert ca.detail_families == ["emotet"]
    assert ca.detail_first_seen == "2026-01-15T00:00:00+00:00"
    assert ca.detail_last_seen == "2026-02-01T00:00:00+00:00"
    # 逐源原始记录一个字不动
    assert ca.malware_names == ["win.emotet"]      # 原列表(未剥前缀)
    assert ca.details[0]["malware_name"] == "win.emotet"
    assert ca.details[0]["first_seen"] == "2026-01-15T00:00:00Z"
    assert ca.details[1]["first_seen"] == "2025-06-01T00:00:00Z"
    assert ca.details[0]["source"] == "threatfox"
    assert ca.details[1]["source"] == "abuseipdb"
