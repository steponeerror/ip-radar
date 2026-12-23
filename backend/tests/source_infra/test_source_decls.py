import inspect
from pathlib import Path

import pytest

from ipdb._sources.threatfox import ThreatFoxSource
from ipdb._sources.spamhaus import SpamhausSource
from ipdb._sources.blocklist_de import BlocklistDeSource
from ipdb._sources.tor_exits import TorExitSource
from ipdb._sources.x4bnet_vpn import X4BNetVPNSource
from ipdb._sources.otx import OtxSource
from ipdb._sources.firehol import FireholBlocklistSource


# (source_cls, expected_type, expected_verdict, min_reliability)
DECLS = [
    (ThreatFoxSource, "c2-server", "malicious", 0.85),
    (OtxSource, "scanner", "malicious", 0.55),
    (SpamhausSource, "blacklist", "malicious", 0.90),
    (BlocklistDeSource, "blacklist", "malicious", 0.65),
    # ip2proxy 已移出:ADR 0001(2026-10-12)全量资产弃权,类级不再声明
    # 指控章(缺席形状由 test_ip2proxy_proxytype 钉住;r=0.80 由
    # test_metadata_derivation 的 OLD_RELIABILITY 继续钉)。
    (TorExitSource, "tor", "suspicious", 0.95),
    (X4BNetVPNSource, "proxy", "suspicious", 0.70),
    (FireholBlocklistSource, "blacklist", "malicious", 0.50),
]


@pytest.mark.parametrize("cls,ctype,verdict,rel", DECLS)
def test_source_declarations(cls, ctype, verdict, rel):
    assert cls.classification_type == ctype, cls.__name__
    assert cls.verdict == verdict, cls.__name__
    assert cls.reliability >= rel, cls.__name__


from ipdb._sources.ip2proxy import _proxy_evidence
from pathlib import Path


def test_ip2proxy_proxy_evidence_vpn_emits_asset_keys():
    e = _proxy_evidence("VPN").to_dict()
    assert e["is_proxy"] is True
    assert e["_native_types"] == {"is_proxy": "VPN"}
    # extra.native_type retired (Plan B Task 3): identity is in _native_types
    assert "native_type" not in (e.get("extra") or {})


def test_ip2proxy_proxy_evidence_pub_emits_asset_keys():
    e = _proxy_evidence("PUB").to_dict()
    assert e["is_proxy"] is True
    assert e["_native_types"] == {"is_proxy": "PUB"}


def test_ip2proxy_proxy_evidence_dch_emits_hosting():
    e = _proxy_evidence("DCH").to_dict()
    assert e["is_hosting"] is True
    assert e["_native_types"] == {"is_hosting": "DCH"}


def test_ip2proxy_proxy_evidence_tor_emits_is_tor():
    e = _proxy_evidence("TOR").to_dict()
    assert e["is_tor"] is True
    assert e["_native_types"] == {"is_tor": "TOR"}


def test_ip2proxy_proxy_evidence_drops_unknown():
    assert _proxy_evidence("SES") is None


def test_tor_exits_get_insert_data_has_is_tor():
    src = TorExitSource(data_dir=Path("/tmp"))
    d = src.get_insert_data()
    assert d["is_tor"] is True
    assert d["_native_types"] == {"is_tor": "TOR"}


def test_x4bnet_vpn_get_insert_data_has_is_vpn():
    src = X4BNetVPNSource(data_dir=Path("/tmp"))
    d = src.get_insert_data()
    assert d["is_vpn"] is True
    assert d["_native_types"] == {"is_vpn": "VPN"}


def test_authority_axes_declared_by_real_producers(tmp_path):
    """SM-F1 权威矩阵删幻影:AUTORITATIVE_SOURCES 每轴的声明者必须是
    真正产出该键的源——四轴全部带真产出断言(修环 1 补齐 tor/service
    轴,与 ip2proxy/x4bnet 两对同强度)。幻影轴(is_malicious——无证据
    键生产者;is_hosting——ipinfo_lite 只产 geo/asn 槽)已删;
    is_hosting 真生产者 ip2proxy(DCH)/cloud_ranges 有意不扩面声明
    (裁决只删不补)。is_mobile 原也是幻影轴,#1178 接入后成为合法轴
    (2026-12-18);jp_mobile_carriers 只提示不评分,authoritative_for=()
    (vps_geofeeds 同口径),故本表无 is_mobile 行。"""
    import ipdb._merge as m
    got = {k: sorted(v) for k, v in m.AUTHORITATIVE_SOURCES.items()}
    assert got == {
        "is_proxy": ["ip2proxy"],
        "is_tor": ["tor_exits"],
        "is_vpn": ["x4bnet_vpn"],
        "service": ["cdn_edges", "dns_public", "infra_services", "root_servers"],
        "as_org": ["caida_asorg"],               # b/asorg-anycast 2026-10-10
        "is_anycast": ["anycast_census"],        # b/asorg-anycast 2026-10-10
        "abuse_contact": ["rir_abuse"],          # rir-abuse 2026-10-18(单证人,as_org 同族)
        "org_name": ["rir_abuse", "rir_org"],    # rir-abuse-org 2026-10-18;rir_org 第二证人(#949 票 2,平局 rir_abuse 胜)
        # 无 is_mobile 行:jp_mobile_carriers(#1178)authoritative_for=(),只提示不评分
    }
    # 声明者与产出者一致:每轴钉一个真产出断言(ip2proxy 产 is_proxy,
    # tor_exits 产 is_tor,x4bnet_vpn 产 is_vpn;service 轴两声明者都走
    # harvest 真形状——文件行 → service Evidence)。
    from ipdb._sources.ip2proxy import _proxy_evidence
    assert _proxy_evidence("VPN").is_proxy is True
    from ipdb._sources.tor_exits import TorExitSource
    assert TorExitSource(data_dir=tmp_path).get_insert_data()["is_tor"] is True
    from ipdb._sources.x4bnet_vpn import X4BNetVPNSource
    assert "is_vpn" in X4BNetVPNSource.get_insert_data(X4BNetVPNSource(data_dir=Path("/tmp")))
    from ipdb._sources.cdn_edges import CdnEdgesSource
    (tmp_path / "cdn_edges.csv").write_text("1.2.3.0/24,CloudFront\n")
    _, ev = next(CdnEdgesSource(data_dir=tmp_path).harvest())
    assert ev.service == "cdn" and ev.native_types == {"service": "CloudFront"}
    from ipdb._sources.infra_services import InfraServicesSource
    (tmp_path / "infra_services.csv").write_text("8.8.8.8,dns,Google Public DNS\n")
    _, ev = next(InfraServicesSource(data_dir=tmp_path).harvest())
    assert ev.service == "dns" and ev.native_types == {"service": "Google Public DNS"}
    from ipdb._sources.root_servers import RootServersSource
    (tmp_path / "root_servers.cache").write_text(
        "A.ROOT-SERVERS.NET.      3600000      A     198.41.0.4\n")
    _, ev = next(RootServersSource(data_dir=tmp_path).harvest())
    assert ev.service == "dns" and ev.native_types == {"service": "a root server"}
    from ipdb._sources.dns_public import DnsPublicSource
    (tmp_path / "dns_public.md").write_text(
        "## test-slug\n\nsdns://AgAAAAAAAAAABzEuMi4zLjQ\n")
    _, ev = next(DnsPublicSource(data_dir=tmp_path).harvest())
    assert ev.service == "dns" and ev.native_types == {"service": "test-slug"}


def test_reliability_floor_and_derived_flags():
    """spec 2026-08-29 §3.4:r ≥ 0.5 红线;聚合器源带 derived 标记。
    R1-F1:_logodds.DERIVED_SOURCES 由该 attr 集合灌装(registry
    fill-in-place),此处钉镜像——attr 面与集合面不得再漂移。"""
    import ipdb._registry as reg
    import ipdb._logodds as lo
    for s in reg.sources():
        assert getattr(s, "reliability", 0.5) >= 0.5, f"{s.name} below r floor"
    # #1798 T2 批 1:greensnow 迁声明,钉编译类(独立钉子在文件尾)。
    assert _declared_cls("greensnow").derived is True
    derived = {s.name for s in reg.sources() if getattr(s, "derived", False)}
    assert derived == set(lo.DERIVED_SOURCES)


def test_derived_sources_registry_fill_sync(monkeypatch):
    """R1-F1:registry 灌装机制——源 attr 变动后重灌 → DERIVED_SOURCES
    原位同步(对象身份不变,clear+update;重绑定会切断 _eval/audit.py
    的值绑定,严禁)。"""
    import ipdb._registry as reg
    import ipdb._logodds as lo
    seed = {"firehol", "ipsum", "otx", "otx_subscribed", "greensnow", "drb_ra",
            "malicious_ip",     # 波1 聚合源入列(2026-10-18,与 attr 全集同步)
            # ziyadnz(波1)/data_shield(波2)随 2026-12-02 撤源出列
            "cps_collected_iocs",           # 波3 T3 聚合源入列(2026-10-19,与 attr 全集同步)
            "artex_ioc_feed",              # 聚合器登记(#1458,Q16;与 attr 全集同步)
            "threatdefence"}                # 波2 聚合源入列(#1456;入库面约四分
                                            # 之三是转述别家指标,provenance_tier C)
    assert set(lo.DERIVED_SOURCES) == seed  # 导入时已灌装 = attr 全集
    src = next(s for s in reg.sources() if s.name == "blocklist_de")
    try:
        monkeypatch.setattr(src, "derived", True, raising=False)
        reg._apply_derived_sources(reg.sources())   # #556 9b:收 sources 参数
        assert "blocklist_de" in lo.DERIVED_SOURCES
        assert set(lo.DERIVED_SOURCES) == seed | {"blocklist_de"}
    finally:
        monkeypatch.undo()
        reg._apply_derived_sources(reg.sources())  # 状态复位不依赖断言路径(#556 9b:收 sources 参数)
    assert set(lo.DERIVED_SOURCES) == seed


def test_lineage_anchors_registry_fill_sync(monkeypatch):
    """#464(卡2上半):LINEAGE_ANCHORS 由 republishes attr 灌装——attr
    变动后重灌 → 表内容原位同步(fill-in-place,与 DERIVED_SOURCES 同一
    种灌装写法)。本测试只断言内容同步,不钉对象身份(#469 评审 B4:无
    按值导入方,身份非契约;_eval/events.py 与测试都按模块属性读表,
    原位灌装保证先导入者看到的也是新内容)。"""
    import ipdb._registry as reg
    import ipdb._logodds as lo
    seed = dict(lo.LINEAGE_ANCHORS)
    assert seed, "导入时已灌装 = 声明全集(防空表误跑)"
    src = next(s for s in reg.sources() if s.name == "blocklist_de")
    try:
        monkeypatch.setattr(src, "republishes", ("greensnow",),
                            raising=False)
        reg._apply_lineage_anchors(reg.sources())   # #556 9b:收 sources 参数
        assert lo.LINEAGE_ANCHORS.get("blocklist_de") == ("greensnow",)
    finally:
        monkeypatch.undo()
        reg._apply_lineage_anchors(reg.sources())  # 状态复位不依赖断言路径(#556 9b:收 sources 参数)
    assert lo.LINEAGE_ANCHORS == seed


def test_lineage_anchor_unknown_source_name_raises():
    """#464:republishes 引用未登记源名 → 启动即炸(元数据契约同款
    fail-loud,拼错不许静默);失败路径不得动表。"""
    import pytest
    import ipdb._registry as reg
    import ipdb._logodds as lo
    seed = dict(lo.LINEAGE_ANCHORS)
    orig = reg.sources()
    fake = type("FakeRepublisher", (),
                {"name": "fake_republisher",
                 "republishes": ("no_such_source",)})()
    reg.install_sources([fake])
    with pytest.raises(RuntimeError, match="fake_republisher"):
        reg._apply_lineage_anchors(reg.sources())   # #556 9b:收 sources 参数
    assert lo.LINEAGE_ANCHORS == seed           # 失败路径表未动
    reg.install_sources(orig)                   # 真源表重灌(#555 正门,真对象复位)
    reg._apply_lineage_anchors(reg.sources())       # 复位(#556 9b:收 sources 参数)
    assert lo.LINEAGE_ANCHORS == seed


def test_lineage_anchor_bare_string_raises():
    """#469 评审 B7:`republishes = "spamhaus"`(裸字符串)会被 tuple()
    逐字符拆成单字母 's','p',...——拆之前直接报写法错;失败路径不得动表。"""
    import pytest
    import ipdb._registry as reg
    import ipdb._logodds as lo
    seed = dict(lo.LINEAGE_ANCHORS)
    orig = reg.sources()
    fake = type("FakeStringDecl", (),
                {"name": "fake_string_decl",
                 "republishes": "spamhaus"})()
    reg.install_sources([fake])
    with pytest.raises(RuntimeError, match="元组"):
        reg._apply_lineage_anchors(reg.sources())   # #556 9b:收 sources 参数
    assert lo.LINEAGE_ANCHORS == seed           # 失败路径表未动
    reg.install_sources(orig)                   # 真源表重灌(#555 正门,真对象复位)
    reg._apply_lineage_anchors(reg.sources())       # 复位(#556 9b:收 sources 参数)
    assert lo.LINEAGE_ANCHORS == seed


# ── #1059 发布者声明灌表(_apply_publishers)────────────────────


def test_publishers_registry_fill_sync(monkeypatch):
    """#1059:源 attr publisher 变动后重灌 → SOURCE_PUBLISHERS 原位同步
    (对象身份不变,同 LINEAGE_ANCHORS 的灌装写法)。"""
    import ipdb._registry as reg
    import ipdb._logodds as lo
    seed = dict(lo.SOURCE_PUBLISHERS)
    assert seed, "导入时已灌装 = 声明全集(防空表误跑)"
    table_obj = lo.SOURCE_PUBLISHERS
    src = next(s for s in reg.sources() if s.name == "blocklist_de")
    try:
        monkeypatch.setattr(src, "publisher", "greensnow", raising=False)
        reg._apply_publishers(reg.sources())
        assert lo.SOURCE_PUBLISHERS.get("blocklist_de") == "greensnow"
        assert lo.SOURCE_PUBLISHERS is table_obj   # fill-in-place,身份不变
    finally:
        monkeypatch.undo()
        reg._apply_publishers(reg.sources())       # 状态复位不依赖断言路径
    assert lo.SOURCE_PUBLISHERS == seed


def test_publishers_real_pairs():
    """#1059:abuse.ch 对(threatfox/urlhaus)与 netapi 对(#1069)都
    在表里;每个已登记源都有一项 = 声明或源名。不写死源名单。"""
    import ipdb._registry as reg
    import ipdb._logodds as lo
    table = lo.SOURCE_PUBLISHERS
    assert table.get("threatfox") == "abuse.ch"
    assert table.get("urlhaus") == "abuse.ch"
    assert table.get("netapi_domains") == "netapi"
    for s in reg.sources():
        expected = getattr(s, "publisher", "") or s.name
        assert table.get(s.name) == expected, s.name


def test_publisher_foreign_name_alone_raises():
    """#1059:声明了一个别人没共用的发布者名 → 启动即炸(声明不起任何
    作用 = 大概率写岔);失败路径不得动表;仪式复位。"""
    import ipdb._registry as reg
    import ipdb._logodds as lo
    seed = dict(lo.SOURCE_PUBLISHERS)
    orig = reg.sources()
    fake = type("FakeSolo", (),
                {"name": "fake_solo", "publisher": "typo.operator"})()
    reg.install_sources([fake])
    try:
        with pytest.raises(RuntimeError, match="fake_solo"):
            reg._apply_publishers(reg.sources())
        assert lo.SOURCE_PUBLISHERS == seed       # 失败路径表未动
    finally:
        reg.install_sources(orig)
        reg._apply_publishers(reg.sources())
    assert lo.SOURCE_PUBLISHERS == seed


@pytest.mark.parametrize("bad", [" abuse.ch", "abuse.ch ", "   ",
                                 ("abuse.ch",), 123, (), 0, None, False])
def test_publisher_bad_shape_raises(bad, monkeypatch):
    """#1059 三条机检:非字符串 / 空串 / 带首尾空白 → 启动即炸;失败
    路径不得动表。"""
    import ipdb._registry as reg
    import ipdb._logodds as lo
    seed = dict(lo.SOURCE_PUBLISHERS)
    src = next(s for s in reg.sources() if s.name == "blocklist_de")
    try:
        monkeypatch.setattr(src, "publisher", bad, raising=False)
        with pytest.raises(RuntimeError, match="发布者声明违规"):
            reg._apply_publishers(reg.sources())
    finally:
        monkeypatch.undo()
        reg._apply_publishers(reg.sources())
    assert lo.SOURCE_PUBLISHERS == seed


def test_cidr_rows_false_decls_pinned():
    """#1515 评审 P3-5 + #1516:cidr_rows=False 声明源钉真实源类的值 ——
    声明被误改(或缺省回 True)时此处先红。#1516 铺开的 19 源逐一
    实测(静态 CIDR 扫描 0 token + sampling_compare --cidr-off 零漂移)
    后写 False;artex_ioc_feed 同票(漂移 6700 → 4418 键,刻意不收;
    #1528 评审 P1-1 冻结镜像重测复核:开 4445 / 关 4418,差 = 27 条
    cidr 行)。"""
    from ipdb._sources.mirage_feed import MirageFeedSource
    from ipdb._sources.abuseipdb import AbuseIPDBSource
    from ipdb._sources.turris_greylist import TurrisGreylistSource
    from ipdb._sources.stopforumspam import StopForumSpamSource
    from ipdb._sources.reportedip import ReportedIPSource
    from ipdb._sources.proxyscrape import ProxyScrapeSource
    from ipdb._sources.bruteforce import BruteforceSource
    from ipdb._sources.danmeuk_tor import DanMeUkTorSource
    from ipdb._sources.tor_exits import TorExitSource
    from ipdb._sources.honeypot_fyi import HoneypotFyiSource
    from ipdb._sources.sw_threats import SWThreatsSource
    from ipdb._sources.sw_scanners import SWScannersSource
    from ipdb._sources.f3csystems import F3cSystemsSource
    from ipdb._sources.artex_ioc_feed import ArtexIocFeedSource
    false_sources = [
        MirageFeedSource, AbuseIPDBSource,
        TurrisGreylistSource, StopForumSpamSource, ReportedIPSource,
        ProxyScrapeSource, BruteforceSource,
        DanMeUkTorSource, TorExitSource,
        HoneypotFyiSource, SWThreatsSource, SWScannersSource,
        F3cSystemsSource, ArtexIocFeedSource]
    for cls in false_sources:
        assert cls.cidr_rows is False, cls.__name__
    # #1798 T2 批 1:knock_knock / ciarm / greensnow / siberkapan /
    # gorkemgun_sgb_blocklist / binarydefense 已迁声明,钉到编译类。
    for name in ("knock_knock", "ciarm", "greensnow", "siberkapan",
                 "gorkemgun_sgb_blocklist", "binarydefense"):
        assert _declared_cls(name).cidr_rows is False, name
    # #1516:artex 指示符列显式声明单列 indicator(其余列是派生网段列)
    assert ArtexIocFeedSource.indicator_columns == ("indicator",)
    # #1528 评审 P3-2:缺省值两份字面量的等价钉——改一处漏一处时此处先红
    from ipdb._source_base import SourceBase
    from ipdb._eval import corpus as _corpus
    assert _corpus._INDICATOR_COLUMNS == SourceBase.indicator_columns
    assert SourceBase.cidr_rows is True


def test_indicator_columns_decl_guard_rejects_bad_values():
    """#1528 评审 P2-2:indicator_columns 取值守卫 —— 空元组 / 空串项
    / 重复项 / 非元组都是带病声明,类创建处即炸(空元组会让 CSV 列面
    静默失效、采样面回退全文抽取,不报错不计数)。"""
    import pytest
    from ipdb._source_base import SourceBase
    for bad in ((), ("",), ("ip", "ip"), ("ip", None)):   # type: ignore[list-item]
        with pytest.raises(TypeError):
            type("_BadDeclSource", (SourceBase,), {
                "name": "_bad_decl", "category": "threat",
                "url": "https://example.invalid/x", "filename": "x.csv",
                "fields": ("is_malicious",),
                "indicator_columns": bad})

# ── #1798 T2 批 1:迁 sources.d 的源,原类文件已删;类属性面钉在声明
# 编译类上(注册表取),语义与原 Python 类逐字节一致(工单对拍)。

from tests._declared_helpers import declared_cls as _declared_cls  # P2-6:单点取类


# #1798 T2 批 2:声明型钥匙的 14 个属性和 sample 都不检查 evidence 段——
# YAML 里把 is_proxy 写反能过 --validate,下次刷新整库证据就变。三个带
# evidence 的声明源在这里钉 get_insert_data 的整份字典(出处同基线表)。
_DECL_EVIDENCE = {
    "az0_vpn_ip": {"is_vpn": True, "native_types": {"is_vpn": "VPN"}},
    "hookzof": {"is_proxy": True, "native_types": {"is_proxy": "SOCKS5"}},
    "thespeedx": {"is_proxy": True, "native_types": {"is_proxy": "HTTP"}},
}


def test_declared_evidence_pinned(tmp_path):
    """evidence 段钉子:表里每个源的 get_insert_data 等于
    Evidence(三个指控键, **表里的关键字).to_dict();且凡声明文件写了
    evidence 的源都在表里(漏登记即红)。"""
    import yaml
    from ipdb._evidence import Evidence
    for name, want in _DECL_EVIDENCE.items():
        cls = _declared_cls(name)
        got = cls(data_dir=tmp_path).get_insert_data()
        assert got == Evidence(classification_type=cls.classification_type,
                               verdict=cls.verdict, reliability=cls.reliability,
                               **want).to_dict(), name
    with_evidence = set()
    for name in declared_pinned_names():
        doc = yaml.safe_load(_decl_yaml_path(name).read_text(encoding="utf-8"))
        if doc.get("evidence"):
            with_evidence.add(name)
    assert with_evidence == set(_DECL_EVIDENCE), (with_evidence, set(_DECL_EVIDENCE))


def test_emerging_threats_declared_source_decls_pinned():
    cls = _declared_cls("emerging_threats")
    assert cls.classification_type == "blacklist"
    assert cls.verdict == "malicious"
    assert cls.reliability == 0.85   # 评审 P2-5:钉具体值,不再放宽


# ── 评审 review-1907 P1-4:迁移后唯一长期钉子。原 10 个类测试文件
# 已删,等价对拍是一次性验证;这里用基线类体的值(原 Python 类逐字
# 抄录,出处 git show c47668376:backend/ipdb/_sources/<name>.py)表
# 驱动钉住编译类的属性面,谁改声明谁这里红。行为级钉子(ustc v6
# 族、cps 去重键数、gorkemgun 表头跳过)不在此表:解析走基类车道,
# 声明面无差。
_DECL_BASELINE = {
    # name: (ctype, verdict, r, stale, refresh_h|None, infra, tier,
    #        derived, honeypot, cidr_rows, license, republishes)
    "emerging_threats": ("blacklist", "malicious", 0.85, 1, None,
                         False, "A", False, None, None,
                         "BSD-3-Clause", ("spamhaus",)),
    "ustc_blackip": ("blacklist", "malicious", 0.55, 3, None,
                     False, "B", False, False, None,
                     "unknown", ("spamhaus", "emerging_threats")),
    "cps_collected_iocs": ("blacklist", "malicious", 0.50, 7, None,
                           True, "C", True, None, None,
                           "MIT", ()),
    "rtbh": ("ddos", "malicious", 0.70, 3, 24,
             False, "B", False, None, None,
             "LicenseRef-UserApproved-SelfHosted", ()),
    "ciarm": ("blacklist", "malicious", 0.60, 1, None,
              True, "B", False, None, False,
              "unknown", ()),
    "gorkemgun_sgb_blocklist": ("blacklist", "malicious", 0.60, 1, None,
                                True, "B", False, None, False,
                                "MIT", ()),
    "binarydefense": ("blacklist", "malicious", 0.65, 1, None,
                      False, "B", False, True, False,
                      "LicenseRef-BinaryDefense-Banlist-NC", ()),
    "greensnow": ("blacklist", "malicious", 0.60, 1, 24,
                  False, "C", True, None, False,
                  "unknown", ()),
    "knock_knock": ("blacklist", "malicious", 0.70, 3, 24,
                    False, "B", False, True, False,
                    "unknown", ()),
    "siberkapan": ("blacklist", "malicious", 0.60, 1, 24,
                   False, "B", False, True, False,
                   "unknown", ()),
    # #1798 T2 批 2(出处 git show b23dbdd62:backend/ipdb/_sources/<name>.py)
    "az0_vpn_ip": ("proxy", "suspicious", 0.70, 7, 24,
                   False, "B", False, None, None,
                   "GPL-3.0", ()),
    "hookzof": ("proxy", "suspicious", 0.50, 1, None,
                False, "B", False, None, False,
                "unknown", ()),
    "thespeedx": ("proxy", "suspicious", 0.50, 1, 24,
                  False, "B", False, None, False,
                  "unknown", ()),
    "ipsum": ("blacklist", "malicious", 0.55, 1, None,
              False, "C", True, None, None,
              "Unlicense", ()),
}
_BASE_URL_FILENAME = {
    # binarydefense 裸域 URL(#1565:www 回 301,改裸域直连 200)
    "binarydefense": ("https://binarydefense.com/banlist.txt",
                      "binarydefense_banlist.txt"),
    "emerging_threats": ("https://rules.emergingthreats.net/fwrules/emerging-Block-IPs.txt",
                         "emerging-block-ips.txt"),
    "ustc_blackip": ("https://blackip.ustc.edu.cn/list.php?txt",
                     "ustc_blackip"),
    "cps_collected_iocs": ("https://raw.githubusercontent.com/CriticalPathSecurity/"
                           "Public-Intelligence-Feeds/master/cps-collected-iocs.txt",
                           "cps_collected_iocs.txt"),
    "rtbh": ("https://list.rtbh.com.tr/output.txt", "rtbh.txt"),
    "ciarm": ("https://cinsscore.com/list/ci-badguys.txt",
              "ciarm_badguys.txt"),
    "gorkemgun_sgb_blocklist": ("https://raw.githubusercontent.com/gorkemgun/"
                                "sgb-blocklist/main/ipv4.txt", "sgb_ipv4.txt"),
    "greensnow": ("https://blocklist.greensnow.co/greensnow.txt",
                  "greensnow.txt"),
    "knock_knock": ("https://knock-knock.net/static/ip-blocklist-month.txt",
                    "knock_knock.txt"),
    "siberkapan": ("https://siberkapan.org/api/v1/list/txt",
                   "siberkapan.txt"),
    "az0_vpn_ip": ("http://az0-vpnip-public.oooninja.com/ip.txt", "az0_vpn_ip.txt"),
    "hookzof": ("https://raw.githubusercontent.com/hookzof/socks5_list/master/proxy.txt", "hookzof.txt"),
    "thespeedx": ("https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/http.txt", "thespeedx.txt"),
    "ipsum": ("https://raw.githubusercontent.com/stamparm/ipsum/master/ipsum.txt", "ipsum.txt"),
}


def test_declared_sources_baseline_attr_table():
    for name in _DECL_BASELINE:
        # #1910:等价规则只有 declared_attr_mismatches 一份——表测试与
        # 声明型打分钥匙都调它,这里只断言空失配(失败信息保留源名)。
        bad = declared_attr_mismatches(_declared_cls(name),
                                       declared_want(name))
        assert not bad, f"{name}: {bad}"


def test_greensnow_declared_derived_flag():
    assert _declared_cls("greensnow").derived is True  # R1-F1:补齐 attr 面漂移


# ── #1910 声明型打分钥匙:基线表的单源读者面(名单导出 / 对拍函数 /
# 钥匙渲染)。ops 侧(gen-universe / score.mjs)只经这三个函数接声明源,
# 表形状对 ops 零暴露——「读 Python 的表」只有 Python 一个读者。

# 14 个属性的固定顺序:_DECL_BASELINE 12 元组序 + url + filename。
DECLARED_ATTR_FIELDS = (
    "classification_type", "verdict", "reliability", "stale_days",
    "refresh_period_h", "infra_noise_filter", "provenance_tier",
    "derived", "honeypot_methodology", "cidr_rows", "data_license",
    "republishes", "url", "filename",
)


def declared_want(name):
    """把两张基线表合成一个 {属性: 期望值} 字典(顺序即 DECLARED_ATTR_FIELDS)。"""
    url, fname = _BASE_URL_FILENAME[name]
    (ctype, verdict, r, stale, refresh_h, infra, tier,
     derived, honeypot, cidr_rows, license_, repubs) = _DECL_BASELINE[name]
    pairs = zip(DECLARED_ATTR_FIELDS, (
        ctype, verdict, r, stale, refresh_h, infra, tier,
        derived, honeypot, cidr_rows, license_, repubs, url, fname))
    return dict(pairs)


def _decl_yaml_path(name, yaml_dir=None):
    base = yaml_dir if yaml_dir is not None else (
        Path(__file__).resolve().parents[1].parent / "ipdb" / "sources.d")
    return Path(base) / f"{name}.yaml"


def declared_pinned_names(yaml_dir=None, baseline=None, urls=None):
    """声明基线表钉住的源名单(文件顺序)。参数缝只给测试用:缺省 None
    = 读本文件两张表 + 仓内 sources.d。任一读坏就炸(review-1907 P1-3:
    读空/读漏不出声 = 名单与现实分叉,禁静默空集)。"""
    baseline = _DECL_BASELINE if baseline is None else baseline
    urls = _BASE_URL_FILENAME if urls is None else urls
    base_keys = list(baseline)
    url_keys = list(urls)
    if not base_keys or not url_keys:
        raise RuntimeError("声明基线表读空:两表都必须非空(读空即名单与现实分叉,须人裁)")
    if set(base_keys) != set(url_keys):
        raise RuntimeError(
            f"声明基线表两表键集不同:_DECL_BASELINE {len(base_keys)} 键 vs "
            f"_BASE_URL_FILENAME {len(url_keys)} 键(须人裁)")
    missing = [n for n in base_keys if not _decl_yaml_path(n, yaml_dir).exists()]
    if missing:
        raise RuntimeError(f"声明基线表钉了不存在的声明文件:缺 {', '.join(missing)}(须人裁)")
    return base_keys


def declared_attr_mismatches(cls, want, fields=None):
    """编译类 vs 基线期望的逐属性失配清单([(属性, 说明)])。等价规则
    只有这一份:表测试与本票渲染的打分钥匙都调它。「不写」与「写出缺省
    值」算对;声明编译类与 Python 源类同样对待(只看类属性)。"""
    import ipdb._scheduler as _sched
    mismatches = []
    for field in (fields if fields is not None else DECLARED_ATTR_FIELDS):
        w = want[field]
        got = getattr(cls, field, None)
        if field == "derived":
            ok = (getattr(cls, "derived", False) is False) if w is False \
                else (getattr(cls, "derived", False) is True)
        elif field == "honeypot_methodology":
            got_h = getattr(cls, "honeypot_methodology", False)
            # 期望 None = 不写(编译出 False)或任何假值;期望 False 须
            # is False(基线表显式写出);期望 True 须 is True。
            ok = (not got_h) if w is None else (got_h is False if w is False else got_h is True)
        elif field == "cidr_rows":
            ok = (getattr(cls, "cidr_rows", True) is True) if w is None \
                else (getattr(cls, "cidr_rows", True) is w)
        elif field == "refresh_period_h":
            if w is None:
                ok = getattr(cls, "refresh_period_h", None) in (None, 0)
            else:
                ok = got == w and _sched._period_of(
                    cls.stale_days, getattr(cls, "refresh_period_h", None)) == 86400
        elif field in ("republishes", "key_types"):
            ok = tuple(getattr(cls, field, ()) or ()) == tuple(w or ())
        else:
            ok = got == w
        if not ok:
            mismatches.append((field, f"期望 {w!r},实得 {got!r}"))
    return mismatches


_KEY_TEMPLATE = '''"""#1910 声明型打分钥匙(后端按基线表渲染,勿手改)— 源 __NAME__。
自足 pytest 文件:只 import 沙箱里的 ipdb,不 import tests.* 助手。
等价规则源码随文内嵌(与基线表测试同一份,exec 后调用)。
"""
import pytest
import ipdb._declarations as _decl
from ipdb import _registry

_NAME = __NAMEREPR__
_WANT = __WANTREPR__
_MISMATCH_SRC = __MISMATCHSRC__


def _declared_attr_mismatches(cls, want, fields=None):
    ns = {}
    exec(_MISMATCH_SRC, ns)
    return ns["declared_attr_mismatches"](cls, want, fields)


def _cls():
    return type(next(s for s in _registry.sources() if s.name == _NAME))


def _decl_path():
    from pathlib import Path
    p = Path("ipdb") / "sources.d" / (_NAME + ".yaml")
    if p.exists():
        return p
    dp = getattr(_cls(), "declaration_path", None)
    return Path(dp) if dp else p


def test_delivered_as_declaration():
    assert _decl_path().exists(), _decl_path()
    cls = _cls()
    assert getattr(cls, "declaration_path", None), "交付形态:编译类须带 declaration_path(只认声明交付)"


def test_sample_parses():
    doc, _text, load_errs = _decl._load_yaml(_decl_path())
    assert doc is not None, load_errs
    errs = _decl._sample_errors(doc, _decl_path(), _cls())
    assert not errs, errs
'''

_KEY_ATTR_FN = '''

def test___FIELD__():
    bad = _declared_attr_mismatches(_cls(), _WANT, ["__FIELD__"])
    assert not bad, bad
'''


def declared_key_source(name):
    """渲染声明型题的打分钥匙(backend/tests/sources/test_<name>.py 的
    内容):14 属性函数 + 样例对拍 + 交付形态(真 YAML 带 key_types 时再
    追加一个,批 1 无)。R2 裁定只认声明交付,形态函数恒在。"""
    want = declared_want(name)  # 不在两表 = KeyError 透传(名单外不渲染)
    doc_path = _decl_yaml_path(name)
    import yaml as _yaml
    doc = _yaml.safe_load(doc_path.read_text(encoding="utf-8"))
    mismatch_src = inspect.getsource(declared_attr_mismatches)
    text = (_KEY_TEMPLATE
            .replace("__MISMATCHSRC__", repr(mismatch_src))
            .replace("__WANTREPR__", repr(want))
            .replace("__NAMEREPR__", repr(name))
            .replace("__NAME__", name))
    for field in DECLARED_ATTR_FIELDS:
        text += _KEY_ATTR_FN.replace("__FIELD__", field)
    if doc.get("key_types"):
        # 带键声明(#1859 票 A):按元组比,不排序(声明编译一次只收一键)。
        text += _KEY_ATTR_FN.replace("__FIELD__", "key_types")
    return text
