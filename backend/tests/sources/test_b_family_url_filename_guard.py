"""#253 B 家族 url/filename 非空护栏(metadata_problems 发现期 raise 通道)。

源底座上收(#248/#250,ADR 0014)把 IpListSource 裸注解(漏定义 __init__
即 AttributeError)换成 SourceBase 空串默认——漏定义 filename 从「启动即
炸」退化为「静默空路径」(空路径 = data 目录本身)。本组测试钉住还原后的
闸:合成坏子类发现期即拒,有意空串源显式豁免。2026-10-31 裁决:B1(仅
B 家族)+ E1(显式 url_exempt 标记);A 家族不查(票面口径,新增保护另开票)。
"""
from pathlib import Path

from ipdb._source_base import Source
from ipdb._sources._base import CsvSource, IpListSource
from ipdb._validate import metadata_problems


def _probs(cls, data_dir: Path | None = None):
    """实例化后跑发现期同一检查函数(registry._discover_sources 调用面)。"""
    return metadata_problems(cls(data_dir=data_dir or Path("/tmp")))


class _MissingFilename(IpListSource):
    name = "bad_no_filename"
    url = "https://example.com/list.txt"
    fields = ("is_malicious",)
    # filename 漏定义 → 继承 SourceBase 空串默认(#250 弱化场景本体)


class _EmptyUrlNoExempt(IpListSource):
    name = "bad_no_url"
    filename = "bad_no_url.txt"
    fields = ("is_malicious",)
    # url 漏定义 → 空串走家族默认 download() 必坏


class _WhitespaceUrl(IpListSource):
    name = "bad_ws_url"
    url = "   "
    filename = "bad_ws_url.txt"
    fields = ("is_malicious",)


class _UrlExemptB(IpListSource):
    name = "ok_exempt"
    url = ""
    filename = "ok_exempt.txt"
    fields = ("is_malicious",)
    url_exempt = True


class _GoodB(IpListSource):
    name = "ok_b"
    url = "https://example.com/l.txt"
    filename = "l.txt"
    fields = ("is_malicious",)


class _CsvMissingFilename(CsvSource):
    name = "bad_csv_no_filename"
    url = "https://example.com/x.csv"
    fields = ("is_malicious",)


class _BareA(Source):
    """A 家族不查(裁决 B1):url/filename 全空也不报——钉住门控面。"""

    name = "bare_a"
    fields = ("is_malicious",)

    def harvest(self):  # Source 抽象钩子,实例化不触发
        yield from ()


def test_missing_filename_rejected():
    """#250 弱化场景本体:漏定义 filename 的合成坏子类被拒。"""
    probs = _probs(_MissingFilename)
    assert any("filename is empty" in p for p in probs), probs


def test_empty_url_without_exempt_rejected():
    probs = _probs(_EmptyUrlNoExempt)
    assert any("url is empty" in p for p in probs), probs


def test_whitespace_url_rejected():
    """空白串非空壳:url='   ' 与漏定义同罪(strip 后校验)。"""
    probs = _probs(_WhitespaceUrl)
    assert any("url is empty" in p for p in probs), probs


def test_url_exempt_marker_and_good_source_pass():
    assert _probs(_UrlExemptB) == []
    assert _probs(_GoodB) == []


def test_csvsource_family_gated_too():
    """CsvSource 经 IpListSource 继承命中门控(isinstance 家族面)。"""
    assert any("filename is empty" in p for p in _probs(_CsvMissingFilename))


def test_a_family_not_checked():
    """裁决 B1 钉面:A 家族(及 duck-type 桩)不进本护栏。"""
    assert _probs(_BareA) == []


def test_real_exempted_sources_clean(tmp_path: Path):
    """现役两个有意空串 B 家族源(firehol/blocklist_de)豁免后零问题。"""
    from ipdb._sources.firehol import FireholBlocklistSource
    from ipdb._sources.blocklist_de import BlocklistDeSource
    assert FireholBlocklistSource.url_exempt is True
    assert BlocklistDeSource.url_exempt is True
    assert metadata_problems(FireholBlocklistSource(data_dir=tmp_path)) == []
    assert metadata_problems(BlocklistDeSource(data_dir=tmp_path)) == []


def test_discovery_smoke_all_real_sources(tmp_path: Path):
    """89 源真实发现冒烟:护栏对现役 roster 零误伤（发现期 raise 即本测红）。"""
    import ipdb._registry as reg
    sources = reg._discover_sources(tmp_path)
    names = {s.name for s in sources}
    assert len(sources) == 99          # 本票时点 roster;增删源时同步(2026-12-24 validin_phish_feed 接入 98→99 #1804(并 master 后基于 #1845 后的 roster);2026-12-23 撤源 iptoasn 99→98 #1845,上游停更由 sapics_origin_asn 替代;2026-12-23 dnsbunker_cti 接入 98→99 #1807,基于 #1805/#1803 后的 master 合并树;2026-12-23 unit42_timely_iocs 接入 97→98 #1805,基于 #1816 sapics 后的 master;2026-12-22 sapics_origin_asn 接入 96→97 #1803,基于 #1806/#1768 后的 master;2026-12-22 codelake_hashes 接入 95→96 #1806;2026-12-22 撤源 protonvpn 96→95 #1768,上游镜像停更;2026-12-20 malwarebazaar 接入 95→96 #1461;2026-12-20 codelake 接入 94→95 #1455;2026-12-20 phishdestroy 接入 93→94 #1502;2026-12-20 second_edge_intel 接入 91→92 #1433;2026-12-20 certsi_hashes 接入 92→93 #1498;2026-12-20 sgitf_ai_agents 接入 90→91 #1457;2026-12-20 artex_ioc_feed 接入 89→90 #1458;2026-12-19 threatdefence 接入 88→89 #1456;2026-12-19 smet_nrd 接入 87→88 #1460;2026-12-19 phishing_database 接入 86→87 #1452;2026-12-19 aprensec_malware 接入 85→86 #1450;2026-12-19 phishunt 接入 84→85 #1449;2026-12-19 spamdomains 接入 83→84 #1448;2026-12-19 loldrivers 接入 82→83 #1451;2026-12-18 sapics_user_country 接入 81→82 #1355;2026-12-18 jp_mobile_carriers 接入 80→81 #1178;2026-12-18 offensive_agency 接入 79→80 #1350;2026-12-16 netlas_free_iocs 接入 78→79 #1177;2026-12-12 netapi_domains 接入 77→78 #1069;2026-12-10 threatbook_aiagent 接入 76→77 #1020;2026-12-11 netapi 接入 75→76 #1039;2026-12-09 ransomware_live 接入 74→75 #1017;2026-12-07 rir_org 接入 73→74 #949;2026-12-04 vps_geofeeds 13 家商家官方 geofeed 接入 72→73 #829;2026-12-04 vps_providers 自建表接入 71→72 #824;2026-12-02 撤源 data_shield/ziyadnz 73→71,净影响评估 #18;2026-11-30 maltrail_mass_scanner 接入 72→73 #685;2026-11-29 voipbl #642 接入 71→72;2026-11-22 撤源 sblam 72→71,上游 410 全站 #402;2026-11-22 三源批 echelon/blocklist_netua/nerd_medconf 接入 69→72;前史:2026-11-18 mirage_feed #359 + honeypot_fyi #360 接入 61→63 + 2026-11-20 fleet #366 lift gorkemgun_sgb_blocklist 接入 63→64 + 2026-11-21 fleet #366 lift insightflare_asn_blocklist 接入 64→65 + 2026-11-21 fleet #366 lift az0_vpn_ip 接入 65→66 + 2026-11-21 fleet #366 lift metowolf_iplist 接入 66→67 + 2026-11-21 fleet #366 lift misakaio_chnroutes2 接入 67→68 + 2026-11-21 fleet #366 lift gaoyifan_china_operator_ip 接入 68→69)


    assert {"firehol", "blocklist_de", "malicious_ip", "urlhaus"} <= names
    for s in sources:
        assert metadata_problems(s) == [], s.name
