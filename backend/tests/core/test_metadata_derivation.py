"""迁移护栏:三个中央 dict 无论字面量还是派生,必须等于旧值快照。
spec 2026-08-28 §5.1——三处权威修正(abuseipdb/proxyscrape 清空、
ipinfo_lite 补)被此快照锁死,防回退。SM-F1(2026-10-08):权威快照
修剪——幻影轴(is_malicious/is_hosting/is_mobile)删除,真轴归真生产者。
快照缺的成员行由 `python3 scripts/check_source_counts.py --fix` 从登记表写入;
值的变化、撤源留下的行由人手改(卡 2,#2029)。"""
import ipdb._merge as m
import ipdb._registry as r

OLD_CATEGORIES = {
    "ipinfo_lite": "geo_asn", "cn_isp": "geo_asn",   # iptoasn 随 #1845 撤源出列
    "geolite_city": "geo_asn",
    "threatfox": "threat", "otx": "threat", "otx_subscribed": "threat", "spamhaus": "threat",
    "blocklist_de": "threat", "emerging_threats": "threat", "ipsum": "threat",
    "firehol": "threat", "abuseipdb": "threat", "stopforumspam": "threat",
    "binarydefense": "threat", "tweetfeed": "threat", "urlhaus": "threat",
    "ciarm": "threat", "bruteforce": "threat", "greensnow": "threat",
    "dataplane": "threat", "dshield": "threat", "f3csystems": "threat",
    "reportedip": "threat",
    "siberkapan": "threat", "turris_greylist": "threat",
    "threatcluster": "threat", "drb_ra": "threat",
    "honyport": "threat",      # 蜜罐观测查询源(#272,2026-11-02,eval_excluded)
    "artex_ioc_feed": "threat",   # #1458 接入(2026-12-19)
    "unit42_timely_iocs": "threat",  # #1805 接入(2026-12-22)
    "knock_knock": "threat", "rtbh": "threat",
    "malicious_ip": "threat",   # 波1 T2 5 片联合体(2026-10-18)
    "sw_threats": "threat",     # 波1 T3 ShadowWhisperer Threats(2026-10-18,自采策展非 derived)
    "sw_scanners": "threat",    # 波2 T1 ShadowWhisperer Scanners(2026-10-19,自采策展非 derived)
    # ziyadnz(波1)/data_shield(波2)两行随 2026-12-02 撤源出列
    "cps_collected_iocs": "threat",  # 波3 T3 CPS 自有聚合(2026-10-19,derived 聚合源)
    "ustc_blackip": "threat",   # 波4 T1 USTC 校园自保黑名单(2026-10-19,非 derived)
    "myip_ms": "threat",        # 波4 T2 myip.ms htaccess 黑名单(2026-10-19,非 derived)
    "mirage_feed": "threat",   # offseq/mirage-feed 多传感器蜜罐攻击真值(#359,2026-11-18)
    "netapi": "threat",        # NetAPI honeypot attacker feed (48-hour window, hourly; 2026-12-11)
    "netapi_domains": "threat",  # NetAPI compromised-domains feed, domain rows only (#1069, 2026-12-12)
    "phishing_database": "threat",  # Phishing.Database community phishing URLs, url+domain keys only (#1452, 2026-12-19)
    "loldrivers": "threat",    # LOLDrivers known-vulnerable/malicious driver sample hashes (#1451, 2026-12-19)
    "netlas_free_iocs": "threat",  # Netlas SSLBL cross list, C2 family labels (#1177, 2026-12-16)
    "aprensec_malware": "threat",  # Aprensec 恶意软件哈希 feed,纯键源(#1450, 2026-12-19)
    "phishunt": "threat",  # phishunt.io suspicious phishing/scam URL feed, keyed-only (#1449, 2026-12-19)
    "scanner_ranges": "threat", # SR-T1 扫描器厂商自报段(2026-10-26,MISP 66+Xpanse,非 derived)
    "cloudzy": "asset",         # 波3 T2 Cloudzy VPS 段标签(2026-10-19,asset 轴非 derived)
    "ip2proxy": "asset", "tor_exits": "asset", "x4bnet_vpn": "asset",
    "proxyscrape": "asset", "infra_services": "asset", "cdn_edges": "asset",
    "hookzof": "asset", "thespeedx": "asset",
    "nordvpn": "asset",
    "cloud_ranges": "asset",
    "dbip_city": "geo_asn",
    "sapics_user_country": "geo_asn",
    "sapics_origin_asn": "geo_asn",
    "danmeuk_tor": "asset",
    "root_servers": "asset",
    "dns_public": "asset",
    "rir_delegated": "geo_asn",
    "caida_asorg": "geo_asn",      # b/asorg-anycast 2026-10-10
    "anycast_census": "asset",    # b/asorg-anycast 2026-10-10
    "rir_abuse": "geo_asn",       # rir-abuse 2026-10-18(类 3 槽位挂 geo_asn 族)
    "rir_org": "geo_asn",         # rir-org #949 票 2(同族挂法)
    "honeypot_fyi": "threat",    # 2026-11-18 honeypot.fyi 蜜罐舰队块表(#360)
    "gorkemgun_sgb_blocklist": "threat",   # 2026-11-20 fleet lift(#366)
    "insightflare_asn_blocklist": "asset",   # 2026-11-21 fleet lift(#366)
    "az0_vpn_ip": "asset",   # 2026-11-21 fleet lift(#366)
    "metowolf_iplist": "geo_asn",   # 2026-11-21 fleet lift(#366)
    "misakaio_chnroutes2": "geo_asn",   # 2026-11-21 fleet lift(#366)
    "gaoyifan_china_operator_ip": "geo_asn",   # 2026-11-21 fleet lift(#366)
    "echelon": "threat",   # 2026-11-22 三源批(echelonlabs.co 蜜罐传感网联盟 61 标签)
    "blocklist_netua": "threat",   # 2026-11-22 三源批(blocklist.net.ua 第一方封禁清单)
    "nerd_medconf": "threat",   # 2026-11-22 三源批(CESNET NERD med_conf 聚合清单)
    "voipbl": "threat",   # 2026-11-29 voipbl.org VoIP/SIP 滥用网段名单(#642)
    "maltrail_mass_scanner": "threat",   # 2026-11-30 maltrail mass_scanner 扫描商名单(#685)
    "vps_providers": "asset",   # 2026-12-04 自建 VPS 商家 ASN 表(#824,service=vps 只提示不评分)
    "vps_geofeeds": "asset",   # 2026-12-04 21 家商家官方自报 geofeed(#829+#830,service=vps 只提示不评分)
    "ransomware_live": "threat",   # 2026-12-09 Ransomware.live TAXII 勒索团伙归属(#1017,自采策展非 derived)
    "threatbook_aiagent": "threat",   # 2026-12-10 ThreatBook Artex/CyberStrikeAI 主机情报(#1020,厂商策展非 derived)
    "offensive_agency": "threat",     # 2026-12-18 offensive.agency 暴露实例(#1350,第一手观测非 derived)
    "phishdestroy": "threat",         # PhishDestroy 社区钓鱼域名清单(#1454,2026-12-19)
    "second_edge_intel": "threat",    # 2026-12-19 Second Edge 蜜罐 fleet(#1433,第一手观测非 derived)
    "sgitf_ai_agents": "threat",      # SGITF 攻击型 AI 智能体域名清单(#1457,2026-12-19,ONYPHE 数据)
    "certsi_hashes": "threat",        # SI-CERT MISP 滚动导出恶意软件样本哈希(#1498,2026-12-20)
    "codelake": "threat",            # codelake Research 供应链恶意域名键源(#1455,blacklist / 档案 malware-distribution 无数据支撑)
    "codelake_hashes": "threat",      # codelake Research 供应链恶意 sha256 哈希面(#1806,blacklist;哈希 × blacklist 零源格第一个源)
    "malwarebazaar": "threat",        # abuse.ch MalwareBazaar 恶意软件样本哈希,纯键源(#1461,2026-12-20)
    "validin_phish_feed": "threat",   # Mikhail Kasimov 作者策展的来源混合钓鱼域名清单,纯键源(#1804,2026-12-22)
    "jp_mobile_carriers": "asset",   # #1178(2026-12-18)   # 2026-12-18 日本四大运营商移动网段(#1178,is_mobile 轴首个生产者)
    "smet_nrd": "asset",        # 2026-12-19 smet.cz 新注册域名清单,只出属性(#1460,domain_reg_date 槽首产者)
    "spamdomains": "threat",   # 2026-12-19 spam/临时邮箱域名清单(#1448,零 IP 行带键源)
    "dnsbunker_cti": "threat",  # DNSBunker CTI 广谱恶意域名清单(#1807,2026-12-22,零 IP 行带键源)
    "threatdefence": "threat",       # #1456
}
OLD_RELIABILITY = {
    "ipinfo_lite": 0.95, "cn_isp": 0.85, "geolite_city": 0.85,   # iptoasn 0.90 随 #1845 撤源出列
    "ip2proxy": 0.80, "tor_exits": 0.95, "x4bnet_vpn": 0.70, "ipsum": 0.55,
    "firehol": 0.50, "spamhaus": 0.90, "threatfox": 0.85, "blocklist_de": 0.65,
    "emerging_threats": 0.85, "otx": 0.55, "otx_subscribed": 0.6, "abuseipdb": 0.65,
    "stopforumspam": 0.60, "binarydefense": 0.65, "tweetfeed": 0.50,
    "urlhaus": 0.55, "ciarm": 0.60, "bruteforce": 0.60, "greensnow": 0.60,
    "dataplane": 0.70, "dshield": 0.70, "f3csystems": 0.60, "reportedip": 0.65,
    "proxyscrape": 0.50, "infra_services": 0.95, "cdn_edges": 0.95,
    "siberkapan": 0.60, "turris_greylist": 0.60, "threatcluster": 0.70,
    "knock_knock": 0.70, "rtbh": 0.70,
    "artex_ioc_feed": 0.6,      # #1458 接入(2026-12-19)
    "unit42_timely_iocs": 0.60,  # #1805 接入(2026-12-22);所有者 2026-12-23 裁 0.60 起步(Q4)
    "malicious_ip": 0.50,       # 波1 T2 5 片联合体(2026-10-18)
    "sw_threats": 0.55,         # 波1 T3 ShadowWhisperer Threats(2026-10-18)
    "sw_scanners": 0.55,        # 波2 T1 ShadowWhisperer Scanners(2026-10-19)
    # ziyadnz 0.55(波1)/data_shield 0.50(波2)两行随 2026-12-02 撤源出列
    "cps_collected_iocs": 0.50,  # 波3 T3 CPS 自有聚合(2026-10-19)
    "ustc_blackip": 0.55,       # 波4 T1 USTC 校园自保黑名单(2026-10-19)
    "myip_ms": 0.55,            # 波4 T2 myip.ms htaccess 黑名单(2026-10-19)
    "mirage_feed": 0.65,       # offseq/mirage-feed 多传感器蜜罐攻击真值(#359,2026-11-18;≥3 传感器≥2 网络印证,cf. reportedip 0.65)
    "netapi": 0.60,   # NetAPI honeypot attacker feed (single-operator fleet, one sensor may list; siberkapan / honeypot_fyi tier; 2026-12-11)
    "netapi_domains": 0.65,   # NetAPI 被攻陷域名清单(#1069);所有者 2026-12-11 立项时给了 0.60–0.70 范围,主会话取中:netapi IP 面 0.60 与 threatfox 0.85 之间
    "phishdestroy": 0.50,      # PhishDestroy 社区钓鱼域名清单(#1454);档案值,0.5 = 系数 0 不计票,等所有者点头
    "phishing_database": 0.5,   # Phishing.Database 众包钓鱼网址面(#1452);档案/#1011 建议 0.4,仓内 r≥0.5 硬线取地板(融合零权重,键证据照收)
    "loldrivers": 0.85,   # LOLDrivers 已知漏洞/恶意驱动样本哈希(#1451);档案建议 0.85,待人裁
    "netlas_free_iocs": 0.60,  # Netlas SSLBL 交叉清单(#1177):扫描运营方一手发布,单源无印证,介乎 sw_threats 0.55 与 mirage_feed 0.65
    "sgitf_ai_agents": 0.50,   # SGITF 攻击型 AI 智能体域名清单(#1457);裁决 Q10「低档」=地板 0.5(系数 0,不计票),等所有者点头
    "certsi_hashes": 0.9,      # SI-CERT 国家 CERT 一手导出(#1498),四声明值等所有者点头
    "codelake": 0.50,          # codelake 供应链恶意域名键源(#1455);地板:系数 0 列了但不背书,档案 0.4 会成负系数
    "codelake_hashes": 0.50,   # codelake 供应链恶意哈希面(#1806);同域名面地板口径,四声明值等所有者点头
    "malwarebazaar": 0.85,     # abuse.ch 运营方一手发布,同 threatfox 档(#1461),四声明值等所有者点头
    "validin_phish_feed": 0.60, # 作者策展的来源混合钓鱼域名清单(#1804):档案值(dossier 2026-12-21),已裁(所有者 2026-12-23,rulings-add-sources-20261223 Q4)
    "aprensec_malware": 0.70,  # Aprensec 恶意软件哈希 feed(#1450):双独立来源准入 + research 列具名归因,小型商业公司无第三方口碑(待人裁)
    "phishunt": 0.60,  # phishunt.io 自动管线 + suspicious 口径(#1449;等所有者点头)
    "scanner_ranges": 0.90,    # SR-T1 扫描器厂商自报段(2026-10-26,MISP 镜像一跳折档)
    "cloudzy": 0.90,            # 波3 T2 Cloudzy VPS 段标签(2026-10-19)
    "drb_ra": 0.50, "hookzof": 0.50, "thespeedx": 0.50,
    "honyport": 0.85,          # 蜜罐观测查询源(#272,自建直接观测无转载链)
    "nordvpn": 0.75,
    "cloud_ranges": 0.95,
    "dbip_city": 0.80,
    "sapics_user_country": 0.80,
    "sapics_origin_asn": 0.60,
    "danmeuk_tor": 0.85,
    "root_servers": 0.99,
    "dns_public": 0.90,
    "rir_delegated": 0.99,
    "caida_asorg": 0.8,            # b/asorg-anycast 2026-10-10
    "anycast_census": 0.9,         # b/asorg-anycast 2026-10-10
    "rir_abuse": 0.85,             # rir-abuse 2026-10-18(占位 role 实测在)
    "rir_org": 0.85,               # rir-org #949 票 2(同一份登记文本的原样转录)
    "honeypot_fyi": 0.60,         # 2026-11-18 sensor-sourced 蜜罐舰队(#360,siberkapan 同档)
    "gorkemgun_sgb_blocklist": 0.6,   # 2026-11-20 fleet lift(#366)
    "insightflare_asn_blocklist": 0.85,   # 2026-11-21 fleet lift(#366)
    "az0_vpn_ip": 0.7,   # 2026-11-21 fleet lift(#366)
    "metowolf_iplist": 0.75,   # 2026-11-21 fleet lift(#366)
    "misakaio_chnroutes2": 0.85,   # 2026-11-21 fleet lift(#366)
    "gaoyifan_china_operator_ip": 0.85,   # 2026-11-21 fleet lift(#366)
    "echelon": 0.70,   # 2026-11-22 三源批(第一方传感网;连接尝试类混 VPN 出口噪音)
    "blocklist_netua": 0.70,   # 2026-11-22 三源批(社区第一方基础设施封禁)
    "nerd_medconf": 0.60,   # 2026-11-22 三源批(计算型聚合源,rep 并 DShield/OTX/黑名单回声面)
    "voipbl": 0.60,   # 2026-11-29 voipbl.org 社区传感器暴破名单(bruteforce/f3csystems/turris_greylist 同档,#642)
    "maltrail_mass_scanner": 0.60,   # 2026-11-30 第三方人工策展扫描商名单(sw_scanners 与 dshield 之间档,#685)
    "vps_providers": 0.80,   # 2026-12-04 自建表,数据来自公开注册库 RIPEstat holder(#824)
    "vps_geofeeds": 0.90,   # 2026-12-04 商家官方自发布,比云厂商 0.95 低一档(#829)
    "ransomware_live": 0.70,   # 2026-12-09 人工策展团伙归属清单,无发布者置信度字段(#1017,dshield/dataplane/echelon 同档;接入关后校准)
    "threatbook_aiagent": 0.60,   # 2026-12-10 厂商每日策展表,发布者自述命中不等于在攻击(#1020,gorkemgun_sgb_blocklist 同档;接入关后校准)
    "offensive_agency": 0.70,     # 2026-12-18 ONYPHE 扫描一手观测,confirmed 档(#1350;probable 行按 #1349 开关以行内 0.55 融合)
    "second_edge_intel": 0.60,    # 2026-12-19 独立蜜罐 fleet(#1433;下限值 0.60,先例 honeypot_fyi / netapi 同款单运营方蜜罐,fleet 规模未披露)
    "jp_mobile_carriers": 0.85,   # 2026-12-18 docomo/au 官方清单;softbank 旧值维持;rakuten ASN 归属有误检风险(#1178 定稿)
    "smet_nrd": 0.85,           # 2026-12-19 资产源先例档(design.md §7-10 推荐;属性不计分,只影响展示,#1460 待所有者点头)
    "spamdomains": 0.5,   # 2026-12-19 社区清单建议值,等所有者点头(#1448)
    "dnsbunker_cti": 0.5,  # 2026-12-23 所有者裁决(rulings-add-sources-20261223 Q4,观察期三轮;档案 0.6 作废)
    "threatdefence": 0.5,            # #1456 地板
}
OLD_AUTHORITATIVE = {
    "is_proxy": ["ip2proxy"], "is_tor": ["tor_exits"], "is_vpn": ["x4bnet_vpn"],
    "service": ["infra_services", "cdn_edges", "root_servers", "dns_public"],
    "as_org": ["caida_asorg"], "is_anycast": ["anycast_census"],  # b/asorg-anycast 2026-10-10
    "abuse_contact": ["rir_abuse"],   # rir-abuse 2026-10-18
    "org_name": ["rir_abuse", "rir_org"],  # rir-abuse-org 2026-10-18;rir_org #949 票 2
    # jp_mobile_carriers(#1178)只提示不评分,authoritative_for=()——无权威声明,本表无 is_mobile 行
}
# SM-F1 删除的幻影轴:is_malicious(threatfox/emerging_threats/spamhaus
# 声明但无证据键生产者)、is_hosting(ipinfo_lite 声明但只产
# geo/asn 槽;is_hosting 真生产者 ip2proxy/cloud_ranges 有意不扩面)。
# is_mobile 原在本表(同因,ipinfo_lite 声明),#1178 接入后成为合法轴
# (2026-12-18)出表;jp_mobile_carriers 本身不声明权威(地区源只提示,
# authoritative_for=(),vps_geofeeds 同口径)。
_PHANTOM_AXES = ("is_malicious", "is_hosting")

def test_categories_match_snapshot():
    # 71 = sblam 撤源(#402,2026-11-22)后实测 len(SOURCE_CATEGORIES)(72 = 三源批入册后口径)
    live = dict(r.SOURCE_CATEGORIES)
    assert live == OLD_CATEGORIES

def test_reliability_match_snapshot():
    # 公开源快照全等锁死(73 源口径,sblam 撤源 #402 后 69、#823 三家 geofeed 后 72,#829 vps_geofeeds 后 73)
    live = dict(m.SOURCE_RELIABILITY)
    assert live == OLD_RELIABILITY

def test_authoritative_match_snapshot():
    got = {k: sorted(v) for k, v in m.AUTHORITATIVE_SOURCES.items()}
    want = {k: sorted(v) for k, v in OLD_AUTHORITATIVE.items()}
    assert got == want
    for axis in _PHANTOM_AXES:     # SM-F1:幻影轴永久禁入(独立于快照逐位比对)
        assert axis not in got, f"phantom authority axis {axis!r} resurrected"

def test_reexport_identity():
    import ipdb
    assert ipdb.SOURCE_RELIABILITY is m.SOURCE_RELIABILITY
    assert ipdb.AUTHORITATIVE_SOURCES is m.AUTHORITATIVE_SOURCES
