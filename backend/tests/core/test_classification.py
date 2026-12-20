# 逐源映射自 #409(2026-11-22)住在各自源 module——import 点随迁,
# 断言体零改动(行为不变式:同输入同标签)。
from ipdb._classification import CLASSIFICATION_TYPES, normalize
from ipdb._sources.threatfox import THREATFOX_MAP
from ipdb._sources.ip2proxy import PROXY_MAP
from ipdb._sources.blocklist_de import BLOCKLIST_DE_MAP
from ipdb._sources.urlhaus import URLHAUS_MAP, URLHAUS_THREAT_MAP
from ipdb._sources.tweetfeed import TWEETFEED_MAP
from ipdb._sources.reportedip import REPORTEDIP_MAP


def test_known_maps_into_vocab():
    assert normalize("botnet_cc", THREATFOX_MAP) == "c2-server"
    assert normalize("payload_delivery", THREATFOX_MAP) == "malware-distribution"


def test_unknown_maps_to_other():
    # Controlled vocab: no clear mapping -> "other" (NOT raw passthrough).
    # "other" is a corroboration-axis bucket, not a per-source native value.
    assert normalize("nonsense", THREATFOX_MAP) == "other"
    assert normalize("???", {}) == "other"


def test_empty_input_maps_to_other():
    assert normalize("", {}) == "other"
    assert normalize(None, {}) == "other"


def test_bad_mapping_target_falls_to_other():
    # A mapping whose target is not in the vocab falls to "other", not the bad value.
    bad_map = {"x": "not-a-real-type"}
    assert normalize("x", bad_map) == "other"


def test_case_and_whitespace_tolerant():
    assert normalize("  Botnet_CC ", THREATFOX_MAP) == "c2-server"


def test_proxy_map_empty_all_types_abstain():
    # ADR 0001 (2026-10-12, grill Q1):ip2proxy 全量资产弃权,PROXY_MAP
    # 清空为回归绊线 —— 若有人把 proxy_type 重新接回 normalize(),四型
    # 一律落 "other" 且绊线告警,绝不静默恢复 "proxy"/"tor" 指控
    # (同 SM-F2 DCH 判例:unmapped types must ring, no per-key exemption)。
    assert PROXY_MAP == {}
    for pt in ("DCH", "VPN", "PUB", "TOR"):
        assert normalize(pt, PROXY_MAP) == "other"


def test_unmapped_key_warns_once(caplog):
    """绊线(2026-09-05 IntelMQ 审计):上游新增原生值(如 reportedip 59+、
    dataplane 新信号名)落 other 前,按 (map,key) 进程级去重告警一次——
    上游漂移在日志可见;显式映射到 other(REPORTEDIP "28")不告警。"""
    import logging as _logging
    with caplog.at_level(_logging.WARNING, logger="ipdb._classification"):
        assert normalize("future-code-99", REPORTEDIP_MAP) == "other"
        assert normalize("future-code-99", REPORTEDIP_MAP) == "other"  # 去重
        assert normalize("28", REPORTEDIP_MAP) == "other"              # 显式 other
    unmapped = [r for r in caplog.records if "unmapped" in r.message]
    assert len(unmapped) == 1


def test_vocab_infected_system_replaces_botnet():
    """P1(2026-09-05 IntelMQ 审计):botnet 是项目方言类型,RSIT/IntelMQ
    官方为 infected-system(harmonization 自动迁移 botnet drone/ransomware
    → infected-system)。方言清理:词表换型,botnet 不得回流。"""
    assert "infected-system" in CLASSIFICATION_TYPES
    assert "botnet" not in CLASSIFICATION_TYPES


def test_botnet_emitters_migrated_to_infected_system():
    """P1 迁移的四张图全部改指 infected-system(botnet drone 语义:
    被恶意软件感染的主机,非 C2 本身)。"""
    assert BLOCKLIST_DE_MAP["ircbot"] == "infected-system"
    assert URLHAUS_MAP["mirai"] == "infected-system"
    assert URLHAUS_MAP["mozi"] == "infected-system"
    assert URLHAUS_MAP["hajime"] == "infected-system"
    assert TWEETFEED_MAP["#botnet"] == "infected-system"
    assert TWEETFEED_MAP["#mirai"] == "infected-system"
    assert TWEETFEED_MAP["#mozi"] == "infected-system"
    assert REPORTEDIP_MAP["23"] == "infected-system"
    # 词表成员资格随之成立(normalize 走 vocab 校验)
    assert normalize("ircbot", BLOCKLIST_DE_MAP) == "infected-system"


class TestBlocklistDeMapFilenameLevel:
    def test_brute_force_lists(self):
        for name in ("ssh", "bruteforcelogin", "ftp", "imap", "sip", "mail"):
            assert BLOCKLIST_DE_MAP[name] == "brute-force"

    def test_spam_botnet_scanner(self):
        # 2026-09-05 修正:bots = IRC/论坛/wiki 灌水(上游原文)→ spam;
        # mail = attacks on Mail/Postfix(攻击者)→ brute-force(上方)
        assert BLOCKLIST_DE_MAP["bots"] == "spam"
        # P1 2026-09-05:ircbot(IRC bot 受害主机)迁官方型 infected-system
        assert BLOCKLIST_DE_MAP["ircbot"] == "infected-system"
        assert BLOCKLIST_DE_MAP["apache"] == "scanner"

    def test_fallback_lists_absent(self):
        # strongips / all 无类型信息，不进表，由源代码兜底 blacklist
        assert "strongips" not in BLOCKLIST_DE_MAP
        assert "all" not in BLOCKLIST_DE_MAP


class TestUrlhausThreatMap:
    def test_credential_phishing_maps(self):
        assert URLHAUS_THREAT_MAP["credential_phishing"] == "phishing"

    def test_malware_download_absent(self):
        # malware_download 本身无可映射值，走 tags 兜底（spec 决策）
        assert "malware_download" not in URLHAUS_THREAT_MAP



class Test1565TagMappingRound:
    """#1565 归类轮(2026-12-20 所有者裁「按事实包推荐」;facts-1565 §3):
    代表键钉落点;刻意维持不映射的族钉缺席(词表对照锚 = RSIT/IntelMQ
    子集,无 actor 域;scam≠phishing 口径不放宽;平台类不决定分类)。
    tweetfeed reliability=0.50 → 系数恒 0,映射轮分数零变化(facts-1565 §5)。"""

    def test_tweetfeed_new_keys(self):
        assert TWEETFEED_MAP["#ransomware"] == "c2-server"   # #1307 家族塌到基础设施角色
        assert TWEETFEED_MAP["#infostealer"] == "c2-server"
        assert TWEETFEED_MAP["#njrat"] == "c2-server"
        assert TWEETFEED_MAP["#clickfix"] == "phishing"
        assert TWEETFEED_MAP["#log4shell"] == "exploit"
        assert TWEETFEED_MAP["#opendir"] == "misconfiguration"
        assert TWEETFEED_MAP["#trojan"] == "malware"
        assert TWEETFEED_MAP["#magecart"] == "infected-system"

    def test_deliberately_unmapped_stay_absent(self):
        for tag in ("#kimsuky", "#dprk", "#apt", "#lazarus",     # 行为体归属类
                    "#scam", "#cryptoscam", "#malvertising",     # scam 宽口径族
                    "#booking", "#android"):                     # 平台类
            assert tag not in TWEETFEED_MAP, tag

    def test_urlhaus_malware_download_known_unmapped(self):
        from ipdb._sources.urlhaus import URLHAUS_KNOWN_UNMAPPED
        # 免计名单只含 threat 列已知不映射值;不进 URLHAUS_THREAT_MAP
        # (threat 优先于 tags,显式映射会把 mirai 行掀回 malware-distribution)
        assert "malware_download" in URLHAUS_KNOWN_UNMAPPED
        assert "malware_download" not in URLHAUS_THREAT_MAP
