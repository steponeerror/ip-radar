# backend/test_eval_config.py
from ipdb._eval import config

def test_thresholds_present_and_typed():
    assert config.THRESHOLDS["MC"] == 0.02
    assert config.THRESHOLDS["CG"] == 5
    assert config.THRESHOLDS["conflict"] == 3
    assert config.THRESHOLDS["fp"] == 0.05
    assert config.THRESHOLDS["other"] == 0.50

def test_n_floor_and_oc_threshold():
    assert config.N_FLOOR == 20
    assert config.OC_SUSPICION == 0.70

def test_lineage_clusters_cover_derived_sources():
    # LINEAGE_CLUSTERS（模型事件层/告警过滤的声明谱系）与生产
    # DERIVED_SOURCES 一致；计数器已改用生产 dedup_lineage(D5/B3)。
    from ipdb._logodds import DERIVED_SOURCES
    for s in DERIVED_SOURCES:
        assert config.LINEAGE_CLUSTERS.get(s), f"{s} missing from LINEAGE_CLUSTERS"


def test_republishes_closure_covers_production_anchors():
    """#464 卡2上半一致性钉:生产 LINEAGE_ANCHORS(registry 按
    republishes 类属性灌装)与评测转载闭包同面。真钉漂移的是下面的
    == 冻结断言(新增/删除/改名任何一条声明即红);其后的闭包遍历对
    同一张表近乎恒真,仅作语义示意保留(#469 评审 B4)。预期声明面按
    2026-11-26 生产镜像全库扫描冻结(归档 docs/reports/2026-11-26-
    arch-r4-landing/#451-卡2-转载关系/verify/scan_step3.json
    pairs_contained,A5:曾为 untracked 本地件 dev/arch-r4-scan/,已归档
    文档仓;firehol→greensnow 沿 grill Q2 2026-10-11 判例,两组实测
    数字与口径见 firehol.py 类注)。"""
    import ipdb._logodds as lo
    from ipdb._eval.events import same_republish_chain
    expected = {
        "emerging_threats": ("spamhaus",),
        "ustc_blackip": ("spamhaus", "emerging_threats"),
        "x4bnet_vpn": ("protonvpn",),
        "danmeuk_tor": ("tor_exits",),
        "firehol": ("greensnow", "spamhaus", "emerging_threats",
                    "ustc_blackip"),
        "ziyadnz": ("ciarm", "spamhaus", "ipsum", "emerging_threats",
                    "gorkemgun_sgb_blocklist"),
        # #641(2026-11-29):整份照搬 CINS Army;#662(2026-11-30)补 spamhaus
        # (DROP 行单标签逐条精确相等)与 ipsum(「Stamparm IPsum」标签行逐条
        # 相等);读数 docs/reports/2026-11-29-add-sources/662-ziyadnz-转载
        # 关系/fact-pack.md §3。#687(2026-11-30)补 gorkemgun_sgb_blocklist:
        # 「SGB (Turkiye)」标签行 10,000(每来源上限 1 万)与 sgb_ipv4.txt
        # 逐条精确相等 100%;读数 docs/reports/2026-11-30-add-sources-mw/
        # usom/fact-pack.md。#665(2026-12-01)补 emerging_threats(#662 曾裁
        # 不声明,标签归属无据;改按直接条目级包含读数 1,752/1,774 =
        # 98.76% ≥95% 声明线,主人裁;读数 docs/reports/2026-11-29-
        # add-sources/665-firehol-republish/fact-pack.md §5)。firehol
        # 同票扩四锚:level1 对链并集面库内覆盖 92.31%,计分模拟与回放门
        # 改前改后读数逐位不变(同上 fact-pack §3/§4),声明只动评测
        # 独立性。
        # #685(2026-11-30):maltrail_mass_scanner 名单 19,200 条里 5,453 条
        # (28.4%)落在 scanner_ranges 自报段内,censys 等块的出处行直接
        # 指向 MISP censys-scanning 列表(设计读数 2026-11-30,主会话
        # 代裁可否决);逐地址生效:同地址 scanner_ranges 在场时本源当
        # 回声不投票。
        "maltrail_mass_scanner": ("scanner_ranges",),
    }
    assert lo.LINEAGE_ANCHORS == expected     # 声明面冻结(mutation ① 钉)
    for target, anchors in lo.LINEAGE_ANCHORS.items():
        for a in anchors:
            assert same_republish_chain(target, a), (target, a)
    # 不同链之间仍独立(闭包不把所有声明并成一簇)
    assert not same_republish_chain("spamhaus", "greensnow")
    assert not same_republish_chain("protonvpn", "tor_exits")

def test_warninglists_are_ip_relevant_only():
    # provider substrings (cloud/CDN + public DNS); no domain/top-site patterns.
    for name in ["amazon aws", "azure", "gcp", "cloudflare", "fastly", "akamai",
                 "ipv4 public dns"]:
        assert name in config.IP_WARNINGLISTS
