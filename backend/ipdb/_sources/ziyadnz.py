"""ziyadnz threat-intel-ip-feeds — CsvSource subclass (aggregated threat feed).

ziyadnz/threat-intel-ip-feeds (GitHub) aggregates ~10 public sources (RTBH
Turkiye / Spamhaus DROP / AbuseIPDB / Stamparm IPsum / CINS Army / SGB …)
into a daily per-IP CSV that keeps per-row lineage: pipe-joined ``sources``,
a ``source_count``, the feed's 0-100 ``confidence``, a raw ``category``, and
first/last-seen (regenerated daily — all rows share the publish instant;
stored verbatim as-is, first_seen feeds decay, semantics recorded not judged).

Measured 2026-10-18 (eval probe, seed 20261018): 120,510 keys, exclusive rate
44.7% (134/300 vs pool, control 20/20) — above the 25% gate; dossier
docs/research/2026-10-18-blocklist-sweep.md. GPL-3.0 feed, owner sign-off on
file (dossier row: 已签核).

All rows are aggregated malicious-IP accusations → a single ``blacklist``
classification (ipsum/knock_knock twin precedent; Convention 2: no force-fit —
raw categories survive verbatim in ``native_categories``).
"""
from ._base import CsvSource


class ZiyadnzSource(CsvSource):
    name = "ziyadnz"
    category = "threat"
    url = ("https://raw.githubusercontent.com/ziyadnz/threat-intel-ip-feeds/"
           "master/output/blacklist.csv")
    filename = "ziyadnz.csv"
    fields = ("is_malicious",)
    classification_type = "blacklist"
    verdict = "malicious"
    stale_days = 2                       # daily regen; 2d silence = feed dead
    reliability = 0.55                   # aggregated multi-party accusations (brief 2026-10-18)
    derived = True                       # 聚合器:谱系去重用(registry derived-set,ipsum 同款)
    provenance_tier = "C"                # C=聚合派生(S21)
    authoritative_for = ()               # corroboration only (SM-F1)
    # 载入期排除 infra_services curated 集(issue #183/ADR 0008 事故整改:
    # 2026-10-24 114.114.114.114 与 cps 互证假印证惡意55;数据文件零改写,
    # 关 IP_RADAR_INFRA_NOISE_FILTER 重建即复原)。
    # 转载声明:ziyadnz 整份收录 CINS Army(ci-badguys.txt = 本仓源 ciarm)。
    # 读数:本地 backend/data/ziyadnz.csv 2026-10-25 快照(123,279 行)里
    # sources 列含 "CINS Army" 的行恰好 15,000 行,与 CINS 名单固定行数相同
    # ——整份照搬。口径:逐行 sources 标签,不是同场共现率(本地件不入库;
    # 行内 first_seen 是 2026-10-18,「10-25」是下载日)。另一条归档读数:
    # 2026-11-26 生产镜像扫描 ciarm 的 15,000 行里 12,793 行(85.3%)在
    # ziyadnz(文档仓 #451-卡2-转载关系/verify/scan_step3_summary.txt)。
    # 效果:生产计分不变(本源 derived,ciarm 非派生 r 更高,在场即剔);
    # 评测侧 ciarm × ziyadnz 不再算独立印证;共识份额试算腿(consensus_
    # share)的分组是跨边传递的,ciarm 会经本源并进 aggregated-threat 组。
    # 执法位置 = _registry.
    # _apply_lineage_anchors(#464);评测判式 _eval/events.py 转载链。
    # 转载声明(续,#662,2026-11-30):再补 spamhaus 与 ipsum,口径同上
    # (逐行 sources 标签,非同场共现率;读数与分母
    # docs/reports/2026-11-29-add-sources/662-ziyadnz-转载关系/fact-pack.md
    # §2/§3,两份快照 .eval-gate-mirror 2026-10-18 与 .eval-prod-data
    # 2026-11 下旬,结论跨快照一致):
    # - spamhaus:带「Spamhaus DROP」标签的行与 drop.txt 单标签逐条精确
    #   相等——gate 1,691/1,691 = 100%;prod 1,735/1,751(多出的 16 条是
    #   上游已删、保留窗里的旧段,如 138.249.120.0/24);文件条目级包含
    #   gate 1,692/1,692 = 100%、prod 1,736/1,737 = 99.94%。
    # - ipsum(两句话、两套分母,事实包 §3.3):带「Stamparm IPsum」标签
    #   的行与 ipsum.txt 条目精确相等——gate 34,476/34,476 = 100%,
    #   prod 38,009/39,324 = 96.6%;本仓存库口径(count≥3)的 ipsum 条目
    #   落在 ziyadnz 里的——gate 19,786/19,786、prod 16,850/17,537 =
    #   96.09%。全量条目级只有约一半,声明面只覆盖存库口径的重叠。
    # - emerging_threats:#662 曾裁不声明(自标「Emerging Threats」标签行
    #   与本仓 ET 名单条目级零交集,gate 497 行精确相等 0 条,标签指哪个
    #   上游流仓内无据;当时按兄弟不同链靠 OC 线兜,留可疑对披露面)。
    #   #665(2026-12-01,主人裁)推翻改声明:直接条目级包含读数不看
    #   标签归属——五源两两矩阵唯一「未声明且条目级 ≥95%」的新对
    #   ziyadnz ⊇ emerging_threats = 1,752/1,774 = 98.76%(地址级
    #   99.99%;重叠内容即 DROP 同批网段,与 #662 事实包 §3.2 读数一致——
    #   那份快照 ET 1,777 条里 1,738 条本是 DROP,本票快照 ET
    #   1,774 条);读数与口径
    #   docs/reports/2026-11-29-add-sources/665-firehol-republish/
    #   fact-pack.md §5。声明后 same_republish_chain("ziyadnz",
    #   "emerging_threats") 真表值翻 True(test_eval_events.py 同步
    #   翻钉),评测侧两源不再算独立、可疑对披露改记已声明回声。
    #   效果:生产计分不变——结构论证,本票未单独实测:本源 derived、
    #   ET 非派生且 r 更高(0.85),ET 在场时派生剔除先剔本源票,锚边
    #   是冗余保险(同 ciarm / spamhaus / gorkemgun 三条);事实包 §3.2/§4
    #   的改前改后读数只盖 firehol 半边(模拟场景其余声明面不动)。
    # 转载声明(续三,#687/MW-C,2026-11-30):补 gorkemgun_sgb_blocklist,
    # 口径同上(逐行 sources 标签,非同场共现率;事实包
    # docs/reports/2026-11-30-add-sources-mw/usom/fact-pack.md):
    # - 带「SGB (Turkiye)」标签的行恰好 10,000(ziyadnz 每来源上限 1 万,
    #   整数即撞限,同 #641 的 15,000 形状),与镜像快照 sgb_ipv4.txt
    #   (.eval-prod-data 2026-11-25,16,583 条)逐条精确相等
    #   10,000/10,000 = 100%(≥98% 声明线);唯一来源 SGB 的 9,647 行也
    #   100% 精确相等。方向与 #641/#662 不同:非整份照搬,是按来源标签
    #   收录、封顶 1 万,gorkemgun 被覆盖 60.30%(10,000/16,583)。
    #   gorkemgun 无逐行类别,对照只在条目恒等面(type 列全 ipv4;
    #   category 是 ziyadnz 自家分类法,不与整份 blacklist 对表)。
    #   效果:生产计分不变(本源 derived、gorkemgun 非派生且 r 更高,同场时
    #   派生剔除先剔本源票,锚边是冗余保险,同 ciarm / spamhaus 两条);
    #   评测侧两源不再算独立印证、共识份额并组。
    republishes = ("ciarm", "spamhaus", "ipsum", "emerging_threats",
                   "gorkemgun_sgb_blocklist")   # #641/#662/#665/#687(2026-11-29~12-01)
    infra_noise_filter = True
    skip_lines = 1   # header: ip,type,is_cidr,sources,source_count,category,confidence,first_seen,last_seen

    def parse_row(self, row: list[str]) -> dict | None:
        if len(row) < 9:
            return None
        # type 门:ipv6 行越族即弃(brief 2026-10-18:type!=ipv4 行跳);
        # is_cidr 列不读——ip 列的 CIDR 形由 rebuild 的 ip_network 解析定夺,
        # 解析失败即脏行丢弃,无需双重校验。
        if row[1].strip() != "ipv4":
            return None
        extra: dict = {}
        sources = [s.strip() for s in row[3].split("|") if s.strip()]
        if sources:
            extra["sources"] = sources   # 谱系声明:per-row upstream lineage
        try:
            extra["source_count"] = int(row[4])
        except ValueError:
            pass
        try:
            # grill Q3 2026-10-18:feed 自家 0-100 分 ≠ Evidence.confidence
            # 语义槽,走 extra 乘客不进融合数学。
            extra["confidence"] = int(row[6])
        except ValueError:
            pass
        return {
            "_ip": row[0].strip(),
            "classification_type": self.classification_type,
            "verdict": self.verdict,
            "reliability": self.reliability,   # CsvSource 存 parse_row dict 原样,须自带(bruteforce 同款)
            "first_seen": row[7].strip(),
            "last_seen": row[8].strip(),
            "native_categories": [row[5].strip()],   # category 原值(three-way rule)
            "extra": extra,
        }
