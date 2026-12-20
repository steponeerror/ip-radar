"""Tunable parameters for the source net-impact eval harness."""

# Verdict gate thresholds. Absolute defaults; verdict uses these, the report
# ALSO shows the portfolio percentile for advisory context.
THRESHOLDS = {
    "MC": 0.02,        # marginal coverage >= 2% of corpus (ip,type) pairs
    "CG": 5,           # >= 5 corroboration flips (flag False->True by the
                       # #522 predicate: >=2 non-derived, positive-coeff sources)
    "conflict": 3,     # >= 3 conflict-introduced pairs
    "fp": 0.05,        # >= 5% benign-infrastructure hit rate
    "other": 0.50,     # >= 50% rows map to 'other' (reuses existing FLAG)
}

# Below this candidate-touched corpus size, withhold the verdict.
N_FLOOR = 20

# Two sources declared independent but with (ip,type) overlap above this are
# FLAGGED "probable shared upstream". Advisory, not auto-downgrade.
OC_SUSPICION = 0.70

# 详情增量 30 天余量(ADR 0027 决策 1;设计稿 detail-increment-design.md
# §2.2):候选首见比池内最早首见早、或末见比池内最晚末见晚 ≥ 此天数才算
# 新细节——威胁类半衰期 60 天的一半,同时吃掉源间格式/精度差。可调参数,
# 所有者裁。只测量不持门(verdict.assess 不读 DI_*):改它只动读数,
# 不 flip 任何 verdict。
DETAIL_HORIZON_DAYS = 30

# ── source-eval model (brief v3.1) ──────────────────────────────
# Hard-exclusion bar for the model's independence predicate. Over-exclusion is
# safe (source falls back to market prior); OC_SUSPICION above stays
# advisory-only flags and must NOT be reused as this bar.
OC_EXCLUSION = 0.30

# Static lineage clusters for the event layer (aligned with production
# DERIVED_SOURCES; per-sublist prose lineage folds in here as confirmed).
# R1-F1 备案:生产 DERIVED_SOURCES 已改源 attr 灌装(registry fill-in-
# place);此表有意分立——簇分配是 eval 可调参数(可指向其它簇),且为
# 导入时快照,不可从活集合推导。一致性由 test_eval_config 钉
# (DERIVED_SOURCES ⊆ 此表):新增 derived 源须同步加簇。
LINEAGE_CLUSTERS = {
    "firehol": "aggregated-threat",
    "ipsum":   "aggregated-threat",
    "otx":     "aggregated-threat",
    # 同发布者另一流(策展订阅库);与 otx 的 activity 流残余重叠由
    # dedup_lineage 的派生剔除兜底(2026-10-07 立项注)
    "otx_subscribed": "aggregated-threat",
    "greensnow": "aggregated-threat",  # OC=1.0 w/ firehol, containment ≥0.9 (2026-09-01)
    "drb_ra": "aggregated-threat",     # C2 aggregator (search-derived, mirrors trackers)
    "malicious_ip": "aggregated-threat",  # 波1 T2 5 片联合体(2026-10-18;derived 同步入簇)
    # ziyadnz(波1)/data_shield(波2)两簇员随 2026-12-02 撤源退场(净影响评估
    # #18:708 测试 IP 零变化 / 2 个 +5;出处 docs/notes/20261201.md §04/§18)
    "cps_collected_iocs": "aggregated-threat",  # 波3 T3 CPS 自有聚合(2026-10-19;derived 同步入簇;
                                                # #1456 评审 P3-7:尾注曾错位到 threatdefence 行)
    # #1456 threatdefence:offensive-AI-agent IOC 聚合清单,derived=True 即入谱系去重
    "threatdefence": "aggregated-threat",
    "artex_ioc_feed": "aggregated-threat",  # #1458 ARTEX 聚合(2026-12-19;derived 同步入簇)
}

# 蜜罐法采集源(S33):k 排除集兜底——源类属性 honeypot_methodology 声明
# 优先,本集收敛漏报(读侧合并语义:getattr(src, "honeypot_methodology",
# False) or src.name in 此集;消费方 = k_nonhoneypot 双报告,Task 8)。
HONEYPOT_METHODOLOGY: set[str] = {"knock_knock", "binarydefense"}
# sblam 已剔(2026-11-22 撤源 #402:上游 410 全站、作者官宣关站;源文件
# 删除后本集不再兜它,蜜罐族仅剩 knock_knock/binarydefense)

MODEL_W = 10        # G1' prior strength
# #544 (2026-11-28 裁决):mover 样本下限 10 → 20。11-25 月轮里 n∈[10,20) 的
# 5 个源(gorkemgun_sgb_blocklist n=11 / otx_subscribed n=13 / f3csystems
# n=17 / mirage_feed n=18 / tweetfeed n=19)原先挤在 mover 判定里,θ 的
# 90% CI 半宽普遍 ≥0.13(除 tweetfeed:CI 窄但 k=0 全不印证),10 个样本
# 不足以撑 rank 类检查;θ 本身仍逐源出报告,只是不再进 T1–T3。用户可见
# 连锁(往诚实走,不是退步):月报记分卡的 θ 字母档只发给 mover
# (_eval/monthly.py render_scorecard),下轮这五个源显示「—」,movers
# 37 → 32、四分位切分点跟着挪、其余源的档位字母也可能挪;dsem 三先验
# 对比(_eval/dsem_cli.py fair_fight 的 market/declared/pihat 三路覆盖率)
# 同样少这五个源。
MODEL_N_FLOOR = 20  # mover floor for suite checks (#544: 10 撑不住 rank 判定)

# ── W4 verdict 语义修复(spec §5.5,决策 #8/SC-5)───────────────
# NO-DATA 双判据:rc=0 → empty;rc < NO_DATA_COLLAPSE × 该源历史中位
# (数据源 = model report source_health 块)→ collapsed;首轮无历史只判 empty。
NO_DATA_COLLAPSE = 0.5
# C1 specialist 分支(SC-5):unique_share ≥ 此值的权威 mover 不进 rank 门
# (market-blind 细分领域,垫底是覆盖面问题,非佐证问题;仪器卫生,不动权重)。
SPECIALIST_UNIQUE_SHARE = 0.8

# Fountainhead heuristic (spec 2026-09-02-brief §5.1): a source is "suspected
# fountain" when >= FOUNTAIN_MIN_CONTAINEES other sources, each holding
# >= FOUNTAIN_MIN_PAIRS assertions, are >= FOUNTAIN_CONTAINMENT contained
# in it (directed). Presentation-only metadata — never alters theta or
# below_market, never auto-exempts (aggregator vs fountainhead is
# indistinguishable without temporal data).
FOUNTAIN_CONTAINMENT = 0.9
FOUNTAIN_MIN_PAIRS = 10
FOUNTAIN_MIN_CONTAINEES = 2

# PyMISPWarningLists provider substrings treated as benign infrastructure
# (FP-proxy). Matched case-insensitively against each WarningList's .name
# (a human description, e.g. "List of known Amazon AWS IP address ranges").
# search() only returns lists the IP actually hits, so non-IP lists never
# appear; this just narrows to cloud/CDN/DNS providers.
IP_WARNINGLISTS = [
    "amazon aws", "azure", "gcp", "cloudflare", "fastly", "akamai",
    "ipv4 public dns",
]

# Corpus sizing.
# Epoch 2026-09-01 (spec 2026-09-02-brief §5.10): per_type_n 30→60, corpus.json frozen.
# Any --rebuild from here on starts a NEW epoch — record the old/new corpus
# fingerprints (the "corpus: <n> ips @<hash>" line) in the model reports
# under backend/data/eval/model/ first.
CORPUS_PER_TYPE_N = 60     # malicious IPs sampled per classification_type
CORPUS_CANDIDATE_N = 100
