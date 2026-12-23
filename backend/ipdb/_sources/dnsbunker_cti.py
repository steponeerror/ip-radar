"""DNSBunker/CTI — Source subclass (plain text, one domain per line after
a ``# Key: value`` comment header; zero-IP-row keyed source, #1807).

DNSBunker (xRuffKez, dnsbunker.org) runs a self-operated CTI platform
publishing domains associated with phishing, malware, scams and fraud;
README self-describes a listing policy, an allowlist, single-hostname
listing for shared hosting and a false-positive feedback channel — an
automated first-party list, not an aggregator reprint (README carries no
upstream source list). LICENSE.md is verbatim GPL-3.0-or-later: "The DNS
blocklists in this repository (domain lists, RPZ zones, rule sets and the
data they contain) are free data: you can redistribute them and/or modify
them under the terms of the GNU General Public License as published by
the Free Software Foundation, either version 3 of the License, or (at
your option) any later version." (fetched via gh api 2026-12-22, #1807
implementation run; declared as the closed-set value ``GPL-3.0`` per the
az0_vpn_ip precedent — same license family, closed-set has no
``-or-later`` spelling).

Sample 2026-12-21 (dossier dnsbunker_cti.md): domains.txt 763,908 lines /
16.1 MB, one domain per line after nine ``#`` comment header lines
(Title / Description / Format / Generated / Entries / Project /
Repository / False positives / License). Header lines are counted (not
silently dropped) by ``harvest_keys``. Exclusive rate, full-set read 2026-12-23 (owner ruling Q2: full set
where computable): 78.0% of the feed's keys are exclusive to this source
against the whole domain pool — the discovery-hour figure (74.7% of 300
probes, kovl_r2.log 2026-12-21) is superseded. Suspected echo is recorded:
overlapping entries are scattered across several other feeds, but a
reprint relationship is unconfirmed, so ``republishes`` stays undeclared
(宁少算,勿多算).

Methodology for the verdicts is not public → recorded as a known FLAG
(informed: the owner accepted the FLAG 2026-12-22, ticket #1807; intake
itself ruled by the owner 2026-12-23 — rulings record docs repo
reports/2026-12-20-batch-1200/rulings-add-sources-20261223.md: intake yes,
reliability 0.5 with a three-round observation period, full-set exclusive
rate 78.0%, license judged on the direct upstream only, Q8). reliability
0.5 per that ruling (automated, no published methodology, FP feedback
channel exists); the discovery dossier's 0.6 is superseded. Owner
sign-off for provenance_tier / honeypot_methodology / infra_noise_filter
lives in the PR body (one-read section, #1060 review rule).

Freshness: the feed header carries ``# Generated: <UTC>`` refreshed several
times per hour (README verbatim; badge + repo pushed_at same-day at
sampling 2026-12-21), so ``stale_days = 1`` is backed by observed cadence.
The Generated header is a single file-wide timestamp, not a per-row date —
``first_seen`` / ``last_seen`` stay None and confidence decay is disabled
by design (missing first_seen skips decay, factor 1.0; spamdomains
precedent), recorded in the PR body.

This source has NO IP rows: ``ip_rows=False`` + ``has_keys=True`` (the
``__init_subclass__`` guard requires the pair). ``harvest()`` yields
nothing — the evidence lives in the key store built by ``harvest_keys()``
(one ``(domain, Evidence)`` per line, no pre-merge: duplicate domains
are separate evidence rows, spamdomains #1448 same口径).

The feed carries no per-row category column (phishing / malware / scams /
fraud are mixed undifferentiated — threatcluster's shape):
- classification is constant ``blacklist`` / ``malicious`` (generic
  curated blocklist, no subcategory available — _classification.py
  vocabulary); no native category values exist to preserve (convention 1
  is vacuous here, native_categories stays empty);
- no date columns → decay disabled as noted above; staleness handling
  stays with the file-mtime health gate.

``infra_noise_filter = False``: the switch filters shared-infrastructure
addresses among IP evidence; this source has no IP rows, so there is
nothing to filter (spamdomains / netapi_domains precedent).
"""
import logging
from collections import Counter

from .._source_base import Source
from .._evidence import Evidence
from .._keys import normalize_domain

logger = logging.getLogger(__name__)


class DnsbunkerCtiSource(Source):
    name = "dnsbunker_cti"
    # #1622/#1651 数据许可声明(LICENSE.md 逐字「either version 3 of the
    # License, or (at your option) any later version」= SPDX GPL-3.0-or-later;
    # gh api 核对 2026-12-22,#1807 实现轮;GPL 按所有者 2026-12-23 裁决 Q8「只看直接上游」收
    # 同族,or-later 差异记此处)
    data_license = "GPL-3.0"
    attribution = {"name": "DNSBunker/CTI", "url": "https://github.com/DNSBunker/CTI"}
    category = "threat"
    url = ("https://raw.githubusercontent.com/"
           "DNSBunker/CTI/main/domains.txt")
    filename = "dnsbunker_cti.txt"
    fields = ("is_malicious",)          # decorative for typed sources
    classification_type = "blacklist"   # 广谱恶意未分型(threatcluster 同形)
    verdict = "malicious"
    # stale_days=1 的含义 = 容忍连续 24 小时下载失败(review-1811 P2-1 同口径);
    # 依据目前只有上游 README 自述 + 单次头部采样,合入后隔天再抓一次比对
    # 头部 Generated 与行数回贴 PR(review-1833 P2-2)。
    stale_days = 1                      # README「refreshed several times per hour」
    reliability = 0.5                   # 2026-12-23 所有者裁决(rulings-add-sources-20261223 Q4,观察期三轮);档案 0.6 作废
    has_keys = True
    ip_rows = False                     # zero-IP-row keyed source (#1448 同形)
    # 只调 normalize_domain,只产域名字段(#1371 decisions.md D2)。
    key_types = ("domain",)
    # publisher 不声明:同运营方分组(#1059)只收两个成员以上的组,
    # dnsbunker.org 平台与仓库登记是同一运营方的两个面,声明单成员组会在启动面炸;
    # republishes 不声明:独占率全量 78.0%(2026-12-23,取代 300 探针 74.7%);
    # 记一笔疑似回声——重复分散在几家,拿不准不声明转载(2026-12-23 裁决 Q7)。
    authoritative_for = ()              # corroboration only (SM-F1)
    provenance_tier = "B"               # 自动化自营清单(方法未公开 FLAG,2026-12-23 裁决收录)
    honeypot_methodology = False        # 无蜜罐方法论自述(方法未公开 = FLAG 知情项)
    infra_noise_filter = False          # 无 IP 行无物可滤(spamdomains 同)

    def validate_content(self, lines: "FileLines") -> str | None:
        """#1281 形状守卫(200-OK 错误页拒交;spamdomains #1448 同形,加
        头注释一线):活性探针 = 扫到第一条「非空、非 ``#`` 头注释行且过
        ``normalize_domain``」就过;一条都没有 → 拒收,理由串与 spamdomains
        同形(句尾 `` from <脱敏 URL>`` 由基底统一拼)。先自判、最后
        ``super()``,原因同 spamdomains(测试钉的是本源理由串,HTML 体不落
        到基类的 "HTML error page")。入参 = 基类 #1865 A3 起的
        ``FileLines`` 行序列(可重复迭代,super() 与覆写各读各的)。"""
        for line in lines:
            line = line.strip()
            if line and not line.startswith("#") \
                    and normalize_domain(line) is not None:
                return super().validate_content(lines)
        return (f"{self.name}: no acceptable domain rows in response "
                "(likely a 200-OK error page; existing data file kept)")

    def harvest(self):
        """No IP rows: this source only carries domain keys (ip_rows=False).
        Evidence reaches the query path exclusively through
        ``harvest_keys()`` — see there."""
        return iter(())

    def _row_evidence(self) -> Evidence:
        """一行 → Evidence(唯一定义点;本源无逐行列与日期,常量证据)。"""
        return Evidence(
            classification_type=self.classification_type,
            verdict=self.verdict,
            # 上游只有整份文件的头时间戳、无逐行日期 → None:衰减跳过
            # (缺 first_seen 因子 1.0),PR 正文说明衰减因此不启用。
            native_categories=[],   # 无原生类别列可保(惯例 1 本源无值)
        )

    def harvest_keys(self):
        """每行产 (规范域名, Evidence),一行一个库键(不预合并:同一域名
        多行 = 多条证据,spamdomains 口径)。``#`` 头注释行逐行计数
        (header-comment,不静默丢:证据纪律宁多记一笔账)后跳过;坏行
        (空行在计数前跳过 / IP 字面量 / 下划线标签 / 多词垃圾等被归一函数
        拒收的行)一律计数跳过、不抛异常 —— 收集证据索引先于 IP 重建跑
        (_strkeys.rebuild_with_keys),这里一抛整轮刷新跟着失败。
        跑完发一条聚合 INFO(行数 / 接受 / 拒绝 / 前三名原因),
        spamdomains / netapi_domains 同款。"""
        reasons: Counter[str] = Counter()
        rows = accepted = 0
        with open(self._path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                rows += 1
                if line.startswith("#"):
                    reasons["header-comment"] += 1
                    continue
                domain = normalize_domain(line)
                if domain is None:
                    reasons["domain-rejected"] += 1
                    continue
                accepted += 1
                yield domain, self._row_evidence()
        logger.info(
            "dnsbunker_cti keys harvest: rows=%d accepted=%d rejected=%d "
            "top=%s", rows, accepted, rows - accepted,
            ", ".join(f"{k}={v}" for k, v in reasons.most_common(3)) or "-")
