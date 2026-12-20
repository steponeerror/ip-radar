"""tsirolnik/spam-domains-list — Source subclass (plain text, one domain
per line; zero-IP-row keyed source, #1448).

tsirolnik (security researcher, GitHub 44★) publishes the domains used
for spam / temporary-email campaigns; repo LICENSE is verbatim "MIT
License" (checked 2026-12-19 from the dossier's license read). Sample
2026-12-19: 771,729 bytes / 51,672 lines, no comments, no blank lines,
no per-row columns — just one domain per line (md5
c0457d0c7ad7704008738579a806f8a3; 51,630 lines survive normalize_domain,
42 rejected lines = 39 bare IPv4 literals (e.g. ``121.94.82.27``)
+ 3 dot-less single-label hostnames (``datafilehost`` / ``foodbooto`` /
``viewcastmediae``, rejected because normalize_domain requires at least
two labels) the list mixes in — they are counted and skipped here,
宁少算; #1448 评审 P1-1 复核 2026-12-19).

Freshness: no internal timestamps (file is a bare domain list) and the
upstream repo is active — the dossier's freshness note said a two-day
content comparison was still owed at kickoff; today's fetch matched the
dossier's byte count (771,729 B), but a cross-day md5 comparison is
listed in the PR body as owed post-kickoff. stale_days = 7 per the
ticket (only the repo-activity evidence backs it).

This source has NO IP rows: ``ip_rows=False`` + ``has_keys=True`` (the
``__init_subclass__`` guard requires the pair). ``harvest()`` yields
nothing — the evidence lives in the key store built by ``harvest_keys()``
(one ``(domain, Evidence)`` per line, no pre-merge: duplicate domains
are separate evidence rows, netapi_domains #1069 same口径).

The feed carries no per-row category column and no dates:
- classification is constant ``spam`` / ``malicious`` (undifferentiated
  single accusation — binarydefense / gorkemgun_sgb_blocklist shape);
  no native category values exist to preserve (convention 1 is vacuous
  here, native_categories stays empty);
- ``first_seen`` / ``last_seen`` stay None → confidence decay is disabled
  by design (missing first_seen skips decay, factor 1.0) — recorded in
  the PR body; staleness handling stays with the file-mtime health gate.

``infra_noise_filter = False``: the switch filters shared-infrastructure
addresses among IP evidence; this source has no IP rows, so there is
nothing to filter (netapi_domains precedent).
"""
import logging
from collections import Counter

from .._source_base import Source
from .._evidence import Evidence
from .._keys import normalize_domain

logger = logging.getLogger(__name__)


class SpamdomainsSource(Source):
    name = "spamdomains"
    # #1622 数据许可声明(repo LICENSE 逐字「MIT License」(2026-12-19 核,模块头注))
    data_license = "MIT"
    attribution = {"name": "tsirolnik/spam-domains-list", "url": "https://github.com/tsirolnik/spam-domains-list"}
    category = "threat"
    url = ("https://raw.githubusercontent.com/tsirolnik/"
           "spam-domains-list/master/spamdomains.txt")
    filename = "spamdomains.txt"
    fields = ("is_malicious",)          # decorative for typed sources
    classification_type = "spam"        # 「spam or temporary emails domains」自述
    verdict = "malicious"
    stale_days = 7                      # 仓活跃但无内部时间戳(任务书交代)
    reliability = 0.5                   # 社区清单建议值,PR 专列一节等所有者点头
    has_keys = True
    ip_rows = False                     # zero-IP-row keyed source (#1069 同形)
    # 只调 normalize_domain,只产域名键(#1371 decisions.md D2)。
    key_types = ("domain",)
    # publisher 不声明:同运营方分组(#1059)只收两个成员以上的组,
    # tsirolnik 无第二面,声明单成员会在启动面炸(#1059 判例);
    # SAME_OPERATOR_META 登记「无」见 PR 正文。
    authoritative_for = ()              # corroboration only (SM-F1)
    provenance_tier = "B"               # 社区研究员自采清单(等所有者点头;S21
                                        # 档:非自采蜜罐舰队一手观测的社区面)
    honeypot_methodology = False        # 无蜜罐方法论自述
    infra_noise_filter = False          # 无 IP 行无物可滤(netapi_domains 同)

    def validate_content(self, text: str) -> str | None:
        """#1281 形状守卫(200-OK 错误页拒交;netapi_domains #1069 同形):
        活性探针 = 扫到第一条「非空行且过 ``normalize_domain``」就过;
        一条都没有 → 拒收,理由串与 netapi_domains 同形(句尾
        `` from <脱敏 URL>`` 由基底统一拼)。先自判、最后 ``super()``,
        原因同 netapi_domains(测试钉的是本源理由串,HTML 体不落到基类
        的 "HTML error page")。"""
        for line in text.splitlines():
            line = line.strip()
            if line and normalize_domain(line) is not None:
                return super().validate_content(text)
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
            # 上游无逐行日期 → None:衰减跳过(缺 first_seen 因子 1.0),
            # PR 正文说明衰减因此不启用。
            native_categories=[],   # 无原生类别列可保(惯例 1 本源无值)
        )

    def harvest_keys(self):
        """每行产 (规范域名, Evidence),一行一个库键(不预合并:同一域名
        多行 = 多条证据,stage_keys 口径,#1069 同形)。坏行(空行在计数前
        跳过 / IP 字面量 / 下划线标签 / 多词垃圾等被归一函数拒收的行)
        一律计数跳过、不抛异常 —— 收集证据索引先于 IP 重建跑
        (_strkeys.rebuild_with_keys),这里一抛整轮刷新跟着失败。
        跑完发一条聚合 INFO(行数 / 接受 / 拒绝 / 前三名原因),
        netapi_domains / urlhaus 同款。"""
        reasons: Counter[str] = Counter()
        rows = accepted = 0
        with open(self._path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                rows += 1
                domain = normalize_domain(line)
                if domain is None:
                    reasons["domain-rejected"] += 1
                    continue
                accepted += 1
                yield domain, self._row_evidence()
        logger.info(
            "spamdomains keys harvest: rows=%d accepted=%d rejected=%d "
            "top=%s", rows, accepted, rows - accepted,
            ", ".join(f"{k}={v}" for k, v in reasons.most_common(3)) or "-")
