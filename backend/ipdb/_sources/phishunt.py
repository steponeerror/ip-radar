"""phishunt — Source subclass (plain-text URL feed, pure keyed source).

phishunt.io publishes a real-time feed of suspicious phishing and scam
sites (publisher's own detection pipeline, no auth, CC0 — homepage
JSON-LD ``"license":
"https://creativecommons.org/publicdomain/zero/1.0/"`` and Terms §7:
"The data distributed through phishunt.io (JSON, CSV, TXT feeds, and API
responses) is released into the public domain under Creative Commons
CC0 1.0."). Sample 2026-12-19: 860 rows, one URL per line, 675 https +
185 http, 0 unparseable, 0 duplicate URL keys.

Each accepted row yields TWO keys sharing ONE Evidence (urlhaus P2-1
semantics, #1371): the normalized URL key plus the domain-host key
derived only when the URL key is accepted (URL rejected = resolver and
browser disagree → the bare host is untrustworthy, 宁少算). Host-only
rows still produce two distinct keys: ``normalize_url`` appends the ``/``
path, so ``https://host.example`` lands as ``https://host.example/``
+ ``host.example`` — no same-object dedup case exists in this feed.

Verdict is "suspicious", not the default malicious — publisher homepage
(verbatim, 2026-12-19): "Real time feed of suspicious phishing and scam
sites" / "These are suspicious websites that could potentially be a
phishing threat. The confidence is not always 100%. It is strongly
recommended to use them for Threat Hunting or add them to a Watchlist."

The feed carries no timestamps and no category column: first_seen /
last_seen stay None (evidence coefficient skips decay — factor 1.0) and
native_categories is empty.

Overlap note (#1449, discover-round dossier 2026-12-19): keyed-overlap
url 独占 286/300 = 95.3%, 池已覆盖 14/300. Same-operator note (#1449
review P1-1): same GitHub account 0xDanielLopez as tweetfeed — declared
under one publisher, merged as one witness pending owner ruling (see
``keyed_evidence.SAME_OPERATOR_META``). This source has NO IP rows (``ip_rows=False`` +
``has_keys=True``): ``harvest()`` yields nothing — evidence lives only
in the key store built by ``harvest_keys()``. ``infra_noise_filter = False``:
the switch filters shared-infrastructure addresses among IP
evidence; no IP rows → nothing to filter.
"""
import logging
from collections import Counter
from urllib.parse import urlparse

from .._source_base import Source
from .._evidence import Evidence
from .._keys import normalize_domain, normalize_url

logger = logging.getLogger(__name__)


class PhishuntSource(Source):
    name = "phishunt"
    # #1622 数据许可声明(主页 JSON-LD license: creativecommons.org/publicdomain/zero/1.0/(模块头注))
    data_license = "CC0-1.0"
    attribution = {"name": "phishunt.io", "url": "https://phishunt.io"}
    category = "threat"
    url = "https://phishunt.io/feed.txt"
    filename = "phishunt.txt"
    fields = ("is_malicious",)
    classification_type = "phishing"
    # 出版方首页原文口径是 suspicious 且「置信不总是 100%」(逐字引文见
    # 模块 docstring,#1449 任务书预授权 malicious → suspicious 下调)。
    verdict = "suspicious"
    stale_days = 1                      # 出版方实时管线,首页标当日更新时刻
    reliability = 0.6                   # 自动管线 + suspicious 口径(#1449
                                        # 任务书建议值,等所有者点头)
    has_keys = True
    ip_rows = False                     # 纯键源:只有 URL 行,无 IP 行
    # #1371:每行先产 URL 键、收下才派生域名键(同一份证据,两个键)。
    key_types = ("domain", "url")
    # #1449 评审 P1-1:与 tweetfeed 同一 GitHub 账号 0xDanielLopez,先按
    # 同一家算(宁少算);是否真同源待所有者裁(SAME_OPERATOR_META 记状态)。
    publisher = "0xdaniellopez"
    authoritative_for = ()
    provenance_tier = "A"               # 出版方自有检测管线自采(S21;等所有者点头)
    honeypot_methodology = False        # 非蜜罐型:自有检测管线(#1449 档案)
    infra_noise_filter = False          # 无 IP 行 → 无物可滤(netapi_domains 同款)

    def validate_content(self, text: str) -> str | None:
        """#1281 形状守卫(200-OK 错误页拒交;netapi_domains 同形):
        活性探针 = 扫到第一条「非空非注释行过 ``normalize_url``」就过;
        一条都没有 → 拒收,旧数据文件一字不动。"""
        for line in text.splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if normalize_url(line) is not None:
                return None
        return (f"{self.name}: no valid URL rows in response "
                "(likely a 200-OK error page; existing data file kept)")

    def harvest(self):
        """No IP rows: this source only carries url/domain keys
        (ip_rows=False, #1449). Evidence reaches the query path
        exclusively through ``harvest_keys()`` — see there."""
        return iter(())

    def _evidence(self) -> Evidence:
        """一行 → Evidence(唯一定义点;URL 键与域名键共用同一实例)。
        feed 无类别列、无时间戳:classification 常量、日期 None
        (衰减按因子 1.0 跳过)、native_categories 空。"""
        return Evidence(
            classification_type=self.classification_type,
            verdict=self.verdict,
        )

    def harvest_keys(self):
        """每行产两个键(URL + 域名主机),共用同一份证据;域名键只在
        URL 键被收下时派生(urlhaus P2-1 评审裁,宁少算)。空行与 #
        注释行跳过不计数;坏行(纯文本 / 坏 scheme / 坏标签 URL;IP
        字面量主机的 domain 派生失败)计数跳过、不抛异常 —— 收集证据
        索引先于 IP 重建跑(_strkeys.rebuild_with_keys),这里一抛整轮
        刷新跟着失败。键库 .count 数键行数:一行两键算 2,accepted_rows
        才是数据行口径。跑完发一条聚合 INFO(行数 / 接受行 / 拒绝行 /
        前三名原因),urlhaus / netapi_domains 同款。"""
        reasons: Counter[str] = Counter()
        rows = accepted_rows = 0
        with open(self._path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                rows += 1               # 坏行也算数据行,拒绝数才对得上
                url_key = normalize_url(line)
                if url_key is None:
                    reasons["url-rejected"] += 1
                    continue            # URL 被拒的行不产任何键
                ev = self._evidence()
                yield url_key, ev
                accepted_rows += 1
                try:
                    host = urlparse(line).hostname
                except ValueError:
                    host = None
                domain_key = normalize_domain(host) if host else None
                if domain_key is not None:
                    yield domain_key, ev      # 同一份证据,第二个键
                else:
                    reasons["domain-rejected"] += 1
        logger.info(
            "phishunt keys harvest: rows=%d accepted_rows=%d rejected_rows=%d "
            "top=%s", rows, accepted_rows, rows - accepted_rows,
            ", ".join(f"{k}={v}" for k, v in reasons.most_common(3)) or "-")
