# backend/ipdb/_sources/codelake.py
"""codelake Research malicious-domains feed — Source subclass (TSV, domain
rows only, no IP rows; #1455, part of #1431 wave 2).

codelake Research (research.codelake.dev — "The security research program
behind codelake", supply-chain security research; advisories published the
same day as the 2026-12-19 intake, homepage carries no shutdown banner)
publishes plain-text IOC feeds from its corpus of confirmed-malicious
packages. This feed: "C2 / exfil domains from confirmed-malicious packages"
(feeds page, 2026-12-19). Terms (feeds page, verbatim 2026-12-19): "Free to
use" / "No key, no quota, no catch. The feeds are published as a defensive
resource for the ecosystem — use them in commercial and non-commercial
systems alike. Attribution to codelake Research is appreciated but not
required." — attribution NOT required, so this source does NOT join
CSV_ATTRIBUTION (no attribution required; the detail-layer data-license row
still shows its ``data_license`` — review-1646 P3) (same call as phishdestroy
in this wave); the manual appendix row carries the acknowledgment.

File shape: a 2-line ``#`` header — the second line carries a ``regenerated``
timestamp that the source logs once per harvest (freshness evidence; the
feed regenerates MULTIPLE times a day: 1,246 rows at 09:07Z vs 1,231 rows
at 14:07Z on 2026-12-19) — then one TSV row per indicator:

    indicator \t package \t version \t first_seen

The indicator column carries bare domains only (2026-12-19 sample: 1,231
rows, 0 with "/" / "://" / ":"), so this source yields DOMAIN keys only —
the ticket's original "url + domain" wording was corrected against the
measured data (#1455 brief 口径订正). ``first_seen`` is the upstream
first-seen date and the decay axis; no ``last_seen`` and no tags upstream.

Rows on shared infrastructure (Burp Collaborator oast family, ngrok
tunnels — see ``_shared_infra``) and shared cloud-vendor service endpoints
are SKIPPED AND COUNTED, never filtered silently (哲学 1: reasons land in
the aggregate INFO line; the PR lists every skipped value — wave-2 brief
§11). A ``first_seen`` that is not ``YYYY-MM-DD`` keeps the row (ticket
口径) with the timestamp empty, counted as ``bad-date``.

Classification: ``blacklist`` (generic curated blocklist, no subcategory
available — upstream gives no per-row category and its methodology is
unpublished, so payload-hosting vs callback cannot be told apart; the
feed's own name is the only label. The ticket said ``phishing``, the
dossier said ``malware-distribution`` — neither has data support;
wave-2 question #4, owner nod pending). ``reliability = 0.5`` is the
floor: coefficient 0, "listed but not endorsed" — below 0.5 would be a
negative coefficient that drags accusations backwards
(``_logodds.coefficient``; dossier said 0.4, wave-2 question #6).

This source has NO IP rows: ``ip_rows=False`` + ``has_keys=True`` (the
``__init_subclass__`` guard requires the pair). ``harvest()`` yields
nothing — the evidence lives in the key store built by ``harvest_keys()``
(one ``(domain, Evidence)`` per line, no pre-merge, netapi_domains same
contract). ``infra_noise_filter = True`` is declared explicitly per the
#531 contract (no IP rows means nothing to filter in the IP load path,
but the declaration itself is the contract).
"""
import logging
import re
from collections import Counter

from .._source_base import Source
from .._evidence import Evidence
from .._keys import normalize_domain
from ._popular_hosts import (
    popular_host_reason,
    popular_hosts_enabled,
    tranco_snapshot,
)
from ._shared_infra import (
    TENANT_PLATFORM_SUFFIXES,
    no_tld_reason,
    reserved_domain_reason,
    shared_infra_reason,
)

logger = logging.getLogger(__name__)

# first_seen 列只认 YYYY-MM-DD;别的形状(实测 2026-12-19 样本 0 行)照收
# 行、时间留空、计数 bad-date(工单口径,#1455)。
_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")

# 活性守卫的数据行下限(review-1501 P3-2):上游当日多次再生,抓到写了一半
# 的文件(头注加几行)不能过守卫替换旧文件;传输截断有 Content-Length 兜着,
# 上游半成品没有。实测样本 1,231 行,地板取 5(远低于常态,挡得住半成品)。
MIN_DATA_ROWS = 5


class CodelakeSource(Source):
    name = "codelake"
    # #1622 数据许可声明(feeds 页逐字(2026-12-19):「Free to use … commercial and non-commercial alike. Attribution … appreciated but not required」;非标准条款故用 LicenseRef)
    data_license = "LicenseRef-Codelake-FreeUse"
    attribution = {"name": "codelake Research", "url": "https://feeds.codelake.dev"}
    category = "threat"
    url = "https://feeds.codelake.dev/malicious-domains.txt"
    filename = "codelake.txt"
    fields = ("is_malicious",)
    classification_type = "blacklist"   # 词表注释:generic curated blocklist,
                                        # no subcategory available(上游不给逐行
                                        # 类别、方法学未公开;工单 phishing / 档案
                                        # malware-distribution 均无数据支撑,
                                        # wave-2 待人裁 #4,推荐已采)
    verdict = "malicious"
    stale_days = 1                      # 当日多次再生(2026-12-19 实测 09:07Z /
                                        # 14:07Z 两版行数都不同)
    refresh_period_h = 24               # 日拉一次足够;上游自述 target: hourly
                                        # 但 beta「expect occasional gaps」
    reliability = 0.5                   # 地板:系数 0,列了但不背书(档案 0.4 会成
                                        # 负系数反向拉低指控;wave-2 待人裁 #6,
                                        # 推荐已采;_logodds.coefficient)
    has_keys = True
    ip_rows = False                     # 零 IP 行源(netapi_domains 同款)
    key_types = ("domain",)             # indicator 列实测全是裸域名(#1455 口径订正)
    publisher = "codelake"              # 同站第二面(codelake_hashes,#1806):
                                        # SAME_OPERATOR_META 已登记,裁决状态
                                        # 待所有者裁(缺省算一家)
    authoritative_for = ()
    provenance_tier = "B"               # 出版方自产情报(自库派生 feed),但派生
                                        # 方法学未公开、主体公开资料少(档案 FLAG)
    honeypot_methodology = False        # 蜜罐/沙盒回调不写入;数据自称出自
                                        # confirmed-malicious 包的动态,回调形状
                                        # 的行(oast 家族)在表上被跳过
    infra_noise_filter = True           # #531 契约:显式声明;无 IP 行,IP 载入
                                        # 面无物可滤
    popular_hosts = "reject"            # #1511 T5(原 T3 口径):联络型源
                                        # ——实测依据(设计稿 §1,2026-12-19
                                        # 样本):排除前入库行里 187 行的主域名
                                        # 落在 Tranco 前 100 万,把本源当指控
                                        # 型会把日常大站整列进去;一行只是
                                        # 「某个包联系过这台主机」,主域名在
                                        # Tranco 前 100 万的甲(裸主机/www.)/
                                        # 丙(厂商子域)形态不出键;乙租户子域
                                        # 照收

    def validate_content(self, text: str) -> str | None:
        """#1281 形状守卫(200-OK 错误页拒交;netapi_domains #1060 同形):
        活性探针 = 存在 ``# codelake Research`` 头注行,且数据行
        (四列、indicator 能过 ``normalize_domain``)不少于 ``MIN_DATA_ROWS``
        (review-1501 P3-2 的「带数据行的下限」:上游半成品 / 写了一半的
        再生文件在这里挡下,不替换旧文件);两样缺一 → 拒收(守卫证明的
        是「这是本源的数据面」:头注不在是换格式/别家清单,数据行全废是
        空壳)。先自判、最后 ``super()``,原因同 netapi_domains(测试钉的
        是本源理由串,HTML 体不落到基类的 "HTML error page")。"""
        has_header = False
        parsable = 0
        for line in text.splitlines():
            stripped = line.strip()
            if stripped.startswith("#"):
                if stripped.startswith("# codelake Research"):
                    has_header = True
                continue
            cols = line.split("\t")
            if len(cols) == 4 and normalize_domain(cols[0]) is not None:
                parsable += 1
                if has_header and parsable >= MIN_DATA_ROWS:
                    return super().validate_content(text)
        return (f"{self.name}: no codelake Research header with at least "
                f"{MIN_DATA_ROWS} parsable data rows in response (likely a "
                "200-OK error page, a truncated regeneration, or a format "
                "change; existing data file kept)")

    def harvest(self):
        """No IP rows: this source only carries domain keys (ip_rows=False,
        #1455). Evidence reaches the query path exclusively through
        ``harvest_keys()`` — see there."""
        return iter(())

    def _evidence(self, row: list[str], first_seen: str | None) -> Evidence:
        """一行 → Evidence(唯一一段列映射,harvest_keys 专用——本源无 IP
        行,不存在第二份)。package / version 空列不写 extra 键
        (to_dict 本就丢空值);native_categories 留 feed 自己的标签原值;
        上游无 last_seen、无 tags。"""
        package = row[1].strip()
        version = row[2].strip()
        extra: dict = {}
        if package:
            extra["package"] = package
        if version:
            extra["version"] = version
        return Evidence(
            classification_type=self.classification_type,
            verdict=self.verdict,
            first_seen=first_seen,
            native_categories=["malicious-domains"],
            extra=extra,
        )

    def harvest_keys(self):
        """每条数据行产 (规范域名, Evidence),一行一个库键(不预合并,
        netapi_domains 同款契约)。``#`` 头注跳过,带 ``regenerated`` 的
        头注打一行 INFO 留新鲜度痕。坏行(列数不是 4 / 主机在共享基础设
        施或共享服务端点表 / indicator 被归一函数拒收)一律计数跳过、不抛
        异常——收集证据索引先于 IP 重建跑(_strkeys.rebuild_with_keys),
        这里一抛整轮刷新跟着失败。first_seen 不是 YYYY-MM-DD 的行照收、
        时间留空、计数 bad-date(工单口径)。排除线四道,顺序与原因串:
        共享表(``shared_infra_reason``,#1511 T1 起自有表已并入)→
        热门域(``popular_host_reason``,声明 reject 的联络型源,
        #1511 T5)→ 保留域 / 无 TLD(并回公共版的五个符号,
        review-1526「给 T5 的交接」)→ 归一拒收。跑完发一条聚合 INFO
        (行数 / 接受 / 拒绝 / 前三名原因 / tranco 版本 / 租户表条数)
        加一条 DEBUG 全量分账,threatdefence 同款。"""
        reasons: Counter[str] = Counter()
        rows = accepted = 0
        header_logged = False
        with open(self._path, "r", encoding="utf-8") as f:
            for line in f:
                stripped = line.strip()
                if not stripped:
                    continue
                if stripped.startswith("#"):
                    if not header_logged and "regenerated" in stripped:
                        header_logged = True
                        logger.info("%s feed header: %s", self.name, stripped)
                    continue
                row = line.rstrip("\n").split("\t")
                rows += 1
                if len(row) < 4:
                    reasons["short-row"] += 1
                    continue
                if len(row) > 4:
                    reasons["column-count"] += 1
                    continue
                skip = shared_infra_reason(row[0])
                if skip is None and self.popular_hosts == "reject":
                    # 热门域线(#1511 T5,threatdefence T3 同形接线):主域名
                    # 在 Tranco 前 100 万的甲/丙形态行不出键;开关
                    # IP_RADAR_POPULAR_HOST_POLICY=0 时 popular_host_reason
                    # 恒 None,重建即恢复全量行(证据永不灭失)
                    skip = popular_host_reason(row[0])
                if skip is not None:
                    reasons[skip] += 1
                    continue
                skip = reserved_domain_reason(row[0])
                if skip is not None:
                    reasons[skip] += 1
                    continue
                domain = normalize_domain(row[0])
                if domain is None:
                    reasons["domain-rejected"] += 1
                    continue
                skip = no_tld_reason(domain)
                if skip is not None:
                    reasons[skip] += 1
                    continue
                first_seen = row[3].strip()
                if not _DATE_RE.fullmatch(first_seen):
                    # 时间留空 = 不衰减(review-1501 P3-1:_age_days → None
                    # → 衰减因子恒 1.0;r=0.5 下系数恒 0,分数不受影响,
                    # 但 first_seen 轴上是缺据,计数留痕不静默)
                    first_seen = None
                    reasons["bad-date"] += 1
                accepted += 1
                yield domain, self._evidence(row, first_seen)
        dropped = rows - accepted
        # 收尾行只在本源真走热门域线时才报 tranco 版本(threatdefence T3
        # 同律:开关关或声明非 reject 时不为打一个版本串把 ~131 MB 载进
        # 进程,也不让对账的人误以为排除在生效)。
        if self.popular_hosts == "reject" and popular_hosts_enabled():
            tranco_ver = tranco_snapshot()[1] or "none"
        else:
            tranco_ver = "off"
        logger.info(
            "codelake keys harvest: rows=%d accepted=%d rejected=%d "
            "top=%s tranco=%s tenant-suffixes=%d", rows, accepted, dropped,
            ", ".join(f"{k}={v}" for k, v in reasons.most_common(3)) or "-",
            tranco_ver, len(TENANT_PLATFORM_SUFFIXES))
        # 全量分账落 DEBUG(#1511 设计稿 §2.6,review-1501-r2 P3-C:
        # top=3 之外的拒绝原因也能对账,不用翻代码)
        if reasons:
            logger.debug(
                "codelake keys harvest full breakdown: %s",
                ", ".join(f"{k}={v}" for k, v in sorted(reasons.items())))
