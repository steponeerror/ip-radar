"""UT1-Capitole ddos blacklist — Source subclass (plain domain list,
domain rows only; #1453, Part of #1431 wave 1).

Université Toulouse III – Capitole's ut1-blacklists project publishes a
long-maintained set of categorized blacklists; the ``ddos`` sublist carries
booter / stresser domains (DDoS-for-hire), one plain domain per line. The
repository mirrors upstream lists and rebuilds them periodically (README:
"this repository is only intended to mirror lists"); the ddos sublist has
no internal timestamp and its last content change was 2021-09 (gh api,
2026-12-19) — cadence is at-least-weekly on our side, ``stale_days = 7``.

Data license CC BY-SA 4.0 (repo README verbatim: "the lists are available
to download and use under the condition of the Creative Commons BY-SA 4.0
license"), attribution: "UT1-Capitole blacklists
(https://github.com/olbat/ut1-blacklists)" — the CSV export attribution
table and the manual's source table row carry the required display link.
NOTE: BY-SA (share-alike), not the CC BY 4.0 of netapi / offensive_agency
— the detail layer shows a dedicated BY-SA license string.

This source has NO IP rows: ``ip_rows=False`` + ``has_keys=True`` (the
``__init_subclass__`` guard requires the pair). ``harvest()`` yields
nothing — every line goes to the key store built by ``harvest_keys()``
(one ``(domain, Evidence)`` per line, no pre-merge: duplicate domains are
separate evidence rows by design). The ddos semantics are carried by the
sublist name, so each evidence records ``native_categories=["ddos"]`` and
``classification_type="ddos"`` with verdict ``malicious``; the list has no
per-row timestamps or category column, so ``first_seen`` / ``last_seen``
stay unset (missing ``first_seen`` skips decay, factor 1.0).

``infra_noise_filter = False``: the switch filters shared-infrastructure
addresses among IP evidence; this source has no IP rows, so there is
nothing to filter.
"""
import logging
from collections import Counter

from .._classification import normalize
from .._evidence import Evidence
from .._keys import normalize_domain
from .._source_base import Source

logger = logging.getLogger(__name__)

# 子清单名 ddos → IntelMQ classification.type(ddos 在受控词表内;
# 名单没有类别列,这张表把子清单语义钉在一个定义点,照 #409 声明面纪律)。
UT1_DDOS_TYPE_MAP = {"ddos": "ddos"}


class Ut1DdosSource(Source):
    name = "ut1_ddos"
    category = "threat"
    url = ("https://raw.githubusercontent.com/olbat/ut1-blacklists"
           "/master/blacklists/ddos/domains")
    filename = "ut1_ddos.domains"
    fields = ("is_malicious",)
    classification_type = "ddos"
    verdict = "malicious"
    stale_days = 7                    # 无内部 ts;镜像仓整体周期重建,ddos 子清单自 2021-09 未变
    reliability = 0.6                 # 工单 #1453 建议值(学术机构人工维护
                                      # 合集);等所有者点头
    provenance_tier = "B"             # 镜像仓一跳转载上游策展名单(#1069 同档
                                      # 先例 netapi_domains);等所有者点头
    honeypot_methodology = False      # 静态黑名单,非蜜罐观测;等所有者点头
    has_keys = True
    ip_rows = False
    key_types = ("domain",)
    # publisher 不声明(缺省 = 源名自身):无同一家第二面,SAME_OPERATOR_META
    # 无组(工作日志 2026-12-19,工单 #1453;登记表只收 ≥2 源共用的声明值,
    # 单源声明会在启动时被 _registry 发布者声明违规拦下)。
    authoritative_for = ()
    infra_noise_filter = False        # no IP rows → nothing to filter (see
                                      # module docstring)

    def validate_content(self, text: str) -> str | None:
        """#1281 形状守卫(200-OK 错误页拒交):逐行找第一条能过
        ``normalize_domain`` 的非空行;一条都没有 → 拒收,理由串句尾
        `` from <脱敏 URL>`` 由基底统一拼(netapi_domains 同形)。"""
        for line in text.splitlines():
            line = line.strip()
            if line and normalize_domain(line) is not None:
                return super().validate_content(text)
        return (f"{self.name}: no valid domain rows in response "
                "(likely a 200-OK error page; existing data file kept)")

    def harvest(self):
        """No IP rows: this source only carries domain keys (ip_rows=False,
        #1453). Evidence reaches the query path exclusively through
        ``harvest_keys()`` — see there."""
        return iter(())

    def _row_evidence(self) -> Evidence:
        """一行 → Evidence(唯一定义点,每行新建实例)。名单每行只有域名,
        无类别列无时间戳:分类取子清单语义 ddos、判定恒 malicious
        (约定 6),first_seen 缺省 = 不参与衰减(系数 1.0),
        native_categories 保存原始子清单值,extra 无物可放。"""
        return Evidence(
            classification_type=normalize("ddos", UT1_DDOS_TYPE_MAP),
            verdict="malicious",
            native_categories=["ddos"],
        )

    def harvest_keys(self):
        """每行产 (规范域名, Evidence),一行一个库键(不预合并:同一域名
        多行 = 多条证据)。空行跳过不计数;域名被归一函数拒收的行计数跳过、
        不抛异常 —— 收集证据索引先于 IP 重建跑(_strkeys.rebuild_with_keys),
        这里一抛整轮刷新跟着失败。跑完发一条聚合 INFO(行数 / 接受 / 拒绝 /
        前三名原因),netapi_domains / threatfox 同款。"""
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
            "ut1_ddos keys harvest: rows=%d accepted=%d rejected=%d "
            "top=%s", rows, accepted, rows - accepted,
            ", ".join(f"{k}={v}" for k, v in reasons.most_common(3)) or "-")
