"""SGITF AI-agents domain feed — Source subclass (plain domain list,
domain rows only; #1457, Part of #1431 wave 2; the second zero-IP-row
source after netapi_domains).

SGITF (sgitf.org) publishes a daily-copied domain list of hosts observed
running offensive AI agents, from data by ONYPHE (feeds page verbatim:
"Data by ONYPHE, shared here with permission."). One plain domain per
line, no header, no timestamps (sample 2026-12-19: 942 rows, 35% under
``sslip.io`` — 319 of them IP-embedded ``130-94-20-138.sslip.io`` forms;
the page self-reports a global face of 8,508 active hosts, the feed is a
subset — PR carries 942, not 8,508).

Publisher stance (three verbatim lines, feeds + home page): "Treat a hit
as a reason to look, not a verdict." / "A listed server is not proof of
an attack: many belong to security teams testing their own systems." /
"A listed IP says nothing about who runs it or why." — so the verdict is
``suspicious``, not the vocabulary default ``malicious``: judging
malicious would decide for the publisher what it refuses to decide for
itself (哲学 2; owner ruling 2026-12-19「直接加」, verdict suspicious).

License: none stated on the site; the only requirement is attribution
("If you pass the data on, credit ONYPHE."). Owner ruling 2026-12-19:
ship it, mark "license pending written confirmation" in the PR; the
attribution table + manual row carry the credit line.

This source has NO IP rows: ``ip_rows=False`` + ``has_keys=True`` (the
``__init_subclass__`` guard requires the pair). ``harvest()`` yields
nothing — every line goes to the key store built by ``harvest_keys()``
(one ``(domain, Evidence)`` per line, no pre-merge). sslip.io rows are
accepted as domain keys as-is and are NEVER split into IP rows (#1457
Q19: the name points at one host; owner ruling 2026-12-19 照收). No
per-row timestamps → ``first_seen`` / ``last_seen`` stay unset (missing
``first_seen`` skips decay, factor 1.0; the file mtime is never
substituted).

``publisher = "ONYPHE"``: the data party is ONYPHE — same publisher as
offensive_agency — and grouping requires BOTH members to declare
(wave-2 brief §8). Owner ruling 2026-12-20 (#1457 ②): both sides now
declare, so the eval counts the pair as ONE witness (same-operator
group).
"""
import logging
from collections import Counter

from .._evidence import Evidence
from .._keys import normalize_domain
from .._source_base import Source

logger = logging.getLogger(__name__)

# 行数守卫暂定界(任务书 #1457:现值 942;页面自报全球 8,508,若上游改成
# 出全量会超上限——超了拒收打日志,人工看一眼再放宽,offensive_agency 同款)。
ROW_FLOOR = 300
ROW_CEILING = 5_000


class SgitfAiAgentsSource(Source):
    name = "sgitf_ai_agents"
    # #1622 数据许可声明;#1651 复核原文(2026-12-21,核对人 = #1651 实现者):
    # https://sgitf.org/agents/feeds/ 无明示许可原文 —— 当天多次连接失败后
    # 重试取得页面,逐字仅两条署名/授权句 "If you pass the data on, credit
    # ONYPHE." 与 "Data by ONYPHE, shared here with permission."。
    # 所有者 2026-12-19 裁直接收录、2026-12-20 裁不发邮件不下线(#1457 ③),
    # 无在途确认;值保持 LicenseRef-Sgitf-Attribution-Pending 仅作状态标记,
    # 是否另定短名待所有者裁。
    data_license = "LicenseRef-Sgitf-Attribution-Pending"
    attribution = {"name": "SGITF AI agents feed (data by ONYPHE)", "url": "https://sgitf.org/agents/feeds/"}
    category = "threat"
    url = "https://sgitf.org/agents/feeds/domains.txt"
    filename = "sgitf_ai_agents.txt"
    fields = ("is_malicious",)
    classification_type = "offensive-ai-agent"   # 词表已有,不开新槽
    verdict = "suspicious"             # 出版方三句「不是结论」(见模块头注)
    # 刷新周期:stale_days = 1 → 不声明 refresh_period_h,_period_of 走
    # stale_days<=1 档返回 SLOT_GRID = 12h,一天两刷(#1612 曾声明
    # refresh_period_h = 24;2026-12-20 所有者裁 #1457 ④降到 1 天;代价 =
    # 每天多拉几次小文件。声明分支下限 24h,要 12h 只能不声明、回槽位网格
    # 档)。
    # 局限(review-1664 P1-A):stale_days=1 只保证「本地 24h 没成功重写
    # 即页面标 stale」;Lark 断供线 max(24h, 实测×4),稳态约 48h。这只在
    # 「上游报错 / 返回空或缩水体」形态下让停滞更快露馅——上游 200 回
    # 同一份字节时本地 mtime 照常前进,两面都不触发(内容哈希判停更
    # 需另立机制,已在 PR 正文「带给出品人」记一句)。
    stale_days = 1                     # 2026-12-20 所有者裁(#1457 ④)
    reliability = 0.5                  # 裁决 Q10「低档」= 本仓地板 0.5:证据
                                       # 系数 0,不计印证票、不动分数
                                       # (_logodds.coefficient);低于 0.5 是
                                       # 负系数,指控会反向拉低分数
    provenance_tier = "A"              # 与同数据方另一面 offensive_agency 保持一致
                                       # (SGITF 是获准转载方、非采集方,按定义应
                                       # 是 B;先例 offensive_agency 同形数据取 A,
                                       # 本源跟 A 以免同一数据面两档)——所有者
                                       # 2026-12-20 裁(#1457 ①)取 A
    honeypot_methodology = False       # 任务书 #1457 四值节(无蜜罐面)
    has_keys = True
    ip_rows = False                    # 第二个纯零 IP 行源(netapi_domains 后)
    key_types = ("domain",)
    publisher = "ONYPHE"               # 数据方与 offensive_agency 同家;归组要两个成员
                                       # 都声明(wave-2 brief §8),offensive_agency
                                       # 已同步声明——所有者 2026-12-20 裁(#1457 ②):
                                       # 同 ONYPHE 数据,评估算一个证人。
    authoritative_for = ()
    infra_noise_filter = True          # 显式声明(任务书 #1457;无 IP 行,开关
                                       # 对本源是 no-op)

    def validate_content(self, text: str) -> str | None:
        """#1281 形状守卫(200-OK 错误页拒交):空体 / 首条非空行过不了
        ``normalize_domain`` → 拒收;数据行(非空、非 ``#`` 注释)数出界
        (ROW_FLOOR / ROW_CEILING)也拒收并报行数。理由串句尾
        `` from <脱敏 URL>`` 由基底统一拼(netapi_domains 同形)。"""
        rows: list[str] = []
        for line in text.splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            rows.append(line)
        if not rows or normalize_domain(rows[0]) is None:
            return (f"{self.name}: no valid domain rows in response "
                    "(likely a 200-OK error page; existing data file kept)")
        if not (ROW_FLOOR <= len(rows) <= ROW_CEILING):
            return (f"{self.name}: {len(rows)} data rows outside the "
                    f"expected {ROW_FLOOR}-{ROW_CEILING} band "
                    "(upstream may have switched to the full global list; "
                    "existing data file kept)")
        return super().validate_content(text)

    def harvest(self):
        """No IP rows: this source only carries domain keys (ip_rows=False,
        #1457). sslip.io rows stay domain keys — no IP is ever split out of
        a name (#1457 Q19). Evidence reaches the query path exclusively
        through ``harvest_keys()`` — see there."""
        return iter(())

    def _row_evidence(self) -> Evidence:
        """一行 → Evidence(唯一定义点,每行新建实例)。名单每行只有域名,
        无类别列无时间戳:分类恒 offensive-ai-agent、判定恒 suspicious
        (出版方三句「不是结论」,模块头注),标签 exposed-instance
        (offensive_agency 同款口径),extra 带数据方署名与 feeds 页链接,
        first_seen 缺省 = 不参与衰减(系数 1.0)。"""
        return Evidence(
            classification_type="offensive-ai-agent",
            verdict="suspicious",
            native_categories=[],
            tags=["exposed-instance"],
            extra={"data_by": "ONYPHE",
                   "source_url": "https://sgitf.org/agents/feeds/"},
        )

    def harvest_keys(self):
        """每行产 (规范域名, Evidence),一行一个库键(不预合并:同一域名
        多行 = 多条证据)。空行 / ``#`` 注释行计数跳过(blank / comment
        分账,将来上游加头注留痕,wave-2 brief §11);域名被归一函数拒收
        的行计数跳过、不抛异常 —— 收集证据索引先于 IP 重建跑
        (_strkeys.rebuild_with_keys),这里一抛整轮刷新跟着失败。跑完发
        一条聚合 INFO(行数 / 接受 / 拒绝 / 前三名原因),netapi_domains /
        ut1_ddos 同款。"""
        reasons: Counter[str] = Counter()
        rows = accepted = 0
        with open(self._path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    reasons["blank"] += 1
                    continue
                if line.startswith("#"):
                    reasons["comment"] += 1
                    continue
                rows += 1
                domain = normalize_domain(line)
                if domain is None:
                    reasons["domain-rejected"] += 1
                    continue
                accepted += 1
                yield domain, self._row_evidence()
        logger.info(
            "sgitf_ai_agents keys harvest: rows=%d accepted=%d rejected=%d "
            "top=%s", rows, accepted, rows - accepted,
            ", ".join(f"{k}={v}" for k, v in reasons.most_common(3)) or "-")
