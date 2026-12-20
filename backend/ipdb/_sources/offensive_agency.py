"""offensive.agency — 公网暴露的攻击型 AI 智能体实例地址(每日 hosts.ndjson)。

上游 https://www.offensive.agency/api(数据由 ONYPHE 的互联网扫描得出),
每天发布一批对公网开放、没有访问控制的攻击型 AI 智能体控制台地址,带
智能体名与 confirmed / probable 两档检测。断言口径引站方原文(round-1.md
存档):「A listed IP runs an exposed instance. That says nothing about who
runs it or why: researchers, students, penetration testers and attackers
all appear here.」——是主机角色观测,不说它攻击过谁、也不说运营者是谁。

License: CC BY 4.0。Attribution is required: 「Data by ONYPHE
(https://www.onyphe.io), published by offensive.agency. Free to use,
please credit both.」(上游 STIX identity 对象原文)。署名落点:本
docstring、前端 CSV_ATTRIBUTION 表、手册附录源表行、每条证据的
extra.source_url 主机页链接。

行形状(字段以 2026-12-18 快照 dev/offensive-agency/hosts.ndjson 为准):
每行一个 JSON 对象、一址一行;``ip`` / ``active`` / ``first_seen`` /
``last_seen`` / ``agents[]``(slug / name / level / ports / families)/
``network``(asn / org / country / kind / rdns)/ ``domains[]`` /
``cohosting``(c2 / classes)/ ``clusters`` / ``sources`` / ``links``。
每个地址上每个智能体出一条证据(#1350 Q10):classification_type =
offensive-ai-agent、verdict malicious、native_categories = 智能体显示名、
标签 exposed-instance;extra 带档位、端口、指纹族、网络位置(asn / as_org
/ country 只进 extra,不进标准槽)、关联域名、同机 C2 框架名与主机页
链接。规模实测(2026-12-18 快照,7,145 行 → 过滤后 6,771 个地址
(IPv4 6,768 + IPv6 3)、7,391 条证据。

收行规则(Q9,每条跳过都计数,重建结束打一行汇总日志):
- ``network.kind == "cdn"`` 的行丢(CDN 边缘不代表源站归属);
- ``sources == ["external"]`` 的行丢(纯外部来源,没有 ONYPHE 指纹);
- ``active`` 非 true、地址解析不了、两个日期都坏的行丢;
- 首见晚于末见的行丢两个时间(宁少算);只坏一个日期 → 只写好的那个;
- 智能体条目 ``level`` 不是 confirmed / probable 的丢该条(不猜档);
- slug 不在 AGENT_NAMES 清单里 → 显示名回落(上游 name,缺了再落
  slug)、WARNING 照常入库(上游加新智能体不该丢证据)。

下载守卫(validate_content):逐行要求 JSON 对象带七个必填键、行数在
下限与上限之间(2026-12-18 单日样本定的暂定值:下限 1,000、上限
25,000——站点全历史约 20,501 个地址,超过说明端点换成了别的东西;feed
只含近 7 天活跃地址,一批实例集体下线时行数会真实下跌,缩水守卫可能把
这种真跌当半份,拒收后果只是多用一天旧文件,下次刷新自愈)、日期不晚于
今天(UTC)+ 1 天(上游时区不明,留一天余量)。盘上有旧文件时加缩水
守卫:新行数 × 2 < 旧行数 → 拒收(ransomware_live 先例)。

按行可靠度(#1350 Q8):confirmed 行 0.70、probable 行 0.55,写在证据
行里。融合侧按行读取(#1349 的 ``per_row_reliability`` 开关,本源声明
``per_row_reliability = True``):``_merge.effective_reliability`` 在开关
开且行里带值时直接返回行内值,confirmed 行与类属性表值 0.70 同值,
probable 行融合时以行内 0.55 计(不被整源表值盖)。

原生置信度(Q24 照抄上游 STIX,2026-12-18 实测 stix.json 5,047 +
1,295 条 indicator):confirmed 85、probable 50。

下载:走基类默认下载(每天一次普通 GET,约 3.6 MB)。上游响应有 ETag
(2026-12-18 抓 hosts.ndjson 实测响应头 ``ETag: "16bd526eccb6e692326d"``)、
没有 Last-Modified(ETag 是否每天变、每天几点更新未核实,只抓过一次);
第一版不做条件 GET——下载层没有 304 处理,收到
304 不落新文件的话新鲜度(看文件 mtime)两天后就会误判过期;要做
If-None-Match 得先给健康面加「上游确认未变」的时间戳,另开票。
"""
from __future__ import annotations

import datetime as _dt
import json
import logging
from typing import Iterator

from ipaddress import ip_address

from .._evidence import Evidence
from .._source_base import Source, harvest_quiet

logger = logging.getLogger(__name__)

# 智能体 slug → 显示名(2026-12-18 快照的 33 个;显示名稳定 + 新 slug
# 出现时打 WARNING)。只用于显示与「新 slug」探针,不做匹配;行里的 slug
# 不在表里 → 用上游行里的 name,连 name 也缺 → 用 slug 当显示名、照常入库(Q14:ARTEX 项带已知基础设施
# 域名 artex.lol,出处 Proofpoint ET OPEN sid 2072912/2072913 2026-12-07,
# 只是记录,不参与判定)。
AGENT_NAMES: dict[str, str] = {
    "aida": "AIDA",
    "airecon": "AIRecon",
    "aiscan-n": "AiScan-N",
    "artex": "ARTEX",                 # 已知基础设施域名 artex.lol(ET OPEN)
    "artex-cc": "ARTEX-CC",
    "autocve": "AutoCVE",
    "bug-bounty-platform": "Bug Bounty Platform",
    "bugtraceai": "BugTraceAI",
    "cairn": "Cairn",
    "chufeng-agent-core": "Chufeng Agent Core",
    "cyberstrike": "CyberStrike",
    "cyberstrikeai": "CyberStrikeAI",
    "decepticon": "Decepticon",
    "deepaudit": "DeepAudit",
    "hermes-agent": "Hermes Agent",
    "heimdall": "Heimdall",            # #1565:2026-12-20 生产日志新 slug(显示名 2026-12-20 对上游 hosts.ndjson 核实一致;表值优先,入表即覆盖上游 name)
    "hexstrike": "HexStrike AI",
    "luan1aoagent": "LuaN1aoAgent",
    "muteki": "Muteki",
    "neurosploit": "NeuroSploit",      # #1565:2026-12-20 生产日志新 slug(同上,已核实)
    "nyxstrike": "NyxStrike",
    "pentagi": "PentAGI",
    "pentestswarm": "Pentest-Swarm-AI",
    "redamon": "RedAmon",
    "redcell": "REDCELL",
    "sapper-v2": "sapper-v2",
    "strikeagent-atkbrain": "StrikeAgent AtkBrain-Flash",
    "strix": "Strix",
    "t3mp3st": "T3MP3ST",
    "viper": "Viper",
    "vulnclaw": "VulnClaw",
    "vulnerator-ai": "Vulnerator AI",
    "wormxgpt": "WormXGPT",
    "xalgorix": "Xalgorix",
    "z3r0": "Z3r0",
}

_REQUIRED_KEYS = ("ip", "active", "first_seen", "last_seen", "agents",
                  "network", "sources")

# 按行可靠度(Q8):confirmed / probable 两档;融合侧经 #1349 的
# per_row_reliability 开关按行读取(本源声明 True,probable 行 0.55 生效)。
_LEVEL_RELIABILITY = {"confirmed": 0.70, "probable": 0.55}
# 原生置信度(Q24,照抄上游 STIX,2026-12-18 实测)。
_LEVEL_CONFIDENCE = {"confirmed": 85, "probable": 50}


def _parse_day(raw) -> "_dt.date | None":
    """``YYYY-MM-DD`` → date;解析不了返回 None(调用方按规则计数)。"""
    if not isinstance(raw, str):
        return None
    try:
        return _dt.datetime.strptime(raw.strip(), "%Y-%m-%d").date()
    except ValueError:
        return None


class OffensiveAgencySource(Source):
    name = "offensive_agency"
    # #1510 切片 1:upstream STIX identity object verbatim (module note)
    data_license = "CC-BY-4.0"
    # name 逐字对齐前端 CSV_ATTRIBUTION 同源条目(#1520 评审 P2-2)。
    attribution = {"name": "offensive.agency (data by ONYPHE)", "url": "https://www.offensive.agency",
                  "text": "Data by ONYPHE (https://www.onyphe.io), published by offensive.agency. Free to use, please credit both."}
    category = "threat"
    url = "https://www.offensive.agency/api/v1/feeds/hosts.ndjson"
    filename = "offensive_agency.ndjson"
    fields = ("is_malicious",)
    classification_type = "offensive-ai-agent"   # 词表归 #1348
    verdict = "malicious"                        # Q8:两档都 malicious
    stale_days = 1
    refresh_period_h = 24                        # 日更;过期窗口取 2×周期 = 48h
    reliability = 0.70                # Q8 的 confirmed 档(类属性 = 表值)
    provenance_tier = "A"             # ONYPHE 自采互联网扫描,第一手
    infra_noise_filter = True         # #531:新源默认开(显式写);实测 kept ∩ curated = 0
    # #1443:去重率 1.000(键/载荷 6,513/6,513);两臂同输入实测纪元 v4
    # 5,505,024→6,537,216 字节(+18.8%):内联值变大后主库每页装的键变少,
    # 页统计见 readings.md。读数:docs/reports/2026-12-19-1443-dedup-roster/readings.md
    intern_payloads = False
    per_row_reliability = True        # Q15/#1349:probable 行 0.55 以行内值为准,
                                      # 不被整源表值 0.70 盖(confirmed 行与表同值)
    publisher = "ONYPHE"              # 2026-12-20 所有者裁(#1457 ②):同
                                      # ONYPHE 数据,与 sgitf_ai_agents(同步声明)
                                      # 归一家,评估算一个证人(#1059 publisher
                                      # 归并;原「缺省 = 源名」注释随双声明作废)

    # 守卫阈值(暂定值,单日样本;做成类属性供测试注入小夹具)
    MIN_ROWS = 1_000
    MAX_ROWS = 25_000
    DATE_TOLERANCE_DAYS = 1           # 上游时区不明,留一天余量

    def validate_content(self, text: str) -> str | None:
        """逐行守卫:每行 JSON 对象带必填键、agents 非空、日期可解析且不
        晚于今天 + 余量;行数在下限与上限之间;盘上有旧文件时加缩水守卫。
        任何一行不合格 → 整份拒收(RuntimeError 由基类 _reject_bad_content
        抛,旧文件一字节不动)。空白体与 HTML 错误页先走 ``super()``,
        基类两条文案("Empty response" / "HTML error page")原样保留。"""
        base = super().validate_content(text)
        if base is not None:
            return base
        n = 0
        today = _dt.datetime.now(_dt.timezone.utc).date()
        limit = today + _dt.timedelta(days=self.DATE_TOLERANCE_DAYS)
        pos = 0
        size = len(text)
        while pos <= size:
            nl = text.find("\n", pos)
            line = text[pos:] if nl == -1 else text[pos:nl]
            pos = size + 1 if nl == -1 else nl + 1
            line = line.strip()
            if not line:
                continue
            n += 1
            try:
                row = json.loads(line)
            except ValueError:
                return (f"{self.name}: line {n} is not valid JSON "
                        f"— refusing to overwrite existing data")
            if not isinstance(row, dict):
                return (f"{self.name}: line {n} is not a JSON object "
                        f"— refusing to overwrite existing data")
            for key in _REQUIRED_KEYS:
                if key not in row:
                    return (f"{self.name}: line {n} missing required key "
                            f"{key!r} — refusing to overwrite existing data")
            if not isinstance(row.get("agents"), list) or not row["agents"]:
                return (f"{self.name}: line {n} has empty/non-list agents "
                        f"— refusing to overwrite existing data")
            for key in ("first_seen", "last_seen"):
                day = _parse_day(row.get(key))
                if day is None:
                    return (f"{self.name}: line {n} has unparseable {key} "
                            f"(want YYYY-MM-DD) — refusing to overwrite "
                            f"existing data")
                if day > limit:
                    return (f"{self.name}: line {n} has future {key} "
                            f"({row[key]}) beyond the +{self.DATE_TOLERANCE_DAYS}d "
                            f"tolerance — refusing to overwrite existing data")
        if n == 0:
            return (f"{self.name}: no valid rows in response "
                    f"— refusing to overwrite existing data")
        if n < self.MIN_ROWS:
            return (f"{self.name}: only {n} row(s), below the floor "
                    f"{self.MIN_ROWS} — refusing to overwrite existing data")
        if n > self.MAX_ROWS:
            return (f"{self.name}: {n} rows above the ceiling "
                    f"{self.MAX_ROWS} (site full history is ~20,501 "
                    f"addresses; endpoint likely changed) — refusing to "
                    f"overwrite existing data")
        # 缩水守卫(ransomware_live 先例):新行数 × 2 < 旧行数 → 拒收
        if self._path.exists():
            try:
                old = sum(1 for l in self._path.read_text(
                    encoding="utf-8", errors="replace").splitlines() if l.strip())
            except OSError:
                old = 0
            if old and n * 2 < old:
                return (f"{self.name}: {n} rows is less than half the "
                        f"existing {old} rows (shrink guard) — refusing to "
                        f"overwrite existing data")
        return None

    # ── 解析(harvest → 基类 rebuild;infra gate / 时间绊线 / 提交回
    #    调全套都在基类 Source.rebuild 里,不覆写)──

    def harvest(self) -> Iterator[tuple[str, Evidence]]:
        """逐行 → 行过滤(Q9)→ 每个「地址 × 智能体」一条证据(Q10)。
        IPv6 地址原样 ``yield str(ip_address(...))``,分族归基类。每条跳过
        都计数,结束打一行汇总日志(netlas 先例)。"""
        skips = {"bad_line": 0, "bad_ip": 0, "inactive": 0, "cdn": 0,
                 "external_only": 0, "bad_dates": 0, "reversed_dates": 0,
                 "bad_level": 0}
        unknown_slugs: set[str] = set()
        # 按 bytes 读、json.loads(bytes):与守卫前置的基类解码口径
        # (errors="replace")对齐——字符串值里混进非法字节时守卫放行,
        # 这里逐字解码会在重建半路抛 UnicodeDecodeError(P2-5)。
        with open(self._path, "rb") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    row = json.loads(line)
                except ValueError:
                    skips["bad_line"] += 1
                    continue
                if not isinstance(row, dict):
                    skips["bad_line"] += 1
                    continue
                try:
                    ip = str(ip_address(str(row.get("ip") or "").strip()))
                except ValueError:
                    skips["bad_ip"] += 1
                    continue
                if row.get("active") is not True:
                    skips["inactive"] += 1
                    continue
                network = row.get("network") or {}
                if network.get("kind") == "cdn":
                    skips["cdn"] += 1
                    continue
                if row.get("sources") == ["external"]:
                    skips["external_only"] += 1
                    continue
                first_raw, last_raw = row.get("first_seen"), row.get("last_seen")
                first_day, last_day = _parse_day(first_raw), _parse_day(last_raw)
                if first_day is None and last_day is None:
                    # 两个时间都坏 = 衰减关闭、权重拉满,宁少算
                    skips["bad_dates"] += 1
                    continue
                # 只坏一个日期 → 只写好的那个(坏的那个不写);首见晚于
                # 末见 → 两个都丢、都不写,行照收(规则 7,计一条)
                first_seen = first_raw if first_day is not None else None
                last_seen = last_raw if last_day is not None else None
                if (first_day is not None and last_day is not None
                        and first_day > last_day):
                    skips["reversed_dates"] += 1
                    first_seen = last_seen = None

                domains_all = [d for d in (row.get("domains") or [])
                               if isinstance(d, dict) and d.get("name")]
                cohosting = row.get("cohosting") or {}
                asn = network.get("asn")
                org = network.get("org")
                country = network.get("country")
                rdns = network.get("rdns") or []
                kind = network.get("kind")
                sources = row.get("sources") or []
                html = (row.get("links") or {}).get("html") or ""
                source_url = ("https://www.offensive.agency" + html) if html else None

                for agent in row.get("agents") or []:
                    if not isinstance(agent, dict):
                        skips["bad_level"] += 1
                        continue
                    level = agent.get("level")
                    if level not in _LEVEL_RELIABILITY:
                        skips["bad_level"] += 1
                        continue
                    slug = str(agent.get("slug") or "").strip()
                    name = str(agent.get("name") or "").strip()
                    # 显示名稳定(§3.3):表值优先,上游改 name 不牵动显示;
                    # 表外 slug 用上游 name,name 缺失落 slug
                    display = AGENT_NAMES.get(slug) or name or slug \
                        or "unknown-agent"
                    if slug and slug not in AGENT_NAMES:
                        unknown_slugs.add(slug)
                    tags = ["exposed-instance", "offensive-agency"]
                    if slug:
                        tags.append(slug)
                    ports = sorted({p for p in (agent.get("ports") or [])
                                    if isinstance(p, int)})
                    families = [f for f in (agent.get("families") or [])
                                if isinstance(f, str) and f]
                    domains = [d["name"] for d in domains_all
                               if slug and slug in (d.get("agents") or {})]
                    extra: dict = {"level": level}
                    if ports:
                        extra["ports"] = ports
                    if families:
                        extra["families"] = families
                    if kind:
                        extra["network_kind"] = kind
                    if asn:
                        extra["asn"] = asn
                    if org:
                        extra["as_org"] = org
                    if country:
                        extra["country"] = country
                    if rdns:
                        extra["rdns"] = list(rdns)
                    if domains:
                        extra["domains"] = domains
                    c2_raw = cohosting.get("c2")
                    if isinstance(c2_raw, str):   # 上游改字符串不逐字符拆
                        c2_raw = [c2_raw]
                    c2 = [c for c in (c2_raw or [])
                          if isinstance(c, str) and c]
                    if c2:
                        extra["cohosted_c2"] = c2
                    classes = [c for c in (cohosting.get("classes") or [])
                               if isinstance(c, str) and c]
                    if classes:
                        extra["cohosting_classes"] = classes
                    if sources:
                        extra["upstream_sources"] = list(sources)
                    if source_url:
                        extra["source_url"] = source_url
                    # clusters 默认不进(Q1「不说运营者是谁」,簇标签像归属
                    # 判断);comment 不写(类型名、标签、署名链接已把话说完,
                    # Q26);malware_name 不写(智能体框架不是恶意软件名,Q26);
                    # asn / as_org / country 不进标准槽,只放 extra(Q26)。
                    yield ip, Evidence(
                        classification_type=self.classification_type,
                        verdict=self.verdict,
                        reliability=_LEVEL_RELIABILITY[level],
                        first_seen=first_seen,
                        last_seen=last_seen,
                        confidence=_LEVEL_CONFIDENCE[level],
                        native_categories=[display],
                        tags=tags,
                        extra=extra,
                    )
        total = sum(skips.values())
        if total:
            if not harvest_quiet():   # 采样面静音(#1671,design-1506 §7)
                logger.info(
                    "offensive_agency: skipped %d row(s) at load "
                    "(bad_line=%d bad_ip=%d inactive=%d cdn=%d external_only=%d "
                    "bad_dates=%d reversed_dates=%d bad_level=%d; data file "
                    "untouched)",
                    total, skips["bad_line"], skips["bad_ip"], skips["inactive"],
                    skips["cdn"], skips["external_only"], skips["bad_dates"],
                    skips["reversed_dates"], skips["bad_level"])
        for slug in sorted(unknown_slugs):
            logger.warning(
                "offensive_agency: unknown agent slug %r not in AGENT_NAMES "
                "— display name falls back to upstream name (or slug), "
                "rows kept", slug)
