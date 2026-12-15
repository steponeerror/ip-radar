from dataclasses import dataclass, field
from typing import Any, Optional

from . import _logodds as _lo


@dataclass
class FeedHealth:
    name: str
    last_updated: Optional[str]
    is_stale: bool


@dataclass
class SourceHealth:
    name: str
    loaded: bool
    record_count: int
    last_updated: Optional[str]
    is_stale: bool
    covered_ips: int = 0
    covered_v6_nets: int = 0
    error: Optional[str] = None
    feeds: Optional[list["FeedHealth"]] = None   # 多 feed 源(如 cloud_ranges);单 feed 源不填


# ── New typed internal model ──

@dataclass
class SourceAttribution:
    """Single source's contribution to a field."""
    source: str
    value: Any
    reliability: float = 0.0
    authoritative: bool = False


@dataclass
class MergedField:
    """Merged result for a single scalar field."""
    value: Any
    confidence: int                     # 0-100
    algorithm: str = "voting"           # "cascade" | "voting" | "logodds" | "pcr6" | "authority" | "specificity"
    sources: list[SourceAttribution] = field(default_factory=list)
    alternatives: list = field(default_factory=list)   # [{value, probability 0-100}](仅 logodds 多类别,spec §6)
    context: Optional[dict] = None   # 登记声明下挂行(abuse-context 2026-10-18):白名单键自单证人 extra 透传,声明非融合不进 conf;None=缺席,to_dict 不写键


@dataclass
class EvidenceObservation:
    """Single source's raw observation of one IP (MISP Attribute analog)."""
    source: str
    classification_type: str                 # IntelMQ classification.type
    verdict: str = "malicious"               # malicious|suspicious|benign|informational
    reliability: float = 0.5
    first_seen: Optional[str] = None         # ISO-8601 +00:00; ordinal across sources
    last_seen: Optional[str] = None          # ISO-8601; newest activity per source
    confidence: Optional[int] = None         # source-native (threatfox %, abuseipdb score)
    malware_name: Optional[str] = None       # raw lowercase, NOT normalized
    comment: Optional[str] = None
    reporter_count: Optional[int] = None     # intra-source reporters (abuseipdb)
    tags: list = field(default_factory=list)
    native_categories: list = field(default_factory=list)
    source_refs: dict = field(default_factory=dict)   # scalar refs only
    extra: dict = field(default_factory=dict)         # arbitrary structured -> STIX x_*


@dataclass
class AssetStatement:
    """Single source's statement about one asset attribute. Pure陈述; no scoring."""
    source: str
    value: Any                              # bool (is_proxy) or str (carrier)
    native_type: Optional[str] = None       # source-native subtype, e.g. "VPN"/"PUB"/"DCH"


@dataclass
class ClassificationAssessment:
    """Corroboration result for one classification.type group."""
    type: str
    verdict: str
    detected: bool
    confidence: int | None                   # 0-100, log-odds 后验；仅由指控章(malicious/suspicious)源求和,纯存档组退回全量(spec 2026-09-06)。文件哈希不打分(#1041,所有者 2026-12-11 裁)——哈希组恒 None、algorithm "none"
    algorithm: str
    sources: list  # list[SourceAttribution]
    corroborated: bool                       # 「非派生且系数大于 0」的独立源 ≥2(#522,2026-11-28;判式=_logodds.corroborated_after_dedup,取代旧「谱系去重后源数 ≥2」及纯 derived 组互证算印证的 grill Q2 2026-10-11 语义)
    reporter_total: int = 0
    verdict_conflict: bool = False           # 真对立:benign × 指控同场(spec 2026-09-06;benign②源接入 #188 起真实产出:infra_services 良性断言与指控同场即 True,如 223.5.5.5)
    has_archive: bool = False                # 组内存档章在场(informational;只展示不计分,黄灯数据源)
    malware_names: list[str] = field(default_factory=list)   # de-duplicated, e.g. ["win.vidar"]
    details: list[dict] = field(default_factory=list)        # per-source rich info
    # 详情归一汇总层(ADR 0027 决策 2,详情增量票 2):三键由
    # _detail_summary.summarize_details 一处算出,随 to_dict 出海;
    # 逐源原始记录(malware_names/details/extra)一个字不动,网页/CSV/
    # STIX/评估(票 3–5)都读这份,不在前端各算一份。
    detail_families: list[str] = field(default_factory=list)
    detail_first_seen: Optional[str] = None
    detail_last_seen: Optional[str] = None


# 指控章全仓单一真源(_merge._assess_classification 与 _eval/anchors.py 引用之,
# A2 遗留三处字面量收口):只有 malicious/suspicious 证人进 P(恶意) 后验;
# 存档(informational)证人只展示不计分。
_ACCUSING = frozenset({"malicious", "suspicious"})

# 判定优先级后端 Python 面单一真身(前端 threatDisplay.ts 的 VERDICT_RANK
# 是同序的 TS 镜像,不在守卫范围;#515,#510 评审遗留的三份手抄收口;#513 只对拍了
# 前两份):malicious > suspicious > benign > informational,未知值按 99 兜底。
# _merge._assess_classification 的组判定与 LookupResult.threat_summary 的顶层
# 选角都 import 这一份;scripts/fusion_replay_gate.py 因「模块级只许 stdlib」
# 约束(tests/core/test_fusion_replay_gate_import.py 钉)保留手抄,对拍测试在
# tests/core/test_manual_contract.py(#515 起「只有一份」守卫 + 该份手抄对拍)。
VERDICT_PRECEDENCE = {
    "malicious": 0, "suspicious": 1, "benign": 2, "informational": 3,
}


@dataclass
class LookupResult:
    """Complete IP lookup result."""
    ip: str
    country: MergedField
    city: MergedField
    asn: MergedField
    as_name: MergedField
    ip_range: MergedField
    is_isp: bool
    classifications: dict   # dict[str, ClassificationAssessment]
    attributes: dict = field(default_factory=dict)   # dict[str, list[AssetStatement]] — pure陈述
    error: str | None = None
    is_reserved: bool = False
    city_zh: Optional[str] = None      # display-only zh name of winning city
    location: Optional[dict] = None       # display-only {lat, lon, accuracy_radius?, time_zone?} (geolite, spec 2026-08-25; tz 信息维度批 2026-10-10)
    registration: Optional[dict] = None   # display-only {registry, reg_country?, alloc_date?, status?} 单证人(rir_delegated 旁路;reg_country ≠ 地理国)
    as_org: Optional[MergedField] = None # ASN→组织级名称(查询期 join,caida_asorg;b/asorg-anycast 2026-10-10);asn 无解或钩子源缺席则 None
    abuse_contact: Optional[MergedField] = None  # 滥用联系邮箱(per-IP 标量,无 join 钩子;rir_abuse 单证人,无证人/错误/保留地址结果均 None 同 as_org 缺席语义)
    org_name: Optional[MergedField] = None  # 注册组织名(per-IP 标量;rir_abuse 2026-10-18,rir_org 第二证人 #949 票 2 平局 rir_abuse 胜;≠ as_org 路由层组织;无证人 None 同缺席语义)
    asof: float | None = None             # F2/S37 时钟锚(epoch 秒):threat_summary 重融合按锚刻衰减;None = 墙钟(默认逐位不变)

    def threat_summary(self, *, by_publisher: bool = False) -> dict:
        """Fused single-view verdict: the worst detected group's verdict by
        precedence (module-level VERDICT_PRECEDENCE above; #515 收口后与组判定
        同一份表). Top-level confidence is NOT the worst group's own score —
        it is recomputed from the pooled accuser evidence (refusion below).

        One-line answer for downstream integrations (fail2ban action, Graylog
        lookup table, Wazuh script): verdict + confidence + detected types,
        plus the CDN/service flag so consumers can skip bans on infra edges.

        first_hand_source_count(#521 出海数字统一;#576 返工起与印证旗
        同一条流水线,2026-11-29 主会话裁):对每个 detected 的指控
        分类组(verdict in _ACCUSING)各调一次 _logodds.first_hand_votes
        (该组 detail 级指控明细,该组类型,asof 锚),取源名并集的
        个数 —— 印证旗判「≥2」时数的就是同一批源(accuser_pool →
        dedup_lineage → 非派生且系数 > 0,资格滤单一真源
        _logodds._first_hand_names),两个判式不存在「对不对得上」的
        问题。两个后果见 first_hand_votes docstring(系数 0 源不算
        第一手指控源;转载者强于原创时 dedup_lineage 现行取舍两者
        都留,徽标 2、旗亮)。sources 名单照旧列全(证据不灭失);
        未 detected 组的指控明细不计入(与网页旧口径 sources.size
        同底)。纯展示口径,不进评分、不随置信度走;网页徽标读这个
        源数、随 /api/query 的 threat 字段出海,CSV、fail2ban 读的
        是同一个置信度。
        键侧 by_publisher=True 时(#1059,评审 P2-6):不从各组取并集,
        直接从顶层池化去重池取,与分类组过同一道同发布者去重,徽标数才
        和「已印证」对得上;IP 侧 by_publisher=False 走上面的老路,逐字节不变。

        by_publisher(#1059):键侧传真 —— 顶层池化与分类组过同一道同
        发布者去重,不然徽标数(first_hand_source_count)与各组的
        「已印证」对不上;缺省关,IP 侧逐位不变。
        """
        detected = [v for v in self.classifications.values() if v.detected]
        # 第一手指控源(#576 返工):逐 detected 指控组调 first_hand_votes
        # (与印证旗同一条流水线,资格滤单一真源 _first_hand_names),
        # 组间取并集计数。detected 为空时并集为空,与 confidence 走哪
        # 条分支无关;first_hand 的 detected 滤比 confidence 池严一档,
        # detail 集是池的子集,reliability 读取面不比池新增(无新
        # KeyError 面)。asof 锚与下方重融合池同款 _now,提前算一次共用。
        _now = _lo.asof_to_now(self.asof)
        first_hand: set[str] = set()
        if not by_publisher:
            # 逐 detected 指控组调 first_hand_votes(IP 侧,缺省路径):
            for v in self.classifications.values():
                if v.detected and v.verdict in _ACCUSING:
                    first_hand.update(_lo.first_hand_votes(
                        ((d["source"], d["reliability"], d.get("first_seen"),
                          v.type, d.get("last_seen"))   # 末位 last_seen(#523)
                         for d in v.details
                         if d.get("verdict") in _ACCUSING),
                        now=_now, by_publisher=by_publisher))
        if detected:
            worst = min(detected, key=lambda v: VERDICT_PRECEDENCE.get(v.verdict, 99))
            verdict = worst.verdict
            # 证据级重融合(spec 2026-10-04-refusion §3;共识 2026-10-04):顶层置信度不再是最坏组选角,而是把
            # 全部指控组(malicious/suspicious)的证人明细池化后重算 P(恶意) 后验——
            # 多类别佐证计入。同源跨组取 max(不双计),再走与组内同一套
            # coefficient → dedup_lineage → assertion_confidence 流水线;
            # 单指控组时数字恰好退化为该组 confidence(恒等)。asof
            # (F2/S37)随查询锚入 → to_dict() 时免重查引擎,快照可复算。
            # 池化循环单源化(issue #246,_logodds.accuser_pool——此前为
            # 第 6 份同构内联拷贝):跨组 ctype 逐 detail 携带作第 4 元
            # (各证据按自己类型的半衰期衰减);指控章判定(组级 +
            # detail 级双滤)在生成器内预滤,形态留调用方(#244 判例:
            # 判定面各异,helper 不吞)。排序口径随 helper 统一 sorted:
            # 此前插入序喂 dedup_lineage,仅 Σ 浮点求和顺序有理论 ulp
            # 缝,confidence 为 round 后整数,回放闸门 C2 前后对照把关。
            deduped = _lo.accuser_pool(
                ((d["source"], d["reliability"], d.get("first_seen"), v.type,
                  d.get("last_seen"))   # 末位 last_seen(#523 时钟按最近见到)
                 for v in self.classifications.values()
                 if v.verdict in _ACCUSING
                 for d in v.details
                 if d.get("verdict") in _ACCUSING),
                now=_now, by_publisher=by_publisher)
            # 池非空 ⟹ dedup 非空(现行谱系表下最强非 derived 源必存活,
            # 不会被剔除),以 deduped 判空与旧 if pool: 等价
            if deduped:
                confidence = _lo.assertion_confidence([c for _, c in deduped])
                if by_publisher:
                    # #1059 顶层徽标合起来算:池化后的同发布者去重池直接
                    # 取第一手名。逐组各算再取并集会把同发布者跨组成员
                    # (threatfox 在 c2 组、urlhaus 在另一组)数成两个,
                    # 与各组「已印证」对不上。
                    first_hand = set(_lo._first_hand_names(deduped))
            else:
                # 空池边界:detected 但无指控证据(纯存档组/无 details 的旧载荷)
                # → 沿用现行选角(worst-first 组内 max,informational 组参与),
                # 绝不让空池 σ(0)=50 泄漏。(与网页 threatDisplay.threatSummary 对齐;
                # 回归:66.132.186.179 桌面 65 vs 网页 94)
                confidence = max(v.confidence for v in detected if v.verdict == verdict)
        else:
            verdict = "benign"
            confidence = 0
        attr_stmts = self.attributes.get("service", []) + self.attributes.get("is_cdn", [])
        is_cdn = any(
            "cdn" in str(getattr(a, "native_type", "") or "").lower()
            or getattr(a, "value", None) in ("cdn", True)
            for a in attr_stmts
        )
        return {
            "verdict": verdict,
            "confidence": confidence,
            "types": sorted(v.type for v in detected),
            "is_cdn": is_cdn,
            "first_hand_source_count": len(first_hand),
        }

    def to_dict(self, *, by_publisher: bool = False) -> dict:
        return {
            "ip": self.ip,
            "country": _field_to_dict(self.country),
            "city": _field_to_dict(self.city),
            "city_zh": self.city_zh,
            "location": self.location,
            "registration": self.registration,
            "asn": _field_to_dict(self.asn),
            "as_name": _field_to_dict(self.as_name),
            "as_org": (_field_to_dict(self.as_org)
                       if self.as_org is not None else None),
            "abuse_contact": (_field_to_dict(self.abuse_contact)
                              if self.abuse_contact is not None else None),
            "org_name": (_field_to_dict(self.org_name)
                         if self.org_name is not None else None),
            "ip_range": _field_to_dict(self.ip_range),
            "is_isp": self.is_isp,
            "threat": self.threat_summary(by_publisher=by_publisher),
            "classifications": {
                k: classification_to_dict(v, by_publisher=by_publisher)
                for k, v in self.classifications.items()
            },
            "attributes": {
                key: [{"source": s.source, "value": s.value, "native_type": s.native_type}
                      for s in stmts]
                for key, stmts in self.attributes.items()
            },
            **({"error": self.error} if self.error else {}),
            "is_reserved": self.is_reserved,
        }


def classification_to_dict(ca: ClassificationAssessment, *,
                           by_publisher: bool = False) -> dict:
    """分类组 → 出海字典（原 LookupResult.to_dict 内联字典原样搬出，#1041：
    哈希行用同一个函数出组字典，键序不会出现两种）。键的顺序一个不换：
    老键序不动;新键(publishers / publisher_total / same_publisher)只在
    键侧(by_publisher=True)且真归并(同一发布者真有两个以上源)时追加
    在 sources 之后(#1059;数据类零新字段 —— STIX 登记门
    destination_tables_complete 按数据类字段对账,加字段即扩契约)。"""
    d = {
        "type": ca.type,
        "verdict": ca.verdict,
        "detected": ca.detected,
        "confidence": ca.confidence,
        "algorithm": ca.algorithm,
        "corroborated": ca.corroborated,
        "reporter_total": ca.reporter_total,
        "verdict_conflict": ca.verdict_conflict,
        "has_archive": ca.has_archive,
        "malware_names": ca.malware_names,
        "details": ca.details,
        "detail_families": ca.detail_families,
        "detail_first_seen": ca.detail_first_seen,
        "detail_last_seen": ca.detail_last_seen,
        "sources": [
            _attribution_to_dict(s) for s in ca.sources
        ],
    }
    if by_publisher:
        groups = _lo.publisher_groups(s.source for s in ca.sources)
        merged = [p for p, m in groups.items() if len(m) > 1]
        if merged:   # 写键条件:只在真归并时写(#1059 裁决;所有者选
                     # 「键行恒写」时,这一行换成 `if groups:`)
            d["publishers"] = list(groups)
            d["publisher_total"] = len(groups)
            d["same_publisher"] = [{"publisher": p, "sources": groups[p]}
                                   for p in merged]
    return d


def _attribution_to_dict(s: SourceAttribution) -> dict:
    return {
        "source": s.source,
        "value": s.value,
        "reliability": s.reliability,
        "authoritative": s.authoritative,
    }


def _field_to_dict(f: MergedField) -> dict:
    d = {
        "value": f.value,
        "confidence": f.confidence,
        "algorithm": f.algorithm,
        "sources": [_attribution_to_dict(s) for s in f.sources],
    }
    if f.alternatives:
        d["alternatives"] = f.alternatives
    # 下挂行非空才序列化(与 alternatives 条件序列化同例):context 是可选
    # 附属非槽契约,缺席恒不写键(公网 Out extra=allow 透传)
    if f.context:
        d["context"] = f.context
    return d
