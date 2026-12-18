"""Merge strategies, evidence fusion, and source attribution
(log-odds 模型, spec 2026-08-29;纯本地情报源,无线上 enricher)。"""

from typing import Any

import ipaddress
from collections import defaultdict
from functools import lru_cache


@lru_cache(maxsize=200_000)
def _parse_net(cidr: str) -> ipaddress.IPv4Network | ipaddress.IPv6Network:
    """Cached version-aware network parse. Range strings (e.g. '10.0.0.0/24',
    '2001:db8::/32') repeat heavily across queries, so parse each distinct
    string once. Family is carried by the returned network object."""
    return ipaddress.ip_network(cidr, strict=False)

from ._types import (
    SourceAttribution, MergedField,
    EvidenceObservation, ClassificationAssessment,
    VERDICT_PRECEDENCE,
    _ACCUSING,
)
from . import _logodds as _lo
from ._detail_summary import summarize_details


def to_observation(
    source: str,
    raw: dict,
    *,
    classification_type: str,
    verdict: str,
    reliability: float,
) -> EvidenceObservation:
    """Normalize a source's raw evidence dict into an EvidenceObservation.

    `raw` may override `classification_type`/`verdict` (e.g. a source whose
    type/verdict varies per entry). Unknown keys are ignored.
    """
    def _opt(key):
        return raw.get(key)

    mal = _opt("malware_name")
    return EvidenceObservation(
        source=source,
        classification_type=_opt("classification_type") or classification_type,
        verdict=_opt("verdict") or verdict,
        reliability=reliability,
        first_seen=_opt("first_seen"),
        last_seen=_opt("last_seen"),
        confidence=_opt("confidence"),
        malware_name=(mal.lower() if isinstance(mal, str) else mal),
        comment=_opt("comment"),
        reporter_count=_opt("reporter_count"),
        tags=list(_opt("tags") or []),
        native_categories=list(_opt("native_categories") or []),
        source_refs=dict(_opt("source_refs") or {}),
        extra=dict(_opt("extra") or {}),
    )


# ── Source reliability and authority maps ──
# 运行时由 _registry 从源 attr 派生填充(spec 2026-08-28 §5.1)。
# 对象身份不变:ipdb/__init__ re-export 绑定同一对象(tests/core/
# test_metadata_derivation.py:113 身份断言;#317 收口后读点一律走
# effective_reliability,_stix_export/_to_attributions 不再 import 表本体),
# 严禁重新赋值——只允许 clear()+update()。
#
# 治理红线(2026-09-02 修正案,落地记录见 CHANGELOG.md):
# 声明 r 永不自动派生自 eval;eval 只可产出 advisory 建议列,采纳必须走
# 人审 PR 且 diff 引用 eval 报告编号;运行时融合只读已提交常量(本表);
# θ 恒为印证(corroboration)语义,不得当 accuracy。
SOURCE_RELIABILITY: dict[str, float] = {}
AUTHORITATIVE_SOURCES: dict[str, list[str]] = {}


def effective_reliability(
    name: str, *, payload_r: float | None = None, attr_r: float | None = None,
    per_row: bool = False,
) -> float:
    """有效 r 单一解析入口(#293):SOURCE_RELIABILITY 表(含 _calibrated.json
    导入期覆盖)命中 > payload_r > attr_r > 0.5;读侧不做任何钳制(钳制在
    填装侧)。对象身份不变式单点持有:表只许 clear+update 原地改,严禁
    重新赋值(ipdb/__init__ re-export 绑定同一对象;_eval/audit 绑的是
    _logodds.DERIVED_SOURCES,不依赖本表身份)。

    per_row(票 #1349,裁决 Q15,2026-12-18 所有者):源声明了按行可靠度
    (SourceBase.per_row_reliability)且 payload 显式写了 r 时,行内值
    在读表之前直接返回——表与校准文件都被让过;payload 缺键的行仍走
    表,声明开关 ≠ 关闭校准。现役只有 threatfox 打开(AI 行 0.50/0.60,
    整源 attr 0.85 不许盖)。"""
    if per_row and payload_r is not None:
        return payload_r
    r = SOURCE_RELIABILITY.get(name)
    if r is not None:
        return r
    if payload_r is not None:
        return payload_r
    if attr_r is not None:
        return attr_r
    return 0.5


# ── Attribution builder ──

def _to_attributions(
    source_values: dict[str, Any], field: str
) -> list[SourceAttribution]:
    """Build SourceAttribution list from raw {source_name: value} dict."""
    attributions = []
    auth_list = AUTHORITATIVE_SOURCES.get(field, [])
    for src, value in source_values.items():
        rel = effective_reliability(src)
        auth = src in auth_list
        attributions.append(SourceAttribution(src, value, rel, auth))
    return attributions


# ── Scalar merge strategies (return MergedField) ──

class FactualVoting:
    """Voting model for factual fields (country, ASN)."""

    def __init__(self, field="country_code", default=None):
        self.field = field
        self.default = default

    def merge(self, source_values: dict[str, Any], context: dict) -> MergedField:
        attributions = _to_attributions(source_values, self.field)
        valid = [
            a for a in attributions
            if a.value is not None and a.value != "" and a.value != "N/A" and a.value != 0
        ]
        if not valid:
            return MergedField(self.default, 0, "voting", attributions)
        if len(valid) == 1:
            return MergedField(valid[0].value, 50, "voting", attributions)
        # Weighted voting (spec 2026-08-16): vote weight = reliability.
        # Winner = highest Σ weight; ties (compare after round(·,9) — different
        # multisets that are mathematically equal differ by float ulp residue)
        # break by higher max single reliability, then lexicographically
        # smallest member source name. Confidence = winner's share of total
        # weight, half-up (int(x+0.5): Python round() is banker's rounding).
        groups: dict[Any, list[SourceAttribution]] = {}
        for a in valid:
            groups.setdefault(a.value, []).append(a)
        ranked = sorted(
            groups.items(),
            key=lambda kv: (
                -round(sum(a.reliability for a in kv[1]), 9),
                -max(a.reliability for a in kv[1]),
                min(a.source for a in kv[1]),
            ),
        )
        best_val, best_members = ranked[0]
        total = sum(a.reliability for a in valid)
        conf = int(sum(a.reliability for a in best_members) / total * 100 + 0.5)
        return MergedField(best_val, conf, "voting", attributions)


class LogOddsVoting:
    """log-odds 多类别融合(spec 2026-08-29 §3.2/§4)。

    每候选值 Σ logit(r)(标量字段无 first_seen → 不衰减),背景质量归一;
    MAP 值 + conf = P(MAP);alternatives 输出后验降序(0-100)。"""

    def __init__(self, field="country_code", default=None):
        self.field = field
        self.default = default

    def merge(self, source_values: dict[str, Any], context: dict) -> MergedField:
        attributions = _to_attributions(source_values, self.field)
        valid = [a for a in attributions
                 if a.value is not None and a.value != "" and a.value != "N/A" and a.value != 0]
        if not valid:
            return MergedField(self.default, 0, "logodds", attributions)
        deduped = _lo.dedup_lineage(
            [(a.source, _lo.logit(a.reliability)) for a in valid])
        keep = {s for s, _ in deduped}
        s_by_value: dict[Any, float] = {}
        for a in valid:
            if a.source in keep:
                s_by_value[a.value] = s_by_value.get(a.value, 0.0) + _lo.logit(a.reliability)
        probs = _lo.multicategory_posterior(s_by_value)
        ranked = sorted(probs.items(), key=lambda kv: (-kv[1], str(kv[0])))
        best_val, best_p = ranked[0]
        alts = [{"value": v, "probability": round(p * 100, 1)} for v, p in ranked]
        return MergedField(best_val, round(best_p * 100), "logodds",
                           attributions, alts)


class NamingAuthority:
    """Authority model for naming fields (as_name, as_org).

    cn_isp once held a CN/HK/MO/TW authority branch (conf 90) — removed when
    cn_isp stopped emitting as_name (spec 2026-08-19 §4.3 D6): region names like "香港" were
    polluting the org slot. First valid by reliability order wins; see git
    history if a CN authority source ever returns."""

    def __init__(self, field: str = "as_name",
                 context_fields: tuple[str, ...] = ()):
        self.field = field
        # 登记声明下挂行(abuse-context 批,2026-10-18,词汇表 CONTEXT.md):
        # 白名单键自单证人 extra 透传,声明非融合不进 conf;() = 无通道,
        # org_name 等既有槽位语义零变化(context 恒 None)
        self.context_fields = context_fields

    def merge(self, source_values: dict[str, Any], context: dict) -> MergedField:
        attributions = _to_attributions(source_values, self.field)
        valid = [a for a in attributions if a.value and a.value != "N/A"]
        if not valid:
            return MergedField("N/A", 0, "authority", attributions)
        best = sorted(valid, key=lambda a: (-a.reliability, a.source))[0]
        # 下挂行通道:仅单证人(证人≠1 恒 None,防御——未来第二证人入场
        # 时声明归属才无歧义);缺席键不造、全缺 → None(宁少算)
        ctx = None
        if self.context_fields and len(valid) == 1:
            w_extra = ((context.get("field_extras") or {})
                       .get(self.field, {}).get(best.source) or {})
            # 值形归一(详情增量 1,2026-12-06,brief-t1):descr 类属性在
            # 纪元里恒为 str(rir_abuse.iter_objects 单值取首见非空),但
            # 通道按白名单键防御两形:list/tuple → 保序 "; " 连成一行展示;
            # 空串/仅空白当没有(宁少算)。
            ctx = {}
            for k in self.context_fields:
                if k not in w_extra:
                    continue
                v = w_extra[k]
                if isinstance(v, (list, tuple)):
                    v = "; ".join(str(x) for x in v)
                if isinstance(v, str) and not v.strip():
                    continue
                ctx[k] = v
            ctx = ctx or None
        # 单源 conf=r 公理:r=.825 → 83;Python round() 是银行家取整(82.5→82),
        # 故 half-up(同 FactualVoting conf 口径)。grill Q3 2026-10-11 裁决:
        # 只统一 NamingAuthority;assertion_confidence/LogOddsVoting 的 round() 不动。
        return MergedField(best.value, int(best.reliability * 100 + 0.5),
                           "authority", attributions, context=ctx)


class RangeSpecificity:
    """Specificity model for CIDR ranges (both address families).

    Cross-family attributions are dropped: ``ip_addr not in net`` is True
    for a v4 network vs v6 address (stdlib ``in`` returns False, never
    raises), so only same-family candidates reach the prefixlen max —
    prefixlen stays comparable because survivors share the query's family.
    """

    def __init__(self):
        self.field = "ip_range"

    def merge(self, source_values: dict[str, Any], context: dict) -> MergedField:
        attributions = _to_attributions(source_values, self.field)

        # Prefer the addr parsed once in lookup(); fall back to parsing the
        # raw ip string (standalone/test calls without a pre-parsed addr).
        ip_addr = context.get("addr")
        if ip_addr is None and context.get("ip"):
            try:
                ip_addr = ipaddress.ip_address(context["ip"])
            except (ipaddress.AddressValueError, ValueError):
                ip_addr = None

        valid: list[tuple[
            ipaddress.IPv4Network | ipaddress.IPv6Network,
            SourceAttribution]] = []
        for a in attributions:
            if not a.value or a.value == "N/A":
                continue
            try:
                net = _parse_net(a.value)
            except (ipaddress.AddressValueError, ValueError):
                continue
            if ip_addr is not None and ip_addr not in net:
                continue
            valid.append((net, a))

        if not valid:
            return MergedField("N/A", 0, "specificity", attributions)
        if len(valid) == 1:
            return MergedField(valid[0][1].value, 50, "specificity", attributions)

        most_specific = max(valid, key=lambda na: na[0].prefixlen)
        return MergedField(most_specific[1].value, 85, "specificity", attributions)


# ── malware_name 占位词(工单 #503,2026-11-27)──
# abuse.ch ThreatFox 对「有人报了地址但没归到任何已命名家族」的记录,家族
# 一列填 "unknown"(线上文件 ip:port 行占 15,177/38,384 = 39.5%,2026-11-27
# 实测,是最常见的值)。查询期整理时当作没有值:不进 malware_names、不写
# details[].malware_name;原始值仍在 extra.malware_printable("Unknown
# malware"),证据不丢。只加 unknown 一个词——unknown_rat/stealer/loader/
# webinject 表示「知道类别、不知道家族」,信息比光秃秃的 unknown 多,不动。
_MALWARE_PLACEHOLDERS = frozenset({"unknown"})


def _has_malware_family(name) -> bool:
    """malware_name 有值判定:None/空串照旧算没有值;占位词(去首尾空白、
    不分大小写)也算没有值(工单 #503)。非字符串的值照旧当有值——
    to_observation 对非字符串的 malware_name 原样透传,本票不改这条行为
    (master 上 123 会被保留,这里不能因为它不是字符串就崩)。"""
    return bool(name) and not (isinstance(name, str)
                               and name.strip().lower() in _MALWARE_PLACEHOLDERS)


def _assess_classification(
        group: list, *, asof: float | None = None,
        score: bool = True,
        by_publisher: bool = False) -> ClassificationAssessment:
    """Assess one classification.type group of observations.

    by_publisher(#1059):键侧传真 —— 指控池在转载去重之后再做同发布者
    去重(同一发布者的几个源算一个证人);缺省关,IP 侧逐位不变。"""
    obs = group
    ctype = obs[0].classification_type

    # Deterministic verdict precedence (malicious > suspicious > benign >
    # informational). Replaces silent obs[0].verdict first-wins. 表的唯一真身
    # = _types.VERDICT_PRECEDENCE(#515 收口,#510 评审遗留;勿回抄字面量,
    # tests/core/test_manual_contract.py 的「只有一份」守卫会红)。
    distinct_verdicts = {o.verdict for o in obs}
    verdict = min(distinct_verdicts, key=lambda v: VERDICT_PRECEDENCE.get(v, 99))
    if verdict not in VERDICT_PRECEDENCE:
        # All verdicts unknown: min() over ties is set-iteration-order dependent
        # (process-nondeterministic), so fall back to sorted order for determinism.
        # 入口已拒(_registry.ingest,#515:带 classification_type + 空裁决的
        # 记录不进观测),这里只是兜底,防御留着。
        verdict = sorted(distinct_verdicts)[0]
    # log-odds 后验(spec 2026-08-29 §3.1/§3.2):每源独立按自己的
    # first_seen 衰减;同源多观测不复合(重复广播只计最强单条断言,
    # §3.3 宁少算不多算);谱系去重后求和;σ → conf。
    # 冲突 = 真对立:benign 断言与指控章同场(spec 2026-09-06 §2.2)。
    # 定级分歧(指控 × 存档)不再是冲突 —— 由 has_archive 黄灯表达。
    verdict_conflict = ("benign" in distinct_verdicts
                        and any(o.verdict in _ACCUSING for o in obs))

    if score:
        # 投票资格 = 指控章;存档章只展示不计分(spec 2026-09-06)。
        # 核心不变式:confidence 仅由 voters 决定 —— 增删存档观测不改变数字。
        # 纯存档组(voters 空)退回全量 Σ(决策 5/乙:平滑淡出,不跳变)。
        # 同源取 max 在投票观测内执行;仅存档观测的源不产生系数但保留展示。
        voters = [o for o in obs if o.verdict in _ACCUSING]
        pool = voters if voters else obs
        # F2/S37 时钟锚:asof 非空时衰减按锚刻而非墙钟(月度读数可复现);
        # None → coefficient 默认墙钟,现网行为逐位不变。
        _now = _lo.asof_to_now(asof)
        # 指控池循环单源化(issue #244,_logodds.accuser_pool):指控章判定
        # 在上方 voters-else-回退池调用方预滤(回退池含非指控观测,helper 不
        # 再滤);排序口径插入序→sorted(2026-10-30 grill Q2 人裁,仅池列表
        # 序,Σ/conf/计数不变,回放闸门把关)
        deduped = _lo.accuser_pool(
            # 五元组(#523 时钟改「最近见到」优先):第 4 元仍是组 ctype,
            # 末位带 last_seen——时钟按 last_seen 可解析优先,退 first_seen
            ((o.source, o.reliability, o.first_seen, ctype, o.last_seen)
             for o in pool),
            ctype, now=_now, by_publisher=by_publisher)
        confidence = _lo.assertion_confidence([c for _, c in deduped])
        # 已印证只数指控源(决策 8)。判式(#522,2026-11-28 丙口径,单一
        # 真源 _logodds.corroborated_after_dedup,评测重算同调一份):谱系
        # 去重后「非派生且系数大于 0」的独立投票源 ≥2。旧判式「谱系去重后
        # 源数 ≥2」及其现状注记(issue #183,2026-10-24;grill Q2 2026-10-11
        # 裁定内「纯 derived 组互证仍算 corroborated」,_eval/agg_share.py
        # 占比披露)被 #522 取代——纯派生互证与零系数源抬旗不再亮旗。
        corroborated = bool(voters) and _lo.corroborated_after_dedup(deduped)
        algorithm = "logodds"
    else:
        # 文件哈希不打分（#1041，所有者 2026-12-11 裁）：不进 log-odds 池，
        # 只出证据；corroborated 由调用方按非聚合器源数另算。
        confidence = None
        algorithm = "none"
        corroborated = False
    # 存档在场提示(黄灯):组内存在 informational 观测(未知 verdict 不触发)。
    has_archive = any(o.verdict == "informational" for o in obs)
    # 源名去重后必须 sorted 展开(issue #1062):set 迭代序随
    # PYTHONHASHSEED 漂,跨进程字节比对(重启前后快照)会假红;Σ/conf/
    # 计数零变,只定展示数组序。先例:指控池列表序→sorted(2026-10-30
    # grill Q2 人裁,先例处=本函数 score 分支 voters/指控池注与
    # _logodds.accuser_pool)。
    distinct_sources = sorted({o.source for o in obs})

    # Dedupe sources by name: one source emitting multiple observations in a
    # group yields a single attribution (reliability is source-level, identical
    # across its observations).
    sources = [
        SourceAttribution(source=src, value=True,
                          reliability=next(o.reliability for o in obs
                                           if o.source == src),
                          authoritative=False)
        for src in distinct_sources
    ]
    reporter_total = sum(o.reporter_count or 0 for o in obs)

    # ── Rich fields — surface per-source context to the API ──
    # 占位词 unknown 不算家族(#503):abuse.ch 用它表示「未归到任何已命名
    # 家族」;原始值仍在 extra.malware_printable,证据不丢。
    malware_names = sorted({o.malware_name for o in obs
                            if _has_malware_family(o.malware_name)})

    details: list[dict] = []
    for o in obs:
        d: dict[str, Any] = {"source": o.source, "reliability": o.reliability,
                             "verdict": o.verdict}
        # 占位词 unknown 不写家族(#503),原始值仍在 extra.malware_printable。
        if _has_malware_family(o.malware_name):
            d["malware_name"] = o.malware_name
        if o.confidence is not None:
            d["native_confidence"] = o.confidence
        if o.first_seen:
            d["first_seen"] = o.first_seen
        if o.last_seen:
            d["last_seen"] = o.last_seen
        if o.comment:
            d["comment"] = o.comment
        if o.tags:
            d["tags"] = list(o.tags)
        if o.reporter_count is not None:
            d["reporter_count"] = o.reporter_count
        if o.extra:
            d["extra"] = dict(o.extra)      # FULL extra, not just native_type
        if o.native_categories:
            d["native_categories"] = list(o.native_categories)
        details.append(d)

    # 详情归一汇总层(ADR 0027 决策 2;设计稿 §3 方案甲):家族词元并集、
    # 首见最早、末见最晚在此一处算出,随 to_dict 出海;上面的逐源 details
    # 与 malware_names 原样保留(证据不灭失)。归一规则见
    # _detail_summary.summarize_details(占位词/前缀/时间语义全在那边)。
    summary = summarize_details(details)

    return ClassificationAssessment(
        type=ctype, verdict=verdict, detected=True, confidence=confidence,
        algorithm=algorithm, sources=sources, corroborated=corroborated,
        reporter_total=reporter_total, verdict_conflict=verdict_conflict,
        has_archive=has_archive,
        malware_names=malware_names, details=details,
        detail_families=summary["detail_families"],
        detail_first_seen=summary["detail_first_seen"],
        detail_last_seen=summary["detail_last_seen"],
    )


def assess_evidence(group: list) -> ClassificationAssessment:
    """只整理一组观测的证据，不算分（文件哈希不打分，#1041）：confidence None、
    algorithm "none"；corroborated 这里恒 False，由调用方按源数另算。
    by_publisher 写死 True(#1059):哈希行只在键侧出现,序列化面
    (classification_to_dict 的三新键)照键侧口径走。"""
    return _assess_classification(group, score=False, by_publisher=True)


def group_observations(observations: list) -> dict[str, list]:
    """把观测按 classification_type 分组（原 _registry.fuse 内联段原样搬出，
    #1041：哈希汇总要用与 IP 路径一模一样的分组，搬比抄好——两份抄本迟早
    不一样）。良性观测并进每个指控组；没有指控组时良性行自己成一组。

    benign② 良性断言注入(#188,2026-10-24):verdict=="benign" 的观测
    不按自身 ctype 独立分组,而是 type-agnostic 注入每个指控组同场 ——
    任意指控类型 × 良性断言 = 真对立,由 _assess_classification 既有
    benign×指控逻辑产 verdict_conflict(spec 2026-09-06 设计的机制面,
    本票只接线;固定 ctype(如 other)方案否决:223.5.5.5 的 tweetfeed
    指控恰好是 other,但 blacklist 型指控会漏接,任意性不可接受)。
    分组语义与判例见下文（#188 评审A P2 缓议：未来第二个良性源异
    ctype 时会全部并入首源 ctype 组、组标签失真——今日单良性源不可达，
    扩源时须改分组键）。

    宁少算不变式自动成立：良性证人不在 _ACCUSING → 不投票（组 conf 与
    顶层重融合池逐位不变）；corroborated 仅指控源；precedence 恒指控胜
    （良性不压制指控）。无指控组时良性断言以自身 ctype 成组 = 纯良性面
    （verdict=benign, conf≈r）——区别于①无证据弃权（顶层恒
    benign/0）；纯良性组不产 STIX Indicator（_stix_export 仅指控章）。"""
    benign_obs = [o for o in observations if o.verdict == "benign"]
    groups: dict[str, list] = defaultdict(list)
    for o in observations:
        if o.verdict == "benign":
            continue
        groups[o.classification_type].append(o)
    if benign_obs:
        if groups:
            for grp in groups.values():
                grp.extend(benign_obs)
        else:
            groups[benign_obs[0].classification_type].extend(benign_obs)
    return groups
