# backend/ipdb/_eval/metrics.py
"""The 8 core metrics. Each returns Metric(value, n). Set unit: (ip, type).

Snapshots are {ip: LookupResult.to_dict()}. The fused dict carries per-source
attribution under classifications[type].sources[], so set-membership metrics
(MC/CG/Conflict/OC) derive from snapshots; FP-proxy runs over the candidate's
MC IPs; other% runs over the candidate source's raw distribution.
"""
import ipaddress
from dataclasses import dataclass, field
from typing import Any

from .ablation import Snapshot
from .._logodds import accuser_pool, corroborated_after_dedup
from .accusation import is_accusation



@dataclass
class Metric:
    value: float
    n: int = 0
    detail: Any = None        # optional structured payload (e.g. list of types)


def pairs(snapshot: Snapshot, candidate_src: str | None = None) -> set[tuple[str, str]]:
    """All (ip, type) pairs in a snapshot. If candidate_src given, only pairs
    that source asserts (used for OC / P(S))."""
    out: set[tuple[str, str]] = set()
    for ip, res in snapshot.items():
        for ctype, ca in res.get("classifications", {}).items():
            if candidate_src is None:
                out.add((ip, ctype))
            elif candidate_src in {s.get("source") for s in ca.get("sources", [])}:
                out.add((ip, ctype))
    return out


#757:8 个标量合并字段在 to_dict() 里的键(_types.py _field_to_dict)。写死
# 而不从 _evidence.SCALAR_SLOTS 推导——槽名 country_code 序列化成键 country
# (展示契约 ≠ 槽名),推导要维护一张映射表,不如写死 + 键集钉子测试
# (test_eval_metrics::test_field_pairs_keys_match_to_dict)防 to_dict 改键名
# 时本函数静默漏数。is_isp 不在集合:槽收集进 field_values 但融合结果是
# 裸 bool,无 sources 归因,数不了(宁少算,哲学 3)。
_FIELD_KEYS = frozenset({
    "country", "city", "asn", "as_name", "ip_range",
    "as_org", "abuse_contact", "org_name",
})


def field_pairs(snapshot: Snapshot, source_name: str) -> set[tuple[str, str]]:
    """All (ip, field) pairs where source_name appears in any of the 8 scalar
    merged fields' sources[] attribution. Sibling of pairs(): pairs() reads
    classifications[type].sources (classification sources), this reads the
    merged-field sources[] (geo/asn scalar sources). #757: scalar-slot
    sources (category="geo_asn") have no classification_type, so pairs()
    is structurally empty for them and the n-floor never saw their field
    testimony. Fields counted here are the to_dict() keys listed in
    _FIELD_KEYS (see comment there for why it is not derived from
    SCALAR_SLOTS, and why is_isp is excluded — under-count on purpose).
    """
    out: set[tuple[str, str]] = set()
    for ip, res in snapshot.items():
        for key in _FIELD_KEYS:
            # as_org / abuse_contact / org_name 在 to_dict 里可能是 None
            # (_types.py _field_to_dict 对无融合结果的槽返 None),or-{} 兜住
            for s in (res.get(key) or {}).get("sources", []):
                if s.get("source") == source_name:
                    out.add((ip, key))
    return out


def mc(baseline: Snapshot, candidate: Snapshot, candidate_src: str,
       total_corpus_pairs: int) -> Metric:
    """Marginal Coverage = pairs present with candidate, absent in baseline
    (differential contribution), normalized over corpus pairs."""
    cand_pairs = pairs(candidate)
    base_pairs = pairs(baseline)
    added = cand_pairs - base_pairs
    denom = total_corpus_pairs or 1
    return Metric(value=len(added) / denom, n=denom, detail=sorted(added))


def _group_pool(snapshot: Snapshot, ip: str, ctype: str) -> list[tuple[str, float]]:
    """谱系去重后的指控池——生产同款数学(_assess_classification,
    循环体单源化 issue #244 —— _logodds.accuser_pool):只数指控票
    (malicious/suspicious),再逐源取最强系数,最后 dedup_lineage。存档
    (informational)票只展示不计分,镜像生产 corroboration 口径
    (spec 2026-09-06 决策 8)。缺 verdict 键 = 不算指控(#529 裁决
    2026-11-28,宁少算;旧口径兑底 malicious,九处收成 accusation.
    is_accusation 后统一)。"""
    ca = (snapshot.get(ip, {}).get("classifications") or {}).get(ctype, {})
    # 指控章判定单一口径:accusation.is_accusation(#529;缺「判定」键不算指控)
    return accuser_pool(
        ((d["source"], d.get("reliability", 0.5), d.get("first_seen"),
          ctype, d.get("last_seen"))   # 末位 last_seen(#523 时钟同生产)
         for d in ca.get("details", [])
         if is_accusation(d) and d.get("source")),
        ctype)


def _effective_votes(snapshot: Snapshot, ip: str, ctype: str) -> int:
    """谱系去重后的池大小(源个数读数口径)。印证旗判式不在此:
    #522 起旗 = corroborated_after_dedup(非派生且系数非零 ≥2),
    cg 走该判式;本函数只服务池大小读数与既有测试钉子。"""
    return len(_group_pool(snapshot, ip, ctype))


def cg(baseline: Snapshot, candidate: Snapshot, candidate_src: str) -> Metric:
    """Corroboration Gain: pairs where the production corroboration predicate
    (corroborated_after_dedup,#522 丙口径:非派生且系数非零 ≥2)flips
    False -> True because of the candidate (D5/B3: a shadowed derived source
    gains nothing;旧「谱系去重后有效票 1 -> >=2」判式被 #522 取代)。"""
    gained = []
    for ip, res in candidate.items():
        for ctype, ca in res.get("classifications", {}).items():
            if candidate_src not in {s.get("source") for s in ca.get("sources", [])}:
                continue
            before = corroborated_after_dedup(_group_pool(baseline, ip, ctype))
            after = corroborated_after_dedup(_group_pool(candidate, ip, ctype))
            if not before and after:
                gained.append((ip, ctype))
    return Metric(value=len(gained), n=len(gained), detail=gained)


def conflict(baseline: Snapshot, candidate: Snapshot) -> Metric:
    """Pairs where verdict_conflict newly appears (False->True).

    2026-09-06: verdict_conflict 语义 = 真对立(benign × 指控);现有源
    全部不产出 benign → 恒 0,benign 源接入后自然复活(spec §6)。"""
    newly = []
    for ip, res in candidate.items():
        for ctype, ca in res.get("classifications", {}).items():
            now = bool(ca.get("verdict_conflict", False))
            before = bool(baseline.get(ip, {})
                          .get("classifications", {}).get(ctype, {})
                          .get("verdict_conflict", False))
            if now and not before:
                newly.append((ip, ctype))
    return Metric(value=len(newly), n=len(newly), detail=newly)


def oc(baseline: Snapshot, candidate: Snapshot, candidate_src: str) -> Metric:
    """Overlap coefficient of the candidate's asserted pairs vs the union of
    others' asserted pairs. OC = |A ∩ B| / min(|A|,|B|). Advisory."""
    a = pairs(candidate, candidate_src=candidate_src)
    others = pairs(baseline)                       # baseline = candidate off = others only
    inter = a & others
    denom = min(len(a), len(others)) or 1
    return Metric(value=len(inter) / denom, n=len(a))


def fp_proxy(candidate_mc_ips: list[str], benign) -> Metric:
    """Benign-infrastructure hit rate over the candidate's MC IPs."""
    if not candidate_mc_ips:
        return Metric(value=0.0, n=0)
    pct = benign.overall_hit_pct(candidate_mc_ips)
    return Metric(value=pct, n=len(candidate_mc_ips),
                  detail=benign.hit_pct(candidate_mc_ips))


def other_pct(source_pairs_by_type: dict[str, int]) -> Metric:
    """Fraction of the candidate source's rows mapping to 'other'.
    #747:`_invalid_ips` 是跳过计数不是类型票,不入分母(other% 不被稀释)。
    下划线前缀 = 标记键,不与 classification_type 命名空间共用(评审记一笔
    B:今天没有叫 invalid_ips 的类型,一旦有就撞,前缀根除)。"""
    counted = sum(v for k, v in source_pairs_by_type.items()
                  if k != "_invalid_ips")
    other = source_pairs_by_type.get("other", 0)
    # 分母 or 1 只防除零;n 报真数(评审建议 1:空分布 n=0,不把兜底值泄进读数)。
    return Metric(value=other / (counted or 1), n=counted)


def confidence_uplift(baseline: Snapshot, candidate: Snapshot) -> Metric:
    """Mean Δconfidence on pairs the candidate corroborates (where source count
    grew). Supporting metric."""
    deltas = []
    for ip, res in candidate.items():
        for ctype, ca in res.get("classifications", {}).items():
            now = ca.get("confidence", 0)
            before = (baseline.get(ip, {}).get("classifications", {})
                      .get(ctype, {}).get("confidence", 0))
            now_n = len(ca.get("sources", []))
            before_n = len(baseline.get(ip, {}).get("classifications", {})
                           .get(ctype, {}).get("sources", []))
            if now_n > before_n:
                deltas.append(now - before)
    return Metric(value=(sum(deltas) / len(deltas)) if deltas else 0.0,
                  n=len(deltas))


def dead_slot_fill(baseline: Snapshot, candidate: Snapshot) -> Metric:
    """Classification types present in candidate but entirely absent in baseline."""
    base_types = {ctype for res in baseline.values()
                  for ctype in res.get("classifications", {})}
    cand_types = {ctype for res in candidate.values()
                  for ctype in res.get("classifications", {})}
    filled = sorted(cand_types - base_types)
    return Metric(value=len(filled), n=len(filled), detail=filled)


def compute_other_distribution(source, rng=None,
                               parser_face: bool | None = None) -> dict[str, int]:
    """Count the candidate source's rows by classification_type, for other%.
    Samples candidates via corpus.sample_source_ips (default = parser face
    since #1674; old regex face via IP_RADAR_EVAL_PARSER_FACE=0)
    plus a per-IP query to resolve the type.
    parser_face(#1674 T6 PR-B):透传 sample_source_ips 的面开关(None =
    跟随环境开关:不带 = 解析器面(#1674 翻缺省);0 = 旧面)。"""
    from .corpus import _source_raw_text, sample_source_ips
    from .._registry import expand_payloads
    if source is None or _source_raw_text(source) is None:
        return {}
    counts: dict[str, int] = {}
    invalid = 0
    for ip in sample_source_ips(source, 200, rng, parser_face=parser_face):
        # #747 查询层第二道闸(采样层守卫之外):非法键不许进
        # source.query → ip_to_int(12 月月轮 all 腿 AddressValueError:
        # Octet 460 (> 255) in '460.0.3.4' 判例);跳过计数进返回结构,
        # 不静默(哲学 3/6)。
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            invalid += 1
            continue
        res = source.query(ip)
        ctype = None
        if isinstance(res, list):
            # 步 2 返工 5:载荷两态(#575)——元素是证据 dict,或多证据
            # 源的「证据 dict 列表」;平铺一层再取类型。展开函数与查询
            # 接口同一份(#654:原这里自抄循环,与注册表展开同义),
            # 否则嵌套新格式库上类型全记成 "blacklist",other% 静默算错。
            for ev in expand_payloads(res):
                ctype = (ev.get("classification_type")
                         if isinstance(ev, dict) else None)
                if ctype:
                    break
        elif isinstance(res, dict):
            ctype = res.get("classification_type")
        counts[ctype or "blacklist"] = counts.get(ctype or "blacklist", 0) + 1
    if invalid:
        # 下划线前缀标记键:跳过计数不是 classification_type(评审记一笔 B)。
        counts["_invalid_ips"] = invalid
    return counts


def detail_increment_readout(baseline: Snapshot, candidate: Snapshot,
                             candidate_src: str,
                             horizon_days: int) -> dict[str, Metric]:
    """详情增量读数 DI_family / DI_time(ADR 0027 决策 1,只测量不持门;
    设计稿 detail-increment-design.md §2.2 推荐定义、§2.4 tags 不计)。

    分母(设计稿钦定,候选独占地址不进——那里的详情按定义全是新的,
    归独占率回答):候选 ON 时触达(candidate_src 归因在某 classification
    的 sources[])且 OFF 时池内已有命中(baseline 该 ip classifications
    非空)的地址数,记 n。三个数:

    - DI_family:分子 = 家族词元不在同址 others 词元并集的地址数;
      **分母收窄**为「n 中候选带家族名的」(另报共享分母,防小样本,
      设计稿 §2.2 原文「分母收窄为…另报这个收窄后的分母」);
    - DI_time_earlier_first_seen / DI_time_later_last_seen:各占比,
      共享分母 n。

    除零口径:分母 0 → value 报 0.0、n 报真数 0(other_pct 同例,评审
    建议 1;不把兜底值泄进读数)。命中数与共享/收窄分母全在 detail dict
    里(report._metric_to_json 只对 dict detail 出 JSON,list detail
    照旧不进,工件体积守恒)。归一规则单一真源 = _detail_summary.
    detail_increment(家族词元、last_seen 语义、时间阈值全部同一处)。
    """
    from .._detail_summary import detail_increment, family_token
    denom_ips: list[str] = []
    cand_rows_by_ip: dict[str, list[dict]] = {}
    for ip, res in candidate.items():
        rows = [d for ca in res.get("classifications", {}).values()
                for d in ca.get("details", [])
                if d.get("source") == candidate_src]
        # 触达 = 候选归因在场(details 只是判定材料,归因以 sources[] 为准
        # ——与 pairs(candidate, candidate_src) 同谓词);独占 = baseline
        # 无命中,不进分母(设计稿 §2.2)。
        touched = any(candidate_src in {s.get("source")
                                        for s in ca.get("sources", [])}
                      for ca in res.get("classifications", {}).values())
        if touched and baseline.get(ip, {}).get("classifications"):
            denom_ips.append(ip)
            cand_rows_by_ip[ip] = rows
    n = len(denom_ips)
    fam_hits = earlier_hits = later_hits = 0
    n_family = 0
    for ip in denom_ips:
        others = [d for ca in baseline[ip].get("classifications", {}).values()
                  for d in ca.get("details", [])]
        verdict = detail_increment(cand_rows_by_ip[ip], others,
                                   horizon_days=horizon_days)
        if any(family_token(d.get("malware_name")) is not None
               for d in cand_rows_by_ip[ip]):
            n_family += 1
        fam_hits += verdict["family"]
        earlier_hits += verdict["earlier_first_seen"]
        later_hits += verdict["later_last_seen"]
    return {
        # 分母收窄(设计稿 §2.2):n_family = 0 → 0.0(n 报真 0)
        "DI_family": Metric(value=fam_hits / (n_family or 1), n=n_family,
                            detail={"shared_denominator": n,
                                    "family_hits": fam_hits}),
        "DI_time_earlier_first_seen": Metric(
            value=earlier_hits / (n or 1), n=n,
            detail={"earlier_first_seen_hits": earlier_hits}),
        "DI_time_later_last_seen": Metric(
            value=later_hits / (n or 1), n=n,
            detail={"later_last_seen_hits": later_hits}),
    }
