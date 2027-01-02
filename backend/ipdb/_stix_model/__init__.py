"""Internal model → STIX 2.1 mapping tables and pure helpers (design cut A1).

地图(#2388 波 1,包化):
- 职责:内部模型 ↔ STIX 2.1 的映射表、种子/id 函数、时间回退、反向
  (对象 → 内部模型)函数与信封交叉核对;正文是原 `_stix_model.py` 原文。
- 入口:包外只用 `__all__` 里的 6 个名字;`_stix_build` / `_stix_export`
  是包内卫星,包外生产代码不得伸进去(import 合同门第二节管)。
- 改它先读:docs/reports/2027-01-02-restructure/design-revised.md §2.3/§2.4、
  #678 A1 任务书、tests/core/test_stix_model_rules.py。
- 不要放:stix2 构造(只在两卫星的 `_make` / `to_stix_bundle`)、
  组合根装配逻辑(归 `routers/query.py`)、源数据读侧(归 `_registry`)。

Task: #678 cut A step A1 — the mapping tables (对照表), seed/id functions,
time fallback, reverse (object → internal model) functions, and the
envelope cross-check. Everything here is a pure function over stdlib +
`_types` / `_logodds` / `_stix_export` — stix2 construction lives in
`_stix_build.py` (the only other module besides `_stix_export.py` that
imports stix2).

Three verdict spellings in one bundle (task §4.6 note; do NOT unify):
- `x_ipradar_verdict` on evidence objects  = the SOURCE ROW's verdict;
- `x_verdict` on fused indicator / opinion = the classification GROUP's
  verdict (legacy names kept — A2 projects back to the old shape);
- `x_ipradar_verdict` on the report object = the top-level threat summary
  verdict of the whole value.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from dataclasses import dataclass, fields as dc_fields
from datetime import datetime, timezone
from typing import Literal, Mapping, Optional
from uuid import UUID, uuid5

from .. import _keys
from .._logodds import parse_ts
from ._stix_export import (_CLASSIFICATION_INDICATOR_TYPES, _NS,
                           _get_src_reliability, _is_authoritative)
from .._types import (ClassificationAssessment, EvidenceObservation,
                      LookupResult, SourceAttribution, _ACCUSING)

# uuid5 from a pre-encoded byte string (hashlib copy of uuid5's algorithm):
# json.dumps can emit lone surrogates from source extra payloads, and
# UUID/str.encode would raise on them — encode with errors="surrogatepass"
# here so a hostile payload can never break id computation (task §5.1).


def _seed_uuid_bytes(data: bytes) -> str:
    digest = hashlib.sha1(_NS.bytes + data).digest()
    return str(UUID(bytes=digest[:16], version=5))


def seed_uuid(kind: str, *fields) -> str:
    """Deterministic bare UUID from (kind, *fields), uuid5 over the project
    namespace `_NS` (imported from `_stix_export`, never re-declared).
    Array encoding: json.dumps([kind, *fields], ensure_ascii=False,
    separators=(",", ":")), UTF-8 + errors="surrogatepass"."""
    payload = json.dumps([kind, *fields], ensure_ascii=False,
                         separators=(",", ":"))
    return _seed_uuid_bytes(payload.encode("utf-8", errors="surrogatepass"))


# ── Mapping tables (§4) ──────────────────────────────────────────────────

Kind = Literal["standard", "custom", "legacy", "envelope"]


@dataclass(frozen=True)
class Destination:
    """One landing spot of an internal field on a STIX object.

    attr     — property name on the STIX object; for kind="envelope" the
               position inside the verbatim block (e.g. "x_ipradar_evidence").
    kind     — standard = STIX spec property; custom = new x_ipradar_*
               property; legacy = old name the existing export already uses;
               envelope = lives only in the verbatim block.
    empty_ok — the value may be None/[] (the library drops such properties).
    note     — one-line why (philosophy 8: code records its decisions).
    """
    attr: str
    kind: Kind
    empty_ok: bool = False
    note: str = ""


# EvidenceObservation (13 fields per table; the dataclass has 13 + source…
# the key sets are pinned to the dataclass field names by gate 1a).
EVIDENCE_ACCUSING_DESTINATIONS: dict[str, tuple[Destination, ...]] = {
    # 指控证据 → indicator;作者是该源。confidence 不写标准字段:可信度是
    # 我们对源的估计,不是源自己的置信度(任务书 §4.2)。
    "source": (
        Destination("created_by_ref", "standard",
                    note="该源 identity 的 id"),
        Destination("x_ipradar_source", "custom", note="源名原文"),
    ),
    "classification_type": (
        Destination("indicator_types", "standard",
                    note="查 _CLASSIFICATION_INDICATOR_TYPES,缺的进 unknown"),
        Destination("x_ipradar_classification_type", "custom", note="原值"),
    ),
    "verdict": (
        Destination("x_ipradar_verdict", "custom",
                    note="源这一行的判定(非组判定;组判定是 x_verdict)"),
    ),
    "reliability": (
        Destination("x_ipradar_reliability", "custom",
                    note="不写标准 confidence:那是我们对源的估计"),
    ),
    "first_seen": (
        Destination("valid_from", "standard", note="按 §5.2 回退算出"),
        Destination("x_ipradar_first_seen", "custom", empty_ok=True,
                    note="原串,往返读回用"),
    ),
    "last_seen": (
        Destination("x_ipradar_last_seen", "custom", empty_ok=True,
                    note="不写 valid_until:那是「此后不再成立」,与末见不同"),
    ),
    "confidence": (
        Destination("x_ipradar_native_confidence", "custom", empty_ok=True,
                    note="源原生置信度"),
    ),
    "malware_name": (
        Destination("x_ipradar_malware_name", "custom", empty_ok=True,
                    note="非空时另出 malware 对象 + indicates 关系"),
    ),
    "comment": (
        Destination("description", "standard", empty_ok=True),
    ),
    "tags": (
        Destination("labels", "standard", empty_ok=True),
    ),
    "reporter_count": (
        Destination("x_ipradar_reporter_count", "custom", empty_ok=True),
    ),
    "native_categories": (
        Destination("x_ipradar_native_categories", "custom", empty_ok=True),
    ),
    "source_refs": (
        Destination("x_ipradar_source_refs", "custom",
                    note="{} 库照写,不用缺省"),
    ),
    "extra": (
        Destination("x_ipradar_extra", "custom"),
    ),
}

EVIDENCE_OTHER_DESTINATIONS: dict[str, tuple[Destination, ...]] = {
    # 非指控证据(存档/良性/未知判定)→ observed-data;作者仍是该源。
    # 不产 indicator_types、不写 name:下游没有任何字段能把它当可封禁对象。
    "source": (
        Destination("created_by_ref", "standard",
                    note="该源 identity 的 id(任务书 §4.3)"),
        Destination("x_ipradar_source", "custom", note="源名原文(§4.3)"),
    ),
    "classification_type": (
        Destination("x_ipradar_classification_type", "custom",
                    note="不产 indicator_types(存档行不指控;§4.3)"),
    ),
    "verdict": (
        Destination("x_ipradar_verdict", "custom",
                    note="源这一行的判定原值(§4.3)"),
    ),
    "reliability": (
        Destination("x_ipradar_reliability", "custom",
                    note="不写标准 confidence:那是我们对源的估计(§4.3)"),
    ),
    "first_seen": (
        Destination("first_observed", "standard", note="§5.2 回退"),
        Destination("x_ipradar_first_seen", "custom", empty_ok=True,
                    note="原串,往返读回用(§4.3)"),
    ),
    "last_seen": (
        Destination("last_observed", "standard", note="§5.2 回退"),
        Destination("x_ipradar_last_seen", "custom", empty_ok=True,
                    note="原串(§4.3)"),
    ),
    "confidence": (
        Destination("x_ipradar_native_confidence", "custom", empty_ok=True,
                    note="源原生置信度原值(§4.3)"),
    ),
    "malware_name": (
        Destination("x_ipradar_malware_name", "custom", empty_ok=True,
                    note="不出 malware 对象、不出 indicates(存档行不投票,§4.3)"),
    ),
    "comment": (
        Destination("x_ipradar_comment", "custom", empty_ok=True,
                    note="observed-data 无 description 规范属性,走自定义名(§4.3)"),
    ),
    "tags": (
        Destination("x_ipradar_tags", "custom", empty_ok=True,
                    note="observed-data 无 labels 落点,原值走自定义名(§4.3)"),
    ),
    "reporter_count": (
        Destination("number_observed", "standard", note="§5.3 夹到 1..1e9-1"),
        Destination("x_ipradar_reporter_count", "custom", empty_ok=True,
                    note="原值(含未夹前的形态,如字符串 '7';§4.3)"),
    ),
    "native_categories": (
        Destination("x_ipradar_native_categories", "custom", empty_ok=True,
                    note="原值(§4.3)"),
    ),
    "source_refs": (
        Destination("x_ipradar_source_refs", "custom",
                    note="{} 库照写,不用缺省(§4.3)"),
    ),
    "extra": (
        Destination("x_ipradar_extra", "custom", note="原值(§4.3)"),
    ),
}

# 源类声明 republishes 时另写的转载出处属性(源类属性,不属
# EvidenceObservation 字段;门 1 查属性名时算进来)。
EVIDENCE_EXTRA_PROPERTIES: tuple[str, ...] = ("x_ipradar_republishes",)

ASSESSMENT_DESTINATIONS: dict[str, tuple[Destination, ...]] = {
    # 指控分类组 → 融合 indicator(作者 ip-radar);15 字段全覆盖。
    "type": (
        Destination("x_classification_type", "legacy",
                    note="旧名,A2 投影回旧形状靠它"),
        Destination("indicator_types", "standard", note="查表,缺的 unknown"),
    ),
    "verdict": (
        Destination("x_verdict", "legacy", note="组判定;证据行判定是 x_ipradar_verdict"),
    ),
    "detected": (
        Destination("x_ipradar_detected", "custom"),
    ),
    "confidence": (
        Destination("confidence", "standard", note="0–100 整数(门 1d 守范围)"),
    ),
    "algorithm": (
        Destination("x_algorithm", "legacy"),
    ),
    "sources": (
        Destination("x_ipradar_sources", "custom",
                    note="每项 {source, value, reliability, authoritative},顺序照存"),
    ),
    "corroborated": (
        Destination("x_corroborated", "legacy"),
    ),
    "reporter_total": (
        Destination("x_ipradar_reporter_total", "custom"),
    ),
    "verdict_conflict": (
        Destination("x_ipradar_verdict_conflict", "custom"),
    ),
    "has_archive": (
        Destination("x_ipradar_has_archive", "custom"),
    ),
    "malware_names": (
        Destination("x_ipradar_malware_names", "custom", empty_ok=True),
    ),
    "details": (
        Destination("x_ipradar_details", "custom", note="折算行原样"),
    ),
    "detail_families": (
        Destination("labels", "standard", empty_ok=True,
                    note="只按组内指控行 summarize_details 重算(照 _stix_export §158-184)"),
        Destination("external_references", "standard", empty_ok=True,
                    note="同上,ipradar-detail-summary 条目"),
        Destination("x_ipradar_detail_families", "custom", empty_ok=True,
                    note="原值:对组内全部行算的 detail_families"),
    ),
    "detail_first_seen": (
        Destination("x_ipradar_detail_first_seen", "custom", empty_ok=True),
    ),
    "detail_last_seen": (
        Destination("x_ipradar_detail_last_seen", "custom", empty_ok=True),
    ),
}

OPINION_DESTINATIONS: dict[str, tuple[Destination, ...]] = {
    # 良性分类组 → opinion(作者 ip-radar)。与 4.4 相同的落点照抄,差异:
    # type → x_classification_type + explanation 的一部分(无 indicator_types、
    # 无 name);detail_families 只写 x_ipradar_detail_families(良性组没有
    # 指控行,labels/external_references 只按指控行重算)。
    "type": (
        Destination("x_classification_type", "legacy"),
    ),
    "verdict": (
        Destination("x_verdict", "legacy",
                    note="恒 benign;explanation 写「不是恶意的」"),
    ),
    "detected": (
        Destination("x_ipradar_detected", "custom"),
    ),
    "confidence": (
        Destination("confidence", "standard"),
    ),
    "algorithm": (
        Destination("x_algorithm", "legacy"),
    ),
    "sources": (
        Destination("x_ipradar_sources", "custom"),
    ),
    "corroborated": (
        Destination("x_corroborated", "legacy", note="良性组恒 False,照写"),
    ),
    "reporter_total": (
        Destination("x_ipradar_reporter_total", "custom"),
    ),
    "verdict_conflict": (
        Destination("x_ipradar_verdict_conflict", "custom",
                    note="良性组恒 False(_merge.py:322/351),照写不省"),
    ),
    "has_archive": (
        Destination("x_ipradar_has_archive", "custom"),
    ),
    "malware_names": (
        Destination("x_ipradar_malware_names", "custom", empty_ok=True),
    ),
    "details": (
        Destination("x_ipradar_details", "custom"),
    ),
    "detail_families": (
        Destination("x_ipradar_detail_families", "custom", empty_ok=True,
                    note="不写 labels/external_references:良性组无指控行"),
    ),
    "detail_first_seen": (
        Destination("x_ipradar_detail_first_seen", "custom", empty_ok=True),
    ),
    "detail_last_seen": (
        Destination("x_ipradar_detail_last_seen", "custom", empty_ok=True),
    ),
}

# LookupResult 字段 → 落点(多对象;所在对象记在 note,门 1a 只查键集合)。
RESULT_DESTINATIONS: dict[str, tuple[Destination, ...]] = {
    "ip": (
        Destination("value", "standard",
                    note="被查对象;同时是证据对象 pattern/object_refs 与融合 Indicator pattern 里的值"),
    ),
    "country": (
        Destination("country", "standard", note="location,带 confidence(现有写法)"),
        Destination("x_ipradar_merged_fields.country", "custom",
                    note="整个 MergedField 字典,写在被查对象"),
    ),
    "city": (
        Destination("city", "standard", note="location"),
        Destination("x_ipradar_merged_fields.city", "custom", note="被查对象"),
    ),
    "asn": (
        Destination("number", "standard", note="autonomous-system"),
        Destination("x_ipradar_merged_fields.asn", "custom", note="被查对象"),
    ),
    "as_name": (
        Destination("name", "standard", note="autonomous-system"),
        Destination("x_ipradar_merged_fields.as_name", "custom", note="被查对象"),
    ),
    "ip_range": (
        Destination("x_ipradar_merged_fields.ip_range", "custom",
                    note="网段在 STIX 2.1 无官方写法,只进 merged_fields(被查对象)"),
    ),
    "as_org": (
        Destination("x_ipradar_as_org", "custom", note="autonomous-system"),
    ),
    "city_zh": (
        Destination("x_ipradar_city_zh", "custom", note="被查对象"),
    ),
    "location": (
        Destination("latitude", "standard", note="location"),
        Destination("longitude", "standard", note="location"),
        Destination("x_ipradar_accuracy_radius", "custom", note="location"),
        Destination("x_ipradar_time_zone", "custom", note="location"),
    ),
    "registration": (
        Destination("x_ipradar_registration", "custom", note="整块原样;被查对象"),
    ),
    "abuse_contact": (
        Destination("x_ipradar_abuse_contact", "custom", note="被查对象"),
    ),
    "org_name": (
        Destination("x_ipradar_org_name", "custom", note="被查对象"),
    ),
    "is_isp": (
        Destination("x_ipradar_is_isp", "custom", note="被查对象"),
    ),
    "is_reserved": (
        Destination("x_ipradar_is_reserved", "custom", note="被查对象"),
    ),
    "attributes": (
        Destination("x_ipradar_attributes", "legacy",
                    note="{键: [{source, value, native_type}]},现有写法;被查对象"),
    ),
    "classifications": (
        Destination("x_ipradar_classifications", "envelope",
                    note="指控组→融合 indicator(§4.4)、良性组→opinion(§4.5)、信息性组不出对象"),
    ),
    "error": (
        Destination("x_ipradar_error", "custom", note="report,有才写"),
    ),
    "asof": (
        Destination("x_ipradar_asof", "custom", note="report,epoch 秒原值"),
    ),
}

RELATION_DESTINATIONS: dict[str, tuple[Destination, ...]] = {
    "fused_to_evidence": (
        Destination("relationship_type", "standard", note="derived-from"),
        Destination("source_ref", "standard", note="融合 Indicator 或良性 opinion"),
        Destination("target_ref", "standard",
                    note="该组全部证据对象;含发布者 Indicator(A2:组内发布者"
                         "行的 indicator_stix_id 在已入列对象里时也出一条)"),
    ),
    "fused_to_intrusion_set": (
        Destination("relationship_type", "standard", note="indicates"),
        Destination("source_ref", "standard", note="融合 Indicator"),
        Destination("target_ref", "standard",
                    note="团伙 intrusion-set(publisher_indicates,设计 6.5;"
                         "A2 新产关系)"),
    ),
    "evidence_to_malware": (
        Destination("relationship_type", "standard", note="indicates"),
        Destination("source_ref", "standard", note="指控证据的 Indicator"),
        Destination("target_ref", "standard", note="malware(家族名)"),
    ),
    "fused_to_malware": (
        Destination("relationship_type", "standard", note="indicates"),
        Destination("source_ref", "standard", note="融合 Indicator"),
        Destination("target_ref", "standard",
                    note="malware;只认组内指控行的家族名"),
    ),
    "subdomain_to_registrable": (
        Destination("relationship_type", "standard", note="related-to"),
        Destination("description", "standard",
                    note="带公共后缀表版本(照 to_stix_bundle_for_key 的 subdomain related-to 描述)"),
        Destination("x_ipradar_relation", "custom", note='"subdomain-of"'),
        Destination("x_ipradar_first_seen", "custom", empty_ok=True,
                    note="原样块 related 项的值"),
        Destination("x_ipradar_last_seen", "custom", empty_ok=True),
        Destination("x_ipradar_observations", "custom", empty_ok=True),
        Destination("x_ipradar_trigger", "custom", empty_ok=True),
    ),
    "address_to_location": (
        Destination("relationship_type", "standard", note="related-to(现有写法)"),
    ),
    "address_to_asn": (
        Destination("relationship_type", "standard", note="belongs-to(现有写法)"),
    ),
    "source_republishes": (
        Destination("relationship_type", "standard", note="derived-from"),
        Destination("source_ref", "standard", note="转载源的 identity"),
        Destination("target_ref", "standard", note="原创源的 identity"),
    ),
    "domain_resolves_to": (
        Destination("relationship_type", "standard", note="resolves-to(#1051 D5)"),
        Destination("source_ref", "standard",
                    note="域名 domain-name:键自身或补的主机对象(URL 键)"),
        Destination("target_ref", "standard",
                    note="ipv4-addr / ipv6-addr / domain-name;目标对象不传"
                         "显式 id,库规范 UUIDv5(与 IP 键 bundle 同号)"),
        Destination("start_time", "standard",
                    note="记录首见(完整时间戳,缺不产关系,§0.2 e)"),
        Destination("stop_time", "standard", empty_ok=True,
                    note="仅不再 current 且 last_seen > first_seen 时写"
                         "(stix2 3.0.2 强制严格大于)"),
        Destination("x_ipradar_resolver", "custom", empty_ok=True,
                    note="索引按名记的行级解析器真值;空时不写,不写死"),
        Destination("x_ipradar_observations", "custom",
                    note="记录观测次数"),
        Destination("x_ipradar_ttl", "custom", empty_ok=True,
                    note="0 是合法存活时间照写,不按真值判空吞掉"),
        Destination("x_ipradar_window_days", "custom",
                    note="索引窗口天数"),
    ),
}


def destination_tables_complete() -> list[str]:
    """Gate 1a helper: return the internal field names missing from (or
    extra in) each table vs. the dataclass field sets. Empty list = all
    five tables exactly cover their dataclasses."""
    errors: list[str] = []
    checks = (
        ("EVIDENCE_ACCUSING_DESTINATIONS", EvidenceObservation),
        ("EVIDENCE_OTHER_DESTINATIONS", EvidenceObservation),
        ("ASSESSMENT_DESTINATIONS", ClassificationAssessment),
        ("OPINION_DESTINATIONS", ClassificationAssessment),
        ("RESULT_DESTINATIONS", LookupResult),
    )
    for name, cls in checks:
        want = {f.name for f in dc_fields(cls)}
        got = set(globals()[name])
        if want != got:
            errors.append(
                f"{name}: dataclass fields {sorted(want - got)} missing, "
                f"table-only keys {sorted(got - want)}")
    return errors


# ── Seeds (§5.1) ─────────────────────────────────────────────────────────

_DATE_ONLY_RE = re.compile(r"\d{4}-\d{2}-\d{2}")


def canonical_seed_ts(value) -> Optional[str]:
    """Timestamp → canonical UTC string for seeding. parse_ts first; None on
    parse failure. Date-only strings stay `YYYY-MM-DD` (so date-only and
    same-day-midnight produce DIFFERENT seeds — different rows); datetimes
    render `...T…Z`, with microseconds kept when non-zero (two rows differing
    only in microseconds must not collapse into one object)."""
    if value is None:
        return None
    ts = parse_ts(value)
    if ts is None:
        return None
    raw = str(value).strip()
    if _DATE_ONLY_RE.fullmatch(raw):
        return raw
    ts = ts.astimezone(timezone.utc)
    if ts.microsecond:
        return ts.strftime("%Y-%m-%dT%H:%M:%S.%f") + "Z"
    return ts.strftime("%Y-%m-%dT%H:%M:%S") + "Z"


def evidence_seed(kind: str, key_type: str, key_value: str,
                  obs: EvidenceObservation) -> str:
    """Seed uuid for an evidence row. Field order fixed (§5.1): reliability
    NEVER enters a seed; identical whole rows share one object."""
    return seed_uuid(
        kind,
        obs.source,
        key_type,
        key_value,
        obs.classification_type,
        obs.verdict,
        canonical_seed_ts(obs.first_seen),
        canonical_seed_ts(obs.last_seen),
        obs.malware_name,
        obs.comment,
        obs.confidence,
        sorted(set(obs.tags)),
        sorted(set(obs.native_categories)),
        obs.reporter_count,
        json.dumps(obs.source_refs, ensure_ascii=False, sort_keys=True,
                   separators=(",", ":")),
        json.dumps(obs.extra, ensure_ascii=False, sort_keys=True,
                   separators=(",", ":")),
    )


def evidence_id(key_type: str, key_value: str, obs: EvidenceObservation) -> str:
    """Full SDO id of an evidence row; prefix follows the row's verdict
    (accusing → indicator, everything else → observed-data)."""
    u = evidence_seed("evidence", key_type, key_value, obs)
    prefix = "indicator" if obs.verdict in _ACCUSING else "observed-data"
    return f"{prefix}--{u}"


def fused_indicator_id(key_type: str, key_value: str, ctype: str) -> str:
    """Fused-indicator id — pipe form, same expression as the existing key
    endpoint (_stix_export.to_stix_bundle_for_key 的 Indicator id) so the two paths converge on one id
    (gate 5b pins it)."""
    return "indicator--" + str(uuid5(_NS, f"indicator|{key_type}|{key_value}|{ctype}"))


def opinion_id(key_type: str, key_value: str, ctype: str) -> str:
    return "opinion--" + seed_uuid("opinion", key_type, key_value, ctype)


def identity_id(name: str) -> str:
    return "identity--" + seed_uuid("identity", name)


def malware_id(name: str) -> str:
    return "malware--" + seed_uuid("malware", name)


def relationship_id(rel_type: str, source_ref: str, target_ref: str,
                    author: str) -> str:
    return "relationship--" + seed_uuid("relationship", rel_type, source_ref,
                                        target_ref, author)


def report_id(key_type: str, key_value: str) -> str:
    return "report--" + seed_uuid("report", key_type, key_value)


def bundle_id(key_type: str, key_value: str, asof: float) -> str:
    return "bundle--" + seed_uuid("bundle", key_type, key_value, repr(asof))


# ── Time fallback (§5.2) and number_observed (§5.3) ─────────────────────

def evidence_window_pair(first_seen, last_seen, source_updated,
                         asof: float) -> tuple[datetime, datetime]:
    """(window start, window end), both UTC-aware datetimes.
    Rules (design §6.8): both missing → source update time, else the time
    anchor; no first but a last → both ends = last; with a first, the last
    is kept only when parseable and not earlier than the first, else end =
    first; date-only strings mean midnight UTC (parse_ts's natural result).
    """
    fs = parse_ts(first_seen)
    ls = parse_ts(last_seen)
    su = parse_ts(source_updated)
    anchor = datetime.fromtimestamp(asof, tz=timezone.utc)
    if fs is None and ls is None:
        start = su if su is not None else anchor
        return start, start
    if fs is None:
        return ls, ls
    end = ls if (ls is not None and ls >= fs) else fs
    return fs, end


def evidence_window(first_seen, last_seen, source_updated,
                    asof: float) -> datetime:
    """Observation-window start (UTC, tz-aware) — §5.2 public signature."""
    return evidence_window_pair(first_seen, last_seen, source_updated, asof)[0]


def number_observed(reporter_count) -> int:
    """int() first (rows carry source payloads uncoerced — '7' reaches here),
    unparseable → default; clamp to 1..999_999_999, default/below 1 → 1."""
    try:
        n = int(reporter_count)
    except (TypeError, ValueError):
        return 1
    if n < 1:
        return 1
    return min(n, 999_999_999)


def asof_datetime(asof: float) -> datetime:
    """The time anchor as a UTC datetime — every object we produce gets
    created/modified explicitly from this (library defaults would be "now"
    and break byte-identical regeneration)."""
    return datetime.fromtimestamp(asof, tz=timezone.utc)


# ── resolves-to shared helpers (#1051 D5) ────────────────────────────────

def parse_full_ts(value) -> datetime | None:
    """仅接受带日期、时间与时区的完整时间戳(#1051 D5,§0.2 e)。

    stix2 3.0.2 拒收仅日期串与空串,所以 NXDOMAIN 之外的 "2026-12-10"
    这类只有日期的 first_seen 也必须挡在产关系之前。None / 非串 / 空串 /
    无 T / 无时区 / 解析失败 → None;成功统一转 UTC。供 _stix_build.py
    与门 2h 共用,避免两处时间口径漂移。零 stix2 导入(模块约定)。"""
    if not isinstance(value, str):
        return None
    s = value.strip()
    if not s or ("T" not in s and "t" not in s):
        return None
    if s.endswith(("Z", "z")):
        # P2-2(#1051 修批):小写 z 也当 UTC 尾标(stix2 序列化恒大写,
        # 输入侧放宽解析口径)
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(s)
    except ValueError:
        return None
    if dt.tzinfo is None:
        return None
    return dt.astimezone(timezone.utc)


def resolution_target_spec(rec: Mapping) -> tuple[str, str, str] | None:
    """一条解析记录 → ``(stix2 类名, STIX 类型, 规范目标值)``;不可产
    关系(rcode != 0、rtype 不在 A/AAAA/CNAME、值缺失 / 非串 / 空串、
    地址版本不匹配、域名规范化失败)返回 None(#1051 D5,§0.2 a)。

    返回的类名是字符串字面量,供 _stix_build.py 按类名分发到对应的三条
    字面量 _make(...) 调用(修批复审 P2-1:不再把变量原样传给 _make)——
    ipaddress 校验收在本模块,_stix_build.py 不出现 IPv4Address 等
    标识符(AST 标识符守卫,test_stix_model_valid.py)。供构建侧与门
    2h 共用,避免两处「可产关系」口径漂移(M4 变异的打点)。"""
    rcode = rec.get("rcode")
    if isinstance(rcode, bool) or rcode != 0:
        return None
    rtype = rec.get("rtype")
    value = rec.get("value")
    if rtype not in ("A", "AAAA", "CNAME") \
            or not isinstance(value, str) or not value:
        return None
    if rtype in ("A", "AAAA"):
        try:
            addr = ipaddress.ip_address(value)
        except ValueError:
            return None
        if rtype == "A" and addr.version != 4:
            return None
        if rtype == "AAAA" and addr.version != 6:
            return None
        if rtype == "A":
            return ("IPv4Address", "ipv4-addr", addr.compressed)
        return ("IPv6Address", "ipv6-addr", addr.compressed)
    norm = _keys.normalize_domain(value)
    if not norm:
        return None
    return ("DomainName", "domain-name", norm)


# ── dict → ClassificationAssessment (shared with the test corpus loader) ─

def assessment_from_dict(d: dict) -> ClassificationAssessment:
    """Rebuild a ClassificationAssessment from its to_dict() shape (keys per
    _types.ClassificationAssessment.to_dict; sources items are {source, value, reliability,
    authoritative} dicts)."""
    return ClassificationAssessment(
        type=d["type"],
        verdict=d["verdict"],
        detected=d["detected"],
        confidence=d["confidence"],
        algorithm=d["algorithm"],
        sources=[SourceAttribution(source=s["source"], value=s["value"],
                                   reliability=s["reliability"],
                                   authoritative=s["authoritative"])
                 for s in d.get("sources", [])],
        corroborated=d["corroborated"],
        reporter_total=d.get("reporter_total", 0),
        verdict_conflict=d.get("verdict_conflict", False),
        has_archive=d.get("has_archive", False),
        malware_names=list(d.get("malware_names", [])),
        details=[dict(x) for x in d.get("details", [])],
        detail_families=list(d.get("detail_families", [])),
        detail_first_seen=d.get("detail_first_seen"),
        detail_last_seen=d.get("detail_last_seen"),
    )


# ── Reverse functions (§7) ───────────────────────────────────────────────

def evidence_from_objects(bundle: dict) -> list[EvidenceObservation]:
    """Rebuild evidence rows from the evidence objects we produced
    (indicator / observed-data authored by a source — i.e. carrying
    x_ipradar_source; fused indicators have none), expanded by
    x_ipradar_row_count. Every field reads back from its table landing spot."""
    out: list[EvidenceObservation] = []
    for obj in bundle.get("objects", []):
        if obj.get("type") not in ("indicator", "observed-data"):
            continue
        if "x_ipradar_source" not in obj:
            continue
        is_accusing = obj["type"] == "indicator"
        row = EvidenceObservation(
            source=obj["x_ipradar_source"],
            classification_type=obj.get("x_ipradar_classification_type"),
            verdict=obj.get("x_ipradar_verdict", "malicious"),
            reliability=obj["x_ipradar_reliability"],
            first_seen=obj.get("x_ipradar_first_seen"),
            last_seen=obj.get("x_ipradar_last_seen"),
            confidence=obj.get("x_ipradar_native_confidence"),
            malware_name=obj.get("x_ipradar_malware_name"),
            comment=(obj.get("description") if is_accusing
                     else obj.get("x_ipradar_comment")),
            reporter_count=obj.get("x_ipradar_reporter_count"),
            tags=list(obj.get("labels", []) if is_accusing
                      else obj.get("x_ipradar_tags", [])),
            native_categories=list(obj.get("x_ipradar_native_categories", [])),
            source_refs=dict(obj.get("x_ipradar_source_refs", {})),
            extra=dict(obj.get("x_ipradar_extra", {})),
        )
        for _ in range(int(obj.get("x_ipradar_row_count", 1))):
            out.append(EvidenceObservation(**vars(row)))
    return out


def assessment_from_object(obj: dict) -> ClassificationAssessment:
    """Rebuild the ClassificationAssessment from a fused indicator or a
    benign opinion — the full 15-field table, nothing less."""
    return ClassificationAssessment(
        type=obj["x_classification_type"],
        verdict=obj["x_verdict"],
        detected=obj["x_ipradar_detected"],
        confidence=obj["confidence"],
        algorithm=obj["x_algorithm"],
        sources=[SourceAttribution(source=s["source"], value=s["value"],
                                   reliability=s["reliability"],
                                   authoritative=s["authoritative"])
                 for s in obj["x_ipradar_sources"]],
        corroborated=obj["x_corroborated"],
        reporter_total=obj["x_ipradar_reporter_total"],
        verdict_conflict=obj["x_ipradar_verdict_conflict"],
        has_archive=obj["x_ipradar_has_archive"],
        malware_names=list(obj.get("x_ipradar_malware_names", [])),
        details=[dict(x) for x in obj.get("x_ipradar_details", [])],
        detail_families=list(obj.get("x_ipradar_detail_families", [])),
        detail_first_seen=obj.get("x_ipradar_detail_first_seen"),
        detail_last_seen=obj.get("x_ipradar_detail_last_seen"),
    )


def scalars_from_bundle(bundle: dict) -> dict:
    """IP keys only: read the scalar fields back from the target / location /
    autonomous-system objects, same value shapes as LookupResult.to_dict().
    Returns {} for non-IP bundles (no geo/AS objects exist)."""
    out: dict = {}
    for obj in bundle.get("objects", []):
        otype = obj.get("type")
        if otype in ("ipv4-addr", "ipv6-addr"):
            merged = obj.get("x_ipradar_merged_fields", {})
            for key in ("country", "city", "asn", "as_name", "ip_range"):
                if key in merged:
                    out[key] = merged[key]
            for key, attr in (("city_zh", "x_ipradar_city_zh"),
                              ("registration", "x_ipradar_registration"),
                              ("abuse_contact", "x_ipradar_abuse_contact"),
                              ("org_name", "x_ipradar_org_name"),
                              ("is_isp", "x_ipradar_is_isp"),
                              ("is_reserved", "x_ipradar_is_reserved"),
                              ("attributes", "x_ipradar_attributes")):
                if attr in obj:
                    out[key] = obj[attr]
        elif otype == "location":
            if "latitude" in obj:
                loc = {"lat": obj["latitude"], "lon": obj["longitude"]}
                if "x_ipradar_accuracy_radius" in obj:
                    loc["accuracy_radius"] = obj["x_ipradar_accuracy_radius"]
                if "x_ipradar_time_zone" in obj:
                    loc["time_zone"] = obj["x_ipradar_time_zone"]
                out["location"] = loc
        elif otype == "autonomous-system":
            if "x_ipradar_as_org" in obj:
                out["as_org"] = obj["x_ipradar_as_org"]
    return out


# ── Envelope cross-check (§7 / gate 2) ───────────────────────────────────

# 原样块豁免收窄成「对象类型 + 属性名」对,只免我们自己算的数(P2-4 修):
# report 的 model_version / asof 是我们自己的常量与锚刻,证据对象的
# row_count 是合并计数器 —— 这三对在原样块里天然没有数据源。其余原
# 来整名豁免的属性(x_reliability / x_authoritative / x_ipradar_republishes)
# 改成在 2a 里逐对象核对值,不再是「完全不查」。
_ENVELOPE_EXEMPT_COMPUTED = {
    ("report", "x_ipradar_model_version"),   # our own constant
    ("report", "x_ipradar_asof"),            # our own anchor value
    ("indicator", "x_ipradar_row_count"),    # our own merge counter
    ("observed-data", "x_ipradar_row_count"),
}


def _collect_texts(value, texts: set) -> None:
    """Serialize every substructure (each dict, list, scalar) into the set;
    sort_keys so dict key order can never hide a match."""
    texts.add(json.dumps(value, ensure_ascii=False, sort_keys=True,
                         separators=(",", ":")))
    if isinstance(value, dict):
        for v in value.values():
            _collect_texts(v, texts)
    elif isinstance(value, (list, tuple)):
        for v in value:
            _collect_texts(v, texts)


def _findable(value, texts: set) -> bool:
    """Value present verbatim, or — for composites we derive (e.g. the
    report's x_ipradar_classifications rows) — every child recursively
    present. A scalar must be present verbatim."""
    if json.dumps(value, ensure_ascii=False, sort_keys=True,
                  separators=(",", ":")) in texts:
        return True
    if isinstance(value, dict):
        return all(_findable(v, texts) for v in value.values())
    if isinstance(value, (list, tuple)):
        return all(_findable(v, texts) for v in value)
    return False


def check_against_envelope(bundle: dict, result: dict,
                           observations,
                           groups, *, republishes=None,
                           publisher_ids: frozenset[str] | None = None) -> list[str]:
    """Gate 2 checks (§9): 2a custom-property values findable in the verbatim
    blocks (three value-checked exemptions below); 2b object/row counts per
    evidence category; 2c derived-from fan-out; 2d fused indicators ==
    accusing groups with accusing verdicts; 2e opinions == benign groups;
    2g (A2) publisher indicators in the bundle must be declared in
    publisher_ids and reached by a derived-from from each group they
    belong to. `republishes` is the corpus-top-level source→originals mapping — the
    x_ipradar_republishes values come from source-class declarations, not
    from query data, so they are checked against it instead of the blocks.
    `publisher_ids` (A2): ids of the publisher objects present in the bundle
    (the keys of the raw_objects mapping passed to bundle_for); None = no
    publisher wiring (A1 callers). Returns violation descriptions; [] = pass.
    Test-only by contract (design §7)."""
    errors: list[str] = []
    objects = bundle.get("objects", [])
    report = next((o for o in objects if o.get("type") == "report"), None)
    if report is None:
        return ["no report object in bundle"]
    pub_ids = publisher_ids or frozenset()
    bundle_ids = {o.get("id") for o in objects}
    texts: set = set()
    _collect_texts(report.get("x_ipradar_lookup"), texts)
    _collect_texts(report.get("x_ipradar_evidence"), texts)
    key_ref = report["x_ipradar_lookup"]["key"]
    key_type, key_value = key_ref["type"], key_ref["value"]

    # 2a — every x_ property value on every object we produced must be
    # findable in the verbatim blocks, except: our own computed numbers
    # (_ENVELOPE_EXEMPT_COMPUTED), identity reliability/authoritative
    # (checked against the source declaration tables here), and evidence
    # republishes (checked against the republishes mapping here).
    # A2:发布者对象(id 在 publisher_ids 里)整个跳过 —— 它们的自定义
    # 属性不归原样块管(任务书 §4.2 2a)。
    for obj in objects:
        otype = obj.get("type")
        if obj.get("id") in pub_ids:
            continue
        if otype == "identity":
            name = obj.get("name")
            declared_rel = _get_src_reliability(name)
            if obj.get("x_reliability") != declared_rel:
                errors.append(
                    f"2a: identity {obj.get('id')} x_reliability "
                    f"{obj.get('x_reliability')!r} != declared "
                    f"{declared_rel!r}")
            declared_auth = _is_authoritative(name)
            # 库对 None/[] 自定义属性不写:声明为空时属性缺席,缺席即 []
            if obj.get("x_authoritative", []) != declared_auth:
                errors.append(
                    f"2a: identity {obj.get('id')} x_authoritative "
                    f"{obj.get('x_authoritative')!r} != declared "
                    f"{declared_auth!r}")
        if otype in ("indicator", "observed-data") \
                and "x_ipradar_source" in obj:
            src_name = obj["x_ipradar_source"]
            declared = sorted((republishes or {}).get(src_name, ()))
            got = obj.get("x_ipradar_republishes")
            if got is None:
                if declared:
                    errors.append(
                        f"2a: evidence {obj.get('id')} missing "
                        f"x_ipradar_republishes for {src_name} {declared!r}")
            elif sorted(got) != declared:
                errors.append(
                    f"2a: evidence {obj.get('id')} x_ipradar_republishes "
                    f"{got!r} != declared {declared!r}")
        for attr, val in obj.items():
            if not attr.startswith("x_"):
                continue
            if (otype, attr) in _ENVELOPE_EXEMPT_COMPUTED:
                continue
            if otype == "identity" and attr in ("x_reliability",
                                                "x_authoritative"):
                continue      # value-checked against declarations above
            if attr == "x_ipradar_republishes":
                continue      # value-checked against the mapping above
            if not _findable(val, texts):
                errors.append(f"2a: {obj.get('type')} {obj.get('id')} "
                              f"custom property {attr} not found in envelope")

    # 2b — per evidence category: object count == distinct whole rows,
    # and Σ row_count == row count (rows carrying a publisher
    # indicator_stix_id produce no object and are excluded from both).
    rows = [o for o in observations
            if not isinstance((o.extra or {}).get("indicator_stix_id"), str)]
    accusing = [o for o in rows if o.verdict in _ACCUSING]
    other = [o for o in rows if o.verdict not in _ACCUSING]
    ev_indicator = [o for o in objects if o.get("type") == "indicator"
                    and "x_ipradar_source" in o]
    ev_observed = [o for o in objects if o.get("type") == "observed-data"]
    for label, group_rows, produced in (
            ("accusing", accusing, ev_indicator), ("other", other, ev_observed)):
        distinct = {evidence_id(key_type, key_value, o) for o in group_rows}
        if len(produced) != len(distinct):
            errors.append(
                f"2b: {label}: {len(produced)} objects != "
                f"{len(distinct)} distinct whole rows")
        total = sum(int(o.get("x_ipradar_row_count", 1)) for o in produced)
        if total != len(group_rows):
            errors.append(
                f"2b: {label}: Σ x_ipradar_row_count {total} != "
                f"{len(group_rows)} rows")

    # 2c — derived-from fan-out per fused indicator / opinion. A2:发布者行
    # 里 id 已入列 bundle 的发布者 Indicator 也算 expected(任务书 §4.2 2c:
    # 本组我们产了对象的证据行 id ∪ 本组发布者行里「id 在 bundle 里」的 id)。
    ev_ids_by_index = {}
    pub_ind_by_index = {}
    for i, o in enumerate(observations):
        if isinstance((o.extra or {}).get("indicator_stix_id"), str):
            iid = o.extra["indicator_stix_id"]
            if iid in bundle_ids:
                pub_ind_by_index[i] = iid
            continue
        ev_ids_by_index[i] = evidence_id(key_type, key_value, o)
    derived: dict[str, set] = {}
    for o in objects:
        if o.get("type") == "relationship" \
                and o.get("relationship_type") == "derived-from":
            derived.setdefault(o["source_ref"], set()).add(o["target_ref"])
    for ctype, idxs in groups:
        verdict = (result.get("classifications") or {}).get(ctype, {}) \
            .get("verdict")
        if verdict in _ACCUSING:
            gid = fused_indicator_id(key_type, key_value, ctype)
        elif verdict == "benign":
            gid = opinion_id(key_type, key_value, ctype)
        else:
            continue
        expected = {ev_ids_by_index[i] for i in idxs
                    if i in ev_ids_by_index}
        expected |= {pub_ind_by_index[i] for i in idxs
                     if i in pub_ind_by_index}
        actual = derived.get(gid, set())
        if actual != expected:
            errors.append(
                f"2c: group {ctype}: derived-from targets "
                f"{len(actual)} != expected {len(expected)}")

    # 2d/2e — group-derived object counts.
    verdicts = {ctype: (result.get("classifications") or {}).get(ctype, {})
                .get("verdict") for ctype, _ in groups}
    accusing_groups = [c for c, v in verdicts.items() if v in _ACCUSING]
    benign_groups = [c for c, v in verdicts.items() if v == "benign"]
    fused = [o for o in objects if o.get("type") == "indicator"
             and "x_ipradar_source" not in o
             and o.get("id") not in pub_ids]   # 2d(A2):发布者 Indicator 无
                                               # x_ipradar_source,按 id 排除
    opinions = [o for o in objects if o.get("type") == "opinion"]
    if len(fused) != len(accusing_groups):
        errors.append(f"2d: {len(fused)} fused indicators != "
                      f"{len(accusing_groups)} accusing groups")
    for o in fused:
        if o.get("x_verdict") not in _ACCUSING:
            errors.append(f"2d: ip-radar indicator {o.get('id')} "
                          f"x_verdict {o.get('x_verdict')!r} not accusing")
    if len(opinions) != len(benign_groups):
        errors.append(f"2e: {len(opinions)} opinions != "
                      f"{len(benign_groups)} benign groups")

    # 2g (A2) — bundle 里的发布者 Indicator:必须在 publisher_ids 里;所属
    # 每个指控组 / 良性组的融合 Indicator / opinion 必须有一条 derived-from
    # 指向它。不在 bundle 里的发布者行只留在原样块,不算违例(宁少算:
    # 原始文件里取不到就不造,任务书 §4.2 2g)。
    for i, o in enumerate(observations):
        iid = (o.extra or {}).get("indicator_stix_id")
        if not isinstance(iid, str) or iid not in bundle_ids:
            continue
        if iid not in pub_ids:
            errors.append(f"2g: publisher indicator {iid} in bundle "
                          f"but missing from publisher_ids")
        for ctype, idxs in groups:
            if i not in idxs:
                continue
            verdict = (result.get("classifications") or {}).get(ctype, {}) \
                .get("verdict")
            if verdict in _ACCUSING:
                gid = fused_indicator_id(key_type, key_value, ctype)
            elif verdict == "benign":
                gid = opinion_id(key_type, key_value, ctype)
            else:
                continue
            if iid not in derived.get(gid, set()):
                errors.append(
                    f"2g: group {ctype}: no derived-from from "
                    f"{gid} to publisher indicator {iid}")

    # 2h (#1051 D5) — resolves-to 两道证明:
    # ① bundle 里每条我们产的 resolves-to 都能在原样块 resolutions.records
    #   里找到对应可产关系记录,且源 / 目标对象、时间、四个自定义属性、
    #   作者一致,无 confidence / 判定属性;
    # ② 原样块里每条可产关系记录(A/AAAA/CNAME、rcode==0、值合法非空、
    #   first_seen 完整)都有且仅有一条 resolves-to。
    resolutions = (report.get("x_ipradar_lookup") or {}).get("resolutions")
    res_rels = [o for o in objects
                if o.get("type") == "relationship"
                and o.get("relationship_type") == "resolves-to"
                and o.get("id") not in pub_ids]
    if not isinstance(resolutions, Mapping) or key_type not in ("domain", "url") \
            or resolutions.get("state") == "not_applicable":
        if res_rels:
            errors.append(f"2h: {len(res_rels)} resolves-to relationship(s) "
                          f"but no applicable resolutions block")
    else:
        # source_name 口径与 _stix_build.py 相同:先试 resolutions.name,
        # 仅域名键且前值为空时回落被查键值(URL 键不回落)
        source_name = _keys.normalize_domain(resolutions.get("name"))
        if source_name is None and key_type == "domain":
            source_name = _keys.normalize_domain(key_value)
        expected: dict[tuple, dict] = {}
        if source_name is not None:
            for rec in resolutions.get("records") or []:
                if not isinstance(rec, Mapping):
                    continue
                spec = resolution_target_spec(rec)
                start_dt = parse_full_ts(rec.get("first_seen"))
                if spec is None or start_dt is None:
                    continue
                # 保留首条,与构建侧 seen_resolves 去重口径对齐
                expected.setdefault((spec[1], spec[2]), rec)
        matched: set = set()
        by_id = {o.get("id"): o for o in objects}
        for r in res_rels:
            if "confidence" in r or "x_verdict" in r \
                    or "x_ipradar_verdict" in r:
                errors.append(f"2h: resolves-to {r.get('id')} carries "
                              f"confidence / verdict properties")
            if r.get("created_by_ref") != identity_id("ip-radar"):
                errors.append(f"2h: resolves-to {r.get('id')} author "
                              f"{r.get('created_by_ref')!r} != ip-radar")
            src_obj = by_id.get(r.get("source_ref"))
            if src_obj is None or src_obj.get("type") != "domain-name" \
                    or src_obj.get("value") != source_name:
                errors.append(f"2h: resolves-to {r.get('id')} source_ref "
                              f"does not point at domain-name "
                              f"{source_name!r}")
            tgt = by_id.get(r.get("target_ref"))
            tkey = (tgt.get("type"), tgt.get("value")) if tgt else None
            if tkey not in expected:
                errors.append(f"2h: resolves-to {r.get('id')} target "
                              f"{tkey!r} has no corresponding record")
            elif tkey in matched:
                errors.append(f"2h: resolves-to {r.get('id')} duplicate "
                              f"target {tkey!r}")
            else:
                matched.add(tkey)
                rec = expected[tkey]
                start_dt = parse_full_ts(rec["first_seen"])
                # 关系上的 start_time 经 _make 序列化后是字符串,先过
                # parse_full_ts 再比(不比字符串字面,免得库改序列化精
                # 度时两处漂移)
                rel_start = parse_full_ts(r.get("start_time"))
                if rel_start is None or start_dt is None \
                        or rel_start != start_dt:
                    errors.append(f"2h: resolves-to {r.get('id')} start_time "
                                  f"{r.get('start_time')!r} != first_seen "
                                  f"{rec['first_seen']!r}")
                stop_v = r.get("stop_time")
                if rec.get("current"):
                    if stop_v is not None:
                        errors.append(f"2h: resolves-to {r.get('id')} has "
                                      f"stop_time on a current record")
                else:
                    last_dt = parse_full_ts(rec.get("last_seen"))
                    if last_dt is not None and start_dt is not None \
                            and last_dt > start_dt:
                        if parse_full_ts(stop_v) != last_dt:
                            errors.append(
                                f"2h: resolves-to {r.get('id')} stop_time "
                                f"{stop_v!r} != last_seen "
                                f"{rec['last_seen']!r}")
                    elif stop_v is not None:
                        errors.append(f"2h: resolves-to {r.get('id')} has "
                                      f"stop_time but record has none")
                # 四个自定义属性与记录 / 原样块原值相等(空值时属性缺席)
                resolver_val = resolutions.get("resolver")
                if isinstance(resolver_val, str) and resolver_val:
                    if r.get("x_ipradar_resolver") != resolver_val:
                        errors.append(
                            f"2h: resolves-to {r.get('id')} x_ipradar_resolver "
                            f"{r.get('x_ipradar_resolver')!r} != "
                            f"{resolver_val!r}")
                elif "x_ipradar_resolver" in r:
                    errors.append(f"2h: resolves-to {r.get('id')} has "
                                  f"x_ipradar_resolver but block has none")
                if r.get("x_ipradar_observations") != rec.get("observations"):
                    errors.append(
                        f"2h: resolves-to {r.get('id')} x_ipradar_observations "
                        f"{r.get('x_ipradar_observations')!r} != "
                        f"{rec.get('observations')!r}")
                ttl = rec.get("ttl")
                if ttl is None:
                    if "x_ipradar_ttl" in r:
                        errors.append(f"2h: resolves-to {r.get('id')} has "
                                      f"x_ipradar_ttl but record ttl is null")
                elif r.get("x_ipradar_ttl") != ttl:
                    errors.append(f"2h: resolves-to {r.get('id')} "
                                  f"x_ipradar_ttl {r.get('x_ipradar_ttl')!r} "
                                  f"!= {ttl!r}")
                wd = resolutions.get("window_days")
                if r.get("x_ipradar_window_days") != wd:
                    errors.append(
                        f"2h: resolves-to {r.get('id')} "
                        f"x_ipradar_window_days "
                        f"{r.get('x_ipradar_window_days')!r} != {wd!r}")
        # 证明②:每条可产记录恰有一条关系
        for tkey in set(expected) - matched:
            errors.append(f"2h: record with target {tkey!r} has no "
                          f"resolves-to relationship in bundle")
    return errors


# ── 发布者对象:挑选、取回与投影(A2,任务书 §4.2,#1024) ────────────

def publisher_object_ids(related_objects: list[dict], observations) -> list[str]:
    """第一轮要取的发布者对象 id(去重,按出现顺序):related_objects 每项的
    object.stix_id、relationship_id;发布者行(带 indicator_stix_id)的
    extra.indicator_stix_id。发布者行的收集面 = related_objects 里出现过的
    源(照老端点 append_related_objects 的口径:关系对象是哪个源的,它的
    指标 id 就从哪个源的证据行拿;新 ⊆ 老,门 6b 靠这个)。"""
    ids: list[str] = []
    seen: set[str] = set()

    def _add(x) -> None:
        if isinstance(x, str) and x and x not in seen:
            seen.add(x)
            ids.append(x)

    for item in related_objects:
        obj = item.get("object") or {}
        _add(obj.get("stix_id"))
        _add(item.get("relationship_id"))
    rel_sources = {item.get("source") for item in related_objects
                   if isinstance(item.get("source"), str)}
    for o in observations:
        if o.source not in rel_sources:
            continue
        iid = (o.extra or {}).get("indicator_stix_id")
        if isinstance(iid, str):
            _add(iid)
    return ids


def publisher_objects(related_objects, observations, fetch) -> dict[str, dict]:
    """调 fetch(ids)(端点传 _related_stix_fetcher(源范围))取回原始对象;
    再对取回的对象补一轮 created_by_ref / object_marking_refs(只取这两类)。
    只收 fetch 真给回的(没给回的 id 不算错,宁少算)。返回 {id: 原始对象},
    一个字段不改。"""
    ids = publisher_object_ids(related_objects, observations)
    fetched: dict[str, dict] = {}
    if ids:
        fetched.update(fetch(ids) or {})
        round2: list[str] = []
        for o in fetched.values():
            ref = o.get("created_by_ref")
            if isinstance(ref, str) and ref not in fetched:
                round2.append(ref)
            for ref in o.get("object_marking_refs") or []:
                if isinstance(ref, str) and ref not in fetched:
                    round2.append(ref)
        if round2:
            fetched.update(fetch(round2) or {})
    return fetched


def project_related(bundle: dict) -> list[dict]:
    """只给测试用(任务书 §4.2):从 bundle 里我们产的关系对象投影回
    LookupKeyOut["related"] 的形状 —— relationship_type=="related-to" 且
    x_ipradar_relation=="subdomain-of" 的那条:type="domain"、value=终点
    domain-name 的 value、relation、first_seen / last_seen / observations /
    trigger 取四个同名自定义属性,没有写 None。门 4a 用它与 key_out
    ["related"] 逐项相等(设计 9:关系出口少给一条 → 相等门红)。"""
    by_id = {o.get("id"): o for o in bundle.get("objects", [])}
    out: list[dict] = []
    for o in bundle.get("objects", []):
        if o.get("type") != "relationship" \
                or o.get("relationship_type") != "related-to" \
                or o.get("x_ipradar_relation") != "subdomain-of":
            continue
        target = by_id.get(o.get("target_ref")) or {}
        out.append({
            "type": "domain",
            "value": target.get("value"),
            "relation": "subdomain-of",
            "first_seen": o.get("x_ipradar_first_seen"),
            "last_seen": o.get("x_ipradar_last_seen"),
            "observations": o.get("x_ipradar_observations"),
            "trigger": o.get("x_ipradar_trigger"),
        })
    return out


def _publisher_object_view(obj: dict) -> dict:
    """发布者对象的八键视图,照 ransomware_live._object_view 的降级规则
    (name 缺失回退成对象 id;标量非字符串降成 None;列表只留合规元素)。"""
    name = obj.get("name")
    description = obj.get("description")
    first_seen = obj.get("first_seen")
    aliases = obj.get("aliases")
    tool_types = obj.get("tool_types")
    extrefs = obj.get("external_references")
    return {
        "stix_type": obj.get("type"),
        "stix_id": obj.get("id"),
        "name": name if isinstance(name, str) else obj.get("id"),
        "description": description if isinstance(description, str) else None,
        "first_seen": first_seen if isinstance(first_seen, str) else None,
        "aliases": [a for a in (aliases or []) if isinstance(a, str)],
        "tool_types": [t for t in (tool_types or []) if isinstance(t, str)],
        "external_references": [r for r in (extrefs or [])
                                if isinstance(r, dict)],
    }


def project_related_objects(bundle: dict) -> list[dict]:
    """只给测试用(任务书 §4.2):从发布者关系对象投影回
    LookupKeyOut["related_objects"] 每项里推得出的四个键
    (relationship_type / direction / relationship_id / object 八键视图),
    不含 source(它来自证据行的源名,原值在 x_ipradar_lookup 里,设计 6.5)。

    「本键的团伙」= 我们产的那几条 indicates 关系(created_by_ref 是
    ip-radar 的 identity)中起点是融合 Indicator 的那些的终点。「本键的
    发布者 Indicator」= 原样块证据行里的 indicator_stix_id。发布者关系
    (created_by_ref 不是 ip-radar)里:起点落在团伙或发布者 Indicator 上
    → direction="out"、object = 终点的对象;derived-from 的终点是团伙
    → direction="in"。两端都不是的发布者关系(另一端指向别的键)不在
    bundle 里(bundle_for 丢了悬空的),自然投影不出来。顺序不比:bundle
    按 (type, id) 排序,接口的顺序是源给的(门 4b 按 relationship_id
    排序后比)。"""
    objects = bundle.get("objects", [])
    radar_ref = identity_id("ip-radar")     # RADAR_NAME 在 _stix_build;种子同源
    by_id = {o.get("id"): o for o in objects}
    fused_ids = {o["id"] for o in objects
                 if o.get("type") == "indicator"
                 and "x_ipradar_source" not in o
                 and o.get("created_by_ref") == radar_ref}
    family_ids = {o["target_ref"] for o in objects
                  if o.get("type") == "relationship"
                  and o.get("relationship_type") == "indicates"
                  and o.get("created_by_ref") == radar_ref
                  and o.get("source_ref") in fused_ids}
    report = next((o for o in objects if o.get("type") == "report"), None)
    pub_ind_ids: set[str] = set()
    if report:
        for row in report.get("x_ipradar_evidence") or []:
            iid = (row.get("extra") or {}).get("indicator_stix_id")
            if isinstance(iid, str):
                pub_ind_ids.add(iid)
    ours = {o.get("id") for o in objects
            if o.get("type") == "relationship"
            and o.get("created_by_ref") == radar_ref}
    out: list[dict] = []
    for o in objects:
        if o.get("type") != "relationship" or o.get("id") in ours:
            continue      # 我们产的关系不投影(它们不是 related_objects 项)
        src, tgt = o.get("source_ref"), o.get("target_ref")
        # 两条独立 if(修批 P2-4):起点在本键的团伙 / 发布者 Indicator 上
        # → out;终点在团伙上 → in。两端都是本键的团伙时两条都产(与
        # ransomware_live.related_objects 的双端产出一致,原 elif 漏 in);
        # 发布者 Indicator → 团伙的关系源只声明 out(indicates 的源声明面),
        # 不补 in,投影必须与源声明一致(门 4b 相等)。
        if src in family_ids or src in pub_ind_ids:
            out.append({
                "relationship_type": o.get("relationship_type"),
                "direction": "out",
                "relationship_id": o.get("id"),
                "object": _publisher_object_view(by_id.get(tgt) or {}),
            })
        if tgt in family_ids and src not in pub_ind_ids:
            out.append({
                "relationship_type": o.get("relationship_type"),
                "direction": "in",
                "relationship_id": o.get("id"),
                "object": _publisher_object_view(by_id.get(src) or {}),
            })
    return out


# ── 末尾急切再导出(slim Q5;样板 _hashretention/__init__.py)──────────
# 只列包外生产代码今天实际用到的名字(routers/query.py 组合根),
# 每名带出处;新名字进包面先过 import 合同门(第二节)。
from ._stix_build import bundle_for, publisher_indicates  # noqa: E402
from ._stix_export import (append_related_objects, to_stix_bundle,  # noqa: E402
                           to_stix_bundle_for_key)

__all__ = [
    "publisher_objects",       # routers/query.py GET /api/stix/bundle(A2 #1017)
    "bundle_for",              # 同上,bundle 装配(A2)
    "publisher_indicates",     # 同上,我方产关系(A2)
    "to_stix_bundle",          # routers/query.py 老 IP 端点(#934)
    "to_stix_bundle_for_key",  # routers/query.py 键端点(#1747)
    "append_related_objects",  # routers/query.py 追加段(fix-B2 #1017)
]
