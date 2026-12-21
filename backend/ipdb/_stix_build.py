"""STIX 2.1 object construction for the new model (design cut A1).

Performance seam (task §6.1): every stix2 construction goes through `_make`
— the only function in this module that touches stix2 classes. If the
measured budget (gate 8) is ever exceeded, swap `_make` for a hand-rolled
dict builder and validate with stix2 in the tests; no other function here
changes. The `ast` guard in tests/core/test_stix_model_valid.py pins this.

The bundle dict is hand-assembled (no Bundle class) from objects that each
passed the library's own validation; no re-parse at runtime. Determinism:
every object we produce gets explicit ids (seeded, `_stix_model`) and
explicit created/modified from the time anchor — the library's "now"
defaults would break byte-identical regeneration (task reminder 1).

NOTE: `x_ipradar_lookup` / `x_ipradar_evidence` on the report hold deep
 copies: `_make` builds via stix2 and returns `json.loads(serialize())`, so
 the bundle contains the values AFTER a JSON round-trip (tuples → lists,
 int keys → str keys). "Verbatim" means equal after that round-trip — a
 caller may mutate `key_out` after `bundle_for` returns; the bundle does
 not change (pinned by test_bundle_is_snapshot_after_json_roundtrip).
"""
from __future__ import annotations

import json
import logging
from dataclasses import asdict
from datetime import datetime
from typing import Mapping, Sequence
from uuid import uuid5

from ._detail_summary import summarize_details
from ._merge import _has_malware_family
from ._stix_export import (_CLASSIFICATION_INDICATOR_TYPES,
                           _HASH_KEY_BY_ALGO, _NS, _get_src_reliability,
                           _identity_attribution_kw, _is_authoritative,
                           _pattern_literal, _psl_version,
                           _source_attribution, _strip_excluded_result)
from ._stix_model import (asof_datetime, assessment_from_dict, bundle_id,
                          evidence_id, evidence_window_pair,
                          fused_indicator_id, identity_id, malware_id,
                          number_observed, opinion_id, parse_full_ts,
                          relationship_id, report_id, resolution_target_spec)
from ._types import EvidenceObservation, _ACCUSING
from . import _keys

# radar 的固定源名(identity 种子用;§5.1)
RADAR_NAME = "ip-radar"

logger = logging.getLogger(__name__)

# Report 自定义键的固定顺序(§6.2;report_object 在 _make 后按此重排;
# labels 排 report_types 后、x_ipradar_error 排 classifications 后,
# 库自加的 spec_version 钉在 type/id 之后 —— 修批 P2-2)
_REPORT_KEY_ORDER = (
    "type", "id", "spec_version", "created", "modified", "name", "published",
    "created_by_ref", "object_refs", "report_types", "labels",
    "x_ipradar_model_version", "x_ipradar_verdict", "x_ipradar_confidence",
    "x_ipradar_first_hand_source_count", "x_ipradar_is_cdn",
    "x_ipradar_classifications", "x_ipradar_error",
    "x_ipradar_asof", "x_ipradar_lookup", "x_ipradar_evidence",
)


def _make(type_name: str, props: dict) -> dict:
    """The single stix2 construction point: build, validate, serialize.
    Function-local import keeps `import ipdb._stix_build` working without
    stix2 installed (same convention as _stix_export.py:62-67)."""
    try:
        import stix2
    except ImportError:
        raise RuntimeError("stix2 not installed") from None
    cls = getattr(stix2.v21, type_name)
    return json.loads(cls(**props, allow_custom=True).serialize())


def canonical_json(bundle: dict) -> str:
    """Deterministic serialization for byte-equality comparisons (§6.2)."""
    return json.dumps(bundle, ensure_ascii=False, separators=(",", ":"))


def _pattern_for(key_type: str, key_value: str) -> str:
    """Observation expression per key type; domain/url/hash go through
    _pattern_literal (same as _stix_export.py:340-346)."""
    if key_type in ("ipv4", "ipv6"):
        return f"[{key_type}-addr:value = '{key_value}']"
    if key_type == "domain":
        return f"[domain-name:value = '{_pattern_literal(key_value)}']"
    if key_type == "url":
        return f"[url:value = '{_pattern_literal(key_value)}']"
    algo, _, hexdigest = key_value.partition(":")
    return (f"[file:hashes.'{_HASH_KEY_BY_ALGO[algo]}' "
            f"= '{_pattern_literal(hexdigest)}']")


def _identity(name: str, anchor: datetime) -> dict:
    """Identity shape mirrors _stix_export.py §1 (x_reliability /
    x_authoritative are the two old names allowed by gate 1f); id is our
    seeded identity_id, times are the anchor (library "now" would drift).
    #1792 评审 P1-1:界面实际走的 GET /api/stix/bundle 经 bundle_for →
    identity_objects 到这里 —— 署名出口与两条老 bundle 路径共用同一个
    _identity_attribution_kw(单一出处,不复制逻辑);未声明 attribution
    的源 kw 为空 dict,构造参数与改前逐字节相同。"""
    return _make("Identity", {
        "id": identity_id(name),
        "created": anchor,
        "modified": anchor,
        "name": name,
        "identity_class": "system",
        "x_reliability": _get_src_reliability(name),
        "x_authoritative": _is_authoritative(name),
        **_identity_attribution_kw(name),
    })


def identity_objects(observations, republishes, *, asof: float) -> list[dict]:
    """ip-radar's own identity + one identity per source appearing in the
    observations (sorted for a stable order). `republishes` is consumed by
    relationships() for the source↔source derived-from edges — only
    observed sources get identities here, which is exactly the
    "both ends present" rule."""
    anchor = asof_datetime(asof)
    out = [_identity(RADAR_NAME, anchor)]
    for name in sorted({o.source for o in observations}):
        out.append(_identity(name, anchor))
    return out


def _attribute_bag(result: dict) -> dict | None:
    """result["attributes"] → {键: [{source, value, native_type}]}(现有
    写法的 dict 形;result 里已是该形状,原样用)。空 bag 不写。"""
    bag = result.get("attributes") or {}
    if not bag:
        return None
    return {k: [{"source": s["source"], "value": s["value"],
                 "native_type": s.get("native_type")}
                for s in stmts]
            for k, stmts in bag.items()}


def target_object(key_type: str, key_value: str, key_out: dict) -> dict:
    """The value being looked up: ipv4-addr/ipv6-addr/domain-name/url/file.
    No explicit id — the library computes the spec's deterministic UUIDv5
    (ruling 3 #15 convention; gate 5b relies on it for the id comparison)."""
    result = key_out["result"]
    key_raw = key_out["key"]["raw"]
    if key_type in ("ipv4", "ipv6"):
        stix_type = "IPv4Address" if key_type == "ipv4" else "IPv6Address"
        merged = {k: result[k] for k in
                  ("country", "city", "asn", "as_name", "ip_range")}
        props: dict = {
            "value": key_value,
            "x_ipradar_merged_fields": merged,
            "x_ipradar_is_isp": bool(result.get("is_isp")),
            "x_ipradar_is_reserved": bool(result.get("is_reserved")),
        }
        # as_org 写两处:autonomous-system 那份是 §4.6 对照表登记的落点;
        # 被查对象这份让地址对象携带全部合并标量(同 city_zh / registration
        # 等,§6.2),A2 的旧形状投影从被查对象一处拿全。
        for key, attr in (
                ("as_org", "x_ipradar_as_org"),
                ("city_zh", "x_ipradar_city_zh"),
                ("registration", "x_ipradar_registration"),
                ("abuse_contact", "x_ipradar_abuse_contact"),
                ("org_name", "x_ipradar_org_name")):
            if result.get(key) is not None:
                props[attr] = result[key]
        attrs = _attribute_bag(result)
        if attrs:
            props["x_ipradar_attributes"] = attrs
        return _make(stix_type, props)
    # domain / url / hash — custom props limited to these three (§6.2)
    props = {
        "x_ipradar_raw_input": key_raw,
        "x_ipradar_key_type": key_type,
    }
    attrs = _attribute_bag(result)
    if attrs:
        props["x_ipradar_attributes"] = attrs
    if key_type == "domain":
        return _make("DomainName", {"value": key_value, **props})
    if key_type == "url":
        return _make("URL", {"value": key_value, **props})
    algo, _, hexdigest = key_value.partition(":")
    return _make("File", {"hashes": {_HASH_KEY_BY_ALGO[algo]: hexdigest},
                          **props})


def scalar_objects(key_out: dict, *, asof: float) -> list[dict]:
    """location / autonomous-system (IP keys only). Missing country
    ("N/A"/None) → no location object; ASN 0/None → no AS object (same
    emptiness tests as _stix_export.py:122-153). Both are SDOs — without an
    explicit created/modified the library would use the wall clock (same
    trap as task reminder 1), so times are the anchor. Ids reuse the
    existing endpoint's convention (uuid5(_NS, "country-<c>" / "asn-<n>)",
    _stix_export.py:115/:132) so one country/ASN has one id in both
    endpoints (review deviation ②, fix batch H; the array-encoded seed
    kinds "location"/"autonomous-system" are gone)."""
    key_type = key_out["key"]["type"]
    if key_type not in ("ipv4", "ipv6"):
        return []
    result = key_out["result"]
    anchor = asof_datetime(asof)
    out: list[dict] = []
    country = (result.get("country") or {}).get("value")
    if country and country != "N/A":
        loc_props: dict = {
            "country": country,
            "confidence": result["country"]["confidence"],
        }
        city = (result.get("city") or {}).get("value")
        if city and city != "N/A":
            loc_props["city"] = city
        loc = result.get("location") or {}
        if "lat" in loc and "lon" in loc:
            loc_props["latitude"] = loc["lat"]
            loc_props["longitude"] = loc["lon"]
            if loc.get("accuracy_radius") is not None:
                loc_props["x_ipradar_accuracy_radius"] = loc["accuracy_radius"]
            if loc.get("time_zone") is not None:
                loc_props["x_ipradar_time_zone"] = loc["time_zone"]
        loc_props["id"] = f"location--{uuid5(_NS, f'country-{country}')}"
        loc_props["created"] = anchor
        loc_props["modified"] = anchor
        out.append(_make("Location", loc_props))
    asn_val = (result.get("asn") or {}).get("value")
    if asn_val and asn_val != 0:
        as_props: dict = {"number": asn_val}
        as_name = (result.get("as_name") or {}).get("value")
        if as_name and as_name != "N/A":
            as_props["name"] = as_name
        as_org = result.get("as_org")
        if as_org is not None:
            as_props["x_ipradar_as_org"] = as_org
        as_props["id"] = f"autonomous-system--{uuid5(_NS, f'asn-{asn_val}')}"
        as_props["created"] = anchor
        as_props["modified"] = anchor
        out.append(_make("AutonomousSystem", as_props))
    return out


def evidence_object(obs: EvidenceObservation, target: dict, *,
                    key_type: str, key_value: str, source_updated,
                    asof: float, republishes: tuple[str, ...] = ()) -> dict:
    """One evidence row → indicator (accusing) or observed-data (everything
    else, including unknown verdict spellings). x_ipradar_row_count is
    always written (min 1); bundle_for increments it when identical rows
    merge. start/end times come from the §5.2 fallback. (`key_value` is an
    extra kwarg vs. the brief's sketch — the id seed and the pattern both
    need the canonical value and the target dict carries the library's spec
    id, not our seed inputs.)"""
    start, end = evidence_window_pair(obs.first_seen, obs.last_seen,
                                      source_updated, asof)
    anchor = asof_datetime(asof)
    common = {
        "created_by_ref": identity_id(obs.source),
        "created": anchor,
        "modified": anchor,
        "x_ipradar_source": obs.source,
        "x_ipradar_classification_type": obs.classification_type,
        "x_ipradar_verdict": obs.verdict,
        "x_ipradar_reliability": obs.reliability,
        "x_ipradar_first_seen": obs.first_seen,
        "x_ipradar_last_seen": obs.last_seen,
        "x_ipradar_native_confidence": obs.confidence,
        "x_ipradar_malware_name": obs.malware_name,
        "x_ipradar_reporter_count": obs.reporter_count,
        "x_ipradar_native_categories": list(obs.native_categories),
        "x_ipradar_source_refs": dict(obs.source_refs),
        "x_ipradar_extra": dict(obs.extra),
        "x_ipradar_row_count": 1,
    }
    if republishes:
        common["x_ipradar_republishes"] = list(republishes)
    if obs.verdict in _ACCUSING:
        return _make("Indicator", {
            "id": evidence_id(key_type, key_value, obs),
            "created_by_ref": common["created_by_ref"],
            "created": anchor,
            "modified": anchor,
            "name": (f"{obs.source}: {obs.classification_type} "
                     f"({obs.verdict}) — {key_value}"),
            "description": obs.comment,
            "labels": list(obs.tags),
            "pattern": _pattern_for(key_type, key_value),
            "pattern_type": "stix",
            "indicator_types": [
                _CLASSIFICATION_INDICATOR_TYPES.get(
                    obs.classification_type, "unknown")],
            "valid_from": start,
            "x_ipradar_source": common["x_ipradar_source"],
            "x_ipradar_classification_type":
                common["x_ipradar_classification_type"],
            "x_ipradar_verdict": common["x_ipradar_verdict"],
            "x_ipradar_reliability": common["x_ipradar_reliability"],
            "x_ipradar_first_seen": common["x_ipradar_first_seen"],
            "x_ipradar_last_seen": common["x_ipradar_last_seen"],
            "x_ipradar_native_confidence":
                common["x_ipradar_native_confidence"],
            "x_ipradar_malware_name": common["x_ipradar_malware_name"],
            "x_ipradar_reporter_count": common["x_ipradar_reporter_count"],
            "x_ipradar_native_categories":
                common["x_ipradar_native_categories"],
            "x_ipradar_source_refs": common["x_ipradar_source_refs"],
            "x_ipradar_extra": common["x_ipradar_extra"],
            "x_ipradar_row_count": 1,
            **({"x_ipradar_republishes": list(republishes)}
               if republishes else {}),
        })
    # observed-data — no `name` (not a spec property of this type; it would
    # become an unprefixed custom property). object_refs (not the deprecated
    # `objects`), number_observed clamped, last >= first enforced by §5.2.
    return _make("ObservedData", {
        "id": evidence_id(key_type, key_value, obs),
        **common,
        "object_refs": [target["id"]],
        "first_observed": start,
        "last_observed": end,
        "number_observed": number_observed(obs.reporter_count),
        "x_ipradar_comment": obs.comment,
        "x_ipradar_tags": list(obs.tags),
    })


def fused_indicator(assessment, target: dict, *, key_type: str,
                    key_value: str, asof: float) -> dict:
    """Accusing classification group → fused indicator, authored by
    ip-radar. name matches the existing key endpoint's shape
    (_stix_export.py:357) so A2's projection needs no rewrite."""
    anchor = asof_datetime(asof)
    ca = assessment
    props: dict = {
        "id": fused_indicator_id(key_type, key_value, ca.type),
        "created": anchor,
        "modified": anchor,
        "created_by_ref": identity_id(RADAR_NAME),
        "name": f"{key_value} — {ca.type}/{ca.verdict} ({ca.algorithm})",
        "pattern": _pattern_for(key_type, key_value),
        "pattern_type": "stix",
        "indicator_types": [
            _CLASSIFICATION_INDICATOR_TYPES.get(ca.type, "unknown")],
        "confidence": ca.confidence,
        "valid_from": anchor,
        "x_algorithm": ca.algorithm,
        "x_classification_type": ca.type,
        "x_verdict": ca.verdict,
        "x_ipradar_detected": ca.detected,
        "x_ipradar_sources": [
            {"source": s.source, "value": s.value,
             "reliability": s.reliability, "authoritative": s.authoritative}
            for s in ca.sources],
        "x_corroborated": ca.corroborated,
        "x_ipradar_reporter_total": ca.reporter_total,
        "x_ipradar_verdict_conflict": ca.verdict_conflict,
        "x_ipradar_has_archive": ca.has_archive,
        "x_ipradar_malware_names": list(ca.malware_names),
        "x_ipradar_details": [dict(d) for d in ca.details],
        "x_ipradar_detail_families": list(ca.detail_families),
        "x_ipradar_detail_first_seen": ca.detail_first_seen,
        "x_ipradar_detail_last_seen": ca.detail_last_seen,
    }
    # labels / external_references 只按组内指控行重算(照 _stix_export.py:158-184)
    summary = summarize_details(
        [d for d in ca.details if d.get("verdict") in _ACCUSING])
    if summary["detail_families"]:
        props["labels"] = list(summary["detail_families"])
    if (summary["detail_families"] or summary["detail_first_seen"]
            or summary["detail_last_seen"]):
        parts = []
        if summary["detail_families"]:
            parts.append("families: " + ", ".join(summary["detail_families"]))
        if summary["detail_first_seen"]:
            parts.append("first seen " + summary["detail_first_seen"])
        if summary["detail_last_seen"]:
            parts.append("last seen " + summary["detail_last_seen"])
        ext_ref = {"source_name": "ipradar-detail-summary",
                   "description": "; ".join(parts)}
        if summary["detail_first_seen"]:
            ext_ref["first_seen"] = summary["detail_first_seen"]
        if summary["detail_last_seen"]:
            ext_ref["last_seen"] = summary["detail_last_seen"]
        props["external_references"] = [ext_ref]
    return _make("Indicator", props)


def benign_opinion(assessment, target: dict, *, key_type: str,
                   key_value: str, asof: float) -> dict:
    """Benign classification group → opinion, authored by ip-radar.
    x_corroborated / x_ipradar_verdict_conflict are always False for a
    benign group — written anyway, never omitted (§4.5)."""
    anchor = asof_datetime(asof)
    ca = assessment
    return _make("Opinion", {
        "id": opinion_id(key_type, key_value, ca.type),
        "created": anchor,
        "modified": anchor,
        "created_by_ref": identity_id(RADAR_NAME),
        "authors": ["ip-radar"],
        "opinion": "disagree",
        "object_refs": [target["id"]],
        "explanation": (
            f'ip-radar does not consider {key_value} malicious: '
            f'the "{ca.type}" group was assessed benign.'),
        "confidence": ca.confidence,
        "x_classification_type": ca.type,
        "x_verdict": ca.verdict,
        "x_ipradar_detected": ca.detected,
        "x_algorithm": ca.algorithm,
        "x_ipradar_sources": [
            {"source": s.source, "value": s.value,
             "reliability": s.reliability, "authoritative": s.authoritative}
            for s in ca.sources],
        "x_corroborated": ca.corroborated,
        "x_ipradar_reporter_total": ca.reporter_total,
        "x_ipradar_verdict_conflict": ca.verdict_conflict,
        "x_ipradar_has_archive": ca.has_archive,
        "x_ipradar_malware_names": list(ca.malware_names),
        "x_ipradar_details": [dict(d) for d in ca.details],
        "x_ipradar_detail_families": list(ca.detail_families),
        "x_ipradar_detail_first_seen": ca.detail_first_seen,
        "x_ipradar_detail_last_seen": ca.detail_last_seen,
    })


def malware_objects(observations, asof: float) -> list[dict]:
    """One malware object per family name appearing in ACCUSING evidence
    rows that passes _merge._has_malware_family (placeholder `unknown` is
    not a family — existing口径). is_family=False; name is the raw value
    (lowercase, un-normalized). A2 (任务书 §4.3 b 2):发布者行(带
    indicator_stix_id)不产我们编号的家族对象 —— 同一家族不出现两个编号
    不同的 malware 对象(A1 评审 P2-5);发布者自己的家族对象另行接线。"""
    anchor = asof_datetime(asof)
    names = sorted({o.malware_name for o in observations
                    if o.verdict in _ACCUSING
                    and _has_malware_family(o.malware_name)
                    and not isinstance(
                        (o.extra or {}).get("indicator_stix_id"), str)})
    return [_make("Malware", {
        "id": malware_id(name),
        "created": anchor,
        "modified": anchor,
        "created_by_ref": identity_id(RADAR_NAME),
        "name": name,
        "is_family": False,
    }) for name in names]


def publisher_indicates(key_type: str, key_value: str, classifications: dict,
                        observations, related_objects: list[dict],
                        raw_objects: Mapping[str, dict], *,
                        asof: float) -> list[dict]:
    """我们产的「融合 Indicator → 团伙」关系(A2,任务书 §4.3 a,设计 6.5
    团伙归属;#1017 那条自制 indicates 的正式出口)。规则照 append_related
    _objects 的第②段(_stix_export.py,只读着照做、不调它),逐条写死:
    对每个 verdict ∈ _ACCUSING 的分类组,组里的发布者行(extra.group_stix_id
    非空,且该行的 source 出现在 related_objects 里);署名读源类
    attribution 声明(_stix_export._source_attribution,#1742 后单一
    出处,缺声明的源不出这条关系,记一条 warning,每源一条);团伙对象
    必须在 raw_objects 里;related_objects 里要有指向该
    团伙的 indicates / out 项;同一(分类, 团伙)只出一条。起点 = 融合
    Indicator(id 与老端点同式),终点 = 团伙 id;关系 id 种子与老端点逐字
    相同(uuid5(_NS, "indicates|<键型>|<键值>|<分类>|<团伙 id>")),
    description / external_references 与老端点逐字相同。比老端点多写三样:
    created / modified = 时间锚、created_by_ref = ip-radar 的 identity
    (老的那条这三样是库里填的「现在」;新模型要过确定性门)。"""
    anchor = asof_datetime(asof)
    radar = identity_id(RADAR_NAME)
    rel_sources = {item.get("source") for item in related_objects
                   if isinstance(item.get("source"), str)}
    seen_pairs: set[tuple[str, str]] = set()
    unattributed: set = set()       # 无声明的源每名告警一条,不刷屏
    out: list[dict] = []
    for ctype, ca in (classifications or {}).items():
        if ca.get("verdict") not in _ACCUSING:
            continue
        for o in observations:
            if o.classification_type != ctype or o.source not in rel_sources:
                continue
            gid = (o.extra or {}).get("group_stix_id")
            if not isinstance(gid, str) or not gid:
                continue
            attribution = _source_attribution(o.source)
            if attribution is None:
                if o.source not in unattributed:
                    unattributed.add(o.source)
                    logger.warning("no attribution entry for source %r; "
                                   "skipping our indicates relationship",
                                   o.source)
                continue
            if gid not in (raw_objects or {}):
                continue      # 团伙没取到就不发,关系不悬空(宁少算)
            if not any(it.get("relationship_type") == "indicates"
                       and it.get("direction") == "out"
                       and (it.get("object") or {}).get("stix_id") == gid
                       and (it.get("object") or {}).get("stix_type")
                       == "intrusion-set" for it in related_objects):
                continue
            pair = (ctype, gid)
            if pair in seen_pairs:
                continue
            seen_pairs.add(pair)
            iid = (o.extra or {}).get("indicator_stix_id") or ""
            out.append(_make("Relationship", {
                "id": "relationship--"
                      + str(uuid5(_NS, "indicates|" + key_type + "|"
                                  + key_value + "|" + ctype + "|" + gid)),
                "created": anchor,
                "modified": anchor,
                "created_by_ref": radar,
                "relationship_type": "indicates",
                "source_ref": fused_indicator_id(key_type, key_value, ctype),
                "target_ref": gid,
                "description": (f"attributed by {attribution['display']} "
                                f"(indicator {iid})"),
                "external_references": [{
                    "source_name": attribution["source_name"],
                    "url": attribution["url"],
                    "description": attribution["description"],
                }],
            }))
    return out


def relationships(key_out, observations, groups, assessments, objects, *,
                  asof: float, republishes) -> list[dict]:
    """All relationships for one bundle. `assessments` is a list of
    (ctype, ClassificationAssessment, object) tuples for the groups that
    produced a fused indicator or opinion. Author is ip-radar; created /
    modified = anchor; relations carry no verdict and never enter scoring
    (ADR 0028 decision 4). Side effect: for subdomain relations the
    registrable domain-name object is APPENDED to the passed `objects`
    list here, so the relationship never dangles and the object joins the
    bundle (it is therefore also covered by report.object_refs)."""
    anchor = asof_datetime(asof)
    key_ref = key_out["key"]
    key_type, key_value = key_ref["type"], key_ref["value"]
    radar = identity_id(RADAR_NAME)
    target_id = next(o["id"] for o in objects
                     if o.get("type") in ("ipv4-addr", "ipv6-addr",
                                          "domain-name", "url", "file"))

    def rel(relationship_type: str, source_ref: str, target_ref: str,
            **extra) -> dict:
        props = {
            "id": relationship_id(relationship_type, source_ref, target_ref,
                                  RADAR_NAME),
            "created": anchor,
            "modified": anchor,
            "created_by_ref": radar,
            "relationship_type": relationship_type,
            "source_ref": source_ref,
            "target_ref": target_ref,
        }
        props.update(extra)
        return _make("Relationship", props)

    out: list[dict] = []
    object_ids = {o["id"] for o in objects}
    evidence_ids = {o["id"] for o in objects
                    if o.get("type") in ("indicator", "observed-data")
                    and "x_ipradar_source" in o}

    # derived-from: fused indicator / opinion → every evidence object of
    # its group (accusing AND archived rows merged into the group).
    for ctype, ca, obj in assessments:
        idxs = next((idxs for c, idxs in groups if c == ctype), [])
        for i in idxs:
            ev_id = evidence_id(key_type, key_value, observations[i])
            if ev_id in evidence_ids:
                out.append(rel("derived-from", obj["id"], ev_id))

    # derived-from → 发布者 Indicator(A2,任务书 §4.3 b 2):组内每条发布
    # 者行,若它的 indicator_stix_id 在已入列对象里(发布者对象先于关系
    # 生成入列),出一条 derived-from(融合 Indicator / opinion → 该发布者
    # Indicator);不在就不出,也不报悬空(宁少算)。同一(对象, 发布者
    # Indicator)只出一条:多行共用同一 indicator_stix_id 时 id 种子相同,
    # 逐行各出会写出重复 id 的关系对象(修批 P2-6 5 顺带修的潜伏双号)。
    seen_pub_derived: set[tuple[str, str]] = set()
    for ctype, ca, obj in assessments:
        idxs = next((idxs for c, idxs in groups if c == ctype), [])
        for i in idxs:
            o = observations[i]
            iid = (o.extra or {}).get("indicator_stix_id") \
                if isinstance((o.extra or {}).get("indicator_stix_id"), str) \
                else None
            if iid is None or iid not in object_ids:
                continue
            pair = (obj["id"], iid)
            if pair in seen_pub_derived:
                continue
            seen_pub_derived.add(pair)
            out.append(rel("derived-from", obj["id"], iid))

    # indicates → malware: from accusing evidence indicators and from fused
    # indicators (only family names of accusing rows in the group); the
    # seeded id dedupes repeated pairs naturally. A2:发布者行不产我们的
    # 家族对象,也不出这条 indicates(malware_objects 同口径,任务书 §4.3 b 2)。
    malware_ids = {o["id"] for o in objects if o.get("type") == "malware"}
    for o in observations:
        if o.verdict not in _ACCUSING \
                or not _has_malware_family(o.malware_name) \
                or isinstance((o.extra or {}).get("indicator_stix_id"), str):
            continue
        ev = evidence_id(key_type, key_value, o)
        mw = malware_id(o.malware_name)
        if ev in evidence_ids and mw in malware_ids:
            out.append(rel("indicates", ev, mw))
    for ctype, ca, obj in assessments:
        if obj.get("type") != "indicator":
            continue
        idxs = next((idxs for c, idxs in groups if c == ctype), [])
        family_names = sorted({observations[i].malware_name
                               for i in idxs
                               if observations[i].verdict in _ACCUSING
                               and _has_malware_family(
                                   observations[i].malware_name)
                               and not isinstance(
                                   (observations[i].extra or {})
                                   .get("indicator_stix_id"), str)})
        for name in family_names:
            mw = malware_id(name)
            if mw in malware_ids:
                out.append(rel("indicates", obj["id"], mw))

    # subdomain → registrable domain (the related payload from the endpoint
    # layer; the target domain-name object is produced here and joins the
    # bundle so the relationship never dangles)
    for rel_item in key_out.get("related") or []:
        if rel_item.get("relation") != "subdomain-of" \
                or rel_item.get("type") != "domain":
            continue
        registrable = _make("DomainName", {"value": rel_item["value"]})
        objects.append(registrable)
        extra: dict = {"x_ipradar_relation": "subdomain-of",
                       "description": ("registrable domain (public suffix "
                                       f"list {_psl_version()})")}
        for attr, key in (("x_ipradar_first_seen", "first_seen"),
                          ("x_ipradar_last_seen", "last_seen"),
                          ("x_ipradar_observations", "observations"),
                          ("x_ipradar_trigger", "trigger")):
            if rel_item.get(key) is not None:
                extra[attr] = rel_item[key]
        out.append(rel("related-to", target_id, registrable["id"], **extra))

    # resolves-to(#1051 D5):域名 / URL 键带解析记录时,一条索引记录一条
    # 关系(域名 → 地址 / 别名域名)。目标对象不传显式 id —— 库算规范
    # UUIDv5,与 /api/stix/bundle?q=<该地址> 的地址对象同号;NXDOMAIN /
    # NODATA / 空值不产关系,原样留在 x_ipradar_lookup.resolutions。
    # 可产关系判定统一收口到 resolution_target_spec(与门 2h 同源,M4
    # 变异打点);时间规则见 parse_full_ts 与 §0.2 e(stix2 3.0.2 强制
    # stop_time > start_time,单次观测历史记录省略,不捏造时间)。
    resolutions = key_out.get("resolutions")
    if key_type in ("domain", "url") and isinstance(resolutions, Mapping) \
            and resolutions.get("state") != "not_applicable" \
            and resolutions.get("records"):
        res_rows: list[tuple[Mapping, str, str, datetime]] = []
        for rec in resolutions["records"]:
            if not isinstance(rec, Mapping):
                continue
            spec = resolution_target_spec(rec)
            if spec is None:
                # rcode==0 且值非空但解析不过(坏值)打 WARNING;其余
                # (NXDOMAIN / NODATA / 空值)是正常形态,静默跳过
                # P2-2(#1051 修批):布尔 rcode 不是合法三态,静默跳过
                rc = rec.get("rcode")
                if not isinstance(rc, bool) and rc == 0 and rec.get("value"):
                    logger.warning("stix: resolves-to skipped record with "
                                   "unparseable %s value %r",
                                   rec.get("rtype"), rec.get("value"))
                continue
            start_dt = parse_full_ts(rec.get("first_seen"))
            if start_dt is None:
                logger.warning("stix: resolves-to skipped record for %r: "
                               "missing or date-only first_seen %r",
                               rec.get("value"), rec.get("first_seen"))
                continue
            res_rows.append((rec, spec[0], spec[2], start_dt))
        if res_rows:
            # 实时去重集(坑 3):subdomain-of 刚追加的主域名对象不在
            # 开头算的旧 object_ids 里;每追加一个对象立刻入集
            existing_ids = {o["id"] for o in objects}
            seen_resolves: set[str] = set()
            if key_type == "url":
                # URL 键的 source 是主机域名对象(§5.2;与门 2h 同口径,
                # URL 键不回落键值)
                source_name = _keys.normalize_domain(resolutions.get("name"))
                if source_name is None:
                    logger.warning("stix: resolves-to skipped for url key "
                                   "%r: unparseable host %r", key_value,
                                   resolutions.get("name"))
                    res_rows = []
                else:
                    src_obj = _make("DomainName", {"value": source_name})
                    if src_obj["id"] not in existing_ids:
                        objects.append(src_obj)
                        existing_ids.add(src_obj["id"])
                    source_ref = src_obj["id"]
            else:
                source_name = (_keys.normalize_domain(resolutions.get("name"))
                               or _keys.normalize_domain(key_value))
                if source_name is None:
                    # P2-2(#1051 修批):域名键连键值都规范化不出时与门
                    # 2h(_stix_model.py:source_name 为 None 不产 expected)
                    # 完全对齐,整段跳过不产关系
                    logger.warning("stix: resolves-to skipped for domain "
                                   "key %r: unparseable name %r", key_value,
                                   resolutions.get("name"))
                    res_rows = []
                elif source_name != key_value:
                    src_obj = _make("DomainName", {"value": source_name})
                    if src_obj["id"] not in existing_ids:
                        objects.append(src_obj)
                        existing_ids.add(src_obj["id"])
                    source_ref = src_obj["id"]
                else:
                    source_ref = target_id
        if res_rows:
            resolver_val = resolutions.get("resolver")
            window_days = resolutions.get("window_days")
            for rec, cls_name, canonical_val, start_dt in res_rows:
                # P1-1(#1051 修批):_make 的类型名参数必须是字符串字面量
                # ——A3(#1027)的 _extract_stix_build_object_types 静态扫描
                # 守卫过不了变量形式(test_manual_contract.py),显式三分支
                # 加兜底,resolution_target_spec 只可能返回这三类
                if cls_name == "IPv4Address":
                    tgt_obj = _make("IPv4Address", {"value": canonical_val})
                elif cls_name == "IPv6Address":
                    tgt_obj = _make("IPv6Address", {"value": canonical_val})
                elif cls_name == "DomainName":
                    tgt_obj = _make("DomainName", {"value": canonical_val})
                else:
                    raise ValueError(
                        f"unsupported resolves-to target class: {cls_name!r}")
                if tgt_obj["id"] not in existing_ids:
                    objects.append(tgt_obj)
                    existing_ids.add(tgt_obj["id"])
                rid = relationship_id("resolves-to", source_ref,
                                      tgt_obj["id"], RADAR_NAME)
                if rid in seen_resolves:
                    continue
                seen_resolves.add(rid)
                extra = {"start_time": start_dt}
                if not rec.get("current"):
                    stop_dt = parse_full_ts(rec.get("last_seen"))
                    if stop_dt is not None and stop_dt > start_dt:
                        extra["stop_time"] = stop_dt
                    elif stop_dt is None:
                        logger.warning(
                            "stix: resolves-to for %r: missing or invalid "
                            "last_seen %r on a non-current record, "
                            "stop_time omitted", canonical_val,
                            rec.get("last_seen"))
                    elif stop_dt < start_dt:
                        logger.warning(
                            "stix: resolves-to for %r: last_seen %r before "
                            "first_seen, stop_time omitted", canonical_val,
                            rec.get("last_seen"))
                if isinstance(resolver_val, str) and resolver_val:
                    extra["x_ipradar_resolver"] = resolver_val
                obs = rec.get("observations")
                if isinstance(obs, int) and not isinstance(obs, bool):
                    extra["x_ipradar_observations"] = obs
                ttl = rec.get("ttl")
                if isinstance(ttl, int) and not isinstance(ttl, bool):
                    extra["x_ipradar_ttl"] = ttl     # 0 是合法存活时间照写
                if isinstance(window_days, int) \
                        and not isinstance(window_days, bool):
                    extra["x_ipradar_window_days"] = window_days
                out.append(rel("resolves-to", source_ref, tgt_obj["id"],
                               **extra))

    # address → location / autonomous system (existing shapes; seeded ids
    # and anchored times instead of the library's random ids / "now")
    for obj in list(objects):
        if obj.get("type") == "location":
            out.append(rel("related-to", target_id, obj["id"]))
        elif obj.get("type") == "autonomous-system":
            out.append(rel("belongs-to", target_id, obj["id"]))

    # source ↔ source republishes (both identities must be in this bundle)
    for src, originals in sorted((republishes or {}).items()):
        src_id = identity_id(src)
        for orig in originals:
            orig_id = identity_id(orig)
            if src_id in object_ids and orig_id in object_ids:
                out.append(rel("derived-from", src_id, orig_id))
    return out


def report_object(key_out: dict, observations, objects, *, asof: float,
                  radar_id: str, raw_ids: frozenset[str] = frozenset()) -> dict:
    """The summary `report` SDO with the two verbatim blocks. object_refs
    covers everything except identities and publisher (raw_objects) objects,
    sorted by id. Key order of the finished dict is pinned (§6.2)."""
    anchor = asof_datetime(asof)
    key_ref = key_out["key"]
    result = key_out["result"]
    labels = sorted(
        ctype for ctype, ca in (result.get("classifications") or {}).items()
        if ca.get("verdict") in _ACCUSING)
    threat = result.get("threat") or {}
    classifications = [
        {"type": ctype, "verdict": ca["verdict"],
         "confidence": ca["confidence"], "corroborated": ca["corroborated"],
         "sources": [s["source"] for s in ca.get("sources", [])]}
        for ctype, ca in sorted((result.get("classifications") or {}).items())]
    refs = sorted(o["id"] for o in objects
                  if o.get("type") != "identity" and o["id"] not in raw_ids)
    props: dict = {
        "id": report_id(key_ref["type"], key_ref["value"]),
        "created": anchor,
        "modified": anchor,
        "name": f"IP Radar assessment: {key_ref['value']}",
        "published": anchor,
        "created_by_ref": radar_id,
        "object_refs": refs,
        "report_types": ["threat-report"],
        "x_ipradar_model_version": 1,
        "x_ipradar_verdict": threat.get("verdict"),
        "x_ipradar_confidence": threat.get("confidence"),
        "x_ipradar_first_hand_source_count":
            threat.get("first_hand_source_count"),
        "x_ipradar_is_cdn": threat.get("is_cdn"),
        "x_ipradar_classifications": classifications,
        "x_ipradar_asof": asof,
        "x_ipradar_lookup": key_out,           # verbatim AFTER JSON round-trip
        "x_ipradar_evidence": [
            {"key_type": key_ref["type"], "key": key_ref["value"],
             **asdict(o)} for o in observations],
    }
    if labels:
        props["labels"] = labels
    if result.get("error"):
        props["x_ipradar_error"] = result["error"]
    obj = _make("Report", props)
    # re-pin key order explicitly (do not depend on the library's order);
    # labels / x_ipradar_error / spec_version are in _REPORT_KEY_ORDER now,
    # anything unexpected still lands at the end
    ordered: dict = {}
    for key in _REPORT_KEY_ORDER:
        if key in obj:
            ordered[key] = obj[key]
    for key in obj:
        if key not in ordered:
            ordered[key] = obj[key]
    return ordered


def assemble(objects, *, key_type: str, key_value: str, asof: float) -> dict:
    """Sort by (type, id) and wrap in a hand-built bundle dict."""
    return {
        "type": "bundle",
        "id": bundle_id(key_type, key_value, asof),
        "objects": sorted(objects, key=lambda o: (o["type"], o["id"])),
    }


def bundle_for(key_out: dict, observations, groups, source_updated, *,
               asof: float, republishes=None, raw_objects=None,
               publisher_relations: Sequence[dict] | None = None) -> dict:
    """Assemble the full bundle for one key (§6.2).

    key_out = GET /api/lookup?q=<键> 的响应(LookupKeyOut 的字典形);
    key_out["key"]["type"/"value"/"raw"] 给出键型、规范键值、用户原串;
    key_out["result"] 是融合结果;["related"]/["related_objects"]/
    ["resolver"] 原样。observations = 融合前证据行(EvidenceObservation);
    groups = [(分类类型, [行下标,…]), …](组判定从
    result["classifications"][ctype]["verdict"] 读,分组规则在
    _registry.py:1209-1220,A1 不复刻);source_updated = 源名 → 更新时间串;
    republishes = 源名 → 转载自谁;raw_objects = 发布者对象(id → dict),
    原样进 bundle、一个字段不加。

    返回可直接 JSON 序列化的 bundle 字典。对入参只读;原样块是 JSON 往返
    之后的深拷贝(见模块头 NOTE),调用方事后改 key_out 不影响 bundle。
    """
    key_ref = key_out["key"]
    key_type, key_value = key_ref["type"], key_ref["value"]

    # #1747:导出投影先剔掉摘除表里的源(_EXPORT_EXCLUDED_SOURCES,
    # 现役只有 ipinfo_lite —— 条款禁再分发、允许展示)。report 的
    # x_ipradar_lookup / x_ipradar_classifications 与各对象都从这份
    # 副本读,整份 bundle 不再出现被摘源的逐源字段;不含被摘源时逐字节
    # 不变。入参不改:外层浅拷贝、只替换 result 槽。
    key_out = {**key_out,
               "result": _strip_excluded_result(key_out["result"])}
    target = target_object(key_type, key_value, key_out)
    objects: list[dict] = [target]
    objects.extend(scalar_objects(key_out, asof=asof))
    objects.extend(identity_objects(observations, republishes or {},
                                    asof=asof))

    # evidence objects — identical whole rows share one object (same seed ⇒
    # same id); merge only within this call, no "earliest first_seen" rule.
    ev_by_id: dict[str, dict] = {}
    for obs in observations:
        if isinstance((obs.extra or {}).get("indicator_stix_id"), str):
            continue      # publisher's own indicator — A2 wires it in
        oid = evidence_id(key_type, key_value, obs)
        if oid in ev_by_id:
            ev_by_id[oid]["x_ipradar_row_count"] += 1
            continue
        ev_by_id[oid] = evidence_object(
            obs, target, key_type=key_type, key_value=key_value,
            source_updated=(source_updated or {}).get(obs.source),
            asof=asof,
            republishes=tuple((republishes or {}).get(obs.source, ())))
    objects.extend(ev_by_id.values())

    # fused indicators / opinions from the group verdicts in the result
    result = key_out["result"]
    classifs = result.get("classifications") or {}
    assessments: list[tuple] = []
    for ctype, _idxs in groups:
        verdict = (classifs.get(ctype) or {}).get("verdict")
        if verdict not in _ACCUSING and verdict != "benign":
            continue      # informational / unknown → no object
        ca = assessment_from_dict(classifs[ctype])
        if verdict in _ACCUSING:
            obj = fused_indicator(ca, target, key_type=key_type,
                                  key_value=key_value, asof=asof)
        else:
            obj = benign_opinion(ca, target, key_type=key_type,
                                 key_value=key_value, asof=asof)
        assessments.append((ctype, ca, obj))
        objects.append(obj)

    objects.extend(malware_objects(observations, asof=asof))

    # 发布者对象先于关系生成入列(A2,任务书 §4.3 b 1):入列时丢掉悬空的
    # 发布者关系 —— 类型是 relationship、而起点或终点不在「已入列对象的
    # id ∪ 发布者对象 id」里的,不进 bundle,不补取另一端(设计 6.5:另一
    # 端指向别的键的关系不进 bundle;老端点是把另一端也取进来,新端点不这
    # 样做)。其余发布者对象原样进,一个字段不加。
    raw_ids: frozenset[str] = frozenset()
    if raw_objects:
        raw_ids = frozenset(raw_objects)
        existing_ids = {o["id"] for o in objects}
        entered = existing_ids | set(raw_objects)
        for oid in sorted(raw_objects):
            if oid in existing_ids:
                continue      # 同 id 已入列:不重复(老端点
                              # append_related_objects 跳过 existing_ids
                              # 同款防重;修批 P2-6 5)
            obj = dict(raw_objects[oid])
            obj.setdefault("id", oid)
            if obj.get("type") == "relationship" and (
                    obj.get("source_ref") not in entered
                    or obj.get("target_ref") not in entered):
                continue      # 悬空的发布者关系不进 bundle(设计 6.5)
            objects.append(obj)

    objects.extend(relationships(key_out, observations, groups, assessments,
                                 objects, asof=asof,
                                 republishes=republishes or {}))

    # 调用方给的、已经构造好的关系对象字典列表(我们产的
    # publisher_indicates):在 relationships(...) 之后、report_object 之前
    # 追加进 objects(它们是我们产的,进 report.object_refs)。
    if publisher_relations:
        objects.extend(publisher_relations)

    report = report_object(key_out, observations, objects, asof=asof,
                           radar_id=identity_id(RADAR_NAME),
                           raw_ids=raw_ids)
    objects.append(report)
    return assemble(objects, key_type=key_type, key_value=key_value,
                    asof=asof)
