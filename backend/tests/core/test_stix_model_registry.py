"""Gate 1 — the mapping tables are complete and judgments honest (task §9).

1a (dataclass field-set equality) needs no stix2 and always runs; the
per-sample object checks 1b–1g build real objects, so they skip when the
stix2 package is absent (same guard as tests/core/test_stix.py:48-52).
"""
import re

import pytest

from ipdb._stix_export import _CLASSIFICATION_INDICATOR_TYPES
from ipdb._stix_model import (EVIDENCE_ACCUSING_DESTINATIONS,
                              EVIDENCE_OTHER_DESTINATIONS,
                              OPINION_DESTINATIONS,
                              RESULT_DESTINATIONS, ASSESSMENT_DESTINATIONS,
                              destination_tables_complete, evidence_id,
                              evidence_window_pair, identity_id,
                              number_observed)
from ipdb._logodds import parse_ts
from tests.core.stix_corpus import build_bundle, corpus_meta, load_corpus

try:
    import stix2 as _stix2  # noqa: F401
    _HAS_STIX2 = True
except ImportError:
    _HAS_STIX2 = False

# 门 1f:新自定义属性名的形状,加八个旧名豁免(任务书 §9)
_CUSTOM_NAME_RE = re.compile(r"^x_ipradar_[a-z0-9_]+$")
_OLD_CUSTOM_NAMES = {
    "x_reliability", "x_authoritative", "x_algorithm",
    "x_classification_type", "x_verdict", "x_corroborated",
    "x_ipradar_is_cdn", "x_ipradar_attributes",
}


def test_1a_tables_cover_dataclass_fields():
    """No dataclass field without a landing spot, no table key without a
    field — for all five tables (task §9 gate 1a)."""
    assert destination_tables_complete() == []


def _iter_evidence_objects(bundle):
    return [o for o in bundle["objects"]
            if o.get("type") in ("indicator", "observed-data")
            and "x_ipradar_source" in o]


def _check_dest(obj, dest, expected, errors, ctx):
    """One landing spot: non-empty values must be present and equal;
    None/[] may be absent (the library drops them) or present-and-equal;
    ""/{}/False/0 must be present. Time-like expected values are datetimes
    — compared at the library's millisecond serialization precision."""
    if isinstance(expected, object) and hasattr(expected, "tzinfo"):
        got = obj.get(dest.attr)
        if got is None:
            errors.append(f"{ctx}: {dest.attr} missing")
            return
        got_ts, exp_ts = parse_ts(got), expected
        if got_ts is None or abs((got_ts - exp_ts).total_seconds()) > 0.001:
            errors.append(f"{ctx}: {dest.attr} {got!r} != {expected!r}")
        return
    if expected is None or expected == []:
        if dest.attr in obj and obj[dest.attr] != expected:
            errors.append(f"{ctx}: {dest.attr} present but "
                          f"{obj[dest.attr]!r} != {expected!r}")
        return
    if dest.attr not in obj:
        errors.append(f"{ctx}: {dest.attr} missing (value {expected!r})")
        return
    if obj[dest.attr] != expected:
        errors.append(f"{ctx}: {dest.attr} {obj[dest.attr]!r} "
                      f"!= {expected!r}")


def _expected_for(field, val, dest, obs, start, end):
    if dest.attr == "created_by_ref":
        return identity_id(obs.source)
    if dest.attr == "indicator_types":
        return [_CLASSIFICATION_INDICATOR_TYPES.get(
            obs.classification_type, "unknown")]
    if dest.attr == "valid_from":
        return start
    if dest.attr == "first_observed":
        return start
    if dest.attr == "last_observed":
        return end
    if dest.attr == "number_observed":
        return number_observed(val)
    if dest.attr == "description":
        return obs.comment
    if dest.attr == "labels":
        return list(obs.tags)
    return val


@pytest.mark.skipif(not _HAS_STIX2, reason="stix2 未安装")
def test_1b_registered_destinations_present_and_equal():
    """Every registered landing spot exists on the object with the right
    value; empty values follow the library's drop rule (gate 1b)."""
    meta = corpus_meta()
    for case in load_corpus():
        bundle = build_bundle(case, meta)
        by_id = {o["id"]: o for o in _iter_evidence_objects(bundle)}
        key_type = case.key_out["key"]["type"]
        key_value = case.key_out["key"]["value"]
        seen: set[str] = set()
        errors: list[str] = []
        for obs in case.observations:
            if isinstance((obs.extra or {}).get("indicator_stix_id"), str):
                continue
            oid = evidence_id(key_type, key_value, obs)
            if oid in seen:      # identical rows merged into one object
                continue
            seen.add(oid)
            obj = by_id.get(oid)
            assert obj is not None, f"{case.id}: object {oid} missing"
            table = (EVIDENCE_ACCUSING_DESTINATIONS
                     if obj["type"] == "indicator"
                     else EVIDENCE_OTHER_DESTINATIONS)
            start, end = evidence_window_pair(
                obs.first_seen, obs.last_seen,
                meta["source_updated"].get(obs.source), meta["asof"])
            for field, dests in table.items():
                val = getattr(obs, field)
                for dest in dests:
                    _check_dest(obj, dest,
                                _expected_for(field, val, dest, obs,
                                              start, end),
                                errors, f"{case.id}:{field}")
        assert errors == []


@pytest.mark.skipif(not _HAS_STIX2, reason="stix2 未安装")
def test_1c_no_standard_confidence_on_evidence_objects():
    for case in load_corpus():
        bundle = build_bundle(case)
        for obj in _iter_evidence_objects(bundle):
            assert "confidence" not in obj, \
                f"{case.id}: evidence object {obj['id']} carries confidence"


@pytest.mark.skipif(not _HAS_STIX2, reason="stix2 未安装")
def test_1d_fused_confidence_is_0_100_int():
    for case in load_corpus():
        bundle = build_bundle(case)
        for obj in bundle["objects"]:
            if obj.get("type") not in ("indicator", "opinion") \
                    or "x_ipradar_source" in obj:
                continue
            v = obj.get("confidence")
            assert type(v) is int and 0 <= v <= 100, \
                f"{case.id}: {obj['id']} confidence {v!r} out of range"


_OPINION_ALLOWED = {
    "type", "spec_version", "id", "created", "modified", "created_by_ref",
    "revoked", "labels", "external_references", "object_marking_refs",
    "granular_markings", "defanged", "lang", "confidence", "authors",
    "opinion", "object_refs", "explanation",
}


@pytest.mark.skipif(not _HAS_STIX2, reason="stix2 未安装")
def test_1e_opinion_has_no_name_or_labels_or_unprefixed_custom():
    for case in load_corpus():
        bundle = build_bundle(case)
        for obj in bundle["objects"]:
            if obj.get("type") != "opinion":
                continue
            bad = {k for k in obj
                   if k not in _OPINION_ALLOWED and not k.startswith("x_")}
            assert not bad, f"{case.id}: opinion unprefixed keys {bad}"
            assert "name" not in obj and "labels" not in obj


@pytest.mark.skipif(not _HAS_STIX2, reason="stix2 未安装")
def test_1f_custom_property_names_follow_convention():
    for case in load_corpus():
        bundle = build_bundle(case)
        for obj in bundle["objects"]:
            for attr in obj:
                if not attr.startswith("x_"):
                    continue
                assert (_CUSTOM_NAME_RE.match(attr)
                        or attr in _OLD_CUSTOM_NAMES), \
                    f"{case.id}: bad custom property name {attr!r}"


@pytest.mark.skipif(not _HAS_STIX2, reason="stix2 未安装")
def test_1g_observed_data_window_ordered():
    for case in load_corpus():
        bundle = build_bundle(case)
        for obj in bundle["objects"]:
            if obj.get("type") != "observed-data":
                continue
            first = parse_ts(obj["first_observed"])
            last = parse_ts(obj["last_observed"])
            assert first is not None and last is not None
            assert first <= last, \
                f"{case.id}: {obj['id']} window inverted"
