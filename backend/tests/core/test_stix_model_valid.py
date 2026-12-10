"""Gates 4 and 5 plus the round-trip checks and the `_make` ast guard
(task §9). All build real bundles → skip when stix2 is missing."""
import ast
import dataclasses
import pathlib

import pytest

import ipdb._stix_build
from ipdb._stix_build import bundle_for, canonical_json
from ipdb._stix_export import to_stix_bundle_for_key
from ipdb._stix_model import (assessment_from_dict, assessment_from_object,
                              evidence_from_objects, evidence_id,
                              fused_indicator_id, opinion_id,
                              scalars_from_bundle)
from ipdb._types import _ACCUSING
from tests.core.stix_corpus import build_bundle, corpus_meta, load_corpus

try:
    import stix2 as _stix2  # noqa: F401
    _HAS_STIX2 = True
except ImportError:
    _HAS_STIX2 = False


@pytest.mark.skipif(not _HAS_STIX2, reason="stix2 未安装")
@pytest.mark.parametrize("case", load_corpus(), ids=lambda c: c.id)
def test_parses(case):
    """Gate 4a: every sample's bundle passes stix2.parse (allow_custom)."""
    import stix2
    bundle = build_bundle(case)
    stix2.parse(bundle, allow_custom=True)


@pytest.mark.skipif(not _HAS_STIX2, reason="stix2 未安装")
@pytest.mark.parametrize("case", load_corpus(), ids=lambda c: c.id)
def test_refs_resolve(case):
    """Gate 4b: every object_refs / source_ref / target_ref / created_by_ref
    points at an id present in the bundle (the library does not check this)."""
    bundle = build_bundle(case)
    ids = {o["id"] for o in bundle["objects"]}
    for obj in bundle["objects"]:
        for attr in ("object_refs", "object_marking_refs"):
            for ref in obj.get(attr) or []:
                assert ref in ids, f"{case.id}: {obj['id']} → dangling {ref}"
        for attr in ("source_ref", "target_ref", "created_by_ref"):
            ref = obj.get(attr)
            if ref:
                assert ref in ids, f"{case.id}: {obj['id']} → dangling {ref}"


@pytest.mark.skipif(not _HAS_STIX2, reason="stix2 未安装")
@pytest.mark.parametrize("case", load_corpus(), ids=lambda c: c.id)
def test_parse_roundtrip_json_equal(case):
    """Gate 4c: parse → serialize → json.loads equals the original bundle as
    a JSON value (key order irrelevant; the library escapes non-ASCII)."""
    import json as _json
    import stix2
    bundle = build_bundle(case)
    parsed = stix2.parse(bundle, allow_custom=True)
    assert _json.loads(parsed.serialize()) == bundle


@pytest.mark.skipif(not _HAS_STIX2, reason="stix2 未安装")
@pytest.mark.parametrize("case", load_corpus(), ids=lambda c: c.id)
def test_deterministic(case):
    """Gate 5a: two bundle_for calls in one process with the same anchor
    produce byte-identical canonical_json."""
    meta = corpus_meta()
    a = bundle_for(case.key_out, case.observations, case.groups,
                   meta["source_updated"], asof=meta["asof"],
                   republishes=meta.get("republishes") or {})
    b = bundle_for(case.key_out, case.observations, case.groups,
                   meta["source_updated"], asof=meta["asof"],
                   republishes=meta.get("republishes") or {})
    assert canonical_json(a) == canonical_json(b)


@pytest.mark.skipif(not _HAS_STIX2, reason="stix2 未安装")
def test_fused_id_matches_old_key_endpoint():
    """Gate 5b: for non-IP keys the new model's fused indicator id equals
    the id the existing key endpoint produces for the same classification."""
    meta = corpus_meta()
    checked = 0
    for case in load_corpus():
        key_type = case.key_out["key"]["type"]
        if key_type in ("ipv4", "ipv6"):
            continue      # the old endpoint gives IP keys random ids
        old = to_stix_bundle_for_key(
            key_type, case.key_out["key"]["value"],
            case.key_out["result"], case.key_out.get("related") or [])
        assert old is not None
        old_ids = {o["id"] for o in old["objects"]
                   if o.get("type") == "indicator"}
        bundle = build_bundle(case, meta)
        for obj in bundle["objects"]:
            if obj.get("type") == "indicator" \
                    and "x_ipradar_source" not in obj:
                ctype = obj["x_classification_type"]
                assert obj["id"] == fused_indicator_id(
                    key_type, case.key_out["key"]["value"], ctype)
                assert obj["id"] in old_ids
                checked += 1
    assert checked > 0, "no non-IP fused indicator compared"


def _row_key(o):
    return canonical_json(dataclasses.asdict(o))


@pytest.mark.skipif(not _HAS_STIX2, reason="stix2 未安装")
@pytest.mark.parametrize("case", load_corpus(), ids=lambda c: c.id)
def test_evidence_roundtrip(case):
    """evidence_from_objects(bundle) == observations (both sides minus
    publisher-indicator rows), expanded rows unordered."""
    rows = [o for o in case.observations
            if not isinstance((o.extra or {}).get("indicator_stix_id"), str)]
    bundle = build_bundle(case)
    got = evidence_from_objects(bundle)
    assert sorted(got, key=_row_key) == sorted(rows, key=_row_key)


@pytest.mark.skipif(not _HAS_STIX2, reason="stix2 未安装")
@pytest.mark.parametrize("case", load_corpus(), ids=lambda c: c.id)
def test_assessment_roundtrip(case):
    """For every group that produced an object, assessment_from_object is
    equal to the result's ClassificationAssessment — the opinion is the full
    15-field table; any missing row turns this red."""
    result = case.key_out["result"]
    key_type = case.key_out["key"]["type"]
    key_value = case.key_out["key"]["value"]
    bundle = build_bundle(case)
    by_id = {o["id"]: o for o in bundle["objects"]}
    for ctype, _idxs in case.groups:
        verdict = (result["classifications"].get(ctype) or {}).get("verdict")
        if verdict in _ACCUSING:
            obj = by_id[fused_indicator_id(key_type, key_value, ctype)]
        elif verdict == "benign":
            obj = by_id[opinion_id(key_type, key_value, ctype)]
        else:
            continue
        want = assessment_from_dict(result["classifications"][ctype])
        got = assessment_from_object(obj)
        assert got == want, f"{case.id}: group {ctype} roundtrip differs"


@pytest.mark.skipif(not _HAS_STIX2, reason="stix2 未安装")
@pytest.mark.parametrize("case", load_corpus(), ids=lambda c: c.id)
def test_scalars_roundtrip(case):
    """IP samples: every key scalars_from_bundle returns equals the result's
    same-named value."""
    if case.key_out["key"]["type"] not in ("ipv4", "ipv6"):
        return
    result = case.key_out["result"]
    got = scalars_from_bundle(build_bundle(case))
    for key, val in got.items():
        assert val == result[key], f"{case.id}: scalar {key} differs"


_BANNED_CLASS_NAMES = {
    "Identity", "Indicator", "ObservedData", "Opinion", "Relationship",
    "Malware", "Report", "IPv4Address", "IPv6Address", "DomainName", "URL",
    "File", "Location", "AutonomousSystem", "Bundle",
}


def test_stix2_classes_only_reachable_through_make():
    """§6.1 seam: no stix2 class name appears as an identifier in
    _stix_build.py outside _make (string arguments to _make are fine; the
    guard only inspects Name/Attribute identifiers and import statements)."""
    src = pathlib.Path(ipdb._stix_build.__file__).read_text(encoding="utf-8")
    tree = ast.parse(src)
    hits = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and node.id in _BANNED_CLASS_NAMES:
            hits.append(node.id)
        elif isinstance(node, ast.Attribute) and node.attr in _BANNED_CLASS_NAMES:
            hits.append(node.attr)
    assert hits == []
    for node in tree.body:      # module top level must not import stix2
        mods = ([n.name for n in node.names] if isinstance(node, ast.Import)
                else ([node.module] if isinstance(node, ast.ImportFrom)
                      else []))
        assert not any(m and m.startswith("stix2") for m in mods)
