"""Gates 4 and 5 plus the round-trip checks and the `_make` ast guard
(task §9). All build real bundles → skip when stix2 is missing."""
import ast
import dataclasses
import pathlib

import pytest

import ipdb._stix_build
from ipdb._merge import _has_malware_family
from ipdb._stix_build import bundle_for, canonical_json
from ipdb._stix_export import to_stix_bundle_for_key
from ipdb._stix_model import (assessment_from_dict, assessment_from_object,
                              evidence_from_objects, evidence_id,
                              fused_indicator_id, malware_id, opinion_id,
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
    """IP samples: key-set equality FIRST (a missing read-back line can no
    longer hide — P1-2), then per-key values against the result. Non-IP
    samples: the queried object carries exactly the §6.2 scalar customs
    (x_ipradar_raw_input / x_ipradar_key_type / x_ipradar_attributes)."""
    bundle = build_bundle(case)
    key_type = case.key_out["key"]["type"]
    result = case.key_out["result"]
    if key_type not in ("ipv4", "ipv6"):
        # the queried object is the only domain-name/url/file carrying the
        # scalar customs (registrable-domain objects from subdomain
        # relations carry none)
        cands = [o for o in bundle["objects"]
                 if o.get("type") in ("domain-name", "url", "file")
                 and "x_ipradar_raw_input" in o]
        assert len(cands) == 1, \
            f"{case.id}: {len(cands)} queried objects with x_ipradar_raw_input"
        target = cands[0]
        want = {"x_ipradar_raw_input": case.key_out["key"]["raw"],
                "x_ipradar_key_type": key_type}
        attrs = result.get("attributes") or {}
        if attrs:
            want["x_ipradar_attributes"] = {
                k: [{"source": s["source"], "value": s["value"],
                     "native_type": s.get("native_type")}
                    for s in stmts]
                for k, stmts in attrs.items()}
        got = {k: target[k] for k in target
               if k in ("x_ipradar_raw_input", "x_ipradar_key_type",
                        "x_ipradar_attributes")}
        assert got == want, f"{case.id}: non-IP target scalars {got} != {want}"
        return
    got = scalars_from_bundle(bundle)
    # expected read-back set, per RESULT_DESTINATIONS landing rules
    want = {"country", "city", "asn", "as_name", "ip_range",
            "is_isp", "is_reserved"}
    for key in ("city_zh", "registration", "abuse_contact", "org_name"):
        if result.get(key) is not None:
            want.add(key)
    asn_val = (result.get("asn") or {}).get("value")
    if asn_val and asn_val != 0 and result.get("as_org") is not None:
        want.add("as_org")      # rides on the autonomous-system object
    loc = result.get("location") or {}
    if "lat" in loc and "lon" in loc:
        want.add("location")
    if result.get("attributes"):
        want.add("attributes")
    assert set(got) == want, \
        f"{case.id}: scalar key set {sorted(got)} != {sorted(want)}"
    for key, val in got.items():
        assert val == result[key], f"{case.id}: scalar {key} differs"


@pytest.mark.skipif(not _HAS_STIX2, reason="stix2 未安装")
@pytest.mark.parametrize("case", load_corpus(), ids=lambda c: c.id)
def test_malware_objects_follow_accusing_families(case):
    """P2-5: family objects == distinct family names of ACCUSING rows that
    pass _has_malware_family (publisher rows included — their own objects
    are A2's wiring); the placeholder `unknown` never becomes a family;
    an archived row's family name produces neither object nor indicates."""
    bundle = build_bundle(case)
    want = {o.malware_name for o in case.observations
            if o.verdict in _ACCUSING and _has_malware_family(o.malware_name)}
    fams = [o for o in bundle["objects"] if o.get("type") == "malware"]
    assert {f["name"] for f in fams} == want, \
        f"{case.id}: family names {sorted(f['name'] for f in fams)} " \
        f"!= accusing {sorted(want)}"
    assert all(f["name"] != "unknown" for f in fams), \
        f"{case.id}: placeholder 'unknown' became a family object"
    fam_ids = {f["id"] for f in fams}
    for o in case.observations:
        if o.verdict not in _ACCUSING and _has_malware_family(o.malware_name):
            assert malware_id(o.malware_name) not in fam_ids, \
                f"{case.id}: archived row's family {o.malware_name!r} " \
                f"got a family object"
    ind_targets = {o["target_ref"] for o in bundle["objects"]
                   if o.get("type") == "relationship"
                   and o.get("relationship_type") == "indicates"}
    assert ind_targets <= fam_ids, \
        f"{case.id}: indicates points outside the family objects"


_REPORT_KEY_ORDER_PINNED = [
    # 期望顺序写死在测试里,不从实现读(P2-2 修;任务书 §6.2 + spec_version
    # 紧跟 type/id 的主会话裁定)。只比两边都有的键。
    "type", "id", "spec_version", "created", "modified", "name",
    "published", "created_by_ref", "object_refs", "report_types", "labels",
    "x_ipradar_model_version", "x_ipradar_verdict", "x_ipradar_confidence",
    "x_ipradar_first_hand_source_count", "x_ipradar_is_cdn",
    "x_ipradar_classifications", "x_ipradar_error", "x_ipradar_asof",
    "x_ipradar_lookup", "x_ipradar_evidence",
]


@pytest.mark.skipif(not _HAS_STIX2, reason="stix2 未安装")
@pytest.mark.parametrize("case", load_corpus(), ids=lambda c: c.id)
def test_report_key_order_pinned(case):
    """P2-2: the report's key order follows brief §6.2 — labels after
    report_types, x_ipradar_error after x_ipradar_classifications, the
    library's spec_version right after type/id."""
    bundle = build_bundle(case)
    report = next(o for o in bundle["objects"] if o.get("type") == "report")
    expected = [k for k in _REPORT_KEY_ORDER_PINNED if k in report]
    assert list(report.keys()) == expected, \
        f"{case.id}: report key order {list(report.keys())} != {expected}"


@pytest.mark.skipif(not _HAS_STIX2, reason="stix2 未安装")
def test_bundle_is_snapshot_after_json_roundtrip():
    """P2-3: the verbatim blocks are deep copies (construct → serialize →
    json.loads); mutating the caller's key_out after bundle_for returns
    must not change the bundle."""
    import copy
    case = next(c for c in load_corpus() if c.id == "ipv4:8.8.8.8")
    meta = corpus_meta()
    key_out = copy.deepcopy(case.key_out)
    bundle = bundle_for(key_out, case.observations, case.groups,
                        meta["source_updated"], asof=meta["asof"],
                        republishes=meta.get("republishes") or {})
    before = canonical_json(bundle)
    key_out["result"]["threat"]["verdict"] = "mutated"
    key_out["result"]["injected"] = {"deep": [1, 2, 3]}
    key_out["key"]["raw"] = "mutated-raw"
    assert canonical_json(bundle) == before


@pytest.mark.skipif(not _HAS_STIX2, reason="stix2 未安装")
@pytest.mark.parametrize("case", load_corpus(), ids=lambda c: c.id)
def test_location_asn_ids_match_existing_endpoint(case):
    """Fix batch H: location / autonomous-system ids reuse the existing
    endpoint's uuid5(_NS, "country-<c>" / "asn-<n>") convention
    (_stix_export.py:115/:132) — one country/ASN, one id everywhere."""
    from uuid import uuid5
    from ipdb._stix_export import _NS
    bundle = build_bundle(case)
    for obj in bundle["objects"]:
        if obj.get("type") == "location":
            want = "location--" + str(uuid5(_NS, f"country-{obj['country']}"))
            assert obj["id"] == want, \
                f"{case.id}: location id {obj['id']} != {want}"
        elif obj.get("type") == "autonomous-system":
            want = ("autonomous-system--"
                    + str(uuid5(_NS, f"asn-{obj['number']}")))
            assert obj["id"] == want, \
                f"{case.id}: AS id {obj['id']} != {want}"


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
