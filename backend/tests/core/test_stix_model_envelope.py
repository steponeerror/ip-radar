"""Gates 2 and 3 — objects match the verbatim envelope blocks; the blocks
themselves stay verbatim (task §9). These build real objects against the
stix2 library (production dependency: import failure fails the run)."""
import dataclasses
import json

import pytest

from ipdb._stix_model._stix_build import canonical_json
from ipdb._stix_model import (check_against_envelope, fused_indicator_id,
                              opinion_id)
from ipdb._types import _ACCUSING
from tests.core.stix_corpus import (build_bundle, corpus_meta, load_corpus,
                                    cached_bundles)

import stix2 as _stix2  # noqa: F401  # 生产依赖(#1596):导入失败就该红,不再静默 skip


def _case_by_role(role):
    cases = [c for c in load_corpus() if c.role == role]
    assert cases, f"corpus has no case with role {role!r}"
    return cases[0]


def test_envelope():
    """Gate 2 (2a–2g): check_against_envelope returns no violations, and the
    sampling-time expectations hold. A2 S1 合并:单用例遍历全部样本(任务书
    §6);A2 之后传 publisher_ids=frozenset()(语料无发布者对象,任务书
    §4.2)。"""
    bundle_meta = corpus_meta()
    errors: list[str] = []
    for case, bundle in cached_bundles():
        errs = check_against_envelope(bundle, case.key_out["result"],
                                      case.observations, case.groups,
                                      republishes=bundle_meta.get("republishes") or {},
                                      publisher_ids=frozenset())
        errors.extend(f"{case.id}: {e}" for e in errs)
        key_type = case.key_out["key"]["type"]
        key_value = case.key_out["key"]["value"]
        verdicts = {ctype: ca["verdict"] for ctype, ca
                    in case.key_out["result"]["classifications"].items()}
        fused = [o for o in bundle["objects"]
                 if o.get("type") == "indicator" and "x_ipradar_source" not in o]
        opinions = [o for o in bundle["objects"] if o.get("type") == "opinion"]
        want_fused = sum(1 for v in verdicts.values() if v in _ACCUSING)
        want_opinions = sum(1 for v in verdicts.values() if v == "benign")
        if not (len(fused) == want_fused == case.expect["fused_indicators"]):
            errors.append(
                f"{case.id}: fused {len(fused)} != want {want_fused} "
                f"== expect {case.expect['fused_indicators']}")
        if not (len(opinions) == want_opinions == case.expect["opinions"]):
            errors.append(
                f"{case.id}: opinions {len(opinions)} != want {want_opinions} "
                f"== expect {case.expect['opinions']}")
        # 2f 用 expect 之外的独立来源再核对一遍:对象的 id 可由种子复算
        for obj in fused:
            if obj["id"] != fused_indicator_id(
                    key_type, key_value, obj["x_classification_type"]):
                errors.append(f"{case.id}: fused id {obj['id']} mismatch")
        for obj in opinions:
            if obj["id"] != opinion_id(
                    key_type, key_value, obj["x_classification_type"]):
                errors.append(f"{case.id}: opinion id {obj['id']} mismatch")
    assert not errors, "\n".join(errors)


def test_benign_only():
    """Sample 1: only infra_services benign evidence → exactly 1 opinion,
    0 fused indicators."""
    case = _case_by_role("benign_only")
    bundle = build_bundle(case)
    opinions = [o for o in bundle["objects"] if o.get("type") == "opinion"]
    fused = [o for o in bundle["objects"]
             if o.get("type") == "indicator" and "x_ipradar_source" not in o]
    assert len(opinions) == 1 and not fused


def test_benign_with_accusation():
    """Sample 2: accusing group with verdict_conflict, and no opinion whose
    x_classification_type equals the accusing group's type."""
    case = _case_by_role("benign_with_accusation")
    bundle = build_bundle(case)
    fused = [o for o in bundle["objects"]
             if o.get("type") == "indicator" and "x_ipradar_source" not in o]
    assert fused, "no fused indicator"
    assert any(o.get("x_ipradar_verdict_conflict") is True for o in fused)
    accusing_types = {o["x_classification_type"] for o in fused}
    opinions = [o for o in bundle["objects"] if o.get("type") == "opinion"]
    assert all(o.get("x_classification_type") not in accusing_types
               for o in opinions)


def test_benign_with_archive():
    """Sample 3: benign group with an archived (informational) row in it →
    the opinion carries x_ipradar_has_archive = True."""
    case = _case_by_role("benign_with_archive")
    bundle = build_bundle(case)
    opinions = [o for o in bundle["objects"] if o.get("type") == "opinion"]
    assert len(opinions) == 1
    assert opinions[0].get("x_ipradar_has_archive") is True


def test_accuse_archive_benign():
    """Sample 4: accusing + archive + benign rows on the same address →
    1 opinion and 1 fused indicator in the same bundle."""
    case = _case_by_role("accuse_archive_benign")
    bundle = build_bundle(case)
    opinions = [o for o in bundle["objects"] if o.get("type") == "opinion"]
    fused = [o for o in bundle["objects"]
             if o.get("type") == "indicator" and "x_ipradar_source" not in o]
    assert len(opinions) == 1 and len(fused) == 1


def test_lookup_block_verbatim():
    """Gate 3a: report.x_ipradar_lookup is the passed key_out, byte-identical
    after canonical_json (values AND key order) —— #1747 起唯一例外是导出
    投影:被摘源(_EXPORT_EXCLUDED_SOURCES)的逐源字段在 result 里先剔
    (key_out 入参本身不改,对照侧用同一投影函数)。"""
    from ipdb._stix_model._stix_export import _strip_excluded_result
    for case, bundle in cached_bundles():
        report = next(o for o in bundle["objects"]
                      if o.get("type") == "report")
        want = {**case.key_out,
                "result": _strip_excluded_result(case.key_out["result"])}
        assert (canonical_json(report["x_ipradar_lookup"])
                == canonical_json(want))


def test_evidence_block_verbatim():
    """Gate 3b: report.x_ipradar_evidence row count == observations; every
    row equals {"key_type":…, "key":…, **asdict(row)} with the same key
    order."""
    for case, bundle in cached_bundles():
        report = next(o for o in bundle["objects"]
                      if o.get("type") == "report")
        # 零证据行(如 error 结果)不写 x_ipradar_evidence 块(有才写口径
        # 与 x_ipradar_error 一致,A2 syn-a2-error-no-rows 钉住这个分支)
        block = report.get("x_ipradar_evidence", [])
        key_type = case.key_out["key"]["type"]
        key_value = case.key_out["key"]["value"]
        assert len(block) == len(case.observations)
        for got, obs in zip(block, case.observations):
            want = {"key_type": key_type, "key": key_value,
                    **dataclasses.asdict(obs)}
            assert got == want
            assert list(got.keys()) == list(want.keys())
