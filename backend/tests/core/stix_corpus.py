"""Shared corpus loader for the A1 STIX model tests (task §8.2).

Loads backend/tests/fixtures/stix_model/corpus.json by default; when the
environment variable IP_RADAR_STIX_CORPUS points at another JSON of the
same shape (e.g. dev/678-a1/corpus-full.json), that file is loaded instead —
lets a failing case be reproduced locally without touching the repo.

A missing or broken fixture raises immediately (an empty corpus would let
every gate pass vacuously).
"""
from __future__ import annotations

import json
import os
from dataclasses import dataclass

# A2 S1 合并(任务书 §6,#1024 P2-1):语料只读一遍、bundle 每样本只建
# 一次。tests/core/ 没有自己的 conftest,缓存放在本模块(谁用谁调)。
_CASES_CACHE: dict[str, list["Case"]] = {}
_META_CACHE: dict[str, dict] = {}
_BUNDLE_CACHE: dict[str, list[dict]] = {}

from ipdb._stix_model import assessment_from_dict
from ipdb._types import ClassificationAssessment, EvidenceObservation

_CORPUS_ENV = "IP_RADAR_STIX_CORPUS"
_DEFAULT_PATH = os.path.join(
    os.path.dirname(__file__), "..", "fixtures", "stix_model", "corpus.json")


@dataclass
class Case:
    """One corpus sample: key, pre-fusion evidence rows, group assignment,
    and the expectation counted at sampling time (tests never re-derive it
    from other information)."""
    id: str
    origin: str                      # "real" | "synthetic"
    role: str                        # e.g. "general", "benign_only"
    key_out: dict
    observations: list               # list[EvidenceObservation]
    groups: list                     # list[[ctype, [index, ...]], ...]
    expect: dict                     # {"opinions": int, "fused_indicators": int}


def _observation_from_dict(d: dict) -> EvidenceObservation:
    return EvidenceObservation(**d)


def _assert_result_shape(c: dict, i: int, file: str) -> None:
    """P1-1 fix: the result must carry the REAL endpoint shape for its key
    type — IP keys carry the LookupResult dict (with `ip`, no `key`),
    non-IP keys carry the lookup_key dict (key/key_type/raw/error, no
    `ip`). A wrong shape loads red instead of passing vacuously."""
    result = c["key_out"]["result"]
    key_type = c["key_out"]["key"]["type"]
    if key_type in ("ipv4", "ipv6"):
        if "ip" not in result or "key" in result:
            raise ValueError(
                f"{file}: case #{i} ({c.get('id')}): IP result must have "
                f"'ip' and no 'key', got keys {sorted(result)}")
    else:
        missing = [k for k in ("key", "key_type", "raw", "error")
                   if k not in result]
        if missing or "ip" in result:
            raise ValueError(
                f"{file}: case #{i} ({c.get('id')}): non-IP result must "
                f"have key/key_type/raw/error and no 'ip' (missing "
                f"{missing}, ip present: {'ip' in result})")


def _corpus_file(path: str | None = None) -> str:
    return path or os.environ.get(_CORPUS_ENV) or _DEFAULT_PATH


def load_corpus(path: str | None = None) -> list[Case]:
    """load_corpus() -> list[Case]; raises FileNotFoundError / ValueError on
    a missing or malformed fixture (never returns a silent empty list).
    Cached per corpus file (A2 S1): callers must treat the returned Case
    objects (and their nested lists) as read-only."""
    file = _corpus_file(path)
    cases = _CASES_CACHE.get(file)
    if cases is None:
        cases = _CASES_CACHE[file] = _load_cases(file)
    return cases


def _load_cases(file: str) -> list[Case]:
    with open(file, "r", encoding="utf-8") as fh:
        raw = json.load(fh)
    cases: list[Case] = []
    for i, c in enumerate(raw.get("cases", [])):
        try:
            _assert_result_shape(c, i, file)
            cases.append(Case(
                id=c["id"],
                origin=c.get("origin", "real"),
                role=c.get("role", "general"),
                key_out=c["key_out"],
                observations=[_observation_from_dict(o)
                              for o in c["observations"]],
                groups=[[g[0], list(g[1])] for g in c["groups"]],
                expect=c["expect"],
            ))
        except (KeyError, TypeError) as exc:
            raise ValueError(f"{file}: case #{i} malformed: {exc}") from None
    if not cases:
        raise ValueError(f"{file}: corpus contains no cases")
    return cases


def build_bundle(case: Case, meta: dict | None = None) -> dict:
    """Run bundle_for for one corpus case with the corpus's own metadata
    (asof / source_updated / republishes). Import is function-local so the
    pure-function test file stays loadable without stix2."""
    from ipdb._stix_model._stix_build import bundle_for
    meta = meta or corpus_meta()
    return bundle_for(case.key_out, case.observations, case.groups,
                      meta["source_updated"], asof=meta["asof"],
                      republishes=meta.get("republishes") or {})


def cached_bundles(path: str | None = None) -> list[tuple[Case, dict]]:
    """[(case, bundle)] once per corpus sample, built on first call (A2 S1).
    Bundles are shared between tests — treat them as read-only. Cache key
    is the corpus file, NOT the case id: the fixture contains duplicate
    case ids with different content (ipv6:2001:4860:4860::8888 等 4 个),
    so per-id keys would serve one sample's bundle to another."""
    file = _corpus_file(path)
    cases = load_corpus(file)
    meta = corpus_meta(file)
    bundles = _BUNDLE_CACHE.get(file)
    if bundles is None:
        bundles = _BUNDLE_CACHE[file] = [build_bundle(c, meta)
                                         for c in cases]
    return list(zip(cases, bundles))


def corpus_meta(path: str | None = None) -> dict:
    """Top-level corpus metadata (asof / source_updated / republishes);
    cached per corpus file (A2 S1)."""
    file = _corpus_file(path)
    meta = _META_CACHE.get(file)
    if meta is None:
        with open(file, "r", encoding="utf-8") as fh:
            raw = json.load(fh)
        meta = {"asof": raw["asof"],
                "source_updated": raw.get("source_updated", {}),
                "republishes": raw.get("republishes", {})}
        _META_CACHE[file] = meta
    return meta


__all__ = ["Case", "load_corpus", "corpus_meta", "build_bundle",
           "cached_bundles",
           "assessment_from_dict", "ClassificationAssessment"]
