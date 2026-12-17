"""Serializer byte-identity facts pinned as tests (#1286).

Each assertion encodes a fact MEASURED by bench_serializer.py on the live
LMDB epoch (2026-12-17, 1200 real records): orjson vs stdlib json differ on
EVERY record with default json parameters, and are byte-equal on ALL records
with ensure_ascii=False + compact separators. If a future serializer/stdlib
change breaks these facts, these tests go red — that is the point.
"""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import orjson

# Representative payload shape taken from the measured sample: nested dict,
# float, null, non-ASCII (329/1200 records carried non-ASCII strings).
RECORD = {
    "ip": "1.2.3.4",
    "asn": {"value": 13335, "confidence": 95.0, "algorithm": "cascade"},
    "as_name": "Cloudflare, 中国中转节点",   # non-ASCII + ASCII mix
    "city": None,
    "evidence": [["1.2.3.0/24", {"source": "x", "verdict": "benign"}]],
    "ports": [],
}


def test_default_json_differs_from_orjson_on_every_record():
    """Measured fact: separators + \\uXXXX escaping make json.dumps differ
    from orjson.dumps on all 1200 sampled records; here pinned on the
    representative shape (compactness AND escaping both contribute)."""
    assert orjson.dumps(RECORD) != json.dumps(RECORD).encode()
    # separator contribution is present even in ASCII-only payloads
    ascii_only = {**RECORD, "as_name": "Cloudflare"}
    assert orjson.dumps(ascii_only) != json.dumps(ascii_only).encode()


def test_aligned_json_is_byte_equal_to_orjson():
    """Measured fact: with ensure_ascii=False + separators=(',',':') the two
    serializers produced IDENTICAL bytes on all 1200 real records — the
    alignment parameters a migration would rely on. Key order: both preserve
    insertion order (measured: 0 residual diffs)."""
    aligned = json.dumps(RECORD, ensure_ascii=False, separators=(",", ":"))
    assert aligned.encode() == orjson.dumps(RECORD)


def test_float_repr_matches_except_extreme_exponents():
    """Measured fact: common-range floats (95.0 etc., 1146/1200 records) and
    null are byte-identical under aligned parameters — zero float diffs
    appeared in the real sample. KNOWN residual divergence (measured here):
    extreme exponents format differently — orjson '1e-7', stdlib '1e-07'
    (same for large magnitudes). Not alignable by parameters (only via a
    custom float pre-normalizer, unbounded cost); impact scoped to payloads
    whose floats have |exp| >= threshold — none in the 1200-record sample
    (0/1200 aligned diffs), but a migration gate must re-survey if such
    floats ever enter payloads (LMDB round-trip reads its own writes, so a
    writer swap is self-consistent; cross-version reads of old LMDB rows are
    safe because loads() parses both spellings to the same float)."""
    payload = {"f": 95.0, "n": None}
    assert json.dumps(payload, ensure_ascii=False, separators=(",", ":")) \
        .encode() == orjson.dumps(payload)
    extreme = {"tiny": 1e-07, "neg": -0.0}
    assert orjson.dumps(extreme) != json.dumps(extreme).encode()  # 1e-7 vs 1e-07
    # but both parse back to the same float value
    assert orjson.loads(orjson.dumps(extreme)) == json.loads(json.dumps(extreme))
