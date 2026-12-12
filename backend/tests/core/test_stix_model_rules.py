"""Single-point rule cases (task §9): time fallback, number_observed,
seeds — hand-built tiny inputs, no registry, no corpus. Only the two
library-write-behavior cases need stix2 (skipif); everything else is pure
and runs without it."""
from datetime import datetime, timezone

import pytest

from ipdb._stix_model import (asof_datetime, canonical_seed_ts, evidence_id,
                              evidence_window, evidence_window_pair,
                              number_observed, seed_uuid)
from ipdb._types import EvidenceObservation
from tests.core.stix_corpus import load_corpus

try:
    import stix2 as _stix2  # noqa: F401
    _HAS_STIX2 = True
except ImportError:
    _HAS_STIX2 = False

_ASOF = 1796860800.0   # 2026-12-10T00:00:00Z


def test_corpus_loads_and_is_not_empty():
    assert len(load_corpus()) > 0


def test_window_both_missing_falls_back_to_source_update():
    got = evidence_window(None, None, "2026-12-01T10:00:00Z", _ASOF)
    assert got == datetime(2026, 12, 1, 10, tzinfo=timezone.utc)


def test_window_both_missing_falls_back_to_anchor():
    got = evidence_window(None, None, None, _ASOF)
    assert got == asof_datetime(_ASOF)


def test_window_no_first_takes_last_for_both_ends():
    start = evidence_window(None, "2026-12-05T10:00:00Z", "2026-12-01T00:00:00Z", _ASOF)
    assert start == datetime(2026, 12, 5, 10, tzinfo=timezone.utc)


def test_window_last_earlier_than_first_clamps_to_first():
    start, end = evidence_window_pair("2026-12-05T10:00:00Z",
                                      "2026-12-01T08:00:00Z", None, _ASOF)
    assert start == end == datetime(2026, 12, 5, 10, tzinfo=timezone.utc)


def test_window_date_only_means_midnight_utc():
    got = evidence_window("2026-01-05", None, None, _ASOF)
    assert got == datetime(2026, 1, 5, tzinfo=timezone.utc)


def test_window_unparseable_counts_as_missing():
    got = evidence_window("not-a-date", None, None, _ASOF)
    assert got == asof_datetime(_ASOF)


@pytest.mark.parametrize("value,expected", [
    ("7", 7), (None, 1), (0, 1), (-5, 1), (12.7, 12),
    (10 ** 10, 999_999_999), (999_999_999, 999_999_999), (1, 1),
])
def test_number_observed(value, expected):
    assert number_observed(value) == expected


def test_seed_z_and_offset_suffix_same_id():
    a = canonical_seed_ts("2026-01-05T10:00:00Z")
    b = canonical_seed_ts("2026-01-05T10:00:00+00:00")
    assert a == b == "2026-01-05T10:00:00Z"


def test_seed_unparseable_equals_none():
    assert canonical_seed_ts("not-a-date") is None
    assert canonical_seed_ts(None) is None


def test_seed_date_only_and_midnight_are_two_ids():
    date_only = seed_uuid("evidence", "src", "ipv4", "1.2.3.4", "blacklist",
                          "malicious", "2026-01-05", None, None, None, None,
                          [], [], None, "{}", "{}")
    midnight = seed_uuid("evidence", "src", "ipv4", "1.2.3.4", "blacklist",
                         "malicious", "2026-01-05T00:00:00Z", None, None,
                         None, None, [], [], None, "{}", "{}")
    assert date_only != midnight


def test_seed_microseconds_are_two_ids():
    args = ("src", "ipv4", "1.2.3.4", "blacklist", "malicious")
    a = canonical_seed_ts("2026-01-05T10:00:00Z")
    b = canonical_seed_ts("2026-01-05T10:00:00.123456Z")
    assert a != b and a == "2026-01-05T10:00:00Z" \
        and b == "2026-01-05T10:00:00.123456Z"


def _obs(**kw):
    base = dict(source="src", classification_type="blacklist",
                verdict="malicious")
    base.update(kw)
    return EvidenceObservation(**base)


def test_evidence_id_same_row_twice_same_id():
    a = _obs()
    assert evidence_id("ipv4", "1.2.3.4", a) == evidence_id("ipv4", "1.2.3.4", a)


def test_evidence_id_reliability_never_enters_seed():
    a = evidence_id("ipv4", "1.2.3.4", _obs(reliability=0.5))
    b = evidence_id("ipv4", "1.2.3.4", _obs(reliability=0.9))
    assert a == b


def test_evidence_id_timestamp_spellings_same_id():
    a = evidence_id("ipv4", "1.2.3.4",
                    _obs(first_seen="2026-01-05T10:00:00Z"))
    b = evidence_id("ipv4", "1.2.3.4",
                    _obs(first_seen="2026-01-05T10:00:00+00:00"))
    assert a == b


def test_evidence_id_duplicate_tags_and_categories_same_id():
    """重复 tags / native_categories 元素去重后才进种子(修批 P2-6 3):
    同行只差重复元素 → 同 id,同源重复不重算(宁少算)。"""
    a = evidence_id("ipv4", "1.2.3.4", _obs(tags=["c2"]))
    b = evidence_id("ipv4", "1.2.3.4", _obs(tags=["c2", "c2"]))
    assert a == b
    a = evidence_id("ipv4", "1.2.3.4", _obs(native_categories=["scanner"]))
    b = evidence_id("ipv4", "1.2.3.4",
                    _obs(native_categories=["scanner", "scanner"]))
    assert a == b


def test_evidence_id_unparseable_ts_equals_missing():
    a = evidence_id("ipv4", "1.2.3.4", _obs(first_seen="garbage"))
    b = evidence_id("ipv4", "1.2.3.4", _obs(first_seen=None))
    assert a == b


def test_seed_lone_surrogate_does_not_raise():
    obs = _obs(comment="bad \udcff surrogate")
    got = evidence_id("ipv4", "1.2.3.4", obs)
    assert got.startswith(("indicator--", "observed-data--"))


def test_unknown_verdict_maps_to_observed_data():
    """M9 常驻用例:未知判定值(如 "weird")的证据行不产 indicator
    (evidence_object 只对 _ACCUSING 判定出 indicator,其余一律
    observed-data,包括未知拼写)。"""
    obs = _obs(verdict="weird")
    assert evidence_id("ipv4", "1.2.3.4", obs).startswith("observed-data--")


@pytest.mark.skipif(not _HAS_STIX2, reason="stix2 未安装")
def test_unknown_verdict_object_is_observed_data():
    """M9 常驻用例的对象级一半:未知判定的行构造出来是 observed-data。"""
    from ipdb._stix_build import evidence_object
    obs = _obs(verdict="weird")
    target = {"id": "ipv4-addr--6ba7b810-9dad-11d1-80b4-00c04fd430c8"}
    obj = evidence_object(obs, target, key_type="ipv4", key_value="1.2.3.4",
                          source_updated=None, asof=1796860800.0)
    assert obj["type"] == "observed-data"


@pytest.mark.skipif(not _HAS_STIX2, reason="stix2 未安装")
class TestLibraryEmptyValueRule:
    """None/[] 自定义属性库不写;""/{}/False/0 照写(任务书提醒 3)。这两条
    用例量的是库行为,需要 stix2(任务书 §9 与此略有出入,见工作日志)。"""

    def test_none_and_empty_list_dropped(self):
        from ipdb._stix_build import _make
        obj = _make("Identity", {
            "id": "identity--" + seed_uuid("identity", "x"),
            "name": "x", "identity_class": "system",
            "x_ipradar_none": None, "x_ipradar_empty": [],
        })
        assert "x_ipradar_none" not in obj
        assert "x_ipradar_empty" not in obj

    def test_zero_values_written(self):
        from ipdb._stix_build import _make
        obj = _make("Identity", {
            "id": "identity--" + seed_uuid("identity", "y"),
            "name": "y", "identity_class": "system",
            "x_ipradar_s": "", "x_ipradar_d": {}, "x_ipradar_b": False,
            "x_ipradar_n": 0,
        })
        assert obj["x_ipradar_s"] == ""
        assert obj["x_ipradar_d"] == {}
        assert obj["x_ipradar_b"] is False
        assert obj["x_ipradar_n"] == 0
