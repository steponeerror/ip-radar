"""Tests for lookup() error-path returning typed LookupResult structure.

#555 9a 自足化:本文件原来靠模块级 load_db() + 跨文件残留的
_loaded_cache True(前面用例的 enabled_sources 函数桩把 True 落在
键=原源表的缓存里)过 db_loaded 门——单文件跑在 master 上本来就红
(2026-11-29 实测:master stash 后单文件 4 failed)。快照恢复夹具
(conftest,裁决 #526-⑤)清掉跨文件污染后按真实读数重算,原依赖暴露。
invalid IP 在守卫后即短路,不需要任何真源:每测显式把公开门 db_loaded
桩成 True,只测错误路径的结构,不再测它声称之外的「库已载」。
"""
import ipdb._registry as _registry
import pytest

from ipdb import lookup


@pytest.fixture(autouse=True)
def _db_loaded_gate(monkeypatch):
    """invalid IP 用例不消费任何源数据:库载门桩 True(公开名,#555)。"""
    monkeypatch.setattr(_registry.default, "db_loaded", lambda: True)


class TestLookupErrorPath:
    def test_invalid_ip_returns_full_structure(self):
        """lookup() returns LookupResult with all fields even for invalid IPs."""
        r = lookup("not-an-ip").to_dict()

        assert "country" in r, f"Missing 'country' key: {list(r.keys())}"
        assert "asn" in r
        assert "as_name" in r
        assert "classifications" in r, (
            f"Missing 'classifications' key: {list(r.keys())}")
        assert "ip_range" in r

        # Nested structure must match success-path shape
        assert "value" in r["country"] and "confidence" in r["country"]
        assert "value" in r["asn"] and "confidence" in r["asn"]
        assert "value" in r["as_name"] and "confidence" in r["as_name"]
        assert "value" in r["ip_range"] and "confidence" in r["ip_range"]

        # classifications is a dict (empty for invalid IP)
        assert isinstance(r["classifications"], dict)

    def test_invalid_ip_has_error_field(self):
        r = lookup("not-an-ip").to_dict()
        assert "error" in r
        assert "invalid" in r["error"].lower()

    def test_invalid_ip_has_zero_confidence(self):
        """Invalid IPs should have confidence=0 on all scalar fields."""
        r = lookup("not-an-ip").to_dict()
        assert r["country"]["confidence"] == 0
        assert r["asn"]["confidence"] == 0
        assert r["as_name"]["confidence"] == 0
        assert r["ip_range"]["confidence"] == 0

    def test_invalid_ip_classifications_empty(self):
        r = lookup("not-an-ip").to_dict()
        assert r["classifications"] == {}
