"""Task 2 (feat/key-source-sets): _registry 私源集 + 集合解析 + lookup/get_status 收窄。

resolve_allowed(None→启用非私源, list→原样)、private_source_names、
known_source_names(发现序)、lookup(allowed_sources=...)、
get_status(allowed=...)。spec §4 / Q10-A。
"""
import pytest

import ipdb._registry as R


@pytest.fixture
def fake_sources(monkeypatch):
    """两个假非私源 src_x/src_y,各对 1.2.3.4 出不同 country 值(归因各留
    一条);record 数 100/200,保证 get_status 子集和严格变小。
    模式照 tests/source_infra/test_registry_new.py 的 ensure_loaded fixture。"""
    from ipdb._types import SourceHealth

    class FakeSource:
        def __init__(self, name, country, records):
            self.name = name
            self.fields = ("country_code",)
            self._country = country
            self._records = records

        def health(self):
            return SourceHealth(
                name=self.name, loaded=True, record_count=self._records,
                last_updated="2026-06-12T00:00:00Z", is_stale=False)

        def query(self, ip):
            return {"country_code": self._country}

    R.install_sources([
        FakeSource("src_x", "XA", 100),
        FakeSource("src_y", "YB", 200),
    ])


def test_resolve_allowed_none_excludes_private(monkeypatch):
    R.set_private_names(frozenset({"priv_a"}))
    allowed = R.resolve_allowed(None)
    assert "priv_a" not in allowed


def test_resolve_allowed_explicit_keeps_private(monkeypatch):
    R.set_private_names(frozenset({"priv_a"}))
    assert R.resolve_allowed(["priv_a", "nope"]) == frozenset({"priv_a", "nope"})


def test_lookup_allowed_filters_attribution(fake_sources):
    full = R.lookup("1.2.3.4")
    cut = R.lookup("1.2.3.4", allowed_sources=frozenset({"src_x"}))
    srcs = {a.source for a in cut.country.sources}
    assert srcs <= {"src_x"} and len(full.country.sources) > len(cut.country.sources)


def test_get_status_allowed_sums_subset(fake_sources):
    full = R.get_status()
    cut = R.get_status(allowed=frozenset({"src_x"}))
    assert cut["total_records"] < full["total_records"]


def test_known_source_names_covers_all_sources(fake_sources):
    names = R.known_source_names()
    assert names and names == [s.name for s in R.sources()]   # #556 9b:公开读门


def test_retired_name_in_key_source_set_is_ignored(fake_sources):
    """key 物化源集合里残留已撤源名(#1802 场景:myip_ms 撤源后旧 key
    还带着它):resolve_allowed 不报错、不炸查询面——未知名对不上映射
    源实例,lookup 循环自然跳过。撤源不得让存量 key 变废。"""
    allowed = R.resolve_allowed(["src_x", "retired_source_zz"])
    assert allowed == frozenset({"src_x", "retired_source_zz"})
    full = R.lookup("1.2.3.4", allowed_sources=allowed)
    cut = R.lookup("1.2.3.4", allowed_sources=frozenset({"src_x"}))
    assert {a.source for a in full.country.sources} == \
        {a.source for a in cut.country.sources}


def test_retired_name_in_disabled_set_is_ignored(fake_sources):
    """落盘禁用名单里残留已撤源名(#1802 场景):启动照常,其余源的
    启停不变——未知名在 enabled_sources 过滤时对不上任何源实例,静默
    无害;已知源不因名单里多了个名字而翻面。"""
    before = frozenset(s.name for s in R.enabled_sources())
    try:
        R.set_disabled({"retired_source_zz"})
        assert R.is_enabled("src_x") is True
        assert frozenset(s.name for s in R.enabled_sources()) == before
    finally:
        R.set_disabled(frozenset())
