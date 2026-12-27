"""Tests for source enable/disable plumbing in the registry."""

import pytest
import routers.sources as sources_router

import ipdb._registry as reg


def _fake(name):
    """Minimal duck-typed source: just a .name."""
    return type("S", (), {"name": name})()


@pytest.fixture(autouse=True)
def _reset_disabled(monkeypatch):
    """Each test starts with nothing disabled and a clean source list."""
    reg.set_disabled(set())
    yield


def test_is_enabled_defaults_true(monkeypatch):
    reg.install_sources([_fake("a"), _fake("b")])
    assert reg.is_enabled("a") is True
    assert reg.is_enabled("b") is True


def test_enabled_sources_filters_disabled(monkeypatch):
    reg.install_sources([_fake("a"), _fake("b"), _fake("c")])
    reg.set_disabled({"b"})
    names = [s.name for s in reg.enabled_sources()]
    assert names == ["a", "c"]


def test_enabled_sources_memo_identity_and_invalidation(monkeypatch):
    """Task 4(grill 候选5):enabled_sources 按对象身份 memo(lookup
    热路径每查重建 list comprehension ×2 实测 2.73µs×2);PATCH
    enable/disable 重新赋值 _disabled 换对象 → 缓存即刻失效重算,
    allowed 过滤(resolve_allowed 走同名抽取)不得见到旧名单。
    """
    reg.install_sources([_fake("a"), _fake("b"), _fake("c")])
    reg.set_disabled(set())
    first = reg.enabled_sources()
    assert [s.name for s in first] == ["a", "b", "c"]
    assert reg.enabled_sources() is first   # memo 命中同对象(旧实现新 list 即红)
    reg.set_disabled({"b"})   # PATCH disable 语义:换对象
    again = reg.enabled_sources()
    assert again is not first
    assert [s.name for s in again] == ["a", "c"]
    reg.set_disabled(set())   # PATCH enable 回来
    names = [s.name for s in reg.enabled_sources()]
    assert names == ["a", "b", "c"]


def test_category_known_and_unknown():
    assert reg._category("ipinfo_lite") == "geo_asn"
    assert reg._category("spamhaus") == "threat"
    assert reg._category("tor_exits") == "asset"
    assert reg._category("never_heard_of_it") == "other"


def test_lookup_skips_disabled_source(monkeypatch):
    """lookup() must not call query() on a disabled source."""
    calls = []

    class FakeSrc:
        def __init__(self, name):
            self.name = name
            self.reliability = 0.5
            self.authoritative_for = []

        def query(self, ip):
            calls.append(self.name)
            return {}

        def health(self):
            from ipdb._types import SourceHealth
            return SourceHealth(name=self.name, loaded=True, record_count=0,
                                last_updated=None, is_stale=False)

    enabled_src = FakeSrc("ipinfo_lite")
    disabled_src = FakeSrc("iptoasn")
    reg.install_sources([enabled_src, disabled_src])
    reg.set_disabled({"iptoasn"})

    reg.lookup("1.2.3.4")

    assert "ipinfo_lite" in calls
    assert "iptoasn" not in calls


def test_get_status_counts_only_enabled(monkeypatch):
    from ipdb._types import SourceHealth

    def mk(name, count):
        cls = type("S", (), {"name": name})

        def health(self, n=name, c=count):
            return SourceHealth(
                name=n, loaded=True, record_count=c,
                last_updated="2026-06-20T00:00:00Z", is_stale=False)

        cls.health = health
        return cls()

    reg.install_sources([mk("ipinfo_lite", 100), mk("iptoasn", 50)])
    reg.set_disabled({"iptoasn"})
    status = reg.get_status()
    # ipinfo_lite is geo_asn (scalar); iptoasn disabled so excluded everywhere
    assert status["total_records"] == 100
    assert status["scalar_records"] == 100


def test_list_sources_includes_disabled_with_flag(tmp_path, monkeypatch):
    from ipdb._sources._base import IpListSource

    class ListSrc(IpListSource):
        name = "ipinfo_lite"
        url = "https://example.com/x.txt"
        filename = "x.txt"
        fields = ("country_code",)
        reliability = 0.8
        authoritative_for = ["country_code"]

    src = ListSrc(data_dir=tmp_path)
    reg.install_sources([src])
    reg.set_disabled(set())

    info_list = reg.list_sources()
    assert len(info_list) == 1
    info = info_list[0]
    assert info["name"] == "ipinfo_lite"
    assert info["enabled"] is True
    assert info["category"] == "geo_asn"
    assert info["archetype"] == "offline"
    assert info["fields"] == ["country_code"]
    assert info["reliability"] == 0.8
    assert info["classification_type"] is None
    assert "health" in info and "record_count" in info["health"]

    # Disable it; list_sources still includes it, now flagged disabled.
    reg.set_disabled({"ipinfo_lite"})
    info = reg.list_sources()[0]
    assert info["enabled"] is False


def test_set_enabled_unknown_name_raises(monkeypatch):
    reg.install_sources([_fake("a")])
    with pytest.raises(ValueError):
        reg.set_source_enabled("nope", True)


def test_disable_persists_and_flags(tmp_path, monkeypatch):
    class Src:
        name = "ipinfo_lite"
        def health(self):
            from ipdb._types import SourceHealth
            return SourceHealth(name="ipinfo_lite", loaded=True, record_count=0,
                                last_updated=None, is_stale=False)

    reg.install_sources([Src()])
    reg.set_disabled(set())
    monkeypatch.setenv("SOURCE_STATE_PATH", str(tmp_path / "state.json"))

    info = reg.set_source_enabled("ipinfo_lite", False)

    assert info["enabled"] is False
    assert reg.is_enabled("ipinfo_lite") is False
    # Persisted to disk.
    from ipdb._source_state import load_disabled
    assert load_disabled(tmp_path / "state.json") == {"ipinfo_lite"}


def test_enable_enqueues_rebuild_and_clears_disabled(tmp_path, monkeypatch):
    """Task 9: set_source_enabled(True) enqueues via manager.enqueue_one
    (non-blocking) instead of calling source.load() synchronously."""
    enqueued = []

    class Src:
        name = "ipinfo_lite"
        fields = ("country_code",)
        reliability = 0.8
        authoritative_for = []
        def load(self):
            pass
        def health(self):
            from ipdb._types import SourceHealth
            return SourceHealth(name="ipinfo_lite", loaded=True, record_count=0,
                                last_updated=None, is_stale=False)

    reg.install_sources([Src()])
    reg.set_disabled({"ipinfo_lite"})
    monkeypatch.setenv("SOURCE_STATE_PATH", str(tmp_path / "state.json"))
    monkeypatch.setattr(reg.manager, "enqueue_one",
                        lambda n: enqueued.append(n) or type("T", (), {"to_dict": staticmethod(lambda: {})})())

    info = reg.set_source_enabled("ipinfo_lite", True)

    assert info["enabled"] is True
    assert enqueued == ["ipinfo_lite"]
    assert reg.is_enabled("ipinfo_lite") is True


def _stub_source(name, enabled=True):
    """与 _registry.source_info 同构的最小桩(响应契约校验不得因桩缺键炸)。"""
    return {
        "name": name, "enabled": enabled, "category": "geo_asn",
        "archetype": "offline", "fields": ["country"], "reliability": 0.5,
        "authoritative_for": [], "classification_type": None, "url": None,
        "private": False, "stale_days": 7,
        "health": {"name": name, "loaded": True, "record_count": 1,
                   "last_updated": None, "is_stale": False, "covered_ips": 0,
                   "covered_v6_nets": 0, "error": None,
                   # #1677 内容未变三键(SourceHealthOut 已声明;fail-soft
                   # 未知 → None / 0 / False,同 _registry.source_info 口径)
                   "content_unchanged_h": None, "content_same_fetches": 0,
                   "content_stalled": False},
    }


def test_get_sources_route_returns_list(monkeypatch, client_as_admin):
    import main

    stub = _stub_source("ipinfo_lite")
    monkeypatch.setattr(sources_router, "list_sources", lambda: [stub])
    # eval 报告目录是本机运行时状态(跑过 eval 就非空)——隔离掉,别让
    # 无报告假设依赖环境(隔离修复 2026-08-31:基线跑挂了它)。
    monkeypatch.setattr(sources_router, "read_overview", lambda: [])
    # #1999:行上多 retention_lag 键;lag_rows 打桩回空表(别让期望值
    # 依赖测试进程里注册表的真实留档状态)。
    monkeypatch.setattr(sources_router._ipdb_hashretention, "lag_rows",
                        lambda sources, **kw: {})
    # 2026-09-22 审计 F5:GET /api/sources 收 admin → 登录 client
    resp = client_as_admin.get("/api/sources")
    assert resp.status_code == 200
    # 聚合层给每项追加 eval 字段(无报告 → None,spec §5.2);桩原样透传
    body = resp.json()
    assert body == [{**stub, "eval": None, "retention_lag": None}]
    # #1677:新字段真比——内容未变三键随响应透传,不被序列化默值吞掉
    health = body[0]["health"]
    assert health["content_unchanged_h"] is None
    assert health["content_same_fetches"] == 0
    assert health["content_stalled"] is False


def test_patch_source_route_calls_set_enabled(monkeypatch, client_as_admin):
    import main

    captured = {}
    monkeypatch.setattr(sources_router, "set_source_enabled",
                        lambda name, enabled: captured.update(name=name, enabled=enabled) or
                        _stub_source(name, enabled))
    resp = client_as_admin.patch("/api/sources/spamhaus", json={"enabled": False})
    assert resp.status_code == 200
    assert resp.json()["enabled"] is False
    assert captured == {"name": "spamhaus", "enabled": False}


def test_patch_source_unknown_returns_404(monkeypatch, client_as_admin):
    import main

    def _raise(name, enabled):
        raise ValueError("unknown")
    monkeypatch.setattr(sources_router, "set_source_enabled", _raise)
    resp = client_as_admin.patch("/api/sources/nope", json={"enabled": True})
    assert resp.status_code == 404




def test_patch_license_disabled_source_returns_403_with_reason(monkeypatch, client_as_admin):
    """#1747 评审 P1-2:许可停用(代码钉死)源启用被拒,单独语义码 +
    原因文案(不是 404 source_not_found —— 源存在,是启用被禁)。"""
    import main
    from ipdb._registry import LicenseDisabledError

    def _raise(name, enabled):
        raise LicenseDisabledError(
            f"source {name} is license-disabled (code-pinned, #1747 "
            f"Q27 pending); enabling is refused")
    monkeypatch.setattr(sources_router, "set_source_enabled", _raise)
    resp = client_as_admin.patch("/api/sources/greensnow", json={"enabled": True})
    assert resp.status_code == 403
    assert resp.json()["error"]["code"] == "source_license_disabled"
    assert "license-disabled" in resp.json()["error"]["message"]


def test_update_disabled_source_returns_409(monkeypatch, client_as_admin):
    """#1747 评审 P2-7:停用源的手动单源刷新被拒(既有旁路:此前路由只查
    find_source,是唯一还能给停用源触发下载的入口)。"""
    import main

    stub = _stub_source("spamhaus")
    monkeypatch.setattr(main._ipdb_registry, "find_source", lambda n: stub)
    monkeypatch.setattr(main._ipdb_registry, "is_enabled", lambda n: False)
    resp = client_as_admin.post("/api/sources/spamhaus/update")
    assert resp.status_code == 409
    assert resp.json()["error"]["code"] == "source_disabled"
