"""service 查询期 join(#824,vps_providers)。

vps_providers 无 CIDR 面,无法走 per-IP 收集;fuse() 在 asn 胜者解出后经
service_for_asn() 钩子注入 AssetStatement(source="vps_providers",
value="vps", native_type=品牌名)到 attributes["service"]。本文件钉五件事:
join 生效、asn 缺席/表外不出、allowed_sources 与 disabled 照常过滤(join 不
旁路)、与既有 cloud service 陈述共存(互不挤掉)。
"""
import pytest

from ipdb._types import SourceHealth


class FakeAsnSource:
    name = "ipinfo_lite"
    fields = ("country_code", "asn", "as_name", "ip_range")
    reliability = 0.95

    def __init__(self, asn=53667):
        self._data = {"country_code": "US", "asn": asn,
                      "as_name": "PONYNET", "ip_range": "1.2.3.0/24"}

    def query(self, ip):
        return self._data

    def health(self):
        return SourceHealth(name=self.name, loaded=True, record_count=1,
                            last_updated=None, is_stale=False)


class FakeCloudSource:
    """既有 service 写入面(cloud_ranges 形状):per-IP 收集 service="cloud"。"""
    name = "cloud_ranges"
    fields = ("service", "is_hosting")
    reliability = 0.95

    def query(self, ip):
        return {"service": "cloud", "is_hosting": True,
                "_native_types": {"service": "Google"}}

    def health(self):
        return SourceHealth(name=self.name, loaded=True, record_count=1,
                            last_updated=None, is_stale=False)


class FakeVpsSource:
    name = "vps_providers"
    fields = ("service",)
    reliability = 0.80

    def __init__(self, table):
        self._table = table

    def query(self, ip):
        return None                               # 无 per-IP 面

    def service_for_asn(self, asn):
        try:
            return self._table.get(int(asn))
        except (TypeError, ValueError):
            return None

    def health(self):
        return SourceHealth(name=self.name, loaded=True, record_count=41,
                            last_updated=None, is_stale=False)


_TABLE = {53667: "BuyVM", 24940: "Hetzner"}


def _patch(monkeypatch, sources):
    import ipdb._registry as reg
    reg.install_sources(sources)
    reg.set_disabled(set())


def _service_stmts(r):
    return r.attributes.get("service") or []


def test_join_injects_vps_statement(monkeypatch):
    _patch(monkeypatch, [FakeAsnSource(asn=53667), FakeVpsSource(_TABLE)])
    from ipdb._registry import lookup
    r = lookup("1.2.3.4")
    stmts = _service_stmts(r)
    hit = [s for s in stmts if s.source == "vps_providers"]
    assert hit, "join 未注入 service 资产陈述"
    assert hit[0].value == "vps"
    assert hit[0].native_type == "BuyVM"


def test_join_silent_when_asn_not_in_table(monkeypatch):
    _patch(monkeypatch, [FakeAsnSource(asn=64512), FakeVpsSource(_TABLE)])
    from ipdb._registry import lookup
    r = lookup("1.2.3.4")
    assert _service_stmts(r) == []


def test_join_silent_without_asn_winner(monkeypatch):
    class NoAsnSource(FakeAsnSource):
        def query(self, ip):
            return {"country_code": "US"}          # asn 缺席

    _patch(monkeypatch, [NoAsnSource(), FakeVpsSource(_TABLE)])
    from ipdb._registry import lookup
    r = lookup("1.2.3.4")
    assert _service_stmts(r) == []


def test_join_respects_allowed_sources(monkeypatch):
    _patch(monkeypatch, [FakeAsnSource(asn=53667), FakeVpsSource(_TABLE)])
    from ipdb._registry import lookup
    r = lookup("1.2.3.4", allowed_sources=frozenset({"ipinfo_lite"}))
    assert _service_stmts(r) == []                 # 白名单不含 vps_providers


def test_join_respects_disabled(monkeypatch):
    _patch(monkeypatch, [FakeAsnSource(asn=53667), FakeVpsSource(_TABLE)])
    import ipdb._registry as reg
    reg.set_disabled({"vps_providers"})            # PATCH disable(缓存随写门失效)
    from ipdb._registry import lookup
    r = lookup("1.2.3.4")
    assert _service_stmts(r) == []
    reg.set_disabled(set())                        # PATCH enable → 回来
    r = lookup("1.2.3.4")
    assert any(s.source == "vps_providers" for s in _service_stmts(r))


def test_cloud_and_vps_service_statements_coexist(monkeypatch):
    """同一 IP 既有 cloud service(per-IP 收集)又有 vps service(join)——
    两条都在,join 不得挤掉既有陈述;_order_asset_stmts 对非布尔键原序返回,
    cloud_ranges 既有排序不受扰。"""
    _patch(monkeypatch, [FakeAsnSource(asn=53667), FakeCloudSource(),
                         FakeVpsSource(_TABLE)])
    from ipdb._registry import lookup
    r = lookup("1.2.3.4")
    stmts = _service_stmts(r)
    values = [s.value for s in stmts]
    assert "cloud" in values and "vps" in values
    by_val = {s.value: s for s in stmts}
    assert by_val["cloud"].source == "cloud_ranges"
    assert by_val["cloud"].native_type == "Google"
    assert by_val["vps"].source == "vps_providers"
    assert by_val["vps"].native_type == "BuyVM"


def test_service_hook_sources_precomputed_and_cache_invalidated(monkeypatch):
    """钩子源列表预计算(enabled 过滤烘进缓存);写门换表/换禁用集即失效,
    同一张表对象装回时显式清空(_invalidate_caches,#556 口径)。"""
    import ipdb._registry as reg
    _patch(monkeypatch, [FakeAsnSource(asn=53667), FakeVpsSource(_TABLE)])
    hooks = reg._service_hook_sources()
    assert [s.name for s, fn in hooks] == ["vps_providers"]
    assert callable(hooks[0][1])
    reg.set_disabled({"vps_providers"})
    assert reg._service_hook_sources() == []
    reg.set_disabled(set())
    same = list(reg.sources())
    reg.install_sources(same)                      # 预热缓存
    assert reg._service_hook_sources()
    reg.install_sources(same)                      # 同一对象装回 → 显式清空
    assert reg.default._service_hooks_cache["entry"] is None
    assert [s.name for s, fn in reg._service_hook_sources()] == ["vps_providers"]
