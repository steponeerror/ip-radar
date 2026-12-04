"""vps_providers:自建 VPS 商家 → ASN 小表(ASN 键查询期 join 源;票 #824)。
生命周期合同与 insightflare_asn_blocklist 同款但无数据文件:表即代码,
download() 不下载、rebuild=load、query(ip) 恒 None;join 走 service_for_asn
钩子——_registry 在 asn 胜者解出后注入 service="vps" 资产陈述。
只提示不评分口径:classification_type 不设、authoritative_for=()。
表口径:41 个 ASN,全部 RIPEstat holder 核证(2026-12-04);去掉 4 行
(宁少算:挂上游机房/归属推测);回声守卫 = 表内品牌不得与
cloud_ranges._FEEDS 厂商重名(同一证据不许算两遍)。
"""
import pytest

from ipdb._sources import cloud_ranges
from ipdb._sources.vps_providers import VpsProvidersSource, _PROVIDERS

# 去掉的 4 行(任务书 §1,宁少算):前缀挂上游机房或归属靠推测
_REJECTED_ASNS = {36352, 18450, 17561, 214902}
# 任务书点名必须在场的 ASN(主表 5 + 兄弟腿 5)
_REQUIRED_ASNS = {53667, 51167, 24940, 16276, 25820,
                  201106, 43317, 8888, 25697, 32519}


def _make(tmp_path):
    return VpsProvidersSource(tmp_path)


# ── 表完整性 ──

def test_table_shape_41_asns():
    assert len(_PROVIDERS) == 41
    assert all(isinstance(k, int) for k in _PROVIDERS)
    assert all(isinstance(v, str) and v for v in _PROVIDERS.values())


def test_table_required_and_rejected_asns():
    assert _REQUIRED_ASNS <= set(_PROVIDERS)
    assert not (_REJECTED_ASNS & set(_PROVIDERS))       # 去 4 行宁少算


def test_echo_guard_brands_disjoint_from_cloud_ranges_feeders():
    """回声守卫:表内品牌小写后不得命中 cloud_ranges._FEEDS 已有厂商
    (aws/google/azure/alibaba/oracle;#823 并入后 + vultr/linode/
    digitalocean)。同一证据不许算两遍。"""
    feeder_names = {entry[0].lower() for entry in cloud_ranges._FEEDS}
    brands = {v.lower() for v in _PROVIDERS.values()}
    assert brands & feeder_names == set()
    # 子串派生面再守一道:_types.py:211-215 的 is_cdn 按 native_type 含
    # "cdn" 子串判,品牌名只要沾上就会派生出 CDN 分类(回声不是印证)
    assert not any("cdn" in b.lower() for b in brands)


# ── 元数据契约 ──

def test_metadata_declared_in_file(tmp_path):
    s = _make(tmp_path)
    assert s.name == "vps_providers"
    assert s.category == "asset"
    assert s.reliability == 0.80
    assert s.fields == ("service",)
    assert s.authoritative_for == ()
    assert getattr(s, "classification_type", None) is None   # 只提示不评分
    assert s.lmdb_backed is False                            # 无 per-IP LMDB 面
    assert s.refresh_exempt is True                          # 调度器不入队(#824)


# ── 生命周期:无文件、无下载 ──

def test_load_and_hook(tmp_path):
    s = _make(tmp_path)
    assert s.load() == 41
    assert s.service_for_asn(53667) == "BuyVM"
    assert s.service_for_asn(201106) == "Spartan Host"       # 兄弟腿同品牌
    assert s.service_for_asn(51167) == "Contabo"
    assert s.service_for_asn(36352) is None                  # 被去掉的 ASN
    assert s.service_for_asn(99999) is None                  # 表外


def test_hook_accepts_numeric_str_and_bad_input(tmp_path):
    s = _make(tmp_path)
    s.load()
    assert s.service_for_asn("53667") == "BuyVM"             # 数值字符串可 join
    assert s.service_for_asn("not-an-asn") is None
    assert s.service_for_asn(None) is None
    assert s.service_for_asn(object()) is None


def test_unloaded_hook_returns_none(tmp_path):
    s = VpsProvidersSource(tmp_path)                             # 未 load
    assert s.service_for_asn(53667) is None


def test_query_is_none_never_per_ip(tmp_path):
    s = _make(tmp_path)
    s.load()
    assert s.query("1.2.3.4") is None                        # 无 CIDR 面,恒不答


def test_rebuild_is_load(tmp_path):
    s = _make(tmp_path)
    assert s.rebuild() == 41                                 # rebuild = load


def test_download_is_noop_override_not_base(tmp_path):
    """download 必须是覆写的 no-op(表即代码,无远端可取);#557 patch 计数
    基线只许降,不用 monkeypatch 打桩 —— 直接钉「覆写了基类」这个事实。"""
    from ipdb._source_base import Source
    s = _make(tmp_path)
    assert type(s).download is not Source.download
    assert s.download() is None
    assert not s._path.exists()                          # 表即代码,不落文件


def test_data_files_empty_no_fake_mtime(tmp_path):
    s = _make(tmp_path)
    assert s._data_files() == []                             # content_age_h 出 null


# ── health:无数据文件不得假报过期 ──

def test_health_loaded_not_stale(tmp_path):
    s = _make(tmp_path)
    s.load()
    h = s.health()
    assert h.loaded is True
    assert h.record_count == 41
    assert h.is_stale is False                               # 表即代码,无文件面


def test_health_unloaded_still_not_stale(tmp_path):
    """无文件也不得因「没有数据文件」被报成过期/降级(#824 任务书钉面)。"""
    h = VpsProvidersSource(tmp_path).health()
    assert h.loaded is False
    assert h.is_stale is False
    assert h.last_updated is None
