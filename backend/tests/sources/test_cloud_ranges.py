"""cloud_ranges — 八家云厂商融合源(数据面:harvest/rebuild/query)。

fixture 中间文件逐家镜像真实格式(aws/gcp/azure/oracle 官方 JSON、
alibaba CIDR-per-line 文本、vultr/linode/digitalocean RFC 8805 geofeed
CSV,#823)落 tmp_path/cloud_ranges/,rebuild → query round-trip 钉住:
冻结 Evidence 形状、per-provider reliability、缺家文件容忍、v6 双族路由、
fixture 外 miss。断言写法移植自 test_alibaba_ranges.py 的 round-trip
用例(query 返回 evidence dict 列表,verdict="" 弃权保留)。
"""
import json
import os
import time
from pathlib import Path

import pytest

from ipdb._evidence import ASSET_SLOTS, Evidence
from ipdb._source_base import Source
from ipdb._sources._download import CancelToken, CancelledError
from ipdb._types import AssetStatement
from ipdb._sources.cloud_ranges import (
    _ALIBABA_URL,
    _AWS_URL,
    _DIGITALOCEAN_URL,
    _GCP_URL,
    _LINODE_URL,
    _ORACLE_URL,
    _PAGE,
    _VULTR_URL,
    CloudRangesSource,
    _FEEDS,
    _parse_digitalocean,
    _parse_linode,
    _parse_vultr,
    _provider_by_file,
    _validate_geofeed,
)

_DIR = "cloud_ranges"

# 测试网段,不同家不重叠;aws/gcp 各带 1 个 v6 前缀
_AWS = {
    "prefixes": [{"ip_prefix": "203.0.113.0/24"}],
    "ipv6_prefixes": [{"ipv6_prefix": "2001:db8:aaaa::/48"}],
}
_GCP = {
    "prefixes": [
        {"ipv4Prefix": "198.51.100.0/24"},
        {"ipv6Prefix": "2001:db8:bbbb::/48"},
    ],
}
# region tag 是 AzureCloud 的子集:不得被 harvest(旧 azure 守卫,双计防线)
_AZURE = {
    "values": [
        {"name": "AzureCloud",
         "properties": {"addressPrefixes": ["192.0.2.0/24"]}},
        {"name": "AzureCloud.WestEurope",
         "properties": {"addressPrefixes": ["192.0.2.128/25"]}},
    ],
}
_ORACLE = {
    "regions": [
        {"region": "us-ashburn-1", "cidrs": [{"cidr": "198.18.0.0/15"}]},
    ],
}
_ALIBABA = (
    "# alibaba cloud ranges\n"
    "203.0.114.0/24\n"
    "not-a-cidr\n"          # 守卫只要求 ≥1 行可解析;垃圾行由 parse 逐行跳过
    "2001:db8:cccc::/48\n"
)
# #823 三家官方 geofeed(RFC 8805:前缀,国,省,市,邮;# 注释/坏行容错),
# 形态逐字镜像 2026-12-04 实抓首行;v4 用不重叠网段(vultr 用真实段
# 45.32.0.0/21 —— 票面验收 IP 45.32.0.1 落此段),v6 走 db8 文档段
_VULTR = (
    "# Constant.com / Vultr.com GeoFeed (AS20473)\n"
    "# Last Updated: 2026-12-03 10:05:11\n"
    "45.32.0.0/21,US,US-NJ,Piscataway,08854\n"
    "2001:db8:e000::/48,US,US-NJ,Piscataway,\n"
)
_LINODE = (
    "# This file contains a self-published geofeed as defined in "
    "https://datatracker.ietf.org/doc/html/rfc8805\n"
    "# Last modified: 2026-12-03 10:00:05\n"
    "198.51.101.0/24,US,US-TX,Richardson,\n"
    "2001:db8:e001::/48,US,US-TX,Richardson,\n"
)
_DIGITALOCEAN = (
    "198.51.102.0/24,US,US-NJ,North Bergen,1098 XH\n"
    "2001:db8:e002::/48,US,US-NJ,North Bergen,\n"
)


def _write_all(tmp_path: Path) -> None:
    d = tmp_path / _DIR
    d.mkdir(parents=True, exist_ok=True)
    (d / "aws.json").write_text(json.dumps(_AWS))
    (d / "gcp.json").write_text(json.dumps(_GCP))
    (d / "azure.json").write_text(json.dumps(_AZURE))
    (d / "oracle.json").write_text(json.dumps(_ORACLE))
    (d / "alibaba.txt").write_text(_ALIBABA)
    (d / "vultr.csv").write_text(_VULTR)
    (d / "linode.csv").write_text(_LINODE)
    (d / "digitalocean.csv").write_text(_DIGITALOCEAN)


def _build(tmp_path: Path) -> CloudRangesSource:
    _write_all(tmp_path)
    s = CloudRangesSource(data_dir=tmp_path)
    n = s.rebuild()
    # v4 CIDR 数:每家 1 个(region tag 不入 = 8 而非 9);v6 行入并行族不计
    assert n == 8
    return s


def test_evidence_shape_frozen(tmp_path: Path):
    s = _build(tmp_path)
    rec = s.query("203.0.113.55")[0]        # AWS fixture 网段内任意 IP
    assert rec["service"] == "cloud"
    assert rec["is_hosting"] is True
    # verdict="" 弃权拼写由 to_dict 特判保留(R17A-1),读回按 "" 处理
    # 不兑底 malicious(旧断言「落库即省略(cdn_edges 同款)」随之反转)
    assert rec["verdict"] == ""
    assert rec["_native_types"] == {"service": "AWS"}
    assert rec["reliability"] == 0.95
    # 写入边界的 Evidence 冻结形状同样钉死(query 侧是它的落库投影)
    by_provider = {}
    cidrs_by_provider = {}
    for cidr, ev in CloudRangesSource(data_dir=tmp_path).harvest():
        provider = ev.native_types["service"]
        by_provider[provider] = ev
        cidrs_by_provider.setdefault(provider, []).append(cidr)
    assert by_provider["AWS"] == Evidence(
        service="cloud",
        is_hosting=True,
        native_types={"service": "AWS"},
        verdict="",                         # 弃权拼写:由 to_dict 特判保留,读回不兑底(R17A-1)
        reliability=0.95,
    )
    # azure 只取 AzureCloud tag(region 子集 tag 不入,逐字移植的守卫)
    assert sorted(cidrs_by_provider["Azure"]) == ["192.0.2.0/24"]


def test_per_provider_reliability(tmp_path: Path):
    s = _build(tmp_path)
    assert s.query("203.0.114.7")[0]["reliability"] == 0.75    # Alibaba 聚合商
    assert s.query("203.0.113.55")[0]["reliability"] == 0.95   # 同库 AWS 共存
    assert s.query("203.0.114.7")[0]["_native_types"] == {"service": "Alibaba"}


def test_rebuild_tolerates_missing_provider_file(tmp_path: Path):
    _write_all(tmp_path)
    (tmp_path / _DIR / "azure.json").unlink()     # 缺一家(存量目录部分态)
    s = CloudRangesSource(data_dir=tmp_path)
    assert s.rebuild() > 0
    assert s.query("203.0.113.55")[0]["_native_types"] == {"service": "AWS"}
    assert s.query("198.51.100.7")[0]["_native_types"] == {"service": "Google"}
    assert s.query("192.0.2.55") == {}            # 缺的那家 miss


def test_v6_prefixes_route_to_v6_family(tmp_path: Path):
    s = _build(tmp_path)
    r = s.query("2001:db8:aaaa::9")[0]            # v6 走 _query6 并行族
    assert r["service"] == "cloud"
    assert r["_native_types"] == {"service": "AWS"}
    assert s.query("2001:db8:bbbb::1")[0]["_native_types"] == {"service": "Google"}
    # #823 三家 geofeed 的 v6 行同样入并行族
    assert s.query("2001:db8:e000::9")[0]["_native_types"] == {"service": "Vultr"}
    assert s.query("2001:db8:e001::1")[0]["_native_types"] == {"service": "Linode"}
    assert s.query("2001:db8:e002::1")[0]["_native_types"] == {
        "service": "DigitalOcean"}


def test_non_cloud_ip_miss(tmp_path: Path):
    s = _build(tmp_path)
    assert s.query("203.0.115.1") == {}           # fixture 外公网 v4
    assert s.query("2001:db8:dddd::1") == {}      # fixture 外 v6


def test_cross_provider_same_cidr_statements(tmp_path: Path):
    """spec 验收 §4.1 跨家重叠段的 carve-out 钉死:AWS 与 Alibaba 声明同一
    CIDR → 同一最长前缀桶内两家证据并存 —— 按 _registry.lookup 的
    AssetStatement 收集口径:service 两条(native_type 各异)、is_hosting
    一条(同 source+value+native_type=None 三元组去重)。跨家**嵌套** CIDR
    场景则 LPM 只返回最长前缀桶(更短前缀桶证据不并入),与 cdn_edges
    先例语义一致 —— 文末一并钉死。"""
    d = tmp_path / _DIR
    d.mkdir(parents=True)
    (d / "aws.json").write_text(json.dumps(
        {"prefixes": [{"ip_prefix": "203.0.113.0/24"}]}))
    (d / "alibaba.txt").write_text(
        "203.0.113.0/24\n"          # 与 AWS 同一 CIDR(重叠段)
        "203.0.113.128/25\n")       # 嵌套更长前缀(carve-out 探针)
    (d / "gcp.json").write_text(json.dumps({"prefixes": []}))
    (d / "azure.json").write_text(json.dumps({"values": []}))
    (d / "oracle.json").write_text(json.dumps({"regions": []}))
    s = CloudRangesSource(data_dir=tmp_path)
    assert s.rebuild() > 0

    recs = s.query("203.0.113.55")                 # 同 CIDR 段内
    # #575 步 2:query 返回记录列表(单记录 → [载荷]);载荷内两家证据并存
    assert len(recs) == 1 and len(recs[0]) == 2
    by_native = {r["_native_types"]["service"]: r for r in recs[0]}
    assert set(by_native) == {"AWS", "Alibaba"}
    assert by_native["AWS"]["reliability"] == 0.95
    assert by_native["Alibaba"]["reliability"] == 0.75
    # _registry.lookup 同款收集循环(AssetStatement 去重三元组)
    attributes: dict = {}
    for item in recs[0]:      # #575 步 2:载荷 = 证据 dict 列表,在 recs[0]
        native_types = item.get("_native_types") or {}
        for akey in ASSET_SLOTS:
            if akey in item:
                stmt = AssetStatement(
                    source=s.name, value=item[akey],
                    native_type=native_types.get(akey))
                if not any(x.source == stmt.source and x.value == stmt.value
                           and x.native_type == stmt.native_type
                           for x in attributes.setdefault(akey, [])):
                    attributes[akey].append(stmt)
    assert len(attributes["service"]) == 2
    assert {st.native_type for st in attributes["service"]} == {"AWS", "Alibaba"}
    assert attributes["is_hosting"] == [AssetStatement(
        source="cloud_ranges", value=True, native_type=None)]

    # 嵌套 carve-out:LPM 只回最长前缀桶(cdn_edges 先例),不并入父段
    # (203.0.113.200 同时落在 Alibaba /25 与两家共有的 /24 桶内,只回 /25 桶)
    nested = s.query("203.0.113.200")
    assert [r["_native_types"]["service"] for r in nested[0]] == ["Alibaba"]  # #575 步 2:载荷在 [0]


def test_feeds_table_contract():
    """_FEEDS 六元组 = (provider, fetch_fn, parse_fn, filename, reliability,
    stale_days);provider 冻结名与 per-provider 值按 Global Constraints。"""
    assert [f[0] for f in _FEEDS] == [
        "AWS", "Google", "Azure", "Oracle Cloud", "Alibaba",
        "Vultr", "Linode", "DigitalOcean"]
    assert [f[3] for f in _FEEDS] == [
        "aws.json", "gcp.json", "azure.json", "oracle.json", "alibaba.txt",
        "vultr.csv", "linode.csv", "digitalocean.csv"]
    assert {f[0]: f[4] for f in _FEEDS} == {
        "AWS": 0.95, "Google": 0.95, "Azure": 0.95,
        "Oracle Cloud": 0.95, "Alibaba": 0.75,
        "Vultr": 0.95, "Linode": 0.95, "DigitalOcean": 0.95,
    }
    assert {f[0]: f[5] for f in _FEEDS} == {
        "AWS": 7, "Google": 7, "Azure": 14, "Oracle Cloud": 7, "Alibaba": 7,
        "Vultr": 7, "Linode": 7, "DigitalOcean": 7,
    }
    assert _provider_by_file("azure.json") == "Azure"
    assert _provider_by_file("cdn_edges.csv") is None


def test_feeds_echo_guard():
    """#823 回声守卫(宁少算,勿多算):①家名不得重复(同家两份 feed =
    同一证据算两遍);②回声高危家各恰好一份 —— cloud_ranges 已收
    AWS/Google/Azure/Alibaba/Oracle 官方表、cdn_edges 已收 CloudFront/
    Cloudflare/Fastly,moonetix 聚合仓对应文件再进 _FEEDS 即回声;
    ③换名混入也拦:模块内 https:// 字面量不得指向聚合仓
    (#825 评审 P2-2 加面:名字、cdn 家、URL 三张网)。"""
    providers = [f[0] for f in _FEEDS]
    assert len(providers) == len(set(providers)), f"duplicate provider: {providers}"
    for echo in ("AWS", "Google", "Azure", "Alibaba", "Oracle Cloud"):
        assert providers.count(echo) == 1, (
            f"{echo} 必须恰一份(官方表已收,moonetix 聚合文件不得再进)")
    for cdn_name in ("CloudFront", "Cloudflare", "Fastly", "GitHub"):
        assert cdn_name not in providers, (
            f"{cdn_name} 归 cdn_edges(官方表已收),进 cloud_ranges 即回声")
    filenames = [f[3] for f in _FEEDS]
    assert len(filenames) == len(set(filenames)), "duplicate intermediate filename"
    # AST 扫模块源码里全部 https:// 字符串常量:聚合仓域名不得出现
    # (换名塞 ("AWS (aggregator)", …, "aws-moonetix.csv") 也算回声)
    import ast
    import ipdb._sources.cloud_ranges as cr
    tree = ast.parse(Path(cr.__file__).read_text(encoding="utf-8"))
    urls = [n.value for n in ast.walk(tree)
            if isinstance(n, ast.Constant) and isinstance(n.value, str)
            and n.value.startswith("https://")]
    assert len(urls) >= len(_FEEDS) - 1, "AST 扫描须真扫到 URL(空扫 = 断言空洞)"
    for u in urls:
        assert "moonetix" not in u and "datacenter-ip-ranges" not in u, (
            f"聚合仓 URL 混进模块常量: {u}")


def test_parse_geofeed_families():
    """#823 三家 geofeed 各一条解析用例(最小内联样本):只取第一列,
    # 注释/空行/坏行容错;每家独立薄包装,单家可单独变异(见票面验收)。"""
    assert list(_parse_vultr(
        b"# comment\n45.32.0.0/21,US,US-NJ,Piscataway,08854\n"
        b"2001:db8:e000::/48,US,US-NJ,\nbad-line-not-cidr,US\n\n")) == [
        "45.32.0.0/21", "2001:db8:e000::/48"]
    assert list(_parse_linode(
        b"2600:3c00::/32,US,US-TX,Richardson,\n"
        b"139.144.0.0/16,US,US-TX,Richardson,\n")) == [
        "2600:3c00::/32", "139.144.0.0/16"]
    assert list(_parse_digitalocean(
        b"5.101.96.0/21,NL,NL-NH,Amsterdam,1098 XH\n"
        b"# trailing comment\n")) == ["5.101.96.0/21"]


def test_vultr_45_32_0_1_lands_vultr(tmp_path: Path):
    """#823 验收原句:45.32.0.1(票面零资产陈述的样本)落在 Vultr 官方
    geofeed 的 45.32.0.0/21 段内 → 查询出 service=cloud / Vultr。"""
    s = _build(tmp_path)
    rec = s.query("45.32.0.1")[0]
    assert rec["service"] == "cloud"
    assert rec["is_hosting"] is True
    assert rec["_native_types"] == {"service": "Vultr"}
    assert rec["reliability"] == 0.95
    assert s.query("45.33.0.1") == {}            # 段外 miss(45.32.8.0/21 归 Vultr 别行,fixture 未收)


def test_linode_digitalocean_v4_land_own_ranges(tmp_path: Path):
    """#825 评审 S-3:linode/digitalocean 的 v4 行不只入库(算进 n==8),
    还要能查回(原来只有 v6 被查)。"""
    s = _build(tmp_path)
    assert s.query("198.51.101.7")[0]["_native_types"] == {"service": "Linode"}
    assert s.query("198.51.102.7")[0]["_native_types"] == {
        "service": "DigitalOcean"}


def test_validate_geofeed_rejects_empty_and_comment_only():
    """#825 评审 S-2:守卫直测——空体与纯注释页(无任何 CIDR 行)都
    raise(200-空响应/表头-only 错误页不得成为中间文件)。"""
    with pytest.raises(RuntimeError, match="no geofeed CIDR rows"):
        _validate_geofeed(b"")
    with pytest.raises(RuntimeError, match="no geofeed CIDR rows"):
        _validate_geofeed(b"# only a comment\n")


def test_metadata_declared():
    """类属性钉死值;registry 元数据从 class attr 派生(_registry.py 禁改)。"""
    s = CloudRangesSource.__new__(CloudRangesSource)
    assert s.name == "cloud_ranges"
    assert s.category == "asset"
    assert s.filename == "cloud_ranges"     # 目录形态(blocklist_de 同式)
    assert s.fields == ("service", "is_hosting")
    assert s.authoritative_for == ()
    assert s.reliability == 0.95
    assert s.url is None                    # 单源多 host,无单一权威 URL(cn_isp 先例)
    assert s.stale_days == 7                # 显式声明,防基类默认漂移(scheduler 消费)


# ── Task 3: 运维面(download 部分容忍 / legacy 清理 / feeds health) ──
# monkeypatch Source._http_get(各家 fetch 的统一传输层)全文件只装一次
# (#557 patch 计数门,#825 评审修法):http_routes fixture 装一个按 URL
# 查表的假 _http_get,用例往 routes 表填响应;缺键 = 传输层 raise,即旧
# fail_urls 的单家/全体传输故障语义,零真实网络;用例中可随时改表
# (中途翻脸同表生效,替代旧的重复 setattr)。

_AZURE_LINK = ("https://download.microsoft.com/download/x/"
               "ServiceTags_Public_20260101.json")
_OK_RESPONSES = {
    _AWS_URL: b'{"prefixes": [{"ip_prefix": "203.0.113.0/24"}]}',
    _GCP_URL: b'{"prefixes": [{"ipv4Prefix": "198.51.100.0/24"}]}',
    _PAGE: (b'<html><a href="' + _AZURE_LINK.encode() + b'">dl</a></html>'),
    _AZURE_LINK: (b'{"values": [{"name": "AzureCloud", '
                  b'"properties": {"addressPrefixes": ["192.0.2.0/24"]}}]}'),
    _ORACLE_URL: b'{"regions": [{"region": "us-ashburn-1", '
                 b'"cidrs": [{"cidr": "198.18.0.0/15"}]}]}',
    _ALIBABA_URL: b"203.0.114.0/24\n",
    _VULTR_URL: b"45.32.0.0/21,US,US-NJ,Piscataway,08854\n",
    _LINODE_URL: b"139.144.0.0/16,US,US-TX,Richardson,\n",
    _DIGITALOCEAN_URL: b"5.101.96.0/21,NL,NL-NH,Amsterdam,1098 XH\n",
}


class _Routes(dict):
    """路由表 + 传输层记账(#835 取消用例用):calls 逐次追加桩调用
    (url, token);cancel_hook(token) 在已取消检查之后、查表之前执行
    (用例做「传输中取消」:hook 里 token.cancel(),本次照常返回,
    下一次桩调用即抛取消)。"""

    calls: list
    cancel_hook: object


@pytest.fixture
def http_routes(monkeypatch):
    """全文件唯一的 Source._http_get 装载点(#557 patch 计数门):返回按
    URL 查表的路由 dict,用例自行填响应;缺键 raise = 旧 fail_urls 语义
    (单家/全体传输故障);用例中改表即时生效(pop/clear/覆写)。

    #835:签名补 token 形参,行为镜像 with_retries 的开跑前取消检查
    (已取消即抛 CancelledError,零网络)——真身取消语义的桩侧镜像。"""
    routes = _Routes()
    routes.calls = []
    routes.cancel_hook = None

    def fake_get(url, *, headers=None, timeout=120, retries=3, token=None):
        routes.calls.append((url, token))
        if token is not None and token.is_cancelled():
            raise CancelledError(f"cancelled before request: {url}")
        if routes.cancel_hook is not None:
            routes.cancel_hook(token)
        if url not in routes:
            raise RuntimeError(f"network down: {url}")
        return routes[url]

    monkeypatch.setattr(Source, "_http_get", staticmethod(fake_get))
    return routes


def _fill(routes, *skip):
    """routes 表铺满全绿响应;skip 里的 URL 留空(缺键 = 该家挂)。"""
    routes.update({u: b for u, b in _OK_RESPONSES.items() if u not in skip})


def test_download_partial_failure_keeps_old_file(tmp_path, http_routes):
    """azure 单家挂:download 整体成功;旧 azure.json 原样保留(内容+mtime
    不变),其余各家新落地,scratch 不留(cn_isp 部分容忍先例)。"""
    d = tmp_path / _DIR
    d.mkdir(parents=True)
    old = d / "azure.json"
    old.write_text("PREVIOUS INTERMEDIATE")
    old_mtime = old.stat().st_mtime_ns
    _fill(http_routes, _PAGE)                 # azure 确认页缺键 = 第一步即挂
    CloudRangesSource(data_dir=tmp_path).download()
    assert old.read_bytes() == b"PREVIOUS INTERMEDIATE"
    assert old.stat().st_mtime_ns == old_mtime
    for url, name in ((_AWS_URL, "aws.json"), (_GCP_URL, "gcp.json"),
                      (_ORACLE_URL, "oracle.json"),
                      (_ALIBABA_URL, "alibaba.txt"),
                      (_VULTR_URL, "vultr.csv"), (_LINODE_URL, "linode.csv"),
                      (_DIGITALOCEAN_URL, "digitalocean.csv")):
        assert (d / name).read_bytes() == _OK_RESPONSES[url]
    assert not list(d.glob("*.dl"))                   # scratch 清干净


def test_download_all_failed_raises(tmp_path, http_routes):
    """全体挂必须 raise(防空 rebuild 清库);路由表空 = 缺键全挂。"""
    s = CloudRangesSource(data_dir=tmp_path)
    with pytest.raises(RuntimeError, match="all cloud_ranges feeds"):
        s.download()


def test_download_records_partial_failure_signal(tmp_path, http_routes):
    """终审 Important#1 源侧:download 把失败家记入 last_partial_failure
    (RefreshScheduler 的 done-但-部分失败信号):全绿 = 空列表,单家挂 =
    该家名,全挂 raise 前同样记录。改表即时生效,一个用例走三态。"""
    (tmp_path / _DIR).mkdir(parents=True)
    s = CloudRangesSource(data_dir=tmp_path)
    assert s.last_partial_failure == []          # 初始态(尚未 download)
    _fill(http_routes)
    s.download()
    assert s.last_partial_failure == []
    http_routes.pop(_PAGE)                       # 只挖掉 azure = 单家挂
    s.download()
    assert s.last_partial_failure == ["Azure"]
    # #880 修批 P2-4c:尾摘记录真断言(单家挂 = 记家名+尾摘)
    assert set(s.last_partial_errors) == {"Azure"}
    assert s.last_partial_errors["Azure"]
    http_routes[_PAGE] = _OK_RESPONSES[_PAGE]
    s.download()                       # 坏一轮 → 好一轮(同一对象覆写)
    assert s.last_partial_failure == []
    assert s.last_partial_errors == {}   # P2-4b:全绿覆写行真钉住
    http_routes.clear()                          # 全体挂
    with pytest.raises(RuntimeError, match="all cloud_ranges feeds"):
        s.download()
    assert s.last_partial_failure == [
        "AWS", "Google", "Azure", "Oracle Cloud", "Alibaba",
        "Vultr", "Linode", "DigitalOcean"]


def test_download_pre_cancelled_no_request(tmp_path, http_routes):
    """#835:预取消令牌 → CancelledError 在首次网络请求之前抛(download
    循环顶预检,cn_isp/malicious_ip 同款);传输桩零调用 = 零网络请求,
    旧中间文件原样(mtime 不变),scratch 不留。"""
    d = tmp_path / _DIR
    _write_all(tmp_path)
    mtimes = {p.name: p.stat().st_mtime_ns for p in d.iterdir()}
    token = CancelToken()
    token.cancel()
    with pytest.raises(CancelledError):
        CloudRangesSource(data_dir=tmp_path).download(token=token)
    assert http_routes.calls == []                    # 桩零调用
    for name, m in mtimes.items():
        assert (d / name).stat().st_mtime_ns == m     # 中间文件未动
    assert not list(d.glob("*.dl"))


def test_download_cancel_mid_run_propagates(tmp_path, http_routes):
    """#835:传输中取消(首家落地后令牌置位)→ CancelledError 原样上抛,
    不折进 failed 记账(cn_isp 同判例:折进去 = 吞取消);桩恰被调 1 次。
    变异:去掉首家(AWS)调用点的 token=token → 此例红(token 到不了
    桩,钩子 None.cancel() 抛 AttributeError 被折进 failed,令牌永不取消,
    download 全绿返回);其余调用点的透传变异由下方参数化用例逐点钉住。"""
    d = tmp_path / _DIR
    d.mkdir(parents=True)
    _fill(http_routes)
    token = CancelToken()
    http_routes.cancel_hook = lambda t: t.cancel()
    s = CloudRangesSource(data_dir=tmp_path)
    with pytest.raises(CancelledError):
        s.download(token=token)
    assert len(http_routes.calls) == 1          # 首家成功,第二家开跑前取消
    assert s.last_partial_failure == []         # 取消不折进 failed
    assert not list(d.glob("*.dl"))


@pytest.mark.parametrize("victim", list(_OK_RESPONSES))
def test_download_cancel_inside_fetch_propagates(tmp_path, http_routes, victim):
    """#835 评审 P2-1:取消在任一 _http_get 调用点内抛 → CancelledError
    原样上抛、不折进 failed(_OK_RESPONSES 的 9 个桩 URL = 6 个调用点,
    参数化逐点钉住;此前只有 AWS 首家被钉,其余四点变异全绿)。
    变异:去掉该点 token=token(桩收 None,钩子 None.cancel() 抛
    AttributeError 被折进 failed,取消永不触发,download 全绿返回)或
    去掉 except CancelledError: raise(末家 DigitalOcean 的取消被折进
    failed,download 正常返回)→ 对应参数红。哨兵值钉「不清不写」:
    取消后 last_partial_failure 不被重写(S-1,保留上一轮语义)。"""
    d = tmp_path / _DIR
    d.mkdir(parents=True)
    _fill(http_routes)
    token = CancelToken()

    def hook(t):
        if http_routes.calls[-1][0] == victim:
            t.cancel()
            raise CancelledError("cancelled inside fetch")

    http_routes.cancel_hook = hook
    s = CloudRangesSource(data_dir=tmp_path)
    s.last_partial_failure = [("sentinel",)]      # S-1:取消不清也不写
    with pytest.raises(CancelledError):
        s.download(token=token)
    assert s.last_partial_failure == [("sentinel",)]
    assert not list(d.glob("*.dl"))               # scratch 清干净


# Rails 应用可能的 200-HTML 错误/维护页(旧 test_alibaba_ranges.py 同款)
_ERROR_PAGE = (
    b"<!DOCTYPE html><html><body>"
    b"<h1>We're sorry, but something went wrong (500)</h1>"
    b"</body></html>\n"
)


def test_alibaba_html_error_page_end_to_end_guard(tmp_path, http_routes):
    """旧 test_alibaba_ranges.py 的 200-HTML 错误页端到端守卫移植(终审
    #6a):Rails 错误页(非空体)穿不透 _validate_raw —— 旧 alibaba.txt
    中间文件原样保留(内容+mtime),该家计失败(部分容忍,非整源炸)。"""
    d = tmp_path / _DIR
    d.mkdir(parents=True)
    good = "203.0.113.0/24\n198.51.100.0/24\n"
    (d / "alibaba.txt").write_text(good)
    old_mtime = (d / "alibaba.txt").stat().st_mtime_ns
    _fill(http_routes)
    http_routes[_ALIBABA_URL] = _ERROR_PAGE
    s = CloudRangesSource(data_dir=tmp_path)
    s.download()                                    # 整体成功:其余各家照常
    assert (d / "alibaba.txt").read_text() == good  # 旧中间文件原样保留
    assert (d / "alibaba.txt").stat().st_mtime_ns == old_mtime
    assert s.last_partial_failure == ["Alibaba"]    # 该家计失败
    assert (d / "aws.json").exists()
    assert not list(d.glob("*.dl"))                 # scratch 清干净


def test_fetch_json_rejects_html_error_page(tmp_path, http_routes):
    """终审 #4:aws/gcp/oracle 的 _fetch_json 补 JSON 可解析守卫 ——
    200-HTML 不得换掉好中间文件(azure/alibaba 已有守卫);失败走单家
    部分容忍路径。"""
    d = tmp_path / _DIR
    d.mkdir(parents=True)
    good = json.dumps({"prefixes": [{"ipv4Prefix": "198.51.100.0/24"}]})
    (d / "gcp.json").write_text(good)
    old_mtime = (d / "gcp.json").stat().st_mtime_ns
    _fill(http_routes)
    http_routes[_GCP_URL] = _ERROR_PAGE
    s = CloudRangesSource(data_dir=tmp_path)
    s.download()                                    # 单家挂不炸整源
    assert (d / "gcp.json").read_text() == good    # 好中间文件原样保留
    assert (d / "gcp.json").stat().st_mtime_ns == old_mtime
    assert s.last_partial_failure == ["Google"]


def test_fetch_geofeed_rejects_html_error_page(tmp_path, http_routes):
    """#823:geofeed 三家的 _validate_geofeed 同守卫面(200-HTML 不得换掉
    好中间文件);vultr 单家挂,其余七家照常落地 = 下载单家失败不影响
    其余家(现有语义,新家形状核)。"""
    d = tmp_path / _DIR
    d.mkdir(parents=True)
    good = "45.32.0.0/21,US,US-NJ,Piscataway,08854\n"
    (d / "vultr.csv").write_text(good)
    old_mtime = (d / "vultr.csv").stat().st_mtime_ns
    _fill(http_routes)
    http_routes[_VULTR_URL] = _ERROR_PAGE
    s = CloudRangesSource(data_dir=tmp_path)
    s.download()
    assert (d / "vultr.csv").read_text() == good
    assert (d / "vultr.csv").stat().st_mtime_ns == old_mtime
    assert s.last_partial_failure == ["Vultr"]
    assert (d / "linode.csv").exists()
    assert (d / "digitalocean.csv").exists()
    assert not list(d.glob("*.dl"))


def test_cleanup_legacy_deferred_until_fetch_lands(tmp_path, http_routes):
    """终审 #3 回滚安全:_cleanup_legacy 在 fetch 循环**之后** —— 升级首跑
    fetch 全挂(raise)时五个旧单源文件还在,回滚上一版本仍可用;旧中间
    文件对新源本就不可读,后置对成功路径零差别(见下例
    test_cleanup_legacy_only_touches_five_families)。"""
    legacy = tmp_path / "aws_ranges.json"
    legacy.write_text("{}")
    orphan = tmp_path / "alibaba_ranges.txt"
    orphan.write_text("203.0.113.0/24\n")
    # http_routes 不填 = 缺键全挂
    s = CloudRangesSource(data_dir=tmp_path)
    with pytest.raises(RuntimeError, match="all cloud_ranges feeds"):
        s.download()
    assert legacy.exists()
    assert orphan.exists()


def test_cleanup_legacy_only_touches_five_families(tmp_path, http_routes):
    """旧单源文件名 + .lmdb.*/.v6.lmdb.* sidecar(epoch 目录与 ptr 文件两
    形态)在首次 download 后全消失;旁源文件原样。"""
    legacy_file = tmp_path / "aws_ranges.json"
    legacy_file.write_text("{}")
    epoch_dir = tmp_path / "aws_ranges.json.lmdb.1"   # LMDB epoch 目录形态
    epoch_dir.mkdir()
    (epoch_dir / "data.mdb").write_text("x")
    ptr = tmp_path / "aws_ranges.json.lmdb.ptr"       # ptr/count/cov 文件形态
    ptr.write_text("1")
    v6_dir = tmp_path / "alibaba_ranges.txt.v6.lmdb.2"   # v6 变体目录
    v6_dir.mkdir()
    v6_ptr = tmp_path / "alibaba_ranges.txt.v6.lmdb.ptr"
    v6_ptr.write_text("2")
    orphan_txt = tmp_path / "alibaba_ranges.txt"
    orphan_txt.write_text("203.0.114.0/24\n")
    bystander_dir = tmp_path / "blocklist_de"         # 旁源:不得误伤
    bystander_dir.mkdir()
    (bystander_dir / "ssh.txt").write_text("1.2.3.4\n")
    bystander_file = tmp_path / "blocklist_de.txt"
    bystander_file.write_text("1.2.3.4\n")

    _fill(http_routes)                # 全部成功;download 首步执行清理
    CloudRangesSource(data_dir=tmp_path).download()

    for gone in (legacy_file, epoch_dir, ptr, v6_dir, v6_ptr, orphan_txt):
        assert not gone.exists()
    assert (bystander_dir / "ssh.txt").exists()
    assert bystander_file.exists()


def test_health_any_stale(tmp_path):
    """feeds 逐家 mtime → FeedHealth;任一超期即源级 stale;last_updated =
    max-mtime;Azure 阈值 14 查 _FEEDS 表(health 内不硬编码:13 天不超期)。"""
    _write_all(tmp_path)
    azure = tmp_path / _DIR / "azure.json"
    now = time.time()
    os.utime(azure, (now - 15 * 86400,) * 2)         # Azure 阈值 14 → 超期
    h = CloudRangesSource(data_dir=tmp_path).health()
    by_name = {f.name: f for f in h.feeds}
    assert set(by_name) == {f[0] for f in _FEEDS}
    assert by_name["Azure"].is_stale is True
    assert by_name["AWS"].is_stale is False
    assert h.is_stale is True
    newest = max((tmp_path / _DIR / f[3]).stat().st_mtime for f in _FEEDS)
    assert h.last_updated == time.strftime("%Y-%m-%dT%H:%M:%SZ",
                                            time.gmtime(newest))
    os.utime(azure, (now - 13 * 86400,) * 2)         # 13 < 14 → 不超期
    h2 = CloudRangesSource(data_dir=tmp_path).health()
    assert {f.name: f.is_stale for f in h2.feeds}["Azure"] is False
    assert h2.is_stale is False


def test_health_no_files_stale(tmp_path):
    """无任何文件(目录不存在):源级 stale、last_updated None,各家 feed
    全部 last_updated=None / is_stale=True。"""
    h = CloudRangesSource(data_dir=tmp_path).health()
    assert h.is_stale is True
    assert h.last_updated is None
    assert len(h.feeds) == len(_FEEDS)
    assert all(f.last_updated is None and f.is_stale for f in h.feeds)


def test_download_host_is_none(tmp_path):
    """八家出版方无单一权威主机(cn_isp 先例)——registry 名册落 '-'。"""
    assert CloudRangesSource(data_dir=tmp_path).download_host is None


def test_rebuild_aborts_when_feed_swapped_mid_harvest(tmp_path):
    """#675 返工必改 1:cloud_ranges 走基类 Source.rebuild——harvest 先
    把各家 feed 全物化进 acc 再提交,签名一取若留在 rebuild_lmdb 入口就
    在物化之后,读窗口守卫看不见。现由 Source.rebuild 在 harvest 之前
    预取签名(raw_sig0):harvest 途中换一家 feed → 弃提交,ptr 与
    .count 不动。换文件同时把目录 mtime 推到 ptr 之后,双腿判未收敛,
    重建照跑——守卫窗口现在盖住整个 harvest。"""
    import json
    import os
    import pytest
    from ipdb._sources._lmdb import count_path, read_ptr
    _write_all(tmp_path)
    s = CloudRangesSource(data_dir=tmp_path)
    s.rebuild()                                    # 种子纪元
    old_ptr = read_ptr(s._lmdb_base)
    old_count = count_path(s._lmdb_base).read_text()

    def swap_oracle():                             # 下载同款落盘形态:tmp +
        tmp = (tmp_path / _DIR / "oracle.json.with_new")  # rename(rename 改
        tmp.write_text(json.dumps(                 # 目录项 → 目录 mtime 前进,
            {"regions": [{"region": "us-langley-1",          # 双腿判未收敛};
                          "cidrs": [{"cidr": "198.19.0.0/16"}]}]}))  # 原地
        os.replace(tmp, tmp_path / _DIR / "oracle.json")  # write_text 不改
                                                           # 目录 mtime,会被
                                                           # 收敛判定跳过)
    orig_harvest = s.harvest
    seen = {"n": 0}

    def harvest():
        for cidr, ev in orig_harvest():
            seen["n"] += 1
            if seen["n"] == 1:                     # harvest 途中换另一家 feed
                swap_oracle()
            yield cidr, ev

    s.harvest = harvest
    with pytest.raises(RuntimeError, match="raw file changed during rebuild"):
        s.rebuild()
    assert read_ptr(s._lmdb_base) == old_ptr
    assert count_path(s._lmdb_base).read_text() == old_count


# ── #1972:aws/gcp/oracle 合法 JSON 但 schema 漂移 → 逐路零条目判 ──

def test_download_schema_drift_aws_fails_route(tmp_path, http_routes):
    """#1972(facts-guard-r2 第 2 节):aws 回 200 + 合法 JSON 但键全变
    (schema 漂移)= 该路失败记账,旧 aws.json 原样保留,其余家照常落地。"""
    d = tmp_path / _DIR
    d.mkdir(parents=True)
    old = d / "aws.json"
    old.write_bytes(b"PREVIOUS AWS")
    old_mtime = old.stat().st_mtime_ns
    _fill(http_routes)
    http_routes[_AWS_URL] = b'{"totally": ["different", "schema"]}'
    s = CloudRangesSource(data_dir=tmp_path)
    s.download()                       # 单家失败不 raise(部分容忍)
    assert s.last_partial_failure == ["AWS"]
    assert s.last_partial_errors["AWS"] == (
        "no entries parsed; likely an error page")
    assert old.read_bytes() == b"PREVIOUS AWS"      # 旧中间文件不被顶掉
    assert old.stat().st_mtime_ns == old_mtime      # mtime 不前进(:408 同款)
    assert (d / "gcp.json").read_bytes() == _OK_RESPONSES[_GCP_URL]
    assert not list(d.glob("*.dl"))                 # scratch 不留


def test_download_schema_drift_gcp_fails_route(tmp_path, http_routes):
    """#1972:gcp 键全变(ipv4Prefix → 不认识的键)= 该路失败记账。"""
    (tmp_path / _DIR).mkdir(parents=True)
    _fill(http_routes)
    http_routes[_GCP_URL] = b'{"prefixes": [{"someNewKey": "203.0.113.0/24"}]}'
    s = CloudRangesSource(data_dir=tmp_path)
    s.download()
    assert s.last_partial_failure == ["Google"]
    assert "no entries parsed" in s.last_partial_errors["Google"]
    assert not (tmp_path / _DIR / "gcp.json").exists()   # 坏响应不落盘


def test_download_schema_drift_oracle_fails_route(tmp_path, http_routes):
    """#1972:oracle 结构漂移(cidrs 空列表,合法 JSON 但 0 条目)= 该路失败记账。"""
    (tmp_path / _DIR).mkdir(parents=True)
    old = tmp_path / _DIR / "oracle.json"
    old.write_bytes(b"PREVIOUS ORACLE")
    _fill(http_routes)
    http_routes[_ORACLE_URL] = b'{"regions": [{"cidrs": []}]}'
    s = CloudRangesSource(data_dir=tmp_path)
    s.download()
    assert s.last_partial_failure == ["Oracle Cloud"]
    assert "no entries parsed" in s.last_partial_errors["Oracle Cloud"]
    assert old.read_bytes() == b"PREVIOUS ORACLE"   # 旧件保留、坏体不落盘


def test_download_schema_drift_azure_fails_route(tmp_path, http_routes):
    """#1977 回修 review-1977 P1-1:azure 直链回 200 + 合法 JSON 但 AzureCloud
    条目无 addressPrefixes(schema 漂移)= 该路失败记账,旧 azure.json 原样
    保留(mtime 不变);azure fetch 侧只有「非空」判,键漂移拦不住。"""
    d = tmp_path / _DIR
    d.mkdir(parents=True)
    old = d / "azure.json"
    old.write_bytes(b"PREVIOUS AZURE")
    old_mtime = old.stat().st_mtime_ns
    _fill(http_routes)
    http_routes[_AZURE_LINK] = (
        b'{"values": [{"name": "AzureCloud", "properties": {}}]}')
    s = CloudRangesSource(data_dir=tmp_path)
    s.download()                       # 单家失败不 raise(部分容忍)
    assert s.last_partial_failure == ["Azure"]
    assert s.last_partial_errors["Azure"] == (
        "no entries parsed; likely an error page")
    assert old.read_bytes() == b"PREVIOUS AZURE"    # 旧中间文件不被顶掉
    assert old.stat().st_mtime_ns == old_mtime      # mtime 不前进
    assert (d / "gcp.json").read_bytes() == _OK_RESPONSES[_GCP_URL]
    assert not list(d.glob("*.dl"))                 # scratch 不留


def test_download_oracle_parse_exception_counts_route(tmp_path, http_routes):
    """#1977 回修 review-1977 P2-2:parse 挪进 download 的 try 体内后,
    合法 JSON 但结构不对(`regions` 变字符串,parse 抛 AttributeError)
    在 download 期就被 except 接住 = 该路失败记账 + 保旧,不再先落盘、
    重建时炸整源八路 —— 钉住这条新可达路径。"""
    d = tmp_path / _DIR
    d.mkdir(parents=True)
    old = d / "oracle.json"
    old.write_bytes(b"PREVIOUS ORACLE")
    _fill(http_routes)
    http_routes[_ORACLE_URL] = b'{"regions": "renamed-to-strings"}'
    s = CloudRangesSource(data_dir=tmp_path)
    s.download()
    assert s.last_partial_failure == ["Oracle Cloud"]
    assert "no attribute" in s.last_partial_errors["Oracle Cloud"]
    assert old.read_bytes() == b"PREVIOUS ORACLE"   # 坏响应不落盘、保旧
    assert (d / "aws.json").read_bytes() == _OK_RESPONSES[_AWS_URL]
    assert not list(d.glob("*.dl"))


def test_download_valid_json_with_entries_lands(tmp_path, http_routes):
    """#1972 对照:合法 JSON 且有内容 = 照常落盘,零记账(八家全绿)。"""
    _fill(http_routes)
    s = CloudRangesSource(data_dir=tmp_path)
    s.download()
    assert s.last_partial_failure == []
    assert s.last_partial_errors == {}
    for url, name in ((_AWS_URL, "aws.json"), (_GCP_URL, "gcp.json"),
                      (_ORACLE_URL, "oracle.json")):
        assert (tmp_path / _DIR / name).read_bytes() == _OK_RESPONSES[url]
