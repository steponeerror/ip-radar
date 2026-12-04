"""#850:其余各源下载取消令牌 — 预取消 + 按调用点参数化的取消上抛用例。

#835 只接了 cloud_ranges / vps_geofeeds;本批把工单逐行核出的其余各源
(含 otx_subscribed 的 _fetch_json_page)的令牌传进 `_http_get`。每源一段:
预取消用例(首次网络请求前抛取消、桩零调用)+ 多路源按调用点参数化的
「fetch 内取消上抛、不折进 failed」(#849 修批形状)。

文件名刻意不叫 ``test_<源名>.py``:考题宇宙资格判据含「有
backend/tests/sources/test_<name>.py」(ops/agent-v2 的 add-universe 冻结
 roster),spamhaus / x4bnet_vpn 在 master 上本就无专属 test 文件、不在
宇宙内——新开 test_<源名>.py 会把两源卷进冻结名单(实测 45 ≠ 43 红),
纳入考题宇宙走重裁流程,不在 #850 范围(2026-12-05 裁决)。

打桩纪律(#615 闸,test_shared_download_retry 同款):只 patch 公开名
``urllib.request.urlopen``,#557 私名 patch 计数门零新增。夹具是
tests/sources/test_cloud_ranges.py ``http_routes``(#835)的 urlopen 版:
形状一致(路由表 + calls 记账 + cancel_hook),打桩点不同——令牌在
``with_retries`` 层消费(每次尝试开跑前预检、退避期 token.wait 可醒),
urlopen 桩看不见令牌;取消的可观察面 = 「该路退避期即醒抛 CancelledError」
(表值 5xx 触发退避)与「下一次请求不再发出」(calls 计数)。退避是本
调用点自己的取消观察面,末路也钉得住。
"""
import json
import urllib.error

import pytest

import ipdb._sources.malicious_ip as mi_mod
import ipdb._sources.gaoyifan_china_operator_ip as gy_mod
from ipdb._sources._download import CancelToken, CancelledError
from ipdb._sources.blocklist_netua import BlocklistNetUaSource
from ipdb._sources.cdn_edges import CdnEdgesSource, _FEEDS as _CDN_FEEDS
from ipdb._sources.cloudzy import CloudzySource
from ipdb._sources.dataplane import DataplaneSource
from ipdb._sources.dns_public import DnsPublicSource
from ipdb._sources.dshield import DshieldSource
from ipdb._sources.gaoyifan_china_operator_ip import GaoyifanChinaOperatorIPSource
from ipdb._sources.insightflare_asn_blocklist import InsightflareAsnBlocklistSource
from ipdb._sources.malicious_ip import MaliciousIPSource
from ipdb._sources.otx_subscribed import OtxSubscribedSource, _SUBSCRIBED_URL
from ipdb._sources.root_servers import RootServersSource
from ipdb._sources.scanner_ranges import (
    ScannerRangesSource,
    _FEEDS as _SCANNER_FEEDS,
)
from ipdb._sources.spamhaus import SpamhausSource
from ipdb._sources.x4bnet_vpn import X4BNetVPNSource


# ── 桩:urlopen 记账路由(#835 http_routes 的 urlopen 版,本文件自持,
# 不进 conftest——conftest 文件同名会顶掉 sys.modules["conftest],
# tests/core 裸 ``from conftest import SAME_ORIGIN`` 的既有引用会 ImportError)──


class _Resp:
    """最小 urlopen 返回物:上下文管理 + read;不带 headers
    (test_shared_download_retry 的 503 用例同款,warn_if_redirected 容忍)。"""

    def __init__(self, body: bytes):
        self._body = body

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def read(self):
        return self._body


class UrlopenRoutes(dict):
    """URL → bytes 路由表 + 传输层记账。

    calls 逐次追加请求 URL;缺键 raise RuntimeError(= 传输故障,单家
    失败语义);表值是 Exception 实例时原样 raise(5xx 重试面,退避期
    取消用例用);cancel_hook() 在记账后、查表前执行(用例在传输中置位
    令牌)。"""

    calls: list
    cancel_hook: object


@pytest.fixture
def http_routes(monkeypatch):
    """按 URL 查表的假 urlopen:用例往 routes 表填响应、读 calls 断言
    「取消后零新请求」。"""
    routes = UrlopenRoutes()
    routes.calls = []
    routes.cancel_hook = None

    def fake_urlopen(req, timeout=None):
        url = req.full_url
        routes.calls.append(url)
        if routes.cancel_hook is not None:
            routes.cancel_hook()
        if url not in routes:
            raise RuntimeError(f"network down: {url}")
        resp = routes[url]
        if isinstance(resp, Exception):
            raise resp
        return _Resp(resp)

    monkeypatch.setattr("urllib.request.urlopen", fake_urlopen)
    return routes


def _pre_cancelled_token() -> CancelToken:
    token = CancelToken()
    token.cancel()
    return token


def _cancel_at_victim(http_routes, token, victim):
    """cancel_hook:取消在第 victim 路请求内置位(该路 5xx 进退避时
    token.wait 即醒)。"""
    http_routes.cancel_hook = lambda: (
        token.cancel() if http_routes.calls[-1] == victim else None)


def _503(url):
    return urllib.error.HTTPError(url, 503, "Service Unavailable", None, None)


# ── 单路源(dshield / dns_public / insightflare / cloudzy /
#    root_servers / blocklist_netua):预取消用例;透传由 with_retries
#    开跑前预检钉住(去掉 token=token → 请求真发出 → 红)──


def test_dshield_pre_cancelled_no_request(tmp_path, http_routes):
    """预取消令牌 → CancelledError 在首次网络请求之前抛;桩零调用 =
    零网络请求,数据文件不落地。"""
    with pytest.raises(CancelledError):
        DshieldSource(data_dir=tmp_path).download(token=_pre_cancelled_token())
    assert http_routes.calls == []
    assert not (tmp_path / "dshield.txt").exists()


def test_dns_public_pre_cancelled_no_request(tmp_path, http_routes):
    with pytest.raises(CancelledError):
        DnsPublicSource(data_dir=tmp_path).download(token=_pre_cancelled_token())
    assert http_routes.calls == []
    assert not (tmp_path / "dns_public.md").exists()


def test_insightflare_pre_cancelled_no_request(tmp_path, http_routes):
    with pytest.raises(CancelledError):
        InsightflareAsnBlocklistSource(tmp_path).download(
            token=_pre_cancelled_token())
    assert http_routes.calls == []
    assert not (tmp_path / "insightflare_asn_blocklist.txt").exists()


def test_cloudzy_pre_cancelled_no_request(tmp_path, http_routes):
    with pytest.raises(CancelledError):
        CloudzySource(data_dir=tmp_path).download(token=_pre_cancelled_token())
    assert http_routes.calls == []
    assert not (tmp_path / "cloudzy.txt").exists()


def test_root_servers_pre_cancelled_no_request(tmp_path, http_routes):
    with pytest.raises(CancelledError):
        RootServersSource(data_dir=tmp_path).download(
            token=_pre_cancelled_token())
    assert http_routes.calls == []
    assert not (tmp_path / "root_servers.cache").exists()


def test_blocklist_netua_pre_cancelled_no_request(tmp_path, http_routes):
    with pytest.raises(CancelledError):
        BlocklistNetUaSource(tmp_path).download(token=_pre_cancelled_token())
    assert http_routes.calls == []
    assert not (tmp_path / "blocklist_netua.csv").exists()


# ── 多路源:预取消(循环/顶部预检先拦)+ 按调用点参数化「fetch 内
#    取消上抛、不折进 failed」。变异:去掉该路 token=token → 退避退化
#    为裸 sleep、烧满重试 → HTTPError 走原异常路径(折进 failed 或直接
#    上抛)→ 对应参数红;去掉 except CancelledError: raise → 取消被折进
#    记账/吞掉 → 红。──


def test_malicious_ip_pre_cancelled_no_request(tmp_path, monkeypatch,
                                               http_routes):
    monkeypatch.setattr(mi_mod, "MIN_UNION_KEYS", 5)
    with pytest.raises(CancelledError):
        MaliciousIPSource(data_dir=tmp_path).download(token=_pre_cancelled_token())
    assert http_routes.calls == []
    assert not (tmp_path / "malicious_ip.txt").exists()
    assert MaliciousIPSource(data_dir=tmp_path).last_partial_failure == []


@pytest.mark.parametrize("victim", [f"{mi_mod._BASE_URL}/{s}.txt"
                                    for s in mi_mod._SHARDS])
def test_malicious_ip_cancel_inside_fetch_propagates(
        tmp_path, monkeypatch, http_routes, victim):
    shard_urls = [f"{mi_mod._BASE_URL}/{s}.txt" for s in mi_mod._SHARDS]
    monkeypatch.setattr(mi_mod, "MIN_UNION_KEYS", 5)
    for url in shard_urls:
        http_routes[url] = _503(url) if url == victim else b"10.0.0.1\n"
    token = CancelToken()
    _cancel_at_victim(http_routes, token, victim)
    s = MaliciousIPSource(data_dir=tmp_path)
    with pytest.raises(CancelledError):
        s.download(token=token)
    assert http_routes.calls[-1] == victim
    assert s.last_partial_failure == []          # 取消不折进 failed
    assert not (tmp_path / "malicious_ip.txt").exists()


def test_gaoyifan_pre_cancelled_no_request(tmp_path, http_routes):
    token = _pre_cancelled_token()
    s = GaoyifanChinaOperatorIPSource(data_dir=tmp_path)
    with pytest.raises(CancelledError):
        s.download(token=token)
    assert http_routes.calls == []
    assert not s._path.exists()
    assert s.last_partial_failure == []


@pytest.mark.parametrize("victim", [GaoyifanChinaOperatorIPSource.url,
                                    gy_mod._V6_URL])
def test_gaoyifan_cancel_inside_fetch_propagates(tmp_path, http_routes, victim):
    v4, v6 = GaoyifanChinaOperatorIPSource.url, gy_mod._V6_URL
    http_routes[v4] = b"1.0.1.0/24\n"
    http_routes[v6] = b"2001:250::/30\n"
    http_routes[victim] = _503(victim)
    token = CancelToken()
    _cancel_at_victim(http_routes, token, victim)
    s = GaoyifanChinaOperatorIPSource(data_dir=tmp_path)
    with pytest.raises(CancelledError):
        s.download(token=token)
    assert http_routes.calls[-1] == victim
    assert s.last_partial_failure == []   # 不折进 ["china.txt"]/["china6.txt"]
    assert not s._path.exists()


def test_x4bnet_pre_cancelled_no_request(tmp_path, http_routes):
    token = _pre_cancelled_token()
    s = X4BNetVPNSource(data_dir=tmp_path)
    with pytest.raises(CancelledError):
        s.download(token=token)
    assert http_routes.calls == []
    assert not s._path.exists()
    assert s.last_partial_failure == []


@pytest.mark.parametrize("victim", [X4BNetVPNSource.url,
                                    X4BNetVPNSource._V6_URL])
def test_x4bnet_cancel_inside_fetch_propagates(tmp_path, http_routes, victim):
    v4, v6 = X4BNetVPNSource.url, X4BNetVPNSource._V6_URL
    http_routes[v4] = b"203.0.113.0/24\n"
    http_routes[v6] = b"2001:db8::/32\n"
    http_routes[victim] = _503(victim)
    token = CancelToken()
    _cancel_at_victim(http_routes, token, victim)
    s = X4BNetVPNSource(data_dir=tmp_path)
    with pytest.raises(CancelledError):
        s.download(token=token)
    assert http_routes.calls[-1] == victim
    assert s.last_partial_failure == []   # 不折进 ["v4"]/["v6"]
    assert not s._path.exists()


def test_spamhaus_pre_cancelled_no_request(tmp_path, http_routes):
    token = _pre_cancelled_token()
    s = SpamhausSource(data_dir=tmp_path)
    with pytest.raises(CancelledError):
        s.download(token=token)
    assert http_routes.calls == []
    assert not s._path.exists()
    assert s.last_partial_failure == []


@pytest.mark.parametrize("victim", [SpamhausSource.url,
                                    SpamhausSource._V6_URL])
def test_spamhaus_cancel_inside_fetch_propagates(tmp_path, http_routes, victim):
    v4, v6 = SpamhausSource.url, SpamhausSource._V6_URL
    http_routes[v4] = b"203.0.113.0/24\n"
    http_routes[v6] = b"2001:db8::/32\n"
    http_routes[victim] = _503(victim)
    token = CancelToken()
    _cancel_at_victim(http_routes, token, victim)
    s = SpamhausSource(data_dir=tmp_path)
    with pytest.raises(CancelledError):
        s.download(token=token)
    assert http_routes.calls[-1] == victim
    assert s.last_partial_failure == []   # 不折进 ["v4"]/["v6"]
    assert not s._path.exists()


def test_cdn_edges_pre_cancelled_no_request(tmp_path, http_routes):
    with pytest.raises(CancelledError):
        CdnEdgesSource(data_dir=tmp_path).download(token=_pre_cancelled_token())
    assert http_routes.calls == []
    assert not (tmp_path / "cdn_edges.csv").exists()


_CDN_BODY = {
    "aws": b'{"prefixes": [], "ipv6_prefixes": []}',
    "cloudflare": b"\n",
    "fastly": b'{"addresses": [], "ipv6_addresses": []}',
}


@pytest.mark.parametrize("victim", [url for _p, url, _f in _CDN_FEEDS])
def test_cdn_edges_cancel_inside_fetch_propagates(tmp_path, http_routes,
                                                  victim):
    for _provider, url, fmt in _CDN_FEEDS:
        http_routes[url] = _CDN_BODY[fmt]
    http_routes[victim] = _503(victim)     # 本源无 try 折叠面,原样上抛
    token = CancelToken()
    _cancel_at_victim(http_routes, token, victim)
    with pytest.raises(CancelledError):
        CdnEdgesSource(data_dir=tmp_path).download(token=token)
    assert http_routes.calls[-1] == victim
    assert not (tmp_path / "cdn_edges.csv").exists()


def test_dataplane_pre_cancelled_no_request(tmp_path, http_routes):
    token = _pre_cancelled_token()
    s = DataplaneSource(data_dir=tmp_path)
    with pytest.raises(CancelledError):
        s.download(token=token)
    assert http_routes.calls == []
    assert not s._path.exists()
    assert s.last_partial_failure == []


_DP_URLS = list(DataplaneSource.SIGNALS.values())


@pytest.mark.parametrize("victim", _DP_URLS)
def test_dataplane_cancel_inside_fetch_propagates(tmp_path, http_routes,
                                                  victim):
    for i, url in enumerate(_DP_URLS):
        http_routes[url] = (_503(url) if url == victim else
                            f"174|A|10.0.{i}.1|2026-10-07 00:00:00|sig\n"
                            .encode())
    token = CancelToken()
    _cancel_at_victim(http_routes, token, victim)
    s = DataplaneSource(data_dir=tmp_path)
    with pytest.raises(CancelledError):
        s.download(token=token)
    assert http_routes.calls[-1] == victim
    assert s.last_partial_failure == []          # 取消不折进 failed
    assert not s._path.exists()


def test_scanner_ranges_pre_cancelled_no_request(tmp_path, http_routes):
    with pytest.raises(CancelledError):
        ScannerRangesSource(data_dir=tmp_path).download(
            token=_pre_cancelled_token())
    assert http_routes.calls == []
    assert not (tmp_path / "scanner_ranges.csv").exists()


@pytest.mark.parametrize("victim", [url for _n, url, _v, _f in _SCANNER_FEEDS])
def test_scanner_ranges_cancel_inside_fetch_propagates(tmp_path, http_routes,
                                                       victim):
    for _name, url, _vendor, fmt in _SCANNER_FEEDS:
        http_routes[url] = (_503(url) if url == victim else
                            (b'{"list": []}' if fmt == "misp"
                             else b"<html>stub</html>"))
    token = CancelToken()
    _cancel_at_victim(http_routes, token, victim)
    with pytest.raises(CancelledError):
        ScannerRangesSource(data_dir=tmp_path).download(token=token)
    assert http_routes.calls[-1] == victim
    assert not (tmp_path / "scanner_ranges.csv").exists()


# ── otx_subscribed:预检在翻页循环顶;token 经 _fetch_json_page 传进
#    _http_get(504 重试退避同样可取消)──


def _page1_url() -> str:
    return f"{_SUBSCRIBED_URL}?limit=1&page=1"


def _page1_body() -> bytes:
    return json.dumps({"results": [{
        "author_name": "pr0viehh",
        "name": "SSH Brute-Force Honeypot Live",
        "modified": "2026-10-07T00:00:00+00:00",
        "indicators": [{"type": "IPv4", "indicator": "203.0.113.9",
                        "role": "bruteforce"}],
    }]}).encode("utf-8")


def test_otx_subscribed_pre_cancelled_no_request(monkeypatch, tmp_path,
                                                 http_routes):
    monkeypatch.setenv("OTX_API_KEY", "test-key")
    s = OtxSubscribedSource(tmp_path)
    with pytest.raises(CancelledError):
        s.download(token=_pre_cancelled_token())
    assert http_routes.calls == []
    assert not s._path.exists()


def test_otx_subscribed_cancel_inside_fetch_propagates(monkeypatch, tmp_path,
                                                       http_routes):
    """取消在第 1 页请求置位 → with_retries 退避期 token.wait 即醒抛
    CancelledError、经 _fetch_json_page 原样上抛(不折成 None 记账)。
    变异:_fetch_json_page 去 token=token 或去 except CancelledError:
    raise → 取消折成 None → page-1 快败 RuntimeError → 红。"""
    monkeypatch.setenv("OTX_API_KEY", "test-key")
    http_routes[_page1_url()] = _503(_page1_url())
    token = CancelToken()
    http_routes.cancel_hook = token.cancel
    s = OtxSubscribedSource(tmp_path)
    with pytest.raises(CancelledError):
        s.download(token=token)
    assert http_routes.calls == [_page1_url()]
    assert not s._path.exists()
