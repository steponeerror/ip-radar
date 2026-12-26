"""#1964 A 家族(Source 直系)自写 download 源的下载期内容守卫。

三层:
1. 名册钉子:pkgutil 全导入 + ``__subclasses__`` 递归,枚举全部覆写
   ``download`` 的 Source 子类,断言「有缺口的 7 个」∪「判无缺口的 33 个」
   = 全集(新增第 41 个覆写 download 的类没进任何桶 → 红;review-1944
   P0 教训:改基类/漏子类前先把子类数全)。无缺口类的既有守卫以
   download 源码里的守卫文案/守卫钩子名为钉子逐个断言(facts-1964
   主表「现有守卫」列)。
2. 垃圾矩阵:7 个缺口源 × {纯注释 #、纯注释 ;、HTML 体} × {单路,全部路}
   (拼接型)——200-OK 坏体不许落盘/拼入;口径 = S2「零可解析条目 =
   这一路抓取失败,走既有失败路径;全部路零条目 = 整次失败不写盘」。
3. 真文件回喂:镜像 .eval-prod-data(旧名 fresh-20261224 已废,#1929)
   里有的真文件喂回
   download,改前改后落盘字节相同(成功路径零改动)。
"""
import importlib
import inspect
import json
import os
import pkgutil
import zipfile
from pathlib import Path

import pytest

from ipdb._source_base import Source

# ── 1. 名册钉子 ────────────────────────────────────────────────

# facts-1964 判「有缺口、本票补守卫」的 7 个(守卫钉子 = 新文案)。
GAP_CLASSES = {
    "CdnEdgesSource": ("no entries parsed",),
    "ScannerRangesSource": ("no entries parsed",),
    "DataplaneSource": ("no entries parsed",),
    "GaoyifanChinaOperatorIPSource": ("no entries parsed",),
    "ChineseISPSource": ("no entries parsed",),
    "DshieldSource": ("no entries parsed",),
    "StopForumSpamSource": ("no entries parsed",),
}

# facts-1964 判「无缺口」的 33 个;钉子 = 各自既有守卫在 download
# (或守卫钩子)源码里必须仍在的子串。InfraServices / VpsProviders
# 无远端下载(内嵌常量 / 表即代码),无守卫可钉,钉 () 占位。
NOGAP_CLASSES = {
    "AnycastCensusSource": ("only {rows} rows",),
    "BlocklistNetUaSource": ("header line missing/truncated",),
    "CaidaAsorgSource": ("only {n} aut rows",),
    "CloudRangesSource": (),   # 守卫在 fetch 层(模块级 _fetch_json / _validate_raw / _validate_geofeed),钉子见 NOGAP_MODULE_MARKERS
    "CloudzySource": ("only {n} valid IP lines",),
    "DbIpCitySource": ("only {rows} rows",),  # re-2026:#2015 起空件走 0 行下限拒收,旧钉子 'empty gzip' 文案已不存在
    "GeoLiteCitySource": ("maxminddb",),
    "DnsPublicSource": ("only {n} sdns:// lines",),
    "HoneypotFyiSource": ("no valid 'ip, hits' rows",),
    "InfraServicesSource": (),
    "InsightflareAsnBlocklistSource": ("only {n} valid AS lines",),
    "IP2ProxySource": ("Empty response",),
    "JpMobileCarriersSource": ("_validate_feed",),
    "MaliciousIPSource": ("MIN_UNION_KEYS", "no entries parsed"),
    "MalwareBazaarSource": ("_header_matches",),
    "NetlasFreeIocsSource": ("empty CSV payload",),
    "OtxSource": ("harvested",),
    "OtxSubscribedSource": ("harvested",),
    "PhishingDatabaseSource": ("validate_content",),
    "RansomwareLiveSource": ("_validate_page",),
    "RirAbuseSource": ("net objects",),
    "RirDelegatedSource": ("only {n4} ipv4 rows",),
    "RirOrgSource": ("only {n} {kind} objects",),
    "RootServersSource": ("A-record lines",),
    "SapicsUserCountrySource": ("_validate_feed",),
    # second_edge_intel 的 portscan 腿「合法为空」有注释在案
    # (2026-12-19 两个独立窗口 0 行)——合法空钉子,不是缺口。
    "SecondEdgeIntelSource": ("file has no rows this window",),
    "SmetNrdSource": ("_validate_daily",),
    "ThreatbookAiAgentSource": ("_validate_body",),
    "ThreatFoxSource": ("first_seen_utc",),
    "Unit42TimelyIocsSource": ("only {total_parseable} parseable IOC",),
    "URLhausSource": ("dateadded",),
    "VpsGeofeedsSource": ("_validate_feed",),
    "VpsProvidersSource": (),
}


def _all_download_overrides() -> dict:
    """{类名: 类} —— 覆写 download 的全部 Source 子类。"""
    import ipdb._sources as pkg
    for m in pkgutil.iter_modules(pkg.__path__):
        importlib.import_module(f"ipdb._sources.{m.name}")
    seen, stack, out = set(), list(Source.__subclasses__()), {}
    while stack:
        c = stack.pop()
        if c in seen:
            continue
        seen.add(c)
        stack.extend(c.__subclasses__())
        if "download" in c.__dict__ and c.__module__.startswith("ipdb."):
            # 只数生产模块;全目录跑时 pytest 收集到的测试替身类
            # (测试文件里定义的 Source 子类)不入名册。
            out[c.__name__] = c
    return out


def test_roster_download_overrides_fully_accounted():
    """全集 = 7 缺口 ∪ 33 无缺口;漏一个新覆写类进任何桶都红。"""
    all_names = set(_all_download_overrides())
    accounted = set(GAP_CLASSES) | set(NOGAP_CLASSES)
    assert GAP_CLASSES.keys() & NOGAP_CLASSES.keys() == set()
    assert all_names == accounted, (
        "未入桶的 download 覆写类: "
        f"{sorted(all_names - accounted)};已入桶但不覆写: "
        f"{sorted(accounted - all_names)}")


def test_roster_no_gap_guards_still_present():
    """无缺口类的既有守卫文案/钩子名逐个仍在(facts-1964 主表)。
    三个弱钉子类(re-1967 P3-2:钉子词在 harvest / 日志串里也出现,
    整类源码查子串在守卫删掉后不会红)改查 download 源码。"""
    classes = _all_download_overrides()
    # re-1967 P3-2:这三个钉子只在 download 里查才有意义。
    WEAK_NAILS = {"GeoLiteCitySource", "ThreatFoxSource",
                  "OtxSubscribedSource"}
    for name, markers in NOGAP_CLASSES.items():
        cls = classes[name]
        src = inspect.getsource(
            cls.download if name in WEAK_NAILS else cls)
        for marker in markers:
            assert marker in src, f"{name}: 守卫钉子 {marker!r} 消失"


# CloudRanges 的守卫在 fetch 层(模块级函数),钉子对模块源码断言。
NOGAP_MODULE_MARKERS = {
    "CloudRangesSource": ("empty response from", "non-JSON response",
                          "no IP/CIDR lines", "no entries parsed"),
}


def test_roster_no_gap_module_level_guards_still_present():
    import sys
    for name, markers in NOGAP_MODULE_MARKERS.items():
        cls = _all_download_overrides()[name]
        src = inspect.getsource(sys.modules[cls.__module__])
        for marker in markers:
            assert marker in src, f"{name}: 模块级守卫钉子 {marker!r} 消失"


def test_roster_gap_classes_have_new_guard():
    """7 个缺口类的新守卫文案(含 no entries parsed)已落地。"""
    classes = _all_download_overrides()
    for name, markers in GAP_CLASSES.items():
        src = inspect.getsource(classes[name].download)
        for marker in markers:
            assert marker in src, f"{name}: 缺 {marker!r}"


# ── 2. 垃圾矩阵 ────────────────────────────────────────────────

BAD_BODIES = {
    "hash_comment": b"# just a comment line\n# another one\n",
    "semi_comment": b"; just a comment line\n; another one\n",
    "html": b"<html><head><title>Service Unavailable</title></head>"
            b"<body>oops: 503</body></html>\n",
    # 空体(S3 四种体,re-1967 P3-6):多数源走零条目线,个别源有
    # 更早的既有空体判(stopforumspam「Empty response」、dataplane
    # 「empty response」),同样是这一路失败,矩阵断言按源放宽匹配。
    "empty": b"",
}
GOOD_V4 = b"203.0.113.0/24\n"
GOOD_V6 = b"2001:db8::/32\n"

_OLD_FILE = b"OLD GOOD DATA\n"


def _stub_http(routes: dict):
    """实例属性直塞(不经 monkeypatch,不进私名 patch 计数)。"""
    def _get(url, token=None, **kw):
        for key, body in routes.items():
            if key in url:
                return body
        raise RuntimeError(f"unexpected url in test stub: {url}")
    return _get


# ── dshield(单文件)──

def test_dshield_comment_html_body_rejected(tmp_path):
    from ipdb._sources.dshield import DshieldSource
    for label, body in BAD_BODIES.items():
        s = DshieldSource(data_dir=tmp_path)
        s._path.write_bytes(_OLD_FILE)
        s._http_get = _stub_http({"block.txt": body})
        # 空体撞既有「Empty response」判,同为失败。
        with pytest.raises(RuntimeError,
                           match="no entries parsed|Empty response"):
            s.download()
        assert s._path.read_bytes() == _OLD_FILE, label


def test_dshield_real_shape_body_still_written(tmp_path):
    from ipdb._sources.dshield import DshieldSource
    s = DshieldSource(data_dir=tmp_path)
    body = (b"# header comment\n"
            b"203.0.113.0\t203.0.113.255\t24\t100\tAS1\tUS\n")
    s._http_get = _stub_http({"block.txt": body})
    s.download()
    assert s._path.read_bytes() == body


# ── stopforumspam(单文件,zip 校验 + 零条目判两道)──

def _fake_download_file(payload: bytes):
    def _fake(url, dest, token=None, headers=None, **kw):
        with open(dest, "wb") as f:
            f.write(payload)
    return _fake


def test_stopforumspam_bad_bodies_rejected(tmp_path, monkeypatch):
    import ipdb._sources.stopforumspam as mod
    for label, body in BAD_BODIES.items():
        monkeypatch.setattr(mod, "download_file", _fake_download_file(body))
        s = mod.StopForumSpamSource(data_dir=tmp_path)
        s._path.write_bytes(_OLD_FILE)
        # 空体撞既有「Empty response」判(比零条目线更早),同为失败。
        with pytest.raises(RuntimeError,
                           match="no entries parsed|Empty response"):
            s.download()
        assert s._path.read_bytes() == _OLD_FILE, label


def test_stopforumspam_zip_with_comment_only_inner_rejected(
        tmp_path, monkeypatch):
    import ipdb._sources.stopforumspam as mod
    zp = tmp_path / "sfs.zip"
    with zipfile.ZipFile(zp, "w") as z:
        z.writestr("listed_ip_365_all.txt", BAD_BODIES["hash_comment"])
    monkeypatch.setattr(mod, "download_file", _fake_download_file(
        zp.read_bytes()))
    s = mod.StopForumSpamSource(data_dir=tmp_path)
    s._path.write_bytes(_OLD_FILE)
    with pytest.raises(RuntimeError, match="no entries parsed"):
        s.download()
    assert s._path.read_bytes() == _OLD_FILE


def test_stopforumspam_good_zip_still_written(tmp_path, monkeypatch):
    import ipdb._sources.stopforumspam as mod
    inner = b'"203.0.113.9","3","2026-01-02 03:04:05"\n'
    zp = tmp_path / "sfs.zip"
    with zipfile.ZipFile(zp, "w") as z:
        z.writestr("listed_ip_365_all.txt", inner)
    monkeypatch.setattr(mod, "download_file", _fake_download_file(
        zp.read_bytes()))
    s = mod.StopForumSpamSource(data_dir=tmp_path)
    s.download()
    assert s._path.read_bytes() == inner


# ── gaoyifan_china_operator_ip(v4+v6 两路拼接)──

def test_gaoyifan_single_route_bad_body(tmp_path):
    from ipdb._sources.gaoyifan_china_operator_ip import (
        GaoyifanChinaOperatorIPSource, _V6_URL)
    s = GaoyifanChinaOperatorIPSource(data_dir=tmp_path)
    s._data_dir.mkdir(parents=True, exist_ok=True)
    s._path.write_bytes(_OLD_FILE)
    # v4 路 200-OK 纯注释 → 走既有 v4 失败路径(记账 + raise),旧件不动。
    s._http_get = _stub_http({
        "china.txt": BAD_BODIES["hash_comment"],
        "china6.txt": GOOD_V6,
    })
    with pytest.raises(RuntimeError, match="no entries parsed"):
        s.download()
    assert s._path.read_bytes() == _OLD_FILE
    assert s.last_partial_failure == ["china.txt"]
    # v6 路 200-OK HTML → 走既有 v6 失败路径(保旧不覆写,不 raise)。
    s2 = GaoyifanChinaOperatorIPSource(data_dir=tmp_path)
    s2._data_dir.mkdir(parents=True, exist_ok=True)
    s2._path.write_bytes(_OLD_FILE)
    s2._http_get = _stub_http({
        "china.txt": GOOD_V4,
        _V6_URL: BAD_BODIES["html"],
    })
    s2.download()
    assert s2._path.read_bytes() == _OLD_FILE
    assert s2.last_partial_failure == ["china6.txt"]
    assert "no entries parsed" in s2.last_partial_errors["china6.txt"]


def test_gaoyifan_all_routes_bad_body_no_write(tmp_path):
    from ipdb._sources.gaoyifan_china_operator_ip import (
        GaoyifanChinaOperatorIPSource)
    for label, body in BAD_BODIES.items():
        s = GaoyifanChinaOperatorIPSource(data_dir=tmp_path)
        s._data_dir.mkdir(parents=True, exist_ok=True)
        s._path.write_bytes(_OLD_FILE)
        s._http_get = _stub_http({"china.txt": body, "china6.txt": body})
        # 空体撞既有「empty response」判,同为失败。
        with pytest.raises(RuntimeError,
                           match="no entries parsed|empty response"):
            s.download()
        assert s._path.read_bytes() == _OLD_FILE, label


def test_gaoyifan_both_routes_good_still_written(tmp_path):
    from ipdb._sources.gaoyifan_china_operator_ip import (
        GaoyifanChinaOperatorIPSource)
    s = GaoyifanChinaOperatorIPSource(data_dir=tmp_path)
    s._data_dir.mkdir(parents=True, exist_ok=True)
    s._http_get = _stub_http({"china.txt": GOOD_V4, "china6.txt": GOOD_V6})
    s.download()
    assert s._path.read_bytes() == GOOD_V4 + GOOD_V6


# ── dataplane(11 路信号拼接)──

_GOOD_SIGNAL = "174|AS NAME|203.0.113.5|2026-12-24 00:00:00|{sig}\n"


def _dataplane_routes(bad: list, body):
    from ipdb._sources.dataplane import DataplaneSource
    routes = {}
    for sig in DataplaneSource.SIGNALS:
        routes[f"/signals/{sig}.txt"] = (
            body if sig in bad
            else _GOOD_SIGNAL.format(sig=sig).encode())
    return routes


def test_dataplane_single_signal_bad_body_partial(tmp_path):
    from ipdb._sources.dataplane import DataplaneSource
    s = DataplaneSource(data_dir=tmp_path)
    s._path.write_bytes(_OLD_FILE)
    s._http_get = _stub_http(_dataplane_routes(["sshpwauth"],
                                               BAD_BODIES["html"]))
    s.download()
    content = s._path.read_bytes()
    assert _OLD_FILE not in content   # 坏路没拼进去
    assert b"203.0.113.5" in content  # 其余路照常落盘
    assert s.last_partial_failure == ["sshpwauth"]
    assert "no entries parsed" in s.last_partial_errors["sshpwauth"]


def test_dataplane_all_signals_bad_body_no_write(tmp_path):
    from ipdb._sources.dataplane import DataplaneSource
    for label, body in BAD_BODIES.items():
        s = DataplaneSource(data_dir=tmp_path)
        s._path.write_bytes(_OLD_FILE)
        s._http_get = _stub_http(
            _dataplane_routes(list(DataplaneSource.SIGNALS), body))
        # 空体撞既有「empty response」逐路判(记账后全挂走旧文案),同为失败。
        with pytest.raises(RuntimeError,
                           match="no entries parsed|all signals failed"):
            s.download()
        assert s._path.read_bytes() == _OLD_FILE, label


def test_dataplane_all_good_still_written(tmp_path):
    from ipdb._sources.dataplane import DataplaneSource
    s = DataplaneSource(data_dir=tmp_path)
    s._http_get = _stub_http(_dataplane_routes([], b""))
    s.download()
    assert b"203.0.113.5" in s._path.read_bytes()


# ── cdn_edges(4 路拼接)──

def _cdn_routes(bad: list, body):
    routes = {
        "ip-ranges.json": json.dumps({
            "prefixes": [{"ip_prefix": "203.0.113.0/24",
                          "service": "CLOUDFRONT"}],
            "ipv6_prefixes": [],
        }).encode(),
        "ips-v4": GOOD_V4,
        "ips-v6": GOOD_V6,
        "public-ip-list": json.dumps({
            "addresses": ["203.0.113.0/24"], "ipv6_addresses": [],
        }).encode(),
    }
    for key in bad:
        routes[key] = body
    return routes


# cloudflare 路解析是逐行松扫(带冒号行即收),download 在解析后再过
# 一道 ip_network 语义闸(re-1967 P1),含冒号 HTML 照样判这一路失败,
# 垃圾行不进文件;无冒号体留作纯形态护栏用例。
_HTML_NO_COLON = b"<html><body>service unavailable</body></html>\n"


@pytest.mark.parametrize("bad_route", [
    "ip-ranges.json", "ips-v4", "ips-v6", "public-ip-list"])
def test_cdn_edges_single_route_bad_body_partial(tmp_path, bad_route):
    from ipdb._sources.cdn_edges import CdnEdgesSource
    s = CdnEdgesSource(data_dir=tmp_path)
    s._path.write_bytes(_OLD_FILE)
    s._http_get = _stub_http(_cdn_routes([bad_route], BAD_BODIES["html"]))
    s.download()
    content = s._path.read_bytes()
    assert _OLD_FILE not in content
    assert b"203.0.113" in content
    assert b"<" not in content   # 含冒号 HTML 垃圾行不进文件(re-1967 P1)
    assert s.last_partial_failure == [bad_route]
    if bad_route.startswith("ips-"):
        # json 两路坏体走 json.loads 炸路径,文案是解析错误尾摘。
        assert "no entries parsed" in s.last_partial_errors[bad_route]


def test_cdn_edges_all_routes_bad_body_no_write(tmp_path):
    # 含冒号 HTML 也进矩阵(re-1967 P1):cloudflare 路解析后过
    # ip_network 语义闸,垃圾行 0 条合法 CIDR = 这一路失败;
    # json 两路坏体走 json.loads 炸路径,同样整次失败。
    from ipdb._sources.cdn_edges import CdnEdgesSource
    bodies = {**BAD_BODIES, "html_no_colon": _HTML_NO_COLON}
    for label, body in bodies.items():
        s = CdnEdgesSource(data_dir=tmp_path)
        s._path.write_bytes(_OLD_FILE)
        s._http_get = _stub_http(
            _cdn_routes(["ip-ranges.json", "ips-v4", "ips-v6",
                         "public-ip-list"], body))
        with pytest.raises(RuntimeError):
            s.download()
        assert s._path.read_bytes() == _OLD_FILE, label


def test_cdn_edges_all_routes_zero_parseable_no_entries_message(tmp_path):
    """全部路 200-OK 但零可解析条目(S2 总地板):整次失败、文案带
    no entries parsed、旧文件字节不动。"""
    from ipdb._sources.cdn_edges import CdnEdgesSource
    s = CdnEdgesSource(data_dir=tmp_path)
    s._path.write_bytes(_OLD_FILE)
    s._http_get = _stub_http(_cdn_routes(
        ["ip-ranges.json", "ips-v4", "ips-v6", "public-ip-list"],
        _HTML_NO_COLON))
    # aws/fastly 是 JSON 路:给零条目的合法 JSON;cloudflare 给无冒号 HTML。
    routes = _cdn_routes(["ips-v4", "ips-v6"], _HTML_NO_COLON)
    routes["ip-ranges.json"] = json.dumps(
        {"prefixes": [], "ipv6_prefixes": []}).encode()
    routes["public-ip-list"] = json.dumps(
        {"addresses": [], "ipv6_addresses": []}).encode()
    s._http_get = _stub_http(routes)
    with pytest.raises(RuntimeError, match="no entries parsed"):
        s.download()
    assert s._path.read_bytes() == _OLD_FILE


def test_cdn_edges_all_good_still_written(tmp_path):
    from ipdb._sources.cdn_edges import CdnEdgesSource
    s = CdnEdgesSource(data_dir=tmp_path)
    s._http_get = _stub_http(_cdn_routes([], b""))
    s.download()
    content = s._path.read_text()
    assert "203.0.113.0/24,CloudFront" in content
    assert "203.0.113.0/24,Cloudflare" in content
    assert "2001:db8::/32,Cloudflare" in content
    assert "203.0.113.0/24,Fastly" in content


# ── scanner_ranges(66 MISP + xpanse)──

def _scanner_routes(bad: list, body):
    from ipdb._sources.scanner_ranges import _FEEDS
    routes = {}
    for name, url, _vendor, fmt in _FEEDS:
        if fmt == "misp":
            routes[url] = (
                body if name in bad
                else json.dumps({"list": [f"203.0.{len(routes) % 250}.0/24"]}).encode())
        else:
            routes[url] = (body if "xpanse" in bad
                           else b"feed page <td>203.0.114.0/24</td>\n")
    return routes


def test_scanner_ranges_single_misp_bad_body_partial(tmp_path):
    from ipdb._sources.scanner_ranges import ScannerRangesSource, _FEEDS
    victim = _FEEDS[0][0]
    s = ScannerRangesSource(data_dir=tmp_path)
    s._path.write_bytes(_OLD_FILE)
    routes = _scanner_routes([victim], BAD_BODIES["semi_comment"])
    # 零条目路用合法 JSON 空列表(零条目 = 失败的钉子路径);纯注释体
    # 走 json 坏体路径,同样是这一路失败,单独断言在下方。
    routes[_FEEDS[0][1]] = json.dumps({"list": []}).encode()
    s._http_get = _stub_http(routes)
    s.download()
    content = s._path.read_bytes()
    assert _OLD_FILE not in content
    assert b"203.0.114.0/24" in content   # xpanse 路照常落盘
    assert b"203.0.1.0/24" in content     # 其余 MISP 路照常落盘
    assert s.last_partial_failure == [victim]
    assert "no entries parsed" in s.last_partial_errors[victim]


def test_scanner_ranges_single_misp_comment_body_partial(tmp_path):
    """纯注释体(非 JSON)= 这一路抓取失败,同样记 partial。"""
    from ipdb._sources.scanner_ranges import ScannerRangesSource, _FEEDS
    victim = _FEEDS[1][0]
    s = ScannerRangesSource(data_dir=tmp_path)
    s._http_get = _stub_http(_scanner_routes(
        [victim], BAD_BODIES["hash_comment"]))
    s.download()
    assert s.last_partial_failure == [victim]
    assert b"203.0.114.0/24" in s._path.read_bytes()


def test_scanner_ranges_all_misp_bad_xpanse_good(tmp_path):
    """66 条 MISP 全零条目 = 全部记 partial;xpanse 有条目 → 整源仍落盘。"""
    from ipdb._sources.scanner_ranges import ScannerRangesSource
    s = ScannerRangesSource(data_dir=tmp_path)
    s._path.write_bytes(_OLD_FILE)
    s._http_get = _stub_http(_scanner_routes(
        [name for name, _u, _v, fmt in
         __import__("ipdb._sources.scanner_ranges", fromlist=["_FEEDS"])
         ._FEEDS if fmt == "misp"], BAD_BODIES["hash_comment"]))
    s.download()
    content = s._path.read_bytes()
    assert b"203.0.114.0/24" in content
    assert b"203.0.113" not in content   # 66 条 MISP 一行都没拼进去
    assert len(s.last_partial_failure) == 66


def test_scanner_ranges_xpanse_zero_cidr_still_raises(tmp_path):
    """xpanse 零命中炸响是既有整次失败语义,本票不改。"""
    from ipdb._sources.scanner_ranges import ScannerRangesSource
    s = ScannerRangesSource(data_dir=tmp_path)
    s._path.write_bytes(_OLD_FILE)
    routes = _scanner_routes([], b"")
    for name, url, _v, fmt in __import__(
            "ipdb._sources.scanner_ranges", fromlist=["_FEEDS"])._FEEDS:
        routes[url] = (BAD_BODIES["html"] if fmt != "misp"
                       else json.dumps({"list": ["203.0.113.0/24"]}).encode())
    s._http_get = _stub_http(routes)
    with pytest.raises(ValueError, match="0 CIDR"):
        s.download()
    assert s._path.read_bytes() == _OLD_FILE


def test_scanner_ranges_all_good_still_written(tmp_path):
    from ipdb._sources.scanner_ranges import ScannerRangesSource
    s = ScannerRangesSource(data_dir=tmp_path)
    s._http_get = _stub_http(_scanner_routes([], b""))
    s.download()
    content = s._path.read_text()
    assert "203.0.114.0/24" in content
    assert s.last_partial_failure == []


# ── cn_isp(10 路目录型)──

def test_cn_isp_single_feed_bad_body_partial(tmp_path, monkeypatch):
    import ipdb._sources.cn_isp as mod
    first = next(iter(mod._ISP_FILES))
    s = mod.ChineseISPSource(data_dir=tmp_path)
    for name in mod._ISP_FILES:
        (s._isp_dir / f"{name}.txt").parent.mkdir(parents=True,
                                                  exist_ok=True)
        (s._isp_dir / f"{name}.txt").write_bytes(_OLD_FILE)

    def fake_download_file(url, dest, token=None, headers=None, **kw):
        body = BAD_BODIES["html"] if first in str(url) else GOOD_V4
        with open(dest, "wb") as f:
            f.write(body)

    monkeypatch.setattr(mod, "download_file", fake_download_file)
    s.download()
    assert (s._isp_dir / f"{first}.txt").read_bytes() == _OLD_FILE
    assert s.last_partial_failure == [first]
    assert "no entries parsed" in s.last_partial_errors[first]
    assert (s._isp_dir /
            f"{next(n for n in mod._ISP_FILES if n != first)}.txt"
            ).read_bytes() == GOOD_V4


def test_cn_isp_all_feeds_bad_body_no_write(tmp_path, monkeypatch):
    import ipdb._sources.cn_isp as mod
    for label, body in BAD_BODIES.items():
        s = mod.ChineseISPSource(data_dir=tmp_path)
        s._isp_dir.mkdir(parents=True, exist_ok=True)
        for name in mod._ISP_FILES:
            (s._isp_dir / f"{name}.txt").write_bytes(_OLD_FILE)
        monkeypatch.setattr(mod, "download_file", _fake_download_file(body))
        # 空体被既有空判先行记账,全挂走旧文案,同为失败。
        with pytest.raises(RuntimeError,
                           match="no entries parsed|all CN ISP files"):
            s.download()
        for name in mod._ISP_FILES:
            assert (s._isp_dir /
                    f"{name}.txt").read_bytes() == _OLD_FILE, (label, name)


def test_cn_isp_all_good_still_written(tmp_path, monkeypatch):
    import ipdb._sources.cn_isp as mod
    s = mod.ChineseISPSource(data_dir=tmp_path)
    monkeypatch.setattr(mod, "download_file", _fake_download_file(GOOD_V4))
    s.download()
    assert s.last_partial_failure == []
    for name in mod._ISP_FILES:
        assert (s._isp_dir /
                f"{name}.txt").read_bytes() == GOOD_V4


# ── 3. 真文件回喂(镜像里有的源;成功路径改前改后字节相同)──

# 生产数据只读快照(untracked 本地件,CI 两处都没有 → skip)。
# 缺省对齐 test_comment_only_guard 的写法(re-1967 P3-8),不写死本机
# 绝对路径。
REPO_ROOT = Path(__file__).resolve().parents[3]
_PROD_DIR = os.environ.get(
    "IPRADAR_1931_PROD_DIR",
    str(REPO_ROOT / ".eval-prod-data"))   # 旧目录名 fresh-20261224 已废(#1929)


def _prod(name: str):
    p = os.path.join(_PROD_DIR, name)
    if not os.path.exists(p):
        pytest.skip(f"mirror file missing: {p}")
    return open(p, "rb").read()


@pytest.mark.real_mirror
def test_replay_dshield_real_file(tmp_path):
    from ipdb._sources.dshield import DshieldSource
    data = _prod("dshield.txt")
    s = DshieldSource(data_dir=tmp_path)
    s._http_get = _stub_http({"block.txt": data})
    s.download()
    assert s._path.read_bytes() == data


@pytest.mark.real_mirror
def test_replay_stopforumspam_real_file(tmp_path, monkeypatch):
    import ipdb._sources.stopforumspam as mod
    data = _prod("stopforumspam.csv")
    monkeypatch.setattr(mod, "download_file", _fake_download_file(data))
    s = mod.StopForumSpamSource(data_dir=tmp_path)
    s.download()
    assert s._path.read_bytes() == data


@pytest.mark.real_mirror
def test_replay_cn_isp_real_files(tmp_path, monkeypatch):
    import ipdb._sources.cn_isp as mod
    real = {}
    for name in mod._ISP_FILES:
        real[name] = _prod(f"isp/{name}.txt")

    def fake_download_file(url, dest, token=None, headers=None, **kw):
        for name, body in real.items():
            if name in str(url):
                with open(dest, "wb") as f:
                    f.write(body)
                return
        raise AssertionError(f"unexpected url {url}")

    monkeypatch.setattr(mod, "download_file", fake_download_file)
    s = mod.ChineseISPSource(data_dir=tmp_path)
    s.download()
    assert s.last_partial_failure == []
    for name, body in real.items():
        assert (s._isp_dir / f"{name}.txt").read_bytes() == body


@pytest.mark.real_mirror
def test_replay_gaoyifan_real_file(tmp_path):
    """镜像合并件按「行内含冒号 = v6」拆回两路真文件回喂,重组后与镜像
    字节相同(2026-12-24 本机核过:86,816 字节逐位复原)。"""
    from ipdb._sources.gaoyifan_china_operator_ip import (
        GaoyifanChinaOperatorIPSource)
    data = _prod("gaoyifan_china_operator_ip.txt")
    lines = [l for l in data.split(b"\n") if l]
    v4 = b"\n".join(l for l in lines if b":" not in l) + b"\n"
    v6 = b"\n".join(l for l in lines if b":" in l) + b"\n"
    assert v4 + v6 == data, "镜像拆路重组不复原,回喂前提不成立"
    s = GaoyifanChinaOperatorIPSource(data_dir=tmp_path)
    s._data_dir.mkdir(parents=True, exist_ok=True)
    s._http_get = _stub_http({"china.txt": v4, "china6.txt": v6})
    s.download()
    assert s._path.read_bytes() == data


# scanner_ranges 合并件 (cidr,厂商名) 可按厂商分组重组逐路回喂
# (re-1967 P2:厂商名与 66 张表一一对应;只有 CIRCL 对应两张表,拆
# 不开,整块归第一张,第二张空表被记 partial —— 回喂前提的已知代价,
# 落盘字节不受影响)。dataplane 按「# Dataplane.org」段头切分;cdn
# 按 provider + v4/v6 分族重组四路。三源都先断言重组 == 镜像字节
# 自证前提(gaoyifan 用例同款),回喂后落盘 == 镜像字节。

def _replay_scanner_routes(data: bytes):
    from ipdb._sources.scanner_ranges import _FEEDS, _MISP_LISTS
    groups = {}
    for line in data.decode("utf-8").splitlines():
        if not line:
            continue
        cidr, vendor = line.split(",", 1)
        groups.setdefault(vendor, []).append(cidr)
    routes = {}
    circl_done = False
    for name, url, vendor, fmt in _FEEDS:
        if fmt == "misp":
            cids = groups.get(vendor, [])
            if vendor == "CIRCL":
                # CIRCL 两表拆不开:整块归第一张,第二张空表 ——
                # 回喂前提的已知代价,落盘字节不受影响。
                cids = [] if circl_done else cids
                circl_done = True
            else:
                assert cids, f"{name}: 重组出空表({vendor!r} 无行)"
            routes[url] = json.dumps({"list": cids}).encode()
        else:
            routes[url] = ("\n".join(groups.get(vendor, [])) + "\n").encode()
    return routes, [n for n, _u, v, f in _FEEDS
                    if f == "misp" and v == "CIRCL"][-1]


@pytest.mark.real_mirror
def test_replay_scanner_ranges_real_file(tmp_path):
    from ipdb._sources.scanner_ranges import ScannerRangesSource, _MISP_LISTS
    data = _prod("scanner_ranges.csv")
    routes, circl_ssh = _replay_scanner_routes(data)
    s = ScannerRangesSource(data_dir=tmp_path)
    s._http_get = _stub_http(routes)
    s.download()
    assert s._path.read_bytes() == data
    # CIRCL 两表拆不开的已知代价:第二张空表记 partial,其余路干净。
    assert s.last_partial_failure == [circl_ssh]
    assert "no entries parsed" in s.last_partial_errors[circl_ssh]


def _replay_cdn_routes(data: bytes):
    groups = {}
    for line in data.decode("utf-8").splitlines():
        if not line:
            continue
        cidr, provider = line.split(",", 1)
        groups.setdefault(provider, []).append(cidr)
    def _fam(cs):
        return [c for c in cs if ":" not in c], [c for c in cs if ":" in c]
    cf4, cf6 = _fam(groups["CloudFront"])
    cl4, cl6 = _fam(groups["Cloudflare"])
    fl4, fl6 = _fam(groups["Fastly"])
    return {
        # aws 的列表元素是带 service 键的对象(解析按 p.get("ip_prefix") 取)。
        "ip-ranges.json": json.dumps({
            "prefixes": [{"ip_prefix": c, "service": "CLOUDFRONT"} for c in cf4],
            "ipv6_prefixes": [{"ipv6_prefix": c, "service": "CLOUDFRONT"}
                              for c in cf6]}).encode(),
        "ips-v4": ("\n".join(cl4) + "\n").encode(),
        "ips-v6": ("\n".join(cl6) + "\n").encode(),
        "public-ip-list": json.dumps({
            "addresses": fl4, "ipv6_addresses": fl6}).encode(),
    }


@pytest.mark.real_mirror
def test_replay_cdn_edges_real_file(tmp_path):
    from ipdb._sources.cdn_edges import CdnEdgesSource
    data = _prod("cdn_edges.csv")
    routes = _replay_cdn_routes(data)
    s = CdnEdgesSource(data_dir=tmp_path)
    s._http_get = _stub_http(routes)
    s.download()
    assert s._path.read_bytes() == data
    assert s.last_partial_failure == []


@pytest.mark.real_mirror
def test_replay_dataplane_real_file(tmp_path):
    """join 件 = 11 路原始响应 b"\n".join 拼接,按「# Dataplane.org -
    for operators」段头反拆;重组 == 镜像先自证前提。"""
    from ipdb._sources.dataplane import DataplaneSource
    data = _prod("dataplane.txt")
    marker = b"# Dataplane.org - for operators"
    starts = [0]
    pos = data.find(marker)
    assert pos == 0, "镜像未以段头开头,拆路前提不成立"
    while pos != -1:
        starts.append(pos)
        pos = data.find(marker, pos + 1)
    parts = [data[starts[i]:(starts[i + 1] - 1 if i + 1 < len(starts)
                                      else len(data))]
             for i in range(1, len(starts))]
    assert len(parts) == len(DataplaneSource.SIGNALS)
    assert b"\n".join(parts) == data, "镜像拆路重组不复原,回喂前提不成立"
    s = DataplaneSource(data_dir=tmp_path)
    s._http_get = _stub_http(dict(zip(DataplaneSource.SIGNALS.values(),
                                      parts)))
    s.download()
    assert s._path.read_bytes() == data
    assert s.last_partial_failure == []
