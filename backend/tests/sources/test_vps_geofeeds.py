"""vps_geofeeds — 20 家 VPS 商家官方自报 geofeed 融合源(票 #829/#830;#879 移除 InterServer)。

fixture 中间文件逐字镜像 2026-12-04 实抓首行(docs/research/
2026-12-04-vps-provider-sources/selfprefix-files/),rebuild → query
round-trip 钉住:冻结 Evidence 形状(service="vps"、无 is_hosting、
verdict="" 弃权、r=0.90)、商家名与 vps_providers._PROVIDERS 字面一致、
回声守卫(与 cloud_ranges 家名/URL 双网)、download 部分容忍/全挂 raise/
内容守卫 ≥10 行、缺家 harvest 跳过、health 逐家新鲜度、registry 层
AssetStatement(Contabo 命中双源同 native_type;QuickPacket 文件里的
VirMach 前缀归发布方)。

打桩纪律(#557 计数门 191 精确相等棘轮):全文件不新增任何私名 patch
——HTTP 桩**复用** test_cloud_ranges.py 的 http_routes fixture(import
进本模块命名空间,pytest 由此识别;单点 Source._http_get 装载,按 URL
路由,缺键 = 传输层 raise)。
"""
from pathlib import Path

import pytest

from ipdb._evidence import Evidence
from ipdb._source_base import Source
from ipdb._sources._download import CancelToken, CancelledError
from ipdb._types import AssetStatement
from ipdb._sources.cloud_ranges import _FEEDS as _CLOUD_FEEDS
# 共享 HTTP 桩(fixture 经 import 进本模块命名空间,pytest 由此识别;
# 见模块 docstring 的 #557 打桩纪律)
from tests.sources.test_cloud_ranges import http_routes  # noqa: F401
from ipdb._sources.vps_providers import _PROVIDERS, VpsProvidersSource
from ipdb._sources.vps_geofeeds import (
    _FEEDS,
    _MIN_ROWS,
    _validate_feed,
    VpsGeofeedsSource,
)

_DIR = "vps_geofeeds"

# 逐字镜像 2026-12-04 实抓行(含注释头形态:BlueVPS RFC8805 声明、
# Enzu Last Updated、xTom 日期+commit、Kamatera 列名头+城市注释);
# v4/v6 双族都在(Contabo 首行即 v6、AEZA v6 混排、WebHorizon/QuickPacket 带 v6)
_SAMPLES = {
    "Contabo": (
        "2400:d321::/32,IN,IN-MH,Mumbai,400710\n"
        "13.140.56.0/23,IN,IN-MH,Mumbai,400710\n"
    ),
    "BlueVPS": (
        "# Geofeed, last updated: 2026-10-24T06:11:33Z\n"
        "# Self-published geofeed as defined in datatracker.ietf.org/doc/html/rfc8805\n"
        "185.123.53.0/24,EE,EE-37,Tallinn,\n"
        "193.109.120.0/24,EE,EE-37,Tallinn,\n"
    ),
    "HostHatch": (
        "# Geofeed for HostHatch AS63473 (RFC 8805)\n"
        "# Last updated: 2026-11-30\n"
        "31.56.62.0/24,HK,,Hong Kong,\n"
        "31.56.232.0/24,GB,GB-ENG,London,\n"
    ),
    "WebHorizon": (
        "# Geofeeds File for WebHorizon IT Broadband Limited IP Address Space\n"
        "# NORWAY\n"
        "194.5.98.0/24,NO,NO-03,Sandefjord,3201\n"
        "2a05:dfc1:4000::/40,NO,NO-03,Sandefjord,3201\n"
    ),
    "HostDare": (
        "103.79.76.0/24,US,US-CA,Los Angeles,90017\n"
        "185.186.146.0/23,US,US-CA,Los Angeles,90017\n"
    ),
    "AdvinServers": (
        "# prefix,country_code,region_code,city\n"
        "45.61.161.0/24,DE,DE-BY,Nuremberg\n"
        "146.19.215.0/24,DE,DE-BY,Nuremberg\n"
    ),
    "DMIT": (
        "131.143.180.0/22,US,US-CA,Los Angeles,90017,\n"
        "45.59.184.0/24,US,US-CA,Los Angeles,90017,\n"
    ),
    # 第二行 = 上游客户 VirMach 的前缀段(RIPE inetnum geofeed 属性指向
    # QuickPacket;185.214.241.7 落此段)——行归发布方,不推断
    "QuickPacket": (
        "2605:a880::/48,US,US-VA,Ashburn,\n"
        "185.214.240.0/23,US,US-CA,Los Angeles,\n"
    ),
    "Enzu": (
        "# Company: Enzu Inc\n"
        "# Last Updated: 2026-12-04 00:01:48\n"
        "107.149.53.0/24,US,US-IL,Chicago,60607\n"
        "107.163.160.0/24,US,US-CA,Redondo Beach,90278\n"
    ),
    "AEZA": (
        "5.182.86.0/24,NL,NL-NH,AMSTERDAM,\n"
        "2a01:e5c0::/36,RU,RU-MOW,MOSCOW,\n"
    ),
    "xTom": (
        "# xTom geofeed | 2026-12-04 06:29:55 UTC | commit f92bb54\n"
        "#Singapore (last update: 2026-12-01, last run: 2026-12-04)\n"
        "45.14.70.0/24,SG,SG-01,Singapore,,\n"
        "45.14.105.0/24,SG,SG-01,Singapore,,\n"
    ),
    "Kamatera": (
        "# ip_prefix,country_code,region,city,postal_code\n"
        "# Amsterdam - NL\n"
        "5.180.180.0/24,NL,,Amsterdam,1098 XH\n"
        "5.180.181.0/24,NL,,Amsterdam,1098 XH\n"
    ),
    # 第二批 8 家(#830,2026-12-04 证据原件 selfprefix-files/ 逐字);
    # Limestone 全文引号 CSV(geofeed_cidr 剥引号容错,同票修)、
    # UpCloud 的 ##AU-SYD1## 分区注释头(# 开头)自然滤。
    "Hetzner": (
        "2.28.0.0/19,DE,DE-SN,Falkenstein,\n"
        "2.28.48.0/20,DE,DE-BY,Nuremberg,\n"
    ),
    "FlokiNET": (
        "37.156.68.0/24,IS,IS-1,Reykjavík,\n"
        "37.228.128.0/24,RO,RO-B,Bucharest,\n"
    ),
    "UpCloud": (
        "95.111.216.0/21,AU,AU-NSW,Sydney,\n"
        "2a04:3546:8000:1000::/64,AU,AU-NSW,Sydney,\n"
    ),
    "Limestone Networks": (
        "\"216.245.192.0/19\",\"US\",\"US-TX\",\"Dallas\",\"\"\n"
        "\"64.31.0.0/18\",\"US\",\"US-TX\",\"Dallas\",\"\"\n"
    ),
    "IT7": (
        "162.211.224.0/22,US,US-CA,Los Angeles,90017\n"
        "2607:8700:2200::/48,US,US-NY,New York,10013\n"
    ),
    "Namecheap": (
        "162.0.217.0/24,NL,NL-NH,Amsterdam,\n"
        "198.177.120.0/24,NL,NL-NH,Amsterdam,\n"
    ),
    "Spartan Host": (
        "45.43.30.0/24,US,US-WA,Seattle,98168\n"
        "104.194.219.0/24,US,US-TX,Dallas,75247\n"
        # 逐字原件第 3 行:大写十六进制 v6(归一化归到小写 2607:f8f8:1f00::/44)
        "2607:F8F8:1F00::/44,US,US-WA,Seattle,98168\n"
    ),
    "HostEONS": (
        "66.225.226.0/24,US,US-CA,Los Angeles,\n"
        "66.225.227.0/24,US,US-CA,Los Angeles,\n"
    ),
}

_BY_VENDOR = {entry[0]: entry for entry in _FEEDS}
_FILE_OF = {entry[0]: entry[2] for entry in _FEEDS}
_URL_OF = {entry[0]: entry[1] for entry in _FEEDS}

# 每家一个样本查询点(v4 或 v6,落样本首行段内)
_PROBE = {
    "Contabo": "2400:d321::9",
    "BlueVPS": "185.123.53.7",
    "HostHatch": "31.56.62.7",
    "WebHorizon": "194.5.98.7",
    "HostDare": "103.79.76.7",
    "AdvinServers": "45.61.161.7",
    "DMIT": "45.59.184.7",
    "QuickPacket": "2605:a880::9",
    "Enzu": "107.149.53.7",
    "AEZA": "2a01:e5c0::9",
    "xTom": "45.14.70.7",
    "Kamatera": "5.180.180.7",
    "Hetzner": "2.28.0.7",
    "FlokiNET": "37.156.68.7",
    "UpCloud": "95.111.216.7",
    "Limestone Networks": "216.245.192.7",
    "IT7": "162.211.224.7",
    "Namecheap": "162.0.217.7",
    "Spartan Host": "45.43.30.7",
    "HostEONS": "66.225.226.7",
}


def _write_all(tmp_path: Path, vendors=None) -> None:
    d = tmp_path / _DIR
    d.mkdir(parents=True, exist_ok=True)
    for vendor, text in _SAMPLES.items():
        if vendors is not None and vendor not in vendors:
            continue
        (d / _FILE_OF[vendor]).write_text(text)


def _expected_v4_rows() -> int:
    # rebuild 返回值 = v4 族 CIDR 数(v6 入并行族不计,cloud_ranges 同口径);
    # 每家 2 行(第一批)/2–3 行(第二批,#830 修批 S-3 给 Spartan Host 补
    # 大写十六进制 v6 原件行后为 3 行),其中 Contabo/WebHorizon/QuickPacket/
    # AEZA/UpCloud/IT7/Spartan Host 各 1 行 v6。
    return sum(1 for text in _SAMPLES.values()
               for line in text.splitlines()
               if line and not line.startswith("#") and ":" not in line)


def _build(tmp_path: Path) -> VpsGeofeedsSource:
    _write_all(tmp_path)
    s = VpsGeofeedsSource(data_dir=tmp_path)
    assert s.rebuild() == _expected_v4_rows()   # v4 行全入;v6 行同轮入并行族
    return s


def _body_with_enough_rows(vendor: str) -> bytes:
    """download 用响应体:样本行 + 补足到 ≥ _MIN_ROWS 行合法 CIDR
    (守卫门槛按本源体量,download 全绿路径必须过守卫)。"""
    extra = "".join(
        f"203.0.{i}.0/24,US,,,\n" for i in range(100, 100 + _MIN_ROWS)
    )
    return (_SAMPLES[vendor] + extra).encode("utf-8")


# ── 1. 数据面:harvest / query round-trip ──────────────────────────

def test_harvest_real_samples_per_vendor(tmp_path: Path):
    """20 家逐字实抓样本 → harvest 每家恰好出自己那两行 CIDR(含 v6)。"""
    got: dict[str, set[str]] = {}
    for cidr, ev in _build(tmp_path).harvest():
        got.setdefault(ev.native_types["service"], set()).add(cidr)
    assert set(got) == set(_SAMPLES)
    assert got["Contabo"] == {"2400:d321::/32", "13.140.56.0/23"}
    assert got["AEZA"] == {"5.182.86.0/24", "2a01:e5c0::/36"}
    assert got["QuickPacket"] == {"2605:a880::/48", "185.214.240.0/23"}
    assert got["BlueVPS"] == {"185.123.53.0/24", "193.109.120.0/24"}
    assert got["Kamatera"] == {"5.180.180.0/24", "5.180.181.0/24"}
    assert got["WebHorizon"] == {"194.5.98.0/24", "2a05:dfc1:4000::/40"}
    assert got["Limestone Networks"] == {"216.245.192.0/19", "64.31.0.0/18"}
    # 第二批 8 家逐 CIDR 集合断言(#830 修批 S-3 对称性:每家都钉,不只钉
    # 「有行」+探针;Limestone 在上,其余 7 家补齐)
    assert got["Hetzner"] == {"2.28.0.0/19", "2.28.48.0/20"}
    assert got["FlokiNET"] == {"37.156.68.0/24", "37.228.128.0/24"}
    assert got["UpCloud"] == {"95.111.216.0/21", "2a04:3546:8000:1000::/64"}
    assert got["IT7"] == {"162.211.224.0/22", "2607:8700:2200::/48"}
    assert got["Namecheap"] == {"162.0.217.0/24", "198.177.120.0/24"}
    # 大写十六进制 v6 行经归一化进小写集合
    assert got["Spartan Host"] == {
        "45.43.30.0/24", "104.194.219.0/24", "2607:f8f8:1f00::/44"}
    assert got["HostEONS"] == {"66.225.226.0/24", "66.225.227.0/24"}


def test_evidence_shape_frozen(tmp_path: Path):
    """冻结 Evidence 形状(#824 同口径):service="vps"、不发 is_hosting、
    verdict="" 弃权拼写、r=0.90;query 侧是它的落库投影。"""
    s = _build(tmp_path)
    rec = s.query(_PROBE["Contabo"])[0]
    assert rec["service"] == "vps"
    assert "is_hosting" not in rec            # 只提示不评分:不产机房位
    assert rec["verdict"] == ""               # 弃权拼写(R17A-1)
    assert rec["_native_types"] == {"service": "Contabo"}
    assert rec["reliability"] == 0.90
    by_vendor = {}
    for cidr, ev in VpsGeofeedsSource(data_dir=tmp_path).harvest():
        by_vendor[ev.native_types["service"]] = ev
    assert by_vendor["Contabo"] == Evidence(
        service="vps",
        native_types={"service": "Contabo"},
        verdict="",
        reliability=0.90,
    )


def test_query_round_trip_all_vendors(tmp_path: Path):
    """每家样本段内任一 IP → 查回自己(v4/v6 双族都走并行族)。"""
    s = _build(tmp_path)
    for vendor, probe in _PROBE.items():
        recs = s.query(probe)
        assert recs, f"{vendor} 段内 {probe} miss"
        assert recs[0]["_native_types"] == {"service": vendor}
    assert s.query("203.0.115.1") == {}       # fixture 外公网 v4 miss


def test_rebuild_tolerates_missing_vendor_file(tmp_path: Path):
    """单家缺中间文件:rebuild 照常(harvest 跳过不炸,cloud_ranges 同式)。"""
    _write_all(tmp_path, vendors={"Contabo", "QuickPacket"})
    s = VpsGeofeedsSource(data_dir=tmp_path)
    assert s.rebuild() == 2
    assert s.query(_PROBE["Contabo"])[0]["_native_types"] == {"service": "Contabo"}
    assert s.query(_PROBE["DMIT"]) == {}      # 缺的那家 miss


# ── 2. 运维面:download 部分容忍 / 内容守卫 / 全挂 raise ───────────

def test_download_full_green_writes_all(tmp_path: Path, http_routes):
    """全绿:20 家文件全落地,scratch 清干净,last_partial_failure 空。"""
    routes = http_routes
    for vendor, (_p, url, _f, _a) in _BY_VENDOR.items():
        routes[url] = _body_with_enough_rows(vendor)
    s = VpsGeofeedsSource(data_dir=tmp_path)
    s.download()
    d = tmp_path / _DIR
    assert sorted(p.name for p in d.iterdir()) == sorted(_FILE_OF.values())
    assert (d / _FILE_OF["Contabo"]).read_text().startswith("2400:d321::/32")
    assert s.last_partial_failure == []
    assert s.last_partial_errors == {}         # 全绿 = 错误尾摘也清(#880)


def test_download_html_error_page_keeps_old_file(tmp_path: Path, http_routes):
    """HTML 错误页(守卫 0 行合法 CIDR)→ 单家 raise、旧文件原样保留
    (内容+mtime 不变)、其余家照常、失败家进 last_partial_failure。"""
    d = tmp_path / _DIR
    d.mkdir(parents=True)
    victim = "DMIT"
    old = d / _FILE_OF[victim]
    old.write_text("PREVIOUS INTERMEDIATE")
    old_mtime = old.stat().st_mtime_ns
    for vendor, (_p, url, _f, _a) in _BY_VENDOR.items():
        http_routes[url] = (
            b"<html><body>502 Bad Gateway</body></html>"
            if vendor == victim else _body_with_enough_rows(vendor))
    s = VpsGeofeedsSource(data_dir=tmp_path)
    s.download()
    assert old.read_bytes() == b"PREVIOUS INTERMEDIATE"
    assert old.stat().st_mtime_ns == old_mtime
    assert s.last_partial_failure == [victim]
    # #880:错误尾摘随家名记录(空白折叠 + 截 200,告警/探测器消费面)
    tail = s.last_partial_errors[victim]
    assert tail and tail == " ".join(tail.split()) and len(tail) <= 200
    assert "likely an error" in tail           # 守卫 raise 的错误文本在尾摘里
    assert set(s.last_partial_errors) == {victim}
    assert not list(d.glob("*.dl"))           # scratch 清干净
    # 其余家照常落地
    assert (d / _FILE_OF["Contabo"]).exists()


def test_download_below_min_rows_rejected(tmp_path: Path, http_routes):
    """合法 CIDR 行 < _MIN_ROWS(9 行):守卫拒 → 单家失败路径,旧文件保留。"""
    d = tmp_path / _DIR
    d.mkdir(parents=True)
    victim = "Enzu"
    old = d / _FILE_OF[victim]
    old.write_text("PREVIOUS INTERMEDIATE")
    rows = "".join(f"198.51.{i}.0/24,US,,,\n" for i in range(_MIN_ROWS - 1))
    for vendor, (_p, url, _f, _a) in _BY_VENDOR.items():
        http_routes[url] = rows.encode("utf-8") if vendor == victim \
            else _body_with_enough_rows(vendor)
    s = VpsGeofeedsSource(data_dir=tmp_path)
    s.download()
    assert old.read_bytes() == b"PREVIOUS INTERMEDIATE"
    assert s.last_partial_failure == [victim]


def test_download_pre_cancelled_no_request(tmp_path: Path, http_routes):
    """#835:预取消令牌 → CancelledError 在首次网络请求之前抛(download
    循环顶预检,cn_isp/malicious_ip 同款);传输桩零调用 = 零网络请求,
    旧中间文件原样(mtime 不变),scratch 不留。"""
    d = tmp_path / _DIR
    _write_all(tmp_path)
    mtimes = {p.name: p.stat().st_mtime_ns for p in d.iterdir()}
    token = CancelToken()
    token.cancel()
    s = VpsGeofeedsSource(data_dir=tmp_path)
    with pytest.raises(CancelledError):
        s.download(token=token)
    assert http_routes.calls == []                    # 桩零调用
    for name, m in mtimes.items():
        assert (d / name).stat().st_mtime_ns == m     # 中间文件未动
    assert not list(d.glob("*.dl"))


def test_download_cancel_mid_run_propagates(tmp_path: Path, http_routes):
    """#835:传输中取消(首家落地后令牌置位)→ CancelledError 原样上抛,
    不折进 failed 记账(cn_isp 同判例:折进去 = 吞取消);桩恰被调 1 次。
    变异:去掉 download 里 token=token → 此例红(本源唯一调用点,token
    到不了桩,钩子 None.cancel() 抛 AttributeError 被折进 failed,令牌
    永不取消,download 全绿返回);逐家在 fetch 内取消由下方参数化用例
    钉住(含 except CancelledError: raise 的末家吞取消面)。"""
    d = tmp_path / _DIR
    d.mkdir(parents=True)
    for vendor, (_p, url, _f, _a) in _BY_VENDOR.items():
        http_routes[url] = _body_with_enough_rows(vendor)
    token = CancelToken()
    http_routes.cancel_hook = lambda t: t.cancel()
    s = VpsGeofeedsSource(data_dir=tmp_path)
    with pytest.raises(CancelledError):
        s.download(token=token)
    assert len(http_routes.calls) == 1          # 首家成功,第二家开跑前取消
    assert s.last_partial_failure == []         # 取消不折进 failed
    assert not list(d.glob("*.dl"))


@pytest.mark.parametrize("victim", [url for _p, url, _f, _a in _FEEDS])
def test_download_cancel_inside_fetch_propagates(tmp_path, http_routes, victim):
    """#835 评审 P2-1:取消在任一家 fetch 内抛 → CancelledError 原样上抛、
    不折进 failed(20 家逐家参数化钉住;本源唯一 _http_get 调用点在
    download 体内)。变异:去掉 download 里 token=token(桩收 None,钩子
    None.cancel() 抛 AttributeError 被折进 failed,取消永不触发,download
    全绿返回)或去掉 except CancelledError: raise(末家 HostEONS 的取消
    被折进 failed,download 正常返回)→ 对应参数红。哨兵值钉「不清不写」:
    取消后 last_partial_failure 不被重写(S-1,保留上一轮语义)。"""
    d = tmp_path / _DIR
    d.mkdir(parents=True)
    for vendor, (_p, url, _f, _a) in _BY_VENDOR.items():
        http_routes[url] = _body_with_enough_rows(vendor)
    token = CancelToken()

    def hook(t):
        if http_routes.calls[-1][0] == victim:
            t.cancel()
            raise CancelledError("cancelled inside fetch")

    http_routes.cancel_hook = hook
    s = VpsGeofeedsSource(data_dir=tmp_path)
    s.last_partial_failure = [("sentinel",)]      # S-1:取消不清也不写
    with pytest.raises(CancelledError):
        s.download(token=token)
    assert s.last_partial_failure == [("sentinel",)]
    assert not list(d.glob("*.dl"))               # scratch 清干净


def test_validate_feed_guard_thresholds():
    """守卫直测:0 行(HTML 页)与恰 _MIN_ROWS-1 行都 raise;恰门槛与更多放行。"""
    html = b"<html><body>maintenance</body></html>"
    with pytest.raises(RuntimeError, match="min 10"):
        _validate_feed(html, "https://example.invalid/geofeed.csv")
    rows = "".join(f"198.51.{i}.0/24,US,,,\n" for i in range(_MIN_ROWS - 1))
    with pytest.raises(RuntimeError, match="min 10"):
        _validate_feed(rows.encode("utf-8"), "https://example.invalid/x")
    ok = rows + f"198.51.{_MIN_ROWS}.0/24,US,,,\n"
    _validate_feed(ok.encode("utf-8"), "https://example.invalid/x")  # 不 raise
    # 全引号 10 行体不 raise(Limestone 形;首列引号内带尾空格——
    # 剥引号后 .strip() 的直接证据,#830 修批 S-4:删 .strip() 此例红)
    quoted = "".join(
        f'"198.51.{i}.0/24 ","US","US-TX","Dallas",""\n'
        for i in range(1, _MIN_ROWS + 1)
    )
    _validate_feed(quoted.encode("utf-8"), "https://example.invalid/x")  # 不 raise


def test_download_all_failed_raises(tmp_path: Path, http_routes):
    """全体挂必须 raise(防空 rebuild 清库,cloud_ranges 同式);路由表空。"""
    s = VpsGeofeedsSource(data_dir=tmp_path)
    with pytest.raises(RuntimeError, match="all vps_geofeeds feeds"):
        s.download()


def test_download_records_partial_failure_signal(tmp_path: Path, http_routes):
    """last_partial_failure 三态:全绿 = 空;单家挂 = 该家名;全挂 raise
    前同样记录(scheduler backoff 信号,SA-F1)。改表即时生效。"""
    (tmp_path / _DIR).mkdir(parents=True)
    s = VpsGeofeedsSource(data_dir=tmp_path)
    assert s.last_partial_failure == []       # 初始态(尚未 download)
    for vendor, (_p, url, _f, _a) in _BY_VENDOR.items():
        http_routes[url] = _body_with_enough_rows(vendor)
    s.download()
    assert s.last_partial_failure == []
    http_routes.pop(_URL_OF["Kamatera"])      # 挖掉一家 = 传输层挂
    s.download()
    assert s.last_partial_failure == ["Kamatera"]
    # #880 修批 P2-4b:坏一轮的尾摘记录真断言(同一对象,非初始态)
    assert set(s.last_partial_errors) == {"Kamatera"}
    assert s.last_partial_errors["Kamatera"]
    http_routes[_URL_OF["Kamatera"]] = _body_with_enough_rows("Kamatera")
    s.download()                       # 坏一轮 → 好一轮(同一对象覆写)
    assert s.last_partial_failure == []
    assert s.last_partial_errors == {}   # P2-4b:全绿覆写行真钉住
    http_routes.clear()                       # 全体挂
    with pytest.raises(RuntimeError, match="all vps_geofeeds feeds"):
        s.download()
    assert s.last_partial_failure == [f[0] for f in _FEEDS]


# ── 3. 身份与回声守卫 ──────────────────────────────────────────────

def test_vendor_names_match_vps_providers():
    """与 vps_providers._PROVIDERS 重合的商家名字面相同(#824/#829 对齐:
    前端「同角色商家一致才显名」规则依赖两侧字面一致,如 Enzu 的拼写)。
    重合名单冻结断言(2026-12-04 变异核:原 if-in-then-assert-in 写法恒真,
    商家名漂移抓不住,改为冻结交集名单;#830 第二批 8 家并入,交集 12→20;
    #879 把 InterServer 从 _FEEDS 移除——403 质询从未下载成功——_PROVIDERS
    侧 ASN 19318 保留,交集 20→19)。
    HostDare 在 #824 被剔(归属靠
    推测,宁少算),不在名单内;任一侧改名/新增都须显式改这里。"""
    values = set(_PROVIDERS.values())
    overlap = {p for p, _url, _f, _a in _FEEDS if p in values}
    assert overlap == {
        "AEZA", "AdvinServers", "BlueVPS", "Contabo", "DMIT", "Enzu",
        "FlokiNET", "Hetzner", "HostEONS", "HostHatch", "IT7",
        "Kamatera", "Limestone Networks", "Namecheap",
        "QuickPacket", "Spartan Host", "UpCloud", "WebHorizon", "xTom",
    }
    # 反向钉死:HostDare 不得悄悄混进 _PROVIDERS(#824 剔除决定不回潮)
    assert "HostDare" not in values


def test_feeds_table_contract():
    """_FEEDS 四元组 = (商家名, URL, 中间文件名, ASN);商家名/文件名无重复,
    asn 非 None 时无重复(主 ASN 唯一)。#879 移除 InterServer 后 20 家。"""
    assert [f[0] for f in _FEEDS] == [
        "Contabo", "BlueVPS", "HostHatch", "WebHorizon",
        "HostDare", "AdvinServers", "DMIT", "QuickPacket", "Enzu",
        "AEZA", "xTom", "Kamatera",
        # 第二批(#830)
        "Hetzner", "FlokiNET", "UpCloud", "Limestone Networks", "IT7",
        "Namecheap", "Spartan Host", "HostEONS"]
    assert [f[2] for f in _FEEDS] == [
        "contabo.csv", "bluevps.csv", "hosthatch.csv", "webhorizon.csv",
        "hostdare.csv", "advinservers.csv", "dmit.csv",
        "quickpacket.txt", "enzu.csv", "aeza.csv", "xtom.csv", "kamatera.csv",
        "hetzner.csv", "flokinet.csv", "upcloud.csv", "limestone.csv",
        "it7.csv", "namecheap.csv", "spartanhost.csv", "hosteons.txt"]
    providers = [f[0] for f in _FEEDS]
    assert len(providers) == len(set(providers))
    filenames = [f[2] for f in _FEEDS]
    assert len(filenames) == len(set(filenames))
    asns = [f[3] for f in _FEEDS if f[3] is not None]
    assert len(asns) == len(set(asns))


def test_feeds_asn_identity_anchor():
    """ASN 身份锚(#829 修批 S-6,第 4 列):商家名已登记进 _PROVIDERS
    的条目 asn 必须非 None 且 _PROVIDERS[asn] == 商家名——堵「两侧同时
    新增同家但拼写漂移」盲区(交集棘轮交集里不会有新家,抓不住);
    不在表内的商家(HostDare 等)asn 为 None。"""
    values = set(_PROVIDERS.values())
    for vendor, _url, _f, asn in _FEEDS:
        if asn is None:
            assert vendor not in values, (
                f"{vendor} 已登记进 _PROVIDERS 但 asn 为空(S-6 防漏填)")
        else:
            assert _PROVIDERS[asn] == vendor, (
                f"{vendor} asn={asn} 指向 {_PROVIDERS.get(asn)!r},"
                "与 _PROVIDERS 登记不一致(拼写漂移)")


def test_feeds_echo_guard_vs_cloud_ranges():
    """回声守卫(宁少算,勿多算):20 个 URL 的主机名不落在 cloud_ranges
    任何一家的 URL 里,商家名不与云厂商重名——同一证据不许算两遍。"""
    cloud_urls = [f[1] if isinstance(f[1], str) else "" for f in _CLOUD_FEEDS]
    from urllib.parse import urlparse
    cloud_hosts = {urlparse(u).netloc for u in cloud_urls if u}
    for _p, url, _f, _a in _FEEDS:
        host = urlparse(url).netloc
        assert host not in cloud_hosts, f"{host} 与 cloud_ranges 同源(回声)"
        assert not any(host in u for u in cloud_urls), \
            f"{url} 与 cloud_ranges 端点重叠(回声)"
    cloud_names = {f[0] for f in _CLOUD_FEEDS}
    assert not cloud_names & {f[0] for f in _FEEDS}


# ── 4. registry 层:service AssetStatement ─────────────────────────

class _ScalarFixture:
    """lookup 装载门所需的可 loaded 源(test_asset_attributes 同款形状)。"""
    name = "ipinfo_lite"
    fields = ("country_code", "asn", "as_name", "ip_range")
    reliability = 0.95

    def query(self, ip):
        return {"country_code": "US", "asn": 51167, "as_name": "CONTABO",
                "ip_range": "13.140.56.0/23"}

    def health(self):
        from ipdb._types import SourceHealth
        return SourceHealth(name=self.name, loaded=True, record_count=1,
                            last_updated=None, is_stale=False)


def test_registry_service_statements(tmp_path):
    """票面验收(收缩到 registry 装载正门 install_sources,#555):
    Contabo 样本前缀 → attributes["service"] 同时含 vps_geofeeds 与
    vps_providers 两条 service=vps、native_type 相同的陈述(工单原话
    「同一 IP 同时看到两条」,#829 修批 S-5 把后一半也钉死);QuickPacket
    文件里 VirMach 的前缀(185.214.241.7 落 185.214.240.0/23)→
    native_type="QuickPacket"(行归发布方,不推断)。"""
    import ipdb._registry as reg

    _write_all(tmp_path)
    s = VpsGeofeedsSource(data_dir=tmp_path)
    assert s.rebuild() == _expected_v4_rows()
    vp = VpsProvidersSource(data_dir=tmp_path)
    vp.load()                                 # 表即代码,load 即持久层
    reg.install_sources([s, vp, _ScalarFixture()])
    r = reg.lookup("13.140.56.7")             # Contabo 样本段内(asn 51167 join)
    assert AssetStatement(source="vps_geofeeds", value="vps",
                          native_type="Contabo") in r.attributes["service"]
    assert AssetStatement(source="vps_providers", value="vps",
                          native_type="Contabo") in r.attributes["service"]
    r2 = reg.lookup("185.214.241.7")          # VirMach 前缀(发布方 QuickPacket)
    assert AssetStatement(source="vps_geofeeds", value="vps",
                          native_type="QuickPacket") in r2.attributes["service"]


# ── 5. health:逐家新鲜度(表查,不硬编码)─────────────────────────

def test_health_per_feed_freshness(tmp_path: Path):
    """逐家 mtime → FeedHealth(cloud_ranges 同式):fresh 家不 stale、
    超 stale_days 家 stale、任一家超期 → 源级 stale;阈值查源属性。"""
    import os
    import time

    _write_all(tmp_path)
    s = VpsGeofeedsSource(data_dir=tmp_path)
    old_file = tmp_path / _DIR / _FILE_OF["Enzu"]
    stale_at = time.time() - (s.stale_days + 1) * 86400
    os.utime(old_file, (stale_at, stale_at))
    h = s.health()
    assert [f.name for f in h.feeds] == [f[0] for f in _FEEDS]
    by_name = {f.name: f for f in h.feeds}
    assert by_name["Contabo"].is_stale is False
    assert by_name["Enzu"].is_stale is True   # 超 stale_days(+1 天)
    assert h.is_stale is True                 # 任一家超期 → 源级 stale
    assert h.last_updated is not None
    assert h.record_count == 0                # 未 load,计数面沿基类语义


def test_metadata_declared():
    """类属性钉死值;registry 元数据从 class attr 派生(_registry.py 禁改)。"""
    s = VpsGeofeedsSource.__new__(VpsGeofeedsSource)
    assert s.name == "vps_geofeeds"
    assert s.category == "asset"
    assert s.filename == "vps_geofeeds"     # 目录形态(cloud_ranges 同式)
    assert s.fields == ("service",)
    assert s.authoritative_for == ()
    assert s.reliability == 0.90
    assert s.url is None                    # 单源多 host(cn_isp 先例)
    assert s.stale_days == 7
    assert s.infra_noise_filter is False    # #531 契约显式声明
