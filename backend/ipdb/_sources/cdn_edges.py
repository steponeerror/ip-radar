"""Live CDN edge ranges from the three publishers that emit clean public feeds.

AWS CloudFront (ip-ranges.json, filter service=CLOUDFRONT), Cloudflare (ips-v4 + ips-v6),
and Fastly (public-ip-list) each publish their own edge ranges — publisher-
authoritative, so reliability is high. All three are fetched each refresh and
collapsed into one `service="cdn"` asset stream; the provider identity rides
`native_types` (-> AssetStatement.native_type), so a lookup of an edge IP
surfaces `attributes["service"] = (cdn, "CloudFront")`.

The tool is dual-family (spec 2026-08-23): AWS `ipv6_prefixes` and Fastly's
`ipv6_addresses` are harvested; the Cloudflare v6 sibling feed (`ips-v6`) are harvested.
download() fetches the feeds and writes a combined
`cdn_edges.csv` (cidr,provider) intermediate; harvest() maps it to Evidence.
"""
import ipaddress
import json
import logging
import re

from ._download import (
    CancelToken, CancelledError, atomic_write_bytes, redact_url_in_text)
from .._source_base import Source, error_tail
from .._evidence import Evidence

_V4_CIDR_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}/\d{1,2}$")

logger = logging.getLogger(__name__)

# (provider, url, format) — provider rides native_types.service.
_FEEDS = (
    ("CloudFront", "https://ip-ranges.amazonaws.com/ip-ranges.json", "aws"),
    ("Cloudflare", "https://www.cloudflare.com/ips-v4", "cloudflare"),
    ("Cloudflare", "https://www.cloudflare.com/ips-v6", "cloudflare"),
    ("Fastly", "https://api.fastly.com/public-ip-list", "fastly"),
)


class CdnEdgesSource(Source):
    name = "cdn_edges"
    # #1622 数据许可声明(三家云厂商官方 ip-ranges 各随其服务条款,无单一许可(#1622 待所有者补证))
    data_license = "unknown"
    attribution = {"name": "AWS / Cloudflare / Google Cloud ip-ranges", "url": "https://www.cloudflare.com/ips/"}
    category = "asset"
    filename = "cdn_edges.csv"          # combined intermediate written by download()
    fields = ("service",)
    authoritative_for = ("service",)
    stale_days = 7                      # bulky, slow-changing range lists (cf. ip2proxy/iptoasn)
    # #1677(2026-12-21 所有者裁 Q20):停更容忍窗口 60 天(design-1677 §6.2
    # 原案)。出处 = 上游调查(docs 仓 research-1677-causes.md §2.4,
    # 2026-12-21 实测):按 _parse 从四条 feed 重建的组合 CSV 与
    # 2026-12-18 本地件逐字节相同(sha256 前 16 位 b723bdc788170e62),
    # 即 ≥22 天网段集一字未变属正常低频;未核到官方频率承诺,60 天先跑一个月观察期再调。消费方 = #1677 停更检测
    # 机制(#1744,已合入 master)。
    content_stall_days = 60
    reliability = 0.95                  # publisher-self-published edge ranges (cf. tor_exits)
    infra_noise_filter = False         # 良性源用不上;显式声明是 #531 契约(基类默认已翻 True)

    def download(self, token: CancelToken | None = None) -> None:
        # #1964 起逐路守卫:单路 HTTP 失败 / 200-OK 零可解析条目记
        # last_partial_failure(URL 尾段作路名),其余路照常拼接落盘;
        # 全部路失败 / 全部路零条目 = 整次失败不写盘,旧文件字节不动。
        # 语义变化(有意,#1964 / review-1967 P2):修前任一路失败 =
        # 整次失败、旧文件整件保留,修后单路瞬时故障会落一个缺该路证
        # 据的新文件、窗口 ≥1h(退避梯首档;与 cloud_ranges / dataplane
        # SA-F1 同款)。cdn_edges 是 authoritative_for=("service",) 的
        # 资产源,宁少算勿多算,缺一路好过收坏一路。四路均无「这一路
        # 合法为空」依据(facts-1964 §3:快照四路均非空,仓内无注释记
        # 载),零条目一律记失败。
        self._data_dir.mkdir(parents=True, exist_ok=True)
        rows = []
        failed: list[str] = []
        errors: dict[str, str] = {}   # 路名 → 错误尾摘(#880 同式)
        zero_entry: list[str] = []
        for provider, url, fmt in _FEEDS:
            # #850:每路开抓前查一次令牌并传进 _http_get(#835 同款)。
            if token is not None and token.is_cancelled():
                raise CancelledError(f"{self.name} download cancelled")
            route = url.rsplit("/", 1)[-1]
            try:
                data = self._http_get(url, token=token)
                parsed = list(_parse(data, fmt))
                if fmt == "cloudflare":
                    # review-1967 P1:松扫会把 HTML 里带冒号的行当条目
                    # (<a href="https://x">、oops: 503),解析后这里再
                    # 过一道 ip_network 语义闸,0 条合法 CIDR = 这一路
                    # 失败。不依赖 '<':正常响应每行都是合法网段,
                    # 零误判;垃圾行同时不进 rows,不再落进合并件。
                    parsed = [c for c in parsed if _valid_cidr(c)]
            except CancelledError:
                raise
            except Exception as e:
                logger.warning(
                    f"cdn_edges {provider} ({route}) fetch failed: {e}")
                failed.append(route)
                errors[route] = error_tail(redact_url_in_text(str(e)))
                continue
            # #1964:0 条可解析条目 = 这一路抓取失败(#1956/#1962 口径)。
            if not parsed:
                logger.warning(
                    f"cdn_edges {provider} ({route}): no entries parsed")
                failed.append(route)
                errors[route] = "no entries parsed; likely an error page"
                zero_entry.append(route)
                continue
            rows.extend((cidr, provider) for cidr in parsed)
        self.last_partial_failure = failed
        self.last_partial_errors = errors
        if not rows:
            if len(zero_entry) == len(_FEEDS):
                raise RuntimeError(
                    f"{self.name}: no entries parsed; likely an error page, "
                    "existing data file kept")
            raise RuntimeError(
                f"cdn_edges: all feeds failed to download ({failed})")
        atomic_write_bytes(self._path,
                           "".join(f"{c},{p}\n" for c, p in rows).encode("utf-8"))

    def harvest(self):
        for line in self._path.read_text().splitlines():
            if not line.strip():
                continue
            cidr, provider = line.split(",", 1)
            yield cidr, Evidence(
                service="cdn",
                native_types={"service": provider},
                verdict="",  # 弃权拼写:由 to_dict 特判保留,读回按 "" 处理不兑底(R17A-1)
            )


def _valid_cidr(cidr: str) -> bool:
    """review-1967 P1:cloudflare 松扫候选的语义闸,与 _count_cidr_lines
    同判(ip_network(strict=False) 可解析)。"""
    try:
        ipaddress.ip_network(cidr, strict=False)
    except (ValueError, ipaddress.AddressValueError,
            ipaddress.NetmaskValueError):
        return False
    return True


def _parse(data: bytes, fmt: str):
    """Yield CIDR strings from one provider's raw bytes (both families).

    v4 走 _V4_CIDR_RE 正则(形态护栏),v6 以 ':' 判定并按 provider 各自的
    v6 键读取(aws=ipv6_prefixes[service=CLOUDFRONT],fastly=ipv6_addresses;
    fastly 的 addresses 对 v4 而言是纯 v4 列表,':' 放行仅 belt-and-braces);
    """
    if fmt == "aws":
        d = json.loads(data)
        for p in d.get("prefixes", []):           # v4 list
            prefix = p.get("ip_prefix")
            if p.get("service") == "CLOUDFRONT" and _V4_CIDR_RE.match(prefix or ""):
                yield prefix
        for p in d.get("ipv6_prefixes", []):       # v6 sibling list
            prefix = p.get("ipv6_prefix")
            if p.get("service") == "CLOUDFRONT" and prefix and ":" in prefix:
                yield prefix
    elif fmt == "cloudflare":
        for line in data.decode("ascii", errors="ignore").splitlines():
            line = line.strip()
            if line and (":" in line or _V4_CIDR_RE.match(line)):
                yield line
    elif fmt == "fastly":
        d = json.loads(data)
        for a in d.get("addresses", []):          # v4 list; ':' 放行 = belt-and-braces
            if a and (":" in a or _V4_CIDR_RE.match(a)):
                yield a
        for a in d.get("ipv6_addresses", []):     # v6 sibling list (实测 feed 形态)
            if a and ":" in a:
                yield a
