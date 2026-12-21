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
import json
import re

from ._download import CancelToken, CancelledError, atomic_write_bytes
from .._source_base import Source
from .._evidence import Evidence

_V4_CIDR_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}/\d{1,2}$")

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
    # #1677(draft PR,待人裁 Q20):停更容忍窗口 60 天(design-1677 §6.2
    # 原案)。出处 = 上游调查(docs 仓 research-1677-causes.md §2.4,
    # 2026-12-21 实测):按 _parse 从四条 feed 重建的组合 CSV 与
    # 2026-12-18 本地件逐字节相同(sha256 前 16 位 b723bdc788170e62),
    # 即 ≥22 天网段集一字未变属正常低频;AWS/Cloudflare/Fastly 均无官方
    # 更新频率承诺,60 天先跑一个月观察期再调。消费方 = #1677 停更检测
    # 机制(PRR #1744 在途),期间为纯类属性声明。
    content_stall_days = 60
    reliability = 0.95                  # publisher-self-published edge ranges (cf. tor_exits)
    infra_noise_filter = False         # 良性源用不上;显式声明是 #531 契约(基类默认已翻 True)

    def download(self, token: CancelToken | None = None) -> None:
        self._data_dir.mkdir(parents=True, exist_ok=True)
        rows = []
        for provider, url, fmt in _FEEDS:
            # #850:每家开抓前查一次令牌并传进 _http_get(#835 同款)。
            if token is not None and token.is_cancelled():
                raise CancelledError(f"{self.name} download cancelled")
            data = self._http_get(url, token=token)
            rows.extend((cidr, provider) for cidr in _parse(data, fmt))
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
