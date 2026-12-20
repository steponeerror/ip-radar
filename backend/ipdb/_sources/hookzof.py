"""hookzof socks5 proxy list — IpListSource subclass.

Live-checked SOCKS5 proxies (github.com/hookzof/socks5_list, updated several
times daily by its own checking network — not a proxyscrape mirror).
Format: ``ip:port`` per line; the port is structural and dropped at parse.
Classification ``proxy`` / ``suspicious`` + ``is_proxy`` asset statement
(proxyscrape precedent). is_proxy authority stays with ip2proxy.
"""
from ._base import IpListSource


class HookzofSource(IpListSource):
    name = "hookzof"
    # #1622 数据许可声明(上游仓无数据许可声明入档(#1622 待所有者补证))
    data_license = "unknown"
    attribution = {"name": "hookzof/socks5_list", "url": "https://github.com/hookzof/socks5_list"}
    category = "asset"
    url = "https://raw.githubusercontent.com/hookzof/socks5_list/master/proxy.txt"
    filename = "hookzof.txt"
    fields = ("is_proxy",)
    classification_type = "proxy"
    verdict = "suspicious"
    stale_days = 1
    reliability = 0.50
    authoritative_for = ()
    infra_noise_filter = False         # 良性源用不上;显式声明是 #531 契约(基类默认已翻 True)
    cidr_rows = False                  # 纯单 IP 名单源(#1516 候选清单):静态 CIDR 扫描 0 token + sampling_compare --cidr-off 零漂移实测

    def parse_raw(self, raw: bytes) -> list[str]:
        """``ip:port`` → bare IPs (port is structural noise for lookups)."""
        return [
            line.split(":", 1)[0].strip()
            for line in raw.decode(errors="ignore").splitlines()
            if line.strip() and not line.strip().startswith("#")
        ]

    def get_insert_data(self) -> dict:
        from .._evidence import Evidence
        return Evidence(
            classification_type=self.classification_type,
            verdict=self.verdict,
            reliability=self.reliability,
            is_proxy=True,
            native_types={"is_proxy": "SOCKS5"},
        ).to_dict()
