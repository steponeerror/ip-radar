"""TheSpeedX HTTP proxy list — IpListSource subclass.

Live-checked HTTP proxies (github.com/TheSpeedX/PROXY-List http.txt, updated
daily by its own scraper network). Format: ``ip:port`` per line; port dropped
at parse (hookzof twin). Classification ``proxy`` / ``suspicious`` +
``is_proxy`` asset statement; authority stays with ip2proxy.
"""
from ._base import IpListSource


class TheSpeedXSource(IpListSource):
    name = "thespeedx"
    # #1622 数据许可声明(上游仓无数据许可声明入档(#1622 待所有者补证))
    data_license = "unknown"
    attribution = {"name": "TheSpeedX/PROXY-List", "url": "https://github.com/TheSpeedX/PROXY-List"}
    category = "asset"
    url = "https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/http.txt"
    filename = "thespeedx.txt"
    fields = ("is_proxy",)
    classification_type = "proxy"
    verdict = "suspicious"
    stale_days = 1
    # #1169:上游由自家爬虫网络每天更新一次,声明刷新周期后一天只刷一次
    refresh_period_h = 24
    reliability = 0.50
    authoritative_for = ()
    infra_noise_filter = False         # 显式关:存量源行为不变(#531;基类默认已翻 True)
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
            native_types={"is_proxy": "HTTP"},
        ).to_dict()
