"""ProxyScrape free proxy list — CsvSource subclass.

Free, auth-less CSV of open proxy IPs, refreshed every ~5 min.
https://github.com/proxyscrape/free-proxy-list

Each row is one proxy IP with a protocol (http/socks4/socks5). The protocol is
preserved verbatim in _native_types.is_proxy; classification is the
controlled-vocab "proxy" for every row. Field routing: country_code/city/asn/carrier
go to canonical slots (asn's "AS" prefix stripped to int); anonymity/port go to
extra; missing columns or empty values leave the key absent (ragged-row safe).
"""
from ._base import CsvSource


class ProxyScrapeSource(CsvSource):
    name = "proxyscrape"
    # #1741 数据许可声明(MIT;证据 = proxyscrape/free-proxy-list 仓 license=MIT(gh api
    # repos/proxyscrape/free-proxy-list/license 实核;data.csv 在仓内,repo 许可覆盖;
    # facts-1741),查证 2026-12-21)
    data_license = "MIT"
    attribution = {"name": "ProxyScrape", "url": "https://proxyscrape.com"}
    category = "asset"
    url = "https://cdn.jsdelivr.net/gh/proxyscrape/free-proxy-list@main/proxies/all/data.csv"
    filename = "proxyscrape.csv"
    fields = ("is_proxy",)
    classification_type = "proxy"
    verdict = "suspicious"
    stale_days = 1
    reliability = 0.50                   # 收源红线 r≥0.5(spec §3.4);校准阶段重估
    authoritative_for = ()               # dict 真相:is_proxy 权威属 ip2proxy
    skip_lines = 1  # header row
    infra_noise_filter = False         # 显式关:存量源行为不变(#531;基类默认已翻 True)
    cidr_rows = False                  # 纯单 IP 名单源(#1516 候选清单):静态 CIDR 扫描 0 token + sampling_compare --cidr-off 零漂移实测

    def parse_row(self, row: list[str]) -> dict | None:
        # protocol, ip, port, country, country_code, city, anonymity, ssl,
        # uptime_percent, asn, isp, latency_ms, last_checked
        if len(row) < 2:
            return None
        ip = row[1].strip()
        if not ip:
            return None
        protocol = row[0].strip().lower()
        evidence = {
            "_ip": ip,
            "classification_type": self.classification_type,
            "verdict": self.verdict,
            "is_proxy": True,
            "_native_types": {"is_proxy": protocol.upper() or "PROXY"},
        }
        if len(row) > 4:
            country_code = row[4].strip().upper()
            if country_code:
                evidence["country_code"] = country_code
        if len(row) > 5:
            city = row[5].strip()
            if city:
                evidence["city"] = city
        if len(row) > 6:
            anonymity = row[6].strip()
            if anonymity:
                evidence.setdefault("extra", {})["anonymity"] = anonymity
        if len(row) > 9:
            asn_raw = row[9].strip()
            if asn_raw.startswith("AS"):
                try:
                    evidence["asn"] = int(asn_raw[2:])
                except ValueError:
                    pass
        if len(row) > 10:
            isp = row[10].strip()
            if isp:
                # carrier asset slot (spec 2026-08-19 §4.1 D3/Q11): proxy-host operators are the
                # asset-row semantics; the old isp scalar slot had no consumer.
                evidence["carrier"] = isp
        port = row[2].strip() if len(row) > 2 else ""
        if port:
            evidence.setdefault("extra", {})["port"] = port
        return evidence
