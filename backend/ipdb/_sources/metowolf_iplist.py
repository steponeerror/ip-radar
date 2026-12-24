"""metowolf/iplist — China mainnet CIDR list (Source subclass, A-family).
https://github.com/metowolf/iplist — community-maintained geo lists derived
from APNIC delegated data; this source consumes data/special/china.txt
(plain per-line IPv4 CIDR, no header/comment/timestamp; ~5.5k lines, near
daily pushes). Every member CIDR is CN mainnet → scalar geo Evidence
(country_code=CN + ip_range), no fusion-core accusation (iptoasn archetype).
Freshness caveat: the file itself carries no timestamp; cadence signal is
repo push activity only (dossier 2026-11-20), hence stale_days=7 tolerance.
"""
import logging
from pathlib import Path
from typing import Iterator
from .._evidence import Evidence
from .._source_base import Source, _scan_until_record
logger = logging.getLogger(__name__)

def _is_record_line(line: str) -> bool:
    """metowolf 探针谓词(#1281):可解析的网络(CIDR 或裸地址,
    strict=False,与 harvest 同口径)。"""
    import ipaddress as _ipa
    line = line.strip()
    if not line or line.startswith("#"):
        return False
    try:
        _ipa.ip_network(line, strict=False)
    except (ValueError, _ipa.AddressValueError, _ipa.NetmaskValueError):
        return False
    return True


class MetowolfIplistSource(Source):
    name = "metowolf_iplist"
    # #1622 数据许可声明(社区维护地理表,上游无许可声明入档(#1622 待所有者补证))
    data_license = "unknown"
    attribution = {"name": "metowolf/iplist", "url": "https://github.com/metowolf/iplist"}
    category = "geo_asn"
    url = ("https://raw.githubusercontent.com/metowolf/iplist/master/"
           "data/special/china.txt")
    filename = "metowolf_iplist_china.txt"
    fields = ("country_code", "ip_range")
    stale_days = 7
    reliability = 0.75                 # community aggregation of official APNIC data
    provenance_tier = "C"              # derived/aggregated, not publisher-self
    single_evidence = True             # one evidence per CIDR, each yielded once
    # #1443:去重率 1.000(键/载荷 5,572/5,572);两臂同输入实测纪元 v4
    # 806,912→602,112 字节(−25.4%)、v6 12,288→8,192(−33.3%)。
    # 读数:docs/reports/2026-12-19-1443-dedup-roster/readings.md
    intern_payloads = False
    infra_noise_filter = False         # 良性源用不上;显式声明是 #531 契约(基类默认已翻 True)
    # 可推导字段(#1866 PR-3 I-P3):证据里 ip_range = 网段串,写库剥成
    # None、原串进行值尾部,读侧按键算回(ADR 0031 决策二)。
    derivable_fields = ("ip_range",)
    def validate_content(self, lines: "FileLines") -> str | None:
        """#1164 形状守卫(#1281 起循环骨架收在
        ``_source_base._scan_until_record``):至少一行是可解析的网络
        (CIDR 或裸地址,strict=False,与 harvest() 同口径);认出首条
        即过,探针谓词留在本源。"""
        reason = super().validate_content(lines)
        if reason is not None:
            return reason
        return _scan_until_record(lines, _is_record_line,
                                  "no record-shaped line")

    def harvest(self) -> Iterator[tuple[str, Evidence]]:
        import ipaddress as _ipa
        with open(self._path, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                try:
                    net = _ipa.ip_network(line, strict=False)
                except (ValueError, _ipa.AddressValueError,
                        _ipa.NetmaskValueError):
                    continue           # key column unparseable → drop row
                yield str(net), Evidence(country_code="CN", ip_range=str(net))
# ── PEP 562 拼法别名:主类名 MetowolfIplistSource;变体不出现在 dir(),
#    注册表 dir() 枚举不会双注册。──
_IMPORT_ALIASES = {
    "MetowolfIPListSource": "MetowolfIplistSource",   # 品牌拆词形 IPList
    "MetowolfIpListSource": "MetowolfIplistSource",   # 令牌机械形的 Ip 变体
}
def __getattr__(name: str):
    if name in _IMPORT_ALIASES:
        return globals()[_IMPORT_ALIASES[name]]
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
