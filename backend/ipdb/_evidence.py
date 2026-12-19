# backend/ipdb/_evidence.py
"""Typed Evidence record — the source-authoring contract (3-tier, map-first).

Core fields drive fusion; canonical slots are named structured fields that
recur across sources; everything else rides in `extra` losslessly. Sources
construct this at the write boundary; Evidence.to_dict() is what MMDB stores;
the query path routes that dict via route_record() by ALL_KNOWN.

Governance (same as _classification.CLASSIFICATION_TYPES): add a canonical slot
with a short comment when a 2nd source needs it. Do NOT bloat the vocabulary
for a single feed — use `extra` for one-offs.
# city: 提前加槽（P1 用户拍板），GeoLite.mmdb 接入后双源投票
"""
from dataclasses import dataclass, field, asdict
from typing import Any, Optional

CORE_FIELDS = frozenset({
    "classification_type", "verdict", "reliability",
    "malware_name", "first_seen", "confidence",
})

SCALAR_SLOTS = frozenset({"country_code", "asn", "as_name", "ip_range", "city",
                         "as_org", "abuse_contact", "org_name"})  # as_org: ASN→组织级名称,caida_asorg 查询期 join(b/asorg-anycast 2026-10-10;as_domain 单源占位同例); abuse_contact: 类 3 所有权与联系,rir_abuse 单源占位同 as_org 例(2026-10-18); org_name: 注册组织名,rir_abuse(2026-10-18)+ rir_org(#949 票 2)双证人,as_org=路由层组织/org_name=注册层组织
RICH_SLOTS = frozenset({"native_categories", "comment", "tags", "reporter_count", "last_seen"})
ASSET_SLOTS = frozenset({"is_proxy", "is_hosting", "is_tor", "is_vpn", "carrier",
                         "service", "as_domain", "is_anycast", "is_mobile",
                         "domain_reg_date"})  # service: public-infra role (dns/ntp/...) — string, like carrier; as_domain: registrar domain (ipinfo_lite); is_anycast: 任播槽,anycast_census 单源(b/asorg-anycast 2026-10-10,NEEDS anycast 行;bgp.tools 复活后双源投票); is_mobile: 移动运营商网段槽,jp_mobile_carriers 单源(#1178,2026-12-18;接前是 SM-F1 幻影轴,无生产者); domain_reg_date: 域名注册日槽(ISO 日期字符串 YYYY-MM-DD),头注「双源才加槽」的例外同 is_anycast/is_mobile 单源先例——裁决 Q4(2026-12-19,design.md §7)明说「做成属性:新属性槽」,首产者 smet_nrd(#1447 PR C),键路(域名)首个只出属性源即靠它过哨兵
CANONICAL_SLOTS = SCALAR_SLOTS | RICH_SLOTS | ASSET_SLOTS
ALL_KNOWN = CORE_FIELDS | CANONICAL_SLOTS

# query-path internal keys (not evidence fields; carried separately)
_INTERNAL = frozenset({"_ip", "_cidr", "_native_types"})


@dataclass
class Evidence:
    # ── fusion core ──
    classification_type: Optional[str] = None
    verdict: str = "malicious"
    reliability: Optional[float] = None
    malware_name: Optional[str] = None
    first_seen: Optional[str] = None
    confidence: Optional[int] = None
    # ── canonical scalar slots ──
    country_code: Optional[str] = None
    asn: Optional[int] = None
    as_name: Optional[str] = None
    as_org: Optional[str] = None    # 组织级名称(SCALAR_SLOTS 契约;caida_asorg join 注入)
    abuse_contact: Optional[str] = None   # 滥用联系邮箱(类 3 所有权与联系;RIR 注册库,rir_abuse)
    org_name: Optional[str] = None   # 注册组织名(RIR 注册库 organisation org-name;rir_abuse/rir_org;≠ as_org 路由层组织)
    ip_range: Optional[str] = None
    city: Optional[str] = None
    # ── canonical rich slots ──
    native_categories: list = field(default_factory=list)
    comment: Optional[str] = None
    tags: list = field(default_factory=list)
    reporter_count: Optional[int] = None
    last_seen: Optional[str] = None
    # ── canonical asset slots ──
    is_proxy: Optional[bool] = None
    is_hosting: Optional[bool] = None
    is_tor: Optional[bool] = None
    is_vpn: Optional[bool] = None
    is_anycast: Optional[bool] = None
    is_mobile: Optional[bool] = None  # 移动运营商网段(jp_mobile_carriers,#1178)
    carrier: Optional[str] = None
    service: Optional[str] = None     # public-infra role (dns/ntp/...) — string asset slot
    as_domain: Optional[str] = None   # registrar domain (ASSET_SLOTS contract)
    domain_reg_date: Optional[str] = None  # 域名注册日,ISO 日期 YYYY-MM-DD(裁决 Q4/待人裁 2:日期字符串,不要布尔——布尔要先定「几天算新」且源停更即失真;日期是事实陈述,停更后仍正确)
    # ── per-asset native labels (serialized as the internal _native_types key) ──
    native_types: dict = field(default_factory=dict)
    # ── open bag (long tail, lossless) ──
    extra: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        """Serialize for MMDB storage. Drops None-valued canonical slots so the
        stored dict only carries what the source actually set.

        Abstention exception (R17A-1): verdict="" is the abstention spelling
        (asset-only evidence that accuses nothing) and is PRESERVED, not
        dropped — see the special case in the loop.
        """
        out = {}
        for k, v in asdict(self).items():
            if k == "extra":
                if v:
                    out[k] = v
                continue
            if k == "native_types":
                if v:
                    out["_native_types"] = v      # internal key the read path expects
                continue
            # 弃权拼写(R17A-1):verdict="" 特判保留(先于丢空检查)。若被
            # v=="" 吃掉,读路径 _registry.lookup 的 item.get("verdict", "malicious")
            # 会把缺键兑底成恶意——弃权变指控,语义反转,勿兑底。
            if k == "verdict" and v == "":
                out[k] = v
                continue
            if v is None or v == [] or v == "":
                continue
            out[k] = v
        return out


def route_record(raw: dict) -> dict:
    """Map-first query-path router. Known keys (in ALL_KNOWN) stay at top level;
    unknown non-internal keys fold into extra. Preserves existing extra contents.
    """
    if not raw:
        return {}
    out: dict[str, Any] = {}
    extra: dict[str, Any] = dict(raw.get("extra") or {})
    for k, v in raw.items():
        if k in _INTERNAL or k == "extra":
            continue
        # is_isp is a lookup-path scalar (not a canonical slot), kept at top
        # level so lookup's SCALAR_SLOTS | {"is_isp"} collection can see it.
        if k in ALL_KNOWN or k == "is_isp":
            out[k] = v
        else:
            extra[k] = v
    if extra:
        out["extra"] = extra
    # carry internal keys through (used by lookup's scalar/asset routing)
    for k in _INTERNAL:
        if k in raw:
            out[k] = raw[k]
    return out
