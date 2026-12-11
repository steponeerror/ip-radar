"""STIX 2.1 Bundle export adapter — the only file that imports stix2.

stix2 ships with the image (pre-installed via requirements.txt) — STIX export
works out of the box. The ImportError path below is a defensive fallback for
trimmed deployments that drop the dependency: with stix2 missing,
to_stix_bundle() returns None (and the endpoint answers 501).
"""
import json
import logging
from uuid import UUID, uuid5

# _ACCUSING 私有名跨模块借道(AS-1):指控章单一口径 —— 与 _types 顶层
# threat_summary 同一集合;本地等义副本会漂移,借道优于复制。
from ._types import LookupResult, _ACCUSING
from ._detail_summary import summarize_details

logger = logging.getLogger(__name__)

# UUIDv5 namespace for deterministic addr SCO IDs (v4/v6)
_NS = UUID("6ba7b810-9dad-11d1-80b4-00c04fd430c8")
# Deterministic extension-definition ID (must be <object-type>--<UUID>; a bare
# slug like "ip-radar-threat" is rejected by stix2's identifier validation).
_EXT_ID = f"extension-definition--{uuid5(_NS, 'ip-radar-threat')}"

# 哈希键算法 → STIX file.hashes 键名(#678 B4;规范键 sha256:<hex> 的小写
# 算法名映射到 STIX 2.1 open vocab 的规范拼写)。
_HASH_KEY_BY_ALGO = {
    "md5": "MD5", "sha1": "SHA-1", "sha256": "SHA-256", "sha512": "SHA-512",
}


def _pattern_literal(s: str) -> str:
    """Escape a value for a STIX pattern string literal (#984 fix P1-1):
    `'` is a legal URL character, and stix2 validates the pattern on
    Indicator construction — an unescaped quote raised InvalidValueError
    and the endpoint surfaced it as a 500. Backslash first, then the
    quote. All three key types go through this one helper (domain and
    hash keys cannot carry these characters today; one path, no
    exception to maintain)."""
    return s.replace("\\", "\\\\").replace("'", "\\'")

# Mapping from classification.type → STIX indicator_type (open vocab)
_CLASSIFICATION_INDICATOR_TYPES = {
    "c2-server":           "malicious-activity",
    "blacklist":           "malicious-activity",
    "proxy":               "anonymization",
    "tor":                 "anonymization",
    "scanner":             "anomalous-activity",
    "brute-force":         "brute-force",
    "malware-distribution": "malicious-activity",
    "phishing":            "phishing",
    "vulnerable-system":   "anomalous-activity",
    "undetermined":        "unknown",
}


def to_stix_bundle(lr: LookupResult) -> dict | None:
    """Convert a LookupResult into a STIX 2.1 Bundle (JSON-serializable dict).

    Returns None if the stix2 library is not installed.
    """
    try:
        import stix2  # noqa: F811 — optional import
    except ImportError:
        logger.debug("stix2 not installed, STIX export unavailable")
        return None

    from stix2 import (Bundle, IPv4Address, IPv6Address, AutonomousSystem,
                       Location, Indicator, Identity, Relationship)

    # 1. Identity SCOs — one per participating source
    identities = {}
    seen_sources = set()
    for mf in [lr.country, lr.asn, lr.as_name, lr.ip_range]:
        for s in mf.sources:
            seen_sources.add(s.source)
    for ca in lr.classifications.values():
        for s in ca.sources:
            seen_sources.add(s.source)

    for src_name in seen_sources:
        identities[src_name] = Identity(
            name=src_name,
            identity_class="system",
            x_reliability=_get_src_reliability(src_name),
            x_authoritative=_is_authoritative(src_name),
            allow_custom=True,
        )

    # 2. Address SCO — family-dispatched (PR2 spec §5.2); lr.ip is the
    # compressed canonical form end-to-end (PR1 Q5). Custom props (richness
    # spec §4.5): CDN flag always, asset-attribute bag only when non-empty.
    is_v6 = ":" in lr.ip
    _x_attrs = {
        k: [{"source": s.source, "value": s.value,
             "native_type": s.native_type} for s in stmts]
        for k, stmts in lr.attributes.items()
    } or None
    _x_cdn = lr.threat_summary()["is_cdn"]
    _sco_kw = dict(value=lr.ip, allow_custom=True,
                   x_ipradar_is_cdn=_x_cdn,
                   **({"x_ipradar_attributes": _x_attrs} if _x_attrs else {}))
    if is_v6:
        _sco_kw["id"] = f"ipv6-addr--{uuid5(_NS, lr.ip)}"
        addr_sco = IPv6Address(**_sco_kw)
    else:
        _sco_kw["id"] = f"ipv4-addr--{uuid5(_NS, lr.ip)}"
        addr_sco = IPv4Address(**_sco_kw)

    # 3. Location SDO (from country) and related-to relationship
    objs = [addr_sco]
    if lr.country.value and lr.country.value != "N/A":
        loc_id = f"location--{uuid5(_NS, f'country-{lr.country.value}')}"
        location = Location(
            id=loc_id,
            country=lr.country.value,
            confidence=lr.country.confidence,
            allow_custom=True,
        )
        objs.append(location)
        objs.append(Relationship(
            relationship_type="related-to",
            source_ref=addr_sco.id,
            target_ref=location.id,
        ))

    # 4. Autonomous System (if ASN > 0)
    asn_val = lr.asn.value
    if asn_val and asn_val != 0:
        asn_id = f"autonomous-system--{uuid5(_NS, f'asn-{asn_val}')}"
        as_obj = AutonomousSystem(
            id=asn_id,
            number=asn_val,
            name=lr.as_name.value if lr.as_name.value != "N/A" else None,
        )
        objs.append(as_obj)
        objs.append(Relationship(
            relationship_type="belongs-to",
            source_ref=addr_sco.id,
            target_ref=as_obj.id,
        ))

    # 5. Indicator SDOs — one per ACCUSING classification (AS-1)
    # 存档/弃权章(informational、benign、"")只展示不指控 → 不产 STIX
    # Indicator(Indicator 语义 = 恶性工件断言)。生产路径
    # _assess_classification 恒 detected=True,旧 detected 守卫形同虚设;
    # verdict ∈ 指控章(malicious/suspicious)才是真轴。
    for ctype, ca in lr.classifications.items():
        if ca.verdict not in _ACCUSING:
            continue
        # 详情汇总块 + labels(ADR 0027 决策 5 票 5;设计稿 §5.2)。只取
        # 指控行的详情重算汇总(评审 #948 S-5:分类组三键
        # detail_* 含存档章/informational 行,不直接复用;过滤口径与
        # Indicator 生成同轴 = verdict ∈ _ACCUSING,2026-12-07 裁 B,
        # 任务书原写 == "malicious" 系笔窄)。过滤后为空、或汇总三键
        # 全空(有行但无家族无时间戳),则不加块、不加 labels。
        summary = summarize_details(
            [d for d in ca.details if d.get("verdict") in _ACCUSING])
        ind_kw = {}
        # labels 追加家族词元(归一并集已去重、按首现序;本适配器此前
        # 不产 labels,原 labels 恒空 —— 开放词表,下游 TIP 常按 labels
        # 检索,设计稿 §5.2)。
        if summary["detail_families"]:
            ind_kw["labels"] = list(summary["detail_families"])
        if (summary["detail_families"] or summary["detail_first_seen"]
                or summary["detail_last_seen"]):
            parts = []
            if summary["detail_families"]:
                parts.append("families: " + ", ".join(
                    summary["detail_families"]))
            if summary["detail_first_seen"]:
                parts.append("first seen " + summary["detail_first_seen"])
            if summary["detail_last_seen"]:
                parts.append("last seen " + summary["detail_last_seen"])
            ext_ref = {"source_name": "ipradar-detail-summary",
                       "description": "; ".join(parts)}
            # 自定义键随 external_references 条目出海(stix2 3.0.2
            # allow_custom 实测透传);缺则不带该键。
            if summary["detail_first_seen"]:
                ext_ref["first_seen"] = summary["detail_first_seen"]
            if summary["detail_last_seen"]:
                ext_ref["last_seen"] = summary["detail_last_seen"]
            ind_kw["external_references"] = [ext_ref]
        indicator_type = _CLASSIFICATION_INDICATOR_TYPES.get(ctype, "unknown")
        ind = Indicator(
            name=f"IP {lr.ip} — {ctype}/{ca.verdict} ({ca.algorithm})",
            pattern=f"[{'ipv6' if is_v6 else 'ipv4'}-addr:value = '{lr.ip}']",
            pattern_type="stix",
            indicator_types=[indicator_type],
            confidence=ca.confidence,
            x_algorithm=ca.algorithm,
            x_classification_type=ctype,
            x_verdict=ca.verdict,
            x_corroborated=ca.corroborated,
            extensions={
                _EXT_ID: {
                    "extension_type": "toplevel-property-extension",
                    "detected": ca.detected,
                    "confidence": ca.confidence,
                    "algorithm": ca.algorithm,
                    "corroborated": ca.corroborated,
                    "reporter_total": ca.reporter_total,
                    "verdict_conflict": ca.verdict_conflict,
                    "malware_names": list(ca.malware_names),
                    "sources": [
                        {"source": s.source, "reliability": s.reliability,
                         "authoritative": s.authoritative, "value": s.value}
                        for s in ca.sources
                    ],
                    # per-source detail records (each carries its full `extra`
                    # bag, so novel fields like port/sample_hash surface here)
                    "details": [dict(d) for d in ca.details],
                }
            },
            allow_custom=True,
            **ind_kw,
        )
        objs.append(ind)

    # 6. Bundle — return a JSON-serializable dict (not the stix2 object, which
    # FastAPI's jsonable_encoder cannot serialize).
    all_objects = list(identities.values()) + objs
    bundle = Bundle(objects=all_objects, allow_custom=True)
    return json.loads(bundle.serialize())


def to_stix_bundle_for_key(key_type: str, value: str, result: dict,
                           related: list[dict]) -> dict | None:
    """Convert a Registry.lookup_key result (#678 B2) for a non-IP key into a
    STIX 2.1 Bundle (JSON-serializable dict). Contract:
    docs/reports/2026-12-07-day-batch/678-nonip-keys/cut1/api-contract.md §4;
    design draft §H; ruling 3 #15 (related-to for registrable domain, library
    deterministic ids for the key SCO).

    key_type: "domain" | "url" | "hash" (IP keys go through to_stix_bundle via
    the shared endpoint path instead). value: canonical key (_keys.recognize).
    result: Registry.lookup_key payload — classifications[ctype] is the
    to_dict()-serialized dict form, NOT ClassificationAssessment.
    related: the endpoint's _key_related(key) output (cut1 §3; 0 or 1 entry).

    Returns None if the stix2 library is not installed.

    NOTE: the Identity/Indicator/Bundle sections deliberately repeat
    to_stix_bundle's logic against the dict shape — design draft §H pins the
    old function byte-identical (the old endpoint must keep serving the exact
    same bundle), so no shared refactor is possible.
    """
    try:
        import stix2  # noqa: F811 — optional import
    except ImportError:
        logger.debug("stix2 not installed, STIX export unavailable")
        return None

    from stix2 import (Bundle, DomainName, URL, File, Indicator, Identity,
                       Relationship)

    # 1. Identity SCOs — one per participating source (same shape as
    # to_stix_bundle §1; key results carry no geo fields, so classifications
    # are the only source pool).
    seen_sources = set()
    for ca in result["classifications"].values():
        for s in ca["sources"]:
            seen_sources.add(s["source"])
    identities = {}
    for src_name in seen_sources:
        identities[src_name] = Identity(
            name=src_name,
            identity_class="system",
            x_reliability=_get_src_reliability(src_name),
            x_authoritative=_is_authoritative(src_name),
            allow_custom=True,
        )

    # 2. Key SCO — no explicit id: stix2 computes the spec's deterministic
    # UUIDv5 id, so other STIX tools exporting the same value converge on the
    # same id (ruling 3 #15; design draft §H 实测). This intentionally differs
    # from the IP objects' project namespace.
    if key_type == "domain":
        key_sco = DomainName(value=value)
    elif key_type == "url":
        key_sco = URL(value=value)
    elif key_type == "hash":
        algo, _, hexdigest = value.partition(":")
        key_sco = File(hashes={_HASH_KEY_BY_ALGO[algo]: hexdigest})
    else:
        raise ValueError(f"unsupported key type for STIX export: {key_type}")

    objs = [key_sco]

    # 3. Registrable-domain relationship (design draft §H: Relationship
    # related-to — the spec has no word for subdomain→registrable, and ruling
    # 3 #15 chose related-to over a custom x_ term). No confidence: the
    # relation carries no verdict.
    for rel in related:
        if rel.get("relation") != "subdomain-of" or rel.get("type") != "domain":
            continue
        target = DomainName(value=rel["value"])
        objs.append(target)
        objs.append(Relationship(
            id=f"relationship--{uuid5(_NS, 'related-to|' + value + '|' + rel['value'])}",
            relationship_type="related-to",
            source_ref=key_sco.id,
            target_ref=target.id,
            description=("registrable domain (public suffix list "
                         f"{_psl_version()})"),
        ))

    # 4. Indicator SDOs — one per ACCUSING classification (same口径 as
    # to_stix_bundle §5: verdict ∈ _ACCUSING 是真轴,存档/弃权章不指控;
    # detail 汇总块/labels 同 ADR 0027 决策 5 与评审 #948 S-5 的过滤口径).
    # 哈希行(#1041):认「结果行里有没有 conclusion 键」(不认 key_type ——
    # 旧形状的手搭测试字典没有这个键,保持老行为);结论非 malicious
    # (not_found / benign)不出 Indicator,只有 File 对象和 identity;
    # malicious 出 Indicator 但不带 confidence 属性、不写 x_algorithm、
    # 扩展块里不写 confidence / algorithm(哈希不打分,#1041)。
    is_hash_row = "conclusion" in result
    skip_indicators = is_hash_row and result["conclusion"] != "malicious"
    for ctype, ca in result["classifications"].items():
        if skip_indicators or ca["verdict"] not in _ACCUSING:
            continue
        summary = summarize_details(
            [d for d in ca["details"] if d.get("verdict") in _ACCUSING])
        ind_kw = {}
        if summary["detail_families"]:
            ind_kw["labels"] = list(summary["detail_families"])
        if (summary["detail_families"] or summary["detail_first_seen"]
                or summary["detail_last_seen"]):
            parts = []
            if summary["detail_families"]:
                parts.append("families: " + ", ".join(
                    summary["detail_families"]))
            if summary["detail_first_seen"]:
                parts.append("first seen " + summary["detail_first_seen"])
            if summary["detail_last_seen"]:
                parts.append("last seen " + summary["detail_last_seen"])
            ext_ref = {"source_name": "ipradar-detail-summary",
                       "description": "; ".join(parts)}
            if summary["detail_first_seen"]:
                ext_ref["first_seen"] = summary["detail_first_seen"]
            if summary["detail_last_seen"]:
                ext_ref["last_seen"] = summary["detail_last_seen"]
            ind_kw["external_references"] = [ext_ref]
        indicator_type = _CLASSIFICATION_INDICATOR_TYPES.get(ctype, "unknown")
        # pattern per key type (design draft §H table); value goes through
        # _pattern_literal (fix P1-1)
        if key_type == "domain":
            pattern = f"[domain-name:value = '{_pattern_literal(value)}']"
        elif key_type == "url":
            pattern = f"[url:value = '{_pattern_literal(value)}']"
        else:
            algo, _, hexdigest = value.partition(":")
            pattern = (f"[file:hashes.'{_HASH_KEY_BY_ALGO[algo]}' "
                       f"= '{_pattern_literal(hexdigest)}']")
        # Deterministic ids: the OLD endpoint must stay byte-identical
        # (design draft §H), so its library-generated random UUIDv4 ids were
        # left untouched. On this new path Indicator / Relationship are
        # seeded with uuid5 from the project namespace so re-exporting the
        # same input yields the same bundle (B4 test contract). Identity /
        # Bundle keep the library's random uuid4 ids — ruling 3 #15 only
        # covers the three key SCO types, and nothing references these ids.
        ind = Indicator(
            id=f"indicator--{uuid5(_NS, f'indicator|{key_type}|{value}|{ctype}')}",
            name=(f"{value} — {ctype}/{ca['verdict']}"
                  if is_hash_row else
                  f"{value} — {ctype}/{ca['verdict']} ({ca['algorithm']})"),
            pattern=pattern,
            pattern_type="stix",
            indicator_types=[indicator_type],
            **({} if is_hash_row else {
                "confidence": ca["confidence"],
                "x_algorithm": ca["algorithm"],
            }),
            x_classification_type=ctype,
            x_verdict=ca["verdict"],
            x_corroborated=ca["corroborated"],
            extensions={
                _EXT_ID: {
                    "extension_type": "toplevel-property-extension",
                    "detected": ca["detected"],
                    **({} if is_hash_row else {
                        "confidence": ca["confidence"],
                        "algorithm": ca["algorithm"],
                    }),
                    "corroborated": ca["corroborated"],
                    "reporter_total": ca["reporter_total"],
                    "verdict_conflict": ca["verdict_conflict"],
                    "malware_names": list(ca["malware_names"]),
                    "sources": [
                        {"source": s["source"], "reliability": s["reliability"],
                         "authoritative": s["authoritative"],
                         "value": s["value"]}
                        for s in ca["sources"]
                    ],
                    "details": [dict(d) for d in ca["details"]],
                }
            },
            allow_custom=True,
            **ind_kw,
        )
        objs.append(ind)

    # 5. Bundle — same return convention as to_stix_bundle §6 (JSON-serializable
    # dict, not the stix2 object).
    all_objects = list(identities.values()) + objs
    bundle = Bundle(objects=all_objects, allow_custom=True)
    return json.loads(bundle.serialize())


def _psl_version() -> str:
    # 惰性导入:PSL 表全量规则首次查询才加载,_psl 模块 import 便宜
    # (只读文件头版本行),但让 _stix_export 的依赖图保持最小。
    from . import _psl
    return _psl.PSL_VERSION


def _get_src_reliability(name: str) -> float:
    from ._merge import effective_reliability
    return effective_reliability(name)


def _is_authoritative(name: str) -> list[str]:
    from ._merge import AUTHORITATIVE_SOURCES
    return [
        field for field, sources in AUTHORITATIVE_SOURCES.items()
        if name in sources
    ]
