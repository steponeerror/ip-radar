"""STIX 2.1 Bundle export adapter — STIX modules (`_stix_build.py`) also
import stix2.

stix2 ships with the image (pre-installed via requirements.txt) — STIX export
works out of the box. The ImportError path below is a defensive fallback for
trimmed deployments that drop the dependency: with stix2 missing,
to_stix_bundle() returns None (and the endpoint answers 501).
"""
import json
import logging
from collections.abc import Callable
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

# 导出面按源摘除(#1747,2026-12-21 所有者裁「按推荐」):ipinfo_lite 条款允许向自己的终端用户
# 「display」,但禁止向任何第三方 reproduce/distribute 数据库 —— 查询结果
# 里的展示不动,导出产物(STIX bundle)里不再出现该源的逐源字段(署名
# identity、属性陈述、指标 extension 的 sources/details)。greensnow /
# ip2proxy 走许可停用·代码钉死(见 _registry._LICENSE_DISABLED),不在此表:
# 停用后查询面就没有它们的证据,导出面自然不会出现。摘除的是逐源字段,
# 融合值本身(如 country/asn 的胜出值)不可按源拆,保持不动。
_EXPORT_EXCLUDED_SOURCES = frozenset({"ipinfo_lite"})


def _stmt_source(stmt) -> str | None:
    """属性陈述的源名(dict 形与对象形两算;dict 是查询接口 JSON 形)。"""
    return stmt.get("source") if isinstance(stmt, dict) else getattr(stmt, "source", None)


def _strip_excluded_result(result: dict) -> dict:
    """查询结果 dict 的导出投影:剔除 _EXPORT_EXCLUDED_SOURCES 里各源的
    逐源条目(多值字段 sources、attributes 陈述、classifications 的
    sources/details),融合值与置信度不动。不含被摘源时返回内容等价的
    新 dict(逐字节不变,老 bundle 契约不漂)。只读入参,不深拷贝未触及
    的子结构 —— 调用方(bundle_for)本就只读。"""
    out = dict(result)
    for mf in ("asn", "country", "as_name", "ip_range"):
        slot = out.get(mf)
        if isinstance(slot, dict) and slot.get("sources"):
            slot = dict(slot)
            slot["sources"] = [s for s in slot["sources"]
                               if s.get("source") not in _EXPORT_EXCLUDED_SOURCES]
            out[mf] = slot
    attrs = out.get("attributes")
    if isinstance(attrs, dict):
        attrs = {k: [s for s in stmts if _stmt_source(s) not in _EXPORT_EXCLUDED_SOURCES]
                 for k, stmts in attrs.items()}
        out["attributes"] = attrs
    classifs = out.get("classifications")
    if isinstance(classifs, dict):
        classifs = dict(classifs)
        for ctype, ca in classifs.items():
            if not isinstance(ca, dict):
                continue
            ca = dict(ca)
            if ca.get("sources"):
                ca["sources"] = [s for s in ca["sources"]
                                 if s.get("source") not in _EXPORT_EXCLUDED_SOURCES]
            if ca.get("details"):
                ca["details"] = [d for d in ca["details"]
                                 if d.get("source") not in _EXPORT_EXCLUDED_SOURCES]
            classifs[ctype] = ca
        out["classifications"] = classifs
    return out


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
    "offensive-ai-agent":  "malicious-activity",  # Q17 2026-12-18 所有者裁:导出连续,下游零改动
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

    # 1. Identity SCOs — one per participating source(#1747:导出摘除表
    # 里的源不出 identity,见模块顶 _EXPORT_EXCLUDED_SOURCES 注)
    identities = {}
    seen_sources = set()
    for mf in [lr.country, lr.asn, lr.as_name, lr.ip_range]:
        for s in mf.sources:
            if s.source in _EXPORT_EXCLUDED_SOURCES:
                continue
            seen_sources.add(s.source)
    for ca in lr.classifications.values():
        for s in ca.sources:
            # #1747 评审 P2-4(摘除不彻底):分类段同样不显被摘源 —— 今天
            # 对 ipinfo_lite 无实效(它只产地理/网段标量),但属性/分类两条
            # 摘除路径不能只做一半。
            if s.source in _EXPORT_EXCLUDED_SOURCES:
                continue
            seen_sources.add(s.source)

    # sorted before building: set iteration order varies with PYTHONHASHSEED
    # (#1153, same class as #1062); Identity name order is stable
    # across processes (ids are random uuid4, only the name order is fixed).
    for src_name in sorted(seen_sources):
        identities[src_name] = Identity(
            name=src_name,
            identity_class="system",
            x_reliability=_get_src_reliability(src_name),
            x_authoritative=_is_authoritative(src_name),
            allow_custom=True,
            **_identity_attribution_kw(src_name),
        )

    # 2. Address SCO — family-dispatched (PR2 spec §5.2); lr.ip is the
    # compressed canonical form end-to-end (PR1 Q5). Custom props (richness
    # spec §4.5): CDN flag always, asset-attribute bag only when non-empty.
    # #1747 评审 P2-3:被摘后变空的属性键整个丢掉(既有「属性非空才加键」
    # 口径;留 `{"is_vpn": []}` 会把空键钉成预期输出)。
    _x_attrs = {}
    for k, stmts in lr.attributes.items():
        kept = [{"source": s.source, "value": s.value,
                 "native_type": s.native_type} for s in stmts
                if s.source not in _EXPORT_EXCLUDED_SOURCES]
        if kept:
            _x_attrs[k] = kept
    _x_attrs = _x_attrs or None
    is_v6 = ":" in lr.ip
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
            [d for d in ca.details
             if d.get("verdict") in _ACCUSING
             and d.get("source") not in _EXPORT_EXCLUDED_SOURCES])  # #1747 P2-4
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
                        if s.source not in _EXPORT_EXCLUDED_SOURCES
                    ],
                    # per-source detail records (each carries its full `extra`
                    # bag, so novel fields like port/sample_hash surface here)
                    "details": [dict(d) for d in ca.details
                                if d.get("source") not in _EXPORT_EXCLUDED_SOURCES],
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

    # #1747:导出摘除表里的源先从结果投影里剔掉(identity 池、属性袋与
    # 指标 extension 都从这里读;不含被摘源时逐字节不变)。
    result = _strip_excluded_result(result)

    # 1. Identity SCOs — one per participating source (same shape as
    # to_stix_bundle §1; key results carry no geo fields, so classifications
    # are the only source pool).
    seen_sources = set()
    for ca in result["classifications"].values():
        for s in ca["sources"]:
            seen_sources.add(s["source"])
    identities = {}
    # sorted before building: set iteration order varies with PYTHONHASHSEED
    # (#1153, same class as #1062); Identity name order is stable
    # across processes (ids are random uuid4, only the name order is fixed).
    for src_name in sorted(seen_sources):
        identities[src_name] = Identity(
            name=src_name,
            identity_class="system",
            x_reliability=_get_src_reliability(src_name),
            x_authoritative=_is_authoritative(src_name),
            allow_custom=True,
            **_identity_attribution_kw(src_name),
        )

    # 2. Key SCO — no explicit id: stix2 computes the spec's deterministic
    # UUIDv5 id, so other STIX tools exporting the same value converge on the
    # same id (ruling 3 #15; design draft §H 实测). This intentionally differs
    # from the IP objects' project namespace.
    # #1447 PR A:属性非空时在键对象上加 x_ipradar_attributes(裁决待人裁 7
    # 按推荐:照 IP 路 to_stix_bundle §2 的形状;库里的键 SCO 的 id 只由
    # value/hashes 决定,加自定义属性不改 id;属性为空不加键——无属性的
    # 键输出逐字节不变,test_stix_keys 两用例钉住)。#1747 评审 P2-3:被摘
    # 后变空的键同样丢掉(入口投影已滤语句,这里只滤空键)。
    _x_attrs = {}
    for k, stmts in (result.get("attributes") or {}).items():
        kept = [(s if isinstance(s, dict) else
                 {"source": s.source, "value": s.value,
                  "native_type": s.native_type})
                for s in stmts]
        if kept:
            _x_attrs[k] = kept
    _x_attrs = _x_attrs or None
    _sco_kw = (dict(allow_custom=True, x_ipradar_attributes=_x_attrs)
               if _x_attrs else {})
    if key_type == "domain":
        key_sco = DomainName(value=value, **_sco_kw)
    elif key_type == "url":
        key_sco = URL(value=value, **_sco_kw)
    elif key_type == "hash":
        algo, _, hexdigest = value.partition(":")
        key_sco = File(hashes={_HASH_KEY_BY_ALGO[algo]: hexdigest}, **_sco_kw)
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
    # 旧形状的手搭测试字典没有这个键,保持老行为);哈希行不带 confidence
    # 属性、不写 x_algorithm、扩展块里不写 confidence / algorithm
    # (哈希不打分,#1041)。
    # Indicator 门(#1667 方案件 Q4 裁):哈希行与另一条出口(to_stix_bundle,
    # 看组判定词)同口径 —— 门只看组 verdict ∈ _ACCUSING,不看顶层
    # conclusion。#1667 前 = conclusion != "malicious" 不出;顶层结论层改为
    # 保留档位(只有可疑行 → suspicious)后,若仍按 conclusion 门,5,731 个
    # 只有可疑行的哈希会丢 Indicator(改显示层动了导出层)。组门下这批键的
    # Indicator 逐字节不变(x_verdict 本来就是组词 suspicious)。
    is_hash_row = "conclusion" in result
    for ctype, ca in result["classifications"].items():
        if ca["verdict"] not in _ACCUSING:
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


# 我们产的 indicates 关系的署名(许可第②条在导出里的落点,主会话裁定
# 2026-12-09):按证据行的 source 读源类 attribution 声明(#1742:唯一
# 出处 = _sources/_base.py 的 ClassVar,旧导出侧静态表已删——两份表
# 早晚会漂,漂了是许可违规;字节级比对 dev/stix-attrib-bytecheck.py
# 改前后 cmp 一致)。display 只进关系 description 的「attributed by
# <名>」;source_name = 声明 name 小写(stix external_references 的
# 自由文本名,ransomware_live 恰与旧表逐字相同);license_note 拼进
# description(缺省只有 "Source: <名>")。缺声明的源不产这条关系、
# 记 warning(宁少算):由 test_related_objects.py 的署名守卫测试钉死
# (#1742 裁决 = warning 改测试红;运行侧保留跳过 + warning 是兜底
# 可见性——导出是离线动作,但端点对 append 阶段异常本来就回 200 +
# 不追加的 bundle,抛错并不能真正「停」,测试红才是硬闸)。
def _source_attribution(source_name: str) -> dict | None:
    from . import _registry   # 惰性导入:与 _psl_version 同款,压依赖图
    src = _registry.default.find_source(source_name)
    attr = getattr(src, "attribution", None) if src is not None else None
    if not attr or not attr.get("name") or not attr.get("url"):
        return None
    note = attr.get("license_note")
    return {
        "source_name": attr["name"].lower(),
        "url": attr["url"],
        "display": attr["name"],
        "description": "Source: " + attr["name"]
                       + (f" — {note}" if note else ""),
    }


def _identity_attribution_kw(src_name: str) -> dict:
    """#1792 评审 P1-1(修 #1791 声明不达输出面):bundle 级署名出口 ——
    声明了 attribution 的源,identity 带 x_ipradar_attribution(url +
    license_note 描述);无声明的源不加键(含该源以外的 bundle 逐字节
    不变,#1447「属性非空才加键」同款口径)。indicates 关系路径
    (#1742 _source_attribution)只覆盖 has_related_objects 源,这里补
    上无相关对象源(x4bnet_vpn 等)的署名面。"""
    attr = _source_attribution(src_name)
    if attr is None:
        return {}
    return {"x_ipradar_attribution": {"url": attr["url"],
                                      "description": attr["description"]}}


def append_related_objects(bundle: dict, key_type: str, value: str,
                           result: dict, related_objects: list[dict],
                           stix_objects: Callable[[list[str]], dict[str, dict]]) -> dict:
    """把发布者的关联对象与关系追加进已导出的 bundle(#1017 B2,任务书
    §4.5)。只追加:bundle 里原有的对象一个字段不改(测试 13 钉);
    related_objects 为空原样返回(无证据时,去掉每次导出都会变的
    bundle id、随机对象 id 与时间戳后导出与改前相同,测试 12/14 钉)。

    bundle:to_stix_bundle / to_stix_bundle_for_key 返回的解析后 JSON 字典
    (objects 是列表)。key_type / value:键型与规范键(我们产的关系 id
    用项目命名空间 uuid5,种子 "indicates|<键型>|<键值>|<分类>|<团伙 id>",
    两次导出相同)。result:Registry.lookup_key / LookupResult.to_dict 的
    字典(有 classifications)。related_objects:Registry.related_objects
    的输出。stix_objects:取数回调(ids -> {id: 原始对象}),端点侧由各
    has_related_objects 源的 stix_objects 合成。

    追加的内容,顺序固定(除库产时间戳外,两次导出相同):
    ① 发布者原始对象 —— related_objects 每项的 object.stix_id、
       relationship_id 指向的关系对象、这些对象的 created_by_ref /
       object_marking_refs 指向的 identity / marking-definition、本源证据
       行 extra.indicator_stix_id 指向的发布者 indicator(带着它,发布者
       那条 indicates 关系在 bundle 里才不悬空),全部按 id 排序后原样
       追加,一个字段不改;已在 bundle 里的 id 跳过(不重复追加)。
    ② 我们产的关系 —— 每个指控分类(verdict ∈ _ACCUSING)且分类里有本源
       证据行:对 bundle 里该分类的 Indicator(x_classification_type ==
       分类)向团伙(related_objects 里 indicates/out 的 intrusion-set)
       追加一条 indicates;同一分类同一团伙只一条;找不到对应 Indicator
       就不追加(不抛)。
    """
    if not related_objects:
        return bundle
    objects = bundle.get("objects")
    if not isinstance(objects, list):
        return bundle

    # ① 收 id → 一次回调取回 → 补第二轮(identity / marking-definition)
    # → 按 id 排序逐个原样追加。
    existing_ids = {o.get("id") for o in objects}
    fetch_ids: list[str] = []
    for item in related_objects:
        obj = item.get("object") or {}
        sid = obj.get("stix_id")
        if isinstance(sid, str) and sid:
            fetch_ids.append(sid)
        rid = item.get("relationship_id")
        if isinstance(rid, str) and rid:
            fetch_ids.append(rid)
    # 发布者 indicator 的收集面:related_objects 里出现过的源(不钉死
    # ransomware_live —— 关系对象是哪个源的,它的指标 id 就从哪个源的证据
    # 行拿;任务书 §4.5 的「本源」按这个口径,#1017 实现选择)。
    rel_sources = {item.get("source") for item in related_objects
                   if isinstance(item.get("source"), str)}
    for ca in (result.get("classifications") or {}).values():
        for d in ca.get("details") or []:
            if d.get("source") not in rel_sources:
                continue
            iid = (d.get("extra") or {}).get("indicator_stix_id")
            if isinstance(iid, str) and iid:
                fetch_ids.append(iid)
    fetched: dict[str, dict] = {}
    if fetch_ids:
        fetched.update(stix_objects(fetch_ids))
        # 第一轮取回的对象经 created_by_ref / object_marking_refs 引到的
        # identity / marking-definition 也要进 bundle(B1 索引保证这两类
        # 对象在场:标记定义一律进索引,identity 随 created_by_ref 收)。
        round2: list[str] = []
        for o in fetched.values():
            ref = o.get("created_by_ref")
            if isinstance(ref, str) and ref not in fetched:
                round2.append(ref)
            for ref in o.get("object_marking_refs") or []:
                if isinstance(ref, str) and ref not in fetched:
                    round2.append(ref)
            # 关系两端也收(fix-B2 ②:B1 会把关系 id 回退成「该团伙第一条
            # indicates」,另一端是别的发布者对象,不在第一轮取回集里)。
            if o.get("type") == "relationship":
                for ref in (o.get("source_ref"), o.get("target_ref")):
                    if isinstance(ref, str) and ref not in fetched:
                        round2.append(ref)
        if round2:
            fetched.update(stix_objects(round2))
    for oid in sorted(k for k in fetched
                      if isinstance(k, str) and k not in existing_ids):
        objects.append(fetched[oid])

    # ② 我们产的关系(见 docstring;id 用项目命名空间 uuid5,确定性)。
    from stix2 import Relationship  # 本函数内导入:与上方两个导出函数同款
    seen_pairs: set[tuple[str, str]] = set()
    unattributed: set = set()       # 无声明的源每名告警一条,不刷屏
    for ctype, ca in (result.get("classifications") or {}).items():
        if ca.get("verdict") not in _ACCUSING:
            continue
        rows = [d for d in ca.get("details") or []
                if d.get("source") in rel_sources]
        if not rows:
            continue
        ind = next((o for o in objects if o.get("type") == "indicator"
                    and o.get("x_classification_type") == ctype), None)
        if ind is None:
            continue      # 找不到对应 Indicator 就不追加(不抛)
        for d in rows:
            gid = (d.get("extra") or {}).get("group_stix_id")
            if not isinstance(gid, str) or not gid:
                continue
            # 署名按证据行的 source 读源类声明(fix-B2 ①,#1742 后单一
            # 出处);无声明的源不产这条关系,warning 一条(宁少算)。
            attribution = _source_attribution(d.get("source"))
            if attribution is None:
                if d.get("source") not in unattributed:
                    unattributed.add(d.get("source"))
                    logger.warning("no attribution entry for source %r; "
                                   "skipping our indicates relationship",
                                   d.get("source"))
                continue
            # 团伙对象必须在场(bundle 已有 id 或本轮取回集)才发关系
            # (fix-B2 ②:related_objects 与追加之间原始文件可能换版,
            # 团伙没取到就不发,关系不悬空)。
            if gid not in existing_ids and gid not in fetched:
                logger.warning("group object %s not in bundle or fetched; "
                               "skipping our indicates relationship", gid)
                continue
            # 只配 related_objects 里指向该团伙的 indicates/out 项。
            if not any(it.get("relationship_type") == "indicates"
                       and it.get("direction") == "out"
                       and (it.get("object") or {}).get("stix_id") == gid
                       and (it.get("object") or {}).get("stix_type")
                       == "intrusion-set" for it in related_objects):
                continue
            pair = (ctype, gid)
            if pair in seen_pairs:
                continue
            seen_pairs.add(pair)
            iid = (d.get("extra") or {}).get("indicator_stix_id") or ""
            rel = Relationship(
                id="relationship--"
                   + str(uuid5(_NS, "indicates|" + key_type + "|" + value
                               + "|" + ctype + "|" + gid)),
                relationship_type="indicates",
                source_ref=ind["id"],
                target_ref=gid,
                description=(f"attributed by {attribution['display']} "
                             f"(indicator {iid})"),
                external_references=[{
                    "source_name": attribution["source_name"],
                    "url": attribution["url"],
                    "description": attribution["description"],
                }],
                allow_custom=True,
            )
            objects.append(json.loads(rel.serialize()))
    return bundle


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
