"""A2 合成样本 / 计时样本的按样本 id 寻址断言 + 整体结论四值门
(任务书 §5 留给 A2 的第四件;样本进 corpus.json 后这些用例才吃得到,
找不到该样本 = 红,防「语料里没这个形状所以不红」)。"""
import pytest

from tests.core.stix_corpus import cached_bundles, corpus_meta, load_corpus

try:
    import stix2 as _stix2  # noqa: F401
    _HAS_STIX2 = True
except ImportError:
    _HAS_STIX2 = False


def _bundle_by_id(corpus_id):
    """按样本 id 取 (case, bundle);找不到 = 红(防语料缺形状时静默)。"""
    for case, bundle in cached_bundles():
        if case.id == corpus_id:
            return case, bundle
    raise AssertionError(f"corpus has no sample {corpus_id!r}")


def _bundle_objs(bundle, t):
    return [o for o in bundle["objects"] if o.get("type") == t]


def _ev(bundle):
    return [o for o in _bundle_objs(bundle, "indicator")
            if "x_ipradar_source" in o]


def _fused(bundle):
    return [o for o in _bundle_objs(bundle, "indicator")
            if "x_ipradar_source" not in o]


def _one(cid):
    case, bundle = _bundle_by_id(cid)
    return case, bundle


# 零行源名单(出证据行的;地理/属性类源不出证据行不在此列)——
# 与 dev/678-a2/add_synthetic_a2.py 的 ZERO_ROW_SOURCES 保持一致
ZERO_ROW_SOURCES = frozenset({
    "abuseipdb", "binarydefense", "blocklist_de", "bruteforce",
    "cps_collected_iocs", "danmeuk_tor", "dshield", "echelon",
    "f3csystems", "gorkemgun_sgb_blocklist", "greensnow", "honyport",
    "hookzof", "insightflare_asn_blocklist", "ipsum", "knock_knock",
    "maltrail_mass_scanner", "metowolf_iplist", "mirage_feed",
    "nerd_medconf", "otx", "otx_subscribed", "reportedip", "rtbh",
    "scanner_ranges", "stopforumspam", "sw_scanners", "sw_threats",
    "thespeedx", "threatcluster", "tor_exits", "turris_greylist",
    "voipbl",
})


@pytest.mark.skipif(not _HAS_STIX2, reason="stix2 未安装")
def test_syn_a2_accusing_comment():
    _, b = _one("syn-a2-accusing-comment")
    ev = _ev(b)
    assert len(ev) == 1
    assert ev[0]["description"] == "OPS comment marker: this box phones home"


@pytest.mark.skipif(not _HAS_STIX2, reason="stix2 未安装")
def test_syn_a2_other_comment():
    _, b = _one("syn-a2-other-comment")
    od = _bundle_objs(b, "observed-data")
    assert len(od) == 1
    assert od[0].get("x_ipradar_comment") == \
        "sinkhole note: resolved to benign sinkhole"


@pytest.mark.skipif(not _HAS_STIX2, reason="stix2 未安装")
def test_syn_a2_source_refs():
    _, b = _one("syn-a2-source-refs")
    ev = _ev(b)
    assert ev[0]["x_ipradar_source_refs"] == {
        "url": "https://example.test/ioc/1", "report_id": "42"}


@pytest.mark.skipif(not _HAS_STIX2, reason="stix2 未安装")
def test_syn_a2_ts_spellings():
    _, b = _one("syn-a2-ts-spellings")
    ev = _ev(b)
    got = {o["x_ipradar_first_seen"] for o in ev}
    assert got == {"2026-06-01T12:00:00+00:00", "2026-06-01",
                   "2026-06-01T12:00:00.123456+00:00", "not-a-timestamp",
                   "2026-06-01T20:00:00+08:00"}
    assert len(ev) == 5 and all(o["x_ipradar_row_count"] == 1 for o in ev), (
        "5 种拼写各自成对象,原串不归一(任务书原定的 Z 行同 id 对被 1b 门"
        "否决:合并对象只保首行原串,过不了 roundtrip;见 worklog 偏离)")

@pytest.mark.skipif(not _HAS_STIX2, reason="stix2 未安装")
def test_syn_a2_native_confidence_odd():
    _, b = _one("syn-a2-native-confidence-odd")
    ev = _ev(b)
    assert sorted(o["x_ipradar_native_confidence"] for o in ev) == [0, 62.5, 150]
    assert all("confidence" not in o for o in ev), "证据行不该有标准 confidence"


@pytest.mark.skipif(not _HAS_STIX2, reason="stix2 未安装")
def test_syn_a2_dup_tags():
    _, b = _one("syn-a2-dup-tags")
    ev = _ev(b)
    assert len(ev) == 1, "两行同 id 必须合并成一个证据对象"
    assert ev[0]["x_ipradar_row_count"] == 2
    assert ev[0]["labels"] == ["c2", "c2"], "labels 原样保留(不去重)"


@pytest.mark.skipif(not _HAS_STIX2, reason="stix2 未安装")
def test_syn_a2_voting_detected_false():
    _, b = _one("syn-a2-voting-detected-false")
    fused = _fused(b)
    voting = [o for o in fused
              if o["x_classification_type"] == "blacklist"]
    assert voting and voting[0]["x_algorithm"] == "voting"
    assert "(voting)" in voting[0]["name"], "融合 Indicator 名带算法名(voting)"
    assert any(o.get("x_ipradar_detected") is False for o in fused), \
        "detected=False 的组要落 x_ipradar_detected=False(改成恒 True 要红)"


@pytest.mark.skipif(not _HAS_STIX2, reason="stix2 未安装")
def test_syn_a2_error_no_rows():
    case, b = _one("syn-a2-error-no-rows")
    report = next(o for o in b["objects"] if o.get("type") == "report")
    assert report.get("x_ipradar_error") == "source rebuild in progress"
    assert not report.get("labels")
    assert not _ev(b) and not _fused(b)
    target = [o for o in b["objects"] if o.get("type") == "ipv4-addr"]
    assert report["object_refs"] == [target[0]["id"]], \
        "object_refs 只剩被查对象"


@pytest.mark.skipif(not _HAS_STIX2, reason="stix2 未安装")
def test_syn_a2_raw_differs():
    for cid in ("syn-a2-raw-differs-domain-upper",
                "syn-a2-raw-differs-domain-dot",
                "syn-a2-raw-differs-url-host"):
        case, b = _one(cid)
        raw = case.key_out["key"]["raw"]
        value = case.key_out["key"]["value"]
        assert raw != value
        ttype = {"ipv4": "ipv4-addr", "ipv6": "ipv6-addr",
                 "domain": "domain-name", "url": "url"}[
            case.key_out["key"]["type"]]
        target = _bundle_objs(b, ttype)
        assert target and target[0]["x_ipradar_raw_input"] == raw


@pytest.mark.skipif(not _HAS_STIX2, reason="stix2 未安装")
def test_syn_a2_subdomain_attrs():
    _, b = _one("syn-a2-subdomain-attrs")
    radar = _identity_by_name(b, "ip-radar")
    rels = [o for o in _bundle_objs(b, "relationship")
            if o.get("created_by_ref") == radar[0]["id"]
            and o.get("x_ipradar_relation") == "subdomain-of"]
    assert len(rels) == 1
    assert rels
    r = rels[0]
    assert r.get("x_ipradar_first_seen") == "2026-05-01T00:00:00+00:00"
    assert r.get("x_ipradar_last_seen") == "2026-05-02T00:00:00+00:00"
    assert r.get("x_ipradar_observations") == 3
    assert r.get("x_ipradar_trigger") == "cert"


def _identity_by_name(b, name):
    return [o for o in _bundle_objs(b, "identity")
            if o.get("name") == name]


@pytest.mark.skipif(not _HAS_STIX2, reason="stix2 未安装")
def test_syn_a2_republish_both():
    _, b = _one("syn-a2-republish-both-ends")
    src = _identity_by_name(b, "danmeuk_tor")
    orig = _identity_by_name(b, "tor_exits")
    assert src and orig
    rels = [o for o in _bundle_objs(b, "relationship")
            if o.get("relationship_type") == "derived-from"
            and o.get("source_ref") == src[0]["id"]
            and o.get("target_ref") == orig[0]["id"]]
    assert rels, "转载两端身份齐时必须出 derived-from"


@pytest.mark.skipif(not _HAS_STIX2, reason="stix2 未安装")
def test_syn_a2_republish_one_end():
    _, b = _one("syn-a2-republish-one-end")
    src = _identity_by_name(b, "maltrail_mass_scanner")
    assert src
    assert not [o for o in _bundle_objs(b, "relationship")
                if o.get("source_ref") == src[0]["id"]], \
        "另一端身份不在包里时不出关系(宁少算)"


@pytest.mark.skipif(not _HAS_STIX2, reason="stix2 未安装")
def test_syn_a2_authoritative():
    _, b = _one("syn-a2-authoritative-source")
    ident = _identity_by_name(b, "rir_abuse")
    assert ident and ident[0].get("x_authoritative"), \
        "权威源身份要带非空 x_authoritative"


@pytest.mark.skipif(not _HAS_STIX2, reason="stix2 未安装")
def test_syn_a2_no_location():
    case, b = _one("syn-a2-no-location-no-asn")
    assert not _bundle_objs(b, "location")
    assert not _bundle_objs(b, "autonomous-system")
    lookup = next(o for o in b["objects"] if o.get("type") == "report")
    assert lookup["x_ipradar_lookup"]["result"]["city"]["value"] == "Berlin"
    assert lookup["x_ipradar_lookup"]["result"]["location"]["lat"] == 52.52, \
        "经纬度以真实形状( lat / lon)留在原样块里"


@pytest.mark.skipif(not _HAS_STIX2, reason="stix2 未安装")
def test_syn_a2_asn_zero():
    _, b = _one("syn-a2-asn-zero")
    assert not _bundle_objs(b, "autonomous-system"), "ASN 0 不产 AS 对象"


@pytest.mark.skipif(not _HAS_STIX2, reason="stix2 未安装")
def test_syn_a2_zero_row_sources():
    _, b = _one("syn-a2-zero-row-sources")
    names = {o.get("name") for o in _bundle_objs(b, "identity")}
    missing = ZERO_ROW_SOURCES - names
    assert not missing, f"零行源缺身份对象: {sorted(missing)}"


@pytest.mark.skipif(not _HAS_STIX2, reason="stix2 未安装")
def test_perf_samples_row_totals():
    for cid, want in (("perf-60", 60), ("perf-120", 120)):
        _, b = _one(cid)
        produced = _ev(b)
        total = sum(int(o.get("x_ipradar_row_count", 1)) for o in produced)
        assert total == want, f"{cid}: Σ row_count {total} != {want}"


@pytest.mark.skipif(not _HAS_STIX2, reason="stix2 未安装")
def test_report_verdict_values_match_result_threat():
    """整体结论四值:report 的 x_ipradar_verdict / x_ipradar_confidence /
    x_ipradar_first_hand_source_count / x_ipradar_is_cdn 直接等于
    result["threat"] 的同名四个值(A1 评审 P2-4:任何一个改成恒写 False
    要让本用例红)。"""
    errors = []
    for case, bundle in cached_bundles():
        report = next(o for o in bundle["objects"]
                      if o.get("type") == "report")
        threat = case.key_out["result"].get("threat") or {}
        for attr, key in (("x_ipradar_verdict", "verdict"),
                          ("x_ipradar_confidence", "confidence"),
                          ("x_ipradar_first_hand_source_count",
                           "first_hand_source_count"),
                          ("x_ipradar_is_cdn", "is_cdn")):
            if report.get(attr) != threat.get(key):
                errors.append(
                    f"{case.id}: report.{attr} {report.get(attr)!r} != "
                    f"threat.{key} {threat.get(key)!r}")
    assert not errors, "\n".join(errors)
