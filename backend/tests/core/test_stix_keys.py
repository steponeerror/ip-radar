"""#984 B4:键 STIX 导出 to_stix_bundle_for_key + GET /api/stix?q=
(契约 cut1/api-contract.md §4;设计稿 §H;裁决第三轮 15:注册域关系用
related-to、键对象用库规范确定性 id)。

钉什么:三种键型的对象类型与 Indicator pattern;无指控不产 Indicator;
subdomain-of 关系 → related-to(目标 = 注册域 domain-name,无
confidence);确定性 id(域名/URL/file/Indicator/Relationship 两次导出
相同);IP 键走老端点同一套(去易变字段后逐字节相等);400 invalid_key
信封(空 q / 认不出);HTTP 级端点用例(假键源:真实 lookup_key 形状、
allowed_sources 收窄 identity、_key_related 接线、stix2 缺失 501)。
"""
import asyncio
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

import pytest
from fastapi.testclient import TestClient

import main
from conftest import SAME_ORIGIN, KEY_JWT_SECRET
from ipdb import _apikeys, _auth
from ipdb._stix_export import to_stix_bundle_for_key
from ipdb._sources._base import CsvSource

import stix2 as _stix2  # noqa: F401  # 生产依赖(#1596):导入失败就该红,不再静默 skip


def _accusing_result(value):
    """Registry.lookup_key 返回形状(#678 B2 to_dict 字典形,非 dataclass):
    一条指控分类(phishing/malicious)+ 一条纯存档分类(blacklist/
    informational,AS-1:不产 Indicator)。"""
    return {
        "key": value, "key_type": None, "raw": value,
        "classifications": {
            "phishing": {
                "type": "phishing", "verdict": "malicious", "detected": True,
                "confidence": 80, "algorithm": "corroboration",
                "corroborated": False, "reporter_total": 1,
                "verdict_conflict": False, "has_archive": False,
                "malware_names": [],
                "details": [{"source": "phishfeed", "verdict": "malicious",
                             "reliability": 0.8}],
                "detail_families": [], "detail_first_seen": None,
                "detail_last_seen": None,
                "sources": [{"source": "phishfeed", "value": value,
                             "reliability": 0.8, "authoritative": True}],
            },
            "blacklist": {
                "type": "blacklist", "verdict": "informational",
                "detected": True, "confidence": 0, "algorithm": "corroboration",
                "corroborated": False, "reporter_total": 1,
                "verdict_conflict": False, "has_archive": True,
                "malware_names": [],
                "details": [{"source": "archiver", "verdict": "informational",
                             "reliability": 0.9}],
                "detail_families": [], "detail_first_seen": None,
                "detail_last_seen": None,
                "sources": [{"source": "archiver", "value": value,
                             "reliability": 0.9, "authoritative": False}],
            },
        },
        "attributes": {}, "threat": {}, "error": None,
    }


RELATED = [{"type": "domain", "value": "example.com",
            "relation": "subdomain-of", "first_seen": None,
            "last_seen": None, "observations": None, "trigger": None}]


def _types(bundle):
    return [o["type"] for o in bundle["objects"]]


# ── 三种键型:对象 + Indicator pattern ──────────────────────────────

def test_key_bundle_identity_carries_attribution_for_declaring_sources():
    """#1792 评审 P2-2:键路 to_stix_bundle_for_key 的 identity 池同样
    接 x_ipradar_attribution(#1791 署名到输出面)—— 声明源
    (x4bnet_vpn)identity 出键,未声明的 feodo 不出。"""
    r = _accusing_result("www.example.com")
    r["classifications"]["phishing"]["sources"] = [
        {"source": "x4bnet_vpn", "value": "www.example.com",
         "reliability": 0.7, "authoritative": False}]
    r["classifications"]["phishing"]["details"] = [
        {"source": "x4bnet_vpn", "verdict": "malicious", "reliability": 0.7}]
    # feodo 进对照组的 identity 池:进池但未声明 → 不出键(不是不进池)
    r["classifications"]["blacklist"]["sources"] = [
        {"source": "feodo", "value": "www.example.com",
         "reliability": 0.9, "authoritative": False}]
    r["classifications"]["blacklist"]["details"] = [
        {"source": "feodo", "verdict": "informational", "reliability": 0.9}]
    bundle = to_stix_bundle_for_key("domain", "www.example.com", r, [])
    assert bundle is not None
    ident = {o["name"]: o for o in bundle["objects"]
             if o["type"] == "identity"}
    assert "x_ipradar_attribution" in ident["x4bnet_vpn"]
    assert "x_ipradar_attribution" not in ident["feodo"]

def test_domain_bundle_objects_and_indicator_pattern():
    bundle = to_stix_bundle_for_key("domain", "www.example.com",
                                    _accusing_result("www.example.com"),
                                    RELATED)
    assert bundle is not None
    _stix2.parse(json.dumps(bundle), allow_custom=True)   # 往返:合法 STIX 2.1
    assert "domain-name" in _types(bundle)
    dn = next(o for o in bundle["objects"] if o["type"] == "domain-name")
    assert dn["value"] == "www.example.com"
    ind = next(o for o in bundle["objects"] if o["type"] == "indicator")
    assert ind["pattern"] == "[domain-name:value = 'www.example.com']"
    assert ind["indicator_types"] == ["phishing"]


def test_url_bundle_objects_and_indicator_pattern():
    url = "https://www.example.com/login"
    bundle = to_stix_bundle_for_key("url", url, _accusing_result(url), [])
    assert bundle is not None
    _stix2.parse(json.dumps(bundle), allow_custom=True)
    u = next(o for o in bundle["objects"] if o["type"] == "url")
    assert u["value"] == url
    ind = next(o for o in bundle["objects"] if o["type"] == "indicator")
    assert ind["pattern"] == f"[url:value = '{url}']"


def test_hash_bundle_file_object_and_pattern():
    key = "sha256:" + "ab" * 32
    bundle = to_stix_bundle_for_key("hash", key, _accusing_result(key), [])
    assert bundle is not None
    _stix2.parse(json.dumps(bundle), allow_custom=True)
    f = next(o for o in bundle["objects"] if o["type"] == "file")
    assert f["hashes"] == {"SHA-256": "ab" * 32}
    ind = next(o for o in bundle["objects"] if o["type"] == "indicator")
    assert ind["pattern"] == f"[file:hashes.'SHA-256' = '{'ab' * 32}']"


def test_archive_only_group_produces_no_indicator():
    r = _accusing_result("www.example.com")
    r["classifications"]["phishing"]["verdict"] = "informational"
    bundle = to_stix_bundle_for_key("domain", "www.example.com", r, RELATED)
    assert bundle is not None
    assert not [o for o in bundle["objects"] if o["type"] == "indicator"]


# ── 注册域关系:related-to ─────────────────────────────────────────

def test_registrable_domain_relationship():
    bundle = to_stix_bundle_for_key("domain", "www.example.com",
                                    _accusing_result("www.example.com"),
                                    RELATED)
    rels = [o for o in bundle["objects"] if o["type"] == "relationship"]
    assert len(rels) == 1
    rel = rels[0]
    assert rel["relationship_type"] == "related-to"
    assert "confidence" not in rel            # 关系不带判决
    assert "public suffix list" in rel["description"]
    dn_by_id = {o["id"]: o for o in bundle["objects"]
                if o["type"] == "domain-name"}
    target = dn_by_id[rel["target_ref"]]
    assert target["value"] == "example.com"   # 注册域
    assert rel["source_ref"] == next(
        o["id"] for o in bundle["objects"] if o["type"] == "domain-name"
        and o["value"] == "www.example.com")  # 键对象是源端
    _stix2.parse(json.dumps(bundle), allow_custom=True)


# ── 确定性 id(裁决 15:键对象用库规范确定性 id;Indicator/Relationship
#    由本函数用项目命名空间 uuid5 播种——stix2 对 SDO 默认发随机 UUIDv4) ──

def test_deterministic_ids_across_exports():
    # 缺省 related=()(fix P2-2:RELATED 不该喂给 url/hash 用例——生产
    # _key_related 对它们恒 [];域名单独带 RELATED,关系 id 的确定性仍被钉)
    def _export(key_type, value, related=()):
        return to_stix_bundle_for_key(key_type, value,
                                      _accusing_result(value), related)
    for key_type, value, related in (
            ("domain", "www.example.com", RELATED),
            ("url", "https://www.example.com/login", ()),
            ("hash", "sha256:" + "ab" * 32, ())):
        b1 = _export(key_type, value, related)
        b2 = _export(key_type, value, related)
        for t in ("domain-name", "url", "file", "indicator", "relationship"):
            ids1 = sorted(o["id"] for o in b1["objects"] if o["type"] == t)
            ids2 = sorted(o["id"] for o in b2["objects"] if o["type"] == t)
            if not ids1:
                continue   # 该键型不产此对象(url/file 互斥)
            assert ids1 == ids2, (key_type, t, ids1, ids2)


# ── 端点:IP 键走老路 + 400 信封 ────────────────────────────────────

@pytest.fixture(autouse=True)
def _hermetic_gate(monkeypatch):
    monkeypatch.setattr(main._cold_gate, "coverage_building", lambda: False)


@pytest.fixture()
def client(tmp_path, tiny_db):
    return TestClient(main.app, headers=SAME_ORIGIN)


def _strip_volatile(bundle):
    """去两次导出天然不同的字段(stix2 3.0.2 实测:created/modified/
    valid_from 每次导出都变;identity/indicator/relationship 的 id 是
    随机 UUIDv4——键路径已播种确定性 id,老 IP 路径没有,一律剥掉再比)。"""
    objs = []
    for o in bundle["objects"]:
        o = dict(o)
        for k in ("created", "modified", "valid_from"):
            o.pop(k, None)
        if o.get("type") in ("indicator", "relationship", "identity"):
            o.pop("id", None)
        objs.append(o)
    return json.dumps(objs, sort_keys=True)


@pytest.fixture()
def client_v6(tmp_path, tiny_db_v6):
    return TestClient(main.app, headers=SAME_ORIGIN)


def test_ip_key_matches_old_stix_endpoint(client):
    a = client.get("/api/stix", params={"q": "8.8.8.8"})
    b = client.get("/api/lookup/8.8.8.8/stix")
    assert a.status_code == b.status_code == 200
    assert _strip_volatile(a.json()) == _strip_volatile(b.json())


def test_ip_key_echoes_request_spelling_not_canonical(client_v6):
    """#940 同款回显请求原串:拼法不同的 v6 走新入口与老端点产出一致
    (IP 分支若把 q 先归一化再调 _stix_by_ip,本用例即红)。"""
    a = client_v6.get("/api/stix", params={"q": "2A00:1450:4001:0:0:0:0:1"})
    b = client_v6.get("/api/lookup/2A00:1450:4001:0:0:0:0:1/stix")
    assert a.status_code == b.status_code == 200
    assert _strip_volatile(a.json()) == _strip_volatile(b.json())
    addr = next(o for o in a.json()["objects"]
                if o["type"] == "ipv6-addr")
    assert addr["value"] == "2A00:1450:4001:0:0:0:0:1"


@pytest.mark.parametrize("q", ["", "   ", "not a key at all", "localhost"])
def test_invalid_or_unrecognized_key_400(client, q):
    r = client.get("/api/stix", params={"q": q})
    assert r.status_code == 400
    assert r.json()["error"]["code"] == "invalid_key"


def test_route_auth_deps_match_old_stix_route():
    def _route(path):
        for r in main.app.routes:
            if getattr(r, "path", "") == path and "GET" in getattr(r, "methods", ()):
                return r
        raise AssertionError(f"route not found: {path}")

    new, old = _route("/api/stix"), _route("/api/lookup/{ip}/stix")
    assert [d.dependency for d in new.dependencies] == \
        [d.dependency for d in old.dependencies]

    def _chain(ep):
        n = 0
        while hasattr(ep, "__wrapped__"):
            ep = ep.__wrapped__
            n += 1
        return n
    assert _chain(new.endpoint) == _chain(old.endpoint) == 2


# ── 端点:非 IP 键 HTTP 级用例(fix P1-2;假键源照
#    test_lookup_key_endpoint.py 的 _KeySrc,真实 lookup_key 形状)────

EVIDENCE = {"classification_type": "phishing", "verdict": "malicious",
            "reliability": 0.8, "confidence": 90}


class _KeySrc(CsvSource):
    """假键源(照 test_lookup_key_endpoint.py):query_key 回内存行。"""

    name = "keysrc"
    filename = "keysrc.csv"
    fields = ("marker",)
    stale_days = 1
    reliability = 0.8
    has_keys = True
    key_types = ("domain", "url", "hash")  # #1371 守卫:has_keys=True 必须声明

    def __init__(self, data_dir, rows_by_key=None):
        super().__init__(data_dir)
        self.rows_by_key = rows_by_key or {}

    def parse_row(self, row):
        return {"_ip": row[0]}

    def query_key(self, key: str) -> list[dict]:
        return list(self.rows_by_key.get(key, []))


@pytest.fixture()
def stix_client(tmp_path, tiny_db):
    from ipdb import _registry
    src = _KeySrc(tmp_path, {
        "www.example.com": [dict(EVIDENCE)],
        "https://example.com/phish": [dict(EVIDENCE)],
        "https://example.com/it's": [dict(EVIDENCE)],
        "sha256:" + "ab" * 32: [dict(EVIDENCE)],
    })
    _registry.install_sources(list(_registry.sources()) + [src])
    return TestClient(main.app, headers=SAME_ORIGIN)


def _issue(name, sources):
    asyncio.run(_auth.init_auth_db())
    _, token = asyncio.run(_apikeys.issue_key(name, sources=sources))
    return token


def test_endpoint_domain_key_three_object_types(stix_client):
    r = stix_client.get("/api/stix", params={"q": "www.example.com"})
    assert r.status_code == 200
    objs = r.json()["objects"]
    types = {o["type"] for o in objs}
    assert {"domain-name", "identity", "indicator"} <= types
    ind = next(o for o in objs if o["type"] == "indicator")
    assert ind["pattern"] == "[domain-name:value = 'www.example.com']"
    _stix2.parse(json.dumps(r.json()), allow_custom=True)   # 往返:合法 STIX 2.1


def test_endpoint_key_scope_narrows_identities(stix_client, tmp_path,
                                               monkeypatch):
    """allowed_sources 确实传进了 lookup_key:白名单外的键源不参与,
    bundle 里没有它的 identity(照 test_stream_keys 的 Bearer key 写法)。"""
    from ipdb import _registry
    b = _KeySrc(tmp_path, {"www.example.com": [dict(EVIDENCE)]})
    b.name = "keysrc-b"
    b.filename = "keysrc-b.csv"
    _registry.install_sources(list(_registry.sources()) + [b])
    monkeypatch.setenv("IP_RADAR_API_JWT_SECRET", KEY_JWT_SECRET)
    token = _issue("stix-key-scoped", sources=["keysrc"])
    plain = TestClient(main.app)   # 带 Bearer,无需同源头
    r = plain.get("/api/stix", params={"q": "www.example.com"},
                  headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 200
    names = [o["name"] for o in r.json()["objects"]
             if o["type"] == "identity"]
    assert "keysrc" in names
    assert "keysrc-b" not in names


def test_endpoint_subdomain_has_related_to(stix_client):
    """_key_related 接线:子域域名经端点产出一条 related-to,
    目标 = 指定注册域。"""
    r = stix_client.get("/api/stix", params={"q": "www.example.com"})
    assert r.status_code == 200
    objs = r.json()["objects"]
    rels = [o for o in objs if o["type"] == "relationship"]
    assert len(rels) == 1
    dn_by_id = {o["id"]: o for o in objs if o["type"] == "domain-name"}
    assert dn_by_id[rels[0]["target_ref"]]["value"] == "example.com"


def test_endpoint_url_with_quote_escaped_pattern(stix_client):
    """fix P1-1:`'` 是合法 URL 字符(键准入原样收),未转义时 stix2 建
    Indicator 校验 pattern 抛 InvalidValueError → 端点 500;现 200 且
    pattern 里的引号带 \"转义,往返合法。"""
    r = stix_client.get("/api/stix", params={"q": "https://example.com/it's"})
    assert r.status_code == 200
    ind = next(o for o in r.json()["objects"] if o["type"] == "indicator")
    assert ind["pattern"] == "[url:value = 'https://example.com/it\\'s']"
    _stix2.parse(json.dumps(r.json()), allow_custom=True)


def test_backslash_in_value_escaped_pattern():
    """fix P1-1 同理:反斜杠键准入不收(_keys.normalize_url 拒),
    转义统一处理不留例外 —— 函数级直喂钉住 \\ → \\\\ 。"""
    val = "https://example.com/a\\b"
    bundle = to_stix_bundle_for_key("url", val, _accusing_result(val), [])
    ind = next(o for o in bundle["objects"] if o["type"] == "indicator")
    assert ind["pattern"] == "[url:value = 'https://example.com/a\\\\b']"
    _stix2.parse(json.dumps(bundle), allow_custom=True)


def test_endpoint_hash_key_file_no_relationship(stix_client):
    r = stix_client.get("/api/stix",
                        params={"q": "sha256:" + "ab" * 32})
    assert r.status_code == 200
    objs = r.json()["objects"]
    assert "file" in {o["type"] for o in objs}
    assert not [o for o in objs if o["type"] == "relationship"]


def test_endpoint_non_subdomain_url_no_relationship(stix_client):
    r = stix_client.get("/api/stix",
                        params={"q": "https://example.com/phish"})
    assert r.status_code == 200
    objs = r.json()["objects"]
    assert "url" in {o["type"] for o in objs}
    assert not [o for o in objs if o["type"] == "relationship"]


def test_endpoint_501_when_stix2_missing(stix_client, monkeypatch):
    # 照 test_stix.py TestStixUnavailable:setitem 强制 ImportError →
    # to_stix_bundle_for_key 返回 None → 端点 501(无私名 patch)。
    # stix2 缺席的构建上 setitem 无害,同样 501,故不 skip。
    monkeypatch.setitem(sys.modules, "stix2", None)
    r = stix_client.get("/api/stix", params={"q": "www.example.com"})
    assert r.status_code == 501
    assert r.json()["error"]["code"] == "not_implemented"


# ── #1447 PR A:键对象带属性 x_ipradar_attributes ─────────────────

def _result_with_attributes(value):
    """_accusing_result 同形,attributes 带一条 domain_reg_date 陈述
    (lookup_key 出海字典形状:每槽一个列表,每项 {source, value, native_type})。"""
    result = _accusing_result(value)
    result["attributes"] = {
        "domain_reg_date": [{"source": "smet_nrd", "value": "2026-12-19",
                             "native_type": None}]}
    return result


def test_domain_bundle_with_attributes_carries_custom_prop():
    """属性非空 → 域名对象带 x_ipradar_attributes,形状照 IP 路
    (to_stix_bundle §2);对象 id 仍由 value 决定,stix2 往返合法。"""
    bundle = to_stix_bundle_for_key("domain", "www.example.com",
                                    _result_with_attributes("www.example.com"),
                                    [])
    assert bundle is not None
    _stix2.parse(json.dumps(bundle), allow_custom=True)   # 往返:合法 STIX 2.1
    dn = next(o for o in bundle["objects"] if o["type"] == "domain-name")
    assert dn["x_ipradar_attributes"] == {
        "domain_reg_date": [{"source": "smet_nrd", "value": "2026-12-19",
                             "native_type": None}]}
    # 评审 P3-6:属性源只给 SCO 属性,不产 Identity / Indicator
    assert all(o.get("name") != "smet_nrd"
               for o in bundle["objects"]
               if o["type"] in ("identity", "indicator"))
    # id 不变:同 value、无属性时同一个确定性 id(stix2 3.0.2
    # DomainName._id_contributing_properties == ["value"])
    plain = to_stix_bundle_for_key("domain", "www.example.com",
                                   _accusing_result("www.example.com"), [])
    dn_plain = next(o for o in plain["objects"] if o["type"] == "domain-name")
    assert dn["id"] == dn_plain["id"]


def test_domain_bundle_without_attributes_byte_identical():
    """属性为空(或缺 attributes 键)→ 不出现 x_ipradar_attributes,
    两态的键 SCO 对象逐字节相同(Identity/Bundle 的 id 与时间戳是库随机的
    uuid4/now,跨两次构造本就不等——设计稿 §H 既有事实,不在此钉)。"""
    a = to_stix_bundle_for_key("domain", "www.example.com",
                               _accusing_result("www.example.com"), RELATED)
    result = _accusing_result("www.example.com")
    del result["attributes"]                    # 键整个缺掉的另一态
    b = to_stix_bundle_for_key("domain", "www.example.com", result, RELATED)
    assert a is not None and b is not None
    assert all("x_ipradar_attributes" not in o for o in a["objects"])
    sco_a = [o for o in a["objects"] if o["type"] == "domain-name"]
    sco_b = [o for o in b["objects"] if o["type"] == "domain-name"]
    assert json.dumps(sco_a) == json.dumps(sco_b)
