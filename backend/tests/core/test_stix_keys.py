"""#984 B4:键 STIX 导出 to_stix_bundle_for_key + GET /api/stix?q=
(契约 cut1/api-contract.md §4;设计稿 §H;裁决第三轮 15:注册域关系用
related-to、键对象用库规范确定性 id)。

钉什么:三种键型的对象类型与 Indicator pattern;无指控不产 Indicator;
subdomain-of 关系 → related-to(目标 = 注册域 domain-name,无
confidence);确定性 id(域名/URL/file/Indicator/Relationship 两次导出
相同);IP 键走老端点同一套(去易变字段后逐字节相等);400 invalid_key
信封(空 q / 认不出)。
"""
import asyncio
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

import pytest
from fastapi.testclient import TestClient

import main
from conftest import SAME_ORIGIN
from ipdb._stix_export import to_stix_bundle_for_key

try:
    import stix2 as _stix2  # noqa: F401
    _HAS_STIX2 = True
except ImportError:
    _HAS_STIX2 = False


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

@pytest.mark.skipif(not _HAS_STIX2, reason="stix2 not installed")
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


@pytest.mark.skipif(not _HAS_STIX2, reason="stix2 not installed")
def test_url_bundle_objects_and_indicator_pattern():
    url = "https://www.example.com/login"
    bundle = to_stix_bundle_for_key("url", url, _accusing_result(url), [])
    assert bundle is not None
    _stix2.parse(json.dumps(bundle), allow_custom=True)
    u = next(o for o in bundle["objects"] if o["type"] == "url")
    assert u["value"] == url
    ind = next(o for o in bundle["objects"] if o["type"] == "indicator")
    assert ind["pattern"] == f"[url:value = '{url}']"


@pytest.mark.skipif(not _HAS_STIX2, reason="stix2 not installed")
def test_hash_bundle_file_object_and_pattern():
    key = "sha256:" + "ab" * 32
    bundle = to_stix_bundle_for_key("hash", key, _accusing_result(key), [])
    assert bundle is not None
    _stix2.parse(json.dumps(bundle), allow_custom=True)
    f = next(o for o in bundle["objects"] if o["type"] == "file")
    assert f["hashes"] == {"SHA-256": "ab" * 32}
    ind = next(o for o in bundle["objects"] if o["type"] == "indicator")
    assert ind["pattern"] == f"[file:hashes.'SHA-256' = '{'ab' * 32}']"


@pytest.mark.skipif(not _HAS_STIX2, reason="stix2 not installed")
def test_archive_only_group_produces_no_indicator():
    r = _accusing_result("www.example.com")
    r["classifications"]["phishing"]["verdict"] = "informational"
    bundle = to_stix_bundle_for_key("domain", "www.example.com", r, RELATED)
    assert bundle is not None
    assert not [o for o in bundle["objects"] if o["type"] == "indicator"]


# ── 注册域关系:related-to ─────────────────────────────────────────

@pytest.mark.skipif(not _HAS_STIX2, reason="stix2 not installed")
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

@pytest.mark.skipif(not _HAS_STIX2, reason="stix2 not installed")
def test_deterministic_ids_across_exports():
    def _export(key_type, value, related=RELATED):
        return to_stix_bundle_for_key(key_type, value,
                                      _accusing_result(value), related)
    for key_type, value in (("domain", "www.example.com"),
                            ("url", "https://www.example.com/login"),
                            ("hash", "sha256:" + "ab" * 32)):
        b1 = _export(key_type, value)
        b2 = _export(key_type, value)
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
