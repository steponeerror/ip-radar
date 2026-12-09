"""#1017 B2:GET /api/lookup?q= 顶层 related_objects + STIX 导出追加
发布者对象与关系(任务书 B2-api-stix.md §4/§5)。

钉什么:
- 顶层键序 key → result → related → related_objects → resolver;
  related_objects 永远在,没有就是 [](测试 1/2);
- IP 键 / 域名键 / 哈希键都带;related 内容一个字节不变(测试 3/4);
- api_scope 不含该源 → 证据与 related_objects 都没有(测试 5);
- 源抛异常:200 + [] + 一条 warning(测试 6);
- 批查流 row.result 不带 related_objects(测试 7);
- STIX 导出:发布者对象原样追加在尾部、我们产的 indicates 关系
  (确定性 uuid5 id、署名 external_references)、只追加不改老对象、
  无证据时输出与改前相同、非法 / 保留地址仍 400(测试 9-15)。

假源照 test_stix_keys.py 的 _KeySrc(键行)+ test_asset_attributes.py
的 _Ip2ProxyFixture(IP 行走 CsvSource.rebuild → LMDB)。
"""
import copy
import json
import logging
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

import pytest
from fastapi.testclient import TestClient

import main
from conftest import SAME_ORIGIN, KEY_JWT_SECRET
from ipdb import _apikeys, _auth
from ipdb._evidence import Evidence
from ipdb._sources._base import CsvSource

try:
    import stix2 as _stix2  # noqa: F401
    _HAS_STIX2 = True
except ImportError:
    _HAS_STIX2 = False


# 全部用合法 STIX id(<type>--<uuid>):stix2 会对 bundle 里的对象、
# 我们产关系的 source_ref / target_ref 做 id 校验,假 id 会让合法性
# 测试(测试 11)误红。uuid5(NAMESPACE_URL, "rwlive-fix-<名>") 定值。
# 全部用合法 STIX id(<type>--<uuid4>):stix2 对 SDO/SRO 的 id 做
# UUIDv4 校验(v5 会被拒),我们产关系的 source_ref / target_ref 也走
# 同一校验。uuid4 定值(手挑),两次运行不变。
GROUP_ID = "intrusion-set--026e48e9-70aa-44db-9b2e-3a82d64548e9"
TECH_ID = "attack-pattern--155a0bdb-7f65-4faa-abc3-a1fb5d69de97"
REL_IND_ID = "relationship--5f11e6a9-86be-4b89-9560-dfeb1c2e1c0b"
REL_USES_ID = "relationship--55c3f779-2a95-478d-8a74-e8ec45bab6c5"
PUB_IND_ID = "indicator--b7a1c7ff-ae93-4ee4-aa67-834aaa7a44d1"
PUB_IDENT_ID = "identity--f6fd70ff-fe00-4a8b-ac56-7980a196e4ad"
# TLP 标记定义必须是规范里的那条(stix2 校验 id+created 与
# definition.tlp 绑定;真实存档里也是这个 id)
MARKING_ID = "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9"

HASH_RAW = "d41d8cd98f00b204e9800998ecf8427e"
HASH_KEY = "md5:" + HASH_RAW

# 假源交出来的原始 STIX 对象(团伙、技术、两条关系、发布者 indicator、
# 发布者 identity、marking-definition;stix_objects 原样返回)。
RAW_OBJECTS = {
    GROUP_ID: {"type": "intrusion-set", "id": GROUP_ID, "name": "akira",
               "description": "group d", "created_by_ref": PUB_IDENT_ID,
               "object_marking_refs": [MARKING_ID],
               "external_references": [{"source_name": "ransomware.live",
                                        "url": "https://www.ransomware.live/group/akira"}]},
    TECH_ID: {"type": "attack-pattern", "id": TECH_ID, "name": "T1190",
              "created_by_ref": PUB_IDENT_ID},
    REL_IND_ID: {"type": "relationship", "id": REL_IND_ID,
                 "relationship_type": "indicates", "source_ref": PUB_IND_ID,
                 "target_ref": GROUP_ID, "created_by_ref": PUB_IDENT_ID},
    REL_USES_ID: {"type": "relationship", "id": REL_USES_ID,
                  "relationship_type": "uses", "source_ref": GROUP_ID,
                  "target_ref": TECH_ID, "created_by_ref": PUB_IDENT_ID},
    # labels 照真实存档(Indicator 的必填属性,stix2 校验会查)
    PUB_IND_ID: {"type": "indicator", "id": PUB_IND_ID,
                 "pattern": f"[file:hashes.'MD5' = '{HASH_RAW}']",
                 "pattern_type": "stix", "valid_from": "2026-05-03T00:00:00Z",
                 "labels": ["hash md5"],
                 "created_by_ref": PUB_IDENT_ID},
    # identity_class 照真实存档(ransomware.live 的 identity 是
    # "organization";stix2 校验里它是 Identity 的必填属性)
    PUB_IDENT_ID: {"type": "identity", "id": PUB_IDENT_ID,
                   "name": "ransomware.live",
                   "identity_class": "organization"},
    MARKING_ID: {"type": "marking-definition", "spec_version": "2.1",
                 "id": MARKING_ID, "created": "2017-01-20T00:00:00.000Z",
                 "definition_type": "tlp", "definition": {"tlp": "white"}},
}


def _view(obj):
    """B1 契约 §4.7 的 object 七键视图(照 ransomware_live._object_view)。"""
    return {"stix_type": obj["type"], "stix_id": obj["id"],
            "name": obj.get("name"), "description": obj.get("description"),
            "first_seen": obj.get("first_seen"),
            "aliases": list(obj.get("aliases") or []),
            "tool_types": list(obj.get("tool_types") or []),
            "external_references": list(obj.get("external_references") or [])}


REL_ITEMS = [
    {"source": "fakesource", "relationship_type": "indicates",
     "direction": "out", "relationship_id": REL_IND_ID,
     "object": _view(RAW_OBJECTS[GROUP_ID])},
    {"source": "fakesource", "relationship_type": "uses",
     "direction": "out", "relationship_id": REL_USES_ID,
     "object": _view(RAW_OBJECTS[TECH_ID])},
]


def _evidence_dict():
    ev = Evidence(classification_type="c2-server", verdict="malicious",
                  reliability=0.8, confidence=90,
                  extra={"group_stix_id": GROUP_ID,
                         "indicator_stix_id": PUB_IND_ID})
    return ev.to_dict()


EVIDENCE = _evidence_dict()

DOMAIN_WITH_EVIDENCE = "www.example.com"
DOMAIN_CLEAN = "clean.example.org"


class _FakeSrc(CsvSource):
    """假关系源:IP 行走 CSV→LMDB(parse_row),键行走内存表(query_key);
    related_objects / stix_objects 回本模块造好的对象。fail=True 时
    related_objects 抛 RuntimeError(测试 6)。"""

    name = "fakesource"
    filename = "fakesource.csv"
    fields = ("is_malicious",)
    stale_days = 1
    reliability = 0.8
    verdict = "malicious"
    has_keys = True
    has_related_objects = True

    def __init__(self, data_dir, rows_by_key=None):
        super().__init__(data_dir)
        self.rows_by_key = rows_by_key or {}
        self.fail = False

    def parse_row(self, row):
        d = dict(EVIDENCE)
        d["_ip"] = row[0]
        return d

    def query_key(self, key: str) -> list[dict]:
        return list(self.rows_by_key.get(key, []))

    def related_objects(self, details) -> list[dict]:
        if self.fail:
            raise RuntimeError("fake related_objects failure")
        return copy.deepcopy(REL_ITEMS)

    def stix_objects(self, ids) -> dict[str, dict]:
        return {oid: dict(RAW_OBJECTS[oid]) for oid in ids
                if oid in RAW_OBJECTS}


@pytest.fixture(autouse=True)
def _hermetic_gate(monkeypatch):
    monkeypatch.setattr(main._cold_gate, "coverage_building", lambda: False)


@pytest.fixture()
def fake_src(tmp_path):
    """假源:IP 行写进测试数据目录(CSV→rebuild→LMDB)+ 键行内存表,
    装进注册表(正门 install_sources,先例 test_stix_keys stix_client)。"""
    from ipdb import _registry
    src = _FakeSrc(tmp_path, {
        HASH_KEY: [dict(EVIDENCE)],
        DOMAIN_WITH_EVIDENCE: [dict(EVIDENCE)],
    })
    csv = tmp_path / "fakesource.csv"
    csv.write_text("8.8.8.0/24\n")
    src.rebuild()
    _registry.install_sources(list(_registry.sources()) + [src])
    return src


@pytest.fixture()
def client(tiny_db, fake_src):
    return TestClient(main.app, headers=SAME_ORIGIN)


def _issue(name, sources):
    asyncio = __import__("asyncio")
    asyncio.run(_auth.init_auth_db())
    _, token = asyncio.run(_apikeys.issue_key(name, sources=sources))
    return token


# ── 接口:related_objects 顶层字段 ──────────────────────────────────

def test_hash_key_related_objects_shape(client):
    """测试 1:键序五元组;恰好 2 项;indicates 在前;object 八键。"""
    r = client.get("/api/lookup", params={"q": HASH_RAW})
    assert r.status_code == 200
    body = r.json()
    assert list(body) == ["key", "result", "related",
                          "related_objects", "resolver"]
    ro = body["related_objects"]
    assert len(ro) == 2
    assert ro[0]["source"] == "fakesource"
    assert ro[0]["relationship_type"] == "indicates"
    assert ro[0]["direction"] == "out"
    assert ro[0]["relationship_id"] == REL_IND_ID
    assert ro[0]["object"]["stix_id"] == GROUP_ID
    assert list(ro[0]["object"]) == ["stix_type", "stix_id", "name",
                                     "description", "first_seen",
                                     "aliases", "tool_types",
                                     "external_references"]
    assert ro[1]["relationship_type"] == "uses"
    assert ro[1]["relationship_id"] == REL_USES_ID
    assert ro[1]["object"]["stix_type"] == "attack-pattern"
    assert body["related"] == []


def test_key_without_evidence_related_objects_empty(client):
    """测试 2:没有该源证据的键 → related_objects == [];其余键照旧
    (旧测试面由 test_lookup_key_endpoint.py 全绿兜住)。"""
    body = client.get("/api/lookup", params={"q": DOMAIN_CLEAN}).json()
    assert body["related_objects"] == []
    assert list(body) == ["key", "result", "related",
                          "related_objects", "resolver"]
    assert body["related"] == [{"type": "domain", "value": "example.org",
                                "relation": "subdomain-of",
                                "first_seen": None, "last_seen": None,
                                "observations": None, "trigger": None}]


def test_ip_key_related_objects_and_result_untouched(client):
    """测试 3:IP 键 related_objects 非空;result 与老单查端点同形。"""
    a = client.get("/api/lookup", params={"q": "8.8.8.8"})
    b = client.get("/api/lookup/8.8.8.8")
    assert a.status_code == b.status_code == 200
    body = a.json()
    assert body["result"] == b.json()
    assert body["related"] == []
    assert len(body["related_objects"]) == 2
    assert body["related_objects"][0]["object"]["stix_id"] == GROUP_ID


def test_domain_key_related_and_related_objects_coexist(client):
    """测试 4:域名键既有 related(subdomain-of)又有 related_objects;
    related 内容不变。"""
    body = client.get("/api/lookup",
                      params={"q": DOMAIN_WITH_EVIDENCE}).json()
    assert body["related"] == [{"type": "domain", "value": "example.com",
                                "relation": "subdomain-of",
                                "first_seen": None, "last_seen": None,
                                "observations": None, "trigger": None}]
    assert len(body["related_objects"]) == 2
    assert body["related_objects"][0]["relationship_type"] == "indicates"


def test_scope_excludes_source_evidence_and_related(client, monkeypatch):
    """测试 5:api_scope 不含该源 → 证据与 related_objects 都没有
    (照 test_stix_keys.py:317 的 Bearer key 写法)。"""
    monkeypatch.setenv("IP_RADAR_API_JWT_SECRET", KEY_JWT_SECRET)
    token = _issue("rel-scoped", sources=["ipinfo_lite"])
    plain = TestClient(main.app)
    r = plain.get("/api/lookup", params={"q": HASH_RAW},
                  headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 200
    body = r.json()
    assert body["related_objects"] == []
    for ca in body["result"]["classifications"].values():
        assert all(d.get("source") != "fakesource" for d in ca["details"])


def test_source_raise_yields_empty_and_warning(client, fake_src, caplog):
    """测试 6:源 related_objects 抛异常 → 200 + [](换测试类自己的
    方法,不算私有名字);日志一条 warning。"""
    fake_src.fail = True
    with caplog.at_level(logging.WARNING, logger="ipdb._registry"):
        r = client.get("/api/lookup", params={"q": HASH_RAW})
    assert r.status_code == 200
    assert r.json()["related_objects"] == []
    assert any("related_objects failed" in rec.message
               for rec in caplog.records)


def test_stream_row_has_no_related_objects(client):
    """测试 7:批查流的键行 result 不带 related_objects,键集合与
    GET /api/lookup 的 result 相同。"""
    r = client.post("/api/query/stream", json={"ips": [HASH_RAW]})
    assert r.status_code == 200
    events = [json.loads(line) for line in r.text.splitlines() if line]
    rows = [e for e in events if e["type"] == "row"
            and "key_type" in e.get("result", {})]
    assert len(rows) == 1
    row_result = rows[0]["result"]
    assert "related_objects" not in row_result
    get_result = client.get("/api/lookup",
                            params={"q": HASH_RAW}).json()["result"]
    assert set(row_result) == set(get_result)
    assert set(get_result) == {"key", "key_type", "raw", "classifications",
                               "attributes", "threat", "error"}


# ── STIX 导出 ──────────────────────────────────────────────────────

def _strip_volatile(bundle, library_random_ids=False):
    """去两次导出天然不同的字段。library_random_ids=False(键路,测试
    10):只剥时间戳与库产 identity 的随机 id,relationship / indicator
    的确定性 id 保留(变异 4 要靠它变红)。True(IP 路,测试 14):老
    端点 to_stix_bundle 的 identity / indicator / relationship id 全是
    随机 uuid4,照 test_stix_keys._strip_volatile 口径全剥。"""
    objs = []
    for o in bundle["objects"]:
        o = dict(o)
        for k in ("created", "modified", "valid_from"):
            o.pop(k, None)
        t = o.get("type")
        if t == "identity" or (library_random_ids and t in
                               ("indicator", "relationship")):
            o.pop("id", None)
        objs.append(o)
    return objs


def _sorted_stripped(bundle, library_random_ids=False):
    return sorted(_strip_volatile(bundle, library_random_ids),
                  key=lambda o: json.dumps(o, sort_keys=True))


@pytest.mark.skipif(not _HAS_STIX2, reason="stix2 not installed")
def test_stix_hash_key_appends_publisher_objects(client):
    """测试 9:发布者五对象原样在 bundle;我们产的 indicates 关系
    (source_ref = 该分类 Indicator,target_ref = 团伙)带署名。"""
    r = client.get("/api/stix", params={"q": HASH_RAW})
    assert r.status_code == 200
    objs = r.json()["objects"]
    by_id = {o["id"]: o for o in objs}
    for oid in (GROUP_ID, TECH_ID, REL_USES_ID, REL_IND_ID, PUB_IND_ID,
                PUB_IDENT_ID):
        assert oid in by_id, f"missing {oid}"
        assert by_id[oid] == RAW_OBJECTS[oid]   # 原样,一个字段不改
    ours = [o for o in objs if o["type"] == "relationship"
            and o.get("relationship_type") == "indicates"
            and o.get("target_ref") == GROUP_ID
            and o["id"] != REL_IND_ID]
    assert len(ours) == 1
    ind = next(o for o in objs if o["type"] == "indicator"
               and o.get("x_classification_type") == "c2-server")
    assert ours[0]["source_ref"] == ind["id"]
    refs = ours[0]["external_references"]
    assert any(ref.get("source_name") == "ransomware.live"
               and ref.get("url") == "https://www.ransomware.live"
               for ref in refs)


@pytest.mark.skipif(not _HAS_STIX2, reason="stix2 not installed")
def test_stix_export_deterministic(client):
    """测试 10:同一键导出两次,剥掉库产易变字段后按 id 排序相等
    (我们产的关系 id 两次相同)。"""
    a = client.get("/api/stix", params={"q": HASH_RAW}).json()
    b = client.get("/api/stix", params={"q": HASH_RAW}).json()
    assert (_sorted_stripped(a) == _sorted_stripped(b))
    ids_a = {o["id"] for o in a["objects"]
             if o["type"] == "relationship"
             and o.get("target_ref") == GROUP_ID
             and o["id"] != REL_IND_ID}
    ids_b = {o["id"] for o in b["objects"]
             if o["type"] == "relationship"
             and o.get("target_ref") == GROUP_ID
             and o["id"] != REL_IND_ID}
    assert len(ids_a) == len(ids_b) == 1 and ids_a == ids_b


@pytest.mark.skipif(not _HAS_STIX2, reason="stix2 not installed")
def test_stix_bundle_parses(client):
    """测试 11:导出的 bundle 是合法 STIX 2.1(往返不抛)。"""
    bundle = client.get("/api/stix", params={"q": HASH_RAW}).json()
    _stix2.parse(json.dumps(bundle), allow_custom=True)


@pytest.mark.skipif(not _HAS_STIX2, reason="stix2 not installed")
def test_stix_key_without_evidence_no_intrusion_set(client):
    """测试 12:没有该源证据的键,导出对象里没有任何 intrusion-set
    (其余输出与改前相同由 test_stix_keys.py 全绿兜住)。"""
    objs = client.get("/api/stix",
                      params={"q": DOMAIN_CLEAN}).json()["objects"]
    assert not any(o["type"] == "intrusion-set" for o in objs)


@pytest.mark.skipif(not _HAS_STIX2, reason="stix2 not installed")
def test_append_related_objects_is_append_only(tmp_path):
    """测试 13(函数级):传入 bundle 的原有对象逐个不变、新对象接在
    尾部、传入字典没被偷改。"""
    from ipdb._stix_export import append_related_objects
    from ipdb._sources.ransomware_live import RansomwareLiveSource  # noqa: F401  (仅确保模块可导入)

    result = {
        "classifications": {"c2-server": {
            "type": "c2-server", "verdict": "malicious", "detected": True,
            "confidence": 90, "algorithm": "corroboration",
            "corroborated": False, "reporter_total": 1,
            "verdict_conflict": False, "has_archive": False,
            "malware_names": [],
            "details": [dict(EVIDENCE, source="fakesource")],
            "detail_families": [], "detail_first_seen": None,
            "detail_last_seen": None,
            "sources": [{"source": "fakesource", "value": HASH_KEY,
                         "reliability": 0.8, "authoritative": True}],
        }},
    }
    bundle = {
        "type": "bundle", "id": "bundle--x",
        "objects": [
            {"type": "file", "id": "file--4d1a2b3c-5e6f-4a7b-8c9d-0e1f2a3b4c5d",
             "hashes": {"MD5": HASH_RAW}},
            {"type": "indicator",
             "id": "indicator--6e2f3a4b-5c6d-4e7f-8a9b-0c1d2e3f4a5b",
             "pattern": "[file:hashes.'MD5' = '%s']" % HASH_RAW,
             "pattern_type": "stix", "valid_from": "2026-01-01T00:00:00Z",
             "x_classification_type": "c2-server"},
        ],
    }
    baseline = copy.deepcopy(bundle)
    src = _FakeSrc(tmp_path)
    rel = src.related_objects([])
    fetch = src.stix_objects

    B2 = append_related_objects(bundle, "hash", HASH_KEY, result, rel, fetch)
    assert B2 is bundle
    n_old = len(baseline["objects"])
    assert B2["objects"][:n_old] == baseline["objects"]
    assert len(B2["objects"]) > n_old
    new_ids = {o.get("id") for o in B2["objects"][n_old:]}
    assert {GROUP_ID, TECH_ID, REL_IND_ID, REL_USES_ID, PUB_IND_ID,
            PUB_IDENT_ID} <= new_ids
    assert B2["type"] == baseline["type"] and B2["id"] == baseline["id"]


@pytest.mark.skipif(not _HAS_STIX2, reason="stix2 not installed")
def test_stix_ip_key_new_objects_at_tail(client):
    """测试 13b(端点级):IP 键有证据时新对象都在列表尾部;老端点
    对同一地址没有 intrusion-set。"""
    r = client.get("/api/stix", params={"q": "8.8.8.8"})
    assert r.status_code == 200
    objs = r.json()["objects"]
    old = client.get("/api/lookup/8.8.8.8/stix")
    assert old.status_code == 200
    assert not any(o["type"] == "intrusion-set"
                   for o in old.json()["objects"])
    # 追加集 = 发布者对象(六个已知 id)+ 我们产的关系;断言它们恰好
    # 连续占据列表尾部(老端点对象的时间戳/随机 id 每次导出都变,不能按
    # id 差集算追加集)。
    pub_ids = {GROUP_ID, TECH_ID, REL_IND_ID, REL_USES_ID, PUB_IND_ID,
               PUB_IDENT_ID, MARKING_ID}
    appended = [o for o in objs if o.get("id") in pub_ids
                or (o["type"] == "relationship"
                    and o.get("target_ref") == GROUP_ID
                    and o["id"] != REL_IND_ID)]
    assert appended, "expected appended objects"
    tail_start = len(objs) - len(appended)
    assert {objs.index(o) for o in appended} == set(range(tail_start, len(objs)))
    assert {GROUP_ID, TECH_ID, PUB_IDENT_ID} <= {o.get("id") for o in appended}
    our_rel = [o for o in appended if o["type"] == "relationship"
               and o.get("relationship_type") == "indicates"
               and o.get("target_ref") == GROUP_ID
               and o["id"] != REL_IND_ID]
    assert len(our_rel) == 1


@pytest.mark.skipif(not _HAS_STIX2, reason="stix2 not installed")
def test_stix_ip_key_without_evidence_endpoints_identical(client):
    """测试 14:IP 键没有该源证据时,GET /api/stix?q= 与老端点输出
    相同(stix2 库产对象的时间戳/随机 id 天然每次不同,剥掉再比,
    同 test_stix_keys._strip_volatile 口径)。"""
    a = client.get("/api/stix", params={"q": "1.1.1.1"})
    b = client.get("/api/lookup/1.1.1.1/stix")
    assert a.status_code == b.status_code == 200
    assert (_sorted_stripped(a.json(), library_random_ids=True)
            == _sorted_stripped(b.json(), library_random_ids=True))


@pytest.mark.parametrize("q", ["banana", "127.0.0.1"])
def test_stix_ip_key_invalid_or_reserved_still_400(client, q):
    """测试 15:非法地址(invalid_key 路)/保留地址(_stix_by_ip 的
    400)行为不变。"""
    r = client.get("/api/stix", params={"q": q})
    assert r.status_code == 400
