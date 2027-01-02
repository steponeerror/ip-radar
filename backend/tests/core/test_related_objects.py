"""#1017 B2:GET /api/lookup?q= 顶层 related_objects + STIX 导出追加
发布者对象与关系(任务书 B2-api-stix.md §4/§5)。

钉什么:
- 顶层键序 key → result → related → related_objects → resolver;
  related_objects 永远在,没有就是 [](测试 1/2);
- IP 键 / 域名 / 文件哈希都带;related 内容一个字节不变(测试 3/4);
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
import routers.query as query_router
from conftest import SAME_ORIGIN, KEY_JWT_SECRET
from ipdb import _apikeys, _auth
from ipdb._evidence import Evidence
from ipdb._sources._base import CsvSource

import stix2 as _stix2  # noqa: F401  # 生产依赖(#1596):导入失败就该红,不再静默 skip

# #1742 署名守卫用:模块导入时(任何 fixture 换源之前)的关系源快照。
from ipdb import _registry as _stix_guard_registry
_STIX_REL_SRC_SNAPSHOT = list(_stix_guard_registry.sources())


# 全部用合法 STIX id(<type>--<uuid>):stix2 会对 bundle 里的对象、
# 我们产关系的 source_ref / target_ref 做 id 校验,假 id 会让合法性
# 测试(测试 11)误红。本仓 stix2 对 2.1 对象只要求 RFC 4122 变体
# (uuid5 也可用);夹具 id 是手挑的 uuid4 定值,两次运行不变。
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

# fix-B2 用:无 attribution 声明的(#1742 后导出从源类声明读署名,这份
# 静态表已删)第二个关系源 fakesource_b —— 证据与对象里都不含
# Ransomware.live。
GROUP_B_ID = "intrusion-set--0729ca3b-0800-4fdd-ae1b-9976a872b938"
REL_IND_B_ID = "relationship--294f6d90-b4ad-45d6-9469-fdd2590e629b"
PUB_IND_B_ID = "indicator--0001d384-2750-4faa-8362-eb3208cc6872"
PUB_IDENT_B_ID = "identity--d8125d5c-236e-42ae-aa56-fb54d8b9364b"
RAW_OBJECTS_B = {
    GROUP_B_ID: {"type": "intrusion-set", "id": GROUP_B_ID,
                 "name": "group-b", "description": "group b"},
    REL_IND_B_ID: {"type": "relationship", "id": REL_IND_B_ID,
                   "relationship_type": "indicates",
                   "source_ref": PUB_IND_B_ID, "target_ref": GROUP_B_ID,
                   "created_by_ref": PUB_IDENT_B_ID},
    PUB_IND_B_ID: {"type": "indicator", "id": PUB_IND_B_ID,
                   "pattern": "[file:hashes.'MD5' = '%s']" % HASH_RAW,
                   "pattern_type": "stix",
                   "valid_from": "2026-05-03T00:00:00Z",
                   "labels": ["hash md5"],
                   "created_by_ref": PUB_IDENT_B_ID},
    PUB_IDENT_B_ID: {"type": "identity", "id": PUB_IDENT_B_ID,
                     "name": "group-b publisher",
                     "identity_class": "organization"},
}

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
    """B1 契约 §4.7 的 object 八键视图(照 ransomware_live._object_view)。"""
    return {"stix_type": obj["type"], "stix_id": obj["id"],
            "name": obj.get("name"), "description": obj.get("description"),
            "first_seen": obj.get("first_seen"),
            "aliases": list(obj.get("aliases") or []),
            "tool_types": list(obj.get("tool_types") or []),
            "external_references": list(obj.get("external_references") or [])}


REL_ITEMS_B = [
    {"source": "fakesource_b", "relationship_type": "indicates",
     "direction": "out", "relationship_id": REL_IND_B_ID,
     "object": _view(RAW_OBJECTS_B[GROUP_B_ID])},
]


REL_ITEMS = [
    {"source": "ransomware_live", "relationship_type": "indicates",
     "direction": "out", "relationship_id": REL_IND_ID,
     "object": _view(RAW_OBJECTS[GROUP_ID])},
    {"source": "ransomware_live", "relationship_type": "uses",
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

EVIDENCE_B = dict(EVIDENCE,
                  extra={"group_stix_id": GROUP_B_ID,
                         "indicator_stix_id": PUB_IND_B_ID})

DOMAIN_WITH_EVIDENCE = "www.example.com"
DOMAIN_CLEAN = "clean.example.org"


class _FakeSrc(CsvSource):
    """假关系源:IP 行走 CSV→LMDB(parse_row),键行走内存表(query_key);
    related_objects / stix_objects 回本模块造好的对象。fail=True 时
    related_objects 抛 RuntimeError(测试 6)。"""

    name = "ransomware_live"
    filename = "fakesource.csv"
    fields = ("is_malicious",)
    stale_days = 1
    reliability = 0.8
    verdict = "malicious"
    has_keys = True
    key_types = ("domain", "url", "hash")  # #1371 守卫:has_keys=True 必须声明
    has_related_objects = True
    # #1742:顶真源的名,署名声明也照真源逐字(_source_attribution 读
    # 类声明,少了它我们的 indicates 关系就发不出来,一批用例会红)。
    attribution = {"name": "Ransomware.live",
                   "url": "https://www.ransomware.live",
                   "license_note": ("non-commercial use only; commercial "
                                    "deployments need written permission "
                                    "from Ransomware.live")}

    def __init__(self, data_dir, rows_by_key=None, raw=None):
        super().__init__(data_dir)
        self.rows_by_key = rows_by_key or {}
        self.fail = False
        self.fail_fetch = False
        self.raw_objects = RAW_OBJECTS if raw is None else raw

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
        if self.fail_fetch:
            raise RuntimeError("fake stix_objects failure")
        return {oid: dict(self.raw_objects[oid]) for oid in ids
                if oid in self.raw_objects}


class _FakeSrcB(CsvSource):
    """无署名声明的关系源(fix-B2 ①):形状同 _FakeSrc,但没有
    attribution 声明(#1742 后导出侧署名单一出处 = 源类声明);证据行与
    对象都不含 Ransomware.live。"""

    name = "fakesource_b"
    filename = "fakesource_b.csv"
    fields = ("is_malicious",)
    stale_days = 1
    reliability = 0.8
    verdict = "malicious"
    has_keys = True
    key_types = ("domain", "url", "hash")  # #1371 守卫:has_keys=True 必须声明
    has_related_objects = True

    def __init__(self, data_dir, rows_by_key=None, raw=None):
        super().__init__(data_dir)
        self.rows_by_key = rows_by_key or {}
        self.raw_objects = RAW_OBJECTS_B if raw is None else raw

    def parse_row(self, row):
        d = dict(EVIDENCE_B)
        d["_ip"] = row[0]
        return d

    def query_key(self, key: str) -> list[dict]:
        return list(self.rows_by_key.get(key, []))

    def related_objects(self, details) -> list[dict]:
        return copy.deepcopy(REL_ITEMS_B)

    def stix_objects(self, ids) -> dict[str, dict]:
        return {oid: dict(self.raw_objects[oid]) for oid in ids
                if oid in self.raw_objects}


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
    # 第二行给 fix-B2 ④(2001:DB8::1 两种写法同关系 id)供证据。
    csv.write_text("8.8.8.0/24\n2606:4700::/32\n")
    src.rebuild()
    # 假源现在顶真源的名(ransomware_live,attribution 声明在):装源时把真源
    # 退场,避免同名双实例;fetcher / related_objects 用例同理。
    _registry.install_sources(
        [s for s in _registry.sources() if s.name != "ransomware_live"]
        + [src])
    return src


@pytest.fixture()
def fake_src_b_only(tmp_path):
    """只装 fakesource_b(先卸掉 fakesource;无 attribution 声明的关系源),
    测完恢复源表。"""
    from ipdb import _registry
    prev = list(_registry.sources())
    src = _FakeSrcB(tmp_path, {HASH_KEY: [dict(EVIDENCE_B)]})
    csv = tmp_path / "fakesource_b.csv"
    csv.write_text("9.9.9.0/24\n")
    src.rebuild()
    _registry.install_sources(
        [s for s in prev if s.name != "ransomware_live"] + [src])
    yield src
    _registry.install_sources(prev)


@pytest.fixture()
def client(tiny_db, fake_src):
    return TestClient(main.app, headers=SAME_ORIGIN)


@pytest.fixture()
def client_b(tiny_db, fake_src_b_only):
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
    assert ro[0]["source"] == "ransomware_live"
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
    # #1048 D4:域名顶层增第六键 resolutions(IP / 文件哈希仍五键)
    assert list(body) == ["key", "result", "related",
                          "related_objects", "resolver", "resolutions"]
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
    """测试 4:域名既有 related(subdomain-of)又有 related_objects;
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
        assert all(d.get("source") != "ransomware_live" for d in ca["details"])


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
    # 文件哈希行出结论不出 0–100 分(#1041):result 是 conclusion +
    # reporting_source_count,没有 threat;键序见 test_hash_conclusion.py
    assert set(get_result) == {"key", "key_type", "raw", "conclusion",
                               "reporting_source_count", "classifications",
                               "attributes", "error"}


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


def test_stix_hash_key_appends_publisher_objects(client):
    """测试 9:发布者五对象原样在 bundle;我们产的 indicates 关系
    (source_ref = 该分类 Indicator,target_ref = 团伙)带署名。"""
    r = client.get("/api/stix", params={"q": HASH_RAW})
    assert r.status_code == 200
    objs = r.json()["objects"]
    by_id = {o["id"]: o for o in objs}
    for oid in (GROUP_ID, TECH_ID, REL_USES_ID, REL_IND_ID, PUB_IND_ID,
                PUB_IDENT_ID, MARKING_ID):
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
    # fix-B2 ⑤.1:署名 external_references 与关系 description 全文
    # (此前只断言 source_name / url)。
    assert refs == [{
        "source_name": "ransomware.live",
        "url": "https://www.ransomware.live",
        "description": ("Source: Ransomware.live — non-commercial use only; "
                        "commercial deployments need written permission "
                        "from Ransomware.live"),
    }]
    assert ours[0]["description"] == ("attributed by Ransomware.live "
                                      f"(indicator {PUB_IND_ID})")
    # fix-B2 ⑤.2:uuid5 种子按公式算一遍期望 id(此前只验两次相同)。
    from uuid import uuid5 as _uuid5
    from ipdb._stix_model._stix_export import _NS
    assert ours[0]["id"] == "relationship--" + str(
        _uuid5(_NS, f"indicates|hash|{HASH_KEY}|c2-server|{GROUP_ID}"))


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


def test_stix_bundle_parses(client):
    """测试 11:导出的 bundle 是合法 STIX 2.1(往返不抛)。"""
    bundle = client.get("/api/stix", params={"q": HASH_RAW}).json()
    _stix2.parse(json.dumps(bundle), allow_custom=True)


def test_stix_key_without_evidence_no_intrusion_set(client):
    """测试 12:没有该源证据的键,导出对象里没有任何 intrusion-set
    (其余输出与改前相同由 test_stix_keys.py 全绿兜住)。"""
    objs = client.get("/api/stix",
                      params={"q": DOMAIN_CLEAN}).json()["objects"]
    assert not any(o["type"] == "intrusion-set" for o in objs)


def test_append_related_objects_is_append_only(tmp_path):
    """测试 13(函数级):传入 bundle 的原有对象逐个不变、新对象接在
    尾部、传入字典没被偷改。"""
    from ipdb._stix_model._stix_export import append_related_objects

    result = {
        "classifications": {"c2-server": {
            "type": "c2-server", "verdict": "malicious", "detected": True,
            "confidence": 90, "algorithm": "corroboration",
            "corroborated": False, "reporter_total": 1,
            "verdict_conflict": False, "has_archive": False,
            "malware_names": [],
            "details": [dict(EVIDENCE, source="ransomware_live")],
            "detail_families": [], "detail_first_seen": None,
            "detail_last_seen": None,
            "sources": [{"source": "ransomware_live", "value": HASH_KEY,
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
    # fix-B2 ⑩:导出件 stix2.parse 往返(合法 STIX 2.1)。
    _stix2.parse(json.dumps(r.json()), allow_custom=True)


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


# ── fix-B2 修批测试面 ──────────────────────────────────────────────

def _hand_bundle(*, with_indicator=True):
    """手搭的小 bundle(测试 13 同款):file + 该分类的 Indicator。"""
    objects = [
        {"type": "file", "id": "file--4d1a2b3c-5e6f-4a7b-8c9d-0e1f2a3b4c5d",
         "hashes": {"MD5": HASH_RAW}},
    ]
    if with_indicator:
        objects.append(
            {"type": "indicator",
             "id": "indicator--6e2f3a4b-5c6d-4e7f-8a9b-0c1d2e3f4a5b",
             "pattern": "[file:hashes.'MD5' = '%s']" % HASH_RAW,
             "pattern_type": "stix", "valid_from": "2026-01-01T00:00:00Z",
             "x_classification_type": "c2-server"})
    return {"type": "bundle", "id": "bundle--x", "objects": objects}


def _hand_result(rows):
    """手搭的 result(测试 13 同款形状),rows = 本分类的 details。"""
    return {"classifications": {"c2-server": {
        "type": "c2-server", "verdict": "malicious", "detected": True,
        "confidence": 90, "algorithm": "corroboration",
        "corroborated": False, "reporter_total": 1,
        "verdict_conflict": False, "has_archive": False,
        "malware_names": [],
        "details": rows,
        "detail_families": [], "detail_first_seen": None,
        "detail_last_seen": None,
        "sources": [{"source": rows[0].get("source"), "value": HASH_KEY,
                     "reliability": 0.8, "authoritative": True}],
    }}}


def _our_rels(bundle):
    """bundle 里我们产的 indicates(发布者那条 REL_IND_ID 除外)。"""
    return [o for o in bundle["objects"]
            if o["type"] == "relationship"
            and o.get("relationship_type") == "indicates"
            and o.get("target_ref") == GROUP_ID
            and o["id"] != REL_IND_ID]


def test_stix_attribution_lookup_by_source_name(client_b, caplog):
    """fix-B2 ①:证据只来自无 attribution 声明的源 → 我们产的关系一条不发,
    导出里没有任何带 Ransomware.live 字样的对象,日志有 warning。"""
    with caplog.at_level(logging.WARNING, logger="ipdb._stix_model._stix_export"):
        r = client_b.get("/api/stix", params={"q": HASH_RAW})
    assert r.status_code == 200
    objs = r.json()["objects"]
    assert "Ransomware.live" not in json.dumps(objs)
    assert {o["id"] for o in objs if o["type"] == "relationship"} \
        == {REL_IND_B_ID}
    assert any("no attribution entry" in rec.message
               for rec in caplog.records)


def test_stix_relationship_sources_must_declare_attribution():
    """#1742 裁决 M3:署名单一出处 = 源类 attribution 声明,导出侧静态表
    已删;能走到「我们产的 indicates」署名路径的关系源
    (has_related_objects=True)必须带声明 —— 拿掉任何一个源的
    attribution 本测试即红(许可违规在测试层响,不再只靠运行时
    warning)。缺 name / url 同判不合法(声明存在但拼不出署名)。
    名单在模块导入时(任何 fixture 换源之前)快照,防测试顺序漂。"""
    offenders = []
    for s in _STIX_REL_SRC_SNAPSHOT:
        if not getattr(s, "has_related_objects", False):
            continue
        a = getattr(s, "attribution", None)
        # 盲区补齐(P2-3):只查 truthy 放得过非字符串,导出侧
        # source_name 取 name.lower() 时才炸且被端点吞掉,这里把类型
        # 一并钉住。
        if (not isinstance(a, dict)
                or not isinstance(a.get("name"), str) or not a.get("name")
                or not isinstance(a.get("url"), str) or not a.get("url")):
            offenders.append(getattr(s, "name", s))
    assert offenders == [], (
        "sources producing our indicates relationship must declare "
        f"attribution {{name, url}}: {offenders}")


def test_append_skips_our_relationship_when_group_object_missing(
        tmp_path, caplog):
    """fix-B2 ②:假源少回团伙对象 → 我们产的关系不发,有 warning。"""
    from ipdb._stix_model._stix_export import append_related_objects
    src = _FakeSrc(tmp_path,
                   raw={k: v for k, v in RAW_OBJECTS.items()
                        if k != GROUP_ID})   # 故意少回团伙
    bundle = _hand_bundle()
    with caplog.at_level(logging.WARNING, logger="ipdb._stix_model._stix_export"):
        append_related_objects(bundle, "hash", HASH_KEY,
                               _hand_result([dict(EVIDENCE,
                                                  source="ransomware_live")]),
                               src.related_objects([]), src.stix_objects)
    assert not _our_rels(bundle)
    assert any("group object" in rec.message for rec in caplog.records)


def test_append_fetches_relationship_endpoints_in_round2(tmp_path):
    """fix-B2 ②:发布者关系的另一端不在第一轮取回集(证据行不带
    indicator_stix_id,发布者 indicator 只被关系 source_ref 引到)
    → 第二轮补取进 bundle。"""
    from ipdb._stix_model._stix_export import append_related_objects
    src = _FakeSrc(tmp_path)
    # deepcopy 而非 dict():浅拷贝后 evidence["extra"].pop(...) 弹的是模块级
    # EVIDENCE["extra"] 的键,换序跑(如 pytest --lf)会把共享夹具抠缺、
    # 依赖完整 EVIDENCE 的用例(如测试 9)跟着红(P2-6)。
    evidence = copy.deepcopy(EVIDENCE)
    evidence["extra"].pop("indicator_stix_id", None)   # 发布者 indicator 只被关系 source_ref 引到
    bundle = _hand_bundle()
    append_related_objects(bundle, "hash", HASH_KEY,
                           _hand_result([dict(evidence, source="ransomware_live")]),
                           src.related_objects([]), src.stix_objects)
    by_id = {o["id"]: o for o in bundle["objects"]}
    assert PUB_IND_ID in by_id
    assert by_id[PUB_IND_ID] == RAW_OBJECTS[PUB_IND_ID]


def test_stix_ip_key_relationship_id_uses_compressed_addr(client):
    """fix-B2 ④:2606:4700::1 的两种写法,我们产的关系 id 相同
    (种子用 addr.compressed,与 lookup_by_key 的 IP 键一致;
    2001:db8:: 是文档保留段,端点会 400,不能用)。"""
    a = client.get("/api/stix", params={"q": "2606:4700:0000:0000:0000:0000:0000:0001"}).json()
    b = client.get("/api/stix", params={"q": "2606:4700::1"}).json()

    def _ours(bundle):
        return {o["id"] for o in bundle["objects"] if o in _our_rels(bundle)}

    assert len(_ours(a)) == len(_ours(b)) == 1
    assert _ours(a) == _ours(b)


def test_append_skips_ids_already_in_bundle(tmp_path):
    """fix-B2 ⑤.4:已在 bundle 里的 id 跳过,原对象一字不改。"""
    from ipdb._stix_model._stix_export import append_related_objects
    src = _FakeSrc(tmp_path)
    bundle = _hand_bundle()
    bundle["objects"].append(dict(RAW_OBJECTS[GROUP_ID]))
    append_related_objects(bundle, "hash", HASH_KEY,
                           _hand_result([dict(EVIDENCE, source="ransomware_live")]),
                           src.related_objects([]), src.stix_objects)
    assert sum(1 for o in bundle["objects"]
               if o.get("id") == GROUP_ID) == 1
    assert bundle["objects"][2] == RAW_OBJECTS[GROUP_ID]


def test_append_dedupes_same_classification_and_group(tmp_path):
    """fix-B2 ⑤.4:同分类同团伙两条证据行 → 我们产的关系只有一条。"""
    from ipdb._stix_model._stix_export import append_related_objects
    src = _FakeSrc(tmp_path)
    rows = [dict(EVIDENCE, source="ransomware_live"),
            dict(EVIDENCE, source="ransomware_live")]
    bundle = _hand_bundle()
    append_related_objects(bundle, "hash", HASH_KEY, _hand_result(rows),
                           src.related_objects([]), src.stix_objects)
    assert len(_our_rels(bundle)) == 1


def test_append_without_matching_indicator_adds_no_relationship(tmp_path):
    """fix-B2 ⑤.4:bundle 里找不到该分类的 Indicator → 不追加关系
    (不抛)。"""
    from ipdb._stix_model._stix_export import append_related_objects
    src = _FakeSrc(tmp_path)
    bundle = _hand_bundle(with_indicator=False)
    append_related_objects(bundle, "hash", HASH_KEY,
                           _hand_result([dict(EVIDENCE, source="ransomware_live")]),
                           src.related_objects([]), src.stix_objects)
    assert not _our_rels(bundle)


def test_append_requires_indicates_out_pair_for_group(tmp_path):
    """fix-B2 ⑤.4:证据行指向的团伙没有 indicates/out 项(只有
    uses / indicates-in)→ 不发我们产的关系。"""
    from ipdb._stix_model._stix_export import append_related_objects
    src = _FakeSrc(tmp_path)
    rel_items = [
        {"source": "ransomware_live", "relationship_type": "uses",
         "direction": "out", "relationship_id": REL_USES_ID,
         "object": _view(RAW_OBJECTS[TECH_ID])},
        {"source": "ransomware_live", "relationship_type": "indicates",
         "direction": "in", "relationship_id": REL_IND_ID,
         "object": _view(RAW_OBJECTS[GROUP_ID])},
    ]
    bundle = _hand_bundle()
    append_related_objects(bundle, "hash", HASH_KEY,
                           _hand_result([dict(EVIDENCE, source="ransomware_live")]),
                           rel_items, src.stix_objects)
    assert not _our_rels(bundle)


def test_registry_related_objects_passes_only_own_source_rows(tmp_path):
    """fix-B2 ⑤.5:Registry.related_objects 的三条过滤 —— 只问声明
    has_related_objects 的源、只把本源证据行交给它、源范围不含它时
    不调它。"""
    from ipdb import _registry
    prev = [s for s in _registry.sources() if s.name != "ransomware_live"]
    src = _FakeSrc(tmp_path)
    _registry.install_sources(prev + [src])
    try:
        result = {"classifications": {"c2-server": {"details": [
            dict(EVIDENCE, source="ransomware_live"),
            dict(EVIDENCE, source="some_other_source"),
        ]}}}
        seen = []

        def _rec(details):
            seen.append(list(details))
            return []

        src.related_objects = _rec      # 实例属性遮蔽(测试 6 同款,非私有名)
        _registry.related_objects(result)
        assert len(seen) == 1
        assert [d["source"] for d in seen[0]] == ["ransomware_live"]
        seen.clear()
        _registry.related_objects(
            result, allowed_sources=frozenset({"some_other_source"}))
        assert seen == []
    finally:
        _registry.install_sources(prev)


def test_related_stix_fetcher_scopes_to_request_and_dedupes(tmp_path):
    """fix-B2 ③/⑤.6:取数回调只合成请求源范围内的源;多源返回同一 id
    时取先到的一条(setdefault 去重)。"""
    from ipdb import _registry
    prev = [s for s in _registry.sources() if s.name != "ransomware_live"]
    a = _FakeSrc(tmp_path)
    b = _FakeSrcB(tmp_path, {},
                  raw={GROUP_ID: {"type": "intrusion-set", "id": GROUP_ID,
                                  "name": "from-b"}})
    _registry.install_sources(prev + [a, b])
    try:
        both = query_router._related_stix_fetcher(
            frozenset({"ransomware_live", "fakesource_b"}))
        assert both([GROUP_ID]) == {GROUP_ID: RAW_OBJECTS[GROUP_ID]}
        only_b = query_router._related_stix_fetcher(frozenset({"fakesource_b"}))
        assert only_b([GROUP_ID])[GROUP_ID]["name"] == "from-b"
        only_a = query_router._related_stix_fetcher(frozenset({"ransomware_live"}))
        assert only_a([GROUP_ID]) == {GROUP_ID: RAW_OBJECTS[GROUP_ID]}
    finally:
        _registry.install_sources(prev)


def test_stix_append_failure_returns_unappended_bundle(
        client, fake_src, caplog):
    """fix-B2 ⑨:取数回调抛异常 → 200、bundle 没有追加对象、一条
    warning(端点侧兜底,导出不因关系查不出来而失败,宁少算)。"""
    fake_src.fail_fetch = True
    with caplog.at_level(logging.WARNING, logger="routers.query"):
        r = client.get("/api/stix", params={"q": HASH_RAW})
    assert r.status_code == 200
    assert not any(o["type"] == "intrusion-set"
                   for o in r.json()["objects"])
    assert any("append_related_objects failed" in rec.message
               for rec in caplog.records)


# ── 修批 P2-1(#1048 D4):exclude_unset 对嵌套模型的契约 ────────────

def test_related_objects_source_contract_exclude_unset(tmp_path):
    """/api/lookup?q= 路由开着 response_model_exclude_unset=True,它递归
    作用到嵌套模型——提供关联对象的源必须把八个对象键与 relationship_id
    显式传齐,少传一键响应就静默少键(不再由模型补缺省)。用
    ransomware_live 真实产出的关联对象构造 LookupKeyOut 并按
    exclude_unset 序列化钉住(现在声明 has_related_objects 的源只有它;
    接入第二个源时本用例同步扩)。"""
    from ipdb import _registry
    from ipdb._api_models import KeyRefOut, LookupKeyOut, ResolverOut
    from ipdb._sources.ransomware_live import RansomwareLiveSource

    assert any(getattr(s, "has_related_objects", False)
               for s in _registry.sources()), "声明关系源的源不能绝迹"

    eight_keys = {"stix_type", "stix_id", "name", "description",
                  "first_seen", "aliases", "tool_types",
                  "external_references"}
    marking = {"type": "marking-definition", "spec_version": "2.1",
               "id": "marking-definition--a0000000-0000-4000-8000-000000000001",
               "created": "2020-01-01T00:00:00.000Z",
               "definition_type": "tlp", "name": "TLP:WHITE",
               "definition": {"tlp": "white"}}
    gid = "intrusion-set--c0000000-0000-4000-8000-000000000001"
    iid = "indicator--b0000000-0000-4000-8000-000000000001"
    rid = "relationship--d0000000-0000-4000-8000-000000000001"
    objs = [marking,
            {"type": "identity", "spec_version": "2.1",
             "id": "identity--a0000000-0000-4000-8000-0000000000aa",
             "name": "Ransomware.live", "identity_class": "organization",
             "created": "2026-05-03T00:00:00.000Z"},
            {"type": "intrusion-set", "spec_version": "2.1", "id": gid,
             "name": "akira", "created": "2026-05-03T00:00:00.000Z",
             "modified": "2026-05-03T00:00:00.000Z",
             "object_marking_refs": [marking["id"]]},
            {"type": "indicator", "spec_version": "2.1", "id": iid,
             "pattern": "[ipv4-addr:value = '1.2.3.4']",
             "pattern_type": "stix",
             "valid_from": "2026-05-03T11:17:27.419Z",
             "created": "2026-05-03T00:00:00.000Z",
             "modified": "2026-05-03T00:00:00.000Z",
             "object_marking_refs": [marking["id"]]},
            {"type": "relationship", "spec_version": "2.1", "id": rid,
             "relationship_type": "indicates", "source_ref": iid,
             "target_ref": gid, "created": "2026-05-03T00:00:00.000Z",
             "modified": "2026-05-03T00:00:00.000Z",
             "object_marking_refs": [marking["id"]]}]
    (tmp_path / "ransomware_live.jsonl").write_text(
        "".join(json.dumps(o) + "\n" for o in objs), encoding="utf-8")
    src = RansomwareLiveSource(data_dir=tmp_path)
    _ip, ev = next(src.harvest())
    items = src.related_objects([{"source": src.name, **ev.to_dict()}])
    assert items and items[0]["source"] == "ransomware_live"

    # 构造响应(端点同款:整包 LookupKeyOut + exclude_unset 序列化)
    out = LookupKeyOut(
        key=KeyRefOut(type="ipv4", value="1.2.3.4", raw="1.2.3.4"),
        result={}, related=[], related_objects=items,
        resolver=ResolverOut(configured=False, reachable=None, state="off",
                             checked_at=None, next_round_at=None,
                             index={"state": "ready", "window_days": 30,
                                    "names": 0, "entries": 0},
                             last_round=None))
    dumped = out.model_dump(mode="json", exclude_unset=True)
    assert dumped["related_objects"], "exclude_unset 后关联项不该消失"
    for item in dumped["related_objects"]:
        assert item["relationship_id"] is not None
        assert set(item["object"]) == eight_keys
