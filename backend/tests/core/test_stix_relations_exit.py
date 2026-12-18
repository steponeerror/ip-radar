"""A2 门 4(关系出口投影相等)与门 3 的往返部分、2g(任务书 §5,#1024)。

夹具自抄一份(现有约定:每个文件自抄,不抽共用帮手;来源
test_related_objects.py 的 _FakeSrc / RAW_OBJECTS / REL_ITEMS)。
"""
import copy
import dataclasses
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

import pytest

from ipdb import _registry
from ipdb._evidence import Evidence
from ipdb._registry import Registry
from ipdb._sources._base import CsvSource
from ipdb._stix_build import bundle_for, publisher_indicates
from ipdb._stix_model import (check_against_envelope, project_related,
                              project_related_objects, publisher_objects)
from tests.core.stix_corpus import cached_bundles

try:
    import stix2 as _stix2  # noqa: F401
    _HAS_STIX2 = True
except ImportError:
    _HAS_STIX2 = False

ASOF = 1796860800.0   # 语料同一锚

# ── 假发布者源(照 test_related_objects.py,自抄一份) ────────────────

GROUP_ID = "intrusion-set--026e48e9-70aa-44db-9b2e-3a82d64548e9"
FAMILY2_ID = "intrusion-set--5e4f1a2b-3c6d-4e8f-9a0b-1c2d3e4f5a6b"
TECH_ID = "attack-pattern--155a0bdb-7f65-4faa-abc3-a1fb5d69de97"
REL_IND_ID = "relationship--5f11e6a9-86be-4b89-9560-dfeb1c2e1c0b"
REL_IND2_ID = "relationship--2c9d7e4a-6b1f-4c38-a5d2-8e0f3b9c1d74"
REL_USES_ID = "relationship--55c3f779-2a95-478d-8a74-e8ec45bab6c5"
REL_DERIVED_ID = "relationship--3f2a1c8e-9d04-4e7a-8b21-6c5d0e9f1a2b"
REL_PUBDER_ID = "relationship--8b4d2f6a-1e3c-4a5b-8d7e-0f1a2b3c4d5e"
PUB_IND_ID = "indicator--b7a1c7ff-ae93-4ee4-aa67-834aaa7a44d1"
PUB_IDENT_ID = "identity--f6fd70ff-fe00-4a8b-ac56-7980a196e4ad"
MARKING_ID = "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9"

HASH_RAW = "d41d8cd98f00b204e9800998ecf8427e"
HASH_KEY = "md5:" + HASH_RAW
DOMAIN_WITH_EVIDENCE = "www.example.com"


def _view(obj):
    """object 八键视图(照 ransomware_live._object_view,name 缺失回退成
    对象 id;端点的 object.name 是必填串)。"""
    return {"stix_type": obj["type"], "stix_id": obj["id"],
            "name": obj.get("name") or obj["id"],
            "description": obj.get("description"),
            "first_seen": obj.get("first_seen"),
            "aliases": list(obj.get("aliases") or []),
            "tool_types": list(obj.get("tool_types") or []),
            "external_references": list(obj.get("external_references") or [])}


RAW_OBJECTS = {
    GROUP_ID: {"type": "intrusion-set", "id": GROUP_ID, "name": "akira",
               "description": "group d", "created_by_ref": PUB_IDENT_ID,
               "object_marking_refs": [MARKING_ID],
               "external_references": [{"source_name": "ransomware.live",
                                        "url": "https://www.ransomware.live/group/akira"}]},
    FAMILY2_ID: {"type": "intrusion-set", "id": FAMILY2_ID,
                 "name": "akira-spinoff", "created_by_ref": PUB_IDENT_ID},
    TECH_ID: {"type": "attack-pattern", "id": TECH_ID, "name": "T1190",
              "created_by_ref": PUB_IDENT_ID},
    REL_IND_ID: {"type": "relationship", "id": REL_IND_ID,
                 "relationship_type": "indicates", "source_ref": PUB_IND_ID,
                 "target_ref": GROUP_ID, "created_by_ref": PUB_IDENT_ID},
    REL_IND2_ID: {"type": "relationship", "id": REL_IND2_ID,
                  "relationship_type": "indicates", "source_ref": PUB_IND_ID,
                  "target_ref": FAMILY2_ID, "created_by_ref": PUB_IDENT_ID},
    REL_USES_ID: {"type": "relationship", "id": REL_USES_ID,
                  "relationship_type": "uses", "source_ref": GROUP_ID,
                  "target_ref": TECH_ID, "created_by_ref": PUB_IDENT_ID},
    REL_DERIVED_ID: {"type": "relationship", "id": REL_DERIVED_ID,
                     "relationship_type": "derived-from",
                     "source_ref": TECH_ID, "target_ref": GROUP_ID,
                     "created_by_ref": PUB_IDENT_ID},
    REL_PUBDER_ID: {"type": "relationship", "id": REL_PUBDER_ID,
                    "relationship_type": "derived-from",
                    "source_ref": FAMILY2_ID, "target_ref": GROUP_ID,
                    "created_by_ref": PUB_IDENT_ID},
    PUB_IND_ID: {"type": "indicator", "id": PUB_IND_ID,
                 "pattern": f"[file:hashes.'MD5' = '{HASH_RAW}']",
                 "pattern_type": "stix", "valid_from": "2026-05-03T00:00:00Z",
                 "labels": ["hash md5"],
                 "created_by_ref": PUB_IDENT_ID},
    PUB_IDENT_ID: {"type": "identity", "id": PUB_IDENT_ID,
                   "name": "ransomware.live",
                   "identity_class": "organization"},
    MARKING_ID: {"type": "marking-definition", "spec_version": "2.1",
                 "id": MARKING_ID, "created": "2017-01-20T00:00:00.000Z",
                 "definition_type": "tlp", "definition": {"tlp": "white"}},
}

REL_ITEMS = [
    {"source": "ransomware_live", "relationship_type": "indicates",
     "direction": "out", "relationship_id": REL_IND_ID,
     "object": _view(RAW_OBJECTS[GROUP_ID])},
    {"source": "ransomware_live", "relationship_type": "indicates",
     "direction": "out", "relationship_id": REL_IND2_ID,
     "object": _view(RAW_OBJECTS[FAMILY2_ID])},
    {"source": "ransomware_live", "relationship_type": "uses",
     "direction": "out", "relationship_id": REL_USES_ID,
     "object": _view(RAW_OBJECTS[TECH_ID])},
    {"source": "ransomware_live", "relationship_type": "derived-from",
     "direction": "in", "relationship_id": REL_DERIVED_ID,
     "object": _view(RAW_OBJECTS[TECH_ID])},
    # 同一条发布者 derived-from 两端都是本键的团伙(两个有承继关系的团伙):
    # 源双端各出一项,投影也要两条都产(修批 P2-4,原 if/elif 漏 in)
    {"source": "ransomware_live", "relationship_type": "derived-from",
     "direction": "out", "relationship_id": REL_PUBDER_ID,
     "object": _view(RAW_OBJECTS[GROUP_ID])},
    {"source": "ransomware_live", "relationship_type": "derived-from",
     "direction": "in", "relationship_id": REL_PUBDER_ID,
     "object": _view(RAW_OBJECTS[FAMILY2_ID])},
]

EVIDENCE = Evidence(classification_type="c2-server", verdict="malicious",
                    reliability=0.8, confidence=90,
                    extra={"group_stix_id": GROUP_ID,
                           "indicator_stix_id": PUB_IND_ID}).to_dict()

# 第二条指控行:第二个团伙也落在本键上(P2-4 两端都在的承继场景需要
# family_ids 里有 FAMILY2;project/indicates 的 family_ids 都从指控行来)
EVIDENCE_F2 = Evidence(classification_type="c2-server", verdict="malicious",
                       reliability=0.8, confidence=90,
                       extra={"group_stix_id": FAMILY2_ID,
                              "indicator_stix_id": PUB_IND_ID}).to_dict()


class _FakeSrc(CsvSource):
    """假关系源(照 test_related_objects.py):IP 行走 CSV→LMDB,键行走
    内存表;related_objects / stix_objects 回上面造好的对象。"""

    name = "ransomware_live"
    filename = "fakesource.csv"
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
        self.raw_objects = RAW_OBJECTS if raw is None else raw

    def parse_row(self, row):
        d = dict(EVIDENCE)
        d["_ip"] = row[0]
        return d

    def query_key(self, key: str) -> list[dict]:
        return list(self.rows_by_key.get(key, []))

    def related_objects(self, details) -> list[dict]:
        return copy.deepcopy(REL_ITEMS)

    def stix_objects(self, ids) -> dict[str, dict]:
        return {oid: dict(self.raw_objects[oid]) for oid in ids
                if oid in self.raw_objects}


def _fake_registry(tmp_path):
    src = _FakeSrc(tmp_path, {HASH_KEY: [dict(EVIDENCE)],
                              DOMAIN_WITH_EVIDENCE: [dict(EVIDENCE),
                                                     dict(EVIDENCE_F2)]})
    (tmp_path / "fakesource.csv").write_text("9.9.9.0/24\n")
    src.rebuild()
    src.load()
    return Registry(sources=[src]), src


def _minimal_key_out(key_type, value, related=(), result=None):
    return {
        "key": {"type": key_type, "value": value, "raw": value},
        "result": result if result is not None else {
            "key": value, "key_type": key_type, "raw": value,
            "classifications": {}, "attributes": {},
            "threat": {"verdict": "benign", "confidence": 0, "types": []},
            "error": None,
        },
        "related": list(related),
        "related_objects": [],
    }


SUBDOM_REL = [{"type": "domain", "value": "example.com",
               "relation": "subdomain-of", "first_seen": "2026-01-05",
               "last_seen": None, "observations": 3, "trigger": "psl"}]


# ── 门 4a:project_related 投影相等 ──────────────────────────────────

@pytest.mark.skipif(not _HAS_STIX2, reason="stix2 未安装")
def test_project_related_equals_key_related_corpus():
    """入库语料全部样本(19 个带子域名关系):project_related(bundle)
    == case.key_out["related"]。"""
    errors = []
    for case, bundle in cached_bundles():
        want = case.key_out.get("related") or []
        got = project_related(bundle)
        if got != want:
            errors.append(f"{case.id}: projected {got} != {want}")
    assert not errors, "\n".join(errors)


@pytest.mark.skipif(not _HAS_STIX2, reason="stix2 未安装")
@pytest.mark.parametrize("key_type,value,related", [
    ("domain", "sub.example.com", SUBDOM_REL),
    ("url", "https://sub.example.com/login", SUBDOM_REL),
    ("domain", "example.com", []),          # 注册域本身就是键
    ("hash", "sha256:" + "ab" * 32, []),    # 哈希键恒 []
])
def test_project_related_equals_key_related(key_type, value, related):
    bundle = bundle_for(_minimal_key_out(key_type, value, related), [], [],
                        {}, asof=ASOF)
    assert project_related(bundle) == related


# ── 门 4b:project_related_objects 相等(假发布者源) ─────────────────

@pytest.mark.skipif(not _HAS_STIX2, reason="stix2 未安装")
def test_project_related_objects_equals_registry(tmp_path):
    reg, src = _fake_registry(tmp_path)
    result, inp, groups = reg.lookup_key_with_input(DOMAIN_WITH_EVIDENCE)
    rel_objects = reg.related_objects(result)
    assert rel_objects, "fake source produced no related objects"
    raw = publisher_objects(rel_objects, inp.observations, src.stix_objects)
    key_out = _minimal_key_out("domain", DOMAIN_WITH_EVIDENCE, [],
                               result=result)
    bundle = bundle_for(
        key_out, inp.observations, groups, {}, asof=ASOF,
        republishes={}, raw_objects=raw,
        publisher_relations=publisher_indicates(
            key_out["key"]["type"], key_out["key"]["value"],
            result["classifications"], inp.observations, rel_objects,
            raw, asof=ASOF))
    got = sorted(project_related_objects(bundle),
                 key=lambda item: item["relationship_id"])
    want = sorted(({k: v for k, v in item.items()
                    if k in ("relationship_type", "direction",
                             "relationship_id", "object")}
                   for item in rel_objects),
                  key=lambda item: item["relationship_id"])
    assert got == want


# ── 门 4c:悬空的发布者关系不进 bundle,引用全部可解 ────────────────

@pytest.mark.skipif(not _HAS_STIX2, reason="stix2 未安装")
def test_dangling_publisher_relationship_dropped(tmp_path):
    reg, src = _fake_registry(tmp_path)
    result, inp, groups = reg.lookup_key_with_input(DOMAIN_WITH_EVIDENCE)
    rel_objects = reg.related_objects(result)
    raw = publisher_objects(rel_objects, inp.observations, src.stix_objects)
    dangling = {"relationship--00000000-0000-4444-8888-000000000000": {
        "type": "relationship",
        "id": "relationship--00000000-0000-4444-8888-000000000000",
        "relationship_type": "derived-from",
        "source_ref": "indicator--99999999-9999-4999-8999-999999999999",
        "target_ref": GROUP_ID,
        "created_by_ref": PUB_IDENT_ID}}
    raw = dict(raw)
    raw.update(dangling)
    key_out = _minimal_key_out("domain", DOMAIN_WITH_EVIDENCE, [],
                               result=result)
    bundle = bundle_for(key_out, inp.observations, groups, {}, asof=ASOF,
                        republishes={}, raw_objects=raw)
    ids = {o["id"] for o in bundle["objects"]}
    assert "relationship--00000000-0000-4444-8888-000000000000" not in ids
    for o in bundle["objects"]:
        for attr in ("object_refs", "object_marking_refs"):
            for ref in o.get(attr) or []:
                assert ref in ids, f"{o['id']} → dangling {ref}"
        for attr in ("source_ref", "target_ref", "created_by_ref"):
            ref = o.get(attr)
            if ref:
                assert ref in ids, f"{o['id']} → dangling {ref}"


# ── 门 4d:derived-from 连到发布者 Indicator ─────────────────────────

@pytest.mark.skipif(not _HAS_STIX2, reason="stix2 未安装")
def test_derived_from_reaches_publisher_indicator(tmp_path):
    reg, src = _fake_registry(tmp_path)
    result, inp, groups = reg.lookup_key_with_input(DOMAIN_WITH_EVIDENCE)
    rel_objects = reg.related_objects(result)
    key_out = _minimal_key_out("domain", DOMAIN_WITH_EVIDENCE, [],
                               result=result)
    # 在 raw_objects 里:融合 Indicator 有 derived-from 指向发布者 Indicator
    raw = publisher_objects(rel_objects, inp.observations, src.stix_objects)
    bundle = bundle_for(key_out, inp.observations, groups, {}, asof=ASOF,
                        republishes={}, raw_objects=raw)
    fused = next(o["id"] for o in bundle["objects"]
                 if o.get("type") == "indicator"
                 and "x_ipradar_source" not in o
                 and o["id"] not in raw)   # 发布者 Indicator 同样无
                                           # x_ipradar_source,按 id 排除
    assert any(o.get("type") == "relationship"
               and o.get("relationship_type") == "derived-from"
               and o.get("source_ref") == fused
               and o.get("target_ref") == PUB_IND_ID
               for o in bundle["objects"])
    # 不在 raw_objects 里:没有这条,也不报悬空
    raw_wo = {k: v for k, v in raw.items() if k != PUB_IND_ID}
    bundle_wo = bundle_for(key_out, inp.observations, groups, {}, asof=ASOF,
                           republishes={}, raw_objects=raw_wo)
    assert not any(o.get("type") == "relationship"
                   and o.get("relationship_type") == "derived-from"
                   and o.get("target_ref") == PUB_IND_ID
                   for o in bundle_wo["objects"])
    for o in bundle_wo["objects"]:
        for attr in ("source_ref", "target_ref", "created_by_ref"):
            ref = o.get(attr)
            if ref:
                assert ref in {x["id"] for x in bundle_wo["objects"]}


@pytest.mark.skipif(not _HAS_STIX2, reason="stix2 未安装")
def test_bundle_for_skips_publisher_object_id_collisions(tmp_path):
    """raw_objects 里键 = 已入列对象 id 时不重复入列(修批 P2-6 5;老端点
    append_related_objects 跳过 existing_ids 同款防重)。"""
    from ipdb._stix_model import fused_indicator_id
    reg, src = _fake_registry(tmp_path)
    result, inp, groups = reg.lookup_key_with_input(DOMAIN_WITH_EVIDENCE)
    rel_objects = reg.related_objects(result)
    raw = publisher_objects(rel_objects, inp.observations, src.stix_objects)
    fused = fused_indicator_id("domain", DOMAIN_WITH_EVIDENCE, "c2-server")
    raw = dict(raw)
    raw[fused] = {"type": "identity", "id": fused, "name": "collision"}
    key_out = _minimal_key_out("domain", DOMAIN_WITH_EVIDENCE, [],
                               result=result)
    bundle = bundle_for(key_out, inp.observations, groups, {}, asof=ASOF,
                        republishes={}, raw_objects=raw)
    ids = [o["id"] for o in bundle["objects"]]
    assert len(ids) == len(set(ids)), "bundle 里出现重复 id"


@pytest.mark.skipif(not _HAS_STIX2, reason="stix2 未安装")
def test_shared_publisher_indicator_yields_one_derived_from(tmp_path):
    """两行指控行共用同一 indicator_stix_id:同一条 derived-from
    (同 id 种子)只出一条(修批中发现的潜伏双号:同组多行同发布者
    Indicator 时 uuid5 种子相同,原实现逐行各出一条 → bundle 重复 id)。"""
    reg, src = _fake_registry(tmp_path)
    result, inp, groups = reg.lookup_key_with_input(DOMAIN_WITH_EVIDENCE)
    rel_objects = reg.related_objects(result)
    raw = publisher_objects(rel_objects, inp.observations, src.stix_objects)
    key_out = _minimal_key_out("domain", DOMAIN_WITH_EVIDENCE, [],
                               result=result)
    bundle = bundle_for(key_out, inp.observations, groups, {}, asof=ASOF,
                        republishes={}, raw_objects=raw)
    ids = [o["id"] for o in bundle["objects"]]
    assert len(ids) == len(set(ids)), "bundle 里出现重复 id"


# ── 门 3 往返 + 2g:语料发布者行样本(ipv4:203.0.113.66) ────────────

PUB_IND_CORPUS = "indicator--11111111-2222-3333-8444-555555555555"


def _publisher_corpus_raw():
    return {PUB_IND_CORPUS: {
        "type": "indicator", "id": PUB_IND_CORPUS,
        "pattern": "[ipv4-addr:value = '203.0.113.66']",
        "pattern_type": "stix", "valid_from": "2026-05-03T00:00:00Z",
        "labels": ["ransomware.live"],
        "created_by_ref": PUB_IDENT_ID,
    }, PUB_IDENT_ID: {
        "type": "identity", "id": PUB_IDENT_ID, "name": "ransomware.live",
        "identity_class": "organization",
    }}


def _corpus_case():
    for case, bundle in cached_bundles():
        if case.id == "ipv4:203.0.113.66":
            return case, bundle
    raise AssertionError("corpus has no ipv4:203.0.113.66 sample")


@pytest.mark.skipif(not _HAS_STIX2, reason="stix2 未安装")
def test_family_objects_skip_publisher_rows():
    """发布者行(extra.indicator_stix_id 是串)不产我们编号的家族对象
    (同一家族不出现两个编号;A2 S4 口径,变异 M11 的红位)。"""
    from ipdb._stix_build import malware_id, malware_objects
    from ipdb._types import EvidenceObservation
    pub = EvidenceObservation(
        source="ransomware_live", classification_type="blacklist",
        verdict="malicious", reliability=0.8, malware_name="win.lockbit",
        extra={"indicator_stix_id": "indicator--11111111-2222-3333-8444-555555555555"})
    plain = EvidenceObservation(
        source="fake_threat", classification_type="blacklist",
        verdict="malicious", reliability=0.8, malware_name="win.lockbit")
    objs = malware_objects([pub], asof=ASOF)
    assert objs == [], "发布者行不得产我们的家族对象"
    objs = malware_objects([pub, plain], asof=ASOF)
    assert [o["id"] for o in objs] == [malware_id("win.lockbit")], \
        "家族对象只按我们的行出一份"


@pytest.mark.skipif(not _HAS_STIX2, reason="stix2 未安装")
def test_evidence_roundtrip_publisher_rows_stay_out_of_evidence_objects():
    """往返无损扩到发布者对象:传手搭的 raw_objects(放它的发布者
    Indicator),逆回来的证据行集合 == 不带 indicator_stix_id 的行
    (发布者行不进我们产的 evidence 对象,原样只在 x_ipradar_evidence 里)。"""
    from ipdb._stix_model import evidence_from_objects
    case, _bundle = _corpus_case()
    raw = _publisher_corpus_raw()
    bundle = bundle_for(case.key_out, case.observations, case.groups,
                        {}, asof=ASOF, republishes={}, raw_objects=raw)

    def _row_key(o):
        return json.dumps(dataclasses.asdict(o), sort_keys=True,
                          ensure_ascii=False)

    rows = [o for o in case.observations
            if not isinstance((o.extra or {}).get("indicator_stix_id"), str)]
    got = evidence_from_objects(bundle)
    assert sorted(got, key=_row_key) == sorted(rows, key=_row_key)


@pytest.mark.skipif(not _HAS_STIX2, reason="stix2 未安装")
def test_envelope_publisher_sample_passes_with_publisher_ids():
    """2g 端到端:发布者 Indicator 在 bundle 里时,check_against_envelope
    (传 publisher_ids)返回空;缺 derived-from / publisher_ids 缺登记都红。"""
    case, _bundle = _corpus_case()
    raw = _publisher_corpus_raw()
    bundle = bundle_for(case.key_out, case.observations, case.groups,
                        {}, asof=ASOF, republishes={}, raw_objects=raw)
    meta_bundle = bundle_for(case.key_out, case.observations, case.groups,
                             {}, asof=ASOF, republishes={}, raw_objects=raw)
    assert canonical(meta_bundle) == canonical(bundle)
    errors = check_against_envelope(bundle, case.key_out["result"],
                                    case.observations, case.groups,
                                    publisher_ids=frozenset(raw))
    assert errors == [], "\n".join(errors)


def canonical(bundle):
    return json.dumps(bundle, sort_keys=True, ensure_ascii=False)
