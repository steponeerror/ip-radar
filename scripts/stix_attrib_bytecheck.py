# #1742 byte-compare harness: export the "our indicates" relationship via
# append_related_objects (old endpoint path) and publisher_indicates (new
# build path) with a fake ransomware_live source, deterministic ids/times
# only. Run from backend/ with the project venv:
#   cd backend && ../backend/.venv/bin/python ../scripts/stix_attrib_bytecheck.py
# Output: JSON (sort_keys) on stdout — compare across master/branch with cmp.
import copy
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "backend"))

from ipdb import _registry
from ipdb._stix_model._stix_build import publisher_indicates
from ipdb._stix_model._stix_export import append_related_objects
from ipdb._evidence import Evidence
from ipdb._sources._base import CsvSource

GROUP_ID = "intrusion-set--026e48e9-70aa-44db-9b2e-3a82d64548e9"
PUB_IND_ID = "indicator--b7a1c7ff-ae93-4ee4-aa67-834aaa7a44d1"
PUB_IDENT_ID = "identity--f6fd70ff-fe00-4a8b-ac56-7980a196e4ad"
MARKING_ID = "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9"
REL_IND_ID = "relationship--5f11e6a9-86be-4b89-9560-dfeb1c2e1c0b"
HASH_RAW = "d41d8cd98f00b204e9800998ecf8427e"
HASH_KEY = "md5:" + HASH_RAW
ASOF = 1766000000.0

EVIDENCE = Evidence(
    classification_type="c2-server", verdict="malicious",
    reliability=0.8, confidence=90,
    extra={"group_stix_id": GROUP_ID,
           "indicator_stix_id": PUB_IND_ID}).to_dict()

RAW_OBJECTS = {
    GROUP_ID: {"type": "intrusion-set", "id": GROUP_ID, "name": "akira",
               "description": "group d", "created_by_ref": PUB_IDENT_ID,
               "object_marking_refs": [MARKING_ID],
               "external_references": [{"source_name": "ransomware.live",
                                        "url": "https://www.ransomware.live/group/akira"}]},
    REL_IND_ID: {"type": "relationship", "id": REL_IND_ID,
                 "relationship_type": "indicates", "source_ref": PUB_IND_ID,
                 "target_ref": GROUP_ID, "created_by_ref": PUB_IDENT_ID},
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


def _view(obj):
    return {"stix_type": obj["type"], "stix_id": obj["id"],
            "name": obj.get("name"), "description": obj.get("description"),
            "first_seen": obj.get("first_seen"),
            "aliases": list(obj.get("aliases") or []),
            "tool_types": list(obj.get("tool_types") or []),
            "external_references": list(obj.get("external_references") or [])}


REL_ITEMS = [{"source": "ransomware_live",
              "relationship_type": "indicates", "direction": "out",
              "relationship_id": REL_IND_ID,
              "object": _view(RAW_OBJECTS[GROUP_ID])}]


class _FakeSrc(CsvSource):
    name = "ransomware_live"
    filename = "fakesource.csv"
    fields = ("is_malicious",)
    stale_days = 1
    reliability = 0.8
    verdict = "malicious"
    has_keys = True
    key_types = ("domain", "url", "hash")
    has_related_objects = True
    attribution = {"name": "Ransomware.live",
                   "url": "https://www.ransomware.live",
                   "license_note": ("non-commercial use only; commercial "
                                    "deployments need written permission "
                                    "from Ransomware.live")}

    def __init__(self, data_dir):
        super().__init__(data_dir)

    def parse_row(self, row):
        d = dict(EVIDENCE)
        d["_ip"] = row[0]
        return d

    def query_key(self, key):
        return []

    def related_objects(self, details):
        return copy.deepcopy(REL_ITEMS)

    def stix_objects(self, ids):
        return {oid: dict(RAW_OBJECTS[oid]) for oid in ids
                if oid in RAW_OBJECTS}


class _Obs:
    def __init__(self, ev):
        self.classification_type = ev["classification_type"]
        self.source = "ransomware_live"
        self.extra = ev.get("extra") or {}


def main():
    tmp = Path("/tmp") / ("stix-attrib-bytecheck-%d" % __import__("os").getpid())
    tmp.mkdir()
    src = _FakeSrc(tmp)
    prev = list(_registry.sources())
    _registry.install_sources(
        [s for s in prev if s.name != "ransomware_live"] + [src])
    try:
        # ① old endpoint path: append our indicates onto a hand bundle
        bundle = {"type": "bundle", "id": "bundle--00000000-0000-4000-8000-000000000001",
                  "objects": [
                      {"type": "indicator", "spec_version": "2.1",
                       "id": "indicator--00000000-0000-4000-8000-000000000002",
                       "created": "2026-01-01T00:00:00.000Z",
                       "modified": "2026-01-01T00:00:00.000Z",
                       "pattern": f"[file:hashes.'MD5' = '{HASH_RAW}']",
                       "pattern_type": "stix",
                       "valid_from": "2026-01-01T00:00:00Z",
                       "x_classification_type": "c2-server",
                       "x_ipradar_classification": {"verdict": "malicious"},
                       "labels": ["malicious"]},
                  ]}
        result = {"classifications": {"c2-server": {
            "verdict": "malicious", "detected": True,
            "details": [dict(EVIDENCE, source="ransomware_live")]}}}
        b2 = append_related_objects(copy.deepcopy(bundle), "hash", HASH_KEY,
                                    result, REL_ITEMS, src.stix_objects)
        ours = [o for o in b2["objects"] if o not in bundle["objects"]]
        # ② new build path: publisher_indicates with fixed time anchor
        obs = [_Obs(EVIDENCE)]
        rels = publisher_indicates("hash", HASH_KEY,
                                   {"c2-server": {"verdict": "malicious"}},
                                   obs, REL_ITEMS, RAW_OBJECTS, asof=ASOF)
        print(json.dumps({"append": ours, "build": rels},
                         sort_keys=True, ensure_ascii=False, indent=1))
    finally:
        _registry.install_sources(prev)


main()
