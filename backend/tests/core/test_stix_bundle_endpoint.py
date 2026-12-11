"""A2 新端点 GET /api/stix/bundle 的门(任务书 §5:门 3 / 门 6 / 门 7)
与门 6a(老端点响应抽装配函数后不变)。

夹具照 test_stix_keys.py 自抄一份(现有约定:每个文件自抄,不抽共用帮手):
tiny_db / tiny_db_v6 提供 IP 键,_KeySrc 提供域名 / URL / 哈希键。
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
from ipdb import _registry
from ipdb._sources._base import CsvSource

try:
    import stix2 as _stix2  # noqa: F401
    _HAS_STIX2 = True
except ImportError:
    _HAS_STIX2 = False


@pytest.fixture(autouse=True)
def _hermetic_gate(monkeypatch):
    monkeypatch.setattr(main._cold_gate, "coverage_building", lambda: False)


@pytest.fixture()
def client(tmp_path, tiny_db):
    return TestClient(main.app, headers=SAME_ORIGIN)


@pytest.fixture()
def client_v6(tmp_path, tiny_db_v6):
    return TestClient(main.app, headers=SAME_ORIGIN)


EVIDENCE = {"classification_type": "phishing", "verdict": "malicious",
            "reliability": 0.8, "confidence": 90}


class _KeySrc(CsvSource):
    """假键源(照 test_stix_keys.py / test_lookup_key_endpoint.py):
    query_key 回内存行。"""

    name = "keysrc"
    filename = "keysrc.csv"
    fields = ("marker",)
    stale_days = 1
    reliability = 0.8
    has_keys = True

    def __init__(self, data_dir, rows_by_key=None):
        super().__init__(data_dir)
        self.rows_by_key = rows_by_key or {}

    def parse_row(self, row):
        return {"_ip": row[0]}

    def query_key(self, key: str) -> list[dict]:
        return list(self.rows_by_key.get(key, []))


@pytest.fixture()
def key_client(tmp_path, tiny_db):
    src = _KeySrc(tmp_path, {
        "www.example.com": [dict(EVIDENCE)],
        "https://example.com/phish": [dict(EVIDENCE)],
        "sub.example.net": [dict(EVIDENCE)],
        "sha256:" + "ab" * 32: [dict(EVIDENCE)],
    })
    _registry.install_sources(list(_registry.sources()) + [src])
    return TestClient(main.app, headers=SAME_ORIGIN)


# ── 门 6a:老端点响应不变(装配函数抽出没改响应) ─────────────────

def test_old_lookup_endpoint_response_unchanged(key_client, client, client_v6):
    """对五种键,GET /api/lookup?q= 的响应 JSON 与「用 build_lookup_key_out
    手工拼出来再 json.loads(out.model_dump_json())」值相等、键序相同。"""
    from ipdb._registry import lookup_key, related_objects

    def _manual_non_ip(q):
        key = main._ipdb_keys.recognize(q)
        assert key is not None
        result = lookup_key(key.value)
        result["key_type"] = key.type
        result["raw"] = key.raw
        rel_objects = related_objects(result)
        out = main.build_lookup_key_out(
            key_type=key.type, key_value=key.value, raw=key.raw,
            result=result, related=main._key_related(key),
            related_objects=rel_objects)
        return main.lookup_key_out_dict(out)

    def _manual_ip(q, addr):
        from ipdb import _batch_pool
        result = _batch_pool.single_lookup(q, None)
        out_dict = result.to_dict()
        out_dict["ip"] = q
        rel_objects = related_objects(out_dict)
        out = main.build_lookup_key_out(
            key_type="ipv6" if addr.version == 6 else "ipv4",
            key_value=addr.compressed, raw=q,
            result=out_dict, related=[], related_objects=rel_objects)
        return main.lookup_key_out_dict(out)

    import ipaddress
    cases = [
        (client, "8.8.8.8", lambda q: _manual_ip(q, ipaddress.ip_address(q))),
        (client_v6, "2A00:1450:4001:0:0:0:0:1",
         lambda q: _manual_ip(q, ipaddress.ip_address(q))),
        (key_client, "www.example.com", _manual_non_ip),
        (key_client, "https://example.com/phish", _manual_non_ip),
        (key_client, "sha256:" + "ab" * 32, _manual_non_ip),
    ]
    for cl, q, manual in cases:
        r = cl.get("/api/lookup", params={"q": q})
        assert r.status_code == 200, (q, r.status_code)
        got = r.json()
        want = manual(q)
        assert got == want, q
        assert list(got.keys()) == list(want.keys()), q
