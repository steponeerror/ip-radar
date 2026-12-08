"""#983 B3:批量流非 IP 键行(接口契约 cut1/api-contract.md §2)。

钉什么:
- 混合批里 IP 行的 row 事件与纯 IP 批逐字节相同(字节不变门);
- 键行 result 是 ObservableResult 字形,键序 key → key_type → raw →
  classifications → attributes → threat → error,raw = 用户原串,
  key = 规范键;
- start.total = 输入行数;progress.done 单调不减;done.recognized =
  键行数且排在 ipv6_unsupported 之后;
- 纯 IP 批的 done 与改前逐字节相同(手写字面量等价断言);
- 只有键行的批走通;invalid_lines 仍只数认不出的行;
- source 范围(Bearer key)收窄键行归因(与 IP 行同口径,Task 5)。

搭法照 test_lookup_key.py 的假键源(#981)+ tiny_db(IP 侧与查询门)。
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
from ipdb._sources._base import CsvSource


class _KeySrc(CsvSource):
    """带键库证据面的假源(照 test_lookup_key.py):query_key 回内存行。"""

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


EVIDENCE = {"classification_type": "c2-server", "verdict": "malicious",
            "reliability": 0.8, "confidence": 90}

DOMAIN_RAW = "evil.example"
URL_RAW = "https://phish.example/payload#run"
HASH_RAW = "d41d8cd98f00b204e9800998ecf8427e"
JUNK_RAW = "nope_not_a_key"   # 下划线首标签 → 认不出

IP_LINES = ["8.8.8.8", "1.1.1.1"]
MIXED_LINES = IP_LINES + [DOMAIN_RAW, URL_RAW, HASH_RAW, JUNK_RAW]


@pytest.fixture(autouse=True)
def _hermetic_gate(monkeypatch):
    monkeypatch.setattr(main._cold_gate, "coverage_building", lambda: False)


@pytest.fixture()
def key_src(tmp_path):
    """假键源装进注册表(tiny_db 已装 IP 侧源);快照由顶层
    registry_snapshot_restore 自动还原。"""
    from ipdb import _registry
    src = _KeySrc(tmp_path, {
        "evil.example": [dict(EVIDENCE)],
        "md5:d41d8cd98f00b204e9800998ecf8427e": [dict(EVIDENCE)],
    })
    _registry.install_sources(list(_registry.sources()) + [src])
    return src


@pytest.fixture()
def client(tiny_db, key_src):
    return TestClient(main.app, headers=SAME_ORIGIN)


def _post_stream(client, lines):
    r = client.post("/api/query/stream", json={"ips": lines})
    assert r.status_code == 200
    return [json.loads(line) for line in r.text.splitlines() if line]


def _ip_rows(events):
    return [e for e in events if e["type"] == "row" and "ip" in e["result"]]


def _key_rows(events):
    return [e for e in events if e["type"] == "row" and "key_type" in e["result"]]


def test_ip_rows_byte_identical_with_and_without_keys(client):
    """同一批 IP 单独查一次、再混着键行查一次,IP 行事件逐字节相等
    (#983 任务书;契约 §2「IP 行的 result 一个字节不变」)。"""
    pure = client.post("/api/query/stream", json={"ips": IP_LINES})
    mixed = client.post("/api/query/stream", json={"ips": MIXED_LINES})
    pure_lines = [l for l in pure.text.splitlines() if l]
    mixed_lines = [l for l in mixed.text.splitlines() if l]
    pure_ip = [l for l in pure_lines if '"row"' in l]
    mixed_ip = [l for l in mixed_lines if '"row"' in l and '"key_type"' not in l]
    assert len(pure_ip) == len(IP_LINES)
    assert pure_ip == mixed_ip   # 原始 NDJSON 行级字节相等(orjson 键序稳定)


def test_key_row_result_shape_and_order(client):
    events = _post_stream(client, MIXED_LINES)
    rows = _key_rows(events)
    assert len(rows) == 3
    by_raw = {e["result"]["raw"]: e["result"] for e in rows}
    assert set(by_raw) == {DOMAIN_RAW, URL_RAW, HASH_RAW}
    for raw, res in by_raw.items():
        assert list(res) == ["key", "key_type", "raw", "classifications",
                             "attributes", "threat", "error"]
        assert res["raw"] == raw          # 用户原串
        assert res["error"] is None
    assert by_raw[DOMAIN_RAW]["key"] == "evil.example"
    assert by_raw[DOMAIN_RAW]["key_type"] == "domain"
    assert "c2-server" in by_raw[DOMAIN_RAW]["classifications"]
    assert by_raw[URL_RAW]["key"] == "https://phish.example/payload#run"
    assert by_raw[URL_RAW]["key_type"] == "url"
    assert by_raw[HASH_RAW]["key"] == "md5:d41d8cd98f00b204e9800998ecf8427e"
    assert by_raw[HASH_RAW]["key_type"] == "hash"


def test_start_total_progress_monotonic_done_recognized(client):
    events = _post_stream(client, MIXED_LINES)
    start = events[0]
    # total = IP 地址数 + 键行数(认不出的行不占号,与旧口径一致)
    assert start == {"type": "start", "total": len(MIXED_LINES) - 1}
    dones = [e for e in events if e["type"] == "progress"]
    dones_seq = [e["done"] for e in dones]
    assert dones_seq == sorted(dones_seq)          # 单调不减
    done = [e for e in events if e["type"] == "done"][-1]
    assert list(done) == ["type", "invalid_lines", "ipv6_unsupported",
                          "recognized"]
    assert done["recognized"] == 3                  # 键行数
    assert done["invalid_lines"] == 1               # 认不出的行不占序号


def test_pure_ip_batch_bytes_unchanged(client):
    """纯 IP 批全部事件与改前逐字节相同:done 恰为旧手写字面量的
    orjson 输出(#983 任务书;变异②判据)。"""
    r = client.post("/api/query/stream", json={"ips": IP_LINES})
    lines = r.text.splitlines()
    import orjson
    assert lines[-1] == orjson.dumps(
        {"type": "done", "invalid_lines": 0, "ipv6_unsupported": 0}).decode()
    assert all("recognized" not in l for l in lines)
    assert lines[0] == orjson.dumps(
        {"type": "start", "total": len(IP_LINES)}).decode()


def test_keys_only_batch_completes(client):
    """只有键行的批(total == recognized)走通:start → 键行 → done。"""
    lines = [DOMAIN_RAW, URL_RAW, HASH_RAW, JUNK_RAW]
    events = _post_stream(client, lines)
    assert events[0] == {"type": "start", "total": 3}   # 3 键行,垃圾行不占号
    assert len(_key_rows(events)) == 3
    assert len(_ip_rows(events)) == 0
    done = [e for e in events if e["type"] == "done"][-1]
    assert done["invalid_lines"] == 1
    assert done["recognized"] == 3
    assert "error" not in done and "code" not in done


def _issue(name, sources):
    asyncio.run(_auth.init_auth_db())
    _, token = asyncio.run(_apikeys.issue_key(name, sources=sources))
    return token


def test_key_rows_scoped_by_allowed_sources(client, tmp_path, monkeypatch):
    """source 范围请求头/凭证收窄键行归因:不在名单内的键库源不查
    (照 test_scope_wiring 的 Bearer key 写法)。"""
    from ipdb import _registry
    b = _KeySrc(tmp_path, {"evil.example": [dict(EVIDENCE)]})
    b.name = "keysrc-b"
    b.filename = "keysrc-b.csv"
    _registry.install_sources(list(_registry.sources()) + [b])
    monkeypatch.setenv("IP_RADAR_API_JWT_SECRET", KEY_JWT_SECRET)
    token = _issue("stream-key-scoped", sources=["keysrc"])
    plain = TestClient(main.app)   # 带 Bearer,无需同源头
    r = plain.post("/api/query/stream", json={"ips": [DOMAIN_RAW]},
                   headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 200
    events = [json.loads(l) for l in r.text.splitlines() if l]
    rows = _key_rows(events)
    assert len(rows) == 1
    cls = rows[0]["result"]["classifications"]["c2-server"]
    assert [s["source"] for s in cls["sources"]] == ["keysrc"]
