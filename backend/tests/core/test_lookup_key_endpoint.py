"""#983 B3:单键查询端点 GET /api/lookup?q=(契约 cut1/api-contract.md §3)。

钉什么:五种键的 key 引用与 result 路径(IP 键 = 老单查同形;
其他键 = Registry.lookup_key);related 切法一只有 0/1 条
(subdomain-of);resolver 恒无解析器;400 invalid_key 信封;
顶层键集恰四键且 result 与流 row.result 同键集;鉴权与两个限流
装饰器与老单查路由同构(包装链 + 依赖表比对)。
"""
import asyncio
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

import pytest
from fastapi.testclient import TestClient

import main
from fastapi.routing import iter_route_contexts
from conftest import SAME_ORIGIN
from ipdb._sources._base import CsvSource


class _KeySrc(CsvSource):
    """假键源(照 test_lookup_key.py):query_key 回内存行。"""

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


EVIDENCE = {"classification_type": "c2-server", "verdict": "malicious",
            "reliability": 0.8, "confidence": 90}


@pytest.fixture(autouse=True)
def _hermetic_gate(monkeypatch):
    monkeypatch.setattr(main._cold_gate, "coverage_building", lambda: False)


@pytest.fixture()
def client(tmp_path, tiny_db):
    from ipdb import _registry
    src = _KeySrc(tmp_path, {"evil.example": [dict(EVIDENCE)],
                             "www.example.com": [dict(EVIDENCE)]})
    _registry.install_sources(list(_registry.sources()) + [src])
    return TestClient(main.app, headers=SAME_ORIGIN)


def _lookup(client, q):
    return client.get("/api/lookup", params={"q": q})


# ── IP 键:与老单查端点同形 ────────────────────────────────────────

def test_ipv4_key_result_matches_path_lookup(client):
    a = _lookup(client, "8.8.8.8")
    b = client.get("/api/lookup/8.8.8.8")
    assert a.status_code == 200
    body = a.json()
    assert list(body) == ["key", "result", "related", "related_objects",
                          "resolver"]   # #1017 B2 契约增字段;IP 不带 resolutions
    assert body["key"] == {"type": "ipv4", "value": "8.8.8.8", "raw": "8.8.8.8"}
    assert body["result"] == b.json()          # 同一条 single_lookup 路
    assert body["related"] == []
    # #1048 D4(主会话裁定①):旧两键保留由 state 推出 + 新五键同源
    # db-status;这里没配解析器,state 恒 off → false / null。
    r = body["resolver"]
    assert list(r) == ["configured", "reachable", "state", "checked_at",
                       "next_round_at", "index", "last_round"]
    assert r["state"] == "off"
    assert r["configured"] is False and r["reachable"] is None
    assert r["next_round_at"] is None
    assert "resolutions" not in body


def test_ipv6_key_result_matches_path_lookup(client, tiny_db_v6):
    a = _lookup(client, "2a00:1450:4001::1")
    b = client.get("/api/lookup/2a00:1450:4001::1")
    assert a.status_code == 200
    body = a.json()
    assert body["key"] == {"type": "ipv6", "value": "2a00:1450:4001::1",
                           "raw": "2a00:1450:4001::1"}
    assert body["result"] == b.json()


def test_ipv4_key_raw_echoes_request_string(client):
    """回显保留请求原串(#940 同款),value = 规范形。"""
    body = _lookup(client, "  8.8.8.8  ").json()
    assert body["key"] == {"type": "ipv4", "value": "8.8.8.8", "raw": "8.8.8.8"}


# ── 域名 / URL / 哈希键:related 切法一 ──────────────────────────

def test_domain_key_subdomain_related_one_entry(client):
    body = _lookup(client, "www.example.com").json()
    assert body["key"] == {"type": "domain", "value": "www.example.com",
                           "raw": "www.example.com"}
    assert body["related"] == [{"type": "domain", "value": "example.com",
                                "relation": "subdomain-of",
                                "first_seen": None, "last_seen": None,
                                "observations": None, "trigger": None}]
    res = body["result"]
    assert res["key"] == "www.example.com"
    assert res["key_type"] == "domain" and res["raw"] == "www.example.com"
    assert "c2-server" in res["classifications"]   # 假键源有证据


def test_domain_key_registrable_itself_related_empty(client):
    body = _lookup(client, "example.com").json()
    assert body["related"] == []


def test_url_key_related_host_registrable(client):
    body = _lookup(client, "https://www.example.com/p#x").json()
    assert body["key"]["type"] == "url"
    assert body["key"]["value"] == "https://www.example.com/p#x"
    assert [r["value"] for r in body["related"]] == ["example.com"]
    assert body["related"][0]["relation"] == "subdomain-of"


def test_url_key_ip_literal_host_related_empty(client):
    body = _lookup(client, "http://1.2.3.4/x").json()
    assert body["related"] == []


def test_hash_key_related_empty(client):
    body = _lookup(client, "d41d8cd98f00b204e9800998ecf8427e").json()
    assert body["key"] == {"type": "hash",
                           "value": "md5:d41d8cd98f00b204e9800998ecf8427e",
                           "raw": "d41d8cd98f00b204e9800998ecf8427e"}
    assert body["related"] == []


# ── 400 invalid_key ────────────────────────────────────────────────

@pytest.mark.parametrize("q", [None, "", "   ", "not a key at all",
                               "999.1.1.1", "localhost"])
def test_unrecognized_key_400_invalid_key(client, q):
    if q is None:
        r = client.get("/api/lookup")
    else:
        r = _lookup(client, q)
    assert r.status_code == 400
    assert r.json()["error"]["code"] == "invalid_key"


# ── result 与流 row.result 同键集 ─────────────────────────────────

def test_result_keys_match_stream_row_result(client):
    r = client.post("/api/query/stream",
                    json={"ips": ["www.example.com", "8.8.8.8"]})
    assert r.status_code == 200
    events = [json.loads(l) for l in r.text.splitlines() if l]
    key_row = next(e for e in events
                   if e["type"] == "row" and "key_type" in e["result"])
    body = _lookup(client, "www.example.com").json()
    # 修批 P2-1:比 list(...) 钉键序(契约「同字形」含顺序,只比集合
    # 拦不住键序漂移)
    assert list(body["result"]) == list(key_row["result"])


# ── 路由装饰面:鉴权依赖与限流装饰器同老单查 ─────────────────────

def test_route_auth_deps_and_ratelimit_decorators():
    def _route(path):
        for r in iter_route_contexts(main.app.routes):
            if getattr(r, "path", "") == path and "GET" in getattr(r, "methods", ()):
                return r
        raise AssertionError(f"route not found: {path}")

    new, old = _route("/api/lookup"), _route("/api/lookup/{ip}")
    # 鉴权依赖(api_key_dep + require_ready)同一张表
    assert [d.dependency for d in new.dependencies] == \
        [d.dependency for d in old.dependencies]
    # 两个限流装饰器(keyed_query_limit + anon_lookup_limit)→ 端点包
    # 了两层 __wrapped__;少挂一个装饰器链条长度就变
    def _chain(ep):
        n = 0
        while hasattr(ep, "__wrapped__"):
            ep = ep.__wrapped__
            n += 1
        return n
    assert _chain(new.endpoint) == _chain(old.endpoint) == 2


# ── 限流行为(P2-2):装饰器层数拦不住换桶/摘装饰器,行为钉死 ──

@pytest.fixture()
def rl_on(rate_limit_off):
    """重开限流 + 清存储(照 tests/auth/test_ratelimit.py 同名夹具;
    依赖 conftest autouse off-fixture 保证先跑)。"""
    from ipdb import _ratelimit
    _ratelimit.limiter.reset()
    _ratelimit.limiter.enabled = True
    yield
    _ratelimit.limiter.enabled = False


def test_anon_lookup_rate_limited_from_31st(client, rl_on):
    """匿名单键查询桶 30/min:连打 30 次 200,第 31 次 429
    (LOOKUP_GET 按远程地址固定窗,无 sleep;换桶或摘 anon_lookup_limit
    本用例即红——test_route_auth_deps_and_ratelimit_decorators 只钉层数)。"""
    for i in range(30):
        r = _lookup(client, "8.8.8.8")
        assert r.status_code == 200, f"volley {i}"
    assert _lookup(client, "8.8.8.8").status_code == 429
