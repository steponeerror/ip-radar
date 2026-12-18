"""#1371:按类型总开关——路由面(GET/PATCH /api/sources/key-types)、
五个单查入口的 403 key_type_disabled、批量流 LazyExpansion 拦截与
done 计数、PATCH 不排重建(decisions.md D4/D8,接口约定 3/4)。
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__)))))

import pytest
from fastapi.testclient import TestClient

import main
from conftest import SAME_ORIGIN
from ipdb._sources._base import CsvSource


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


EVIDENCE = {"classification_type": "c2-server", "verdict": "malicious",
            "reliability": 0.8, "confidence": 90}
URL_KEY = "http://evil.example/p"
DOMAIN_KEY = "evil.example"


@pytest.fixture(autouse=True)
def _hermetic_gate(monkeypatch):
    monkeypatch.setattr(main._cold_gate, "coverage_building", lambda: False)


@pytest.fixture()
def client(tmp_path, tiny_db):
    """匿名查询 client(照 test_lookup_key_endpoint)+ 带键假源
    (require_ready 门已开)。开关状态在缺省注册表内存上,匿名 client
    与 admin client 同源,分两个 client(cookie 不能混:登录态会被
    api_key_dep 当凭据校验)。"""
    from ipdb import _registry
    src = _KeySrc(tmp_path, {DOMAIN_KEY: [dict(EVIDENCE)],
                             URL_KEY: [dict(EVIDENCE)]})
    _registry.install_sources(list(_registry.sources()) + [src])
    return TestClient(main.app, headers=SAME_ORIGIN)


@pytest.fixture()
def admin_client(client, auth_env, auth_client):
    """同一 app 的登录超管 client(只打 /api/sources/key-types)。"""
    from conftest import ADMIN_EMAIL, ADMIN_PASSWORD
    r = auth_client.post("/api/auth/jwt/login",
                         data={"username": ADMIN_EMAIL,
                               "password": ADMIN_PASSWORD})
    assert r.status_code == 204
    return auth_client


def _switch(on=True, t="url"):
    from ipdb import _registry
    _registry.set_key_type_enabled(t, on)


# ── 开关读写接口 ────────────────────────────────────────────────

def test_get_and_patch_key_types(admin_client):
    r = admin_client.get("/api/sources/key-types")
    assert r.status_code == 200
    assert r.json() == {"enabled": {"domain": True, "url": True,
                                    "hash": True}}
    r = admin_client.patch("/api/sources/key-types",
                           json={"type": "url", "enabled": False})
    assert r.status_code == 200
    assert r.json() == {"enabled": {"domain": True, "url": False,
                                    "hash": True}}
    # GET 读回同一状态(内存态即真源,无需重启)
    assert admin_client.get("/api/sources/key-types").json() == {
        "enabled": {"domain": True, "url": False, "hash": True}}
    admin_client.patch("/api/sources/key-types", json={"type": "url",
                                                       "enabled": True})


def test_patch_key_types_invalid_type_422(admin_client):
    r = admin_client.patch("/api/sources/key-types",
                           json={"type": "ipv4", "enabled": False})
    assert r.status_code == 422
    assert r.json()["error"]["code"] == "validation_error"


def test_patch_key_types_requires_admin(auth_client):
    r = auth_client.get("/api/sources/key-types")
    assert r.status_code == 401
    r = auth_client.patch("/api/sources/key-types",
                          json={"type": "url", "enabled": False})
    assert r.status_code == 401


def test_patch_key_types_does_not_enqueue_rebuild(client, monkeypatch):
    """#1371 验收 4:打开/关闭都不触发重建(decisions.md D4)。"""
    from ipdb import _registry
    calls = []
    monkeypatch.setattr(_registry.manager, "enqueue_one",
                        lambda name: calls.append(name))
    _switch(False)
    _switch(True)
    assert calls == []


# ── 单查五入口 403 ──────────────────────────────────────────────

def test_lookup_blocked(client):
    _switch(False)
    r = client.get("/api/lookup", params={"q": URL_KEY})
    assert r.status_code == 403
    body = r.json()["error"]
    assert body["code"] == "key_type_disabled"
    assert body["detail"] == {"key_type": "url"}
    # 域名照常 200、IP 照常 200
    assert client.get("/api/lookup",
                      params={"q": DOMAIN_KEY}).status_code == 200
    assert client.get("/api/lookup", params={"q": "8.8.8.8"}).status_code == 200
    _switch(True)
    assert client.get("/api/lookup", params={"q": URL_KEY}).status_code == 200


def test_stix_and_bundle_blocked(client):
    _switch(False)
    for path in ("/api/stix", "/api/stix/bundle"):
        r = client.get(path, params={"q": URL_KEY})
        assert r.status_code == 403, path
        assert r.json()["error"]["code"] == "key_type_disabled", path
    assert client.get("/api/stix",
                      params={"q": DOMAIN_KEY}).status_code == 200
    _switch(True)


def test_by_domain_judged_as_domain(client):
    """decisions.md 接口约定 4:by-domain 按域名类型判,输入是 URL 也算
    域名查询(url 开关不拦它)。"""
    from ipdb import _registry
    _registry.set_key_type_enabled("url", False)
    assert client.get("/api/lookup/by-domain",
                      params={"q": URL_KEY}).status_code == 200
    _registry.set_key_type_enabled("domain", False)
    r = client.get("/api/lookup/by-domain", params={"q": DOMAIN_KEY})
    assert r.status_code == 403
    assert r.json()["error"]["code"] == "key_type_disabled"
    assert r.json()["error"]["detail"] == {"key_type": "domain"}
    _registry.set_key_type_enabled("domain", True)


def test_related_blocked_by_target_type(client):
    from ipdb import _registry
    _registry.set_key_type_enabled("domain", False)
    r = client.get("/api/lookup/related", params={"q": DOMAIN_KEY})
    assert r.status_code == 403
    assert r.json()["error"]["detail"] == {"key_type": "domain"}
    # IP 输入永不拦:全关也 200
    _registry.set_key_type_enabled("hash", False)
    assert client.get("/api/lookup/related",
                      params={"q": "8.8.8.8"}).status_code == 200
    _registry.set_key_type_enabled("domain", True)
    _registry.set_key_type_enabled("hash", True)


# ── 批量流:LazyExpansion 拦截 + done 计数 ─────────────────────

def _run_stream(client, ips):
    r = client.post("/api/query/stream", json={"ips": ips})
    assert r.status_code == 200
    events = [json.loads(line) for line in r.text.splitlines() if line]
    return events


def test_batch_skips_disabled_key_rows(client):
    """关 URL:URL 行无 row、不计 total、不占 idx;done 带
    key_type_disabled=2;打开后 done 无此键;IP 行照常。"""
    _switch(False)
    events = _run_stream(client, ["8.8.8.8", URL_KEY, URL_KEY])
    start = events[0]
    assert start["type"] == "start" and start["total"] == 1   # 只剩 IP 行
    rows = [e for e in events if e["type"] == "row"]
    assert len(rows) == 1
    done = events[-1]
    assert done["type"] == "done"
    assert done["key_type_disabled"] == 2
    assert done.get("recognized", 0) == 0          # recognized=0 键不出现
    assert "invalid_lines" in done and "ipv6_unsupported" in done

    _switch(True)
    events_open = _run_stream(client, ["8.8.8.8", URL_KEY, URL_KEY])
    done_open = events_open[-1]
    assert "key_type_disabled" not in done_open
    assert done_open["recognized"] == 2


def test_batch_done_key_order_with_new_key(client):
    """done 键序(decisions.md 接口约定 4):key_type_disabled 插在
    csv_truncated_lines 之后、error/code 之前(既有测试钉的旧序不变)。"""
    _switch(False)
    # 域名行照常认出,recognized 键在,新键插在它之后
    events = _run_stream(client, [DOMAIN_KEY, URL_KEY, "not a key at all"])
    done = events[-1]
    keys = list(done.keys())
    assert keys == ["type", "invalid_lines", "ipv6_unsupported",
                    "recognized", "key_type_disabled"]
    assert done["invalid_lines"] == 1
    assert done["recognized"] == 1
    assert done["key_type_disabled"] == 1


# ── LazyExpansion 单元口径 ─────────────────────────────────────

def test_lazy_expansion_skips_disabled_keys():
    from ipdb._cidr import expand_inputs
    from ipdb import _registry
    _registry.set_key_type_enabled("url", False)
    ex = expand_inputs(["1.2.3.4", URL_KEY, "8.8.8.0/24", DOMAIN_KEY])
    assert ex.total == 1 + 256 + 1          # IP 行照常,URL 行不计
    assert ex.key_type_disabled == 1
    assert ex.recognized == 1
    keys_in_plan = [v for k, v in ex._plan if k == "key"]
    assert all(k.type != "url" for k in keys_in_plan)
    # iter_keys 不产被拦的行
    assert all(k.type != "url" for _, k in ex.iter_keys())
    _registry.set_key_type_enabled("url", True)


def test_by_family_not_blocked_when_all_types_disabled(client):
    """#1371 评审 P2-2(接口约定 4):三类全关后 /api/lookup/by-family
    仍不拦(D8:反查列举不归开关管),不是 403。"""
    from ipdb import _registry
    from ipdb._source_state import KEY_TYPES
    for t in KEY_TYPES:
        _registry.set_key_type_enabled(t, False)
    r = client.get("/api/lookup/by-family", params={"name": "Mozi"})
    assert r.status_code != 403


def test_key_type_disabled_exception_handler(client, monkeypatch):
    """#1371 评审 P2-3:路由层判完开关、to_thread/inline 里 Registry 再抛
    的竞态由 exception_handler 兜住,回 403 key_type_disabled 信封(detail
    带 key_type),不是 500。路由层判读与 Registry 执行之间先后读同一
    模块门,这里让 is_key_type_enabled 在路由层仍真、lookup_key 在执行
    时抛,直接复现毫秒级竞态。"""
    from ipdb._registry import KeyTypeDisabled, default

    monkeypatch.setattr(default, "is_key_type_enabled", lambda t: True)

    def _boom(key, **kw):
        raise KeyTypeDisabled("url")

    monkeypatch.setattr(default, "lookup_key", _boom)
    r = client.get("/api/lookup", params={"q": URL_KEY})
    assert r.status_code == 403
    body = r.json()["error"]
    assert body["code"] == "key_type_disabled"
    assert body["detail"] == {"key_type": "url"}
    assert body["message"] == ("url queries are disabled by the site "
                               "administrator")
