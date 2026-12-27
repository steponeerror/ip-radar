"""#1032 K2 S3:反查两个路由(GET /api/lookup/by-family、/api/lookup/by-domain)
的契约门(#1032 任务书 §6.6 表)。

钉什么:回应键序与键集(含「没有的键不出现」)、六个 status 各一例、
limit 夹取(匿名 50 / 带 key 200)、参数错误信封、exclude 生效、路由
顺序(在 /api/lookup/{ip} 动态段之前)、鉴权依赖与限流装饰器同构、
键都是规范键、端点翻页与全扫参考答案逐项相等(§12.3)、G7(开关关/
开,/api/lookup?q= 逐字节不变,§12.7)。
"""
import asyncio
import json
import os
import random
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__)))))

import pytest
from fastapi.testclient import TestClient

import main
from fastapi.routing import iter_route_contexts
import ipdb._revindex as _revindex
from conftest import SAME_ORIGIN
from ipdb import _psl, _registry, _strkeys
from tests.core.revindex_probe import make_random_rows, reference_index
from tests.core.test_revlookup_registry import _KeyStoreSrc


def _ev(family=None, ts=None):
    return {"malware_name": family, "last_seen": ts}


ROWS_A = [
    ("a.example.com", _ev("Mozi", "2026-01-01T00:00:00+00:00")),
    ("b.example.com", _ev(None, "2026-02-01T00:00:00Z")),
    ("example.com", _ev(None)),
    ("sha256:" + "11" * 32, _ev("Mozi", None)),
]
ROWS_B = [
    ("c.example.com", _ev("Mozi", "2026-03-01T00:00:00Z")),
    ("d.other.org", _ev("win.vidar", None)),
]


def _make_src(tmp_path, rows, name, filename):
    cls = type(f"KeyStoreSrc_{name}", (_KeyStoreSrc,),
               {"name": name, "filename": filename})
    src = cls(tmp_path, rows)
    staged = _strkeys.stage_keys(src)
    assert staged is not None
    staged.commit()
    return src


@pytest.fixture(autouse=True)
def _hermetic_gate(monkeypatch):
    monkeypatch.setattr(main._cold_gate, "coverage_building", lambda: False)


def _mute_builtin_keyed_sources(keep):
    """把内置的带键源(threatfox 等,库不存在 → 未建)禁用,否则每个
    反查回应都会被它们冲成 partial;require_ready 的 db_loaded 不受影响
    (ipinfo_lite 仍启用且已载)。registry_snapshot_restore 会还原。"""
    others = [s.name for s in _registry.sources()
              if getattr(s, "has_keys", False) and s.name not in keep]
    if others:
        _registry.set_disabled(
            frozenset(_registry.disabled_names()) | frozenset(others))


@pytest.fixture()
def client(tmp_path, tiny_db):
    """两个带键假源(先建库后 install,#1032 §16 第 2 条)+ 同源 client。"""
    a = _make_src(tmp_path, ROWS_A, "revstorea", "revstorea.csv")
    b = _make_src(tmp_path, ROWS_B, "revstoreb", "revstoreb.csv")
    _registry.install_sources(list(_registry.sources()) + [a, b])
    _mute_builtin_keyed_sources({"revstorea", "revstoreb"})
    return TestClient(main.app, headers=SAME_ORIGIN)


def _bearer(name, sources=None):
    """key_env 前提下签发一把 key(tests/auth/test_ratelimit.py:43 同款);
    sources = key 的范围(缺省 None = 全部公开源)。"""
    from ipdb import _apikeys, _auth
    asyncio.run(_auth.init_auth_db())
    asyncio.run(_apikeys.ensure_demo_row())
    _, token = asyncio.run(_apikeys.issue_key(name, sources=sources))
    return {"Authorization": f"Bearer {token}"}


# ── 契约:键序与键集 ───────────────────────────────────────────────

def test_family_response_key_order_and_example(client):
    body = client.get("/api/lookup/by-family",
                      params={"name": "Mozi"}).json()
    assert list(body) == ["mode", "group", "status", "total", "offset",
                          "limit", "returned", "items", "sources"]
    assert body["mode"] == "family"
    assert body["group"] == {"name": "Mozi"}
    assert body["status"] == "ok"
    assert body["total"] == 3
    assert body["returned"] == 3
    assert list(body["items"][0]) == ["key_type", "key", "source",
                                      "last_seen"]
    assert list(body["sources"][0]) == ["source", "indexed", "count"]
    assert "psl_version" not in body


def test_domain_response_key_order_and_example(client):
    body = client.get("/api/lookup/by-domain",
                      params={"q": "a.example.com"}).json()
    assert body["group"]["name"] == "example.com"
    assert body["mode"] == "registrable_domain"
    assert list(body) == ["mode", "group", "status", "total", "offset",
                          "limit", "returned", "items", "sources",
                          "psl_version"]
    assert body["psl_version"]["current"] == _psl.PSL_VERSION
    assert body["psl_version"]["index_matches_current"] is True
    assert list(body["psl_version"]) == ["current", "index_matches_current"]
    assert list(body["sources"][0]) == ["source", "indexed", "count",
                                        "psl_version"]
    assert body["status"] == "ok"


def test_index_version_mismatch_marks_partial(client, tmp_path, monkeypatch):
    old = _psl.PSL_VERSION
    _psl.PSL_VERSION = "2020-01-01_00-00-00_UTC"
    try:
        c = _make_src(tmp_path, ROWS_B, "revstoreold", "revstoreold.csv")
    finally:
        _psl.PSL_VERSION = old
    _registry.install_sources(list(_registry.sources()) + [c])
    _mute_builtin_keyed_sources(
        {"revstorea", "revstoreb", "revstoreold"})
    body = client.get("/api/lookup/by-domain",
                      params={"q": "c.example.com"}).json()
    assert body["status"] == "partial"
    assert body["psl_version"]["index_matches_current"] is False
    by = {s["source"]: s for s in body["sources"]}
    assert by["revstoreold"]["psl_version"] == "2020-01-01_00-00-00_UTC"
    fam = client.get("/api/lookup/by-family",
                     params={"name": "win.vidar"}).json()
    assert fam["status"] == "ok"
    assert "psl_version" not in fam


def test_no_domain_has_only_current_version(client):
    body = client.get("/api/lookup/by-domain", params={"q": "co.kr"}).json()
    assert body["status"] == "no_domain"
    assert body["psl_version"] == {"current": _psl.PSL_VERSION}
    assert body["group"] == {"name": "co.kr"}


# ── 六个 status 各一例 ─────────────────────────────────────────────

def test_status_six_values(client, tmp_path):
    # ok:家族端点(范围内源都建了)
    assert client.get("/api/lookup/by-family",
                      params={"name": "Mozi"}).json()["status"] == "ok"
    # partial:一个源关着建(子库被删 = 现役纪元无反查索引)
    import contextlib
    import lmdb
    from ipdb._sources import _lmdb as _db

    def _drop_subdb(src):
        base = _strkeys.keys_base(src)
        env = lmdb.open(str(_db.env_dir(base, _db.read_ptr(base))),
                        max_dbs=1, subdir=True)
        try:
            with contextlib.suppress(lmdb.NotFoundError):
                db = env.open_db(_revindex.REVINDEX_DB_NAME, create=False)
                with env.begin(write=True, db=db) as txn:
                    txn.drop(db, delete=True)
        finally:
            env.close()

    off_cls = type("KeyStoreSrc_off", (_KeyStoreSrc,),
                   {"name": "revstoreoff", "filename": "revstoreoff.csv"})
    off = off_cls(tmp_path, [("off.example.com", _ev("Mozi"))])
    staged = _strkeys.stage_keys(off)
    staged.commit()
    _drop_subdb(off)
    _registry.install_sources(list(_registry.sources()) + [off])
    body = client.get("/api/lookup/by-domain",
                      params={"q": "off.example.com"}).json()
    assert body["status"] == "partial"
    # not_built:范围内只有关着建的源(整表只剩它)
    off_cls2 = type("KeyStoreSrc_nb", (_KeyStoreSrc,),
                    {"name": "revstorenb", "filename": "revstorenb.csv"})
    nb = off_cls2(tmp_path, [("n.example.com", _ev("Mozi"))])
    os.environ[_revindex.SWITCH_ENV] = "0"
    try:
        staged = _strkeys.stage_keys(nb)
        staged.commit()
    finally:
        os.environ.pop(_revindex.SWITCH_ENV, None)
    assert staged.reverse_index is None
    _registry.install_sources(list(_registry.sources()) + [nb])
    # 范围内只有未建源:其余全变私源(resolve_allowed(None) 排除;
    # ipinfo_lite 保持在源表里且启用,require_ready 不受影响)
    orig_private = _registry.private_source_names()
    _registry.set_private_names(
        orig_private | ({s.name for s in _registry.sources()}
                        - {nb.name}))
    body = client.get("/api/lookup/by-family",
                      params={"name": "Mozi"}).json()
    assert body["status"] == "not_built"
    assert body["sources"] == [
        {"source": "revstorenb", "indexed": False, "reason": "not_built"}]
    _registry.set_private_names(orig_private)
    # blocked:主域名入口 5,001 条(装回正常源;只翻断言,不翻页)
    blocked_rows = [(f"z{i}.example.com", _ev(None))
                    for i in range(5001)]
    big_cls = type("KeyStoreSrc_big", (_KeyStoreSrc,),
                   {"name": "revstorebig", "filename": "revstorebig.csv"})
    big = big_cls(tmp_path, blocked_rows)
    staged = _strkeys.stage_keys(big)
    staged.commit()
    _registry.install_sources(list(_registry.sources()) + [big, nb])
    body = client.get("/api/lookup/by-domain",
                      params={"q": "z0.example.com"}).json()
    assert body["status"] == "blocked"
    assert body["total"] >= 5001 and body["items"] == []
    by = {s["source"]: s for s in body["sources"]}
    assert by["revstorebig"]["indexed"] is True
    assert by["revstorebig"]["count"] == 5001
    # excluded:unknown 不算家族
    body = client.get("/api/lookup/by-family",
                      params={"name": "unknown"}).json()
    assert body["status"] == "excluded"
    # no_domain:IP 主机的 URL / 公共后缀本身,各一例
    for q in ("http://200.14.250.72/x", "co.kr"):
        body = client.get("/api/lookup/by-domain", params={"q": q}).json()
        assert body["status"] == "no_domain", q


# ── 家族名精确匹配 ────────────────────────────────────────────────

def test_family_name_is_exact(client):
    body = client.get("/api/lookup/by-family",
                      params={"name": "mozi"}).json()
    assert (body["status"], body["total"]) == ("ok", 0)
    body = client.get("/api/lookup/by-family",
                      params={"name": "Unknown"}).json()
    assert body["status"] == "ok"           # 不在排除名单 → 正常查
    assert body["status"] != "excluded"


# ── exclude ───────────────────────────────────────────────────────

def test_exclude_removes_self_keeps_total(client):
    plain = client.get("/api/lookup/by-family",
                       params={"name": "Mozi"}).json()
    victim = plain["items"][0]["key"]
    body = client.get("/api/lookup/by-family",
                      params={"name": "Mozi", "exclude": victim}).json()
    assert body["total"] == plain["total"]
    assert body["returned"] == plain["returned"] - 1
    assert all(i["key"] != victim for i in body["items"])


# ── limit 夹取 ────────────────────────────────────────────────────

@pytest.fixture()
def bulk_client(tmp_path, tiny_db):
    rows = [(f"bulk{i}.example.com", _ev("Bulk"))
            for i in range(250)]
    src = _make_src(tmp_path, rows, "revstorebulk", "revstorebulk.csv")
    _registry.install_sources(list(_registry.sources()) + [src])
    _mute_builtin_keyed_sources({"revstorebulk"})
    return TestClient(main.app, headers=SAME_ORIGIN)


def test_limit_clamped_anon_50(bulk_client):
    body = bulk_client.get("/api/lookup/by-family",
                           params={"name": "Bulk",
                                   "limit": 500}).json()
    assert body["limit"] == 50
    assert body["returned"] == 50     # 库里 250 条,匿名一页回满 50(P2-6)


def test_limit_clamped_keyed_200(bulk_client, tmp_path, key_env, monkeypatch):
    monkeypatch.setenv("IP_RADAR_AUTH_DB", str(tmp_path / "auth.db"))
    monkeypatch.setenv("IP_RADAR_API_JWT_SECRET", "x" * 48)
    auth = _bearer("rev-clamp")
    body = bulk_client.get("/api/lookup/by-family",
                           params={"name": "Bulk", "limit": 500},
                           headers=auth).json()
    assert body["limit"] == 200
    assert body["returned"] == 200
    anon = bulk_client.get("/api/lookup/by-family",
                           params={"name": "Bulk", "limit": 500}).json()
    assert anon["returned"] == 50


def test_scoped_key_limits_sources(client, tmp_path, key_env, monkeypatch):
    """带范围的 key(P2-3):key 只许 revstorea → 反查只出这一家,
    revstoreb 的行不出现。"""
    monkeypatch.setenv("IP_RADAR_AUTH_DB", str(tmp_path / "auth.db"))
    monkeypatch.setenv("IP_RADAR_API_JWT_SECRET", "x" * 48)
    auth = _bearer("rev-scope", sources=["revstorea"])
    body = client.get("/api/lookup/by-family",
                      params={"name": "Mozi"}, headers=auth).json()
    assert body["status"] == "ok"
    assert [s["source"] for s in body["sources"]] == ["revstorea"]
    assert body["total"] == len(
        reference_index(ROWS_A)[("family", "Mozi")])
    assert body["items"] \
        and all(i["source"] == "revstorea" for i in body["items"])


# ── 参数错误 ──────────────────────────────────────────────────────

@pytest.mark.parametrize("path,params", [
    ("/api/lookup/by-family", {"name": "Mozi", "limit": "0"}),
    ("/api/lookup/by-family", {"name": "Mozi", "limit": "-1"}),
    ("/api/lookup/by-family", {"name": "Mozi", "limit": "abc"}),
    ("/api/lookup/by-family", {"name": "Mozi", "offset": "-1"}),
    ("/api/lookup/by-family", {"name": "Mozi", "offset": "abc"}),
    ("/api/lookup/by-family", {"name": "Mozi", "exclude": "not-a-key"}),
    ("/api/lookup/by-domain", {"q": "a.example.com", "limit": "0"}),
    ("/api/lookup/by-domain", {"q": "a.example.com", "offset": "-1"}),
    ("/api/lookup/by-domain", {"q": "a.example.com",
                               "exclude": "not-a-key"}),
])
def test_paging_params_400(client, path, params):
    r = client.get(path, params=params)
    assert r.status_code == 400
    assert r.json()["error"]["code"] == "invalid_key"


def test_missing_or_bad_params_400(client):
    assert client.get("/api/lookup/by-family").status_code == 400
    assert client.get("/api/lookup/by-domain").status_code == 400
    r = client.get("/api/lookup/by-family", params={"name": ""})
    assert r.status_code == 400
    assert r.json()["error"]["code"] == "invalid_key"
    assert client.get("/api/lookup/by-family?name=%00").status_code == 400
    assert client.get("/api/lookup/by-domain",
                      params={"q": "1.2.3.4"}).status_code == 400
    # 哈希键没有主机名 → 400(走的是 main.py 的 hash 分支,不是认不出):
    # sha256 要 64 位;裸 32 位十六进制的规范形是 md5:…,也是哈希
    r = client.get("/api/lookup/by-domain",
                   params={"q": "sha256:" + "ab" * 32})
    assert r.status_code == 400
    assert r.json()["error"]["code"] == "invalid_key"
    r = client.get("/api/lookup/by-domain",
                   params={"q": "d41d8cd98f00b204e9800998ecf8427e"})
    assert r.status_code == 400
    assert r.json()["error"]["code"] == "invalid_key"


# ── 路由顺序与装饰面 ──────────────────────────────────────────────

def _route_index(path):
    for i, r in enumerate(iter_route_contexts(main.app.routes)):
        if getattr(r, "path", "") == path \
                and "GET" in getattr(r, "methods", ()):
            return i
    raise AssertionError(f"route not found: {path}")


def test_route_order_before_dynamic_ip_segment(client):
    fam = _route_index("/api/lookup/by-family")
    dom = _route_index("/api/lookup/by-domain")
    dyn = _route_index("/api/lookup/{ip}")
    assert fam < dyn and dom < dyn
    r = client.get("/api/lookup/by-family", params={"name": "x"})
    assert r.status_code == 200          # 不是被动态段吃掉的 400 invalid_ip
    assert r.json()["status"] == "ok"    # 名字无条目但范围内源都建了 → ok;0


def test_route_auth_deps_and_ratelimit_decorators_reverse(client):
    def _route(path):
        for r in iter_route_contexts(main.app.routes):
            if getattr(r, "path", "") == path \
                    and "GET" in getattr(r, "methods", ()):
                return r
        raise AssertionError(f"route not found: {path}")

    old = _route("/api/lookup")
    for path in ("/api/lookup/by-family", "/api/lookup/by-domain"):
        new = _route(path)
        assert [d.dependency for d in new.dependencies] == \
            [d.dependency for d in old.dependencies]

        def _chain(ep):
            n = 0
            while hasattr(ep, "__wrapped__"):
                ep = ep.__wrapped__
                n += 1
            return n
        assert _chain(new.endpoint) == _chain(old.endpoint) == 2


# ── 键都是规范键 + 相等门(§12.3 端点层)─────────────────────────

@pytest.fixture()
def scan_client(tmp_path, tiny_db):
    rows = [(f"w{i}.example.com", _ev("Bulk", None))
            for i in range(250)]
    rows += [("one.example.com", _ev("Solo", None))]
    rows += [("u1.example.org", _ev(None))]
    src = _make_src(tmp_path, rows, "revstorescan", "revstorescan.csv")
    _registry.install_sources(list(_registry.sources()) + [src])
    _mute_builtin_keyed_sources({"revstorescan"})
    return TestClient(main.app, headers=SAME_ORIGIN), rows


def _page_endpoint(client, path, params):
    got = []
    offset = 0
    while True:
        p = dict(params, offset=offset, limit=200)
        body = client.get(path, params=p).json()
        assert body["status"] in ("ok", "partial")
        if not body["items"]:
            break
        got.extend((i["key_type"], i["key"], i["source"], i["last_seen"])
                   for i in body["items"])
        offset += body["returned"]
    return got


def _flat(entries, source):
    return [(kt, k, source, ls) for kt, k, ls in entries]


def test_items_keys_are_canonical(scan_client):
    client, _rows = scan_client
    from ipdb._keys import recognize
    for path, params in (("/api/lookup/by-family", {"name": "Bulk"}),
                         ("/api/lookup/by-domain",
                          {"q": "w0.example.com"})):
        body = client.get(path, params=params).json()
        for i in body["items"]:
            k = recognize(i["key"])
            assert k is not None and k.value == i["key"]


def test_endpoint_items_equal_full_scan_reference(scan_client):
    client, rows = scan_client
    ref = reference_index(rows)
    # 家族入口(250 条 > 200,要翻页)
    got = _page_endpoint(client, "/api/lookup/by-family", {"name": "Bulk"})
    want = _flat(ref[("family", "Bulk")], "revstorescan")
    assert got == want
    assert client.get("/api/lookup/by-family",
                      params={"name": "Bulk"}).json()["total"] == len(want)
    # 主域名入口
    got = _page_endpoint(client, "/api/lookup/by-domain",
                         {"q": "one.example.com"})
    want = _flat(ref[("domain", "example.com")], "revstorescan")
    assert got == want
    # 只有一条的入口
    got = _page_endpoint(client, "/api/lookup/by-family", {"name": "Solo"})
    want = _flat(ref[("family", "Solo")], "revstorescan")
    assert got == want


# ── G7:开关关/开,/api/lookup?q= 逐字节相同(§12.7)──────────────

def test_switch_off_and_on_lookup_q_identical(tmp_path, tiny_db, monkeypatch):
    import time
    rows = make_random_rows(random.Random(20261210), 600)
    rows = [(k, {"malware_name": ev.get("malware_name"),
                 "last_seen": None})            # G7 行不带时间(墙钟漂移)
            for k, ev in rows]
    off_dir = tmp_path / "off"
    on_dir = tmp_path / "on"
    off_dir.mkdir()
    on_dir.mkdir()
    # 「关」的那一侧真的关着建(G7 评审批注:原来两边都是开着建的,
    # 「逐字节相同」是必然的,什么都证明不了)
    monkeypatch.setenv(_revindex.SWITCH_ENV, "0")
    off_src = _make_src(off_dir, rows, "revoff", "revoff.csv")
    monkeypatch.delenv(_revindex.SWITCH_ENV)
    on_src = _make_src(on_dir, rows, "revon", "revon.csv")
    # 建完各验一句:关的那侧没有子库,开的那侧有
    assert _strkeys.reverse_index_state(
        _strkeys.keys_base(off_src)) == "not_built"
    assert _strkeys.reverse_index_state(
        _strkeys.keys_base(on_src)) == "built"
    # 墙钟自检:同一个库连打两次、中间等一段墙钟,字节相同才说明没漂。
    # 负向自检(卡 4 U7):「无墙钟漂移」等的是不发生,只能等墙钟;
    # 秒数取秒级漂移检测的经验窗 1.2s,压到亚秒会漏掉按秒取整的漂移。
    _WALLCLOCK_DRIFT_PROBE_S = 1.2
    _registry.install_sources(list(_registry.sources()) + [off_src])
    client = TestClient(main.app, headers=SAME_ORIGIN)
    keys = sorted({k for k, _e in rows})
    probes = keys + ["1.1.1.1", "8.8.8.8"]
    a1 = client.get("/api/lookup", params={"q": probes[0]})
    time.sleep(_WALLCLOCK_DRIFT_PROBE_S)
    a2 = client.get("/api/lookup", params={"q": probes[0]})
    assert a1.content == a2.content          # 无墙钟漂移才继续
    off_bytes = {}
    for q in probes:
        off_bytes[q] = client.get("/api/lookup", params={"q": q}).content
    # 换成「开」的库(两个库路径不同,互不干扰)
    _registry.install_sources(list(_registry.sources()) + [on_src])
    on_bytes = {}
    for q in probes:
        on_bytes[q] = client.get("/api/lookup", params={"q": q}).content
    for q in probes:
        assert off_bytes[q] == on_bytes[q], q
