"""A2 新端点 GET /api/stix/bundle 的门(任务书 §5:门 3 / 门 6 / 门 7)
与门 6a(老端点响应抽装配函数后不变)。

夹具照 test_stix_keys.py 自抄一份(现有约定:每个文件自抄,不抽共用帮手):
tiny_db / tiny_db_v6 提供 IP 键,_KeySrc 提供域名 / URL / 哈希键。
"""
import asyncio
import json
import os
import sys
import threading

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

import pytest
from fastapi.testclient import TestClient

import main
import routers.query as query_router
from fastapi.routing import iter_route_contexts
from routers.deps import require_ready
from conftest import SAME_ORIGIN
from ipdb import _apikeys, _auth, _dns_obs, _registry
from ipdb._sources._base import CsvSource

import stix2 as _stix2  # noqa: F401  # 生产依赖(#1596):导入失败就该红,不再静默 skip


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
    key_types = ("domain", "url", "hash")  # #1371 守卫:has_keys=True 必须声明

    def __init__(self, data_dir, rows_by_key=None):
        super().__init__(data_dir)
        self.rows_by_key = rows_by_key or {}
        self.query_calls = 0

    def parse_row(self, row):
        return {"_ip": row[0]}

    def query_key(self, key: str) -> list[dict]:
        return list(self.rows_by_key.get(key, []))


class _IpEvSrc(CsvSource):
    """假 IP 证据源(照 test_stix_evidence_exit 的 _IpSrc):6.6.6.6
    三行证据,给门 3 的证据块用例与 test_evidence_rows 供行。"""

    name = "ipevsrc"
    filename = "ipevsrc.csv"
    fields = ("marker",)
    stale_days = 1
    reliability = 0.8

    def __init__(self, data_dir, rows_by_key=None):
        super().__init__(data_dir)
        self.query_calls = 0

    def parse_row(self, row):
        return {"_ip": row[0], "classification_type": row[1],
                "verdict": row[2], "confidence": int(row[3])}

    def query(self, ip: str):
        self.query_calls += 1      # 公开计数器(修批 P2-6 6):钉 M4
        return super().query(ip)


@pytest.fixture()
def key_client(tmp_path, tiny_db):
    src = _KeySrc(tmp_path, {
        "www.example.com": [dict(EVIDENCE)],
        "https://example.com/phish": [dict(EVIDENCE)],
        "sub.example.net": [dict(EVIDENCE)],
        "sha256:" + "ab" * 32: [dict(EVIDENCE)],
    })
    ipsrc = _IpEvSrc(tmp_path)
    (tmp_path / "ipevsrc.csv").write_text(
        "6.6.6.6,c2-server,malicious,80\n"
        "6.6.6.6,blacklist,malicious,70\n"
        "6.6.6.6,benign_list,benign,50\n")
    ipsrc.rebuild()
    ipsrc.load()
    _registry.install_sources(list(_registry.sources()) + [src, ipsrc])
    client = TestClient(main.app, headers=SAME_ORIGIN)
    client.ipsrc = ipsrc     # 供 query_calls 计数断言(修批 P2-6 6)
    return client


# ── 门 6a:老端点响应不变(装配函数抽出没改响应) ─────────────────

def test_old_lookup_endpoint_response_unchanged(key_client, client, client_v6):
    """对五种键,GET /api/lookup?q= 的响应 JSON 与「用 _lookup_key_out
    手工拼出来再 lookup_key_out_dict」值相等、键序相同(#1048 D4 并入后:
    装配多了解析器状态与解析记录,手工拼的一侧走同一个装配函数)。"""
    from ipdb._registry import lookup_key, related_objects

    def _manual_non_ip(q):
        key = query_router._ipdb_keys.recognize(q)
        assert key is not None
        result = lookup_key(key.value)
        result["key_type"] = key.type
        result["raw"] = key.raw
        rel_objects = related_objects(result)
        out = query_router._lookup_key_out(
            key.type, key.value, key.raw, result, query_router._key_related(key),
            rel_objects, key=key)
        return query_router.lookup_key_out_dict(out)

    def _manual_ip(q, addr):
        from ipdb import _batch_pool
        result = _batch_pool.single_lookup(q, None)
        out_dict = result.to_dict()
        out_dict["ip"] = q
        rel_objects = related_objects(out_dict)
        out = query_router._lookup_key_out(
            "ipv6" if addr.version == 6 else "ipv4", addr.compressed, q,
            out_dict, [], rel_objects)
        return query_router.lookup_key_out_dict(out)

    import ipaddress
    cases = [
        (client, "8.8.8.8", lambda q: _manual_ip(q, ipaddress.ip_address(q)),
         {"type": "ipv4", "value": "8.8.8.8", "raw": "8.8.8.8"}),
        (client_v6, "2A00:1450:4001:0:0:0:0:1",
         lambda q: _manual_ip(q, ipaddress.ip_address(q)),
         {"type": "ipv6", "value": "2a00:1450:4001::1",
          "raw": "2A00:1450:4001:0:0:0:0:1"}),
        (key_client, "www.example.com", _manual_non_ip,
         {"type": "domain", "value": "www.example.com",
          "raw": "www.example.com"}),
        (key_client, "https://example.com/phish", _manual_non_ip,
         {"type": "url", "value": "https://example.com/phish",
          "raw": "https://example.com/phish"}),
        (key_client, "sha256:" + "ab" * 32, _manual_non_ip,
         {"type": "hash", "value": "sha256:" + "ab" * 32,
          "raw": "sha256:" + "ab" * 32}),
    ]
    for cl, q, manual, want_key in cases:
        r = cl.get("/api/lookup", params={"q": q})
        assert r.status_code == 200, (q, r.status_code)
        got = r.json()
        want = manual(q)
        assert got == want, q
        assert list(got.keys()) == list(want.keys()), q
        # 不经过装配函数的守卫(修批 P2-3):顶层键序、key 与 resolver 的
        # 字面值写死在这里,两侧同错时这里仍红。#1048 D4 起:域名 / URL 多
        # 一个 resolutions 键(排最后),解析器块由旧两键变七键;没配解析器
        # 时旧两键仍是 false / null、状态是 off、索引里没有名字。
        base_keys = ["key", "result", "related", "related_objects", "resolver"]
        if want_key["type"] in ("domain", "url"):
            base_keys = base_keys + ["resolutions"]
        assert list(got.keys()) == base_keys, q
        assert got["key"] == want_key, q
        assert list(got["resolver"].keys()) == [
            "configured", "reachable", "state", "checked_at",
            "next_round_at", "index", "last_round"], q
        assert got["resolver"]["configured"] is False, q
        assert got["resolver"]["reachable"] is None, q
        assert got["resolver"]["state"] == "off", q
        assert got["resolver"]["checked_at"] is None, q
        assert got["resolver"]["next_round_at"] is None, q
        assert got["resolver"]["last_round"] is None, q
        assert got["resolver"]["index"]["names"] == 0, q
        assert got["resolver"]["index"]["entries"] == 0, q


class _ThreadSpyKeySrc(_KeySrc):
    """同 _KeySrc,但记下 query_key 所在线程 id(修批2 V-E 的装配线程
    探针;计数公开属性,不进 patch 基线)。"""

    def __init__(self, data_dir, rows_by_key=None):
        super().__init__(data_dir, rows_by_key)
        self.query_threads: list[int] = []

    def query_key(self, key: str) -> list[dict]:
        self.query_threads.append(threading.get_ident())
        return super().query_key(key)


def test_bundle_assembly_off_event_loop(client, key_env, tmp_path,
                                      monkeypatch):
    """修批2 建议改1(D4 复审,2026-12-12):新端点的 _lookup_key_out
    装配(慢路可能读键库)在 to_thread 里跑,不在事件循环线程(V-E
    的红位:去掉 to_thread,两处线程 id 相同)。事件循环线程的 id 用
    FastAPI 公开测缝 dependency_overrides 顶掉 require_ready 采;装配
    线程的 id 从计数源的 query_key 采(受限密钥让慢路真跑;计数源不在
    密钥范围,主路问不到它)。同款断言在老端点 = test_lookup_
    resolutions.test_lookup_assembly_off_event_loop。"""
    # 自给自足:本文件的 client 夹具不进 lifespan,单跑时默认折索引是
    # 新建的、loading 态,惰性慢路根本不会被问到(之前绿是靠别的用例
    # 跑过 lifespan 后泄漏的 ready 态单例;D4 修批 2 复审必须改 1,
    # 2026-12-12)。这里注入一个空目录、同步折完(ready)的索引。
    idx = _dns_obs.DnsObsIndex(data_dir=tmp_path / "empty-obs")
    idx.load_window()
    monkeypatch.setattr(_dns_obs, "get_default_index", lambda: idx)
    asyncio.run(_auth.init_auth_db())
    _, token = asyncio.run(_apikeys.issue_key(
        "d4-fix2-bundle", sources=["keysrc"]))
    src = _ThreadSpyKeySrc(tmp_path, {"thread-check.example": [dict(EVIDENCE)]})
    src.name = "keysrc-thread"
    src.filename = "keysrc-thread.csv"
    _registry.install_sources(list(_registry.sources()) + [src])
    loop_ids: set[int] = set()
    async def loop_probe():
        loop_ids.add(threading.get_ident())   # async 依赖才在循环上跑
    main.app.dependency_overrides[require_ready] = loop_probe
    try:
        r = client.get("/api/stix/bundle",
                       params={"q": "thread-check.example"},
                       headers={"Authorization": f"Bearer {token}"})
    finally:
        main.app.dependency_overrides.pop(require_ready, None)
    assert r.status_code == 200
    assert src.query_threads and loop_ids
    assert all(t not in loop_ids for t in src.query_threads)


# ── 门 7:新端点契约 ─────────────────────────────────────────────────

def test_route_shape():
    """路由路径、response_model、dependencies 与 /api/stix 逐项相同
    (test_stix_keys.py 的写法:依赖列表相等、__wrapped__ 链长 2)。"""
    def _route(path):
        for r in iter_route_contexts(main.app.routes):
            if getattr(r, "path", "") == path and "GET" in getattr(r, "methods", ()):
                return r
        raise AssertionError(f"route not found: {path}")

    new, old = _route("/api/stix/bundle"), _route("/api/stix")
    assert new.path == "/api/stix/bundle"
    assert new.response_model == old.response_model == dict
    assert [d.dependency for d in new.dependencies] == \
        [d.dependency for d in old.dependencies]

    def _chain(ep):
        n = 0
        while hasattr(ep, "__wrapped__"):
            ep = ep.__wrapped__
            n += 1
        return n
    assert _chain(new.endpoint) == _chain(old.endpoint) == 2


def test_bundle_passes_gates_on_endpoint_output(client, tmp_path):
    import stix2
    from ipdb._stix_model import check_against_envelope
    r = client.get("/api/stix/bundle", params={"q": "8.8.8.8"})
    assert r.status_code == 200
    bundle = r.json()
    stix2.parse(bundle, allow_custom=True)
    reports = [o for o in bundle["objects"] if o.get("type") == "report"]
    assert len(reports) == 1
    assert reports[0]["x_ipradar_model_version"] == 1
    assert bundle["id"].startswith("bundle--")
    # envelope:同一进程重取一次同一次查询的输入(端点不走缓存,两次相邻
    # 查询结果相同;bench 已钉查询行为逐字节不变)
    result, inp, groups = _registry.lookup_with_input("8.8.8.8")
    key_out = bundle_objects_report(bundle)["x_ipradar_lookup"]
    assert check_against_envelope(
        bundle, key_out["result"], inp.observations, groups,
        publisher_ids=frozenset()) == []


def bundle_objects_report(bundle):
    return next(o for o in bundle["objects"] if o.get("type") == "report")


def test_ip_key_echoes_request_spelling(client_v6):
    """v6 长写法:x_ipradar_lookup.key.value 是压缩写法、result.ip 和
    key.raw 是请求原串。"""
    q = "2A00:1450:4001:0:0:0:0:1"
    r = client_v6.get("/api/stix/bundle", params={"q": q})
    assert r.status_code == 200
    block = bundle_objects_report(r.json())["x_ipradar_lookup"]
    assert block["key"]["value"] == "2a00:1450:4001::1"
    assert block["key"]["raw"] == q
    assert block["result"]["ip"] == q


def test_reserved_and_bad_key_400(client):
    for q in ("192.168.1.1", "999.999.1.1", "", "   ", "not a key at all"):
        r = client.get("/api/stix/bundle",
                       params={"q": q} if q else None)
        assert r.status_code == 400, q


def test_endpoint_501_when_stix2_missing(client, monkeypatch):
    monkeypatch.setitem(sys.modules, "stix2", None)
    r = client.get("/api/stix/bundle", params={"q": "8.8.8.8"})
    assert r.status_code == 501
    assert r.json()["error"]["code"] == "not_implemented"


def test_endpoint_deterministic_same_process(client):
    """同进程对同一键连打两次,去掉跟请求时刻走的字段后逐字节相同
    (同时间锚的函数级验证在语料 test_deterministic,A1 已有)。"""
    a = client.get("/api/stix/bundle", params={"q": "8.8.8.8"})
    b = client.get("/api/stix/bundle", params={"q": "8.8.8.8"})
    assert a.status_code == b.status_code == 200
    # 对象 id 是确定的;顶层 bundle 的 id 本函数碰不到(只序列化 objects),
    # volatile 只剥时间类字段(修批 P2-5,原多剥 "id" 削弱了编号守卫)。
    volatile = {"created", "modified", "published", "valid_from",
                "first_observed", "last_observed", "x_ipradar_asof"}

    def _strip(bundle):
        objs = []
        for o in bundle["objects"]:
            o = dict(o)
            for k in volatile:
                o.pop(k, None)
            objs.append(o)
        return json.dumps(objs, sort_keys=True, ensure_ascii=False)

    assert _strip(a.json()) == _strip(b.json())


def test_scope_passed_to_lookup(pub_client, key_client, monkeypatch):
    """带 key 且 api_scope 只许一个源的请求:分类、证据块、关系对象、
    发布者对象全部为空(不带范围的 key 同键非空;照 test_related_objects
    test_scope_excludes 的发法)。IP 键(6.6.6.6,走 lookup_with_input)
    与非 IP 键(www.example.com,走 lookup_key_with_input,证据 / 关系 /
    发布者对象全部来自假发布者源)各跑一遍 —— 漏把 scope 传进取数 /
    关系 / STIX 三处任意一处,本用例即红(修批 P1-2,原版空转)。"""
    from conftest import KEY_JWT_SECRET
    import test_stix_relations_exit as _fx
    from ipdb import _apikeys, _auth
    monkeypatch.setenv("IP_RADAR_API_JWT_SECRET", KEY_JWT_SECRET)
    asyncio.run(_auth.init_auth_db())
    _, all_token = asyncio.run(_apikeys.issue_key("a2-bundle-scope-all"))
    _, scoped_token = asyncio.run(
        _apikeys.issue_key("a2-bundle-scope", sources=["ipinfo_lite"]))
    plain = TestClient(main.app)
    raw_ids = set(_fx.RAW_OBJECTS)
    for cl, q, want_rel in ((key_client, "6.6.6.6", False),
                            (pub_client, _fx.DOMAIN_WITH_EVIDENCE, True)):
        r = plain.get("/api/stix/bundle", params={"q": q},
                      headers={"Authorization": f"Bearer {all_token}"})
        assert r.status_code == 200, q
        full_report = bundle_objects_report(r.json())
        full_block = full_report["x_ipradar_lookup"]
        assert full_block["result"]["classifications"], f"不带范围时分类非空: {q}"
        if want_rel:
            assert full_block["related_objects"], "不带范围时关系对象非空"
        r2 = plain.get("/api/stix/bundle", params={"q": q},
                       headers={"Authorization": f"Bearer {scoped_token}"})
        assert r2.status_code == 200, q
        scoped = r2.json()
        report = bundle_objects_report(scoped)
        block = report["x_ipradar_lookup"]
        assert block["result"]["classifications"] == {}, q
        assert not report.get("x_ipradar_evidence"), \
            f"被排除源不得留证据块: {q}"
        assert block["related_objects"] == [], q
        leaked = [o["id"] for o in scoped["objects"]
                  if o["id"] in raw_ids]
        assert not leaked, f"被排除源的发布者对象进了 bundle: {q} {leaked}"


def test_single_bundle_request_queries_source_once(key_client):
    """一次 bundle 请求对单个假源只 query 一次(修批 P2-6 6,变异 M4 的
    红位:IP 键改走 _batch_pool 再单独 collect 一次 → 计数变 2)。"""
    r = key_client.get("/api/stix/bundle", params={"q": "6.6.6.6"})
    assert r.status_code == 200
    assert key_client.ipsrc.query_calls == 1


# ── 门 3:原样块原样(端点一级) ─────────────────────────────────

def _key_lists_equal(a, b):
    """递归比键序 + 值(门 3 ① + ②)。"""
    if isinstance(a, dict) and isinstance(b, dict):
        if list(a.keys()) != list(b.keys()):
            return False
        return all(_key_lists_equal(a[k], b[k]) for k in a)
    if isinstance(a, list) and isinstance(b, list):
        return len(a) == len(b) and \
            all(_key_lists_equal(x, y) for x, y in zip(a, b))
    return a == b


def test_lookup_block_equals_old_endpoint_json(client, client_v6, key_client):
    """report.x_ipradar_lookup == GET /api/lookup?q= 的响应经导出投影
    (#1747:bundle 侧 result 先剔被摘源的逐源字段,对照侧同一投影函数;
    解析成 JSON 值后相等 + 递归键序相同);IP / v6 / 域名 / URL / 哈希键
    各跑一遍。"""
    from ipdb._stix_model._stix_export import _strip_excluded_result
    for cl, q in ((client, "8.8.8.8"),
                  (client_v6, "2A00:1450:4001:0:0:0:0:1"),
                  (key_client, "www.example.com"),
                  (key_client, "https://example.com/phish"),
                  (key_client, "sha256:" + "ab" * 32)):
        b = cl.get("/api/stix/bundle", params={"q": q}).json()
        o = cl.get("/api/lookup", params={"q": q}).json()
        assert b.get("objects"), q
        want = {**o, "result": _strip_excluded_result(o["result"])}
        block = bundle_objects_report(b)["x_ipradar_lookup"]
        assert block == want, q
        assert _key_lists_equal(block, want), q


def test_evidence_block_equals_registry_rows(key_client):
    """x_ipradar_evidence 逐行 == {"key_type", "key", **asdict(行)},
    行顺序 = inp.observations(直接调 lookup_with_input 拿 inp 来比)。
    IP 用例走 key_client 的假 IP 证据源(tiny_db 的 8.8.8.8 零证据行,
    空列表自定义属性库不写,报告上没有 x_ipradar_evidence)。"""
    import dataclasses
    for cl, q, kind in ((key_client, "6.6.6.6", "ip"),
                        (key_client, "www.example.com", "key")):
        b = cl.get("/api/stix/bundle", params={"q": q}).json()
        block = bundle_objects_report(b)["x_ipradar_evidence"]
        if kind == "ip":
            _res, inp, _groups = _registry.lookup_with_input(q)
            key_type = "ipv4"
        else:
            _res, inp, _groups = _registry.lookup_key_with_input(q)
            key_type = "domain"
        key_value = q
        want = [{"key_type": key_type, "key": key_value,
                 **dataclasses.asdict(o)} for o in inp.observations]
        assert block == want, q


# ── 门 6b/6c/6d:新旧相等(假发布者源) ───────────────────────────────

@pytest.fixture()
def pub_client(tmp_path, tiny_db):
    """假发布者源装进注册表(顶真源的名,照 test_related_objects.fake_src)。"""
    import test_stix_relations_exit as _fx
    src = _fx._FakeSrc(tmp_path, {_fx.DOMAIN_WITH_EVIDENCE: [dict(_fx.EVIDENCE)]})
    (tmp_path / "fakesource.csv").write_text("9.9.9.0/24\n")
    src.rebuild()
    src.load()
    _registry.install_sources(
        [s for s in _registry.sources() if s.name != "ransomware_live"]
        + [src])
    return TestClient(main.app, headers=SAME_ORIGIN)


def test_publisher_objects_verbatim(pub_client):
    """新端点 bundle 里 id 属于发布者的对象,每一个与老端点 /api/stix?q=
    追加进来的同 id 对象 canonical_json 相同(一个字段不改);新端点的发布
    者对象 id 集合 ⊆ 老端点的(悬空关系和它的另一端不进)。"""
    from ipdb._stix_model._stix_build import canonical_json
    import test_stix_relations_exit as _fx
    q = _fx.DOMAIN_WITH_EVIDENCE
    new = pub_client.get("/api/stix/bundle", params={"q": q}).json()
    old = pub_client.get("/api/stix", params={"q": q}).json()
    raw_ids = set(_fx.RAW_OBJECTS)
    new_pub = {o["id"]: o for o in new["objects"] if o["id"] in raw_ids}
    old_pub = {o["id"]: o for o in old["objects"] if o["id"] in raw_ids}
    assert set(new_pub) <= set(old_pub)
    for oid, obj in new_pub.items():
        assert canonical_json(obj) == canonical_json(old_pub[oid]), oid


def test_our_indicates_same_id_and_text_as_old_endpoint(pub_client):
    """同一个(分类, 团伙):新端点我们产的 indicates 与老端点那条比
    id / relationship_type / target_ref / description / external_references
    五项相等。"""
    from uuid import uuid5
    from ipdb._stix_model._stix_export import _NS
    import test_stix_relations_exit as _fx
    q = _fx.DOMAIN_WITH_EVIDENCE
    want_id = "relationship--" + str(uuid5(
        _NS, "indicates|domain|" + q + "|c2-server|" + _fx.GROUP_ID))
    new = pub_client.get("/api/stix/bundle", params={"q": q}).json()
    old = pub_client.get("/api/stix", params={"q": q}).json()
    new_rel = next(o for o in new["objects"] if o["id"] == want_id)
    old_rel = next(o for o in old["objects"] if o["id"] == want_id)
    for attr in ("id", "relationship_type", "target_ref", "description",
                 "external_references"):
        assert new_rel[attr] == old_rel[attr], attr
    assert new_rel["source_ref"] == next(
        o["id"] for o in new["objects"]
        if o.get("type") == "indicator" and "x_ipradar_source" not in o
        and o["id"] not in set(_fx.RAW_OBJECTS))


def test_fused_indicator_ids_match_old_key_endpoint(pub_client):
    """非 IP 键:新 bundle 融合 Indicator 的 id == 老端点同分类 Indicator
    的 id(A1 门 5b 的端点版)。"""
    import test_stix_relations_exit as _fx
    q = _fx.DOMAIN_WITH_EVIDENCE
    new = pub_client.get("/api/stix/bundle", params={"q": q}).json()
    old = pub_client.get("/api/stix", params={"q": q}).json()
    raw_ids = set(_fx.RAW_OBJECTS)
    new_fused = [o for o in new["objects"]
                 if o.get("type") == "indicator"
                 and "x_ipradar_source" not in o and o["id"] not in raw_ids]
    assert new_fused
    for obj in new_fused:
        ctype = obj["x_classification_type"]
        old_ind = next(o for o in old["objects"]
                       if o.get("type") == "indicator"
                       and o.get("x_classification_type") == ctype)
        assert obj["id"] == old_ind["id"]


# ── #1059:同发布者归并反映进 STIX 出口 ──────────────────────────

def test_stix_bundle_same_publisher_indicator(tmp_path, tiny_db, monkeypatch):
    """同一网址被 threatfox+urlhaus(同属 abuse.ch)点名:融合 Indicator
    x_corroborated False;原样块 x_ipradar_lookup 分类组里有
    same_publisher。不断言 STIX 属性集合(红 → STIX 三文件零改动)。"""
    from ipdb import _registry

    key = "https://example.com/phish"
    for name in ("threatfox", "urlhaus"):
        src = next(s for s in _registry.sources() if s.name == name)
        monkeypatch.setattr(
            src, "query_key",
            lambda k, _name=name: (
                [{"classification_type": "c2-server", "verdict": "malicious",
                  "reliability": 0.8, "confidence": 90}] if k == key else []))
    c = TestClient(main.app, headers=SAME_ORIGIN)
    r = c.get("/api/stix/bundle", params={"q": key})
    assert r.status_code == 200
    bundle = r.json()
    indicators = [o for o in bundle["objects"]
                  if o.get("type") == "indicator"]
    # 融合 Indicator(带 x_corroborated)与逐源证据 Indicator 不混;
    # 不断言 STIX 属性集合。
    fused = [i for i in indicators if "x_corroborated" in i]
    assert fused
    assert all(i["x_corroborated"] is False for i in fused)
    key_out = bundle_objects_report(bundle)["x_ipradar_lookup"]
    cls = key_out["result"]["classifications"]["c2-server"]
    assert [g["publisher"] for g in cls["same_publisher"]] == ["abuse.ch"]
