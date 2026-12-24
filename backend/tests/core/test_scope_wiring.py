# backend/tests/core/test_scope_wiring.py — Task 5: 查询端点 scope 接线
"""allowed 集贯穿查询路径 + db-status 软收窄(泄露关键路径)。

覆盖:
- _work_chunk/_dedup_lookup 线程传参 + LRU 键含 scope(审计 I2:
  scope 必须到达 lookup 最后一米,且同 IP 不同 key 集合不共享缓存条目)
- GET /api/lookup 按 key 集合收窄;null key 不见私源(Review Focus #3)
- POST /api/query/stream 行结果同样按 key 集合收窄(双流路径)
- /api/db-status 匿名只见公开源计数(Review Focus #5);
  合法 Bearer 软解析放大到其集合
- resolve_allowed(None) 恰剔除私源(T2 缓议 M1 补钉,Q10-A)
"""
import asyncio

import orjson
import pytest
from fastapi.testclient import TestClient

import main
from ipdb import _apikeys, _auth
from ipdb import _batch_pool as BP
from ipdb import _registry as reg


@pytest.fixture(autouse=True)
def _lru_hygiene():
    """桩结果不得经模块级 LRU 泄给其它测试文件(前后各清一次)。"""
    BP._cached_lookup.cache_clear()
    yield
    BP._cached_lookup.cache_clear()


@pytest.fixture(autouse=True)
def _hermetic_gate(monkeypatch):
    """密闭积分门(同 test_query_gating 先例):本文件测 scope 不测门。"""
    monkeypatch.setattr(main._cold_gate, "coverage_building", lambda: False)


@pytest.fixture()
def scoped_registry(monkeypatch):
    """三假源:pub_a/pub_b 公开,priv_x 私有(monkeypatch _PRIVATE)。
    各对任意 IP 出不同 country 值,归因各留一条;record 数 100/50/200
    保证 get_status 子集严格可判。"""
    from ipdb._types import SourceHealth

    class FakeSource:
        def __init__(self, name, country, records):
            self.name = name
            self.fields = ("country_code",)
            self._country = country
            self._records = records

        def health(self):
            return SourceHealth(name=self.name, loaded=True,
                                record_count=self._records,
                                last_updated="2026-06-12T00:00:00Z",
                                is_stale=False)

        def query(self, ip):
            return {"country_code": self._country}

    reg.install_sources([
        FakeSource("pub_a", "AA", 100),
        FakeSource("pub_b", "BB", 50),
        FakeSource("priv_x", "XX", 200),
    ])
    reg.set_private_names(frozenset({"priv_x"}))


def _issue(name, sources=None):
    """key_env 前提下签发一把 key:隔离 auth db 已由 key_env 建好。"""
    asyncio.run(_auth.init_auth_db())
    _, token = asyncio.run(_apikeys.issue_key(name, sources=sources))
    return token


def _country_sources(event_result):
    return {a["source"] for a in event_result["country"]["sources"]}


# ── _batch_pool 单元:scope 最后一米 ──

def test_work_chunk_threads_allowed(monkeypatch):
    seen = {}

    class Stub:
        def __init__(self, ip):
            self.ip = ip

        def to_dict(self):
            return {"ip": self.ip}

    def fake_lookup(ip, allowed_sources=None):
        seen[ip] = allowed_sources
        return Stub(ip)

    monkeypatch.setattr(reg, "lookup", fake_lookup)
    BP._work_chunk(["1.2.3.4"], frozenset({"dbip"}))
    assert seen["1.2.3.4"] == frozenset({"dbip"})


def test_dedup_lookup_cache_keyed_by_scope(monkeypatch):
    """泄露面回归:同 IP 不同 key 集合不得共享 LRU 条目 —— 第二个 scope
    必须重算,同 scope 重复才命中缓存。"""
    calls = []

    class Stub:
        def __init__(self, ip):
            self.ip = ip

        def to_dict(self):
            return {"ip": self.ip}

    def fake_lookup(ip, allowed_sources=None):
        calls.append(allowed_sources)
        return Stub(ip)

    monkeypatch.setattr(reg, "lookup", fake_lookup)
    # 总开关 IP_RADAR_DISK_CACHE_TIER 未设 = _dedup_lookup 本就恒走顺序原路径
    # (不建池不预取),无需任何显式退回——本用例钉 LRU scope 键契约。
    # 指纹钉常量:全套跑序里早期 lifespan 测试的真重建线程会改写 LMDB ptr,
    # 使 fp 漂移成额外 miss(本测试只钉 scope 键,epoch 键归 test_batch_dedup)
    monkeypatch.setattr(BP, "_epoch_fingerprint", lambda: ())
    BP._dedup_lookup(["9.9.9.9"], frozenset({"a"}))
    BP._dedup_lookup(["9.9.9.9"], frozenset({"b"}))
    BP._dedup_lookup(["9.9.9.9"], frozenset({"a"}))   # 同 scope 才命中
    assert calls == [frozenset({"a"}), frozenset({"b"})]


# ── GET /api/lookup:硬口径(Review Focus #3)──

def test_lookup_route_scopes_by_key(scoped_registry, key_env):
    priv_token = _issue("scoped", sources=["priv_x", "pub_a"])
    null_token = _issue("null-scope")
    client = TestClient(main.app)

    r1 = client.get("/api/lookup/1.2.3.4",
                    headers={"Authorization": f"Bearer {priv_token}"})
    assert r1.status_code == 200
    assert _country_sources(r1.json()) == {"priv_x", "pub_a"}   # 非成员 pub_b 不见

    r2 = client.get("/api/lookup/1.2.3.4",
                    headers={"Authorization": f"Bearer {null_token}"})
    assert r2.status_code == 200
    assert _country_sources(r2.json()) == {"pub_a", "pub_b"}    # null key 不见私源


def test_stream_rows_scoped_by_key(scoped_registry, key_env):
    """双流路径同规:行结果归因不含非成员源。"""
    token = _issue("stream-scoped", sources=["priv_x"])
    client = TestClient(main.app)
    r = client.post("/api/query/stream", json={"ips": ["1.2.3.4"]},
                    headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 200
    rows = [line for line in r.text.splitlines() if '"type":"row"' in line]
    assert len(rows) == 1
    import json
    row = json.loads(rows[0])
    assert _country_sources(row["result"]) == {"priv_x"}


# ── /api/db-status:软收窄(Review Focus #5)──

def test_db_status_anonymous_public_only(scoped_registry):
    """匿名(无 Origin/无 Bearer):计数只含公开源,私源计数不泄露。"""
    client = TestClient(main.app)
    r = client.get("/api/db-status", headers={"x-ipradar-client": "web"})
    assert r.status_code == 200
    assert r.json()["total_records"] == 150   # 100 + 50,不含 priv_x 的 200


def test_db_status_bearer_soft_scope(scoped_registry, key_env):
    """合法 Bearer:软解析放大到其集合(点名私源 → 计数含私源)。"""
    token = _issue("status-scoped", sources=["priv_x"])
    client = TestClient(main.app)
    r = client.get("/api/db-status",
                   headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 200
    assert r.json()["total_records"] == 200   # 仅 priv_x


def test_db_status_stale_names_private_scoped(scoped_registry, key_env, monkeypatch):
    """私源置 stale:名单/计数/is_stale 三者同收窄(#861 评审 P2-2)。
    匿名 → stale_sources=[] / 计数 0 / is_stale False(私源名不出海);
    Bearer 点名 priv_x → ["priv_x"] / 1 / True。收窄线在
    _registry.get_status 的 enabled 过滤(#860 修批 P2-3 后唯一防线),
    变异核:去掉该过滤本例必红。"""
    from ipdb._types import SourceHealth

    priv = next(s for s in reg.enabled_sources() if s.name == "priv_x")

    def stale_health():
        return SourceHealth(name=priv.name, loaded=True, record_count=200,
                            last_updated="2026-06-12T00:00:00Z", is_stale=True)

    monkeypatch.setattr(priv, "health", stale_health)
    client = TestClient(main.app)

    anon = client.get("/api/db-status", headers={"x-ipradar-client": "web"})
    assert anon.status_code == 200
    body = anon.json()
    assert body["stale_sources"] == []
    assert body["stale_source_count"] == 0
    assert body["is_stale"] is False

    token = _issue("stale-scoped", sources=["priv_x"])
    authed = client.get("/api/db-status",
                        headers={"Authorization": f"Bearer {token}"})
    assert authed.status_code == 200
    body = authed.json()
    assert body["stale_sources"] == ["priv_x"]
    assert body["stale_source_count"] == 1
    assert body["is_stale"] is True


def test_db_status_rebuild_pending_scoped(scoped_registry, key_env, tmp_path):
    """#1985 review-1990 P1-1:物化落后计数按调用者 scope 收窄(与
    stale_source_count / failure_source_count_7d 同一道软收窄线)。
    pub_b + priv_x 都物化落后(ptr 缺失):匿名回 1(私源不计入),
    Bearer 点名 pub_b+priv_x 回 2。修前计数不收窄,匿名回 2 → 红。"""
    for name in ("pub_b", "priv_x"):
        s = next(x for x in reg.enabled_sources() if x.name == name)
        raw = tmp_path / f"{name}.raw"
        raw.write_text("1.2.3.0/24\n")
        s._path = raw
        s._lmdb_base = tmp_path / f"{name}.lmdb"   # ptr 缺失 → needs_convert True
    client = TestClient(main.app)
    anon = client.get("/api/db-status", headers={"x-ipradar-client": "web"})
    assert anon.status_code == 200
    assert anon.json()["rebuild_pending_count"] == 1
    token = _issue("rebuild-scoped", sources=["pub_b", "priv_x"])
    authed = client.get("/api/db-status",
                        headers={"Authorization": f"Bearer {token}"})
    assert authed.status_code == 200
    assert authed.json()["rebuild_pending_count"] == 2


# ── T2 缓议 M1 补钉(controller ordered fix #2,Q10-A)──

def test_resolve_allowed_none_pins_private_exclusion(monkeypatch):
    """判别 fixture:其一私有 → resolve_allowed(None) 恰等于
    「启用源减私源」。排除语义由测试钉死,不靠代码检视。"""
    class FakeSource:
        name = None
        fields = ("country_code",)

        def health(self):
            from ipdb._types import SourceHealth
            return SourceHealth(name=self.name, loaded=True, record_count=1,
                                last_updated=None, is_stale=False)

        def query(self, ip):
            return {"country_code": "ZZ"}

    a, b, c = FakeSource(), FakeSource(), FakeSource()
    a.name, b.name = "pin_pub", "pin_priv"
    c.name = "pin_pub2"
    reg.install_sources([a, b, c])
    reg.set_private_names(frozenset({"pin_priv"}))
    allowed = reg.resolve_allowed(None)
    assert allowed == frozenset({"pin_pub", "pin_pub2"})


def test_stix_route_passes_scope_to_lookup(scoped_registry, key_env, monkeypatch):
    """终审 fix 1 配套:STIX 端点同 lookup 口径 — scope frozenset 贯穿到
    lookup。#934 起路由经 _batch_pool.single_lookup → _cached_lookup →
    _registry.lookup,桩钉在公开名 reg.lookup(原钉 main.lookup 的缝隙
    随单查改走缓存入口而消失)。桩返回 reserved 结果 → 路由在 lookup
    之后 400,断言只看分发(stix2 装否不影响)。"""
    calls = []

    def spy(ip, allowed_sources=None):
        calls.append((ip, allowed_sources))
        return reg._reserved_result(ip)

    monkeypatch.setattr(reg, "lookup", spy)
    token = _issue("stix-scoped", sources=["priv_x"])
    client = TestClient(main.app)
    r = client.get("/api/lookup/1.2.3.4/stix",
                   headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 400              # reserved 桩,分发已完成
    assert calls == [("1.2.3.4", frozenset({"priv_x"}))]


# ── GET /api/lookup:单查走批次缓存(#934)──

def test_single_lookup_route_hits_shared_cache(scoped_registry, monkeypatch):
    """#934:同一 IP 连查两次,GET 单查第二次命中批次同款 LRU —— 底层
    _registry.lookup(公开名打桩)只被调一次,两次响应体一致(owner 裁
    2026-12-06:单查允许返回缓存值,与批次行为一致)。"""
    calls = []
    real = reg.default.lookup

    def spy(ip, allowed_sources=None):
        calls.append(ip)
        return real(ip, allowed_sources)

    monkeypatch.setattr(reg, "lookup", spy)
    client = TestClient(main.app)
    web = {"Origin": "https://testserver"}
    r1 = client.get("/api/lookup/1.2.3.4", headers=web)
    r2 = client.get("/api/lookup/1.2.3.4", headers=web)
    assert r1.status_code == r2.status_code == 200
    assert calls == ["1.2.3.4"]          # 第二次命中缓存,底层只算一次
    assert r1.json() == r2.json()         # 缓存值与首查一致


def test_single_lookup_route_follows_fingerprint_change(scoped_registry, monkeypatch):
    """#934:时间桶指纹变化后 GET 单查重新调底层(不吐旧值)—— 单查与批次
    共用同一套「epoch_fp 进键」失效语义(无显式清空调用点,键变即失效);
    变异「失效不传递」(单查钉死旧指纹)本用例必红。钉的是时间桶指纹滚动:
    假源无 _lmdb_base,数据翻新本身不改指纹,真正换键靠 _fp_cache 过期 +
    越 5 分钟时间桶(同 test_batch_dedup 的桶对齐手法)。"""
    calls = []
    real = reg.default.lookup

    def spy(ip, allowed_sources=None):
        calls.append(ip)
        return real(ip, allowed_sources)

    monkeypatch.setattr(reg, "lookup", spy)
    pub_a = next(s for s in reg.enabled_sources() if s.name == "pub_a")
    pub_b = next(s for s in reg.enabled_sources() if s.name == "pub_b")
    client = TestClient(main.app)
    web = {"Origin": "https://testserver"}
    r1 = client.get("/api/lookup/1.2.3.4", headers=web)
    assert r1.status_code == 200
    first_body = r1.json()

    # 纪元变化:数据翻新(两源 country 全换)+ 指纹重算(指纹缓存过期 +
    # 越 5 分钟时间桶,同 test_batch_dedup 的桶对齐手法)。
    monkeypatch.setattr(pub_a, "query", lambda ip: {"country_code": "ZZ"})
    monkeypatch.setattr(pub_b, "query", lambda ip: {"country_code": "ZZ"})
    BP._fp_cache["entry"] = None          # 模块态指纹缓存置过期(夹具同款手法)
    t0 = 999_900.0                        # = 3333 * 300,桶对齐
    monkeypatch.setattr(BP.time, "time", lambda: t0)
    r2 = client.get("/api/lookup/1.2.3.4", headers=web)
    assert r2.status_code == 200
    assert r2.json()["country"]["value"] == "ZZ"   # 重算拿到新数据
    monkeypatch.setattr(BP.time, "time", lambda: t0 + 305)   # 跨桶 → 新指纹
    r3 = client.get("/api/lookup/1.2.3.4", headers=web)
    assert r3.status_code == 200
    assert calls == ["1.2.3.4", "1.2.3.4", "1.2.3.4"]  # 每次纪元变化都重查
    assert r3.json() != first_body                   # 不吐旧值


def test_single_lookup_cached_object_untouched_by_routes(scoped_registry,
                                                         monkeypatch):
    """#934 修批 P2-1:_cached_lookup 共享对象只读契约的钉子。两条单查路由
    (GET / STIX)消费缓存对象后不得留下原地修改 —— to_dict 的多个嵌套容器
    (attributes 槽列表、malware_names、details、alternatives/context)按引用
    共享,任一消费点改容器就会把串值传染给同 scope 后续约 5 分钟内的命中
    (评审 939 P2-1)。序列化走 orjson 字节比对(不是 == 深比较),键集合
    漂移也一并拦。"""
    allowed = reg.resolve_allowed(None)
    obj = BP.single_lookup("1.2.3.4", allowed)
    before = orjson.dumps(obj.to_dict())
    client = TestClient(main.app)
    web = {"Origin": "https://testserver"}
    r_get = client.get("/api/lookup/1.2.3.4", headers=web)
    assert r_get.status_code == 200
    r_stix = client.get("/api/lookup/1.2.3.4/stix", headers=web)
    assert r_stix.status_code == 200
    after = BP.single_lookup("1.2.3.4", allowed)
    assert after is obj                      # 同键命中同一缓存条目(路由同款键)
    assert orjson.dumps(after.to_dict()) == before   # 路由未改对象


# ── GET /api/lookup:缓存键归一化、回显保留原串(#940)──

def test_single_lookup_cache_key_normalizes_spelling(scoped_registry, monkeypatch):
    """#940:同一地址两种写法连查(大小写/补零)共占一条缓存 —— 底层
    _registry.lookup(公开名打桩)只被调一次;对外回显保留各自请求原串
    (owner 裁 ①:只归一化键,回显不变)。2001:DB8::/32 是保留段,单查
    GET 路由对 reserved 结果照回 200,正好隔离掉数据面、只钉键与回显。"""
    calls = []
    real = reg.default.lookup

    def spy(ip, allowed_sources=None):
        calls.append(ip)
        return real(ip, allowed_sources)

    monkeypatch.setattr(reg, "lookup", spy)
    client = TestClient(main.app)
    web = {"Origin": "https://testserver"}
    r1 = client.get("/api/lookup/2001:DB8::1", headers=web)
    r2 = client.get("/api/lookup/2001:db8:0000::1", headers=web)
    assert r1.status_code == r2.status_code == 200
    assert calls == ["2001:db8::1"]      # 两种写法归一到同一个键,只算一次
    assert r1.json()["ip"] == "2001:DB8::1"          # 回显各自请求原串
    assert r2.json()["ip"] == "2001:db8:0000::1"


def test_single_lookup_stix_observable_echoes_request_spelling(scoped_registry,
                                                               monkeypatch):
    """#940:STIX 导出的 observable 值是本次请求串,不是缓存里首次算出的
    规范形式 —— 路由在导出前 dataclasses.replace 浅拷贝改 ip,不碰共享
    缓存对象。"""
    client = TestClient(main.app)
    web = {"Origin": "https://testserver"}
    r1 = client.get("/api/lookup/2606:4700::1111", headers=web)
    assert r1.status_code == 200
    r2 = client.get(
        "/api/lookup/2606:4700:0000:0000:0000:0000:0000:1111/stix", headers=web)
    assert r2.status_code == 200
    scos = [o for o in r2.json()["objects"] if o["type"] == "ipv6-addr"]
    assert scos
    assert all(o["value"] == "2606:4700:0000:0000:0000:0000:0000:1111"
               for o in scos)


def test_single_lookup_accepts_scope_id(scoped_registry):
    """#940 边界:带 scope-id 的地址仍能查(行为不变)—— Python ≥3.9 的
    ip_address 能解析 fe80::1%eth0,compressed 保留 %eth0 进键,回显原串。"""
    client = TestClient(main.app)
    web = {"Origin": "https://testserver"}
    r = client.get("/api/lookup/fe80::1%25eth0", headers=web)
    assert r.status_code == 200
    assert r.json()["ip"] == "fe80::1%eth0"


# ── R2 修波 F1：web 身份读侧私源过滤（陈旧授予焊死）──

def test_web_identity_filters_stale_private_grants(scoped_registry, key_env,
                                                   monkeypatch):
    """demoweb 存量授予 [pub_a,pub_b]：皆公时同源查询全见；pub_a 转私
    （模拟 IP_RADAR_PRIVATE_SOURCES 加名重启）后读侧即刻滤除 —— 查询与
    db-status 计数同窄，不回退全源；存储不动（list_keys 仍见 [pub_a,pub_b]）。"""
    asyncio.run(_auth.init_auth_db())
    asyncio.run(_apikeys.ensure_demo_row())
    asyncio.run(_apikeys.set_sources(_apikeys.DEMO_SUB, ["pub_a", "pub_b"]))
    client = TestClient(main.app)
    same = {"Origin": "http://testserver"}

    r1 = client.get("/api/lookup/1.2.3.4", headers=same)
    assert r1.status_code == 200
    assert _country_sources(r1.json()) == {"pub_a", "pub_b"}   # 皆公 → 全见

    reg.set_private_names(frozenset({"pub_a"}))  # pub_a 先公后私
    r2 = client.get("/api/lookup/1.2.3.4", headers=same)
    assert r2.status_code == 200
    assert _country_sources(r2.json()) == {"pub_b"}   # 陈旧授予焊死，滤空也不回退全源

    st = client.get("/api/db-status", headers=same)
    assert st.status_code == 200
    assert st.json()["total_records"] == 50           # _soft_scope web 分支计数同窄

    rows = {k["sub"]: k for k in asyncio.run(_apikeys.list_keys())}
    assert rows[_apikeys.DEMO_SUB]["sources"] == ["pub_a", "pub_b"]  # 仅运行时滤


def test_bearer_explicit_private_grant_not_filtered(scoped_registry, key_env,
                                                    monkeypatch):
    """普通 key 显式点名私源 = 合法且持久（spec §4）：读侧过滤只焊
    web 身份，Bearer/verify_key 路径不受影响。"""
    reg.set_private_names(frozenset({"pub_a"}))
    token = _issue("explicit-private", sources=["pub_a"])
    client = TestClient(main.app)
    r = client.get("/api/lookup/1.2.3.4",
                   headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 200
    assert _country_sources(r.json()) == {"pub_a"}


# ── #1564:recent_failures 与 stale_sources 同一道软收窄 ──

def test_db_status_recent_failures_private_scoped(
        scoped_registry, key_env, monkeypatch, tmp_path):
    """账里有私源失败:匿名 recent_failures 无私源名;带该私源凭据的
    请求里有(证红 R6,design-1564 §4.1;变异核 = 去掉 failure_summary
    的 allowed 过滤本例必红)。"""
    import time

    from ipdb import _alerts

    monkeypatch.setenv("IP_RADAR_ALERTS_DB", str(tmp_path / "alerts.db"))
    _alerts._factories.clear()
    try:
        _alerts.record_failure("priv_x", "download", at=time.time(),
                               error_text="HTTP Error 403: Forbidden")
        client = TestClient(main.app)

        anon = client.get("/api/db-status", headers={"x-ipradar-client": "web"})
        assert anon.status_code == 200
        body = anon.json()
        assert body["failure_source_count_7d"] == 0
        assert all(r["source"] != "priv_x" for r in body["recent_failures"])

        token = _issue("fail-scoped", sources=["priv_x"])
        authed = client.get("/api/db-status",
                            headers={"Authorization": f"Bearer {token}"})
        assert authed.status_code == 200
        body = authed.json()
        assert body["failure_source_count_7d"] == 1
        assert [r["source"] for r in body["recent_failures"]] == ["priv_x"]
        assert body["recent_failures"][0]["category"] == "http_status"
    finally:
        _alerts._factories.clear()
