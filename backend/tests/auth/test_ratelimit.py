# backend/tests/auth/test_ratelimit.py — Task 7: slowapi 限流
"""四桶验证(spec §8 + Q1-B 修正案):匿名批量 12/min 按 IP(#933,
2026-12-06 所有者裁,原 6/min)、匿名单查
(lookup+stix)30/min 按 IP、keyed 60/min 统一桶、登录 5/min 按 IP(计
所有尝试)。

本文件重开限流(套件其余部分经 conftest 的 rate_limit_off autouse 默认
关闭),rl_on 清存储且依赖该 off-fixture 保证顺序;无 sleep(内存固定
窗口)。匿名 volley 必须带同源头(Task 6:否则先 401 轮不到限流)。
"""
import asyncio

import pytest
from fastapi.testclient import TestClient

import main  # noqa: F401  (import 触发 app 组装)
from conftest import ADMIN_EMAIL, SAME_ORIGIN
from ipdb import _apikeys, _auth, _ratelimit


@pytest.fixture()
def client(tiny_db):
    """匿名 TestClient;tiny_db 打开 require_ready 门。"""
    return TestClient(main.app)


@pytest.fixture(autouse=True)
def _hermetic_gate(monkeypatch):
    """密闭门(test_query_gating 先例):全量跑序里早期 lifespan 测试武装
    warming 门,真实 503 会污染本文件的 200 断言。"""
    monkeypatch.setattr(main._cold_gate, "coverage_building", lambda: False)


@pytest.fixture()
def rl_on(rate_limit_off):
    """重开限流 + 清存储;依赖 conftest autouse off-fixture 保证其先跑。"""
    _ratelimit.limiter.reset()
    _ratelimit.limiter.enabled = True
    yield
    _ratelimit.limiter.enabled = False


def _bearer(name):
    """key_env 前提下签发一把 key(key_env 已建隔离 auth db);
    ensure_demo_row 补种 web 行(Task 3 起同源匿名请求须 demoweb 行,
    生产由 lifespan 种,无 lifespan 的 TestClient 这里补)。"""
    asyncio.run(_auth.init_auth_db())
    asyncio.run(_apikeys.ensure_demo_row())
    _, token = asyncio.run(_apikeys.issue_key(name))
    return {"Authorization": f"Bearer {token}"}


def test_anon_batch_12_at_3s_cadence_zero_429(client, rl_on):
    """#933 用例一:每 3 秒一次连查 12 次 → 0 次 429。固定窗下 12 发共跨
    33 秒 < 窗长 60 秒,任一窗至多 12 发,与窗相位无关——快发(全落同
    窗,恰在限额线上)即假钟推进的等效最紧相位,无 sleep。"""
    for i in range(12):
        r = client.post("/api/query/stream", json={"ips": ["1.1.1.1"]},
                        headers=SAME_ORIGIN)
        assert r.status_code == 200, f"volley {i}"


def test_anon_batch_30_in_10s_blocked_from_13th(client, rl_on):
    """#933 用例二:10 秒内 30 次 → 第 13 次起 429(防爬面保留),信封与
    现行一致。retry_after 01–60 钉住「分钟窗」:变异把窗口改大(如
    12/hour)时此断言红。"""
    for i in range(12):
        r = client.post("/api/query/stream", json={"ips": ["1.1.1.1"]},
                        headers=SAME_ORIGIN)
        assert r.status_code == 200, f"volley {i}"
    for i in range(12, 30):
        r = client.post("/api/query/stream", json={"ips": ["1.1.1.1"]},
                        headers=SAME_ORIGIN)
        assert r.status_code == 429, f"volley {i}"
        err = r.json()["error"]
        assert err["code"] == "rate_limited"
        assert "retry_after" in err
        ra = int(r.headers["Retry-After"])
        assert r.headers["Retry-After"].isdigit()
        assert 1 <= ra <= 60, f"volley {i}: retry_after={ra} 超分钟窗"


def test_other_buckets_unchanged(client, rl_on):
    """#933 只动匿名批量桶:其余三桶限额常量钉住(行为钉在
    test_keyed_61st_429 / test_lookup_get_31st_429 / test_login_bruteforce_429)。"""
    assert _ratelimit.ANON_BATCH == "12/minute"
    assert _ratelimit.KEYED_BATCH == "60/minute"
    assert _ratelimit.LOOKUP_GET == "30/minute"
    assert _ratelimit.LOGIN == "5/minute"
    assert _ratelimit.REVERSE_ANON == "6/minute"   # #1032:匿名反查单独桶


def test_keyed_not_counted_into_anon_bucket(client, key_env, rl_on):
    """双向互斥(Review Focus #5):keyed 13 连发(超匿名 12/min——若漏进
    匿名桶,第 13 发即 429)全 200;随后匿名请求仍 200(keyed 流量没占
    匿名桶)。"""
    auth = _bearer("rl-excl")
    for _ in range(13):
        r = client.post("/api/query/stream", json={"ips": ["1.1.1.1"]},
                        headers=auth)
        assert r.status_code == 200
    r_anon = client.post("/api/query/stream", json={"ips": ["1.1.1.1"]},
                         headers=SAME_ORIGIN)
    assert r_anon.status_code == 200


def test_keyed_61st_429(client, key_env, rl_on):
    auth = _bearer("rl-61")
    for _ in range(60):
        r = client.post("/api/query/stream", json={"ips": ["1.1.1.1"]},
                        headers=auth)
        assert r.status_code == 200
    r61 = client.post("/api/query/stream", json={"ips": ["1.1.1.1"]},
                      headers=auth)
    assert r61.status_code == 429
    assert r61.json()["error"]["code"] == "rate_limited"


def test_login_bruteforce_429(auth_client, rl_on):
    """5/min 计所有尝试:前 5 次错密码 400,第 6 次 429(包装器在
    authenticate 之前检查,失败尝试同样计数)。"""
    for _ in range(5):
        r = auth_client.post("/api/auth/jwt/login",
                             data={"username": ADMIN_EMAIL,
                                   "password": "wrong"})
        assert r.status_code == 400
    r6 = auth_client.post("/api/auth/jwt/login",
                          data={"username": ADMIN_EMAIL,
                                "password": "wrong"})
    assert r6.status_code == 429
    assert r6.json()["error"]["code"] == "rate_limited"


def test_lookup_get_31st_429(client, rl_on):
    for _ in range(30):
        r = client.get("/api/lookup/1.1.1.1", headers=SAME_ORIGIN)
        assert r.status_code == 200
    r31 = client.get("/api/lookup/1.1.1.1", headers=SAME_ORIGIN)
    assert r31.status_code == 429


def test_lookup_shared_budget_across_paths_and_stix(client, rl_on):
    # 固定 scope 的行为学钉子:lookup 30/min 是跨路径、lookup+stix(含新
    # 键端点 GET /api/stix,B4 修批 P2-3)共用的一个桶 —— slowapi 默认
    # per-URL 键控下单 URL 测试照样过,此测试才会红。3 路径 × 10 = 30 发,
    # 第 31 发才 429;抽掉任一路径只剩 20 发,断言即红(删 /api/stix 会红)。
    for i in range(10):
        for path in ("/api/lookup/1.1.1.1", "/api/lookup/8.8.8.8/stix",
                     "/api/stix?q=8.8.8.8"):
            r = client.get(path, headers=SAME_ORIGIN)
            assert r.status_code == 200, f"volley {i} {path}"
    r31 = client.get("/api/lookup/1.1.1.1", headers=SAME_ORIGIN)
    assert r31.status_code == 429


def test_bundle_endpoint_shares_lookup_budget(client, rl_on):
    # A2:新端点 GET /api/stix/bundle 与 lookup / stix 同桶(同两个限流
    # 装饰器)。3 路径 × 10 = 30 发,第 31 发 429。
    for i in range(10):
        for path in ("/api/lookup/1.1.1.1", "/api/stix?q=8.8.8.8",
                     "/api/stix/bundle?q=8.8.8.8"):
            r = client.get(path, headers=SAME_ORIGIN)
            assert r.status_code == 200, f"volley {i} {path}"
    r31 = client.get("/api/lookup/1.1.1.1", headers=SAME_ORIGIN)
    assert r31.status_code == 429


def test_limit_decorators_below_route_decorators():
    """装饰器顺序红线(票 #482;main.py Task 7 注释只说不证):应当限流的每个
    端点,路由上挂的必须是「包了限流的那一层」。slowapi 0.1.10(requirements
    钉版)的 limit 装饰器把「它包到的函数」记进 limiter 的
    _Limiter__marked_for_limiting[name] 私有表(叠两个装饰器 = 两条记录,
    最后一条 = 最外层限流器包到的),再用 functools.wraps 返回包装层
    (__wrapped__ 指向它包的函数)。装饰器写在路由装饰器之下时恒有
    route.dependant.call.__wrapped__ is marked[name][-1];若错写在路由装饰器
    之上,路由持有的是未包装函数(无 __wrapped__,限流永不生效,实证见
    task-7-report),本断言转红。端点名单从限流器自己的注册表键推导,不手抄。"""
    from fastapi.routing import APIRoute, iter_route_contexts
    limiter = _ratelimit.limiter
    marked = getattr(limiter, "_Limiter__marked_for_limiting", None)
    assert marked, "slowapi 内部注册表缺席(版本漂移?)——本测试失去对象,改写而非删除断言"
    by_name: dict[str, list] = {}
    for ctx in iter_route_contexts(main.app.routes):
        if not isinstance(ctx.route, APIRoute):
            # 根路径的前端静态挂载(Mount)不是接口路由、没有 dependant。
            # 只有带 frontend/dist 的部署形态(CI、生产镜像)才有它,没有构建
            # 产物的开发工作树没有——两种形态下本测试都要能跑。
            continue
        call = ctx.dependant.call
        name = f"{call.__module__}.{call.__name__}"
        by_name.setdefault(name, []).append(ctx)
    for name, funcs in marked.items():
        holders = by_name.get(name, [])
        assert len(holders) == 1, (
            f"{name}: 期望恰一条路由挂该限流层,实得 {len(holders)} 条")
        route_call = holders[0].dependant.call
        assert getattr(route_call, "__wrapped__", None) is funcs[-1], (
            f"{name}: 路由挂的不是包了限流的那一层函数(装饰器顺序漂移,"
            f"限流不会生效)——route.call={route_call!r}, "
            f"限流器最外层记录={funcs[-1]!r}")
    assert len(marked) >= 5, f"限流注册表异常地小: {sorted(marked)}"


# ── #1032:匿名反查桶(6/min 单独桶;带 key 走 keyed 统一桶)──────


def test_anon_reverse_7th_429(client, rl_on):
    """反查匿各名桶 6/min:连打 6 次 200(not_built,tiny_db 无带键源),
    第 7 次 429 信封 rate_limited,Retry-After 在分钟窗内。"""
    for i in range(6):
        r = client.get("/api/lookup/by-family", params={"name": "x"},
                       headers=SAME_ORIGIN)
        assert r.status_code == 200, f"volley {i}"
    r7 = client.get("/api/lookup/by-family", params={"name": "x"},
                    headers=SAME_ORIGIN)
    assert r7.status_code == 429
    assert r7.json()["error"]["code"] == "rate_limited"
    ra = int(r7.headers["Retry-After"])
    assert 1 <= ra <= 60


def test_anon_reverse_is_its_own_bucket(client, rl_on):
    """两个方向:①打满单查桶后反查还有自己的 6 次;②清存储后打满反查
    桶,单查一次仍 200。互不计入(裁决第四轮第 7 条)。"""
    for _ in range(30):
        r = client.get("/api/lookup/1.1.1.1", headers=SAME_ORIGIN)
        assert r.status_code == 200
    assert client.get("/api/lookup/1.1.1.1",
                      headers=SAME_ORIGIN).status_code == 429
    for i in range(6):
        r = client.get("/api/lookup/by-family", params={"name": "x"},
                       headers=SAME_ORIGIN)
        assert r.status_code == 200, f"reverse volley {i}(单查的账不该算进反查桶)"
    assert client.get("/api/lookup/by-family", params={"name": "x"},
                      headers=SAME_ORIGIN).status_code == 429
    _ratelimit.limiter.reset()
    for i in range(6):
        r = client.get("/api/lookup/by-family", params={"name": "x"},
                       headers=SAME_ORIGIN)
        assert r.status_code == 200
    r = client.get("/api/lookup/1.1.1.1", headers=SAME_ORIGIN)
    assert r.status_code == 200   # 反查的账没算进单查桶


def test_keyed_reverse_not_in_anon_reverse_bucket(client, key_env, rl_on):
    """带 key 反查走 keyed 统一桶,不占匿名反查桶(漏进去第 7 次就 429)。"""
    auth = _bearer("rl-reverse")
    for _ in range(8):
        r = client.get("/api/lookup/by-family", params={"name": "x"},
                       headers=auth)
        assert r.status_code == 200
    # keyed 统一桶 60/min 由 test_keyed_61st_429 守(scope=keyed_query,
    # 同一装饰器),不另写。


# ── #1054 R2:统一关系端点与反查两端点共用桶 ──────────────────────


def test_related_shares_anon_reverse_bucket(client, rl_on):
    """related 与 by-family / by-domain 同一个 6/min 匿名反查桶(#1054
    R2,不新开):3 次 by-family + 3 次 related 均 200,第 7 次(related)
    429;清存储后反方向 6 次 related,by-domain 第 7 次 429。"""
    for i in range(3):
        r = client.get("/api/lookup/by-family", params={"name": "x"},
                       headers=SAME_ORIGIN)
        assert r.status_code == 200, f"by-family volley {i}"
    for i in range(3):
        r = client.get("/api/lookup/related", params={"q": "1.1.1.1"},
                       headers=SAME_ORIGIN)
        assert r.status_code == 200, f"related volley {i}"
    r7 = client.get("/api/lookup/related", params={"q": "1.1.1.1"},
                    headers=SAME_ORIGIN)
    assert r7.status_code == 429
    assert r7.json()["error"]["code"] == "rate_limited"
    _ratelimit.limiter.reset()
    for i in range(6):
        r = client.get("/api/lookup/related", params={"q": "1.1.1.1"},
                       headers=SAME_ORIGIN)
        assert r.status_code == 200, f"reverse volley {i}"
    r = client.get("/api/lookup/by-domain", params={"q": "a.example.com"},
                   headers=SAME_ORIGIN)
    assert r.status_code == 429   # 同一桶,反方向也吃满


def test_related_not_in_anon_lookup_bucket(client, rl_on):
    """打满反查桶后匿名单查 /api/lookup/{ip} 仍 200:related 记在反查
    6/min 桶,不占单查 30/min 桶(漏进去这次就 429)。"""
    for i in range(6):
        r = client.get("/api/lookup/related", params={"q": "1.1.1.1"},
                       headers=SAME_ORIGIN)
        assert r.status_code == 200, f"related volley {i}"
    assert client.get("/api/lookup/related", params={"q": "1.1.1.1"},
                      headers=SAME_ORIGIN).status_code == 429
    r = client.get("/api/lookup/1.1.1.1", headers=SAME_ORIGIN)
    assert r.status_code == 200   # 反查的账没算进单查桶


def test_keyed_related_not_in_anon_reverse_bucket(client, key_env, rl_on):
    """带 key 的 related 走 keyed 统一桶(60/min),不占匿名反查桶
    (漏进去第 7 次就 429)。"""
    auth = _bearer("rl-related")
    for i in range(8):
        r = client.get("/api/lookup/related", params={"q": "1.1.1.1"},
                       headers=auth)
        assert r.status_code == 200, f"keyed volley {i}"
    # keyed 统一桶 60/min 由 test_keyed_61st_429 守(同一装饰器),不另写。
