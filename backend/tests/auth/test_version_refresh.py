# backend/tests/auth/test_version_refresh.py — #1615:/api/version?refresh=true 收权 + 限流
"""票 #1615(来源 #744 探索 45 摩擦点 2):匿名请求忽略 refresh 走 1h TTL
缓存(fetch_latest(force=False)),带管理凭据(cookie 或 Authorization 头,
口径同 main._carries_admin_credentials;demo-admin 旁路同算)才允许 force
出站拉 GitHub release;限流桶只计带 refresh 的请求(票面验收 2:常规读
不受影响),6/min 按 IP,复用 ipdb._ratelimit 的 limiter 机制。

本文件重开限流(test_ratelimit.py 同款 rl_on 套路);fetch_latest 用 spy
替身,密闭不出网,只断言 force 实参。
"""
import pytest
from fastapi.testclient import TestClient

import main  # noqa: F401  (import 触发 app 组装)
from ipdb import _ratelimit

_ADMIN_AUTH = {"Authorization": "Bearer anything"}  # 凭据在场即算管理凭据(真伪由依赖层判)


@pytest.fixture()
def client():
    return TestClient(main.app)


@pytest.fixture()
def rl_on(rate_limit_off):
    """重开限流 + 清存储(test_ratelimit.py 同款);依赖 conftest autouse
    off-fixture 保证其先跑。"""
    _ratelimit.limiter.reset()
    _ratelimit.limiter.enabled = True
    yield
    _ratelimit.limiter.enabled = False


@pytest.fixture()
def fetch_spy(monkeypatch):
    """替身 fetch_latest:只记 force 实参,不触网。"""
    calls = []

    async def _spy(force: bool = False):
        calls.append(force)
        return {"tag": "v9.9.9", "summary": None, "url": "https://example.com/r"}

    monkeypatch.setattr(main._ipdb_version, "fetch_latest", _spy)
    return calls


def test_anon_refresh_ignored_walks_cache(client, fetch_spy):
    """匿名 ?refresh=true 被忽略:force=False,与不带 refresh 的常规读同路。"""
    r = client.get("/api/version", params={"refresh": "true"})
    assert r.status_code == 200
    assert fetch_spy == [False]


def test_admin_credentials_refresh_honored(client, fetch_spy):
    """带管理凭据(Authorization 头在场)的 ?refresh=true 才走 force=True。"""
    r = client.get("/api/version", params={"refresh": "true"}, headers=_ADMIN_AUTH)
    assert r.status_code == 200
    assert fetch_spy == [True]


def test_admin_cookie_refresh_honored(client, fetch_spy):
    """管理凭据第二形:admin cookie 在场同样放行 force。"""
    r = client.get("/api/version", params={"refresh": "true"},
                   cookies={"ipradar_admin": "x"})
    assert r.status_code == 200
    assert fetch_spy == [True]


def test_plain_reads_unaffected_by_bucket(client, rl_on, fetch_spy):
    """票面验收 2:不带 refresh 的常规读不计桶,连打 10 次全 200。"""
    for _ in range(10):
        assert client.get("/api/version").status_code == 200
    assert fetch_spy.count(False) == 10


def test_refresh_bucket_429_from_7th(client, rl_on, fetch_spy):
    """票面验收 1:refresh 请求 6/min 按 IP,第 7 次起 429,信封与现行
    限流一致(error.code=rate_limited)。"""
    for i in range(6):
        r = client.get("/api/version", params={"refresh": "true"},
                       headers=_ADMIN_AUTH)
        assert r.status_code == 200, f"volley {i}"
    r7 = client.get("/api/version", params={"refresh": "true"},
                    headers=_ADMIN_AUTH)
    assert r7.status_code == 429
    assert r7.json()["error"]["code"] == "rate_limited"


def test_refresh_t_bucket_429_from_7th(client, rl_on, fetch_spy):
    """评审回修 P1-2:fail-closed——?refresh=t(pydantic 白名单外的真值)
    也按要刷新计桶,第 7 次 429,不能绕桶逐次 force。"""
    for i in range(6):
        r = client.get("/api/version", params={"refresh": "t"},
                       headers=_ADMIN_AUTH)
        assert r.status_code == 200, f"volley {i}"
    assert client.get("/api/version", params={"refresh": "t"},
                      headers=_ADMIN_AUTH).status_code == 429


def test_refresh_zero_exempt_from_bucket(client, rl_on, fetch_spy):
    """评审回修 P1-2:?refresh=0 是明确假值,豁免计桶,连打 10 次全 200。"""
    for _ in range(10):
        r = client.get("/api/version", params={"refresh": "0"})
        assert r.status_code == 200
    assert fetch_spy.count(False) == 10
