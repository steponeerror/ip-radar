# backend/tests/auth/test_login_audit.py — #1616:admin 登录失败审计日志
"""票面验收:失败会记(结构化一行:脱敏账号 + 来源地址 + 失败原因类别)、
成功不记、密码永不进日志。不接告警(选项 a)。"""
import logging

import pytest

import main  # noqa: F401  (import 触发 app 组装)
from ipdb import _ratelimit
from tests.conftest import ADMIN_EMAIL


@pytest.fixture()
def rl_on(rate_limit_off):
    """重开限流 + 清存储(与 test_ratelimit.py 同款;autouse off 先跑)。"""
    _ratelimit.limiter.reset()
    _ratelimit.limiter.enabled = True
    yield
    _ratelimit.limiter.enabled = False

_AUDIT_LOGGER = "ipradar.admin_login"
# 与 tests/conftest.py auth_env 同一夹具口令(测试专用,非真实凭据)
FIXTURE_PASSWORD = "s3cret-pass-123"
WRONG_PASSWORD = "definitely-wrong-pw-1616"


def _audit_records(caplog):
    return [r for r in caplog.records if r.name == _AUDIT_LOGGER]


def test_failed_login_logged_masked(auth_client, caplog):
    with caplog.at_level(logging.WARNING, logger=_AUDIT_LOGGER):
        r = auth_client.post("/api/auth/jwt/login",
                             data={"username": ADMIN_EMAIL,
                                   "password": WRONG_PASSWORD})
    assert r.status_code == 400
    recs = _audit_records(caplog)
    assert len(recs) == 1
    msg = recs[0].getMessage()
    assert "admin login failed:" in msg
    assert "ad***@" in msg          # 账号标识脱敏(localpart 截断)
    assert "reason=bad_credentials" in msg
    import re
    m = re.search(r"ip=(\S+)", msg)
    assert m and m.group(1), "ip= 后面要有非空来源地址值(评审 P2:只断子串会放过值写错)"


def test_successful_login_not_logged(auth_client, caplog):
    with caplog.at_level(logging.WARNING, logger=_AUDIT_LOGGER):
        r = auth_client.post("/api/auth/jwt/login",
                             data={"username": ADMIN_EMAIL,
                                   "password": FIXTURE_PASSWORD})
    assert r.status_code == 204
    assert _audit_records(caplog) == []


def test_password_never_in_log(auth_client, caplog):
    # 钉在 DEBUG:若密码以 INFO/DEBUG 落日志也能抓到(评审 P2 盲区)
    with caplog.at_level(logging.DEBUG, logger=_AUDIT_LOGGER):
        auth_client.post("/api/auth/jwt/login",
                         data={"username": ADMIN_EMAIL,
                               "password": WRONG_PASSWORD})
        auth_client.post("/api/auth/jwt/login",
                         data={"username": ADMIN_EMAIL,
                               "password": FIXTURE_PASSWORD})  # 成功对照
    text = caplog.text
    assert FIXTURE_PASSWORD not in text
    assert WRONG_PASSWORD not in text


def test_rate_limited_attempt_logged_as_rate_limited(auth_client, rl_on, caplog):
    """429 限流踢也落一条 reason=rate_limited(审计挂在异常 handler 汇合点,
    与限流包装层解耦,#482 红线不动)。"""
    with caplog.at_level(logging.WARNING, logger=_AUDIT_LOGGER):
        for _ in range(5):
            r = auth_client.post("/api/auth/jwt/login",
                                 data={"username": ADMIN_EMAIL,
                                       "password": WRONG_PASSWORD})
            assert r.status_code == 400
        r6 = auth_client.post("/api/auth/jwt/login",
                              data={"username": ADMIN_EMAIL,
                                    "password": WRONG_PASSWORD})
        assert r6.status_code == 429
    recs = _audit_records(caplog)
    assert len(recs) == 6
    assert "reason=rate_limited" in recs[-1].getMessage()
    assert "id=-" in recs[-1].getMessage()   # 429 不读体,id 记 "-"


def test_rate_limited_does_not_read_body(auth_client, rl_on, caplog, monkeypatch):
    """评审 P1 回修钉子:审计不再在 429 路径添第二次整读 + 表单解析。
    实测注记:FastAPI 路由层(fastapi/routing.py 的 solve body)在限流
    包装之前本来就读一次表单——那是 master 既有行为;本票修的是审计
    handler 自身的第二读,429 行不读体、id 记 "-"。"""
    for _ in range(5):
        r = auth_client.post("/api/auth/jwt/login",
                             data={"username": ADMIN_EMAIL,
                                   "password": WRONG_PASSWORD})
        assert r.status_code == 400
    from starlette.requests import Request
    calls = []
    orig = Request.form

    async def spy_form(self):
        calls.append(self.url.path)
        return await orig(self)

    monkeypatch.setattr(Request, "form", spy_form)
    with caplog.at_level(logging.WARNING, logger=_AUDIT_LOGGER):
        r6 = auth_client.post("/api/auth/jwt/login",
                              data={"username": ADMIN_EMAIL,
                                    "password": WRONG_PASSWORD})
        assert r6.status_code == 429
        # 大 Content-Length 的第 7 次同样被踢、同样零读(体 = 大密码串的合法表单)
        r7 = auth_client.post("/api/auth/jwt/login",
                              data={"username": ADMIN_EMAIL,
                                    "password": WRONG_PASSWORD + "x" * 60000})
        assert r7.status_code == 429
    # 429 请求只剩 FastAPI 路由层的既有那一次读,审计不再添第二次
    assert calls == ["/api/auth/jwt/login", "/api/auth/jwt/login"]
    recs = _audit_records(caplog)
    assert len(recs) == 7                   # 5×400 + 2×429
    for rec in recs[:5]:
        assert "reason=bad_credentials" in rec.getMessage()
    for rec in recs[5:]:
        assert "reason=rate_limited" in rec.getMessage()
        assert "id=-" in rec.getMessage()


def test_audit_429_branch_does_not_touch_form():
    """单元钉子:_audit_login_failure 只在 status==400 才读表单;
    429 分支零 request.form() 调用(评审 P1 最小修法本体)。"""
    import asyncio

    class _U:
        path = "/api/auth/jwt/login"

    class _StubRequest:
        method = "POST"
        url = _U()
        client = type("C", (), {"host": "t"})()

        def __init__(self):
            self.form_calls = 0

        async def form(self):
            self.form_calls += 1
            return {"username": "x@y.z"}

    req429 = _StubRequest()
    asyncio.run(main._audit_login_failure(req429, 429))
    assert req429.form_calls == 0
    req400 = _StubRequest()
    asyncio.run(main._audit_login_failure(req400, 400))
    assert req400.form_calls == 1


def test_non_login_requests_not_audited(auth_client, rl_on, caplog):
    """评审 P2 反例测试:路径/方法判定这条防误报线要有牙——
    非登录路径的 401 与非 POST 的登录路径都不落审计行。"""
    with caplog.at_level(logging.WARNING, logger=_AUDIT_LOGGER):
        # 非登录路径的 401(无 key 查询端点)
        r401 = auth_client.post("/api/query/stream", json={"ips": ["1.2.3.4"]})
        assert r401.status_code in (401, 403)
        # 登录路径但方法不是 POST(405)
        r405 = auth_client.get("/api/auth/jwt/login")
        assert r405.status_code in (405, 422)
    assert _audit_records(caplog) == []


def test_mask_short_localpart_fully_masked():
    """评审 P2:长度 ≤2 的 localpart 整段打码,不半泄露;前缀只取
    可打印字符,控制字符不进日志。"""
    assert main._mask_login_id("a@x.com") == "***@x.com"
    assert main._mask_login_id("ab@x.com") == "***@x.com"
    assert main._mask_login_id("abc@x.com") == "ab***@x.com"
    assert main._mask_login_id("\x01b@x.com") == "***@x.com"   # 控制字符
    assert main._mask_login_id("short") == "sh***"        # 无 @、长度 >2 留前缀
    assert main._mask_login_id("\x01bc@x.com") == "b***@x.com"  # 前缀滤掉控制字符
    assert main._mask_login_id("longerid") == "lo***"
