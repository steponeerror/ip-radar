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
    assert "ip=" in msg             # 来源地址在行内


def test_successful_login_not_logged(auth_client, caplog):
    with caplog.at_level(logging.WARNING, logger=_AUDIT_LOGGER):
        r = auth_client.post("/api/auth/jwt/login",
                             data={"username": ADMIN_EMAIL,
                                   "password": FIXTURE_PASSWORD})
    assert r.status_code == 204
    assert _audit_records(caplog) == []


def test_password_never_in_log(auth_client, caplog):
    with caplog.at_level(logging.WARNING, logger=_AUDIT_LOGGER):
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
