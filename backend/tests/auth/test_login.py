# backend/tests/auth/test_login.py — Task 2: fastapi-users 接线 + 登录路由 + fail-closed
"""POST /api/auth/jwt/login|logout、GET /api/users/me 契约 + admin 未配置 fail-closed。

fixtures(auth_env/auth_client)已提为顶层 tests/conftest.py 共享(Task 3:
管理端点加锁后 tests/core 等目录也要登录)。
"""
import asyncio

import pytest
from fastapi.testclient import TestClient

import main  # noqa: F401  (import 触发 app 组装)


def test_login_logout_me(auth_client):
    r = auth_client.post("/api/auth/jwt/login",
                         data={"username": "admin@ipradar.local",
                               "password": "s3cret-pass-123"})
    assert r.status_code == 204  # CookieTransport 契约:204 No Content
    assert "ipradar_admin" in r.cookies
    me = auth_client.get("/api/users/me")
    assert me.status_code == 200
    assert me.json()["email"] == "admin@ipradar.local"
    out = auth_client.post("/api/auth/jwt/logout")
    assert out.status_code == 204
    assert auth_client.get("/api/users/me").status_code == 401


def test_login_wrong_password_envelope(auth_client):
    r = auth_client.post("/api/auth/jwt/login",
                         data={"username": "admin@ipradar.local", "password": "nope"})
    assert r.status_code == 400
    assert r.json()["error"]["code"] == "bad_request"  # 状态映射不变(#885 只翻 message)
    # fastapi-users detail 是库枚举,str() 形态是 "ErrorCode.LOGIN_BAD_CREDENTIALS";
    # _http_error_handler(#885 T2 + 修批 P1-1)把 message 翻成 "<原码>: <可读句>"——
    # 原码必须留在 wire 上,前端 AdminPage.tsx 按 LOGIN_BAD_CREDENTIALS 子串识别
    # 才能命中(同一契约的前端端钉在 AdminPage.test.tsx 夹具数组里)
    assert r.json()["error"]["message"] == "LOGIN_BAD_CREDENTIALS: email or password is incorrect"


def test_admin_endpoints_503_when_unconfigured(tmp_path, monkeypatch):
    monkeypatch.setenv("IP_RADAR_AUTH_DB", str(tmp_path / "auth2.db"))
    monkeypatch.delenv("IP_RADAR_ADMIN_PASSWORD", raising=False)
    from ipdb import _auth
    asyncio.run(_auth.init_auth_db())
    asyncio.run(_auth.bootstrap_admin())
    assert not _auth.admin_configured()
    c = TestClient(main.app)
    # Task 2 拥有的路由:/api/users/me 的 router 级 require_admin_configured
    # 先于 current_user 依赖 → 503 优先于 401(PATCH /api/sources 的 admin 门
    # 是 Task 3 的事,controller ruling 5 授权改打本任务路由)
    me = c.get("/api/users/me")
    assert me.status_code == 503
    assert me.json()["error"]["code"] == "admin_disabled"
    login = c.post("/api/auth/jwt/login",
                   data={"username": "a@b.c", "password": "x"})
    assert login.status_code == 503  # fail-closed:登录路由同样被门挡住
