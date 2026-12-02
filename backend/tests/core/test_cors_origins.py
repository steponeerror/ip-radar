# backend/tests/core/test_cors_origins.py
"""CORS 白名单(#761,#19 公网暴露面加固,2026-12-02)。

旧行为 `allow_origins=["*"]`:任何网站都能带 Origin 跨源打查询接口
(现状 allow_credentials=False 无实际洞,但「*」是改凭据策略时的暗雷)。
新行为:白名单 = IP_RADAR_CORS_ORIGINS(逗号分隔)或缺省表
(演示站域 + 桌面端 Tauri 三形 origin + 前端开发源);白名单源应答带
access-control-allow-origin,其他源不带——本文件把两头都钉住。
"""
import os

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

import main


def _fresh_client(monkeypatch, env=None) -> TestClient:
    """现网 app 的中间件在 import 期定型,env 打了也不变——测试造 fresh
    app 走 main.configure_cors 同一份入口,钉的是同一份配置逻辑。"""
    monkeypatch.delenv("IP_RADAR_CORS_ORIGINS", raising=False)
    if env is not None:
        monkeypatch.setenv("IP_RADAR_CORS_ORIGINS", env)
    app = FastAPI()

    @app.get("/ping")
    def ping():
        return {"ok": True}

    main.configure_cors(app)
    return TestClient(app)


# ── 缺省白名单 ──────────────────────────────────────────────

DEFAULT_ORIGINS = (
    "https://ipradar.huxiao0207.dpdns.org",  # 演示站域
    "tauri://localhost",                     # Tauri v2 macOS/Linux webview
    "http://tauri.localhost",                # Tauri v2 Windows WebView2
    "http://localhost:1420",                 # 桌面端 devUrl
    "http://localhost:5173",                 # 前端 vite dev 缺省口
)


@pytest.mark.parametrize("origin", DEFAULT_ORIGINS)
def test_default_origins_get_acao(monkeypatch, origin):
    c = _fresh_client(monkeypatch)
    r = c.get("/ping", headers={"Origin": origin})
    assert r.status_code == 200
    assert r.headers.get("access-control-allow-origin") == origin


def test_unknown_origin_gets_no_acao(monkeypatch):
    c = _fresh_client(monkeypatch)
    r = c.get("/ping", headers={"Origin": "https://evil.example"})
    assert r.status_code == 200  # 简单请求放行,靠浏览器读响应侧拦截
    assert "access-control-allow-origin" not in r.headers


def test_no_origin_request_unaffected(monkeypatch):
    # 同源/非浏览器请求无 Origin 头,CORS 中间件不应答也不拦
    c = _fresh_client(monkeypatch)
    r = c.get("/ping")
    assert r.status_code == 200
    assert "access-control-allow-origin" not in r.headers


# ── 预检行为 ────────────────────────────────────────────────

def test_preflight_whitelisted_origin_allowed(monkeypatch):
    c = _fresh_client(monkeypatch)
    r = c.options("/ping", headers={
        "Origin": "https://ipradar.huxiao0207.dpdns.org",
        "Access-Control-Request-Method": "GET",
    })
    assert r.status_code == 200
    assert r.headers.get("access-control-allow-origin") == \
        "https://ipradar.huxiao0207.dpdns.org"


def test_preflight_unknown_origin_rejected(monkeypatch):
    # starlette CORSMiddleware 对白名单外的预检回 400(浏览器侧拦截)
    c = _fresh_client(monkeypatch)
    r = c.options("/ping", headers={
        "Origin": "https://evil.example",
        "Access-Control-Request-Method": "GET",
    })
    assert r.status_code == 400


# ── env 覆盖 ────────────────────────────────────────────────

def test_env_override_replaces_whole_list(monkeypatch):
    c = _fresh_client(monkeypatch, " https://mine.example , https://two.example ")
    assert c.get("/ping", headers={"Origin": "https://mine.example"}
                 ).headers.get("access-control-allow-origin") == "https://mine.example"
    assert c.get("/ping", headers={"Origin": "https://two.example"}
                 ).headers.get("access-control-allow-origin") == "https://two.example"
    # 整表替换语义:缺省域不再在名单里
    assert "access-control-allow-origin" not in c.get(
        "/ping", headers={"Origin": "https://ipradar.huxiao0207.dpdns.org"}).headers


def test_env_blank_falls_back_to_default(monkeypatch):
    # 部署手滑(如 ";" 一串标点)不得把 CORS 全灭 → 回落缺省
    c = _fresh_client(monkeypatch, " ; , ")
    assert c.get("/ping", headers={"Origin": "https://ipradar.huxiao0207.dpdns.org"}
                 ).headers.get("access-control-allow-origin") == \
        "https://ipradar.huxiao0207.dpdns.org"


# ── 纯函数面(env 解析,不造 app)────────────────────────────

def test_cors_origins_parse(monkeypatch):
    monkeypatch.delenv("IP_RADAR_CORS_ORIGINS", raising=False)
    assert main._cors_origins() == list(main._DEFAULT_CORS_ORIGINS)
    monkeypatch.setenv("IP_RADAR_CORS_ORIGINS", "https://a.example,https://b.example")
    assert main._cors_origins() == ["https://a.example", "https://b.example"]
    monkeypatch.setenv("IP_RADAR_CORS_ORIGINS", "")
    assert main._cors_origins() == list(main._DEFAULT_CORS_ORIGINS)


# ── 修批补钉(#762 评审建议 5)────────────────────────

def test_env_mixed_valid_and_garbage_keeps_valid(monkeypatch):
    # 混合输入:垃圾逐个丢、有效留用——不因一颗老鼠屎整表作废回落缺省
    c = _fresh_client(monkeypatch, "https://mine.example, ;junk, no-scheme.example")
    assert c.get("/ping", headers={"Origin": "https://mine.example"}
                 ).headers.get("access-control-allow-origin") == "https://mine.example"
    # 剩下的名单仍是整表替换语义(缺省域不在内),只是少了两条垃圾
    assert "access-control-allow-origin" not in c.get(
        "/ping", headers={"Origin": "https://ipradar.huxiao0207.dpdns.org"}).headers


def test_env_garbage_logs_warning(monkeypatch, caplog):
    import logging
    monkeypatch.setenv("IP_RADAR_CORS_ORIGINS", " ;junk ")
    with caplog.at_level(logging.WARNING):
        main._cors_origins()
    messages = [r.getMessage() for r in caplog.records]
    assert any("dropping" in m and ";junk" in m for m in messages), messages


def test_live_app_real_route_carries_acao():
    # 现网 app(import 期定型)也真挂上了中间件:打真路由(/api/db-status,
    # compose healthcheck 同一条)断言 ACAO,不只钉 fresh app 走 configure_cors。
    # 测试环境非 demo 模式,db-status 对匿名 200。
    c = TestClient(main.app)
    r = c.get("/api/db-status",
              headers={"Origin": "https://ipradar.huxiao0207.dpdns.org"})
    assert r.status_code == 200
    assert r.headers.get("access-control-allow-origin") == \
        "https://ipradar.huxiao0207.dpdns.org"
