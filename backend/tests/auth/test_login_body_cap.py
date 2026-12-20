# backend/tests/auth/test_login_body_cap.py — #1710:登录路径请求体 64KiB 帽
"""POST /api/auth/jwt/login 在读表单(进 503/422/429 三道门之前)就整读体;
畸形大请求不吃限流额度,~1GiB 字段摊薄形状可全量进内存(facts-1710 实测
950MiB 体 → RSS +953.8MB)。本组用例钉:声明 Content-Length 超限在中间件
413(不读体);chunked 无声明由中间件带上限缓冲(>64KiB 即 413);正常体
(实测 55B 量级)照常;其他路径既有帽不变。
"""
import json

import pytest
import starlette.requests
from starlette.requests import Request
from starlette.responses import PlainTextResponse

import main


def _spy_form(monkeypatch):
    """打桩 starlette Request.form:记录调用,断言「体没被读」用。"""
    calls = []
    orig = starlette.requests.Request.form

    async def spy(self, *a, **k):
        calls.append(self)
        return await orig(self, *a, **k)

    monkeypatch.setattr(starlette.requests.Request, "form", spy)
    return calls


def test_login_content_length_over_cap_rejected_without_reading(auth_client, monkeypatch):
    calls = _spy_form(monkeypatch)
    r = auth_client.post(
        "/api/auth/jwt/login",
        content=b"a" * (64 * 1024 + 1),
        headers={"Content-Type": "application/x-www-form-urlencoded"})
    assert r.status_code == 413
    assert r.json()["error"]["code"] == "payload_too_large"
    assert calls == []  # 中间件拒了,路由的 form() 整读没发生


def test_login_normal_body_still_passes(auth_client, monkeypatch):
    calls = _spy_form(monkeypatch)
    r = auth_client.post("/api/auth/jwt/login",
                         data={"username": "admin@ipradar.local",
                               "password": "s3cret-pass-123"})
    assert r.status_code == 204
    assert len(calls) == 1  # 帽内正常体照常走到路由读表单


def _login_request(chunks, content_length=None, transfer_encoding=None):
    headers = []
    if content_length is not None:
        headers.append((b"content-length", str(content_length).encode()))
    if transfer_encoding is not None:
        headers.append((b"transfer-encoding", transfer_encoding.encode()))
    req = Request(scope={"type": "http", "method": "POST",
                         "path": "/api/auth/jwt/login",
                         "headers": headers})
    async def stream():
        for c in chunks:
            yield c
    req.stream = stream  # 实例属性遮蔽方法,模拟 chunked / 已收流
    return req


@pytest.mark.anyio
async def test_login_chunked_over_cap_413():
    called = []

    async def call_next(_):
        called.append(True)
        return PlainTextResponse("should not reach")

    req = _login_request([b"x" * 8192] * 9)  # 72KiB,无 Content-Length
    resp = await main.cap_login_body(req, call_next)
    assert resp.status_code == 413
    assert json.loads(resp.body)["error"]["code"] == "payload_too_large"
    assert not called


@pytest.mark.anyio
async def test_login_chunked_within_cap_buffers_and_passes():
    async def call_next(r):
        return PlainTextResponse(f"len={len(r._body)}")

    req = _login_request([b"x" * 100, b"y" * 55])
    resp = await main.cap_login_body(req, call_next)
    assert resp.status_code == 200
    assert resp.body.decode() == "len=155"  # 缓冲交给下游,form() 复用不再读 socket


@pytest.mark.anyio
async def test_other_paths_not_capped():
    # 别的路径不经登录帽;/api/upload/stream 的 50MB 帽语义不变(400 信封)
    async def call_next(_):
        return PlainTextResponse("ok")

    req = Request(scope={"type": "http", "method": "POST",
                         "path": "/api/upload/stream",
                         "headers": [(b"content-length", b"999999999")]})
    resp = await main.cap_login_body(req, call_next)
    assert resp.status_code == 200  # 登录帽对其他路径不拦(50MB 帽归另一中间件)


@pytest.mark.anyio
async def test_login_cl_plus_te_double_header_rejected_without_reading(monkeypatch):
    # 回修 P1:CL 与 TE 并存时,h11 规范 T-E 优先于 C-L(httptools 同),
    # 靠解析器层挡不是本层的保证——中间件必须无视 CL 数字,按 chunked
    # 带帽缓冲,>64KiB 即 413,否则 1GiB 形状经小 CL 复活。
    calls = _spy_form(monkeypatch)
    called = []

    async def call_next(_):
        called.append(True)
        return PlainTextResponse("should not reach")

    req = _login_request([b"x" * 8192] * 13,  # 104KB 实发
                         content_length=10,    # CL: 10 撒谎
                         transfer_encoding="chunked")
    resp = await main.cap_login_body(req, call_next)
    assert resp.status_code == 413
    assert json.loads(resp.body)["error"]["code"] == "payload_too_large"
    assert not called
    assert calls == []  # form() 未被调用


@pytest.mark.anyio
async def test_login_small_cl_no_te_passes_unbuffered():
    # 回修 P1 对照腿:CL 正常小体 + 无 TE 照常通过,且不触发缓冲
    # (服务器最多只交 CL 字节,多出的字节归下一条请求,h11
    # ContentLengthReader / httptools 按帧切)。
    consumed = []

    async def call_next(r):
        consumed.append("_body" in r.__dict__)
        return PlainTextResponse("ok")

    req = _login_request([b"u=p&x=1"], content_length=7)
    resp = await main.cap_login_body(req, call_next)
    assert resp.status_code == 200
    assert consumed == [False]  # CL 小体不缓冲,直接放行


def test_upload_stream_50mb_cap_unchanged(auth_client):
    r = auth_client.post("/api/upload/stream",
                         content=b"a" * 1024,
                         headers={"Content-Length": str(50 * 1024 * 1024 + 1)})
    assert r.status_code == 400  # 既有 50MB 帽:400 bad_request,不是 413
    assert r.json()["error"]["code"] == "bad_request"
