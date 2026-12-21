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


def _login_request(chunks, content_length=None, transfer_encoding=None,
                   raw_headers=None):
    headers = []
    if content_length is not None:
        headers.append((b"content-length", str(content_length).encode()))
    if transfer_encoding is not None:
        headers.append((b"transfer-encoding", transfer_encoding.encode()))
    if raw_headers:
        headers.extend(raw_headers)  # 任意原始头对,用于多同名头 / 畴形值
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
    # 别的路径不经登录帽;/api/upload/stream 的全局帽(#1740 收到 16MB)语义不变(400 信封)
    async def call_next(_):
        return PlainTextResponse("ok")

    req = Request(scope={"type": "http", "method": "POST",
                         "path": "/api/upload/stream",
                         "headers": [(b"content-length", b"999999999")]})
    resp = await main.cap_login_body(req, call_next)
    assert resp.status_code == 200  # 登录帽对其他路径不拦(全局帽归另一中间件,#1740 收到 16MB)


@pytest.mark.anyio
async def test_login_cl_plus_te_double_header_rejected_without_reading(monkeypatch):
    # 回修 P1:CL 与 TE 并存时,h11 规范 T-E 优先于 C-L;httptools 侧未核,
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
    # ContentLengthReader;httptools 侧未核)。
    consumed = []

    async def call_next(r):
        consumed.append("_body" in r.__dict__)
        return PlainTextResponse("ok")

    req = _login_request([b"u=p&x=1"], content_length=7)
    resp = await main.cap_login_body(req, call_next)
    assert resp.status_code == 200
    assert consumed == [False]  # CL 小体不缓冲,直接放行


@pytest.mark.anyio
async def test_login_empty_te_plus_chunked_te_rejected_without_reading(monkeypatch):
    # r2 P1-A:首条 TE 值为空 → 旧实现 headers.get 取 "" 走「CL ≤ 帽不缓冲」
    # 直通;修法:TE 判「头名在就算」(starlette Headers 的 in 按头名匹配、
    # 大小写不敏感),有任何 TE 头(值任意)就带帽缓冲、无视 CL。h11 侧:
    # get_comma_header 丢空 token 后仍按 chunked 取帧。
    calls = _spy_form(monkeypatch)
    called = []

    async def call_next(_):
        called.append(True)
        return PlainTextResponse("should not reach")

    req = _login_request([b"x" * 8192] * 13,  # 104KB 实发
                         content_length=10,
                         raw_headers=[(b"transfer-encoding", b""),
                                      (b"transfer-encoding", b"chunked")])
    resp = await main.cap_login_body(req, call_next)
    assert resp.status_code == 413
    assert json.loads(resp.body)["error"]["code"] == "payload_too_large"
    assert not called
    assert calls == []  # form() 未被调用


@pytest.mark.anyio
async def test_login_comma_content_length_rejected_without_reading(monkeypatch):
    # r2 P1-B:单行逗号串 CL `99999999, 10`(大数在前)→ 旧实现 isdigit()
    # 为假既不拒也不缓冲直通;修法:CL 非纯数字当「无声明」→ 带帽缓冲。
    # why:h11 get_comma_header 对 CL 也切逗号取第一段(99MB 取帧);
    # 本层不信任任何非规范 CL。
    calls = _spy_form(monkeypatch)
    called = []

    async def call_next(_):
        called.append(True)
        return PlainTextResponse("should not reach")

    req = _login_request([b"x" * 8192] * 13,  # 104KB 实发
                         raw_headers=[(b"content-length", b"99999999, 10")])
    resp = await main.cap_login_body(req, call_next)
    assert resp.status_code == 413
    assert json.loads(resp.body)["error"]["code"] == "payload_too_large"
    assert not called
    assert calls == []  # form() 未被调用


# ── r2 P2-2:评审确认不构成绕过的组合,逐条钉住防以后改坏 ──


@pytest.mark.anyio
async def test_multi_cl_same_value_small_passes_unbuffered():
    # 多个 CL 头同值:h11 get_comma_header 取第一段,中间件看第一值,
    # 两侧一致 → 小 CL 直通不缓冲。
    consumed = []

    async def call_next(r):
        consumed.append("_body" in r.__dict__)
        return PlainTextResponse("ok")

    req = _login_request([b"u=p"],
                         raw_headers=[(b"content-length", b"3"),
                                      (b"content-length", b"3")])
    resp = await main.cap_login_body(req, call_next)
    assert resp.status_code == 200
    assert consumed == [False]


@pytest.mark.anyio
async def test_cl_header_name_mixed_case_not_seen_by_lookup_buffered():
    # CL 头名大小写变体:钉版 starlette Headers 对 raw 字节对不做小写归一
    # (Headers(raw=[(b"Content-Length", …)]).get("content-length") = None),
    # 但 uvicorn 两个解析器都先把头名小写再入 scope → 真实请求里查得到。
    # 本用例钉的是走向:查不到(变体头名)的 CL 当无声明 → 进带帽缓冲
    # (体小,帽内放行,下游看得到回放的 _body);若查到了 CL 会是不读体 413。
    # review-1716 r3 P2-1:原先用超限体,两条走向都是 413,钉不住走向。
    seen = []

    async def call_next(r):
        seen.append("_body" in r.__dict__)
        return PlainTextResponse("ok")

    req = _login_request([b"u=p"],
                         raw_headers=[(b"Content-Length", b"99999999")])
    resp = await main.cap_login_body(req, call_next)
    assert resp.status_code == 200  # 查不到的 CL 当无声明 → 缓冲;查到会是 413
    assert seen == [True]  # 缓冲后 _body 已回放给下游


@pytest.mark.anyio
async def test_te_identity_goes_capped_buffering():
    # TE: identity(非 chunked 值):头名在就算 → 走带帽缓冲;帽内小体
    # 照样交给下游(解析器层会 400 是它的事,本层只保证缓冲封顶)。
    req = _login_request([b"u=p"], transfer_encoding="identity")

    async def call_next(r):
        return PlainTextResponse(f"len={len(r._body)}")

    resp = await main.cap_login_body(req, call_next)
    assert resp.status_code == 200
    assert resp.body.decode() == "len=3"


@pytest.mark.anyio
async def test_te_chunked_gzip_over_cap_413():
    # TE: chunked, gzip:头名在就算 → 缓冲路径,h11 侧会拒协议是它的事,
    # 本层对大体照样 413。
    req = _login_request([b"x" * 8192] * 9,
                         transfer_encoding="chunked, gzip")
    resp = await main.cap_login_body(req, lambda _: PlainTextResponse("no"))
    assert resp.status_code == 413


@pytest.mark.anyio
async def test_query_string_variant_still_capped():
    # 查询串:path 不含 query → 仍落在登录帽内,超限照样 413。
    req = Request(scope={"type": "http", "method": "POST",
                         "path": "/api/auth/jwt/login",
                         "query_string": b"x=1",
                         "headers": [(b"content-length", b"99999999")]})
    resp = await main.cap_login_body(req, lambda _: PlainTextResponse("no"))
    assert resp.status_code == 413


@pytest.mark.anyio
async def test_uppercase_path_variant_not_capped():
    # 大小写路径变体:精确等值匹配不拦;路由本身也不匹配该路径,无面。
    req = Request(scope={"type": "http", "method": "POST",
                         "path": "/API/auth/jwt/login",
                         "headers": [(b"content-length", b"99999999")]})

    async def call_next(_):
        return PlainTextResponse("ok")

    resp = await main.cap_login_body(req, call_next)
    assert resp.status_code == 200


# ── r2 P2-1:钉版下 request._body 回放成立——走真 BaseHTTPMiddleware
# 边界(auth_client 全栈),chunked 帽内小体到路由后 form() 能读到完整
# 表单字段(204);超限 413。httpx content 传生成器即 chunked 传输。──


def test_login_chunked_full_stack_small_body_reaches_form(auth_client):
    def gen():
        yield b"username=admin%40ipradar.local&password=s3cret-pass-123"

    r = auth_client.post("/api/auth/jwt/login", content=gen(),
                         headers={"Content-Type":
                                  "application/x-www-form-urlencoded"})
    assert r.status_code == 204  # form() 经 _body 回放拿到完整字段,登录成功


def test_login_chunked_full_stack_over_cap_413(auth_client):
    def gen():
        yield b"a" * (64 * 1024 + 1)

    r = auth_client.post("/api/auth/jwt/login", content=gen(),
                         headers={"Content-Type":
                                  "application/x-www-form-urlencoded"})
    assert r.status_code == 413
    assert r.json()["error"]["code"] == "payload_too_large"


def test_upload_stream_global_cap_413(auth_client):
    # #1769:全局上传体帽超限从 400 bad_request 换 413 payload_too_large
    r = auth_client.post("/api/upload/stream",
                         content=b"a" * 1024,
                         headers={"Content-Length": str(50 * 1024 * 1024 + 1)})
    assert r.status_code == 413  # 全局帽(#1740 收到 16MB,50MiB+1 仍超)
    assert r.json()["error"]["code"] == "payload_too_large"
