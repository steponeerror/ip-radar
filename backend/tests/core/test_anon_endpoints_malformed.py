"""回归门(#1186):匿名可达端点 × 畸形输入,不得 500,流式端点流内不得
出现 code == "internal" 的事件。

矩阵来自一次性扫描 dev/anon-500-scan/scan.py(#744 编号 29,2026-12-16,
docs/notes/20261201-explore/29-匿名端点畸形输入扫描.md):当时 master 上
0 个 500。匿名可达口径照 backend/main.py 的依赖读法:挂 _ADMIN_DEPS 的
端点不算;查询面挂 api_key_dep 但同源(Origin: https://testserver,见
conftest SAME_ORIGIN)放行,按匿名可达处理(#1186 任务书口径)。
端点清单每跑一次和 main.app.routes 路由表对账(openapi.json 本身默认关,
docs 门控,main.py _docs_enabled;schema 同源于这张表):匿名端点被删时
本文件显式红,不静默漂移;新增路由由 tests/auth/test_security_matrix.py
的冻结表兜(#1186 修批,评审 #1189 P2-4)。

限流由 conftest 全套件 autouse rate_limit_off 关闭(运行时翻
_ratelimit.limiter.enabled,与 IP_RADAR_RATELIMIT=0 同一开关语义)。
"""
import asyncio
import json
import logging
import sys
import os
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__)))))

import pytest
from fastapi.testclient import TestClient

from conftest import SAME_ORIGIN, ADMIN_PASSWORD

# ── 匿名可达端点(main.py 依赖读法,#744 编号 29)──
ANON_GET_PLAIN = ["/api/db-status", "/api/version", "/api/lookup",
                  "/api/stix", "/api/stix/bundle",
                  "/api/lookup/by-family", "/api/lookup/by-domain",
                  "/api/lookup/related"]
ANON_GET_PATHIP = ["/api/lookup/{ip}", "/api/lookup/{ip}/stix"]
ANON_POST = ["/api/query/stream", "/api/upload/stream",
             "/api/update", "/api/ops/lark/callback", "/api/auth/jwt/login"]

HUGE = "A" * 200_000
# GET 超长 query 用 30_000:200_000 会被 httpx 客户端就地拒(InvalidURL,
# #744 编号 29 发现 6),到不了服务端;矩阵里同请求最多两个超长参数,
# 30_000 × 2 = 60_000 是实测(httpx 100_000 拒、60_000 过)仍在限内的档。
HUGE_QUERY = "A" * 30_000


def _json_body(body: bytes):
    return {"content": body, "headers": {"Content-Type": "application/json"}}


# (输入类, 请求 kwargs 构造)——POST 体矩阵,逐类喂给匿名 POST 端点。
JSON_BODY_CASES = [
    ("empty", lambda: _json_body(b"")),
    ("non-json", lambda: _json_body(b"not-json{{")),
    ("bad-utf8", lambda: _json_body(b'\xff\xfe{"ips":')),
    ("deep-nest", lambda: _json_body(b"[" * 2000)),
    ("deep-nest-obj", lambda: _json_body(b'{"ips":' + b"[" * 2000)),
    ("huge-string", lambda: _json_body(
        json.dumps({"ips": [HUGE]}).encode())),
    ("wrong-type-ips-num", lambda: _json_body(b'{"ips": 5}')),
    ("wrong-type-ips-obj", lambda: _json_body(b'{"ips": {"a": 1}}')),
    ("unknown-field", lambda: _json_body(
        b'{"ips": ["8.8.8.8"], "zzz": {"x": [1,2]}}')),
    ("num-overflow-int", lambda: _json_body(
        ('{"ips": ["8.8.8.8"], "n": %d}' % (10 ** 400)).encode())),
    ("num-overflow-float", lambda: _json_body(b'{"ips": ["8.8.8.8"], "n": 1e400}')),
    ("ips-e400-str", lambda: _json_body(b'{"ips": ["1e400"]}')),
    ("ips-many", lambda: _json_body(
        json.dumps({"ips": ["8.8.8.8"] * 500}).encode())),
    ("ips-nested-list", lambda: _json_body(b'{"ips": [[["8.8.8.8"]]]}')),
    ("json-list-root", lambda: _json_body(b'["8.8.8.8"]')),
    ("json-num-root", lambda: _json_body(b"42")),
    ("json-null-root", lambda: _json_body(b"null")),
]

# upload 用正确的 multipart 字段名(#744 编号 29 发现 5:字段名不对会在
# FastAPI 校验层 422,根本进不了解析代码,扫描是假绿)。
UPLOAD_CASES = [
    ("upload-no-file", lambda: {"files": {"t": ("x.txt", b"hi")}}),
    ("upload-empty", lambda: {"files": {"file": ("x.csv", b"")}}),
    ("upload-huge-field", lambda: {"files": {
        "file": ("ips.csv", b"8.8.8.8\n" + b"A" * 200_000)}}),
    ("upload-binary", lambda: {"files": {"file": ("x.csv", bytes(range(256)))}}),
    ("upload-deep", lambda: {"files": {"file": ("x.csv", b"[" * 2000)}}),
]

# huge-field / binary 两格标严格 xfail:fix/1152-csv-edges 栈合入 master 后
# csv.reader 对超长字段(>131072)与二进制里的裸 \r 抛 csv.Error 未接,
# 匿名 /api/upload/stream 回 500——正是 #1175 预言的那条。修复归 #1175
# (随栈评审裁);strict=True:修好后这两格会以「XPASS(strict)」红,
# 逼着摘标,不会永远绿但什么都没证明。
XFAIL_UPLOAD_CSV_ERROR = {"upload-huge-field", "upload-binary"}

# GET 路径乱码矩阵(动态段 /api/lookup/{ip} 与 /{ip}/stix 共用)。
PATH_GARBAGE = [
    ("garbage-utf8", "/api/lookup/%FF%FE"),
    ("unicode", "/api/lookup/µ¶•"),
    ("very-long", "/api/lookup/" + "9" * 5000),
    ("traversal", "/api/lookup/8.8.8.8%2f..%2fetc"),
    ("e400", "/api/lookup/1e400"),
    ("negative", "/api/lookup/-1"),
    ("cidr", "/api/lookup/8.8.8.0/24"),
]


@pytest.fixture
def anon_client(tmp_path, monkeypatch, tiny_db_v6):
    """匿名(同源)TestClient:库就绪 + 冷启门放行 + admin 已配置
    (login 不吃 auth-disabled 503,畸形体的真实解析行为才量得到)。"""
    import main
    from ipdb import _auth
    monkeypatch.setenv("IP_RADAR_AUTH_DB", str(tmp_path / "auth.db"))
    monkeypatch.setenv("IP_RADAR_ADMIN_PASSWORD", ADMIN_PASSWORD)
    asyncio.run(_auth.init_auth_db())
    asyncio.run(_auth.bootstrap_admin())
    with patch.object(main._cold_gate, "blocking_reason", return_value=None), \
         patch.object(main._cold_gate, "coverage_building", return_value=False):
        # raise_server_exceptions=False:让未接异常走 HTTP 500 而不是
        # 直接炸测试,门断言的正是 5xx。
        yield TestClient(main.app, headers=SAME_ORIGIN,
                         raise_server_exceptions=False)


@pytest.fixture
def error_log_line():
    """抓应用日志 ERROR 首行,失败信息里带上(定位是哪段解析炸的)。"""
    holder = {}

    class _H(logging.Handler):
        def emit(self, record):
            holder.setdefault("first", record.getMessage())

    h = _H(level=logging.ERROR)
    logging.getLogger().addHandler(h)
    yield holder
    logging.getLogger().removeHandler(h)


def _fail_msg(endpoint, input_class, log_line):
    return (f"{endpoint} x 输入类 {input_class}: "
            f"应用日志异常首行 = {log_line or '(无 ERROR 日志)'}")


def _assert_no_internal_events(endpoint, input_class, resp, log_line):
    """流式端点(NDJSON)读到流结束,流内不得有 code == internal 的事件
    (#744 编号 29 发现 3:流式崩溃回 HTTP 200,错误在流内事件里)。"""
    events = []
    for line in resp.text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            events.append(json.loads(line))
        except ValueError:
            pytest.fail(_fail_msg(endpoint, input_class, log_line)
                        + f";流内出现非 NDJSON 行: {line[:120]}")
    internal = [e for e in events if e.get("code") == "internal"]
    assert not internal, _fail_msg(endpoint, input_class, log_line) + \
        f";流内 internal 事件: {json.dumps(internal[0])[:200]}"


def _expect_ok(endpoint, input_class, resp, log_line):
    assert resp.status_code < 500, _fail_msg(endpoint, input_class, log_line) \
        + f";实际 status = {resp.status_code}"


def test_anon_endpoint_list_matches_app_routes(anon_client):
    """匿名清单与 app.routes 路由表对账:匿名端点被删时这里显式红,提醒
    同步矩阵(openapi.json 本身默认关,docs 门控,审计 F3,main.py
    _docs_enabled,schema 同源于这张表)。新增路由这里查不到,由
    tests/auth/test_security_matrix.py 的冻结表兜(评审 #1189 P2-4)。"""
    import main
    paths = {getattr(r, "path", None) for r in main.app.routes}
    # /api/auth/jwt/login 经 include_router 挂的 fastapi-users 子路由器,
    # fastapi 0.141 起不摊平进 app.routes(main.py:936 注释),对不了账;
    # 它的行为由 test_login_malformed_body 直接打端点盖住。
    for p in ANON_GET_PLAIN + ANON_GET_PATHIP + ANON_POST:
        if p == "/api/auth/jwt/login":
            continue
        assert p in paths, f"匿名清单里的 {p} 不在 app.routes 路由表,矩阵过期"


@pytest.mark.parametrize("input_class,build", JSON_BODY_CASES,
                         ids=[c for c, _ in JSON_BODY_CASES])
def test_query_stream_malformed_body(anon_client, error_log_line,
                                     input_class, build):
    ep = "/api/query/stream"
    r = anon_client.post(ep, **build())
    _expect_ok(ep, input_class, r, error_log_line.get("first"))
    _assert_no_internal_events(ep, input_class, r, error_log_line.get("first"))


@pytest.mark.parametrize("input_class,build", [
    pytest.param(c, b, marks=pytest.mark.xfail(
        strict=True, reason="#1175:csv.Error 未接,匿名 upload 回 500"))
    if c in XFAIL_UPLOAD_CSV_ERROR else (c, b)
    for c, b in UPLOAD_CASES
], ids=[c for c, _ in UPLOAD_CASES])
def test_upload_stream_malformed(anon_client, error_log_line,
                                 input_class, build):
    ep = "/api/upload/stream"
    r = anon_client.post(ep, **build())
    _expect_ok(ep, input_class, r, error_log_line.get("first"))
    _assert_no_internal_events(ep, input_class, r, error_log_line.get("first"))


@pytest.mark.parametrize("input_class,build", JSON_BODY_CASES,
                         ids=[f"login-{c}" for c, _ in JSON_BODY_CASES])
def test_login_malformed_body(anon_client, error_log_line,
                              input_class, build):
    ep = "/api/auth/jwt/login"
    r = anon_client.post(ep, **build())
    _expect_ok(ep, f"login-{input_class}", r, error_log_line.get("first"))


# login 自己的字段(username / password)类型错:上面的矩阵围着 ips 造,
# 打不到 login 的真实 schema 校验(评审 #1189 P2-2)。
LOGIN_FIELD_CASES = [
    ("login-username-num", b'{"username": 5, "password": "x"}'),
    ("login-password-list", b'{"username": "a@ipradar.local", "password": ["p"]}'),
    ("login-both-nested", b'{"username": {"u": 1}, "password": {"p": 2}}'),
]


@pytest.mark.parametrize("input_class,body", LOGIN_FIELD_CASES,
                         ids=[c for c, _ in LOGIN_FIELD_CASES])
def test_login_malformed_credentials(anon_client, error_log_line,
                                     input_class, body):
    ep = "/api/auth/jwt/login"
    r = anon_client.post(ep, **_json_body(body))
    _expect_ok(ep, input_class, r, error_log_line.get("first"))


@pytest.mark.parametrize("input_class,build", JSON_BODY_CASES,
                         ids=[f"lark-{c}" for c, _ in JSON_BODY_CASES])
def test_lark_callback_malformed_body(anon_client, error_log_line,
                                      input_class, build):
    ep = "/api/ops/lark/callback"
    r = anon_client.post(ep, **build())
    _expect_ok(ep, f"lark-{input_class}", r, error_log_line.get("first"))


def test_update_malformed_bodies(anon_client, error_log_line):
    """token 挡的 /api/update:畸形体走不到业务,但仍不得 500。"""
    ep = "/api/update"
    for input_class, build in [("empty", lambda: _json_body(b"")),
                               ("non-json", lambda: _json_body(b"\xff\xfe x")),
                               ("deep-nest", lambda: _json_body(b"[" * 2000))]:
        r = anon_client.post(ep, **build())
        _expect_ok(ep, input_class, r, error_log_line.get("first"))


@pytest.mark.parametrize("ep", ANON_GET_PLAIN)
@pytest.mark.parametrize("input_class,params", [
    ("plain", None),
    ("huge-query", {"q": HUGE_QUERY, "name": HUGE_QUERY}),
    ("wrong-type-query", {"refresh": "notabool", "limit": "x" * 100}),
    ("huge-limit", {"ips": "8.8.8.8", "limit": HUGE_QUERY}),
])
def test_get_endpoints_malformed_query(anon_client, error_log_line,
                                       ep, input_class, params):
    r = anon_client.get(ep, params=params)
    _expect_ok(ep, input_class, r, error_log_line.get("first"))


@pytest.mark.parametrize("ep", ANON_GET_PATHIP)
@pytest.mark.parametrize("input_class,path", PATH_GARBAGE)
def test_path_ip_endpoints_malformed_path(anon_client, error_log_line,
                                          ep, input_class, path):
    ip_segment = path.split("/api/lookup/", 1)[1]
    if "/" in ip_segment or "%2f" in ip_segment.lower():
        # 段里带 / 的输入(cidr、traversal)TestClient 发不进去:
        # starlette testclient 取 request.url.path 后还会 unquote,
        # httpx 的 url.path 本身已解码,%2F 在进路由表之前就变回 /,
        # 多出一段回框架 404,处理函数没跑(修批复审 #1190 实测:
        # 两个端点 plain/stix 都 404)。跳过,不留永远绿但什么都没
        # 证明的空转格;线上真打这种路径由反代/框架的段数不匹配兜。
        pytest.skip("TestClient 路由前会解码,%2F 发不进去,该格空转")
    target = ep.replace("{ip}", ip_segment)
    r = anon_client.get(target)
    _expect_ok(ep, input_class, r, error_log_line.get("first"))
