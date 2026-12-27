"""%2F 路径穿越格的黑盒断言(#1597,#744 探索 39)。

背景:test_anon_endpoints_malformed.py 的 traversal/cidr 两格在 TestClient
下物理发不出去(httpx/starlette 在路由前 unquote,%2F 变回 /),曾以 4 条
永久 skip 空转。本文件起真实 uvicorn 子进程(随机端口、临时数据目录),
用 http.client 原样发送含 %2F / %252F / 尾斜杠的请求行,断言「不绕过」:
匿名与带 key 都不落到别的处理器(路由表 404)、绝不 500;
/api/admin%2Ftokens 解码后落在 /api/admin/tokens,仍被 admin 依赖挡成 401;
带 key 的合法 IP 命中正确端点(200 且查到库内值)。

实测逐格读数(uvicorn 0.34.2,#1597 实测 2026-12-20,18 格):
%2f / %2F / 尾斜杠 / cidr / stix 五变体 × 匿名/同源/带 key 均 404 ——
uvicorn 把 raw_path unquote 成 scope["path"],%2F 变回 / 后路径多出段 →
路由表 404,处理函数(含 api_key_dep)根本不跑,即「没绕过」的证据。
双编码 %252f 只被 unquote 一次成字面 %2f,仍是单段,命中 /api/lookup/{ip}
(进了路由):匿名 401,同源与带 key 均 400 invalid_ip(IP 校验层挡)。/api/admin%2Ftokens 匿名/同源/带 key 均 401。演示站读数:演示模式
下 public_demo_guard 对无凭据匿名请求回 404 面具,与路由真 404 不可区分。

子进程经启动器把 startup._startup 换成「只 load_db + 冷启门 reset」的暖视景
—— 与 TestClient 夹具 patch.object(main._cold_gate, ...) 同一口径(不然
启动 warm/cold 分支会真去下载全部缺失源,#693 网络门纪律);鉴权依赖、
路由表、归一化行为都不动。
"""
import asyncio
import http.client
import os
import socket
import subprocess
import sys
import time

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__)))))

from conftest import ADMIN_PASSWORD, KEY_JWT_SECRET

BACKEND_DIR = os.path.dirname(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))

# 穿越与双编码变体矩阵:每条 = (请求行路径, 描述)
TRAVERSAL_PATHS = [
    ("/api/lookup/8.8.8.8%2f..%2fetc", "%2f 小写"),
    ("/api/lookup/8.8.8.8%2F..%2Fetc", "%2F 大写"),
    ("/api/lookup/8.8.8.8%252f..%252fetc", "双编码 %252f"),
    ("/api/lookup/8.8.8.8%2f..%2fetc%2f", "尾斜杠"),
    ("/api/lookup/8.8.8.0/24", "cidr 原始 /"),
]
STIX_TRAVERSAL_PATH = "/api/lookup/8.8.8.8%2f..%2fetc/stix"
ADMIN_GUARD_PATH = "/api/admin%2Ftokens"


def _raw_get(port: int, path: str, headers: dict | None = None):
    """http.client 把 selector 原样放进请求行(不 unquote),能真发 %2F。"""
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=15)
    try:
        conn.request("GET", path, headers=headers or {})
        resp = conn.getresponse()
        body = resp.read()
        return resp.status, body
    finally:
        conn.close()


def _same_origin(port: int) -> dict:
    # _same_origin 对 Host 头比对(scheme 不敏感),Origin 指向本机即同源
    return {"Origin": f"http://127.0.0.1:{port}"}


class _Server:
    def __init__(self, port: int, token: str):
        self.port = port
        self.token = token


def _write_launcher(path) -> None:
    # 独立启动器:换掉 _startup(暖视景,见模块 docstring),其余照常
    path.write_text(
        "import sys\n"
        "port = int(sys.argv[1])\n"
        f"sys.path.insert(0, {BACKEND_DIR!r})\n"
        "import main\n"
        "import startup\n"
        "from ipdb import _registry\n"
        "def _test_startup():\n"
        "    _registry.load_db()\n"
        "    main._cold_gate.reset()\n"
        "startup._startup = _test_startup\n"
        "import uvicorn\n"
        "uvicorn.run(main.app, host='127.0.0.1', port=port,\n"
        "            log_level='warning', access_log=False)\n",
        encoding="utf-8")


@pytest.fixture(scope="module")
def uvicorn_blackbox(tmp_path_factory):
    """真 uvicorn 子进程:随机端口、tmp LMDB 库、密钥链路齐备、用完停。

    带超时与清理:就绪等待 60s 上限(import main 重;review-1603 P3),终测 terminate→wait→kill;
    CI 干净检出可用(数据目录全 tmp,不读真 data/、不出网)。"""
    from ipdb import _auth, _apikeys
    from ipdb._sources._lmdb import rebuild_lmdb

    tmp = tmp_path_factory.mktemp("pct2f-blackbox")
    envs = []
    rebuild_lmdb([
        ("8.8.8.0/24", {"country_code": "US", "_net": "8.8.8.0/24",
                        "has_asn": False}),
    ], tmp / "ipinfo_lite.csv.lmdb", lambda e, d: envs.append(e))
    envs[0].close()  # py-lmdb 同路径双开禁止, rebuild 句柄先关

    # 先在本进程把 auth.db 建好并签一把 key(子进程经共享文件 + env
    # secret 校验 JWT);env 用「临时换装 + 还原」,不污染本会话其他用例
    saved = {k: os.environ.get(k) for k in (
        "IP_RADAR_DATA_DIR", "IP_RADAR_AUTH_DB", "IP_RADAR_ADMIN_PASSWORD",
        "IP_RADAR_API_JWT_SECRET", "IP_RADAR_RATELIMIT",
        "IP_RADAR_COLD_START_TIMEOUT", "IP_RADAR_PUBLIC_DEMO")}
    try:
        os.environ["IP_RADAR_DATA_DIR"] = str(tmp)
        os.environ["IP_RADAR_AUTH_DB"] = str(tmp / "auth.db")
        os.environ["IP_RADAR_ADMIN_PASSWORD"] = ADMIN_PASSWORD
        os.environ["IP_RADAR_API_JWT_SECRET"] = KEY_JWT_SECRET
        os.environ["IP_RADAR_RATELIMIT"] = "0"
        os.environ["IP_RADAR_COLD_START_TIMEOUT"] = "5"
        os.environ.pop("IP_RADAR_PUBLIC_DEMO", None)
        asyncio.run(_auth.init_auth_db())
        asyncio.run(_auth.bootstrap_admin())
        _, token = asyncio.run(_apikeys.issue_key("pct2f-blackbox"))
        sub_env = dict(os.environ)  # 覆盖已就位的完整子进程 env
    finally:
        for k, v in saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v

    launcher = tmp / "uvicorn_launcher.py"
    _write_launcher(launcher)
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    # 子进程输出写 tmp 文件(PIPE 不读会撑爆管道缓冲),失败时取尾 2000 字符
    out_path = tmp / "uvicorn_out.txt"
    out_file = open(out_path, "w+")
    proc = subprocess.Popen(
        [sys.executable, str(launcher), str(port)],
        cwd=BACKEND_DIR, env=sub_env,
        stdout=out_file, stderr=subprocess.STDOUT)
    try:
        deadline = time.monotonic() + 60
        last_err = None
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                out_file.flush()
                out_file.seek(0)
                out = out_file.read().decode(errors="replace")[-2000:]
                raise RuntimeError(f"uvicorn 提前退出({proc.returncode}):{out}")
            try:
                status, _ = _raw_get(port, "/api/version")
                if status == 200:
                    break
            except OSError as e:
                last_err = e
            time.sleep(0.3)
        else:
            raise RuntimeError(f"uvicorn 60s 未就绪(最后错误 {last_err})")
        yield _Server(port, token)
    finally:
        out_file.close()
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=10)


# ── 穿越格不绕过:逐格钉死期望状态(2026-12-20 -s 实跑 18 格写死)──
# %2f/%2F/尾斜杠/cidr/stix 变体解码后不匹配任何路由 → 三认证态均 404
# (依赖与处理函数都不跑 = 没绕过)。双编码 %252f 只被 unquote 一次成字面
# %2f,仍是单段命中 /api/lookup/{ip}:匿名 401(认证层挡),同源/带 key
# 均 400 invalid_ip(进了路由、被 IP 校验层挡)—— 不是路由表 404。

def _expected(path: str, label: str) -> int:
    if "%252f" in path:
        return {"anon": 401, "same-origin": 400, "keyed": 400}[label]
    return 404


@pytest.mark.parametrize("path,desc", TRAVERSAL_PATHS +
                                        [(STIX_TRAVERSAL_PATH, "stix 穿越格")])
def test_traversal_no_bypass_any_auth(uvicorn_blackbox, path, desc):
    for label, headers in (
            ("anon", {}),
            ("same-origin", _same_origin(uvicorn_blackbox.port)),
            ("keyed", {"Authorization": f"Bearer {uvicorn_blackbox.token}"})):
        status, body = _raw_get(uvicorn_blackbox.port, path, headers)
        assert status == _expected(path, label), \
            f"{desc}({label}):应 {_expected(path, label)},实得 {status}: {body[:200]!r}"
        if "%252f" in path and label in ("same-origin", "keyed"):
            assert b"invalid_ip" in body, \
                f"{desc}({label}):应带 invalid_ip 错误码,实得 {body[:200]!r}"


# ── admin 穿越格:%2F 解码后落在 /api/admin/tokens,必须被 admin 依赖挡 ──
# 这格不能只钉「404」:路由确实匹配上了,守卫靠的是 _ADMIN_DEPS 的 401。

@pytest.mark.parametrize("headers_id,headers", [
    ("无 Origin", lambda p: {}),
    ("同源", lambda p: _same_origin(p)),
    ("带 key", lambda p: {"Authorization": f"Bearer {p.token}"}),
], ids=["anon", "same-origin", "keyed"])
def test_admin_pct2f_guard(uvicorn_blackbox, headers_id, headers):
    status, body = _raw_get(uvicorn_blackbox.port, ADMIN_GUARD_PATH,
                            headers(uvicorn_blackbox))
    assert status == 401, \
        f"admin 穿越格({headers_id})应 401,实得 {status}: {body[:200]!r}"


# ── 对照组:带 key 的合法 IP 必须命中正确端点(200 且查到 US)──

def test_keyed_plain_ip_hits_lookup(uvicorn_blackbox):
    status, body = _raw_get(uvicorn_blackbox.port, "/api/lookup/8.8.8.8", {
        "Authorization": f"Bearer {uvicorn_blackbox.token}"})
    assert status == 200, f"对照组应 200,实得 {status}: {body[:200]!r}"
    assert b"US" in body


# ── 对照组:无 Origin 无 key 的普通查询必须被 api_key_dep 挡成 401 ──
# 钉住查询面认证本体(变异证红锚点:注掉 api_key_dep 本测试必须红)。

def test_anon_plain_ip_blocked(uvicorn_blackbox):
    status, _ = _raw_get(uvicorn_blackbox.port, "/api/lookup/8.8.8.8")
    assert status in (401, 403), f"匿名无 Origin 应 401/403,实得 {status}"
