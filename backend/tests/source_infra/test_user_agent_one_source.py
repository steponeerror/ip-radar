"""UA 单源守卫(#679):对外身份串 `ip-lookup-tool/1.0` 只许在
`_sources/_base.py` 的 `DEFAULT_USER_AGENT` 定义行出现一次;`_http_get`
headers=None 时缺省带它;名册里启用的源,源码里出现 `User-Agent` 的
不得再抄字面量(与文本扫描那条互补,从名册一侧钉)。只用公开名字,
不 patch 私名(scripts/check_patch_baseline.py 总数不升)。"""
import inspect
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

import ipdb
from ipdb._sources._base import DEFAULT_USER_AGENT, SourceBase

# 缺省 UA 的字面值也是契约(M3 变异改值即红):这里钉死,防「常量值漂了
# 但三个用例互相自洽」的假绿。
EXPECTED_UA = "ip-lookup-tool/1.0"


@pytest.fixture(autouse=True)
def _no_proxy_for_loopback(monkeypatch):
    """环境带 HTTP_PROXY 而无 NO_PROXY=127.0.0.1 时 urllib 会把回环请求
    发给代理(test_default_download_guarantee.py 同款防呆)。"""
    monkeypatch.setenv("NO_PROXY", "127.0.0.1")
    monkeypatch.setenv("no_proxy", "127.0.0.1")


def test_literal_defined_once():
    """backend/ipdb 全树源码文本里,带引号的字面量只许出现一次,且在
    _base.py 的 DEFAULT_USER_AGENT 定义行。"""
    ipdb_dir = Path(ipdb.__file__).resolve().parent
    hits = []
    for p in sorted(ipdb_dir.rglob("*.py")):
        for lineno, line in enumerate(
                p.read_text(encoding="utf-8").splitlines(), 1):
            if '"ip-lookup-tool/1.0"' in line:
                hits.append((p, lineno, line))
    assert len(hits) == 1, (
        "UA 字面量又抄开了(#679:一律 import DEFAULT_USER_AGENT):"
        + "; ".join(f"{p.relative_to(ipdb_dir)}:{n}" for p, n, _ in hits))
    path, _, line = hits[0]
    assert path.name == "_base.py"
    assert "DEFAULT_USER_AGENT" in line


def test_http_get_sends_default_ua_when_headers_none():
    """_http_get(url, headers=None) 发出的 User-Agent == 常量 == 字面值
    (真 socket 到本地 http.server,不 patch)。"""
    seen: list[str | None] = []

    class _Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            seen.append(self.headers.get("User-Agent"))
            body = b"ok"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):    # 静默:请求日志不进测试输出
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        url = f"http://127.0.0.1:{server.server_address[1]}/feed"
        assert SourceBase._http_get(url, headers=None) == b"ok"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)
    assert seen == [DEFAULT_USER_AGENT]
    assert DEFAULT_USER_AGENT == EXPECTED_UA


def test_sources_use_shared_constant():
    """名册里启用的源类,凡源码文本提到 User-Agent 的,不得再含字面量
    (新源照抄字面量时,即便 _base.py 那份还在,本条也会点名)。"""
    from ipdb._registry import enabled_sources

    checked = 0
    for source in enabled_sources():
        cls = type(source)
        try:
            text = inspect.getsource(cls)
        except (OSError, TypeError):
            continue
        if "User-Agent" not in text:
            continue
        checked += 1
        assert '"ip-lookup-tool/1.0"' not in text, (
            f"{cls.__name__} 源码又写了 UA 字面量(#679:一律 import "
            "DEFAULT_USER_AGENT)")
    assert checked > 0, "名册里没有一个源类源码提到 User-Agent,守卫空转"
