"""UA 单源守卫(#679):对外身份串只许在 `_sources/_base.py` 的
`DEFAULT_USER_AGENT` 定义行出现一次(匹配不带引号:单引号、f-string、
注释里提一嘴都算——注释要提这个串就改用「对外身份串」指代;扫描根含
`backend/scripts/`,排除 `tests/`);`_http_get` headers=None 时缺省带它;
底座 `IpListSource.download`(B 家族源共用的取数口子)线上发的 UA 也是
它。只用公开名字,不 patch 私名(scripts/check_patch_baseline.py 总数
不升)。"""
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

import ipdb
from ipdb._sources._base import DEFAULT_USER_AGENT, IpListSource, SourceBase

# 缺省 UA 的字面值也是契约(变异改值即红):这里钉死,防「常量值漂了
# 但几个用例互相自洽」的假绿。本文件在 backend/tests 下,不在守卫扫描根里。
EXPECTED_UA = "ip-lookup-tool/1.0"


@pytest.fixture(autouse=True)
def _no_proxy_for_loopback(monkeypatch):
    """环境带 HTTP_PROXY 而无 NO_PROXY=127.0.0.1 时 urllib 会把回环请求
    发给代理(test_default_download_guarantee.py 同款防呆)。"""
    monkeypatch.setenv("NO_PROXY", "127.0.0.1")
    monkeypatch.setenv("no_proxy", "127.0.0.1")


class _EchoUAHandler(BaseHTTPRequestHandler):
    """回环 handler:记下请求的 User-Agent,回一行固定 body。"""

    seen: list = []
    body = b"ok"

    def do_GET(self):
        self.seen.append(self.headers.get("User-Agent"))
        self.send_response(200)
        self.send_header("Content-Length", str(len(self.body)))
        self.end_headers()
        self.wfile.write(self.body)

    def log_message(self, *args):    # 静默:请求日志不进测试输出
        pass


def _start_echo_server(handler_cls, body: bytes):
    """起回环 http.server,返回 (server, thread, url)。用完必须 shutdown。"""
    handler_cls.seen = []
    handler_cls.body = body
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    url = f"http://127.0.0.1:{server.server_address[1]}/feed"
    return server, thread, url


def _stop_echo_server(server, thread):
    server.shutdown()
    server.server_close()
    thread.join(timeout=5)


def test_literal_defined_once():
    """backend/ipdb 与 backend/scripts 的 .py 源码文本里,这个串只许出现
    一次,且在 _base.py 的 DEFAULT_USER_AGENT 定义行。"""
    ipdb_dir = Path(ipdb.__file__).resolve().parent
    roots = [ipdb_dir, ipdb_dir.parent / "scripts"]
    hits = []
    for root in roots:
        for p in sorted(root.rglob("*.py")):
            if "tests" in p.relative_to(root).parts:
                continue
            for lineno, line in enumerate(
                    p.read_text(encoding="utf-8").splitlines(), 1):
                if EXPECTED_UA in line:
                    hits.append((p, lineno, line))
    assert len(hits) == 1, (
        "UA 串又抄开了(#679:一律 import DEFAULT_USER_AGENT):"
        + "; ".join(f"{p.relative_to(root)}:{n}" for p, n, _ in hits))
    path, _, line = hits[0]
    assert path.name == "_base.py"
    assert "DEFAULT_USER_AGENT" in line


def test_http_get_sends_default_ua_when_headers_none():
    """_http_get(url, headers=None) 发出的 User-Agent == 常量 == 字面值
    (真 socket,不 patch)。"""
    server, thread, url = _start_echo_server(_EchoUAHandler, b"ok")
    try:
        assert SourceBase._http_get(url, headers=None) == b"ok"
    finally:
        _stop_echo_server(server, thread)
    assert _EchoUAHandler.seen == [DEFAULT_USER_AGENT]
    assert DEFAULT_USER_AGENT == EXPECTED_UA


class _Probe(IpListSource):
    """最小 B 家族源:类属性给齐底座契约,url 每次测试指向回环。"""

    name = "ua_probe"
    filename = "ua_probe.txt"
    fields = ("cidr",)


def test_download_sends_default_ua(tmp_path):
    """底座 IpListSource.download(B 家族源共用的取数口子)线上发出的
    User-Agent == 常量(真 socket,不 patch)。钉住 _base.py download() 里
    download_file 的 UA 实参:改成别的字面量或漏传都在此转红。"""
    server, thread, url = _start_echo_server(_EchoUAHandler, b"203.0.113.7\n")
    probe = _Probe(tmp_path)
    probe.url = url
    try:
        probe.download()
    finally:
        _stop_echo_server(server, thread)
    assert _EchoUAHandler.seen == [DEFAULT_USER_AGENT]
    assert DEFAULT_USER_AGENT == EXPECTED_UA
    assert (tmp_path / "ua_probe.txt").read_text(
        encoding="utf-8").strip() == "203.0.113.7"
