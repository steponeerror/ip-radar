"""#1866 e:smoke_evidence.py 的单测(T1–T5,任务书 §3.6)。

脚本判的是「证据在不在」而不是状态码:回滚到旧镜像时旧代码读新格式
不报错、只是每行当坏行跳过(ADR 0031「上线与回滚」第 1 点),只看
200 会漏掉「带键查询全空」。T1–T3 进程内模式(注入假注册表,#557:
测试不 patch 私名,改走关键字 seams),T4/T5 用线程内 ThreadingHTTPServer
假服务走 HTTP 模式。加载办法照 test_bench_lookup.py 的 _load_bench_lookup
(importlib + PYTHONHASHSEED=0 fixture)。
"""
import importlib.util
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

_SCRIPT = (Path(__file__).resolve().parents[2]
           / "scripts" / "smoke_evidence.py")
_LOADED: dict = {}


def _load_smoke_evidence():
    if not _LOADED:
        spec = importlib.util.spec_from_file_location(
            "smoke_evidence", _SCRIPT)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        _LOADED["mod"] = mod
    return _LOADED["mod"]


@pytest.fixture()
def smoke(monkeypatch):
    monkeypatch.setenv("PYTHONHASHSEED", "0")
    return _load_smoke_evidence()


class _Ev:
    """Evidence 同构最小桩(to_dict 形状同源 IP 行,照 test_strkeys.py)。"""

    def __init__(self, d):
        self._d = d

    def to_dict(self):
        return dict(self._d)


class _FakeKeySrc:
    """带键库的最小源桩:name / has_keys / key_types / load / query。"""

    has_keys = True

    def __init__(self, name, key_types, rows=(), query_result=None):
        self.name = name
        self.key_types = key_types
        self.rows = list(rows)
        self._query_result = query_result if query_result is not None else {}

    def load(self):
        pass

    def query(self, ip):
        return dict(self._query_result)


class _FakeRegistry:
    """Registry 最小桩:enabled_sources / lookup_key 两个面。"""

    def __init__(self, sources, key_payloads=None):
        self._sources = sources
        self._key_payloads = key_payloads or {}

    def enabled_sources(self):
        return list(self._sources)

    def lookup_key(self, key, **kw):
        return json.loads(json.dumps(self._key_payloads.get(key, {})))


def _key_payload():
    """按键查询「有证据」的返回:classifications 1 条 + attributes 1 条。"""
    return {
        "classifications": {"c2-server": [{"verdict": "malicious"}]},
        "attributes": {"asn": [{"value": 64512}]},
    }


def _empty_payload():
    return {"classifications": {}, "attributes": {}}


def _rows(dom="evil.example"):
    return [(dom, _Ev({"classification_type": "c2-server",
                       "verdict": "malicious", "reliability": 0.7}))]


def _fake_scan_keys(src):
    """假 scan_canonical_keys:按源的 rows 返回键集合。"""
    return {k for k, _ in src.rows}


def _run_main(smoke, argv, **seams):
    import sys
    monkey = pytest.MonkeyPatch()
    monkey.setattr(sys, "argv", ["smoke_evidence.py", *argv])
    try:
        return smoke.main(argv, **seams)
    finally:
        monkey.undo()


def _capsys(capsys):
    return capsys.readouterr().out


# ── T1:进程内,证据齐 → PASS ──────────────────────────────

def test_in_process_passes_when_evidence_present(smoke, capsys):
    good = {"ip": "1.2.3.4", "asn": 64512, "country": "US"}
    ip_srcs = [
        _FakeKeySrc(n, (), query_result=dict(good))
        for n in ("ipinfo_lite", "iptoasn", "dbip_city", "geolite_city")
    ]
    key_srcs = [
        _FakeKeySrc("phishing_database", ("domain",), _rows("phish.example")),
        _FakeKeySrc("urlhaus", ("url",), _rows("http://u.example/a")),
        _FakeKeySrc("malwarebazaar", ("hash",), _rows("sha256:" + "0" * 64)),
    ]
    reg = _FakeRegistry(ip_srcs + key_srcs, {
        "phish.example": _key_payload(),
        "http://u.example/a": _key_payload(),
        "sha256:" + "0" * 64: _key_payload(),
    })
    rc = _run_main(smoke, ["--data-dir", "/unused"],
                   registry=reg, scan_keys=_fake_scan_keys)
    out = _capsys(capsys)
    assert rc == 0
    assert out.strip().endswith("smoke: PASS")
    assert "FAIL" not in out


# ── T2:进程内,键库空 → FAIL 点名「按键查询 0 条」 ──────────

def test_in_process_fails_when_key_store_empty(smoke, capsys):
    good = {"ip": "1.2.3.4", "asn": 64512, "country": "US"}
    ip_srcs = [
        _FakeKeySrc(n, (), query_result=dict(good))
        for n in ("ipinfo_lite", "iptoasn", "dbip_city", "geolite_city")
    ]
    key_srcs = [
        _FakeKeySrc("phishing_database", ("domain",)),
        _FakeKeySrc("urlhaus", ("url",)),
        _FakeKeySrc("malwarebazaar", ("hash",)),
    ]
    reg = _FakeRegistry(ip_srcs + key_srcs)  # 键库空:lookup_key 全空
    rc = _run_main(smoke, ["--data-dir", "/unused"],
                   registry=reg, scan_keys=_fake_scan_keys)
    out = _capsys(capsys)
    assert rc == 1
    assert "按键查询" in out
    assert "0 条证据" in out
    assert "smoke: FAIL" in out


# ── T3:进程内,IP 族读不出来 → FAIL 点名「IP 无源」 ─────────

def test_in_process_fails_when_ip_family_unreadable(smoke, capsys):
    ip_srcs = [
        _FakeKeySrc(n, (), query_result={})
        for n in ("ipinfo_lite", "iptoasn", "dbip_city", "geolite_city")
    ]
    key_srcs = [
        _FakeKeySrc("phishing_database", ("domain",), _rows("phish.example")),
        _FakeKeySrc("urlhaus", ("url",), _rows("http://u.example/a")),
        _FakeKeySrc("malwarebazaar", ("hash",), _rows("sha256:" + "0" * 64)),
    ]
    reg = _FakeRegistry(ip_srcs + key_srcs, {
        "phish.example": _key_payload(),
        "http://u.example/a": _key_payload(),
        "sha256:" + "0" * 64: _key_payload(),
    })
    rc = _run_main(smoke, ["--data-dir", "/unused"],
                   registry=reg, scan_keys=_fake_scan_keys)
    out = _capsys(capsys)
    assert rc == 1
    assert "IP 无源" in out
    assert "smoke: FAIL" in out


# ── HTTP 假服务帮手 ─────────────────────────────────────────

class _FakeAPI(BaseHTTPRequestHandler):
    """可编程假后端:mode = "empty"(200 + 空 evidence)/ "warming"(503)。"""

    mode = "empty"

    def log_message(self, *a):  # 静默
        pass

    def _reply(self):
        if self.mode == "warming":
            self.send_response(503)
            self.send_header("X-IPRadar-Reason", "warming")
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"detail":"warming"}')
            return
        if self.path.startswith("/api/lookup/"):
            body = {"ip_range": {"value": "", "sources": []},
                    "asn": {"value": None, "sources": []},
                    "country": {"value": "", "sources": []}}
        else:
            body = {"result": {"classifications": {},
                               "attributes": {}}}
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(json.dumps(body).encode())

    def do_GET(self):
        self._reply()


@pytest.fixture()
def fake_api():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _FakeAPI)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.server_address[1]}"
    server.shutdown()
    server.server_close()


def _http_argv(base, extra=()):
    return ["--base-url", base,
            "--header", "x-ipradar-client: web",
            "--domain", "phish.example",
            "--url", "http://u.example/a",
            "--hash", "sha256:" + "0" * 64, *extra]


# ── T4:HTTP,证据全空 → 两组 FAIL 行都在 ───────────────────

def test_http_fails_on_empty_evidence(smoke, capsys, fake_api):
    rc = _run_main(smoke, _http_argv(fake_api))
    out = _capsys(capsys)
    assert rc == 1
    assert "IP" in out
    assert "按键查询" in out
    assert "smoke: FAIL (5/5)" in out


# ── T5:HTTP,503 + warming → FAIL 点名「查询门未开」,无 traceback ──

def test_http_fails_on_warming_503(smoke, capsys, fake_api):
    _FakeAPI.mode = "warming"
    try:
        rc = _run_main(smoke, _http_argv(fake_api))
    finally:
        _FakeAPI.mode = "empty"
    out = _capsys(capsys)
    assert rc == 1
    assert "查询门未开" in out
    assert "Traceback" not in out
