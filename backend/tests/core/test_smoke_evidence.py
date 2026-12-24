"""#1866 e:smoke_evidence.py 的单测(T1–T12,任务书 §3.6 + review-1959 回修)。

脚本判的是「证据在不在」而不是状态码:回滚到旧镜像时旧代码读新格式
不报错、只是每行当坏行跳过(ADR 0031「上线与回滚」第 1 点),只看
200 会漏掉「带键查询全空」。T1–T3 进程内模式(注入假注册表,#557:
测试不 patch 私名,改走关键字 seams),T4/T5 用线程内 ThreadingHTTPServer
假服务走 HTTP 模式。加载办法照 test_bench_lookup.py(importlib;
PYTHONHASHSEED 对已起的解释器无效,review-1959-r2 N-10 后不再装)。

review-1959 回修新增:真键库进程内正向用例(§3.2 原意,tmp_path +
strkeys.stage_keys 建真库、真 scan_canonical_keys)、HTTP 正向用例
(假服务断言收到 q 参数)、HTTP 400 / 401 用例、warming 头大小写用例。
"""
import importlib.util
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse, parse_qs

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
def smoke():
    return _load_smoke_evidence()


class _Ev:
    """Evidence 同构最小桩(to_dict 形状同源 IP 行,照 test_strkeys.py)。"""

    def __init__(self, d):
        self._d = d

    def to_dict(self):
        return dict(self._d)


class _FakeKeySrc:
    """带键库的最小源桩:name / has_keys / key_types / keys_base / load /
    query。keys_base 是脚本取键库 base 的口(review-1959 P0-1 后脚本传
    src.keys_base 给 scan_keys,不再传源对象)。"""

    has_keys = True

    def __init__(self, name, key_types, rows=(), query_result=None):
        self.name = name
        self.key_types = key_types
        self.rows = list(rows)
        self.keys_base = Path(f"/fake-store/{name}.strkeys.lmdb")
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


def _wire_keys(srcs):
    """给每个源的 keys_base 配一个假 scan:返回 (scan_keys 闭包, 路径→键集)。"""
    stores = {}
    for s in srcs:
        stores[str(s.keys_base)] = {k for k, _ in s.rows}
    return (lambda base: stores.get(str(base), set())), stores


def _run_main(smoke, argv, **seams):
    # main(argv) 是显式传参的,不动 sys.argv(review-1959-r2 N-10:
    # 原来的改写没有效果也没有必要)。
    return smoke.main(argv, **seams)


def _capsys(capsys):
    return capsys.readouterr().out


def _ip_srcs(query_result):
    return [_FakeKeySrc(n, (), query_result=dict(query_result))
            for n in ("ipinfo_lite", "sapics_origin_asn", "dbip_city",
                      "geolite_city")]


def _key_srcs():
    return [
        _FakeKeySrc("phishing_database", ("domain",), _rows("phish.example")),
        _FakeKeySrc("urlhaus", ("url",), _rows("http://u.example/a")),
        _FakeKeySrc("malwarebazaar", ("hash",), _rows("sha256:" + "0" * 64)),
    ]


def _payloads(srcs):
    return {k: _key_payload() for s in srcs for k, _ in s.rows}


# ── T1:进程内,证据齐 → PASS ──────────────────────────────

def test_in_process_passes_when_evidence_present(smoke, capsys):
    good = {"ip": "1.2.3.4", "asn": 64512, "country": "US"}
    srcs = _ip_srcs(good) + _key_srcs()
    reg = _FakeRegistry(srcs, _payloads(_key_srcs()))
    scan_keys, _ = _wire_keys(_key_srcs())
    rc = _run_main(smoke, ["--data-dir", "/unused"],
                   registry=reg, scan_keys=scan_keys)
    out = _capsys(capsys)
    assert rc == 0
    assert out.strip().endswith("smoke: PASS")
    assert "FAIL" not in out


# ── T2:进程内,键库空 → FAIL 点名「按键查询 0 条」 ──────────

def test_in_process_fails_when_key_store_empty(smoke, capsys):
    good = {"ip": "1.2.3.4", "asn": 64512, "country": "US"}
    srcs = _ip_srcs(good) + _key_srcs()
    reg = _FakeRegistry(srcs)  # 键库空:lookup_key 全空
    scan_keys, _ = _wire_keys(_key_srcs())
    rc = _run_main(smoke, ["--data-dir", "/unused"],
                   registry=reg, scan_keys=scan_keys)
    out = _capsys(capsys)
    assert rc == 1
    assert "按键查询" in out
    assert "0 条证据" in out
    assert "smoke: FAIL" in out


# ── T3:进程内,IP 族读不出来 → FAIL 点名「IP 无源」 ─────────

def test_in_process_fails_when_ip_family_unreadable(smoke, capsys):
    srcs = _ip_srcs({}) + _key_srcs()
    reg = _FakeRegistry(srcs, _payloads(_key_srcs()))
    scan_keys, _ = _wire_keys(_key_srcs())
    rc = _run_main(smoke, ["--data-dir", "/unused"],
                   registry=reg, scan_keys=scan_keys)
    out = _capsys(capsys)
    assert rc == 1
    assert "IP 无源" in out
    assert "smoke: FAIL" in out


# ── T6(review-1959 P0-1):tmp_path 真键库 + 真 scan_canonical_keys ──

class _RealStoreSrc:
    """§3.2 原意的真键库帮手源(照 test_strkeys.py 的 _FakeSrc 形状):
    stage_keys 建真库,keys_base 属性指真路径。三型各建一份。"""

    has_keys = True

    def __init__(self, data_dir, rows, name="phishing_database",
                 filename="phishing.csv", key_types=("domain",)):
        self.name = name
        self.filename = filename
        self.key_types = key_types
        self._data_dir = Path(data_dir)
        self._path = self._data_dir / self.filename
        self._path.write_text("1.2.3.4\n")
        self.rows = list(rows)
        self.keys_base = self._data_dir / f"{self.filename}.strkeys.lmdb"

    def _data_files(self):
        return [self._path]

    def harvest_keys(self):
        yield from self.rows

    def load(self):
        return 0

    def query(self, ip):
        return {"ip": "1.2.3.4", "asn": 64512, "country": "US"}


def test_in_process_real_key_store_passes(smoke, capsys, tmp_path):
    """真键库(tmp_path + stage_keys)+ 真 scan_canonical_keys:进程内
    模式正向 → rc 0、按键行 [ok]。P0-1 修复前此用例红(scan 收到源
    对象,AttributeError 被吞 → 0 条证据 → rc 1)。"""
    from ipdb import _strkeys

    rows_dom = [("phish.example",
                 _Ev({"classification_type": "c2-server",
                      "verdict": "malicious", "reliability": 0.7}))]
    rows_url = [("http://u.example/a",
                 _Ev({"classification_type": "phishing",
                      "verdict": "malicious"}))]
    rows_hash = [("sha256:" + "0" * 64,
                  _Ev({"classification_type": "malware",
                       "verdict": "malicious"}))]
    srcs = [
        _RealStoreSrc(tmp_path, rows_dom),
        _RealStoreSrc(tmp_path, rows_url, name="urlhaus",
                      filename="urlhaus.csv", key_types=("url",)),
        _RealStoreSrc(tmp_path, rows_hash, name="malwarebazaar",
                      filename="bazaar.csv", key_types=("hash",)),
    ]
    for s in srcs:
        staged = _strkeys.stage_keys(s)
        assert staged is not None
        staged.commit()

    class _Reg:
        """lookup_key 走真 read_rows:证据计数由真库回答;IP 侧补四个
        假源凑满点名四源。"""

        def enabled_sources(self):
            return srcs + _ip_srcs({"ip": "1.2.3.4", "asn": 64512,
                                    "country": "US"})

        def lookup_key(self, key, **kw):
            cls = {}
            for s in srcs:
                for r in _strkeys.read_rows(s.keys_base, key):
                    cls.setdefault(r.get("classification_type", "unknown"),
                                   []).append({"verdict": r.get("verdict")})
            return {"classifications": cls, "attributes": {}}

    rc = _run_main(
        smoke, ["--data-dir", str(tmp_path)],
        registry=_Reg(), scan_keys=_strkeys.scan_canonical_keys)
    out = _capsys(capsys)
    assert rc == 0
    assert "[ok] domain" in out
    assert "smoke: PASS" in out


# ── HTTP 假服务帮手 ─────────────────────────────────────────

class _FakeAPI(BaseHTTPRequestHandler):
    """可编程假后端:mode = "empty"(200 + 空 evidence)/ "warming"(503)
    / "good"(200 + 有证据;断言收到 q 参数)/ "400" / "401"。
    review-1959 P3-2:mode 由 fixture 还原,用例不再自己 try/finally。"""

    mode = "empty"
    queries: list = []   # 每个 GET 的 parse_qs 结果按序追加

    def log_message(self, *a):  # 静默
        pass

    def _evidence_body(self):
        if self.path.startswith("/api/lookup/"):
            return {"ip_range": {"value": "8.8.8.0/24",
                                 "sources": [{"source": "dbip_city"}]},
                    "asn": {"value": 15169,
                            "sources": [{"source": "sapics_origin_asn"}]},
                    "country": {"value": "US",
                                "sources": [{"source": "dbip_city"}]}}
        return {"result": {"classifications": {
                               "c2-server": [{"verdict": "malicious"}]},
                           "attributes": {"url": [{"value": "x"}]}}}

    def _reply(self):
        parsed = urlparse(self.path)
        qs = parse_qs(parsed.query)
        _FakeAPI.queries.append(qs)
        if parsed.path == "/api/lookup" and not qs.get("q"):
            # P0-2 的探针:脚本必须发 q;发别的参数名 → 400(与真后端
            # 「missing or empty q parameter」同形)。
            self.send_response(400)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"error":{"code":"invalid_key",'
                             b'"message":"missing or empty q parameter"}}')
            return
        if self.mode == "warming":
            self.send_response(503)
            self.send_header(_FakeAPI.warming_header, "warming")
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"error":{"code":"warming",'
                             b'"message":"database is warming up"}}')
            return
        if self.mode in ("400", "401"):
            self.send_response(int(self.mode))
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"error":{"code":"boom"}}')
            return
        if self.mode == "empty":
            body = {"ip_range": {"value": "", "sources": []},
                    "asn": {"value": None, "sources": []},
                    "country": {"value": "", "sources": []}} \
                if self.path.startswith("/api/lookup/") \
                else {"result": {"classifications": {},
                                 "attributes": {}}}
        else:  # good
            body = self._evidence_body()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(json.dumps(body).encode())

    def do_GET(self):
        self._reply()


_FakeAPI.warming_header = "X-IPRadar-Reason"


@pytest.fixture()
def fake_api():
    _FakeAPI.mode = "empty"
    _FakeAPI.warming_header = "X-IPRadar-Reason"
    _FakeAPI.queries = []
    server = ThreadingHTTPServer(("127.0.0.1", 0), _FakeAPI)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.server_address[1]}"
    server.shutdown()
    server.server_close()
    _FakeAPI.mode = "empty"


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
    assert "IP 证据缺失字段" in out      # P3-2:不再断言弱化的 "IP" in out
    assert "按键查询" in out
    assert "smoke: FAIL (5/5)" in out


# ── T5:HTTP,503 + warming → FAIL 点名「查询门未开」,无 traceback ──

def test_http_fails_on_warming_503(smoke, capsys, fake_api):
    _FakeAPI.mode = "warming"
    rc = _run_main(smoke, _http_argv(fake_api))
    out = _capsys(capsys)
    assert rc == 1
    assert "查询门未开" in out
    assert "Traceback" not in out


# ── T7(review-1959 P2-1):warming 头名被规范化(大小写不同)也要点名 ──

def test_http_warming_header_case_insensitive(smoke, capsys, fake_api):
    _FakeAPI.mode = "warming"
    _FakeAPI.warming_header = "X-Ipradar-Reason"   # 经 Caddy 规范化后的形状
    rc = _run_main(smoke, _http_argv(fake_api))
    out = _capsys(capsys)
    assert rc == 1
    assert "查询门未开" in out


# ── T8(review-1959 P0-2):HTTP 正向,假服务断言收到 q ──────────

def test_http_passes_when_evidence_present(smoke, capsys, fake_api):
    """P0-2 修复前脚本发 key=/key_type=,假服务回 400 → 此用例红;
    修复后发 q= → 200 + 有证据 → rc 0、行 [ok]。"""
    _FakeAPI.mode = "good"
    rc = _run_main(smoke, _http_argv(fake_api))
    out = _capsys(capsys)
    qs_sent = [q.get("q") for q in _FakeAPI.queries
               if q.get("q")]
    assert qs_sent == [["phish.example"], ["http://u.example/a"],
                       ["sha256:" + "0" * 64]]
    assert rc == 0
    assert "[ok] domain" in out
    assert "[ok] url" in out
    assert "[ok] hash" in out
    assert "[ok] IP" in out
    assert "smoke: PASS" in out


# ── T9 / T10(review-1959 P3-3 附属):HTTP 400 / 401 点名状态码 ──

def test_http_key_400_names_status(smoke, capsys, fake_api):
    _FakeAPI.mode = "400"
    rc = _run_main(smoke, _http_argv(fake_api))
    out = _capsys(capsys)
    assert rc == 1
    assert "HTTP 400" in out
    assert "smoke: FAIL" in out


def test_http_key_401_names_status(smoke, capsys, fake_api):
    _FakeAPI.mode = "401"
    rc = _run_main(smoke, _http_argv(fake_api))
    out = _capsys(capsys)
    assert rc == 1
    assert "HTTP 401" in out
    assert "smoke: FAIL" in out


# ── T11(review-1959-r2 N-1):混合型源要 url 给 url ──────────

def test_in_process_mixed_source_picks_requested_key_type(smoke, capsys):
    """urlhaus 是 ("domain", "url") 混合型:修前取键只过滤 recognize、
    不看键型,url 行会查到字典序最小的域名键(三组真实冒烟都这样);
    修后按请求的键型过滤,url 行必须拿到 URL 型键。键载荷只给 URL
    键——若脚本拿到域名键,lookup 返回 0 条证据,用例必红。"""
    good = {"ip": "1.2.3.4", "asn": 64512, "country": "US"}
    mixed = _FakeKeySrc("urlhaus", ("domain", "url"),
                        _rows("phish.example")
                        + _rows("http://u.example/a"))
    hash_src = _FakeKeySrc("malwarebazaar", ("hash",),
                           _rows("sha256:" + "0" * 64))
    srcs = _ip_srcs(good) + [mixed, hash_src]
    payloads = {"phish.example": _key_payload(),
                "http://u.example/a": _key_payload(),
                "sha256:" + "0" * 64: _key_payload()}
    reg = _FakeRegistry(srcs, payloads)
    scan_keys, _ = _wire_keys([mixed, hash_src])
    rc = _run_main(smoke, ["--data-dir", "/unused"],
                   registry=reg, scan_keys=scan_keys)
    out = _capsys(capsys)
    assert rc == 0
    assert "[ok] url: ok(键 http://u.example/a" in out
    assert "[ok] domain" in out
    assert "键库里没有" not in out
    assert "smoke: PASS" in out


# ── T12(review-1959-r2 N-8):3/4 边界过线但点名缺席族 ────────

def test_in_process_ip_three_of_four_names_the_silent_family(smoke, capsys):
    """四源一个返回空证据:仍过线(rc 0,3/4 ≥ 3),但 detail 要点名
    是哪一族没证据(修前只写 3/4,看不出缺席者)。"""
    good = {"ip": "1.2.3.4", "asn": 64512, "country": "US"}
    srcs = [_FakeKeySrc("ipinfo_lite", (), query_result=dict(good)),
            _FakeKeySrc("sapics_origin_asn", (), query_result=dict(good)),
            _FakeKeySrc("dbip_city", (), query_result=dict(good)),
            _FakeKeySrc("geolite_city", (), query_result={})] \
        + _key_srcs()
    reg = _FakeRegistry(srcs, _payloads(_key_srcs()))
    scan_keys, _ = _wire_keys(_key_srcs())
    rc = _run_main(smoke, ["--data-dir", "/unused"],
                   registry=reg, scan_keys=scan_keys)
    out = _capsys(capsys)
    assert rc == 0
    assert "3/4 源有证据(缺席: geolite_city)" in out
    assert "smoke: PASS" in out
