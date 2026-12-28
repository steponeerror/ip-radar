# backend/tests/auth/test_export_routes.py — #2135 U2:管理后台按需导出路由
"""四个超管 GET 端点(/api/admin/export/*)的门、参数校验、响应头、流内容。

夹具来自顶层 tests/conftest.py:auth_client(匿名,admin 已配置)/
client_as_admin + key_env(登录超管);数据目录走 autouse 的
_data_dir_per_test(tmp_path/data),表和 status.json 都建在那里。
模块行为(SQL 形状、流式、文件头)由 tests/core/test_units_export.py 钉,
这里只钉路由层:登记、鉴权、校验、单飞、响应头与内容形状。
"""
import asyncio
import csv
import io
import sqlite3
from datetime import datetime, timezone

import pytest

from routers import export as export_router

import main  # noqa: F401  (import 触发 app 组装)
from fastapi.testclient import TestClient

from ipdb import _units_export as ue

# 表日期(文件名与 status.json 的 table.date 都用它)
TABLE_DATE = "2026-12-28"

# 行形状照 test_units_export:ip, is_v6, is_cidr, last_seen, first_seen,
# verdict, confidence, classes, sources, source_count, asn, country
ROW_SCANNER_CN = ("1.1.1.1", 0, 0, "d1", "d0", "malicious", 50,
                  "scanner", "alpha", 1, "64512", "CN")
ROW_MALWARE_US = ("2.2.2.2", 0, 0, "d1", "d0", "malicious", 90,
                  "malware-distribution", "beta", 2, "64513", "US")
ROW_V6 = ("2001:db8::1", 1, 0, "d1", "d0", "malicious", 70,
          "scanner;malware", "alpha;beta", 2, "64512", "CN")
ROW_CIDR = ("10.0.0.0/24", 0, 1, "d1", "d0", "malicious", 60,
            "scanner", "alpha", 3, "64512", "CN")
ROW_SUSPICIOUS = ("3.3.3.3", 0, 0, "d1", "d0", "suspicious", 40,
                  "scanner", "alpha", 1, "64512", "CN")
ROW_NOGEO = ("4.4.4.4", 0, 0, "d1", "d0", "malicious", 30,
             "scanner", "alpha", 1, None, None)

ENDPOINTS = ("/api/admin/export/status",
             "/api/admin/export/ips/count",
             "/api/admin/export/ips",
             "/api/admin/export/keys")


def _make_table(rows):
    """在当测数据目录建表(缺省路径 = IP_RADAR_DATA_DIR/blocklist-units)。"""
    d = ue.units_dir()
    d.mkdir(parents=True, exist_ok=True)
    path = ue.table_path(TABLE_DATE)
    conn = sqlite3.connect(path)
    conn.execute(ue.UNITS_DDL)
    conn.executemany("INSERT INTO units VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                     rows)
    conn.execute(ue.UNITS_INDEX_DDL)
    conn.commit()
    conn.close()


def _write_status(geo_state="filled"):
    ue.write_status(None, {
        "schema": ue.SCHEMA,
        "table": {"date": TABLE_DATE, "rows": 6,
                  "geo": {"state": geo_state}},
    })


# ── 2. 匿名一律 401(先于 404 / 422)──────────────────────

def test_anonymous_gets_401(auth_client):
    for path in ENDPOINTS:
        r = auth_client.get(path)
        assert r.status_code == 401, path
        assert r.json()["error"]["code"] == "unauthorized", path


# ── 4. 超管:没有表 → /status available 假,其余三个 404 ──────

def test_no_table_status_false_and_downloads_404(client_as_admin):
    r = client_as_admin.get("/api/admin/export/status")
    assert r.status_code == 200
    assert r.json()["available"] is False
    for path in ENDPOINTS[1:]:
        r = client_as_admin.get(path)
        assert r.status_code == 404, path
        assert r.json()["error"]["code"] == "not_found", path


# ── 3. 登录的非超管 → 403(照 test_admin_gating 建普通用户)────

def test_forbidden_for_non_superuser(auth_client):
    from fastapi_users.password import PasswordHelper
    from ipdb import _auth

    async def _mk_peon():
        async with _auth._session_maker()() as s:
            s.add(_auth.User(
                email="peon-export@ipradar.local",
                hashed_password=PasswordHelper().hash("peon-pass-123"),
                is_superuser=False, is_active=True))
            await s.commit()

    asyncio.run(_mk_peon())
    assert auth_client.post("/api/auth/jwt/login",
                            data={"username": "peon-export@ipradar.local",
                                  "password": "peon-pass-123"}).status_code == 204
    for path in ENDPOINTS:
        r = auth_client.get(path)
        assert r.status_code == 403, path
        assert r.json()["error"]["code"] == "forbidden", path


# ── 5. 有表:status / count 与筛选联动 ────────────────────

def test_status_and_count_with_table(client_as_admin):
    _make_table([ROW_SCANNER_CN, ROW_MALWARE_US, ROW_V6, ROW_CIDR,
                 ROW_SUSPICIOUS, ROW_NOGEO])
    _write_status()
    r = client_as_admin.get("/api/admin/export/status")
    assert r.status_code == 200
    body = r.json()
    assert body["available"] is True
    assert body["table"]["date"] == TABLE_DATE
    assert body["retained"] == [TABLE_DATE]
    # count 缺省 = 恶意行且不含网段(缺省 include_cidr=false):4 行
    r = client_as_admin.get("/api/admin/export/ips/count")
    assert r.status_code == 200
    assert r.json() == {"table_date": TABLE_DATE, "rows": 4}
    # min_confidence 调高 → 变少
    assert client_as_admin.get(
        "/api/admin/export/ips/count?min_confidence=50").json()["rows"] == 3
    # family=6 → 只剩 v6
    assert client_as_admin.get(
        "/api/admin/export/ips/count?family=6").json()["rows"] == 1
    # include_cidr=true → 多出网段行
    assert client_as_admin.get(
        "/api/admin/export/ips/count?include_cidr=true").json()["rows"] == 5


# ── 6. /ips txt:响应头、文件头、行数、不含可疑行 ─────────────

def test_ips_txt_stream(client_as_admin):
    _make_table([ROW_SCANNER_CN, ROW_MALWARE_US, ROW_V6, ROW_CIDR,
                 ROW_SUSPICIOUS, ROW_NOGEO])
    _write_status()
    r = client_as_admin.get("/api/admin/export/ips")
    assert r.status_code == 200
    assert r.headers["content-type"] == "text/plain; charset=utf-8"
    assert r.headers["content-disposition"] == \
        f'attachment; filename="ipradar-ips-{TABLE_DATE}.txt"'
    assert r.headers["x-content-type-options"] == "nosniff"
    assert r.headers["cache-control"] == "no-store"
    lines = r.text.splitlines()
    assert lines[0].startswith("# ")
    text = "\n".join(lines)
    assert ue.SELF_USE_ZH in text and ue.SELF_USE_EN in text
    assert "Source: " in text
    # 数据行 = count 缺省的 4 行;可疑行 3.3.3.3 与网段行不在
    data = [l for l in lines if not l.startswith("#")]
    assert data == ["2.2.2.2", "2001:db8::1", "1.1.1.1", "4.4.4.4"]
    assert "3.3.3.3" not in text and "10.0.0.0/24" not in text
    # 署名只算这次筛选里出现过的源(alpha/beta;alpha 来自被排除行也在
    # 剩余行里,这里核的是 result_source_names 与同一组 filters 一致)
    assert "Source: alpha" in text and "Source: beta" in text


# ── 7. /ips csv:表头、文件头补齐、列数、行序 ────────────────

def test_ips_csv_stream(client_as_admin):
    _make_table([ROW_SCANNER_CN, ROW_MALWARE_US, ROW_V6, ROW_CIDR,
                 ROW_SUSPICIOUS, ROW_NOGEO])
    _write_status()
    r = client_as_admin.get("/api/admin/export/ips?format=csv&include_cidr=true")
    assert r.status_code == 200
    assert r.headers["content-type"] == "text/csv; charset=utf-8"
    assert r.headers["content-disposition"] == \
        f'attachment; filename="ipradar-ips-{TABLE_DATE}.csv"'
    rows = list(csv.reader(io.StringIO(r.text)))
    assert rows[0] == ["ip", "asn", "country", "verdict", "confidence",
                       "classes", "sources", "source_count", "first_seen",
                       "last_seen", "is_v6", "is_cidr"]
    # 文件头各行补齐到 12 列
    n_header = 0
    for row in rows[1:]:
        if row[1:] != [""] * 11:
            break
        n_header += 1
    assert n_header >= 5 and all(len(row) == 12 for row in rows[:n_header + 1])
    # 数据行:行序 source_count 从大到小;网段行 is_cidr=1;空值出空格
    data = rows[n_header + 1:]
    assert [row[0] for row in data] == ["10.0.0.0/24", "2.2.2.2",
                                        "2001:db8::1", "1.1.1.1", "4.4.4.4"]
    nogeo = next(row for row in data if row[0] == "4.4.4.4")
    assert nogeo[1] == " " and nogeo[2] == " " and len(nogeo) == 12


# ── 8. 参数校验:范围 / 枚举 / 词表 ────────────────────────

def test_parameter_validation_422(client_as_admin):
    _make_table([ROW_SCANNER_CN])
    _write_status()
    bad = [
        "/api/admin/export/ips/count?min_confidence=101",
        "/api/admin/export/ips/count?min_confidence=-1",
        "/api/admin/export/ips?family=9",
        "/api/admin/export/ips?format=json",
        "/api/admin/export/ips?country=china",
        "/api/admin/export/ips?asn=AS1",
        "/api/admin/export/ips/count?family=All",
        # 两位但非 ASCII 字母 / 非 ASCII 数字 → 422(不是 500)
        "/api/admin/export/ips?country=%E4%B8%AD%E6%96%87",
        "/api/admin/export/ips?country=%C3%9F%C3%9F",
        "/api/admin/export/ips?asn=%C2%B2",
    ]
    for path in bad:
        r = client_as_admin.get(path)
        assert r.status_code == 422, path
    # classes / sources 对照引擎词表,信封列出合法值
    r = client_as_admin.get("/api/admin/export/ips?classes=nope")
    assert r.status_code == 422
    assert "classes must be a subset of" in r.json()["error"]["message"]
    r = client_as_admin.get("/api/admin/export/ips?sources=ghost")
    assert r.status_code == 422
    assert "sources must be a subset of" in r.json()["error"]["message"]


# ── 9. 地理闸:geo 不完整时带 country / asn → 422 ────────────

def test_geo_gate(client_as_admin):
    _make_table([ROW_SCANNER_CN])
    _write_status(geo_state="skipped")
    r = client_as_admin.get("/api/admin/export/ips/count?country=CN")
    assert r.status_code == 422
    assert "国家 / ASN" in r.json()["error"]["message"]
    r = client_as_admin.get("/api/admin/export/ips/count?asn=64512")
    assert r.status_code == 422
    # 不带地理筛选照常
    assert client_as_admin.get(
        "/api/admin/export/ips/count").status_code == 200
    # geo 补齐后放行
    _write_status(geo_state="filled")
    assert client_as_admin.get(
        "/api/admin/export/ips/count?country=cn").status_code == 200


# ── 10. 单飞:已有导出在跑 → 429 + Retry-After ──────────────

def test_export_busy_429(client_as_admin):
    _make_table([ROW_SCANNER_CN])
    _write_status()
    with ue.export_slot():
        r = client_as_admin.get("/api/admin/export/ips")
        assert r.status_code == 429
        assert r.json()["error"]["code"] == "rate_limited"
        assert r.headers["retry-after"] == "30"
        assert r.json()["error"]["retry_after"] == 30


# ── 11. /keys:按键型过滤、sources 词表 ─────────────────────

class _Ev:
    """证据同构最小桩(照 test_strkeys / test_units_export 的写法)。"""

    def __init__(self, d):
        self._d = d

    def to_dict(self):
        return dict(self._d)


def _install_key_source(data_dir):
    from pathlib import Path

    from ipdb import _registry, _strkeys

    class _FakeKeySrc:
        name = "keysrc"
        filename = "keysrc.csv"
        has_keys = True
        key_types = ("domain", "url")

        def __init__(self, data_dir, rows=()):
            self._data_dir = Path(data_dir)
            self._path = self._data_dir / self.filename
            self._path.write_text("1.2.3.4\n")
            self.rows = list(rows)

        def _data_files(self):
            return [self._path]

        def harvest_keys(self):
            yield from self.rows

    src = _FakeKeySrc(data_dir, [
        ("evil.example", _Ev({"verdict": "malicious"})),
        ("other.example", _Ev({"verdict": "malicious"})),
        ("https://a.example/x", _Ev({"verdict": "malicious"})),
    ])
    staged = _strkeys.stage_keys(src)
    staged.commit()
    src.keys_base = _strkeys.keys_base(src)
    _registry.install_sources([src])


def test_keys_stream_and_validation(client_as_admin, tmp_path):
    from ipdb import _paths

    _make_table([ROW_SCANNER_CN])
    _write_status()
    _install_key_source(_paths.data_dir())
    r = client_as_admin.get(
        "/api/admin/export/keys?key_type=domain&sources=keysrc")
    assert r.status_code == 200
    assert r.headers["content-type"] == "text/plain; charset=utf-8"
    assert r.headers["content-disposition"] == \
        f'attachment; filename="ipradar-domain-' \
        f'{datetime.now(timezone.utc).strftime("%Y%m%d")}.txt"'
    lines = r.text.splitlines()
    data = [l for l in lines if not l.startswith("# ")]
    assert data == ["evil.example", "other.example"]   # 只出域名行
    r = client_as_admin.get(
        "/api/admin/export/keys?key_type=url&sources=keysrc")
    assert r.status_code == 200
    assert [l for l in r.text.splitlines()
            if not l.startswith("# ")] == ["https://a.example/x"]
    # sources 空 → 422;不认识键型 → 422;不认识源 → 422 且列合法值
    r = client_as_admin.get("/api/admin/export/keys?key_type=domain")
    assert r.status_code == 422
    r = client_as_admin.get(
        "/api/admin/export/keys?key_type=foo&sources=keysrc")
    assert r.status_code == 422
    r = client_as_admin.get(
        "/api/admin/export/keys?key_type=domain&sources=ghost")
    assert r.status_code == 422
    assert "sources must be a subset of" in r.json()["error"]["message"]


# ── 11b. 状态说有表、文件不在 → 404,且槽没被卡死 ────────────

def test_missing_table_file_404_then_not_busy(client_as_admin):
    _write_status()   # status.json 指向的表文件不存在
    r = client_as_admin.get("/api/admin/export/ips")
    assert r.status_code == 404
    assert r.json()["error"]["code"] == "not_found"
    # 锁不能被这次失败带走:再请求仍是 404,不是 429
    r = client_as_admin.get("/api/admin/export/ips")
    assert r.status_code == 404
    assert client_as_admin.get(
        "/api/admin/export/ips/count").status_code == 404


# ── 11c. 槽释放的单元测试(不经 HTTP;评审 P2-6)──────────────

def test_iter_csv_batches_5000_rows(monkeypatch):
    """csv 数据行同 txt 攒 5000 一包(评审 P2-1:逐行 yield 是
    每个 chunk 一次线程往返,还全程占着唯一的导出槽)。"""
    monkeypatch.setattr(ue, "iter_ip_rows",
                        lambda path, filters: iter([ROW_SCANNER_CN] * 5001))
    chunks = list(export_router._iter_csv(["h"], "unused", {}))
    assert len(chunks) == 3   # 表头包 + 5000 行包 + 剩 1 行包


def test_run_locked_close_after_start_releases_slot():
    slot = ue.export_slot()
    slot.__enter__()
    rel = export_router._SlotRelease(slot)
    released_by_gen = False
    orig_release = rel.release

    def spy_release():
        nonlocal released_by_gen
        released_by_gen = True
        orig_release()

    rel.release = spy_release
    try:
        gen = export_router._run_locked(rel, iter(["a", "b"]))
        assert list(gen) == ["a", "b"]   # 启动并跑完
        assert released_by_gen, "生成器 finally 必须放槽(变异 B 探针)"
    finally:
        rel.release()   # 断言失败时也不能把全局槽漏成持有态
    with ue.export_slot():           # 能进 = 槽已放
        pass


def test_response_call_releases_slot_when_stream_never_starts():
    """流开始前就出错(或客户端断开、生成器没启动):生成器的
    finally 不会执行,响应对象 __call__ 的 finally 必须放槽。
    R3-3:像上一条一样挂 spy,在测试自己的兜底 finally 之前断言
    __call__ 路径调过 release——否则删掉 __call__ 的 finally 这条
    测试会瞎(只有测试的兜底在放槽,照样绿)。"""
    slot = ue.export_slot()
    slot.__enter__()
    rel = export_router._SlotRelease(slot)
    released_by_call = False
    orig_release = rel.release

    def spy_release():
        nonlocal released_by_call
        released_by_call = True
        orig_release()

    rel.release = spy_release
    try:
        resp = export_router._SlotStreamingResponse(
            rel, export_router._run_locked(rel, iter(["x"])),
            media_type="text/plain")

        async def send(msg):
            if msg["type"] == "http.response.start":
                raise RuntimeError("boom before body")

        async def receive():
            return {"type": "http.disconnect"}

        with pytest.raises(RuntimeError):
            asyncio.run(resp({"type": "http"}, receive, send))
        # 兜底 finally 之前断言:__call__ 的 finally 真的调过 release
        assert released_by_call, "__call__ 的 finally 必须放槽(变异探针)"
    finally:
        rel.release()   # 断言失败时也不能把全局槽漏成持有态
    with ue.export_slot():           # 能进 = 槽已放
        pass


# ── 12. 客户端断开:锁跟着放(再请求 200)───────────────────

def test_client_disconnect_releases_slot(client_as_admin):
    _make_table([(f"10.0.{i // 256}.{i % 256}", 0, 0, "d1", "d0",
                  "malicious", 50, "scanner", "alpha", 1, "64512", "CN")
                 for i in range(200)])
    _write_status()
    with client_as_admin.stream("GET", "/api/admin/export/ips") as r:
        assert r.status_code == 200
        next(r.iter_lines())   # 拿到流但不读完
    # 流被关掉后锁已放:再请求不是 429
    r = client_as_admin.get("/api/admin/export/ips")
    assert r.status_code == 200
