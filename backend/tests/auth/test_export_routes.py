# backend/tests/auth/test_export_routes.py — #2135 U2:管理后台按需导出路由
"""四个超管 GET 端点(/api/admin/export/*)的门、参数校验、响应头、流内容。

夹具来自顶层 tests/conftest.py:auth_client(匿名,admin 已配置)/
client_as_admin + key_env(登录超管);数据目录走 autouse 的
_data_dir_per_test(tmp_path/data),表和 status.json 都建在那里。
模块行为(SQL 形状、流式、文件头)由 tests/core/test_units_export.py 钉,
这里只钉路由层:登记、鉴权、校验、单飞、响应头与内容形状。
"""
import sqlite3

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
    return path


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
