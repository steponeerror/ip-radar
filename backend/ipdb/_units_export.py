"""管理后台按需导出的共享纯模块(#2135 U1a)。

给两个调用方共用「表长什么样、怎么读」这一份定义:
- U1b 每晚扫描编排器(deploy/blocklist/,经引擎镜像导入:UNITS_DDL、
  write_status、geo_source_names);
- U2 下载路由(backend/routers/export.py,本仓后续单元)。

没有端点、没有全局状态(导出互斥槽除外);数据卷布局见设计稿第 4 节
(docs/reports/2026-12-28-admin-export-direction/design-admin-export.md):
<数据卷>/blocklist-units/ 下 units-<YYYY-MM-DD>.db 一晚一份、status.json
每轮收尾原子写、.staging/ 只放扫描中的半成品。

现成实现(设计稿第 1 节):标准库 sqlite3(只读打开 + 游标分批取)、
csv;引擎现成的 _strkeys.iter_canonical_keys(流式遍历键库)、_registry
(源声明:类别、键型、署名、许可)、_lmdb._write_staged(原子写文件的
同一套 syscall 顺序)。不装新包。
"""
from __future__ import annotations

import json
import os
import re
import sqlite3
import threading
from contextlib import contextmanager
from pathlib import Path

from ipdb import _paths, _registry, _strkeys
from ipdb._sources import _lmdb

# 数据卷下的表目录(容器里 /app/data/blocklist-units)
UNITS_DIRNAME = "blocklist-units"
STATUS_NAME = "status.json"
STAGING_NAME = ".staging"
SCHEMA = 1

UNITS_COLUMNS = ("ip", "is_v6", "is_cidr", "last_seen", "first_seen",
                 "verdict", "confidence", "classes", "sources",
                 "source_count", "asn", "country")

# 12 列建表语句(列名/类型照公开仓 generate_blocklist.py 的 UNITS_DDL
# 加 CONSENSUS_COLUMNS 合体,#2135 U1a;U1b 编排器从这里导入,不抄第二份)。
UNITS_DDL: str = """
CREATE TABLE units(
    ip TEXT PRIMARY KEY,
    is_v6 INTEGER NOT NULL,
    is_cidr INTEGER NOT NULL,
    last_seen TEXT,
    first_seen TEXT,
    verdict TEXT,
    confidence INTEGER,
    classes TEXT,
    sources TEXT,
    source_count INTEGER,
    asn TEXT,
    country TEXT
)
"""

# 排序走这个部分索引(夜里建,下载时不排序;设计稿 6.2)
UNITS_INDEX_DDL: str = ("CREATE INDEX units_rank ON units"
                        "(source_count DESC, confidence DESC, ip) "
                        "WHERE verdict = 'malicious'")

# 自用声明(文件头两行;U3 页面上线时正本进 locale,这里是后端镜像)
SELF_USE_ZH = "仅限自用,不要再分发"
SELF_USE_EN = "personal use only — do not redistribute"

_TABLE_NAME_RE = re.compile(r"^units-(\d{4}-\d{2}-\d{2})\.db$")

# 请求值只许进 params,不许拼进 SQL 文本;写死在代码里的只有列名和固定子句
_ORDER_SQL = "source_count DESC, confidence DESC, ip"


# ── 路径 ──────────────────────────────────────────────────

def units_dir(data_dir=None) -> Path:
    """表目录;<数据目录>/blocklist-units。data_dir 调用时再解析,不在导入期定死。"""
    base = Path(data_dir) if data_dir is not None else _paths.data_dir()
    return base / UNITS_DIRNAME


def status_path(data_dir=None) -> Path:
    return units_dir(data_dir) / STATUS_NAME


def table_path(date, data_dir=None) -> Path:
    """date 形如 YYYY-MM-DD(文件名里的日期 = 扫描开始那一刻的 UTC 日期)。"""
    return units_dir(data_dir) / f"units-{date}.db"


# ── 表清单与状态文件 ──────────────────────────────────────

def list_tables(data_dir=None) -> list[str]:
    """目录里合规表名(units-YYYY-MM-DD.db)的日期,新的在前;没有目录回空。"""
    d = units_dir(data_dir)
    if not d.is_dir():
        return []
    dates = []
    for child in d.iterdir():
        m = _TABLE_NAME_RE.match(child.name)
        if m and child.is_file():
            dates.append(m.group(1))
    return sorted(dates, reverse=True)


def read_status(data_dir=None) -> dict:
    """读 status.json。缺文件 / JSON 坏 → available 假(坏件带 error);
    正常 → 原样并补 available: True。不缓存,每次请求现读(几 KB)。"""
    p = status_path(data_dir)
    if not p.exists():
        return {"schema": SCHEMA, "available": False}
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise ValueError("status.json is not a JSON object")
    except (json.JSONDecodeError, ValueError, OSError) as e:
        return {"schema": SCHEMA, "available": False,
                "error": f"status.json unreadable: {e}"}
    data["available"] = True
    return data


def write_status(data_dir, status) -> None:
    """原子写状态文件:暂存 + fsync + os.replace,顺序照 _lmdb._write_staged。"""
    d = units_dir(data_dir)
    d.mkdir(parents=True, exist_ok=True)
    _lmdb._write_staged(status_path(data_dir),
                        json.dumps(status, ensure_ascii=False) + "\n")


# ── 筛选条件 → 参数化 SQL ──────────────────────────────────

_LIKE_TMPL = "(';' || {col} || ';') LIKE ?"   # 两头补分号,免前缀误中(#2135 6.2)
_SET_COLS = {"classes", "sources"}


def _validate_filters(filters):
    """明显不对的值就地报 ValueError(U2 还会在路由层先核词表)。"""
    if not isinstance(filters, dict):
        raise ValueError("filters must be a dict")
    family = filters.get("family", "all")
    if family not in ("all", "4", "6"):
        raise ValueError(f"family must be all/4/6, got {family!r}")
    mc = filters.get("min_confidence", 0)
    if not isinstance(mc, int) or isinstance(mc, bool) or not 0 <= mc <= 100:
        raise ValueError(f"min_confidence must be int 0..100, got {mc!r}")
    ms = filters.get("min_sources", 1)
    if not isinstance(ms, int) or isinstance(ms, bool) or ms < 1:
        raise ValueError(f"min_sources must be int >= 1, got {ms!r}")
    for key in ("classes", "sources", "countries", "asns"):
        val = filters.get(key)
        if val is None:
            continue
        if not isinstance(val, (set, frozenset, list, tuple)) or \
                not all(isinstance(v, str) for v in val):
            raise ValueError(f"{key} must be a set of strings, got {val!r}")
    countries = filters.get("countries") or ()
    for c in countries:
        if not re.fullmatch(r"[A-Z]{2}", c):
            raise ValueError(f"country codes must be two uppercase letters, got {c!r}")
    for a in filters.get("asns") or () :
        if not a.isdigit():
            raise ValueError(f"asns must be digit strings, got {a!r}")
    if not isinstance(filters.get("include_cidr", True), bool):
        raise ValueError("include_cidr must be a bool")


def build_ip_query(filters):
    """筛选条件 → (where_sql, order_sql, params)。

    where_sql 不含 WHERE 关键字;请求值只出现在 params,SQL 文本里
    写死的只有列名和固定子句(#2135 评审要点 1)。
    """
    _validate_filters(filters)
    where = ["verdict = 'malicious'"]   # 固定:可疑行没有类别/来源,筛不了(Q4)
    params: list = []
    for key, col in (("classes", "classes"), ("sources", "sources")):
        vals = sorted(filters.get(key) or ())
        if vals:
            where.append("(" + " OR ".join(
                [_LIKE_TMPL.format(col=col)] * len(vals)) + ")")
            params.extend(f"%;{v};%" for v in vals)
    mc = filters.get("min_confidence", 0)
    if mc > 0:
        where.append("confidence >= ?")
        params.append(mc)
    ms = filters.get("min_sources", 1)
    if ms > 1:
        where.append("source_count >= ?")
        params.append(ms)
    for key, col in (("countries", "country"), ("asns", "asn")):
        vals = sorted(filters.get(key) or ())
        if vals:
            where.append(f"{col} IN ({','.join(['?'] * len(vals))})")
            params.extend(vals)
    family = filters.get("family", "all")
    if family == "4":
        where.append("is_v6 = 0")
    elif family == "6":
        where.append("is_v6 = 1")
    if not filters.get("include_cidr", True):
        where.append("is_cidr = 0")
    return " AND ".join(where), _ORDER_SQL, params


def open_table_ro(path):
    """只读方式打开一份 units 表(SQLite URI mode=ro,不会建 -wal/-shm 之外的文件)。"""
    return sqlite3.connect(f"file:{path}?mode=ro", uri=True)


def iter_ip_rows(path, filters, *, batch_rows=5000):
    """流式产出筛选后的行,每批 fetchmany(batch_rows),12 列元组顺序照
    UNITS_COLUMNS;内存里从不放整张表(设计稿 6.3)。"""
    where, order, params = build_ip_query(filters)
    conn = open_table_ro(path)
    try:
        cur = conn.execute(
            f"SELECT {', '.join(UNITS_COLUMNS)} FROM units "
            f"WHERE {where} ORDER BY {order}", params)
        while True:
            batch = cur.fetchmany(batch_rows)
            if not batch:
                return
            yield from batch
    finally:
        conn.close()


def result_source_names(path, filters):
    """同一组条件下出现过的源名(SELECT DISTINCT sources 拆分号取并集,
    排序;U2 拼文件头署名用)。"""
    where, _order, params = build_ip_query(filters)
    conn = open_table_ro(path)
    try:
        names: set[str] = set()
        for (packed,) in conn.execute(
                f"SELECT DISTINCT sources FROM units WHERE {where}", params):
            if packed:
                names.update(s for s in packed.split(";") if s)
        return sorted(names)
    finally:
        conn.close()
