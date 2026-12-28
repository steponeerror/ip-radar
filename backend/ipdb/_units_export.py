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
