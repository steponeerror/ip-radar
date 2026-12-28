"""U1a(#2135):`ipdb._units_export` 纯模块的契约测试。

钉什么(表驱动,一个用例只钉一件事):
- 表形状:UNITS_DDL 的 12 列名与顺序、部分索引 units_rank 被排序查询走到;
- 路径与状态:目录拼装、status.json 缺失/坏件/往返、表清单只认合规名;
- 筛选:每条条件一条用例,分号补齐防前缀误中,请求值只进 params 不进 SQL 文本;
- 流式:fetchmany 分批,不整表进内存;
- 文件头与署名:数据只从源登记表取,不写第二份静态表;
- 键遍历:按键型过滤、逐个产出;
- 导出互斥:同进程同时只允许一个进入。
"""
import json
import re
import sqlite3
from pathlib import Path

import pytest

from ipdb import _registry
from ipdb import _units_export as ue


# ── 夹具 ──────────────────────────────────────────────────

class _FakeSource:
    """登记表测试桩:只带 _units_export 读的声明面(照 test_db_loaded 的
    FakeSource 写法;registry_snapshot_restore 夹具自动还原)。"""

    def __init__(self, name, *, category="other", classification_type=None,
                 key_types=(), fields=(), attribution=None, data_license=None):
        self.name = name
        self.category = category
        self.classification_type = classification_type
        self.key_types = key_types
        self.fields = fields
        self.attribution = attribution
        self.data_license = data_license


DEFAULT_FILTERS = {
    "classes": None,
    "min_confidence": 0,
    "min_sources": 1,
    "sources": None,
    "countries": None,
    "asns": None,
    "family": "all",
    "include_cidr": True,
}


def _filters(**over):
    f = dict(DEFAULT_FILTERS)
    f.update(over)
    return f


def _make_table(tmp_path, rows):
    """按 UNITS_DDL 建一份真表文件,插 rows(12 列元组),建索引。"""
    path = tmp_path / "units-2026-12-28.db"
    conn = sqlite3.connect(path)
    conn.execute(ue.UNITS_DDL)
    conn.executemany(
        "INSERT INTO units VALUES (?,?,?,?,?,?,?,?,?,?,?,?)", rows)
    conn.execute(ue.UNITS_INDEX_DDL)
    conn.commit()
    conn.close()
    return path


# 行形状:ip, is_v6, is_cidr, last_seen, first_seen, verdict, confidence,
#        classes, sources, source_count, asn, country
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

SIX_ROWS = [ROW_SCANNER_CN, ROW_MALWARE_US, ROW_V6, ROW_CIDR,
            ROW_SUSPICIOUS, ROW_NOGEO]


# ── 1. 表形状 ─────────────────────────────────────────────

def test_units_ddl_columns_and_index(tmp_path):
    conn = sqlite3.connect(":memory:")
    conn.execute(ue.UNITS_DDL)
    cols = [r[1] for r in conn.execute("PRAGMA table_info(units)")]
    assert cols == list(ue.UNITS_COLUMNS)
    conn.execute(ue.UNITS_INDEX_DDL)
    plan = " ".join(str(r) for r in conn.execute(
        "EXPLAIN QUERY PLAN SELECT ip FROM units "
        "WHERE verdict = 'malicious' "
        "ORDER BY source_count DESC, confidence DESC, ip"))
    assert "units_rank" in plan


# ── 11. 状态读写 ──────────────────────────────────────────

def test_status_missing_bad_and_roundtrip(tmp_path):
    # 没有文件 → available 假
    st = ue.read_status(data_dir=tmp_path)
    assert st["available"] is False
    # 写坏 JSON → available 假且 error 有说明
    d = tmp_path / ue.UNITS_DIRNAME
    d.mkdir()
    (d / ue.STATUS_NAME).write_text("{not json", encoding="utf-8")
    st = ue.read_status(data_dir=tmp_path)
    assert st["available"] is False
    assert st.get("error")
    # write_status 再读 → 一致,目录里没有暂存残留
    ue.write_status(tmp_path, {"schema": ue.SCHEMA, "ok": True})
    st = ue.read_status(data_dir=tmp_path)
    assert st == {"schema": ue.SCHEMA, "ok": True, "available": True}
    assert not list(d.glob("*.new.*"))


# ── 12. 表清单 ────────────────────────────────────────────

def test_list_tables_only_valid_names_newest_first(tmp_path):
    d = tmp_path / ue.UNITS_DIRNAME
    d.mkdir()
    for name in ("units-2026-12-25.db", "units-2026-12-27.db",
                 "units-2026-12-26.db", "units-x.db", "foo.db"):
        (d / name).write_bytes(b"")
    assert ue.list_tables(data_dir=tmp_path) == \
        ["2026-12-27", "2026-12-26", "2026-12-25"]


def test_list_tables_missing_dir_empty(tmp_path):
    assert ue.list_tables(data_dir=tmp_path) == []
