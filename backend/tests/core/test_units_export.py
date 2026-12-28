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


# ── 2. 缺省查询 ───────────────────────────────────────────

def test_build_ip_query_defaults():
    where, order, params = ue.build_ip_query(_filters())
    assert "verdict = 'malicious'" in where
    assert order == "source_count DESC, confidence DESC, ip"
    assert "is_cidr" not in where      # include_cidr 缺省真 → 不加网段条件
    assert "LIKE" not in where         # 没选类别/来源 → 不加 LIKE
    assert params == []


# ── 3. 分号补齐防前缀误中 ─────────────────────────────────

def test_class_filter_requires_full_segment_match(tmp_path):
    path = _make_table(tmp_path, [ROW_MALWARE_US])   # classes='malware-distribution'
    hit = list(ue.iter_ip_rows(path, _filters(classes={"malware-distribution"})))
    miss = list(ue.iter_ip_rows(path, _filters(classes={"malware"})))
    assert [r[0] for r in hit] == ["2.2.2.2"]
    assert miss == []                 # 裸 LIKE '%malware%' 会误中这条


# ── 4. 逐条件一条 ─────────────────────────────────────────

def test_each_filter_condition_hits_expected_rows(tmp_path):
    path = _make_table(tmp_path, SIX_ROWS)

    def ips(**over):
        return {r[0] for r in ue.iter_ip_rows(path, _filters(**over))}

    assert ips(min_confidence=80) == {"2.2.2.2"}
    assert ips(min_sources=2) == {"2.2.2.2", "2001:db8::1", "10.0.0.0/24"}
    assert ips(sources={"beta"}) == {"2.2.2.2", "2001:db8::1"}
    assert ips(countries={"US"}) == {"2.2.2.2"}
    assert ips(asns={"64513"}) == {"2.2.2.2"}
    assert ips(family="6") == {"2001:db8::1"}
    full = ips()
    assert "10.0.0.0/24" in full
    assert "10.0.0.0/24" not in ips(include_cidr=False)
    assert "3.3.3.3" not in full       # 可疑行永远不进(固定 verdict 条件)


# ── 5. 注入:请求值只进 params ────────────────────────────

def test_filter_values_never_reach_sql_text(tmp_path):
    evil = "x'); DROP TABLE units;--"
    path = _make_table(tmp_path, SIX_ROWS)
    where, _order, params = ue.build_ip_query(_filters(classes={evil}))
    assert "DROP" not in where
    assert any(evil in p for p in params)   # 值只进 params(LIKE 模式外围补 %)
    # 真库上照常执行,表还在
    assert len(list(ue.iter_ip_rows(path, _filters(classes={evil})))) == 0
    conn = ue.open_table_ro(path)
    assert conn.execute("SELECT COUNT(*) FROM units").fetchone()[0] == 6
    conn.close()


# ── 6. 流式分批 ───────────────────────────────────────────

def test_iter_ip_rows_fetches_in_batches(tmp_path, monkeypatch):
    calls = []

    class _FakeCursor:
        def __init__(self, rows):
            self._rows = rows
            self._pos = 0

        def fetchmany(self, n):
            calls.append(n)
            batch = self._rows[self._pos:self._pos + n]
            self._pos += len(batch)
            return batch

    class _FakeConn:
        def __init__(self, rows):
            self._rows = rows

        def execute(self, sql, params=()):
            return _FakeCursor(self._rows)

        def close(self):
            pass

    rows = [(f"10.0.0.{i}", 0, 0, "d", "d", "malicious", 50,
             "scanner", "a", 1, None, None) for i in range(5)]
    monkeypatch.setattr(ue, "open_table_ro",
                        lambda p: _FakeConn(rows))
    out = list(ue.iter_ip_rows(Path("/unused"), _filters(), batch_rows=2))
    assert len(out) == 5
    # 每次取的批不超 2;三次带数据,末次空批告诉生成器停下
    assert calls == [2, 2, 2, 2]
    assert max(calls) <= 2
    assert out[-1][0] == "10.0.0.4"
