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
    assert cols == ["ip", "is_v6", "is_cidr", "last_seen", "first_seen",
                   "verdict", "confidence", "classes", "sources",
                   "source_count", "asn", "country"]   # 字面量钉列名与顺序
    assert tuple(cols) == tuple(ue.UNITS_COLUMNS)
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


def test_read_status_preserves_available_false_from_failure_round(tmp_path):
    """失败夜编排器写的 available=false 不得被读方翻成 true(F1)。"""
    d = tmp_path / ue.UNITS_DIRNAME
    d.mkdir()
    (d / ue.STATUS_NAME).write_text(json.dumps(
        {"schema": ue.SCHEMA, "available": False, "table": None,
         "error": "staging failed"}),
        encoding="utf-8")
    st = ue.read_status(data_dir=tmp_path)
    assert st["available"] is False
    assert st["table"] is None
    assert st["error"] == "staging failed"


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


def test_source_filter_underscore_is_literal_not_wildcard(tmp_path):
    # sources 列是分号包的串;不转义时 _ 是单字符通配,al_pha 会命中 alXpha
    row_a = ("5.5.5.5", 0, 0, "d1", "d0", "malicious", 50,
             "scanner", "al_pha", 1, "64512", "CN")
    row_x = ("6.6.6.6", 0, 0, "d1", "d0", "malicious", 50,
             "scanner", "alXpha", 1, "64512", "CN")
    path = _make_table(tmp_path, [row_a, row_x])
    hit = list(ue.iter_ip_rows(path, _filters(sources={"al_pha"})))
    assert [r[0] for r in hit] == ["5.5.5.5"]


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
    # 每次都按 2 行去取(所以记下的都是 2):三次带数据(2、2、1 行),
    # 第四次取回空批,生成器才知道停下
    assert calls == [2, 2, 2, 2]


# ── 7. 文件头 + csv 补齐 ─────────────────────────────────────

def test_header_lines_scan_window_optional():
    base = dict(kind="ips", table_date="2026-12-28",
                generated_at="g", filters_text="", names=[])
    # 不传 → 没有 scan_window 行(向后兼容)
    assert not any(ln.startswith("scan_window:")
                   for ln in ue.header_lines(**base))
    lines = ue.header_lines(**base, scan_window=("2026-12-28T01:00:00Z",
                                                 "2026-12-28T02:30:00Z"))
    i_table = lines.index("table_date: 2026-12-28")
    assert lines[i_table + 1] == \
        "scan_window: 2026-12-28T01:00:00Z .. 2026-12-28T02:30:00Z"


def test_header_lines_and_csv_header_rows():
    lines = ue.header_lines(kind="ips", table_date="2026-12-28",
                            generated_at="2026-12-28T13:00:00Z",
                            filters_text="family=4, classes=scanner",
                            names=[])
    assert any("2026-12-28" in ln for ln in lines)
    assert any("2026-12-28T13:00:00Z" in ln for ln in lines)
    assert any("family=4" in ln for ln in lines)
    assert ue.SELF_USE_ZH in lines
    assert ue.SELF_USE_EN in lines
    rows = ue.csv_header_rows(lines)
    assert len(rows) == len(lines)
    assert all(len(r) == 12 for r in rows)
    assert [r[0] for r in rows] == lines
    assert all(all(c == "" for c in r[1:]) for r in rows)


def test_header_lines_includes_source_segments():
    _registry.install_sources([_FakeSource(
        "alpha", category="threat", classification_type="scanner",
        attribution={"name": "Alpha Lists", "url": "https://alpha.example",
                     "text": "check license before use"},
        data_license="CC-BY-4.0")])
    lines = ue.header_lines(kind="ips", table_date="2026-12-28",
                            generated_at="g", filters_text="f",
                            names=["alpha", "ghost"])
    assert "Source: Alpha Lists" in lines
    assert "https://alpha.example" in lines
    assert "License: CC-BY-4.0" in lines
    assert "check license before use" in lines
    assert "Source: ghost (no attribution recorded for this source)" in lines


def test_header_lines_includes_license_note():
    # 源自己写的限制句(如仅限非商用)要原样进文件头,紧跟署名串(#2135 U1a 评审 F2)
    _registry.install_sources([_FakeSource(
        "alpha", attribution={"name": "Alpha Lists", "url": "https://alpha.example",
                              "text": "check license before use",
                              "license_note": "non-commercial use only"})])
    lines = ue.header_lines(kind="ips", table_date="d", generated_at="g",
                            filters_text="f", names=["alpha"])
    i = lines.index("check license before use")
    assert lines[i + 1] == "non-commercial use only"


# ── 8. 署名条目形状 ─────────────────────────────────────

def test_attribution_entries_shapes():
    _registry.install_sources([
        _FakeSource("full", attribution={"name": "N", "url": "U",
                                          "text": "T"},
                    data_license="CC-BY-4.0"),
        _FakeSource("bare"),
    ])
    entries = ue.attribution_entries(["full", "bare", "ghost"])
    assert [e["source"] for e in entries] == ["full", "bare", "ghost"]
    full = entries[0]
    assert full == {"source": "full", "name": "N", "url": "U",
                    "data_license": "CC-BY-4.0", "text": "T",
                    "license_note": None}
    for e in entries[1:]:
        assert e["name"].endswith("(no attribution recorded for this source)")
        assert e["url"] is None and e["data_license"] is None \
            and e["text"] is None and e["license_note"] is None


# ── 9. 键型分类 ─────────────────────────────────────────

def test_classify_key_examples():
    assert ue.classify_key("http://a.example/x") == "url"
    assert ue.classify_key("https://a.example") == "url"
    assert ue.classify_key("sha256:" + "a" * 64) == "hash"
    assert ue.classify_key("md5:" + "b" * 32) == "hash"
    assert ue.classify_key("a.example") == "domain"
    assert ue.classify_key("xn--fiqs8s.example") == "domain"
    assert ue.classify_key("sub.a.example") == "domain"


# ── 10. 键清单遍历 ─────────────────────────────────────

class _Ev:
    """证据同构最小桩(照 test_strkeys 的写法)。"""

    def __init__(self, d):
        self._d = d

    def to_dict(self):
        return dict(self._d)


def test_iter_keys_filters_by_key_type_and_is_generator(tmp_path):
    from ipdb import _strkeys

    class _FakeKeySrc:
        name = "keysrc"
        filename = "keysrc.csv"
        has_keys = True

        def __init__(self, data_dir, rows=()):
            self._data_dir = Path(data_dir)
            self._path = self._data_dir / self.filename
            self._path.write_text("1.2.3.4\n")
            self.rows = list(rows)

        def _data_files(self):
            return [self._path]

        def harvest_keys(self):
            yield from self.rows

    src = _FakeKeySrc(tmp_path, [
        ("evil.example", _Ev({"verdict": "malicious"})),
        ("https://a.example/x", _Ev({"verdict": "malicious"})),
    ])
    staged = _strkeys.stage_keys(src)
    staged.commit()
    src.keys_base = _strkeys.keys_base(src)
    _registry.install_sources([src])

    gen = ue.iter_keys("domain", ["keysrc"])
    assert hasattr(gen, "__next__")            # 生成器:不先攒数据
    assert list(gen) == ["evil.example"]       # 只出域名键
    assert list(ue.iter_keys("url", ["keysrc"])) == ["https://a.example/x"]


# ── 13. 源名单函数 ─────────────────────────────────────

def test_source_name_functions_respect_category_and_private():
    _registry.install_sources([
        _FakeSource("threat_a", category="threat",
                    classification_type="c2-server",
                    key_types=("domain", "url"), fields=("indicator",)),
        _FakeSource("geo_a", category="geo_asn", fields=("asn",
                                                          "country_code")),
        _FakeSource("priv_a", category="threat",
                    classification_type="scanner",
                    key_types=("domain",), fields=("indicator",)),
    ])
    _registry.set_private_names({"priv_a"})
    assert ue.valid_classes() == ["c2-server"]      # 私源的类别不进
    assert ue.threat_source_names() == ["threat_a"]
    assert ue.key_source_names("domain") == ["threat_a"]
    assert ue.key_source_names("hash") == []
    assert ue.geo_source_names() == ["geo_a"]


# ── 14. 导出互斥 ─────────────────────────────────────

def test_export_slot_is_exclusive():
    with ue.export_slot():
        with pytest.raises(ue.ExportBusy):
            with ue.export_slot():
                pass
    with ue.export_slot():       # 退出后可再进
        pass
    assert isinstance(ue.ExportBusy("x"), RuntimeError)
