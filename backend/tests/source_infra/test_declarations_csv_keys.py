"""#1859 票 B:csv 里有一列(或几列)是键。

钉什么(task-1859 §4.2 / §6 票 B):
- T-B1 csv.keys 十二种写错各报一行(文案互不相同、能看出是哪条规则);
- T-B2 ip_column 可省(有 keys 时),两者都没有仍报老的那句;
- T-B3 混合夹具建库:证据索引 4 / IP 库 2 / keys_status counts / key_types 顺序;
- T-B4 query_key / query 逐字段;
- T-B5 纯键 csv:ip_rows False、IP 库 0、第二轮零键抛错 ptr 不动;
- T-B6 走查日志(keyed 三行 + IP-only 三行逐字不变)+ 错误页拒落盘;
- T-B7 键行不进 IP 腿(陷阱夹具:alt 列里的像 IP 值不得成幽灵 IP 行);
- T-B8 上游改表头 → harvest 抛 RuntimeError、ptr 不动;
- T-B9 样例对拍(键行缺 / _key 没归一 / 覆盖检查按两类行合算);
- T-B10 IP-only 的 parse_row 逐行返回值与改前常量相等;
- T-B11 收割日志 + 明细 WARNING 上限;
- T-B12 匿名接口拿不到私源证据(纯键 csv)。

全部 fake/tmp,零网络。
"""
from __future__ import annotations

import csv as _csv
import logging
from pathlib import Path

import pytest
import yaml

from ipdb import _declarations as decl
from ipdb import _registry
from ipdb._sources._base import CsvSource
from ipdb._sources._lmdb import count_path, read_ptr
from ipdb._strkeys import keys_base, rebuild_with_keys

# ── 夹具(task-1859 §4.2:混合型 = 既有 IP 行也有键行)───────────────

MIXED_CSV = """\
name: decl_sample_csv_keys
url: https://example.com/feed.csv
filename: decl_sample_csv_keys.csv
stale_days: 2
category: threat
reliability: 0.60
provenance_tier: B
publisher: decl_sample_csv_keys
attribution:
  name: Example Feeds
  url: https://example.com/feeds
data_license: MIT
fields: ["is_malicious"]
classification_type: blacklist
verdict: malicious
key_types: [domain, url, hash]
parser: csv
csv:
  header: true
  ip_column: ip
  keys:
    column: ioc
    type_column: ioc_type
    type_values: {domain: domain, url: url, md5: hash, sha256: hash}
  columns:
    last_seen: last_seen
  empty_values: ["", "N/A"]
sample:
  input: |
    ip,ioc,ioc_type,last_seen
    198.51.100.7,evil.example.com,domain,2026-12-01
    ,http://evil.example.com/a.exe,url,2026-12-01
    ,aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa,md5,2026-12-02
    203.0.113.9,not-a-hash,sha256,N/A
    ,evil2.example.com,who-knows,2026-12-02
    ,,,2026-12-02
    ,cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc,md5,2026-12-03
  expect:
    - _ip: 198.51.100.7
      classification_type: blacklist
      verdict: malicious
      last_seen: "2026-12-01"
      extra: {ioc: evil.example.com, ioc_type: domain}
    - _key: evil.example.com
      classification_type: blacklist
      verdict: malicious
      last_seen: "2026-12-01"
      extra: {ioc: evil.example.com, ioc_type: domain}
    - _key: http://evil.example.com/a.exe
      classification_type: blacklist
      verdict: malicious
      last_seen: "2026-12-01"
      extra: {ioc: http://evil.example.com/a.exe, ioc_type: url}
    - _key: md5:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
      classification_type: blacklist
      verdict: malicious
      last_seen: "2026-12-02"
      extra: {ioc: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa, ioc_type: md5}
    - _ip: 203.0.113.9
      classification_type: blacklist
      verdict: malicious
      extra: {ioc: not-a-hash, ioc_type: sha256}
    - _key: sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc
      classification_type: blacklist
      verdict: malicious
      last_seen: "2026-12-03"
      extra: {ioc: cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc,
              ioc_type: md5}
"""

# 纯键 csv(task-1859 §4.2「再备一份」/ 附录 C.1 第三份,无 ip_column)
HASH_CSV = """\
name: decl_sample_hash_csv
url: https://example.com/hashes.csv
filename: decl_sample_hash_csv.csv
stale_days: 1
category: threat
reliability: 0.55
provenance_tier: C
publisher: decl_sample_hash_csv
attribution:
  name: Example Lists
  url: https://example.com/about
data_license: CC-BY-4.0
fields: ["is_malicious"]
classification_type: blacklist
verdict: malicious
key_types: [hash]
parser: csv
csv:
  header: true
  keys: {column: ioc, type: hash}
  columns:
    first_seen: first_seen
sample:
  input: |
    ioc,first_seen
    AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA,2026-12-01
    cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc,2026-12-02
    not-a-hash,2026-12-02
  expect:
    - _key: md5:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
      classification_type: blacklist
      verdict: malicious
      first_seen: "2026-12-01"
      extra: {ioc: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA}
    - _key: sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc
      classification_type: blacklist
      verdict: malicious
      first_seen: "2026-12-02"
      extra: {ioc: cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc}
"""

# IP-only 夹具(T-B6 / T-B10:老行为一字不变;日志与逐行返回值是
# 改前在未改动树上亲测抄下的常量,见 work-log-1859)
IP_ONLY_CSV = """\
name: decl_ip_only_csv
url: https://example.com/feed.csv
filename: decl_ip_only_csv.csv
stale_days: 1
category: threat
reliability: 0.55
provenance_tier: C
publisher: decl_ip_only_csv
attribution:
  name: Example Feeds
  url: https://example.com/feeds
data_license: MIT
fields: ["is_malicious"]
classification_type: blacklist
verdict: malicious
parser: csv
csv:
  header: true
  ip_column: ip
  columns:
    last_seen: last_seen
  empty_values: ["", "N/A"]
sample:
  input: |
    ip,ioc,last_seen
    198.51.100.7,evil.example.com,2026-12-01
    203.0.113.9,not-a-hash,N/A
    not-an-ip,x,2026-12-02
    ,empty-ip,2026-12-03
    198.51.100.8,low-confidence,2026-12-04
  expect:
    - _ip: 198.51.100.7
      classification_type: blacklist
      verdict: malicious
      last_seen: "2026-12-01"
      extra: {ioc: evil.example.com}
    - _ip: 203.0.113.9
      classification_type: blacklist
      verdict: malicious
      extra: {ioc: not-a-hash}
    - _ip: 198.51.100.8
      classification_type: blacklist
      verdict: malicious
      last_seen: "2026-12-04"
      extra: {ioc: low-confidence}
"""

IP_ONLY_DATA = (
    "ip,ioc,last_seen\n198.51.100.7,evil.example.com,2026-12-01\n"
    "203.0.113.9,not-a-hash,N/A\nnot-an-ip,x,2026-12-02\n"
    ",empty-ip,2026-12-03\n198.51.100.8,low-confidence,2026-12-04\n")

# T-B10:改前(parse_row 未抽 map_row 时)对同一份数据逐行喂的返回值,
# 2026-12-24 在未改动树上亲测抄下。
IP_ONLY_PARSE_ROW_BASELINE = [
    {'_ip': '198.51.100.7', 'classification_type': 'blacklist',
     'verdict': 'malicious', 'last_seen': '2026-12-01',
     'extra': {'ioc': 'evil.example.com'}},
    {'_ip': '203.0.113.9', 'classification_type': 'blacklist',
     'verdict': 'malicious', 'extra': {'ioc': 'not-a-hash'}},
    {'_ip': 'not-an-ip', 'classification_type': 'blacklist',
     'verdict': 'malicious', 'last_seen': '2026-12-02',
     'extra': {'ioc': 'x'}},
    None,
    {'_ip': '198.51.100.8', 'classification_type': 'blacklist',
     'verdict': 'malicious', 'last_seen': '2026-12-04',
     'extra': {'ioc': 'low-confidence'}},
]

# T-B6:IP-only 的三行走查日志,改前逐字抄下。
IP_ONLY_WALK_LOGS = [
    "declared csv rows: source=decl_ip_only_csv kept=3 dropped=2 "
    "field_omitted=1",
    "declared csv drops: source=decl_ip_only_csv ip_empty=1 ip_bad=1 min=0",
    "declared csv omissions: source=decl_ip_only_csv last_seen=1/convert=0",
]

TIERS = frozenset({0.55, 0.60})
NAMES = frozenset({"ipsum"})
FILENAMES = frozenset({"ipsum.txt"})


def _write(tmp_path: Path, text: str, name="decl.yaml") -> Path:
    p = tmp_path / name
    p.write_text(text, encoding="utf-8")
    return p


def _validate(tmp_path: Path, text: str):
    p = _write(tmp_path, text)
    return decl.validate_declaration(
        yaml.safe_load(text), p, known_names=NAMES,
        known_filenames=FILENAMES, reliability_tiers=TIERS, text=text), p


def _compile_valid(text: str, path: Path, declared_in="repo"):
    return decl._compile(yaml.safe_load(text), declared_in, path)


def _knot(text: str) -> str:
    """把混合夹具改回 IP-only(去 key_types 与 keys 小节)。"""
    out = text.replace("key_types: [domain, url, hash]\n", "")
    out = out.replace(
        "  keys:\n    column: ioc\n    type_column: ioc_type\n"
        "    type_values: {domain: domain, url: url, md5: hash, "
        "sha256: hash}\n", "")
    return out


def _mixed_rows() -> list[list[str]]:
    lines = MIXED_CSV.split("sample:")[1].split("input: |")[1]
    data = lines.split("expect:")[0].strip("\n")
    return list(_csv.reader(data.splitlines()))


# ── T-B1:csv.keys 十二种写错各报一行 ───────────────────────────────

def _keys_decl(**repl) -> str:
    text = MIXED_CSV
    for old, new in repl.items():
        old = old.replace("__", " ")
        text = text.replace(old, new)
    return text


def test_csv_keys_red_cases_distinct_messages(tmp_path):
    base_keys = ("  keys:\n    column: ioc\n    type_column: ioc_type\n"
                 "    type_values: {domain: domain, url: url, md5: hash, "
                 "sha256: hash}\n")
    cases = {
        "缺 column": (MIXED_CSV.replace(base_keys,
                     "  keys:\n    type: hash\n"), "必填字段缺失"),
        "column 不在表头": (MIXED_CSV.replace("column: ioc",
                           "column: indicator"), "不在表头"),
        "type 与 type_column 同写": (MIXED_CSV.replace(base_keys,
                                    "  keys:\n    column: ioc\n"
                                    "    type: domain\n"
                                    "    type_column: ioc_type\n"
                                    "    type_values: {domain: domain}\n"),
                                    "二选一"),
        "两者都不写": (MIXED_CSV.replace(base_keys,
                      "  keys:\n    column: ioc\n"), "二选一"),
        "type 越界": (MIXED_CSV.replace(base_keys,
                      "  keys: {column: ioc, type: md5}\n"),
                      "domain/url/hash"),
        "type_values 为空": (MIXED_CSV.replace(base_keys,
                            "  keys:\n    column: ioc\n"
                            "    type_column: ioc_type\n"
                            "    type_values: {}\n"), "非空"),
        "type_values 值越界": (MIXED_CSV.replace(base_keys,
                              "  keys:\n    column: ioc\n"
                              "    type_column: ioc_type\n"
                              "    type_values: {md5: md5}\n"),
                              "domain/url/hash"),
        "keys.column == ip_column": (MIXED_CSV.replace("column: ioc\n",
                                     "column: ip\n"), "同一列"),
        "type_column == ip_column": (MIXED_CSV.replace(
            "type_column: ioc_type", "type_column: ip"), "同一列"),
        "key_types 少一类": (MIXED_CSV.replace(
            "key_types: [domain, url, hash]", "key_types: [domain, url]"),
            "不一致"),
        "key_types 多一类": (MIXED_CSV.replace(base_keys,
                            "  keys:\n    column: ioc\n"
                            "    type_column: ioc_type\n"
                            "    type_values: {domain: domain, url: url}\n"),
                            "不一致"),   # keys 只产 domain/url,key_types 多带 hash(原用例命中越界,规则没钉到,#1859 评审 P2-4)
        "未知子键": (MIXED_CSV.replace(base_keys,
                    "  keys:\n    column: ioc\n    type: hash\n"
                    "    algo: md5\n"), "未知 keys 子键"),
    }
    seen: set[str] = set()
    for label, (text, frag) in cases.items():
        errs, _p = _validate(tmp_path, text)
        hits = [e["reason"] for e in errs if frag in e["reason"]]
        assert hits, f"{label}: 预期含 {frag!r} 的错误,拿到 {errs}"
        seen.add(hits[0])
    assert len(seen) == len(cases), "十二种写错的文案必须互不相同"


def test_csv_keys_weird_shapes_report_not_raise(tmp_path):
    """#1859 评审 P1-1:怪写法要报 ERR,不能抛 TypeError——
    _scan_data_yaml 不包异常,数据目录里别人的一份文件就能把启动炸掉。"""
    base_keys = ("  keys:\n    column: ioc\n    type_column: ioc_type\n"
                 "    type_values: {domain: domain, url: url, md5: hash, "
                 "sha256: hash}\n")
    cases = {
        "type_values 值是列表": (MIXED_CSV.replace(base_keys,
                                "  keys:\n    column: ioc\n"
                                "    type_column: ioc_type\n"
                                "    type_values: {domain: domain, url: [url]}\n")),
        "type_values 值混型": (MIXED_CSV.replace(base_keys,
                              "  keys:\n    column: ioc\n"
                              "    type_column: ioc_type\n"
                              "    type_values: {a: 1, b: nope}\n")),
        "key_types 混型": (MIXED_CSV.replace(
                          "key_types: [domain, url, hash]",
                          "key_types: [domain, 1]")),
        "ip_column 显式 null 配 keys": (MIXED_CSV.replace(
                                      "  ip_column: ip\n",
                                      "  ip_column: null\n")),
    }
    for label, text in cases.items():
        errs, _p = _validate(tmp_path, text)   # 抛 TypeError = 红
        assert errs, f"{label}: 预期报错,拿到 errs=[]"


def test_key_types_csv_without_keys_section_rejected(tmp_path):
    """票 A 的临时报错换成的真规则:csv 带 key_types 没写 keys 小节 = ERR
    (#1859 评审 P2-4:原用例名字说拒绝、断言却是 errs==[],空转)。"""
    text = _knot(MIXED_CSV).replace(
        "parser: csv", "key_types: [domain]\nparser: csv")
    errs, _p = _validate(tmp_path, text)
    assert any("csv.keys 小节" in e["reason"] for e in errs), errs


# ── T-B2:ip_column 可省 ────────────────────────────────────────────

def test_ip_column_optional_with_keys(tmp_path):
    errs, _p = _validate(tmp_path, HASH_CSV)
    assert errs == [], errs


def test_ip_column_still_required_without_keys(tmp_path):
    text = _knot(MIXED_CSV).replace("  ip_column: ip\n", "")
    errs, _p = _validate(tmp_path, text)
    assert any("csv.ip_column" in e["reason"] and "必填" in e["reason"]
               for e in errs), errs


# ── 建库 helper ────────────────────────────────────────────────────

def _build_mixed(tmp_path: Path):
    errs, p = _validate(tmp_path, MIXED_CSV)
    assert errs == [], errs
    cls = _compile_valid(MIXED_CSV, p)
    assert issubclass(cls, CsvSource)
    inst = cls(data_dir=tmp_path)
    data = tmp_path / "decl_sample_csv_keys.csv"
    data.write_text(MIXED_CSV.split("input: |")[1].split("  expect:")[0]
                    .replace("    ", "").strip("\n") + "\n")
    rebuild_with_keys(inst)
    return cls, inst, None


# ── T-B3:混合夹具建库 ──────────────────────────────────────────────

def test_mixed_fixture_build_counts(tmp_path):
    cls, inst, _rc = _build_mixed(tmp_path)
    assert cls.has_keys is True
    assert cls.key_types == ("domain", "url", "hash")
    assert cls.ip_rows is True
    assert count_path(keys_base(inst)).read_text().strip() == "4"
    assert count_path(inst._lmdb_base).read_text().strip() == "2"
    from ipdb._strkeys import keys_status
    st = keys_status(inst)
    counts = st["counts"]
    assert counts.get("domain") == 1 and counts.get("url") == 1 \
        and counts.get("hash") == 2, counts


# ── T-B4:查询逐字段 ────────────────────────────────────────────────

def test_mixed_fixture_query_key_field_by_field(tmp_path):
    _cls, inst, _rc = _build_mixed(tmp_path)
    doc = yaml.safe_load(MIXED_CSV)
    for e in doc["sample"]["expect"]:
        if "_key" in e:
            want = {k: v for k, v in e.items() if k != "_key"}
            rows = inst.query_key(e["_key"])
            assert len(rows) == 1, (e["_key"], rows)
            assert rows[0] == want, e["_key"]
        else:
            want = {k: v for k, v in e.items() if k != "_ip"}
            assert want in inst.query(e["_ip"]), e["_ip"]


# ── T-B5:纯键 csv ─────────────────────────────────────────────────

def _build_hash(tmp_path: Path, second_round_data: str | None = None):
    errs, p = _validate(tmp_path, HASH_CSV)
    assert errs == [], errs
    cls = _compile_valid(HASH_CSV, p)
    assert cls.ip_rows is False
    inst = cls(data_dir=tmp_path)
    data = tmp_path / "decl_sample_hash_csv.csv"
    data.write_text(HASH_CSV.split("input: |")[1].split("  expect:")[0]
                    .replace("    ", "").strip("\n") + "\n")
    rebuild_with_keys(inst)
    ptr_before = (read_ptr(keys_base(inst)),
                  read_ptr(inst._lmdb_base) if
                  count_path(inst._lmdb_base).exists() else None)
    if second_round_data is not None:
        data.write_text(second_round_data)
        rebuild_with_keys(inst)   # 调用方期待 RuntimeError
    return inst, ptr_before


def test_pure_key_csv_build_and_zero_key_second_round(tmp_path):
    inst, _ptr = _build_hash(tmp_path)
    assert count_path(keys_base(inst)).read_text().strip() == "2"
    ipc = count_path(inst._lmdb_base)
    assert not ipc.exists() or ipc.read_text().strip() == "0"
    kb, ib = read_ptr(keys_base(inst)), read_ptr(inst._lmdb_base) \
        if count_path(inst._lmdb_base).exists() else None
    with pytest.raises(RuntimeError):
        _build_hash_second_zero(inst, "ioc,first_seen\nnothing,2026-12-01\n")
    assert read_ptr(keys_base(inst)) == kb
    assert read_ptr(inst._lmdb_base) == ib


def _build_hash_second_zero(inst, data: str):
    inst._path.write_text(data)
    rebuild_with_keys(inst)


# ── T-B6:走查日志 ──────────────────────────────────────────────────

def test_keyed_walk_logs(tmp_path, caplog):
    _cls, inst, _rc = _build_mixed(tmp_path)
    caplog.set_level(logging.INFO, logger="ipdb._declarations")
    raw = MIXED_CSV.split("input: |")[1].split("  expect:")[0] \
        .replace("    ", "").strip("\n") + "\n"
    inst.parse_raw(raw.encode())
    msgs = [r.getMessage() for r in caplog.records
            if r.levelno == logging.INFO]
    rows_line = next(m for m in msgs if m.startswith("declared csv rows:"))
    assert ("kept=2" in rows_line and "key_rows=4" in rows_line
            and "dropped=2" in rows_line), rows_line
    drops_line = next(m for m in msgs if m.startswith("declared csv drops:"))
    assert ("row_empty=1" in drops_line and "ip_bad=0" in drops_line
            and "key_bad=1" in drops_line
            and "key_type_unknown=1" in drops_line
            and "min=0" in drops_line), drops_line


def test_keyed_error_page_rejected_old_file_untouched(tmp_path):
    _cls, inst, _rc = _build_mixed(tmp_path)
    old = inst._path.read_bytes()
    with pytest.raises(RuntimeError):
        inst.parse_raw(b"<html>403</html>\n")
    assert inst._path.read_bytes() == old


def test_pure_key_error_page_rejected(tmp_path):
    inst, _ptr = _build_hash(tmp_path)
    old = inst._path.read_bytes()
    with pytest.raises(RuntimeError):
        inst.parse_raw(b"<html>403</html>\n")
    assert inst._path.read_bytes() == old
    # 全是键行(kept=0、key_rows=2)不是错误页:照常落盘(M2 变异钉子:
    # 「只看 kept 才拒绝」会把整份纯键文件拒掉)。
    inst.parse_raw(
        b"ioc,first_seen\nAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA,2026-12-01\n")


def test_ip_only_walk_logs_byte_identical(tmp_path, caplog):
    errs, p = _validate(tmp_path, IP_ONLY_CSV)
    assert errs == [], errs
    cls = _compile_valid(IP_ONLY_CSV, p)
    inst = cls(data_dir=tmp_path)
    caplog.set_level(logging.INFO, logger="ipdb._declarations")
    inst.parse_raw(IP_ONLY_DATA.encode())
    msgs = [r.getMessage() for r in caplog.records
            if r.levelno == logging.INFO]
    for want in IP_ONLY_WALK_LOGS:
        assert want in msgs, (want, msgs)


# ── T-B7:键行不进 IP 腿(陷阱夹具)─────────────────────────────────

def test_key_rows_never_enter_ip_leg(tmp_path):
    """陷阱夹具(task-1859 §6 T-B7):ip_column 是第 2 列、第 1 列
    (alt)里有像 IP 的值;键行不得把第 0 列当 IP 记进 IP 库。"""
    head = MIXED_CSV.split("sample:")[0].replace(
        "key_types: [domain, url, hash]\n", "key_types: [domain]\n")
    head = head.replace(
        "  keys:\n    column: ioc\n    type_column: ioc_type\n"
        "    type_values: {domain: domain, url: url, md5: hash, "
        "sha256: hash}\n",
        "  keys:\n    column: ioc\n    type: domain\n")
    head = head.replace("  columns:\n    last_seen: last_seen\n", "")
    head = head.replace("filename: decl_sample_csv_keys.csv",
                        "filename: decl_trap_csv_keys.csv")
    head = head.replace("name: decl_sample_csv_keys",
                        "name: decl_trap_csv_keys")
    head = head.replace("url: https://example.com/feed.csv",
                        "url: https://example.com/trap.csv")
    text = head + """sample:
  input: |
    alt,ip,ioc,ioc_type
    , ,evil.example.com,domain
    10.0.0.1,,evil2.example.com,domain
  expect:
    - _key: evil.example.com
      classification_type: blacklist
      verdict: malicious
      extra: {ioc: evil.example.com, ioc_type: domain}
    - _key: evil2.example.com
      classification_type: blacklist
      verdict: malicious
      extra: {alt: "10.0.0.1", ioc: evil2.example.com, ioc_type: domain}
"""
    errs, p = _validate(tmp_path, text)
    assert errs == [], errs
    cls = _compile_valid(text, p)
    inst = cls(data_dir=tmp_path)
    inst._path.write_text(
        "alt,ip,ioc,ioc_type\n"
        ", ,evil.example.com,domain\n"
        "10.0.0.1,,evil2.example.com,domain\n")
    rebuild_with_keys(inst)
    # 两行都是键行(第 2 行 ioc=evil2.example.com 也是合法键);第 1 列
    # 的 10.0.0.1 不得成幽灵 IP 行。
    assert count_path(keys_base(inst)).read_text().strip() == "2"
    ipc = count_path(inst._lmdb_base)
    ip_count = int(ipc.read_text().strip()) if ipc.exists() else 0
    assert ip_count == 0
    assert not list(inst.query("10.0.0.1"))
    # 样例对拍也要过(#1859 评审 P2-5:夹具两行都产键,expect 原来只有
    # 一条,走真实 --validate 会报样例不符):_build_decl 的对拍用
    # _sample_errors 同一把尺。
    assert decl._sample_errors(yaml.safe_load(text), p, cls) == []


# ── T-B8:上游改表头 ────────────────────────────────────────────────

def test_upstream_header_rename_aborts_rebuild(tmp_path):
    inst, _ptr = _build_hash(tmp_path)
    kb_before = read_ptr(keys_base(inst))
    ib_path = count_path(inst._lmdb_base)
    ib_before = read_ptr(inst._lmdb_base) if ib_path.exists() else None
    inst._path.write_text(inst._path.read_text().replace(
        "ioc,first_seen", "indicator,first_seen"))
    with pytest.raises(RuntimeError):
        rebuild_with_keys(inst)
    assert read_ptr(keys_base(inst)) == kb_before
    assert (read_ptr(inst._lmdb_base) if ib_path.exists() else None) \
        == ib_before


# ── T-B9:样例对拍 ──────────────────────────────────────────────────

def test_sample_errors_key_rows(tmp_path):
    p = _write(tmp_path, MIXED_CSV)
    cls = _compile_valid(MIXED_CSV, p)
    doc = yaml.safe_load(MIXED_CSV)
    assert decl._sample_errors(doc, p, cls) == []
    bad = dict(doc)
    bad = {**doc, "sample": {"input": doc["sample"]["input"],
                             "expect": [e for e in doc["sample"]["expect"]
                                        if "_key" not in e]}}
    assert decl._sample_errors(bad, p, cls), "键行条目缺了必须报"
    bad2 = {**doc, "sample": {"input": doc["sample"]["input"],
                              "expect": [
                                  e if "_key" not in e
                                  else {**e, "_key": "Evil.Example.COM."}
                                  for e in doc["sample"]["expect"]]}}
    assert decl._sample_errors(bad2, p, cls), "没归一的 _key 必须报"


def test_sample_errors_coverage_key_rows_only(tmp_path):
    """T-B9 第三条(#1859 评审 P2-4):某条映射只被键行盖到时,
    覆盖检查应过(expect_has 遍历全部 expect 行,两类行合算)。"""
    text = MIXED_CSV.replace(
        "198.51.100.7,evil.example.com,domain,2026-12-01",
        "198.51.100.7,evil.example.com,domain,N/A").replace(
        ",http://evil.example.com/a.exe,url,2026-12-01",
        ",http://evil.example.com/a.exe,url,N/A")
    # IP 行不再盖 last_seen;三个 2026-12-01 条目(IP + domain/url 键)
    # 的 last_seen 随之删掉,这条映射只剩 md5 / sha256 键行盖到。
    text = text.replace('      last_seen: "2026-12-01"\n', "")
    p = _write(tmp_path, text)
    cls = _compile_valid(text, p)
    assert decl._sample_errors(yaml.safe_load(text), p, cls) == []


# ── T-B10:IP-only 的 parse_row 逐字不变 ────────────────────────────

def test_ip_only_parse_row_baseline_unchanged(tmp_path):
    errs, p = _validate(tmp_path, IP_ONLY_CSV)
    assert errs == [], errs
    cls = _compile_valid(IP_ONLY_CSV, p)
    inst = cls(data_dir=tmp_path)
    inst._decl_bind = decl._sample_bind(yaml.safe_load(IP_ONLY_CSV))
    rows_in = list(_csv.reader(IP_ONLY_DATA.splitlines()))[1:]
    got = [inst.parse_row(r) for r in rows_in]
    assert got == IP_ONLY_PARSE_ROW_BASELINE


# ── T-B11:收割日志 ─────────────────────────────────────────────────

def test_harvest_logs_summary_and_detail_cap(tmp_path, caplog):
    _cls, inst, _rc = _build_mixed(tmp_path)
    caplog.set_level(logging.INFO, logger="ipdb._declarations")
    got = list(inst.harvest_keys())
    assert [k for k, _e in got] == [
        "evil.example.com", "http://evil.example.com/a.exe",
        "md5:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "sha256:" + "c" * 64]
    summary = [r.getMessage() for r in caplog.records
               if "declared csv keys harvest" in r.getMessage()]
    assert any("accepted=4" in m and "key_bad=1" in m
               and "key_type_unknown=1" in m and "none=1" in m
               for m in summary), summary
    details = [r.getMessage() for r in caplog.records
               if "declared csv key issue" in r.getMessage()]
    assert len(details) <= 20
    # 纯 IP 行(键格子空 = none)不算键问题、不进明细,只进汇总计数
    # (#1859 评审 P1-2:原来打满 20 行 problem=none 把真问题挤出去)。
    assert not any("problem=none" in m for m in details), details


def test_harvest_detail_cap_is_real(tmp_path, caplog):
    """T-B11 上限断言要真(#1859 评审 P2-4:原夹具只有约 3 条明细,
    <= 20 空转):25 条真键问题恰好出 20 条明细。"""
    head = HASH_CSV.split("sample:")[0]
    text = head + "sample:\n  input: |\n    ioc,first_seen\n" + \
        "".join(f"    not-a-hash-{i},2026-12-01\n" for i in range(25)) + \
        "  expect: []\n"
    errs, p = _validate(tmp_path, text)
    assert errs == [], errs
    cls = _compile_valid(text, p)
    inst = cls(data_dir=tmp_path)
    inst._path.write_text(
        "ioc,first_seen\n"
        + "".join(f"not-a-hash-{i},2026-12-01\n" for i in range(25)))
    caplog.set_level(logging.INFO, logger="ipdb._declarations")
    assert list(inst.harvest_keys()) == []
    details = [r.getMessage() for r in caplog.records
               if "declared csv key issue" in r.getMessage()]
    assert len(details) == 20, len(details)
    assert all("problem=key_bad" in m for m in details)


# ── T-B12:匿名接口(纯键 csv)──────────────────────────────────────

def test_anonymous_endpoint_hides_declared_key_csv(
        tmp_path, monkeypatch):
    import main as main_mod
    from fastapi.testclient import TestClient
    from conftest import SAME_ORIGIN
    repo = tmp_path / "repo.d"
    data = tmp_path / "data.d"
    repo.mkdir()
    data.mkdir()
    monkeypatch.setattr(decl, "repo_decl_dir", lambda: repo)
    monkeypatch.setattr(decl, "data_decl_dir", lambda _d: data)
    _write(data, HASH_CSV, "priv.yaml")
    sources = _registry.discover_sources(tmp_path)
    inst = next(s for s in sources if s.name == "decl_sample_hash_csv")
    inst._path.write_text(
        "ioc,first_seen\n"
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA,2026-12-01\n")
    rebuild_with_keys(inst)
    _registry.install_sources(list(_registry.sources()) + [inst])
    from ipdb._registry import _load_private_names
    _registry.set_private_names(
        set(_load_private_names()) | {"decl_sample_hash_csv"})
    monkeypatch.setattr(main_mod._cold_gate, "coverage_building",
                        lambda: False)
    client = TestClient(main_mod.app, headers=SAME_ORIGIN)
    r = client.get("/api/lookup", params={"q": "md5:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"})
    assert r.status_code == 200
    res = r.json()["result"]
    srcs = [s["source"] for cls in res["classifications"].values()
            for s in cls["sources"]]
    assert "decl_sample_hash_csv" not in srcs, srcs
