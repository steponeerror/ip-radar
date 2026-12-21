"""#1795 源声明文件加载器的通用测试(工单 T1 §7)。

要证红,不照抄实现:每条校验规则至少一个红例,编译与解析走样例对拍,
两个目录的失败语义(仓内炸 / 数据目录跳)用 monkeypatch 指到 tmp_path。
"""
from __future__ import annotations

import csv as _csv
import importlib.util
from pathlib import Path

import pytest

from ipdb import _declarations as decl
from ipdb import _registry
from ipdb._sources._base import CsvSource, IpListSource


# ── 夹具 ────────────────────────────────────────────────────────────

def _write(tmp_path: Path, name: str, text: str) -> Path:
    p = tmp_path / name
    p.write_text(text, encoding="utf-8")
    return p


VALID_IP_LIST = """\
name: decl_sample_list
url: https://example.com/list.txt
filename: decl_sample_list.txt
stale_days: 1
category: threat
reliability: 0.55
provenance_tier: C
publisher: Example Lists
attribution:
  name: Example Lists
  url: https://example.com/about
data_license: CC-BY-4.0
fields: ["is_malicious"]
classification_type: blacklist
verdict: malicious
parser: ip_list
ip_list:
  strip_inline_comment: ["#"]
sample:
  input: |
    # header comment
    203.0.113.7
    198.51.100.9 # tagged
  expect: ["203.0.113.7", "198.51.100.9"]
"""

VALID_CSV = """\
name: decl_sample_csv
url: https://example.com/feed.csv
filename: decl_sample_csv.csv
stale_days: 2
category: threat
reliability: 0.60
provenance_tier: B
publisher: Example Feeds
attribution:
  name: Example Feeds
  url: https://example.com/feeds
data_license: MIT
fields: ["is_malicious"]
classification_type: scanner
verdict: suspicious
parser: csv
csv:
  header: true
  delimiter: ","
  ip_column: ip
  min_count:
    column: hits
    value: 3
    store_as: reporter_count
  category_column: tags
  columns:
    is_malicious: label
  extra_columns:
    asn: asn_col
sample:
  input: |
    ip,label,hits,tags,asn_col
    203.0.113.7,mal,5,"scan, brute",64512
    198.51.100.9,mal,2,single,64513
    198.51.100.10,mal,abc,single,64514
  expect: ["203.0.113.7"]
"""

TIERS = frozenset({0.55, 0.60})
NAMES = frozenset({"ipsum", "drb_ra"})
FILENAMES = frozenset({"ipsum.txt", "drb_ra.csv"})


def _validate(tmp_path: Path, text: str, extra: str | None = None):
    p = _write(tmp_path, extra or "decl.yaml", text)
    return decl.validate_declaration(
        __import__("yaml").safe_load(text), p,
        known_names=NAMES, known_filenames=FILENAMES,
        reliability_tiers=TIERS, text=text), p


def _compile_valid(text: str, path: Path, declared_in="repo"):
    import yaml
    doc = yaml.safe_load(text)
    header_names = ()
    if doc["parser"] == "csv" and doc["csv"].get("header"):
        first = doc["sample"]["input"].splitlines()[0]
        header_names = tuple(next(_csv.reader([first])))
    cls = decl._compile(doc, declared_in, path, header_names)
    return cls, doc


# ── 1. 合法声明编译 + 样例对拍 ─────────────────────────────────────

def test_valid_ip_list_declaration(tmp_path):
    errs, p = _validate(tmp_path, VALID_IP_LIST)
    assert errs == []
    cls, _doc = _compile_valid(VALID_IP_LIST, p)
    inst = cls(data_dir=tmp_path)
    assert isinstance(inst, IpListSource)
    assert inst.name == "decl_sample_list"
    assert inst.category == "threat"
    assert inst.reliability == 0.55
    assert inst.declared_in == "repo"
    assert inst.declaration_path == str(p)
    assert inst.parse_raw(
        b"# c\n203.0.113.7\n198.51.100.9 # x\n") == \
        ["203.0.113.7", "198.51.100.9"]


def test_valid_csv_declaration(tmp_path):
    errs, p = _validate(tmp_path, VALID_CSV)
    assert errs == []
    cls, _doc = _compile_valid(VALID_CSV, p)
    inst = cls(data_dir=tmp_path)
    assert isinstance(inst, CsvSource)
    assert inst.name == "decl_sample_csv"
    assert inst.reliability == 0.60
    assert inst.declared_in == "repo"
    assert inst.skip_lines == 1          # header 并入 skip_lines
    # 样例:hits<3 丢、hits 转整数失败丢;行产出走 parse_row 对拍
    rows = list(_csv.reader(VALID_CSV.split("input: |\n")[1]
                            .split("expect:")[0].strip().splitlines()))
    r0 = inst.parse_row(rows[1])
    assert r0["_ip"] == "203.0.113.7"
    assert r0["reporter_count"] == 5
    assert r0["native_categories"] == ["scan", "brute"]
    assert r0["is_malicious"] == "mal"
    assert r0["extra"] == {"asn": 64512}
    assert inst.parse_row(rows[2]) is None       # hits 2 < 3
    assert inst.parse_row(rows[3]) is None       # hits 非整数


# ── 2. 校验规则红例(每条至少一个)───────────────────────────────

@pytest.mark.parametrize("patch,frag", [
    (lambda d: d.replace("name: decl_x\n", ""), "name"),           # 缺必填
    (lambda d: d.replace("https://", "ftp://"), "url"),          # 非 http(s)
    (lambda d: d.replace("CC-BY-4.0", "CC-BY-XP-9"), "data_license"),  # 闭集外
    (lambda d: d.replace("reliability: 0.55", "reliability: 0.56"),
     "档位"),                                                     # 非现有档位
    (lambda d: d.replace("blacklist", "not-a-type"),
     "classification_type"),
    (lambda d: d.replace("parser: ip_list",
                         "parser: ip_list\nbogus_key: 1"), "未知字段"),
])
def test_ip_list_red_cases(tmp_path, patch, frag):
    text = VALID_IP_LIST.replace("name: decl_sample_list\n",
                                 "name: decl_x\n")
    errs, _p = _validate(tmp_path, patch(text))
    assert errs, f"expected red containing {frag!r}"
    assert any(frag in e["reason"] for e in errs), errs


def test_sample_mismatch_is_red(tmp_path):
    """sample 与解析结果不符 = 编译期校验失败(§5)。"""
    text = VALID_IP_LIST.replace(
        'expect: ["203.0.113.7", "198.51.100.9"]',
        'expect: ["203.0.113.7", "10.9.9.9"]')
    import yaml
    p = _write(tmp_path, "decl.yaml", text)
    doc = yaml.safe_load(text)
    cls, _ = _compile_valid(text, p)
    errs = decl._sample_errors(doc, p, cls, "repo")
    assert errs and "10.9.9.9" in errs[0] and "198.51.100.9" in errs[0]


def test_name_collides_with_python_source(tmp_path):
    text = VALID_IP_LIST.replace("decl_sample_list", "ipsum")
    errs, _p = _validate(tmp_path, text)
    assert any("Python 源重名" in e["reason"] for e in errs)


def test_two_declarations_same_name(tmp_path):
    t = VALID_IP_LIST.replace("decl_sample_list", "decl_dup")
    errs, _p = _validate(tmp_path, t, "a.yaml")
    assert errs == []
    errs2, _p2 = _validate(tmp_path, t, "b.yaml")
    other = decl.validate_declaration(
        __import__("yaml").safe_load(t), _p2, known_names=NAMES,
        known_filenames=FILENAMES, reliability_tiers=TIERS,
        other_decl_names=frozenset({"decl_dup"}), text=t)
    assert any("重名" in e["reason"] for e in other)


def test_filename_collides_with_python_source(tmp_path):
    text = VALID_IP_LIST.replace("decl_sample_list.txt", "ipsum.txt")
    errs, _p = _validate(tmp_path, text)
    assert any("数据文件重名" in e["reason"] for e in errs)


# ── 3. ip_list 选项 ────────────────────────────────────────────────

def _ip_list_opts_yaml(opts: str, sample_input: str, expect: str) -> str:
    return f"""\
name: decl_opts
url: https://example.com/o.txt
filename: decl_opts.txt
stale_days: 1
category: threat
reliability: 0.55
provenance_tier: C
publisher: P
attribution: {{name: N, url: "https://e.com/a"}}
data_license: MIT
fields: ["is_malicious"]
classification_type: blacklist
verdict: malicious
parser: ip_list
ip_list:
{opts}
sample:
  input: |
{sample_input}
  expect: {expect}
"""


def test_ip_list_prefix_option(tmp_path):
    text = _ip_list_opts_yaml(
        "  prefix: \"deny from \"",
        "    deny from 203.0.113.7\n    allow from 198.51.100.9\n"
        "    deny from 198.51.100.10",
        '["203.0.113.7", "198.51.100.10"]')
    errs, _p = _validate(tmp_path, text)
    assert errs == [], errs


def test_ip_list_split_on_column(tmp_path):
    text = _ip_list_opts_yaml(
        "  split_on: \",\"\n  column: 1",
        "    a,203.0.113.7\n    b,198.51.100.9\n    c",
        '["203.0.113.7", "198.51.100.9"]')   # 列不够的行跳过
    errs, _p = _validate(tmp_path, text)
    assert errs == [], errs


def test_ip_list_no_options_matches_default_parse_raw(tmp_path):
    text = _ip_list_opts_yaml(
        "  {}",
        "    # c\n    203.0.113.7\n\n    198.51.100.9 # x",
        '["203.0.113.7", "198.51.100.9 # x"]')   # 缺省实现不剥行内注释
    errs, p = _validate(tmp_path, text)
    assert errs == [], errs
    cls, _ = _compile_valid(text, p)
    inst = cls(data_dir=tmp_path)
    raw = b"# c\n203.0.113.7\n\n198.51.100.9 # x\n"
    assert inst.parse_raw(raw) == IpListSource.parse_raw(inst, raw)


# ── 4. csv 声明源下载到 HTML → RuntimeError,原始文件不动 ──────────

def test_csv_html_response_raises_and_keeps_old_file(tmp_path):
    errs, p = _validate(tmp_path, VALID_CSV)
    assert errs == []
    cls, _ = _compile_valid(VALID_CSV, p)
    inst = cls(data_dir=tmp_path)
    raw_old = b"OLDDATA-never-touch"
    inst._path.write_bytes(raw_old)
    html = b"<html><body>error 500</body></html>"
    with pytest.raises(RuntimeError):
        inst.parse_raw(html)
    assert inst._path.read_bytes() == raw_old


# ── 5. _discover_sources 两个目录的失败语义 ────────────────────────

@pytest.fixture()
def patched_dirs(tmp_path, monkeypatch):
    """把两个声明目录指到 tmp_path(不真往仓里放文件)。"""
    repo = tmp_path / "repo.d"
    data = tmp_path / "data.d"
    repo.mkdir()
    data.mkdir()
    monkeypatch.setattr(decl, "repo_decl_dir", lambda: repo)
    monkeypatch.setattr(decl, "data_decl_dir", lambda _d: data)
    return repo, data


def test_discover_repo_bad_file_raises_listing_each(tmp_path, patched_dirs):
    from ipdb import _registry
    repo, _data = patched_dirs
    _write(repo, "bad1.yaml", "name: [unclosed\n")
    _write(repo, "bad2.yaml", VALID_IP_LIST.replace(
        "reliability: 0.55", "reliability: 0.42"))
    good = _write(repo, "good.yaml", VALID_IP_LIST)
    with pytest.raises(RuntimeError) as ei:
        _registry._discover_sources(tmp_path / "dataroot")
    msg = str(ei.value)
    assert "bad1.yaml" in msg and "bad2.yaml" in msg
    assert "good.yaml" not in msg
    assert good.exists()


def test_discover_data_bad_file_skipped_and_recorded(tmp_path, patched_dirs):
    from ipdb import _registry
    _repo, data = patched_dirs
    _write(data, "bad.yaml", VALID_IP_LIST.replace(
        "url: https://", "url: gopher://"))
    _write(data, "good.yaml", VALID_IP_LIST)
    sources = _registry._discover_sources(tmp_path / "dataroot")
    names = {s.name for s in sources}
    assert "decl_sample_list" in names
    errs = decl.declaration_errors()
    assert any("bad.yaml" in e["file"] for e in errs)


def test_data_declared_source_is_private(tmp_path, patched_dirs):
    """数据目录合法声明的源进私源集合;匿名 resolve_allowed 不含它。"""
    from ipdb import _registry
    _repo, data = patched_dirs
    _write(data, "priv.yaml", VALID_IP_LIST)
    sources = _registry._discover_sources(tmp_path / "dataroot")
    target = [s for s in sources if s.name == "decl_sample_list"]
    assert target and target[0].declared_in == "data"
    private = _load_private_names_union(sources)
    assert "decl_sample_list" in private
    from ipdb._registry import Registry
    reg = Registry(sources=sources, private_names=private)
    allowed = set(reg.resolve_allowed(None))
    assert "decl_sample_list" not in allowed


def _load_private_names_union(sources):
    # build_default_registry 的口径:env 私源 ∪ 数据目录声明源
    return (_registry._load_private_names()
            | {s.name for s in sources
               if getattr(s, "declared_in", None) == "data"})


# ── 6. 许可闭集两处相等 ────────────────────────────────────────────

def test_allowed_licenses_match_script():
    spec = importlib.util.spec_from_file_location(
        "check_data_license",
        Path(__file__).resolve().parents[3] / "scripts"
        / "check_data_license.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    assert decl.ALLOWED_LICENSES == mod.ALLOWED_LICENSES


# ── 2b. 2026-12-22 事实包补充的五处词汇(cidr_rows / evidence /
#    ip_list.skip_lines / include_reliability / min_count 订正)──────


def test_cidr_rows_non_bool_is_red(tmp_path):
    errs, _p = _validate(tmp_path, VALID_IP_LIST.replace(
        "parser: ip_list", "parser: ip_list\ncidr_rows: yes-please"))
    assert any("cidr_rows" in e["reason"] for e in errs)


def test_cidr_rows_valid_passes_through(tmp_path):
    text = VALID_IP_LIST.replace(
        "parser: ip_list", "parser: ip_list\ncidr_rows: false")
    errs, p = _validate(tmp_path, text)
    assert errs == [], errs
    cls, _ = _compile_valid(text, p)
    assert cls(data_dir=tmp_path).cidr_rows is False


def test_evidence_with_csv_parser_is_red(tmp_path):
    errs, _p = _validate(tmp_path, VALID_CSV.replace(
        "parser: csv", "parser: csv\nevidence: {is_vpn: true}"))
    assert any("evidence" in e["reason"] for e in errs)


def test_evidence_ip_list_reaches_get_insert_data(tmp_path):
    text = VALID_IP_LIST.replace(
        "parser: ip_list",
        "parser: ip_list\nevidence:\n  is_vpn: true\n"
        "  native_types:\n    is_vpn: VPN")
    errs, p = _validate(tmp_path, text)
    assert errs == [], errs
    cls, _ = _compile_valid(text, p)
    data = cls(data_dir=tmp_path).get_insert_data()
    assert data.get("is_vpn") is True
    # Evidence.to_dict 的契约形:native_types 存为 _native_types(#1071 口径)
    assert data.get("_native_types") == {"is_vpn": "VPN"}


def test_ip_list_skip_lines_non_int_is_red(tmp_path):
    errs, _p = _validate(tmp_path, _ip_list_opts_yaml(
        "  skip_lines: -1",
        "    203.0.113.7", '[]'))
    assert any("skip_lines" in e["reason"] for e in errs)


def test_ip_list_skip_lines_skips_leading_lines(tmp_path):
    text = _ip_list_opts_yaml(
        "  skip_lines: 2",
        "    junk1\n    junk2\n    203.0.113.7",
        '["203.0.113.7"]')
    errs, p = _validate(tmp_path, text)
    assert errs == [], errs
    cls, _ = _compile_valid(text, p)
    got = cls(data_dir=tmp_path).parse_raw(
        b"junk1\njunk2\n203.0.113.7\n")
    assert got == ["203.0.113.7"]


def test_include_reliability_non_bool_is_red(tmp_path):
    errs, _p = _validate(tmp_path, VALID_CSV.replace(
        "csv:\n", "csv:\n  include_reliability: sometimes\n"))
    assert any("include_reliability" in e["reason"] for e in errs)


def _csv_data_rows():
    block = VALID_CSV.split("input: |\n")[1].split("expect:")[0]
    return [r for r in _csv.reader(block.strip().splitlines())]


def test_include_reliability_true_adds_reliability_key(tmp_path):
    text = VALID_CSV.replace(
        "csv:\n", "csv:\n  include_reliability: true\n")
    errs, p = _validate(tmp_path, text)
    assert errs == [], errs
    cls, _ = _compile_valid(text, p)
    parsed = cls(data_dir=tmp_path).parse_row(_csv_data_rows()[1])
    assert parsed["reliability"] == 0.60
    cls2, _ = _compile_valid(VALID_CSV, p)
    parsed2 = cls2(data_dir=tmp_path).parse_row(_csv_data_rows()[1])
    assert "reliability" not in parsed2


def test_min_count_short_row_is_kept_without_store_as(tmp_path):
    """2026-12-22 订正:该列不存在(行太短)= 不做门槛,照收该行,
    不写 store_as(旧行为会丢行)。"""
    errs, p = _validate(tmp_path, VALID_CSV)
    assert errs == []
    cls, _ = _compile_valid(VALID_CSV, p)
    inst = cls(data_dir=tmp_path)
    parsed = inst.parse_row(["203.0.113.99"])   # 单列行,无 hits 列
    assert parsed is not None
    assert parsed["_ip"] == "203.0.113.99"
    assert "reporter_count" not in parsed


def test_min_count_bad_int_row_still_dropped(tmp_path):
    errs, p = _validate(tmp_path, VALID_CSV)
    cls, _ = _compile_valid(VALID_CSV, p)
    inst = cls(data_dir=tmp_path)
    assert inst.parse_row(["203.0.113.7", "mal", "abc"]) is None
    assert inst.parse_row(["203.0.113.7", "mal", "2"]) is None
