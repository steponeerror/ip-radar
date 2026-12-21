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
    errs = decl._sample_errors(doc, p, cls)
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


def test_two_repo_declarations_same_name_wiring(tmp_path, patched_dirs):
    """接线级证红(P1-5):declared_instances 跨文件重名接线删掉会绿、
    现在要红。两份合法但同名的仓内文件 → 抛。"""
    repo, _data = patched_dirs
    _write(repo, "a.yaml", VALID_IP_LIST.replace("decl_sample_list", "decl_dup"))
    _write(repo, "b.yaml", VALID_IP_LIST.replace("decl_sample_list", "decl_dup"))
    with pytest.raises(RuntimeError) as ei:
        decl.declared_instances(tmp_path / "dataroot")
    # a 先登记,b 撞名+撞 filename 都记在 b.yaml(P1-1 同刀覆盖)。
    assert "b.yaml" in str(ei.value) and "decl_dup" in str(ei.value)


def test_two_data_declarations_same_name_skipped_and_recorded(
        tmp_path, patched_dirs):
    repo, data = patched_dirs
    _write(data, "a.yaml", VALID_IP_LIST.replace("decl_sample_list", "decl_dup"))
    _write(data, "b.yaml", VALID_IP_LIST.replace("decl_sample_list", "decl_dup"))
    instances = decl.declared_instances(tmp_path / "dataroot")
    assert [s.name for s in instances] == ["decl_dup"]   # a 照常编译,b 跳过
    errs = decl.declaration_errors()
    assert any("b.yaml" in e["file"] and "decl_dup" in e["reason"]
               for e in errs)


def test_filename_collides_with_python_source(tmp_path):
    text = VALID_IP_LIST.replace("decl_sample_list.txt", "ipsum.txt")
    errs, _p = _validate(tmp_path, text)
    assert any("数据文件重名" in e["reason"] for e in errs)


# ── P1-1(#1795 评审):声明之间的 filename 查重 ───────────────

VALID_IP_LIST_B = VALID_IP_LIST.replace(
    "decl_sample_list", "decl_sample_list_b").replace(
    "decl_sample_list.txt", "decl_sample_list_b.txt")


def test_filename_two_repo_declarations_same(tmp_path):
    """仓内对仓内:两份声明共用同一数据文件名 = 校验失败。"""
    errs, _p = _validate(tmp_path, VALID_IP_LIST_B, "b.yaml")
    assert errs == []
    other = decl.validate_declaration(
        __import__("yaml").safe_load(VALID_IP_LIST_B), _p,
        known_names=NAMES, known_filenames=FILENAMES,
        reliability_tiers=TIERS,
        other_decl_filenames=frozenset({"decl_sample_list_b.txt"}),
        text=VALID_IP_LIST_B)
    assert any("另一份声明的数据文件重名" in e["reason"] for e in other)


def test_filename_repo_vs_data_same_wiring(tmp_path, patched_dirs):
    """仓内对数据目录:数据目录声明撞仓内 filename → 记错跳过;
    declared_instances 不接线(other_decl_filenames 不传)会绿。"""
    repo, data = patched_dirs
    _write(repo, "repo.yaml", VALID_IP_LIST)
    _write(data, "data.yaml", VALID_IP_LIST.replace(
        "name: decl_sample_list\nurl:", "name: decl_data_list\nurl:"))
    # filename 仍是 decl_sample_list.txt → 撞仓内,P1-1
    instances = decl.declared_instances(tmp_path / "dataroot")
    assert [s.name for s in instances] == ["decl_sample_list"]
    errs = decl.declaration_errors()
    assert any("data.yaml" in e["file"]
               and "另一份声明的数据文件重名" in e["reason"] for e in errs)


def test_filename_two_data_declarations_same_wiring(tmp_path, patched_dirs):
    repo, data = patched_dirs
    _write(data, "a.yaml", VALID_IP_LIST.replace(
        "decl_sample_list", "decl_a"))   # name/filename 都换新 → decl_a.txt
    _write(data, "b.yaml", VALID_IP_LIST.replace(
        "name: decl_sample_list\nurl:", "name: decl_b\nurl:").replace(
        "filename: decl_sample_list.txt", "filename: decl_a.txt"))
    # b 名字新但 filename 撞 a 的 decl_a.txt
    instances = decl.declared_instances(tmp_path / "dataroot")
    assert [s.name for s in instances] == ["decl_a"]
    assert any("b.yaml" in e["file"] for e in decl.declaration_errors())
    instances = decl.declared_instances(tmp_path / "dataroot")
    assert [s.name for s in instances] == ["decl_a"]
    assert any("b.yaml" in e["file"] for e in decl.declaration_errors())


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
    errs, p = _validate(tmp_path, text)
    assert errs == [], errs
    # 证红(P1-5):真编译后喂字节——prefix 解析删了这条会红。
    cls, _ = _compile_valid(text, p)
    got = cls(data_dir=tmp_path).parse_raw(
        b"deny from 203.0.113.7\nallow from 198.51.100.9\n"
        b"deny from 198.51.100.10\n")
    assert got == ["203.0.113.7", "198.51.100.10"]


def test_ip_list_split_on_column(tmp_path):
    text = _ip_list_opts_yaml(
        "  split_on: \",\"\n  column: 1",
        "    a,203.0.113.7\n    b,198.51.100.9\n    c",
        '["203.0.113.7", "198.51.100.9"]')   # 列不够的行跳过
    errs, p = _validate(tmp_path, text)
    assert errs == [], errs
    # 证红(P1-5):真编译后喂字节——split_on/column 解析删了这条会红。
    cls, _ = _compile_valid(text, p)
    got = cls(data_dir=tmp_path).parse_raw(
        b"a,203.0.113.7\nb,198.51.100.9\nc\n")
    assert got == ["203.0.113.7", "198.51.100.9"]


def test_ip_list_no_options_matches_default_parse_raw(tmp_path):
    # P1-5(#1795 评审):skip_lines: 0 让编译路径真跑起来(_compile_ip_list_parse
    # 对空字典返回 None 沿用基类,那是基类比自己),再和基类缺省对拍。
    text = _ip_list_opts_yaml(
        "  skip_lines: 0",
        "    # c\n    203.0.113.7\n\n    198.51.100.9 # x",
        '["203.0.113.7", "198.51.100.9 # x"]')   # 缺省实现不剥行内注释
    errs, p = _validate(tmp_path, text)
    assert errs == [], errs
    cls, _ = _compile_valid(text, p)
    inst = cls(data_dir=tmp_path)
    raw = b"# c\n203.0.113.7\n\n198.51.100.9 # x\n"
    assert inst.parse_raw(raw) == IpListSource.parse_raw(inst, raw)


# ── 4. csv 声明源下载到 HTML → RuntimeError,原始文件不动 ──────────

def test_csv_html_response_raises_and_keeps_old_file(
        tmp_path, monkeypatch):
    """P2-4(#1795 评审)测试改法:走 download()(monkeypatch
    download_file),下载前后 _path 字节级比对——parse_raw 是纯函数,
    不写盘,旧版只测它证不了「不落盘」。
    行为本身不改(P2-4 裁定):零行门槛挡得住单行报错页;多行 HTML
    逐行都能产出 _ip、不抛,收缩保护裁给另一票(边界注释见
    _declarations.py 的 parse_raw),这里两条都钉住,防将来无声变。"""
    import ipdb._sources._download as dl_mod
    errs, _p = _validate(tmp_path, VALID_CSV)
    assert errs == []
    cls, _ = _compile_valid(VALID_CSV, _p)
    inst = cls(data_dir=tmp_path)
    raw_old = b"ip,label\n203.0.113.7,mal\n"
    inst._path.write_bytes(raw_old)

    def make_fake(body):
        def fake_download(url, dest, token=None, **kw):
            dest.write_bytes(body)
        return fake_download

    # 单行报错页:零行门槛抛,旧文件字节不动。
    monkeypatch.setattr(dl_mod, "download_file",
                        make_fake(b"<html>error 500</html>"))
    with pytest.raises(RuntimeError):
        inst.download()
    assert inst._path.read_bytes() == raw_old
    # 多行 HTML:已知边界,门槛不抓(逐行产出 _ip),不抛。
    monkeypatch.setattr(dl_mod, "download_file",
                        make_fake(b"<html>\n<body>error</body>\n</html>\n"))
    inst.parse_raw(b"<html>\n<body>error</body>\n</html>\n")  # 不抛 = 边界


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
    # bad 文件用独立源名(P1-5 评审:旧夹具与 good 同名,删 url 规则后
    # 会被重名规则挡住照样绿,测不到目标规则)。
    _write(data, "bad.yaml", VALID_IP_LIST.replace(
        "decl_sample_list", "decl_bad_list").replace(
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
    private = _registry._private_names_with_data_decls(
        _registry._load_private_names(), sources)
    assert "decl_sample_list" in private
    from ipdb._registry import Registry
    reg = Registry(sources=sources, private_names=private)
    allowed = set(reg.resolve_allowed(None))
    assert "decl_sample_list" not in allowed


def test_private_names_helper_is_not_duplicated_formula(
        tmp_path, monkeypatch):
    """P1-5(#1795 评审):并集公式只准在 _registry 一处。把 helper 的
    数据目录腿拆掉,build_default_registry 的私源口径就要变——这里钉
    helper 本身:declared_in == data 的源并入、repo/无标记的不并。"""
    from ipdb._registry import _private_names_with_data_decls

    class Fake:
        def __init__(self, name, declared_in=None):
            self.name = name
            self.declared_in = declared_in

    out = _private_names_with_data_decls(
        {"env_priv"},
        [Fake("d1", "data"), Fake("r1", "repo"), Fake("plain")])
    assert out == frozenset({"env_priv", "d1"})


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


# ── 评审回修(#1795 review-1795)补充用例 ───────────────────────


# P1-2:--validate 走真实发现路径;这里钉接线级语义:仓内坏 sample
# (编译/样例阶段)→ 抛且两个坏文件都在消息里;数据目录坏 sample →
# 跳过且 declaration_errors() 有它。

def test_repo_bad_sample_wiring_raises_for_both(tmp_path, patched_dirs):
    repo, _data = patched_dirs
    _write(repo, "bad1.yaml", VALID_IP_LIST.replace(
        'expect: ["203.0.113.7", "198.51.100.9"]',
        'expect: ["10.9.9.9"]'))
    _write(repo, "bad2.yaml", VALID_IP_LIST.replace(
        "decl_sample_list", "decl_sample_list_b").replace(
        "decl_sample_list.txt", "decl_sample_list_b.txt").replace(
        'expect: ["203.0.113.7", "198.51.100.9"]',
        'expect: ["10.9.9.8"]'))
    with pytest.raises(RuntimeError) as ei:
        decl.declared_instances(tmp_path / "dataroot")
    msg = str(ei.value)
    assert "bad1.yaml" in msg and "bad2.yaml" in msg   # P2-2:收集齐再抛


def test_data_bad_sample_wiring_skipped_and_recorded(tmp_path, patched_dirs):
    _repo, data = patched_dirs
    _write(data, "badsample.yaml", VALID_IP_LIST.replace(
        'expect: ["203.0.113.7", "198.51.100.9"]',
        'expect: ["10.9.9.9"]'))
    instances = decl.declared_instances(tmp_path / "dataroot")
    assert instances == []   # sample 不符 = 不生效(§5)
    errs = decl.declaration_errors()
    assert any("badsample.yaml" in e["file"] and "10.9.9.9" in e["reason"]
               for e in errs)


# P1-3:header: true 时列名不在样例首行 = 校验失败(拼错列名不静默丢)。

def test_csv_header_misspelled_min_count_column_is_red(tmp_path):
    """min_count.column 拼错:旧行为走进「列不存在 = 照收」分支,门槛
    对所有行失效(多算);现在必须报校验失败。"""
    text = VALID_CSV.replace("column: hits", "column: hitss")
    errs, _p = _validate(tmp_path, text)
    assert errs == []   # 字段形状校验不抓(列名是非空字符串)
    p = _write(tmp_path, "decl.yaml", text)
    import yaml
    doc = yaml.safe_load(text)
    errs2 = decl._csv_header_name_errors(
        doc, ("ip", "label", "hits", "tags", "asn_col"),
        decl._line_index(text))
    assert any("csv.min_count.column" in e and "hitss" in e for e in errs2)


@pytest.mark.parametrize("patch,frag", [
    (lambda d: d.replace("ip_column: ip", "ip_column:ipp").replace(
        "ip_column:ipp", "ip_column: ipp"), "csv.ip_column"),
    (lambda d: d.replace("category_column: tags",
                         "category_column: tagss"), "csv.category_column"),
    (lambda d: d.replace("is_malicious: label",
                         "is_malicious: lable"), "csv.columns.is_malicious"),
    (lambda d: d.replace("asn: asn_col", "asn: asn_col_"),
     "csv.extra_columns.asn"),
])
def test_csv_header_misspelled_column_names_are_red(tmp_path, patch, frag):
    text = patch(VALID_CSV)
    p = _write(tmp_path, "decl.yaml", text)
    import yaml
    doc = yaml.safe_load(text)
    header_names = ("ip", "label", "hits", "tags", "asn_col")
    errs = decl._csv_header_name_errors(doc, header_names,
                                        decl._line_index(text))
    assert any(frag in e for e in errs), errs


def test_csv_header_name_check_wired_into_declared_instances(
        tmp_path, patched_dirs):
    """接线:仓内 header 列名拼错 → 抛;数据目录 → 记错跳过。"""
    repo, data = patched_dirs
    _write(repo, "badcol.yaml",
           VALID_CSV.replace("column: hits", "column: hitss"))
    with pytest.raises(RuntimeError) as ei:
        decl.declared_instances(tmp_path / "dataroot")
    assert "hitss" in str(ei.value)
    (repo / "badcol.yaml").unlink()   # 仓内修好,再验数据目录侧跳过
    _write(data, "badcol.yaml",
           VALID_CSV.replace("name: decl_sample_csv\nurl:",
                             "name: decl_data_csv\nurl:").replace(
               "filename: decl_sample_csv.csv",
               "filename: decl_data_csv.csv").replace(
               "column: hits", "column: hitss"))
    instances = decl.declared_instances(tmp_path / "dataroot")
    assert instances == []
    assert any("badcol.yaml" in e["file"] and "hitss" in e["reason"]
               for e in decl.declaration_errors())


# P2-1:非字符串的 data_license / classification_type 不炸校验器
# (旧实现 list/dict 撞 frozenset 抛 unhashable,不在错误清单路上)。

def test_unhashable_license_and_type_record_not_crash(tmp_path):
    text = VALID_IP_LIST.replace("data_license: CC-BY-4.0",
                                 "data_license: [MIT]").replace(
        "classification_type: blacklist",
        "classification_type: {a: 1}")
    errs, _p = _validate(tmp_path, text)
    assert any("data_license" in e["reason"] for e in errs)
    assert any("classification_type" in e["reason"] for e in errs)


# P2-5:嵌套段的未知键与非字符串值。

def test_attribution_unknown_key_and_non_string_is_red(tmp_path):
    text = VALID_IP_LIST.replace(
        "attribution:\n  name: Example Lists\n  url: https://example.com/about",
        "attribution:\n  name: Example Lists\n  url: https://example.com/about"
        "\n  bogus: 1")
    errs, _p = _validate(tmp_path, text)
    assert any("attribution.bogus" in e["reason"] for e in errs)
    text2 = VALID_IP_LIST.replace("  name: Example Lists",
                                  "  name: [Example]")
    errs2, _p2 = _validate(tmp_path, text2, "b.yaml")
    assert any("attribution.name" in e["reason"] for e in errs2)


def test_sample_unknown_key_is_red(tmp_path):
    text = VALID_IP_LIST.replace(
        'expect: ["203.0.113.7", "198.51.100.9"]',
        'expect: ["203.0.113.7", "198.51.100.9"]\n  bogus: 1')
    errs, _p = _validate(tmp_path, text)
    assert any("sample.bogus" in e["reason"] for e in errs)


# P2-6:可选顶层字段透传到类属性(T2 迁移全靠它们)。

@pytest.mark.parametrize("patch,attr,value", [
    (lambda d: d.replace("parser: ip_list",
                         "parser: ip_list\ndescription: 示例源"), "description",
     "示例源"),
    (lambda d: d.replace("parser: ip_list",
                         "parser: ip_list\nderived: true"), "derived", True),
    (lambda d: d.replace("parser: ip_list",
                         "parser: ip_list\nrepublishes: [\"A\", \"B\"]"),
     "republishes", ("A", "B")),
    (lambda d: d.replace("parser: ip_list",
                         "parser: ip_list\nrefresh_period_h: 12"),
     "refresh_period_h", 12),
    (lambda d: d.replace("parser: ip_list",
                         "parser: ip_list\nhoneypot_methodology: true"),
     "honeypot_methodology", True),
    (lambda d: d.replace("parser: ip_list",
                         "parser: ip_list\nsingle_timestamp_means: first_seen"),
     "single_timestamp_means", "first_seen"),
    (lambda d: d.replace("parser: ip_list",
                         "parser: ip_list\nauthoritative_for:"
                         " [\"malware_name\", \"extra:x\"]"),
     "authoritative_for", ("malware_name", "extra:x")),
])
def test_optional_top_level_fields_pass_through(tmp_path, patch, attr, value):
    text = patch(VALID_IP_LIST)
    errs, p = _validate(tmp_path, text)
    assert errs == [], errs
    cls, _ = _compile_valid(text, p)
    assert getattr(cls(data_dir=tmp_path), attr) == value


# R4(字段映射方案 report.md):verdict 空串 = 只陈述属性、不指控
# (弃权拼写同 _evidence.py 的 verdict="" 特判)。

def test_verdict_empty_string_compiles_and_survives(tmp_path):
    text = VALID_CSV.replace("verdict: suspicious", 'verdict: ""')
    errs, p = _validate(tmp_path, text)
    assert errs == [], errs
    cls, _ = _compile_valid(text, p)
    assert cls.verdict == ""   # 空串原样编进类属性,不被丢
    rows = _csv_data_rows()
    parsed = cls(data_dir=tmp_path).parse_row(rows[1])
    assert parsed["verdict"] == ""   # 样例对拍路径上空串也不被丢


# ── 三修(review-1795-r2)补充用例 ─────────────────────────────────


# P1-1:数据目录里顶层不是映射的文件(如内容 "- a")不能炸启动——
# _load_yaml 对它返回 list,doc is None 不成立,旧实现在 doc.get("name")
# 处 AttributeError;任务书 §5 要的是记错跳过。

def test_data_dir_non_mapping_doc_skipped_and_recorded(tmp_path, patched_dirs):
    _repo, data = patched_dirs
    _write(data, "listish.yaml", "- a\n")
    instances = decl.declared_instances(tmp_path / "dataroot")
    assert instances == []
    errs = decl.declaration_errors()
    assert any("listish.yaml" in e["file"] and "映射" in e["reason"]
               for e in errs)


def test_data_dir_non_utf8_file_skipped_and_recorded(tmp_path, patched_dirs):
    # 评审 r3 P1:非 UTF-8 文件在 read_text 抛 UnicodeDecodeError,不在
    # OSError 里;要记错跳过,不能炸启动。
    _repo, data = patched_dirs
    (data / "latin1.yaml").write_bytes(b"name: \xd6\xd0\n")
    instances = decl.declared_instances(tmp_path / "dataroot")
    assert instances == []
    errs = decl.declaration_errors()
    assert any("latin1.yaml" in e["file"] and "UTF-8" in e["reason"]
               for e in errs)


# P1-2:header: true 配空样例(input: "" + expect: [])不能在 build()
# 的 splitlines()[0] 抛 IndexError(不在错误清单路上);要收成正常的
# RuntimeError(仓内语义)。

def test_csv_header_true_empty_sample_is_runtime_error(tmp_path, patched_dirs):
    repo, _data = patched_dirs
    text = VALID_CSV.replace(
        "sample:\n  input: |\n    ip,label,hits,tags,asn_col\n"
        "    203.0.113.7,mal,5,\"scan, brute\",64512\n"
        "    198.51.100.9,mal,2,single,64513\n"
        "    198.51.100.10,mal,abc,single,64514\n"
        '  expect: ["203.0.113.7"]',
        'sample:\n  input: ""\n  expect: []')
    _write(repo, "emptysample.yaml", text)
    with pytest.raises(RuntimeError) as ei:
        decl.declared_instances(tmp_path / "dataroot")
    assert "emptysample.yaml" in str(ei.value)


# P2-1:header: true + csv.skip_lines ≥ 1 时表头取自第 skip_lines 行
# (前面是说明行),不是第 0 行;列名检查、编译与样例对拍同口径。

def test_csv_header_with_skip_lines_wiring(tmp_path, patched_dirs):
    repo, _data = patched_dirs
    text = VALID_CSV.replace(
        "csv:\n  header: true\n",
        "csv:\n  header: true\n  skip_lines: 1\n").replace(
        "sample:\n  input: |\n    ip,label,hits,tags,asn_col\n",
        "sample:\n  input: |\n    # 前面一行说明\n"
        "    ip,label,hits,tags,asn_col\n")
    _write(repo, "skiphdr.yaml", text)
    instances = decl.declared_instances(tmp_path / "dataroot")
    assert [s.name for s in instances] == ["decl_sample_csv"]
    inst = instances[0]
    assert inst.skip_lines == 2   # skip_lines 1 + 表头 1
    got = inst.parse_row(["203.0.113.7", "mal", "5", "scan", "64512"])
    assert got is not None and got["_ip"] == "203.0.113.7"


# P2-2:仓内对仓内的 filename 撞名接线(名字不同、数据文件相同)。

def test_filename_two_repo_declarations_same_wiring(tmp_path, patched_dirs):
    repo, _data = patched_dirs
    _write(repo, "a.yaml", VALID_IP_LIST.replace(
        "decl_sample_list", "decl_aaa"))
    _write(repo, "b.yaml", VALID_IP_LIST.replace(
        "name: decl_sample_list\nurl:", "name: decl_bbb\nurl:").replace(
        "filename: decl_sample_list.txt", "filename: decl_aaa.txt"))
    with pytest.raises(RuntimeError) as ei:
        decl.declared_instances(tmp_path / "dataroot")
    assert "数据文件重名" in str(ei.value)


# P2-5:显式写 null 的可选字段——过校验,编译时不得设类属性盖掉基类
# 缺省(republishes: null 旧实现 tuple(None) 抛 TypeError)。

@pytest.mark.parametrize("null_field", ["single_timestamp_means",
                                        "republishes"])
def test_explicit_null_optional_field_uses_base_default(tmp_path, null_field):
    text = VALID_IP_LIST.replace("parser: ip_list",
                                 f"parser: ip_list\n{null_field}:")
    errs, p = _validate(tmp_path, text)
    assert errs == [], errs
    cls, _ = _compile_valid(text, p)
    inst = cls(data_dir=tmp_path)
    base = IpListSource(data_dir=tmp_path)
    assert getattr(inst, null_field) == getattr(base, null_field)


# P2-6:空 YAML 文件(doc is None)两个目录都记错,不静默跳过。

def test_empty_yaml_file_recorded_not_silent(tmp_path, patched_dirs):
    repo, data = patched_dirs
    _write(repo, "empty.yaml", "")
    with pytest.raises(RuntimeError) as ei:
        decl.declared_instances(tmp_path / "dataroot")
    assert "empty.yaml" in str(ei.value)
    (repo / "empty.yaml").unlink()
    _write(data, "empty.yaml", "")
    instances = decl.declared_instances(tmp_path / "dataroot")
    assert instances == []
    assert any("empty.yaml" in e["file"] for e in decl.declaration_errors())


# P2-3:build_default_registry 调 _private_names_with_data_decls 的接线
# (declared_in == "data" 的源进私源集合)。共享表会被工厂 clear+重灌,
# 测完原样恢复,不污染同进程其他测试。

def test_build_default_registry_includes_data_decls_in_private(
        tmp_path, monkeypatch):
    from ipdb import _registry as regmod
    import ipdb._logodds as _lo
    import ipdb._merge as merge_mod

    # 不 monkeypatch _discover_sources(pre-push 私名 patch 基线只许降,
    # #557):走真发现路径,把数据目录指到 tmp 并放一份合法声明。
    (tmp_path / "sources.d").mkdir()
    # publisher 与源名相同(_apply_publishers 的单人声明要同名,否则炸)
    decl_text = VALID_IP_LIST.replace("publisher: Example Lists",
                                      "publisher: decl_sample_list")
    (tmp_path / "sources.d" / "priv.yaml").write_text(decl_text,
                                                      encoding="utf-8")
    monkeypatch.setattr(regmod._paths, "data_dir", lambda: tmp_path)
    monkeypatch.setattr(regmod._paths, "source_state_path",
                        lambda: tmp_path / "state.json")
    saved = [
        (regmod.SOURCE_CATEGORIES, dict(regmod.SOURCE_CATEGORIES)),
        (merge_mod.SOURCE_RELIABILITY, dict(merge_mod.SOURCE_RELIABILITY)),
        (merge_mod.AUTHORITATIVE_SOURCES,
         dict(merge_mod.AUTHORITATIVE_SOURCES)),
        (_lo.DERIVED_SOURCES, set(_lo.DERIVED_SOURCES)),
        (_lo.LINEAGE_ANCHORS, dict(_lo.LINEAGE_ANCHORS)),
        (_lo.SOURCE_PUBLISHERS, dict(_lo.SOURCE_PUBLISHERS)),
    ]
    try:
        inst = regmod.build_default_registry()
        assert "decl_sample_list" in inst.private_source_names()
    finally:
        for table, snapshot in saved:
            table.clear()
            table.update(snapshot)
