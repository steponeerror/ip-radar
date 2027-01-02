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
classification_type: blacklist
verdict: malicious
parser: csv
csv:
  header: true
  ip_column: ip
  columns:
    verdict:
      from: threat
      values: {malware: malicious, botnet: malicious, scanner: suspicious}
    last_seen: last_seen
    native_categories: {from: tags, split: "|"}
    extra:
      score: {from: score, type: int}
  empty_values: ["", "N/A"]
  unmapped: keep
sample:
  input: |
    ip,threat,type,last_seen,tags,score
    198.51.100.7,malware,c2,2026-12-01 08:12:31,"c2|botnet",85
    203.0.113.9,scanner,bruteforce,2026-12-02,scanner,42
    203.0.113.9,proxy,proxy,N/A,,
    not-an-ip,malware,c2,2026-12-01,c2,70
  expect:
    - _ip: 198.51.100.7
      classification_type: blacklist
      verdict: malicious
      last_seen: "2026-12-01 08:12:31"
      native_categories: [c2, botnet]
      extra: {threat: malware, type: c2, score: 85}
    - _ip: 203.0.113.9
      classification_type: blacklist
      verdict: suspicious
      last_seen: "2026-12-02"
      native_categories: [scanner]
      extra: {threat: scanner, type: bruteforce, score: 42}
    - _ip: 203.0.113.9
      classification_type: blacklist
      verdict: malicious
      extra: {threat: proxy, type: proxy}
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
    # #1814:_compile 不再收 header_names,运行时对照来自真表头。
    cls = decl._compile(doc, declared_in, path)
    return cls, doc


def _bound(cls, doc, tmp_path):
    """直接喂 parse_row 的测试用(#1814):先按样例首行(names)设列名
    对照——运行时这条对照在 parse_raw / _member_rows 读真表头时建,
    测试里不走盘,用与校验期同一出处。"""
    inst = cls(data_dir=tmp_path)
    inst._decl_bind = decl._sample_bind(doc)
    return inst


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
    inst = _bound(cls, _doc, tmp_path)
    assert isinstance(inst, CsvSource)
    assert inst.name == "decl_sample_csv"
    assert inst.reliability == 0.60
    assert inst.declared_in == "repo"
    assert inst.skip_lines == 1          # header 并入 skip_lines
    # 基准样例三行证据:values 命中/回落、split、extra type int、空格子
    got = []
    for row in _csv_data_rows()[1:]:
        parsed = inst.parse_row(row)
        if parsed is None:
            continue
        # parse_row 不判 IP(那是 _member_rows 的事);对拍同口径丢无效行
        if not decl._parseable_ip(parsed["_ip"]):
            continue
        got.append(parsed)
    import yaml
    want = yaml.safe_load(VALID_CSV)["sample"]["expect"]
    assert got == want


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
    # publisher 跟着换新(#1834/Q22:数据目录单人 publisher 会按文件
    # 记 ERR 跳过,夹具不带这条与本测试无关的错)
    _dup = (VALID_IP_LIST.replace("decl_sample_list", "decl_dup")
            .replace("publisher: Example Lists", "publisher: decl_dup"))
    _write(data, "a.yaml", _dup)
    _write(data, "b.yaml", _dup)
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
        "decl_sample_list", "decl_a").replace(
        "publisher: Example Lists", "publisher: decl_a"))   # name/filename/publisher 都换新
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
    # P1-5(#1795 评审):skip_lines: 0 让编译路径真跑起来(#1925 起
    # ip_list 一律编译;取词规则与基类缺省逐字相同),再和基类缺省对拍。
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
    不写盘,旧版只测它证不了「不落盘」。行为本身不改(P2-4 裁定)。"""
    import ipdb._sources._download as dl_mod
    errs, _p = _validate(tmp_path, VALID_CSV)
    assert errs == []
    cls, _ = _compile_valid(VALID_CSV, _p)
    inst = cls(data_dir=tmp_path)
    raw_old = b"ip,threat\n203.0.113.7,malware\n"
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
    # 多行 HTML:#1814 起下载期走全文,这些行全是 ip_bad、kept=0
    # → 抛(旧「单行报错页才抛」的边界随全文走查关闭,收缩保护不再
    # 裁给另一张票)。
    with pytest.raises(RuntimeError):
        inst.parse_raw(b"<html>\n<body>error</body>\n</html>\n")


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
        "publisher: Example Lists", "publisher: decl_bad_list").replace(
        "url: https://", "url: gopher://"))
    _write(data, "good.yaml", VALID_IP_LIST.replace(
        "publisher: Example Lists", "publisher: decl_sample_list"))
    sources = _registry._discover_sources(tmp_path / "dataroot")
    names = {s.name for s in sources}
    assert "decl_sample_list" in names
    errs = decl.declaration_errors()
    assert any("bad.yaml" in e["file"] for e in errs)


def test_data_declared_source_is_private(tmp_path, patched_dirs):
    """数据目录合法声明的源进私源集合;匿名 resolve_allowed 不含它。"""
    from ipdb import _registry
    _repo, data = patched_dirs
    _write(data, "priv.yaml", VALID_IP_LIST.replace(
        "publisher: Example Lists", "publisher: decl_sample_list"))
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


def test_source_info_private_flag(tmp_path, patched_dirs, monkeypatch):
    """#1857:source_info 的 private 标记走注册表 _PRIVATE 同一集合——
    env 私源与数据目录声明源 True,公开源 False;响应模型带该字段。"""
    from ipdb import _registry
    from ipdb._api_models import SourceInfoOut
    repo, data = patched_dirs
    # env 私源(仓内声明,名字进 IP_RADAR_PRIVATE_SOURCES)
    _write(repo, "envpriv.yaml", VALID_IP_LIST)
    # 公开源(仓内声明,不在私源集合)
    _write(repo, "pub.yaml", VALID_CSV)
    # 数据目录声明源(rulings Q4:缺省私源)
    _write(data, "datalist.yaml", VALID_IP_LIST.replace(
        "decl_sample_list", "decl_data_list").replace(
        "publisher: Example Lists", "publisher: decl_data_list").replace(
        "decl_sample_list.txt", "decl_data_list.txt"))
    monkeypatch.setenv("IP_RADAR_PRIVATE_SOURCES", "decl_sample_list")
    sources = _registry._discover_sources(tmp_path / "dataroot")
    private = _registry._private_names_with_data_decls(
        _registry._load_private_names(), sources)
    reg = _registry.Registry(sources=sources, private_names=private)
    infos = {i["name"]: i for i in
             (reg.source_info(s) for s in reg.sources())}
    assert infos["decl_sample_list"]["private"] is True    # env 私源
    assert infos["decl_data_list"]["private"] is True      # 数据目录声明源
    assert infos["decl_sample_csv"]["private"] is False    # 公开源
    # 响应模型校验(private 必填 bool)
    out = SourceInfoOut.model_validate(infos["decl_sample_csv"])
    assert out.private is False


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


# ── 6. 许可闭集:脚本 ast 读到的 == 唯一主人 ──────────────────────

def test_allowed_licenses_match_script():
    # #2181 起脚本那份手抄镜像已删,check_data_license.ALLOWED_LICENSES 是
    # 它从 _declarations/__init__.py ast 读到的集合:断言即「读取口 == 主人」。
    spec = importlib.util.spec_from_file_location(
        "check_data_license",
        Path(__file__).resolve().parents[3] / "scripts"
        / "check_data_license.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    assert decl.ALLOWED_LICENSES == mod.ALLOWED_LICENSES


def test_allowed_licenses_ast_read_fail_loud(tmp_path):
    # 读取口 fail-loud(#2181):主人文件顶层没这个绑定(或形状坏)必须炸,
    # 不许静默拿旧镜像或空集放行。
    spec = importlib.util.spec_from_file_location(
        "check_data_license",
        Path(__file__).resolve().parents[3] / "scripts"
        / "check_data_license.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    p = tmp_path / "decl.py"
    p.write_text("OTHER = {'CC-BY-4.0'}\n", encoding="utf-8")
    with pytest.raises(ValueError, match="ALLOWED_LICENSES"):
        mod.read_allowed_licenses(p)


# ── 2b. 2026-12-22 事实包补充的词汇(cidr_rows / evidence /
#    ip_list.skip_lines / include_reliability)────────────────────────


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
    block = VALID_CSV.split("input: |\n")[1].split("  expect:")[0]
    return [r for r in _csv.reader(block.strip().splitlines())]


def test_include_reliability_true_adds_reliability_key(tmp_path):
    text = VALID_CSV.replace(
        "csv:\n", "csv:\n  include_reliability: true\n")
    errs, p = _validate(tmp_path, text)
    assert errs == [], errs
    cls, doc = _compile_valid(text, p)
    parsed = _bound(cls, doc, tmp_path).parse_row(_csv_data_rows()[1])
    assert parsed["reliability"] == 0.60
    cls2, doc2 = _compile_valid(VALID_CSV, p)
    parsed2 = _bound(cls2, doc2, tmp_path).parse_row(_csv_data_rows()[1])
    assert "reliability" not in parsed2


# ── 评审回修(#1795 review-1795)接线用例 ─────────────────────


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


def test_csv_header_misspelled_columns_are_red(tmp_path):
    """#1813 §3:声明的列名不在表头/名字全集里 = 校验失败,信息含漏掉
    的名字(旧 _csv_header_name_errors 的接线收进 _validate_csv_opts)。"""
    text = VALID_CSV.replace("from: threat", "from: threatt")
    errs, _p = _validate(tmp_path, text)
    assert any("threatt" in e["reason"] for e in errs), errs
    text2 = VALID_CSV.replace("ip_column: ip", "ip_column: ipp")
    errs2, _p2 = _validate(tmp_path, text2, "b.yaml")
    assert any("ipp" in e["reason"] for e in errs2), errs2
    text3 = VALID_CSV.replace("from: score, type: int", "from: scoree, type: int")
    errs3, _p3 = _validate(tmp_path, text3, "c.yaml")
    assert any("scoree" in e["reason"] for e in errs3), errs3   # extra 分组拼错


def test_csv_header_name_check_wired_into_declared_instances(
        tmp_path, patched_dirs):
    """接线:仓内列名拼错 → 抛;数据目录 → 记错跳过。"""
    repo, data = patched_dirs
    _write(repo, "badcol.yaml",
           VALID_CSV.replace("from: threat", "from: threatt"))
    with pytest.raises(RuntimeError) as ei:
        decl.declared_instances(tmp_path / "dataroot")
    assert "threatt" in str(ei.value)
    (repo / "badcol.yaml").unlink()   # 仓内修好,再验数据目录侧跳过
    _write(data, "badcol.yaml",
           VALID_CSV.replace("name: decl_sample_csv\nurl:",
                             "name: decl_data_csv\nurl:").replace(
               "filename: decl_sample_csv.csv",
               "filename: decl_data_csv.csv").replace(
               "from: threat", "from: threatt"))
    instances = decl.declared_instances(tmp_path / "dataroot")
    assert instances == []
    assert any("badcol.yaml" in e["file"] and "threatt" in e["reason"]
               for e in decl.declaration_errors())


# P2-5(#1795):嵌套段的未知键与非字符串值。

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


# P2-6(#1795):可选顶层字段透传到类属性(T2 迁移全靠它们)。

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


# ═══ #1813 M1:columns 字段映射(§7 的 22 条)══════════════════════


def _csv_yaml(csv_body: str, sample_input: str, expect_yaml: str,
              *, verdict="malicious", name="decl_m1") -> str:
    return f"""\
name: {name}
url: https://example.com/m1.csv
filename: {name}.csv
stale_days: 2
category: threat
reliability: 0.60
provenance_tier: B
publisher: P
attribution: {{name: N, url: "https://e.com/a"}}
data_license: MIT
fields: ["is_malicious"]
classification_type: blacklist
verdict: {verdict}
parser: csv
csv:
{csv_body}
sample:
  input: |
{sample_input}
  expect:
{expect_yaml}
"""


# 1. 旧键 = 校验失败「未知 csv 选项」
@pytest.mark.parametrize("oldkey,yaml_snip", [
    ("extra_columns", "  extra_columns:\n    asn: asn_col\n"),
    ("category_column", "  category_column: tags\n"),
    ("min_count", "  min_count:\n    column: hits\n    value: 3\n"
                  "    store_as: reporter_count\n"),
])
def test_old_csv_keys_are_unknown_options(tmp_path, oldkey, yaml_snip):
    body = ("  header: true\n  ip_column: ip\n" + yaml_snip)
    text = _csv_yaml(body, "    ip,label\n    203.0.113.7,mal\n",
                     "    - {_ip: 203.0.113.7, classification_type: blacklist,"
                     " verdict: malicious}")
    errs, _p = _validate(tmp_path, text)
    assert any("未知 csv 选项" in e["reason"] and oldkey in e["reason"]
               for e in errs), errs


# 2. _ip 当目标 → 校验错误
def test_underscore_targets_are_red(tmp_path):
    body = "  header: true\n  ip_column: ip\n  columns:\n    _ip: threat\n"
    text = _csv_yaml(body, "    ip,threat\n    203.0.113.7,malware\n",
                     "    - {_ip: 203.0.113.7, classification_type: blacklist,"
                     " verdict: malicious}")
    errs, _p = _validate(tmp_path, text)
    assert any("下划线开头" in e["reason"] for e in errs), errs


# 3. columns 里两列写同一个字段 → 拒绝重复键加载器报错,行号指第二个键
def test_duplicate_columns_key_rejected_by_loader(tmp_path):
    body = ("  header: true\n  ip_column: ip\n  columns:\n"
            "    comment: cmt1\n    comment: cmt2\n")
    text = _csv_yaml(
        body,
        "    ip,cmt1,cmt2\n    203.0.113.7,a,b\n",
        "    - {_ip: 203.0.113.7, classification_type: blacklist,"
        " verdict: malicious, comment: a, extra: {cmt2: b}}")
    p = _write(tmp_path, "decl.yaml", text)
    doc, _text, errs = decl._load_yaml(p)
    assert doc is None and errs
    assert "duplicate key" in errs[0]["reason"]
    assert "comment" in errs[0]["reason"]
    want_line = text.splitlines().index("    comment: cmt2") + 1
    assert errs[0]["line"] == want_line, errs   # 行号指第二个键


# 4. extra 保留键 + 表头列名撞保留键
def test_reserved_extra_keys_are_red(tmp_path):
    for rk in ("indicator_stix_id", "group_stix_id", "retention"):
        body = (f"  header: true\n  ip_column: ip\n  columns:\n"
                f"    extra:\n      {rk}: cmt\n")
        text = _csv_yaml(
            body, f"    ip,{rk}\n    203.0.113.7,x\n",
            "    - {_ip: 203.0.113.7, classification_type: blacklist,"
            " verdict: malicious}")
        errs, _p = _validate(tmp_path, text, f"{rk}.yaml")
        assert any(rk in e["reason"] for e in errs), (rk, errs)
    # 表头里有名为 retention 的列(未映射,unmapped keep 会进 extra)
    body = "  header: true\n  ip_column: ip\n"
    text = _csv_yaml(body, "    ip,retention\n    203.0.113.7,x\n",
                     "    - {_ip: 203.0.113.7, classification_type: blacklist,"
                     " verdict: malicious}")
    errs, _p = _validate(tmp_path, text, "b.yaml")
    assert any("retention" in e["reason"] for e in errs), errs


# 5. 列原文直接进 verdict(不带 values)→ 校验错误
def test_verdict_without_values_is_red(tmp_path):
    body = "  header: true\n  ip_column: ip\n  columns:\n    verdict: threat\n"
    text = _csv_yaml(body, "    ip,threat\n    203.0.113.7,malware\n",
                     "    - {_ip: 203.0.113.7, classification_type: blacklist,"
                     " verdict: malicious}")
    errs, _p = _validate(tmp_path, text)
    assert any("values" in e["reason"] for e in errs), errs


# 6. 前导零:声明 int 得 7;不声明留字符串 "007"
def test_leading_zero_int_vs_string(tmp_path):
    body = ("  header: true\n  ip_column: ip\n  columns:\n"
            "    extra:\n      score: {from: score, type: int}\n")
    text = _csv_yaml(body, "    ip,score\n    203.0.113.7,007\n",
                     "    - {_ip: 203.0.113.7, classification_type: blacklist,"
                     " verdict: malicious, extra: {score: 7}}")
    errs, p = _validate(tmp_path, text)
    assert errs == [], errs
    cls, doc = _compile_valid(text, p)
    got = _bound(cls, doc, tmp_path).parse_row(["203.0.113.7", "007"])
    assert got["extra"]["score"] == 7
    # 不声明类型:留字符串
    body2 = ("  header: true\n  ip_column: ip\n  columns:\n"
             "    extra:\n      score: score\n")
    text2 = _csv_yaml(body2, "    ip,score\n    203.0.113.7,007\n",
                      "    - {_ip: 203.0.113.7, classification_type: blacklist,"
                      " verdict: malicious, extra: {score: '007'}}")
    errs2, p2 = _validate(tmp_path, text2, "b.yaml")
    assert errs2 == [], errs2
    cls2, doc2 = _compile_valid(text2, p2)
    assert _bound(cls2, doc2, tmp_path).parse_row(
        ["203.0.113.7", "007"])["extra"]["score"] == "007"


# 7. 1_0 声明 type: int → 省略(严格整数,不认下划线)
def test_underscore_number_is_omitted(tmp_path):
    body = ("  header: true\n  ip_column: ip\n  columns:\n"
            "    extra:\n      score: {from: score, type: int}\n")
    text = _csv_yaml(body, "    ip,score\n    203.0.113.7,1_0\n",
                     "    - {_ip: 203.0.113.7, classification_type: blacklist,"
                     " verdict: malicious}")
    errs, p = _validate(tmp_path, text)
    assert errs == [], errs
    cls, doc = _compile_valid(text, p)
    got = _bound(cls, doc, tmp_path).parse_row(["203.0.113.7", "1_0"])
    assert "score" not in got.get("extra", {})


# 8. 空格子(只有空格)和 N/A 都不写字段(基准样例第三行已在
#    test_valid_csv_declaration 盖过;这里补「只有空格」)
def test_whitespace_only_cell_is_empty(tmp_path):
    body = ("  header: true\n  ip_column: ip\n  empty_values: [\"\"]\n"
            "  columns:\n    extra:\n      score: score\n")
    text = _csv_yaml(body, "    ip,score\n    203.0.113.7,   \n",
                     "    - {_ip: 203.0.113.7, classification_type: blacklist,"
                     " verdict: malicious}")
    errs, p = _validate(tmp_path, text)
    assert errs == [], errs
    cls, doc = _compile_valid(text, p)
    got = _bound(cls, doc, tmp_path).parse_row(["203.0.113.7", "   "])
    assert "extra" not in got


# 9. 坏整数进 asn 字段 → 该行字典没有 asn,别的键照在
def test_bad_int_field_omitted(tmp_path):
    body = ("  header: true\n  ip_column: ip\n  columns:\n"
            "    asn: asn_col\n")
    text = _csv_yaml(body, "    ip,asn_col\n    203.0.113.7,notanum\n",
                     "    - {_ip: 203.0.113.7, classification_type: blacklist,"
                     " verdict: malicious}")
    errs, p = _validate(tmp_path, text)
    assert errs == [], errs
    cls, doc = _compile_valid(text, p)
    got = _bound(cls, doc, tmp_path).parse_row(["203.0.113.7", "notanum"])
    assert "asn" not in got
    assert got["_ip"] == "203.0.113.7"


# 10. 坏日期省略;三种存量形状原样存
def test_bad_date_omitted_and_known_shapes_pass(tmp_path):
    body = ("  header: true\n  ip_column: ip\n  columns:\n"
            "    first_seen: seen\n")
    text = _csv_yaml(body, "    ip,seen\n    203.0.113.7,not-a-date\n",
                     "    - {_ip: 203.0.113.7, classification_type: blacklist,"
                     " verdict: malicious}")
    errs, p = _validate(tmp_path, text)
    assert errs == [], errs
    cls, doc = _compile_valid(text, p)
    got = _bound(cls, doc, tmp_path).parse_row(["203.0.113.7", "not-a-date"])
    assert "first_seen" not in got
    for shape in ("2026-11-19 17:51:49", "2026-10-11",
                  "2025-01-21T23:52:24.177Z"):
        got = _bound(cls, doc, tmp_path).parse_row(["203.0.113.7", shape])
        assert got["first_seen"] == shape


# 11. 值表外回落到声明值,原文留在 extra.threat(基准样例第三行,
#     test_valid_csv_declaration 已盖;这里再钉 values 命中路径在
#     include_reliability / evidence 并存时不串)


# 12. min 三种情形
def test_min_three_cases(tmp_path):
    body = ("  header: true\n  ip_column: ip\n  columns:\n"
            "    reporter_count: {from: hits, min: 3}\n")
    text = _csv_yaml(
        body,
        "    ip,hits\n    203.0.113.7,5\n    198.51.100.9,2\n"
        "    198.51.100.10,abc\n    198.51.100.11\n",
        "    - {_ip: 203.0.113.7, classification_type: blacklist,"
        " verdict: malicious, reporter_count: 5}\n"
        "    - {_ip: 198.51.100.11, classification_type: blacklist,"
        " verdict: malicious}")
    errs, p = _validate(tmp_path, text)
    assert errs == [], errs
    cls, doc = _compile_valid(text, p)
    inst = _bound(cls, doc, tmp_path)
    got = inst.parse_row(["203.0.113.7", "5"])
    assert got["reporter_count"] == 5           # 达标存整数
    assert inst.parse_row(["198.51.100.9", "2"]) is None      # 小于门槛丢行
    assert inst.parse_row(["198.51.100.10", "abc"]) is None   # 转不了丢行
    got = inst.parse_row(["198.51.100.11"])     # 列不存在照收,不写字段
    assert got is not None and "reporter_count" not in got
    assert inst.parse_row(["198.51.100.12", ""]) is None   # 空格子过不了门槛,丢行


# 12b. 列表字段不写 split = 校验失败(纯改名与 {from:} 两种写法都挡)
def test_list_field_without_split_is_red(tmp_path):
    for frag, tag in (("    native_categories: tags\n", "纯改名"),
                      ("    native_categories: {from: tags}\n", "{from:}")):
        body = f"  header: true\n  ip_column: ip\n  columns:\n{frag}"
        text = _csv_yaml(body, "    ip,tags\n    203.0.113.7,c2|botnet\n",
                         "    - {_ip: 203.0.113.7, classification_type: blacklist,"
                         " verdict: malicious}")
        errs, _p = _validate(tmp_path, text, f"{tag}.yaml")
        assert any("split" in e["reason"] for e in errs), (tag, errs)


# 12c. date: 四种行为 + 写在非日期目标上报错
def test_date_option_formats(tmp_path):
    cls_cases = [
        ('{from: seen, date: "%Y-%m-%d"}', "2026-12-01",
         "2026-12-01T00:00:00"),
        ("{from: seen, date: epoch}", "1735689600", "2025-01-01T00:00:00Z"),
        ("{from: seen, date: epoch_ms}", "1735689600000",
         "2025-01-01T00:00:00Z"),
    ]
    for i, (opt, cell, want) in enumerate(cls_cases):
        body = ("  header: true\n  ip_column: ip\n  columns:\n"
                f"    first_seen: {opt}\n")
        text = _csv_yaml(body, f"    ip,seen\n    203.0.113.7,{cell}\n",
                         "    - {_ip: 203.0.113.7, classification_type: blacklist,"
                         " verdict: malicious}")
        errs, p = _validate(tmp_path, text, f"date{i}.yaml")
        assert errs == [], (opt, errs)
        cls, doc = _compile_valid(text, p)
        got = _bound(cls, doc, tmp_path).parse_row(["203.0.113.7", cell])
        assert got["first_seen"] == want, (opt, got)
    # 坏值省略字段
    body = ("  header: true\n  ip_column: ip\n  columns:\n"
            "    first_seen: {from: seen, date: '%Y-%m-%d'}\n")
    text = _csv_yaml(body, "    ip,seen\n    203.0.113.7,nope\n",
                     "    - {_ip: 203.0.113.7, classification_type: blacklist,"
                     " verdict: malicious}")
    errs, p = _validate(tmp_path, text, "datebad.yaml")
    assert errs == [], errs
    cls, doc = _compile_valid(text, p)
    got = _bound(cls, doc, tmp_path).parse_row(["203.0.113.7", "nope"])
    assert "first_seen" not in got


def test_date_on_non_date_target_is_red(tmp_path):
    body = ("  header: true\n  ip_column: ip\n  columns:\n"
            "    comment: {from: cmt, date: epoch}\n")
    text = _csv_yaml(body, "    ip,cmt\n    203.0.113.7,1\n",
                     "    - {_ip: 203.0.113.7, classification_type: blacklist,"
                     " verdict: malicious}")
    errs, _p = _validate(tmp_path, text)
    assert any("date 只用于" in e["reason"] for e in errs), errs


# 12d. values / date 写在 extra 分组键上 = 校验失败(P2-1)
def test_values_and_date_on_extra_key_are_red(tmp_path):
    for frag, needle in (("      t: {from: cmt, values: {a: b}}\n", "values"),
                         ("      d: {from: cmt, date: epoch}\n", "date 只用于")):
        body = ("  header: true\n  ip_column: ip\n  columns:\n"
                "    extra:\n" + frag)
        text = _csv_yaml(body, "    ip,cmt\n    203.0.113.7,x\n",
                         "    - {_ip: 203.0.113.7, classification_type: blacklist,"
                         " verdict: malicious}")
        errs, _p = _validate(tmp_path, text, f"xv{needle}.yaml")
        assert any(needle in e["reason"] for e in errs), (needle, errs)


# 12e. min 只许整数目标(P2-4)
def test_min_requires_int_target(tmp_path):
    body = ("  header: true\n  ip_column: ip\n  columns:\n"
            "    comment: {from: hits, min: 3}\n")
    text = _csv_yaml(body, "    ip,hits\n    203.0.113.7,5\n",
                     "    - {_ip: 203.0.113.7, classification_type: blacklist,"
                     " verdict: malicious}")
    errs, _p = _validate(tmp_path, text)
    assert any("min" in e["reason"] for e in errs), errs


# 12f. extra 分组的 type: float / bool;坏小数与坏布尔省略;values 用在
#      classification_type;split 用在 extra 键上(P2-7 未覆盖分支)
def test_extra_type_float_bool_and_branches(tmp_path):
    body = ("  header: true\n  ip_column: ip\n  columns:\n"
            "    classification_type: {from: t, values: {c2: c2-server}}\n"
            "    extra:\n"
            "      f: {from: f, type: float}\n"
            "      b: {from: b, type: bool}\n"
            "      lst: {from: tags, split: '|'}\n")
    text = _csv_yaml(
        body,
        "    ip,t,f,b,tags\n"
        "    203.0.113.7,c2,1.5,yes,x|y\n"
        "    198.51.100.9,c2,bad,zz,\n",
        "    - {_ip: 203.0.113.7, classification_type: c2-server,"
        " verdict: malicious, extra: {f: 1.5, b: true, lst: [x, y]}}\n"
        "    - {_ip: 198.51.100.9, classification_type: c2-server,"
        " verdict: malicious}")
    errs, p = _validate(tmp_path, text)
    assert errs == [], errs
    cls, doc = _compile_valid(text, p)
    got = _bound(cls, doc, tmp_path).parse_row(["203.0.113.7", "c2", "1.5",
                                                "yes", "x|y"])
    assert got["classification_type"] == "c2-server"
    assert got["extra"] == {"t": "c2", "f": 1.5, "b": True, "lst": ["x", "y"]}
    got2 = _bound(cls, doc, tmp_path).parse_row(["198.51.100.9", "c2", "bad",
                                                 "zz", ""])
    assert got2["extra"] == {"t": "c2"}   # 坏小数/坏布尔/空格子都省略;
    # values 的原文留档仍在(values 原文不是空格子)


# 13. 没映射的列进 extra;无表头无 names 时按 col_<列号>
def test_unmapped_columns_land_in_extra(tmp_path):
    # 基准样例的 type 列(在 test_valid_csv_declaration 里盖过);这里钉
    # 无表头无 names 的 col_<n> 命名。
    body = ("  header: false\n  ip_column: 0\n  columns:\n"
            "    comment: 1\n")
    text = _csv_yaml(body, "    203.0.113.7,mal,junk\n",
                     "    - {_ip: 203.0.113.7, classification_type: blacklist,"
                     " verdict: malicious, comment: mal, extra: {col_2: junk}}")
    errs, p = _validate(tmp_path, text)
    assert errs == [], errs
    cls, doc = _compile_valid(text, p)
    got = _bound(cls, doc, tmp_path).parse_row(["203.0.113.7", "mal", "junk"])
    assert got["extra"] == {"col_2": "junk"}


# 14. unmapped: drop → extra 只有显式键;values 原值仍在
def test_unmapped_drop(tmp_path):
    body = ("  header: true\n  ip_column: ip\n  unmapped: drop\n"
            "  columns:\n"
            "    verdict:\n      from: threat\n"
            "      values: {malware: malicious}\n"
            "    extra:\n      score: {from: score, type: int}\n")
    text = _csv_yaml(body,
                     "    ip,threat,junk,score\n"
                     "    203.0.113.7,malware,zzz,9\n",
                     "    - {_ip: 203.0.113.7, classification_type: blacklist,"
                     " verdict: malicious, extra: {threat: malware, score: 9}}")
    errs, p = _validate(tmp_path, text)
    assert errs == [], errs
    cls, doc = _compile_valid(text, p)
    got = _bound(cls, doc, tmp_path).parse_row(
        ["203.0.113.7", "malware", "zzz", "9"])
    assert got["extra"] == {"threat": "malware", "score": 9}   # junk 被丢


# 15. evidence 配 csv 生效;撞名与不认识的键 = 校验错误
# 15b. 顶层 evidence 不许写 reliability(P2-6);csv 下不许写 extra(P2-3)
def test_evidence_reliability_and_extra_rejected(tmp_path):
    body = "  header: true\n  ip_column: ip\n  columns:\n    comment: label\n"
    base = _csv_yaml(body, "    ip,label\n    203.0.113.7,mal\n",
                     "    - {_ip: 203.0.113.7, classification_type: blacklist,"
                     " verdict: malicious, comment: mal}")
    bad = base.replace("parser: csv\n",
                       "parser: csv\nevidence:\n  reliability: 0.60\n")
    errs, _p = _validate(tmp_path, bad, "rel.yaml")
    assert any("reliability" in e["reason"] and "顶层" in e["reason"]
               for e in errs), errs
    bad2 = base.replace("parser: csv\n",
                        "parser: csv\nevidence:\n  extra: {a: 1}\n")
    errs2, _p2 = _validate(tmp_path, bad2, "ex.yaml")
    assert any("extra" in e["reason"] and "覆盖" in e["reason"]
               for e in errs2), errs2


def test_evidence_with_csv(tmp_path):
    body = ("  header: true\n  ip_column: ip\n  columns:\n"
            "    comment: label\n")
    good = _csv_yaml(
        body + "  # evidence 常量进每一行\n",
        "    ip,label\n    203.0.113.7,mal\n",
        "    - {_ip: 203.0.113.7, classification_type: blacklist,"
        " verdict: malicious, comment: mal, is_vpn: true}")
    good = good.replace("parser: csv\n", "parser: csv\nevidence:\n  is_vpn: true\n")
    errs, p = _validate(tmp_path, good)
    assert errs == [], errs
    cls, doc = _compile_valid(good, p)
    got = _bound(cls, doc, tmp_path).parse_row(["203.0.113.7", "mal"])
    assert got["is_vpn"] is True
    # evidence 键与 columns 目标撞名
    bad = good.replace("evidence:\n  is_vpn: true\n",
                       "evidence:\n  comment: true\n")
    errs2, _p2 = _validate(tmp_path, bad, "b.yaml")
    assert any("撞名" in e["reason"] for e in errs2), errs2
    # evidence 里写不认识的键
    bad2 = good.replace("evidence:\n  is_vpn: true\n",
                        "evidence:\n  bogus_field: 1\n")
    errs3, _p3 = _validate(tmp_path, bad2, "c.yaml")
    assert any("evidence" in e["reason"] for e in errs3), errs3


# 16. header 缺省为真;names 与 header: true 互斥;names 重复
def test_header_default_true_and_names_rules(tmp_path):
    # header 不写:样例首行是表头,列名能用
    body = "  ip_column: ip\n  columns:\n    comment: label\n"
    text = _csv_yaml(body, "    ip,label\n    203.0.113.7,mal\n",
                     "    - {_ip: 203.0.113.7, classification_type: blacklist,"
                     " verdict: malicious, comment: mal}")
    errs, p = _validate(tmp_path, text)
    assert errs == [], errs
    cls, _ = _compile_valid(text, p)
    assert cls(data_dir=tmp_path).skip_lines == 1   # 缺省 header 并入
    # names 与缺省(=true)同写
    bad = _csv_yaml("  names: [ip, label]\n  ip_column: ip\n",
                    "    ip,label\n    203.0.113.7,mal\n",
                    "    - {_ip: 203.0.113.7, classification_type: blacklist,"
                    " verdict: malicious}")
    errs2, _p2 = _validate(tmp_path, bad, "b.yaml")
    assert any("names" in e["reason"] for e in errs2), errs2
    # names 有重复
    bad2 = _csv_yaml("  header: false\n  names: [ip, ip]\n  ip_column: ip\n",
                     "    203.0.113.7\n",
                     "    - {_ip: 203.0.113.7, classification_type: blacklist,"
                     " verdict: malicious}")
    errs3, _p3 = _validate(tmp_path, bad2, "c.yaml")
    assert any("互不相同" in e["reason"] for e in errs3), errs3


# 17 已并入 test_csv_header_misspelled_columns_are_red(上面)


# 18. expect 类型陷阱:时间对象 / 非布尔键上的布尔
def test_expect_type_traps(tmp_path):
    body = ("  header: true\n  ip_column: ip\n  columns:\n"
            "    last_seen: seen\n    extra:\n      score: score\n")
    base_input = "    ip,seen,score\n    203.0.113.7,2026-12-01,x\n"
    ok_row = ("    - {_ip: 203.0.113.7, classification_type: blacklist,"
              " verdict: malicious, last_seen: '2026-12-01', extra: {score: x}}")
    # 没加引号的时间
    bad = _csv_yaml(body, base_input,
                    "    - {_ip: 203.0.113.7, classification_type: blacklist,"
                    " verdict: malicious, last_seen: 2026-12-01 08:12:31,"
                    " extra: {score: x}}")
    errs, _p = _validate(tmp_path, bad)
    assert any("加引号" in e["reason"] for e in errs), errs
    # no 落在非布尔键上(YAML 读成布尔)
    bad2 = _csv_yaml(body, base_input,
                     "    - {_ip: 203.0.113.7, classification_type: blacklist,"
                     " verdict: malicious, last_seen: '2026-12-01',"
                     " extra: {score: no}}")
    errs2, _p2 = _validate(tmp_path, bad2, "b.yaml")
    assert any("加引号" in e["reason"] for e in errs2), errs2
    # is_vpn: true 不报错
    body3 = "  header: true\n  ip_column: ip\n  columns:\n    is_vpn: flag\n"
    text3 = _csv_yaml(body3, "    ip,flag\n    203.0.113.7,yes\n",
                      "    - {_ip: 203.0.113.7, classification_type: blacklist,"
                      " verdict: malicious, is_vpn: true}")
    errs3, _p3 = _validate(tmp_path, text3, "c.yaml")
    assert errs3 == [], errs3


# 19. 样例盖不到的映射
def test_mapping_not_covered_by_sample(tmp_path):
    body = ("  header: true\n  ip_column: ip\n  columns:\n"
            "    comment: cmt\n")
    # 该列全是空格子:映射从不产出值,expect 里也没有 comment → 对拍先过,
    # 盖不到的映射由覆盖检查抓(映射永不生效 = 写了白写)。
    text = _csv_yaml(body, "    ip,cmt\n    203.0.113.7,\n",
                     "    - {_ip: 203.0.113.7, classification_type: blacklist,"
                     " verdict: malicious}")
    p = _write(tmp_path, "decl.yaml", text)
    import yaml
    doc = yaml.safe_load(text)
    cls, _ = _compile_valid(text, p)
    errs = decl._sample_errors(doc, p, cls)
    assert errs and any("盖不到" in e for e in errs), errs


# 20. 样例对拍比整份:改错一个字段 → 报实际值与期望值
def test_sample_full_dict_compare(tmp_path):
    p = _write(tmp_path, "decl.yaml", VALID_CSV)
    import yaml
    doc = yaml.safe_load(VALID_CSV)
    cls, _ = _compile_valid(VALID_CSV, p)
    doc["sample"]["expect"][0]["extra"]["score"] = 999   # 改错一个字段
    errs = decl._sample_errors(doc, p, cls)
    assert errs and "999" in errs[0] and "85" in errs[0]


# 21. 顶层 verdict: "" 走完建库再 query 仍是空串
def test_verdict_empty_string_survives_rebuild_and_query(tmp_path):
    body = ("  header: true\n  ip_column: ip\n  columns:\n"
            "    comment: label\n")
    text = _csv_yaml(
        body, "    ip,label\n    203.0.113.7,mal\n",
        "    - {_ip: 203.0.113.7, classification_type: blacklist,"
        " verdict: '', comment: mal}", verdict="''")
    p = _write(tmp_path, "decl.yaml", text)
    import yaml
    doc = yaml.safe_load(text)
    errs = decl.validate_declaration(
        doc, p, known_names=NAMES, known_filenames=FILENAMES,
        reliability_tiers=TIERS, text=text)
    assert errs == [], errs
    cls, _ = _compile_valid(text, p)
    inst = cls(data_dir=tmp_path)
    inst._path.write_text("ip,label\n203.0.113.7,mal\n")
    assert inst.rebuild() == 1
    rows = inst.query("203.0.113.7")
    assert rows and rows[0]["verdict"] == ""   # 弃权不被兑底成恶意


# 22. 走完建库一例:rebuild → query 每行 = expect 去掉 _ip;
#     not-an-ip 查不到;rebuild 返回 = 不同地址数
def test_full_rebuild_and_query(tmp_path):
    import yaml
    p = _write(tmp_path, "decl.yaml", VALID_CSV)
    doc, _text, errs = decl._load_yaml(p)
    assert errs == []
    errs2 = decl.validate_declaration(
        doc, p, known_names=NAMES, known_filenames=FILENAMES,
        reliability_tiers=TIERS, text=VALID_CSV)
    assert errs2 == [], errs2
    cls, _ = _compile_valid(VALID_CSV, p)
    inst = cls(data_dir=tmp_path)
    block = VALID_CSV.split("input: |\n")[1].split("  expect:")[0]
    inst._path.write_text(block.strip() + "\n")
    want = yaml.safe_load(VALID_CSV)["sample"]["expect"]
    assert inst.rebuild() == 2   # 两个地址、三条证据
    for w in want:
        ip = w["_ip"]
        rows = inst.query(ip)
        expect_row = {k: v for k, v in w.items() if k != "_ip"}
        # 同地址多证据:expect 每行都要在 query 结果里(LMDB 去重不添不减)
        assert any(r == expect_row for r in rows), (ip, rows, expect_row)
    assert inst.query("203.0.113.99") == {}   # 样例之外的地址恒空;
    # 坏 IP 行被丢已由 rebuild() == 2 钉住(地址数 2,not-an-ip 不入)


# ── 评审 review-1795-r2 三修的接线用例(移植,样例 replace 适配 #1813 新夹具)──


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

# P1-2:header: true 配空样例(input: "" + expect: [])不能在 build()
# 的 splitlines()[0] 抛 IndexError(不在错误清单路上);要收成正常的
# RuntimeError(仓内语义)。

def test_csv_header_true_empty_sample_is_runtime_error(tmp_path, patched_dirs):
    repo, _data = patched_dirs
    text = VALID_CSV.replace(
        "  input: |\n    ip,threat,type,last_seen,tags,score\n"
        "    198.51.100.7,malware,c2,2026-12-01 08:12:31,\"c2|botnet\",85\n"
        "    203.0.113.9,scanner,bruteforce,2026-12-02,scanner,42\n"
        "    203.0.113.9,proxy,proxy,N/A,,\n"
        "    not-an-ip,malware,c2,2026-12-01,c2,70\n",
        '  input: ""')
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
        "sample:\n  input: |\n    ip,threat,type,last_seen,tags,score\n",
        "sample:\n  input: |\n    # 前面一行说明\n"
        "    ip,threat,type,last_seen,tags,score\n")
    _write(repo, "skiphdr.yaml", text)
    instances = decl.declared_instances(tmp_path / "dataroot")
    assert [s.name for s in instances] == ["decl_sample_csv"]
    inst = instances[0]
    assert inst.skip_lines == 2   # skip_lines 1 + 表头 1
    inst._decl_bind = decl._sample_bind(__import__("yaml").safe_load(text))
    got = inst.parse_row(["203.0.113.7", "malware", "c2",
                          "2026-12-01 08:12:31", "c2|botnet", "85"])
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


# ── #1814:真表头核对、列名运行时对照与丢行统计 ────────────────────



# Q23(task-T6 R3):extra: 分组下的映射带 split——split 产出的列表
# 值不能把 values_covered 这个 set 炸成 TypeError(unhashable type:
# 'list'),--validate 要正常通过且样例对拍通过。对照:native_categories
# 上的 split 本来就 OK(不在 extra 分组下)。

def test_extra_split_mapping_extra_values_covered_hashable(tmp_path):
    """Q23(task-T6 R3):extra: 分组下的映射带 split——split 产出的列表值
    会进 values_covered 这个 set,不先规范成可哈希,_sample_errors 在
    values_covered.add 上炸 TypeError(unhashable type: 'list'),校验
    器把它整包吞成「编译/样例执行失败」而不是逐条报样例错误。对照:
    native_categories 上的 split 本来就 OK(不在 extra 分组下)。"""
    import yaml
    text = VALID_CSV.replace(
        'extra:\n      score: {from: score, type: int}',
        'extra:\n      score: {from: score, type: int}\n'
        '      tag: {from: tags, split: "|"}')
    # expect 里 extra.tag 真带 split 产出的列表值,且样例要整体对上,
    # _sample_errors 才会走到 values_covered。
    for a, b in [
        ('extra: {threat: malware, type: c2, score: 85}',
         'extra: {threat: malware, type: c2, score: 85, tag: [c2, botnet]}'),
        ('extra: {threat: scanner, type: bruteforce, score: 42}',
         'extra: {threat: scanner, type: bruteforce, score: 42, tag: [scanner]}'),
    ]:
        text = text.replace(a, b)
    p = _write(tmp_path, "decl.yaml", text)
    doc = yaml.safe_load(text)
    cls, _ = _compile_valid(text, p)
    errs = decl._sample_errors(doc, p, cls)
    assert errs == [], errs
def test_real_header_column_swap_binds_by_name(tmp_path):
    """真文件表头把 threat 与 tags 两列对调:声明按名字写,取值仍按
    名字对(改前按样例里的位置取,读到错的列)。"""
    errs, p = _validate(tmp_path, VALID_CSV)
    assert errs == []
    cls, _doc = _compile_valid(VALID_CSV, p)
    inst = cls(data_dir=tmp_path)
    swapped = ("ip,tags,type,last_seen,threat,score\n"
               "198.51.100.7,c2|botnet,c2,2026-12-01 08:12:31,malware,85\n")
    inst.parse_raw(swapped.encode("utf-8"))
    row = ["198.51.100.7", "c2|botnet", "c2", "2026-12-01 08:12:31",
           "malware", "85"]
    parsed = inst.parse_row(row)
    assert parsed["verdict"] == "malicious"
    assert parsed["native_categories"] == ["c2", "botnet"]
    assert parsed["extra"]["threat"] == "malware"
    assert parsed["extra"]["score"] == 85


def test_declared_name_missing_in_real_header_raises_keeps_old_file(
        tmp_path):
    """声明的列名不在真表头 → parse_raw 抛 RuntimeError(信息含缺的
    名字);走 download() 旧文件字节不变(照 T1 同款写法)。"""
    import ipdb._sources._download as dl_mod
    errs, _p = _validate(tmp_path, VALID_CSV)
    assert errs == []
    cls, _ = _compile_valid(VALID_CSV, _p)
    inst = cls(data_dir=tmp_path)
    raw_old = b"ip,threat\n203.0.113.7,malware\n"
    inst._path.write_bytes(raw_old)
    body = (b"ip,threat,type,last_seen,tags\n"
            b"198.51.100.7,malware,c2,2026-12-01,c2\n")   # 缺 score 列

    def fake_download(url, dest, token=None, **kw):
        dest.write_bytes(body)
    import pytest
    monkey = pytest.MonkeyPatch()
    monkey.setattr(dl_mod, "download_file", fake_download)
    try:
        with pytest.raises(RuntimeError, match="score"):
            inst.download()
    finally:
        monkey.undo()
    assert inst._path.read_bytes() == raw_old


# P1-1 二修:ip_column 也进真表头核对名单——上游把 IP 列改名时
# 下载期就抛带列名的「声明列不在表头里」,不是走查首行的 TypeError。

def test_ip_column_missing_in_real_header_raises(tmp_path):
    """真表头把 ip 列改成 addr(其余列不变)→ parse_raw 抛
    RuntimeError,信息含 ip_column 声明的列名 ip(与其它声明列
    同一句式)。"""
    errs, p = _validate(tmp_path, VALID_CSV)
    assert errs == [], errs
    cls, _ = _compile_valid(VALID_CSV, p)
    raw = (b"addr,threat,type,last_seen,tags,score\n"
           b"198.51.100.7,malware,c2,2026-12-01 08:12:31,c2|botnet,85\n")
    with pytest.raises(RuntimeError) as ei:
        cls(data_dir=tmp_path).parse_raw(raw)
    assert "'ip'" in str(ei.value) and "不在表头里" in str(ei.value)


def test_int_column_absent_in_all_rows_raises(tmp_path):
    """按列号声明的列在所有行里都不存在(所有行都太短)→ 抛,信息含
    那个列号。"""
    body = ("  header: false\n  ip_column: 0\n  columns:\n"
            "    comment: 1\n")
    text = _csv_yaml(body, "    203.0.113.7\n",
                     "    - {_ip: 203.0.113.7, classification_type: blacklist,"
                     " verdict: malicious}")
    errs, p = _validate(tmp_path, text)
    assert errs == [], errs
    cls, _ = _compile_valid(text, p)
    raw = "203.0.113.7\n198.51.100.9\n".encode("utf-8")
    with pytest.raises(RuntimeError) as ei:
        cls(data_dir=tmp_path).parse_raw(raw)
    assert "不存在" in str(ei.value) and "1" in str(ei.value)


def test_duplicate_header_names_raise(tmp_path):
    """表头两格同名 → 抛,信息含重复的名字。"""
    body = ("  header: true\n  ip_column: ip\n  columns:\n"
            "    comment: label\n")
    text = _csv_yaml(body, "    ip,label\n    203.0.113.7,mal\n",
                     "    - {_ip: 203.0.113.7, classification_type: blacklist,"
                     " verdict: malicious, comment: mal}")
    errs, p = _validate(tmp_path, text)
    assert errs == [], errs
    cls, _ = _compile_valid(text, p)
    raw = b"ip,label,label\n203.0.113.7,mal,x\n"
    with pytest.raises(RuntimeError) as ei:
        cls(data_dir=tmp_path).parse_raw(raw)
    assert "'label'" in str(ei.value)


def test_bom_header_first_column_bindable(tmp_path):
    """带 BOM 的表头认得出:第一列的列名能按名字取到值(纯函数一步
    + parse_raw 一整遍)。"""
    cells = decl._header_cells("\ufeffip,score", ",")
    assert cells == ["ip", "score"]
    assert decl._bind_header(cells, ("ip",)) == {"ip": 0, "score": 1}
    body = ("  header: true\n  ip_column: ip\n  columns:\n"
            "    extra:\n      score: score\n")
    text = _csv_yaml(body, "    ip,score\n    203.0.113.7,5\n",
                     "    - {_ip: 203.0.113.7, classification_type: blacklist,"
                     " verdict: malicious, extra: {score: '5'}}")
    errs, p = _validate(tmp_path, text)
    assert errs == [], errs
    cls, _ = _compile_valid(text, p)
    raw = "\ufeffip,score\n203.0.113.7,5\n".encode("utf-8")
    inst = cls(data_dir=tmp_path)
    inst.parse_raw(raw)
    assert inst.parse_row(["203.0.113.7", "5"])["extra"]["score"] == "5"


def test_detail_cap_lists_exactly_twenty(tmp_path, caplog):
    """明细封顶证红(P2-5):25 条坏 IP + 1 条带空 score 格子的好行 →
    恰好 20 条 WARNING、omissions 行带 listed=20(封顶逻辑删掉该红;
    没有省略时 omissions 行不打,所以好行特意带一个空格子产生省略)。"""
    import logging
    body = ("  header: true\n  ip_column: ip\n  columns:\n"
            "    extra:\n      score: score\n")
    text = _csv_yaml(body, "    ip,score\n    203.0.113.1,\n",
                     "    - {_ip: 203.0.113.1, classification_type: blacklist,"
                     " verdict: malicious}")
    errs, p = _validate(tmp_path, text)
    assert errs == [], errs
    cls, _ = _compile_valid(text, p)
    lines = ["ip,score", "203.0.113.1,"]
    lines += [f"not-an-ip-{i},x" for i in range(25)]
    raw = ("\n".join(lines) + "\n").encode("utf-8")
    with caplog.at_level(logging.INFO, logger="ipdb._declarations"):
        cls(data_dir=tmp_path).parse_raw(raw)
    msgs = [r.getMessage() for r in caplog.records]
    issue_msgs = [m for m in msgs if m.startswith("declared csv row issue:")]
    assert len(issue_msgs) == 20
    om_line = next(m for m in msgs if m.startswith("declared csv omissions:"))
    assert "score=1/convert=0" in om_line and "listed=20" in om_line


def test_header_cell_looking_like_address_raises(tmp_path):
    """表头某格像地址 → 抛,信息含「header: false」。"""
    body = ("  header: true\n  ip_column: ip\n  columns:\n"
            "    comment: label\n")
    text = _csv_yaml(body, "    ip,label\n    203.0.113.7,mal\n",
                     "    - {_ip: 203.0.113.7, classification_type: blacklist,"
                     " verdict: malicious, comment: mal}")
    errs, p = _validate(tmp_path, text)
    assert errs == [], errs
    cls, _ = _compile_valid(text, p)
    raw = b"ip,203.0.113.5\n203.0.113.7,mal\n"
    with pytest.raises(RuntimeError, match="header: false"):
        cls(data_dir=tmp_path).parse_raw(raw)


def test_download_walk_logs_stats_and_detail_cap(tmp_path, caplog):
    """统计与明细:6 行样例(1 空 IP、1 坏 IP、1 低于门槛、1 坏整数、
    2 好)→ 三行统计数字对;明细 ≤ 20 行。"""
    import logging
    body = ("  header: true\n  ip_column: ip\n  columns:\n"
            "    reporter_count: {from: hits, min: 3}\n"
            "    extra:\n      score: {from: score, type: int}\n")
    text = _csv_yaml(
        body,
        "    ip,hits,score\n    203.0.113.1,5,1\n",
        "    - {_ip: 203.0.113.1, classification_type: blacklist,"
        " verdict: malicious, reporter_count: 5, extra: {score: 1}}")
    errs, p = _validate(tmp_path, text)
    assert errs == [], errs
    cls, _ = _compile_valid(text, p)
    raw = ("\n".join([
        "ip,hits,score",
        "203.0.113.1,5,1",          # 好
        "203.0.113.2,5,2",          # 好
        ",5,3",                     # IP 空
        "not-an-ip,5,4",            # IP 坏
        "203.0.113.5,2,5",          # 低于门槛
        "203.0.113.6,5,zz",         # 坏整数 = 字段省略
    ]) + "\n").encode("utf-8")
    with caplog.at_level(logging.INFO, logger="ipdb._declarations"):
        cls(data_dir=tmp_path).parse_raw(raw)
    msgs = [r.getMessage() for r in caplog.records]
    rows_line = next(m for m in msgs if m.startswith("declared csv rows:"))
    # 坏整数那行是「字段省略」不是丢行:kept=3(含它)、omitted=1。
    assert ("source=decl_m1 kept=3 dropped=3 field_omitted=1"
            in rows_line)
    drops_line = next(m for m in msgs if m.startswith("declared csv drops:"))
    assert "ip_empty=1" in drops_line and "ip_bad=1" in drops_line \
        and "min=1" in drops_line
    om_line = next(m for m in msgs if m.startswith("declared csv omissions:"))
    assert "score=0/convert=1" in om_line
    issue_msgs = [m for m in msgs if m.startswith("declared csv row issue:")]
    assert len(issue_msgs) == 3          # 省略不打明细,只有丢行三种
    assert any("line=4" in m and "problem=ip_empty" in m for m in issue_msgs)
    assert any("line=5" in m and "problem=ip_bad" in m for m in issue_msgs)
    assert any("line=6" in m and "problem=min" in m for m in issue_msgs)
    assert all("listed=20" not in m for m in msgs)


def test_rebuild_checks_real_header_and_inprocess_lane(tmp_path):
    """重建期也核对:数据文件表头列名对不上 → rebuild() 抛
    RuntimeError(不写库);同一实例先 parse_raw 再 rebuild() 两遍都
    正常(进程内车道,第二遍不把表头当数据)。"""
    errs, p = _validate(tmp_path, VALID_CSV)
    assert errs == []
    cls, _doc = _compile_valid(VALID_CSV, p)
    inst = cls(data_dir=tmp_path)
    bad = ("ip,wrong,type,last_seen,tags,score\n"
           "198.51.100.7,malware,c2,2026-12-01,c2,85\n")
    inst._path.write_text(bad, encoding="utf-8")
    with pytest.raises(RuntimeError, match="threat"):
        inst.rebuild()
    good = ("ip,threat,type,last_seen,tags,score\n"
            "198.51.100.7,malware,c2,2026-12-01,c2,85\n")
    inst._path.write_text(good, encoding="utf-8")
    inst.parse_raw(good.encode("utf-8"))
    n1 = inst.rebuild()
    assert n1 >= 1
    n2 = inst.rebuild()                  # 同一实例第二遍
    assert n2 == n1                      # 表头没被当数据,计数不翻倍


# ── #1834/Q22:数据目录声明的单人 publisher 按文件记 ERR 跳过 ─────────
# 规则本体在 _registry._publisher_table(len==1 且 pub != name 抛);数据
# 目录的声明若留到注册表层才炸,一个坏文件会让整个服务起不来——所以在
# scan 期就按文件判并记错跳过(坏文件 warn + skip、启动不挂)。

def test_data_single_publisher_flagged_skipped_and_validate_err(
        tmp_path, patched_dirs, capsys):
    repo, data = patched_dirs
    _write(data, "a.yaml", VALID_IP_LIST)   # publisher Example Lists ≠ name
    # 加载期:单文件失败记错跳过、继续启动(源不进注册表)
    instances = decl.declared_instances(tmp_path / "dataroot")
    assert instances == []
    errs = decl.declaration_errors()
    assert any("a.yaml" in e["file"] and "publisher" in e["reason"]
               for e in errs)
    # --validate:退 1 且输出含该文件的 ERR 行与原因
    rc = decl.main(["--validate"])
    out = capsys.readouterr().out
    assert rc == 1
    assert any(l.startswith("ERR") and "a.yaml" in l
               and "publisher" in l for l in out.splitlines())


def test_data_two_declarations_shared_publisher_ok(tmp_path, patched_dirs):
    repo, data = patched_dirs
    _write(data, "a.yaml", VALID_IP_LIST.replace(
        "decl_sample_list", "decl_a").replace(
        "publisher: Example Lists", "publisher: shared_pub"))
    _write(data, "b.yaml", VALID_IP_LIST.replace(
        "decl_sample_list", "decl_b").replace(
        "filename: decl_sample_list.txt", "filename: decl_b.txt").replace(
        "publisher: Example Lists", "publisher: shared_pub"))
    instances = decl.declared_instances(tmp_path / "dataroot")
    assert [s.name for s in instances] == ["decl_a", "decl_b"]
    assert decl.declaration_errors() == []


def test_data_publisher_matching_name_ok(tmp_path, patched_dirs):
    repo, data = patched_dirs
    _write(data, "a.yaml", VALID_IP_LIST.replace(
        "publisher: Example Lists", "publisher: decl_sample_list"))
    instances = decl.declared_instances(tmp_path / "dataroot")
    assert [s.name for s in instances] == ["decl_sample_list"]
    assert decl.declaration_errors() == []


def test_data_publisher_shared_with_python_source_ok(
        tmp_path, patched_dirs, monkeypatch):
    """数据声明的 publisher 若已有 Python 源在用,不算单人(不误报)。"""
    repo, data = patched_dirs
    _write(data, "a.yaml", VALID_IP_LIST.replace(
        "publisher: Example Lists", "publisher: acme_pub"))
    scan = decl.scan_data_sources(tmp_path / "dataroot",
                                  python_pubs={"ipsum": "acme_pub"})
    assert [s.name for s in scan.instances] == ["decl_sample_list"]
    assert scan.errors == []


def test_data_publisher_whitespace_flagged(tmp_path, patched_dirs):
    """带首尾空白的 publisher 是 _publisher_table 的另一条抛错形状,
    同类问题同待遇:scan 期按文件记 ERR,不留到注册表层炸启动。"""
    repo, data = patched_dirs
    _write(data, "a.yaml", VALID_IP_LIST.replace(
        "publisher: Example Lists", 'publisher: " spaced_pub "'))
    instances = decl.declared_instances(tmp_path / "dataroot")
    assert instances == []
    assert any("a.yaml" in e["file"] and "首尾空白" in e["reason"]
               for e in decl.declaration_errors())


def test_build_default_registry_survives_single_publisher_decl(
        tmp_path, monkeypatch):
    """工单复现口径:数据目录一份声明 publisher 与 name 不同且只有它
    一家在用 → 启动成功、该源不在注册表、错误清单有它。"""
    from ipdb import _registry as regmod
    import ipdb._logodds as _lo
    import ipdb._merge as merge_mod
    (tmp_path / "sources.d").mkdir()
    (tmp_path / "sources.d" / "priv.yaml").write_text(
        VALID_IP_LIST, encoding="utf-8")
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
        assert "decl_sample_list" not in inst.private_source_names()
        assert any("priv.yaml" in e["file"]
                   for e in decl.declaration_errors())
    finally:
        for table, snapshot in saved:
            table.clear()
            table.update(snapshot)


def test_env_data_dir_bad_decl_import_ok_and_validate_err(tmp_path):
    """工单复现的真实部署路径(#1834/Q22):IP_RADAR_DATA_DIR 指向含坏
    声明的数据目录时,import ipdb(启动即建注册表)不再 traceback;
    --validate 在同一环境退 1、打印该文件的 ERR 行,其余源照常 OK。
    import 缓存进程内测不准,用子进程跑。"""
    import os
    import subprocess
    import sys
    import ipdb as _ipdb
    d = tmp_path / "sources.d"
    d.mkdir()
    (d / "priv.yaml").write_text(VALID_IP_LIST, encoding="utf-8")
    env = dict(os.environ, IP_RADAR_DATA_DIR=str(tmp_path),
               PYTHONPATH=str(Path(_ipdb.__file__).parent.parent))
    r = subprocess.run([sys.executable, "-c", "import ipdb"], env=env,
                       capture_output=True, text=True, timeout=120)
    assert r.returncode == 0, r.stderr
    r = subprocess.run(
        [sys.executable, "-m", "ipdb._declarations", "--validate"],
        env=env, capture_output=True, text=True, timeout=120)
    assert r.returncode == 1, r.stdout + r.stderr
    assert "Traceback" not in r.stderr
    lines = r.stdout.splitlines()
    assert any(l.startswith("ERR") and "priv.yaml" in l
               and "publisher" in l for l in lines)
    # 仓内 sources.d(#1798 T2 批 1 起有 10 份声明)各自 OK 一行;
    # 数据目录坏文件被跳过后,错误清单里只有它自己。OK 行 = 仓内声明
    # 数 + 数据目录其余声明数(此处数据目录只有坏文件 → 只有仓内 10 行)。
    import ipdb._declarations as _d
    repo_ok = len(list(_d.repo_decl_dir().glob("*.yaml")))
    assert len([l for l in lines if l.startswith("OK")]) == repo_ok


# ── #1846:数据目录声明 republishes 引用未登记源名按文件记 ERR 跳过 ──
# 规则本体在 _registry._lineage_anchor_table(引用未登记名抛);
# 数据目录的声明留到注册表层才炸会让整个服务起不来——所以在 scan 期
# 就按文件判并记错跳过(#1834/Q22 单人 publisher 同款)。


def test_data_republishes_unknown_name_flagged_skipped_and_validate_err(
        tmp_path, patched_dirs, capsys):
    repo, data = patched_dirs
    _write(data, "a.yaml", VALID_IP_LIST.replace(
        "publisher: Example Lists", "publisher: decl_sample_list").replace(
        "parser: ip_list", "parser: ip_list\nrepublishes: [no_such_src]"))
    # 加载期:单文件失败记错跳过、继续启动(源不进注册表)
    instances = decl.declared_instances(tmp_path / "dataroot")
    assert instances == []
    errs = decl.declaration_errors()
    assert any("a.yaml" in e["file"] and "no_such_src" in e["reason"]
               for e in errs)
    # --validate:退 1 且输出含该文件的 ERR 行与原因
    rc = decl.main(["--validate"])
    out = capsys.readouterr().out
    assert rc == 1
    assert any(l.startswith("ERR") and "a.yaml" in l
               and "republishes" in l for l in out.splitlines())


def test_data_republishes_batch_internal_mutual_ok(tmp_path, patched_dirs):
    """两份数据目录声明互相引用(循环)都在本批,算登记:放行。"""
    repo, data = patched_dirs
    _write(data, "a.yaml", VALID_IP_LIST.replace(
        "decl_sample_list", "decl_a").replace(
        "filename: decl_sample_list.txt", "filename: decl_a.txt").replace(
        "parser: ip_list",
        "parser: ip_list\nrepublishes: [decl_b]"))
    _write(data, "b.yaml", VALID_IP_LIST.replace(
        "decl_sample_list", "decl_b").replace(
        "filename: decl_sample_list.txt", "filename: decl_b.txt").replace(
        "parser: ip_list",
        "parser: ip_list\nrepublishes: [decl_a]"))
    instances = decl.declared_instances(tmp_path / "dataroot")
    assert [s.name for s in instances] == ["decl_a", "decl_b"]
    assert decl.declaration_errors() == []


def test_data_republishes_python_source_ok(tmp_path, patched_dirs):
    """引用已登记的 Python 源名不误报(计数底册含 Python 源)。"""
    repo, data = patched_dirs
    # #1798 T2 批 1:greensnow 迁声明(不在 Python 源底册),改引用仍在
    # Python 底册的 spamhaus,测试意图(引用已登记 Python 源名不误报)不变。
    _write(data, "a.yaml", VALID_IP_LIST.replace(
        "publisher: Example Lists", "publisher: decl_sample_list").replace(
        "parser: ip_list", "parser: ip_list\nrepublishes: [spamhaus]"))
    instances = decl.declared_instances(tmp_path / "dataroot")
    assert [s.name for s in instances] == ["decl_sample_list"]
    assert decl.declaration_errors() == []


def test_data_republishes_referencing_skipped_batch_file_flagged(
        tmp_path, patched_dirs):
    """引用同批一份因单人 publisher 被跳过的文件 = 引用未登记名:
    引用方同待遇按文件记 ERR(它本来就不会进注册表)。"""
    repo, data = patched_dirs
    _write(data, "anchor.yaml", VALID_IP_LIST)   # 单人 publisher,会被跳
    _write(data, "child.yaml", VALID_IP_LIST.replace(
        "decl_sample_list", "decl_child").replace(
        "filename: decl_sample_list.txt", "filename: decl_child.txt").replace(
        "publisher: Example Lists", "publisher: decl_child").replace(
        "parser: ip_list",
        "parser: ip_list\nrepublishes: [decl_sample_list]"))
    instances = decl.declared_instances(tmp_path / "dataroot")
    assert instances == []
    reasons = {e["file"]: e["reason"] for e in decl.declaration_errors()}
    assert any("publisher" in r for f, r in reasons.items()
               if "anchor.yaml" in f)
    assert any("decl_sample_list" in r for f, r in reasons.items()
               if "child.yaml" in f)


def test_build_default_registry_survives_republishes_decl(
        tmp_path, monkeypatch):
    """工单复现口径:数据目录一份声明 republishes 引用未登记源名 →
    启动成功、该源不在注册表、错误清单有它。"""
    from ipdb import _registry as regmod
    import ipdb._logodds as _lo
    import ipdb._merge as merge_mod
    (tmp_path / "sources.d").mkdir()
    (tmp_path / "sources.d" / "priv.yaml").write_text(
        VALID_IP_LIST.replace(
            "publisher: Example Lists", "publisher: decl_sample_list").replace(
            "parser: ip_list",
            "parser: ip_list\nrepublishes: [ghost_src]"),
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
        assert "decl_sample_list" not in inst.private_source_names()
        assert any("priv.yaml" in e["file"]
                   for e in decl.declaration_errors())
    finally:
        for table, snapshot in saved:
            table.clear()
            table.update(snapshot)


def test_env_data_dir_bad_republishes_import_ok_and_validate_err(tmp_path):
    """工单复现的真实部署路径(#1846,同 #1834/Q22 口径):
    IP_RADAR_DATA_DIR 指向含坏声明的数据目录时,import ipdb(启动即
    建注册表)不再 traceback;--validate 在同一环境退 1、打印该文件
    的 ERR 行,其余源照常 OK。import 缓存进程内测不准,用子进程跑。"""
    import os
    import subprocess
    import sys
    import ipdb as _ipdb
    d = tmp_path / "sources.d"
    d.mkdir()
    (d / "priv.yaml").write_text(
        VALID_IP_LIST.replace(
            "publisher: Example Lists", "publisher: decl_sample_list").replace(
            "parser: ip_list",
            "parser: ip_list\nrepublishes: [ghost_src]"),
        encoding="utf-8")
    env = dict(os.environ, IP_RADAR_DATA_DIR=str(tmp_path),
               PYTHONPATH=str(Path(_ipdb.__file__).parent.parent))
    r = subprocess.run([sys.executable, "-c", "import ipdb"], env=env,
                       capture_output=True, text=True, timeout=120)
    assert r.returncode == 0, r.stderr
    r = subprocess.run(
        [sys.executable, "-m", "ipdb._declarations", "--validate"],
        env=env, capture_output=True, text=True, timeout=120)
    assert r.returncode == 1, r.stdout + r.stderr
    assert "Traceback" not in r.stderr
    lines = r.stdout.splitlines()
    assert any(l.startswith("ERR") and "priv.yaml" in l
               and "republishes" in l for l in lines)
    # #1798 T2 批 1 起仓内 sources.d 有声明,OK 行 = 仓内声明数。
    import ipdb._declarations as _d
    assert len([l for l in lines if l.startswith("OK")]) == \
        len(list(_d.repo_decl_dir().glob("*.yaml")))


def test_header_false_bind_does_not_read_file(tmp_path):
    """#1798 T2 批 2:header 为假的声明 csv 源,对照只由声明的 names 和
    delimiter 算出——数据文件不存在时 _bind_real_header 不抛、返回的
    对照等于按 names 建的对照;同一份声明把 header 改成 true 后,文件
    不存在时打开即炸(FileNotFoundError——_bind_real_header 只对
    「读不到表头行」抛 RuntimeError,缺文件是 open 原样抛)。钉现有
    行为,证红见工单。"""
    probe = tmp_path / "probe.yaml"
    probe.write_text("name: _hdr_false_probe\n", encoding="utf-8")
    doc = {
        "name": "_hdr_false_probe", "category": "threat",
        "url": "https://example.invalid/x", "filename": "hdr_false.txt",
        "stale_days": 1, "reliability": 0.55, "provenance_tier": "B",
        "publisher": "_hdr_false_probe",
        "attribution": {"name": "probe", "url": "https://example.invalid"},
        "data_license": "unknown",
        "classification_type": "blacklist", "verdict": "malicious",
        "fields": ["is_malicious"], "parser": "csv",
        "csv": {"header": False, "names": ["ip", "count"],
                "delimiter": "\t", "ip_column": "ip", "unmapped": "drop"},
        "sample": {"input": "1.2.3.4\t5\n", "expect": [{"_ip": "1.2.3.4",
                  "classification_type": "blacklist", "verdict": "malicious",
                  "reporter_count": 5}]},
    }
    cls = decl._compile(doc, "repo", probe)
    inst = cls(data_dir=tmp_path)          # 数据文件不存在
    bind = inst._bind_real_header()
    assert bind == {"ip": 0, "count": 1}, bind
    doc["csv"]["header"] = True
    cls2 = decl._compile(doc, "repo", probe)
    inst2 = cls2(data_dir=tmp_path)
    with pytest.raises(FileNotFoundError):
        inst2._bind_real_header()


# ── #1917:.yml 后缀与异后缀告警 ────────────────────────────────────

def _script_mod():
    """以独立模块载入 scripts/check_data_license.py(只用标准库+PyYAML,
    不建注册表)。"""
    import importlib.util
    path = (Path(__file__).resolve().parents[3] / "scripts"
            / "check_data_license.py")
    spec = importlib.util.spec_from_file_location(
        "check_data_license_1917", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_yml_declaration_is_scanned(tmp_path):
    """证红锚:#1917 病灶——.yml 声明此前被静默跳过;修后 _scan_dir 要
    把它当声明文件读出(doc 非 None、零加载错误)。"""
    p = _write(tmp_path, "decl_sample.yml", VALID_IP_LIST)
    scanned = decl._scan_dir(tmp_path)
    assert [s[0] for s in scanned] == [p]
    _p, doc, text, errs = scanned[0]
    assert doc is not None and errs == []
    assert doc.get("name") == "decl_sample_list"


def test_yml_suffix_case_insensitive(tmp_path):
    p = _write(tmp_path, "decl_sample.YML", VALID_IP_LIST)
    scanned = decl._scan_dir(tmp_path)
    assert [s[0] for s in scanned] == [p]


def test_other_suffix_skipped_with_warning(tmp_path, caplog):
    """异后缀(含编辑器备份 z.yaml~、无后缀件)不进清单且各打一行
    WARN;点开头隐藏件与 .py 源不告警(#1917 要求 ②)。"""
    import logging
    good = _write(tmp_path, "decl_sample.yml", VALID_IP_LIST)
    _write(tmp_path, "notes.json", "{}")
    _write(tmp_path, "backup.yaml~", VALID_IP_LIST)
    _write(tmp_path, "noext", "hello")
    _write(tmp_path, ".hidden", "x")
    _write(tmp_path, "code.py", "x = 1\n")
    with caplog.at_level(logging.WARNING, logger="ipdb._declarations"):
        scanned = decl._scan_dir(tmp_path)
    assert [s[0] for s in scanned] == [good]
    msgs = " ".join(r.getMessage() for r in caplog.records)
    assert "notes.json" in msgs
    assert "backup.yaml~" in msgs
    assert "noext" in msgs
    assert "code.py" not in msgs
    assert ".hidden" not in msgs


def test_validator_and_loader_agree_on_file_list(tmp_path):
    """校验器(scripts/check_data_license.py)与加载器对同一目录给出
    同一份声明文件清单(#1917 要求 ④):.yaml 与 .yml 都进、.json 不进。"""
    mod = _script_mod()
    _write(tmp_path, "a.yaml", VALID_IP_LIST)
    _write(tmp_path, "b.yml", VALID_CSV)
    _write(tmp_path, "c.json", "{}")
    loader = sorted(p.name for p, *_r in decl._scan_dir(tmp_path))
    validator = sorted(p.name for p in mod._declaration_files(tmp_path))
    assert loader == validator == ["a.yaml", "b.yml"]


def test_suffix_list_matches_script():
    """两侧共用同一份后缀清单(#1917 要求 ③):脚本刻意不 import ipdb,
    清单各持一份,由本测试钉住一致。"""
    mod = _script_mod()
    assert decl.DECL_SUFFIXES == mod.DECL_SUFFIXES == (".yaml", ".yml")


def test_repo_yml_reports_rename_error(tmp_path):
    """P1-2b(评审 r2):仓内口径只认 .yaml,遇 .yml 返回装载错误
    fail-loud 提示改名(不加载、不静默);校验器仓内半边同口径报错。"""
    mod = _script_mod()
    _write(tmp_path, "a.yaml", VALID_IP_LIST)
    b = _write(tmp_path, "b.yml", VALID_CSV)
    scanned = decl._scan_dir(tmp_path, suffixes=decl.REPO_DECL_SUFFIXES)
    by_name = {s[0].name: s for s in scanned}
    assert by_name["a.yaml"][1] is not None
    _p, doc, _t, errs = by_name["b.yml"]
    assert doc is None and errs and ".yml" in errs[0]["reason"]
    assert b.name in errs[0]["file"]
    val_errors = "\n".join(mod.check_declarations(tmp_path))
    assert "b.yml" in val_errors and "改名" in val_errors


def test_repo_readme_md_not_warned(tmp_path, caplog):
    """P1-1(评审 r2):仓内口径下 sources.d/README.md 是说明文件
    (Dockerfile COPY backend/ 带进镜像),不打异后缀 WARN;
    数据目录缺省口径不豁免 .md,照打。"""
    import logging
    _write(tmp_path, "README.md", "# docs\n")
    with caplog.at_level(logging.WARNING, logger="ipdb._declarations"):
        scanned = decl._scan_dir(tmp_path, suffixes=decl.REPO_DECL_SUFFIXES,
                                 ignored_suffixes=decl.REPO_IGNORED_SUFFIXES)
    assert scanned == []
    assert caplog.records == []
    with caplog.at_level(logging.WARNING, logger="ipdb._declarations"):
        decl._scan_dir(tmp_path)
    assert any("README.md" in r.getMessage() for r in caplog.records)


def test_same_stem_yaml_yml_data_dir_first_wins(tmp_path):
    """P2-1(评审 r2):数据目录同名 .yaml/.yml 并存时,先扫到的
    (.yaml,字典序)留下,后到的按「与另一份声明重名」记错跳过。"""
    d = tmp_path / "sources.d"
    d.mkdir()
    _write(d, "foo.yml", VALID_IP_LIST)
    _write(d, "foo.yaml", VALID_IP_LIST)
    insts, errs = decl._scan_data_yaml(
        tmp_path, frozenset(), frozenset(), TIERS,
        # 单人 publisher 检查(#1834/Q22)需要注册表里另有同 publisher
        # 的成员,否则唯一留下的 foo.yaml 也会被记错跳过。
        other_pubs={"some_other_src": "Example Lists"})
    assert len(insts) == 1
    reasons = " ".join(e["reason"] for e in errs)
    assert "重名" in reasons
    assert any(Path(e["file"]).name == "foo.yml" for e in errs)


def test_nonfile_decl_suffix_not_silent(tmp_path):
    """P2-2(评审 r2):名字带声明后缀的目录 / 悬空符号链接不再静默,
    照旧交 _load_yaml 折成「读不了」类错误。"""
    (tmp_path / "x.yaml").mkdir()
    target = tmp_path / "gone.yaml"
    target.write_text("name: x\n", encoding="utf-8")
    link = tmp_path / "y.yaml"
    link.symlink_to(target)
    target.unlink()
    scanned = decl._scan_dir(tmp_path)
    assert {s[0].name for s in scanned} == {"x.yaml", "y.yaml"}
    for _p, _doc, _t, errs in scanned:
        assert errs


def test_validate_skip_records_without_rewarn(tmp_path, caplog):
    """P2-4(评审 r2):warn_skipped=False 时不再打重复 WARN,
    跳过文件改经 skipped_out 记录(--validate 据此打行,P2-3)。"""
    import logging
    _write(tmp_path, "notes.json", "{}")
    rec: list[dict] = []
    with caplog.at_level(logging.WARNING, logger="ipdb._declarations"):
        scanned = decl._scan_dir(tmp_path, warn_skipped=False,
                                 skipped_out=rec)
    assert scanned == [] and caplog.records == []
    assert len(rec) == 1 and "已跳过" in rec[0]["reason"]


# ── #2388 波7(裁决 round2 Q5):算出的数据目录 == $IP_RADAR_DATA_DIR 或
# 文档缺省值 <backend>/data;数据目录声明的源 = 私源(rulings Q4,
# docs/research/2026-12-21-config-driven-sources/rulings.md)。真路径不指
# tmp:本波 __file__ 改 parents[1],repo 声明目录必须回指 backend/ipdb/sources.d。
def test_data_dir_is_env_or_doc_default(tmp_path, monkeypatch):
    from ipdb import _paths

    monkeypatch.setenv("IP_RADAR_DATA_DIR", str(tmp_path))
    assert _paths.data_dir() == tmp_path
    assert decl.data_decl_dir(_paths.data_dir()) == tmp_path / "sources.d"
    monkeypatch.delenv("IP_RADAR_DATA_DIR")
    assert _paths.data_dir() == Path(_paths.__file__).resolve().parent.parent / "data"
    assert decl.repo_decl_dir() == (
        Path(decl.__file__).resolve().parent.parent / "sources.d")
