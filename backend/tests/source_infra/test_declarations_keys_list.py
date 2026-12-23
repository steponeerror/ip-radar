"""#1859 票 A:声明词汇加 key_types + parser=ip_list 纯键名单。

钉什么(任务书 task-1859 §4.1 / §6 票 A):
- T-A1 key_types 八种写错各报一行(文案互不相同、能看出是哪条规则);
- T-A2 _key_types_problems 与 SourceBase.__init_subclass__ 守卫对拍;
- T-A3 编译类键属性 + 建库 + query_key 逐字段;
- T-A4 样例对拍(少 / 多 / 顺序 / 非字符串);
- T-A5 下载期:正确响应回原文词,HTML 页抛 RuntimeError 旧文件不动;
- T-A6 收割汇总日志;
- T-A7 登记 + 私源白名单语义;
- T-A8 匿名接口拿不到私源证据;
- T-A10 老行为:不带 key_types 的声明一字不变,_TOP_KEYS 只加一个键。

全部 fake/tmp,零网络。
"""
from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from ipdb import _declarations as decl
from ipdb import _registry
from ipdb._sources._base import IpListSource
from ipdb._sources._lmdb import count_path
from ipdb._strkeys import keys_base, rebuild_with_keys

# ── 夹具(task-1859 §4.1,治理字段照 test_declarations.VALID_IP_LIST)──

KEYED_LIST = """\
name: decl_sample_keys_list
url: https://example.com/domains.txt
filename: decl_sample_keys_list.txt
stale_days: 1
category: threat
reliability: 0.55
provenance_tier: C
publisher: decl_sample_keys_list
attribution:
  name: Example Lists
  url: https://example.com/about
data_license: CC-BY-4.0
fields: ["is_malicious"]
classification_type: blacklist
verdict: malicious
key_types: [domain]
parser: ip_list
ip_list:
  strip_inline_comment: ["#"]
sample:
  input: |
    # header comment
    Evil.Example.COM.
    tagged.example.com # tagged
    203.0.113.7
    not a domain
  expect: ["evil.example.com", "tagged.example.com"]
"""

TIERS = frozenset({0.55})
NAMES = frozenset({"ipsum"})
FILENAMES = frozenset({"ipsum.txt"})

# 旧 27 个顶层键(task-1859 T-A10:词汇表只许加 key_types 一个键)
OLD_TOP_KEYS = frozenset({
    "name", "description", "url", "filename", "stale_days", "category",
    "reliability", "provenance_tier", "publisher", "attribution",
    "data_license", "authoritative_for", "infra_noise_filter", "derived",
    "cidr_rows", "evidence", "republishes", "refresh_period_h",
    "honeypot_methodology", "single_timestamp_means", "fields",
    "classification_type", "verdict", "parser", "ip_list", "csv", "sample",
})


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
    return text.replace("key_types: [domain]\n", "")


# ── T-A1:key_types 八种写错各报一行 ────────────────────────────────

def _kt_decl(value_yaml: str) -> str:
    return KEYED_LIST.replace("key_types: [domain]",
                              f"key_types: {value_yaml}")


def test_key_types_red_cases_distinct_messages(tmp_path):
    cases = {
        "字符串": (_kt_decl("domain"), "要键类型列表"),
        "空列表": (_kt_decl("[]"), "不能为空"),
        "取值越界": (_kt_decl("[md5]"), "只许 domain/url/hash"),
        "乱序": (_kt_decl("[hash, domain]"), "固定序"),
        "重复": (_kt_decl("[domain, domain]"), "重复"),
        "ip_list 多类型": (_kt_decl("[domain, hash]"), "只许一个类型"),
        "csv 带键无小节": (KEYED_LIST.replace(
            "key_types: [domain]", "key_types: [domain]").replace(
            "parser: ip_list", "parser: csv").replace(
            "ip_list:\n  strip_inline_comment: [\"#\"]\n", "csv: {}\n"),
            "csv.keys"),
        "null": (_kt_decl("null"), "要键类型列表"),
    }
    seen: set[str] = set()
    for label, (text, frag) in cases.items():
        errs, _p = _validate(tmp_path, text)
        hits = [e["reason"] for e in errs
                if e["reason"].startswith("key_types") and frag in e["reason"]]
        assert hits, f"{label}: 预期含 {frag!r} 的 key_types 错误,拿到 {errs}"
        seen.add(hits[0])
    assert len(seen) == len(cases), "八种写错的文案必须互不相同"


def test_key_types_unknown_field_today(tmp_path):
    """先红锚(实现前 key_types 是未知字段,这条钉词汇表收下了它)。"""
    errs, _p = _validate(tmp_path, KEYED_LIST)
    assert errs == [], errs


# ── T-A2:_key_types_problems 与基类守卫对拍 ────────────────────────

def _cls_with(kt) -> type:
    from ipdb._sources._base import IpListSource
    return type("KtProbe_" + "_".join(kt or ["none"]), (IpListSource,), {
        "name": "ktprobe", "url": "", "filename": "ktprobe.txt",
        "fields": ("m",), "has_keys": True, "key_types": tuple(kt or ())})


@pytest.mark.parametrize("kt", [
    ("domain",), ("url",), ("hash",), ("domain", "hash"),
])
def test_key_types_problems_agrees_with_guard_valid(kt):
    assert decl._key_types_problems(list(kt)) == []
    _cls_with(kt)   # 守卫不炸


@pytest.mark.parametrize("kt", [
    ("md5",), ("hash", "domain"), ("domain", "domain"), (),
])
def test_key_types_problems_agrees_with_guard_invalid(kt):
    assert decl._key_types_problems(list(kt)), kt
    with pytest.raises(TypeError):
        _cls_with(kt)


@pytest.mark.parametrize("kt", [
    [["domain"], ["domain"]],      # 元素是列表:重复项进集合会炸
    [1, 1, "x", "x"],             # 重复项混型:sorted 会炸
])
def test_key_types_problems_odd_values_report_not_raise(kt):
    # #1859 评审 P1-1:数据目录里的怪写法只能记 ERR,不能把启动炸掉。
    assert decl._key_types_problems(kt), kt


# ── T-A3:编译类键属性 + 建库 + 查询 ────────────────────────────────

def test_compiled_class_attrs_and_key_store(tmp_path):
    errs, p = _validate(tmp_path, KEYED_LIST)
    assert errs == [], errs
    cls = _compile_valid(KEYED_LIST, p)
    assert issubclass(cls, IpListSource)
    assert cls.has_keys is True
    assert cls.key_types == ("domain",)
    assert cls.ip_rows is False
    inst = cls(data_dir=tmp_path)
    data = (tmp_path / "decl_sample_keys_list.txt")
    data.write_text(
        "# header comment\nEvil.Example.COM.\n"
        "tagged.example.com # tagged\n203.0.113.7\nnot a domain\n")
    assert rebuild_with_keys(inst) == 0   # IP 腿零网段
    assert count_path(keys_base(inst)).read_text().strip() == "2"
    ipc = count_path(inst._lmdb_base)
    assert not ipc.exists() or ipc.read_text().strip() == "0"
    assert not list(inst.member_networks())
    rows = inst.query_key("evil.example.com")
    assert len(rows) == 1
    assert rows[0] == {
        "classification_type": "blacklist", "verdict": "malicious",
        "reliability": 0.55}
    assert inst.query_key("203.0.113.7") == []


# ── T-A4:样例对拍 ──────────────────────────────────────────────────

def test_sample_expect_mismatches_reported(tmp_path):
    p = _write(tmp_path, KEYED_LIST)
    cls = _compile_valid(KEYED_LIST, p)
    doc = yaml.safe_load(KEYED_LIST)
    assert decl._sample_errors(doc, p, cls) == []
    bad = dict(doc)
    bad["sample"] = {"input": doc["sample"]["input"],
                     "expect": ["evil.example.com"]}
    assert decl._sample_errors(bad, p, cls)
    bad["sample"]["expect"] = ["evil.example.com", "tagged.example.com",
                               "extra.example.com"]
    assert decl._sample_errors(bad, p, cls)
    bad["sample"]["expect"] = ["tagged.example.com", "evil.example.com"]
    assert decl._sample_errors(bad, p, cls)
    bad["sample"]["expect"] = [{"k": "evil.example.com"}]
    assert decl._sample_errors(bad, p, cls)


# ── T-A5:下载期 ────────────────────────────────────────────────────

def test_parse_raw_keeps_raw_tokens_and_rejects_error_page(tmp_path):
    p = _write(tmp_path, KEYED_LIST)
    cls = _compile_valid(KEYED_LIST, p)
    inst = cls(data_dir=tmp_path)
    raw = (b"# header comment\nEvil.Example.COM.\n"
           b"tagged.example.com # tagged\n203.0.113.7\nnot a domain\n")
    assert inst.parse_raw(raw) == [
        "Evil.Example.COM.", "tagged.example.com", "203.0.113.7",
        "not a domain"]
    old = b"evil.example.com\n"
    inst._path.write_bytes(old)
    with pytest.raises(RuntimeError):
        inst.parse_raw(b"<html>403</html>\n")
    assert inst._path.read_bytes() == old


# ── T-A6:收割日志 ──────────────────────────────────────────────────

def test_harvest_logs_summary(tmp_path, caplog):
    p = _write(tmp_path, KEYED_LIST)
    cls = _compile_valid(KEYED_LIST, p)
    inst = cls(data_dir=tmp_path)
    inst._path.write_text(
        "# header comment\nEvil.Example.COM.\n"
        "tagged.example.com # tagged\n203.0.113.7\nnot a domain\n")
    with caplog.at_level("INFO", logger="ipdb._declarations"):
        got = list(inst.harvest_keys())
    assert [k for k, _e in got] == ["evil.example.com", "tagged.example.com"]
    assert any("declared key list harvest" in r.message
               and "accepted=2" in r.getMessage()
               and "key_bad=2" in r.getMessage() for r in caplog.records)


# ── T-A7:登记 + 私源白名单语义 ─────────────────────────────────────

@pytest.fixture()
def keyed_registry(tmp_path, monkeypatch):
    repo = tmp_path / "repo.d"
    data = tmp_path / "data.d"
    repo.mkdir()
    data.mkdir()
    monkeypatch.setattr(decl, "repo_decl_dir", lambda: repo)
    monkeypatch.setattr(decl, "data_decl_dir", lambda _d: data)
    _write(data, KEYED_LIST, "priv.yaml")
    dataroot = tmp_path / "dataroot"
    sources = _registry._discover_sources(dataroot)
    inst = next(s for s in sources if s.name == "decl_sample_keys_list")
    inst._path.parent.mkdir(parents=True, exist_ok=True)
    inst._path.write_text(
        "Evil.Example.COM.\ntagged.example.com # tagged\n"
        "203.0.113.7\nnot a domain\n")
    rebuild_with_keys(inst)
    private = _registry._private_names_with_data_decls(
        _registry._load_private_names(), sources)
    reg = _registry.Registry(sources=sources, private_names=private)
    return reg, inst


def test_registry_private_and_keyed_info(keyed_registry):
    reg, inst = keyed_registry
    info = reg.source_info(inst)
    assert info["private"] is True
    assert info["key_types"] == ["domain"]
    assert info["health"]["ip_rows"] is False
    assert "decl_sample_keys_list" not in set(reg.resolve_allowed(None))
    allowed = reg.resolve_allowed(None)
    anon = reg.lookup_key_with_input("evil.example.com",
                                     allowed_sources=allowed)[0]
    anon_srcs = [s["source"] for cls in anon["classifications"].values()
                 for s in cls["sources"]]
    assert "decl_sample_keys_list" not in anon_srcs
    named = reg.lookup_key_with_input(
        "evil.example.com",
        allowed_sources=frozenset({"decl_sample_keys_list"}))[0]
    named_srcs = [s["source"] for cls in named["classifications"].values()
                  for s in cls["sources"]]
    assert named_srcs == ["decl_sample_keys_list"]


# ── T-A8:匿名接口 ──────────────────────────────────────────────────

def test_anonymous_endpoint_hides_declared_key_source(
        tmp_path, monkeypatch, tiny_db):
    import main as main_mod
    from fastapi.testclient import TestClient
    from conftest import SAME_ORIGIN
    from ipdb import _declarations as decl_mod
    repo = tmp_path / "repo.d"
    data = tmp_path / "data.d"
    repo.mkdir()
    data.mkdir()
    monkeypatch.setattr(decl_mod, "repo_decl_dir", lambda: repo)
    monkeypatch.setattr(decl_mod, "data_decl_dir", lambda _d: data)
    _write(data, KEYED_LIST, "priv.yaml")
    sources = _registry.discover_sources(tmp_path)
    inst = next(s for s in sources
                if s.name == "decl_sample_keys_list")
    inst._path.write_text(
        "Evil.Example.COM.\ntagged.example.com\n")
    rebuild_with_keys(inst)
    _registry.install_sources(list(_registry.sources()) + [inst])
    from ipdb._registry import _load_private_names
    _registry.set_private_names(
        set(_load_private_names()) | {"decl_sample_keys_list"})
    monkeypatch.setattr(main_mod._cold_gate, "coverage_building",
                        lambda: False)
    client = TestClient(main_mod.app, headers=SAME_ORIGIN)
    r = client.get("/api/lookup", params={"q": "evil.example.com"})
    assert r.status_code == 200
    res = r.json()["result"]
    srcs = [s["source"] for cls in res["classifications"].values()
            for s in cls["sources"]]
    assert "decl_sample_keys_list" not in srcs, srcs


# ── T-A10:老行为一字不变 ───────────────────────────────────────────

def test_old_top_keys_plus_one_and_ip_only_unchanged(tmp_path):
    assert decl._TOP_KEYS - OLD_TOP_KEYS == {"key_types"}
    assert decl._TOP_KEYS >= OLD_TOP_KEYS
    errs, p = _validate(tmp_path, _knot(KEYED_LIST))
    assert errs == [], errs
    cls = _compile_valid(_knot(KEYED_LIST), p)
    assert cls.has_keys is False
    assert cls.key_types == ()
    assert cls.ip_rows is True
