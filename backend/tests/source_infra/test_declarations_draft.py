"""--draft / --expect-for 草稿命令的测试(#1815;先红后绿)。

只读、只打印:每条测试都用 tmp_path 里自己写的样例文件,不读数据目录,
并断言命令不写任何文件(测试 8)。"""

import contextlib
import io
import textwrap

import pytest
import yaml

from ipdb import _declarations as D

GOOD_SAMPLE = """\
    ip,threat,last_seen,score
    198.51.100.7,malware,2026-12-01 08:12:31,85
    203.0.113.9,scanner,2026-12-02,42
    203.0.113.30,yes,2026-12-03 07:00:00,7
    198.51.100.20,botnet,2026-12-04,9
    198.51.100.30,c2,2026-12-05,1
    """


def _write(tmp_path, text, name="sample.csv"):
    p = tmp_path / name
    p.write_text(textwrap.dedent(text), encoding="utf-8")
    return p


def _run(argv):
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = D.main(argv)
    return rc, buf.getvalue()


def _draft_of(tmp_path, text, name="sample.csv", argv_extra=()):
    p = _write(tmp_path, text, name)
    rc, out = _run(["--draft", str(p), *argv_extra])
    assert rc == 0, out
    return p, out, yaml.safe_load(out)


def _fill_governance(doc, reliability=None):
    """给草稿补上全部必填治理字段(测试 6 用)。"""
    doc["name"] = "draft_test_source"
    doc["url"] = "https://example.com/feed.csv"
    doc["filename"] = "draft_test_source.csv"
    doc["stale_days"] = 1
    doc["category"] = "threat"
    doc["reliability"] = reliability
    doc["provenance_tier"] = "B"
    doc["publisher"] = "Example Feeds"
    doc["attribution"] = {"name": "Example Feeds",
                          "url": "https://example.com/about"}
    doc["data_license"] = "CC-BY-4.0"
    doc["fields"] = ["is_malicious"]
    return doc


def _used_reliability():
    tiers = sorted(D._python_source_profile()[2])
    return tiers[0] if tiers else 0.55


def test_draft_comma_header_ip_column(tmp_path):
    """测试 1:逗号分隔、带表头的样例 → delimiter/header/ip_column 都填对。"""
    _p, out, doc = _draft_of(tmp_path, GOOD_SAMPLE)
    assert doc["csv"]["delimiter"] == ","
    assert doc["csv"]["header"] is True
    assert doc["csv"]["ip_column"] == "ip"
    assert doc["parser"] == "csv"
    ips = [row["_ip"] for row in doc["sample"]["expect"]]
    assert "198.51.100.7" in ips


def test_draft_delimiter_fallbacks(tmp_path):
    """测试 2:分号样例认出分号;每行格数乱的样例留逗号并注明没认出来。"""
    _p, out, doc = _draft_of(
        tmp_path, """\
        ip;threat
        198.51.100.7;malware
        203.0.113.9;scanner
        """, name="semi.csv")
    assert doc["csv"]["delimiter"] == ";"
    _p2, out2, doc2 = _draft_of(
        tmp_path, """\
        a,b,c
        1,2
        3,4,5,6
        """, name="ragged.csv")
    assert doc2["csv"]["delimiter"] == ","
    assert "没认出来" in out2


def test_draft_no_header_lists_col_names(tmp_path):
    """测试 3:第一行就是数据 → header: false,并按 col_<列号> 列出各列。"""
    _p, out, doc = _draft_of(
        tmp_path, """\
        198.51.100.7,evil
        203.0.113.9,bad
        203.0.113.10,ugly
        """, name="headerless.csv")
    assert doc["csv"]["header"] is False
    assert doc["csv"]["ip_column"] == 0
    assert "col_0" in out and "col_1" in out


def test_draft_ip_column_tie_and_none(tmp_path):
    """测试 4:两列都是地址取空格少的那列;没有全地址列 → 留空并列出候选。"""
    _p, _out, doc = _draft_of(
        tmp_path, """\
        ip,backup_ip,note
        198.51.100.7,203.0.113.9,x
        198.51.100.8,,y
        198.51.100.9,,z
        """, name="twoip.csv")
    assert doc["csv"]["ip_column"] == "ip"
    _p2, out2, doc2 = _draft_of(
        tmp_path, """\
        a,b
        198.51.100.7,hello
        world,203.0.113.9
        """, name="noip.csv")
    assert doc2["csv"]["ip_column"] == ""
    assert "候选" in out2


def test_draft_strings_roundtrip_quoted(tmp_path):
    """测试 5:像时间 / 布尔的格子经 safe_load 读回还是 str。"""
    _p, _out, doc = _draft_of(tmp_path, GOOD_SAMPLE)
    rows = doc["sample"]["expect"]
    assert isinstance(rows[0]["extra"]["last_seen"], str)
    assert rows[0]["extra"]["last_seen"] == "2026-12-01 08:12:31"
    assert isinstance(rows[2]["extra"]["threat"], str)
    assert rows[2]["extra"]["threat"] == "yes"


def test_draft_is_self_consistent_declaration(tmp_path, monkeypatch):
    """测试 6(最重要):草稿补上治理字段后走 declared_instances 不抛错、
    返回一个实例、declaration_errors() 为空。"""
    _p, out, doc = _draft_of(tmp_path, GOOD_SAMPLE)
    doc = _fill_governance(doc, reliability=_used_reliability())
    decl_dir = tmp_path / "decls"
    decl_dir.mkdir()
    (decl_dir / "draft_test.yaml").write_text(
        yaml.safe_dump(doc, allow_unicode=True), encoding="utf-8")
    monkeypatch.setattr(D, "repo_decl_dir", lambda: decl_dir)
    instances = D.declared_instances(data_dir=tmp_path / "no-data-dir")
    assert len(instances) == 1
    assert instances[0].name == "draft_test_source"
    assert D.declaration_errors() == []


def test_raw_draft_fails_validation_on_governance(tmp_path):
    """测试 7:草稿原样(治理字段还是 TODO 注释)拿去校验 → 至少报
    name / url / publisher 缺失(TODO 行没有被悄悄放行)。"""
    _p, _out, doc = _draft_of(tmp_path, GOOD_SAMPLE)
    target = tmp_path / "raw.yaml"
    target.write_text(_out, encoding="utf-8")
    errs = D.validate_declaration(yaml.safe_load(_out), target)
    reasons = " | ".join(e["reason"] for e in errs)
    keys = {e["reason"].split(":")[0] for e in errs}
    for k in ("name", "url", "publisher"):
        assert any(e["reason"].startswith(f"{k}:") for e in errs), reasons
    assert keys  # 非空,避免上面的推导被优化没
    assert "publisher: 必填字段缺失" in reasons


def test_draft_writes_no_files(tmp_path):
    """测试 8:命令前后对 tmp_path 和仓内 sources.d/ 各拍一次
    「文件名 + 大小 + 修改时间」清单,两次相同。"""

    def snap(d):
        p = D._Path(d)
        if not p.is_dir():
            return []
        return sorted((f.name, f.stat().st_size, f.stat().st_mtime_ns)
                      for f in p.iterdir())

    sample = _write(tmp_path, GOOD_SAMPLE)
    before = (snap(tmp_path), snap(D.repo_decl_dir()))
    rc, out = _run(["--draft", str(sample)])
    assert rc == 0
    after = (snap(tmp_path), snap(D.repo_decl_dir()))
    assert before == after


def test_expect_for_recomputes_and_missing_section(tmp_path):
    """测试 9:verdict 改 malicious 后重算 → 打印的 expect 每行 verdict 是
    malicious;缺 csv 段的文件 → 退出码 1。"""
    _p, _out, doc = _draft_of(tmp_path, GOOD_SAMPLE)
    doc = _fill_governance(doc, reliability=_used_reliability())
    doc["verdict"] = "malicious"
    target = tmp_path / "edited.yaml"
    target.write_text(yaml.safe_dump(doc, allow_unicode=True),
                      encoding="utf-8")
    rc, out = _run(["--expect-for", str(target)])
    assert rc == 0, out
    printed = yaml.safe_load(out)
    assert set(printed.keys()) == {"sample"}
    expect = printed["sample"]["expect"]
    assert expect
    assert all(row["verdict"] == "malicious" for row in expect)

    bad = tmp_path / "nosec.yaml"
    bad.write_text(yaml.safe_dump({"sample": {"input": "a,b\n1,2"}}),
                   encoding="utf-8")
    rc2, _out2 = _run(["--expect-for", str(bad)])
    assert rc2 == 1


def test_draft_rows_1_does_not_crash(tmp_path):
    """测试 10:--rows 1 只读 1 行也不崩(行数不够按实际行数出草稿)。"""
    _p, out, doc = _draft_of(tmp_path, GOOD_SAMPLE, argv_extra=("--rows", "1"))
    assert doc["sample"]["input"].strip() == "ip,threat,last_seen,score"
    assert doc["sample"]["expect"] == []
    assert "198.51.100.7" not in doc["sample"]["input"]


def test_draft_bom_sample_ip_column_clean(tmp_path):
    """评审 P1-1:带 BOM 的样例(Excel「CSV UTF-8」导出)→ ip_column
    不带 \\ufeff,_sample_bind 不报「列名不在表头里」。改前 ip_column
    被写成 "\\ufeffip",--draft 直接 traceback。"""
    raw = "\ufeffip,threat\n198.51.100.7,malware\n203.0.113.9,scanner\n"
    p = tmp_path / "bom.csv"
    p.write_text(raw, encoding="utf-8")
    rc, out = _run(["--draft", str(p)])
    assert rc == 0, out
    doc = yaml.safe_load(out)
    assert doc["csv"]["ip_column"] == "ip"
    ips = [row["_ip"] for row in doc["sample"]["expect"]]
    assert ips == ["198.51.100.7", "203.0.113.9"]   # 整份比对(评审 P2)


def test_expect_for_bad_shape_exits_1_no_traceback(tmp_path):
    """评审 P1-2:ip_column 列名写错 / 键被删 / 留空三种坏形状 →
    退出码 1 + 「跑不起来」原因,不是 traceback。"""
    _p, _out, doc = _draft_of(tmp_path, GOOD_SAMPLE)
    doc = _fill_governance(doc, reliability=_used_reliability())

    wrong = dict(doc, csv=dict(doc["csv"], ip_column="not_a_column"))
    missing = {k: v for k, v in doc.items() if k != "csv"}
    missing["csv"] = {k: v for k, v in doc["csv"].items()
                      if k != "ip_column"}
    empty = dict(doc, csv=dict(doc["csv"], ip_column=""))
    for label, bad in (("列名写错", wrong), ("键被删", missing),
                       ("留空", empty)):
        target = tmp_path / f"bad-{label}.yaml"
        target.write_text(yaml.safe_dump(bad, allow_unicode=True),
                          encoding="utf-8")
        rc, out = _run(["--expect-for", str(target)])
        assert rc == 1, (label, rc, out)
        assert "草稿 csv 段跑不起来" in out, (label, out)


def test_draft_bind_failure_exits_1_no_traceback(tmp_path, monkeypatch):
    """评审 P1-2(_draft_document 侧):样例对照建不起来时 --draft 也
    退出码 1 + 原因,不 traceback。走参数缝(#557),不 patch 私名。"""
    def _boom(doc):
        raise RuntimeError("声明的列名不在表头里(注入)")
    p = _write(tmp_path, GOOD_SAMPLE)
    doc, err = D._draft_document(str(p), 200, sample_bind=_boom)
    assert doc is None
    assert "草稿 csv 段跑不起来" in err


def test_expect_for_evidence_constants_match_compile(tmp_path, monkeypatch):
    """评审 P1-3:带顶层 evidence 的草稿重算 → expect 贴回去
    declared_instances(真编译 + 样例对拍)不报「实际 != 期望」。
    改前常量口径不同(native_types 不序列化、空值照写),贴回必红。"""
    _p, _out, doc = _draft_of(tmp_path, GOOD_SAMPLE)
    doc = _fill_governance(doc, reliability=_used_reliability())
    doc["evidence"] = {"native_types": {"label": "botnet"}}
    target = tmp_path / "with-ev.yaml"
    target.write_text(yaml.safe_dump(doc, allow_unicode=True),
                      encoding="utf-8")
    rc, out = _run(["--expect-for", str(target)])
    assert rc == 0, out
    doc["sample"] = yaml.safe_load(out)["sample"]
    decl_dir = tmp_path / "decls"
    decl_dir.mkdir()
    (decl_dir / "draft_ev.yaml").write_text(
        yaml.safe_dump(doc, allow_unicode=True), encoding="utf-8")
    monkeypatch.setattr(D, "repo_decl_dir", lambda: decl_dir)
    instances = D.declared_instances(data_dir=tmp_path / "no-data-dir")
    assert len(instances) == 1
    assert D.declaration_errors() == []


def test_expect_for_refuses_keyed_draft(tmp_path):
    """#1859 票 A(R4 路 a):草稿带 key_types → 退出码 1、输出说明、
    不写任何文件。"""
    import textwrap
    doc = {
        "name": "decl_keyed_draft", "parser": "ip_list",
        "key_types": ["domain"],
        "sample": {"input": "evil.example.com\n", "expect": []},
    }
    target = tmp_path / "keyed.yaml"
    target.write_text(yaml.safe_dump(doc, allow_unicode=True),
                      encoding="utf-8")
    before = sorted(p.name for p in tmp_path.iterdir())
    rc, out = _run(["--expect-for", str(target)])
    assert rc == 1
    assert "还不会重算" in out
    assert sorted(p.name for p in tmp_path.iterdir()) == before
