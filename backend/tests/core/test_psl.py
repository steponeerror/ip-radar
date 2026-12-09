"""表驱动测试:_psl.py 注册域(公共后缀表算法)。

用例对照设计稿 C 节;`www.ck` 一例按 2026-12-08 主会话裁决(切法一 B1
中途)修正:官方算法下例外规则 `!www.ck` 命中 → 后缀 `ck` → 注册域
`www.ck` 是它自己(任务书旧期望 None 作废,主会话负责改文档)。
版本行与规则总数两条钉子:换数据文件必须是有意的一次提交(测试即红)。
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from ipdb import _psl
from ipdb._psl import Registrable, registrable_domain

_DATA = os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
    "ipdb", "_data", "public_suffix_list.dat",
)

_EXPECTED_VERSION = "2026-12-07_19-49-44_UTC"


def test_case_table():
    cases = [
        # (name, expected)  expected=None 或 Registrable(domain, section, rule)
        ("example.co.uk", Registrable("example.co.uk", "ICANN", "co.uk")),
        ("a.b.github.io", Registrable("b.github.io", "PRIVATE", "github.io")),
        # 例外规则 !www.ck:官方算法 → 后缀 ck,注册域是 www.ck 自己(裁决 A)
        ("www.ck", Registrable("www.ck", "ICANN", "!www.ck")),
        ("a.www.ck", Registrable("www.ck", "ICANN", "!www.ck")),
        ("foo.bar.ck", Registrable("foo.bar.ck", "ICANN", "*.ck")),  # 通配 *.ck
        ("readable-works-198325.framer.app",
         Registrable("readable-works-198325.framer.app", "PRIVATE", "framer.app")),
        ("example.com", Registrable("example.com", "ICANN", "com")),
        ("com", None),  # 域名 = 后缀本身 → None
        ("xn--d1acj3b.xn--p1ai",
         Registrable("xn--d1acj3b.xn--p1ai", "ICANN", "рф")),  # 文件里 рф 是 unicode 原文
        ("foo.invalidtldxyz", Registrable("foo.invalidtldxyz", None, "*")),  # 默认规则
        ("invalidtldxyz", None),  # 单标签 = 默认后缀本身 → None
        ("", None),
        (None, None),
        ("EXAMPLE.COM", None),  # 非规范输入(大写)→ None(docstring 契约)
        ("a..com", None),
        ("中文.example.com", None),  # 非 ASCII → None;归一化是 _keys 的事
    ]
    for name, want in cases:
        got = registrable_domain(name)
        assert got == want, (name, got, want)


def test_psl_version_pinned():
    assert registrable_domain("example.com") is not None  # 触发惰性加载
    assert _psl.PSL_VERSION == _EXPECTED_VERSION


def test_rule_counts_pinned():
    # 换公共后缀表文件必须是有意的一次提交:本用例强制那次提交显式改这里。
    with open(_DATA, encoding="utf-8") as fh:
        section = None
        counts = {"ICANN": 0, "PRIVATE": 0}
        wild = 0
        for line in fh:
            line = line.strip()
            if not line:
                continue
            if line.startswith("//"):
                if "BEGIN ICANN DOMAINS" in line:
                    section = "ICANN"
                elif "BEGIN PRIVATE DOMAINS" in line:
                    section = "PRIVATE"
                continue
            rule = line.split()[0]
            counts[section] += 1
            if rule.startswith("*."):
                wild += 1
    assert counts["ICANN"] + counts["PRIVATE"] == 10568  # 总规则数
    assert counts["ICANN"] == 6953
    assert counts["PRIVATE"] == 3615
    assert wild == 326  # 通配规则数


def test_loader_rule_counts_pinned():
    """评审 P2(#979 修批):文件钉数之外,再钉加载器产物——加载器丢规则
    (如 unicode 规则 IDNA 失败连带丢原文)时本用例红。按规则原文(三个
    表的 rule 字段并集,含段名)断言,不是键数:unicode 规则多一个 ASCII 键,
    同一原文两键只算一条。"""
    rules = _psl._load()
    union = set(rules.exact.values()) | set(rules.wild.values()) | set(rules.exc.values())
    total = len(union)
    icann = sum(1 for sec, _ in union if sec == "ICANN")
    private = sum(1 for sec, _ in union if sec == "PRIVATE")
    wild = sum(1 for _, rule in union if rule.startswith("*."))
    assert total == 10568
    assert icann == 6953
    assert private == 3615
    assert wild == 326  # 通配规则数
