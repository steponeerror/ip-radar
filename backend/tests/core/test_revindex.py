"""K1(#1031)纯函数层门:_revindex 的规则用例表(设计稿 §1.5 逐条,
任务书第 6 节)、编码往返、对账恒等式、与 query_router._key_related 的对照。

「期望」格式:键型;家族入口/原因;主域名入口/原因(— = None)。
"""
import copy
import dataclasses
import random
import sys
import os
from urllib.parse import urlsplit

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__)))))

import pytest

import main
import routers.query as query_router
from ipdb import _revindex
from ipdb._revindex import (IndexItem, RowEntries, classify_row,
                            classify_rows, decode_value, encode_db_key,
                            encode_value, entry_digest, host_registrable,
                            key_type_of, reconcile)
from tests.core.revindex_probe import make_random_rows

SHA256 = "sha256:" + "ab" * 32


# ── 第 6 节规则用例表 ──────────────────────────────────────

def _ev(**kw):
    d = {"classification_type": "c2-server"}
    d.update(kw)
    return d


@pytest.mark.parametrize("case", [
    # 1 / 1b:家族入口名 = 原串,一字不差(不转小写、不拆前缀)
    ("1", "a.example.com", {"malware_name": "win.asyncrat"},
     dict(key_type="domain", family="win.asyncrat", family_reason="ok",
          domain="example.com", domain_reason="ok")),
    ("1b", "a.example.com", {"malware_name": "Mirai"},
     dict(key_type="domain", family="Mirai", family_reason="ok",
          domain="example.com", domain_reason="ok")),
    # 3 / 3b / 3c / 3d:排除名单精确比较,名单外照收
    ("3", "a.example.com", {"malware_name": "unknown"},
     dict(family=None, family_reason="excluded",
          domain="example.com", domain_reason="ok")),
    ("3b", "a.example.com", {"malware_name": "unknown_loader"},
     dict(family=None, family_reason="excluded",
          domain="example.com", domain_reason="ok")),
    ("3c", "a.example.com", {"malware_name": "Unknown"},
     dict(family="Unknown", family_reason="ok",
          domain="example.com", domain_reason="ok")),
    ("3d", "a.example.com", {"malware_name": "unknown_rat"},
     dict(family="unknown_rat", family_reason="ok",
          domain="example.com", domain_reason="ok")),
    # 4 / 4b:网址主机是 IP 地址的不算域名,家族照进;R1a(#1052)
    # 另发 ip_host 入口,入口名 = 地址的标准写法
    ("4", "http://200.14.250.72/payload.bin",
     {"malware_name": "win.vidar"},
     dict(key_type="url", family="win.vidar", family_reason="ok",
          domain=None, domain_reason="ip_host",
          ip_host="200.14.250.72")),
    ("4b", "http://[2001:db8::1]/x", {"malware_name": "win.vidar"},
     dict(key_type="url", family="win.vidar", family_reason="ok",
          domain=None, domain_reason="ip_host",
          ip_host="2001:db8::1")),
    # 9:算不出就不归,不猜(co.kr 本身是公共后缀);域名 / 哈希 /
    # 普通网址 / bad_key 都不产 ip_host 入口(R1a 抽样钉住)
    ("9", "co.kr", {"malware_name": "mozi"},
     dict(key_type="domain", family="mozi", family_reason="ok",
          domain=None, domain_reason="no_domain", ip_host=None)),
    ("9", "http://co.kr/x", {"malware_name": "mozi"},
     dict(key_type="url", family="mozi", family_reason="ok",
          domain=None, domain_reason="no_domain")),
    # 10:入口名含分隔符字节 → bad_name
    ("10", "a.example.com", {"malware_name": "a\x00b"},
     dict(family=None, family_reason="bad_name",
          domain="example.com", domain_reason="ok")),
    # 11:哈希键,家族照进,主域名 —/hash,ip_host —
    ("11", SHA256, {"malware_name": "win.vidar"},
     dict(key_type="hash", family="win.vidar", family_reason="ok",
          domain=None, domain_reason="hash", ip_host=None)),
    # 12:没有家族名
    ("12", "a.example.com", {},
     dict(family=None, family_reason="no_name",
          domain="example.com", domain_reason="ok")),
    ("12", "a.example.com", {"malware_name": None},
     dict(family=None, family_reason="no_name",
          domain="example.com", domain_reason="ok")),
    # 13:键自己是主域名,自己也算一条(读侧用 exclude 排掉)
    ("13", "example.com", {"malware_name": "mozi"},
     dict(key_type="domain", family="mozi", family_reason="ok",
          domain="example.com", domain_reason="ok")),
    # 14:子域名都归到 example.com
    ("14", "a.b.example.com", {"malware_name": "mozi"},
     dict(domain="example.com", domain_reason="ok")),
    ("14", "https://a.example.com:8443/p", {"malware_name": "mozi"},
     dict(key_type="url", domain="example.com", domain_reason="ok",
          ip_host=None)),
    # 15:公共后缀表的私有段
    ("15", "http://raw.githubusercontent.com/x/y/main/p.bin",
     {"malware_name": "mozi"},
     dict(key_type="url", domain="raw.githubusercontent.com",
          domain_reason="ok")),
    # 16:不是规范键 → bad_key 双侧
    ("16", "250.72", {"malware_name": "mozi"},
     dict(key_type=None, family=None, family_reason="bad_key",
          domain=None, domain_reason="bad_key", ip_host=None)),
    # 17:家族名不是字符串 / 太长
    ("17", "a.example.com", {"malware_name": 123},
     dict(family=None, family_reason="bad_name",
          domain="example.com", domain_reason="ok")),
    ("17", "a.example.com", {"malware_name": "x" * 70_000},
     dict(family=None, family_reason="bad_name",
          domain="example.com", domain_reason="ok")),
])
def test_rule_table(case):
    tag, canonical, evidence, expect = case
    r = classify_row(canonical, evidence)
    for field, want in expect.items():
        assert getattr(r, field) == want, f"rule {tag}: {field}"


def test_rule_2_spellings_not_merged():
    """规则二(所有者裁第 4 条):不同写法不合并,两个入口摘要不同。"""
    r1 = classify_row("a.example.com", {"malware_name": "Mozi"})
    r2 = classify_row("a.example.com", {"malware_name": "mozi"})
    assert r1.family == "Mozi" and r2.family == "mozi"
    assert entry_digest("family", "Mozi") != entry_digest("family", "mozi")


def test_rule_3_evidence_untouched():
    ev = {"malware_name": "unknown", "last_seen": "2026-01-01T00:00:00+00:00"}
    before = copy.deepcopy(ev)
    r = classify_row("a.example.com", ev)
    assert r.family_reason == "excluded"
    assert ev == before


def test_rule_5_numeric_and_ip_hosts():
    assert host_registrable("domain", "250.72") == (None, "numeric_host")
    assert host_registrable("url", "http://1.2.3.4/") == (None, "ip_host")


def test_rule_6_write_side_no_cap():
    """规则六:写入不设上限——同一主域名 / 同一家族名下 5,001 个不同
    规范键,5,001 条全部进索引;DOMAIN_ENTRY_CAP == 5000 另有断言。"""
    rows = [(f"sub{i}.example.com", {"malware_name": "mozi"})
            for i in range(5001)]
    entries, stats = _revindex.build_entries(classify_rows(rows))
    assert stats.domain_items == 5001 and stats.domain_entries == 1
    rows = [(f"sub{i}.example.com", {"malware_name": "fam"})
            for i in range(5001)]
    entries, stats = _revindex.build_entries(classify_rows(rows))
    assert stats.family_items == 5001 and stats.family_entries == 1


def _two_rows(ts_a, ts_b):
    return [("a.example.com", {"malware_name": "mozi", "last_seen": ts_a}),
            ("a.example.com", {"malware_name": "mozi", "last_seen": ts_b})]


def _family_item(rows):
    entries, _stats = _revindex.build_entries(classify_rows(rows))
    fam = [it for _d, items in entries for it in items
           if it.kind == "family"]
    assert len(fam) == 1
    return fam[0]


@pytest.mark.parametrize("rows, want", [
    (_two_rows("2026-01-01T00:00:00+00:00", "2026-02-01T00:00:00Z"),
     "2026-02-01T00:00:00Z"),                       # 7:末见取最晚
    (list(reversed(_two_rows("2026-01-01T00:00:00+00:00",
                             "2026-02-01T00:00:00Z"))),
     "2026-02-01T00:00:00Z"),                       # 7:顺序对调相同
    (_two_rows(None, "2026-01-01T00:00:00Z"),
     "2026-01-01T00:00:00Z"),                       # 7b:None 排最前
    (_two_rows(None, None), ""),                    # 7c:都没有 → ""
])
def test_rule_7_dedup_latest_last_seen(rows, want):
    assert _family_item(rows).last_seen == want


# 7d(P2-2 修批):末见同一时刻、原串写法不同 → 名次相同取输入里
# 靠后的那一行(规则七,_revindex.build_entries 的 rank >= prev[0])。
_TIE_ROWS = _two_rows("2026-02-01T00:00:00Z", "2026-02-01T00:00:00+00:00")


@pytest.mark.parametrize("rows, want", [
    (_TIE_ROWS, "2026-02-01T00:00:00+00:00"),
    (list(reversed(_TIE_ROWS)), "2026-02-01T00:00:00Z"),
])
def test_rule_7_equal_rank_keeps_the_later_row(rows, want):
    assert _family_item(rows).last_seen == want


def test_rule_10b_value_carries_entry_name():
    item = IndexItem(kind="family", name="elf.mirai", key_type="domain",
                     key="a.example.com",
                     last_seen="2026-02-01T00:00:00Z")
    assert decode_value(encode_value(item)).name == item.name


# ── 4c:与 query_router._key_related 同口径 ────────────────────────

PARITY_SAMPLES = [
    "a.b.example.com",            # 子域名:related 一条
    "example.com",                # 键自己是主域名:related 空
    "http://200.14.250.72/p",     # 主机是 IP:空
    "co.kr",                      # 算不出主域名:空
    SHA256,                       # 哈希:空
    "http://[2001:db8::1]/",      # IPv6 字面量主机:空
]


def test_parity_with_key_related():
    for sample in PARITY_SAMPLES:
        k = query_router._ipdb_keys.recognize(sample)
        assert k is not None, sample
        related = query_router._key_related(k)
        host = (k.value if k.type == "domain"
                else urlsplit(k.value).hostname)
        d, why = host_registrable(k.type, k.value)
        assert (len(related) > 0) == (why == "ok" and d != host), sample


# ── 编码与摘要 ────────────────────────────────────────────

def test_family_and_domain_of_same_name_are_different_entries():
    assert entry_digest("family", "a") != entry_digest("domain", "a")
    assert entry_digest("family", "a") == entry_digest("family", "a")
    with pytest.raises(ValueError):
        entry_digest("nope", "a")


def test_db_key_is_fixed_37_bytes_big_endian():
    d = entry_digest("family", "a")
    k = encode_db_key(d, 7)
    assert len(k) == 37 and k[-4:] == b"\x00\x00\x00\x07"
    with pytest.raises(Exception):
        encode_db_key(d, 2 ** 32)


def test_value_roundtrip():
    items = [
        IndexItem(kind="family", name="mozi", key_type="domain",
                  key="a.example.com", last_seen=""),
        IndexItem(kind="family", name="mozi", key_type="url",
                  key="http://evil.example/p?" + "a" * 2026, last_seen=""),
        IndexItem(kind="family", name="家族·Mirai✔", key_type="domain",
                  key="b.example.com",
                  last_seen="2026-02-01T00:00:00+00:00"),
        # P1-1 修批:主域名条目也在往返里(类别在值里,不再恒填 family)
        IndexItem(kind="domain", name="example.com", key_type="domain",
                  key="a.example.com", last_seen="2026-01-01T00:00:00Z"),
        IndexItem(kind="domain", name="example.com", key_type="url",
                  key="https://a.example.com:8443/p", last_seen=""),
    ]
    for item in items:
        assert decode_value(encode_value(item)) == item


def test_decode_value_rejects_garbage():
    good = encode_value(IndexItem(kind="family", name="mozi",
                                  key_type="domain", key="a.example.com",
                                  last_seen=""))
    assert len(good) >= 6
    # P1-1 修批:类别字节不认识也拒(最短长度 5 → 6 随类别字节加入)
    bad_kind = good[:1] + b"X" + good[2:]
    for bad in (good[:-1], good[:-3], b"\x00" + good[1:], b"ab", bad_kind,
                b"d" + bad_kind[1:]):
        with pytest.raises(ValueError):
            decode_value(bad)


def test_switch_parsing(monkeypatch):
    monkeypatch.delenv(_revindex.SWITCH_ENV, raising=False)
    assert _revindex.reverse_index_enabled() is True
    for v in ("", "1", "off", "nope"):
        monkeypatch.setenv(_revindex.SWITCH_ENV, v)
        assert _revindex.reverse_index_enabled() is True, v
    for v in ("0", " 0 "):
        monkeypatch.setenv(_revindex.SWITCH_ENV, v)
        assert _revindex.reverse_index_enabled() is False, v


def test_domain_cap_constant_is_5000():
    assert _revindex.DOMAIN_ENTRY_CAP == 5000


def test_classify_row_leaves_evidence_untouched():
    ev = {"malware_name": "unknown", "last_seen": None,
          "extra": {"nested": [1, 2]}}
    before = copy.deepcopy(ev)
    classify_row("a.example.com", ev)
    assert ev == before


def test_build_entries_deterministic_and_does_not_mutate_input():
    rows = make_random_rows(random.Random(7), 120)
    classified = classify_rows(rows)
    snapshot = list(classified)
    e1, s1 = _revindex.build_entries(classified)
    e2, s2 = _revindex.build_entries(classified)
    assert e1 == e2 and s1 == s2
    assert classified == snapshot
    # 返回的条目列表已按入口摘要字节序升序(写库顺序 = 它,变异 M3 判别:
    # LMDB 本身按库键存取,入口序只能在这里钉)
    digests = [d for d, _items in e1]
    assert digests == sorted(digests)


def test_reconcile_holds_on_random_rows():
    rows = make_random_rows(random.Random(20261210), 2000)
    _entries, stats = _revindex.build_entries(classify_rows(rows))
    assert reconcile(stats) == []
    assert stats.rows == 2000
    assert stats.items == (stats.family_items + stats.domain_items
                           + stats.ip_host_items)
    assert stats.entries == (stats.family_entries + stats.domain_entries
                             + stats.ip_host_entries)
    # 随机池含主机是 IP 的网址键(c == 4 / 5),三类入口都得有东西,
    # 防三项和恒等式空转;新入口行恒等式(§2.1 第 4 条)钉住
    assert stats.ip_host_items > 0
    assert stats.ip_host_entries > 0
    assert stats.ip_host_rows == stats.ip_host


def test_reconcile_covers_bad_key_and_numeric_host():
    """对账恒等式的 bad_key、numeric_host 两项要有非零用例(P2-7 修批):
    随机行的池子里这两类恒 0,第二式删掉任一项变异不红。
    bad_key 直接喂 classify_rows("250.72" 过不了 recognize,进不了
    stage_keys,所以只能直调);numeric_host 在 classify_row 这一层
    到不了——recognize 拒收全部数字段主机的键(实测 http://250.72/、
    http://1.2.3.4.5/ 都回 None),只能手工造 RowEntries 直喂
    build_entries;host_registrable 那一层的 numeric_host 由
    test_rule_5_numeric_and_ip_hosts 守。"""
    bad = classify_rows([("250.72", {"malware_name": "mozi"})])
    assert bad[0].family_reason == "bad_key"
    assert bad[0].domain_reason == "bad_key"
    numeric = RowEntries(key_type="domain", canonical="250.72",
                         last_seen="", family=None, family_reason="no_name",
                         domain=None, domain_reason="numeric_host")
    _entries, stats = _revindex.build_entries(bad + [numeric])
    assert stats.bad_key == 1
    assert stats.numeric_host == 1
    assert reconcile(stats) == []          # 恒等式在两类非零时仍成立


def test_key_type_of_rejects_non_canonical():
    assert key_type_of("a.example.com") == "domain"
    assert key_type_of("250.72") is None
    assert key_type_of("A.EXAMPLE.COM") is None   # 非规范写法


# ── R1a(#1052):「主机是 IP 的 URL」入口 ──────────────────

def test_ip_host_of_ipv4_and_ipv6_compressed():
    """入口名 = 地址的标准写法(compressed):IPv4 规范串 / IPv6 压缩
    小写;只收网址键;域名主机、全数字段非 IP、带链路作用域都不收。"""
    f = _revindex.ip_host_of
    assert f("url", "http://200.14.250.72/payload.bin") == "200.14.250.72"
    assert f("url", "http://[2001:db8::1]/x") == "2001:db8::1"
    # 未压缩 + 带端口 / 大写十六进制 → 同一个压缩小写入口名
    assert f("url", "http://[2001:0db8:0000:0000::0001]:8080/a") == \
        "2001:db8::1"
    assert f("url", "http://[2001:DB8::1]/b") == "2001:db8::1"
    # 非 URL 键不收(设计稿 §10 第 9 条)
    assert f("domain", "1.2.3.4") is None
    assert f("hash", SHA256) is None
    # 域名主机 / 各段全数字非 IP / 带链路作用域不收
    assert f("url", "http://a.example.com/x") is None
    assert f("url", "http://1.2.3.4.5/") is None
    assert f("url", "http://250.72/") is None
    assert f("url", "http://[fe80::1%25eth0]/x") is None


def test_ip_host_url_enters_ip_host_and_stays_out_of_domain():
    """同一地址上多条网址键:进 ip_host 入口、去重取最晚、入口内按
    规范键序;主域名入口一个不进(规则四原样,parity 用例照过)。"""
    rows = [
        ("http://200.14.250.72/b.bin",
         {"malware_name": "win.vidar", "last_seen": None}),
        ("http://200.14.250.72/a.bin",
         {"malware_name": "win.vidar",
          "last_seen": "2026-01-01T00:00:00+00:00"}),
        # 同键重复,末见更晚 → 取这条(规则七)
        ("http://200.14.250.72/a.bin",
         {"malware_name": "win.vidar", "last_seen": "2026-02-01T00:00:00Z"}),
        ("http://[2001:db8::1]/x",
         {"malware_name": None, "last_seen": "2026-03-01T00:00:00Z"}),
        ("a.example.com", {"malware_name": "mozi"}),
    ]
    entries, stats = _revindex.build_entries(classify_rows(rows))
    by_kind = {}
    for digest, items in entries:
        by_kind.setdefault(items[0].kind, []).extend(items)
    ip_items = {(it.name, it.key, it.last_seen)
                for it in by_kind.get("ip_host", [])}
    assert ip_items == {
        ("200.14.250.72", "http://200.14.250.72/a.bin",
         "2026-02-01T00:00:00Z"),
        ("200.14.250.72", "http://200.14.250.72/b.bin", ""),
        ("2001:db8::1", "http://[2001:db8::1]/x",
         "2026-03-01T00:00:00Z"),
    }
    dom_items = by_kind.get("domain", [])
    assert [(it.name, it.key) for it in dom_items] == \
        [("example.com", "a.example.com")]
    assert stats.ip_host_entries == 2
    assert stats.ip_host_items == 3
    assert stats.ip_host_rows == 4
    assert stats.domain_rows == 1
    assert stats.ip_host == 4
    # 主域名判定一个字不动:parity 用例原样照过
    test_parity_with_key_related()


def test_entry_digest_three_kinds_distinct():
    """三类入口同入口名摘要两两不同(F / D / I 三个标签)。"""
    digests = [entry_digest(kind, "2001:db8::1")
               for kind in ("family", "domain", "ip_host")]
    assert len(set(digests)) == 3


def test_value_roundtrip_ip_host():
    items = [
        IndexItem(kind="ip_host", name="200.14.250.72", key_type="url",
                  key="http://200.14.250.72/payload.bin", last_seen=""),
        IndexItem(kind="ip_host", name="2001:db8::1", key_type="url",
                  key="http://[2001:db8::1]:8080/x",
                  last_seen="2026-02-01T00:00:00Z"),
    ]
    for item in items:
        assert decode_value(encode_value(item)) == item


def test_reconcile_detects_ip_host_mismatch():
    """新入口恒等式(设计稿 §2.1、§7.3):ip_host == ip_host_rows、
    items / entries 三项和,各破一处 reconcile 都要报不平。"""
    rows = [("http://200.14.250.72/a.bin", {"malware_name": "mozi"})]
    _entries, stats = _revindex.build_entries(classify_rows(rows))
    assert reconcile(stats) == []
    assert stats.ip_host == 1 and stats.ip_host_rows == 1
    assert reconcile(dataclasses.replace(
        stats, ip_host_rows=stats.ip_host_rows + 1))
    assert reconcile(dataclasses.replace(
        stats, ip_host_scoped=stats.ip_host_scoped + 1))
    assert reconcile(dataclasses.replace(
        stats, ip_host_items=stats.ip_host_items + 1))
    assert reconcile(dataclasses.replace(
        stats, ip_host_entries=stats.ip_host_entries + 1))
    # numeric_host 手造行(负样本):恒等式仍成立,不许误报
    numeric = RowEntries(key_type="domain", canonical="250.72",
                         last_seen="", family=None, family_reason="no_name",
                         domain=None, domain_reason="numeric_host")
    _e2, stats2 = _revindex.build_entries([numeric])
    assert stats2.ip_host == 0 and stats2.ip_host_rows == 0
    assert stats2.ip_host_scoped == 0
    assert reconcile(stats2) == []


def test_scoped_ipv6_url_counted_as_scoped_without_breaking_reconcile():
    """带链路作用域的 IPv6 URL(recognize 当前照收):记 ip_host_scoped
    并跳过不入索引,不炸对账恒等式,防止单条外部脏数据把整源反查
    索引打成 not_built。"""
    rows = [
        ("http://200.14.250.72/ok.bin", {"malware_name": "mozi"}),
        ("http://[fe80::1%eth0]/x", {"malware_name": "mozi"}),
        ("http://[fe80::1%25eth0]/x", {"malware_name": "mozi"}),
    ]
    classified = classify_rows(rows)
    assert classified[0].ip_host == "200.14.250.72"
    assert classified[0].ip_host_reason == "ok"
    assert classified[1].ip_host is None and classified[1].ip_host_reason == "scoped"
    assert classified[2].ip_host is None and classified[2].ip_host_reason == "scoped"
    entries, stats = _revindex.build_entries(classified)
    assert reconcile(stats) == []
    assert stats.ip_host == 3
    assert stats.ip_host_rows == 1
    assert stats.ip_host_scoped == 2
    ip_entries = [it for _d, items in entries for it in items
                  if it.kind == "ip_host"]
    assert [(it.name, it.key) for it in ip_entries] == [
        ("200.14.250.72", "http://200.14.250.72/ok.bin")]


def test_revindex_does_not_import_merge():
    """静态检查(设计稿 §7.3 最后一行):关系不传判决——_revindex 的
    import / from-import 里不许出现 _merge。"""
    import ast
    path = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(
        os.path.abspath(__file__)))), "ipdb", "_revindex.py")
    with open(path, encoding="utf-8") as fh:
        tree = ast.parse(fh.read())
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                assert alias.name.split(".")[-1] != "_merge", alias.name
        elif isinstance(node, ast.ImportFrom):
            assert (node.module or "").split(".")[-1] != "_merge", \
                node.module
            if node.level:      # from . import _merge 形状
                for alias in node.names:
                    assert alias.name != "_merge", alias.name


def test_ip_host_entry_cap_alias_equals_domain_cap():
    """R1a 沿用规则六的 5,000 上限:别名恒等(关系层设计 §2.1、§9 第 5 条)。"""
    assert _revindex.IP_HOST_ENTRY_CAP == _revindex.DOMAIN_ENTRY_CAP
    assert _revindex.IP_HOST_ENTRY_CAP == 5000
