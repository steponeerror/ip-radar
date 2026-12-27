"""#678 关系层 R2:统一关系端点 GET /api/lookup/related 的契约门
(#1054 任务书 §3 用例表;设计 docs/reports/2026-12-11-678-design-backlog/
relations/design.md §7.2)。

全部经 HTTP TestClient 或 ipdb._related 公有函数测,不 patch 私有符号:
T1 正反两向 / T2 family 四对象与多家族去重 / T3 不适用种类不出 /
T4 六种状态 + dns_readiness 全表 / T5 源范围隔离三处 / T6 分页与夹取 /
T8 路由顺序·鉴权同构·AST 不 import _merge(T7 限流在
tests/auth/test_ratelimit.py)。
"""
import asyncio
import ast
import os
import sys
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__)))))

import pytest
from fastapi.testclient import TestClient

import main
from fastapi.routing import iter_route_contexts
import ipdb._related as _related
from conftest import SAME_ORIGIN
from ipdb import _registry
from ipdb._sources._base import CsvSource
from tests.core.test_revlookup_endpoint import (
    _bearer, _make_src, _mute_builtin_keyed_sources)

EVIDENCE = {"classification_type": "c2-server", "verdict": "malicious",
            "reliability": 0.8, "confidence": 90}


def _ev(family=None, ts=None):
    ev = dict(EVIDENCE)
    if family is not None:
        ev["malware_name"] = family
    if ts is not None:
        ev["last_seen"] = ts
    return ev


# ROWS_MAIN:覆盖 T1(subdomain-of / hosted-on / urls-at 正反两向)、
# T2(单家族四对象 + unknown 过滤)、T6(subdomains 翻页)。
ROWS_MAIN = [
    ("a.example.com", _ev("mozi", "2026-01-01T00:00:00+00:00")),
    ("s1.example.com", _ev(None)),
    ("s2.example.com", _ev(None)),
    ("s3.example.com", _ev(None)),
    ("example.com", _ev(None)),
    ("http://a.example.com/p", _ev("mozi", "2026-12-01T00:00:00Z")),
    ("http://203.0.113.7/p.exe", _ev("mozi", "2026-12-09T00:00:00Z")),
    ("http://[2001:db8::1]/x", _ev(None)),
    ("sha256:" + "33" * 32, _ev("mozi", None)),
    ("unknownkey.example", _ev("unknown")),
]
# ROWS_MULTI:两个家族名 + 跨家族重复目标键(shared.example 在两家族
# 名下各一条,合并后按 key 去重成一条)。
ROWS_MULTI = [
    ("multi.example", _ev("famone")),
    ("multi.example", _ev("famtwo")),
    ("shared.example", _ev("famone")),
    ("shared.example", _ev("famtwo")),
    ("one.example", _ev("famone")),
    ("two.example", _ev("famtwo")),
]
ROWS_PAG = [(f"http://203.0.113.77/u{i}", _ev(None)) for i in range(60)]
ROWS_BLK = [(f"http://203.0.113.99/b{i}", _ev(None)) for i in range(5001)]
ROWS_HALF_A = [("http://203.0.113.55/only", _ev(None))]
ROWS_IPFAM = [("ipfam.example", _ev("mozi"))]
# T5:双源范围隔离。scope_a 只有键库证据(不报 IP);scope_b 的 query(ip)
# 给 203.0.113.9 贴 secretfam + 自己的键库。
ROWS_SCOPE_A = [
    ("http://8.8.8.9/a.html", _ev("secretfam")),
    ("akey.example", _ev("secretfam")),
]
ROWS_SCOPE_B = [
    ("http://8.8.8.9/b.html", _ev("secretfam")),
    ("bkey.example", _ev("secretfam")),
]
SCOPE_B_IP_ROWS = {"8.8.8.9": [_ev("secretfam")]}
# T2 的 IP 家族名来源(走 _batch_pool.single_lookup 的 query(ip) 路)。
IPFAM_IP_ROWS = {"8.8.8.7": [_ev("mozi")]}


class _IpQuerySrc(CsvSource):
    """带键假源 + query(ip) 覆写(返回内存行;T2 / T5 的 IP 家族名路):
    库照建(harvest_keys + stage),IP 证据不经库、直接回内存行。"""

    fields = ("marker",)
    stale_days = 1
    reliability = 0.8
    has_keys = True
    key_types = ("domain", "url", "hash")  # #1371 守卫:has_keys=True 必须声明

    def __init__(self, data_dir, rows=(), ip_rows=None):
        super().__init__(data_dir)
        self._path.write_text("1.2.3.4\n")   # 原始文件(stage_keys 要签名)
        self.rows = list(rows)
        self.ip_rows = ip_rows or {}

    def parse_row(self, row):
        return {"_ip": row[0]}

    def harvest_keys(self):
        yield from self.rows

    def query(self, ip):
        return [dict(r) for r in self.ip_rows.get(ip, [])]


def _make_ip_src(tmp_path, rows, ip_rows, name, filename):
    cls = type(f"IpQuerySrc_{name}", (_IpQuerySrc,),
               {"name": name, "filename": filename})
    src = cls(tmp_path, rows, ip_rows)
    _strkeys_stage(src)
    return src


def _strkeys_stage(src):
    from ipdb import _strkeys
    staged = _strkeys.stage_keys(src)
    assert staged is not None
    staged.commit()
    return src


def _install(*srcs):
    _registry.install_sources(list(_registry.sources()) + list(srcs))


@pytest.fixture(autouse=True)
def _hermetic_gate(monkeypatch):
    monkeypatch.setattr(main._cold_gate, "coverage_building", lambda: False)


@pytest.fixture()
def client(tmp_path, tiny_db):
    """主夹具:T1/T2/T3/T6 的全部假源(先建库后 install),内置带键源
    全部静音(未建库会把 status 冲成 partial,任务书坑 7)。"""
    a = _make_src(tmp_path, ROWS_MAIN, "relmain", "relmain.csv")
    multi = _make_src(tmp_path, ROWS_MULTI, "relmulti", "relmulti.csv")
    pag = _make_src(tmp_path, ROWS_PAG, "relpag", "relpag.csv")
    blk = _make_src(tmp_path, ROWS_BLK, "relblk", "relblk.csv")
    ipfam = _make_ip_src(tmp_path, ROWS_IPFAM, IPFAM_IP_ROWS,
                         "relipfam", "relipfam.csv")
    _install(a, multi, pag, blk, ipfam)
    _mute_builtin_keyed_sources({s.name for s in (a, multi, pag, blk, ipfam)})
    return TestClient(main.app, headers=SAME_ORIGIN)


@pytest.fixture()
def client_partial(tmp_path, tiny_db):
    """T4 partial 一腿:一源建(relhalfa)一源未建(relhalfb)。"""
    from tests.core.test_revlookup_registry import _KeyStoreSrc
    half_a = _make_src(tmp_path, ROWS_HALF_A, "relhalfa", "relhalfa.csv")
    half_b_cls = type("KeyStoreSrc_relhalfb", (_KeyStoreSrc,),
                      {"name": "relhalfb", "filename": "relhalfb.csv"})
    half_b = half_b_cls(tmp_path)   # has_keys 但从不建库
    _install(half_a, half_b)
    _mute_builtin_keyed_sources({"relhalfa", "relhalfb"})
    return TestClient(main.app, headers=SAME_ORIGIN)


@pytest.fixture()
def client_empty(tmp_path, tiny_db):
    """T4 not_built 一腿:范围内没有任何已建带键源。"""
    _mute_builtin_keyed_sources(set())
    return TestClient(main.app, headers=SAME_ORIGIN)


@pytest.fixture()
def client_t5(tmp_path, tiny_db):
    """T5 双源夹具:scope_a(只键库)/ scope_b(键库 + query(ip) 贴家族)。"""
    from tests.core.test_revlookup_registry import _KeyStoreSrc
    sa = _make_src(tmp_path, ROWS_SCOPE_A, "scope_a", "scope_a.csv")
    b_cls = type("IpQuerySrc_scope_b", (_IpQuerySrc,),
                 {"name": "scope_b", "filename": "scope_b.csv"})
    sb = b_cls(tmp_path, ROWS_SCOPE_B, SCOPE_B_IP_ROWS)
    _strkeys_stage(sb)
    _install(sa, sb)
    _mute_builtin_keyed_sources({"scope_a", "scope_b"})
    return TestClient(main.app, headers=SAME_ORIGIN)


# ── 公有读帮手 ────────────────────────────────────────────────────

def _group(body, kind):
    for g in body["groups"]:
        if g["kind"] == kind:
            return g
    raise AssertionError(f"group {kind} missing in {body['groups']}")


def _values(group):
    return [it["target"]["value"] for it in group["items"]]


# ── T1:正反两向(用例 5)────────────────────────────────────────

def test_t1_subdomain_of_both_directions(client):
    body = client.get("/api/lookup/related",
                      params={"q": "a.example.com", "kind": "subdomain-of"}
                      ).json()
    assert _values(_group(body, "subdomain-of")) == ["example.com"]
    g = _group(body, "subdomain-of")
    assert list(g) == ["kind", "status", "source_kind", "total", "offset",
                       "limit", "returned", "items"]   # window_days=None 省略
    assert list(g["items"][0]) == ["direction", "relation", "target",
                                   "source"]          # 时间字段 None 省略
    body = client.get("/api/lookup/related",
                      params={"q": "example.com", "kind": "subdomain-of"}
                      ).json()
    assert _group(body, "subdomain-of")["total"] == 0
    body = client.get("/api/lookup/related",
                      params={"q": "example.com", "kind": "subdomains"}
                      ).json()
    vals = _values(_group(body, "subdomains"))
    assert "a.example.com" in vals
    assert "example.com" not in vals    # 排掉自己


def test_t1_hosted_on_and_urls_at(client):
    body = client.get("/api/lookup/related",
                      params={"q": "http://a.example.com/p"}
                      ).json()
    assert _values(_group(body, "hosted-on")) == ["a.example.com"]
    assert _values(_group(body, "subdomain-of")) == ["example.com"]
    body = client.get("/api/lookup/related",
                      params={"q": "http://203.0.113.7/p.exe",
                              "kind": "hosted-on"}).json()
    assert _values(_group(body, "hosted-on")) == ["203.0.113.7"]
    assert _group(body, "hosted-on")["items"][0]["target"]["type"] == "ipv4"
    body = client.get("/api/lookup/related",
                      params={"q": "http://[2001:db8::1]/x",
                              "kind": "hosted-on"}).json()
    assert _group(body, "hosted-on")["items"][0]["target"]["type"] == "ipv6"
    assert _values(_group(body, "hosted-on")) == ["2001:db8::1"]
    # 反向:未压缩 / 大写的 IPv6 写法查 urls-at 指回同一 URL
    for raw in ("2001:0DB8::0001", "2001:db8::1"):
        body = client.get("/api/lookup/related",
                          params={"q": raw, "kind": "urls-at"}).json()
        assert body["key"]["raw"] == raw
        assert body["key"]["value"] == "2001:db8::1"
        assert _values(_group(body, "urls-at")) == ["http://[2001:db8::1]/x"]


def test_t1_all_targets_feedable_to_lookup(client):
    """返回的每个 target.value 直接喂给 GET /api/lookup?q= 全部 200
    (设计稿 §4.2:「target 永远是能直接喂给单查的查询对象」)。"""
    body = client.get("/api/lookup/related",
                      params={"q": "203.0.113.7"}).json()
    vals = [v for g in body["groups"] for v in _values(g)]
    assert vals, "overview should carry urls-at + family items"
    for v in vals:
        r = client.get("/api/lookup", params={"q": v})
        assert r.status_code == 200, f"{v} not feedable"


def test_t1_dns_kinds_off(client):
    for q, kinds in (("203.0.113.7", ("resolved-by",)),
                     ("example.com", ("resolves-to", "alias", "aliased-by"))):
        body = client.get("/api/lookup/related", params={"q": q}).json()
        for k in kinds:
            g = _group(body, k)
            assert g["status"] == "off"
            assert g["source_kind"] == "dns"
            assert g["items"] == [] and g["returned"] == 0


# ── T2:family 四对象与多家族去重(用例 5)───────────────────────

def test_t2_family_ip_object(client):
    body = client.get("/api/lookup/related",
                      params={"q": "8.8.8.7", "kind": "family"}).json()
    g = _group(body, "family")
    assert g["status"] == "ok"
    vals = _values(g)
    # IP 对象不在反查索引里,没有「自己」可排
    assert "http://203.0.113.7/p.exe" in vals
    assert "a.example.com" in vals
    assert all(it["relation"] == "same-family" and it["direction"] == "in"
               for it in g["items"])


def test_t2_family_non_ip_objects_exclude_self(client):
    for q in ("a.example.com", "http://a.example.com/p",
              "sha256:" + "33" * 32):
        body = client.get("/api/lookup/related",
                          params={"q": q, "kind": "family"}).json()
        vals = _values(_group(body, "family"))
        assert q not in vals, f"{q} leaked itself"
        assert len(vals) >= 3          # 另外三个同家族对象在场


def test_t2_family_multi_merge_dedup(client):
    body = client.get("/api/lookup/related",
                      params={"q": "multi.example", "kind": "family"}).json()
    g = _group(body, "family")
    assert g["status"] == "ok"
    vals = _values(g)
    assert sorted(vals) == ["one.example", "shared.example", "two.example"]
    assert g["total"] == 3             # 跨家族重复键只算一次
    assert all(v != "multi.example" for v in vals)


class _FakeFamilyRegistry:
    """假注册表:每个家族 fam_size 条、status 恒 ok,只喂
    _family_merged 需要的 reverse_lookup 形状(修批任务书 P1-1 明示
    假注册表可用——不必为 3,000 行真建库)。"""

    def __init__(self, fam_size):
        self.fam_size = fam_size

    def reverse_lookup(self, kind, name, *, offset, limit,
                       allowed_sources, exclude):
        assert kind == "family"
        items = [{"key": f"k{i}", "key_type": "domain",
                  "source": "fake", "last_seen": ""}
                 for i in range(offset, min(offset + limit, self.fam_size))]
        return {"status": "ok", "total": self.fam_size, "items": items}


def test_t2_family_merge_cap_total_counted_once_per_family():
    """多家族触顶 FAMILY_MERGE_CAP(缺省 2,000):total = 已扫描家族
    的原始总数之和,每家族只加一次(2026-12-12 评审 P1-1:累加写在
    翻页循环内时两个 1,500 条家族被算成 16,500,真实 3,000)。缺省
    帽下第一家族整族扫完(1,500 条),第二家族第 3 页后触顶。"""
    res = _related._family_merged(
        ["fama", "famb"], None, offset=0, limit=50,
        allowed_sources=None, registry=_FakeFamilyRegistry(1500))
    assert res["status"] == "partial"
    assert res["total"] == 3000
    vals = [it["target"]["value"] for it in res["items"]]
    assert len(vals) == len(set(vals))       # 跨家族去重
    assert len(vals) <= 50


def test_t2_family_excluded_names_not_reported(client):
    """证据行只有 unknown 时不回 excluded,回 ok total=0(规则三:
    excluded 是反查入口的状态,不是对象家族组的)。"""
    body = client.get("/api/lookup/related",
                      params={"q": "unknownkey.example",
                              "kind": "family"}).json()
    g = _group(body, "family")
    assert g["status"] == "ok"
    assert g["total"] == 0 and g["items"] == []


# ── T3:不适用种类不出(用例 6)─────────────────────────────────

def test_t3_groups_exactly_applicable_kinds(client):
    cases = {
        "203.0.113.7": ("resolved-by", "urls-at", "family"),
        "2001:db8::1": ("resolved-by", "urls-at", "family"),
        "example.com": ("subdomain-of", "resolves-to", "alias",
                        "subdomains", "aliased-by", "family"),
        "http://a.example.com/p": ("hosted-on", "subdomain-of",
                                   "resolves-to", "family"),
        "http://203.0.113.7/p.exe": ("hosted-on", "resolves-to", "family"),
        "sha256:" + "33" * 32: ("family",),
    }
    for q, kinds in cases.items():
        body = client.get("/api/lookup/related", params={"q": q}).json()
        assert [g["kind"] for g in body["groups"]] == list(kinds), q
        assert list(body) == ["key", "groups"]     # 顶层无 resolver 块
        assert body["key"]["raw"] == q


def test_t3_inapplicable_kind_400(client):
    for params in ({"q": "sha256:" + "33" * 32, "kind": "resolves-to"},
                   {"q": "1.1.1.1", "kind": "subdomain-of"},
                   {"q": "http://203.0.113.7/p.exe", "kind": "subdomain-of"},
                   {"q": "1.1.1.1", "kind": ""},
                   {"q": "1.1.1.1", "kind": "bogus"}):
        r = client.get("/api/lookup/related", params=params)
        assert r.status_code == 400, params
        assert r.json()["error"]["code"] == "invalid_key"


# ── T4:六种状态 + dns_readiness 全表(用例 7)───────────────────

def test_t4_dns_states_via_public_adapter(client, monkeypatch):
    """loading / pending 经公有适配函数 dns_readiness 打进接口层
    (不碰私有符号)。"""
    for state in ("loading", "pending", "invalid"):
        monkeypatch.setattr(_related, "dns_readiness",
                            lambda state=state: state)
        body = client.get("/api/lookup/related",
                          params={"q": "example.com"}).json()
        assert _group(body, "resolves-to")["status"] == state


def test_t4_not_applicable(client):
    # IP 主机 URL 的 resolves-to:在调 dns_readiness 之前先判
    body = client.get("/api/lookup/related",
                      params={"q": "http://203.0.113.7/p.exe",
                              "kind": "resolves-to"}).json()
    assert _group(body, "resolves-to")["status"] == "not_applicable"
    # 公共后缀本身算不出主域名:不猜
    body = client.get("/api/lookup/related",
                      params={"q": "co.uk", "kind": "subdomains"}).json()
    assert _group(body, "subdomains")["status"] == "not_applicable"


def test_t4_not_built(client_empty):
    body = client_empty.get("/api/lookup/related",
                            params={"q": "203.0.113.7"}).json()
    for k in ("urls-at", "family"):
        g = _group(body, k)
        assert g["status"] == "not_built", k
        assert "total" not in g    # exclude_none 下不出 total: null
        assert "offset" not in g and "limit" not in g
    body = client_empty.get("/api/lookup/related",
                            params={"q": "example.com",
                                    "kind": "subdomains"}).json()
    assert _group(body, "subdomains")["status"] == "not_built"


def test_t4_blocked(client):
    body = client.get("/api/lookup/related",
                      params={"q": "203.0.113.99",
                              "kind": "urls-at"}).json()
    g = _group(body, "urls-at")
    assert g["status"] == "blocked"
    assert g["total"] == 5001
    assert g["returned"] == 0 and g["items"] == []
    assert g["offset"] == 0 and g["limit"] == 50   # 匿名页上限照报


def test_t4_partial(client_partial):
    """一源建一源未建 → partial(不是 ok 也不是 not_built)。"""
    body = client_partial.get("/api/lookup/related",
                      params={"q": "203.0.113.55",
                              "kind": "urls-at"}).json()
    g = _group(body, "urls-at")
    assert g["status"] == "partial"
    assert g["total"] == 1 and g["returned"] == 1


def test_t4_dns_readiness_mapping_table():
    """dns_readiness(snapshot=…) 十行映射表逐行(R2 任务书 §1.3)。"""
    assert _related.dns_readiness() == "off"          # D2 未并入基线
    assert _related.dns_readiness(
        snapshot={"state": "off"}) == "off"
    assert _related.dns_readiness(
        snapshot={"state": "invalid"}) == "invalid"
    assert _related.dns_readiness(
        snapshot={"state": "unreachable",
                  "index": {"state": "loading"}}) == "loading"
    assert _related.dns_readiness(
        snapshot={"state": "unreachable",
                  "index": {"state": "error"}}) == "not_built"
    assert _related.dns_readiness(
        snapshot={"state": "unreachable",
                  "index": {"state": "ready"}}) == "pending"
    # unreachable + ready + 已跑完一轮:不可达 = 暂不能查,不是没建表
    # (2026-12-12 评审 P1-2:漏判时这条掉进 last_round 判断回 not_built)
    assert _related.dns_readiness(
        snapshot={"state": "unreachable", "index": {"state": "ready"},
                  "last_round": {"finished_at": "x"}}) == "pending"
    assert _related.dns_readiness(
        snapshot={"state": "ok",
                  "index": {"state": "loading"}}) == "loading"
    assert _related.dns_readiness(
        snapshot={"state": "ok",
                  "index": {"state": "error"}}) == "not_built"
    assert _related.dns_readiness(
        snapshot={"state": "ok", "index": {"state": "ready"},
                  "last_round": None}) == "pending"
    # R2 尚未接 R1b 读函数:有表 + 有完成轮也按「暂无可用表」诚实上报
    assert _related.dns_readiness(
        snapshot={"state": "ok", "index": {"state": "ready"},
                  "last_round": {"finished_at": "x"}}) == "not_built"


# ── T5:源范围隔离三处(用例 8)─────────────────────────────────

def test_t5_ip_family_scope_isolation(client_t5, key_env):
    key_a = _bearer("t5-a", sources=["scope_a"])
    # ① IP 单查:只看 scope_a 的 key,scope_b 贴的家族名不出现
    body = client_t5.get("/api/lookup/8.8.8.9", headers=key_a).json()
    names = [n for c in body["classifications"].values()
             for n in c["malware_names"]]
    assert "secretfam" not in names
    # ② related:family 为空(连 scope_a 自己的 secretfam 键也不泄漏
    # ——对象自己的证据行范围内没有家族名),urls-at 只含 scope_a 的 URL
    body = client_t5.get("/api/lookup/related",
                         params={"q": "8.8.8.9"}, headers=key_a).json()
    fam = _group(body, "family")
    assert fam["status"] == "ok" and fam["total"] == 0
    assert _values(_group(body, "urls-at")) == ["http://8.8.8.9/a.html"]
    # ③ 对比:双源 key 两边都出
    key_ab = _bearer("t5-ab", sources=["scope_a", "scope_b"])
    body = client_t5.get("/api/lookup/8.8.8.9", headers=key_ab).json()
    names = [n for c in body["classifications"].values()
             for n in c["malware_names"]]
    assert "secretfam" in names
    body = client_t5.get("/api/lookup/related",
                         params={"q": "8.8.8.9"}, headers=key_ab).json()
    assert set(_values(_group(body, "urls-at"))) == {
        "http://8.8.8.9/a.html", "http://8.8.8.9/b.html"}
    fam = _group(body, "family")
    assert fam["status"] == "ok" and fam["total"] >= 3


def test_t5_non_ip_key_scope_isolation(client_t5, key_env):
    # 非 IP 键:只看 scope_b 的 key,akey.example(scope_a 独有)查不到
    key_b = _bearer("t5-b", sources=["scope_b"])
    body = client_t5.get("/api/lookup/related",
                         params={"q": "akey.example", "kind": "family"},
                         headers=key_b).json()
    fam = _group(body, "family")
    assert fam["status"] == "ok" and fam["total"] == 0   # 不泄漏
    key_a = _bearer("t5-a2", sources=["scope_a"])
    body = client_t5.get("/api/lookup/related",
                         params={"q": "akey.example", "kind": "family"},
                         headers=key_a).json()
    fam = _group(body, "family")
    assert fam["status"] == "ok" and fam["total"] >= 1
    assert all(it["source"] == "scope_a" for it in fam["items"])


# ── T6:分页与夹取(用例 9)─────────────────────────────────────

def test_t6_overview_page_is_20(client):
    body = client.get("/api/lookup/related",
                      params={"q": "203.0.113.77"}).json()
    g = _group(body, "urls-at")
    assert g["limit"] == 20 and g["returned"] == 20 and g["total"] == 60


def test_t6_kind_pagination_matches_reference(client, key_env):
    auth = _bearer("t6-page")
    ref = client.get("/api/lookup/related",
                     params={"q": "203.0.113.77", "kind": "urls-at",
                             "limit": 200}, headers=auth).json()
    reference = _values(_group(ref, "urls-at"))
    assert len(reference) == 60
    got, offset = [], 0
    while True:
        body = client.get("/api/lookup/related",
                          params={"q": "203.0.113.77", "kind": "urls-at",
                                  "offset": offset, "limit": 7},
                          headers=auth).json()
        g = _group(body, "urls-at")
        assert g["status"] == "ok"
        got.extend(_values(g))
        if g["offset"] + g["returned"] >= g["total"]:
            break
        offset += g["returned"]
    assert got == reference           # 不重不漏,顺序全等


def test_t6_pagination_with_dropped_window(client, key_env):
    """subdomains 的 exclude(self)吃掉窗口里一条时翻页仍不重不漏
    (reverse_lookup 的丢条窗口稳定性)。"""
    auth = _bearer("t6-page2")
    ref = client.get("/api/lookup/related",
                     params={"q": "example.com", "kind": "subdomains",
                             "limit": 200}, headers=auth).json()
    g = _group(ref, "subdomains")
    assert g["status"] == "ok" and g["total"] == 6    # 7 条原始,排自己剩 6
    reference = _values(g)
    got, offset = [], 0
    while True:
        body = client.get("/api/lookup/related",
                          params={"q": "example.com", "kind": "subdomains",
                                  "offset": offset, "limit": 3},
                          headers=auth).json()
        gg = _group(body, "subdomains")
        got.extend(_values(gg))
        if gg["offset"] + gg["returned"] >= gg["total"]:
            break
        offset += 3   # 丢条窗口按请求步长翻页(exclude 只少条目,不挪窗口)
    assert got == reference
    assert len(set(got)) == len(got)


def test_t6_limit_clamps(client, key_env):
    auth = _bearer("t6-clamp")   # init auth db + 补种 demoweb 行(key_env 下匿名请求也要查)
    # 匿名:超上限与缺省都夹到 50
    for params in ({"q": "203.0.113.77", "kind": "urls-at", "limit": 500},
                   {"q": "203.0.113.77", "kind": "urls-at"}):
        body = client.get("/api/lookup/related", params=params).json()
        assert _group(body, "urls-at")["limit"] == 50
    # 带 key:都夹到 200
    auth = _bearer("t6-clamp")
    for params in ({"q": "203.0.113.77", "kind": "urls-at", "limit": 500},
                   {"q": "203.0.113.77", "kind": "urls-at"}):
        body = client.get("/api/lookup/related", params=params,
                          headers=auth).json()
        assert _group(body, "urls-at")["limit"] == 200


def test_t6_param_error_matrix(client):
    bad = [
        {"kind": "family"},                                   # 缺 q
        {"q": "", "kind": "family"},                          # 空 q
        {"q": "not a key!!", "kind": "family"},               # 非法 q
        {"q": "fe80::1%eth0"},                                # 作用域 IPv6
        {"q": "1.1.1.1", "kind": "urls-at", "limit": "abc"},
        {"q": "1.1.1.1", "kind": "urls-at", "limit": "0"},
        {"q": "1.1.1.1", "kind": "urls-at", "limit": "-1"},
        {"q": "1.1.1.1", "kind": "urls-at", "offset": "abc"},
        {"q": "1.1.1.1", "kind": "urls-at", "offset": "-1"},
        {"q": "1.1.1.1", "offset": "1"},                      # 无 kind 传 offset
        {"q": "1.1.1.1", "limit": "10"},                      # 无 kind 传 limit
    ]
    for params in bad:
        r = client.get("/api/lookup/related", params=params)
        assert r.status_code == 400, params
        assert r.json()["error"]["code"] == "invalid_key", params


# ── T8:路由顺序 / 契约 / 静态不变量(用例 11)───────────────────

def _route_index(path):
    for i, r in enumerate(iter_route_contexts(main.app.routes)):
        if getattr(r, "path", "") == path \
                and "GET" in getattr(r, "methods", ()):
            return i
    raise AssertionError(f"route not found: {path}")


def test_route_order_before_dynamic_ip_segment(client):
    rel = _route_index("/api/lookup/related")
    dyn = _route_index("/api/lookup/{ip}")
    assert rel < dyn
    r = client.get("/api/lookup/related", params={"q": "1.1.1.1"})
    assert r.status_code == 200          # 不是被动态段吃掉的 400 invalid_ip


def test_route_auth_deps_and_ratelimit_decorators(client):
    def _route(path):
        for r in iter_route_contexts(main.app.routes):
            if getattr(r, "path", "") == path \
                    and "GET" in getattr(r, "methods", ()):
                return r
        raise AssertionError(f"route not found: {path}")

    old = _route("/api/lookup/by-family")
    new = _route("/api/lookup/related")
    assert [d.dependency for d in new.dependencies] == \
        [d.dependency for d in old.dependencies]

    def _chain(ep):
        n = 0
        while hasattr(ep, "__wrapped__"):
            ep = ep.__wrapped__
            n += 1
        return n
    assert _chain(new.endpoint) == _chain(old.endpoint) == 2


def test_related_does_not_import_merge():
    """AST 钉死:_related.py 绝不 import _merge(关系不传判决,
    设计稿 §1「不传判决怎么落实」;R2 任务书 §0 不许动清单)。"""
    src = Path(main.__file__).parent / "ipdb" / "_related.py"
    tree = ast.parse(src.read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                assert a.name not in ("_merge",) \
                    and not a.name.startswith("ipdb._merge"), a.name
        elif isinstance(node, ast.ImportFrom):
            names = {a.name for a in node.names}
            mod = node.module or ""
            # 相对导入(from . import _merge / from ._merge import x;
            # 2026-12-12 评审 P1-3:from ._merge import fuse 时
            # level==1、module=="_merge",旧 level+names 判断不中)
            assert not (node.level and ("_merge" in names
                                        or mod == "_merge"
                                        or mod.startswith("_merge."))), names
            # 绝对导入(from ipdb import _merge / from ipdb._merge import x)
            assert not (mod == "ipdb._merge"
                        or mod.startswith("ipdb._merge.")
                        or (mod == "ipdb" and "_merge" in names)), mod


def test_response_serialization_key_orders(client):
    """实际键序(设计稿 §4.5 实现后核对的依据):顶层、组、条目三级。"""
    body = client.get("/api/lookup/related",
                      params={"q": "a.example.com"}).json()
    assert list(body) == ["key", "groups"]
    assert list(body["key"]) == ["type", "value", "raw"]
    sub = _group(body, "subdomain-of")
    assert list(sub) == ["kind", "status", "source_kind", "total",
                         "offset", "limit", "returned", "items"]
    assert list(sub["items"][0]) == ["direction", "relation", "target",
                                     "source"]
    assert list(sub["items"][0]["target"]) == ["type", "value"]
    fam = _group(body, "family")
    assert list(fam["items"][0]) == ["direction", "relation", "target",
                                     "source", "last_seen"]

