"""NetAPI compromised-domains feed — Source subclass tests (#1069; the
first genuine zero-IP-row source: ip_rows=False + has_keys=True).

Covers: the 200-OK error-page download guard (valid row = JSON object whose
``domain`` survives ``normalize_domain``; zero valid rows → RuntimeError,
old file byte-untouched, no .tmp residue), cancel-time scratch cleanup (no
upstream precedent in netapi — this source carries its own case), the
DEFAULT_USER_AGENT wire (test_user_agent_one_source only proves the base),
bad-row counting in harvest_keys (short/undecodable/rejected rows counted,
never raised — key harvest runs BEFORE the IP rebuild), the three-class
threat_type mapping with the related-phishing verdict refinement, evidence
null/empty handling, verbatim YYYY-MM-DD dates, pinned class attributes,
source_info's ip_rows/key_rows slots and the rebuild_with_keys end-to-end
query path (including an xn-- domain and the Registry.lookup_key vote).

Fixture rows 1-4 are synthetic in the live wire shape (sample 2026-12-11:
{"domain", "threat_type", "evidence", "first_seen", "last_seen"}); rows 5+
are edge cases (blank, non-object, bad JSON, missing/rejected domain,
unseen threat_type).
"""
import json
import logging
from pathlib import Path

import pytest

from ipdb._registry import Registry
from ipdb._sources._download import CancelledError
from ipdb._sources._base import DEFAULT_USER_AGENT
from ipdb._sources._lmdb import count_path
from ipdb._sources.netapi_domains import NetapiDomainsSource
from ipdb._strkeys import rebuild_with_keys

SAMPLE = "\n".join([
    # cert-polska: phishing / malicious, evidence null (131,673 such rows in
    # the 12-11 sample)
    '{"domain": "phish-cert.example.com", "threat_type": "cert-polska", '
    '"evidence": null, "first_seen": "2026-12-09", "last_seen": "2026-12-11"}',
    # sinkhole-ns: c2-server / malicious, tag sinkhole, evidence non-empty
    '{"domain": "sink.example.org", "threat_type": "sinkhole-ns", '
    '"evidence": "ns sc-a.sinkhole.shadowserver.org", '
    '"first_seen": "2019-12-18", "last_seen": "2026-12-10"}',
    # related-phishing: phishing / suspicious, evidence empty string
    '{"domain": "related.example.net", "threat_type": "related-phishing", '
    '"evidence": "", "first_seen": "2026-12-11", "last_seen": "2026-12-11"}',
    # xn-- domain goes through normalize_domain untouched (B1 fallback path)
    '{"domain": "xn--e1afmkfd.example", "threat_type": "cert-polska", '
    '"evidence": "web report", "first_seen": "2026-12-08", '
    '"last_seen": "2026-12-09"}',
    # EDGE rows: blank line, non-object, bad JSON, missing domain,
    # normalize_domain-rejected domains (single label / IP string /
    # underscore label), unseen threat_type
    "",
    "null",
    "[1, 2]",
    '{"domain": "bad.example", "threat_type": "cert-polska"',
    '{"threat_type": "cert-polska", "evidence": null}',
    '{"domain": "localhost", "threat_type": "cert-polska"}',
    '{"domain": "1.2.3.4", "threat_type": "cert-polska"}',
    '{"domain": "bad_host.example.com", "threat_type": "cert-polska"}',
    '{"domain": "newkind.example.com", "threat_type": "brand-new-kind", '
    '"evidence": null, "first_seen": "2026-12-11", "last_seen": "2026-12-11"}',
]) + "\n"

GOOD_ROWS = 4   # rows 1-4 above


def _write(tmp_path: Path, body: str = SAMPLE) -> NetapiDomainsSource:
    (tmp_path / "netapi_domains.jsonl").write_text(body)
    return NetapiDomainsSource(data_dir=tmp_path)


class _Resp:
    """urlopen mock:真走 download_file 的 chunk 循环(#1281 起桩点换到
    共享下载器的 urlopen,带 Content-Length / read(n) / geturl / with)。"""

    def __init__(self, b, read_exc=None):
        self._b, self._done, self._exc = b, False, read_exc
        self.headers = {"Content-Length": str(len(b))}

    def read(self, n=-1):
        if self._exc is not None:
            raise self._exc()
        if self._done:
            return b""
        self._done = True
        return self._b

    def geturl(self):
        return "stub"

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def _patch_download(monkeypatch, body: bytes):
    monkeypatch.setattr(
        "ipdb._sources._download.urllib.request.urlopen",
        lambda req, timeout=120: _Resp(body))


def _patch_download_raising(monkeypatch, exc):
    # 取消落在读体内:download_file 清 scratch,基类原样上抛不重试
    monkeypatch.setattr(
        "ipdb._sources._download.urllib.request.urlopen",
        lambda req, timeout=120: _Resp(b"", read_exc=exc))


# ── 下载守卫(scratch 落盘 + 200-OK 错页拒交;netapi #1060 同形)──

def test_download_rejects_empty_body_keeps_old_file(tmp_path, monkeypatch):
    old = SAMPLE.encode()
    (tmp_path / "netapi_domains.jsonl").write_bytes(old)
    _patch_download(monkeypatch, b"")
    with pytest.raises(RuntimeError, match="no valid JSON rows"):
        NetapiDomainsSource(data_dir=tmp_path).download()
    assert (tmp_path / "netapi_domains.jsonl").read_bytes() == old  # 字节不动
    assert sorted(q.name for q in tmp_path.iterdir() if q.name != "data") == ["netapi_domains.jsonl"]  # "data"=每测数据目录夹具所建(card4 U1)


def test_download_rejects_html_error_page_keeps_old_file(tmp_path, monkeypatch):
    old = SAMPLE.encode()
    (tmp_path / "netapi_domains.jsonl").write_bytes(old)
    _patch_download(
        monkeypatch,
        b"<html><body>error code 1020: Access denied - Cloudflare</body></html>\n")
    with pytest.raises(RuntimeError, match="no valid JSON rows"):
        NetapiDomainsSource(data_dir=tmp_path).download()
    assert (tmp_path / "netapi_domains.jsonl").read_bytes() == old
    assert not (tmp_path / "netapi_domains.jsonl.tmp").exists()


def test_download_valid_row_requires_acceptable_domain(tmp_path, monkeypatch):
    """合法行判法:JSON 对象但 domain 是 localhost / IP 串 → 归一函数拒收,
    不算合法行;只有这种行时仍抛(守卫证明的是「这是本源的数据面」)。"""
    old = SAMPLE.encode()
    (tmp_path / "netapi_domains.jsonl").write_bytes(old)
    _patch_download(monkeypatch, "\n".join([
        '{"domain": "localhost", "threat_type": "cert-polska"}',
        '{"domain": "203.0.113.9", "threat_type": "sinkhole-ns"}',
        '{"threat_type": "cert-polska"}',
    ]).encode())
    with pytest.raises(RuntimeError, match="no valid JSON rows"):
        NetapiDomainsSource(data_dir=tmp_path).download()
    assert (tmp_path / "netapi_domains.jsonl").read_bytes() == old
    assert not (tmp_path / "netapi_domains.jsonl.tmp").exists()


def test_download_lands_valid_feed_byte_identical(tmp_path, monkeypatch):
    stub = SAMPLE.encode()
    _patch_download(monkeypatch, stub)
    NetapiDomainsSource(data_dir=tmp_path).download()
    assert (tmp_path / "netapi_domains.jsonl").read_bytes() == stub  # 逐字节
    assert not (tmp_path / "netapi_domains.jsonl.tmp").exists()


def test_download_cancelled_cleans_scratch_keeps_old_file(tmp_path,
                                                          monkeypatch):
    """取消原样上抛、清 scratch、旧文件一字不动(#1023 threatbook_aiagent
    判例;netapi 自己没有这条用例,本源自带)。"""
    old = SAMPLE.encode()
    (tmp_path / "netapi_domains.jsonl").write_bytes(old)
    _patch_download_raising(monkeypatch, CancelledError)
    with pytest.raises(CancelledError):
        NetapiDomainsSource(data_dir=tmp_path).download()
    assert (tmp_path / "netapi_domains.jsonl").read_bytes() == old
    assert not (tmp_path / "netapi_domains.jsonl.tmp").exists()


def test_download_sends_default_user_agent(tmp_path, monkeypatch):
    """对外身份单源点(#679):headers 恰为 {"User-Agent":
    DEFAULT_USER_AGENT}(从 ._base 导入,不抄字符串)。"""
    seen: dict = {}

    def fake(req, timeout=120):
        # urllib.Request 把键名 capitalize 成 "User-agent";映射回常量名
        seen["headers"] = {"User-Agent": req.headers["User-agent"]}
        return _Resp(SAMPLE.encode())
    monkeypatch.setattr(
        "ipdb._sources._download.urllib.request.urlopen", fake)
    NetapiDomainsSource(data_dir=tmp_path).download()
    assert seen["headers"] == {"User-Agent": DEFAULT_USER_AGENT}


# ── harvest_keys:坏行计数、未见过 threat_type、行 → 证据 ──────────

def _collect(src) -> dict[str, dict]:
    return {k: ev.to_dict() for k, ev in src.harvest_keys()}


def test_harvest_keys_counts_bad_rows_never_raises(tmp_path, caplog):
    """空行 / 非 dict / JSON 坏行 / 缺 domain / domain 被拒:计数跳过不抛
    (键收集先于 IP 重建,一抛整轮刷新跟着失败);好行照常产出;INFO 聚合
    行数 / 接受 / 拒绝 / 前三名原因对得上。"""
    caplog.set_level(logging.INFO, logger="ipdb._sources.netapi_domains")
    src = _write(tmp_path)
    rows = _collect(src)
    assert len(rows) == GOOD_ROWS
    # 计数口径:12 行计数(4 好 + 8 拒;空行在计数前跳过)。拒绝分账:
    # domain-rejected 4(缺 domain / localhost / 1.2.3.4 / bad_host)、
    # not-object 2(null / [1, 2])、bad-json 1、threat_type:brand-new-kind 1。
    record = next(r for r in caplog.records
                  if "keys harvest" in r.getMessage())
    assert "rows=12" in record.getMessage()
    assert f"accepted={GOOD_ROWS}" in record.getMessage()
    assert "rejected=8" in record.getMessage()
    assert "domain-rejected=4" in record.getMessage()
    assert "bad-json=1" in record.getMessage()
    assert "not-object=2" in record.getMessage()


def test_unseen_threat_type_row_skipped_counted_warned(tmp_path, caplog):
    """没见过的 threat_type:整行跳过、计数、每个取值 WARNING 一次
    (宁少算,不落到 other;主会话裁定 2026-12-11)。聚合 INFO 里
    rows= / accepted= / rejected= / threat_type:<值>=n 分账对得上
    (评审 P1-1);空 threat_type 归 threat_type:empty 同一桶。"""
    caplog.set_level(logging.INFO, logger="ipdb._sources.netapi_domains")
    body = "\n".join([
        '{"domain": "a.example", "threat_type": "cert-polska"}',
        '{"domain": "b.example", "threat_type": "mystery-kind"}',
        '{"domain": "c.example", "threat_type": "mystery-kind"}',  # 同值第二条
    ]) + "\n"
    src = _write(tmp_path, body)
    rows = _collect(src)
    assert set(rows) == {"a.example"}          # 未见过类型的行不产证据
    warnings = [r for r in caplog.records if r.levelno == logging.WARNING]
    assert sum(1 for r in warnings if "mystery-kind" in r.getMessage()) == 1
    info = next(r for r in caplog.records if "keys harvest" in r.getMessage())
    assert "rows=3" in info.getMessage()
    assert "accepted=1" in info.getMessage()
    assert "rejected=2" in info.getMessage()
    assert "threat_type:mystery-kind=2" in info.getMessage()
    # 再加一行空 threat_type:同一桶键 threat_type:empty 计 1
    caplog.clear()
    body2 = body + '{"domain": "d.example", "threat_type": ""}\n'
    _collect(_write(tmp_path, body2))
    info2 = next(r for r in caplog.records if "keys harvest" in r.getMessage())
    assert "threat_type:empty=1" in info2.getMessage()


def test_three_class_mapping(tmp_path):
    """三类映射(cert-polska / sinkhole-ns / related-phishing):走真路径
    _write + harvest_keys(评审 P1-1:不再直调 _row_evidence、不把映射表
    抄进测试——harvest_keys 里查 NETAPI_DOMAINS_TYPE_MAP 的通路被本用例
    钉住),逐类断言 classification / verdict / native_categories / tags
    / extra。"""
    domains = {
        "cert-polska": "map-cert.example",
        "sinkhole-ns": "map-sink.example",
        "related-phishing": "map-related.example",
    }
    body = "\n".join(
        json.dumps({"domain": dom, "threat_type": tt, "evidence": None,
                    "first_seen": "2026-12-10", "last_seen": "2026-12-11"})
        for tt, dom in domains.items()) + "\n"
    got = _collect(_write(tmp_path, body))
    assert set(got) == set(domains.values())
    cases = {
        "cert-polska": ("phishing", "malicious", []),
        "sinkhole-ns": ("c2-server", "malicious", ["sinkhole"]),
        "related-phishing": ("phishing", "suspicious", []),
    }
    for threat_type, (ctype, verdict, tags) in cases.items():
        ev = got[domains[threat_type]]
        assert ev["classification_type"] == ctype, threat_type
        assert ev["verdict"] == verdict, threat_type
        assert ev["native_categories"] == [threat_type]
        assert ev.get("tags", []) == tags, threat_type
        assert ev["extra"] == {"threat_type": threat_type}


def test_evidence_null_and_empty_never_enter_extra(tmp_path):
    """evidence 为 null(空串同):extra 里没有 evidence 键;非空时等于
    原值;threat_type 恒在 extra。"""
    src = _write(tmp_path)
    rows = _collect(src)
    assert "evidence" not in rows["phish-cert.example.com"]["extra"]
    assert "evidence" not in rows["related.example.net"]["extra"]
    assert (rows["sink.example.org"]["extra"]["evidence"]
            == "ns sc-a.sinkhole.shadowserver.org")
    assert rows["sink.example.org"]["extra"]["threat_type"] == "sinkhole-ns"


def test_dates_verbatim(tmp_path):
    """first_seen / last_seen 原样直写 YYYY-MM-DD(时间衰减取两者较晚)。"""
    src = _write(tmp_path)
    rows = _collect(src)
    sink = rows["sink.example.org"]
    assert sink["first_seen"] == "2019-12-18"
    assert sink["last_seen"] == "2026-12-10"


def test_non_string_or_bad_dates_never_blow_query(tmp_path):
    """日期守卫(评审 P2-2):first_seen 是整数(上游 JSON 日期字段可能
    不是字符串)→ 证据行两个日期都是 None,Registry.lookup_key 不炸;
    日期是坏字符串(not-a-date)→ parse_ts 返 None,查询不炸,字符串
    仍原样入库。"""
    body = "\n".join([
        '{"domain": "num.example", "threat_type": "cert-polska", '
        '"evidence": null, "first_seen": 20261211, "last_seen": 20261211}',
        '{"domain": "bad.example", "threat_type": "cert-polska", '
        '"evidence": null, "first_seen": "not-a-date", '
        '"last_seen": "not-a-date"}',
    ]) + "\n"
    src = _write(tmp_path, body)
    rows = _collect(src)
    assert rows["num.example"].get("first_seen") is None   # to_dict 丢 None 值
    assert rows["num.example"].get("last_seen") is None
    assert rows["bad.example"]["first_seen"] == "not-a-date"
    rebuild_with_keys(src)
    reg = Registry(sources=[NetapiDomainsSource(data_dir=tmp_path)])
    res = reg.lookup_key("num.example")
    assert res["error"] is None
    assert res["classifications"]          # 查询活着,证据在
    got = src.query_key("bad.example")     # 坏字符串日期:查询不炸
    assert got[0]["first_seen"] == "not-a-date"


def test_evidence_non_string_or_whitespace_never_enters_extra(tmp_path):
    """evidence 守卫(评审 P2-4):只收字符串、去首尾空白——空白串或
    非字符串(整数)都不进 extra。"""
    body = "\n".join([
        '{"domain": "ws.example", "threat_type": "cert-polska", '
        '"evidence": "   "}',
        '{"domain": "int.example", "threat_type": "cert-polska", '
        '"evidence": 123}',
    ]) + "\n"
    rows = _collect(_write(tmp_path, body))
    assert "evidence" not in rows["ws.example"]["extra"]
    assert "evidence" not in rows["int.example"]["extra"]


def test_same_domain_two_rows_no_premerge(tmp_path):
    """同域名两行(不同 threat_type)不预合并(评审 P2-3,一行 = 一条库
    记录,docstring 契约):证据索引 .count = 2、query_key 回 2 行;
    Registry.lookup_key 的每个分类的 sources 里本源只出现一次(融合在
    查询侧投票,同源两行证据不重复计票)。"""
    body = "\n".join([
        '{"domain": "dual.example", "threat_type": "cert-polska", '
        '"evidence": null, "first_seen": "2026-12-09", "last_seen": "2026-12-10"}',
        '{"domain": "dual.example", "threat_type": "sinkhole-ns", '
        '"evidence": null, "first_seen": "2026-12-10", "last_seen": "2026-12-11"}',
    ]) + "\n"
    src = _write(tmp_path, body)
    rebuild_with_keys(src)
    keys_base = tmp_path / "netapi_domains.jsonl.strkeys.lmdb"
    assert int(count_path(keys_base).read_text()) == 2
    got = src.query_key("dual.example")
    assert len(got) == 2
    assert {row["classification_type"] for row in got} == {
        "phishing", "c2-server"}
    reg = Registry(sources=[NetapiDomainsSource(data_dir=tmp_path)])
    res = reg.lookup_key("dual.example")
    per_cls = {ctype: [d["source"] for d in cls["sources"]]
               for ctype, cls in res["classifications"].items()}
    assert per_cls, "至少一个分类在投票"
    for ctype, voters in per_cls.items():
        assert voters.count("netapi_domains") == 1, (ctype, voters)


# ── 类属性钉面 ────────────────────────────────────────────────

def test_class_attributes_pinned():
    s = NetapiDomainsSource
    assert s.name == "netapi_domains"
    assert s.filename == "netapi_domains.jsonl"    # filename 以源名开头
    assert s.stale_days == 1                       # 日更源:2 = 48h 刷新
    assert s.ip_rows is False
    assert s.has_keys is True
    assert s.reliability == 0.65
    assert s.category == "threat"
    assert s.provenance_tier == "B"                # 混合源:45.7% 转载 CERT Poland(评审 P1-2)
    assert s.infra_noise_filter is False           # 显式声明,无 IP 行无物可滤
    assert s.honeypot_methodology is False
    assert s.authoritative_for == ()
    assert s.fields == ("is_malicious",)
    assert s.url.endswith("dataset_type=url&format=jsonl")
    assert s.classification_type == "c2-server"    # 类级缺省,逐行覆盖


# ── 状态面两格 + 端到端 ────────────────────────────────────────

def test_source_info_ip_rows_and_key_rows_slots(tmp_path):
    """source_info 两格(#1071):health.ip_rows 恒 False;没有证据索引时
    key_rows 是 None,建过之后等于证据行数。"""
    src = _write(tmp_path)
    reg = Registry(sources=[src])
    info = reg.source_info(src)
    assert info["health"]["ip_rows"] is False
    assert info["health"]["key_rows"] is None
    rebuild_with_keys(src)
    info = reg.source_info(src)
    assert info["health"]["key_rows"] == GOOD_ROWS


def test_end_to_end_rebuild_query_and_registry_lookup(tmp_path):
    """rebuild_with_keys 之后:证据索引 .count == 好行数、query_key 逐字段
    对上、IP 库恒 0 行、Registry.lookup_key 的分类里有本源一票;xn-- 域名
    照收。"""
    src = _write(tmp_path)
    ip_rows = rebuild_with_keys(src)
    assert ip_rows == 0                              # harvest() 恒空
    assert int(count_path(tmp_path / "netapi_domains.jsonl.lmdb")
               .read_text()) == 0                    # IP 库空
    keys_base = tmp_path / "netapi_domains.jsonl.strkeys.lmdb"
    assert int(count_path(keys_base).read_text()) == GOOD_ROWS
    # query_key 逐字段(sinkhole-ns 行)
    got = src.query_key("sink.example.org")
    assert len(got) == 1
    row = got[0]
    assert row["classification_type"] == "c2-server"
    assert row["verdict"] == "malicious"
    assert row["native_categories"] == ["sinkhole-ns"]
    assert row["tags"] == ["sinkhole"]
    assert row["first_seen"] == "2019-12-18"
    assert row["last_seen"] == "2026-12-10"
    assert row["extra"]["evidence"] == "ns sc-a.sinkhole.shadowserver.org"
    assert src.query_key("nobody.example") == []
    # xn-- 域名照收,规范写法不变
    assert [k for k, _ in src.harvest_keys()
            if k.startswith("xn--")] == ["xn--e1afmkfd.example"]
    # 同一源重新收一遍供注册表查询(harvest_keys 是生成器,消费一次即尽)
    src2 = NetapiDomainsSource(data_dir=tmp_path)
    reg = Registry(sources=[src2])
    res = reg.lookup_key("sink.example.org")
    assert res["error"] is None
    voters = {d["source"] for cls in res["classifications"].values()
              for d in cls["sources"]}
    assert "netapi_domains" in voters
    assert res["threat"] and res["threat"]["verdict"] == "malicious"


# ── #1371:收割键类型 ⊆ key_types 声明 ──────────────────────────────

def test_harvest_key_types_within_declaration(tmp_path):
    """#1371 验收 2(decisions.md D2):harvest_keys 产出的键类型集合必须
    落在类声明 key_types 里(类型判定权威 = _revindex.key_type_of)。"""
    from ipdb import _revindex
    src = _write(tmp_path)
    seen = {_revindex.key_type_of(k) for k, _ in src.harvest_keys()}
    seen.discard(None)
    assert seen, "harvest_keys returned no canonical keys; empty set would pass any subset check (#1371 评审 P2-2)"
    assert seen <= set(NetapiDomainsSource.key_types)
