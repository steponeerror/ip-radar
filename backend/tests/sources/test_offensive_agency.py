"""offensive_agency 源测试(#1350;骨架照 test_threatbook_aiagent / test_netapi)。

夹具纪律(#1350 Q26):十条实抓行逐字拷进测试保形状,``ip`` 换成文档段
地址(192.0.2.0/24、198.51.100.0/24、203.0.113.0/24、2001:db8::/32),
``links`` 同步改;rDNS / 关联域名 / 簇标签一并用文档名,不留真实被列
主机痕迹(原地址对照表在文档仓工作日志)。按行可靠度(Q8)confirmed
0.70 / probable 0.55 写在行里;融合侧经 #1349 的 per_row_reliability
开关按行读取,probable 行融合以行内 0.55 计。
"""
from __future__ import annotations

import datetime as _dt
import json
import logging
from pathlib import Path
from unittest.mock import patch

import pytest

from ipdb._sources._download import CancelToken, CancelledError
from ipdb._sources.offensive_agency import AGENT_NAMES, OffensiveAgencySource
from ipdb._validate import metadata_problems

ENV_SWITCH = "IP_RADAR_INFRA_NOISE_FILTER"

# ── 实抓夹具(2026-12-18 快照逐字,仅 ip 与 links 换文档段地址)──

R_ARTEX = '{"active": true, "agents": [{"families": ["favicon", "onyphe", "title"], "level": "confirmed", "name": "ARTEX", "ports": [443], "slug": "artex"}], "clusters": [], "cohosting": {"c2": [], "classes": []}, "domains": [{"agents": {"artex": "confirmed"}, "name": "agent-1.example.com"}], "first_seen": "2026-12-17", "ip": "192.0.2.1", "last_seen": "2026-12-17", "links": {"html": "/host/192.0.2.1", "self": "/api/v1/hosts/192.0.2.1"}, "network": {"asn": "AS7018", "country": "US", "kind": "hosting", "org": "AT&T Enterprises, LLC", "rdns": ["host-192-0-2-1.example.net"]}, "sources": ["ctiurl"]}'
R_PROBABLE = '{"active": true, "agents": [{"families": ["header"], "level": "probable", "name": "ARTEX", "ports": [18080], "slug": "artex"}], "clusters": ["cluster-example"], "cohosting": {"c2": [], "classes": ["Database", "FTP Server"]}, "domains": [], "first_seen": "2026-12-03", "ip": "192.0.2.2", "last_seen": "2026-12-17", "links": {"html": "/host/192.0.2.2", "self": "/api/v1/hosts/192.0.2.2"}, "network": {"asn": "AS26496", "country": "SG", "kind": "hosting", "org": "GoDaddy.com, LLC", "rdns": ["host-192-0-2-2.example.net"]}, "sources": ["ctiscan"]}'
R_MULTI = '{"active": true, "agents": [{"families": ["cert", "favicon", "page"], "level": "confirmed", "name": "CyberStrikeAI", "ports": [8080], "slug": "cyberstrikeai"}, {"families": ["operator"], "level": "probable", "name": "HexStrike AI", "ports": [8080], "slug": "hexstrike"}], "clusters": [], "cohosting": {"c2": [], "classes": ["Printer"]}, "domains": [], "first_seen": "2026-11-26", "ip": "198.51.100.7", "last_seen": "2026-12-17", "links": {"html": "/host/198.51.100.7", "self": "/api/v1/hosts/198.51.100.7"}, "network": {"asn": "AS139659", "country": "HK", "kind": "hosting", "org": "LUCIDACLOUD LIMITED", "rdns": ["host-198-51-100-7.example.net"]}, "sources": ["ctiscan", "external"]}'
R_C2 = '{"active": true, "agents": [{"families": ["cert", "favicon", "title"], "level": "confirmed", "name": "PentAGI", "ports": [8443], "slug": "pentagi"}], "clusters": [], "cohosting": {"c2": ["Vshell"], "classes": ["C2"]}, "domains": [], "first_seen": "2026-10-22", "ip": "203.0.113.9", "last_seen": "2026-12-17", "links": {"html": "/host/203.0.113.9", "self": "/api/v1/hosts/203.0.113.9"}, "network": {"asn": "AS37963", "country": "CN", "kind": "hosting", "org": "Hangzhou Alibaba Advertising Co.,Ltd.", "rdns": []}, "sources": ["ctiscan", "external"]}'
R_V6_ARTEX = '{"active": true, "agents": [{"families": ["favicon", "onyphe", "title"], "level": "confirmed", "name": "ARTEX", "ports": [80], "slug": "artex"}], "clusters": [], "cohosting": {"c2": [], "classes": []}, "domains": [], "first_seen": "2026-12-14", "ip": "2001:db8::190c", "last_seen": "2026-12-15", "links": {"html": "/host/2001:db8::190c", "self": "/api/v1/hosts/2001:db8::190c"}, "network": {"asn": "AS16276", "country": "US", "kind": "cloud", "org": "OVH SAS", "rdns": ["vps-example.example.net"]}, "sources": ["ctiscan"]}'
R_V6_BUGTRACE = '{"active": true, "agents": [{"families": ["api"], "level": "confirmed", "name": "BugTraceAI", "ports": [8000], "slug": "bugtraceai"}], "clusters": [], "cohosting": {"c2": [], "classes": ["Database", "Printer"]}, "domains": [], "first_seen": "2026-12-13", "ip": "2001:db8::1", "last_seen": "2026-12-13", "links": {"html": "/host/2001:db8::1", "self": "/api/v1/hosts/2001:db8::1"}, "network": {"asn": "AS24961", "country": "NL", "kind": "hosting", "org": "WIIT AG", "rdns": []}, "sources": ["ctiscan"]}'
R_NULLNET = '{"active": true, "agents": [{"families": ["favicon", "onyphe", "title"], "level": "confirmed", "name": "ARTEX", "ports": [8000], "slug": "artex"}], "clusters": [], "cohosting": {"c2": [], "classes": []}, "domains": [], "first_seen": "2026-12-15", "ip": "203.0.113.119", "last_seen": "2026-12-15", "links": {"html": "/host/203.0.113.119", "self": "/api/v1/hosts/203.0.113.119"}, "network": {"asn": null, "country": "UA", "kind": "hosting", "org": null, "rdns": []}, "sources": ["ctiscan"]}'
R_CDN = '{"active": true, "agents": [{"families": ["favicon", "onyphe", "title"], "level": "confirmed", "name": "ARTEX", "ports": [9443], "slug": "artex"}], "clusters": [], "cohosting": {"c2": [], "classes": []}, "domains": [{"agents": {"artex": "confirmed"}, "name": "agent-2.example.com"}], "first_seen": "2026-12-02", "ip": "203.0.113.201", "last_seen": "2026-12-17", "links": {"html": "/host/203.0.113.201", "self": "/api/v1/hosts/203.0.113.201"}, "network": {"asn": "AS215439", "country": "NL", "kind": "cdn", "org": "PLAY2GO INTERNATIONAL LIMITED", "rdns": []}, "sources": ["ctiscan", "external"]}'
R_EXT_ONLY = '{"active": true, "agents": [{"families": ["favicon", "title"], "level": "confirmed", "name": "ARTEX", "ports": [8787], "slug": "artex"}], "clusters": [], "cohosting": {"c2": [], "classes": []}, "domains": [], "first_seen": "2026-12-15", "ip": "203.0.113.83", "last_seen": "2026-12-15", "links": {"html": "/host/203.0.113.83", "self": "/api/v1/hosts/203.0.113.83"}, "network": {"asn": "AS45090", "country": "CN", "kind": "hosting", "org": "Shenzhen Tencent Computer Systems Company Limited", "rdns": []}, "sources": ["external"]}'
R_V6_EXT = '{"active": true, "agents": [{"families": ["deploy", "favicon", "page", "title"], "level": "confirmed", "name": "Cairn", "ports": [8000], "slug": "cairn"}], "clusters": [], "cohosting": {"c2": [], "classes": []}, "domains": [], "first_seen": "2026-12-13", "ip": "2001:db8::c401", "last_seen": "2026-12-13", "links": {"html": "/host/2001:db8::c401", "self": "/api/v1/hosts/2001:db8::c401"}, "network": {"asn": "AS17621", "country": "CN", "kind": "hosting", "org": "China Unicom Shanghai network", "rdns": []}, "sources": ["external"]}'

# kept 行(v4 5 址 + v6 2 址);v4 键数 = rebuild() 返回值
KEEP_ROWS = [R_ARTEX, R_PROBABLE, R_MULTI, R_C2, R_V6_ARTEX, R_V6_BUGTRACE,
             R_NULLNET]
V4_KEYS = 5
V6_KEYS = 2

# 2026-12-18 快照的 33 个 slug(代码之外的外部样本,别拿常量表自己比自己)
SNAPSHOT_SLUGS = {
    "aida", "airecon", "aiscan-n", "artex", "artex-cc", "autocve",
    "bug-bounty-platform", "bugtraceai", "cairn", "chufeng-agent-core",
    "cyberstrike", "cyberstrikeai", "decepticon", "deepaudit",
    "hermes-agent", "hexstrike", "luan1aoagent", "muteki", "nyxstrike",
    "pentagi", "pentestswarm", "redamon", "redcell", "sapper-v2",
    "strikeagent-atkbrain", "strix", "t3mp3st", "viper", "vulnclaw",
    "vulnerator-ai", "wormxgpt", "xalgorix", "z3r0",
}


def _write_feed(tmp_path: Path, lines) -> None:
    (tmp_path / "offensive_agency.ndjson").write_text(
        "".join(l + "\n" for l in lines), encoding="utf-8")


def _build(tmp_path: Path, extra_rows=()) -> OffensiveAgencySource:
    _write_feed(tmp_path, list(KEEP_ROWS) + list(extra_rows))
    return OffensiveAgencySource(data_dir=tmp_path)


@pytest.fixture(autouse=True)
def _no_infra_filter(monkeypatch):
    monkeypatch.setenv(ENV_SWITCH, "0")


# ── 注册与元数据 ──

def test_metadata_problems_empty(tmp_path: Path):
    assert metadata_problems(OffensiveAgencySource(data_dir=tmp_path)) == []


def test_class_attributes(tmp_path: Path):
    s = OffensiveAgencySource(data_dir=tmp_path)
    assert s.name == "offensive_agency"
    assert s.category == "threat"
    assert s.url == "https://www.offensive.agency/api/v1/feeds/hosts.ndjson"
    assert s.filename == "offensive_agency.ndjson"
    assert s.fields == ("is_malicious",)
    assert s.classification_type == "offensive-ai-agent"
    assert s.verdict == "malicious"
    assert s.stale_days == 1
    assert s.refresh_period_h == 24
    assert s.reliability == 0.70
    assert s.provenance_tier == "A"
    assert s.infra_noise_filter is True
    assert s.publisher == "ONYPHE"            # #1457 ②(2026-12-20 裁):与 sgitf_ai_agents 同家,评估算一个证人
    assert s.per_row_reliability is True      # Q15/#1349:probable 行 0.55 生效
    # 首见末见都有 → 不声明,取到的是基类缺省(ADR 0022;AST 契约只拦
    # 声明了 single_timestamp_means 还写 first_seen 的源)
    assert s.single_timestamp_means == "first_seen"


def test_guard_threshold_defaults():
    # 缺省值钉住(回退法各证过一次红):改任何一个数都应红
    assert OffensiveAgencySource.MIN_ROWS == 1_000
    assert OffensiveAgencySource.MAX_ROWS == 25_000
    assert OffensiveAgencySource.DATE_TOLERANCE_DAYS == 1


def test_ipv6_normalization(tmp_path: Path):
    # §6 第 19 条:大写 / 展开写法进来,地址串落规范形(ipaddress 规范化)
    row = json.loads(R_V6_BUGTRACE)
    row["ip"] = "2001:0DB8:0000:0000:0000:0000:0000:0001"
    _write_feed(tmp_path, KEEP_ROWS + [json.dumps(row)])
    s = OffensiveAgencySource(data_dir=tmp_path)
    assert s.rebuild() == V4_KEYS
    assert s._count6 == V6_KEYS
    recs = s.query("2001:db8::1")
    assert len(recs) == 1                       # 与规范形那条同键合并
    assert recs[0]["native_categories"] == ["BugTraceAI"]


def test_default_download_and_guard_override():
    from ipdb._source_base import Source
    assert OffensiveAgencySource.download is Source.download
    assert OffensiveAgencySource.validate_content is not Source.validate_content


# ── 证据形状 ──

def test_confirmed_row_evidence_shape(tmp_path: Path):
    s = _build(tmp_path)
    s.rebuild()
    recs = s.query("192.0.2.1")
    assert len(recs) == 1
    r = recs[0]
    assert r["classification_type"] == "offensive-ai-agent"
    assert r["verdict"] == "malicious"
    assert r["reliability"] == 0.70
    assert r["first_seen"] == "2026-12-17"
    assert r["last_seen"] == "2026-12-17"
    assert r["confidence"] == 85              # Q24:照抄上游 STIX
    assert r["native_categories"] == ["ARTEX"]
    assert r["tags"] == ["exposed-instance", "offensive-agency", "artex"]
    extra = r["extra"]
    assert extra["level"] == "confirmed"
    assert extra["ports"] == [443]
    assert extra["families"] == ["favicon", "onyphe", "title"]
    assert extra["network_kind"] == "hosting"
    assert extra["asn"] == "AS7018"
    assert extra["as_org"] == "AT&T Enterprises, LLC"
    assert extra["country"] == "US"
    assert extra["rdns"] == ["host-192-0-2-1.example.net"]
    assert extra["domains"] == ["agent-1.example.com"]
    assert extra["upstream_sources"] == ["ctiurl"]
    assert extra["source_url"] == "https://www.offensive.agency/host/192.0.2.1"


def test_probable_row_level_and_confidence(tmp_path: Path):
    s = _build(tmp_path)
    s.rebuild()
    recs = s.query("192.0.2.2")
    assert len(recs) == 1
    r = recs[0]
    assert r["confidence"] == 50              # Q24:probable 档上游 STIX 实测
    assert r["extra"]["level"] == "probable"
    # 按行可靠度 Q8:probable 行 0.55;源声明 per_row_reliability = True
    # (#1349 Q15),融合侧以行内值为准,不被整源表值 0.70 盖。
    assert r["reliability"] == 0.55
    from ipdb._merge import effective_reliability
    assert effective_reliability("offensive_agency", payload_r=r["reliability"],
                                 attr_r=OffensiveAgencySource.reliability,
                                 per_row=OffensiveAgencySource.per_row_reliability) == 0.55


def test_multi_agent_row_two_evidences(tmp_path: Path):
    s = _build(tmp_path)
    assert s.rebuild() == V4_KEYS             # 返回键数,不是证据数
    recs = s.query("198.51.100.7")
    assert len(recs) == 2
    by_cat = {r["native_categories"][0]: r for r in recs}
    assert set(by_cat) == {"CyberStrikeAI", "HexStrike AI"}
    assert by_cat["CyberStrikeAI"]["extra"]["level"] == "confirmed"
    assert by_cat["HexStrike AI"]["extra"]["level"] == "probable"
    assert by_cat["CyberStrikeAI"]["reliability"] == 0.70
    assert by_cat["HexStrike AI"]["reliability"] == 0.55


def test_domains_scoped_to_agent_slug(tmp_path: Path):
    # 合成:同址两行智能体,domains[].agents 只含其中一个 slug
    row = json.loads(R_ARTEX)
    row["agents"].append({"slug": "hexstrike", "name": "HexStrike AI",
                          "level": "confirmed", "ports": [443],
                          "families": ["operator"]})
    row["domains"].append({"name": "hexstrike.example.com",
                           "agents": {"hexstrike": "confirmed"}})
    s = _build(tmp_path)
    _write_feed(tmp_path, KEEP_ROWS + [json.dumps(row)])
    s = OffensiveAgencySource(data_dir=tmp_path)
    s.rebuild()
    recs = s.query("192.0.2.1")
    by_cat = {r["native_categories"][0]: r for r in recs}
    assert by_cat["ARTEX"]["extra"]["domains"] == ["agent-1.example.com"]
    assert by_cat["HexStrike AI"]["extra"]["domains"] == ["hexstrike.example.com"]


def test_cohosted_c2_extra(tmp_path: Path):
    s = _build(tmp_path)
    s.rebuild()
    r = s.query("203.0.113.9")[0]
    assert r["extra"]["cohosted_c2"] == ["Vshell"]
    assert r["extra"]["cohosting_classes"] == ["C2"]


def test_null_network_and_absent_keys(tmp_path: Path):
    s = _build(tmp_path)
    s.rebuild()
    r = s.query("203.0.113.119")[0]
    assert "asn" not in r["extra"]
    assert "as_org" not in r["extra"]
    assert "rdns" not in r["extra"]
    assert "domains" not in r["extra"]
    assert "cohosted_c2" not in r["extra"]
    assert r["extra"]["country"] == "UA"      # country 非 null 照写


def test_no_malware_name_no_comment_no_std_slots(tmp_path: Path):
    s = _build(tmp_path)
    s.rebuild()
    for ip in ("192.0.2.1", "192.0.2.2", "198.51.100.7", "203.0.113.9"):
        for r in s.query(ip):
            assert "malware_name" not in r
            assert "comment" not in r
            assert "country_code" not in r
            assert "asn" not in r              # 标准槽(int 型)不写
            assert "as_name" not in r
            assert "clusters" not in r["extra"]  # Q26:簇标签像归属判断,不写


# ── 过滤(Q9)──

def test_cdn_row_dropped(tmp_path: Path, caplog):
    s = _build(tmp_path, [R_CDN])
    with caplog.at_level(logging.INFO, logger="ipdb._sources.offensive_agency"):
        assert s.rebuild() == V4_KEYS
    assert not s.query("203.0.113.201")
    assert any("cdn=1" in rec.message for rec in caplog.records)


def test_external_only_dropped_mixed_kept(tmp_path: Path, caplog):
    s = _build(tmp_path, [R_EXT_ONLY, R_V6_EXT])
    with caplog.at_level(logging.INFO, logger="ipdb._sources.offensive_agency"):
        assert s.rebuild() == V4_KEYS
    assert not s.query("203.0.113.83")
    assert not s.query("2001:db8::c401")       # v6 external-only 同律
    assert any("external_only=2" in rec.message for rec in caplog.records)
    # 混合行(ctiscan,external)照收:R_MULTI / R_C2 在 KEEP_ROWS 里
    assert s.query("198.51.100.7")


def test_inactive_row_skipped(tmp_path: Path, caplog):
    # 换一个没用过的地址:同址同内容会被基类去重,失去判别力(P1-1)
    row = json.loads(R_ARTEX)
    row["active"] = False
    row["ip"] = "198.51.100.61"
    row["links"]["html"] = "/host/198.51.100.61"
    row["links"]["self"] = "/api/v1/hosts/198.51.100.61"
    s = _build(tmp_path)
    _write_feed(tmp_path, KEEP_ROWS + [json.dumps(row)])
    s = OffensiveAgencySource(data_dir=tmp_path)
    with caplog.at_level(logging.INFO, logger="ipdb._sources.offensive_agency"):
        assert s.rebuild() == V4_KEYS          # 不出键、不牵连好行
    assert not s.query("198.51.100.61")
    assert any("inactive=1" in rec.message for rec in caplog.records)


def test_unknown_level_agent_skipped(tmp_path: Path, caplog):
    row = json.loads(R_ARTEX)
    row["agents"].append({"slug": "future-agent", "name": "Future Agent",
                          "level": "suspected", "ports": [80],
                          "families": []})     # 合成:档位不在两档内
    _write_feed(tmp_path, KEEP_ROWS + [json.dumps(row)])
    s = OffensiveAgencySource(data_dir=tmp_path)
    with caplog.at_level(logging.INFO, logger="ipdb._sources.offensive_agency"):
        assert s.rebuild() == V4_KEYS
    recs = s.query("192.0.2.1")
    assert len(recs) == 1                      # 只有 ARTEX 条目出证据
    assert any("bad_level=1" in rec.message for rec in caplog.records)


def test_unknown_slug_falls_back_with_warning(tmp_path: Path, caplog):
    # name 给非空值:显示名链是「表值 → 上游 name → slug」,表外 slug
    # 没有表值 → 用上游 name,name 缺失才落 slug(两条断言把「用 name」
    # 与「用 slug」分开钉,谁改了链序都会红)
    row = json.loads(R_ARTEX)
    row["agents"] = [{"slug": "zzz-future-agent", "name": "ZZZ Future Agent",
                      "level": "confirmed", "ports": [80], "families": []}]
    row["ip"] = "198.51.100.42"                # 合成:新 slug 行
    row["links"]["html"] = "/host/198.51.100.42"
    noname = json.loads(R_ARTEX)
    noname["agents"] = [{"slug": "yyy-future-agent", "name": "",
                         "level": "confirmed", "ports": [80], "families": []}]
    noname["ip"] = "198.51.100.43"
    noname["links"]["html"] = "/host/198.51.100.43"
    _write_feed(tmp_path, KEEP_ROWS + [json.dumps(row), json.dumps(noname)])
    s = OffensiveAgencySource(data_dir=tmp_path)
    with caplog.at_level(logging.WARNING,
                         logger="ipdb._sources.offensive_agency"):
        assert s.rebuild() == V4_KEYS + 2
    assert s.query("198.51.100.42")[0]["native_categories"] == [
        "ZZZ Future Agent"]                    # 表外 slug:显示上游 name
    assert s.query("198.51.100.43")[0]["native_categories"] == [
        "yyy-future-agent"]                    # name 缺失:回落成 slug
    assert any("zzz-future-agent" in rec.message for rec in caplog.records)


def test_known_slug_display_name_stable(tmp_path: Path):
    # §3.3 显示名稳定:上游改 name 不牵动显示,表值优先(P2-2)
    row = json.loads(R_ARTEX)
    row["agents"][0]["name"] = "Renamed By Upstream"
    _write_feed(tmp_path, [json.dumps(row)])
    s = OffensiveAgencySource(data_dir=tmp_path)
    s.rebuild()
    assert s.query("192.0.2.1")[0]["native_categories"] == ["ARTEX"]


def test_date_rules(tmp_path: Path):
    both_bad = json.loads(R_ARTEX); both_bad["ip"] = "198.51.100.51"
    both_bad["first_seen"] = "not-a-date"; both_bad["last_seen"] = "x"
    one_bad = json.loads(R_ARTEX); one_bad["ip"] = "198.51.100.52"
    one_bad["first_seen"] = "garbage"
    reversed_ = json.loads(R_ARTEX); reversed_["ip"] = "198.51.100.53"
    reversed_["first_seen"], reversed_["last_seen"] = "2026-12-17", "2026-12-01"
    base = [json.dumps(r) for r in (both_bad, one_bad, reversed_)]
    _write_feed(tmp_path, KEEP_ROWS + base)
    s = OffensiveAgencySource(data_dir=tmp_path)
    assert s.rebuild() == V4_KEYS + 2          # 两个好地址(both_bad 整行丢)
    r = s.query("198.51.100.52")[0]
    assert "first_seen" not in r               # 坏的那个不写
    assert r["last_seen"] == "2026-12-17"
    r = s.query("198.51.100.53")[0]
    assert "first_seen" not in r and "last_seen" not in r   # 首见晚于末见:都不写


def test_bad_lines_skipped_in_harvest(tmp_path: Path, caplog):
    _write_feed(tmp_path, KEEP_ROWS + [
        "",                                    # 合成:空行
        "{not json",                           # 合成:非 JSON
        json.dumps({"foo": 1}),                # 合成:非地址行(dict 但缺 ip)
        "[1, 2]",                              # 合成:JSON 数组
    ])
    s = OffensiveAgencySource(data_dir=tmp_path)
    with caplog.at_level(logging.INFO, logger="ipdb._sources.offensive_agency"):
        assert s.rebuild() == V4_KEYS
    # "{not json" 与 "[1, 2]" 各计一条 bad_line,{"foo": 1} 缺 ip 计 bad_ip
    assert any("bad_line=2" in rec.message and "bad_ip=1" in rec.message
               for rec in caplog.records)


# ── IPv6 ──

def test_ipv6_rows(tmp_path: Path):
    s = _build(tmp_path)
    assert s.rebuild() == V4_KEYS              # v4 键数,不含 v6
    assert s._count6 == V6_KEYS
    recs = s.query("2001:db8::190c")
    assert len(recs) == 1
    assert recs[0]["native_categories"] == ["ARTEX"]
    assert recs[0]["extra"]["network_kind"] == "cloud"
    assert s.query("2001:db8::1")[0]["native_categories"] == ["BugTraceAI"]


# ── validate_content ──

def _small_thresholds(s: OffensiveAgencySource) -> OffensiveAgencySource:
    s.MIN_ROWS = 1
    s.MAX_ROWS = 50
    return s


def _valid_body() -> str:
    return "".join(l + "\n" for l in KEEP_ROWS)


def test_validate_accepts_valid_body(tmp_path: Path):
    s = _small_thresholds(OffensiveAgencySource(data_dir=tmp_path))
    assert s.validate_content(_valid_body().splitlines()) is None


def test_validate_blank_and_html_use_base_messages(tmp_path: Path):
    """基类两条文案保留:空白体 / HTML 错误页先走 super() 再自判。"""
    s = _small_thresholds(OffensiveAgencySource(data_dir=tmp_path))
    assert s.validate_content([]) == "Empty response"
    assert s.validate_content("<html><body>err</body></html>".splitlines()) == "HTML error page"


def test_validate_rejects_no_valid_row(tmp_path: Path):
    s = _small_thresholds(OffensiveAgencySource(data_dir=tmp_path))
    reason = s.validate_content('{"foo": 1}\n'.splitlines())
    assert reason is not None and "offensive_agency" in reason


def test_validate_rejects_bad_line_midstream(tmp_path: Path):
    s = _small_thresholds(OffensiveAgencySource(data_dir=tmp_path))
    body = _valid_body() + "not-json\n" + _valid_body()
    reason = s.validate_content(body.splitlines())
    assert reason is not None and "line 8" in reason and "JSON" in reason


def test_validate_missing_required_key(tmp_path: Path):
    s = _small_thresholds(OffensiveAgencySource(data_dir=tmp_path))
    body = _valid_body() + '{"ip": "192.0.2.9"}\n'
    reason = s.validate_content(body.splitlines())
    assert reason is not None and "required key" in reason


def test_validate_row_floor_ceiling_shrink(tmp_path: Path):
    s = _small_thresholds(OffensiveAgencySource(data_dir=tmp_path))
    body = _valid_body()
    s.MIN_ROWS = 100
    assert "below the floor" in s.validate_content(body.splitlines())
    s.MIN_ROWS, s.MAX_ROWS = 1, 3
    assert "above the ceiling" in s.validate_content(body.splitlines())
    # 缩水守卫:盘上有 7 行旧文件,新文件 3 行,3×2 < 7 → 拒收
    _write_feed(tmp_path, KEEP_ROWS)
    s.MAX_ROWS = 50
    assert "shrink guard" in s.validate_content(
        ("".join(l + "\n" for l in KEEP_ROWS[:3])).splitlines())
    # 边界:新行数 × 2 == 旧行数 → 放行(守卫是严格小于才拒)
    assert s.validate_content(
        ("".join(l + "\n" for l in KEEP_ROWS[:4])).splitlines()) is None


def test_validate_date_tolerance(tmp_path: Path):
    s = _small_thresholds(OffensiveAgencySource(data_dir=tmp_path))
    today = _dt.datetime.now(_dt.timezone.utc).date()
    ok = json.loads(R_ARTEX); ok["first_seen"] = str(today + _dt.timedelta(days=1))
    ok["last_seen"] = str(today + _dt.timedelta(days=1))     # 明天:收(余量 1 天)
    bad = json.loads(R_ARTEX); bad["first_seen"] = str(today + _dt.timedelta(days=2))
    bad["last_seen"] = str(today + _dt.timedelta(days=2))    # 后天:拒
    body = "".join(json.dumps(r) + "\n" for r in (ok, bad))
    assert "future first_seen" in s.validate_content(body.splitlines())
    body_ok = json.dumps(ok) + "\n"
    assert s.validate_content(body_ok.splitlines()) is None


# ── 下载守卫(公开缝;patch ipdb._source_base.download_file)──

def _fake_download(body: bytes):
    """仿 download_file:先落 scratch、过守卫、再原子落地;守卫拒收 =
    旧文件不动、scratch 清掉(与 _sources._download.download_file 契约同)。"""

    def fake(url, dest, token=None, timeout=None, headers=None, validate=None):
        if token is not None and token.is_cancelled():
            raise CancelledError("cancelled")
        scratch = Path(str(dest) + ".scratch")
        scratch.write_bytes(body)
        try:
            if validate is not None:
                validate(scratch)
        except BaseException:
            scratch.unlink(missing_ok=True)
            raise
        scratch.unlink(missing_ok=True)
        Path(dest).write_bytes(body)

    return fake


def test_download_accepts_valid_body(tmp_path: Path):
    src = _small_thresholds(OffensiveAgencySource(data_dir=tmp_path))
    body = _valid_body().encode()
    with patch("ipdb._source_base.download_file", new=_fake_download(body)):
        src.download()
    assert (tmp_path / "offensive_agency.ndjson").read_bytes() == body
    assert not list(tmp_path.glob("*.scratch"))    # scratch 不残留


def test_download_rejects_garbage_keeps_old(tmp_path: Path):
    src = _small_thresholds(OffensiveAgencySource(data_dir=tmp_path))
    dest = tmp_path / "offensive_agency.ndjson"
    dest.write_bytes(b"old-bytes\n")
    with patch("ipdb._source_base.download_file",
               new=_fake_download(b"{not json\n")):
        with pytest.raises(RuntimeError, match="offensive_agency"):
            src.download()
    assert dest.read_bytes() == b"old-bytes\n"     # 旧文件字节不动
    assert not list(tmp_path.glob("*.scratch"))


def test_download_cancel_propagates(tmp_path: Path):
    src = _small_thresholds(OffensiveAgencySource(data_dir=tmp_path))
    token = CancelToken(); token.cancel()
    with patch("ipdb._source_base.download_file",
               new=_fake_download(_valid_body().encode())):
        with pytest.raises(CancelledError):
            src.download(token=token)
    assert not (tmp_path / "offensive_agency.ndjson").exists()


# ── 重建集成 ──

def test_rebuild_health_and_reload(tmp_path: Path):
    s = _build(tmp_path)
    assert s.rebuild() == V4_KEYS
    assert s.health().record_count == V4_KEYS
    s2 = OffensiveAgencySource(data_dir=tmp_path)
    assert s2.load() == V4_KEYS
    assert len(s2.query("192.0.2.2")) == 1
    assert len(s2.query("2001:db8::190c")) == 1


def test_infra_noise_filter_excludes_curated(tmp_path: Path, monkeypatch, caplog):
    monkeypatch.setenv(ENV_SWITCH, "1")
    row = json.loads(R_ARTEX); row["ip"] = "8.8.8.8"    # 合成:curated 名单地址
    row["links"]["html"] = "/host/8.8.8.8"
    _write_feed(tmp_path, KEEP_ROWS + [json.dumps(row)])
    s = OffensiveAgencySource(data_dir=tmp_path)
    with caplog.at_level(logging.INFO, logger="ipdb._sources._infra_filter"):
        assert s.rebuild() == V4_KEYS          # curated 地址被挡在库外
    assert not s.query("8.8.8.8")
    # §6 第 29 条:排除有日志留痕(计数 + 条目明文)
    assert any("excluded 1 curated-infra entries" in rec.message
               and "8.8.8.8" in rec.message for rec in caplog.records)


# ── 清单 ──

def test_agent_names_cover_snapshot():
    # 快照 33 个是 2026-12-18 外部样本;新增两个是 2026-12-20 生产
    # 日志出现的新 slug(#1565),显示名已对上游 feed 核实一致。
    assert SNAPSHOT_SLUGS <= set(AGENT_NAMES)
    assert {"heimdall", "neurosploit"} <= set(AGENT_NAMES)
    assert AGENT_NAMES["artex"] == "ARTEX"
    assert AGENT_NAMES["heimdall"] == "Heimdall"
    assert AGENT_NAMES["neurosploit"] == "NeuroSploit"


def test_new_slug_display_overrides_upstream_name():
    # §3.3 显示名稳定:表值优先,入表即覆盖上游 name(评审 P1-1:入库面
    # 不是「上游 name 优先」)。钉住两个新 slug 的这一语义。
    assert AGENT_NAMES.get("heimdall") == "Heimdall"
    assert AGENT_NAMES.get("neurosploit") == "NeuroSploit"
    display_heimdall = AGENT_NAMES.get("heimdall") or "Renamed By Upstream"
    display_neuro = AGENT_NAMES.get("neurosploit") or "Renamed By Upstream"
    assert display_heimdall == "Heimdall"
    assert display_neuro == "NeuroSploit"


def test_artex_known_infra_domain_recorded():
    """Q14:ARTEX 项带已知基础设施域名 artex.lol 的出处记录(只是记录,
    不参与判定;出处 Proofpoint ET OPEN sid 2072912/2072913,2026-12-07)。"""
    import inspect
    from ipdb._sources import offensive_agency as mod
    src_text = inspect.getsource(mod)
    assert "artex.lol" in src_text


def test_shrink_guard_no_full_read_of_old_file(tmp_path: Path):
    """#1870:缩水守卫数旧文件行数逐行数,不再把旧文件整读进内存
    (codelake_hashes #1821 同类先例)。旧文件垫到 10 MB 级,tracemalloc
    峰值必须远小于文件体积——旧实现的 read_text().splitlines() 峰值 ≥
    文件体积的 2 倍。守卫口径不变:同样触发拒收。"""
    import tracemalloc

    s = _small_thresholds(OffensiveAgencySource(data_dir=tmp_path))
    pad = "x" * 41                            # 旧文件只需非空行可数,不需可解析
    old_path = tmp_path / "offensive_agency.ndjson"
    with open(old_path, "w", encoding="ascii") as f:
        for _ in range(250_000):
            f.write(pad + "\n")
    assert old_path.stat().st_size > 8 * 1024 * 1024   # 前置:体积够大

    body = "".join(l + "\n" for l in KEEP_ROWS[:3])
    tracemalloc.start()
    reason = s.validate_content(body.splitlines())
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    assert reason is not None and "shrink guard" in reason   # 口径不变
    assert peak < 4 * 1024 * 1024   # 旧实现整读 ≥ 16 MB(文件 + splitlines 列表)
