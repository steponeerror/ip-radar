"""ARTEX IOC Feed (#1458) — CSV 十二列,IP 行与键行一段映射。

覆盖:计数(IP 库 + 键库)、query / query_key 逐字段、该丢的丢(原因串
可对账)、monitor 档 verdict=suspicious、hash-algo-mismatch、notes 带
逗号引号不被切坏、无 extra.native_type、last_seen 空不填。
"""

import ipaddress
import random
from pathlib import Path

import pytest

from ipdb._evidence import Evidence
from ipdb._sources._lmdb import count_path
from ipdb._sources.artex_ioc_feed import (ARTEX_CATEGORY_MAP,
                                          _LLM_RESELLER_CATEGORY,
                                          _MONITOR_SKIP_CATEGORIES,
                                          ArtexIocFeedSource)
from ipdb._strkeys import rebuild_with_keys

_HEADER = (
    "indicator,type,tier,category,ports,last_seen,slash24,"
    "announced_prefix,asn,as_name,source,notes\n"
)

_FIXTURE = _HEADER + (
    # notes 带逗号与引号:DictReader 才不被切坏(任务书点名)
    '203.0.113.9,ipv4,block,artex-infrastructure,443,2026-12-18,1,'
    '203.0.113.0/24,64512,Bad AS,Internet scan,'
    '"operator console, ""A"" attacker infra"\n'
    '198.51.100.20,ipv4,monitor,artex-console,8443,2026-12-17,1,,64512,'
    'Bad AS,Internet scan,console\n'
    # monitor 四类不收(出版方 notes 自己说别封)
    '198.51.100.30,ipv4,monitor,cloud-shared,,,,,,Internet scan,'
    '"reassignment likely"\n'
    '198.51.100.60,ipv4,monitor,historical,,,,,,Internet scan,historical\n'
    # IPv6 单地址照收(事实包说「池现无 IPv6 面」不准,wave2-questions #28)
    '2001:db8::1,ipv6,block,artex-infrastructure,,,,,64512,Bad AS,'
    'Internet scan,v6 infra\n'
    'evil.example.com,domain,block,c2,,2026-12-15,,,,,Partner threat intel,'
    'c2 domain\n'
    # 域名主机的 url 行:出网址键 + 域名键,共用证据
    'http://payload.example.com/payload.exe,url,block,payload,,'
    '2026-12-15,,,,,Partner threat intel,"serves payload, stage 2"\n'
    # IP 字面量主机的 url 行:只出网址键(不拆 IP 产 IP 行——该 IP 本在
    # ipv4 行里)
    'http://203.0.113.9/x.exe,url,block,payload-host,,2026-12-15,,,,,'
    'Internet scan,ip-host url\n'
    f"{'a' * 64},sha256,block,malware,,2026-12-15,,,,,Partner threat intel,\n"
    f"{'b' * 32},md5,block,malware,,2026-12-15,,,,,Partner threat intel,\n"
    # 声明 md5、值 32 位(md5 是 32 hex)→ 收;下一行声明 md5、值 64 位 →
    # hash-algo-mismatch 丢
    f"{'c' * 64},md5,block,malware,,2026-12-15,,,,,Partner threat intel,\n"
    # /24 段不收(宁少算:一段 256 个地址全判恶意与「一台主机一个观测」不符)
    '203.0.114.0/24,cidr,block_ranges,abuse-segment,,,,,,,Internet scan,\n'
    # 受害主机段不收
    '198.51.100.40,ipv4,compromised,victim-compromised-registry,,,,,,'
    'Internet scan,victim\n'
    # 域名只取 block 档
    'monitor.example.com,domain,monitor,c2,,,,,,,Internet scan,\n'
    # attacker-vps:brute-force(所有者 2026-12-20 裁 #1458 9.3)/ monitor 档
    '198.51.100.50,ipv4,monitor,attacker-vps,,,,,,,Internet scan,'
    '"stolen credentials + wide probing/spraying"\n'
    # llm-reseller:排除(共享服务端点,所有者 2026-12-20 裁 #1458 9.8)
    'xcai.pro,domain,block,llm-reseller,,,,,,,Partner threat intel,'
    'llm api reseller\n'
    # 短行(缺列)跳过不抛
    '203.0.113.7,ipv4,block,artex-c2\n'
    # last_seen 为空:不填(衰减跳过)
    '198.51.100.70,ipv4,block,artex-host,,,,,64512,Bad AS,Internet scan,\n'
)

def test_sampling_pool_iff_ingest_accepts(tmp_path):
    """两侧对钉(#1536 评审 P1-1):真源类跑 _FIXTURE,每个 ipv4 行
    「在采样池里」当且仅当「_select(row) 判收(丢弃原因为 None)」——
    考题只取会入库的档。声明 = tier:compromised + category:monitor 不收
    五类 + llm-reseller;_select 还有三种丢弃原因不在声明里(见
    artex_ioc_feed exclude_rows 注):type:cidr(网段形状,cidr_rows=False
    挡)、tier 空/其他档、category-unmapped(开集,枚举不尽)——夹具的
    ipv4 行恰好不含这三类,故本钉在夹具上两侧全等。"""
    import csv as _csv

    from ipdb._eval.corpus import _csv_indicator_cells

    src = ArtexIocFeedSource(data_dir=tmp_path)
    cells = _csv_indicator_cells(
        _FIXTURE,
        indicator_columns=src.indicator_columns,
        exclude_rows=src.exclude_rows,
        stats={})
    assert cells is not None
    pool = set(cells)
    for row in _csv.DictReader(_FIXTURE.splitlines()):
        if (row.get("type") or "").strip() != "ipv4":
            continue
        ind = (row.get("indicator") or "").strip()
        assert (ind in pool) == (src._select(row)[2] is None), ind


# (夹具行 indicator, 期望 _select 返回的丢弃原因串;None = 收)
_DROPS = [
    ("198.51.100.30", "category:cloud-shared"),
    ("198.51.100.60", "category:historical"),
    ("203.0.114.0/24", "type:cidr"),
    ("198.51.100.40", "tier:compromised"),
    ("monitor.example.com", "tier:monitor"),
    ("xcai.pro", "shared-service:llm-reseller"),
]

_FILENAME = "artex_ioc_feed.csv"


def _build(tmp_path: Path):
    (tmp_path / _FILENAME).write_text(_FIXTURE)
    src = ArtexIocFeedSource(data_dir=tmp_path)
    ip_rows = rebuild_with_keys(src)
    key_rows = int(count_path(src.keys_base).read_text())
    return src, ip_rows, key_rows


def test_rebuild_with_keys_counts(tmp_path):
    """IP 库 v4 键 4 个(block 2 + monitor 2,`198.51.100.50` 那行是 monitor
    档,v6 键单族另计,故 rebuild 返回 4)、键库 6 条(domain 1 + url 2 行出
    3 键 + sha256 1 + md5 1;IP 主机 url 行只出网址键)。"""
    _, ip_rows, key_rows = _build(tmp_path)
    assert ip_rows == 4
    assert key_rows == 6


def test_ip_row_query_and_verdict(tmp_path):
    """block 档 malicious、monitor 档 suspicious;attacker-vps →
    brute-force(所有者 2026-12-20 裁 #1458 9.3)。"""
    src, _, _ = _build(tmp_path)
    rec = src.query("203.0.113.9")[0]
    # artex-infrastructure(所有者 2026-12-20 裁 #1458 9.1:不扩词条):
    # 是运营者基础设施,挂 blacklist,不占 offensive-ai-agent 词条
    assert rec["classification_type"] == "blacklist"
    assert rec["verdict"] == "malicious"
    assert rec["native_categories"] == ["artex-infrastructure"]
    # notes 的逗号与引号原样存活(DictReader,不按逗号切)
    assert rec["extra"]["notes"] == 'operator console, "A" attacker infra'
    assert "native_type" not in rec["extra"]
    mon = src.query("198.51.100.20")[0]
    assert mon["verdict"] == "suspicious"
    # artex-console 是暴露的控制台实例:保留 offensive-ai-agent 词条契约,
    # 打 exposed-instance 标签(threatfox 同款;所有者 2026-12-20 裁 #1458 9.2)
    assert mon["classification_type"] == "offensive-ai-agent"
    assert mon["tags"] == ["exposed-instance"]
    assert mon["native_categories"] == ["artex-console"]
    vps = src.query("198.51.100.50")[0]
    assert vps["classification_type"] == "brute-force"
    assert vps["verdict"] == "suspicious"
    assert src.query("2001:db8::1")[0]["classification_type"] == \
        "blacklist"


def test_artex_category_map_pins():
    """映射表逐值钉(评审回修 2026-12-20 主会话裁 P1-2:四个基础设施类挂
    blacklist,只有 artex-console 保留 offensive-ai-agent)。"""
    assert ARTEX_CATEGORY_MAP == {
        "artex-infrastructure": "blacklist",
        "artex-console": "offensive-ai-agent",
        "artex-host": "blacklist",
        "artex-operator-service": "blacklist",
        "artex-image-registry": "blacklist",
        "artex-c2": "c2-server",
        "c2": "c2-server",
        "payload-host": "malware-distribution",
        "payload": "malware-distribution",
        "artex-payload-url": "malware-distribution",
        "malware": "malware",
        "backdoored-binary": "malware",
        "proxy": "proxy",
        "scanner": "scanner",
        "attacker-vps": "brute-force",
        "lure": "blacklist",
    }


def test_ip_row_evidence_pinned(tmp_path):
    """IP 行证据逐字段钉死:last_seen「末见」只写 last_seen(#523 契约,
    reportedip 先例);extra 键序 tier, source, notes, ports, asn, as_name,
    announced_prefix;slash24 不进。"""
    src, _, _ = _build(tmp_path)
    ev = src.query("203.0.113.9")[0]
    assert "first_seen" not in ev
    assert ev["last_seen"] == "2026-12-18"
    assert list(ev["extra"]) == ["tier", "source", "notes", "ports", "asn",
                                 "as_name", "announced_prefix"]
    assert ev["extra"]["tier"] == "block"
    assert ev["extra"]["announced_prefix"] == "203.0.113.0/24"


def test_empty_last_seen_skipped(tmp_path):
    """last_seen 空的行:不填(衰减跳过)。"""
    src, _, _ = _build(tmp_path)
    rec = src.query("198.51.100.70")[0]
    assert "last_seen" not in rec


def test_query_key_domain_and_url_and_hash(tmp_path):
    """query_key 逐字段:域名键、网址键(域名主机行出两个键共用证据)、
    IP 主机行只出网址键、哈希键带算法前缀。"""
    src, _, _ = _build(tmp_path)
    rows = src.query_key("evil.example.com")
    assert len(rows) == 1
    ev = rows[0]
    assert ev["classification_type"] == "c2-server"
    assert ev["verdict"] == "malicious"
    assert ev["native_categories"] == ["c2"]
    assert ev["extra"]["tier"] == "block"

    url_rows = src.query_key("http://payload.example.com/payload.exe")
    assert len(url_rows) == 1
    d_rows = src.query_key("payload.example.com")
    assert len(d_rows) == 1
    assert d_rows[0]["extra"]["notes"] == "serves payload, stage 2"

    # IP 字面量主机:只出网址键,不拆 IP 产 IP 行
    assert len(src.query_key("http://203.0.113.9/x.exe")) == 1

    assert len(src.query_key(f"sha256:{'a' * 64}")) == 1
    assert len(src.query_key(f"md5:{'b' * 32}")) == 1


def test_url_ip_host_yields_no_ip_rows(tmp_path):
    """IP 字面量主机网址行不拆出 IP 行(该 IP 本就在 ipv4 行里)。harvest
    产 5 行(v4 4 + v6 1);rebuild 返回值是 v4 单族键数,单独钉。"""
    src, ip_rows, _ = _build(tmp_path)
    ips = [ip for ip, _ev in src.harvest()]
    assert len(ips) == 5
    assert ip_rows == 4
    for ip in ips:
        ipaddress.ip_address(ip)      # 非 IP 形串在此抛 ValueError


def test_hash_algo_mismatch_dropped(tmp_path):
    """声明 md5、值 64 位 → normalize_hash 按长度判 sha256,前缀不符丢弃
    (评审 P2-1:真断言被拒键;阳性对照保证单独红,变异②不靠计数测试兜)。"""
    src, _, _ = _build(tmp_path)
    # 被拒的那行:声明 md5、值 64 位,规范键按长度是 sha256:c*64
    assert src.query_key(f"sha256:{'c' * 64}") == []
    # 阳性对照:同算法前缀的正常行收下
    assert len(src.query_key(f"sha256:{'a' * 64}")) == 1


@pytest.mark.parametrize("indicator,reason", _DROPS)
def test_dropped_rows_reason_strings(tmp_path, indicator, reason):
    """该丢的都丢,原因串可对账(任务书 §11:计数进汇总日志)。"""
    import csv as _csv
    src = ArtexIocFeedSource(data_dir=tmp_path)
    row = next(r for r in _csv.DictReader(_FIXTURE.splitlines())
               if r["indicator"] == indicator)
    assert src._select(row)[2] == reason


def test_short_row_skipped_not_fatal(tmp_path):
    """短行计数跳过,不抛(收集证据索引先于 IP 重建,一抛整轮跟着失败)。"""
    _, ip_rows, key_rows = _build(tmp_path)
    assert ip_rows == 4 and key_rows == 6   # 短行不在任何一侧


def test_validate_content_guards(tmp_path):
    """空体 / 缺表头 / 全无可解析行拒;表头齐 + 一行可解析过。"""
    src = ArtexIocFeedSource(data_dir=tmp_path)
    assert src.validate_content([]) is not None
    assert src.validate_content((_HEADER + "garbage,g1,g2\n").splitlines()) is not None
    assert src.validate_content(
        "wrong,header,here,and,more,cols,go,here,ok,ok,ok,ok\n"
        "203.0.113.9,ipv4,block,artex-c2\n".splitlines()) is not None
    assert src.validate_content(_FIXTURE.splitlines()) is None


def test_validate_content_shrink_guard(tmp_path):
    """缩水守卫(评审 P3-5;offensive_agency / ransomware_live 先例):
    盘上旧文件 6 数据行,新文件 2 行(2×2 < 6)拒收;3 行(3×2 == 6,
    严格小于才拒)放行;无旧文件时同样的 2 行照收。"""
    src = ArtexIocFeedSource(data_dir=tmp_path)
    old_rows = "".join(
        f"203.0.113.{i},ipv4,block,artex-c2\n" for i in range(20, 26))
    new_rows = "".join(
        f"203.0.113.{i},ipv4,block,artex-c2\n" for i in range(30, 32))
    assert src.validate_content((_HEADER + new_rows).splitlines()) is None   # 无旧文件
    (tmp_path / _FILENAME).write_text(_HEADER + old_rows)
    reason = src.validate_content((_HEADER + new_rows).splitlines())
    assert reason is not None and "shrink guard" in reason
    boundary = "".join(
        f"203.0.113.{i},ipv4,block,artex-c2\n" for i in range(40, 43))
    assert src.validate_content((_HEADER + boundary).splitlines()) is None


def test_exclude_rows_declaration_compromised_not_sampled(tmp_path):
    """#1536(评审 P1-1 补 category 列):exclude_rows 声明钉住 ——
    tier=compromised 行(受害主机段)与 category 不收档(monitor 五类 +
    llm-reseller,_select 不看 tier 就丢,语义等价)评估采样面同 harvest
    口径不采;block 档照采;声明形状 = tier compromised + category 六值。
    端到端用真源类跑 sample_source_ips。"""
    from ipdb._eval.corpus import sample_source_ips
    (tmp_path / _FILENAME).write_text(_HEADER + (
        "203.0.113.9,ipv4,block,artex-c2\n"
        "198.51.100.20,ipv4,compromised,artex-victim\n"
        "198.51.100.30,ipv4,monitor,cloud-shared\n"
        "198.51.100.40,ipv4,block,llm-reseller\n"))
    src = ArtexIocFeedSource(data_dir=tmp_path)
    assert src.exclude_rows == {
        "tier": frozenset({"compromised"}),
        "category": _MONITOR_SKIP_CATEGORIES | {_LLM_RESELLER_CATEGORY},
    }
    got = set()
    for i in range(20):                       # 采样器带洗牌,多抽几轮钉死
        got |= set(sample_source_ips(src, n=10, rng=random.Random(i),
                                     parser_face=False))
    assert got == {"203.0.113.9"}             # 不入库档永不进考题


def test_validate_content_shrink_guard_no_full_read(tmp_path):
    """#1870:缩水守卫数旧文件行数逐行数,不再把旧文件整读进内存
    (codelake_hashes #1821 同类先例)。旧文件垫到 10 MB 级,tracemalloc
    峰值必须远小于文件体积——旧实现的 read_text().splitlines() 峰值 ≥
    文件体积的 2 倍。守卫口径不变:同样触发拒收。"""
    import tracemalloc

    src = ArtexIocFeedSource(data_dir=tmp_path)
    pad = "x" * 41                            # 旧文件只需非空行可数,不需可解析
    old_lines = "".join(pad + "\n" for _ in range(250_000))
    old_path = tmp_path / _FILENAME
    old_path.write_text(_HEADER + old_lines, encoding="ascii")
    assert old_path.stat().st_size > 8 * 1024 * 1024   # 前置:体积够大

    new_rows = "203.0.113.30,ipv4,block,artex-c2\n"
    tracemalloc.start()
    reason = src.validate_content((_HEADER + new_rows).splitlines())
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    assert reason is not None and "shrink guard" in reason   # 口径不变
    assert peak < 4 * 1024 * 1024   # 旧实现整读 ≥ 16 MB(文件 + splitlines 列表)
