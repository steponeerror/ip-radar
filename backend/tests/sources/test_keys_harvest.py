"""B2b(#982,#678 切法一)— 三个源把域名 / URL / 哈希行捡回键库。

端到端表驱动:小夹具 → rebuild_with_keys → IP 库 / 键库计数、query_key
证据字段、Registry.lookup_key 聚合;三个源的 harvest() 仍不产任何非 IP
行(IP 路径字节不变由独立对拍脚本证,本文件钉行为面)。
"""
import csv
import ipaddress
import logging
from pathlib import Path

import pytest

from ipdb._registry import Registry
from ipdb._sources._lmdb import count_path
from ipdb._sources.threatfox import ThreatFoxSource
from ipdb._sources.tweetfeed import TweetFeedSource
from ipdb._sources.urlhaus import URLhausSource
from ipdb._strkeys import rebuild_with_keys

# ── 夹具(≤10 数据行,覆盖:IP 行、域名行、URL 行、哈希行、该拒的行)──

_TF_HEADER = "\n".join(f"# header line {i}" for i in range(9)) + "\n"
_THREATFOX = _TF_HEADER + (
    # 行 1–2 为 15 列(列齐);行 3 起为 13 列——占位 c10/c11/c13/c14 落在
    # last_seen(8)/confidence(9)/c11(11)/tags(12)槽:confidence 槽非
    # 整数 → 退 50(P2-6 评审:注释列数如实,不装列齐)
    # 列序:first_seen,ioc_id,ioc_value,ioc_type,threat_type,fk_malware,
    #        malware_alias,malware_printable,last_seen,confidence,c10,c11,tags,c13,c14
    "2026-12-01 00:00:00,uuid-1,203.0.113.9:443,ip:port,botnet_cc,win.vidar,,"
    "Evil Vidar,2026-12-02 00:00:00,80,c10,c11,tag1,c13,c14\n"
    "2026-12-01 00:00:00,uuid-2,evil.example.com,domain,botnet_cc,win.vidar,,"
    "Evil Domain,2026-12-02 00:00:00,50,c10,c11,,c13,c14\n"
    "2026-12-01 00:00:00,uuid-3,http://evil.example.com/payload.exe,url,"
    "payload_delivery,win.vidar,,,c10,c11,,c13,c14\n"
    f"2026-12-01 00:00:00,uuid-4,{'a' * 64},hash,payload,win.vidar,,,c10,c11,,c13,c14\n"
    # 该拒的行:非 http(s) URL;下划线域名;声明 sha256、值 32 位
    "2026-12-01 00:00:00,uuid-5,ftp://evil.example.com/x,url,payload_delivery,"
    "win.vidar,,,c10,c11,,c13,c14\n"
    "2026-12-01 00:00:00,uuid-6,bad_host.example.com,domain,botnet_cc,win.vidar,"
    ",,c10,c11,,c13,c14\n"
    # 声明算法型(镜像实测 ioc_type 是 <algo>_hash):md5_hash 收;
    # sha256_hash 声明与长度不符拒(任务书补充,2026-12-08 主会话裁)
    f"2026-12-01 00:00:00,uuid-7,{'b' * 32},md5_hash,payload,win.vidar,,,c10,c11,,c13,c14\n"
    f"2026-12-01 00:00:00,uuid-8,{'c' * 32},sha256_hash,payload,win.vidar,,,c10,c11,,c13,c14\n"
)

_TWEETFEED = (
    "2025-07-31 00:00:11,a,ip,203.0.113.55,#phishing,https://x.com/1\n"
    "2025-07-31 00:00:12,b,domain,evil.example.com,#c2,https://x.com/2\n"
    "2025-07-31 00:00:13,c,url,http://evil.example.com/a,#malware,https://x.com/3\n"
    f"2025-07-31 00:00:14,d,md5,{'b' * 32},#botnet,https://x.com/4\n"
    # 该拒:声明 sha256、值 32 位(md5 长度)——宁少算;下划线域名
    f"2025-07-31 00:00:15,e,sha256,{'c' * 32},#botnet,https://x.com/5\n"
    "2025-07-31 00:00:16,f,domain,bad_host.example.com,#c2,https://x.com/6\n"
)

_URLHAUS = (
    "# id,dateadded,url,url_status,last_online,threat,tags,urlhaus_link,reporter\n"
    "100,2026-12-01 00:00:00,http://203.0.113.9/x.exe,online,"
    "2026-12-02 00:00:00,malware_download,mirai,http://urlhaus.example/100,rep1\n"
    "101,2026-12-01 00:00:01,http://evil.example.com/a.exe,online,"
    "2026-12-02 00:00:00,credential_phishing,elf,http://urlhaus.example/101,rep2\n"
    # 该拒:非 http(s);下划线域名主机(URL 键、域名键都不收)
    "102,2026-12-01 00:00:02,ftp://evil.example.com/b.exe,online,"
    "2026-12-02 00:00:00,credential_phishing,,http://urlhaus.example/102,rep3\n"
    "103,2026-12-01 00:00:03,http://bad_host.example.com/c.exe,online,"
    "2026-12-02 00:00:00,credential_phishing,,http://urlhaus.example/103,rep4\n"
)

# (源类, 数据文件名, 夹具, IP 库行数, 键库行数)
_COUNT_CASES = [
    (ThreatFoxSource, "threatfox.csv", _THREATFOX, 1, 4),   # domain+url+hash+md5_hash
    (TweetFeedSource, "tweetfeed.csv", _TWEETFEED, 1, 3),   # domain+url+md5
    (URLhausSource, "urlhaus.csv", _URLHAUS, 1, 3),         # 2×url + 1×domain
    #        (P2-1 评审:域名键只在 URL 键被收下时派生——行 101 收 URL+域
    #         名;行 102 ftp 的 URL 被拒,不再派生域名键;行 103 的 URL 因
    #         主机下划线被拒,不产任何键)
]


def _build(tmp_path: Path, cls, filename: str, fixture: str):
    (tmp_path / filename).write_text(fixture)
    src = cls(data_dir=tmp_path)
    ip_rows = rebuild_with_keys(src)
    key_rows = int(count_path(src.keys_base).read_text())
    return src, ip_rows, key_rows


@pytest.mark.parametrize("cls,filename,fixture,ip_n,key_n", _COUNT_CASES)
def test_rebuild_with_keys_counts(tmp_path, cls, filename, fixture, ip_n, key_n):
    """IP 库 .count 与键库 .count = 夹具里各自的行数。"""
    _, ip_rows, key_rows = _build(tmp_path, cls, filename, fixture)
    assert ip_rows == ip_n
    assert key_rows == key_n


@pytest.mark.parametrize(
    "cls,filename,fixture,key,expect,n_expect",
    [
        (ThreatFoxSource, "threatfox.csv", _THREATFOX, "evil.example.com",
         {"classification_type": "c2-server", "malware_name": "win.vidar",
          "first_seen": "2026-12-01 00:00:00",
          "extra": {"malware_printable": "Evil Domain",
                    "threatfox_ioc": "uuid-2"}}, 1),
        (ThreatFoxSource, "threatfox.csv", _THREATFOX,
         "http://evil.example.com/payload.exe",
         {"classification_type": "malware-distribution"}, 1),
        (ThreatFoxSource, "threatfox.csv", _THREATFOX, f"sha256:{'a' * 64}",
         {"classification_type": "malware"}, 1),
        (ThreatFoxSource, "threatfox.csv", _THREATFOX, f"md5:{'b' * 32}",
         {"classification_type": "malware"}, 1),   # 声明 md5_hash、32 位 → 收
        (TweetFeedSource, "tweetfeed.csv", _TWEETFEED, "evil.example.com",
         {"classification_type": "c2-server", "tags": ["#c2"],
          "extra": {"reporter": "b", "tweet_url": "https://x.com/2"}}, 1),
        (TweetFeedSource, "tweetfeed.csv", _TWEETFEED, f"md5:{'b' * 32}",
         {"classification_type": "infected-system"}, 1),
        (URLhausSource, "urlhaus.csv", _URLHAUS, "http://evil.example.com/a.exe",
         {"classification_type": "phishing", "verdict": "malicious",
          "extra": {"reporter": "rep2", "url_status": "online",
                    "urlhaus_link": "http://urlhaus.example/101"}}, 1),
        # 域名主机行:URL 键与域名键共享同一份证据(P2-1:每行只建一次
        # _evidence);ftp 行(102)的 URL 被拒,不再派生域名键 → 只 1 条
        (URLhausSource, "urlhaus.csv", _URLHAUS, "evil.example.com",
         {"classification_type": "phishing",
          "extra": {"reporter": "rep2", "url_status": "online",
                    "urlhaus_link": "http://urlhaus.example/101"}},
         1),
        (URLhausSource, "urlhaus.csv", _URLHAUS, "http://203.0.113.9/x.exe",
         {"classification_type": "infected-system"}, 1),
    ],
)
def test_query_key_evidence_fields(tmp_path, cls, filename, fixture, key,
                                   expect, n_expect):
    """query_key(规范键) 返回夹具对应的证据(首条逐字段对上);查不存在
    的键返回 []。"""
    src, _, _ = _build(tmp_path, cls, filename, fixture)
    rows = src.query_key(key)
    assert len(rows) == n_expect
    row = rows[0]
    for field, want in expect.items():
        assert row[field] == want, field
    assert src.query_key("nobody.example") == []


def test_registry_lookup_key_votes(tmp_path):
    """只登记这三个源的注册表:lookup_key 的 classifications 里有对应源
    那一票,threat 非空(三个夹具共享 evil.example.com,三源同票)。"""
    built = [_build(tmp_path, cls, fn, fx)[0]
             for cls, fn, fx, *_ in _COUNT_CASES]
    reg = Registry(sources=built)
    res = reg.lookup_key("evil.example.com")
    assert res["error"] is None
    voters = {s["source"] for cls in res["classifications"].values()
              for s in cls["sources"]}
    assert {"threatfox", "tweetfeed", "urlhaus"} <= voters
    assert res["threat"] and res["threat"]["verdict"] == "malicious"


@pytest.mark.parametrize("cls,filename,fixture,ip_n,_k", _COUNT_CASES)
def test_harvest_still_ip_only(tmp_path, cls, filename, fixture, ip_n, _k):
    """harvest() 仍不产任何非 IP 行(键行只进键库,不进 IP 库)。"""
    src, ip_rows, _ = _build(tmp_path, cls, filename, fixture)
    assert ip_rows == ip_n
    ips = [ip for ip, _ev in src.harvest()]
    assert len(ips) == ip_n
    for ip in ips:
        ipaddress.ip_address(ip)      # 非 IP 形串在此抛 ValueError


# ── 修批(评审 P1-1 / P1-2 / P2-1 / P2-3)────────────────────────


def _first_data_row(fixture: str, skip: int):
    """夹具跳过 skip 行后的第一数据行(钉 parse_row 键序用)。"""
    return next(csv.reader(fixture.splitlines()[skip:]))


def test_ip_row_evidence_pinned_threatfox(tmp_path):
    """P1-1 评审:IP 行证据逐字段钉死(含 first_seen / last_seen / extra
    全部键)——取错列当场红。夹具首数据行各列值互异,列右移必变串。"""
    src, _, _ = _build(tmp_path, ThreatFoxSource, "threatfox.csv", _THREATFOX)
    ev = next(src.harvest())[1].to_dict()
    assert ev == {
        "classification_type": "c2-server",      # botnet_cc(col 4)
        "verdict": "malicious",
        "malware_name": "win.vidar",             # col 5
        "confidence": 80,                        # col 9
        "first_seen": "2026-12-01 00:00:00",     # col 0
        "last_seen": "2026-12-02 00:00:00",      # col 8
        "native_categories": ["botnet_cc"],      # col 4 原值
        "tags": ["tag1"],                        # col 12
        "extra": {"port": "443",                 # col 2 的端口段
                  "malware_printable": "Evil Vidar",   # col 7
                  "threatfox_ioc": "uuid-1"},    # col 1
    }


def test_parse_row_extra_key_order_pinned_threatfox(tmp_path):
    """P1-1 评审:extra 键插入序钉死(port, malware_printable,
    threatfox_ioc)——IP 库值 orjson 按插入序落盘,字节不变证明依赖它。"""
    src = ThreatFoxSource(data_dir=tmp_path)
    parsed = src.parse_row(_first_data_row(_THREATFOX, 9))
    assert parsed is not None
    assert list(parsed["extra"]) == ["port", "malware_printable",
                                     "threatfox_ioc"]


def test_ip_row_evidence_pinned_tweetfeed(tmp_path):
    """P1-1 评审(tweetfeed):IP 行证据逐字段钉死。tweetfeed 无 last_seen
    列,Evidence 里本就不存在该槽——钉的是完整 to_dict(缺键也是契约)。"""
    src, _, _ = _build(tmp_path, TweetFeedSource, "tweetfeed.csv", _TWEETFEED)
    ev = next(src.harvest())[1].to_dict()
    assert ev == {
        "classification_type": "phishing",
        "verdict": "malicious",
        "first_seen": "2025-07-31T00:00:11",     # col 0(空格→T)
        "tags": ["#phishing"],                   # col 4
        "extra": {"reporter": "a",               # col 1
                  "tweet_url": "https://x.com/1"},     # col 5
    }


def test_ip_row_evidence_pinned_urlhaus(tmp_path):
    """P1-1 评审(urlhaus):IP 行证据逐字段钉死(含 first_seen / last_seen
    / extra 全部键)。"""
    src, _, _ = _build(tmp_path, URLhausSource, "urlhaus.csv", _URLHAUS)
    ev = next(src.harvest())[1].to_dict()
    assert ev == {
        "classification_type": "infected-system",    # mirai 命中
        "verdict": "malicious",
        "first_seen": "2026-12-01T00:00:00",         # col 1(空格→T)
        "last_seen": "2026-12-02T00:00:00",          # col 4(空格→T)
        "malware_name": "mirai",
        "native_categories": ["malware_download"],  # col 5 原值
        "extra": {"reporter": "rep1",                # col 8
                  "url_status": "online",            # col 3
                  "urlhaus_link": "http://urlhaus.example/100"},   # col 7
    }


def test_tweetfeed_keys_unmapped_hashtag_summary(tmp_path, caplog):
    """P1-2 评审:键行的未映射 hashtag 不再静默落 other——键遍末尾发
    tweetfeed-keys 摘要(IP 遍在分类前就跳过非 IP 行,这些标签 IP 遍
    从未见过,不是重发)。"""
    rows = (
        # #1565 后 #valleyrat 已映射 → 改用 #kimsuky(行为体类,维持不映射)
        "2025-07-31 00:00:00,a,domain,evil.example.com,#kimsuky,https://x.com/1\n"
        "2025-07-31 00:01:00,b,url,http://evil.example.com/a,#phishing,https://x.com/2\n"
    )
    (tmp_path / "tweetfeed.csv").write_text(rows)
    src = TweetFeedSource(data_dir=tmp_path)
    with caplog.at_level(logging.WARNING, logger="ipdb._sources.tweetfeed"):
        keys = list(src.harvest_keys())
    assert [k for k, _ in keys] == ["evil.example.com",
                                    "http://evil.example.com/a"]
    warns = [r for r in caplog.records if r.name == "ipdb._sources.tweetfeed"]
    assert len(warns) == 1
    msg = warns[0].getMessage()
    assert "tweetfeed-keys" in msg and "#kimsuky=1" in msg


def test_urlhaus_keys_unmapped_tag_summary_domain_rows_only(tmp_path, caplog):
    """P1-2 评审:urlhaus 键遍的未映射标签摘要只对域名主机行计数
    (IP 主机行的标签 IP 遍已报,传丢弃计数器),label = urlhaus-keys。"""
    rows = (
        "# id,dateadded,url,url_status,last_online,threat,tags,urlhaus_link,reporter\n"
        '"1","2026-08-01","http://1.2.3.4/x","online","2026-08-05",'
        '"malware_download","#valleyrat","u","r"\n'
        '"2","2026-08-01","http://evil.example.com/a","online","2026-08-05",'
        '"malware_download","#winos","u","r"\n'
    )
    (tmp_path / "urlhaus.csv").write_text(rows)
    src = URLhausSource(data_dir=tmp_path)
    with caplog.at_level(logging.WARNING, logger="ipdb._sources.urlhaus"):
        keys = list(src.harvest_keys())
    assert len(keys) == 3            # url×2 + domain×1(域名主机行)
    warns = [r for r in caplog.records if r.name == "ipdb._sources.urlhaus"]
    assert len(warns) == 1
    msg = warns[0].getMessage()
    assert "urlhaus-keys" in msg and "#winos=1" in msg
    assert "#valleyrat" not in msg   # IP 主机行:IP 遍已报,键遍不重发


def test_urlhaus_keys_short_row_counted(tmp_path, caplog):
    """P2-1 评审:键遍的短行(len<9)计 short-row、进聚合 INFO(不再
    静默跳过)。"""
    rows = (
        "# id,dateadded,url,url_status,last_online,threat,tags,urlhaus_link,reporter\n"
        '"1","2026-08-01","http://1.2.3.4/x","online"\n'
        '"2","2026-08-01","http://evil.example.com/a","online","2026-08-05",'
        '"malware_download","#phishing","u","r"\n'
    )
    (tmp_path / "urlhaus.csv").write_text(rows)
    src = URLhausSource(data_dir=tmp_path)
    with caplog.at_level(logging.INFO, logger="ipdb._sources.urlhaus"):
        keys = list(src.harvest_keys())
    assert [k for k, _ in keys] == ["http://evil.example.com/a",
                                    "evil.example.com"]
    infos = [r.getMessage() for r in caplog.records
             if r.name == "ipdb._sources.urlhaus"
             and "keys harvest" in r.getMessage()]
    assert any("rejected_rows=1" in m and "short-row=1" in m for m in infos)


def test_tweetfeed_url_row_column_count_guard(tmp_path, caplog):
    """P2-3 评审:type=url 行必须恰好 6 列(上游没给值列加引号时,含逗号
    的 URL 被 csv 拆成多列、值截成半截);不符行跳过并计 url-column-count,
    进聚合 INFO。镜像实测 52,711 条 type=url 行 len!=6 为 0——守卫防的
    是将来的坏行(读数为零也实现,2026-12-08 主会话裁)。"""
    rows = (
        "2025-07-31 00:00:00,a,url,http://evil.example.com/a,#phishing\n"
        "2025-07-31 00:01:00,b,url,http://evil.example.com/b,#phishing,"
        "https://x.com/2,extra\n"
        "2025-07-31 00:02:00,c,url,http://evil.example.com/c,#phishing,"
        "https://x.com/3\n"
    )
    (tmp_path / "tweetfeed.csv").write_text(rows)
    src = TweetFeedSource(data_dir=tmp_path)
    with caplog.at_level(logging.INFO, logger="ipdb._sources.tweetfeed"):
        keys = list(src.harvest_keys())
    assert [k for k, _ in keys] == ["http://evil.example.com/c"]
    infos = [r.getMessage() for r in caplog.records
             if r.name == "ipdb._sources.tweetfeed"
             and "keys harvest" in r.getMessage()]
    assert any("rejected=2" in m and "url-column-count=2" in m for m in infos)


def test_threatfox_keys_short_row_counted_not_raised(tmp_path, caplog):
    """终审 P2-1(#678 切法一):键遍守卫 < 6(与 _fields 直下标
    row[0..5] 一致)——恰 4–5 列的域名 / URL / 哈希行计 short-row、不产
    键、不抛(stage_keys 先于 IP 重建执行,异常上抛会带掉整轮 IP 刷新)。
    守卫改回 < 4 本条红(变异②)。IP 遍 parse_row 对 4–5 列 ip:port 行
    是改前就有的旧问题,另开 #993,本文件不钉。"""
    rows = _TF_HEADER + (
        # 恰 4 列的 domain 行:旧守卫(< 4)放行后 _fields 取 row[4] 抛
        "2026-12-01 00:00:00,uuid-9,evil.example.com,domain\n"
        # 列齐对照行照常收
        "2026-12-01 00:00:00,uuid-2,evil.example.com,domain,botnet_cc,"
        "win.vidar,,Evil Domain,2026-12-02 00:00:00,50,c10,c11,,c13,c14\n"
    )
    (tmp_path / "threatfox.csv").write_text(rows)
    src = ThreatFoxSource(data_dir=tmp_path)
    with caplog.at_level(logging.INFO, logger="ipdb._sources.threatfox"):
        keys = list(src.harvest_keys())
    assert [k for k, _ in keys] == ["evil.example.com"]
    infos = [r.getMessage() for r in caplog.records
             if r.name == "ipdb._sources.threatfox"
             and "keys harvest" in r.getMessage()]
    assert any("dropped=1" in m and "short-row=1" in m for m in infos)  # #1198 P1:E 改名后 threatfox keys 日志字段是 dropped
