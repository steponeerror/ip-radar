"""B2b(#982,#678 切法一)— 三个源把域名 / URL / 哈希行捡回键库。

端到端表驱动:小夹具 → rebuild_with_keys → IP 库 / 键库计数、query_key
证据字段、Registry.lookup_key 聚合;三个源的 harvest() 仍不产任何非 IP
行(IP 路径字节不变由独立对拍脚本证,本文件钉行为面)。
"""
import ipaddress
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
    # 15 列:first_seen,ioc_id,ioc_value,ioc_type,threat_type,fk_malware,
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
    (URLhausSource, "urlhaus.csv", _URLHAUS, 1, 4),         # 2×url + 2×domain
    #                                                     (ftp 行主机也产域名键:
    #                                                      任务书域名键条件独立于
    #                                                      URL 键是否被收)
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
        # 域名主机行:URL 键与域名键共享同一份证据;该域名同时收 ftp 行
        # 的主机(两行证据,键遍写入序 = 文件序)
        (URLhausSource, "urlhaus.csv", _URLHAUS, "evil.example.com",
         {"classification_type": "phishing",
          "extra": {"reporter": "rep2", "url_status": "online",
                    "urlhaus_link": "http://urlhaus.example/101"}},
         2),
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
