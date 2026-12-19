"""#1459 — threatcluster 域名 / 哈希键面(证据索引)+ 两列 feed.csv 解析。

夹具 ≤14 行,以 2026-12 两列现状为主(表头 type,value),兼钉一行旧八列
形状的 ipv4(可选列映射还在)。旧文件 test_threatcluster.py 一字不改。
"""
import logging
from pathlib import Path

from ipdb._sources._lmdb import count_path
from ipdb._sources.threatcluster import ThreatClusterSource
from ipdb._strkeys import rebuild_with_keys

_MD5 = "b" * 32
_SHA1 = "c" * 40
_SHA256 = "a" * 64

_SAMPLE = (
    "type,value\n"
    "ipv4,203.0.113.9\n"                              # 两列现状:IP 行无上下文列
    "ipv4,192.0.2.55\n"
    "ipv6,2001:db8::dead\n"
    "domain,evil.example.com\n"
    "domain,UPPER.Example.COM.\n"                     # 归一:大写 + 尾点
    f"md5,{_MD5}\n"
    f"sha1,{_SHA1}\n"
    f"sha256,{_SHA256}\n"
    f"sha256,{'d' * 32}\n"                            # 声明 sha256、值 32 位 → 拒
    "email,foo@example.com\n"                         # 未见过 type → 拒
    "shortrow\n"                                      # 短行 → 拒
    # 旧八列形状(2026-10-14):可选列映射还在,时间字段原样直传
    "ipv4,108.165.147.64,high,2026-10-13T17:33:11+00:00,"
    "2026-10-14T03:31:37.389774+00:00,2,"
    "www.volexity.com:2026-10-14|Feeds.Feedburner:2026-10-13,"
    "Identified as a host used by the attacker for malicious operations\n"
)


def _build(tmp_path: Path) -> ThreatClusterSource:
    (tmp_path / "threatcluster.csv").write_text(_SAMPLE)
    src = ThreatClusterSource(data_dir=tmp_path)
    return src


def test_rebuild_with_keys_counts(tmp_path):
    """IP 库 4(3 v4 含八列行 + 1 v6)、证据索引 5(域名 2 + 哈希 3);
    两库 .count 对得上。rebuild 返回值 = v4 键数(旧测试同口径:4 条
    v4 → 4;本夹具 3 条 v4 → 3,v6 在 _count6)。"""
    src = _build(tmp_path)
    ip_rows = rebuild_with_keys(src)
    assert ip_rows == 3
    assert src._count == 3 and src._count6 == 1
    keys_n = int(count_path(src.keys_base).read_text())
    assert keys_n == 5
    src._reader.close(); src._reader6.close()


def test_query_key_domain_fields(tmp_path):
    src = _build(tmp_path)
    rebuild_with_keys(src)
    rows = src.query_key("upper.example.com")   # 归一后的小写形式
    assert len(rows) == 1
    ev = rows[0]
    assert ev["classification_type"] == "blacklist"
    assert ev["verdict"] == "malicious"
    # 两列行的证据不发明数字:无 confidence / first_seen
    assert "confidence" not in ev
    assert "first_seen" not in ev
    assert "extra" not in ev
    assert src.query_key("nope.example.com") == []
    src._reader.close(); src._reader6.close()


def test_query_key_hash_fields(tmp_path):
    src = _build(tmp_path)
    rebuild_with_keys(src)
    rows = src.query_key(f"sha256:{_SHA256}")
    assert len(rows) == 1
    assert rows[0]["classification_type"] == "malware"
    assert rows[0]["verdict"] == "malicious"
    assert src.query_key(f"md5:{_MD5}")[0]["classification_type"] == "malware"
    assert src.query_key(f"sha1:{_SHA1}")[0]["classification_type"] == "malware"
    src._reader.close(); src._reader6.close()


def test_ip_rows_pinned_unchanged(tmp_path):
    """IP 行逐字段钉死:与旧测试(test_threatcluster.py)同期望;八列行的
    时间字段原样在;两列 IP 行无 confidence。"""
    src = _build(tmp_path)
    rebuild_with_keys(src)
    row = src.query("108.165.147.64")[0]
    assert row["classification_type"] == "blacklist"
    assert row["verdict"] == "malicious"
    assert row["confidence"] == 90
    assert row["first_seen"] == "2026-10-13T17:33:11+00:00"
    assert row["last_seen"] == "2026-10-14T03:31:37.389774+00:00"
    assert row["extra"]["source_count"] == 2
    assert row["extra"]["sources"] == (
        "www.volexity.com:2026-10-14|Feeds.Feedburner:2026-10-13")
    assert row["extra"]["reason"] == (
        "Identified as a host used by the attacker for malicious operations")
    two_col = src.query("203.0.113.9")[0]
    assert two_col["classification_type"] == "blacklist"
    assert "confidence" not in two_col
    assert "first_seen" not in two_col
    assert "extra" not in two_col
    assert src.query("2001:db8::dead")[0]["verdict"] == "malicious"  # v6 族
    src._reader.close(); src._reader6.close()


def test_rejections_counted_and_logged(tmp_path, caplog):
    """该丢的确实丢:hash-algo-mismatch ×1、type:email ×1、short-row ×1,
    全进汇总日志;域名 / 哈希条数说得清。"""
    src = _build(tmp_path)
    with caplog.at_level(logging.INFO, logger="ipdb._sources.threatcluster"):
        rebuild_with_keys(src)
    summary = [r for r in caplog.records if "keys harvest" in r.getMessage()]
    assert summary, "missing keys harvest summary log"
    msg = summary[-1].getMessage()
    assert "hash-algo-mismatch=1" in msg
    assert "type:email=1" in msg
    assert "short-row=1" in msg
    assert "domain=2" in msg
    assert "hash=3" in msg
    src._reader.close(); src._reader6.close()


def test_no_native_type_in_evidence_index(tmp_path):
    src = _build(tmp_path)
    rebuild_with_keys(src)
    for key in ("evil.example.com", f"md5:{_MD5}"):
        for ev in src.query_key(key):
            assert "extra" not in ev or "native_type" not in ev["extra"]
    src._reader.close(); src._reader6.close()


def test_class_attributes_pinned():
    """声明面钉死(工单规格):has_keys=True、key_types 顺序 domain→hash。"""
    assert ThreatClusterSource.has_keys is True
    assert ThreatClusterSource.key_types == ("domain", "hash")


# ── download() 守卫(#1493 评审 P1-2 / P2-4)──

_FEED_OK = "type,value\nipv4,203.0.113.9\ndomain,evil.example.com\n"
_HASH_OK = f"type,value\nsha256,{'a' * 64}\n"


def _fake_http(feed_text: str, hashes_text: str):
    """按调用次序返回 feed.csv / hashes.csv 的字节(评审 P1-2 测试法)。"""
    calls: list[str] = []

    def _get(url, *, headers=None, timeout=120, retries=3, token=None):
        calls.append(url)
        return (feed_text if len(calls) == 1 else hashes_text).encode("utf-8")

    return staticmethod(_get)


def test_download_joins_both_files(tmp_path, monkeypatch):
    """①两份正常:本地文件 = feed 原文 + 换行 + hashes 数据行(表头已去),
    首行 type,value;_data_files() 只有它一个。"""
    src = ThreatClusterSource(data_dir=tmp_path)
    monkeypatch.setattr(ThreatClusterSource, "_http_get",
                        _fake_http(_FEED_OK, _HASH_OK))
    src.download()
    expected = _FEED_OK + f"sha256,{'a' * 64}\n"
    assert src._path.read_text() == expected
    assert src._path.read_text().splitlines()[0] == "type,value"
    assert src._data_files() == [src._path]


def test_download_bad_hash_header_keeps_old_file(tmp_path, monkeypatch):
    """②hashes.csv 表头坏 → RuntimeError,旧文件字节不变(先放哨兵)。"""
    src = ThreatClusterSource(data_dir=tmp_path)
    sentinel = b"sentinel-old-bytes\n"
    src._path.write_bytes(sentinel)
    monkeypatch.setattr(ThreatClusterSource, "_http_get",
                        _fake_http(_FEED_OK, "url,value\nx,1\n"))
    try:
        src.download()
        raise AssertionError("expected RuntimeError")
    except RuntimeError as e:
        assert "hashes.csv" in str(e)
    assert src._path.read_bytes() == sentinel


def test_download_feed_no_parseable_row(tmp_path, monkeypatch):
    """③feed.csv 全是不可解析行 → 拒。"""
    src = ThreatClusterSource(data_dir=tmp_path)
    monkeypatch.setattr(
        ThreatClusterSource, "_http_get",
        _fake_http("type,value\nemail,foo@example.com\n", _HASH_OK))
    try:
        src.download()
        raise AssertionError("expected RuntimeError")
    except RuntimeError as e:
        assert "no row parses" in str(e)


def test_download_legacy_eight_column_header_passes(tmp_path, monkeypatch):
    """④旧八列表头的 feed 通过守卫(守卫只看首行前两列名)。"""
    feed8 = ("type,value,confidence,first_seen,last_seen,source_count,"
             "sources,reason\nipv4,203.0.113.9\n")
    src = ThreatClusterSource(data_dir=tmp_path)
    monkeypatch.setattr(ThreatClusterSource, "_http_get",
                        _fake_http(feed8, _HASH_OK))
    src.download()
    assert src._path.read_text().startswith("type,value")


def test_download_empty_hashes_body(tmp_path, monkeypatch):
    """⑤hashes.csv 空体 → 拒。"""
    src = ThreatClusterSource(data_dir=tmp_path)
    monkeypatch.setattr(ThreatClusterSource, "_http_get",
                        _fake_http(_FEED_OK, ""))
    try:
        src.download()
        raise AssertionError("expected RuntimeError")
    except RuntimeError as e:
        assert "empty body" in str(e)


def test_download_single_column_hash_row_rejected(tmp_path, monkeypatch):
    """P2-4:hashes.csv 单列行(截断)不炸 IndexError,整体拒收。"""
    src = ThreatClusterSource(data_dir=tmp_path)
    monkeypatch.setattr(
        ThreatClusterSource, "_http_get",
        _fake_http(_FEED_OK, "type,value\nsha256\n"))
    try:
        src.download()
        raise AssertionError("expected RuntimeError")
    except RuntimeError as e:
        assert "no recognizable hash row" in str(e)
