"""phishing_database — Source subclass tests (#1452; keyed-only URL feed,
ip_rows=False, key_types = domain + url).

The upstream file is one URL per line with no columns and no timestamps.
Covers: harvest_keys line triage (two-key rows url+host, one-key rows on
IP-literal hosts, per-scheme url rejects, hash-shaped / path-like / bare
non-URL lines dropped with counters, never raised), evidence field pinning
(phishing / malicious, no timestamps, no native_categories, no extra),
rebuild_with_keys end-to-end counts (IP store permanently 0), the aggregate
summary log, the #1281 validate_content record-shape guard (HTML error page
refused, old file byte-untouched) and pinned class attributes. Fixture rows
are synthetic in the live wire shape (sample 2026-12-19: one URL per line).
"""
import logging
import urllib.error
from pathlib import Path

import pytest

from ipdb._sources._base import DEFAULT_USER_AGENT
from ipdb._sources._lmdb import count_path
from ipdb._sources.phishing_database import PhishingDatabaseSource
from ipdb._strkeys import rebuild_with_keys

SAMPLE = "\n".join([
    # two-key row: url + derived domain host, shared evidence
    "http://evil.example.com/a/login.php",
    # one-key rows: url only — IPv4-literal host yields no domain key
    "http://203.0.113.9/x.php",
    # url keeps a non-default port; host domain still derived
    "https://port.example.org:8443/p",
    # IPv6-literal host → url only
    "https://[2001:db8::1]/x",
    # second two-key row (duplicate domain = separate evidence row)
    "http://dupe.example.com/a",
    # rejected url rows: ftp scheme; underscore host fails normalize_url
    "ftp://me:pw@ftp.example.com/index.html",
    "http://bad_host.example.com/x",
    # dropped non-url lines: hash-shaped bare token; path-like; bare label
    "d41d8cd98f00b204e9800998ecf8427e",
    "noscheme.example.com/path/x",
    "singlelabel",
]) + "\n"

GOOD_ROWS = 5          # rows 1-5 above (each yields at least one key)
KEY_ROWS = 8           # 2 + 1 + 2 + 1 + 2


def _write(tmp_path: Path, body: str = SAMPLE) -> PhishingDatabaseSource:
    (tmp_path / "phishing_database.txt").write_text(body)
    return PhishingDatabaseSource(data_dir=tmp_path)


class _Resp:
    def __init__(self, b):
        self._b, self._done = b, False
        self.headers = {"Content-Length": str(len(b))}

    def read(self, n=-1):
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


# ── 类属性钉死 ─────────────────────────────────────────────────

def test_class_attributes():
    s = PhishingDatabaseSource(data_dir=Path("/tmp"))
    assert s.name == "phishing_database"
    assert s.category == "threat"
    assert s.classification_type == "phishing"
    assert s.verdict == "malicious"
    assert s.reliability == 0.5          # #1011 建议 0.4,仓内 r≥0.5 硬线 → 地板
    assert s.stale_days == 1
    assert s.has_keys is True
    assert s.ip_rows is False
    assert s.key_types == ("domain", "url")     # 固定序 domain → url
    assert s.authoritative_for == ()
    assert s.infra_noise_filter is True
    # #1059 契约:单源出版方 publisher 只能写源名自身
    assert s.publisher == "phishing_database"
    assert s.url.endswith(
        "phishing-links-ACTIVE/phishing-links-ACTIVE1.txt")   # #1894 换址
    assert s.attribution["url"] == \
        "https://github.com/Phishing-Database/Phishing.Database"


# ── #1281 形状守卫 ────────────────────────────────────────────

def test_validate_content_accepts_url_lines(tmp_path):
    s = _write(tmp_path)
    assert s.validate_content(SAMPLE.splitlines()) is None


def test_validate_content_rejects_html_error_page(tmp_path):
    s = _write(tmp_path)
    assert "phishing_database" in s.validate_content(
        "<html><body>404: Not Found</body></html>".splitlines())


def test_download_rejects_error_page_keeps_old_file(tmp_path, monkeypatch):
    old = SAMPLE.encode()
    (tmp_path / "phishing_database.txt").write_bytes(old)
    monkeypatch.setattr(
        "ipdb._sources._download.urllib.request.urlopen",
        lambda req, timeout=120: _Resp(b"404: Not Found"))
    with pytest.raises(RuntimeError, match="no http\\(s\\) URL line"):
        PhishingDatabaseSource(data_dir=tmp_path).download()
    assert (tmp_path / "phishing_database.txt").read_bytes() == old


def test_download_sends_default_user_agent(tmp_path, monkeypatch):
    seen = {}

    def _fake(req, timeout=120):
        seen["ua"] = req.headers.get("User-agent") or req.headers.get(
            "User-Agent")
        if req.full_url.endswith("ACTIVE1.txt"):
            return _Resp(SAMPLE.encode())
        raise urllib.error.HTTPError(req.full_url, 404, "Not Found", None,
                                     None)

    monkeypatch.setattr(
        "ipdb._sources._download.urllib.request.urlopen", _fake)
    PhishingDatabaseSource(data_dir=tmp_path).download()
    assert seen["ua"] == DEFAULT_USER_AGENT
    assert (tmp_path / "phishing_database.txt").read_text() == SAMPLE


# ── #1894 换址:逐分片拉取 + 合并去重 ─────────────────────────

def test_download_merges_chunks_and_dedupes(tmp_path, monkeypatch, caplog):
    """分片 1/2 拉到内容、分片 3 的 404 = 正常终点(记带片号 INFO);
    拼接 = 字节原样顺序(P2-7 裁决:不去重、不 strip,重复行留在原始
    件,去重交给键库),旧文件被原子替换,scratch 清干净,每个分片的
    行数落 INFO。"""
    a = "http://a.example.com/x\nhttp://b.example.com/y\n"
    b = "http://b.example.com/y\nhttp://c.example.com/z\n"   # y 与分片1重复

    def fake(req, timeout=120):
        url = req.full_url
        if url.endswith("ACTIVE1.txt"):
            return _Resp(a.encode())
        if url.endswith("ACTIVE2.txt"):
            return _Resp(b.encode())
        raise urllib.error.HTTPError(url, 404, "Not Found", None, None)

    monkeypatch.setattr(
        "ipdb._sources._download.urllib.request.urlopen", fake)
    src = PhishingDatabaseSource(data_dir=tmp_path)
    with caplog.at_level(logging.INFO,
                         logger="ipdb._sources.phishing_database"):
        src.download()
    # 原始件 = 各分片字节原样拼接,行序 = 上游分片序(重复行不删)
    assert (tmp_path / "phishing_database.txt").read_bytes() == \
        a.encode() + b.encode()
    assert not list(tmp_path.glob("*.dl*"))       # scratch 清干净
    msgs = [r.getMessage() for r in caplog.records
            if "phishing_database chunk" in r.getMessage()]
    assert any("chunk 1: 2 rows" in m for m in msgs)
    assert any("chunk 2: 2 rows" in m for m in msgs)
    assert any("404 = assumed end" in r.getMessage()
               for r in caplog.records)   # P2-1:假设带片号落日志


def test_download_second_chunk_error_page_rejected_keeps_old_file(
        tmp_path, monkeypatch):
    """P1-2 回修:首片好、次片是 200 错误页 → 分片级守卫拒收、整次失败
    保旧、scratch 清净(合并件守卫只看前 65 行,挡不住次片坏体)。"""
    a = "http://a.example.com/x\n"

    def fake(req, timeout=120):
        url = req.full_url
        if url.endswith("ACTIVE1.txt"):
            return _Resp(a.encode())
        return _Resp(b"<html><body>502 Bad Gateway</body></html>")

    monkeypatch.setattr(
        "ipdb._sources._download.urllib.request.urlopen", fake)
    old = SAMPLE.encode()
    (tmp_path / "phishing_database.txt").write_bytes(old)
    with pytest.raises(RuntimeError, match="no http\\(s\\) URL line"):
        PhishingDatabaseSource(data_dir=tmp_path).download()
    assert (tmp_path / "phishing_database.txt").read_bytes() == old
    assert not list(tmp_path.glob("*.dl*"))


def test_download_second_chunk_empty_rejected_keeps_old_file(
        tmp_path, monkeypatch):
    """P1-2 回修:次片 0 字节空体(200)同样在分片层拒收保旧。"""
    a = "http://a.example.com/x\n"

    def fake(req, timeout=120):
        if req.full_url.endswith("ACTIVE1.txt"):
            return _Resp(a.encode())
        return _Resp(b"")

    monkeypatch.setattr(
        "ipdb._sources._download.urllib.request.urlopen", fake)
    old = SAMPLE.encode()
    (tmp_path / "phishing_database.txt").write_bytes(old)
    with pytest.raises(RuntimeError, match="no http\\(s\\) URL line"):
        PhishingDatabaseSource(data_dir=tmp_path).download()
    assert (tmp_path / "phishing_database.txt").read_bytes() == old
    assert not list(tmp_path.glob("*.dl*"))


def test_download_mid_chunk_403_propagates_keeps_old_file_cleans_scratch(
        tmp_path, monkeypatch):
    """P2-5 回修:中途非 404 失败(403)原样上抛(with_retries 耗尽后)、
    旧文件保旧、scratch(含 .cN 与 .cN.tmp)清净。"""

    def fake(req, timeout=120):
        url = req.full_url
        if url.endswith("ACTIVE1.txt"):
            return _Resp(b"http://a.example.com/x\n")
        raise urllib.error.HTTPError(url, 403, "Forbidden", None, None)

    monkeypatch.setattr(
        "ipdb._sources._download.urllib.request.urlopen", fake)
    old = SAMPLE.encode()
    (tmp_path / "phishing_database.txt").write_bytes(old)
    with pytest.raises(urllib.error.HTTPError):
        PhishingDatabaseSource(data_dir=tmp_path).download()
    assert (tmp_path / "phishing_database.txt").read_bytes() == old
    assert not list(tmp_path.glob("*.dl*"))


def test_download_leftover_scratch_tmp_cleaned(tmp_path, monkeypatch):
    """P2-3 回修:先前硬杀留下的 .dl.cN / .dl.cN.tmp 残件在 finally 清掉。"""
    (tmp_path / "phishing_database.txt.dl.c5").write_bytes(b"junk")
    (tmp_path / "phishing_database.txt.dl.c5.tmp").write_bytes(b"junk")
    monkeypatch.setattr(
        "ipdb._sources._download.urllib.request.urlopen",
        lambda req, timeout=120: _Resp(SAMPLE.encode()))
    PhishingDatabaseSource(data_dir=tmp_path).download()
    assert not list(tmp_path.glob("*.dl*"))


def test_download_chunk_limit_hits_warning(tmp_path, monkeypatch, caplog):
    """P2-2 回修:全 16 片都在(无 404)→ 撞 _MAX_CHUNKS 必须告警,
    不许无声截尾。"""
    monkeypatch.setattr(
        "ipdb._sources._download.urllib.request.urlopen",
        lambda req, timeout=120: _Resp(b"http://a.example.com/x\n"))
    with caplog.at_level(logging.WARNING,
                         logger="ipdb._sources.phishing_database"):
        PhishingDatabaseSource(data_dir=tmp_path).download()
    assert any("_MAX_CHUNKS=16 without a 404" in r.getMessage()
               for r in caplog.records)


def test_download_cancel_keeps_old_file(tmp_path, monkeypatch):
    """P2-5 回修:下载中途取消 → CancelledError 穿透、旧文件保旧、
    scratch 清净。"""
    from ipdb._sources._download import CancelToken

    tok = CancelToken()

    def fake(req, timeout=120):
        tok.cancel()
        return _Resp(b"http://a.example.com/x\n")

    monkeypatch.setattr(
        "ipdb._sources._download.urllib.request.urlopen", fake)
    old = SAMPLE.encode()
    (tmp_path / "phishing_database.txt").write_bytes(old)
    with pytest.raises(Exception):
        PhishingDatabaseSource(data_dir=tmp_path).download(token=tok)
    assert (tmp_path / "phishing_database.txt").read_bytes() == old
    assert not list(tmp_path.glob("*.dl*"))


def test_download_progress_accumulates_across_chunks(tmp_path, monkeypatch):
    """P2-6 回修:多片时 on_progress 的 received/total 跨片累计,不清零。"""
    from ipdb._sources._download import CancelToken

    tok = CancelToken()
    seen: list[tuple[int, int]] = []
    tok.on_progress = lambda rec, tot: seen.append((rec, tot))

    def fake(req, timeout=120):
        url = req.full_url
        if url.endswith("ACTIVE1.txt"):
            return _Resp(b"http://a.example.com/x\n")
        if url.endswith("ACTIVE2.txt"):
            return _Resp(b"http://b.example.com/y\n")
        raise urllib.error.HTTPError(url, 404, "Not Found", None, None)

    monkeypatch.setattr(
        "ipdb._sources._download.urllib.request.urlopen", fake)
    PhishingDatabaseSource(data_dir=tmp_path).download(token=tok)
    assert seen
    recs = [r for r, _ in seen]
    assert recs == sorted(recs)          # 单调不减,单片间不清零
    assert max(recs) > max(len(l) for l in [b"http://a.example.com/x\n"])


def test_download_first_chunk_404_keeps_old_file(tmp_path, monkeypatch):
    """1 号分片就 404 = 上游布局又变了:RuntimeError、旧原始件一字不动。"""
    def fake(req, timeout=120):
        raise urllib.error.HTTPError(req.full_url, 404, "Not Found", None,
                                     None)

    monkeypatch.setattr(
        "ipdb._sources._download.urllib.request.urlopen", fake)
    old = SAMPLE.encode()
    (tmp_path / "phishing_database.txt").write_bytes(old)
    with pytest.raises(RuntimeError, match="first chunk 404"):
        PhishingDatabaseSource(data_dir=tmp_path).download()
    assert (tmp_path / "phishing_database.txt").read_bytes() == old
    assert not list(tmp_path.glob("*.dl*"))


def test_download_all_chunks_empty_rejected_keeps_old_file(
        tmp_path, monkeypatch):
    """分片空体(上游异常)→ P1-2 分片级守卫在 1 号片就拒收:旧文件保留。"""
    monkeypatch.setattr(
        "ipdb._sources._download.urllib.request.urlopen",
        lambda req, timeout=120: _Resp(b"\n\n"))
    old = SAMPLE.encode()
    (tmp_path / "phishing_database.txt").write_bytes(old)
    with pytest.raises(RuntimeError, match="no http\\(s\\) URL line"):
        PhishingDatabaseSource(data_dir=tmp_path).download()
    assert (tmp_path / "phishing_database.txt").read_bytes() == old


# ── harvest_keys 行三分档 ─────────────────────────────────────────

def test_harvest_keys_triage(tmp_path):
    # #1472 评审 P2-5:固定 /tmp 路径并行/多次跑会互踩,改 tmp_path
    s = _write(tmp_path)
    keys = list(s.harvest_keys())
    assert [k for k, _ in keys] == [
        "http://evil.example.com/a/login.php",
        "evil.example.com",
        "http://203.0.113.9/x.php",
        "https://port.example.org:8443/p",
        "port.example.org",
        "https://[2001:db8::1]/x",
        "http://dupe.example.com/a",
        "dupe.example.com",
    ]
    # 一行两个键共用同一份证据(同一对象,两次 yield)
    evs = {k: ev for k, ev in keys}
    assert evs["http://evil.example.com/a/login.php"] is \
        evs["evil.example.com"]


def test_harvest_keys_summary_log(tmp_path, caplog):
    s = _write(tmp_path)
    with caplog.at_level(logging.INFO, logger="ipdb._sources.phishing_database"):
        list(s.harvest_keys())
    line = next(r for r in caplog.records
                if "phishing_database keys harvest" in r.message)
    assert "rows=10" in line.message
    assert "accepted_rows=5" in line.message
    assert "two_key_rows=3" in line.message
    assert "one_key_rows=2" in line.message


# ── rebuild_with_keys 端到端 ──────────────────────────────────

def test_rebuild_with_keys_counts_and_query(tmp_path):
    src = _write(tmp_path)
    ip_rows = rebuild_with_keys(src)
    assert ip_rows == 0                          # 纯键源不产 IP 行
    assert int(count_path(tmp_path / "phishing_database.txt.lmdb")
               .read_text()) == 0
    assert int(count_path(
        tmp_path / "phishing_database.txt.strkeys.lmdb").read_text()) == \
        KEY_ROWS
    # query_key 逐字段(证据索引一行一条;同键两行各占一条)
    got = src.query_key("http://evil.example.com/a/login.php")
    assert len(got) == 1
    row = got[0]
    assert row["classification_type"] == "phishing"
    assert row["verdict"] == "malicious"
    assert row["reliability"] == 0.5
    assert not row.get("native_categories")      # 名单无逐行类别
    assert not row.get("tags")
    assert "first_seen" not in row               # 无时间戳 → 不衰减
    assert "last_seen" not in row
    assert "extra" not in row
    # 派生域名键查得到同一份证据
    host_row = src.query_key("evil.example.com")
    assert len(host_row) == 1
    assert host_row[0]["classification_type"] == "phishing"
    assert src.query_key("nobody.example") == []


def test_dropped_rows_yield_no_keys(tmp_path):
    """该丢的行确实丢:ftp 行、坏主机行、哈希形、路径形、裸标签都不产键。

    #1472 评审 P2-4:先 rebuild_with_keys 建出真证据索引再 query_key ——
    否则 ptr 缺失时 read_rows 直接回 [](#_strkeys.py),六个断言空转也绿。
    """
    src = _write(tmp_path)
    rebuild_with_keys(src)
    assert src.query_key("ftp.example.com") == []
    assert src.query_key("http://ftp.example.com/index.html") == []
    assert src.query_key("http://bad_host.example.com/x") == []
    assert src.query_key("md5:d41d8cd98f00b204e9800998ecf8427e") == []
    assert src.query_key("noscheme.example.com") == []
    assert src.query_key("singlelabel") == []


def test_no_extra_native_type_anywhere(tmp_path):
    src = _write(tmp_path)
    for key, ev in src.harvest_keys():
        d = ev.to_dict()
        assert "native_type" not in d, f"{key}: dead convention extra.native_type"


def test_duplicate_rows_are_separate_evidence(tmp_path):
    """证据索引不去重:同一 URL 两行 = 两条证据(#checklist §4)。"""
    body = "http://dupe.example.com/a\nhttp://dupe.example.com/a\n"
    src = _write(tmp_path, body)
    rebuild_with_keys(src)
    assert len(src.query_key("http://dupe.example.com/a")) == 2
    assert len(src.query_key("dupe.example.com")) == 2


def test_blank_lines_skipped(tmp_path, caplog):
    """空白行不进行数也不产键(空行守卫;#1452 变异腿③的用例面)。"""
    body = "http://evil.example.com/a\n\nhttp://dupe.example.com/a\n\n"
    src = _write(tmp_path, body)
    keys = [k for k, _ in src.harvest_keys()]
    assert keys == ["http://evil.example.com/a", "evil.example.com",
                    "http://dupe.example.com/a", "dupe.example.com"]
    # 空行不进行数:summary rows = 2(数据行),rejected = 0
    with caplog.at_level(logging.INFO,
                         logger="ipdb._sources.phishing_database"):
        list(src.harvest_keys())
    line = next(r for r in caplog.records
                if "phishing_database keys harvest" in r.message)
    assert "rows=2" in line.message and "rejected_rows=0" in line.message
