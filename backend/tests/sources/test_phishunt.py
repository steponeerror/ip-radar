"""phishunt feed tests (#1449; source with an evidence index — URL rows only, no IP rows).

Feed shape: one URL per line (`https://…` / `http://…`), sample 2026-12-19:
860 rows, 0 unparseable. Each accepted row yields TWO keys — the normalized
URL plus the domain host derived from it (urlhaus P2-1 semantics: the
domain key is only produced when the URL key is accepted; both keys share
ONE Evidence object). Host-only rows (`https://host.example`) still yield
two distinct keys because normalize_url appends the `/` path — no
dedup/same-object case exists in this feed.

Publisher wording (homepage, verbatim 2026-12-19): "Real time feed of
suspicious phishing and scam sites" / "These are suspicious websites that
could potentially be a phishing threat. The confidence is not always 100%."
→ verdict = "suspicious" (ticket pre-authorized the downgrade from the
default malicious recommendation).

Covers: download shape guard (200-OK error page rejected, old file kept,
scratch cleaned, DEFAULT_USER_AGENT wired), bad-row counting in
harvest_keys (never raises — key harvest runs before the IP rebuild),
url→domain derivation with shared evidence, dropped rows dropped, no
`extra.native_type`, IP store pinned at 0 rows, pinned class attributes,
source_info slots, and the rebuild_with_keys end-to-end query path
(including Registry.lookup_key and the key-type ⊆ declaration check).
Fixture rows are synthetic in the live wire shape.
"""
import logging
from pathlib import Path

import pytest

from ipdb._registry import Registry
from ipdb._sources._base import DEFAULT_USER_AGENT
from ipdb._sources._download import CancelledError
from ipdb._sources._lmdb import count_path
from ipdb._sources.phishunt import PhishuntSource
from ipdb._strkeys import rebuild_with_keys

SAMPLE = "\n".join([
    # 1: URL with path → url key + domain key
    "https://map-cert.example.com/i/abc123",
    # 2: host-only row — url key gets the `/` path, so two distinct keys
    "https://host-only.example.org",
    # 3: http scheme row
    "http://map-http.example.net/login",
    # 4: trailing slash already present
    "https://sub.deep.example.io/",
    # EDGE rows: blank (skipped, not counted), comment (skipped), and
    # counted rejections — non-URL text, wrong scheme, underscore label,
    # IP-literal host (url accepted, no domain key derivable)
    "",
    "# a comment line",
    "not a url at all",
    "ftp://old.example/",
    "https://bad_host.example.com/",
    "https://203.0.113.9/",
]) + "\n"

GOOD_ROWS = 4          # rows 1-4 above
# keys = 4 good rows × 2 + the IP-literal url row (url key accepted, its
# host is not a domain → no second key) = 9
KEY_ROWS = GOOD_ROWS * 2 + 1
COUNTED_ROWS = 8       # data rows counted: 4 good + 4 rejected; blank +
                       # comment skipped before counting
ACCEPTED_ROWS = 5      # 4 good + the IP-literal url row


def _write(tmp_path: Path, body: str = SAMPLE) -> PhishuntSource:
    (tmp_path / "phishunt.txt").write_text(body)
    return PhishuntSource(data_dir=tmp_path)


class _Resp:
    """urlopen mock:真走 download_file 的 chunk 循环(netapi_domains 同款)。"""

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


# ── 下载守卫(scratch 落盘 + 200-OK 错页拒交;netapi_domains 同形)──

def test_download_rejects_empty_body_keeps_old_file(tmp_path, monkeypatch):
    old = SAMPLE.encode()
    (tmp_path / "phishunt.txt").write_bytes(old)
    _patch_download(monkeypatch, b"")
    with pytest.raises(RuntimeError, match="no valid URL rows"):
        PhishuntSource(data_dir=tmp_path).download()
    assert (tmp_path / "phishunt.txt").read_bytes() == old
    assert sorted(q.name for q in tmp_path.iterdir() if q.name != "data") == ["phishunt.txt"]  # "data"=每测数据目录夹具所建(card4 U1)


def test_download_rejects_html_error_page_keeps_old_file(tmp_path,
                                                         monkeypatch):
    old = SAMPLE.encode()
    (tmp_path / "phishunt.txt").write_bytes(old)
    _patch_download(
        monkeypatch,
        b"<html><body>error code 1020: Access denied - Cloudflare</body></html>\n")
    with pytest.raises(RuntimeError, match="no valid URL rows"):
        PhishuntSource(data_dir=tmp_path).download()
    assert (tmp_path / "phishunt.txt").read_bytes() == old
    assert not (tmp_path / "phishunt.txt.tmp").exists()


def test_download_valid_row_requires_acceptable_url(tmp_path, monkeypatch):
    """合法行判法:非空文本行但 normalize_url 拒收(纯文本 / 坏 scheme /
    坏标签)→ 不算合法行;只有这种行时仍抛(守卫证明「这是本源的数据面」)。"""
    old = SAMPLE.encode()
    (tmp_path / "phishunt.txt").write_bytes(old)
    _patch_download(monkeypatch, "\n".join([
        "not a url at all",
        "ftp://old.example/",
        "https://bad_host.example.com/",
    ]).encode())
    with pytest.raises(RuntimeError, match="no valid URL rows"):
        PhishuntSource(data_dir=tmp_path).download()
    assert (tmp_path / "phishunt.txt").read_bytes() == old


def test_download_lands_valid_feed_byte_identical(tmp_path, monkeypatch):
    stub = SAMPLE.encode()
    _patch_download(monkeypatch, stub)
    PhishuntSource(data_dir=tmp_path).download()
    assert (tmp_path / "phishunt.txt").read_bytes() == stub
    assert not (tmp_path / "phishunt.txt.tmp").exists()


def test_download_cancelled_cleans_scratch_keeps_old_file(tmp_path,
                                                          monkeypatch):
    old = SAMPLE.encode()
    (tmp_path / "phishunt.txt").write_bytes(old)
    monkeypatch.setattr(
        "ipdb._sources._download.urllib.request.urlopen",
        lambda req, timeout=120: _Resp(b"", read_exc=CancelledError))
    with pytest.raises(CancelledError):
        PhishuntSource(data_dir=tmp_path).download()
    assert (tmp_path / "phishunt.txt").read_bytes() == old
    assert not (tmp_path / "phishunt.txt.tmp").exists()


def test_download_sends_default_user_agent(tmp_path, monkeypatch):
    seen: dict = {}

    def fake(req, timeout=120):
        seen["headers"] = {"User-Agent": req.headers["User-agent"]}
        return _Resp(SAMPLE.encode())
    monkeypatch.setattr(
        "ipdb._sources._download.urllib.request.urlopen", fake)
    PhishuntSource(data_dir=tmp_path).download()
    assert seen["headers"] == {"User-Agent": DEFAULT_USER_AGENT}


# ── harvest_keys:坏行计数、一行两键共用证据 ──────────────────────

def _collect(src) -> dict[str, dict]:
    return {k: ev.to_dict() for k, ev in src.harvest_keys()}


def test_harvest_keys_counts_bad_rows_never_raises(tmp_path, caplog):
    """空行 / 注释行跳过不计数;坏行(纯文本 / 坏 scheme / 坏标签 /
    IP 主机行)计数跳过不抛;INFO 聚合 rows / accepted / rejected /
    前三名原因对得上。"""
    caplog.set_level(logging.INFO, logger="ipdb._sources.phishunt")
    rows = _collect(_write(tmp_path))
    assert len(rows) == KEY_ROWS          # 每好行两键
    record = next(r for r in caplog.records
                  if "keys harvest" in r.getMessage())
    msg = record.getMessage()
    assert f"rows={COUNTED_ROWS}" in msg
    assert f"accepted_rows={ACCEPTED_ROWS}" in msg
    assert "rejected_rows=3" in msg
    assert "url-rejected=3" in msg
    assert "domain-rejected=1" in msg


def test_url_and_domain_keys_share_one_evidence(tmp_path):
    """一行两键(URL + 域名主机)共用同一份证据对象(urlhaus P2-1 语义);
    主机无路径行也产两键(normalize_url 补 `/`,两键不指向同一对象)。"""
    rows = _collect(_write(tmp_path))
    assert rows["https://map-cert.example.com/i/abc123"] \
        == rows["map-cert.example.com"]
    assert rows["https://host-only.example.org/"] \
        == rows["host-only.example.org"]
    assert "https://host-only.example.org" not in rows   # 无斜杠键不存在
    assert rows["http://map-http.example.net/login"] \
        == rows["map-http.example.net"]
    assert rows["https://sub.deep.example.io/"] \
        == rows["sub.deep.example.io"]


def test_dropped_rows_really_dropped(tmp_path):
    """该丢的确实丢:坏标签主机行不产 domain 键;IP 主机行只产 url 键、
    不产 domain 键;纯文本 / 坏 scheme 行什么都不产。"""
    rows = _collect(_write(tmp_path))
    assert "bad_host.example.com" not in rows
    assert "203.0.113.9" not in rows                     # IP 串不当域名收
    assert "https://203.0.113.9/" in rows                # url 键照收
    assert "ftp://old.example/" not in rows
    assert "not a url at all" not in rows


def test_evidence_fields_pinned(tmp_path):
    """证据逐字段:phishing / suspicious(出版方首页原文口径)/ 无日期
    (feed 无时间戳,衰减跳过)/ 无 tags / extra 为空 / 无
    native_type(死惯例)。"""
    rows = _collect(_write(tmp_path))
    ev = rows["https://map-cert.example.com/i/abc123"]
    assert ev["classification_type"] == "phishing"
    assert ev["verdict"] == "suspicious"
    assert ev.get("first_seen") is None
    assert ev.get("last_seen") is None
    assert not ev.get("native_categories")   # 无类别列;to_dict 丢空列表
    assert ev.get("tags", []) == []
    assert ev.get("extra", {}) == {}
    assert "native_type" not in ev
    assert "native_type" not in ev.get("extra", {})
    for ev in rows.values():
        assert "native_type" not in ev.get("extra", {})   # 全索引无死惯例


def test_same_url_two_rows_no_premerge(tmp_path):
    """同 URL 两行不预合并:证据索引 .count = 2、query_key 回 2 行。"""
    body = "https://dual.example/path\nhttps://dual.example/path\n"
    src = _write(tmp_path, body)
    rebuild_with_keys(src)
    keys_base = tmp_path / "phishunt.txt.strkeys.lmdb"
    assert int(count_path(keys_base).read_text()) == 4   # 2 行 × 2 键
    got = src.query_key("https://dual.example/path")
    assert len(got) == 2


# ── 类属性钉面 ────────────────────────────────────────────────

def test_class_attributes_pinned():
    s = PhishuntSource
    assert s.name == "phishunt"
    assert s.filename == "phishunt.txt"
    assert s.url == "https://phishunt.io/feed.txt"
    assert s.stale_days == 1                    # 出版方实时管线,当日更新
    assert s.ip_rows is False
    assert s.has_keys is True
    assert s.key_types == ("domain", "url")     # 固定顺序 domain → url
    assert s.reliability == 0.6                 # 等所有者点头
    assert s.category == "threat"
    assert s.provenance_tier == "A"             # 自有检测管线(等所有者点头)
    assert s.honeypot_methodology is False
    assert s.infra_noise_filter is False        # 无 IP 行无物可滤(等所有者点头)
    assert s.authoritative_for == ()
    assert s.fields == ("is_malicious",)
    assert s.classification_type == "phishing"
    assert s.verdict == "suspicious"            # 出版方首页原文口径
    assert s.publisher == "0xdaniellopez"  # #1449 评审 P1-1:与 tweetfeed 同账号


# ── 状态面两格 + 端到端 ────────────────────────────────────────

def test_source_info_ip_rows_and_key_rows_slots(tmp_path):
    src = _write(tmp_path)
    reg = Registry(sources=[src])
    info = reg.source_info(src)
    assert info["health"]["ip_rows"] is False
    assert info["health"]["key_rows"] is None
    rebuild_with_keys(src)
    info = reg.source_info(src)
    assert info["health"]["key_rows"] == KEY_ROWS


def test_end_to_end_rebuild_query_and_registry_lookup(tmp_path):
    """rebuild_with_keys 之后:证据索引 .count == 好行数 × 2、IP 库恒 0 行、
    query_key 逐字段对上、Registry.lookup_key 的分类里有本源一票。"""
    src = _write(tmp_path)
    ip_rows = rebuild_with_keys(src)
    assert ip_rows == 0                                # harvest() 恒空
    assert int(count_path(tmp_path / "phishunt.txt.lmdb").read_text()) == 0
    keys_base = tmp_path / "phishunt.txt.strkeys.lmdb"
    assert int(count_path(keys_base).read_text()) == KEY_ROWS
    got = src.query_key("https://map-cert.example.com/i/abc123")
    assert len(got) == 1
    row = got[0]
    assert row["classification_type"] == "phishing"
    assert row["verdict"] == "suspicious"
    assert not row.get("native_categories")   # to_dict 丢空列表
    assert not row.get("extra", {})
    got_d = src.query_key("map-cert.example.com")
    assert len(got_d) == 1
    assert got_d[0] == row
    # 查不存在的键回 []
    assert src.query_key("missing.example") == []
    reg = Registry(sources=[PhishuntSource(data_dir=tmp_path)])
    res = reg.lookup_key("map-cert.example.com")
    assert res["error"] is None
    per_cls = {ctype: [d["source"] for d in cls["sources"]]
               for ctype, cls in res["classifications"].items()}
    assert per_cls, "至少一个分类在投票"
    for ctype, voters in per_cls.items():
        assert voters.count("phishunt") == 1, (ctype, voters)


# ── #1371:收割键类型 ⊆ key_types 声明 ──────────────────────────────

def test_harvest_key_types_within_declaration(tmp_path):
    from ipdb._revindex import key_type_of
    src = _write(tmp_path)
    seen = {key_type_of(k) for k, _ in src.harvest_keys()}
    # #1449 评审 P2-3:空产出时空集是任何集合的子集,收紧成相等断言。
    assert seen == {"domain", "url"}
