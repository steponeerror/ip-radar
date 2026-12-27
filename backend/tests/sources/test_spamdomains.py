"""tsirolnik/spam-domains-list — Source subclass tests (#1448; zero-IP-row
keyed source, same shape as netapi_domains #1069).

Covers: the 200-OK error-page download guard (valid row = a line whose
text survives ``normalize_domain``; zero valid lines → RuntimeError, old
file byte-untouched, no .tmp residue), bad-row counting in harvest_keys
(blank / IP-literal / rejected rows counted, never raised — key harvest
runs BEFORE the IP rebuild), the constant spam/malicious evidence with no
timestamps (decay disabled by design — upstream has no per-row dates),
verbatim field pins, source_info's ip_rows/key_rows slots, and the
rebuild_with_keys end-to-end query path (including an xn-- domain and the
Registry.lookup_key vote).

Fixture lines 1-5 are synthetic in the live wire shape (sample
2026-12-19: plain text, one domain per line, no comments, no columns);
lines 6+ are edge cases (blank line, IP literal, ``localhost``,
underscore label, multi-word garbage line).
"""
import logging
from pathlib import Path

import pytest

from ipdb._registry import Registry
from ipdb._sources._base import DEFAULT_USER_AGENT
from ipdb._sources._lmdb import count_path
from ipdb._sources.spamdomains import SpamdomainsSource
from ipdb._strkeys import rebuild_with_keys

SAMPLE = "\n".join([
    "spam.example.com",
    "tempmail.example.org",
    "xn--e1afmkfd.example",
    "bulk.example.net",
    "junk.example.io",
    # EDGE rows: blank line, IP literal, localhost, underscore label,
    # multi-word garbage
    "",
    "1.2.3.4",
    "localhost",
    "bad_host.example.com",
    "not a domain at all",
]) + "\n"

GOOD_ROWS = 5   # lines 1-5 above


def _write(tmp_path: Path, body: str = SAMPLE) -> SpamdomainsSource:
    (tmp_path / "spamdomains.txt").write_text(body)
    return SpamdomainsSource(data_dir=tmp_path)


class _Resp:
    """urlopen mock:真走 download_file 的 chunk 循环(netapi_domains 同款)。"""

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


def _patch_download(monkeypatch, body: bytes):
    monkeypatch.setattr(
        "ipdb._sources._download.urllib.request.urlopen",
        lambda req, timeout=120: _Resp(body))


# ── 下载守卫(scratch 落盘 + 200-OK 错页拒交)──────────────────

def test_download_rejects_empty_body_keeps_old_file(tmp_path, monkeypatch):
    old = SAMPLE.encode()
    (tmp_path / "spamdomains.txt").write_bytes(old)
    _patch_download(monkeypatch, b"")
    with pytest.raises(RuntimeError, match="no acceptable domain"):
        SpamdomainsSource(data_dir=tmp_path).download()
    assert (tmp_path / "spamdomains.txt").read_bytes() == old  # 字节不动
    assert sorted(q.name for q in tmp_path.iterdir() if q.name != "data") == ["spamdomains.txt"]  # "data"=每测数据目录夹具所建(card4 U1)


def test_download_rejects_html_error_page_keeps_old_file(tmp_path,
                                                         monkeypatch):
    old = SAMPLE.encode()
    (tmp_path / "spamdomains.txt").write_bytes(old)
    _patch_download(
        monkeypatch,
        b"<html><body>error code 1020: Access denied - Cloudflare</body></html>\n")
    with pytest.raises(RuntimeError, match="no acceptable domain"):
        SpamdomainsSource(data_dir=tmp_path).download()
    assert (tmp_path / "spamdomains.txt").read_bytes() == old
    assert not (tmp_path / "spamdomains.txt.tmp").exists()


def test_download_valid_line_requires_acceptable_domain(tmp_path,
                                                        monkeypatch):
    """合法行判法:非空行但内容是 IP 串 / localhost → 归一函数拒收,
    不算合法行;只有这种行时仍抛(守卫证明的是「这是本源的数据面」)。"""
    old = SAMPLE.encode()
    (tmp_path / "spamdomains.txt").write_bytes(old)
    _patch_download(monkeypatch, "1.2.3.4\nlocalhost\n\n".encode())
    with pytest.raises(RuntimeError, match="no acceptable domain"):
        SpamdomainsSource(data_dir=tmp_path).download()
    assert (tmp_path / "spamdomains.txt").read_bytes() == old
    assert not (tmp_path / "spamdomains.txt.tmp").exists()


def test_download_lands_valid_feed_byte_identical(tmp_path, monkeypatch):
    stub = SAMPLE.encode()
    _patch_download(monkeypatch, stub)
    SpamdomainsSource(data_dir=tmp_path).download()
    assert (tmp_path / "spamdomains.txt").read_bytes() == stub  # 逐字节
    assert not (tmp_path / "spamdomains.txt.tmp").exists()


def test_download_sends_default_user_agent(tmp_path, monkeypatch):
    """对外身份单源点(#679):headers 恰为 {"User-Agent":
    DEFAULT_USER_AGENT}(从 ._base 导入,不抄字符串)。"""
    seen: dict = {}

    def fake(req, timeout=120):
        seen["headers"] = {"User-Agent": req.headers["User-agent"]}
        return _Resp(SAMPLE.encode())
    monkeypatch.setattr(
        "ipdb._sources._download.urllib.request.urlopen", fake)
    SpamdomainsSource(data_dir=tmp_path).download()
    assert seen["headers"] == {"User-Agent": DEFAULT_USER_AGENT}


# ── harvest_keys:坏行计数、行 → 证据 ──────────────────────────

def _collect(src) -> dict[str, dict]:
    return {k: ev.to_dict() for k, ev in src.harvest_keys()}


def test_harvest_keys_counts_bad_rows_never_raises(tmp_path, caplog):
    """空行(计数前跳过)/ IP 字面量 / localhost / 下划线标签 / 多词垃圾:
    计数跳过不抛(键收集先于 IP 重建,一抛整轮刷新跟着失败);好行照常
    产出;INFO 聚合行数 / 接受 / 拒绝 / 前三名原因对得上。"""
    caplog.set_level(logging.INFO, logger="ipdb._sources.spamdomains")
    src = _write(tmp_path)
    rows = _collect(src)
    assert set(rows) == {"spam.example.com", "tempmail.example.org",
                         "xn--e1afmkfd.example", "bulk.example.net",
                         "junk.example.io"}
    record = next(r for r in caplog.records
                  if "keys harvest" in r.getMessage())
    assert "rows=9" in record.getMessage()
    assert f"accepted={GOOD_ROWS}" in record.getMessage()
    assert "rejected=4" in record.getMessage()
    assert "domain-rejected=4" in record.getMessage()


def test_constant_spam_evidence_no_dates(tmp_path):
    """恒定 spam / malicious 证据;上游无逐行日期 → first_seen / last_seen
    为 None(衰减按设计不启用,PR 说明);无逐行类别列 →
    native_categories 空、extra 空、绝无 extra.native_type(惯例 1:本源
    无原生类别值可保)。"""
    src = _write(tmp_path)
    rows = _collect(src)
    ev = rows["spam.example.com"]
    assert ev["classification_type"] == "spam"
    assert ev["verdict"] == "malicious"
    assert ev.get("first_seen") is None
    assert ev.get("last_seen") is None
    assert ev.get("native_categories", []) == []
    assert ev.get("extra", {}) == {}
    assert all("native_type" not in r.get("extra", {}) for r in rows.values())


def test_same_domain_two_rows_no_premerge(tmp_path):
    """同域名两行不预合并(一行 = 一条库记录,netapi_domains 同口径):
    证据索引 .count = 2、query_key 回 2 行。"""
    body = "dual.example\ndual.example\n"
    src = _write(tmp_path, body)
    rebuild_with_keys(src)
    keys_base = tmp_path / "spamdomains.txt.strkeys.lmdb"
    assert int(count_path(keys_base).read_text()) == 2
    got = src.query_key("dual.example")
    assert len(got) == 2


# ── 类属性钉面 ────────────────────────────────────────────────

def test_class_attributes_pinned():
    s = SpamdomainsSource
    assert s.name == "spamdomains"
    assert s.filename == "spamdomains.txt"         # filename 以源名开头
    assert s.stale_days == 7                       # 仓活跃但无内部 ts(任务书)
    assert s.ip_rows is False
    assert s.has_keys is True
    assert s.key_types == ("domain",)             # 评审 P2-4:钉宽声明,防改宽不红
    assert s.reliability == 0.5                    # 建议值,等所有者点头
    assert s.category == "threat"
    assert s.provenance_tier == "B"                # 社区清单(等所有者点头)
    assert s.infra_noise_filter is False           # 显式声明:无 IP 行无物可滤
    assert s.honeypot_methodology is False
    assert s.authoritative_for == ()
    assert s.fields == ("is_malicious",)
    assert s.classification_type == "spam"
    assert s.verdict == "malicious"
    assert s.url.endswith("spamdomains.txt")
    assert not hasattr(s, "publisher") or not s.publisher  # 无第二面,不声明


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
    assert int(count_path(tmp_path / "spamdomains.txt.lmdb")
               .read_text()) == 0                    # IP 库空
    keys_base = tmp_path / "spamdomains.txt.strkeys.lmdb"
    assert int(count_path(keys_base).read_text()) == GOOD_ROWS
    # query_key 逐字段
    got = src.query_key("tempmail.example.org")
    assert len(got) == 1
    row = got[0]
    assert row["classification_type"] == "spam"
    assert row["verdict"] == "malicious"
    assert row.get("native_categories", []) == []
    assert row.get("first_seen") is None
    assert src.query_key("nobody.example") == []
    # xn-- 域名照收,规范写法不变
    assert [k for k, _ in src.harvest_keys()
            if k.startswith("xn--")] == ["xn--e1afmkfd.example"]
    # 同一源重新收一遍供注册表查询(harvest_keys 是生成器,消费一次即尽)
    src2 = SpamdomainsSource(data_dir=tmp_path)
    reg = Registry(sources=[src2])
    res = reg.lookup_key("spam.example.com")
    assert res["error"] is None
    voters = {d["source"] for cls in res["classifications"].values()
              for d in cls["sources"]}
    assert "spamdomains" in voters


# ── #1371:收割键类型 ⊆ key_types 声明 ──────────────────────────────

def test_harvest_key_types_within_declaration(tmp_path):
    """#1371 验收 2(decisions.md D2):harvest_keys 产出的键类型集合必须
    落在类声明 key_types 里(类型判定权威 = _revindex.key_type_of)。"""
    from ipdb import _revindex
    src = _write(tmp_path)
    seen = {_revindex.key_type_of(k) for k, _ in src.harvest_keys()}
    seen.discard(None)
    assert seen, "harvest_keys returned no canonical keys; empty set would pass any subset check (#1371 评审 P2-2)"
    assert seen <= set(SpamdomainsSource.key_types)
