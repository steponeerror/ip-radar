"""DNSBunker/CTI — Source subclass tests (#1807; zero-IP-row keyed source,
same shape as spamdomains #1448 / phishdestroy #1454).

Covers: the 200-OK error-page download guard (valid row = first non-comment
non-blank line whose text survives ``normalize_domain``; zero valid lines →
RuntimeError, old file byte-untouched, no .tmp residue), header-comment
accounting in harvest_keys (comment lines counted, never raised — key
harvest runs BEFORE the IP rebuild), the constant blacklist/malicious
evidence with no per-row dates (decay disabled by design — the feed has a
single file-wide ``# Generated:`` header, no per-row timestamps), verbatim
field pins, source_info's ip_rows/key_rows slots, and the rebuild_with_keys
end-to-end query path (including an xn-- domain and the Registry.lookup_key
vote).

Fixture mirrors the live wire shape (sample 2026-12-21, dossier
dnsbunker_cti.md: one domain per line after a ``# Key: value`` comment
header carrying Title / Generated / Entries / License).
"""
import logging
from pathlib import Path

import pytest

from ipdb._registry import Registry
from ipdb._sources._base import DEFAULT_USER_AGENT
from ipdb._sources._lmdb import count_path
from ipdb._sources.dnsbunker_cti import DnsbunkerCtiSource
from ipdb._strkeys import rebuild_with_keys

HEADER = "\n".join([
    "# Title: xRuffKez CTI (Cyber Threat Intelligence)",
    "# Description: Domains associated with phishing, malware, scams and fraud.",
    "# Format: one domain per line (registrable domain or single hostname)",
    "# Generated: 2026-12-21T03:36:15Z",
    "# Entries: 763898",
    "# Project: https://dnsbunker.org",
    "# Repository: https://github.com/DNSBunker/CTI",
    "# False positives: https://github.com/DNSBunker/CTI/issues",
    "# License: GPL-3.0-or-later",
])

SAMPLE = "\n".join([
    HEADER,
    "phish.example.com",
    "scam.example.org",
    "xn--e1afmkfd.example",
    "malware.example.net",
    "fraud.example.io",
    # EDGE rows: blank line, IP literal, localhost, underscore label,
    # multi-word garbage
    "",
    "1.2.3.4",
    "localhost",
    "bad_host.example.com",
    "not a domain at all",
]) + "\n"

GOOD_ROWS = 5    # domain lines 10-14 above
HEADER_LINES = 9  # comment lines above


def _write(tmp_path: Path, body: str = SAMPLE) -> DnsbunkerCtiSource:
    (tmp_path / "dnsbunker_cti.txt").write_text(body)
    return DnsbunkerCtiSource(data_dir=tmp_path)


class _Resp:
    """urlopen mock:真走 download_file 的 chunk 循环(spamdomains 同款)。"""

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
    (tmp_path / "dnsbunker_cti.txt").write_bytes(old)
    _patch_download(monkeypatch, b"")
    with pytest.raises(RuntimeError, match="no acceptable domain"):
        DnsbunkerCtiSource(data_dir=tmp_path).download()
    assert (tmp_path / "dnsbunker_cti.txt").read_bytes() == old  # 字节不动
    assert sorted(q.name for q in tmp_path.iterdir() if q.name != "data") == ["dnsbunker_cti.txt"]  # "data"=每测数据目录夹具所建(card4 U1)


def test_download_rejects_html_error_page_keeps_old_file(tmp_path,
                                                         monkeypatch):
    old = SAMPLE.encode()
    (tmp_path / "dnsbunker_cti.txt").write_bytes(old)
    _patch_download(
        monkeypatch,
        b"<html><body>error code 1020: Access denied - Cloudflare</body></html>\n")
    with pytest.raises(RuntimeError, match="no acceptable domain"):
        DnsbunkerCtiSource(data_dir=tmp_path).download()
    assert (tmp_path / "dnsbunker_cti.txt").read_bytes() == old
    assert not (tmp_path / "dnsbunker_cti.txt.tmp").exists()


def test_download_valid_line_requires_acceptable_domain(tmp_path,
                                                        monkeypatch):
    """合法行判法:非空且非 # 注释行,但内容是 IP 串 / localhost → 归一
    函数拒收,不算合法行;只有注释 + 这种行时仍抛(守卫证明的是「这是
    本源的数据面」)。"""
    old = SAMPLE.encode()
    (tmp_path / "dnsbunker_cti.txt").write_bytes(old)
    _patch_download(monkeypatch, "# Title: x\n1.2.3.4\nlocalhost\n\n".encode())
    with pytest.raises(RuntimeError, match="no acceptable domain"):
        DnsbunkerCtiSource(data_dir=tmp_path).download()
    assert (tmp_path / "dnsbunker_cti.txt").read_bytes() == old
    assert not (tmp_path / "dnsbunker_cti.txt.tmp").exists()


def test_download_lands_valid_feed_byte_identical(tmp_path, monkeypatch):
    stub = SAMPLE.encode()
    _patch_download(monkeypatch, stub)
    DnsbunkerCtiSource(data_dir=tmp_path).download()
    assert (tmp_path / "dnsbunker_cti.txt").read_bytes() == stub  # 逐字节
    assert not (tmp_path / "dnsbunker_cti.txt.tmp").exists()


def test_download_sends_default_user_agent(tmp_path, monkeypatch):
    """对外身份单源点(#679):headers 恰为 {"User-Agent":
    DEFAULT_USER_AGENT}(从 ._base 导入,不抄字符串)。"""
    seen: dict = {}

    def fake(req, timeout=120):
        seen["headers"] = {"User-Agent": req.headers["User-agent"]}
        return _Resp(SAMPLE.encode())
    monkeypatch.setattr(
        "ipdb._sources._download.urllib.request.urlopen", fake)
    DnsbunkerCtiSource(data_dir=tmp_path).download()
    assert seen["headers"] == {"User-Agent": DEFAULT_USER_AGENT}


# ── harvest_keys:头注释 / 坏行计数、行 → 证据 ─────────────────

def _collect(src) -> dict[str, dict]:
    return {k: ev.to_dict() for k, ev in src.harvest_keys()}


def test_harvest_keys_counts_header_and_bad_rows_never_raises(
        tmp_path, caplog):
    """# 注释头逐行计数(不静默丢)、空行(计数前跳过)/ IP 字面量 /
    localhost / 下划线标签 / 多词垃圾:计数跳过不抛(键收集先于 IP 重建,
    一抛整轮刷新跟着失败);好行照常产出;INFO 聚合行数 / 接受 / 拒绝 /
    前三名原因对得上。"""
    caplog.set_level(logging.INFO, logger="ipdb._sources.dnsbunker_cti")
    src = _write(tmp_path)
    rows = _collect(src)
    assert set(rows) == {"phish.example.com", "scam.example.org",
                         "xn--e1afmkfd.example", "malware.example.net",
                         "fraud.example.io"}
    record = next(r for r in caplog.records
                  if "keys harvest" in r.getMessage())
    msg = record.getMessage()
    assert f"rows={GOOD_ROWS + 4 + HEADER_LINES}" in msg   # 好 + 坏 + 头注释
    assert f"accepted={GOOD_ROWS}" in msg
    assert "rejected=13" in msg
    assert f"header-comment={HEADER_LINES}" in msg
    assert "domain-rejected=4" in msg


def test_constant_blacklist_evidence_no_dates(tmp_path):
    """恒定 blacklist / malicious 证据;上游只有整份文件的 ``# Generated:``
    头、无逐行日期 → first_seen / last_seen 为 None(衰减按设计不启用,
    PR 说明);无逐行类别列 → native_categories 空、extra 空、绝无
    extra.native_type(惯例 1:本源无原生类别值可保)。"""
    src = _write(tmp_path)
    rows = _collect(src)
    ev = rows["phish.example.com"]
    assert ev["classification_type"] == "blacklist"
    assert ev["verdict"] == "malicious"
    assert ev.get("first_seen") is None
    assert ev.get("last_seen") is None
    assert ev.get("native_categories", []) == []
    assert ev.get("extra", {}) == {}
    assert all("native_type" not in r.get("extra", {}) for r in rows.values())


def test_same_domain_two_rows_no_premerge(tmp_path):
    """同域名两行不预合并(一行 = 一条库记录,spamdomains 同口径):
    证据索引 .count = 2、query_key 回 2 行。"""
    body = HEADER + "\ndual.example\ndual.example\n"
    src = _write(tmp_path, body)
    rebuild_with_keys(src)
    keys_base = tmp_path / "dnsbunker_cti.txt.strkeys.lmdb"
    assert int(count_path(keys_base).read_text()) == 2
    got = src.query_key("dual.example")
    assert len(got) == 2


# ── 类属性钉面 ────────────────────────────────────────────────

def test_class_attributes_pinned():
    s = DnsbunkerCtiSource
    assert s.name == "dnsbunker_cti"
    assert s.filename == "dnsbunker_cti.txt"       # filename 以源名开头
    assert s.stale_days == 1                       # 每小时刷数次(README 原文)
    assert s.ip_rows is False
    assert s.has_keys is True
    assert s.key_types == ("domain",)              # 钉宽声明,防改宽不红
    assert s.reliability == 0.5                    # 2026-12-23 所有者裁决(rulings-add-sources-20261223 Q4,观察期三轮)
    assert s.category == "threat"
    assert s.provenance_tier == "B"                # 自动化自营清单(2026-12-23 裁决收录)
    assert s.infra_noise_filter is False           # 显式声明:无 IP 行无物可滤
    assert s.honeypot_methodology is False
    assert s.authoritative_for == ()
    assert s.fields == ("is_malicious",)
    assert s.classification_type == "blacklist"
    assert s.verdict == "malicious"
    assert s.url == ("https://raw.githubusercontent.com/"
                     "DNSBunker/CTI/main/domains.txt")
    assert not hasattr(s, "publisher") or not s.publisher  # 无第二面,不声明
    assert not getattr(s, "republishes", ())       # 独占率全量 78.0%(2026-12-23);疑似回声,拿不准不声明转载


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
    assert int(count_path(tmp_path / "dnsbunker_cti.txt.lmdb")
               .read_text()) == 0                    # IP 库空
    keys_base = tmp_path / "dnsbunker_cti.txt.strkeys.lmdb"
    assert int(count_path(keys_base).read_text()) == GOOD_ROWS
    # query_key 逐字段
    got = src.query_key("scam.example.org")
    assert len(got) == 1
    row = got[0]
    assert row["classification_type"] == "blacklist"
    assert row["verdict"] == "malicious"
    assert row.get("native_categories", []) == []
    assert row.get("first_seen") is None
    assert src.query_key("nobody.example") == []
    # xn-- 域名照收,规范写法不变
    assert [k for k, _ in src.harvest_keys()
            if k.startswith("xn--")] == ["xn--e1afmkfd.example"]
    # 同一源重新收一遍供注册表查询(harvest_keys 是生成器,消费一次即尽)
    src2 = DnsbunkerCtiSource(data_dir=tmp_path)
    reg = Registry(sources=[src2])
    res = reg.lookup_key("phish.example.com")
    assert res["error"] is None
    voters = {d["source"] for cls in res["classifications"].values()
              for d in cls["sources"]}
    assert "dnsbunker_cti" in voters


# ── #1371:收割键类型 ⊆ key_types 声明 ──────────────────────────────

def test_harvest_key_types_within_declaration(tmp_path):
    """#1371 验收 2(decisions.md D2):harvest_keys 产出的键类型集合必须
    落在类声明 key_types 里(类型判定权威 = _revindex.key_type_of)。"""
    from ipdb import _revindex
    src = _write(tmp_path)
    seen = {_revindex.key_type_of(k) for k, _ in src.harvest_keys()}
    seen.discard(None)
    assert seen, "harvest_keys returned no canonical keys; empty set would pass any subset check (#1371 评审 P2-2)"
    assert seen <= set(DnsbunkerCtiSource.key_types)
