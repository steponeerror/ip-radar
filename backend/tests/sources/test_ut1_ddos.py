"""UT1-Capitole ddos blacklist — Source subclass tests (#1453; keyed
domain-row-only source, ip_rows=False + has_keys=True, template:
test_netapi_domains).

Covers: the 200-OK error-page download guard (valid row = a line whose
domain survives ``normalize_domain``; zero valid rows → RuntimeError, old
file byte-untouched, no .tmp residue), the DEFAULT_USER_AGENT wire, bad-row
counting in harvest_keys (rejected/blank lines counted, never raised — key
harvest runs BEFORE the IP rebuild), the rebuild_with_keys end-to-end query
path (pinned evidence fields, IP DB pinned at zero rows, Registry.lookup_key
vote, no extra.native_type), pinned class attributes, and #1371 harvest
key-type ⊆ declaration.

Fixture rows 1-4 are real sample domains (dev/ut1_ddos-sample-20261219.txt,
2026-12-19, md5 902d488b…; fixture is a minimal slice, #1397 判例 — the
421-row upstream file never enters the test tree); rows 5+ are edge cases
(blank lines, normalize_domain-rejected domains).
"""
import logging
from pathlib import Path

import pytest

from ipdb._registry import Registry
from ipdb._sources._base import DEFAULT_USER_AGENT
from ipdb._sources._lmdb import count_path
from ipdb._sources.ut1_ddos import Ut1DdosSource
from ipdb._strkeys import rebuild_with_keys

SAMPLE = "\n".join([
    # real sample rows (2026-12-19)
    "4bidden.info",
    "agebooter.com",
    "alphastress.com",
    "anonboot.com",
    # EDGE rows: blank lines, normalize_domain-rejected domains
    "",
    "   ",
    "localhost",
    "1.2.3.4",
    "bad_host.example.com",
]) + "\n"

GOOD_ROWS = 4   # rows 1-4 above


def _write(tmp_path: Path, body: str = SAMPLE) -> Ut1DdosSource:
    (tmp_path / "ut1_ddos.domains").write_text(body)
    return Ut1DdosSource(data_dir=tmp_path)


class _Resp:
    """urlopen mock(真走 download_file 的 chunk 循环,同 test_netapi_domains)."""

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


# ── 下载守卫(200-OK 错页拒交;netapi #1281 同形)──

def test_download_rejects_empty_body_keeps_old_file(tmp_path, monkeypatch):
    old = SAMPLE.encode()
    (tmp_path / "ut1_ddos.domains").write_bytes(old)
    _patch_download(monkeypatch, b"")
    with pytest.raises(RuntimeError, match="no valid domain rows"):
        Ut1DdosSource(data_dir=tmp_path).download()
    assert (tmp_path / "ut1_ddos.domains").read_bytes() == old  # 字节不动
    assert sorted(q.name for q in tmp_path.iterdir()) == ["ut1_ddos.domains"]


def test_download_rejects_html_error_page_keeps_old_file(tmp_path, monkeypatch):
    old = SAMPLE.encode()
    (tmp_path / "ut1_ddos.domains").write_bytes(old)
    _patch_download(
        monkeypatch,
        b"<html><body>error code 1020: Access denied - Cloudflare</body></html>\n")
    with pytest.raises(RuntimeError, match="no valid domain rows"):
        Ut1DdosSource(data_dir=tmp_path).download()
    assert (tmp_path / "ut1_ddos.domains").read_bytes() == old
    assert not (tmp_path / "ut1_ddos.domains.tmp").exists()


def test_download_rejects_all_rejected_domains_keeps_old_file(tmp_path, monkeypatch):
    """行都在但全被归一函数拒收(localhost / IP 串 / 下划线标签)→ 同样算
    无合法行:守卫证明的是「这是本源的数据面」。"""
    old = SAMPLE.encode()
    (tmp_path / "ut1_ddos.domains").write_bytes(old)
    _patch_download(monkeypatch, "\n".join([
        "localhost", "203.0.113.9", "bad_host.example.com"]).encode())
    with pytest.raises(RuntimeError, match="no valid domain rows"):
        Ut1DdosSource(data_dir=tmp_path).download()
    assert (tmp_path / "ut1_ddos.domains").read_bytes() == old


def test_download_lands_valid_feed_byte_identical(tmp_path, monkeypatch):
    stub = SAMPLE.encode()
    _patch_download(monkeypatch, stub)
    Ut1DdosSource(data_dir=tmp_path).download()
    assert (tmp_path / "ut1_ddos.domains").read_bytes() == stub  # 逐字节
    assert not (tmp_path / "ut1_ddos.domains.tmp").exists()


def test_download_sends_default_user_agent(tmp_path, monkeypatch):
    """对外身份单源点(#679):headers 恰为 {"User-Agent":
    DEFAULT_USER_AGENT}(从 ._base 导入,不抄字符串)。"""
    seen: dict = {}

    def fake(req, timeout=120):
        seen["headers"] = {"User-Agent": req.headers["User-agent"]}
        return _Resp(SAMPLE.encode())
    monkeypatch.setattr(
        "ipdb._sources._download.urllib.request.urlopen", fake)
    Ut1DdosSource(data_dir=tmp_path).download()
    assert seen["headers"] == {"User-Agent": DEFAULT_USER_AGENT}


# ── harvest():纯键源钉死不产 IP 行 ─────────────────────────────

def test_harvest_yields_nothing(tmp_path):
    assert list(_write(tmp_path).harvest()) == []


# ── harvest_keys:坏行计数、行 → 证据 ────────────────────────────

def test_harvest_keys_counts_rejected_rows_never_raises(tmp_path, caplog):
    """空行跳过不计数;域名被归一函数拒收的行计数跳过不抛(键收集先于 IP
    重建,一抛整轮刷新跟着失败);好行照常产出;INFO 聚合行数 / 接受 /
    拒绝 / 前三名原因对得上。"""
    caplog.set_level(logging.INFO, logger="ipdb._sources.ut1_ddos")
    src = _write(tmp_path)
    rows = {k: ev.to_dict() for k, ev in src.harvest_keys()}
    assert set(rows) == {"4bidden.info", "agebooter.com",
                         "alphastress.com", "anonboot.com"}
    record = next(r for r in caplog.records
                  if "keys harvest" in r.getMessage())
    assert "rows=7" in record.getMessage()          # 空白 2 行不计
    assert f"accepted={GOOD_ROWS}" in record.getMessage()
    assert "rejected=3" in record.getMessage()
    assert "domain-rejected=3" in record.getMessage()


def test_evidence_fields_pinned(tmp_path):
    """逐字段钉死:分类 ddos、判定 malicious、native_categories 原样 ddos
    (子清单名承载语义)、无时间戳字段、extra 不产 native_type。"""
    src = _write(tmp_path)
    rows = {k: ev.to_dict() for k, ev in src.harvest_keys()}
    ev = rows["4bidden.info"]
    assert ev["classification_type"] == "ddos"
    assert ev["verdict"] == "malicious"
    assert ev["native_categories"] == ["ddos"]
    assert "first_seen" not in ev
    assert "last_seen" not in ev
    assert "native_type" not in ev.get("extra", {})
    assert all("native_type" not in r.get("extra", {}) for r in rows.values())


# ── 端到端:rebuild_with_keys + 查询路径 ─────────────────────────

def test_end_to_end_rebuild_query_and_registry_lookup(tmp_path):
    """rebuild_with_keys 之后:证据索引 .count == 好行数、query_key 逐字段
    对上、IP 库恒 0 行、Registry.lookup_key 的分类里有本源一票;查不存在
    的键回 []。"""
    src = _write(tmp_path)
    ip_rows = rebuild_with_keys(src)
    assert ip_rows == 0                              # harvest() 恒空
    assert int(count_path(tmp_path / "ut1_ddos.domains.lmdb")
               .read_text()) == 0                    # IP 库空
    keys_base = tmp_path / "ut1_ddos.domains.strkeys.lmdb"
    assert int(count_path(keys_base).read_text()) == GOOD_ROWS
    got = src.query_key("agebooter.com")
    assert len(got) == 1
    row = got[0]
    assert row["classification_type"] == "ddos"
    assert row["verdict"] == "malicious"
    assert row["native_categories"] == ["ddos"]
    assert src.query_key("nobody.example") == []
    # 同一源重新收一遍供注册表查询(harvest_keys 是生成器,消费一次即尽)
    src2 = Ut1DdosSource(data_dir=tmp_path)
    reg = Registry(sources=[src2])
    res = reg.lookup_key("agebooter.com")
    assert res["error"] is None
    voters = {d["source"] for cls in res["classifications"].values()
              for d in cls["sources"]}
    assert "ut1_ddos" in voters
    assert res["threat"] and res["threat"]["verdict"] == "malicious"


def test_duplicate_domain_two_lines_two_evidence_rows(tmp_path):
    """同域名两行 = 两条证据(证据索引不去重,一行证据占一个库键)。"""
    body = "dup.example\ndup.example\n"
    src = _write(tmp_path, body)
    rebuild_with_keys(src)
    keys_base = tmp_path / "ut1_ddos.domains.strkeys.lmdb"
    assert int(count_path(keys_base).read_text()) == 2
    assert len(src.query_key("dup.example")) == 2


# ── 类属性钉面 ────────────────────────────────────────────────

def test_class_attributes_pinned():
    s = Ut1DdosSource
    assert s.name == "ut1_ddos"
    assert s.filename == "ut1_ddos.domains"        # filename 以源名开头
    assert s.stale_days == 7                       # 无内部 ts;镜像仓整体周期重建,ddos 子清单自 2021-09 未变
    assert s.ip_rows is False
    assert s.has_keys is True
    assert s.key_types == ("domain",)
    assert s.reliability == 0.6                    # 工单建议值,待人裁
    assert s.category == "threat"
    assert s.classification_type == "ddos"
    assert s.verdict == "malicious"
    assert getattr(s, "publisher", "") == ""          # 无第二面,不声明(publisher
                                                      # 声明须 ≥2 源共用,单源声明启动即拦)
    assert s.infra_noise_filter is False           # 显式声明,无 IP 行无物可滤
    assert s.authoritative_for == ()
    assert s.fields == ("is_malicious",)
    assert s.url == ("https://raw.githubusercontent.com/olbat/ut1-blacklists"
                     "/master/blacklists/ddos/domains")


# ── #1371:收割键类型 ⊆ key_types 声明 ──────────────────────────────

def test_harvest_key_types_within_declaration(tmp_path):
    """#1371 验收 2:harvest_keys 产出的键类型集合必须落在类声明
    key_types 里(类型判定权威 = _revindex.key_type_of)。"""
    from ipdb import _revindex
    src = _write(tmp_path)
    seen = {_revindex.key_type_of(k) for k, _ in src.harvest_keys()}
    seen.discard(None)
    assert seen, "harvest_keys returned no canonical keys; empty set would pass any subset check"
    assert seen <= set(Ut1DdosSource.key_types)
