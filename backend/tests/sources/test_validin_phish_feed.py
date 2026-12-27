"""Validin phish feed — Source subclass tests (#1804; pure domain-key
phishing feed, ip_rows=False + has_keys=True; Mikhail Kasimov 的作者
策展来源混合钓鱼域名清单,MIT)。

Covers: the 200-OK download guard (first non-empty line must yield a
host that survives ``normalize_domain``; HTML / blank / no-record bodies
rejected, old file byte-untouched, no .tmp residue), the shrink guard
(new bytes × 5 < old bytes → refuse, threshold 0.2, phishdestroy
先例同款), the row-shape disposition table (bare / uppercase /
trailing-dot / IDN-Unicode / host+path / scheme+IP forms land as domain
keys with ``extra.listed_as`` for rewritten rows; IP-literal hosts,
``normalize_domain`` rejects, blank, ``#`` comments — 含上游按块
``# Reference:`` 行 — and byte-identical duplicate lines are skipped
AND counted), pinned class attributes, no-IP-rows, source_info slots,
and the rebuild_with_keys end-to-end query path (including
Registry.lookup_key voting and no ``extra.native_type``).

Fixture rows are synthetic in the live wire shape (full file 2026-12-22
via gh api raw: 2,119,050 bytes / 93,599 lines / 1,497 comment lines /
89,459 data rows; 1,434 duplicate rows (stripped 后逐字节相同,聚合
harvest 计数口径); IDN-Unicode
homoglyph rows exist and land as punycode keys via ``normalize_domain``
的 UTS-46 腿,#1001;#1397 判例 — minimal snippet only, never the
2.1 MB real file; SAMPLE 只放好行 ≤ 十行,skip 桶集中在 SKIP_BODY)。
"""
import logging
from pathlib import Path

import pytest

from ipdb._registry import Registry
from ipdb._sources._download import CancelledError
from ipdb._sources._base import DEFAULT_USER_AGENT
from ipdb._sources._lmdb import count_path
from ipdb._sources.validin_phish_feed import ValidinPhishFeedSource
from ipdb._strkeys import rebuild_with_keys

SAMPLE = "\n".join([
    # 裸域名(上游主体形态,2026-12-22 全档实测 89,459 行里绝大多数)
    "connect-app.online",
    # 大写 + 末尾带点(两种归一并一行;全档实测 133 行含大写)
    "UPPER.Signin-Apple.COM.",
    # IDN 同形字行(全档实测存在,如 mētamask.net):UTS-46 转 punycode 入键
    "mētamask.net",
    # 域名/路径:取主机入键,原串进 extra.listed_as(全档实测存在,
    # 如 somi.or.ke/ebet/)
    "phishy.example/trs",
    # scheme + IP 字面量(全档实测存在,如 http://145.249.105.19/):
    # 取主机 → IP 字面量 → 计数跳过
    "http://203.0.113.9/",
]) + "\n"

# skip 桶集中体(计数断言用;好行夹具保持 ≤ 十行,评审 P3-3 同款):
SKIP_BODY = "\n".join([
    "connect-app.online",           # 逐字节重复行(与 SAMPLE 第 1 行相同)
    "198.51.100.7",                 # 裸 IP 字面量
    # normalize_domain 拒收:单标签 / 下划线标签 / 纯数字 TLD
    "localhost",
    "bad_host.example.com",
    "numeric.example.123",
    # 空行与注释行(上游头部块 + 按块 # Reference: 行,全档 1,497 行)
    "",
    "# Reference: https://x.com/example/status/1",
]) + "\n"

GOOD_ROWS = 5   # SAMPLE 全部好行
GOOD_DOMAINS = {
    "connect-app.online",
    "upper.signin-apple.com",      # 大写折小写 + 末尾点剥除,一行盖两分支
    "xn--mtamask-w7a.net",         # IDN 同形字 → punycode(#1001 UTS-46 腿)
    "phishy.example",
}


def _write(tmp_path: Path, body: str = SAMPLE) -> ValidinPhishFeedSource:
    (tmp_path / "validin_phish_feed.txt").write_text(body)
    return ValidinPhishFeedSource(data_dir=tmp_path)


def _collect(src) -> dict[str, dict]:
    return {k: ev.to_dict() for k, ev in src.harvest_keys()}


class _Resp:
    """urlopen mock:真走 download_file 的 chunk 循环(netapi_domains
    同款桩,#1281 起桩点在共享下载器的 urlopen)。"""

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


# ── 下载守卫(#1164 形状探针 + 缩水守卫)────────────────────────

def test_download_rejects_empty_body_keeps_old_file(tmp_path, monkeypatch):
    old = SAMPLE.encode()
    (tmp_path / "validin_phish_feed.txt").write_bytes(old)
    _patch_download(monkeypatch, b"")
    with pytest.raises(RuntimeError, match="no record-shaped line"):
        ValidinPhishFeedSource(data_dir=tmp_path).download()
    assert (tmp_path / "validin_phish_feed.txt").read_bytes() == old   # 字节不动
    assert sorted(q.name for q in tmp_path.iterdir() if q.name != "data") == ["validin_phish_feed.txt"]  # "data"=每测数据目录夹具所建(card4 U1)


def test_download_rejects_html_error_page_keeps_old_file(tmp_path,
                                                         monkeypatch):
    old = SAMPLE.encode()
    (tmp_path / "validin_phish_feed.txt").write_bytes(old)
    _patch_download(
        monkeypatch,
        b"<html><body>error code 1020: Access denied - Cloudflare</body></html>\n")
    with pytest.raises(RuntimeError, match="no record-shaped line"):
        ValidinPhishFeedSource(data_dir=tmp_path).download()
    assert (tmp_path / "validin_phish_feed.txt").read_bytes() == old
    assert not (tmp_path / "validin_phish_feed.txt.tmp").exists()


def test_download_rejects_body_without_record_shaped_line(tmp_path,
                                                         monkeypatch):
    """首条非空行取主机后过不了 normalize_domain(这里是单标签)→ 拒,
    旧文件字节不动。"""
    old = SAMPLE.encode()
    (tmp_path / "validin_phish_feed.txt").write_bytes(old)
    _patch_download(monkeypatch, "notadomain\n".encode())
    with pytest.raises(RuntimeError, match="no record-shaped line"):
        ValidinPhishFeedSource(data_dir=tmp_path).download()
    assert (tmp_path / "validin_phish_feed.txt").read_bytes() == old


def test_shrink_guard_refuses_below_fifth(tmp_path, monkeypatch):
    """缩水守卫(阈值 0.2):盘上有旧文件、新字节数 × 5 < 旧字节数 → 拒
    收,旧文件字节不动;无旧文件时不设防。"""
    old = SAMPLE.encode()
    (tmp_path / "validin_phish_feed.txt").write_bytes(old)
    _patch_download(monkeypatch, "a.example.com\n".encode())  # 远小于五分之一
    with pytest.raises(RuntimeError, match="shrink guard"):
        ValidinPhishFeedSource(data_dir=tmp_path).download()
    assert (tmp_path / "validin_phish_feed.txt").read_bytes() == old
    # 无旧文件:同样的小体照落(首建不设防;先撤掉旧文件)
    (tmp_path / "validin_phish_feed.txt").unlink()
    _patch_download(monkeypatch, "a.example.com\n".encode())
    ValidinPhishFeedSource(data_dir=tmp_path).download()
    assert (tmp_path / "validin_phish_feed.txt").read_text() == "a.example.com\n"


def test_shrink_guard_allows_legal_drop(tmp_path, monkeypatch):
    """缩水守卫正向钉(评审 P2-3,phishdestroy test_shrink_guard_allows_legal_drop
    同款):新体落在旧体的 20%–50% 带内且首行成形状 → 照落盘。守卫若
    误扩成阈值 0.5,本用例变红——「合法回落被误拒」这个方向没有其他
    用例盖。"""
    old = (SAMPLE * 10).encode()
    (tmp_path / "validin_phish_feed.txt").write_bytes(old)
    new = (SAMPLE * 3).encode()   # 比值 ≈ 0.3,落在 (0.2, 0.5) 带内
    assert len(new) * 5 >= len(old) and len(new) * 2 < len(old)
    _patch_download(monkeypatch, new)
    ValidinPhishFeedSource(data_dir=tmp_path).download()
    assert (tmp_path / "validin_phish_feed.txt").read_bytes() == new


def test_download_lands_valid_feed_byte_identical(tmp_path, monkeypatch):
    stub = SAMPLE.encode()
    _patch_download(monkeypatch, stub)
    ValidinPhishFeedSource(data_dir=tmp_path).download()
    assert (tmp_path / "validin_phish_feed.txt").read_bytes() == stub   # 逐字节
    assert not (tmp_path / "validin_phish_feed.txt.tmp").exists()


def test_download_cancelled_cleans_scratch_keeps_old_file(tmp_path,
                                                          monkeypatch):
    old = SAMPLE.encode()
    (tmp_path / "validin_phish_feed.txt").write_bytes(old)
    monkeypatch.setattr(
        "ipdb._sources._download.urllib.request.urlopen",
        lambda req, timeout=120: _Resp(b"", read_exc=CancelledError))
    with pytest.raises(CancelledError):
        ValidinPhishFeedSource(data_dir=tmp_path).download()
    assert (tmp_path / "validin_phish_feed.txt").read_bytes() == old
    assert not (tmp_path / "validin_phish_feed.txt.tmp").exists()


def test_download_sends_default_user_agent(tmp_path, monkeypatch):
    seen: dict = {}

    def fake(req, timeout=120):
        seen["headers"] = {"User-Agent": req.headers["User-agent"]}
        return _Resp(SAMPLE.encode())
    monkeypatch.setattr(
        "ipdb._sources._download.urllib.request.urlopen", fake)
    ValidinPhishFeedSource(data_dir=tmp_path).download()
    assert seen["headers"] == {"User-Agent": DEFAULT_USER_AGENT}


# ── harvest_keys:行形态去向表 + 计数 ──────────────────────────

def test_row_shape_disposition_and_counts(tmp_path, caplog):
    """行形态 → 去向逐值钉死:4 条好行全落域名键(大写折小写、末尾点
    去掉、IDN 转 punycode、带路径取主机);scheme+IP 行的主机是 IP 字面
    量 → ip-literal-host 计数;裸 IP / 归一拒收 / 重复行 / 空行 / 注释行
    (含上游 # Reference: 行)全部计数跳过;INFO 聚合行数 / 接受 / 拒绝
    对得上。"""
    caplog.set_level(logging.INFO, logger="ipdb._sources.validin_phish_feed")
    src = _write(tmp_path, SAMPLE + SKIP_BODY)
    rows = _collect(src)
    assert set(rows) == GOOD_DOMAINS
    record = next(r for r in caplog.records
                  if "keys harvest" in r.getMessage())
    msg = record.getMessage()
    assert "rows=10" in msg            # 4 好行 + scheme+IP 1 + 5 skip 行
                                       # (空行/注释不进 rows)
    assert f"accepted={GOOD_ROWS - 1}" in msg   # scheme+IP 那行主机是 IP,不出键
    assert "rejected=6" in msg         # 重复 1 + IP 字面量 2 + 归一拒收 3
    assert "duplicate-line=1" in msg
    assert "ip-literal-host=2" in msg
    assert "domain-rejected=3" in msg


def test_blank_and_comment_counts_surface_in_top_reasons(tmp_path, caplog):
    """纯空行 / 注释行的计数在聚合 INFO 里可见(主夹具里这两桶进不了
    top3,单独钉一次)。"""
    caplog.set_level(logging.INFO, logger="ipdb._sources.validin_phish_feed")
    body = "\n# Reference: x\n\nkept.example\n# tail\n\n"
    _collect(_write(tmp_path, body))
    info = next(r for r in caplog.records if "keys harvest" in r.getMessage())
    assert "rows=1" in info.getMessage()
    assert "accepted=1" in info.getMessage()
    assert "rejected=0" in info.getMessage()
    assert "blank=3" in info.getMessage()
    assert "comment=2" in info.getMessage()


def test_listed_as_carries_verbatim_original_line(tmp_path):
    """带路径 / scheme 行:extra.listed_as = 原串整行;裸域名行(含大写、
    末尾点、IDN)没有 listed_as——归一折大小写 / 去末尾点 / punycode 不算
    改写。所有证据都没有 extra.native_type。"""
    rows = _collect(_write(tmp_path))
    assert rows["phishy.example"]["extra"] == {
        "listed_as": "phishy.example/trs"}
    for dom in ("connect-app.online", "upper.signin-apple.com",
                "xn--mtamask-w7a.net"):
        assert rows[dom].get("extra", {}) == {}, dom
    for ev in rows.values():
        assert "native_type" not in ev.get("extra", {})


def test_duplicate_byte_identical_line_kept_once(tmp_path):
    """逐字节相同的重复行只留一条(phishdestroy 同款口径):同域名两份
    不同证据行是「不同行」照存不预合并,但整行重复只算一次。"""
    body = "\n".join([
        "dual.example",
        "dual.example/path",        # 不同行 → 同域名两条证据(不预合并)
        "dual.example",             # 逐字节重复 → 丢弃计数
    ]) + "\n"
    src = _write(tmp_path, body)
    rebuild_with_keys(src)
    keys_base = tmp_path / "validin_phish_feed.txt.strkeys.lmdb"
    assert int(count_path(keys_base).read_text()) == 2
    got = src.query_key("dual.example")
    assert len(got) == 2
    assert sorted((r.get("extra", {}).get("listed_as") is not None,
                   r.get("extra", {}).get("listed_as")) for r in got) == [
        (False, None), (True, "dual.example/path")]


def test_query_key_missing_returns_empty(tmp_path):
    """查不存在的键回 [](keyed-source-checklist §5 断言二后半):不炸、
    不造空证据行。"""
    src = _write(tmp_path)
    rebuild_with_keys(src)
    assert src.query_key("absent.example") == []


# ── 证据形状:判定 / 无时间戳 / 不造类别 ───────────────────────

def test_evidence_shape_no_timestamps_no_categories(tmp_path):
    """phishing / malicious;无时间戳(上游没给,mtime 不冒充
    first_seen);native_categories / tags 空;无 IP 行断言。"""
    src = _write(tmp_path)
    assert list(src.harvest()) == []        # harvest() 恒空:不产 IP 行
    rows = _collect(src)
    ev = rows["connect-app.online"]
    assert ev["classification_type"] == "phishing"
    assert ev["verdict"] == "malicious"
    assert "first_seen" not in ev
    assert "last_seen" not in ev
    assert ev.get("native_categories", []) == []
    assert ev.get("tags", []) == []


# ── 类属性钉面 ────────────────────────────────────────────────

def test_class_attributes_pinned():
    s = ValidinPhishFeedSource
    assert s.name == "validin_phish_feed"
    assert s.filename == "validin_phish_feed.txt"  # filename 以源名开头
    assert s.stale_days == 14                      # 清单文件提交间隔实测 90/99 ≤14d(2026-12-22 gh api)
    assert s.refresh_period_h == 24                # 逐日尝试重刷(#1169);静默期原样重下
    assert s.ip_rows is False
    assert s.has_keys is True
    assert s.key_types == ("domain",)              # 只有域名键
    assert s.reliability == 0.6                    # 档案值(2026-12-21 dossier),已裁(所有者 2026-12-23,rulings-add-sources-20261223 Q4)
    assert s.category == "threat"
    assert s.classification_type == "phishing"
    assert s.verdict == "malicious"
    assert s.provenance_tier == "B"                # 已裁 B(所有者 2026-12-23):作者策展的来源混合(出处按块 Reference,§1.4 判据)
    assert s.honeypot_methodology is False
    assert s.infra_noise_filter is False           # 无 IP 行 = 无物可滤
                                                    # (netapi_domains /
                                                    #  phishdestroy 先例)
    assert s.authoritative_for == ()
    assert s.fields == ("is_malicious",)
    assert s.data_license == "MIT"
    assert s.url == ("https://raw.githubusercontent.com/MikhailKasimov"
                     "/validin-phish-feed/main/validin-phish-feed.txt")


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
    assert info["health"]["key_rows"] == GOOD_ROWS - 1   # scheme+IP 行不出键


def test_end_to_end_rebuild_query_and_registry_lookup(tmp_path):
    """rebuild_with_keys 之后:证据索引 .count == 出键好行数、query_key
    逐字段对上、IP 库恒 0 行、Registry.lookup_key 的分类里有本源一票。"""
    src = _write(tmp_path)
    ip_rows = rebuild_with_keys(src)
    assert ip_rows == 0                              # harvest() 恒空
    assert int(count_path(tmp_path / "validin_phish_feed.txt.lmdb")
               .read_text()) == 0                    # IP 库空
    keys_base = tmp_path / "validin_phish_feed.txt.strkeys.lmdb"
    assert int(count_path(keys_base).read_text()) == GOOD_ROWS - 1
    got = src.query_key("xn--mtamask-w7a.net")
    assert len(got) == 1
    row = got[0]
    assert row["classification_type"] == "phishing"
    assert row["verdict"] == "malicious"
    reg = Registry(sources=[ValidinPhishFeedSource(data_dir=tmp_path)])
    res = reg.lookup_key("xn--mtamask-w7a.net")
    assert res["error"] is None
    assert res["classifications"]          # 查询活着,证据在
