"""PhishDestroy community blocklist — Source subclass tests (#1454;
Part of #1431 wave 2; pure domain-key source, ip_rows=False + has_keys=True).

Covers: the 200-OK download guard (first non-empty line must yield a
host that survives ``normalize_domain``; HTML / blank / no-record bodies
rejected, old file byte-untouched, no .tmp residue), the shrink guard
(new bytes × 5 < old bytes → refuse, threshold 0.2, review P2-1 —
the 20%–50% legal-drop band is pinned positive by
``test_shrink_guard_allows_legal_drop``), the
row-shape disposition table (bare / uppercase / trailing-dot / host+path
/ port / scheme forms land as domain keys with ``extra.listed_as`` for
rewritten rows; IP-literal hosts, ``normalize_domain`` rejects, blank,
``#`` comments and byte-identical duplicate lines are skipped AND
counted), pinned class attributes, no-IP-rows, source_info slots, and
the rebuild_with_keys end-to-end query path (including
Registry.lookup_key voting and no ``extra.native_type``).

Fixture rows are synthetic in the live wire shape (full file 2026-12-19:
one domain per line, 1.11% ``host/path`` rows; #1397 判例 — minimal
snippet only, never the 27 MB real file; SAMPLE 只放好行 ≤ 十行,
skip 桶集中在 SKIP_BODY,评审 P2-4/P3-3 2026-12-20)。
"""
import logging
from pathlib import Path

import pytest

from ipdb._registry import Registry
from ipdb._sources._download import CancelledError
from ipdb._sources._base import DEFAULT_USER_AGENT
from ipdb._sources._lmdb import count_path
from ipdb._sources.phishdestroy import PhishdestroySource
from ipdb._strkeys import rebuild_with_keys

SAMPLE = "\n".join([
    # 裸域名
    "destroyed.example.com",
    # 大写 + 末尾带点(两种归一并一行,夹具 ≤ 十行,评审 P3-3)
    "UPPER.Example.ORG.",
    # 域名/路径:取主机入键,原串进 extra.listed_as
    "0121z3.ralind.example/trs",
    # 带端口(防御分支;2026-12-19 全档实测无此形态)
    "porty.example.io:8443/signup",
    # scheme 形态(防御分支)
    "http://schemed.example.info/login",
    # :// 只在 query 侧 → head 含「/」不剥(评审 P2-4:此前最绕分支无夹具、
    # 变异三发也没打;2026-12-19 全档实测 2 行此形态)
    "host.example/a?u=http://x.y/z",
]) + "\n"

# skip 桶集中体(计数断言用;好行夹具保持 ≤ 十行):
SKIP_BODY = "\n".join([
    "destroyed.example.com",        # 逐字节重复行(与 SAMPLE 第 1 行相同)
    "203.0.113.9",                  # IP 字面量主机
    # normalize_domain 拒收:单标签 / 下划线标签 / 纯数字 TLD
    "localhost",
    "bad_host.example.com",
    "numeric.example.123",
    # 空行与注释行
    "",
    "# upstream comment line",
]) + "\n"

GOOD_ROWS = 6   # SAMPLE 全部好行
GOOD_DOMAINS = {
    "destroyed.example.com",
    "upper.example.org",           # 大写折小写 + 末尾点剥除,一行盖两分支
    "0121z3.ralind.example",
    "porty.example.io",
    "schemed.example.info",
    "host.example",                # query 侧 :// 不剥,主机照取
}


def _write(tmp_path: Path, body: str = SAMPLE) -> PhishdestroySource:
    (tmp_path / "phishdestroy.txt").write_text(body)
    return PhishdestroySource(data_dir=tmp_path)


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
    (tmp_path / "phishdestroy.txt").write_bytes(old)
    _patch_download(monkeypatch, b"")
    with pytest.raises(RuntimeError, match="no record-shaped line"):
        PhishdestroySource(data_dir=tmp_path).download()
    assert (tmp_path / "phishdestroy.txt").read_bytes() == old   # 字节不动
    assert sorted(q.name for q in tmp_path.iterdir() if q.name != "data") == ["phishdestroy.txt"]  # "data"=每测数据目录夹具所建(card4 U1)


def test_download_rejects_html_error_page_keeps_old_file(tmp_path,
                                                         monkeypatch):
    old = SAMPLE.encode()
    (tmp_path / "phishdestroy.txt").write_bytes(old)
    _patch_download(
        monkeypatch,
        b"<html><body>error code 1020: Access denied - Cloudflare</body></html>\n")
    with pytest.raises(RuntimeError, match="no record-shaped line"):
        PhishdestroySource(data_dir=tmp_path).download()
    assert (tmp_path / "phishdestroy.txt").read_bytes() == old
    assert not (tmp_path / "phishdestroy.txt.tmp").exists()


def test_download_rejects_body_without_record_shaped_line(tmp_path,
                                                         monkeypatch):
    """首条非空行取主机后过不了 normalize_domain(这里是单标签)→ 拒,
    旧文件字节不动。"""
    old = SAMPLE.encode()
    (tmp_path / "phishdestroy.txt").write_bytes(old)
    _patch_download(monkeypatch, "notadomain\n".encode())
    with pytest.raises(RuntimeError, match="no record-shaped line"):
        PhishdestroySource(data_dir=tmp_path).download()
    assert (tmp_path / "phishdestroy.txt").read_bytes() == old


def test_shrink_guard_refuses_below_fifth(tmp_path, monkeypatch):
    """缩水守卫(阈值 0.2,评审 P2-1):盘上有旧文件、新字节数 × 5 <
    旧字节数 → 拒收,旧文件字节不动;无旧文件时不设防。"""
    old = SAMPLE.encode()
    (tmp_path / "phishdestroy.txt").write_bytes(old)
    _patch_download(monkeypatch, "a.example.com\n".encode())  # 远小于五分之一
    with pytest.raises(RuntimeError, match="shrink guard"):
        PhishdestroySource(data_dir=tmp_path).download()
    assert (tmp_path / "phishdestroy.txt").read_bytes() == old
    # 无旧文件:同样的小体照落(首建不设防;先撤掉旧文件)
    (tmp_path / "phishdestroy.txt").unlink()
    _patch_download(monkeypatch, "a.example.com\n".encode())
    PhishdestroySource(data_dir=tmp_path).download()
    assert (tmp_path / "phishdestroy.txt").read_text() == "a.example.com\n"


def test_shrink_guard_allows_legal_drop(tmp_path, monkeypatch):
    """缩水守卫正向钉(评审 P2-C):新体落在旧体的 20%–50% 之间且首行
    成形状 → 照落盘。守卫系数若回退 × 2(阈值 0.5),本用例变红——
    「比值 0.505 的合法回落被误拒」这个方向没有其他用例盖。"""
    old = (SAMPLE * 10).encode()
    (tmp_path / "phishdestroy.txt").write_bytes(old)
    new = (SAMPLE * 3).encode()   # 比值 ≈ 0.3,落在 (0.2, 0.5) 带内
    assert len(new) * 5 >= len(old) and len(new) * 2 < len(old)
    _patch_download(monkeypatch, new)
    PhishdestroySource(data_dir=tmp_path).download()
    assert (tmp_path / "phishdestroy.txt").read_bytes() == new


def test_harvest_tolerates_non_utf8_byte(tmp_path, caplog):
    """errors="replace" 钉死(评审 P3-1):文件里的非 UTF-8 字节不抛,
    该行解码成替换字符后过不了 normalize_domain → 计入
    domain-rejected,好行照收。"""
    caplog.set_level(logging.INFO, logger="ipdb._sources.phishdestroy")
    (tmp_path / "phishdestroy.txt").write_bytes(
        b"ok.example.com\n\xffbad\nfine.example.org\n")
    rows = _collect(PhishdestroySource(data_dir=tmp_path))
    assert set(rows) == {"ok.example.com", "fine.example.org"}
    info = next(r for r in caplog.records if "keys harvest" in r.getMessage())
    assert "rejected=1" in info.getMessage()
    assert "domain-rejected=1" in info.getMessage()


def test_download_lands_valid_feed_byte_identical(tmp_path, monkeypatch):
    stub = SAMPLE.encode()
    _patch_download(monkeypatch, stub)
    PhishdestroySource(data_dir=tmp_path).download()
    assert (tmp_path / "phishdestroy.txt").read_bytes() == stub   # 逐字节
    assert not (tmp_path / "phishdestroy.txt.tmp").exists()


def test_download_cancelled_cleans_scratch_keeps_old_file(tmp_path,
                                                          monkeypatch):
    old = SAMPLE.encode()
    (tmp_path / "phishdestroy.txt").write_bytes(old)
    monkeypatch.setattr(
        "ipdb._sources._download.urllib.request.urlopen",
        lambda req, timeout=120: _Resp(b"", read_exc=CancelledError))
    with pytest.raises(CancelledError):
        PhishdestroySource(data_dir=tmp_path).download()
    assert (tmp_path / "phishdestroy.txt").read_bytes() == old
    assert not (tmp_path / "phishdestroy.txt.tmp").exists()


def test_download_sends_default_user_agent(tmp_path, monkeypatch):
    seen: dict = {}

    def fake(req, timeout=120):
        seen["headers"] = {"User-Agent": req.headers["User-agent"]}
        return _Resp(SAMPLE.encode())
    monkeypatch.setattr(
        "ipdb._sources._download.urllib.request.urlopen", fake)
    PhishdestroySource(data_dir=tmp_path).download()
    assert seen["headers"] == {"User-Agent": DEFAULT_USER_AGENT}


# ── harvest_keys:行形态去向表 + 计数 ──────────────────────────

def test_row_shape_disposition_and_counts(tmp_path, caplog):
    """行形态 → 去向逐值钉死:6 条好行全落域名键(大写折小写、末尾点
    去掉、带路径 / 端口 / scheme 取主机);IP 字面量 / 归一拒收 / 重复行
    / 空行 / 注释行全部计数跳过;INFO 聚合行数 / 接受 / 拒绝对得上。"""
    caplog.set_level(logging.INFO, logger="ipdb._sources.phishdestroy")
    src = _write(tmp_path, SAMPLE + SKIP_BODY)
    rows = _collect(src)
    assert set(rows) == GOOD_DOMAINS
    record = next(r for r in caplog.records
                  if "keys harvest" in r.getMessage())
    msg = record.getMessage()
    assert "rows=11" in msg            # 6 好行 + 5 skip 行(空行/注释不进 rows)
    assert f"accepted={GOOD_ROWS}" in msg
    assert "rejected=5" in msg         # 重复 1 + IP 字面量 1 + 归一拒收 3
    assert "duplicate-line=1" in msg
    assert "ip-literal-host=1" in msg
    assert "domain-rejected=3" in msg   # blank / comment 两桶不在 top3,
    # 由 test_blank_and_comment_counts_surface_in_top_reasons 单独钉


def test_blank_and_comment_counts_surface_in_top_reasons(tmp_path, caplog):
    """纯空行 / 注释行的计数在聚合 INFO 里可见(主夹具里这两桶进不了
    top3,单独钉一次)。"""
    caplog.set_level(logging.INFO, logger="ipdb._sources.phishdestroy")
    body = "\n# header\n\nkept.example\n# tail\n\n"
    _collect(_write(tmp_path, body))
    info = next(r for r in caplog.records if "keys harvest" in r.getMessage())
    assert "rows=1" in info.getMessage()
    assert "accepted=1" in info.getMessage()
    assert "rejected=0" in info.getMessage()
    assert "blank=3" in info.getMessage()
    assert "comment=2" in info.getMessage()


def test_listed_as_carries_verbatim_original_line(tmp_path):
    """带路径 / 端口 / scheme 行:extra.listed_as = 原串整行;裸域名行
    (含大写、末尾点)没有 listed_as——归一折大小写 / 去末尾点不算
    改写。所有证据都没有 extra.native_type。"""
    rows = _collect(_write(tmp_path))
    assert rows["0121z3.ralind.example"]["extra"] == {
        "listed_as": "0121z3.ralind.example/trs"}
    assert rows["porty.example.io"]["extra"] == {
        "listed_as": "porty.example.io:8443/signup"}
    assert rows["schemed.example.info"]["extra"] == {
        "listed_as": "http://schemed.example.info/login"}
    assert rows["host.example"]["extra"] == {
        "listed_as": "host.example/a?u=http://x.y/z"}
    for dom in ("destroyed.example.com", "upper.example.org"):
        assert rows[dom].get("extra", {}) == {}, dom
    for ev in rows.values():
        assert "native_type" not in ev.get("extra", {})


def test_duplicate_byte_identical_line_kept_once(tmp_path):
    """逐字节相同的重复行只留一条(待人裁 #14 推荐落法):同域名两份
    不同证据行是「不同行」照存不预合并,但整行重复只算一次。"""
    body = "\n".join([
        "dual.example",
        "dual.example/path",        # 不同行 → 同域名两条证据(不预合并)
        "dual.example",             # 逐字节重复 → 丢弃计数
    ]) + "\n"
    src = _write(tmp_path, body)
    rebuild_with_keys(src)
    keys_base = tmp_path / "phishdestroy.txt.strkeys.lmdb"
    assert int(count_path(keys_base).read_text()) == 2
    got = src.query_key("dual.example")
    assert len(got) == 2
    assert sorted((r.get("extra", {}).get("listed_as") is not None,
                   r.get("extra", {}).get("listed_as")) for r in got) == [
        (False, None), (True, "dual.example/path")]


# ── 证据形状:判定 / 无时间戳 / 不造类别 ───────────────────────

def test_evidence_shape_no_timestamps_no_categories(tmp_path):
    """phishing / malicious;无时间戳(上游没给,mtime 不冒充
    first_seen);native_categories / tags 空;无 IP 行断言。"""
    src = _write(tmp_path)
    assert list(src.harvest()) == []        # harvest() 恒空:不产 IP 行
    rows = _collect(src)
    ev = rows["destroyed.example.com"]
    assert ev["classification_type"] == "phishing"
    assert ev["verdict"] == "malicious"
    assert "first_seen" not in ev
    assert "last_seen" not in ev
    assert ev.get("native_categories", []) == []
    assert ev.get("tags", []) == []


# ── 类属性钉面 ────────────────────────────────────────────────

def test_class_attributes_pinned():
    s = PhishdestroySource
    assert s.name == "phishdestroy"
    assert s.filename == "phishdestroy.txt"        # filename 以源名开头
    assert s.stale_days == 1                       # dataset 页「Updated Daily」
    assert s.refresh_period_h == 24                # 日更:一天只刷一次(#1169)
    assert s.ip_rows is False
    assert s.has_keys is True
    assert s.key_types == ("domain",)              # 只有域名键
    assert s.reliability == 0.5                    # 档案值,等所有者点头
    assert s.category == "threat"
    assert s.classification_type == "phishing"
    assert s.verdict == "malicious"
    assert s.provenance_tier == "B"                # 社区(wave2 任务书)
    assert s.honeypot_methodology is False
    assert s.infra_noise_filter is False           # 无 IP 行 = 无物可滤
                                                    # (netapi_domains 先例;
                                                    # 评审 P2-3,2026-12-20)
    assert s.authoritative_for == ()
    assert s.fields == ("is_malicious",)
    assert s.url == ("https://raw.githubusercontent.com/phishdestroy"
                     "/destroylist/main/community/blocklist.txt")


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
    对上、IP 库恒 0 行、Registry.lookup_key 的分类里有本源一票。"""
    src = _write(tmp_path)
    ip_rows = rebuild_with_keys(src)
    assert ip_rows == 0                              # harvest() 恒空
    assert int(count_path(tmp_path / "phishdestroy.txt.lmdb")
               .read_text()) == 0                    # IP 库空
    keys_base = tmp_path / "phishdestroy.txt.strkeys.lmdb"
    assert int(count_path(keys_base).read_text()) == GOOD_ROWS
    got = src.query_key("0121z3.ralind.example")
    assert len(got) == 1
    row = got[0]
    assert row["classification_type"] == "phishing"
    assert row["verdict"] == "malicious"
    assert row["extra"]["listed_as"] == "0121z3.ralind.example/trs"
    reg = Registry(sources=[PhishdestroySource(data_dir=tmp_path)])
    res = reg.lookup_key("0121z3.ralind.example")
    assert res["error"] is None
    assert res["classifications"]          # 查询活着,证据在
