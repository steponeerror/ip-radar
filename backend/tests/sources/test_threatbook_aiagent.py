"""threatbook_aiagent 源测试(工单 #1020)。

夹具行 = 2026-12-10 实抓
https://threatbook.cn/hubfs/Feeds/ARTEX.txt 与 .../CSAI.txt 快照逐字选出
(快照全文与响应头在文档仓 docs/reports/2026-12-10-threatbook-aiagent/
ARTEX.sample.txt / CSAI.sample.txt;首行 ``# Last updated: 2026-12-10
10:00:02`` 的偏移至少 +6h12m(排除 UTC);取 +8 的依据是发布者在北京,
结论按北京时间处理)。容错面用合成行并就地标注(合成)。

行形状 = ``IP:端口``,一行一条;同一地址多端口 = 多行,harvest 聚合成
一条证据(端口合并升序去重)。
"""
import logging
import os
from pathlib import Path
from unittest.mock import patch

import pytest

from ipdb._sources._download import CancelToken, CancelledError
from ipdb._sources.threatbook_aiagent import (
    ThreatbookAiAgentSource,
    _HEADER_RE,
)

ENV_SWITCH = "IP_RADAR_INFRA_NOISE_FILTER"

# ── 实抓夹具(逐字,勿改字节;注释 L<n> = 快照真实行号)──
HEADER = "# Last updated: 2026-12-10 10:00:02"
ARTEX_ROWS = [
    HEADER,                    # L1
    "1.15.82.253:9090",        # 仅 ARTEX(overlap 地址)
    "8.134.154.188:80",        # 同地址多端口(2 行)
    "8.134.154.188:443",
    "38.76.167.242:80",        # 同地址多端口(3 行)
    "38.76.167.242:443",
    "38.76.167.242:8444",
]
CSAI_ROWS = [
    HEADER,                    # L1(与 ARTEX 同一刻)
    "1.15.82.253:8080",        # 两表重叠地址(端口归 CSAI)
    "8.134.88.246:8080",
    "1.92.101.103:8085",
]
# 两表不同地址并集 = ARTEX 3 + CSAI 2(overlap 1 不重计)
UNION_KEYS = 5


def _write_feed(tmp_path: Path, name: str, rows):
    d = tmp_path / "threatbook_aiagent"
    d.mkdir(parents=True, exist_ok=True)
    (d / name).write_text("".join(r + "\n" for r in rows), encoding="utf-8")


def _build(tmp_path: Path) -> ThreatbookAiAgentSource:
    _write_feed(tmp_path, "ARTEX.txt", ARTEX_ROWS)
    _write_feed(tmp_path, "CSAI.txt", CSAI_ROWS)
    return ThreatbookAiAgentSource(data_dir=tmp_path)


@pytest.fixture(autouse=True)
def _no_infra_filter(monkeypatch):
    monkeypatch.setenv(ENV_SWITCH, "0")


# ── rebuild / 健康数 ──

def test_rebuild_key_count_is_union(tmp_path: Path):
    """rebuild() 键数 = 两表不同地址的并集数;record_count 同数
    (Source 子类累积器两数相等)。"""
    s = _build(tmp_path)
    assert s.rebuild() == UNION_KEYS
    assert s.health().record_count == UNION_KEYS


def test_fresh_instance_load_reopens(tmp_path: Path):
    """convention 7:新实例 load() 重开同一 env,不 double-open。"""
    s1 = _build(tmp_path)
    assert s1.rebuild() == UNION_KEYS
    s2 = ThreatbookAiAgentSource(data_dir=tmp_path)
    assert s2.load() == UNION_KEYS
    assert s2.query("8.134.88.246")


# ── 证据形状 ──

def test_artex_only_address_one_evidence(tmp_path: Path):
    """仅 ARTEX 的地址:一条证据,offensive-ai-agent/malicious,
    带 exposed-instance 标签,native_categories == ["artex"],端口升序去重,
    last_seen 为
    北京时间转 UTC 的 ISO 串,无 first_seen(#523 单时间源)。"""
    s = _build(tmp_path)
    s.rebuild()
    recs = s.query("8.134.154.188")
    assert len(recs) == 1
    r = recs[0]
    assert r["classification_type"] == "offensive-ai-agent"
    assert r["verdict"] == "malicious"
    assert "exposed-instance" in r["tags"]
    assert r["native_categories"] == ["artex"]
    assert r["extra"]["ports"] == [80, 443]          # 升序去重整数
    assert r["extra"]["feed_updated"] == "2026-12-10 10:00:02"
    assert r["last_seen"] == "2026-12-10T02:00:02+00:00"   # UTC+8 → UTC
    assert "first_seen" not in r
    assert "native_type" not in r["extra"]           # 死约定,不许回魂


def test_overlap_address_two_evidence(tmp_path: Path):
    """两表都有的地址:两条证据(各表一条,native_categories 不同),
    端口各归各的表(一个发布者两张表 = 两份观测,不并成一条),
    都带 exposed-instance 标签。"""
    s = _build(tmp_path)
    s.rebuild()
    recs = s.query("1.15.82.253")
    assert len(recs) == 2
    by_cat = {r["native_categories"][0]: r for r in recs}
    assert set(by_cat) == {"artex", "cyberstrikeai"}
    assert by_cat["artex"]["extra"]["ports"] == [9090]
    assert by_cat["cyberstrikeai"]["extra"]["ports"] == [8080]
    for r in recs:
        assert "exposed-instance" in r["tags"]


def test_multi_port_address_single_evidence(tmp_path: Path):
    """同一地址多端口多行只出一条证据(本表内聚合),ports 齐全且
    升序去重——免得一个地址在自己的组里变成好几条证据。"""
    s = _build(tmp_path)
    s.rebuild()
    recs = s.query("38.76.167.242")
    assert len(recs) == 1
    assert recs[0]["extra"]["ports"] == [80, 443, 8444]
    assert "exposed-instance" in recs[0]["tags"]


def test_bad_rows_skipped(tmp_path: Path, caplog):
    """非 ``IP:端口`` 行(合成)跳过并计数,其余照常(键数不变)。"""
    _write_feed(tmp_path, "ARTEX.txt", ARTEX_ROWS + [
        "not-an-ip:80",          # 合成:主机段不是 IP
        "1.2.3.4:notaport",      # 合成:端口段不是数字
        "1.2.3.4",               # 合成:缺端口段
        "2001:db8::1",           # 合成:裸 IPv6 无端口(rpartition 撕出尾冒号主机,评审 B-4)
        "5.6.7.8:70000",         # 合成:端口 > 65535(评审 B-4)
    ])
    _write_feed(tmp_path, "CSAI.txt", CSAI_ROWS)
    s = ThreatbookAiAgentSource(data_dir=tmp_path)
    with caplog.at_level(logging.INFO, logger="ipdb._sources.threatbook_aiagent"):
        assert s.rebuild() == UNION_KEYS     # 坏行不进键,好行不受牵连
    assert not s.query("5.6.7.8")            # 越界端口行没当成数据
    assert any("5 bad" in rec.message for rec in caplog.records)


def test_no_native_type_anywhere(tmp_path: Path):
    s = _build(tmp_path)
    s.rebuild()
    for ip in ("8.134.154.188", "1.15.82.253", "8.134.88.246"):
        for r in s.query(ip):
            assert "native_type" not in (r.get("extra") or {})


def test_utf8_bom_header_accepted(tmp_path: Path):
    """首行前带 UTF-8 BOM(\ufeff)照常解析:守卫认、feed_updated 原串
    不带 BOM(发布者哪天换带 BOM 的编辑器存盘,源不许无声断供)。"""
    _write_feed(tmp_path, "ARTEX.txt",
                ["\ufeff" + HEADER] + ARTEX_ROWS[1:])
    _write_feed(tmp_path, "CSAI.txt", CSAI_ROWS)
    s = ThreatbookAiAgentSource(data_dir=tmp_path)
    assert s.rebuild() == UNION_KEYS
    rec = s.query("8.134.154.188")[0]
    assert rec["extra"]["feed_updated"] == "2026-12-10 10:00:02"   # 无 BOM
    assert rec["last_seen"] == "2026-12-10T02:00:02+00:00"


def test_download_accepts_bom_body(tmp_path: Path):
    body = ("\ufeff" + "".join(r + "\n" for r in ARTEX_ROWS)).encode("utf-8")
    src = ThreatbookAiAgentSource(tmp_path)
    with _patch_download({"ARTEX": body, "CSAI": body}):
        src.download()
    d = tmp_path / "threatbook_aiagent"
    assert (d / "ARTEX.txt").read_bytes() == body    # 原始字节不动一个


# ── 下载守卫(首行时间戳 + 至少 1 行数据;全失败 fail-closed)──
#
# patch 走公开缝 download_file(私名 patch 计数闸 scripts/check_patch_baseline.py
# 基线只能降不能升,#557/#615),不打私名 _http_get。

def _fake_download(body_by_frag):
    def fake(url, dest, token=None, **kw):
        for frag, body in body_by_frag.items():
            if frag in url:
                if isinstance(body, Exception):
                    raise body
                dest.write_bytes(body)
                return
        raise AssertionError(f"unexpected url {url}")
    return fake


def _patch_download(body_by_frag):
    return patch("ipdb._sources.threatbook_aiagent.download_file",
                 new=_fake_download(body_by_frag))


def test_download_accepts_valid_feeds(tmp_path: Path):
    src = ThreatbookAiAgentSource(tmp_path)
    body = ("".join(r + "\n" for r in ARTEX_ROWS)).encode("utf-8")
    with _patch_download({"ARTEX": body, "CSAI": body}):
        src.download()
    d = tmp_path / "threatbook_aiagent"
    assert (d / "ARTEX.txt").read_bytes() == body
    assert (d / "CSAI.txt").read_bytes() == body
    assert not list(d.glob("*.dl"))       # scratch 不残留


def test_download_rejects_bad_header_keeps_old(tmp_path: Path):
    """首行不是 ``# Last updated:``(截断/改版)→ 该份拒收,旧文件
    字节级保留,另一份照落。"""
    src = ThreatbookAiAgentSource(tmp_path)
    d = tmp_path / "threatbook_aiagent"
    d.mkdir(parents=True)
    good = ("".join(r + "\n" for r in ARTEX_ROWS)).encode("utf-8")
    (d / "ARTEX.txt").write_bytes(good)
    (d / "CSAI.txt").write_bytes(b"old-bytes\n")
    bad_body = b"1.2.3.4:80\n"          # 无表头的半截
    with _patch_download({"ARTEX": good, "CSAI": bad_body}):
        src.download()
    assert (d / "ARTEX.txt").read_bytes() == good      # 好份照落
    assert (d / "CSAI.txt").read_bytes() == b"old-bytes\n"   # 旧份未动
    assert src.last_partial_failure == ["CSAI.txt"]


def test_download_data_line_missing_is_failure(tmp_path: Path):
    """表头对但零数据行 → 该份拒收(200 空文件不许落,echelon 先例)。"""
    src = ThreatbookAiAgentSource(tmp_path)
    d = tmp_path / "threatbook_aiagent"
    d.mkdir(parents=True)
    with _patch_download({"ARTEX": HEADER.encode() + b"\n",
                          "CSAI": HEADER.encode() + b"\n"}):
        with pytest.raises(RuntimeError, match="threatbook_aiagent"):
            src.download()
    assert not list(d.glob("*.txt"))     # 零替换
    assert not list(d.glob("*.dl"))


def test_download_all_failed_raises(tmp_path: Path):
    """两份全失败 → RuntimeError,零替换(fail-closed)。"""
    src = ThreatbookAiAgentSource(tmp_path)
    d = tmp_path / "threatbook_aiagent"
    d.mkdir(parents=True)
    (d / "ARTEX.txt").write_bytes(b"old-artex\n")
    with _patch_download({"ARTEX": RuntimeError("boom-a"),
                          "CSAI": RuntimeError("boom-c")}):
        with pytest.raises(RuntimeError, match="both"):
            src.download()
    assert (d / "ARTEX.txt").read_bytes() == b"old-artex\n"


def test_download_bad_date_header_is_failure(tmp_path: Path):
    """表头形状对但日期不可解析(9999-99-99 99:99:99)→ 该份拒收
    (评审 B-2:否则落地后 harvest strptime 抛错,源每轮重建失败)。"""
    src = ThreatbookAiAgentSource(tmp_path)
    d = tmp_path / "threatbook_aiagent"
    d.mkdir(parents=True)
    old = b"old-artex\n"
    (d / "ARTEX.txt").write_bytes(old)
    bad = b"# Last updated: 9999-99-99 99:99:99\n1.2.3.4:80\n"
    good = ("".join(r + "\n" for r in CSAI_ROWS)).encode("utf-8")
    with _patch_download({"ARTEX": bad, "CSAI": good}):
        src.download()                       # 单份失败容忍,不 raise
    assert src.last_partial_failure == ["ARTEX.txt"]
    assert (d / "ARTEX.txt").read_bytes() == old
    assert (d / "CSAI.txt").read_bytes() == good


def test_stale_days_is_daily_slot():
    """日更档钉:stale_days=1(写 2 = 48h 才拉一次,评审后主会话裁 2→1;改回 2 此处红)。
    调度周期另由 refresh_period_h = 24 声明(#1169),_period_of 走声明分支一天一刷。"""
    assert ThreatbookAiAgentSource.stale_days == 1


@pytest.mark.parametrize("victim", ["ARTEX", "CSAI"])
def test_download_cancel_inside_fetch_propagates(tmp_path, victim):
    """P2-1(评审,cloud_ranges #835 同款):取消落在任一份的取数内
    抛 → CancelledError 原样上抛、不折进 failed、旧文件字节不动、
    无 .dl 残留、last_partial_failure 哨兵不被重写。变异:去掉新增的
    ``except CancelledError: raise``(CSAI 点的取消被折进 failed,
    ARTEX 照常落地、download 正常返回)→ 对应参数红。桩走公开缝
    download_file(check_patch_baseline 计数只能降不能升)。"""
    d = tmp_path / "threatbook_aiagent"
    d.mkdir(parents=True)
    good = ("".join(r + "\n" for r in ARTEX_ROWS)).encode("utf-8")
    (d / "ARTEX.txt").write_bytes(good)
    (d / "CSAI.txt").write_bytes(b"old-csai\n")
    token = CancelToken()

    def fake(url, dest, token=None, **kw):
        if victim in url:
            token.cancel()
            raise CancelledError("cancelled inside fetch")
        dest.write_bytes(good)

    s = ThreatbookAiAgentSource(tmp_path)
    s.last_partial_failure = ["sentinel"]        # S-1:取消不清也不写
    with _patch_download({}) as _:
        pass
    with patch("ipdb._sources.threatbook_aiagent.download_file", new=fake):
        with pytest.raises(CancelledError):
            s.download(token=token)
    assert s.last_partial_failure == ["sentinel"]
    assert (d / "ARTEX.txt").read_bytes() == good
    assert (d / "CSAI.txt").read_bytes() == b"old-csai\n"
    assert not list(d.glob("*.dl"))              # scratch 清干净


def test_header_re_shape():
    """下载守卫正则:对实抓首行过,对改版行拒。"""
    assert _HEADER_RE.match(HEADER)
    assert not _HEADER_RE.match("# Last updated: 2026-12-10")      # 缺秒段
    assert not _HEADER_RE.match("# last updated: 2026-12-10 10:00:02")  # 大小写
    assert not _HEADER_RE.match("1.2.3.4:80")
