"""maltrail_mass_scanner 源测试(工单 #685)。

夹具行 = 2026-11-30 实抓
https://raw.githubusercontent.com/stamparm/maltrail/master/data/mass_scanner.txt
快照逐字选出(664,876 字节 / 19,323 行,sha256
6bdc232ff1a76606e05ce0f43ce92310b4bd0f17be4bc76fb9057ab2b2935b6e;
注释 L<n> = 该快照真实行号)。容错面用合成行并就地标注(合成)。

上游无时间戳、无网段行;每行一个 IPv4/IPv6 单地址,多数行尾带
``# 组织名``;脏行 = 串位的 User-Agent 字串(L16325/L16329)。
"""
import logging
import os
import time

import pytest

from ipdb._sources.maltrail_mass_scanner import MaltrailMassScannerSource

ENV_SWITCH = "IP_RADAR_INFRA_NOISE_FILTER"

# ── 实抓夹具(逐字,勿改字节)──
HEADER = ("# Copyright (c) 2014-present Maltrail developers "
          "(https://github.com/stamparm/maltrail/)")   # L1: 首行(下载守卫锚)
CMT_V4_A = "129.82.138.12 # pinger1a.netsec.colostate.edu"   # L16
CMT_V4_B = "129.82.138.31 # pinger1.netsec.colostate.edu"    # L17
NO_CMT_V4 = "45.83.64.0"                                     # L15296
CMT_V6 = "2400:6180:0:d0::1008:2001 # binaryedge.ninja"      # L8453
BLANK_LINE = "    "                                          # L22: 四个空格
DIRTY_UA = "/w00tw00t.at.ISC.SANS.DFind:)"                   # L16325: 串位 UA
# 同键三行:两条证据注释不同、一条与另一条逐字相同(累加器按整条证据
# 相等去重 → 184.105.247.238/32 恰 2 条证据)
DUP_K1 = "184.105.247.238 # scan-13k.shadowserver.org"       # L1545
DUP_K1_SAME = "184.105.247.238 # scan-13k.shadowserver.org"  # L16794(同 L1545)
DUP_K2 = "184.105.247.238 # scan-21.shadowserver.org"        # L16905
# ── 合成行(注释里标「合成」)──
SYNTH_INFRA = "8.8.8.8"          # 合成:curated infra 单址(载入面挡,harvest 照常 yield)
SYNTH_OVERWIDE = "10.0.0.0/8"    # 合成:宽网段(prefixlen < 16 理智线;兼非全球单播)
SYNTH_NON_GLOBAL = "100.64.0.1"  # 合成:CGNAT 非全球单播

BASE_ROWS = [HEADER, BLANK_LINE, DIRTY_UA,
             CMT_V4_A, CMT_V4_B, NO_CMT_V4, CMT_V6]
# BASE_ROWS 的 4 个不同键(IPv4 归一带 /32,IPv6 带 /128)
BASE_KEYS = ["129.82.138.12/32", "129.82.138.31/32", "45.83.64.0/32",
             "2400:6180:0:d0::1008:2001/128"]


def _write_feed(tmp_path, rows):
    (tmp_path / "maltrail_mass_scanner.txt").write_text(
        "".join(r + "\n" for r in rows))


def test_harvest_parses_comments_skips_noise(tmp_path):
    """注释拆分与噪声跳过:首行/空白行/脏行(UA 串)跳过;带注释行
    native_categories = [组织名],不带注释行为空;分类/判定/可靠度按
    声明面;cidr = ip_network 归一形(v4 /32、v6 /128)。"""
    _write_feed(tmp_path, BASE_ROWS)
    s = MaltrailMassScannerSource(data_dir=tmp_path)
    rows = list(s.harvest())
    assert len(rows) == 4
    by_cidr = dict(rows)
    assert sorted(by_cidr) == sorted(BASE_KEYS)
    ev = by_cidr["129.82.138.12/32"]
    assert ev.native_categories == ["pinger1a.netsec.colostate.edu"]
    assert (by_cidr["2400:6180:0:d0::1008:2001/128"].native_categories
            == ["binaryedge.ninja"])
    assert by_cidr["45.83.64.0/32"].native_categories == []
    for cidr, e in rows:
        assert e.classification_type == "scanner"
        assert e.verdict == "malicious"
        assert e.reliability == 0.60


def test_harvest_drops_non_global_and_overwide(tmp_path, caplog):
    """理智线与非全球单播:宽网段 10.0.0.0/8(prefixlen < 16,先拦)
    跳过并打 WARNING「overly wide」;CGNAT 100.64.0.1 非全球单播丢弃并
    计一条 INFO「dropped 1 non-global」;两条坏合成行恰好多出 0 对
    (curated 单址 8.8.8.8 在 harvest 照常 yield,载入面才挡,见第 4 条)。"""
    _write_feed(tmp_path, BASE_ROWS + [SYNTH_INFRA, SYNTH_OVERWIDE,
                                       SYNTH_NON_GLOBAL])
    s = MaltrailMassScannerSource(data_dir=tmp_path)
    with caplog.at_level(logging.INFO, logger="ipdb._sources.maltrail_mass_scanner"):
        rows = list(s.harvest())
    # 两条被丢合成行贡献 0 对;curated 单址照常出现在 yield 里
    assert len(rows) == 5
    cidrs = [cidr for cidr, _ in rows]
    assert "10.0.0.0/8" not in cidrs
    assert "100.64.0.1/32" not in cidrs
    assert "8.8.8.8/32" in cidrs
    infos = [r for r in caplog.records
             if r.levelno == logging.INFO and "dropped 1 non-global"
             in r.getMessage()]
    assert len(infos) == 1
    warns = [r for r in caplog.records if "overly wide" in r.getMessage()]
    assert len(warns) == 1


def test_rebuild_counts_and_query_shape(tmp_path):
    """rebuild 返回值 = v4 键数(基座 _source_base.py:228 返回 n4;
    v6 走 v6 族 env,不计入返回值/record_count);重复键三行按整条证据
    相等去重后留 2 条(scan-13k 两条逐字同 → 1 条;scan-21 注释不同 →
    第 2 条);查询形状:证据带各自 native_categories,无
    extra.native_type。"""
    _write_feed(tmp_path, BASE_ROWS + [DUP_K1, DUP_K1_SAME, DUP_K2])
    s = MaltrailMassScannerSource(data_dir=tmp_path)
    # 5 个不同键(4 v4 + 1 v6);返回值口径 = v4 族键数 4
    assert s.rebuild() == 4
    assert s.health().record_count == 4
    assert s.query("2400:6180:0:d0::1008:2001")   # v6 族照常可查
    hit = s.query("184.105.247.238")
    assert len(hit) == 2
    cats = sorted(r["native_categories"] for r in hit)
    assert cats == [["scan-13k.shadowserver.org"], ["scan-21.shadowserver.org"]]
    for r in hit:
        assert r["classification_type"] == "scanner"
        assert r["verdict"] == "malicious"
        assert r["reliability"] == 0.60
        assert "native_type" not in r.get("extra", {})   # 死约定不复发
    assert not s.query("6.6.6.6")            # 不在名单 → 无记录


def test_infra_row_excluded_at_load_and_restore(
        tmp_path, caplog, monkeypatch):
    """curated infra 单址(合成 8.8.8.8)载入期排除留痕;普通行照常
    保留;关开关重建即原样回算复原(mtime 后移防族级增量跳过,
    test_voipbl 同名测试同款)。"""
    NORMAL_EXTRA = "129.82.138.32 # pinger2.netsec.colostate.edu"   # L18
    _write_feed(tmp_path, BASE_ROWS + [SYNTH_INFRA, NORMAL_EXTRA,
                                       DUP_K1])
    s = MaltrailMassScannerSource(data_dir=tmp_path)
    with caplog.at_level(logging.INFO, logger="ipdb._sources._infra_filter"):
        assert s.rebuild() == 5              # 合法键 6,curated 1 被挡
    assert not s.query("8.8.8.8")
    assert s.query("129.82.138.32")          # 非 curated → 保留
    log = [r for r in caplog.records
           if "infra noise filter" in r.getMessage()]
    assert len(log) == 1
    msg = log[0].getMessage()
    assert "maltrail_mass_scanner" in msg and "excluded 1" in msg
    assert "8.8.8.8/32" in msg
    # 关开关重建 = 原样回算复原
    monkeypatch.setenv(ENV_SWITCH, "0")
    fut = time.time() + 10
    os.utime(tmp_path / "maltrail_mass_scanner.txt", (fut, fut))
    assert s.rebuild() == 6
    assert s.query("8.8.8.8")


# ── 下载守卫(mock 公开名 urlopen,test_voipbl / test_honeypot_fyi 同款)──

class _Resp:
    """urlopen mock:真走 download_file 的 chunk 循环(GitHub raw 带
    Content-Length,headers 带该键)。"""

    def __init__(self, b):
        self._b, self._done = b, False
        self.headers = {"Content-Length": str(len(b))}

    def read(self, n=-1):
        if self._done:
            return b""
        self._done = True
        return self._b

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def _mock_http(monkeypatch, body: bytes):
    monkeypatch.setattr(
        "ipdb._sources._download.urllib.request.urlopen",
        lambda req, timeout=120: _Resp(body))


def test_download_commits_verbatim_bytes(tmp_path, monkeypatch):
    """成功路径:守卫(空体/首行/地板)全过 → 原始字节逐字落盘,
    不留 scratch 残留。合成响应体过不了 5_000 地板,公开类属性
    MIN_ENTRIES 临时放行(守卫测 (d) 同款 monkeypatch 手法)。"""
    body = "".join(r + "\n" for r in
                   (HEADER, CMT_V4_A, CMT_V4_B, NO_CMT_V4, CMT_V6,
                    DUP_K1, DUP_K2)).encode()
    _mock_http(monkeypatch, body)
    monkeypatch.setattr(MaltrailMassScannerSource, "MIN_ENTRIES", 5)
    s = MaltrailMassScannerSource(data_dir=tmp_path)
    s.download()
    assert (tmp_path / "maltrail_mass_scanner.txt").read_bytes() == body
    assert not (tmp_path / "maltrail_mass_scanner.txt.tmp").exists()


def test_download_rejects_blank_missing_header_floor_and_404(
        tmp_path, monkeypatch):
    """四类拒收面,每个子情形都:抛 RuntimeError、既有好文件字节不动、
    不留 scratch 残留(证据永不灭失)。
    (a) 200-OK 空体;
    (b) 首行是 <html> 错误页(200-OK HTML 错误页形);
    (c) 首行是 404: Not Found(GitHub raw 404 非空体,空体守卫拦不住);
    (d) 首行合法、正文只有 2 行,MIN_ENTRIES=5 → 地板拒收。"""
    good = (CMT_V4_A + "\n").encode()
    p = tmp_path / "maltrail_mass_scanner.txt"
    p.write_bytes(good)
    s = MaltrailMassScannerSource(data_dir=tmp_path)

    # (a) 200-OK 空体
    _mock_http(monkeypatch, b"")
    with pytest.raises(RuntimeError, match="existing data file kept"):
        s.download()
    assert p.read_bytes() == good
    assert not (tmp_path / "maltrail_mass_scanner.txt.tmp").exists()

    # (b) 首行是 <html>(合成:200-OK HTML 错误页)
    _mock_http(monkeypatch,
               b"<html><head><title>404</title></head></html>\n")
    with pytest.raises(RuntimeError, match="Maltrail developers"):
        s.download()
    assert p.read_bytes() == good
    assert not (tmp_path / "maltrail_mass_scanner.txt.tmp").exists()

    # (c) 首行是 404: Not Found(合成:GitHub raw 404 响应体)
    _mock_http(monkeypatch, b"404: Not Found\n")
    with pytest.raises(RuntimeError, match="Maltrail developers"):
        s.download()
    assert p.read_bytes() == good
    assert not (tmp_path / "maltrail_mass_scanner.txt.tmp").exists()

    # (d) 首行合法但低于地板(合成正文只有 2 行)
    body = (HEADER + "\n" + CMT_V4_A + "\n" + CMT_V4_B + "\n").encode()
    _mock_http(monkeypatch, body)
    monkeypatch.setattr(MaltrailMassScannerSource, "MIN_ENTRIES", 5)
    with pytest.raises(RuntimeError, match="MIN_ENTRIES"):
        s.download()
    assert p.read_bytes() == good
    assert not (tmp_path / "maltrail_mass_scanner.txt.tmp").exists()


def test_harvest_sanity_boundary_and_hostbits(tmp_path, caplog):
    """理智线边界与主机位归一(评审建议 9b):/16 放行、/15 拦
    (现处只测过 /8);带主机位的网段 ``1.2.3.4/24`` 归一成
    ``1.2.3.0/24`` 照常入库。"""
    B16 = "52.216.0.0/16"    # 合成:全球单播 /16(宽线下界,放行)
    B15 = "52.216.0.0/15"    # 合成:同段 /15(宽线外,拦;AWS S3 段,全球单播)
    HOSTBITS = "1.2.3.4/24"  # 合成:带主机位,strict=False 归一
    _write_feed(tmp_path, BASE_ROWS + [B16, B15, HOSTBITS])
    s = MaltrailMassScannerSource(data_dir=tmp_path)
    with caplog.at_level(logging.WARNING,
                         logger="ipdb._sources.maltrail_mass_scanner"):
        rows = list(s.harvest())
    by_cidr = dict(rows)
    assert "52.216.0.0/16" in by_cidr          # /16 = 理智线边界,放行
    assert by_cidr["1.2.3.0/24"].native_categories == []   # 主机位归一入库
    assert "1.2.3.4/24" not in by_cidr
    assert "52.216.0.0/15" not in by_cidr      # /15 被拦
    warns = [r for r in caplog.records if "overly wide" in r.getMessage()]
    assert len(warns) == 1
    assert "52.216.0.0/15" in warns[0].getMessage()


def test_harvest_three_space_separator(tmp_path):
    """三空格分隔的真实行(评审建议 9c):实抓快照 L15290 逐字,
    strip() 容错 → 键、注释照常。"""
    L15290 = "167.71.13.196   # leakix.net"   # 实抓快照真实行(三空格分隔)
    _write_feed(tmp_path, BASE_ROWS + [L15290])
    s = MaltrailMassScannerSource(data_dir=tmp_path)
    rows = dict(s.harvest())
    assert rows["167.71.13.196/32"].native_categories == ["leakix.net"]


def test_download_network_failure_retries_then_raises(tmp_path, monkeypatch):
    """网络失败边(评审建议 9a):URLError 三次(_DOWNLOAD_RETRIES)→
    退避两次后原样抛、既有好文件字节不动(scratch 由 _download 的
    BaseException 清理);CancelledError 不重试原样上抛。"""
    import urllib.error
    from ipdb._sources._download import CancelledError
    good = (CMT_V4_A + "\n").encode()
    p = tmp_path / "maltrail_mass_scanner.txt"
    p.write_bytes(good)
    s = MaltrailMassScannerSource(data_dir=tmp_path)

    calls = []

    def _fail(req, timeout=120):
        calls.append(1)
        raise urllib.error.URLError("Connection reset by peer")

    monkeypatch.setattr(
        "ipdb._sources._download.urllib.request.urlopen", _fail)
    monkeypatch.setattr("time.sleep", lambda s: None)   # 公开名(test_cn_isp 同款;私名补丁基线不升)
    with pytest.raises(urllib.error.URLError):
        s.download()
    assert len(calls) == 3          # 重试满 _DOWNLOAD_RETRIES 次后放弃
    assert p.read_bytes() == good   # 旧文件零触碰
    assert not (tmp_path / "maltrail_mass_scanner.txt.tmp").exists()

    # 取消不重试,原样上抛
    calls.clear()

    def _cancel(req, timeout=120):
        calls.append(1)
        raise CancelledError()

    monkeypatch.setattr(
        "ipdb._sources._download.urllib.request.urlopen", _cancel)
    with pytest.raises(CancelledError):
        s.download()
    assert len(calls) == 1
    assert p.read_bytes() == good


def test_source_declarations_pinned():
    """第 3 节属性表逐行钉住;不写 derived / self_declared_ranges /
    single_evidence;主人定声明转载 → republishes = ("scanner_ranges",)。"""
    assert MaltrailMassScannerSource.name == "maltrail_mass_scanner"
    assert MaltrailMassScannerSource.filename == "maltrail_mass_scanner.txt"
    assert MaltrailMassScannerSource.url == ("https://raw.githubusercontent.com/"
                                             "stamparm/maltrail/master/data/"
                                             "mass_scanner.txt")
    assert MaltrailMassScannerSource.category == "threat"
    assert MaltrailMassScannerSource.fields == ("is_malicious",)
    assert MaltrailMassScannerSource.classification_type == "scanner"
    assert MaltrailMassScannerSource.verdict == "malicious"
    assert MaltrailMassScannerSource.reliability == 0.60
    assert MaltrailMassScannerSource.provenance_tier == "B"
    assert MaltrailMassScannerSource.authoritative_for == ()
    assert MaltrailMassScannerSource.stale_days == 7
    assert MaltrailMassScannerSource.infra_noise_filter is True
    assert MaltrailMassScannerSource.MIN_ENTRIES == 5_000
    assert not getattr(MaltrailMassScannerSource, "derived", False)
    assert not getattr(MaltrailMassScannerSource, "self_declared_ranges", False)
    assert not getattr(MaltrailMassScannerSource, "single_evidence", False)
    # 主会话 2026-11-30 代裁:声明转载(#685 票面;PR 正文单列,可否决)
    assert MaltrailMassScannerSource.republishes == ("scanner_ranges",)
