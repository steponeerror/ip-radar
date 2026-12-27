"""voipbl 源测试(票 #642)。

夹具行 = 2026-11-29 实抓 https://www.voipbl.org/update/ 快照逐字选出
(2,097,061 字节 / 122,337 行,sha256 fd3213bc…d8d5eb;注释 L<n> = 该
快照真实行号),覆盖表头/脏行(非全球单播)/curated infra/网段行边界。
容错面用合成行并就地标注(实抓全量零坏行,census 2026-11-29)。

注意:环回 127.0.0.1 与文档段 203.0.113.x 在 Python 里 is_global 也是
False,会被当脏行丢掉——不许拿它们当「普通行」(票 #642 任务书明令)。
"""
import logging
import os
import time
from urllib.error import URLError

import pytest

from ipdb._sources._download import CancelToken, CancelledError
from ipdb._sources.voipbl import VoipblSource

ENV_SWITCH = "IP_RADAR_INFRA_NOISE_FILTER"

# ── 实抓夹具(逐字,勿改字节)──
HEADER = "# TOTAL NETBLOCK: 122336"      # L1: 首行总数(下载守卫对账锚)
DIRTY_NON_GLOBAL = (                      # 7 个非全球单播网段(is_global=False)
    "0.0.0.0/31",        # L2
    "0.0.0.123/32",      # L3
    "0.0.3.232/32",      # L4
    "0.0.4.210/32",      # L5
    "0.1.226.64/32",     # L6
    "100.64.100.6/32",   # L54608: CGNAT 100.64/10
    "100.98.70.56/32",   # L54609: CGNAT 100.64/10
)
NORMAL_32_A = "2.12.182.239/32"           # L306: 普通 /32
NORMAL_32_B = "2.15.143.113/32"           # L307: 普通 /32
SLASH_31 = "1.24.16.48/31"                # L87: /31 行
NETBLOCK_24 = "45.83.34.0/24"             # L21856: /24 网段行(整段指控)
INFRA_9999 = "9.9.9.9/32"                 # L4510: curated infra(Quad9)
INFRA_114 = "114.114.114.114/32"          # L65572: curated infra(114DNS)
INFRA_KROOT = "193.0.14.129/32"           # L108992: curated infra(K 根)
NORMAL_32_C = "2.17.211.15/32"            # L308: 普通 /32(infra 测试对照保留行)
# curated 56 员集∩全量 = 恰上述三行(设计读数 2026-11-29);真数据全量
# 回算冒烟:122,336 − 7 − 3 = 122,326 键


def _write_feed(tmp_path, rows):
    (tmp_path / "voipbl.txt").write_text(
        "".join(r + "\n" for r in rows))


def test_harvest_skips_header_and_non_global(tmp_path, caplog):
    """A 系取数钩子直测:表头跳过、7 个非全球单播网段丢弃(harvest 车道
    逐字实抓脏行)并计一条 INFO(评审返工 #642:丢弃不留痕看不见上游
    不可路由行增多)、普通行原样 yield;Evidence 三槽按类属性,证据带
    网段范围(ip_range = 归一后网段)。"""
    _write_feed(tmp_path, [HEADER] + list(DIRTY_NON_GLOBAL) + [
        NORMAL_32_A, NORMAL_32_B, SLASH_31, NETBLOCK_24])
    s = VoipblSource(data_dir=tmp_path)
    with caplog.at_level(logging.INFO, logger="ipdb._sources.voipbl"):
        rows = list(s.harvest())
    assert len(rows) == 4
    assert [cidr for cidr, _ in rows] == [
        NORMAL_32_A, NORMAL_32_B, SLASH_31, NETBLOCK_24]
    for _cidr, ev in rows:
        assert ev.classification_type == "brute-force"
        assert ev.verdict == "malicious"
        assert ev.reliability == 0.60
        assert ev.ip_range == _cidr
    logs = [r for r in caplog.records
            if r.levelno == logging.INFO and "dropped 7" in r.getMessage()
            and "non-global" in r.getMessage()]
    assert len(logs) == 1


def test_rebuild_counts_and_query_shape(tmp_path):
    """rebuild 返回值 = 不同 CIDR 键数(Source 子类口径,= health()
    .record_count);/24 网段成员按整段指控命中,记录形状如声明面。"""
    _write_feed(tmp_path, [HEADER] + list(DIRTY_NON_GLOBAL) + [
        NORMAL_32_A, NORMAL_32_B, SLASH_31, NETBLOCK_24])
    s = VoipblSource(data_dir=tmp_path)
    assert s.rebuild() == 4
    assert s.health().record_count == 4
    hit = s.query("45.83.34.7")            # /24 成员地址
    assert hit
    assert hit[0]["classification_type"] == "brute-force"
    assert hit[0]["verdict"] == "malicious"
    assert hit[0]["reliability"] == 0.60
    # 证据带网段范围(钉住文件头声明:用户看得出是网段级指控)
    assert hit[0]["ip_range"] == NETBLOCK_24
    assert "native_type" not in hit[0].get("extra", {})   # 死约定不复发
    assert not s.query("6.6.6.6")          # 不在名单 → 无记录


def test_infra_rows_excluded_at_load_and_restore(
        tmp_path, caplog, monkeypatch):
    """全量实测含 curated infra 三行(9.9.9.9/114.114.114.114/
    193.0.14.129,curated 56 员集∩ voipbl = 恰此三行)→ 载入期排除留痕;
    非 curated 的普通行(含同段 /31、/24 网段)照常保留;关开关重建即
    原样回算复原(mtime 后移防族级增量跳过,honeypot_fyi 同款)。"""
    _write_feed(tmp_path, [HEADER] + list(DIRTY_NON_GLOBAL) + [
        NORMAL_32_A, NORMAL_32_B, NORMAL_32_C, SLASH_31, NETBLOCK_24,
        INFRA_9999, INFRA_114, INFRA_KROOT])
    s = VoipblSource(data_dir=tmp_path)
    with caplog.at_level(logging.INFO, logger="ipdb._sources._infra_filter"):
        assert s.rebuild() == 5              # 合法行 8,curated 3 被挡
    assert not s.query("9.9.9.9")
    assert not s.query("114.114.114.114")
    assert not s.query("193.0.14.129")
    assert s.query("2.17.211.15")            # 非 curated → 保留
    log = [r for r in caplog.records
           if "infra noise filter" in r.getMessage()]
    assert len(log) == 1
    msg = log[0].getMessage()
    assert "voipbl" in msg and "excluded 3" in msg
    for ip in ("9.9.9.9", "114.114.114.114", "193.0.14.129"):
        assert f"{ip}/32" in msg
    # 关开关重建 = 原样回算复原
    monkeypatch.setenv(ENV_SWITCH, "0")
    fut = time.time() + 10
    os.utime(tmp_path / "voipbl.txt", (fut, fut))
    assert s.rebuild() == 8
    assert s.query("9.9.9.9")


# ── 下载守卫(mock 公开名 urlopen,honeypot_fyi 同款 _Resp/_mock_http)──

class _Resp:
    """urlopen mock:真走 download_file 的 chunk 循环(test_honeypot_fyi
    同款;本源响应无 Content-Length,故 headers 不带该键)。"""

    def __init__(self, b):
        self._b, self._done = b, False
        self.headers = {}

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
    """成功路径:守卫(空体/表头/对账/地板)全过 → 原始字节逐字落盘
    (首行总数留盘,离线可对账),不留 scratch 残留。"""
    # 合成响应体(非实抓):总数 3 与正文 3 行自洽;合成体过不了
    # 50_000 地板,公开类属性 MIN_NETS 临时放行(非私有名,守卫测 (d)
    # 同款 monkeypatch 手法)
    body = ("\n".join(["# TOTAL NETBLOCK: 3", NORMAL_32_A, NORMAL_32_B,
                       NETBLOCK_24]) + "\n").encode()
    _mock_http(monkeypatch, body)
    monkeypatch.setattr(VoipblSource, "MIN_NETS", 1)
    s = VoipblSource(data_dir=tmp_path)
    s.download()
    assert (tmp_path / "voipbl.txt").read_bytes() == body
    assert not (tmp_path / "voipbl.txt.tmp").exists()


def test_download_rejects_count_mismatch_missing_header_blank_and_floor(
        tmp_path, monkeypatch):
    """四类拒收面,每个子情形都:抛 RuntimeError、既有好文件字节不动、
    不留 .tmp 残留(证据永不灭失,honeypot_fyi scratch 先例)。
    (a) 对账不符:首行说 5、正文只有 4 行(合成截断形);
    (b) 首行不是 # TOTAL NETBLOCK(Cloudflare 200 HTML 错误页形);
    (c) 200-OK 空体;
    (d) 对账自洽但低于地板(monkeypatch 公开类属性 MIN_NETS)。"""
    good = (NORMAL_32_A + "\n").encode()
    p = tmp_path / "voipbl.txt"
    p.write_bytes(good)
    s = VoipblSource(data_dir=tmp_path)

    # (a) 对账不符
    body = ("\n".join(["# TOTAL NETBLOCK: 5", NORMAL_32_A, NORMAL_32_B,
                       NETBLOCK_24, SLASH_31]) + "\n").encode()
    _mock_http(monkeypatch, body)
    with pytest.raises(RuntimeError, match="declared total 5"):
        s.download()
    assert p.read_bytes() == good
    assert not (tmp_path / "voipbl.txt.tmp").exists()

    # (b) 表头缺席(HTML 错误页形,合成)
    _mock_http(monkeypatch,
               b"<html><head><title>404</title></head></html>\n")
    with pytest.raises(RuntimeError, match="TOTAL NETBLOCK"):
        s.download()
    assert p.read_bytes() == good
    assert not (tmp_path / "voipbl.txt.tmp").exists()

    # (c) 200-OK 空体
    _mock_http(monkeypatch, b"")
    with pytest.raises(RuntimeError, match="Empty response"):
        s.download()
    assert p.read_bytes() == good
    assert not (tmp_path / "voipbl.txt.tmp").exists()

    # (d) 对账自洽但低于地板(合成:3 行 + 总数 3,地板临时抬到 500)
    body = ("\n".join(["# TOTAL NETBLOCK: 3", NORMAL_32_A, NORMAL_32_B,
                       NETBLOCK_24]) + "\n").encode()
    _mock_http(monkeypatch, body)
    monkeypatch.setattr(VoipblSource, "MIN_NETS", 500)
    with pytest.raises(RuntimeError, match="MIN_NETS"):
        s.download()
    assert p.read_bytes() == good
    assert not (tmp_path / "voipbl.txt.tmp").exists()


def test_harvest_normalizes_host_bits_and_rejects_overwide(tmp_path,
                                                           caplog):
    """两条解析边(评审返工 #642):①带主机位的行归一成网络地址
    (ip_network(strict=False) 同一拼写);②宽于 /15(prefixlen < 16)
    的行跳过并打 WARNING(带网段不打整行)—— 计数对账挡不住单行
    失控(上游哪天多一行 /8 照样过对账),理智线挡。"""
    _write_feed(tmp_path, [HEADER, "45.83.34.7/24", "1.0.0.0/9",
                           "45.0.0.0/8", NORMAL_32_A])
    s = VoipblSource(data_dir=tmp_path)
    with caplog.at_level(logging.WARNING, logger="ipdb._sources.voipbl"):
        rows = list(s.harvest())
    assert [cidr for cidr, _ in rows] == [NETBLOCK_24, NORMAL_32_A]
    assert rows[0][1].ip_range == NETBLOCK_24   # 归一后写证据
    warns = [r.getMessage() for r in caplog.records
             if "prefixlen < 16" in r.getMessage()]
    assert len(warns) == 2
    assert "1.0.0.0/9" in warns[0] and "45.0.0.0/8" in warns[1]
    assert "#" not in warns[0]                  # 不打整行


def test_download_network_failure_keeps_existing_and_clears_scratch(
        tmp_path, monkeypatch):
    """网络层失败 → 抛错上跳;既有好文件一字节不动、不留 .tmp 残留
    (评审返工 #642,模板 test_honeypot_fyi 同款 _boom)。"""
    good = (NORMAL_32_A + "\n").encode()
    p = tmp_path / "voipbl.txt"
    p.write_bytes(good)
    s = VoipblSource(data_dir=tmp_path)

    def _boom(req, timeout=120):
        raise OSError("simulated network failure")

    monkeypatch.setattr("ipdb._sources._download.urllib.request.urlopen",
                        _boom)
    with pytest.raises(OSError):
        s.download()
    assert p.read_bytes() == good
    assert not (tmp_path / "voipbl.txt.tmp").exists()


def test_source_declarations_pinned():
    """票 #642 档案面钉在真源类上(主会话裁决 2026-11-29:分类
    brute-force、网段整段收、r 0.60;2026-11-30 返工裁:stale_days 1
    = 调度 12h 一刷、24h 陈旧线,改回 2 此断言红)。"""
    assert VoipblSource.name == "voipbl"
    assert VoipblSource.filename == "voipbl.txt"
    assert VoipblSource.url == "https://www.voipbl.org/update/"
    assert VoipblSource.category == "threat"
    assert VoipblSource.fields == ("is_malicious",)
    assert VoipblSource.classification_type == "brute-force"
    assert VoipblSource.verdict == "malicious"
    assert VoipblSource.reliability == 0.60
    assert VoipblSource.provenance_tier == "B"
    assert VoipblSource.authoritative_for == ()
    assert VoipblSource.stale_days == 1
    assert VoipblSource.single_evidence is True
    assert VoipblSource.infra_noise_filter is True
    assert VoipblSource.MIN_NETS == 50_000
    assert not getattr(VoipblSource, "derived", False)
    assert VoipblSource.republishes == ()


def test_download_precancelled_token_keeps_old_file(tmp_path, monkeypatch):
    """#1281 并进基类后的取消边:预取消令牌 → CancelledError 原样上抛,
    零请求、预置旧文件字节不动、目录里只剩正式文件。改前即绿(共享
    下载器本就有预取消检查),钉的是基类预取消路径(review-1281 P2-2:
    urlopen 记数桩防退化成真连外网)。"""
    good = (NORMAL_32_A + "\n").encode()
    p = tmp_path / "voipbl.txt"
    p.write_bytes(good)
    s = VoipblSource(data_dir=tmp_path)
    calls = []
    monkeypatch.setattr("ipdb._sources._download.urllib.request.urlopen",
                        lambda req, timeout=30: calls.append(req))
    token = CancelToken()
    token.cancel()
    with pytest.raises(CancelledError):
        s.download(token=token)
    assert calls == []
    assert p.read_bytes() == good
    assert sorted(q.name for q in tmp_path.iterdir() if q.name != "data") == ["voipbl.txt"]  # "data"=每测数据目录夹具所建(card4 U1)


def test_download_network_failure_retries_then_succeeds(tmp_path, monkeypatch):
    """#1281 并进基类后的重试边:第一次 URLError、第二次好体 → 正常返回,
    正式文件字节等于好体,urlopen 被调 2 次(退避公开名 time.sleep 桩掉,
    不新增私名补丁)。"""
    body = ("\n".join(["# TOTAL NETBLOCK: 3", NORMAL_32_A, NORMAL_32_B,
                       NETBLOCK_24]) + "\n").encode()
    calls = []

    def _flaky_then_ok(req, timeout=120):
        calls.append(1)
        if len(calls) == 1:
            raise URLError("Connection reset by peer")
        return _Resp(body)

    monkeypatch.setattr("ipdb._sources._download.urllib.request.urlopen",
                        _flaky_then_ok)
    monkeypatch.setattr("ipdb._sources._retry.time.sleep", lambda s: None)
    # 合成体过不了 50_000 地板,公开类属性 MIN_NETS 临时放行(守卫测同款手法)
    monkeypatch.setattr(VoipblSource, "MIN_NETS", 1)
    s = VoipblSource(data_dir=tmp_path)
    s.download()
    assert (tmp_path / "voipbl.txt").read_bytes() == body
    assert len(calls) == 2
    assert sorted(q.name for q in tmp_path.iterdir() if q.name != "data") == ["voipbl.txt"]  # "data"=每测数据目录夹具所建(card4 U1)
