"""Tests for ThreatFox source — zip handling + real abuse.ch column mapping."""
import csv
import io
import zipfile
from pathlib import Path

import pytest

from ipdb._sources._download import DownloadTruncated
from ipdb._sources.threatfox import ThreatFoxSource

# A realistic abuse.ch full.csv data row (space after comma, quoted fields),
# matching the documented header:
# first_seen_utc, ioc_id, ioc_value, ioc_type, threat_type, fk_malware,
# malware_alias, malware_printable, last_seen_utc, confidence_level, ...
_IP_ROW = ('"2026-06-13 12:41:29", "1831757", "1.2.3.4:80", "ip:port", '
           '"payload_delivery", "win.vidar", "None", "Vidar", "", "75", '
           '"True", "None", "Vidar", "1", "reporter"')
_DOMAIN_ROW = ('"2026-06-13 12:41:29", "1831757", "evil.example.com", "domain", '
               '"payload_delivery", "js.clearfake", "None", "ClearFake", "", '
               '"100", "False", "None", "ClearFake", "1", "reporter"')


def _make_source(tmp_path) -> ThreatFoxSource:
    return ThreatFoxSource(data_dir=tmp_path)


class TestThreatFoxParseRow:
    def test_parses_ip_row_with_correct_columns(self, tmp_path):
        src = _make_source(tmp_path)
        row = next(csv.reader([_IP_ROW]))

        parsed = src.parse_row(row)

        assert parsed is not None
        assert parsed["_ip"] == "1.2.3.4"
        assert parsed["classification_type"] == "malware-distribution"
        assert parsed["verdict"] == "malicious"
        assert parsed["malware_name"] == "win.vidar"
        assert parsed["confidence"] == 75
        assert parsed["native_categories"] == ["payload_delivery"]
        assert parsed["extra"] == {"port": "80", "malware_printable": "Vidar",
                                  "threatfox_ioc": "1831757"}

    def test_parse_row_preserves_native_type(self, tmp_path):
        src = _make_source(tmp_path)
        # threat_type = "botnet_cc" column index 4
        row = ["2026-06-14", "1", "9.9.9.9:80", "ip:port", "botnet_cc", "trickbot",
               "", "", "", "90"]
        parsed = src.parse_row(row)
        assert parsed["classification_type"] == "c2-server"
        assert parsed["native_categories"] == ["botnet_cc"]
        assert "native_type" not in parsed["extra"]

    def test_skips_non_ip_rows(self, tmp_path):
        src = _make_source(tmp_path)
        row = next(csv.reader([_DOMAIN_ROW]))

        assert src.parse_row(row) is None

    def test_skips_short_malformed_rows(self, tmp_path):
        src = _make_source(tmp_path)
        # Real abuse.ch dump contains ragged rows; must not raise IndexError.
        assert src.parse_row([]) is None
        assert src.parse_row(["1", "2"]) is None
        assert src.parse_row(["1", "2", "3"]) is None

    def test_parse_row_ip_port_short_row_returns_none(self, tmp_path):
        # #993:4–5 列 ip:port 行须返回 None(改前 _fields 裸下标 row[4]/[5]
        # IndexError,带掉整个 IP 重建);守卫线与 harvest_keys 的 <6 对齐。
        src = _make_source(tmp_path)
        assert src.parse_row(
            ["2026-01-01T00:00:00z", "id123", "1.2.3.4:443", "ip:port"]) is None
        assert src.parse_row(
            ["2026-01-01T00:00:00z", "id123", "1.2.3.4:443", "ip:port",
             "extra"]) is None


class TestThreatFoxDownloadUnzips:
    def test_download_extracts_inner_csv_from_zip(self, tmp_path, monkeypatch):
        monkeypatch.setenv("ABUSECH_AUTH_KEY", "TESTKEY123")   # v2 认证端点(票 #159)
        # Build a valid zip containing full.csv (what abuse.ch actually serves).
        csv_body = "\n".join(["#"] * 9) + "\n" + _IP_ROW + "\n"
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
            z.writestr("full.csv", csv_body)
        zip_bytes = buf.getvalue()
        assert zip_bytes[:4] == b"PK\x03\x04"

        class _Resp:
            def __init__(self, b):
                self._b = b
                self._pos = 0
                self.headers = {}

            def read(self, n=-1):
                if n is None or n < 0:
                    data, self._pos = self._b[self._pos:], len(self._b)
                    return data
                data = self._b[self._pos:self._pos + n]
                self._pos += len(data)
                return data

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

        monkeypatch.setattr("urllib.request.urlopen",
                            lambda req, timeout=120: _Resp(zip_bytes))

        src = _make_source(tmp_path)
        src.download()

        saved = (tmp_path / "threatfox.csv").read_bytes()
        # Must be the extracted CSV, not the zip.
        assert not saved.startswith(b"PK")
        assert b"1.2.3.4" in saved

    def test_download_then_load_yields_records(self, tmp_path, monkeypatch):
        monkeypatch.setenv("ABUSECH_AUTH_KEY", "TESTKEY123")   # v2 认证端点(票 #159)
        csv_body = "\n".join(["#"] * 9) + "\n" + _IP_ROW + "\n"
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
            z.writestr("full.csv", csv_body)
        zip_bytes = buf.getvalue()

        class _Resp:
            def __init__(self, b):
                self._b = b
                self._pos = 0
                self.headers = {}

            def read(self, n=-1):
                if n is None or n < 0:
                    data, self._pos = self._b[self._pos:], len(self._b)
                    return data
                data = self._b[self._pos:self._pos + n]
                self._pos += len(data)
                return data

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

        monkeypatch.setattr("urllib.request.urlopen",
                            lambda req, timeout=120: _Resp(zip_bytes))

        src = _make_source(tmp_path)
        src.download()
        count = src.rebuild()

        assert count == 1
        assert src.query("1.2.3.4")[0]["classification_type"] == "malware-distribution"


from ipdb._sources.threatfox import ThreatFoxSource, _clean


def test_parse_row_maps_threat_type(tmp_path):
    src = ThreatFoxSource(data_dir=tmp_path)
    # columns: first_seen, ioc_id, ioc_value, ioc_type, threat_type, fk_malware, ...
    row = ["2026-06-14", "1", "5.6.7.8:443", "ip:port", "payload_delivery", "win.vidar",
           "", "", "", "100"]
    parsed = src.parse_row(row)
    assert parsed["classification_type"] == "malware-distribution"
    assert parsed["malware_name"] == "win.vidar"
    assert parsed["_ip"] == "5.6.7.8"


def test_parse_row_botnet_cc(tmp_path):
    src = ThreatFoxSource(data_dir=tmp_path)
    row = ["2026-06-14", "2", "9.9.9.9:80", "ip:port", "botnet_cc", "trickbot",
           "", "", "", "90"]
    parsed = src.parse_row(row)
    assert parsed["classification_type"] == "c2-server"


def test_threatfox_harvest_per_row_classification(tmp_path):
    from ipdb._sources.threatfox import ThreatFoxSource
    # write a 10-line abuse.ch-style file (9 header + 1 data row)
    lines = ["#hdr"] * 9 + ['"2026-01-01","ip","1.2.3.4:80","ip:port","botnet_cc","win.vidar","","","2026-01-01","85",']
    (tmp_path / "threatfox.csv").write_text("\n".join(lines) + "\n")
    s = ThreatFoxSource(data_dir=tmp_path)
    s._path = tmp_path / "threatfox.csv"
    s.rebuild()
    rec = s.query("1.2.3.4")
    assert rec[0]["classification_type"] == "c2-server"   # botnet_cc → c2-server
    assert rec[0]["malware_name"] == "win.vidar"
    assert rec[0]["confidence"] == 85
    assert rec[0]["native_categories"] == ["botnet_cc"]
    assert "native_type" not in rec[0].get("extra", {})


def test_parse_row_keeps_port_and_printable_and_last_seen(tmp_path):
    src = ThreatFoxSource(data_dir=tmp_path)
    row = ["2026-06-14", "1", "9.9.9.9:443", "ip:port", "botnet_cc", "trickbot",
           "", "TrickBot", "2026-06-20", "90",
           "True", "ref1", "init,loader", "0", "rep1"]
    parsed = src.parse_row(row)
    assert parsed["extra"]["port"] == "443"
    assert parsed["extra"]["malware_printable"] == "TrickBot"
    assert parsed["last_seen"] == "2026-06-20"
    assert parsed["tags"] == ["init", "loader"]


def test_parse_row_optional_fields_absent_when_empty(tmp_path):
    """last_seen 空、无 tags、无端口、printable=None → 键缺席，不存空值。"""
    src = ThreatFoxSource(data_dir=tmp_path)
    row = ["2026-06-14", "2", "1.2.3.4", "ip:port", "botnet_cc", "trickbot",
           "", "None", "", "90"]
    parsed = src.parse_row(row)
    assert "last_seen" not in parsed
    assert "tags" not in parsed
    assert parsed["extra"] == {"threatfox_ioc": "2"}  # ioc_id 必存,其余可选键缺席


def test_harvest_routes_new_fields_to_evidence(tmp_path):
    lines = ["#hdr"] * 9 + ['"2026-01-01","1","5.6.7.8:8080","ip:port","botnet_cc","win.vidar","","Vidar","2026-01-02","85","True","ref","init","0","rep"']
    (tmp_path / "threatfox.csv").write_text("\n".join(lines) + "\n")
    s = ThreatFoxSource(data_dir=tmp_path)
    s.rebuild()
    rec = s.query("5.6.7.8")[0]
    assert rec["last_seen"] == "2026-01-02"
    assert rec["tags"] == ["init"]
    assert rec["extra"]["port"] == "8080"
    assert rec["extra"]["malware_printable"] == "Vidar"
    assert rec["native_categories"] == ["botnet_cc"]        # 不动（F2）


def test_parse_row_stores_ioc_id(tmp_path):
    """row[1] ioc_id → extra.threatfox_ioc 溯源（URLhaus urlhaus_link 同槽位）。"""
    src = ThreatFoxSource(data_dir=tmp_path)
    row = ["2026-08-24 20:05:08", "1886405", "193.112.28.215:15443", "ip:port",
           "botnet_cc", "win.vshell", "None", "VShell", "", "100", "True",
           "None", "vshell", "1", "anonymous"]
    parsed = src.parse_row(row)
    assert parsed["extra"]["threatfox_ioc"] == "1886405"


# ── v2 认证端点迁移(票 #159,2026-10-23)──────────────────────────────
# 旧匿名出口 https://threatfox.abuse.ch/export/csv/full/ 2026-10-22 起 410;
# 迁 https://threatfox-api.abuse.ch/v2/files/exports/<KEY>/full.csv.zip,
# Auth-Key 在 URL 路径段(非 query)→ download_file 新增 secret 打码参数。

_KEY = "TESTKEY123"
_KEYED_URL = f"https://threatfox-api.abuse.ch/v2/files/exports/{_KEY}/full.csv.zip"


def _fake_urlopen(body: bytes, seen: list, *, final_url: str | None = None,
                  content_length: int | None = None):
    """urlopen 替身:seen 收集每次请求的 full_url;final_url ≠ None 模拟
    重定向落点;content_length > len(body) 模拟传输层截断。"""

    class _Resp:
        def __init__(self):
            self._pos = 0
            self.headers = (
                {"Content-Length": str(content_length)} if content_length else {})

        def geturl(self):
            return final_url or seen[-1]

        def read(self, n=-1):
            if n is None or n < 0:
                n = len(body)
            data = body[self._pos:self._pos + n]
            self._pos += len(data)
            return data

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    def fake(req, timeout=120):
        seen.append(req.full_url)
        return _Resp()

    return fake


def _zip_bytes(csv_body: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("full.csv", csv_body)
    return buf.getvalue()


class TestThreatFoxAuthExport:
    def test_download_requires_auth_key(self, tmp_path, monkeypatch):
        """缺 ABUSECH_AUTH_KEY → download() 报 RuntimeError 明文(票 #159:
        __init__ 缺省空串,不炸 import/构建;下载时才拦)。"""
        monkeypatch.delenv("ABUSECH_AUTH_KEY", raising=False)
        src = _make_source(tmp_path)
        with pytest.raises(RuntimeError, match="ABUSECH_AUTH_KEY"):
            src.download()

    def test_download_builds_keyed_url_class_attr_stays_keyless(self, tmp_path, monkeypatch):
        """keyed URL 只在 download() 内拼;url class attr 保持无 key 占位形状
        (注册表/日志/测试断言面只见占位,票 #159 泄 key 防护)。"""
        monkeypatch.setenv("ABUSECH_AUTH_KEY", _KEY)
        body = _zip_bytes("\n".join(["#"] * 9) + "\n" + _IP_ROW + "\n")
        seen: list[str] = []
        monkeypatch.setattr("urllib.request.urlopen", _fake_urlopen(body, seen))
        src = _make_source(tmp_path)
        src.download()
        assert seen == [_KEYED_URL]
        assert src.url == "https://threatfox-api.abuse.ch/v2/files/exports/full.csv.zip"
        assert _KEY not in src.url
        saved = (tmp_path / "threatfox.csv").read_bytes()
        assert not saved.startswith(b"PK") and b"1.2.3.4" in saved

    def test_download_rejects_200_ok_bad_body_keeps_old_evidence(self, tmp_path, monkeypatch):
        """200-OK-坏体守卫(Phase 3 step 8 惯例):v2 错误页也是 200,坏体
        不得替换旧证据——既非 PK zip 亦无 first_seen_utc 列头 → RuntimeError。"""
        monkeypatch.setenv("ABUSECH_AUTH_KEY", _KEY)
        old = b"# previous-good-evidence\n"
        (tmp_path / "threatfox.csv").write_bytes(old)
        monkeypatch.setattr(
            "urllib.request.urlopen",
            _fake_urlopen(b"<html>login required</html>", []))
        src = _make_source(tmp_path)
        with pytest.raises(RuntimeError, match="threatfox payload"):
            src.download()
        assert (tmp_path / "threatfox.csv").read_bytes() == old   # 旧证据未灭失
        assert not (tmp_path / "threatfox.zip").exists()          # scratch 已清

    def test_download_truncation_error_masks_key(self, tmp_path, monkeypatch):
        """截断报错串里 keyed URL 打码:key 不入消息体,*** 代位(票 #159 P0)。"""
        monkeypatch.setenv("ABUSECH_AUTH_KEY", _KEY)
        monkeypatch.setattr(
            "urllib.request.urlopen",
            _fake_urlopen(b"PK" + b"x" * 498, [], content_length=1000))
        src = _make_source(tmp_path)
        with pytest.raises(DownloadTruncated) as ei:
            src.download()
        assert _KEY not in str(ei.value)
        assert "***" in str(ei.value)


# ── #571 上游行错位(2026-11-28)─────────────────────────
# 生产镜像实测(2026-08-31 快照):abuse.ch 用 `", "`(逗号+空格)分隔
# 且全字段带引号——引号前有空格时 naive csv.reader 不激活引号,字段内
# 含逗号的 malware_alias / tags 被拆成多列,右移 last_seen_utc /
# confidence_level(9,136 条 ip:port 行 last_seen 槽是别名)。夹具照镜像
# 第 15 行(1891659)的行形:别名段原样抄,last_seen 值是造的(真实行为空,
# 造一个值才钉得住归位);第二条把镜像第 10 行的 domain 行(1891666)改成
# ip:port 并换了地址,标签段原样抄。钉 harvest 走 skipinitialspace=True 后
# 各列归位;变异(去掉 skipinitialspace)→ 本组用例红。
_MULTICOMMA_ALIAS_ROW = (
    '"2026-08-31 05:05:06", "1891659", "106.15.10.2:5672", "ip:port", '
    '"botnet_cc", "win.cobalt_strike", '
    '"Agentemis,BEACON,CobaltStrike,cobeacon", "Cobalt Strike", '
    '"2026-08-30 11:00:00", "100", "True", "None", '
    '"cobaltstrike", "1", "anonymous"')
_MULTICOMMA_TAGS_ROW = (
    '"2026-08-31 05:41:16", "1891666", "203.0.113.9:8080", "ip:port", '
    '"botnet_cc", "php.shin_webshell", "None", "php.shin_webshell", "", '
    '"50", "True", "None", '
    '"Cloudflare,GIF,PHP,webshell,WordPress", "0", "xscon"')


def test_harvest_multicomma_alias_columns_stay_aligned(tmp_path):
    """malware_alias 含逗号的行:last_seen / confidence 不再被右移(#571)。
    变异证据:harvest 去掉 skipinitialspace → 行拆 18 列,last_seen 槽
    变 "CobaltStrike"、confidence 解析失败退 50 → 本用例红。"""
    lines = ["#hdr"] * 9 + [_MULTICOMMA_ALIAS_ROW]
    (tmp_path / "threatfox.csv").write_text("\n".join(lines) + "\n")
    s = ThreatFoxSource(data_dir=tmp_path)
    s.rebuild()
    rec = s.query("106.15.10.2")[0]
    assert rec["last_seen"] == "2026-08-30 11:00:00"
    assert rec["confidence"] == 100          # 变异下退 50
    assert rec["extra"]["malware_printable"] == "Cobalt Strike"
    assert rec["extra"]["threatfox_ioc"] == "1891659"


def test_harvest_multicomma_tags_kept_whole(tmp_path):
    """tags 含逗号的行:tags 整体保留,不只剩首段(#571)。变异证据:去
    skipinitialspace → tags 只余 "Cloudflare" 一段 → 本用例红。"""
    lines = ["#hdr"] * 9 + [_MULTICOMMA_TAGS_ROW]
    (tmp_path / "threatfox.csv").write_text("\n".join(lines) + "\n")
    s = ThreatFoxSource(data_dir=tmp_path)
    s.rebuild()
    rec = s.query("203.0.113.9")[0]
    assert rec["tags"] == ["Cloudflare", "GIF", "PHP", "webshell", "WordPress"]
    assert not rec.get("last_seen")          # 上游该行本就空;不被挤位


def test_harvest_ip_logs_dropped_and_short_row(tmp_path, caplog):
    # #1198 E:ip 遍聚合日志的 dropped / short-row 两个字段此前无测试断言。
    # 夹具混入一条不足 6 列的 ip:port 短行:dropped = rows - accepted,
    # short-row 是其中分项;注释掉 harvest 里的短行判断本条会红。
    import logging
    import re

    from ipdb._sources.threatfox import ThreatFoxSource

    lines = ["#hdr"] * 9 + [
        '"2026-01-01","ip","1.2.3.4:80","ip:port","botnet_cc","win.vidar","","","2026-01-01","85",',
        '"2026-01-02","id9","5.6.7.8:443","ip:port"',  # 4 列短行(#993 守卫线)
    ]
    (tmp_path / "threatfox.csv").write_text("\n".join(lines) + "\n")
    s = ThreatFoxSource(data_dir=tmp_path)
    s._path = tmp_path / "threatfox.csv"
    with caplog.at_level(logging.INFO, logger="ipdb._sources.threatfox"):
        s.rebuild()
    recs = [r for r in caplog.records
            if r.getMessage().startswith("threatfox ip harvest:")]
    assert recs, "ip 遍缺聚合日志行"
    msg = recs[-1].getMessage()
    # rows=2(表头 9 行已 skip)、accepted=1、dropped=1(那条短行)、short-row=1
    assert re.search(r"rows=2 accepted=1 dropped=1 short-row=1$", msg), msg


# ── #1349 AI 行(offensive-ai-agent)────────────────────
# tags 列(第 12 列,逗号+空格分隔)含字面 aof / offensive-agency(不分
# 大小写)的行改判 offensive-ai-agent;带 offensive-agency 标签的行是
# offensive.agency 转载,按行可靠度压 0.50,其余 AI 行 0.60;tags 统一
# 追加 exposed-instance;智能体名标签追加到 native_categories 原文。
# 非 AI 行路径字节不变(C4/F1 摘要比对)。词表值由 #1348 登记。

import logging
import re
from datetime import datetime, timezone

from ipdb._merge import SOURCE_RELIABILITY


def _ai_row(ip="1.2.3.4:80", threat_type="botnet_cc", malware="unknown",
            tags="AOF", first_seen="2026-01-01 00:00:00"):
    """15 列 AI 行夹具,列序照 abuse.ch 表头(同 _IP_ROW)。第 7/8 列
    (malware_printable / last_seen_utc)填真值:评审 P1-1 要求 AI 行也
    走到 last_seen 与 extra,断言才有料。"""
    return (
        f'"{first_seen}", "1900001", "{ip}", "ip:port", '
        f'"{threat_type}", "{malware}", "None", "AgentX", '
        f'"2026-02-02 03:04:05", "100", '
        f'"True", "None", "{tags}", "1", "reporter"')


def _parse_one(row_str, tmp_path=None):
    src = ThreatFoxSource(data_dir=tmp_path or Path("/tmp"))
    row = next(csv.reader([row_str], skipinitialspace=True))
    return src.parse_row(row)


@pytest.fixture()
def _restore_reliability_1349():
    snap = dict(SOURCE_RELIABILITY)
    yield
    SOURCE_RELIABILITY.clear()
    SOURCE_RELIABILITY.update(snap)


class TestThreatFoxAIRows:
    def test_c1_echo_row(self, tmp_path):
        parsed = _parse_one(
            _ai_row(tags="AOF, offensive-agency, ARTEX, PentAGI"), tmp_path)
        assert parsed["classification_type"] == "offensive-ai-agent"
        assert parsed["reliability"] == 0.50
        assert parsed["confidence"] == 50   # int(r × 100),评审 P2-3
        assert "exposed-instance" in parsed["tags"]
        for t in ("AOF", "offensive-agency", "ARTEX", "PentAGI"):
            assert t in parsed["tags"]
        assert parsed["native_categories"] == ["botnet_cc", "ARTEX", "PentAGI"]
        assert parsed["malware_name"] == "unknown"
        # 评审 P1-1:AI 行不丢 last_seen 与 extra 三键,键序与非 AI 行一致
        # (port 由 parse_row 插在最前,后两个按 _fields 追加序)。
        assert parsed["last_seen"] == "2026-02-02 03:04:05"
        assert parsed["extra"] == {"port": "80", "malware_printable": "AgentX",
                                  "threatfox_ioc": "1900001"}
        assert list(parsed["extra"].keys()) == [
            "port", "malware_printable", "threatfox_ioc"]

    def test_c2_aof_only_row(self, tmp_path):
        parsed = _parse_one(_ai_row(ip="9.9.9.9:443", tags="AOF, modat"),
                            tmp_path)
        assert parsed["classification_type"] == "offensive-ai-agent"
        assert parsed["reliability"] == 0.60
        assert parsed["confidence"] == 60   # 评审 P2-3:M9 守门
        assert parsed["native_categories"] == ["botnet_cc", "modat"]
        # AI 行与非 AI 行共用 extra 段:parse_row 对 ip:port 行补 port 在最前
        assert parsed["extra"] == {"port": "443", "malware_printable": "AgentX",
                                   "threatfox_ioc": "1900001"}

    def test_c3_case_insensitive_markers(self, tmp_path):
        parsed = _parse_one(_ai_row(ip="9.9.9.10:443",
                                    tags="aof, Offensive-Agency"), tmp_path)
        assert parsed["classification_type"] == "offensive-ai-agent"
        assert parsed["reliability"] == 0.50

    def test_c4_non_ai_rows_unchanged(self, tmp_path):
        src = ThreatFoxSource(data_dir=tmp_path)
        row = next(csv.reader([_IP_ROW], skipinitialspace=True))
        parsed = src.parse_row(row)
        assert parsed["classification_type"] == "malware-distribution"
        assert "reliability" not in parsed
        row2 = next(csv.reader(
            ['"2026-01-01","1","9.9.9.9:80","ip:port","botnet_cc","t","","","","","90"'],
            skipinitialspace=True))
        assert src.parse_row(row2)["classification_type"] == "c2-server"

    def test_c5_agent_name_only_row_stays_c2(self, tmp_path, caplog):
        lines = ["#hdr"] * 9 + [
            _ai_row(ip="9.9.9.11:443", tags="ARTEX, PentAGI"),
            _ai_row(ip="9.9.9.12:443", tags="AOF"),
        ]
        (tmp_path / "threatfox.csv").write_text("\n".join(lines) + "\n")
        s = ThreatFoxSource(data_dir=tmp_path)
        with caplog.at_level(logging.INFO,
                             logger="ipdb._sources.threatfox"):
            s.rebuild()
        rec = s.query("9.9.9.11")[0]
        assert rec["classification_type"] == "c2-server"
        ai_lines = [r.getMessage() for r in caplog.records
                    if r.getMessage().startswith("threatfox ai rows:")]
        assert ai_lines, "缺 threatfox ai rows 计数行"
        assert re.search(r"ai=1 echo=0 agent-name-only=1$", ai_lines[-1]), \
            ai_lines[-1]

    def test_c6_keys_harvest_ai_row(self, tmp_path, caplog):
        lines = ["#hdr"] * 9 + [
            '"2026-01-01 00:00:00", "1900002", "evil.example.com", "domain", '
            '"botnet_cc", "unknown", "None", "None", "", "100", "True", '
            '"None", "AOF", "1", "reporter"',
        ]
        (tmp_path / "threatfox.csv").write_text("\n".join(lines) + "\n")
        s = ThreatFoxSource(data_dir=tmp_path)
        with caplog.at_level(logging.INFO,
                             logger="ipdb._sources.threatfox"):
            keys = list(s.harvest_keys())
        assert keys, "AI domain 行未产出键"
        ev = keys[0][1]
        assert ev.classification_type == "offensive-ai-agent"
        assert ev.reliability == 0.60
        assert ev.extra["threatfox_ioc"] == "1900002"   # 评审 P1-1
        # 评审 P2-5:键遍尾部 ai rows 计数行也有测试钉(M11)。
        ai_lines = [r.getMessage() for r in caplog.records
                    if r.getMessage().startswith("threatfox ai rows:")]
        assert re.search(r"ai=1 echo=0 agent-name-only=0$", ai_lines[-1]), \
            ai_lines[-1]

    def test_c7_ip_harvest_ai_log_counts(self, tmp_path, caplog):
        lines = ["#hdr"] * 9 + [
            _ai_row(ip="9.9.9.20:80", tags="AOF, offensive-agency, ARTEX"),
            _ai_row(ip="9.9.9.21:80", tags="aof"),
            _ai_row(ip="9.9.9.22:80", threat_type="payload_delivery",
                    tags="PentAGI"),
        ]
        (tmp_path / "threatfox.csv").write_text("\n".join(lines) + "\n")
        s = ThreatFoxSource(data_dir=tmp_path)
        with caplog.at_level(logging.INFO,
                             logger="ipdb._sources.threatfox"):
            s.rebuild()
        ai_lines = [r.getMessage() for r in caplog.records
                    if r.getMessage().startswith("threatfox ai rows:")]
        assert re.search(r"ai=2 echo=1 agent-name-only=1$", ai_lines[-1]), \
            ai_lines[-1]

    def test_c8_exposed_instance_not_duplicated(self, tmp_path):
        # 评审 P2-8:行内已带 exposed-instance 时不重复追加。
        parsed = _parse_one(_ai_row(tags="AOF, EXPOSED-INSTANCE"), tmp_path)
        assert parsed["tags"].count("EXPOSED-INSTANCE") == 1
        assert parsed["tags"] == ["AOF", "EXPOSED-INSTANCE"]

    def test_c9_agent_name_tag_dedup(self, tmp_path):
        # 评审 P2-8:智能体名标签重复出现只留一个(按行内序去重,保原文)。
        parsed = _parse_one(_ai_row(tags="AOF, ARTEX, ARTEX, modat"), tmp_path)
        assert parsed["native_categories"] == ["botnet_cc", "ARTEX", "modat"]


def test_d3_per_row_reliability_survives_full_lookup(tmp_path,
                                                     _restore_reliability_1349):
    """#1349 D3:真源端到端——rebuild 后 Registry.lookup,行内可靠度
    盖过整源表 0.85(回声 0.50 / 独立证人 0.60);表原位注入。"""
    from ipdb import _registry as reg

    lines = ["#hdr"] * 9 + [
        _ai_row(ip="1.2.3.4:80", tags="AOF, offensive-agency, ARTEX"),
        _ai_row(ip="9.9.9.9:80", tags="AOF, modat",
                first_seen=datetime.now(timezone.utc).strftime(
                    "%Y-%m-%d %H:%M:%S")),
    ]
    (tmp_path / "threatfox.csv").write_text("\n".join(lines) + "\n")
    src = ThreatFoxSource(data_dir=tmp_path)
    src.rebuild()
    SOURCE_RELIABILITY["threatfox"] = 0.85
    registry = reg.Registry(sources=[src])

    echo = registry.lookup("1.2.3.4")
    ca = echo.classifications["offensive-ai-agent"]
    assert ca.details[0]["reliability"] == 0.50
    assert ca.confidence == 50
    # 单源用例下 corroborated 恒 False(第一手源 < 2),不是断言(评审 P2-4)
    assert echo.threat_summary()["first_hand_source_count"] == 0

    fresh = registry.lookup("9.9.9.9")
    ca2 = fresh.classifications["offensive-ai-agent"]
    assert ca2.details[0]["reliability"] == 0.60
    assert ca2.confidence == 60


# ── #1371:收割键类型 ⊆ key_types 声明 ──────────────────────────────

def test_harvest_key_types_within_declaration(tmp_path):
    """#1371 验收 2(decisions.md D2):harvest_keys 产出的键类型集合必须
    落在类声明 key_types 里;domain / url / sha256_hash 三型各喂一行。"""
    from ipdb import _revindex
    sha = "a" * 64
    lines = ["#hdr"] * 9 + [
        '"2026-01-01 00:00:00", "1", "evil.example.com", "domain", '
        '"botnet_cc", "unknown", "None", "None", "", "100", "True", '
        '"None", "AOF", "1", "reporter"',
        '"2026-01-01 00:00:00", "2", "http://phish.example/a", "url", '
        '"payload_delivery", "unknown", "None", "None", "", "100", "True", '
        '"None", "AOF", "1", "reporter"',
        f'"2026-01-01 00:00:00", "3", "{sha}", "sha256_hash", '
        '"payload_delivery", "unknown", "None", "None", "", "100", "True", '
        '"None", "AOF", "1", "reporter"',
    ]
    (tmp_path / "threatfox.csv").write_text("\n".join(lines) + "\n")
    s = ThreatFoxSource(data_dir=tmp_path)
    seen = {_revindex.key_type_of(k) for k, _ in s.harvest_keys()}
    seen.discard(None)
    assert seen == {"domain", "url", "hash"}
    assert seen <= set(ThreatFoxSource.key_types)
