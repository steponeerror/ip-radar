"""ThreatDefence agentic-attack-detections — Source subclass tests (#1456,
part of #1431 wave 2).

The one source in this wave that produces IP rows AND key rows (282 IPv4
single addresses + 1 IPv6 + 69 hashes + domains/URLs), from a 10-column CSV
(``type,value,confidence,context,actor,source,source_url,reported,
review_by,framework``). Covers: the three-way row disposition (collect /
skip shared-service hosts / skip non-key types, all counted not silently
dropped), the /24 range skip (offensive-ai-agent is one observation per
host — a /24 of 256 malicious verdicts would over-count, 宁少算), the
declared-algo hash mismatch drop, the URL-row dual key (URL + derived host
domain, one evidence shared), evidence field mapping (no numeric confidence
mapping, ``review_by`` is a review deadline in ``extra`` — not
``last_seen``), the download guard, pinned class attributes, and the
rebuild_with_keys end-to-end counts.

Fixture rows are synthetic in the live wire shape (sample 2026-12-19:
2,017 data rows, 16 ``type`` values, md5 c9c90060828e2a16459e71994becc0e8).
"""
import csv
import logging
from pathlib import Path

import pytest

from ipdb._sources._lmdb import count_path
from ipdb._sources.threatdefence import ThreatdefenceSource
from ipdb._strkeys import rebuild_with_keys

_MD5_AS_SHA1 = "b" * 40            # declared md5, 40 hex digits (sha1 length)

HEADER = ("type,value,confidence,context,actor,source,source_url,reported,"
          "review_by,framework")
# 13 data rows: the 5 collected shapes + every skip class the brief names.
SAMPLE = "\n".join([
    HEADER,
    # 1: plain ipv4 → IP library
    "ipv4,203.0.113.9,medium,Payload C2,Agent-1,FBI FLASH,"
    "https://report.example/1,2026-12-15,2027-01-15,artex",
    # 2: ipv6 single address → IP library (wave-2 brief §6: collect)
    "ipv6,2400:d321:2308:1461::1,low,Agent egress,Agent-2,TD Research,"
    "https://report.example/2,2026-12-10,,cairn strix hermes",
    # 3: /24 range → skip + count cidr-range (宁少算; wave-2 brief §6)
    "ipv4,92.255.57.0/24,high,ARTEX range,Talos,ReversingLabs,"
    "https://report.example/3,2026-12-01,,artex",
    # 4: plain domain → domain key
    "domain,evil.example.com,medium,C2 domain,,TD Research,"
    "https://td.example/a,2026-12-15,2027-01-14,artex",
    # 5: shared-service domain → skip both keys, count shared-service:<host>
    "domain,api.openai.com,low,Legitimate AI model API,,TD Research,"
    "https://td.example/b,2026-12-10,,strix",
    # 6: oast.fun subdomain → skip via the shared _shared_infra suffix table
    "domain,c.oast.fun,low,OOB callback,,TD Research,"
    "https://td.example/c,2026-12-10,,strix",
    # 7: plain url → url key + derived host domain key (one evidence)
    "url,http://evil.example.com/payload.exe,medium,Payload download,"
    ",TD Research,https://td.example/d,2026-12-12,,artex",
    # 8: shared-service url → both keys skipped
    "url,https://raw.githubusercontent.com/evil/a.sh,low,Script hosting,"
    ",TD Research,https://td.example/e,2026-12-12,,cyberstrikeai",
    # 9: shared-service url on a public model host → both keys skipped
    # (评审 P1-1:上游自己标「A popular public model, so not specific」)
    "url,https://huggingface.co/ggml-org/Qwen3-4B-GGUF/resolve/main/m.gguf,"
    "low,Default model downloads,,TD Research,https://td.example/g,"
    "2026-12-12,,artex",
    # 10: sha256 → hash key
    "sha256," + "a" * 64 + ",high,Malware sample,Microsoft,Microsoft,"
    "https://ms.example/1,2026-12-14,2027-01-13,artex",
    # 11: declared md5, sha1-length value → hash-algo-mismatch (宁少算)
    "md5," + _MD5_AS_SHA1 + ",high,Malware sample,Kaspersky,Kaspersky,"
    "https://ks.example/1,2026-12-14,,artex",
    # 12: type=string → not a key space, counted
    "string,agent-beacon,low,Marker,,TD Research,"
    "https://td.example/f,2026-12-10,,artex",
    # 13: short row (2 columns < 10) → counted, never raised
    "ipv4,203.0.113.99",
]) + "\n"


def _write(tmp_path: Path, body: str = SAMPLE) -> ThreatdefenceSource:
    (tmp_path / "threatdefence.csv").write_text(body)
    return ThreatdefenceSource(data_dir=tmp_path)


class TestPinnedDeclarations:
    def test_class_attributes(self):
        s = ThreatdefenceSource(data_dir=Path("/tmp/does-not-exist-1456"))
        assert s.name == "threatdefence"
        assert s.category == "threat"
        assert s.classification_type == "offensive-ai-agent"
        assert s.verdict == "malicious"
        assert s.reliability == 0.5
        assert s.has_keys is True
        assert s.key_types == ("domain", "url", "hash")
        # brief-common-wave2 §5: ip_rows 缺省(不写 False)——IP 面有行
        assert s.ip_rows is True
        assert s.publisher == "threatdefence"
        assert s.derived is True
        assert s.provenance_tier == "C"
        assert s.honeypot_methodology is False
        assert s.infra_noise_filter is True
        assert s.stale_days == 7
        assert s.authoritative_for == ()


class TestHarvestIp:
    def test_ip_counts_and_range_skip(self, tmp_path, caplog):
        src = _write(tmp_path)
        with caplog.at_level(logging.INFO,
                             logger="ipdb._sources.threatdefence"):
            rows = list(src.harvest())
        assert len(rows) == 2                                   # v4 + v6
        assert {ip for ip, _ in rows} == {
            "203.0.113.9", "2400:d321:2308:1461::1"}
        tail = caplog.records[-1].getMessage()
        assert ("threatdefence ip harvest: rows=13 accepted=2 dropped=11 "
                in tail)
        # 丢弃分项(top=3 只报前三;逐项断言见下方 mini-fixture 用例)

    def _ip_log(self, tmp_path, body, marker, caplog):
        src = _write(tmp_path, body)
        with caplog.at_level(logging.INFO,
                             logger="ipdb._sources.threatdefence"):
            list(src.harvest())
        msg = [r.getMessage() for r in caplog.records
               if r.getMessage().startswith("threatdefence ip harvest:")][-1]
        assert marker in msg, msg

    def test_cidr_range_reason_counted(self, tmp_path, caplog):
        self._ip_log(tmp_path, HEADER + "\n"
                     "ipv4,203.0.113.9,medium,c,,s,https://s/1,2026-12-15,,a\n"
                     "ipv4,92.255.57.0/24,high,c,,s,https://s/1,2026-12-01,,a\n",
                     "dropped=1 top=cidr-range=1", caplog)

    def test_short_row_reason_counted(self, tmp_path, caplog):
        self._ip_log(tmp_path, HEADER + "\n"
                     "ipv4,203.0.113.9,medium,c,,s,https://s/1,2026-12-15,,a\n"
                     "ipv4,203.0.113.99\n",
                     "dropped=1 top=short-row=1", caplog)

    def test_non_key_type_reason_counted(self, tmp_path, caplog):
        self._ip_log(tmp_path, HEADER + "\n"
                     "ipv4,203.0.113.9,medium,c,,s,https://s/1,2026-12-15,,a\n"
                     "string,agent-beacon,low,c,,s,https://s/1,2026-12-10,,a\n",
                     "dropped=1 top=type:string=1", caplog)

    def test_ip_evidence_fields(self, tmp_path):
        src = _write(tmp_path)
        rows = {ip: ev for ip, ev in src.harvest()}
        ev = rows["203.0.113.9"]
        assert ev.classification_type == "offensive-ai-agent"
        assert ev.verdict == "malicious"
        assert ev.first_seen == "2026-12-15"
        # 三个置信度词不映射成数字(任务书:换算就是发明)
        assert ev.confidence is None
        assert ev.reliability is None                           # 整源 0.5 走类属性
        assert ev.native_categories == ["artex"]
        assert ev.extra == {
            "source": "FBI FLASH",
            "source_url": "https://report.example/1",
            "context": "Payload C2",
            "confidence": "medium",
            "review_by": "2027-01-15",                          # 复核期限,不是 last_seen
            "actor": "Agent-1",
        }
        assert "last_seen" not in ev.extra
        assert "native_type" not in ev.extra

    def test_missing_optional_columns_degrade_to_empty(self, tmp_path):
        # 评审 P2-6:上游删掉其余列时下载守卫仍放行(只守 type/value),
        # _evidence 缺列按空串处理不报错——重建继续,证据缺字段
        body = "type,value\nipv4,203.0.113.9\n"
        src = _write(tmp_path, body)
        rows = {ip: ev for ip, ev in src.harvest()}
        ev = rows["203.0.113.9"]
        assert ev.extra == {}
        assert ev.first_seen is None
        assert ev.native_categories == []

    def test_ipv6_and_multi_word_framework(self, tmp_path):
        src = _write(tmp_path)
        rows = {ip: ev for ip, ev in src.harvest()}
        ev = rows["2400:d321:2308:1461::1"]
        # 一格多值的 framework 照抄,不拆(native_categories 原文)
        assert ev.native_categories == ["cairn strix hermes"]
        assert ev.extra.get("review_by") is None                # 空列不写 extra 键


class TestHarvestKeys:
    def _build(self, tmp_path):
        src = _write(tmp_path)
        ip_rows = rebuild_with_keys(src)
        key_rows = int(count_path(src.keys_base).read_text())
        return src, ip_rows, key_rows

    def test_rebuild_counts(self, tmp_path):
        src, ip_rows, key_rows = self._build(tmp_path)
        # base rebuild 返回值 = v4 行数;v6 行走双族 sidecar(见下断言)
        assert ip_rows == 1
        assert src.query("2400:d321:2308:1461::1"), "v6 行不在库"
        # domain(1) + url 行出 url + 域名主机两个键(2) + sha256(1)
        assert key_rows == 4

    def test_domain_key_evidence(self, tmp_path):
        src, _, _ = self._build(tmp_path)
        got = src.query_key("evil.example.com")
        assert len(got) == 2        # domain 行 + url 行派生的主机域,两条证据
        ev = got[0]
        assert ev["classification_type"] == "offensive-ai-agent"
        assert ev["verdict"] == "malicious"
        assert ev["first_seen"] == "2026-12-15"
        assert ev["native_categories"] == ["artex"]
        assert ev["extra"]["source"] == "TD Research"
        assert ev["extra"]["confidence"] == "medium"
        assert "native_type" not in ev.get("extra", {})
        assert "_native_types" not in ev

    def test_url_row_produces_both_keys_one_evidence(self, tmp_path):
        src, _, _ = self._build(tmp_path)
        url_rows = src.query_key("http://evil.example.com/payload.exe")
        assert len(url_rows) == 1
        assert url_rows[0]["first_seen"] == "2026-12-12"
        host_rows = src.query_key("evil.example.com")
        # 同一份证据:url 行与派生域名行 extra 逐字段相同
        assert host_rows[-1]["extra"] == url_rows[0]["extra"]
        assert host_rows[-1]["native_categories"] == url_rows[0]["native_categories"]

    def test_hash_key_and_algo_mismatch(self, tmp_path):
        src, _, _ = self._build(tmp_path)
        got = src.query_key("sha256:" + "a" * 64)
        assert len(got) == 1
        assert got[0]["classification_type"] == "malware"
        assert got[0]["extra"]["confidence"] == "high"
        # 声明 md5、值 40 位(sha1 长度)→ 声明与长度不符,宁少算
        assert src.query_key("md5:" + _MD5_AS_SHA1) == []
        assert src.query_key("sha1:" + _MD5_AS_SHA1) == []

    def test_skips_never_reach_the_store(self, tmp_path):
        src, _, _ = self._build(tmp_path)
        assert src.query_key("api.openai.com") == []
        assert src.query_key("https://raw.githubusercontent.com/evil/a.sh") == []
        # 评审 P1-1:合法公共模型托管,网址键与派生主机域键都不出
        assert src.query_key(
            "https://huggingface.co/ggml-org/Qwen3-4B-GGUF/resolve/main/m.gguf"
        ) == []
        assert src.query_key("huggingface.co") == []
        assert src.query_key("c.oast.fun") == []
        assert src.query_key("agent-beacon") == []


class TestHarvestKeyReasons:
    def test_skip_reasons_counted(self, tmp_path, caplog):
        src = _write(tmp_path)
        with caplog.at_level(logging.INFO,
                             logger="ipdb._sources.threatdefence"):
            list(src.harvest_keys())
        tail = caplog.records[-1].getMessage()
        # rows=13 accepted=3(域名 / 网址 / sha256 行)dropped=10
        assert ("threatdefence keys harvest: rows=13 accepted=3 dropped=10 "
                in tail)
        # 丢弃分项(top=3 只报前三;逐项断言见下方 mini-fixture 用例)

    def _keys_log(self, tmp_path, body, marker, caplog):
        src = _write(tmp_path, body)
        with caplog.at_level(logging.INFO,
                             logger="ipdb._sources.threatdefence"):
            list(src.harvest_keys())
        msg = [r.getMessage() for r in caplog.records
               if r.getMessage().startswith("threatdefence keys harvest:")][-1]
        assert marker in msg, msg

    _GOOD_KEY_ROW = ("domain,evil.example.com,medium,c,,s,https://s/1,"
                     "2026-12-15,,a\n")

    def test_shared_service_domain_reason(self, tmp_path, caplog):
        self._keys_log(tmp_path, HEADER + "\n" + self._GOOD_KEY_ROW +
                       "domain,api.openai.com,low,c,,s,https://s/1,"
                       "2026-12-10,,a\n",
                       "dropped=1 top=shared-service:api.openai.com=1", caplog)

    def test_shared_service_parent_domain_suffix(self, tmp_path, caplog):
        # 名单主机的一级子域同名单(父域后缀匹配,名单写成模块常量的原因之一)
        self._keys_log(tmp_path, HEADER + "\n" + self._GOOD_KEY_ROW +
                       "domain,mirror.pypi.org,low,c,,s,https://s/1,"
                       "2026-12-10,,a\n",
                       "dropped=1 top=shared-service:mirror.pypi.org=1", caplog)

    def test_shared_infra_suffix_reason(self, tmp_path, caplog):
        # c.oast.fun 走共享 _shared_infra 后缀表(#1455 单一份)
        self._keys_log(tmp_path, HEADER + "\n" + self._GOOD_KEY_ROW +
                       "domain,c.oast.fun,low,c,,s,https://s/1,"
                       "2026-12-10,,a\n",
                       "dropped=1 top=shared-infrastructure:oast.fun=1", caplog)

    def test_shared_service_url_reason(self, tmp_path, caplog):
        self._keys_log(tmp_path, HEADER + "\n" + self._GOOD_KEY_ROW +
                       "url,https://raw.githubusercontent.com/evil/a.sh,low,"
                       "c,,s,https://s/1,2026-12-12,,a\n",
                       "dropped=1 top=shared-service:"
                       "raw.githubusercontent.com=1", caplog)

    def test_hash_algo_mismatch_reason(self, tmp_path, caplog):
        self._keys_log(tmp_path, HEADER + "\n" + self._GOOD_KEY_ROW +
                       "md5," + _MD5_AS_SHA1 + ",high,c,,s,https://s/1,"
                       "2026-12-14,,a\n",
                       "dropped=1 top=hash-algo-mismatch=1", caplog)


class TestValidateContent:
    def test_valid_fixture_passes(self, tmp_path):
        assert _write(tmp_path).validate_content(SAMPLE) is None

    def test_html_error_page_rejected(self, tmp_path):
        src = _write(tmp_path)
        reason = src.validate_content("<!doctype html><html>oops</html>")
        assert reason == "HTML error page"

    def test_empty_rejected(self, tmp_path):
        src = _write(tmp_path)
        assert src.validate_content("") == "Empty response"

    def test_missing_columns_rejected(self, tmp_path):
        src = _write(tmp_path)
        reason = src.validate_content("kind,indicator\nipv4,203.0.113.9\n")
        assert reason is not None and "threatdefence:" in reason

    def test_no_record_shaped_row_rejected(self, tmp_path):
        src = _write(tmp_path)
        reason = src.validate_content(
            HEADER + "\nstring,just-a-marker\nfile_path,C:\\x\n")
        assert reason is not None and "no record-shaped row" in reason
