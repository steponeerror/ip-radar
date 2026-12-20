"""netlas_free_iocs (Source subclass, CSV) — ip-column harvest + md5 download guard.

Covers: normal rows (ip column, per-(ip, classification) aggregation with port
merge + fseen-min / timestamp-max on parsed datetimes), short rows skipped and
counted, invalid-ip rows skipped and counted, empty file → 0 records, threat
label mapping (suffix C&C → c2-server; explicit NETLAS_MAP rows), and the
.md5 download guard (mismatch = failure, old data file untouched; match =
install). Sinkhole-IP domain-row skip (#1259 variant B): >500 rows & ≤2
certs on one IP → its domain-host rows are skipped, IP-literal hosts kept;
exactly 500 rows / 3 certs / missing `x509:sha1` column → rule off.

Fixture rows are VERBATIM from the real netlas_sslbl_malicious_hosts.csv
(fetched 2026-12-16, 93,861,359 bytes, 308,803 data rows), except the second
116.203.164.230 row (port 8443) assembled in the same shape to exercise port
aggregation.
"""
import hashlib
import logging
from pathlib import Path

import pytest

from ipdb._sources.cdn_edges import CdnEdgesSource
from ipdb._scheduler import _period_of
from ipdb._sources.netlas_free_iocs import (
    CDN_EDGES_FILE,
    NetlasFreeIocsSource,
)

HEADER = ("timestamp,host,port,protocol,path,ip,threat,netlas:fseen,"
          "netlas:link,x509:sha1,x509:timestamp,x509:link")

SAMPLE = (
    HEADER + "\n"
    # verbatim row (facts-1177 sample 1)
    "2025-01-21T23:52:24.177Z,116.203.164.230,443,https,/,116.203.164.230,"
    "Vidar C&C,2025-01-21T23:52:24.177Z,"
    "https://app.netlas.io/host/116.203.164.230/,"
    "b23e9c6623c535a56752dc3191603cab4209dfaa,2025-01-23 18:43:02,"
    "https://sslbl.abuse.ch/ssl-certificates/sha1/"
    "b23e9c6623c535a56752dc3191603cab4209dfaa/\n"
    # same IP, different port + later timestamp (same shape, real fields)
    "2025-02-01T10:00:00.000Z,116.203.164.230,8443,https,/,116.203.164.230,"
    "Vidar C&C,2025-01-21T23:52:24.177Z,"
    "https://app.netlas.io/host/116.203.164.230/,"
    "b23e9c6623c535a56752dc3191603cab4209dfaa,2025-01-23 18:43:02,"
    "https://sslbl.abuse.ch/ssl-certificates/sha1/"
    "b23e9c6623c535a56752dc3191603cab4209dfaa/\n"
    # verbatim row (facts-1177 sample 2); fseen earlier than timestamp
    "2025-11-24T05:55:00.951Z,94.247.42.192,443,https,/,94.247.42.192,"
    "Socks5Systemz C&C,2024-12-30T19:46:20.547Z,"
    "https://app.netlas.io/host/94.247.42.192/,"
    "fb6164522b123c8d3ec7732f7bb4eabfb0410301,2025-01-23 18:02:29,"
    "https://sslbl.abuse.ch/ssl-certificates/sha1/"
    "fb6164522b123c8d3ec7732f7bb4eabfb0410301/\n"
    # DIRTY: short row (3 columns) — skipped and counted
    "2025-01-01T00:00:00Z,example.com,443\n"
    # DIRTY: ip column not an IP (host column is a domain, ip is garbage)
    "2025-01-01T00:00:00Z,example.com,443,https,/,not-an-ip,"
    "Malware distribution,2025-01-01T00:00:00Z,"
    "https://app.netlas.io/host/example.com/,"
    "0123456789012345678901234567890123456789,2025-01-01 00:00:00,\n"
    # threat without the C&C suffix, explicit map row
    "2025-01-02T00:00:00.000Z,203.0.113.7,443,https,/,203.0.113.7,"
    "Malware distribution,2025-01-02T00:00:00.000Z,"
    "https://app.netlas.io/host/203.0.113.7/,"
    "0123456789012345678901234567890123456789,2025-01-02 00:00:00,\n"
    # family label with trailing space (upstream shape seen 2026-12-16)
    "2025-01-03T00:00:00.000Z,203.0.113.8,443,https,/,203.0.113.8,Gootkit ,"
    "2025-01-03T00:00:00.000Z,https://app.netlas.io/host/203.0.113.8/,"
    "0123456789012345678901234567890123456789,2025-01-03 00:00:00,\n"
)


def _build(tmp_path: Path, body: str = SAMPLE) -> NetlasFreeIocsSource:
    (tmp_path / "netlas_free_iocs.csv").write_text(body, encoding="utf-8")
    return NetlasFreeIocsSource(data_dir=tmp_path)


def test_normal_rows_aggregate_ports_and_times(tmp_path: Path):
    s = _build(tmp_path)
    assert s.rebuild() == 4          # 4 distinct valid IPv4 addresses

    recs = s.query("116.203.164.230")
    assert len(recs) == 1            # two rows, one classification → one evidence
    rec = recs[0]
    assert rec["classification_type"] == "c2-server"
    assert rec["verdict"] == "malicious"
    assert rec["native_categories"] == ["Vidar C&C"]   # raw label preserved
    assert rec["extra"]["ports"] == [443, 8443]        # merged across rows
    assert rec["first_seen"] == "2025-01-21T23:52:24.177Z"
    assert rec["last_seen"] == "2025-02-01T10:00:00.000Z"  # max, not string-min


def test_fseen_is_first_seen_not_timestamp(tmp_path: Path):
    """netlas:fseen (first seen) drives the decay axis; the row timestamp is
    the observation time → last_seen. Both emitted as original strings."""
    s = _build(tmp_path)
    s.rebuild()
    rec = s.query("94.247.42.192")[0]
    assert rec["first_seen"] == "2024-12-30T19:46:20.547Z"  # fseen
    assert rec["last_seen"] == "2025-11-24T05:55:00.951Z"   # timestamp column


def test_mixed_timestamp_formats_do_not_crash(tmp_path: Path):
    """date-only 串(naive)和 Z-后缀串混在同一聚合桶里也照常比大小:
    共享 parse_ts 把 naive 当 UTC 补时区(评审 P2-1:私有 _parse_utc
    会 TypeError 崩整轮重建;PR #1060 混格式教训)。原串照发。"""
    body = (
        HEADER + "\n"
        "2025-01-05,116.203.164.230,443,https,/,116.203.164.230,"
        "Vidar C&C,2025-01-01,https://app.netlas.io/host/116.203.164.230/,"
        "b23e9c6623c535a56752dc3191603cab4209dfaa,2025-01-23 18:43:02,\n"
        "2025-02-01T10:00:00.000Z,116.203.164.230,8443,https,/,"
        "116.203.164.230,Vidar C&C,2025-01-21T23:52:24.177Z,"
        "https://app.netlas.io/host/116.203.164.230/,"
        "b23e9c6623c535a56752dc3191603cab4209dfaa,2025-01-23 18:43:02,\n"
    )
    s = _build(tmp_path, body=body)
    assert s.rebuild() == 1
    rec = s.query("116.203.164.230")[0]
    assert rec["first_seen"] == "2025-01-01"            # min across formats
    assert rec["last_seen"] == "2025-02-01T10:00:00.000Z"  # max across formats


def test_short_and_bad_ip_rows_skipped_and_counted(tmp_path: Path, caplog):
    s = _build(tmp_path)
    with caplog.at_level(logging.INFO, logger="ipdb._sources.netlas_free_iocs"):
        assert s.rebuild() == 4
    summary = [r for r in caplog.records if "skipped" in r.getMessage()]
    assert summary, "expected a skip-summary log line"
    msg = summary[-1].getMessage()
    # 1 short row + 1 bad-ip row; exact counts, not a substring probe
    # (复核 P2-1:skipped 与 kept-with-port-dropped 分开写,坏端口行
    # 是被保留的)
    assert ("skipped 2 row(s) — 1 short/empty, 1 non-IPv4 ip cell, "
            "0 on CDN edge segment(s)") in msg
    assert "0 row(s) kept with port dropped" in msg


def test_host_column_is_never_a_key(tmp_path: Path):
    """红线钉子:host 列全程不做键。host 是域名、ip 合法的行按 ip 收;
    按域名查不到任何证据。"""
    body = (
        HEADER + "\n"
        "2025-01-02T00:00:00.000Z,evil.example.com,443,https,/,"
        "203.0.113.9,Vidar C&C,2025-01-02T00:00:00.000Z,"
        "https://app.netlas.io/host/evil.example.com/,"
        "0123456789012345678901234567890123456789,2025-01-02 00:00:00,\n"
    )
    s = _build(tmp_path, body=body)
    assert s.rebuild() == 1
    rec = s.query("203.0.113.9")[0]
    assert rec["classification_type"] == "c2-server"
    # query 通道本身只收 IP 字面量——域名当键在结构上不可能
    with pytest.raises(ValueError):
        s.query("evil.example.com")


def test_cdn_edges_filename_pin():
    """文件名钉子(裁决备忘测试 4):段表读的文件名必须和 cdn_edges 源
    的 filename 一致,改名后静默失效在这里红。"""
    assert CDN_EDGES_FILE == CdnEdgesSource.filename


def _cdn_body() -> str:
    return (
        HEADER + "\n"
        # 段内:host 是域名,ip 落在段表网段 → 跳过并计数
        "2025-01-02T00:00:00.000Z,evil.example.com,443,https,/,"
        "203.0.113.9,Vidar C&C,2025-01-02T00:00:00.000Z,"
        "https://app.netlas.io/host/evil.example.com/,"
        "0123456789012345678901234567890123456789,2025-01-02 00:00:00,\n"
        # 段内:host 是 IP 字面量,ip 同段 → 同样跳过(b1 只按 ip 判)
        "2025-01-03T00:00:00.000Z,203.0.113.10,443,https,/,"
        "203.0.113.10,Vidar C&C,2025-01-03T00:00:00.000Z,"
        "https://app.netlas.io/host/203.0.113.10/,"
        "0123456789012345678901234567890123456789,2025-01-03 00:00:00,\n"
        # 段外:照收
        "2025-01-04T00:00:00.000Z,94.247.42.192,443,https,/,"
        "94.247.42.192,Socks5Systemz C&C,2024-12-30T19:46:20.547Z,"
        "https://app.netlas.io/host/94.247.42.192/,"
        "fb6164522b123c8d3ec7732f7bb4eabfb0410301,2025-01-23 18:02:29,\n"
    )


def test_cdn_edge_segment_rows_skipped_and_counted(tmp_path: Path, caplog):
    """P1-A 裁决 b1:`ip` 落在 cdn_edges 段表网段内的行跳过并计数,
    host 是域名还是 IP 字面量都一样判;段外行照收;原始文件不动。"""
    (tmp_path / CDN_EDGES_FILE).write_text("203.0.113.0/24,Cloudflare\n",
                                           encoding="utf-8")
    s = _build(tmp_path, body=_cdn_body())
    with caplog.at_level(logging.INFO, logger="ipdb._sources.netlas_free_iocs"):
        assert s.rebuild() == 1
    assert s.query("203.0.113.9") == {}
    assert s.query("203.0.113.10") == {}
    rec = s.query("94.247.42.192")[0]
    assert rec["classification_type"] == "c2-server"
    msg = "\n".join(r.getMessage() for r in caplog.records)
    assert ("2 on CDN edge segment(s) (2 unique ip; segment table 1 "
            "line(s)") in msg


def test_cdn_overlapping_segments_merged(tmp_path: Path):
    """P2-3:段表重叠/嵌套段读表时合并。`203.0.113.0/24` 里套
    `203.0.113.128/25` 与 `203.0.113.128/26`:落在大段之内、小段之外的
    地址(.50)以及只看「最后一个 start 不超过地址的那个段的 end」会
    漏判的地址(.200,二分落在 /26 上 end=.191)都必须跳过。
    (用 /26 而不止 /25:/25 的 end 与 /24 相同,旧二分照样命中,
    钉不住合并;/26 的 end 更短才会先红。)"""
    (tmp_path / CDN_EDGES_FILE).write_text(
        "203.0.113.0/24,Cloudflare\n"
        "203.0.113.128/25,Cloudflare\n"
        "203.0.113.128/26,Cloudflare\n",
        encoding="utf-8")
    body = (
        HEADER + "\n"
        # 大段之内、两个小段之外(.50 < .128):不合并也会命中(旧二分
        # 落回 /24),但合并后同一区间,钉住口径
        "2025-01-02T00:00:00.000Z,203.0.113.50,443,https,/,203.0.113.50,"
        "Vidar C&C,2025-01-02T00:00:00.000Z,"
        "https://app.netlas.io/host/203.0.113.50/,"
        "0123456789012345678901234567890123456789,2025-01-02 00:00:00,\n"
        # 二分落在 /26(start .128,end .191)而地址 .200 超出它:
        # 不合并 → 漏跳(先红);合并 → 跳过(后绿)
        "2025-01-03T00:00:00.000Z,203.0.113.200,443,https,/,"
        "203.0.113.200,Vidar C&C,2025-01-03T00:00:00.000Z,"
        "https://app.netlas.io/host/203.0.113.200/,"
        "0123456789012345678901234567890123456789,2025-01-03 00:00:00,\n"
        # 段外:照收
        "2025-01-04T00:00:00.000Z,94.247.42.192,443,https,/,"
        "94.247.42.192,Socks5Systemz C&C,2024-12-30T19:46:20.547Z,"
        "https://app.netlas.io/host/94.247.42.192/,"
        "fb6164522b123c8d3ec7732f7bb4eabfb0410301,2025-01-23 18:02:29,\n"
    )
    s = _build(tmp_path, body=body)
    assert s.rebuild() == 1          # 只有段外一行收进
    assert s.query("203.0.113.50") == {}
    assert s.query("203.0.113.200") == {}
    assert s.query("94.247.42.192")


def test_cdn_segment_table_missing_keeps_rows_with_warning(
        tmp_path: Path, caplog):
    """段表文件不在:行照收 + 一条 WARNING(缺表是多收指控,不是宁少算;
    裁决定向:缺表不丢整源证据,decision-p1a.md §b1 小点 2,评测侧先例)。"""
    s = _build(tmp_path, body=_cdn_body())
    with caplog.at_level(logging.INFO, logger="ipdb._sources.netlas_free_iocs"):
        assert s.rebuild() == 3     # 三行全收
    assert s.query("203.0.113.9")
    assert s.query("203.0.113.10")
    msgs = [r.getMessage() for r in caplog.records
            if r.levelno >= logging.WARNING]
    assert any("missing or empty" in m for m in msgs)


def test_cdn_segment_table_empty_or_bad_lines_keeps_rows(
        tmp_path: Path, caplog):
    """段表是空文件/全坏行:与缺失同律,行照收 + 一条 WARNING
    (P2-5:空表分支也要钉 WARNING,与缺失分支一样紧)。"""
    for content in ("", "not-a-network,Cloudflare\n\n"):
        (tmp_path / CDN_EDGES_FILE).write_text(content, encoding="utf-8")
        s = _build(tmp_path, body=_cdn_body())
        with caplog.at_level(logging.INFO,
                             logger="ipdb._sources.netlas_free_iocs"):
            assert s.rebuild() == 3
        assert s.query("203.0.113.9")
        msgs = [r.getMessage() for r in caplog.records
                if r.levelno >= logging.WARNING]
        assert any("missing or empty" in m for m in msgs)


def test_bad_timestamp_counted_in_summary(tmp_path: Path, caplog):
    """复核 P2-1:timestamp 列是垃圾的行,指控照收(时间置空),
    坏时间戳计数进 INFO 摘要——基类绊线看不见 harvest 吞掉的值,
    这里自己数。"""
    body = (
        HEADER + "\n"
        "not-a-timestamp,203.0.113.7,443,https,/,203.0.113.7,"
        "Vidar C&C,2025-01-02T00:00:00.000Z,"
        "https://app.netlas.io/host/203.0.113.7/,"
        "0123456789012345678901234567890123456789,garbage,\n"
    )
    s = _build(tmp_path, body=body)
    with caplog.at_level(logging.INFO, logger="ipdb._sources.netlas_free_iocs"):
        assert s.rebuild() == 1
    rec = s.query("203.0.113.7")[0]
    assert "last_seen" not in rec      # 垃圾时间戳 → 不发 last_seen 字段
    msg = "\n".join(r.getMessage() for r in caplog.records)
    assert "1 unparseable timestamp cell(s)" in msg


def test_unknown_threat_label_maps_to_other_and_counted(
        tmp_path: Path, caplog):
    """不带 C&C 后缀又不在 NETLAS_MAP 的新形状 → other + 计数摘要,
    不硬拟合(与 harvest 的计数面同一通道)。"""
    body = (
        HEADER + "\n"
        "2025-01-02T00:00:00.000Z,203.0.113.10,443,https,/,203.0.113.10,"
        "BrandNewShape,2025-01-02T00:00:00.000Z,"
        "https://app.netlas.io/host/203.0.113.10/,"
        "0123456789012345678901234567890123456789,2025-01-02 00:00:00,\n"
    )
    s = _build(tmp_path, body=body)
    with caplog.at_level(logging.INFO, logger="ipdb._sources.netlas_free_iocs"):
        assert s.rebuild() == 1
    rec = s.query("203.0.113.10")[0]
    assert rec["classification_type"] == "other"
    assert rec["native_categories"] == ["BrandNewShape"]
    joined = "\n".join(r.getMessage() for r in caplog.records)
    assert "brandnewshape" in joined.lower()   # 未知标签进了计数摘要


def test_zero_byte_file_zero_records(tmp_path: Path):
    """真 0 字节文件(评审 P2-4:之前只有「只有表头」用例)→ 0 条。"""
    s = _build(tmp_path, body="")
    assert s.rebuild() == 0
    assert s.query("116.203.164.230") == {}


def test_bad_port_row_keeps_accusation(tmp_path: Path):
    """端口非数字/为空只丢端口,整行指控照收(评审 P2-3:端口是装饰,
    不该连坐丢指控)。"""
    body = (
        HEADER + "\n"
        "2025-01-02T00:00:00.000Z,203.0.113.7,,https,/,203.0.113.7,"
        "Malware distribution,2025-01-02T00:00:00.000Z,"
        "https://app.netlas.io/host/203.0.113.7/,"
        "0123456789012345678901234567890123456789,2025-01-02 00:00:00,\n"
        "2025-01-03T00:00:00.000Z,203.0.113.8,not-a-port,https,/,"
        "203.0.113.8,Gootkit ,2025-01-03T00:00:00.000Z,"
        "https://app.netlas.io/host/203.0.113.8/,"
        "0123456789012345678901234567890123456789,2025-01-03 00:00:00,\n"
    )
    s = _build(tmp_path, body=body)
    assert s.rebuild() == 2
    assert s.query("203.0.113.7")[0]["extra"] == {"ports": []}
    assert s.query("203.0.113.8")[0]["extra"] == {"ports": []}
    assert s.query("203.0.113.8")[0]["classification_type"] == "c2-server"


def test_threat_label_mapping(tmp_path: Path):
    s = _build(tmp_path)
    s.rebuild()
    by_ip = {ip: s.query(ip) for ip in ("203.0.113.7", "203.0.113.8")}
    # "Malware distribution" → explicit NETLAS_MAP entry
    assert by_ip["203.0.113.7"][0]["classification_type"] == "malware-distribution"
    # "Gootkit " (trailing space, no C&C suffix) → explicit map, stripped
    assert by_ip["203.0.113.8"][0]["classification_type"] == "c2-server"


def test_empty_file_zero_records(tmp_path: Path):
    s = _build(tmp_path, body=HEADER + "\n")
    assert s.rebuild() == 0
    # 空库未 load 时 query 槽判空回 {}(_base.query 的 r is None 分支)
    assert s.query("116.203.164.230") == {}


def _fake_download_factory(csv_bytes: bytes, md5_text: str):
    def fake_download_file(url, dest, **kwargs):
        Path(dest).write_bytes(
            md5_text.encode() if str(url).endswith(".md5") else csv_bytes)
    return fake_download_file


def test_download_md5_mismatch_fails_and_keeps_old_file(
        tmp_path: Path, monkeypatch):
    data = SAMPLE.encode()
    wrong_md5 = hashlib.md5(b"something-else").hexdigest() + \
        "  netlas_sslbl_malicious_hosts.csv\n"
    monkeypatch.setattr("ipdb._sources._download.download_file",
                        _fake_download_factory(data, wrong_md5))
    s = NetlasFreeIocsSource(data_dir=tmp_path)
    old = b"previous-good-evidence\n"
    (tmp_path / "netlas_free_iocs.csv").write_bytes(old)
    with pytest.raises(RuntimeError, match="md5"):
        s.download()
    assert (tmp_path / "netlas_free_iocs.csv").read_bytes() == old


def test_download_md5_match_installs_file(tmp_path: Path, monkeypatch):
    data = SAMPLE.encode()
    good_md5 = hashlib.md5(data).hexdigest() + \
        "  netlas_sslbl_malicious_hosts.csv\n"
    monkeypatch.setattr("ipdb._sources._download.download_file",
                        _fake_download_factory(data, good_md5))
    s = NetlasFreeIocsSource(data_dir=tmp_path)
    s.download()
    assert (tmp_path / "netlas_free_iocs.csv").read_bytes() == data


def test_download_header_only_5_consumed_columns_installs(
        tmp_path: Path, monkeypatch):
    """正向用例(评审遗留,上一轮 P2-6①):表头只有 5 个消费列也照装。
    守卫只锁 REQUIRED_COLUMNS,上游砍掉不消费的列(path/netlas:link/
    x509:*)不停源;装完 harvest 照常出证据。"""
    body = (
        "timestamp,port,ip,threat,netlas:fseen\n"
        "2025-01-21T23:52:24.177Z,443,116.203.164.230,Vidar C&C,"
        "2025-01-21T23:52:24.177Z\n"
    )
    good_md5 = hashlib.md5(body.encode()).hexdigest() + \
        "  netlas_sslbl_malicious_hosts.csv\n"
    monkeypatch.setattr("ipdb._sources._download.download_file",
                        _fake_download_factory(body.encode(), good_md5))
    s = NetlasFreeIocsSource(data_dir=tmp_path)
    s.download()
    assert (tmp_path / "netlas_free_iocs.csv").read_bytes() == body.encode()
    assert s.rebuild() == 1
    rec = s.query("116.203.164.230")[0]
    assert rec["classification_type"] == "c2-server"
    assert rec["extra"]["ports"] == [443]


def test_download_bad_header_fails(tmp_path: Path, monkeypatch):
    """200-OK wrong-shape payload (README warns formats may change) must not
    replace the raw data file even when the (stale) .md5 still matches."""
    bad = b"a,b,c\n1,2,3\n"
    stale_md5 = hashlib.md5(bad).hexdigest() + "  netlas_sslbl_malicious_hosts.csv\n"
    monkeypatch.setattr("ipdb._sources._download.download_file",
                        _fake_download_factory(bad, stale_md5))
    s = NetlasFreeIocsSource(data_dir=tmp_path)
    with pytest.raises(RuntimeError):
        s.download()
    assert not (tmp_path / "netlas_free_iocs.csv").exists()


def test_download_empty_md5_clear_runtimeerror(tmp_path: Path, monkeypatch):
    """0-byte .md5 (评审 P2-2) → 清楚的 RuntimeError,不再 IndexError;
    旧数据文件一字节不动。"""
    data = SAMPLE.encode()
    monkeypatch.setattr("ipdb._sources._download.download_file",
                        _fake_download_factory(data, ""))
    s = NetlasFreeIocsSource(data_dir=tmp_path)
    old = b"previous-good-evidence\n"
    (tmp_path / "netlas_free_iocs.csv").write_bytes(old)
    with pytest.raises(RuntimeError, match="empty .md5"):
        s.download()
    assert (tmp_path / "netlas_free_iocs.csv").read_bytes() == old


def test_download_empty_csv_clear_runtimeerror(tmp_path: Path, monkeypatch):
    """200-OK 空 CSV 体(评审 P2-2)→ 清楚的 RuntimeError,不再
    StopIteration;旧数据文件一字节不动。"""
    good_md5 = hashlib.md5(b"").hexdigest() + \
        "  netlas_sslbl_malicious_hosts.csv\n"
    monkeypatch.setattr("ipdb._sources._download.download_file",
                        _fake_download_factory(b"", good_md5))
    s = NetlasFreeIocsSource(data_dir=tmp_path)
    old = b"previous-good-evidence\n"
    (tmp_path / "netlas_free_iocs.csv").write_bytes(old)
    with pytest.raises(RuntimeError, match="empty CSV"):
        s.download()
    assert (tmp_path / "netlas_free_iocs.csv").read_bytes() == old


# ── 接管型汇聚点( sinkhole )域名行跳过(变体 B,工单 #1259)──

CERT_A = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
CERT_B = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
CERT_C = "cccccccccccccccccccccccccccccccccccccccc"
SINKHOLE_IP = "198.51.100.1"


def _sinkhole_row(ip: str, host: str, cert: str = CERT_A) -> str:
    """One CSV data row in the real column layout (same shape as SAMPLE)."""
    return (f"2025-01-02T00:00:00.000Z,{host},443,https,/,"
            f"{ip},Vidar C&C,2025-01-01T00:00:00.000Z,"
            f"https://app.netlas.io/host/{host}/,"
            f"{cert},2025-01-02 00:00:00,\n")


def _sinkhole_body(rows: list[str]) -> str:
    return HEADER + "\n" + "".join(rows)


def test_sinkhole_domain_rows_skipped_host_ip_rows_kept(tmp_path, caplog):
    """命中(501 行 + 1 张证书):host 是域名的行跳过并计数;host==ip
    的行(真暴露主机照见,变体 B 的全部意义)照收。`host` 列只判
    「是不是 IP 字面量」这一个布尔。"""
    rows = [_sinkhole_row(SINKHOLE_IP, f"dga{i}.example.com")
            for i in range(500)]
    rows.append(_sinkhole_row(SINKHOLE_IP, SINKHOLE_IP))
    s = _build(tmp_path, body=_sinkhole_body(rows))
    with caplog.at_level(logging.INFO, logger="ipdb._sources.netlas_free_iocs"):
        assert s.rebuild() == 1
    rec = s.query(SINKHOLE_IP)[0]
    assert rec["classification_type"] == "c2-server"
    assert rec["extra"]["ports"] == [443]
    msg = "\n".join(r.getMessage() for r in caplog.records)
    assert ("500 on sinkhole aggregation ip(s) (1 unique ip, top by "
            "skipped rows: 198.51.100.1=500)") in msg


def test_sinkhole_not_hit_at_exactly_500_rows(tmp_path, caplog):
    """边界:恰好 500 行——阈值是「严格大于」,不命中,域名行照收。"""
    rows = [_sinkhole_row(SINKHOLE_IP, f"dga{i}.example.com")
            for i in range(500)]
    s = _build(tmp_path, body=_sinkhole_body(rows))
    with caplog.at_level(logging.INFO, logger="ipdb._sources.netlas_free_iocs"):
        assert s.rebuild() == 1
    assert s.query(SINKHOLE_IP)
    msg = "\n".join(r.getMessage() for r in caplog.records)
    assert "sinkhole aggregation" not in msg


def test_sinkhole_cert_boundary_two_hit_three_not(tmp_path, caplog):
    """边界:恰好 2 张不同证书 → 命中;3 张 → 不命中(真 C2 主机
    证书自持,不因行多被误跳)。"""
    # 2 certs → hit
    rows = [_sinkhole_row(SINKHOLE_IP, f"dga{i}.example.com",
                          cert=CERT_A if i % 2 else CERT_B)
            for i in range(501)]
    s = _build(tmp_path, body=_sinkhole_body(rows))
    with caplog.at_level(logging.INFO, logger="ipdb._sources.netlas_free_iocs"):
        assert s.rebuild() == 0    # 501 行全是域名行,命中后一行不剩
    assert s.query(SINKHOLE_IP) == {}
    msg = "\n".join(r.getMessage() for r in caplog.records)
    assert "501 on sinkhole aggregation ip(s)" in msg
    # 3 certs → no hit
    caplog.clear()
    rows = [_sinkhole_row(SINKHOLE_IP, f"dga{i}.example.com",
                          cert=(CERT_A, CERT_B, CERT_C)[i % 3])
            for i in range(501)]
    s = _build(tmp_path, body=_sinkhole_body(rows))
    with caplog.at_level(logging.INFO, logger="ipdb._sources.netlas_free_iocs"):
        assert s.rebuild() == 1
    rec = s.query(SINKHOLE_IP)[0]
    assert rec["extra"]["ports"] == [443]   # 域名行照收,端口并条仍在
    msg = "\n".join(r.getMessage() for r in caplog.records)
    assert "sinkhole aggregation" not in msg


def test_sinkhole_rule_disabled_without_x509_column(tmp_path, caplog):
    """x509:sha1 列缺失(表头对不上)→ 整条规则本次重建不生效
    (宁少算:没有证据不跳),501 行域名行照收 + 一行 INFO 可诊断。"""

    def _row_no_cert(ip: str, host: str) -> str:
        return (f"2025-01-02T00:00:00.000Z,{host},443,https,/,"
                f"{ip},Vidar C&C,2025-01-01T00:00:00.000Z,"
                f"https://app.netlas.io/host/{host}/,\n")

    header = ("timestamp,host,port,protocol,path,ip,threat,netlas:fseen,"
              "netlas:link")
    rows = [_row_no_cert(SINKHOLE_IP, f"dga{i}.example.com")
            for i in range(501)]
    s = _build(tmp_path, body=header + "\n" + "".join(rows))
    with caplog.at_level(logging.INFO, logger="ipdb._sources.netlas_free_iocs"):
        assert s.rebuild() == 1
    rec = s.query(SINKHOLE_IP)[0]
    assert rec["classification_type"] == "c2-server"
    msg = "\n".join(r.getMessage() for r in caplog.records)
    assert "sinkhole domain-row skip rule disabled" in msg
    assert "sinkhole aggregation" not in msg


# ── #1611:刷新周期钉面(上游日更,别一天拉两轮) ────────────────

def test_refresh_period_declared_24h():
    """#1611:声明 refresh_period_h=24(#1169 旋钮)——上游 daily regen,
    旧 stale_days=1 走 12h 档一天两拉,账本 66.7%(4/6,explore-51)拉回同一
    文件照付重建。钉两头:属性值 + _period_of 声明分支返回 86400。"""
    assert NetlasFreeIocsSource.refresh_period_h == 24
    assert NetlasFreeIocsSource.stale_days == 1
    assert _period_of(NetlasFreeIocsSource.stale_days,
                      NetlasFreeIocsSource.refresh_period_h) == 86400
