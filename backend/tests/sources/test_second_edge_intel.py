"""Second Edge Intel (Source subclass) — 三文件 gzip CSV 蜜罐源(#1433)。

Covers: 每文件一类(bruteforce→brute-force / webattack→exploit /
portscan→scanner),原文件名保进 native_categories,weight → reporter_count
(dshield attacks_n 先例),epoch last_seen → ISO 串 + 衰减双写 first_seen
(reportedip/dataplane 先例:上游时间语义是「最后一次观测到」,衰减读
first_only),坏行(坏 IP / 坏 weight / 坏 epoch)跳行或降级不抛、计数留痕,
portscan 常空(实测 2026-12-19 三抓全空)不装文件不断供,
download() 对 200-OK 不可用载荷拒收、旧文件一字节不动(#1164/#1281 契约)。

夹具 IP 全部合成(TEST-NET 保留段),不用真实攻击源 IP 充当断言对象
(工单纪律)。CSV 行格式照上游实测(2026-12-19 08:07Z 抓样):
表头 ``ip,weight,"last_seen"``,IP 列带引号,last_seen 为 Unix 秒。
"""
import gzip
from pathlib import Path

import pytest

from ipdb._sources.second_edge_intel import SecondEdgeIntelSource

BRUTEFORCE_SAMPLE = (
    'ip,weight,"last_seen"\n'
    '"192.0.2.10",7,1797077920\n'
    '"192.0.2.11",1,1793504598\n'
    # 坏 IP 行:跳过计数,不抛
    '"not-an-ip",3,1793504598\n'
    # 坏 weight 行:指控照收,reporter_count 置空(端口装饰同律:列是装饰,
    # 指控不该连坐)
    '"192.0.2.12",x,1793504598\n'
    # 坏 epoch 行:指控照收,时间双空(缺时间 = 衰减不生效,宁少算)
    '"192.0.2.13",1,abc\n'
)

WEBATTACK_SAMPLE = (
    'ip,weight,"last_seen"\n'
    '"198.51.100.20",9,1797077920\n'
    # 同 IP 不同 weight/时间 = 两条完整证据(convention 3:不预合并)
    '"198.51.100.20",1,1795754597\n'
)

PORTSCAN_SAMPLE = (
    'ip,weight,"last_seen"\n'
    '"203.0.113.30",2,1797077920\n'
)


def _build(tmp_path: Path, with_portscan: bool = False) -> SecondEdgeIntelSource:
    d = tmp_path / "second_edge_intel"
    d.mkdir(parents=True, exist_ok=True)
    (d / "bruteforce.csv").write_text(BRUTEFORCE_SAMPLE, encoding="utf-8")
    (d / "webattack.csv").write_text(WEBATTACK_SAMPLE, encoding="utf-8")
    if with_portscan:
        (d / "portscan.csv").write_text(PORTSCAN_SAMPLE, encoding="utf-8")
    return SecondEdgeIntelSource(data_dir=tmp_path)


def test_rebuild_counts_and_per_file_classification(tmp_path: Path):
    s = _build(tmp_path)
    # 5 个不同 IP 键(bruteforce 4 + webattack 1);portscan 缺席 = 0
    assert s.rebuild() == 5
    assert s.health().record_count == 5

    b = s.query("192.0.2.10")
    assert len(b) == 1
    e = b[0]
    assert e["classification_type"] == "brute-force"
    assert e["native_categories"] == ["bruteforce"]
    assert e["verdict"] == "malicious"
    assert e["reliability"] == 0.6
    # weight → reporter_count(dshield attacks_n 先例)
    assert e["reporter_count"] == 7
    # epoch → ISO 进 last_seen;#701 后声明 last_seen 语义的源不双写
    # first_seen(打分侧按 last_seen 计钟)
    assert e["last_seen"] == "2026-12-12T12:18:40Z"
    assert "first_seen" not in e
    assert "extra.native_type" not in (e.get("extra") or {})


def test_webattack_maps_to_exploit_and_keeps_two_evidences(tmp_path: Path):
    s = _build(tmp_path)
    s.rebuild()
    rows = s.query("198.51.100.20")
    assert len(rows) == 2              # 同 IP 两条完整证据都活下来
    assert {r["reporter_count"] for r in rows} == {9, 1}
    for r in rows:
        assert r["classification_type"] == "exploit"
        assert r["native_categories"] == ["webattack"]


def test_portscan_present_maps_to_scanner(tmp_path: Path):
    s = _build(tmp_path, with_portscan=True)
    assert s.rebuild() == 6            # 5 + portscan 1
    rows = s.query("203.0.113.30")
    assert rows[0]["classification_type"] == "scanner"
    assert rows[0]["native_categories"] == ["portscan"]


def test_bad_rows_degrade_not_crash(tmp_path: Path, caplog):
    import logging
    with caplog.at_level(logging.INFO, logger="ipdb._sources.second_edge_intel"):
        s = _build(tmp_path)
        s.rebuild()
    # 坏 weight 行:指控在,reporter_count 空(None 槽序列化时丢弃,
    # Evidence.to_dict 契约)
    r12 = s.query("192.0.2.12")
    assert len(r12) == 1
    assert "reporter_count" not in r12[0]
    assert r12[0]["last_seen"] == "2026-11-01T03:43:18Z"
    # 坏 epoch 行:指控在,时间双空(衰减跳过;None 槽序列化时丢弃)
    r13 = s.query("192.0.2.13")
    assert len(r13) == 1
    assert "last_seen" not in r13[0]
    # 坏 IP 行:彻底不在(query 未命中回空 dict),拒收计数留痕(摘要)
    assert not s.query("192.0.2.99")
    assert "skipped_bad_ip=1" in caplog.text   # 变异证红锚:拆掉拒收必红


def test_health_freshness_follows_newest_data_file(tmp_path: Path):
    import os
    s = _build(tmp_path)
    s.rebuild()
    # webattack 文件 mtime 推到未来 → 新鲜度取三文件最新
    recent = (tmp_path / "second_edge_intel" / "webattack.csv")
    stamp = recent.stat().st_mtime + 3600
    os.utime(recent, (stamp, stamp))
    assert s.health().is_stale is False


# ── download():200-OK 不可用载荷拒收 + 旧文件一字节不动 ──

def _fake_download(monkeypatch, payloads: dict):
    """monkeypatch download_file:按 URL 前缀回 gzip 载荷(写 scratch 文件)。"""
    from ipdb._sources import _download as dlmod

    def fake(url, dest, token=None, **kw):
        for prefix, body in payloads.items():
            if url.endswith(prefix):
                Path(dest).write_bytes(gzip.compress(body))
                return
        raise RuntimeError(f"unexpected url {url}")

    monkeypatch.setattr(dlmod, "download_file", fake)


def test_download_installs_decompressed_csvs(tmp_path: Path, monkeypatch):
    _fake_download(monkeypatch, {
        "threatintel_bruteforce.csv.gz": BRUTEFORCE_SAMPLE.encode(),
        "threatintel_webattack.csv.gz": WEBATTACK_SAMPLE.encode(),
        # portscan 常空(实测 2026-12-19 三抓全空,连表头都无)→ 跳过不装
        "threatintel_portscan.csv.gz": b"",
    })
    s = SecondEdgeIntelSource(data_dir=tmp_path)
    s.download()
    d = tmp_path / "second_edge_intel"
    assert (d / "bruteforce.csv").read_text().startswith('ip,weight')
    assert (d / "webattack.csv").exists()
    assert not (d / "portscan.csv").exists()


def test_download_bad_payload_keeps_old_file(tmp_path: Path, monkeypatch):
    d = tmp_path / "second_edge_intel"
    d.mkdir()
    old = (d / "bruteforce.csv")
    old.write_text("OLD\n", encoding="utf-8")
    # HTML 错误页(gzip 包着)必须拒收:旧文件一字节不动,文件名记进
    # last_partial_failure(firehol SA-F1 模式:单文件失败不断供,
    # 全挂才 raise)
    _fake_download(monkeypatch, {
        "threatintel_bruteforce.csv.gz": b"<html>error page</html>",
        "threatintel_webattack.csv.gz": WEBATTACK_SAMPLE.encode(),
        "threatintel_portscan.csv.gz": b"",
    })
    s = SecondEdgeIntelSource(data_dir=tmp_path)
    s.download()
    assert old.read_text() == "OLD\n"
    assert s.last_partial_failure == ["bruteforce"]
    # 空 bruteforce 载荷同理拒收
    _fake_download(monkeypatch, {
        "threatintel_bruteforce.csv.gz": b"",
        "threatintel_webattack.csv.gz": WEBATTACK_SAMPLE.encode(),
        "threatintel_portscan.csv.gz": b"",
    })
    s.download()
    assert old.read_text() == "OLD\n"
    assert s.last_partial_failure == ["bruteforce"]


def test_download_all_three_fail_raises(tmp_path: Path, monkeypatch):
    from ipdb._sources import _download as dlmod

    def fake(url, dest, token=None, **kw):
        raise OSError("network down")

    monkeypatch.setattr(dlmod, "download_file", fake)
    s = SecondEdgeIntelSource(data_dir=tmp_path)
    with pytest.raises(RuntimeError):
        s.download()
