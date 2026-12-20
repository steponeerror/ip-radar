"""Second Edge Intel (Source subclass) — 三文件 gzip CSV 蜜罐源(#1433)。

Covers: 每文件一类(bruteforce→brute-force / webattack→exploit /
portscan→scanner),原文件名保进 native_categories,weight 是上游活跃度
分数(intel 页列义 "How active the address has been"),只进 extra 不冒充
reporter_count,epoch last_seen → ISO 串 + single_timestamp_means=
"last_seen"(#701:只写 last_seen 不双写 first_seen,打分侧经
_source_ts_semantics 按 last_seen 计钟),坏行(坏 IP / 坏 weight /
坏 epoch)跳行或降级不抛、计数留痕,portscan 常空(实测 2026-12-19
两个独立再生窗口全空)不装文件不断供,download() 对 200-OK 不可用载荷
拒收、旧文件一字节不动(#1164/#1281 契约),两条真数据腿(bruteforce /
webattack)全挂才 raise(portscan 空件不算一条腿)。

夹具 IP 全部合成(TEST-NET 保留段),不用真实攻击源 IP 充当断言对象
(工单纪律)。CSV 行格式照上游实测(2026-12-19 08:07Z 抓样):
表头 ``ip,weight,"last_seen"``,IP 列带引号,last_seen 为 Unix 秒。
"""
import gzip
import time
from pathlib import Path

import pytest

from ipdb._sources.second_edge_intel import SecondEdgeIntelSource

BRUTEFORCE_SAMPLE = (
    'ip,weight,"last_seen"\n'
    '"192.0.2.10",7,1797077920\n'
    '"192.0.2.11",1,1793504598\n'
    # 坏 IP 行:跳过计数,不抛
    '"not-an-ip",3,1793504598\n'
    # 坏 weight 行:指控照收,weight 分数丢弃(分数列是装饰:列损坏只丢
    # 分数不丢指控,netlas 端口列同律)
    '"192.0.2.12",x,1793504598\n'
    # 坏 epoch 行:指控照收,时间为空(不衰减 = 系数偏大,靠基类时间绊线出声)
    '"192.0.2.13",1,abc\n'
)

WEBATTACK_SAMPLE = (
    'ip,weight,"last_seen"\n'
    '"198.51.100.20",9,1797077920\n'
    # 同 IP 不同 weight/时间 = 两条完整证据(convention 3:不预合并)
    '"198.51.100.20",1,1795754597\n'
    # 合成 v6 行(F-7,#1483-r2):上游确有 IPv6 行(镜像实测 103 行),
    # 走 v6 库 honeypot_fyi 先例——入库、可查,record_count 不计,covered_v6_nets 加一
    '"2001:db8::1",4,1797077920\n'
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
    # weight 是活跃度分数,进 extra 不冒充 reporter_count(P2-4)
    assert (e.get("extra") or {}).get("weight") == 7
    assert "reporter_count" not in e
    # epoch → ISO 进 last_seen;#701 后声明 last_seen 语义的源不双写
    # first_seen(打分侧按 last_seen 计钟)
    assert e["last_seen"] == "2026-12-12T12:18:40Z"
    assert "first_seen" not in e
    assert "extra.native_type" not in (e.get("extra") or {})
    # 合成 v6 行:入库、可查,record_count 不计(v4 口径),covered_v6_nets 加一
    v6 = s.query("2001:db8::1")
    assert len(v6) == 1 and v6[0]["classification_type"] == "exploit"
    h = s.health()
    assert h.record_count == 5          # v4 键数不包含 v6 行
    assert h.covered_v6_nets == 1


def test_webattack_maps_to_exploit_and_keeps_two_evidences(tmp_path: Path):
    s = _build(tmp_path)
    s.rebuild()
    rows = s.query("198.51.100.20")
    assert len(rows) == 2              # 同 IP 两条完整证据都活下来
    assert {(r.get("extra") or {}).get("weight") for r in rows} == {9, 1}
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
    # 坏 weight 行:指控在,weight 分数丢弃(空 extra 序列化后不含该键)
    r12 = s.query("192.0.2.12")
    assert len(r12) == 1
    assert (r12[0].get("extra") or {}).get("weight") is None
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
    d = tmp_path / "second_edge_intel"
    # 判别版(P2-5):两份数据文件全拨回 2 天 → stale;只拨新其中一份 →
    # 不 stale(旧写法只拨未来一面,只返回一份文件也照样绿,不判别)
    old = time.time() - 2 * 86400
    for f in ("bruteforce.csv", "webattack.csv"):
        st = (d / f).stat()
        os.utime(d / f, (old, old))
    assert s.health().is_stale is True
    recent = (d / "webattack.csv")
    stamp = old + 86400 + 3600   # 23h 前:新鲜(留 1h 余量防时钟漂移)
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
        # portscan 常空(两个独立再生窗口,均 0 行)→ 跳过不装
        "threatintel_portscan.csv.gz": b"",
    })
    s = SecondEdgeIntelSource(data_dir=tmp_path)
    s.download()
    d = tmp_path / "second_edge_intel"
    assert (d / "bruteforce.csv").read_text().startswith('ip,weight')
    assert (d / "webattack.csv").exists()
    assert not (d / "portscan.csv").exists()


def test_download_portscan_header_only_not_a_failure(tmp_path: Path, monkeypatch):
    """r2 P2-4:portscan 载荷只有表头(无数据行)同空件处置——不进
    last_partial_failure、不装文件(否则空表配表头的常见写法会让本源
    每轮部分失败)。"""
    header_only = 'ip,weight,"last_seen"\n'
    _fake_download(monkeypatch, {
        "threatintel_bruteforce.csv.gz": BRUTEFORCE_SAMPLE.encode(),
        "threatintel_webattack.csv.gz": WEBATTACK_SAMPLE.encode(),
        "threatintel_portscan.csv.gz": header_only.encode(),
    })
    s = SecondEdgeIntelSource(data_dir=tmp_path)
    s.download()
    d = tmp_path / "second_edge_intel"
    assert s.last_partial_failure == []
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


def test_download_webattack_floor_keeps_old_file(tmp_path: Path, monkeypatch):
    """#1496 残缺下限守卫:新 webattack 文件行数 = 旧件 5%(低于一成)
    → 按失败拒收,不装新件、旧件一字节不动、任务面出声
    (last_partial_failure/errors 同款,与 malicious_ip / rir_* 同做法)。"""
    d = tmp_path / "second_edge_intel"
    d.mkdir()
    old = d / "webattack.csv"
    # 旧件 100 行(合成 IP)
    old_rows = "".join(
        f'"198.51.100.{i + 1}",1,1797077920\n'
        for i in range(100))
    old.write_text('ip,weight,"last_seen"\n' + old_rows, encoding="utf-8")
    truncated = 'ip,weight,"last_seen"\n"198.51.100.20",9,1797077920\n'
    _fake_download(monkeypatch, {
        "threatintel_bruteforce.csv.gz": BRUTEFORCE_SAMPLE.encode(),
        "threatintel_webattack.csv.gz": truncated.encode(),
        "threatintel_portscan.csv.gz": b"",
    })
    s = SecondEdgeIntelSource(data_dir=tmp_path)
    s.download()
    assert old.read_text(encoding="utf-8") == 'ip,weight,"last_seen"\n' + old_rows
    assert s.last_partial_failure == ["webattack"]
    assert "below 10%" in s.last_partial_errors["webattack"]


def test_download_webattack_above_floor_installs(tmp_path: Path, monkeypatch):
    """#1496:新件行数 = 旧件 90%(高于一成线)→ 照常安装。"""
    d = tmp_path / "second_edge_intel"
    d.mkdir()
    old = d / "webattack.csv"
    old.write_text(
        'ip,weight,"last_seen"\n'
        + "".join(f'"198.51.100.{i}",1,1797077920\n' for i in range(100)),
        encoding="utf-8")
    new_rows = "".join(
        f'"203.0.113.{i + 1}",1,1797077920\n'
        for i in range(90))
    _fake_download(monkeypatch, {
        "threatintel_bruteforce.csv.gz": BRUTEFORCE_SAMPLE.encode(),
        "threatintel_webattack.csv.gz": (
            'ip,weight,"last_seen"\n' + new_rows).encode(),
        "threatintel_portscan.csv.gz": b"",
    })
    s = SecondEdgeIntelSource(data_dir=tmp_path)
    s.download()
    assert s.last_partial_failure == []
    body = (d / "webattack.csv").read_text(encoding="utf-8")
    assert body.count("203.0.113.") == 90


def test_download_all_three_fail_raises(tmp_path: Path, monkeypatch):
    from ipdb._sources import _download as dlmod

    def fake(url, dest, token=None, **kw):
        raise OSError("network down")

    monkeypatch.setattr(dlmod, "download_file", fake)
    s = SecondEdgeIntelSource(data_dir=tmp_path)
    with pytest.raises(RuntimeError):
        s.download()


def test_download_two_required_legs_fail_with_empty_portscan_raises(
        tmp_path: Path, monkeypatch):
    """P1-2 回归:portscan 常空不算失败腿;bruteforce + webattack 两条
    真数据腿全挂必须 raise(旧「全挂 = 3 份」口径下永不触发)。"""
    _fake_download(monkeypatch, {
        # 两条真数据腿都是 200-OK 坏载荷(HTML 错误页)
        "threatintel_bruteforce.csv.gz": b"<html>error page</html>",
        "threatintel_webattack.csv.gz": b"<html>error page</html>",
        # portscan 常空件:走跳过分支,不进 failed 也不算腿
        "threatintel_portscan.csv.gz": b"",
    })
    s = SecondEdgeIntelSource(data_dir=tmp_path)
    with pytest.raises(RuntimeError):
        s.download()
    assert s.last_partial_failure == ["bruteforce", "webattack"]
