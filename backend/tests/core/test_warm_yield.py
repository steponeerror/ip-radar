"""保温轮逐文件让路(#2221 T31)。

每个文件读之前看 `_registry.queries_in_flight()`,有查询在飞就等(每文件
最多 YIELD_MAX_S 秒);单轮墙钟帽 ROUND_CAP_S,过线的文件这一轮不读;
轮尾读数 `last_round()` 给 T33 量具读。设计稿 §7 第 3 条。

替身纪律(任务书 §6):计数器替身一律 patch 公有名字
`_registry.queries_in_flight`,不许 patch 私有读函数。
"""

import logging
import threading
import time

import pytest

from ipdb import _registry as reg
from ipdb import _warm as warm


@pytest.fixture(autouse=True)
def _quiet_warm_module(monkeypatch):
    """删 warm 环境变量,备份会被测试改写的模块常量(结束改回)。"""
    for var in ("IP_RADAR_WARM_INTERVAL_H", "IP_RADAR_WARM_STARTUP_WAIT_MAX_S",
                "IP_RADAR_DISK_CACHE_TIER"):
        monkeypatch.delenv(var, raising=False)
    saved = warm.YIELD_MAX_S
    yield
    warm.YIELD_MAX_S = saved


@pytest.fixture
def small_file(tmp_path):
    f = tmp_path / "data.mdb"
    f.write_bytes(b"x" * 4096)
    return f


def test_no_wait_when_idle(small_file, monkeypatch):
    monkeypatch.setattr(reg, "queries_in_flight", lambda: 0)
    sleeps = []
    monkeypatch.setattr(warm.time, "sleep", lambda s: sleeps.append(s))
    st = {}
    files, nbytes, _dt = warm.warm_files([small_file], stats=st)
    assert files == 1
    assert nbytes == small_file.stat().st_size
    assert st["yield_files"] == 0
    assert st["yield_s"] == 0.0
    assert sleeps == []


def test_waits_while_query_in_flight_then_reads(small_file, monkeypatch):
    calls = []

    def fake():
        calls.append(1)
        return 1 if len(calls) <= 3 else 0

    monkeypatch.setattr(reg, "queries_in_flight", fake)
    st = {}
    files, _nbytes, _dt = warm.warm_files([small_file], stats=st)
    assert files == 1                      # 等到了就读
    assert st["yield_files"] == 1
    assert st["yield_s"] >= 3 * warm._YIELD_POLL_S


def test_yield_counts_every_file_under_pool_threads(tmp_path, monkeypatch):
    """计数口径(#2221 T31 r2,OCR-2317-1):多文件多线程全让路时,
    yield_files / yield_s 一个不丢。在飞恒真;sleep 替身真睡 1.5 轮的时长
    (time.sleep 保证至少睡足)→ 每文件恰 2 轮后顶到 YIELD_MAX_S = 3 轮出圈,
    waited 恰为 2×poll。"""
    monkeypatch.setattr(reg, "queries_in_flight", lambda: 1)
    real_sleep = time.sleep
    monkeypatch.setattr(warm.time, "sleep",
                        lambda s: real_sleep(1.5 * warm._YIELD_POLL_S))
    warm.YIELD_MAX_S = 3 * warm._YIELD_POLL_S
    paths = []
    for i in range(8):
        f = tmp_path / f"f{i}.mdb"
        f.write_bytes(b"x" * 4096)
        paths.append(f)
    st = {}
    files, _nbytes, _dt = warm.warm_files(paths, threads=4, stats=st)
    assert files == 8
    assert st["yield_files"] == 8
    assert abs(st["yield_s"] - 16 * warm._YIELD_POLL_S) < 1e-9


def test_wait_is_bounded(small_file, monkeypatch):
    monkeypatch.setattr(reg, "queries_in_flight", lambda: 1)
    warm.YIELD_MAX_S = 0.05
    st = {}
    t = threading.Thread(target=lambda: warm.warm_files([small_file], stats=st))
    t.start()
    t.join(2)
    assert not t.is_alive()                # 上限生效,线程在 2 秒内结束
    assert st["files"] == 1                # 等满了照样读
    assert 0.05 <= st["yield_s"] < 0.5


def test_deadline_skips_remaining_without_reading(tmp_path, caplog):
    f1 = tmp_path / "a.mdb"
    f1.write_bytes(b"a" * 1024)
    f2 = tmp_path / "b.mdb"
    f2.write_bytes(b"b" * 1024)
    st = {}
    with caplog.at_level(logging.WARNING, logger="ipdb._warm"):
        files, nbytes, _dt = warm.warm_files(
            [f1, f2], deadline=time.monotonic() - 1, stats=st)
    assert files == 0
    assert nbytes == 0
    assert st["not_read"] == 2
    assert st["skipped"] == 0              # 未读与失败分开
    assert "deadline passed" in caplog.text


def _stub_lists(monkeypatch, small_file):
    monkeypatch.setattr(warm, "v4_data_files", lambda sources=None: [small_file])
    monkeypatch.setattr(warm, "retention_index_files", lambda: [])
    monkeypatch.setattr(warm, "segtable_files", lambda: [])
    monkeypatch.setattr(warm, "keytable_files", lambda: [])
    monkeypatch.setattr(warm, "flat_files", lambda sources=None: [])


def test_round_all_reports_cap_and_warns(small_file, monkeypatch, caplog):
    _stub_lists(monkeypatch, small_file)
    with caplog.at_level(logging.WARNING, logger="ipdb._warm"):
        warm._round_all(deadline=time.monotonic() - 1)
    lr = warm.last_round()
    assert lr["capped"] is True
    assert lr["not_read"] == 1
    assert "round hit the" in caplog.text


def test_round_all_records_files_and_dt(small_file, monkeypatch):
    _stub_lists(monkeypatch, small_file)
    warm._round_all()
    lr = warm.last_round()
    assert lr["files"] == 1
    assert lr["nbytes"] == small_file.stat().st_size
    assert lr["dt"] >= 0
    assert lr["capped"] is False
    assert lr["ended_at"] > 0


def test_info_line_mentions_yield(small_file, monkeypatch, caplog):
    calls = []

    def fake():
        calls.append(1)
        return 1 if len(calls) <= 1 else 0

    monkeypatch.setattr(reg, "queries_in_flight", fake)
    warm.YIELD_MAX_S = 0.05
    with caplog.at_level(logging.INFO, logger="ipdb._warm"):
        warm.warm_files([small_file])
    assert "yielded=1 files" in caplog.text


def test_last_round_is_a_copy(small_file, monkeypatch):
    _stub_lists(monkeypatch, small_file)
    warm._round_all()
    d = warm.last_round()
    d["files"] = 999
    assert warm.last_round()["files"] == 1
