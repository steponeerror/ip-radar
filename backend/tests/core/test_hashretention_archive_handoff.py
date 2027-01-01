"""#2327 归档换道:rebuild_with_keys 只在 catchup 关时兜底就地归档;缺省
(catchup 开)由播种车道补归档,播种开轮前盘忙让路——重建名额不再被归档
占住(codelake 一轮 ≈ 1.9 小时,每天 8% 名额,facts §3 候选 1)。

裁决:docs/reports/2026-12-29-scale-1000/rulings-2027-01-02-0126.md Q1;
事实:docs/reports/2026-12-29-scale-1000/facts-archive-codelake.md §3。
两条车道跑同一轮的归档产物须一致:原始证据(gzip 解压后的行)字节级
一致、meta 纪元一致;索引 LMDB 文件字节级不比(压实时机不同,拿读面
等价性兜住:meta + 原始行)。

私名 patch 基线只许降(#557):让路这组测试全部走公开缝——
wait_disk_quiet / _disk_busy 的 probe / rebuild_in_flight 参数缝
(缺省 None = 生产行为不变)、公开模块名 LAST_QUIET_AT,以及公开函数
wait_disk_quiet 本身(播种接线用例 monkeypatch 公开名)。
"""

import sys
import threading
import time
from datetime import datetime, timezone

import pytest

from ipdb import _revindex
from ipdb._hashretention import _hook
from ipdb._hashretention._layout import read_meta
from ipdb._hashretention._hook import (
    archive_in_subprocess,
    archive_source_keys,
    seed_unarchived_sources,
    wait_disk_quiet,
)
from ipdb._strkeys import rebuild_with_keys
from tests.core.test_strkeys import _RebuildingSrc, _commit_store
from tests.core.test_hashretention_hook import CASE10_ROWS

FIXED_NOW = datetime(2027, 1, 2, tzinfo=timezone.utc)


@pytest.fixture(autouse=True)
def _no_revindex(monkeypatch):
    # 只量归档不量建反查索引(照 test_hashretention_hook 的口径)。
    monkeypatch.setenv(_revindex.SWITCH_ENV, "0")
    # LAST_QUIET_AT 是模块级缓存:上一条用例留下的「盘闲」判定不许污染本条。
    monkeypatch.setattr(_hook, "LAST_QUIET_AT", 0.0)


def _raw_text(root):
    """解出 raw/ 下全部 gzip 成员的明文(按文件名排,拼接)。"""
    import gzip
    raws = sorted((root / "raw").rglob("*.jsonl.gz"))
    return "".join(
        gzip.open(p, "rb").read().decode("utf-8") for p in raws)


# ── 换道本体:rebuild 不再就地归档 ─────────────────────────────

def test_rebuild_defers_to_seed_lane(tmp_path):
    """缺省(catchup 开):rebuild_with_keys 不建留档目录;播种车道补上。"""
    src = _RebuildingSrc(tmp_path, CASE10_ROWS)
    rebuild_with_keys(src)
    root = tmp_path / "hash-retention"
    assert not root.exists()      # 兜底没触发,名额立即释放
    seeded = seed_unarchived_sources(
        sources=[src], root=root, now_fn=lambda: FIXED_NOW)
    assert seeded == ["fakekeys"]
    meta = read_meta(root)
    assert meta["sources"]["fakekeys"]["epoch"] > 0


def test_rebuild_fallback_archives_when_catchup_off(tmp_path, monkeypatch):
    """catchup 关(IP_RADAR_RETENTION_CATCHUP=0,「只报不补」旧口径):
    就地归档兜底保留,纪元推进不靠播种。"""
    monkeypatch.setenv("IP_RADAR_RETENTION_CATCHUP", "0")
    src = _RebuildingSrc(tmp_path, CASE10_ROWS)
    rebuild_with_keys(src)
    root = tmp_path / "hash-retention"
    meta = read_meta(root)
    assert meta["sources"]["fakekeys"]["epoch"] > 0


# ── 两条车道产物一致 ────────────────────────────────────────

def test_archive_product_identical_across_lanes(tmp_path, monkeypatch):
    """同一键库:进程内车道与子进程车道的归档产物一致(原始行字节级、
    meta 纪元级)。盘上产物一致是「换道不换语义」的证据。"""
    dir_a, dir_b = tmp_path / "A", tmp_path / "B"
    dir_a.mkdir(), dir_b.mkdir()
    src_a, src_b = _RebuildingSrc(dir_a, CASE10_ROWS), _RebuildingSrc(dir_b, CASE10_ROWS)
    _commit_store(src_a)
    _commit_store(src_b)
    root_a, root_b = dir_a / "hash-retention", dir_b / "hash-retention"

    rep = archive_source_keys(src_a, root=root_a, round_at=FIXED_NOW)
    assert rep is not None
    monkeypatch.setenv("IP_RADAR_RETENTION_ARCHIVE_SUBPROCESS", "1")
    seeded = seed_unarchived_sources(
        sources=[src_b], root=root_b, now_fn=lambda: FIXED_NOW)
    assert seeded == ["fakekeys"]

    assert _raw_text(root_a) == _raw_text(root_b)
    ma, mb = read_meta(root_a), read_meta(root_b)
    assert ma["sources"]["fakekeys"] == mb["sources"]["fakekeys"]


# ── 名额阀:归档在跑,重建不等 ───────────────────────────────

def test_rebuild_gets_slot_while_archive_child_running(tmp_path):
    """子进程归档(慢,假命令 sleep)在跑时,rebuild_with_keys 照常完成,
    不排在归档后面;归档与重建互不占对方名额。"""
    (tmp_path / "A").mkdir()
    src_a = _RebuildingSrc(tmp_path / "A", CASE10_ROWS)
    _commit_store(src_a)
    root_a = tmp_path / "A" / "hash-retention"
    stop = threading.Event()
    done = threading.Event()

    def _archive():
        archive_in_subprocess(
            src_a, root=root_a, round_at=FIXED_NOW, stop_event=stop,
            argv=[sys.executable, "-c", "import time; time.sleep(60)"])
        done.set()

    th = threading.Thread(target=_archive, daemon=True)
    th.start()
    try:
        (tmp_path / "B").mkdir()
        src_b = _RebuildingSrc(tmp_path / "B", CASE10_ROWS)
        t0 = time.monotonic()
        assert rebuild_with_keys(src_b) > 0
        elapsed = time.monotonic() - t0
        assert elapsed < 30            # 重建没等归档(sleep 还挂着)
        assert th.is_alive()           # 归档子进程仍在跑
    finally:
        stop.set()
        assert done.wait(30)
        th.join(30)


# ── 盘忙让路(wait_disk_quiet)──────────────────────────────

def test_seed_yields_while_rebuild_in_flight(tmp_path, monkeypatch):
    """重建在途:播种开轮前让路(用公开缝把 wait_disk_quiet 换成「等到
    stop 才回」的桩,只考播种的接线),runner 不动;stop 置位后立刻让出
    (不等盘闲)——让完重看再干,不许开轮。"""
    src = _RebuildingSrc(tmp_path, CASE10_ROWS)
    _commit_store(src)
    root = tmp_path / "hash-retention"

    def fake_wait(stop_event=None, **kw):
        while not (stop_event is not None and stop_event.is_set()):
            time.sleep(0.02)

    monkeypatch.setattr(_hook, "wait_disk_quiet", fake_wait)
    calls = []
    stop = threading.Event()
    timer = threading.Timer(0.3, stop.set)
    timer.start()
    try:
        t0 = time.monotonic()
        seeded = seed_unarchived_sources(
            sources=[src], root=root, stop_event=stop,
            runner=lambda s, *, root, round_at=None: calls.append(s) or None)
    finally:
        timer.join()
    assert seeded == []
    assert calls == []                 # 一轮都没开
    assert time.monotonic() - t0 >= 0.25   # 确实让路了一阵,不是直接冲


def test_disk_busy_yields_then_proceeds(monkeypatch):
    """iowait 超阈值 → 让;回落后放行(走 probe / rebuild_in_flight 参数缝)。"""
    samples = [(1000.0, 0.0), (1001.0, 1.0),      # 第一看:窗口比值 1.0 > 0.25
               (2000.0, 0.0), (2001.0, 0.0)]      # 第二看:0.0 → 闲
    n_calls = []

    def fake_probe():
        n_calls.append(1)
        return samples.pop(0) if samples else None

    monkeypatch.setitem(_hook.TUNING, "iowait_window_s", 0.01)
    monkeypatch.setitem(_hook.TUNING, "busy_poll_s", 0.01)
    t0 = time.monotonic()
    wait_disk_quiet(probe=fake_probe, rebuild_in_flight=lambda: False)
    assert time.monotonic() - t0 < 5       # 让了一轮就回,不是死等
    assert len(n_calls) >= 4               # 真的看了两眼(2 采样 × 2 检查)


def test_disk_busy_ignores_iowait_when_probe_dead(monkeypatch):
    """探针哑火(非 Linux / 读坏)→ 不判忙,直接放行(best-effort 语义)。"""
    monkeypatch.setitem(_hook.TUNING, "iowait_window_s", 0.01)
    monkeypatch.setitem(_hook.TUNING, "busy_poll_s", 0.01)
    t0 = time.monotonic()
    wait_disk_quiet(probe=lambda: None, rebuild_in_flight=lambda: False)
    assert time.monotonic() - t0 < 1       # 没等(等了会睡 busy_poll_s)


def test_fresh_quiet_verdict_skips_reprobe(monkeypatch):
    """距上次「盘闲」判定不到 busy_poll_s:相邻小源不重付 iowait 窗口。
    busy_poll_s 拉到 10 秒:判定新鲜时第二发立即回;摘掉短路的话第二发
    会真等到 stop(0.5 秒),<0.2 断言红。"""
    samples = [(1000.0, 0.0), (1001.0, 0.0)]      # 看一眼就闲(第一次用)
    monkeypatch.setitem(_hook.TUNING, "iowait_window_s", 0.01)
    monkeypatch.setitem(_hook.TUNING, "busy_poll_s", 10.0)
    wait_disk_quiet(probe=lambda: samples.pop(0) if samples else None,
                    rebuild_in_flight=lambda: False)   # 盖「盘闲」新鲜章
    stop = threading.Event()
    threading.Timer(0.5, stop.set).start()
    try:
        t0 = time.monotonic()
        wait_disk_quiet(stop, probe=lambda: None,
                        rebuild_in_flight=lambda: True)  # 重建在途也没用
        assert time.monotonic() - t0 < 0.2           # 判定还新鲜,不重探
    finally:
        stop.set()


def test_rebuild_signal_alone_yields(monkeypatch):
    """重建在途信号本身就能判忙:即使 iowait 全闲,也要让到 stop 置位。
    摘掉 _disk_busy 的重建信号分支(probe 全闲)则立即回,≥0.25 断言红。"""
    monkeypatch.setitem(_hook.TUNING, "iowait_window_s", 0.01)
    monkeypatch.setitem(_hook.TUNING, "busy_poll_s", 0.01)
    probe = lambda: (1000.0, 0.0)          # iowait 恒 0(闲)
    stop = threading.Event()
    threading.Timer(0.3, stop.set).start()
    try:
        t0 = time.monotonic()
        wait_disk_quiet(stop, probe=probe,
                        rebuild_in_flight=lambda: True)
        assert time.monotonic() - t0 >= 0.25
    finally:
        stop.set()


def test_iowait_sample_reads_proc_stat():
    """真机冒烟:/proc/stat 的 cpu 行能取到 (总 jiffies, iowait jiffies)。"""
    sample = _hook._iowait_sample()
    assert sample is not None
    total, iowait = sample
    assert total > 0 and 0 <= iowait <= total
