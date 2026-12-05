"""#901:重建 done 汇总行四段耗时账(download_s/prep_s/build_s/commit_s
+ elapsed_s)。

- 对账口径:四段之和 ≈ elapsed_s(入队起算),差值 = 排队与锁等待等
  未分段窗口(容差 1 秒;真时钟整跑一次真实提交机)。
- build_s/commit_s 与 committed 行(#670)同源同值:进程内车道经
  _lmdb.take_lane_timings(),子进程车道由父进程解析 stderr committed 行
  —— 两车道各钉一条用例。
- 分段真伪用步进假时钟钉(UpdateManager(clock=...) 注入,不 patch 私
  名):download_s/prep_s 各恰是一次首尾差,变异(去掉赋值 / prep 与
  build 取同一点)各自红一条。
"""
import logging
import re
import threading
import time

import pytest

from ipdb._tasks import UpdateManager
from ipdb._sources.greensnow import GreensnowSource

# done 汇总行的四段 + elapsed(_tasks._run_task 唯一格式点)
_ROW_PAT = (r"download_s=([\d.]+) prep_s=([\d.]+) build_s=([\d.]+) "
            r"commit_s=([\d.]+) elapsed_s=([\d.]+)")


def _make_manager(by_name: dict, clock=None):
    locks: dict[str, threading.Lock] = {}

    def lock_for(n):
        locks.setdefault(n, threading.Lock())
        return locks[n]

    return UpdateManager(resolve_source=lambda n: by_name.get(n),
                         lock_for=lock_for, clock=clock)


def _wait_terminal(mgr, task, timeout=30):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        state = mgr.task_state(task.id)
        if state in ("done", "failed", "cancelled"):
            return state
        time.sleep(0.05)
    return mgr.task_state(task.id)


def _done_row(msgs):
    rows = [m for m in msgs if ": done:" in m and "download_s=" in m]
    assert len(rows) == 1, rows
    return rows[0]


class _StepClock:
    """每次读固定步进的单调假时钟(线程共享,worker 线程里也推进)。

    步进假时钟而非「在 download 里拨钟」:分段边界处各恰一次取钟,
    每段的值 = 步进 × 该窗口内的取钟次数 —— 窗口被改成同一点(变异)
    段值立即归 0,无需任何注入钩子。"""

    def __init__(self, step=5.0):
        self.t = 1000.0
        self.step = step

    def __call__(self):
        self.t += self.step
        return self.t


def test_done_row_segments_reconcile_with_elapsed(tmp_path, monkeypatch, caplog):
    """真时钟整跑一次真实提交机(Greensnow 本地文件源,download 换成本
    地写):done 行四段齐全、非负,四段之和与 elapsed_s 差 < 1 秒;且
    done 行的 build_s 与 v4 committed 行同值(同源同时钟,不另取表)。"""
    monkeypatch.delenv("IP_RADAR_REBUILD_SUBPROCESS", raising=False)
    raw = tmp_path / "greensnow.txt"
    raw.write_text("1.2.3.4\n5.6.7.8\n")
    src = GreensnowSource(tmp_path)
    # 实例属性覆写 download(公共名,不涉私名 patch 基线):不连外网,
    # 本地落 raw 模拟下载段(真实时钟窗口,值多少不论,只进对账和)。
    src.download = lambda token=None: raw.write_text("1.2.3.4\n5.6.7.8\n9.9.9.9\n")
    mgr = _make_manager({"greensnow": src})
    with caplog.at_level(logging.INFO):
        task = mgr.enqueue_one("greensnow")
        assert _wait_terminal(mgr, task) == "done"
    msgs = [rec.getMessage() for rec in caplog.records]
    row = _done_row(msgs)
    m = re.search(_ROW_PAT, row)
    assert m, row
    dl, prep, build, commit, elapsed = (float(g) for g in m.groups())
    assert dl >= 0 and prep >= 0 and build >= 0 and commit >= 0
    assert abs(dl + prep + build + commit - elapsed) < 1.0
    v4 = next(ln for ln in msgs if "v4 committed:" in ln)
    assert f"build_s={build:.1f}" in v4, (v4, row)


def test_done_row_segments_are_real_windows_step_clock(tmp_path, caplog):
    """步进假时钟钉分段真伪:download_s/prep_s 各恰是一次首尾差(一个
    步进),build_s 走回退口径(假源未走提交机 = 重建段全程)、commit_s
    记 0。变异 1(去掉 download_s 赋值)与变异 2(prep_s 取 build_s 同一
    时钟点 → 恒 0)各自让本用例红。"""
    class _LocalSrc:
        name = "timing_src"
        download_host = None

        def __init__(self, path):
            self._path = path
            self._path.write_text("1.2.3.4\n")

        def download(self, token=None):
            self._path.write_text("1.2.3.4\n5.5.5.5\n")

        def rebuild(self, progress=None):
            return 0   # 假源不走提交机:done 行 build/commit 走回退口径

    clock = _StepClock(step=5.0)
    mgr = _make_manager({"timing_src": _LocalSrc(tmp_path / "timing_src.raw")},
                        clock=clock)
    with caplog.at_level(logging.INFO, logger="ipdb._tasks"):
        task = mgr.enqueue_one("timing_src")
        assert _wait_terminal(mgr, task) == "done"
    row = _done_row([rec.getMessage() for rec in caplog.records])
    m = re.search(_ROW_PAT, row)
    assert m, row
    dl, prep, build, commit, elapsed = (float(g) for g in m.groups())
    # 取钟序列:入队、t_run0、t_dl0、t_dl1、t_build0、t_done —— 各窗口
    # 内恰一次首尾差 = 一个步进;elapsed 从入队起算(6 次读 = 5 步)。
    assert dl == 5.0, row     # 变异 1(赋值删除/置 0)在此红
    assert prep == 5.0, row   # 变异 2(prep 同 build 钟点 → 恒 0)在此红
    assert build == 5.0 and commit == 0.0, row
    assert elapsed == 25.0, row


def test_rebuild_only_lane_reports_download_s_zero(tmp_path, monkeypatch, caplog):
    """rebuild-only 车道跳过下载:download_s 记 0,四段仍齐全(rebuild-only
    不留空段,elapsed 对账口径不破)。"""
    monkeypatch.delenv("IP_RADAR_REBUILD_SUBPROCESS", raising=False)
    raw = tmp_path / "greensnow.txt"
    raw.write_text("1.2.3.4\n5.6.7.8\n")
    src = GreensnowSource(tmp_path)
    mgr = _make_manager({"greensnow": src})
    with caplog.at_level(logging.INFO):
        task = mgr.enqueue_one_detached("greensnow", rebuild_only=True)
        assert _wait_terminal(mgr, task) == "done"
    row = _done_row([rec.getMessage() for rec in caplog.records])
    m = re.search(_ROW_PAT, row)
    assert m, row
    dl, prep, build, commit, elapsed = (float(g) for g in m.groups())
    assert dl == 0.0, row
    assert prep >= 0 and build >= 0 and commit >= 0
    assert abs(dl + prep + build + commit - elapsed) < 1.0


def test_subprocess_lane_build_commit_from_committed_lines(
        tmp_path, monkeypatch, caplog):
    """子进程车道:父进程取不到孩子腿的时钟,build_s/commit_s 从 stderr
    committed 行解析(build_s 双腿同窗口取 max;commit_s 两腿顺序执行相
    加),done 行的 build_s 与转发的 v4 committed 行同值。"""
    monkeypatch.setenv("IP_RADAR_DATA_DIR", str(tmp_path))
    monkeypatch.setenv("IP_RADAR_REBUILD_SUBPROCESS", "1")
    raw = tmp_path / "greensnow.txt"
    raw.write_text("1.2.3.4\n5.6.7.8\n")
    src = GreensnowSource(tmp_path)
    src.download = lambda token=None: raw.write_text("1.2.3.4\n5.6.7.8\n")
    mgr = _make_manager({"greensnow": src})
    with caplog.at_level(logging.INFO):
        task = mgr.enqueue_one("greensnow")
        assert _wait_terminal(mgr, task) == "done"
    msgs = [rec.getMessage() for rec in caplog.records]
    row = _done_row(msgs)
    m = re.search(_ROW_PAT, row)
    assert m, row
    dl, prep, build, commit, elapsed = (float(g) for g in m.groups())
    assert dl >= 0 and prep >= 0
    v4 = next(ln for ln in msgs if "v4 committed:" in ln)
    assert f"build_s={build:.1f}" in v4, (v4, row)
    # commit_s ≥ v4 腿值(v6 腿顺序执行,相加口径)
    v4_commit = float(re.search(r"commit_s=([\d.]+)", v4).group(1))
    assert commit >= v4_commit
