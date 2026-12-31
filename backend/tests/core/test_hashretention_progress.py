"""#2163:哈希留档归档进度旁证——进度文件 + 告警行进度段。

门 1(新文件,至少 4 例):轮中进度文件在且行数>0;轮结束 / 异常退出文件
消失;节流(interval_s 缝)间隔内不重写;速率算不出写「速率未知」。
门 2:无进度文件时 long_running 告警行与改动前逐字相同。
只测行为(文件在不在、行长什么样),不打内部桩。
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import psutil
import pytest

from ipdb._hashretention._hook import lag_warning_line
from ipdb._hashretention._layout import (
    fmt_round,
    progress_path,
    progress_suffix,
    read_meta,
    read_progress,
    write_meta,
    write_progress,
)
from ipdb._hashretention._store import RetentionStore

from tests.core.test_hashretention_hook import (
    FIXED_NOW,
    _behind_fixture,
)

T1 = datetime(2026, 12, 12, 12, 0, tzinfo=timezone.utc)
T2 = datetime(2026, 12, 12, 13, 0, tzinfo=timezone.utc)


def _rows(n: int):
    return [{"k": "sha256:" + f"{i:064x}", "e": {"v": i}} for i in range(n)]


def test_progress_file_written_mid_round_and_cleared_after(tmp_path):
    """轮中:进度文件在、行数>0、源名对;轮正常结束:文件消失。"""
    root = tmp_path / "hr"
    store = RetentionStore(root)
    seen: dict = {}

    def gen():
        for r in _rows(3):
            yield r
        seen["rec"] = read_progress(root)      # 迭代中途看一眼
        seen["exists"] = progress_path(root).exists()

    store.apply_round("s", T1, gen(), epoch=5, progress_interval_s=0)
    rec = seen["rec"]
    assert rec is not None
    assert rec["source"] == "s"
    assert rec["archived_rows"] > 0
    assert seen["exists"]
    # 轮结束:清掉
    assert read_progress(root) is None


def test_progress_file_cleared_on_exception(tmp_path):
    """异常退出:进度文件也清掉,原异常照常上抛。"""
    root = tmp_path / "hr"
    store = RetentionStore(root)

    def gen():
        yield _rows(1)[0]
        raise RuntimeError("boom")

    with pytest.raises(RuntimeError):
        store.apply_round("s", T1, gen(), epoch=5, progress_interval_s=0)
    assert read_progress(root) is None


def test_progress_throttled_within_interval(tmp_path):
    """节流:progress_interval_s 拉大,间隔内不重写(只第一组写一次)。"""
    root = tmp_path / "hr"
    store = RetentionStore(root)
    mtimes: list = []

    def gen():
        for r in _rows(2):
            yield r
        mtimes.append(progress_path(root).stat().st_mtime_ns)
        yield _rows(1)[0]
        mtimes.append(progress_path(root).stat().st_mtime_ns)

    store.apply_round("s", T1, gen(), epoch=5, progress_interval_s=10_000)
    assert len(mtimes) == 2
    assert mtimes[0] == mtimes[1]            # 同一次写,文件没被重写


def _long_running_fixture(tmp_path, monkeypatch):
    """落后夹具 + 在途登记(round_at 3 小时前、pid 是自己)→ long_running。"""
    src, root = _behind_fixture(tmp_path, monkeypatch)
    meta = read_meta(root)
    old = fmt_round(FIXED_NOW - timedelta(hours=3))
    meta["in_progress"] = {"lagging": {"epoch": 2, "round_at": old,
                                       "pid": os.getpid(),
                                       "pid_created": psutil.Process().create_time()}}
    write_meta(root, meta)
    return src, root


def _run_warning(root, src):
    return lag_warning_line([src], root=root,
                            now=FIXED_NOW + timedelta(hours=3))


def test_rate_uncomputable_suffix(tmp_path, monkeypatch):
    """进度在但只有一次采样(无 prev)→ 速率未知,不编数。"""
    src, root = _long_running_fixture(tmp_path, monkeypatch)
    write_progress(root, {"source": "lagging",
                          "round_at": fmt_round(FIXED_NOW),
                          "archived_rows": 2, "skipped_rows": 0,
                          "updated": fmt_round(FIXED_NOW), "prev": None})
    line = _run_warning(root, src)
    assert line == ("哈希留档归档进行过久:lagging(已 6.0 小时)"
                    ",已归档 2 行,最近每分钟约 速率未知 行")


def test_long_running_line_unchanged_without_progress(tmp_path, monkeypatch):
    """门 2:无进度文件 → long_running 告警行与改动前逐字相同。"""
    src, root = _long_running_fixture(tmp_path, monkeypatch)
    assert _run_warning(root, src) == "哈希留档归档进行过久:lagging(已 6.0 小时)"


def test_long_running_line_has_progress_suffix(tmp_path, monkeypatch):
    """进度文件在 → 告警行尾接进度段;速率由读方按两次采样现算。"""
    src, root = _long_running_fixture(tmp_path, monkeypatch)
    write_progress(root, {
        "source": "lagging", "round_at": fmt_round(FIXED_NOW - timedelta(hours=3)),
        "archived_rows": 120, "skipped_rows": 0,
        "updated": "2026-12-12T12:40:00Z",
        "prev": {"archived_rows": 60, "updated": "2026-12-12T12:39:00Z"},
    })
    line = _run_warning(root, src)
    assert line == ("哈希留档归档进行过久:lagging(已 6.0 小时)"
                    ",已归档 120 行,最近每分钟约 60 行")


# P1-2 探针:走真实 _behind_fixture + _seed_worker 链,日志用自挂 Handler
# 收(子进程无 caplog)。fresh 进程节流槽 0.0 → archive 心跳首发必发,
# 不加私名 patch(先例 test_rebuild_heartbeat:节流时间戳是进程级状态,
# 同进程第二处接线会被前面的节流吞掉,新进程首调必发,与生产同状)。
_SEED_PROGRESS_PROBE = r"""
import json, logging, sys, threading
sys.path.insert(0, sys.argv[2])
from pathlib import Path
import pytest
from tests.core.test_hashretention_hook import _behind_fixture
from ipdb._hashretention import _hook as hook
from ipdb._sources import _lmdb as _db

msgs = []
class _H(logging.Handler):
    def emit(self, r):
        msgs.append(r.getMessage())
_lg = logging.getLogger("ipdb._hashretention._hook")
_lg.addHandler(_H())
_lg.setLevel(logging.INFO)

mp = pytest.MonkeyPatch()
src, root = _behind_fixture(Path(sys.argv[1]), mp)
before = _db._STAGE_SINK
hook._seed_worker("progress-test", threading.Event(), [src], root)
hook._seed_heartbeat_sink("compact 5", root=root)   # 别车道心跳
mp.undo()
progress = [m for m in msgs
            if m.startswith("hash retention archive progress: ")]
print(json.dumps({"progress": progress[:1],
                  "compact_logged": any("compact 5" in m for m in msgs),
                  "restored": _db._STAGE_SINK is before}))
"""


def test_seed_worker_logs_progress_and_restores_sink(tmp_path):
    """review-2168 P1-2 / P2-1:经 _seed_worker 真链(播种 → 归档 →
    apply_round 心跳 → 日志出口)断言 INFO 进度行;非 archive 开头的心跳
    (compact 等别的车道)不出这个出口;线程退出后 _STAGE_SINK 恢复原值。
    在子进程里跑(节流槽理由见探针注释)。"""
    backend = Path(__file__).resolve().parents[2]
    proc = subprocess.run(
        [sys.executable, "-c", _SEED_PROGRESS_PROBE, str(tmp_path),
         str(backend)],
        capture_output=True, text=True, timeout=300,
        # #2267 后缺省开;此探针量的是旧路径的 archive 心跳,显式关掉。
        cwd=str(backend),
        env={**os.environ, "PYTHONPATH": str(backend),
             "IP_RADAR_RETENTION_SORTED_FEED": "0"})
    assert proc.returncode == 0, proc.stderr
    out = json.loads(proc.stdout.strip().splitlines()[-1])
    assert out["progress"], out
    assert "source=lagging" in out["progress"][0]
    assert "archived=" in out["progress"][0] and "skipped=" in out["progress"][0]
    assert not out["compact_logged"]
    assert out["restored"]


def test_resume_round_skipped_rows_in_suffix(tmp_path):
    """review-2168 P2-3:续做轮全部组走跳过分支(already_applied)→
    进度文件 skipped_rows 计入,状态行多「,跳过 Z 行」且不再显示全 0。
    同纪元先归档一次(半路中断,登记留下)再归档一次。"""
    root = tmp_path / "hr"
    store = RetentionStore(root, batch_rows=2)
    rows = _rows(4)

    def interrupted():
        yield from rows[:3]
        raise KeyboardInterrupt

    with pytest.raises(KeyboardInterrupt):
        store.apply_round("s", T1, interrupted(), epoch=5,
                          progress_interval_s=0)
    seen: dict = {}

    def resume():
        for r in rows:
            yield r
        seen["rec"] = read_progress(root)
        seen["suffix"] = progress_suffix(root, "s")

    rep = store.apply_round("s", T2, resume(), epoch=5,
                            progress_interval_s=0)
    assert rep.already_applied == 2          # 第一次已提交的 2 组
    assert rep.rows == 2                     # 事务回滚的第 3 组重算,第 4 组新归
    rec = seen["rec"]
    # seen 是轮中快照(行迭代耗尽的时点),archived_rows 取到几组就是几:
    # 只钉「跳过数已计入进度文件与状态行」这一条行为。
    assert rec["skipped_rows"] == 2 and rec["archived_rows"] >= 1
    assert ",跳过 2 行" in seen["suffix"]
    assert seen["suffix"].startswith(",已归档")
    # review-2168 r3 Finding 1:prev 采样也带 skipped_rows——否则速率每个
    # 间隔把整轮累计跳过数多算一遍(宁少算)。prev 的 skipped 与当前采样
    # 相同(续做轮此节拍里跳过数已封顶)→ 速率增量只来自归档行,不为编数。
    assert seen["rec"]["prev"]["skipped_rows"] == 2
