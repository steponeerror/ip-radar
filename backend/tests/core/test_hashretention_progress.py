"""#2163:哈希留档归档进度旁证——进度文件 + 告警行进度段。

门 1(新文件,至少 4 例):轮中进度文件在且行数>0;轮结束 / 异常退出文件
消失;节流(interval_s 缝)间隔内不重写;速率算不出写「速率未知」。
门 2:无进度文件时 long_running 告警行与改动前逐字相同。
只测行为(文件在不在、行长什么样),不打内部桩。
"""

from __future__ import annotations

import os
from datetime import datetime, timedelta, timezone

import psutil
import pytest

from ipdb._hashretention._hook import lag_warning_line
from ipdb._hashretention._layout import (
    fmt_round,
    progress_path,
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
