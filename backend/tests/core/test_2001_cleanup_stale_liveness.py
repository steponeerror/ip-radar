"""#2001:``cleanup_stale`` 删 ``.new.<pid>`` 暂存目录前先探活——活 pid
跳过并留 WARNING(路径 + pid),死 pid 才删并留一行日志;子进程侧
``_Lane.flush`` 在暂存目录被外部删除后尽快抛带路径的明确异常,不再对
着已 unlink 的 inode 继续写(ghost build,dbip_city 12-24 案拖到 seal
才炸,见 facts-dbip-seal 事实包)。

探活只用公开缝:活 pid = 测试进程自身(os.getpid())或 monkeypatch
os.kill(公开名);死 pid = tests/conftest.py 的 dead_pid 共享夹具
(起一个立即退出的子进程并 wait;review-2004 P2-3:写死 pid 的夹具
依赖环境存活状态)。不打私名补丁。"""
from __future__ import annotations

import logging
import os
import shutil
from pathlib import Path

import pytest

from ipdb._sources import _lmdb


def _make_new_dir(base: Path, pid: int) -> Path:
    d = base.parent / f"{base.name}.new.{pid}"
    d.mkdir()
    (d / "data.mdb").write_text("x")
    return d


# ── cleanup_stale:.new.<pid> 目录分支探活 ─────────────────────────────


def test_cleanup_stale_spares_live_pid_dir_and_warns(tmp_path, caplog):
    """属主还活着的暂存目录不删,并留一条含路径与 pid 的 WARNING;
    它的 .cmp 兄弟目录(在途重写,#1866 评审 P2-6 保护对象)两次调用后
    都还在。"""
    base = tmp_path / "index.lmdb"
    live = _make_new_dir(base, os.getpid())
    live_cmp = tmp_path / f"index.lmdb.new.{os.getpid()}.cmp"
    live_cmp.mkdir()
    with caplog.at_level(logging.INFO, logger="ipdb._sources._lmdb"):
        _lmdb.cleanup_stale(base)
    assert live.is_dir(), "活 pid 的暂存目录被 cleanup_stale 删掉 = 杀掉在途重建"
    assert live_cmp.is_dir()
    warns = [r for r in caplog.records
             if r.levelno == logging.WARNING and str(live) in r.getMessage()]
    assert len(warns) == 1
    assert str(os.getpid()) in warns[0].getMessage()
    # 第二次调用:属主还活着,暂存与 .cmp 兄弟都还得在(不能第二遍
    # 据第一遍的幸存误判成残留——review-2004 P3-3 补的钉子)
    _lmdb.cleanup_stale(base)
    assert live.is_dir() and live_cmp.is_dir()


def test_cleanup_stale_spares_permission_error_pid(tmp_path, caplog, monkeypatch):
    """os.kill 抛 PermissionError = 进程存在只是属主不同 → 归活:目录
    保留、恰一条 WARNING、不抛(review-2004 P1-1:修前 PermissionError
    直接从 cleanup_stale 冒出去,load 整个失败)。os.kill 是公开名。"""
    base = tmp_path / "index.lmdb"

    def raise_perm(pid, sig):
        raise PermissionError(pid)

    monkeypatch.setattr(os, "kill", raise_perm)
    kept = _make_new_dir(base, 12345)
    with caplog.at_level(logging.INFO, logger="ipdb._sources._lmdb"):
        _lmdb.cleanup_stale(base)          # 不抛即过了主要断言
    assert kept.is_dir(), "PermissionError 归活,目录必须保留(宁少删)"
    warns = [r for r in caplog.records
             if r.levelno == logging.WARNING and str(kept) in r.getMessage()]
    assert len(warns) == 1


def test_cleanup_stale_removes_dead_pid_dir_with_log(tmp_path, caplog, dead_pid):
    """属主已死的暂存目录照删(崩溃残留口径不变),留一行删除日志。"""
    base = tmp_path / "index.lmdb"
    dead = _make_new_dir(base, dead_pid)
    with caplog.at_level(logging.INFO, logger="ipdb._sources._lmdb"):
        _lmdb.cleanup_stale(base)
    assert not dead.exists(), "死 pid 的暂存目录必须照删,否则崩溃残留永远占盘"
    infos = [r for r in caplog.records
             if r.levelno == logging.INFO and str(dead) in r.getMessage()]
    assert len(infos) == 1


# ── _Lane.flush:暂存目录消失尽快失败 ─────────────────────────────────


def test_lane_flush_fails_fast_when_staging_vanished(tmp_path):
    """暂存目录被外部删除后,下一次 flush 立刻抛「staging dir vanished」
    带路径异常,而不是继续 ghost build。"""
    from ipdb._sources._lmdb import LegacyWriteMode, _Lane
    base = tmp_path / "x.lmdb"
    lane = _Lane(LegacyWriteMode(), base, ip_version=4, intern_payloads=False,
                 map_size=1 << 20)
    shutil.rmtree(lane.staging)
    with pytest.raises(RuntimeError, match="staging dir vanished"):
        lane.flush()


def test_lane_flush_succeeds_while_staging_exists(tmp_path):
    """守卫不误伤:暂存目录在时 flush 正常写入(空批 no-op)。"""
    from ipdb._sources._lmdb import LegacyWriteMode, _Lane
    base = tmp_path / "x.lmdb"
    lane = _Lane(LegacyWriteMode(), base, ip_version=4, intern_payloads=False,
                 map_size=1 << 20)
    lane.flush()          # 不抛即过
    assert lane.staging.is_dir()
