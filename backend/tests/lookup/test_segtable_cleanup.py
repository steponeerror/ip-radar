"""段表启动清扫器(task-T22):``_segtable.cleanup_stale`` 只删本模块命名
规则认得出的三类孤儿(非现役纪元目录、``buckets-tmp``、死 pid 的暂存
ptr),ptr 三态同 ``_keytable.cleanup_stale`` 口径;外加一条钉子:
``_write_buckets`` 每读完一个源库对该源库 ``data.mdb`` 恰好一次
``POSIX_FADV_DONTNEED``、没有别的 advice(T17 后两族分支各一处)。
"""

from __future__ import annotations

import logging
import os
import subprocess

import pytest

from ipdb import _segtable as st
from ipdb._sources import _lmdb

# 建真源库用(test 8);seg_env 从 test_segtable_lookup 借夹具,
# _v6_new_cidr / _make_env / _put 从 test_segtable_format2_v6 借
from tests.lookup.test_segtable_lookup import seg_env  # noqa: F401
from tests.lookup.test_segtable_format2_v6 import (
    _make_env,
    _put,
    _v6_new_cidr,
)


def _dead_pid() -> int:
    p = subprocess.Popen(["true"])
    p.wait()
    return p.pid


def _mk(root, name, path=""):
    d = root / name
    (d / path).mkdir(parents=True, exist_ok=True)
    return d


# ── 1. 三类孤儿都删、现役纪元与 .ptr 本体不碰 ────────────────────────

def test_removes_orphans_keeps_live(tmp_path):
    base4 = st.table_base("v4", tmp_path)
    base6 = st.table_base("v6", tmp_path)
    _mk(tmp_path, "segtable.v4.1")
    _mk(tmp_path, "segtable.v4.2")
    _mk(tmp_path, "segtable.v4.buckets-tmp", "buckets")
    (tmp_path / "segtable.v4.buckets-tmp" / "buckets" / "b0000.u32"
     ).write_bytes(b"\0")
    _mk(tmp_path, "segtable.v6.1")
    pid = _dead_pid()
    (tmp_path / f"segtable.v4.ptr.new.{pid}").write_text("3")
    _lmdb._write_staged(_lmdb.ptr_path(base4), "2")
    _lmdb._write_staged(_lmdb.ptr_path(base6), "1")
    removed = st.cleanup_stale(tmp_path)
    assert removed == ["segtable.v4.1", "segtable.v4.buckets-tmp",
                       f"segtable.v4.ptr.new.{pid}"]
    assert (tmp_path / "segtable.v4.2").exists()
    assert (tmp_path / "segtable.v6.1").exists()
    assert _lmdb.ptr_path(base4).exists()
    assert _lmdb.ptr_path(base6).exists()


# ── 2. ptr 不存在 = 无现役表,纪元目录全删(派生件口径,同键表)──────

def test_no_ptr_removes_all_epochs(tmp_path):
    _mk(tmp_path, "segtable.v4.1")
    _mk(tmp_path, "segtable.v4.7")
    removed = st.cleanup_stale(tmp_path)
    assert "segtable.v4.1" in removed
    assert "segtable.v4.7" in removed
    assert not (tmp_path / "segtable.v4.1").exists()
    assert not (tmp_path / "segtable.v4.7").exists()


# ── 3. ptr 在但读不出 → 纪元目录一支不删,buckets-tmp 照删 ──────────

def test_unreadable_ptr_spares_epochs(tmp_path, caplog):
    _mk(tmp_path, "segtable.v4.1")
    _mk(tmp_path, "segtable.v4.buckets-tmp")
    _lmdb.ptr_path(st.table_base("v4", tmp_path)).write_bytes(b"junk")
    with caplog.at_level(logging.WARNING, logger="ipdb._segtable"):
        removed = st.cleanup_stale(tmp_path)
    assert removed == ["segtable.v4.buckets-tmp"]
    assert (tmp_path / "segtable.v4.1").exists()
    assert any("unreadable" in r.message for r in caplog.records)


# ── 4. pool 子进程豁免 ───────────────────────────────────────────────

def test_pool_child_exempt(tmp_path, monkeypatch):
    _mk(tmp_path, "segtable.v4.1")
    _mk(tmp_path, "segtable.v4.buckets-tmp")
    monkeypatch.setenv("IP_RADAR_POOL_CHILD", "1")
    assert st.cleanup_stale(tmp_path) == []
    assert (tmp_path / "segtable.v4.1").exists()
    assert (tmp_path / "segtable.v4.buckets-tmp").exists()


# ── 5. 别人的名字与形状一律不碰 ─────────────────────────────────────

def test_only_own_names(tmp_path):
    _mk(tmp_path, "segtable.v4.1.bak")           # 尾缀非纯数字
    _mk(tmp_path, "segtable.v40.1")              # 不是本模块前缀
    _mk(tmp_path, "segtable.v4.buckets-old")     # 尾缀不叫 buckets-tmp
    (tmp_path / "segtable.v4.5").write_bytes(b"x")   # 同名但是普通文件
    _lmdb.ptr_path(st.table_base("v4", tmp_path)).write_bytes(b"junk")
    _mk(tmp_path, "other.lmdb.1")
    removed = st.cleanup_stale(tmp_path)
    assert removed == []
    for name in ("segtable.v4.1.bak", "segtable.v40.1",
                 "segtable.v4.buckets-old", "segtable.v4.5",
                 "segtable.v4.ptr", "other.lmdb.1"):
        assert (tmp_path / name).exists(), name


# ── 6. 活 pid 的暂存 ptr 不删 ────────────────────────────────────────

def test_live_pid_staged_ptr_kept(tmp_path, caplog):
    pid = _dead_pid()
    (tmp_path / f"segtable.v4.ptr.new.{pid}").write_text("3")
    (tmp_path / f"segtable.v4.ptr.new.{os.getpid()}").write_text("9")
    with caplog.at_level(logging.WARNING, logger="ipdb._segtable"):
        removed = st.cleanup_stale(tmp_path)
    assert removed == [f"segtable.v4.ptr.new.{pid}"]
    assert (tmp_path / f"segtable.v4.ptr.new.{os.getpid()}").exists()
    assert any("live pid" in r.message for r in caplog.records)


# ── 7. startup._ensure_segtable 恰调一次 ─────────────────────────────

def test_ensure_segtable_calls_cleanup_once(monkeypatch):
    import startup
    from ipdb import _segtable as st_mod
    from ipdb._registry import manager

    calls = []
    monkeypatch.setattr(st_mod, "cleanup_stale", lambda: calls.append(1) or [])
    monkeypatch.delenv("IP_RADAR_SEGTABLE", raising=False)
    startup._ensure_segtable(_reset_flag=True)
    startup._ensure_segtable()
    assert calls == []                            # 开关关:0 次
    monkeypatch.setenv("IP_RADAR_SEGTABLE", "1")
    try:
        startup._ensure_segtable()
        startup._ensure_segtable()                # 幂等:不再调
        assert len(calls) == 1
    finally:
        if st_mod.on_task_terminal in manager._terminal_hooks:
            manager._terminal_hooks.remove(st_mod.on_task_terminal)
        startup._ensure_segtable(_reset_flag=True)


# ── 8. 建表读源库:DONTNEED 每源恰一次、无别的 advice(钉子)────────

def test_write_buckets_dontneed_once_per_source(tmp_path, monkeypatch, seg_env):
    if not os.path.isdir("/proc/self/fd"):
        pytest.skip("no /proc/self/fd")
    root, _insts = seg_env
    real_fadvise = os.posix_fadvise
    calls: list[tuple[str, int]] = []

    def probe(fd, offset, length, advice):
        path = os.readlink(f"/proc/self/fd/{fd}")
        calls.append((path, advice))
        return real_fadvise(fd, offset, length, advice)

    monkeypatch.setattr(os, "posix_fadvise", probe)

    # v4 半边:seg_env 的三个真源
    specs = st.collect_sources("v4")
    assert len(specs) == 3
    _lmdb.close_read_envs()   # 放掉 seg_env load() 的读句柄,否则 _read_records
                              # 撞 py-lmdb 同进程禁双开(#909 口径的进程退出前整表关闭)
    st._write_buckets(specs, tmp_path / "t", 4)
    for spec in specs:
        want = str(spec.epoch_dir / "data.mdb")
        hits = [a for p, a in calls if p == want]
        assert hits == [os.POSIX_FADV_DONTNEED], (want, calls)
    del calls[:]

    # v6 半边:两个真 v6 源库
    from ipdb import _registry
    da = tmp_path / "asrc.v6.lmdb.1"
    db = tmp_path / "bsrc.v6.lmdb.1"
    env = _make_env(da)
    _put(env, *_v6_new_cidr("2001:db8::/32"))
    _put(env, *_v6_new_cidr("2620:0:0::/48"))
    env.close()
    env = _make_env(db)
    _put(env, *_v6_new_cidr("8000::/1"))
    env.close()
    bases = {"asrc": da.parent / "asrc.v6.lmdb",
             "bsrc": db.parent / "bsrc.v6.lmdb"}
    for name, base in bases.items():
        _lmdb._write_staged(_lmdb.ptr_path(base), "1")
    fakes = [type("S", (), {"name": n, "category": None,
                            "_lmdb6_base": b})() for n, b in bases.items()]
    monkeypatch.setattr(_registry, "enabled_sources", lambda: fakes)
    monkeypatch.setattr(_registry, "private_source_names", set)
    specs6 = st.collect_sources("v6")
    assert len(specs6) == 2
    st._write_buckets(specs6, tmp_path / "t6", 16)
    for spec in specs6:
        want = str(spec.epoch_dir / "data.mdb")
        hits = [a for p, a in calls if p == want]
        assert hits == [os.POSIX_FADV_DONTNEED], (want, calls)
    # 整个探针窗口里没有别的 advice
    assert {a for _, a in calls} == {os.POSIX_FADV_DONTNEED}
