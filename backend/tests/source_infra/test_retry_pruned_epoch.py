"""#644:query 重试路径 vs rebuild「提交 ptr + prune 旧纪元」的交错。

风险面(SourceBase.query / _query6 的重试路径,backend/ipdb/_sources/_base.py):
lookup 炸(lmdb.Error/OSError)后的「读 ptr → 按该纪元 open_env_read →
写槽」三步之间,若 rebuild 在「读 ptr」之后、「open env」之前提交了新
纪元并把旧纪元目录 prune 掉(_lmdb.rebuild_lmdb 提交尾部的 best-effort
prune),重试会落进两种可观察坏结果:

  A) open 落空(旧纪元目录已被删)→ lmdb.Error 无兜底直接炸出 query();
  B) open 命中 open_env_read 的进程内缓存(被删文件的句柄在 Unix 上仍
     有效)→ 写槽保留死纪元 env → 本次查询返回旧纪元的陈旧记录(答错)。

两条交错都用打桩的 base.read_ptr(公开名,#615 闸只数私名 patch)在
「读 ptr」这条缝里同步执行一次真实 rebuild_lmdb(提交纪元 2 并 prune
纪元 1)制造出来;重试入口本身用「槽里放已关闭 env / 打桩 lookup 首炸」
确定性地踩进。断言钉可观察后果:query 不炸、返回新纪元记录;两次落空
退 {} + 槽清空(与原「epoch is None」分支同契)。
"""
from pathlib import Path
import shutil

import lmdb
import pytest

from ipdb._sources import _base as base_mod
from ipdb._sources._base import IpListSource
from ipdb._sources._lmdb import (
    env_dir, open_env_read, read_ptr as real_read_ptr,
    rebuild_lmdb, representative_record)

_PROBE = "10.255.0.9"        # 只被父段 /8 覆盖(test_reader_pair 同款探测法)
_PROBE6 = "2001:db8::9"      # v6 同款:只被父段 /32 覆盖

_E1 = [("10.0.0.0/8", {"gen": 1}), ("10.1.0.0/16", {"gen": 1})]
_E2 = [("10.0.0.0/8", {"gen": 2}), ("10.1.0.0/16", {"gen": 2})]
_E3 = [("10.0.0.0/8", {"gen": 3}), ("10.1.0.0/16", {"gen": 3})]
_E1_6 = [("2001:db8::/32", {"gen": 1}), ("2001:db8:1::/48", {"gen": 1})]
_E2_6 = [("2001:db8::/32", {"gen": 2}), ("2001:db8:1::/48", {"gen": 2})]
_E3_6 = [("2001:db8::/32", {"gen": 3}), ("2001:db8:1::/48", {"gen": 3})]


class _S(IpListSource):
    name, filename, url, fields = "t644", "t644.csv", "http://x", ("a",)


def _build_epoch(base, records, ip_version=4):
    """真实 rebuild 提交一个纪元(on_commit 不动槽——槽归测试管)。"""
    rebuild_lmdb(iter(records), base, on_commit=lambda e, d: None,
                 ip_version=ip_version)


_UNSET = object()


def _patch_read_ptr_race(monkeypatch, base, *, records=_E2, ip_version=4,
                         after_first=_UNSET):
    """把 base.read_ptr 打成「缝桩」:第一次调用 = 复现缝——先同步执行
    commit 纪元 2(真实 rebuild_lmdb,提交 ptr=2 并 prune 纪元 1),再返回
    旧纪元 1(模拟「读 ptr 发生在提交之前」);之后委托真 read_ptr,或
    after_first 非 _UNSET(含 None)时返回它(钉「两次落空退 {}」分支)。"""
    fired = []

    def stub(b):
        if b == base and not fired:
            fired.append(b)
            _build_epoch(base, records, ip_version=ip_version)
            return 1
        if after_first is not _UNSET:
            return after_first
        return real_read_ptr(b)

    monkeypatch.setattr(base_mod, "read_ptr", stub)


def _patch_lookup_first_raise(monkeypatch):
    """lookup 首炸一次(模拟撞上刚失效的 env),之后委托真 lookup。"""
    from ipdb._sources._lmdb import lookup as real_lookup
    raised = []

    # #1866 PR-3:lookup 加了 derivable_fields 关键字,stub 照接照传
    def stub(env, ip_int, *, disjoint=False, ip_version=4,
             derivable_fields=()):
        if not raised:
            raised.append(env)
            raise lmdb.Error("t644: simulated stale env fault")
        return real_lookup(env, ip_int, disjoint=disjoint,
                           ip_version=ip_version,
                           derivable_fields=derivable_fields)

    monkeypatch.setattr(base_mod, "lookup", stub)


def _patch_open_always_raise(monkeypatch):
    """open_env_read(公开名)连打桩的 OSError——钉 M2「打不开」腿
    (既有用例只走过 open_env_read 抛 lmdb.Error 的腿)。"""

    def boom(path):
        raise OSError(f"t644: {path} unreachable")

    monkeypatch.setattr(base_mod, "open_env_read", boom)


def _mk_closed_slot(src, base, records, ip_version=4):
    """纪元 1 建库 + 槽里放已关闭的纪元 1 env(lookup 必炸 lmdb.Error →
    确定性踩进重试路径;与产品注释「撞上刚 close 的旧 env」同剖面)。"""
    _build_epoch(base, records, ip_version=ip_version)
    env1 = open_env_read(env_dir(base, 1))
    env1.close()
    if ip_version == 4:
        src._set_reader4(env1, False)
    else:
        src._set_reader6(env1, False)


# ── v4 ──────────────────────────────────────────────────────────


def test_retry_open_after_prune_returns_new_epoch_v4(tmp_path, monkeypatch):
    """A|交错:重试读 ptr 得旧纪元 1 → rebuild 提交纪元 2 + prune 纪元 1
    → open 落空。修后:按新纪元重开,query 返回新纪元记录、槽指向纪元 2。"""
    src = _S(tmp_path)
    _mk_closed_slot(src, src._lmdb_base, _E1)
    _patch_read_ptr_race(monkeypatch, src._lmdb_base)
    assert representative_record(src.query(_PROBE)) == {"gen": 2}
    assert Path(src._reader.path()).name.endswith("t644.csv.lmdb.2")


def test_retry_stale_open_recovers_new_epoch_v4(tmp_path, monkeypatch):
    """B|交错同上,但 open 落在 open_env_read 缓存(句柄有效)→ 修前会
    写槽死纪元、答出旧纪元陈旧记录;修后:核对 ptr 已变 → 关掉重开,
    query 返回新纪元记录。"""
    src = _S(tmp_path)
    base = src._lmdb_base
    _build_epoch(base, _E1)
    src._set_reader4(open_env_read(env_dir(base, 1)), False)
    _patch_read_ptr_race(monkeypatch, base)
    _patch_lookup_first_raise(monkeypatch)
    assert representative_record(src.query(_PROBE)) == {"gen": 2}
    assert Path(src._reader.path()).name.endswith("t644.csv.lmdb.2")


def test_retry_double_miss_falls_back_to_empty_v4(tmp_path, monkeypatch):
    """两次落空(ptr 消失)= 纪元又没了:与原「epoch is None」分支同契
    ——槽写 (None, 原flag)、query 返回 {}、不炸。"""
    src = _S(tmp_path)
    _mk_closed_slot(src, src._lmdb_base, _E1)
    _patch_read_ptr_race(monkeypatch, src._lmdb_base, after_first=None)
    assert src.query(_PROBE) == {}
    assert src._reader is None


# ── v6(_query6 与 query 同构,独立族状态)──────────────────────


def test_retry_open_after_prune_returns_new_epoch_v6(tmp_path, monkeypatch):
    src = _S(tmp_path)
    _mk_closed_slot(src, src._lmdb6_base, _E1_6, ip_version=6)
    _patch_read_ptr_race(monkeypatch, src._lmdb6_base,
                         records=_E2_6, ip_version=6)
    assert representative_record(src.query(_PROBE6)) == {"gen": 2}
    assert Path(src._reader6.path()).name.endswith("t644.csv.v6.lmdb.2")


def test_retry_stale_open_recovers_new_epoch_v6(tmp_path, monkeypatch):
    src = _S(tmp_path)
    base = src._lmdb6_base
    _build_epoch(base, _E1_6, ip_version=6)
    src._set_reader6(open_env_read(env_dir(base, 1)), False)
    _patch_read_ptr_race(monkeypatch, base, records=_E2_6, ip_version=6)
    _patch_lookup_first_raise(monkeypatch)
    assert representative_record(src.query(_PROBE6)) == {"gen": 2}
    assert Path(src._reader6.path()).name.endswith("t644.csv.v6.lmdb.2")


def test_retry_double_miss_falls_back_to_empty_v6(tmp_path, monkeypatch):
    src = _S(tmp_path)
    _mk_closed_slot(src, src._lmdb6_base, _E1_6, ip_version=6)
    _patch_read_ptr_race(monkeypatch, src._lmdb6_base,
                         records=_E2_6, ip_version=6, after_first=None)
    assert src.query(_PROBE6) == {}
    assert src._reader6 is None


# ── 返工新增(M2 + 循环换纪元支)────────────────────────────


def test_retry_open_fails_twice_ptr_alive_raises_keeps_slot_v4(
        tmp_path, monkeypatch):
    """M2|两次重开都落空但 ptr 仍有值(纪元还在、只是打不开:句柄耗尽、
    OSError 腿等):照修前把触发重试的原异常炸出 query(),槽不清——
    静默清槽会让该源此后对所有地址答空、粘滞到下次 load()。"""
    src = _S(tmp_path)
    _mk_closed_slot(src, src._lmdb_base, _E1)   # ptr=1 保持有值
    _patch_open_always_raise(monkeypatch)
    with pytest.raises(lmdb.Error):             # 重抛的是首次 lookup 的异常
        src.query(_PROBE)
    assert src._reader is not None              # 槽未被清


def test_retry_open_fails_twice_ptr_alive_raises_keeps_slot_v6(
        tmp_path, monkeypatch):
    src = _S(tmp_path)
    _mk_closed_slot(src, src._lmdb6_base, _E1_6, ip_version=6)
    _patch_open_always_raise(monkeypatch)
    with pytest.raises(lmdb.Error):
        src.query(_PROBE6)
    assert src._reader6 is not None


def test_retry_epoch_jump_1_to_3_reopens_3_skips_2_v4(tmp_path, monkeypatch):
    """三纪元交错:重试读 ptr 得 1 → 开 E1 命中(目录尚在)→ 核对发现
    已到纪元 3 → 丢引用按 3 重开,不经过纪元 2。钉「核对后换纪元」一支
    与死纪元 env 不写槽(E1 env 开完后只被丢引用,槽里最终是 E3)。"""
    src = _S(tmp_path)
    base = src._lmdb_base
    _mk_closed_slot(src, base, _E1)
    e1_backup = tmp_path / "e1_backup"
    shutil.copytree(env_dir(base, 1), e1_backup)
    _build_epoch(base, _E2)                       # ptr=2,prune 纪元 1
    _build_epoch(base, _E3)                       # ptr=3,prune 纪元 2
    shutil.copytree(e1_backup, env_dir(base, 1))  # 手工复活 E1 目录(残党)
    opened, ptr_fired = [], []
    real_open, real_ptr = base_mod.open_env_read, base_mod.read_ptr

    def spy_open(path):
        opened.append(path.name)
        return real_open(path)

    def stub_ptr(b):
        if not ptr_fired:                # 首读得旧纪元 1(读在提交前)
            ptr_fired.append(b)
            return 1
        return real_ptr(b)               # 之后都是真值 3

    monkeypatch.setattr(base_mod, "read_ptr", stub_ptr)
    monkeypatch.setattr(base_mod, "open_env_read", spy_open)
    assert representative_record(src.query(_PROBE)) == {"gen": 3}
    assert Path(src._reader.path()).name.endswith("t644.csv.lmdb.3")
    assert opened == ["t644.csv.lmdb.1", "t644.csv.lmdb.3"]   # 不经过纪元 2
    assert not env_dir(base, 2).exists()                       # E2 已被 prune


def test_retry_epoch_jump_1_to_3_reopens_3_skips_2_v6(tmp_path, monkeypatch):
    src = _S(tmp_path)
    base = src._lmdb6_base
    _mk_closed_slot(src, base, _E1_6, ip_version=6)
    e1_backup = tmp_path / "e1_backup_6"
    shutil.copytree(env_dir(base, 1), e1_backup)
    _build_epoch(base, _E2_6, ip_version=6)
    _build_epoch(base, _E3_6, ip_version=6)
    shutil.copytree(e1_backup, env_dir(base, 1))
    opened, ptr_fired = [], []
    real_open, real_ptr = base_mod.open_env_read, base_mod.read_ptr

    def spy_open(path):
        opened.append(path.name)
        return real_open(path)

    def stub_ptr(b):
        if not ptr_fired:
            ptr_fired.append(b)
            return 1
        return real_ptr(b)

    monkeypatch.setattr(base_mod, "read_ptr", stub_ptr)
    monkeypatch.setattr(base_mod, "open_env_read", spy_open)
    assert representative_record(src.query(_PROBE6)) == {"gen": 3}
    assert Path(src._reader6.path()).name.endswith("t644.csv.v6.lmdb.3")
    assert opened == ["t644.csv.v6.lmdb.1", "t644.csv.v6.lmdb.3"]
    assert not env_dir(base, 2).exists()
