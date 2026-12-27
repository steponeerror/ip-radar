"""键库落后或缺指针时的启动补建与排程(#989,B2c)。

钉什么(一个用例只钉一件事):
- 带键源的键库指针(`<raw>.strkeys.lmdb.ptr`)缺失 → keys_rebuild_reason
  = "missing_ptr",排程扫描走 rebuild_only 立即车道并打 INFO,暖启动把
  该源并入 enqueue_stale 补账批(验收原文①);
- 指针旧于原始文件(IP 已提交而键库落后)→ "stale_ptr",两处入口同样
  排进重建(必测②);
- 半截暂存目录(`<base>.<epoch>.new.<pid>`)不算信号(必测③);
- 不带键源、无 has_keys 属性源、lmdb_backed=False 源、原始文件缺失源
  完全不受影响(必测④);
- IP 族正常过期路径回归不变(必测⑤);
- 键库重建失败后 1 小时起步退避语义不变,_reconcile 两处收敛刹车对键库
  收敛同样生效(B2 评审 P2-1,必测⑥ A/B/C 三路);
- 首次部署多带键源暖启动按数据文件字节升序入现有批队列;
- 只键源(ip_rows=False)经真 UpdateManager 的 rebuild-only 闭环收敛;
- startup._ensure_refresh_scheduler 把 keys_rebuild_reason 装配进调度器。

全部 fake/stub + tmp_path 真文件,零网络;零私名 patch(_startup_warm 用
公有名挡三处:sampler 线程、enqueue_stale、load_db)。
"""
import logging
import os
import sqlite3
import threading
import time
from pathlib import Path

import pytest

import ipdb._scheduler as sched_mod
from ipdb import _registry as reg
from ipdb._registry import (
    _needs_rebuild_of,
    keys_need_rebuild_of,
    keys_rebuild_reason,
)
from ipdb._scheduler import RefreshScheduler
from ipdb._source_base import Source
from ipdb._sources._lmdb import ptr_path
from ipdb import _strkeys
from ipdb._strkeys import keys_base, rebuild_with_keys


class _Ev:
    """Evidence 同构最小桩(to_dict 形状,照 test_keyed_only_sources.py)。"""

    def __init__(self, d):
        self._d = d

    def to_dict(self):
        return dict(self._d)


class _KeyedSource(Source):
    """IP + 键混源(threatfox 形状):rebuild 走真实提交链。"""

    name = "keyedsrc"
    filename = "keyedsrc.csv"
    url = ""
    category = "threat"
    fields = ("marker",)
    has_keys = True
    key_types = ("domain", "url", "hash")  # #1371 守卫:has_keys=True 必须声明

    def __init__(self, data_dir, ips=("1.2.3.4",), keys=("a.example",)):
        super().__init__(Path(data_dir))
        self._path.write_text("\n".join(ips) + "\n")
        self.ips = list(ips)
        self.keys = list(keys)

    def harvest(self):
        for ip in self.ips:
            yield f"{ip}/32", _Ev({"classification_type": "c2-server",
                                   "verdict": "malicious"})

    def harvest_keys(self):
        for k in self.keys:
            yield k, _Ev({"classification_type": "bot",
                          "verdict": "malicious", "marker": k})


class _KeyedOnlySource(Source):
    """只键源桩(ip_rows=False):harvest 恒空,键行走 harvest_keys。"""

    name = "keyedonly"
    filename = "keyedonly.csv"
    url = ""
    category = "threat"
    fields = ("marker",)
    has_keys = True
    key_types = ("domain", "url", "hash")  # #1371 守卫:has_keys=True 必须声明
    ip_rows = False

    def __init__(self, data_dir, keys=()):
        super().__init__(Path(data_dir))
        self._path.write_text("# keyed-only raw\n")
        self.keys = list(keys)

    def harvest(self):
        return iter(())

    def harvest_keys(self):
        for k in self.keys:
            yield k, _Ev({"classification_type": "c2-server",
                          "verdict": "malicious", "marker": k})


def _keyed_cls(name, filename):
    """按名派生带键源类(类属性整表替换,同 __init_subclass__ 守卫兼容)。"""

    class _K(_KeyedSource):
        pass

    _K.name = name
    _K.filename = filename
    return _K


def _keys_ptr(src) -> Path:
    return ptr_path(keys_base(src))


# ── 调度器测试假件(照 test_scheduler.py 的 FakeManager 同构)────────

class _FakeManager:
    """脚本化 UpdateManager:记账 detached 入队,状态手工拨。"""

    def __init__(self):
        self.enqueued = []
        self.lanes = []
        self.ids = []
        self._states = {}
        self._rebuild_only = {}
        self._kinds = {}
        self._errors = {}
        self._next = 0

    def enqueue_one_detached(self, name, rebuild_only=False):
        tid = f"t{self._next}"
        self._next += 1
        self.enqueued.append(name)
        self.lanes.append(rebuild_only)
        self.ids.append(tid)
        self._states[tid] = "queued"
        self._rebuild_only[tid] = rebuild_only
        from ipdb._tasks import Task
        return Task(id=tid, source_name=name, host=None, batch_id=None,
                    _rebuild_only=rebuild_only)

    def task_state(self, task_id):
        return self._states.get(task_id)

    def task_rebuild_only(self, task_id):
        return self._rebuild_only.get(task_id, False)

    def task_failure_kind(self, task_id):
        if self._states.get(task_id) != "failed":
            return None
        return self._kinds.get(task_id)

    def task_error(self, task_id):
        if self._states.get(task_id) != "failed":
            return ""
        return self._errors.get(task_id, "")

    def set_failed(self, task_id, kind="rebuild", error="boom"):
        self._states[task_id] = "failed"
        self._kinds[task_id] = kind
        self._errors[task_id] = error


def _make_sched(sources, manager=None):
    mgr = manager if manager is not None else _FakeManager()
    sch = RefreshScheduler(
        manager=mgr,
        enabled_offline_sources=lambda: sources,
        needs_rebuild_of=_needs_rebuild_of,
        keys_rebuild_reason_of=keys_rebuild_reason)
    return sch, mgr


def _utime(p, ts):
    os.utime(p, (ts, ts))


def _alert_rows():
    from ipdb import _alerts
    conn = sqlite3.connect(str(_alerts._db_path()))
    rows = conn.execute(
        "SELECT source, condition FROM alert_state ORDER BY source, condition"
    ).fetchall()
    conn.close()
    return rows


def _install_and_patch_warm(monkeypatch, sources):
    """_startup_warm 公有名挡三处 + 装源;返回 (startup 模块, enqueue 收集列表)。"""
    import startup
    reg.install_sources(list(sources))
    monkeypatch.setattr(reg.valve, "start_sampler", lambda *a, **k: None)
    monkeypatch.setattr(startup, "load_db", lambda: None)
    monkeypatch.setattr(startup, "stale_source_names", lambda: [])
    captured = []
    monkeypatch.setattr(startup.manager, "enqueue_stale",
                        lambda names: captured.append(names))
    return startup, captured


# ── 1. 验收原文①:删键库 ptr → 排程与暖启动都排补建 ────────────────

def test_missing_keys_ptr_triggers_scheduler_and_startup_warm(
        tmp_path, monkeypatch, caplog):
    src = _KeyedSource(tmp_path)
    rebuild_with_keys(src)
    assert _needs_rebuild_of(src) is False
    assert keys_rebuild_reason(src) is None
    assert keys_need_rebuild_of(src) is False

    _keys_ptr(src).unlink()
    assert keys_rebuild_reason(src) == "missing_ptr"
    assert keys_need_rebuild_of(src) is True
    assert _needs_rebuild_of(src) is False

    NOW = time.time()   # raw 刚写(≈NOW),槽位未到期
    sch, mgr = _make_sched([src])
    with caplog.at_level(logging.INFO):
        sch.scan(now=NOW)
    assert mgr.lanes == [True]
    assert "keyedsrc" in caplog.text
    assert "missing_ptr" in caplog.text
    assert "key-store rebuild" in caplog.text

    startup, captured = _install_and_patch_warm(monkeypatch, [src])
    with caplog.at_level(logging.INFO):
        startup._startup_warm()
    assert captured == [[src.name]]
    assert "keyedsrc" in caplog.text
    assert "missing_ptr" in caplog.text

    # 重建后回到收敛态:下一轮扫描不再入队
    rebuild_with_keys(src)
    assert keys_rebuild_reason(src) is None
    sch2, mgr2 = _make_sched([src])
    sch2.scan(now=time.time() + 30)
    assert mgr2.enqueued == []


# ── 2. 必测②:原始文件比键库 ptr 新(IP 已提交而键库落后)───────────

def test_stale_keys_ptr_older_than_raw_triggers_rebuild(
        tmp_path, monkeypatch, caplog):
    src = _KeyedSource(tmp_path)
    rebuild_with_keys(src)
    now = time.time()
    _utime(src._path, now - 60)
    _utime(ptr_path(tmp_path / "keyedsrc.csv.lmdb"), now - 30)
    _utime(ptr_path(tmp_path / "keyedsrc.csv.v6.lmdb"), now - 30)
    _utime(_keys_ptr(src), now - 120)
    assert _needs_rebuild_of(src) is False
    assert keys_rebuild_reason(src) == "stale_ptr"
    assert keys_need_rebuild_of(src) is True

    sch, mgr = _make_sched([src])
    with caplog.at_level(logging.INFO):
        sch.scan(now=now)
    assert mgr.lanes == [True]
    assert "keyedsrc" in caplog.text
    assert "stale_ptr" in caplog.text

    startup, captured = _install_and_patch_warm(monkeypatch, [src])
    with caplog.at_level(logging.INFO):
        startup._startup_warm()
    assert captured == [[src.name]]
    assert "stale_ptr" in caplog.text


# ── 2b. 必测②b(ADR 0031):键库自己的代码代戳 .rev 缺失/不等 ────────

def test_stale_keys_rev_triggers_rebuild(tmp_path):
    """键库代戳第三腿:.rev 缺失 / 不等 KEYS_FORMAT_REV → "stale_rev";
    相等 → None(排程与暖启动两个入口都会因此排后台重建)。"""
    src = _KeyedSource(tmp_path)
    rebuild_with_keys(src)
    assert keys_rebuild_reason(src) is None          # 刚提交,戳 == 现行
    rev = tmp_path / "keyedsrc.csv.strkeys.lmdb.rev"
    assert rev.read_text().strip() == str(_strkeys.KEYS_FORMAT_REV)
    # 缺失(存量库形态:部署后第一次启动)
    rev.unlink()
    assert keys_rebuild_reason(src) == "stale_rev"
    assert keys_need_rebuild_of(src) is True
    assert _needs_rebuild_of(src) is False
    # 不等
    rebuild_with_keys(src)
    rev.write_text(str(_strkeys.KEYS_FORMAT_REV + 1) + "\n")
    assert keys_rebuild_reason(src) == "stale_rev"
    # 相等恢复 None
    rev.write_text(str(_strkeys.KEYS_FORMAT_REV) + "\n")
    assert keys_rebuild_reason(src) is None


def test_stale_keys_rev_triggers_scheduler_and_warm(
        tmp_path, monkeypatch, caplog):
    """stale_rev 走与 missing_ptr / stale_ptr 同一排程与暖启动入口。"""
    src = _KeyedSource(tmp_path)
    rebuild_with_keys(src)
    (tmp_path / "keyedsrc.csv.strkeys.lmdb.rev").unlink()
    NOW = time.time()
    sch, mgr = _make_sched([src])
    with caplog.at_level(logging.INFO):
        sch.scan(now=NOW)
    assert mgr.lanes == [True]
    assert "stale_rev" in caplog.text
    startup, captured = _install_and_patch_warm(monkeypatch, [src])
    with caplog.at_level(logging.INFO):
        startup._startup_warm()
    assert captured == [[src.name]]
    assert "stale_rev" in caplog.text


# ── 3. 必测③:半截暂存目录不算信号 ────────────────────────────────

def test_half_staged_keys_dir_does_not_trigger_rebuild(
        tmp_path, monkeypatch, caplog):
    src = _KeyedSource(tmp_path)
    rebuild_with_keys(src)
    assert keys_rebuild_reason(src) is None
    staging = tmp_path / "keyedsrc.csv.strkeys.lmdb.2.new.99999"
    staging.mkdir()
    (staging / "data.mdb").write_bytes(b"\x00" * 16)
    assert keys_rebuild_reason(src) is None
    assert keys_need_rebuild_of(src) is False

    NOW = time.time()
    sch, mgr = _make_sched([src])
    sch.scan(now=NOW)
    assert mgr.enqueued == []

    startup, captured = _install_and_patch_warm(monkeypatch, [src])
    startup._startup_warm()
    assert captured == []


# ── 4. 必测④:不带键源与边界源完全不受影响 ─────────────────────────

class _MinSrc:
    """调度器面最小源:真文件、可选属性,喂 keys_rebuild_reason 的四类边界。"""

    def __init__(self, name, path, has_keys="__absent__", lmdb_backed=True,
                 with_raw=True):
        self.name = name
        self.stale_days = 1
        self._path = Path(path)
        self._data_dir = self._path.parent
        self.filename = self._path.name
        if with_raw:
            self._path.write_text("x\n")
        if has_keys != "__absent__":
            self.has_keys = has_keys
        if lmdb_backed is not None:
            self.lmdb_backed = lmdb_backed

    def health(self):
        from ipdb._types import SourceHealth
        return SourceHealth(name=self.name, loaded=True, record_count=0,
                            last_updated=None, is_stale=False, covered_ips=0)


def test_non_keyed_and_exempt_sources_unaffected(tmp_path, monkeypatch):
    no_keys = _MinSrc("nok", tmp_path / "nok.csv", has_keys=False)
    absent_attr = _MinSrc("absent", tmp_path / "absent.csv")   # 无 has_keys 属性
    exempt = _MinSrc("exempt", tmp_path / "exempt.csv",
                     has_keys=True, lmdb_backed=False)
    raw_gone = _MinSrc("gone", tmp_path / "gone.csv", has_keys=True,
                       with_raw=False)
    for s in (no_keys, absent_attr, exempt, raw_gone):
        assert keys_rebuild_reason(s) is None
        assert keys_need_rebuild_of(s) is False

    # 三个有文件的源槽位未到期不入队;raw 缺失源走既有的「mtime None
    # 立即到期」槽位车道(IP 族语义,非键库信号),lane 非 rebuild-only。
    sch, mgr = _make_sched([no_keys, absent_attr, exempt, raw_gone])
    sch.scan(now=time.time())
    assert mgr.enqueued == ["gone"]
    assert mgr.lanes == [False]

    startup, captured = _install_and_patch_warm(
        monkeypatch, [no_keys, absent_attr, exempt, raw_gone])
    startup._startup_warm()
    assert captured == []


# ── 5. 必测⑤:IP 族正常过期路径回归不变 ───────────────────────────

def test_ip_family_rebuild_regression_unchanged(tmp_path, caplog):
    # ① 带键源键库新鲜但 IP v4 ptr 被删 → IP 族触发,键库判定不触发
    src = _KeyedSource(tmp_path)
    rebuild_with_keys(src)
    ptr_path(tmp_path / "keyedsrc.csv.lmdb").unlink()
    assert _needs_rebuild_of(src) is True
    assert keys_need_rebuild_of(src) is False
    sch, mgr = _make_sched([src])
    with caplog.at_level(logging.INFO):
        sch.scan(now=time.time())
    assert mgr.lanes == [True]
    assert "key-store rebuild" not in caplog.text

    # ② 不带键源 IP ptr 缺失 → sources_needing_rebuild 照常返回该源
    from ipdb._source_base import Source as _S

    class _Plain(_S):
        name = "plainsrc"
        filename = "plainsrc.csv"
        url = ""
        category = "threat"
        fields = ()

        def __init__(self, data_dir, ips=("5.6.7.8",)):
            super().__init__(Path(data_dir))
            self._path.write_text("\n".join(ips) + "\n")
            self.ips = list(ips)

        def harvest(self):
            for ip in self.ips:
                yield f"{ip}/32", _Ev({"classification_type": "c2-server",
                                       "verdict": "malicious"})

    plain_dir = tmp_path / "plain"
    plain_dir.mkdir()
    plain = _Plain(plain_dir)
    reg.install_sources([plain])
    assert "plainsrc" in reg.sources_needing_rebuild()


# ── 6. 必测⑥:1 小时起步退避不变 + _reconcile 两处刹车 ────────────

def test_failed_keys_rebuild_backoff_ladder_paths(tmp_path, monkeypatch):
    # ── A 路:rebuild 任务真失败 → 3600 起步,1800 被压,3600 期满重排,
    #    再败升 7200 ──
    root = tmp_path / "a"
    root.mkdir()
    src = _KeyedSource(root)
    rebuild_with_keys(src)
    _keys_ptr(src).unlink()
    now0 = time.time()
    sch, mgr = _make_sched([src])
    sch.scan(now=now0)
    assert mgr.lanes == [True]
    mgr.set_failed(mgr.ids[0], kind="rebuild")
    sch.scan(now=now0 + 600)
    b = sch._backoff[src.name]
    assert b.fail_count == 1
    assert b.kind == "rebuild"
    assert b.next_attempt == now0 + 600 + 3600
    sch.scan(now=now0 + 600 + 1800)
    assert len(mgr.ids) == 1          # 退避期内不重排
    sch.scan(now=now0 + 600 + 3600)
    assert len(mgr.ids) == 2 and mgr.lanes == [True, True]
    mgr.set_failed(mgr.ids[1], kind="rebuild")
    sch.scan(now=now0 + 600 + 3600 + 600)
    assert sch._backoff[src.name].next_attempt == \
        now0 + 600 + 3600 + 600 + 7200

    # ── B 路(_reconcile mtime-前进分支):下载落地、IP 已提交而键库落后
    #    → 升 1h 退避不清零;期满重排、键库推进 → 下轮清退避 ──
    #    #1574 评审 P2-5:IP_RADAR_ALERTS_DB 指到新文件,不再隐式依赖 A 路
    #    留在共用 alerts db 里的告警行——本路从零起算,1h 断言才真覆盖
    #    mtime-前进分支自己的梯(「重启后 3/14400」由 hook 测试那条用例守)。
    root = tmp_path / "b"
    root.mkdir()
    monkeypatch.setenv("IP_RADAR_ALERTS_DB", str(tmp_path / "b" / "alerts.db"))
    src = _KeyedSource(root)
    rebuild_with_keys(src)
    BASE = 2_000_000_000.0
    _utime(src._path, BASE)
    _utime(ptr_path(root / "keyedsrc.csv.lmdb"), BASE + 30)
    _utime(ptr_path(root / "keyedsrc.csv.v6.lmdb"), BASE + 30)
    _utime(_keys_ptr(src), BASE - 120)
    sch, mgr = _make_sched([src])
    T0 = BASE + 1000
    sch.scan(now=T0)
    assert mgr.lanes == [True]
    mgr._states[mgr.ids[0]] = "done"
    # 下载落地:raw 前进,IP 双族 ptr 跟着新鲜,键库 ptr 仍旧于 raw
    _utime(src._path, T0 + 100)
    _utime(ptr_path(root / "keyedsrc.csv.lmdb"), T0 + 150)
    _utime(ptr_path(root / "keyedsrc.csv.v6.lmdb"), T0 + 150)
    T1 = T0 + 600
    sch.scan(now=T1)
    b = sch._backoff[src.name]
    # 独立 alerts db(#1574 评审 P2-5):无播种,fail_count 从零起算,
    # reconcile mtime-前进分支升 1 → 1h 梯(3600)。
    assert b.fail_count == 1
    assert b.kind == "rebuild"
    assert b.next_attempt == T1 + 3600
    # 键库指针推进到 raw 之后(重建成功),期满重排一次再收敛 → 清退避
    _utime(_keys_ptr(src), T0 + 200)
    # stale_days=7 → 周期 604800s,提前一格 43200s,护栏 3600s:raw 要
    # 老 ~7 天才必到期(first_slot 最远 = deadline + 43200)。
    raw_old = T1 + 3600 - 700000
    _utime(src._path, raw_old)
    sch.scan(now=T1 + 3600)
    assert len(mgr.ids) == 2
    # 重排后的任务走下载车道(槽位到期 lane),落地即 mtime 前进:模拟
    # 下载+重建全收敛(raw/IP/键库三面都新)→ _reconcile 清退避。
    raw_new = T1 + 3600 + 600
    _utime(src._path, raw_new)
    _utime(ptr_path(root / "keyedsrc.csv.lmdb"), raw_new + 50)
    _utime(ptr_path(root / "keyedsrc.csv.v6.lmdb"), raw_new + 50)
    _utime(_keys_ptr(src), raw_new + 50)
    mgr._states[mgr.ids[1]] = "done"
    sch.scan(now=raw_new + 600)
    assert src.name not in sch._backoff

    # ── C 路(_reconcile rebuild-only done 分支):任务 done 但键库指针
    #    仍未推进(混源 0 键行)→ 升 1h 退避,30 分钟扫描不空转重排 ──
    root = tmp_path / "c"
    root.mkdir()
    src = _KeyedSource(root)
    rebuild_with_keys(src)
    _keys_ptr(src).unlink()
    sch, mgr = _make_sched([src])
    T0 = time.time() + 5000
    sch.scan(now=T0)
    assert mgr.lanes == [True]
    mgr._states[mgr.ids[0]] = "done"   # raw mtime 不变,键库 ptr 仍缺失
    T1 = T0 + 600
    sch.scan(now=T1)
    b = sch._backoff[src.name]
    assert b.fail_count == 1
    assert b.kind == "rebuild"
    assert b.next_attempt == T1 + 3600
    sch.scan(now=T1 + 1800)
    assert len(mgr.ids) == 1          # 30 分钟扫描被退避压住


# ── 7. 首次部署多带键源暖启动排序 ─────────────────────────────────

def test_first_deploy_multiple_keyed_sources_sorted_small_first_via_warm(
        tmp_path, monkeypatch, caplog):
    specs = [("ks200", 200), ("ks10", 10), ("ks50", 50)]
    fresh = _keyed_cls("ksfresh", "ksfresh.csv")(tmp_path)
    rebuild_with_keys(fresh)   # 键库新鲜,不应入补账批
    pending = []
    for name, size in specs:
        src = _keyed_cls(name, f"{name}.csv")(tmp_path)
        src._path.write_bytes(b"x" * size)
        rebuild_with_keys(src)
        _keys_ptr(src).unlink()
        pending.append(src)
    startup, captured = _install_and_patch_warm(
        monkeypatch, [fresh] + pending)
    with caplog.at_level(logging.INFO):
        startup._startup_warm()
    assert len(captured) == 1
    assert captured[0] == ["ks10", "ks50", "ks200"]
    assert "ksfresh" not in captured[0]
    assert caplog.text.count("missing_ptr") == 3


# ── 8. 只键源缺指针:真 UpdateManager 的 rebuild-only 闭环 ─────────

def test_keyed_only_source_missing_ptr_triggers_and_converges(
        tmp_path, monkeypatch):
    monkeypatch.delenv("IP_RADAR_REBUILD_SUBPROCESS", raising=False)
    from ipdb._tasks import UpdateManager
    src = _KeyedOnlySource(tmp_path, ["a.example", "b.example", "c.example"])
    rebuild_with_keys(src)
    kp = _keys_ptr(src)
    assert kp.exists()
    kp.unlink()
    assert keys_rebuild_reason(src) == "missing_ptr"

    by_name = {src.name: src}
    locks = {}

    def lock_for(n):
        locks.setdefault(n, threading.Lock())
        return locks[n]

    mgr = UpdateManager(resolve_source=lambda n: by_name.get(n),
                        lock_for=lock_for, concurrency=1,
                        cost_path=tmp_path / "cost.json")
    sch = RefreshScheduler(
        manager=mgr,
        enabled_offline_sources=lambda: [src],
        needs_rebuild_of=_needs_rebuild_of,
        keys_rebuild_reason_of=keys_rebuild_reason)
    sch.scan(now=time.time())
    task_id = sch._last_task[src.name]
    deadline = time.time() + 30
    while time.time() < deadline and mgr.task_state(task_id) != "done":
        time.sleep(0.05)
    assert mgr.task_state(task_id) == "done"
    assert kp.exists()
    assert keys_need_rebuild_of(src) is False


# ── 9. 生产装配接线守卫 ───────────────────────────────────────────

def test_ensure_refresh_scheduler_wires_keys_rebuild_reason(monkeypatch):
    import startup
    monkeypatch.delenv("IPRADAR_AUTO_REFRESH", raising=False)
    captured = {}

    class _FakeScheduler:
        def __init__(self, **kwargs):
            captured.update(kwargs)

        def start(self, stop_event):
            pass

    class _FakeThread:
        def __init__(self, **kwargs):
            pass

        def start(self):
            pass

        def is_alive(self):
            return False  # U4:登记处 wait 动作用 join_thread(查 is_alive)

    monkeypatch.setattr(sched_mod, "RefreshScheduler", _FakeScheduler)
    monkeypatch.setattr(threading, "Thread", _FakeThread)
    saved_sched = startup._refresh_scheduler
    startup._refresh_scheduler = None
    try:
        startup._ensure_refresh_scheduler()
    finally:
        startup._refresh_scheduler = saved_sched
    assert captured.get("keys_rebuild_reason_of") is keys_rebuild_reason


# ── 10. #1727(设计件 design-1714 §3):键库补建车道恢复后清退避、
#        删告警行、推「已恢复」三样 ─────────────────────────────────

def test_keys_rebuild_success_recovers_alert_and_backoff(
        tmp_path, monkeypatch):
    """#1727:键库补建连败两次登 (源, 'fail') 后,第三次补建成功
    (ptr 造出来、raw 未重写)→ 下一轮扫描三样全到位:退避整项 pop、
    (源, 'fail') 删、推一条带「恢复」的通知。IP 族那一半的镜像用例
    (test_rebuild_only_success_clears_fail_alert_despite_ledger_rows)
    在 hook 测试里,键库这一半此前零覆盖。
    证红理由:若 _reconcile 的 rebuild-only done 分支不再 pop(或
    keys_reason 判定改坏、恢复分支不再清 alert 行),本用例三断言逐条
    变红——三条各钉一个恢复面。"""
    from ipdb import _alerts
    pushed: list[tuple[str, str]] = []
    monkeypatch.setattr(_alerts, "push",
                        lambda title, body, urls=None: pushed.append((title, body)))
    src = _KeyedSource(tmp_path)
    rebuild_with_keys(src)
    _keys_ptr(src).unlink()
    sch, mgr = _make_sched([src])
    T0 = time.time() + 5000
    sch.scan(now=T0)                       # 键库缺 ptr:rebuild-only 立即车道
    assert mgr.lanes == [True]
    mgr._states[mgr.ids[0]] = "done"       # ptr 仍缺:补建失败第 1 次
    sch.scan(now=T0 + 600)
    assert sch._backoff[src.name].fail_count == 1
    sch.scan(now=T0 + 600 + 3600)          # 退避期满:再入队
    assert len(mgr.ids) == 2
    mgr._states[mgr.ids[1]] = "done"       # ptr 仍缺:补建失败第 2 次 → 登告警
    sch.scan(now=T0 + 600 + 3600 + 600)
    assert sch._backoff[src.name].fail_count == 2
    assert (src.name, "fail") in _alert_rows()
    n_pre = len(pushed)

    # 第三次补建成功:ptr 造出来(新于 raw),raw 未重写(needs_rebuild 假)
    sch.scan(now=T0 + 600 + 3600 + 600 + 7200)   # 退避期满:第三个任务
    assert len(mgr.ids) == 3
    mgr._states[mgr.ids[2]] = "done"
    ptr = _keys_ptr(src)
    ptr.write_text("1\n")
    mtime = T0 + 600 + 3600 + 600 + 7200 + 100
    _utime(ptr, mtime)
    sch.scan(now=mtime + 600)
    assert src.name not in sch._backoff, "补建成功后退避未清(恢复面 1)"
    assert (src.name, "fail") not in _alert_rows(), \
        "补建成功后告警行未删(恢复面 2)"
    assert any("恢复" in title + body for title, body in pushed[n_pre:]), \
        "补建成功后未推「已恢复」(恢复面 3)"
