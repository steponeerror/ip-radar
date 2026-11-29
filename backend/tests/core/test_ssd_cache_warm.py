"""#620 缓存盘保温(ipdb._warm)测试。

覆盖任务书 brief-620.md §3 七条:找文件 / 整读(退回路径)/ 单文件出错
不传染 / 定期线程(触发、停、不叠加)/ 默认关 / 旋钮解析 / 接线钩子,
外加现有 lifespan 测试(test_lifespan_pool.py)照绿。

总开关 IP_RADAR_DISK_CACHE_TIER 的读数函数 ipdb._disk_tier.enabled(env)
归并行工单 #619:本文件注入一个同契约的假模块(monkeypatch.setitem
sys.modules,测后自动还原)来驱动开关,不写真 _disk_tier.py。
"""
import logging
import sys
import threading
import time
import types

import pytest

import ipdb._warm as warm


class _FakeSource:
    """源形状的假对象:只带 _warm.v4_data_files 用到的两个字段。"""

    def __init__(self, name, base):
        self.name = name
        self._lmdb_base = base


def _make_source(tmp_path, name, *, with_ptr, epoch=7, with_data=True):
    """在 tmp_path 造一个 LMDB 源的目录形状:<name>.lmdb.ptr + <name>.lmdb.<epoch>/data.mdb"""
    base = tmp_path / f"{name}.lmdb"
    env = tmp_path / f"{name}.lmdb.{epoch}"
    env.mkdir()
    if with_data:
        (env / "data.mdb").write_bytes(b"\0" * 1024)
    if with_ptr:
        (tmp_path / f"{name}.lmdb.ptr").write_text(f"{epoch}\n")
    return _FakeSource(name, base)


@pytest.fixture(autouse=True)
def _quiet_warm_module(monkeypatch):
    """每个用例前后:旋钮归零 + 线程叫停,模块全局不串场。

    假 _disk_tier 与 #619 真件同契约:enabled(env) = IP_RADAR_DISK_CACHE_TIER
    恰好 == "1"。用例默认开关关;要开的用例自己 setenv。"""
    monkeypatch.setitem(sys.modules, "ipdb._disk_tier",
                        types.ModuleType("ipdb._disk_tier"))
    sys.modules["ipdb._disk_tier"].enabled = \
        lambda env: env.get("IP_RADAR_DISK_CACHE_TIER") == "1"
    monkeypatch.delenv("IP_RADAR_DISK_CACHE_TIER", raising=False)
    monkeypatch.delenv("IP_RADAR_WARM_INTERVAL_H", raising=False)
    warm.stop()
    if warm._thread is not None:
        warm._thread.join(timeout=10)
    yield
    warm.stop()
    if warm._thread is not None:
        warm._thread.join(timeout=10)


# ── 1. 找文件 ──────────────────────────────────────────────────

def test_v4_data_files_returns_only_sources_with_ptr(tmp_path):
    a = _make_source(tmp_path, "a", with_ptr=True, epoch=7)
    b = _make_source(tmp_path, "b", with_ptr=True, epoch=3)
    c = _make_source(tmp_path, "c", with_ptr=False)       # 无 ptr = 没建过,跳过
    d = _make_source(tmp_path, "d", with_ptr=True, epoch=9,
                     with_data=False)                     # ptr 有但 data.mdb 缺,跳过
    files = warm.v4_data_files([a, b, c, d])
    assert sorted(files) == sorted([
        tmp_path / "a.lmdb.7" / "data.mdb",
        tmp_path / "b.lmdb.3" / "data.mdb",
    ])


def test_v4_data_files_skips_non_lmdb_sources(tmp_path):
    no_base = _FakeSource("nolmdb", None)                 # 无 _lmdb_base,跳过
    assert warm.v4_data_files([no_base]) == []


# ── 2. 整读(读块字节数与总字节)───────────────────────────────

def test_warm_files_reads_whole_file(tmp_path, monkeypatch):
    size = 3 * 1024 * 1024 + 100        # 3MiB 多一点:3 整块 + 非对齐尾巴
    f = tmp_path / "big.bin"
    f.write_bytes(b"\0" * size)
    chunks = []
    real = warm._read_chunk

    def recording(fd, view, offset, want):
        got = real(fd, view, offset, want)
        chunks.append(got)
        return got

    monkeypatch.setattr(warm, "_read_chunk", recording)
    files, nbytes, _dt = warm.warm_files([f])
    # 临时目录(tmpfs)O_DIRECT 打不开 → 本条天然走退回路径,照样要读全。
    assert files == 1
    assert nbytes == size          # 读到的总字节数 == 文件大小
    assert len(chunks) == 4        # 1MiB × 3 + 尾部一块


# ── 3. 单文件出错不传染 ────────────────────────────────────────

def test_single_file_error_does_not_infect(tmp_path, monkeypatch, caplog):
    f1 = tmp_path / "ok1.bin"
    bad = tmp_path / "bad.bin"
    f3 = tmp_path / "ok3.bin"
    for p in (f1, bad, f3):
        p.write_bytes(b"\0" * 100)
    real = warm._read_file

    def flaky(path):
        if path.name == "bad.bin":
            raise OSError("boom")
        return real(path)

    monkeypatch.setattr(warm, "_read_file", flaky)
    with caplog.at_level(logging.WARNING, logger="ipdb._warm"):
        files, nbytes, _dt = warm.warm_files([f1, bad, f3])
    assert files == 2
    assert nbytes == 200
    assert any("bad.bin" in r.getMessage() for r in caplog.records)


# ── 4. 定期线程:触发 / 叫停 / 不叠加 ──────────────────────────

def test_periodic_thread_fires_stops_and_never_overlaps(monkeypatch):
    monkeypatch.setenv("IP_RADAR_DISK_CACHE_TIER", "1")
    monkeypatch.setenv("IP_RADAR_WARM_INTERVAL_H", "0.0005")   # 1.8 s
    lock = threading.Lock()
    state = {"count": 0, "in_flight": 0, "max_in_flight": 0}

    def slow_round():
        with lock:
            state["count"] += 1
            state["in_flight"] += 1
            state["max_in_flight"] = max(state["max_in_flight"],
                                         state["in_flight"])
        time.sleep(0.3)               # 一把很慢的假读
        with lock:
            state["in_flight"] -= 1

    monkeypatch.setattr(warm, "_round_all", slow_round)
    assert warm.start_background() is True
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        with lock:
            if state["count"] >= 3:   # 首轮 + 至少两次定期
                break
        time.sleep(0.2)
    with lock:
        assert state["count"] >= 3
        assert state["max_in_flight"] == 1   # 上一轮没结束不叠加:同时在线 ≤ 1
    warm.stop()
    warm._thread.join(timeout=10)
    assert not warm._thread.is_alive()
    with lock:
        before = state["count"]
    time.sleep(2.5)                       # 过一个间隔再看
    with lock:
        assert state["count"] == before   # stop() 之后不再触发


# ── 5. 默认关 ──────────────────────────────────────────────────

def test_default_off_no_thread():
    """开关关着:不起线程、enabled() False——与未装本功能完全一样。"""
    assert warm.enabled() is False
    assert warm.start_background() is False
    assert not any(t.name == "ssd-cache-warm" for t in threading.enumerate())


def test_enabled_false_when_disk_tier_module_missing(monkeypatch):
    """_disk_tier 未合入/未装(ImportError)= 关,不碰启动。"""
    monkeypatch.delitem(sys.modules, "ipdb._disk_tier", raising=False)
    assert warm.enabled() is False


# ── 6. 旋钮解析 ────────────────────────────────────────────────

def test_knob_parsing(monkeypatch, caplog):
    assert warm.enabled() is False                    # 未设 = 关
    assert warm.interval_hours() == 2.0               # 未设 = 2 小时
    monkeypatch.setenv("IP_RADAR_DISK_CACHE_TIER", "1")
    assert warm.enabled() is True
    monkeypatch.setenv("IP_RADAR_DISK_CACHE_TIER", "0")
    assert warm.enabled() is False                    # 只有恰好 1 才开
    monkeypatch.setenv("IP_RADAR_DISK_CACHE_TIER", "1")
    monkeypatch.setenv("IP_RADAR_WARM_INTERVAL_H", "0.0005")
    assert warm.interval_hours() == 0.0005            # 允许小数
    monkeypatch.setenv("IP_RADAR_WARM_INTERVAL_H", "abc")
    with caplog.at_level(logging.WARNING, logger="ipdb._warm"):
        assert warm.interval_hours() == 2.0           # 写错 = 默认值
        monkeypatch.setenv("IP_RADAR_WARM_INTERVAL_H", "0")
        assert warm.interval_hours() == 2.0           # 非正数 = 默认值
    assert sum("IP_RADAR_WARM_INTERVAL_H" in r.getMessage()
               for r in caplog.records) >= 2          # 两次各打一条 warning


# ── 7. 接线钩子(触发点 1 冷启 / 2 单源)───────────────────────

def test_on_task_terminal_triggers_source_warm(monkeypatch):
    monkeypatch.setenv("IP_RADAR_DISK_CACHE_TIER", "1")
    reqs = []
    monkeypatch.setattr(warm, "request_round", lambda **kw: reqs.append(kw))
    warm.on_task_terminal({"state": "done", "source_name": "cn_isp"})
    assert reqs == [{"names": ["cn_isp"]}]
    reqs.clear()
    warm.on_task_terminal({"state": "failed", "source_name": "cn_isp"})
    warm.on_task_terminal({"state": "cancelled", "source_name": "cn_isp"})
    warm.on_task_terminal({"state": "done", "source_name": "ops"})   # ops 轮不是源
    warm.on_task_terminal({"state": "done", "source_name": None})
    assert reqs == []


def test_on_task_terminal_noop_when_disabled(monkeypatch):
    reqs = []
    monkeypatch.setattr(warm, "request_round", lambda **kw: reqs.append(kw))
    warm.on_task_terminal({"state": "done", "source_name": "cn_isp"})
    assert reqs == []


def test_on_batch_done_requests_full_round(monkeypatch):
    monkeypatch.setenv("IP_RADAR_DISK_CACHE_TIER", "1")
    reqs = []
    monkeypatch.setattr(warm, "request_round", lambda **kw: reqs.append(kw))
    warm.on_batch_done({"id": "b1"})
    assert reqs == [{"full": True}]
    monkeypatch.delenv("IP_RADAR_DISK_CACHE_TIER")
    warm.on_batch_done({"id": "b2"})
    assert reqs == [{"full": True}]                   # 开关未开时不追加


def test_ensure_warm_hooks_chains_prev_without_clobbering(monkeypatch):
    """main._ensure_warm_hooks:总开关开时 on_terminal 单槽链式串接,
    探测器(前槽)不丢;整批 done 槽指向 on_batch_done。"""
    import main
    from ipdb._registry import manager
    monkeypatch.setenv("IP_RADAR_DISK_CACHE_TIER", "1")
    calls = []

    def prev_hook(task):
        calls.append(("prev", task["source_name"]))

    monkeypatch.setattr(manager, "on_terminal", prev_hook, raising=False)
    monkeypatch.setattr(manager, "on_batch_done", None, raising=False)
    main._ensure_warm_hooks()
    assert manager.on_batch_done is warm.on_batch_done
    # warm 段在开关关时零请求,prev 照跑(链没顶掉探测器)。
    manager.on_terminal({"state": "done", "source_name": "x"})
    assert calls == [("prev", "x")]


def test_ensure_warm_hooks_off_touches_nothing(monkeypatch):
    """总开关关着:manager 一个字段都不碰——与未装本功能完全一样。"""
    import main
    from ipdb._registry import manager
    sentinel = object()
    monkeypatch.setattr(manager, "on_terminal", sentinel, raising=False)
    monkeypatch.setattr(manager, "on_batch_done", None, raising=False)
    main._ensure_warm_hooks()
    assert manager.on_terminal is sentinel
    assert manager.on_batch_done is None
