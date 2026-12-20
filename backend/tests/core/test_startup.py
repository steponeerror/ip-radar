"""Lifespan decouple (Task 8): warm = immediate disk load + background refresh;
cold = build window armed + background daemon thread enqueues the batch.

Tests focus on BRANCHING (cold→window+thread, warm→_startup_warm) and on the
_is_cold_start predicate's logic, not on load_db internals.
"""
from unittest.mock import patch

import pytest


@pytest.fixture(autouse=True)
def _pin_data_dirs(tmp_path, monkeypatch):
    """#606 十写者显式化(取证 data_writes.md):test_lifespan_calls_unknown
    _private_warning 跑真 lifespan(_startup 打桩),init_auth_db 的
    auth.db 与数据目录落点跟随 env —— 显式钉 tmp,不依赖 conftest 兜底。"""
    monkeypatch.setenv("IP_RADAR_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("IP_RADAR_AUTH_DB", str(tmp_path / "auth.db"))


# ── _startup branching ────────────────────────────────────────────────

def test_startup_cold_branch_opens_window_and_starts_thread():
    import math
    import threading
    import time
    import main
    # Runs the REAL _startup(), whose cold branch arms a finite build
    # deadline while the fake background below does nothing — save/restore
    # so no armed window leaks into other test files (mirrors
    # TestLifespanColdStartNonBlocking in test_main_routes.py).
    saved_deadline = main._cold_gate.deadline
    main._cold_gate.deadline = math.inf
    try:
        started = threading.Event()
        def _fake_background():
            started.set()
        with patch.object(main, "_is_cold_start", return_value=True), \
             patch.object(main, "_cold_start_background", _fake_background), \
             patch.object(main, "_startup_warm") as warm:
            main._startup()
        warm.assert_not_called()
        assert main._cold_gate.deadline > time.time()  # cold branch arms the window
        time.sleep(0.05)  # let the daemon thread spin up and set the Event
        assert started.is_set(), "background _cold_start_background thread not started"
    finally:
        main._cold_gate.deadline = saved_deadline


def test_startup_warm_branch_calls_startup_warm():
    import math
    import threading
    import main
    saved_deadline = main._cold_gate.deadline
    main._cold_gate.deadline = math.inf
    called = threading.Event()

    def _warm_recorder():
        called.set()
    try:
        with patch.object(main, "_is_cold_start", return_value=False), \
             patch.object(main, "_startup_warm", _warm_recorder), \
             patch.object(main, "_cold_start_background") as cold_bg:
            main._startup()
        # #1618: warm body now runs on a background thread — wait for it
        # instead of asserting synchronously after _startup() returns.
        assert called.wait(timeout=10), "warm-start background thread never ran"
        cold_bg.assert_not_called()   # warm branch must not spawn a background build
        # #1618 评审回修(P1 配套,#1641):暖支现在显式臂一个有限 deadline
        # (arm_from_now,窗锚进程起点;正常路径线程收尾即 set _warm_load_done,
        # deadline 只在加载卡死/失败的边沿兜底,不再是 inf 永久关)。
        assert main._cold_gate.deadline != math.inf
    finally:
        main._cold_gate.deadline = saved_deadline


def test_startup_warm_branch_does_not_block_startup(tmp_path):
    """#1618: the warm branch's load must run on a background thread —
    _startup() (and therefore the ASGI lifespan) must return while the load
    is still in flight. Gate semantics unchanged: until db_loaded() flips
    True, queries take the warming 503 (same挡法 as the cold branch).
    Warm branch forced via the PUBLIC seam ipdb._registry.enabled_sources
    (fake source with an existing _path → _is_cold_start False); zero
    private-name patches (patch-baseline gate is decrease-only, #557)."""
    import math
    import threading
    from types import SimpleNamespace
    import main
    saved_deadline = main._cold_gate.deadline
    main._cold_gate.deadline = math.inf
    marker = tmp_path / "warm.marker"
    marker.write_text("")
    fake = SimpleNamespace(name="fake_src", _path=str(marker))
    release = threading.Event()
    entered = threading.Event()

    def _blocking_load_db():
        release.wait(timeout=10)   # blocks until the main thread releases
        entered.set()

    done = threading.Event()

    def _enqueue_stub(merge):
        done.set()   # whole warm body finished (stays inside patched scope)
    try:
        with patch("ipdb._registry.enabled_sources", return_value=[fake]), \
             patch("main.load_db", _blocking_load_db), \
             patch("main.stale_source_names", return_value=["src_a"]), \
             patch("ipdb._registry.sources_needing_rebuild", return_value=[]), \
             patch.object(main.manager, "enqueue_stale",
                          side_effect=_enqueue_stub) as enqueue:
            main._startup()   # must NOT wait for the warm body
            assert not entered.is_set(), (
                "_startup() blocked on the warm body (synchronous load)")
            enqueue.assert_not_called()   # enqueue stays after load (顺序不变)
            release.set()   # inside patched scope: thread resumes with stubs
            assert entered.wait(timeout=5)
            assert done.wait(timeout=5)   # body finished before patches exit
    finally:
        main._cold_gate.deadline = saved_deadline


def test_startup_warm_background_failure_logged_not_raised(caplog, tmp_path):
    """#1618: a crash in the background warm body must not kill the server
    nor leak a bare traceback — it logs like _cold_start_background does;
    the gate keeps holding (warming 503) since nothing got loaded. Failure
    injected through the PUBLIC seam main.load_db (patch-baseline #557)."""
    import logging
    import math
    import time
    from types import SimpleNamespace
    import main
    saved_deadline = main._cold_gate.deadline
    main._cold_gate.deadline = math.inf
    marker = tmp_path / "warm.marker"
    marker.write_text("")
    fake = SimpleNamespace(name="fake_src", _path=str(marker))

    def _exploding_load_db():
        raise RuntimeError("warm load exploded")
    try:
        with patch("ipdb._registry.enabled_sources", return_value=[fake]), \
             patch("main.load_db", _exploding_load_db):
            with caplog.at_level(logging.ERROR):
                main._startup()
                deadline = time.time() + 5
                while time.time() < deadline and not any(
                        "warm-start background thread failed" in r.message
                        for r in caplog.records):
                    time.sleep(0.05)   # exception surfaces asynchronously
            assert any("warm-start background thread failed" in r.message
                       for r in caplog.records), "failure not logged"
    finally:
        main._cold_gate.deadline = saved_deadline


# ── _startup_warm body ────────────────────────────────────────────────

def test_startup_warm_loads_db_then_enqueues_stale():
    import main
    with patch("main.load_db") as load_db, \
         patch("main.stale_source_names", return_value=["src_a", "src_b"]), \
         patch("ipdb._registry.sources_needing_rebuild", return_value=[]), \
         patch.object(main, "_ensure_valve_sampler"), \
         patch.object(main.manager, "enqueue_stale") as enqueue:
        main._startup_warm()
    load_db.assert_called_once()
    enqueue.assert_called_once_with(["src_a", "src_b"])


def test_startup_warm_skips_enqueue_when_no_stale():
    """No stale sources and no rebuilds → load_db only, no background enqueue (warm fast path)."""
    import main
    with patch("main.load_db"), \
         patch("main.stale_source_names", return_value=[]), \
         patch("ipdb._registry.sources_needing_rebuild", return_value=[]), \
         patch.object(main, "_ensure_valve_sampler"), \
         patch.object(main.manager, "enqueue_stale") as enqueue:
        main._startup_warm()
    enqueue.assert_not_called()


# ── _cold_start_background body ───────────────────────────────────────

def test_cold_start_background_enqueues_batch():
    """The thread's whole job is enqueueing — settle/deadline handling lives
    in the task-state-driven gate, not in blocking waits here."""
    import main
    with patch.object(main, "_ensure_valve_sampler"), \
         patch.object(main, "_offline_enabled_names", return_value=["a", "b"]), \
         patch.object(main.manager, "enqueue_batch", return_value="bid1") as enq:
        main._cold_start_background()
    enq.assert_called_once_with(["a", "b"])


def test_cold_start_background_noop_when_no_offline_sources():
    """Empty offline list → no enqueue (all-online deployment)."""
    import main
    with patch.object(main, "_ensure_valve_sampler"), \
         patch.object(main, "_offline_enabled_names", return_value=[]), \
         patch.object(main.manager, "enqueue_batch") as enq:
        main._cold_start_background()
    enq.assert_not_called()


def test_cold_start_background_logs_and_swallows_exceptions(caplog):
    """Review #7: thread death must leave a diagnosable log record instead
    of a silent excepthook-only stderr trace (the gate degrades to the
    zero-coverage failure state, which the banner frames as a network
    problem — the log is the only honest trace)."""
    import logging
    import main
    with patch.object(main, "_ensure_valve_sampler"), \
         patch.object(main, "_offline_enabled_names",
                      side_effect=RuntimeError("boom")):
        with caplog.at_level(logging.ERROR, logger="main"):
            main._cold_start_background()  # must not raise
    assert any("cold-start background thread failed" in r.message
               for r in caplog.records)


# ── _is_cold_start predicate ──────────────────────────────────────────

class _FakeSrc:
    """Minimal stand-in: only attrs _is_cold_start inspects (_path, )."""
    def __init__(self, name, path):
        self.name = name
        self._path = path


def test_is_cold_start_true_when_no_offline_source_has_data(tmp_path):
    import main
    # both offline sources point at non-existent files
    offline = [_FakeSrc("a", tmp_path / "nope1.bin"),
               _FakeSrc("b", tmp_path / "nope2.bin")]
    with patch("ipdb._registry.enabled_sources", return_value=offline):
        assert main._is_cold_start() is True


def test_is_cold_start_false_when_any_offline_source_has_data(tmp_path):
    import main
    warm = tmp_path / "warm.bin"
    warm.write_text("x")
    srcs = [_FakeSrc("a", tmp_path / "missing.bin"),  # missing
            _FakeSrc("b", warm)]                       # exists → warm
    with patch("ipdb._registry.enabled_sources", return_value=srcs):
        assert main._is_cold_start() is False


def test_is_cold_start_ignores_pathless_source(tmp_path):
    """A source lacking _path entirely is ignored by the cold-start check
    (defensive getattr guard; all sources are offline file-backed now)."""
    import main
    no_path = type("S", (), {"name": "weird"})()  # no _path attr at all
    offline_warm = _FakeSrc("warm", tmp_path / "ok.bin")
    (tmp_path / "ok.bin").write_text("x")

    with patch("ipdb._registry.enabled_sources",
               return_value=[no_path, offline_warm]):
        assert main._is_cold_start() is False


def test_is_cold_start_true_when_only_online_sources():
    """No offline sources at all → cold (nothing to load from disk)."""
    import main
    online_only = type("S", (), {"name": "online"})()
    with patch("ipdb._registry.enabled_sources", return_value=[online_only]):
        assert main._is_cold_start() is True


# ── orphan tmp cleanup (Task 10) ──────────────────────────────────────

def test_orphan_tmp_cleaned_on_startup(tmp_path):
    """lifespan 最早期清掉 OOM kill / SIGKILL 残留。

    LMDB 时代:_write_staged 暂存文件(``*.lmdb.{count,cov,ptr,disjoint}.new.<pid>``
    ——OL-3 补 disjoint,与下载 .tmp 同性质);
    一次性迁移清洁工:MMDB 时代 ``*.mmdb.*.tmp`` / ``*.mmdb.new.*`` 旧命名。
    """
    (tmp_path / "a.mmdb.123.tmp").write_bytes(b"x")
    (tmp_path / "b.mmdb.456.tmp").write_bytes(b"x")
    (tmp_path / "c.mmdb.new.99479").write_bytes(b"x")
    (tmp_path / "ipinfo_lite.csv.lmdb.count.new.99479").write_bytes(b"x")
    (tmp_path / "ipinfo_lite.csv.lmdb.ptr.new.99479").write_bytes(b"x")
    (tmp_path / "ipinfo_lite.csv.lmdb.disjoint.new.99479").write_bytes(b"x")
    # #990 钉住: 带键源的暂存名(glob 前导 `*` 吃掉 `<fname>.strkeys`)同样被清
    (tmp_path / "threatfox.csv.strkeys.lmdb.count.new.99479").write_bytes(b"x")
    (tmp_path / "threatfox.csv.strkeys.lmdb.ptr.new.99479").write_bytes(b"x")
    (tmp_path / "ipinfo_lite.csv.lmdb.cov").write_bytes(b"512")   # live sidecar, 不得误删
    from main import _cleanup_orphan_tmp
    _cleanup_orphan_tmp(tmp_path)
    assert list(tmp_path.glob("*.mmdb.*.tmp")) == []
    assert list(tmp_path.glob("*.mmdb.new.*")) == []
    assert list(tmp_path.glob("*.lmdb.*.new.*")) == []
    assert list(tmp_path.glob("*.lmdb.disjoint.new.*")) == []   # OL-3 钉死
    assert (tmp_path / "ipinfo_lite.csv.lmdb.cov").exists()


def test_cold_start_timeout_scales_with_memory(monkeypatch):
    """超时按 total 分档:<6G→1800, <12G→1200, ≥12G→900。"""
    from ipdb._coldstart import _cold_start_timeout
    monkeypatch.setenv("IP_RADAR_COLD_START_TIMEOUT", "")
    assert _cold_start_timeout(4.0) == 1800
    assert _cold_start_timeout(8.0) == 1200
    assert _cold_start_timeout(16.0) == 900


# ── R2 修波 F2:env 私源名单未知名启动告警 ──

class _NameOnly:
    """known_source_names 只读 .name 的最小桩。"""
    def __init__(self, name):
        self.name = name


def test_warn_unknown_private_sources_names_them(caplog, monkeypatch):
    """IP_RADAR_PRIVATE_SOURCES 含未知名（拼错/大小写不匹配）→ 启动
    warning 点名（exact-match 提示）；已知名不得误报。"""
    import logging
    import main
    from ipdb import _registry as reg

    reg.install_sources([_NameOnly("pub_one"),
                                           _NameOnly("pub_two")])
    reg.set_private_names(frozenset({"pub_one", "typo_sauce"}))
    with caplog.at_level(logging.WARNING, logger="main"):
        main._warn_unknown_private_sources()
    msgs = [r.getMessage() for r in caplog.records]
    assert any("typo_sauce" in m for m in msgs)      # 未知名点名
    assert not any("pub_one" in m for m in msgs)     # 已知名静默


def test_warn_unknown_private_sources_quiet_when_all_known(caplog, monkeypatch):
    import logging
    import main
    from ipdb import _registry as reg

    reg.install_sources([_NameOnly("pub_one")])
    reg.set_private_names(frozenset({"pub_one"}))
    with caplog.at_level(logging.WARNING, logger="main"):
        main._warn_unknown_private_sources()
    assert caplog.records == []                       # 全部已知 → 无 warning


def test_lifespan_calls_unknown_private_warning(monkeypatch):
    """接线：告警在 lifespan 启动段被调（registry 模块级已可用）。"""
    import asyncio
    import main
    from fastapi import FastAPI

    called = []
    monkeypatch.setattr(main, "_startup", lambda: None)
    monkeypatch.setattr(main, "_warn_unknown_private_sources",
                        lambda: called.append(1))
    monkeypatch.setenv("IPRADAR_WORKERS", "1")   # 免真 batch pool
    monkeypatch.setenv("IPRADAR_BATCH_POOL", "1")

    async def run():
        async with main.lifespan(FastAPI()):
            pass

    asyncio.run(run())
    assert called == [1]


# ── 补账小源优先(2026-10-11 重建韧性 Task 3)─────────────────────────

class _FakeSource:
    def __init__(self, name, path):
        self.name, self._path = name, path


def test_catchup_footprint_missing_smallest_then_size(tmp_path):
    """排序键:缺失=0 最前 < 小文件 < 大文件;目录源按递归文件和。"""
    import main
    missing = _FakeSource("missing", tmp_path / "none.csv")
    small = _FakeSource("small", tmp_path / "s.csv")
    (tmp_path / "s.csv").write_bytes(b"x" * 10)
    big = _FakeSource("big", tmp_path / "b.csv")
    (tmp_path / "b.csv").write_bytes(b"x" * 100)
    d = tmp_path / "firehol"
    d.mkdir()
    (d / "a.netset").write_bytes(b"x" * 30)
    (d / "b.netset").write_bytes(b"x" * 40)
    dirsrc = _FakeSource("dir", d)

    key = main._catchup_footprint
    assert key(missing) == 0
    assert key(small) == 10
    assert key(big) == 100
    assert key(dirsrc) == 70
    assert sorted([big, missing, dirsrc, small], key=key) == \
        [missing, small, dirsrc, big]


def test_startup_warm_enqueues_catchup_small_first(tmp_path):
    """_startup_warm 补账列表按足迹升序入队(小/缺失源先,大源殿后)——
    2026-10-11 demo 机实测:未加载源(peeringdb 429 残局)在队即持查询门,
    小源先收敛让覆盖门早清。"""
    import main
    import ipdb._registry as reg
    sources = [
        _FakeSource("big", tmp_path / "big.csv"),
        _FakeSource("missing", tmp_path / "none.csv"),
        _FakeSource("small", tmp_path / "small.csv"),
    ]
    (tmp_path / "big.csv").write_bytes(b"x" * 100)
    (tmp_path / "small.csv").write_bytes(b"x" * 10)
    captured = []
    with patch.object(main, "load_db", lambda: None), \
         patch.object(main, "_ensure_valve_sampler", lambda: None), \
         patch.object(reg, "sources_needing_rebuild", lambda: ["big"]), \
         patch.object(main, "stale_source_names", lambda: ["missing", "small"]), \
         patch.object(reg, "enabled_sources", lambda: sources), \
         patch.object(main.manager, "enqueue_stale",
                      lambda names: captured.append(names)):
        main._startup_warm()
    assert captured == [["missing", "small", "big"]]
