"""卡 4 U5(#2055):lifespan 收尾只留一次 stop_all_and_wait;冷启动、
ops 轮、评估等待三类一次性线程在起线程处登记、跑完自己注销。

第 1、2 条在 U3 加 stop_all_and_wait 时已成立(天然绿),留着守住
「删点名」这一步;第 3、4、5 条先红后绿。
"""
import asyncio
import inspect
import logging
import math
import threading
import types

import pytest

import main
import startup
import routers.ops as ops_router
from ipdb import _background


@pytest.fixture(autouse=True)
def _pin_data_dirs(tmp_path, monkeypatch):
    monkeypatch.setenv("IP_RADAR_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("IP_RADAR_AUTH_DB", str(tmp_path / "auth.db"))


def test_shutdown_stops_registered_in_reverse_and_waits(monkeypatch, no_background_startup):
    import ipdb._sources._lmdb as src_lmdb
    order = []
    gate_a = threading.Event()
    gate_b = threading.Event()

    def make_probe(gate, tag):
        name = _background.unique_name(tag)

        def stop():
            order.append(tag)
            gate.set()

        def run():
            try:
                gate.wait()
            finally:
                _background.unregister(name)

        return name, stop, run

    name_a, stop_a, run_a = make_probe(gate_a, "probe-a")
    name_b, stop_b, run_b = make_probe(gate_b, "probe-b")
    monkeypatch.setattr(src_lmdb, "close_read_envs", lambda: order.append("closed"))

    from fastapi import FastAPI
    app = FastAPI(lifespan=startup.lifespan)

    async def run():
        async with startup.lifespan(app):
            t_a = threading.Thread(target=run_a, daemon=True)
            t_b = threading.Thread(target=run_b, daemon=True)
            t_a.start()
            t_b.start()
            _background.register(name_a, stop_a,
                                 lambda limit: _background.join_thread(t_a, limit))
            _background.register(name_b, stop_b,
                                 lambda limit: _background.join_thread(t_b, limit))

    asyncio.run(run())
    assert order == ["probe-b", "probe-a", "closed"]


def test_shutdown_logs_error_for_unfinished(monkeypatch, no_background_startup, caplog):
    gate = threading.Event()
    name = _background.unique_name("probe-stuck")

    def run():
        try:
            gate.wait()
        finally:
            _background.unregister(name)

    t = threading.Thread(target=run, daemon=True)
    from fastapi import FastAPI
    app = FastAPI(lifespan=startup.lifespan)

    async def run_lifespan():
        async with startup.lifespan(app):
            t.start()
            _background.register(name, gate.set, lambda limit: False)

    with caplog.at_level(logging.ERROR, logger="startup"):
        asyncio.run(run_lifespan())
    msgs = [r.getMessage() for r in caplog.records if r.levelno == logging.ERROR]
    assert any("probe-stuck" in m and "5" in m for m in msgs), msgs


def test_cold_start_thread_registered_and_self_unregisters(monkeypatch):
    import ipdb._registry as registry
    registry.install_sources([])  # 正门装空源表 → _is_cold_start() 为真
    release = threading.Event()

    def fake_start_sampler(stop_event, interval=2.0):
        # 让冷启动线程确定性停在半路(CI 红修,#2067):真机上前面跑过的
        # 测试会把 startup._valve_stop 留成非 None,_ensure_valve_sampler
        # 幂等早退,假采样器根本不被调,线程几微秒跑完自己注销,名单
        # 断言扑空(时序抖动)。所以先 monkeypatch 把 _valve_stop 归零
        # 保证采样器必然走到,再堵在这一个必经点,登记 → 观察 → 放行
        # 全程确定。堵点不能选 enqueue_batch:空源表下线程在它之前就
        # return 了。
        release.wait()

    monkeypatch.setattr(main.manager, "start_valve_sampler", fake_start_sampler)
    saved_deadline = main._cold_gate.deadline
    saved_valve_stop = startup._valve_stop
    startup._valve_stop = None  # 归零保证假采样器必然走到(直赋值,不走 monkeypatch)
    main._cold_gate.deadline = math.inf
    try:
        startup._startup()
        cold_names = [n for n in _background.names() if n.startswith("cold-start")]
        assert cold_names, "cold-start 未登记进后台登记处"
        name = cold_names[0]
        release.set()
        unfinished = _background.stop_all_and_wait(5.0)
        assert name not in unfinished
        assert name not in _background.names()
        assert not any(th.name == "cold-start" for th in threading.enumerate())
    finally:
        main._cold_gate.deadline = saved_deadline
        startup._valve_stop = saved_valve_stop
        release.set()


def test_lifespan_finally_has_no_per_module_stop_calls():
    src = inspect.getsource(startup.lifespan)
    for banned in ("stop_seed(", "_ipdb_warm.stop(", "stop_scheduler(",
                   "_scheduler_stop", "_valve_stop.set", "_ipdb_dns_obs.stop("):
        assert banned not in src, f"lifespan 源码里仍有点名串: {banned}"


def test_ops_round_thread_registered_and_cancelled_via_manager(monkeypatch):
    release = threading.Event()
    cancel_calls = []

    class FakeTask:
        id = "opstest1"

        def __init__(self):
            self.cancelled = False

    task = FakeTask()

    def fake_start_ops_round(round_type):
        return task, None

    def fake_cancel(task_id):
        cancel_calls.append(task_id)
        task.cancelled = True
        return True

    fake_manager = types.SimpleNamespace(
        start_ops_round=fake_start_ops_round, cancel=fake_cancel)
    monkeypatch.setattr(ops_router, "manager", fake_manager)

    def fake_run_round(mgr, t, round_type, input_text):
        release.wait()

    monkeypatch.setattr(ops_router._ipdb_ops_rounds, "run_round", fake_run_round)

    asyncio.run(ops_router.start_ops_round(ops_router.OpsRoundIn(type="health")))
    name = f"ops-round-{task.id}"
    assert name in _background.names()
    unfinished = _background.stop_all_and_wait(0.2)
    assert name in unfinished
    assert cancel_calls == [task.id]
    assert task.cancelled
    release.set()
    unfinished = _background.stop_all_and_wait(5.0)
    assert name not in unfinished
    assert name not in _background.names()
