"""#1797 T4a-1 换池:build_pools / recycle_pools / is_shutdown_error。

换池语义(design-T4 §A):先建新池 → set_pool/set_key_pool 换指针 →
旧池 shutdown(wait=False)。旧池 shutdown 后再往里提交会抛
RuntimeError("cannot schedule new futures after shutdown"),_stream 的
崩池退路扩到接这种异常(测试 26)。测试编号沿用 task-T4a 总纲 22–28。
"""
import asyncio
import json
import os
import time
from concurrent.futures import Future, ThreadPoolExecutor

import pytest
from fastapi.testclient import TestClient

from conftest import SAME_ORIGIN
import main
import startup
import ipdb._batch_pool as bp
import ipdb._stream as stream_mod


@pytest.fixture(autouse=True)
def _tiny_db(tiny_db):
    """同 test_stream_pool.py:tmp 最小库打开查询门,不碰真 data/。"""


@pytest.fixture(autouse=True)
def _no_background_startup(no_background_startup):
    """#1226:本文件用例跑真 lifespan,真 _startup 排队的重建批由
    daemon worker 后台续跑;打桩本体在 tests/conftest.py。"""


@pytest.fixture(autouse=True)
def _hermetic_gate(monkeypatch):
    monkeypatch.setattr(main._cold_gate, "coverage_building", lambda: False)


def _mixed_pool_lines():
    """同 test_stream_pool.py 的池化批做法(251 项 > INLINE_THRESHOLD(200))
    → 池化路径;仿 test_stream_pool_broken_mid_wait_no_duplicate_idx。"""
    return (["203.0.113.%d" % i for i in range(249)]
            + ["evil.example", "9.9.9.9"])


def _drain_stream(client, lines):
    r = client.post("/api/query/stream", json={"ips": lines})
    assert r.status_code == 200
    return [json.loads(line) for line in r.text.splitlines() if line]


def _real_shutdown_error():
    """真 executor 关池后再 submit 拿真异常(不手抄字符串构造)。"""
    ex = ThreadPoolExecutor(max_workers=1)
    ex.shutdown(wait=True)
    try:
        ex.submit(lambda: None)
    except RuntimeError as e:
        return e
    raise AssertionError("shutdown executor submit did not raise")


class _FakePool:
    """假池:记 shutdown(wait=...) 调用;submit 转交真线程池。"""

    def __init__(self):
        self.shutdown_calls = []
        self._ex = ThreadPoolExecutor(max_workers=1)

    def submit(self, fn, *a, **kw):
        return self._ex.submit(fn, *a, **kw)

    def shutdown(self, wait=False):
        self.shutdown_calls.append(wait)
        self._ex.shutdown(wait=wait)


# ── 22:换池成功——新池上岗、旧池 wait=False 关一次 ──

def test_recycle_pools_swaps_and_shuts_old(monkeypatch):
    old, new = _FakePool(), _FakePool()
    monkeypatch.setattr(bp, "get_pool", lambda: old)
    monkeypatch.setattr(bp, "get_key_pool", lambda: None)
    monkeypatch.setattr(bp, "build_pools", lambda *a, **kw: bp.PoolSet(
        pool=new, key_pool=None, key_reason="stub", n=1, m=6,
        layout_source="auto"))
    result = bp.recycle_pools()
    # set_pool 走的是模块真指针:测试内 peek 用同一 getter 桩看到 new,
    # 这里另证指针确实换过(桩 get_pool 恒返回 old,故直读 _POOL)。
    assert bp._POOL is new
    assert result["rebuilt"] is True
    assert old.shutdown_calls == [False]
    assert result["n"] == 1 and result["m"] == 6
    assert result["layout_source"] == "auto"


# ── 23:建新池失败——旧池不动、指针不换、rebuilt 假 + 原因 ──

def test_recycle_pools_build_failure_keeps_old(monkeypatch):
    old = _FakePool()

    def _boom(*a, **kw):
        raise RuntimeError("spawn failed")

    monkeypatch.setattr(bp, "get_pool", lambda: old)
    monkeypatch.setattr(bp, "get_key_pool", lambda: None)
    monkeypatch.setattr(bp, "build_pools", _boom)
    set_calls, set_key_calls = [], []
    monkeypatch.setattr(bp, "set_pool", lambda p: set_calls.append(p))
    monkeypatch.setattr(bp, "set_key_pool", lambda p: set_key_calls.append(p))
    result = bp.recycle_pools()
    assert result["rebuilt"] is False
    assert "spawn failed" in result["reason"]
    # 指针没换:set_pool / set_key_pool 都没被调;旧池也没被关。
    assert set_calls == [] and set_key_calls == []
    assert old.shutdown_calls == []


# ── 22b:只有键行池时换池——先换后关,旧键行池 shutdown(wait=False) 一次 ──

def test_recycle_pools_key_only_swaps_and_shuts_old_key_pool(monkeypatch):
    """演示站形态:只有键行池(共享池 None)。recycle_pools 也要对旧键行
    池先换指针、再 shutdown(wait=False) 一次(该分支此前无测试)。"""
    old_key, new_key = _FakePool(), _FakePool()
    monkeypatch.setattr(bp, "get_pool", lambda: None)
    monkeypatch.setattr(bp, "get_key_pool", lambda: old_key)
    monkeypatch.setattr(bp, "build_pools", lambda *a, **kw: bp.PoolSet(
        pool=None, key_pool=new_key, key_reason="stub", n=2, m=1,
        layout_source="auto"))
    result = bp.recycle_pools()
    assert bp._KEY_POOL is new_key
    assert result["rebuilt"] is True
    assert result["mode"] == "key"
    assert old_key.shutdown_calls == [False]


# ── 24:两个池都没有——mode none,不抛 ──

def test_recycle_pools_no_pools_mode_none(monkeypatch):
    monkeypatch.setattr(bp, "get_pool", lambda: None)
    monkeypatch.setattr(bp, "get_key_pool", lambda: None)
    result = bp.recycle_pools()
    assert result["mode"] == "none"
    assert result["rebuilt"] is False


# ── 25:is_shutdown_error 用真 ThreadPoolExecutor 的真异常钉 ──

def test_is_shutdown_error_real_executor():
    from concurrent.futures.process import BrokenProcessPool
    exc = _real_shutdown_error()
    assert bp.is_shutdown_error(exc) is True
    assert bp.is_shutdown_error(RuntimeError("x")) is False
    assert bp.is_shutdown_error(BrokenProcessPool("boom")) is False


# ── 26:流退路——关池异常走崩池退路,行齐全不重复(IP 行 + 键行) ──

class _AlwaysShutdown:
    """submit 每次抛真关池异常(测试 25 钉的同一句话)。"""

    def __init__(self):
        self.calls = 0
        self._exc = _real_shutdown_error()

    def submit(self, fn, *a, **kw):
        self.calls += 1
        raise self._exc

    def shutdown(self, wait=False):
        pass   # lifespan 停机会关它(TestClient 退出);no-op 即可


def test_stream_ip_rows_shutdown_error_falls_back(monkeypatch):
    from ipdb import _registry
    _registry.load_db()
    fake = _AlwaysShutdown()
    monkeypatch.setattr(bp, "get_pool", lambda: fake)
    monkeypatch.setattr(bp, "get_key_pool", lambda: None)
    with TestClient(main.app, headers=SAME_ORIGIN) as client:
        events = _drain_stream(client, _mixed_pool_lines())
    rows = [e for e in events if e["type"] == "row"]
    assert sorted(r["idx"] for r in rows) == list(range(251))
    assert events[-1]["type"] == "done"
    assert "error" not in events[-1]


def test_stream_key_rows_shutdown_error_falls_back(monkeypatch):
    from ipdb import _registry
    _registry.load_db()
    fake = _AlwaysShutdown()
    monkeypatch.setattr(bp, "get_pool", lambda: None)
    monkeypatch.setattr(bp, "get_key_pool", lambda: fake)
    lines = ["key-%d.example" % i for i in range(201)]
    with TestClient(main.app, headers=SAME_ORIGIN) as client:
        events = _drain_stream(client, lines)
    rows = [e for e in events if e["type"] == "row"]
    assert sorted(r["idx"] for r in rows) == list(range(201))
    assert all(r["result"].get("key_type") for r in rows)
    assert events[-1]["type"] == "done"
    assert "error" not in events[-1]
    assert fake.calls == 1   # 退回后不再往旧池送


class _ShutdownAfterFirstChunk:
    """第一次 submit 真算返回,第二次 submit 抛真关池异常
    (流到一半才坏,仿 test_stream_pool_broken_mid_wait_no_duplicate_idx;
    251 行分两片,恰好第二片才触发)。"""

    def __init__(self):
        self.calls = 0
        self._exc = _real_shutdown_error()

    def submit(self, fn, *a, **kw):
        self.calls += 1
        if self.calls == 1:
            fut = Future()
            fut.set_result(fn(*a, **kw))
            return fut
        raise self._exc

    def shutdown(self, wait=False):
        pass   # lifespan 停机会关它(TestClient 退出);no-op 即可


def test_stream_ip_rows_shutdown_mid_stream_falls_back(monkeypatch):
    """流到一半才坏:第一片经池真算发完,第二片 submit 抛关池异常 →
    退路补查;行号全集、不重复、以无 error 的 done 收尾。"""
    from ipdb import _registry
    _registry.load_db()
    fake = _ShutdownAfterFirstChunk()
    monkeypatch.setattr(bp, "get_pool", lambda: fake)
    monkeypatch.setattr(bp, "get_key_pool", lambda: None)
    with TestClient(main.app, headers=SAME_ORIGIN) as client:
        events = _drain_stream(client, _mixed_pool_lines())
    assert fake.calls == 2   # 第一片走池,第二片 submit 才坏
    rows = [e for e in events if e["type"] == "row"]
    idx_values = [r["idx"] for r in rows]
    assert len(set(idx_values)) == 251
    assert sorted(idx_values) == list(range(251))
    assert events[-1]["type"] == "done"
    assert "error" not in events[-1]


# ── 27:lifespan 换过池后停机,关的是当前(新)池 ──

def test_lifespan_shutdown_closes_recycled_pool(monkeypatch):
    """lifespan 内换池,退出后新池被 shutdown(停机现读 get_pool(),
    不再拿启动时的局部变量)。"""
    monkeypatch.setattr(bp, "detect_host", lambda: (4, 4096))
    from concurrent.futures import ProcessPoolExecutor

    class _RecPool(ProcessPoolExecutor):
        """记 shutdown(wait=...) 调用的真进程池(每实例一份记录)。"""

        def __init__(self, *a, **kw):
            self.shutdown_calls = []
            super().__init__(*a, **kw)

        def shutdown(self, wait=False, *a, **kw):
            self.shutdown_calls.append(wait)
            super().shutdown(wait=wait, *a, **kw)

    monkeypatch.setattr(bp, "ProcessPoolExecutor", _RecPool)
    import asyncio
    from fastapi import FastAPI

    app = FastAPI(lifespan=startup.lifespan)

    async def run():
        async with startup.lifespan(app):
            old = bp.get_pool()
            result = bp.recycle_pools()
            assert result["rebuilt"] is True
            # recycle 关了旧池(wait=False 一次),没关新池。
            assert old.shutdown_calls == [False]
            new = bp.get_pool()
            assert new is not None and new is not old
            assert new.shutdown_calls == []
        # 停机后:新池被关(wait=False)、指针清空。
        assert new.shutdown_calls == [False]
        assert bp.get_pool() is None

    asyncio.run(run())


# ── 28:真进程冒烟——换池后第一片从提交到返回的秒数 ──

def test_recycle_real_spawn_pool_first_slice(tiny_db, tmp_path, monkeypatch):
    """真 spawn 池:建池 → recycle_pools → 新池提交一片 → 结果对;
    perf_counter 量「换池后第一片从提交到返回」秒数,print 出来抄进
    工作日志。detect_host 钉 (16, 3900) → M=6 共享池(键行池不建)。"""
    from concurrent.futures import ProcessPoolExecutor
    import multiprocessing

    monkeypatch.setattr(bp, "detect_host", lambda: (16, 3900))
    ctx = multiprocessing.get_context("spawn")

    def _real_build(cpu, ram, env):
        pool = ProcessPoolExecutor(max_workers=6, initializer=bp._init_worker,
                                   mp_context=ctx)
        return bp.PoolSet(pool=pool, key_pool=None,
                          key_reason="shared pool in use",
                          n=2, m=6, layout_source="auto")

    monkeypatch.setattr(bp, "build_pools", _real_build)
    initial = bp.build_pools(16, 3900, os.environ)
    bp.set_pool(initial.pool)
    bp.set_key_pool(initial.key_pool)
    try:
        t_recycle0 = time.perf_counter()
        result = bp.recycle_pools()
        t_recycle = time.perf_counter() - t_recycle0
        assert result["rebuilt"] is True
        new_pool = bp.get_pool()
        assert new_pool is not None and new_pool is not initial.pool
        ips = ["8.8.8.%d" % (i % 256) for i in range(200)]
        t0 = time.perf_counter()
        dicts = new_pool.submit(bp._work_chunk, ips, None).result()
        first_slice_s = time.perf_counter() - t0
        print(f"recycle_pools took {t_recycle:.3f}s; "
              f"first slice after recycle: {first_slice_s:.3f}s")
        assert len(dicts) == 200
        assert all(isinstance(d, dict) and "ip" in d for d in dicts)
    finally:
        p = bp.get_pool()
        if p is not None:
            p.shutdown(wait=False)
        bp.set_pool(None)
        bp.set_key_pool(None)
    assert first_slice_s < 60   # 换池后第一片必须能回来
