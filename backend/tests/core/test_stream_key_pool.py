"""#1197:键行批走进程池的测试。

用假池(fake executor)钉住「有池时键行片确实交给池子」(第 1 步用例 1,
master 上期望红),并钉住「走池与走线程对外响应逐字节相同」(用例 2)。
第 4 步的 a–e(get_key_pool / 开关)也放本文件。"""
import asyncio
import json
from concurrent.futures import ThreadPoolExecutor

import pytest
from fastapi.testclient import TestClient

from conftest import SAME_ORIGIN
import main
import ipdb._batch_pool as bp


@pytest.fixture(autouse=True)
def _tiny_db(tiny_db):
    """同 test_stream_pool.py:tmp 最小库打开查询门,不碰真 data/。"""


@pytest.fixture(autouse=True)
def _hermetic_gate(monkeypatch):
    monkeypatch.setattr(main._cold_gate, "coverage_building", lambda: False)


def _mixed_pool_lines():
    """同 test_stream_pool.py:249 IP + evil.example + 9.9.9.9 = 251 行
    > INLINE_THRESHOLD(200)→ 池化路径;键行占 249 号。"""
    return (["203.0.113.%d" % i for i in range(249)]
            + ["evil.example", "9.9.9.9"])


class _RecordingPool:
    """假池:记下每次 submit 的函数名,转交真线程池执行——结果与线程路
    相同,可拿来做逐字节对照。"""

    def __init__(self):
        self.submitted = []
        self._ex = ThreadPoolExecutor(max_workers=1)

    def submit(self, fn, *a, **kw):
        self.submitted.append(fn.__name__)
        return self._ex.submit(fn, *a, **kw)

    def shutdown(self, wait=False):
        self._ex.shutdown(wait=wait)


def _drain_stream(client, lines):
    r = client.post("/api/query/stream", json={"ips": lines})
    assert r.status_code == 200
    return [json.loads(line) for line in r.text.splitlines() if line]


def test_key_rows_go_to_pool(monkeypatch):
    """有池时,键行片确实交给了池子(提交的函数里有 _lookup_key_chunk)。"""
    from ipdb import _registry
    _registry.load_db()
    fake = _RecordingPool()
    monkeypatch.setattr(bp, "get_pool", lambda: fake)
    with TestClient(main.app, headers=SAME_ORIGIN) as client:
        events = _drain_stream(client, _mixed_pool_lines())
    assert "_lookup_key_chunk" in fake.submitted
    rows = [e for e in events if e["type"] == "row"]
    assert sorted(r["idx"] for r in rows) == list(range(251))
    assert events[-1]["type"] == "done"
    assert "error" not in events[-1]
    fake.shutdown()


def test_key_rows_pool_path_byte_identical_to_threads(monkeypatch):
    """同一份输入:假池路与无池线程路的响应逐字节相同(对外一个字节不变)。
    master 上今天两条路最后都走线程,期望绿;改动后靠它钉字节不变。
    直接调 _stream_lookup(不经 TestClient):真 lifespan 会按本机形态真建
    进程池、起刷新调度线程,字节对照会被完成序/后台状态噪声打破;直接调
    不计私名 patch 基线(test_stream_pool._drain_lookup 先例)。"""
    from ipdb import _registry
    from ipdb._cidr import expand_inputs
    import ipdb._stream as stream_mod
    _registry.load_db()
    lines = _mixed_pool_lines()
    monkeypatch.setattr(bp, "get_pool", lambda: None)
    monkeypatch.setattr(bp, "get_key_pool", lambda: None)

    async def _collect():
        exp = expand_inputs(lines)
        return b"".join([e async for e in stream_mod._stream_lookup(exp)])

    r_threads = asyncio.run(_collect())
    fake = _RecordingPool()
    monkeypatch.setattr(bp, "get_pool", lambda: fake)
    r_pool = asyncio.run(_collect())
    assert r_threads == r_pool
    assert b'"type":"done"' in r_pool
    fake.shutdown()


def test_key_rows_broken_pool_falls_back_to_threads(monkeypatch):
    """#1197 第 3 步:进程池运行中崩掉,本请求余下片退回线程,当前片
    线程重查一次——201 个纯键行(>200 才走池)+ 每次 submit 都抛
    BrokenProcessPool 的假池。行号齐全、每行有结果、done 无 error、
    假池只被调一次(退回后不再往里送)。"""
    from concurrent.futures.process import BrokenProcessPool
    from ipdb import _registry
    _registry.load_db()

    class _AlwaysBroken:
        def __init__(self):
            self.calls = 0

        def submit(self, fn, *a, **kw):
            self.calls += 1
            raise BrokenProcessPool("simulated worker death")

    fake = _AlwaysBroken()
    monkeypatch.setattr(bp, "get_pool", lambda: fake)
    lines = ["key-%d.example" % i for i in range(201)]
    with TestClient(main.app, headers=SAME_ORIGIN) as client:
        events = _drain_stream(client, lines)
    rows = [e for e in events if e["type"] == "row"]
    assert sorted(r["idx"] for r in rows) == list(range(201))
    assert all(r["result"].get("key_type") for r in rows)
    assert events[-1]["type"] == "done"
    assert "error" not in events[-1]
    assert fake.calls == 1


# ── #1197 第 4 步:2 核机的键行池 + IP_RADAR_KEY_ROWS_INLINE 开关 ──

def _run_lifespan(monkeypatch, cpu, ram):
    """进一次 lifespan(yield 后退出),返回门口/门口后的 (pool, key_pool)
    快照。detect_host / resolve_layout 由用例钉。startup 走真实暖路:
    tiny_db 的数据目录只有一个新鲜 ipinfo_lite,无 stale / 无需重建 /
    无键库缺口 → 不排任何后台批;update 对账在空目录上是无害 no-op。"""
    import asyncio
    from fastapi import FastAPI

    monkeypatch.setattr(bp, "detect_host", lambda: (cpu, ram))
    monkeypatch.setattr(bp, "resolve_layout", lambda cpu_, ram_, env: (1, 1))
    app = FastAPI(lifespan=main.lifespan)

    async def run():
        snaps = []
        async with main.lifespan(app):
            snaps.append((bp.get_pool(), bp.get_key_pool()))
        snaps.append((bp.get_pool(), bp.get_key_pool()))
        return snaps

    return asyncio.run(run())


def test_lifespan_two_core_builds_key_pool(monkeypatch):
    """a:2 核(演示站形态,M=1 无共享池)→ get_key_pool() 非 None、
    get_pool() 是 None;退出 lifespan 后两者都清。master 上期望红。"""
    snaps = _run_lifespan(monkeypatch, 2, 2000)
    inside, outside = snaps
    assert inside == (None, object()) or inside[1] is not None
    assert inside[0] is None
    assert inside[1] is not None
    assert outside == (None, None)


def test_lifespan_key_pool_switch_off(monkeypatch):
    """b:开关 IP_RADAR_KEY_ROWS_INLINE=1 → 不建键行池。"""
    monkeypatch.setenv("IP_RADAR_KEY_ROWS_INLINE", "1")
    snaps = _run_lifespan(monkeypatch, 2, 2000)
    inside, outside = snaps
    assert inside == (None, None)
    assert outside == (None, None)


def test_lifespan_single_cpu_no_key_pool(monkeypatch):
    """c:1 核 → 两个池都是 None。"""
    snaps = _run_lifespan(monkeypatch, 1, 2000)
    inside, outside = snaps
    assert inside == (None, None)
    assert outside == (None, None)


def test_key_pool_alone_drives_key_rows(monkeypatch):
    """d:get_pool None、get_key_pool 假池 → 键行交键行池(记录里有
    _lookup_key_chunk、没有 _work_chunk),响应与两池都 None 时逐字节相同。
    同字节对照两测:直接调 _stream_lookup,躲开真 lifespan 的环境噪声。"""
    from ipdb import _registry
    from ipdb._cidr import expand_inputs
    import ipdb._stream as stream_mod
    _registry.load_db()
    lines = _mixed_pool_lines()
    monkeypatch.setattr(bp, "get_pool", lambda: None)
    monkeypatch.setattr(bp, "get_key_pool", lambda: None)

    async def _collect():
        exp = expand_inputs(lines)
        return b"".join([e async for e in stream_mod._stream_lookup(exp)])

    r_none = asyncio.run(_collect())
    fake = _RecordingPool()
    monkeypatch.setattr(bp, "get_key_pool", lambda: fake)
    r_key = asyncio.run(_collect())
    assert "_lookup_key_chunk" in fake.submitted
    assert "_work_chunk" not in fake.submitted
    assert r_none == r_key
    fake.shutdown()


def test_small_key_batch_stays_inline(monkeypatch):
    """e:150 行纯键行批(≤200)→ 两个假池都不被碰,记录为空。"""
    from ipdb import _registry
    _registry.load_db()
    fake_ip = _RecordingPool()
    fake_key = _RecordingPool()
    monkeypatch.setattr(bp, "get_pool", lambda: fake_ip)
    monkeypatch.setattr(bp, "get_key_pool", lambda: fake_key)
    lines = ["key-%d.example" % i for i in range(150)]
    with TestClient(main.app, headers=SAME_ORIGIN) as client:
        events = _drain_stream(client, lines)
    assert fake_ip.submitted == []
    assert fake_key.submitted == []
    assert events[-1]["type"] == "done"
    fake_ip.shutdown()
    fake_key.shutdown()
