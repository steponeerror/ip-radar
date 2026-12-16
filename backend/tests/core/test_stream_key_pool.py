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
def _no_background_startup(monkeypatch):
    """#1226:同 test_stream_pool.py 的同名夹具。本文件 `with TestClient(...)`
    与 _run_lifespan 都跑真 lifespan,真 _startup 会把 stale 源排到单例
    manager 上 —— daemon worker(_tasks.py:401)在用例结束后台续跑,后续
    用例的 tracemalloc 窗口被它的重建分配污染(test_strkeys 的堆峰值门
    实测 66.4 MiB ≫ 24 MiB 预算;CI 49802550898/49802938416 两次红
    61.5/97.8 MiB 即此机制,#1197 新增本文件却漏抄了这只夹具)。
    建池逻辑在 lifespan 里不依赖 _startup,打桩不影响本文件断言。"""
    monkeypatch.setattr(main, "_startup", lambda: None)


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
    """同一份输入:假池路与无池线程路的对外事件内容相同——start/row/done
    逐字节一致(对照除 progress 外的事件排序后比对;池化路径片完成序与
    progress{done} 计数本就随调度走,行自带 idx 前端重排)。master 上
    今天两条路最后都走线程,期望绿;改动后靠它钉行结果不变。
    直接调 _stream_lookup(不经 TestClient):真 lifespan 会按本机形态真建
    进程池、起刷新调度线程,对照会被完成序/后台状态噪声打破;直接调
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
        buf = b"".join([e async for e in stream_mod._stream_lookup(exp)])
        # 两条路的差异只有调度与进度口径,本就允许:①片完成序(池化路径
        # 小片先算完先发,行自带 idx,前端重排);②progress{done} 的计数
        # 随片完成时机走,线程路与池路的 done 值不同步。对照不变量 =
        # 除 progress 外的事件(start/row/done)多重集逐字节相同。
        return sorted(l for l in buf.splitlines()
                      if b'"type":"progress"' not in l)

    r_threads = asyncio.run(_collect())
    fake = _RecordingPool()
    monkeypatch.setattr(bp, "get_pool", lambda: fake)
    r_pool = asyncio.run(_collect())
    assert r_threads == r_pool
    assert any(b'"type":"done"' in l for l in r_pool)
    fake.shutdown()


def test_key_rows_pool_generic_error_falls_back_to_threads(monkeypatch):
    """#1197 修批 P2-2:进程池路出的任何异常(不止 BrokenProcessPool——
    结果在子进程打包失败等)都先用线程重查当前片,余下片走线程;重查
    仍失败才 done-error。假池 submit 抛 RuntimeError(非 BPP):行号齐、
    done 无 error、假池只被调一次(退回后余下片不再送坏池)。"""
    from ipdb import _registry
    _registry.load_db()

    class _AlwaysFailing:
        def __init__(self):
            self.calls = 0

        def submit(self, fn, *a, **kw):
            self.calls += 1
            raise RuntimeError("simulated non-BPP pool failure")

    fake = _AlwaysFailing()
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


def test_key_rows_pool_generic_error_warning_carries_reason(caplog, monkeypatch):
    """#1197 复核 P2-1:退线程的 warning 要带异常类型与消息(RuntimeError
    与其文本),看日志的人才能分清崩池与非崩池——只有行数分不出来。"""
    import logging as _logging
    from ipdb import _registry
    _registry.load_db()

    class _AlwaysFailing:
        def submit(self, fn, *a, **kw):
            raise RuntimeError("simulated non-BPP pool failure")

    fake = _AlwaysFailing()
    monkeypatch.setattr(bp, "get_pool", lambda: fake)
    lines = ["key-%d.example" % i for i in range(201)]
    with caplog.at_level(_logging.WARNING, logger="ipdb._stream"):
        with TestClient(main.app, headers=SAME_ORIGIN) as client:
            events = _drain_stream(client, lines)
    recs = [r for r in caplog.records
            if "key rows pool broke mid-batch" in r.getMessage()]
    assert recs, "warning not emitted"
    text = recs[0].getMessage()
    assert "RuntimeError" in text
    assert "simulated non-BPP pool failure" in text
    assert events[-1]["type"] == "done"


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
    快照。detect_host / resolve_layout 由用例钉。_startup 已被 autouse
    夹具 _no_background_startup 打桩(#1226):不排任何后台重建批,
    建池段(lifespan 在 _startup 之后的代码)照常走。"""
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
    _lookup_key_chunk、没有 _work_chunk),对外事件与两池都 None 时相同
    (同上:除 progress 外逐字节,排序后比对)。直接调 _stream_lookup,
    躲开真 lifespan 的环境噪声。"""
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


# ── #1197 第 5 步:真 spawn 进程池冒烟——键行真是子进程查出来的 ──

def test_real_spawn_pool_key_rows_end_to_end(tiny_db, tmp_path, monkeypatch):
    """真 spawn 池(1 worker,_init_worker 初始化)查 201 个键行:主进程
    注册表只有 tiny_db 的 ipinfo_lite(无线键库),线程路查键必空;子进程
    靠 IP_RADAR_DATA_DIR 环境继承,按 tmp 数据目录自己发现 tweetfeed.csv
    (空壳原始文件)+ 其键库(stage_keys+commit 建在同名源名下),查出来
    带 c2-server 分类。库内键逐行有分类、库外键 classifications 为空、
    done 无 error。把 get_pool 钉成 None(或设 IP_RADAR_KEY_ROWS_INLINE=1)
    同一输入必红——行结果全空。"""
    import multiprocessing
    from concurrent.futures import ProcessPoolExecutor

    from ipdb._cidr import expand_inputs
    from ipdb._evidence import Evidence
    from ipdb._sources.tweetfeed import TweetFeedSource
    from ipdb._strkeys import stage_keys
    import ipdb._stream as stream_mod

    # 键库建在内置带键源 tweetfeed 名下(子进程认识类名,不认识主进程
    # 装进去的假源);原始文件位置放空文件——stage_keys 只要求它存在,
    # 键行来自下面覆盖的实例属性 harvest_keys(公开名字,不进 patch 门)。
    src = TweetFeedSource(tmp_path)
    src._path.write_text("", encoding="utf-8")
    ev = Evidence(classification_type="c2-server", verdict="malicious",
                  reliability=0.8, confidence=90)
    in_store = (["in-%d.example" % i for i in range(80)]
                + ["https://phish-%d.example/payload" % i for i in range(60)])
    rows = [((k.lower() if not k.startswith("http") else k), ev)
            for k in in_store]
    src.harvest_keys = lambda: iter(rows)
    staged = stage_keys(src)
    assert staged is not None
    staged.commit()

    # 主进程注册表里实际在用的 tweetfeed 实例(发现自 tmp 数据目录,读的
    # 就是上面这份键库)——实例属性 has_keys 拍 False(公开名字,不进
    # patch 门;查询循环 getattr 判,_registry.py:1188):线程路查键必空。
    # 子进程的注册表是新进程自己发现的,类属性还是 True → 查出非空,
    # 非空即证明是子进程算的。用完删实例属性还原。
    from ipdb import _registry
    main_src = next(s for s in _registry.enabled_sources()
                    if s.name == "tweetfeed")
    main_src.has_keys = False

    missing = ["miss-%d.example" % i for i in range(61)]
    lines = in_store + missing          # 201 行 > INLINE_THRESHOLD(200)
    expected_type = ["domain"] * 80 + ["url"] * 60 + ["domain"] * 61

    ctx = multiprocessing.get_context("spawn")
    try:
        with ProcessPoolExecutor(max_workers=1, initializer=bp._init_worker,
                                 mp_context=ctx) as pool:
            monkeypatch.setattr(bp, "get_pool", lambda: pool)
            monkeypatch.setattr(bp, "get_key_pool", lambda: None)

            async def _collect():
                exp = expand_inputs(lines)
                return [e async for e in stream_mod._stream_lookup(exp)]

            events = [json.loads(e) for e in asyncio.run(_collect())]
    finally:
        del main_src.has_keys
    rows_out = {e["idx"]: e["result"] for e in events if e["type"] == "row"}
    assert sorted(rows_out) == list(range(201))
    for i, line in enumerate(lines):
        result = rows_out[i]
        assert result["key_type"] == expected_type[i]
        assert result["raw"] == line
        if i < 140:
            assert "c2-server" in result["classifications"], (i, result)
        else:
            assert result["classifications"] == {}, (i, result)
    assert events[-1]["type"] == "done"
    assert "error" not in events[-1]
