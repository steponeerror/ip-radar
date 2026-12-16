"""Stream batch endpoints fan out across the pool while keeping per-chunk
progress NDJSON events."""
import asyncio
import json
import logging
from concurrent.futures import Future
from concurrent.futures.process import BrokenProcessPool

import pytest
from fastapi.testclient import TestClient

from conftest import SAME_ORIGIN
import main
import ipdb._batch_pool as bp
import ipdb._stream as stream_mod


@pytest.fixture(autouse=True)
def _tiny_db(tiny_db):
    """CI 逐文件跑序里 test_scheduler 先 import main 触发冷启动线程
    往 backend/data 写入部分源文件—— _is_cold_start() 随之翻 False 但
    LMDB 未建完， stream 测试拿到 warming 503（时序 flake，见 8/23
    master run 32612923036）。tmp 最小库打开查询门， 不碰真 data/。"""


@pytest.fixture(autouse=True)
def _no_background_startup(monkeypatch):
    """#606 十写者显式化(取证 data_writes.md 真数据抽查):本文件用例
    `with TestClient(...)` 跑真 lifespan,真 _startup 会把 stale 源排在单例
    manager 上 —— worker 在用例结束后台续跑,连真 binarydefense LMDB 都
    重建过(registry_snapshot_restore 卸载时装回 import 期真路径源表,
    后台线程此刻拿的是真路径源)。本文件只测流式扇出,打桩掊掉
    重建/下载车道。"""
    monkeypatch.setattr(main, "_startup", lambda: None)


@pytest.fixture(autouse=True)
def _hermetic_gate(monkeypatch):
    """密闭积分门:_coverage_building 走真 manager/registry — 全量套件里
    早期 lifespan 测试会往单例 manager 塞真实重建任务,而测试环境重复
    load_db 使个别源报告 unloaded(生产单进程单载无此态),二者相遇会
    误扣门。本文件只测流式扇出,不测门。"""
    monkeypatch.setattr(main._cold_gate, "coverage_building", lambda: False)


def _drain_stream(client, ips):
    r = client.post("/api/query/stream", json={"ips": ips})
    assert r.status_code == 200
    events = [json.loads(line) for line in r.text.splitlines() if line]
    return events


def _drain_lookup(agen):
    """直接消费 _stream_lookup 生成器(修批 P2-1 出错收尾用例;直接调
    不计私名 patch 基线)。事件是 orjson 字节行,现解成 dict。"""
    async def _run():
        return [json.loads(e) async for e in agen]
    return asyncio.run(_run())


def _mixed_pool_lines():
    """修批 P1-1 池化混合批:249 IP + 键行 + 1 IP = 251 项 >
    INLINE_THRESHOLD(200)→ 池化路径;键行占 249 号,末尾 IP 占 250 号。"""
    return (["203.0.113.%d" % i for i in range(249)]
            + ["evil.example", "9.9.9.9"])


def test_stream_pool_submit_fallback_with_key_rows_idx_complete(monkeypatch):
    """修批 P1-1:提交期回退 + 键行——回退补发的 IP 行用各自输入行号,
    251 个 row 事件的 idx 恰为 0..250 不重不漏(键行占 249)。"""
    from ipdb import _registry
    _registry.load_db()
    import ipdb._batch_pool as bp

    class _Boom:
        def submit(self, fn, *a, **kw):
            raise BrokenProcessPool("simulated submit break")

    monkeypatch.setattr(bp, "get_pool", lambda: _Boom())
    with TestClient(main.app, headers=SAME_ORIGIN) as client:
        events = _drain_stream(client, _mixed_pool_lines())
    rows = [e for e in events if e["type"] == "row"]
    idxs = [r["idx"] for r in rows]
    assert len(rows) == 251
    assert sorted(idxs) == list(range(251))
    assert events[-1]["type"] == "done"


def test_stream_pool_wait_fallback_with_key_rows_idx_complete(monkeypatch):
    """修批 P1-1:等待期回退 + 键行——un_emitted 补发块带各自行号,
    251 个 row 事件的 idx 恰为 0..250 不重不漏。"""
    import time
    import threading
    from ipdb import _registry
    _registry.load_db()
    import ipdb._batch_pool as bp

    class _BreakAfterFirstChunk:
        def __init__(self):
            self.count = 0
        def submit(self, fn, *a, **kw):
            self.count += 1
            if self.count == 1:
                fut = Future(); fut.set_result(fn(*a, **kw)); return fut
            fut = Future()
            def _break_after_delay():
                time.sleep(0.05)
                fut.set_exception(BrokenProcessPool("simulated worker death"))
            threading.Thread(target=_break_after_delay, daemon=True).start()
            return fut

    monkeypatch.setattr(bp, "get_pool", lambda: _BreakAfterFirstChunk())
    with TestClient(main.app, headers=SAME_ORIGIN) as client:
        events = _drain_stream(client, _mixed_pool_lines())
    rows = [e for e in events if e["type"] == "row"]
    idxs = [r["idx"] for r in rows]
    assert len(rows) == 251
    assert sorted(idxs) == list(range(251))
    assert events[-1]["type"] == "done"


# ── 修批 P2-1:四个出错收尾的 done 都带 recognized(直接调
# _stream_lookup,假展开/假池,不碰私名)─────────────────

class _ErrorDoneExpansion:
    """假展开:只带 _stream_lookup 读的属性面。iter_script 是每次
    __iter__() 依次取用的行为(真 LazyExpansion 每次 iter 新建生成器);
    抛错行为 = 抛出该异常类,普通值 = 当作可迭代返回。"""
    total = 0
    invalid = 0
    ipv6 = 0
    recognized = 1

    def __init__(self, total, iter_script):
        self.total = total
        self._script = list(iter_script)
        self._calls = 0

    def __iter__(self):
        behavior = self._script[min(self._calls, len(self._script) - 1)]
        self._calls += 1
        if isinstance(behavior, type) and issubclass(behavior, BaseException):
            # 异常从首次 next() 抛(照真展开:__iter__ 只建生成器不抛),
            # 否则逃出 _stream_lookup 提交段的 try。
            def _gen():
                raise behavior("fake expansion blew up")
                yield  # 不可达,使 _gen 为生成器函数
            return _gen()
        return iter(behavior)


def test_inline_error_done_carries_recognized(caplog):
    """inline 出错收尾(_stream.py inline except):done 带 recognized。
    #1187 修批 P1-2:internal 发射点补的结构化日志行(caplog 钉住——
    ops 健康轮 grep code":"internal 计数,行里 route 也要带上)。"""
    import ipdb._stream as stream_mod
    exp = _ErrorDoneExpansion(2, [RuntimeError])   # total ≤ 200 → inline
    with caplog.at_level(logging.ERROR, logger="ipdb._stream"):
        events = _drain_lookup(
            stream_mod._stream_lookup(exp, None, route="/api/query/stream"))
    done = events[-1]
    assert done["type"] == "done"
    assert done["recognized"] == 1
    assert done["error"] == "fake expansion blew up"
    assert done["code"] == "internal"
    internal_logs = [r for r in caplog.records
                     if 'code":"internal' in r.getMessage()]
    assert len(internal_logs) == 1
    assert '"route": "/api/query/stream"' in internal_logs[0].getMessage()


def test_submit_fallback_error_done_carries_recognized(monkeypatch):
    """提交期回退再炸(_stream.py submit-fallback except):done 带
    recognized。第一次 iter 抛 BPP(进提交期回退),回退里第二次 iter
    抛 RuntimeError → 出错收尾。"""
    import ipdb._batch_pool as bp
    import ipdb._stream as stream_mod

    class _Boom:
        def submit(self, fn, *a, **kw):
            raise BrokenProcessPool("simulated submit break")

    monkeypatch.setattr(bp, "get_pool", lambda: _Boom())
    exp = _ErrorDoneExpansion(250, [BrokenProcessPool, RuntimeError])
    events = _drain_lookup(stream_mod._stream_lookup(exp, None))
    done = events[-1]
    assert done["type"] == "done"
    assert done["recognized"] == 1
    assert done["error"] == "fake expansion blew up"
    assert done["code"] == "internal"


def test_wait_fallback_error_done_carries_recognized(monkeypatch):
    """等待期回退再炸(_stream.py wait-fallback except):done 带
    recognized。池 future 全抛 BPP → 回退内联重查;回退重查的行里
    混入 __hash__ 即炸的毒 IP(真 _work_chunk 去重时触发),不再 patch
    私名。"""
    import ipdb._batch_pool as bp
    import ipdb._stream as stream_mod

    class _PoisonIP(str):
        def __hash__(self):
            raise RuntimeError("fallback blew up")

    class _BreakPool:
        def submit(self, fn, *a, **kw):
            fut = Future()
            fut.set_exception(BrokenProcessPool("simulated worker death"))
            return fut

    monkeypatch.setattr(bp, "get_pool", lambda: _BreakPool())
    first = ([(i, "203.0.113.%d" % (i % 256)) for i in range(249)]
             + [(249, _PoisonIP("10.9.9.9"))])
    exp = _ErrorDoneExpansion(250, [first])
    events = _drain_lookup(stream_mod._stream_lookup(exp, None))
    done = events[-1]
    assert done["type"] == "done"
    assert done["recognized"] == 1
    assert done["error"] == "fallback blew up"
    assert done["code"] == "internal"


def test_wait_non_bpp_error_done_carries_recognized(monkeypatch):
    """等待循环非 BPP 异常收尾(_stream.py wait except Exception):
    done 带 recognized。"""
    import ipdb._batch_pool as bp
    import ipdb._stream as stream_mod

    class _BoomRuntime:
        def submit(self, fn, *a, **kw):
            fut = Future()
            fut.set_exception(RuntimeError("simulated worker crash"))
            return fut

    monkeypatch.setattr(bp, "get_pool", lambda: _BoomRuntime())
    first = [(i, "203.0.113.%d" % (i % 256)) for i in range(250)]
    exp = _ErrorDoneExpansion(250, [first])
    events = _drain_lookup(stream_mod._stream_lookup(exp, None))
    done = events[-1]
    assert done["type"] == "done"
    assert done["recognized"] == 1
    assert done["error"] == "simulated worker crash"
    assert done["code"] == "internal"


def test_stream_done_error_carries_code(monkeypatch):
    """follow-up:done-error 终态在裸 error 字符串之外携带语义 code(向后兼容)。"""
    async def _boom(expansion, total, allowed=None):
        yield b'{"type":"progress","done":0,"total":1}\n'
        raise RuntimeError("kaboom")

    monkeypatch.setattr(stream_mod, "_emit_chunks", _boom)
    with TestClient(main.app, headers=SAME_ORIGIN) as client:
        events = _drain_stream(client, ["8.8.8.8"])
    done = events[-1]
    assert done["type"] == "done"
    assert "kaboom" in done["error"]
    assert done["code"] == "internal"


def test_stream_events_shape_and_results_order():
    """v2: start → progress(0) → row×N/progress → done (inline path)."""
    with TestClient(main.app, headers=SAME_ORIGIN) as client:
        events = _drain_stream(client, ["8.8.8.8", "1.1.1.1", "9.9.9.9"])
    types = [e["type"] for e in events]
    assert types[0] == "start"
    assert types[-1] == "done"
    assert "complete" not in types
    rows = [e for e in events if e["type"] == "row"]
    assert len(rows) == 3
    assert [r["idx"] for r in rows] == [0, 1, 2]
    assert [r["result"]["ip"] for r in rows] == ["8.8.8.8", "1.1.1.1", "9.9.9.9"]
    start = events[0]
    assert start["total"] == 3
    # progress(0) 破冰: start 后紧跟 progress, 首个 done=0
    assert events[1]["type"] in ("progress", "row")
    first_prog = next(e for e in events if e["type"] == "progress")
    assert first_prog["done"] == 0


def test_stream_inline_chunks_streaming(monkeypatch):
    """无池(pool=None)下 300 IP 走流式 inline: progress(0) 破冰 + 行片间吐出。"""
    import ipdb._batch_pool as bp
    from ipdb import _registry
    _registry.load_db()
    monkeypatch.setattr(bp, "get_pool", lambda: None)  # M=1 无池场景

    # TEST-NET-3 + TEST-NET-2 (均为保留段, 不与真实源撞); 300 个合法 IP
    # (203.0.113.0/24 仅 256 个, 故补 100 个 198.51.100.x)
    ips = (["203.0.113.%d" % i for i in range(200)]
           + ["198.51.100.%d" % i for i in range(100)])
    with TestClient(main.app, headers=SAME_ORIGIN) as client:
        events = _drain_stream(client, ips)
    types = [e["type"] for e in events]
    assert types[0] == "start"
    assert types[-1] == "done"
    # progress(0) 破冰: start 后首个非 start 事件应为 progress(done=0)
    assert events[1]["type"] == "progress"
    assert events[1]["done"] == 0
    assert events[1]["total"] == 300
    # 至少 2 个 progress 且 done 单调、终值 300
    progs = [e["done"] for e in events if e["type"] == "progress"]
    assert len(progs) >= 2
    assert progs == sorted(progs)
    assert progs[-1] == 300
    # 行: idx 完整覆盖 0..299, 无重复无缺漏
    rows = [e for e in events if e["type"] == "row"]
    idxs = [r["idx"] for r in rows]
    assert set(idxs) == set(range(300))
    assert len(idxs) == 300


def test_stream_total_zero_no_progress():
    with TestClient(main.app, headers=SAME_ORIGIN) as client:
        events = _drain_stream(client, ["invalid-line-zzz"])
    types = [e["type"] for e in events]
    assert types == ["start", "done"]  # 无 progress(0,0)
    assert events[0]["total"] == 0


def test_stream_progress_done_is_monotonic_and_ends_at_total():
    with TestClient(main.app, headers=SAME_ORIGIN) as client:
        events = _drain_stream(client, ["8.8.8.8"] * 250)  # > INLINE_THRESHOLD
    progress = [e["done"] for e in events if e["type"] == "progress"]
    assert progress == sorted(progress)
    assert progress[-1] == 250


def test_stream_pool_broken_mid_wait_no_duplicate_idx(monkeypatch):
    import time
    import threading
    from concurrent.futures import Future
    from ipdb import _registry
    _registry.load_db()
    import ipdb._batch_pool as bp

    ips = ["10.0.0.%d" % i for i in range(250)]

    class _BreakAfterFirstChunk:
        def __init__(self):
            self.count = 0
        def submit(self, fn, *a, **kw):
            self.count += 1
            if self.count == 1:
                fut = Future(); fut.set_result(fn(*a, **kw)); return fut
            fut = Future()
            def _break_after_delay():
                time.sleep(0.05)
                fut.set_exception(BrokenProcessPool("simulated worker death"))
            threading.Thread(target=_break_after_delay, daemon=True).start()
            return fut

    monkeypatch.setattr(bp, "get_pool", lambda: _BreakAfterFirstChunk())
    # 兜底现在直接调 _work_chunk, 不是 fan_out_lookup
    monkeypatch.setattr(bp, "_work_chunk",
                        lambda ips_arg, allowed=None: bp._dedup_lookup(ips_arg, allowed))

    with TestClient(main.app, headers=SAME_ORIGIN) as client:
        events = _drain_stream(client, ips)

    types = [e["type"] for e in events]
    assert "complete" not in types
    assert types[-1] == "done"
    rows = [e for e in events if e["type"] == "row"]
    assert len(rows) == 250
    idx_values = [r["idx"] for r in rows]
    assert len(set(idx_values)) == 250
    assert set(idx_values) == set(range(250))


def test_stream_pool_broken_submit_phase(monkeypatch):
    """提交期 BrokenProcessPool: 兜底走 _emit_chunks, 事件序仍 start→done。"""
    from ipdb import _registry
    _registry.load_db()
    import ipdb._batch_pool as bp

    class _Boom:
        def submit(self, fn, *a, **kw):
            raise BrokenProcessPool("simulated submit break")

    monkeypatch.setattr(bp, "get_pool", lambda: _Boom())
    ips = ["203.0.113.%d" % i for i in range(250)]  # > INLINE_THRESHOLD → pooled 提交路径
    with TestClient(main.app, headers=SAME_ORIGIN) as client:
        events = _drain_stream(client, ips)
    types = [e["type"] for e in events]
    assert types[0] == "start"
    assert types[-1] == "done"
    rows = [e for e in events if e["type"] == "row"]
    assert len(rows) == 250
    assert set(r["idx"] for r in rows) == set(range(250))
    assert "error" not in events[-1]  # 正常完成无 error


def test_stream_pool_wait_non_bpp_error_done(monkeypatch):
    """等待循环非 BPP 异常: done 带 error 终态, 不静默截断。"""
    from concurrent.futures import Future
    from ipdb import _registry
    _registry.load_db()
    import ipdb._batch_pool as bp

    class _BoomRuntime:
        def submit(self, fn, *a, **kw):
            fut = Future()
            fut.set_exception(RuntimeError("simulated worker crash"))
            return fut

    monkeypatch.setattr(bp, "get_pool", lambda: _BoomRuntime())
    ips = ["203.0.113.%d" % i for i in range(250)]
    with TestClient(main.app, headers=SAME_ORIGIN) as client:
        events = _drain_stream(client, ips)
    assert events[-1]["type"] == "done"
    assert events[-1].get("error") == "simulated worker crash"

def test_stream_pool_error_empty_message_falls_back_to_type_name(monkeypatch):
    """无消息异常(str(e)==""): done.error 兜底为类型名,
    非空字符串不再绕过前端 `if (r.error)` 真值检查(静默截断回归)。"""
    from concurrent.futures import Future
    from ipdb import _registry
    _registry.load_db()
    import ipdb._batch_pool as bp

    class _BoomSilent:
        def submit(self, fn, *a, **kw):
            fut = Future()
            fut.set_exception(RuntimeError())   # str(e) == ""
            return fut

    monkeypatch.setattr(bp, "get_pool", lambda: _BoomSilent())
    ips = ["203.0.113.%d" % i for i in range(250)]
    with TestClient(main.app, headers=SAME_ORIGIN) as client:
        events = _drain_stream(client, ips)
    assert events[-1]["type"] == "done"
    assert events[-1].get("error") == "RuntimeError"
