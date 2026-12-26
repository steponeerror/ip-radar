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
def _no_background_startup(no_background_startup):
    """#606 十写者显式化:本文件用例跑真 lifespan 会把重建批排上单例
    manager,worker 后台续跑(连真 binarydefense LMDB 都重建过)。
    打桩本体在 tests/conftest.py 的 no_background_startup(#1229 起
    两文件共用一处私名 patch,#557 计数闸基线不涨)。"""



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
    import threading
    from ipdb import _registry
    _registry.load_db()
    import ipdb._batch_pool as bp

    # 握手:崩池替身先报到再等放行。原 sleep(0.05) 怕错过的窗口 = 崩池要
    # 落在流已在收集期(首片已回、后续片挂起),不能抢在流前面;现在主
    # 线程看到 entered(替身武装、流在途)才放行,窗口不再靠猜余量。
    break_armed = threading.Event()
    break_release = threading.Event()

    class _BreakAfterFirstChunk:
        def __init__(self):
            self.count = 0
        def submit(self, fn, *a, **kw):
            self.count += 1
            if self.count == 1:
                fut = Future(); fut.set_result(fn(*a, **kw)); return fut
            fut = Future()
            def _break_after_delay():
                break_armed.set()
                fut.set_exception(BrokenProcessPool("simulated worker death"))
            threading.Thread(target=_break_after_delay, daemon=True).start()
            return fut

    monkeypatch.setattr(bp, "get_pool", lambda: _BreakAfterFirstChunk())
    out = []
    def _drain():
        with TestClient(main.app, headers=SAME_ORIGIN) as client:
            out.append(_drain_stream(client, _mixed_pool_lines()))
    drain_t = threading.Thread(target=_drain, daemon=True)
    drain_t.start()
    assert break_armed.wait(10), "崩池替身未武装(流未进入收集期)"
    break_release.set()
    drain_t.join(30)
    assert not drain_t.is_alive(), "流未在时限内收完"
    events = out[0]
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
    key_type_disabled = 0  # #1371:_stream 直读该属性(不再 getattr 兜底)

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


def test_pool_fallback_error_done_carries_recognized(monkeypatch):
    """崩池退路再炸(_stream.py 崩池退路 except,#1302 起提交/等待两期
    合一为 pool-fallback):done 带 recognized。池 submit 即抛 BPP(进
    退路),退路 inline 重查的行里混入 __hash__ 即炸的毒 IP(真
    _work_chunk 去重时触发,不 patch 私名)→ 出错收尾。"""
    import ipdb._batch_pool as bp
    import ipdb._stream as stream_mod

    class _PoisonIP(str):
        def __hash__(self):
            raise RuntimeError("fallback blew up")

    class _Boom:
        def submit(self, fn, *a, **kw):
            raise BrokenProcessPool("simulated submit break")

    monkeypatch.setattr(bp, "get_pool", lambda: _Boom())
    first = ([(i, "203.0.113.%d" % (i % 256)) for i in range(249)]
             + [(249, _PoisonIP("10.9.9.9"))])
    exp = _ErrorDoneExpansion(250, [first])
    events = _drain_lookup(stream_mod._stream_lookup(exp, None))
    done = events[-1]
    assert done["type"] == "done"
    assert done["recognized"] == 1
    assert done["error"] == "fallback blew up"
    assert done["code"] == "internal"


def test_wait_fallback_error_done_carries_recognized(monkeypatch):
    """等待期回退再炸(_stream.py 崩池退路 except,#1302 起两期合一为
    pool-fallback):done 带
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
    import threading
    from concurrent.futures import Future
    from ipdb import _registry
    _registry.load_db()
    import ipdb._batch_pool as bp

    ips = ["10.0.0.%d" % i for i in range(250)]

    # 握手:同上——替身先报到,主线程确认流在途才放行;原 0.05 秒是猜的
    # 「流已进入收集期」余量,现在由 entered 事件保证不错过。
    break_armed = threading.Event()
    break_release = threading.Event()

    class _BreakAfterFirstChunk:
        def __init__(self):
            self.count = 0
        def submit(self, fn, *a, **kw):
            self.count += 1
            if self.count == 1:
                fut = Future(); fut.set_result(fn(*a, **kw)); return fut
            fut = Future()
            def _break_after_delay():
                break_armed.set()
                fut.set_exception(BrokenProcessPool("simulated worker death"))
            threading.Thread(target=_break_after_delay, daemon=True).start()
            return fut

    monkeypatch.setattr(bp, "get_pool", lambda: _BreakAfterFirstChunk())
    # 兜底现在直接调 _work_chunk, 不是 fan_out_lookup
    monkeypatch.setattr(bp, "_work_chunk",
                        lambda ips_arg, allowed=None: bp._dedup_lookup(ips_arg, allowed))

    out = []
    def _drain():
        with TestClient(main.app, headers=SAME_ORIGIN) as client:
            out.append(_drain_stream(client, ips))
    drain_t = threading.Thread(target=_drain, daemon=True)
    drain_t.start()
    assert break_armed.wait(10), "崩池替身未武装(流未进入收集期)"
    break_release.set()
    drain_t.join(30)
    assert not drain_t.is_alive(), "流未在时限内收完"
    events = out[0]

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


def test_stream_pool_window_bounds_outstanding_submits(monkeypatch):
    """#1302 在途窗口:全程在飞片数 ≤ STREAM_WINDOW,且发完 K 片(row 事件
    已 yield)才提交第 K+1 片。假池 + 计数器(不 patch 私名,从公开名
    bp.get_pool 进;_drain_lookup 同款直接消费 _stream_lookup)。总片数 =
    K+2,现状全量预提交下在飞 == 总片数且第 K+1 次 submit 时零行已发——
    本用例在窗口化前的 master 上必红。"""
    K = bp.STREAM_WINDOW
    CHUNK = bp.CHUNK
    n_chunks = K + 2
    total = n_chunks * CHUNK

    counter = {"rows": 0}   # 消费侧已收到的 row 事件数

    class _WindowProbe:
        """假池:submit 记 (future, ips) 与当时已发行数,不真执行;
        resolve 由测试消费侧在收满一片后调用(链式驱动)。"""

        def __init__(self):
            self.outstanding = 0
            self.max_outstanding = 0
            self.rows_at_submit = []
            self.futs = []   # [(future, ips)],提交序

        def submit(self, fn, ips, allowed=None):
            self.rows_at_submit.append(counter["rows"])
            fut = Future()
            self.futs.append((fut, list(ips)))
            self.outstanding += 1
            self.max_outstanding = max(self.max_outstanding, self.outstanding)
            if len(self.futs) == 1:
                # 引子:第一片立刻算完,链条才能转起来
                fut.set_result([{"ip": ip} for ip in ips])
            return fut

        def resolve_next(self):
            while self.futs and self.futs[0][0].done():
                self.futs.pop(0)
                self.outstanding -= 1
            if self.futs:
                fut, ips = self.futs.pop(0)
                self.outstanding -= 1
                fut.set_result([{"ip": ip} for ip in ips])

    class _FakeExpansion:
        def __init__(self, total, pairs):
            self.total = total
            self.invalid = 0
            self.ipv6 = 0
            self.recognized = 0
            self.key_type_disabled = 0  # #1371:_stream 直读该属性
            self._pairs = pairs

        def __iter__(self):
            return iter(self._pairs)

    probe = _WindowProbe()
    monkeypatch.setattr(bp, "get_pool", lambda: probe)
    exp = _FakeExpansion(
        total, [(i, "203.0.113.%d" % (i % 256)) for i in range(total)])

    async def _run():
        gen = stream_mod._stream_lookup(exp, None)
        chunk_rows = {}
        resolved = set()
        events = []
        async for e in gen:
            evt = json.loads(e)
            events.append(evt)
            if evt["type"] == "row":
                counter["rows"] += 1
                ci = evt["idx"] // CHUNK
                chunk_rows.setdefault(ci, []).append(evt["idx"])
                if len(chunk_rows[ci]) == CHUNK and ci not in resolved:
                    resolved.add(ci)
                    probe.resolve_next()
        return events

    events = asyncio.run(_run())

    assert probe.max_outstanding <= K
    # 第 K+1 次 submit 前已有 row 事件发出(现状全量预提交下为 0 → 红)
    assert probe.rows_at_submit[K] > 0
    rows = [e for e in events if e["type"] == "row"]
    assert len(rows) == total
    assert sorted(r["idx"] for r in rows) == list(range(total))
    assert events[-1]["type"] == "done"
    assert "error" not in events[-1]


def test_stream_pool_wait_fallback_with_unsubmitted_tail_idx_complete(monkeypatch):
    """#1302 补:等待期崩池 + 迭代器还有未提交尾部(窗口化新增形态)——
    未发的在飞片与未提交的尾部全部 inline 补查,2800 行(14 片)idx
    0..2799 不重不漏;旧提交期退路已不存在,崩池统一走未发片补查。"""
    import threading
    from ipdb import _registry
    _registry.load_db()

    # 握手:同上——替身先报到,主线程确认流在途才放行;原 0.05 秒是猜的
    # 「流已进入收集期」余量,现在由 entered 事件保证不错过。
    break_armed = threading.Event()
    break_release = threading.Event()

    class _BreakAfterFirstChunk:
        def __init__(self):
            self.count = 0
        def submit(self, fn, *a, **kw):
            self.count += 1
            if self.count == 1:
                fut = Future(); fut.set_result(fn(*a, **kw)); return fut
            fut = Future()
            def _break_after_delay():
                break_armed.set()
                fut.set_exception(BrokenProcessPool("simulated worker death"))
            threading.Thread(target=_break_after_delay, daemon=True).start()
            return fut

    from ipdb._cidr import expand_inputs
    monkeypatch.setattr(bp, "get_pool", lambda: _BreakAfterFirstChunk())
    ips = ["203.0.113.%d" % (i % 256) for i in range(2800)]  # 14 片 > 窗口 12
    out = []
    def _run():
        async def _collect():
            return [json.loads(e) async for e in
                    stream_mod._stream_lookup(expand_inputs(ips), None)]
        out.append(asyncio.run(_collect()))
    drain_t = threading.Thread(target=_run, daemon=True)
    drain_t.start()
    assert break_armed.wait(10), "崩池替身未武装(流未进入收集期)"
    break_release.set()
    drain_t.join(60)
    assert not drain_t.is_alive(), "流未在时限内收完"
    events = out[0]
    rows = [e for e in events if e["type"] == "row"]
    assert len(rows) == 2800
    assert sorted(r["idx"] for r in rows) == list(range(2800))
    assert events[-1]["type"] == "done"
    assert "error" not in events[-1]
    # #1319(P2-③ 第二刀):崩池退路从已发计数接着算进度,全程 progress
    # 的 done 值单调不降(旧提交期退路的「进度归零从头重流」不得回归)。
    progress_done = [e["done"] for e in events if e["type"] == "progress"]
    assert progress_done == sorted(progress_done)


def test_stream_pool_submit_break_after_emitted_chunks_cur_batch_complete(monkeypatch):
    """#1319(P2-③ 第一刀):发了几片(窗口满 12 片、行已全部 yield)之后
    才崩在 submit 上——窗口补交第 13 片时假池抛 BrokenProcessPool。此刻
    cur_batch 已从迭代器取出、尚未入窗,退路必须把它也补查,3000 行
    (15 片)idx 0..2999 不重不漏、done 无 error;拿掉 cur_batch 修复
    (退路不再补 _un_emitted 的 cur_batch)本用例红:缺第 13 片的
    200 行。"""
    from ipdb._cidr import expand_inputs

    ips = ["203.0.113.%d" % (i % 256) for i in range(3000)]  # 15 片 > 窗口 12

    class _BreakOnRefill:
        """前 STREAM_WINDOW 次 submit 立即成片(等待期第一轮全部发完),
        第 STREAM_WINDOW+1 次(窗口补交)抛 BrokenProcessPool。"""
        def __init__(self):
            self.count = 0
        def submit(self, fn, *a, **kw):
            self.count += 1
            if self.count > bp.STREAM_WINDOW:
                raise BrokenProcessPool("simulated submit break after refill")
            fut = Future()
            fut.set_result(fn(*a, **kw))
            return fut

    monkeypatch.setattr(bp, "get_pool", lambda: _BreakOnRefill())

    async def _run():
        return [json.loads(e) async for e in
                stream_mod._stream_lookup(expand_inputs(ips), None)]
    events = asyncio.run(_run())
    rows = [e for e in events if e["type"] == "row"]
    assert len(rows) == 3000
    assert sorted(r["idx"] for r in rows) == list(range(3000))
    assert events[-1]["type"] == "done"
    assert "error" not in events[-1]
    # 崩在 submit 上也走同一退路,进度同样不许回跳。
    progress_done = [e["done"] for e in events if e["type"] == "progress"]
    assert progress_done == sorted(progress_done)
