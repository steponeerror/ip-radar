"""服务端流式心跳(P1-b,#2195;前端设计稿 design-frontend-stream.md ⑤ R1,
所有者裁 (a)):三处等计算的 await(_finish_key_rows 两次 run_in_executor、
_emit_chunks 的 asyncio.to_thread、_stream_lookup 进程池路的 asyncio.wait)
每过 STREAM_HEARTBEAT_SECONDS 发一条 done 不变的 progress 心跳,让前端
120 秒空闲守卫与 Cloudflare 100 秒空闲上限不再掐断冷态批量查询。

钉住的事:①三条路在结果超过间隔才到时,行事件之前出现 done 不变的
progress 心跳(至少 2 条);②结果在间隔内到达时不发心跳,事件序列与
改动前相同(逐字节一致门);③取消时不留悬空任务(底层 future 被
cancel,无异常穿出)。工作函数用假货,不碰真数据目录。

#2287:不发心跳与取消两条路不再用固定 sleep 赌线程调度时序(CI 2 核
高载下赌输 = 假心跳/取消落空),改条件等待——快片工作瞬完 + 间隔放大
(等待步不会先超时),池路第二片挂在 go 事件上由测试看到第一片收口才
放行,取消路把等待步窗口放大到 30s 再中途取消。
"""
import asyncio
import concurrent.futures
import json
import threading
import time
from types import SimpleNamespace

import pytest

import ipdb._batch_pool as bp
import ipdb._stream as stream_mod


@pytest.fixture(autouse=True)
def _fast_heartbeat(monkeypatch):
    monkeypatch.setattr(stream_mod, "STREAM_HEARTBEAT_SECONDS", 0.05)


class _KeyExpansion:
    """_finish_key_rows 读的属性面;iter_keys 产 SimpleNamespace(type/value/raw)。"""

    def __init__(self, values):
        self.total = len(values)
        self.invalid = 0
        self.ipv6 = 0
        self.recognized = len(values)
        self.key_type_disabled = 0
        self._values = values

    def iter_keys(self):
        for i, v in enumerate(self._values):
            yield (i, SimpleNamespace(type="domain", value=v, raw=v))


class _MixedExpansion:
    """_stream_lookup 读的属性面(混合批:IP 行 + 键行,OCR-2206-1)。"""

    def __init__(self, pairs, keys):
        self.total = len(pairs) + len(keys)
        self.invalid = 0
        self.ipv6 = 0
        self.recognized = len(keys)
        self.key_type_disabled = 0
        self._pairs = pairs
        self._keys = keys

    def __iter__(self):
        return iter(self._pairs)

    def iter_keys(self):
        return iter(self._keys)


class _IpExpansion:
    """_stream_lookup 读的属性面(纯 IP 批:recognized=0,不进键行收尾)。"""

    def __init__(self, pairs):
        self.total = len(pairs)
        self.invalid = 0
        self.ipv6 = 0
        self.recognized = 0
        self.key_type_disabled = 0
        self._pairs = pairs

    def __iter__(self):
        return iter(self._pairs)


async def _collect(agen):
    return [json.loads(raw) async for raw in agen]


def _heartbeat_progresses(events, done):
    return [e for e in events
            if e["type"] == "progress" and e["done"] == done]


# ── 路 1:键行(_finish_key_rows,缺省线程执行器)──────────────────

@pytest.mark.parametrize("sleep_s", [0.2, 0.0])
def test_key_rows_heartbeats_then_identical_tail(monkeypatch, sleep_s):
    exp = _KeyExpansion(["k%d.example" % i for i in range(3)])
    if sleep_s:
        # 慢片:工作超过一个间隔(0.2 = 4×0.05,负载下仍稳),行事件之前
        # 必出心跳。
        chunk_fn = lambda keys, allowed: (time.sleep(sleep_s),
                                          [(idx, {"v": k.value}) for idx, k in keys])[1]
        events = asyncio.run(_collect(
            stream_mod._finish_key_rows(exp, None, chunk_fn=chunk_fn)))
    else:
        # 快片(#2287 条件等待):间隔放大到 5.0(工作只是毫秒级的一次执行
        # 器跳转,等待步不会在结果前超时,负载余量 100×),不再用固定
        # sleep 赌「结果在 0.05s 间隔内到」。
        monkeypatch.setattr(stream_mod, "STREAM_HEARTBEAT_SECONDS", 5.0)
        chunk_fn = lambda keys, allowed: [(idx, {"v": k.value}) for idx, k in keys]
        events = asyncio.run(_collect(
            stream_mod._finish_key_rows(exp, None, chunk_fn=chunk_fn)))
    hbs = _heartbeat_progresses(events, done=0)
    if sleep_s:
        # 行事件之前:至少 2 条 done=0 的心跳(done 与前一条相同)
        assert len(hbs) >= 2
        assert events.index(hbs[0]) < next(
            i for i, e in enumerate(events) if e["type"] == "row")
        assert [e["done"] for e in hbs] == [0] * len(hbs)
    else:
        # 不发心跳:progress 序列与改动前相同——唯一一条 done=total
        assert hbs == []
        assert [e for e in events if e["type"] == "progress"] == [
            {"type": "progress", "done": 3, "total": 3}]
    rows = [e for e in events if e["type"] == "row"]
    assert [(r["idx"], r["result"]["v"]) for r in rows] == [
        (i, "k%d.example" % i) for i in range(3)]
    assert events[-1]["type"] == "done" and events[-1]["recognized"] == 3


# ── 路 2:IP 行线程路(_emit_chunks 的 asyncio.to_thread)─────────

@pytest.mark.parametrize("sleep_s", [0.2, 0.0])
def test_emit_chunks_heartbeats_then_identical_tail(monkeypatch, sleep_s):
    pairs = [(i, "203.0.113.%d" % i) for i in range(5)]
    if sleep_s:
        def _work(ips, allowed):
            time.sleep(sleep_s)
            return [{"ip": ip} for ip in ips]

        events = asyncio.run(_collect(
            stream_mod._emit_chunks(iter(pairs), len(pairs), work_chunk=_work)))
    else:
        # 快片(#2287 条件等待,同 key_rows 快片):间隔放大,工作瞬完。
        monkeypatch.setattr(stream_mod, "STREAM_HEARTBEAT_SECONDS", 5.0)

        def _work(ips, allowed):
            return [{"ip": ip} for ip in ips]

        events = asyncio.run(_collect(
            stream_mod._emit_chunks(iter(pairs), len(pairs), work_chunk=_work)))
    hbs = _heartbeat_progresses(events, done=0)
    if sleep_s:
        assert len(hbs) >= 2
        assert events.index(hbs[0]) < next(
            i for i, e in enumerate(events) if e["type"] == "row")
    else:
        assert hbs == []
        assert [e for e in events if e["type"] == "progress"] == [
            {"type": "progress", "done": 5, "total": 5}]
    rows = [e for e in events if e["type"] == "row"]
    assert [(r["idx"], r["result"]["ip"]) for r in rows] == pairs


# ── 路 3:IP 行进程池路(_stream_lookup 的 asyncio.wait)───────────

@pytest.mark.parametrize("sleep_s", [0.2, 0.0])
def test_pooled_path_heartbeats_then_identical_tail(monkeypatch, sleep_s):
    # get_pool 是公开名(patch 基线不计):换进程池为线程池,免真起
    # 子进程也免 pickle 测试局部函数;慢片靠 work_chunk 缝注入。
    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
        monkeypatch.setattr(bp, "get_pool", lambda: pool)
        # 201 行 > INLINE_THRESHOLD(200)走池路;CHUNK=200 → 两片
        pairs = [(i, "203.0.113.%d" % (i % 256)) for i in range(201)]
        if sleep_s:
            def _work(ips, allowed):
                time.sleep(sleep_s)
                return [{"ip": ip} for ip in ips]

            events = asyncio.run(_collect(
                stream_mod._stream_lookup(_IpExpansion(pairs), None,
                                          work_chunk=_work)))
        else:
            # 快片(#2287 条件等待):两处修前红因都拔掉。①固定 sleep 0.0
            # 赌「两片在一个 0.05s 间隔内跑完」,CI 2 核高载下线程起不来
            # → 真超时发心跳 → 逐字节一致门红(修前 20 轮负载复现 8 次):
            # 间隔放大到 5.0,第一片瞬完。②两片同窗完成时 FIRST_COMPLETED
            # 的 finished 集合迭代序不定(progress(200)/progress(1) 谁先发
            # 由 set 序随机,空载也复现过 done=1 先行):第二片挂 go2,测试
            # 看到 progress(200) 才放行——两片先后完成,序列逐字节确定。
            monkeypatch.setattr(stream_mod, "STREAM_HEARTBEAT_SECONDS", 5.0)
            go2 = threading.Event()

            def _work(ips, allowed):
                if len(ips) > 1:
                    return [{"ip": ip} for ip in ips]
                go2.wait(10.0)   # 上限只兜底;progress(200) 后毫秒级被放行
                return [{"ip": ip} for ip in ips]

            async def _run():
                events, released = [], False
                async for raw in stream_mod._stream_lookup(
                        _IpExpansion(pairs), None, work_chunk=_work):
                    evt = json.loads(raw)
                    events.append(evt)
                    if evt["type"] == "progress" and evt["done"] == 200 \
                            and not released:
                        go2.set()   # 条件等待:第一片收口才放第二片
                        released = True
                return events

            events = asyncio.run(_run())
    hbs = _heartbeat_progresses(events, done=0)
    if sleep_s:
        assert len(hbs) >= 2
        first_row = next(i for i, e in enumerate(events) if e["type"] == "row")
        assert all(events.index(h) < first_row for h in hbs)
    else:
        # 不发心跳:progress 序列与改动前相同(开头 progress(0,total) 是
        # _stream_lookup 原有的,done=0 的心跳不可能再多)
        assert [e for e in events if e["type"] == "progress"] == [
            {"type": "progress", "done": 0, "total": 201},
            {"type": "progress", "done": 200, "total": 201},
            {"type": "progress", "done": 201, "total": 201}]
    rows = [e for e in events if e["type"] == "row"]
    assert sorted(r["idx"] for r in rows) == list(range(201))
    assert events[-1]["type"] == "done"


# ── 混合批(OCR-2206-1):键行阶段的心跳/进度以 IP 路已发数续数 ──

@pytest.mark.parametrize("pooled", [True, False], ids=["pooled", "inline"])
def test_mixed_batch_key_heartbeats_continue_ip_count(monkeypatch, pooled):
    """混合批(IP + 键行)经 _stream_lookup 全链:IP 路已发
    progress{done: total − recognized} 之后,键行阶段的心跳与进度必须以
    该数为基数续数,不得回跳到 0(前端进度单调)。

    参数化两路(R1-1):pooled = 201 IP > INLINE_THRESHOLD 走池路拿
    work_chunk 缝;inline = 10 IP + 无池(公开名 bp.get_pool → None,
    照 test_stream_inline_chunks_streaming),IP 行由真 _work_chunk 算
    (_registry.load_db() 后用 TEST-NET-3 保留段),两条路的键行都经
    key_chunk_fn 慢片缝出心跳。两路断言同一套:进度单调 + 心跳以
    IP 路基数(total − recognized)续数。inline 变体看着
    _stream_lookup inline 分支调用点的 done_start 实参。"""

    def _fake_chunk(keys, allowed):
        time.sleep(0.2)
        return [(idx, {"v": k.value}) for idx, k in keys]

    if pooled:
        def _work(ips, allowed):
            return [{"ip": ip} for ip in ips]

        # 池路(公开名 bp.get_pool 换线程池,免真起子进程)拿 work_chunk 缝;
        # 键行经 key_chunk_fn 缝,#557 patch 基线不涨。
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            monkeypatch.setattr(bp, "get_pool", lambda: pool)
            pairs = [(i, "203.0.113.%d" % (i % 256)) for i in range(201)]
            keys = [(201 + i, SimpleNamespace(type="domain",
                                              value="k%d.example" % i,
                                              raw="k%d.example" % i))
                    for i in range(2)]
            exp = _MixedExpansion(pairs, keys)
            events = asyncio.run(_collect(
                stream_mod._stream_lookup(exp, None, work_chunk=_work,
                                          key_chunk_fn=_fake_chunk)))
    else:
        # inline 路:无池(pool=None)走 _emit_chunks + _finish_key_rows;
        # IP 行不传 work_chunk 缝,真 _work_chunk 查真注册表(load_db 一
        # 次,TEST-NET-3 保留段不与真实源撞);键行仍走 key_chunk_fn。
        from ipdb import _registry
        _registry.load_db()
        monkeypatch.setattr(bp, "get_pool", lambda: None)
        pairs = [(i, "203.0.113.%d" % i) for i in range(10)]
        keys = [(10 + i, SimpleNamespace(type="domain",
                                         value="k%d.example" % i,
                                         raw="k%d.example" % i))
                for i in range(2)]
        exp = _MixedExpansion(pairs, keys)
        events = asyncio.run(_collect(
            stream_mod._stream_lookup(exp, None,
                                      key_chunk_fn=_fake_chunk)))
    ip_count = len(pairs)
    dones = [e["done"] for e in events if e["type"] == "progress"]
    # 进度单调不回跳
    assert dones == sorted(dones)
    # 键行阶段的心跳从 IP 路基数(total − recognized = ip_count)续数
    hbs = [e for e in events
           if e["type"] == "progress" and e["done"] == ip_count]
    assert len(hbs) >= 2
    first_key_row = next(i for i, e in enumerate(events)
                         if e["type"] == "row" and e["idx"] >= ip_count)
    assert all(events.index(h) < first_key_row for h in hbs)
    rows = [e for e in events if e["type"] == "row"]
    assert sorted(r["idx"] for r in rows) == list(range(ip_count + 2))
    assert events[-1]["type"] == "done" and events[-1]["recognized"] == 2


# ── 取消:消费方取到第一条心跳后不再等,底层任务被取消 ────────────

class _NeverStartExecutor:
    """submit 返回永远 PENDING 的 concurrent.futures.Future(不启动工作)。"""

    def __init__(self):
        self.submitted = []

    def submit(self, fn, *args, **kwargs):
        cf = concurrent.futures.Future()
        self.submitted.append(cf)
        return cf


def test_cancel_after_first_heartbeat_closes_no_dangling(monkeypatch):
    chunk_fn = lambda keys, allowed: [(idx, {}) for idx, _ in keys]
    executor = _NeverStartExecutor()
    exp = _KeyExpansion(["k0.example"])
    # #2287 条件等待:不再 sleep 0.02 赌「已进入等待步」。第一条心跳仍由
    # 0.05s 超时发出(这是被钉的特性本身);随后把间隔放大到 30.0,第二段
    # 等待步的取消窗口从 0.05s 变成 30s——task 起跑(sleep(0) 一次调度
    # 交棒)后必然悬在等待步里,中途取消落点确定,不再与心跳间隔赛跑。
    async def _run():
        gen = stream_mod._finish_key_rows(exp, None, executor=executor,
                                          chunk_fn=chunk_fn)
        # 取到第一条心跳(done=0 的 progress)
        evt = json.loads(await gen.__anext__())
        assert evt == {"type": "progress", "done": 0, "total": 1}
        monkeypatch.setattr(stream_mod, "STREAM_HEARTBEAT_SECONDS", 30.0)
        # 下一次 __anext__ 重新进入心跳等待步(30s 窗口);起跑后中途取消
        task = asyncio.ensure_future(gen.__anext__())
        await asyncio.sleep(0)   # 一次调度交棒(非固定等待),task 已悬在等待步
        assert not task.done()
        task.cancel()
        try:
            await task
        except asyncio.CancelledError:
            pass  # 取消语义:CancelledError 穿出,其余异常不允许
        await gen.aclose()

    asyncio.run(_run())
    assert len(executor.submitted) == 1
    # helper 的 finally 取消了未完成的底层 future,不留悬空任务
    assert executor.submitted[0].cancelled()
