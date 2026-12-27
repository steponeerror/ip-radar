"""#1376 /api/events SSE 心跳。

经 Cloudflare 的空闲 SSE 连接约 130 秒被掐一次,前端 EventSource 反复重连重拉
快照。心跳用 SSE 注释行(`: ping`,EventSource 规范直接忽略)保活,前端零改动。

测试缝:直接调 `routers.service` 里的 `events()` 拿 StreamingResponse,迭代 `body_iterator`
(auth T9 结论:httpx ASGITransport 等不到无限流,这里绕开 TestClient);
事件注入走 `manager.subscribe` 登记的订阅队列。
"""
import asyncio
import json

import pytest

import main
import routers.service as service_router
from ipdb._registry import manager


async def _iter(resp):
    return resp.body_iterator.__aiter__()


def _capture_subscribe(monkeypatch):
    """包住 manager.subscribe,捕获 endpoints 实际登记用的队列。

    不再从 manager._subs 里猜:直接拿 events() 自己 subscribe 返回的那条
    队列,断言退订也才能钉到同一条上(而非碰巧同集合的别条)。
    """
    original = manager.subscribe
    captured: list = []

    def _wrapped(loop):
        q = original(loop)
        captured.append(q)
        return q

    monkeypatch.setattr(manager, "subscribe", _wrapped)
    return captured


@pytest.mark.anyio
async def test_snapshot_is_first_chunk():
    """顺序不变:连接后第一块仍是 data: 行包着的 snapshot。"""
    resp = await service_router.events()
    it = await _iter(resp)
    try:
        first = await asyncio.wait_for(it.__anext__(), timeout=2.0)
        assert first.startswith("data: ")
        assert '"snapshot"' in first
    finally:
        await resp.body_iterator.aclose()


@pytest.mark.anyio
async def test_heartbeat_when_idle(monkeypatch):
    """没事件时,快照之后一个心跳窗内会收到以 `:` 开头的注释行。"""
    monkeypatch.setattr(service_router, "SSE_HEARTBEAT_SECONDS", 0.05, raising=False)
    captured = _capture_subscribe(monkeypatch)
    resp = await service_router.events()
    it = await _iter(resp)
    try:
        first = await asyncio.wait_for(it.__anext__(), timeout=2.0)
        assert first.startswith("data: ")
        hb = await asyncio.wait_for(it.__anext__(), timeout=1.0)
        assert hb.startswith(":")
    finally:
        await resp.body_iterator.aclose()
    assert len(captured) == 1
    assert captured[0] not in manager._subs  # 心跳路走完仍正常退订


@pytest.mark.anyio
async def test_event_after_heartbeat_delivered_intact(monkeypatch):
    """心跳之后循环继续等:心跳后的真事件照常送达且内容不变。"""
    monkeypatch.setattr(service_router, "SSE_HEARTBEAT_SECONDS", 0.05, raising=False)
    captured = _capture_subscribe(monkeypatch)
    resp = await service_router.events()
    it = await _iter(resp)
    try:
        first = await asyncio.wait_for(it.__anext__(), timeout=2.0)
        assert first.startswith("data: ")
        hb = await asyncio.wait_for(it.__anext__(), timeout=1.0)
        assert hb.startswith(":")
        q = captured[0]
        evt = {"type": "task", "task_id": "hb-t1", "state": "running"}
        q.put_nowait(evt)
        chunk = await asyncio.wait_for(it.__anext__(), timeout=2.0)
        assert chunk.startswith("data: ")
        assert json.loads(chunk.removeprefix("data: ").strip()) == evt
    finally:
        await resp.body_iterator.aclose()
