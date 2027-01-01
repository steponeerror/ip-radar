"""#2243 /api/query/stream 整条流总时长帽:到点发 done-error(新语义码
total_deadline)收尾并关闭流;正常流逐字节不变、不打帽日志;客户端中途
断开不算帽触发。帽秒数缺省 600,env IP_RADAR_STREAM_TOTAL_CAP_S 覆盖
(非法值回缺省并记 WARNING),公开测试缝 = routers/stream.py 的模块级名
STREAM_TOTAL_CAP_S(测试 setattr,不走私名 patch,#557 口径)。
桩流验收做法来自 #2212 票面:永远不来的流 + 帽缩到 1 秒。"""
import asyncio
import json
import logging
import sys
import os
from types import SimpleNamespace

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

import pytest
from fastapi.testclient import TestClient

import main
from conftest import SAME_ORIGIN
from routers import stream as stream_router


@pytest.fixture(autouse=True)
def _tiny_db(tiny_db):
    """CI 逐文件跑序里 test_scheduler 先 import main 触发冷启动线程
    往 backend/data 写入部分源文件—— _is_cold_start() 随之翻 False 但
    LMDB 未建完,stream 测试拿到 warming 503(时序 flake,见 8/23
    master run 32612923036)。tmp 最小库打开查询门,不碰真 data/。"""


@pytest.fixture(autouse=True)
def _no_background_startup(no_background_startup):
    """#606 十写者显式化(test_stream_pool 同款):本文件用例跑真 lifespan
    会把重建批排上单例 manager。打桩本体在 tests/conftest.py。"""


def _never_ending_stream():
    """桩流:发一片 start 后挂在永不去发的 Event 上(#2212 验收口径:
    永远不来的流)。取消时 Event.wait 直接被打断,无悬空任务。"""
    async def _inner():
        yield b'{"type":"start","total":1}\n'
        await asyncio.Event().wait()
    return _inner()


def _consume(agen):
    async def _run():
        return [chunk async for chunk in agen]
    return asyncio.run(_run())


def test_cap_fires_on_never_ending_stream(caplog, monkeypatch):
    """桩流 + 帽 1 秒 → 到点收到 done-error 片:code=total_deadline、
    error 带话、recognized / key_type_disabled 与 _stream.py 四处
    done-error 同口径([OCR-2342-1],去掉任一键本测试即红)、流关闭;
    日志一行带查询 id / 已发出片数 / 总时长三要素。"""
    monkeypatch.setattr(stream_router, "STREAM_TOTAL_CAP_S", 1)
    inner = _never_ending_stream()
    expansion = SimpleNamespace(invalid=1, ipv6=0, recognized=2,
                                key_type_disabled=["domain"])
    with caplog.at_level(logging.WARNING, logger="routers.stream"):
        chunks = _consume(stream_router.total_cap_guard(inner, expansion))
    events = [json.loads(c) for c in chunks]
    assert [e["type"] for e in events] == ["start", "done"]
    last = events[-1]
    assert last["code"] == "total_deadline"
    assert last["error"]
    assert last["invalid_lines"] == 1
    assert last["ipv6_unsupported"] == 0
    assert last["recognized"] == 2
    assert last["key_type_disabled"] == ["domain"]
    assert inner.ag_frame is None  # 桩流已被关闭,不留挂起的帧
    recs = [r for r in caplog.records if "total_deadline" in r.getMessage()]
    assert len(recs) == 1
    line = recs[0].getMessage()
    assert '"query_id":' in line
    assert '"events": 1' in line
    assert '"elapsed_s":' in line


def test_normal_stream_bytes_untouched_and_no_deadline_log(caplog):
    """帽未到:事件逐字节透传,不加片、不打 total_deadline 日志。"""
    chunks = [
        b'{"type":"start","total":0}\n',
        b'{"type":"done","invalid_lines":0,"ipv6_unsupported":0}\n',
    ]

    async def _inner():
        for c in chunks:
            yield c

    expansion = SimpleNamespace(invalid=0, ipv6=0)
    with caplog.at_level(logging.WARNING, logger="routers.stream"):
        out = _consume(stream_router.total_cap_guard(_inner(), expansion))
    assert out == chunks
    assert "total_deadline" not in caplog.text


def test_inner_exception_propagates_without_cap_log(caplog, monkeypatch):
    """内层异常照旧向外抛(wrapper 只管墙钟,不吞异常;异常收尾仍是
    _stream_lookup 自己的 done-error 路径)。"""
    monkeypatch.setattr(stream_router, "STREAM_TOTAL_CAP_S", 600)

    async def _inner():
        yield b'{"type":"start","total":1}\n'
        raise RuntimeError("boom")

    expansion = SimpleNamespace(invalid=0, ipv6=0)
    with caplog.at_level(logging.WARNING, logger="routers.stream"):
        with pytest.raises(RuntimeError):
            _consume(stream_router.total_cap_guard(_inner(), expansion))
    assert "total_deadline" not in caplog.text


def test_client_disconnect_is_not_a_cap_event(caplog, monkeypatch):
    """客户端中途断开(aclose)→ GeneratorExit 原样穿出,无 done-error、
    无帽日志、内层被收掉。"""
    monkeypatch.setattr(stream_router, "STREAM_TOTAL_CAP_S", 3600)
    inner = _never_ending_stream()
    expansion = SimpleNamespace(invalid=0, ipv6=0)

    async def _run():
        agen = stream_router.total_cap_guard(inner, expansion)
        first = await agen.__anext__()
        await agen.aclose()
        return first

    with caplog.at_level(logging.WARNING, logger="routers.stream"):
        first = asyncio.run(_run())
    assert json.loads(first)["type"] == "start"
    assert "total_deadline" not in caplog.text
    assert inner.ag_frame is None


def test_env_invalid_falls_back_to_default_with_warning(monkeypatch, caplog):
    """env 非法值(非整数 / ≤0)回缺省 600 并记一行 WARNING。"""
    monkeypatch.setenv(stream_router.STREAM_TOTAL_CAP_ENV, "abc")
    with caplog.at_level(logging.WARNING, logger="routers.stream"):
        assert stream_router._cap_from_env() == \
            stream_router.STREAM_TOTAL_CAP_S_DEFAULT == 600
    assert any("IP_RADAR_STREAM_TOTAL_CAP_S" in r.getMessage()
               for r in caplog.records)

    monkeypatch.setenv(stream_router.STREAM_TOTAL_CAP_ENV, "0")
    caplog.clear()
    with caplog.at_level(logging.WARNING, logger="routers.stream"):
        assert stream_router._cap_from_env() == 600
    assert any("IP_RADAR_STREAM_TOTAL_CAP_S" in r.getMessage()
               for r in caplog.records)


def test_env_valid_override(monkeypatch):
    """env 合法值直接生效。"""
    monkeypatch.setenv(stream_router.STREAM_TOTAL_CAP_ENV, "30")
    assert stream_router._cap_from_env() == 30


def test_query_route_wrapped_upload_route_not():
    """接线钉子(AST 读路由函数源,#2243 裁定只罩 query):query_ips_stream
    的响应生成器过 total_cap_guard,upload_file_stream 不经过。"""
    import ast
    from pathlib import Path
    src = Path(stream_router.__file__).read_text(encoding="utf-8")
    tree = ast.parse(src)

    def _names_of(fn_name):
        for node in ast.walk(tree):
            if isinstance(node, ast.AsyncFunctionDef) and node.name == fn_name:
                return {n.func.id for n in ast.walk(node)
                        if isinstance(n, ast.Call) and isinstance(n.func, ast.Name)}
        raise AssertionError(f"{fn_name} not found")

    assert "total_cap_guard" in _names_of("query_ips_stream")
    assert "total_cap_guard" not in _names_of("upload_file_stream")


def test_route_level_normal_stream_has_no_deadline():
    """路由级回归:正常批量查询走真 _stream_lookup,done 不带
    total_deadline,事件序列与改动前同形(start→row…→done)。"""
    with TestClient(main.app, headers=SAME_ORIGIN) as client:
        r = client.post("/api/query/stream", json={"ips": ["9.9.9.9"]})
        assert r.status_code == 200
        events = [json.loads(line) for line in r.text.splitlines() if line]
    assert events[0]["type"] == "start"
    assert events[-1]["type"] == "done"
    assert events[-1].get("code") != "total_deadline"
    assert "error" not in events[-1]
