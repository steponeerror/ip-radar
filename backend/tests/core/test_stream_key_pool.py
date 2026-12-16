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
        self._ex = ThreadPoolExecutor(max_workers=2)

    def submit(self, fn, *a, **kw):
        self.submitted.append(fn.__name__)
        return self._ex.submit(fn, *a, **kw)

    def shutdown(self):
        self._ex.shutdown(wait=True)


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
    master 上今天两条路最后都走线程,期望绿;改动后靠它钉字节不变。"""
    from ipdb import _registry
    _registry.load_db()
    lines = _mixed_pool_lines()
    with TestClient(main.app, headers=SAME_ORIGIN) as client:
        r_threads = client.post("/api/query/stream", json={"ips": lines})
        assert r_threads.status_code == 200
    fake = _RecordingPool()
    monkeypatch.setattr(bp, "get_pool", lambda: fake)
    with TestClient(main.app, headers=SAME_ORIGIN) as client:
        r_pool = client.post("/api/query/stream", json={"ips": lines})
        assert r_pool.status_code == 200
    assert r_threads.text == r_pool.text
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
