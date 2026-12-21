"""#1740:全局请求体帽 16MiB(facts-1740 读数:近 6 天观测合法最大体
4.96MB,16MiB 留 3 倍余量;2026-12-21 所有者裁 16MiB)。
证红历史:50MiB 时代 16.1MiB 不被中间层拒(首跑红),收帽后绿。
状态码钉 413 payload_too_large(#1769:从 400 bad_request 换来)。
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__)))))

from fastapi.testclient import TestClient

from conftest import SAME_ORIGIN

MIB = 1024 * 1024


def _client():
    import main
    return TestClient(main.app, headers=SAME_ORIGIN)


def test_body_just_under_cap_not_size_rejected():
    """15.9MiB(< 16MiB 帽)不得被大小中间层拒:请求继续走进路由
    (鉴权/就绪/解析门给什么码都行,唯独不出现大小拒信封)。"""
    r = _client().post("/api/query/stream", content=b"",
                       headers={"Content-Length": str(159 * MIB // 10)})
    msg = r.json().get("error", {}).get("message", "")
    assert "exceeds" not in msg


def test_body_just_over_cap_rejected_413():
    """16.1MiB(> 16MiB 帽):声明 Content-Length 超限在中间件拒,
    413 payload_too_large 信封(#1769),报文含新帽数值。"""
    r = _client().post("/api/query/stream", content=b"",
                       headers={"Content-Length": str(161 * MIB // 10)})
    assert r.status_code == 413
    err = r.json()["error"]
    assert err["code"] == "payload_too_large"
    assert "16MB" in err["message"]
