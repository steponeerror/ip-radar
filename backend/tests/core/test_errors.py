"""PR③ T10: 全局错误信封 — 所有 HTTP 错误统一 {"error":{code,message,detail?}}。

两层码:语义码 ErrorCode(9 值,warming/no_sources/...);普通 HTTPException
按状态映射通用码(not_found/conflict/validation_error/...),require_ready 的
X-IPRadar-Reason 头映射 warming/no_sources。信封是响应体唯一形状变化,
status code 全部透传不变。
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from unittest.mock import patch

import pytest

import routers.eval as eval_router
import routers.sources as sources_router
from fastapi.testclient import TestClient

from conftest import SAME_ORIGIN


@pytest.fixture(autouse=True)
def _tiny_db(tiny_db):
    """CI 干净检出无 data/ — 需要最小库打开查询门, 否则所有路由 503。"""


class TestErrorEnvelope:
    @classmethod
    def setup_class(cls):
        import main
        cls.client = TestClient(main.app, headers=SAME_ORIGIN)
        # 旧写法在此 load_db():ambient env 未设时真读/自愈写真 backend/data
        # (infra_services.csv 自愈投影,取证 data_writes.md 写者表)。删:
        # 类内每条用例都有 autouse tiny_db(显式指 tmp + 开查询门),
        # 首个请求发生在夹具装配之后,类级加载不承担任何职责。

    def setup_method(self):
        """每测重置门全局态(同 test_main_routes)+ 显式打门成分为可过
        (db loaded、无 coverage building)——防前面文件留下真任务在跑
        (building=True)把本类 gate 测试 503 化。"""
        import math
        import main
        self._orig_deadline = main._cold_gate.deadline
        self._orig_episode = main._cold_gate.episode
        main._cold_gate.deadline = math.inf
        main._cold_gate.episode = False
        self._p_loaded = patch("ipdb._registry.default.db_loaded", return_value=True)
        self._p_building = patch.object(main._cold_gate, "coverage_building",
                                        return_value=False)
        self._p_loaded.start()
        self._p_building.start()

    def teardown_method(self):
        import main
        self._p_loaded.stop()
        self._p_building.stop()
        main._cold_gate.deadline = self._orig_deadline
        main._cold_gate.episode = self._orig_episode

    def test_unknown_route_404_envelope(self):
        """Starlette 默认 404(路由不存在)也走信封。"""
        r = self.client.get("/api/nosuchroute")
        assert r.status_code == 404
        assert r.json()["error"]["code"] == "not_found"
        assert r.json()["error"]["message"]

    def test_unknown_source_404_envelope(self, client_as_admin):
        """未知源 404 走语义码 source_not_found(T11 交付)。
        2026-09-22 审计 F2:eval GET 收 admin → 登录 client。"""
        r = client_as_admin.get("/api/eval/nosuchsrc")
        assert r.status_code == 404
        assert r.json()["error"]["code"] == "source_not_found"
        assert "nosuchsrc" in r.json()["error"]["message"]

    def test_invalid_ip_400_envelope(self):
        """GET /api/lookup/{ip} 畸形 IP → 语义码 invalid_ip(T11 交付)。"""
        r = self.client.get("/api/lookup/not-an-ip")
        assert r.status_code == 400
        assert r.json()["error"]["code"] == "invalid_ip"
        assert "not-an-ip" in r.json()["error"]["message"]

    def test_stix_invalid_ip_envelope(self):
        """GET /api/lookup/{ip}/stix 畸形 IP → invalid_ip(与 lookup 守卫一致,follow-up)。"""
        r = self.client.get("/api/lookup/not-an-ip/stix")
        assert r.status_code == 400
        assert r.json()["error"]["code"] == "invalid_ip"

    def test_stix_reserved_ip_stays_fallback(self):
        """reserved IP 维持原 400 fallback(bad_request)——本 follow-up 不改其码。"""
        r = self.client.get("/api/lookup/10.0.0.1/stix")
        assert r.status_code == 400
        assert r.json()["error"]["code"] == "bad_request"

    def test_reserved_ip_still_200(self):
        """合法但保留的 IP 仍走 200 + is_reserved body(不被 invalid_ip 误伤)。"""
        r = self.client.get("/api/lookup/10.0.0.1")
        assert r.status_code == 200
        assert r.json()["is_reserved"] is True

    def test_patch_unknown_source_semantic(self, client_as_admin):
        """PATCH 未知源 → source_not_found(原 not_found,T11 语义化)。
        Task 3 起 PATCH 要超管 → 登录 client。"""
        r = client_as_admin.patch("/api/sources/nosuchsrc", json={"enabled": False})
        assert r.status_code == 404
        assert r.json()["error"]["code"] == "source_not_found"

    def test_lookup_200_unaffected(self):
        """成功路径不带 error 键(信封只管错误)。"""
        r = self.client.get("/api/lookup/8.8.8.8")
        assert r.status_code == 200
        assert "error" not in r.json()

    def test_bad_request_400_envelope(self):
        r = self.client.post("/api/query/stream", json={"ips": "notalist"})
        assert r.status_code == 400
        assert r.json()["error"]["code"] == "bad_request"

    def test_validation_422_envelope(self, client_as_admin):
        """RequestValidationError 也信封化,字段级错误进 detail。"""
        r = client_as_admin.patch("/api/sources/otx", json={})
        assert r.status_code == 422
        body = r.json()["error"]
        assert body["code"] == "validation_error"
        assert body["detail"]

    def test_warming_503_envelope(self):
        """warming 语义码 + retry_after,X-IPRadar-Reason 头保留。"""
        self._p_loaded.stop()  # 本测需要真实门判定:关掉 setup 的 pass 补丁
        with patch("ipdb._registry.default.db_loaded", return_value=False):
            r = self.client.get("/api/lookup/8.8.8.8")
        assert r.status_code == 503
        body = r.json()["error"]
        assert body["code"] == "warming"
        assert body["retry_after"] == 30
        assert r.headers["x-ipradar-reason"] == "warming"

    def test_no_sources_503_envelope(self):
        with patch("ipdb._registry.enabled_sources", return_value=[]):
            r = self.client.get("/api/lookup/8.8.8.8")
        assert r.status_code == 503
        body = r.json()["error"]
        assert body["code"] == "no_sources"
        assert "retry_after" not in body
        assert r.headers["x-ipradar-reason"] == "no-sources"

    def test_eval_busy_409_envelope(self, client_as_admin):
        from ipdb._eval_manager import EvalBusyError
        with patch.object(eval_router.eval_manager, "run",
                          side_effect=EvalBusyError("otx")):
            r = client_as_admin.post("/api/eval/otx/run")
        assert r.status_code == 409
        body = r.json()["error"]
        assert body["code"] == "eval_busy"  # T11 语义化(原 conflict)
        assert "otx" in body["message"]

    def test_unhandled_500_envelope(self, client_as_admin):
        """未捕获异常 → internal 信封(不泄栈)。
        /api/sources 2026-09-22 收 admin → raw client 复用登录 cookie。"""
        import main
        raw = TestClient(main.app, raise_server_exceptions=False,
                         base_url="https://testserver")
        raw.cookies.update(client_as_admin.cookies)
        with patch.object(sources_router, "list_sources",
                          side_effect=RuntimeError("boom")):
            r = raw.get("/api/sources")
        assert r.status_code == 500
        assert r.json()["error"]["code"] == "internal"
        assert "boom" not in r.json()["error"]["message"]
