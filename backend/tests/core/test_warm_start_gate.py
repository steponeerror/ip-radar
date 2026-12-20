"""#1618 暖启动 load_db 挪出 lifespan 关键路径:load 期间可观察行为钉子。

探索 41(#744)基线:暖启动 load_db 同步阻塞在 lifespan 里,服务器不监听;
挪后台后 load 期间的服务面必须与票面验收逐字段一致:
  · /api/db-status 正常 200 且 warming_up=true(load 完成后翻 False);
  · 查询端点 503 + X-IPRadar-Reason: warming(与冷启分支同挡法,require_ready
    与 warming_up 共用同一扇门的单一真相,本文件钉住该一致性);
  · 非查询端点(db-status)不持门。
门语义零改动:冷启窗口、IP_RADAR_COLD_START_TIMEOUT、deadline 强制放行
全部保持(_coldstart.py 未动,门状态机测试见 test_coldstart.py)。
"""
import threading
from types import SimpleNamespace

from fastapi.testclient import TestClient

import main
from conftest import SAME_ORIGIN


def _warm_branch_stub(tmp_path, monkeypatch):
    """Force the warm branch via the PUBLIC seam ipdb._registry.enabled_sources
    (fake source with an existing _path → _is_cold_start False). Zero
    private-name patches (patch-baseline gate is decrease-only, #557)."""
    marker = tmp_path / "warm.marker"
    marker.write_text("")
    monkeypatch.setattr("ipdb._registry.enabled_sources",
                        lambda: [SimpleNamespace(name="fake_src", _path=str(marker))])


def test_warm_load_background_db_status_and_query(monkeypatch, tmp_path):
    """真 lifespan 下:load_db 未完成时 db-status 200/warming_up=true、查询
    503 warming;load 完成后 warming_up 翻 False。"""
    monkeypatch.setenv("IP_RADAR_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("IP_RADAR_AUTH_DB", str(tmp_path / "auth.db"))

    gate = main._cold_gate
    # 门探针桩:启用源非空(否则 blocking_reason 诚实报 no-sources 而非
    # warming)、db_loaded 由 load 桩翻真、无覆盖构建段。
    monkeypatch.setattr(gate, "enabled_sources", lambda: [object()])
    state = {"loaded": False}
    monkeypatch.setattr(gate, "db_loaded", lambda: state["loaded"])
    monkeypatch.setattr(gate, "coverage_building", lambda: False)

    release = threading.Event()
    loaded_evt = threading.Event()

    def _blocking_load_db():
        release.wait(timeout=15)
        state["loaded"] = True
        loaded_evt.set()

    # 暖支桩:_is_cold_start=False 走真 _startup 的暖支线程;load 桩拦在
    # 真库外;补账扫描桩空、enqueue 桩 no-op(不排真任务,#1230 守卫口径)。
    _warm_branch_stub(tmp_path, monkeypatch)
    monkeypatch.setattr(main, "load_db", _blocking_load_db)
    monkeypatch.setattr("ipdb._registry.sources_needing_rebuild", lambda: [])
    monkeypatch.setattr(main, "stale_source_names", lambda: [])
    monkeypatch.setattr("ipdb._registry.keys_rebuild_reason", lambda s: None)
    monkeypatch.setattr(main.manager, "enqueue_stale", lambda merge: None)

    with TestClient(main.app, headers=SAME_ORIGIN) as client:
        # lifespan startup 已完成(服务器在监听),后台暖加载仍卡在 release
        # 上 —— 现状同步实现下 lifespan 不会走到这一步,本断言即证红点。
        assert not state["loaded"], "lifespan blocked on warm load_db"
        r = client.get("/api/db-status")
        assert r.status_code == 200
        assert r.json()["warming_up"] is True
        q = client.get("/api/lookup/8.8.8.8")
        assert q.status_code == 503
        assert q.headers["x-ipradar-reason"] == "warming"
        release.set()
        assert loaded_evt.wait(timeout=10)
        # 等暖支线程收尾(补账扫描在桩内跑完),monkeypatch 撤桩不与线程赛跑
        for t in threading.enumerate():
            if t.name == "warm-start":
                t.join(timeout=10)
        r2 = client.get("/api/db-status")
        assert r2.status_code == 200
        assert r2.json()["warming_up"] is False


def test_warm_load_non_query_endpoints_not_gated(monkeypatch, tmp_path):
    """load 期间 db-status 等非查询端点照常可达(与冷启 warming 同口径)。"""
    monkeypatch.setenv("IP_RADAR_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("IP_RADAR_AUTH_DB", str(tmp_path / "auth.db"))
    gate = main._cold_gate
    monkeypatch.setattr(gate, "enabled_sources", lambda: [object()])
    monkeypatch.setattr(gate, "db_loaded", lambda: False)
    monkeypatch.setattr(gate, "coverage_building", lambda: False)
    release = threading.Event()

    _warm_branch_stub(tmp_path, monkeypatch)
    monkeypatch.setattr(main, "load_db", lambda: release.wait(timeout=15))
    monkeypatch.setattr("ipdb._registry.sources_needing_rebuild", lambda: [])
    monkeypatch.setattr(main, "stale_source_names", lambda: [])
    monkeypatch.setattr("ipdb._registry.keys_rebuild_reason", lambda s: None)
    monkeypatch.setattr(main.manager, "enqueue_stale", lambda merge: None)

    with TestClient(main.app, headers=SAME_ORIGIN) as client:
        assert client.get("/api/db-status").status_code == 200
        release.set()
        for t in threading.enumerate():
            if t.name == "warm-start":
                t.join(timeout=15)
