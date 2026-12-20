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


def test_warm_load_gate_holds_until_load_db_fully_done(monkeypatch, tmp_path):
    """证红(#1618 评审回修 P1,#1641):load_db 逐源加载,第一个源加载完
    registry.db_loaded() 就翻 True —— 修复前门在加载中途放行,查询拿到
    缺源判定;修复后门持到 _warm_load_done 在线程收尾 set 为止。

    摆场:两个假源挂在公有缝 _ipdb_registry.enabled_sources / db_loaded
    (实例方法,公有名,私名闸零增量),A 立即加载、B 卡在 release 上;
    registry.db_loaded 按「任一已加载」口径翻真 —— 这正是修复前让门提前
    放行的探针。门探针(gate.db_loaded)不打桩,走真 Event 链。"""
    monkeypatch.setenv("IP_RADAR_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("IP_RADAR_AUTH_DB", str(tmp_path / "auth.db"))

    gate = main._cold_gate
    monkeypatch.setattr(gate, "coverage_building", lambda: False)
    state = {"a_loaded": False, "b_loaded": False}

    def _fake_health(name):
        return SimpleNamespace(loaded=True, last_updated=None, record_count=0,
                               is_stale=False, covered_v6_nets=0, name=name)

    src_a = SimpleNamespace(name="fake_a", health=lambda: _fake_health("fake_a"))
    src_b = SimpleNamespace(name="fake_b", health=lambda: _fake_health("fake_b"))

    # 公有缝实例方法(default 单例):enabled_sources 非空(blocking_reason
    # 否则诚实报 no-sources),db_loaded「任一已加载」= 修复前的放行口径;
    # 门 lambda 走模块级包装函数 → default.<method>(),lookup_with_input
    # 的守卫也走同一实例方法,一处桩两处生效。
    monkeypatch.setattr(main._ipdb_registry.default, "enabled_sources",
                        lambda: [src_a, src_b])
    monkeypatch.setattr(main._ipdb_registry.default, "db_loaded",
                        lambda: state["a_loaded"] or state["b_loaded"])

    release = threading.Event()

    def _staggered_load_db():
        state["a_loaded"] = True          # 源 A 毫秒级加载完(生产=abuseipdb)
        release.wait(timeout=15)          # 源 B 还在加载
        state["b_loaded"] = True

    _warm_branch_stub(tmp_path, monkeypatch)
    monkeypatch.setattr(main, "load_db", _staggered_load_db)
    monkeypatch.setattr("ipdb._registry.sources_needing_rebuild", lambda: [])
    monkeypatch.setattr(main, "stale_source_names", lambda: [])
    monkeypatch.setattr("ipdb._registry.keys_rebuild_reason", lambda s: None)
    monkeypatch.setattr(main.manager, "enqueue_stale", lambda merge: None)

    with TestClient(main.app, headers=SAME_ORIGIN) as client:
        assert state["a_loaded"], "lifespan blocked on warm load_db"
        assert not state["b_loaded"], "load_db finished too fast to observe"
        # A 已加载、B 未完:registry 探针已翻 True,门必须仍持住(证红点:
        # 修复前这里拿到放行,查询返回缺源判定)。
        r = client.get("/api/db-status")
        assert r.status_code == 200
        assert r.json()["warming_up"] is True   # P2-3:部分加载期 db-status 如实报 warming
        q = client.get("/api/lookup/8.8.8.8")
        assert q.status_code == 503
        assert q.headers["x-ipradar-reason"] == "warming"
        release.set()
        for t in threading.enumerate():
            if t.name == "warm-start":
                t.join(timeout=10)
        # 全部加载完(线程收尾 set 了 Event)才放行:门释放信号与
        # warming_up 共用同一扇门(现有用例同口径,不断言查询 200 ——
        # 假源没有真 query 面,放行后的查询语义不在本用例范围)。
        r2 = client.get("/api/db-status")
        assert r2.status_code == 200
        assert r2.json()["warming_up"] is False
        # 放行后的查询语义不在本用例范围(假源没有真 query/health 面,
        # lookup 会拿不到证据行 —— 门释放信号与 warming_up 共用同一扇门)。
