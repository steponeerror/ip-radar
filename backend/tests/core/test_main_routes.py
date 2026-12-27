"""Tests for main.py routes returning new response shape."""
import json
import sys
import os
import threading
import time
from types import SimpleNamespace
from unittest.mock import patch

# Add backend directory to sys.path so 'import main' works
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from fastapi.testclient import TestClient
import pytest

from conftest import SAME_ORIGIN


@pytest.fixture(autouse=True)
def _drain_singleton_manager():
    """每个用例结束把单例 UpdateManager 上的在飞任务收掉(#604 偶红
    真因修复的一部分)。源头已关——warm 分支 enqueue_stale 已打桩(#611,
    见本文件 warm 用例),本夹具逐用例兜底清残留。

    本文件两条 lifespan 用例跑真 _startup(warm 分支真 enqueue_stale),
    把 stale 源排在进程级单例 manager 上;用例结束任务还在飞 —— 后续
    测试(含别的文件)期间 worker 照跑,且经 _resolve 拿到的是「当前」
    注册表源表(registry_snapshot_restore 已把真路径源装回)→ 真下载
    真重建写真数据;test_rebuild_subprocess 拦截 Popen 时残留 worker
    spawn 的重建子进程还会覆盖 icpt 登记(取证 work-log.md 发现 3:
    组合跑红 + 每次留 1 个孤几 sleep(600))。
    关法用仓内现成机制:逐任务 cancel()(排队分支落终态,running 分支
    token 协作取消,下载循内即断)+ 轮询 snapshot() 到全部终态;不新造
    shutdown 机制(UpdateManager 本就没有)。"""
    yield
    import main
    from ipdb._tasks import TASK_STATES_IN_FLIGHT
    mgr = main.manager
    for t in mgr.snapshot()["tasks"]:
        if t["state"] in TASK_STATES_IN_FLIGHT:
            mgr.cancel(t["id"])
    deadline = time.monotonic() + 60
    while True:
        left = [t for t in mgr.snapshot()["tasks"]
                if t["state"] in TASK_STATES_IN_FLIGHT]
        if not left:
            return
        assert time.monotonic() < deadline, (
            f"单例 manager 在飞任务 60s 未收口: "
            f"{[(t['id'], t['source'], t['state']) for t in left]}")
        time.sleep(0.05)


@pytest.fixture(autouse=True)
def _tiny_db(tiny_db):
    """CI 干净检出无 data/ — 需要最小库打开查询门, 否则所有路由 503。"""


class TestLookupResponseShape:
    """Integration test: /api/query returns new to_dict() shape."""

    @classmethod
    def setup_class(cls):
        """Setup once: create TestClient.
        旧写法在此 load_db():ambient env 未设时真读/自愈写真 backend/data
        (取证 data_writes.md 写者表)。删:类内用例全有 autouse tiny_db
        (显式指 tmp + 开查询门),请求发生在夹具装配之后。"""
        import main
        cls.client = TestClient(main.app, headers=SAME_ORIGIN)

    def test_stix_reserved_ip_returns_400(self):
        resp = self.client.get("/api/lookup/10.0.0.1/stix")
        assert resp.status_code == 400
        assert "reserved" in resp.json()["error"]["message"].lower()

    def test_stream_row_protocol_shape(self):
        """v2: start → row{idx,result} → done. No complete event."""
        resp = self.client.post(
            "/api/query/stream",
            json={"ips": ["8.8.8.8"]},
        )
        assert resp.status_code == 200
        events = [json.loads(l) for l in resp.iter_lines() if l.strip()]
        types = [e["type"] for e in events]
        assert types[0] == "start"
        assert types[-1] == "done"
        assert "complete" not in types
        rows = [e for e in events if e["type"] == "row"]
        assert len(rows) == 1
        assert rows[0]["idx"] == 0
        assert "country" in rows[0]["result"]
        assert isinstance(rows[0]["result"]["country"]["confidence"], int)
        done = events[-1]
        assert "invalid_lines" in done
        assert "ipv6_unsupported" in done
        assert "enrich_error" not in done   # D1: enricher dead contract removed

    def test_update_db_skips_when_no_offline_sources(self, client_as_admin):
        """Refresh-all enqueues nothing when there are no enabled offline
        sources. Returns refreshed=0 so the UI can show 'nothing to do'."""
        import main
        with patch.object(main, "_offline_enabled_names", return_value=[]), \
             patch.object(main.manager, "enqueue_batch") as mock_enq:
            resp = client_as_admin.post("/api/update-db")
        assert resp.status_code == 200
        assert resp.json() == {"batch_id": None, "refreshed": 0}
        mock_enq.assert_not_called()

    def test_update_db_enqueues_all_offline_sources(self, client_as_admin):
        """Refresh-all enqueues EVERY enabled offline source regardless of
        staleness (the MemoryValve gates rebuild concurrency, so a full batch
        is safe)."""
        import main
        seen = {}
        def _capture(names):
            seen["names"] = names
            return "batch-id-1"
        with patch.object(main, "_offline_enabled_names", return_value=["alpha", "beta"]), \
             patch.object(main.manager, "enqueue_batch", side_effect=_capture):
            resp = client_as_admin.post("/api/update-db")
        assert resp.status_code == 200
        body = resp.json()
        assert body["batch_id"] == "batch-id-1"
        assert body["refreshed"] == 2
        assert seen["names"] == ["alpha", "beta"]

    def test_stream_invalid_ip_counted_in_done(self):
        """Invalid IP via stream: surfaces in done.invalid_lines, valid IPs still get rows."""
        resp = self.client.post(
            "/api/query/stream",
            json={"ips": ["not-an-ip", "8.8.8.8"]},
        )
        assert resp.status_code == 200
        events = [json.loads(l) for l in resp.iter_lines() if l.strip()]
        rows = [e for e in events if e["type"] == "row"]
        assert len(rows) == 1  # only the valid IP
        done = next(e for e in events if e["type"] == "done")
        assert done["invalid_lines"] == 1

    def test_stream_row_protocol_multi_ip(self):
        """v2: multiple IPs each get a row with contiguous idx."""
        resp = self.client.post(
            "/api/query/stream", json={"ips": ["8.8.8.8", "1.1.1.1"]})
        assert resp.status_code == 200
        events = [json.loads(l) for l in resp.iter_lines() if l.strip()]
        rows = [e for e in events if e["type"] == "row"]
        assert len(rows) == 2
        assert [r["idx"] for r in rows] == [0, 1]
        assert {r["result"]["ip"] for r in rows} == {"8.8.8.8", "1.1.1.1"}

    def test_stream_cap_rejects_over_500k(self):
        """cap = 500,000 expanded IPs (max single CIDR /14 = 262,144). Over → 400."""
        resp = self.client.post(
            "/api/query/stream",
            json={"ips": ["10.0.0.0/12"]},  # 1,048,576 > 500,000
        )
        assert resp.status_code == 400
        assert "500,000" in resp.json()["error"]["message"]

    def test_stream_invalid_utf8_body_400(self):
        """#1154 评审 P1:非 UTF-8 字节请求体 → 400(#1409 起 jiter 统一抛
        ValueError;标准库 json.loads 时代抛 UnicodeDecodeError,orjson 时代
        同样回 400——对外状态与文案不变)。"""
        resp = self.client.post(
            "/api/query/stream",
            content=b'{"ips": ["\xff"]}',
            headers={"x-ipradar-client": "web"},
        )
        assert resp.status_code == 400
        assert resp.json()["error"]["message"] == "Request body must be valid JSON"

    def test_stream_deeply_nested_body_400(self):
        """#1154 评审 P1:深嵌套 JSON → 400(jiter 嵌套上限约 200 层即抛
        ValueError;标准库 json.loads 时代抛 RecursionError,orjson 时代抛
        JSONDecodeError——对外状态不变)。"""
        resp = self.client.post(
            "/api/query/stream",
            content=b"[" * 2000,
            headers={"x-ipradar-client": "web"},
        )
        assert resp.status_code == 400

    def test_stream_lone_surrogate_escape_400(self):
        """#1409 评审 P2-2:孤立代理对转义 → 400 同文案(jiter 抛
        ValueError;标准库 json.loads 时代同样拒绝,状态与文案同改前)。"""
        resp = self.client.post(
            "/api/query/stream",
            content=b'{"ips": ["\\ud800"]}',
            headers={"x-ipradar-client": "web"},
        )
        assert resp.status_code == 400
        assert resp.json()["error"]["message"] == "Request body must be valid JSON"

    def test_stream_bare_nan_accepted_as_before(self):
        """#1409 评审 P2-2:裸 NaN 字面量 → 与改前(标准库 json.loads)
        同状态:jiter 缺省 allow_nan=True,照收进流(200,该行算无效输入)。"""
        resp = self.client.post(
            "/api/query/stream",
            content=b'{"ips": [NaN]}',
            headers={"x-ipradar-client": "web"},
        )
        assert resp.status_code == 200
        events = [json.loads(l) for l in resp.iter_lines() if l.strip()]
        done = next(e for e in events if e["type"] == "done")
        assert done["invalid_lines"] == 1

    def test_stream_huge_integer_accepted_as_before(self):
        """#1409 评审 P2-2:超出 float 精度的大整数 → 与改前同状态:jiter
        对整数精确、无精度损失,该行按无效 IP 进 invalid_lines(200 流)。"""
        resp = self.client.post(
            "/api/query/stream",
            content=b'{"ips": [123456789012345678901234567890]}',
            headers={"x-ipradar-client": "web"},
        )
        assert resp.status_code == 200
        events = [json.loads(l) for l in resp.iter_lines() if l.strip()]
        done = next(e for e in events if e["type"] == "done")
        assert done["invalid_lines"] == 1

    def test_stream_cidr_expands_to_rows(self):
        """CIDR input expands: /30 → 4 rows with contiguous idx, incl network+broadcast."""
        resp = self.client.post(
            "/api/query/stream",
            json={"ips": ["1.2.3.0/30"]},
        )
        assert resp.status_code == 200
        events = [json.loads(l) for l in resp.iter_lines() if l.strip()]
        rows = [e for e in events if e["type"] == "row"]
        assert len(rows) == 4
        assert [r["idx"] for r in rows] == [0, 1, 2, 3]
        ips = [r["result"]["ip"] for r in rows]
        assert ips == ["1.2.3.0", "1.2.3.1", "1.2.3.2", "1.2.3.3"]

    def test_stream_ipv6_counted_separately(self):
        """v6 支持后语义反转:裸 v6 行正常产出,ipv6_unsupported 恒 0(Q4)。
        原 /32 输入的 400 上限拒绝由 TestIPv6Routes.test_stream_huge_v6_cidr_400 覆盖。
        2001:db8::1 是文档段(reserved)——reserved 是结果不是跳过,照常出 row。"""
        resp = self.client.post(
            "/api/query/stream",
            json={"ips": ["2001:db8::1", "8.8.8.8"]},
        )
        assert resp.status_code == 200
        events = [json.loads(l) for l in resp.iter_lines() if l.strip()]
        rows = [e for e in events if e["type"] == "row"]
        assert len(rows) == 2
        done = next(e for e in events if e["type"] == "done")
        assert done["ipv6_unsupported"] == 0


class TestIPv6Routes:
    """v6 e2e:裸 v6 点查/CIDR 展开/400 上限/reserved stix(spec §4.4、Q4/Q5)。

    响应形状断言按 to_dict() 实际 schema 固化:country 是 MergedField dict
    (value/confidence/algorithm/sources),不是 geo.country_code;row 的
    result.ip 是压缩规范形 str(IPv6Address)(T9 ruling)。"""

    @pytest.fixture(autouse=True)
    def _db(self, tiny_db_v6):
        import main
        self.client = TestClient(main.app, headers=SAME_ORIGIN)

    def test_single_v6_lookup_200(self):
        resp = self.client.get("/api/lookup/2a00:1450:4001::42")
        assert resp.status_code == 200
        body = resp.json()
        assert body["ip"] == "2a00:1450:4001::42"   # Q5 压缩规范形
        assert body["country"]["value"] == "DE"
        assert body["threat"]["verdict"] == "benign"
        assert body["is_reserved"] is False

    def test_stream_bare_v6_flows(self):
        resp = self.client.post("/api/query/stream",
                                json={"ips": ["2a00:1450:4001::5", "8.8.8.8"]})
        assert resp.status_code == 200
        events = [json.loads(l) for l in resp.iter_lines() if l.strip()]
        rows = sorted((e for e in events if e["type"] == "row"),
                      key=lambda r: r["idx"])   # row 按完成序发,按 idx 复原
        assert len(rows) == 2
        assert rows[0]["result"]["ip"] == "2a00:1450:4001::5"
        assert rows[0]["result"]["country"]["value"] == "DE"
        assert rows[1]["result"]["country"]["value"] == "US"
        done = events[-1]
        assert done["ipv6_unsupported"] == 0                    # Q4 恒 0

    def test_stream_v6_cidr_expands(self):
        resp = self.client.post("/api/query/stream",
                                json={"ips": ["2a00:1450:4001::/120"]})  # 256 地址
        assert resp.status_code == 200
        events = [json.loads(l) for l in resp.iter_lines() if l.strip()]
        rows = [e for e in events if e["type"] == "row"]
        assert len(rows) == 256
        assert rows[0]["idx"] == 0 and rows[255]["idx"] == 255
        assert rows[0]["result"]["ip"] == "2a00:1450:4001::"    # T9: 压缩规范形
        assert rows[255]["result"]["ip"] == "2a00:1450:4001::ff"
        assert rows[0]["result"]["country"]["value"] == "DE"   # 段内全覆盖

    def test_stream_huge_v6_cidr_400(self):
        resp = self.client.post("/api/query/stream",
                                json={"ips": ["2a00:1450:4001::/64"]})
        assert resp.status_code == 400
        assert "500,000" in resp.json()["error"]["message"]               # 上限拒绝,非其他 400

    def test_v6_reserved_stix_400(self):
        resp = self.client.get("/api/lookup/::1/stix")
        assert resp.status_code == 400
        assert "reserved" in resp.json()["error"]["message"].lower()


def test_lookup_single_runs_via_to_thread(monkeypatch):
    """to_thread 生效证明:lookup 调用确实经过 asyncio.to_thread 分发。
    (不能靠线程名判定:TestClient 的 portal 线程本身就非 pytest 主线程。)"""
    import asyncio
    import main as main_mod
    from ipdb import load_db
    load_db()
    # 密闭:_coverage_building 走真 manager,早期 lifespan 测试残留的过期
    # 重建任务(测试环境双载 load_db 使个别源 unloaded)会误扣门。
    with patch.object(main_mod._cold_gate, "coverage_building", return_value=False):
        called_via = []
        orig_to_thread = asyncio.to_thread
        async def spy_to_thread(fn, *a, **kw):
            called_via.append(fn is main_mod._batch_pool.single_lookup)
            return await orig_to_thread(fn, *a, **kw)
        monkeypatch.setattr(asyncio, "to_thread", spy_to_thread)
        client = TestClient(main_mod.app, headers=SAME_ORIGIN)
        r = client.get("/api/lookup/8.8.8.8")
        assert r.status_code == 200
        assert called_via == [True]


def test_lookup_stix_runs_via_to_thread(monkeypatch):
    """终审 #4:stix 端点的 lookup 同样经 asyncio.to_thread 分发。
    断言只看分发不看响应体:stix2 未装时端点 501(装了 200),分发已在
    to_stix_bundle 之前完成;reserved IP(如 10.x)在 lookup 之后 400,
    同样先经过 to_thread — 用 8.8.8.8 保证 lookup 本身成功。"""
    import asyncio
    import main as main_mod
    from ipdb import load_db
    load_db()
    with patch.object(main_mod._cold_gate, "coverage_building", return_value=False):
        called_via = []
        orig_to_thread = asyncio.to_thread
        async def spy_to_thread(fn, *a, **kw):
            called_via.append(fn is main_mod._batch_pool.single_lookup)
            return await orig_to_thread(fn, *a, **kw)
        monkeypatch.setattr(asyncio, "to_thread", spy_to_thread)
        client = TestClient(main_mod.app, headers=SAME_ORIGIN)
        r = client.get("/api/lookup/8.8.8.8/stix")
        assert r.status_code in (200, 501)   # 200=stix2 已装;501=未装(分发不涉响应体)
        assert called_via == [True]


class _GateSrc:
    """Fake registry source for gate tests: name + health().loaded."""

    def __init__(self, name, loaded):
        self.name = name
        self._loaded = loaded

    def health(self):
        return SimpleNamespace(loaded=self._loaded)


class TestWarmingUpGate:
    """Cold-start gate: query endpoints 503 + db-status warming_up field.

    ── 门控状态矩阵（收口工件, 2026-08-18）───────────────────────────
    入口（cold 线程 / update-db 重试 / 单源更新 / PATCH-enable / 调度
    器）全部汇聚到同一探测 _coverage_building()；矩阵以探测所见状态
    为准，不逐入口造测试。可达格共 10，每格一钉：

    #   状态                                  判定               钉
    1   无 enabled 源                         503 no-sources     all_sources_disabled_honest
    2   unloaded + 冷启动窗内                 503 warming        query_endpoints_503_when_db_not_loaded
    3   unloaded + 重建新段(过期窗惰性重臂)   503 warming        unloaded_rebuild_refreshes_stale_deadline
    4   loaded + 新段覆盖构建、窗内           503 warming        integral_window_503_while_coverage_building
    5   loaded + 重建目标全部已载(例行刷新)   放行(永不门)       loaded_source_refresh_never_gates
    6   loaded + 续段、窗已过期               放行(超时即放行)   deadline_releases_gate_even_while_building
    7   loaded + 温启动新段(False→True 首臂)  503 有界           warm_boot_rebuild_hold_is_deadline_bounded
    8   loaded + day-2 新段(过期窗重臂)       503 warming        day2_rebuild_arms_fresh_window
    9   loaded + 续段、newcomer 加入(窗已过)  放行(继承段时钟)   overlapping_newcomer_inherits_episode_clock
    10  loaded + 无构建(settled)             放行               query_endpoints_pass_when_db_loaded

    裁决记录:
    · #9 继承段时钟(2026-08-18): 段时钟属「连续构建期」而非单源——
      按源/按 enqueue 重臂会复活 toggle 滑窗楔死(disable/re-enable 循
      环无限推迟放行)；「超时即放行」优先于每源新窗。
    · _db_ready() 全局突变无锁: 并发 probe 在 False→True 沿最坏产生
      μs 级 deadline 偏移(单进程部署)，接受，不加锁。
    """

    @classmethod
    def setup_class(cls):
        import main
        cls.client = TestClient(main.app, headers=SAME_ORIGIN)

    def setup_method(self):
        """Default per-test module state: no armed build window (deadline
        infinite — warm view), no build episode in progress. Saved/restored
        so a test that arms the window can never leak it into other files."""
        import math
        import main
        self._orig_deadline = main._cold_gate.deadline
        self._orig_episode = main._cold_gate.episode
        main._cold_gate.deadline = math.inf
        main._cold_gate.episode = False

    def teardown_method(self):
        import main
        main._cold_gate.deadline = self._orig_deadline
        main._cold_gate.episode = self._orig_episode

    def test_db_status_has_warming_up_field(self):
        resp = self.client.get("/api/db-status")
        assert resp.status_code == 200
        assert "warming_up" in resp.json()

    def test_query_endpoints_503_when_db_not_loaded(self):
        """When db_loaded() is False, all 4 query endpoints return 503."""
        import main
        with patch("ipdb._registry.db_loaded", return_value=False):
            # /api/query/stream
            r1 = self.client.post("/api/query/stream", json={"ips": ["8.8.8.8"]})
            assert r1.status_code == 503
            assert "warming up" in r1.json()["error"]["message"].lower()
            assert r1.headers["x-ipradar-reason"] == "warming"
            # /api/upload/stream
            r2 = self.client.post("/api/upload/stream",
                                  files={"file": ("ips.txt", b"8.8.8.8\n", "text/plain")})
            assert r2.status_code == 503
            # /api/lookup/{ip}
            r3 = self.client.get("/api/lookup/8.8.8.8")
            assert r3.status_code == 503
            # /api/lookup/{ip}/stix
            r4 = self.client.get("/api/lookup/8.8.8.8/stix")
            assert r4.status_code == 503

    def test_query_endpoints_pass_when_db_loaded(self):
        """When db_loaded() is True (and no coverage is being built), query
        endpoints proceed past the gate. _coverage_building is patched False
        for hermeticity — earlier tests running the real lifespan enqueue
        real stale-rebuild tasks on the singleton manager."""
        import main
        # load_db so lookup() won't raise RuntimeError; patch db_loaded True
        from ipdb import load_db
        load_db()
        with patch("ipdb._registry.db_loaded", return_value=True), \
             patch.object(main._cold_gate, "coverage_building", return_value=False):
            r = self.client.get("/api/lookup/8.8.8.8")
            assert r.status_code == 200

    def test_non_query_endpoints_not_gated(self, client_as_admin):
        """db-status, tasks, sources, update-db remain reachable when warming.
        Task 3 起 tasks/update-db 要超管,2026-09-22 审计 F5 起 sources 同样
        → 用登录 client 验 ready 门;db-status 仍公共可匿名。"""
        import main
        with patch("ipdb._registry.db_loaded", return_value=False):
            assert self.client.get("/api/db-status").status_code == 200
            assert client_as_admin.get("/api/tasks").status_code == 200
            assert client_as_admin.get("/api/sources").status_code == 200

    def test_integral_window_503_while_coverage_building(self):
        """Regression (integral gate): once the first source's rebuild flips
        db_loaded() True, ALL query endpoints STILL return 503 while
        coverage is being built within the deadline. The pre-gate code
        released here and served partial-coverage verdicts (malicious IPs
        read clean)."""
        import main
        from ipdb import load_db
        load_db()  # real readers exist so the post-settle lookup returns 200
        main._cold_gate.deadline = time.time() + 600
        with patch("ipdb._registry.db_loaded", return_value=True), \
             patch.object(main._cold_gate, "coverage_building", return_value=True):
            r1 = self.client.post("/api/query/stream", json={"ips": ["8.8.8.8"]})
            assert r1.status_code == 503
            r2 = self.client.post("/api/upload/stream",
                                  files={"file": ("ips.txt", b"8.8.8.8\n", "text/plain")})
            assert r2.status_code == 503
            r3 = self.client.get("/api/lookup/8.8.8.8")
            assert r3.status_code == 503
            r4 = self.client.get("/api/lookup/8.8.8.8/stix")
            assert r4.status_code == 503
        # build settles → gate opens
        with patch("ipdb._registry.db_loaded", return_value=True), \
             patch.object(main._cold_gate, "coverage_building", return_value=False):
            r5 = self.client.get("/api/lookup/8.8.8.8")
            assert r5.status_code == 200

    def test_db_status_warming_up_tracks_integral_gate(self):
        """db-status warming_up reflects the integral gate: True mid-build
        even when db_loaded() is already True; False once the build settles."""
        import main
        main._cold_gate.deadline = time.time() + 600
        with patch("ipdb._registry.db_loaded", return_value=True), \
             patch.object(main._cold_gate, "coverage_building", return_value=True):
            resp = self.client.get("/api/db-status")
            assert resp.status_code == 200
            assert resp.json()["warming_up"] is True
        with patch("ipdb._registry.db_loaded", return_value=True), \
             patch.object(main._cold_gate, "coverage_building", return_value=False):
            resp = self.client.get("/api/db-status")
            assert resp.status_code == 200
            assert resp.json()["warming_up"] is False

    def test_deadline_releases_gate_even_while_building(self):
        """超时即放行 (grilled decision): a CONTINUING build episode past its
        deadline releases — the episode-start re-arm must not slide the
        window forever (a paused build still releases at its deadline)."""
        import main
        from ipdb import load_db
        load_db()
        main._cold_gate.episode = True     # episode already in progress
        main._cold_gate.deadline = time.time() - 1  # already elapsed
        with patch("ipdb._registry.db_loaded", return_value=True), \
             patch.object(main._cold_gate, "coverage_building", return_value=True):
            r = self.client.get("/api/lookup/8.8.8.8")
            assert r.status_code == 200

    def test_warm_boot_rebuild_hold_is_deadline_bounded(self):
        """Regression (round-3 F1): a warm-boot rebuild (PATCH-enable of a
        not-yet-loaded source) must get a finite window — previously the
        deadline stayed math.inf and a paused build held 503 forever."""
        import math
        import main
        # warm view: deadline never armed (inf), no episode
        with patch("ipdb._registry.db_loaded", return_value=True), \
             patch.object(main._cold_gate, "coverage_building", return_value=True):
            r = self.client.get("/api/lookup/8.8.8.8")
            assert r.status_code == 503                    # held...
            assert main._cold_gate.deadline != math.inf        # ...but bounded
            # episode continues, window elapses → releases (pause wedge ends)
            main._cold_gate.deadline = time.time() - 1
            r2 = self.client.get("/api/lookup/8.8.8.8")
            assert r2.status_code == 200

    def test_day2_rebuild_arms_fresh_window(self):
        """Regression (round-3 F2): after the cold window naturally elapsed
        (day-2 of a long-lived deployment), a rebuild of a not-yet-loaded
        source must arm a fresh window and hold — previously the stale
        deadline let mid-build queries serve partial-coverage verdicts."""
        import main
        main._cold_gate.deadline = time.time() - 86400        # yesterday's window
        with patch("ipdb._registry.db_loaded", return_value=True), \
             patch.object(main._cold_gate, "coverage_building", return_value=True):
            r = self.client.get("/api/lookup/8.8.8.8")
            assert r.status_code == 503                    # no partial verdicts
            assert main._cold_gate.deadline > time.time()      # fresh window armed

    def test_unloaded_rebuild_refreshes_stale_deadline(self):
        """Regression (review F1): a rebuild starting from zero coverage
        (Retry / PATCH-enable / scheduler — any door; the gate is
        state-driven) must hold the integral window even after the original
        cold deadline went stale: the first probe lazily re-arms it, so the
        gate stays closed when the first source's rebuild flips
        db_loaded() True mid-rebuild."""
        import main
        with patch("ipdb._registry.db_loaded", return_value=False), \
             patch.object(main._cold_gate, "coverage_building", return_value=True), \
             patch.object(main._cold_gate, "window_sec", return_value=600):
            main._cold_gate.deadline = time.time() - 1  # stale
            r = self.client.get("/api/lookup/8.8.8.8")
            assert r.status_code == 503
            assert main._cold_gate.deadline > time.time()  # lazily re-armed
        # first source lands → still held within the fresh window
        with patch("ipdb._registry.db_loaded", return_value=True), \
             patch.object(main._cold_gate, "coverage_building", return_value=True):
            r2 = self.client.get("/api/lookup/8.8.8.8")
            assert r2.status_code == 503

    def test_all_sources_disabled_honest_503_not_warming(self):
        """Regression (review #3): zero enabled sources must not report
        'warming up' forever with a dead retry — queries get an honest
        no-sources 503 (machine-readable header) and warming_up stays False
        so the banner hides."""
        with patch("ipdb._registry.enabled_sources", return_value=[]):
            r = self.client.post("/api/query/stream", json={"ips": ["8.8.8.8"]})
            assert r.status_code == 503
            assert "no data sources enabled" in r.json()["error"]["message"]
            assert r.headers["x-ipradar-reason"] == "no-sources"
            resp = self.client.get("/api/db-status")
            assert resp.status_code == 200
            assert resp.json()["warming_up"] is False

    def test_loaded_source_refresh_never_gates(self):
        """Matrix cell 5: routine refresh of an already-loaded source never
        holds the gate — settled coverage (every loaded source but the one
refreshing) stays
        servable while its rebuild runs. Uses the REAL _coverage_building()
        (only the ingredients are patched) so the semantics themselves are
        pinned: active offline tasks whose targets all have loaded readers
        are not coverage-building."""
        import main
        from ipdb import load_db
        load_db()
        srcs = [_GateSrc("a", True), _GateSrc("b", True)]
        calls = []

        def fake_active(source_filter=None):
            calls.append(source_filter)
            # tasks ARE running, but every target is loaded → filter empties
            if source_filter is None:
                return True
            return False

        with patch("ipdb._registry.db_loaded", return_value=True), \
             patch("ipdb._registry.enabled_sources", return_value=srcs), \
             patch.object(main._cold_gate, "tasks_active", side_effect=fake_active):
            r = self.client.get("/api/lookup/8.8.8.8")
        assert r.status_code == 200
        # the loaded-set filter was actually consulted, not skipped
        assert calls[-1] is not None

    def test_overlapping_newcomer_inherits_episode_clock(self):
        """Matrix cell 9 (ruling 2026-08-18): a new rebuild joining a
        CONTINUING episode (the probe never saw the build stop — no
        False→True transition) inherits the episode's clock; if that window
        already elapsed, the newcomer's coverage gap serves immediately and
        NO fresh window is armed. Re-arming per source/enqueue would
        resurrect the toggle-slide wedge (disable/re-enable loops
        postponing release forever)."""
        import main
        from ipdb import load_db
        load_db()
        main._cold_gate.episode = True          # continuing episode
        expired = time.time() - 10
        main._cold_gate.deadline = expired
        built = {"b"}                          # uncovered source being built

        def fake_active(source_filter=None):
            if source_filter is None:
                return bool(built)
            return any(source_filter(n) for n in built)

        srcs = [_GateSrc("a", True), _GateSrc("b", False)]
        with patch("ipdb._registry.db_loaded", return_value=True), \
             patch("ipdb._registry.enabled_sources", return_value=srcs), \
             patch.object(main._cold_gate, "tasks_active", side_effect=fake_active):
            r1 = self.client.get("/api/lookup/8.8.8.8")
            assert r1.status_code == 200            # expired window releases
            assert main._cold_gate.deadline == expired  # no re-arm mid-episode

            # newcomer: source c flips to uncovered-building mid-episode
            built.add("c")
            srcs.append(_GateSrc("c", False))
            r2 = self.client.get("/api/lookup/8.8.8.8")
            assert r2.status_code == 200            # inherits episode clock
            assert main._cold_gate.deadline == expired  # still no fresh window


class TestLifespanColdStartNonBlocking:
    """Cold-start lifespan must not block: background thread started, HTTP up."""

    def setup_method(self):
        """The cold-branch test runs the REAL _startup(), which arms a
        finite build deadline — reset to inf (and clear any episode) so no
        armed window leaks into the next test."""
        import math
        import main
        main._cold_gate.deadline = math.inf
        main._cold_gate.episode = False

    def teardown_method(self):
        import math
        import main
        main._cold_gate.deadline = math.inf
        main._cold_gate.episode = False

    def test_cold_start_branch_starts_background_thread(self, monkeypatch):
        """When _is_cold_start() is True, lifespan yields without waiting on
        the batch. The background thread is started and runs _cold_start_background."""
        import main
        import startup
        from unittest.mock import patch, MagicMock

        started = threading.Event()
        bg_release = threading.Event()
        def _fake_background():
            started.set()
            # 握手:原 sleep(0.2) 只是把「批次在跑」这个状态摆一会儿给上面
            # 的非阻塞断言用;现在替身等主线程验完(HTTP 可达 + 线程已起)
            # 再放行,窗口由事件保证,不靠 0.2 秒的墙钟余量。
            bg_release.wait(10)

        # 调度器不装配:走 _ensure_refresh_scheduler 自己的开关(原先对它打私名桩,
        # #557 基线只降不升),冷启动分支下同样不建刷新调度器。
        monkeypatch.setenv("IPRADAR_AUTO_REFRESH", "0")
        with patch.object(startup, "_is_cold_start", return_value=True), \
             patch.object(startup, "_cold_start_background", _fake_background):
            with TestClient(main.app) as client:
                # HTTP 立即可达(非阻塞证据)
                assert client.get("/api/db-status").status_code == 200
                # 后台线程已启动
                assert started.is_set(), "background thread not started before yield"
                bg_release.set()

    def test_warm_branch_sets_no_explicit_ready_flag(self):
        """Warm path still works (load_db already makes db_loaded True)."""
        import main
        import startup
        from ipdb import load_db
        # 密闭:真 _startup_warm 会 enqueue_stale 重建任务,测试环境双载
        # load_db 使个别源 unloaded → 真 _coverage_building 误判扣门。
        # 生产单载下这些源 loaded,重建不扣门。
        # enqueue_stale 打桩(#611 评审):不打桩时真 _startup_warm 会往单例
        # manager 排几十条补账任务,其中三条会真 urlopen 情报源站——与
        # pytest.ini 头注「urlopen/requests 已全数 patch/mock」相悖;
        # 卸载夹具(_drain_singleton_manager)只做保险。写法同 test_startup.py。
        with patch.object(startup, "_is_cold_start", return_value=False), \
             patch.object(main._cold_gate, "coverage_building", return_value=False), \
             patch.object(main.manager, "enqueue_stale"):
            with TestClient(main.app) as client:
                load_db()  # warm path 走 _startup_warm → load_db
                r = client.get("/api/db-status")
                assert r.status_code == 200
                assert r.json()["warming_up"] is False


class TestDbStatusStaleSources:
    """#860:db-status 带过期源名单(stale_sources 前 5 + stale_source_count
    总数),与 is_stale 同谓词、同收窄面。前端凭它报「N 个源过期(名单)」。"""

    @classmethod
    def setup_class(cls):
        import main
        cls.client = TestClient(main.app, headers=SAME_ORIGIN)

    @staticmethod
    def _src(name, stale):
        # _GateSrc 同款假源;get_status 还要 last_updated/record_count/
        # covered_v6_nets,给齐避免 AttributeError。
        from types import SimpleNamespace
        return SimpleNamespace(
            name=name,
            health=lambda n=name, s=stale: SimpleNamespace(
                name=n, loaded=True, record_count=10,
                last_updated="2026-06-20T00:00:00Z", is_stale=s,
                covered_ips=0, covered_v6_nets=0))

    def _install(self, specs):
        from ipdb import _registry
        # registry_snapshot_restore(autouse)卸载时按快照恢复,免手工还原
        _registry.install_sources([self._src(n, s) for n, s in specs])

    def test_one_stale_source(self):
        """一个源过期:is_stale=True + 名单单条 + 计数 1(#860 两种响应之一)。"""
        self._install([("a_src", False), ("b_src", True), ("c_src", False)])
        resp = self.client.get("/api/db-status")
        assert resp.status_code == 200
        body = resp.json()
        assert body["is_stale"] is True
        assert body["stale_sources"] == ["b_src"]
        assert body["stale_source_count"] == 1

    def test_all_fresh(self):
        """全新鲜:名单空 + 计数 0 + is_stale=False(#860 两种响应之二)。"""
        self._install([("a_src", False), ("b_src", False)])
        resp = self.client.get("/api/db-status")
        assert resp.status_code == 200
        body = resp.json()
        assert body["is_stale"] is False
        assert body["stale_sources"] == []
        assert body["stale_source_count"] == 0

    def test_more_than_five_truncated_names_full_count(self):
        """7 个过期:名单只回前 5 个(源目录序),计数仍是总数 7。"""
        self._install([(f"s{i}", True) for i in range(7)])
        resp = self.client.get("/api/db-status")
        assert resp.status_code == 200
        body = resp.json()
        assert body["stale_sources"] == ["s0", "s1", "s2", "s3", "s4"]
        assert body["stale_source_count"] == 7
        assert body["is_stale"] is True


class TestDbStatusRebuildPending:
    """#1985:db-status 带 rebuild_pending_count = sources_needing_rebuild()
    的长度。与 stale_source_count 不同谓词:物化落后(needs_convert:ptr
    缺失 / .rev 过代 / 数据变)≠ 原始件过期(下载鲜度)。只回计数不回
    名单:私源名不向未点名者泄露(soft 收窄哲学),队列名单位息价值低。
    """

    @classmethod
    def setup_class(cls):
        import main
        cls.client = TestClient(main.app, headers=SAME_ORIGIN)

    @staticmethod
    def _src(name, tmp_path, needs_rebuild):
        # health() 面照 TestDbStatusStaleSources._src(get_status 还要
        # last_updated/record_count 等);物化面给真文件路径:_path 存在
        # + _lmdb_base 的 ptr 缺失 → needs_convert True(#1985 红样)。
        from types import SimpleNamespace
        kwargs = dict(
            name=name,
            health=lambda n=name: SimpleNamespace(
                name=n, loaded=True, record_count=10,
                last_updated="2026-06-20T00:00:00Z", is_stale=False,
                covered_ips=0, covered_v6_nets=0),
            lmdb_backed=True, _lmdb6_base=None,
        )
        if needs_rebuild:
            raw = tmp_path / f"{name}.raw"
            raw.write_text("1.2.3.0/24\n")
            kwargs["_path"] = raw
            kwargs["_lmdb_base"] = tmp_path / f"{name}.lmdb"  # ptr 缺失
        else:
            kwargs["_path"] = None
            kwargs["_lmdb_base"] = None
        return SimpleNamespace(**kwargs)

    def _install(self, tmp_path, specs):
        from ipdb import _registry
        _registry.install_sources(
            [self._src(n, tmp_path, s) for n, s in specs])

    def test_one_source_needing_rebuild(self, tmp_path):
        """一个源物化落后(ptr 缺失):计数 1。修前 KeyError → 红。"""
        self._install(tmp_path, [("a_src", False), ("b_src", True)])
        resp = self.client.get("/api/db-status")
        assert resp.status_code == 200
        assert resp.json()["rebuild_pending_count"] == 1

    def test_no_source_needing_rebuild(self, tmp_path):
        """全部物化齐:计数 0。"""
        self._install(tmp_path, [("a_src", False), ("b_src", False)])
        resp = self.client.get("/api/db-status")
        assert resp.status_code == 200
        assert resp.json()["rebuild_pending_count"] == 0

    def test_read_error_reports_null_not_500(self, tmp_path, monkeypatch):
        """review-1990 P2-2:读侧抛 OSError → 仍 200、字段回 None。
        本端点同时是容器健康检查地址(docker healthcheck 每 30 秒、
        retries=3),连续 500 会被判 unhealthy;同 failure_summary 段
        兑错哲学。修前直接抛 → 500 → 红。"""
        from ipdb import _registry
        self._install(tmp_path, [("a_src", False), ("b_src", True)])

        def boom(_src):
            raise OSError("ptr stat failed")

        monkeypatch.setattr(_registry, "needs_rebuild_of", boom)
        resp = self.client.get("/api/db-status")
        assert resp.status_code == 200
        assert resp.json()["rebuild_pending_count"] is None


# ── request body limits(防未认证 OOM:body 必须在进内存前被拒)──


def _client_ready():
    import main
    from ipdb import load_db
    load_db()                              # 前序测试可能动过库状态,重开
    return TestClient(main.app, headers=SAME_ORIGIN)


def test_query_stream_oversized_content_length_rejected_before_body():
    client = _client_ready()
    r = client.post("/api/query/stream",
                    content=b"",
                    headers={"Content-Length": str(60 * 1024 * 1024)})
    assert r.status_code == 413  # #1769:大小拒换 413
    assert "exceed" in r.json()["error"]["message"].lower()


def test_upload_stream_oversized_content_length_rejected_before_body():
    client = _client_ready()
    r = client.post("/api/upload/stream",
                    content=b"",
                    headers={"Content-Length": str(60 * 1024 * 1024)})
    assert r.status_code == 413  # #1769:大小拒换 413


def test_query_stream_non_list_ips_returns_400_not_500():
    import main
    from ipdb import load_db
    load_db()
    with patch("ipdb._registry.db_loaded", return_value=True), \
         patch.object(main._cold_gate, "coverage_building", return_value=False):
        client = TestClient(main.app, headers=SAME_ORIGIN)
        r = client.post("/api/query/stream", json={"ips": 5})
        assert r.status_code == 400


def test_read_upload_capped_aborts_mid_stream():
    """分块累计读取:超 cap 在读到第 N 块时立即 413(#1769;chunked 传输绕过
    Content-Length 的洞由这条路堵住)。"""
    import asyncio
    import pytest
    from fastapi import HTTPException
    from routers.stream import _read_upload_capped

    class _FakeFile:
        def __init__(self, chunks):
            self._chunks = list(chunks)
        async def read(self, n=-1):
            return self._chunks.pop(0) if self._chunks else b""

    f = _FakeFile([b"a" * 6, b"b" * 6])       # 12B 总量,cap=10
    with pytest.raises(HTTPException) as ei:
        asyncio.run(_read_upload_capped(f, cap=10))
    assert ei.value.status_code == 413  # #1769:路由内超限同换 413
    # 未超限:全部块拼回
    f2 = _FakeFile([b"a" * 6, b"b" * 3])
    assert asyncio.run(_read_upload_capped(f2, cap=10)) == b"a" * 6 + b"b" * 3


# ── #1152 CSV 上传边角:BOM 首键、大写 .CSV 后缀 ──


def test_upload_first_cols_utf8_sig_bom_decoded_away():
    """#1152-1:utf-8-sig(BOM 开头)保存的文件,首键不再带 BOM 判无效。"""
    from routers.stream import _decode_upload_lines, _upload_first_cols
    from ipdb._cidr import expand_inputs
    content = "8.8.8.8,comment\n1.1.1.1,other\n".encode("utf-8-sig")
    lines = _decode_upload_lines(content)
    assert lines == ["8.8.8.8,comment", "1.1.1.1,other"]
    # P2 修正:断言走一遍解码 + 切列的真实产物,不再对手写列表调 expand_inputs
    first_cols, truncated = _upload_first_cols(
        content.decode("utf-8-sig"), "ips.csv")
    assert expand_inputs(first_cols).invalid == 0 and truncated == 2


def test_upload_first_cols_uppercase_csv_suffix_reads_first_column():
    """#1152-2:大写 .CSV 后缀同样走首列路径。"""
    from routers.stream import _upload_first_cols
    assert _upload_first_cols(
        "8.8.8.8,comment\n9.9.9.9,x", "ips.CSV") == (["8.8.8.8", "9.9.9.9"], 2)
    # 小写 .csv 与无后缀行为不变
    assert _upload_first_cols("8.8.8.8,c", "ips.csv") == (["8.8.8.8"], 1)
    assert _upload_first_cols("8.8.8.8,c", "ips.txt") == (["8.8.8.8,c"], 0)


def test_upload_route_uppercase_csv_bom_first_key_accepted():
    """#1152-P2:路由级 —— 带 BOM 的大写 .CSV 上传,首键被接受(无效行数 0)。
    覆盖 backend/routers/stream.py 路由里 _decode_upload_lines + _upload_first_cols 两处调用点(#991 合流后首列解析改走标准库 csv.reader)。"""
    client = _client_ready()
    content = "8.8.8.8,comment\n1.1.1.1,other\n".encode("utf-8-sig")
    resp = client.post("/api/upload/stream",
                       files={"file": ("ips.CSV", content, "text/csv")})
    assert resp.status_code == 200
    events = [json.loads(l) for l in resp.iter_lines() if l.strip()]
    done = next(e for e in events if e["type"] == "done")
    assert done["invalid_lines"] == 0


# ── chunked body 封顶(无 Content-Length 的流,body 进内存前必须被拒)──


class _FakeStreamRequest:
    """starlette Request 的最小替身:只提供 stream() 异步分块。"""

    def __init__(self, chunks):
        self._chunks = chunks

    async def stream(self):
        for c in self._chunks:
            yield c


def test_read_body_capped_allows_under_and_rejects_over():
    """_read_body_capped:cap 内拼回完整 body;超 cap 立即 400,不落剩余块。"""
    import asyncio
    import pytest
    from fastapi import HTTPException
    import routers.stream

    got = asyncio.run(
        routers.stream._read_body_capped(_FakeStreamRequest([b'{"a":', b' 1}']), 100))
    assert got == b'{"a": 1}'
    with pytest.raises(HTTPException) as ei:
        asyncio.run(routers.stream._read_body_capped(
            _FakeStreamRequest([b"x" * 60]), 50))
    assert ei.value.status_code == 413  # #1769:路由内超限同换 413


def test_query_stream_chunked_json_over_cap_rejected():
    """集成:query body 超过路由内封顶即 400(模拟 chunked 绕过 CL 中间件:
    TestClient 一定带 Content-Length,故缩小 cap 触发路由内同一条封顶路径)。"""
    import routers.stream as m
    client = _client_ready()
    old_cap = m.MAX_UPLOAD_BYTES
    m.MAX_UPLOAD_BYTES = 16
    try:
        r = client.post("/api/query/stream", json={"ips": ["8.8.8.8"]})
        assert r.status_code == 413  # #1769
        assert "exceed" in r.json()["error"]["message"].lower()
    finally:
        m.MAX_UPLOAD_BYTES = old_cap


def test_get_lookup_classified_ip_details_is_list(tmp_path, monkeypatch):
    """回归(#41 response_model 埋雷):ClassificationOut.details 曾误声明 dict,
    任何分类命中的 GET 单查都 ResponseValidationError 500(UI 走 stream 端点
    绕过 response_model,故潜伏未爆)。契约 = list(前端 ClassificationDetail[])。"""
    import main
    from ipdb import _registry
    from ipdb._sources._lmdb import rebuild_lmdb
    envs = []
    rebuild_lmdb(
        [("9.9.9.0/24", [{"classification_type": "blacklist",
                          "verdict": "malicious", "reliability": 0.5,
                          "tags": ["binarydefense"]}])],
        tmp_path / "binarydefense_banlist.txt.lmdb", lambda e, d: envs.append(e))
    envs[0].close()
    monkeypatch.setenv("IP_RADAR_DATA_DIR", str(tmp_path))
    _registry.install_sources(_registry.discover_sources(tmp_path))
    # tiny_db(autouse)已把 _registry.load_db 换成 lambda — 逐源直 load
    for s in _registry.sources():
        try:
            s.load()
        except Exception:
            pass
    monkeypatch.setattr(_registry, "load_db", lambda: None)
    c = TestClient(main.app, headers=SAME_ORIGIN)   # 不用 with:避免 lifespan 重置(同类既有测试同款)
    # 同文件早先测试可能在 manager 留在途任务并武装 build-window → 503 warming;
    # 本测试目标是序列化契约非门控:掐断 coverage-building 恒 False
    # (同时断掉 re-arm 与 hold 两个分支)
    monkeypatch.setattr(main._cold_gate, "coverage_building", lambda: False)
    r = c.get("/api/lookup/9.9.9.9")
    assert r.status_code == 200, r.text
    det = r.json()["classifications"]["blacklist"]["details"]
    assert isinstance(det, list) and det[0]["source"] == "binarydefense"
    assert det[0]["verdict"] == "malicious"
    assert r.json()["classifications"]["blacklist"]["has_archive"] is False


# ── #991 CSV 上传逗号截断:.csv 用 csv.reader 取首列,引号字段不截断 ──


def _parse_stream(lines):
    import orjson
    return [orjson.loads(l) for l in lines.splitlines() if l.strip()]


def test_upload_csv_quoted_comma_url_kept_whole():
    """#991 红绿:.csv 上传带引号逗号 URL,首列按 CSV 规则解析,
    键值不被逗号截断;余列非空的行计入 done.csv_truncated_lines。"""
    import main
    from ipdb import load_db
    load_db()
    body = '"https://example.com/a,b",extra\n8.8.8.8,comment\n'
    with patch("ipdb._registry.db_loaded", return_value=True), \
         patch.object(main._cold_gate, "coverage_building", return_value=False):
        client = TestClient(main.app, headers=SAME_ORIGIN)
        r = client.post("/api/upload/stream",
                        files={"file": ("a.csv", body.encode(), "text/csv")})
    assert r.status_code == 200
    events = _parse_stream(r.text)
    done = [e for e in events if e["type"] == "done"][-1]
    rows = [e for e in events if e["type"] == "row"]
    raws = [row["result"].get("raw") for row in rows]
    ips = [row["result"].get("ip") for row in rows]
    assert '"https://example.com/a,b"' not in raws
    assert "https://example.com/a,b" in raws
    assert "8.8.8.8" in ips
    assert done["csv_truncated_lines"] == 2


def test_upload_csv_no_extra_columns_omits_truncated_field():
    """纯单列 .csv(引号字段也不带余列)不带 csv_truncated_lines 键,
    与纯 IP 批次字节口径一致。"""
    import main
    from ipdb import load_db
    load_db()
    body = '"https://example.com/a,b"\n8.8.8.8\n'
    with patch("ipdb._registry.db_loaded", return_value=True), \
         patch.object(main._cold_gate, "coverage_building", return_value=False):
        client = TestClient(main.app, headers=SAME_ORIGIN)
        r = client.post("/api/upload/stream",
                        files={"file": ("a.csv", body.encode(), "text/csv")})
    assert r.status_code == 200
    events = _parse_stream(r.text)
    done = [e for e in events if e["type"] == "done"][-1]
    assert "csv_truncated_lines" not in done
    raws = [e["result"].get("raw") for e in events if e["type"] == "row"]
    assert "https://example.com/a,b" in raws


def test_upload_txt_keeps_whole_line_regression():
    """非 .csv 文件整行一个键(含逗号),不受 CSV 首列逻辑影响。"""
    import main
    from ipdb import load_db
    load_db()
    with patch("ipdb._registry.db_loaded", return_value=True), \
         patch.object(main._cold_gate, "coverage_building", return_value=False):
        client = TestClient(main.app, headers=SAME_ORIGIN)
        r = client.post("/api/upload/stream",
                        files={"file": ("a.txt", b"https://example.com/a,b\n", "text/plain")})
    assert r.status_code == 200
    events = _parse_stream(r.text)
    done = [e for e in events if e["type"] == "done"][-1]
    assert "csv_truncated_lines" not in done
    raws = [e["result"].get("raw") for e in events if e["type"] == "row"]
    assert "https://example.com/a,b" in raws


def test_upload_csv_line_with_nul_counts_invalid():
    """.csv 上传含 NUL 字节的行:该行计入 invalid_lines、接口 200。
    (2026-12-16 实测,#1175 收尾:本仓 venv Python 3.12 的 csv.reader
    去掉 replace("\\0", "") 后本测试仍通过,不再抛 NUL 的 csv.Error;
    测试保留的是「NUL 行计无效、不 500」这一行为口径。)"""
    import main
    from ipdb import load_db
    load_db()
    body = b"##\x00#\n"  # NUL 在行中,去掉后键 "###" 仍认不出 → 计无效行
    with patch("ipdb._registry.db_loaded", return_value=True), \
         patch.object(main._cold_gate, "coverage_building", return_value=False):
        client = TestClient(main.app, headers=SAME_ORIGIN)
        r = client.post("/api/upload/stream",
                        files={"file": ("a.csv", body, "text/csv")})
    assert r.status_code == 200
    events = _parse_stream(r.text)
    done = [e for e in events if e["type"] == "done"][-1]
    assert done["invalid_lines"] == 1


def test_upload_csv_field_over_131072_returns_400():
    """#1175 红绿:单个 CSV 字段超过标准库字段上限(131072 字符)时
    csv.reader 抛 csv.Error,修复前匿名上传接口 500;修复后回 400,
    文案是不带具体原因的通用说法(修批 P2)。"""
    client = _client_ready()
    body = ("a" * 140000 + ",x\n8.8.8.8\n").encode()
    resp = client.post("/api/upload/stream",
                       files={"file": ("big.csv", body, "text/csv")})
    assert resp.status_code == 400
    # #1175 修批 P2:csv.Error 不止字段超长一种(裸 \r 的「未加引号字段
    # 里有换行」),文案不带具体原因,免得用户照提示缩短字段仍解决不了。
    assert "CSV could not be parsed" in resp.text


def test_upload_first_cols_does_not_materialize_rows(monkeypatch):
    """#1175 修批 P1 红绿:_upload_first_cols 必须直接迭代 csv.reader,
    不许 list() 物化——16MB 上限内全打逗号的 CSV 会被物化成巨大列表
    (演示站 2GB 内存)。行对象做成带 __del__ 的子类,统计「同一时刻
    存活行数」峰值:直接迭代时同一时刻至多「上一行 + 正在构造的
    新行」两行(有界常数);list() 物化时全部行同时存活,峰值与
    总行数成正比(本例 1000 行 → 峰值 1000)。判据 peak <= 2。"""
    import csv as csv_mod
    import routers.stream
    state = {"alive": 0, "peak": 0}
    real_reader = csv_mod.reader

    class TrackedRow(list):
        def __init__(self, seq):
            super().__init__(seq)
            state["alive"] += 1
            state["peak"] = max(state["peak"], state["alive"])

        def __del__(self):
            state["alive"] -= 1

    def tracking_reader(f):
        for row in real_reader(f):
            yield TrackedRow(row)

    monkeypatch.setattr(csv_mod, "reader", tracking_reader)
    content = "".join(f"10.0.0.{i % 256},c{i}\n" for i in range(1000))
    first_cols, truncated = routers.stream._upload_first_cols(content, "ips.csv")
    assert first_cols == [f"10.0.0.{i % 256}" for i in range(1000)]
    assert truncated == 1000
    assert state["peak"] <= 2


def test_upload_csv_bare_cr_binary_field_returns_400():
    """#1186 同族红绿(#1175 补充):二进制体里的裸 \\r(未加引号的
    字段中出现 new-line)同样让 csv.reader 抛 csv.Error
    ("new-line character seen in unquoted field"),修复前匿名上传
    接口 500;与超限字段同用 try/except 接成 400。"""
    client = _client_ready()
    resp = client.post("/api/upload/stream",
                       files={"file": ("a.csv", b"8.8.8.8,\rfoo", "text/csv")})
    assert resp.status_code == 400


def test_upload_csv_nul_stripped_from_first_key():
    """#1175 补充:钉住「NUL 不混进键值」——replace("\\0", "") 在场时
    首键 "8.8.8.8\\x00" 去成 "8.8.8.8" 被认成有效键(无效行数 0),
    余列非空计 csv_truncated_lines;去掉 replace 该行键带 NUL 判无效,
    本测试变红(2026-12-16 实测红,原文记工作日志)。"""
    client = _client_ready()
    resp = client.post("/api/upload/stream",
                       files={"file": ("a.csv", b"8.8.8.8\x00,comment\n",
                                        "text/csv")})
    assert resp.status_code == 200
    events = [json.loads(l) for l in resp.iter_lines() if l.strip()]
    done = next(e for e in events if e["type"] == "done")
    assert done["invalid_lines"] == 0
    assert done.get("csv_truncated_lines") == 1


def test_upload_csv_empty_first_column_nonempty_rest_counts_truncated():
    """#991 评审 P2-b 红绿:首列为空、余列非空的行,修复前整行跳过
    也不计数;修复后计进 csv_truncated_lines,与手册口径一致。"""
    import main
    from ipdb import load_db
    load_db()
    body = ',comment\n8.8.8.8,x\n'
    with patch("ipdb._registry.db_loaded", return_value=True), \
         patch.object(main._cold_gate, "coverage_building", return_value=False):
        client = TestClient(main.app, headers=SAME_ORIGIN)
        r = client.post("/api/upload/stream",
                        files={"file": ("a.csv", body.encode(), "text/csv")})
    assert r.status_code == 200
    events = _parse_stream(r.text)
    done = [e for e in events if e["type"] == "done"][-1]
    assert done["csv_truncated_lines"] == 2
def test_anon_batch_route_uses_jiter_not_orjson():
    """#1154 / PYSEC-2026-4403(#1114 依赖体检)→ #1409(#1286 Q23):匿名批量
    查询路由的请求体解析点(唯一曾用 orjson.loads 解析不可信输入的点)必须用
    jiter.from_json(0 公告),不得回退 orjson 或标准库 json.loads(防回退;
    其余 orjson.dumps 出口不在本断言范围)。#1409 评审 P2-1:jiter 断言收窄
    到 query_ips_stream 函数体内,防 "main.py(或 backend/routers/ 下)别处留
    一个 jiter 调用、路由本身改回 json.loads" 的假绿。"""
    import ast
    from pathlib import Path
    import main
    # 解析面 = main.py + backend/routers/ 下每个 .py(卡 6 拆分后路由代码住
    # routers/,两个面都要禁 orjson)。
    backend_dir = Path(main.__file__).resolve().parent
    source_paths = [backend_dir / "main.py", backend_dir / "startup.py"] + sorted(
        (backend_dir / "routers").glob("*.py"))
    trees = [ast.parse(p.read_text(encoding="utf-8"), filename=str(p))
             for p in source_paths]
    # 禁 orjson 的全模块扫描保持原样(#1154 时代起的防回退)。
    for tree in trees:
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                assert all(a.name != "orjson" for a in node.names)
            elif isinstance(node, ast.ImportFrom):
                assert node.module != "orjson"
            elif isinstance(node, ast.Name):
                assert node.id != "orjson"
            elif isinstance(node, ast.Attribute):
                assert node.attr != "orjson"
    # jiter/json.loads 断言收窄到 query_ips_stream 函数体内(#1409 评审 P2-1);
    # 拆分后该函数必须恰好在其中一份源码里找到。
    def _find_route(tree):
        return next(
            (node for node in ast.walk(tree)
             if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
             and node.name == "query_ips_stream"),
            None)
    found = [t for t in trees if _find_route(t) is not None]
    assert len(found) == 1, (
        "query_ips_stream 必须恰好在一份源码里找到: "
        f"{[t.filename for t in found]}")
    route = _find_route(found[0])
    has_jiter_call = False
    has_json_loads_call = False
    for node in ast.walk(route):
        if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
              and node.func.attr == "from_json"
              and isinstance(node.func.value, ast.Name)
              and node.func.value.id == "jiter"):
            has_jiter_call = True
        if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
              and node.func.attr == "loads"
              and isinstance(node.func.value, ast.Name)
              and node.func.value.id == "json"):
            has_json_loads_call = True
    assert has_jiter_call, "query_ips_stream 请求体解析必须用 jiter.from_json(#1409)"
    assert not has_json_loads_call, "query_ips_stream 不得回退标准库 json.loads(#1409 评审 P2-1)"
