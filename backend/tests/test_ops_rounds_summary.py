"""轮次汇总接口(档案页历史执行 T2;设计 ledger-design.md §2.3,裁决 1)。

验收锚点(设计 §3 T2):
- 样本三轮(冻结镜像 backend/tests/fixtures/ops_archive_rounds/,镜像
  dev/ops-archive-sample/rounds/ 两文件):
  2026-12-05-1900-health steps_s 61.338(各步 dur_ms 之和,裁决 1)与
  wall_s 79.5;2026-12-05-0500-discover stages 是名字串 → steps_s = None
  不编;2026-10-24-0553-health 无 09-budget.json → has_budget=false、
  wall_s 空;不存在的 ID 回全 None 项而非 404;非法 ID / 101 个 ID → 422。
- 缓存:mtime 不变不重读、变了重读;LRU 超帽淘汰(变异「去缓存」应红)。
"""

import json
import shutil
from pathlib import Path

import pytest

from ipdb import _ops_read

FIXTURE_ROUNDS = Path(__file__).resolve().parent / "fixtures" / "ops_archive_rounds"

ALL_SAMPLE_IDS = [
    "2026-10-24-0553-health",
    "2026-12-05-0500-discover",
    "2026-12-05-1900-health",
]


@pytest.fixture
def ops_env(tmp_path, monkeypatch):
    monkeypatch.setenv("IP_RADAR_DATA_DIR", str(tmp_path))
    rounds = tmp_path / "ops" / "rounds"
    rounds.mkdir(parents=True)
    for rid in ALL_SAMPLE_IDS:
        shutil.copytree(FIXTURE_ROUNDS / rid, rounds / rid)
    _ops_read._round_summary_cache.clear()
    yield tmp_path
    _ops_read._round_summary_cache.clear()


# ── 单轮汇总(样本三轮对账)───────────────────────────────────────────


def test_summary_1900_health_steps_and_budget(ops_env):
    s = _ops_read.round_summary("2026-12-05-1900-health")
    assert s["steps_s"] == 61.338  # 各步 dur_ms 之和(裁决 1,与报告同口径)
    assert s["wall_s"] == 79.5
    assert s["model_calls"] == 3
    assert s["cost"] == 0.00165925
    assert s["status"] == "done"
    assert s["stage"] == "CLOSE"
    assert s["error_code"] is None
    assert s["started_at"] == "2026-12-05T19:00:20.582Z"
    assert s["updated_at"] == "2026-12-05T19:01:40.134Z"
    assert s["has_budget"] is True


def test_summary_discover_no_dur_evidence(ops_env):
    """discover 镜像 stages 是名字串(state.json 旧形),无 dur_ms 证据
    → steps_s = None 不编 0;预算读数照取。"""
    s = _ops_read.round_summary("2026-12-05-0500-discover")
    assert s["steps_s"] is None
    assert s["wall_s"] == 64
    assert s["model_calls"] == 1
    assert s["cost"] == 0.00284385
    assert s["has_budget"] is True


def test_summary_old_round_without_budget(ops_env):
    """10-24 旧轮无 09-budget.json(预算工件 10-25 才落地):steps_s 有、
    预算三键空、has_budget=false(设计 §3 T2 验收第 3 条)。"""
    s = _ops_read.round_summary("2026-10-24-0553-health")
    assert s["steps_s"] == 63.189
    assert s["has_budget"] is False
    assert s["wall_s"] is None
    assert s["model_calls"] is None
    assert s["cost"] is None


def test_summary_missing_round_all_none(ops_env):
    s = _ops_read.round_summary("2026-12-06-0300-health")  # 目录不存在
    assert s == {"steps_s": None, "wall_s": None, "model_calls": None,
                 "cost": None, "status": None, "stage": None,
                 "error_code": None, "started_at": None, "updated_at": None,
                 "has_budget": False}


def test_summary_bad_json_not_fabricated(ops_env):
    state = ops_env / "ops" / "rounds" / "2026-12-05-1900-health" / "state.json"
    state.write_text("{ 不是 JSON", encoding="utf-8")
    _ops_read._round_summary_cache.clear()
    s = _ops_read.round_summary("2026-12-05-1900-health")
    assert s["status"] is None
    assert s["steps_s"] is None  # 坏文件不给值,不编
    assert s["has_budget"] is True  # 预算文件还在,照读


def test_rounds_summary_batch_missing_id_not_404(ops_env):
    out = _ops_read.rounds_summary(
        ALL_SAMPLE_IDS + ["2026-12-06-0300-health"])
    assert set(out) == set(ALL_SAMPLE_IDS + ["2026-12-06-0300-health"])
    assert out["2026-12-05-1900-health"]["steps_s"] == 61.338
    assert out["2026-12-06-0300-health"]["has_budget"] is False


# ── ids 校验(防路径穿越 + 上限;设计 §2.3)───────────────────────────


@pytest.mark.parametrize("raw", [
    "2026-12-05-1900-Health",          # 大写轮型不在闭集形状
    "2026-12-05-1900-health-x",        # 多段
    "../../etc",                        # 路径穿越面
    "health",                           # 不是轮次 ID 形状
    "20261205-1900-health",            # 缺段
])
def test_parse_ids_rejects_bad_shape(raw):
    with pytest.raises(ValueError):
        _ops_read.parse_round_summary_ids(raw)


def test_parse_ids_rejects_over_limit_and_empty():
    with pytest.raises(ValueError):
        _ops_read.parse_round_summary_ids(
            ",".join(f"2026-12-05-{i:04d}-health" for i in range(101)))
    with pytest.raises(ValueError):
        _ops_read.parse_round_summary_ids("")
    with pytest.raises(ValueError):
        _ops_read.parse_round_summary_ids(" , ,")
    ids = _ops_read.parse_round_summary_ids(
        " 2026-12-05-1900-health , 2026-12-05-0500-discover ")
    assert ids == ["2026-12-05-1900-health", "2026-12-05-0500-discover"]


# ── 路由(GET /api/ops/rounds/summary)───────────────────────────────


def test_summary_route_requires_admin(ops_env, auth_client):
    r = auth_client.get(
        "/api/ops/rounds/summary?ids=2026-12-05-1900-health")
    assert r.status_code == 401
    assert r.json()["error"]["code"] == "unauthorized"


def test_summary_route_shape(ops_env, client_as_admin):
    ids = ",".join(ALL_SAMPLE_IDS)
    r = client_as_admin.get(f"/api/ops/rounds/summary?ids={ids}")
    assert r.status_code == 200
    body = r.json()["rounds"]
    assert set(body) == set(ALL_SAMPLE_IDS)
    assert body["2026-12-05-1900-health"]["steps_s"] == 61.338
    assert body["2026-10-24-0553-health"]["has_budget"] is False


@pytest.mark.parametrize("qs", [
    "",                                     # 无 ids 参数
    "ids=",                                 # 空
    "ids=bad",                              # 形状非法
    "ids=../../etc",
    "ids=" + ",".join(f"2026-12-05-{i:04d}-health" for i in range(101)),
])
def test_summary_route_422(ops_env, client_as_admin, qs):
    r = client_as_admin.get(f"/api/ops/rounds/summary?{qs}")
    assert r.status_code == 422


def test_summary_route_100_ids_ok(ops_env, client_as_admin):
    ids = ",".join(f"2026-12-05-{i:04d}-health" for i in range(100))
    r = client_as_admin.get(f"/api/ops/rounds/summary?ids={ids}")
    assert r.status_code == 200
    assert len(r.json()["rounds"]) == 100


# ── mtime 缓存(设计 §2.3:不变不重读;变了重读;LRU 上限)──────────────
#
# 缓存面全部用行为证明,不 monkeypatch 私名(#557 patch 基线只能降):
# 「命中不重读」= 改文件内容但 os.utime 回填旧 mtime,断言仍读到旧值;
# 「超帽淘汰 / LRU 提权」= 直接操作 _round_summary_cache 字典预填假键再触发真读。


def test_cache_hit_returns_stale_without_reread(ops_env):
    """mtime 不变 → 命中缓存不重读(去缓存变异即红:会读到新 status)。"""
    import os
    state_path = (ops_env / "ops" / "rounds" / "2026-12-05-1900-health"
                  / "state.json")
    s1 = _ops_read.round_summary("2026-12-05-1900-health")
    assert s1["status"] == "done"
    st = state_path.stat()
    data = json.loads(state_path.read_text(encoding="utf-8"))
    data["status"] = "failed"
    state_path.write_text(json.dumps(data), encoding="utf-8")
    os.utime(state_path, ns=(st.st_atime_ns, st.st_mtime_ns))  # 回填旧 mtime
    s2 = _ops_read.round_summary("2026-12-05-1900-health")
    assert s2["status"] == "done"  # 读到缓存旧值 = 未重读


def test_cache_rereads_on_mtime_change(ops_env):
    state_path = (ops_env / "ops" / "rounds" / "2026-12-05-1900-health"
                  / "state.json")
    _ops_read.round_summary("2026-12-05-1900-health")
    data = json.loads(state_path.read_text(encoding="utf-8"))
    data["status"] = "failed"
    state_path.write_text(json.dumps(data), encoding="utf-8")  # mtime 变
    s = _ops_read.round_summary("2026-12-05-1900-health")
    assert s["status"] == "failed"  # 换键重读


def test_cache_evicts_oldest_over_cap(ops_env):
    cache = _ops_read._round_summary_cache
    cache.clear()
    cap = _ops_read._ROUND_SUMMARY_CACHE_CAP
    for i in range(cap):
        cache[(f"fake-{i}", None, None)] = {"i": i}
    s = _ops_read.round_summary("2026-12-05-1900-health")  # 新键入帽
    assert len(cache) == cap
    assert ("fake-0", None, None) not in cache  # 最旧被淘汰
    assert ("fake-1", None, None) in cache
    assert s["steps_s"] == 61.338


def test_cache_evicts_oldest_when_full_no_hits(ops_env):
    """无命中时严格 FIFO:最旧(fake-0)被淘汰,次旧存活。"""
    cache = _ops_read._round_summary_cache
    cache.clear()
    cap = _ops_read._ROUND_SUMMARY_CACHE_CAP
    for i in range(cap):
        cache[(f"fake-{i}", None, None)] = {"i": i}
    _ops_read.round_summary("2026-12-05-1900-health")  # 真读入帽
    assert ("fake-0", None, None) not in cache
    assert ("fake-1", None, None) in cache
    assert len(cache) == cap
