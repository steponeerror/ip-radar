"""轮次汇总接口(档案页历史执行 T2;设计 ledger-design.md §2.3,裁决 1)。

验收锚点(设计 §3 T2):
- 样本三轮(冻结镜像 backend/tests/ops/fixtures/ops_archive_rounds/,镜像
  dev/ops-archive-sample/rounds/ 两文件):
  2026-12-05-1900-health steps_s 61.338(各步 dur_ms 之和,裁决 1)与
  wall_s 79.5;2026-12-05-0500-discover stages 是名字串 → steps_s = None
  不编;2026-10-24-0553-health 无 09-budget.json → has_budget=false、
  wall_s 空;不存在的 ID 回全 None 项而非 404;非法 ID / 101 个 ID → 422。
- 缓存:mtime 不变不重读、变了重读;LRU 超帽淘汰、命中提权到队尾(P2-4
  (#969));命中回副本(S-5);并发不 500(P2-1)。
- S-9(#969):steps 逐步时长与 monthly {spend, cap} 出海(1900-health 11 步
  含 0 值步原样;monthly 取 state.json monthly_admission)。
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
    assert s["steps"] == [  # S-9(#969):逐步时长出海(state.json stages,含 0 值步原样)
        {"name": "PROBE", "dur_ms": 55759}, {"name": "VERIFY", "dur_ms": 632},
        {"name": "TRIAGE", "dur_ms": 0}, {"name": "DISPATCH", "dur_ms": 0},
        {"name": "DEEP", "dur_ms": 0}, {"name": "ITEMIZE", "dur_ms": 10},
        {"name": "SYNTH", "dur_ms": 0}, {"name": "ANCHOR_SWEEP", "dur_ms": 3898},
        {"name": "RETRO", "dur_ms": 1029}, {"name": "SAME_START_AUDIT", "dur_ms": 10},
        {"name": "CLOSE", "dur_ms": 0}]
    assert s["monthly"] == {"spend": 0.03738339, "cap": 30}  # S-9:state.json monthly_admission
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
    → steps_s / steps = None 不编 0;预算读数与月读数照取。"""
    s = _ops_read.round_summary("2026-12-05-0500-discover")
    assert s["steps_s"] is None
    assert s["steps"] is None
    assert s["monthly"] == {"spend": 0.03288479, "cap": 20}
    assert s["wall_s"] == 64
    assert s["model_calls"] == 1
    assert s["cost"] == 0.00284385
    assert s["has_budget"] is True


def test_summary_old_round_without_budget(ops_env):
    """10-24 旧轮无 09-budget.json(预算工件 10-25 才落地):steps_s 有、
    monthly_admission 未落地 → monthly None;预算三键空、has_budget=false
    (设计 §3 T2 验收第 3 条)。"""
    s = _ops_read.round_summary("2026-10-24-0553-health")
    assert s["steps_s"] == 63.189
    assert s["monthly"] is None
    assert s["has_budget"] is False
    assert s["wall_s"] is None
    assert s["model_calls"] is None
    assert s["cost"] is None


def test_summary_missing_round_all_none(ops_env):
    s = _ops_read.round_summary("2026-12-06-0300-health")  # 目录不存在
    assert s == {"steps_s": None, "steps": None, "monthly": None,
                 "wall_s": None, "model_calls": None, "cost": None,
                 "status": None, "stage": None, "error_code": None,
                 "started_at": None, "updated_at": None, "has_budget": False}


def test_summary_stages_not_a_list_no_crash(ops_env):
    """S-2(#969):state.json stages 不是列表(理论面,写口都拼列表)
    → steps_s/steps = None,其余字段照取,不 500。坏形状用不可迭代值
    (int)——字典 / 字符串会被裸迭代吞过去,钉不住守卫。"""
    state_path = (ops_env / "ops" / "rounds" / "2026-12-05-1900-health"
                  / "state.json")
    data = json.loads(state_path.read_text(encoding="utf-8"))
    data["stages"] = 7  # 坏形状:不可迭代
    state_path.write_text(json.dumps(data), encoding="utf-8")
    _ops_read._round_summary_cache.clear()
    s = _ops_read.round_summary("2026-12-05-1900-health")
    assert s["steps_s"] is None
    assert s["steps"] is None
    assert s["status"] == "done"  # 其余字段照取


def test_parse_ids_accepts_replay_suffix():
    """S-1(#969):轮号律的可选 -rN 重放后缀(round-report.mjs:41 同形)
    在 IDs 校验侧也放行。"""
    ids = _ops_read.parse_round_summary_ids("2026-12-05-1900-health-r3")
    assert ids == ["2026-12-05-1900-health-r3"]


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
    """mtime 不变 → 命中缓存不重读(去缓存变异即红:会读到新 status)。
    时间戳用整秒(os.utime 任意文件系统都能精确回填),不依赖纳秒分辨率
    (修批评审 S-7⑤(#969))。"""
    import os
    state_path = (ops_env / "ops" / "rounds" / "2026-12-05-1900-health"
                  / "state.json")
    os.utime(state_path, (1000000000, 1000000000))  # 整秒:回填必定逐字节同值
    s1 = _ops_read.round_summary("2026-12-05-1900-health")
    assert s1["status"] == "done"
    data = json.loads(state_path.read_text(encoding="utf-8"))
    data["status"] = "failed"
    state_path.write_text(json.dumps(data), encoding="utf-8")
    os.utime(state_path, (1000000000, 1000000000))  # 回填旧 mtime
    assert state_path.stat().st_mtime_ns == 1000000000_000000000  # 守卫:回填生效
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


def test_cache_hit_promotes_key_to_tail(ops_env):
    """P2-4(#969):命中提权 LRU——命中前该键不在队尾,命中后括到队尾
    (变异「去 move_to_end」即红)。"""
    cache = _ops_read._round_summary_cache
    cache.clear()
    cap = _ops_read._ROUND_SUMMARY_CACHE_CAP
    for i in range(cap - 2):
        cache[(f"fake-{i}", None, None)] = {"i": i}
    _ops_read.round_summary("2026-12-05-1900-health")  # keyA 入缓存
    _ops_read.round_summary("2026-12-05-0500-discover")  # keyB 入缓存,keyA 不在队尾
    key_a = next(k for k in cache
                 if str(k[0]).endswith("1900-health/state.json"))
    assert list(cache)[-1] != key_a  # 命中前:keyB 在队尾
    s = _ops_read.round_summary("2026-12-05-1900-health")  # 命中
    assert s["steps_s"] == 61.338
    assert list(cache)[-1] == key_a  # 提权到队尾
    assert len(cache) == cap  # 命中不改变容量面


def test_cache_hit_returns_copy_not_shared_dict(ops_env):
    """P2-1/S-5(#969):命中回 deepcopy 副本——调用方改返回字典不污染缓存
    后续读数(变异「去 deepcopy」即红)。首次调用是 miss,回的是缓存本体;
    预热后再取一份命中副本改它。"""
    _ops_read.round_summary("2026-12-05-1900-health")  # 预热
    s1 = _ops_read.round_summary("2026-12-05-1900-health")  # 命中 → 副本
    s1["status"] = "tampered"
    s2 = _ops_read.round_summary("2026-12-05-1900-health")
    assert s2["status"] == "done"


def test_cache_concurrent_access_no_crash(ops_env):
    """P2-1(#969):同步路由在线程池跑,并发命中/插入不抛不 500
    (评审场景:命中键恰在 get→move_to_end 窗口被并发插入淘汰)。"""
    from concurrent.futures import ThreadPoolExecutor
    cache = _ops_read._round_summary_cache
    cache.clear()
    cap = _ops_read._ROUND_SUMMARY_CACHE_CAP
    for i in range(cap):
        cache[(f"fake-{i}", None, None)] = {"i": i}  # 满帽:插入必淘汰
    with ThreadPoolExecutor(max_workers=8) as ex:
        outs = list(ex.map(
            lambda i: _ops_read.round_summary(ALL_SAMPLE_IDS[i % 3]),
            range(200)))
    assert len(outs) == 200
    assert all(o["has_budget"] or o["steps_s"] for o in outs)  # 读数非空壳
    real = [k for k in cache if not str(k[0]).startswith("fake")]
    assert len(real) == 3  # 三个真键都在(S-5 同路径旧键已清,不重复占位)


def test_corrupt_state_json_warns_and_keys_none(ops_env, caplog):
    """#1341:state.json 在场但坏 → warning 一条带路径,返回结构不变(对应键仍 None);
    文件缺席(不存在轮)不打。"""
    import logging
    state_path = ops_env / "ops" / "rounds" / "2026-12-05-1900-health" / "state.json"
    raw = state_path.read_text(encoding="utf-8")
    state_path.write_text(raw[: len(raw) // 2] + '{"status": "runn')  # 撕口形(写到一半被杀)
    with caplog.at_level(logging.WARNING, logger="ipdb._ops_read"):
        s = _ops_read.round_summary("2026-12-05-1900-health")
    warns = [r for r in caplog.records if "工件在场但坏" in r.getMessage()]
    assert len(warns) == 1
    assert str(state_path) in warns[0].getMessage()
    assert s["steps_s"] is None and s["status"] is None  # 坏件不给值,不编
    assert s["has_budget"] is True  # budget 好件照读(S-8:state 坏不改它)
    caplog.clear()
    with caplog.at_level(logging.WARNING, logger="ipdb._ops_read"):
        _ops_read.round_summary("2026-01-01-0000-health")  # 目录不存在=缺席
    assert not [r for r in caplog.records if "工件在场但坏" in r.getMessage()]


def test_corrupt_state_json_invalid_utf8_warns_and_keys_none(ops_env, caplog):
    """#1341 返工(P1-1):非法 UTF-8 字节的撕口件(多字节字符中间截断)也必须
    走「在场但坏」路径——warning 一条 + 对应键 None,不许 UnicodeDecodeError
    穿出让整个汇总请求 500。"""
    import logging
    state_path = ops_env / "ops" / "rounds" / "2026-12-05-1900-health" / "state.json"
    state_path.write_bytes(b'{"status": "\xe4\xb8')  # 多字节字符中间撕口
    with caplog.at_level(logging.WARNING, logger="ipdb._ops_read"):
        s = _ops_read.round_summary("2026-12-05-1900-health")
    warns = [r for r in caplog.records if "工件在场但坏" in r.getMessage()]
    assert len(warns) == 1
    assert str(state_path) in warns[0].getMessage()
    assert s["steps_s"] is None and s["status"] is None
