"""eval 报告 reader + 3 端点 + sources 聚合(spec 2026-08-28 §5.2,PR② Task 7)。

schema 按 report.py 实测:source / generated_at(日粒度串)/ verdict{state,...}
/ metrics{k:{value,n}}。文件名 {source}-{YYYYMMDD-HHMMSS}.json(T5 修复),
秒级时间戳做同日排序 tie-break。"""
import json
import os
import sys
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

import pytest

import routers.eval as eval_router


@pytest.fixture(autouse=True)
def _tiny_db_gate(tiny_db, monkeypatch):
    """最小库打开查询门 + 强制 release 构建窗口:全量序下前面的测试模块
    (如 test_api_tasks)会在 manager 里留下 in-flight 任务状态,把
    require_ready 持续关成一 503(与已知 15 个顺序隔离失败同病理)。
    deadline 置 0(已过期)+ episode 置 True(不再重新武装)→ 门放行,
    本模块对顺序污染免疫。monkeypatch 保证洞测后还原。"""
    import main
    monkeypatch.setattr(main._cold_gate, "deadline", 0.0)
    monkeypatch.setattr(main._cold_gate, "episode", True)


def _write_report(d: Path, source: str, at: str, state: str = "POSITIVE-VERIFIED",
                  ts: str = "000000"):
    """按 report.py 实际产出写最小自洽报告(文件名含秒级时间戳)。"""
    date_compact = at.replace("-", "")
    (d / f"{source}-{date_compact}-{ts}.json").write_text(json.dumps({
        "source": source,
        "generated_at": at,
        "verdict": {"state": state, "action": "keep"},
        "metrics": {"MC": {"value": 0.1, "n": 420}, "CG": {"value": 4, "n": 9},
                    "OC": {"value": 0.03, "n": 9}},
    }))


class TestEvalRoutes:
    # 旧 setup_class 在此 load_db():ambient env 未设时真读/自愈写真
    # backend/data(infra_services.csv,取证 data_writes.md 写者表)。删:
    # autouse _tiny_db_gate 显式指 tmp + 开查询门,类级加载不承担职责。
    # ── GET /api/eval(overview,嵌 current_job)──
    # 2026-09-22 审计 F2:eval×3 收 admin → GET 用例一律 client_as_admin。

    def test_overview_empty_dir(self, tmp_path, monkeypatch, client_as_admin):
        monkeypatch.setenv("IP_RADAR_EVAL_DIR", str(tmp_path))
        r = client_as_admin.get("/api/eval")
        assert r.status_code == 200
        body = r.json()
        assert body["current_job"] is None
        assert body["verdicts"] == []

    def test_overview_latest_per_source(self, tmp_path, monkeypatch, client_as_admin):
        monkeypatch.setenv("IP_RADAR_EVAL_DIR", str(tmp_path))
        _write_report(tmp_path, "spamhaus", "2026-08-28", state="POSITIVE-UNVERIFIED")
        _write_report(tmp_path, "spamhaus", "2026-08-29", ts="120000")
        _write_report(tmp_path, "otx", "2026-08-29", state="NEGATIVE-DEPRIORITIZE")
        body = client_as_admin.get("/api/eval").json()
        vs = {v["source"]: v for v in body["verdicts"]}
        assert set(vs) == {"spamhaus", "otx"}
        # 最新胜出(同源取 generated_at 最大)
        assert vs["spamhaus"]["verdict"] == "POSITIVE-VERIFIED"
        assert vs["spamhaus"]["at"] == "2026-08-29"
        # metrics 取嵌套 value(Controller 修正:metrics{k:{value,n}})
        assert vs["spamhaus"]["mc"] == 0.1
        assert vs["spamhaus"]["cg"] == 4
        assert vs["spamhaus"]["oc"] == 0.03
        assert vs["otx"]["verdict"] == "NEGATIVE-DEPRIORITIZE"

    def test_overview_multidir_layout_end_to_end(self, tmp_path, monkeypatch, client_as_admin):
        """#453 读写同规端到端:同一摆法过 HTTP —— 根目录旧件 + monthly/ 两轮
        + dev/ 一份 + gate/ 一份 + 观测件(northstar-*/temporal-*/leg-status-*/
        action-block/mirror-manifest + 坏 JSON);断言 verdicts 无 unknown 伪源、
        每源跨目录最新、gate 不进,模型报告跨 model/ 目录取最新。"""
        monkeypatch.setenv("IP_RADAR_EVAL_DIR", str(tmp_path))
        mon = tmp_path / "monthly"
        for sub in (mon, tmp_path / "dev", tmp_path / "gate",
                    tmp_path / "model", mon / "model"):
            sub.mkdir(parents=True)
        _write_report(tmp_path, "spamhaus", "2026-10-01", state="POSITIVE-UNVERIFIED")
        _write_report(mon, "spamhaus", "2026-11-01", state="POSITIVE-UNVERIFIED")
        _write_report(mon, "spamhaus", "2026-11-25",
                      state="POSITIVE-VERIFIED", ts="010101")
        _write_report(mon, "otx", "2026-11-25",
                      state="NEGATIVE-DEPRIORITIZE", ts="020202")
        _write_report(tmp_path / "dev", "otx", "2026-11-25", state="MARGINAL",
                      ts="030303")
        _write_report(tmp_path / "gate", "spamhaus", "2026-11-30",
                      state="GATE-ONLY")
        (mon / "northstar-20261125-125951.json").write_text(json.dumps(
            {"kind": "northstar", "generated_at": "2026-11-25"}))
        (mon / "temporal-20261101-120000.json").write_text(json.dumps(
            {"kind": "temporal", "generated_at": "2026-11-01"}))
        (mon / "leg-status-20261125-130220.json").write_text(
            json.dumps({"schema": "leg-status/1", "legs": {}}))
        (mon / "action-block.json").write_text(json.dumps({"header": {}, "items": []}))
        (mon / "mirror-manifest.json").write_text(json.dumps({"files": 1}))
        (mon / "broken-20261125-000000.json").write_text('{"source": "bro')
        (tmp_path / "model" / "model-20261130-000000.json").write_text(
            json.dumps({"kind": "model", "generated_at": "2026-11-30", "w": 30}))
        (mon / "model" / "model-20261125-000000.json").write_text(
            json.dumps({"kind": "model", "generated_at": "2026-11-25", "w": 25}))

        body = client_as_admin.get("/api/eval").json()
        vs = {v["source"]: v for v in body["verdicts"]}
        assert set(vs) == {"spamhaus", "otx"}   # 无 unknown/northstar/temporal 伪源
        assert vs["spamhaus"]["verdict"] == "POSITIVE-VERIFIED"   # monthly 11-25
        assert vs["otx"]["verdict"] == "MARGINAL"                # dev 同日更晚 ts

        d = client_as_admin.get("/api/eval/spamhaus").json()
        assert [h["at"] for h in d["history"]] == ["2026-10-01", "2026-11-01", "2026-11-25"]
        assert d["latest"]["verdict"]["state"] == "POSITIVE-VERIFIED"

        m = client_as_admin.get("/api/eval/model").json()
        assert m["latest"]["w"] == 30   # 根 model/ 旧件更新 → 跨目录取最新

    def test_model_monthly_newer_than_root_end_to_end(self, tmp_path, monkeypatch, client_as_admin):
        """#453 生产方向(评审补):根 model/ 是 S37 前的旧件、monthly/model/
        是月轮新件 → /api/eval/model 取 monthly 的。"""
        monkeypatch.setenv("IP_RADAR_EVAL_DIR", str(tmp_path))
        mon = tmp_path / "monthly" / "model"
        (tmp_path / "model").mkdir(parents=True)
        mon.mkdir(parents=True)
        (tmp_path / "model" / "model-20261010-000000.json").write_text(
            json.dumps({"kind": "model", "generated_at": "2026-10-10", "w": 10}))
        (mon / "model-20261125-000000.json").write_text(
            json.dumps({"kind": "model", "generated_at": "2026-11-25", "w": 25}))
        assert client_as_admin.get("/api/eval/model").json()["latest"]["w"] == 25

    def test_overview_oc_lowercase_key_not_null(self, tmp_path, monkeypatch, client_as_admin):
        """真实报告 metrics 键 oc 是小写(__main__ metrics dict 实测);
        大写 OC 查询必须回退命中——演练发现 overview oc=null 的回归锁。"""
        monkeypatch.setenv("IP_RADAR_EVAL_DIR", str(tmp_path))
        (tmp_path / "toysource-20260828-120000.json").write_text(json.dumps({
            "source": "toysource", "generated_at": "2026-08-28",
            "verdict": {"state": "POSITIVE-UNVERIFIED", "action": "keep"},
            "metrics": {"MC": {"value": 0.063, "n": 443},
                        "CG": {"value": 0, "n": 9},
                        "oc": {"value": 0.0, "n": 9}},
        }))
        body = client_as_admin.get("/api/eval").json()
        v = next(v for v in body["verdicts"] if v["source"] == "toysource")
        assert v["oc"] is not None
        assert v["oc"] == 0.0

    def test_overview_same_day_tiebreak_by_filename_ts(self, tmp_path, monkeypatch, client_as_admin):
        """generated_at 日粒度 → 同日多报告靠文件名秒级时间戳分先后。"""
        monkeypatch.setenv("IP_RADAR_EVAL_DIR", str(tmp_path))
        _write_report(tmp_path, "spamhaus", "2026-08-29", state="POSITIVE-UNVERIFIED",
                      ts="010000")
        _write_report(tmp_path, "spamhaus", "2026-08-29", ts="020000")
        body = client_as_admin.get("/api/eval").json()
        v = next(v for v in body["verdicts"] if v["source"] == "spamhaus")
        assert v["verdict"] == "POSITIVE-VERIFIED"   # 后写者胜

    # ── GET /api/eval/{source}(detail:latest + history)──

    def test_detail_history_and_latest(self, tmp_path, monkeypatch, client_as_admin):
        monkeypatch.setenv("IP_RADAR_EVAL_DIR", str(tmp_path))
        _write_report(tmp_path, "spamhaus", "2026-08-28", ts="010000")
        _write_report(tmp_path, "spamhaus", "2026-08-29", ts="020000")
        d = client_as_admin.get("/api/eval/spamhaus").json()
        assert len(d["history"]) == 2
        assert d["history"] == [
            {"at": "2026-08-28", "verdict": "POSITIVE-VERIFIED"},
            {"at": "2026-08-29", "verdict": "POSITIVE-VERIFIED"},
        ]
        assert d["latest"]["verdict"]["state"] == "POSITIVE-VERIFIED"
        assert d["latest"]["metrics"]["MC"]["value"] == 0.1
        assert d["latest"]["source"] == "spamhaus"

    def test_detail_existing_source_no_history(self, tmp_path, monkeypatch, client_as_admin):
        """源存在但从未评估 → latest null + 空 history(与 404 区分)。"""
        monkeypatch.setenv("IP_RADAR_EVAL_DIR", str(tmp_path))
        d = client_as_admin.get("/api/eval/spamhaus")
        assert d.status_code == 200
        assert d.json() == {"latest": None, "history": []}

    def test_detail_unknown_source_404(self, tmp_path, monkeypatch, client_as_admin):
        monkeypatch.setenv("IP_RADAR_EVAL_DIR", str(tmp_path))
        assert client_as_admin.get("/api/eval/nosuchsrc").status_code == 404

    # ── POST /api/eval/{source}/run ──

    def test_run_unknown_source_404(self, tmp_path, monkeypatch, client_as_admin):
        monkeypatch.setenv("IP_RADAR_EVAL_DIR", str(tmp_path))
        assert client_as_admin.post("/api/eval/nosuchsrc/run").status_code == 404

    def test_run_accepted_202(self, tmp_path, monkeypatch, client_as_admin):
        import main
        monkeypatch.setenv("IP_RADAR_EVAL_DIR", str(tmp_path))
        with patch.object(eval_router.eval_manager, "run",
                          return_value={"job_id": "abc123", "source": "spamhaus",
                                        "state": "running"}) as m:
            r = client_as_admin.post("/api/eval/spamhaus/run")
        assert r.status_code == 202
        assert r.json() == {"job_id": "abc123"}
        m.assert_called_once_with("spamhaus")

    def test_run_busy_409(self, tmp_path, monkeypatch, client_as_admin):
        import main
        from ipdb._eval_manager import EvalBusyError
        monkeypatch.setenv("IP_RADAR_EVAL_DIR", str(tmp_path))
        with patch.object(eval_router.eval_manager, "run",
                          side_effect=EvalBusyError("otx")):
            r = client_as_admin.post("/api/eval/spamhaus/run")
        assert r.status_code == 409
        assert "otx" in r.json()["error"]["message"]

    # ── POST /api/eval/jobs/{job_id}/cancel(#778)──

    def test_cancel_job_acks_and_delegates(self, tmp_path, monkeypatch, client_as_admin):
        """取消路由把 job_id 交给 eval_manager.cancel,统一 ack;
        不在跑/不存在也 ack(管理器层返回 False,路由不区分,幂等)。"""
        import main
        monkeypatch.setenv("IP_RADAR_EVAL_DIR", str(tmp_path))
        with patch.object(eval_router.eval_manager, "cancel", return_value=False) as m:
            r = client_as_admin.post("/api/eval/jobs/deadbeef/cancel")
        assert r.status_code == 200
        assert r.json() == {"ok": True}
        m.assert_called_once_with("deadbeef")

    # ── /api/sources 聚合 eval 字段 ──

    def test_sources_aggregates_eval(self, tmp_path, monkeypatch, client_as_admin):
        monkeypatch.setenv("IP_RADAR_EVAL_DIR", str(tmp_path))
        _write_report(tmp_path, "spamhaus", "2026-08-29")
        items = client_as_admin.get("/api/sources").json()
        by = {i["name"]: i for i in items}
        assert by["spamhaus"]["eval"] == {"verdict": "POSITIVE-VERIFIED",
                                          "at": "2026-08-29"}
        # 无报告的源 → null(tiny_db 里 ipinfo_lite 有数据必在)
        assert by["ipinfo_lite"]["eval"] is None

    def test_reader_default_dir_derives_from_data_dir(self, monkeypatch):
        """#1700 缺省路径回归:无 IP_RADAR_EVAL_DIR 时 _eval_reader 指向
        <data_dir>/eval(conftest 顶部兑底的临时数据树)。旧钉
        backend/data/eval 的演练回归(reader 根指错仓层、端点恒空)由
        test_paths.py 的 data_dir 派生对拍继续覆盖。"""
        monkeypatch.delenv("IP_RADAR_EVAL_DIR", raising=False)
        from ipdb import _paths
        from ipdb._eval_reader import _dir
        assert _dir() == _paths.data_dir() / "eval"
