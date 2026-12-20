# backend/tests/eval/test_eval_conflict_events.py
# conflict_events 单元测试(#1593):收集 / 落盘 / 月报渲染 / 回放四面。
# 变异证红记录:把 write_conflict_events 的写盘体换成 no-op(return None)
# → test_write_conflict_events_creates_ndjson 红(写盘面回归钉)。
# 接线面(run_for_source 调 write_conflict_events)不另起 monkeypatch 钉:
# #557 patch 基线只降不升,新增私名 patch 会顶红 CI;接线由月轮真实序
# (消融腿先于 readout 腿落 model/)与 replay 比对覆盖。
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from ipdb._eval.conflict_events import (  # noqa: E402
    collect_conflict_events,
    load_conflict_events,
    render_conflict_events_section,
    replay_anchor_rounds,
    write_conflict_events,
)


def _ca(verdict, conflict, details):
    return {"verdict": verdict, "confidence": 65,
            "verdict_conflict": conflict, "details": details}


def _snapshot():
    return {
        "8.8.8.8": {"classifications": {"dns": _ca("malicious", True, [
            {"source": "reportedip", "verdict": "malicious"},
            {"source": "infra_services", "verdict": "benign"},
            {"source": "infra_services", "verdict": "benign"},  # 同源重复不双计
        ])}},
        "223.5.5.5": {"classifications": {"dns": _ca("benign", False, [])}},
    }


# ── collect ─────────────────────────────────────────────────────────
def test_collect_conflict_events_rows_sources_deduped():
    rows = collect_conflict_events(_snapshot())
    assert len(rows) == 1
    r = rows[0]
    assert r["ip"] == "8.8.8.8"
    assert r["verdict"] == "malicious"
    assert r["benign_sources"] == ["infra_services"]      # 同源重复只计一票
    assert r["accusing_sources"] == ["reportedip"]


def test_collect_conflict_events_no_conflict_empty():
    assert collect_conflict_events(
        {"1.2.3.4": {"classifications": {"x": _ca("benign", False, [])}}}) == []


# ── write / load ────────────────────────────────────────────────────
def test_write_conflict_events_creates_ndjson(tmp_path):
    out = write_conflict_events(collect_conflict_events(_snapshot()),
                                tmp_path / "model", "tweetfeed")
    assert out is not None and out.exists()
    lines = out.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 1
    row = json.loads(lines[0])
    assert row["ip"] == "8.8.8.8" and row["source"] == "tweetfeed"
    rows = load_conflict_events(tmp_path / "model")
    assert rows and rows[0]["_artifact"] == out.name


def test_write_conflict_events_empty_events_still_writes(tmp_path):
    # 无冲突 → 读数件空(0 例是有读数的结论,与「无读数件」三态分立)
    out = write_conflict_events([], tmp_path / "model", "quiet_src")
    assert out is not None and out.exists()
    assert out.read_text(encoding="utf-8") == ""
    assert load_conflict_events(tmp_path / "model") == []


def test_write_conflict_events_failure_does_not_raise(tmp_path, capsys):
    # 写盘失败不炸轮(#1593):目录被文件占位 → OSError → None + 警告
    blocker = tmp_path / "model"
    blocker.write_text("not a dir", encoding="utf-8")
    assert write_conflict_events([{"ip": "1.1.1.1"}], blocker, "s") is None
    assert "写盘失败" in capsys.readouterr().out


def test_load_conflict_events_absent_returns_none(tmp_path):
    assert load_conflict_events(tmp_path / "model") is None


# ── render(月报节)───────────────────────────────────────────────
def test_render_section_without_artifact_sentinel():
    lines = render_conflict_events_section(None)
    assert any("本轮无读数件" in l for l in lines)


def test_render_section_with_rows(tmp_path):
    write_conflict_events(collect_conflict_events(_snapshot()),
                          tmp_path / "model", "tweetfeed")
    lines = render_conflict_events_section(
        load_conflict_events(tmp_path / "model"))
    text = "\n".join(lines)
    assert "## 冲突事件" in text
    assert "1 例" in text and "8.8.8.8" in text
    assert "infra_services × reportedip(1)" in text


# ── replay(锚巡检工件回放)────────────────────────────────────────
def test_replay_anchor_rounds_conflict_rows(tmp_path):
    rounds = tmp_path / "rounds"
    d1 = rounds / "2026-11-14-0300-health"
    d1.mkdir(parents=True)
    (d1 / "08-anchor-sweep.json").write_text(json.dumps({
        "results": [
            {"ip": "8.8.8.8", "conflict": True, "verdict": "malicious",
             "confidence": 65, "accusers": ["reportedip"]},
            {"ip": "1.1.1.1", "conflict": False},
        ]}), encoding="utf-8")
    out = tmp_path / "replay.ndjson"
    rows = replay_anchor_rounds(rounds, out)
    assert len(rows) == 1 and rows[0]["ip"] == "8.8.8.8"
    assert rows[0]["accusing_sources"] == ["reportedip"]
    assert rows[0]["benign_sources"] is None  # 旧工件没记,不猜
    assert json.loads(out.read_text().splitlines()[0])["round"] == d1.name
