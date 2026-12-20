# backend/tests/eval/test_eval_conflict_events.py
# conflict_events 单元测试(#1593):收集 / 落盘 / 月报渲染 / 回放四面。
# 变异证红记录:把 run_for_source 里的 write_conflict_events 调用注释掉
# → test_run_for_source_writes_conflict_events_artifact 红(写盘面回归钉)。
import json
import sys
from pathlib import Path

import pytest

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


# ── run_for_source 接线(写盘面回归钉;变异证红锚点)────────────────
def test_run_for_source_writes_conflict_events_artifact(tmp_path, monkeypatch):
    from ipdb._eval import conflict_events as ce
    import ipdb._eval.__main__ as evmain

    events = [{"ip": "8.8.8.8", "ctype": "dns", "verdict": "malicious",
               "confidence": 65, "benign_sources": ["infra_services"],
               "accusing_sources": ["reportedip"]}]
    calls = []
    monkeypatch.setattr(ce, "collect_conflict_events", lambda snap: events)
    orig_write = ce.write_conflict_events

    def spy(events_arg, model_dir, source_name):
        calls.append((str(model_dir), source_name))
        return orig_write(events_arg, model_dir, source_name)

    monkeypatch.setattr(ce, "write_conflict_events", spy)

    class _H:
        record_count = 10

    class _Src:
        name = "dup_src"
        classification_type = "dns"

        def health(self):
            return _H()

    class _Reg:
        sources = [_Src()]
        toggle = None
        lookup = staticmethod(lambda ip: {})
    reg = _Reg()

    monkeypatch.setattr(evmain, "_real_registry", lambda: reg)
    monkeypatch.setattr(evmain, "run_ablation",
                        lambda lookup, toggle, name, corpus: ({}, {}))
    monkeypatch.setattr(evmain, "report_dir", lambda: tmp_path)
    monkeypatch.setattr(evmain, "BenignChecker", lambda: None)
    monkeypatch.setattr(evmain, "eval_env", lambda: "dev")
    evmain.run_for_source("dup_src", registry=reg, out_dir=tmp_path)
    assert len(calls) == 1
    model_dir, src = calls[0]
    assert src == "dup_src" and model_dir.endswith("model")
    assert (Path(model_dir)).is_dir()
