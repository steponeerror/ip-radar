# backend/tests/eval/test_eval_conflict_events.py
# conflict_events 单元测试(#1593):收集 / 落盘 / 月报渲染 / 回放四面。
# 变异证红记录(回修 P3-3 订正为四个真名):把 write_conflict_events 的
# 写盘体换成 no-op(return None)→ test_write_conflict_events_creates_ndjson /
# test_write_conflict_events_empty_events_still_writes /
# test_write_conflict_events_failure_does_not_raise /
# test_render_section_with_rows 四条红;还原后全绿。
# 回修面变异记录(评审 P1-1/P1-2):render 去重改回按行计数 →
# test_render_dedups_echo_rows_across_sources 红;replay 去掉基轮去重 →
# test_replay_dedups_replay_rounds 红;load 去掉 not_before 门 →
# test_load_conflict_events_not_before_filters_old_files 红。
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


def test_load_conflict_events_not_before_filters_old_files(tmp_path):
    # 评审 P1-1:报告目录跨月累积,只认本轮新件(先例 keyed-evidence 同律)
    import os
    import time
    out = write_conflict_events(collect_conflict_events(_snapshot()),
                                tmp_path / "model", "tweetfeed")
    old = time.time() - 3600
    os.utime(out, (old, old))
    assert load_conflict_events(tmp_path / "model", not_before=time.time()) \
        is None  # 旧件不冒充本轮
    assert load_conflict_events(tmp_path / "model", not_before=old - 60) \
        is not None
    assert load_conflict_events(tmp_path / "model") is not None  # 手工跑不设门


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
    assert "口径" in text  # 评审 P1-1:节首写明读数口径


def test_render_dedups_echo_rows_across_sources():
    # 评审 P1-1:静态层冲突进当月每个源的候选快照 → 同一事件逐源落件,
    # 回声不去重就算了 N 次(哲学③)。同事件两件 → 计 1 例 + 见证行。
    row = {"ip": "8.8.8.8", "ctype": "x", "verdict": "malicious",
           "confidence": 65, "benign_sources": ["infra_services"],
           "accusing_sources": ["reportedip"]}
    rows = [
        {"_artifact": "conflict-events-aaa-20260101-000000.ndjson",
         "source": "aaa", **row},
        {"_artifact": "conflict-events-zzz-20260201-000000.ndjson",
         "source": "zzz", **row},
    ]
    text = "\n".join(render_conflict_events_section(rows))
    assert "1 例(去重前 2 行)" in text
    assert "见于 2 件读数件" in text
    assert "infra_services × reportedip(1)" in text  # 源对也按去重后计


def test_render_span_orders_by_ts_not_artifact_name():
    # 评审 P1-1:起止按件名内 ts 排序,不按件名字母序(否则「止」会早于「起」)
    row = {"ip": "8.8.8.8", "ctype": "x", "verdict": "malicious",
           "confidence": 65, "benign_sources": ["infra_services"],
           "accusing_sources": ["reportedip"]}
    rows = [
        {"_artifact": "conflict-events-zzz-20260101-000000.ndjson",
         "source": "zzz", **row},
        {"_artifact": "conflict-events-aaa-20260301-000000.ndjson",
         "source": "aaa", **row},
    ]
    text = "\n".join(render_conflict_events_section(rows))
    assert "起止 20260101-000000 → 20260301-000000" in text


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


def test_replay_dedups_replay_rounds(tmp_path):
    # 评审 P1-2:回放轮 -rN 是原轮审计复制,按基轮去重,宁少算(哲学③)
    rounds = tmp_path / "rounds"
    for name in ("2026-11-14-0300-health", "2026-11-14-0300-health-r1"):
        d = rounds / name
        d.mkdir(parents=True)
        (d / "08-anchor-sweep.json").write_text(json.dumps({
            "results": [{"ip": "8.8.8.8", "conflict": True,
                         "verdict": "malicious", "confidence": 65,
                         "accusers": ["reportedip"]}]}), encoding="utf-8")
    rows = replay_anchor_rounds(rounds, tmp_path / "replay.ndjson")
    assert len(rows) == 1
    assert rows[0]["round"] == "2026-11-14-0300-health"  # 基轮名,不带 -rN 尾
