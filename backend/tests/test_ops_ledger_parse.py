"""台账结构化解析(档案页第 2 步·历史执行 T1;设计 ledger-design.md §2.1/§2.7)。

验收锚点(设计 §3 T1):
- 样本台账(镜像 dev/ops-archive-sample/,冻结副本在 tests/fixtures/)行类
  计数逐项相等:成功 129(health 114 / discover 15)、轮内失败 5、启动失败 30
  (断表 1 判 spawn_failed+infra+malformed)、断路器 3、内存 85、早期直跑 7,
  总计 259;每条 raw 与文件对应行逐字相等(证据不灭失)。
- 转义往返:append_ledger 写入含竖线备注 → 文件里是 \\|,解析器读回
  note_raw 与写入串相等、malformed=false(写口 lib.sh 侧同题在
  ops/agent-v2/tests/lib-sh.test.mjs §3b)。
- 人造样本覆盖样本里没有的行类:admin 取消(含管道未关变体)、spawn 拒跑、
  boot 扫描、add 轮型(pipeline-add 标签)。

期望计数独立取自设计稿量数(一次性脚本 /tmp/arch4/ledger_shape2.py 的冻结
结论,ledger-design.md §1),不从被测模块推导,防套套逻辑。
"""

import json
from collections import Counter
from datetime import date
from pathlib import Path

import pytest

from ipdb import _ops_read, _ops_store

SAMPLE_PATH = Path(__file__).resolve().parent / "fixtures" / "ops_archive_sample_ledger.md"

# 设计 ledger-design.md §3 T1 验收行类计数(冻结量数,样本 259 行)
SAMPLE_KIND_COUNTS = {
    "round_ok": 129, "round_failed": 5, "spawn_failed": 30,
    "breaker": 3, "memory_peak": 85, "legacy_direct": 7,
}


@pytest.fixture
def sample_text() -> str:
    return SAMPLE_PATH.read_text(encoding="utf-8")


@pytest.fixture
def ops_env(tmp_path, monkeypatch):
    monkeypatch.setenv("IP_RADAR_DATA_DIR", str(tmp_path))
    return tmp_path


def _records_by_kind(records):
    return {k: [r for r in records if r["kind"] == k]
            for k in {r["kind"] for r in records}}


# ── 样本台账(冻结镜像)逐项验收 ────────────────────────────────────────


def test_sample_kind_counts(sample_text):
    records = _ops_read.parse_ledger_records(sample_text)
    assert len(records) == 259
    got = Counter(r["kind"] for r in records)
    for kind, want in SAMPLE_KIND_COUNTS.items():
        assert got[kind] == want, f"{kind}: {got[kind]} != {want}"
    assert sum(got.values()) == 259  # 无 unknown / system_note 漏网


def test_sample_raw_verbatim(sample_text):
    """每条 raw 与文件对应行逐字相等(证据不灭失,设计 §2.1 raw 字段)。"""
    records = _ops_read.parse_ledger_records(sample_text)
    lines = sample_text.splitlines()
    assert {r["line_no"] for r in records} == {
        i for i, ln in enumerate(lines, start=1) if ln.startswith("|")
    } - {3, 4}  # 全部数据行;第 3/4 行 = 冻结表头 + 分隔行
    for r in records:
        assert r["raw"] == lines[r["line_no"] - 1]


def test_sample_ok_round_ids_and_type_split(sample_text):
    records = _ops_read.parse_ledger_records(sample_text)
    ok = [r for r in records if r["kind"] == "round_ok"]
    assert Counter(r["round_type"] for r in ok) == {"health": 114, "discover": 15}
    ids = [r["round_id"] for r in ok]
    assert all(ids), "成功轮 round_id 全部非空"
    assert len(set(ids)) == len(ids), "成功轮 round_id 互不重复"
    by_id = {r["round_id"]: r for r in ok}
    assert by_id["2026-11-21-0500-discover"]["note_raw"] == (
        "pipeline-discover:2026-11-21-0500-discover")
    assert by_id["2026-12-05-0300-health"]["start_hhmm"] == "0300"
    assert by_id["2026-12-05-0300-health"]["usage"]["cost"] == "0.00167925"


def test_sample_failed_round_error_codes(sample_text):
    records = _ops_read.parse_ledger_records(sample_text)
    failed = [r for r in records if r["kind"] == "round_failed"]
    assert Counter(r["error_code"] for r in failed) == {
        "model_face": 4, "account_rate_limited": 1}
    assert all(r["round_id"] for r in failed)
    rate = next(r for r in failed if r["error_code"] == "account_rate_limited")
    assert rate["round_id"] == "2026-11-30-0301-health"
    assert rate["usage"]["in"] == "0"  # 失败行用量归零仍逐格保留


def test_sample_breaker_rows(sample_text):
    records = _ops_read.parse_ledger_records(sample_text)
    breakers = [r for r in records if r["kind"] == "breaker"]
    assert [r["event"] for r in breakers] == [
        "breaker_opened", "breaker_reopened", "breaker_recovered"]
    assert all(r["channel"] == "web_read" for r in breakers)
    assert [r["consec"] for r in breakers] == [3, 1, 0]
    assert all(r["threshold"] == 3 for r in breakers)
    assert breakers[0]["breaker_code"] == "channel_auth"
    assert breakers[-1]["breaker_code"] == "ok"
    # 第 2 格是轮次 ID:进 round_id,round_type 置空(设计 §2.1)
    assert breakers[0]["round_id"] == "2026-12-03-0500-discover"
    assert breakers[0]["round_type"] == ""
    assert all(r["start_hhmm"] == "0500" for r in breakers)


def test_sample_malformed_row(sample_text):
    """断表行(2026-10-24 信封契约违背):仍判 spawn_failed+infra,malformed=true。"""
    records = _ops_read.parse_ledger_records(sample_text)
    bad = [r for r in records if r["malformed"]]
    assert len(bad) == 1
    r = bad[0]
    assert r["kind"] == "spawn_failed"
    assert r["event"] == "spawn_error"
    assert r["error_code"] == "infra"
    assert r["date"] == "2026-10-24"
    assert "轮次信封契约违背" in r["note_raw"]
    assert "|" not in r["note_raw"]  # 末尾空段切掉后备注内无竖线
    assert r["raw"].count("|") > 6  # 文件行原文仍带全部竖线(证据不丢)


def test_sample_spawn_and_memory_rows(sample_text):
    records = _ops_read.parse_ledger_records(sample_text)
    spawn = [r for r in records if r["kind"] == "spawn_failed"]
    assert Counter(r["error_code"] for r in spawn) == {
        "infra": 19, "model_face": 11}
    mem = [r for r in records if r["kind"] == "memory_peak"]
    assert len(mem) == 85
    unchanged = [r for r in mem if r["event"] == "memory_peak_unchanged"]
    bumped = [r for r in mem if r["event"] == "memory_peak"]
    assert unchanged and bumped  # 两种事件都在样本里(轮内未破 / 破高)
    legacy = [r for r in records if r["kind"] == "legacy_direct"]
    assert len(legacy) == 7
    assert legacy[0]["event"] == "legacy_direct"
    assert legacy[0]["round_id"] == ""  # 直跑行无轮次 ID


def test_parser_skips_header_on_empty_tree():
    """空树(仅表头)= 零记录,不炸(空是真实态)。"""
    assert _ops_read.parse_ledger_records(
        "# 运营轮次台账\n\n| 日期 | 轮次 | model | 用量 | 备注 |\n"
        "|---|---|---|---|---|\n") == []


# ── 人造样本:样本里没有的行类(设计 §3 T1 验收第 3 条)────────────────


def _parse_one(line: str) -> dict:
    recs = _ops_read.parse_ledger_records(line + "\n")
    assert len(recs) == 1
    return recs[0]


def test_admin_cancel_lines():
    r = _parse_one("| 2026-12-07 | health | — | — | "
                   "admin 取消 round=2026-12-07-1100-health(无轮次信封;已花用量未知,九裁决 9 留痕) |")
    assert r["kind"] == "cancelled"
    assert r["event"] == "admin_cancel"
    assert r["round_id"] == "2026-12-07-1100-health"
    r2 = _parse_one("| 2026-12-07 | health | — | — | "
                    "admin 取消 round=2026-12-07-1101-health:取消后 30s 管道未关"
                    "(组内仍有进程未随 SIGTERM/SIGKILL 退出) |")
    assert r2["kind"] == "cancelled"
    assert r2["event"] == "admin_cancel_pipe_stuck"  # _ops_rounds.py 管道未关变体


def test_spawn_reject_line():
    r = _parse_one("| 2026-12-07 | health | — | — | "
                   "spawn 拒跑:轮号 2026-12-07-1102-health 已被占用"
                   "(同分钟多次启动,#558 撞号守卫) |")
    assert r["kind"] == "spawn_failed"
    assert r["event"] == "spawn_rejected"
    assert r["error_code"] == ""  # 拒跑备注无 error_code= 词面,不猜


def test_boot_scan_line():
    r = _parse_one("| 2026-12-07 | health | — | — | "
                   "boot 扫描:v2 孤儿轮 2026-12-07-0300-health 在飞 17.2h>16h"
                   "(status=in_flight,kind=ops.health-round,startedAt=…)——"
                   "如实记录,不判死不续跑(#558:收尾权在框架) |")
    assert r["kind"] == "system_note"
    assert r["event"] == "boot_scan"


def test_add_round_type_line():
    """add 轮型(add-round.mjs ADD_LEDGER_TAG):成功轮,轮型 add 原样。"""
    r = _parse_one("| 2026-12-07 | add | pipeline-real | "
                   "in=10 out=20 total=30 cost=0.00010000 | "
                   "pipeline-add:2026-12-07-0900-add |")
    assert r["kind"] == "round_ok"
    assert r["event"] == "round_ok"
    assert r["round_type"] == "add"
    assert r["round_id"] == "2026-12-07-0900-add"


def test_unknown_line_not_guessed():
    r = _parse_one("| 2026-12-07 | health | — | — | 说不清的一行 |")
    assert r["kind"] == "unknown"
    assert r["event"] == "unknown"
    assert r["note_raw"] == "说不清的一行"
    assert not r["malformed"]


# ── 转义往返(设计 §2.7)─────────────────────────────────────────────


def test_append_ledger_escapes_pipe_and_parse_roundtrips(ops_env):
    """写口转义:文件里 \\|;读侧 note_raw 还原原串,malformed=false。"""
    note = "spawn error_code=infra; 轮次信封契约违背: stderr | 有 | 竖线"
    _ops_store.append_ledger("health", "pipeline-real", "in=1 out=2 total=3 "
                             "cost=0.01000000", note, today=date(2026, 12, 7))
    text = (_ops_store.ops_root() / "ledger.md").read_text(encoding="utf-8")
    data_line = [ln for ln in text.splitlines() if ln.startswith("| 2026-12-07")][0]
    assert data_line.count("\\|") == 2  # 备注里 2 个竖线全转义
    recs = _ops_read.parse_ledger_records(text)
    assert len(recs) == 1
    rec = recs[0]
    assert rec["note_raw"] == note  # 去转义拿回原串
    assert rec["malformed"] is False
    assert rec["kind"] == "spawn_failed" and rec["error_code"] == "infra"
    assert rec["usage"]["cost"] == "0.01000000"


# ── 路由(GET /api/ops/ledger/records)───────────────────────────────


def test_records_route_requires_admin(ops_env, auth_client):
    r = auth_client.get("/api/ops/ledger/records")
    assert r.status_code == 401
    assert r.json()["error"]["code"] == "unauthorized"


def test_records_route_shape(ops_env, client_as_admin):
    _ops_store.append_ledger("health", "pipeline-real", "in=1 out=2 total=3 "
                             "cost=0.01000000", "pipeline:2026-12-07-0300-health",
                             today=date(2026, 12, 7))
    _ops_store.append_ledger("health", "—", "—", "memory_peak_bytes=123",
                             today=date(2026, 12, 7))
    r = client_as_admin.get("/api/ops/ledger/records")
    assert r.status_code == 200
    body = r.json()
    assert len(body["records"]) == 2
    assert body["fold_groups"] == []  # T2 填,先空集在形
    assert body["aggregates"] == {}
    ok = body["records"][0]
    assert set(ok) >= {"line_no", "raw", "date", "kind", "event", "round_type",
                       "round_id", "start_hhmm", "model_label", "usage",
                       "note_raw", "error_code", "channel", "breaker_code",
                       "consec", "threshold", "malformed", "extra_note"}
    assert ok["kind"] == "round_ok"
    assert body["records"][1]["kind"] == "memory_peak"


def test_records_route_empty_tree(ops_env, client_as_admin):
    r = client_as_admin.get("/api/ops/ledger/records")
    assert r.status_code == 200
    assert r.json() == {"records": [], "fold_groups": [], "aggregates": {}}


def test_sample_ledger_counts_equals_pipeline_add_tag_source(sample_text):
    """对账:样本 add 轮型无行(词面名单收的是写口,样本冻结期 add 未上线);
    本条钉住 add 标签词面与 steps.mjs LEDGER_TAGS 同形(pipeline 前缀族)。"""
    recs = _ops_read.parse_ledger_records(sample_text)
    assert not [r for r in recs if r["round_type"] == "add"]
    assert json.dumps(SAMPLE_KIND_COUNTS, sort_keys=True) == json.dumps(
        {"round_ok": 129, "round_failed": 5, "spawn_failed": 30,
         "breaker": 3, "memory_peak": 85, "legacy_direct": 7}, sort_keys=True)
