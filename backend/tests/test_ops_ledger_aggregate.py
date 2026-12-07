"""聚合 / 按天折叠 / 其他记录 / 缺省行数 N(档案页历史执行 T2;设计
ledger-design.md §2.2,裁决 2/3/4)。

验收锚点(设计 §3 T2):
- 聚合数字与一次性对账脚本在样本上的读数对账(期望值独立冻结自
  独立脚本 2026-12-08 读数 + ops 侧 monthSpendOfLedgerText 同逻辑 node
  一次性运行,不从被测模块推导,防套套逻辑):
  cost_ok 0.22259569 / cost_failed 0.00029130 / cost_other 0.01081001 /
  cost_total 0.23369700(设计稿 0.2337 同源)/ 缺失 118;按月 spend 与
  budget.mjs monthSpendOfLedgerText 同口径对账(2026-10 0.03241005、
  2026-11 0.15717256、2026-12 0.04411439)。
- 折叠:样本 30 条启动失败 → 7 组 + 4 单行(被折 26 条);条数 1 不折;
  round_failed 永不进折叠。
- N(裁决 4)= 主表行 − 被折明细 + 折叠行 = 148(设计 §1 缺省视图规模)。
"""

from collections import Counter
from datetime import date
from pathlib import Path

import pytest

from ipdb import _ops_read, _ops_store

SAMPLE_PATH = Path(
    __file__).resolve().parent / "fixtures" / "ops_archive_sample_ledger.md"


@pytest.fixture(scope="module")
def sample_text() -> str:
    return SAMPLE_PATH.read_text(encoding="utf-8")


@pytest.fixture
def ops_env(tmp_path, monkeypatch):
    monkeypatch.setenv("IP_RADAR_DATA_DIR", str(tmp_path))
    return tmp_path


def _overview(sample_text):
    return _ops_read.ledger_overview(sample_text)


# ── 折叠(裁决 2)─────────────────────────────────────────────────────


def test_sample_fold_groups(sample_text):
    """样本 30 条启动失败 → 7 组 + 4 单行;组内容逐项冻结(独立对账读数)。"""
    overview = _overview(sample_text)
    groups = overview["fold_groups"]
    assert len(groups) == 7
    want = [
        ("2026-10-20", "health", 3, {"model_face": 3}, [5, 7, 8]),
        ("2026-10-21", "discover", 2, {"model_face": 2}, [10, 11]),
        ("2026-10-25", "health", 3, {"model_face": 1, "infra": 2}, [24, 25, 27]),
        ("2026-10-26", "health", 10,
         {"model_face": 2, "infra": 8}, [29, 31, 33, 35, 37, 39, 41, 43, 45, 47]),
        ("2026-10-27", "health", 3, {"infra": 3}, [49, 51, 53]),
        ("2026-10-28", "health", 3, {"infra": 3}, [55, 57, 59]),
        ("2026-10-29", "health", 2, {"infra": 2}, [61, 63]),
    ]
    got = [(g["date"], g["round_type"], g["count"], g["codes"], g["line_nos"])
           for g in groups]
    assert sorted(got) == sorted(want)
    folded_lines = {ln for g in groups for ln in g["line_nos"]}
    assert len(folded_lines) == 26
    # 单条不折:这 4 行仍以记录身份在主表里
    mains = {r["line_no"] for r in overview["records"]}
    for ln in (9, 12, 18, 75):  # 10-21 health / 10-22 / 10-24 断表 / 10-31
        assert ln in mains
        assert ln not in folded_lines


def test_fold_threshold_and_key(sample_text):
    """阈值:同日同型 1 条不折 / 2 条折;同日不同型分桶,1 条的桶不折。"""
    lines = [
        "| 2026-12-07 | health | — | — | spawn error_code=infra |",
        "| 2026-12-07 | health | — | — | spawn error_code=infra |",
        "| 2026-12-07 | discover | — | — | spawn error_code=model_face |",
        "| 2026-12-08 | health | — | — | spawn error_code=infra |",
    ]
    groups, folded = _ops_read.fold_spawn_failures(
        _ops_read.parse_ledger_records("\n".join(lines)))
    assert len(groups) == 1  # 只有 12-07 health 达到 2 条
    g = groups[0]
    assert (g["date"], g["round_type"], g["count"]) == ("2026-12-07", "health", 2)
    assert g["codes"] == {"infra": 2}
    assert folded == {g["line_nos"][0], g["line_nos"][1]}


def test_round_failed_never_folds(sample_text):
    """round_failed 每条都是真轮次,同日同型多条也不折(设计 §2.2)。
    先钉两条输入确实解析为 round_failed(S-7②(#969):解析器回归时
    不许空绿)。"""
    lines = [
        "| 2026-11-27 | health | pipeline-real | in=1 out=2 total=3 "
        "cost=0.00000001 | pipeline-failed:2026-11-27-0300-health "
        "error_code=model_face |",
        "| 2026-11-27 | health | pipeline-real | in=1 out=2 total=3 "
        "cost=0.00000001 | pipeline-failed:2026-11-27-0301-health "
        "error_code=model_face |",
    ]
    recs = _ops_read.parse_ledger_records("\n".join(lines))
    assert [r["kind"] for r in recs] == ["round_failed", "round_failed"]
    groups, folded = _ops_read.fold_spawn_failures(recs)
    assert groups == []
    assert folded == set()


def test_fold_group_error_code_empty_bucket():
    """无 error_code= 词面的行(如 spawn 拒跑)归 "" 键,不猜码。"""
    lines = [
        "| 2026-12-07 | health | — | — | spawn 拒跑:轮号已被占用 |",
        "| 2026-12-07 | health | — | — | spawn 拒跑:轮号已被占用 |",
    ]
    groups, _ = _ops_read.fold_spawn_failures(
        _ops_read.parse_ledger_records("\n".join(lines)))
    assert len(groups) == 1
    assert groups[0]["codes"] == {"": 2}


# ── 其他记录(裁决 3)─────────────────────────────────────────────────


def test_split_other_records(sample_text):
    records = _ops_read.parse_ledger_records(sample_text)
    main, other = _ops_read.split_other_records(records)
    assert len(main) == 167  # 259 − 85 内存 − 7 早期直跑
    assert len(other) == 92
    assert Counter(r["kind"] for r in other) == {
        "memory_peak": 85, "legacy_direct": 7}
    assert sorted(main + other, key=lambda r: r["line_no"]) == records  # 零丢弃
    assert all(r["raw"] for r in other)  # 原文随行保留(证据不灭失)


# ── 聚合(设计 §2.2 + 任务书「失败数按错误码」)────────────────────────


def test_sample_aggregates_total(sample_text):
    records = _ops_read.parse_ledger_records(sample_text)
    total = _ops_read.aggregate_ledger_records(records)["total"]
    assert total["ok_by_type"] == {"discover": 15, "health": 114}
    assert total["failed_by_code"] == {"account_rate_limited": 1,
                                       "model_face": 4}
    assert total["spawn_failed_by_code"] == {"infra": 19, "model_face": 11}
    assert total["cancelled"] == 0
    assert total["breaker_events"] == 3
    # 独立对账脚本冻结读数(含早期直跑 cost_other;设计稿 0.2337 同源)
    assert total["cost_ok"] == 0.22259569
    assert total["cost_failed"] == 0.0002913
    assert total["cost_other"] == 0.01081001
    assert total["cost_total"] == 0.233697
    assert total["cost_missing_rows"] == 118  # 259 − 141(有 usage 行)
    assert total["usage_totals"] == {"in": 1133193, "out": 102177,
                                     "total": 1451306}


def test_sample_aggregates_by_month_matches_month_spend(sample_text):
    """按月 cost_total 与 ops 月度准入 monthSpendOfLedgerText 同口径对账
    (node 一次性运行冻结读数;设计 §2.2「两处数字理论上相等」)。"""
    records = _ops_read.parse_ledger_records(sample_text)
    by_month = _ops_read.aggregate_ledger_records(records)["by_month"]
    assert list(by_month) == ["2026-10", "2026-11", "2026-12"]  # 排序出海
    assert by_month["2026-10"]["cost_total"] == 0.03241005
    assert by_month["2026-11"]["cost_total"] == 0.15717256
    assert by_month["2026-12"]["cost_total"] == 0.04411439
    # 缺失行数 = monthSpendOfLedgerText skipped 同口径(57/58/3)
    assert [by_month[m]["cost_missing_rows"] for m in by_month] == [57, 58, 3]
    # 分月轮次与失败(任务书「按类型 / 按错误码」;独立对账脚本冻结读数)
    assert by_month["2026-10"]["ok_by_type"] == {"health": 10}
    assert by_month["2026-10"]["spawn_failed_by_code"] == {
        "infra": 19, "model_face": 11}
    assert by_month["2026-11"]["ok_by_type"] == {"health": 87, "discover": 10}
    assert by_month["2026-11"]["failed_by_code"] == {
        "account_rate_limited": 1, "model_face": 1}
    assert by_month["2026-12"]["ok_by_type"] == {"health": 17, "discover": 5}
    assert by_month["2026-12"]["failed_by_code"] == {"model_face": 3}
    assert by_month["2026-12"]["breaker_events"] == 3


def test_aggregate_no_evidence_not_zero():
    """缺 cost / 缺 usage 的行不计也不当 0(无证据即无话);只有轮次行时
    cost_ok/cost_failed 分开给,其他记录无成本行时 cost_other = None。"""
    records = _ops_read.parse_ledger_records("\n".join([
        "| 2026-12-07 | health | pipeline-real | in=1 out=2 total=3 "
        "cost=0.02000000 | pipeline:2026-12-07-0300-health |",
        "| 2026-12-07 | health | pipeline-real | in=0 out=0 total=0 "
        "cost=0.00000000 | pipeline-failed:2026-12-07-0301-health "
        "error_code=model_face |",
        "| 2026-12-07 | health | — | — | spawn error_code=infra |",
        "| 2026-12-07 | health | — | — | memory_peak_bytes=1 |",
    ]))
    total = _ops_read.aggregate_ledger_records(records)["total"]
    assert total["cost_ok"] == 0.02
    assert total["cost_failed"] == 0.0  # 有值(归零)照记,与缺失不同
    assert total["cost_other"] is None  # 内存行无 cost,不给 0
    assert total["cost_total"] == 0.02
    assert total["cost_missing_rows"] == 2  # spawn + 内存行
    assert total["usage_totals"] == {"in": 1, "out": 2, "total": 3}


def test_usage_cell_without_cost_counts_missing_and_segments_still_added():
    """P2-2(#969):用量格有字但取不到 cost=(如 `pi_rc=0 out_len=42`,
    先例 lib-sh.test.mjs:119/123)→ 计缺失不 500,与 budget.mjs:103-104
    skipped 同口径;同格有 in=/out= 分段照加(旧实现既不计花费也不计缺失)。"""
    records = _ops_read.parse_ledger_records("\n".join([
        "| 2026-12-07 | health | pipeline-real | pi_rc=0 out_len=42 | "
        "pipeline:2026-12-07-0300-health |",
        "| 2026-12-07 | health | pipeline-real | in=5 out=6 total=11 | "
        "pipeline:2026-12-07-0301-health |",
    ]))
    total = _ops_read.aggregate_ledger_records(records)["total"]
    assert total["cost_ok"] is None  # 两行都取不到 cost,不编 0
    assert total["cost_missing_rows"] == 2
    assert total["usage_totals"] == {"in": 5, "out": 6, "total": 11}  # 分段照加


def test_usage_non_numeric_tokens_skipped_not_500():
    """S-2(#969):用量格非数字令牌(cost= 不可解析 / 分段非整数)→
    跳过并计缺失,不 500。"""
    records = _ops_read.parse_ledger_records("\n".join([
        "| 2026-12-07 | health | pipeline-real | cost=0.01 in=x out=2 | "
        "pipeline:2026-12-07-0300-health |",
        "| 2026-12-07 | health | pipeline-real | cost=n/a | "
        "pipeline:2026-12-07-0301-health |",
    ]))
    total = _ops_read.aggregate_ledger_records(records)["total"]
    assert total["cost_ok"] == 0.01  # 第一行 cost=0.01 可解析照计
    assert total["cost_missing_rows"] == 1  # cost=n/a 不可解析 → 缺失
    assert total["usage_totals"] == {"in": None, "out": 2, "total": None}


def test_cancelled_row_cost_goes_to_cost_failed():
    """P2-3(#969,主会话裁):取消的是真轮次,成本归 cost_failed(设计
    §2.5 失败筛选含取消),不落 cost_other;取消行带成本的用例钉住分支。"""
    records = _ops_read.parse_ledger_records(
        "| 2026-12-07 | health | pipeline-real | cost=0.01000000 | "
        "admin 取消:round=2026-12-07-0300-health 管道未关 |\n")
    assert records[0]["kind"] == "cancelled"  # 输入先钉
    total = _ops_read.aggregate_ledger_records(records)["total"]
    assert total["cancelled"] == 1
    assert total["cost_failed"] == 0.01
    assert total["cost_other"] is None
    assert total["cost_total"] == 0.01


def test_aggregate_skips_non_date_keys():
    """S-4(#969):日期格不是 YYYY-MM-DD 形状的行不进按月/按天键,不落
    "" / 垃圾键;total 照收(宁少算的是键,不是证据)。"""
    bad = {"date": "not-a-date", "kind": "round_ok", "round_type": "health",
           "error_code": "", "usage": None}
    good = {"date": "2026-12-07", "kind": "round_ok", "round_type": "health",
            "error_code": "", "usage": None}
    aggs = _ops_read.aggregate_ledger_records([bad, good])
    assert list(aggs["by_month"]) == ["2026-12"]
    assert list(aggs["by_day"]) == ["2026-12-07"]
    assert aggs["total"]["ok_by_type"] == {"health": 2}  # total 不丢行


def test_aggregate_by_day_and_empty(sample_text):
    records = _ops_read.parse_ledger_records(sample_text)
    aggs = _ops_read.aggregate_ledger_records(records)
    assert len(aggs["by_day"]) == len({r["date"] for r in records})
    day = aggs["by_day"]["2026-10-26"]
    assert day["spawn_failed_by_code"] == {"infra": 8, "model_face": 2}
    assert _ops_read.aggregate_ledger_records([]) == {
        "by_month": {}, "by_day": {},
        "total": _ops_read._aggregate_scope([])}
    empty = _ops_read._aggregate_scope([])
    assert empty["cost_total"] is None
    assert empty["usage_totals"] == {"in": None, "out": None, "total": None}


# ── 缺省行数 N(裁决 4)与 overview 总装 ─────────────────────────────


def test_sample_default_row_count_n(sample_text):
    overview = _overview(sample_text)
    # 259 = 主表 167 + 其他 92;n = 167 − 26 被折明细 + 7 折叠行 = 148
    assert len(overview["records"]) == 167
    assert len(overview["other_records"]) == 92
    assert overview["n"] == 148


def test_overview_n_excludes_other_records(sample_text):
    """N 不含其他记录;折叠组替换被折明细按 1 行计(裁决 4;S-7④(#969)
    改名:原用例名与断言方向相反)。"""
    text = "\n".join([
        "# 运营轮次台账",
        "",
        "| 日期 | 轮次 | model | 用量 | 备注 |",
        "|---|---|---|---|---|",
        "| 2026-12-07 | health | — | — | spawn error_code=infra |",
        "| 2026-12-07 | health | — | — | spawn error_code=infra |",
        "| 2026-12-07 | health | — | — | spawn error_code=model_face |",
        "| 2026-12-08 | health | — | — | spawn error_code=infra |",
        "| 2026-12-08 | health | — | — | memory_peak_bytes=1 |",
    ]) + "\n"
    overview = _ops_read.ledger_overview(text)
    assert len(overview["fold_groups"]) == 1
    assert overview["fold_groups"][0]["count"] == 3
    assert overview["n"] == 2  # 折叠行 1 + 12-08 单行 1;内存行不计(裁决 4)
    # 被折明细仍留在 records(fold_groups.line_nos 指进 records 取原文,
    # 前端点开折叠行逐条列出;主表隐藏由前端按 line_nos 收行)
    assert len(overview["records"]) == 4
    assert len(overview["other_records"]) == 1


# ── 路由归口(GET /api/ops/ledger/records 的 T2 面)──────────────────


def test_records_route_sample_reconciliation(ops_env, client_as_admin):
    """样本台账走路由:计数 / 折叠 / 聚合 / N 全链路与纯函数一致。"""
    import shutil
    (ops_env / "ops").mkdir(parents=True, exist_ok=True)
    shutil.copy(SAMPLE_PATH, ops_env / "ops" / "ledger.md")
    r = client_as_admin.get("/api/ops/ledger/records")
    assert r.status_code == 200
    body = r.json()
    assert body["n"] == 148
    assert len(body["records"]) == 167
    assert len(body["other_records"]) == 92
    assert len(body["fold_groups"]) == 7
    assert body["aggregates"]["total"]["cost_total"] == 0.233697


def test_records_route_append_after_escape_no_false_fold(ops_env):
    """转义往返行(备注含竖线)不误入折叠:写口转义后该行仍是 5 格,
    并非 malformed(T1 修批 P2-2 后口径;S-7①(#969) 改准 docstring);
    同日两条转义备注仍按同日同型折(码同为 infra)——折叠只看 kind/日期/型。"""
    note = "spawn error_code=infra; stderr | 有 | 竖线"
    _ops_store.append_ledger("health", "—", "—", note, today=date(2026, 12, 7))
    _ops_store.append_ledger("health", "—", "—", note, today=date(2026, 12, 7))
    text = (_ops_store.ops_root() / "ledger.md").read_text(encoding="utf-8")
    overview = _ops_read.ledger_overview(text)
    assert len(overview["fold_groups"]) == 1
    assert overview["fold_groups"][0]["codes"] == {"infra": 2}
    assert overview["fold_groups"][0]["line_nos"] == [5, 6]
    assert overview["n"] == 1


# ── 预算拒跑留痕行(#968 评审 P1-1:kind=spawn_failed / event=budget_refused /
#    error_code=budget_monthly;失败数 / 折叠 / N 全按失败算)──────────────


def test_budget_refused_line_parsed_as_failure_end_to_end():
    """解析层端到端:台账拒跑行 → spawn_failed/budget_refused/budget_monthly,
    走 overview 后进失败数与折叠;N 走实现不由用例自算(S-7③(#969);
    原 strict xfail 标记已删,T1 修批合龙后真验)。"""
    line = "| 2026-12-07 | health | — | — | budget_monthly refused est=0.05 cap=30 |"
    text = "\n".join([
        "# 运营轮次台账", "",
        "| 日期 | 轮次 | model | 用量 | 备注 |", "|---|---|---|---|---|",
        line, line,
        "| 2026-12-08 | discover | — | — | budget_monthly refused est=0.06 cap=30 |",
    ]) + "\n"
    recs = _ops_read.parse_ledger_records(text)
    assert all(r["kind"] == "spawn_failed" for r in recs)  # 输入先钉,防空绿
    assert recs[0]["event"] == "budget_refused"
    assert recs[0]["error_code"] == "budget_monthly"
    total = _ops_read.aggregate_ledger_records(recs)["total"]
    assert total["spawn_failed_by_code"] == {"budget_monthly": 3}
    assert total["cost_missing_rows"] == 3
    overview = _ops_read.ledger_overview(text)
    groups = overview["fold_groups"]
    assert len(groups) == 1  # 同日同型 2 条折 1 组;单条不折
    assert groups[0]["codes"] == {"budget_monthly": 2}
    assert groups[0]["date"] == "2026-12-07"
    assert overview["n"] == 2  # 实现口径:折叠行 1 + 12-08 单行 1(S-7③:不自算)
