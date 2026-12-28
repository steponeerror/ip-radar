"""月轮「待退役清单」节渲染用例(#2185,#2150-b3;只读不改权重)。

数据面(裁决 2026-12-29):表1 = 在飞条目(`_ops_items.list_items` 过滤
`probe_class == "retire_line"` 或 `cause_group == "redundancy"`,缺省只列
active);表2 = 探针 state.json 探过的源(最近独占率/探测日期,独占率升序)
+ 记分卡冗余度 ≥ 0.9 的补充行。夹具形状照 list_items/_load_state 现产。
"""

import pytest

from ipdb._eval.monthly import compose_monthly_md, render_retire_lines


def _item(source, probe_class, error_signature, status="active",
          severity="high", cause_group="staleness"):
    return {"id": f"2026-12-01-item-{source[:10]}",
            "action": "disable_source",
            "args": {"source": source},
            "evidence": {"observed_at": "2026-12-01T00:00:00Z"},
            "impact": "x", "rollback": "x",
            "dedup_key": {"source": source, "probe_class": probe_class,
                          "error_signature": error_signature},
            "severity": severity, "cause_group": cause_group,
            "status": status}


def _probe_state():
    return {
        "alpha_feed": {"hash": "a", "last_ts": "2026-12-28T03:00:00Z",
                       "history": [{"ts": "2026-12-28T03:00:00Z",
                                    "rate": 0.10}]},
        "beta_feed": {"hash": "b", "last_ts": "2026-12-28T04:00:00Z",
                      "history": [{"ts": "2026-12-28T04:00:00Z",
                                   "rate": 0.50}]},
    }


def _compose(retire_lines):
    return compose_monthly_md(
        {}, [], [], [], [], {}, retire_lines=retire_lines)


def test_section_lists_active_items_and_two_tables():
    items = [
        _item("stale_src", "retire_line", "content_90d"),
        _item("dup_src", "exclusive_probe", "exclusive_rate_low",
              severity="medium", cause_group="redundancy"),
        _item("old_src", "retire_line", "content_90d", status="done"),
        _item("gone_src", "exclusive_probe", "exclusive_rate_low",
              status="dismissed", cause_group="redundancy"),
        _item("napped_src", "retire_line", "stale_90d", status="snoozed"),
    ]
    lines = render_retire_lines(items, _probe_state(),
                                oc_latest={"big_src": 0.95})
    md = _compose(lines)
    assert "## 待退役清单" in md
    # 表1:在飞条目(缺省只列 active),依据列 = error_signature 原文 + 中文注
    assert "stale_src" in md and "content_90d" in md
    assert "dup_src" in md and "exclusive_rate_low" in md
    # 终态条目不列
    assert "old_src" not in md
    assert "gone_src" not in md
    # snoozed 不逐条展开,节末缓期计数一行
    assert "napped_src" not in md
    assert "另有 1 条已缓期" in md
    # 表2:探测过的源按独占率升序(0.10 的 alpha_feed 在 0.50 的 beta_feed 前)
    ia, ib = md.index("alpha_feed"), md.index("beta_feed")
    assert ia < ib
    assert "2026-12-28T03:00:00Z" in md
    # 补充行:记分卡冗余度 ≥0.9、不在表2主体 → 独占率格「—」+ 达标标注
    big = md.index("big_src")
    assert big > ib
    assert "冗余度" in md[md.index("\n", big) - 40:md.index("\n", big) + 40]
    # 节首交代两个数来自两处
    assert "探针" in md and "记分卡" in md


def test_probed_and_high_oc_source_single_row():
    items = []
    lines = render_retire_lines(items, _probe_state(),
                                oc_latest={"beta_feed": 0.93})
    md = _compose(lines)
    # 整行字面(评审 R1):正分支的达标备注要有真断言,不能靠节首句的「冗余度」空过
    assert ("| beta_feed | 50.0% | 2026-12-28T04:00:00Z"
            " | 冗余度≥90%(93.0%) |") in md
    assert md.count("| beta_feed |") == 1


def test_no_section_when_kwarg_absent():
    # schema-stable:不传 retire_lines 不出节(既有调用零变化)
    assert "待退役清单" not in compose_monthly_md({}, [], [], [], [], {})


def test_empty_state_fallback_sentence():
    lines = render_retire_lines([], {}, oc_latest=None)
    md = _compose(lines)
    assert "## 待退役清单" in md
    assert "无" in md
    # 兜底一句,不留空节(表头也不出)
    assert "|" not in md.split("## 待退役清单", 1)[1]


def test_probed_note_only_at_or_above_floor():
    # OCR-2186-1:表2 备注列必须先比 RETIRE_OC_FLOOR 再标「冗余度≥90%」;
    # _oc_latest 返回所有有指标文件的源,低于线的源标达标 = 假证据
    lines = render_retire_lines([], _probe_state(),
                                oc_latest={"alpha_feed": 0.42})
    md = _compose(lines)
    # alpha_feed 照常出行,但不带达标标注
    assert "alpha_feed" in md
    assert "冗余度≥90%" not in md
    assert "42.0%" not in md


def test_below_floor_extra_source_not_listed_above_floor_is():
    # OCR-2186-1 补充行侧:低于达标线的未探测源不进表2;≥ 线的照常出补充行
    low = render_retire_lines([], _probe_state(),
                              oc_latest={"src_a": 0.42})
    assert "src_a" not in _compose(low)
    high = render_retire_lines([], _probe_state(),
                               oc_latest={"src_a": 0.93})
    md = _compose(high)
    row = md[md.index("src_a"):md.index("\n", md.index("src_a"))]
    assert "—" in row and "冗余度≥90%(93.0%)" in row


def test_include_snoozed_expands_without_nap_sentence():
    # OCR-2186-2:include_snoozed=True 已逐条展开,不得再打「另有 N 条已缓期」
    items = [_item("napped_src", "retire_line", "stale_90d",
                   status="snoozed")]
    md = _compose(render_retire_lines(items, _probe_state(),
                                      include_snoozed=True))
    assert "napped_src" in md
    assert "已缓期" not in md


def test_terminal_flagged_source_shows_dash_row_not_false_fallback():
    # 备料道要点 10:终态条目的源读数被隐藏,但兜底句不得说「尚无探测读数」
    items = [_item("old_src", "retire_line", "content_90d", status="done")]
    state = {"old_src": {"hash": "o", "last_ts": "2026-12-28T05:00:00Z",
                         "history": [{"ts": "2026-12-28T05:00:00Z",
                                      "rate": 0.30}]}}
    md = _compose(render_retire_lines(items, state))
    # 终态源照常出行,独占率格「—」(读数不给),兜底句不出
    assert "old_src" in md
    assert "30.0%" not in md
    assert "无可展示的探测读数" not in md
    # 真的没探测过任何源时才出「无可展示的探测读数」
    empty = _compose(render_retire_lines([], {}))
    assert "无可展示的探测读数" in empty
    assert "本轮无 active 待退役条目" in empty
    assert "无在飞" not in empty


def test_mixed_terminal_and_active_source_not_in_table2():
    # OCR 增量轮 1:dedup_key 是三元组,同一源可同时有 done 与 active 条目;
    # 在飞条目已在表1,该源不得再进表2(带独占率或「—」都算重复)
    items = [_item("mix_src", "retire_line", "content_90d", status="done"),
             _item("mix_src", "retire_line", "stale_90d")]
    state = {"mix_src": {"hash": "m", "last_ts": "2026-12-28T07:00:00Z",
                         "history": [{"ts": "2026-12-28T07:00:00Z",
                                      "rate": 0.60}]}}
    md = _compose(render_retire_lines(items, state))
    # 修后无表 2,直接断言标题不出现(评审 R8:切字符串的写法在无表 2 时空转)
    assert "### 被探测过的源" not in md
    assert "60.0%" not in md


def test_snoozed_hidden_readings_not_claimed_missing():
    # OCR 增量轮 2:snoozed 源的读数被隐藏(裁决 3),兑底句措辞要对
    # 「被隐藏」也成立,不得假称「尚无探测读数」
    items = [_item("napped_src", "retire_line", "stale_90d",
                   status="snoozed")]
    state = {"napped_src": {"hash": "n", "last_ts": "2026-12-28T06:30:00Z",
                            "history": [{"ts": "2026-12-28T06:30:00Z",
                                         "rate": 0.40}]}}
    md = _compose(render_retire_lines(items, state))
    assert "尚无探测读数" not in md
    assert "无可展示的探测读数" in md
    assert "另有 1 条已缓期" in md
    # 兜底句第一分句按词义说 active(评审 R3:snoozed 也算在飞,说「无在飞」自相矛盾)
    assert "本轮无 active 待退役条目" in md
    assert "无在飞" not in md


def test_inflight_flagged_source_not_duplicated_in_table2():
    # OCR 增量轮:在飞(active/snoozed)条目的源已在表1,不得在表2
    # 重复出带独占率的行(裁决 1「同源只出一行」)
    items = [_item("stale_src", "retire_line", "content_90d"),
             _item("napped_src", "retire_line", "stale_90d",
                   status="snoozed")]
    state = dict(_probe_state())
    state["stale_src"] = {"hash": "s", "last_ts": "2026-12-28T06:00:00Z",
                          "history": [{"ts": "2026-12-28T06:00:00Z",
                                       "rate": 0.20}]}
    state["napped_src"] = {"hash": "n", "last_ts": "2026-12-28T06:30:00Z",
                           "history": [{"ts": "2026-12-28T06:30:00Z",
                                        "rate": 0.40}]}
    md = _compose(render_retire_lines(items, state))
    t2 = md.split("### 被探测过的源", 1)[1].split("###", 1)[0]
    assert "stale_src" not in t2 and "napped_src" not in t2
    assert "20.0%" not in md and "40.0%" not in md


def test_render_is_readonly_zero_tree_writes(tmp_path, monkeypatch):
    """门 3:渲染路径不调 create_item、ops 树零写入。

    只盖「树已存在」的情形(生产里 ops 树恒在):建树留在快照前,
    run_readout 真正的读路径 list_items() + _load_state() 在快照窗口里跑。
    """
    from ipdb import _ops_items
    monkeypatch.setenv("IP_RADAR_DATA_DIR", str(tmp_path))
    monkeypatch.setattr(_ops_items, "create_item",
                        lambda **kw: (_ for _ in ()).throw(
                            AssertionError("渲染路径不得开条目")))
    from ipdb import _admission_probe
    # 先建树(生产里 ops 树恒在),快照后整条渲染链零写入
    _ops_items.list_items()
    _admission_probe.artifacts_dir()
    snap = {p: p.read_bytes() for p in sorted(tmp_path.rglob("*"))
            if p.is_file()}
    items = _ops_items.list_items()
    state = _admission_probe._load_state()
    lines = render_retire_lines(items, state, oc_latest=None)
    md = _compose(lines)
    assert "## 待退役清单" in md
    after = {p: p.read_bytes() for p in sorted(tmp_path.rglob("*"))
             if p.is_file()}
    assert after == snap


def test_history_dict_entry_skipped_not_crash():
    # 评审 R4:state 里某源 history 是非空 dict 时 hist[-1] 会 KeyError 拖垮
    # 整份月报;要跳过该源,其余照出
    state = dict(_probe_state())
    state["bad_feed"] = {"hash": "x", "history": {"a": 1}}
    md = _compose(render_retire_lines([], state))
    assert "bad_feed" not in md
    assert "alpha_feed" in md and "beta_feed" in md


