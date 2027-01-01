"""月轮报告 v2 测试 (S28 记分卡 / S30 行动区块 / S24 锚对 OC / S34 偷泊
诊断 / S6 年度递减 / S12+S17 换版注记 / Q22 诊断层统计)。

fixtures 全 fake, 无引擎/DB 依赖: readout 手工按 T8 layered_readout 输出
契约构造; model_history 按 suite.write_model_report JSON 形状; sources =
带 .name/.provenance_tier 假对象(测试假注入, T3 真源同形状)。锚对 OC
快照经真实 export_source_keysets 落盘(不手造 meta.json)。
"""
import gzip
import os
import json
import tempfile
from datetime import date, timedelta
from pathlib import Path

from ipdb._eval.keysets import export_source_keysets
from ipdb._eval.monthly import (
    ANCHOR_PAIRS,
    CARRIED,
    DONE,
    OPEN,
    ActionItem,
    compose_action_block,
    compose_monthly_md,
    load_anchor_conflict,
    load_dispositions,
    load_leg_status,
    render_anchor_conflict,
    render_anchor_oc,
    render_consensus_diag,
    render_leg_status,
    render_scorecard,
    render_steal_parking_diag,
    report_month,
    load_face_compare,
    render_face_note,
)

DAY = 86400
BASE = 1_700_000_000


# ── fixtures ───────────────────────────────────────────────────


def _ok_block(hits=2, rate=0.2, k_all=None, k_nh=None, **extra):
    block = {"status": "OK", "hits": hits, "rate": rate,
             "k_all": k_all if k_all is not None else {"1": hits},
             "k_nonhoneypot": k_nh if k_nh is not None else {"1": hits},
             "ctype_mix": {"spam": hits}}
    block.update(extra)
    return block


def _no_layer_block():
    return {"status": "NO-LAYER", "hits": None, "rate": None,
            "k_all": None, "k_nonhoneypot": None, "ctype_mix": None}


def _readout(**over):
    ro = {
        "layers": {
            "truth": _ok_block(split_by_long_memory=None),
            "infra": _ok_block(),
            "neutral": _ok_block(),
            "consensus": _ok_block(),
        },
        "intersection_audit": {k: {"removed_overlap": 0, "notes": []}
                               for k in ("truth", "infra", "neutral", "consensus")},
        "degraded": False,
        "derived_only_corroboration": 0,
    }
    ro.update(over)
    return ro


class _Src:
    def __init__(self, name, tier="B"):
        self.name, self.provenance_tier = name, tier


def _model_report(gen, scores, movers):
    return {"kind": "model", "generated_at": gen,
            "scores": [{"source": n, "theta": t} for n, t in scores],
            "movers": movers}


def _prev(id, status, deadline="2026-09-01", title="旧待办", source="truth"):
    return ActionItem(id=id, title=title, source=source,
                      deadline=deadline, status=status)


# ── load_dispositions ──────────────────────────────────────────


def test_load_dispositions_reads_human_file(tmp_path):
    (tmp_path / "dispositions.json").write_text(json.dumps(
        {"truth-2026-09": "DONE", "last_annual_review": "2026-01"}))
    d = load_dispositions(tmp_path)
    assert d["truth-2026-09"] == "DONE"
    assert d["last_annual_review"] == "2026-01"


def test_load_dispositions_missing_file_empty(tmp_path):
    assert load_dispositions(tmp_path) == {}


# ── compose_action_block: 生成规则 ─────────────────────────────


def test_no_layer_generates_item_naming_layer():
    today = date(2026, 10, 14)
    ro = _readout()
    ro["layers"]["consensus"] = _no_layer_block()
    ro["degraded"] = True
    items = compose_action_block(ro, [], {}, today)
    new = [i for i in items if i.id == "consensus-2026-10"]
    assert len(new) == 1
    assert new[0].status == OPEN
    assert "consensus" in new[0].title          # title 点名层
    assert new[0].deadline == (today + timedelta(days=35)).isoformat()


def test_k_nonhoneypot_all_zero_ok_layer_generates_item():
    ro = _readout()
    ro["layers"]["truth"]["k_nonhoneypot"] = {0: 4}   # 有命中但全 0 非蜜罐源
    items = compose_action_block(ro, [], {}, date(2026, 10, 14))
    assert any(i.id == "truth-k0-2026-10" and "truth" in i.title for i in items)
    # 混合直方图与零命中层不触发
    ro2 = _readout()
    ro2["layers"]["truth"]["k_nonhoneypot"] = {0: 1, 2: 3}
    ro2["layers"]["infra"]["k_nonhoneypot"] = {}
    got = compose_action_block(ro2, [], {}, date(2026, 10, 14))
    assert got == []


def test_pool_exhaustion_over_10pct_generates_item():
    ro = _readout(assembly_stats={"expected_pool": 570, "actual": 500})
    items = compose_action_block(ro, [], {}, date(2026, 10, 14))
    assert any(i.id == "consensus-pool-2026-10" for i in items)
    # <10% 竭率与 stats 缺席都不触发(宁少算待办)
    ok_ro = _readout(assembly_stats={"expected_pool": 570, "actual": 520})
    assert compose_action_block(ok_ro, [], {}, date(2026, 10, 14)) == []
    assert compose_action_block(_readout(), [], {}, date(2026, 10, 14)) == []


# ── compose_action_block: 状态机 ───────────────────────────────


def test_prev_open_without_disposition_becomes_carried_deadline_moves():
    today = date(2026, 11, 5)
    prev = [_prev("truth-2026-09", OPEN)]
    items = compose_action_block(_readout(), prev, {}, today)
    assert len(items) == 1
    assert items[0].id == "truth-2026-09"        # 上轮 id 保留
    assert items[0].status == CARRIED
    assert items[0].deadline == (today + timedelta(days=35)).isoformat()


def test_prev_done_and_disposition_done_never_reappear():
    prev = [_prev("a-2026-09", DONE), _prev("b-2026-09", OPEN)]
    dispositions = {"b-2026-09": "DONE"}
    assert compose_action_block(_readout(), prev, dispositions,
                                date(2026, 11, 5)) == []


def test_disposition_open_with_note_keeps_open():
    prev = [_prev("a-2026-09", OPEN)]
    items = compose_action_block(_readout(), prev, {"a-2026-09": "OPEN"},
                                 date(2026, 11, 5))
    assert items[0].status == OPEN


def test_same_month_regenerate_dedupes_by_id():
    # 同月内重跑: 上轮同 id 携带项在位, 规则不再生成重复行
    today = date(2026, 10, 14)
    ro = _readout()
    ro["layers"]["truth"] = _no_layer_block()
    prev = [_prev("truth-2026-10", OPEN, title="truth 层 NO-LAYER")]
    items = compose_action_block(ro, prev, {}, today)
    assert [i.id for i in items].count("truth-2026-10") == 1


def test_same_month_done_disposition_suppresses_regeneration():
    # 同月重跑: 上轮项人裁 DONE 后, 仍触发的规则不得复活同 id 为 OPEN
    # (裁决 "DONE 不再现"; 复现 Critical: DONE continue 未记 seen)
    today = date(2026, 10, 14)
    ro = _readout()
    ro["layers"]["truth"] = _no_layer_block()      # 规则同月再触发
    prev = [_prev("truth-2026-10", OPEN, title="truth 层 NO-LAYER")]
    items = compose_action_block(ro, prev, {"truth-2026-10": "DONE"}, today)
    assert items == []                              # 消账项不复活


# ── render_scorecard ───────────────────────────────────────────


def test_scorecard_quartile_bands_by_rank():
    scores = [(f"s{i}", 0.9 - i * 0.1) for i in range(8)]
    movers = [f"s{i}" for i in range(8)]
    hist = [_model_report("2026-10-01", scores, movers)]
    rows = render_scorecard(hist, [_Src(f"s{i}") for i in range(8)],
                            today=date(2026, 10, 14))
    by = {r[0]: r for r in rows}
    assert [by[f"s{i}"][1] for i in range(8)] == list("AABBCCDD")
    # pinned(θ=None 不入 movers)无档
    hist2 = [_model_report("2026-10-01", scores + [("pinned", None)],
                           movers)]
    rows2 = render_scorecard(hist2, [_Src(f"s{i}") for i in range(8)]
                             + [_Src("pinned")], today=date(2026, 10, 14))
    assert dict((r[0], r) for r in rows2)["pinned"][1] == "—"


def test_scorecard_90d_window_excludes_old_reports():
    hist = [
        _model_report("2026-01-05", [("a", 0.0)], ["a"]),   # 老报告出局
        _model_report("2026-09-01", [("a", 0.4)], ["a"]),
        _model_report("2026-10-01", [("a", 0.6)], ["a"]),
    ]
    rows = render_scorecard(hist, [_Src("a")], today=date(2026, 10, 14))
    assert rows[0][3] == "0.500"


def test_scorecard_redundency_from_oc_latest_else_na():
    hist = [_model_report("2026-10-01", [("a", 0.5), ("b", 0.4)],
                          ["a", "b"])]
    rows = render_scorecard(hist, [_Src("a"), _Src("b")],
                            oc_latest={"a": 0.123}, today=date(2026, 10, 14))
    by = {r[0]: r for r in rows}
    assert by["a"][2] == "12.3%" and by["b"][2] == "N/A"
    assert by["a"][5] == "B"  # 六元组(#1416 E3): [4] = IP 占比, [5] = provenance


# ── render_consensus_diag (Q22) ────────────────────────────────


def test_consensus_diag_renders_present_and_na():
    full = render_consensus_diag({"pool": 570, "contributing_sources": 42,
                                  "catalog_excluded": 3, "desync": 7,
                                  "keyset_errors": {"ghost": "FileNotFoundError", "dirsrc": "IsADirectoryError"}})
    assert any("570" in l for l in full)
    assert any("42" in l for l in full)
    # review-1758 P1-1:标签 = 口径原文「键集取不到的源数」,计数非 0 附错名
    assert any("键集取不到的源数" in l and "3" in l
               and "ghost" in l and "dirsrc" in l for l in full)
    assert any("脱同步" in l and "7" in l for l in full)
    empty = render_consensus_diag({})
    assert len(empty) == 4 and all("N/A" in l for l in empty)


# ── render_anchor_oc (S24) ─────────────────────────────────────


def _write_run(root: Path, run_id: str, day: float, per_source: dict):
    class S:  # #1674 T6:export_source_keysets 缺省走解析器面
        def __init__(self, name, p):
            self.name, self._path = name, p

        def member_networks(self):
            import re as _re
            pat = _re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}(?:/\d+)?\b")
            for tok in pat.findall(self._path.read_text(errors="ignore")):
                yield tok
    srcs = []
    for name, ips in per_source.items():
        p = root / "_raw" / f"{run_id}-{name}.txt"
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("\n".join(ips) + "\n")
        srcs.append(S(name, p))
    return export_source_keysets(srcs, root, run_id,
                                  now=BASE + day * DAY)


def test_anchor_oc_uses_latest_run_and_renders_values(tmp_path):
    root = tmp_path / "keysets"
    _write_run(root, "r0", 0, {
        "emerging_threats": ["1.1.1.1"],
        "spamhaus": ["1.1.1.1", "2.2.2.2"],
        "firehol": ["3.3.3.3"],
        "greensnow": ["3.3.3.3"],
    })
    # 最新轮: ET∩SH = 1, min=2 → OC 0.50;greensnow 本轮缺 → 名单缺失
    _write_run(root, "r1", 30, {
        "emerging_threats": ["1.1.1.1", "2.2.2.2"],
        "spamhaus": ["2.2.2.2", "3.3.3.3"],
        "firehol": ["9.9.9.9"],
    })
    lines = render_anchor_oc(root)
    # #714 起 ANCHOR_PAIRS 从 LINEAGE_ANCHORS 派生(15 对),按对名取行,
    # 不再按位取(位置随声明面漂);节首多一行计数行,不占对位
    assert lines[0].startswith("锚对 OC:") and "有读数" in lines[0]
    pair_lines = lines[1:]
    assert len(pair_lines) == len(ANCHOR_PAIRS)
    et_sh = next(l for l in pair_lines if l.startswith("锚对 OC: emerging_threats×spamhaus"))
    assert et_sh == "锚对 OC: emerging_threats×spamhaus = 0.50(只监测不设门)"
    fh_gs = next(l for l in pair_lines if l.startswith("锚对 OC: firehol×greensnow"))
    assert "N/A(名单缺失)" in fh_gs
    # r1 只有 et/sh/firehol 三源在→3 对有读数,其余 12 对 N/A
    assert f"有读数 3 / N/A {len(ANCHOR_PAIRS) - 3}" in lines[0]


def test_anchor_oc_missing_dir_never_crashes(tmp_path):
    lines = render_anchor_oc(tmp_path / "nope")
    # 全部 N/A 折一行(名单缺失),不再 15 行同文
    assert lines == [f"锚对 OC:{len(ANCHOR_PAIRS)} 对全部 N/A(名单缺失)"]


# ── ANCHOR_PAIRS 派生钉(#714)──────────────────────────────────
# 字面清单 = 派生式 `(r, a) for r, os in sorted(LINEAGE_ANCHORS.items())
# for a in os` 在声明面现状(#665 后 15 对)下的应有结果;声明面或派生式
# 漂移即红(提醒同步改这里)。声明面冻结的正主是
# `tests/eval/test_eval_config.py::test_republishes_closure_covers_production_anchors`;
# 本钉独有的是派生结果(排序/方向)。
_EXPECTED_ANCHOR_PAIRS = (
    ("danmeuk_tor", "tor_exits"),
    ("emerging_threats", "spamhaus"),
    ("firehol", "greensnow"),
    ("firehol", "spamhaus"),
    ("firehol", "emerging_threats"),
    ("firehol", "ustc_blackip"),
    ("maltrail_mass_scanner", "scanner_ranges"),
    ("ustc_blackip", "spamhaus"),
    ("ustc_blackip", "emerging_threats"),
    # ("x4bnet_vpn", "protonvpn") 随 #1768 撤源退场
    # ziyadnz 五对(ciarm/spamhaus/ipsum/emerging_threats/gorkemgun)
    # 随 2026-12-02 撤源退场
)


def test_anchor_pairs_track_lineage_anchors():
    from ipdb._logodds import LINEAGE_ANCHORS
    assert ANCHOR_PAIRS == _EXPECTED_ANCHOR_PAIRS
    # 方向一致性:每对必是 (转载者, 其声明的锚),不与 LINEAGE_ANCHORS
    # 反向或漏员(轻量交叉,不做全量重推导)
    for republisher, anchor in ANCHOR_PAIRS:
        assert anchor in LINEAGE_ANCHORS.get(republisher, ())
    assert {r for r, _ in ANCHOR_PAIRS} == set(LINEAGE_ANCHORS)


# ── render_steal_parking_diag (S34) ────────────────────────────


def test_steal_parking_rc_same_keyset_changed_names_source(tmp_path):
    # rc 3→3 恒定而键集 +1/−1: 模板行点名源(S34 偷泊嫌疑→人裁)
    root = tmp_path / "keysets"
    _write_run(root, "r0", 0, {"et": ["1.1.1.1", "2.2.2.2", "3.3.3.3"]})
    _write_run(root, "r1", 30, {"et": ["1.1.1.1", "2.2.2.2", "4.4.4.4"]})
    lines = render_steal_parking_diag(root)
    assert len(lines) == 1
    assert lines[0].startswith("偷泊嫌疑: et")
    assert "rc 恒定 3" in lines[0] and "+1" in lines[0] and "-1" in lines[0]
    assert "人裁" in lines[0]


def test_steal_parking_rc_changed_or_keyset_same_no_line(tmp_path):
    # rc 已变 → 非偷泊; 键集没变 → 无嫌疑行(宁少算)
    root = tmp_path / "keysets"
    _write_run(root, "r0", 0, {"growing": ["1.1.1.1", "2.2.2.2"],
                               "frozen": ["9.9.9.9"]})
    _write_run(root, "r1", 30, {"growing": ["1.1.1.1", "2.2.2.2", "3.3.3.3"],
                                "frozen": ["9.9.9.9"]})
    assert render_steal_parking_diag(root) == []


def test_steal_parking_fewer_than_two_runs(tmp_path):
    root = tmp_path / "keysets"
    _write_run(root, "r0", 0, {"et": ["1.1.1.1"]})
    assert render_steal_parking_diag(root) == ["偷泊诊断: 快照不足(<2 轮)"]
    assert render_steal_parking_diag(tmp_path / "nope") == \
        ["偷泊诊断: 快照不足(<2 轮)"]


def test_steal_parking_missing_member_skips_all_missing_line(tmp_path):
    # 最新轮该源 gz 缺席 → 跳过不炸; 无可比对源 → 单行声明
    root = tmp_path / "keysets"
    _write_run(root, "r0", 0, {"et": ["1.1.1.1", "2.2.2.2"]})
    _write_run(root, "r1", 30, {"et": ["1.1.1.1", "3.3.3.3"]})
    (root / "r1" / "et.txt.gz").unlink()
    assert render_steal_parking_diag(root) == ["偷泊诊断: 无可比对"]


# ── compose_monthly_md ─────────────────────────────────────────


def _header_meta(**over):
    hm = {
        "eval_env": "monthly",
        "corpus": {"truth": {"version": "v2", "fingerprint": "ff2"}},
        "prev_fingerprints": {"truth": "ff1"},
        "annual": "2026-01",
        "today": date(2026, 10, 14),
        "epsilon": {0.0: 0.1200, 0.05: 0.1140, 0.10: 0.1080},
    }
    hm.update(over)
    return hm


_ITEMS = [
    ActionItem("a-2026-10", "待办一", "truth", "2026-11-18", OPEN),
    ActionItem("b-2026-10", "待办二", "infra", "2026-11-18", OPEN),
    ActionItem("c-2026-09", "待办三", "neutral", "2026-11-18", CARRIED),
    ActionItem("d-2026-09", "已结", "consensus", "2026-11-18", DONE),
]


def test_md_header_disposition_counts_and_all_sections():
    md = compose_monthly_md(
        _readout(), ["①混杂一", "②混杂二"], _ITEMS,
        [("src", "A", "12.3%", "0.500", "—", "B")],  # 六元组(#1416 E3)
        ["- 池大小: 570", "锚对 OC: firehol×greensnow = N/A(名单缺失)"],
        _header_meta())
    assert "OPEN 2 / CARRIED 1 / DONE 1" in md
    assert "ε=0.05" in md and "0.1140" in md          # F7 三档行
    assert "9 个月" in md and "2026-01" in md         # S6 递减计数
    assert "换版=趋势重置" in md and "S12/S17" in md  # S12/S17 注记
    assert "monthly" in md                            # eval_env
    assert "R10 混杂披露" in md and "①混杂一" in md
    assert "记分卡" in md and "12.3%" in md and "0.500" in md
    assert "锚对 OC" in md and "池大小: 570" in md    # S24 并入诊断节
    assert "人裁终局" in md                           # 声明 r 脚注
    for banned in ("威胁层", "干净层"):      # _Avoid_ 禁词; F1 由
        assert banned not in md                # 「无综合总分」脚注显式声明


def test_md_stable_fingerprint_no_reset_note_and_unset_annual():
    md = compose_monthly_md(
        _readout(), [], [], [], [],
        _header_meta(prev_fingerprints={"truth": "ff2"}, annual=None))
    assert "换版=趋势重置" not in md
    assert "未设" in md


def test_md_reset_note_excludes_rolling_consensus():
    # 终审 P1-3b: 共识代理层=滚动语料(Q22 诊断层裁决), 月月自然更替≠
    # 趋势重置事件 → 豁免换版注记(声明行替代静默省略); 稳定层实变仍注记
    hm = _header_meta(
        corpus={"truth": {"version": "v2", "fingerprint": "ff2"},
                "infra": {"version": "i9", "fingerprint": "if9"},
                "consensus": {"version": "c9", "fingerprint": "cf9"}},
        prev_fingerprints={"truth": "ff1", "infra": "if8",
                           "consensus": "cf1"})
    md = compose_monthly_md(_readout(), [], [], [], [], hm)
    reset = [l for l in md.splitlines() if "换版=趋势重置" in l]
    assert reset and "infra" in reset[0] and "truth" in reset[0]
    assert "consensus" not in reset[0]          # 滚动层不进注记行
    assert "滚动语料" in md                      # 豁免声明行在场
    # 仅 consensus 指纹变 → 不出换版行
    hm2 = _header_meta(
        corpus={"consensus": {"version": "c9", "fingerprint": "cf9"}},
        prev_fingerprints={"consensus": "cf1"})
    md2 = compose_monthly_md(_readout(), [], [], [], [], hm2)
    assert "换版=趋势重置" not in md2
    assert "滚动语料" in md2


def test_md_reset_note_truth_two_arm_scanner_ranges_join():
    """SR-T2 D3(#213 / ADR 0011): S17 趋势重置注记 —— ops 两臂真指纹换版。"""
    with tempfile.TemporaryDirectory() as td:
        from ipdb._eval.layer_builders import scanner_ranges_prefixes
        from ipdb._eval.truth_layer import build_truth_layer
        tmp = Path(td)
        csv = tmp / "scanner_ranges.csv"
        csv.write_text("40.124.175.0/24,Stretchoid\n2600:1f00::/24,Amazon\n",
                       encoding="utf-8")
        # 与 test_eval_truth_layer._BIG_RANGES 同构: 10.0.0.0 起步 10k 段
        base = 167_772_160  # int("10.0.0.0")
        big = [(base + i * 256, 256, "20000101") for i in range(10_000)]
        raw = ["40.124.175.29", "5.1.0.5", "9.9.9.9"]
        legacy = ["10.0.0.0/8"]
        a_dir, b_dir = tmp / "a", tmp / "b"
        meta_a = build_truth_layer(raw, big, legacy, a_dir, "v1")
        meta_b = build_truth_layer(raw, big,
                                   legacy + scanner_ranges_prefixes(csv),
                                   b_dir, "v1")
        assert meta_a.fingerprint != meta_b.fingerprint  # 换版前提
        md = compose_monthly_md(
            _readout(), [], [], [], [],
            _header_meta(corpus={"truth": {"version": meta_b.version,
                                            "fingerprint": meta_b.fingerprint}},
                         prev_fingerprints={"truth": meta_a.fingerprint}))
        reset = [ln for ln in md.splitlines() if "换版=趋势重置" in ln]
        assert reset, "换版未出注记行"
        assert "truth" in reset[0] and meta_a.fingerprint in reset[0] \
            and meta_b.fingerprint in reset[0]


def test_md_reset_note_corpus_swap_hornet_to_v2(tmp_path):
    """#262 T3: 换卷(真值指纹变化, Hornet→v2)月趋势线重置 —— S17 既有
    判例的扩展用例: 换卷由人裁执行(truth-v2-swap 判定只建言), 执行后
    月报 truth 指纹 = v2 卷指纹 → 换版注记必须点亮(趋势断言仅限指纹
    未变窗口, ADR 0017 §5「换版即 S17 趋势重置」)。两造指纹都出自
    真实构建器(v1 三闸 ETL / T1 快照装配), 非手拼。"""
    from test_eval_truth_v2 import MIN_COMPONENT_IPS, _context
    from ipdb._eval.assets import load_asset
    from ipdb._eval.truth_layer import build_truth_layer
    from ipdb._eval.truth_v2 import run_truth_v2

    # Hornet 现行卷: v1 三闸 ETL 出的 truth 资产
    base = 167_772_160  # int("10.0.0.0")
    big = [(base + i * 256, 256, "20000101") for i in range(10_000)]
    hornet_dir = tmp_path / "hornet"
    meta_h = build_truth_layer(
        ["40.124.175.29", "5.1.0.5", "9.9.9.9"], big, ["10.0.0.0/8"],
        hornet_dir, "hornet-202609")
    # v2 卷: T1 构建器对合成周快照装配出版(过组件闸)
    ctx = _context(tmp_path / "v2", n_pass=MIN_COMPONENT_IPS)
    res_v2 = run_truth_v2(ctx["components"], rir_dir=ctx["rir_dir"],
                          scanner_csv=ctx["scanner_csv"], allowlist=None,
                          out_root=tmp_path / "v2out", eval_env="monthly")
    assert res_v2["status"] == "published"
    meta_v2 = load_asset(res_v2["asset_dir"])[1]
    assert meta_h.fingerprint != meta_v2.fingerprint  # 换卷前提(指纹实变)

    # 换卷执行后(truth 层 = v2 卷): 月报趋势重置注记点亮
    md = compose_monthly_md(
        _readout(), [], [], [], [],
        _header_meta(corpus={"truth": {"version": meta_v2.version,
                                        "fingerprint": meta_v2.fingerprint}},
                     prev_fingerprints={"truth": meta_h.fingerprint}))
    reset = [ln for ln in md.splitlines() if "换版=趋势重置" in ln]
    assert reset, "换卷后未出趋势重置注记"
    assert meta_h.fingerprint in reset[0] and meta_v2.fingerprint in reset[0]
    assert "指纹未变窗口" in md       # 趋势断言辖域声明行仍在


def test_md_empty_action_block_renders_placeholder():
    md = compose_monthly_md(_readout(), [], [], [], [], _header_meta())
    assert "OPEN 0 / CARRIED 0 / DONE 0" in md


def test_md_steal_parking_lines_after_consensus_default_none():
    md = compose_monthly_md(
        _readout(), [], [], [], ["- 池大小: 570"], _header_meta(),
        steal_parking_lines=["偷泊嫌疑: et (rc 恒定 3, 键集 +1/-1)→人裁"])
    assert md.index("池大小") < md.index("偷泊嫌疑: et")  # Q22 行之后
    default = compose_monthly_md(_readout(), [], [], [], ["- 池大小: 570"],
                                 _header_meta())
    assert "偷泊" not in default  # 缺省 None → 节不变(schema-stable)


def test_md_anchor_family_hades_note_static_line():
    """#233 交付块4(ADR 0013):锚读数族可操纵面注记 = 头块常驻静态
    披露行(HADES NDSS'25 式投毒),不随数据变、无可选参数(共识豁免
    行同律);落点=腿级行之后(头块尾)。"""
    md = compose_monthly_md(_readout(), [], [], [], [], _header_meta())
    note = [l for l in md.splitlines() if "HADES" in l]
    assert note and "NDSS'25" in note[0], md
    assert "人裁终局" in note[0]          # 与声明 r 同口径
    assert "不持门" in note[0]
    # 落点:腿级行之后(头块尾静态注记)
    md2 = compose_monthly_md(_readout(), [], [], [], [], _header_meta(),
                             leg_status_lines=["- 腿级状态(#193 C5): model=rc0"])
    assert md2.index("腿级状态") < md2.index("HADES")


# ── #193 C5: 腿级状态件读法 + 月报腿级行 ───────────────────────

def test_load_leg_status_picks_latest_and_skips_bad(tmp_path):
    """月轮壳写 leg-status-<ts>.json(readout 渲染前件);读法同
    load_prev_northstar 形制: 排序 glob 取最新, 坏件跳过不炸(宽容律)。"""
    (tmp_path / "leg-status-20261024-010101.json").write_text(
        "{ bad json", encoding="utf-8")
    (tmp_path / "leg-status-20261024-010102.json").write_text(
        json.dumps({"schema": "leg-status/1",
                    "legs": {"model": 0, "anchors": 1, "readout": None}}),
        encoding="utf-8")
    leg = load_leg_status(tmp_path)
    assert leg is not None
    assert leg["legs"]["anchors"] == 1 and leg["legs"]["readout"] is None


def test_load_leg_status_missing_returns_none(tmp_path):
    assert load_leg_status(tmp_path) is None  # 首轮无件 → 不虚构


def test_load_latest_json_three_laws(tmp_path):
    """#353 折并单源 _load_latest_json 三律直测: 坏件跳过不炸 /
    无件 None / 文件名升序取末次(最新件坏 → 次新顶上)。"""
    from ipdb._eval.monthly import _load_latest_json
    assert _load_latest_json(tmp_path, "x-*.json") is None  # 律②无件 → None
    (tmp_path / "x-1.json").write_text(
        json.dumps({"a": 1}), encoding="utf-8")
    (tmp_path / "x-2.json").write_text("{ bad json", encoding="utf-8")
    (tmp_path / "x-3.json").write_text(
        json.dumps([1, 2]), encoding="utf-8")  # 合法 JSON 但非 dict 形状
    # 律①坏件/非 dict 跳过 + 律③末次合法 dict 即最新(x-2 坏 x-3 非 dict)
    assert _load_latest_json(tmp_path, "x-*.json") == {"a": 1}
    # exclude_names 先于读排除(load_prev_northstar 上轮件口径)
    assert _load_latest_json(
        tmp_path, "x-*.json", exclude_names=("x-1.json",)) is None


def test_render_leg_status_red_named_null_in_flight():
    lines = render_leg_status({"schema": "leg-status/1",
                               "legs": {"model": 0, "anchors": 1,
                                        "readout": None}})
    joined = "\n".join(lines)
    assert "anchors=rc1" in joined      # 红腿带 rc 点名
    assert "进行中" in joined            # readout null=渲染时本腿在飞
    assert "model=rc0" in joined        # 绿腿全景一行(rcN 紧凑形)
    assert any("腿级红" in l for l in lines)   # 红腿单独点名一行


def test_render_leg_status_all_green_no_red_callout():
    lines = render_leg_status({"schema": "leg-status/1",
                               "legs": {"model": 0, "readout": None}})
    assert not any("腿级红" in l for l in lines)


def test_md_leg_status_lines_position_and_default_none():
    md = compose_monthly_md(
        _readout(), [], [], [], ["- 池大小: 570"], _header_meta(),
        north_star_lines=["- 北星: x"],
        leg_status_lines=["- 腿级状态: model=0 | anchors=1"])
    assert md.index("北星") < md.index("腿级状态") < md.index("## 分层读数")
    default = compose_monthly_md(_readout(), [], [], [], ["- 池大小: 570"],
                                 _header_meta())
    assert "腿级状态" not in default   # 缺省 None 不出(schema-stable)


# ── #543 票 B 月轮两列渲染 ─────────────────────────────────────


def test_md_decay_two_columns_rendered_when_keys_present():
    ro = _readout()
    ro["layers"]["truth"]["decay_factor_by_ctype"] = {
        "scanner": {"mean": 0.5, "median": 0.5, "n": 3}}
    ro["layers"]["truth"]["decay_shift_by_ctype"] = {"scanner": {"7->6": 3}}
    md = compose_monthly_md(ro, [], [], [], [], _header_meta())
    assert "truth 每类型平均衰减因子" in md
    assert "mean 0.500 / median 0.500 (n=3条证据)" in md
    assert "只测量不持门" in md                       # 锚读数族同律声明
    assert "truth 单源地址分数段转移" in md and "7->6:3" in md


def test_md_decay_two_columns_absent_without_keys():
    # 旧工件无键 → schema-stable 不出行; 空块(无证据)也不行(缺证据≠0)
    md = compose_monthly_md(_readout(), [], [], [], [], _header_meta())
    assert "每类型平均衰减因子" not in md
    assert "分数段转移" not in md
    ro = _readout()
    ro["layers"]["truth"]["decay_factor_by_ctype"] = {}
    ro["layers"]["truth"]["decay_shift_by_ctype"] = {}
    md2 = compose_monthly_md(ro, [], [], [], [], _header_meta())
    assert "每类型平均衰减因子" not in md2 and "分数段转移" not in md2


# ── #804 半衰期表复评行(ADR 0023 决策 5:每 3 轮月轮看一次上面两列;
# ── 表非空才出,表空(方案甲现状)不出 schema-stable。表注入用原位
# ── clear/update(表按模块属性被 half_life_for 读,#557 patch 计数门
# ── 是精确相等棘轮,不许新增 setattr 字符串写法)──


def _decay_table_ctx(rows):
    """原位换半衰期表并保证复原(clear/update 同 shift_pools 纪律)。"""
    from contextlib import contextmanager

    @contextmanager
    def ctx():
        from ipdb._logodds import DECAY_OVERRIDES
        saved = dict(DECAY_OVERRIDES)
        DECAY_OVERRIDES.clear()
        DECAY_OVERRIDES.update(rows)
        try:
            yield
        finally:
            DECAY_OVERRIDES.clear()
            DECAY_OVERRIDES.update(saved)
    return ctx()


def test_md_decay_review_line_when_table_filled():
    # 表非空:共识两行之后、行动区块之前出一行(ADR 0023 决策 5)
    ro = _readout()
    ro["layers"]["consensus"]["decay_factor_by_ctype"] = {
        "c2-server": {"mean": 0.824, "median": 0.939, "n": 150}}
    with _decay_table_ctx({"c2-server": 30.0}):
        md = compose_monthly_md(ro, [], [], [], [], _header_meta())
    assert "半衰期表复评" in md
    assert "c2-server=30 天" in md
    assert "平均衰减因子 0.824" in md and "(n=150)" in md
    # 落点:分层读数(含共识两行)之后、行动区块之前
    assert md.index("每类型平均衰减因子") < md.index("半衰期表复评") \
        < md.index("## 行动区块")


def test_md_decay_review_line_absent_when_table_empty():
    # 表空不出行(方案甲现状;缺表 ≠ 0 读数,不冒充)
    with _decay_table_ctx({}):
        md = compose_monthly_md(_readout(), [], [], [], [], _header_meta())
    assert "半衰期表复评" not in md


def test_md_decay_review_line_without_consensus_readout_notes_it():
    # 表键在 consensus 无读数:不编数,显式哨兵(缺证据 ≠ 0,同两列纪律);
    # 整层无读数时指针写「上方无共识读数」不指向空处(#896 评审 S7)
    ro = _readout()
    with _decay_table_ctx({"spam": 45.0}):
        md = compose_monthly_md(ro, [], [], [], [], _header_meta())
    assert "spam=45 天" in md
    assert "本轮 consensus 无该类型读数" in md
    assert "上方无共识读数" in md
    assert "看一次上面两列" not in md


def test_md_decay_review_line_reads_table_via_module_attr():
    """月报读表经 _logodds 模块属性、调用时查(#896 评审 P2-4,设计
    §4 不变量):setattr 整体换表对象后月报行读新表,与计分同源;
    from-import 绑定旧字典对象会读旧表。用直接属性赋值 + try/finally
    复原(patch 计数棘轮不破,同 #557 纪律)。"""
    import ipdb._logodds as lo
    ro = _readout()
    ro["layers"]["consensus"]["decay_factor_by_ctype"] = {
        "c2-server": {"mean": 0.5, "median": 0.5, "n": 4}}
    saved = lo.DECAY_OVERRIDES
    lo.DECAY_OVERRIDES = {"c2-server": 30.0}
    try:
        md = compose_monthly_md(ro, [], [], [], [], _header_meta())
    finally:
        lo.DECAY_OVERRIDES = saved
    assert "半衰期表复评" in md
    assert "c2-server=30 天" in md
    assert "平均衰减因子 0.500" in md


# ── #755:月报「同起点审计」节(信息性盘点只测量不持门)────────────────

def test_render_same_start_section_none_is_na_sentinel():
    from ipdb._eval.monthly import render_same_start_section
    lines = render_same_start_section(None)
    assert lines[0].startswith("## 同起点审计")
    assert "N/A" in "\n".join(lines) and "不虚构" in "\n".join(lines)


def test_render_same_start_section_counts_line():
    from ipdb._eval.monthly import render_same_start_section
    lines = render_same_start_section({
        "schema": "same-start-audit/1",
        "same_start_groups_total": 4663,
        "skipped": 2,
        "audited": 8,
        "immune": 1,
        "errored": 0,
        "artifact": "same-start-audit/same-start-audit-20200101T000000Z.json",
    })
    body = "\n".join(lines)
    assert "4663 对碰撞 / 跳过 2 源" in body, body
    assert "same-start-audit-20200101T000000Z.json" in body, "读数源行缺席"
    assert "不开票" in body, body
    assert "needs-triage" not in body, body


def test_render_same_start_section_lists_skipped_sources():
    """修批评审必改12:跳过源名单出节——名单此前只在工件 sources[] 与腿
    日志,月报读者看不出「跳过了哪些源」。≤10 个逐个点名(与顶层 skipped
    计数同口径:no_raw/oversize/no_member 三态(#986:no_member=目录型源
    缺成员文件,也计入顶层 skipped);error/oversize_error 是另一档不混)。"""
    from ipdb._eval.monthly import render_same_start_section
    lines = render_same_start_section({
        "schema": "same-start-audit/1",
        "same_start_groups_total": 0,
        "skipped": 3,
        "audited": 1,
        "immune": 0,
        "errored": 0,
        "sources": [
            {"name": "binarydefense", "status": "audited"},
            {"name": "urlhaus", "status": "no_raw", "file": "urlhaus.txt"},
            {"name": "cinsys", "status": "oversize", "bytes": 2 << 30},
            {"name": "cloud_ranges", "status": "no_member", "file": "vultr.csv"},
        ],
        "artifact": "same-start-audit/same-start-audit-20200101T000000Z.json",
    })
    body = "\n".join(lines)
    assert "- 跳过源名单: urlhaus、cinsys、cloud_ranges" in body, body


def test_render_same_start_section_skipped_overflow_points_at_artifact():
    """修批评审必改12:>10 个跳过源不逐个点名(节撑爆),写「名单见工件
    sources[]」——证据面在工件,不丢。"""
    from ipdb._eval.monthly import render_same_start_section
    sources = [{"name": f"src_{i}", "status": "no_raw"} for i in range(11)]
    lines = render_same_start_section({
        "schema": "same-start-audit/1",
        "same_start_groups_total": 0,
        "skipped": 11,
        "audited": 0,
        "immune": 0,
        "errored": 0,
        "sources": sources,
        "artifact": "same-start-audit/same-start-audit-20200101T000000Z.json",
    })
    body = "\n".join(lines)
    assert "名单见工件 sources[]" in body, body
    assert "src_0" not in body, "超帽不得再逐个点名"


def test_md_same_start_lines_after_recall_default_none_absent():
    """schema-stable:直接调用方缺省 None 不出节(既有调用零变化);
    run_readout 恒传(缺件渲染 N/A 哨兵)由月轮壳级联覆盖。"""
    md = compose_monthly_md(
        _readout(), [], [], [], [], _header_meta())
    assert "同起点审计" not in md
    md2 = compose_monthly_md(
        _readout(), [], [], [], [], _header_meta(),
        same_start_lines=["## 同起点审计(#755,信息性盘点只测量不持门)", "",
                          "- 同起点审计:0 对碰撞 / 跳过 0 源"])
    assert md2.index("## 同起点审计") > md2.index("## 诊断层统计")


# ── #803: 月报冲突地址行(锚巡检件 results[].conflict,#188)──────────────


def _write_sweep(root: Path, round_id: str, *, results=None, raw=None):
    """ops 轮巡检件夹具(磁盘名 = artifacts.mjs ANCHOR_SWEEP 单一真源);
    raw 直落任意字节(降级信封/坏件用)。"""
    d = root / "rounds" / round_id
    d.mkdir(parents=True)
    body = raw if raw is not None else json.dumps(
        {"kind": "anchor_sweep", "n_total": len(results or []),
         "n_fail": 0, "failures": [], "results": results},
        ensure_ascii=False)
    (d / "08-anchor-sweep.json").write_text(body, encoding="utf-8")


def test_report_month_is_previous_month():
    """报告月 = 运行日的前一个月(#803 评审 P1-1 纯函数钉): 月轮 1 日
    跑、新月零健康轮;越月/越年边界都钉住。变异钉②:改回当月本测红。"""
    assert report_month(date(2027, 1, 1)) == "2026-12"
    assert report_month(date(2026, 3, 15)) == "2026-02"
    assert report_month(date(2026, 1, 31)) == "2025-12"


def test_load_anchor_conflict_aggregates_whole_month_not_snapshot(tmp_path):
    """按报告月聚合记账,非末轮快照(评审 P1-2): 月初轮有 conflict、
    月末轮没有 → 仍出 1 例(冲突是瞬态,镜像实证 2026-11 三地址全在
    月中、末轮全 False)。变异钉①:删聚合改回末轮快照本测红。
    当月键不吃他月轮(月键过滤保持)。"""
    _write_sweep(tmp_path, "2026-12-01-0400-health",
                 results=[{"ip": "8.8.8.8", "conflict": True}])
    _write_sweep(tmp_path, "2026-12-30-1900-health",
                 results=[{"ip": "8.8.8.8", "conflict": False}])
    _write_sweep(tmp_path, "2026-11-30-1900-health",
                 results=[{"ip": "9.9.9.9", "conflict": True}])
    res = load_anchor_conflict(tmp_path, "2026-12")
    assert res["ips"] == ["8.8.8.8"]          # 末轮 False 不抹月初的真
    assert res["conflict_rounds"] == 1 and res["rounds"] == 2
    assert res["month"] == "2026-12" and res["rounds_no_data"] == 0


def test_load_anchor_conflict_dedup_ips_and_replay_rounds(tmp_path):
    """两轮同 IP → 1 例 2 轮;回放轮(-rN,原轮审计)按去尾基轮去重,
    不抬轮数(宁少算,哲学 3)。"""
    _write_sweep(tmp_path, "2026-12-05-0400-health",
                 results=[{"ip": "8.8.8.8", "conflict": True}])
    _write_sweep(tmp_path, "2026-12-05-0400-health-r2",
                 results=[{"ip": "8.8.8.8", "conflict": True}])
    _write_sweep(tmp_path, "2026-12-06-0400-health",
                 results=[{"ip": "8.8.8.8", "conflict": True}])
    res = load_anchor_conflict(tmp_path, "2026-12")
    assert res["ips"] == ["8.8.8.8"]
    assert res["rounds"] == 2                  # -r2 并入基轮 12-05
    assert res["conflict_rounds"] == 2


def test_load_anchor_conflict_degraded_last_round_still_counts(tmp_path):
    """评审 P2-2 钉: 末轮是合法 JSON 的失败信封(steps.mjs ANCHOR_SWEEP
    降级 skipGate 落 {ok:false})不得挡掉整月好件——聚合口径下自然消解:
    出数 + 计「无读数」,不出哨兵。"""
    _write_sweep(tmp_path, "2026-12-27-0300-health",
                 results=[{"ip": "114.114.114.114", "conflict": True}])
    _write_sweep(tmp_path, "2026-12-30-1900-health",
                 raw='{"ok": false, "code": "degraded"}')
    res = load_anchor_conflict(tmp_path, "2026-12")
    assert res is not None and res["ips"] == ["114.114.114.114"]
    assert res["rounds_no_data"] == 1 and res["rounds"] == 1


def test_load_anchor_conflict_bad_file_skipped_good_kept(tmp_path):
    """评审 S-1: 坏件跳过、好件照收(聚合口径下第③律:
    _load_latest_json 同款「末件坏取次新」改写成全月口径)。"""
    _write_sweep(tmp_path, "2026-12-01-0400-health", raw="{ bad json")
    _write_sweep(tmp_path, "2026-12-02-0400-health",
                 results=[{"ip": "1.0.0.1", "conflict": True}])
    res = load_anchor_conflict(tmp_path, "2026-12")
    assert res is not None and res["ips"] == ["1.0.0.1"]
    assert res["rounds_no_data"] == 1


def test_load_anchor_conflict_no_usable_rounds_none(tmp_path):
    """无 rounds/ / 空目录 / 只坏件 → None(整月无可用件,缺件 ≠ 0 例,
    渲染面出「巡检件缺」哨兵)。"""
    assert load_anchor_conflict(tmp_path, "2026-12") is None  # 无 rounds/
    (tmp_path / "rounds").mkdir()
    assert load_anchor_conflict(tmp_path, "2026-12") is None  # 空目录
    _write_sweep(tmp_path, "2026-12-01-0400-health", raw="{ bad json")
    assert load_anchor_conflict(tmp_path, "2026-12") is None  # 只坏件


def test_render_anchor_conflict_line_shape_month_and_rounds():
    """评审 P2-1: 行内显形月份与轮数(月报无月份标签,1 月 1 日出的报告
    写「本月」会被读成 1 月);行数口径 = 去重地址数,附出现轮数
    (行形状 = 镜像 2026-11 实证: 3 地址见于 7/91 轮)。"""
    res = {"month": "2026-11", "rounds": 91, "rounds_no_data": 0,
           "conflict_rounds": 7,
           "ips": ["1.0.0.1", "114.114.114.114", "8.8.8.8"]}
    assert render_anchor_conflict(res, "2026-11") == [
        "- 冲突地址(锚巡检件 2026-11 月): 3 例(1.0.0.1、114.114.114.114、"
        "8.8.8.8;出现于 7/91 轮;同时被说坏和说干净,#188 只观测不持门)"]


def test_render_anchor_conflict_zero_and_no_data_notes():
    """部分轮不可用(坏件/降级信封/无字段)→ 照报但写「M 轮无读数」
    (有轮没证据只写 0 例 = 把缺证据当清白,哲学 2)。变异钉③:删该
    注记本测红。"""
    partial = {"month": "2026-12", "rounds": 3, "rounds_no_data": 2,
               "conflict_rounds": 0, "ips": []}
    assert render_anchor_conflict(partial, "2026-12") == [
        "- 冲突地址(锚巡检件 2026-12 月): 0 例(0/3 轮;2 轮无读数;"
        "同时被说坏和说干净,#188 只观测不持门)"]
    clean = {"month": "2026-12", "rounds": 3, "rounds_no_data": 0,
             "conflict_rounds": 0, "ips": []}
    assert render_anchor_conflict(clean, "2026-12") == [
        "- 冲突地址(锚巡检件 2026-12 月): 0 例(0/3 轮;"
        "同时被说坏和说干净,#188 只观测不持门)"]


def test_render_anchor_conflict_missing_sentinel_names_month():
    """整月无可用件 → 「巡检件缺」哨兵,带月份(缺件 ≠ 0 例,哲学 2)。"""
    assert render_anchor_conflict(None, "2026-12") == [
        "- 冲突地址(锚巡检件 2026-12 月): 巡检件缺"]


def test_monthly_count_equals_sweep_conflict_entries(tmp_path):
    """盘→渲染往返(票面验收线): 巡检件 conflict 条数 → 月报「N 例」,
    行内月份与轮数随件落定(评审 P1-1/P2-1)。"""
    _write_sweep(tmp_path, "2026-12-15-1100-health", results=[
        {"ip": "8.8.8.8", "conflict": False},
        {"ip": "223.5.5.5", "conflict": True},
    ])
    line = render_anchor_conflict(
        load_anchor_conflict(tmp_path, "2026-12"), "2026-12")[0]
    assert "本月" not in line and "2026-12 月" in line
    assert "1 例" in line and "223.5.5.5" in line, line
    assert "出现于 1/1 轮" in line, line


def test_md_conflict_lines_after_leg_status_default_none():
    """落点 = 腿级行后/HADES 注记前(判定门 = 锚集全绿率北星行旁);
    缺省 None 不出行(schema-stable)。变异钉:删 compose 里 conflict
    渲染块本测红。"""
    line = ("- 冲突地址(锚巡检件 2026-12 月): 0 例(0/1 轮;"
            "同时被说坏和说干净,#188 只观测不持门)")
    md = compose_monthly_md(_readout(), [], [], [], [], _header_meta(),
                            conflict_lines=[line])
    assert line in md
    md2 = compose_monthly_md(
        _readout(), [], [], [], [], _header_meta(),
        leg_status_lines=["- 腿级状态(#193 C5): model=rc0"],
        conflict_lines=[line])
    assert md2.index("腿级状态") < md2.index("冲突地址") < md2.index("HADES")
    assert "冲突地址" not in compose_monthly_md(
        _readout(), [], [], [], [], _header_meta())


def test_catalog_excluded_counts_keyset_error_sources():
    """catalog_excluded 口径(#1674 T6 PR-B,design §6 问题 5)= 键集
    取不到的源数;原「_path 为目录」恒真计数在解析器面下失效。"""
    from ipdb._eval.__main__ import _catalog_excluded

    class _S:
        def __init__(self, name):
            self.name = name

    srcs = [_S("a"), _S("b"), _S("c")]
    assert _catalog_excluded(srcs, {"a": "FileNotFoundError: x",
                                    "c": "IsADirectoryError: y"}) == 2
    assert _catalog_excluded(srcs, {}) == 0


# ── 采样面口径节(#1674 PR-C)──────────────────────────────────


def test_face_note_no_doc_sentinel():
    """缺对照件 → 哨兵不静默(同 same_start 节律);本轮面如实写。
    面名随环境开关,断言只钉「如实写明本轮面」不钉具体值;哨兵句必在。"""
    lines = render_face_note(None)
    md = "\n".join(lines)
    assert lines[0].startswith("## 采样面口径")
    # 面名随环境开关(带 IP_RADAR_EVAL_PARSER_FACE=1 跑目录门时 = 解析
    # 器面),断言只钉「如实写明本轮面」不钉具体值;哨兵句必在。
    assert "本轮采样面" in md and "无双面对照件" in md


def test_face_note_names_face_and_rollback_switch(monkeypatch):
    """#1674 T6 翻缺省:不带开关 = 解析器面,文案点名解析器面与回滚
    开关,不再有「翻缺省待所有者裁」;显式 `0` = 旧面。"""
    monkeypatch.delenv("IP_RADAR_EVAL_PARSER_FACE", raising=False)
    md = "\n".join(render_face_note(None))
    assert "本轮采样面: 解析器面" in md
    assert "IP_RADAR_EVAL_PARSER_FACE=0" in md
    assert "翻缺省待" not in md
    monkeypatch.setenv("IP_RADAR_EVAL_PARSER_FACE", "0")
    md2 = "\n".join(render_face_note(None))
    assert "本轮采样面: 旧面" in md2


def test_face_note_with_doc_schema_and_criteria():
    """有对照件 → n_sources/n_skip 行 + 长记忆一次性变化口径 + 对照期
    结束判据(可触发阈值 = 非 SKIP 源两侧差键均 0;评审-1761 P1-3:
    旧「连续一轮归零」判据结构性不可满足,不可证伪;措辞改逐源计数
    口径,评审-1761 P2-1)。"""
    doc = {"schema": "face-compare/1", "n_sources": 40, "n_skip": 3,
           "sources": {}}
    md = "\n".join(render_face_note(doc))
    assert "40 源" in md and "SKIP 3" in md
    assert "keyset_regex_only" in md and "keyset_parser_only" in md
    assert "缺席即断" in md            # 长记忆出局口径
    assert "阈值 = 差键 0" in md        # 对照期结束判据(阈值字面)
    assert "不逐键列名" in md          # P2-1:措辞改计数与集合差规模


def test_face_note_criteria_trigger_when_all_non_skip_comparable():
    """判据可触发的正面样例(评审-1761 P1-3:构造一个满足条件的对照
    件,证明它会触发):全部非 SKIP 源两侧差键均 0 → 渲染「本节可撤」
    分支;SKIP 源不计入可比集(永不可读的源不算归零)。"""
    doc = {"schema": "face-compare/1", "n_sources": 3, "n_skip": 1,
           "sources": {
               "a": {"source": "a", "status": "",
                     "keyset_parser_only": 0, "keyset_regex_only": 0},
               "b": {"source": "b", "status": "",
                     "keyset_parser_only": 0, "keyset_regex_only": 0},
               "s": {"source": "s", "status": "SKIP(NotImplementedError)"},
           }}
    md = "\n".join(render_face_note(doc))
    assert "本件非 SKIP 2 源两侧差键均为 0" in md
    assert "本节可撤" in md
    # 阈值不满足(有差键)→ 走计数分支,不触发可撤句
    doc["sources"]["b"]["keyset_regex_only"] = 5
    md2 = "\n".join(render_face_note(doc))
    assert "1/2 源可比" in md2
    assert "本件非 SKIP 2 源两侧差键均为 0" not in md2


def test_face_note_unreadable_doc_names_artifact():
    md = "\n".join(render_face_note({"schema": "unreadable",
                                     "artifact": "/x/fc.json"}))
    assert "/x/fc.json" in md and "读不出来" in md


def test_load_face_compare_latest_and_unreadable(tmp_path):
    """平面布局 face-compare/face-compare-<ROUND_TS>.json(评审-1761
    P1-1:目录层级与壳写盘路径对上);not_before 过滤旧轮件不冒充
    当轮;坏 JSON → unreadable 信封不炸读数腿。"""
    fc = tmp_path / "compare" / "face-compare"
    fc.mkdir(parents=True)
    old = fc / "face-compare-20200101T000000Z.json"
    new = fc / "face-compare-20200102T000000Z.json"
    old.write_text('{"schema": "face-compare/1", "n_sources": 1}')
    new.write_text('{"schema": "face-compare/1", "n_sources": 2}')
    os.utime(old, (1, 1))
    os.utime(new, (2, 2))
    rep = tmp_path / "monthly"   # loader 语义:out_dir = eval_dir()/<env>,compare 根在其父目录
    doc = load_face_compare(rep)
    assert doc["n_sources"] == 2
    # not_before 滤旧轮件:P1-1(主月报不得嵌上一轮旧件)
    assert load_face_compare(rep, not_before=1.5)["n_sources"] == 2
    assert load_face_compare(rep, not_before=10 ** 12) is None
    new.write_text("{broken")
    doc = load_face_compare(rep)
    assert doc["schema"] == "unreadable" and "face-compare-20200102T000000Z.json" in doc["artifact"]
    assert load_face_compare(tmp_path / "nope" / "monthly") is None


def test_load_face_compare_exact_path_wins_and_missing_is_sentinel(tmp_path):
    """exact_path(补跑腿 IP_RADAR_FACE_COMPARE_FILE)优先:按路径精确
    取当轮件;路径不存在 → None 哨兵,不回退 glob 读旧件(评审-1761
    P1-1 后果二)。"""
    fc = tmp_path / "compare" / "face-compare"
    fc.mkdir(parents=True)
    old = fc / "face-compare-old.json"
    old.write_text('{"schema": "face-compare/1", "n_sources": 1}')
    cur = tmp_path / "elsewhere" / "face-compare-cur.json"
    cur.parent.mkdir()
    cur.write_text('{"schema": "face-compare/1", "n_sources": 9}')
    doc = load_face_compare(tmp_path / "monthly", exact_path=str(cur))
    assert doc["n_sources"] == 9
    assert load_face_compare(tmp_path / "monthly",
                             exact_path=str(tmp_path / "missing.json")) is None


def test_md_face_lines_appended_schema_stable():
    """face_lines 出节;缺省 None 不出(schema-stable,既有调用方零漂移)。"""
    md0 = compose_monthly_md(_readout(), [], [], [], [], _header_meta())
    assert "采样面口径" not in md0
    md = compose_monthly_md(_readout(), [], [], [], [], _header_meta(),
                            face_lines=render_face_note(None))
    assert "## 采样面口径(#1674)" in md


def test_md_face_shift_note_in_header_only_with_face_lines():
    """#2017(#1674 T6 收尾, rulings-20261225 Q9): 采样面换挡说明 = 头块静态披露行:
    翻面提交与日期、键集样本量级与出处、跨换挡点环比是口径变化, 并指向文末
    「采样面口径」节。只在那一节出现时出(不传 face_lines 的调用方输出不变);
    落点 = 锚读数族可操纵面注记之后(同为静态披露行)、正文之前。"""
    md0 = compose_monthly_md(_readout(), [], [], [], [], _header_meta())
    assert "采样面换挡" not in md0
    md = compose_monthly_md(_readout(), [], [], [], [], _header_meta(),
                            face_lines=render_face_note(None))
    head = md.split("\n## ", 1)[0]
    note = [line for line in head.splitlines() if "采样面换挡" in line]
    assert len(note) == 1, head
    for needle in ("b23dbdd6", "2026-12-23", "1362 万 → 2071 万", "+52%",
                   "facts-1674-face-diff", "口径", "「采样面口径」"):
        assert needle in head, (needle, head)
    assert head.index("可操纵面注记") < head.index("采样面换挡")
    assert md.index("采样面换挡") < md.index("## 采样面口径(#1674)")
