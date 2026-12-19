"""月报「域名 / 网址 / 文件哈希的证据」节(#1416 E3,#1030 §1.4/§4):渲染与哨兵面单测。

被钉对象 = monthly.py 的 load_keyed_evidence / render_keyed_evidence /
render_keyed_footnotes / render_keyed_r_compare / _ip_share_cell,以及
compose_monthly_md / render_scorecard 的六元组接线。全部纯函数面:
夹具 dict 进、行列表出,不碰真数据、不联网。"""
import json
from datetime import date
from pathlib import Path

import pytest

from ipdb._eval.monthly import (
    _KEYED_ARTIFACT_RE,
    _ip_share_cell,
    render_consensus_diag,
    compose_monthly_md,
    load_keyed_evidence,
    render_keyed_evidence,
    render_keyed_footnotes,
    render_keyed_r_compare,
    render_scorecard,
)
from ipdb._eval.keyed_evidence import _footnote_lines, scorecard_text

REPO = Path(__file__).resolve().parents[2]  # backend/


def _caveats():
    return {
        "no_truth": "键这一侧今天没有真值;读数只回答「列了什么、互相重合多少」。",
        "list_versions": {"urlhaus": "v1"},
        "same_operator": [{"group": ["threatfox", "urlhaus"],
                           "status": "状态未标注"}],
        "missing_lists": [],
        "benign_lists": "ok",
        "gate_note": "阈值 gate: 只报数、由人判,系统不自动调任何权重",
    }


def _scorecard(**source_overrides):
    sources = [
        {"source": "threatfox", "reconcile": "complete",
         "reconcile_note": "", "key_index_rows": 130994, "ip_keys": 38403},
        {"source": "tweetfeed", "reconcile": "incomplete",
         "reconcile_note": "raw recount off by 12 rows",
         "key_index_rows": 87684, "ip_keys": 7926},
        {"source": "netapi_domains", "reconcile": "complete",
         "reconcile_note": "", "key_index_rows": 288542, "ip_keys": 0},
    ]
    for d in sources:
        d.update(source_overrides.get(d["source"], {}))
    return {
        "schema": "keyed-scorecard/1", "asof": 1765000000,
        "data_dir": "/data", "pool": ["threatfox", "tweetfeed"],
        "sources": sources,
        "rows": [
            {"source": "threatfox", "kind": "domain", "keys": 10,
             "rows": 12,
             "exclusive_rate": 0.5, "exclusive_rate_merged": 0.6,
             "benign": {"any": 1, "checked": 10, "any_via_parent": 0,
                        "hits": {}},
             "first_seen_days": {"median": 3.2}},
            {"source": "tweetfeed", "kind": "url", "keys": 5,
             "rows": 7,
             "exclusive_rate": None, "exclusive_rate_merged": None,
             "benign": None, "first_seen_days": {"median": None}},
        ],
        "caveats": _caveats(),
    }


def _ablation():
    return {
        "schema": "keyed-ablation/1", "asof": 1765000000,
        "candidates": [
            {"source": "tweetfeed", "kinds": {
                "domain": {"n_keys": 300, "accusation_lost": 5,
                           "only_key_named": 3, "corroboration_gain": 0,
                           "own_pairs_corroborated_open": 0.1,
                           "own_pairs_corroborated_off": 0.0,
                           "reconcile": "incomplete", "incomplete": True},
                "hash": {"n_keys": 10, "accusation_lost": 1,
                         "only_key_named": 0, "corroboration_gain": 2,
                         "own_pairs_corroborated_open": None,
                         "own_pairs_corroborated_off": None,
                         "reconcile": "incomplete", "incomplete": True},
            }},
        ],
        "caveats": {
            "uncalibrated": "声明 r 是给 IP 证据定的,未校准。",
            "tweetfeed_zero_weight": "tweetfeed 声明 r = 0.50,永不构成第一手票。",
        },
    }


def _verdict_cell(mal=25, ben=2, und_no_ref=2, n=30):
    und = n - mal - ben
    return {
        "n": n, "malicious": mal, "benign": ben, "undetermined": und,
        "undetermined_no_reference": und_no_ref,
        "undetermined_by_reason": {"no_reference": und_no_ref},
        "malicious_rate_sampled": {"value": mal / n,
                                   "cp95": {"level": "95%",
                                            "lo": 0.735, "hi": 0.979},
                                   "note": "下界(存疑不计入恶意)"},
        "malicious_rate_judged": "样本太少",
        "benign_rate": {"value": ben / n,
                        "cp95": {"level": "95%", "lo": 0.03, "hi": 0.25}},
        "verifiable_rate": (n - und_no_ref) / n if n else None,
        "ctype": {"ok": 25, "judged": 27},
    }


def _verdict(**overrides):
    d = {"schema": "keyed-verdict/1",
         "cells": {"threatfox×domain": _verdict_cell()},
         "pilot_cells": {}, "awaiting": None, "awaiting_cells": []}
    d.update(overrides)
    return d


def _section(scorecard=None, ablation=None, verdict=None, run_id="20200101T000000Z"):
    sc = scorecard if scorecard is not None else _scorecard()
    ab = ablation if ablation is not None else _ablation()
    return render_keyed_evidence(sc, ab, verdict, run_id=run_id)


# ── 验收门 ③:节内容 ─────────────────────────────────────────

def test_section_first_line_and_reconcile():
    lines = _section()
    assert lines[0] == ("本轮读数来自 keyed-scorecard-20200101T000000Z.json"
                        "(时刻 2025-12-06T05:46:40Z)。")
    rec = lines[1]
    assert rec.startswith("对账:")
    assert "threatfox 完整" in rec and "tweetfeed 不完整" in rec
    # 不完整源跟 reconcile_note 原文(英文照抄,不另写一套)
    assert "raw recount off by 12 rows" in rec


def test_table1_rows_and_human_verdict_cell():
    lines = _section(verdict=_verdict())
    t1 = [ln for ln in lines if ln.startswith("| threatfox | domain ")]
    assert t1, lines
    cells = [c.strip() for c in t1[0].strip("|").split("|")]
    assert cells[0] == "threatfox" and cells[1] == "domain"
    assert cells[2] == "10"
    assert cells[3] == "50.0%" and cells[4] == "60.0%"
    assert cells[5] == "1/10 (10.0%; 仅经父级 0)"   # 良性清单命中,scorecard_text 同拼法(域名/网址带经父级数)
    assert cells[6] == "3.2"
    assert cells[7] == "完整"
    assert cells[8] == "30 抽,25 判恶意"        # 主格有样本
    assert cells[9] == "①③②⑤"
    # tweetfeed×url:没量格写「没量」,主格零样本 → 等人工核对
    t2 = [ln for ln in lines if ln.startswith("| tweetfeed | url ")][0]
    cells = [c.strip() for c in t2.strip("|").split("|")]
    assert cells[3] == "没量" and cells[4] == "没量" and cells[5] == "没量"
    assert cells[6] == "没量"
    assert cells[8] == "等人工核对"
    assert cells[9] == "①③"


def test_table1_pilot_only_cell_still_awaiting_human():
    # 试运行批有行、主格零样本(threatfox×domain 现状,#1425 伴随事实)
    v = _verdict(cells={}, pilot_cells={"threatfox×domain": _verdict_cell()})
    lines = _section(verdict=v)
    row = [ln for ln in lines if ln.startswith("| threatfox | domain ")][0]
    assert "等人工核对" in row
    # 试运行批单列行只印抽样数
    pilot = [ln for ln in lines if ln.startswith("| 试运行批(不入主读数)")][0]
    assert "threatfox×domain" in pilot and "| 30 " in pilot


def test_table1_benign_not_measured_wording():
    sc = _scorecard()
    sc["rows"][0]["benign"] = {"any": 0, "checked": 0, "any_via_parent": 0,
                               "hits": {}}
    lines = _section(scorecard=sc)
    row = [ln for ln in lines if ln.startswith("| threatfox | domain ")][0]
    assert "没量(可比 0)" in row


def test_table2_and_fixed_note():
    lines = _section(verdict=_verdict())
    row = [ln for ln in lines if ln.startswith("| threatfox×domain ")][0]
    cells = [c.strip() for c in row.strip("|").split("|")]
    assert cells[1] == "30" and cells[2] == "25" and cells[3] == "2"
    assert cells[4] == "3(2)"                       # 存疑(其中无出处)
    assert cells[5] == "83.3%"                      # 主读数 = 按抽样数下界
    assert cells[6] == "73.5%–97.9%"
    assert cells[7] == "6.7%(3.0%–25.0%)"           # benign>0 印比例+区间
    assert cells[8] == "93.3%"                      # 可核率
    assert cells[9] == "25 对 / 27"
    assert ("可核率 = 抽样里不是「核不了(无出处)」的占比,按上界读"
            "——有出处不等于核得上(E0 的 10 条带链接样本只核上 4 条)。") in lines


def test_table2_zero_benign_zero_event_upper_only():
    v = _verdict()
    v["cells"]["threatfox×domain"]["benign_rate"] = {
        "value": 0.0, "zero_event_upper_95": 0.116}
    lines = _section(verdict=v)
    row = [ln for ln in lines if ln.startswith("| threatfox×domain ")][0]
    assert "0 判良性;双侧 95% 上界 11.6%" in row
    assert "0.0%" not in row


def test_table2_ctype_denominator_zero():
    v = _verdict()
    v["cells"]["threatfox×domain"]["ctype"] = {"ok": 0, "judged": 0}
    lines = _section(verdict=v)
    row = [ln for ln in lines if ln.startswith("| threatfox×domain ")][0]
    assert row.rstrip("|").endswith("0 对 / 0 ")
    # 缺字段印「—」,不把缺当 0(评审 P2-6)
    del v["cells"]["threatfox×domain"]["ctype"]
    lines = _section(verdict=v)
    row = [ln for ln in lines if ln.startswith("| threatfox×domain ")][0]
    assert row.rstrip("|").endswith("— ")


def test_table2_awaiting_single_row():
    lines = _section(verdict=_verdict(awaiting=["等人工核对"], cells={}))
    assert "| 等人工核对 | — | — | — | — | — | — | — | — | — |" in lines


def test_table3_rows_and_tweetfeed_marker_domain_url_not_hash():
    lines = _section()
    dom = [ln for ln in lines if ln.startswith("| tweetfeed | domain ")][0]
    hash_row = [ln for ln in lines if ln.startswith("| tweetfeed | hash ")][0]
    assert dom.rstrip("|").endswith("①③▲ ")      # ▲ 只挂域名、网址行
    assert hash_row.rstrip("|").endswith("①③ ")   # 哈希行不带(评审 P1-2)
    assert "300" in dom and "10.0% / 0.0%" in dom   # 比例格(全开 / 关掉)
    # 不完整格对账列写「不完整」;比例 null 写「—」
    assert "| 不完整 |" in hash_row and "— / —" in hash_row
    # caveats 两条原文照抄
    assert any(ln.startswith("未校准:") and "未校准。" in ln for ln in lines)
    assert any(ln.startswith("tweetfeed 脚注(▲ 行指此):") and
               "永不构成第一手票" in ln for ln in lines)


def test_footnotes_123_identical_to_scorecard_text():
    sc = _scorecard()
    ours = render_keyed_footnotes(sc)
    text_lines = scorecard_text(sc).splitlines()
    theirs = [ln for ln in text_lines
              if ln.startswith(("脚注①", "脚注②", "脚注③"))]
    assert ours[:3] == theirs                     # 逐字相同(同一函数出)
    assert ours[3].startswith("脚注④:") and ours[4].startswith("脚注⑤:")


def test_footnote2_carries_two_qualifiers():
    """#1439:脚注②版本串后必带两句限定语(托管方≠安全 / 榜单旧),
    防「urlhaus × 网址 良性清单命中 99.6%」被读成误报率;原文照抄
    #678 详细设计 §4.4 验收样例,红证 = 删任一句即断言失败。"""
    f2 = _footnote_lines(_caveats())[1]
    assert ("网址条目命中良性清单,多数只是因为挂在公共托管平台"
            "(如 github.com、raw.githubusercontent.com)的主域名下;"
            "托管方是谁,不代表那个网址安全。" in f2)
    assert ("Tranco 榜单是 2025-01-15 的版本;榜单旧了会漏掉新的正当"
            "域名,命中率只能当旁证。" in f2)
    # 句子只在有版本串时跟(未加载面没有可限定的命中率)
    no_version = _footnote_lines({**_caveats(), "list_versions": {}})[1]
    assert "托管方是谁" not in no_version


def test_render_pure_no_socket(tmp_path, monkeypatch):
    """纯函数:socket 换成会炸的假件照常绿,不写任何文件。"""
    import socket

    def _boom(*a, **k):
        raise AssertionError("渲染面不得碰网络")

    monkeypatch.setattr(socket, "create_connection", _boom)
    monkeypatch.setattr(socket.socket, "connect", _boom)
    lines = _section(verdict=_verdict())
    assert lines
    before = sorted(p.name for p in tmp_path.iterdir())
    _section(verdict=_verdict())
    assert sorted(p.name for p in tmp_path.iterdir()) == before


def test_shell_writer_names_match_reader_regex():
    """P1-1:月轮壳(run_keyed_evidence)落的三族文件名模板必须与
    读端 _KEYED_ARTIFACT_RE 同一约定(模板直接从 scripts/monthly_eval.sh
    抽,写读两头谁改了名这条就红)。"""
    import re as _re
    shell = (REPO.parent / "scripts" / "monthly_eval.sh"
             ).read_text(encoding="utf-8")
    templates = set(_re.findall(r"keyed-(scorecard|ablation|verdict)-"
                                r"[$]run_id[.]json", shell))
    assert templates == {"scorecard", "ablation", "verdict"}, templates
    for kind in templates:
        m = _KEYED_ARTIFACT_RE.match(f"keyed-{kind}-20261219T025348Z.json")
        assert m and m.group(1) == kind
    # 评审 P1-1 的反例:manual 重定向名 keyed-verdict-readout-* 不被认
    assert not _KEYED_ARTIFACT_RE.match(
        "keyed-verdict-readout-20261219T025348Z.json")


def test_load_bad_verdict_is_bad_not_awaiting(tmp_path):
    """P1-2:成套里 verdict 件 JSON 坏 → 整组「产物读不出来」,
    不许静默降级成「等人工核对」(任务书 §D / §4.4 触发③)。"""
    d = _write_model(tmp_path, scorecard=True, ablation=True, verdict=True,
                     bad=True)
    bundle, reason = load_keyed_evidence(d)
    assert bundle is None and reason == "产物读不出来"


# ── 验收门 ④:哨兵四触发(load_keyed_evidence + 原因串)────────

def _write_model(tmp_path, *, scorecard=True, ablation=True, verdict=False,
                 run_id="20200101T000000Z", old_mtime=False, bad=False):
    d = tmp_path / "model"
    d.mkdir(exist_ok=True)
    import os
    names = []
    if scorecard:
        names.append(f"keyed-scorecard-{run_id}.json")
    if ablation:
        names.append(f"keyed-ablation-{run_id}.json")
    if verdict:
        names.append(f"keyed-verdict-{run_id}.json")
    for n in names:
        p = d / n
        if bad:
            p.write_text("{not json", encoding="utf-8")
        else:
            body = (_scorecard() if "scorecard" in n
                    else _ablation() if "ablation" in n else _verdict())
            p.write_text(json.dumps(body), encoding="utf-8")
        if old_mtime:
            os.utime(p, (1_000_000_000, 1_000_000_000))
    return d


def test_load_ok_complete_set(tmp_path):
    d = _write_model(tmp_path, verdict=True)
    bundle, reason = load_keyed_evidence(d)
    assert reason is None
    assert bundle["run_id"] == "20200101T000000Z"
    assert bundle["scorecard"]["schema"] == "keyed-scorecard/1"
    assert bundle["ablation"]["schema"] == "keyed-ablation/1"
    assert bundle["verdict"]["schema"] == "keyed-verdict/1"


def test_load_stale_when_not_before_excludes_all(tmp_path):
    d = _write_model(tmp_path, old_mtime=True)
    bundle, reason = load_keyed_evidence(d, not_before=2_000_000_000)
    assert bundle is None and reason == "没有本轮新写的成套产物"
    # not_before=None 不设这道门,取最新一组
    bundle, reason = load_keyed_evidence(d)
    assert reason is None


def test_load_bad_json_is_trigger3(tmp_path):
    d = _write_model(tmp_path, bad=True)
    bundle, reason = load_keyed_evidence(d)
    assert bundle is None and reason == "产物读不出来"


def test_load_incomplete_set_is_trigger4(tmp_path):
    d = _write_model(tmp_path, ablation=False)
    bundle, reason = load_keyed_evidence(d)
    assert bundle is None and reason == "产物不成套"


def test_load_run_id_mismatch_is_trigger4(tmp_path):
    _write_model(tmp_path)
    d = _write_model(tmp_path, scorecard=False, run_id="20200202T000000Z")
    d2 = tmp_path / "model"
    # scorecard=20200101, ablation=20200202 → 不成套(最新组取 scorecard 件)
    (d2 / "keyed-scorecard-20200101T000000Z.json").rename(
        d2 / "keyed-scorecard-20200201T000000Z.json")
    bundle, reason = load_keyed_evidence(d2)
    assert bundle is None and reason == "产物不成套"


def test_load_verdict_optional(tmp_path):
    d = _write_model(tmp_path, verdict=False)
    bundle, reason = load_keyed_evidence(d)
    assert reason is None and bundle["verdict"] is None


def test_takes_newest_run_id(tmp_path):
    _write_model(tmp_path, run_id="20200101T000000Z")
    d = _write_model(tmp_path, run_id="20200202T000000Z")
    bundle, reason = load_keyed_evidence(d)
    assert reason is None and bundle["run_id"] == "20200202T000000Z"


# ── 验收门 ⑤:IP 占比 ────────────────────────────────────────

def test_ip_share_reference_table():
    """§4.2 五源对照(12-12 镜像 .count 数,参考值 = 设计稿 §4.2):
    对不上 = 公式错,停下回报,不改公式凑数。"""
    rows = [
        ("threatfox", 38403, 130994, "22.7%"),
        ("tweetfeed", 7926, 87684, "8.3%"),
        ("urlhaus", 1624, 412278, "0.4%"),        # 未舍入 0.392%
        ("ransomware_live", 424, 1548, "21.5%"),
        ("netapi_domains", 0, 288542, "0.0%"),    # ip_rows=False 声明的真 0
    ]
    for name, ik, kr, want in rows:
        got = _ip_share_cell((ik, kr))
        assert got == want, f"{name}: got {got}, want {want}"
    # 写错成 ip_keys ÷ key_index_rows 会得 29.3%/9.0%/27.4% —— 上面断言
    # 对不上即拦住


def test_ip_share_dash_cases():
    assert _ip_share_cell(None) == "—"                    # 不在 sources 段
    assert _ip_share_cell((None, 100)) == "—"             # ip_keys null
    assert _ip_share_cell((100, None)) == "—"             # key_index_rows null
    assert _ip_share_cell((0, 0)) == "—"                  # 分母 0


def test_render_scorecard_six_tuple_with_keyed_counts():
    class _S:
        def __init__(self, name, tier="A"):
            self.name = name
            self.provenance_tier = tier
            self.eval_excluded = False

    class _X(_S):
        def __init__(self):
            super().__init__("honyport", "C")
            self.eval_excluded = True

    hist = [{"generated_at": "2026-12-01",
             "scores": [{"source": "a", "theta": 0.5}], "movers": ["a"]}]
    counts = {"a": (38403, 130994)}
    rows = render_scorecard(hist, [_S("a"), _X()],
                            keyed_counts=counts, today=date(2026, 12, 19))
    assert len(rows[0]) == 6
    assert rows[0][4] == "22.7%" and rows[0][5] == "A"
    # 评估禁用源行也是六元组,IP 占比「—」
    assert len(rows[1]) == 6 and rows[1][0] == "评估禁用源: honyport"
    assert rows[1][4] == "—"
    # 不传 keyed_counts(缺省 None)→ 全列「—」
    rows2 = render_scorecard(hist, [_S("a")], today=date(2026, 12, 19))
    assert rows2[0][4] == "—"


def test_compose_ip_share_footnote_only_when_any_cell_has_value():
    readout = {"layers": {}}
    header = {"eval_env": "monthly"}
    rows_with = [("a", "A", "—", "—", "22.7%", "A"),
                 ("评估禁用源: x", "—", "—", "—", "—", "C")]
    md = compose_monthly_md(readout, [], [], rows_with, [], header)
    assert "IP 占比 = 这个源的 IP 库条目数 ÷(IP 库条目数 + 证据索引行数)" in md
    rows_dash = [("a", "A", "—", "—", "—", "A")]
    md2 = compose_monthly_md(readout, [], [], rows_dash, [], header)
    assert "IP 占比 = 这个源的 IP 库条目数" not in md2
    # 全列「—」时脚注不出,但列仍在(表头六列)
    assert "| source | θ 档 | 冗余度% | 90d 均分 | IP 占比 | provenance |" in md2


def test_compose_scorecard_table_is_six_columns():
    readout = {"layers": {}}
    rows = [("a", "A", "12.3%", "0.500", "22.7%", "A")]
    md = compose_monthly_md(readout, [], [], rows, [], {"eval_env": "m"})
    assert "|---|---|---|---|---|---|" in md
    assert "| a | A | 12.3% | 0.500 | 22.7% | A |" in md
    # 空表兜底行六列
    md_empty = compose_monthly_md(readout, [], [], [], [], {"eval_env": "m"})
    assert "| — | — | — | — | — | — |" in md_empty


# ── 域名 / 网址 / 文件哈希的证据节落位 + 哨兵行(compose_monthly_md 接线形状)──────

def test_compose_keyed_section_before_consensus():
    readout = {"layers": {}}
    md = compose_monthly_md(readout, [], [], [], [],
                            {"eval_env": "m"},
                            keyed_lines=["- 域名 / 网址 / 文件哈希的证据行"])
    assert "## 域名 / 网址 / 文件哈希的证据" in md
    assert md.index("## 域名 / 网址 / 文件哈希的证据") < md.index("## 诊断层统计")
    # 缺省 None 不出节(schema-stable)
    md2 = compose_monthly_md(readout, [], [], [], [], {"eval_env": "m"})
    assert "## 域名 / 网址 / 文件哈希的证据" not in md2


# ── 验收门 ⑥:新旧月报逐字节相同 ─────────────────────────────

class _Src:
    def __init__(self, name, tier="A", excluded=False):
        self.name = name
        self.provenance_tier = tier
        self.eval_excluded = excluded


def _baseline_md():
    """验收门⑥的固定夹具生成(与改码前生成 fixtures/monthly_before_keyed.md
    的夹具逐字同一份;两三个源、其中一个是评估禁用源,日子写死)。"""
    hist = [{"generated_at": "2026-12-01",
             "scores": [{"source": "threatfox", "theta": 0.5},
                        {"source": "urlhaus", "theta": 0.3}],
             "movers": ["threatfox", "urlhaus"]}]
    readout = {"layers": {"truth": {"status": "OK", "hits": 3, "rate": 0.5,
                                    "k_all": {"2": 1},
                                    "k_nonhoneypot": {"2": 1}},
                          "consensus": {"status": "OK", "hits": 1,
                                        "rate": 0.1, "k_all": {},
                                        "k_nonhoneypot": {}}},
               "derived_only_corroboration": 0,
               "intersection_audit": {}, "assembly_stats": {}}
    srcs = [_Src("threatfox"), _Src("urlhaus", "B"),
            _Src("honyport", "C", excluded=True)]
    rows = render_scorecard(hist, srcs,
                            oc_latest={"threatfox": 0.2, "urlhaus": None},
                            today=date(2026, 12, 19))
    return compose_monthly_md(
        readout, ["- 披露行"], [], rows,
        render_consensus_diag(readout["assembly_stats"]),
        {"eval_env": "monthly",
         "corpus": {"truth": {"version": "v1", "fingerprint": "fp1"}},
         "prev_fingerprints": {}, "annual": None,
         "today": date(2026, 12, 19), "epsilon": None},
        eval_excluded_names=["honyport"])


def test_new_report_minus_keyed_bits_is_byte_identical_to_baseline():
    """验收门⑥:改后同一份夹具出的月报,删掉域名 / 网址 / 文件哈希的证据一节、IP 占比一列
    (表头/分隔行/每一行)和 IP 占比脚注行,与改码前存的夹具逐字节相同。"""
    new = _baseline_md()
    lines = new.splitlines()
    out = []
    in_scorecard = False   # 只在记分卡表区域内动列;其余区域(分层读数表
    in_keyed = False       # 同为六列形状)一字不动
    for ln in lines:
        if ln.startswith("## 域名 / 网址 / 文件哈希的证据"):
            in_keyed = True
            continue
        if in_keyed and ln.startswith("## 诊断层统计"):
            in_keyed = False
        if in_keyed:
            continue
        if ln.startswith("## 记分卡"):
            in_scorecard = True
        elif ln.startswith("## 诊断层统计"):
            in_scorecard = False
        if in_scorecard:
            if ln == "| source | θ 档 | 冗余度% | 90d 均分 | IP 占比 | provenance |":
                out.append("| source | θ 档 | 冗余度% | 90d 均分 | provenance |")
                continue
            if ln == "|---|---|---|---|---|---|":
                out.append("|---|---|---|---|---|")
                continue
            cells = ln.split("|")
            if len(cells) == 8 and ln.startswith("| ") and not ln.startswith("|---"):
                del cells[5]          # 六列数据行 → 去掉 IP 占比格
                out.append("|".join(cells))
                continue
            if ln.startswith("IP 占比 = 这个源的 IP 库条目数"):
                continue
        out.append(ln)
    stripped = "\n".join(out) + "\n"
    baseline = (REPO / "tests" / "eval" / "fixtures" /
                "monthly_before_keyed.md").read_text(encoding="utf-8")
    assert stripped == baseline


# ── 验收门 ⑦:声明 r 对照表(E5 读取器)──────────────────────

_DECLARED = {"threatfox": 0.85, "urlhaus": 0.55, "tweetfeed": 0.50,
             "ransomware_live": 0.70, "netapi_domains": 0.65}


def test_r_compare_awaiting_single_line():
    v = _verdict(awaiting=["等人工核对"], cells={})
    lines = render_keyed_r_compare(v, _DECLARED, 0)
    assert lines == ["声明 r 对照:未校准;等人工核对(两层:类型合并层只报数)。"]
    assert render_keyed_r_compare(None, _DECLARED, 5) == lines


def test_r_compare_upper_table_reports_numbers_only():
    v = _verdict()
    lines = render_keyed_r_compare(v, _DECLARED, 3)
    body = "\n".join(lines)
    # 上层表没有门槛列、整层不出现「建议」
    upper = body[body.index("| 类型 |"):body.index("| 源 |")]
    assert "门槛" not in upper and "建议" not in upper
    assert "| domain | 30 | 83.3% |" in body


def test_r_compare_gate_not_met_shows_reasons():
    v = _verdict()  # mal=25 < 100,n_monthly=3
    lines = render_keyed_r_compare(v, _DECLARED, 3)
    row = [ln for ln in lines if ln.startswith("| threatfox | domain ")][0]
    cells = [c.strip() for c in row.strip("|").split("|")]
    assert cells[0] == "threatfox" and cells[1] == "domain"
    assert cells[2] == "0.85"          # 声明 r
    assert cells[3] == "30" and cells[4] == "25"
    assert "样本不足(确认恶意 25/100)" in cells[7]
    assert "区间内或差不超过 0.2" in cells[7]   # r=0.85 在 [0.535, 1.179] 内
    assert "建议" not in cells[7]


def test_r_compare_gate_k2_not_met():
    v = _verdict()
    lines = render_keyed_r_compare(v, _DECLARED, 2)
    row = [ln for ln in lines if ln.startswith("| threatfox | domain ")][0]
    assert "月轮不足(有域名 / 网址 / 文件哈希读数的月轮 2/3)" in row


def _cell_with(mal, lo, hi, n=None):
    n = n or max(mal, 1)
    c = _verdict_cell(mal=mal, n=n)
    c["malicious_rate_sampled"]["cp95"] = {"level": "95%", "lo": lo, "hi": hi}
    return c


def test_r_compare_all_gates_met_names_gate():
    # K1: mal=120;K2: 3 轮;K3: r=0.10 < lo(0.60)-0.2=0.40
    v = _verdict(cells={"threatfox×domain": _cell_with(120, 0.60, 0.90)})
    lines = render_keyed_r_compare(v, {"threatfox": 0.10}, 3)
    row = [ln for ln in lines if ln.startswith("| threatfox | domain ")][0]
    assert ("建议重看声明 r:只报数、由人判,系统不自动调任何权重" in row)
    # K3 边界:差恰 0.2 以内不算到(r=0.42 = lo-0.2 → 不触)
    v2 = _verdict(cells={"threatfox×domain": _cell_with(120, 0.60, 0.90)})
    lines2 = render_keyed_r_compare(
        _verdict(cells={"threatfox×domain": dict(
            _cell_with(120, 0.60, 0.90))}),
        {"threatfox": 0.42}, 3)
    row2 = [ln for ln in lines2 if ln.startswith("| threatfox | domain ")][0]
    assert "区间内或差不超过 0.2" in row2


def test_r_compare_no_declared_r_dash_and_k3_unmet():
    v = _verdict(cells={"unknownsrc×domain": _cell_with(120, 0.60, 0.90)})
    lines = render_keyed_r_compare(v, {}, 3)
    row = [ln for ln in lines if ln.startswith("| unknownsrc | domain ")][0]
    assert "| — |" in row                     # 声明 r 格写「—」
    assert "建议" not in row                  # K3 算没到
    # #1440:没声明 r = 没比过,不许写「区间内」
    assert "没有声明 r,没比" in row and "区间内" not in row


def test_r_compare_k3_too_few_malicious_not_compared():
    # #1440:确认恶意 < 20 是「没比」,不许写「区间内或差不超过 0.2」
    v = _verdict(cells={"threatfox×domain": _cell_with(19, 0.60, 0.90)})
    lines = render_keyed_r_compare(v, {"threatfox": 0.10}, 3)
    row = [ln for ln in lines if ln.startswith("| threatfox | domain ")][0]
    assert "确认恶意不足 20 条,声明 r 没比" in row
    assert "区间内" not in row


def test_r_compare_k3_no_ci_not_compared():
    # #1442 回修 P2-4:区间没量(lo/hi 为 None)是「没比」,不许写「区间内」
    v = _verdict(cells={"threatfox×domain": _cell_with(25, None, None)})
    lines = render_keyed_r_compare(v, {"threatfox": 0.10}, 3)
    row = [ln for ln in lines if ln.startswith("| threatfox | domain ")][0]
    assert "区间没量,声明 r 没比" in row
    assert "区间内" not in row


def test_r_compare_incomplete_batch_rows_not_in_table(tmp_path):
    # #1440:对账不完整批次的样本不进 cells(读数件单列
    # incomplete_cells),声明 r 对照表里没有这一格——整链验证:
    # 追加(头部 reconcile=incomplete)→ readout → render
    from ipdb._eval import key_verdicts as kv
    out = tmp_path / "kv.jsonl"
    p = tmp_path / "inc.json"
    p.write_text(json.dumps(
        {"reconcile": "incomplete",
         "items": [{"key": "i.example", "kind": "domain",
                    "source": "tweetfeed", "batch": "2026-12",
                    "frame": "index-accused", "pilot": False,
                    "verdict": "malicious", "ctype_ok": True,
                    "human_ctype": "", "undetermined_reason": None,
                    "basis": None, "references": [],
                    "reference_opened": True}]}, ensure_ascii=False))
    kv.append(p, judge="owner", out_path=out)
    res = kv.readout(out)
    lines = render_keyed_r_compare(res, _DECLARED, 3)
    assert not any(ln.startswith("| tweetfeed | domain ") for ln in lines)
    assert res["incomplete_cells"]["tweetfeed×domain"]["n"] == 1
    # #1442 回修 P1-1:只剩不完整批样本的格不算「等人工核对」,
    # 首行照实说;#1442 回修 P2-1:awaiting_cells 也不点名它。
    assert "等人工核对" not in lines[0] and "不完整" in lines[0]
    assert "tweetfeed×domain" not in res["awaiting_cells"]


def test_table2_incomplete_batch_rows_listed_separately():
    # #1440:不进主格、不进对照表,但月报表 2 单列留档,不静默丢证据
    v = _verdict(incomplete_cells={"tweetfeed×domain": _verdict_cell()})
    lines = _section(verdict=v)
    inc = [ln for ln in lines if ln.startswith("| 对账不完整批(不进对照表)")][0]
    assert "tweetfeed×domain" in inc and "| 30 " in inc


def test_table2_incomplete_only_batch_no_awaiting_row():
    # #1442 回修 P1-1:cells 空而只有不完整批样本时,表 2 不印
    # 「等人工核对」行,只印不完整批单列行
    v = _verdict(cells={},
                 incomplete_cells={"tweetfeed×domain": _verdict_cell()})
    lines = _section(verdict=v)
    assert not any(ln.startswith("| 等人工核对 |") for ln in lines)
    inc = [ln for ln in lines if ln.startswith("| 对账不完整批(不进对照表)")][0]
    assert "tweetfeed×domain" in inc


def test_table1_incomplete_batch_cell_named():
    # #1442 回修 P1-1:只剩不完整批样本的格,表 1 人工核对列不印
    # 「等人工核对」,改印「对账不完整批 N 抽(不进对照表)」
    # (夹具记分卡 rows 没有 tweetfeed×domain,用 tweetfeed×url 碰得到表 1)
    v = _verdict(cells={}, incomplete_cells={"tweetfeed×url": _verdict_cell()})
    lines = _section(verdict=v)
    row = [ln for ln in lines if ln.startswith("| tweetfeed | url ")][0]
    assert "对账不完整批 30 抽(不进对照表)" in row
    assert "等人工核对" not in row


def test_table2_default_complete_rows_sentence():
    # #1442 回修 P2-3:读数件有 default_complete_rows 时,表 2 印一句
    # 「其中 N 行无对账状态,按完整计」;没有时不印。
    lines = _section(verdict=_verdict(default_complete_rows=1))
    assert any("其中 1 行无对账状态,按完整计" in ln for ln in lines)
    assert not any("无对账状态" in ln for ln in _section())


def test_table3_reconcile_dash_when_source_absent_from_scorecard():
    # #1442 回修 P3-3:记分卡 sources 段没有这个源 → 表 3 对账列印「—」
    sc = _scorecard()
    sc["sources"] = [s for s in sc["sources"] if s["source"] != "tweetfeed"]
    lines = _section(scorecard=sc)
    dom = [ln for ln in lines if ln.startswith("| tweetfeed | domain ")][0]
    assert "| — | ①③▲ |" in dom


def test_table3_reconcile_follows_scorecard_not_ablation():
    # #1440(终审 §2.3 第 2 条):表 3 对账列查同轮记分卡 sources 段,
    # 和表 1 同源——「表 1 不完整、表 3 产物说完整」时表 3 印不完整
    sc = _scorecard()                       # tweetfeed reconcile=incomplete
    ab = _ablation()
    ab["candidates"][0]["kinds"]["domain"]["reconcile"] = "complete"
    ab["candidates"][0]["kinds"]["domain"]["incomplete"] = False
    lines = _section(scorecard=sc, ablation=ab)
    dom = [ln for ln in lines if ln.startswith("| tweetfeed | domain ")][0]
    assert "| 不完整 |" in dom
    # 反向也同源:记分卡完整、去源对比产物说不完整 → 表 3 印完整
    sc2 = _scorecard(**{"tweetfeed": {"reconcile": "complete",
                                      "reconcile_note": ""}})
    ab2 = _ablation()                       # 产物自带 incomplete=True
    lines2 = _section(scorecard=sc2, ablation=ab2)
    dom2 = [ln for ln in lines2 if ln.startswith("| tweetfeed | domain ")][0]
    assert "| 完整 |" in dom2


def test_r_compare_pilot_not_in_tables():
    v = _verdict(pilot_cells={"tweetfeed×domain": _verdict_cell()})
    lines = render_keyed_r_compare(v, _DECLARED, 3)
    assert not any("tweetfeed" in ln for ln in lines)
