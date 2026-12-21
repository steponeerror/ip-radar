# backend/tests/eval/test_positive_recall.py
"""阳性锚召回读数腿测试(#350,v0 只测量不持门)。

全部离线:registry 用假 lookup(truth_v2 readout 测试同款密闭桩);
真清单 positive_anchors.json 直接消费(进仓库件,无网络无时钟)。
钉:判据(k_nonhoneypot ≥ 1)、蜜罐派生双口径剔除、asof 锚采样日、
rir 重分配闸(被过滤锚不计命中也不计漏报)、CP 精确界数值(CP 换
正态近似必红)、月报新节接线(schema-stable 缺省不出)。
"""
import json

import pytest

from ipdb._eval.anchor_readouts import _zero_event_upper, clopper_pearson
from ipdb._eval.monthly import compose_monthly_md, load_positive_recall
from ipdb._eval.positive_recall import (
    _asof_from_sampled,
    load_positive_anchors,
    positive_recall,
    render_positive_recall_section,
    run_positive_recall,
)

# ── fixtures ─────────────────────────────────────────────────


class _FakeHpSource:
    """蜜罐方法学源(属性旗标 = positive_recall 剔除依据,truth_v2 同款)。"""
    honeypot_methodology = True

    def __init__(self, name):
        self.name = name


class _FakePlainSource:
    honeypot_methodology = False

    def __init__(self, name):
        self.name = name


class _FakeRegistry:
    """lookup: accusers 表逐 IP 给指控载荷(组级 verdict=malicious,
    layered._accusing_sources 同消费口径);记录 asof 透传。"""

    def __init__(self, accusers, sources=None):
        self.accusers = accusers
        self.sources = sources if sources is not None else [
            _FakePlainSource("src_a"), _FakePlainSource("src_b"),
            _FakePlainSource("src_c"), _FakeHpSource("mirage_feed")]
        self.asof_seen = []

    def load_db(self):
        pass

    def lookup(self, ip, asof=None):
        if asof is not None:
            self.asof_seen.append(asof)
        srcs = self.accusers.get(ip, [])
        if not srcs:
            return {"ip": ip, "classifications": {}}
        return {"ip": ip, "classifications": {"bruteforce": {
            "type": "bruteforce", "verdict": "malicious",
            "verdict_conflict": False, "confidence": 50,
            "details": [{"source": s, "verdict": "malicious"}
                        for s in srcs]}}}


def _real_ips():
    return [a["ip"] for a in load_positive_anchors()["anchors"]]


# CP 精确界锚值(与实现同源算法但字面钉死:实现被换成正态近似时,
# 27/30 正态近似 ≈[0.793, 1.0]、30/30 退化 [1, 1],均与本锚值差 >0.04
# ——本组断言必红)。设计稿 §1.3 的 [73.5%, 97.9%] / 88.4% 同源。
_CP_30_30 = (0.88430, 1.0)
_CP_27_30 = (0.73471, 0.97888)
_CP_29_30 = (0.82783, 0.99916)
_ZERO_EVENT_30 = 0.11570          # 1-(α/2)^(1/30), rule of three 家族


# ── 1. 真清单全量读数:asof 锚采样日 + 判据 + 漏报留证 ─────────────


def test_real_anchors_readout_asof_and_missed(tmp_path=None):
    ips = _real_ips()
    accusers = {ip: ["src_a", "src_b"] for ip in ips[:-1]}
    reg = _FakeRegistry(accusers)
    res = positive_recall(reg.lookup, load_positive_anchors(),
                          sources=reg.sources,
                          asof=_asof_from_sampled("2026-11-29"))
    assert res["n_total"] == 30 and res["n_measured"] == 30
    assert res["hits"] == 29 and res["missed"][0]["ip"] == ips[29]
    assert res["k_nonhoneypot_hist"] == {"0": 1, "2": 29}
    assert res["k_all_hist"] == {"0": 1, "2": 29}
    m = res["missed"][0]
    # 假 registry 无任何真源指控:清单留痕源全部缺位(fate 字段逐源可追)
    assert m["at_sampling_still_listing"] == []
    assert m["at_sampling_now_missing"] == (
        load_positive_anchors()["anchors"][29]
        ["nonhoneypot_sources_at_sampling"])
    # asof 取采样日(全部锚读数同刻;eval 读数不随墙钟漂移)
    assert reg.asof_seen == [_asof_from_sampled("2026-11-29")] * 30
    # CP 数值锚(见 _CP_29_30 注)
    assert res["cp95"]["lo"] == pytest.approx(_CP_29_30[0], abs=1e-4)
    assert res["cp95"]["hi"] == pytest.approx(_CP_29_30[1], abs=1e-4)
    # 逐源 CP(29/30 同锚)与记账口径(truth_v2 per_source 同式)
    ps = {row["source"]: row for row in res["per_source"]}
    assert ps["src_a"]["n"] == 29 and ps["src_a"]["k"] == 29
    assert ps["src_a"]["solo"] == 0
    assert ps["src_a"]["cp95"]["lo"] == pytest.approx(_CP_29_30[0], abs=1e-4)


def test_zero_event_rule_of_three():
    ips = _real_ips()
    res = positive_recall(_FakeRegistry({}).lookup,
                          load_positive_anchors(), sources=None,
                          asof=None)
    assert res["hits"] == 0 and res["missed"] and len(res["missed"]) == 30
    assert res["rate"] == 0.0
    assert res["zero_event_upper_95"] == pytest.approx(
        _zero_event_upper(0, 30), abs=1e-4)
    assert res["zero_event_upper_95"] == pytest.approx(
        _ZERO_EVENT_30, abs=1e-4)
    assert res["per_source"] == []            # 零证据源不入表(无读数不虚构)


# ── 2. 蜜罐派生剔除双口径(合成小清单,判据语义细钉)──────────────


def _synthetic_doc():
    return {
        "version": 1, "status": "draft-awaiting-owner-review",
        "sampled_at": "2026-11-29", "seed": 350,
        "anchors": [
            {"ip": "203.0.113.1", "layer": "2-3",
             "components_seen": ["honyport"],
             "nonhoneypot_sources_at_sampling": ["src_a", "src_b"],
             "evidence": {"stratum": "2-3"}},
            {"ip": "203.0.113.2", "layer": "4-8",
             "components_seen": ["honyport"],
             "nonhoneypot_sources_at_sampling": ["src_a"],
             "evidence": {"stratum": "4-8"}},
            {"ip": "203.0.113.3", "layer": "9+",
             "components_seen": ["smallbox"],
             "nonhoneypot_sources_at_sampling": ["src_c"],
             "evidence": {"stratum": "9+"}},
        ],
        "alternates": [],
    }


def test_honeypot_derived_sources_do_not_count_as_hits():
    doc = _synthetic_doc()
    reg = _FakeRegistry(
        {"203.0.113.1": ["src_a", "knock_knock"],   # config 剔除集命中
         "203.0.113.2": ["knock_knock", "mirage_feed"],   # 双蜜罐派生 → 漏报
         "203.0.113.3": ["src_c"]},
        sources=[_FakePlainSource("src_a"), _FakePlainSource("src_c"),
                 _FakeHpSource("mirage_feed")])
    res = positive_recall(reg.lookup, doc, sources=reg.sources, asof=None)
    assert res["hits"] == 2                          # 判据 k_nonhoneypot ≥ 1
    assert res["k_nonhoneypot_hist"] == {"0": 1, "1": 2}
    assert res["k_all_hist"] == {"1": 1, "2": 2}     # 双口径分立(truth_v2 同律)
    assert set(res["honeypot_excluded"]) >= {"knock_knock", "mirage_feed"}
    missed = {m["ip"]: m for m in res["missed"]}
    assert missed["203.0.113.2"]["k_nonhoneypot"] == 0
    assert missed["203.0.113.2"]["k_all"] == 2       # 回声不是印证,但留痕


def test_derived_only_cluster_disclosure():
    """derived_only(评审必改 2): 只被同一派生簇(config.LINEAGE_CLUSTERS)
    内源指控的锚单列披露;k_nonhoneypot 原样双报不折减(truth_v2 同律)。"""
    doc = _synthetic_doc()
    reg = _FakeRegistry(
        {"203.0.113.1": ["firehol", "ipsum"],   # 全属声明派生簇 → 计入
         "203.0.113.2": ["firehol", "src_a"],   # 簇内 + 独立源 → 不计
         "203.0.113.3": ["src_c"]},             # 单源 k=1 → 不计
        sources=[_FakePlainSource("src_a"), _FakePlainSource("src_c")])
    res = positive_recall(reg.lookup, doc, sources=reg.sources, asof=None)
    assert res["derived_only"] == 1
    assert res["hits"] == 3                     # 判据不因派生簇变
    by_ip = {r["ip"]: r for r in res["per_anchor"]}
    assert by_ip["203.0.113.1"]["k_nonhoneypot"] == 2   # 原样双报不折减
    assert by_ip["203.0.113.1"]["hit"] is True


def test_missed_anchor_reports_sampling_sources_fate():
    doc = _synthetic_doc()
    reg = _FakeRegistry({"203.0.113.3": ["src_c"]})   # .1/.2 本次零指控
    res = positive_recall(reg.lookup, doc, sources=reg.sources, asof=None)
    assert res["hits"] == 1
    missed = {m["ip"]: m for m in res["missed"]}
    # .1 采样期 [src_a, src_b] → 本次只剩零:src_b 缺位留痕
    assert missed["203.0.113.1"]["at_sampling_still_listing"] == []
    assert missed["203.0.113.1"]["at_sampling_now_missing"] == [
        "src_a", "src_b"]
    # .2 采样期 [src_a] → 仍缺:整源缺位留痕
    assert missed["203.0.113.2"]["at_sampling_still_listing"] == []
    assert missed["203.0.113.2"]["at_sampling_now_missing"] == ["src_a"]


# ── 3. rir 重分配闸(ADR 0002 三闸之二,复用 truth_layer 判法)──────


def test_rir_gate_filters_recently_reallocated_anchor():
    import ipaddress
    doc = _synthetic_doc()
    start = int(ipaddress.IPv4Address("203.0.113.2"))
    ranges = [(start, 1, "20300101")]   # 采样日(2026-11-29)后新分配证据
    res = positive_recall(_FakeRegistry({}).lookup, doc, sources=None,
                          asof=None, rir_ranges=ranges)
    assert res["rir"]["applied"] is True
    assert res["rir"]["cutoff"] == "2026-11-29"      # 缺省 cutoff = sampled_at
    assert [f["ip"] for f in res["rir"]["filtered"]] == ["203.0.113.2"]
    assert res["n_measured"] == 2 and res["n_total"] == 3
    # 被过滤锚不算漏报也不算命中(分母收缩:rate=0/2,不是 0/3)
    assert res["hits"] == 0 and res["rate"] == 0.0
    assert all(m["ip"] != "203.0.113.2" for m in res["missed"])
    assert res["zero_event_upper_95"] == pytest.approx(
        _zero_event_upper(0, 2), abs=1e-4)


def test_rir_gate_stale_allocation_keeps_anchor():
    import ipaddress
    doc = _synthetic_doc()
    start = int(ipaddress.IPv4Address("203.0.113.2"))
    ranges = [(start, 1, "20200101")]   # 采样日前的老分配 = 就是当年那段
    reg = _FakeRegistry({"203.0.113.2": ["src_a"]})
    res = positive_recall(reg.lookup, doc, sources=reg.sources, asof=None,
                          rir_ranges=ranges)
    assert res["rir"]["n_filtered"] == 0
    assert res["hits"] == 1


def test_rir_gate_boundary_date():
    """边界(评审建议 ④): 分配日 == cutoff(采样日当天)也剔,
    前一天保留 —— 实现 = YYYYMMDD 整数 >= 比较,措辞「采样日起
    (含当日)」,不是「采样日后」。"""
    import ipaddress
    doc = _synthetic_doc()
    start = int(ipaddress.IPv4Address("203.0.113.2"))
    reg = _FakeRegistry({"203.0.113.2": ["src_a"]})
    eq = positive_recall(reg.lookup, doc, sources=reg.sources, asof=None,
                         rir_ranges=[(start, 1, "20261129")])
    assert [f["ip"] for f in eq["rir"]["filtered"]] == ["203.0.113.2"]
    assert eq["n_measured"] == 2 and eq["hits"] == 0
    lt = positive_recall(reg.lookup, doc, sources=reg.sources, asof=None,
                         rir_ranges=[(start, 1, "20261128")])
    assert lt["rir"]["n_filtered"] == 0 and lt["hits"] == 1


# ── 4. CP 精确界数值锚(变异面:换正态近似必红)────────────────────


def test_clopper_pearson_exact_values_pinned():
    lo30, hi30 = clopper_pearson(30, 30)
    assert lo30 == pytest.approx(_CP_30_30[0], abs=1e-4)
    assert hi30 == pytest.approx(_CP_30_30[1], abs=1e-9)
    lo27, hi27 = clopper_pearson(27, 30)
    assert lo27 == pytest.approx(_CP_27_30[0], abs=1e-4)
    assert hi27 == pytest.approx(_CP_27_30[1], abs=1e-4)


# ── 5. run 装配 + 月报接线(schema-stable 缺省不出)────────────────


def test_run_positive_recall_writes_artifact(tmp_path):
    ips = _real_ips()
    accusers = {ip: ["src_a", "src_b"] for ip in ips}
    reg = _FakeRegistry(accusers)
    res = run_positive_recall(reg, out_dir=tmp_path, rir_dir=False)
    arts = list(tmp_path.glob("model/positive-recall-*.json"))
    assert len(arts) == 1 and res["artifact"] == str(arts[0])
    doc = json.loads(arts[0].read_text(encoding="utf-8"))
    assert doc["kind"] == "positive_recall"
    assert doc["hits"] == 30
    assert doc["gate"].startswith("v0 measurement only (#350")
    assert doc["anchors"]["status"] == "final"


def test_render_section_and_na_sentinel():
    ips = _real_ips()
    accusers = {ip: ["src_a", "src_b"] for ip in ips[:-1]}
    reg = _FakeRegistry(accusers)
    res = positive_recall(reg.lookup, load_positive_anchors(),
                          sources=reg.sources,
                          asof=_asof_from_sampled("2026-11-29"))
    lines = render_positive_recall_section(res)
    text = "\n".join(lines)
    assert "## 召回(阳性锚)(#350, v0 只测量不持门)" in text
    assert "29/30" in text and "CP95" in text
    assert "只测量不持门" in text                     # 月报面自带声明
    assert "final;定稿" in text                   # 定稿声明(2026-12-01 裁决定稿)
    assert "owner_ruling" in text                 # 换锚账目指引在渲染面
    assert f"{ips[29]}" in text                       # 漏报锚逐条
    assert "| src_a | 29 " in text                    # 逐源命中表
    assert "读数源 本件" in text                      # 无 artifact 回退「本件」
    assert "证据面=本轮库(非采样期快照)" in text      # 证据面声明(评审建议 3)
    assert "其中只被同一派生簇指控的锚:0" in text     # derived_only 行(评审必改 2)
    assert render_positive_recall_section(None)[-1].startswith(
        "- 阳性锚召回 N/A")


def _monthly_md(recall_lines):
    return compose_monthly_md(
        {"layers": {}}, [], [], [], [],
        {"eval_env": "monthly"}, recall_lines=recall_lines)


def test_monthly_wiring_schema_stable_default_and_present():
    # 缺省 None 不出节(schema-stable,既有调用零变化)
    assert "召回(阳性锚)" not in _monthly_md(None)
    ips = _real_ips()
    accusers = {ip: ["src_a", "src_b"] for ip in ips}
    reg = _FakeRegistry(accusers)
    res = positive_recall(reg.lookup, load_positive_anchors(),
                          sources=reg.sources,
                          asof=_asof_from_sampled("2026-11-29"))
    md = _monthly_md(render_positive_recall_section(res))
    assert "## 召回(阳性锚)" in md
    assert "30/30" in md and "只测量不持门" in md


def test_load_positive_recall_latest_or_none(tmp_path):
    assert load_positive_recall(tmp_path) is None       # 无件 → None 不虚构
    d = tmp_path / "model"
    d.mkdir()
    (d / "positive-recall-20260101-000000.json").write_text(
        json.dumps({"kind": "positive_recall", "hits": 1}),
        encoding="utf-8")
    (d / "positive-recall-20260102-000000.json").write_text(
        "not json", encoding="utf-8")                   # 坏件跳过不炸
    assert load_positive_recall(d)["hits"] == 1


# ── 6. 月轮干跑(密闭桩法,照 test_eval_readout_cli 同构)──────────


class _ReadoutFakeSource:
    def __init__(self, name, category, path):
        self.name = name
        self.category = category
        self._path = path

    def query(self, ip):
        return []

    def member_networks(self):
        # #1674 T6:readout 管线采样走缺省解析器面;替身原始件纯文本 IP 行。
        import re as _re
        pat = _re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}(?:/\d+)?\b")
        for tok in pat.findall(self._path.read_text(errors="ignore")):
            yield tok


class _ReadoutFakeRegistry:
    """run_readout 管线假 registry(二头真源=test_eval_readout_cli;
    positive-recall 侧零指控 → 召回读数=0 命中,渲染面在场即可)。"""

    def __init__(self, sources):
        self.sources = sources

    def lookup(self, ip, asof=None):
        return {"ip": ip, "classifications": {}}


def test_monthly_dry_run_report_carries_recall_section(tmp_path):
    """干跑一轮月轮:新节出现在报告、rc 语义不变(run_readout 无门,
    返回值即工件);缺工件时 N/A 哨兵显形,不静默省略。"""
    from ipdb._eval.__main__ import run_readout

    assets, kdir, rep = (tmp_path / "assets", tmp_path / "keysets",
                         tmp_path / "rep")
    src = tmp_path / "src_a.txt"
    src.write_text("10.100.0.1\n")
    sources = [_ReadoutFakeSource("src_a", "threat", src)]
    reg = _ReadoutFakeRegistry(sources)
    # 本轮 recall 工件已落(quality-contract 腿先于 readout 的真实序)
    (rep / "model").mkdir(parents=True)
    doc = load_positive_anchors()
    res = positive_recall(reg.lookup, doc, sources=sources, asof=None)
    (rep / "model" / "positive-recall-20260101-000000.json").write_text(
        json.dumps(res, ensure_ascii=False), encoding="utf-8")
    md, _items, _readout = run_readout(reg, rep, assets_dir=assets,
                                       keysets_dir=kdir, run_seed=1,
                                       run_id="r1")
    text = md.read_text(encoding="utf-8")
    assert "## 召回(阳性锚)(#350, v0 只测量不持门)" in text
    assert "只测量不持门" in text

    # 缺工件对照:同一管线 N/A 哨兵显形(schema-stable),rc 语义不变
    rep2 = tmp_path / "rep2"
    rep2.mkdir()
    md2, _i2, _r2 = run_readout(reg, rep2, assets_dir=assets,
                                keysets_dir=kdir, run_seed=1, run_id="r2")
    assert "阳性锚召回 N/A" in md2.read_text(encoding="utf-8")


# ── 7. CLI 级(#350 评审必改 1 + 建议 ⑧)──────────────────────────


def test_cli_positive_recall_zero_measured_prints_na(tmp_path, monkeypatch,
                                                     capsys):
    """全部锚被 rir 闸过滤 → 非 --json 跑法 rc 0、rate/CP95 无读数显形
    N/A,不 TypeError(clopper_pearson(0,0) = (None, None),渲染面同态
    同律)。桩打在公有名缝(positive_recall.run_positive_recall /
    __main__.report_dir):私名 patch 计数基线不升(#557 基线只能降,
    评审建议的 _real_registry 桩会把 M._real_registry 计数抬到 15,
    与任务书「基线 195 不许升」硬线冲突,取硬线)。"""
    from ipdb._eval import __main__ as M
    from ipdb._eval import positive_recall as pr

    def _fake_run(registry, out_dir=None, *, rir_dir=None):
        assert rir_dir is None                     # 生产缺省闸面,非测试后门
        return {
            "kind": "positive_recall",
            "anchors": {"version": 1,
                        "status": "draft-awaiting-owner-review",
                        "n_total": 30, "n_alternates": 10},
            "hits": 0, "n_measured": 0, "rate": None,
            "n_total": 30,
            "cp95": {"level": 0.95, "lo": None, "hi": None},
            "missed": [],
            "rir": {"applied": True, "cutoff": "2026-11-29",
                    "n_filtered": 30},
            "eval_env": "dev",
        }

    monkeypatch.setattr(pr, "run_positive_recall", _fake_run)
    monkeypatch.setattr(M, "report_dir", lambda: tmp_path)
    rc = M.main(["--positive-recall"])
    assert rc is None                              # 分支正常 return = rc 0
    out = capsys.readouterr().out
    assert "命中 0/0(测;清单 30)" in out
    assert "rate=N/A" in out
    assert "CP95 N/A" in out                       # 必改 1:不 TypeError
    assert "rir过滤 30" in out


def test_render_section_draft_status_wording():
    """status 驱动的 draft 分支(真清单翻 final 后无覆盖,评审建议 4):
    清单未过目时清单行必须仍说「未过目读数仅试算」,且不得写「定稿」。"""
    doc = load_positive_anchors()
    res = positive_recall(_FakeRegistry({}).lookup, doc,
                          sources=[], asof=_asof_from_sampled("2026-11-29"))
    res["anchors"]["status"] = "draft-awaiting-owner-review"
    text = "\n".join(render_positive_recall_section(res))
    assert "未过目读数仅试算" in text
    assert "定稿" not in text
