# backend/tests/eval/test_eval_consensus_share.py
"""#544 C:consensus_share 纯函数单元(设计草案 §5 九条)。

测试 3 期望数备注:任务书/设计草案手算例的 s_i 分母写错(用了章总数 M),
主会话 2026-11-29 更正为按公式文本 s_i = Σ_{p:i∈A_p} w_p / Σ_p w_p 实现;
本文件钉的是更正后的数(s_A=0.98 即 1.0 夹持、s_B=0.596685、s_C=0.403315)。
"""
import json
import os
import random
import subprocess
import sys
from pathlib import Path

import pytest

from ipdb._eval import config
from ipdb._eval import consensus_share as cs
from ipdb._eval.consensus_share import (
    StaleModelInput,
    _basins,
    bootstrap_ci,
    build_votes,
    em_step,
    evaluate,
    fit,
    kendall_tau_b,
    loglik_independent,
    merge_groups,
)
from ipdb._eval.__main__ import main
from ipdb._eval.suite import spearman


# ── 1. 合并成组 ────────────────────────────────────────────────────────

def test_merge_groups_lineage_and_republish_chains():
    """真键 + 真转载链源名 + 两个不相关假名:同 LINEAGE_CLUSTERS 簇并成
    一组;spamhaus→emerging_threats→ustc_blackip 传递可达同组(#662 起
    same_republish_chain 为有向可达,组合并面不变)。ziyadnz 时代它经
    簇+链把 spamhaus 链与 gorkemgun 并进家族组;随 2026-12-02 撤源
    退场后,spamhaus 链改由 firehol(#665 直接声明 spamhaus)并簇,
    gorkemgun 自成一组。"""
    srcs = (sorted(config.LINEAGE_CLUSTERS)
            + ["spamhaus", "emerging_threats", "ustc_blackip",
               "x4bnet_vpn", "tor_exits", "danmeuk_tor",
               "gorkemgun_sgb_blocklist", "fake_a", "fake_b"])
    g = merge_groups(srcs)
    # 组数:家族簇+spamhaus 链(firehol→spamhaus,#665)并 1 + gorkemgun
    # 独立 1 + x4bnet_vpn(原 protonvpn 链随 #1768 撤源退场)+ tor 链
    # + 两个假名各一组
    groups = {v for v in g.values()}
    assert len(groups) == 6
    assert g["spamhaus"] == g["ustc_blackip"] == g["emerging_threats"]
    assert g["spamhaus"] == g["firehol"] == g["ipsum"]   # #665:firehol 声明转载,链并簇
    # ziyadnz 撤源(2026-12-02)后 gorkemgun 无链边,不再并进家族组
    assert g["gorkemgun_sgb_blocklist"] == "grp:gorkemgun_sgb_blocklist"
    assert g["spamhaus"] != g["gorkemgun_sgb_blocklist"]
    assert g["firehol"] == g["ipsum"] == g["greensnow"]  # 同簇同组
    assert g["x4bnet_vpn"] == "grp:x4bnet_vpn"
    assert g["danmeuk_tor"] == g["tor_exits"]
    assert g["fake_a"] == "grp:fake_a" and g["fake_b"] == "grp:fake_b"
    assert len(g) == len(srcs)                  # 每个源都有组名


# ── 2. 建票 ────────────────────────────────────────────────────────────

def test_build_votes_merges_same_family_to_single_vote():
    """firehol+ipsum 同家族 → 合并后一组 → 章不进样本,单票丢弃 +1;
    ciarm+ipsum 两组 → 进样本。#665(2026-12-01)起 firehol 声明转载
    spamhaus 后 firehol×spamhaus 同族,第三方组换 ciarm(非派生、无
    链边到 firehol)。夹具只放这三源;旧注「全名册下 ciarm 经
    ziyadnz→ciarm 并入聚合器家族组」随 2026-12-02 撤源失效。"""
    def ps(rows):
        out = {}
        for src, ip, ctype in rows:
            out.setdefault(src, set()).add((ip, ctype))
        return out

    groups = merge_groups(["firehol", "ipsum", "ciarm"])
    pair_sets = ps([("firehol", "1.1.1.1", "bot"), ("ipsum", "1.1.1.1", "bot"),
                    ("ciarm", "2.2.2.2", "bot"), ("ipsum", "2.2.2.2", "bot")])
    votes, dropped, oc_share = build_votes(pair_sets, groups)
    # 1.1.1.1 合并后只剩聚合器一组 → 丢;2.2.2.2 ciarm + 聚合器两组 → 留
    assert votes == [frozenset({"grp:ciarm", "grp:firehol"})]
    assert dropped == 1
    # oc_entangled_share:2.2.2.2 被 ciarm/ipsum 同列,小集合 OC =
    # 1/2 = 0.5 > OC_EXCLUSION(0.30),且分属不同组 → 该章被计缠绕
    assert oc_share == 1.0


# ── 3. 一步 EM 手算例 ──────────────────────────────────────────────────

def test_em_step_hand_example():
    """一步 EM 手算例(容差 1e-6)。期望数按公式文本
    s_i = Σ_{p:i∈A_p} w_p / Σ_p w_p(主会话 2026-11-29 更正:
    设计草案手算例的分母 M 是算错的;s_A 原值 1.0 夹持到 0.98)。"""
    votes = [frozenset({"A", "B"}), frozenset({"A", "C"})]
    w, theta0, f, s = em_step(votes, 0.5, 0.1,
                              {"A": 0.9, "B": 0.9, "C": 0.2})
    assert w[0] == pytest.approx(0.986301, abs=1e-6)
    assert w[1] == pytest.approx(0.666667, abs=1e-6)
    assert theta0 == pytest.approx(0.826484, abs=1e-6)
    assert s["A"] == pytest.approx(0.98, abs=1e-6)      # 原值 1.0 夹持
    assert s["B"] == pytest.approx(0.596685, abs=1e-6)
    assert s["C"] == pytest.approx(0.403315, abs=1e-6)
    assert f == pytest.approx(0.666667, abs=1e-6)


# ── 4. 种下去能捞回来 ──────────────────────────────────────────────────

def _plant_votes(seed=42):
    """合成数据:共识真章(多数组都列,好组几乎必投)vs 噪声章(少数组
    列,噪声组照投)。照 test_eval_dsem.py:22-33 的种法。"""
    rng = random.Random(seed)
    votes = []
    for _ in range(120):                      # 共识真章
        A = {f"grp:f{i}" for i in range(7) if rng.random() < 0.8}
        if rng.random() < 0.95:
            A.add("grp:g")
        if rng.random() < 0.5:
            A.add("grp:noise")
        votes.append(frozenset(A))
    for _ in range(80):                       # 噪声章
        A = {f"grp:f{i}" for i in range(7) if rng.random() < 0.2}
        if rng.random() < 0.5:
            A.add("grp:noise")
        while len(A) < 2:                     # 保多票(≥2 组)
            A.add(f"grp:f{rng.randrange(7)}")
        votes.append(frozenset(A))
    return votes


def test_fit_recovers_planted_good_group():
    votes = _plant_votes()
    r = fit(votes)
    assert r["q"]["grp:g"] > r["q"]["grp:noise"]
    assert r["s"]["grp:g"] > r["s"]["grp:noise"]
    assert 2.0 * (r["loglik"] - loglik_independent(votes)) > 2.0


# ── 5. kendall τ-b ─────────────────────────────────────────────────────

def test_kendall_tau_b_hand_cases():
    assert kendall_tau_b([1, 2, 3], [1, 3, 2]) == pytest.approx(1 / 3)
    # 完全单调:τ-b = 1.0 且与 spearman 相等(都是 1.0)
    assert kendall_tau_b([1, 2, 3, 4], [10, 20, 30, 40]) == 1.0
    assert spearman([1, 2, 3, 4], [10, 20, 30, 40]) == 1.0
    # 带并列:x 并列一处,y 单调。C–D = 2,n0 = 3, Sx = 1, Sy = 0
    # → τ-b = 2/√((3−1)(3−0)) = 2/√6
    assert kendall_tau_b([1, 1, 2], [1, 2, 3]) == pytest.approx(
        2 / (6 ** 0.5))
    # 全并列:分母 0 → 0.0
    assert kendall_tau_b([1, 1, 1], [1, 2, 3]) == 0.0


# ── 6. 判定表 + F 码 ───────────────────────────────────────────────────

_STAB = [{"from_date": "r1", "to_date": "r2", "kendall_tau_b": 0.8,
          "median_abs_delta": 0.05, "n": 12}]


def _ev(**over):
    kw = dict(rho_declared=0.7, tau_declared=0.65, rank_n=15,
              rho_theta=0.4, tau_theta=0.3, theta_n=15, rho_size=0.2,
              stability=[dict(_STAB[0])], n_multi_vote=400,
              n_eligible_groups=12, max_restart_spread=0.1,
              structure_found=True,
              rho_precision_declared=0.5, tau_precision_declared=0.4,
              precision_n=15, rho_precision_theta=0.3,
              tau_precision_theta=0.2, precision_theta_n=15)
    kw.update(over)
    return evaluate(**kw)


def test_evaluate_criteria_lines_both_sides():
    # 相容线两侧
    assert _ev()["criteria"]["rank_vs_declared"]["pass"] is True
    assert _ev(rho_declared=0.59, tau_declared=0.5)[
        "criteria"]["rank_vs_declared"]["pass"] is False
    # 稳定·排序两侧(τ-b 线 0.7)
    assert _ev()["criteria"]["stability"][0]["pass"] is True
    assert _ev(stability=[{**_STAB[0], "kendall_tau_b": 0.69}])[
        "criteria"]["stability"][0]["pass"] is False
    # 稳定·数值两侧(|Δ| 中位线 0.10)
    assert _ev(stability=[{**_STAB[0], "median_abs_delta": 0.10}])[
        "criteria"]["stability"][0]["pass"] is True
    assert _ev(stability=[{**_STAB[0], "median_abs_delta": 0.11}])[
        "criteria"]["stability"][0]["pass"] is False
    # 样本线两侧(多票章 300)
    assert _ev()["criteria"]["sample"]["pass"] is True
    assert _ev(n_multi_vote=299)["criteria"]["sample"]["pass"] is False
    assert _ev(n_eligible_groups=9)["criteria"]["sample"]["pass"] is False
    assert _ev(max_restart_spread=0.21)["criteria"]["sample"]["pass"] is False
    assert _ev(structure_found=False)["criteria"]["sample"]["pass"] is False
    # S2:precision 秩相关只报数不判定(无 pass 键)
    ev = _ev()
    assert "pass" not in ev["criteria"]["rank_precision_vs_declared"]
    assert "pass" not in ev["criteria"]["rank_precision_vs_theta"]
    assert ev["criteria"]["rank_precision_vs_declared"]["spearman"] == 0.5
    assert ev["criteria"]["rank_precision_vs_theta"]["n"] == 15


def test_evaluate_f_codes():
    # F1:样本不过,且各成因点名
    ev = _ev(n_multi_vote=100, structure_found=False)
    assert ev["trial_verdict"]["code"] == "F1"
    assert "多票章 100" in ev["trial_verdict"]["message"]
    assert "没看出结构" in ev["trial_verdict"]["message"]
    assert ev["trial_verdict"]["survival_comparison"] == "未做"
    assert _ev(n_eligible_groups=5)["trial_verdict"]["code"] == "F1"
    assert _ev(max_restart_spread=0.5)["trial_verdict"]["code"] == "F1"
    # F2:够样本,但和 θ 的 τ-b ≥ 0.7
    assert _ev(tau_theta=0.7)["trial_verdict"]["code"] == "F2"
    assert _ev(tau_theta=0.71)["trial_verdict"]["code"] == "F2"
    # F3-candidate:够样本,和 θ 的 τ-b < 0.7
    assert _ev(tau_theta=0.3)["trial_verdict"]["code"] == "F3-candidate"


# ── 7-9. 端到端可复现/排序/CLI 分发 ────────────────────────────────────

def _fake_model_doc():
    """小而真的 model 件形状:三组合并(firehol 家族 + spamhaus 链)、
    scores 带 theta/declared_r。"""
    pairs = {"firehol": [["1.1.1.1", "bot", None], ["2.2.2.2", "bot", None],
                         ["3.3.3.3", "scan", None]],
             "ipsum": [["1.1.1.1", "bot", None], ["2.2.2.2", "bot", None]],
             "greensnow": [["1.1.1.1", "bot", None], ["4.4.4.4", "bot", None]],
             "spamhaus": [["2.2.2.2", "bot", None], ["5.5.5.5", "bot", None]]}
    scores = [
        {"source": "firehol", "theta": 0.6, "declared_r": 0.6},
        {"source": "ipsum", "theta": 0.55, "declared_r": 0.55},
        {"source": "greensnow", "theta": 0.4, "declared_r": 0.5},
        {"source": "spamhaus", "theta": 0.7, "declared_r": 0.8},
    ]
    return {"kind": "model", "generated_at": "2026-11-25",
            "corpus": {"n_ips": 5, "sha8": "deadbeef"},
            "pairs": pairs, "scores": scores}


def _write_model(model_dir, doc=None, ts="20261125-125453"):
    model_dir.mkdir(parents=True, exist_ok=True)
    p = model_dir / f"model-{ts}.json"
    p.write_text(json.dumps(doc or _fake_model_doc()), encoding="utf-8")
    return p


def _run_cli(eval_root, env_extra):
    env = dict(os.environ)
    env.update({"IP_RADAR_EVAL_DIR": str(eval_root),
                "IP_RADAR_EVAL_ENV": "monthly", **env_extra})
    return subprocess.run(
        [sys.executable, "-m", "ipdb._eval", "--consensus-share"],
        cwd=_cli_backend_dir(), env=env, capture_output=True, text=True)


def _cli_backend_dir() -> Path:
    # cwd = 本测试所属检出的 backend/(ipdb 包所在地)
    return Path(__file__).resolve().parents[2]


def test_reproducible_across_hash_seeds(tmp_path):
    """同一份假 model 件,两个 PYTHONHASHSEED 各跑一次:payload_sha256 相等
    且除 generated_utc 外逐字节相同(字节级复现三规矩的观测面)。
    generated_utc 是秒级时间戳,跨秒会变,故剥离后比;payload_sha256 本身
    不含它,是最诚实的同输入同结果凭证。"""
    outs = []
    for seed in ("1", "2"):
        root = tmp_path / f"env{seed}"
        _write_model(root / "monthly" / "model")
        r = _run_cli(root, {"PYTHONHASHSEED": seed})
        assert r.returncode == 0, r.stderr
        files = sorted((root / "monthly" / "model").glob(
            "consensus-share-*.json"))
        assert len(files) == 1, files
        outs.append(files[0].read_text(encoding="utf-8"))
    d1 = json.loads(outs[0])
    d2 = json.loads(outs[1])
    assert d1["payload_sha256"] == d2["payload_sha256"]
    # 剥掉三个已声明的非确定字段(generated_utc + budget.elapsed_s/
    # peak_rss_mb,见 nondeterministic_fields)后逐字节相同
    for d in (d1, d2):
        d.pop("generated_utc")
        for k in ("elapsed_s", "peak_rss_mb"):
            d["budget"].pop(k)
    assert (json.dumps(d1, sort_keys=True, ensure_ascii=False)
            == json.dumps(d2, sort_keys=True, ensure_ascii=False))


def test_output_key_order_and_sorted_arrays(tmp_path):
    root = tmp_path / "env"
    _write_model(root / "monthly" / "model")
    r = _run_cli(root, {"PYTHONHASHSEED": "1"})
    assert r.returncode == 0, r.stderr
    f = sorted((root / "monthly" / "model").glob("consensus-share-*.json"))[0]
    doc = json.loads(f.read_text(encoding="utf-8"))
    assert list(doc) == sorted(doc)                     # 顶层键字母序
    names = [g["group"] for g in doc["groups"]]
    assert names == sorted(names)
    srcs = [s["source"] for s in doc["sources"]]
    assert srcs == sorted(srcs)


def test_cli_dispatch(tmp_path, monkeypatch, capsys):
    """CLI 分发(照 test_eval_temporal.py:158-179 的 REPORT_DIR 缝):
    绿路不退出、落 json+md;缺 model 件 → SystemExit 2;--json 可解析。"""
    import ipdb._eval.__main__ as cli
    model_dir = tmp_path / "model"
    _write_model(model_dir)
    monkeypatch.setattr(cli, "REPORT_DIR", tmp_path)
    main(["--consensus-share"])                          # no SystemExit
    out_files = list(tmp_path.glob("model/consensus-share-*.json"))
    assert len(out_files) == 1
    assert len(list(tmp_path.glob("model/consensus-share-*.md"))) == 1
    assert "consensus-share" in capsys.readouterr().out

    capsys.readouterr()
    main(["--consensus-share", "--json"])
    doc = json.loads(capsys.readouterr().out)
    assert doc["kind"] == "consensus-share"
    assert "payload_sha256" in doc

    # 坏输入族 → SystemExit 2:缺 model 件
    empty = tmp_path / "empty"
    empty.mkdir()
    monkeypatch.setattr(cli, "REPORT_DIR", empty)
    with pytest.raises(SystemExit) as e:
        main(["--consensus-share"])
    assert e.value.code == 2
    # 坏输入族:过旧(>6h)mtime
    stale_dir = tmp_path / "stale" / "model"
    p = _write_model(stale_dir)
    old = p.stat().st_mtime - 7 * 3600
    os.utime(p, (old, old))
    monkeypatch.setattr(cli, "REPORT_DIR", tmp_path / "stale")
    with pytest.raises(SystemExit) as e:
        main(["--consensus-share"])
    assert e.value.code == 2


def test_stale_model_input_message(tmp_path):
    """StaleModelInput 人话:最新 model 件是 N 小时前的:本轮 model 腿没落盘。"""
    p = _write_model(tmp_path)
    old = p.stat().st_mtime - 7 * 3600
    os.utime(p, (old, old))
    with pytest.raises(StaleModelInput, match="本轮 model 腿没落盘"):
        cs.consensus_share_report(tmp_path)


def test_bootstrap_ci_brackets_point_estimate():
    """区间:够样本组合成数据上,5%/95% 分位必须包住点估计
    (M4 #544 评审:去掉 or 宽容分支——种植数据下 200 次重抽的分位
    应该盖住点估计;偶尔不盖是区间本身的问题,该红。小样本组区间照出;
    区间的秩 = 最近秩)。"""
    votes = _plant_votes()
    fitted = fit(votes)
    ci = bootstrap_ci(votes, fitted, B=40, seed=1)
    for g in ("grp:g", "grp:noise"):
        lo, hi = ci[g]
        assert lo <= hi
        assert lo <= fitted["q"][g] <= hi


# ── 10. 评审返工补测试(M1/S1/S6)────

def _m1_model_doc():
    """M1 用:25 个多票章(合并后 grp:firehol 与 grp:ciarm 各 n_multi=25,
    过 N_FLOOR=20)使 eligible_sources 非空;greensnow 的 declared_r 为空。
    #665(2026-12-01)起 firehol 声明转载 spamhaus 后两源同族,第二组源
    换 ciarm(非派生、无链边到 firehol;夹具只放这两组;旧注「全名册下
    ciarm 经 ziyadnz→ciarm 并入聚合器家族组」随 2026-12-02 撤源失效)。"""
    pairs = {"firehol": [[f"10.0.0.{i}", "bot", None] for i in range(25)],
             "ciarm": [[f"10.0.0.{i}", "bot", None] for i in range(25)],
             "greensnow": [[f"10.9.9.{i}", "bot", None] for i in range(3)],
             "ipsum": [[f"10.8.8.{i}", "bot", None] for i in range(2)]}
    scores = [
        {"source": "firehol", "theta": 0.6, "declared_r": 0.6},
        {"source": "ipsum", "theta": 0.55, "declared_r": 0.55},
        {"source": "greensnow", "theta": 0.4, "declared_r": None},
        {"source": "ciarm", "theta": 0.7, "declared_r": 0.8},
    ]
    return {"kind": "model", "generated_at": "2026-11-25",
            "corpus": {"n_ips": 30, "sha8": "deadbeef"},
            "pairs": pairs, "scores": scores}


def test_rank_vs_theta_same_source_set_no_silent_truncation(tmp_path):
    """M1(#544 评审):declared_r 为空的源不进相容判定(rank_vs_declared
    少 1),但仍在 θ 对比集合里(rank_vs_theta.n 多 1);两个列表同一份
    源集合取数,不用截断 zip——spearman 与报告自身源行的 s/theta 对齐。"""
    model_dir = tmp_path / "model"
    _write_model(model_dir, _m1_model_doc())
    rep = cs.consensus_share_report(model_dir)
    c = rep["criteria"]
    assert c["rank_vs_theta"]["n"] == c["rank_vs_declared"]["n"] + 1
    elig = [r for r in rep["sources"] if r["rank_theta"] is not None]
    expected = spearman([r["s"] for r in elig], [r["theta"] for r in elig])
    assert c["rank_vs_theta"]["spearman"] == pytest.approx(expected)
    # S1/S2 落地:重启明细 + precision 秩相关键照出
    assert len(rep["model"]["restarts_detail"]) == 20
    assert "rank_precision_vs_declared" in c
    assert "rank_precision_vs_theta" in c
    # #802 第一步:basin 只披露 —— model 段新键照出;evaluate/契约不碰。
    # 本夹具 firehol 与 ciarm 票表全同 → s/f 一步贴夹值后 θ0 沿连续流
    # 不再移动,各次重启 q 随初值散开,0.5 线在这条 θ0 连续流上切出
    # 阈值性的簇(不是两个自洽解),这里钉形状不钉簇数;单解面由
    # test_basins_single_solution + test_render_md_basin_section 钉。
    m = rep["model"]
    assert m["basin_count"] == len(m["clusters"])
    assert 0.0 < m["modal_share"] <= 1.0
    # P2-2(#807 修批):modal_share 的值钉死 = 最大簇次数 / 重启总数;
    # 簇 1 计数与 restarts_detail 簇号同源对拍。
    assert m["modal_share"] == pytest.approx(
        max(c["count"] for c in m["clusters"]) / len(m["restarts_detail"]))
    assert sum(rd["cluster"] == 1 for rd in m["restarts_detail"]) \
        == m["clusters"][0]["count"]
    # S-5(#807 修批):逐轮 q 落盘(够样本组口径),簇内极差可回算
    assert all(rd["q"] for rd in m["restarts_detail"])
    assert all(1 <= rd["cluster"] <= m["basin_count"]
               for rd in m["restarts_detail"])
    # md 面:双解出对照表(簇表 + 够样本组逐组 q 对照)
    jpath, mpath = cs.write_artifacts(rep, tmp_path)
    md = mpath.read_text(encoding="utf-8")
    assert "解盆地对照" in md
    assert f"basin_count={m['basin_count']}" in md
    assert "簇 2 的 q" in md


def test_fit_runs_detail_and_selection_rule():
    """S1(#544 评审):20 次重启各自的 (theta0, f, loglik, n_at_clamp)
    落 runs;选解规则 = 取对数似然最高那次当点估计。"""
    votes = _plant_votes()
    r = fit(votes)
    assert len(r["runs"]) == 20
    assert [run["k"] for run in r["runs"]] == list(range(20))
    best = max(r["runs"], key=lambda x: x["loglik"])
    assert r["loglik"] == best["loglik"]
    for run in r["runs"]:
        assert isinstance(run["n_at_clamp"], int)
        assert 0 <= run["n_at_clamp"] <= 2 + len(r["groups"])


def _plant_two_basin_votes():
    """双解夹具(#802 第一步):x 在**每**章都投票,「abcd 全票章」只占
    四成、其余是「x + 单个 abcd」章。EM 由此落两个盆地:模态解
    (θ0≈0.60,20 次重启里 17 次,f 贴 0.98 夹值)与少数解(θ0≈0.39,
    3 次);x 的 q 一簇高一簇低(knock_knock 12-01 实测
    q 0.9985/0.0013 的缩小版,出处 #802 设计稿 §1)。同种子同数据
    → 17/3 划分确定性(random.Random 播种稳定)。"""
    rng = random.Random(7)
    votes = []
    for _ in range(80):                       # 全票章:abcd + x
        votes.append(frozenset({"a", "b", "c", "d", "x"}))
    for _ in range(120):                      # 模糊章:x + 单个 abcd
        votes.append(frozenset({"x", rng.choice("abcd")}))
    return votes


def test_fit_two_basins_cluster_assignment():
    """#802 第一步:双解夹具上 EM 落两个盆地(17/3,确定性),簇号按
    次数降序(簇 1 = 多数派);两簇 θ0 不同、x 的 q 一簇高一簇低。
    选解规则不动:点估计仍取对数似然最高那次(本夹具恰是多数簇)。"""
    votes = _plant_two_basin_votes()
    r = fit(votes)
    labels, clusters = _basins(r["runs"], r["n_multi"])
    assert len(labels) == 20
    assert [c["cluster"] for c in clusters] == [1, 2]
    assert [c["count"] for c in clusters] == [17, 3]
    assert sorted(labels) == [1] * 17 + [2] * 3
    # P2-2(#807 修批):modal_share 钉 ≈0.85(任务书原本就要求,工作日志
    # 漏记;最大簇次数 / 重启总数)
    assert max(c["count"] for c in clusters) / len(labels) \
        == pytest.approx(0.85)
    # P2-1(#807 修批):max_within_spread 从数据算 —— 与簇内逐轮 q 的
    # 直接回算值逐位对拍(实现改成恒 0 即红)
    elig = sorted(g for g, n in r["n_multi"].items() if n >= cs.N_FLOOR)
    for cl in clusters:
        qvals = [run["q"][g] for run, lb in zip(r["runs"], labels)
                 if lb == cl["cluster"] for g in elig]
        assert cl["max_within_spread"] == pytest.approx(
            max(qvals) - min(qvals))
    # 两簇 θ0 不同;x 的 q 一簇高一簇低(0.603 / 0.393)
    assert clusters[0]["theta0"] != clusters[1]["theta0"]
    qx = [c["q"]["x"] for c in clusters]
    assert max(qx) > 0.55 and min(qx) < 0.45
    # 选解规则不动:被选解 = 对数似然最高,恰落多数簇
    best = max(r["runs"], key=lambda x: x["loglik"])
    assert labels[best["k"]] == 1
    assert r["loglik"] == clusters[0]["loglik"]


def test_basins_single_solution():
    """单解数据(_plant_votes)下 20 次重启全落一簇:簇 1 = 全部、
    basin_count=1(报告面 model.basin_count 同源同值)。"""
    votes = _plant_votes()
    r = fit(votes)
    labels, clusters = _basins(r["runs"], r["n_multi"])
    assert labels == [1] * 20
    assert len(clusters) == 1
    assert clusters[0]["count"] == 20


def _md_rep(model: dict) -> dict:
    """_render_md 最小读数件(只带它会读的键;组/源行留空)。"""
    return {
        "trial_verdict": {"code": "F3-candidate", "message": "m",
                          "survival_comparison": "未做"},
        "criteria": {
            "stability": [{"from_date": "r1", "to_date": "r2",
                           "kendall_tau_b": 0.8, "median_abs_delta": 0.05,
                           "n": 2, "pass": True}],
            "rank_vs_declared": {"spearman": 0.7, "threshold": 0.6,
                                 "n": 2, "pass": True},
            "rank_precision_vs_declared": {"spearman": None,
                                           "kendall_tau_b": None, "n": 0},
            "rank_precision_vs_theta": {"spearman": None,
                                        "kendall_tau_b": None, "n": 0},
            "sample": {"n_multi_vote": 300, "n_eligible_groups": 2,
                       "max_restart_spread": 0.1,
                       "structure_found": True, "pass": True},
        },
        "model": {"oc_entangled_share": 0.5, "restarts": 20, **model},
        "groups": [], "sources": [],
    }


def test_render_md_basin_section():
    """#802 第一步:md 的「解盆地」面 —— 单解写「单解,basin_count=1」;
    双解出对照表(簇号/次数/theta0/f/loglik/贴夹值/簇内极差,被选解在
    簇号上显形 + 够样本组逐组 q;P2-3:重启表带簇列)。"""
    single = _md_rep({
        "basin_count": 1, "modal_share": 1.0, "clusters": [],
        "restarts_detail": [{"k": 0, "cluster": 1, "theta0": 0.5,
                             "f": 0.1, "loglik": -100.0, "n_at_clamp": 0}]})
    md = cs._render_md(single)
    assert "单解,basin_count=1" in md
    assert "解盆地对照" not in md

    two = _md_rep({
        "basin_count": 2, "modal_share": 0.85, "loglik": -413.8,
        "clusters": [
            {"cluster": 1, "count": 17, "theta0": 0.603, "f": 0.98,
             "loglik": -413.8, "n_at_clamp": 2,
             "max_within_spread": 0.012,
             "q": {"grp:x": 0.603, "grp:a": 0.303}},
            {"cluster": 2, "count": 3, "theta0": 0.393, "f": 0.407,
             "loglik": -545.0, "n_at_clamp": 5,
             "max_within_spread": 0.034,
             "q": {"grp:x": 0.393, "grp:a": 0.689}},
        ],
        "restarts_detail": [
            {"k": 0, "cluster": 2, "theta0": 0.393, "f": 0.407,
             "loglik": -545.0, "n_at_clamp": 5},
            {"k": 1, "cluster": 1, "theta0": 0.603, "f": 0.98,
             "loglik": -413.8, "n_at_clamp": 2},
        ]})
    md2 = cs._render_md(two)
    assert "解盆地对照(basin_count=2,modal_share=0.850" in md2
    assert "簇 1 = 最大簇" in md2
    assert "簇内极差 = 簇内各次重启、够样本组 q 的最大 − 最小" in md2
    # P2-3:被选解(loglik = 点估计 loglik 的簇)在簇号上显形;
    # P2-1:簇内极差逐簇打印,不再写死历史实测句
    assert "| 1(被选) | 17 | 0.603 | 0.980 | -413.800 | 2 | 0.012 |" in md2
    assert "| 2 | 3 | 0.393 | 0.407 | -545.000 | 5 | 0.034 |" in md2
    assert "| grp:x | 0.603 | 0.393 |" in md2
    assert "| grp:a | 0.303 | 0.689 |" in md2
    # P2-3:重启表带簇列
    assert "| k | theta0 | f | loglik | 贴夹值参数数 | 簇 |" in md2
    assert "| 0 | 0.393 | 0.407 | -545.000 | 5 | 2 |" in md2
    assert "| 1 | 0.603 | 0.980 | -413.800 | 2 | 1 |" in md2


def test_numeric_boundary_cases():
    """S6(#544 评审)数值边界:单章、两组完全相同、全 0(w≈0)、
    全 1(w≈1)——不炸,更新后参数留在夹持域 [0.02, 0.98],形状对。"""
    # 单章(n=1):不炸,组集/读数形状对,参数在夹持域
    r1 = fit([frozenset({"A", "B"})])
    assert r1["groups"] == ["A", "B"]
    assert set(r1["q"]) == {"A", "B"}
    assert 0.02 <= r1["theta0"] <= 0.98 and 0.02 <= r1["f"] <= 0.98
    assert all(0.02 <= v <= 0.98 for v in r1["s"].values())
    # 两组完全相同(每章同投):不炸,q_A == q_B
    votes = [frozenset({"A", "B"})] * 10
    r2 = fit(votes)
    assert r2["q"]["A"] == pytest.approx(r2["q"]["B"])
    # 全 0(极端参数,w≈0、mass≈0):不炸,更新后参数仍在夹持域
    _, t0, f0, s0 = em_step([frozenset({"A", "B"})], 0.02, 0.98,
                            {"A": 0.02, "B": 0.02})
    assert 0.02 <= t0 <= 0.98 and 0.02 <= f0 <= 0.98
    assert all(0.02 <= v <= 0.98 for v in s0.values())
    # 全 1(极端参数,w≈1、den=0,f 保先前值):不炸,仍在夹持域
    _, t1, f1, s1 = em_step([frozenset({"A", "B"})], 0.98, 0.02,
                            {"A": 0.98, "B": 0.98})
    assert 0.02 <= t1 <= 0.98 and 0.02 <= f1 <= 0.98
    assert all(0.02 <= v <= 0.98 for v in s1.values())
