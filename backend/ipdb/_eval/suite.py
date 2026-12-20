# backend/ipdb/_eval/suite.py
"""Pre-registered acceptance suite (brief §1 v3.1) + fleet model report.

Checks T-1/T-2/T-3/C-1/C-2; every string says corroboration (B2 red line).
"""
from __future__ import annotations

import datetime as _dt
import hashlib
import json
import random
from pathlib import Path

from . import config
from .ablation import take_snapshot
from .corpus import Corpus, stable_seed
from .events import extract_events, independent
from .matrix_scan import run_matrix_scan
from .model import SourceScore, beta_binomial_interval, estimate
from .pairwise import assertion_records, pairwise_oc, source_pair_sets

VERDICT_AUTHORITIES = ("spamhaus", "emerging_threats", "threatfox")
ASSET_AUTHORITIES = ("tor_exits", "ip2proxy", "x4bnet_vpn")
SPECIALISTS = ("urlhaus", "otx", "tweetfeed", "x4bnet_vpn")


def avg_ranks(xs):
    """并列取平均秩。公开(#544 评审 S4:曾在本模块与 consensus_share
    各留一份逐字相同副本,漂移风险;现 spearman 与 consensus-share 腿
    共用这一份)。"""
    order = sorted(range(len(xs)), key=lambda i: xs[i])
    ranks = [0.0] * len(xs)
    i = 0
    while i < len(order):
        j = i
        while j + 1 < len(order) and xs[order[j + 1]] == xs[order[i]]:
            j += 1
        avg = (i + j) / 2 + 1
        for t in range(i, j + 1):
            ranks[order[t]] = avg
        i = j + 1
    return ranks


def spearman(xs, ys) -> float:
    if not xs or not ys:
        return 0.0
    rx, ry = avg_ranks(list(xs)), avg_ranks(list(ys))
    if len(set(rx)) == 1 or len(set(ry)) == 1:
        return 0.0
    mx, my = sum(rx) / len(rx), sum(ry) / len(ry)
    num = sum((a - mx) * (b - my) for a, b in zip(rx, ry))
    den = (sum((a - mx) ** 2 for a in rx) * sum((b - my) ** 2 for b in ry)) ** 0.5
    return num / den if den else 0.0


def _movers(scores):
    return [s for s in scores
            if s.theta is not None and s.n >= config.MODEL_N_FLOOR]


def _t1(events, declared_r, movers):
    names = [s.source for s in movers]
    base = {s.source: s.theta for s in movers}
    worst = 1.0
    for w in (5, 20):
        alt = {s.source: s.theta for s in estimate(events, declared_r, w=w)
               if s.source in base}
        sp = spearman([base[n] for n in names], [alt[n] for n in names])
        worst = min(worst, sp)
    ok = worst >= 0.9
    return {"pass": ok, "detail": f"min pairwise Spearman vs w=10: {worst:.3f} (>=0.9)"}


def _t2(lookup_fn, corpus, declared_r, events, movers, w):
    ips = corpus.all_ips()
    names = [s.source for s in movers]
    base = {s.source: s.theta for s in movers}
    oc_table = pairwise_oc(events.pair_sets)          # frozen from full run
    vals = []
    for f in range(5):
        rng = random.Random(stable_seed(f"jk{f}"))
        drop = set(rng.sample(ips, max(1, len(ips) // 5)))
        keep = [ip for ip in ips if ip not in drop]
        snap = take_snapshot(lookup_fn, keep)
        ev = extract_events(snap, oc_table)           # oc_table frozen
        alt = {s.source: s.theta for s in estimate(ev, declared_r, w=w)
               if s.source in base}
        if len(alt) == len(base):
            vals.append(spearman([base[n] for n in names], [alt[n] for n in names]))
    mean = sum(vals) / len(vals) if vals else 0.0
    return {"pass": mean >= 0.8, "detail": f"mean jackknife Spearman {mean:.3f} over {len(vals)} folds (>=0.8)"}


def _t3(events, movers, w):
    covered = 0
    tested = 0
    oc_table = pairwise_oc(events.pair_sets)
    for s in movers:
        rho = s.rho or 0.5
        pairs = sorted(events.pair_sets[s.source])
        if len(pairs) < 4:
            continue
        rng = random.Random(stable_seed(f"t3:{s.source}"))
        rng.shuffle(pairs)
        half = len(pairs) // 2
        a_pairs, b_pairs = set(pairs[:half]), set(pairs[half:])
        # count events restricted to each half (same predicate, same oc table)
        def _count(sel):
            n = k = 0
            for p in sel:
                if p[1] in events.monopoly_ctypes:
                    continue
                n += 1
                others = set()
                for src, ps in events.pair_sets.items():
                    if src != s.source and p in ps:
                        others.add(src)
                if any(independent(s.source, o, oc_table) for o in others):
                    k += 1
            return n, k
        nA, kA = _count(a_pairs)
        nB, kB = _count(b_pairs)
        if nB < 1:
            continue
        tested += 1
        a = w * rho + kA
        b = w * (1 - rho) + (nA - kA)
        lo, hi = beta_binomial_interval(nB, a, b, level=0.90)
        if lo <= kB <= hi:
            covered += 1
    rate = covered / tested if tested else 0.0
    return {"pass": rate >= 0.8,
            "detail": f"split-half predictive coverage {covered}/{tested} = {rate:.0%} (>=80%)"}


def _c1(scores):
    scored = [s for s in scores if s.theta is not None]
    scored.sort(key=lambda s: -s.theta)
    rank = {s.source: i + 1 for i, s in enumerate(scored)}
    half = (len(scored) + 1) // 2
    fails = []
    exemptions = []
    present = {x.source for x in scores}
    for s in VERDICT_AUTHORITIES:
        if s not in present:
            # C-1 v1.1 (user-ratified 2026-08-31): zero corpus assertions =
            # no evidence, exempt like the asset tier — not a ranking failure.
            exemptions.append(f"{s}: exempt (absent on corpus)")
            continue
        r = rank.get(s)
        sc = next((x for x in scores if x.source == s), None)
        if r is None:
            fails.append(f"{s}: unscored")
        elif (sc is not None and sc.unique_share is not None
              and sc.unique_share >= config.SPECIALIST_UNIQUE_SHARE):
            # W4 specialist 分支(SC-5):独有断言占比 ≥0.8 的 mover 不进
            # rank 门 —— market-blind 细分领域,垫底是覆盖面问题非佐证问题。
            # 仪器卫生,不改权重;N = 被豁免的本轮 rank。
            exemptions.append(f"{s}: specialist-exempt({r})")
        elif r > half:
            fails.append(f"{s}: rank {r}/{len(scored)} > {half}")
    for s in ASSET_AUTHORITIES:
        sc = next((x for x in scores if x.source == s), None)
        if sc is None:
            continue
        if sc.monopoly:
            continue
        r = rank.get(s)
        if r is not None and r < 15:
            fails.append(f"{s}: rank {r} < 15/23")
    parts = fails + exemptions
    return {"pass": not fails, "detail": "; ".join(parts) or
            f"verdict tier in top {half}, asset tier ok (ranked of {len(scored)})"}


def _c2(scores):
    fails = []
    for s in SPECIALISTS:
        sc = next((x for x in scores if x.source == s), None)
        if sc is None:
            continue
        if sc.monopoly:
            continue
        if sc.theta is None or not (0.0 < sc.theta < 1.0):
            fails.append(f"{s}: theta {sc.theta}")
    bm = [s for s in scores if s.below_market and s.theta is not None]
    return {"pass": not fails, "detail": "; ".join(fails) or
            f"specialists finite; {len(bm)} below-market flagged (not zeroed)"}


def _matrix_check(scan: dict) -> dict:
    """矩阵扫描结果 → 套件 check(ADR 0003 Task 3 断言分级)。

    violation → 失败级(pass=False,格名进 violation_cells);
    pending → 警示级(warn 行,不拦);计数进 detail → Checks 既有
    报告段(write_model_report)。证据样本不进套件——全量报告归
    --matrix-scan(职责单一,套件只答过/不过)。"""
    c = scan["counts"]
    # #1554(空扫换出口判例,#1483 同类破口):空扫(四层全 NO-LAYER)的
    # violation 0 不当干净 —— CLI 面 #1497 已非零退 3,套件面同判不过。
    if scan.get("empty_scan"):
        return {"pass": False,
                "detail": "语义矩阵扫描(ADR 0003):四层全 NO-LAYER 空扫,无读数"}
    detail = (f"语义矩阵扫描(ADR 0003):violation {c['violation']}/"
              f"pending {c['pending']}/agreement {c['agreement']};层 "
              + " ".join(f"{k}={st['status']}"
                          for k, st in scan["layers"].items())
              + f" (seed {scan['seed']}, 不重跑语料只跑矩阵扫描段)")
    chk = {"pass": c["violation"] == 0, "detail": detail}
    if c["violation"]:
        chk["violation_cells"] = [e["cell"]
                                   for e in scan["buckets"]["violation"]]
    if c["pending"]:
        chk["warn"] = (f"pending {c['pending']} 格违例待裁(警示级,不拦;"
                       "证据样本见 --matrix-scan)")
    return chk


def _source_health(sources) -> dict[str, dict] | None:
    """W4 轮次健康块(决策 #4):源全量 rc/stale 快照,进 model report
    顶层 —— 后续轮次缺席 = missing 非沉默;rc_history(NO-DATA collapsed
    判据)的数据源。"""
    if sources is None:
        return None
    out = {}
    for s in sources:
        h = s.health()
        out[s.name] = {"rc": h.record_count, "stale": h.is_stale}
    return out


def run_suite(lookup_fn, corpus: Corpus, declared_r=None, w=None,
              origin: dict[str, set[str]] | None = None,
              sources=None, matrix_assets=None) -> dict:
    w = w if w is not None else config.MODEL_W
    ips = corpus.all_ips()
    corpus_fp = {"n_ips": len(ips),
                 "sha8": hashlib.sha256("\n".join(sorted(ips)).encode()).hexdigest()[:8]}
    snap = take_snapshot(lookup_fn, ips)
    pair_sets = source_pair_sets(snap)
    assertion_hist = assertion_records(snap)
    oc_table = pairwise_oc(pair_sets)
    events = extract_events(snap, oc_table)
    # 双轨制(控制器裁决 2026-09-28,沿 09-02 brief A2 先例):scores 与全部
    # checks 恒旧基(origin=None 语义),月轮 T 检查历史可比;LSO 仅作
    # advisory 视图附加(scores_lso),不进 checks
    scores = estimate(events, declared_r, w=w)
    scores_lso = (estimate(events, declared_r, w=w, origin=origin)
                  if origin is not None else None)
    movers = _movers(scores)
    pinned = [s.source for s in scores
              if s.theta is None or s.n < config.MODEL_N_FLOOR]
    checks = {
        "T1": _t1(events, declared_r, movers),
        "T2": _t2(lookup_fn, corpus, declared_r, events, movers, w),
        "T3": _t3(events, movers, w),
        "C1": _c1(scores),
        "C2": _c2(scores),
    }
    if matrix_assets is not None:
        # 矩阵断言段(ADR 0003 Task 3):不重跑语料,只跑矩阵扫描段
        # (四层取样存在性判定,run_matrix_scan 只读);缺省不接 —— 旧入口/
        # 旧测试零漂移(sources=None 可选注入同款先例),月度接线面 =
        # __main__ --model 传四层资产根。
        checks["MATRIX"] = _matrix_check(
            run_matrix_scan(lookup_fn, matrix_assets))
    return {"kind": "model", "w": w, "lso": scores_lso is not None,
            "scores": scores, "scores_lso": scores_lso, "checks": checks,
            "source_health": _source_health(sources),
            "corpus": corpus_fp, "pairs": assertion_hist,
            "movers": [s.source for s in movers], "pinned": pinned,
            "monopoly_ctypes": sorted(events.monopoly_ctypes)}


def write_model_report(result: dict, out_dir: Path, *,
                       eval_env: str | None = None) -> tuple[Path, Path]:
    # S37(裁决①):model-*.json 顶层也带 eval_env;None → 读 __main__.eval_env()
    # (call-time 懒导入避 suite←__main__ 循环;env 未设时该 helper 自回 dev)
    if eval_env is None:
        from .__main__ import eval_env as _current_env
        eval_env = _current_env()
    d = Path(out_dir) / "model"
    d.mkdir(parents=True, exist_ok=True)
    ts = _dt.datetime.now(_dt.timezone.utc).strftime("%Y%m%d-%H%M%S")
    def _score_dict(s: SourceScore):
        return {"source": s.source, "theta": s.theta, "ci_lo": s.ci_lo,
                "ci_hi": s.ci_hi, "n": s.n, "k": s.k, "rho": s.rho,
                "evidence": s.evidence,
                "fountain_suspect": s.fountain_suspect,
                "unique_share": s.unique_share,
                "below_market": s.below_market, "monopoly": s.monopoly,
                "declared_r": s.declared_r}
    payload = {
        "kind": "model",
        "eval_env": eval_env,
        "generated_at": _dt.datetime.now(_dt.timezone.utc).date().isoformat(),
        "w": result["w"],
        "lso": result["lso"],
        "scores_lso": ([_score_dict(s) for s in result["scores_lso"]]
                        if result["scores_lso"] is not None else None),
        "corpus": result["corpus"],
        "pairs": result["pairs"],
        "checks": result["checks"],
        "movers": result["movers"],
        "pinned": result["pinned"],
        "monopoly_ctypes": result["monopoly_ctypes"],
        "source_health": result.get("source_health"),
        "scores": [_score_dict(s) for s in result["scores"]],
    }

    def _score_table(scores) -> list[str]:
        rows = ["| source | theta | 90% CI | n | k | rho | evidence | below-mkt | mono | fountain | unique | declared_r |",
                "|---|---|---|---|---|---|---|---|---|---|---|---|"]
        for s in scores:
            if s.theta is not None:
                cells = [s.source, f"{s.theta:.3f}",
                         f"[{s.ci_lo:.3f}, {s.ci_hi:.3f}]"]
            else:
                cells = [s.source, "—", "—"]
            cells += [str(s.n), str(s.k),
                      f"{s.rho:.3f}" if s.rho is not None else "—",
                      "present" if s.evidence else "none",
                      str(s.below_market), str(s.monopoly),
                      "suspect" if s.fountain_suspect else "—",
                      "—" if s.unique_share is None else f"{s.unique_share:.2f}",
                      "—" if s.declared_r is None else f"{s.declared_r:.2f}"]
            rows.append("| " + " | ".join(cells) + " |")
        return rows

    md = d / f"model-{ts}.md"
    js = d / f"model-{ts}.json"
    lines = ["# Source corroboration-contrast model (advisory)", "",
             f"corpus: {result['corpus']['n_ips']} ips @ {result['corpus']['sha8']}",
             ""]
    lines += _score_table(result["scores"])
    if result["scores_lso"] is not None:
        lines += ["", "## LSO advisory (debiased)", "",
                  "_Leave-self-out(自采样剔除)视图;聚合器证据近空 → no-signal "
                  "是诚实结果(循环佐证无信息),定价走 lineage/权威路径。"
                  "advisory,不进 checks,不影响上方旧基序列。_", ""]
        lines += _score_table(result["scores_lso"])
    lines += ["", "## Checks", ""]
    for name, chk in result["checks"].items():
        lines.append(f"- **{name}: {'PASS' if chk['pass'] else 'FAIL'}** — {chk['detail']}")
        if chk.get("warn"):
            # 警示行(矩阵 pending 档,ADR 0003 断言分级):过但留声
            lines.append(f"  - ⚠ {name}: {chk['warn']}")
    lines += ["",
              "_High unique share with no evidence = specialist / uncovered niche, "
              "not necessarily weak (coverage is orthogonal to corroboration)._",
              "_Monopoly types are information-theoretically uncorroboratable; "
              "asserters are unscored by design and route through the authority "
              "tier in any future D2 loop._"]
    lines += ["", "_Corroboration semantics (audit B2): never read theta as accuracy; "
               "advisory only — declared_r stays authoritative until Q4 graduation._"]
    md.write_text("\n".join(lines) + "\n", encoding="utf-8")
    js.write_text(json.dumps(payload, indent=1, default=str), encoding="utf-8")
    return md, js
