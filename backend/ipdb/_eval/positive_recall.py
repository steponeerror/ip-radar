# backend/ipdb/_eval/positive_recall.py
"""阳性锚召回读数(#350, v0 只测量不持门;ADR 0013 统计纪律 + ADR 0002
真值三闸之 rir 分配日期过滤闸)。

清单 = 同目录 positive_anchors.json(30 主 + 10 备选;2026-12-01 主人
过目并授权代理换锚,status=final,换锚账目在清单顶层 owner_ruling)。口径与 truth_v2 读数腿同一:评估面
lookup(honyport 恒禁用由 _real_registry 剥离)、指控源集
layered._accusing_sources(#529 单一口径)、蜜罐派生源剔除双口径
k_all / k_nonhoneypot(config.HONEYPOT_METHODOLOGY ∪ 源属性
honeypot_methodology)。判据 = 至少 1 个非蜜罐派生源指控
(k_nonhoneypot ≥ 1);独立源数按 truth_v2 口径原样双报,派生簇 v0
不折减,只在 derived_only 单列披露(只被同一派生簇指控的锚数,
truth_v2 readout 同律)。

统计 = Clopper-Pearson 95% 双侧精确界,复用 anchor_readouts 单源
(ADR 0013「接入关复用」条款;仓内零 SciPy),零事件附 rule of three
族精确上界;N / seed / 成员清单随工件落盘(McHugh 2000 census 纪律)。

rir 闸(ADR 0002 三闸之二):采样日起(含当日)该 IP 所在段有新近
分配/转移证据 = 可能已重分配、不再是当年攻击者 → 单列 rir.filtered,
不算漏报也不算命中(分母同步收缩;cutoff = sampled_at——采样日起
(含当日)的重分配才构成本锚的误伤;实现 = YYYYMMDD 整数 ≥ 比较,
边界分配日 = 采样日当天也剔,测试钉 test_rir_gate_boundary_date)。
防「重分配后系统判干净却被记漏检」的假阴性。

只测量不持门:无阈值、月轮 rc 不受它影响(verdict=score 腿)、不进
回归族;阈值冻结另走验收门(ADR 0013 v0 纪律)。**不进** ANCHORS
判定门、不进 ops anchor-mirror.mjs 对拍面、不进健康轮
08-anchor-sweep(三个面一字不动,PR 正文声明)。锚成员资格公开 →
可操纵面注记同锚读数族(HADES NDSS'25 式投毒,只测量即无可焚毁面)。
"""
from __future__ import annotations

import datetime as _dt
import json
from pathlib import Path

from .anchor_readouts import CP_LEVEL, _zero_event_upper, clopper_pearson
from .layered import _accusing_sources

ARTIFACT_PREFIX = "positive-recall"
ANCHORS_PATH = Path(__file__).resolve().parent / "positive_anchors.json"


def load_positive_anchors(path: Path | None = None) -> dict:
    """清单装载(坏件照炸, 不装假零——truth_v2 load_asset 同立场):
    unreadable / 非 JSON 上抛, 缺顶层键 KeyError 上抛;shape 细钉在
    tests/eval/test_positive_anchors.py, 运行时只守消费面所需键。"""
    return json.loads((path or ANCHORS_PATH).read_text(encoding="utf-8"))


def _asof_from_sampled(sampled_at: str) -> float:
    """采样日 → epoch 秒(UTC 零点): 锚读数取采样时刻, 与清单
    evidence 里的 k 值近似同窗可比(truth_v2 锚 corpus created_at 同律
    ——evidence 的 k 值观测于 2026-11-25,读数钟锚 asof = 采样日
    2026-11-29(epoch 1795910400.0),近似同窗而非严格同刻)。"""
    d = _dt.date.fromisoformat(sampled_at)
    return _dt.datetime(d.year, d.month, d.day,
                        tzinfo=_dt.timezone.utc).timestamp()


def positive_recall(lookup_fn, doc: dict, *, sources=None, asof=None,
                    rir_ranges=None, rir_cutoff: str | None = None) -> dict:
    """纯计算: 阳性锚 × 池指控 → 读数结构。

    单个 lookup 失败原样上抛(不 except-continue, 假零判例)。
    rir_ranges=None = 不套闸(测试/调用方显式选择);套闸时 cutoff
    缺省取清单 sampled_at。"""
    from . import config   # HONEYPOT_METHODOLOGY 单源(truth_v2 readout 同款)
    honeypot = set(config.HONEYPOT_METHODOLOGY)
    for s in sources or ():
        if getattr(s, "honeypot_methodology", False):
            honeypot.add(s.name)
    # 派生簇披露面(truth_v2_readout derived_only 同律): k 不折减,
    # 只被同一派生簇内源指控的锚数单列披露(评审必改 2)
    derived = set(config.LINEAGE_CLUSTERS)

    anchors = doc["anchors"]
    filtered: list[dict] = []
    if rir_ranges is not None:
        from .truth_layer import apply_rir_filter
        cutoff = rir_cutoff or doc["sampled_at"]
        kept, _n_dropped = apply_rir_filter(
            [a["ip"] for a in anchors], rir_ranges, cutoff=cutoff)
        kept_set = set(kept)
        filtered = [a for a in anchors if a["ip"] not in kept_set]
    measured = ([a for a in anchors if a["ip"] in kept_set]
                if rir_ranges is not None else list(anchors))

    rows: list[dict] = []
    per_source: dict[str, dict] = {}
    hits = 0
    derived_only = 0
    for a in measured:
        res = lookup_fn(a["ip"]) if asof is None else lookup_fn(
            a["ip"], asof=asof)
        acc = _accusing_sources(res)
        acc_nh = acc - honeypot
        hit = len(acc_nh) >= 1
        hits += hit
        # derived_only(truth_v2 口径): k_nonhoneypot ≥ 2 且非蜜罐指控源
        # 全属声明派生簇 = 只被转载/聚合簇指控的锚,单列披露不折减
        if len(acc_nh) >= 2 and acc_nh <= derived:
            derived_only += 1
        row = {"ip": a["ip"], "layer": a["layer"], "hit": hit,
               "k_all": len(acc), "k_nonhoneypot": len(acc_nh),
               "sources_all": sorted(acc),
               "sources_nonhoneypot": sorted(acc_nh)}
        if not hit:
            # 漏报留证: 采样时列它的源现在还列不列(逐源去向, 证据不灭)
            sampling = set(a.get("nonhoneypot_sources_at_sampling") or ())
            row["at_sampling_still_listing"] = sorted(sampling & acc)
            row["at_sampling_now_missing"] = sorted(sampling - acc)
        rows.append(row)
        # 逐源记账(truth_v2 per_source 同口径: n=指控条数, k=同锚还有
        # 他源同指控, solo=独证; 零证据源不入表——无指控即无读数)
        for src in acc:
            ps = per_source.setdefault(
                src, {"source": src, "n": 0, "k": 0, "solo": 0})
            ps["n"] += 1
            if len(acc) >= 2:
                ps["k"] += 1
            if len(acc) == 1:
                ps["solo"] += 1

    n = len(measured)
    lo, hi = clopper_pearson(hits, n)
    src_rows = []
    for src in sorted(per_source):
        ps = dict(per_source[src])
        s_lo, s_hi = clopper_pearson(ps["n"], n)
        # 逐源 CP 界(零事件源不入表=无读数, truth_v2 同律——rule of
        # three 只落在池级 zero_event_upper_95, 不逐源虚构)
        ps["cp95"] = {"level": CP_LEVEL, "lo": s_lo, "hi": s_hi}
        src_rows.append(ps)

    k_all_hist: dict[str, int] = {}
    k_nh_hist: dict[str, int] = {}
    for row in rows:
        for hist, key in ((k_all_hist, "k_all"),
                          (k_nh_hist, "k_nonhoneypot")):
            k = str(row[key])
            hist[k] = hist.get(k, 0) + 1
    # 键按数值序(非字符串字典序): truth_v2 readout 同款
    k_all_hist = dict(sorted(k_all_hist.items(), key=lambda kv: int(kv[0])))
    k_nh_hist = dict(sorted(k_nh_hist.items(), key=lambda kv: int(kv[0])))

    return {
        "kind": "positive_recall",
        "anchors": {"path": str(ANCHORS_PATH), "version": doc["version"],
                    "status": doc["status"],
                    "sampled_at": doc["sampled_at"], "seed": doc["seed"],
                    "n_total": len(anchors),
                    "n_alternates": len(doc.get("alternates", []))},
        "asof": asof,
        "honeypot_excluded": sorted(honeypot),
        "rir": {"applied": rir_ranges is not None,
                "cutoff": (rir_cutoff or doc["sampled_at"])
                          if rir_ranges is not None else None,
                "n_ranges": len(rir_ranges)
                            if rir_ranges is not None else None,
                "n_filtered": len(filtered),
                "filtered": filtered},
        "n_total": len(anchors),
        "n_measured": n,
        "hits": hits,
        "rate": (hits / n) if n else None,
        "cp95": {"level": CP_LEVEL, "lo": lo, "hi": hi},
        "zero_event_upper_95": _zero_event_upper(hits, n),
        "k_all_hist": k_all_hist,
        "k_nonhoneypot_hist": k_nh_hist,
        "derived_only": derived_only,
        "per_anchor": rows,
        "missed": [r for r in rows if not r["hit"]],
        "per_source": src_rows,
    }


def run_positive_recall(registry, out_dir=None, *,
                        rir_dir: Path | str | bool | None = None) -> dict:
    """CLI 装配: 清单 → rir 闸数据 → 纯计算 → 工件恒落
    <out_dir>/model/positive-recall-<ts>.json(报告族同形;清单坏件
    照炸——不装假零, 读数留痕先于一切)。out_dir 缺省 report_dir()
    (truth_v2 readout 腿同律)。rir_dir 缺省 = 数据镜像内既有件
    <registry_data_dir>/rir_delegated(月轮三闸 ops 面同源;缺面
    fail-loud, 空面不冒充「无重分配」);False = 显式关闸(测试后门,
    生产恒开)。"""
    from .__main__ import eval_env, registry_data_dir, report_dir
    from .truth_v2 import load_rir_ranges

    doc = load_positive_anchors()
    ranges = None
    if rir_dir is not False:   # False = 显式关闸(测试后门; 生产恒开)
        rd = Path(rir_dir) if rir_dir else \
            registry_data_dir() / "rir_delegated"
        ranges = load_rir_ranges(rd)
    res = positive_recall(
        registry.lookup, doc, sources=getattr(registry, "sources", None),
        asof=_asof_from_sampled(doc["sampled_at"]), rir_ranges=ranges)
    res["eval_env"] = eval_env()
    res["gate"] = ("v0 measurement only (#350, ADR 0013): 不设阈值、"
                   "月轮 rc 不受影响、不进回归族; 阈值冻结另走验收门。"
                   "不进 ANCHORS 判定门 / ops anchor-mirror / 健康轮 "
                   "08-anchor-sweep(三面不动)")
    if out_dir is not None:
        d = Path(out_dir) / "model"
        d.mkdir(parents=True, exist_ok=True)
        ts = _dt.datetime.now(_dt.timezone.utc).strftime("%Y%m%d-%H%M%S")
        path = d / f"{ARTIFACT_PREFIX}-{ts}.json"
        path.write_text(json.dumps(res, ensure_ascii=False, indent=1),
                        encoding="utf-8")
        res["artifact"] = str(path)
    return res


def render_positive_recall_section(res: dict | None) -> list[str]:
    """月报「召回(阳性锚)」节渲染(纯函数, run_readout 与工件消费方
    同一真源)。None / 缺件 → N/A 哨兵, 缺读数不静默省略(#261 验收
    线同律)。"""
    header = "## 召回(阳性锚)(#350, v0 只测量不持门)"
    if res is None:
        return [header, "",
                "- 阳性锚召回 N/A(无 positive-recall 工件;quality-contract "
                "recall-positive-anchors 腿未跑或未产出——附录不虚构, "
                "只测量不持门, ADR 0013)"]
    a = res["anchors"]
    # 定稿后不再说「未过目读数仅试算」(status 驱动, 避免事实错报)
    status_note = ("未过目读数仅试算" if a["status"] != "final"
                   else "定稿(主人 2026-12-01 裁决授权代理按规则选, 换锚账目见清单 owner_ruling)")
    lines = [
        header, "",
        f"- 清单 v{a['version']}({a['status']};{status_note}) "
        f"seed={a['seed']} 采样 {a['sampled_at']} "
        f"N={res['n_total']}(测 {res['n_measured']},"
        f"备选 {a['n_alternates']})(只测量不持门, 月轮 rc 不受影响)",
        # 陈旧工件可见性 + 证据面声明(truth_v2 附录「读数源」行同律,
        # 评审建议 3): _load_latest_json 最新件坏退次新, 腿崩了上轮件
        # 仍在 —— 读者要能看见本节读的是哪个件、证据面是本轮库
        f"- 读数源 "
        f"{Path(res['artifact']).name if res.get('artifact') else '本件'}"
        f";时钟锚 asof=采样日 {a['sampled_at']},"
        f"证据面=本轮库(非采样期快照)",
    ]
    rir = res["rir"]
    if rir["applied"] and rir["n_filtered"]:
        ips = ", ".join(f["ip"] for f in rir["filtered"])
        lines.append(f"- rir 闸过滤 {rir['n_filtered']} 条(分配日 ≥ "
                     f"{rir['cutoff']} 的段, ADR 0002 防重分配误伤; "
                     f"不计命中也不计漏报): {ips}")
    if res["n_measured"]:
        cp = res["cp95"]
        lines.append(
            f"- 命中(k_nonhoneypot ≥ 1){res['hits']}/{res['n_measured']}"
            f"({res['rate'] * 100:.1f}%), CP95 [{cp['lo']:.4f}, "
            f"{cp['hi']:.4f}]"
            + (f", 零事件上界 {res['zero_event_upper_95']:.4f}"
               if res["zero_event_upper_95"] is not None else ""))
        lines.append(
            f"- k_nonhoneypot 直方图 {{"
            f"{', '.join(f'{k}:{v}' for k, v in res['k_nonhoneypot_hist'].items()) or '—'}}}; "
            f"k_all {{{', '.join(f'{k}:{v}' for k, v in res['k_all_hist'].items()) or '—'}}}"
            f"(蜜罐派生剔除 {','.join(res['honeypot_excluded'])};双口径 truth_v2 同律)")
        lines.append(
            f"- 其中只被同一派生簇指控的锚:{res['derived_only']}"
            f"(v0 不折减,单列披露;truth_v2 同律)")
    else:
        lines.append("- 命中 N/A(全部锚被 rir 闸过滤, 无有效分母)")
    missed = res["missed"]
    lines.append(f"- 漏报 {len(missed)} 条")
    for r in missed:
        still = ", ".join(r["at_sampling_still_listing"]) or "无"
        gone = ", ".join(r["at_sampling_now_missing"]) or "无"
        lines.append(f"  - {r['ip']}(层 {r['layer']}, k_nonhoneypot="
                     f"{r['k_nonhoneypot']}, k_all={r['k_all']}): "
                     f"采样时源现在仍列 {still};不再列 {gone}")
    if not missed:
        lines.append("  - (无)")
    lines += ["", "逐源命中(列了多少条阳性锚;只列在锚上有指控的源):", "",
              "| source | n(锚命中) | CP95 | k(有他源印证) | solo |",
              "|---|---|---|---|---|"]
    lines += [f"| {p['source']} | {p['n']} "
              f"| [{p['cp95']['lo']:.3f}, {p['cp95']['hi']:.3f}] "
              f"| {p['k']} | {p['solo']} |"
              for p in res["per_source"]] or ["| — | — | — | — | — |"]
    return lines
