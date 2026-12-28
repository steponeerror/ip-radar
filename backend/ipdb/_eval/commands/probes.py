"""agg_share, --sinkhole_probe, --dsem handler(#2144 自 __main__.main 分支原样搬入)。"""
from __future__ import annotations

import json
from ..origin import origin_map

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from ..__main__ import Ctx


def agg_share(ctx: Ctx) -> int:
    # 印证对聚合器占比披露(spec #180 Q4;issue #183):只测量不持门
    # (回归轨/能力轨分立,ADR 0008 决策 2)—— exit 恒 0,报告照落。
    from ..agg_share import run_agg_share
    res = run_agg_share(ctx.registry, out_dir=ctx.report_dir)
    if ctx.cfg.json:
        print(json.dumps(res, ensure_ascii=False))
    else:
        share = res["derived_vote_share"]
        print(f"agg-share: probed {res['n_probe']} IPs, "
              f"corroborated groups {res['n_corroborated_groups']}, "
              f"derived vote share {share}, "
              f"pure-derived echo groups {res['n_pure_derived_groups']}")
    return 0


def sinkhole_probe(ctx: Ctx) -> int:
    # sinkhole 污染探针(ADR 0013/#233 T2):只测量不持门(同 agg-share
    # 律,ADR 0008 决策 2)—— exit 恒 0,报告照落;月轮接线归 T4。
    from ..sinkhole_probe import run_sinkhole_probe
    res = run_sinkhole_probe(ctx.registry, out_dir=ctx.report_dir)
    if ctx.cfg.json:
        print(json.dumps(res, ensure_ascii=False))
    else:
        print(f"sinkhole-probe: probed {res['n_probe']} IPs, "
              f"sinkhole members {res['n_members']} "
              f"(cidr {res['n_members_cidr']}, ip {res['n_members_ip']}), "
              f"polluted sources {len(res['polluted_sources'])}")
    return 0


def dsem(ctx: Ctx) -> int:
    from ..__main__ import _load_corpus
    from ipdb._merge import SOURCE_RELIABILITY
    from ..dsem_cli import run_dsem_report
    corpus = _load_corpus()
    origin = origin_map(ctx.registry.sources, corpus.all_ips())
    res = run_dsem_report(ctx.registry.lookup, corpus,
                          declared_r=dict(SOURCE_RELIABILITY),
                          out_dir=ctx.report_dir, origin=origin)
    if ctx.cfg.json:
        print(json.dumps(res, ensure_ascii=False, indent=1))
    else:
        ff = res["fair_fight"]
        print("DS-EM fair fight (advisory; pi-hat = truth-rate, "
              "theta = corroboration — never accuracy):")
        print(f"market:   {ff['market_t3']}")
        print(f"declared: {ff['declared_t3']}")
        print(f"pi-hat:   {ff['pihat_t3']}  "
              f"(beats declared: {ff['pihat_beats_declared']})")
    return 0
