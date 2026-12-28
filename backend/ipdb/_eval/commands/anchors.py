"""anchors, --anchor_sweep, --anchor_readouts handler(#2144 自 __main__.main 分支原样搬入)。"""
from __future__ import annotations

import json

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from ..__main__ import Ctx


def anchors(ctx: Ctx) -> int:
    # T8（T14 缓议清偿）：anchors 升格报告族写者 —— anchors_report 落
    # model/anchors-<ts>.json（失败也落盘，证据不灭）；stdout/退出码位等价
    from ..anchors import ANCHORS, anchors_report
    fails = anchors_report(ctx.registry.lookup, out_dir=ctx.report_dir)
    if ctx.cfg.json:
        print(json.dumps({"failures": fails}, ensure_ascii=False))
    else:
        for f in fails:
            print(f"ANCHOR FAIL {f['ip']} ({f['expect']}): {f['reason']}")
        total = len(ANCHORS)
        print(f"anchors: {total - len(fails)}/{total} pass")
    return 1 if fails else 0


def anchor_sweep(ctx: Ctx) -> int:
    # ops 轮 ANCHOR-SWEEP 求值面(#182):失败=finding 不持门(rc 恒 0);
    # 判定门腿=--anchors(月轮 return 1),双轨分立(ADR 0008 决策2)。
    # stdout 恰为 sweep JSON(--anchors 纯 JSON 同纪律,无杂行);不落盘
    # (巡检件由管线步落轮目录 08-anchor-sweep.json,本面只出读数)。
    from ..anchors import anchor_sweep
    sweep = anchor_sweep(ctx.registry.lookup)
    if ctx.cfg.json:
        print(json.dumps(sweep, ensure_ascii=False, indent=1))
    else:
        for r in sweep["results"]:
            if not r["ok"]:
                print(f"ANCHOR FINDING {r['ip']} ({r['expect']}): "
                      f"{r['reason']} verdict={r['verdict']} "
                      f"confidence={r['confidence']} "
                      f"accusers={','.join(a['source'] for a in r['accusers']) or '-'}")  # #1258:accusers 项已带归因字段,文本面仍只列源名
        print(f"anchor_sweep: {sweep['n_total'] - sweep['n_fail']}"
              f"/{sweep['n_total']} pass (findings do not gate)")
    return 0


def anchor_readouts(ctx: Ctx) -> int:
    # 锚读数族双读数(#233 交付块3,ADR 0013):只测量不持门——
    # exit 恒 0,读数工件照落;单旗双读数 = 同族同装载面同月轮腿
    # (票块3「两读数+月轮腿」一腿),拆旗无独立运维价值。
    from ..anchor_readouts import run_anchor_readouts
    res = run_anchor_readouts(ctx.registry, out_dir=ctx.report_dir)
    if ctx.cfg.json:
        print(json.dumps(res, ensure_ascii=False, default=str))
    else:
        fp = res["clean_anchor_fp"]
        print(f"anchor-fp: {fp['k']}/{fp['n']} clean anchors accused "
              f"(fp_rate={fp['fp_rate']}, CP95 "
              f"[{fp['cp95']['lo']}, {fp['cp95']['hi']}]; 只测量不持门)")
        sr = res["scanner_recall"]
        if sr["status"] == "ok":
            print(f"scanner-recall: {sr['k_hit']}/{sr['n_probe']} "
                  f"probed members recalled (recall={sr['recall']}, "
                  f"CP95 [{sr['cp95']['lo']}, {sr['cp95']['hi']}], "
                  f"leave-out {sr['leave_out']}, "
                  f"self_echo={sr['n_self_echo']}; 只测量不持门)")
        else:
            print("scanner-recall: scanner_ranges CSV 缺失——"
                  "显式缺层不报 0")
    return 0
