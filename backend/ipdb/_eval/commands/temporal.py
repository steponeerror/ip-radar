"""temporal handler(#2144 自 __main__.main 分支原样搬入)。"""
from __future__ import annotations

import json

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from ..__main__ import Ctx


def temporal(ctx: Ctx) -> int:
    from ..temporal import temporal_report
    rep = temporal_report(ctx.report_dir / "model", out_dir=ctx.report_dir)
    if rep["n_rounds"] < 2:
        if ctx.cfg.json:
            print(json.dumps({"error": {"code": "insufficient_rounds",
                  "message": "insufficient rounds (need >= 2)",
                  "hint": "每月 --model 落盘后轮次自然累积"}}, ensure_ascii=False))
        else:
            print("insufficient rounds")
        return 2
    if ctx.cfg.json:
        print(json.dumps(rep, ensure_ascii=False, indent=1))
        return 0
    print(f"temporal λ_s: {rep['n_rounds']} rounds, "
          f"{len(rep['windows'])} windows")
    for w in rep["windows"]:
        skip = f"  skipped: {', '.join(w['skipped'])}" if w["skipped"] else ""
        print(f"  window {w['from']} -> {w['to']}{skip}")
        rows = sorted(w["per_source"].items(),
                      key=lambda kv: (-(kv[1]["lam"] if kv[1]["lam"] is not None
                                        else -1.0), kv[0]))
        for s, st in rows:
            lam = f"{st['lam']:.3f}" if st["lam"] is not None else "—"
            ci = (f"[{st['ci_lo']:.3f}, {st['ci_hi']:.3f}]"
                  if st["ci_lo"] is not None else "—")
            print(f"    {s:<20} n={st['n_uniq']:<5} k={st['n_conf']:<4} "
                  f"λ={lam} {ci}")
    pre = rep["preregistration"]
    fmt = lambda v: f"{v:.3f}" if v is not None else "—"
    print(f"  preregistration: above λ={fmt(pre['above']['lam'])} "
          f"vs below λ={fmt(pre['below']['lam'])}, "
          f"Fisher p={pre['fisher_p']:.4f}, direction={pre['direction']}")
    print(f"  report: {rep.get('report_path')}")
    return 0
