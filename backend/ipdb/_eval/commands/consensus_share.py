"""consensus_share handler(#2144 自 __main__.main 分支原样搬入)。"""
from __future__ import annotations

import json
import sys

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from ..__main__ import Ctx


def consensus_share(ctx: Ctx) -> int:
    # ── --consensus-share 源可靠度试算腿(#544 C)──────────────
    # 只读已落盘 model 历史,不碰 registry/DB —— 前置于 load_db(--temporal
    # 同律)。坏输入族(缺件/过旧/坏 JSON/无 pairs)→ StaleModelInput →
    # 人话 stderr + rc=2;其余非 0 = 崩溃。0 = 读数件落盘(不论 F 码——
    # 撑不住/没增量是读数不是红,观测腿律)。
    from ..consensus_share import (StaleModelInput, consensus_share_report,
                                  write_artifacts)
    try:
        rep = consensus_share_report(ctx.report_dir / "model")
        jpath, mpath = write_artifacts(rep, ctx.report_dir)
    except StaleModelInput as e:
        print(f"consensus-share: {e}", file=sys.stderr)
        return 2
    if ctx.cfg.json:
        print(json.dumps(rep, ensure_ascii=False, indent=1))
        return 0
    c = rep["criteria"]
    rank = c["rank_vs_declared"]
    st = c["stability"][-1] if c["stability"] else None
    v = rep["trial_verdict"]
    print(f"consensus-share: {v['code']} —— {v['message']}")
    print(f"  与声明排序相容: ρ={rank['spearman']:.3f} "
          f"(线 ≥ {rank['threshold']}, n={rank['n']}, "
          f"{'过' if rank['pass'] else '不过'})")
    if st:
        med = st['median_abs_delta']
        print(f"  跨轮稳定: τ-b={st['kendall_tau_b']:.3f}, "
              f"|Δs| 中位={med:.3f}, n={st['n']} "
              f"({'过' if st['pass'] else '不过'})")
    else:
        print("  跨轮稳定: 只有一轮可算,未测")
    s = c["sample"]
    print(f"  样本: 多票章 {s['n_multi_vote']}, 够样本组 "
          f"{s['n_eligible_groups']} "
          f"({'过' if s['pass'] else '不过: ' + ';'.join(s['fail_reasons'])})")
    print(f"  artifacts: {jpath}")
    print(f"             {mpath}")
    return 0
