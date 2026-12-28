"""audit handler(#2144 自 __main__.main 分支原样搬入)。"""
from __future__ import annotations

import json
import sys
from pathlib import Path

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from ..__main__ import Ctx


def audit(ctx: Ctx) -> int:
    # T8（T14 缓议清偿）：audit 升格报告族写者 —— audit_report 落
    # model/audit-<ts>.json；stdout/退出码位等价（advisory 不拦）
    # #569 第二张：--keysets-dir 缺省拼装在调用方（月轮脚本执行行
    # 不用改，REPORT_DIR 在月轮里就是报告根）；无快照不报错不回退。
    from ..audit import SKIP_BAD_META, audit_report
    keysets_dir = (Path(ctx.cfg.keysets_dir) if ctx.cfg.keysets_dir
                   else ctx.report_dir / "keysets-full")
    res = audit_report(ctx.report_dir / "model", out_dir=ctx.report_dir,
                       keysets_dir=keysets_dir)
    ks = res["keyset"]
    # #731:rc=2 只对「全部轮被跳过且至少一轮是 schema 类原因」——
    # 典型 = 把 --keysets-dir 指到月报裸单元键集 backend/data/eval/
    # keysets/(meta 可读但没有 schema.version),操作失误要有响;
    # 纯坏 meta 全跳过维持 #569 裁决 rc 0 + 老提示(没证据不是
    # 检查不过)。提示串在 audit.py 的 reason 里拼好,这里只透传,
    # 不重拼(两份同文案 = 抄一份漂移一份)。报告已落盘(证据不灭)。
    # 目录缺 / 本来就没有快照不在此列(首轮常态,走下方「没有快照」
    # 提示,rc 恒 0)。
    if not ks["available"] and any(
            w != SKIP_BAD_META
            for w in ks.get("skipped_reasons", {}).values()):
        print(ks["reason"], file=sys.stderr)
        if ctx.cfg.json:
            print(json.dumps(res, ensure_ascii=False, indent=1))
        return 2
    if ctx.cfg.json:
        print(json.dumps(res, ensure_ascii=False, indent=1))
    else:
        print("lineage audit (advisory):")
        if not ks["available"]:
            # #569:没证据不是检查不过,报告照写、这里只提示
            print("  本轮没有全量键集快照,只有语料对照读数"
                  f"({ks.get('reason', '')})")
        else:
            th = ks["thresholds"]
            print(f"  全量快照: {res['n_rounds_full']} 轮 "
                  f"(run {ks['run_id']};阈值 shared>="
                  f"{th['MIN_SHARED_FULL']}/contain>="
                  f"{th['CONTAIN_FULL']}/flow>={th['FLOW_MIN']}"
                  f"@{th['FLOW_ASYM']}x;耗时 {ks['seconds']}s;"
                  f"峰值内存 {ks['max_rss_mib']}MiB)")
        print(f"  rounds (corpus 对照): {res['corpus']['n_rounds']}")
        for s in res["recommended_derived"]:
            print(f"  {s}: " + "; ".join(
                f"<= {u} (flow {fab}:{fba}, contain {c:.2f})"
                for u, fab, fba, c in res["relations"][s]))
        c3 = res["c3"]
        if c3.get("state") == "insufficient_evidence":
            # #569 裁决⑤:快照不足 3 轮 = 证据不够,不算检查不过
            print(f"  C-3: 证据不够(全量快照 {res['n_rounds_full']} 轮,"
                  f"要 3 轮)")
        elif c3.get("state") == "no-snapshot":
            pass   # 第一行已提示,不再重复打 C-3
        else:
            # 召回可能为 null(声明表空,no-declared-pairs):没
            # 有已声明对就没法算召回,不冒充 0.00
            recall = c3["recall"]
            rs = "n/a(没有已声明对)" if recall is None else f"{recall:.2f}"
            print(f"  C-3: {'PASS' if c3['pass'] else 'CHECK'} "
                  f"(false accusations: {c3['false_accusations']}, "
                  f"known-missing: {c3['missing_known']}, "
                  f"recall: {rs})")
    return 0
