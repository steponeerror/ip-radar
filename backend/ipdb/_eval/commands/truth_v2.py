"""truth_v2, --truth_v2_readout handler(#2144 自 __main__.main 分支原样搬入)。"""
from __future__ import annotations

import json
import sys
from ..cli_config import eval_env
from pathlib import Path

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from ..__main__ import Ctx


def truth_v2(ctx: Ctx) -> int:
    from ..__main__ import _json_error
    # ── --truth-v2 真值语料 v2 构建器(ADR 0017/#260 T1)──────────
    # 纯文件面(周快照 CSV + rir 数据面 + scanner csv), 不碰 registry/
    # DB → 前置于 load_db(--temporal 同律);坏输入族(缺件/坏快照/坏
    # 组件拼写)→ §5.2 信封 rc=2(--matrix-scan 先例);全部组件不过闸 =
    # 合法读数(哨兵件), rc 恒 0(ADR 0017 §4: 不足=不装配不 raise)。
    from ..truth_v2 import run_truth_v2
    comps: dict[str, Path] = {}
    for spec in ctx.cfg.truth_v2_component or []:
        name, eq, d = spec.partition("=")
        if not eq or not name or not d:
            msg = (f"bad --truth-v2-component {spec!r}: 期望 NAME=DIR")
            if ctx.cfg.json:
                _json_error("truth_v2_failed", msg,
                            "例: --truth-v2-component smallbox=dev/truth-v2/snapshots",
                            rc=2)
            print(f"拒绝: {msg}", file=sys.stderr)
            return 2
        if name in comps:
            msg = f"duplicate --truth-v2-component {name!r}"
            if ctx.cfg.json:
                _json_error("truth_v2_failed", msg,
                            "每组件只传一次", rc=2)
            print(f"拒绝: {msg}", file=sys.stderr)
            return 2
        comps[name] = Path(d)
    data_dir = ctx.registry_data_dir()
    try:
        res = run_truth_v2(
            comps,
            rir_dir=(Path(ctx.cfg.rir_dir) if ctx.cfg.rir_dir
                     else data_dir / "rir_delegated"),
            scanner_csv=(Path(ctx.cfg.scanner_csv) if ctx.cfg.scanner_csv
                         else data_dir / "scanner_ranges.csv"),
            allowlist=(Path(ctx.cfg.ops_allowlist)
                       if ctx.cfg.ops_allowlist else None),
            out_root=ctx.report_dir_fn() / "truth-v2",   # 产物按 report_dir 约定
            eval_env=eval_env())
    except (ValueError, OSError) as e:
        if ctx.cfg.json:
            _json_error("truth_v2_failed", str(e),
                        "核对快照/rir/scanner 输入路径与文件格式", rc=2)
        print(f"拒绝: {e}", file=sys.stderr)
        return 2
    if ctx.cfg.json:
        print(json.dumps(res, ensure_ascii=False, indent=1))
    else:
        gate = ", ".join(
            f"{n}:{'pass' if st['gate_passed'] else 'FAIL'}"
            f"({st['member_count']})" for n, st in res["components"].items())
        print(f"truth-v2: {res['status']} version={res['version']} "
              f"members={res['member_count']} "
              f"window={res['window']['start']}..{res['window']['end']}")
        print(f"  component-gate(≥1000): {gate}")
        print(f"  out: {res['out_dir'] if 'out_dir' in res else res['asset_dir']}")
    # 构建腿摘要件(monthly_eval.sh 报告族写者, #262 T3 接线):
    # published/哨兵两态恒落 model/truth-v2-build-<ts>.json —— 写者
    # 身份≠门身份, rc 恒 0 语义不变;坏输入族早退(rc=2)不落件 =
    # 族缺员即死把关, 与 anchor-readouts「崩溃即工件缺席」同语义。
    import datetime as _dt
    d = ctx.report_dir_fn() / "model"
    d.mkdir(parents=True, exist_ok=True)
    ts = _dt.datetime.now(_dt.timezone.utc).strftime("%Y%m%d-%H%M%S")
    build_art = d / f"truth-v2-build-{ts}.json"
    build_art.write_text(json.dumps(
        {"kind": "truth_v2_build", "eval_env": eval_env(),
         "generated_utc": _dt.datetime.now(
             _dt.timezone.utc).isoformat(timespec="seconds"),
         **{k: v for k, v in res.items()
            if k in ("status", "version", "member_count", "window",
                     "components")},
         "out": str(res["out_dir"]) if "out_dir" in res
         else str(res["asset_dir"])},
        ensure_ascii=False, indent=1), encoding="utf-8")
    print(f"  artifact: {build_art}")
    return 0


def truth_v2_readout(ctx: Ctx) -> int:
    # v2 读数腿(#261 T2 + #262 T3): 只观测不持门 —— 无阈值、不进
    # 回归族、缺件/哨兵态 rc 恒 0(观测腿律)。一腿三工件(anchor-
    # readouts 一腿双工件先例): ①附录读数 model/truth-v2-readout-
    # <ts>.json(run_readout 读最新件嵌月报附录节, northstar 读 anchors
    # 工件同律: 件先于月报落盘);②并排对照 model/truth-v2-parallel-
    # <ts>.json(同轮 Hornet/v2 双卷实算 + 33 锚回归单跑共用);③换卷
    # 触发判定 model/truth-v2-swap-<ts>.json(输入=逐轮锚回归工件,
    # 判定不触发任何自动动作, 人裁执行)。构建/读数两腿已入
    # monthly_eval.sh LEG_ORDER(2026-11-01 #262 T3 接线, 腿序注释
    # 见彼处)。坏出版件照炸 = 操作失败族(不装假零, sinkhole_probe
    # 同款立场)。
    from ..truth_v2_readout import run_truth_v2_readout
    from ..truth_v2_parallel import run_truth_v2_parallel, run_truth_v2_swap
    # report_dir() call-time 解析(REPORT_DIR 常量 import 期冻结,
    # 测试 monkeypatch env 后常量不会跟着变 —— truth-v2 构建器 handler
    # 同律)
    rd = ctx.report_dir_fn()
    res = run_truth_v2_readout(ctx.registry, out_dir=rd)
    par = run_truth_v2_parallel(
        ctx.registry, out_dir=rd,
        assets_root=(Path(ctx.cfg.assets_dir) if ctx.cfg.assets_dir
                     else None))
    swap = run_truth_v2_swap(
        rd / "model", out_dir=rd,
        assets_root=(Path(ctx.cfg.assets_dir) if ctx.cfg.assets_dir
                     else None))
    if ctx.cfg.json:
        print(json.dumps({"readout": res, "parallel": par, "swap": swap},
                         ensure_ascii=False, indent=1))
    else:
        r = res.get("readout") or {}
        if res["status"] == "published":
            th = r["theta_hat_pool"]
            th_s = (f"{th['value']:.4f}" if th["value"] is not None
                    else "N/A")
            print(f"truth-v2-readout: {res['status']} "
                  f"version={res['corpus']['version']} "
                  f"members={res['corpus']['member_count']} "
                  f"hits={r['hits']}/{res['corpus']['member_count']} "
                  f"θ̂试算={th_s} 独证={len(r['unique_accusations'])} "
                  f"全池无指控={len(r['blind_spots'])}(只观测不持门)")
        else:
            print(f"truth-v2-readout: {res['status']} → "
                  f"附录 N/A(只观测不持门)")
        print(f"  artifact: {res.get('artifact')}")
        a = par["anchors"]
        print(f"truth-v2-parallel: hornet={par['hornet']['status']} "
              f"v2={par['v2']['status']} 锚回归="
              f"{a['n_total'] - a['n_fail']}/{a['n_total']}"
              f"(引擎判定门同轮单跑两卷共用;对照只观测不持门)")
        print(f"  artifact: {par.get('artifact')}")
        print(f"truth-v2-swap: 触发条件"
              f"{'满足' if swap['trigger_met'] else '不满足'}"
              f"({swap['rounds_seen']} 轮锚回归在案;人裁执行, "
              f"判定不触发自动动作)")
        print(f"  artifact: {swap.get('artifact')}")
    return 0
