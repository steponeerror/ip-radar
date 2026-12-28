"""positive_recall handler(#2144 自 __main__.main 分支原样搬入)。"""
from __future__ import annotations

import json
from pathlib import Path

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from ..__main__ import Ctx


def positive_recall(ctx: Ctx) -> int:
    # 阳性锚召回腿(#350): 只测量不持门 —— 无阈值、不进回归族、
    # 月轮 rc 不受它影响(score 轨;观测腿律, truth-v2-readout 同形)。
    # 工件恒落 model/positive-recall-<ts>.json(run_readout 读最新
    # 件嵌月报「召回(阳性锚)」节, 件先于月报落盘同律);清单坏件
    # 照炸 = 操作失败族(不装假零)。quality-contract 的
    # recall-positive-anchors 行(subprocess oracle)是本腿的月轮
    # 唯一载体——LEG_ORDER 里 quality-contract 先于 readout。
    from ..positive_recall import run_positive_recall
    # report_dir() call-time 解析(truth-v2-readout 同律;REPORT_DIR
    # 常量 import 期冻结, 测试 monkeypatch env 后常量不跟);DB 装载
    # 由 __main__._prepare 按 needs_db 前置(--json 前置失败也走信封)
    rd = ctx.report_dir_fn()
    res = run_positive_recall(
        ctx.registry, out_dir=rd,
        rir_dir=(Path(ctx.cfg.rir_dir) if ctx.cfg.rir_dir else None))
    if ctx.cfg.json:
        print(json.dumps(res, ensure_ascii=False, indent=1))
    else:
        cp = res["cp95"]
        rate_s = ("N/A" if res["rate"] is None
                  else f"{res['rate'] * 100:.1f}%")
        # n_measured=0(全部锚被 rir 闸过滤)→ clopper_pearson 返回
        # (None, None),CP95 无读数显形 N/A(渲染面 positive_recall
        # .py 同态同律,评审必改 1)
        cp_s = ("N/A" if res["n_measured"] == 0
                else f"[{cp['lo']:.4f}, {cp['hi']:.4f}]")
        print(f"positive-recall: 清单 v{res['anchors']['version']}"
              f"({res['anchors']['status']}) 命中 {res['hits']}/"
              f"{res['n_measured']}(测;清单 {res['n_total']}), "
              f"rate={rate_s} "
              f"CP95 {cp_s} "
              f"漏报 {len(res['missed'])} "
              f"rir过滤 {res['rir']['n_filtered']}(只测量不持门)")
        print(f"  artifact: {res.get('artifact')}")
    return 0
