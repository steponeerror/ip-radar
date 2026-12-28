"""matrix_scan handler(#2144 自 __main__.main 分支原样搬入)。"""
from __future__ import annotations

import json
import sys
from pathlib import Path

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from ..__main__ import Ctx


def matrix_scan(ctx: Ctx) -> int:
    from ..__main__ import _ASSETS_ROOT_DEFAULT, _json_error
    # ── 矩阵现状扫描(Task 2, ADR 0003)──────────────────────
    # --assets-dir 缺省同 run_readout(四层资产根, 跨 env 共享);只读
    # (lookup + 资产 + matrix.json)stdout 报告不落盘(stix 黑盒最小面
    # 同纪律);退出码 0/1/2 = 干净/有 pending/有 violation 或坏输入
    # 信封(--exclusive 先例, violation 优先);四层全 NO-LAYER 空扫 =
    # 退 3(#1497, violation 0 不是读数), 显式 --allow-empty 放行回
    # 三桶契约。不写文件 → 无目录隔离面, eval_env 只进报告头
    # (call-time fail-loud 同族)。
    from ..matrix_scan import render_md, run_matrix_scan
    assets_root = (Path(ctx.cfg.assets_dir) if ctx.cfg.assets_dir
                   else _ASSETS_ROOT_DEFAULT)
    try:
        res = run_matrix_scan(ctx.registry.lookup, assets_root, seed=ctx.cfg.seed,
                              allow_empty=ctx.cfg.allow_empty)
    except (ValueError, OSError) as e:
        # 坏输入族:matrix.json 缺失/坏 JSON(load_matrix →
        # FileNotFoundError/JSONDecodeError)+ 层资产损坏 → §5.2 要
        # 信封不裸栈(--exclusive 先例, 终审 M-1)。rc 2 与 violation
        # 同码但信封可辨成因;pending=1 语义保持无歧义。
        if ctx.cfg.json:
            _json_error("matrix_scan_failed", str(e),
                        "核对 --assets-dir 与 matrix.json 存在/合法",
                        rc=2)
        print(str(e), file=sys.stderr)
        return 2
    if ctx.cfg.json:
        print(json.dumps(res, ensure_ascii=False, indent=1, default=str))
    else:
        print(render_md(res))
    return res["exit_code"]
