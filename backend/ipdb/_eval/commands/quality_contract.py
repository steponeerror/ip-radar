"""quality_contract handler(#2144 自 __main__.main 分支原样搬入)。"""
from __future__ import annotations

import json
import sys

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from ..__main__ import Ctx


def quality_contract(ctx: Ctx) -> int:
    from ..__main__ import _json_error
    # ── --quality-contract 质量要求表 runner(ADR 0021/#349)──────────
    # 纯编排面:腿=subprocess 调旧子命令(行为不改)或包内函数;本命令
    # 不碰 registry/DB(前置于 _real_registry/load_db,--temporal/--truth-v2
    # 同律)。rc 0=报告产出(腿红态在报告内,failures 面留痕,编排面不持
    # 门);rc 2=契约表/参数不合法(fail loud,§5.2 信封同款)。
    from ..contract import ContractError, run_contract
    params: dict[str, str] = {}
    for kv in ctx.cfg.contract_param or []:
        key, eq, val = kv.partition("=")
        if not eq or not key:
            msg = f"bad --contract-param {kv!r}: 期望 K=V"
            if ctx.cfg.json:
                _json_error("bad_contract_param", msg,
                            "例: --contract-param FEED_FILE=/tmp/feed.txt",
                            rc=2)
            print(f"拒绝: {msg}", file=sys.stderr)
            return 2
        params[key] = val
    try:
        report = run_contract(ctx.cfg.contract_path, params=params,
                              out_dir=ctx.report_dir)
    except ContractError as e:
        if ctx.cfg.json:
            _json_error("bad_contract", str(e),
                        "核对契约表: schema quality-contract/1,字段 "
                        "id/dimension/metric/oracle/expectation/verdict/"
                        "track/trigger/provenance", rc=2)
        print(f"拒绝: 契约表不合法: {e}", file=sys.stderr)
        return 2
    if ctx.cfg.json:
        print(json.dumps({"summary": report["summary"],
                          "paths": report.get("paths")},
                         ensure_ascii=False, indent=1))
    else:
        s = report["summary"]
        print(f"quality-contract: {s['n_rows']} 行,读数 {s['n_ok']}"
              f"/无读数 {s['n_no_reading']}/失败 {s['n_failures']};"
              f"gate {s['n_gate_pass']}/{s['n_gate_total']} 过")
        if report.get("paths"):
            print(f"  artifacts: {report['paths']['json']}")
            print(f"             {report['paths']['md']}")
        for f in report["failures"]:
            print(f"  FAILURE [{f['id']}] {f['error']}")
    return 0
