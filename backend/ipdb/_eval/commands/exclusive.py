"""exclusive handler(#2144 自 __main__.main 分支原样搬入)。"""
from __future__ import annotations

import json
import sys
from ..exclusive import ControlAbort
from pathlib import Path

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from ..__main__ import Ctx


def exclusive(ctx: Ctx) -> int:
    from ..__main__ import _JSON_HINT, _json_error
    # ── --exclusive 排他率探针(2026-10-18 malicious-ip 82.7%/ziyadnz 44.7%
    # 两起翻案 /tmp 探针产品化;协议逐字见 exclusive.py 模块注释)────────
    from ipdb._sources.infra_services import InfraServicesSource
    # 只读装载(audit_same_start.py 判例):投影自愈是写路径,load_db 前置 no-op
    InfraServicesSource._sync_projection = lambda self: None
    from ..exclusive import run as exclusive_run
    ctrl = next((s for s in ctx.registry.sources
                 if s.name == "binarydefense"), None)
    cpath = Path(getattr(ctrl, "_path", "")) if ctrl is not None else None
    if cpath is None or not cpath.is_file():
        msg = ("ABORT: control failed —— binarydefense 原始文件缺失"
               "(数据面未物化或 IP_RADAR_DATA_DIR 错位),不出数字")
        if ctx.cfg.json:
            _json_error("control_failed", msg,
                        "先 materialize_source.sh binarydefense 或核对数据目录", rc=2)
        print(msg, file=sys.stderr)
        return 2
    if ctx.cfg.json:
        try:
            ctx.registry.load_db()
        except Exception as e:
            _json_error("internal", f"load_db failed: {e}", _JSON_HINT)
    else:
        ctx.registry.load_db()
    try:
        res = exclusive_run(ctx.cfg.exclusive, ctx.registry.lookup,
                            seed=ctx.cfg.seed, control_path=cpath,
                            sample_n=ctx.cfg.sample_n)
        # 外部阳性对照(#1357):并列池内对照(binarydefense,自证
        # 循环)之外加一组独立对照;取不到 → 报告写明,不当成 0 条
        # 覆盖。探针主流程不因外部对照失败而挂。
        from .. import external_control as _ext
        _ext.attach_to_result(res, ctx.registry.lookup)
    except ControlAbort as e:
        if ctx.cfg.json:
            _json_error("control_failed", str(e), _JSON_HINT, rc=2)
        print(str(e), file=sys.stderr)
        return 2
    except (ValueError, OSError) as e:
        # abort 族:空 feed 零键(空分母不冒充 0)+ feed 文件缺失/不可读
        # (终审 I-1 2026-10-18,OSError 含 IsADirectoryError,str 自带
        # 路径),§5.2 要信封不裸栈;消息含 feed 路径可有数字
        # (no-digit 约束只及对照闸)
        if ctx.cfg.json:
            _json_error("bad_feed", str(e), _JSON_HINT, rc=2)
        print(str(e), file=sys.stderr)
        return 2
    if ctx.cfg.json:
        print(json.dumps(res, ensure_ascii=False, indent=1))
    else:
        c = res["control"]
        print(f"[control] binarydefense {c['hits']}/{c['n']} 池命中")
        # 口径标注(§1.7,#1886):全量无抽样误差;抽样带 95% 半宽
        manner = ("全量" if res["method"] == "full" else "抽样")
        # #1905 评审 P1-3:[sample] 行的抽样文案与全量一样有断言钉
        # (test_cli_exclusive_sampled_line / _sample_n_zero_full)
        print(f"[sample] feed {res['feed_unique_keys']} uniq → "
              f"{manner} {res['sampled']} (seed={res['seed']}, "
              f"口径={res['method']})")
        rate_txt = f"{res['exclusive_rate']:.1%}"
        if res["method"] != "full":
            rate_txt += f" ± {res['exclusive_rate_margin']:.1%}"
        print(f"[result] 独占(池无任何指控)= {res['exclusive']}/{res['sampled']} "
              f"= {rate_txt}   池已覆盖 = "
              f"{res['covered']}/{res['sampled']}")
        print("[coverers] 覆盖源归因:")
        for s, k in res["coverage_sources"].items():
            print(f"    {s:<24} {k}")
        print(f"[exclusive-sample] {res['exclusive_sample']}")
        for ln in _ext.external_control_text(res):
            print(ln)
    return 0
