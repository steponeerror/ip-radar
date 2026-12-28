"""sentinel handler(#2144 自 __main__.main 分支原样搬入)。"""
from __future__ import annotations

import json
import sys
from ..cli_config import build_parser

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from ..__main__ import Ctx


def sentinel(ctx: Ctx) -> int:
    from ..__main__ import _json_error, combine_sentinel_results
    # 评估禁用源拒跑(先于探针):禁用态下哨兵 lookup 读不到本源证据,
    # 读数恒假阴性 —— 不出误导读数,直接拒。
    if ctx.cfg.sentinel in ctx.excluded:
        msg = (f"{ctx.cfg.sentinel} is eval-excluded — evaluation is "
               f"permanently disabled for this source "
               f"(spec 2026-11-02 §3)")
        if ctx.cfg.json:
            _json_error("eval_excluded_source", msg,
                        "评估禁用源不进评估面;查询面验证走 #273 验收脚本")
        print(f"拒绝: {msg}", file=sys.stderr)
        return 1
    # 生效性哨兵 CLI(Q18 §3.2; materialize_source.sh 2/3 透传本 rc):
    #   pass=True → rc 0;pass=False → rc 1(探针失配或 fail-closed 通道
    #   NO-MEMBERS/UNKNOWN-CATEGORY/NO-ASSET-AXIS);pass=None(N/A,
    #   geo_asn 标量轴=非目标 spec §9/S13)→ rc 0 + N/A 说明行 ——
    #   N/A≠失败, 物化流程继续进 gate 提示分支;键集口径 coverage_check
    #   由本 CLI 分派(T2 消费面约定), 信息行不改 rc。
    # run_seed 纪律照 T2: --run-seed 显式传则可复现, 缺省 =
    # stable_seed(名派生, 进程无关稳定)——这只对 IP 哨兵分支成立;
    # 键通道(只键源与混合带域名 / 网址 / 哈希的源的查询对象腿)缺省是固定值
    # 20261018。混合带域名 / 网址 / 哈希的源(#1057)显式传 --run-seed 时两腿同用 S,
    # 整次哨兵抽样可复现。哨兵不落报告 → 不钉 env。
    from ..keysets import _source_ips
    from ..sentinel import coverage_check, key_sentinel_probe, sentinel_probe
    src = next((s for s in ctx.registry.sources
                if s.name == ctx.cfg.sentinel), None)
    if src is None:
        if ctx.cfg.json:
            _json_error("source_not_found",
                        f"no source named {ctx.cfg.sentinel!r}",
                        "GET /api/sources 或查 backend/ipdb/_sources/ 确认源名")
        build_parser().error(f"no source named {ctx.cfg.sentinel!r}")
    key_seed = (ctx.cfg.run_seed if ctx.cfg.run_seed is not None else 20261018)
    key_r = None
    if getattr(src, "ip_rows", True) is False:
        # 只键源(#1069 前置,#1071)走键探针:IP 哨兵从原始文件抽 IP 回查,
        # 对这类源恒 not-accused(它根本没有 IP 行),改从 harvest_keys
        # 抽规范键回查 lookup_key(「本源自己以指控判定作证」同判)。
        # rc 契约不变(pass=False → 1,与下方同一出口行);缺省 seed
        # 固定 20261018(探针可复算;--run-seed 显式传则覆盖)。
        r = key_sentinel_probe(src, ctx.registry.lookup_key, seed=key_seed)
        cov = None
    else:
        r = sentinel_probe(src, ctx.registry.lookup, seed=ctx.cfg.run_seed)
        # #1674 T6 PR-B(design §2②): 键集取不到时 coverage 走
        # covered=None(空分母不冒充 0),原因进信息行/json reason 键。
        cov_errs: list[str] = []
        cov = (coverage_check(src, _source_ips(src, errors=cov_errs))
               if r["pass"] is None else None)
        if cov is not None and cov_errs:
            cov["reason"] = "; ".join(cov_errs)
        if getattr(src, "has_keys", False):
            # 混合带域名 / 网址 / 哈希的源(#1057): IP 腿之外再跑查询对象腿 —— 即使
            # IP 腿失败也跑完, 一次性给出全部诊断, 不遮蔽另一条腿。
            # 两腿签名与返回键都不改, 组合在 combine_sentinel_results。
            key_r = key_sentinel_probe(src, ctx.registry.lookup_key,
                                       seed=key_seed)
            r = combine_sentinel_results(r, key_r)
    if ctx.cfg.json:
        out = dict(r)
        out["coverage_check"] = cov
        print(json.dumps(out, ensure_ascii=False, indent=1))
    else:
        ok = "—" if r["ok"] is None else f"{r['ok']}/{r['n']}"
        print(f"sentinel: {r['source']} channel={r['channel']} "
              f"pass={r['pass']} status={r['status']} "
              f"({ok}, seed={r['seed']})")
        if r.get("reason"):
            prefix = "N/A: " if r["pass"] is None else ""
            print(f"  {prefix}{r['reason']}")
        for pr in r["probes"]:
            if pr["expected"] != pr["actual"]:
                member = pr.get("ip") or pr.get("key")   # 键探针成员是规范键
                print(f"  FAIL {member}: expected {pr['expected']}, "
                      f"actual {pr['actual']}")
        if key_r is not None:
            # 混合带域名 / 网址 / 哈希的源(#1057): 查询对象腿摘要 + 未命中条目逐条列出,
            # 绝不静默跳过(本源非指控 / 他源回声都算未命中)。
            print(f"  sentinel-keys: {key_r['source']} "
                  f"channel={key_r['channel']} "
                  f"pass={key_r['pass']} status={key_r['status']} "
                  f"({key_r['ok']}/{key_r['n']}, seed={key_r['seed']})")
            if key_r.get("reason"):
                print(f"    {key_r['reason']}")
            for pr in key_r["probes"]:
                if pr["expected"] != pr["actual"]:
                    print(f"    FAIL {pr['key']}: expected {pr['expected']}, "
                          f"actual {pr['actual']}")
        if cov is not None:
            c = "—" if cov["covered"] is None else f"{cov['covered']:.2%}"
            print(f"  coverage_check(键集口径, 信息行不改 rc): "
                  f"covered={c} (n={cov['n']}, hits={cov['hits']})")
            if cov.get("reason"):
                print(f"    coverage_check: 键集取不到 — {cov['reason']}")
    return 0 if r["pass"] is not False else 1
