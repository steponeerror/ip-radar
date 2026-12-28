"""gate, --canary handler(#2144 自 __main__.main 分支原样搬入)。"""
from __future__ import annotations

import os
import sys
from contextlib import contextmanager
import json
from pathlib import Path

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from ..__main__ import Ctx


def gate(ctx: Ctx) -> int:
    from ..__main__ import gate_mirror_dir, gate_prod_host
    # ── T9 gate 族子命令(spec §3.1/§3.2; 镜像前置 S7)────────────
    # 接入关 CLI: ensure_gate_mirror(S7: 跑前镜像对齐, 失配拒跑
    # fail-closed)→ 测量对齐校验(终审 Issue-1: registry 数据目录与镜像
    # epoch 逐源比对, 失配拒跑 —— 镜像对齐了、测的却是本地 dev 数据
    # = S7 虚假保证)→ run_gate(双口径+triggers 节已在报告内, T4/T6)→
    # 报告路径回显。退出码契约: 镜像失配(gate_mirror_misaligned)/同步
    # 失败(gate_mirror_sync_failed, rsync/ssh 族)/测量数据目录漂移
    # (measurement_misaligned)/候选文件名不被 preserve 覆盖
    # (gate_candidate_filename_uncovered, filename≠name 老源, r2 P1)
    # → rc=3(与通用 rc=1 区分 —— 运维一眼认「对齐未过, gate 根本没跑」);
    # env 错位/未知源 → rc=1;其余内部异常
    # 不吞(裸栈可查, 证据链完整)。
    from ..gate import run_gate
    from ..gate_mirror import (GateMirrorMisalignedError,
                              check_measurement_alignment,
                              ensure_gate_mirror)
    from ..gate import GateKeysetUnavailable
    # 评估禁用源拒跑(先于镜像前置,便宜失败):gate 会对候选做
    # 双口径评估且消融 finally 会 re-enable —— 恒禁用红线不允许。
    if ctx.cfg.gate in ctx.excluded:
        return _gate_cli_fail(
            1, "eval_excluded_source",
            f"{ctx.cfg.gate} is eval-excluded — 恒禁用源不走接入关评估",
            "评估禁用源不进 θ/消融/verdict(spec 2026-11-02 §3)",
            ctx.cfg.json)
    try:
        with _gate_env():
            # review-loop r2 P1: preserve(--exclude=<name> / <name>.*)
            # 只覆盖 filename==<name> 或 <name>.* house style 源; 老源
            # 文件名≠源名(如 spamhaus → spamhaus_drop.txt)时 exclude 不
            # 匹配 → 前置 sync 会静默回滚镜像内候选再比对(r1 P0 同款
            # 签名), gate 变成拿生产数据当候选全绿 —— fail-closed 先于
            # 任何 rsync 拒跑; 未知源不走此口(维持 run_gate 既有出口)。
            cand = next((s for s in ctx.registry.sources
                         if s.name == ctx.cfg.gate), None)
            if cand is not None:
                fname = Path(getattr(cand, "_path", "")).name
                if fname != ctx.cfg.gate and not fname.startswith(
                        f"{ctx.cfg.gate}."):
                    return _gate_cli_fail(
                        3, "gate_candidate_filename_uncovered",
                        f"S7 fail-closed: gate 拒跑 —— 候选 {ctx.cfg.gate} "
                        f"raw 文件名 {fname!r} 不被 gate preserve 覆盖"
                        "(仅支持 filename==<name> 或 <name>.* house "
                        "style 源)",
                        "老命名源不支持镜像流, 人工接入裁决(扩展 "
                        "preserve 语义属 scope 决策)", ctx.cfg.json)
            try:
                # 镜像参数从 env/常量读(见 gate_prod_host/gate_mirror_dir
                # 出处注释; 不发明新配置面)。preserve=候选 → sync
                # --exclude 豁免候选文件, 物化产物跨 sync 存活(r1 P0:
                # 否则前置 sync 会删掉镜像内刚物化的候选)。
                mirror = ensure_gate_mirror(gate_prod_host(),
                                            gate_mirror_dir(),
                                            preserve=ctx.cfg.gate)
            except GateMirrorMisalignedError as e:
                return _gate_cli_fail(3, "gate_mirror_misaligned",
                               f"S7 fail-closed: gate 拒跑 —— {e}",
                               "重跑本命令重试 rsync, 或人工比对生产/镜像 .ptr",
                               ctx.cfg.json)
            except RuntimeError as e:
                # rsync/ssh 失败族与 epoch 失配拆信封码(同名会误导排障;
                # rc 同为 3, review-loop r1 P2)
                return _gate_cli_fail(3, "gate_mirror_sync_failed",
                               f"S7 fail-closed: gate 拒跑 —— {e}",
                               "检查 ssh/rsync 可达性后重跑本命令(网络/主机)",
                               ctx.cfg.json)
            # S7 测量对齐(终审 Issue-1): registry 数据目录漂移(未设
            # IP_RADAR_DATA_DIR → 缺省读本地 dev backend/data)时 S7 对
            # 测量真值零约束 → fail-closed 拒跑; candidate 自身豁免
            # (check_measurement_alignment 口径, 其新 ptr 只在物化侧)。
            m_align = check_measurement_alignment(
                ctx.registry_data_dir(), mirror["mirror_epochs"], ctx.cfg.gate)
            if not m_align["aligned"]:
                return _gate_cli_fail(3, "measurement_misaligned",
                               f"S7 fail-closed: 测量数据目录与镜像 epoch "
                               f"不对齐 —— {m_align['detail']}",
                               f"设 IP_RADAR_DATA_DIR={gate_mirror_dir()} "
                               "或先物化进镜像工作副本",
                               ctx.cfg.json)
            res = run_gate(ctx.cfg.gate, ctx.registry, ctx.report_dir_fn(),
                           run_seed=ctx.cfg.run_seed,
                           assets_dir=ctx.cfg.assets_dir)
    except ValueError as e:
        return _gate_cli_fail(1, "bad_request", str(e),
                       "gate 族命令须 IP_RADAR_EVAL_ENV=gate 或未设(S37); "
                       "源名查 GET /api/sources", ctx.cfg.json)
    except GateKeysetUnavailable as e:
        # review-1758 P2-1:键集拒跑走既有 gate 拒跑约定 —— rc=3 +
        # --json 信封(与镜像失配族同档;裸 SystemExit(2) 已废)。
        return _gate_cli_fail(3, "gate_keyset_unavailable",
                       f"S7 fail-closed: gate 拒跑 —— {e}",
                       "候选原始件缺失/不可读:重物化进镜像后重跑",
                       ctx.cfg.json)
    if ctx.cfg.json:
        print(json.dumps(res, ensure_ascii=False, indent=1, default=str))
    else:
        n_rev = len(res["triggers"]["mandatory_review"])
        print(f"gate: {ctx.cfg.gate} "
              f"verdict={res['candidate_stratum']['verdict']['state']} "
              f"(强制人裁旗标 {n_rev} 条, 详见报告)")
        print(f"  report: {res['report']['md']}")
    return 0


def canary(ctx: Ctx) -> int:
    # 季度 canary CLI(S10): run_canary → 报告;all_match=False →
    # rc=1(腐化告警须可见)但报告照写(run_canary 恒落盘, 证据不灭)。
    from ..canary import run_canary
    try:
        with _gate_env():
            res = run_canary(ctx.registry, ctx.report_dir_fn())
    except ValueError as e:
        return _gate_cli_fail(1, "bad_request", str(e),
                       "canary 须 IP_RADAR_EVAL_ENV=gate 或未设(S37)",
                       ctx.cfg.json)
    if ctx.cfg.json:
        print(json.dumps(res, ensure_ascii=False, indent=1))
    else:
        ok = sum(1 for c in res["cases"] if c["matched"])
        print(f"canary: all_match={res['all_match']} "
              f"({ok}/{len(res['cases'])} 判例复现)")
        for a in res["alarms"]:
            print(f"  {a}")
        print(f"  report: {res['report']['md']}")
    return 0 if res["all_match"] else 1


@contextmanager
def _gate_env():
    """--gate/--canary CLI 的 env 钉(S37;run_gate/run_canary 内嵌 pin 的
    CLI 前置同款, T4/T7 pin 先例):CLI 先钉 gate 使 call-time report_dir()
    解析进 base/gate —— 否则未设 env 时报告落 dev 目录却带 gate 标签(S37
    跨 env 混读)。显式 monthly/dev → fail-loud 拒跑(内嵌 pin 同语义);
    退出还原。"""
    prev = os.environ.get("IP_RADAR_EVAL_ENV")
    if prev not in (None, "gate"):
        raise ValueError(f"IP_RADAR_EVAL_ENV={prev!r}: gate 族命令必须跑在 "
                         "env 'gate' (S37 fail-loud)")
    if prev is None:
        os.environ["IP_RADAR_EVAL_ENV"] = "gate"
    try:
        yield
    finally:
        if prev is None:
            del os.environ["IP_RADAR_EVAL_ENV"]


def _gate_cli_fail(rc: int, code: str, message: str, hint: str,
                   as_json: bool) -> int:
    """gate 族子命令失败出口:--json → stdout JSON 信封(§5.2);否则 stderr
    清洁行 + 退出码(退出码契约见各 handler 注释, 不裸栈)。"""
    from ..__main__ import _json_error
    if as_json:
        _json_error(code, message, hint, rc=rc)
    print(f"拒绝: {message}\n  ({hint})", file=sys.stderr)
    return rc
