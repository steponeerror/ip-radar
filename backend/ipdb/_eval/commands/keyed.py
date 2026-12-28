"""keyed_scorecard, --keyed_ablation, --keyed_overlap, --keyed_verdict_readout, --keyed_verdict_worklist handler(#2144 自 __main__.main 分支原样搬入)。"""
from __future__ import annotations

import json
import sys

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from ..__main__ import Ctx


def keyed_scorecard(ctx: Ctx) -> int:
    from ..__main__ import _NO_KEY_STORE_HINT, _json_error
    # ── --keyed-overlap / --keyed-scorecard(#1012 E0/E1)──────────
    # 只读证据索引,不调 load_db():重合与独占只读键集就能算(设计稿
    # §3.2),不跑融合;也不在 --exclusive 里分支——#1012 验收要 IP
    # 输出与改前逐字相同,--exclusive 的代码路径不多一个分支最容易证明。
    import ipdb._registry as _regmod
    from .. import keyed_evidence as _ke
    # 只引模块取属性:在 main() 里 from-import ControlAbort 会把该名
    # 变成本函数局部变量,把前面 --exclusive 分支的 except ControlAbort
    # 打成 UnboundLocalError(exclusive.py 同名异常两处共用)。
    try:
        res = _ke.run_scorecard(_regmod, asof=ctx.cfg.asof)
    except _ke.NoKeyStore as e:
        if ctx.cfg.json:
            _json_error("no_key_store", str(e), _NO_KEY_STORE_HINT, rc=2)
        print(str(e), file=sys.stderr)
        return 2
    if ctx.cfg.json:
        print(json.dumps(res, ensure_ascii=False, indent=1))
    else:
        print(_ke.scorecard_text(res))
    return 0


def keyed_ablation(ctx: Ctx) -> int:
    from ..__main__ import _NO_KEY_STORE_HINT, _json_error
    # ── --keyed-ablation(#1401 E2)─────────────────────────
    # 比 --keyed-scorecard 重:要调 lookup_key_with_input 跑融合(设计
    # 稿 §1.3;source.query_key 直接读证据索引,本分支不调 load_db()),
    # 但只报数不设线,同样不写文件。--asof 同记分卡:时钟锚,同数据
    # 同 asof 两遍逐字节相同。registry 参数传模块本身(#1421 评审 P1-2:
    # _real_registry 的 namespace 只剥了 eval_excluded、没剥用户禁用
    # 源,禁掉的带域名 / 网址 / 哈希的源会混进池并被消融的 finally 强制复开;与相邻
    # --keyed-scorecard / --keyed-overlap 同款传 _regmod)。
    import time as _time

    import ipdb._registry as _regmod
    from .. import keyed_ablation as _ka
    try:
        _now = int(ctx.cfg.asof) if ctx.cfg.asof is not None else int(_time.time())
        res = _ka.run_keyed_ablation(
            # P3-3(#1421 复审):传已算好的 _now 而非 cfg.asof,
            # 省略 --asof 时产物 asof 也等于查询实际用的锚,
            # 不再在 _collect 之后第二次取钟。带 --asof 行为不变。
            _regmod, asof=_now,
            lookup_key_with_input=lambda key, _n=_now:
                _regmod.lookup_key_with_input(
                    key, asof=_n, enforce_key_types=False)[0],
            toggle=lambda name, enabled:
                _ka.in_memory_toggle(_regmod, name, enabled))
    except _ka.NoKeyStore as e:
        if ctx.cfg.json:
            _json_error("no_key_store", str(e), _NO_KEY_STORE_HINT, rc=2)
        print(str(e), file=sys.stderr)
        return 2
    if ctx.cfg.json:
        print(json.dumps(res, ensure_ascii=False, indent=1))
    else:
        print(json.dumps(res["caveats"], ensure_ascii=False, indent=1))
        for c in res["candidates"]:
            print(f"[{c['source']}]")
            for kind, r in c["kinds"].items():
                share = r["accusation_lost_share"]
                share_s = "null" if share is None else f"{share:.1%}"
                print(
                    f"  {kind:<7} keys={r['n_keys']:<5} pairs={r['n_pairs']:<5} "
                    f"lost={r['accusation_lost']} ({share_s})  "
                    f"only={r['only_key_named']}  gain={r['corroboration_gain']}  "
                    f"own={r['own_pairs']} "
                    f"corr_open={r['own_pairs_corroborated_open']} "
                    f"corr_off={r['own_pairs_corroborated_off']}")
    return 0


def keyed_overlap(ctx: Ctx) -> int:
    from ..__main__ import _JSON_HINT, _json_error
    import ipdb._registry as _regmod
    from .. import keyed_evidence as _ke
    try:
        res = _ke.run_overlap_probe(_regmod, ctx.cfg.keyed_overlap,
                                    seed=ctx.cfg.seed,
                                    # #1539:缺省排除候选自身,
                                    # --include-self 保留旧行为;
                                    # --self-source 显式点名(评审 P1-1)
                                    exclude_self=not ctx.cfg.include_self,
                                    self_sources=ctx.cfg.self_source)
    except _ke.ControlAbort as e:
        if ctx.cfg.json:
            _json_error("control_failed", str(e), _JSON_HINT, rc=2)
        print(str(e), file=sys.stderr)
        return 2
    except (ValueError, OSError) as e:
        # abort 族:零候选键(空分母不冒充 0)+ feed 文件缺失/不可读
        if ctx.cfg.json:
            _json_error("bad_feed", str(e), _JSON_HINT, rc=2)
        print(str(e), file=sys.stderr)
        return 2
    if ctx.cfg.json:
        print(json.dumps(res, ensure_ascii=False, indent=1))
    else:
        print(_ke.overlap_text(res))
    return 0


def keyed_verdict_readout(ctx: Ctx) -> int:
    from ..__main__ import _READONLY_HINT, _json_error
    # ── --keyed-verdict-readout(#1030 E4a / #1403)──────────
    # 只读裁决文件(key_verdicts.jsonl,路径已定;首批行——E0 试运行批 10 条——已由 #1423 入仓),
    # 不碰证据索引、不跑融合、不抓任何链接 → 前置于 load_db(--keyed-scorecard 同律)。
    from .. import key_verdicts as _kv
    try:
        res = _kv.readout(ctx.cfg.keyed_verdict_file or _kv.VERDICTS_FILE)
    except (OSError, ValueError) as e:
        # 裁决文件损坏 / 是目录等:--json 下不许裸栈(--keyed-scorecard 同律,评审 P3-6)
        if ctx.cfg.json:
            _json_error("bad_verdict_file", str(e), _READONLY_HINT, rc=2)
        print(str(e), file=sys.stderr)
        return 2
    if ctx.cfg.json:
        print(json.dumps(res, ensure_ascii=False, indent=1))
    else:
        print(_kv.readout_text(res))
    return 0


def keyed_verdict_worklist(ctx: Ctx) -> int:
    from ..__main__ import _READONLY_HINT, _json_error
    # ── --keyed-verdict-worklist(#1404 E4b)──────────────────────
    # 只读证据索引与原始文件,不调 load_db()(与 --keyed-scorecard 同缝);
    # 零网络调用 —— 系统永远不抓链接,出处页由核对人自己打开(Q18/任务书)。
    import ipdb._registry as _regmod
    from .. import key_verdict_worklist as _kvw
    try:
        res = _kvw.run(ctx.cfg.batch, registry=_regmod, out_dir=ctx.cfg.out,
                       order=ctx.cfg.order)
    except (_kvw.NoKeyStore, ValueError) as e:
        if ctx.cfg.json:
            _json_error("bad_worklist_request", str(e), _READONLY_HINT, rc=2)
        print(str(e), file=sys.stderr)
        return 2
    if ctx.cfg.json:
        print(json.dumps(res, ensure_ascii=False, indent=1))
    else:
        print(_kvw.worklist_text(res))
    return 0
