#!/usr/bin/env python3
"""measure_codelake_popular.py — codelake 排除线读数量数(#1511 T5,#1501)。

设计稿 docs/reports/2026-12-20-1511-popular-domain-negative-list/design.md
§4「对在途 PR 的影响」要求 T5 把量数部分收进仓里复跑;评审
review-1501-r2 P1-B 撤回的「Tranco 前 100 万 0 个」读数由此脚本重做
(口径 = 按「主域名」,不再是整串比)。脚本直接 import 生产模块
(``ipdb._sources._shared_infra`` / ``_popular_hosts`` / ``_keys`` /
``_psl``),判定函数与载入路径同源,读数可复算。

放 scripts/(而非 dev/):dev/ 不入仓(gitignore 兜底),而本脚本是
review-1501 P1-B 销项的「脚本与口径入仓」要求,须随 PR 可评审、可复跑。

三组读数(任务书 brief-1501-t5 第 3 条):
1. 四道排除线(共享表 → 热门域 → 保留域/无 TLD → 归一拒收)逐桶分账 +
   接受行按主域名对 Tranco 前 100 万的残余命中(验收 = 归零,未归零则
   逐条列出未拒原因);
2. 同域异写配对数:接受行里同一主域名下 ≥2 个不同写法主机的主域名个数
   与样例(review-1501 P1-A 的「api.hyperbolic.xyz 排、hyperbolic.xyz
   收」类不一致,统一后应消失);
3. 另量(review-1526 P2-2):统一后缀口径比 codelake 原整串比「新排」
   的行数——新口径 ``shared_infra_reason`` 拒、旧整串比(等于表项,
   不带后缀比)不拒的行数与样例。

用法(仓根):
    python3 scripts/measure_codelake_popular.py [--feed PATH] [--json PATH]
缺省 feed = .eval-gate-mirror/codelake.txt(评估镜像的当日样本)。
"""
from __future__ import annotations

import argparse
import sys
from collections import Counter, defaultdict
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "backend"))

from ipdb._keys import normalize_domain  # noqa: E402
from ipdb._psl import registrable_domain  # noqa: E402
from ipdb._sources._popular_hosts import (  # noqa: E402
    popular_host_reason,
    popular_hosts_enabled,
    tranco_snapshot,
)
from ipdb._sources._shared_infra import (  # noqa: E402
    SHARED_INFRA_SUFFIXES,
    SHARED_SERVICE_HOSTS,
    no_tld_reason,
    reserved_domain_reason,
    shared_infra_reason,
)

_DATE_RE = __import__("re").compile(r"^\d{4}-\d{2}-\d{2}$")


def old_exact_only_reason(host: str) -> str | None:
    """review-1526 P2-2 的对照面:codelake 原整串比 = 等于表项才拒,
    不带后缀比(后缀表整串命中也只比整串)。"""
    h = host.strip().lower().rstrip(".")
    if not h:
        return None
    if h in SHARED_SERVICE_HOSTS:
        return f"shared-service:{h}"
    if h in SHARED_INFRA_SUFFIXES:
        return f"shared-infrastructure:{h}"
    return None


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--feed", type=Path,
                    default=REPO / ".eval-gate-mirror" / "codelake.txt")
    ap.add_argument("--json", type=Path, default=None,
                    help="同时把读数写成 JSON(供 PR 正文引用)")
    args = ap.parse_args()

    tranco, tranco_ver = tranco_snapshot()
    reasons: Counter[str] = Counter()
    rows = accepted = 0
    accepted_hosts: list[str] = []
    widened: list[tuple[str, str]] = []   # (host, new reason) 新口径多拒的行
    for line in args.feed.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        row = line.split("\t")
        rows += 1
        if len(row) != 4 or normalize_domain(row[0]) is None:
            reasons["shape-or-normalize"] += 1
            continue
        host = row[0]
        skip = shared_infra_reason(host)
        if skip is None:
            skip = popular_host_reason(host)
        if skip is None:
            skip = reserved_domain_reason(host)
        if skip is not None:
            reasons[skip] += 1
            old = old_exact_only_reason(host)
            if old is None and skip.startswith("shared-"):
                widened.append((host, skip))
            continue
        domain = normalize_domain(host)
        if domain is None:
            reasons["domain-rejected"] += 1
            continue
        skip = no_tld_reason(domain)
        if skip is not None:
            reasons[skip] += 1
            continue
        accepted += 1
        accepted_hosts.append(domain)

    # 读数 1b:接受行的主域名残余命中(验收 = 0)
    residual = []
    by_reg: dict[str, set[str]] = defaultdict(set)
    for h in accepted_hosts:
        by_reg[h].add(h)
        reg = registrable_domain(h)
        if reg is not None and reg.domain in tranco:
            residual.append(h)
    # 读数 2:同域异写(同一主域名下 ≥2 个不同写法)
    multi = {reg: sorted(v) for reg, v in by_reg.items() if len(v) >= 2}
    # 候选租户平台(设计稿 §6 第 7 条:同一主域名下 ≥20 个不同子域主机,
    # 计数报出来人工补表——量数面报告,不自动认定)
    candidates = {reg: len(v) for reg, v in by_reg.items() if len(v) >= 20}

    print(f"feed={args.feed} rows={rows} accepted={accepted} "
          f"rejected={rows - accepted}")
    print(f"tranco={tranco_ver or 'none'} enabled={popular_hosts_enabled()} "
          f"list_size={len(tranco)}")
    print("rejection breakdown:")
    for k, v in sorted(reasons.items(), key=lambda kv: -kv[1]):
        print(f"  {k}={v}")
    print(f"readings-1 residual popular-domain hits on accepted rows: "
          f"{len(residual)}")
    for h in residual[:20]:
        print(f"  residual: {h}")
    print(f"readings-2 same-registrable multi-spelling groups: {len(multi)}")
    for reg, hosts in sorted(multi.items())[:20]:
        print(f"  {reg}: {', '.join(hosts[:6])}"
              + (" …" if len(hosts) > 6 else ""))
    print(f"readings-3 widened-by-suffix-semantics rows: {len(widened)}")
    for h, why in widened[:20]:
        print(f"  {h} -> {why}")
    print(f"tenant-platform candidates (>=20 distinct subdomain hosts): "
          f"{candidates or 'none'}")

    if args.json:
        import json
        args.json.write_text(json.dumps({
            "feed": str(args.feed), "rows": rows, "accepted": accepted,
            "rejected": rows - accepted, "reasons": dict(reasons),
            "tranco_version": tranco_ver, "tranco_size": len(tranco),
            "residual_popular_hits": residual,
            "multi_spelling_groups": multi,
            "widened_rows": widened,
            "tenant_candidates": candidates,
        }, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
