#!/usr/bin/env python3
"""measure_codelake_popular.py — codelake 排除线读数量数(#1511 T5,#1501)。

设计稿 docs/reports/2026-12-20-1511-popular-domain-negative-list/design.md
§4「对在途 PR 的影响」要求 T5 把量数部分收进仓里复跑;评审
review-1501-t5 P1-1/P1-2 订正的两组读数(同域异写、后缀口径新拒)由
本版脚本重做。脚本直接 import 生产模块(``ipdb._sources._shared_infra``
/ ``_popular_hosts`` / ``_keys`` / ``_psl`` / ``codelake``),判定函数
与载入路径同源,读数可复算;另走一步生产路径对拍:样本喂给临时目录里
实例化的 ``CodelakeSource.harvest_keys()``,键数必须与脚本 accepted
一致(review-1501-t5 P2-1)。

放 scripts/(而非 dev/):dev/ 不入仓(gitignore 兜底),而本脚本是
review-1501 P1-B 销项的「脚本与口径入仓」要求,须随 PR 可评审、可复跑。

三组读数:
1. 四道排除线逐桶分账 + 接受行按「主域名」对 Tranco 前 100 万的残余
   命中(验收 = 归零,未归零则逐条列出未拒原因);
2. 同域异写(reviewer-1501-t5 P1-1 订正口径):按
   ``registrable_domain(h).domain`` 分组、覆盖全部数据行(接受与被拒),
   报「同一主域名下既有接受又有被拒」的组并带被拒原因串;其中乙租户
   照收的组单独列,不和判法不一混算;
3. 另量(review-1526 P2-2,review-1501-t5 P1-2 订正口径):对照函数按
   codelake 旧语义写(第 1 区后缀比、第 2 区整串比),新口径多拒的行
   = 只收「旧对照不拒」的行,逐桶分账(第 1 区精确/后缀、第 2 区整串
   /子域、热门域甲/丙、保留域、无 TLD、形状)让行数账逐项对上。

清单缺失(Tranco 空集)时打印 VOID 并退非零(review-1501-t5 P2-3:
不许输出假的「残余 0」)。

样本为 untracked 本地件(``.eval-gate-mirror/`` 在 gitignore;上游当日
多次再生),不入验收:副本与逐桶分账 JSON 落文档仓
``docs/reports/2026-12-20-batch-1200/``(review-1501-t5 P2-2)。

用法(仓根):
    python3 scripts/measure_codelake_popular.py [--feed PATH] [--json PATH]
缺省 feed = .eval-gate-mirror/codelake.txt(评估镜像的当日样本)。
"""
from __future__ import annotations

import argparse
import shutil
import sys
import tempfile
from collections import Counter, defaultdict
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "backend"))

from ipdb._keys import normalize_domain  # noqa: E402
from ipdb._psl import registrable_domain  # noqa: E402
from ipdb._sources._popular_hosts import (  # noqa: E402
    TENANT_PLATFORM_SUFFIXES,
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


def old_exact_only_reason(host: str) -> str | None:
    """review-1526 P2-2 / review-1501-t5 P1-2 的对照面:codelake 旧语义
    = 第 1 区后缀比(旧 codelake 本来就是后缀比)、第 2 区整串比(旧版
    只比整串)。只有第 2 区的子域行是本票「新拒」。"""
    h = host.strip().lower().rstrip(".")
    if not h:
        return None
    for suffix in SHARED_INFRA_SUFFIXES:
        if h == suffix or h.endswith("." + suffix):
            return f"shared-infrastructure:{suffix}"
    if h in SHARED_SERVICE_HOSTS:
        return f"shared-service:{h}"
    return None


def _bucket(reason: str, host: str) -> str:
    """拒收原因串 → 分账桶名(逐桶分账让 rejected 总数逐项对上)。"""
    if reason.startswith("shared-infrastructure:"):
        entry = reason.split(":", 1)[1]
        return "zone1-exact" if host == entry else "zone1-suffix"
    if reason.startswith("shared-service:"):
        entry = reason.split(":", 1)[1]
        return "zone2-exact" if host == entry else "zone2-subdomain"
    if reason.startswith("popular-host:"):
        return "popular-host"
    if reason.startswith("popular-vendor-subdomain:"):
        return "popular-vendor-subdomain"
    if reason.startswith("reserved-domain:"):
        return "reserved-domain"
    if reason == "no-tld":
        return "no-tld"
    if reason == "domain-rejected":
        return "domain-rejected"
    return reason


def _is_tenant_accepted(host: str) -> bool:
    """乙租户子域(PSL PRIVATE 段或租户平台补充表)——照收。"""
    reg = registrable_domain(host)
    if reg is not None and reg.section == "PRIVATE":
        return True
    h = host.strip().lower().rstrip(".")
    return any(h == s or h.endswith("." + s) for s in TENANT_PLATFORM_SUFFIXES)


def measure(feed_text: str, snapshot: frozenset[str]) -> dict:
    """纯函数主体(review-1501-t5 P2-3):feed 全文 + Tranco 注入集 →
    读数字典。不读盘、不读进程态,测试可直接喂合成样本。"""
    reasons: Counter[str] = Counter()
    buckets: Counter[str] = Counter()
    rows = accepted = 0
    accepted_hosts: list[str] = []
    widened: list[tuple[str, str]] = []   # (host, new reason) 新口径多拒的行
    widened_buckets: Counter[str] = Counter()
    # 读数 2(review-1501-t5 P1-1):按主域名分组,覆盖全部数据行
    groups: dict[str, dict] = defaultdict(
        lambda: {"accepted": set(), "rejected": {}})
    for line in feed_text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        row = line.split("\t")
        rows += 1
        if len(row) < 4:
            reasons["short-row"] += 1
            buckets["short-row"] += 1
            continue
        if len(row) > 4:
            reasons["column-count"] += 1
            buckets["column-count"] += 1
            continue
        host = row[0]
        if normalize_domain(host) is None:
            reasons["shape-or-normalize"] += 1
            buckets["shape-or-normalize"] += 1
            continue
        skip = shared_infra_reason(host)
        if skip is None:
            skip = popular_host_reason(host, snapshot=snapshot)
        if skip is None:
            # reserved-domain 线(review-1501-t5-r2 P2-4):与生产路径
            # harvest_keys() 同序(共享表、热门域、reserved_domain_reason、
            # 归一、无 TLD),否则保留域桶是死桶,换含 .test/.invalid 行
            # 且主域名不在 Tranco 的样本时对拍会退 3
            skip = reserved_domain_reason(host)
        if skip is not None:
            reasons[skip] += 1
            buckets[_bucket(skip, host.strip().lower().rstrip("."))] += 1
            old = old_exact_only_reason(host)
            if old is None:
                widened.append((host, skip))
                widened_buckets[_bucket(skip, host.strip().lower().rstrip("."))] += 1
            reg = registrable_domain(host)
            if reg is not None:
                groups[reg.domain]["rejected"][host] = skip
            continue
        domain = normalize_domain(host)
        if domain is None:
            reasons["domain-rejected"] += 1
            buckets["domain-rejected"] += 1
            continue
        skip = no_tld_reason(domain)
        if skip is not None:
            reasons[skip] += 1
            buckets["no-tld"] += 1
            reg = registrable_domain(host)
            if reg is not None:
                groups[reg.domain]["rejected"][host] = skip
            continue
        accepted += 1
        accepted_hosts.append(domain)
        reg = registrable_domain(host)
        if reg is not None:
            groups[reg.domain]["accepted"].add(host)

    # 读数 1b:接受行的主域名残余命中(验收 = 0)
    residual = []
    for h in accepted_hosts:
        reg = registrable_domain(h)
        if reg is not None and reg.domain in snapshot:
            residual.append(h)
    # 读数 2:既有接受又有被拒的组(判法不一)+ 其中乙租户照收的组单独列
    mixed = {reg: {"accepted": sorted(v["accepted"]),
                   "rejected": dict(sorted(v["rejected"].items()))}
             for reg, v in groups.items()
             if v["accepted"] and v["rejected"]}
    tenant_mixed = {reg: g for reg, g in mixed.items()
                    if any(_is_tenant_accepted(h) for h in g["accepted"])}
    judgement_gap = {reg: g for reg, g in mixed.items()
                     if reg not in tenant_mixed}
    # 候选租户平台(设计稿 §6 第 7 条:同一主域名下 ≥20 个不同主机,
    # 计数报出来人工补表——量数面报告,不自动认定)
    candidates = {reg: len(v["accepted"]) + len(v["rejected"])
                  for reg, v in groups.items()
                  if len(v["accepted"]) + len(v["rejected"]) >= 20}
    return {
        "rows": rows, "accepted": accepted,
        "rejected": rows - accepted,
        "reasons": dict(reasons), "buckets": dict(buckets),
        "residual_popular_hits": residual,
        "mixed_groups": mixed, "tenant_mixed_groups": tenant_mixed,
        "judgement_gap_groups": judgement_gap,
        "widened_rows": widened, "widened_buckets": dict(widened_buckets),
        "tenant_candidates": candidates,
    }


def _production_path_crosscheck(feed_path: Path, accepted: int) -> int:
    """生产路径对拍(review-1501-t5 P2-1):临时目录实例化
    CodelakeSource,真调用 harvest_keys(),键数必须等于脚本 accepted。"""
    from ipdb._sources.codelake import CodelakeSource
    with tempfile.TemporaryDirectory() as td:
        shutil.copy(feed_path, Path(td) / "codelake.txt")
        src = CodelakeSource(Path(td))
        keys = sum(1 for _ in src.harvest_keys())
    print(f"production-path crosscheck: harvest_keys()={keys} "
          f"script-accepted={accepted}")
    return keys


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--feed", type=Path,
                    default=REPO / ".eval-gate-mirror" / "codelake.txt")
    ap.add_argument("--json", type=Path, default=None,
                    help="同时把读数写成 JSON(供 PR 正文引用)")
    ap.add_argument("--no-crosscheck", action="store_true",
                    help="跳过生产路径对拍(测试用)")
    args = ap.parse_args(argv)

    tranco, tranco_ver = tranco_snapshot()
    if len(tranco) == 0:
        # review-1501-t5 P2-3:清单缺失不许输出假的「残余 0」。
        print("VOID: tranco snapshot is empty (fail-open empty set) — "
              "popular-line readings are not measurable")
        return 2

    r = measure(args.feed.read_text(encoding="utf-8"), tranco)
    rejected = r["rejected"]
    print(f"feed={args.feed} rows={r['rows']} accepted={r['accepted']} "
          f"rejected={rejected}")
    print(f"tranco={tranco_ver or 'none'} enabled={popular_hosts_enabled()} "
          f"list_size={len(tranco)}")
    print("rejection breakdown (reason strings):")
    for k, v in sorted(r["reasons"].items(), key=lambda kv: -kv[1]):
        print(f"  {k}={v}")
    print("rejection breakdown (buckets):")
    for k, v in sorted(r["buckets"].items(), key=lambda kv: -kv[1]):
        print(f"  {k}={v}")
    print(f"readings-1 residual popular-domain hits on accepted rows: "
          f"{len(r['residual_popular_hits'])}")
    for h in r["residual_popular_hits"][:20]:
        print(f"  residual: {h}")
    gap = r["judgement_gap_groups"]
    print(f"readings-2 same-registrable groups with BOTH accepted and "
          f"rejected rows: {len(gap)}")
    for reg, g in sorted(gap.items())[:20]:
        print(f"  {reg}: accepted={','.join(g['accepted'][:6])}"
              f"{' …' if len(g['accepted']) > 6 else ''}")
        for h, why in list(g["rejected"].items())[:6]:
            print(f"    rejected: {h} -> {why}")
    tenant = r["tenant_mixed_groups"]
    print(f"readings-2b tenant-accepted mixed groups (乙租户照收,单独列): "
          f"{len(tenant)}")
    for reg, g in sorted(tenant.items())[:20]:
        print(f"  {reg}: accepted={','.join(g['accepted'][:6])}"
              f"{' …' if len(g['accepted']) > 6 else ''}; "
              f"rejected={','.join(g['rejected'])[:80]}")
    wb = r["widened_buckets"]
    print(f"readings-3 widened rows (new-only rejections vs old semantics "
          f"zone1-suffix + zone2-exact): {len(r['widened_rows'])}")
    for k, v in sorted(wb.items(), key=lambda kv: -kv[1]):
        print(f"  {k}={v}")
    for h, why in r["widened_rows"][:20]:
        print(f"  widened: {h} -> {why}")
    print(f"tenant-platform candidates (>=20 distinct hosts in group): "
          f"{r['tenant_candidates'] or 'none'}")

    if not args.no_crosscheck:
        keys = _production_path_crosscheck(args.feed, r["accepted"])
        if keys != r["accepted"]:
            print(f"CROSSCHECK MISMATCH: harvest_keys()={keys} != "
                  f"accepted={r['accepted']}")
            return 3

    if args.json:
        import json
        args.json.write_text(json.dumps({
            "feed": str(args.feed),
            "tranco_version": tranco_ver, "tranco_size": len(tranco),
            **r,
            "widened_rows": r["widened_rows"],
        }, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
