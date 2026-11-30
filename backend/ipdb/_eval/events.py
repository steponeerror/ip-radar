"""Corroboration events under the lineage/OC independence predicate.

B2 red line: everything here measures CORROBORATION (co-assertion by a
lineage-independent, low-overlap source), never correctness.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from . import config
from .. import _logodds
from .pairwise import source_pair_sets


@dataclass
class SourceEvents:
    n: int = 0                                   # asserted pairs, non-monopoly ctypes
    k: int = 0                                   # corroborated among them
    by_ctype: dict[str, tuple[int, int]] = field(default_factory=dict)  # ctype -> (n, k)


@dataclass
class Events:
    pair_sets: dict[str, set] = field(default_factory=dict)
    monopoly_ctypes: set[str] = field(default_factory=set)
    per_source: dict[str, SourceEvents] = field(default_factory=dict)


def _cluster(s: str) -> str:
    return config.LINEAGE_CLUSTERS.get(s, s)


def same_republish_chain(i: str, j: str) -> bool:
    """i、j 是否有祖先/后代关系(沿 republishes 声明边有向可达,#662
    2026-11-30 改判式):转载者→上游任一方向可达即同链(传递:链上
    相邻边复合)。同一转载者的两个上游是兄弟,不相连——此前并查集
    无向连通(#464 卡2上半)会把兄弟并进一条链,误判 spamhaus 与
    ciarm 不独立(两者被 ziyadnz 各自整份照搬,但彼此互不相抄)。
    评测判独立(independent / oc_suspicion_pairs)与生产计分
    (LINEAGE_ANCHORS)读同一份声明;链外源(未入任何声明)恒独立。
    评测闭包 ⊇ 生产表由 test_eval_config 钉(两边漂移即红)。
    edges 每次调用重建、不缓存(#464 评审留下的理由):注册表灌装
    (`_registry._apply_lineage_anchors`)只改表的内容不改对象身份,
    按对象身份做键的缓存会脏读;表只有几条边,重建成本可忽略。"""
    if i == j:
        return False
    edges: dict[str, tuple[str, ...]] = {
        t: anchors for t, anchors in _logodds.LINEAGE_ANCHORS.items() if anchors}

    def reaches(src: str, dst: str) -> bool:
        seen: set[str] = set()
        stack = [src]
        while stack:
            for nxt in edges.get(stack.pop(), ()):
                if nxt == dst:
                    return True
                if nxt not in seen:
                    seen.add(nxt)
                    stack.append(nxt)
        return False

    return reaches(i, j) or reaches(j, i)


def independent(i: str, j: str, oc_table: dict) -> bool:
    """True iff i and j may corroborate each other (G3 hard exclusion)."""
    if _cluster(i) == _cluster(j):
        return False
    if same_republish_chain(i, j):
        # 转载链上互不独立(#464):同场共现的转载者与原创互为回声,
        # 不算印证(哲学 3);声明清单见各源类 republishes 旁注
        # (#469 评审 B8:此处不抄清单,抄一份漂移一份)。
        return False
    return oc_table.get(frozenset((i, j)), 0.0) <= config.OC_EXCLUSION


def extract_events(snap: dict, oc_table: dict) -> Events:
    pair_sets = source_pair_sets(snap)

    # asserters per ctype (over all pairs observed with that ctype)
    ctype_asserters: dict[str, set[str]] = {}
    pair_asserters: dict[tuple[str, str], set[str]] = {}
    for src, pairs in pair_sets.items():
        for p in pairs:
            pair_asserters.setdefault(p, set()).add(src)
            ctype_asserters.setdefault(p[1], set()).add(src)
    monopoly = {c for c, a in ctype_asserters.items() if len(a) <= 1}

    ev = Events(pair_sets=pair_sets, monopoly_ctypes=monopoly)
    for src, pairs in pair_sets.items():
        se = SourceEvents()
        for p in pairs:
            if p[1] in monopoly:
                continue
            ctype_n, ctype_k = se.by_ctype.get(p[1], (0, 0))
            se.n += 1
            ctype_n += 1
            others = pair_asserters.get(p, set()) - {src}
            if any(independent(src, o, oc_table) for o in others):
                se.k += 1
                ctype_k += 1
            se.by_ctype[p[1]] = (ctype_n, ctype_k)
        ev.per_source[src] = se
    return ev


def market_rates(events: Events, leave_out: str | None = None) -> dict[str, float]:
    """Per-ctype fleet corroboration rate, Jeffreys-smoothed (K+0.5)/(N+1).

    leave_out excludes one source's (n, k) — used as that source's G1′ prior
    center so a source never props up its own market.
    """
    tot: dict[str, list[int]] = {}               # ctype -> [N, K]
    for src, se in events.per_source.items():
        if leave_out is not None and src == leave_out:
            continue
        for ctype, (n, k) in se.by_ctype.items():
            acc = tot.setdefault(ctype, [0, 0])
            acc[0] += n
            acc[1] += k
    return {c: (k + 0.5) / (n + 1) for c, (n, k) in tot.items()}
