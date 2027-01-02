# backend/ipdb/_eval/keyed_ablation.py
"""E2 去掉某来源后的条目对比(#1030 §1.3 / 工单 #1401):每个带域名 / 网址 / 哈希的源关一次,
看池子少了多少指控、多少印证靠它。

语料:每个「源 × 类型」被指控的条目按 stable_seed("keyed-corpus|<源>|<类型>")
用 exclusive.sample_keys 抽 PER_SOURCE_N 个,再加全部多源共有的条目(被两个以上
源点名的条目);池读数与 E0 探针同口径 collect_pool(recount_raw=False)。
关源复用 IP 侧 run_ablation(ablation.py,纯件,lookup/toggle 注入):
键装进 Corpus(candidate_ips=…)——借用字段名,all_ips() 对空 corpus 恰好
原样返回 candidate_ips,IP 那份 run_ablation / Corpus 一字不动。
查询走 Registry.lookup_key_with_input(asof=本轮锚, enforce_key_types=
False,#1371:按类型开关只拦用户查询,评估量的是数据)。

只报数、不设线:不接 verdict.assess / write_report,不出红绿;同 asof
同数据重跑逐字节相同(全部列表显式排序)。三条脚注见 caveats;
tweetfeed 声明 r = 0.50 → 永不构成第一手票,其印证增益结构性为 0,
这是读数不是 bug。
"""
import hashlib
import subprocess
import time
from pathlib import Path

from .ablation import run_ablation
from .accusation import is_accusation
from .corpus import Corpus, stable_seed
from .exclusive import sample_keys
from .keyed_evidence import (KIND_ORDER, SAME_OPERATOR_META, NoKeyStore,
                             _NO_TRUTH_NOTE, kind_of, pool_sources,
                             same_operator_groups)
from .metrics import pairs

PER_SOURCE_N = 300     # 每格抽样帽(设计稿 §1.3;与 exclusive.SAMPLE_N 脱钩——
                       # 那边已改 2401 + 全量优先,#1886/#1905 评审 P2-1;语义也不同:
                       # 这边是「每格条目抽样」,那边是「排他探针样本」)

_UNCALIBRATED_NOTE = (
    "声明 r 是给 IP 证据定的,按类型照搬,未校准(不按类型拆,"
    "#1030 Q6,2026-12-18)")

_TWEETFEED_ZERO_WEIGHT_NOTE = (
    "tweetfeed 声明 r = 0.50,logit 为 0,永不构成第一手票:域名、网址的"
    "印证增益对它结构性为 0,这是读数不是 bug。此脚注仅域名、网址成立——"
    "文件哈希条目走 _hash_conclusion.conclude,corroborated = len(发布者集合)"
    " >= 2,不看 reliability,哈希行的读数不套这条脚注。")


def in_memory_toggle(registry, name, enabled):
    """禁用集合的整表替换(#555 同款,_real_registry.toggle 原文搬出:
    __main__ 与本模块两边共用一个函数,#1401 评审 P2-1)。

    in-memory only —— NEVER registry.set_source_enabled(那会落盘)。
    必须整表替换而非原地 .add/.discard:registry 身份键控缓存
    (_enabled_cache/_org_hooks_cache)按 _disabled 对象身份失效,原地改
    会让消融 baseline/candidate 恒同、指标静默全零(终审 Critical-1,
    2026-10-11;#1401 验收门 ⑦ 有测试钉住两条路结果不同)。"""
    if enabled:
        registry.set_disabled(registry.disabled_names() - {name})
    else:
        registry.set_disabled(registry.disabled_names() | {name})


def _is_corroborated(ca) -> bool:
    """印证旗单一读取点(变异检查的靶子,#1401 验收门 ⑤):生产载荷里
    的 corroborated 已经是对的——域名/网址经 fuse 按 asof 锚 + by_publisher
    归并;哈希经 _hash_conclusion.conclude(len(发布者集合) >= 2)。
    不照搬 metrics.cg(墙钟、不按发布者归并,#1030 Q3 裁决)。"""
    return bool(ca.get("corroborated"))


def _has_accusation(res: dict) -> bool:
    """一个查询载荷里有没有任何指控 detail(accusation.is_accusation
    单一口径,#529)。"""
    return any(is_accusation(d)
               for ca in res.get("classifications", {}).values()
               for d in ca.get("details", []))


def build_corpus(states: list[dict], *, per_source_n: int = PER_SOURCE_N) -> dict:
    """语料成员(#1030 §1.3):每格被指控的条目抽样 + 全部多源共有的条目。

    states = collect_pool(...) 返回。返回 dict(键序 = 产物 corpus 块):
    per_source_n / n_keys / n_by_kind / per_cell / members_sha256 / members。
    members 升序;members_sha256 = "\\n".join(members) 的 sha256 全长十六进制
    (排序无关成员顺序,双月求交用成员清单本身,哈希只做落盘一致性)。"""
    shared: dict[str, set[str]] = {}      # kind -> 被 >=2 源点名的键
    counts: dict[str, int] = {}
    for s in states:
        for kind, agg in s["kinds"].items():
            for k, a in agg.items():
                if a["accused"]:
                    counts[k] = counts.get(k, 0) + 1
    for k, n in counts.items():
        if n >= 2:
            shared.setdefault(kind_of(k), set()).add(k)

    members: set[str] = set()
    per_cell: dict[str, dict[str, int]] = {}
    for s in states:
        name = s["source"]
        for kind in KIND_ORDER:
            accused = sorted(k for k, a in s["kinds"].get(kind, {}).items()
                             if a["accused"])
            if not accused:
                continue
            seed = stable_seed(f"keyed-corpus|{name}|{kind}")
            sampled = set(sample_keys(accused, seed, per_source_n))
            cell = sampled | (shared.get(kind, set()) & set(accused))
            members |= cell
            per_cell.setdefault(name, {})[kind] = len(cell)
    ordered = sorted(members)
    n_by_kind: dict[str, int] = {}
    for k in ordered:
        n_by_kind[kind_of(k)] = n_by_kind.get(kind_of(k), 0) + 1
    return {
        "per_source_n": per_source_n,
        "n_keys": len(ordered),
        "n_by_kind": dict(sorted(n_by_kind.items())),
        "per_cell": per_cell,
        "members_sha256": hashlib.sha256(
            "\n".join(ordered).encode()).hexdigest(),
        "members": ordered,
    }


def _cell_readings(snap_all_k: dict, snap_off_k: dict, candidate: str) -> dict:
    """一格(候选源 × 类型)的五列读数(#1030 §1.3 表 + 任务书订正)。

    输入 = 该类型语料键切片后的两份快照(P1-1:分子跨类型、分母单
    类型,不许原样调 metrics.mc——先切子快照再算)。accusation_lost
    用 metrics.pairs,数的是全部 classification 对,不只指控对(与
    IP 侧 MC 同口径,#1030;E3 解读时注意名字偏宽,#1421 评审 P3-1)。"""
    pairs_all = pairs(snap_all_k)
    pairs_off = pairs(snap_off_k)
    lost = len(pairs_all - pairs_off)
    own = pairs(snap_all_k, candidate)
    def _corr(snap, k, ct):
        ca = snap[k]["classifications"].get(ct)
        return bool(ca) and _is_corroborated(ca)

    own_open = sum(1 for k, ct in own if _corr(snap_all_k, k, ct))
    own_off = sum(1 for k, ct in own if _corr(snap_off_k, k, ct))
    return {
        "n_pairs": len(pairs_all),
        "accusation_lost": lost,
        "accusation_lost_share": (lost / len(pairs_all)
                                  if pairs_all else None),
        "only_key_named": sum(
            1 for k in snap_all_k
            if _has_accusation(snap_all_k[k])
            and not _has_accusation(snap_off_k[k])),
        "corroboration_gain": sum(
            1 for k, ct in pairs_all
            if _corr(snap_all_k, k, ct)
            and not _corr(snap_off_k, k, ct)),
        "own_pairs": len(own),
        "own_pairs_corroborated_open": (own_open / len(own) if own else None),
        "own_pairs_corroborated_off": (own_off / len(own) if own else None),
    }


def run_keyed_ablation(registry, *, asof=None,
                       per_source_n: int = PER_SOURCE_N,
                       lookup_key_with_input=None, toggle=None) -> dict:
    """CLI 入口(--keyed-ablation):池 → 语料 → 逐候选 run_ablation → 读数。

    registry:ipdb._registry 模块或 Registry 实例(两形状都有
    enabled_sources / lookup_key_with_input / disabled_names / set_disabled)。
    lookup/toggle 可注入(测试);缺省 toggle 走 in_memory_toggle 整表
    替换(绝不落盘,finally 复开由 run_ablation 保证)。整个数据目录
    没有能读的证据索引时抛 NoKeyStore(同记分卡,不拿空表冒充读数)。"""
    states = _collect(registry)
    if not any_readable(states):
        raise NoKeyStore(
            "数据目录里没有找到任何带证据索引的源(*.strkeys.lmdb.ptr)")
    # #2339 T2:states 整表 ≈331 B/键(池 1118 万键 ≈3.7 GB anon,01-02
    # 读数),而语料建完后只剩四个读数用途——源名、reconcile、每格整格数、
    # 每格指控数。先压成每源一条的小结构再建语料,建完立即 del——3h18m
    # 的长跑段不再背着整表跑(design-2339 §2.1)。取数压在 build_corpus
    # 之前:哨兵用例 test_states_and_snaps_released 以它为武装边界;输出
    # JSON 字节不变(test_same_asof_byte_identical 钉)。
    compact = [
        {"source": s["source"],
         "reconcile": s["reconcile"],
         "cells": {kind: (len(agg), sum(1 for a in agg.values() if a["accused"]))
                   for kind, agg in s["kinds"].items()}}
        for s in states
    ]
    now = int(time.time()) if asof is None else int(asof)
    corpus = build_corpus(states, per_source_n=per_source_n)
    del states
    keys = corpus["members"]
    kinds_of = {k: kind_of(k) for k in keys}
    by_kind: dict[str, list[str]] = {}
    for k in keys:                       # KIND_ORDER 内保持 members 升序
        by_kind.setdefault(kinds_of[k], []).append(k)

    if lookup_key_with_input is None:
        def lookup_key_with_input(key, _now=now):
            return registry.lookup_key_with_input(
                key, asof=_now, enforce_key_types=False)[0]
    if toggle is None:
        def toggle(name, enabled, _reg=registry):
            in_memory_toggle(_reg, name, enabled)

    candidates_out = []
    for c in compact:
        name = c["source"]
        cells = corpus["per_cell"].get(name)
        if not cells:
            continue      # 该源没有一格进了语料,不出候选行
        # 语料装进 Corpus(candidate_ips=…):借用字段名——all_ips() 对
        # 其余字段缺省的 Corpus 恰好原样返回 candidate_ips,复用 IP 侧
        # run_ablation(候选关=基线在前,候选开=全开在后),IP 那份不动。
        snap_off, snap_all = run_ablation(
            lookup_key_with_input, toggle, name, Corpus(candidate_ips=keys))
        kinds_out = {}
        for kind in KIND_ORDER:
            kind_keys = by_kind.get(kind)
            if not kind_keys:
                continue
            readings = _cell_readings(
                {k: snap_all[k] for k in kind_keys},
                {k: snap_off[k] for k in kind_keys},
                name)
            readings["n_keys"] = len(kind_keys)
            # source_cell_keys = 该格全部条目数(#1421 评审 P2-1:原名
            # source_accused_keys 名不副实,记的是整格不是指控);
            # source_accused_keys 补回真指控条目数。schema 未被 E3 接线,
            # 版本号不变。两数在 compact 里预取(见上,states 整表已释放)。
            cell_n, accused_n = c["cells"].get(kind, (0, 0))
            readings["source_cell_keys"] = cell_n
            readings["source_accused_keys"] = accused_n
            readings["reconcile"] = c["reconcile"]
            if c["reconcile"] == "incomplete":          # 门 ⑥:对账在前,
                readings["incomplete"] = True           # 不平格显式带标记
            kinds_out[kind] = readings
        if kinds_out:
            candidates_out.append({"source": name, "kinds": kinds_out})
        # #2339 T2:换候选前松手(不 del 时旧对活到下一次赋值之后,最多
        # 4 份全语料快照 ≈4.4 GB 并存);test_states_and_snaps_released
        # 变异一发:去掉本 del 或上面的 del states,该用例红。
        del snap_off, snap_all

    return {
        "schema": "keyed-ablation/1",
        "asof": now,
        "data_dir": _data_dir_str(),
        "pool": sorted(c["source"] for c in compact),
        "corpus": corpus,
        "candidates": candidates_out,
        "caveats": {
            "no_truth": _NO_TRUTH_NOTE,
            "same_operator": [
                {"group": list(g),
                 "status": SAME_OPERATOR_META.get(g, "状态未标注")}
                for g in same_operator_groups()],
            "uncalibrated": _UNCALIBRATED_NOTE,
            "tweetfeed_zero_weight": _TWEETFEED_ZERO_WEIGHT_NOTE,
        },
        "env": _env_block(),
    }


# ── 小帮手(模块级,#1401 P2-1:toggle 所在 namespace 没有的面从这取)──


def _collect(registry) -> list[dict]:
    """池读数:与 E0 探针同口径 collect_pool(recount_raw=False)——只读
    证据索引,跳过原始 CSV 重算。"""
    # 惰性导入是 test_incomplete_cell_flagged 的生效前提(#1421 复审
    # P3-2):monkeypatch 包的是 ke.collect_pool 属性,若提到模块顶,
    # 本函数拿到的绑定在补丁前就已定型,测试改不动对账状态。别挪。
    from .keyed_evidence import collect_pool
    return collect_pool(pool_sources(registry), recount_raw=False)


def any_readable(states) -> bool:
    from .keyed_evidence import any_readable_index
    return any_readable_index(states)


def _data_dir_str() -> str:
    from .._paths import data_dir
    return str(data_dir())


def _env_block() -> dict:
    """env:包版本(镜像自描述 VERSION)+ 代码版本(仓 git 短 sha;
    非 git 环境记 None,不虚构)。"""
    from .._version import VERSION
    sha = None
    try:
        repo = Path(__file__).resolve().parents[2]
        sha = subprocess.run(
            ["git", "rev-parse", "--short", "HEAD"], cwd=str(repo),
            capture_output=True, text=True, timeout=10).stdout.strip() or None
    except Exception:
        sha = None
    return {"package_version": VERSION, "code_version": sha}
