"""Lineage audit (B1/W3 v2): read persisted model-report history and judge
copying direction by FORWARD FLOW asymmetry — a pair asserted by a in round
t, absent from b in round t, and picked up by b in t+1..T flows a→b; the net
outflowing side is the source. Replaces the naive first-seen Dong clock:
the §7 spike showed aggregators keep history while originals churn, so
observed first-seen inverts direction (the spamhaus counterexample).
Containment survives as a display column only. Advisory — production
DERIVED_SOURCES is attr-derived (source classes, registry fill-in-place,
R1-F1).

#569 第二张:主读数改在「每源全量键集快照」上算(keysets-full 腿,
keyset_snapshot.py 落、keyset_full.py 读):每对的 shared / contain 在
最新一轮快照上按「同场单元」计,confirmed 按全量判法(全量 shared
≥ MIN_SHARED_FULL ∧ 小侧被盖 ≥ CONTAIN_FULL ∧ 快照满 MIN_ROUNDS 轮
且前向流有方向);月轮语料(共识地址样本,读数整体偏松)的旧逻辑
原样保留成 corpus_* 对照列。快照缺席时报告照写、全量列留空并写明
原因——「没证据」不是「检查不过」,不许拿语料读数冒充全量判法。
审计仍然只测量、不改分,不写 LINEAGE_ANCHORS。
"""
import datetime as _dt
import json
import re
import resource
import time
from pathlib import Path

from .._logodds import DERIVED_SOURCES, LINEAGE_ANCHORS
from .keyset_full import (iter_shared_units, iter_units, load_meta,
                          merge_keysets, pair_prefilter_ok)

_TS = re.compile(r"model-(\d{8}-\d{6})\.json$")
MIN_SHARED = 10        # 语料对照列:no-relation 下限(旧值,#569 不动)
MIN_ROUNDS = 3         # <3 rounds → no confirmed verdicts (2 rounds = not-yet)
FLOW_MIN = 3           # forward-flow pairs needed for a direction verdict
FLOW_ASYM = 1.5        # asymmetry bar: fab >= FLOW_ASYM * fba (and vice versa)
MIN_COPIERS = 2        # confirmed in-edges needed to recommend a DERIVED
RECALL_BAR = 0.8       # C-3: recall >= 4/5 of known DERIVED_SOURCES
# #569 全量判法常量(值出自主会话裁决 2026-11-29 ②:100;CONTAIN_FULL
# 用 GLOSSARY「镜像对」词条现成的 0.9 线,不另造数;测试按模块属性
# monkeypatch,同 DERIVED_SOURCES 先例):
MIN_SHARED_FULL = 100  # 全量键集上 no-relation 的下限
CONTAIN_FULL = 0.9     # 小侧被大侧盖住的线
MAX_ROUNDS_FULL = 12   # 审计只读最新 12 轮快照(裁决④:全留不清,读 12)

_FULL_COLS = ("full_shared", "full_contain_a", "full_contain_b", "full_oc",
              "full_shared_pairs", "full_shared_by_class", "full_fab",
              "full_fba", "full_state", "full_copier", "full_why")
_CORPUS_COLS = ("corpus_shared", "corpus_contain_a", "corpus_contain_b",
                "corpus_fab", "corpus_fba", "corpus_state", "corpus_copier")


def load_history(model_dir: Path) -> list[dict]:
    """Chronological round list from model-*.json reports. Same-date
    reports collapse to the lexicographic-last filename (round-parsing
    convention shared with temporal.rounds_from_history)."""
    by_date: dict[str, dict] = {}
    for f in sorted(Path(model_dir).glob("model-*.json")):
        m = _TS.search(f.name)
        if not m:
            continue
        try:
            d = json.loads(f.read_text())
        except (json.JSONDecodeError, OSError):
            continue
        if d.get("kind") == "model" and d.get("pairs"):
            by_date[m.group(1)[:8]] = d
    return [by_date[k] for k in sorted(by_date)]


def forward_flow(pairs_by_round, a: str, b: str) -> tuple[int, int]:
    """前向流计数:抄袭方向由“谁先断言、谁滞后捡起”的不对称决定,
    同一 pair 只在其首个合格轮计一次(去重),后续复断/丢弃不重计。

    (a→b, b→a) forward-flow counts over per-round pair sets
    ({source: {(ip, ctype), ...}} per round). A pair flows a→b when a
    asserts it in round t, b does not, and b picks it up in t+1..T —
    counted once, at its first qualifying round. Symmetric for b→a."""
    n = len(pairs_by_round)

    def one(src: str, dst: str) -> int:
        counted: set = set()
        for t in range(n):
            fresh = (pairs_by_round[t].get(src, set())
                     - pairs_by_round[t].get(dst, set()) - counted)
            for pr in fresh:
                if any(pr in pairs_by_round[u].get(dst, set())
                       for u in range(t + 1, n)):
                    counted.add(pr)
        return len(counted)

    return one(a, b), one(b, a)


def _corpus_audit(model_dir: Path) -> dict:
    """#569 前的 lineage_audit 主体,原样保留(只挪进独立函数、键名
    不动):语料 = 月轮 model 历史(1,208 个共识地址),读数整体偏松,
    整块降为对照(corpus 块 + 每对 corpus_* 列)。它今天 0.03 秒。"""
    runs = load_history(model_dir)
    n = len(runs)
    rounds = [{s: {(ip, c) for ip, c, *_ in lst}
               for s, lst in r["pairs"].items()} for r in runs]
    union: dict[str, set] = {}
    for ps in rounds:
        for s, pairs in ps.items():
            union.setdefault(s, set()).update(pairs)
    names = sorted(union)
    relations: dict[str, list] = {}
    pairs_out = []
    for i, a in enumerate(names):
        for b in names[i + 1:]:
            shared = len(union[a] & union[b])
            row = {"a": a, "b": b, "shared": shared,
                   "contain_a": shared / len(union[a]) if union[a] else 0.0,
                   "contain_b": shared / len(union[b]) if union[b] else 0.0}
            if shared < MIN_SHARED:
                row["state"] = "no-relation"
            else:
                fab, fba = forward_flow(rounds, a, b)
                row["fab"], row["fba"] = fab, fba
                copier = None
                if n >= MIN_ROUNDS:
                    if fab >= FLOW_MIN and fab >= FLOW_ASYM * fba:
                        copier = b
                    elif fba >= FLOW_MIN and fba >= FLOW_ASYM * fab:
                        copier = a
                if copier is None:
                    row["state"] = "not-yet"
                else:
                    row["state"] = "confirmed"
                    row["copier"] = copier
                    upstream = b if copier == a else a
                    contain = row["contain_b"] if copier == b else row["contain_a"]
                    f_in = fab if copier == b else fba   # upstream → copier
                    f_out = fba if copier == b else fab
                    relations.setdefault(copier, []).append(
                        (upstream, f_in, f_out, contain))
            pairs_out.append(row)
    recommended = sorted(s for s, rels in relations.items()
                         if len(rels) >= MIN_COPIERS)
    false_acc = [s for s in recommended if s not in DERIVED_SOURCES]
    hits = [s for s in recommended if s in DERIVED_SOURCES]
    recall = len(hits) / len(DERIVED_SOURCES) if DERIVED_SOURCES else 0.0
    c3 = {"pass": not false_acc and recall >= RECALL_BAR,
          "false_accusations": false_acc,
          "missing_known": sorted(DERIVED_SOURCES - set(recommended)),
          "recall": recall}
    return {"n_rounds": n, "names": names, "pairs": pairs_out,
            "relations": relations, "recommended_derived": recommended,
            "c3": c3}


def _snapshot_rounds(keysets_dir) -> tuple[list, str | None]:
    """按 run_id 升序收快照轮(最多 MAX_ROUNDS_FULL 轮):只收带有效
    meta.json 的 run 目录——keyset_snapshot 先写 <run_id>.partial 再整
    目录改名,半截目录不收;meta.json 坏(OSError/ValueError)的目录
    跳过,把错误记成 reason(写进报告,不算静默:#569 设计稿 §3.1)。
    目录不在 / 一轮都没有 → ([], reason),审计侧降级为「没有快照」。"""
    if keysets_dir is None:
        return [], "no keysets dir given"
    root = Path(keysets_dir)
    if not root.is_dir():
        return [], f"keysets dir missing: {root}"
    rounds = []
    last_err = None
    for d in sorted(root.iterdir()):
        if not d.is_dir() or d.name.endswith(".partial"):
            continue
        try:
            meta = load_meta(d)
        except (OSError, ValueError) as e:
            last_err = f"bad meta.json in {d.name}: {e}"
            continue
        rounds.append((d, meta))
    if not rounds:
        return [], last_err or f"no snapshot run with meta.json in {root}"
    return rounds[-MAX_ROUNDS_FULL:], None


def _full_forward_flow(round_dirs, a: str, b: str) -> tuple[int, int]:
    """前向流在全量键集上的喂法(#569):候选 = 历轮同场单元的交集
    (字节串)。能流动的单元必须两侧都出现过(在 src 的某轮、又在
    dst 的更晚轮)⇒ 历轮同场交集覆盖全部可能流动的单元;交集 ≈ 小侧
    量级(设计稿实测过 0.9 线的 19 对,最大同场 ≈ 11 万单元),把
    每轮档案限制到候选上喂 forward_flow,计数与全集合喂法逐位相等、
    内存远小于整源装集合(firehol 一侧 ≈310 MiB,超 200 MiB 预算)。"""
    cands: set[bytes] = set()
    for rd in round_dirs:
        # 并集(不是交集):流动单元在 src 的 t 轮、dst 的 u>t 轮各在
        # 场 ⇒ 它必在某一轮同时出现在两侧 ⇒ ⊆ 历轮同场单元的并集;
        # 并集 ≈ 小侧的历轮累积,内存仍然远小于整源装集合
        cands.update(iter_shared_units(rd, a, b))
    if not cands:
        return 0, 0
    profiles = []
    for rd in round_dirs:
        profiles.append({a: {u for u in iter_units(rd, a) if u in cands},
                         b: {u for u in iter_units(rd, b) if u in cands}})
    return forward_flow(profiles, a, b)


def _full_keyset_audit(rounds, names: list[str]) -> tuple[dict, dict, dict, list]:
    """全量判法主循环(#569 设计稿 §3.3/§3.4)。rounds = _snapshot_rounds
    的升序轮列表(空 → 不可用降级);names = 语料源名 ∪ 快照源名。
    返回 (keyset 块, {(a, b): full_* 字段}, relations, recommended)。

    每对判式:①同场单元 < MIN_SHARED_FULL → no-relation(counts 预筛
    命中的对不读文件,full_shared 留 None——没量就是不冒充量过);
    ②小侧被盖 ≥ CONTAIN_FULL 才算前向流(不过线的对 fab/fba 留 None,
    why 记 containment<0.9);③快照满 MIN_ROUNDS 轮且前向流有方向
    才 confirmed。快照不足 3 轮时所有对最多 not-yet,why 统一记
    rounds<3——「证据不够」要写明,不许拿语料读数冒充。"""
    t0 = time.perf_counter()
    thresholds = {"MIN_SHARED_FULL": MIN_SHARED_FULL,
                  "CONTAIN_FULL": CONTAIN_FULL, "MIN_ROUNDS": MIN_ROUNDS,
                  "FLOW_MIN": FLOW_MIN, "FLOW_ASYM": FLOW_ASYM,
                  "MIN_COPIERS": MIN_COPIERS, "RECALL_BAR": RECALL_BAR}
    if not rounds:
        # 不可用降级:reason 由调用方(lineage_audit)从 _snapshot_rounds
        # 拿到后写进 keyset 块
        return {"available": False}, {}, {}, []
    dirs = [d for d, _ in rounds]
    cur_dir, cur_meta = rounds[-1]
    counts = cur_meta.get("counts", {})
    n_rounds = len(rounds)
    index: dict[tuple[str, str], dict] = {}
    relations: dict[str, list] = {}
    for i, a in enumerate(names):
        for b in names[i + 1:]:
            row: dict = dict.fromkeys(_FULL_COLS)
            row["full_why"] = []
            if not pair_prefilter_ok(counts, a, b, MIN_SHARED_FULL):
                # min(行数) < 下限 ⇒ 同场单元 < 下限(counts 是
                # 「单元|类型」行数,单元数 ≤ 行数);不读文件
                row["full_state"] = "no-relation"
                row["full_why"].append("shared<100")
                index[(a, b)] = row
                continue
            m = merge_keysets(cur_dir, a, b)
            ua = m["only_a"] + m["shared"]
            ub = m["only_b"] + m["shared"]
            row["full_shared"] = m["shared"]
            row["full_shared_pairs"] = m["shared_pairs"]
            row["full_shared_by_class"] = m["shared_by_class"]
            row["full_contain_a"] = m["shared"] / ua if ua else None
            row["full_contain_b"] = m["shared"] / ub if ub else None
            row["full_oc"] = (m["shared"] / min(ua, ub)
                              if ua and ub else None)   # pairwise OC 同式
            if m["shared"] < MIN_SHARED_FULL:
                row["full_state"] = "no-relation"
                row["full_why"].append("shared<100")
                index[(a, b)] = row
                continue
            ca, cb = row["full_contain_a"], row["full_contain_b"]
            if max(x for x in (ca, cb) if x is not None) < CONTAIN_FULL:
                row["full_state"] = "not-yet"
                row["full_why"].append("containment<0.9")
                index[(a, b)] = row
                continue
            if n_rounds >= MIN_ROUNDS:
                fab, fba = _full_forward_flow(dirs, a, b)
                row["full_fab"], row["full_fba"] = fab, fba
                copier = None
                if fab >= FLOW_MIN and fab >= FLOW_ASYM * fba:
                    copier = b
                elif fba >= FLOW_MIN and fba >= FLOW_ASYM * fab:
                    copier = a
                if copier is None:
                    row["full_state"] = "not-yet"
                    row["full_why"].append(
                        "flow<3" if max(fab, fba) < FLOW_MIN
                        else "asymmetry<1.5x")
                else:
                    row["full_state"] = "confirmed"
                    row["full_copier"] = copier
                    upstream = b if copier == a else a
                    contain = cb if copier == b else ca   # copier 侧被盖
                    f_in = fab if copier == b else fba    # upstream → copier
                    f_out = fba if copier == b else fab
                    relations.setdefault(copier, []).append(
                        (upstream, f_in, f_out, contain))
            else:
                row["full_state"] = "not-yet"
            index[(a, b)] = row
    if n_rounds < MIN_ROUNDS:
        for row in index.values():   # 证据不够写明,任何状态都带上
            row["full_why"].append("rounds<3")
    keyset = {
        "available": True,
        "run_id": cur_meta.get("run_id", cur_dir.name),
        "asof": cur_meta.get("asof"),
        "n_sources": cur_meta.get("n_sources", len(counts)),
        "units_total": cur_meta.get("units_total"),
        "units_by_class": cur_meta.get("units_by_class"),
        "schema_version": (cur_meta.get("schema") or {}).get("version"),
        "rounds_used": [d.name for d in dirs],
        "basis": "unit",   # 主读数按同场单元算,(单元,类型) 只作展示列
        "thresholds": thresholds,
        "seconds": round(time.perf_counter() - t0, 1),
        # ru_maxrss 是进程级峰值(Linux=KB;consensus_share.py:658 同款),
        # 独立跑审计一步时即审计一步的峰值
        "max_rss_mib": round(resource.getrusage(
            resource.RUSAGE_SELF).ru_maxrss / 1024, 1),
        # 口径差一句话(设计稿 §3.3):两列差值不全归因于语料偏共识地址
        "schema_note": "全量列只收指控明细(verdict ∈ {malicious, "
                       "suspicious});语料列 pairs 不过滤 verdict",
    }
    recommended = sorted(s for s, rels in relations.items()
                         if len(rels) >= MIN_COPIERS)
    return keyset, index, relations, recommended


def lineage_audit(model_dir: Path, keysets_dir=None) -> dict:
    """谱系审计(#569 第二张):主读数在全量键集快照上算,月轮语料
    旧逻辑整块保留成对照。keysets_dir = 快照根(缺省路径由调用方给;
    None / 目录缺 / 没有有效 run = 「没有快照」,不抛错、不回退成语料
    判法——回退等于把「语料偏松」这个要修的 bug 放回去)。

    Returns the report dict: top-level verdict_basis / n_rounds_full /
    recommended_derived / relations / c3 are the FULL-keyset verdict
    (语义改名不改名:#569 设计稿 §3.6);keyset 块写口径、样本量、阈值、
    耗时、峰值内存;corpus 块是旧逻辑原样;每对带 full_* 列 +
    corpus_* 对照列 + declared + 四个在场旗标;行集 = 两边源名并集
    (语料含 infra_services 这类非指控组,快照只含指控源)。审计只
    测量,不改分,不写 LINEAGE_ANCHORS。"""
    corpus = _corpus_audit(model_dir)
    corpus_names = set(corpus["names"])
    rounds, reason = _snapshot_rounds(keysets_dir)
    if rounds:
        full_set = set(rounds[-1][1].get("counts", {}))
    else:
        full_set = set()
    names = sorted(corpus_names | full_set)
    keyset, full_index, relations, recommended = \
        _full_keyset_audit(rounds, names)
    if not keyset["available"]:
        keyset["reason"] = reason
    n_rounds_full = len(rounds)
    verdict_basis = "full" if keyset["available"] else "none"

    anchors = LINEAGE_ANCHORS   # 模块属性读表;测试 monkeypatch A.LINEAGE_ANCHORS
    declared_pairs = sorted((r, o) for r, os_ in anchors.items() for o in os_)

    def is_declared(a: str, b: str) -> bool:
        return (b in anchors and a in anchors[b]) \
            or (a in anchors and b in anchors[a])

    # C-3 按全量判法(裁决③):误伤基准 = DERIVED_SOURCES ∪ 已声明
    # 转载者;召回 = 已声明对里被 confirmed 的比例,分母写明;
    # 对派生源的召回留 recall_derived 作展示读数。
    allowed = DERIVED_SOURCES | set(anchors)
    false_acc = [s for s in recommended if s not in allowed]
    confirmed_edges = {(c, rel[0]) for c, rels in relations.items()
                       for rel in rels}
    denom = len(declared_pairs)
    hits = [dp for dp in declared_pairs if dp in confirmed_edges]
    recall_full = len(hits) / denom if denom else 0.0
    recall_derived = (len([s for s in recommended if s in DERIVED_SOURCES])
                      / len(DERIVED_SOURCES)) if DERIVED_SOURCES else 0.0
    if not keyset["available"]:
        c3 = {"pass": False, "state": "no-snapshot", "why": ["no-snapshot"],
              "false_accusations": [], "missing_known": [],
              "recall": None, "recall_denominator": None,
              "recall_derived": None, "n_rounds_full": 0}
    elif n_rounds_full < MIN_ROUNDS:
        # 裁决⑤:证据不够 → pass 恒 False + state/why,命令行打
        # 「证据不够」;这一档不算月轮红(审计腿只在抛错时红)
        c3 = {"pass": False, "state": "insufficient_evidence",
              "why": ["rounds<3"], "false_accusations": [],
              "missing_known": [f"{c}→{o}" for c, o in declared_pairs],
              "recall": 0.0, "recall_denominator": denom,
              "recall_derived": None, "n_rounds_full": n_rounds_full}
    else:
        missing = [f"{c}→{o}" for c, o in declared_pairs
                   if (c, o) not in confirmed_edges]
        why = []
        if false_acc:
            why.append("false-accusations")
        if recall_full < RECALL_BAR:
            why.append(f"recall<{RECALL_BAR}")
        c3 = {"pass": not false_acc and recall_full >= RECALL_BAR,
              "state": None, "why": why,
              "false_accusations": false_acc, "missing_known": missing,
              "recall": recall_full, "recall_denominator": denom,
              "recall_derived": recall_derived,
              "n_rounds_full": n_rounds_full}

    corpus_by_pair = {(r["a"], r["b"]): r for r in corpus["pairs"]}
    pairs_out = []
    for i, a in enumerate(names):
        for b in names[i + 1:]:
            crow = corpus_by_pair.get((a, b))
            frow = full_index.get((a, b), {})
            row = {"a": a, "b": b, "declared": is_declared(a, b),
                   "a_in_full": a in full_set, "b_in_full": b in full_set,
                   "a_in_corpus": a in corpus_names,
                   "b_in_corpus": b in corpus_names}
            for col in _FULL_COLS:   # 无快照时全列 None(不冒充)
                row[col] = frow.get(col)
            for col, old in zip(_CORPUS_COLS,
                                ("shared", "contain_a", "contain_b",
                                 "fab", "fba", "state", "copier")):
                row[col] = crow.get(old) if crow else None
            pairs_out.append(row)
    return {"kind": "lineage-audit", "verdict_basis": verdict_basis,
            "n_rounds_full": n_rounds_full,
            "recommended_derived": recommended, "relations": relations,
            "pairs": pairs_out, "c3": c3, "keyset": keyset,
            "corpus": {"n_rounds": corpus["n_rounds"],
                       "recommended_derived": corpus["recommended_derived"],
                       "relations": corpus["relations"],
                       "c3": corpus["c3"]},
            "derived_sources": sorted(DERIVED_SOURCES),
            "declared_republishers": sorted(anchors),
            "declared_pairs": [list(dp) for dp in declared_pairs]}


def audit_report(model_dir: Path, out_dir: Path | None = None,
                 *, eval_env: str | None = None,
                 keysets_dir=None) -> dict:
    """lineage_audit + 落盘（Phase 2 T8，清偿 Phase 1 终审 T14 缓议）。

    落 <out_dir>/model/audit-<ts>.json（ts/序列化同 model-*.json 写法，
    dsem-*.json 同族）；件含 eval_env（S37 裁决①：None → call-time 读
    __main__.eval_env()，IP_RADAR_EVAL_ENV）。位等价契约：返回值即
    lineage_audit 原样 —— 不加 report_path/eval_env 等落盘侧键，
    CLI --audit 的 stdout 不因落盘变化（计算逻辑零改动）。
    keysets_dir 透传（#569：快照根目录，缺省路径的拼装在调用方）。"""
    res = lineage_audit(model_dir, keysets_dir)
    if out_dir is not None:
        # eval_env 懒解析:仅落盘需要它才读 IP_RADAR_EVAL_ENV——纯读路径
        # (out_dir=None,docstring 契约零副作用)不得因无效 env 值 raise
        # (T8 复审②:裸 lineage_audit 可成功则 audit_report 也必须成功)
        if eval_env is None:
            from .__main__ import eval_env as _current_env
            eval_env = _current_env()
        d = Path(out_dir) / "model"
        d.mkdir(parents=True, exist_ok=True)
        ts = _dt.datetime.now(_dt.timezone.utc).strftime("%Y%m%d-%H%M%S")
        payload = {**res, "eval_env": eval_env,
                   "generated_at": _dt.datetime.now(
                       _dt.timezone.utc).date().isoformat()}
        (d / f"audit-{ts}.json").write_text(
            json.dumps(payload, indent=1, default=str), encoding="utf-8")
    return res
