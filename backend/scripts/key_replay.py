"""Key-side same-data replay gate for #1059 (same-publisher dedup).

Snapshot/compare shape follows bench_lookup.py (exit 0 all pass, 1 diff
or data drift, 2 attribution / sample-turnover dominant or argument
error), but walks non-IP keys instead of IPs:

- read-only: never load_db(); key rows come straight from the per-source
  key stores via ipdb._strkeys (ptr + epoch dirs), the data directory is
  never written;
- clock pinned: every key is looked up with lookup_key_with_input(asof=ASOF)
  and the ASOF is stored in the snapshot, so decay cannot move between runs;
- epochs: per keyed-source key-store ptr, compared against the snapshot to
  reject data drift (same contract as bench_lookup._epochs, keyed sources
  only, no hard-coded source names).

Compare judges (2 and 4 must pass; 1 gates epochs; 3 informational;
one printed line each) — all judged per COMMON key only (#1971), and
common keys are classified by their EVIDENCE-COVERAGE sets before judging
(supervisor delegated ruling 2026-12-25, owner may veto; a refinement
of the 2026-12-24 ruling; source:
review-1980 P1-1 + the FACE B readout where 201 common keys lost their
smet_nrd attribute evidence to a day-file rollover):
  1. epochs equal (--allow-epoch-change, #1866 phase a: migration mode lets
     epoch differences through — the store is rewritten so epochs move —
     and prints `epochs changed (allowed)`; sample/replay judges still run,
     and a key store that went empty is still drift in either mode);
  2. common keys whose coverage set is IDENTICAL on both sides and none of
     the covering sources changed epoch must be byte-identical;
  3. informational only (#1971): how many sampled keys actually changed,
     printed as `changed=N expected=M` — NOT a failing judge any more:
     same-code replay of identical data yields changed=0 against M
     expected-paired keys (the old "changed==expected" rule was therefore
     unreachable on self-compare, #1866 R-E2 ③);
  4. common keys whose coverage set is IDENTICAL but where a covering
     source changed epoch are byte-identical AFTER stripping the fields
     allowed to move: per classification group `confidence` /
     `corroborated` / `publishers` / `publisher_total` / `same_publisher`,
     top-level `threat.confidence` / `threat.first_hand_source_count`.
  Coverage set of a result = classifications[*].details[*].source
  ∪ attributes[*].source (attribute sources count as coverage — otherwise
  a lost domain_reg_date attribute is not attributable). Common keys whose
  coverage sets DIFFER are NOT judged but attributed per source
  (`<src>: -N keys lost coverage` / `+N keys gained coverage`, summary
  `attributed=<a> judged=<j>`) ONLY when the data actually moved
  (review-1980-r2 P1-1): a lost-coverage source must have changed epoch
  AND the key must be gone from that source's current key store; a
  gained-coverage source must have changed epoch. When ONE key loses two
  sources' coverage but only one of them qualifies, the key is still
  attributed (its qualifying half did move) and each non-qualifying lost
  source gets its own line `<src>: -N keys lost coverage WITHOUT data
  movement (key attributed via another source)` so the carried-away half
  stays visible (review-1980-r3 Finding 3, supervisor delegated loose
  wording 2026-12-25, owner may veto); Otherwise the reader
  dropped (or cannot read) evidence while the data is unchanged — the
  key is judged normally (judges 2 / 4, red). Attribution is not a
  blanket pass: if attributed keys are the MAJORITY of common keys, the
  compare prints ATTRIBUTION-DOMINANT and exits 2; likewise if
  snapshot-only keys are the MAJORITY of the snapshot sample
  (SAMPLE-TURNOVER-DOMINANT, review-1980-r2 P1-2) — either way such a
  face is not suitable for reader-equivalence validation at all. Red
  keys win: any judge 2 / 4 failure exits 1 even when either dominates.

Verdict (#1971, owner ruling 2026-12-24, refined 2026-12-25): judges 2
and 4 are the failing comparisons, run ONLY over common keys (snapshot
sample ∩ current sample). Snapshot-only keys (only_A) are skipped and
attributed, not replayed — replaying them would be a guaranteed miss and
would re-introduce the key-set-difference-as-drift false alarm the ruling
removed. A key-set difference (only_A / only_B) is reported and
attributed — the two sides' data are from different times, e.g. a day
file rolled over — but is NOT data drift and does not fail the compare
(E-1 readout: smet_nrd only_A=780,133; only a key store going fully
empty is still drift, either mode).

value_diff precision: a common key with identical coverage and no covering-
source epoch change must be byte-identical; with a covering-source epoch
change it is judged equal after stripping the allowed-to-move fields
(#1059's pre-existing contract for paired keys, now applied to the
epoch-moved class). The snapshot stores that side's paired keys as `pair`
for the judge-3 informational denominator (union of snapshot and current
pair; legacy snapshots without the item fall back with one line).

Usage (from repo root, worktree or main):
  backend/.venv/bin/python backend/scripts/key_replay.py --snapshot OUT
  backend/.venv/bin/python backend/scripts/key_replay.py --compare BASE
"""
import argparse
import os
import sys
import time
from pathlib import Path

# sources / details set iteration order varies per process (same contract
# as bench_lookup.py) — pin the hash seed before anything is imported.
if os.environ.get("PYTHONHASHSEED") != "0":
    os.environ["PYTHONHASHSEED"] = "0"
    os.execv(sys.executable, [sys.executable, *sys.argv])

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import orjson

from ipdb import _registry, _strkeys
from ipdb._sources import _lmdb

ASOF = 1767225600          # fixed clock anchor, stored in the snapshot
STRIDE = 200               # every 200th key per source (sorted by name)
MISSING = [f"m1-replay-missing-{i}.example" for i in range(10)]

# Fields allowed to differ on changed keys (judge 4): everything the
# same-publisher dedup is allowed to move. `sources` / `reporter_total` /
# details / CSV columns are evidence — they must never move.
_GROUP_ALLOWED = ("confidence", "corroborated",
                  "publishers", "publisher_total", "same_publisher")
_THREAT_ALLOWED = ("confidence", "first_hand_source_count")


def _keyed_sources() -> list:
    return [s for s in _registry.sources() if getattr(s, "has_keys", False)]


def _publisher_groups() -> tuple[tuple[str, ...], ...]:
    """同发布者组(#1059):实现在前 = keyed_evidence 的旧常量(评估侧
    单一出处,事实包 §5);实现后 = 同一模块读灌好的 publisher 表的
    same_operator_groups()。两条路径内容一致,本脚本在基线头与改后
    头都必须能跑出自比 expected=N。"""
    from ipdb._eval import keyed_evidence as _ke
    fn = getattr(_ke, "same_operator_groups", None)
    return fn() if fn is not None else _ke.SAME_OPERATOR_GROUPS


def _epochs(sources) -> dict:
    return {s.name: _lmdb.read_ptr(_strkeys.keys_base(s)) for s in sources}


def _keysets(sources) -> dict[str, set[str]]:
    return {s.name: _strkeys.scan_canonical_keys(_strkeys.keys_base(s))
            for s in sources}


def _key_type(k: str) -> str:
    if k.startswith(("sha256:", "sha1:", "md5:")):
        return "hash"
    if "://" in k:
        return "url"
    return "domain"


def _sample(sources, keysets=None) -> tuple[list[str], set[str]]:
    """Returns (sorted sample, expected-changed keys).

    Expected-changed = keys named by two or more sources of the same
    publisher (key-store membership, independent of scoring). Everything
    else in the sample is expected-unchanged. `keysets` = test seam
    (#1866 phase a): precomputed keysets, default None = read from stores.
    """
    keysets = keysets if keysets is not None else _keysets(sources)
    named = {s.name for s in sources}

    pair_keys: set[str] = set()
    multi: set[str] = set()
    for members in _publisher_groups():
        sets = [keysets[n] for n in sorted(members) if n in named]
        if len(sets) >= 2:
            pair_keys |= set.intersection(*sets)
    seen: dict[str, int] = {}
    for ks in keysets.values():
        for k in ks:
            seen[k] = seen.get(k, 0) + 1
    multi = {k for k, n in seen.items() if n >= 2}

    sample: set[str] = pair_keys | multi | set(MISSING)
    for name in sorted(keysets):
        sample |= set(sorted(keysets[name])[::STRIDE])
    return sorted(sample), pair_keys


def _strip(payload: dict) -> dict:
    """Deep-copy the payload and drop the allowed-to-move fields (judge 4):
    absent new keys and moved confidence/corroborated values must not show
    up as diffs."""
    p = orjson.loads(orjson.dumps(payload))
    cls = p.get("classifications")
    groups = cls.values() if isinstance(cls, dict) else (cls or [])
    for g in groups:
        for f in _GROUP_ALLOWED:
            g.pop(f, None)
    threat = p.get("threat")
    if isinstance(threat, dict):
        for f in _THREAT_ALLOWED:
            threat.pop(f, None)
    return p


def main(argv: list[str] | None = None, *, sources=None, epochs=None,
         keysets=None, replay=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--snapshot", metavar="OUT")
    ap.add_argument("--compare", metavar="BASE")
    ap.add_argument("--allow-epoch-change", action="store_true",
                    help="let key-store epoch differences through and still "
                         "replay (#1866 phase a; the deploy gate runs this "
                         "routinely — epoch moves are normal on rebuild). "
                         "Exit codes: 0 pass, 1 diff or data drift, "
                         "2 attribution or sample-turnover dominant (NOT a "
                         "conclusion — the face is unsuitable for reader-"
                         "equivalence validation; or argument error)")
    args = ap.parse_args(argv)

    # Keyword-only seams (default None = production behavior; #557: tests
    # add no private-name patches, so the gate injects fakes here instead):
    sources = sources if sources is not None else _keyed_sources()
    epochs = epochs if epochs is not None else _epochs(sources)
    keysets = keysets if keysets is not None else None
    replay = replay if replay is not None else _registry.lookup_key_with_input

    if args.snapshot:
        # 键集只扫一次(回修评审 P2:--snapshot 曾把全部键库扫两遍——
        # _sample 里一次、sizes_now 逐源又一次),算好传两处。
        ks = keysets if keysets is not None else _keysets(sources)
        sample, pair = _sample(sources, ks)
        t0 = time.perf_counter()
        results = {}
        for k in sample:
            # enforce_key_types=False(#1371):按类型开关只拦用户查询
            # (decisions.md D4/D8),回放量的是数据。
            payload, _inp, _groups = replay(
                k, asof=ASOF, enforce_key_types=False)
            results[k] = payload
        elapsed = time.perf_counter() - t0
        sizes_now = {name: len(kset) for name, kset in ks.items()}
        snap = {
            "asof": ASOF,
            "epochs": dict(sorted(epochs.items())),
            "keyset_sizes": dict(sorted(sizes_now.items())),
            "keys": sample,
            # 快照当时的配对键(review-1980 P2-3):键集差放行后,某键快照时
            # 配对、现在不再配对,若只看现在的 pair 会落进判据 2 按 raw 比
            # 而假红;compare 用 pair_snapshot | pair_now。旧快照无该项时
            # 退回现状并打一行说明。
            "pair": sorted(pair),
            "results": {k: results[k] for k in sorted(results)},
        }
        Path(args.snapshot).write_bytes(orjson.dumps(snap))
        print(f"snapshot -> {args.snapshot} "
              f"({len(sample)} keys, lookup wall {elapsed:.1f}s)")
        return 0

    if args.compare:
        base = orjson.loads(Path(args.compare).read_bytes())
        ok = True
        now_keysets = keysets if keysets is not None else _keysets(sources)
        # 「快照里有键、现在读出 0 个」= 漂移,迁移模式下也判(#1866 a):
        # 格式迁移不改键集合;回滚到旧镜像时旧代码读新库不报错、只是
        # 查不到(ADR 0031「上线与回滚」第 1 点),这条就是照它的量具。
        base_sizes = base.get("keyset_sizes")
        if base_sizes is None:
            print("(snapshot has no keyset_sizes: pre-#1866 snapshot, "
                  "empty-key-store check skipped)")
        else:
            empty_now = [name for name, n in base_sizes.items()
                         if n >= 1 and len(now_keysets.get(name, ())) == 0]
            if empty_now:
                for name in empty_now:
                    print(f"DATA DRIFT: key store empty for {name} "
                          f"(epoch={epochs.get(name)}) — unreadable or "
                          f"rebuilt empty")
                return 1
        if epochs != base["epochs"]:
            if not args.allow_epoch_change:
                print("DATA DRIFT: key-store epochs differ from snapshot; "
                      "re-run --snapshot on the baseline commit")
                return 1
            n = sum(1 for k in set(epochs) | set(base["epochs"])
                    if epochs.get(k) != base["epochs"].get(k))
            print(f"1. epochs changed (allowed): {n} keyed source(s) differ")
        else:
            print(f"1. epochs identical: {len(epochs)} keyed source(s)")

        keys: list[str] = base["keys"]
        _sample_now, pair = _sample(sources, now_keysets)
        # #1971(E-1 读数:smet_nrd only_A=780,133、共同键 value_diff=0):
        # 键集差 = 两侧数据时间不同(如日文件滚动),不是读者差异;
        # 只记录并归因,不再判 DATA DRIFT。判据 2 / 4 只对共同键
        # (快照样本 ∩ 现在样本)跑——快照独有键(only_A)若照旧重放,
        # 必得未命中载荷、必假红,键集差「只记录不判」就不成立
        # (review-1980 P1-1)。快照独有键跳过属于少算,符合宁少算。
        snap_set, now_set = set(keys), set(_sample_now)
        only_a = sorted(snap_set - now_set)
        only_b = sorted(now_set - snap_set)
        if only_a or only_b:
            # only_A / only_B 计数行各自只在非零那一侧打(review-1980 P3-1:
            # 零侧提示是噪声);「键集差 = …」提示行两侧任一有差就打一遍
            # (#1998,review-1980 二审 P3-5):两侧都有差也只解释一次,
            # 不随计数行各打一遍。
            if only_a:
                print(f"keyset diff: only_A={len(only_a)} (snapshot-only "
                      f"sampled keys) e.g. {only_a[:5]}")
            if only_b:
                print(f"keyset diff: only_B={len(only_b)} (current-only "
                      f"sampled keys) e.g. {only_b[:5]}")
            print("  键集差 = 两侧数据时间不同,不是读者差异;"
                  "判读者等价看共同键 value_diff")
            # 逐源键数差(快照只存了 keyset_sizes):把 smet_nrd 这类
            # 日文件滚动的源点名出来(keyset_diff.py 同款归因)。
            if base_sizes is not None:
                size_diffs = {
                    name: (base_sizes.get(name, 0), len(now_keysets.get(name, ())))
                    for name in sorted(set(base_sizes)
                                       | {n for n in now_keysets
                                          if now_keysets[n]})
                    if base_sizes.get(name, 0)
                    != len(now_keysets.get(name, ()))}
                for name, (a, b) in size_diffs.items():
                    print(f"  {name}: snapshot={a} current={b} "
                          f"({b - a:+d})")
        only_a_set = set(only_a)
        common = [k for k in keys if k not in only_a_set]
        # 行文写明与末行 judged= 的关系(#1998,review-1980 二审 P3-4):
        # common 含被归因跳过的键,judged = common − attributed,
        # 「common keys judged」原措辞会把两数误读成同义。
        print(f"common keys: {len(common)} "
              f"(snapshot-only skipped: {len(only_a)}; "
              f"judged = common - attributed)")
        # 样本更替护栏(review-1980-r2 P1-2,主会话点头 2026-12-25):
        # 快照样本大部分已成 only_A(回滚负例:E-1 演练实测旧代码读
        # format-2 键库仅千余键)时共同键太少,判力撑不起读者等价
        # 验证 → 打一行并退 2。E-1 面 only_A=18196/211932(≈8.6%)
        # 不触发。
        turnover = len(only_a) * 2 > len(keys)
        if turnover:
            print("SAMPLE-TURNOVER-DOMINANT: snapshot-only keys are the "
                  "majority of the snapshot sample — this face is not "
                  "suitable for reader-equivalence validation")
        # 快照当时的配对键照收(review-1980 P2-3):判据 3 的 expected
        # 分母用 pair_snapshot ∪ pair_now(键集差放行后某键快照时配对、
        # 现在不再配对,只看现状 pair 会少算)。旧快照无 "pair" 项时退回
        # 现状并打一行说明。配对键只进信息行,不决定判定——判定看下面的
        # 覆盖源三分类。
        if "pair" in base:
            pair_effective = pair | set(base["pair"])
        else:
            pair_effective = pair
            print("(snapshot has no stored pair: pre-fix snapshot, "
                  "expected-changed uses current pair only)")
        expected_changed = {k for k in common if k in pair_effective}
        # 纪元变了的源集合(覆盖源三分类的「纪元变化」判据)
        changed_epoch_sources = {
            name for name in set(epochs) | set(base["epochs"])
            if epochs.get(name) != base["epochs"].get(name)}

        def _coverage(p) -> frozenset:
            """覆盖源集合:结果里 classifications[*].details[*].source
            ∪ attributes[*].source(主会话裁 2026-12-25:attributes 源
            算覆盖,否则 smet_nrd 的 domain_reg_date 丢失无法归因;
            review-1980 P1-1 后续读数:FACE B 201 条红全是这个形状)。"""
            if not isinstance(p, dict):
                return frozenset()
            cov: set = set()
            cls = p.get("classifications")
            groups = cls.values() if isinstance(cls, dict) else (cls or [])
            for g in groups:
                for d in g.get("details") or ():
                    if isinstance(d, dict) and d.get("source"):
                        cov.add(d["source"])
            for atts in (p.get("attributes") or {}).values():
                if isinstance(atts, list):
                    for d in atts:
                        if isinstance(d, dict) and d.get("source"):
                            cov.add(d["source"])
            return frozenset(cov)

        t0 = time.perf_counter()
        live: dict[str, dict] = {}
        for k in common:
            payload, _inp, _g = replay(
                k, asof=base["asof"], enforce_key_types=False)
            live[k] = payload
        elapsed = time.perf_counter() - t0

        def raw_bytes(k: str) -> bytes:
            return orjson.dumps(live[k])

        def stripped_bytes(k: str) -> bytes:
            return orjson.dumps(_strip(live[k]))

        # 覆盖源三分类(主会话代裁 2026-12-25,Q4 口径的精确化;
        # 出处 review-1980 P1-1 + FACE B 读数 201 条 smet_nrd 丢覆盖;
        # 归因前提收紧见 review-1980-r2 P1-1):
        #   S_snap == S_now 且无覆盖源纪元变化 → 判据 2 逐字节;
        #   S_snap == S_now 但有覆盖源纪元变化 → 判据 4 剥可动字段;
        #   S_snap != S_now 且数据真动过(丢覆盖源换纪元且键已离开其
        #   现键库 / 新覆盖源换纪元)→ 按源归因,不判——快照与现载
        #   两侧数据时间不同,该键的证据面本身换了,逐字节比必假红;
        #   归因不是万能放行:归因占共同键 >50% 时退 2。
        lost_by: dict[str, int] = {}
        # 混着的键(review-1980-r3 Finding 3,主会话代裁松写法 2026-12-25):
        # 一个键同时丢两个源覆盖、只有一个源满足归因前提时,键照旧归因,
        # 但没满足前提的那个源按源计数另打一行 WITHOUT data movement,
        # 让被带走的那一半读者差异看得见(不改归因判定与两张面读数)。
        lost_unmet_by: dict[str, int] = {}
        gained_by: dict[str, int] = {}
        attributed = 0
        judged_raw: list[str] = []
        judged_stripped: list[str] = []
        for k in common:
            s_snap = _coverage(base["results"][k])
            s_now = _coverage(live[k])
            if s_snap != s_now:
                # 归因前提(review-1980-r2 P1-1):覆盖集合不同还要数据
                # 真的动过才算归因——丢覆盖的源必须换过纪元、且该键已
                # 不在它的现键库;新覆盖的源必须换过纪元。否则是读者
                # (或配置)丢了证据,照判(判据 2/4,必红)。
                lost = {src for src in s_snap - s_now
                        if src in changed_epoch_sources
                        and k not in now_keysets.get(src, ())}
                gained = {src for src in s_now - s_snap
                          if src in changed_epoch_sources}
                if lost or gained:
                    attributed += 1
                    for src in lost:
                        lost_by[src] = lost_by.get(src, 0) + 1
                    for src in (s_snap - s_now) - lost:
                        lost_unmet_by[src] = lost_unmet_by.get(src, 0) + 1
                    for src in gained:
                        gained_by[src] = gained_by.get(src, 0) + 1
                    continue
            if s_now & changed_epoch_sources:
                judged_stripped.append(k)
            else:
                judged_raw.append(k)
        if attributed:
            for src in sorted(lost_by):
                print(f"  {src}: -{lost_by[src]} keys lost coverage")
            for src in sorted(lost_unmet_by):
                print(f"  {src}: -{lost_unmet_by[src]} keys lost coverage "
                      f"WITHOUT data movement (key attributed via another "
                      f"source)")
            for src in sorted(gained_by):
                print(f"  {src}: +{gained_by[src]} keys gained coverage")
        judged_n = len(common) - attributed
        print(f"attributed={attributed} judged={judged_n}")
        dominant = common and attributed * 2 > len(common)
        if dominant:
            print("ATTRIBUTION-DOMINANT: attributed keys are the majority "
                  "of common keys — this face is not suitable for reader-"
                  "equivalence validation")

        bad2 = [k for k in judged_raw if raw_bytes(k)
                != orjson.dumps(base["results"][k])]
        if bad2:
            ok = False
        print(f"2. byte-identical (same coverage, epochs stable): "
              f"{len(judged_raw) - len(bad2)}/{len(judged_raw)}"
              + (f" first bad: {bad2[:5]}" if bad2 else ""))

        changed = set()
        for k in expected_changed:
            if raw_bytes(k) != orjson.dumps(base["results"][k]):
                changed.add(k)
        # #1971:changed==expected 不再判失败(同码重放同数据时
        # changed=0、expected=M,旧判据恒假红);missing-change 照印,
        # 证据字段被错动的键由判据 4 兜住。
        missing = sorted(expected_changed - changed)
        # changed 只在 expected_changed 里数,「意外变化的键」由判据 2 兜住
        # (评审 P2-7:这里曾有一段恒为空的 extra 计算,已删)。
        by_type: dict[str, int] = {}
        for k in sorted(changed):
            by_type[_key_type(k)] = by_type.get(_key_type(k), 0) + 1
        print(f"3. changed={len(changed)} expected={len(expected_changed)} "
              f"by-type={by_type}"
              + (f" missing-change: {missing[:5]}" if missing else "")
              + " (informational, not judged — #1971)")

        bad4 = [k for k in sorted(judged_stripped)
                if stripped_bytes(k)
                != orjson.dumps(_strip(base["results"][k]))]
        if bad4:
            ok = False
        print(f"4. stripped byte-identical (same coverage, epochs moved): "
              f"{len(judged_stripped) - len(bad4)}/{len(judged_stripped)}"
              + (f" first bad: {bad4[:5]}" if bad4 else ""))
        print(f"(replay wall {elapsed:.1f}s, {len(common)} keys, "
              f"epoch_change={'allowed' if args.allow_epoch_change else 'no'})")
        # 退码优先级(review-1980-r2 P2-2):红键(读者差异)先报,退 1;
        # 归因 / 样本更替占多数(面不合适)退 2 在后。
        if not ok:
            return 1
        if dominant or turnover:
            return 2
        return 0

    ap.error("one of --snapshot / --compare is required")
    return 2


if __name__ == "__main__":
    sys.exit(main())
