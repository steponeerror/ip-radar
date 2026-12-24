"""Key-side same-data replay gate for #1059 (same-publisher dedup).

Snapshot/compare shape follows bench_lookup.py (exit 0 all pass, 1 diff
or data drift), but walks non-IP keys instead of IPs:

- read-only: never load_db(); key rows come straight from the per-source
  key stores via ipdb._strkeys (ptr + epoch dirs), the data directory is
  never written;
- clock pinned: every key is looked up with lookup_key_with_input(asof=ASOF)
  and the ASOF is stored in the snapshot, so decay cannot move between runs;
- epochs: per keyed-source key-store ptr, compared against the snapshot to
  reject data drift (same contract as bench_lookup._epochs, keyed sources
  only, no hard-coded source names).

Compare judges (2 and 4 must pass; 1 gates epochs; 3 informational;
one printed line each) — all judged per COMMON key only (#1971):
  1. epochs equal (--allow-epoch-change, #1866 phase a: migration mode lets
     epoch differences through — the store is rewritten so epochs move —
     and prints `epochs changed (allowed)`; sample/replay judges still run,
     and a key store that went empty is still drift in either mode);
  2. keys expected NOT to change are byte-identical (expected-unchanged =
     sampled keys where no single publisher is named by two or more of its
     sources — same-publisher dedup must not touch them);
  3. informational only (#1971): how many sampled keys actually changed,
     printed as `changed=N expected=M` — NOT a failing judge any more:
     same-code replay of identical data yields changed=0 against M
     expected-paired keys (the old "changed==expected" rule was therefore
     unreachable on self-compare, #1866 R-E2 ③);
  4. per changed key, byte-identical after stripping the fields allowed to
     move: per classification group `confidence` / `corroborated` /
     `publishers` / `publisher_total` / `same_publisher`, top-level
     `threat.confidence` / `threat.first_hand_source_count`.

Verdict = common-key value_diff (#1971, owner ruling 2026-12-24): judges 2
and 4 are the failing comparisons, run ONLY over common keys (snapshot
sample ∩ current sample). Snapshot-only keys (only_A) are skipped and
attributed, not replayed — replaying them would be a guaranteed miss and
would re-introduce the key-set-difference-as-drift false alarm the ruling
removed. A key-set difference (only_A / only_B) is reported and
attributed — the two sides' data are from different times, e.g. a day
file rolled over — but is NOT data drift and does not fail the compare
(E-1 readout: smet_nrd only_A=780,133 with common-key value_diff=0;
only a key store going fully empty is still drift, either mode).

value_diff precision (review-1980 P2-2, kept as-is): common keys that are
paired (expected-changed, judge 4) are judged EQUAL AFTER STRIPPING the
allowed-to-move fields — moves of confidence / publishers etc. on paired
keys are not a value_diff; non-paired common keys (judge 2) must be
byte-identical. This is #1059's pre-existing contract, not widened by
#1971.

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
                    help="migration mode: let key-store epoch differences "
                         "through and still replay (#1866 phase a; only for "
                         "the one-shot storage-format migration)")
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
            # 归因提示行只给非零那一侧打(review-1980 P3-1:零侧提示是噪声)
            if only_a:
                print(f"keyset diff: only_A={len(only_a)} (snapshot-only "
                      f"sampled keys)"
                      + (f" e.g. {only_a[:5]}" if only_a else ""))
                print("  键集差 = 两侧数据时间不同,不是读者差异;"
                      "判读者等价看共同键 value_diff")
            if only_b:
                print(f"keyset diff: only_B={len(only_b)} (current-only "
                      f"sampled keys)"
                      + (f" e.g. {only_b[:5]}" if only_b else ""))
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
        common = [k for k in keys if k not in set(only_a)]
        print(f"common keys judged: {len(common)} "
              f"(snapshot-only skipped: {len(only_a)})")
        # 快照当时的配对键照收(review-1980 P2-3):键集差放行后,某键
        # 快照时配对、现在不再配对,只看现在的 pair 会把它落进判据 2
        # 按 raw 比而假红;并集后两边视为配对。旧快照无 "pair" 项时退回
        # 现状并打一行说明。
        if "pair" in base:
            pair_effective = pair | set(base["pair"])
        else:
            pair_effective = pair
            print("(snapshot has no stored pair: pre-fix snapshot, "
                  "expected-changed uses current pair only)")
        expected_changed = {k for k in common if k in pair_effective}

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

        unchanged = [k for k in common if k not in expected_changed]
        bad2 = [k for k in unchanged if raw_bytes(k)
                != orjson.dumps(base["results"][k])]
        if bad2:
            ok = False
        print(f"2. expected-unchanged byte-identical: "
              f"{len(unchanged) - len(bad2)}/{len(unchanged)}"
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

        bad4 = [k for k in sorted(changed)
                if stripped_bytes(k)
                != orjson.dumps(_strip(base["results"][k]))]
        if bad4:
            ok = False
        print(f"4. stripped changed keys byte-identical: "
              f"{len(changed) - len(bad4)}/{len(changed)}"
              + (f" first bad: {bad4[:5]}" if bad4 else ""))
        print(f"(replay wall {elapsed:.1f}s, {len(common)} keys, "
              f"epoch_change={'allowed' if args.allow_epoch_change else 'no'})")
        return 0 if ok else 1

    ap.error("one of --snapshot / --compare is required")
    return 2


if __name__ == "__main__":
    sys.exit(main())
