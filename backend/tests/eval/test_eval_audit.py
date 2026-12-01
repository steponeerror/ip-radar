# backend/tests/eval/test_eval_audit.py
"""谱系审计合同钉(#569 第二张:主读数在全量键集快照上算,语料旧
逻辑整块保留成 corpus_* 对照列)。

变异敏感性(M1–M6 见任务书;门绿后串行做、各红一次):
- M1 CONTAIN_FULL 0.9→0.8 → test_full_13pair_shape 红(0.83 对变
  confirmed-eligible 并被前向流坐实);
- M2 归并「等行各进一行」改「只进 a」→ test_merge_random_matches_
  bruteforce / test_full_shared_vs_bruteforce 红;
- M3 declared(误伤豁免)取反 → test_full_declared_not_false_accused 红;
- M4 快照缺席分支改抛错 → test_full_no_snapshot_* 红;
- M5 前向流喂轮时轮序倒置 → test_full_forward_flow_direction 红;
- M6 预筛去掉(所有对都读文件)→ test_full_prefilter_skips_file_read 红;
- M7 归并判流条件改「两边都在才有流」→ test_full_forward_flow_matches_oracle 红
  (随机对拍);M8 ⓪「一侧不在最新轮」分支改照旧写 no-relation →
  test_full_source_not_in_latest_snapshot_null_verdict 红。
"""
import gzip
import json
from pathlib import Path

from ipdb._eval.audit import forward_flow, lineage_audit, load_history


def _mk_run(tmp_path, ts, pairs):
    p = tmp_path / f"model-{ts}.json"
    p.write_text(json.dumps({"kind": "model", "pairs": pairs, "corpus":
                             {"n_ips": 10, "sha8": "x"}}))
    return p


def _pl(prefix, n, fs=None):
    return [[f"{prefix}.{i}", "spam", fs] for i in range(1, n + 1)]


def _mk_snapshot(ks_dir, run_id, sources_lines, asof=1_765_000_000.0):
    """合成一轮全量键集快照:逐源排序写 <源>.txt.gz + meta.json(与
    keyset_snapshot.py 同形状;counts = 行数)。"""
    run = ks_dir / run_id
    run.mkdir(parents=True)
    counts = {}
    for src, lines in sources_lines.items():
        lines = sorted(lines)
        counts[src] = len(lines)
        with gzip.open(run / f"{src}.txt.gz", "wb") as gz:
            gz.write(("\n".join(lines) + "\n").encode("utf-8"))
    meta = {"run_id": run_id, "asof": asof, "epochs": {},
            "units_total": sum(counts.values()),
            "units_by_class": {}, "n_sources": len(counts),
            "counts": counts, "schema": {"version": 1}}
    (run / "meta.json").write_text(
        json.dumps(meta, indent=2, sort_keys=True), encoding="utf-8")
    return run


def _snapshot_units(prefix, n, ctype="blacklist"):
    return [f"{prefix}.{i}|{ctype}" for i in range(1, n + 1)]


def test_load_history_sorted(tmp_path):
    _mk_run(tmp_path, "20260801-000000", {"a": [["1.1.1.1", "spam", None]]})
    _mk_run(tmp_path, "20260901-000000", {"a": [["1.1.1.1", "spam", None]]})
    runs = load_history(tmp_path)
    assert [r for r in runs] and runs[0]["pairs"]["a"][0][2] is None


def test_load_history_same_date_takes_last(tmp_path):
    _mk_run(tmp_path, "20260801-100000", {"a": [["1.1.1.1", "spam", None]]})
    _mk_run(tmp_path, "20260801-200000", {"a": [["1.1.1.1", "spam", None],
                                                ["2.2.2.2", "spam", None]]})
    runs = load_history(tmp_path)
    assert len(runs) == 1 and len(runs[0]["pairs"]["a"]) == 2


# ── forward_flow (pure) ─────────────────────────────────────────

def test_forward_flow_first_pickup_counted_once():
    p1, p2 = ("1.1.1.1", "spam"), ("2.2.2.2", "spam")
    rounds = [
        {"a": {p1, p2}, "b": set()},
        {"a": {p1}, "b": {p1}},          # a still holds p1 — no recount
        {"a": set(), "b": {p1, p2}},     # b picks p2 only in the last round
    ]
    assert forward_flow(rounds, "a", "b") == (2, 0)


def test_forward_flow_reassert_dedup_counts_once():
    # 真去重场景(T3 Minor a):src 轮 1 断言、轮 2 复断言同 pair,
    # dst 轮 3 才捡起 → forward_flow 恰计 1(counted 集合的变异杀死测试:
    # 删掉 counted 则轮 2 重复计入 → fab=2 本测必炸)
    p = ("9.9.9.9", "spam")
    rounds = [
        {"src": {p}, "dst": set()},
        {"src": {p}, "dst": set()},   # re-assert, same pair
        {"src": {p}, "dst": {p}},     # dst picks up only in round 3
    ]
    assert forward_flow(rounds, "src", "dst") == (1, 0)


def test_forward_flow_dst_pickup_then_drop_counts_once():
    # dst 轮 2 捡起又轮 3 丢弃(churn),src 恒持有 → 也只计 1,
    # 后续丢弃不重置也不增计
    p = ("8.8.8.8", "spam")
    rounds = [
        {"src": {p}, "dst": set()},
        {"src": {p}, "dst": {p}},     # pickup
        {"src": {p}, "dst": set()},   # drop, src still holds
    ]
    assert forward_flow(rounds, "src", "dst") == (1, 0)


def test_forward_flow_symmetric_and_coasserted_zero():
    p1 = ("3.3.3.3", "spam")
    assert forward_flow([{"a": set(), "b": {p1}},
                         {"a": {p1}, "b": {p1}}], "a", "b") == (0, 1)
    # co-asserted from the start → no flow either direction
    assert forward_flow([{"a": {p1}, "b": {p1}}] * 2, "a", "b") == (0, 0)


# ── 语料对照列(#569:旧逻辑原样,键名加 corpus_ 前缀)─────────────

def test_audit_confirms_copier_4rounds(tmp_path, monkeypatch):
    # u1/u2 each list base(10) from round 1 and add 5 new pairs in round 2;
    # c holds base from round 1 and picks up both new sets in round 3.
    base, n1, n2 = _pl("10.0.0", 10), _pl("10.1.0", 5), _pl("10.2.0", 5)
    for i, ts in enumerate(["20260801", "20260808", "20260815", "20260822"]):
        u1 = base + (n1 if i >= 1 else [])
        u2 = base + (n2 if i >= 1 else [])
        c = base + (n1 + n2 if i >= 2 else [])
        _mk_run(tmp_path, f"{ts}-000000", {"u1": u1, "u2": u2, "c": c})
    import ipdb._eval.audit as A
    monkeypatch.setattr(A, "DERIVED_SOURCES", frozenset({"c"}))
    res = A.lineage_audit(tmp_path)
    # 无快照:顶层判法降级为「没有全量证据」,语料读数不冒充全量判法
    assert res["verdict_basis"] == "none" and res["n_rounds_full"] == 0
    assert res["keyset"]["available"] is False
    assert res["c3"]["state"] == "no-snapshot"
    assert all(r["full_shared"] is None and r["full_state"] is None
               for r in res["pairs"])
    # 语料对照列 = 旧逻辑原样
    assert res["corpus"]["n_rounds"] == 4
    assert res["corpus"]["recommended_derived"] == ["c"]
    assert sorted(res["corpus"]["relations"]) == ["c"]   # only c has in-edges
    ups = {u for u, *_ in res["corpus"]["relations"]["c"]}
    assert ups == {"u1", "u2"}                          # u1/u2 are the sources
    for u, f_in, f_out, contain in res["corpus"]["relations"]["c"]:
        assert (f_in, f_out) == (5, 0)                  # 5 picked up, 0 reverse
    assert res["corpus"]["c3"] == {"pass": True, "false_accusations": [],
                                   "missing_known": [], "recall": 1.0}
    # u1–u2 share the base but neither flows → not-yet
    row = next(r for r in res["pairs"] if {r["a"], r["b"]} == {"u1", "u2"})
    assert row["corpus_state"] == "not-yet"


def test_audit_spamhaus_churn_no_false_accusation(tmp_path, monkeypatch):
    # §7 counterexample: original U churns (drops its base in round 3) while
    # aggregator G keeps history forever. U's first_seen is LATE and G's is
    # EARLY — naive first-seen timing would call U the copier. Forward flow:
    # U→G has flow (G picks up U's new pairs), G→U none → U is the source.
    p0, new = _pl("10.3.0", 12, fs="2026-09-01"), _pl("10.4.0", 5)
    g_p0 = _pl("10.3.0", 12, fs="2026-01-01")           # aggregator saw it first
    for i, ts in enumerate(["20260801", "20260808", "20260815", "20260822"]):
        u = p0 + new if i < 2 else new                   # churn: base dropped
        g = g_p0 + (new if i >= 2 else [])               # always holds history
        _mk_run(tmp_path, f"{ts}-000000", {"U": u, "G": g})
    import ipdb._eval.audit as A
    monkeypatch.setattr(A, "DERIVED_SOURCES", frozenset({"G"}))
    res = A.lineage_audit(tmp_path)
    # G is the known aggregator but only has one confirmed in-edge (<2)
    assert res["corpus"]["recommended_derived"] == []
    # core assertion: the ORIGINAL is not accused
    assert res["corpus"]["c3"]["false_accusations"] == []
    assert "U" not in res["corpus"]["relations"]         # U has no in-edges
    assert res["corpus"]["relations"]["G"][0] == ("U", 5, 0, 1.0)  # U is the source
    row = next(r for r in res["pairs"] if {r["a"], r["b"]} == {"U", "G"})
    assert row["corpus_state"] == "confirmed" and row["corpus_copier"] == "G"
    assert row["corpus_fab"] + row["corpus_fba"] == 5    # flow 5:0 (or 0:5)


def test_audit_two_rounds_not_yet(tmp_path, monkeypatch):
    # 2 rounds: flow exists (u's round-1 new pairs picked up round 2) but a
    # single transition is not confirmable history → every pair not-yet.
    base, new = _pl("10.5.0", 10), _pl("10.6.0", 5)
    _mk_run(tmp_path, "20260801-000000", {"u": base + new, "c": base})
    _mk_run(tmp_path, "20260808-000000", {"u": base, "c": base + new})
    import ipdb._eval.audit as A
    monkeypatch.setattr(A, "DERIVED_SOURCES", frozenset({"c"}))
    res = A.lineage_audit(tmp_path)
    assert res["corpus"]["n_rounds"] == 2
    assert (res["corpus"]["recommended_derived"] == []
            and res["corpus"]["relations"] == {})
    assert all(r["corpus_state"] == "not-yet" for r in res["pairs"])
    assert (res["corpus"]["c3"]["recall"] == 0.0
            and res["corpus"]["c3"]["pass"] is False)


def test_audit_symmetric_strong_flow_not_yet(tmp_path, monkeypatch):
    # 对称强流(T3 锁 elif 链):a、b 互相滞后捡起(fab=fba=5)→
    # 不对称门槛(1.5×)两侧都不满足 → not-yet,不判任一 confirmed
    ab, ba = _pl("10.7.0", 5), _pl("10.8.0", 5)   # a first / b first
    both = ab + ba
    _mk_run(tmp_path, "20260801-000000", {"a": ab, "b": ba})
    _mk_run(tmp_path, "20260808-000000", {"a": both, "b": both})
    _mk_run(tmp_path, "20260815-000000", {"a": both, "b": both})
    import ipdb._eval.audit as A
    monkeypatch.setattr(A, "DERIVED_SOURCES", frozenset())
    res = A.lineage_audit(tmp_path)
    row = next(r for r in res["pairs"] if {r["a"], r["b"]} == {"a", "b"})
    assert row["corpus_fab"] == 5 and row["corpus_fba"] == 5
    assert row["corpus_state"] == "not-yet"
    assert "corpus_copier" not in row or row["corpus_copier"] is None
    assert res["corpus"]["relations"] == {}


# ── 全量键集判法(#569 第二张,合成快照)─────────────────────────

_DECLARED = {"ustc_blackip": ("spamhaus", "emerging_threats"),
             "emerging_threats": ("spamhaus",),
             "x4bnet_vpn": ("protonvpn",),
             "danmeuk_tor": ("tor_exits",),
             "firehol": ("greensnow",)}


def _six_declared_snapshot(ks_dir):
    """①六对声明的形状(照设计稿 §3.4 实测缩造):四对小侧被盖过 0.9,
    firehol→greensnow 0.833(0.80–0.85);单轮 → 全部 not-yet。"""
    SA = _snapshot_units("11.1", 1142)             # spamhaus
    ET = SA + _snapshot_units("11.2", 300)         # emerging_threats
    U = ET + _snapshot_units("11.3", 300)          # ustc_blackip
    P = _snapshot_units("11.4", 150)               # protonvpn
    X = P + _snapshot_units("11.5", 2850)          # x4bnet_vpn
    T = _snapshot_units("11.6", 200)               # tor_exits
    D = T + _snapshot_units("11.7", 100)           # danmeuk_tor
    G = _snapshot_units("11.8", 120)               # greensnow
    F = G[:100] + _snapshot_units("11.9", 2900)    # firehol:盖住 G 的 100/120
    return _mk_snapshot(ks_dir, "20260101T000000Z",
                        {"spamhaus": SA, "emerging_threats": ET,
                         "ustc_blackip": U, "protonvpn": P, "x4bnet_vpn": X,
                         "tor_exits": T, "danmeuk_tor": D, "greensnow": G,
                         "firehol": F})


def test_full_six_declared_shape(tmp_path, monkeypatch):
    ks = tmp_path / "keysets-full"
    _six_declared_snapshot(ks)
    import ipdb._eval.audit as A
    monkeypatch.setattr(A, "LINEAGE_ANCHORS", dict(_DECLARED))
    monkeypatch.setattr(A, "DERIVED_SOURCES", frozenset())
    res = A.lineage_audit(tmp_path, ks)
    assert res["verdict_basis"] == "full" and res["n_rounds_full"] == 1
    assert res["keyset"]["available"] is True
    assert res["keyset"]["basis"] == "unit"
    assert res["keyset"]["thresholds"]["MIN_SHARED_FULL"] == 100
    by_pair = {frozenset((r["a"], r["b"])): r for r in res["pairs"]}
    declared_pairs = {frozenset(p) for p in res["declared_pairs"]}
    assert declared_pairs == {frozenset(("ustc_blackip", "spamhaus")),
                              frozenset(("ustc_blackip", "emerging_threats")),
                              frozenset(("emerging_threats", "spamhaus")),
                              frozenset(("x4bnet_vpn", "protonvpn")),
                              frozenset(("danmeuk_tor", "tor_exits")),
                              frozenset(("firehol", "greensnow"))}
    for pair in declared_pairs:
        row = by_pair[pair]
        assert row["declared"] is True
        assert row["full_state"] == "not-yet"      # 1 轮,证据不够
        assert "rounds<3" in row["full_why"]
    for pair, floor in ((("ustc_blackip", "spamhaus"), 0.99),
                        (("ustc_blackip", "emerging_threats"), 0.99),
                        (("emerging_threats", "spamhaus"), 0.99),
                        (("danmeuk_tor", "tor_exits"), 0.97)):
        row = by_pair[frozenset(pair)]
        assert max(row["full_contain_a"], row["full_contain_b"]) >= floor
    assert max(by_pair[frozenset(("x4bnet_vpn", "protonvpn"))]
               ["full_contain_a"], by_pair[frozenset(
                   ("x4bnet_vpn", "protonvpn"))]["full_contain_b"]) == 1.0
    fg = by_pair[frozenset(("firehol", "greensnow"))]
    fg_contain = max(fg["full_contain_a"], fg["full_contain_b"])
    assert 0.80 <= fg_contain <= 0.85
    assert fg["full_state"] == "not-yet"
    assert "containment<0.9" in fg["full_why"]
    assert fg["full_fab"] is None and fg["full_fba"] is None  # 不过线不算流
    # 非声明对 declared False;快照源全在 full
    assert by_pair[frozenset(("ustc_blackip", "x4bnet_vpn"))]["declared"] is False
    assert all(r["a_in_full"] and r["b_in_full"] for r in res["pairs"])


def test_full_13pair_shape(tmp_path, monkeypatch):
    """②#524 的 13 对形状:小侧被盖 ≤0.85、无 confirmed;M1(CONTAIN_
    FULL 0.9→0.8)会让 0.833 那批过线并被前向流坐实 → 本测红。"""
    ks = tmp_path / "keysets-full"
    hub, spokes_full, spokes_r1 = [], {}, {}
    for k in range(1, 14):
        s = _snapshot_units(f"12.{k}", 200)
        hub.extend(s)
        spokes_full[f"s{k}"] = s + _snapshot_units(f"12.{k}.x", 40)
        # 轮 1:spoke 只有自留单元(S_k 还没捡),轮 2/3 捡起 S_k
        spokes_r1[f"s{k}"] = _snapshot_units(f"12.{k}.x", 40)
    # 3 轮:hub 轮 1 就持有 S_k,spoke 轮 2 捡起(有方向流;contain<0.9
    # 时不判流,只有 M1 把线降到 0.8 才会 confirmed)
    _mk_snapshot(ks, "20260101T000000Z", {"hub": hub, **spokes_r1})
    full = {"hub": hub, **spokes_full}
    _mk_snapshot(ks, "20260102T000000Z", full)
    _mk_snapshot(ks, "20260103T000000Z", full)
    import ipdb._eval.audit as A
    monkeypatch.setattr(A, "LINEAGE_ANCHORS", {})
    monkeypatch.setattr(A, "DERIVED_SOURCES", frozenset())
    res = A.lineage_audit(tmp_path, ks)
    assert res["n_rounds_full"] == 3
    by_pair = {frozenset((r["a"], r["b"])): r for r in res["pairs"]}
    pairs13 = [by_pair[frozenset(("hub", f"s{k}"))] for k in range(1, 14)]
    assert all(p["full_state"] in ("no-relation", "not-yet") for p in pairs13)
    assert not any(p["full_state"] == "confirmed" for p in res["pairs"])
    assert all(max(p["full_contain_a"], p["full_contain_b"]) <= 0.85
               for p in pairs13)
    assert all("containment<0.9" in p["full_why"] for p in pairs13)
    assert res["recommended_derived"] == []
    assert res["c3"]["state"] is None            # 3 轮,已判
    assert res["c3"]["pass"] is False            # 声明表空 → 无法过召回线
    # 分母 0(没有已声明对):召回不冒充 0.0,why 说清原因
    # (2026-11-29 评审建议改 6:把措辞钉成规矩)
    assert res["c3"]["recall"] is None and res["c3"]["recall_denominator"] == 0
    assert res["c3"]["why"] == ["no-declared-pairs"]


def test_full_corpus_confirmed_vs_full_not_yet(tmp_path, monkeypatch):
    """③语料 1.0 / 全量 0.3 对照:同一对源,语料列 confirmed、全量列
    not-yet——语料读数不许冒充全量判法。"""
    base, new = _pl("10.0.0", 20), _pl("10.1.0", 5)
    for i, ts in enumerate(["20260801", "20260808", "20260815", "20260822"]):
        _mk_run(tmp_path, f"{ts}-000000",
                {"u": base + new, "c": base + (new if i >= 2 else [])})
    ks = tmp_path / "keysets-full"
    u = _snapshot_units("20.1", 300)
    c = u[:100] + _snapshot_units("20.2", 200)   # 同场只有 100/300
    _mk_snapshot(ks, "20260101T000000Z", {"u": u, "c": c})
    import ipdb._eval.audit as A
    monkeypatch.setattr(A, "DERIVED_SOURCES", frozenset({"c"}))
    res = A.lineage_audit(tmp_path, ks)
    row = next(r for r in res["pairs"] if {r["a"], r["b"]} == {"u", "c"})
    assert row["corpus_state"] == "confirmed" and row["corpus_copier"] == "c"
    assert row["full_state"] == "not-yet"
    assert "containment<0.9" in row["full_why"]
    assert row["full_shared"] == 100
    assert row["corpus_shared"] == 25            # 语料 20+5 全重合
    assert "rounds<3" in row["full_why"]
    assert "c" in res["corpus"]["relations"]     # 语料判 c 是抄袭者
    assert res["recommended_derived"] == []      # 顶层 = 全量判法(仅 1 入边,<MIN_COPIERS)


def test_full_forward_flow_direction(tmp_path, monkeypatch):
    """④三轮合成快照:小源先有、聚合器后捡 → confirmed、copier 是聚合
    器;轮序倒过来的镜像场景方向翻(M5:喂轮倒置 → 两条断言都红)。"""
    import ipdb._eval.audit as A
    monkeypatch.setattr(A, "DERIVED_SOURCES", frozenset())
    monkeypatch.setattr(A, "LINEAGE_ANCHORS", {})
    U = _snapshot_units("13.1", 120)
    OWN = _snapshot_units("13.2", 5)
    ks = tmp_path / "keysets-full"
    # 场景 A:u 轮 1 先有,聚合器 c 轮 2/3 逐步捡起 → copier = c
    _mk_snapshot(ks, "20260101T000000Z", {"u": U, "c": OWN})
    _mk_snapshot(ks, "20260102T000000Z",
                 {"u": U + _snapshot_units("13.1n", 10),
                  "c": OWN + U[:60]})
    _mk_snapshot(ks, "20260103T000000Z",
                 {"u": U + _snapshot_units("13.1n", 10), "c": OWN + U})
    res = A.lineage_audit(tmp_path, ks)
    row = next(r for r in res["pairs"] if {r["a"], r["b"]} == {"u", "c"})
    assert row["full_state"] == "confirmed" and row["full_copier"] == "c"
    # 行的 a/b 是字典序(c < u):fab = c→u = 0,fba = u→c = 120
    assert (row["full_fab"], row["full_fba"]) == (0, 120)
    assert res["relations"]["c"][0][0] == "u"    # upstream = u
    # 场景 B(镜像):c 轮 1 先有,u 滞后捡起 → copier = u
    ks2 = tmp_path / "keysets-full-b"
    _mk_snapshot(ks2, "20260101T000000Z", {"u": OWN, "c": U})
    _mk_snapshot(ks2, "20260102T000000Z",
                 {"u": OWN + U[:60], "c": U + _snapshot_units("13.1n", 10)})
    _mk_snapshot(ks2, "20260103T000000Z",
                 {"u": OWN + U, "c": U + _snapshot_units("13.1n", 10)})
    res2 = A.lineage_audit(tmp_path, ks2)
    row2 = next(r for r in res2["pairs"] if {r["a"], r["b"]} == {"u", "c"})
    assert row2["full_state"] == "confirmed" and row2["full_copier"] == "u"
    # 行 a/b 字典序(c < u,两场景同序):fab = c→u,fba = u→c;
    # 场景 A 流是 u→c = (0,120),镜像场景 B 流是 c→u = (120,0)——方向翻
    assert (row2["full_fab"], row2["full_fba"]) == (120, 0)


def test_full_shared_vs_bruteforce(tmp_path, monkeypatch):
    """⑤归并 == 暴力求交(随机对拍,固定种子):full_shared /
    full_shared_pairs 逐对等于 load_keyset / load_keyset_pairs 求交;
    四栏合计 == shared。"""
    import random
    rng = random.Random(569)
    pool = [f"30.0.{i}.{j}" for i in range(4) for j in range(1, 51)]
    ks = tmp_path / "keysets-full"
    sources = {}
    for src in ("ra", "rb", "rc"):
        units = rng.sample(pool, 90)          # ≥100 行才过预筛
        lines = [f"{u}|blacklist" for u in units]
        lines += [f"{u}|proxy" for u in rng.sample(units, 10)]  # 多类型同单元
        lines += [f"{u}|blacklist" for u in rng.sample(pool, 8)]  # 补充单元
        sources[src] = lines
    _mk_snapshot(ks, "20260101T000000Z", sources)
    import ipdb._eval.audit as A
    from ipdb._eval.keyset_full import load_keyset, load_keyset_pairs
    monkeypatch.setattr(A, "DERIVED_SOURCES", frozenset())
    monkeypatch.setattr(A, "LINEAGE_ANCHORS", {})
    res = A.lineage_audit(tmp_path, ks)
    for r in res["pairs"]:
        ua = load_keyset(ks / "20260101T000000Z", r["a"])
        ub = load_keyset(ks / "20260101T000000Z", r["b"])
        pa = load_keyset_pairs(ks / "20260101T000000Z", r["a"])
        pb = load_keyset_pairs(ks / "20260101T000000Z", r["b"])
        assert r["full_shared"] == len(ua & ub)
        assert r["full_shared_pairs"] == len(pa & pb)
        assert sum(r["full_shared_by_class"].values()) == r["full_shared"]
        if ua and ub:
            assert r["full_oc"] == len(ua & ub) / min(len(ua), len(ub))


def test_full_no_snapshot_or_bad_meta_degrades(tmp_path, monkeypatch):
    """⑥快照缺席 / meta 坏:报告照出、keyset.available == False、
    full_* 全 null、c3 no-snapshot——M4(改抛错)→ 本测红。"""
    import ipdb._eval.audit as A
    monkeypatch.setattr(A, "DERIVED_SOURCES", frozenset())
    base, new = _pl("10.0.0", 20), _pl("10.1.0", 5)
    for i, ts in enumerate(["20260801", "20260808"]):
        _mk_run(tmp_path, f"{ts}-000000",
                {"u": base + new, "c": base + (new if i >= 1 else [])})
    # 目录不存在
    res = A.lineage_audit(tmp_path, tmp_path / "absent-keysets")
    assert res["verdict_basis"] == "none"
    assert res["keyset"]["available"] is False
    assert "missing" in res["keyset"]["reason"]
    assert res["c3"]["state"] == "no-snapshot" and res["c3"]["pass"] is False
    assert all(r["full_state"] is None for r in res["pairs"])
    assert all(r["corpus_state"] == "not-yet" for r in res["pairs"])
    # run 目录在但 meta.json 坏
    ks = tmp_path / "keysets-bad"
    run = ks / "20260101T000000Z"
    run.mkdir(parents=True)
    (run / "meta.json").write_text("{not json", encoding="utf-8")
    res2 = A.lineage_audit(tmp_path, ks)
    assert res2["keyset"]["available"] is False
    assert res2["keyset"]["reason"].startswith("bad meta.json")
    assert res2["keyset"]["skipped_runs"] == ["20260101T000000Z"]
    assert res2["verdict_basis"] == "none"
    assert res2["n_rounds_full"] == 0


def test_full_declared_not_false_accused(tmp_path, monkeypatch):
    """⑦已声明转载者不进误伤:G 有两条 confirmed 入边进 recommended,
    DERIVED_SOURCES 为空,全靠 declared 豁免(M3 取反 → G 成误伤 → 红)。"""
    A_ = _snapshot_units("13.1", 120)
    B_ = _snapshot_units("13.2", 120)
    OWN = _snapshot_units("13.3", 5)
    ks = tmp_path / "keysets-full"
    _mk_snapshot(ks, "20260101T000000Z",
                 {"u1": A_, "u2": B_, "G": OWN})
    _mk_snapshot(ks, "20260102T000000Z",
                 {"u1": A_ + _snapshot_units("13.4", 10),
                  "u2": B_ + _snapshot_units("13.5", 10),
                  "G": OWN + A_[:80] + B_[:80]})
    _mk_snapshot(ks, "20260103T000000Z",
                 {"u1": A_ + _snapshot_units("13.4", 10),
                  "u2": B_ + _snapshot_units("13.5", 10),
                  "G": OWN + A_ + B_})
    import ipdb._eval.audit as A
    monkeypatch.setattr(A, "DERIVED_SOURCES", frozenset())  # 只有声明能救 G
    monkeypatch.setattr(A, "LINEAGE_ANCHORS", {"G": ("u1",)})
    res = A.lineage_audit(tmp_path, ks)
    assert res["recommended_derived"] == ["G"]
    assert res["c3"]["false_accusations"] == []       # G 在声明面里
    assert res["c3"]["state"] is None and res["c3"]["pass"] is True
    assert res["c3"]["recall"] == 1.0
    assert res["c3"]["recall_denominator"] == 1
    assert res["declared_republishers"] == ["G"]
    row = next(r for r in res["pairs"] if {r["a"], r["b"]} == {"u1", "G"})
    assert row["declared"] is True and row["full_copier"] == "G"


def test_full_prefilter_skips_file_read(tmp_path, monkeypatch):
    """⑧counts 预筛:min(行数) < 100 的对不读文件——meta 说 5 行但
    盘上文件里有 200 个同场单元;真去读的话 full_shared 会是 200
    (M6 去掉预筛 → 本测红)。"""
    ks = tmp_path / "keysets-full"
    lines_a = _snapshot_units("14.1", 200)
    lines_b = _snapshot_units("14.1", 200)
    _mk_snapshot(ks, "20260101T000000Z", {"pa": lines_a, "pb": lines_b})
    # 手工把 counts 改小(模拟小源),文件保持 200 行同场
    meta_p = ks / "20260101T000000Z" / "meta.json"
    meta = json.loads(meta_p.read_text())
    meta["counts"] = {"pa": 5, "pb": 4}
    meta_p.write_text(json.dumps(meta, indent=2, sort_keys=True))
    import ipdb._eval.audit as A
    monkeypatch.setattr(A, "DERIVED_SOURCES", frozenset())
    monkeypatch.setattr(A, "LINEAGE_ANCHORS", {})
    res = A.lineage_audit(tmp_path, ks)
    row = next(r for r in res["pairs"] if {r["a"], r["b"]} == {"pa", "pb"})
    assert row["full_shared"] is None              # 没读 = 没量,不冒充
    assert row["full_state"] == "no-relation"
    # 预筛命中的对和量过的对 why 不同词(评审建议改 2)
    assert "prefilter:<100 rows" in row["full_why"]
    assert row["a_in_full"] and row["b_in_full"]   # 源在快照里,只是没去读


def test_full_forward_flow_matches_oracle(tmp_path, monkeypatch):
    """⑨随机对拍(seed 569 写死):_full_forward_flow(2T 路归并+轮位
    图)的 (fab, fba) == 把每轮单元全集喂 forward_flow 本体的结果。
    池子里故意放了互为前缀的单元(1.2.3.4 / 1.2.3.40)和「上游某轮
    在、聚合器更晚轮才捡起」的自然生成场景。"""
    import random
    import ipdb._eval.audit as A
    from ipdb._eval.audit import forward_flow
    rng = random.Random(569)
    pool = ([f"23.{i}.{j}.7" for i in range(6) for j in range(12)]
            + ["1.2.3.4", "1.2.3.40", "1.2.3.4x"][:2])
    ks = tmp_path / "keysets-full"
    n_rounds = 4
    per_round = []                      # 语料级真值(直接拿单元集合)
    for _t in range(n_rounds):
        sa = rng.sample(pool, rng.randint(25, 45))
        sb = rng.sample(pool, rng.randint(25, 45))
        per_round.append({"a": set(sa), "b": set(sb)})
    for t, pr in enumerate(per_round):
        _mk_snapshot(ks, f"2026010{t + 1}T000000Z",
                     {s: [f"{u}|blacklist" for u in us]
                      for s, us in pr.items()})
    dirs = sorted(p for p in ks.iterdir() if p.is_dir())
    fab, fba = A._full_forward_flow(dirs, "a", "b")
    oracle = forward_flow(
        [{s: {(u, "blacklist") for u in us} for s, us in pr.items()}
         for pr in per_round], "a", "b")
    assert (fab, fba) == oracle


def test_full_upstream_drops_before_pickup_confirmed(tmp_path, monkeypatch):
    """⑩评审的必须改①例子过全链路:上游轮 1 列出 150 个、轮 2 起
    全下架,聚合器轮 2 才捡起(从不同场过,旧候选剪法整条漏掉)→
    confirmed 且 copier = 聚合器。"""
    import ipdb._eval.audit as A
    monkeypatch.setattr(A, "DERIVED_SOURCES", frozenset())
    monkeypatch.setattr(A, "LINEAGE_ANCHORS", {})
    CO = _snapshot_units("22.1", 200)          # 恒同场,撑过 0.9 线
    NEW = _snapshot_units("21.1", 150)         # 上游轮 1 独有,聚合器轮 2 捡
    ks = tmp_path / "keysets-full"
    _mk_snapshot(ks, "20260101T000000Z",
                 {"u": CO + NEW, "c": CO})
    _mk_snapshot(ks, "20260102T000000Z", {"u": CO, "c": CO + NEW})
    _mk_snapshot(ks, "20260103T000000Z", {"u": CO, "c": CO + NEW})
    res = A.lineage_audit(tmp_path, ks)
    row = next(r for r in res["pairs"] if {r["a"], r["b"]} == {"u", "c"})
    assert row["full_state"] == "confirmed"
    assert row["full_copier"] == "c"           # 聚合器抄上游
    # 行 a/b 字典序(c < u):fab = c→u = 0,fba = u→c = 150
    assert (row["full_fab"], row["full_fba"]) == (0, 150)
    assert res["relations"]["c"][0][0] == "u"


def test_full_source_not_in_latest_snapshot_null_verdict(tmp_path, monkeypatch):
    """⑪一侧源不在最新一轮快照里(语料里有、快照没有):读数全 null、
    full_state None、不冒充 no-relation(评审必须改②;M8 改回写
    no-relation → 本测红);rounds<3 也不追加到这类行;旗标照旧 =
    在不在最新一轮 counts。"""
    import ipdb._eval.audit as A
    monkeypatch.setattr(A, "DERIVED_SOURCES", frozenset())
    monkeypatch.setattr(A, "LINEAGE_ANCHORS", {})
    base, ext_l = _pl("10.9.0", 20), _pl("10.8.0", 20)
    for ts in ("20260801", "20260808"):
        _mk_run(tmp_path, f"{ts}-000000",
                {"u": base, "c": base, "ext": ext_l})
    ks = tmp_path / "keysets-full"
    U = _snapshot_units("24.1", 120)
    C = U[:110] + _snapshot_units("24.2", 10)
    _mk_snapshot(ks, "20260101T000000Z", {"u": U, "c": C})
    res = A.lineage_audit(tmp_path, ks)
    by_pair = {frozenset((r["a"], r["b"])): r for r in res["pairs"]}
    row = by_pair[frozenset(("c", "ext"))]      # ext 不在快照里
    assert row["full_state"] is None and row["full_shared"] is None
    assert row["full_contain_a"] is None and row["full_fab"] is None
    assert row["full_why"] == ["source-not-in-latest-snapshot"]
    assert row["a_in_full"] is True            # c 在最新一轮里
    assert row["b_in_full"] is False           # ext 不在
    row_uc = by_pair[frozenset(("c", "u"))]     # 量过的对照:照旧带 rounds<3
    assert row_uc["full_state"] is not None
    assert "rounds<3" in row_uc["full_why"]


def test_full_skipped_runs_reported(tmp_path, monkeypatch):
    """⑫好坏混合:三轮里坏一轮 meta,审计照跑但 skipped_runs 记下
    坏目录名(评审建议改 1:不算静默)。"""
    import ipdb._eval.audit as A
    monkeypatch.setattr(A, "DERIVED_SOURCES", frozenset())
    monkeypatch.setattr(A, "LINEAGE_ANCHORS", {})
    U = _snapshot_units("25.1", 120)
    C = U[:110] + _snapshot_units("25.2", 10)
    ks = tmp_path / "keysets-full"
    _mk_snapshot(ks, "20260101T000000Z", {"u": U, "c": C})
    _mk_snapshot(ks, "20260102T000000Z", {"u": U, "c": C})
    bad = ks / "20260103T000000Z"
    bad.mkdir()
    (bad / "meta.json").write_text("{not json", encoding="utf-8")
    res = A.lineage_audit(tmp_path, ks)
    assert res["keyset"]["available"] is True
    assert res["n_rounds_full"] == 2
    assert res["keyset"]["skipped_runs"] == ["20260103T000000Z"]


# ── T8(T14 缓议清偿):audit 落盘 model/audit-<ts>.json ──────────

def test_audit_report_persists_model_dir_json(tmp_path, monkeypatch):
    # 落盘件:<out>/model/audit-<ts>.json(ts 形态同 model-*.json 写法),
    # 件含 eval_env;返回值与纯 lineage_audit 位等价(stdout/--json 不变)
    import re
    from ipdb._eval.audit import audit_report, lineage_audit
    base, n1, n2 = _pl("10.0.0", 10), _pl("10.1.0", 5), _pl("10.2.0", 5)
    for i, ts in enumerate(["20260801", "20260808", "20260815", "20260822"]):
        u1 = base + (n1 if i >= 1 else [])
        u2 = base + (n2 if i >= 1 else [])
        c = base + (n1 + n2 if i >= 2 else [])
        _mk_run(tmp_path, f"{ts}-000000", {"u1": u1, "u2": u2, "c": c})
    import ipdb._eval.audit as A
    monkeypatch.setattr(A, "DERIVED_SOURCES", frozenset({"c"}))
    out = tmp_path / "out"  # out_dir 与 model_dir 分置,证明件落在 out_dir/model
    res = audit_report(tmp_path, out_dir=out, eval_env="monthly")
    files = list((out / "model").glob("audit-*.json"))
    assert len(files) == 1
    assert re.fullmatch(r"audit-\d{8}-\d{6}\.json", files[0].name)
    d = json.loads(files[0].read_text())
    assert d["eval_env"] == "monthly"
    assert d["kind"] == "lineage-audit"
    assert d["corpus"]["recommended_derived"] == ["c"]
    # 位等价:返回值即纯函数原样(不加 report_path/eval_env 等落盘侧键)
    assert res == lineage_audit(tmp_path)


def test_audit_report_eval_env_default_from_ip_radar_env(tmp_path, monkeypatch):
    # eval_env 缺省 → __main__.eval_env()(IP_RADAR_EVAL_ENV;S37 裁决①同款)
    from ipdb._eval.audit import audit_report
    monkeypatch.setenv("IP_RADAR_EVAL_ENV", "gate")
    audit_report(tmp_path, out_dir=tmp_path)  # 空历史也可落盘(证在场)
    d = json.loads(next((tmp_path / "model").glob("audit-*.json")).read_text())
    assert (d["eval_env"] == "gate" and d["n_rounds_full"] == 0
            and d["corpus"]["n_rounds"] == 0)


def test_audit_report_without_out_dir_writes_nothing(tmp_path):
    # out_dir=None → 纯读路径,不建目录不落件(历史调用方语义不变)
    from ipdb._eval.audit import audit_report
    res = audit_report(tmp_path)
    assert (res["corpus"]["n_rounds"] == 0 and res["n_rounds_full"] == 0
            and not (tmp_path / "model").exists())


def test_audit_report_pure_read_ignores_invalid_env(tmp_path, monkeypatch):
    # 纯读路径懒解析 eval_env(T8 复审②):out_dir=None 时不得读
    # IP_RADAR_EVAL_ENV——无效值不炸,裸 lineage_audit 可成功则
    # audit_report 纯读也必须成功(不落盘 = 零副作用契约)
    from ipdb._eval.audit import audit_report
    monkeypatch.setenv("IP_RADAR_EVAL_ENV", "bogus")
    res = audit_report(tmp_path)
    assert (res["corpus"]["n_rounds"] == 0 and res["n_rounds_full"] == 0
            and not (tmp_path / "model").exists())


def test_cli_audit_persists_but_json_stdout_unchanged(
        tmp_path, monkeypatch, capsys):
    # CLI 位等价:--audit --json stdout 仍是纯审计 payload(无 eval_env/
    # report_path 等落盘侧键);件落 REPORT_DIR/model 并带 eval_env;
    # #569:--keysets-dir 缺省 = REPORT_DIR/keysets-full(缺目录不报错)
    from types import SimpleNamespace
    import ipdb._eval.__main__ as M
    monkeypatch.setattr(M, "_real_registry", lambda: SimpleNamespace(
        load_db=lambda: None, lookup=lambda ip: {}))
    monkeypatch.setattr(M, "REPORT_DIR", tmp_path)
    monkeypatch.setenv("IP_RADAR_EVAL_ENV", "monthly")
    (tmp_path / "model").mkdir()
    _mk_run(tmp_path / "model", "20260801-000000",
            {"a": _pl("10.0.0", 10)})
    M.main(["--audit", "--json"])
    out = json.loads(capsys.readouterr().out)
    assert out["kind"] == "lineage-audit" and "eval_env" not in out
    assert out["keyset"]["available"] is False
    files = list((tmp_path / "model").glob("audit-*.json"))
    assert len(files) == 1
    assert json.loads(files[0].read_text())["eval_env"] == "monthly"


# ── #731:无 schema 版本的快照轮跳过并记 skipped_runs ─────────────

def _mk_bare_run(ks_dir, run_id, sources_lines):
    """合成一轮「月报裸单元键集」形状的目录:meta.json 可读但没有
    schema.version,行 = 裸单元(无「|类型」)——backend/data/eval/
    keysets/ 就是这个形状(#731 指错目录的复现形状)。"""
    run = ks_dir / run_id
    run.mkdir(parents=True)
    counts = {}
    for src, lines in sources_lines.items():
        counts[src] = len(lines)
        with gzip.open(run / f"{src}.txt.gz", "wb") as gz:
            gz.write(("\n".join(lines) + "\n").encode("utf-8"))
    meta = {"run_id": run_id, "asof": 1_765_000_000.0, "counts": counts}
    (run / "meta.json").write_text(json.dumps(meta), encoding="utf-8")
    return run


def test_full_mixed_unschema_run_skipped(tmp_path, monkeypatch):
    """#731①混合目录(裸单元轮 + 版本 99 轮 + 新口径轮):只量新轮,
    skipped_runs 列名,skipped_reasons 逐轮带原因。"""
    import ipdb._eval.audit as A
    monkeypatch.setattr(A, "DERIVED_SOURCES", frozenset())
    monkeypatch.setattr(A, "LINEAGE_ANCHORS", {})
    U = _snapshot_units("25.1", 120)
    C = U[:110] + _snapshot_units("25.2", 10)
    ks = tmp_path / "keysets-full"
    _mk_bare_run(ks, "20260101T000000Z",
                 {"u": [u.split("|")[0] for u in U],
                  "c": [u.split("|")[0] for u in C]})
    v99 = _mk_snapshot(ks, "20260102T000000Z", {"u": U, "c": C})
    meta = json.loads((v99 / "meta.json").read_text())
    meta["schema"]["version"] = 99
    (v99 / "meta.json").write_text(json.dumps(meta, sort_keys=True),
                                   encoding="utf-8")
    _mk_snapshot(ks, "20260103T000000Z", {"u": U, "c": C})
    res = A.lineage_audit(tmp_path, ks)
    assert res["keyset"]["available"] is True
    assert res["n_rounds_full"] == 1
    assert res["keyset"]["skipped_runs"] == ["20260101T000000Z",
                                             "20260102T000000Z"]
    why = res["keyset"]["skipped_reasons"]
    assert "schema.version" in why["20260101T000000Z"]
    assert "99" in why["20260102T000000Z"]


def test_full_all_unschema_dir_reason_and_cli_nonzero(
        tmp_path, monkeypatch, capsys):
    """#731②全新旧格式目录:纯函数面 available=False、reason 带提示;
    CLI 面报告照落盘、stderr 提示(含 keysets-full 指路)、SystemExit(2),
    不栈崩(改前在 _iter_groups 裸抛 ValueError)。"""
    import pytest
    from types import SimpleNamespace
    import ipdb._eval.audit as A
    import ipdb._eval.__main__ as M
    monkeypatch.setattr(A, "DERIVED_SOURCES", frozenset())
    monkeypatch.setattr(A, "LINEAGE_ANCHORS", {})
    U = _snapshot_units("25.1", 120)
    ks = tmp_path / "keysets"
    _mk_bare_run(ks, "20260101T000000Z",
                 {"u": [u.split("|")[0] for u in U],
                  "c": [u.split("|")[0] for u in U[:110]]})
    res = A.lineage_audit(tmp_path, ks)
    assert res["keyset"]["available"] is False
    assert res["keyset"]["skipped_runs"] == ["20260101T000000Z"]
    assert "keysets-full" in res["keyset"]["reason"]
    assert res["verdict_basis"] == "none"
    monkeypatch.setattr(M, "_real_registry", lambda: SimpleNamespace(
        load_db=lambda: None, lookup=lambda ip: {}))
    monkeypatch.setattr(M, "REPORT_DIR", tmp_path)
    monkeypatch.setenv("IP_RADAR_EVAL_ENV", "monthly")
    (tmp_path / "model").mkdir()
    _mk_run(tmp_path / "model", "20260801-000000", {"a": _pl("10.0.0", 10)})
    with pytest.raises(SystemExit) as ei:
        M.main(["--audit", "--keysets-dir", str(ks)])
    assert ei.value.code == 2
    err = capsys.readouterr().err
    assert "没有可用的新口径快照轮" in err
    assert "keysets-full" in err and "月报裸单元键集" in err
    # 报告件照落盘(证据不灭)
    assert list((tmp_path / "model").glob("audit-*.json"))
    # --json 同一目录:stdout 仍是可解析 payload(rc=2 路径的 json 面)
    with pytest.raises(SystemExit) as ei2:
        M.main(["--audit", "--json", "--keysets-dir", str(ks)])
    assert ei2.value.code == 2
    payload = json.loads(capsys.readouterr().out)
    assert payload["keyset"]["available"] is False
    assert payload["keyset"]["skipped_reasons"]


def test_cli_pure_bad_meta_all_skipped_stays_rc0(
        tmp_path, monkeypatch, capsys):
    """#731 必须改 1(主会话裁定):纯坏 meta 全跳过维持 #569 裁决 ——
    rc 0 + 老口径提示(bad meta.json in …),不进 rc=2 闸门、不打
    「不是月报裸单元键集」误指路;闸门变异回「skipped 非空即 rc 2」
    → 本测红。"""
    from types import SimpleNamespace
    import ipdb._eval.__main__ as M
    monkeypatch.setattr(M, "_real_registry", lambda: SimpleNamespace(
        load_db=lambda: None, lookup=lambda ip: {}))
    monkeypatch.setattr(M, "REPORT_DIR", tmp_path)
    monkeypatch.setenv("IP_RADAR_EVAL_ENV", "monthly")
    (tmp_path / "model").mkdir()
    _mk_run(tmp_path / "model", "20260801-000000", {"a": _pl("10.0.0", 10)})
    ks = tmp_path / "keysets-full"
    run = ks / "20260101T000000Z"
    run.mkdir(parents=True)
    (run / "meta.json").write_text("{not json", encoding="utf-8")
    M.main(["--audit", "--keysets-dir", str(ks)])  # 不抛 SystemExit
    captured = capsys.readouterr()
    assert "bad meta.json in" in captured.out
    assert "裸单元键集" not in captured.out + captured.err
    assert list((tmp_path / "model").glob("audit-*.json"))


def test_full_valid_dir_no_skip_reasons(tmp_path, monkeypatch):
    """#731③正常目录行为不变:skipped_runs 空表、不出 skipped_reasons
    键,审计照旧在新口径轮上出全量读数。"""
    import ipdb._eval.audit as A
    monkeypatch.setattr(A, "DERIVED_SOURCES", frozenset())
    monkeypatch.setattr(A, "LINEAGE_ANCHORS", {})
    U = _snapshot_units("25.1", 120)
    C = U[:110] + _snapshot_units("25.2", 10)
    ks = tmp_path / "keysets-full"
    _mk_snapshot(ks, "20260101T000000Z", {"u": U, "c": C})
    res = A.lineage_audit(tmp_path, ks)
    assert res["keyset"]["available"] is True
    assert res["keyset"]["skipped_runs"] == []
    assert "skipped_reasons" not in res["keyset"]
