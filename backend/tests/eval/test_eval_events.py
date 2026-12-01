import pytest

from ipdb._eval import config
from ipdb._eval.events import extract_events, independent, market_rates, \
    same_republish_chain
from ipdb._eval.pairwise import pairwise_oc, source_pair_sets


def _snap(rows):
    snap = {}
    for ip, ctype, srcs in rows:
        ca = snap.setdefault(ip, {}).setdefault(
            "classifications", {}).setdefault(ctype, {})
        ca["sources"] = [{"source": s, "value": True, "reliability": 0.5,
                          "authoritative": False} for s in srcs]
    return snap


def test_independent_respects_lineage_cluster():
    oc = {}   # no OC overlap at all
    # #662 后仍真:同链判式已改有向可达(祖先/后代),spamhaus 与 ciarm
    # 只是同一转载者 ziyadnz 的两个上游,兄弟互相独立。
    assert independent("spamhaus", "ciarm", oc)
    assert not independent("firehol", "ipsum", oc)     # same cluster
    assert independent("firehol", "ciarm", oc)


def test_independent_respects_oc_bar():
    oc = {frozenset({"a", "b"}): config.OC_EXCLUSION,
          frozenset({"a", "c"}): config.OC_EXCLUSION + 1e-9}
    assert independent("a", "b", oc)          # at bar -> independent (<=)
    assert not independent("a", "c", oc)      # above bar -> dependent


def test_independent_respects_republish_chain():
    """#464 卡2上半:转载链上互不独立(评测读生产 republishes 声明,
    registry 灌装后的现行表)。"""
    oc = {}
    assert not independent("ustc_blackip", "spamhaus", oc)
    assert not independent("spamhaus", "ustc_blackip", oc)       # 对称
    assert not independent("ustc_blackip", "emerging_threats", oc)
    assert not independent("x4bnet_vpn", "protonvpn", oc)
    assert not independent("danmeuk_tor", "tor_exits", oc)
    assert not independent("firehol", "greensnow", oc)           # 原锚仍闭
    assert independent("ustc_blackip", "abuseipdb", oc)          # 链外仍独立
    assert same_republish_chain("ziyadnz", "ciarm")             # #641(2026-11-29)
    assert not independent("ziyadnz", "ciarm", oc)
    assert same_republish_chain("ziyadnz", "spamhaus")          # #662(2026-11-30)有向可达:转载者→上游
    assert not independent("ziyadnz", "spamhaus", oc)
    assert same_republish_chain("ziyadnz", "ipsum")             # #662(2026-11-30)
    # 下面这条在判式改前也过:两者同在 aggregated-threat 簇,簇判先于
    # 转载链判就返 False——钉住 ipsum 边的只有上面 same_republish_chain 那条
    assert not independent("ziyadnz", "ipsum", oc)
    assert same_republish_chain("ziyadnz", "gorkemgun_sgb_blocklist")  # #687(2026-11-30)
    assert not independent("ziyadnz", "gorkemgun_sgb_blocklist", oc)
    # 兄弟不相连(#662 判式改有向可达):ziyadnz 抄 spamhaus、ipsum、
    # ciarm 三家互相独立的源,这些上游对之间无声明边。ET 与 ziyadnz
    # 原也只靠都抄 spamhaus 成兄弟(#662 钉 not same_chain);#665
    # (2026-12-01)给 ziyadnz→ET 直接声明边后不再是兄弟对。
    assert not same_republish_chain("spamhaus", "ciarm")
    assert independent("spamhaus", "ciarm", oc)
    assert not same_republish_chain("spamhaus", "ipsum")
    assert independent("spamhaus", "ipsum", oc)
    assert same_republish_chain("ziyadnz", "emerging_threats")  # #665(2026-12-01)直接声明边
    assert not independent("ziyadnz", "emerging_threats", oc)


def test_same_republish_chain_is_directed_reachability(monkeypatch):
    """#662(2026-11-30):同链判式 = 沿 republishes 边有向可达(祖先/
    后代任一方向),不再是无向连通——同一转载者的两个上游是兄弟,
    互相独立;兄弟转载者的上游也各自独立。"""
    monkeypatch.setattr("ipdb._logodds.LINEAGE_ANCHORS",
                        {"z": ("u1", "u2"), "w": ("u1", "v")})
    assert same_republish_chain("z", "u1")       # 转载者→上游
    assert same_republish_chain("u1", "z")       # 接口对称(祖先/后代任一方向)
    assert not same_republish_chain("u1", "u2")   # 兄弟:同一转载者的两个上游
    assert not same_republish_chain("z", "w")     # 兄弟转载者不相连
    assert not same_republish_chain("v", "u2")    # 不同转载者的上游之间
    monkeypatch.setattr("ipdb._logodds.LINEAGE_ANCHORS",
                        {"a": ("b",), "b": ("c",)})
    assert same_republish_chain("a", "c")         # 传递(祖先/后代跨多边)


def test_same_republish_chain_transitive_reach(monkeypatch):
    """传递可达(#464 卡2上半;#662 改有向可达后仍真:a→b、b→c ⇒
    a~c);链外源不相连;空表恒独立;平凡同源 False(谓词只对成对
    证人有意义)。"""
    monkeypatch.setattr("ipdb._logodds.LINEAGE_ANCHORS",
                        {"a": ("b",), "b": ("c",)})
    assert same_republish_chain("a", "b")
    assert same_republish_chain("a", "c")      # 传递
    assert same_republish_chain("c", "a")      # 对称(祖先/后代任一方向)
    assert not same_republish_chain("a", "z")   # 链外
    assert not same_republish_chain("a", "a")   # 平凡
    monkeypatch.setattr("ipdb._logodds.LINEAGE_ANCHORS", {})
    assert not same_republish_chain("a", "b")   # 空表 = 无声明无闭包


def test_monopoly_ctype_excluded_from_counts():
    # tor asserted only by tor_exits -> monopoly. scanner: a and b each
    # assert 5 pairs sharing exactly 1 -> OC(a,b)=1/5=0.2 <= 0.30.
    # (NB: pair sets smaller than 4 can never clear the OC bar — shared>=1
    # forces OC >= 1/min — so every fixture here keeps min side >= 4.)
    rows = [("1.1.1.1", "tor", ["tor_exits"]),
            ("2.2.2.2", "tor", ["tor_exits"]),
            ("10.0.0.1", "scanner", ["a", "b"])]
    rows += [(f"10.0.1.{i}", "scanner", ["a"]) for i in range(4)]
    rows += [(f"10.0.2.{i}", "scanner", ["b"]) for i in range(4)]
    snap = _snap(rows)
    ev = extract_events(snap, pairwise_oc(source_pair_sets(snap)))
    assert ev.monopoly_ctypes == {"tor"}
    tor = ev.per_source["tor_exits"]
    assert (tor.n, tor.k) == (0, 0)           # monopoly -> no signal
    a = ev.per_source["a"]
    assert (a.n, a.k) == (5, 1)               # 5 scanner pairs, 1 corroborated


def test_dependent_only_overlap_counts_n_not_k():
    # f1's only co-asserter is ipsum (same lineage cluster -> not eligible);
    # f5's co-asserter ciarm has 4 pairs sharing 1 -> OC 0.25 <= 0.30.
    snap = _snap([("f1.example", "blacklist", ["firehol", "ipsum"]),
                  ("f2.example", "blacklist", ["firehol"]),
                  ("f3.example", "blacklist", ["firehol"]),
                  ("f4.example", "blacklist", ["firehol"]),
                  ("f5.example", "blacklist", ["firehol", "ciarm"]),
                  ("c2.example", "blacklist", ["ciarm"]),
                  ("c3.example", "blacklist", ["ciarm"]),
                  ("c4.example", "blacklist", ["ciarm"])])
    ev = extract_events(snap, pairwise_oc(source_pair_sets(snap)))
    fh = ev.per_source["firehol"]
    # f1 corroborated only by ipsum (same cluster) -> n yes k no;
    # f2-f4 solo -> n yes k no; f5 corroborated by ciarm -> k yes
    assert (fh.n, fh.k) == (5, 1)


def test_market_rates_leave_one_out_and_smoothing():
    # x: 5 pairs (s1 + 4 solo), y: 4 pairs, z: 5 pairs; x-y share s1,
    # y-z share s6; OC(x,y)=1/4=0.25, OC(y,z)=1/4=0.25 -> both eligible.
    rows = [("s1", "t", ["x", "y"]), ("s6", "t", ["y", "z"]),
            ("y1", "t", ["y"]), ("y2", "t", ["y"])]
    rows += [(f"x{i}", "t", ["x"]) for i in range(4)]
    rows += [(f"z{i}", "t", ["z"]) for i in range(4)]
    snap = _snap(rows)
    ev = extract_events(snap, pairwise_oc(source_pair_sets(snap)))
    full = market_rates(ev)
    # x n=5 k=1; y n=4 k=2; z n=5 k=1 -> N=14 K=4
    assert full["t"] == pytest.approx((4 + 0.5) / (14 + 1))
    loo_x = market_rates(ev, leave_out="x")
    # without x: N=9 (y 4 + z 5), K=3
    assert loo_x["t"] == pytest.approx((3 + 0.5) / (9 + 1))


def test_independent_greensnow_clusters_with_firehol():
    # greensnow joined the aggregated-threat lineage (spec 2026-09-02-brief §5.1): same
    # cluster ⇒ not independent, even at zero overlap.
    assert not independent("firehol", "greensnow", {})
