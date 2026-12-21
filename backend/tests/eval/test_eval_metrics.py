# backend/test_eval_metrics.py
from ipdb._eval.metrics import (Metric, pairs, field_pairs, _FIELD_KEYS, mc, cg,
    conflict, oc, dead_slot_fill, _effective_votes)
from ipdb._eval.ablation import Snapshot

# baseline: only threatfox on c2-server for 1.1.1.1
BASELINE: Snapshot = {
    "1.1.1.1": {"classifications": {"c2-server": {
        "type": "c2-server", "verdict_conflict": False, "confidence": 50,
        "sources": [{"source": "threatfox"}],
        "details": [{"source": "threatfox", "reliability": 0.60,
                      "verdict": "malicious"}]}}},
    "2.2.2.2": {"classifications": {}},
}
# candidate run: cand ALSO now on c2-server for 1.1.1.1 (corroboration); new
# type phishing for 2.2.2.2 (dead-slot fill).
CANDIDATE: Snapshot = {
    "1.1.1.1": {"classifications": {"c2-server": {
        "type": "c2-server", "verdict_conflict": False, "confidence": 80,
        "sources": [{"source": "threatfox"}, {"source": "cand"}],
        "details": [{"source": "threatfox", "reliability": 0.60,
                      "verdict": "malicious"},
                     {"source": "cand", "reliability": 0.60,
                      "verdict": "malicious"}]}}},
    "2.2.2.2": {"classifications": {"phishing": {
        "type": "phishing", "verdict_conflict": False, "confidence": 50,
        "sources": [{"source": "cand"}],
        "details": [{"source": "cand", "reliability": 0.60,
                      "verdict": "malicious"}]}}},
}

def test_pairs_extracts_ip_type():
    p = pairs(CANDIDATE)
    assert ("1.1.1.1", "c2-server") in p
    assert ("2.2.2.2", "phishing") in p

# ---- #757:field_pairs —— 标量槽源的 (ip, 字段) 证人计数 ----

# 快照形状 = to_dict() 的真子集(本测试只读 field_pairs 读的那些键):
# 合并字段各带 sources[] 归因;as_org=None 钉 to_dict 缺席语义(or-{} 兜底)。
FIELD_SNAP: Snapshot = {
    "1.1.1.1": {
        "country": {"sources": [{"source": "geo_a"}]},
        "asn": {"sources": [{"source": "geo_a"}]},
        "city": {"sources": [{"source": "other"}]},
        "as_org": None,
        "classifications": {},
    },
    "2.2.2.2": {
        "country": {"sources": [{"source": "geo_a"}]},
        "classifications": {"phishing": {"sources": [{"source": "geo_a"}]}},
    },
}


def test_field_pairs_counts_ip_field_attribution():
    # ①源 A 在 ip1 的 country+asn、ip2 的 country 有字段归因 → 3 对;
    # 别人的 city 不计;每 ip 每字段最多 1。
    p = field_pairs(FIELD_SNAP, "geo_a")
    assert p == {("1.1.1.1", "country"), ("1.1.1.1", "asn"),
                 ("2.2.2.2", "country")}


def test_field_pairs_ignores_classification_attribution():
    # ②源只在 classifications[].sources 出现、不在合并字段 → 空集
    # (钉住「读的是字段归因不是分类归因」——变异②读错列表时本条红)。
    snap = {"3.3.3.3": {"classifications": {"phishing": {
        "sources": [{"source": "geo_a"}]}}}}
    assert field_pairs(snap, "geo_a") == set()


def test_field_pairs_keys_match_to_dict():
    # ③键集钉子:_FIELD_KEYS 必须等于 to_dict() 实际序列化的 8 个合并
    # 字段键(防将来 to_dict 改键名时 helper 静默漏数)。
    from ipdb._types import LookupResult, MergedField
    d = LookupResult(
        ip="1.1.1.1", country=MergedField(None, 0), city=MergedField(None, 0),
        asn=MergedField(None, 0), as_name=MergedField(None, 0),
        ip_range=MergedField(None, 0), is_isp=False, classifications={},
    ).to_dict()
    literal = {"country", "city", "asn", "as_name", "ip_range",
               "as_org", "abuse_contact", "org_name"}
    assert _FIELD_KEYS == literal
    assert literal <= set(d)   # to_dict 8 键恒在(缺席槽序列化成 None)


def test_mc_counts_pairs_in_candidate_not_baseline():
    # candidate adds (2.2.2.2, phishing) which baseline lacks -> MC=1 pair.
    m = mc(BASELINE, CANDIDATE, "cand", total_corpus_pairs=2)
    assert m.value == 0.5        # 1 of 2 corpus pairs
    assert m.n == 2

def test_cg_counts_one_to_many_independent_upgrades():
    # (1.1.1.1, c2-server): baseline 1 source (threatfox), candidate 2 (threatfox+cand)
    # -> effective votes 1 -> 2. CG=1.
    m = cg(BASELINE, CANDIDATE, "cand")
    assert m.value == 1 and m.n == 1

def test_cg_shadowed_derived_candidate_gains_nothing():
    # firehol (derived) joins a pair already covered by a stronger non-derived
    # source: dedup_lineage drops it -> effective votes stay 1 -> no gain.
    # The static-group counter would have counted 1 -> 2 (the bug D5 fixes).
    base = {"1.1.1.1": {"classifications": {"spam": {
        "sources": [{"source": "spamhaus"}],
        "details": [{"source": "spamhaus", "reliability": 0.70,
                      "verdict": "malicious"}]}}}}
    cand = {"1.1.1.1": {"classifications": {"spam": {
        "sources": [{"source": "spamhaus"}, {"source": "firehol"}],
        "details": [{"source": "spamhaus", "reliability": 0.70,
                      "verdict": "malicious"},
                     {"source": "firehol", "reliability": 0.55,
                      "verdict": "malicious"}]}}}}
    m = cg(base, cand, "firehol")
    assert m.value == 0

def test_cg_zero_coeff_first_hand_plus_derived_echo_gains_nothing():
    # #522(2026-11-28 丙口径):第一手源 r=0.50 系数恒 0,不抬旗;
    # 更强的派生源(firehol 0.90,dedup_lineage 幸存)也不算票——旗仍
    # False,cg=0。旧判式(谱系去重后源数 1->2,本测试曾钉 cg=1)被
    # #522 取代。变异①(判式回退只数池大小 1->2)→ 本测试红;变异②③
    # 下两侧资格票都不足两票,本测试恒绿(红证见变异表)。
    base = {"1.1.1.1": {"classifications": {"spam": {
        "sources": [{"source": "spamhaus"}],
        "details": [{"source": "spamhaus", "reliability": 0.50,
                      "verdict": "malicious"}]}}}}
    cand = {"1.1.1.1": {"classifications": {"spam": {
        "sources": [{"source": "spamhaus"}, {"source": "firehol"}],
        "details": [{"source": "spamhaus", "reliability": 0.50,
                      "verdict": "malicious"},
                     {"source": "firehol", "reliability": 0.90,
                      "verdict": "malicious"}]}}}}
    m = cg(base, cand, "firehol")
    assert m.value == 0                 # #522:零系数第一手 + 派生回声 ≠ 印证

def test_cg_no_gain_when_already_corroborated():
    # Pair already at 2 independent votes: a third vote adds no NEW
    # corroboration (crossing only, not raw vote delta).
    base = {"1.1.1.1": {"classifications": {"spam": {
        "sources": [{"source": "spamhaus"}, {"source": "threatfox"}],
        "details": [{"source": "spamhaus", "reliability": 0.70,
                      "verdict": "malicious"},
                     {"source": "threatfox", "reliability": 0.60,
                      "verdict": "malicious"}]}}}}
    cand = {"1.1.1.1": {"classifications": {"spam": {
        "sources": [{"source": "spamhaus"}, {"source": "threatfox"},
                     {"source": "urlhaus"}],
        "details": [{"source": "spamhaus", "reliability": 0.70,
                      "verdict": "malicious"},
                     {"source": "threatfox", "reliability": 0.60,
                      "verdict": "malicious"},
                     {"source": "urlhaus", "reliability": 0.60,
                      "verdict": "malicious"}]}}}}
    m = cg(base, cand, "urlhaus")
    assert m.value == 0

def test_cg_two_derived_alone_not_corroborated():
    # All-derived pair WITHOUT an anchor: 旧语义(grill Q2 2026-10-11
    # 「纯 derived 组互证仍算 corroborated」,本测试曾钉 cg=1)被 #522
    # (2026-11-28 丙口径)取代——两个聚合器抄同一批上游,不是两票;
    # 生产旗判式 = _logodds.corroborated_after_dedup。变异③(去掉
    # 「非派生」条件)→ 本测试红。
    base = {"1.1.1.1": {"classifications": {"spam": {
        "sources": [{"source": "firehol"}],
        "details": [{"source": "firehol", "reliability": 0.60,
                      "verdict": "malicious"}]}}}}
    cand = {"1.1.1.1": {"classifications": {"spam": {
        "sources": [{"source": "firehol"}, {"source": "ipsum"}],
        "details": [{"source": "firehol", "reliability": 0.60,
                      "verdict": "malicious"},
                     {"source": "ipsum", "reliability": 0.60,
                      "verdict": "malicious"}]}}}}
    m = cg(base, cand, "ipsum")
    assert m.value == 0                 # #522:纯 derived 互证不再亮旗


def test_eval_corroborated_flag_matches_production():
    """对拍钉子(#522 变异④返工版):走评测侧自己的闸函数 cg 本尊
    (_eval.metrics,与生产 _assess_classification 同一组证据),逐景断言
    「cg 的跨越结果 = 生产旗的 False→True 转变」;另对每组断言
    corroborated_after_dedup(_group_pool(…)) == 生产旗。变异:把
    metrics.cg 改回旧写法(有效票 1→≥2)→ 本测试在纯派生/零系数/
    第一手+派生三景红。"""
    from datetime import datetime, timezone, timedelta
    from ipdb._eval.metrics import _group_pool, cg
    from ipdb._logodds import corroborated_after_dedup
    from ipdb._merge import _assess_classification
    from ipdb._types import EvidenceObservation
    fs = (datetime.now(timezone.utc) - timedelta(days=1)).isoformat()

    def obs(src, r, verdict="malicious"):
        return EvidenceObservation(source=src, classification_type="spam",
                                   verdict=verdict, reliability=r,
                                   first_seen=fs, confidence=None,
                                   malware_name=None, extra={})

    def snap(grp, ip="1.1.1.1"):
        """生产 _assess_classification 结果 → lookup to_dict 形状快照。"""
        ca = _assess_classification(grp)
        return {ip: {"classifications": {"spam": {
            "type": "spam", "verdict": ca.verdict, "detected": True,
            "corroborated": ca.corroborated, "details": ca.details,
            "sources": [{"source": s.source} for s in ca.sources]}}}}

    # (名, 基线组, 候选组, 候选源):候选源 = 候选组新增的证人
    scenarios = [
        ("two_first_hand", [obs("threatfox", 0.85)],
         [obs("threatfox", 0.85), obs("abuseipdb", 0.75)], "abuseipdb"),
        ("pure_derived", [obs("otx", 0.55)],
         [obs("otx", 0.55), obs("otx_subscribed", 0.55)], "otx_subscribed"),
        ("zero_coeff_lift", [obs("threatfox", 0.50)],
         [obs("threatfox", 0.50), obs("tweetfeed", 0.50)], "tweetfeed"),
        ("first_hand_plus_derived", [obs("abuseipdb", 0.80)],
         [obs("abuseipdb", 0.80), obs("otx", 0.90)], "otx"),  # 原用 ziyadnz,2026-12-02 撤源换同形 otx
        ("derived_no_dilute", [obs("abuseipdb", 0.80), obs("spamhaus", 0.70)],
         [obs("abuseipdb", 0.80), obs("spamhaus", 0.70), obs("otx", 0.90)],
         "otx"),  # 原用 ziyadnz,2026-12-02 撤源换同形 otx
        ("accusing_plus_archive", [obs("threatfox", 0.85)],
         [obs("threatfox", 0.85), obs("stopforumspam", 0.70, "informational")],
         "stopforumspam"),
    ]
    for name, base_grp, cand_grp, cand_src in scenarios:
        base_ca = _assess_classification(base_grp)
        cand_ca = _assess_classification(cand_grp)
        base_snap, cand_snap = snap(base_grp), snap(cand_grp)
        # 旗本身:评测取池函数(cg 同款取池)算旗 vs 生产旗
        for snap_d, ca in ((base_snap, base_ca), (cand_snap, cand_ca)):
            assert corroborated_after_dedup(
                _group_pool(snap_d, "1.1.1.1", "spam")) == ca.corroborated, name
        # cg 的跨越 = 生产旗的 False→True 转变(评测闸与生产同判)
        expected = 1 if (not base_ca.corroborated
                         and cand_ca.corroborated) else 0
        m = cg(base_snap, cand_snap, cand_src)
        assert m.value == expected, (name, m.value, expected)


def test_cg_derived_pair_qualifying_zero_both_sides_still_zero():
    # greensnow+firehol 都是派生源:新判式下两侧资格票都是 0,cg 恒 0。
    # 本用例不再检验镜像对去重(那由 test_logodds.py::
    # test_dedup_lineage_pure_derived_mirror_pair 钉);留作「纯派生对
    # 永不亮旗、加票不涨 cg」的钉子(#522)。
    base = {"1.1.1.1": {"classifications": {"blacklist": {
        "sources": [{"source": "greensnow"}],
        "details": [{"source": "greensnow", "reliability": 0.60,
                      "verdict": "malicious"}]}}}}
    cand = {"1.1.1.1": {"classifications": {"blacklist": {
        "sources": [{"source": "greensnow"}, {"source": "firehol"}],
        "details": [{"source": "greensnow", "reliability": 0.60,
                      "verdict": "malicious"},
                     {"source": "firehol", "reliability": 0.50,
                      "verdict": "malicious"}]}}}}
    m = cg(base, cand, "firehol")
    assert m.value == 0

def test_effective_votes_informational_detail_not_counted():
    # EV-F1:存档票只展示不计分——2 details 其中 1 条 informational
    # -> 有效票 1 而非 2(镜像生产 corroboration,spec 2026-09-06 决策 8)。
    snap = {"1.1.1.1": {"classifications": {"c2-server": {
        "sources": [{"source": "threatfox"}, {"source": "urlhaus"}],
        "details": [{"source": "threatfox", "reliability": 0.60,
                      "verdict": "malicious"},
                    {"source": "urlhaus", "reliability": 0.60,
                     "verdict": "informational"}]}}}}
    assert _effective_votes(snap, "1.1.1.1", "c2-server") == 1

def test_effective_votes_missing_verdict_key_not_counted():
    # #529 裁决 2026-11-28:detail 缺 verdict 键 = 不算指控(宁少算;
    # 旧口径兑底 malicious,九处收成 accusation.is_accusation 后统一)。
    snap = {"1.1.1.1": {"classifications": {"c2-server": {
        "sources": [{"source": "threatfox"}, {"source": "urlhaus"}],
        "details": [{"source": "threatfox", "reliability": 0.60},
                    {"source": "urlhaus", "reliability": 0.60}]}}}}
    assert _effective_votes(snap, "1.1.1.1", "c2-server") == 0
    # 混合组:显式 malicious 仍计,缺键的同组证人剔除后不拖累有效票
    mixed = {"1.1.1.1": {"classifications": {"c2-server": {
        "sources": [{"source": "threatfox"}, {"source": "urlhaus"}],
        "details": [{"source": "threatfox", "reliability": 0.60,
                      "verdict": "malicious"},
                    {"source": "urlhaus", "reliability": 0.60}]}}}}
    assert _effective_votes(mixed, "1.1.1.1", "c2-server") == 1

def test_cg_pure_archive_cooccurrence_gains_nothing():
    # EV-F1:纯存档↔存档共现——有效票 0 -> 0,cg 无 gain;无过滤时
    # 会是 1 -> 2,经 CG 闸门误挣 POSITIVE-VERIFIED(verdict.verified = cg_hi)。
    base = {"1.1.1.1": {"classifications": {"c2-server": {
        "sources": [{"source": "threatfox"}],
        "details": [{"source": "threatfox", "reliability": 0.60,
                      "verdict": "informational"}]}}}}
    cand = {"1.1.1.1": {"classifications": {"c2-server": {
        "sources": [{"source": "threatfox"}, {"source": "urlhaus"}],
        "details": [{"source": "threatfox", "reliability": 0.60,
                      "verdict": "informational"},
                    {"source": "urlhaus", "reliability": 0.60,
                     "verdict": "informational"}]}}}}
    m = cg(base, cand, "urlhaus")
    assert m.value == 0

def test_dead_slot_fill_detects_new_type():
    # baseline had no phishing anywhere; candidate adds it.
    m = dead_slot_fill(BASELINE, CANDIDATE)
    assert m.value == 1          # 1 new type filled
    assert "phishing" in m.detail

def test_conflict_counts_newly_conflicted_pairs():
    base = {"1.1.1.1": {"classifications": {"x": {"verdict_conflict": False, "sources": []}}}}
    cand = {"1.1.1.1": {"classifications": {"x": {"verdict_conflict": True,  "sources": []}}}}
    m = conflict(base, cand)
    assert m.value == 1 and m.n == 1


class _DirFakeSource:
    """目录源最小桩:_path=目录(§3c),query 走内存表——钉 compute_other_distribution
    的目录面(2026-11-22 评审 P1:此前 is_file() 守卫对目录源恒返 {})。"""
    def __init__(self, d, table):
        self._path = d
        self._table = table
    def query(self, ip):
        return self._table.get(ip)
    def member_networks(self):
        # #1674 T6 PR-A:替身表键即成员(两面同集合,快照面跟随开关)。
        return iter(self._table.keys())


def test_other_distribution_directory_source(tmp_path):
    from ipdb._eval.metrics import compute_other_distribution
    import random as _random
    d = tmp_path / "dirsrc"
    d.mkdir()
    (d / "a.txt").write_text("1.1.1.1\n2.2.2.2\n")
    (d / "b.txt").write_text("3.3.3.3\n4.4.4.4\n")
    table = {ip: [{"classification_type": "scanner"}] for ip in
             ("1.1.1.1", "2.2.2.2", "3.3.3.3", "4.4.4.4")}
    counts = compute_other_distribution(_DirFakeSource(d, table),
                                        rng=_random.Random(7))
    assert counts == {"scanner": 4}


def test_other_distribution_missing_source_empty():
    from ipdb._eval.metrics import compute_other_distribution
    assert compute_other_distribution(None) == {}
    class _Bare:
        pass
    assert compute_other_distribution(_Bare()) == {}


def test_other_distribution_new_format_nested_payloads(tmp_path, monkeypatch):
    monkeypatch.delenv("IP_RADAR_EVAL_PARSER_FACE", raising=False)  # 旧面读法钉住(#1674 T6 PR-A)
    """步 2 返工 5(评审,读码结论先复现红):新格式嵌套库上
    source.query(ip) 回「记录列表、每元素 = 一个载荷」,而多证据源的
    载荷本身是证据列表——逐元素 .get("classification_type") 会把类型
    全记成 "blacklist",单源评测 other% 静默算错。改后平铺一层再取
    (改后平铺一层再取,展开函数 = _registry.expand_payloads,#654 起
    两处共用一份)。"""
    import random as _random
    from ipdb import _registry
    from ipdb._eval.metrics import compute_other_distribution
    from ipdb._sources._lmdb import rebuild_lmdb

    proto = {s.name: type(s) for s in _registry.sources()}
    inst = proto["abuseipdb"](tmp_path)
    (tmp_path / "abuseipdb.txt").write_text("1.0.0.5\n1.0.0.99\n")
    rebuild_lmdb(iter([
        ("1.0.0.0/20", [{"classification_type": "abuse-reports",
                         "verdict": "malicious", "reliability": 0.9}]),
        ("1.0.0.5", [{"classification_type": "abuse-reports",
                      "verdict": "malicious", "reliability": 0.99}]),
        ("1.0.0.99", [{"classification_type": "abuse-reports",
                       "verdict": "malicious", "reliability": 0.99}]),
    ]), inst._lmdb_base, on_commit=lambda e, d: None)
    inst.load()
    counts = compute_other_distribution(inst, rng=_random.Random(7))
    assert counts == {"abuse-reports": 2}


def test_other_distribution_first_typed_evidence_wins(tmp_path):
    """#654 评审建议 1:异构证据序列上「第一个非空类型胜出」。旧的自抄
    循环内层 break 后外层继续跑,后面一条缺类型的证据会把类型改写成空
    (记成 "blacklist");多条类型不同时取最后一条。现在与查询接口同一份
    展开,取第一条非空类型就停(新格式多条覆盖记录窄在前,第一条 = 代表
    记录,与 _registry.ingest 只从代表记录收字段同向)。"""
    import random as _random
    from ipdb._eval.metrics import compute_other_distribution

    d = tmp_path / "d"
    d.mkdir()
    (d / "a.txt").write_text("1.1.1.1\n")
    rng = _random.Random(1)
    table = {"1.1.1.1": [{"classification_type": "scanner"}, {}]}
    assert compute_other_distribution(_DirFakeSource(d, table), rng=rng) == {"scanner": 1}
    table = {"1.1.1.1": [[{"classification_type": "a"}], {"classification_type": "b"}]}
    assert compute_other_distribution(_DirFakeSource(d, table), rng=rng) == {"a": 1}


def test_other_distribution_uses_registry_expander(tmp_path, monkeypatch):
    """#654 评审建议 2:平铺规则只此一份——compute_other_distribution 必须
    调 _registry.expand_payloads(有人把平铺循环抄回 metrics.py 时本条红;
    只钉行为的用例对「又抄一份」是看不见的)。"""
    import random as _random
    from ipdb import _registry
    from ipdb._eval.metrics import compute_other_distribution

    d = tmp_path / "d"
    d.mkdir()
    (d / "a.txt").write_text("1.1.1.1\n")
    calls = []
    real = _registry.expand_payloads

    def _spy(records):
        calls.append(len(records))
        return real(records)

    monkeypatch.setattr(_registry, "expand_payloads", _spy)
    table = {"1.1.1.1": [[{"classification_type": "a"}], {"classification_type": "b"}]}
    counts = compute_other_distribution(_DirFakeSource(d, table),
                                        rng=_random.Random(1))
    assert counts == {"a": 1}
    assert calls, "compute_other_distribution 没有调 _registry.expand_payloads"


def test_other_distribution_skips_invalid_ips_and_counts_them(tmp_path, monkeypatch):
    """#747 查询层第二道闸:非法 IP 键不许进 source.query(→ ip_to_int,
    12 月月轮 all 腿 AddressValueError: Octet 460 (> 255) in '460.0.3.4'
    判例);跳过计数进返回结构 _invalid_ips,不静默。采样器经 monkeypatch
    定点绕过(采样层自己的守卫由 test_eval_corpus 钉),单测查询闸。"""
    import ipaddress as _ipa
    import random as _random
    from ipdb._eval import corpus as corpus_mod
    from ipdb._eval.metrics import compute_other_distribution

    d = tmp_path / "d"
    d.mkdir()
    (d / "a.txt").write_text("1.1.1.1\n")
    queried: list[str] = []

    class _Q:
        _path = d
        def query(self, ip):
            queried.append(ip)
            if ip == "460.0.3.4":   # 生产 ip_to_int 同款炸法
                raise _ipa.AddressValueError("Octet 460 (> 255)")
            return [{"classification_type": "scanner"}]

    monkeypatch.setattr(corpus_mod, "sample_source_ips",
                        lambda source, n, rng=None, **kw: ["460.0.3.4", "1.1.1.1"])
    counts = compute_other_distribution(_Q(), rng=_random.Random(1))
    assert counts == {"scanner": 1, "_invalid_ips": 1}
    assert queried == ["1.1.1.1"]          # 非法键从未到查询层


def test_other_pct_excludes_invalid_ips_counter():
    """#747:_invalid_ips 是跳过计数不是类型票,other% 分子分母都不收。"""
    from ipdb._eval.metrics import other_pct
    m = other_pct({"scanner": 3, "other": 1, "_invalid_ips": 2})
    assert m.value == 0.25 and m.n == 4


def test_other_pct_empty_distribution_n_is_zero():
    """评审建议 1:空分布 n=0(11 月工件判例),or-1 兜底只进分母防除零,
    不泄进 n——n 在 MD 表里读作「数了多少行」,空样本必须报 0。"""
    from ipdb._eval.metrics import other_pct
    m = other_pct({})
    assert m.value == 0.0 and m.n == 0


# ---- 详情增量读数 detail_increment_readout(ADR 0027 决策 1 票 3;
#      设计稿 detail-increment-design.md §2.2 推荐定义、§2.4 tags 不计)----
# 归一规则单一真源在 _detail_summary(家族词元/last_seen 语义/阈值),此处
# 只钉评估面的接缝:分母口径、收窄分母、除零口径、独占地址不进分母。

from ipdb._eval.metrics import detail_increment_readout


def _cls(details):
    """classification 块的最小真形(to_dict 子集;sources[] = details 去重)。"""
    srcs = sorted({d["source"] for d in details})
    return {"type": "c2-server", "verdict_conflict": False,
            "confidence": 50,
            "sources": [{"source": s} for s in srcs],
            "details": details}


def test_di_family_zero_on_repost_echo():
    """转载回声:两源同家族(mirai 转载,前缀方言 win.mirai 同词元)
    → DI_family = 0;分母收窄后仍报收窄值(n=1)与共享分母(1)。"""
    baseline = {"1.1.1.1": {"classifications": {"c2-server": _cls(
        [{"source": "urlhaus", "malware_name": "mirai"}])}}}
    candidate = {"1.1.1.1": {"classifications": {"c2-server": _cls(
        [{"source": "urlhaus", "malware_name": "mirai"},
         {"source": "threatfox", "malware_name": "Win.Mirai"}])}}}
    out = detail_increment_readout(baseline, candidate, "threatfox", 30)
    assert out["DI_family"].value == 0.0
    assert out["DI_family"].n == 1
    assert out["DI_family"].detail == {"shared_denominator": 1,
                                       "family_hits": 0}


def test_di_family_new_token_counts():
    """候选词元(threatfox win.vidar)不在 others 并集(urlhaus mirai)
    → 计 1;收窄分母 = 候选带家族名的地址数。"""
    baseline = {"1.1.1.1": {"classifications": {"c2-server": _cls(
        [{"source": "urlhaus", "malware_name": "mirai"}])}}}
    candidate = {"1.1.1.1": {"classifications": {"c2-server": _cls(
        [{"source": "urlhaus", "malware_name": "mirai"},
         {"source": "threatfox", "malware_name": "win.vidar"}])}}}
    out = detail_increment_readout(baseline, candidate, "threatfox", 30)
    assert out["DI_family"].value == 1.0
    assert out["DI_family"].n == 1
    assert out["DI_family"].detail == {"shared_denominator": 1,
                                       "family_hits": 1}


def test_di_zero_detail_source_all_zeros_no_divide_by_zero():
    """零详情源(只有三件套):三个数全 0;收窄分母 = 0 不除零
    (口径:分母 0 → value 0.0,n 报真数,other_pct 同例)。"""
    baseline = {"1.1.1.1": {"classifications": {"c2-server": _cls(
        [{"source": "firehol"}])}}}
    candidate = {"1.1.1.1": {"classifications": {"c2-server": _cls(
        [{"source": "firehol"}, {"source": "cand"}])}}}
    out = detail_increment_readout(baseline, candidate, "cand", 30)
    assert out["DI_family"].value == 0.0
    assert out["DI_family"].n == 0
    assert out["DI_family"].detail == {"shared_denominator": 1,
                                       "family_hits": 0}
    assert out["DI_time_earlier_first_seen"].value == 0.0
    assert out["DI_time_earlier_first_seen"].n == 1
    assert out["DI_time_later_last_seen"].value == 0.0
    assert out["DI_time_later_last_seen"].n == 1


def test_di_earlier_first_seen_threshold_30_in_29_out():
    """更早首见 ≥30 天计入(整 30 天在窗内);29 天不计(宁少算)。"""
    def _pair(oth_day):
        baseline = {"1.1.1.1": {"classifications": {"c2-server": _cls(
            [{"source": "urlhaus",
              "first_seen": f"2026-01-{oth_day}T00:00:00Z"}])}}}
        candidate = {"1.1.1.1": {"classifications": {"c2-server": _cls(
            [{"source": "urlhaus",
              "first_seen": f"2026-01-{oth_day}T00:00:00Z"},
             {"source": "threatfox",
              "first_seen": "2026-01-01T00:00:00Z"}])}}}
        return detail_increment_readout(baseline, candidate,
                                        "threatfox", 30)
    assert _pair("31")["DI_time_earlier_first_seen"].value == 1.0  # 早 30 天
    assert _pair("30")["DI_time_earlier_first_seen"].value == 0.0  # 早 29 天


def test_di_last_seen_semantics_source_first_seen_is_last_seen():
    """single_timestamp_means=="last_seen" 源(abuseipdb,真注册表声明,
    不打桩):它的 first_seen 是「最近见到」——不参与更早首见,参与
    更晚末见(与 _logodds 合并钟同规则)。"""
    oth = [{"source": "urlhaus", "first_seen": "2026-01-01T00:00:00Z",
            "last_seen": "2026-05-01T00:00:00Z"}]
    baseline = {"1.1.1.1": {"classifications": {"c2-server": _cls(oth)}}}
    cand_ab = [{"source": "abuseipdb", "first_seen": "2026-06-01T00:00:00Z"}]
    candidate = {"1.1.1.1": {"classifications": {"c2-server": _cls(oth + cand_ab)}}}
    out = detail_increment_readout(baseline, candidate, "abuseipdb", 30)
    # 单时间戳=末见语义:不比首见(哪怕它比 others 首见早得多)
    assert out["DI_time_earlier_first_seen"].value == 0.0
    # 但 2026-06-01 比 others 末见 2026-05-01 晚 31 天 → 计入更晚末见
    assert out["DI_time_later_last_seen"].value == 1.0
    assert out["DI_time_later_last_seen"].detail == {
        "later_last_seen_hits": 1}


def test_di_exclusive_addresses_stay_out_of_denominator():
    """候选独占地址不进分母(设计稿 §2.2:那里的详情按定义全是新的,
    归独占率回答)——独占 ip 上再 novel 的家族/时间也不翻转读数。"""
    baseline = {"1.1.1.1": {"classifications": {"c2-server": _cls(
        [{"source": "firehol"}])}}}
    shared = [{"source": "firehol"}, {"source": "cand"}]
    exclusive = [{"source": "cand", "malware_name": "never_seen_elsewhere",
                  "first_seen": "2020-01-01T00:00:00Z",
                  "last_seen": "2026-12-01T00:00:00Z"}]
    candidate = {
        "1.1.1.1": {"classifications": {"c2-server": _cls(shared)}},
        "9.9.9.9": {"classifications": {"c2-server": _cls(exclusive)}},
    }
    out = detail_increment_readout(baseline, candidate, "cand", 30)
    assert out["DI_family"].detail["shared_denominator"] == 1
    assert out["DI_time_earlier_first_seen"].n == 1
    assert out["DI_time_later_last_seen"].n == 1
    assert out["DI_time_earlier_first_seen"].value == 0.0
    assert out["DI_time_later_last_seen"].value == 0.0
    assert out["DI_family"].value == 0.0


def test_other_distribution_parser_face_samples_members(tmp_path):
    """compute_other_distribution 接 parser_face(#1674 T6 PR-B):True
    时采样走 member_networks(替身成员与原始件刻意不同集合,采到成员
    面 = 参数真的透传到了 sample_source_ips)。"""
    import random as _random
    from ipdb._eval.metrics import compute_other_distribution

    raw = tmp_path / "raw.txt"
    raw.write_text("203.0.113.1\n")   # 只在旧正则面

    class _M:
        name = "pf"
        _path = raw
        classification_type = "blacklist"

        def member_networks(self):
            yield "198.51.100.7/32"   # 只在解析器面

        def query(self, ip):
            return {"classification_type": "scanner"}

    counts = compute_other_distribution(_M(), rng=_random.Random(0),
                                        parser_face=True)
    assert counts == {"scanner": 1}
