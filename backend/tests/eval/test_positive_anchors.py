# backend/tests/eval/test_positive_anchors.py
"""阳性锚清单 schema 钉(#350):清单进仓库的形状/成员/出处纪律。

运行时消费面只守所需键(positive_recall.load_positive_anchors 坏件照
炸,不装假零);细钉在本文件:30 主 + 10 备选、无重复、每条带出处、
ip 合法、蜜罐派生源不得以「非蜜罐源」身份出现(ADR 0002 独立性红线:
方法学回声不是独立指控)。
"""
import ipaddress
from collections import Counter

from ipdb import _registry
from ipdb._eval import config
from ipdb._eval.positive_recall import load_positive_anchors
from ipdb._reserved import is_reserved

LAYERS = {"2-3", "4-8", "9+"}
N_MAIN, N_ALT = 30, 10


def _doc():
    return load_positive_anchors()


def _honeypot_names():
    """蜜罐派生剔除集(config.HONEYPOT_METHODOLOGY ∪ 源属性
    honeypot_methodology;positive_recall 同一判法,#796 折并后即
    layered._honeypot_excluded,实测含 binarydefense / echelon /
    honyport / knock_knock / mirage_feed + #796 补声明的
    honeypot_fyi / siberkapan)。"""
    names = set(config.HONEYPOT_METHODOLOGY)
    for s in _registry.sources():
        if getattr(s, "honeypot_methodology", False):
            names.add(s.name)
    return names


def test_packaged_file_shape():
    doc = _doc()
    assert doc["version"] == 4  # v4 = 按 #796 声明剔 honeypot_fyi / siberkapan 后重算非蜜罐源与 k(#798;锚集合同 v3)
    # 2026-12-01 主人过目并授权代理换锚:status final,换锚账目在 owner_ruling
    assert doc["status"] == "final"
    assert doc["owner_ruling"]["delegated_selection"] is True
    assert doc["seed"] == 350
    assert doc["sampled_at"] == "2026-11-29"   # 草案生成日(候选清单 work-log)
    assert len(doc["anchors"]) == N_MAIN
    assert len(doc["alternates"]) == N_ALT


def test_members_unique_and_valid_ips():
    doc = _doc()
    ips = [a["ip"] for a in doc["anchors"] + doc["alternates"]]
    assert len(ips) == len(set(ips)) == N_MAIN + N_ALT      # 无重复
    for ip in ips:
        assert ipaddress.ip_address(ip).version == 4
        # 红线: 锚里不能有保留段(#350 评审建议 ⑨;mutation_check 同源判法)
        assert not is_reserved(ip)


def test_each_anchor_carries_projection_and_evidence():
    doc = _doc()
    for group in ("anchors", "alternates"):
        for a in doc[group]:
            assert set(a) == {"ip", "layer", "components_seen",
                              "nonhoneypot_sources_at_sampling", "evidence"}
            assert a["layer"] in LAYERS
            assert set(a["components_seen"]) <= {"honyport", "smallbox"}
            assert a["components_seen"]                     # 至少一个组件
            assert a["nonhoneypot_sources_at_sampling"]     # 非空;v4 重算后 3 条降到 1(低于选锚时 ≥2,见 test_below_two_k_pin),按所有者裁决保留
            assert isinstance(a["evidence"], dict) and a["evidence"]


def test_projection_matches_evidence_verbatim():
    """投影字段 = evidence(草案条目原样)的同义投影,不得手改漂移。"""
    doc = _doc()
    for a in doc["anchors"] + doc["alternates"]:
        e = a["evidence"]
        assert a["layer"] == e["stratum"]
        assert (a["nonhoneypot_sources_at_sampling"]
                == e["sources_nonhoneypot"])
        assert a["components_seen"] == [c for c in ("honyport", "smallbox")
                                        if e["components"].get(c)]
        assert e["k_nonhoneypot"] == len(e["sources_nonhoneypot"])
        assert e["k_all"] == len(e["sources_all"])
        assert set(e["sources_nonhoneypot"]) <= set(e["sources_all"])
        assert e["cloud_provider"] is None      # 抽样面已剔云/CDN/DNS 段


def test_main_layers_ten_each():
    doc = _doc()
    assert Counter(a["layer"] for a in doc["anchors"]) == {
        "2-3": 10, "4-8": 10, "9+": 10}


def test_no_honeypot_derived_source_as_nonhoneypot():
    """ADR 0002 红线:蜜罐方法学源不得出现在「非蜜罐源」清单里。

    v4(#798)按 #796 声明把两源从逐锚记录剔净后,红线恢复整条
    严格——v3 时代的显名单宽限随 v3 退役,不再有历史例外。"""
    hp = _honeypot_names()
    assert hp >= {"knock_knock", "binarydefense"}   # config 兜底在场
    doc = _doc()
    for a in doc["anchors"] + doc["alternates"]:
        bad = set(a["nonhoneypot_sources_at_sampling"]) & hp
        assert not bad, f"{a['ip']}: 蜜罐派生源混入非蜜罐清单 {bad}"


def test_reclassified_sources_excluded_from_nonhoneypot():
    """#798(v4)断言:两源在 v4 清单的 nonhoneypot 口径里剔净——
    走 layered._honeypot_excluded 全合并通路(真 registry 源对象,
    非只测属性):①现行剔除集必含两源;②v4 的
    nonhoneypot_sources_at_sampling ∩ 蜜罐派生源 = ∅,逐条交集为空
    (剔净,不是靠宽限名单过门)。"""
    from ipdb._eval.layered import _honeypot_excluded
    reclassified = {"siberkapan", "honeypot_fyi"}
    hp = _honeypot_excluded(_registry.sources())
    assert hp >= reclassified                      # ① 全通路现行剔除集含两源
    doc = _doc()
    for a in doc["anchors"] + doc["alternates"]:
        nh = set(a["nonhoneypot_sources_at_sampling"])
        overlap = nh & hp
        assert not overlap, (a["ip"], overlap)     # ② v4 逐条交集为空


def test_below_two_k_pin():
    """#798 评审 P1-1 钉:v4 重算后 k_nonhoneypot < 2 的记录恰为
    3 条(主锚 182.156.18.146 / 84.54.75.116,备选 189.1.172.209)
    ——低于选锚时的 ≥2 门槛(build_candidates.py rules
    "k_nonhoneypot>=2"),按所有者裁决「切」= 锚集合不换而保留,
    层标签沿用 v3。以后再多掉一条(或这份披露过时)即红。"""
    doc = _doc()
    low = {a["ip"] for grp in ("anchors", "alternates") for a in doc[grp]
           if a["evidence"]["k_nonhoneypot"] < 2}
    assert low == {"182.156.18.146", "84.54.75.116", "189.1.172.209"}
    assert "3 条" in doc["changelog"][-1]   # 清单 changelog 行同句披露


def test_owner_ruling_swaps_membership():
    """换锚账目与成员集一致(#350 定稿):owner_ruling.swaps 里 out 的
    都不在 anchors、in 的都在 anchors 且层位与换出相同(层数守恒)、
    unchanged = 30 − 换出数;alternates_swaps 的 out 都不在备选里,
    换出的主锚都进了备选(主+备 40 不重复由无重复用例背书)。"""
    doc = _doc()
    ruling = doc["owner_ruling"]
    anchor_ips = {a["ip"]: a for a in doc["anchors"]}
    alt_ips = {a["ip"] for a in doc["alternates"]}
    for s in ruling["swaps"]:
        out, inn = s["out"], s["in"]
        assert out["ip"] not in anchor_ips, f"换出 {out['ip']} 仍在主锚"
        assert inn["ip"] in anchor_ips, f"换入 {inn['ip']} 不在主锚"
        assert anchor_ips[inn["ip"]]["layer"] == inn["layer"] == out["layer"]
        assert out["reason"] and inn["why"]          # 换锚必带一行理由
    for s in ruling["alternates_swaps"]:
        assert s["out"]["ip"] not in alt_ips         # 被顶掉的弱备选已不在
        assert s["out"]["ip"] not in anchor_ips
    for s in ruling["swaps"]:
        assert s["out"]["ip"] in alt_ips             # 换出的合格主锚进备选
    # 备选定员 10:换出主锚进几条,就得顶掉几条(评审必改 1:账目曾只记 1/3)
    assert len(ruling["alternates_swaps"]) == len(ruling["swaps"])
    assert ruling["unchanged"] == N_MAIN - len(ruling["swaps"])


def test_honyport_events_from_last_snapshot_truth():
    """honyport evidence = 末份日快照真数(#716):日 CSV 是累计快照,
    跨日文件累加会把同一份证据重复计入。钉一条实值 + 全量自洽:
    - 84.54.75.116:末份快照 .eval-prod-data/truth-v2-honyport/
      honeypot_attackers-2026-11-25.csv 累计 16,011 次(直读 CSV 核过),
      首末见 2026-11-05T21:40:29Z ~ 2026-11-06T03:39:43Z(约 6 小时)
      → 跨度 ≤ 1 天;旧值 316,003/20 天(20 = 日 CSV 份数)是虚高。
    - 80.94.95.116:同文件 :663 首末见 2026-11-04T15:53:17Z ~
      2026-11-19T23:31:37Z(15 天 7 小时 38 分)→ 跨度 16(跨日 ceil
      的实值钉;公式自洽钉抓不住 ceil/floor 同错)。
    - 每条带 honyport 的锚:observation_span_days 必须等于首末见
      时距按天向上取整(自洽;旧「22 天 vs 2 小时」矛盾不再出现)。
    """
    import math
    from datetime import datetime

    doc = _doc()
    by_ip = {a["ip"]: a for a in doc["anchors"] + doc["alternates"]}
    hp = by_ip["84.54.75.116"]["evidence"]["components"]["honyport"]
    assert hp["events_total"] == 16011
    assert 0 <= hp["observation_span_days"] <= 1
    hp2 = by_ip["80.94.95.116"]["evidence"]["components"]["honyport"]
    assert hp2["observation_span_days"] == 16
    n_hp = 0
    for a in doc["anchors"] + doc["alternates"]:
        hp = a["evidence"]["components"].get("honyport")
        if not hp:
            continue
        n_hp += 1
        fs = datetime.fromisoformat(hp["first_seen"].replace("Z", "+00:00"))
        ls = datetime.fromisoformat(hp["last_seen"].replace("Z", "+00:00"))
        span = (ls - fs).total_seconds()
        expect = math.ceil(span / 86400) if span > 0 else 0
        assert hp["observation_span_days"] == expect, a["ip"]
        assert hp["events_total"] >= 1
    assert n_hp == 37      # 30 主 + 10 备选里 37 条带蜜罐证据(v2 时同值)


def test_member_set_frozen_final_pin():
    """定稿冻结钉:30+10 成员 IP 集 sha256 前 16 位(2026-12-01 定稿换
    锚后)。任何成员变动(含再换锚、换干净地址)都必须是有意识的
    清单改版 + 本钉同步更新 + 主人过目,不许静默漂移(status/
    sampled_at/seed 形状钉同律)。"""
    import hashlib
    doc = _doc()
    ips = sorted(a["ip"] for a in doc["anchors"] + doc["alternates"])
    assert len(ips) == N_MAIN + N_ALT
    assert (hashlib.sha256("\n".join(ips).encode()).hexdigest()[:16]
            == "0ed79ce8f7e13015")
