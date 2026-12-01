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
    honeypot_methodology;positive_recall 同一判法,实测含
    binarydefense / echelon / honyport / knock_knock / mirage_feed)。"""
    names = set(config.HONEYPOT_METHODOLOGY)
    for s in _registry.sources():
        if getattr(s, "honeypot_methodology", False):
            names.add(s.name)
    return names


def test_packaged_file_shape():
    doc = _doc()
    assert doc["version"] == 1
    # 主人过目前 status 保持 draft;过目后由主会话改 final(本票不做)
    assert doc["status"] == "draft-awaiting-owner-review"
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
            assert a["nonhoneypot_sources_at_sampling"]     # 草案全 ≥2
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
    """ADR 0002 红线:蜜罐方法学源不得出现在「非蜜罐源」清单里。"""
    hp = _honeypot_names()
    assert hp >= {"knock_knock", "binarydefense"}   # config 兜底在场
    doc = _doc()
    for a in doc["anchors"] + doc["alternates"]:
        bad = set(a["nonhoneypot_sources_at_sampling"]) & hp
        assert not bad, f"{a['ip']}: 蜜罐派生源混入非蜜罐清单 {bad}"


def test_member_set_frozen_draft_pin():
    """草案冻结钉:30+10 成员 IP 集 sha256 前 16 位。清单是
    draft-awaiting-owner-review 的冻结草案,任何成员变动(含换锚、
    换干净地址)都必须是有意识的清单改版 + 本钉同步更新 + 主人过目,
    不许静默漂移(status/sampled_at/seed 形状钉同律)。"""
    import hashlib
    doc = _doc()
    ips = sorted(a["ip"] for a in doc["anchors"] + doc["alternates"])
    assert len(ips) == N_MAIN + N_ALT
    assert (hashlib.sha256("\n".join(ips).encode()).hexdigest()[:16]
            == "ac79d9b7c8b4ddbc")
