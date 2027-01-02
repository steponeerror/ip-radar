"""#1041 H0:文件哈希不打分,只出结论。

钉什么:
- lookup_key 对哈希键走 _hash_conclusion.conclude:不带 threat、不出
  0–100 置信度,结论只取 malicious / suspicious / not_found / benign 四值之一
  (#1667 起:suspicious 是现成的态,指控章两档,顶层保留档位;原三值口径
  所有者 2026-12-11 裁,方案件 design-1667.md §5 改);
- 举报源数 = 有指控行的源去掉聚合器(名字在 _logodds.DERIVED_SOURCES);
- 组的印证(consistent with #1041 设计稿 §4.4)= 非聚合器指控源 ≥2,
  不经过衰减、不看 reliability;
- 证据部分与 IP 路径同一套代码(assess_evidence vs _assess_classification
  逐项相等);
- STIX:Indicator 门同另一条出口(to_stix_bundle)口径 —— 看组判定词
  ∈ _ACCUSING(#1667 方案件 Q4 裁:组门下只有可疑行的哈希 Indicator
  逐字节不变);哈希行 Indicator 不带 confidence / x_algorithm /
  扩展块 confidence / algorithm;not_found、benign 只有 File 对象;
- 端点与批量流:哈希行同形状、键序固定;
- 域名、URL 键照旧带 threat、不带 conclusion(字节不变门的测试面)。

夹具照 test_lookup_key.py / test_lookup_key_endpoint.py 的假键源。
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

import pytest
from fastapi.testclient import TestClient

import main
from conftest import SAME_ORIGIN
from ipdb import _hash_conclusion, _registry
from ipdb._merge import (_assess_classification, assess_evidence,
                         group_observations)
from ipdb._stix_model._stix_export import to_stix_bundle_for_key
from ipdb._sources._base import CsvSource
from ipdb._types import EvidenceObservation

import stix2 as _stix2  # noqa: F401  # 生产依赖(#1596):导入失败就该红,不再静默 skip


class _KeySrc(CsvSource):
    """带键库证据面的假源(照 test_lookup_key.py):query_key 直接回内存行。"""

    name = "keysrc"
    filename = "keysrc.csv"
    fields = ("marker",)
    stale_days = 1
    reliability = 0.8
    has_keys = True
    key_types = ("domain", "url", "hash")  # #1371 守卫:has_keys=True 必须声明

    def __init__(self, data_dir, rows_by_key=None):
        super().__init__(data_dir)
        self.rows_by_key = rows_by_key or {}

    def parse_row(self, row):
        return {"_ip": row[0]}

    def query_key(self, key: str) -> list[dict]:
        return list(self.rows_by_key.get(key, []))


EVIDENCE = {"classification_type": "c2-server", "verdict": "malicious",
            "reliability": 0.8, "confidence": 90}
BENIGN = {"classification_type": "c2-server", "verdict": "benign",
          "reliability": 0.6}
HASH_RAW = "d41d8cd98f00b204e9800998ecf8427e"
HASH_KEY = "md5:" + HASH_RAW

HASH_KEY_ORDER = ["key", "key_type", "raw", "conclusion",
                  "reporting_source_count", "classifications",
                  "attributes", "error"]


def _registry_with(tmp_path, *sources):
    return _registry.Registry(sources=list(sources))


@pytest.fixture(autouse=True)
def _hermetic_gate(monkeypatch):
    monkeypatch.setattr(main._cold_gate, "coverage_building", lambda: False)


@pytest.fixture()
def client(tmp_path, tiny_db):
    src = _KeySrc(tmp_path, {HASH_KEY: [dict(EVIDENCE)]})
    _registry.install_sources(list(_registry.sources()) + [src])
    return TestClient(main.app, headers=SAME_ORIGIN)


# ── 用例 1:两条独立指控 → malicious,形状与键序 ────────────────────

def test_two_accusing_sources_malicious_shape(tmp_path):
    a = _KeySrc(tmp_path, {HASH_KEY: [dict(EVIDENCE)]})
    b = _KeySrc(tmp_path, {HASH_KEY: [dict(EVIDENCE)]})
    b.name = "keysrc-b"
    b.filename = "keysrc-b.csv"
    reg = _registry_with(tmp_path, a, b)
    res = reg.lookup_key(HASH_KEY)
    assert res["conclusion"] == "malicious"
    assert res["reporting_source_count"] == 2
    assert "threat" not in res
    assert set(res["classifications"]) == {"c2-server"}
    for cls in res["classifications"].values():
        assert list(cls) == ["type", "verdict", "detected", "confidence",
                             "algorithm", "corroborated", "reporter_total",
                             "verdict_conflict", "has_archive", "malware_names",
                             "details", "detail_families", "detail_first_seen",
                             "detail_last_seen", "sources"]
        assert cls["confidence"] is None
        assert cls["algorithm"] == "none"
        assert cls["corroborated"] is True
    assert list(res) == HASH_KEY_ORDER


# ── 用例 1b:聚合器源不算举报源 ────────────────────────────────────

def test_conclusion_of_excludes_derived_sources():
    from ipdb._logodds import DERIVED_SOURCES
    assert "firehol" in DERIVED_SOURCES   # 假观测借聚合器名单里的真名字
    obs = [
        EvidenceObservation(source="threatfox", classification_type="c2-server",
                            verdict="malicious"),
        EvidenceObservation(source="firehol", classification_type="c2-server",
                            verdict="malicious"),
    ]
    conclusion, n_sources = _hash_conclusion.conclusion_of(obs)
    assert conclusion == "malicious"
    assert n_sources == 1
    # 组印证(评审 P2-4b):只有聚合器源指控时不算印证 —— conclude 的组级
    # 过滤(o.source not in DERIVED_SOURCES)单独钉住,1b 上半段只钉了举报源数。
    agg_obs = [
        EvidenceObservation(source="firehol", classification_type="c2-server",
                            verdict="malicious"),
        EvidenceObservation(source="ipsum", classification_type="c2-server",
                            verdict="malicious"),
    ]
    agg_res = _hash_conclusion.conclude(HASH_KEY, agg_obs, {})
    assert agg_res["classifications"]["c2-server"]["corroborated"] is False


# ── 用例 2:没有任何行 → not_found ─────────────────────────────────

def test_no_rows_not_found(tmp_path):
    src = _KeySrc(tmp_path, {HASH_KEY: [dict(EVIDENCE)]})
    reg = _registry_with(tmp_path, src)
    res = reg.lookup_key("beefbeefbeefbeefbeefbeefbeefbeef")  # 没人有证据的哈希
    assert res["conclusion"] == "not_found"
    assert res["reporting_source_count"] == 0


# ── 用例 2b:只有 informational 行 → not_found(设计稿 §5.1 表的字面结果,
# 今天不可达:三个带哈希行的源 verdict 恒 malicious)──────────────

def test_informational_only_not_found():
    obs = [EvidenceObservation(source="threatfox", classification_type="c2-server",
                               verdict="informational")]
    conclusion, n_sources = _hash_conclusion.conclusion_of(obs)
    assert conclusion == "not_found"
    assert n_sources == 0


# ── 用例 2c:只有可疑行 → suspicious(#1667 方案 a 读法乙)─────────

def test_suspicious_only_suspicious(tmp_path):
    src = _KeySrc(tmp_path, {HASH_KEY: [dict(EVIDENCE, verdict="suspicious")]})
    reg = _registry_with(tmp_path, src)
    res = reg.lookup_key(HASH_KEY)
    assert res["conclusion"] == "suspicious"
    # 举报源数照数指控章发布方(可疑档也算举报,Q3 裁)
    assert res["reporting_source_count"] == 1
    assert res["classifications"]["c2-server"]["verdict"] == "suspicious"
    assert res["classifications"]["c2-server"]["confidence"] is None


# ── 用例 2d:可疑 + 恶意 → malicious,举报源数数两家(Q2/Q3 裁)────

def test_suspicious_plus_malicious_malicious(tmp_path):
    a = _KeySrc(tmp_path, {HASH_KEY: [dict(EVIDENCE, verdict="suspicious")]})
    b = _KeySrc(tmp_path, {HASH_KEY: [dict(EVIDENCE)]})
    b.name = "keysrc-b"
    b.filename = "keysrc-b.csv"
    reg = _registry_with(tmp_path, a, b)
    res = reg.lookup_key(HASH_KEY)
    assert res["conclusion"] == "malicious"
    assert res["reporting_source_count"] == 2


# ── 用例 3:只有良性行 → benign ────────────────────────────────────

def test_only_benign_row_benign(tmp_path):
    src = _KeySrc(tmp_path, {HASH_KEY: [dict(BENIGN)]})
    reg = _registry_with(tmp_path, src)
    res = reg.lookup_key(HASH_KEY)
    assert res["conclusion"] == "benign"
    assert res["reporting_source_count"] == 0


# ── 用例 4:指控 × 良性同场 → malicious + verdict_conflict ─────────

def test_accusing_plus_benign_conflict(tmp_path):
    # 良性行 ctype 用 other(infra_services 的良性断言现实里就是异 ctype):
    # 同 ctype 的话,「良性单独成组」的分组变异会和指控组同键并回一组,永不红。
    src = _KeySrc(tmp_path,
                  {HASH_KEY: [dict(EVIDENCE),
                              dict(BENIGN, classification_type="other")]})
    reg = _registry_with(tmp_path, src)
    res = reg.lookup_key(HASH_KEY)
    assert res["conclusion"] == "malicious"
    assert res["classifications"]["c2-server"]["verdict_conflict"] is True


# ── 用例 5:十年前的指控不衰减(不打分,没有时钟面)────────────────

def test_old_first_seen_no_decay(tmp_path):
    rows = [dict(EVIDENCE, first_seen="2015-01-01T00:00:00+00:00")]
    src = _KeySrc(tmp_path, {HASH_KEY: rows})
    reg = _registry_with(tmp_path, src)
    res = reg.lookup_key(HASH_KEY)
    assert res["conclusion"] == "malicious"
    assert res["classifications"]["c2-server"]["confidence"] is None


# ── 用例 6:域名、URL 键照旧(threat 在,conclusion 不在)───────────

def test_domain_url_keys_unchanged(tmp_path):
    src = _KeySrc(tmp_path, {"evil.example": [dict(EVIDENCE)],
                             "https://phish.example/p": [dict(EVIDENCE)]})
    reg = _registry_with(tmp_path, src)
    for key in ("evil.example", "https://phish.example/p"):
        res = reg.lookup_key(key)
        assert "threat" in res
        assert "conclusion" not in res


# ── 用例 7:证据部分与 IP 路径逐项相等 ─────────────────────────────

def test_assess_evidence_matches_full_assessment(tmp_path):
    rows = [dict(EVIDENCE), dict(BENIGN),
            dict(EVIDENCE, malware_name="win.vidar", reporter_count=3,
                 first_seen="2025-06-01T00:00:00+00:00",
                 last_seen="2025-07-01T00:00:00+00:00")]
    src = _KeySrc(tmp_path, {HASH_KEY: rows})
    reg = _registry_with(tmp_path, src)
    inp = _registry.new_input(HASH_KEY, None, None)
    reg.ingest(inp, src, src.query_key(HASH_KEY))
    obs = inp.observations
    groups = group_observations(obs)
    assert set(groups) == {"c2-server"}   # 夹具失效护栏:字典空则整段跳过
    for ctype, grp in groups.items():
        full = _assess_classification(list(grp))
        ev = assess_evidence(list(grp))
        for field in ("details", "reporter_total", "malware_names",
                      "detail_families", "detail_first_seen",
                      "detail_last_seen", "verdict", "verdict_conflict"):
            assert getattr(ev, field) == getattr(full, field), field
        assert ([s.source for s in ev.sources]
                == [s.source for s in full.sources])


# ── 用例 8:STIX ────────────────────────────────────────────────────

def _hash_result(conclusion, ctype="c2-server"):
    """lookup_key 端点填完 key_type / raw 之后的形状(经 conclude)。"""
    obs = [EvidenceObservation(source="threatfox",
                               classification_type=ctype,
                               verdict="malicious" if conclusion == "malicious"
                               else (conclusion if conclusion == "suspicious"
                                     else ("benign" if conclusion == "benign"
                                           else "informational")))]
    res = _hash_conclusion.conclude(HASH_KEY, obs, {})
    res["key_type"] = "hash"
    res["raw"] = HASH_RAW
    return res


def test_stix_malicious_hash_no_confidence():
    bundle = to_stix_bundle_for_key("hash", HASH_KEY,
                                    _hash_result("malicious"), [])
    assert bundle is not None
    text = json.dumps(bundle)
    _stix2.parse(text, allow_custom=True)   # 往返:合法 STIX 2.1
    inds = [o for o in bundle["objects"] if o["type"] == "indicator"]
    assert len(inds) == 1
    ind = inds[0]
    assert "confidence" not in ind
    assert "x_algorithm" not in ind
    assert ind["name"] == f"{HASH_KEY} — c2-server/malicious"
    ext = ind["extensions"]
    for block in ext.values():
        assert "confidence" not in block
        assert "algorithm" not in block


@pytest.mark.parametrize("conclusion", ["not_found", "benign"])
def test_stix_non_malicious_hash_no_indicator(conclusion):
    bundle = to_stix_bundle_for_key("hash", HASH_KEY,
                                    _hash_result(conclusion), [])
    assert bundle is not None
    assert "file" in [o["type"] for o in bundle["objects"]]
    assert "indicator" not in [o["type"] for o in bundle["objects"]]


def test_stix_suspicious_hash_indicator_group_gate():
    # #1667 方案件 Q4 裁:哈希行 Indicator 门看组判定词(与 to_stix_bundle
    # 同口径),不看顶层 conclusion —— 只有可疑行的哈希(conclusion 现在是
    # suspicious)Indicator 照出,内容与 #1667 前(conclusion 曾是 malicious)
    # 逐字节同形状:名字带组词 /suspicious,不带 confidence。
    bundle = to_stix_bundle_for_key("hash", HASH_KEY,
                                    _hash_result("suspicious"), [])
    assert bundle is not None
    text = json.dumps(bundle)
    _stix2.parse(text, allow_custom=True)   # 往返:合法 STIX 2.1
    inds = [o for o in bundle["objects"] if o["type"] == "indicator"]
    assert len(inds) == 1
    ind = inds[0]
    assert ind["name"] == f"{HASH_KEY} — c2-server/suspicious"
    assert ind["x_verdict"] == "suspicious"
    assert "confidence" not in ind


def test_stix_group_gate_not_group_conclusion():
    # 组门不变式(原 test_stix_conclusion_malicious_group_disagreement
    # _no_indicator,#1667 后门语义变了):门只看组判定词,顶层 conclusion
    # 漂成什么词都不影响 Indicator 的出与不出 —— 手搭「conclusion=benign
    # 但组 verdict 指控」的不一致形状,现在出 indicator(组指控就出)。
    # 真实路径里这形状今天仍构造不出:组 verdict 可疑 ⇒ conclusion 至少
    # suspicious(test_suspicious_only_suspicious);这里钉的是门的方向。
    res = _hash_result("malicious")
    res["conclusion"] = "benign"
    bundle = to_stix_bundle_for_key("hash", HASH_KEY, res, [])
    assert bundle is not None
    inds = [o for o in bundle["objects"] if o["type"] == "indicator"]
    assert len(inds) == 1
    assert inds[0]["name"] == f"{HASH_KEY} — c2-server/malicious"


# ── 用例 9:单键端点 ────────────────────────────────────────────────

def test_endpoint_hash_result_shape(client):
    r = client.get("/api/lookup", params={"q": HASH_RAW})
    assert r.status_code == 200
    body = r.json()
    assert body["key"] == {"type": "hash", "value": HASH_KEY, "raw": HASH_RAW}
    res = body["result"]
    assert res["key_type"] == "hash"
    assert res["raw"] == HASH_RAW
    assert res["conclusion"] == "malicious"
    assert res["reporting_source_count"] == 1
    assert "threat" not in res
    assert set(res["classifications"]) == {"c2-server"}
    for cls in res["classifications"].values():
        assert cls["confidence"] is None
        assert cls["algorithm"] == "none"
        # 单源:非聚合器指控源只有 1 个,不算印证(评审 P2-4a;否则把
        # conclude 里的 >= 2 改成 >= 1 这里照样绿)
        assert cls["corroborated"] is False
    assert list(res) == HASH_KEY_ORDER


# ── 用例 10:批量流的哈希行与端点逐键相等 ──────────────────────────

def test_stream_hash_row_matches_endpoint(client, tmp_path, tiny_db):
    # client 夹具已装带哈希证据的 keysrc
    r = client.post("/api/query/stream", json={"ips": [HASH_RAW]})
    assert r.status_code == 200
    events = [json.loads(l) for l in r.text.splitlines() if l]
    rows = [e for e in events if e["type"] == "row"
            and "key_type" in e["result"]]
    assert len(rows) == 1
    stream_res = rows[0]["result"]
    assert "threat" not in stream_res
    ep = client.get("/api/lookup", params={"q": HASH_RAW})
    assert stream_res == ep.json()["result"]


# ── 用例 11:allowed_sources 范围外的源不贡献结论 ──────────────────

def test_allowed_sources_scope_conclusion(tmp_path):
    a = _KeySrc(tmp_path, {HASH_KEY: [dict(EVIDENCE)]})
    b = _KeySrc(tmp_path, {HASH_KEY: [dict(EVIDENCE)]})
    b.name = "keysrc-b"
    b.filename = "keysrc-b.csv"
    reg = _registry_with(tmp_path, a, b)
    res = reg.lookup_key(HASH_KEY, allowed_sources=frozenset({"keysrc"}))
    assert res["conclusion"] == "malicious"
    assert res["reporting_source_count"] == 1
    assert set(res["classifications"]) == {"c2-server"}
    assert ([s["source"] for s in
             res["classifications"]["c2-server"]["sources"]] == ["keysrc"])


# ── #1059:哈希侧同发布者算一个证人 ────────────────────────────────

def test_same_publisher_hash_sources_count_once(tmp_path):
    """threatfox+urlhaus(同属 abuse.ch)同列一哈希:举报源数 1、组
    印证旗不亮、组带 same_publisher 指 abuse.ch。"""
    a = _KeySrc(tmp_path, {HASH_KEY: [dict(EVIDENCE)]})
    a.name = "threatfox"
    a.filename = "threatfox.csv"
    b = _KeySrc(tmp_path, {HASH_KEY: [dict(EVIDENCE)]})
    b.name = "urlhaus"
    b.filename = "urlhaus.csv"
    reg = _registry_with(tmp_path, a, b)
    res = reg.lookup_key(HASH_KEY)
    assert res["conclusion"] == "malicious"
    assert res["reporting_source_count"] == 1
    cls = res["classifications"]["c2-server"]
    assert cls["corroborated"] is False
    assert [g["publisher"] for g in cls["same_publisher"]] == ["abuse.ch"]
