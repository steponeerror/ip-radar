# backend/tests/eval/test_eval_sentinel.py
"""生效性哨兵测试 (Q18 物化流程 / S13 三通道口径)。

契约 (Phase 2 T2):
- sentinel_probe(source, lookup_fn, n=20, *, seed=None): 从候选源自身
  原始文件采样 n 个已知成员, 经 lookup_fn 回查引擎载荷
  (LookupResult.to_dict() 形状, 与 suite/ablation/layered 同约定)。
  - threat 通道: 成员须由本源自身以指控 verdict (∈_ACCUSING,
    malicious/suspicious) 作证 —— 他源抢答=回声不顶替;
    失败探针列明 (not-accused / accused-by-others[...] 两态区分)。
  - asset 通道: 成员须带本源 AssetStatement (payload.attributes
    [axis] 有 source==name, ≥1 声明轴即过, 同源多轴可只陈述子集)。
  - geo_asn: 显式 N/A 标记 (pass=None, 不冒充 False/True, 不查引擎;
    S13: geo_asn 标量轴=非目标)。
  - 采样确定性: 同 seed 同结果; 缺省 seed = stable_seed(source.name)。
- coverage_check(source, keyset): S13 键集型 —— 键集成员经引擎逐源读
  路径 source.query 非空的占比; 空键集 covered=None(空分母不冒充 0)。

全部 fake/stub, 零网络零 DB。

#1673 r3 门口径:采样类用例经 sample_face fixture 在两个采样面(缺省
解析器面 / 旧正则面,显式关 IP_RADAR_EVAL_PARSER_FACE=0)下各跑一遍
—— 两个面都不红,由门保障而非 skip。
"""
import ipaddress

import pytest

from ipdb._eval.corpus import stable_seed
from ipdb._eval.sentinel import coverage_check, sentinel_probe


@pytest.fixture(params=["regex", "parser"])
def sample_face(request, monkeypatch):
    """采样面维度(#1673 r3):同一哨兵用例在两个采样面下都绿。
    parser 参数经 PARSER_FACE_ENV 打开解析器面,regex 参数显式关到
    旧面(缺省已随 #1674 翻到解析器面,清掉变量回不了旧面);
    monkeypatch 隔离,
    不污染其他用例。返回参数本身供按面条件断言。"""
    if request.param == "parser":
        monkeypatch.setenv("IP_RADAR_EVAL_PARSER_FACE", "1")
    else:
        monkeypatch.setenv("IP_RADAR_EVAL_PARSER_FACE", "0")
    return request.param


def _ips(prefix: str, k: int) -> list[str]:
    return [f"{prefix}{i}" for i in range(1, k + 1)]


def _hit(ctype: str, source: str, verdict: str = "malicious") -> dict:
    """本源/他源指控载荷: 组级与 details 逐源 verdict 均 ∈ _ACCUSING。"""
    return {
        "classifications": {
            ctype: {
                "type": ctype, "verdict": verdict, "detected": True,
                "details": [{"source": source, "verdict": verdict,
                             "reliability": 0.5}],
            }
        },
        "threat": {"verdict": verdict, "confidence": 80, "types": [ctype],
                   "is_cdn": False},
    }


def _miss() -> dict:
    return {"classifications": {},
            "threat": {"verdict": "benign", "confidence": 0, "types": [],
                       "is_cdn": False}}


def _lookup(results: dict):
    def fn(ip):
        return results.get(ip, _miss())
    return fn


class _FakeSource:
    """最小真实源接口: .name/.category/.fields/._path(采样走 corpus 正则
    提取同款)+ .query(coverage_check 逐源读路径替身)。"""

    def __init__(self, name, path, category="threat", fields=(),
                 answers=None):
        self.name = name
        self.category = category
        self.fields = tuple(fields)
        self._path = path
        self._answers = answers or {}

    def query(self, ip):
        return self._answers.get(ip)

    def member_networks(self):
        """解析器面(#1673)成员流替身:假源文件就是纯 IP 行,与
        IpListSource.member_networks 同口径逐行 → ip_network(strict
        =False)→ 网段串;原始件缺失让 open() 抛 OSError(契约,
        sample_source_ips 新面分支接住转 NO-MEMBERS)。"""
        with open(self._path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                yield str(ipaddress.ip_network(line, strict=False))


def _make_source(tmp_path, name, ips, category="threat", fields=(),
                 answers=None):
    p = tmp_path / f"{name}.txt"
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text("\n".join(ips) + "\n")
    return _FakeSource(name, p, category, fields, answers)


IPS25 = _ips("45.60.11.", 25)


# ── threat 通道 ────────────────────────────────────────────────


def test_threat_all_accusing_passes_20_of_20(tmp_path, sample_face):
    src = _make_source(tmp_path, "cand", IPS25)     # 25 候选成员, 采 20
    lk = _lookup({ip: _hit("spam", "cand") for ip in IPS25})
    r = sentinel_probe(src, lk)
    assert r["pass"] is True
    assert r["status"] == "OK" and r["channel"] == "threat"
    assert len(r["probes"]) == 20                   # n=20 缺省, 采样封顶
    assert all(p["expected"] == "accusing" and p["actual"] == "accusing"
               for p in r["probes"])
    assert r["ok"] == 20
    assert r["seed"] == stable_seed("cand")         # 缺省 seed 名派生
    sampled = {p["ip"] for p in r["probes"]}
    assert sampled <= set(IPS25) and len(sampled) == 20   # 无放回去重


def test_threat_partial_failures_listed_individually(tmp_path, sample_face):
    ips = _ips("45.60.12.", 20)                     # 恰 20, 全被探
    results = {ip: _hit("spam", "cand") for ip in ips}
    results["45.60.12.7"] = _miss()                 # 全静默
    results["45.60.12.11"] = _hit("spam", "firehol")  # 他源回声, 本源缺席
    src = _make_source(tmp_path, "cand", ips)
    r = sentinel_probe(src, _lookup(results))
    assert r["pass"] is False and r["status"] == "FAILED"
    failed = [p for p in r["probes"] if p["actual"] != "accusing"]
    assert {p["ip"] for p in failed} == {"45.60.12.7", "45.60.12.11"}
    by_ip = {p["ip"]: p for p in r["probes"]}
    assert by_ip["45.60.12.7"]["actual"] == "not-accused"
    assert by_ip["45.60.12.11"]["actual"] == "accused-by-others[firehol]"
    assert r["ok"] == 18


# ── asset 通道 ─────────────────────────────────────────────────


def _tor_stmt(source: str) -> dict:
    return {"classifications": {},
            "attributes": {"is_tor": [
                {"source": source, "value": True, "native_type": "RELAY"}]}}


def test_asset_channel_checks_own_statement(tmp_path, sample_face):
    ips = _ips("45.60.13.", 5)
    src = _make_source(tmp_path, "danmeuk_tor", ips, category="asset",
                       fields=("is_tor",))
    r = sentinel_probe(src, _lookup({ip: _tor_stmt("danmeuk_tor")
                                     for ip in ips}))
    assert r["pass"] is True and r["channel"] == "asset"
    assert all(p["expected"] == "any[is_tor]@danmeuk_tor"
               and p["actual"] == "[is_tor]@danmeuk_tor"
               for p in r["probes"])

    # 他源同轴陈述不顶替: tor_exits 抢答 is_tor, 本源缺席 → 失败且列明
    r2 = sentinel_probe(src, _lookup({ip: _tor_stmt("tor_exits")
                                      for ip in ips}))
    assert r2["pass"] is False
    assert all(p["actual"] == "[]@danmeuk_tor" for p in r2["probes"])


def test_asset_multi_axis_subset_passes(tmp_path, sample_face):
    # ip2proxy 形态 fields=(is_proxy,is_hosting): 成员只陈述其一即过(≥1 轴)
    ips = _ips("45.60.14.", 5)
    payload = {"classifications": {},
               "attributes": {"is_proxy": [
                   {"source": "ip2proxy", "value": True,
                    "native_type": "PUB"}]}}
    src = _make_source(tmp_path, "ip2proxy", ips, category="asset",
                       fields=("is_proxy", "is_hosting"))
    r = sentinel_probe(src, _lookup({ip: payload for ip in ips}))
    assert r["pass"] is True
    assert r["probes"][0]["expected"] == "any[is_hosting,is_proxy]@ip2proxy"
    assert r["probes"][0]["actual"] == "[is_proxy]@ip2proxy"


# ── geo_asn 通道 (S13 非目标) ──────────────────────────────────


def test_geo_asn_returns_na_marker_without_querying(tmp_path):
    src = _make_source(tmp_path, "iptoasn", IPS25[:3], category="geo_asn")

    def boom(ip):
        raise AssertionError("geo_asn 通道不得回查引擎 (S13 非目标)")

    r = sentinel_probe(src, boom)
    assert r["pass"] is None                 # 显式 N/A, 不冒充 False/True
    assert r["probes"] == [] and r["status"] == "N/A"
    assert "coverage_check" in r["reason"]   # 指路键集型判据


# ── fail-closed 边界 ───────────────────────────────────────────


def test_unknown_category_fails_closed(tmp_path):
    src = _make_source(tmp_path, "weird", IPS25[:3], category="other")
    r = sentinel_probe(src, _lookup({}))
    assert r["pass"] is False and r["status"] == "UNKNOWN-CATEGORY"
    assert r["probes"] == []


def test_no_members_fails_closed(tmp_path, sample_face):
    src = _FakeSource("ghost", tmp_path / "missing.txt")  # 原始文件缺席
    r = sentinel_probe(src, _lookup({}))
    assert r["pass"] is False and r["probes"] == []
    assert r["status"] == "NO-MEMBERS"


# ── 采样确定性 (接口条款 2) ────────────────────────────────────


def test_sampling_determinism_same_seed_same_result(tmp_path, sample_face):
    ips = _ips("45.60.15.", 40)              # 40 选 20
    src = _make_source(tmp_path, "cand", ips)
    lk = _lookup({ip: _hit("spam", "cand") for ip in ips})
    a = sentinel_probe(src, lk, seed=1234)
    b = sentinel_probe(src, lk, seed=1234)
    assert [p["ip"] for p in a["probes"]] == [p["ip"] for p in b["probes"]]
    # 缺省 seed(名派生)亦逐次可复算, 且 seed 落结果供报告复算
    d1, d2 = sentinel_probe(src, lk), sentinel_probe(src, lk)
    assert [p["ip"] for p in d1["probes"]] == [p["ip"] for p in d2["probes"]]
    assert d1["seed"] == stable_seed("cand")
    # 异 seed → 采样重排(40 选 20, 撞序概率可忽略)
    c = sentinel_probe(src, lk, seed=99)
    assert [p["ip"] for p in c["probes"]] != [p["ip"] for p in a["probes"]]


# ── coverage_check (S13 键集型) ────────────────────────────────


def test_coverage_check_fraction_and_dedup(tmp_path):
    ips = _ips("45.60.16.", 5)
    answers = {ip: {"is_tor": True} for ip in ips[:3]}   # 3 可回查
    src = _make_source(tmp_path, "danmeuk_tor", ips, category="asset",
                       fields=("is_tor",), answers=answers)
    r = coverage_check(src, ips + ips[:2])               # 带重复成员
    assert r == {"source": "danmeuk_tor", "n": 5, "hits": 3, "covered": 0.6}


def test_coverage_check_empty_keyset_is_none_not_zero(tmp_path):
    src = _make_source(tmp_path, "iptoasn", [], category="geo_asn")
    r = coverage_check(src, [])
    assert r["covered"] is None and r["n"] == 0    # 空分母不冒充 0


def test_own_accusing_ctypes_missing_verdict_detail_not_counted():
    """#529 裁决 2026-11-28:detail 缺 verdict 键 = 不算指控(旧口径兑底
    malicious;逐源变体同收 accusation.is_accusation 单一口径)。"""
    from ipdb._eval.sentinel import _own_accusing_ctypes
    payload = {"classifications": {"c2-server": {
        "verdict": "malicious",
        "details": [{"source": "s1"},
                    {"source": "s1", "verdict": "malicious"}]}}}
    assert _own_accusing_ctypes(payload, "s1") == {"c2-server"}
    all_missing = {"classifications": {"c2-server": {
        "verdict": "malicious", "details": [{"source": "s1"}]}}}
    assert _own_accusing_ctypes(all_missing, "s1") == set()

def test_sentinel_failed_reason_names_ingest_face_miss(tmp_path, sample_face):
    """#1500:失败时 reason 写清「采样到 N 个地址里 M 个不在入库面」;
    #1509 评审 F9:措辞中性列举可能原因,不预设网段列嫌疑。
    #1673 r3:infra-noise 子句按面条件化 —— 解析器面下闸已在
    member_networks 内部过掉(sentinel.py causes 拼接同款条件)。"""
    src = _make_source(tmp_path, "s1500", _ips("45.60.11.", 5))
    res = sentinel_probe(src, _lookup({}), n=5, seed=1)
    assert res["pass"] is False and res["status"] == "FAILED"
    assert "sampled 5 addresses, 5 not in ingest face" in res["reason"]
    assert "possible causes" in res["reason"]
    assert "network-segment" not in res["reason"]
    if sample_face == "parser":
        assert "infra-noise" not in res["reason"]
    else:
        assert "ingest-time infra-noise gate" in res["reason"]


def test_sentinel_failed_reason_follows_default_face(monkeypatch, tmp_path):
    """#1674 T6 翻缺省:不带开关 = 缺省解析器面,失败原因里不再列
    「ingest-time infra-noise gate」;显式 `IP_RADAR_EVAL_PARSER_FACE=0`
    = 旧面,原因里仍列。假源与 test_sentinel_failed_reason_names_ingest_face_miss
    同款(纯 IP 行,lookup 全空)。"""
    src = _make_source(tmp_path, "s1674", _ips("45.60.12.", 5))
    monkeypatch.delenv("IP_RADAR_EVAL_PARSER_FACE", raising=False)
    res = sentinel_probe(src, _lookup({}), n=5, seed=1)
    assert res["pass"] is False and res["status"] == "FAILED"
    assert "ingest-time infra-noise gate" not in res["reason"]
    monkeypatch.setenv("IP_RADAR_EVAL_PARSER_FACE", "0")
    res2 = sentinel_probe(src, _lookup({}), n=5, seed=1)
    assert res2["pass"] is False and res2["status"] == "FAILED"
    assert "ingest-time infra-noise gate" in res2["reason"]
