"""B2(#981):Registry.lookup_key —— 非 IP 键查询的 collect+fuse 镜像。

钉什么:
- 契约字段(key / key_type=None / raw=None / classifications / attributes /
  threat / error=None),三证据字段与 GET /api/lookup/{ip} 同一套序列化
  (LookupResult.to_dict 的同名键);
- 假源键库那一票进 classifications;没有键库(has_keys=False)的源不参与
  也不计数;
- 没人有证据的键:classifications / attributes 空,threat 形状与「查一个
  无证据 IP」相同(registry.lookup 结果对照);
- fuse(inp) 在 addr=None 下跑得通(设计稿判断:_merge.RangeSpecificity.
  merge 只在证人带 ip_range 时碰地址;#981 任务书 §4 要求测试证明)。
"""
import ipaddress

from ipdb._registry import Registry, new_input
from ipdb._sources._base import CsvSource


class _KeySrc(CsvSource):
    """带键库证据面的假源:query_key 直接回内存行(不落盘,
    键库存储面由 test_strkeys.py 钉)。"""

    name = "keysrc"
    filename = "keysrc.csv"
    fields = ("marker",)
    stale_days = 1
    reliability = 0.8
    has_keys = True

    def __init__(self, data_dir, rows_by_key=None):
        super().__init__(data_dir)
        self.rows_by_key = rows_by_key or {}

    def parse_row(self, row):
        return {"_ip": row[0]}

    def query_key(self, key: str) -> list[dict]:
        return list(self.rows_by_key.get(key, []))


class _PlainSrc(CsvSource):
    """无键库的对照源:不得参与 lookup_key。"""

    name = "plainsrc"
    filename = "plainsrc.csv"
    fields = ("marker",)
    stale_days = 1
    reliability = 0.5

    def __init__(self, data_dir):
        super().__init__(data_dir)
        self.key_queries = 0

    def query_key(self, key: str) -> list[dict]:
        self.key_queries += 1
        return [{"classification_type": "c2-server", "verdict": "malicious"}]


def _registry(tmp_path, *sources):
    return Registry(sources=list(sources))


EVIDENCE = {"classification_type": "c2-server", "verdict": "malicious",
            "reliability": 0.8, "confidence": 90}


def test_lookup_key_contract_fields(tmp_path):
    src = _KeySrc(tmp_path, {"evil.example": [dict(EVIDENCE)]})
    plain = _PlainSrc(tmp_path)
    reg = _registry(tmp_path, src, plain)
    res = reg.lookup_key("evil.example")
    assert res["key"] == "evil.example"
    assert res["key_type"] is None and res["raw"] is None
    assert res["error"] is None
    assert set(res) == {"key", "key_type", "raw", "classifications",
                        "attributes", "threat", "error"}
    assert "c2-server" in res["classifications"]
    cls = res["classifications"]["c2-server"]
    assert cls["verdict"] == "malicious" and cls["detected"] is True
    assert any(s["source"] == "keysrc" for s in cls["sources"])
    # 无键库源不参与、也不计数(查不到就当缺席)
    assert plain.key_queries == 0
    # threat 顶层判定吃到那一票
    assert res["threat"]["verdict"] == "malicious"


def test_lookup_key_no_evidence_empty_and_threat_shape(tmp_path):
    """没人有证据的键:三证据面全空,threat 形状与查一个无证据 IP 相同
    (用 registry.lookup 的结果对照)。"""
    src = _KeySrc(tmp_path, {"evil.example": [dict(EVIDENCE)]})
    reg = _registry(tmp_path, src)
    src._path.write_text("6.6.6.6\n")   # 真实 IP 重建路径走通,IP 库才有 ptr
    src.rebuild()                        # IP 库提交,load 后 db_loaded 才为真,lookup 门才开
    src.load()
    res = reg.lookup_key("nobody-queried.example")
    assert res["classifications"] == {}
    assert res["attributes"] == {}
    empty_ip = reg.lookup("6.6.6.6")          # 非 curated 公网地址,零证据
    threat_empty = empty_ip.threat_summary()
    assert set(res["threat"]) == set(threat_empty)
    assert res["threat"]["verdict"] == threat_empty["verdict"] == "benign"
    assert res["threat"]["confidence"] == threat_empty["confidence"] == 0
    assert res["threat"]["types"] == threat_empty["types"] == []


def test_lookup_key_allowed_sources_scope(tmp_path):
    """allowed_sources 白名单语义与 collect 同款:不在名单内的键库源不查。"""
    a = _KeySrc(tmp_path, {"x.example": [dict(EVIDENCE)]})
    b = _KeySrc(tmp_path, {"x.example": [dict(EVIDENCE)]})
    b.name = "keysrc-b"
    b.filename = "keysrc-b.csv"
    reg = _registry(tmp_path, a, b)
    res = reg.lookup_key("x.example", allowed_sources=frozenset({"keysrc"}))
    assert set(res["classifications"]) == {"c2-server"}
    cls = res["classifications"]["c2-server"]
    assert [s["source"] for s in cls["sources"]] == ["keysrc"]


def test_fuse_runs_with_addr_none(tmp_path):
    """fuse(inp) 在 addr=None 下跑通(#981 任务书 §4):证据带 ip_range
    证人也不炸(_merge.RangeSpecificity.merge 对 None addr 走字符串回退)。"""
    rows = [dict(EVIDENCE), {"ip_range": "1.2.3.0/24", "country_code": "AU"}]
    src = _KeySrc(tmp_path, {"evil.example": rows})
    reg = _registry(tmp_path, src)
    res = reg.lookup_key("evil.example")
    assert res["error"] is None
    assert "c2-server" in res["classifications"]
