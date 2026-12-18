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
    key_types = ("domain", "url", "hash")  # #1371 守卫:has_keys=True 必须声明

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


# ── #1059 同发布者算一个证人(键侧结果行)────────────────────────


def _real_named(tmp_path, name, rows_by_key):
    """真名假源:发布者表(import 时按真源灌装)按真名才能归并;
    有效 r 走 _merge.SOURCE_RELIABILITY 表命中,行值不盖表。"""
    src = _KeySrc(tmp_path, rows_by_key)
    src.name = name
    src.filename = f"{name}.csv"
    return src


def test_lookup_key_same_publisher_counts_once(tmp_path):
    key = "http://evil.example/payload"
    tf = _real_named(tmp_path, "threatfox", {key: [dict(EVIDENCE)]})
    uh = _real_named(tmp_path, "urlhaus", {key: [dict(EVIDENCE)]})
    reg = _registry(tmp_path, tf, uh)
    res = reg.lookup_key(key)
    cls = res["classifications"]["c2-server"]
    assert cls["corroborated"] is False
    assert cls["publishers"] == ["abuse.ch"]
    assert cls["publisher_total"] == 1
    assert cls["same_publisher"] == [
        {"publisher": "abuse.ch", "sources": ["threatfox", "urlhaus"]}]
    # 证据不灭失:sources 照旧两家都在
    assert sorted(s["source"] for s in cls["sources"]) == [
        "threatfox", "urlhaus"]
    # 顶层徽标数同一个证人
    assert res["threat"]["first_hand_source_count"] == 1
    # 组 confidence = 较强那家单独的值(两次单源查询里较大者)
    solo_tf = _registry(tmp_path, tf).lookup_key(
        key, allowed_sources=frozenset({"threatfox"}))
    solo_uh = _registry(tmp_path, uh).lookup_key(
        key, allowed_sources=frozenset({"urlhaus"}))
    c_tf = solo_tf["classifications"]["c2-server"]["confidence"]
    c_uh = solo_uh["classifications"]["c2-server"]["confidence"]
    assert cls["confidence"] == max(c_tf, c_uh)
    # 单指控组顶层 confidence 恒等组 confidence
    assert res["threat"]["confidence"] == cls["confidence"]


def test_lookup_key_third_publisher(tmp_path):
    # 4.2 两段(设计稿 §5 的 tweetfeed 版做不出来,改 thirdsrc):
    # 同发布者对(threatfox+urlhaus)已并成一家,第三家不同发布者 →
    # publisher_total == 2;r=0.70 时旗亮、first_hand 2;
    # r=0.50 时系数恒 0 不算证人、旗不亮、first_hand 1。
    key = "http://evil.example/payload"
    tf = _real_named(tmp_path, "threatfox", {key: [dict(EVIDENCE)]})
    uh = _real_named(tmp_path, "urlhaus", {key: [dict(EVIDENCE)]})
    for r, corr, fh in ((0.70, True, 2), (0.50, False, 1)):
        third = _real_named(tmp_path, "thirdsrc", {key: [
            {"classification_type": "c2-server", "verdict": "malicious",
             "reliability": r, "confidence": 90}]})
        res = _registry(tmp_path, tf, uh, third).lookup_key(key)
        cls = res["classifications"]["c2-server"]
        assert cls["corroborated"] is corr, r
        assert cls["publisher_total"] == 2, r
        assert res["threat"]["first_hand_source_count"] == fh, r


def test_lookup_key_publishers_split_across_groups_pool_at_top(tmp_path):
    # 同发布者两家分开在不同分类组:各组内没归并 → 不带新键;顶层池
    # 化把两家并成一个证人(confidence = 单源查询里较大者,徽标 1)。
    key = "http://evil.example/payload"
    tf = _real_named(tmp_path, "threatfox", {key: [
        {"classification_type": "c2-server", "verdict": "malicious",
         "reliability": 0.85, "confidence": 90}]})
    uh = _real_named(tmp_path, "urlhaus", {key: [
        {"classification_type": "malware-distribution",
         "verdict": "malicious", "reliability": 0.55, "confidence": 60}]})
    reg = _registry(tmp_path, tf, uh)
    res = reg.lookup_key(key)
    for ctype in ("c2-server", "malware-distribution"):
        cls = res["classifications"][ctype]
        assert "publishers" not in cls, ctype
        assert "publisher_total" not in cls, ctype
        assert "same_publisher" not in cls, ctype
    solo_tf = _registry(tmp_path, tf).lookup_key(
        key, allowed_sources=frozenset({"threatfox"}))
    solo_uh = _registry(tmp_path, uh).lookup_key(
        key, allowed_sources=frozenset({"urlhaus"}))
    assert res["threat"]["confidence"] == max(
        solo_tf["threat"]["confidence"],
        solo_uh["threat"]["confidence"])
    assert res["threat"]["first_hand_source_count"] == 1


def test_ip_fuse_keeps_both_same_publisher_sources(tmp_path):
    """IP 路径不走同发布者去重(开关缺省关,靠变异 2 证红):两家同属
    abuse.ch 在 IP 行照旧算两个证人、旗亮、无三新键。"""
    import ipaddress

    from ipdb._types import EvidenceObservation
    inp = new_input("6.6.6.6", ipaddress.ip_address("6.6.6.6"))
    inp.observations.extend([
        EvidenceObservation(source="threatfox",
                            classification_type="c2-server",
                            verdict="malicious", reliability=0.85),
        EvidenceObservation(source="urlhaus",
                            classification_type="c2-server",
                            verdict="malicious", reliability=0.55),
    ])
    res = _registry(tmp_path).fuse(inp)
    cls = res.classifications["c2-server"]
    assert cls.corroborated is True
    assert res.threat_summary()["first_hand_source_count"] == 2
    from ipdb._types import classification_to_dict
    assert "publishers" not in classification_to_dict(cls)


def test_lookup_key_group_key_order_with_publisher_keys(tmp_path):
    # 老键序一个不换;三个新键只在键侧真归并时追加在 sources 之后。
    key = "http://evil.example/payload"
    tf = _real_named(tmp_path, "threatfox", {key: [dict(EVIDENCE)]})
    uh = _real_named(tmp_path, "urlhaus", {key: [dict(EVIDENCE)]})
    res = _registry(tmp_path, tf, uh).lookup_key(key)
    cls = res["classifications"]["c2-server"]
    assert list(cls)[-4:] == ["sources", "publishers",
                              "publisher_total", "same_publisher"]
    assert list(cls)[:15] == [
        "type", "verdict", "detected", "confidence", "algorithm",
        "corroborated", "reporter_total", "verdict_conflict",
        "has_archive", "malware_names", "details", "detail_families",
        "detail_first_seen", "detail_last_seen", "sources"]


def test_lookup_key_no_merge_no_new_keys(tmp_path):
    """钉「没变」(靠变异 8 证红):没归并就不带三新键——单源;
    threatfox+tweetfeed(不同发布者)。"""
    key = "http://evil.example/payload"
    solo = _real_named(tmp_path, "threatfox", {key: [dict(EVIDENCE)]})
    res = _registry(tmp_path, solo).lookup_key(key)
    cls = res["classifications"]["c2-server"]
    assert "publishers" not in cls
    tf = _real_named(tmp_path, "threatfox", {key: [dict(EVIDENCE)]})
    tw = _real_named(tmp_path, "tweetfeed", {key: [dict(EVIDENCE)]})
    res2 = _registry(tmp_path, tf, tw).lookup_key(key)
    cls2 = res2["classifications"]["c2-server"]
    assert "publishers" not in cls2
    assert "same_publisher" not in cls2
