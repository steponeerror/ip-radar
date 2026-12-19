"""#1447 PR A:非 IP 属性通道 —— 「只出属性的键源不计入判定」主证据。

钉什么(设计稿 attr-channel/design.md §4):
- 主证据:同一域名带 domain_reg_date 属性时,classifications 与 threat 的
  JSON 和「属性源被禁用」时逐字节相同(同一注册表,开关两态);
- 只有属性源、没有指控源 → classifications 空(hash 路结论 not_found、
  reporting_source_count=0),attributes 照常带槽;
- 同一源交两个不同日期 → 两条陈述,顺序 = 交出来的顺序(非布尔值
  _order_asset_stmts 原序返回);
- 入口保险:带 classification_type + verdict="" + 槽键的记录 → 拒收、
  不入观测(#515 入口检查);
- route_record 把新键留在顶层(进 attributes 的前提);
- 开关三态:键类型关 → 403 key_type_disabled;allowed_sources 不含
  属性源 → 无属性;
- 陈述出海形状恰三键 {source, value, native_type}(AssetStatementOut 契约)。

全部 fake/stub,零网络。
"""
import json
import os
import sys
from types import SimpleNamespace

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

import pytest
from fastapi.testclient import TestClient

import main
from conftest import SAME_ORIGIN
from ipdb import _registry
from ipdb._sources._base import CsvSource

ATTR_KEY = "evil.example"
CLEAN_KEY = "fresh.example"
ATTR_DATE = "2026-12-19"
EVIDENCE = {"classification_type": "c2-server", "verdict": "malicious",
            "reliability": 0.8, "confidence": 90}


class _AccuseSrc(CsvSource):
    """假指控源:对 ATTR_KEY 交一条 malicious 观测(照 test_stream_keys._KeySrc)。"""

    name = "accusesrc"
    filename = "accusesrc.csv"
    fields = ("marker",)
    stale_days = 1
    reliability = 0.8
    has_keys = True
    key_types = ("domain", "url", "hash")  # #1371 守卫:has_keys=True 必须声明

    def __init__(self, data_dir):
        super().__init__(data_dir)
        self.rows_by_key = {ATTR_KEY: [dict(EVIDENCE)]}

    def parse_row(self, row):
        return {"_ip": row[0]}

    def query_key(self, key: str) -> list[dict]:
        return list(self.rows_by_key.get(key, []))


class _AttrSrc(CsvSource):
    """假属性源(只出属性不出指控):无 classification_type、verdict 缺省,
    行里只有 ASSET_SLOTS 槽键 —— ingest 不把它变观测,只收进 attributes。"""

    name = "attrsrc"
    filename = "attrsrc.csv"
    category = "asset"
    fields = ("domain_reg_date",)
    stale_days = 1
    has_keys = True
    key_types = ("domain",)

    def __init__(self, data_dir, rows_by_key=None):
        super().__init__(data_dir)
        self.rows_by_key = rows_by_key or {
            ATTR_KEY: [{"domain_reg_date": ATTR_DATE}],
            CLEAN_KEY: [{"domain_reg_date": ATTR_DATE}],
        }

    def parse_row(self, row):
        return {"_ip": row[0]}

    def query_key(self, key: str) -> list[dict]:
        return list(self.rows_by_key.get(key, []))


@pytest.fixture(autouse=True)
def _hermetic_gate(monkeypatch):
    monkeypatch.setattr(main._cold_gate, "coverage_building", lambda: False)


@pytest.fixture()
def client(tmp_path, tiny_db):
    """指控源 + 属性源都装进注册表(快照由 registry_snapshot_restore 还原)。"""
    _registry.install_sources(
        list(_registry.sources()) + [_AccuseSrc(tmp_path), _AttrSrc(tmp_path)])
    return TestClient(main.app, headers=SAME_ORIGIN)


def _lookup(client, q):
    r = client.get("/api/lookup", params={"q": q})
    assert r.status_code == 200
    return r.json()["result"]


# ── 主证据:属性不计入判定 ──────────────────────────────────────

def test_attr_source_does_not_change_classifications_or_threat(client):
    """主证据(设计稿 §4 断言 1):同一注册表、属性源开关两态,
    classifications 与 threat 的 JSON 逐字节相同;属性本身只在开态出现。"""
    on = _lookup(client, ATTR_KEY)
    _registry.set_source_enabled("attrsrc", False)
    off = _lookup(client, ATTR_KEY)
    assert json.dumps(on["classifications"]) == json.dumps(off["classifications"])
    assert json.dumps(on["threat"]) == json.dumps(off["threat"])
    # 陈述出海形状恰三键(AssetStatementOut 契约);value 是 Any,日期字符串装得下
    assert on["attributes"]["domain_reg_date"] == [
        {"source": "attrsrc", "value": ATTR_DATE, "native_type": None}]
    assert "domain_reg_date" not in off["attributes"]


def test_attr_only_source_yields_no_classification(client):
    """断言 2(域):只有属性源命中、无指控 → classifications 空、attributes 有槽。"""
    body = _lookup(client, CLEAN_KEY)
    assert body["classifications"] == {}
    assert body["attributes"]["domain_reg_date"] == [
        {"source": "attrsrc", "value": ATTR_DATE, "native_type": None}]


def test_attr_only_hash_conclusion_not_found(client, tmp_path):
    """断言 2(hash 路,#1041 口径):属性不影响 conclusion /
    reporting_source_count —— 结论 not_found、举报源数 0,attributes 照常。"""
    import hashlib
    h = "md5:" + hashlib.md5(CLEAN_KEY.encode()).hexdigest()
    src = _AttrSrc(tmp_path, {h: [{"domain_reg_date": ATTR_DATE}]})
    _registry.install_sources(list(_registry.sources()) + [src])
    payload = _registry.lookup_key(h)
    assert payload["conclusion"] == "not_found"
    assert payload["reporting_source_count"] == 0
    assert payload["attributes"]["domain_reg_date"] == [
        {"source": "attrsrc", "value": ATTR_DATE, "native_type": None}]


def test_two_dates_two_statements_in_harvest_order(client, tmp_path):
    """断言 3:同一源交两个不同日期 → 两条陈述,顺序 = 交出来的顺序
    (去重按 (source, value, native_type),值不同不去;非布尔值
    _order_asset_stmts 原序返回)。只装一个属性源,避免与夹具源重名叠加。"""
    import main as _main
    from conftest import SAME_ORIGIN as _SO
    rows = {CLEAN_KEY: [
        {"domain_reg_date": "2026-12-18"},
        {"domain_reg_date": "2026-12-19"},
    ]}
    _registry.install_sources(
        [s for s in _registry.sources() if s.name != "attrsrc"]
        + [_AccuseSrc(tmp_path), _AttrSrc(tmp_path, rows)])
    cl = TestClient(_main.app, headers=_SO)
    r = cl.get("/api/lookup", params={"q": CLEAN_KEY})
    assert r.status_code == 200
    body = r.json()["result"]
    assert [s["value"] for s in body["attributes"]["domain_reg_date"]] == [
        "2026-12-18", "2026-12-19"]
    assert all(s["source"] == "attrsrc"
               for s in body["attributes"]["domain_reg_date"])


# ── 入口保险与路由 ────────────────────────────────────────────

def test_entry_guard_rejects_typed_verdictless_record(caplog):
    """#515 入口检查:带 classification_type + verdict=""(弃权拼写)+
    槽键的记录不进观测,打 WARNING 一次(将来新源这样写 = 入口先红)。"""
    import logging
    inp = _registry.new_input(ATTR_KEY, None, None)
    fake = SimpleNamespace(name="attrsrc")
    with caplog.at_level(logging.WARNING):
        _registry.ingest(inp, fake, {
            "classification_type": "c2-server", "verdict": "",
            "domain_reg_date": ATTR_DATE})
    assert inp.observations == []
    assert any("empty verdict" in r.getMessage()
               and r.levelno == logging.WARNING for r in caplog.records)


def test_route_record_keeps_domain_reg_date_top_level():
    """route_record:新槽 ∈ ALL_KNOWN → 留在顶层;否则折进 extra 后
    ingest 的属性循环永远见不到它(变异证红位)。"""
    from ipdb._evidence import route_record
    raw = {"domain_reg_date": ATTR_DATE, "port": 22}
    out = route_record(raw)
    assert out["domain_reg_date"] == ATTR_DATE
    assert out["extra"] == {"port": 22}


# ── 开关三态 ─────────────────────────────────────────────────

def test_key_type_disabled_returns_403(client):
    """键类型关 → 403 key_type_disabled(#1371):查都不查,属性跟着停。"""
    from ipdb._registry import KeyTypeDisabled  # noqa: F401 — 存在性自检
    _registry.set_key_type_enabled("domain", False)
    try:
        r = client.get("/api/lookup", params={"q": ATTR_KEY})
        assert r.status_code == 403
        assert r.json()["error"]["code"] == "key_type_disabled"
    finally:
        _registry.set_key_type_enabled("domain", True)


def test_allowed_sources_without_attr_source_no_attribute(client):
    """allowed_sources 不含属性源 → 循环跳过,属性不出;指控源在内照常。"""
    payload, _inp, _groups = _registry.lookup_key_with_input(
        ATTR_KEY, allowed_sources=frozenset({"accusesrc"}),
        enforce_key_types=False)
    assert payload["classifications"]
    assert "domain_reg_date" not in payload["attributes"]
