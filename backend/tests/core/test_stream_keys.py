"""#983 B3:批量流非 IP 键行(接口契约 cut1/api-contract.md §2)。

钉什么:
- 混合批里 IP 行的 row 事件与纯 IP 批逐字节相同(字节不变门);
- 键行 result 是 ObservableResult 字形,键序 key → key_type → raw →
  classifications → attributes → threat → error,raw = 用户原串,
  key = 规范键;
- start.total = 输入行数;progress.done 单调不减;done.recognized =
  键行数且排在 ipv6_unsupported 之后;
- 纯 IP 批的 done 与改前逐字节相同(手写字面量等价断言);
- 只有键行的批走通;invalid_lines 仍只数认不出的行;
- source 范围(Bearer key)收窄键行归因(与 IP 行同口径,Task 5)。

搭法照 test_lookup_key.py 的假键源(#981)+ tiny_db(IP 侧与查询门)。
"""
import asyncio
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

import pytest
from fastapi.testclient import TestClient

import main
from conftest import SAME_ORIGIN, KEY_JWT_SECRET
from ipdb import _apikeys, _auth, _cidr
from ipdb import _stream as stream_mod
from ipdb._sources._base import CsvSource


class _KeySrc(CsvSource):
    """带键库证据面的假源(照 test_lookup_key.py):query_key 回内存行。"""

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

DOMAIN_RAW = "evil.example"
URL_RAW = "https://phish.example/payload#run"
HASH_RAW = "d41d8cd98f00b204e9800998ecf8427e"
JUNK_RAW = "nope_not_a_key"   # 下划线首标签 → 认不出

IP_LINES = ["8.8.8.8", "1.1.1.1"]
MIXED_LINES = IP_LINES + [DOMAIN_RAW, URL_RAW, HASH_RAW, JUNK_RAW]


def _is_ip_row(line):
    """IP 行 = row 事件且 result 不带 key_type(评审 #996-b:按事件
    类型字段筛,不用子串——'"key_type"' 会误中 raw 恰含该子串的行)。"""
    e = json.loads(line)
    return e["type"] == "row" and "key_type" not in e["result"]


def _is_key_row(line):
    """键行 = row 事件且 result 带 key_type;返回时保留原行文本,
    字节对照仍用原串。"""
    e = json.loads(line)
    return e["type"] == "row" and "key_type" in e["result"]


def _lines_of_type(text, *types):
    """按事件类型筛 NDJSON 行,返回原行文本(字节对照用原串)。"""
    return [l for l in text.splitlines() if json.loads(l)["type"] in types]


@pytest.fixture(autouse=True)
def _hermetic_gate(monkeypatch):
    monkeypatch.setattr(main._cold_gate, "coverage_building", lambda: False)


@pytest.fixture()
def key_src(tmp_path):
    """假键源装进注册表(tiny_db 已装 IP 侧源);快照由顶层
    registry_snapshot_restore 自动还原。"""
    from ipdb import _registry
    src = _KeySrc(tmp_path, {
        "evil.example": [dict(EVIDENCE)],
        "md5:d41d8cd98f00b204e9800998ecf8427e": [dict(EVIDENCE)],
        "https://phish.example/payload#run": [dict(EVIDENCE)],
    })
    _registry.install_sources(list(_registry.sources()) + [src])
    return src


@pytest.fixture()
def client(tiny_db, key_src):
    return TestClient(main.app, headers=SAME_ORIGIN)


def _post_stream(client, lines):
    r = client.post("/api/query/stream", json={"ips": lines})
    assert r.status_code == 200
    return [json.loads(line) for line in r.text.splitlines() if line]


def _ip_rows(events):
    return [e for e in events if e["type"] == "row" and "ip" in e["result"]]


def _key_rows(events):
    return [e for e in events if e["type"] == "row" and "key_type" in e["result"]]


def test_ip_rows_byte_identical_with_and_without_keys(client):
    """同一批 IP 单独查一次、再混着键行查一次,IP 行事件逐字节相等
    (#983 任务书;契约 §2「IP 行的 result 一个字节不变」)。"""
    pure = client.post("/api/query/stream", json={"ips": IP_LINES})
    mixed = client.post("/api/query/stream", json={"ips": MIXED_LINES})
    pure_lines = [l for l in pure.text.splitlines() if l]
    mixed_lines = [l for l in mixed.text.splitlines() if l]
    pure_ip = [l for l in pure_lines if json.loads(l)["type"] == "row"]
    mixed_ip = [l for l in mixed_lines if _is_ip_row(l)]
    assert len(pure_ip) == len(IP_LINES)
    assert pure_ip == mixed_ip   # 原始 NDJSON 行级字节相等(orjson 键序稳定)


def test_key_row_result_shape_and_order(client):
    events = _post_stream(client, MIXED_LINES)
    rows = _key_rows(events)
    assert len(rows) == 3
    by_raw = {e["result"]["raw"]: e["result"] for e in rows}
    assert set(by_raw) == {DOMAIN_RAW, URL_RAW, HASH_RAW}
    # 域名、URL 行老键序(#1041 起哈希行分叉:_hash_conclusion.conclude,
    # 新键序 = 老 + conclusion / reporting_source_count,无 threat)
    for raw in (DOMAIN_RAW, URL_RAW):
        res = by_raw[raw]
        assert list(res) == ["key", "key_type", "raw", "classifications",
                             "attributes", "threat", "error"]
        assert res["raw"] == raw          # 用户原串
        assert res["error"] is None
    hash_res = by_raw[HASH_RAW]
    assert list(hash_res) == ["key", "key_type", "raw", "conclusion",
                              "reporting_source_count", "classifications",
                              "attributes", "error"]
    assert hash_res["raw"] == HASH_RAW
    assert hash_res["error"] is None
    assert by_raw[DOMAIN_RAW]["key"] == "evil.example"
    assert by_raw[DOMAIN_RAW]["key_type"] == "domain"
    assert "c2-server" in by_raw[DOMAIN_RAW]["classifications"]
    assert by_raw[URL_RAW]["key"] == "https://phish.example/payload#run"
    assert by_raw[URL_RAW]["key_type"] == "url"
    # 修批 P2-1:URL 行和哈希行也断言证据(原先只钉域名行,URL/哈希
    # 返回空也能绿)
    assert "c2-server" in by_raw[URL_RAW]["classifications"]
    assert by_raw[HASH_RAW]["key"] == "md5:d41d8cd98f00b204e9800998ecf8427e"
    assert by_raw[HASH_RAW]["key_type"] == "hash"
    assert "c2-server" in by_raw[HASH_RAW]["classifications"]
    assert by_raw[HASH_RAW]["conclusion"] == "malicious"   # #1041


def test_start_total_progress_monotonic_done_recognized(client):
    events = _post_stream(client, MIXED_LINES)
    start = events[0]
    # total = IP 地址数 + 键行数(认不出的行不占号,与旧口径一致)
    assert start == {"type": "start", "total": len(MIXED_LINES) - 1}
    dones = [e for e in events if e["type"] == "progress"]
    dones_seq = [e["done"] for e in dones]
    assert dones_seq == sorted(dones_seq)          # 单调不减
    done = [e for e in events if e["type"] == "done"][-1]
    assert list(done) == ["type", "invalid_lines", "ipv6_unsupported",
                          "recognized"]
    assert done["recognized"] == 3                  # 键行数
    assert done["invalid_lines"] == 1               # 认不出的行不占序号


def test_pure_ip_batch_bytes_unchanged(client):
    """纯 IP 批全部事件与改前逐字节相同:done 恰为旧手写字面量的
    orjson 输出(#983 任务书;变异②判据)。"""
    r = client.post("/api/query/stream", json={"ips": IP_LINES})
    lines = r.text.splitlines()
    import orjson
    assert lines[-1] == orjson.dumps(
        {"type": "done", "invalid_lines": 0, "ipv6_unsupported": 0}).decode()
    assert all("recognized" not in l for l in lines)
    assert lines[0] == orjson.dumps(
        {"type": "start", "total": len(IP_LINES)}).decode()


def test_keys_only_batch_completes(client):
    """只有键行的批(total == recognized)走通:start → 键行 → done。"""
    lines = [DOMAIN_RAW, URL_RAW, HASH_RAW, JUNK_RAW]
    events = _post_stream(client, lines)
    assert events[0] == {"type": "start", "total": 3}   # 3 键行,垃圾行不占号
    assert len(_key_rows(events)) == 3
    assert len(_ip_rows(events)) == 0
    done = [e for e in events if e["type"] == "done"][-1]
    assert done["invalid_lines"] == 1
    assert done["recognized"] == 3
    assert "error" not in done and "code" not in done


class _CountingKeySrc(CsvSource):
    """记录查键顺序的假源(修批多片用例):query_key 只记不发证据。"""

    name = "countsrc"
    filename = "countsrc.csv"
    fields = ("marker",)
    stale_days = 1
    reliability = 0.8
    has_keys = True
    key_types = ("domain", "url", "hash")  # #1371 守卫:has_keys=True 必须声明

    def __init__(self, data_dir):
        super().__init__(data_dir)
        self.lookups = []

    def parse_row(self, row):
        return {"_ip": row[0]}

    def query_key(self, key: str) -> list[dict]:
        self.lookups.append(key)
        return []


def _drain_agen(agen):
    async def _run():
        return [json.loads(e) async for e in agen]
    return asyncio.run(_run())


# ── 修批 P1-1:混合批 IP 行行号逐项 ─────────────────────────────

IDX_MIX_LINES = ["8.8.8.8", DOMAIN_RAW, "1.1.1.1", "1.2.3.0/30",
                 "https://phish.example/a", "9.9.9.9"]


def test_mixed_batch_key_before_ip_rows_idx_complete(client):
    """修批 P1-1:键行夹在 IP 行中间时,每个 row 事件用输入行号——
    6 行输入(/30 展开 4 地址)共 9 项,idx 恰为 0 到 8 不重不漏,
    键行占 1、7;start.total == 9。"""
    events = _post_stream(client, IDX_MIX_LINES)
    assert events[0] == {"type": "start", "total": 9}
    idxs = [e["idx"] for e in events if e["type"] == "row"]
    assert sorted(idxs) == list(range(9))
    assert len(set(idxs)) == len(idxs)
    assert [e["idx"] for e in _key_rows(events)] == [1, 7]


def test_key_rows_emit_in_input_order_and_last_progress_full(client):
    """修批 P2-1:键行按输入顺序发出;done 前最后一条 progress 是
    done=total。"""
    events = _post_stream(client, MIXED_LINES)
    assert [r["idx"] for r in _key_rows(events)] == [2, 3, 4]
    progs = [e for e in events if e["type"] == "progress"]
    assert progs[-1] == {"type": "progress", "done": 5, "total": 5}
    assert events[-1]["type"] == "done"


# ── 修批 P1-2/P2-3:P2-4:_finish_key_rows 分片查 + 出错终态(直接调,
# 不计私名 patch 基线)─────────────────────────────────────────

def test_finish_key_rows_chunked_incremental_order_full_progress(tmp_path):
    """多片(401 键,缺省片 200 → 3 片):一片算完发一片再查下一片
    (第一片发完时已查键数恰 200,非整批预查);行事件顺序 = 输入顺序;
    唯一一条 progress 是 done=total;done 带 recognized=401。"""
    from ipdb import _registry
    src = _CountingKeySrc(tmp_path)
    _registry.install_sources(list(_registry.sources()) + [src])
    expansion = _cidr.expand_inputs(
        ["k%d.example" % i for i in range(401)])
    assert expansion.recognized == 401

    async def _collect():
        events = []
        agen = stream_mod._finish_key_rows(expansion, None)
        for _ in range(200):
            evt = json.loads(await agen.__anext__())
            assert evt["type"] == "row"
            events.append(evt)
        assert len(src.lookups) == 200   # 第二片还没查
        async for raw in agen:
            events.append(json.loads(raw))
        return events

    events = asyncio.run(_collect())
    rows = [e for e in events if e["type"] == "row"]
    assert len(rows) == 401
    assert [r["idx"] for r in rows] == list(range(401))
    progs = [e for e in events if e["type"] == "progress"]
    assert progs == [{"type": "progress", "done": 401, "total": 401}]
    done = events[-1]
    assert done["type"] == "done" and done["recognized"] == 401


def test_finish_key_rows_error_emits_terminal_done(tmp_path, monkeypatch,
                                                   caplog):
    """修批 P1-2:键行查找抛异常 → 恰好一条 done,带 recognized、
    error、code,流不再无终态断掉(直接调 helper;patch 的是公开名
    lookup_key,不计私名基线)。
    #1187 修批 P1-2:同钉 internal 结构化日志行恰 1 条且带 route。"""
    import logging

    from ipdb import _registry

    def _boom(key, allowed_sources=None,
          enforce_key_types=False):  # #1371:片查恒传 False(与生产一致)
        raise RuntimeError("key db exploded")

    monkeypatch.setattr(_registry, "lookup_key", _boom)
    expansion = _cidr.expand_inputs([DOMAIN_RAW, "k1.example"])
    assert expansion.recognized == 2
    with caplog.at_level(logging.ERROR, logger="ipdb._stream"):
        events = _drain_agen(stream_mod._finish_key_rows(
            expansion, None, route="/api/query/stream"))
    dones = [e for e in events if e["type"] == "done"]
    assert len(dones) == 1
    done = dones[0]
    assert done["error"] == "key db exploded"
    assert done["code"] == "internal"
    assert done["recognized"] == 2
    assert not [e for e in events if e["type"] == "row"]
    internal_logs = [r for r in caplog.records
                     if 'code":"internal' in r.getMessage()]
    assert len(internal_logs) == 1
    assert '"route": "/api/query/stream"' in internal_logs[0].getMessage()


def _issue(name, sources):
    asyncio.run(_auth.init_auth_db())
    _, token = asyncio.run(_apikeys.issue_key(name, sources=sources))
    return token


def test_key_rows_scoped_by_allowed_sources(client, tmp_path, monkeypatch):
    """source 范围请求头/凭证收窄键行归因:不在名单内的键库源不查
    (照 test_scope_wiring 的 Bearer key 写法)。"""
    from ipdb import _registry
    b = _KeySrc(tmp_path, {"evil.example": [dict(EVIDENCE)]})
    b.name = "keysrc-b"
    b.filename = "keysrc-b.csv"
    _registry.install_sources(list(_registry.sources()) + [b])
    monkeypatch.setenv("IP_RADAR_API_JWT_SECRET", KEY_JWT_SECRET)
    token = _issue("stream-key-scoped", sources=["keysrc"])
    plain = TestClient(main.app)   # 带 Bearer,无需同源头
    r = plain.post("/api/query/stream", json={"ips": [DOMAIN_RAW]},
                   headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 200
    events = [json.loads(l) for l in r.text.splitlines() if l]
    rows = _key_rows(events)
    assert len(rows) == 1
    cls = rows[0]["result"]["classifications"]["c2-server"]
    assert [s["source"] for s in cls["sources"]] == ["keysrc"]


# ── #1059:批量流网址行同发布者三新键 ─────────────────────────────

def test_stream_url_row_same_publisher_keys(tiny_db, monkeypatch):
    """威胁 fox+urlhaus 同列一网址(真名源 monkeypatch query_key,不装
    同名假源):组带三新键、印证旗不亮、顶层徽标 1。顶层七键序不变
    (test_key_row_result_shape_and_order 照旧绿)。"""
    from ipdb import _registry

    key = URL_RAW
    for name in ("threatfox", "urlhaus"):
        src = next(s for s in _registry.sources() if s.name == name)
        monkeypatch.setattr(
            src, "query_key",
            lambda k, _name=name: ([dict(EVIDENCE)] if k == key else []))
    c = TestClient(main.app, headers=SAME_ORIGIN)
    r = c.post("/api/query/stream", json={"ips": [URL_RAW]})
    assert r.status_code == 200
    events = [json.loads(l) for l in r.text.splitlines() if l]
    rows = _key_rows(events)
    assert len(rows) == 1
    res = rows[0]["result"]
    assert list(res) == ["key", "key_type", "raw", "classifications",
                         "attributes", "threat", "error"]
    cls = res["classifications"]["c2-server"]
    assert cls["corroborated"] is False
    assert cls["publishers"] == ["abuse.ch"]
    assert cls["publisher_total"] == 1
    assert cls["same_publisher"] == [
        {"publisher": "abuse.ch", "sources": ["threatfox", "urlhaus"]}]
    assert res["threat"]["first_hand_source_count"] == 1


# ── #996:键行批内按规范键去重 ─────────────────────────────────

def test_duplicate_key_rows_lookup_once_per_unique_key(client, monkeypatch):
    """#996:同键 3 行(其中一行大写原串,规范值相同)+ 异键 1 行,
    lookup_key 只调 2 次;row 事件仍 4 条、顺序与输入一致,每行 raw
    保留自己的原串。"""
    from ipdb import _registry
    calls = []
    real = _registry.lookup_key

    def _counting(key, allowed_sources=None,
              enforce_key_types=False):  # #1371:片查恒传 False(与生产一致)
        calls.append(key)
        return real(key, allowed_sources=allowed_sources)

    monkeypatch.setattr(_registry, "lookup_key", _counting)
    domain_upper = DOMAIN_RAW.upper()            # EVIL.EXAMPLE,规范值同
    lines = [DOMAIN_RAW, domain_upper, DOMAIN_RAW, URL_RAW]
    events = _post_stream(client, lines)
    assert len(calls) == 2                       # 唯一键各查一次
    rows = [e for e in events if e["type"] == "row"]
    assert len(rows) == 4
    assert [e["idx"] for e in rows] == [0, 1, 2, 3]
    assert rows[0]["result"]["raw"] == DOMAIN_RAW
    assert rows[1]["result"]["raw"] == domain_upper
    assert rows[2]["result"]["raw"] == DOMAIN_RAW
    assert rows[3]["result"]["raw"] == URL_RAW
    done = events[-1]
    assert done["type"] == "done" and done["recognized"] == 4


def test_dedup_batch_rows_byte_identical_to_single_row_queries(client):
    """#996 字节级对照(纯键批):同键重复行的批,每行 row 事件与该行
    单独成批查询的 row 事件逐字节相同——去重展开不改对外字节流。"""
    lines = [DOMAIN_RAW, DOMAIN_RAW, URL_RAW, DOMAIN_RAW]
    batch = client.post("/api/query/stream", json={"ips": lines})
    singles = [client.post("/api/query/stream", json={"ips": [l]})
               for l in lines]
    batch_rows = _lines_of_type(batch.text, "row")
    assert len(batch_rows) == 4

    def _result_bytes(line):
        # idx 是输入行号,批内外必然不同;比对 result 起的字节段
        return line[line.index('"result"'):]

    for got, resp in zip(batch_rows, singles):
        single_rows = _lines_of_type(resp.text, "row")
        assert len(single_rows) == 1
        assert _result_bytes(got) == _result_bytes(single_rows[0])


def test_mixed_dedup_batch_ip_bytes_unchanged_and_key_rows_expand(client):
    """#996 字节级对照(混合批):IP 行 + 重复键行混合批里,IP 行
    事件与纯 IP 批逐字节相同;重复键行与单独成批逐字节相同。"""
    dup_lines = IP_LINES + [DOMAIN_RAW, DOMAIN_RAW]
    batch = client.post("/api/query/stream", json={"ips": dup_lines})
    pure = client.post("/api/query/stream", json={"ips": IP_LINES})
    batch_lines = batch.text.splitlines()
    def _row_has_key_type(l):
        e = json.loads(l)
        return e["type"] == "row" and "key_type" in e["result"]

    batch_ip = [l for l in batch_lines if _is_ip_row(l)]
    pure_ip = _lines_of_type(pure.text, "row")
    assert batch_ip == pure_ip                  # IP 行字节不变
    batch_key = [l for l in batch_lines if _is_key_row(l)]
    assert len(batch_key) == 2
    singles = [client.post("/api/query/stream", json={"ips": [DOMAIN_RAW]})
               for _ in range(2)]
    for got, resp in zip(batch_key, singles):
        single = _lines_of_type(resp.text, "row")[0]
        # idx 是输入行号,批内外必然不同;比对 result 起的字节段
        assert got[got.index('"result"'):] == single[single.index('"result"'):]
    done = _lines_of_type(batch.text, "done")[-1]
    assert json.loads(done)["recognized"] == 2


# ── #1447 PR A:只出属性的键源在批量流里 ─────────────────────────

def test_attr_key_row_carries_attribute(client, tmp_path):
    """只出属性的键源:行事件带 domain_reg_date 槽,无指控
    (classifications 空);IP 行与形状不受影响。"""
    from ipdb import _registry
    src = _KeySrc(tmp_path, {"fresh.example": [
        {"domain_reg_date": "2026-12-19"}]})
    _registry.install_sources(list(_registry.sources()) + [src])
    events = _post_stream(client, ["fresh.example"])
    key_rows = _key_rows(events)
    assert len(key_rows) == 1
    result = key_rows[0]["result"]
    assert result["classifications"] == {}
    assert result["attributes"] == {"domain_reg_date": [
        {"source": "keysrc", "value": "2026-12-19", "native_type": None}]}


def test_key_type_disabled_row_dropped_and_counted(client):
    """键类型关 → 该行整行丢弃,done 计 key_type_disabled(#1371 旧行为;
    本用例未装属性源,评审 P3-1 后按事实改名为键类型关的丢弃计数)。"""
    from ipdb import _registry
    _registry.set_key_type_enabled("domain", False)
    try:
        events = _post_stream(client, ["8.8.8.8", DOMAIN_RAW])
    finally:
        _registry.set_key_type_enabled("domain", True)
    done = events[-1]
    assert done["type"] == "done"
    assert done["key_type_disabled"] == 1
    assert all(not (e["type"] == "row" and "key_type" in e.get("result", {}))
               for e in events)
