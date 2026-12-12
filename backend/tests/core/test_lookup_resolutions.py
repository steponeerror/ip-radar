"""#1048 切法二 D4:GET /api/lookup?q= 的 resolver 真状态与 resolutions
块(HTTP 层,任务书 §5.1)。

钉什么:七态逐一经端点透传(current / history / pending(名单命中与
证据命中各一条)/ not_in_scope / loading / not_applicable / 第七态
error);键序定死(域名 / URL 顶层六键、resolutions 八键、记录八键;
IP 与哈希响应不带 resolutions 键);resolver 与 /api/db-status 同源
(去掉 lookup 侧保留的旧两键后逐键相等)+ configured / reachable 与
state 的对应关系矩阵;URL 主机提取。零外网、不 patch 私有符号——
loading 态经公有入口 ipdb._dns_obs.get_default_index 注入折盘中的
索引(补丁闸不计数:get_default_index 无下划线前缀)。
"""
import asyncio
import sys
import threading
import time

sys.path.insert(0, __file__.rsplit("tests", 1)[0])

import pytest
from fastapi.testclient import TestClient

import main
from conftest import SAME_ORIGIN
from ipdb import _auth, _apikeys, _dns_obs
from ipdb._sources._base import CsvSource


class _KeySrc(CsvSource):
    """假键源(test_lookup_key_endpoint 同款):给 evil.example 挂证据,
    供「证据命中 → pending」(变异 M3 的红位)用。"""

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


EVIDENCE = {"classification_type": "c2-server", "verdict": "malicious",
            "reliability": 0.8, "confidence": 90}


def _row(ts, name, rtype="A", value="1.2.3.4", ttl=300, rcode=0):
    return {"ts": ts, "name": name, "rtype": rtype, "value": value,
            "ttl": ttl, "rcode": rcode, "resolver": "unbound"}


def _record(root, day, round_id, rows):
    w = _dns_obs.RoundRowWriter(root, day, round_id)
    for r in rows:
        w.write_row(r)
    w.commit()
    _dns_obs.append_round_record(root, _dns_obs.make_round_record(
        round_id=round_id,
        started_at=f"{day[:4]}-{day[4:6]}-{day[6:]}T07:10:00Z",
        finished_at=f"{day[:4]}-{day[4:6]}-{day[6:]}T07:20:00Z",
        state="done", duration_s=600, rows=len(rows)))


def _seed_obs(tmp_path):
    """老轮(old.example,退历史)+ 最新轮(cur.example 换地址、
    nx.example 仍 NXDOMAIN)+ 名单文件(pending.example)。"""
    root = tmp_path / "dns-obs"
    root.mkdir()
    _record(root, "20261210", "20261210-071000",
            [_row("2026-12-10T07:15:00Z", "old.example", value="6.6.6.6"),
             _row("2026-12-10T07:15:01Z", "cur.example", value="6.6.6.6")])
    _record(root, "20261211", "20261211-071000",
            [_row("2026-12-11T07:15:00Z", "cur.example", value="9.9.9.9"),
             _row("2026-12-11T07:15:01Z", "nx.example", value=None, ttl=None,
                  rcode=3)])
    _dns_obs.write_names_file(root, "20261211-071000",
                              ["pending.example", "cur.example"])
    return root


@pytest.fixture(autouse=True)
def _hermetic_gate(monkeypatch):
    monkeypatch.setattr(main._cold_gate, "coverage_building", lambda: False)


@pytest.fixture(autouse=True)
def _no_startup_warm(monkeypatch):
    """真实 lifespan 的启动暖刷新会把 tmp 里缺档的全部源排进后台任务;
    退出 lifespan 时 worker 已停,任务卡在 downloading/queued 终生不清,
    冷启门跟着停在「覆盖构建中」,漏给下一个不进 lifespan 的客户端
    (test_main_routes 的类级 TestClient),首请求 503 warming(2026-12-12
    全量门两跑同红后复现钉死)。本文件只读内存折索引与解析器状态,
    不需要暖刷新,启动排空直接关掉(enqueue_stale 公有名,不进私名补丁闸)。"""
    monkeypatch.setattr(main.manager, "enqueue_stale", lambda merge: None)


@pytest.fixture()
def client(tmp_path, tiny_db):
    """tiny_db(查询门开)+ 假键源 + 预折的解析记录;TestClient 起真实
    lifespan,dns-index 线程把 tmp_path/dns-obs 折进默认索引。"""
    from ipdb import _registry
    _seed_obs(tmp_path)
    src = _KeySrc(tmp_path, {"evil.example": [dict(EVIDENCE)]})
    _registry.install_sources(list(_registry.sources()) + [src])
    with TestClient(main.app, headers=SAME_ORIGIN) as c:
        _wait_state(c, "ready")
        yield c


def _default_index():
    from ipdb import _dns_obs as obs
    return obs.get_default_index()


def _wait_state(client, state, timeout_s=10.0):
    deadline = time.monotonic() + timeout_s
    while _default_index().stats()["state"] != state:
        assert time.monotonic() < deadline, f"index not {state} in time"
        time.sleep(0.05)


def _lookup(client, q):
    return client.get("/api/lookup", params={"q": q})


RESOLUTION_KEYS = ["name", "state", "last_round_at", "next_round_at",
                   "window_days", "total", "history_total", "records"]
RECORD_KEYS = ["rtype", "value", "rcode", "ttl", "first_seen", "last_seen",
               "observations", "current"]
RESOLVER_KEYS = ["configured", "reachable", "state", "checked_at",
                 "next_round_at", "index", "last_round"]


# ── 七态逐一经端点透传 ────────────────────────────────────────────

def test_domain_current_with_history_and_key_orders(client):
    body = _lookup(client, "cur.example").json()
    assert list(body) == ["key", "result", "related", "related_objects",
                          "resolver", "resolutions"]
    assert list(body["resolver"]) == RESOLVER_KEYS
    res = body["resolutions"]
    assert list(res) == RESOLUTION_KEYS
    assert res["state"] == "current"
    assert res["name"] == "cur.example"
    assert res["next_round_at"] is None        # 没配解析器:无下轮时刻
    assert res["total"] == 2 and res["history_total"] == 1
    assert [r["value"] for r in res["records"]] == ["9.9.9.9", "6.6.6.6"]
    assert [r["current"] for r in res["records"]] == [True, False]
    assert list(res["records"][0]) == RECORD_KEYS
    assert res["last_round_at"] == "2026-12-11T07:20:00Z"


def test_nxdomain_record_is_current(client):
    res = _lookup(client, "nx.example").json()["resolutions"]
    assert res["state"] == "current"
    assert len(res["records"]) == 1
    rec = res["records"][0]
    assert rec["rcode"] == 3 and rec["value"] is None and rec["ttl"] is None
    assert rec["current"] is True


def test_history_state(client):
    res = _lookup(client, "old.example").json()["resolutions"]
    assert res["state"] == "history"
    assert res["history_total"] == 1 and res["total"] == 1
    assert res["records"][0]["current"] is False


def test_pending_via_names_file(client):
    res = _lookup(client, "pending.example").json()["resolutions"]
    assert res["state"] == "pending" and res["records"] == []


def test_pending_via_evidence_store(client):
    """证据命中但不在上轮名单 → pending(M3 的红位:in_evidence_store
    恒传 False 本用例即红)。"""
    res = _lookup(client, "evil.example").json()["resolutions"]
    assert res["state"] == "pending" and res["records"] == []


def _install_keysrc(tmp_path, name, rows):
    """再加一个假键源(test_stix_keys 的 keysrc-b 同款:装进注册表后
    query_key 直接读内存行,不需要 LMDB)。"""
    from ipdb import _registry
    src = _KeySrc(tmp_path, rows)
    src.name = name
    src.filename = f"{name}.csv"
    _registry.install_sources(list(_registry.sources()) + [src])
    return src


def test_pending_survives_key_source_scope(client, key_env, tmp_path):
    """修批 P1-2①(V9 的红位):pending 判据不看按调用方密钥源范围
    过滤后的结果——解析轮收集名单扫的是全部启用带键公开源,不按某把
    密钥的范围裁剪;只授权 keysrc 的密钥,查只在 keysrc-b 有证据的名字
    仍是 pending,不是 not_in_scope。"""
    _install_keysrc(tmp_path, "keysrc-b",
                    {"other.example": [dict(EVIDENCE)]})
    asyncio.run(_auth.init_auth_db())
    _, token = asyncio.run(_apikeys.issue_key("d4-scope", sources=["keysrc"]))
    r = client.get("/api/lookup", params={"q": "other.example"},
                   headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 200
    assert r.json()["resolutions"]["state"] == "pending"


def test_pending_via_url_host_evidence(client, tmp_path):
    """修批 P1-2②(V9 的红位):URL 本身无证据、主机域名有证据 →
    pending(解析目标是主机;改回只看调用方的 result 即红)。"""
    _install_keysrc(tmp_path, "keysrc-urlhost",
                    {"urlhost.example": [dict(EVIDENCE)]})
    res = _lookup(client, "http://urlhost.example/x").json()["resolutions"]
    assert res["state"] == "pending" and res["name"] == "urlhost.example"


def test_not_in_scope_state(client):
    res = _lookup(client, "nowhere.example").json()["resolutions"]
    assert res["state"] == "not_in_scope" and res["records"] == []


def test_not_applicable_ip_host_url(client):
    body = _lookup(client, "http://1.2.3.4/x").json()
    res = body["resolutions"]
    # 修批顺手:URL 两个用例补顶层六键序断言(resolutions 在 related_objects 之后)
    assert list(body) == ["key", "result", "related", "related_objects",
                          "resolver", "resolutions"]
    assert res["state"] == "not_applicable"
    assert res["name"] == "http://1.2.3.4/x" and res["records"] == []


def test_url_host_extracted_into_name(client):
    body = _lookup(client, "https://bad.example.com/a/b").json()
    assert list(body) == ["key", "result", "related", "related_objects",
                          "resolver", "resolutions"]
    assert body["resolutions"]["name"] == "bad.example.com"


def test_error_state_passthrough(tmp_path, tiny_db):
    """折盘失败的第七态 error 原样透传(不冒充 not_in_scope / pending)。"""
    root = tmp_path / "dns-obs"
    root.mkdir()
    (root / "names-20261211-071000.txt.gz").write_bytes(b"\x1f\x8bnot-gzip")
    with TestClient(main.app, headers=SAME_ORIGIN) as c:
        _wait_state(c, "error")
        body = _lookup(c, "a.example").json()
    assert body["resolutions"]["state"] == "error"
    assert body["resolutions"]["records"] == []


def test_loading_state(tmp_path, tiny_db, monkeypatch):
    """折盘中的 loading 态:公有入口注入一个被 on_load_hook 挡住的索引
    (test_dns_obs.test_loading_and_not_applicable_states 同款做法)。"""
    from ipdb import _dns_obs as obs
    release = threading.Event()
    entered = threading.Event()

    def hook():
        entered.set()
        release.wait(5.0)

    idx = obs.DnsObsIndex(data_dir=tmp_path / "empty", window_days=30,
                          on_load_hook=hook)
    idx.start_background()
    try:
        assert entered.wait(5.0)
        monkeypatch.setattr(obs, "get_default_index", lambda: idx)
        with TestClient(main.app, headers=SAME_ORIGIN) as c:
            res = _lookup(c, "a.example").json()["resolutions"]
        assert res["state"] == "loading" and res["records"] == []
    finally:
        release.set()
        idx.stop()
        idx.join_for_test(5.0)


# ── IP / 哈希不带 resolutions 键 ─────────────────────────────────

def test_resolver_state_end_to_end_passthrough(client, monkeypatch):
    """修批 P1-3(V4 的红位):配了解析器(state=ok)后三处时间字段
    真透传——resolver 的 checked_at / next_round_at 与 resolutions 的
    next_round_at 全非空,resolutions 与 resolver 的 next_round_at 相等;
    去掉旧两键后 resolver 与 /api/db-status 的解析器块逐键相等。
    注入缝 = current_status_snapshot(db-status 与 lookup 同读这一个
    函数,同源断言不失真;公有名,补丁闸不计数)。"""
    snap = {"state": "ok",
            "checked_at": "2026-12-11T07:10:01Z",
            "next_round_at": "2026-12-12T07:10:00Z",
            "index": {"state": "ready", "window_days": 30, "names": 2,
                      "entries": 4},
            "last_round": {"round_id": "20261211-071000", "state": "done",
                           "finished_at": "2026-12-11T07:20:00Z",
                           "names_total": 2, "names_reached": 2,
                           "answered": 2, "nxdomain": 0, "nodata": 0,
                           "servfail": 0, "timeout": 0, "rows": 3,
                           "duration_s": 600}}
    monkeypatch.setattr(main._ipdb_dns_round, "current_status_snapshot",
                        lambda index=None: dict(snap))
    db = client.get("/api/db-status").json()["resolver"]
    body = _lookup(client, "pending.example").json()
    r = body["resolver"]
    assert r["checked_at"] == "2026-12-11T07:10:01Z"
    assert r["next_round_at"] == "2026-12-12T07:10:00Z"
    assert body["resolutions"]["next_round_at"] == "2026-12-12T07:10:00Z"
    assert body["resolutions"]["next_round_at"] == r["next_round_at"]
    tail = {k: v for k, v in r.items()
            if k not in ("configured", "reachable")}
    assert tail == db


def test_hash_key_has_no_resolutions(client):
    body = _lookup(client, "d41d8cd98f00b204e9800998ecf8427e").json()
    assert list(body) == ["key", "result", "related", "related_objects",
                          "resolver"]
    assert "resolutions" not in body


def test_ip_key_has_no_resolutions(client):
    body = _lookup(client, "8.8.8.8").json()
    assert "resolutions" not in body


# ── resolver 与 db-status 同源 + 旧两键对应关系矩阵 ──────────────

def test_resolver_same_source_as_db_status(client):
    db = client.get("/api/db-status").json()["resolver"]
    body = _lookup(client, "8.8.8.8").json()
    r = body["resolver"]
    tail = {k: v for k, v in r.items()
            if k not in ("configured", "reachable")}
    assert tail == db
    assert list(r) == RESOLVER_KEYS


@pytest.mark.parametrize("state,configured,reachable", [
    ("off", False, None),
    ("invalid", False, None),
    ("unreachable", True, False),
    ("ok", True, True),
])
def test_resolver_legacy_keys_state_matrix(state, configured, reachable):
    """configured / reachable 由 state 推出的对应关系(主会话裁定①);
    checked_at / next_round_at 非空值原样透传(修批 P1-3,V4 红位)。"""
    snap = {"state": state, "checked_at": "2026-12-11T07:10:01Z",
            "next_round_at": "2026-12-12T07:10:00Z",
            "index": {"state": "ready", "window_days": 30, "names": 0,
                      "entries": 0}, "last_round": None}
    out = main._resolver_out(snap).model_dump()
    assert list(out) == RESOLVER_KEYS
    assert out["configured"] is configured
    assert out["reachable"] is reachable
    assert out["checked_at"] == "2026-12-11T07:10:01Z"
    assert out["next_round_at"] == "2026-12-12T07:10:00Z"
