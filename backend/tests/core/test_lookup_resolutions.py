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
from unittest.mock import patch
import time
from datetime import datetime, timezone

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


def _lookup(client, q, headers=None):
    return client.get("/api/lookup", params={"q": q}, headers=headers)


def _res(client, q, headers=None):
    """取 resolutions 块,顺带钉住 200(#1100 建议改4:原来写的是
    `assert _lookup(...)`,拿到的是 Response 对象,恒为真)。"""
    r = _lookup(client, q, headers=headers)
    assert r.status_code == 200, r.text
    return r.json()["resolutions"]


RESOLUTION_KEYS = ["name", "state", "last_round_at", "next_round_at",
                   "window_days", "total", "history_total", "records",
                   "resolver"]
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
    assert res["resolver"] == "unbound"        # 索引按名记的行级解析器(#1051 D5)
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
    assert res["resolver"] is None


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


def _install_counting_keysrc(tmp_path, name, rows):
    """同上,但用会计数的 _CountingKeySrc(修批2 的新用例用)。"""
    from ipdb import _registry
    src = _CountingKeySrc(tmp_path, rows)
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
    assert res["resolver"] is None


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
        # #1618 回修后暖加载全程持门:暖支线程不收尾门不开,查询吃 503
        # (CI run 50624768645 实红)。load_db 桩空 + join 线程后再查。
        with patch("main.load_db", lambda: None):
          with TestClient(main.app, headers=SAME_ORIGIN) as c:
            for t in threading.enumerate():
                if t.name == "warm-start":
                    t.join(timeout=10)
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


# ── 修批2(D4 复审,2026-12-12):慢路异常保护 / 惰性 / 范围跳过 /────
# ── to_thread / 私源不问 / 占位 index ────────────────────────────

class _CountingKeySrc(_KeySrc):
    """会数自己被问了几次的带键源(修批2 建议改1/2 的红位):计数在
    query_key 上,主路(registry.lookup_key)与慢路(_key_in_evidence)
    都经它,靠「调用方源范围把主路挡在外面」区分两路。"""

    def __init__(self, data_dir, rows_by_key=None):
        super().__init__(data_dir, rows_by_key)
        self.calls: list[str] = []
        self.threads: list[int] = []   # query_key 所在线程 id(V-E 探针)

    def query_key(self, key: str) -> list[dict]:
        self.calls.append(key)
        self.threads.append(threading.get_ident())
        return super().query_key(key)


class _RaisingKeySrc(_KeySrc):
    """query_key 恒抛异常的带键源(修批2 必须改的红位)。"""

    def query_key(self, key: str) -> list[dict]:
        raise RuntimeError("keysrc-raise exploded")


class _FlakyKeySrc(_CountingKeySrc):
    """只对指定的那个键抛异常,其余键照常查(#1100 建议改5)。"""

    def __init__(self, data_dir, fail_on, rows_by_key=None):
        super().__init__(data_dir, rows_by_key)
        self.fail_on = fail_on

    def query_key(self, key: str) -> list[dict]:
        if key == self.fail_on:
            raise RuntimeError("keysrc-flaky exploded")
        return super().query_key(key)


def _restricted_key(sources=("keysrc",)):
    """发一把只授权部分源的查询密钥,返回 Bearer 头(慢路要真跑,
    必须让调用方源范围盖不满匿名可见源,否则被范围跳过短路)。"""
    asyncio.run(_auth.init_auth_db())
    _, token = asyncio.run(_apikeys.issue_key("d4-fix2", sources=list(sources)))
    return {"Authorization": f"Bearer {token}"}


def test_slow_path_swallows_key_source_exception(client, key_env, tmp_path):
    """修批2 必须改:带键源 query_key 抛异常时慢路记 warning、当这个
    源没命中,请求照常 200(V-A 的红位:去掉保护直接炸到 500)。
    用受限密钥让慢路真跑(匿名访客被范围跳过短路,打不到这发)。"""
    from ipdb import _registry
    src = _RaisingKeySrc(tmp_path, {})
    src.name = "keysrc-raise"
    src.filename = "keysrc-raise.csv"
    _registry.install_sources(list(_registry.sources()) + [src])
    r = client.get("/api/lookup", params={"q": "raise-guard.example"},
                   headers=_restricted_key())
    assert r.status_code == 200
    body = r.json()
    assert body["resolutions"]["state"] == "not_in_scope"
    assert body["result"] and isinstance(body["related_objects"], list)


def test_slow_path_exception_then_later_source_is_asked(client, key_env,
                                                        tmp_path, caplog):
    """#1100 建议改5:抛异常的源后面再装一个带证据的正常源。异常源被
    「当没命中、接着问」跳过之后,后面的源要能被问到 → pending。只装
    一个异常源时,写成「一出异常就回不在」也测不出来,所以要有这条。"""
    from ipdb import _registry
    src = _RaisingKeySrc(tmp_path, {})
    src.name = "keysrc-raise"
    src.filename = "keysrc-raise.csv"
    _registry.install_sources(list(_registry.sources()) + [src])
    _install_keysrc(tmp_path, "keysrc-after-raise",
                    {"raise-guard.example": [dict(EVIDENCE)]})
    r = client.get("/api/lookup", params={"q": "raise-guard.example"},
                   headers=_restricted_key())
    assert r.status_code == 200
    assert r.json()["resolutions"]["state"] == "pending"
    assert any("keysrc-raise query_key failed for raise-guard.example"
               in rec.getMessage() for rec in caplog.records)


def test_slow_path_key_exception_skips_only_that_key(client, key_env,
                                                     tmp_path):
    """#1100 建议改5 的另一半:异常只跳过出错的那个键,同一个源的
    下一个键照问。受限密钥 + URL 键 = 慢路要问原 URL 和主机名两个
    键;源对原 URL 抛异常、主机名有证据 → pending(把 continue 写成
    break,主机名那一发被跳过,回 not_in_scope)。"""
    from ipdb import _registry
    src = _FlakyKeySrc(tmp_path, fail_on="http://flaky.example/x",
                       rows_by_key={"flaky.example": [dict(EVIDENCE)]})
    src.name = "keysrc-flaky"
    src.filename = "keysrc-flaky.csv"
    _registry.install_sources(list(_registry.sources()) + [src])
    res = _lookup(client, "http://flaky.example/x",
                  headers=_restricted_key()).json()["resolutions"]
    assert res["state"] == "pending"
    assert src.calls == ["flaky.example"]    # 出错的键不计数,主机名问了


def test_slow_path_not_asked_unless_not_in_scope(client, key_env, tmp_path,
                                                 monkeypatch):
    """修批2 建议改1:query_name 判完,只有落 not_in_scope 才问源——
    有记录(current / history)、loading、error、not_applicable 四种
    情况一次都不问(V-B 的红位:改回当参数直接算,这里的计数全变 1)。
    受限密钥让慢路有资格跑;计数源不在密钥范围里,主路不会问它。"""
    from ipdb import _dns_obs as obs
    src = _install_counting_keysrc(tmp_path, "keysrc-count", {})
    headers = _restricted_key()

    # current / history:索引里有记录,一次都不问
    assert _res(client, "cur.example", headers=headers)["state"] == "current"
    assert _res(client, "old.example", headers=headers)["state"] == "history"
    assert src.calls == []

    # not_applicable:URL 主机是 IP 字面量,一次都不问
    assert _res(client, "http://1.2.3.4/x",
                headers=headers)["state"] == "not_applicable"
    assert src.calls == []

    # loading / error:公有入口注入一个被钉住状态的索引(test_loading_
    # state 同款做法,不起线程,直接钉 _index_state)
    idx = obs.DnsObsIndex(data_dir=tmp_path / "empty2", window_days=30)
    idx._index_state = "loading"
    monkeypatch.setattr(obs, "get_default_index", lambda: idx)
    res = _lookup(client, "a.example", headers=headers).json()["resolutions"]
    assert res["state"] == "loading"
    assert src.calls == []

    idx._index_state = "error"
    res = _lookup(client, "a.example", headers=headers).json()["resolutions"]
    assert res["state"] == "error"
    assert src.calls == []


def test_slow_path_asks_when_not_in_scope(client, key_env, tmp_path):
    """修批2 建议改1 的另一面:真落 not_in_scope(不在索引也不在名单)
    才去问源——受限密钥(只授权 keysrc),证据在计数源里(主路问不到):
    慢路问一次 → pending;无证据时慢路也问一次(仍是 not_in_scope)。"""
    src = _install_counting_keysrc(tmp_path, "keysrc-outside",
                                   {"outside.example": [dict(EVIDENCE)]})
    headers = _restricted_key()
    res = _lookup(client, "outside.example", headers=headers).json()["resolutions"]
    assert res["state"] == "pending"
    assert src.calls == ["outside.example"]          # 只慢路问了这一发
    src2 = _install_counting_keysrc(tmp_path, "keysrc-outside2", {})
    res = _lookup(client, "nowhere-fix2.example",
                  headers=headers).json()["resolutions"]
    assert res["state"] == "not_in_scope"
    assert src2.calls == ["nowhere-fix2.example"]    # 问过一遍才回「不在」


def test_anonymous_full_scope_skips_slow_path(client, tmp_path):
    """修批2 建议改1 ②:调用方源范围盖满全部匿名可见源(匿名访客)
    时不问——主路已把同一批源问过一遍,没证据时慢路只可能回「不在」
    (V-C 的红位:去掉这个短路,计数变 2)。URL 主机不同的 URL 键是
    例外(主路只拿 URL 原串问过),由 test_pending_via_url_host_
    evidence 钉住,这里不重复。"""
    src = _install_counting_keysrc(tmp_path, "keysrc-anonskip", {})
    res = _lookup(client, "anon-skip.example").json()["resolutions"]
    assert res["state"] == "not_in_scope"
    assert src.calls == ["anon-skip.example"]        # 只有主路那一发


def test_full_scope_url_slow_path_asks_host_only(client, tmp_path):
    """#1100 建议改2:匿名访客(范围盖满)查无证据的 URL——主路已拿
    原 URL 问过每个带键源,慢路只再问主机名一次。前一半有证据 →
    pending;后一半无证据 → not_in_scope,同样只多问主机名。"""
    src = _install_counting_keysrc(tmp_path, "keysrc-urlonly",
                                   {"urlonly.example": [dict(EVIDENCE)]})
    res = _lookup(client, "http://urlonly.example/x").json()["resolutions"]
    assert res["state"] == "pending" and res["name"] == "urlonly.example"
    assert src.calls == ["http://urlonly.example/x",   # 主路那一发
                         "urlonly.example"]            # 慢路只补主机名
    src2 = _install_counting_keysrc(tmp_path, "keysrc-urlnone", {})
    res = _lookup(client, "http://urlnone.example/x").json()["resolutions"]
    assert res["state"] == "not_in_scope"
    assert src2.calls == ["http://urlnone.example/x", "urlnone.example"]


def test_restricted_scope_url_slow_path_asks_both_keys(client, key_env,
                                                       tmp_path):
    """#1100 建议改2 的边界:范围受限的调用方,主路只问了密钥放开的
    源,带证据的源可能没被问过,慢路对 URL 仍问原 URL 和主机名两个键
    (防改过头:只在范围盖满时省掉原 URL)。"""
    src = _install_counting_keysrc(tmp_path, "keysrc-urlboth",
                                   {"urlboth.example": [dict(EVIDENCE)]})
    res = _lookup(client, "http://urlboth.example/x",
                  headers=_restricted_key()).json()["resolutions"]
    assert res["state"] == "pending"
    assert src.calls == ["http://urlboth.example/x", "urlboth.example"]


def test_private_source_not_asked_and_not_in_scope(client, key_env, tmp_path):
    """修批2 建议改2:私源不进慢路——只在私源里有证据的名字回
    not_in_scope(私源的名字不经 pending 泄露),慢路也不问私源
    (V-F 的红位:去掉 s.name not in anon_visible 过滤,计数变 1 且
    state 变 pending)。用受限密钥让慢路真跑(匿名访客被范围跳过短路,
    根本走不到源循环,打不到这发)。私名走公开门 set_private_names,
    try/finally 还原(私有名字一律走公开门,#557;不进 patch 基线计数)。"""
    from ipdb import _registry
    src = _install_counting_keysrc(tmp_path, "keysrc-priv",
                                   {"priv-count.example": [dict(EVIDENCE)]})
    old = _registry.private_source_names()
    _registry.set_private_names(old | {src.name})
    try:
        res = _lookup(client, "priv-count.example",
                      headers=_restricted_key()).json()["resolutions"]
    finally:
        _registry.set_private_names(old)
    assert res["state"] == "not_in_scope"
    assert src.calls == []


def test_lookup_assembly_off_event_loop(client, key_env, tmp_path):
    """修批2 建议改1 ③:_lookup_key_out(慢路可能读键库)在 to_thread
    里跑,不在事件循环线程(V-E 的红位:去掉 to_thread,两处线程 id
    相同)。事件循环线程的 id 用 FastAPI 公开测缝 dependency_overrides
    顶掉 require_ready 采(依赖在循环上跑);装配线程的 id 从计数源的
    query_key 采(受限密钥让慢路真跑;计数源不在密钥范围,主路问不到
    它,采到的就是慢路线程)。"""
    loop_ids: set[int] = set()
    src = _install_counting_keysrc(
        tmp_path, "keysrc-thread",
        {"thread-check.example": [dict(EVIDENCE)]})
    async def loop_probe():
        loop_ids.add(threading.get_ident())   # async 依赖才在循环上跑
    main.app.dependency_overrides[main.require_ready] = loop_probe
    try:
        res = _lookup(client, "thread-check.example",
                      headers=_restricted_key()).json()["resolutions"]
    finally:
        main.app.dependency_overrides.pop(main.require_ready, None)
    assert res["state"] == "pending"
    assert src.threads and loop_ids
    assert all(t not in loop_ids for t in src.threads)


def test_build_lookup_key_out_without_resolver_off_placeholder():
    """修批2 建议改3(#1100 建议改1:last_round 也取实时值):不传
    resolver 也能构造——占位 = off 态七键,
    index 用折索引实时 stats()(ResolverOut.index 必填,旧占位传 None
    构造就抛 ValidationError);序列化结果与显式传 off 态 resolver 时
    一样(V-D 的红位:占位改回 index=None,这里直接抛)。"""
    kwargs = dict(key_type="domain", key_value="ph.example",
                  raw="ph.example", result={}, related=[],
                  related_objects=[])
    out = main.build_lookup_key_out(**kwargs)
    snap = {"state": "off", "checked_at": None, "next_round_at": None,
            "index": _default_index().stats(),
            "last_round": _default_index().last_round_summary()}
    explicit = main.build_lookup_key_out(**kwargs,
                                         resolver=main._resolver_out(snap))
    assert out == explicit
    assert out.resolver.state == "off"
    assert out.resolver.configured is False
    assert out.resolver.reachable is None
    assert out.resolver.index.model_dump() == _default_index().stats()


def test_build_lookup_key_out_off_placeholder_reports_last_round(
        tmp_path, monkeypatch):
    """#1100 建议改1:占位块的 last_round 取折索引的实时值,与
    /api/db-status 的 off 态来自同一处——盘上有旧轮记录时两处都报
    最近一轮(以前占位写死 None)。折索引经公有入口 get_default_index
    注入,时钟写死,不依赖会话共享的数据目录。"""
    root = tmp_path / "dns-obs"
    root.mkdir()
    _record(root, "20261211", "20261211-071000",
            [_row("2026-12-11T07:15:00Z", "folded.example")])
    idx = _dns_obs.DnsObsIndex(data_dir=tmp_path)
    idx.load_window(now_utc=datetime(2026, 12, 15, 12, 0, tzinfo=timezone.utc))
    monkeypatch.setattr(_dns_obs, "get_default_index", lambda: idx)
    out = main.build_lookup_key_out(key_type="domain", key_value="a.example",
                                    raw="a.example", result={}, related=[],
                                    related_objects=[])
    r = out.resolver
    assert r.state == "off" and r.checked_at is None
    assert r.next_round_at is None
    assert r.index.model_dump() == idx.stats()
    assert r.last_round is not None
    assert r.last_round.round_id == "20261211-071000" and r.last_round.rows == 1
    assert r.last_round.model_dump() == idx.last_round_summary()
