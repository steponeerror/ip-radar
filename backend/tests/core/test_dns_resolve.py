"""#1049 切法二 D3b:每天一轮解析(原 _dns_resolve / DnsRoundScheduler /
ResolverState 公有更新口 / scan_canonical_keys)定向单测(任务书 §2
用例 T7 / T8 / T9 / T10b / T11 / T12)。

硬规则:零外网(LoopbackDnsServer 只绑 127.0.0.1:0);零新增私名 patch
(时钟 / 等待 / 探活 / 源列表 / 解析器地址一律构造参数注入);
「一边放源任务、一边起解析轮」的场景按串行顺序写(先放到位再起轮,
状态断言不与 worker 出队竞速)——并发交错属 D3a 修批(feat/678-d3a-lane
@6bddaa1b)后的独立补强面,不在本步断言范围。
"""
import gzip
import hashlib
import os
import socket
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import dns.message
import dns.rdatatype
import dns.rcode
import dns.rrset
import pytest

from ipdb import _revindex
from ipdb import _dns as _dns_obs
from ipdb._dns import _resolve as _dns_resolve, _round as _dns_round
from ipdb import _strkeys
from ipdb._dns._round import ResolverSpec, ResolverState
from ipdb._sources import _lmdb as _db
from tests.core.test_strkeys import _FakeSrc

UTC = timezone.utc


def _fixed_now():
    return datetime(2026, 12, 12, 3, 0, 0, tzinfo=UTC)


def _name_hash(name: str) -> bytes:
    return hashlib.sha256(name.encode("utf-8")).digest()


# ── 假解析器:本地回环假 DNS(任务书 §2 夹具骨架)────────────────


class LoopbackDnsServer:
    """按 (qname, rdtype) 注册规则表的本地回环假 DNS;只绑 127.0.0.1:0,
    零外网。行为:None/"drop" = 静默丢包(超时);"servfail" / "nxdomain" /
    "nodata" = 对应 rcode / 空 answer;("answer", *rrset_args…) = 逐段
    追加应答段(支持多值 A/AAAA 与 CNAME 链);("nxdomain_cname", *rrset)
    = NXDOMAIN 带悬空 CNAME;可调用规则按第 n 次查询返回当次行为
    (前 N 次失败、第 N+1 次回答案)。线程安全记录每一次 (qname, rdtype)
    查询——供「A 超时后从未发出 AAAA」与「恰好重试 1 次」直接断言。"""

    def __init__(self, reply_delay_s: float = 0.0):
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._sock.bind(("127.0.0.1", 0))
        self._port = self._sock.getsockname()[1]
        self.rules: dict = {}
        self.queries: list[tuple[str, str]] = []
        self._counts: dict[tuple[str, str], int] = {}
        self._lock = threading.Lock()
        self._reply_delay_s = reply_delay_s
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True,
                                        name="loopback-dns")
        self._thread.start()

    @property
    def port(self) -> int:
        return self._port

    def spec(self) -> ResolverSpec:
        raw = f"127.0.0.1:{self._port}"
        return ResolverSpec(kind="configured", host="127.0.0.1",
                            port=self._port, raw=raw)

    def ns_rule(self) -> tuple:
        return ("answer", (".", 300, "IN", "NS", "a.root-servers.net."))

    def count(self, name: str, rdtype: str) -> int:
        with self._lock:
            return self._counts.get((name, rdtype), 0)

    def close(self) -> None:
        self._stop.set()
        self._thread.join(2.0)
        self._sock.close()

    def _serve(self) -> None:
        self._sock.settimeout(0.1)
        while not self._stop.is_set():
            try:
                data, addr = self._sock.recvfrom(4096)
            except (socket.timeout, OSError):
                continue
            try:
                query = dns.message.from_wire(data)
                q = query.question[0]
                qname = str(q.name).rstrip(".").lower() or "."
                rdtype = dns.rdatatype.to_text(q.rdtype)
            except Exception:
                continue
            with self._lock:
                self.queries.append((qname, rdtype))
                n = self._counts.get((qname, rdtype), 0) + 1
                self._counts[(qname, rdtype)] = n
            rule = self.rules.get((qname, rdtype))
            if callable(rule):
                rule = rule(n)
            if self._reply_delay_s:
                time.sleep(self._reply_delay_s)
            if rule is None or rule == "drop":
                continue  # 静默丢包 = 超时
            resp = dns.message.make_response(query)
            if rule == "servfail":
                resp.set_rcode(dns.rcode.SERVFAIL)
            elif rule == "nxdomain":
                resp.set_rcode(dns.rcode.NXDOMAIN)
            elif isinstance(rule, tuple) and rule[0] == "nxdomain_cname":
                resp.set_rcode(dns.rcode.NXDOMAIN)
                for rt in rule[1:]:
                    resp.answer.append(dns.rrset.from_text(*rt))
            elif isinstance(rule, tuple) and rule[0] == "answer":
                for rt in rule[1:]:
                    resp.answer.append(dns.rrset.from_text(*rt))
            elif rule == "nodata":
                pass  # rcode 0、answer 空
            elif isinstance(rule, tuple) and rule[0] == "nodata_cname":
                for rt in rule[1:]:
                    resp.answer.append(dns.rrset.from_text(*rt))
            self._sock.sendto(resp.to_wire(), addr)


@pytest.fixture
def server():
    srv = LoopbackDnsServer()
    yield srv
    srv.close()


# ── 测试帮手(照 test_tasks.py 惯例)──────────────────────────


class _KeyedSrc(_FakeSrc):
    """_FakeSrc + keys_base 属性(collect_target_names 经
    getattr(s, "has_keys") 后直取 s.keys_base)。"""

    @property
    def keys_base(self):
        return _strkeys.keys_base(self)


class _GateSource:
    """download / rebuild 各自阻在 Event 上的最小源桩(占道用例专用,
    照 test_tasks.py 的同名桩)。"""

    def __init__(self, name, download_gate, rebuild_gate):
        self.name = name
        self.download_host = None
        self.download_calls = 0
        self._download_gate = download_gate
        self._rebuild_gate = rebuild_gate

    def download(self, token=None):
        self.download_calls += 1
        if not self._download_gate.wait(30):
            raise RuntimeError("test download gate never released")
        if token is not None and token.is_cancelled():
            from ipdb._sources._download import CancelledError
            raise CancelledError()

    def rebuild(self, progress=None):
        if not self._rebuild_gate.wait(30):
            raise RuntimeError("test rebuild gate never released")


def _make_manager(sources=(), concurrency=3):
    from ipdb import _tasks
    by_name = {s.name: s for s in sources}
    locks = {}

    def lock_for(n):
        locks.setdefault(n, threading.Lock())
        return locks[n]

    return _tasks.UpdateManager(
        resolve_source=lambda n: by_name.get(n), lock_for=lock_for,
        concurrency=concurrency), by_name


def _states_by_source(snap):
    return {t["source"]: t["state"] for t in snap["tasks"]}


def _wait_snapshot(mgr, predicate, timeout=10):
    return mgr.wait_snapshot(predicate, timeout)


def _build_store(tmp_path, rows):
    """真实 LMDB 键库(经 stage_keys 生产写路径),返回带 keys_base 的源。"""
    Path(tmp_path).mkdir(parents=True, exist_ok=True)
    src = _KeyedSrc(tmp_path, rows)
    staged = _strkeys.stage_keys(src)
    assert staged is not None
    staged.commit()
    return src


def _read_daily_rows(obs_root: Path, day_ymd: str) -> list[dict]:
    path = obs_root / f"dns-{day_ymd}.ndjson.gz"
    rows = []
    for raw in _dns_obs.iter_daily_gzip_lines(path):
        if raw.strip():
            rows.append(_dns_obs.parse_row_line(raw))
    return rows


def _read_rounds(obs_root: Path) -> list[dict]:
    records, _corrupt = _dns_obs.read_rounds(obs_root)
    return records


def _probe_fast(spec):
    """探活快版:真 probe_resolver 但预算压到 0.15s(静默端口 5 秒全
    预算会把 5 次重试拖成 25 秒)。"""
    return _dns_round.probe_resolver(spec, lifetime=0.15)


_EV = {"malware_name": "win.vidar", "last_seen": "2026-01-01T00:00:00+00:00"}


# ── T7:四段排序与顺序状态文件 ────────────────────────────────


def test_order_names_four_segments():
    """T7:没查过的最前 → 上轮没轮到的第 2 段 → 其余第 3 段 → 上轮
    超时/SERVFAIL 排最后;段内按名字 sha256 升序。M2(第 4 段排最前)
    红在段序断言。"""
    names = {"new1.example", "new2.example", "u1.example", "f1.example",
             "old.example"}
    ordered = _dns_resolve.order_names_for_round(
        names,
        known_names={"old.example", "u1.example", "f1.example"},
        prev_unreached={"u1.example"}, prev_failed={"f1.example"})
    assert ordered[:2] == sorted(["new1.example", "new2.example"],
                                 key=_name_hash)
    assert ordered[2] == "u1.example"
    assert ordered[3] == "old.example"
    assert ordered[4] == "f1.example"
    # 空轮退让:全见过、无上轮状态 → 全部第 3 段
    ordered2 = _dns_resolve.order_names_for_round(
        {"a.example", "b.example"}, known_names={"a.example", "b.example"},
        prev_unreached=(), prev_failed=())
    assert ordered2 == sorted(["a.example", "b.example"], key=_name_hash)


def test_order_state_truncation_keeps_failed_last():
    """T7:partial 轮截断后,被截掉的上轮失败名字仍归 failed(下一轮
    继续排最后,不跳回第 2 段)。"""
    prev = {"round_id": "r0", "failed": ["f1.example", "f2.example"],
            "unreached": ["u1.example"]}
    nxt = _dns_resolve.advance_order_state(
        prev, this_failed={"f2.example"},
        this_unreached={"u1.example", "f1.example"}, round_id="r1")
    # f1 上轮失败、本轮没轮到 → 留在 failed;u1 只是没轮到 → 归 unreached
    assert nxt["failed"] == ["f1.example", "f2.example"]
    assert nxt["unreached"] == ["u1.example"]
    assert nxt["round_id"] == "r1"
    ordered = _dns_resolve.order_names_for_round(
        {"f1.example", "f2.example", "u1.example", "old.example"},
        known_names={"f1.example", "f2.example", "u1.example",
                     "old.example"},
        prev_unreached=nxt["unreached"], prev_failed=nxt["failed"])
    assert ordered[0] == "u1.example"          # 第 2 段(没有新名字排它前面)
    assert ordered[1] == "old.example"
    assert ordered[2:] == sorted(["f1.example", "f2.example"], key=_name_hash)


def test_order_state_file_roundtrip(tmp_path, caplog):
    """T7:跨重启读 round-order-state.json 顺序一致;坏文件回落空态。"""
    obs = tmp_path / "dns-obs"
    _dns_resolve.write_order_state(obs, {
        "round_id": "20261212-030000", "failed": ["f.example"],
        "unreached": ["u.example"]})
    assert not list(obs.glob("*.tmp"))  # 原子写:rename 后无残件
    state = _dns_resolve.read_order_state(obs)
    assert state == {"round_id": "20261212-030000",
                     "failed": ["f.example"], "unreached": ["u.example"]}
    # 跨重启再排一次,顺序一致
    ordered = _dns_resolve.order_names_for_round(
        {"f.example", "u.example", "x.example"}, known_names=set(),
        prev_unreached=state["unreached"], prev_failed=state["failed"])
    assert ordered[0] == "x.example"  # 新名字最前
    assert ordered[1] == "u.example"
    assert ordered[2] == "f.example"
    # 坏文件:回落空态不炸轮
    (obs / "round-order-state.json").write_bytes(b"not json")
    assert _dns_resolve.read_order_state(obs) == {
        "round_id": None, "failed": [], "unreached": []}
    assert any("corrupt" in r.message for r in caplog.records)


# ── T8:端到端一轮,行逐字段对 ────────────────────────────────


def test_round_end_to_end_rows(tmp_path, server):
    """T8:带多跳 CNAME + 多 A + 多 AAAA / NXDOMAIN / A 无地址 AAAA 有 /
    IPv6-only 的名字端到端跑一轮:解压当天文件逐行核对全部 7 字段;
    NXDOMAIN 未发 AAAA;CNAME 不在 A/AAAA 之间重复记行;「当前」推进;
    记账 21 键齐。M3(行多塞 trigger 键)红在逐字段对。"""
    data = tmp_path / "data"
    obs = data / "dns-obs"
    src = _build_store(tmp_path / "src", [
        ("multi.example", _EV), ("nxd.example", _EV),
        ("nodata.example", _EV), ("v6only.example", _EV)])
    server.rules = {
        (".", "NS"): server.ns_rule(),
        ("multi.example", "A"): ("answer",
                                 ("multi.example.", 120, "IN", "CNAME",
                                  "b.example."),
                                 ("b.example.", 100, "IN", "CNAME",
                                  "c.example."),
                                 ("c.example.", 60, "IN", "A", "1.2.3.4",
                                  "5.6.7.8")),
        ("multi.example", "AAAA"): ("answer",
                                    ("multi.example.", 120, "IN", "CNAME",
                                     "b.example."),
                                    ("b.example.", 100, "IN", "CNAME",
                                     "c.example."),
                                    ("c.example.", 60, "IN", "AAAA",
                                     "2001:db8::1")),
        ("nxd.example", "A"): "nxdomain",
        ("nodata.example", "A"): "nodata",
        ("nodata.example", "AAAA"): "nodata",
        ("v6only.example", "A"): "nodata",
        ("v6only.example", "AAAA"): ("answer",
                                     ("v6only.example.", 60, "IN", "AAAA",
                                      "2001:db8::42")),
    }
    idx = _dns_obs.DnsObsIndex(data_dir=data)
    st = ResolverState(spec=server.spec())
    mgr, _ = _make_manager(concurrency=2)
    task, reason = mgr.start_ops_round("resolve")
    assert reason is None
    record = _dns_resolve.execute_resolve_round(
        mgr, task, index=idx, sources=[src], spec=server.spec(),
        resolver_state=st, obs_root=obs, round_id="20261212-030000",
        now_fn=_fixed_now, max_names=1000, round_max_min=10,
        concurrency=4, query_lifetime_s=2.0, progress_every=2)
    # 记账 21 键
    assert set(record) == set(_dns_obs.make_round_record(
        round_id="20261212-030000", started_at=_fixed_now().strftime(
            "%Y-%m-%dT%H:%M:%SZ"), finished_at=_fixed_now().strftime(
            "%Y-%m-%dT%H:%M:%SZ"), state="done", duration_s=0).keys())
    assert record["state"] == "done"
    assert record["names_total"] == 4 and record["names_reached"] == 4
    assert record["names_unreached"] == 0
    assert record["answered"] == 2 and record["nxdomain"] == 1
    assert record["nodata"] == 1 and record["servfail"] == 0
    assert record["timeout"] == 0
    assert record["rows"] == 10
    assert record["resolver_name"] == "unbound"
    assert record["resolver_version"] is None
    assert record["file"] == "dns-20261212.ndjson.gz"
    assert record["file_bytes"] > 0
    assert set(record["config_summary"]) == {
        "resolver", "round_max_min", "max_names", "concurrency",
        "query_lifetime_s", "edns_payload", "retry_delay_s", "max_retries",
        "consecutive_timeout_abort"}
    # rounds.ndjson 恰一行;车道已释放
    assert len(_read_rounds(obs)) == 1
    assert mgr.ops_lane_owner() is None
    # 当天文件逐行核对
    rows = _read_daily_rows(obs, "20261212")
    assert len(rows) == 10
    by_name = {}
    for r in rows:
        assert set(r) == {"ts", "name", "rtype", "value", "ttl", "rcode",
                          "resolver"}  # 严禁 trigger 等额外键
        by_name.setdefault(r["name"], []).append(r)
    multi = by_name["multi.example"]
    cnames = [r for r in multi if r["rtype"] == "CNAME"]
    assert [(r["value"], r["ttl"]) for r in cnames] == [
        ("b.example", 120), ("c.example", 100)]
    a_rows = [r for r in multi if r["rtype"] == "A"]
    assert sorted(r["value"] for r in a_rows) == ["1.2.3.4", "5.6.7.8"]
    assert all(r["ttl"] == 60 and r["rcode"] == 0 for r in a_rows)
    aaaa_rows = [r for r in multi if r["rtype"] == "AAAA"]
    assert [r["value"] for r in aaaa_rows] == ["2001:db8::1"]
    assert all(r["resolver"] == "unbound" and r["ts"].startswith("2026-")
               for r in multi)
    # NXDOMAIN:一行 rcode=3、value/ttl 全 None,且未发 AAAA
    nxd = by_name["nxd.example"]
    assert len(nxd) == 1
    assert (nxd[0]["rtype"], nxd[0]["rcode"], nxd[0]["value"],
            nxd[0]["ttl"]) == ("A", 3, None, None)
    assert server.count("nxd.example", "AAAA") == 0
    # 全 NODATA:A、AAAA 各一行 value=None
    nd = by_name["nodata.example"]
    assert {(r["rtype"], r["rcode"], r["value"], r["ttl"]) for r in nd} == {
        ("A", 0, None, None), ("AAAA", 0, None, None)}
    # IPv6-only:A 无地址一行 + AAAA 地址一行
    v6 = by_name["v6only.example"]
    assert [(r["rtype"], r["value"]) for r in v6] == [("A", None),
                                                      ("AAAA", "2001:db8::42")]
    # 名单文件 = 全量范围
    names_path = obs / "names-20261212-030000.txt.gz"
    assert sorted(_dns_obs.read_names_file(names_path)) == [
        "multi.example", "nodata.example", "nxd.example", "v6only.example"]
    # 索引:本轮进「当前」
    snap = idx.query_name("multi.example")
    assert snap["state"] == "current"
    assert all(r["current"] for r in snap["records"])
    # 顺序状态文件:done 覆写为空失败集
    assert _dns_resolve.read_order_state(obs) == {
        "round_id": "20261212-030000", "failed": [], "unreached": []}


# ── T9:超时预算、恰好重试 1 次、A 超时不问 AAAA ──────────────


def test_query_timeout_budget_no_aaaa(server):
    """T9①:lifetime 预算生效(静默端口快速超时);T9③:A 超时的名字
    绝对没有发出 AAAA 查询。M5(A 超时后仍查 AAAA)红在查询日志断言。"""
    start = time.monotonic()
    res = _dns_round.build_resolver("127.0.0.1", server.port, lifetime=0.3)
    outcome = _dns_resolve.query_one_name(res, "dead.example",
                                          now_fn=_fixed_now)
    elapsed = time.monotonic() - start
    assert outcome.kind == "timeout" and outcome.rows == ()
    assert elapsed < 2.5
    assert server.count("dead.example", "AAAA") == 0


def test_retry_exactly_once(tmp_path, server):
    """T9②:首次超时/SERVFAIL 进重试队列,满 retry_delay_s 后恰好重试
    1 次(既不是 0 次也不是 2 次):第 2 次成功计 answered;第 2 次仍失败
    只进计数且文件零行。M4(重试条件改成 0 次)红在重试计数断言。"""
    data = tmp_path / "data"
    obs = data / "dns-obs"
    src = _build_store(tmp_path / "src", [
        ("retry.example", _EV), ("failtwice.example", _EV),
        ("dead.example", _EV)])
    server.rules = {
        (".", "NS"): server.ns_rule(),
        ("retry.example", "A"): lambda n: (
            "servfail" if n == 1 else
            ("answer", ("retry.example.", 60, "IN", "A", "9.9.9.9"))),
        ("retry.example", "AAAA"): "nodata",
        ("failtwice.example", "A"): "servfail",
        ("dead.example", "A"): "drop",   # 静默丢包:两次都超时
    }
    idx = _dns_obs.DnsObsIndex(data_dir=data)
    st = ResolverState(spec=server.spec())
    mgr, _ = _make_manager(concurrency=2)
    task, _ = mgr.start_ops_round("resolve")
    record = _dns_resolve.execute_resolve_round(
        mgr, task, index=idx, sources=[src], spec=server.spec(),
        resolver_state=st, obs_root=obs, round_id="20261212-030001",
        now_fn=_fixed_now, max_names=100, round_max_min=10, concurrency=3,
        query_lifetime_s=0.3, retry_delay_s=0.2, max_retries=1,
        progress_every=1000)
    assert record["state"] == "done"
    assert record["answered"] == 1 and record["servfail"] == 1
    assert record["timeout"] == 1 and record["nxdomain"] == 0
    assert record["rows"] == 2  # retry: A 地址一行 + AAAA NODATA 一行
    assert record["file"] == "dns-20261212.ndjson.gz"
    assert record["file_bytes"] > 0
    # 恰好重试 1 次:A 查询各 2 次;超时/SERVFAIL 的名字零行
    assert server.count("retry.example", "A") == 2
    assert server.count("failtwice.example", "A") == 2
    assert server.count("dead.example", "A") == 2
    rows = _read_daily_rows(obs, "20261212")
    assert {r["name"] for r in rows} == {"retry.example"}
    # A 超时 / SERVFAIL 的名字从未发出 AAAA(T9③)
    assert server.count("failtwice.example", "AAAA") == 0
    assert server.count("dead.example", "AAAA") == 0


def test_retry_wait_budget_ends_partial_no_new_queries(tmp_path, server):
    """D3b 评审 P1:只剩未到期重试项时到预算线,立刻以 partial 结束,
    结束之后没有再发出新的查询(旧行为在 `if not inflight:` 分支里
    continue 绕过预算检查,白等 retry_delay_s 后还多发一轮)。"""
    data = tmp_path / "data"
    obs = data / "dns-obs"
    src = _build_store(tmp_path / "src", [("dead.example", _EV)])
    server.rules = {("dead.example", "A"): "drop"}   # 静默丢包 → 超时
    idx = _dns_obs.DnsObsIndex(data_dir=data)
    st = ResolverState(spec=server.spec())
    st.record_probe(True)
    mgr, _ = _make_manager(concurrency=1)
    task, _ = mgr.start_ops_round("resolve")
    record = _dns_resolve.execute_resolve_round(
        mgr, task, index=idx, sources=[src], spec=server.spec(),
        resolver_state=st, obs_root=obs, round_id="20261212-030006",
        now_fn=_fixed_now, max_names=100, round_max_min=0.02, concurrency=1,
        query_lifetime_s=0.2, retry_delay_s=60, max_retries=3,
        progress_every=1000)
    assert record["state"] == "partial"
    # 重试还没到期(60s 远大于预算):只发过首试,零第二查
    assert server.count("dead.example", "A") == 1
    # 首试超时还在重试队列里等:不入最终计数,reached=0、unreached 闭合
    assert record["timeout"] == 0 and record["names_reached"] == 0
    assert record["names_unreached"] == 1
    assert mgr.ops_lane_owner() is None


def test_budget_deadline_harvests_completed_inflight(tmp_path, server):
    """D3b 评审 P2-1(修批复审 P2-2 加落盘与索引断言):预算到点退出
    线程池时,已跑完的在飞结果补收一次——写行落当天压缩文件、计
    reached、进索引「当前」;退出后不再发新查询、不再往重试队列塞项。"""
    data = tmp_path / "data"
    obs = data / "dns-obs"
    names = _round_names(4)
    src = _build_store(tmp_path / "src", [(n, _EV) for n in names])
    server._reply_delay_s = 0.4   # 每应答 0.4s、串行:到线时在飞的还没回
    for n in names:
        server.rules[(n, "A")] = (
            "answer", (n + ".", 60, "IN", "A", "8.8.8.8"))
        server.rules[(n, "AAAA")] = "nodata"
    idx = _dns_obs.DnsObsIndex(data_dir=data)
    st = ResolverState(spec=server.spec())
    st.record_probe(True)
    mgr, _ = _make_manager(concurrency=2)
    task, _ = mgr.start_ops_round("resolve")
    record = _dns_resolve.execute_resolve_round(
        mgr, task, index=idx, sources=[src], spec=server.spec(),
        resolver_state=st, obs_root=obs, round_id="20261212-030007",
        now_fn=_fixed_now, max_names=100, round_max_min=0.01,
        concurrency=2, query_lifetime_s=3.0, retry_delay_s=60,
        max_retries=3, progress_every=1000)
    assert record["state"] == "partial"
    # 预算线 0.6s:到线时第一波 2 个查询(串行 0.4s/应答)还没回,
    # 收尾补收计 reached;没轮到的 2 个算 unreached,账目闭合
    assert record["names_reached"] == 2
    assert record["answered"] == 2
    assert record["timeout"] == 0
    assert record["names_unreached"] == 2
    # 每个名字最多查过一次:退出后没有再发查询、没有重试
    counts = [server.count(n, "A") for n in names]
    assert sorted(counts) == [0, 0, 1, 1]
    # 补收的行真的落盘(当天压缩文件),且真的进了索引
    # (partial 是完成轮,推进「当前」;第一波 = 四段序的哈希序前两名)
    first_wave = sorted(names, key=_name_hash)[:2]
    assert record["rows"] >= 2
    rows = _read_daily_rows(obs, "20261212")
    assert {r["name"] for r in rows} == set(first_wave)
    assert [r["value"] for r in rows if r["rtype"] == "A"] \
        == ["8.8.8.8", "8.8.8.8"]
    for n in first_wave:
        snap = idx.query_name(n)
        assert snap["state"] == "current"
        assert any(r["value"] == "8.8.8.8" and r["rtype"] == "A"
                   for r in snap["records"])
    assert mgr.ops_lane_owner() is None


def test_budget_line_crossed_no_extra_dispatch_wave(tmp_path, server):
    """D3b 修批复审 P2-1:预算线被越过、醒来时有在飞查询刚完成,
    收割完直接 partial——一个新查询都不派(旧顺序先派发后检查,会
    把下一个名字也派出去)。可控时钟:假 DNS 应答首个名字的 AAAA 时
    把时钟拨过预算线,唯一在飞的未来随即完成——醒来时线已过、
    槽位空出。"""
    data = tmp_path / "data"
    obs = data / "dns-obs"
    names = _round_names(3)
    src = _build_store(tmp_path / "src", [(n, _EV) for n in names])
    clock = {"now": 0.0}

    def _clock_jump_then_nodata(_n):
        clock["now"] = 1.0
        return "nodata"

    server.rules = {
        (n, "A"): ("answer", (n + ".", 60, "IN", "A", "9.9.9.9"))
        for n in names
    }
    # 四段序按哈希排序,哪个名字先派出不可预设:拨钟挂在所有名字的
    # AAAA 上——首个在飞名字走到 AAAA 时钟就已越过预算线
    for n in names:
        server.rules[(n, "AAAA")] = _clock_jump_then_nodata
    idx = _dns_obs.DnsObsIndex(data_dir=data)
    st = ResolverState(spec=server.spec())
    st.record_probe(True)
    mgr, _ = _make_manager(concurrency=1)
    task, _ = mgr.start_ops_round("resolve")
    record = _dns_resolve.execute_resolve_round(
        mgr, task, index=idx, sources=[src], spec=server.spec(),
        resolver_state=st, obs_root=obs, round_id="20261212-030009",
        now_fn=_fixed_now, max_names=100, round_max_min=0.01, concurrency=1,
        query_lifetime_s=1.0, retry_delay_s=60, max_retries=3,
        progress_every=1000, clock_fn=lambda: clock["now"])
    assert record["state"] == "partial"
    assert record["names_reached"] == 1
    assert record["names_unreached"] == 2
    # 越线后零新派发:只有第一波那一个名字发出过查询
    queried = [n for n in names if server.count(n, "A") == 1]
    assert len(queried) == 1
    assert all(server.count(n, "A") == 0
               for n in names if n != queried[0])
    assert mgr.ops_lane_owner() is None


def test_budget_harvest_first_attempt_timeout_not_final_failed(
        tmp_path, server):
    """D3b 修批复审 P2-3/P2-2:预算到点补收的名字若只是首试超时(重试
    额度还没用完),不记最终失败、也不算已应答——记账/日志/排序状态与
    主循环里进重试队列的同类名字同口径归「没轮到」,下轮排第 2 段优先
    补查,不降到第 4 段末尾。"""
    data = tmp_path / "data"
    obs = data / "dns-obs"
    names = _round_names(3)
    src = _build_store(tmp_path / "src", [(n, _EV) for n in names])
    server.rules = {(n, "A"): "drop" for n in names}   # 全部静默超时
    idx = _dns_obs.DnsObsIndex(data_dir=data)
    st = ResolverState(spec=server.spec())
    st.record_probe(True)
    mgr, _ = _make_manager(concurrency=1)
    task, _ = mgr.start_ops_round("resolve")
    record = _dns_resolve.execute_resolve_round(
        mgr, task, index=idx, sources=[src], spec=server.spec(),
        resolver_state=st, obs_root=obs, round_id="20261212-030010",
        now_fn=_fixed_now, max_names=100, round_max_min=0.005, concurrency=1,
        query_lifetime_s=1.0, retry_delay_s=60, max_retries=3,
        progress_every=1000)
    assert record["state"] == "partial"
    # 预算线 0.3s:只有第一个名字派出去且还没超时(1.0s),收尾补收;
    # 首试超时且重试额度没用完:不算已应答、不算超时(修批复审 P2-2,
    # 记账口径与主循环对齐)
    assert record["names_reached"] == 0
    assert record["timeout"] == 0
    # 补收的它 + 没派出去的另两个,全归「没轮到」(reached=0)
    assert record["names_unreached"] == 3
    # 记账行自洽:reached + unreached == total,各类之和 == reached
    assert record["names_reached"] + record["names_unreached"] \
        == record["names_total"] == 3
    assert record["answered"] + record["nxdomain"] + record["nodata"] \
        + record["servfail"] + record["timeout"] == record["names_reached"]
    harvested = [n for n in names if server.count(n, "A") == 1]
    assert len(harvested) == 1
    # 首试超时 + 重试额度没用完:归「没轮到」(第 2 段),不算最终失败
    order_state = _dns_resolve.read_order_state(obs)
    assert harvested[0] not in order_state["failed"]
    assert harvested[0] in order_state["unreached"]
    # 下一轮排序:补收的名字在第 2 段(前 3 位),不在末尾
    ordered_next = _dns_resolve.order_names_for_round(
        names, known_names=frozenset(names),
        prev_unreached=order_state["unreached"],
        prev_failed=order_state["failed"])
    assert ordered_next[-1] != harvested[0]
    assert harvested[0] in ordered_next[:3]
    assert mgr.ops_lane_owner() is None


# ── T10b:100 超时熔断与取消 ─────────────────────────────────


def _round_names(n):
    return [f"n{i:03d}.example" for i in range(n)]


def test_consecutive_timeout_abort_flips_state(tmp_path, server):
    """T10b①:连续 100 个名字超时且探活失败 → 本轮立即 failed、车道
    释放、ResolverState 从 ok 翻回 unreachable 且 dns-probe 退避线程
    在同一实例上重启、rounds.ndjson 落 failed 行、已写记录保留进当天
    文件但不推进「当前」。M7(删 record_probe(False))红在状态翻转
    与探活线程重启断言。"""
    data = tmp_path / "data"
    obs = data / "dns-obs"
    # 前 5 个哈希序名字可答(先派发、先写行),其余 100 个默认丢包
    ordered = _dns_resolve.order_names_for_round(_round_names(105),
                                                 known_names=(),
                                                 prev_unreached=(),
                                                 prev_failed=())
    answer_names = set(ordered[:5])
    src = _build_store(tmp_path / "src",
                       [(n, _EV) for n in _round_names(105)])
    server.rules = {(n, "A"): (
        "answer", (n + ".", 60, "IN", "A", "7.7.7.7")) for n in answer_names}
    server.rules.update({(n, "AAAA"): "nodata" for n in answer_names})

    probe_calls = {"n": 0}

    def counting_probe(_spec):
        probe_calls["n"] += 1
        return False, "down"

    st = ResolverState(spec=server.spec(), probe_fn=counting_probe,
                       backoff_initial_s=0.05)
    st.record_probe(True)          # 轮前状态 ok(无探活线程)
    idx = _dns_obs.DnsObsIndex(data_dir=data)
    mgr, _ = _make_manager(concurrency=2)
    task, _ = mgr.start_ops_round("resolve")
    record = _dns_resolve.execute_resolve_round(
        mgr, task, index=idx, sources=[src], spec=server.spec(),
        resolver_state=st, obs_root=obs, round_id="20261212-030002",
        now_fn=_fixed_now, max_names=10000, round_max_min=20, concurrency=20,
        query_lifetime_s=0.15, retry_delay_s=0.0, max_retries=0,
        consecutive_timeout_abort=100, progress_every=10000,
        probe_fn=lambda _spec: (False, "down"))
    try:
        assert record["state"] == "failed"
        assert record["timeout"] == 100
        assert record["answered"] == 5 and record["rows"] == 10
        # 熔断跳出时退出点已无在飞未来(105 个名字全部派完):
        # 补收循环零补收,账目闭合
        assert record["names_reached"] + record["names_unreached"] == 105
        assert "timeout" in record
        assert mgr.ops_lane_owner() is None   # 车道释放
        assert st.status == "unreachable"     # ok → unreachable
        # 退避重探线程在同一实例上重启(新线程发起了探活)
        deadline = time.monotonic() + 2.0
        while probe_calls["n"] == 0 and time.monotonic() < deadline:
            time.sleep(0.05)
        assert probe_calls["n"] >= 1
        # 已写记录保留进当天文件,但 failed 轮不推进「当前」
        rows = _read_daily_rows(obs, _fixed_now().strftime("%Y%m%d"))
        assert len(rows) == 10
        snap = idx.query_name(sorted(answer_names)[0])
        assert snap["state"] == "history"    # 有记录但不是当前
        assert all(r["current"] is False for r in snap["records"])
        assert not (obs / "round-order-state.json").exists()  # 半截轮不覆写
        records = _read_rounds(obs)
        assert len(records) == 1 and records[0]["state"] == "failed"
    finally:
        st.stop()


def test_consecutive_timeout_probe_ok_continues(tmp_path, server):
    """T10b①对照组:连续 100 个超时但重探成功 → 清零计数继续跑完,
    不熔断(全部名字最终超时,state=done)。"""
    data = tmp_path / "data"
    obs = data / "dns-obs"
    src = _build_store(tmp_path / "src",
                       [(n, _EV) for n in _round_names(100)])
    st = ResolverState(spec=server.spec())
    st.record_probe(True)
    idx = _dns_obs.DnsObsIndex(data_dir=data)
    mgr, _ = _make_manager(concurrency=2)
    task, _ = mgr.start_ops_round("resolve")
    record = _dns_resolve.execute_resolve_round(
        mgr, task, index=idx, sources=[src], spec=server.spec(),
        resolver_state=st, obs_root=obs, round_id="20261212-030003",
        now_fn=_fixed_now, max_names=10000, round_max_min=20, concurrency=20,
        query_lifetime_s=0.15, retry_delay_s=0.0, max_retries=1,
        consecutive_timeout_abort=100, progress_every=10000,
        probe_fn=lambda _spec: (True, None))
    assert record["state"] == "done"
    assert record["timeout"] == 100 and record["rows"] == 0
    assert st.status == "ok"     # 重探成功写回 ok
    # done 轮:顺序状态文件覆写,100 个名字归 failed(下轮排最后)
    order_state = _dns_resolve.read_order_state(obs)
    assert len(order_state["failed"]) == 100
    assert order_state["unreached"] == []


def test_cancel_preserves_rows_and_releases_lane(tmp_path, server, monkeypatch):
    """T10b②:轮进行中 manager.cancel → 及时停止、已写记录压缩接进
    当天文件、记账落 cancelled、车道释放、不改「当前」、不覆写
    round-order-state.json,且绝不向 ops/ledger.md 写任何行。
    M6(取消分支跳过 writer.commit)红在当天文件行数断言。"""
    monkeypatch.setenv("IP_RADAR_DATA_DIR", str(tmp_path))
    data = tmp_path / "data"
    obs = data / "dns-obs"
    names = _round_names(100)
    src = _build_store(tmp_path / "src", [(n, _EV) for n in names])
    server.rules = {(n, "A"): ("answer", (n + ".", 60, "IN", "A", "7.7.7.7"))
                    for n in names}
    server.rules.update({(n, "AAAA"): "nodata" for n in names})
    server._reply_delay_s = 0.1   # 每查询 0.1s:取消必然落在一轮中途
    st = ResolverState(spec=server.spec())
    st.record_probe(True)
    idx = _dns_obs.DnsObsIndex(data_dir=data)
    mgr, _ = _make_manager(concurrency=2)
    task, _ = mgr.start_ops_round("resolve")
    out = {}

    def run():
        out["record"] = _dns_resolve.execute_resolve_round(
            mgr, task, index=idx, sources=[src], spec=server.spec(),
            resolver_state=st, obs_root=obs, round_id="20261212-030004",
            now_fn=_fixed_now, max_names=10000, round_max_min=20, concurrency=4,
            query_lifetime_s=2.0, progress_every=5)

    th = threading.Thread(target=run, daemon=True)
    th.start()
    # 等第一行进度(每 5 个名字一行)再取消(串行观察,避开入队死锁窗)
    assert _wait_snapshot(
        mgr, lambda s: any("[resolve] done=" in line
                           for line in s.get("logs", {}).get(task.id, [])),
        timeout=10), "没等到第一行 [resolve] 进度"
    mgr.cancel(task.id)
    th.join(timeout=15)
    assert not th.is_alive(), "取消后轮线程没有及时停止"
    record = out["record"]
    assert record["state"] == "cancelled"
    assert 0 < record["names_reached"] < 100
    assert record["rows"] == 2 * record["names_reached"]
    # 已写记录保留进当天文件
    rows = _read_daily_rows(obs, "20261212")
    assert len(rows) == record["rows"]
    assert all(r["rcode"] == 0 for r in rows)
    # 记账落 cancelled;车道释放;不改「当前」;不覆写顺序状态
    records = _read_rounds(obs)
    assert len(records) == 1 and records[0]["state"] == "cancelled"
    assert mgr.ops_lane_owner() is None
    snap = idx.query_name(rows[0]["name"])
    assert snap["state"] == "history"
    assert all(r["current"] is False for r in snap["records"])
    assert not (obs / "round-order-state.json").exists()
    # 绝不向 ops/ledger.md 写任何行
    assert not (tmp_path / "ops" / "ledger.md").exists()


# ── T11:探活失败不开跑 / invalid / off 零线程 ────────────────


def test_scheduler_probe_fail_skipped_zero_name_queries(tmp_path, server):
    """T11①:假解析器静默不回 → probe 失败 → unreachable,到点不开跑,
    5 次尝试(1+4 重试)全失败后记 skipped,零名字查询发出。
    用预先存在的记账文件跳过首次部署分支;时钟构造注入(逐次推进到点)。"""
    data = tmp_path / "data"
    obs = data / "dns-obs"
    obs.mkdir(parents=True)
    # 预置一条昨日记账:is_first_deploy = False(直接进日常定时循环)
    _dns_obs.append_round_record(obs, _dns_obs.make_round_record(
        round_id="20261211-070000", started_at="2026-12-11T07:00:00Z",
        finished_at="2026-12-11T07:00:00Z", state="skipped", duration_s=0,
        skip_reason="seed"))
    t0 = datetime(2026, 12, 12, 3, 0, 0, tzinfo=UTC)
    due = datetime(2026, 12, 13, 7, 10, 0, tzinfo=UTC)
    clock = {"t": t0}

    def now_fn():
        if clock["t"] < due:
            clock["t"] += timedelta(hours=2)   # 逐次推进到点
        return clock["t"]

    def wait_fn(ev, t):
        return ev.wait(min(t, 0.05))

    run_calls = {"n": 0}

    def fake_run(*_a, **_k):
        run_calls["n"] += 1
        return None

    st = ResolverState(spec=server.spec(), probe_fn=_probe_fast)
    mgr, _ = _make_manager(concurrency=1)
    idx = _dns_obs.DnsObsIndex(data_dir=data)
    idx.load_window()   # 同步置位孤儿回收完成事件(不起后台线程)
    sched = _dns_round.DnsRoundScheduler(
        manager=mgr, index=idx, resolver_state=st,
        sources_fn=lambda: [], run_round_fn=fake_run, resolve_at="07:10",
        obs_root=obs, now_fn=now_fn, wait_fn=wait_fn,
        lane_retry_interval_s=0.05, first_deploy_poll_s=0.05,
        first_deploy_poll_max=2, probe_fn=_probe_fast)
    assert sched.start_background() is True
    try:
        deadline = time.monotonic() + 15
        while len(_read_rounds(obs)) < 2 and time.monotonic() < deadline:
            time.sleep(0.05)
        records = _read_rounds(obs)
        assert len(records) == 2
        last = records[-1]
        assert last["state"] == "skipped"
        assert last["skip_reason"]
        assert len(last["attempts"]) == 5   # 1 首试 + 4 重试,全探活失败
        assert all("probe failed" in a["reason"] for a in last["attempts"])
        assert run_calls["n"] == 0          # 探活不过,一轮都没起
        assert st.status == "unreachable"
        # 零名字查询:服务器上只有探活问的根域 NS
        assert all(rdtype == "NS" for _qname, rdtype in server.queries)
        # 重试窗口内 next_round_at 显示重试时刻,结束后回落定时点
        deadline = time.monotonic() + 2.0
        while st.next_round_at() is None or \
                "T07:10:00Z" not in st.next_round_at():
            if time.monotonic() > deadline:
                break
            time.sleep(0.05)
        assert "T07:10:00Z" in st.next_round_at()
    finally:
        sched.stop()
        sched.join(2.0)
        st.stop()


def test_lifespan_invalid_and_off_zero_threads(monkeypatch):
    """T11②③:IP_RADAR_RESOLVER 写错 → invalid,既不起 dns-probe 也不起
    dns-round 线程;未配置(off)→ 零线程零包。"""
    import main
    from conftest import SAME_ORIGIN
    from fastapi.testclient import TestClient
    monkeypatch.delenv("IP_RADAR_RESOLVER", raising=False)
    monkeypatch.setattr(main.manager, "enqueue_batch", lambda *a, **k: None)
    for raw in ("invalid-spec!!", None):
        if raw is None:
            monkeypatch.delenv("IP_RADAR_RESOLVER", raising=False)
        else:
            monkeypatch.setenv("IP_RADAR_RESOLVER", raw)
        with TestClient(main.app) as client:
            resp = client.get("/api/db-status", headers=dict(SAME_ORIGIN))
            assert resp.status_code == 200
            r = resp.json()["resolver"]
            assert r["state"] == ("invalid" if raw is not None else "off")
            assert r["next_round_at"] is None
            assert not any(t.name == "dns-round" for t in threading.enumerate())
            assert not any(t.name == "dns-probe" for t in threading.enumerate())


def test_lifespan_configured_starts_scheduler_thread(server, monkeypatch):
    """main 接线:configured 时 dns-round 调度线程真的起来(dns-index →
    dns-probe → dns-round 顺序),关停后线程消失。"""
    import main
    from conftest import SAME_ORIGIN
    from fastapi.testclient import TestClient
    monkeypatch.setenv("IP_RADAR_RESOLVER", f"127.0.0.1:{server.port}")
    server.rules = {(".", "NS"): server.ns_rule()}
    # 首探失败后的重试间隔缺省 60 秒;测试里换小,机器一载首探超时也不用
    # 干等一分钟(#1097 CI 偶红:请求比探活线程先到)
    monkeypatch.setattr(_dns_round, "PROBE_BACKOFF_INITIAL_S", 0.2)
    monkeypatch.setattr(main.manager, "enqueue_batch", lambda *a, **k: None)
    with TestClient(main.app) as client:
        # 探活线程和这次请求谁先到没有保证:有界轮询到状态变 ok
        r = None
        deadline = time.monotonic() + 30.0
        while time.monotonic() < deadline:
            resp = client.get("/api/db-status", headers=dict(SAME_ORIGIN))
            r = resp.json()["resolver"]
            if r["state"] == "ok":
                break
            time.sleep(0.05)
        assert r["state"] == "ok", r
        assert r["next_round_at"] is not None
        assert any(t.name == "dns-round" for t in threading.enumerate())
        # dns-probe 线程首探成功即自收(设计如此),不断言其存活;
        # status == ok 已证明探活真跑过
    # lifespan 收尾只发停事件不等线程退出:有界轮询等调度线程消失
    # (机器一载立刻断言会偶红,D3b 修批复审备忘)
    deadline = time.monotonic() + 5.0
    while any(t.name == "dns-round" for t in threading.enumerate()) \
            and time.monotonic() < deadline:
        time.sleep(0.02)
    assert not any(t.name == "dns-round" for t in threading.enumerate())


# ── T12:写手次序 / 全库游标 / 首次部署 ───────────────────────


def test_scheduler_waits_for_orphan_recovery(tmp_path, server):
    """T12①写手次序:用 D2 的 on_load_hook 把 dns-index 卡在
    recover_orphan_tmps 之前,启动 DnsRoundScheduler,验证卡住期间不创建
    任何名单 / 轮临时文件;放行后回收先完成(孤儿残件接回 20261211 文件),
    再建写手跑首轮。M8(删 wait_orphan_recovery_done)红在「卡住期间即开写」
    断言(调度器不等回收就把本轮写手 .tmp 落进 obs)。"""
    data = tmp_path / "data"
    obs = data / "dns-obs"
    # 预置一份崩溃孤儿临时文件(昨天一轮的残件)
    w = _dns_obs.RoundRowWriter(obs, "20261211", "20261211-220000")
    w.write_row({"ts": "2026-12-11T22:00:00Z", "name": "orphan.example",
                 "rtype": "A", "value": "6.6.6.6", "ttl": 60, "rcode": 0,
                 "resolver": "unbound"})
    w.close_without_commit()
    gate = threading.Event()
    idx = _dns_obs.DnsObsIndex(data_dir=data, on_load_hook=gate.wait)
    idx.start_background()
    src = _build_store(tmp_path / "src", [("round.example", _EV)])
    server.rules = {
        (".", "NS"): server.ns_rule(),
        ("round.example", "A"): ("answer",
                                 ("round.example.", 60, "IN", "A", "8.8.8.8")),
        ("round.example", "AAAA"): "nodata",
    }
    st = ResolverState(spec=server.spec(), probe_fn=_probe_fast)
    st.start_background()          # 探活线程真跑,通后 status = ok
    mgr, _ = _make_manager(concurrency=1)
    # 时钟构造注入:从 07:08 起每查一次 +60s,到 07:10 档口后停住不再走
    # (compute_next_round_at 把 candidate<=now 判已过:停住后下一档 = 明天,
    # 调度器不会反复起轮;起点留余量保证今天档先被触发一次)
    due = datetime(2026, 12, 12, 7, 10, 0, tzinfo=UTC)
    clock = {"t": datetime(2026, 12, 12, 7, 8, 0, tzinfo=UTC)}

    def now_fn():
        if clock["t"] < due:
            clock["t"] += timedelta(seconds=60)
        return clock["t"]

    sched = _dns_round.DnsRoundScheduler(
        manager=mgr, index=idx, resolver_state=st,
        sources_fn=lambda: [src], resolve_at="07:10", obs_root=obs,
        now_fn=now_fn, wait_fn=lambda ev, t: ev.wait(min(t, 0.05)),
        first_deploy_poll_s=0.05, first_deploy_poll_max=200,
        lane_retry_interval_s=0.05, probe_fn=_probe_fast)
    assert sched.start_background() is True
    try:
        deadline = time.monotonic() + 2.0
        while st.status != "ok" and time.monotonic() < deadline:
            time.sleep(0.02)
        assert st.status == "ok"
        # 负向断言(卡 4 U7):孤儿回收被门挡住期间,调度器「不犯错」
        # (不写名单/临时件/记账行)没有可见信号——等的那件事不发生,
        # 只能等一段墙钟再验;秒数取 first_deploy_poll_s(0.05s)的 16 倍,
        # buggy 版若不等回收早已把轮写手落盘。tick 计数在这里不成立:
        # 调度器等回收期间根本不进 tick 循环(wait_fn 一次都不调)。
        _ORPHAN_MISBEHAVED_PROBE_S = 0.8
        time.sleep(_ORPHAN_MISBEHAVED_PROBE_S)
        # 卡住期间:除了种子孤儿残件,没有任何名单文件、本轮临时文件、记账行
        assert list(obs.glob("names-*.txt.gz")) == []
        assert not (obs / "rounds.ndjson").exists()
        assert [p for p in obs.glob("dns-*.tmp")
                if "20261211-220000" not in p.name] == []
        gate.set()                 # 放行:回收先完成,再跑首轮
        deadline = time.monotonic() + 15
        while not (obs / "rounds.ndjson").exists() \
                and time.monotonic() < deadline:
            time.sleep(0.05)
        records = _read_rounds(obs)
        assert len(records) == 1 and records[0]["state"] == "done"
        assert idx.orphan_recovery_done() is True
        # 孤儿残件先接回昨天的按天文件(临时文件已删)
        assert not (obs / "dns-20261211.ndjson.20261211-220000.tmp").exists()
        orphan_rows = _read_daily_rows(obs, "20261211")
        assert [r["name"] for r in orphan_rows] == ["orphan.example"]
        # 首轮的行接进今天的按天文件
        today = datetime.now(UTC).strftime("%Y%m%d")
        rows = _read_daily_rows(obs, today)
        assert {r["name"] for r in rows} == {"round.example"}
        # 轮内记账落盘(rounds.ndjson)与索引内存折入是两步:轮询等 current
        deadline = time.monotonic() + 5
        state = ""
        while time.monotonic() < deadline:
            state = idx.query_name("round.example")["state"]
            if state == "current":
                break
            time.sleep(0.05)
        assert state == "current"
    finally:
        sched.stop()
        sched.join(2.0)
        st.stop()
        idx.stop()
        idx.join(2.0)


def test_scan_canonical_keys_skips_revindex_entry(tmp_path, monkeypatch):
    """T12②全库游标:真实 LMDB 键库(开反查子库)扫出的规范键集合——
    域名照收、URL 照收、去重、b"revindex" 登记项不崩;名字抽取丢 IP
    主机 URL 与哈希;扫完 .ptr/.count 未变;缺 ptr 的源返回空集。"""
    monkeypatch.setenv(_revindex.SWITCH_ENV, "1")
    sha = "ab" * 32
    rows = [("a.example", _EV), ("a.example", _EV),          # 同键两行证据
            ("http://urlh.example/p", _EV),
            ("http://9.9.9.9/x.bin", _EV),
            ("http://[2001:db8::1]/x", _EV),
            (f"sha256:{sha}", _EV),
            ("b.example", _EV)]
    src = _build_store(tmp_path, rows)
    base = _strkeys.keys_base(src)
    ptr_before = _db.read_ptr(base)
    count_before = _db.count_path(base).read_text()
    keys = _strkeys.scan_canonical_keys(base)
    # 全部规范键(含哈希与 IP 主机 URL;过滤是 extract 的职责)
    assert keys == {"a.example", "b.example", "http://urlh.example/p",
                    "http://9.9.9.9/x.bin", "http://[2001:db8::1]/x",
                    f"sha256:{sha}"}
    assert _db.read_ptr(base) == ptr_before
    assert _db.count_path(base).read_text() == count_before
    # 名字抽取:域名 + 域名主机 URL 收录且去重;IP 主机 URL、哈希丢弃
    names = _dns_resolve.extract_resolvable_names(keys)
    assert names == {"a.example", "b.example", "urlh.example"}
    # 缺 ptr 的源:返回空集不报错
    assert _strkeys.scan_canonical_keys(tmp_path / "none.strkeys.lmdb") == set()


def test_first_deploy_cold_start_skips_when_lane_occupied(tmp_path, server,
                                                          monkeypatch):
    """T12③:空 dns-obs/ + 探活通 → 补跑首轮的前提是占得上道;冷启源
    任务持续占道超过轮询 + 4 次重试 → 落 skipped 退出等待,不再循环。"""
    monkeypatch.setenv("IP_RADAR_DATA_DIR", str(tmp_path))
    data = tmp_path / "data"
    obs = data / "dns-obs"
    # 先让源任务真跑着(串行:先放到 downloading,再起调度器)
    dl, rb = threading.Event(), threading.Event()
    rb.set()
    blocker = _GateSource("a", dl, rb)
    mgr, _ = _make_manager([blocker], concurrency=1)
    mgr.enqueue_batch(["a"])
    assert _wait_snapshot(
        mgr, lambda s: _states_by_source(s).get("a") == "downloading",
        timeout=10), "源任务没到 downloading"
    src = _build_store(tmp_path / "src", [("cold.example", _EV)])
    server.rules = {
        (".", "NS"): server.ns_rule(),
        ("cold.example", "A"): ("answer",
                                ("cold.example.", 60, "IN", "A", "5.5.5.5")),
        ("cold.example", "AAAA"): "nodata",
    }
    st = ResolverState(spec=server.spec(), probe_fn=_probe_fast)
    st.start_background()
    idx = _dns_obs.DnsObsIndex(data_dir=data)
    idx.load_window()   # 同步置位孤儿回收完成事件(不起后台线程)
    sched = _dns_round.DnsRoundScheduler(
        manager=mgr, index=idx, resolver_state=st,
        sources_fn=lambda: [src], resolve_at="07:10", obs_root=obs,
        first_deploy_poll_s=0.05, first_deploy_poll_max=3,
        lane_retry_interval_s=0.05, lane_max_attempts=4,
        probe_fn=_probe_fast)
    assert sched.start_background() is True
    try:
        deadline = time.monotonic() + 15
        while not (obs / "rounds.ndjson").exists() \
                and time.monotonic() < deadline:
            time.sleep(0.05)
        records = _read_rounds(obs)
        assert len(records) == 1
        assert records[0]["state"] == "skipped"
        assert len(records[0]["attempts"]) == 5   # 标准周期 1+4 全占不上
        assert all("lane busy" in a["reason"] for a in records[0]["attempts"])
        assert list(obs.glob("names-*.txt.gz")) == []   # 一轮都没起
        # 不再循环:skipped 之后进入日常等待,不再反复补跑。负向断言:
        # 「没有补跑」没有可见信号,只能等墙钟再验行数不变;秒数取
        # first_deploy_poll_s(0.05s)的 8 倍,足够 buggy 补跑冒头(卡 4 U7)。
        _NO_RERUN_PROBE_S = 0.4
        time.sleep(_NO_RERUN_PROBE_S)
        assert len(_read_rounds(obs)) == 1
    finally:
        sched.stop()
        sched.join(2.0)
        st.stop()
        dl.set()
        _wait_snapshot(mgr, lambda s: _states_by_source(s).get("a") == "done",
                       timeout=10)


def test_first_deploy_failed_round_falls_into_retry_cycle(
        tmp_path, server, monkeypatch):
    """D3b 评审 P2-3:首次部署那一轮跑完判 failed(如超时熔断)时,
    不等到明天——落入 _attempt_cycle() 标准重试周期重试,全失败后写
    skipped 记账行。"""
    monkeypatch.setenv("IP_RADAR_DATA_DIR", str(tmp_path))
    data = tmp_path / "data"
    obs = data / "dns-obs"
    src = _build_store(tmp_path / "src", [("x.example", _EV)])
    st = ResolverState(spec=server.spec())
    st.record_probe(True)   # 轮前状态 ok:首次部署分支直接可占道
    idx = _dns_obs.DnsObsIndex(data_dir=data)
    idx.load_window()   # 同步置位孤儿回收完成事件(不起后台线程)
    mgr, _ = _make_manager(concurrency=1)
    calls = {"n": 0}

    def failing_round_fn(mgr_, task_, **_kw):
        # 仿真轮:收口任务(放车道)后回报 failed
        calls["n"] += 1
        mgr_.finish_ops_round(task_.id, "failed", "stub failure", "infra")
        return {"state": "failed"}

    sched = _dns_round.DnsRoundScheduler(
        manager=mgr, index=idx, resolver_state=st,
        sources_fn=lambda: [src], resolve_at="07:10", obs_root=obs,
        first_deploy_poll_s=0.05, first_deploy_poll_max=3,
        lane_retry_interval_s=0.05, lane_max_attempts=2,
        probe_fn=lambda _spec: (True, None),
        run_round_fn=failing_round_fn)
    assert sched.start_background() is True
    try:
        deadline = time.monotonic() + 10
        # 等「读得到 ≥1 行合法记账」而不是等「文件存在」:append_round_record
        # 是 open(path,"ab") 先建 0 字节文件、再 write+flush
        # (_dns/__init__.py 的 append_round_record),
        # 存在≠写完;CI run 49856118503 上等存在先退出、flush 前读走,拿到
        # 0 行假红(assert 0 == 1)。本机 300 连跑不复现,纯时序竞速。
        while time.monotonic() < deadline:
            if (obs / "rounds.ndjson").exists() and _read_rounds(obs):
                break
            time.sleep(0.05)
        # 首跑 1 次 + 标准周期 3 次(1 + lane_max_attempts 2)
        assert calls["n"] == 4
        records = _read_rounds(obs)
        assert len(records) == 1 and records[0]["state"] == "skipped"
        assert len(records[0]["attempts"]) == 3
        assert all(a["reason"].startswith("round failed")
                   for a in records[0]["attempts"])
    finally:
        sched.stop()
        sched.join(2.0)
        st.stop()


# ── ResolverState 公有更新口与 env 解析 ──────────────────────


def test_record_probe_restarts_probe_thread_on_same_instance():
    """主会话补充第 1 条:record_probe(False) 必须在同一 ResolverState
    实例上重启探活线程(status 翻回 unreachable + 新线程发起探活),
    绝不重建实例。"""
    calls = {"n": 0}

    def probe(_spec):
        calls["n"] += 1
        return False, "down"

    st = ResolverState(spec=ResolverSpec(kind="configured", host="127.0.0.1",
                                         port=53, raw="127.0.0.1:53"),
                       probe_fn=probe, backoff_initial_s=0.05)
    st.record_probe(True)
    assert st.status == "ok"
    st.record_probe(False, "down")
    assert st.status == "unreachable"
    deadline = time.monotonic() + 2.0
    while calls["n"] == 0 and time.monotonic() < deadline:
        time.sleep(0.02)
    assert calls["n"] >= 1          # 退避重探线程已重启并探活
    st.stop()
    assert st._stopped is True


def test_record_probe_after_stop_spawns_no_thread(monkeypatch):
    """D3b 评审 P2-2(修批复审 P1-1 改并发用例):record_probe 持锁
    走进起线程那一刻,stop() 必须被同一把锁挡住,直到起线程走完才
    返回——否则 stop() 返回后新探活线程才挂上去,叫停等于没叫。
    卡点用替换公开名 threading.Thread.start(只拦 dns-probe 线程),
    不碰任何下划线名字,私名 patch 基线不动。"""
    calls = {"n": 0}
    probe_starts = {"n": 0}   # 假线程工厂:探活线程起线程计数

    def probe(_spec):
        calls["n"] += 1
        return False, "down"

    entered = threading.Event()
    release = threading.Event()
    real_start = threading.Thread.start

    def slow_start(self):
        if self.name == "dns-probe":
            # 只卡探活线程的起线程:此刻 record_probe 正持着实例锁
            probe_starts["n"] += 1
            entered.set()
            release.wait(5.0)
        real_start(self)

    monkeypatch.setattr(threading.Thread, "start", slow_start)

    st = ResolverState(spec=ResolverSpec(kind="configured", host="127.0.0.1",
                                         port=53, raw="127.0.0.1:53"),
                       probe_fn=probe, backoff_initial_s=0.05)
    a_done = threading.Event()

    def do_record_probe():
        st.record_probe(False, "down")
        a_done.set()

    thread_a = threading.Thread(target=do_record_probe, name="recorder")
    thread_a.start()
    try:
        assert entered.wait(5.0)      # A 已持锁卡在起线程上
        b_done = threading.Event()

        def do_stop():
            st.stop()
            b_done.set()

        thread_b = threading.Thread(target=do_stop, name="stopper")
        thread_b.start()
        # 修好的 stop() 会被实例锁挡住;旧实现(锁外置停)立刻返回
        assert not b_done.wait(0.3), (
            "stop() 在 record_probe 还持锁起线程时就返回了:互斥失效")
    finally:
        release.set()   # 断言失败也要放行线程 A,免得它白等满超时
    release.set()
    thread_a.join(5.0)
    thread_b.join(5.0)
    assert a_done.is_set() and b_done.is_set()
    # stop() 挂上的停事件对最终这个探活线程生效:线程收尾,不再有
    # dns-probe 线程,也不再发出新的探活调用
    deadline = time.monotonic() + 2.0
    while any(t.name == "dns-probe" for t in threading.enumerate()) \
            and time.monotonic() < deadline:
        time.sleep(0.02)
    assert not any(t.name == "dns-probe" for t in threading.enumerate())
    settled = calls["n"]
    # 负向断言:停了以后不许再探活。「没有新探活」没有可见信号,只能等
    # 墙钟再验计数不变;秒数取探活退避步进 0.05s 的 6 倍,buggy 重探
    # 一步内必冒头(卡 4 U7)。
    _PROBE_QUIET_PROBE_S = 0.3
    time.sleep(_PROBE_QUIET_PROBE_S)
    assert calls["n"] == settled
    assert st._stopped is True
    assert probe_starts["n"] == 1
    # 修批复审 P2-1:停了以后再探活失败,不许再起探活线程、不再探活
    st.record_probe(False, "still down")
    assert not any(t.name == "dns-probe" for t in threading.enumerate())
    # 负向断言,同上:秒数 = 退避步进 0.05s 的 6 倍(卡 4 U7)。
    time.sleep(_PROBE_QUIET_PROBE_S)
    assert calls["n"] == settled
    assert probe_starts["n"] == 1


def test_set_next_retry_at_override():
    st = ResolverState(spec=ResolverSpec(kind="configured", host="127.0.0.1",
                                         port=53, raw="127.0.0.1:53"),
                       resolve_at="07:10")
    base = st.next_round_at()
    assert base is not None
    st.set_next_retry_at("2026-12-12T09:10:00Z")
    assert st.next_round_at() == "2026-12-12T09:10:00Z"   # 重试窗口优先
    st.set_next_retry_at(None)
    assert st.next_round_at() == base                     # 清空回落定时点


def test_round_config_from_env(caplog):
    assert _dns_round.round_max_min_from_env({}) == 20
    assert _dns_round.round_max_min_from_env({"IP_RADAR_RESOLVE_ROUND_MAX_MIN":
                                              "45"}) == 45
    assert _dns_round.round_max_min_from_env({"IP_RADAR_RESOLVE_ROUND_MAX_MIN":
                                              "0"}) == 20
    assert _dns_round.round_max_min_from_env({"IP_RADAR_RESOLVE_ROUND_MAX_MIN":
                                              "abc"}) == 20
    assert _dns_round.max_names_from_env({}) == 150_000
    assert _dns_round.max_names_from_env({"IP_RADAR_RESOLVE_MAX_NAMES":
                                          "1234"}) == 1234
    assert _dns_round.max_names_from_env({"IP_RADAR_RESOLVE_MAX_NAMES":
                                          "-1"}) == 150_000
    assert any("IP_RADAR_RESOLVE_ROUND_MAX_MIN" in r.message
               for r in caplog.records)


def test_max_names_truncation_partial_round(tmp_path, server):
    """partial 轮:全量范围写名单文件;没轮到的名字进 unreached;顺序
    状态文件覆写后它们下轮排第 2 段(design.md §3.5)。"""
    data = tmp_path / "data"
    obs = data / "dns-obs"
    names = _round_names(5)
    src = _build_store(tmp_path / "src", [(n, _EV) for n in names])
    server.rules = {(n, "A"): ("answer", (n + ".", 60, "IN", "A", "7.7.7.7"))
                    for n in names}
    server.rules.update({(n, "AAAA"): "nodata" for n in names})
    idx = _dns_obs.DnsObsIndex(data_dir=data)
    st = ResolverState(spec=server.spec())
    mgr, _ = _make_manager(concurrency=2)
    task, _ = mgr.start_ops_round("resolve")
    record = _dns_resolve.execute_resolve_round(
        mgr, task, index=idx, sources=[src], spec=server.spec(),
        resolver_state=st, obs_root=obs, round_id="20261212-030005",
        now_fn=_fixed_now, max_names=2, round_max_min=10, concurrency=4,
        progress_every=1000)
    assert record["state"] == "partial"
    assert record["names_total"] == 5 and record["names_reached"] == 2
    assert record["names_unreached"] == 3
    # 名单文件仍是全量范围
    assert len(_dns_obs.read_names_file(
        obs / "names-20261212-030005.txt.gz")) == 5
    # 顺序状态:3 个没轮到的名字归 unreached,下轮排第 2 段
    order_state = _dns_resolve.read_order_state(obs)
    assert sorted(order_state["unreached"]) == sorted(
        set(names) - set(_dns_resolve.order_names_for_round(
            names, known_names=(), prev_unreached=(), prev_failed=())[:2]))
    assert order_state["failed"] == []
    ordered_next = _dns_resolve.order_names_for_round(
        names, known_names=frozenset(names),
        prev_unreached=order_state["unreached"],
        prev_failed=order_state["failed"])
    assert set(ordered_next[:3]) == set(order_state["unreached"])


def test_lane_guard_crash_writes_failed_row_and_releases_lane(
        tmp_path, server, monkeypatch):
    """D3b 评审 P2-4①:轮体抛未捕获异常时,_resolve_lane_guard 兜底:
    rounds.ndjson 补一条 failed 记账行、释放车道,且绝不向
    ops/ledger.md 写任何行(解析轮不进「历史执行」表)。"""
    monkeypatch.setenv("IP_RADAR_DATA_DIR", str(tmp_path))
    data = tmp_path / "data"
    obs = data / "dns-obs"
    src = _build_store(tmp_path / "src", [("boom.example", _EV)])
    idx = _dns_obs.DnsObsIndex(data_dir=data)
    st = ResolverState(spec=server.spec())
    st.record_probe(True)
    mgr, _ = _make_manager(concurrency=1)
    task, _ = mgr.start_ops_round("resolve")

    def exploding_build(*_a, **_kw):
        raise RuntimeError("build exploded")

    # 守卫吞掉 Exception 分支不重抛:调用方拿到 None,账面看 failed 行
    record = _dns_resolve.execute_resolve_round(
        mgr, task, index=idx, sources=[src], spec=server.spec(),
        resolver_state=st, obs_root=obs, round_id="20261212-030008",
        now_fn=_fixed_now, max_names=10, round_max_min=5, concurrency=1,
        build_fn=exploding_build, progress_every=1000)
    assert record is None
    records = _read_rounds(obs)
    assert len(records) == 1 and records[0]["state"] == "failed"
    assert mgr.ops_lane_owner() is None
    assert not (tmp_path / "ops" / "ledger.md").exists()


def test_disk_write_failure_still_releases_lane(tmp_path, server):
    """D3b 评审 P2-4②:写盘失败(obs_root 不可写)时车道仍能释放:
    兜底记账行写不进去不挡 finish_ops_round,车道不泄漏。"""
    data = tmp_path / "data"
    obs = data / "dns-obs"
    obs.mkdir(parents=True)
    os.chmod(obs, 0o500)   # 只读:写名单文件即失败
    src = _build_store(tmp_path / "src", [("ro.example", _EV)])
    idx = _dns_obs.DnsObsIndex(data_dir=data)
    st = ResolverState(spec=server.spec())
    st.record_probe(True)
    mgr, _ = _make_manager(concurrency=1)
    task, _ = mgr.start_ops_round("resolve")
    try:
        record = _dns_resolve.execute_resolve_round(
            mgr, task, index=idx, sources=[src], spec=server.spec(),
            resolver_state=st, obs_root=obs, round_id="20261212-030009",
            now_fn=_fixed_now, max_names=10, round_max_min=5, concurrency=1,
            progress_every=1000)
        assert record is None
        assert mgr.ops_lane_owner() is None
    finally:
        os.chmod(obs, 0o700)   # 还原,免得 tmp_path 清理再炸
