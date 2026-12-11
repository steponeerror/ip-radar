"""#1048 D2:_dns_round 配置解析/唯一构造口/探活退避/路由集成单测
(任务书 §4.2)。

硬规则:绝不对带下划线开头的名字 patch;探活依赖经 probe_fn / wait_fn /
resolve_host_fn 构造参数注入;两条回环端到端用例只绑 127.0.0.1:0,
零外网。AST 静态守卫钉死「全仓唯一解析器构造口」。
"""
import ast
import socket
import threading
from datetime import datetime, timezone
from pathlib import Path

import dns.message
import dns.resolver
import pytest
from fastapi.testclient import TestClient

import main
from conftest import SAME_ORIGIN
from ipdb import _dns_obs, _dns_round
from ipdb._dns_round import (
    ResolverSpec, parse_resolver_spec, parse_resolve_at,
    compute_next_round_at, build_resolver, probe_resolver, ResolverState,
)

UTC = timezone.utc


def utc(*args):
    return datetime(*args, tzinfo=timezone.utc)


# ── 1. 配置解析矩阵 ───────────────────────────────────────────


def test_parse_resolver_spec_off():
    # 特别钉住:空串是 off 不是 invalid(.env 写 IP_RADAR_RESOLVER= 的实况)
    for raw in (None, "", "   "):
        spec = parse_resolver_spec(raw)
        assert spec == ResolverSpec(kind="off", host=None, port=None, raw="")


def test_parse_resolver_spec_configured():
    cases = [
        ("unbound:5053", "unbound", 5053),
        ("unbound", "unbound", 53),
        ("127.0.0.1:5053", "127.0.0.1", 5053),
        ("127.0.0.1", "127.0.0.1", 53),
        ("[::1]:5053", "::1", 5053),
        ("[::1]", "::1", 53),
    ]
    for raw, host, port in cases:
        spec = parse_resolver_spec(raw)
        assert spec.kind == "configured", raw
        assert spec.host == host and spec.port == port
        assert spec.raw == raw.strip()


def test_parse_resolver_spec_invalid(caplog):
    for raw in ("::1", "unbound:0", "unbound:70000", "unbound:abc",
                "http://unbound:5053", "12345", "bad host:53",
                "unbound@5353", "a/b", "[zzz]:53"):
        spec = parse_resolver_spec(raw)
        assert spec.kind == "invalid", raw
        assert spec.host is None and spec.port is None
    # 非法 host 段(端口形态的纯数字串/非法标签)
    assert parse_resolver_spec("999.1.1.1:53").kind == "invalid"
    assert parse_resolver_spec("bad_.example:53").kind == "invalid"
    assert parse_resolver_spec(":53").kind == "invalid"


# ── 2. next_round_at 与配置容错 ───────────────────────────────


def test_parse_resolve_at():
    assert parse_resolve_at(None) == (7, 10)
    assert parse_resolve_at("") == (7, 10)
    assert parse_resolve_at("07:10") == (7, 10)
    assert parse_resolve_at("23:59") == (23, 59)
    assert parse_resolve_at("00:00") == (0, 0)


def test_parse_resolve_at_bad_falls_back(caplog):
    assert parse_resolve_at("99:99") == (7, 10)
    assert parse_resolve_at("7:10") == (7, 10)  # 必须两位
    assert parse_resolve_at("abc") == (7, 10)
    assert any("IP_RADAR_RESOLVE_AT" in r.message for r in caplog.records)


def test_compute_next_round_at():
    at = "07:10"
    assert compute_next_round_at(at, utc(2026, 12, 12, 7, 9, 59)) == \
        "2026-12-12T07:10:00Z"
    # 恰好到点 → 次日
    assert compute_next_round_at(at, utc(2026, 12, 12, 7, 10, 0)) == \
        "2026-12-13T07:10:00Z"
    # 深夜跨日
    assert compute_next_round_at(at, utc(2026, 12, 12, 23, 50, 0)) == \
        "2026-12-13T07:10:00Z"
    # 跨月跨年
    assert compute_next_round_at(at, utc(2026, 12, 31, 8, 0, 0)) == \
        "2027-01-01T07:10:00Z"
    assert compute_next_round_at(at, utc(2027, 1, 1, 0, 0, 0)) == \
        "2027-01-01T07:10:00Z"
    # 无时区按 UTC 解释
    assert compute_next_round_at(at, datetime(2026, 12, 12, 7, 9, 59)) == \
        "2026-12-12T07:10:00Z"
    # 非法 resolve_at 回落 07:10
    assert compute_next_round_at("99:99", utc(2026, 12, 12, 7, 9, 59)) == \
        "2026-12-12T07:10:00Z"


# ── 3. 唯一构造口:静态守卫 + 行为验证 ────────────────────────

_BACKEND = Path(__file__).resolve().parents[2]


def _iter_backend_py_files():
    yield from (_BACKEND / "ipdb").rglob("*.py")
    yield _BACKEND / "main.py"


def test_single_resolver_construction_site():
    """全仓 AST 守卫:Resolver( 只许出现在 _dns_round.build_resolver
    一处且必带 configure=False;碰系统默认解析器的三个 dnspython 捷径
    (默认解析器 getter / make_resolver_at / 模块级 resolve 函数)全仓
    禁用——它们会读系统 resolv.conf,违反纯本地与确定性。"""
    sites = []
    banned_names = {"get_default_resolver", "make_resolver_at"}
    for path in _iter_backend_py_files():
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                func = node.func
                name = getattr(func, "attr", None) or getattr(func, "id", None)
                if name == "Resolver":
                    ok = any(k.arg == "configure"
                             and isinstance(k.value, ast.Constant)
                             and k.value.value is False
                             for k in node.keywords)
                    sites.append((path, ok))
                if name in banned_names:
                    pytest.fail(f"banned default-resolver shortcut {name} "
                                f"in {path}")
                # 模块级 dns.resolver.resolve 函数(实例方法 .resolve( 不在列)
                if isinstance(func, ast.Attribute) and \
                        func.attr == "resolve" and \
                        isinstance(func.value, ast.Attribute) and \
                        func.value.attr == "resolver":
                    pytest.fail(f"module-level dns.resolver.resolve in {path}")
    assert len(sites) == 1, f"resolver construction sites: {sites}"
    path, has_configure_false = sites[0]
    assert path.name == "_dns_round.py"
    assert has_configure_false, "the single construction site must pass configure=False"


def test_build_resolver_with_ip_literal():
    res = build_resolver("127.0.0.1", 5053)
    assert isinstance(res, dns.resolver.Resolver)
    assert res.nameservers == ["127.0.0.1"]
    assert res.nameserver_ports == {"127.0.0.1": 5053}
    assert res.edns == 0
    assert res.payload == 1232
    assert res.lifetime == 5.0
    assert res.timeout == 2.0


def test_build_resolver_translates_hostname():
    """nameservers setter 拒绝主机名字符串:主机名必须先转 IP 再喂。"""
    seen = {}

    def fake_resolve(host, port):
        seen["host"] = host
        return "10.0.0.5"

    res = build_resolver("unbound", 5053, resolve_host_fn=fake_resolve)
    assert seen["host"] == "unbound"
    assert res.nameservers == ["10.0.0.5"]
    assert res.nameserver_ports == {"10.0.0.5": 5053}


def test_resolve_resolver_host_literals():
    assert _dns_round.resolve_resolver_host("127.0.0.1", 53) == "127.0.0.1"
    assert _dns_round.resolve_resolver_host("2001:DB8::1", 53) == "2001:db8::1"


# ── 4. 探活与退避重探线程(零外网)────────────────────────────


def test_probe_off_and_invalid_specs():
    ok, err = probe_resolver(ResolverSpec(kind="off", host=None, port=None))
    assert ok is False and err is not None
    ok, err = probe_resolver(ResolverSpec(kind="invalid", host=None, port=None,
                                          raw="zz"))
    assert ok is False and err is not None


def _spec():
    return ResolverSpec(kind="configured", host="127.0.0.1", port=5053,
                        raw="127.0.0.1:5053")


def test_backoff_thread_success_after_failures():
    calls = {"n": 0}

    def probe_fn(spec):
        calls["n"] += 1
        if calls["n"] <= 5:
            return False, f"timeout #{calls['n']}"
        return True, None

    delays = []

    def wait_fn(stop_event, delay):
        delays.append(delay)
        return stop_event.wait(0)  # 不真等,立即返回(未叫停)

    st = ResolverState(spec=_spec(), probe_fn=probe_fn, wait_fn=wait_fn,
                       now_fn=lambda: utc(2026, 12, 12, 8, 0, 0))
    assert st.start_background() is True
    st.join_for_test(5.0)
    assert calls["n"] == 6
    assert delays == [60.0, 120.0, 240.0, 480.0, 600.0]
    assert st.status == "ok"
    assert st.checked_at == "2026-12-12T08:00:00Z"
    # 成功即收线程:线程不再存活
    assert st._thread is None or not st._thread.is_alive()


def test_backoff_thread_unreachable_then_stop():
    def probe_fn(spec):
        return False, "no route"

    ev_started = threading.Event()
    release = threading.Event()

    def wait_fn(stop_event, delay):
        ev_started.set()
        return release.wait(5.0) or stop_event.is_set()

    st = ResolverState(spec=_spec(), probe_fn=probe_fn, wait_fn=wait_fn,
                       now_fn=lambda: utc(2026, 12, 12, 8, 0, 0))
    assert st.status == "unreachable"  # 探活前绝不冒充 ok
    assert st.checked_at is None
    assert st.start_background() is True
    assert ev_started.wait(5.0)
    assert st.status == "unreachable"
    assert st.checked_at == "2026-12-12T08:00:00Z"
    # 退避等待中途叫停:线程立刻退出
    st.stop()
    release.set()
    st.join_for_test(5.0)
    assert not st._thread.is_alive()


def test_start_background_refused_for_off_and_invalid(monkeypatch):
    monkeypatch.delenv("IP_RADAR_RESOLVER", raising=False)
    st = ResolverState.from_env({})
    assert st.status == "off"
    assert st.start_background() is False
    assert st.next_round_at() is None
    st2 = ResolverState(spec=ResolverSpec(kind="invalid", host=None,
                                          port=None, raw="zz"))
    assert st2.status == "invalid"
    assert st2.start_background() is False
    assert st2.next_round_at() is None
    before = {t.name for t in threading.enumerate()}
    assert "dns-probe" not in before


def test_next_round_at_configured(monkeypatch):
    st = ResolverState.from_env({"IP_RADAR_RESOLVER": "unbound:5053",
                                 "IP_RADAR_RESOLVE_AT": "07:10"},
                                now_fn=lambda: utc(2026, 12, 12, 7, 9, 59))
    assert st.next_round_at() == "2026-12-12T07:10:00Z"
    assert st.next_round_at(now_utc=utc(2026, 12, 12, 7, 10, 0)) == \
        "2026-12-13T07:10:00Z"


def test_status_snapshot_shape(tmp_path):
    st = ResolverState.from_env({})  # off
    idx = _dns_obs.DnsObsIndex(data_dir=tmp_path, window_days=30,
                               now_fn=lambda: utc(2026, 12, 12))
    snap = st.status_snapshot(idx)
    assert set(snap) == {"state", "checked_at", "next_round_at", "index",
                         "last_round"}
    assert snap["state"] == "off"
    assert snap["checked_at"] is None
    assert snap["next_round_at"] is None
    assert snap["index"] == {"state": "loading", "window_days": 30,
                             "names": 0, "entries": 0}
    assert snap["last_round"] is None


def test_module_default_roundtrip(monkeypatch):
    monkeypatch.delenv("IP_RADAR_RESOLVER", raising=False)
    try:
        st = _dns_round.start_background(env={})
        assert _dns_round.get_default_state() is st
        assert st.status == "off"
        st2 = _dns_round.start_background(env={})
        assert st2 is not st
        assert st2.status == "off"
        assert st2.start_background() is False  # off:模块级起线程也拒
    finally:
        _dns_round.reset_default()
    assert _dns_round.get_default_state() is not st2


# ── 回环端到端(只绑 127.0.0.1:0,不碰外网)────────────────────


def test_probe_loopback_silent_socket():
    """只收不回的回环 UDP:探活按 unreachable 落败。"""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    stop = threading.Event()

    def sink():
        sock.settimeout(0.2)
        while not stop.is_set():
            try:
                sock.recvfrom(4096)
            except socket.timeout:
                continue

    t = threading.Thread(target=sink, daemon=True)
    t.start()
    try:
        spec = ResolverSpec(kind="configured", host="127.0.0.1", port=port,
                            raw=f"127.0.0.1:{port}")
        ok, err = probe_resolver(spec, lifetime=0.2)
        assert ok is False and err is not None
    finally:
        stop.set()
        t.join(2.0)
        sock.close()


def test_probe_loopback_fake_dns_ok():
    """本地假 DNS 应答线程:探活真走 build_resolver 发包收包返回 ok。"""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    stop = threading.Event()

    def responder():
        sock.settimeout(0.2)
        while not stop.is_set():
            try:
                data, addr = sock.recvfrom(4096)
            except socket.timeout:
                continue
            query = dns.message.from_wire(data)
            response = dns.message.make_response(query)
            response.answer.append(dns.rrset.from_text(
                ".", 300, "IN", "NS", "a.root-servers.net."))
            sock.sendto(response.to_wire(), addr)

    t = threading.Thread(target=responder, daemon=True)
    t.start()
    try:
        spec = ResolverSpec(kind="configured", host="127.0.0.1", port=port,
                            raw=f"127.0.0.1:{port}")
        ok, err = probe_resolver(spec, lifetime=2.0)
        assert ok is True and err is None
    finally:
        stop.set()
        t.join(2.0)
        sock.close()


# ── 5. /api/db-status 与 lifespan 集成 ────────────────────────


@pytest.fixture(autouse=True)
def _reset_dns_defaults():
    _dns_obs.reset_default()
    _dns_round.reset_default()
    yield
    _dns_obs.reset_default()
    _dns_round.reset_default()


@pytest.fixture(autouse=True)
def _no_cold_batch(monkeypatch):
    """本文件四条 TestClient 用例跑真 lifespan(_startup 冷分支会向进程级
    单例 UpdateManager 排 ~76 个缺数据源的真下载任务)。在飞任务会顶红
    后续文件的冷门判定(test_main_routes test_stix_reserved_ip_returns_400
    组合跑吃 503,取证定向批);cancel 收口在网络悬延时又可能超 60s。
    本文件不需要源数据:冷启批量构建直接排空(patch 的是公有方法名
    enqueue_batch,不进私名 patch 基线)。"""
    monkeypatch.setattr(main.manager, "enqueue_batch", lambda *a, **k: None)


# ── 1. 配置解析矩阵 ───────────────────────────────────────────


def test_parse_resolver_spec_off():
    # 特别钉住:空串是 off 不是 invalid(.env 写 IP_RADAR_RESOLVER= 的实况)
    for raw in (None, "", "   "):
        spec = parse_resolver_spec(raw)
        assert spec == ResolverSpec(kind="off", host=None, port=None, raw="")


def test_parse_resolver_spec_configured():
    cases = [
        ("unbound:5053", "unbound", 5053),
        ("unbound", "unbound", 53),
        ("127.0.0.1:5053", "127.0.0.1", 5053),
        ("127.0.0.1", "127.0.0.1", 53),
        ("[::1]:5053", "::1", 5053),
        ("[::1]", "::1", 53),
    ]
    for raw, host, port in cases:
        spec = parse_resolver_spec(raw)
        assert spec.kind == "configured", raw
        assert spec.host == host and spec.port == port
        assert spec.raw == raw.strip()


def test_parse_resolver_spec_invalid(caplog):
    for raw in ("::1", "unbound:0", "unbound:70000", "unbound:abc",
                "http://unbound:5053", "12345", "bad host:53",
                "unbound@5353", "a/b", "[zzz]:53"):
        spec = parse_resolver_spec(raw)
        assert spec.kind == "invalid", raw
        assert spec.host is None and spec.port is None
    # 非法 host 段(端口形态的纯数字串/非法标签)
    assert parse_resolver_spec("999.1.1.1:53").kind == "invalid"
    assert parse_resolver_spec("bad_.example:53").kind == "invalid"
    assert parse_resolver_spec(":53").kind == "invalid"


# ── 2. next_round_at 与配置容错 ───────────────────────────────


def test_parse_resolve_at():
    assert parse_resolve_at(None) == (7, 10)
    assert parse_resolve_at("") == (7, 10)
    assert parse_resolve_at("07:10") == (7, 10)
    assert parse_resolve_at("23:59") == (23, 59)
    assert parse_resolve_at("00:00") == (0, 0)


def test_parse_resolve_at_bad_falls_back(caplog):
    assert parse_resolve_at("99:99") == (7, 10)
    assert parse_resolve_at("7:10") == (7, 10)  # 必须两位
    assert parse_resolve_at("abc") == (7, 10)
    assert any("IP_RADAR_RESOLVE_AT" in r.message for r in caplog.records)


def test_compute_next_round_at():
    at = "07:10"
    assert compute_next_round_at(at, utc(2026, 12, 12, 7, 9, 59)) == \
        "2026-12-12T07:10:00Z"
    # 恰好到点 → 次日
    assert compute_next_round_at(at, utc(2026, 12, 12, 7, 10, 0)) == \
        "2026-12-13T07:10:00Z"
    # 深夜跨日
    assert compute_next_round_at(at, utc(2026, 12, 12, 23, 50, 0)) == \
        "2026-12-13T07:10:00Z"
    # 跨月跨年
    assert compute_next_round_at(at, utc(2026, 12, 31, 8, 0, 0)) == \
        "2027-01-01T07:10:00Z"
    assert compute_next_round_at(at, utc(2027, 1, 1, 0, 0, 0)) == \
        "2027-01-01T07:10:00Z"
    # 无时区按 UTC 解释
    assert compute_next_round_at(at, datetime(2026, 12, 12, 7, 9, 59)) == \
        "2026-12-12T07:10:00Z"
    # 非法 resolve_at 回落 07:10
    assert compute_next_round_at("99:99", utc(2026, 12, 12, 7, 9, 59)) == \
        "2026-12-12T07:10:00Z"


# ── 3. 唯一构造口:静态守卫 + 行为验证 ────────────────────────

_BACKEND = Path(__file__).resolve().parents[2]


def _iter_backend_py_files():
    yield from (_BACKEND / "ipdb").rglob("*.py")
    yield _BACKEND / "main.py"


def test_single_resolver_construction_site():
    """全仓 AST 守卫:Resolver( 只许出现在 _dns_round.build_resolver
    一处且必带 configure=False;碰系统默认解析器的三个 dnspython 捷径
    (默认解析器 getter / make_resolver_at / 模块级 resolve 函数)全仓
    禁用——它们会读系统 resolv.conf,违反纯本地与确定性。"""
    sites = []
    banned_names = {"get_default_resolver", "make_resolver_at"}
    for path in _iter_backend_py_files():
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                func = node.func
                name = getattr(func, "attr", None) or getattr(func, "id", None)
                if name == "Resolver":
                    ok = any(k.arg == "configure"
                             and isinstance(k.value, ast.Constant)
                             and k.value.value is False
                             for k in node.keywords)
                    sites.append((path, ok))
                if name in banned_names:
                    pytest.fail(f"banned default-resolver shortcut {name} "
                                f"in {path}")
                # 模块级 dns.resolver.resolve 函数(实例方法 .resolve( 不在列)
                if isinstance(func, ast.Attribute) and \
                        func.attr == "resolve" and \
                        isinstance(func.value, ast.Attribute) and \
                        func.value.attr == "resolver":
                    pytest.fail(f"module-level dns.resolver.resolve in {path}")
    assert len(sites) == 1, f"resolver construction sites: {sites}"
    path, has_configure_false = sites[0]
    assert path.name == "_dns_round.py"
    assert has_configure_false, "the single construction site must pass configure=False"


def test_build_resolver_with_ip_literal():
    res = build_resolver("127.0.0.1", 5053)
    assert isinstance(res, dns.resolver.Resolver)
    assert res.nameservers == ["127.0.0.1"]
    assert res.nameserver_ports == {"127.0.0.1": 5053}
    assert res.edns == 0
    assert res.payload == 1232
    assert res.lifetime == 5.0
    assert res.timeout == 2.0


def test_build_resolver_translates_hostname():
    """nameservers setter 拒绝主机名字符串:主机名必须先转 IP 再喂。"""
    seen = {}

    def fake_resolve(host, port):
        seen["host"] = host
        return "10.0.0.5"

    res = build_resolver("unbound", 5053, resolve_host_fn=fake_resolve)
    assert seen["host"] == "unbound"
    assert res.nameservers == ["10.0.0.5"]
    assert res.nameserver_ports == {"10.0.0.5": 5053}


def test_resolve_resolver_host_literals():
    assert _dns_round.resolve_resolver_host("127.0.0.1", 53) == "127.0.0.1"
    assert _dns_round.resolve_resolver_host("2001:DB8::1", 53) == "2001:db8::1"


# ── 4. 探活与退避重探线程(零外网)────────────────────────────


def test_probe_off_and_invalid_specs():
    ok, err = probe_resolver(ResolverSpec(kind="off", host=None, port=None))
    assert ok is False and err is not None
    ok, err = probe_resolver(ResolverSpec(kind="invalid", host=None, port=None,
                                          raw="zz"))
    assert ok is False and err is not None


def _spec():
    return ResolverSpec(kind="configured", host="127.0.0.1", port=5053,
                        raw="127.0.0.1:5053")


def test_backoff_thread_success_after_failures():
    calls = {"n": 0}

    def probe_fn(spec):
        calls["n"] += 1
        if calls["n"] <= 5:
            return False, f"timeout #{calls['n']}"
        return True, None

    delays = []

    def wait_fn(stop_event, delay):
        delays.append(delay)
        return stop_event.wait(0)  # 不真等,立即返回(未叫停)

    st = ResolverState(spec=_spec(), probe_fn=probe_fn, wait_fn=wait_fn,
                       now_fn=lambda: utc(2026, 12, 12, 8, 0, 0))
    assert st.start_background() is True
    st.join_for_test(5.0)
    assert calls["n"] == 6
    assert delays == [60.0, 120.0, 240.0, 480.0, 600.0]
    assert st.status == "ok"
    assert st.checked_at == "2026-12-12T08:00:00Z"
    # 成功即收线程:线程不再存活
    assert st._thread is None or not st._thread.is_alive()


def test_backoff_thread_unreachable_then_stop():
    def probe_fn(spec):
        return False, "no route"

    ev_started = threading.Event()
    release = threading.Event()

    def wait_fn(stop_event, delay):
        ev_started.set()
        return release.wait(5.0) or stop_event.is_set()

    st = ResolverState(spec=_spec(), probe_fn=probe_fn, wait_fn=wait_fn,
                       now_fn=lambda: utc(2026, 12, 12, 8, 0, 0))
    assert st.status == "unreachable"  # 探活前绝不冒充 ok
    assert st.checked_at is None
    assert st.start_background() is True
    assert ev_started.wait(5.0)
    assert st.status == "unreachable"
    assert st.checked_at == "2026-12-12T08:00:00Z"
    # 退避等待中途叫停:线程立刻退出
    st.stop()
    release.set()
    st.join_for_test(5.0)
    assert not st._thread.is_alive()


def test_start_background_refused_for_off_and_invalid(monkeypatch):
    monkeypatch.delenv("IP_RADAR_RESOLVER", raising=False)
    st = ResolverState.from_env({})
    assert st.status == "off"
    assert st.start_background() is False
    assert st.next_round_at() is None
    st2 = ResolverState(spec=ResolverSpec(kind="invalid", host=None,
                                          port=None, raw="zz"))
    assert st2.status == "invalid"
    assert st2.start_background() is False
    assert st2.next_round_at() is None
    before = {t.name for t in threading.enumerate()}
    assert "dns-probe" not in before


def test_next_round_at_configured(monkeypatch):
    st = ResolverState.from_env({"IP_RADAR_RESOLVER": "unbound:5053",
                                 "IP_RADAR_RESOLVE_AT": "07:10"},
                                now_fn=lambda: utc(2026, 12, 12, 7, 9, 59))
    assert st.next_round_at() == "2026-12-12T07:10:00Z"
    assert st.next_round_at(now_utc=utc(2026, 12, 12, 7, 10, 0)) == \
        "2026-12-13T07:10:00Z"


def test_status_snapshot_shape(tmp_path):
    st = ResolverState.from_env({})  # off
    idx = _dns_obs.DnsObsIndex(data_dir=tmp_path, window_days=30,
                               now_fn=lambda: utc(2026, 12, 12))
    snap = st.status_snapshot(idx)
    assert set(snap) == {"state", "checked_at", "next_round_at", "index",
                         "last_round"}
    assert snap["state"] == "off"
    assert snap["checked_at"] is None
    assert snap["next_round_at"] is None
    assert snap["index"] == {"state": "loading", "window_days": 30,
                             "names": 0, "entries": 0}
    assert snap["last_round"] is None


def test_module_default_roundtrip(monkeypatch):
    monkeypatch.delenv("IP_RADAR_RESOLVER", raising=False)
    try:
        st = _dns_round.start_background(env={})
        assert _dns_round.get_default_state() is st
        assert st.status == "off"
        st2 = _dns_round.start_background(env={})
        assert st2 is not st
        assert st2.status == "off"
        assert st2.start_background() is False  # off:模块级起线程也拒
    finally:
        _dns_round.reset_default()
    assert _dns_round.get_default_state() is not st2


# ── 回环端到端(只绑 127.0.0.1:0,不碰外网)────────────────────


def test_probe_loopback_silent_socket():
    """只收不回的回环 UDP:探活按 unreachable 落败。"""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    stop = threading.Event()

    def sink():
        sock.settimeout(0.2)
        while not stop.is_set():
            try:
                sock.recvfrom(4096)
            except socket.timeout:
                continue

    t = threading.Thread(target=sink, daemon=True)
    t.start()
    try:
        spec = ResolverSpec(kind="configured", host="127.0.0.1", port=port,
                            raw=f"127.0.0.1:{port}")
        ok, err = probe_resolver(spec, lifetime=0.2)
        assert ok is False and err is not None
    finally:
        stop.set()
        t.join(2.0)
        sock.close()


def test_probe_loopback_fake_dns_ok():
    """本地假 DNS 应答线程:探活真走 build_resolver 发包收包返回 ok。"""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    stop = threading.Event()

    def responder():
        sock.settimeout(0.2)
        while not stop.is_set():
            try:
                data, addr = sock.recvfrom(4096)
            except socket.timeout:
                continue
            query = dns.message.from_wire(data)
            response = dns.message.make_response(query)
            response.answer.append(dns.rrset.from_text(
                ".", 300, "IN", "NS", "a.root-servers.net."))
            sock.sendto(response.to_wire(), addr)

    t = threading.Thread(target=responder, daemon=True)
    t.start()
    try:
        spec = ResolverSpec(kind="configured", host="127.0.0.1", port=port,
                            raw=f"127.0.0.1:{port}")
        ok, err = probe_resolver(spec, lifetime=2.0)
        assert ok is True and err is None
    finally:
        stop.set()
        t.join(2.0)
        sock.close()


# ── 5. /api/db-status 与 lifespan 集成 ────────────────────────


@pytest.fixture(autouse=True)
def _reset_dns_defaults():
    _dns_obs.reset_default()
    _dns_round.reset_default()
    yield
    _dns_obs.reset_default()
    _dns_round.reset_default()


@pytest.fixture(autouse=True)
def _drain_singleton_manager():
    """本文件四条 TestClient 用例跑真 lifespan(_startup 冷分支会向进程级
    单例 UpdateManager 排 ~76 个缺数据源的真下载任务),不收口会在飞到
    后续文件,把 test_main_routes 冷门 coverage_building 顶成 True →
    test_stix_reserved_ip_returns_400 吃 503(取证:定向批组合跑复现)。
    收法与 test_main_routes._drain_singleton_manager 同款:逐任务
    cancel() + 轮询 snapshot() 到全部终态。"""
    yield
    import time
    from ipdb._tasks import TASK_STATES_IN_FLIGHT
    mgr = main.manager
    for t in mgr.snapshot()["tasks"]:
        if t["state"] in TASK_STATES_IN_FLIGHT:
            mgr.cancel(t["id"])
    deadline = time.monotonic() + 60
    while True:
        left = [t for t in mgr.snapshot()["tasks"]
                if t["state"] in TASK_STATES_IN_FLIGHT]
        if not left:
            return
        assert time.monotonic() < deadline, (
            f"单例 manager 在飞任务 60s 未收口: "
            f"{[(t['id'], t['source'], t['state']) for t in left]}")
        time.sleep(0.05)


def _wait_ready(timeout=10.0):
    idx = _dns_obs.get_default_index()
    for _ in range(int(timeout * 10)):
        if idx.stats()["state"] == "ready":
            return idx
        threading.Event().wait(0.1)
    return idx


def test_db_status_off_no_probe_thread(monkeypatch):
    monkeypatch.delenv("IP_RADAR_RESOLVER", raising=False)
    with TestClient(main.app) as client:
        resp = client.get("/api/db-status")
        assert resp.status_code == 200
        r = resp.json()["resolver"]
        assert r["state"] == "off"
        assert r["checked_at"] is None
        assert r["next_round_at"] is None
        idx = _wait_ready()
        assert idx.stats()["state"] == "ready"
        # 折盘就绪后再取一次快照
        r = client.get("/api/db-status").json()["resolver"]
        assert r["index"]["state"] == "ready"
        assert r["index"]["names"] == 0
        assert r["last_round"] is None
        assert "dns-probe" not in {t.name for t in threading.enumerate()}


def test_db_status_off_but_folds_existing_files(tmp_path, monkeypatch):
    monkeypatch.delenv("IP_RADAR_RESOLVER", raising=False)
    root = tmp_path / "dns-obs"
    root.mkdir()
    w = _dns_obs.RoundRowWriter(root, "20261211", "20261211-071000")
    w.write_row({"ts": "2026-12-11T07:15:00Z", "name": "folded.example",
                 "rtype": "A", "value": "9.9.9.9", "ttl": 60, "rcode": 0,
                 "resolver": "unbound"})
    w.commit()
    _dns_obs.append_round_record(root, _dns_obs.make_round_record(
        round_id="20261211-071000", started_at="2026-12-11T07:10:00Z",
        finished_at="2026-12-11T07:20:00Z", state="done", duration_s=600,
        names_total=1, names_reached=1, answered=1, rows=1))
    monkeypatch.setenv("IP_RADAR_DATA_DIR", str(tmp_path))
    with TestClient(main.app) as client:
        _wait_ready()
        body = client.get("/api/db-status").json()
        r = body["resolver"]
        assert r["state"] == "off"  # 没配解析器也照折旧文件
        assert r["index"]["names"] == 1
        assert r["last_round"]["round_id"] == "20261211-071000"
        assert r["last_round"]["rows"] == 1


def test_lookup_endpoint_untouched(tmp_path, monkeypatch):
    """D4 边界:GET /api/lookup?q= 的 resolver 占位一字不动。"""
    from ipdb import _registry
    from ipdb._sources._lmdb import rebuild_lmdb
    envs = []
    rebuild_lmdb([("8.8.8.0/24", {"country_code": "US", "_net": "8.8.8.0/24",
                                  "has_asn": False})],
                 tmp_path / "ipinfo_lite.csv.lmdb", lambda e, d: envs.append(e))
    envs[0].close()
    monkeypatch.setenv("IP_RADAR_DATA_DIR", str(tmp_path))
    monkeypatch.delenv("IP_RADAR_RESOLVER", raising=False)
    _registry.install_sources(_registry.discover_sources(tmp_path))
    _registry.load_db()
    # 冷启积分门摆场(test_lookup_key_endpoint._hermetic_gate 同款):
    # 无在飞任务即放行,不让后台下载任务影响 503 判定
    monkeypatch.setattr(main._cold_gate, "coverage_building", lambda: False)
    with TestClient(main.app, headers=SAME_ORIGIN) as client:
        body = client.get("/api/lookup", params={"q": "8.8.8.8"}).json()
    assert list(body) == ["key", "result", "related", "related_objects",
                          "resolver"]
    assert body["resolver"] == {"configured": False, "reachable": None}


def test_no_writes_to_repo_backend_data(tmp_path, monkeypatch):
    """测试全程不往真实仓库 backend/data 写任何文件。"""
    repo_data = _BACKEND / "data" / "dns-obs"
    monkeypatch.delenv("IP_RADAR_RESOLVER", raising=False)
    before = repo_data.exists()
    with TestClient(main.app):
        _wait_ready()
    assert repo_data.exists() == before
    if not before:
        assert not repo_data.exists()
