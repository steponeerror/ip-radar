"""查询在飞计数(queries_in_flight,#2221 T30,design-scale-1000 §7 第 3 条)。

钉三个面:两个查询入口(lookup_with_input / lookup_key_with_input)整段
计数、异常路径必减、模块级转发也经入口。保温轮(T31)读它让路。
"""

import threading

import pytest

import ipdb._registry as regmod
from ipdb._registry import Registry

DOMAIN_KEY = "evil.example"

EVIDENCE = {"classification_type": "c2-server", "verdict": "malicious",
            "reliability": 0.8, "confidence": 90}


class _IpSource:
    """IP 假源(health.loaded=True 过 db_loaded 守卫);query 里读计数。"""

    name = "fake_inflight"
    fields = ("is_malicious",)
    reliability = 0.5
    authoritative_for = []

    def __init__(self):
        self.seen = []
        self.barrier = None
        self.hold = None

    def query(self, ip):
        if self.barrier is not None:
            # 两边都到齐后再读计数:此刻两个入口都在 try/finally 里,谁
            # 都还没减一。读完再过 hold 栏:先读完的一方可能一路跑完
            # 出口减一,另一方就会读到减后的数。
            self.barrier.wait()
            self.seen.append(regmod.queries_in_flight())
            self.hold.wait()
        else:
            self.seen.append(regmod.queries_in_flight())
        return [dict(EVIDENCE)]

    def health(self):
        from ipdb._types import SourceHealth
        return SourceHealth(name=self.name, loaded=True, record_count=1,
                            last_updated=None, is_stale=False)


def test_rest_count_is_zero():
    assert regmod.queries_in_flight() == 0


def test_ip_entry_counts_while_running():
    src = _IpSource()
    registry = Registry(sources=[src])
    res, _, _ = registry.lookup_with_input("1.2.3.4")
    assert "c2-server" in res.classifications   # 查询本身没被计数改坏
    assert src.seen == [1]
    assert regmod.queries_in_flight() == 0


class _KeySrc:
    """键假源(照 test_keytable_wiring 的形状);query_key 里读计数。"""

    name = "fake_key"
    fields = ("marker",)
    reliability = 0.8
    has_keys = True
    key_types = ("domain",)

    def __init__(self):
        self.seen = []

    def query_key(self, key):
        self.seen.append(regmod.queries_in_flight())
        return [dict(EVIDENCE)]

    def health(self):
        from ipdb._types import SourceHealth
        return SourceHealth(name=self.name, loaded=True, record_count=1,
                            last_updated=None, is_stale=False)


def test_key_entry_counts_while_running():
    src = _KeySrc()
    registry = Registry(sources=[src])
    payload, _, _ = registry.lookup_key_with_input(
        DOMAIN_KEY, enforce_key_types=False)
    assert "c2-server" in payload["classifications"]
    assert src.seen == [1]
    assert regmod.queries_in_flight() == 0


def _raising_fuse(seen):
    def fuse(self, inp, asof=None):
        seen.append(regmod.queries_in_flight())
        raise RuntimeError("boom")
    return fuse


@pytest.mark.parametrize("kind", ["ip", "key"])
def test_exception_path_decrements(kind, monkeypatch):
    seen = []
    monkeypatch.setattr(Registry, "fuse", _raising_fuse(seen))
    if kind == "ip":
        registry = Registry(sources=[_IpSource()])
        call = lambda: registry.lookup_with_input("1.2.3.4")  # noqa: E731
    else:
        registry = Registry(sources=[_KeySrc()])
        call = lambda: registry.lookup_key_with_input(  # noqa: E731
            DOMAIN_KEY, enforce_key_types=False)
    with pytest.raises(RuntimeError, match="boom"):
        call()
    assert seen == [1]
    assert regmod.queries_in_flight() == 0


def test_two_threads_see_two():
    # 超时:哪个线程在到栏前抛错,另一条不至于永久等栏(回归时报红不挂死)。
    src = _IpSource()
    src.barrier = threading.Barrier(2, timeout=5)
    src.hold = threading.Barrier(2, timeout=5)
    registry = Registry(sources=[src])
    threads = [threading.Thread(target=registry.lookup, args=("1.2.3.4",))
               for _ in range(2)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(10)
        assert not t.is_alive()
    assert sorted(src.seen) == [2, 2]
    assert regmod.queries_in_flight() == 0


def test_reserved_early_exit_counts(monkeypatch):
    """早退(保留地址)也数:入口整段包裹,短路线读数 1、出口归零(评审 P2)。"""
    seen = []
    monkeypatch.setattr(
        regmod, "is_reserved_addr",
        lambda addr: seen.append(regmod.queries_in_flight()) or True)
    registry = Registry(sources=[_IpSource()])
    res, inp, groups = registry.lookup_with_input("1.2.3.4")
    assert inp is None            # 确实走的短路线
    assert seen == [1]
    assert regmod.queries_in_flight() == 0


def test_module_forwarder_counts():
    src = _KeySrc()
    regmod.install_sources([src])
    regmod.lookup_key_with_input(DOMAIN_KEY, enforce_key_types=False)
    assert src.seen == [1]
