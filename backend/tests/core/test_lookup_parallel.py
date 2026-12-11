"""#619 查询路径并行化契约门(任务书 brief-619.md §4)。

假 registry:monkeypatch ``ipdb._registry.lookup`` / ``enabled_sources``,
记录每次调用的 (ip, allowed_sources);结果由地址与允许源决定,证并行路径
的 allowed 贯穿与结果一致性。预取阶段恒先于正式查落地(_prefetch 等全部
预取 future 结束),调用日志因此可按序切两段:预取段 allowed_sources 非
None 的分组集,正式查段 allowed_sources == 入参 allowed(None 或全集)。
"""
import concurrent.futures
import logging
import sys
import threading
import time
from pathlib import Path

import pytest

from ipdb import _batch_pool as bp
import ipdb._disk_tier as dt
import ipdb._registry as reg

_NAMES = ("a", "b", "c", "d")


@pytest.fixture(autouse=True)
def _fresh_parallel_state(monkeypatch):
    """每用例独立:清 LRU/指纹缓存,重置共享线程池(让本用例的旋钮值定格
    max_workers),总开关缺省关(未设 = 顺序原路径)。约定同
    test_batch_dedup 的 autouse 清理。"""
    monkeypatch.delenv("IP_RADAR_DISK_CACHE_TIER", raising=False)
    monkeypatch.delenv("IPRADAR_LOOKUP_THREADS", raising=False)
    bp._THREADS_PARSED.clear()   # S4 告警缓存每用例独立,否则「只告警一次」跨用例串
    bp._cached_lookup.cache_clear()
    bp._fp_cache["entry"] = None

    def _reset_pool():
        old = bp.LOOKUP_EXECUTOR
        if old is not None:
            old.shutdown(wait=False)   # S2:先关旧池线程再置 None,不留百来个空闲线程
        bp.LOOKUP_EXECUTOR = None

    _reset_pool()
    yield
    bp._THREADS_PARSED.clear()
    bp._cached_lookup.cache_clear()
    bp._fp_cache["entry"] = None
    _reset_pool()


class _CallLog:
    """线程安全的调用日志:calls=[(ip, allowed_sources)],并跟踪同时在线数。"""

    def __init__(self):
        self.lock = threading.Lock()
        self.calls: list[tuple[str, frozenset | None]] = []
        self.cur = 0
        self.max_conc = 0

    def record(self, ip, allowed):
        with self.lock:
            self.calls.append((ip, allowed))

    def enter(self):
        with self.lock:
            self.cur += 1
            self.max_conc = max(self.max_conc, self.cur)

    def exit(self):
        with self.lock:
            self.cur -= 1

    def reset_counters(self):
        with self.lock:
            self.cur = 0
            self.max_conc = 0


def _mkfile(tmp_path: Path, name: str, size: int) -> Path:
    p = tmp_path / f"{name}.dat"
    p.write_bytes(b"\0" * size)
    return p


def _install_fake_registry(monkeypatch, log: _CallLog, *,
                           names=_NAMES, files=None, sleep_s: float = 0.0,
                           sleep_by_ip: dict[str, float] | None = None,
                           fail: dict | None = None) -> _CallLog:
    """装假源表(带 _data_files → 真实大小文件)与假 lookup:结果 = (ip,
    allowed) 决定的 dict;fail 里的地址按给定异常抛。"""

    class FakeSrc:
        def __init__(self, name):
            self.name = name

        def _data_files(self):
            return [files[self.name]]

    class Stub:
        def __init__(self, ip, allowed):
            self.ip = ip
            self.allowed = allowed

        def to_dict(self):
            return {"ip": self.ip,
                    "allowed": (sorted(self.allowed)
                                if self.allowed is not None else None)}

    def fake_lookup(ip, allowed_sources=None, *a, **k):
        log.record(ip, allowed_sources)
        log.enter()
        try:
            # 睡在 fail 判断之前(#626 M2):真线程用例要「sleep 完才抛错」,
            # 完成序/抛错序才和提交序分开(as_completed 变异因此红)。现有
            # fail 用例 sleep 恒 0,不受影响。
            s = sleep_by_ip.get(ip, sleep_s) if sleep_by_ip else sleep_s
            if s:
                time.sleep(s)
            if fail and ip in fail:
                raise fail[ip]
            return Stub(ip, allowed_sources)
        finally:
            log.exit()

    monkeypatch.setattr(reg, "enabled_sources",
                        lambda: [FakeSrc(n) for n in names])
    monkeypatch.setattr(reg, "lookup", fake_lookup)
    return log


def _mkfiles(tmp_path, sizes: dict):
    return {name: _mkfile(tmp_path, name, size) for name, size in sizes.items()}


def _run(monkeypatch, ips, allowed, threads):
    """总开关开 + 线程数旋钮,跑并行路径(对照 = threads 1)。"""
    monkeypatch.setenv("IP_RADAR_DISK_CACHE_TIER", "1")
    monkeypatch.setenv("IPRADAR_LOOKUP_THREADS", str(threads))
    return bp._dedup_lookup(list(ips), allowed)


# ── 测试 1:结果与顺序版逐项相同 ─────────────────────────────────────

@pytest.mark.parametrize("n", [1, 2, 5, 16, 17, 200])
def test_results_identical_to_sequential(monkeypatch, tmp_path, n):
    log = _install_fake_registry(monkeypatch, _CallLog(),
                                 files=_mkfiles(tmp_path, dict.fromkeys(_NAMES, 8)))
    ips = [f"10.0.0.{i}" for i in range(n)]
    ips = ips + ips[: n // 2]          # 带重复地址
    allowed = frozenset({"a", "b"})
    for target_allowed in (allowed, None):
        bp._cached_lookup.cache_clear()   # LRU 按 fp+allowed 键;两跑独立取样
        seq = _run(monkeypatch, ips, target_allowed, 1)
        bp._cached_lookup.cache_clear()
        par = _run(monkeypatch, ips, target_allowed, 16)
        assert par == seq                          # 内容完全相等
        assert len(par) == len(ips)                # 长度 == 输入长度
        assert [d["ip"] for d in par] == ips       # 顺序 = 输入序回填


# ── 测试 2:并发上限 ≤ T;T=1 时恰为 1 ──────────────────────────────

def test_concurrency_bounded_by_threads(monkeypatch, tmp_path):
    log = _install_fake_registry(monkeypatch, _CallLog(),
                                 files=_mkfiles(tmp_path, dict.fromkeys(_NAMES, 8)),
                                 sleep_s=0.05)
    ips = [f"10.1.0.{i}" for i in range(20)]       # n=20 ≥ T=4:无预取档
    monkeypatch.setenv("IP_RADAR_DISK_CACHE_TIER", "1")
    monkeypatch.setenv("IPRADAR_LOOKUP_THREADS", "4")
    bp._dedup_lookup(ips)
    assert 2 <= log.max_conc <= 4                  # 上限 ≤ T 且真并行(>1)
    log.reset_counters()
    bp._cached_lookup.cache_clear()                # 清 LRU:否则第二跑全命中假查不到
    monkeypatch.setenv("IPRADAR_LOOKUP_THREADS", "1")
    bp._dedup_lookup(ips)
    assert log.max_conc == 1                       # 顺序档:恒单并发


# ── 测试 3:预取不越 allowed 界 ─────────────────────────────────────

def test_prefetch_respects_allowed(monkeypatch, tmp_path):
    log = _install_fake_registry(monkeypatch, _CallLog(),
                                 files=_mkfiles(tmp_path, dict.fromkeys(_NAMES, 8)))
    monkeypatch.setenv("IP_RADAR_DISK_CACHE_TIER", "1")
    monkeypatch.setenv("IPRADAR_LOOKUP_THREADS", "16")
    allowed = frozenset({"a", "b"})
    out = bp._dedup_lookup(["10.2.0.1"], allowed)
    assert out == [{"ip": "10.2.0.1", "allowed": ["a", "b"]}]
    # 单 ip:预取组数 = 非空 bin 数,正式查恰 1 次(日志末条)
    prefetch_calls, official_calls = log.calls[:-1], log.calls[-1:]
    assert official_calls == [("10.2.0.1", allowed)]    # 正式查原样贯穿 allowed
    groups = [g for _, g in prefetch_calls]
    assert all(g is not None and g <= allowed for g in groups)  # 每组 ⊆ allowed
    assert frozenset().union(*groups) == allowed        # 并起来 = enabled ∩ allowed
    flat = [s for g in groups for s in g]
    assert len(flat) == len(set(flat))                  # 每个源只在 一个组里


# ── 测试 4:分箱均衡(差 ≤ 最大件)───────────────────────────────────

def test_prefetch_bins_balanced(monkeypatch, tmp_path):
    sizes = {"big": 100, "s1": 1, "s2": 1, "s3": 1}
    log = _install_fake_registry(monkeypatch, _CallLog(), names=tuple(sizes),
                                 files=_mkfiles(tmp_path, sizes))
    monkeypatch.setenv("IP_RADAR_DISK_CACHE_TIER", "1")
    monkeypatch.setenv("IPRADAR_LOOKUP_THREADS", "16")
    ips = [f"10.3.0.{i}" for i in range(8)]        # n=8, T=16 → g=2
    bp._dedup_lookup(ips)
    groups = {frozenset(g) for _, g in log.calls if g is not None}
    assert len(groups) == 2                        # 恰两个非空箱
    totals = sorted(sum(sizes[s] for s in grp) for grp in groups)
    assert totals[0] == 2 and totals[1] == 101     # 100 的大件单独带一件小的
    assert totals[1] - totals[0] <= max(sizes.values())   # 差 ≤ 最大件


# ── 测试 5:异常与顺序版一致 ────────────────────────────────────────

def test_exception_matches_sequential(monkeypatch, tmp_path):
    _install_fake_registry(monkeypatch, _CallLog(),
                           files=_mkfiles(tmp_path, dict.fromkeys(_NAMES, 8)),
                           fail={"9.9.9.9": ValueError("boom")})
    ips = ["8.8.8.8", "9.9.9.9", "7.7.7.7"]
    for threads in (16, 1):
        bp._cached_lookup.cache_clear()
        monkeypatch.setenv("IP_RADAR_DISK_CACHE_TIER", "1")
        monkeypatch.setenv("IPRADAR_LOOKUP_THREADS", str(threads))
        with pytest.raises(ValueError, match="^boom$"):
            bp._dedup_lookup(ips)


def test_first_in_order_error_wins(monkeypatch, tmp_path):
    _install_fake_registry(monkeypatch, _CallLog(),
                           files=_mkfiles(tmp_path, dict.fromkeys(_NAMES, 8)),
                           fail={"9.9.9.9": ValueError("first"),
                                 "8.8.8.8": ValueError("second")})
    ips = ["9.9.9.9", "8.8.8.8"]                   # 两个都抛错:输入序靠前的赢
    for threads in (16, 1):
        bp._cached_lookup.cache_clear()
        monkeypatch.setenv("IP_RADAR_DISK_CACHE_TIER", "1")
        monkeypatch.setenv("IPRADAR_LOOKUP_THREADS", str(threads))
        with pytest.raises(ValueError, match="^first$"):
            bp._dedup_lookup(ips)


# ── 测试 6:旋钮 ── 总开关未设 = 原路径(不建池不预取)───────────

def test_enabled_semantics(monkeypatch):
    monkeypatch.delenv("IP_RADAR_DISK_CACHE_TIER", raising=False)
    assert dt.enabled({}) is False                    # 未设 = 关
    assert dt.enabled({"IP_RADAR_DISK_CACHE_TIER": "0"}) is False
    assert dt.enabled({"IP_RADAR_DISK_CACHE_TIER": "true"}) is False
    assert dt.enabled({"IP_RADAR_DISK_CACHE_TIER": "1"}) is True   # 恰好 "1" 才开


def test_switch_off_uses_original_path(monkeypatch):
    """总开关未设:_dedup_lookup 走原路径——线程池创建函数和预取函数
    一次都不被调(普通机零新增成本,#619 §3.1)。"""
    creations = {"n": 0}
    orig = bp.lookup_executor

    def counting(max_workers):
        creations["n"] += 1
        return orig(max_workers)

    monkeypatch.setattr(bp, "lookup_executor", counting)
    prefetches = {"n": 0}

    def counting_prefetch(ips, allowed, threads):
        prefetches["n"] += 1

    monkeypatch.setattr(bp, "_prefetch", counting_prefetch)
    # 未设开关(autouse 已 delenv)——真 registry 未装库时 lookup 会炸,
    # 桩一个安静结果:
    class Stub:
        def __init__(self, ip):
            self.ip = ip

        def to_dict(self):
            return {"ip": self.ip}

    monkeypatch.setattr(reg, "lookup", lambda ip, allowed_sources=None: Stub(ip))
    assert dt.enabled({}) is False
    out = bp._dedup_lookup(["10.4.0.1", "10.4.0.2"])
    assert [d["ip"] for d in out] == ["10.4.0.1", "10.4.0.2"]
    assert creations["n"] == 0                     # 不建线程池
    assert prefetches["n"] == 0                    # 不预取


def test_switch_literal_matches_disk_tier():
    """M1(#619 评审):开关字面量在 _batch_pool 复写为模块常量(开关未设时
    不 import _disk_tier),两处必须同值。"""
    assert bp._DISK_TIER_SWITCH == dt.SWITCH_ENV


def test_switch_off_does_not_import_disk_tier(monkeypatch):
    """开关未设:_dedup_lookup 不 import ipdb._disk_tier、不调 enabled
    (M1 变异行:把 import 挪回无条件 → sys.modules 断言红)。"""
    calls = {"n": 0}

    def counting_enabled(env):
        calls["n"] += 1
        return False

    monkeypatch.setattr(dt, "enabled", counting_enabled)
    monkeypatch.delitem(sys.modules, "ipdb._disk_tier", raising=False)

    class Stub:
        def __init__(self, ip):
            self.ip = ip

        def to_dict(self):
            return {"ip": self.ip}

    monkeypatch.setattr(reg, "lookup", lambda ip, allowed_sources=None: Stub(ip))
    out = bp._dedup_lookup(["10.4.0.3"])
    assert [d["ip"] for d in out] == ["10.4.0.3"]
    assert calls["n"] == 0                          # 开关未设不调 enabled
    assert "ipdb._disk_tier" not in sys.modules     # 也不重新导入该模块


def test_switch_on_empty_batch_returns_empty(monkeypatch):
    """开关开 + 空批:S3 边界——`threads > 1 and unique` 恒假,返回 []。"""
    monkeypatch.setenv("IP_RADAR_DISK_CACHE_TIER", "1")
    monkeypatch.setenv("IPRADAR_LOOKUP_THREADS", "16")
    assert bp._dedup_lookup([]) == []


def test_no_prefetch_when_n_equals_T(monkeypatch, tmp_path):
    """S3 边界:n 恰等于 T=16 时 `len(unique) < threads` 为假,不预取
    (钉住 `<`;若改成 `<=` 本测试红——预取退化为整份重复查询)。"""
    _install_fake_registry(monkeypatch, _CallLog(),
                           files=_mkfiles(tmp_path, dict.fromkeys(_NAMES, 8)))
    prefetches = {"n": 0}

    def counting_prefetch(ips, allowed, threads):
        prefetches["n"] += 1

    monkeypatch.setattr(bp, "_prefetch", counting_prefetch)
    monkeypatch.setenv("IP_RADAR_DISK_CACHE_TIER", "1")
    monkeypatch.setenv("IPRADAR_LOOKUP_THREADS", "16")
    ips = [f"10.9.0.{i}" for i in range(16)]   # n = T
    out = bp._dedup_lookup(ips)
    assert [d["ip"] for d in out] == ips
    assert prefetches["n"] == 0


def test_source_size_fallbacks(tmp_path):
    """S3:_source_size 三条回落——无 _data_files 钩子退回单 _path;
    _data_files 抛错算 0;单个文件 stat 失败跳过(其余照算)。"""
    f = _mkfile(tmp_path, "only", 11)

    class PathOnly:
        def __init__(self, p):
            self._path = p

    assert bp._source_size(PathOnly(f)) == 11

    class Boom:
        def _data_files(self):
            raise OSError("boom")

    assert bp._source_size(Boom()) == 0

    class HalfBroken:
        def _data_files(self):
            return [f, tmp_path / "missing.dat"]

    assert bp._source_size(HalfBroken()) == 11


def test_default_threads_is_16(monkeypatch):
    monkeypatch.setenv("IP_RADAR_DISK_CACHE_TIER", "1")
    monkeypatch.delenv("IPRADAR_LOOKUP_THREADS", raising=False)
    assert bp._lookup_threads() == bp.LOOKUP_THREADS_DEFAULT == 16


def test_threads_one_avoids_pool(monkeypatch, tmp_path):
    _install_fake_registry(monkeypatch, _CallLog(),
                           files=_mkfiles(tmp_path, dict.fromkeys(_NAMES, 8)))
    creations = {"n": 0}
    orig = bp.lookup_executor

    def counting(max_workers):
        creations["n"] += 1
        return orig(max_workers)

    monkeypatch.setattr(bp, "lookup_executor", counting)
    monkeypatch.setenv("IP_RADAR_DISK_CACHE_TIER", "1")
    monkeypatch.setenv("IPRADAR_LOOKUP_THREADS", "1")
    bp._dedup_lookup(["10.4.0.1"])
    assert creations["n"] == 0                     # 顺序档不创建线程池


def test_bad_value_falls_back_with_warning(monkeypatch, caplog):
    monkeypatch.setenv("IPRADAR_LOOKUP_THREADS", "abc")
    with caplog.at_level(logging.WARNING, logger="ipdb._batch_pool"):
        assert bp._lookup_threads() == 16
    assert "IPRADAR_LOOKUP_THREADS" in caplog.text
    caplog.clear()
    monkeypatch.setenv("IPRADAR_LOOKUP_THREADS", "0")   # ≤0 同口径
    with caplog.at_level(logging.WARNING, logger="ipdb._batch_pool"):
        assert bp._lookup_threads() == 16
    assert "IPRADAR_LOOKUP_THREADS" in caplog.text


def test_bad_value_warns_once_per_process(monkeypatch, caplog):
    """S4:写错值每个进程只告警一次(解析结果按原值缓存)——50 万地址批
    = 2500 chunk,不缓存会打 2500 条同样的 warning。"""
    monkeypatch.setenv("IPRADAR_LOOKUP_THREADS", "nonsense")
    with caplog.at_level(logging.WARNING, logger="ipdb._batch_pool"):
        assert bp._lookup_threads() == 16
        assert bp._lookup_threads() == 16
        assert bp._lookup_threads() == 16
    assert caplog.text.count("IPRADAR_LOOKUP_THREADS") == 1


def test_runtime_error_falls_back_to_sequential(monkeypatch, tmp_path, caplog):
    """S5:起不了线程(ThreadPoolExecutor 抛 RuntimeError)退回顺序,
    结果仍正确 + 打一条 warning。"""
    _install_fake_registry(monkeypatch, _CallLog(),
                           files=_mkfiles(tmp_path, dict.fromkeys(_NAMES, 8)))
    monkeypatch.setenv("IP_RADAR_DISK_CACHE_TIER", "1")
    monkeypatch.setenv("IPRADAR_LOOKUP_THREADS", "16")

    def no_threads(max_workers):
        raise RuntimeError("can't start new thread")

    monkeypatch.setattr(bp, "lookup_executor", no_threads)
    ips = ["10.8.0.1", "10.8.0.2", "10.8.0.1"]   # 带重复:退回后去重/回填不变
    with caplog.at_level(logging.WARNING, logger="ipdb._batch_pool"):
        out = bp._dedup_lookup(ips)
    assert [d["ip"] for d in out] == ips
    assert "sequential fallback" in caplog.text


# ── 池 worker 路径同样并行(#619 §2:两条都要并行)────────────────────

def test_pool_worker_path_parallel(monkeypatch, tmp_path):
    log = _install_fake_registry(monkeypatch, _CallLog(),
                                 files=_mkfiles(tmp_path, dict.fromkeys(_NAMES, 8)),
                                 sleep_s=0.05)
    monkeypatch.setattr(bp, "_IN_POOL_WORKER", True)
    # 密封真库依赖:固定指纹 + 预先对齐同值(test_batch_dedup 池 worker 用例同款)
    monkeypatch.setattr(bp, "_epoch_fingerprint", lambda: ("t",))
    monkeypatch.setattr(bp, "_POOL_EPOCH_FP", ("t",))
    monkeypatch.setenv("IP_RADAR_DISK_CACHE_TIER", "1")
    monkeypatch.setenv("IPRADAR_LOOKUP_THREADS", "4")
    ips = [f"10.5.0.{i}" for i in range(20)]
    out = bp._dedup_lookup(ips)
    assert [d["ip"] for d in out] == ips
    assert 2 <= log.max_conc <= 4                  # worker 路径真并行


# ── #624 自适应并行:遇到慢的才把余下的交给线程池 ──────────────

class _FakePool:
    """假线程池:记下每个 submit 的任务,同步执行(fn 立即跑,异常装进
    Future)——并发序确定,测试得以断言任务数与调用顺序。"""

    def __init__(self):
        self.submitted: list[str] = []

    def submit(self, fn, ip):
        self.submitted.append(ip)
        f = concurrent.futures.Future()
        try:
            f.set_result(fn(ip))
        except Exception as e:            # noqa: BLE001 - 原样转交 result()
            f.set_exception(e)
        return f


def _install_fake_pool(monkeypatch) -> _FakePool:
    """替换 lookup_executor 为「一调就记一笔」的假函数(不建真线程)。"""
    pool = _FakePool()
    monkeypatch.setattr(bp, "lookup_executor", lambda max_workers: pool)
    return pool


def _install_adaptive_registry(monkeypatch, log, *, n_slow_at: int | None = None,
                               sleep_s: float = 0.05, fail: dict | None = None):
    """假 registry:第 n_slow_at 次(1 起)调用 sleep,其余立即返回;
    fail 里的地址抛给定异常。"""
    counter = {"n": 0}
    lock = threading.Lock()

    class Stub:
        def __init__(self, ip):
            self.ip = ip

        def to_dict(self):
            return {"ip": self.ip}

    def fake_lookup(ip, allowed_sources=None, *a, **k):
        with lock:
            counter["n"] += 1
            nth = counter["n"]
        log.record(ip, allowed_sources)
        if fail and ip in fail:
            raise fail[ip]
        if n_slow_at is not None and nth == n_slow_at:
            time.sleep(sleep_s)
        return Stub(ip)

    monkeypatch.setattr(reg, "enabled_sources", lambda: [])
    monkeypatch.setattr(reg, "lookup", fake_lookup)
    return log


def test_adaptive_all_fast_never_touches_pool(monkeypatch, tmp_path):
    """#624 用例 1:整批都快(数据全在内存)→ 不碰线程池,结果按输入序。

    #1091:「快 / 慢」原本按真实墙钟与 `PARALLEL_AFTER_S`(0.010 s,
    `backend/ipdb/_batch_pool.py:218`)比较来判;CI 负载下单次假查的墙钟
    (含本线程被抢占的时间)也能超阈值,例如 PR #1088 的 backend job 上
    后 15 个地址被误交线程池(偶红)。这里把公开阈值常量显式设到「永不
    判慢」一档:判据时间差是有限值,不可能 ≥ inf,于是「全快」这个输入
    由测试给定,不依赖真实墙钟;断言不放宽。"""
    monkeypatch.setattr(bp, "PARALLEL_AFTER_S", float("inf"))
    log = _install_adaptive_registry(monkeypatch, _CallLog())
    pool = _install_fake_pool(monkeypatch)
    monkeypatch.setenv("IP_RADAR_DISK_CACHE_TIER", "1")
    monkeypatch.setenv("IPRADAR_LOOKUP_THREADS", "16")
    ips = [f"10.20.0.{i}" for i in range(300)]   # n=300 ≥ T=16:走自适应档
    out = bp._dedup_lookup(ips)
    assert [d["ip"] for d in out] == ips         # 结果按输入序
    assert pool.submitted == []                  # 假线程池没被调过
    assert [ip for ip, _ in log.calls] == ips    # 每地址恰查一次


def test_adaptive_first_slow_rest_go_parallel(monkeypatch):
    """#624 用例 2:第一个慢 → 余下 n−1 个进池;结果与顺序版逐字节相同。"""
    log = _install_adaptive_registry(monkeypatch, _CallLog(), n_slow_at=1)
    pool = _install_fake_pool(monkeypatch)
    ips = [f"10.21.0.{i}" for i in range(50)]
    monkeypatch.setenv("IP_RADAR_DISK_CACHE_TIER", "1")
    monkeypatch.setenv("IPRADAR_LOOKUP_THREADS", "16")
    out = bp._dedup_lookup(ips)
    assert len(pool.submitted) == len(ips) - 1   # 任务数 = 地址数 − 1
    assert pool.submitted == ips[1:]             # 余下的一次性按输入序进池
    bp._cached_lookup.cache_clear()
    monkeypatch.setenv("IPRADAR_LOOKUP_THREADS", "1")   # 顺序对照
    seq = bp._dedup_lookup(ips)
    assert out == seq


def test_adaptive_third_slow_first_two_sequential(monkeypatch):
    """#624 用例 3:第三个才慢 → 前两个顺序、余下进池(确认是「遇到第一
    个慢的为止」,不是只看第一个)。"""
    log = _install_adaptive_registry(monkeypatch, _CallLog(), n_slow_at=3)
    pool = _install_fake_pool(monkeypatch)
    ips = [f"10.22.0.{i}" for i in range(20)]
    monkeypatch.setenv("IP_RADAR_DISK_CACHE_TIER", "1")
    monkeypatch.setenv("IPRADAR_LOOKUP_THREADS", "16")
    out = bp._dedup_lookup(ips)
    assert pool.submitted == ips[3:]             # 任务数 = 20 − 3
    assert [d["ip"] for d in out] == ips
    assert [ip for ip, _ in log.calls][:3] == ips[:3]   # 顺序段按输入序


def test_adaptive_each_ip_queried_exactly_once(monkeypatch):
    """#624 用例 4:顺序段按输入序;并行段每个地址只查一次(无重复)。"""
    log = _install_adaptive_registry(monkeypatch, _CallLog(), n_slow_at=5)
    _install_fake_pool(monkeypatch)
    ips = [f"10.23.0.{i}" for i in range(30)]
    monkeypatch.setenv("IP_RADAR_DISK_CACHE_TIER", "1")
    monkeypatch.setenv("IPRADAR_LOOKUP_THREADS", "16")
    bp._dedup_lookup(ips)
    assert [ip for ip, _ in log.calls] == ips    # 全程按输入序,恰一次
    ips_seen = [ip for ip, _ in log.calls]
    assert len(ips_seen) == len(set(ips_seen)) == len(ips)


def test_adaptive_parallel_segment_first_error_wins(monkeypatch):
    """#624 用例 5:并行段两个地址都抛错,外抛的是输入序靠前那个
    (与顺序版一致)。"""
    fail = {"10.24.0.3": ValueError("early"),
            "10.24.0.7": ValueError("late")}
    _install_adaptive_registry(monkeypatch, _CallLog(), n_slow_at=1, fail=fail)
    _install_fake_pool(monkeypatch)
    ips = [f"10.24.0.{i}" for i in range(10)]
    monkeypatch.setenv("IP_RADAR_DISK_CACHE_TIER", "1")
    monkeypatch.setenv("IPRADAR_LOOKUP_THREADS", "16")
    with pytest.raises(ValueError, match="^early$"):
        bp._dedup_lookup(ips)


def test_adaptive_runtime_error_in_parallel_segment_falls_back(monkeypatch):
    """#624:自适应档并行段起不了线程(RuntimeError)→ 余下退回顺序,
    结果仍正确(S5 口径延伸到新路径)。"""
    _install_adaptive_registry(monkeypatch, _CallLog(), n_slow_at=1)
    monkeypatch.setenv("IP_RADAR_DISK_CACHE_TIER", "1")
    monkeypatch.setenv("IPRADAR_LOOKUP_THREADS", "16")

    def no_threads(max_workers):
        raise RuntimeError("can't start new thread")

    monkeypatch.setattr(bp, "lookup_executor", no_threads)
    ips = [f"10.25.0.{i}" for i in range(10)]
    out = bp._dedup_lookup(ips)
    assert [d["ip"] for d in out] == ips


# ── #626 评审返工:真线程用例 + submit 中途失败 cancel(N7)──────────────

def test_adaptive_parallel_segment_real_threads_order_allowed_dups(monkeypatch, tmp_path):
    """#626 M2:真线程池(不装 _FakePool)走 #624 并行段——①输出与线程数
    =1 的顺序版逐项相同;②每地址恰查一次、正式查 allowed == 入参(None 与
    非 None 各一遍);③按输入序展开(含重复地址位置)。sleep 表让后面的
    地址先完成(完成序 ≠ 提交序):`f.result() for f in futs` 改成
    as_completed(futs) 时本用例红(变异行)。"""
    sleep_by_ip = {"10.30.0.0": 0.05, "10.30.0.1": 0.04,
                   "10.30.0.2": 0.03, "10.30.0.3": 0.02}
    log = _install_fake_registry(monkeypatch, _CallLog(),
                                 files=_mkfiles(tmp_path, dict.fromkeys(_NAMES, 8)),
                                 sleep_by_ip=sleep_by_ip)
    ips = [f"10.30.0.{i}" for i in range(40)]
    ips = ips + ips[: len(ips) // 2]           # 带重复地址(写法同 test_results_identical)
    allowed = frozenset({"a", "b"})
    for target_allowed in (allowed, None):
        bp._cached_lookup.cache_clear()   # LRU 按 fp+allowed 键;两跑独立取样
        seq = _run(monkeypatch, ips, target_allowed, 1)
        bp._cached_lookup.cache_clear()
        log.calls.clear()
        par = _run(monkeypatch, ips, target_allowed, 16)
        assert par == seq                          # ① 内容完全相等(含 allowed 字段)
        assert len(par) == len(ips)                # 长度 == 输入长度
        assert [d["ip"] for d in par] == ips       # ③ 按输入序展开(含重复位置)
        assert [d["allowed"] for d in par] == [d["allowed"] for d in seq]
        # ② 每唯一地址恰查一次(去重在分支前,重复不重查);allowed 全程 == 入参
        assert sorted(ip for ip, _ in log.calls) == sorted(set(ips))
        assert all(a == target_allowed for _, a in log.calls)


def test_adaptive_parallel_segment_real_threads_first_in_input_error_wins(monkeypatch, tmp_path):
    """#626 M2:真线程池走并行段,输入序靠前的错赢。假 registry 睡在
    fail 判断之前:10.31.0.9(t≈0.01)先于 10.31.0.5(t≈0.04)完成——
    按输入序 result() 必须外抛 early;改 as_completed 时本用例红(变异
    行:late 先完成会先被取)。"""
    _install_fake_registry(
        monkeypatch, _CallLog(),
        files=_mkfiles(tmp_path, dict.fromkeys(_NAMES, 8)),
        sleep_by_ip={"10.31.0.0": 0.05, "10.31.0.5": 0.04, "10.31.0.9": 0.01},
        fail={"10.31.0.5": ValueError("early"),
              "10.31.0.9": ValueError("late")})
    ips = [f"10.31.0.{i}" for i in range(12)]
    monkeypatch.setenv("IP_RADAR_DISK_CACHE_TIER", "1")
    monkeypatch.setenv("IPRADAR_LOOKUP_THREADS", "16")
    with pytest.raises(ValueError, match="^early$"):
        bp._dedup_lookup(ips)


class _CancelRecordingFuture:
    """#626 N7 用的假 future:只记 cancel() 是否被调;exception() 供
    _prefetch 的吞异常循环(本组用例的 n/T 配比让 prefetch 不建池,
    这里只是兜着)。"""

    def __init__(self):
        self.cancel_called = False

    def cancel(self):
        self.cancel_called = True
        return True

    def exception(self):
        return None


def _install_submit_fail_pool(monkeypatch, fail_at: int):
    """#626 N7 假线程池:第 fail_at 次(0 起)submit 抛 RuntimeError,
    之前的 submit 返回记 cancel 的假 future 并同步执行 fn(失败路径走顺序
    重查,结果不重要)。返回 futures 列表(实时可见,供断言)。"""
    futures: list[_CancelRecordingFuture] = []

    class _FailPool:
        def submit(self, fn, *a, **k):
            if len(futures) == fail_at:
                raise RuntimeError("can't start new thread")
            f = _CancelRecordingFuture()
            futures.append(f)
            try:
                fn(*a, **k)
            except Exception:    # noqa: BLE001 - 同步执行吞错,本用例不依赖结果
                pass
            return f

    monkeypatch.setattr(bp, "lookup_executor", lambda max_workers: _FailPool())
    return futures


def test_adaptive_submit_runtime_error_cancels_enqueued(monkeypatch, tmp_path):
    """#626 N7:自适应并行段 submit 中途抛 RuntimeError → 已入队的 future
    逐个被 cancel() 再退回顺序,结果仍正确。(变异:去掉 _run_in_pool 的
    cancel() 循环 → 本用例红。)"""
    _install_fake_registry(monkeypatch, _CallLog(),
                           files=_mkfiles(tmp_path, dict.fromkeys(_NAMES, 8)),
                           sleep_by_ip={"10.32.0.0": 0.05})   # 触发进池
    futures = _install_submit_fail_pool(monkeypatch, fail_at=2)
    monkeypatch.setenv("IP_RADAR_DISK_CACHE_TIER", "1")
    monkeypatch.setenv("IPRADAR_LOOKUP_THREADS", "16")
    ips = [f"10.32.0.{i}" for i in range(10)]
    out = bp._dedup_lookup(ips)
    assert [d["ip"] for d in out] == ips          # 退回顺序,结果正确
    assert len(futures) == 2                      # 第 3 次 submit 才抛
    assert all(f.cancel_called for f in futures)  # 已入队的都被要求取消


def test_small_batch_submit_runtime_error_cancels_enqueued(monkeypatch, tmp_path):
    """#626 N7:小批路径(n < T,#619)同款——submit 中途抛 RuntimeError
    → 已入队的被逐个 cancel() 再退回顺序,结果仍正确。n=10、T=16 →
    g=1,_prefetch 不建池(submit 计数只来自正式查)。"""
    _install_fake_registry(monkeypatch, _CallLog(),
                           files=_mkfiles(tmp_path, dict.fromkeys(_NAMES, 8)))
    futures = _install_submit_fail_pool(monkeypatch, fail_at=3)
    monkeypatch.setenv("IP_RADAR_DISK_CACHE_TIER", "1")
    monkeypatch.setenv("IPRADAR_LOOKUP_THREADS", "16")
    ips = [f"10.33.0.{i}" for i in range(10)]     # n=10 < T=16,g=1 → 不预取
    out = bp._dedup_lookup(ips)
    assert [d["ip"] for d in out] == ips
    assert len(futures) == 3                      # 第 4 次 submit 才抛
    assert all(f.cancel_called for f in futures)  # 已入队的都被要求取消


def test_adaptive_threshold_constant_pinned():
    """#624:阈值常量钉住(出处见 _batch_pool.PARALLEL_AFTER_S 注释,
    2026-11-29 新机实测);改动必须是有意的重测。#626 S4:两份手册写的
    「10 ms / 10 毫秒」一并钉住——改常量不同步手册,这里红。"""
    assert bp.PARALLEL_AFTER_S == 0.010
    manual_root = Path(__file__).parents[3]       # backend/tests/core → 仓根
    # 按内容找「机械盘部署」那一段,不钉行号(#966:手册目录加一行就把这段挤走,
    # 行号钉法红在无关改动上)。
    en = _manual_paragraph(manual_root / "doc/MANUAL.md", "Spinning-disk deployments")
    zh = _manual_paragraph(manual_root / "doc/MANUAL.zh-CN.md", "机械盘部署")
    assert "10 ms or more" in en
    assert "10 毫秒以上" in zh


def _manual_paragraph(path, marker):
    """返回手册里第一行含 marker 的整行;找不到时返回空串,让断言报出来。"""
    for line in path.read_text(encoding="utf-8").splitlines():
        if marker in line:
            return line
    return ""


# ── 测试 7:量盘命令(python -m ipdb._disk_tier)──────────────────────

# ── 测试 7:量盘命令(python -m ipdb._disk_tier;#623 第二版:多文件采样 + 三档结论)──────

def _run_probe(monkeypatch, tmp_path, capsys, visits_ms, *, fail=None,
               json_mode=False, sizes=(256 * 1024,), cold_offsets=None,
               cold_per_file=None, hot_ms=None, argv=None):
    """造临时库文件 + 假「读一块」,跑 main(),返回 (退出码, stdout)。
    visits_ms:每个「冷」位置第 n 次访问的耗时(毫秒,末次外推);
    cold_offsets:全部文件合计只有最先被读到的 k 个位置走 visits_ms
    (造「部分冷」),缺省 = 全部位置都算冷;cold_per_file:#623 返工,
    逐文件限冷块数(多文件场景,每个文件最先读到的 k 个位置算冷);
    其余位置每次读耗时 hot_ms(缺省同 visits_ms[0])。
    sizes:逐个文件的大小(多文件场景传多个)。"""
    paths = []
    for i, size in enumerate(sizes):
        p = tmp_path / f"db{i}.mdb"
        p.write_bytes(b"\0" * size)              # ≥32 个不重复 4K 块(采样按 4K 块为单位,S9-②)
        paths.append(p)
    monkeypatch.setattr(dt, "_v4_db_files", lambda *a, **k: list(paths))
    seen: dict[tuple[str, int], int] = {}
    cold: set[tuple[str, int]] = set()
    per_file_counts: dict[str, int] = {}
    caps = ({p.name: k for p, k in zip(paths, cold_per_file)}
            if cold_per_file is not None else None)
    n_cold = sum(sizes) // 4096 if cold_offsets is None else cold_offsets
    hot = visits_ms[0] if hot_ms is None else hot_ms

    def fake_read(path, offset, buf):
        if fail is not None:
            raise fail
        key = (path.name, offset)
        n = seen.get(key, 0)
        seen[key] = n + 1
        if caps is not None:
            allowed = per_file_counts.get(path.name, 0) < caps[path.name]
        else:
            allowed = len(cold) < n_cold
        if n == 0 and allowed:
            per_file_counts[path.name] = per_file_counts.get(path.name, 0) + 1
            cold.add(key)
        if key in cold:
            return visits_ms[min(n, len(visits_ms) - 1)] / 1000.0
        return hot / 1000.0

    monkeypatch.setattr(dt, "_read_block", fake_read)
    rc = dt.main(argv if argv is not None else (["--json"] if json_mode else []))
    return rc, capsys.readouterr().out


def test_probe_disk_cache_tier_detected(monkeypatch, tmp_path, capsys):
    """第一次慢、再读快 → 建议开,退出码 0。"""
    rc, out = _run_probe(monkeypatch, tmp_path, capsys,
                         visits_ms=[40.0, 0.3])    # 首读 40ms,再读 0.3ms
    assert rc == 0
    assert dt.RECOMMEND_ON in out


def test_probe_multi_file_pooled_verdict(monkeypatch, tmp_path, capsys):
    """#623 多文件:每个文件最先读到的 2 个位置算冷(返工从 [32, 0] 改
    (2, 2):单文件只有 2 个冷块 < COLD_MIN,只看第一个文件或改成逐文件
    判定都会答「判断不了」,只有把所有文件的读数合在一起才够 4 个 → 「开」)。"""
    rc, out = _run_probe(monkeypatch, tmp_path, capsys,
                         visits_ms=[40.0, 0.3], json_mode=True,
                         sizes=(512 * 1024, 256 * 1024), cold_per_file=(2, 2),
                         hot_ms=0.2)
    assert rc == 0
    payload = __import__("json").loads(out)
    assert payload["recommend"] is True
    assert [f["cold_blocks"] for f in payload["files"]] == [2, 2]
    assert payload["cold_blocks"] == 4


def test_probe_inconclusive_few_cold_blocks(monkeypatch, tmp_path, capsys):
    """#623 冷块只有 2 个(< COLD_MIN)→「判断不了」,recommend = null;
    「判断不了」分支被去掉的变异在此红。"""
    rc, out = _run_probe(monkeypatch, tmp_path, capsys,
                         visits_ms=[40.0, 0.3], json_mode=True, cold_offsets=2,
                         hot_ms=0.2)
    assert rc == 0                                 # 量成功 ≠ 一定要给开/不开
    assert "判断不了" in out
    assert __import__("json").loads(out)["recommend"] is None


def test_probe_cold_slow_reread_not_recommended(monkeypatch, tmp_path, capsys):
    """冷块够多但两次一样慢(纯慢盘,无缓存层指纹)→ 不用开,且带「盘忙
    等安静再量」提示(#623 返工:逐块配对计数,不再看冷块中位数)。"""
    rc, out = _run_probe(monkeypatch, tmp_path, capsys, visits_ms=[40.0])
    assert rc == 0
    assert dt.RECOMMEND_OFF_COLD_SLOW in out
    assert "等机器安静再量" in out


def test_probe_verdict_counts_paired_fingerprints():
    """#623 返工:指纹块逐块配对计数,不看冷块的中位数。4 个真冷块
    (40→0.3)混 4 个「在缓存里但排队慢」的块(12→11):逐块判指纹
    4 个 ≥ COLD_MIN → 开;改成两列各取中位数(p50=40 vs p50=11)会答
    「不用开」——中位数判法的变异在此红。"""
    first = [40.0] * 4 + [12.0] * 4 + [0.2] * 24
    second = [0.3] * 4 + [11.0] * 4 + [0.2] * 24
    assert dt._verdict(first, second) == (True, dt.RECOMMEND_ON)


def test_probe_verdict_three_cold_blocks_inconclusive():
    """#623 返工:冷块恰 3 个(COLD_MIN 下一格)→「判断不了」;
    `< COLD_MIN` 改 `< COLD_MIN - 1` 的变异在此红。"""
    assert dt._verdict([40.0] * 3 + [0.2] * 29,
                       [0.3] * 3 + [0.2] * 29)[0] is None


def test_probe_rejects_nonpositive_counts(monkeypatch, capsys):
    """#623 返工:--blocks 0 / --files 0 → argparse error 退 2,不再
    traceback + IndexError 退 1。"""
    assert dt.main(["--blocks", "0"]) == 2
    assert dt.main(["--files", "0"]) == 2
    assert "--files/--blocks 必须 ≥ 1" in capsys.readouterr().err


def test_probe_zero_cold_appends_boots_hint(monkeypatch, tmp_path, capsys):
    """#623 冷块 0 个(全在缓存)→ 不用开,且文字带「开机后」那句。"""
    rc, out = _run_probe(monkeypatch, tmp_path, capsys, visits_ms=[0.2])
    assert rc == 0
    assert dt.RECOMMEND_OFF in out
    assert "开机后" in out


def test_probe_cold_at_threshold_is_cold(monkeypatch, tmp_path, capsys):
    """首读恰在门槛(COLD_READ_P50_MIN_MS = 10ms)也算冷块;
    冷块判式 >= 被改成 > 的变异在此红。"""
    assert dt._verdict([10.0] * dt.COLD_MIN, [0.3] * dt.COLD_MIN) == \
        (True, dt.RECOMMEND_ON)


def test_probe_odirect_failure_exit_2(monkeypatch, tmp_path, capsys):
    """O_DIRECT 打不开 → 按异常原文打印,退出码 2(不猜;#623 返工:
    一切 OSError 都说成「O_DIRECT 打不开」会误导,改成带成因的原文)。"""
    rc, out = _run_probe(monkeypatch, tmp_path, capsys, visits_ms=[1.0],
                         fail=OSError(95, "Operation not supported"))
    assert rc == 2
    assert "文件在读的过程中被清掉或 O_DIRECT 不可用" in out
    assert "Operation not supported" in out


def test_probe_no_db_file_exit_2(monkeypatch, capsys):
    """取不到可量的库文件 → 退出码 2。"""
    monkeypatch.setattr(dt, "_v4_db_files", lambda *a, **k: [])
    assert dt.main([]) == 2
    assert "找不到库文件" in capsys.readouterr().out


def test_probe_too_small_file_skipped():
    """#623 太小放不下 BLOCKS 个不重复 4K 块的文件被跳过,不占 N 的名额。
    (返工:候选改三元组 (大小, 占用, 路径),排序看占用。)"""
    from pathlib import Path as _P
    big = (512 * 1024, 512 * 1024, _P("big.mdb"))
    small = (8 * 1024, 8 * 1024, _P("small.mdb"))   # 只有 2 个 4K 槽 < 32
    assert dt._measurable([small, big], limit=1) == [_P("big.mdb")]
    assert dt._measurable([big, small], limit=2) == [_P("big.mdb")]
    assert dt._measurable([], limit=1) == []


def test_probe_measurable_prefers_solid_over_sparse():
    """#623 返工:512MB 稀疏(占 1MB)和 100MB 实心,取 1 个时选实心的
    (名义大小排序会让稀疏文件排前,抽到的块多在空洞里量不出冷)。"""
    from pathlib import Path as _P
    sparse = (512 * 1024 * 1024, 1 * 1024 * 1024, _P("sparse.mdb"))
    solid = (100 * 1024 * 1024, 100 * 1024 * 1024, _P("solid.mdb"))
    assert dt._measurable([sparse, solid], limit=1) == [_P("solid.mdb")]
    assert dt._measurable([sparse, solid], limit=2) == [_P("solid.mdb"), _P("sparse.mdb")]


def _sparse_file(tmp_path):
    """真稀疏文件：写 1 字节再 truncate 出空洞，st_blocks 远小于文件大小。"""
    p = tmp_path / "sparse.mdb"
    p.write_bytes(b"\0")
    with p.open("r+b") as f:
        f.truncate(256 * 1024)
    return p


def test_probe_sparse_file_marked(monkeypatch, tmp_path, capsys):
    """#623 稀疏文件(占用块 < 大小一半)在 --json 的逐文件字段里标 sparse。"""
    import json as _json
    p = _sparse_file(tmp_path)
    monkeypatch.setattr(dt, "_v4_db_files", lambda *a, **k: [p])
    monkeypatch.setattr(dt, "_read_block", lambda path, off, buf: 0.0002)
    assert dt.main(["--json"]) == 0
    payload = _json.loads(capsys.readouterr().out)
    assert payload["files"][0]["sparse"] is True
    assert payload["files"][0]["file_used_bytes"] * 2 < payload["files"][0]["file_size_bytes"]


def test_probe_sparse_note_in_text(monkeypatch, tmp_path, capsys):
    """稀疏文件的文字输出逐行带「稀疏」标，结论区带「采样多半落空洞」一句。"""
    p = _sparse_file(tmp_path)
    monkeypatch.setattr(dt, "_v4_db_files", lambda *a, **k: [p])
    monkeypatch.setattr(dt, "_read_block", lambda path, off, buf: 0.0002)
    assert dt.main([]) == 0
    out = capsys.readouterr().out
    assert "稀疏" in out
    assert "有 1 个文件是稀疏的" in out


def test_probe_json_output(monkeypatch, tmp_path, capsys):
    import json as _json
    rc, out = _run_probe(monkeypatch, tmp_path, capsys,
                         visits_ms=[40.0, 0.3], json_mode=True)
    assert rc == 0
    payload = _json.loads(out)
    assert payload["recommend"] is True
    assert payload["cold_blocks"] == 32
    files = payload["files"]
    assert len(files) == 1
    f0 = files[0]
    assert {"path", "file_size_bytes", "file_used_bytes", "sparse",
            "cold_blocks", "first_p50_ms", "second_p50_ms"} <= set(f0)
    assert f0["cold_blocks"] == 32
    assert f0["sparse"] is False
    assert f0["first_p50_ms"] >= dt.COLD_READ_P50_MIN_MS
    assert f0["second_p50_ms"] < f0["first_p50_ms"]
    th = payload["thresholds"]
    assert th["cold_read_p50_min_ms"] == dt.COLD_READ_P50_MIN_MS
    assert th["warm_speedup_min"] == dt.WARM_SPEEDUP_MIN
    assert th["cold_min"] == dt.COLD_MIN
    assert th["files"] == dt.FILES
    assert th["blocks"] == dt.BLOCKS


def test_probe_pick_offsets_distinct_and_aligned():
    """_pick_offsets:个数、4K 对齐、互不重叠;文件太小抛 ValueError。"""
    offs = dt._pick_offsets(256 * 1024, 32)
    assert len(offs) == 32
    assert len(set(offs)) == 32
    assert all(o % dt.BLOCK == 0 for o in offs)
    assert len(dt._pick_offsets(32 * dt.BLOCK, dt.BLOCKS)) == dt.BLOCKS  # 恰好放得下(#623 返工补)
    for bad in (4 * 1024, 32 * 1024, 100):         # 1 个槽 / 8 个槽 < 32 / 不到 4K(#623 返工补)
        try:
            dt._pick_offsets(bad, dt.BLOCKS)
        except ValueError:
            pass
        else:
            raise AssertionError(f"{bad}B 不该放得下 {dt.BLOCKS} 个块")


def test_probe_verdict_thresholds_module_constants():
    """门槛值钉住(出处见 _disk_tier.py 常量注释,2026-11-29 实测):改动
    必须是有意的重测。"""
    assert dt.COLD_READ_P50_MIN_MS == 10.0
    assert dt.WARM_SPEEDUP_MIN == 5.0
    assert dt.FILES == 8
    assert dt.BLOCKS == 32
    assert dt.COLD_MIN == 4
