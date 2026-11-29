"""#619 查询路径并行化契约门(任务书 brief-619.md §4)。

假 registry:monkeypatch ``ipdb._registry.lookup`` / ``enabled_sources``,
记录每次调用的 (ip, allowed_sources);结果由地址与允许源决定,证并行路径
的 allowed 贯穿与结果一致性。预取阶段恒先于正式查落地(_prefetch 等全部
预取 future 结束),调用日志因此可按序切两段:预取段 allowed_sources 非
None 的分组集,正式查段 allowed_sources == 入参 allowed(None 或全集)。
"""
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
        old = bp._LOOKUP_EXECUTOR
        if old is not None:
            old.shutdown(wait=False)   # S2:先关旧池线程再置 None,不留百来个空闲线程
        bp._LOOKUP_EXECUTOR = None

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
        if fail and ip in fail:
            raise fail[ip]
        log.enter()
        try:
            if sleep_s:
                time.sleep(sleep_s)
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
    orig = bp._lookup_executor

    def counting(max_workers):
        creations["n"] += 1
        return orig(max_workers)

    monkeypatch.setattr(bp, "_lookup_executor", counting)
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
    orig = bp._lookup_executor

    def counting(max_workers):
        creations["n"] += 1
        return orig(max_workers)

    monkeypatch.setattr(bp, "_lookup_executor", counting)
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

    monkeypatch.setattr(bp, "_lookup_executor", no_threads)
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



# ── 测试 7:量盘命令(python -m ipdb._disk_tier;#623 第二版:多文件采样 + 三档结论)──────

def _run_probe(monkeypatch, tmp_path, capsys, visits_ms, *, fail=None,
               json_mode=False, sizes=(256 * 1024,), cold_offsets=None,
               hot_ms=None, argv=None):
    """造临时库文件 + 假「读一块」,跑 main(),返回 (退出码, stdout)。
    visits_ms:每个「冷」位置第 n 次访问的耗时(毫秒,末次外推);
    cold_offsets:只有最先被读到的 k 个位置走 visits_ms(造「部分冷」),
    缺省 = 全部位置都算冷;其余位置每次读耗时 hot_ms(缺省同 visits_ms[0])。
    sizes:逐个文件的大小(多文件场景传多个)。"""
    paths = []
    for i, size in enumerate(sizes):
        p = tmp_path / f"db{i}.mdb"
        p.write_bytes(b"\0" * size)              # ≥32 个不重复 4K 块(采样按 4K 块为单位,S9-②)
        paths.append(p)
    monkeypatch.setattr(dt, "_v4_db_files", lambda *a, **k: list(paths))
    seen: dict[tuple[str, int], int] = {}
    cold: set[tuple[str, int]] = set()
    n_cold = sum(sizes) // 4096 if cold_offsets is None else cold_offsets
    hot = visits_ms[0] if hot_ms is None else hot_ms

    def fake_read(path, offset, buf):
        if fail is not None:
            raise fail
        key = (path.name, offset)
        n = seen.get(key, 0)
        seen[key] = n + 1
        if n == 0 and len(cold) < n_cold:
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
    """#623 多文件:第一个文件全冷、第二个全热(整读后缓存残留的实况),
    合在一起冷块够 → 结论仍是「开」;逐文件冷块数分别 32 和 0。"""
    rc, out = _run_probe(monkeypatch, tmp_path, capsys,
                         visits_ms=[40.0, 0.3], json_mode=True,
                         sizes=(512 * 1024, 256 * 1024), cold_offsets=32,
                         hot_ms=0.2)
    assert rc == 0
    payload = __import__("json").loads(out)
    assert payload["recommend"] is True
    assert [f["cold_blocks"] for f in payload["files"]] == [32, 0]
    assert payload["cold_blocks"] == 32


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
    """冷块够多但两次一样慢(纯慢盘,无缓存层指纹)→ 不用开(#623 新文案)。"""
    rc, out = _run_probe(monkeypatch, tmp_path, capsys, visits_ms=[40.0])
    assert rc == 0
    assert dt.RECOMMEND_OFF_COLD_SLOW in out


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
    """O_DIRECT 打不开 → 打印原因,退出码 2(不猜)。"""
    rc, out = _run_probe(monkeypatch, tmp_path, capsys, visits_ms=[1.0],
                         fail=OSError(95, "Operation not supported"))
    assert rc == 2
    assert "O_DIRECT 打不开" in out


def test_probe_no_db_file_exit_2(monkeypatch, capsys):
    """取不到可量的库文件 → 退出码 2。"""
    monkeypatch.setattr(dt, "_v4_db_files", lambda *a, **k: [])
    assert dt.main([]) == 2
    assert "找不到库文件" in capsys.readouterr().out


def test_probe_too_small_file_skipped():
    """#623 太小放不下 BLOCKS 个不重复 4K 块的文件被跳过,不占 N 的名额。"""
    from pathlib import Path as _P
    big = (512 * 1024, _P("big.mdb"))
    small = (8 * 1024, _P("small.mdb"))            # 只有 2 个 4K 槽 < 32
    assert dt._measurable([small, big], limit=1) == [_P("big.mdb")]
    assert dt._measurable([big, small], limit=2) == [_P("big.mdb")]
    assert dt._measurable([], limit=1) == []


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
    for bad in (4 * 1024, 32 * 1024):              # 1 个槽 / 8 个槽 < 32
        for count in (dt.BLOCKS,):
            try:
                dt._pick_offsets(bad, count)
            except ValueError:
                pass
            else:
                raise AssertionError(f"{bad}B 不该放得下 {count} 个块")


def test_probe_verdict_thresholds_module_constants():
    """门槛值钉住(出处见 _disk_tier.py 常量注释,2026-11-29 实测):改动
    必须是有意的重测。"""
    assert dt.COLD_READ_P50_MIN_MS == 10.0
    assert dt.WARM_SPEEDUP_MIN == 5.0
    assert dt.FILES == 8
    assert dt.BLOCKS == 32
    assert dt.COLD_MIN == 4
