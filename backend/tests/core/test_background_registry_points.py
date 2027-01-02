"""登记点测试:卡 4 / #2055 U4——7 类长驻后台件在起线程处登记进
``ipdb._background``,线程退出时自己注销,``stop_all_and_wait`` 能停能等。

每条同一个样子:起这一类 → 名单里有本名 → ``stop_all_and_wait`` 回空名单
→ 按线程名找不到 → 名字已注销;末尾另加一个专属断言。
不写固定 sleep:等条件一律用登记处的 ``stop_all_and_wait`` 或各实例的
``join``。"""
import threading

from ipdb import _background


def _names_with(prefix):
    return [n for n in _background.names() if n.startswith(prefix)]


def _threads_with(name):
    return [t for t in threading.enumerate() if t.name.startswith(name)]


# ── 1. 内存采样器 ────────────────────────────────────────────

def test_memory_valve_sampler_registered():
    from ipdb import _memory_valve
    valve = _memory_valve.MemoryValve(ceiling=2)
    cv = threading.Condition()
    stop_event = threading.Event()
    valve.start_sampler(cv, stop_event, interval=0.01)
    assert _names_with("memory-valve-sampler")
    assert _background.stop_all_and_wait(5.0) == []
    assert not _threads_with("memory-valve-sampler")
    assert not _names_with("memory-valve-sampler")


# ── 2. 刷新调度 ──────────────────────────────────────────────

def test_refresh_scheduler_registered():
    import startup

    class _FakeSched:
        def start(self, stop_ev):
            stop_ev.wait()

    for _ in range(2):
        startup._start_refresh_scheduler_thread(_FakeSched(), threading.Event())
    names = _names_with("refresh-scheduler")
    assert len(names) == 2 and len(set(names)) == 2   # 两个不同名字
    assert _background.stop_all_and_wait(5.0) == []
    assert not _threads_with("refresh-scheduler")
    assert not _names_with("refresh-scheduler")


# ── 3. 缓存盘保温 ────────────────────────────────────────────

def test_ssd_cache_warm_registered(monkeypatch):
    from ipdb import _warm
    monkeypatch.setenv("IP_RADAR_DISK_CACHE_TIER", "1")
    monkeypatch.setenv("IP_RADAR_WARM_STARTUP_WAIT_MAX_S", "0")
    assert _warm.start_background() is True
    assert _names_with("ssd-cache-warm")
    assert _background.stop_all_and_wait(5.0) == []
    assert _warm.join(0) is True   # 专属:停后模块级 join 回「已不在跑」
    assert not _threads_with("ssd-cache-warm")
    assert not _names_with("ssd-cache-warm")


# ── 4. 留档种子 ──────────────────────────────────────────────

def test_hashretention_seed_registered_and_self_unregisters():
    from ipdb import _hashretention
    t = _hashretention.start_seed_background(sources=[])
    assert t is not None
    assert _hashretention.join_seed(5.0) is True   # 空表自然跑完
    # 线程死透之后才断言名单:空表线程几微秒跑完,起线程方还没从
    # start() 回来注销就可能已发生,起完立刻看名单是竞态(U4 §11-1
    # 只消掉「注销跑在登记前」,消不掉「跑得比断言快」)。
    assert not _names_with("hash-retention-seed")   # 名字自己消失
    assert not _threads_with("hash-retention-seed")


# ── 5. dns 探活 ──────────────────────────────────────────────

def test_dns_probe_registered_and_restart_keeps_single_entry():
    from ipdb._dns import _round as _dns_round
    calls = {"n": 0}

    def probe(_spec):
        calls["n"] += 1
        return (calls["n"] == 1, "down")   # 第一次成功,之后失败

    state = _dns_round.ResolverState(
        spec=_dns_round.parse_resolver_spec("127.0.0.1:53"),
        probe_fn=probe, backoff_initial_s=0.01, backoff_max_s=0.02,
        wait_fn=lambda ev, t: ev.wait(min(t, 0.02)))
    assert state.start_background() is True
    assert _names_with("dns-probe")
    assert state.join(5.0) is True   # 第一个线程探活成功自退
    assert not _names_with("dns-probe")
    state.record_probe(False, "x")   # 自动重启一次
    assert len(_names_with("dns-probe")) == 1   # 名单里只有一条
    assert _background.stop_all_and_wait(5.0) == []
    assert not _threads_with("dns-probe")
    assert not _names_with("dns-probe")


# ── 6. dns 轮调度 ────────────────────────────────────────────

def test_dns_round_scheduler_registered(tmp_path):
    from ipdb import _dns as _dns_obs
    from ipdb._dns import _round as _dns_round
    data = tmp_path / "data"
    obs = data / "dns-obs"
    obs.mkdir(parents=True)
    # 预置一条记账行:is_first_deploy = False,线程直接进定时等待
    _dns_obs.append_round_record(obs, _dns_obs.make_round_record(
        round_id="20261226-070000", started_at="2026-12-26T07:00:00Z",
        finished_at="2026-12-26T07:00:00Z", state="skipped", duration_s=0,
        skip_reason="seed"))
    state = _dns_round.ResolverState(
        spec=_dns_round.parse_resolver_spec("127.0.0.1:53"),
        probe_fn=lambda _s: (True, None))
    index = _dns_obs.DnsObsIndex(data_dir=data)
    index.load_window()   # 同步置位孤儿回收完成事件,不起后台线程
    sched = _dns_round.DnsRoundScheduler(
        manager=object(), index=index, resolver_state=state,
        sources_fn=lambda: [], resolve_at="23:59", obs_root=obs,
        wait_fn=lambda ev, t: ev.wait(min(t, 0.05)),
        probe_fn=lambda _s: (True, None))
    assert sched.start_background() is True
    assert _names_with("dns-round")
    sched.stop()
    assert _background.stop_all_and_wait(5.0) == []
    assert not _threads_with("dns-round")
    assert not _names_with("dns-round")


# ── 7. dns 折索引 ────────────────────────────────────────────

def test_dns_obs_index_registered_new_name_each_start(tmp_path):
    from ipdb import _dns as _dns_obs
    index = _dns_obs.DnsObsIndex(data_dir=tmp_path)
    assert index.start_background() is True
    first = _names_with("dns-index")
    assert len(first) == 1
    index.stop()
    assert _background.stop_all_and_wait(5.0) == []
    assert not _names_with("dns-index")
    assert index.start_background() is True
    second = _names_with("dns-index")
    assert len(second) == 1
    assert second != first   # 专属:再起得到的名字和上一个不同
    index.stop()
    assert _background.stop_all_and_wait(5.0) == []
    assert not _names_with("dns-index")
