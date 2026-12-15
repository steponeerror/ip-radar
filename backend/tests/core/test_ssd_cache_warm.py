"""#620 缓存盘保温(ipdb._warm)测试。

覆盖任务书 brief-620.md §3 七条:找文件 / 整读(退回路径)/ 单文件出错
不传染 / 定期线程(触发、停、不叠加)/ 默认关 / 旋钮解析 / 接线钩子,
外加现有 lifespan 测试(test_lifespan_pool.py)照绿。

总开关 IP_RADAR_DISK_CACHE_TIER 的读数函数 ipdb._disk_tier.enabled(env)
归并行工单 #619(已合入本分支):开关读数直接用真件(返工评审建议 3),
用例默认开关关(只 delenv);缺席语义用 sys.modules 置 None 驱动
(“from X import Y”遇 sys.modules[X] = None 抛 ModuleNotFoundError,
它是 ImportError 的子类)。
"""
import logging
import os
import sys
import threading
import time

import pytest

import ipdb._warm as warm


class _FakeSource:
    """源形状的假对象:只带 _warm.v4_data_files 用到的两个字段。"""

    def __init__(self, name, base):
        self.name = name
        self._lmdb_base = base


def _make_source(tmp_path, name, *, with_ptr, epoch=7, with_data=True):
    """在 tmp_path 造一个 LMDB 源的目录形状:<name>.lmdb.ptr + <name>.lmdb.<epoch>/data.mdb"""
    base = tmp_path / f"{name}.lmdb"
    env = tmp_path / f"{name}.lmdb.{epoch}"
    env.mkdir()
    if with_data:
        (env / "data.mdb").write_bytes(b"\0" * 1024)
    if with_ptr:
        (tmp_path / f"{name}.lmdb.ptr").write_text(f"{epoch}\n")
    return _FakeSource(name, base)


@pytest.fixture(autouse=True)
def _quiet_warm_module(monkeypatch):
    """每个用例前后:旋钮归零 + 线程叫停,模块全局不串场。

    开关读数用真 ipdb._disk_tier(#619,enabled(env) = 恰好 "1",返工
    评审建议 3:假模块在本分支上反而把覆盖从真开关挪开)。用例默认
    开关关;要开的用例自己 setenv。"""
    monkeypatch.delenv("IP_RADAR_DISK_CACHE_TIER", raising=False)
    monkeypatch.delenv("IP_RADAR_WARM_INTERVAL_H", raising=False)
    warm.stop()
    if warm._thread is not None:
        warm._thread.join(timeout=10)
    yield
    warm.stop()
    if warm._thread is not None:
        warm._thread.join(timeout=10)


# ── 1. 找文件 ─────────────────────────────────────────────────

# ── 哈希留档索引保温(#1046 H5)─────────────────────────────────


def _make_retention_root(tmp_path, *, with_ptr=True, epoch=5,
                         with_data=True):
    """tmp_path 下造哈希留档目录形状:hash-retention/index.lmdb.ptr +
    index.lmdb.<epoch>/data.mdb;返回 root。"""
    root = tmp_path / "hash-retention"
    (root / f"index.lmdb.{epoch}").mkdir(parents=True)
    if with_data:
        (root / f"index.lmdb.{epoch}" / "data.mdb").write_bytes(b"\0" * 512)
    if with_ptr:
        (root / "index.lmdb.ptr").write_text(f"{epoch}\n")
    return root


def test_retention_index_file_listed(tmp_path, monkeypatch):
    """留档索引在 → 名单含该 data.mdb(查询哈希每次都读它,设计稿 §3.5)。"""
    monkeypatch.setenv("IP_RADAR_DATA_DIR", str(tmp_path))
    root = _make_retention_root(tmp_path)
    assert warm.retention_index_files() == \
        [root / "index.lmdb.5" / "data.mdb"]


def test_retention_index_absent_returns_empty(tmp_path, monkeypatch):
    """目录缺 / ptr 缺 / data.mdb 缺 = 留档还没启用:返回空列表不抛
    (不打 debug 之外的日志)。"""
    monkeypatch.setenv("IP_RADAR_DATA_DIR", str(tmp_path))
    assert warm.retention_index_files() == []
    d2 = tmp_path / "no_ptr"; d2.mkdir()
    monkeypatch.setenv("IP_RADAR_DATA_DIR", str(d2))
    _make_retention_root(d2, with_ptr=False)
    assert warm.retention_index_files() == []
    d3 = tmp_path / "no_data"; d3.mkdir()
    monkeypatch.setenv("IP_RADAR_DATA_DIR", str(d3))
    _make_retention_root(d3, with_data=False)
    assert warm.retention_index_files() == []


def test_retention_raw_files_never_warmed(tmp_path, monkeypatch):
    """raw/ 下的原始证据文件不保温(名单源头只回 data.mdb)。"""
    monkeypatch.setenv("IP_RADAR_DATA_DIR", str(tmp_path))
    root = _make_retention_root(tmp_path)
    raw = root / "raw" / "some-source"
    raw.mkdir(parents=True)
    (raw / "2026-12-14.jsonl.gz").write_bytes(b"\0" * 256)
    assert warm.retention_index_files() == \
        [root / "index.lmdb.5" / "data.mdb"]


def test_round_all_includes_retention_index(tmp_path, monkeypatch):
    """整读轮名单拼上留档索引(变异 M3:_round_all 漏拼 → 本条红)。"""
    monkeypatch.setenv("IP_RADAR_DATA_DIR", str(tmp_path))
    root = _make_retention_root(tmp_path)
    v4 = tmp_path / "v4.mdb"
    v4.write_bytes(b"x")
    monkeypatch.setattr(warm, "v4_data_files", lambda *a, **k: [v4])
    captured = []
    monkeypatch.setattr(warm, "warm_files", lambda paths, **k: captured.append(list(paths)))
    warm._round_all()
    assert captured and root / "index.lmdb.5" / "data.mdb" in captured[0]


def test_switch_off_retention_never_read(tmp_path, monkeypatch):
    """开关关着(IP_RADAR_DISK_CACHE_TIER≠1):不起线程,留档相关入口
    都不碰索引(变异:任何入口在关态摸 retention_index_files → 本条红)。"""
    monkeypatch.setenv("IP_RADAR_DATA_DIR", str(tmp_path))
    _make_retention_root(tmp_path)
    monkeypatch.setattr(warm, "retention_index_files",
                        lambda: (_ for _ in ()).throw(
                            AssertionError("retention_index_files called while off")))
    # 关态下所有可能碰到留档名单的入口全走一遍:都不拋(#1046 评审 P2-2)。
    assert warm.start_background() is False
    warm.on_batch_done({})
    warm.on_task_terminal({"state": "done", "source": "x", "id": 1})
    warm._round_names(["x"])


# ── 1. 找文件(旧 #620 面接续)───────────────────────────────

def test_v4_data_files_returns_only_sources_with_ptr(tmp_path):
    a = _make_source(tmp_path, "a", with_ptr=True, epoch=7)
    b = _make_source(tmp_path, "b", with_ptr=True, epoch=3)
    c = _make_source(tmp_path, "c", with_ptr=False)       # 无 ptr = 没建过,跳过
    d = _make_source(tmp_path, "d", with_ptr=True, epoch=9,
                     with_data=False)                     # ptr 有但 data.mdb 缺,跳过
    files = warm.v4_data_files([a, b, c, d])
    assert sorted(files) == sorted([
        tmp_path / "a.lmdb.7" / "data.mdb",
        tmp_path / "b.lmdb.3" / "data.mdb",
    ])


def test_v4_data_files_skips_non_lmdb_sources(tmp_path):
    no_base = _FakeSource("nolmdb", None)                 # 无 _lmdb_base,跳过
    assert warm.v4_data_files([no_base]) == []


# ── 2. 整读(读块字节数与总字节)───────────────────────────────

def test_warm_files_reads_whole_file(tmp_path, monkeypatch):
    size = 3 * 1024 * 1024 + 100        # 3MiB 多一点:3 整块 + 非对齐尾巴
    f = tmp_path / "big.bin"
    f.write_bytes(b"\0" * size)
    chunks = []
    real = warm._read_chunk

    def recording(fd, view, offset, want):
        got = real(fd, view, offset, want)
        chunks.append(got)
        return got

    monkeypatch.setattr(warm, "_read_chunk", recording)
    files, nbytes, _dt = warm.warm_files([f])
    # 临时目录(tmpfs)O_DIRECT 打不开 → 本条天然走退回路径,照样要读全。
    assert files == 1
    assert nbytes == size          # 读到的总字节数 == 文件大小
    assert len(chunks) == 4        # 1MiB × 3 + 尾部一块


def test_read_file_odirect_reads_exact_bytes(tmp_path):
    """O_DIRECT 真读(返工评审建议 5,整个功能的唯一目的路径):支持时
    造 600KiB+100 字节(尾块非 512 倍数),断言 _read_file 返回精确字节数
    ——钉「短读返回 EOF 内的精确字节数,不是 0/EINVAL」。文件系统不支持
    (如 tmpfs)就 skip,不算证据。"""
    size = 600 * 1024 + 100
    f = tmp_path / "odirect.bin"
    f.write_bytes(b"\x01" * size)
    try:
        fd = os.open(f, os.O_RDONLY | os.O_DIRECT)   # 探测:这个文件系统开得了 O_DIRECT 吗
    except OSError:
        pytest.skip(f"O_DIRECT not supported on {tmp_path} filesystem")
    else:
        os.close(fd)
    files, nbytes, _dt = warm.warm_files([f])
    assert files == 1
    assert nbytes == size          # 尾部多读的对齐字节不计入


# ── 3. 单文件出错不传染 ─────────────────────────────────────


def test_stat_failure_warns_and_counts_as_skipped(tmp_path, monkeypatch, caplog):
    """返工评审建议 9:stat() 失败的路径记一条 warning、计入 skipped=N;
    0 个可读文件不打 INFO 行。"""
    f = tmp_path / "ok.bin"
    f.write_bytes(b"\0" * 100)
    gone = tmp_path / "gone.bin"          # 不存在 → stat 失败
    with caplog.at_level(logging.INFO, logger="ipdb._warm"):
        files, nbytes, _dt = warm.warm_files([f, gone])
    assert files == 1
    assert nbytes == 100
    assert any("gone.bin" in r.getMessage() and r.levelno == logging.WARNING
               for r in caplog.records)
    info = [r for r in caplog.records if r.levelno == logging.INFO]
    assert len(info) == 1 and "skipped=1" in info[0].getMessage()


def test_zero_files_logs_no_info(caplog):
    """0 个文件不打 INFO(返工评审建议 9:冷启动首轮必空,别刷行)。"""
    with caplog.at_level(logging.INFO, logger="ipdb._warm"):
        files, nbytes, _dt = warm.warm_files([])
    assert files == 0 and nbytes == 0
    assert not [r for r in caplog.records if r.levelno == logging.INFO]

def test_single_file_error_does_not_infect(tmp_path, monkeypatch, caplog):
    f1 = tmp_path / "ok1.bin"
    bad = tmp_path / "bad.bin"
    f3 = tmp_path / "ok3.bin"
    for p in (f1, bad, f3):
        p.write_bytes(b"\0" * 100)
    real = warm._read_file

    def flaky(path):
        if path.name == "bad.bin":
            raise OSError("boom")
        return real(path)

    monkeypatch.setattr(warm, "_read_file", flaky)
    with caplog.at_level(logging.WARNING, logger="ipdb._warm"):
        files, nbytes, _dt = warm.warm_files([f1, bad, f3])
    assert files == 2
    assert nbytes == 200
    assert any("bad.bin" in r.getMessage() for r in caplog.records)


# ── 4. 定期线程:触发 / 叫停 / 不叠加 ──────────────────────────

def test_periodic_thread_fires_stops_and_never_overlaps(monkeypatch):
    monkeypatch.setenv("IP_RADAR_DISK_CACHE_TIER", "1")
    monkeypatch.setenv("IP_RADAR_WARM_INTERVAL_H", "0.0005")   # 1.8 s
    lock = threading.Lock()
    state = {"count": 0, "in_flight": 0, "max_in_flight": 0}

    def slow_round():
        with lock:
            state["count"] += 1
            state["in_flight"] += 1
            state["max_in_flight"] = max(state["max_in_flight"],
                                         state["in_flight"])
        time.sleep(0.3)               # 一把很慢的假读
        with lock:
            state["in_flight"] -= 1

    monkeypatch.setattr(warm, "_round_all", slow_round)
    assert warm.start_background() is True
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        with lock:
            if state["count"] >= 3:   # 首轮 + 至少两次定期
                break
        time.sleep(0.2)
    with lock:
        assert state["count"] >= 3
        assert state["max_in_flight"] == 1   # 上一轮没结束不叠加:同时在线 ≤ 1
    warm.stop()
    warm._thread.join(timeout=10)
    assert not warm._thread.is_alive()
    with lock:
        before = state["count"]
    time.sleep(3.5)                       # 过一个间隔再看(返工评审建议 4:
    # 假读 2.5 s > 间隔 1.8 s,窗口 3.5 s,这扇口才对「不叠加」有判别力)
    with lock:
        assert state["count"] == before   # stop() 之后不再触发


def test_periodic_full_round_not_starved_by_source_updates(monkeypatch):
    """返工评审必须改 1 回归:源更新唤醒只处理增量,定期整读不被无限推迟。

    间隔 1.8 s,_round_names 打成空操作(只记增量请求被消化,不算整读),
    每 0.3 s 投一次单源请求(模拟每源 done 都叫醒线程),8 s 内 _round_all
    至少 3 次(首轮 + 两次定期)。旧实现被唤醒即重置计时,_round_all 恒为 1,
    本条会红。"""
    monkeypatch.setenv("IP_RADAR_DISK_CACHE_TIER", "1")
    monkeypatch.setenv("IP_RADAR_WARM_INTERVAL_H", "0.0005")   # 1.8 s
    lock = threading.Lock()
    state = {"full": 0}

    def full_round():
        with lock:
            state["full"] += 1

    monkeypatch.setattr(warm, "_round_all", full_round)
    monkeypatch.setattr(warm, "_round_names", lambda names: None)
    assert warm.start_background() is True
    deadline = time.monotonic() + 8
    while time.monotonic() < deadline:
        warm.request_round(names=["x"])   # 每源 done 都会这么叫醒线程
        with lock:
            if state["full"] >= 3:
                break
        time.sleep(0.3)
    with lock:
        assert state["full"] >= 3
    warm.stop()


# ── 5. 默认关 ──────────────────────────────────────────────────

def test_default_off_no_thread():
    """开关关着:不起线程、enabled() False——与未装本功能完全一样。"""
    assert warm.enabled() is False
    assert warm.start_background() is False
    assert not any(t.name == "ssd-cache-warm" for t in threading.enumerate())


def test_enabled_false_when_disk_tier_module_missing(monkeypatch):
    """_disk_tier 未合入/未装(ImportError)= 关,不碰启动。
    sys.modules 置 None 才真走 except ImportError 分支(返工评审建议 3):
    from-import 遇 sys.modules[X] = None 抛 ModuleNotFoundError(ImportError
    子类);单纯 delitem 会真从磁盘导入、因 env 未设而关,属空测试。"""
    monkeypatch.setitem(sys.modules, "ipdb._disk_tier", None)
    assert warm.enabled() is False


# ── 6. 旋钮解析 ────────────────────────────────────────────────

def test_knob_parsing(monkeypatch, caplog):
    assert warm.enabled() is False                    # 未设 = 关
    assert warm.interval_hours() == 2.0               # 未设 = 2 小时
    monkeypatch.setenv("IP_RADAR_DISK_CACHE_TIER", "1")
    assert warm.enabled() is True
    monkeypatch.setenv("IP_RADAR_DISK_CACHE_TIER", "0")
    assert warm.enabled() is False                    # 只有恰好 1 才开
    monkeypatch.setenv("IP_RADAR_DISK_CACHE_TIER", "1")
    monkeypatch.setenv("IP_RADAR_WARM_INTERVAL_H", "0.0005")
    assert warm.interval_hours() == 0.0005            # 允许小数
    monkeypatch.setenv("IP_RADAR_WARM_INTERVAL_H", "abc")
    with caplog.at_level(logging.WARNING, logger="ipdb._warm"):
        assert warm.interval_hours() == 2.0           # 写错 = 默认值
        monkeypatch.setenv("IP_RADAR_WARM_INTERVAL_H", "0")
        assert warm.interval_hours() == 2.0           # 非正数 = 默认值
    assert sum("IP_RADAR_WARM_INTERVAL_H" in r.getMessage()
               for r in caplog.records) >= 2          # 两次各打一条 warning


# ── 7. 接线钩子(触发点 1 冷启 / 2 单源)───────────────────────

def _task_dict(source, state="done"):
    """真 Task.to_dict() 出的终态快照(#746):保温钩子吃的是这个形状。
    不再手写假字典——手写字典写了 to_dict 里不存在的 "source_name" 键,
    把键名错位一直藏绿(生产 14/14 源保温全丢就是这么漏的)。"""
    from ipdb._tasks import Task
    return Task(id=f"t-{source}", source_name=source, host=None,
                state=state).to_dict()


def test_on_task_terminal_triggers_source_warm(monkeypatch):
    monkeypatch.setenv("IP_RADAR_DISK_CACHE_TIER", "1")
    reqs = []
    monkeypatch.setattr(warm, "request_round", lambda **kw: reqs.append(kw))
    warm.on_task_terminal(_task_dict("cn_isp"))
    assert reqs == [{"names": ["cn_isp"]}]
    reqs.clear()
    warm.on_task_terminal(_task_dict("cn_isp", state="failed"))
    warm.on_task_terminal(_task_dict("cn_isp", state="cancelled"))
    warm.on_task_terminal(_task_dict("ops"))             # ops 轮不是源
    assert reqs == []


def test_on_task_terminal_missing_source_key_warns_and_skips(monkeypatch, caplog):
    """#746:终态快照缺 "source" 键 → 不保温,打一条带任务号的 warning,
    不静默(静默 = 该源新库整段冷页没人知道)。"""
    monkeypatch.setenv("IP_RADAR_DISK_CACHE_TIER", "1")
    reqs = []
    monkeypatch.setattr(warm, "request_round", lambda **kw: reqs.append(kw))
    with caplog.at_level(logging.WARNING, logger="ipdb._warm"):
        warm.on_task_terminal({"id": "t-broken", "state": "done"})
    assert reqs == []
    assert any("t-broken" in r.getMessage() and "source" in r.getMessage()
               and r.levelno == logging.WARNING for r in caplog.records)


def test_source_warm_files_are_that_sources_v4_data(tmp_path, monkeypatch):
    """#746 回归:单源 done 后保温的文件集 = 该源的 v4 数据文件。
    上半(on_task_terminal → request_round 的键名)在 triggers 用例钉;
    本条钉下半:name→文件。_round_names 是 request_round 消化侧的真件,
    只把 warm_files 换成记录器、enabled_sources 换成 tmp_path 假源
    (真 enabled_sources 依赖生产注册表与库文件)。"""
    monkeypatch.setenv("IP_RADAR_DISK_CACHE_TIER", "1")
    src = _make_source(tmp_path, "cn_isp", with_ptr=True, epoch=9)
    warmed = []
    monkeypatch.setattr(warm, "warm_files", lambda paths: warmed.extend(paths))
    import ipdb._registry as registry
    monkeypatch.setattr(registry, "enabled_sources", lambda: [src])
    warm._round_names(["cn_isp"])
    assert warmed == [tmp_path / "cn_isp.lmdb.9" / "data.mdb"]


def test_on_task_terminal_noop_when_disabled(monkeypatch):
    reqs = []
    monkeypatch.setattr(warm, "request_round", lambda **kw: reqs.append(kw))
    warm.on_task_terminal(_task_dict("cn_isp"))
    assert reqs == []


def test_on_batch_done_requests_full_round(monkeypatch):
    monkeypatch.setenv("IP_RADAR_DISK_CACHE_TIER", "1")
    reqs = []
    monkeypatch.setattr(warm, "request_round", lambda **kw: reqs.append(kw))
    warm.on_batch_done({"id": "b1"})
    assert reqs == [{"full": True}]
    monkeypatch.delenv("IP_RADAR_DISK_CACHE_TIER")
    warm.on_batch_done({"id": "b2"})
    assert reqs == [{"full": True}]                   # 开关未开时不追加


def test_ensure_warm_hooks_chains_prev_without_clobbering(monkeypatch):
    """main._ensure_warm_hooks:总开关开时 on_terminal 单槽链式串接,
    探测器(前槽)不丢;保温腿按顺序被调到;整批 done 槽指向 on_batch_done。
    (返工评审必须改 2b:旧断言只看前槽,warm 腿接线被删也全绿。)"""
    import main
    from ipdb._registry import manager
    monkeypatch.setenv("IP_RADAR_DISK_CACHE_TIER", "1")
    calls = []

    def prev_hook(task):
        calls.append(("prev", task["source_name"]))

    monkeypatch.setattr(manager, "on_terminal", prev_hook, raising=False)
    monkeypatch.setattr(manager, "on_batch_done", None, raising=False)
    main._ensure_warm_hooks()
    assert manager.on_batch_done is warm.on_batch_done
    monkeypatch.setattr(warm, "on_task_terminal",
                        lambda t: calls.append(("warm", t["source_name"])))
    manager.on_terminal({"state": "done", "source_name": "x"})
    assert calls == [("prev", "x"), ("warm", "x")]   # 探测器在前,保温腿在后


def test_ensure_warm_hooks_prev_raises_warm_leg_still_runs(monkeypatch):
    """返工评审必须改 2b 后半:前槽抛异常不拖累保温腿(异常各自隔离
    有证据);异常不外透。"""
    import main
    from ipdb._registry import manager
    monkeypatch.setenv("IP_RADAR_DISK_CACHE_TIER", "1")

    def bad_prev(task):
        raise RuntimeError("detector boom")

    monkeypatch.setattr(manager, "on_terminal", bad_prev, raising=False)
    monkeypatch.setattr(manager, "on_batch_done", None, raising=False)
    main._ensure_warm_hooks()
    calls = []
    monkeypatch.setattr(warm, "on_task_terminal",
                        lambda t: calls.append(t["source_name"]))
    manager.on_terminal({"state": "done", "source_name": "x"})  # 不得抛
    assert calls == ["x"]


def test_ensure_warm_hooks_idempotent(monkeypatch):
    """返工评审建议 7:lifespan 跑两次不叠包(链式函数带 _warm_chained 标记)。"""
    import main
    from ipdb._registry import manager
    monkeypatch.setenv("IP_RADAR_DISK_CACHE_TIER", "1")
    monkeypatch.setattr(manager, "on_terminal", None, raising=False)
    monkeypatch.setattr(manager, "on_batch_done", None, raising=False)
    main._ensure_warm_hooks()
    first = manager.on_terminal
    assert getattr(first, "_warm_chained", False) is True
    main._ensure_warm_hooks()
    assert manager.on_terminal is first
    assert manager.on_batch_done is warm.on_batch_done


def test_maybe_finish_batch_calls_on_batch_done_exactly_once(monkeypatch):
    """返工评审必须改 2(a):批次 done → on_batch_done 这段新接线有人测。
    真 manager 造一个已完成批次,连调两次 _maybe_finish_batch(),回调
    恰好一次(第二次因 state 已 done 早退)——整段删掉时本条红。"""
    from ipdb import _tasks as tasks_mod
    from ipdb._registry import manager
    monkeypatch.setenv("IP_RADAR_DISK_CACHE_TIER", "1")
    calls = []
    monkeypatch.setattr(manager, "on_batch_done",
                        lambda snapshot: calls.append(snapshot), raising=False)
    with manager._lock:
        b = tasks_mod.Batch(id="t620-b1", done=1, total=1)
        manager._batches[b.id] = b
        manager._active_batch = b.id
        manager._populating_batch = False
    try:
        manager._maybe_finish_batch()
        manager._maybe_finish_batch()
        assert len(calls) == 1
        assert calls[0] == {"id": "t620-b1", "state": "done",
                            "done": 1, "total": 1}
        assert manager._active_batch is None
    finally:
        with manager._lock:
            manager._batches.pop("t620-b1", None)
            manager._active_batch = None


def test_ensure_warm_hooks_off_touches_nothing(monkeypatch):
    """总开关关着:manager 一个字段都不碰——与未装本功能完全一样。"""
    import main
    from ipdb._registry import manager
    sentinel = object()
    monkeypatch.setattr(manager, "on_terminal", sentinel, raising=False)
    monkeypatch.setattr(manager, "on_batch_done", None, raising=False)
    main._ensure_warm_hooks()
    assert manager.on_terminal is sentinel
    assert manager.on_batch_done is None
