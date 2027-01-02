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
from pathlib import Path
import tempfile

import pytest

import ipdb._warm as warm
from ipdb._tasks import UpdateManager

from tests._wait import wait_until

# #2014 评审 P2-6:测试 manager 的代价账本指到本进程独有的 /tmp 文件,
# 不读也不写宿主机 data_dir()/rebuild_cost.json(账本会随任务落盘,不能
# 指进仓内目录)。
_NO_COST_PATH = Path(tempfile.gettempdir()) / f"ipradar-2014-test-costs-{os.getpid()}.json"


class _OkSource:
    """最小可跑源:download/load 即成功(接线测试造任务用,#2014:
    钩子测试走公开接口面——造任务 → 等终态 → 断言,不打桩私有属性)。"""

    def __init__(self, name):
        self.name = name
        self.download_host = "h"

    def download(self, token=None):
        pass

    def load(self):
        pass

    def rebuild(self):
        self.load()


def _local_manager(*sources):
    """独立 UpdateManager(不摸生产单例的私有属性;测试互不残留)。
    cost_path 指到 /tmp 的进程独有文件(缺文件 = 静默空表),不读宿主机
    数据目录。"""
    by_name = {s.name: s for s in sources}
    return UpdateManager(resolve_source=lambda n: by_name.get(n),
                         lock_for=lambda n: threading.Lock(), concurrency=1,
                         cost_path=_NO_COST_PATH)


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
    monkeypatch.delenv("IP_RADAR_WARM_STARTUP_WAIT_MAX_S", raising=False)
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


def test_retention_index_import_error_warns_and_returns_empty(
        tmp_path, monkeypatch, caplog):
    """#1192(终审 P2-7):惰性 import 失败(如依赖真缺)≠ 留档未启用,
    静默返回会把「永远不保温」吞掉——返回空名单且必须记一行 warning。"""
    import sys

    monkeypatch.setenv("IP_RADAR_DATA_DIR", str(tmp_path))
    # sys.modules 槽置 None → import 语句抛 ImportError(标准库语义),
    # 不动 __import__(patch 基线只降不涨,#557)。
    monkeypatch.setitem(sys.modules, "ipdb._hashretention._layout", None)
    with caplog.at_level("WARNING"):
        assert warm.retention_index_files() == []
    assert "lazy import failed" in caplog.text


def test_retention_index_stat_failure_warns_and_returns_empty(
        tmp_path, monkeypatch, caplog):
    """#1192(终审 P2-7):data.mdb stat 失败 → 空名单 + warning 一行
    (分支此前无测试覆盖)。"""
    monkeypatch.setenv("IP_RADAR_DATA_DIR", str(tmp_path))
    root = _make_retention_root(tmp_path)
    target = root / "index.lmdb.5" / "data.mdb"
    original_stat = type(target).stat

    def _boom(self, *a, **k):
        if self == target:
            raise OSError("stat failed")
        return original_stat(self, *a, **k)

    monkeypatch.setattr(type(target), "stat", _boom)
    with caplog.at_level("WARNING"):
        assert warm.retention_index_files() == []
    assert "stat failed" in caplog.text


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


def test_round_all_includes_keytable_files(tmp_path, monkeypatch):
    """整读轮名单拼上键表三件(#2221 T28;review-T28-r1 P2 变异:
    _round_all 漏拼 keytable_files() → 本条红)。清单构造不替身——
    只桩掉文件发现,真走 _round_all 的拼接与保温消费。"""
    monkeypatch.setenv("IP_RADAR_DATA_DIR", str(tmp_path))
    v4 = tmp_path / "v4.mdb"
    v4.write_bytes(b"x")
    monkeypatch.setattr(warm, "v4_data_files", lambda *a, **k: [v4])
    kt_files = [tmp_path / "kt" / n for n in
                ("kbloom.bin", "sparse.idx", "ebloom.bin")]
    monkeypatch.setattr(warm, "keytable_files", lambda: kt_files)
    captured = []
    monkeypatch.setattr(warm, "warm_files", lambda paths, **k: captured.append(list(paths)))
    warm._round_all()
    assert captured
    for p in kt_files:
        assert p in captured[0]
    # 没建过表(ptr 缺 → [])也不拦整读轮。
    monkeypatch.setattr(warm, "keytable_files", lambda: [])
    captured.clear()
    warm._round_all()
    assert captured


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
    # 同进程其他用例可能在全局任务管理器里留没结束的任务;填 0 = 与
    # #1130 之前行为完全一样,本用例原意不变。
    monkeypatch.setenv("IP_RADAR_WARM_STARTUP_WAIT_MAX_S", "0")
    lock = threading.Lock()
    state = {"count": 0, "in_flight": 0, "max_in_flight": 0}
    round1_in = threading.Event()
    round1_release = threading.Event()

    def slow_round():
        with lock:
            state["count"] += 1
            state["in_flight"] += 1
            state["max_in_flight"] = max(state["max_in_flight"],
                                         state["in_flight"])
        round1_in.set()
        # 握手:原 sleep(0.3) 是把「上一轮还在读」摆一会儿,怕错过「下一轮
        # 请求在上一轮在途时到达」的窗口;现在主线程看到上一轮已进入、投了
        # 下一轮请求之后才放行,窗口由事件保证。
        round1_release.wait(10)
        with lock:
            state["in_flight"] -= 1

    monkeypatch.setattr(warm, "_round_all", slow_round)
    assert warm.start_background() is True
    # 握手主侧:等首轮进入(替身持着单线程在途),此刻投下一轮整读请求——
    # 单线程结构必须把它排队而不是叠着跑;验过这个次序才放行首轮。
    assert round1_in.wait(10), "保温替身未进入(首轮没跑起来)"
    warm.request_round(full=True)
    round1_release.set()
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
    # 负向断言(卡 4 U7):stop() 之后不再触发,等的是不发生,只能等墙钟;
    # 秒数 = 保温间隔 1.8s 的近 2 倍(假读 2.5s > 间隔,这扇窗口才对
    # 「不叠加」有判别力),再短就盖不满一次本该触发的定期轮。
    _POST_STOP_QUIET_S = 3.5
    time.sleep(_POST_STOP_QUIET_S)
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
    monkeypatch.setenv("IP_RADAR_WARM_STARTUP_WAIT_MAX_S", "0")   # 同上:填 0 = 旧行为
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
    monkeypatch.setattr(warm, "warm_files",
                        lambda paths, **k: warmed.extend(paths))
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


def test_terminal_hooks_run_in_registration_order_through_real_task():
    """#2014 门 2:探测器与保温都触发、先后不变——走公开接口面:先注册
    探测器腿再注册保温腿(与 lifespan 装配序一致),真任务落终态后按
    注册序各调一次、都拿到终态快照。"""
    calls = []
    both_ran = threading.Event()

    mgr = _local_manager(_OkSource("x"))
    mgr.register_terminal_hook(
        lambda td: calls.append(("detector", td["source"], td["state"])))

    def warm_leg(td):
        calls.append(("warm", td["source"], td["state"]))
        both_ran.set()

    mgr.register_terminal_hook(warm_leg)
    mgr.enqueue_one("x")
    assert both_ran.wait(5)   # 两腿都跑完再断言(终态可见可早于钩子尾随)
    assert calls == [("detector", "x", "done"), ("warm", "x", "done")]


def test_ensure_warm_hooks_registers_both_legs_after_existing_hooks(
        monkeypatch):
    """startup._ensure_warm_hooks(#2014 注册制):总开关开时保温两腿注册进
    manager;先注册的探测器腿不丢,终态钩子按注册序调用(探测器在前、
    保温腿在后);批完成钩子指向 warm.on_batch_done。"""
    import startup
    import ipdb._registry as registry
    mgr = _local_manager(_OkSource("x"))
    monkeypatch.setattr(registry, "manager", mgr)
    monkeypatch.setenv("IP_RADAR_DISK_CACHE_TIER", "1")
    calls = []
    mgr.register_terminal_hook(lambda td: calls.append(("prev", td)))
    monkeypatch.setattr(warm, "on_task_terminal",
                        lambda td: calls.append(("warm", td)))
    startup._ensure_warm_hooks()
    assert warm.on_batch_done in mgr.batch_hooks
    for hook in mgr.terminal_hooks:
        hook({"state": "done", "source": "x"})
    assert calls == [("prev", {"state": "done", "source": "x"}),
                     ("warm", {"state": "done", "source": "x"})]


def test_ensure_warm_hooks_prev_raises_warm_leg_still_runs(monkeypatch):
    """#2014:前腿抛异常不拖累保温腿(异常各自隔离有证据),不外透。"""
    import startup
    import ipdb._registry as registry
    mgr = _local_manager(_OkSource("x"))
    monkeypatch.setattr(registry, "manager", mgr)
    monkeypatch.setenv("IP_RADAR_DISK_CACHE_TIER", "1")

    def bad_prev(td):
        called.set()   # #2014 评审 P2-5:先留痕再抛,证明前腿真被调过
        raise RuntimeError("detector boom")

    called = threading.Event()
    mgr.register_terminal_hook(bad_prev)
    calls = []
    warm_ran = threading.Event()

    def rec(td):
        calls.append(td["source"])
        warm_ran.set()

    monkeypatch.setattr(warm, "on_task_terminal", rec)
    startup._ensure_warm_hooks()
    mgr.enqueue_one("x")   # 真任务落终态 → _settle 逐腿调用(隔离在消费侧)
    assert called.wait(1)   # 前腿真被调过(若被静默丢弃,这里先红)
    assert warm_ran.wait(5)   # 终态可先于钩子可见(wait_snapshot 会赢竞态)
    assert calls == ["x"]


def test_ensure_warm_hooks_idempotent(monkeypatch):
    """lifespan 跑两次不叠加(register_* 对同一函数对象去重,#2014)。"""
    import startup
    import ipdb._registry as registry
    mgr = _local_manager(_OkSource("x"))
    monkeypatch.setattr(registry, "manager", mgr)
    monkeypatch.setenv("IP_RADAR_DISK_CACHE_TIER", "1")
    startup._ensure_warm_hooks()
    first = tuple(mgr.terminal_hooks)
    assert warm.on_task_terminal in first
    startup._ensure_warm_hooks()
    assert tuple(mgr.terminal_hooks) == first
    assert mgr.batch_hooks == (warm.on_batch_done,)


def test_batch_done_hook_fires_exactly_once_through_real_batch(monkeypatch):
    """批次 done → 批完成钩子恰好一次(整批收口只发一次),钩子拿到
    done 快照(#620 接线的行为面,#2014 换注册制后仍有人测)。"""
    monkeypatch.setenv("IP_RADAR_DISK_CACHE_TIER", "1")
    mgr = _local_manager(_OkSource("x"))
    calls = []
    hook_ran = threading.Event()

    def rec(snapshot):
        calls.append(snapshot)
        hook_ran.set()

    mgr.register_batch_done_hook(rec)
    mgr.enqueue_batch(["x"])
    mgr.wait_snapshot(
        lambda s: s["tasks"] and s["tasks"][0]["state"] == "done"
        and s["batch"] is None)
    # #2014 评审 P2-4:槽清空可先于钩子跑(wait 允许假唤醒),必须等钩子
    # 自己的落点事件,不能槽一空就断言。
    assert hook_ran.wait(5)
    assert calls == [{"id": calls[0]["id"], "state": "done",
                      "done": 1, "total": 1}]


def test_ensure_warm_hooks_off_touches_nothing(monkeypatch):
    """总开关关着:manager 一个钩子都不注册——与未装本功能完全一样。"""
    import startup
    import ipdb._registry as registry
    mgr = _local_manager(_OkSource("x"))
    monkeypatch.setattr(registry, "manager", mgr)
    monkeypatch.delenv("IP_RADAR_DISK_CACHE_TIER", raising=False)
    startup._ensure_warm_hooks()
    assert mgr.terminal_hooks == ()
    assert mgr.batch_hooks == ()


# ── 8. 启动整读等刷新(#1130)──────────────────────────────────

def _wait_until(cond, timeout_s):
    """轮询到 cond 成立或超时;返回成立与否。测试不真 sleep 等固定时长。"""
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if cond():
            return True
        time.sleep(0.05)
    return cond()


class _ReadCounter:
    """带锁的读盘计数器:保温线程在后台读,断言要跨线程看次数。"""

    def __init__(self):
        self.lock = threading.Lock()
        self.count = 0

    def __call__(self, paths, **k):
        with self.lock:
            self.count += 1

    def value(self):
        with self.lock:
            return self.count


def test_startup_round_waits_until_refresh_idle(monkeypatch, caplog):
    """T1:刷新在跑 → 先等;刷新停下 → 5 秒内读一次;日志带 busy=False。"""
    monkeypatch.setenv("IP_RADAR_DISK_CACHE_TIER", "1")
    monkeypatch.setenv("IP_RADAR_WARM_STARTUP_WAIT_MAX_S", "30")
    busy = {"v": True}
    monkeypatch.setattr(warm, "refresh_busy", lambda: busy["v"])
    reads = _ReadCounter()
    monkeypatch.setattr(warm, "warm_files", reads)
    with caplog.at_level(logging.INFO, logger="ipdb._warm"):
        assert warm.start_background() is True
        assert _wait_until(lambda: "waiting for startup refresh"
                           in caplog.text, 2), "2 s 内应有 waiting 日志"
        assert reads.value() == 0, "刷新在跑时不该开始读盘"
        busy["v"] = False
        assert _wait_until(lambda: reads.value() == 1, 5), "刷新停下后 5 s 内应读一次"
    assert "starting after" in caplog.text
    assert "refresh busy=False" in caplog.text


def test_startup_round_reads_at_cap_even_if_busy(monkeypatch, caplog):
    """T2:刷新一直不停 → 等到上限(1 s)也要读,日志带 busy=True。"""
    monkeypatch.setenv("IP_RADAR_DISK_CACHE_TIER", "1")
    monkeypatch.setenv("IP_RADAR_WARM_STARTUP_WAIT_MAX_S", "1")
    monkeypatch.setattr(warm, "refresh_busy", lambda: True)
    reads = _ReadCounter()
    monkeypatch.setattr(warm, "warm_files", reads)
    with caplog.at_level(logging.INFO, logger="ipdb._warm"):
        assert warm.start_background() is True
        assert _wait_until(lambda: reads.value() == 1, 6), "到上限后应照读"
    assert "waiting for startup refresh" in caplog.text
    assert "starting after" in caplog.text
    assert "refresh busy=True" in caplog.text
    # 评审 P1:到上限仍在刷新时,那行要提到 WARNING,写清抢盘与收读数。
    warn_lines = [r for r in caplog.records
                  if "starting after" in r.getMessage()
                  and "refresh busy=True" in r.getMessage()]
    assert warn_lines, "busy=True 的 starting after 行应存在"
    assert all(r.levelno == logging.WARNING for r in warn_lines)
    assert "contends with refresh for disk" in caplog.text


def test_startup_wait_warning_logged_once_on_start(monkeypatch, caplog):
    """评审 P2:环境变量写错的 warning 在真实启动路径上只打一次
    (启动行复用解析结果,不再各自解析各打一遍)。"""
    monkeypatch.setenv("IP_RADAR_DISK_CACHE_TIER", "1")
    monkeypatch.setenv("IP_RADAR_WARM_STARTUP_WAIT_MAX_S", "abc")
    monkeypatch.setattr(warm, "refresh_busy", lambda: False)
    reads = _ReadCounter()
    monkeypatch.setattr(warm, "warm_files", reads)
    with caplog.at_level(logging.WARNING, logger="ipdb._warm"):
        assert warm.start_background() is True
        assert _wait_until(lambda: reads.value() == 1, 2)
    assert sum("IP_RADAR_WARM_STARTUP_WAIT_MAX_S" in r.getMessage()
               for r in caplog.records) == 1


def test_startup_round_keeps_pending_requests_when_read_raises(
        monkeypatch, caplog):
    """评审 P2:整读抛错时,等待期间收到的请求不能丢
    (清请求挪到 _round_all() 正常返回之后)。"""
    monkeypatch.setenv("IP_RADAR_DISK_CACHE_TIER", "1")
    monkeypatch.setenv("IP_RADAR_WARM_STARTUP_WAIT_MAX_S", "0")
    monkeypatch.setattr(warm, "refresh_busy", lambda: False)

    def boom(sources=None):
        raise RuntimeError("v4_data_files blew up")

    monkeypatch.setattr(warm, "v4_data_files", boom)
    # 直接调 _startup_round:夹具前置的 warm.stop() 会置位旧事件,注入
    # 新的叫停事件(stop_event 参数),否则走叫停分支提前 return,测不到读盘。
    fresh_stop = threading.Event()
    warm.request_round(full=True)
    try:
        with caplog.at_level(logging.INFO, logger="ipdb._warm"):
            with pytest.raises(RuntimeError):
                warm._startup_round(stop_event=fresh_stop)
        with warm._pending_lock:
            assert warm._pending_full, "整读抛错不该丢掉等待期间的请求"
    finally:
        with warm._pending_lock:
            warm._pending_full = False
            warm._pending_names.clear()


def test_startup_round_immediate_when_not_busy(monkeypatch, caplog):
    """T3:刷新没在跑 → 不等,立即读。"""
    monkeypatch.setenv("IP_RADAR_DISK_CACHE_TIER", "1")
    monkeypatch.setenv("IP_RADAR_WARM_STARTUP_WAIT_MAX_S", "30")
    monkeypatch.setattr(warm, "refresh_busy", lambda: False)
    reads = _ReadCounter()
    monkeypatch.setattr(warm, "warm_files", reads)
    with caplog.at_level(logging.INFO, logger="ipdb._warm"):
        assert warm.start_background() is True
        assert _wait_until(lambda: reads.value() == 1, 2), "不忙时 2 s 内应读一次"
    assert "waiting for startup refresh" not in caplog.text
    assert "starting after 0 s (refresh busy=False)" in caplog.text


def test_startup_wait_zero_keeps_old_behaviour(monkeypatch, caplog):
    """T4:上限 0 = 不等(#1130 之前的行为),刷新在跑也立即读。"""
    monkeypatch.setenv("IP_RADAR_DISK_CACHE_TIER", "1")
    monkeypatch.setenv("IP_RADAR_WARM_STARTUP_WAIT_MAX_S", "0")
    monkeypatch.setattr(warm, "refresh_busy", lambda: True)
    reads = _ReadCounter()
    monkeypatch.setattr(warm, "warm_files", reads)
    with caplog.at_level(logging.INFO, logger="ipdb._warm"):
        assert warm.start_background() is True
        assert _wait_until(lambda: reads.value() == 1, 2)
    assert "waiting for startup refresh" not in caplog.text


def test_startup_round_absorbs_pending_requests(monkeypatch, caplog):
    """T5:等待期间投来的请求被启动整读覆盖,不再紧接着重读一遍。"""
    monkeypatch.setenv("IP_RADAR_DISK_CACHE_TIER", "1")
    monkeypatch.setenv("IP_RADAR_WARM_STARTUP_WAIT_MAX_S", "30")
    busy = {"v": True}
    monkeypatch.setattr(warm, "refresh_busy", lambda: busy["v"])
    reads = _ReadCounter()
    monkeypatch.setattr(warm, "warm_files", reads)
    with caplog.at_level(logging.INFO, logger="ipdb._warm"):
        assert warm.start_background() is True
        assert _wait_until(lambda: "waiting for startup refresh"
                           in caplog.text, 2)
        warm.request_round(full=True)         # 模拟整批 done 钩子
        warm.request_round(full=True)
        warm.request_round(names=["x"])       # 模拟单源 done 钩子
        busy["v"] = False
        assert _wait_until(lambda: reads.value() == 1, 5)
    # 负向断言(卡 4 U7):启动整读应吸收等待期间的请求,不连读两遍;
    # 「不再多读」等的是不发生,只能等墙钟。整读已确完成(reads==1),
    # 重复读若会发生必紧跟其后;秒数取产品侧启动等待循环步进
    # _warm._STARTUP_POLL_S(1.0s)的 2 倍,足够 buggy 版冒头。
    _ABSORB_QUIET_PROBE_S = 2
    time.sleep(_ABSORB_QUIET_PROBE_S)
    assert reads.value() == 1, "启动整读应吸收等待期间的请求,不连读两遍"


def test_stop_during_startup_wait_skips_read(monkeypatch, caplog):
    """T6:等待中途叫停 → 线程退出且不读。"""
    monkeypatch.setenv("IP_RADAR_DISK_CACHE_TIER", "1")
    monkeypatch.setenv("IP_RADAR_WARM_STARTUP_WAIT_MAX_S", "30")
    monkeypatch.setattr(warm, "refresh_busy", lambda: True)
    reads = _ReadCounter()
    monkeypatch.setattr(warm, "warm_files", reads)
    # 卡 4 U7:等启动整读已进入(等待日志出现)替代固定 0.5s ——
    # 日志不来即红,来了就不必再等。start_background 放进 at_level 里,
    # 保证线程打等待日志时捕获级别已就位(先起线程再降级别会漏掉首条)。
    with caplog.at_level(logging.INFO, logger="ipdb._warm"):
        assert warm.start_background() is True
        wait_until(lambda: "waiting for startup refresh" in caplog.text,
                   timeout=5.0, msg="保温线程 5s 内未进入启动等待")
    warm.stop()
    warm._thread.join(timeout=10)
    assert not warm._thread.is_alive()
    assert reads.value() == 0, "叫停后不该再读"


def test_startup_wait_max_s_parsing(monkeypatch, caplog):
    """T7:旋钮解析:缺省 180;"0" = 0;小数照收;非数/负数回缺省并 warning。"""
    assert warm.startup_wait_max_s() == 180.0
    monkeypatch.setenv("IP_RADAR_WARM_STARTUP_WAIT_MAX_S", "0")
    assert warm.startup_wait_max_s() == 0.0
    monkeypatch.setenv("IP_RADAR_WARM_STARTUP_WAIT_MAX_S", "12.5")
    assert warm.startup_wait_max_s() == 12.5
    with caplog.at_level(logging.WARNING, logger="ipdb._warm"):
        monkeypatch.setenv("IP_RADAR_WARM_STARTUP_WAIT_MAX_S", "abc")
        assert warm.startup_wait_max_s() == 180.0
        monkeypatch.setenv("IP_RADAR_WARM_STARTUP_WAIT_MAX_S", "-5")
        assert warm.startup_wait_max_s() == 180.0
    assert sum("IP_RADAR_WARM_STARTUP_WAIT_MAX_S" in r.getMessage()
               for r in caplog.records) == 2


class _BlockedSource(_OkSource):
    """download 卡在 Event 上的源:钉住任务在飞窗口(refresh_busy 测用)。"""

    def __init__(self, name):
        super().__init__(name)
        self.release = threading.Event()

    def download(self, token=None):
        self.release.wait(10)


def test_refresh_busy_tracks_real_manager_task(monkeypatch):
    """T8:refresh_busy 用真任务管理器——在飞任务算在跑,终态后不算。
    #2014:改用本地 manager(公开面 enqueue_one/wait_snapshot 造任务),
    不再往生产单例的任务表里手插私有状态。"""
    import ipdb._registry as registry
    src = _BlockedSource("t1130")
    mgr = _local_manager(src)
    monkeypatch.setattr(registry, "manager", mgr)
    task = mgr.enqueue_one("t1130")
    try:
        assert warm.refresh_busy() is True
    finally:
        src.release.set()
    mgr.wait_snapshot(
        lambda s: all(t["state"] in ("done", "failed", "cancelled")
                      for t in s["tasks"]))
    assert warm.refresh_busy() is False


def test_startup_round_reads_real_files_after_refresh_idle(tmp_path,
                                                           monkeypatch,
                                                           caplog):
    """T9:小数据集真读——忙时不出现整读完成行,停下后出现「2 files」。"""
    monkeypatch.setenv("IP_RADAR_DISK_CACHE_TIER", "1")
    monkeypatch.setenv("IP_RADAR_WARM_STARTUP_WAIT_MAX_S", "30")
    # 留档索引保温(#1046)不进本用例口径:CI 全量(2026-12-25 run
    # 51706663886)里先序用例把哈希留档索引留进了会话数据目录,整读行变
    # 「3 files」顶掉下面的「2 files」等待(测试间顺序污染)。写盘审计
    # 台账查不出写入方(#1995 第四轮更正):conftest 的 _record_write_
    # target 只对 _watched_prefixes(IP_RADAR_ACCEPT_REAL_DATA=1 的环境
    # 目录 + 真 backend/data)内的路径记账,会话临时数据目录不在名单
    # 里,所以「hash-retention/ 条目 0 条」不说明有没有人写。写入方仍
    # 未定位;一条不需要线程、更值得先查的路径:_strkeys/__init__.py 重建收尾直
    # 接调 _hashretention.archive_source_keys(source),落点 source._
    # data_dir / "hash-retention"。本用例仍钉留档名单为空;test_startup
    # _round_ignores_stray_retention_index 的钉子是目前唯一的防线。
    monkeypatch.setattr(warm, "retention_index_files", lambda: [])
    a = _make_source(tmp_path, "a", with_ptr=True)
    b = _make_source(tmp_path, "b", with_ptr=True)
    files = [tmp_path / "a.lmdb.7" / "data.mdb",
             tmp_path / "b.lmdb.7" / "data.mdb"]
    monkeypatch.setattr(warm, "v4_data_files", lambda sources=None: list(files))
    busy = {"v": True}
    monkeypatch.setattr(warm, "refresh_busy", lambda: busy["v"])
    with caplog.at_level(logging.INFO, logger="ipdb._warm"):
        assert warm.start_background() is True
        assert _wait_until(lambda: "waiting for startup refresh"
                           in caplog.text, 2)
        assert "files" not in caplog.text.split("waiting for startup refresh")[-1] \
            or "ssd-cache warm: 2 files" not in caplog.text, \
            "刷新在跑的 2 s 里不该有整读完成行"
        busy["v"] = False
        # #2002:不再盯固定 5 秒的日志轮询(CI 慢机下启动轮 1 s 一次的
        # refresh_busy 轮询 + 线程调度会顶穿 5 s)。等 warm 线程首读完成
        # 的真实信号 _startup_round_done,上限对齐本用例设的启动等待上限
        # 30 s;事件置位时 warm_files 的「2 files」日志已先落(caplog 跨
        # 线程同步捕,logging 在 _round_all 返回前发出),直接断言即可。
        done = warm._startup_round_done
        assert done is not None and done.wait(30.0), \
            f"启动轮首读 30 s 内未完成(caplog.text={caplog.text!r})"
        assert "ssd-cache warm: 2 files" in caplog.text, \
            f"启动轮已结束但整读行不对(caplog.text={caplog.text!r})"
    assert "starting after" in caplog.text


def test_startup_round_ignores_stray_retention_index(tmp_path, monkeypatch,
                                                     caplog):
    """钉子(#1995 CI 顺序污染):数据目录里先被留了哈希留档索引,再跑
    T9 仍绿——修前 T9 不钉留档名单,第三份文件把整读行顶成「3 files」,\n    「2 files」等待 5 秒超时(CI run 51706663886 实红)。本用例守的是
    T9 的钉子(留档名单置空后 T9 与会话数据目录状态解耦),不是产品
    行为本身;真正要归因「哪条用例写了会话数据目录」看 conftest 写盘
    审计台账(work-log 1995 第三轮)。"""
    monkeypatch.setenv("IP_RADAR_DISK_CACHE_TIER", "1")
    monkeypatch.setenv("IP_RADAR_WARM_STARTUP_WAIT_MAX_S", "30")
    # default_root() 现读 data_dir:污染落进本用例自己的数据目录,不碰
    # 真会话目录。
    monkeypatch.setenv("IP_RADAR_DATA_DIR", str(tmp_path))
    _make_retention_root(tmp_path)
    test_startup_round_reads_real_files_after_refresh_idle(
        tmp_path, monkeypatch, caplog)
