"""#898(A12):重建 committed 事件落卷 —— <data_dir>/rebuild-log.ndjson。

容器日志有轮转上限(compose logging,#898 同票)且重建子进程 stderr 的
committed 行此前只进容器日志,证据面不持久;现每条提交事件追加一行
NDJSON 到数据卷。写点 = _sources/_lmdb._commit_lane(单/双族共用提交尾,
进程内与子进程两条车道都经它),本文件只断言落卷形状与 fail-soft 契约。
#910 起兼断言 download_failed 事件(任务级下载最终失败);#916 起兼断言
部分容忍源单家失败行(partial: true,feed 字段=家名);#920 起兼断言
全挂 raise 路径的逐家真因行(except 挂点,#921 修批提纯进
_append_partial_feed_rows 后两路径共用 helper,钉子共同覆盖)。
"""
import json
import logging
import time
from pathlib import Path

import pytest

from ipdb._rebuild_log import LOG_NAME, rebuild_log_path
from ipdb._sources._base import IpListSource

# 夹具地址用 TEST-NET 段为主、RFC1918 段为辅(198.51.100.0/24 与
# 10.0.0.0/24、10.0.0.0/16;修批 S-7 注释写实)。载入期 infra 过滤会挡
# curated 公共基础设施地址;本测试不走 registry,这些保留段不会被
# 保留地址守卫短路。
_RAW = "198.51.100.9\n198.51.100.9\n198.51.100.9\n10.0.0.0/24\n10.0.0.0/16\n"


@pytest.fixture(autouse=True)
def _clean_download_failure_throttle():
    """#910 修批 S-6:append_download_failed 的节流态是模块级内存 dict
    (_rebuild_log._recent_failures),用例间直清隔离(.clear() 不加
    monkeypatch,#557 patch 基线棘轮保持精确相等)。夹具放本文件而不放
    tests/sources/conftest.py:tests/core 的裸 ``from conftest import``
    依赖 sys.modules["conftest"] 指向 tests/conftest.py,同名 conftest 会顶掉
    它(test_download_cancel_token.py 同款注释;2026-12-06 CI「remaining
    suites whole-dir」收集期 ImportError 实锤)。"""
    import ipdb._rebuild_log as _rl

    _rl._recent_failures.clear()
    yield
    _rl._recent_failures.clear()


class _List(IpListSource):
    name, filename, fields = "rl", "rl.txt", ("is_malicious",)


def _read_entries(log):
    return [json.loads(ln) for ln in log.read_text().splitlines() if ln]


def test_committed_event_appends_parseable_ndjson(tmp_path, monkeypatch):
    """假源(本地文件 IpListSource)重建 committed → 卷上 ndjson 存在、
    逐行可解析、任务书字段齐(ts/source/store/run/family/epoch/records/
    keys/elapsed_s/build_s/commit_s/commit);再建一次追加不截断(追加写
    契约);未重新下载的 rebuild 被族级增量守卫跳过、不落行(P2-3 修批
    补真断言:守卫 = needs_convert,ptr mtime vs raw mtime)。"""
    monkeypatch.setenv("IP_RADAR_DATA_DIR", str(tmp_path))
    (tmp_path / "rl.txt").write_text(_RAW)
    s = _List(data_dir=tmp_path)
    assert s.rebuild() == 3                  # 3× 重复 /32 坍缩 1 键 + /24 + /16

    log = tmp_path / LOG_NAME
    assert log.exists()
    # 一源双族:一次重建 = v4 + v6 两条 committed 行(每条提交事件一行,
    # 与容器日志 committed 行同粒度,#670 同源)。
    entries = _read_entries(log)
    assert len(entries) == 2
    assert sorted(e["family"] for e in entries) == [4, 6]
    for e in entries:
        for key in ("ts", "source", "store", "run", "family", "epoch",
                    "records", "keys", "elapsed_s", "build_s", "commit_s",
                    "commit", "event"):
            assert key in e, key
        assert isinstance(e["ts"], (int, float)) and e["ts"] > 0
        # #910:committed 行补 event 字段(读取端对无 event 的历史行按
        # committed 处理,向后兼容)。
        assert e["event"] == "committed"
        # source = 注册源名(commit_dual_family 从 owner.name 透传,#898
        # 修批 P2-1);store = lane.base.name = 库名(v6 腿带 .v6 后缀)。
        assert e["source"] == "rl"
        assert e["store"] in ("rl.txt.lmdb", "rl.txt.v6.lmdb")
        assert isinstance(e["run"], float)
        # 同一次重建两族行 run 同值(build 起点单调钟),可配对。
        assert len({e["run"] for e in entries}) == 1
        assert e["records"] == (5 if e["family"] == 4 else 0)  # 流式行数(rows 口径;夹具无 v6 → v6 腿 0 行空库提交)
        assert e["keys"] == (3 if e["family"] == 4 else 0)     # 实际键数(坍缩后)
        assert e["elapsed_s"] >= 0 and isinstance(e["elapsed_s"], float)
        assert e["build_s"] >= 0 and e["commit_s"] >= 0
        assert isinstance(e["commit"], str) and e["commit"]
    epoch0 = entries[0]["epoch"]

    # 未重新下载(raw 未换)的 rebuild:族级增量守卫(needs_convert,
    # ptr mtime 新于 raw mtime)判已收敛 → 无提交事件、不落行(P2-3
    # 修批:此前只是注释声称,现补真断言)。
    assert s.rebuild() == 3
    assert len([ln for ln in log.read_text().splitlines() if ln]) == 2

    # raw 变更后再建:追加两行,不覆盖(证据永不灭失);纪元推进。
    # 注意口径:守卫是 mtime 制——重新下载即使内容相同也提交也落行。
    (tmp_path / "rl.txt").write_text(_RAW + "203.0.113.77\n")
    assert s.rebuild() == 4
    lines = [ln for ln in log.read_text().splitlines() if ln]
    assert len(lines) == 4
    new = [json.loads(ln) for ln in lines[2:]]
    assert all(e["epoch"] > epoch0 for e in new)
    assert sorted(e["records"] for e in new) == [0, 6]


def test_write_failure_does_not_break_rebuild(tmp_path, monkeypatch, caplog):
    """写失败只记日志不影响重建(任务书契约):把日志路径占成目录 →
    open("a") 必炸,重建照常成功返回键数,且有 fail-soft warning 一行
    (修批 S-2:caplog 钉住,区分「降级成功」与「接线根本没调」)。"""
    monkeypatch.setenv("IP_RADAR_DATA_DIR", str(tmp_path))
    (tmp_path / LOG_NAME).mkdir()            # 占位:路径存在但是目录
    (tmp_path / "rl.txt").write_text(_RAW)
    s = _List(data_dir=tmp_path)
    with caplog.at_level(logging.WARNING):
        assert s.rebuild() == 3              # 不 raise、返回值正确
    assert any("rebuild-log append failed" in r.message for r in caplog.records)
    assert rebuild_log_path() == tmp_path / LOG_NAME


def test_append_import_error_does_not_break_rebuild(
        tmp_path, monkeypatch, caplog):
    """修批 P2-2 变异钉:append_committed 本身抛 ImportError(import/
    VERSION 读取失败形态)也不穿出提交路径——重建照常返回键数。"""
    import ipdb._rebuild_log as rl

    monkeypatch.setenv("IP_RADAR_DATA_DIR", str(tmp_path))
    (tmp_path / "rl.txt").write_text(_RAW)
    s = _List(data_dir=tmp_path)

    def _boom(_entry):
        raise ImportError("no _rebuild_log")

    monkeypatch.setattr(rl, "append_committed", _boom)
    with caplog.at_level(logging.WARNING):
        assert s.rebuild() == 3              # 提交路径不穿出
    assert any("rebuild-log append failed" in r.message for r in caplog.records)


def test_registered_source_name_reaches_ndjson(tmp_path, monkeypatch):
    """修批 P2-1 反向钉:不走 IpListSource.rebuild 的直调链(无 source_name)
    时 ndjson source 回落库名——回落契约本身也是契约。"""
    from ipdb._sources import _lmdb

    monkeypatch.setenv("IP_RADAR_DATA_DIR", str(tmp_path))
    base = tmp_path / "direct.txt.lmdb"
    n = _lmdb.rebuild_lmdb([("203.0.113.9", {"is_malicious": True})], base,
                           on_commit=lambda *_: None, ip_version=4)
    assert n == 1
    (entry,) = _read_entries(tmp_path / LOG_NAME)
    assert entry["source"] == "direct.txt.lmdb"   # 无源名 → 回落库名
    assert entry["store"] == "direct.txt.lmdb"


# ── #910:下载失败行落卷(download_failed 事件)──


class _FailSource:
    """download 恒炸的最小源(重试在各源内部包装,已耗尽后才到任务面
    ——挂点 _tasks._run_task 的 except,故假源直接从 download 抛 =
    模拟「最终失败」形态)。"""

    def __init__(self, exc, name="failsrc"):
        self.name = name
        self.url = "https://feeds.example.com/list.txt?token=SECRET"
        self.filename = f"{name}.txt"
        self._lmdb_base = Path(f"/data/{self.filename}.lmdb")  # 名字面只读
        self._exc = exc

    def download(self, token=None):
        raise self._exc


def _run_one_download_failure(tmp_path, monkeypatch, source):
    """经 UpdateManager._run_task 真挂点跑一个下载失败任务,等终态。"""
    import threading

    from ipdb._tasks import UpdateManager

    monkeypatch.setenv("IP_RADAR_DATA_DIR", str(tmp_path))
    mgr = UpdateManager(
        resolve_source=lambda n: source if n == source.name else None,
        lock_for=lambda n: threading.Lock(), concurrency=1)
    mgr.enqueue_one(source.name)
    assert mgr.wait_snapshot(
        lambda s: all(tk["state"] in ("done", "failed", "cancelled")
                      for tk in s["tasks"]), timeout=5)
    return mgr


def _wait_log_record(caplog, needle, timeout=5):
    """轮询等 caplog 出现含 needle 的记录(#1592):挂点的落卷与 warning
    在 _set_state(终态)之后同线程执行(见 _wait_rows 同款理由)——
    wait_snapshot 醒来时 worker 可能还没走到 warning,立即断言
    caplog.records 是竞态读(CI 慢机上 run 50243741384 attempt1 的
    assert False 实锤),必须等记录面,不拿终态当落日志信号。"""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if any(needle in r.message for r in caplog.records):
            return True
        time.sleep(0.02)
    return any(needle in r.message for r in caplog.records)


def _wait_rows(log, n, timeout=5):
    """轮询等 ndjson 至少 n 行。#910 挂点的落卷在 _set_state(终态)之后
    同线程执行——wait_snapshot 醒来时行可能还差半拍,不能拿终态当落卷
    信号,必须直接等文件面。"""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        rows = _read_entries(log) if log.exists() else []
        if len(rows) >= n:
            return rows
        time.sleep(0.02)
    return _read_entries(log) if log.exists() else []


def test_download_failed_rows_fields_and_throttle(tmp_path, monkeypatch):
    """#910 主用例:连接错误 / 403 各落一行且字段齐(ts/event/source/
    store/family/host/status/retries/elapsed_s);url 只记主机名不落
    token 查询串(redact_url 同款红线,2026-10-08 C 批;修批 S-7:
    #159 是路径段 Auth-Key/_mask_secret,另一件事);同
    (event, source, host, status, exit_code) 节流窗内只一行(修批
    S-5:轮询 1 秒行数
    保持 1,去 sleep 定长);committed 行不受影响(另行落、
    event=committed);节流过期方向(修批 P2-1):回拨陈键再跑同键 →
    新落一行,陌生陈键被顺手清掉。
    #1940 P2-2 口径统一(逐行核对后写实):任务级行不带 error_tail
    ——异常文案只进 WARNING 与 task.error;尾摘只在单家 partial 行
    (#916)与 rebuild_failed 行(#1628)。断言钉 error_tail 不在行上。"""
    import urllib.error

    import ipdb._rebuild_log as rl

    _run_one_download_failure(tmp_path, monkeypatch,
                              _FailSource(ConnectionError("refused")))
    log = tmp_path / LOG_NAME
    (conn_row,) = _wait_rows(log, 1)
    assert log.exists()
    assert conn_row["event"] == "download_failed"
    for key in ("ts", "source", "store", "family", "host", "status",
                "retries", "elapsed_s"):
        assert key in conn_row, key
    assert conn_row["source"] == "failsrc"
    assert conn_row["store"] == "failsrc.txt.lmdb"
    assert conn_row["family"] is None      # 下载相位无单族语义(注释口径)
    assert conn_row["host"] == "feeds.example.com"
    assert "SECRET" not in log.read_text()   # 完整 URL/token 不落盘
    assert conn_row["status"] == "ConnectionError"   # 非HTTP 异常 → 类名
    assert conn_row["retries"] is None      # 任务面拿不到重试数(注释口径)
    assert conn_row["elapsed_s"] >= 0
    assert "partial" not in conn_row and "feed" not in conn_row
    assert "error_tail" not in conn_row   # #1940 P2-2:任务级行不带异常文案
    # #916:全挂路径只有任务级一行,不重复落 partial 行。

    # S-4 记账在写成功之后,与行可见性差半拍:先等键入账,再跑同键失败
    # (否则 #2 的节流检查会越过 #1 的记账,多写一行重复证据 —— 生产
    # 最坏多一行可接受,测试要钉住的是节流本身)。
    conn_key = ("download_failed", "failsrc", "feeds.example.com",
                "ConnectionError", "None")
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline and conn_key not in rl._recent_failures:
        time.sleep(0.02)
    assert conn_key in rl._recent_failures, rl._recent_failures

    # 节流:同键窗口内再失败 → 不追加行。轮询
    # 1 秒确认行数保持 1、无迟到的行(修批 S-5,去 sleep(0.3) 定长窗)。
    _run_one_download_failure(tmp_path, monkeypatch,
                              _FailSource(ConnectionError("refused")))
    deadline = time.monotonic() + 1.0
    while time.monotonic() < deadline:
        assert len(_read_entries(log)) == 1
        time.sleep(0.05)

    # status 变了(403)→ 节流键不同,新落一行,status = HTTPError.code。
    _run_one_download_failure(tmp_path, monkeypatch,
                              _FailSource(
                                  urllib.error.HTTPError(
                                      "https://feeds.example.com/list.txt",
                                      403, "Forbidden", None, None)))
    rows = _wait_rows(log, 2)
    assert len(rows) == 2
    assert rows[1]["status"] == 403

    # committed 行不受影响:同一卷上真重建一行,两类 event 并存、互不串。
    (tmp_path / "rl.txt").write_text(_RAW)
    s = _List(data_dir=tmp_path)
    assert s.rebuild() == 3
    events = [e["event"] for e in _wait_rows(log, 4)]
    assert events.count("download_failed") == 2
    assert events.count("committed") == 2          # 一源双族两条提交行

    # 节流过期方向(修批 P2-1):failsrc 键回拨到窗外(直改字典,不
    # 用 setattr —— patch 基线棘轮 #557),同键再失败 → 新落一行;
    # 顺手清窗外旧键:塞一个陌生陈键,被一并清掉。
    rl._recent_failures[("download_failed", "failsrc",
                         "feeds.example.com", "ConnectionError",
                         "None")] = (
        time.monotonic() - (rl._THROTTLE_S + 1))
    stale_key = ("download_failed", "ghostsrc", "ghost.example.com",
                 "TimeoutError", "None")
    rl._recent_failures[stale_key] = time.monotonic() - (rl._THROTTLE_S + 1)
    _run_one_download_failure(tmp_path, monkeypatch,
                              _FailSource(ConnectionError("refused")))
    rows = _wait_rows(log, 5)
    assert len(rows) == 5
    assert sum(e["event"] == "download_failed" for e in rows) == 3
    assert rows[-1]["status"] == "ConnectionError"
    # 记账/清扫在写成功之后(S-4),与行可见性差半拍 —— 轮询等清扫落地,
    # 不拿行数当记账信号(与 _wait_rows 同款理由)。
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline and stale_key in rl._recent_failures:
        time.sleep(0.02)
    assert stale_key not in rl._recent_failures, rl._recent_failures  # 陈账被清


def test_download_failed_append_blowup_does_not_break_task(
        tmp_path, monkeypatch, caplog):
    """fail-soft 变异钉:_tasks 挂点整段 try(含 import)——
    append_download_failed 本身炸也不穿出任务收尾,任务照常落
    failed/download(修批 S-3 补终态与失败分类断言),worker 还活着
    (再入队一个任务照常到达终态)。删挂点 try/except 的变异 → 本用例
    红(warning 断言先红,且后续任务无人跑)。"""
    import ipdb._rebuild_log as rl

    def _boom(_entry):
        raise ImportError("no rebuild log")

    monkeypatch.setattr(rl, "append_download_failed", _boom)
    with caplog.at_level(logging.WARNING):
        mgr = _run_one_download_failure(
            tmp_path, monkeypatch, _FailSource(ConnectionError("refused")))
    # #1592:等记录面(见 _wait_log_record),不拿终态当落日志信号。
    assert _wait_log_record(caplog, "rebuild-log append failed"), [
        r.getMessage() for r in caplog.records
    ]  # review-1595 P2:红时带现值,分清「没发」还是「没走到」
    # 修批 S-3:任务终态与失败分类正确(落卷炸了不改变任务面口径)。
    (tk,) = mgr.snapshot()["tasks"]
    assert mgr.task_state(tk["id"]) == "failed"
    assert mgr.task_failure_kind(tk["id"]) == "download"
    # worker 还活着:再入队一个任务,照常到达终态。
    with caplog.at_level(logging.WARNING):
        mgr.enqueue_one("failsrc")
        snap = mgr.wait_snapshot(
            lambda s: s["tasks"] and s["tasks"][0]["state"] == "failed",
            timeout=5)
    assert snap["tasks"][0]["state"] == "failed"


class _PartialSource:
    """部分容忍源形态(#916 主形态;修批 P1-1 时曾钉「不落卷」,当时
    单家失败确实不经挂点,#916 起契约反转):download 正常返回,单家
    feed 失败只记 last_partial_failure / last_partial_errors(值形同
    源侧 error_tail(e),如 cloud_ranges.py:367),任务面 done ——
    #916 挂点把失败家逐个落 partial: true 行。"""

    def __init__(self, name="partialsrc", failing=("feed_b",),
                 errors=None,
                 url="https://feeds.example.com/multi.txt"):
        self.name = name
        self.url = url
        self.filename = f"{name}.txt"
        self._lmdb_base = Path(f"/data/{self.filename}.lmdb")  # 名字面只读
        self.last_partial_failure = list(failing)
        self.last_partial_errors = dict(errors or {})

    def download(self, token=None):
        pass                                     # 一成一败/全成:不 raise

    def rebuild(self, progress=None):
        return 0


def test_partial_feed_failure_one_row_per_feed(tmp_path, monkeypatch):
    """#916 主用例(两 feed 一成一败):恰一行 download_failed 且
    partial: true、feed 对;行形 = 任务书最少集(ts/source/store/
    family/host/status/feed/partial/error_tail/retries/elapsed_s),
    family/host/status 恒 null;尾摘里带 token 的 URL 脱敏后落盘
    (redact_url 同红线,2026-10-08 C 批)且截 200 字;任务面契约不变:
    done + partial_failure 快照(#880)。"""
    import threading

    from ipdb._tasks import UpdateManager

    monkeypatch.setenv("IP_RADAR_DATA_DIR", str(tmp_path))
    src = _PartialSource(
        failing=("feed_b",),
        errors={"feed_b": "HTTP Error 403: Forbidden for "
                "https://x.example/y?token=abc (tail)"})
    mgr = UpdateManager(
        resolve_source=lambda n: src if n == src.name else None,
        lock_for=lambda n: threading.Lock(), concurrency=1)
    mgr.enqueue_one(src.name)
    snap = mgr.wait_snapshot(
        lambda s: all(tk["state"] in ("done", "failed", "cancelled")
                      for tk in s["tasks"]), timeout=5)
    (tk,) = snap["tasks"]
    assert tk["state"] == "done"
    assert tk["partial_failure"] == ["feed_b"]   # #880 快照契约不变
    log = tmp_path / LOG_NAME
    rows = _wait_rows(log, 1)
    (row,) = rows
    assert row["event"] == "download_failed"
    assert row["partial"] is True
    assert row["feed"] == "feed_b"
    assert row["source"] == "partialsrc"
    assert row["store"] == "partialsrc.txt.lmdb"
    assert row["family"] is None and row["host"] is None
    assert row["status"] is None and row["retries"] is None
    assert isinstance(row["ts"], (int, float)) and row["elapsed_s"] >= 0
    assert "abc" not in log.read_text()          # token 不落盘
    assert row["error_tail"] == ("HTTP Error 403: Forbidden for "
                                 "https://x.example/y?q=REDACTED (tail)")


def test_partial_all_success_no_rows(tmp_path, monkeypatch):
    """#916 边界:全成(download 正常返回、无部分失败)→ 零行——
    挂点只以 partial_failure 列表为准,不全源落行。"""
    src = _PartialSource(failing=(), errors={})
    _run_one_download_failure(tmp_path, monkeypatch, src)   # 助手名沿用:跑一个任务到终态
    log = tmp_path / LOG_NAME
    assert not log.exists() or not _read_entries(log)


def test_partial_empty_failure_list_stale_errors_no_rows(
        tmp_path, monkeypatch):
    """#916 防旧值钉:partial_failure 为空列表而 partial_errors 仍有
    旧值(源在 raise 路径/上一轮留下的形态)→ 零行——列表为空时
    partial_errors 只供尾摘,不当落行依据。"""
    src = _PartialSource(failing=[], errors={"stale_feed": "old tail"})
    _run_one_download_failure(tmp_path, monkeypatch, src)
    log = tmp_path / LOG_NAME
    assert not log.exists() or not _read_entries(log)


def test_partial_feed_rows_two_feeds_two_rows(tmp_path, monkeypatch):
    """#916 节流键含 feed 占位:一轮两家 → 两行(各自成键,互不吞;
    变异钉:节流键去 feed → 两家坍缩同键,第二条被节流吞掉,本用例红)。"""
    src = _PartialSource(name="psrc", failing=("f1", "f2"),
                         errors={"f1": "boom f1", "f2": "boom f2"})
    _run_one_download_failure(tmp_path, monkeypatch, src)
    log = tmp_path / LOG_NAME
    rows = _wait_rows(log, 2)
    assert sorted(e["feed"] for e in rows) == ["f1", "f2"]
    assert all(e["partial"] is True for e in rows)


def test_partial_feed_tail_none_and_truncated(tmp_path, monkeypatch):
    """#916 评审 P2-1 两枚钉:①家在 partial_failure 里但没有尾摘
    (生产真路径 = blocklist_de 的锚门伪家名 "all",刻意不进尾摘映射)
    → 行照落、error_tail 为 None(去掉 `or None` 会落空串,红);
    ②尾摘超 200 字 → 截断(去掉 [:200] 红),同轮两行都落。"""
    src = _PartialSource(
        name="psrc", failing=("all", "loud"),
        errors={"loud": "x" * 5000})
    _run_one_download_failure(tmp_path, monkeypatch, src)
    log = tmp_path / LOG_NAME
    rows = _wait_rows(log, 2)
    by_feed = {e["feed"]: e for e in rows}
    assert by_feed["all"]["error_tail"] is None
    assert len(by_feed["loud"]["error_tail"]) == 200


def test_partial_feed_rows_throttled_same_feed(tmp_path, monkeypatch):
    """#916 节流:同家 10 分钟内两轮 → 一行(键 = (source, feed,
    status=None))。记账在写成功之后(S-4 同款),两轮之间先轮询等键
    入账再跑第二轮,否则节流检查越过未落的记账会多写一行(修批坑 3
    同款);第二轮后轮询 1 秒行数保持 1(S-5 同款去 sleep)。"""
    import ipdb._rebuild_log as rl

    src = _PartialSource(name="psrc", failing=("f1",),
                         errors={"f1": "boom f1"})
    _run_one_download_failure(tmp_path, monkeypatch, src)
    log = tmp_path / LOG_NAME
    (row,) = _wait_rows(log, 1)
    assert row["feed"] == "f1" and row["partial"] is True
    # 等键入账(写成功后记账),再跑第二轮。
    want_key = ("download_failed", "psrc", "f1", str(None), "None")
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline and want_key not in rl._recent_failures:
        time.sleep(0.02)
    assert want_key in rl._recent_failures, rl._recent_failures
    # 第二轮:同家窗内 → 不追加;轮询 1 秒行数保持 1。
    _run_one_download_failure(tmp_path, monkeypatch, src)
    deadline = time.monotonic() + 1.0
    while time.monotonic() < deadline:
        assert len(_read_entries(log)) == 1
        time.sleep(0.05)


# ── #920:全挂 raise 时各家真因也落卷(except 分支逐家 partial 行)──


class _WholesaleSource(_FailSource):
    """全挂形态(#920;_FailSource 是 download 恒 raise 的任务级最小源,
    这里叠上部分容忍源的证据字段):download 整体 raise(容错汇总后
    仍全败的聚合源,如 13 家全 403 的形态),同时带 last_partial_
    failure/last_partial_errors 本轮真因清单 → 挂点除任务级行外逐家
    落 partial: true 行。"""

    def __init__(self, exc, failing, errors=None, name="wsrc"):
        super().__init__(exc, name=name)
        self._failing = list(failing)
        self._errors = dict(errors or {})

    def download(self, token=None):
        # #920 修批 P2-1:清单覆写挪进 download(与 13 家真源同形 ——
        # 每轮重新绑定;挂点的 _pf0 身份守卫以 download 前为基线,
        # 构造期静态赋值会被守卫当残留拦掉,原写法在修批后零行)。
        self.last_partial_failure = list(self._failing)
        self.last_partial_errors = dict(self._errors)
        raise self._exc


def test_wholesale_failure_task_row_plus_per_feed_rows(
        tmp_path, monkeypatch):
    """#920 主用例:两家全挂(download raise)→ 恰 3 行:1 行任务级
    (无 partial 键,status = 异常类名)在前 + 2 行单家(partial: true、
    feed 对、尾摘脱敏;family/host/status/retries null)。行序钉住:
    任务级行是最终收敛点,先落;单家行节流键 (source, feed, None) 与
    任务级与单家行各键互不影响。0 家成功路径不存在(13 家
    全挂时都 raise,评审 #918 已核),无假用例。"""
    src = _WholesaleSource(
        ConnectionError("refused"), failing=("f1", "f2"),
        errors={"f1": "boom f1 https://x.example/y?token=abc",
                "f2": "boom f2"})
    _run_one_download_failure(tmp_path, monkeypatch, src)
    log = tmp_path / LOG_NAME
    rows = _wait_rows(log, 3)
    assert len(rows) == 3
    # 任务级行(#910 原契约不变):行首、无 partial/feed 键、host 来自
    # url(redact_url 同款只记主机名)、status = 非HTTP 异常类名。
    task_row = rows[0]
    assert "partial" not in task_row and "feed" not in task_row
    assert task_row["host"] == "feeds.example.com"
    assert task_row["status"] == "ConnectionError"
    assert "SECRET" not in log.read_text()
    # 单家两行:partial: true、feed 对、尾摘脱敏截断、null 四件套。
    feed_rows = {r["feed"]: r for r in rows[1:]}
    assert sorted(feed_rows) == ["f1", "f2"]
    for feed, row in feed_rows.items():
        assert row["event"] == "download_failed"
        assert row["partial"] is True
        assert row["source"] == "wsrc"
        assert row["store"] == "wsrc.txt.lmdb"
        assert row["family"] is None and row["host"] is None
        assert row["status"] is None and row["retries"] is None
    assert feed_rows["f1"]["error_tail"] == (
        "boom f1 https://x.example/y?q=REDACTED")   # token 不落盘
    assert feed_rows["f2"]["error_tail"] == "boom f2"
    # #920 修批 S-1:单家行与任务级行共用同值 elapsed_s(同轮精确配
    # 对键);ts 单调不早于任务级行。
    assert feed_rows["f1"]["elapsed_s"] == task_row["elapsed_s"]
    assert feed_rows["f2"]["elapsed_s"] == task_row["elapsed_s"]
    assert all(r["ts"] >= task_row["ts"] for r in rows[1:])


def test_wholesale_malformed_url_tail_drops_only_that_feed(
        tmp_path, monkeypatch):
    """#920 修批 P2-3 钉 + #927 S-1 改口径重钉:helper 自 #927 起改调
    redact_url_in_text,打码失败兜底在该函数内部整段抹 <url>(#925
    评审 P2-1 同式)——畸形 URL(redact_url → urlsplit 抛 ValueError)
    不再丢整段尾摘(旧口径 error_tail None),改为尾摘里的 URL 段抹
    <url>、行照落;同轮后面的家不连坐(fail-soft 按家契约不变)。变
    异①:helper 改回本地正则+去兜底,本用例红。"""
    src = _WholesaleSource(
        ConnectionError("refused"), failing=("bad", "good"),
        errors={"bad": "boom http://[::1",     # 畸形 IPv6 字面量
                "good": "boom good"})
    _run_one_download_failure(tmp_path, monkeypatch, src)
    log = tmp_path / LOG_NAME
    rows = _wait_rows(log, 3)
    by_feed = {r["feed"]: r for r in rows[1:]}
    assert by_feed["bad"]["error_tail"] == "boom <url>"   # URL 段抹占位符
    assert by_feed["good"]["error_tail"] == "boom good"   # 后家不连坐


def test_wholesale_per_feed_rows_throttle_window_and_new_feed(
        tmp_path, monkeypatch):
    """#920 节流互不影响钉:同一 source 10 分钟内第二次全挂(同两家)
    → 任务级行被节流(键 = 下载失败五元组)、单家行也按窗节流
    (键 = (source, feed, None)),零新行 —— 同窗重试又全挂单家行去重
    是既定行为;换成不同 feed 名再挂 → 任务级仍被节流、新家的单家行
    落(键不同)。两轮之间先轮询等两类键入账(记账在写成功之后,
    S-4 同款),否则节流检查越过未落的记账会多写一行。"""
    import ipdb._rebuild_log as rl

    src = _WholesaleSource(
        ConnectionError("refused"), failing=("f1",),
        errors={"f1": "boom f1"})
    _run_one_download_failure(tmp_path, monkeypatch, src)
    log = tmp_path / LOG_NAME
    rows = _wait_rows(log, 2)          # 任务级 1 + 单家 1
    assert len(rows) == 2
    # 等两类键都入账,再跑第二轮。
    task_key = ("download_failed", "wsrc", "feeds.example.com",
                "ConnectionError", "None")
    feed_key = ("download_failed", "wsrc", "f1", str(None), "None")
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline and not (
            task_key in rl._recent_failures
            and feed_key in rl._recent_failures):
        time.sleep(0.02)
    assert task_key in rl._recent_failures, rl._recent_failures
    assert feed_key in rl._recent_failures, rl._recent_failures
    # 第二轮:同源同两家,窗内 → 任务级与单家都被节流,轮询 1 秒零新行。
    _run_one_download_failure(tmp_path, monkeypatch, src)
    deadline = time.monotonic() + 1.0
    while time.monotonic() < deadline:
        assert len(_read_entries(log)) == 2
        time.sleep(0.05)
    # 第三轮:换 feed 名 → 任务级键同仍节流,新家键不同落一行。
    src2 = _WholesaleSource(
        ConnectionError("refused"), failing=("f2",),
        errors={"f2": "boom f2"}, name="wsrc")
    _run_one_download_failure(tmp_path, monkeypatch, src2)
    rows = _wait_rows(log, 3)
    assert len(rows) == 3
    assert rows[-1]["partial"] is True and rows[-1]["feed"] == "f2"
    # 任务级仍被节流:全程恰 1 行任务级(无 partial 键,host 面),前
    # 两行(第 1 轮)原样,第 3 轮只新增新家的单家行。
    assert sum("partial" not in r for r in rows) == 1


# ── #920 修批 P2-4:真源经真挂点(本票核心前提的钉)──


def test_wholesale_real_echelon_source_through_hook(tmp_path, monkeypatch):
    """#920 修批 P2-4:真源(echelon:两阶段 + 全量空门 fail-closed 形)
    经真挂点。第一轮单标签失败(download 正常返回 → #916 挂点落单家
    行);清节流后第二轮全抛(整源 raise → #920 挂点落任务级行 + 逐家
    行)。公开名 patch download_file,不碰 #557 patch 基线。echelon 的
    清单覆写在 fail-closed 判空之前(修批 P1-1),raise 路径读到本轮
    真因。"""
    from unittest.mock import patch

    import ipdb._rebuild_log as rl

    from ipdb._sources.echelon import EchelonSource

    src = EchelonSource(tmp_path, selected_tags=["ssh-bruteforcer", "tls"])

    def dl_round1(url, dest, token=None, headers=None, **kw):
        if url.endswith("/tls"):
            raise RuntimeError("boom tls")
        Path(dest).write_bytes(b"1.2.3.4\n")

    with patch("ipdb._sources.echelon.download_file", side_effect=dl_round1):
        _run_one_download_failure(tmp_path, monkeypatch, src)
    log = tmp_path / LOG_NAME
    rows = _wait_rows(log, 1)
    assert rows[0]["partial"] is True and rows[0]["feed"] == "tls"
    # 清节流:第二轮单家键 (source, feed, None) 与第一轮 tls 行同键,
    # 不清会被窗内去重吞掉(节流语义由 #916/#920 既有用例钉,本用例
    # 只钉挂点接线,不重复钉节流)。
    rl._recent_failures.clear()
    # 第二轮:全抛 → 整源 raise(fail-closed),#920 任务级行 + 逐家行。
    with patch("ipdb._sources.echelon.download_file",
               side_effect=RuntimeError("boom all")):
        _run_one_download_failure(tmp_path, monkeypatch, src)
    # 真源 download 成功后还会走 rebuild(第一轮 committed 行同卷),
    # 只取 download_failed 行断言(#910/#916/#920 三类)。
    rows = _wait_rows(log, 6)
    dl_rows = [r for r in rows if r.get("event") == "download_failed"]
    assert len(dl_rows) == 4   # 第 1 轮 tls 单家 + 第 2 轮任务级 + 两家
    task_row = dl_rows[1]
    assert "partial" not in task_row
    assert task_row["host"] is None           # echelon url = ""(S-4 读数)
    assert task_row["status"] == "RuntimeError"
    feed_rows = {r["feed"]: r for r in dl_rows[2:]}
    assert sorted(feed_rows) == ["ssh-bruteforcer", "tls"]
    assert all(r["partial"] is True and r["store"] == "echelon.lmdb"
               for r in feed_rows.values())
    assert feed_rows["ssh-bruteforcer"]["error_tail"] == "boom all"
    assert feed_rows["tls"]["error_tail"] == "boom all"
    # 修批 S-1:单家行与任务级行 elapsed_s 同值(精确配对键)。
    assert all(r["elapsed_s"] == task_row["elapsed_s"]
               for r in feed_rows.values())


def test_wholesale_real_rir_delegated_all_raise(tmp_path, monkeypatch):
    """#920 修批 P2-4 补钉:多 feed 形真源(rir_delegated,五 RIR)
    download_file 全抛 → 任务级行(host None:url=None 的多 host 形)
    + 5 行单家,feed = RIR 名(_BASE 键序即循环序)。"""
    from unittest.mock import patch

    from ipdb._sources.rir_delegated import RirDelegatedSource, _BASE

    src = RirDelegatedSource(tmp_path)
    with patch("ipdb._sources.rir_delegated.download_file",
               side_effect=RuntimeError("boom rir")):
        _run_one_download_failure(tmp_path, monkeypatch, src)
    log = tmp_path / LOG_NAME
    rows = _wait_rows(log, 6)
    assert "partial" not in rows[0]
    assert rows[0]["host"] is None
    assert rows[0]["status"] == "RuntimeError"
    feed_rows = {r["feed"]: r for r in rows[1:]}
    assert sorted(feed_rows) == sorted(_BASE)
    assert all(r["partial"] is True and r["store"] == "rir_delegated.lmdb"
               for r in feed_rows.values())
    assert all(r["error_tail"] == "boom rir" for r in feed_rows.values())


class _StaleListSource(_FailSource):
    """OSError 路径形态(修批 P2-1 守卫钉):上一轮的残留清单在构造期
    静态挂在源上,本轮 download 在覆写清单之前就炸(mkdir 失败/盘满/
    旧文件读取同形)→ 挂点读到的清单对象 == _pf0 基线 → 零行,不拿
    旧账当本轮真因(回声不是印证)。download 继承 _FailSource(直接
    raise,不覆写清单)。"""

    def __init__(self, exc, failing, errors=None, name="stalesrc"):
        super().__init__(exc, name=name)
        self.last_partial_failure = list(failing)
        self.last_partial_errors = dict(errors or {})


def test_wholesale_stale_list_not_relogged(tmp_path, monkeypatch):
    """#920 修批 P2-1 守卫钉:挂点读到的清单对象未变(残留)→ 恰 1 行
    任务级、零单家行 —— 守卫去掉(_pf is not _pf0 判断删掉)本用例红。"""
    src = _StaleListSource(ConnectionError("disk full"), failing=("stale",),
                           errors={"stale": "old round tail"})
    _run_one_download_failure(tmp_path, monkeypatch, src)
    log = tmp_path / LOG_NAME
    (row,) = _wait_rows(log, 1)
    # 轮询 0.5 秒行数保持 1(单家行若被误落会晚于任务级行半拍)。
    deadline = time.monotonic() + 0.5
    while time.monotonic() < deadline:
        assert len(_read_entries(log)) == 1
        time.sleep(0.05)
    assert "partial" not in row


# ── #927 S-5:双 URL 源 v4 挂端到端钉(真源 x4bnet_vpn)──


def test_x4bnet_v4_failure_records_redacted_partial_row(tmp_path, monkeypatch):
    """#927 S-5 端到端钉:真源 x4bnet_vpn 的 v4 下载挂(公开名
    ``urllib.request.urlopen`` 打桩抛带 token URL 的普通 OSError——真
    _http_get 跑过,普通 OSError 非 is_retryable 立刻上抛;不碰
    ``src._http_get`` 私名,#557 基线 191 不动)→ 经 UpdateManager 真挂点
    跑一次下载任务 → 任务级 download_failed 行之后有一条 partial: true、
    feed: "v4" 的单家行,error_tail 非 None 且不含 token 明文(源侧
    #922 redact_url_in_text 先自脱敏,#927 起 helper 侧同款再过一遍,
    幂等双保险;helper 回退本地正则+去兜底的变异由 core 侧畸形 URL
    既有用例与本例共同抓红)。"""
    import urllib.request

    from ipdb._sources.x4bnet_vpn import X4BNetVPNSource

    token_url = X4BNetVPNSource.url + "?token=SECRET927"

    def _boom(req, timeout=None):
        raise OSError(f"connection reset mid-body from {token_url}")

    monkeypatch.setattr(urllib.request, "urlopen", _boom)
    src = X4BNetVPNSource(data_dir=tmp_path)
    _run_one_download_failure(tmp_path, monkeypatch, src)
    log = tmp_path / LOG_NAME
    rows = _wait_rows(log, 2)
    dl_rows = [r for r in rows if r.get("event") == "download_failed"]
    assert len(dl_rows) == 2
    task_row, partial_row = dl_rows
    assert "partial" not in task_row          # 任务级行在前(#920 挂点序)
    assert task_row["status"] == "OSError"
    assert partial_row["partial"] is True
    assert partial_row["feed"] == "v4"
    assert partial_row["store"] == "x4bnet_vpn.txt.lmdb"
    assert partial_row["host"] is None and partial_row["status"] is None
    assert partial_row["error_tail"]          # 非 None(整段抹 <url> 兜底)
    assert "SECRET927" not in partial_row["error_tail"]
    assert "SECRET927" not in log.read_text()  # 全卷无 token 明文


# ── #1628:建库/解析失败落卷(rebuild_failed 事件)──


class _BuildFailSource:
    """download 正常、rebuild 恒炸的最小源(建库/解析崩溃形态:
    崩溃此前只活在容器日志,#1628 起任务面挂点补 rebuild_failed 行)。"""

    def __init__(self, name="buildfail", exc=None):
        self.name = name
        self.url = "https://feeds.example.com/list.txt"
        self.filename = f"{name}.txt"
        self._lmdb_base = Path(f"/data/{self.filename}.lmdb")  # 名字面只读
        self._exc = exc or RuntimeError("boom parse")

    def download(self, token=None):
        pass

    def rebuild(self, progress=None):
        raise self._exc


def test_rebuild_failed_row_on_build_crash(tmp_path, monkeypatch):
    """#1628 主用例:进程内车道建库崩溃 → 任务 failed/rebuild(既有
    口径不变)+ 卷上恰一行 event=rebuild_failed,字段齐(ts/source/
    store/family/host/status/exit_code/error_tail/retries/elapsed_s):
    status=异常类名、exit_code=None(进程内无退出码)、尾摘 = 异常
    文本(带 token 的 URL 过 redact_url_in_text 脱敏)、family/host/
    retries 恒 null(同 download_failed 单家行口径)。"""
    import threading

    from ipdb._tasks import UpdateManager

    monkeypatch.setenv("IP_RADAR_DATA_DIR", str(tmp_path))
    src = _BuildFailSource(
        exc=RuntimeError("parse blew up at https://x.example/y?token=SEC1628"))
    mgr = UpdateManager(
        resolve_source=lambda n: src if n == src.name else None,
        lock_for=lambda n: threading.Lock(), concurrency=1)
    mgr.enqueue_one(src.name)
    snap = mgr.wait_snapshot(
        lambda s: all(tk["state"] in ("done", "failed", "cancelled")
                      for tk in s["tasks"]), timeout=5)
    (tk,) = snap["tasks"]
    assert tk["state"] == "failed"
    assert mgr.task_failure_kind(tk["id"]) == "rebuild"   # 分类口径不变
    log = tmp_path / LOG_NAME
    rows = _wait_rows(log, 1)
    (row,) = rows
    assert row["event"] == "rebuild_failed"
    for key in ("ts", "source", "store", "family", "host", "status",
                "exit_code", "error_tail", "retries", "elapsed_s"):
        assert key in row, key
    assert row["source"] == "buildfail"
    assert row["store"] == "buildfail.txt.lmdb"
    assert row["family"] is None and row["host"] is None
    assert row["status"] == "RuntimeError"
    assert row["exit_code"] is None
    assert row["retries"] is None
    assert row["elapsed_s"] >= 0
    assert row["error_tail"] == "parse blew up at https://x.example/y?q=REDACTED"
    assert "SEC1628" not in log.read_text()               # token 不落盘


def test_rebuild_failed_subprocess_lane_row(tmp_path, monkeypatch):
    """#1628 子进程车道:IP_RADAR_REBUILD_SUBPROCESS=1 下,子进程对
    未注册源名非零退出(rc!=0)→ 恰一行 rebuild_failed 且 exit_code
    为非零整数、error_tail 非空(子进程 stderr 尾摘)、status=None
    (无异常类);cancelled 不落行(用户动作,同 download 车道口径)。"""
    import threading

    from ipdb._tasks import UpdateManager

    monkeypatch.setenv("IP_RADAR_DATA_DIR", str(tmp_path))
    monkeypatch.setenv("IP_RADAR_REBUILD_SUBPROCESS", "1")
    src = _BuildFailSource(name="ghostchild")
    mgr = UpdateManager(
        resolve_source=lambda n: src if n == src.name else None,
        lock_for=lambda n: threading.Lock(), concurrency=1)
    mgr.enqueue_one(src.name)
    snap = mgr.wait_snapshot(
        lambda s: all(tk["state"] in ("done", "failed", "cancelled")
                      for tk in s["tasks"]), timeout=30)
    (tk,) = snap["tasks"]
    assert tk["state"] == "failed"
    assert mgr.task_failure_kind(tk["id"]) == "rebuild"
    log = tmp_path / LOG_NAME
    rows = _wait_rows(log, 1, timeout=10)
    (row,) = rows
    assert row["event"] == "rebuild_failed"
    assert row["source"] == "ghostchild"
    assert isinstance(row["exit_code"], int) and row["exit_code"] != 0
    assert row["status"] is None
    assert row["error_tail"]                              # stderr 尾摘非空


def test_rebuild_failed_throttled_per_window(tmp_path, monkeypatch):
    """#1628 节流:同 (event, source, status) 窗口内第二次建库失败
    不追加行(status 变了 → 新键新行;event 位隔开 download_failed)。"""
    import threading

    import ipdb._rebuild_log as rl
    from ipdb._tasks import UpdateManager

    monkeypatch.setenv("IP_RADAR_DATA_DIR", str(tmp_path))
    src = _BuildFailSource()
    mgr = UpdateManager(
        resolve_source=lambda n: src if n == src.name else None,
        lock_for=lambda n: threading.Lock(), concurrency=1)
    mgr.enqueue_one(src.name)
    mgr.wait_snapshot(
        lambda s: all(tk["state"] in ("done", "failed", "cancelled")
                      for tk in s["tasks"]), timeout=5)
    log = tmp_path / LOG_NAME
    assert len(_wait_rows(log, 1)) == 1
    # S-4 记账在写成功之后:先等键入账,再跑第二次(否则节流检查越过
    # 记账,多写一行;与 download_failed 用例同款理由)。
    key = ("rebuild_failed", "buildfail", "None", "RuntimeError",
           "None")   # 键位 = str() 化五元组
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline and key not in rl._recent_failures:
        time.sleep(0.02)
    assert key in rl._recent_failures
    mgr.enqueue_one(src.name)
    mgr.wait_snapshot(
        lambda s: all(tk["state"] == "failed" for tk in s["tasks"]),
        timeout=5)
    deadline = time.monotonic() + 1.0
    while time.monotonic() < deadline:
        assert len(_read_entries(log)) == 1               # 节流窗内不追加
        time.sleep(0.05)
    # status 变了 → 新键,新落一行。
    src2_exc = ValueError("different boom")
    mgr2 = UpdateManager(
        resolve_source=lambda n: (_BuildFailSource(exc=src2_exc)
                                  if n == "bf2" else None),
        lock_for=lambda n: threading.Lock(), concurrency=1)
    mgr2.enqueue_one("bf2")
    mgr2.wait_snapshot(
        lambda s: all(tk["state"] == "failed" for tk in s["tasks"]),
        timeout=5)
    rows = _wait_rows(log, 2)
    assert len(rows) == 2
    assert rows[-1]["status"] == "ValueError"


def test_rebuild_failed_append_blowup_fail_soft(tmp_path, monkeypatch, caplog):
    """#1628 fail-soft 变异钉:append_rebuild_failed 本身炸也不穿出任务
    收尾,任务照常 failed/rebuild,warning 一行(契约同 #910)。"""
    import threading

    import ipdb._rebuild_log as rl
    from ipdb._tasks import UpdateManager

    def _boom(_entry):
        raise ImportError("no rebuild log")

    monkeypatch.setattr(rl, "append_rebuild_failed", _boom)
    monkeypatch.setenv("IP_RADAR_DATA_DIR", str(tmp_path))
    src = _BuildFailSource()
    mgr = UpdateManager(
        resolve_source=lambda n: src if n == src.name else None,
        lock_for=lambda n: threading.Lock(), concurrency=1)
    with caplog.at_level(logging.WARNING):
        mgr.enqueue_one(src.name)
        snap = mgr.wait_snapshot(
            lambda s: all(tk["state"] in ("done", "failed", "cancelled")
                          for tk in s["tasks"]), timeout=5)
    (tk,) = snap["tasks"]
    assert mgr.task_state(tk["id"]) == "failed"
    assert mgr.task_failure_kind(tk["id"]) == "rebuild"
    # warning 在 worker 线程收尾路径里发,可能晚于任务状态翻转到达
    # caplog(CI 2026-12-20 run 50645009718 实发:记录已在 Captured log
    # call 但断言读时还没进 records)。同款前科 #1592/#1595:事件驱动
    # 等待,不许拿状态翻转当日志已发的证据。
    deadline = time.monotonic() + 2.0
    while time.monotonic() < deadline:
        if any("rebuild-log append failed" in r.message
               for r in caplog.records):
            break
        time.sleep(0.05)
    assert any("rebuild-log append failed" in r.message
               for r in caplog.records)


def test_legacy_event_rows_byte_identical(tmp_path, monkeypatch):
    """#1628 字节级一致钉(哲学 7「变起来不塌」):既有 committed 与
    download_failed 行在定值 entry 下逐字节等于改动前输出——event 键
    仍在行尾、键序不变;rebuild_failed 行不在此契约内(新增行型)。"""
    import ipdb._rebuild_log as rl

    monkeypatch.setenv("IP_RADAR_DATA_DIR", str(tmp_path))
    log = tmp_path / LOG_NAME
    rl.append_committed({
        "ts": 1750000000.0, "source": "rl", "store": "rl.txt.lmdb",
        "run": 1.0, "family": 4, "epoch": 3, "records": 10, "keys": 10,
        "elapsed_s": 1.25, "build_s": 1.0, "commit_s": 0.25,
        "commit": "abc123"})
    rl.append_download_failed({
        "ts": 1750000001.0, "source": "s", "store": "x.lmdb",
        "family": None, "host": "h.example", "status": 403,
        "retries": None, "elapsed_s": 0.5})
    assert log.read_text().splitlines() == [
        '{"ts": 1750000000.0, "source": "rl", "store": "rl.txt.lmdb",'
        ' "run": 1.0, "family": 4, "epoch": 3, "records": 10, "keys": 10,'
        ' "elapsed_s": 1.25, "build_s": 1.0, "commit_s": 0.25,'
        ' "commit": "abc123", "event": "committed"}',
        '{"ts": 1750000001.0, "source": "s", "store": "x.lmdb",'
        ' "family": null, "host": "h.example", "status": 403,'
        ' "retries": null, "elapsed_s": 0.5, "event": "download_failed"}',
    ]


def test_rebuild_failed_row_on_spawn_failure(tmp_path, monkeypatch):
    """评审回修 P1-1 用例(改前红:挂点在 return False 之后是死代码):
    spawn 失败(Popen 抛错)→ 任务 failed/rebuild + 卷上恰一行
    event=rebuild_failed,status=异常类名、exit_code=None。只换
    _tasks 模块命名空间里的 subprocess 为带 Popen 的桩,不动 stdlib
    全局(TimeoutExpired 引用在未走的分支,不求值)。"""
    import threading

    import ipdb._tasks as tasks_mod
    from ipdb._tasks import UpdateManager

    def _boom_popen(*_a, **_k):
        raise OSError("no such process")

    # 只换 Popen 一个属性(monkeypatch 用毕还原);PIPE/TimeoutExpired
    # 仍走真 subprocess,桩不缺成员。
    monkeypatch.setattr(tasks_mod.subprocess, "Popen", _boom_popen)
    monkeypatch.setenv("IP_RADAR_DATA_DIR", str(tmp_path))
    monkeypatch.setenv("IP_RADAR_REBUILD_SUBPROCESS", "1")
    src = _BuildFailSource(name="spawnfail")
    mgr = UpdateManager(
        resolve_source=lambda n: src if n == src.name else None,
        lock_for=lambda n: threading.Lock(), concurrency=1)
    mgr.enqueue_one(src.name)
    snap = mgr.wait_snapshot(
        lambda s: all(tk["state"] in ("done", "failed", "cancelled")
                      for tk in s["tasks"]), timeout=5)
    (tk,) = snap["tasks"]
    assert tk["state"] == "failed"
    assert mgr.task_failure_kind(tk["id"]) == "rebuild"
    rows = _wait_rows(tmp_path / LOG_NAME, 1)
    (row,) = rows
    assert row["event"] == "rebuild_failed"
    assert row["source"] == "spawnfail"
    assert row["status"] == "OSError"
    assert row["exit_code"] is None
    assert row["error_tail"] == "no such process"


class _FakeFailProc:
    """假子进程:stdout 一行进度 + stderr 一段超长 traceback(rc=1)。
    钉的是父进程侧「全量 stderr 传 helper、先脱敏,保住最后一个异常
    行(及其后续行)再截 200」链路。"""

    returncode = 1

    def __init__(self, out: str, err: str):
        import io
        self.stdout = io.StringIO(out)
        self.stderr = io.StringIO(err)

    def wait(self, timeout=None):
        return 1

    def terminate(self):
        pass

    def kill(self):
        pass


def test_rebuild_failed_subprocess_error_tail_keeps_exception_line(
        tmp_path, monkeypatch):
    """评审回修 P1-2 用例:rc≠0 时父进程把全量 stderr 交给 helper,
    error_tail = 脱敏后全文的末 200 字——traceback 根因行(ValueError:
    …)必须在尾摘里,调用栈头(Traceback 首行)被截掉;带 token 的
    URL 行不在末窗,且即使落在窗内也已被打码(token 不落盘)。"""
    import threading

    import ipdb._tasks as tasks_mod
    from ipdb._tasks import UpdateManager

    err = "\n".join([
        "Traceback (most recent call last):",
        '  File "ipdb/_rebuild_child.py", line 1, in _main',
        '  File "ipdb/_strkeys.py", line 1, in rebuild_with_keys',
        "fetch https://x.example/y?token=SECTAIL1628 step failed",
        "  File " + "\"ipdb/_sources/x.py\", line 1, in rebuild",
        "    " + "pad " * 12,
        "ValueError: rebuild blew up deep inside compact",
    ])
    fake = _FakeFailProc("PROG 1 1\n", err + "\n")
    monkeypatch.setattr(tasks_mod.subprocess, "Popen",
                        lambda *a, **k: fake)
    monkeypatch.setenv("IP_RADAR_DATA_DIR", str(tmp_path))
    monkeypatch.setenv("IP_RADAR_REBUILD_SUBPROCESS", "1")
    src = _BuildFailSource(name="tailchild")
    mgr = UpdateManager(
        resolve_source=lambda n: src if n == src.name else None,
        lock_for=lambda n: threading.Lock(), concurrency=1)
    mgr.enqueue_one(src.name)
    snap = mgr.wait_snapshot(
        lambda s: all(tk["state"] in ("done", "failed", "cancelled")
                      for tk in s["tasks"]), timeout=10)
    (tk,) = snap["tasks"]
    assert tk["state"] == "failed"
    log = tmp_path / LOG_NAME
    rows = _wait_rows(log, 1, timeout=10)
    (row,) = rows
    assert row["event"] == "rebuild_failed"
    assert row["exit_code"] == 1
    tail = row["error_tail"]
    assert len(tail) == 200                    # 全文超 200,取末 200
    assert "ValueError: rebuild blew up deep inside compact" in tail
    assert not tail.startswith("Traceback")    # 调用栈头被截掉
    assert "SECTAIL1628" not in log.read_text()


def test_throttle_key_event_and_exit_code_bits(tmp_path, monkeypatch):
    """评审回修 P2 用例:节流键 event 位——同源同 status 的
    rebuild_failed 不被先落的 download_failed 吞;exit_code 位——
    rc≠0 行不同退出码(1 与 -9)各自落行,同键窗内重发仍被吞。"""
    import ipdb._rebuild_log as rl

    monkeypatch.setenv("IP_RADAR_DATA_DIR", str(tmp_path))
    log = tmp_path / LOG_NAME
    base = {"ts": 1.0, "source": "tksrc", "store": "x.lmdb",
            "family": None, "host": None, "retries": None,
            "elapsed_s": 0.1}
    assert rl.append_download_failed({**base, "status": "RuntimeError"})
    assert rl.append_rebuild_failed({**base, "status": "RuntimeError",
                                     "exit_code": None})
    assert rl.append_rebuild_failed({**base, "status": None,
                                     "exit_code": 1})
    assert rl.append_rebuild_failed({**base, "status": None,
                                     "exit_code": -9})
    assert not rl.append_rebuild_failed({**base, "status": None,
                                         "exit_code": 1})   # 同键吞
    events = [json.loads(ln)["event"]
              for ln in log.read_text().splitlines()]
    assert events == ["download_failed", "rebuild_failed",
                      "rebuild_failed", "rebuild_failed"]


# --- #1649:rc≠0 行异常行超 200 字时保住异常类名 -------------------------

def _rc1_tail(tmp_path, monkeypatch, source, stderr):
    """直接调 _append_rebuild_failed_row 的 rc≠0 车道(status=None),
    返回落卷行的 error_tail。同测试只落一行,不撞节流键。"""
    from ipdb._tasks import _append_rebuild_failed_row

    monkeypatch.setenv("IP_RADAR_DATA_DIR", str(tmp_path))
    _append_rebuild_failed_row(source, "x.lmdb", status=None, exit_code=1,
                               error_tail=stderr, elapsed_s=0.1)
    log = tmp_path / LOG_NAME
    (row,) = [json.loads(ln) for ln in log.read_text().splitlines() if ln]
    return row["error_tail"]


def test_rebuild_failed_tail_keeps_overlong_exception_line(
        tmp_path, monkeypatch):
    """用例 A(#1649):异常行自身 257 字 > 200——改前末 200 字窗口把
    `ValueError:` 前缀截掉(facts-1649 复现读数 ValueError_kept=False);
    改后取该行开头 200 字,类名 + 消息开头保得住,总长仍 200。"""
    exc = "ValueError: " + "upstream feed returned malformed segment header; " * 5
    stderr = ('Traceback (most recent call last):\n'
              '  File "x.py", line 1, in f\n' + exc)
    tail = _rc1_tail(tmp_path, monkeypatch, "excgt200", stderr)
    assert len(tail) == 200
    assert tail.startswith("ValueError: upstream feed returned malformed")
    assert tail == exc[:200]


def test_rebuild_failed_tail_backfills_before_short_exception_line(
        tmp_path, monkeypatch):
    """用例 B(#1649):异常行 47 字在末尾 + 前面长帧行——短异常行在
    末尾时结果与改前末 200 字节一致(回填与末窗在此场景等价);回填
    会把前一行(Traceback 行)从中间切开,可接受。"""
    frame = '  File "' + "d" * 112 + '.py", line 1, in f'
    exc = "ValueError: rebuild blew up deep inside compact"
    stderr = "Traceback (most recent call last):\n" + frame + "\n" + exc
    assert len(exc) == 47
    tail = _rc1_tail(tmp_path, monkeypatch, "exc47", stderr)
    assert len(tail) == 200
    assert tail.endswith(exc)              # 异常行完整在末尾
    assert tail == stderr[-200:]           # 与改前字节一致
    assert len(tail) - len(exc) == 153     # 前面还有回填
    assert "\n" in tail[:153]              # 回填把 Traceback 行切成半截(可接受)


def test_rebuild_failed_tail_without_exception_line_unchanged(
        tmp_path, monkeypatch):
    """用例 C(#1649):stderr 里没有异常行(OOM kill / 非 Python 子进程)
    ——回落现行为,与改前字节相同(取末 200)。"""
    stderr = "killed by oom-killer; " * 30   # 无 Error/Exception 行,超 200
    tail = _rc1_tail(tmp_path, monkeypatch, "noexc", stderr)
    assert len(tail) == 200
    assert tail == stderr[-200:]


def test_rebuild_failed_tail_exact_200_char_exception_line(
        tmp_path, monkeypatch):
    """评审回修 P1-1(#1649):异常行正好 200 字——改前 budget=0 时
    回填切片 [-0:] 等于 [0:],把异常行之前的整段 stderr 原样拼进尾摘,
    「总长仍 200」破约;改后额度为 0 就不回填,尾摘恰为该行。"""
    exc = "ValueError: " + "x" * 188        # 恰 200 字
    stderr = ('Traceback (most recent call last):\n'
              '  File "x.py", line 1, in f\n' + exc)
    tail = _rc1_tail(tmp_path, monkeypatch, "exc200", stderr)
    assert len(tail) == 200
    assert tail == exc


def test_rebuild_failed_tail_multiline_message_short_total(
        tmp_path, monkeypatch):
    """评审回修 P1-2 用例 a(#1649):多行异常消息、总共不到 200 字
    ——改前只留异常行本身,续行在额度没用完时就被丢;改后保留块扩
    到异常行到末尾整段,与改前末 200 字节一致。"""
    stderr = 'Traceback (most recent call last):\nValueError: line one\nline two'
    tail = _rc1_tail(tmp_path, monkeypatch, "mlshort", stderr)
    assert tail == stderr[-200:]
    assert "line two" in tail


def test_rebuild_failed_tail_multiline_message_over_200(
        tmp_path, monkeypatch):
    """评审回修 P1-2 用例 b(#1649):多行异常消息、总共超 200 字——
    保留块从异常行起到末尾,块超上限取块首 200:类名开头保住,异常
    行后的续行也留在窗内(不再一律被丢)。"""
    exc = "ValueError: " + "m" * 180        # 192 字
    stderr = ('Traceback (most recent call last):\n' + exc
              + "\ncontext: " + "n" * 30)
    tail = _rc1_tail(tmp_path, monkeypatch, "mllong", stderr)
    assert len(tail) == 200
    assert tail.startswith("ValueError: ")
    assert "\ncontext" in tail             # 续行进入窗内(截口在续行中段,可接受)


def test_rebuild_failed_tail_last_line_class_not_in_suffix_list(
        tmp_path, monkeypatch):
    """评审回修 P1-2 用例 c(#1649):末行类名不在后缀表里
    (RebuildAborted,LMDB 重建真会抛)——正则命中前面那条 ValueError,
    改后保留块含末行,总共不到 200 字时与改前字节一致(两行都在)。"""
    stderr = ('Traceback (most recent call last):\n'
              '  File "x.py", line 1, in f\n'
              'ValueError: a\n'
              'RebuildAborted: b')
    tail = _rc1_tail(tmp_path, monkeypatch, "rebuildaborted", stderr)
    assert tail == stderr[-200:]
    assert "ValueError: a" in tail
    assert "RebuildAborted: b" in tail
