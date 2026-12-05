"""#898(A12):重建 committed 事件落卷 —— <data_dir>/rebuild-log.ndjson。

容器日志有轮转上限(compose logging,#898 同票)且重建子进程 stderr 的
committed 行此前只进容器日志,证据面不持久;现每条提交事件追加一行
NDJSON 到数据卷。写点 = _sources/_lmdb._commit_lane(单/双族共用提交尾,
进程内与子进程两条车道都经它),本文件只断言落卷形状与 fail-soft 契约。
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
    token 查询串(#159 同款红线);同 (source, host, status) 节流窗内
    只一行;committed 行不受影响(另行落、event=committed)。"""
    import urllib.error

    import ipdb._rebuild_log as rl

    monkeypatch.setattr(rl, "_recent_failures", {})   # 节流态按用例隔离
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

    # 节流:同 (source, host, status) 窗口内再失败 → 不追加行。终态后
    # 留 0.3s 静默窗确认没有迟到的行(挂点同步写,终态即临近)。
    _run_one_download_failure(tmp_path, monkeypatch,
                              _FailSource(ConnectionError("refused")))
    time.sleep(0.3)
    assert len(_read_entries(log)) == 1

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


def test_download_failed_append_blowup_does_not_break_task(
        tmp_path, monkeypatch, caplog):
    """fail-soft 变异钉:_tasks 挂点整段 try(含 import)——
    append_download_failed 本身炸也不穿出任务收尾,任务照常落 failed。"""
    import ipdb._rebuild_log as rl

    monkeypatch.setattr(rl, "_recent_failures", {})

    def _boom(_entry):
        raise ImportError("no rebuild log")

    monkeypatch.setattr(rl, "append_download_failed", _boom)
    with caplog.at_level(logging.WARNING):
        _run_one_download_failure(tmp_path, monkeypatch,
                                  _FailSource(ConnectionError("refused")))
    assert any("rebuild-log append failed" in r.message
               for r in caplog.records)
