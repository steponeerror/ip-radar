"""#898(A12):重建 committed 事件落卷 —— <data_dir>/rebuild-log.ndjson。

容器日志有轮转上限(compose logging,#898 同票)且重建子进程 stderr 的
committed 行此前只进容器日志,证据面不持久;现每条提交事件追加一行
NDJSON 到数据卷。写点 = _sources/_lmdb._commit_lane(单/双族共用提交尾,
进程内与子进程两条车道都经它),本文件只断言落卷形状与 fail-soft 契约。
"""
import json
import logging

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
                    "commit"):
            assert key in e, key
        assert isinstance(e["ts"], (int, float)) and e["ts"] > 0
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
