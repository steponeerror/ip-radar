"""#898(A12):重建 committed 事件落卷 —— <data_dir>/rebuild-log.ndjson。

容器日志有轮转上限(compose logging,#898 同票)且重建子进程 stderr 的
committed 行此前只进容器日志,证据面不持久;现每条提交事件追加一行
NDJSON 到数据卷。写点 = _sources/_lmdb._commit_lane(单/双族共用提交尾,
进程内与子进程两条车道都经它),本文件只断言落卷形状与 fail-soft 契约。
"""
import json

from ipdb._rebuild_log import LOG_NAME, rebuild_log_path
from ipdb._sources._base import IpListSource

# 夹具地址用 TEST-NET 段(载入期 infra 过滤会挡 curated 公共基础设施
# 地址;本测试不走 registry,TEST-NET 不会被保留地址守卫短路)。
_RAW = "198.51.100.9\n198.51.100.9\n198.51.100.9\n10.0.0.0/24\n10.0.0.0/16\n"


class _List(IpListSource):
    name, filename, fields = "rl", "rl.txt", ("is_malicious",)


def test_committed_event_appends_parseable_ndjson(tmp_path, monkeypatch):
    """假源(本地文件 IpListSource)重建 committed → 卷上 ndjson 存在、
    逐行可解析、任务书字段齐(ts/source/records/elapsed_s/commit);
    再建一次追加不截断(追加写契约)。"""
    monkeypatch.setenv("IP_RADAR_DATA_DIR", str(tmp_path))
    (tmp_path / "rl.txt").write_text(_RAW)
    s = _List(data_dir=tmp_path)
    assert s.rebuild() == 3                  # 3× 重复 /32 坍缩 1 键 + /24 + /16

    log = tmp_path / LOG_NAME
    assert log.exists()
    # 一源双族:一次重建 = v4 + v6 两条 committed 行(每条提交事件一行,
    # 与容器日志 committed 行同粒度,#670 同源)。
    entries = [json.loads(ln) for ln in log.read_text().splitlines() if ln]
    assert len(entries) == 2
    assert sorted(e["family"] for e in entries) == [4, 6]
    for e in entries:
        for key in ("ts", "source", "records", "elapsed_s", "commit"):
            assert key in e, key
        assert isinstance(e["ts"], (int, float)) and e["ts"] > 0
        assert e["source"] in ("rl.txt.lmdb", "rl.txt.v6.lmdb")  # lane.base.name(提交点只知库名,v6 腿带 .v6)
        assert e["records"] == (5 if e["family"] == 4 else 0)  # 流式行数(rows 口径;夹具无 v6 → v6 腿 0 行空库提交)
        assert e["keys"] == (3 if e["family"] == 4 else 0)     # 实际键数(坍缩后)
        assert e["elapsed_s"] >= 0 and isinstance(e["elapsed_s"], float)
        assert isinstance(e["commit"], str) and e["commit"]
    epoch0 = entries[0]["epoch"]

    # raw 变更后再建:追加两行,不覆盖(证据永不灭失);纪元推进。
    # (raw 签名未变的 rebuild 被守卫跳过、无提交事件——只有真提交才落卷。)
    (tmp_path / "rl.txt").write_text(_RAW + "203.0.113.77\n")
    assert s.rebuild() == 4
    lines = [ln for ln in log.read_text().splitlines() if ln]
    assert len(lines) == 4
    new = [json.loads(ln) for ln in lines[2:]]
    assert all(e["epoch"] > epoch0 for e in new)
    assert sorted(e["records"] for e in new) == [0, 6]


def test_write_failure_does_not_break_rebuild(tmp_path, monkeypatch):
    """写失败只记日志不影响重建(任务书契约):把日志路径占成目录 →
    open("a") 必炸,重建照常成功返回键数。"""
    monkeypatch.setenv("IP_RADAR_DATA_DIR", str(tmp_path))
    (tmp_path / LOG_NAME).mkdir()            # 占位:路径存在但是目录
    (tmp_path / "rl.txt").write_text(_RAW)
    s = _List(data_dir=tmp_path)
    assert s.rebuild() == 3                  # 不 raise、返回值正确
    assert rebuild_log_path() == tmp_path / LOG_NAME
