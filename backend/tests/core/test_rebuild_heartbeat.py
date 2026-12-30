"""#1987 / #1988:重建子进程静默长段的心跳行、停顿线 kill 留痕、失败归类。

- #1987 心跳节流:`heartbeat_stage` 时间节流(缺省 30s 一行;接线测试
  的探针脚本在子进程里把间隔设 0),payload 带阶段名与累计行数;
  无 sink(非子进程车道)为 no-op。
- #1987 停顿线:心跳行 `STAGE <name> <rows>`(三词)被父进程当成进度
  (task.stage 落阶段名);kill 时留痕一行(stage / 最后一条输出 / 距今)。
- #1987 归类:「重建停顿」从 memory 挪进 timeout(慢而合法被杀 ≠ 内存
  问题,facts-1987:9 次中止没有一次是真卡死)。
- #1988 归类:OTX / ransomware_live 新文案 `payload lacks` 与
  `not a valid payload` 落 parse(review-1986 P2-5,同 #1965 类)。
"""
import json
import os
import subprocess
import sys
import time
from pathlib import Path

from ipdb._fail_classify import classify_failure
from ipdb._sources import _lmdb

from tests._declared_helpers import declared_cls
from tests.core.test_rebuild_subprocess import (
    _make_manager,
    _PopenIntercept,
    _wait_terminal,
)

GreensnowSource = declared_cls("greensnow")


def test_heartbeat_stage_throttles_and_carries_stage_and_rows(monkeypatch):
    """节流:间隔内至多一行;payload = 「<阶段名> <累计行数>」,经 sink
    发出后在子进程里成为 `STAGE <阶段名> <行数>`(修前两段循环零输出)。"""
    seen = []
    prev = _lmdb.set_stage_sink(seen.append)
    # 负向断言(卡 4 U7):「间隔内被吞」没有可见信号,只能等墙钟;
    # 秒数取测试里调短的心跳间隔 0.05s 的 1.2 倍,必须严格过间隔才再发。
    _THROTTLE_WINDOW_PROBE_S = 0.06
    try:
        _lmdb.heartbeat_stage("keys-spill", 10, interval_s=0.05)
        _lmdb.heartbeat_stage("keys-spill", 11, interval_s=0.05)  # 间隔内:吞掉
        time.sleep(_THROTTLE_WINDOW_PROBE_S)
        _lmdb.heartbeat_stage("keys-spill", 12, interval_s=0.05)  # 过间隔:再发
    finally:
        _lmdb.set_stage_sink(prev)
    assert seen == ["keys-spill 10", "keys-spill 12"]


def test_set_stage_heartbeat_interval_is_honored_by_default_path():
    """#2232:公开的间隔设置缝——不传 interval_s 的缺省路径认它。

    排在上一条节流测试之后:它会刷新进程级 _LAST_STAGE_HEARTBEAT,
    而上一条的首发依赖「此前进程里没有新近心跳」。"""
    seen = []
    prev = _lmdb.set_stage_sink(seen.append)
    prev_s = _lmdb.set_stage_heartbeat_interval(0)
    try:
        _lmdb.heartbeat_stage("keys-spill", 1)  # 间隔 0:必发,不看前一条测试留的时间戳
        _lmdb.set_stage_heartbeat_interval(60)
        _lmdb.heartbeat_stage("keys-spill", 2)  # 窗内:吞
        _lmdb.set_stage_heartbeat_interval(0)
        _lmdb.heartbeat_stage("keys-spill", 3)  # 间隔 0:又必发
    finally:
        _lmdb.set_stage_heartbeat_interval(prev_s)
        _lmdb.set_stage_sink(prev)
    assert seen == ["keys-spill 1", "keys-spill 3"]


def test_heartbeat_stage_silent_without_sink(capsys):
    """无 sink(父进程车道 / pool worker)= no-op,不污染 stdout。"""
    _lmdb.set_stage_sink(None)
    try:
        _lmdb.heartbeat_stage("archive", 5)
    finally:
        _lmdb.set_stage_sink(None)
    assert capsys.readouterr().out == ""


def test_stage_heartbeat_line_is_progress_and_kill_trace_logged(
        tmp_path, monkeypatch, caplog):
    """假子进程先打一行心跳 `STAGE keys-spill 123` 再永眠,静默线 0.1 分
    触发 failed。断言:①心跳行被当成进度(task.stage = keys-spill;
    修前三词 STAGE 行被解析器无视 → 红);②kill 留痕一行含最后一条输出
    原文与静默秒数(修前只有「重建停顿:…」一行 → 红)。"""
    monkeypatch.setenv("IP_RADAR_REBUILD_SUBPROCESS", "1")
    monkeypatch.setenv("IP_RADAR_REBUILD_QUIET_MAX_MIN", "0.1")
    icpt = _PopenIntercept([
        sys.executable, "-c",
        "print('STAGE keys-spill 123', flush=True); "
        "import time; time.sleep(600)"])
    monkeypatch.setattr(subprocess, "Popen", icpt)
    raw = tmp_path / "greensnow.txt"
    raw.write_text("x")
    mgr = _make_manager({"greensnow": GreensnowSource(tmp_path)})
    task = mgr.enqueue_one_detached("greensnow", rebuild_only=True)
    try:
        assert _wait_terminal(mgr, task, timeout=30) == "failed"
        assert task.stage == "keys-spill"
        trace = [r.getMessage() for r in caplog.records
                 if "last_output=" in r.getMessage()]
        assert any("stage=keys-spill" in m
                   and "last_output='STAGE keys-spill 123'" in m
                   and "quiet=" in m for m in trace), trace
    finally:
        for p in icpt.procs:
            if p.poll() is None:
                p.kill()


# ── #1987:四处心跳接线(review-1992 P2-1:删掉任意一行心跳调用,
# 全套测试仍绿 → 补循环级接线测试)——
#
# 走实现者留的缝,不加私名 patch:节流时间戳(_LAST_STAGE_HEARTBEAT)是
# 进程级状态且调用点不收 interval_s(生产 30 秒),同一 pytest 进程里
# 第二处接线会被第一处的节流吞掉 → 每条测试在独立子进程里跑一小段
# 真实循环,注册 sink 收集心跳行(先例:test_rebuild_subprocess 的
# sys.executable -c 假子进程;新进程首调必发,与生产子进程同状;keys / rev-index 两个探针另设间隔 0(#2232),每次调用都发)。

# 一段真实 stage_keys 循环(3 行同键证据,带 malware_name → 反查索引
# 会建):keys-spill / keys-sort / rev-harvest 三个调用点都发心跳(keys-sort 逐桶,间隔 0 下每桶一行)。
_KEYS_STAGE_PROBE = r"""
import json, sys
sys.path.insert(0, sys.argv[2])
from pathlib import Path
from ipdb import _strkeys
from ipdb._sources import _lmdb


class _Ev:
    def __init__(self, d):
        self._d = d

    def to_dict(self):
        return dict(self._d)


class _FakeSrc:
    name = "fakekeys"
    filename = "fake.csv"
    has_keys = True
    key_types = ("domain",)

    def __init__(self, data_dir):
        self._data_dir = Path(data_dir)
        self._path = self._data_dir / self.filename
        self._path.write_text("1.2.3.4\n")

    def _data_files(self):
        return [self._path]

    def harvest_keys(self):
        # 单行:三个阶段各是一次调用(keys-sort 是 256 次、每次都发);间隔已设 0(见
        # 模块加载后的 set_stage_heartbeat_interval(0)),每次调用都发。
        yield "evil.example", _Ev({"classification_type": "c2-server",
                                   "verdict": "malicious",
                                   "malware_name": "fam",
                                   "reliability": 0.7})


src = _FakeSrc(sys.argv[1])
# #2232:不再靠 sink 睡 31 秒推节流窗——公开的间隔设置缝在探针自己的
# 子进程里把缺省间隔设 0,每个阶段的调用点都必发。
_lmdb.set_stage_heartbeat_interval(0)
seen = []
_lmdb.set_stage_sink(seen.append)
staged = _strkeys.stage_keys(src)
assert staged is not None and staged.n_rows == 1
assert staged.reverse_index is not None and staged.reverse_index.items > 0
print(json.dumps(seen))
"""

# 一段真实 RetentionStore.apply_round 循环(3 行新哈希):archive 调用点
# 每组发一行心跳(首组必发)。
_ARCHIVE_STAGE_PROBE = r"""
import json, sys
sys.path.insert(0, sys.argv[2])
from datetime import datetime, timezone
from pathlib import Path
from ipdb._hashretention._store import RetentionStore
from ipdb._sources import _lmdb

seen = []
_lmdb.set_stage_sink(seen.append)
root = Path(sys.argv[1]) / "hr"
rows = [{"k": "sha256:" + f"{i:064x}",
         "e": {"classification_type": "malware", "verdict": "malicious",
               "malware_name": f"fam{i}", "confidence": 100,
               "first_seen": "2026-10-01 17:39:09"}}
        for i in range(3)]
rep = RetentionStore(root).apply_round(
    "s", datetime(2026, 12, 11, 4, 10, tzinfo=timezone.utc), rows, epoch=5)
assert (rep.new, rep.rows) == (3, 3)
print(json.dumps(seen))
"""


# rev-harvest 单独探针:调用点在 _rev_pass1 的逐行循环里,而它排在
# _write_sorted_buckets 的 256 桶循环之后——旧的 30 秒节流窗是进程级
# 总窗,sink 无法在最后一个桶调用之后把窗往后推。改为直接跑真实的
# _rev_pass1 循环:新进程首调必发,与生产子进程同状。
_REV_HARVEST_PROBE = r"""
import json, sys
sys.path.insert(0, sys.argv[2])
from pathlib import Path
from ipdb import _strkeys
from ipdb._sources import _lmdb

seen = []
_lmdb.set_stage_sink(seen.append)
rows = iter([("evil.example",
              {"classification_type": "c2-server", "verdict": "malicious",
               "malware_name": "fam", "reliability": 0.7})])
counters = {k: 0 for k in ("rows", "family_rows", "no_name", "excluded",
                           "bad_name", "bad_key", "domain_rows", "hash",
                           "ip_host", "numeric_host", "no_domain",
                           "ip_host_rows", "ip_host_scoped")}
_strkeys._rev_pass1(rows, Path(sys.argv[1]) / "revwork", counters)
assert counters["rows"] == 1
print(json.dumps(seen))
"""


def _run_stage_probe(probe_script: str, tmp_path) -> list:
    """在子进程里跑探针脚本,返回 sink 收到的心跳行列表。子进程 cwd 与
    PYTHONPATH 都指 backend,使 tests 包与 ipdb 可导入。"""
    backend = Path(__file__).resolve().parents[2]
    proc = subprocess.run(
        [sys.executable, "-c", probe_script, str(tmp_path), str(backend)],
        capture_output=True, text=True, timeout=300,
        cwd=str(backend), env={**os.environ, "PYTHONPATH": str(backend)})
    assert proc.returncode == 0, proc.stderr
    return json.loads(proc.stdout.strip().splitlines()[-1])


def _assert_stage_line(seen: list, stage: str, total: int) -> None:
    # 调用点在循环里时首行心跳带的是当时的累计行数(间隔 0 的探针每
    # 个调用点都发,循环内首行带的是当时的累计行数;keys-sort 首桶可
    # 能还是 0 行),不一定是循环总数;只钉阶段名
    # 与行数在合理范围。
    hits = [s for s in seen if s.split(" ", 1)[0] == stage]
    assert hits, f"stage {stage} never fired; sink saw {seen}"
    for s in hits:
        rows = int(s.split(" ", 1)[1])
        assert 0 <= rows <= total, s


def test_wiring_keys_spill_heartbeat_fires_from_real_loop(tmp_path):
    seen = _run_stage_probe(_KEYS_STAGE_PROBE, tmp_path)
    _assert_stage_line(seen, "keys-spill", 1)


def test_wiring_keys_sort_heartbeat_fires_from_real_loop(tmp_path):
    seen = _run_stage_probe(_KEYS_STAGE_PROBE, tmp_path)
    _assert_stage_line(seen, "keys-sort", 1)


def test_wiring_rev_harvest_heartbeat_fires_from_real_loop(tmp_path):
    seen = _run_stage_probe(_REV_HARVEST_PROBE, tmp_path)
    _assert_stage_line(seen, "rev-harvest", 1)


def test_wiring_archive_heartbeat_fires_from_real_loop(tmp_path):
    seen = _run_stage_probe(_ARCHIVE_STAGE_PROBE, tmp_path)
    _assert_stage_line(seen, "archive", 3)


# ── #1987:失败归类 ──


def test_rebuild_stall_classified_timeout_not_memory():
    """「重建停顿」= 超过静默阈值被杀(慢而合法),不再落 memory 假冒
    内存问题(facts-1987 §1:db-status 两条 category=memory 误导)。"""
    assert classify_failure("rebuild", None, "rebuild",
                            "重建停顿:最后一条输出在 60 分钟前") \
        == ("timeout", None)


def test_rebuild_aborted_still_memory():
    """同类别既有文案不受影响:RebuildAborted(真内存守卫)仍归 memory。"""
    assert classify_failure("rebuild", "RebuildAborted", "rebuild",
                            "rebuild aborted: low memory") == ("memory", None)


# ── #1988:OTX / ransomware_live 新文案 ──


def test_payload_lacks_and_not_a_valid_payload_classified_parse():
    assert classify_failure(
        "download", None, "download",
        "otx: page 1 failed — payload lacks 'results' "
        "(bad OTX_API_KEY / WAF / outage)") == ("parse", None)
    assert classify_failure(
        "download", None, "download",
        "otx: page 3 not a valid payload after retry (payload lacks "
        "'results'); nothing written, next run refetches the same "
        "window") == ("parse", None)
    assert classify_failure(
        "download", None, "download",
        "ransomware_live: payload lacks an 'objects' list") == ("parse", None)


# ── #1993:rev-index(反查索引第二遍 _iter_entry_buckets)与 compact
# (归档后索引压实)两处心跳,接线测试照上面那组写法(独立子进程 +
# 公共 set_stage_sink 缝,不加私名 patch;删掉调用必红)。─────────────

_REV_INDEX_PROBE = r"""
import json, sys
sys.path.insert(0, sys.argv[2])
from pathlib import Path
from ipdb import _strkeys
from ipdb._sources import _lmdb

# #2232:不再靠 sink 睡 31 秒推节流窗——公开的间隔设置缝在探针自己的
# 子进程里把缺省间隔设 0,rev-harvest / rev-index 的调用点都必发。
_lmdb.set_stage_heartbeat_interval(0)
seen = []
_lmdb.set_stage_sink(seen.append)
rows = iter([("evil.example",
              {"classification_type": "c2-server", "verdict": "malicious",
               "malware_name": "fam", "reliability": 0.7})])
counters = {k: 0 for k in ("rows", "family_rows", "no_name", "excluded",
                           "bad_name", "bad_key", "domain_rows", "hash",
                           "ip_host", "numeric_host", "no_domain",
                           "ip_host_rows", "ip_host_scoped", "entries")}
work = Path(sys.argv[1]) / "revwork"
_strkeys._rev_pass1(rows, work, counters)
assert counters["rows"] == 1
entries = list(_strkeys._iter_entry_buckets(work, counters))
assert len(entries) >= 1 and counters["entries"] >= 1
print(json.dumps(seen))
"""


_COMPACT_PROBE = r"""
import json, sys
sys.path.insert(0, sys.argv[2])
from datetime import datetime, timezone
from pathlib import Path
import ipdb._hashretention._index as _idx
from ipdb._hashretention._index import compact, exclusive, open_env_read
from ipdb._hashretention._store import RetentionStore
from ipdb._sources import _lmdb

# review-1995 P2-5:把批压小,让「循环内」那一处心跳必发(模块全局,
# compact 运行时读;缺省 50000 时 3 条探针永远到不了批边界)。
_idx.BATCH_COMMIT = 2

root = Path(sys.argv[1]) / "hr"
rows = [{"k": "sha256:" + f"{i:064x}",
         "e": {"classification_type": "malware", "verdict": "malicious",
               "malware_name": f"fam{i}", "confidence": 100,
               "first_seen": "2026-10-01 17:39:09"}}
        for i in range(3)]
RetentionStore(root).apply_round(
    "s", datetime(2026, 12, 11, 4, 10, tzinfo=timezone.utc), rows, epoch=5)


def _pairs():
    base = root / "index.lmdb"
    env, sdb, edb = open_env_read(_lmdb.env_dir(base, _lmdb.read_ptr(base)))
    try:
        out = []
        with env.begin() as txn:
            for k, _v in txn.cursor(db=sdb):
                out.append([k.hex(), txn.get(k, db=sdb).hex(),
                            txn.get(k, db=edb).hex()])
        return out
    finally:
        env.close()


before = _pairs()
seen = []
_lmdb.set_stage_sink(seen.append)
with exclusive(root):
    compact(root, map_size=8 * 1024 * 1024)
_lmdb.set_stage_sink(None)
after = _pairs()
# 心跳只读不写:compact 产物与不加心跳时逐字节相同(两张表全部键值对)
assert before == after, "compact changed store contents"
assert len(after) == 3
print(json.dumps(seen))
"""


def test_wiring_rev_index_heartbeat_fires_from_real_loop(tmp_path):
    seen = _run_stage_probe(_REV_INDEX_PROBE, tmp_path)
    _assert_stage_line(seen, "rev-index", 8)


def test_wiring_compact_heartbeat_fires_from_real_loop(tmp_path):
    """#1993 compact 心跳(BATCH_COMMIT 压到 2 → 「循环内」那处必发;
    review-1995 P2-5 修前探针只有 3 条,抓到的只是循环外最后一批那一处):
    行数递增、且出现循环内首批的 copied=2。"""
    seen = _run_stage_probe(_COMPACT_PROBE, tmp_path)
    hits = [s for s in seen if s.split(" ", 1)[0] == "compact"]
    assert hits, f"stage compact never fired; sink saw {seen}"
    rows = [int(s.split(" ", 1)[1]) for s in hits]
    assert rows == sorted(rows), rows            # 行数递增
    assert 2 in rows, rows                       # 循环内那一处(首批必发)
