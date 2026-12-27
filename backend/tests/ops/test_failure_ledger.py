"""#1564 失败账(failure_events)闭环测试。

证红用例对照 design-1564 §7:R1 下载 403 / R2 建库 RebuildAborted /
R4 部分失败逐家一行 / R5 软失败(调度器 done-但-mtime-未变分支)/
R7 错误文字脱敏 / R9 写账失败不碰状态机 / R8 重启不归零(#1714 后
播种只数整源下载失败,首败不再直接跳 high,R8 口径 = 播种保留重启前
的连败计数,不归零);迁移与留存用例照 test_content_hash / test_storage 的写法;
并发用例照 design §7.3。归类函数表驱动(R10)也在本文件。
"""
import sqlite3
import threading
import time
from pathlib import Path

import pytest

from ipdb import _alerts
from ipdb._fail_classify import classify_failure


# ── R10:归类函数表驱动(七类各 ≥2 例 + 认不出)─────────────────

CASES = [
    # (exc_type, error_code, error_text, category, family)
    ("TimeoutError", "download", "connect timeout", "timeout", None),
    (None, "download", "<urlopen error timed out>", "timeout", None),
    ("URLError", "download", "<urlopen error [Errno -2] Name or service not known>", "network", None),
    ("DownloadTruncated", "download", "download truncated mid-stream", "network", None),
    ("HTTPError", "download", "HTTP Error 403: Forbidden", "http_status", "http_403"),
    ("HTTPError", "download", "HTTP Error 401: Unauthorized", "http_status", "http_401"),
    ("HTTPError", "download", "HTTP Error 503: Service Unavailable", "http_status", "http_5xx"),
    ("HTTPError", "download", "HTTP Error 429: Too Many Requests", "http_status", "http_4xx"),
    (None, "download", "Empty response from https://x/feed", "parse", None),
    # #1964 A 家族 7 源新守卫文案各一行(文案都带 no entries parsed,
    # 归 parse;review-1963 P1 教训:文案不带 parse 可认字样会落 other)
    (None, "download", "dshield: no entries parsed; likely an error page, existing data file kept", "parse", None),
    (None, "download", "stopforumspam: no entries parsed; likely an error page, existing data file kept", "parse", None),
    (None, "download", "no entries parsed; likely an error page", "parse", None),
    (None, "download", "dataplane: no entries parsed; likely an error page, existing data file kept", "parse", None),
    (None, "download", "cdn_edges: no entries parsed; likely an error page, existing data file kept", "parse", None),
    (None, "download", "scanner_ranges: no entries parsed; likely an error page, existing data file kept", "parse", None),
    (None, "download", "cn_isp: no entries parsed; likely an error page, existing data file kept", "parse", None),
    (None, "download", "no entries parsed from https://x/china.txt; likely an error page", "parse", None),
    (None, "download", "no entries parsed from v6 sibling https://x/china6.txt; likely an error page", "parse", None),
    # #1962 review-1963 P1:拼接型两源 v4 路纯注释文案,钉住「no
    # entries parsed」这个词不丢(丢了就归 other)。
    (None, "download", "spamhaus_drop: v4 response: no entries parsed; "
     "likely an error page, existing data file kept", "parse", None),
    # #1977 回修 review-1977 P2-1:malicious_ip 五片全纯注释的新 raise 文案
    (None, "download", "malicious_ip: no entries parsed; likely an error "
     "page, existing data file kept", "parse", None),
    (None, "rebuild", "zero records parsed but previous count was 1200", "parse", None),
    ("OSError", "download", "[Errno 28] No space left on device", "disk", None),
    ("MapFullError", "rebuild", "MDB_MAPFULL: Environment mapsize reached", "disk", None),
    ("RebuildAborted", "rebuild", "rebuild aborted: low memory", "memory", None),
    (None, "rebuild", "重建停顿超限,中止整条腿", "timeout", None),
    # (#1987 修前 memory;停顿线杀 = 慢而合法,归 timeout)
    ("ValueError", "download", "something totally unrecognized", "other", None),
    (None, "source_not_found", "source disappeared", "other", None),
    # ── #1965:本仓守卫文案 16 条全部归 parse(facts-1964 §4 实测,
    # 修前 15 条落 other;新行一律加在表尾,#1963/#1964 合并冲突约定)。──
    (None, "download", "caida_asorg: only 3 aut rows (<50) — existing data file kept", "parse", None),
    (None, "download", "cloudzy: only 10 valid IP lines (<100) — existing data file kept", "parse", None),
    (None, "download", "dns_public: only 5 sdns:// lines (<10) — existing data file kept", "parse", None),
    (None, "download", "root_servers: only 11 A-record lines (<13) from https://x/root.zone", "parse", None),
    (None, "download", "insightflare_asn_blocklist: only 20 valid AS lines (<100) — existing", "parse", None),
    (None, "download", "rir_abuse/ripe: only 100 net objects / 0 abuse roles (<150) — existing", "parse", None),
    (None, "download", "only 5 geofeed CIDR rows in response from https://x/geofeed.csv (min 10)", "parse", None),
    (None, "download", "malicious_ip union 100 < 200 keys — refusing to publish", "parse", None),
    (None, "download", "empty v6 sibling from https://x/v6.txt", "parse", None),
    (None, "download", "scanner_ranges: Xpanse page yielded 0 CIDR — layout change suspected", "parse", None),
    (None, "download", "no IP/CIDR lines in response — likely an HTML error/maintenance page", "parse", None),
    (None, "download", "HTML error page", "parse", None),
    (None, "download", "honeypot_fyi: no valid 'ip, hits' rows in response — existing kept", "parse", None),
    (None, "download", "otx: no IPv4 indicators harvested", "parse", None),
    (None, "download", "second_edge_intel: empty payload for pulses — refusing to publish", "parse", None),
    (None, "download", "Expecting value: line 1 column 1 (char 0)", "parse", None),
    # #1965 反例(防扩过头):这些文案不许落 parse。裸状态行(无
    # 「HTTP Error」前缀)现行归 other,这里钉的是「不落 parse」边界,
    # 不是认可 other 是终态。
    (None, "download", "HTTP 429: Too Many Requests", "other", None),
    (None, "download", "403 Forbidden", "other", None),
    (None, "download", "<urlopen error [Errno 104] Connection reset by peer>", "network", None),
    (None, "download", "rate limit exceeded, backing off", "other", None),
    # 基类空 LMDB 环境报错(#1965 读数语料里唯一的真 other),不落 parse。
    (None, "rebuild", "The environment '/app/data/firehol.lmdb.239' is already open", "other", None),
    # #1966 review P3-1:复数/单数变体也命中(rows? / cidrs?)。
    (None, "download", "jp_mobile: only 5 ipv4 CIDRs (<10) — existing file kept", "parse", None),
    (None, "download", "offensive_agency: only 3 row(s), below the floor — existing kept", "parse", None),
    # #1966 review P2-1:文案同时含守卫词汇与 http / disk / memory 字样
    # 时,http / timeout / network 在 parse 之前、disk / memory 在之后,
    # 守卫词汇不许抢占这三者的既有归类。
    ("HTTPError", "download", "HTTP Error 503: Service Unavailable — HTML error page", "http_status", "http_5xx"),
    ("OSError", "download", "only 3 aut rows kept — [Errno 28] No space left on device", "disk", None),
    (None, "rebuild", "only 3 rows kept — 重建停顿超限,中止整条腿", "timeout", None),
    # (#1987 修前 memory;同上,timeout 判在 parse 之前)
    # #2001 review P2-2:_Lane.flush 的「staging dir vanished」新文案钉住
    # 归 other(RuntimeError 不在 _DISK_EXCS、不命中任何已知正则;按
    # #1963/#1964 合并约定新行加在表尾,防它撑大 other 后才被补)。注意
    # 与 disk 划界:文案含「vanished」但不是盘故障。
    ("RuntimeError", "rebuild", "staging dir vanished: /app/data/dbip_city.lmdb.12.new.99 "
     "— aborting rebuild instead of ghost-building against an unlinked inode (#2001)", "other", None),
    # #2015:dbip_city / geolite_city 落盘前校验的四条新拒收文案,一律归
    # parse(#1965 同类:守卫文案落 other 会撑大 other 占比)。后缀
    # 「existing data file kept」只是给人读的,分类靠守卫词汇本身
    # (事实包 §6「带后缀就归 parse」的说法经实测不成立)。
    ("RuntimeError", "download", "dbip_city: corrupt gzip stream (EOFError: truncated); existing data file kept", "parse", None),
    ("RuntimeError", "download", "dbip_city: only 100 rows (<5000000) — existing data file kept", "parse", None),
    ("RuntimeError", "download", "geolite_city: cannot open mmdb (bad magic); existing data file kept", "parse", None),
    ("RuntimeError", "download", "geolite_city: only 200 mmdb nodes (<3000000) — existing data file kept", "parse", None),
    # review-2026 P3-3:量纲词前无修饰词的形状也要命中(防以后删掉 mmdb 落 other)。
    ("RuntimeError", "download", "geolite_city: only 200 nodes (<3000000) — existing data file kept", "parse", None),
]


@pytest.mark.parametrize("exc_type,error_code,text,category,family", CASES)
def test_classify_failure_table(exc_type, error_code, text, category, family):
    assert classify_failure("download", exc_type, error_code, text) == (category, family)


def test_error_family_delegation_preserves_old_domain():
    """委托后旧闭集行为逐位不变(mirror literals 的 Python 侧口径)。"""
    from ipdb import _ops_detectors
    assert _ops_detectors._error_family("download", "HTTP Error 403: Forbidden") == "http_403"
    assert _ops_detectors._error_family("download", "timed out") == "timeout"
    assert _ops_detectors._error_family("download", "<urlopen error x>") == "network"
    assert _ops_detectors._error_family("download", "zero records") == "download"  # parse→旧兜底
    assert _ops_detectors._error_family("weird_code", "") == "weird_code"
    assert _ops_detectors._error_family("", "") == "download"


# ── 迁移与留存(design §7.2)───────────────────────────────────

@pytest.fixture
def alerts_env(tmp_path, monkeypatch):
    monkeypatch.setenv("IP_RADAR_ALERTS_DB", str(tmp_path / "alerts.db"))
    _alerts._factories.clear()
    yield tmp_path / "alerts.db"
    _alerts._factories.clear()


def test_legacy_db_upgraded_in_place(alerts_env):
    """老库(无 failure_events,update_events 有行)首次连接自动长表:
    旧行逐字不变,新表可写;再连一次幂等(证据永不灭失,哲学 1)。"""
    old = sqlite3.connect(str(alerts_env))
    old.executescript("""
      CREATE TABLE IF NOT EXISTS update_events (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        source TEXT NOT NULL, at REAL NOT NULL, record_count INTEGER);
      INSERT INTO update_events (source, at, record_count)
        VALUES ('greensnow', 1000.0, 42);
    """)
    old.commit()
    old_row = old.execute("SELECT source, at, record_count FROM update_events").fetchone()
    old.close()

    _alerts.record_failure("greensnow", "download", at=2000.0,
                           error_code="download", error_text="HTTP Error 403")

    conn = sqlite3.connect(str(alerts_env))
    assert conn.execute("SELECT source, at, record_count FROM update_events").fetchone() == old_row
    n, nf = conn.execute(
        "SELECT (SELECT COUNT(*) FROM update_events),"
        " (SELECT COUNT(*) FROM failure_events)").fetchone()
    assert (n, nf) == (1, 1)
    conn.close()
    _alerts.record_failure("greensnow", "download", at=2001.0)   # 幂等再连
    conn = sqlite3.connect(str(alerts_env))
    assert conn.execute("SELECT COUNT(*) FROM failure_events").fetchone()[0] == 2


# ── R7:脱敏与截断 ────────────────────────────────────────────

def test_record_failure_redacts_token_and_truncates(alerts_env):
    text = "failed https://example/feed?token=SECRETVALUE " + "x" * 400
    _alerts.record_failure("s", "download", at=100.0, error_text=text)
    conn = sqlite3.connect(str(alerts_env))
    (tail,) = conn.execute("SELECT error_tail FROM failure_events").fetchone()
    conn.close()
    assert "SECRETVALUE" not in tail
    assert len(tail) <= 200
    assert tail == " ".join(tail.split())   # 连续空白已折叠成单空格


# ── 汇总读面与收窄(design §4.1)───────────────────────────────

def test_failure_summary_aggregate_scope_and_soft(alerts_env):
    now = 10_000.0
    _alerts.record_failure("a", "download", at=now - 10, error_text="HTTP Error 403: Forbidden")
    _alerts.record_failure("a", "download", at=now - 5, error_text="HTTP Error 403: Forbidden")
    _alerts.record_failure("b", "rebuild", at=now - 3, error_text="boom")
    _alerts.record_failure("priv_x", "download", at=now - 1, error_text="denied")
    _alerts.record_failure("a", "download", at=now - 2, error_text="skipped", soft=True)

    full = _alerts.failure_summary(now)
    assert full["failure_source_count_7d"] == 3          # soft 行不计、不拆源数
    rows = full["recent_failures"]
    assert rows[0]["source"] == "a" and rows[0]["count_7d"] == 2
    assert rows[0]["category"] == "http_status"
    assert rows[0]["last_failed_at"] == now - 5
    assert rows[0]["last_error"] == "HTTP Error 403: Forbidden"
    assert all(r["source"] != "priv_x" for r in _alerts.failure_summary(
        now, allowed=frozenset({"a", "b"}))["recent_failures"])
    scoped = _alerts.failure_summary(now, allowed=frozenset({"a", "b"}))
    assert scoped["failure_source_count_7d"] == 2
    soft = _alerts.failure_summary(now, include_soft=True)
    # 软失败独立成组(聚合键含 category):a/download/other 一行 count=1
    assert any(r["source"] == "a" and r["count_7d"] == 1 and r["category"] == "other"
               for r in soft["recent_failures"])


def test_failure_summary_window_and_first_last(alerts_env):
    now = 10_000.0
    _alerts.record_failure("a", "download", at=now - 8 * 86400 + 10)   # 窗外
    _alerts.record_failure("a", "download", at=now - 100, error_text="e1")
    _alerts.record_failure("a", "download", at=now - 1, error_text="e2")
    s = _alerts.failure_summary(now)
    assert s["failure_source_count_7d"] == 1
    row = s["recent_failures"][0]
    assert row["count_7d"] == 2
    assert row["first_failed_at"] == now - 100 and row["last_failed_at"] == now - 1
    assert row["last_error"] == "e2"


# ── prune(design §7.2)────────────────────────────────────────

def test_prune_cuts_only_old_failure_rows(alerts_env):
    now = 1_000_000.0
    _alerts.record_failure("a", "download", at=now - _alerts._WINDOW_S - 1)
    _alerts.record_failure("a", "download", at=now - _alerts._WINDOW_S + 1)
    _alerts.record_event("a", at=now - 100)   # 别的表不碰(窗口内旧行保留)
    _alerts.prune(now)
    conn = sqlite3.connect(str(alerts_env))
    n_fail = conn.execute("SELECT COUNT(*) FROM failure_events").fetchone()[0]
    n_upd = conn.execute("SELECT COUNT(*) FROM update_events").fetchone()[0]
    conn.close()
    assert (n_fail, n_upd) == (1, 1)


# ── consecutive_failures(重启不归零的账口径)───────────────────

def test_consecutive_failures_counts_since_last_success(alerts_env):
    _alerts.record_failure("a", "download", at=1.0)
    _alerts.record_failure("a", "download", at=2.0)
    assert _alerts.consecutive_failures("a") == 2
    _alerts.record_event("a", at=3.0)          # 成功一次
    assert _alerts.consecutive_failures("a") == 0
    _alerts.record_failure("a", "download", at=4.0, soft=True)
    assert _alerts.consecutive_failures("a") == 0   # 软失败不进连败
    _alerts.record_failure("a", "download", at=5.0)
    assert _alerts.consecutive_failures("a") == 1


def test_consecutive_failures_counts_rounds_not_rows(alerts_env):
    """#1714 裁①:告警连败数一轮算一次——同一个 task_id 的多行(多清单
    源 done-但-部分失败逐家一行,#1564 §3.4 的写点形状)只算一次;无
    task_id 的行各行各算一次(存量行 / 测试直写形状,宁少算勿多算的
    例外:数不出轮就按行,不合并)。生产取材:rir_org 2026-12-07 两轮
    × 两家 = 4 行 2 个 task_id(见 design-1714 §2)。"""
    now = time.time()
    for i, tid in enumerate(("t1", "t2")):
        for feed in ("ripe", "afrinic"):
            _alerts.record_failure("rir_org", "download", at=now + i * 10,
                                   error_text="boom", feed=feed, task_id=tid)
    assert _alerts.consecutive_failures("rir_org") == 2
    # 无 task_id 的行(老形状)各行各算
    _alerts.record_failure("solo", "download", at=now, error_text="boom")
    _alerts.record_failure("solo", "download", at=now + 1, error_text="boom")
    assert _alerts.consecutive_failures("solo") == 2


def test_detector_streak_counts_only_whole_download_rows(alerts_env, tmp_path,
                                                         monkeypatch):
    """#1714 裁①+⑤:探测器腿只数「整源下载失败」行(stage=download 且
    feed 为空)——建库失败行不撑下载连败,第一次下载失败不再直接跳 high
    档(生产取材:smet_nrd 2026-12-20 两次建库停顿 + 首次下载失败被记成
    连败 3、severity=high,见 design-1714 §5)。"""
    import ipdb._ops_detectors as det_mod
    monkeypatch.setenv("IP_RADAR_DATA_DIR", str(tmp_path))
    # 造 3 行建库失败(#1748 评审 P2-3:旧行为下 3 恰好撞
    # DOWNLOAD_FAIL_HIGH_THRESHOLD,播种读数直接跳 high——正是生产判例
    # smet_nrd 的形状;修后建库行不播种,当次下载首败 = 1,medium)。
    for i in range(3):
        _alerts.record_failure("smet_nrd", "rebuild", at=100.0 + i,
                               error_text="重建停顿:最后一条输出在 60 分钟前")
    det = det_mod.make_download_fail_detector()
    det({"id": "t1", "source": "smet_nrd", "host": None,
         "state": "failed", "error": "HTTP Error 403: Forbidden",
         "error_code": "download", "batch_id": None, "received": 0,
         "total": 0})
    import yaml
    items_dir = tmp_path / "ops" / "items"
    fms = []
    for p in sorted(items_dir.glob("*.md")):
        text = p.read_text()
        fms.append(yaml.safe_load(text[4:text.find("\n---\n", 4)]))
    assert fms and fms[0]["severity"] == "medium"   # 建库行不撑档
    assert fms[0]["evidence"]["consecutive_failures"] == 1


# ── 任务终态写点(R1/R2/R4/R9)───────────────────────────────

class FakeSource:
    def __init__(self, name, behavior="ok"):
        self.name = name
        self.download_host = "h"
        self.behavior = behavior
        self.load_calls = 0

    def download(self, token=None):
        if self.behavior == "http403":
            import urllib.error
            raise urllib.error.HTTPError("https://x/feed?token=SECRET", 403,
                                         "Forbidden", None, None)
        if self.behavior == "partial":
            self.last_partial_failure = ["deadfeed"]
            self.last_partial_errors = {"deadfeed": "HTTP Error 403: Forbidden"}

    def rebuild(self):
        # 任务面下载成功后的建库相位:进程内车道走 source.rebuild()(无
        # progress 形参 → 不走 rebuild_with_keys 分支)。
        if self.behavior == "rebuild_boom":
            class RebuildAborted(Exception):
                pass
            raise RebuildAborted("rebuild aborted: low memory")

    def load(self):
        self.load_calls += 1


def _make_manager(sources):
    from ipdb._tasks import UpdateManager
    locks = {}
    return UpdateManager(
        resolve_source=lambda n: {s.name: s for s in sources}.get(n),
        lock_for=lambda n: locks.setdefault(n, threading.Lock()),
        concurrency=2), {s.name: s for s in sources}


def _wait_terminal(mgr, task, timeout=5):
    """终态 + 收口齐等:_set_state 的转移唤醒先于 _settle 尾账(#411 既有
    语义),只等状态会读到未落账的窗口 —— _settled 旗标翻转 = 账已写。"""
    state = mgr.wait_for_state(task.id, ("done", "failed", "cancelled"),
                               timeout=timeout)
    assert state is not None, "task never reached terminal state"
    deadline = time.monotonic() + timeout
    while not task._settled:
        if time.monotonic() > deadline:
            raise AssertionError("task never settled")
        time.sleep(0.01)
    return state


def _wait_rows(n, timeout=5):
    """等账行落库:_settle 先翻 _settled 再写账(旗标在锁段内,写账在其后
    的锁段外),只等旗标会读到写账前的窗口;按期望行数轮询到齐为止。"""
    deadline = time.monotonic() + timeout
    rows = []
    while time.monotonic() < deadline:
        try:
            rows = _rows()
        except sqlite3.OperationalError:
            rows = []
        if len(rows) >= n:
            return rows
        time.sleep(0.01)
    raise AssertionError(f"expected >= {n} failure rows, got {len(rows)}")


def _rows():
    conn = sqlite3.connect(str(_alerts._db_path()))
    rows = conn.execute(
        "SELECT source, stage, category, family, feed, exc_type, error_tail,"
        " task_id, soft FROM failure_events ORDER BY id").fetchall()
    conn.close()
    return rows


def test_failed_download_task_writes_row(alerts_env):
    """R1:下载 HTTPError 403 → 一行 download/http_status/http_403,
    尾摘含 HTTP Error 403 且 token 已脱敏,异常类名随行。"""
    src = FakeSource("s403", behavior="http403")
    mgr, _ = _make_manager([src])
    t = mgr.enqueue_one("s403")
    assert _wait_terminal(mgr, t) == "failed"
    [row] = _wait_rows(1)
    assert row[0] == "s403" and row[1] == "download"
    assert row[2] == "http_status" and row[3] == "http_403"
    assert row[5] == "HTTPError"
    assert "HTTP Error 403" in row[6] and "SECRET" not in row[6]
    assert row[7] == t.id and row[8] == 0


def test_failed_rebuild_task_writes_memory_row(alerts_env):
    """R2:进程内建库 RebuildAborted → stage=rebuild,category=memory。"""
    src = FakeSource("sr", behavior="rebuild_boom")
    mgr, _ = _make_manager([src])
    t = mgr.enqueue_one("sr")
    assert _wait_terminal(mgr, t) == "failed"
    [row] = _wait_rows(1)
    assert row[1] == "rebuild" and row[2] == "memory"


def test_done_partial_task_writes_feed_rows(alerts_env):
    """R4:多清单源一个清单失败、任务 done → 每个失败清单一行,带 feed;
    整源按任务号去重后失败数是 1(同一 task_id 两行算一次整源失败)。"""
    src = FakeSource("sp", behavior="partial")
    mgr, _ = _make_manager([src])
    t = mgr.enqueue_one("sp")
    assert _wait_terminal(mgr, t) == "done"
    rows = _wait_rows(1)
    assert len(rows) == 1
    assert rows[0][4] == "deadfeed" and rows[0][7] == t.id
    assert rows[0][2] == "http_status"


def test_ledger_write_failure_does_not_break_state_machine(alerts_env, monkeypatch):
    """R9:写账抛异常 → 任务照样落 failed 并收尾,状态机不变。"""
    from ipdb import _tasks
    monkeypatch.setattr(_alerts, "record_failure",
                        lambda *a, **k: (_ for _ in ()).throw(RuntimeError("db is locked")))
    src = FakeSource("s403", behavior="http403")
    mgr, _ = _make_manager([src])
    t = mgr.enqueue_one("s403")
    assert _wait_terminal(mgr, t) == "failed"
    # 写账失败零冒出(_settle 吞掉只留警告);任务照常落终态,账零行
    deadline = time.monotonic() + 2
    while time.monotonic() < deadline:
        conn = sqlite3.connect(str(alerts_env))
        try:
            n = conn.execute("SELECT COUNT(*) FROM failure_events").fetchone()[0]
        except sqlite3.OperationalError:
            n = 0
        conn.close()
        if n == 0:
            break
        time.sleep(0.05)
    assert n == 0


# ── 调度器软失败分支(R5)─────────────────────────────────────

class _MiniSource:
    name = "ipinfo_lite"
    stale_days = 2
    refresh_exempt = False

    def __init__(self, path):
        self._path = path

    def health(self):
        from ipdb._types import SourceHealth
        return SourceHealth(name=self.name, loaded=True, record_count=1,
                            last_updated=None, is_stale=False)


class _MiniManager:
    def __init__(self, tid, state):
        self._tid, self._state = tid, state

    def task_state(self, tid):
        return self._state

    def task_rebuild_only(self, tid):
        return False

    def task_failure_kind(self, tid):
        return None

    def task_error(self, tid):
        return None

    def enqueue_one_detached(self, name, rebuild_only=False):
        return None


def test_scheduler_reconcile_records_soft_failure(alerts_env, tmp_path):
    """R5:任务 done 但 mtime 未变(非 rebuild-only、无部分失败)→
    soft=1 一行(design §3.4:没配凭据跳过下载的源现在有账可查)。"""
    from ipdb._scheduler import RefreshScheduler
    p = tmp_path / "f.mmdb"
    p.write_text("x")
    src = _MiniSource(p)
    mgr = _MiniManager("t1", "done")
    sch = RefreshScheduler(manager=mgr, enabled_offline_sources=lambda: [src],
                           needs_rebuild_of=lambda s: False)
    sch._last_task["ipinfo_lite"] = "t1"
    sch._baseline_mtime["ipinfo_lite"] = p.stat().st_mtime
    sch._reconcile("ipinfo_lite", src, now=1000.0)
    rows = _rows()
    assert len(rows) == 1 and rows[0][8] == 1 and rows[0][0] == "ipinfo_lite"


# ── R8:重启后探测器首败即 high ────────────────────────────────

def test_detector_streak_survives_restart(alerts_env, tmp_path, monkeypatch):
    """账里已有 3 次失败 → 新进程(新探测器)第一次失败就产 high 条目
    (旧实现内存连败数归零,首败只有 medium)。"""
    import ipdb._ops_detectors as det_mod
    monkeypatch.setenv("IP_RADAR_DATA_DIR", str(tmp_path))
    for i in range(3):
        _alerts.record_failure("spamhaus_drop", "download", at=100.0 + i,
                               error_text="HTTP Error 403: Forbidden")
    # 第 4 行 = 当前这次失败:真实链路里 _settle 先落账再调钩子(钩子读
    # 账播种时当次失败已在账里),直接驱动探测器时由这里补上那一步。
    _alerts.record_failure("spamhaus_drop", "download", at=103.0,
                           error_text="HTTP Error 403: Forbidden")
    det = det_mod.make_download_fail_detector()
    det({"id": "t1", "source": "spamhaus_drop", "host": None,
         "state": "failed", "error": "HTTP Error 403: Forbidden",
         "error_code": "download", "batch_id": None, "received": 0, "total": 0})
    import yaml
    items_dir = tmp_path / "ops" / "items"
    fms = []
    for p in sorted(items_dir.glob("*.md")):
        text = p.read_text()
        fms.append(yaml.safe_load(text[4:text.find("\n---\n", 4)]))
    assert fms and fms[0]["severity"] == "high"
    assert fms[0]["evidence"]["consecutive_failures"] == 4


# ── 并发(design §7.3)────────────────────────────────────────

def test_concurrent_writes_no_lock_errors(alerts_env):
    """8 线程各写 50 行,同时 2 线程反复 observe_update / prune:
    无 database is locked 冒出,行数恰好 400。"""
    errors = []

    def writer(k):
        try:
            for i in range(50):
                _alerts.record_failure(f"s{k}", "download",
                                       at=1000.0 + i, error_text="e")
        except Exception as e:   # noqa: BLE001
            errors.append(e)

    def churn(src_name):
        try:
            for i in range(50):
                _alerts.observe_update(src_name, mtime=2000.0 + i)
                _alerts.prune(3000.0)
        except Exception as e:   # noqa: BLE001
            errors.append(e)

    ts = [threading.Thread(target=writer, args=(k,)) for k in range(8)]
    ts += [threading.Thread(target=churn, args=(f"other{k}",)) for k in range(2)]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    assert errors == []
    conn = sqlite3.connect(str(alerts_env))
    n = conn.execute("SELECT COUNT(*) FROM failure_events").fetchone()[0]
    conn.close()
    assert n == 400


# ── 派生文件(T5,design §4.2)────────────────────────────────

def test_write_failure_summary_file_and_report_line(alerts_env, tmp_path, monkeypatch):
    monkeypatch.setenv("IP_RADAR_DATA_DIR", str(tmp_path))
    from ipdb import _ops_rounds
    _alerts.record_failure("interserver", "download", at=time.time() - 5,
                           error_text="HTTP Error 403: Forbidden")
    path = _ops_rounds.write_failure_summary_file()
    import json
    data = json.loads(Path(path).read_text())
    assert data["failure_source_count_7d"] == 1
    assert data["recent_failures"][0]["source"] == "interserver"
    # 脏标记:record_failure 置位 → 落盘即视为已消费(扫描侧清位)
    assert _alerts.failure_summary_stale() is True
    _alerts.mark_failure_summary_flushed()
    assert _alerts.failure_summary_stale() is False


# ── 评审回修(P2-4 / P2-6)────────────────────────────────────

def test_failure_ledger_since_marks_window_completeness(alerts_env):
    """P2-4(#1714 裁②改口径):账的起点 = 建表时刻(ledger_meta 一次
    写入),不再是首条失败行——零失败也能答「7 天窗口满没满」:时刻早
    于 now-7d = 满窗,晚于 = 窗口还不完整;首条失败之后起点不动(prune
    删旧行也不再后移)。"""
    fs = _alerts.failure_summary(time.time())
    t_since = fs["failure_ledger_since"]
    assert t_since is not None                    # 新库即有起点(建表时刻)
    assert fs["failure_source_count_7d"] == 0     # 零失败,起点仍非空
    _alerts.record_failure("a", "download", at=t_since - 1, error_text="boom")
    _alerts.record_failure("b", "rebuild", at=time.time(), error_text="boom")
    fs2 = _alerts.failure_summary(time.time())
    # 精确 ==(#1748 评审 P2-2):REAL 往返逐位相同;approx 的 rel=1e-6
    # 在 epoch 秒量级容差 ±1764 秒,盖不住「每连接重写起点」这种回归。
    assert fs2["failure_ledger_since"] == t_since  # 不随首行动


def test_legacy_db_backfills_ledger_since_on_first_open(alerts_env):
    """#1714 裁②迁移:已有库(本用例用裸 sqlite3 造的无 ledger_meta 行
    的库)第一次经 _alerts 打开时补记一行,取值 = 补记那一刻——存量库
    真实记账起点不可考,宁取晚不谎称更早(注释口径见 _ensure_ledger_since)。"""
    old = sqlite3.connect(str(alerts_env))
    old.executescript(_alerts._SCHEMA)            # 建表但不写 meta(旧代码形状)
    old.commit()
    old.close()
    t_open = time.time()
    fs = _alerts.failure_summary(time.time())
    assert fs["failure_ledger_since"] is not None
    assert fs["failure_ledger_since"] >= t_open - 5
    # 幂等:再开不后移(精确 ==,同上条;approx 盖不住每连接重写的回归)
    assert _alerts.failure_summary(
        time.time())["failure_ledger_since"] == fs["failure_ledger_since"]


# ── #1714 裁④:归类器补认生产真实错误串(design-1714 §4b 语料)──

def test_classify_production_count_floor_is_parse():
    """生产 2026-12-07 rir_org/ripe 数量下限拒收行:原先落 other,补认
    归 parse(逐清单行无异常对象,只能靠文字)。"""
    assert classify_failure(
        "download", None, "download",
        "rir_org/ripe: only 4163380 inetnum objects (<5160000)"
        " — existing file kept") == ("parse", None)


def test_classify_production_count_floor_afrinic_is_parse():
    """生产 2026-12-07 rir_org/afrinic 同形状(同一认法的第二条语料)。"""
    assert classify_failure(
        "download", None, "download",
        "rir_org/afrinic: only 178751 inetnum objects (<190000)"
        " — existing file kept") == ("parse", None)


def test_classify_production_truncated_download_is_network():
    """生产 2026-12-13 截断下载行(DownloadTruncated 的文字形状,逐清单
    行无异常对象):原先落 other,补认归 network。"""
    assert classify_failure(
        "download", None, "download",
        "truncated download: https://example.com/ARTEX.txt"
        " — got 13731 of 16608 bytes") == ("network", None)


def test_failed_defensive_code_narrowed_to_download_stage(alerts_env):
    """P2-6:防御码(source_not_found)的 stage 列归 download(设计口径
    二值),原始码走 error_code 进分类器(other),证据不丢。"""
    from ipdb._tasks import UpdateManager

    class _T:
        source_name = "sx"
        state = "failed"
        error_code = "source_not_found"
        exc_type = None
        error = "source disappeared"
        id = "tx"
        partial_failure = None
        partial_errors = None

    UpdateManager._write_failure_rows(object.__new__(UpdateManager), _T())
    [row] = _rows()
    assert row[0] == "sx" and row[1] == "download"
    assert row[2] == "other" and row[7] == "tx"


def test_summary_stale_ages_out_without_new_failures(alerts_env, tmp_path,
                                                     monkeypatch):
    """P2-1:无新失败时窗口照常滑动——文件超龄(_FAILURE_SUMMARY_MAX_AGE_S)
    后 failure_summary_stale 必须为真,否则文件里已出窗的旧失败被运营轮
    报告多算(宁少算)。锚:盘上文件 mtime(本进程还没写过)。"""
    monkeypatch.setenv("IP_RADAR_DATA_DIR", str(tmp_path))
    # 模块级脏标记/落盘锚是全局态,前面的用例会留残留;本用例只测龄期
    # 分支,先把两态归零(同模块其他用例照旧)。
    _alerts._failure_summary_dirty = False
    _alerts._failure_summary_flushed_at = None
    from ipdb import _ops_store
    p = _ops_store.ops_root() / "failure-summary.json"
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text("{}\n")
    now = time.time()
    fresh = now - _alerts._FAILURE_SUMMARY_MAX_AGE_S + 600
    old = now - _alerts._FAILURE_SUMMARY_MAX_AGE_S - 600
    import os
    os.utime(p, (fresh, fresh))
    assert _alerts.failure_summary_stale(now) is False
    os.utime(p, (old, old))
    assert _alerts.failure_summary_stale(now) is True
    # 脏标记优先于龄期
    _alerts.record_failure("a", "download", at=now, error_text="boom")
    assert _alerts.failure_summary_stale(now) is True
    _alerts.mark_failure_summary_flushed()
    # 刚落盘:本进程锚接管,不超龄 → False
    assert _alerts.failure_summary_stale(now) is False


# ── #1727(design-1714 §4b):键名跨语言镜像(运营轮报告消费方)──────

def test_failure_summary_key_names_mirror_round_report_consumer(alerts_env):
    """#1727 键名镜像(Python 产侧):failure_summary 的顶层键与
    recent_failures 行键,与消费方 ops/pipeline-core/pipeline/round-report.mjs
    healthReadings 读的 failure_source_count_7d / recent_failures[].count_7d
    / .source / .category(每日摘要 _ops_notify._render_digest 读同一批键)
    同名——任一侧改名,两侧必须同批改,先例 test_ops_mirror_literals.py。
    JS 侧逐字行的镜像钉在 ops/pipeline-core/tests/round-report.test.mjs。"""
    now = time.time()
    _alerts.record_failure("a", "download", at=now - 10,
                           error_text="HTTP Error 403: Forbidden")
    fs = _alerts.failure_summary(now)
    assert set(fs) == {"generated_at", "window_s", "failure_ledger_since",
                       "failure_source_count_7d", "recent_failures"}
    [row] = fs["recent_failures"]
    assert set(row) == {"source", "stage", "category", "count_7d",
                        "first_failed_at", "last_failed_at", "last_error"}
