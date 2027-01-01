"""#1043 H2:哈希留档接入点、失败语义、启动播种。

钉什么(设计稿 §9.2 用例 10/14/15 + 变异 M5/M6):
- iter_rows 流式遍历证据索引:迭代器、跳过反查子库登记项与坏行、
  同键多行连续产出;
- 哈希过滤与 _revindex.key_type_of 同口径(四种标准写法进,其余不进);
- rebuild_with_keys 在 staged.commit() 之后归档(用例 10):首轮建档、
  同纪元幂等、跨纪元 rounds 推进;
- 失败语义(用例 14):留档失败不挡源重建,三痕迹(日志 ERROR /
  _lag.json / /api/db-status warnings),恢复补课 + 跨纪元 WARNING;
- /api/db-status warnings 按 allowed 收窄,私源名不出海;
- 锁被占(RetentionBusy)不挡重建、_lag.json 走独立短锁立即落盘;
- 启动播种(用例 15):无归档记录且有证据索引纪元的带键源各归档一次,
  重启幂等;空目录零写盘;
- lifespan 起停播种线程、无线程异常泄漏;
- 流式归档内存增量 < 32 MB(红线 64 MB 的 2 倍余量,假源读数);
- ransomware_live 形状的 STIX 源哈希行归档(复用其夹具)。

全部 fake/stub、零网络、零私名 patch(桩经公开参数 store=/root=/
round_at=/sources= 注入);测试目录全用 tmp_path 或测试态 data_dir,
不碰真实数据与 .eval-gate-mirror。
"""
import inspect
import json
import logging
import os
import psutil
import threading
import time
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

import lmdb
import pytest
import routers.sources as sources_router

import ipdb._revindex as _revindex
from ipdb import _hashretention as _hashretention_mod
from ipdb import _strkeys
from ipdb._hashretention import (
    RetentionReader,
    RetentionStore,
    archive_source_keys,
    clear_lag,
    default_root,
    lag_warning_line,
    read_lag,
    record_lag,
    seed_unarchived_sources,
)
from ipdb._hashretention._index import exclusive
from ipdb._hashretention._layout import (
    day_number,
    fmt_round,
    lag_path,
    read_meta,
    ts_number,
    write_meta,
)
from ipdb._hashretention._store import status
from ipdb._sources import _lmdb as _db
from tests.core.test_scope_wiring import _issue, scoped_registry
from tests.core.test_strkeys import _Ev, _FakeSrc, _RebuildingSrc


FIXED_NOW = datetime(2026, 12, 12, 12, 0, 0, tzinfo=timezone.utc)


ROWS = [
    # 2 条 md5 哈希 + 1 条域名
    ("md5:" + "a" * 32, _Ev({"classification_type": "c2-server",
                             "verdict": "malicious", "marker": "h1"})),
    ("md5:" + "b" * 32, _Ev({"classification_type": "c2-server",
                             "verdict": "malicious", "marker": "h2"})),
    ("evil.example", _Ev({"classification_type": "c2-server",
                          "verdict": "malicious", "marker": "d1"})),
]


def _commit_store(src):
    """stage_keys + commit:不经 rebuild_with_keys 建一个已提交键库
    (模拟上线前已有证据索引的源,用例 15 用)。"""
    staged = _strkeys.stage_keys(src)
    assert staged is not None
    staged.commit()
    return staged


# ── iter_rows(#1043 H2 接入面)──────────────────────────────

def test_iter_rows_streams_and_skips_revindex_and_bad_rows(tmp_path,
                                                            monkeypatch,
                                                            caplog):
    """迭代器产出 (键, 证据行):反查子库登记项(非 37 字节)与坏 JSON 行
    跳过并打汇总 WARNING,同一键多行连续产出。"""
    src = _FakeSrc(tmp_path, ROWS + [("evil.example", _Ev({"marker": "E2"}))])
    monkeypatch.setenv(_revindex.SWITCH_ENV, "1")   # 建反查索引 → 主库多一条登记项
    _commit_store(src)
    monkeypatch.delenv(_revindex.SWITCH_ENV)

    # 手工塞一条坏 JSON 行(37 字节合法键形,值解不了)
    epoch = _db.read_ptr(_strkeys.keys_base(src))
    env_dir = _db.env_dir(_strkeys.keys_base(src), epoch)
    env = lmdb.open(str(env_dir), subdir=True, writemap=False, max_dbs=1)
    try:
        with env.begin(write=True) as txn:
            txn.put(b"\x11" * 32 + b"\x00" + b"\x00\x00\x00\x63",
                    b"{not json")
    finally:
        env.close()

    it = _strkeys.iter_rows(_strkeys.keys_base(src))
    assert inspect.isgenerator(it)
    with caplog.at_level(logging.WARNING, logger="ipdb._strkeys"):
        out = list(it)
    keys = [k for k, _e in out]
    assert set(keys) == {"md5:" + "a" * 32, "md5:" + "b" * 32, "evil.example"}
    # 同键多行连续产出(evil.example 两条相邻:首末次出现位置差 1)
    assert keys.count("evil.example") == 2
    first = keys.index("evil.example")
    last = len(keys) - 1 - keys[::-1].index("evil.example")
    assert last - first == 1
    ev0 = dict(out[0][1])
    assert ev0["classification_type"] == "c2-server"
    assert any("bad row(s) skipped" in r.message for r in caplog.records)


def test_iter_rows_shares_env_with_concurrent_reads(tmp_path):
    """修批 P1-1:iter_rows 借 _OPEN_ENVS 弱值表共享只读 env 且绝不显式
    close——先 read_rows 预热 _KEY_ENVS,在查询侧活跃读事务期间跑
    iter_rows(含提前 break),共享 env、事务与后续 read_rows 全部正常,
    不复现 lmdb.Error: Attempt to operate on closed/deleted/dropped object。"""
    src = _FakeSrc(tmp_path, ROWS)
    _commit_store(src)
    base = _strkeys.keys_base(src)
    assert _strkeys.read_rows(base, "md5:" + "a" * 32)   # 预热 _KEY_ENVS
    q_env = _strkeys._key_env(
        _db.env_dir(base, _db.read_ptr(base)))            # 查询侧共享句柄
    with q_env.begin() as txn:
        assert txn.get(b"__warm__") is None               # 事务活跃中
        out = list(_strkeys.iter_rows(base))              # 全扫不打崩共享 env
        assert {"md5:" + "a" * 32, "md5:" + "b" * 32,
                "evil.example"} <= {k for k, _e in out}
        it = _strkeys.iter_rows(base)
        next(it)                                          # 消费方提前 break
        del it                                            # 触发生成器 finally
        assert txn.get(b"__warm__") is None               # 事务仍活着
        assert q_env.info()["map_size"] > 0               # env 未被关死
    assert _strkeys.read_rows(base, "md5:" + "b" * 32)    # 后续查询照常


def test_iter_rows_unreadable_epoch_raises_and_archive_records_lag(tmp_path):
    """修批 P2-2①:证据索引现役纪元目录缺失 → iter_rows 重试 2 次后打
    WARNING 抛 RuntimeError(不伪装成 0 行哈希);archive_source_keys
    接住并记 _lag.json。"""
    import shutil

    src = _FakeSrc(tmp_path, [("md5:" + "a" * 32, _Ev({"v": 1}))])
    _commit_store(src)
    base = _strkeys.keys_base(src)
    shutil.rmtree(_db.env_dir(base, _db.read_ptr(base)))  # 删现役纪元目录
    with pytest.raises(RuntimeError):
        list(_strkeys.iter_rows(base))
    root = tmp_path / "hash-retention"
    assert archive_source_keys(src, root=root, round_at=FIXED_NOW) is None
    assert read_lag(root)["fakekeys"]["epoch"] == 1


def test_hash_filter_matches_key_type_of(tmp_path):
    """哈希判定与 key_type_of 同口径:四种标准写法进留档,大写非规范、
    域名、URL 不进(§0.2(b) 已核实的等价性)。"""
    rows = [
        ("md5:" + "a" * 32, _Ev({"v": 1})),
        ("sha1:" + "b" * 40, _Ev({"v": 1})),
        ("sha256:" + "c" * 64, _Ev({"v": 1})),
        ("sha512:" + "d" * 128, _Ev({"v": 1})),
        # 非标准写法:key_type_of 返回 None,不进留档
        ("MD5:" + "e" * 32, _Ev({"v": 1})),
        ("md5:" + "F" * 32, _Ev({"v": 1})),
        ("plainhashnoprefix" + "0" * 48, _Ev({"v": 1})),
        ("evil.example", _Ev({"v": 1})),
        ("https://evil.example/payload.exe", _Ev({"v": 1})),
    ]
    src = _FakeSrc(tmp_path, rows)
    _commit_store(src)               # 先建已提交证据索引(归档入口的入口条件)
    root = tmp_path / "hash-retention"
    rep = archive_source_keys(src, root=root,
                              round_at=FIXED_NOW)
    assert rep is not None
    assert rep.rows == 4
    # 证据索引里四型都在(域名/URL 行也在库里),只有哈希行进原始文件
    raw_files = list((root / "raw").rglob("*.jsonl.gz"))
    assert raw_files, "raw file missing"
    import gzip
    lines = gzip.decompress(raw_files[0].read_bytes()).decode("utf-8").splitlines()
    ks = sorted(json.loads(l)["k"] for l in lines)
    assert ks == ["md5:" + "a" * 32, "sha1:" + "b" * 40,
                  "sha256:" + "c" * 64, "sha512:" + "d" * 128]


# ── 用例 10:rebuild_with_keys 接入 + 同纪元幂等 + 跨纪元推进 ──

CASE10_ROWS = [
    ("md5:" + "1" * 32, _Ev({"classification_type": "c2-server",
                             "verdict": "malicious", "marker": "h1"})),
    ("sha256:" + "2" * 64, _Ev({"classification_type": "c2-server",
                                "verdict": "malicious", "marker": "h2"})),
    ("sha1:" + "3" * 40, _Ev({"classification_type": "c2-server",
                              "verdict": "malicious", "marker": "h3"})),
    ("evil.example", _Ev({"classification_type": "c2-server",
                          "verdict": "malicious", "marker": "d1"})),
    ("other.example", _Ev({"classification_type": "c2-server",
                           "verdict": "malicious", "marker": "d2"})),
]


def _raw_lines(root, source):
    import gzip
    files = sorted((root / "raw" / source).glob("*.jsonl.gz"))
    assert files
    return [json.loads(l) for f in files
            for l in gzip.decompress(f.read_bytes()).decode("utf-8").splitlines()]


def _stats(root, key):
    from ipdb._hashretention import RetentionReader
    with RetentionReader.open(root) as rd:
        hits = rd.lookup(key)
        assert hits, f"no retention entry for {key}"
        return hits[0][0], hits[0][1]


def test_case10_rebuild_with_keys_archives_and_dedups_second_round(tmp_path,
                                                                   monkeypatch):
    """用例 10:首轮建档(3 哈希进,2 域名不进,epoch=1);改 mtime 二轮
    (同内容新纪元)→ rounds=2、last_listed_ts 推进、meta 纪元推进。
    #2327 换道后 rebuild_with_keys 只在 catchup 关时兜底就地归档,本用例
    测的就是那段兜底,故关掉 catchup。"""
    from ipdb._hashretention._layout import read_meta, ts_number
    from ipdb._strkeys import rebuild_with_keys

    monkeypatch.setenv("IP_RADAR_RETENTION_CATCHUP", "0")
    src = _RebuildingSrc(tmp_path, CASE10_ROWS)
    n = rebuild_with_keys(src)
    assert n > 0                              # IP 腿照常提交
    root = tmp_path / "hash-retention"
    meta = read_meta(root)
    assert meta["sources"]["fakekeys"]["epoch"] == 1
    lines = _raw_lines(root, "fakekeys")
    assert sorted(l["k"] for l in lines) == [
        "md5:" + "1" * 32, "sha1:" + "3" * 40, "sha256:" + "2" * 64]
    name1, sv1 = _stats(root, "md5:" + "1" * 32)
    assert (name1, sv1.rounds) == ("fakekeys", 1)
    ts1 = sv1.last_listed_ts

    os.utime(src._path, (1_700_000_000, 1_700_000_000))   # 换 mtime → 新签名
    n2 = rebuild_with_keys(src)
    assert n2 > 0
    meta2 = read_meta(root)
    assert meta2["sources"]["fakekeys"]["epoch"] == 2
    assert len(_raw_lines(root, "fakekeys")) == 3   # unchanged 不追加原始行
    _name2, sv2 = _stats(root, "md5:" + "1" * 32)
    assert sv2.rounds == 2
    assert sv2.last_listed_ts > ts1 or sv2.last_listed_ts >= ts_number(
        datetime.now(timezone.utc).replace(microsecond=0)) - 5


def test_same_epoch_second_call_skips_without_double_round(tmp_path):
    from ipdb._hashretention import archive_source_keys as arch
    src = _FakeSrc(tmp_path, [("md5:" + "a" * 32, _Ev({"v": 1}))])
    _commit_store(src)
    root = tmp_path / "hash-retention"
    rep1 = arch(src, root=root, round_at=FIXED_NOW)
    assert rep1 is not None
    _n, sv = _stats(root, "md5:" + "a" * 32)
    assert sv.rounds == 1
    rep2 = arch(src, root=root, round_at=FIXED_NOW)   # 同 (源, 纪元) 重入
    assert rep2 is None
    _n2, sv2 = _stats(root, "md5:" + "a" * 32)
    assert sv2.rounds == 1


def test_no_archive_when_commit_skipped_or_aborted(tmp_path):
    """四条未提交场景都不触达留档:has_keys=False / 0 行 / rebuild 抛错 /
    IP 提交后原始文件被换。"""
    from ipdb._strkeys import rebuild_with_keys

    # ① has_keys=False
    class _NoKeys(_RebuildingSrc):
        has_keys = False
    d1 = tmp_path / "s1"; d1.mkdir()
    s1 = _NoKeys(d1, CASE10_ROWS)
    assert rebuild_with_keys(s1) > 0
    assert not (d1 / "hash-retention").exists()

    # ② staged is None(0 行)
    d2 = tmp_path / "s2"; d2.mkdir()
    s2 = _RebuildingSrc(d2, [])
    assert rebuild_with_keys(s2) > 0
    assert not (d2 / "hash-retention").exists()

    # ③ rebuild 抛错
    d3 = tmp_path / "s3"; d3.mkdir()
    class _Boom(_RebuildingSrc):
        def rebuild(self, progress=None):
            raise RuntimeError("boom")
    s3 = _Boom(d3, CASE10_ROWS)
    with pytest.raises(RuntimeError):
        rebuild_with_keys(s3)
    assert not (d3 / "hash-retention").exists()

    # ④ IP 提交后原始文件被换(键库提交中止)
    d4 = tmp_path / "s4"; d4.mkdir()
    class _Swap(_RebuildingSrc):
        def rebuild(self, progress=None):
            n = super().rebuild(progress)
            self._path.write_text("9.9.9.9\n")
            return n
    s4 = _Swap(d4, CASE10_ROWS)
    with pytest.raises(RuntimeError, match="raw file changed"):
        rebuild_with_keys(s4)
    assert not (d4 / "hash-retention").exists()


# ── 用例 14:失败不挡重建 + 三痕迹 + 补课 + 跨纪元 WARNING ──

class _StatusOnlySource:
    """进注册表只为了 /api/db-status 的 enabled 名单带出源名
    (照 test_scope_wiring.FakeSource 同形;不参与重建)。"""

    def __init__(self, name, records=1):
        self.name = name
        self.fields = ("marker",)
        self._records = records

    def health(self):
        from ipdb._types import SourceHealth
        return SourceHealth(name=self.name, loaded=True,
                            record_count=self._records,
                            last_updated="2026-06-12T00:00:00Z",
                            is_stale=False)

    def query(self, ip):
        return {"country_code": "AA"}


def _data_dir_root():
    from ipdb._hashretention._layout import default_root as dr
    return dr()


def test_case14_apply_failure_does_not_block_rebuild_and_records_three_traces(
        tmp_path, monkeypatch, caplog):
    """用例 14:第 2 轮 apply_round 桩成 disk full → 重建照常、.ptr=2、
    三痕迹齐;第 3 轮补课(epoch=3)→ _lag.json 删、status 回 0、
    db-status 警告清空、跨纪元 WARNING(previous=1 current=3)。"""
    from ipdb import _registry as reg
    from ipdb._hashretention._store import RetentionStore, status
    from ipdb._strkeys import rebuild_with_keys

    monkeypatch.setenv("IP_RADAR_DATA_DIR", str(tmp_path))
    # #2327:本用例测 rebuild 兜底就地归档的三痕迹,catchup 关才走这条。
    monkeypatch.setenv("IP_RADAR_RETENTION_CATCHUP", "0")
    reg.install_sources([_StatusOnlySource("fakekeys")])
    src = _RebuildingSrc(tmp_path, CASE10_ROWS)
    root = _data_dir_root()
    n1 = rebuild_with_keys(src)                       # 第 1 轮成功 epoch=1
    assert n1 > 0
    assert read_meta(root)["sources"]["fakekeys"]["epoch"] == 1

    def boom(self, source, round_at, rows, *, epoch=None, **_kw):
        raise RuntimeError("disk full")

    mp = pytest.MonkeyPatch()
    mp.setattr(RetentionStore, "apply_round", boom)
    try:
        os.utime(src._path, (1_700_000_100, 1_700_000_100))
        with caplog.at_level(logging.ERROR,
                             logger="ipdb._hashretention._hook"):
            n2 = rebuild_with_keys(src)               # 第 2 轮:归档失败
    finally:
        mp.undo()
    assert n2 > 0                                     # ① 重建不被挡
    assert _db.read_ptr(_strkeys.keys_base(src)) == 2  # 键库照常推进
    # 痕迹 ①:日志 ERROR
    assert any("hash retention apply failed for fakekeys epoch=2" in r.message
               and "disk full" in r.message
               for r in caplog.records if r.levelno == logging.ERROR)
    # 痕迹 ②:_lag.json + status 退出码 1
    lag = read_lag(root)
    assert lag["fakekeys"]["epoch"] == 2
    assert "disk full" in lag["fakekeys"]["error"]
    code, _lines = status(root)
    assert code == 1
    # 痕迹 ③:GET /api/db-status warnings(经 default_root 消费;
    # 端点实时读 IP_RADAR_DATA_DIR,已 monkeypatch 进 tmp_path)
    from fastapi.testclient import TestClient
    import main
    client = TestClient(main.app)
    r = client.get("/api/db-status", headers={"x-ipradar-client": "web"})
    assert r.status_code == 200
    assert r.json()["warnings"] == ["哈希留档上次归档失败:fakekeys"]

    # 第 3 轮撤桩补课(epoch=3,隔了纪元 2)
    caplog.clear()
    os.utime(src._path, (1_700_000_200, 1_700_000_200))
    with caplog.at_level(logging.WARNING,
                         logger="ipdb._hashretention._hook"):
        n3 = rebuild_with_keys(src)
    assert n3 > 0
    assert read_meta(root)["sources"]["fakekeys"]["epoch"] == 3
    assert not lag_path(root).exists()                # _lag.json 文件被删
    code3, _l3 = status(root)
    assert code3 == 0
    r3 = client.get("/api/db-status", headers={"x-ipradar-client": "web"})
    assert r3.json()["warnings"] == []
    assert any("hash retention skipped epochs" in r.message
               and "previous=1" in r.message and "current=3" in r.message
               for r in caplog.records if r.levelno == logging.WARNING)


def test_db_status_warnings_respects_allowed_scope_no_private_leak(
        tmp_path, monkeypatch, scoped_registry, key_env):
    """痕迹 ③ 私源收窄:匿名绝不见私源名;合法 Bearer 点名才见。
    修批 P1-3:不碰全局 default_root,IP_RADAR_DATA_DIR 指进 tmp_path
    (_lag.json 与 _lag.lock 都落临时目录)。"""
    from fastapi.testclient import TestClient
    import main

    monkeypatch.setenv("IP_RADAR_DATA_DIR", str(tmp_path))
    root = default_root()
    lp = lag_path(root)
    try:
        record_lag(root, "priv_x", 2, "boom", at=FIXED_NOW)
        client = TestClient(main.app)
        anon = client.get("/api/db-status", headers={"x-ipradar-client": "web"})
        assert anon.status_code == 200
        assert anon.json()["warnings"] == []          # 私源名不出海
        token = _issue("warn-scoped", sources=["priv_x"])
        authed = client.get("/api/db-status",
                            headers={"Authorization": f"Bearer {token}"})
        assert authed.json()["warnings"] == ["哈希留档上次归档失败:priv_x"]
        record_lag(root, "pub_a", 1, "boom", at=FIXED_NOW)
        anon2 = client.get("/api/db-status", headers={"x-ipradar-client": "web"})
        assert anon2.json()["warnings"] == ["哈希留档上次归档失败:pub_a"]
    finally:
        lp.unlink(missing_ok=True)


def test_compaction_failure_does_not_record_lag(tmp_path, monkeypatch):
    """compaction_failed=True = 轮已提交:清旧登记、不新记(H1 修批 P2-5)。"""
    from ipdb._hashretention._store import RoundReport, RetentionStore
    src = _FakeSrc(tmp_path, [("md5:" + "a" * 32, _Ev({"v": 1}))])
    _commit_store(src)
    root = tmp_path / "hash-retention"
    record_lag(root, "fakekeys", 9, "old failure", at=FIXED_NOW)
    assert lag_path(root).exists()

    def fake_apply(self, source, round_at, rows, *, epoch=None, **_kw):
        return RoundReport(source=source, round_at=round_at, rows=1,
                           compaction_failed=True)

    monkeypatch.setattr(RetentionStore, "apply_round", fake_apply)
    rep = archive_source_keys(src, root=root, round_at=FIXED_NOW)
    assert rep is not None and rep.compaction_failed
    assert not lag_path(root).exists()               # 清掉了,且没有新登记


def test_lock_held_busy_does_not_block_rebuild_and_records_lag(tmp_path,
                                                               caplog):
    """主锁被占:RetentionBusy 被接住不外抛,_lag.json 走独立短锁立即落盘。"""
    src = _FakeSrc(tmp_path, [("md5:" + "a" * 32, _Ev({"v": 1}))])
    _commit_store(src)
    root = tmp_path / "hash-retention"
    acquired = threading.Event()
    release = threading.Event()

    def hold():
        with exclusive(root):
            acquired.set()
            release.wait(10)

    t = threading.Thread(target=hold, daemon=True)
    t.start()
    assert acquired.wait(5)
    try:
        with caplog.at_level(logging.ERROR, logger="ipdb._hashretention._hook"):
            rep = archive_source_keys(src, root=root,
                                      store=RetentionStore(root, wait_s=0.3))
        assert rep is None                            # 不外抛
        assert any("hash retention apply failed" in r.message
                   for r in caplog.records)
        assert lag_path(root).exists()                # 主锁仍被占时已落盘
        assert not release.is_set()
    finally:
        release.set()
        t.join(5)


def test_bad_meta_json_does_not_escape_archive(tmp_path, caplog):
    """修批 P1-4:index.lmdb.meta 写成非对象 JSON([])时
    archive_source_keys 绝不外抛——返回 None,apply_round 因 read_meta
    unavailable 失败后按三痕迹记 _lag.json。"""
    src = _FakeSrc(tmp_path, [("md5:" + "a" * 32, _Ev({"v": 1}))])
    _commit_store(src)
    root = tmp_path / "hash-retention"
    root.mkdir(parents=True)
    (root / "index.lmdb.meta").write_text("[]", encoding="utf-8")
    with caplog.at_level(logging.ERROR, logger="ipdb._hashretention._hook"):
        rep = archive_source_keys(src, root=root, round_at=FIXED_NOW)
    assert rep is None                                 # 不外抛,返回 None
    assert any("hash retention apply failed for fakekeys epoch=1"
               in r.message for r in caplog.records)
    assert read_lag(root)["fakekeys"]["epoch"] == 1    # 写入 _lag.json


def test_read_lag_corrupt_or_non_object_returns_empty(tmp_path):
    """修批 P2-2②:_lag.json 损坏或顶层非对象时 read_lag 不抛,返回 {}。"""
    root = tmp_path / "hash-retention"
    root.mkdir(parents=True)
    lp = lag_path(root)
    for payload in ("{broken json", "[]"):
        lp.write_text(payload, encoding="utf-8")
        assert read_lag(root) == {}


def test_clear_lag_partial_keeps_file_until_last(tmp_path):
    """修批 P2-2③:两个落后源时 clear_lag 清一个仍保留文件与另一源;
    清完最后一个才删文件。"""
    root = tmp_path / "hash-retention"
    root.mkdir(parents=True)
    record_lag(root, "s1", 1, "boom", at=FIXED_NOW)
    record_lag(root, "s2", 2, "boom", at=FIXED_NOW)
    clear_lag(root, "s1")
    assert lag_path(root).exists()
    assert set(read_lag(root)) == {"s2"}
    clear_lag(root, "s2")
    assert not lag_path(root).exists()


# ── #1141:record_lag 连败计数(since/fails)──

def test_record_lag_twice_keeps_since_and_counts_fails(tmp_path):
    """#1141(P1 裁决后):跨天两次失败 → since = 首次失败时刻(不覆盖)、
    fails = 2、at = 最近一次失败时刻。"""
    root = tmp_path / "hash-retention"
    root.mkdir(parents=True)
    earlier = FIXED_NOW - timedelta(days=1)
    record_lag(root, "s1", 1, "boom", at=earlier)
    record_lag(root, "s1", 1, "boom again", at=FIXED_NOW)
    item = read_lag(root)["s1"]
    assert item["since"] == fmt_round(earlier)
    assert item["at"] == fmt_round(FIXED_NOW)
    assert item["fails"] == 2


def test_record_lag_same_day_keeps_fails_at_one(tmp_path):
    """#1141 P1 裁决:同一 UTC 日期记两次 → fails 仍为 1(fails 数的是失败
    天数不是次数;归档失败不更新 meta 纪元,同纪元当天可能被多次触发)。"""
    root = tmp_path / "hash-retention"
    root.mkdir(parents=True)
    earlier = FIXED_NOW - timedelta(hours=2)
    record_lag(root, "s1", 1, "boom", at=earlier)
    record_lag(root, "s1", 1, "boom again", at=FIXED_NOW)
    item = read_lag(root)["s1"]
    assert item["since"] == fmt_round(earlier)
    assert item["fails"] == 1


def test_record_lag_migrates_old_format_at_to_since(tmp_path):
    """#1141 裁决 4:旧格式项只有 at(最近一次失败)→ 迁移 since = 旧 at
    (不虚构首败时刻)、fails 从 1 起算。"""
    root = tmp_path / "hash-retention"
    root.mkdir(parents=True)
    old_at = fmt_round(FIXED_NOW - timedelta(hours=30))
    lag_path(root).write_text(json.dumps({
        "s1": {"epoch": 3, "at": old_at, "error": "old"}}), encoding="utf-8")
    record_lag(root, "s1", 4, "boom", at=FIXED_NOW)
    item = read_lag(root)["s1"]
    assert item["since"] == old_at
    assert item["fails"] == 1


def test_record_lag_after_clear_restarts_fresh(tmp_path):
    """#1141 裁决 2:成功清零由 clear_lag 删整项承载——清后再败,since/fails
    从新失败重新计数,不留历史(P2:两次 record_lag 用不同时刻,首次为
    FIXED_NOW - 2h;清后 since 不等于清前那次,证明删整项真把历史删了)。"""
    root = tmp_path / "hash-retention"
    root.mkdir(parents=True)
    record_lag(root, "s1", 1, "boom", at=FIXED_NOW - timedelta(hours=2))
    clear_lag(root, "s1")
    record_lag(root, "s1", 2, "boom", at=FIXED_NOW)
    item = read_lag(root)["s1"]
    assert item["since"] == fmt_round(FIXED_NOW)
    assert item["fails"] == 1


def test_record_lag_fails_capped_at_9999(tmp_path):
    """#1141:fails 封顶 9999,长年失败的源计数不无界膨胀。"""
    root = tmp_path / "hash-retention"
    root.mkdir(parents=True)
    lag_path(root).write_text(json.dumps({
        "s1": {"epoch": 1, "at": fmt_round(FIXED_NOW - timedelta(days=1)),
               "since": fmt_round(FIXED_NOW - timedelta(days=1)),
               "fails": 9999, "error": "old"}}), encoding="utf-8")
    record_lag(root, "s1", 2, "boom", at=FIXED_NOW)
    assert read_lag(root)["s1"]["fails"] == 9999


# ── 用例 15:启动播种 + 幂等(#1989 改判:落后按纪元补播)──

def _seed_src(parent, name, rows=()):
    class _S(_FakeSrc):
        pass
    _S.name = name
    _S.filename = f"{name}.csv"
    return _S(parent, rows)


def test_case15_startup_seed_archives_once_and_skips_on_restart(tmp_path):
    from ipdb._hashretention import RetentionReader, seed_unarchived_sources
    from ipdb._hashretention._layout import read_meta, ts_number

    root = tmp_path / "hash-retention"
    row = [("md5:" + "a" * 32, _Ev({"classification_type": "c2-server",
                                    "verdict": "malicious",
                                    "first_seen": "2024-05-01T00:00:00Z"}))]
    s1 = _seed_src(tmp_path, "seedone", row)
    s2 = _seed_src(tmp_path, "seedtwo", row)
    s3 = _seed_src(tmp_path, "seedthree", row)        # 无 .ptr:不上 ready
    _commit_store(s1)
    _commit_store(s2)
    assert _db.read_ptr(_strkeys.keys_base(s3)) is None

    seeded = seed_unarchived_sources([s1, s2, s3], root=root,
                                     now_fn=lambda: FIXED_NOW)
    assert seeded == ["seedone", "seedtwo"]           # 无 .ptr 源被跳过
    with RetentionReader.open(root) as rd:
        hits = rd.lookup("md5:" + "a" * 32)
        assert {h[0] for h in hits} == {"seedone", "seedtwo"}
        for _n, sv, _ev in hits:
            assert sv.rounds == 1
            # 证据无 last_listed → last_listed_ts 取 round_at;首见天取
            # 证据行自带 first_seen(修批 P2-1,注释原误写「首见取 round_at」)
            assert sv.last_listed_ts == ts_number(FIXED_NOW)
            assert sv.first_seen_day == day_number(date(2024, 5, 1))
    meta = read_meta(root)
    assert "seedthree" not in meta["sources"]

    seeded2 = seed_unarchived_sources([s1, s2, s3], root=root,
                                      now_fn=lambda: FIXED_NOW)
    assert seeded2 == []                              # 重启幂等
    _n, sv = _stats(root, "md5:" + "a" * 32)
    assert sv.rounds == 1

    # 部分已归档:新源触发播种,且不撞同进程 already open
    root2 = tmp_path / "ret2"
    seed_unarchived_sources([s1], root=root2, now_fn=lambda: FIXED_NOW)
    seeded3 = seed_unarchived_sources([s1, s2], root=root2,
                                      now_fn=lambda: FIXED_NOW)
    assert seeded3 == ["seedtwo"]
    # #1989 R2/R5:留档落后键库(纪元等式不等)→ 播种按纪元补播;
    # 修前断言「不重播」(H2 用例 15 第 d 条),#1989 裁决改判——追赶归
    # 播种线程,补播产物与整轮一致(防重复计轮由 _store 登记/续做兜住)。
    # 纪元 2 在两版都列的键 rounds 推到 2,只在纪元 2 出现的键 rounds=1。
    s1.rows.append(("md5:" + "b" * 32,
                    _Ev({"classification_type": "c2-server",
                         "verdict": "malicious"})))
    _commit_store(s1)                                  # s1 推进到纪元 2
    seeded4 = seed_unarchived_sources([s1], root=root2,
                                      now_fn=lambda: FIXED_NOW)
    assert seeded4 == ["seedone"]
    meta2 = read_meta(root2)
    assert meta2["sources"]["seedone"]["epoch"] == 2
    with RetentionReader.open(root2) as rd:
        assert rd.lookup("md5:" + "a" * 32)[0][1].rounds == 2  # 两版都列
        assert rd.lookup("md5:" + "b" * 32)[0][1].rounds == 1  # 只在新版
    # 同纪元再跑一次:返回空、轮数不变(幂等)
    seeded5 = seed_unarchived_sources([s1], root=root2,
                                      now_fn=lambda: FIXED_NOW)
    assert seeded5 == []
    with RetentionReader.open(root2) as rd:
        assert rd.lookup("md5:" + "a" * 32)[0][1].rounds == 2


def test_lifespan_starts_seed_thread_and_clean_on_empty_dir(tmp_path,
                                                             monkeypatch):
    """真 lifespan:①空目录起停零写盘;②带已提交纪元的带键源 → 播种归档。
    修批 P1-3:IP_RADAR_DATA_DIR 指进 tmp_path,不读写删全局目录。"""
    import main
    from fastapi.testclient import TestClient
    from ipdb import _registry as reg
    from ipdb._hashretention import (
        RetentionReader,
        join_seed,
    )

    monkeypatch.setattr(main.manager, "enqueue_batch", lambda *a, **k: None)
    monkeypatch.setenv("IP_RADAR_DATA_DIR", str(tmp_path))
    data_dir = tmp_path
    root = data_dir / "hash-retention"
    # ① 空目录:无已提交键库 → 线程零写盘秒退
    with TestClient(main.app) as client:
        assert client.get("/api/db-status",
                          headers={"x-ipradar-client": "web"}
                          ).status_code == 200
        join_seed(5.0)
    assert not root.exists()

    # ② 有已提交纪元的带键源(进注册表)→ 播种线程归档它
    class _SeedSrc(_RebuildingSrc):
        name = "lifeseed"
        filename = "lifeseed.csv"

        def health(self):
            from ipdb._types import SourceHealth
            return SourceHealth(name=self.name, loaded=False,
                                record_count=0, last_updated=None,
                                is_stale=False)
    s = _SeedSrc(data_dir, [("md5:" + "b" * 32,
                             _Ev({"classification_type": "c2-server",
                                  "verdict": "malicious"}))])
    _commit_store(s)
    reg.install_sources([s])   # 播种面 = enabled_sources();带键源本体进注册表
    with TestClient(main.app):
        join_seed(5.0)
    assert root.exists()
    with RetentionReader.open(root) as rd:
        hits = rd.lookup("md5:" + "b" * 32)
        assert hits and hits[0][0] == "lifeseed"


# ── 内存红线(假源读数)──

def test_streaming_archive_memory_growth_under_64mb(tmp_path, monkeypatch,
                                                    capsys):
    """10,000 哈希行 + 20,000 非哈希行(假源):archive_source_keys 全程
    tracemalloc 峰值增量 < 32 MB(红线 64 MB 的 2 倍余量)。建库阶段不计。"""
    import time
    import tracemalloc

    monkeypatch.setenv(_revindex.SWITCH_ENV, "0")     # 关反查索引,量归档不量建库
    # #2267 后缺省开;红线量的是旧路径,显式关掉排序喂入。
    monkeypatch.setenv("IP_RADAR_RETENTION_SORTED_FEED", "0")
    rows = [(f"md5:{i:032x}", _Ev({"classification_type": "c2-server",
                                   "verdict": "malicious"}))
            for i in range(10_000)]
    rows += [(f"d{i}.example", _Ev({"classification_type": "c2-server",
                                    "verdict": "malicious"}))
             for i in range(20_000)]
    src = _FakeSrc(tmp_path, rows)
    staged = _strkeys.stage_keys(src)
    assert staged is not None
    staged.commit()
    root = tmp_path / "hash-retention"

    tracemalloc.start()
    _base, _ = tracemalloc.get_traced_memory()
    t0 = time.monotonic()
    rep = archive_source_keys(src, root=root, round_at=FIXED_NOW,
                              store=RetentionStore(root, compaction_min_bytes=1 << 40))
    elapsed = time.monotonic() - t0
    _cur, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    growth = peak - _base
    print(f"fake-source scan+archive: rows=30000 "
          f"peak_growth={growth / 1048576:.1f} MiB elapsed={elapsed:.2f}s")
    assert rep is not None and rep.rows == 10_000
    assert growth < 32 * 1024 * 1024


# ── ransomware_live(STIX 夹具)──

def test_ransomware_live_rebuild_with_keys_archives_hashes(tmp_path,
                                                           monkeypatch):
    from tests.sources.test_ransomware_live import MD5, _hash_fixture
    from ipdb._hashretention import RetentionReader
    from ipdb._strkeys import rebuild_with_keys

    # #2327:测 rebuild 兜底就地归档(catchup 关),缺省开时归档归播种车道。
    monkeypatch.setenv("IP_RADAR_RETENTION_CATCHUP", "0")
    src = _hash_fixture(tmp_path)                     # 已落原始 jsonl + STIX 对象
    n = rebuild_with_keys(src)                        # 夹具只含哈希指标,IP 腿可为 0
    root = tmp_path / "hash-retention"
    with RetentionReader.open(root) as rd:
        hits = rd.lookup(f"md5:{MD5}")
        assert hits and hits[0][0] == "ransomware_live"
        ev = hits[0][2][0]
        assert ev["classification_type"] == "malware"
    lines = _raw_lines(root, "ransomware_live")
    assert len(lines) == 1                            # 域名/URL 行不进


# ── #1989:落后判据(纪元等式)+ 三句 warnings + 播种按纪元补播 ─────

def _behind_fixture(tmp_path, monkeypatch):
    """只提交键库到纪元 2、不归档的源;返回 (src, root)。"""
    monkeypatch.setenv("IP_RADAR_DATA_DIR", str(tmp_path))
    src = _seed_src(tmp_path, "lagging",
                    [("md5:" + "a" * 32, _Ev({"classification_type": "c2-server",
                                             "verdict": "malicious"}))])
    _commit_store(src)
    _commit_store(src)                    # 推到纪元 2,从未归档
    root = default_root()
    return src, root


def test_db_status_warns_when_retention_epoch_behind_keys_ptr(tmp_path,
                                                              monkeypatch):
    """#1989 R4 落后句:键库纪元 2、留档无记录,.ptr mtime 拨回 1 小时前
    → warnings 有「哈希留档落后」、源名与两个纪元(修前只读 _lag.json,
    无登记 → 无警告)。"""
    src, root = _behind_fixture(tmp_path, monkeypatch)
    ptr = _db.ptr_path(_strkeys.keys_base(src))
    old = time.time() - 3600
    os.utime(ptr, (old, old))
    line = lag_warning_line([src], root=root)
    assert line is not None and "哈希留档落后" in line
    assert "lagging" in line and "键库纪元 2" in line
    st = _hashretention_mod.lag_state(src, root=root)
    assert st.keys_epoch == 2 and st.archived_epoch is None
    assert st.lag_age_s is not None and st.lag_age_s > 1800


def test_no_warning_during_grace_or_in_flight(tmp_path, monkeypatch):
    """#1989 R4 宽限:落后不到 30 分钟 → 无;登记在、pid 是自己(在途)→ 无。"""
    src, root = _behind_fixture(tmp_path, monkeypatch)
    assert lag_warning_line([src], root=root) is None      # .ptr 刚提交:宽限内
    meta = read_meta(root)
    meta["in_progress"] = {"lagging": {"epoch": 2,
                                       "round_at": fmt_round(FIXED_NOW),
                                       "pid": os.getpid(),
                                       "pid_created": psutil.Process().create_time()}}
    write_meta(root, meta)
    assert lag_warning_line([src], root=root, now=FIXED_NOW) is None  # 在途不报
    long_line = lag_warning_line([src], root=root)         # round_at 太老 = 过久
    assert long_line is not None and "进行过久" in long_line
    assert _hashretention_mod.catchup_candidates([src], root=root) == []


def test_warning_interrupted_round(tmp_path, monkeypatch):
    """#1989 R4 中断句:登记在、pid 死(pid 0)→「归档中断」立即报,
    不受宽限期约束(修前无此句)。"""
    src, root = _behind_fixture(tmp_path, monkeypatch)
    meta = read_meta(root)
    meta["in_progress"] = {"lagging": {"epoch": 2,
                                       "round_at": fmt_round(FIXED_NOW),
                                       "pid": 0, "pid_created": 0.0}}
    write_meta(root, meta)
    line = lag_warning_line([src], root=root)
    assert line is not None and "哈希留档归档中断" in line and "lagging" in line


def _default_root_fixture(tmp_path, monkeypatch, name):
    """#2093 生产调用形态:不传 root,IP_RADAR_DATA_DIR 指进 tmp_path,
    lag_warning_line 走缺省目录。返回 (src, root)。"""
    monkeypatch.setenv("IP_RADAR_DATA_DIR", str(tmp_path))
    src = _seed_src(tmp_path, name,
                    [("md5:" + "a" * 32, _Ev({"classification_type": "c2-server",
                                             "verdict": "malicious"}))])
    _commit_store(src)                    # 键库纪元 1
    root = default_root()
    return src, root


def test_synced_source_default_root_no_warning(tmp_path, monkeypatch):
    """#2093:不传 root(生产形态 _registry.get_status 的调用方式),缺省
    目录下已同步的源(archived == keys_epoch)不得报「留档纪元 None」。
    修前 read_meta(None) 抛 TypeError 被吞成 meta={} → 源被误判 behind。"""
    src, root = _default_root_fixture(tmp_path, monkeypatch, "insync")
    write_meta(root, {"format": 1, "sources": {"insync": {"epoch": 1}}})
    ptr = _db.ptr_path(_strkeys.keys_base(src))
    old = time.time() - 3600              # 远超 30 分钟宽限:仅靠 meta 判同步
    os.utime(ptr, (old, old))
    line = lag_warning_line([src])        # 不传 root = 生产形态
    assert line is None


def test_behind_source_default_root_reports_real_epoch(tmp_path, monkeypatch):
    """#2093 对称用例:不传 root、源真落后(留档纪元 1 < 键库纪元 2,
    .ptr mtime 超宽限期)→ 警告句里「留档纪元」是真实整数,不含 None。
    钉住修完以后缺省目录这条路还走得通。"""
    src, root = _default_root_fixture(tmp_path, monkeypatch, "lagdef")
    _commit_store(src)                    # 键库推到纪元 2
    write_meta(root, {"format": 1, "sources": {"lagdef": {"epoch": 1}}})
    ptr = _db.ptr_path(_strkeys.keys_base(src))
    old = time.time() - 3600
    os.utime(ptr, (old, old))
    line = lag_warning_line([src])        # 不传 root = 生产形态
    assert line is not None and "哈希留档落后" in line
    assert "键库纪元 2" in line and "留档纪元 1" in line
    assert "None" not in line


def test_warning_round_too_long(tmp_path, monkeypatch):
    """#1989 R4 过久句:登记在、pid 是自己、round_at 在 3 小时前
    →「进行过久」(修前无此句)。"""
    src, root = _behind_fixture(tmp_path, monkeypatch)
    meta = read_meta(root)
    old = fmt_round(FIXED_NOW - timedelta(hours=3))
    meta["in_progress"] = {"lagging": {"epoch": 2, "round_at": old,
                                       "pid": os.getpid(),
                                       "pid_created": psutil.Process().create_time()}}
    write_meta(root, meta)
    line = lag_warning_line([src], root=root,
                            now=FIXED_NOW + timedelta(hours=3))
    assert line is not None and "哈希留档归档进行过久" in line


def test_in_process_failure_marks_journal_dead_and_catchup_picks_it(
        tmp_path, monkeypatch):
    """review-1995 P1-2:进程内报错(非被杀)后登记属主改成死哨兵
    (epoch / round_at 保留,续做照用)——catchup_candidates 立即含它、
    warnings 出「中断」句(修前 pid 活着:该源永不再补播,且 2 小时后
    才误报「进行过久」,直到进程重启)。修前红:pid 等于本进程,名单空、
    warnings 无「中断」。"""
    from ipdb._hashretention._store import RetentionStore as _RS
    monkeypatch.setenv("IP_RADAR_DATA_DIR", str(tmp_path))
    src = _seed_src(tmp_path, "deadowner",
                    [("md5:" + "a" * 32,
                      _Ev({"classification_type": "c2-server",
                           "verdict": "malicious"}))])
    _commit_store(src)
    root = default_root()

    class _BoomRows:
        def __iter__(self):
            yield {"k": "md5:" + "b" * 32,
                   "e": {"classification_type": "c2-server",
                         "verdict": "malicious"}}
            raise RuntimeError("boom")

    with pytest.raises(RuntimeError):
        _RS(root).apply_round("deadowner", FIXED_NOW, _BoomRows(), epoch=1)
    rec = read_meta(root)["in_progress"]["deadowner"]
    assert rec["pid"] == 0 and rec["pid_created"] == 0.0
    assert rec["epoch"] == 1 and rec["round_at"] == fmt_round(FIXED_NOW)
    cand = _hashretention_mod.catchup_candidates([src], root=root)
    assert [getattr(s, "name", None) for s in cand] == ["deadowner"]
    line = lag_warning_line([src], root=root)
    assert line is not None and "哈希留档归档中断" in line and "deadowner" in line


def test_archived_epoch_ahead_of_keys_reports_anomaly(tmp_path, monkeypatch):
    """#1989:留档纪元 3、键库纪元 2 →「纪元异常」句,且不在补播名单里
    (留档新于键库不补——再补等于把归过档的旧版再算一轮)。"""
    monkeypatch.setenv("IP_RADAR_DATA_DIR", str(tmp_path))
    src = _seed_src(tmp_path, "anomaly",
                    [("md5:" + "a" * 32, _Ev({"classification_type": "c2-server",
                                             "verdict": "malicious"}))])
    _commit_store(src)
    _commit_store(src)                    # 键库纪元 2
    root = default_root()
    meta = read_meta(root)
    meta["sources"]["anomaly"] = {"epoch": 3, "round_at": fmt_round(FIXED_NOW)}
    write_meta(root, meta)
    line = lag_warning_line([src], root=root)
    assert line is not None and "纪元异常" in line and "lagging" not in line
    assert _hashretention_mod.catchup_candidates([src], root=root) == []
    assert seed_unarchived_sources([src], root=root) == []


def test_lag_warning_never_raises(tmp_path, monkeypatch):  # noqa: C901
    """#1989:留档目录不存在 / meta 坏 JSON / .ptr 缺三种情况不抛、
    返回 None 或纯 _lag.json 句(db-status 不 500 的底线)。"""
    monkeypatch.setenv("IP_RADAR_DATA_DIR", str(tmp_path))
    src = _seed_src(tmp_path, "fragile",
                    [("md5:" + "a" * 32, _Ev({"classification_type": "c2-server",
                                             "verdict": "malicious"}))])
    _commit_store(src)
    root = default_root()
    assert lag_warning_line([src], root=root) is None     # 留档目录不存在
    root.mkdir(parents=True)
    (root / "index.lmdb.meta").write_text("[]", encoding="utf-8")
    assert lag_warning_line([src], root=root) is None     # meta 坏
    st = _hashretention_mod.lag_state(src, root=root)
    assert st is not None and st.archived_epoch is None   # 不抛,照无记录
    base = _strkeys.keys_base(src)
    _db.ptr_path(base).unlink()
    assert lag_warning_line([src], root=root) is None     # .ptr 缺


def test_catchup_private_source_not_leaked(tmp_path, monkeypatch,
                                           scoped_registry, key_env):
    """review-1995 P2-2 重写真测:纪元落后的私源走 /api/db-status 端点——
    匿名绝不见 priv_x 名(allowed 收窄把它摘出 enabled);合法 Bearer
    点名才见「哈希留档落后:priv_x」(修前测试只调 lag_warning_line 传
    一个不在名单里的名字,恒真,没碰到收窄逻辑)。"""
    from fastapi.testclient import TestClient
    import main
    from ipdb import _registry as reg

    monkeypatch.setenv("IP_RADAR_DATA_DIR", str(tmp_path))
    priv = reg.find_source("priv_x")
    assert priv is not None
    priv.filename = "priv_x.csv"
    priv._data_dir = tmp_path
    priv.has_keys = True
    base = _strkeys.keys_base(priv)
    base.parent.mkdir(parents=True, exist_ok=True)
    _db._write_staged(_db.ptr_path(base), "2")
    old = time.time() - 7200
    os.utime(_db.ptr_path(base), (old, old))
    client = TestClient(main.app)
    anon = client.get("/api/db-status", headers={"x-ipradar-client": "web"})
    assert anon.status_code == 200
    assert all("priv_x" not in w for w in anon.json()["warnings"])
    token = _issue("lag-scoped", sources=["priv_x"])
    authed = client.get("/api/db-status",
                        headers={"Authorization": f"Bearer {token}"})
    assert authed.status_code == 200
    assert any("哈希留档落后:priv_x" in w for w in authed.json()["warnings"])


def test_status_and_lag_state_agree_on_real_name_fixture(tmp_path,
                                                         monkeypatch):
    """review-1995 P2-2:真源名 / 文件名小夹具——status() 的注册表映射与
    lag_state 的源名键不漂移:同一源落后时 status 行有 BEHIND、
    lag_state 判落后;归档追平后两边都归「不落后」。"""
    from ipdb import _registry as _reg
    from ipdb._hashretention._store import RetentionStore as _RS
    monkeypatch.setenv("IP_RADAR_DATA_DIR", str(tmp_path))
    # 只装夹具源进注册表(真仓 codelake_hashes 已在缺省注册表里,它的键库
    # 不在本 tmp 数据目录;这里只验「真源名 / 文件名形状」的映射不漂移)。
    # 键库用真提交建到纪元 2(dangling .ptr 会让 iter_rows 开不出稳定纪元)。
    real = _seed_src(tmp_path, "codelake_hashes",
                     [("md5:" + "a" * 32,
                       _Ev({"classification_type": "c2-server",
                            "verdict": "malicious"}))])
    _commit_store(real)
    _commit_store(real)                       # 键库纪元 2,从未归档
    _reg.install_sources([real])
    root = tmp_path / "hash-retention"
    root.mkdir(parents=True)
    _RS(root).apply_round("warm", FIXED_NOW,
                          [{"k": "md5:" + "c" * 32,
                            "e": {"classification_type": "c2-server",
                                  "verdict": "malicious"}}], epoch=1)
    ptr = _db.ptr_path(_strkeys.keys_base(real))
    # .ptr 刚提交(宽限期内)→ status 行打 GRACE 不打 BEHIND、不计退码
    # (review-1995 P2-4;codelake 正常归档要一小时,期间不该常红)。
    code_fresh, lines_fresh = status(root)
    row_fresh = [l for l in lines_fresh
                 if l.startswith("retention lag codelake_hashes")]
    assert row_fresh and "GRACE" in row_fresh[0] \
        and "BEHIND" not in row_fresh[0]
    assert code_fresh == 0
    old = time.time() - 7200
    os.utime(ptr, (old, old))
    code, lines = status(root)
    row = [l for l in lines if l.startswith(
        "retention lag codelake_hashes")]
    assert row and "BEHIND" in row[0] and "键库纪元=2" in row[0]
    assert code == 1
    st = _hashretention_mod.lag_state(real, root=root)
    assert st is not None and st.keys_epoch == 2 and st.archived_epoch is None
    assert archive_source_keys(real, root=root, round_at=FIXED_NOW) is not None
    code2, lines2 = status(root)
    row2 = [l for l in lines2 if l.startswith(
        "retention lag codelake_hashes")]
    assert row2 and "BEHIND" not in row2[0]
    st2 = _hashretention_mod.lag_state(real, root=root)
    assert st2.archived_epoch == st2.keys_epoch == 2


def test_roster_hash_vs_non_hash_sources_classified_by_lag_state(tmp_path,
                                                                 monkeypatch):
    """#1989 名册级(review-1995 P0-1):默认注册表全部 has_keys 源,给每个
    在临时数据目录种一个 .ptr(纪元 3,无留档记录、拨过 30 分钟宽限)——
    声明含 hash 键型的源 lag_state 非 None(判落后),不含 hash 的源返回
    None(修前不认 A5 豁免,后者也被永久判「落后」,状态条挂满假警告)。
    修前红:skipped 类源(如 urlhaus / smet_nrd)lag_state 返回 LagState
    且 keys_epoch == 3 而非 None。"""
    monkeypatch.setenv("IP_RADAR_DATA_DIR", str(tmp_path))
    from ipdb._hashretention._hook import _skips_hash_archive
    from ipdb._registry import build_default_registry
    reg = build_default_registry()
    covered, skipped = [], []
    for s in reg._sources:
        if not getattr(s, "has_keys", False):
            continue
        base = _strkeys.keys_base(s)
        base.parent.mkdir(parents=True, exist_ok=True)
        _db._write_staged(_db.ptr_path(base), "3")
        os.utime(_db.ptr_path(base), (time.time() - 7200,) * 2)
        (covered if not _skips_hash_archive(s) else skipped).append(s)
    assert covered, "roster: no hash-declaring source found"
    assert skipped, "roster: no non-hash keyed source found"
    hr = tmp_path / "hr"          # 不存在的留档目录:当作无记录
    for s in covered:
        st = _hashretention_mod.lag_state(s, root=hr)
        assert st is not None and st.keys_epoch == 3, s.name
    for s in skipped:
        assert _hashretention_mod.lag_state(s, root=hr) is None, s.name


def test_status_cli_exits_1_and_names_lagging_source(tmp_path, monkeypatch,
                                                     capsys):
    """#1989 status 子命令:落后夹具上退 1、输出含源名与两侧纪元;
    追平后归档退 0。"""
    from ipdb._hashretention.__main__ import main as hr_main
    from ipdb import _registry as _reg
    monkeypatch.setenv("IP_RADAR_DATA_DIR", str(tmp_path))
    src, root = _behind_fixture(tmp_path, monkeypatch)
    # 键库定位走注册表 name→filename 权威映射:把夹具源装进注册表单例
    # (autouse registry_snapshot_restore 会恢复),autouse 快照恢复。
    class _LaggingReg:
        name = "lagging"
        filename = "lagging.csv"
        has_keys = True
        key_types = ("hash",)
        _data_dir = tmp_path

    _reg.install_sources(list(_reg.sources()) + [_LaggingReg()])
    root.mkdir(parents=True, exist_ok=True)   # status 只在留档存在时可比
    # 造一个真索引(.ptr 在,status 的「unavailable: no index pointer」
    # 早退才让位);warm 是占位源,键库不在数据目录 → keys_epoch=unknown
    from ipdb._hashretention._store import RetentionStore as _RS
    _RS(root).apply_round("warm", FIXED_NOW,
                          [{"k": "md5:" + "c" * 32,
                            "e": {"classification_type": "c2-server",
                                  "verdict": "malicious"}}], epoch=1)
    ptr = _db.ptr_path(_strkeys.keys_base(src))
    old = time.time() - 7200
    os.utime(ptr, (old, old))
    assert hr_main(["status"]) == 1
    out = capsys.readouterr().out
    assert "lagging" in out and "键库纪元=2" in out
    archive_source_keys(src, root=root, round_at=FIXED_NOW)
    assert hr_main(["status"]) == 0


# ── #1989:播种续做 / 在途跳过 / 异常纪元 / 先小后大 / 开关 ────────

def test_seed_resumes_interrupted_same_epoch_round(tmp_path):
    """#1989:登记在(死 pid)、纪元等于键库 → 播种续做,轮数仍是 1
    (修前播种直接跳过有登记的源 → 轮数 0?不——修前登记概念不存在,
    播种对「meta 无记录」的源整轮重做,已提交的组多算一轮)。"""
    from ipdb._hashretention._layout import write_meta
    src = _seed_src(tmp_path, "resumeseed",
                    [("md5:" + "a" * 32, _Ev({"classification_type": "c2-server",
                                             "verdict": "malicious"}))])
    _commit_store(src)
    root = tmp_path / "hash-retention"
    epoch = _db.read_ptr(_strkeys.keys_base(src))
    # 模拟中断轮:登记在、pid 0(死),meta 无归档记录
    meta = {"format": 1, "rebuilt": False, "map_size": 1, "sources": {},
            "in_progress": {"resumeseed": {"epoch": epoch,
                                           "round_at": fmt_round(FIXED_NOW),
                                           "pid": 0, "pid_created": 0.0}}}
    write_meta(root, meta)
    seeded = seed_unarchived_sources([src], root=root, now_fn=lambda: FIXED_NOW)
    assert seeded == ["resumeseed"]
    with RetentionReader.open(root) as rd:
        assert rd.lookup("md5:" + "a" * 32)[0][1].rounds == 1
    assert "resumeseed" not in read_meta(root).get("in_progress", {})


def test_seed_skips_in_flight_round(tmp_path):
    """#1989:登记在、pid 是自己(在途活进程)→ 播种返回空不碰它。"""
    from ipdb._hashretention._layout import write_meta
    src = _seed_src(tmp_path, "inflight",
                    [("md5:" + "a" * 32, _Ev({"classification_type": "c2-server",
                                             "verdict": "malicious"}))])
    _commit_store(src)
    root = tmp_path / "hash-retention"
    epoch = _db.read_ptr(_strkeys.keys_base(src))
    meta = {"format": 1, "rebuilt": False, "map_size": 1, "sources": {},
            "in_progress": {"inflight": {"epoch": epoch,
                                         "round_at": fmt_round(FIXED_NOW),
                                         "pid": os.getpid(),
                                         "pid_created":
                                             psutil.Process().create_time()}}}
    write_meta(root, meta)
    assert seed_unarchived_sources([src], root=root) == []
    assert "inflight" not in read_meta(root)["sources"]


def test_seed_archives_small_sources_before_large(tmp_path, monkeypatch):
    """#1989 R2:补播名单按键库 .count 升序(小源先,免得 codelake 一小时
    挡住其余源)。用假 archive_source_keys 记顺序。"""
    import ipdb._hashretention._hook as hook_mod
    from ipdb._sources import _lmdb as _db2
    srcs = []
    counts = {}
    for name, count in (("big", 900), ("mid", 50), ("small", 0)):
        s = _seed_src(tmp_path, name)
        srcs.append(s)
        counts[name] = count
        cp = _db2.count_path(_strkeys.keys_base(s))
        cp.write_text(str(count))
        _db2._write_staged(_db2.ptr_path(_strkeys.keys_base(s)), "1")
    order = []
    monkeypatch.setattr(hook_mod, "archive_source_keys",
                        lambda s, **kw: order.append(s.name) or "rep")
    seeded = seed_unarchived_sources(srcs, root=tmp_path / "hr")
    assert order == ["small", "mid", "big"]
    assert seeded == ["small", "mid", "big"]


def test_catchup_switch_off_keeps_old_behavior(tmp_path, monkeypatch):
    """#1989 R5:开关 IP_RADAR_RETENTION_CATCHUP=0 → 播种保持旧语义
    (只补首建,纪元推进不补);warnings 仍报落后(只报不补)。"""
    root = tmp_path / "hash-retention"
    row = [("md5:" + "a" * 32, _Ev({"classification_type": "c2-server",
                                    "verdict": "malicious"}))]
    s1 = _seed_src(tmp_path, "switchsrc", row)
    _commit_store(s1)
    seeded = seed_unarchived_sources([s1], root=root, now_fn=lambda: FIXED_NOW)
    assert seeded == ["switchsrc"]
    monkeypatch.setenv("IP_RADAR_RETENTION_CATCHUP", "0")
    _commit_store(s1)                                  # 推进到纪元 2
    seeded2 = seed_unarchived_sources([s1], root=root, now_fn=lambda: FIXED_NOW)
    assert seeded2 == []                               # 开关关:不补播
    # 可见性仍在:落后句照报(只报不补;.ptr 拨老越过宽限期)
    ptr = _db.ptr_path(_strkeys.keys_base(s1))
    old_t = time.time() - 7200
    os.utime(ptr, (old_t, old_t))
    line = lag_warning_line([s1], root=root)
    assert line is not None and "哈希留档落后" in line


def test_db_status_endpoint_200_with_broken_retention_state(tmp_path,
                                                            monkeypatch):
    """#1989:db-status 在留档 meta 坏 / .ptr 缺 / 登记属主字段缺失时仍 200,
    warnings 里要么没有句子、要么句子可解析(演示守卫端点兼健康检查地址,
    沿用 #1990 容错写法)。"""
    from fastapi.testclient import TestClient
    import main as main_mod
    monkeypatch.setenv("IP_RADAR_DATA_DIR", str(tmp_path))
    root = default_root()
    root.mkdir(parents=True, exist_ok=True)
    (root / "index.lmdb.meta").write_text("[]", encoding="utf-8")
    client = TestClient(main_mod.app)
    r = client.get("/api/db-status", headers={"x-ipradar-client": "web"})
    assert r.status_code == 200
    for w in r.json()["warnings"]:
        assert isinstance(w, str) and w


def test_lag_kind_table():
    """#1999 单元 A:lag_kind 八种细分状态分类表(yielding 为 #2170 增补),逐行对应
    _lag_warning_line_impl 的判定次序(语义不改,只抽出)。两个边界:
    恰好 30 分钟不算落后、恰好 2 小时不算过久;owner_alive 判不了
    (None)落到纪元比较。"""
    from ipdb._hashretention._layout import (
        LAG_GRACE_S,
        ROUND_TOO_LONG_S,
        lag_kind,
        round_age_s,
    )
    now = FIXED_NOW

    def jour(age_s):
        return {"epoch": 2,
                "round_at": fmt_round(now - timedelta(seconds=age_s))}

    base = dict(keys_epoch=2, archived_epoch=2, lag_age_s=10.0,
                in_progress=None, owner_alive=None, now=now)
    cases = [
        ("无在途,纪元相等", base, "synced"),
        ("无在途,恰好 30 分钟不算落后",
         {**base, "archived_epoch": 1, "lag_age_s": float(LAG_GRACE_S)},
         "grace"),
        ("无在途,超宽限",
         {**base, "archived_epoch": 1,
          "lag_age_s": float(LAG_GRACE_S + 1)}, "behind"),
        ("无在途,lag_age_s 缺",
         {**base, "archived_epoch": 1, "lag_age_s": None}, "grace"),
        ("无在途,从没归档过、超宽限",
         {**base, "archived_epoch": None,
          "lag_age_s": float(LAG_GRACE_S + 1)}, "behind"),
        ("留档纪元新于键库",
         {**base, "archived_epoch": 3}, "anomaly"),
        ("留档超前且超宽限,anomaly 先于 behind",
         {**base, "archived_epoch": 3,
          "lag_age_s": float(LAG_GRACE_S + 1)}, "anomaly"),
        ("在途、属主活、留档超前,在途优先于纪元比较",
         {**base, "archived_epoch": 3, "in_progress": jour(60),
          "owner_alive": True}, "in_flight"),
        ("在途、属主活、登记 yielding(#2170 让渡窗口)",
         {**base, "in_progress": {**jour(60), "yielding": True},
          "owner_alive": True}, "yielding"),
        ("在途、属主死",
         {**base, "archived_epoch": 1, "lag_age_s": 999999.0,
          "in_progress": jour(3600), "owner_alive": False}, "interrupted"),
        ("在途、恰好 2 小时不算过久",
         {**base, "in_progress": jour(ROUND_TOO_LONG_S),
          "owner_alive": True}, "in_flight"),
        ("在途、超 2 小时",
         {**base, "in_progress": jour(ROUND_TOO_LONG_S + 1),
          "owner_alive": True}, "long_running"),
        ("在途、round_at 读不出",
         {**base, "in_progress": {"epoch": 2, "round_at": "garbage"},
          "owner_alive": True}, "in_flight"),
        ("在途、属主判不了,落到纪元比较",
         {**base, "in_progress": jour(60), "owner_alive": None}, "synced"),
    ]
    for why, kw, want in cases:
        assert lag_kind(**kw) == want, why
    # round_age_s:坏登记回 None,好登记回秒数
    assert round_age_s({"epoch": 2, "round_at": "garbage"}, now) is None
    assert round_age_s(jour(90), now) == 90.0
    assert round_age_s(None, now) is None


# ── #1999:lag_rows(/api/sources 行表)+ 路由接线 ────────────────

def test_lag_rows_reports_each_coarse_state(tmp_path, monkeypatch):
    """#1999 单元 B:四种粗态各一条 + 不参与留档的源为 None;
    行恰好 {state, archived_epoch, keys_epoch, age_s} 四键。"""
    from ipdb._hashretention import lag_rows
    import ipdb._hashretention as _hr

    # behind:键库纪元 2、从不归档、.ptr 拨回 2 小时前
    src, root = _behind_fixture(tmp_path, monkeypatch)
    ptr = _db.ptr_path(_strkeys.keys_base(src))
    old = time.time() - 7200
    os.utime(ptr, (old, old))
    rows = lag_rows([src], root=root)
    row = rows["lagging"]
    assert row is not None and row["state"] == "behind"
    assert set(row.keys()) == {"state", "archived_epoch", "keys_epoch",
                               "age_s"}
    assert row["keys_epoch"] == 2 and row["archived_epoch"] is None
    assert 7000 < row["age_s"] < 7400

    # interrupted:在途登记属主死(pid 0);age_s = 这一轮开始至今
    meta = read_meta(root)
    started = datetime.now(timezone.utc) - timedelta(hours=1)
    meta["in_progress"] = {"lagging": {"epoch": 2,
                                       "round_at": fmt_round(started),
                                       "pid": 0, "pid_created": 0.0}}
    write_meta(root, meta)
    row = lag_rows([src], root=root)["lagging"]
    assert row["state"] == "interrupted"
    assert 3500 < row["age_s"] < 3700

    # long_running:属主活(自己进程)、round_at 3 小时前
    meta = read_meta(root)
    meta["in_progress"] = {"lagging": {
        "epoch": 2, "round_at": fmt_round(datetime.now(timezone.utc)
                                          - timedelta(hours=3)),
        "pid": os.getpid(),
        "pid_created": psutil.Process().create_time()}}
    write_meta(root, meta)
    row = lag_rows([src], root=root)["lagging"]
    assert row["state"] == "long_running"
    assert 10700 < row["age_s"] < 10900

    # yielding(#2170):属主活 + 登记 yielding → 细分 yielding、粗态归 ok
    meta = read_meta(root)
    meta["in_progress"]["lagging"]["yielding"] = True
    write_meta(root, meta)
    row = lag_rows([src], root=root)["lagging"]
    assert row is not None and row["state"] == "ok"
    meta = read_meta(root)
    del meta["in_progress"]["lagging"]["yielding"]
    write_meta(root, meta)

    # ok:归档追平后 synced → ok
    assert archive_source_keys(src, root=root, round_at=FIXED_NOW) is not None
    row = lag_rows([src], root=root)["lagging"]
    assert row is not None and row["state"] == "ok"
    assert row["archived_epoch"] == row["keys_epoch"] == 2

    # 不声明 hash 键型的源:键在、值为 None
    src.key_types = ("domain",)
    assert lag_rows([src], root=root) == {"lagging": None}


def test_lag_rows_never_raises(tmp_path, monkeypatch):
    """#1999 单元 B:缺属性的假对象 → None、不抛(照 lag_state 兜错)。"""
    from ipdb._hashretention import lag_rows

    class _Junk:
        pass

    rows = lag_rows([_Junk()], root=tmp_path)
    assert isinstance(rows, dict) and list(rows.values()) == [None]


def test_lag_rows_anomaly_is_its_own_state(tmp_path, monkeypatch):
    """#1999 R1 裁决通过(2026-12-26):留档纪元新于键库 → 第五种可见
    状态 anomaly,不再并入 ok(接口枚举带 anomaly)。"""
    from ipdb._hashretention import lag_rows
    src, root = _behind_fixture(tmp_path, monkeypatch)
    meta = read_meta(root)
    meta["sources"]["lagging"] = {"epoch": 3, "round_at": fmt_round(FIXED_NOW)}
    write_meta(root, meta)
    row = lag_rows([src], root=root)["lagging"]
    assert row is not None and row["state"] == "anomaly"
    assert row["archived_epoch"] == 3 and row["keys_epoch"] == 2


def test_api_sources_row_carries_anomaly_state(monkeypatch, client_as_admin):
    """#1999 R1 裁决通过:lag_rows 出 anomaly 时 /api/sources 原样透传,
    接口枚举收下第五个值(响应形状不变,只是 state 取值多一档)。"""
    import main
    stub = _stub_plain_source_1999("plain")
    monkeypatch.setattr(sources_router, "list_sources", lambda: [stub])
    monkeypatch.setattr(sources_router, "read_overview", lambda: [])
    monkeypatch.setattr(
        sources_router._ipdb_hashretention, "lag_rows",
        lambda sources, **kw: {"plain": {"state": "anomaly",
                                         "archived_epoch": 3,
                                         "keys_epoch": 2, "age_s": 5.0}})
    resp = client_as_admin.get("/api/sources")
    assert resp.status_code == 200
    row = next(r for r in resp.json() if r["name"] == "plain")
    assert row["retention_lag"]["state"] == "anomaly"


def _stub_plain_source_1999(name="plain"):
    """普通源桩(形状照 test_keys_status._stub_plain_source,改名免混)。"""
    return {
        "name": name, "enabled": True, "category": "geo_asn",
        "archetype": "offline", "fields": ["country"], "reliability": 0.5,
        "authoritative_for": [], "classification_type": None, "url": None,
        "private": False, "stale_days": 7,
        "health": {"name": name, "loaded": True, "record_count": 1,
                   "last_updated": None, "is_stale": False, "covered_ips": 0,
                   "covered_v6_nets": 0, "error": None},
    }


def test_sources_route_carries_retention_lag_on_real_fixture(
        tmp_path, monkeypatch, client_as_admin):
    """#1999 单元 C:真夹具源装进注册表 → GET /api/sources 那一行带
    retention_lag(behind / keys_epoch 2)。"""
    import main
    src, root = _behind_fixture(tmp_path, monkeypatch)
    ptr = _db.ptr_path(_strkeys.keys_base(src))
    old = time.time() - 7200
    os.utime(ptr, (old, old))
    # 不走真 Registry(其 source_info 要源对象带 health 等清单字段,_S 夹具
    # 没有);只把「行名单」与「源对象表」替换掉——行名单 patch 公开的
    # sources_router.list_sources,源对象表 patch 注册表模块的公开读门 sources()
    # (私名 patch 基线门 #557 禁新增 main._ipdb_registry);lag_rows /
    # lag_state / lag_kind 全部照真跑 —— 路由接线 + 真夹具 behind 状态都验到。
    import ipdb._registry as _reg_mod
    row = {"name": "lagging", "enabled": True, "category": "geo_asn",
           "archetype": "offline", "fields": ["country"], "reliability": 0.5,
           "authoritative_for": [], "classification_type": None, "url": None,
           "private": False, "stale_days": 7,
           "health": {"name": "lagging", "loaded": True, "record_count": 1,
                      "last_updated": None, "is_stale": False,
                      "covered_ips": 1, "covered_v6_nets": 0, "error": None}}
    monkeypatch.setattr(sources_router, "list_sources", lambda: [row])
    monkeypatch.setattr(_reg_mod, "sources", lambda: (src,))
    monkeypatch.setattr(sources_router, "read_overview", lambda: [])
    resp = client_as_admin.get("/api/sources")
    assert resp.status_code == 200
    rows = {r["name"]: r for r in resp.json()}
    lag = rows["lagging"]["retention_lag"]
    assert lag is not None and lag["state"] == "behind"
    assert lag["keys_epoch"] == 2


def test_sources_route_emits_null_without_retention_row(monkeypatch,
                                                        client_as_admin):
    """#1999 单元 C:行表里没有的源 → retention_lag 是 null(不是缺键)。"""
    import main
    monkeypatch.setattr(sources_router, "list_sources",
                        lambda: [_stub_plain_source_1999("plain"),
                                 _stub_plain_source_1999("other")])
    monkeypatch.setattr(sources_router, "read_overview", lambda: [])
    monkeypatch.setattr(
        sources_router._ipdb_hashretention, "lag_rows",
        lambda sources, **kw: {"plain": {"state": "interrupted",
                                         "archived_epoch": 1,
                                         "keys_epoch": 2, "age_s": 60.0}})
    resp = client_as_admin.get("/api/sources")
    assert resp.status_code == 200
    rows = {r["name"]: r for r in resp.json()}
    assert rows["plain"]["retention_lag"] == {
        "state": "interrupted", "archived_epoch": 1, "keys_epoch": 2,
        "age_s": 60.0}
    assert rows["other"]["retention_lag"] is None


def test_sources_route_retention_lag_private_not_leaked_anonymous(
        monkeypatch, auth_client):
    """#1999 单元 C:匿名拿不到行(未登录 401),响应不出现 retention_lag /
    私源名(auth_client = admin 已配置但未登录 → 管理端点匿名 401)。"""
    import main
    priv = _stub_plain_source_1999("priv_secret_1999")
    priv["private"] = True
    monkeypatch.setattr(sources_router, "list_sources", lambda: [priv])
    monkeypatch.setattr(sources_router, "read_overview", lambda: [])
    resp = auth_client.get("/api/sources")
    assert resp.status_code == 401
    assert "retention_lag" not in resp.text
    assert "priv_secret_1999" not in resp.text


def test_patch_source_response_carries_retention_lag(monkeypatch,
                                                     client_as_admin):
    """#1999 单元 C:PATCH 响应同一行模型带 retention_lag;行表空 → null。"""
    import main
    stub = _stub_plain_source_1999("plain")
    monkeypatch.setattr(sources_router, "set_source_enabled", lambda name, enabled: stub)
    monkeypatch.setattr(
        sources_router._ipdb_hashretention, "lag_rows",
        lambda sources, **kw: {"plain": {"state": "ok",
                                         "archived_epoch": 2,
                                         "keys_epoch": 2, "age_s": 5.0}})
    resp = client_as_admin.patch("/api/sources/plain", json={"enabled": False})
    assert resp.status_code == 200
    assert resp.json()["retention_lag"] == {"state": "ok",
                                            "archived_epoch": 2,
                                            "keys_epoch": 2, "age_s": 5.0}
    monkeypatch.setattr(sources_router._ipdb_hashretention, "lag_rows",
                        lambda sources, **kw: {})
    resp = client_as_admin.patch("/api/sources/plain", json={"enabled": True})
    assert resp.status_code == 200
    assert resp.json()["retention_lag"] is None
# ── #2000:status_report 结构化读面 + 命令行 status --json ──────────

def _status_fixture(tmp_path, monkeypatch):
    """落后夹具 + 注册表安装 + 留档根建好(照
    test_status_cli_exits_1_and_names_lagging_source 的搭法)。
    返回 (src, root);键库纪元 2、从未归档、.ptr 刚提交(宽限内)。"""
    from ipdb import _registry as _reg
    from ipdb._hashretention._store import RetentionStore as _RS
    src, root = _behind_fixture(tmp_path, monkeypatch)

    class _LaggingReg:
        name = "lagging"
        filename = "lagging.csv"
        has_keys = True
        key_types = ("hash",)
        _data_dir = tmp_path

    _reg.install_sources(list(_reg.sources()) + [_LaggingReg()])
    root.mkdir(parents=True, exist_ok=True)
    _RS(root).apply_round("warm", FIXED_NOW,
                          [{"k": "md5:" + "c" * 32,
                            "e": {"classification_type": "c2-server",
                                  "verdict": "malicious"}}], epoch=1)
    return src, root


def test_status_report_text_unchanged_outside_new_states(tmp_path, monkeypatch):
    """#2000:纪元相等 → 无标签退 0;刚提交未归档 → GRACE 退 0;
    拨过宽限期 → BEHIND 退 1(文本行与修前同形)。"""
    from ipdb._hashretention._store import status_report
    src, root = _status_fixture(tmp_path, monkeypatch)
    # 追平:lagging 归档到纪元 2 → synced,无标签
    archive_source_keys(src, root=root, round_at=FIXED_NOW)
    rep = status_report(root)
    row = [l for l in rep.lines if l.startswith("retention lag lagging")]
    assert row and "键库纪元=2" in row[0] and "留档纪元=2" in row[0]
    assert "GRACE" not in row[0] and "BEHIND" not in row[0]
    assert rep.code == 0
    st = [r for r in rep.sources if r["name"] == "lagging"][0]
    assert st["state"] == "synced"
    # 再提交一纪元不归档、.ptr 刚提交 → GRACE,不计退码
    _commit_store(src)                       # 推到纪元 3
    rep = status_report(root)
    row = [l for l in rep.lines if l.startswith("retention lag lagging")]
    assert row[0].endswith(" GRACE") and rep.code == 0
    # .ptr 拨回 2 小时前 → BEHIND,退 1
    ptr = _db.ptr_path(_strkeys.keys_base(src))
    old = time.time() - 7200
    os.utime(ptr, (old, old))
    rep = status_report(root)
    row = [l for l in rep.lines if l.startswith("retention lag lagging")]
    assert row[0].endswith(" BEHIND")
    assert "键库纪元=3" in row[0]
    assert rep.code == 1


def test_status_report_in_flight_grace_do_not_exit_1(tmp_path, monkeypatch):
    """#2000:在途登记、进程活着、round_at 是现在 → IN-FLIGHT,
    JSON state == "in_flight",退出码 0。"""
    from ipdb._hashretention._store import status_report
    src, root = _status_fixture(tmp_path, monkeypatch)
    meta = read_meta(root)
    meta["in_progress"] = {"lagging": {"epoch": 2,
                                       "round_at": fmt_round(datetime.now(timezone.utc)),
                                       "pid": os.getpid(),
                                       "pid_created": psutil.Process().create_time()}}
    write_meta(root, meta)
    rep = status_report(root)
    row = [l for l in rep.lines if l.startswith("retention lag lagging")]
    assert row[0].endswith(" IN-FLIGHT")
    st = [r for r in rep.sources if r["name"] == "lagging"][0]
    assert st["state"] == "in_flight"
    assert rep.code == 0


def test_status_report_interrupted(tmp_path, monkeypatch):
    """#2000:在途登记 pid 0(死哨兵)→ INTERRUPTED(修前落 GRACE /
    BEHIND),round_at 非空,退出码 1。"""
    from ipdb._hashretention._store import status_report
    src, root = _status_fixture(tmp_path, monkeypatch)
    meta = read_meta(root)
    meta["in_progress"] = {"lagging": {"epoch": 2,
                                       "round_at": fmt_round(datetime.now(timezone.utc)),
                                       "pid": 0, "pid_created": 0.0}}
    write_meta(root, meta)
    rep = status_report(root)
    row = [l for l in rep.lines if l.startswith("retention lag lagging")]
    assert row[0].endswith(" INTERRUPTED")
    st = [r for r in rep.sources if r["name"] == "lagging"][0]
    assert st["state"] == "interrupted"
    assert st["round_at"]
    assert rep.code == 1


def test_status_report_long_running(tmp_path, monkeypatch):
    """#2000:在途登记、活 pid、round_at 3 小时前(真实当前时刻往回写,
    命令行不收 now)→ TOO-LONG(修前是 IN-FLIGHT),round_age_s 约 10800,
    退出码 1。"""
    from ipdb._hashretention._store import status_report
    src, root = _status_fixture(tmp_path, monkeypatch)
    meta = read_meta(root)
    old = datetime.now(timezone.utc) - timedelta(hours=3)
    meta["in_progress"] = {"lagging": {"epoch": 2, "round_at": fmt_round(old),
                                       "pid": os.getpid(),
                                       "pid_created": psutil.Process().create_time()}}
    write_meta(root, meta)
    rep = status_report(root)
    row = [l for l in rep.lines if l.startswith("retention lag lagging")]
    assert row[0].endswith(" TOO-LONG")
    st = [r for r in rep.sources if r["name"] == "lagging"][0]
    assert st["state"] == "long_running"
    assert st["round_age_s"] == pytest.approx(10800, abs=60)
    assert rep.code == 1


def test_status_report_anomaly_tagged_not_counted(tmp_path, monkeypatch):
    """#2000:留档纪元比键库新(改 meta 里的纪元)→ ANOMALY(修前无标签),
    JSON state == "anomaly",不计退码。"""
    from ipdb._hashretention._store import status_report
    src, root = _status_fixture(tmp_path, monkeypatch)
    meta = read_meta(root)
    meta["sources"]["lagging"] = {"epoch": 5,
                                  "round_at": fmt_round(FIXED_NOW)}
    write_meta(root, meta)
    rep = status_report(root)
    row = [l for l in rep.lines if l.startswith("retention lag lagging")]
    assert row[0].endswith(" ANOMALY")
    st = [r for r in rep.sources if r["name"] == "lagging"][0]
    assert st["state"] == "anomaly"
    assert rep.code == 0


def test_status_json_single_line_any_outcome(tmp_path, monkeypatch, capsys):
    """#2000:--json 任何结局 stdout 恰好一行 JSON,退出码不变。
    落后 → rc 1、state behind、8 键齐;空目录 → rc 2、unavailable 非空、
    sources [];归档追平 → rc 0、state synced。"""
    from ipdb._hashretention.__main__ import main as hr_main
    src, root = _status_fixture(tmp_path, monkeypatch)
    ptr = _db.ptr_path(_strkeys.keys_base(src))
    old = time.time() - 7200
    os.utime(ptr, (old, old))
    assert hr_main(["status", "--json"]) == 1
    out = capsys.readouterr().out
    assert out.count("\n") == 1
    payload = json.loads(out)
    assert payload["schema"] == 1 and payload["rc"] == 1
    st = [r for r in payload["sources"] if r["name"] == "lagging"][0]
    assert st["state"] == "behind"
    assert set(st) == {"name", "state", "keys_epoch", "archived_epoch",
                       "lag_age_s", "round_at", "round_age_s", "owner_alive"}
    # 空数据目录:rc 2、unavailable 非空、sources []
    monkeypatch.setenv("IP_RADAR_DATA_DIR", str(tmp_path / "empty"))
    assert hr_main(["status", "--json"]) == 2
    payload = json.loads(capsys.readouterr().out)
    assert payload["rc"] == 2 and payload["unavailable"] and payload["sources"] == []
    # 归档追平:rc 0、state synced
    monkeypatch.setenv("IP_RADAR_DATA_DIR", str(tmp_path))
    archive_source_keys(src, root=root, round_at=FIXED_NOW)
    assert hr_main(["status", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    st = [r for r in payload["sources"] if r["name"] == "lagging"][0]
    assert st["state"] == "synced" and payload["rc"] == 0


def test_status_json_exception_branches_each_one_line(tmp_path, monkeypatch, capsys):
    """#2000 回修 P2-2(review-2043):_status_json 的三个 except 分支(忙 /
    不可用 / 出错)各打恰好一行 JSON、退出码 3 / 2 / 1、unavailable 非空、
    sources 空列表。monkeypatch 本模块的 status_report 直接掷对应异常。"""
    from ipdb._hashretention.__main__ import main as hr_main
    import ipdb._hashretention.__main__ as hr_mod
    from ipdb._hashretention._layout import (
        RetentionBusy, RetentionError, RetentionUnavailable)
    for exc, rc in [(RetentionBusy("lock held"), 3),
                    (RetentionUnavailable("no dir"), 2),
                    (RetentionError("boom"), 1)]:
        def raiser(_root, _exc=exc):
            raise _exc
        monkeypatch.setattr(hr_mod, "status_report", raiser)
        assert hr_main(["status", "--json"]) == rc
        out = capsys.readouterr().out
        assert out.count("\n") == 1, f"rc {rc}: stdout 恰好一行"
        payload = json.loads(out)
        assert payload["schema"] == 1 and payload["rc"] == rc
        assert payload["unavailable"], f"rc {rc}: unavailable 非空"
        assert payload["sources"] == []


def test_status_text_mode_unchanged(tmp_path, monkeypatch, capsys):
    """#2000:不带 --json 的输出与 status(root) 的 lines 逐行相同。"""
    from ipdb._hashretention.__main__ import main as hr_main
    src, root = _status_fixture(tmp_path, monkeypatch)
    code, lines = status(root)
    assert hr_main(["status"]) == code
    out = capsys.readouterr().out
    assert out.splitlines() == lines


# ── #2101:status --json 附带 /api/db-status 那条路的读数(db_status 块)──

def test_status_json_db_status_block_shape_and_rc(tmp_path, monkeypatch, capsys):
    """#2101:--json 多 db_status 块(三键),stdout 恰好一行,rc 不变;
    告警句与逐源行表出自同一次命令、同一时刻(root 同为缺省留档目录)。"""
    from ipdb._hashretention.__main__ import main as hr_main
    src, root = _status_fixture(tmp_path, monkeypatch)
    ptr = _db.ptr_path(_strkeys.keys_base(src))
    old = time.time() - 7200
    os.utime(ptr, (old, old))
    assert hr_main(["status", "--json"]) == 1
    out = capsys.readouterr().out
    assert out.count("\n") == 1
    payload = json.loads(out)
    assert payload["rc"] == 1
    assert set(payload["db_status"]) == {"unavailable", "warnings", "rows"}
    assert payload["db_status"]["unavailable"] is None
    assert "哈希留档落后:lagging" in payload["db_status"]["warnings"]
    row = payload["db_status"]["rows"]["lagging"]
    assert set(row) == {"state", "archived_epoch", "keys_epoch", "age_s"}
    assert row["state"] == "behind" and row["archived_epoch"] is None
    assert row["keys_epoch"] == 2
    st = [r for r in payload["sources"] if r["name"] == "lagging"][0]
    assert st["keys_epoch"] == 2 and st["archived_epoch"] is None


def _without_ages(payload: dict) -> dict:
    """去掉两次调用之间会自然漂移的时长字段(sources 行里以 age_s 结尾的键),其余照抄。"""
    out = {k: v for k, v in payload.items() if k != "sources"}
    out["sources"] = [{k: v for k, v in row.items() if not k.endswith("age_s")}
                      for row in payload["sources"]]
    return out


def test_status_json_db_status_error_does_not_break_status(tmp_path, monkeypatch, capsys):
    """#2101:db-status 那条路出错 → db_status 块写 unavailable(异常名 + 原话),
    warnings / rows 归 None;status --json 的退出码、stdout 恰好一行、其余字段
    都和出错前相同(任务书 §5.2 ②)。异常从公有名 lag_rows 注入,不 patch 私名
    (#557 基线只降不升)。"""
    from ipdb._hashretention import _hook
    from ipdb._hashretention.__main__ import main as hr_main
    _status_fixture(tmp_path, monkeypatch)

    rc_before = hr_main(["status", "--json"])
    baseline = json.loads(capsys.readouterr().out)

    def _boom(*a, **kw):
        raise RuntimeError("boom")

    monkeypatch.setattr(_hook, "lag_rows", _boom)
    rc_after = hr_main(["status", "--json"])
    out = capsys.readouterr().out
    assert out.count("\n") == 1
    payload = json.loads(out)
    assert rc_after == rc_before == payload["rc"] == baseline["rc"]
    assert payload["db_status"] == {"unavailable": "RuntimeError: boom",
                                    "warnings": None, "rows": None}
    rest_after = {k: v for k, v in payload.items() if k != "db_status"}
    rest_before = {k: v for k, v in baseline.items() if k != "db_status"}
    assert _without_ages(rest_after) == _without_ages(rest_before)
