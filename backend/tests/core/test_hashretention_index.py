"""_index:文件锁、等锁超时、映射翻倍、压缩整理(H1 用例 15–18;任务书 §9)。"""
import fcntl
import os
import threading
import time
from datetime import datetime, timezone

import pytest

from ipdb._hashretention._index import exclusive, open_env_read
from ipdb._hashretention._layout import MAP_SIZE_START, RetentionBusy, index_base, read_meta
from ipdb._hashretention._store import RetentionReader, RetentionStore
from ipdb._sources import _lmdb

T1 = datetime(2026, 12, 11, 4, 10, 0, tzinfo=timezone.utc)


def _ev(i, **extra):
    e = {"classification_type": "malware", "verdict": "malicious",
         "malware_name": f"fam{i}", "confidence": 100,
         "first_seen": "2026-10-01 17:39:09"}
    e.update(extra)
    return e


def _k(i):
    return "sha256:" + f"{i:064x}"


def _dump(root):
    """索引内容全量导出(键 → 统计字节 + 证据字节),供逐字节比对。"""
    base = index_base(root)
    epoch = _lmdb.read_ptr(base)
    env, sdb, edb = open_env_read(_lmdb.env_dir(base, epoch))
    out = {}
    try:
        with env.begin() as txn:
            for key, _ in txn.cursor(db=sdb):
                out[key] = (txn.get(key, db=sdb), txn.get(key, db=edb))
    finally:
        env.close()
    return out


def test_case15_two_threads_serialize_byte_identical(tmp_path):
    """两个线程同时给两个源跑一轮:结果与先后跑逐字节相同;后到者确实等过。"""
    seq_root = tmp_path / "seq"
    par_root = tmp_path / "par"
    seq = RetentionStore(seq_root)
    par = RetentionStore(par_root)
    a_started = threading.Event()
    timings = {}

    def gen_a():
        a_started.set()          # apply_round 先拿锁再迭代行:此事件 = A 已持锁
        yield {"k": _k(1), "e": _ev(1)}
        time.sleep(0.5)          # A 持锁慢写,B 必须在锁外等
        yield {"k": _k(1), "e": _ev(1, last_seen="2026-12-11T05:00:00Z")}

    def run_a():
        seq.apply_round("srcA", T1, [{"k": _k(1), "e": _ev(1)},
                                     {"k": _k(1), "e": _ev(1, last_seen="2026-12-11T05:00:00Z")}])
        par.apply_round("srcA", T1, gen_a())

    def run_b():
        rows = [{"k": _k(2), "e": _ev(2)}]
        seq.apply_round("srcB", T1, rows)
        # 修批 P2-8:只计 par.apply_round 的等待(旧写法把一次不相干的串行轮
        # 也计进去,不能干净地证明「等的是锁」)
        t0 = time.monotonic()
        par.apply_round("srcB", T1, rows)
        timings["b_wait_s"] = time.monotonic() - t0

    ta = threading.Thread(target=run_a)
    tb = threading.Thread(target=run_b)
    ta.start()
    assert a_started.wait(5.0)
    tb.start()
    ta.join(30)
    tb.join(30)
    assert not ta.is_alive() and not tb.is_alive()
    assert timings["b_wait_s"] >= 0.4          # B 确实等过 A 的持锁窗
    # 结果逐字节相同(统计 + 证据两张表)
    assert _dump(seq_root) == _dump(par_root)


def test_case16_lock_timeout_raises_busy(tmp_path):
    root = tmp_path / "hr"
    store = RetentionStore(root, wait_s=0.5)
    root.mkdir(parents=True)
    fd = os.open(root / "lock", os.O_CREAT | os.O_RDWR, 0o644)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)         # 外部持有者不放手
        with pytest.raises(RetentionBusy):
            store.apply_round("s", T1, [{"k": _k(1), "e": _ev(1)}])
    finally:
        fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)
    # 锁释放后照常
    rep = store.apply_round("s", T1, [{"k": _k(1), "e": _ev(1)}])
    assert rep.new == 1


def test_case17_map_size_doubles_and_data_intact(tmp_path):
    root = tmp_path / "hr"
    store = RetentionStore(root, map_size_start=64 * 1024)   # 很小的起始(经参数传)
    rows = [{"k": _k(i), "e": _ev(i, blob="x" * 2000)} for i in range(200)]
    rep = store.apply_round("s", T1, iter(rows))
    assert rep.new == 200
    meta = read_meta(root)
    assert meta["map_size"] > 64 * 1024        # 自动翻倍并记进 meta
    with RetentionReader.open(root) as rd:
        hits = rd.lookup(_k(0))
        assert len(hits) == 1 and hits[0][2][0]["blob"] == "x" * 2000
        # 数据完整:200 个哈希都能查到
        assert all(len(rd.lookup(_k(i))) == 1 for i in range(0, 200, 37))
    # 修批 P1-4:翻倍之后的下一轮照常成功(开环境认 meta.map_size,不再拿
    # 起始大小硬开;改回 map_size_start,M-P1-4 → 本轮 MapFullError 红)
    rows2 = [{"k": _k(1000 + i), "e": _ev(1000 + i, blob="x" * 2000)}
             for i in range(200)]
    rep2 = store.apply_round("s", T2, iter(rows2))
    assert rep2.new == 200
    with RetentionReader.open(root) as rd:
        assert len(rd.lookup(_k(1100))) == 1   # 第二轮新增的(1000..1199 里取一个)


T2 = datetime(2026, 12, 11, 16, 10, 0, tzinfo=timezone.utc)


def test_case18_compaction_switches_epoch(tmp_path):
    root = tmp_path / "hr"
    # 修批 P1-3:触发条件取 data.mdb 实际大小(探针实测:目录 4096 B、
    # 第一轮后 data.mdb 约 8.6 MB,阈值取中间的 1 MiB);旧写法取的是目录
    # 大小恒假,阈值只能传 0 绕过(改回 env.path(),M-P1-3 → 本条红)
    store = RetentionStore(root, compaction_min_bytes=1024 * 1024)
    base = index_base(root)
    big = [{"k": _k(i), "e": _ev(i, blob="y" * 900)} for i in range(4000)]
    store.apply_round("s", T1, iter(big))
    small = [{"k": _k(i), "e": _ev(i, blob="z")} for i in range(4000)]
    rep = store.apply_round("s", T1, iter(small))
    assert rep.compacted
    ptr = _lmdb.read_ptr(base)
    dirs = sorted(int(p.name.split(".")[-1]) for p in base.parent.iterdir()
                  if p.is_dir() and p.name.startswith(base.name + "."))
    assert dirs == [ptr]                        # 新纪元、旧目录删掉
    cp = _lmdb.count_path(base)
    assert int(cp.read_text().strip()) == 4000
    with RetentionReader.open(root) as rd:
        hits = rd.lookup(_k(5))
        assert len(hits) == 1 and hits[0][2][0]["blob"] == "z"   # 证据换新
    # 之后还能继续每轮更新
    rep3 = store.apply_round("s", T1, [{"k": _k(4001), "e": _ev(4001, blob="w")}])
    assert rep3.new == 1
    with RetentionReader.open(root) as rd:
        assert len(rd.lookup(_k(4001))) == 1


def test_case42_reader_env_creates_lock_file(tmp_path):
    """P2-1:读者带锁(登记读槽)——open_env_read 建 lock.mdb;lock=False 的
    旧写法不建锁文件,写者可能复用读者还在读的页(撕页)→ 本条红。前提:
    目录先用 lock=False 建库,锁文件缺席不是哪个写者留下的。"""
    import lmdb
    d = tmp_path / "env"
    e = lmdb.open(str(d), subdir=True, max_dbs=2, map_size=MAP_SIZE_START, lock=False)
    e.open_db(b"stats"); e.open_db(b"evidence")   # open_env_read 只读开不了不存在的子库
    e.close()
    assert not (d / "lock.mdb").exists()       # 前提成立
    env, _sdb, _edb = open_env_read(d)
    try:
        assert (d / "lock.mdb").exists()       # 旧写法(读者 lock=False)不建 → 红
    finally:
        env.close()


def test_case42_reader_lock_fallback_warns_on_ro_medium(tmp_path, monkeypatch, caplog):
    """P2-1:只读介质上开不了锁文件(lmdb.Error / PermissionError)→ 退回
    lock=False 并打一条 WARNING。"""
    import logging
    import lmdb
    import ipdb._hashretention._index as index_mod
    root = tmp_path / "hr"
    RetentionStore(root).apply_round("s", T1, [{"k": _k(1), "e": _ev(1)}])
    epoch_dir = _lmdb.env_dir(index_base(root), _lmdb.read_ptr(index_base(root)))
    real_open = lmdb.open

    def open_spy(path, **kw):
        if not kw.get("lock", True):
            return real_open(path, **kw)
        raise PermissionError(13, "read-only medium")     # 模拟只读介质

    monkeypatch.setattr(index_mod.lmdb, "open", open_spy)
    with caplog.at_level(logging.WARNING, logger="ipdb._hashretention._index"):
        env, _sdb, _edb = index_mod.open_env_read(epoch_dir)
    monkeypatch.undo()
    try:
        assert any("lock" in r.message.lower() for r in caplog.records)
    finally:
        env.close()
