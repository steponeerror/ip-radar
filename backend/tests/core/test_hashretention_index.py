"""_index:文件锁、等锁超时、映射翻倍、压缩整理(H1 用例 15–18;任务书 §9)。"""
import fcntl
import os
import re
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
    b_probed = threading.Event()
    timings = {}

    def gen_a():
        a_started.set()          # apply_round 先拿锁再迭代行:此事件 = A 已持锁
        yield {"k": _k(1), "e": _ev(1)}
        # 握手:原 sleep(0.5) 是把「A 持锁慢写」摆一会儿,怕错过「B 探锁
        # 时锁正被占」的窗口;现在 A 等主线程确认 B 已做完探锁(见锁被占)
        # 才继续写,窗口由事件保证,不靠 0.5 秒的墙钟余量。
        assert b_probed.wait(30), "B 未完成探锁(A 先走完 = 前提塌了)"
        yield {"k": _k(1), "e": _ev(1, last_seen="2026-12-11T05:00:00Z")}

    def run_a():
        seq.apply_round("srcA", T1, [{"k": _k(1), "e": _ev(1)},
                                     {"k": _k(1), "e": _ev(1, last_seen="2026-12-11T05:00:00Z")}])
        par.apply_round("srcA", T1, gen_a())

    def run_b():
        rows = [{"k": _k(2), "e": _ev(2)}]
        seq.apply_round("srcB", T1, rows)
        # 修批 3 备注 5(终审 P2):确定性写法——调 par.apply_round 之前先对
        # 锁文件做一次非阻塞 flock,拿到 = A 没持锁(前提塌了);被占
        # (OSError)才继续等。旧写法靠 b_wait_s >= 0.4 的时序余量,机器抖动
        # 大时偶发红。fd 独自 open:同进程两个 fd 互斥正是 exclusive 的依据
        fd = os.open(str(par_root / "lock"), os.O_CREAT | os.O_RDWR, 0o644)
        try:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                timings["lock_free"] = True
                fcntl.flock(fd, fcntl.LOCK_UN)
            except OSError:
                timings["lock_free"] = False       # A 确实持锁
            b_probed.set()      # 探锁已做完,A 的握手等到这里才放行
            par.apply_round("srcB", T1, rows)
        finally:
            os.close(fd)

    ta = threading.Thread(target=run_a)
    tb = threading.Thread(target=run_b)
    ta.start()
    assert a_started.wait(5.0)
    tb.start()
    ta.join(30)
    tb.join(30)
    assert not ta.is_alive() and not tb.is_alive()
    assert timings["lock_free"] is False        # B 动手前锁确实被 A 占着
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


def test_p2_7_exclusive_enolck_raises_immediately(tmp_path, monkeypatch):
    """P2-7:exclusive 只把「忙」(EAGAIN / EWOULDBLOCK)当可重试——ENOLCK
    这类立刻抛 RetentionError(非 Busy 子类)带 errno 与路径,不等完 20 秒
    (旧写法所有 OSError 都当忙,空转到超时报 lock busy → 红)。"""
    import errno as errno_mod
    import ipdb._hashretention._index as index_mod
    root = tmp_path / "hr"
    root.mkdir(parents=True)
    real_flock = fcntl.flock

    def enolck(fd, cmd):
        if cmd & fcntl.LOCK_UN:
            return real_flock(fd, cmd)
        raise OSError(errno_mod.ENOLCK, "No locks available")

    monkeypatch.setattr(fcntl, "flock", enolck)   # 公开名,不进补丁闸
    t0 = time.monotonic()
    with pytest.raises(index_mod.RetentionError) as ei:
        with index_mod.exclusive(root, wait_s=1.5):
            pass
    took = time.monotonic() - t0
    monkeypatch.undo()
    assert not isinstance(ei.value, index_mod.RetentionBusy)   # 不是「忙」
    assert "errno" in str(ei.value) or "37" in str(ei.value)
    assert str(root) in str(ei.value)
    assert took < 1.0                                          # 没空等


def test_1891_lock_owner_registered_while_held(tmp_path):
    """#1891:exclusive 拿到锁后把持锁者(pid / 线程名 / since)写进锁文件,
    持锁期间内容可读出;释放后登记清空(flock 语义零改动)。"""
    root = tmp_path / "hr"
    root.mkdir(parents=True)
    entered = threading.Event()
    release = threading.Event()

    def holder():
        with exclusive(root, wait_s=5.0):
            entered.set()
            release.wait(5.0)

    t = threading.Thread(target=holder, name="reg-holder")
    t.start()
    assert entered.wait(5.0)
    lock_text = (root / "lock").read_text(encoding="utf-8")
    release.set()
    t.join(10)
    assert f"pid={os.getpid()}" in lock_text
    assert "thread=reg-holder" in lock_text
    assert "since=" in lock_text
    assert (root / "lock").read_text(encoding="utf-8") == ""   # 释放后清空


def test_1891_busy_message_carries_owner(tmp_path):
    """#1891:等锁超时抛 RetentionBusy,异常文本带持锁者与已持时长;
    wait_s 计入缺省 600(本条用小 wait_s 直调 exclusive,不真等 600 秒)。"""
    import ipdb._hashretention._index as index_mod
    root = tmp_path / "hr"
    root.mkdir(parents=True)
    fd = os.open(root / "lock", os.O_CREAT | os.O_RDWR, 0o644)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        os.write(fd, f"owner pid=424242 thread=ext since="
                     f'{time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}'.encode())
        t0 = time.monotonic()
        with pytest.raises(index_mod.RetentionBusy) as ei:
            with index_mod.exclusive(root, wait_s=0.5):
                pass
        took = time.monotonic() - t0
        msg = str(ei.value)
        assert "pid=424242" in msg
        assert "since=" in msg and "已持" in msg
        # P2-5(评审 1898):「等了多少秒」报实测且全文只出现一次;轮询步长
        # 0.2s,实测应接近 wait_s 但不再重复写一遍配置值
        m = re.search(r"after (\d+\.\d)s:", msg)
        assert m and 0.4 <= float(m.group(1)) < 1.5
        assert "waited" not in msg
        assert took < 2.0            # 小步轮询,不等缺省值
    finally:
        os.ftruncate(fd, 0)
        fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)


def test_1891_busy_message_owner_unknown_when_unreadable(tmp_path):
    """#1891:登记缺失 / 垃圾内容 → 异常仍抛,持锁者标「未知」,不因登记炸。"""
    import ipdb._hashretention._index as index_mod
    # ① 锁文件空(旧版写手 / 手工建):登记读不出 → 未知(锁文件空)
    root = tmp_path / "hr1"
    root.mkdir(parents=True)
    fd = os.open(root / "lock", os.O_CREAT | os.O_RDWR, 0o644)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        with pytest.raises(index_mod.RetentionBusy) as ei:
            with index_mod.exclusive(root, wait_s=0.3):
                pass
        assert "未知" in str(ei.value)
        # P2-4(评审 1898):钉紧到具体文案,与「登记解不出」区分开
        assert "未知(锁文件空)" in str(ei.value)
    finally:
        fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)
    # ② 内容是垃圾:仍抛 Busy,标「解不出」,异常不是别的类型
    root2 = tmp_path / "hr2"
    root2.mkdir(parents=True)
    fd = os.open(root2 / "lock", os.O_CREAT | os.O_RDWR, 0o644)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        os.write(fd, b"\xff\xfe not-a-registration \x00")
        with pytest.raises(index_mod.RetentionBusy) as ei2:
            with index_mod.exclusive(root2, wait_s=0.3):
                pass
        assert "未知(登记解不出" in str(ei2.value)
    finally:
        fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)


def test_1891_timeout_must_not_erase_holder_registration(tmp_path):
    """评审 1898 P1-1:超时方不许清持锁者登记。持有者真持锁,等待方超时后
    锁文件仍含持有者 pid;第二个等待方的异常文本也仍能认出持有者——票面
    场景是两个先后到的等待者,只有第一个能看到持锁者。"""
    import ipdb._hashretention._index as index_mod
    root = tmp_path / "hr"
    root.mkdir(parents=True)
    entered = threading.Event()
    release = threading.Event()

    def holder():
        with exclusive(root, wait_s=5.0):
            entered.set()
            release.wait(10.0)

    t = threading.Thread(target=holder, name="p11-holder")
    t.start()
    assert entered.wait(5.0)
    try:
        # 第一个等待方:超时,不许动锁文件内容
        with pytest.raises(index_mod.RetentionBusy):
            with exclusive(root, wait_s=0.3):
                pass
        text = (root / "lock").read_text()
        assert f"pid={os.getpid()}" in text
        assert "thread=p11-holder" in text
        # 第二个等待方:异常文本仍带持有者登记,不是「锁文件空」
        with pytest.raises(index_mod.RetentionBusy) as ei:
            with exclusive(root, wait_s=0.3):
                pass
        assert f"pid={os.getpid()}" in str(ei.value)
        assert "未知(锁文件空)" not in str(ei.value)
    finally:
        release.set()
        t.join(10)


def test_1891_owner_field_carries_caller_identity(tmp_path):
    """评审 1898 P2-2:exclusive(owner=…) 把调用方可识别身份写进登记;
    不传时登记与旧行为一致(只有 pid / 线程名)。"""
    root = tmp_path / "hr"
    root.mkdir(parents=True)
    with exclusive(root, wait_s=5.0, owner="source=tweetfeed"):
        text = (root / "lock").read_text()
        assert "owner=source=tweetfeed" in text
    assert (root / "lock").read_text() == ""
    with exclusive(root, wait_s=5.0):
        assert "owner=" not in (root / "lock").read_text()


def test_1891_lock_registration_write_failure_does_not_block_lock(tmp_path, monkeypatch):
    """评审 1898 复审 P2-2:登记写不进去(这里让 os.write 抛 OSError)只打 debug,
    with exclusive(...) 的函数体照常执行,释放后还能再拿。"""
    import ipdb._hashretention._index as idx

    root = tmp_path / "hr"
    root.mkdir(parents=True)

    def _boom(*args, **kwargs):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(idx.os, "write", _boom)
    ran = []
    with exclusive(root, wait_s=5.0, owner="source=tweetfeed"):
        ran.append(True)
    assert ran == [True]
    monkeypatch.undo()
    with exclusive(root, wait_s=5.0):
        pass


# ── #2347 review-2350 P2-5:写环境预读开关 ──

class _FakeEnv:
    """open_env_write 只用 open_db / close 两个面,替掉 lmdb.open 抓 kwargs。"""

    def __init__(self):
        self.closed = False

    def open_db(self, name):
        return object()

    def close(self):
        self.closed = True


def test_write_readahead_env_parsing(monkeypatch):
    """review-2350 P2-5:write_readahead_enabled 的环境解析——恰好 "0" 判关,
    其余(未设 / "1" / "00" / 任何别的串)都判开(缺省开,#2348 A/B 用)。"""
    from ipdb._hashretention._index import READAHEAD_ENV, write_readahead_enabled

    monkeypatch.delenv(READAHEAD_ENV, raising=False)
    assert write_readahead_enabled() is True       # 未设 = 开(缺省)
    monkeypatch.setenv(READAHEAD_ENV, "1")
    assert write_readahead_enabled() is True
    monkeypatch.setenv(READAHEAD_ENV, "00")        # 恰好 "0" 才关,"00" 是开
    assert write_readahead_enabled() is True
    monkeypatch.setenv(READAHEAD_ENV, "0")
    assert write_readahead_enabled() is False


def test_open_env_write_passes_readahead_from_env(tmp_path, monkeypatch):
    """review-2350 P2-5:开关真的喂到 lmdb.open 的 readahead 形参——
    env="0" 时 readahead=False;未设时 readahead=True(不是 None,即开关
    已解析);显式实参覆盖环境(既有行为,顺带钉住)。"""
    import ipdb._hashretention._index as idx
    from ipdb._hashretention._index import READAHEAD_ENV, open_env_write

    epoch_dir = tmp_path / "epoch-1"
    epoch_dir.mkdir(parents=True)
    captured = {}

    def fake_open(path, **kwargs):
        captured["path"] = path
        captured.update(kwargs)
        return _FakeEnv()

    monkeypatch.setattr(idx.lmdb, "open", fake_open)

    monkeypatch.setenv(READAHEAD_ENV, "0")
    env, _sdb, _edb = open_env_write(epoch_dir, 1 << 20)
    env.close()
    assert captured["readahead"] is False          # "0" → 关预读

    monkeypatch.delenv(READAHEAD_ENV)
    env, _sdb, _edb = open_env_write(epoch_dir, 1 << 20)
    env.close()
    assert captured["readahead"] is True           # 未设 → 开(已解析,非 None)

    env, _sdb, _edb = open_env_write(epoch_dir, 1 << 20, readahead=False)
    env.close()
    assert captured["readahead"] is False          # 显式实参覆盖环境
