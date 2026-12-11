"""哈希留存存储层:索引环境、文件锁、提交与索引压实(H1,任务书 §6)。

两张子库(stats / evidence)在同一个 LMDB 环境;不复用 _lmdb.open_env_read
——它给 IP 库量身做,固定 max_dbs=2 还预热 payloads 子库占名额(任务书 §6
「复用哪些、自己写哪些」)。文件级帮手(ptr/纪元/count/staged 写/crash 清理)
复用 _lmdb。py-lmdb 规矩:同一路径一个进程里只开一个环境,env.close() 之后
才许重开——所以每个操作「开 → 用 → 关」,写环境只在拿锁期间开。
"""
import errno
import logging
import os
import shutil
import time
from contextlib import contextmanager
from pathlib import Path

import lmdb

from ipdb._hashretention._layout import (
    MAP_SIZE_MAX,
    MAP_SIZE_START,
    RetentionBusy,
    RetentionError,
    RetentionUnavailable,
    index_base,
)
from ipdb._sources import _lmdb

DB_STATS = b"stats"        # 统计表:键同证据表,值定长 17 字节(_layout._STATS_STRUCT)
DB_EVIDENCE = b"evidence"  # 证据表:值 = 该「哈希 × 源」最新一组证据行的标准 JSON(恒列表)
_log = logging.getLogger(__name__)

LOCK_WAIT_S = 120.0        # 等锁上限:单源一轮写入秒级,两个源同时重建是最多的情况
LOCK_POLL_S = 0.2
BATCH_COMMIT = 50_000      # 索引压实拷贝批大小


@contextmanager
def exclusive(root: Path, wait_s: float = LOCK_WAIT_S):
    """<root>/lock 跨进程排它锁(fcntl.flock(2),LOCK_EX|非阻塞轮询)。

    为什么 flock 不用 O_EXCL 判龄:锁挂在 open file description 上,进程死
    即自动释放,无 stale 判龄协议的误杀竞态;锁文件 O_CREAT 常驻不删(空
    文件无害)——同 backend/ipdb/_ops_store.py:120-151 的形制与理由。
    flock 挂在「打开的文件描述」上:同进程两个线程各自 open() 也互斥
    (用例 15 靠这个;不要两线程共用一个 fd)。等不到 → RetentionBusy。
    P2-7(修批 3):只有「忙」(EAGAIN / EWOULDBLOCK)值得重试;ENOLCK /
    ENOSYS 这类重试到超时也白等,还把真因报成 lock busy——直接抛
    RetentionError(带 errno 与路径)。fcntl 在函数内导入(备注 10,修批 3,
    同 _ops_store.py 先例)。"""
    import fcntl

    root = Path(root)
    root.mkdir(parents=True, exist_ok=True)
    fd = os.open(root / "lock", os.O_CREAT | os.O_RDWR, 0o644)
    deadline = time.monotonic() + wait_s
    try:
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except OSError as exc:
                if exc.errno not in (errno.EAGAIN, errno.EWOULDBLOCK):
                    raise RetentionError(
                        f"lock {root / 'lock'} failed: errno {exc.errno} "
                        f"({os.strerror(exc.errno) if exc.errno is not None else 'unknown'})"
                    ) from exc
                if time.monotonic() >= deadline:
                    raise RetentionBusy(
                        f"hash-retention lock busy after {wait_s}s: {root}") from None
                time.sleep(LOCK_POLL_S)
        yield
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        except OSError:
            pass
        os.close(fd)


def open_env_write(epoch_dir: Path, map_size: int):
    """写环境(调用方必须已持锁;用完 close)。返回 (env, stats_db, evidence_db)。
    open_db 失败先 env.close() 再抛(P2-3 修批 3):py-lmdb 同路径同进程
    只许一个句柄,不关的话这个目录在本进程里此后恒「already open」。"""
    env = lmdb.open(str(epoch_dir), subdir=True, max_dbs=2,
                    map_size=map_size or MAP_SIZE_START)
    try:
        return env, env.open_db(DB_STATS), env.open_db(DB_EVIDENCE)
    except BaseException:
        env.close()
        raise


def open_env_read(epoch_dir: Path):
    """读环境:readonly + 带锁(修批 P2-1:哈希留存索引每轮原地提交,读者要登记
    读槽——lock=False 时写者可能复用读者还在读的页,读到撕页的值;只读+
    带锁并不挡写者)。只读介质上开不了锁文件(lmdb.Error / PermissionError)
    才退回 lock=False 并打 WARNING。目录缺 / 库坏由调用方转成
    RetentionUnavailable。"""
    try:
        env = lmdb.open(str(epoch_dir), subdir=True, max_dbs=2, readonly=True)
    except (lmdb.Error, PermissionError) as first_exc:
        # 修批 2:回退只在 lock=False 那次成功时才告警——目录缺 / 库坏也走
        # 到这里,打「read-only medium」是误导;真只读介质 lock=False 能开成,
        # 那时才确实是没有可写锁文件。两次都败:把第一次的异常原样抛(调用
        # 方转 RetentionUnavailable,报缺目录/库坏,不报只读介质)
        try:
            env = lmdb.open(str(epoch_dir), subdir=True, max_dbs=2,
                            readonly=True, lock=False)
        except (lmdb.Error, PermissionError):
            raise first_exc from None
        _log.warning("open_env_read %s: lock file unavailable (read-only "
                     "medium?) — falling back to lock=False", epoch_dir)
    try:
        return env, env.open_db(DB_STATS), env.open_db(DB_EVIDENCE)
    except BaseException:
        # P2-3(修批 3):open_db 失败先放手,理由同 open_env_write
        env.close()
        raise


def _data_mdb_size(env) -> int | None:
    """索引库文件 data.mdb 的实际大小。env.path() 在 subdir=True 下是目录
    (评审探针 3:目录项恒几千字节 ≠ 库文件大小,P1-3 的错根)。"""
    try:
        return os.path.getsize(os.path.join(env.path(), "data.mdb"))
    except OSError:
        return None


def needs_compaction(env, stats_db, ev_db, *, factor: float = 2.0,
                     min_file_bytes: int = 64 * 1024 * 1024) -> bool:
    """文件的页数(last_pgno+1)超过在用页数(两表 branch+leaf+overflow)的
    factor 倍,且文件不小于 min_file_bytes(小时不折腾)。阈值经参数传,
    测试把 min_file_bytes 调小来触发(用例 18),不 monkeypatch。"""
    file_pages = env.info()["last_pgno"] + 1
    if file_pages <= 0:
        return False
    used = 0
    with env.begin() as txn:                      # lmdb 2.3.0:per-db 统计走 txn.stat(db)
        for db in (stats_db, ev_db):
            st = txn.stat(db)
            used += st["branch_pages"] + st["leaf_pages"] + st["overflow_pages"]
    if file_pages <= factor * used:
        return False
    size = _data_mdb_size(env)
    return size is not None and size >= min_file_bytes


def switch_ptr(base: Path, epoch: int, count: int) -> None:
    """提交新纪元:写 .count → .ptr 最后 → 删旧纪元目录。

    顺序照 backend/ipdb/_strkeys.py commit():先 .count(_write_staged +
    os.replace),.ptr 最后;然后删 < epoch 的旧纪元目录。读的一方不受影响
    (旧环境还开着,Unix 下删目录不影响已打开的文件)。"""
    cp = _lmdb.count_path(base)
    os.replace(_lmdb._write_staged(cp, str(count)), cp)
    ptr = _lmdb.ptr_path(base)
    os.replace(_lmdb._write_staged(ptr, str(epoch)), ptr)   # .ptr LAST
    parent = base.parent
    if parent.exists():
        prefix = base.name + "."
        for child in parent.iterdir():
            name = child.name
            if child.is_dir() and name.startswith(prefix):
                head = name[len(prefix):].split(".")[0]
                if head.isdigit() and int(head) < epoch:
                    shutil.rmtree(child, ignore_errors=True)


def _put_batch(env, db, batch: list) -> None:
    with env.begin(write=True) as txn:
        for k, v in batch:
            txn.put(k, v, db=db)


def _n_stats(env, sdb) -> int:
    with env.begin() as txn:
        return txn.stat(sdb)["entries"]


def compact(root: Path, *, map_size: int, factor: float = 2.0,
            min_file_bytes: int = 64 * 1024 * 1024) -> int:
    """索引压实:全部内容写进新纪元目录 → 核对两张表条数 → 写 .count →
    切 .ptr → 删旧纪元。调用方必须已持锁,且当前写环境已关(同路径不能开
    两个环境)。返回新纪元号。"""
    base = index_base(root)
    old_epoch = _lmdb.read_ptr(base)
    if old_epoch is None:
        raise RetentionUnavailable(f"no index to compact under {root}")
    renv, rstats, rev = open_env_read(_lmdb.env_dir(base, old_epoch))
    try:
        new_epoch = _lmdb.next_epoch(base)
        target = _lmdb.env_dir(base, new_epoch)
        if target.exists():
            shutil.rmtree(target)
        # 目标映射给足:不低于 meta 记账,也不低于旧库文件实际大小两倍
        # (P1-3:取 data.mdb 本体,不是目录项)
        size = max(map_size, (_data_mdb_size(renv) or 0) * 2)
        wenv, wstats, wev = open_env_write(target, size)
        try:
            for rdb, wdb in ((rstats, wstats), (rev, wev)):
                batch = []
                with renv.begin() as rtxn:
                    cur = rtxn.cursor(db=rdb)
                    ok = cur.first()
                    while ok:
                        batch.append((cur.key(), cur.value()))
                        if len(batch) >= BATCH_COMMIT:
                            _put_batch(wenv, wdb, batch)
                            batch = []
                        ok = cur.next()
                if batch:
                    _put_batch(wenv, wdb, batch)
            # 核对:两张表条数相等,不等不切指针(lmdb 2.3.0 per-db 统计走 txn.stat)
            with renv.begin() as rtxn, wenv.begin() as wtxn:
                if rtxn.stat(rstats)["entries"] != wtxn.stat(wstats)["entries"] \
                        or rtxn.stat(rev)["entries"] != wtxn.stat(wev)["entries"]:
                    raise RetentionError("compaction count mismatch: stats/evidence "
                                         "entries differ between old and new epoch")
            n_stats = _n_stats(wenv, wstats)
        finally:
            wenv.close()
    finally:
        renv.close()
    switch_ptr(base, new_epoch, n_stats)
    return new_epoch
