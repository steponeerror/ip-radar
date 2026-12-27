"""#2116:open_env_read 撞上 py-lmdb「同一进程里环境已打开」时退避重试。

雷的造法(设计稿 §7 探针同款):源 A 的只读环境被本进程握着时,把源 B
新目录的 lock.mdb 硬链到 A 的 lock.mdb——py-lmdb 的进程内守卫按锁文件的
(st_dev, st_ino) 登记,硬链 = 同一个键 = B 打不开,报
``already open in this process``。持有者放手(引用计数归零)后守卫登记
清掉,B 才能打开。
"""
import logging
import os
import shutil
import threading
import time

import lmdb
import pytest

from ipdb._sources import _lmdb as L


def _build(d):
    """建一个只有一条记录的库,关掉写句柄。"""
    d.mkdir(parents=True, exist_ok=True)
    e = lmdb.open(str(d), map_size=1 << 20, max_dbs=4)
    with e.begin(write=True) as txn:
        txn.put(b"k", b"v")
    e.close()


def _mine(tmp_path, stem):
    """A 是已建好的库;B 是新目录,锁文件硬链到 A 的。"""
    a = tmp_path / f"{stem}.lmdb.1"
    b = tmp_path / f"{stem}.lmdb.2"
    _build(a)
    b.mkdir()
    os.link(a / "lock.mdb", b / "lock.mdb")       # 同一个锁文件 = 守卫当同一个库
    shutil.copy2(a / "data.mdb", b / "data.mdb")  # 只硬链 lock.mdb 会报缺 data.mdb
    return a, b


@pytest.fixture(autouse=True)
def _clean_env_tables():
    import ipdb._strkeys
    ipdb._strkeys._KEY_ENVS.clear()
    L.close_read_envs()
    yield
    ipdb._strkeys._KEY_ENVS.clear()
    L.close_read_envs()


@pytest.fixture(autouse=True)
def _short_backoff(request, monkeypatch):
    """默认把退避表换成两次立即重试(公开名字,不计私名补丁基线闸)。
    raising=False 不能省:修前常量还不存在,不加会先报 AttributeError,
    把「先红」该红的那一行盖住。要等满真退避的用例自己 mark 掉。"""
    if request.node.get_closest_marker("real_backoff"):
        return
    monkeypatch.setattr(L, "ALREADY_OPEN_RETRY_DELAYS_S", (0.0, 0.0),
                        raising=False)


def test_hardlink_lock_is_rejected_while_held(tmp_path):
    """特征化用例:持有者握着 A 时,硬链同锁文件的 B 被拒(修前修后都绿)。"""
    a, b = _mine(tmp_path, "feat")
    holder = [L.open_env_read(a)]
    try:
        with pytest.raises(lmdb.Error, match="already open in this process"):
            L.open_env_read(b)
    finally:
        holder.clear()


@pytest.mark.real_backoff
def test_open_waits_for_holder_to_let_go(tmp_path):
    """持有者 0.3 秒后放手:open_env_read(B) 应等到位并打开成功。
    用真退避表(探针 P5.2 同款:第 4 次尝试在 ~0.35 秒打开)。"""
    a, b = _mine(tmp_path, "wait")
    holder = [L.open_env_read(a)]

    def let_go():
        time.sleep(0.3)
        holder.clear()

    t = threading.Thread(target=let_go)
    t.start()
    try:
        t0 = time.monotonic()
        env = L.open_env_read(b)
        elapsed = time.monotonic() - t0
        t.join()
        assert 0.3 <= elapsed < 2.0
        with env.begin() as txn:
            assert txn.get(b"k") == b"v"
        assert L._OPEN_ENVS.get(str(b)) is env
    finally:
        holder.clear()
        t.join()


def test_gives_up_with_diagnostic_warning(tmp_path, caplog):
    """退避耗尽:原样抛最后一个异常,并打一条带 ``gave up on`` 与路径的
    WARNING(诊断清单 = 目录已删但环境还活着的那颗雷)。"""
    a, b = _mine(tmp_path, "giveup")
    holder = [L.open_env_read(a)]
    try:
        shutil.rmtree(a)          # 目录删了、对象还活着 = 雷
        with caplog.at_level(logging.WARNING, logger="ipdb._sources._lmdb"):
            with pytest.raises(lmdb.Error, match="already open"):
                L.open_env_read(b)
        hits = [r for r in caplog.records
                if r.levelno == logging.WARNING and "gave up on" in r.message]
        assert hits, "expected a 'gave up on' WARNING after backoff exhausted"
        assert str(a) in hits[-1].getMessage()
    finally:
        holder.clear()


def test_other_lmdb_errors_raise_immediately(tmp_path, caplog):
    """缺 data.mdb 的目录(文案不含标记)立即抛、不打告警、不等退避。"""
    d = tmp_path / "broken.lmdb.1"
    d.mkdir()
    (d / "lock.mdb").write_bytes(b"")     # 只有空锁文件,没有 data.mdb
    t0 = time.monotonic()
    with pytest.raises(lmdb.Error) as ei:
        L.open_env_read(d)
    assert time.monotonic() - t0 < 0.5
    assert "already open" not in str(ei.value)
    assert not any(r.levelno == logging.WARNING
                   for r in caplog.records if "gave up on" in r.message)


@pytest.mark.real_backoff
def test_unrelated_open_not_blocked_while_retrying(tmp_path):
    """主线程真的在退避重试等 B(持有者 0.5 秒后放手)时,另一线程在
    0.36 秒时开不相关的已建好库 A2 不许被拖住——防「把 sleep 写进
    _OPEN_ENVS_LOCK 里」的写错(review-2122 P2:旧版主线程没调
    open_env_read(b),重试循环没跑,守不住这条性质)。用真退避表:
    主线程的重试窗盖住 0.5 秒的持有期。"""
    a, b = _mine(tmp_path, "blk")
    a2 = tmp_path / "other.lmdb.1"
    _build(a2)
    holder = [L.open_env_read(a)]
    other_elapsed = []

    def let_go():
        time.sleep(0.5)
        holder.clear()

    def open_unrelated():
        time.sleep(0.36)                # 落在主线程 0.4 秒那档退避睡里(该档 0.35–0.75 秒,
                                        # 到达点离两头都远)
                                        # (review-2122 建议的 0.1s 落在档间空隙,
                                        # 变异下等锁者赢得档间竞速、守不住),
        t0 = time.monotonic()
        env2 = L.open_env_read(a2)
        other_elapsed.append(time.monotonic() - t0)
        assert env2 is not None

    t = threading.Thread(target=let_go)
    other = threading.Thread(target=open_unrelated)
    t.start()
    other.start()
    try:
        t0 = time.monotonic()
        env = L.open_env_read(b)        # 主线程:真退避等 B
        main_elapsed = time.monotonic() - t0
        t.join()
        other.join()
        assert main_elapsed >= 0.5, (
            f"main open returned after {main_elapsed:.2f}s — retry loop "
            "did not actually wait for the holder")
        assert other_elapsed and other_elapsed[0] < 0.25, (
            f"unrelated open blocked for {other_elapsed[0]:.2f}s — "
            "sleep is happening under _OPEN_ENVS_LOCK")
        with env.begin() as txn:
            assert txn.get(b"k") == b"v"
    finally:
        holder.clear()
        t.join()
        other.join()
