"""#2116:换纪元时放掉键库旧纪元环境的强引用条目(release_stale_key_envs)。

只 pop 不 close:在途读者握着局部强引用,放手后随引用计数回收,py-lmdb
的进程内守卫登记随之清掉(同 _key_env 既有做法、ADR-0030 Q16)。
"""
import threading
import time
import weakref

import lmdb
import pytest

import ipdb._strkeys as K
from ipdb._sources import _lmdb as L
from ipdb._sources._base import IpListSource
from ipdb._sources._lmdb import rebuild_lmdb


def _build(d):
    d.mkdir(parents=True, exist_ok=True)
    e = lmdb.open(str(d), map_size=1 << 20, max_dbs=4)
    with e.begin(write=True) as txn:
        txn.put(b"k", b"v")
    e.close()


@pytest.fixture(autouse=True)
def _clean_env_tables():
    K._KEY_ENVS.clear()
    L.close_read_envs()
    yield
    K._KEY_ENVS.clear()
    L.close_read_envs()


def _put_entry(envs_dir):
    """真开一个只读环境并直接写进 _KEY_ENVS(表自己持强引用,不会回收;
    不用 _key_env 入表——它会把同源另一条挤掉,「同源两条都在」造不出来)。"""
    env = L.open_env_read(envs_dir)
    K._KEY_ENVS[str(envs_dir)] = env
    return env


def test_release_pops_only_stale_epochs_of_same_base(tmp_path):
    kb = tmp_path / "k.csv.strkeys.lmdb"
    kb1 = tmp_path / "k.csv.strkeys.lmdb.1"
    kb2 = tmp_path / "k.csv.strkeys.lmdb.2"
    other = tmp_path / "o.csv.strkeys.lmdb.1"
    for d in (kb1, kb2, other):
        _build(d)
    _put_entry(kb1)
    _put_entry(kb2)
    _put_entry(other)
    L.ptr_path(kb).write_text("2")            # 现役纪元 2 → <kb>.1 是旧的
    assert K.release_stale_key_envs(kb) == 1
    assert sorted(K._KEY_ENVS) == sorted([str(kb2), str(other)])


def test_released_env_dies_when_unheld_and_survives_while_held(tmp_path):
    kb = tmp_path / "k.csv.strkeys.lmdb"
    kb1 = tmp_path / "k.csv.strkeys.lmdb.1"
    _build(kb1)
    # 第一段:没人握——清扫后环境随引用计数销毁,同路径可重开。
    env = _put_entry(kb1)
    ref = weakref.ref(env)
    del env
    L.ptr_path(kb).write_text("2")
    assert K.release_stale_key_envs(kb) == 1
    assert ref() is None
    reopened = L.open_env_read(kb1)
    with reopened.begin() as txn:
        assert txn.get(b"k") == b"v"
    del txn, reopened       # 放掉局部强引用,环境才真死(下一段才开得出)
    # 第二段:有在途读者——清扫不许伤到它,读者放手才死。
    env2 = _put_entry(kb1)
    K._KEY_ENVS[str(kb1)] = env2
    ref2 = weakref.ref(env2)
    held = [env2]
    del env2
    L.ptr_path(kb).write_text("9")            # 指到不存在的纪元也照放
    assert K.release_stale_key_envs(kb) == 1
    assert str(kb1) not in K._KEY_ENVS
    assert ref2() is not None                 # 读者还握着:环境活着
    with held[0].begin() as txn:
        assert txn.get(b"k") == b"v"
    del txn, held[:]         # 事务与读者都放手,环境才随引用计数销毁
    assert ref2() is None


def test_ptr_missing_releases_all_of_that_base(tmp_path):
    kb = tmp_path / "k.csv.strkeys.lmdb"
    kb1 = tmp_path / "k.csv.strkeys.lmdb.1"
    kb2 = tmp_path / "k.csv.strkeys.lmdb.2"
    other = tmp_path / "o.csv.strkeys.lmdb.1"
    for d in (kb1, kb2, other):
        _build(d)
    _put_entry(kb1)
    _put_entry(kb2)
    _put_entry(other)
    assert not L.ptr_path(kb).exists()        # 不写指针文件
    assert K.release_stale_key_envs(kb) == 2
    assert list(K._KEY_ENVS) == [str(other)]


class Src:
    """进程内车道的假键源(照 test_rebuild_subprocess.Src 加键属性;
    _path 指向不存在的文件 → rebuild_with_keys 走「空源」出口直接调
    rebuild(),不建暂存)。"""
    name = "k"
    has_keys = True
    key_types = ("domain",)
    filename = "k.csv"
    download_host = None

    def __init__(self, tmp_path):
        self._data_dir = tmp_path
        self._path = tmp_path / "k.csv"       # 不存在

    def download(self, token=None):
        # rebuild_only 且 raw 缺失时 _run_task 回退正常全量 → download
        # 会被调到;空跑(不造 raw),后面 rebuild_with_keys 走空源出口。
        pass

    def rebuild(self):
        pass


def _make_manager(by_name):
    locks = {}

    def lock_for(n):
        locks.setdefault(n, threading.Lock())
        return locks[n]

    from ipdb._tasks import UpdateManager
    return UpdateManager(resolve_source=lambda n: by_name.get(n),
                         lock_for=lock_for)


def _wait_terminal(mgr, task, timeout=30):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        state = mgr.task_state(task.id)
        if state in ("done", "failed", "cancelled"):
            return state
        time.sleep(0.05)
    return mgr.task_state(task.id)


def test_task_finish_releases_stale_key_env(tmp_path):
    """任务收尾(_run_task 外层 finally)放掉旧纪元键库条目——进程内
    车道没有随后的 source.load(),靠的就是这一处。"""
    kb = tmp_path / "k.csv.strkeys.lmdb"
    kb1 = tmp_path / "k.csv.strkeys.lmdb.1"
    _build(kb1)
    _put_entry(kb1)
    L.ptr_path(kb).write_text("2")
    mgr = _make_manager({"k": Src(tmp_path)})
    task = mgr.enqueue_one_detached("k", rebuild_only=True)
    assert _wait_terminal(mgr, task) == "done"
    assert str(kb1) not in K._KEY_ENVS


def test_load_releases_stale_key_env(tmp_path):
    """真源:SourceBase.load() 开头清扫——放掉旧键库条目,IP 库照常加载。"""
    kb = tmp_path / "k.csv.strkeys.lmdb"
    kb1 = tmp_path / "k.csv.strkeys.lmdb.1"
    _build(kb1)
    _put_entry(kb1)
    L.ptr_path(kb).write_text("2")

    class _S(IpListSource):
        name, filename, url, fields = "relk", "k.csv", "http://x", ("a",)
        has_keys = True
        key_types = ("domain",)

    base = tmp_path / "k.csv.lmdb"
    rebuild_lmdb(iter([("1.2.3.4/32", {"gen": 1})]), base,
                 on_commit=lambda e, d: None)
    src = _S(tmp_path)
    n = src.load()
    assert n > 0
    assert str(kb1) not in K._KEY_ENVS
    assert src.query("1.2.3.4")                # 槽里已是纪元 1 的读者
