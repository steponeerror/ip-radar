"""哈希留档两版清单比对(票 #2356,S1):清单环境帮手 `_list`。

钉什么(设计稿 docs/reports/2026-12-29-hash-retention-scale/
design-hashret-delta-2027-01-02.md §3.1–§3.3;任务书 task-S1-list.md):
- L1 写读回环:临时目录开写 → bulk_put 乱序喂 → seal → publish →
  open_list_read 重开,条数 / 键序 / 逐条值 / data.mdb 全对;
- L2 publish 原子换名:旧 tmp 路径消失、新路径能开;fsync_dir 对目录
  不抛、对不存在的路径抛 OSError;
- L3 open_list_read 共享句柄:同路径同对象(is)、异路径异对象;
- L4 prune 留两版(删 ≤ keep_latest−2)与 clear_orphan_tmp 属主判定
  (own 留、同 pid 非 own 删、别的活 pid 留、死 pid 删)。

全部 tmp_path,零网络;重命令过 memlock。
"""
import hashlib
import os
import random

import pytest

from ipdb._hashretention import _list
from ipdb._hashretention._layout import hash_prefix

S = "s1"

# 测试缝:门在 prlimit --as=1.5 GB 下跑,4 GiB 虚拟预留开不了;生产走
# 缺省 LIST_MAP_SIZE(见 open_list_write docstring)。
TEST_MAP_SIZE = 16 << 20


def _pairs(n: int) -> list[tuple[bytes, bytes]]:
    """清单记录形状(设计稿 §3.1):键 = 32 字节 sha256(标准写法),
    值 = 16 字节内容指纹 ‖ hash_prefix(算法号 1 字节 + 原始摘要)。"""
    rng = random.Random(7)
    out = []
    for i in range(n):
        canon = f"sha256:{hashlib.sha256(str(i).encode()).hexdigest()}"
        key = hashlib.sha256(canon.encode()).digest()
        val = hashlib.sha256(f"fp{i}".encode()).digest()[:16] + hash_prefix(canon)
        out.append((key, val))
    rng.shuffle(out)
    return out


def test_list_write_readback(tmp_path):
    tmp = _list.tmp_dir(tmp_path, S)
    env = _list.open_list_write(tmp, map_size=TEST_MAP_SIZE)
    pairs = _pairs(10_005)
    assert _list.bulk_put(env, pairs) == 10_005
    _list.seal(env)
    target = _list.list_dir(tmp_path, S, 1)
    _list.publish(tmp, target)
    assert (target / "data.mdb").exists()

    renv = _list.open_list_read(target)
    with renv.begin() as txn:
        assert txn.stat()["entries"] == 10_005
        cur = txn.cursor()
        keys = []
        ok = cur.first()
        while ok:
            keys.append(cur.key())
            ok = cur.next()
        assert keys == sorted(keys)                      # 游标键序单调
        assert len(set(keys)) == len(keys)                   # 无重复
        by_key = dict(pairs)
        for k in keys:                                   # 逐条值相等
            assert txn.get(k) == by_key[k]


def test_publish_renames_atomically(tmp_path):
    tmp = _list.tmp_dir(tmp_path, S)
    env = _list.open_list_write(tmp, map_size=TEST_MAP_SIZE)
    _list.bulk_put(env, _pairs(3))
    _list.seal(env)
    target = _list.list_dir(tmp_path, S, 2)
    _list.publish(tmp, target)
    assert not tmp.exists()                              # 旧 tmp 路径不存在
    renv = _list.open_list_read(target)                  # 新路径能开
    with renv.begin() as txn:
        assert txn.stat()["entries"] == 3

    _list.fsync_dir(target)                              # 目录不抛
    with pytest.raises(OSError):
        _list.fsync_dir(target / "no-such-path")         # 缺路径抛 OSError


def test_open_list_read_shares_handle(tmp_path):
    a = _list.list_dir(tmp_path, S, 1)
    b = _list.list_dir(tmp_path, S, 2)
    for d in (a, b):                                     # 真环境:空目录开不了
        tmp = _list.tmp_dir(tmp_path, S)
        env = _list.open_list_write(tmp, map_size=TEST_MAP_SIZE)
        _list.bulk_put(env, _pairs(1))
        _list.seal(env)
        _list.publish(tmp, d)
    env_a1 = _list.open_list_read(a)
    env_a2 = _list.open_list_read(a)
    assert env_a1 is env_a2                              # 同路径同对象
    assert _list.open_list_read(b) is not env_a1         # 异路径异对象


def test_prune_and_clear_orphan_tmp(tmp_path):
    for seq in range(1, 5):
        d = _list.list_dir(tmp_path, S, seq)
        d.mkdir(parents=True)
        (d / "data.mdb").write_bytes(b"")

    removed = _list.prune(tmp_path, S, keep_latest=4)
    assert {p.name for p in removed} == {f"{S}.lmdb.1", f"{S}.lmdb.2"}
    assert _list.max_seq(tmp_path, S) == 4
    assert not _list.list_dir(tmp_path, S, 1).exists()
    assert not _list.list_dir(tmp_path, S, 2).exists()
    assert _list.list_dir(tmp_path, S, 3).exists()
    assert _list.list_dir(tmp_path, S, 4).exists()
    assert _list.seq_of(_list.list_dir(tmp_path, S, 3)) == 3

    own = _list.tmp_dir(tmp_path, S)                     # 本进程本轮的
    sibling = tmp_path / "lists" / f"{S}.tmp.{os.getpid()}.xyz"
    sibling.mkdir()                                      # 本进程别的失败残留:只留 own → 删
    alive = tmp_path / "lists" / f"{S}.tmp.1.alive"
    alive.mkdir()                                        # 别的活进程(pid 1 恒在):留
    dead = tmp_path / "lists" / f"{S}.tmp.999999999.dead"
    dead.mkdir()                                         # pid 必不存在的孤儿:删
    assert _list.clear_orphan_tmp(tmp_path, S, own=own) == 2
    assert own.exists()                                  # own 留
    assert alive.exists()                                # 活 pid 留
    assert not sibling.exists()                          # 同 pid 非 own 删
    assert not dead.exists()                             # 死 pid 删
