"""lmdb 3.0.0 追加接口契约钉子(facts-lmdb3-gate.md,2026-12-22 实测)。

钉的不是实现,是 venv 里 lmdb 绑定的行为契约:put(..., append=True) 遇
乱序键(≤ 库内最大键)不抛异常、返回 False、不写入;顺序追加返回 True;
返回 False 后同一游标可继续顺序追加。契约若红 = 实现前提不成立,停下
(任务书 §5 步 1 退出条件 2)。只用 lmdb 与临时目录,不碰项目数据。
"""
import lmdb


def _open(tmp_path, map_size=10 ** 7):
    return lmdb.open(str(tmp_path / "probe"), map_size=map_size)


def test_append_out_of_order_returns_false(tmp_path):
    env = _open(tmp_path)
    db = env.open_db()
    with env.begin(write=True) as txn:
        for k in (b"k001", b"k002", b"k005"):
            txn.put(k, b"v")
    with env.begin(write=True) as txn:
        cur = txn.cursor(db)
        assert cur.put(b"k003", b"out_of_order", append=True) is False
        assert cur.put(b"k009", b"in_order", append=True) is True
        assert cur.put(b"k002", b"dup", append=True) is False
    with env.begin() as txn:
        keys = list(txn.cursor(db).iternext(keys=True, values=False))
        assert keys == [b"k001", b"k002", b"k005", b"k009"]
        assert txn.get(b"k002") == b"v"


def test_map_full_caught_outside_with_block(tmp_path):
    env = _open(tmp_path, map_size=64 * 1024)
    db = env.open_db()
    keys = [f"k{i:06d}".encode() for i in range(20000)]
    last_committed = None
    i = 0
    while i < len(keys):
        try:
            with env.begin(write=True) as txn:
                for k in keys[i:]:
                    assert txn.put(k, b"v", append=True) is True
                    last_committed = k
                i = len(keys)
        except lmdb.MapFullError:
            # 事务已被 with 退出时中止;在 with 之外接住才能翻倍重试。
            env.set_mapsize(env.info()["map_size"] * 2)
            continue
    with env.begin() as txn:
        got = list(txn.cursor(db).iternext(keys=True, values=False))
    assert got == keys
    assert got == sorted(got)
    assert got[-1] == last_committed
