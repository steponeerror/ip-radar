"""批量写法守卫(#1866 后的新规则):两种写法收尾统一成按键序重写
(_seal_sorted_rewrite),字典化源可以直接用 batched——旧规则
「字典化源须进白名单才能用 batched」及其三条理由的前提
(pidx 空页留文件、压实拷贝保半满叶页)随收尾重写消失,#1866 退役
名单(ADR 0031 决策三;历史读数出处见
docs/reports/2026-11-29-lookup-parallel/658/ 与 _sources/_base.py
淘汰注释)。

守卫改钉两件事(两种写法从此只差「暂存环境怎么写」,收尾后产物布局
不该有写法差):
- 布局相同:同一批字典化记录经 legacy 与 batched 各建一次 → 主库与
  payloads 子库的 env.stat() 逐字段相同、data.mdb 大小相近;
- batched 字典化纪元不膨胀:重写把 drop 掉的 pidx 空页清掉,且
  batched 暂存不按 map 预分配,data.mdb 不得比 legacy 大出 1.2 倍。

只读断言 + tmp 目录建库,无任何 patch(补丁基线总数不升)。
"""
from pathlib import Path

from ipdb._sources._lmdb import (
    PAYLOADS_NAME, LegacyWriteMode, BatchedWriteMode, rebuild_lmdb,
    open_env_read, env_dir, read_ptr,
)

# 布局差的容差:收尾实现相同,两侧 data.mdb 字节数应几乎相等;留给
# 非映射预分配的页对齐零头 5%(任务书 F3 的同一口径,这里更严到 1.2×)。
_SIZE_TOLERANCE = 1.2


def _epoch_stats(epoch: Path) -> tuple:
    env = open_env_read(epoch)
    try:
        main = dict(env.stat())
        pay = env.open_db(PAYLOADS_NAME, create=False)
        with env.begin() as txn:
            return main, dict(txn.stat(db=pay))
    finally:
        env.close()


def test_batched_and_legacy_seal_produce_same_layout(tmp_path):
    """同一批字典化记录,legacy 与 batched(records_sorted=True)各建
    一次 → 收尾后主库与 payloads 的 stat() 五字段逐字段相同。"""
    records = [
        ("10.0.0.0/16", {"v": 1, "c": "AU"}),
        ("10.0.1.0/24", {"v": 1, "sub": 1}),      # 嵌套:同起点不同前缀
        ("10.1.0.0/24", {"shared": "x"}),          # 同载荷去重
        ("10.2.0.0/24", {"shared": "x"}),
    ]
    epochs = []
    for name, mode in (("legacy", LegacyWriteMode()),
                       ("batched", BatchedWriteMode())):
        root = tmp_path / name
        root.mkdir()
        n = rebuild_lmdb(records, root / "x.lmdb", lambda e, d: None,
                         write_mode=mode, intern_payloads=True,
                         records_sorted=True, map_size=1 << 20)
        assert n == 4
        epochs.append(env_dir(root / "x.lmdb",
                              int(read_ptr(root / "x.lmdb"))))
    (main_l, pay_l), (main_b, pay_b) = (_epoch_stats(e) for e in epochs)
    for f in ("entries", "depth", "branch_pages", "leaf_pages",
              "overflow_pages"):
        assert main_l[f] == main_b[f], f
        assert pay_l[f] == pay_b[f], (f, "payloads")


def test_batched_interned_epoch_not_bloated(tmp_path):
    """batched 字典化纪元 data.mdb ≤ 1.2 × legacy——重写收尾清掉 pidx
    空页后,两种写法只差暂存页对齐零头(旧收尾下膨胀 2.3–4.1×,
    见模块 docstring)。"""
    records = [
        (f"10.{i}.0.0/16", {"v": i, "note": f"payload-{i % 20}"})
        for i in range(200)
    ]
    epochs = []
    for name, mode in (("legacy", LegacyWriteMode()),
                       ("batched", BatchedWriteMode())):
        root = tmp_path / name
        root.mkdir()
        rebuild_lmdb(records, root / "x.lmdb", lambda e, d: None,
                     write_mode=mode, intern_payloads=True,
                     records_sorted=True, map_size=1 << 22)
        epochs.append(env_dir(root / "x.lmdb",
                              int(read_ptr(root / "x.lmdb"))))
    size_l = (epochs[0] / "data.mdb").stat().st_size
    size_b = (epochs[1] / "data.mdb").stat().st_size
    assert size_b <= size_l * _SIZE_TOLERANCE, (size_l, size_b)


def test_legacy_synced_matches_legacy_bytes(tmp_path):
    """legacy_synced(每批提交自动落盘,#1978)与 legacy 收尾后产物逐字节
    相同:两族 data.mdb cmp 级相等 + 主库/payloads stat() 逐字段相同。
    落盘时机(sync=True/metasync=True/map_async=False)不改内容,只改
    暂存库文件脏页什么时候写回(设计稿 §2.2 (7);字节同一性原型
    byte_identity_probe.py 同结论)。"""
    from ipdb._sources._lmdb import SyncedLegacyWriteMode

    records = [
        ("10.0.0.0/16", {"v": 1, "c": "AU"}),
        ("10.0.1.0/24", {"v": 1, "sub": 1}),      # 嵌套:同起点不同前缀
        ("10.1.0.0/24", {"shared": "x"}),          # 同载荷去重
        ("10.2.0.0/24", {"shared": "x"}),
    ]
    epochs = []
    for name, mode in (("legacy", LegacyWriteMode()),
                       ("legacy_synced", SyncedLegacyWriteMode())):
        root = tmp_path / name
        root.mkdir()
        n = rebuild_lmdb(records, root / "x.lmdb", lambda e, d: None,
                         write_mode=mode, intern_payloads=True,
                         covered=0, records_sorted=True, map_size=1 << 20)
        assert n == 4
        epochs.append(env_dir(root / "x.lmdb",
                              int(read_ptr(root / "x.lmdb"))))
    (main_l, pay_l), (main_s, pay_s) = (_epoch_stats(e) for e in epochs)
    for f in ("entries", "depth", "branch_pages", "leaf_pages",
              "overflow_pages"):
        assert main_l[f] == main_s[f], f
        assert pay_l[f] == pay_s[f], (f, "payloads")
    a = epochs[0] / "data.mdb"
    b = epochs[1] / "data.mdb"
    assert a.read_bytes() == b.read_bytes()
