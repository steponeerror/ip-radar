"""read_ptr 按 stat 签名缓存(P2 原型,伞票 #2195)的行为测试。

六条:换名切换、原地改写隔 25ms、新建文件立刻同长度改写(新鲜不缓存)、
存在性翻转、坏内容修复、真读次数计数(缓存命中不碰磁盘)。
"""
import time

from ipdb._sources import _lmdb
from ipdb._sources._lmdb import _write_staged, ptr_path, read_ptr


def test_rename_switch_picks_up_new_value(tmp_path):
    base = tmp_path / "src.lmdb"
    _write_staged(ptr_path(base), "1")
    assert read_ptr(base) == 1
    _write_staged(ptr_path(base), "2")
    assert read_ptr(base) == 2


def test_inplace_rewrite_after_rest_picks_up_new_value(tmp_path):
    p = ptr_path(tmp_path / "src.lmdb")
    p.write_text("1")
    time.sleep(0.03)
    assert read_ptr(tmp_path / "src.lmdb") == 1   # 进缓存
    p.write_text("2")
    time.sleep(0.03)
    assert read_ptr(tmp_path / "src.lmdb") == 2


def test_fresh_file_same_length_rewrite_not_cached(tmp_path):
    base = tmp_path / "src.lmdb"
    p = ptr_path(base)
    p.write_text("1")
    assert read_ptr(base) == 1
    p.write_text("9")                             # 同长度、不睡:mtime 刚刷、文件新鲜
    assert read_ptr(base) == 9


def test_missing_created_removed(tmp_path):
    base = tmp_path / "src.lmdb"
    assert read_ptr(base) is None
    ptr_path(base).write_text("3")
    assert read_ptr(base) == 3
    ptr_path(base).unlink()
    assert read_ptr(base) is None


def test_bad_content_then_fixed_after_rest(tmp_path):
    base = tmp_path / "src.lmdb"
    p = ptr_path(base)
    p.write_text("not-a-number")
    assert read_ptr(base) is None
    p.write_text("7")
    time.sleep(0.03)
    assert read_ptr(base) == 7


def test_real_disk_reads_counted(tmp_path, monkeypatch):
    calls = []
    real = _lmdb._read_ptr_from_disk

    def counting(p):
        calls.append(p)
        return real(p)

    monkeypatch.setattr(_lmdb, "_read_ptr_from_disk", counting)
    base = tmp_path / "src.lmdb"
    p = ptr_path(base)
    p.write_text("1")
    time.sleep(0.03)
    for _ in range(100):
        assert read_ptr(base) == 1
    assert len(calls) == 1                        # 放过 30ms 的文件只真读一次
    p.write_text("2")                             # 刚写的文件:每次真读
    for _ in range(5):
        assert read_ptr(base) == 2
    assert len(calls) == 6
