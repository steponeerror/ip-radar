"""read_ptr 按 stat 签名缓存(P2 原型,伞票 #2195)的行为测试。

七条:换名切换、原地改写隔 25ms、新建文件立刻同长度改写(新鲜不缓存)、
存在性翻转、坏内容修复、真读次数计数(缓存命中不碰磁盘)、瞬时读错误
不进缓存(test_transient_reader_error_not_cached)。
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


def test_real_disk_reads_counted(tmp_path):
    calls = []

    def counting(p):
        calls.append(p)
        return _lmdb._read_ptr_from_disk(p)

    base = tmp_path / "src.lmdb"
    p = ptr_path(base)
    p.write_text("1")
    time.sleep(0.03)
    for _ in range(100):
        assert read_ptr(base, _reader=counting) == 1
    assert len(calls) == 1                        # 放过 30ms 的文件只真读一次
    p.write_text("2")                             # 刚写的文件:每次真读
    for _ in range(5):
        assert read_ptr(base, _reader=counting) == 2
    assert len(calls) == 6


def test_transient_reader_error_not_cached(tmp_path):
    """OCR-2199-1:瞬时读失败(如 EMFILE)回 None,但 None 不入缓存——
    故障解除后同一签名下要能读到真值,不再被钉死成「未建库」。"""
    base = tmp_path / "src.lmdb"
    p = ptr_path(base)
    p.write_text("5")
    time.sleep(0.03)                              # 放过新鲜窗,让缓存路径生效

    def transient(_p):
        """模拟 _read_ptr_from_disk 撞上瞬时 OSError:回 None。"""
        return None

    assert read_ptr(base, _reader=transient) is None
    assert read_ptr(base) == 5                    # 签名没变,靠的不是换签名
    assert read_ptr(base) == 5
