"""守卫纯函数单测:#1151 目录比对(#1151 第 E 招,brief-1151.md §5.3)。

_dir_inventory / _inventory_diff 是 conftest 里会话前后清点真目录用的两个
纯函数:任何测试(含收尾后台线程)往真 backend/data 写了东西,会话结束
比对就红并点名文件。本文件用 tmp_path 搭小目录验证报得出来、不乱报。
"""
import conftest
from conftest import _dir_inventory, _inventory_diff, _session_dir_diff


def _epoch_dir(root, n):
    d = root / f"src.csv.lmdb.{n}"
    d.mkdir(parents=True)
    (d / "data.mdb").write_bytes(b"x" * 1024)
    return d


def test_new_epoch_dir_reported_as_added(tmp_path):
    before = _dir_inventory(tmp_path)
    _epoch_dir(tmp_path, 3)
    (tmp_path / "src.csv.lmdb.ptr").write_text("3")
    added, removed, changed = _inventory_diff(before, _dir_inventory(tmp_path))
    assert "src.csv.lmdb.3/data.mdb" in added
    assert "src.csv.lmdb.ptr" in added
    assert removed == [] and changed == []


def test_ptr_content_change_detected_despite_mtime_reset(tmp_path):
    # #1151 修批 P2-b:旧写法是写入之后才取 stat、再设回同一个值,等于
    # 没拨——删掉 conftest 的哈希计算它照样绿。现在写入前记下 mtime,
    # 写完拨回旧值,只留内容差异可辨。
    import os

    ptr = tmp_path / "src.csv.lmdb.ptr"
    ptr.write_text("3")
    before = _dir_inventory(tmp_path)
    old = os.stat(ptr)
    ptr.write_text("4")
    os.utime(ptr, ns=(old.st_atime_ns, old.st_mtime_ns))
    added, removed, changed = _inventory_diff(before, _dir_inventory(tmp_path))
    assert changed == ["src.csv.lmdb.ptr"]
    assert added == [] and removed == []


def test_dir_appearing_mid_session_reported_as_added(tmp_path, monkeypatch):
    # #1151 修批 P2-a:目录在会话中途才出现(sessionstart 没清点过它)
    # 时,收尾不再静默跳过——里面所有现存文件全部按「新增」报出来。
    # 模拟:清点表里没有这个目录的键。
    monkeypatch.delitem(conftest._session_dir_inventory, str(tmp_path),
                        raising=False)
    _epoch_dir(tmp_path, 3)
    (tmp_path / "src.csv.lmdb.ptr").write_text("3")
    added, removed, changed = _session_dir_diff(tmp_path)
    assert "src.csv.lmdb.3/data.mdb" in added
    assert "src.csv.lmdb.ptr" in added
    assert removed == [] and changed == []


def test_lock_mdb_and_bare_mtime_noise_ignored(tmp_path):
    _epoch_dir(tmp_path, 3)
    (tmp_path / "src.csv.lmdb.ptr").write_text("3")
    (tmp_path / "lock.mdb").write_bytes(b"\0" * 64)
    before = _dir_inventory(tmp_path)
    # 只动 lock.mdb,再改一个目录自己的 mtime(清点只记文件,目录时间戳
    # 不在比对范围;lock.mdb 被跳过、目录 mtime 被拨动都算噪声)。
    (tmp_path / "lock.mdb").write_bytes(b"\1" * 128)
    import os

    os.utime(tmp_path / "src.csv.lmdb.3")
    added, removed, changed = _inventory_diff(before, _dir_inventory(tmp_path))
    assert added == [] and removed == [] and changed == []


def test_no_change_yields_all_empty(tmp_path):
    # #1151 修批 P2-c 选择的加强:以前置清点非空为前提——放一个文件再
    # 清点,断言清点结果非空、两次清点比对全空。本条只防清点函数
    # 交白卷(rglob 扫不到文件时「diff 全空」就是空话);比对函数
    # 恒空由「新纪元目录报新增」「拨回 mtime 仍报改动」「中途出现的目录
    # 报新增」那三条抓。
    _epoch_dir(tmp_path, 3)
    (tmp_path / "src.csv.lmdb.ptr").write_text("3")
    before = _dir_inventory(tmp_path)
    assert len(before) >= 2  # 目录里的 data.mdb 和 .ptr 都进了清点
    after = _dir_inventory(tmp_path)
    assert _inventory_diff(before, after) == ([], [], [])
