"""#1939:LMDB 写失败 / 进程被杀残留的暂存文件 ``<sidecar>.new.<pid>``。

两条修法各一组用例:``_lmdb._write_staged`` 异常路径自己清暂存件;
``_lmdb.cleanup_stale`` 按 ``*.new.<纯数字>`` 严格形制补扫旁证暂存文件。
注入只用公开缝(目标路径是目录 → os.replace 抛 IsADirectoryError;
暂存目录只读 → open 抛 PermissionError),不打私名补丁。
"""
from __future__ import annotations

import os
from pathlib import Path

import pytest

from ipdb._sources import _lmdb


# ── _write_staged:异常路径清暂存件 ────────────────────────────────────


def test_write_failure_on_replace_leaves_no_staged_file(tmp_path):
    """换名失败(公开缝:目标是目录):暂存件被清、异常原样上抛。"""
    target = tmp_path / "index.lmdb.ptr"
    target.mkdir()                       # os.replace(file, dir) 必抛 OSError
    with pytest.raises(OSError):
        _lmdb._write_staged(target, "7")
    assert list(tmp_path.glob("*.new.*")) == []   # #1939:无 *.new.<pid> 残留


@pytest.mark.skipif(hasattr(os, "geteuid") and os.geteuid() == 0,
                    reason="root 写文件不受 chmod 0o500 限制")
def test_write_failure_readonly_dir_leaves_no_staged_file(tmp_path):
    """写出失败(暂存目录只读):异常上抛,目标处不存在、无残留。"""
    ro = tmp_path / "ro"
    ro.mkdir()
    ro.chmod(0o500)
    try:
        with pytest.raises(OSError):
            _lmdb._write_staged(ro / "x.count", "1")
    finally:
        ro.chmod(0o700)                  # 还原,让 pytest 清 tmp_path
    assert list(tmp_path.rglob("*.new.*")) == []


def test_write_success_replaces_target_bytes_unchanged(tmp_path):
    """成功路径一个字节不变:目标 = 写入文本,无 *.new.<pid> 残留。"""
    target = tmp_path / "index.lmdb.count"
    target.write_text("42")
    _lmdb._write_staged(target, "43")
    assert target.read_text() == "43"
    assert list(tmp_path.glob("*.new.*")) == []


# ── cleanup_stale:补扫 *.new.<纯数字> 文件 ────────────────────────────


def _make_tree(d: Path) -> Path:
    base = d / "index.lmdb"
    epoch = d / "index.lmdb.3"
    epoch.mkdir()
    (base.with_name("index.lmdb.ptr")).write_text("3")
    (base.with_name("index.lmdb.count")).write_text("5")   # 正常 sidecar
    (epoch / "data.mdb").write_bytes(b"x")
    (d / "index.lmdb.count.new.999").write_text("stale")    # 陈旧暂存件
    (d / "index.lmdb.plens.new.123").write_text("stale")
    # 形制相近但不合规的三个:一律不碰
    (d / "index.lmdb.count.new.abc").write_text("keep")
    (d / "index.lmdb.count.new.12.bak").write_text("keep")
    (d / "index.lmdb.count.new.").write_text("keep")
    # 邻居 base 的暂存件:前缀判定必须不碰它们(评审 P2-5)
    (d / "other.lmdb.count.new.1").write_text("keep")
    (d / "index.v6.lmdb.count.new.1").write_text("keep")
    return base


def test_cleanup_stale_removes_staged_sidecar_files(tmp_path):
    base = _make_tree(tmp_path)
    _lmdb.cleanup_stale(base)
    assert not (tmp_path / "index.lmdb.count.new.999").exists()
    assert not (tmp_path / "index.lmdb.plens.new.123").exists()


def test_cleanup_stale_spares_non_matching_and_data_files(tmp_path):
    base = _make_tree(tmp_path)
    _lmdb.cleanup_stale(base)
    assert (tmp_path / "index.lmdb.count.new.abc").exists()
    assert (tmp_path / "index.lmdb.count.new.12.bak").exists()
    assert (tmp_path / "index.lmdb.count.new.").exists()
    assert (tmp_path / "other.lmdb.count.new.1").exists()
    assert (tmp_path / "index.v6.lmdb.count.new.1").exists()
    assert (tmp_path / "index.lmdb.count").read_text() == "5"
    assert (tmp_path / "index.lmdb.3" / "data.mdb").exists()
