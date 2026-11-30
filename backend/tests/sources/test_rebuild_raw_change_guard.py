"""#669 混代守卫:重建期间原始文件变了就放弃这次提交。

rebuild_lmdb(raw=...) 在开始读之前记 (st_mtime_ns, st_size) 签名,
compact/rename 之后、写 sidecar 和换 .ptr 之前再对一次;不同即抛
RuntimeError 弃提交(.ptr 与 sidecar 不动,孤儿 epoch 目录由下轮重建
开头的 target.exists() rmtree 清)。守卫在 rebuild_lmdb 里,子进程车道
与进程内车道同盖(两条车道最终都经 rebuild_dual_family → rebuild_lmdb,
raw=owner._path 由 commit_dual_family/_source_base/ipinfo_lite/firehol
四处传入,本文件只钉 rebuild_lmdb 语义本身)。
"""
import pytest

from ipdb._sources._lmdb import read_ptr, rebuild_lmdb

RECORDS = [("1.2.3.0/24", ["a"]), ("5.6.7.0/24", ["b"])]


def _rebuild(tmp_path, raw, progress=None):
    """带 raw 透传的 rebuild 包装,返回 (on_commit 收到的 env 闭包列表)。"""
    committed = []
    n = rebuild_lmdb(RECORDS, tmp_path / "t.csv.lmdb",
                     lambda e, d: committed.append(e),
                     progress=progress, raw=raw)
    return n, committed


def test_aborts_commit_when_raw_changes_during_rebuild(tmp_path):
    """建库期间 raw 被换(追加一行,size/mtime 双变)→ RuntimeError 弃
   提交;.ptr 仍是旧纪元、无 .new.* 暂存残留、on_commit 未被调。"""
    raw = tmp_path / "t.csv"
    raw.write_text("1.2.3.0/24\n")
    _rebuild(tmp_path, raw)                       # 先立一个旧纪元
    old_ptr = read_ptr(tmp_path / "t.csv.lmdb")
    assert old_ptr is not None

    def touch_raw(done, total):                   # 写入过程中换掉原始文件
        if done == 0:
            with raw.open("a") as f:
                f.write("9.9.9.0/32\n")

    with pytest.raises(RuntimeError, match="raw file changed during rebuild"):
        _rebuild(tmp_path, raw, progress=touch_raw)
    assert read_ptr(tmp_path / "t.csv.lmdb") == old_ptr
    assert not list(tmp_path.glob("*.new.*"))     # 暂存目录无残留


def test_aborts_when_raw_deleted_mid_rebuild(tmp_path):
    """第二次取不到签名(raw 中途被删)按「签名不同」处理 → 弃提交。
    (#669 任务书:文件被删本身就该失败,不因签名取不到而静默放过。)"""
    raw = tmp_path / "t.csv"
    raw.write_text("1.2.3.0/24\n")
    _rebuild(tmp_path, raw)
    old_ptr = read_ptr(tmp_path / "t.csv.lmdb")

    def delete_raw(done, total):
        if done == 0:
            raw.unlink()

    with pytest.raises(RuntimeError, match="raw file changed during rebuild"):
        _rebuild(tmp_path, raw, progress=delete_raw)
    assert read_ptr(tmp_path / "t.csv.lmdb") == old_ptr


def test_stable_raw_commits_normally(tmp_path):
    """回归:raw 全程不变 → 正常提交(ptr 前进,on_commit 交出新 env)。"""
    raw = tmp_path / "t.csv"
    raw.write_text("1.2.3.0/24\n")
    n, committed = _rebuild(tmp_path, raw)
    assert n == len(RECORDS)
    assert len(committed) == 1
    assert read_ptr(tmp_path / "t.csv.lmdb") is not None


def test_non_regular_or_absent_raw_no_guard(tmp_path):
    """目录 / 不存在的路径不记签名、不设防(行为与改前逐位一致):
    目录型 raw(firehol._path=目录)即使中途内容变化也照常提交;
    不存在的 raw 即使中途出现也照常提交。"""
    raw_dir = tmp_path / "lists"
    raw_dir.mkdir()
    absent = tmp_path / "absent.csv"

    def grow_dir(done, total):
        if done == 0:
            (raw_dir / "new.txt").write_text("x")   # 目录 mtime 变

    def create_file(done, total):
        if done == 0:
            absent.write_text("1.2.3.0/24\n")       # 出现即变签名

    n_dir, committed_dir = _rebuild(tmp_path, raw_dir, progress=grow_dir)
    assert n_dir == len(RECORDS) and len(committed_dir) == 1
    n_absent, committed_absent = _rebuild(tmp_path, absent,
                                          progress=create_file)
    assert n_absent == len(RECORDS) and len(committed_absent) == 1
