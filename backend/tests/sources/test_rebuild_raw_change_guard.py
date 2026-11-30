"""#669 混代守卫:重建期间原始文件变了就放弃这次提交。

rebuild_lmdb(raw=...) 在开始读之前记 (st_ino, st_mtime_ns, st_size) 签名,
读循环结束后中取一次(变了当场弃,不进提交段、不产生纪元目录),
compact/rename 之后二取一次兜底;任一次不同即抛 RuntimeError 弃提交
(.ptr 与 sidecar 不动,弃提交不留纪元目录:二取路径抛前自删本次
target,中取路径根本不产生 target)。守卫在 rebuild_lmdb 里,子进程
车道与进程内车道同盖(两条车道最终都经 rebuild_dual_family →
rebuild_lmdb,raw=owner._path 由 commit_dual_family/_source_base/
ipinfo_lite/firehol 四处传入;本文件钉 rebuild_lmdb 语义本身与
rebuild_dual_family 的 raw 透传)。
"""
import os

import pytest

from ipdb._sources._lmdb import read_ptr, rebuild_dual_family, rebuild_lmdb

RECORDS = [("1.2.3.0/24", ["a"]), ("5.6.7.0/24", ["b"])]
# 双族用:两个 v4 + 一个 v6(v6 记录含 ':' 被分到 v6 腿)。
DUAL_RECORDS = RECORDS + [("2001:db8::/32", ["v6"])]


def _rebuild(tmp_path, raw, progress=None, records=RECORDS, stage=None):
    """带 raw 透传的 rebuild 包装,返回 (键数, on_commit 收到的 env 列表)。"""
    committed = []
    n = rebuild_lmdb(records, tmp_path / "t.csv.lmdb",
                     lambda e, d: committed.append(e),
                     progress=progress, stage=stage, raw=raw)
    return n, committed


def _replace_raw(raw, body="9.9.9.0/32\n"):
    """按下载的落盘形态换掉 raw:写 .tmp 再 os.replace(rename(2) 不改
    mtime,新文件 = 新 inode + 新 mtime,签名必变——正是守卫要抓的形态)。"""
    tmp = raw.with_name(raw.name + ".tmp")
    tmp.write_text(body)
    os.replace(tmp, raw)


def _epoch_dirs(base):
    """base 名下现存的纪元目录名(含可能的 .new. 暂存),排好序。"""
    return sorted(p.name for p in base.parent.glob(base.name + ".*")
                  if p.is_dir())


def test_aborts_commit_when_raw_changes_during_rebuild(tmp_path):
    """建库期间 raw 被换 → RuntimeError 弃提交;.ptr 仍是旧纪元、不留
   本次纪元目录(二取路径抛前自删 target)、on_commit 未被调。"""
    base = tmp_path / "t.csv.lmdb"
    raw = tmp_path / "t.csv"
    raw.write_text("1.2.3.0/24\n")
    _rebuild(tmp_path, raw)                       # 先立一个旧纪元
    old_ptr = read_ptr(base)
    old_dirs = _epoch_dirs(base)
    assert old_ptr is not None

    def touch_raw(done, total):                   # 开始读之前换掉原始文件
        if done == 0:
            _replace_raw(raw)

    with pytest.raises(RuntimeError, match="raw file changed during rebuild"):
        _rebuild(tmp_path, raw, progress=touch_raw)
    assert read_ptr(base) == old_ptr
    assert _epoch_dirs(base) == old_dirs          # 不留本次纪元目录
    assert not list(tmp_path.glob("*.new.*"))     # 暂存目录无残留


def test_aborts_when_raw_replaced_mid_read(tmp_path):
    """票面主形态「读到一半被换」:records 用生成器——吐出第一条后换掉
    raw(新 inode + 新内容)、再吐第二条 → 读完即弃:RuntimeError、
    .ptr 不动、不留纪元目录,且没进提交段(中取拦下,compact 没跑)。"""
    base = tmp_path / "t.csv.lmdb"
    raw = tmp_path / "t.csv"
    raw.write_text("1.2.3.0/24\n")
    _rebuild(tmp_path, raw)
    old_ptr = read_ptr(base)
    old_dirs = _epoch_dirs(base)
    stages = []

    def mid_change_records():
        yield RECORDS[0]
        _replace_raw(raw, "7.7.7.0/32\n")         # 读到一半换掉(内容也变)
        yield RECORDS[1]

    with pytest.raises(RuntimeError, match="raw file changed during rebuild"):
        rebuild_lmdb(mid_change_records(), base, lambda e, d: None,
                     stage=stages.append, raw=raw)
    assert read_ptr(base) == old_ptr
    assert _epoch_dirs(base) == old_dirs          # 不产生纪元目录
    assert not list(tmp_path.glob("*.new.*"))     # 中取路径弃 staging
    assert "compact" not in stages                # 没进提交段(中取省掉 sync+compact)


def test_aborts_when_raw_changes_at_rename_stage(tmp_path):
    """钉二取位置:stage 回调在 "rename"(compact/rename 之后)换 raw
    → 提交段二取兜底必抛;.ptr 不动、抛前自删本次 target。"""
    base = tmp_path / "t.csv.lmdb"
    raw = tmp_path / "t.csv"
    raw.write_text("1.2.3.0/24\n")
    _rebuild(tmp_path, raw)
    old_ptr = read_ptr(base)
    old_dirs = _epoch_dirs(base)
    stages = []

    def stage(name):
        stages.append(name)
        if name == "rename":
            _replace_raw(raw)                     # compact/rename 刚做完就换

    with pytest.raises(RuntimeError, match="raw file changed during rebuild"):
        rebuild_lmdb(RECORDS, base, lambda e, d: None, stage=stage, raw=raw)
    assert "rename" in stages                     # 改动确实发生在二取窗口内
    assert read_ptr(base) == old_ptr
    assert _epoch_dirs(base) == old_dirs          # 抛前自删本次 target


def test_aborts_when_raw_deleted_mid_rebuild(tmp_path):
    """第二次取不到签名(raw 中途被删)按「签名不同」处理 → 弃提交。
    (#669 任务书:文件被删本身就该失败,不因签名取不到而静默放过。)"""
    base = tmp_path / "t.csv.lmdb"
    raw = tmp_path / "t.csv"
    raw.write_text("1.2.3.0/24\n")
    _rebuild(tmp_path, raw)
    old_ptr = read_ptr(base)

    def delete_raw(done, total):
        if done == 0:
            raw.unlink()

    with pytest.raises(RuntimeError, match="raw file changed during rebuild"):
        _rebuild(tmp_path, raw, progress=delete_raw)
    assert read_ptr(base) == old_ptr


def test_stable_raw_commits_normally(tmp_path):
    """回归:raw 全程不变 → 正常提交(ptr 前进,on_commit 交出新 env)。"""
    raw = tmp_path / "t.csv"
    raw.write_text("1.2.3.0/24\n")
    n, committed = _rebuild(tmp_path, raw)
    assert n == len(RECORDS)
    assert len(committed) == 1
    assert read_ptr(tmp_path / "t.csv.lmdb") is not None


def test_non_regular_or_absent_raw_no_guard(tmp_path):
    """目录 / 不存在的路径不记签名、不设防(相比改前只多一次 stat()):
    目录型 raw(firehol._path=目录)即使中途内容变化也照常提交;
    不存在的 raw 即使中途出现也照常提交。"""
    base = tmp_path / "t.csv.lmdb"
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


def test_dual_family_v6_leg_abort_keeps_v4_commit(tmp_path):
    """rebuild_dual_family 透传:先立一代(双腿纪元 1);touch raw 让两腿
    都过不了收敛判定重跑,在 v6 腿进度里换 raw → v6 腿弃提交抛出、
    v6 ptr 不动,v4 腿已提交(ptr 前进)——评审问 2 的盘面:v4 新 + v6
    旧,两族各自内部一致,下轮重做未收敛族。"""
    v4_base = tmp_path / "src.lmdb"
    v6_base = tmp_path / "src.lmdb6"
    raw = tmp_path / "t.csv"
    raw.write_text("1.2.3.0/24\n2001:db8::/32\n")
    commits = []
    rebuild_dual_family(DUAL_RECORDS, v4_base, v6_base,
                        on_commit4=lambda e, d: commits.append("v4"),
                        on_commit6=lambda e, d: commits.append("v6"),
                        raw=raw)
    v4_ptr_1 = read_ptr(v4_base)
    v6_ptr_1 = read_ptr(v6_base)
    assert v4_ptr_1 == 1 and v6_ptr_1 == 1

    _replace_raw(raw, "8.8.8.0/32\n2001:db8::/32\n")   # 两腿都判未收敛,都要重跑
    state = {"v4_committed": False, "changed": False}

    def on_commit4(env, disjoint):
        state["v4_committed"] = True
        commits.append("v4")

    def progress(done, total):
        # progress 挂两腿:v4 腿原样、v6 腿经偏移包装;on_commit4 已调后
        # 到来的进度点必然属 v6 腿(v4 腿此时已提交返回)。
        if state["v4_committed"] and not state["changed"]:
            state["changed"] = True
            _replace_raw(raw)

    with pytest.raises(RuntimeError, match="raw file changed during rebuild"):
        rebuild_dual_family(DUAL_RECORDS, v4_base, v6_base,
                            on_commit4=on_commit4,
                            on_commit6=lambda e, d: commits.append("v6"),
                            progress=progress, raw=raw)
    assert commits == ["v4", "v6", "v4"]          # 种子双腿 + 第二次只有 v4 腿提交
    assert read_ptr(v4_base) == v4_ptr_1 + 1      # v4 ptr 前进
    assert read_ptr(v6_base) == v6_ptr_1          # v6 ptr 不动(弃提交)
