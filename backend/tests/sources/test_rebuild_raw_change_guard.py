"""#669 混代守卫:重建期间原始文件变了就放弃这次提交。#675:守卫扩目录型源。

rebuild_lmdb(raw=...) 在开始读之前记签名(单文件 = (st_ino, st_mtime_ns,
st_size);#675 目录型 raw = ("dir", (清单内每文件签名, …)),清单由
raw_files 钩子给——生产调用方传 source._data_files;返工必改 1 起可经
raw_sig0 传预取签名当一取),读循环结束后中取一次(变了当场弃,不进
提交段、不产生纪元目录),
compact/rename 之后二取一次兜底;任一次不同即抛 RuntimeError 弃提交
(.ptr 与 sidecar 不动,弃提交不留纪元目录:二取路径抛前自删本次
target,中取路径根本不产生 target)。守卫窗口 = 从一取到换 .ptr:流式源
(firehol、rir_abuse、rir_delegated)一取 = 进 rebuild_lmdb 入口,读在
窗口内;先读后提交的 blocklist_de/echelon/cn_isp/cloud_ranges 四源由
各自 rebuild 读循环之前预取(见各源测试文件)。守卫在 rebuild_lmdb
里,子进程
车道与进程内车道同盖(两条车道最终都经 rebuild_dual_family →
rebuild_lmdb,raw=owner._path 由 commit_dual_family/_source_base/
ipinfo_lite/firehol 四处传入;本文件钉 rebuild_lmdb 语义本身、
rebuild_dual_family 的 raw 透传与 #675 的 raw_files 三处接线:
commit_dual_family、rebuild_dual_family 透传、firehol 直调同类)。
"""
import os

import pytest

from ipdb._sources._lmdb import (commit_dual_family, count_path, raw_signature,
                                 read_ptr, rebuild_dual_family, rebuild_lmdb)

RECORDS = [("1.2.3.0/24", ["a"]), ("5.6.7.0/24", ["b"])]
# 双族用:两个 v4 + 一个 v6(v6 记录含 ':' 被分到 v6 腿)。
DUAL_RECORDS = RECORDS + [("2001:db8::/32", ["v6"])]


def _rebuild(tmp_path, raw, progress=None, records=RECORDS, stage=None,
             raw_files=None):
    """带 raw 透传的 rebuild 包装,返回 (键数, on_commit 收到的 env 列表)。"""
    committed = []
    n = rebuild_lmdb(records, tmp_path / "t.csv.lmdb",
                     lambda e, d: committed.append(e),
                     progress=progress, stage=stage, raw=raw,
                     raw_files=raw_files)
    return n, committed


def _dump_env(env) -> dict:
    """主库全键快照(含 payloads 描述符键,对拍用)。"""
    out = {}
    with env.begin() as txn:
        for k, v in txn.cursor():
            out[k] = v
    return out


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
    """不存在的路径不记签名、不设防;目录型 raw 未给 raw_files 清单钩子
    (直调 rebuild_lmdb 的脚本/测试)也维持 #669 行为不设防——没有清单
    就没有签名可比(目录中途内容变化照常提交)。"""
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


def test_directory_raw_stable_commits_normally(tmp_path):
    """#675 行为不变证据:目录型源带清单,文件全程不变 → 正常提交;
    同数据重建两次,主库逐键与 .count 旁表逐项相同(清单钩子接管
    不改提交路径/产物)。"""
    raw_dir = tmp_path / "lists"
    raw_dir.mkdir()
    (raw_dir / "a.txt").write_text("1.2.3.0/24\n")
    (raw_dir / "b.txt").write_text("5.6.7.0/24\n")
    files = lambda: [raw_dir / "a.txt", raw_dir / "b.txt"]
    base = tmp_path / "t.csv.lmdb"

    n1, committed1 = _rebuild(tmp_path, raw_dir, raw_files=files)
    assert n1 == len(RECORDS) and len(committed1) == 1
    dump1 = _dump_env(committed1[0])
    count1 = count_path(base).read_text()
    ptr1 = read_ptr(base)

    n2, committed2 = _rebuild(tmp_path, raw_dir, raw_files=files)
    assert n2 == n1 and len(committed2) == 1
    assert _dump_env(committed2[0]) == dump1   # 主库逐键相同
    assert count_path(base).read_text() == count1
    assert read_ptr(base) == ptr1 + 1          # ptr 正常前进


def test_aborts_when_directory_file_swapped_mid_read(tmp_path):
    """#675 票面主形态:读完一个清单文件后,目录里另一个清单内文件被换
    (新 inode + 新内容)→ 读完即弃:RuntimeError、.ptr 不动、不留纪元
    目录,且没进提交段(中取拦下,compact 没跑)。"""
    base = tmp_path / "t.csv.lmdb"
    raw_dir = tmp_path / "lists"
    raw_dir.mkdir()
    (raw_dir / "a.txt").write_text("1.2.3.0/24\n")
    (raw_dir / "b.txt").write_text("5.6.7.0/24\n")
    files = lambda: [raw_dir / "a.txt", raw_dir / "b.txt"]
    _rebuild(tmp_path, raw_dir, raw_files=files)   # 先立一个旧纪元
    old_ptr = read_ptr(base)
    old_dirs = _epoch_dirs(base)
    stages = []

    def mid_change_records():
        yield RECORDS[0]                           # 读完第一个文件
        _replace_raw(raw_dir / "b.txt", "7.7.7.0/32\n")   # 换另一个清单内文件
        yield RECORDS[1]

    with pytest.raises(RuntimeError, match="raw file changed during rebuild"):
        rebuild_lmdb(mid_change_records(), base, lambda e, d: None,
                     stage=stages.append, raw=raw_dir, raw_files=files)
    assert read_ptr(base) == old_ptr
    assert _epoch_dirs(base) == old_dirs           # 不产生纪元目录
    assert not list(tmp_path.glob("*.new.*"))      # 中取路径弃 staging
    assert "compact" not in stages                 # 没进提交段


def test_aborts_when_declared_list_changes_mid_read(tmp_path):
    """#675:清单本身变了也算变——raw_files 钩子重建中途返回不同清单
    (补一个文件)→ 签名不同,弃提交;.ptr 不动、不留纪元目录。"""
    base = tmp_path / "t.csv.lmdb"
    raw_dir = tmp_path / "lists"
    raw_dir.mkdir()
    (raw_dir / "a.txt").write_text("1.2.3.0/24\n")
    (raw_dir / "b.txt").write_text("5.6.7.0/24\n")
    (raw_dir / "c.txt").write_text("8.8.8.0/32\n")
    state = ["first"]

    def files():
        if state[0] == "first":
            return [raw_dir / "a.txt", raw_dir / "b.txt"]
        return [raw_dir / "a.txt", raw_dir / "b.txt", raw_dir / "c.txt"]

    _rebuild(tmp_path, raw_dir, raw_files=files)
    old_ptr = read_ptr(base)
    old_dirs = _epoch_dirs(base)

    def mid_change_records():
        yield RECORDS[0]
        state[0] = "grown"                         # 读完一个文件后清单变长
        yield RECORDS[1]

    with pytest.raises(RuntimeError, match="raw file changed during rebuild"):
        rebuild_lmdb(mid_change_records(), base, lambda e, d: None,
                     raw=raw_dir, raw_files=files)
    assert read_ptr(base) == old_ptr
    assert _epoch_dirs(base) == old_dirs


class _DirOwner:
    """最小目录型 owner(commit_dual_family 接线测试用):_path=目录,
    _data_files 返回声明清单;写入口两个(_set_reader4/_set_reader6)
    齐备,状态槽(_count/_count6/_covered_ips/_covered_v6_nets/
    _loaded_at)由 commit_dual_family 提交后动态写,无需预置。"""

    def __init__(self, root):
        self._lmdb_base = root / "d.lmdb"
        self._lmdb6_base = root / "d.lmdb6"
        self._path = root / "lists"
        self.readers = []

    def _data_files(self):
        return [self._path / "a.txt"]

    def _set_reader4(self, env, disjoint):
        self.readers.append(("v4", env, disjoint))

    def _set_reader6(self, env, disjoint):
        self.readers.append(("v6", env, disjoint))


def test_commit_dual_family_passes_owner_data_files(tmp_path):
    """#675 接线:commit_dual_family 传 owner._data_files——目录型 owner
    稳定清单正常提交(readers 成对交出);清单内文件中途被换 → 弃提交,
    v4/v6 ptr 都不动。"""
    owner = _DirOwner(tmp_path)
    owner._path.mkdir()
    (owner._path / "a.txt").write_text("1.2.3.0/24\n2001:db8::/32\n")
    n = commit_dual_family(owner, DUAL_RECORDS, cov4=1, cov6=1)
    assert n == len(RECORDS)
    assert [r[0] for r in owner.readers] == ["v4", "v6"]
    v4_ptr = read_ptr(owner._lmdb_base)
    v6_ptr = read_ptr(owner._lmdb6_base)
    assert v4_ptr is not None and v6_ptr is not None

    _replace_raw(owner._path / "a.txt")   # raw 比 ptr 新:双腿判未收敛,都要重跑
    state = {"points": 0}

    def touch(done, total):                # 首个进度点(签名一取之后、读循环之前)再换
        state["points"] += 1
        if state["points"] == 1:
            _replace_raw(owner._path / "a.txt")

    with pytest.raises(RuntimeError, match="raw file changed during rebuild"):
        commit_dual_family(owner, DUAL_RECORDS, cov4=1, cov6=1,
                           progress=touch)
    assert read_ptr(owner._lmdb_base) == v4_ptr    # v4 腿弃提交
    assert read_ptr(owner._lmdb6_base) == v6_ptr   # v6 腿未起跑(v4 中取抛出即冒出)


def test_dual_family_v6_leg_abort_keeps_v4_commit(tmp_path):
    """rebuild_dual_family 透传:先立一代(双腿纪元 1);touch raw 让两腿
    都过不了收敛判定重跑,在 v4 提交尾回调里换 raw(恰在 v6 提交段 raw
    二取窗口内,#658 PR3c 一遍分流后的窗口;改前触发点 = v6 腿进度点)
    → v6 腿弃提交抛出、v6 ptr 不动,v4 腿已提交(ptr 前进)——评审问 2
    的盘面:v4 新 + v6 旧,两族各自内部一致,下轮重做未收敛族。"""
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
    state = {"changed": False}

    def on_commit4(env, disjoint):
        commits.append("v4")
        # 一遍分流(#658 PR3c)后的 v6 腿弃提交窗口:v4 提交尾的 on_commit4
        # 在「v4 ptr 已换、v6 提交段 raw 二取(位于 seal 之后、换 v6 ptr 之前)」
        # 之前 —— 在此换 raw,v6 腿弃提交抛出、v6 ptr 不动,v4 腿已提交。
        if not state["changed"]:
            state["changed"] = True
            _replace_raw(raw)

    with pytest.raises(RuntimeError, match="raw file changed during rebuild"):
        rebuild_dual_family(DUAL_RECORDS, v4_base, v6_base,
                            on_commit4=on_commit4,
                            on_commit6=lambda e, d: commits.append("v6"),
                            raw=raw)
    assert commits == ["v4", "v6", "v4"]          # 种子双腿 + 第二次只有 v4 腿提交
    assert read_ptr(v4_base) == v4_ptr_1 + 1      # v4 ptr 前进
    assert read_ptr(v6_base) == v6_ptr_1          # v6 ptr 不动(弃提交)


def test_dual_family_directory_v6_leg_abort_keeps_v4_commit(tmp_path):
    """#675 返工必改 2:目录版 v6 腿透传判别(照单文件版写)。先立一代
    (双腿纪元 1);换文件令两腿判未收敛重跑;在 v4 提交尾回调里再换
    (恰在 v6 提交段 raw 二取窗口内,#658 PR3c 一遍分流后的窗口;改前
    触发点 = v4 已提交后的 v6 腿进度点)→ v6 腿弃提交抛出、v6 ptr 不动、
    v4 ptr 前进——删掉 rebuild_dual_family v6 腿的 raw_files 透传此用例红。"""
    v4_base = tmp_path / "src.lmdb"
    v6_base = tmp_path / "src.lmdb6"
    raw_dir = tmp_path / "lists"
    raw_dir.mkdir()
    (raw_dir / "a.txt").write_text("1.2.3.0/24\n2001:db8::/32\n")
    files = lambda: [raw_dir / "a.txt"]
    commits = []
    rebuild_dual_family(DUAL_RECORDS, v4_base, v6_base,
                        on_commit4=lambda e, d: commits.append("v4"),
                        on_commit6=lambda e, d: commits.append("v6"),
                        raw=raw_dir, raw_files=files)
    v4_ptr_1 = read_ptr(v4_base)
    v6_ptr_1 = read_ptr(v6_base)
    assert v4_ptr_1 == 1 and v6_ptr_1 == 1

    _replace_raw(raw_dir / "a.txt",
                 "8.8.8.0/32\n2001:db8::/32\n")   # 目录 mtime 前进:两腿都要重跑
    state = {"changed": False}

    def on_commit4(env, disjoint):
        commits.append("v4")
        # 目录版 v6 腿弃提交窗口(判别照单文件版):on_commit4 在 v6 提交段
        # raw 二取之前 —— 在此换清单内文件,v6 腿弃提交抛出、v6 ptr 不动、
        # v4 腿已提交(ptr 前进)。删掉 rebuild_dual_family 的 raw_files
        # 透传此用例红(无清单钩子 = 守卫不设防)。
        if not state["changed"]:
            state["changed"] = True
            _replace_raw(raw_dir / "a.txt")       # v6 提交窗口内再换

    with pytest.raises(RuntimeError, match="raw file changed during rebuild"):
        rebuild_dual_family(DUAL_RECORDS, v4_base, v6_base,
                            on_commit4=on_commit4,
                            on_commit6=lambda e, d: commits.append("v6"),
                            raw=raw_dir, raw_files=files)
    assert commits == ["v4", "v6", "v4"]          # 第二次只有 v4 腿提交
    assert read_ptr(v4_base) == v4_ptr_1 + 1      # v4 ptr 前进
    assert read_ptr(v6_base) == v6_ptr_1          # v6 ptr 不动(弃提交)


def test_directory_signature_order_insensitive(tmp_path):
    """#675 返工必改 5:清单按路径排序——声明顺序不同、文件相同 →
    同签名(七个源的清单今天都来自定序表,排序是钉住不因声明顺序
    误弃提交)。"""
    raw_dir = tmp_path / "lists"
    raw_dir.mkdir()
    (raw_dir / "a.txt").write_text("1.2.3.0/24\n")
    (raw_dir / "b.txt").write_text("5.6.7.0/24\n")
    sig1 = raw_signature(raw_dir, lambda: [raw_dir / "a.txt", raw_dir / "b.txt"])
    sig2 = raw_signature(raw_dir, lambda: [raw_dir / "b.txt", raw_dir / "a.txt"])
    assert sig1 is not None and sig1 == sig2


def test_aborts_when_listed_file_appears_mid_read(tmp_path):
    """#675 返工记一笔 1(缺变在):清单声明 a、b 但 b 缺失,一取记
    (b, None) 占位;读到一半 b 出现 → 占位变实签名 → 弃提交。"""
    base = tmp_path / "t.csv.lmdb"
    raw_dir = tmp_path / "lists"
    raw_dir.mkdir()
    (raw_dir / "a.txt").write_text("1.2.3.0/24\n")
    files = lambda: [raw_dir / "a.txt", raw_dir / "b.txt"]   # b.txt 不存在
    _rebuild(tmp_path, raw_dir, raw_files=files)             # 种子纪元(缺 b 照常)
    old_ptr = read_ptr(base)
    old_dirs = _epoch_dirs(base)

    def grow_records():
        yield RECORDS[0]
        (raw_dir / "b.txt").write_text("7.7.7.0/32\n")   # 缺变在
        yield RECORDS[1]

    with pytest.raises(RuntimeError, match="raw file changed during rebuild"):
        rebuild_lmdb(grow_records(), base, lambda e, d: None,
                     raw=raw_dir, raw_files=files)
    assert read_ptr(base) == old_ptr
    assert _epoch_dirs(base) == old_dirs


def test_aborts_when_listed_file_vanishes_mid_read(tmp_path):
    """#675 返工记一笔 1(在变缺):清单内文件读到一半被删 → 实签名变
    (路径, None) 占位 → 弃提交。"""
    base = tmp_path / "t.csv.lmdb"
    raw_dir = tmp_path / "lists"
    raw_dir.mkdir()
    (raw_dir / "a.txt").write_text("1.2.3.0/24\n")
    (raw_dir / "b.txt").write_text("5.6.7.0/24\n")
    files = lambda: [raw_dir / "a.txt", raw_dir / "b.txt"]
    _rebuild(tmp_path, raw_dir, raw_files=files)
    old_ptr = read_ptr(base)
    old_dirs = _epoch_dirs(base)

    def shrink_records():
        yield RECORDS[0]
        (raw_dir / "b.txt").unlink()             # 在变缺
        yield RECORDS[1]

    with pytest.raises(RuntimeError, match="raw file changed during rebuild"):
        rebuild_lmdb(shrink_records(), base, lambda e, d: None,
                     raw=raw_dir, raw_files=files)
    assert read_ptr(base) == old_ptr
    assert _epoch_dirs(base) == old_dirs


def test_directory_list_item_disables_guard_with_warning(tmp_path, caplog):
    """#675 返工必改 4:清单项是目录 → 签名 None(不设防)+ warning 一声
    (基类缺省 _data_files 返回 [_path],目录源漏覆写时守卫不该无声上
    膛);清单钩子抛非 OSError 异常同样 None(放宽到 Exception,调度器
    同款)。"""
    import logging
    raw_dir = tmp_path / "lists"
    raw_dir.mkdir()
    (raw_dir / "sub").mkdir()                    # 清单项是目录
    with caplog.at_level(logging.WARNING):
        assert raw_signature(raw_dir, lambda: [raw_dir / "sub"]) is None
        assert raw_signature(raw_dir, lambda: (_ for _ in ()).throw(
            ValueError("boom"))) is None         # 钩子抛 ValueError → None
    warnings = [r for r in caplog.records
                if r.levelname == "WARNING" and "guard disabled" in r.message]
    assert len(warnings) == 2


# ── #684:先整读后提交的单文件 rebuild 路径,读前预取签名 ──────────────
# 名单(#684 逐源核):IpListSource.rebuild 与 CsvSource.rebuild 两个基类
# (30 个无 own-rebuild 的单文件源共用)+ abuseipdb/spamhaus/tor_exits 三个
# own-rebuild 源。它们的读循环先于 commit_dual_family,签名一取若留在
# rebuild_lmdb 入口就发生在读完之后(#675 评审点名的同一类缺口,abuseipdb
# 是评审例)。修法 = #675 同款:读循环之前 raw_signature(self._path,
# self._data_files) 预取,经 raw_sig0 传下去,守卫窗口前移覆盖整个读。
# 本节用例统一形态:种子纪元 → 读途中换文件(InfraNoiseGate.blocks 每解析
# 一条记录被调一次,首调时按下载落盘形态 .tmp + os.replace 换 raw)→
# 断言 RuntimeError 弃提交、ptr 与 .count 不动。变异 = 把对应 rebuild 里
# 的预取行改成 raw_sig0 = None,该源用例即红(DID NOT RAISE)。


def _swap_during_read(raw_path, body, monkeypatch) -> dict:
    """把「读到一半换文件」钉进读循环:换法与生产下载落盘同形(写 .tmp
    再 os.replace —— rename(2) 换目录项,新文件 = 新 inode + 新 mtime,
    签名必变)。返回计数旗标(供用例断言换确实发生)。"""
    from ipdb._sources._rebuild_tail import InfraNoiseGate
    orig_blocks = InfraNoiseGate.blocks
    state = {"n": 0}
    def blocks(self_gate, net):
        state["n"] += 1
        if state["n"] == 1:
            tmp = raw_path.with_name(raw_path.name + ".tmp")
            tmp.write_text(body)
            os.replace(tmp, raw_path)
        return orig_blocks(self_gate, net)
    monkeypatch.setattr(InfraNoiseGate, "blocks", blocks)
    return state


def _assert_abort_keeps_old_epoch(s, monkeypatch, raw, body):
    """共用断言:种子纪元 → 读途中换 → RuntimeError 弃提交,ptr/.count 不动。"""
    old_ptr = read_ptr(s._lmdb_base)
    old_count = count_path(s._lmdb_base).read_text()
    state = _swap_during_read(raw, body, monkeypatch)
    with pytest.raises(RuntimeError, match="raw file changed during rebuild"):
        s.rebuild()
    assert state["n"] >= 1                        # 换文件确实发生在读途中
    assert read_ptr(s._lmdb_base) == old_ptr
    assert count_path(s._lmdb_base).read_text() == old_count


def test_iplist_base_rebuild_aborts_when_raw_swapped_mid_read(tmp_path, monkeypatch):
    """IpListSource.rebuild(基类;ciarm 等 21 个单文件行式源共用):
    逐行整读进 records 才调 commit_dual_family,预取把守卫窗口盖住读。"""
    from ipdb._sources.ciarm import CiarmSource
    raw = tmp_path / "ciarm_badguys.txt"
    raw.write_text("203.0.113.5\n203.0.113.6\n")
    s = CiarmSource(data_dir=tmp_path)
    s.rebuild()                                   # 种子纪元
    _assert_abort_keeps_old_epoch(s, monkeypatch, raw, "9.9.9.9\n")


def test_csvsource_rebuild_aborts_when_raw_swapped_mid_read(tmp_path, monkeypatch):
    """CsvSource.rebuild(基类;ziyadnz 等 9 个 CSV 源共用,honyport 经
    super() 也走此路):CSV 整读进 acc 才调 commit_dual_family。"""
    from ipdb._sources.ziyadnz import ZiyadnzSource
    raw = tmp_path / "ziyadnz.csv"
    raw.write_text(
        "ip,type,is_cidr,sources,source_count,category,confidence,"
        "first_seen,last_seen\n"
        "203.0.113.5,ipv4,0,srcA,1,cat,50,2026-01-01,2026-01-02\n"
        "203.0.113.6,ipv4,0,srcB,1,cat,50,2026-01-01,2026-01-02\n")
    s = ZiyadnzSource(data_dir=tmp_path)
    s.rebuild()                                   # 种子纪元
    _assert_abort_keeps_old_epoch(
        s, monkeypatch, raw,
        "ip,type,is_cidr,sources,source_count,category,confidence,"
        "first_seen,last_seen\n"
        "9.9.9.9,ipv4,0,srcA,1,cat,50,2026-01-01,2026-01-02\n")


def test_abuseipdb_rebuild_aborts_when_raw_swapped_mid_read(tmp_path, monkeypatch):
    """abuseipdb(own rebuild,#675 评审点名例):read_bytes 整读 + json
    解析后才提交;预取行在 read_bytes 之前,读-提交窗口纳入守卫。"""
    from ipdb._sources.abuseipdb import AbuseIPDBSource
    raw = tmp_path / "abuseipdb.txt"
    raw.write_text('{"meta": {"generatedAt": "2026-11-30T00:00:00Z"}, "data": ['
                   '{"ipAddress": "203.0.113.5", "lastReportedAt": '
                   '"2026-11-30T00:00:00+00:00", "totalReports": 12}, '
                   '{"ipAddress": "203.0.113.6", "lastReportedAt": '
                   '"2026-11-30T00:00:00+00:00", "totalReports": 3}]}')
    s = AbuseIPDBSource(data_dir=tmp_path)
    s.rebuild()                                   # 种子纪元
    _assert_abort_keeps_old_epoch(
        s, monkeypatch, raw,
        '{"data": [{"ipAddress": "9.9.9.9", "lastReportedAt": '
        '"2026-12-01T00:00:00+00:00", "totalReports": 1}]}')


def test_spamhaus_rebuild_aborts_when_raw_swapped_mid_read(tmp_path, monkeypatch):
    """spamhaus(own rebuild):双 URL 拼接的单 join 文件整读进 records。"""
    from ipdb._sources.spamhaus import SpamhausSource
    raw = tmp_path / "spamhaus_drop.txt"
    raw.write_text("203.0.113.5;SBL1\n203.0.113.6\n")
    s = SpamhausSource(data_dir=tmp_path)
    s.rebuild()                                   # 种子纪元
    _assert_abort_keeps_old_epoch(s, monkeypatch, raw, "9.9.9.9;SBL2\n")


def test_tor_exits_rebuild_aborts_when_raw_swapped_mid_read(tmp_path, monkeypatch):
    """tor_exits(own rebuild):`ip[,ts]` 行整读进 records。"""
    from ipdb._sources.tor_exits import TorExitSource
    raw = tmp_path / "tor-exit-addresses.txt"
    raw.write_text("203.0.113.5,2026-11-30\n203.0.113.6\n")
    s = TorExitSource(data_dir=tmp_path)
    s.rebuild()                                   # 种子纪元
    _assert_abort_keeps_old_epoch(
        s, monkeypatch, raw, "9.9.9.9,2026-12-01\n")
