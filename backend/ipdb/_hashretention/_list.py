"""清单环境帮手(票 #2356,S1;设计稿 §3.1–§3.3):一个源一份「列了哪些
哈希、每条的内容指纹」的清单 = 一个 LMDB 环境,目录
`hash-retention/lists/<源名>.lmdb.<序号 N>/`(与 `index.lmdb.<纪元>/` 平级
但在它之外——压实 / 重建都不碰清单;清单是派生件,f(键库纪元),丢了
下一轮空基线全量自愈,设计稿 §3.3)。

记录形状:键 = 32 字节 sha256(标准写法)(= 键库行键的前 32 字节),
值 = 16 字节内容指纹 ‖ `hash_prefix(标准写法)`(`_layout.hash_prefix`,
算法号 1 字节 + 原始摘要字节)。清单环境只用未命名的缺省库(不
`open_db`,不需要 `max_dbs`;设计稿附录 A 坑 ③ 不出现)。

只被 S2a / S3 / S4 / S6 调用(不接归档轮、不做读侧补偿);不从
`__init__.py` 导出,调用方按 `from ipdb._hashretention import _list` 导入。

现成实现口径(任务书「现成实现」行):引擎 = 已装 lmdb==3.0.0(设计稿
§1 量测:4.5M 条灌 6.5 秒、点查 16 µs、96.3 B/条);只读开走
`_sources/_lmdb.py` `open_env_read`(进程级弱值复用表 `_OPEN_ENVS`——
py-lmdb 同路径同进程只许一个句柄,附录 A 坑 ⑤,不自建缓存);原子换名
照 `_strkeys.py` `StrkeysBuilder.commit` 的「暂存 → rename」;目录 fsync
仓里另有先例 `_sources/_flatarray.py` 的 `_fsync_dir`(同 4 行,私有名
不跨子系统 import,本模块自带一份)。
"""
from __future__ import annotations

import os
import shutil
from pathlib import Path

import lmdb

from ipdb._hashretention._layout import check_source_name
from ipdb._sources import _lmdb

# 只是虚拟地址预留:data.mdb 按实写增长(d9 实测 452.7 万条 436 MB)。
LIST_MAP_SIZE = 4 << 30

# 每批行数,与 _store.BATCH_ROWS 同值;不经 import 取——S3 起 _store 经
# _delta 反向依赖本模块,顶层互相 import 会成环。
DEFAULT_BATCH = 2000


def lists_dir(root: Path) -> Path:
    """清单根目录 `<留档根>/lists/`(纯函数,不建目录)。"""
    return Path(root) / "lists"


def list_dir(root: Path, source: str, seq: int) -> Path:
    """某源某版清单目录 `<源名>.lmdb.<seq>`(纯函数,不建目录)。"""
    return lists_dir(root) / f"{source}.lmdb.{seq}"


def seq_of(path: Path) -> int:
    """清单目录名尾段的序号(`<源名>.lmdb.<N>` → N)。"""
    return int(path.name.rsplit(".", 1)[1])


def max_seq(root: Path, source: str) -> int | None:
    """该源现存最大清单序号;一份都没有(含 lists/ 未建)→ None。
    S3 算 N+1、build-list(S6)同。"""
    prefix = f"{source}.lmdb."
    parent = lists_dir(root)
    try:
        names = os.listdir(parent)
    except OSError:
        return None
    seqs = []
    for n in names:
        if not n.startswith(prefix):
            continue
        try:
            seqs.append(seq_of(Path(n)))
        except ValueError:
            continue               # 尾段解不出序号:跳过,与 clear_orphan_tmp 口径一致
    return max(seqs) if seqs else None


def tmp_dir(root: Path, source: str) -> Path:
    """建 `lists/` 与 `lists/<源名>.tmp.<pid>.<随机>/`,返回路径。一轮一个;
    进程被杀就留孤儿,由下一轮 clear_orphan_tmp 清(设计稿 §3.2 崩溃表
    第一行)。"""
    check_source_name(source)
    parent = lists_dir(root)
    first = not parent.exists()
    d = parent / f"{source}.tmp.{os.getpid()}.{os.urandom(4).hex()}"
    d.mkdir(parents=True)
    if first:
        fsync_dir(Path(root))      # 首次建 lists/:目录项也要 fsync 才在掉电后站得住
    return d


def open_list_write(tmp_dir: Path, *, map_size: int = LIST_MAP_SIZE):
    """写环境(用完 seal 或 close):sync/metasync 关——落盘时机由 seal
    统一掌握(设计稿 §3.2「喂入扫完后 sync + 关环境」),批间提交只进
    页缓存。map_size 只为测试缝(门在 prlimit --as=1.5 GB 下跑,4 GiB
    虚拟预留开不了;生产走缺省 LIST_MAP_SIZE,同 _store 的 map_size
    传参先例)。"""
    return lmdb.open(str(tmp_dir), subdir=True, map_size=map_size,
                     sync=False, metasync=False, readahead=False)


def bulk_put(env, pairs, *, batch: int = DEFAULT_BATCH) -> int:
    """按序批量写进缺省库,每 batch 条显式 commit 一次,末尾也显式
    commit(附录 A 坑 ④:`with` 里重赋值 txn 会漏最后一个事务,d8 首跑
    少 27,004 条)。返回喂入条数(重复键会多计;按设计喂入是去重的
    分组,不影响正确性)。"""
    n = 0
    txn = env.begin(write=True)
    try:
        for k, v in pairs:
            txn.put(k, v)
            n += 1
            if n % batch == 0:
                txn.commit()
                txn = env.begin(write=True)
        txn.commit()
    except BaseException:
        try:
            txn.abort()
        except Exception:
            pass
        raise
    return n


def seal(env) -> None:
    """喂入扫完的收尾:`env.sync(True)` 把页缓存压盘,再关环境(设计稿
    §3.2;只读开走 open_list_read,不复活这个句柄)。sync 抛异常也要
    把环境关掉——句柄泄漏会让同路径的 open_env_read 复用表挂死。"""
    try:
        env.sync(True)
    finally:
        env.close()


def fsync_dir(path: Path) -> None:
    """目录 fsync:rename 之后的目录项要 fsync 父目录才在掉电后站得住
    (设计稿 §3.2)。os.open 只读句柄 + os.fsync(Linux 目录不可写打开,
    O_RDONLY 即可)。"""
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def publish(tmp_dir: Path, target: Path) -> None:
    """临时目录整目录 rename 到正式序号目录,再 fsync 父目录(照
    `_strkeys.py` `StrkeysBuilder.commit` 的「暂存 → rename」)。目标已
    存在且 meta 不引用时由调用方先删(设计稿 §3.2 崩溃表第二行),这里
    不管;rename 对已存在的非空目标目录会抛 OSError,恰好把「没先删」
    喊出来。"""
    os.rename(tmp_dir, target)
    fsync_dir(target.parent)


def open_list_read(path: Path):
    """只读共享句柄:走 `_sources/_lmdb.py` `open_env_read` 的进程级弱值
    复用表——同路径同进程返回同一个 env(附录 A 坑 ⑤:py-lmdb 同路径
    同进程只许一个句柄,不自建 `lmdb.open`)。对没有 payloads 子库的环境
    安全(`_payloads_db` 只捕 NotFoundError 并缓存 None)。调用方在
    `env.begin()` 里 `txn.get(d)` / `txn.cursor()`,点查与游标是 lmdb 一行
    的事,不另包函数。"""
    return _lmdb.open_env_read(path)


def prune(root: Path, source: str, keep_latest: int) -> list[Path]:
    """删序号 ≤ keep_latest − 2 的旧版目录,返回删掉的路径(设计稿留两
    版,所有者 R6:保 keep_latest 与 keep_latest−1 两版;§3.2 轮末三步
    「删 ≤ N−1」,N = 刚发布的 keep_latest)。上一版的用处只有「当版
    打不开时退一版接着做」(§3.1)。"""
    prefix = f"{source}.lmdb."
    removed: list[Path] = []
    try:
        names = os.listdir(lists_dir(root))
    except OSError:
        return removed
    for name in names:
        if not name.startswith(prefix):
            continue
        p = lists_dir(root) / name
        try:
            stale = seq_of(p) <= keep_latest - 2
        except ValueError:
            continue               # 尾段解不出序号:不动,与 clear_orphan_tmp 口径一致
        if stale:
            shutil.rmtree(p, ignore_errors=True)
            if not p.exists():     # 删成功了才计数(ignore_errors 吞掉的失败不虚报)
                removed.append(p)
    return removed


def _pid_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True                    # 别人的进程:能探测到就是活着
    return True


def clear_orphan_tmp(root: Path, source: str, own: Path | None = None) -> int:
    """清该源的无主临时目录 `lists/<源名>.tmp.*`,返回删数。

    属主判定(照 `_spool._clear_spool_siblings` 的「无活属主才删」,
    但清单 tmp 的属主记在目录名里,不查 meta.in_progress——清单临时
    目录不登记在途轮):别的进程的目录要 pid 活着才留;本进程的目录只
    留 `own`(同源轮由排他锁串行,同 pid 的别的一定是上次失败留下的,
    设计稿 §3.2 崩溃表第一行)。名字解不出 pid 的不动——宁可留目录,
    不能让清目录毁掉本轮。"""
    prefix = f"{source}.tmp."
    parent = lists_dir(root)
    try:
        names = os.listdir(parent)
    except OSError:
        return 0
    mine_pid = os.getpid()
    removed = 0
    for name in names:
        if not name.startswith(prefix):
            continue
        parts = name[len(prefix):].split(".")
        if len(parts) != 2:
            continue                   # 解不出 pid:不动
        try:
            pid = int(parts[0])
        except ValueError:
            continue
        p = parent / name
        if pid == mine_pid:
            if own is not None and p.name == Path(own).name:
                continue               # 本轮自己的目录(比名字:root 含符号链接/相对段时拼写不同)
        elif _pid_alive(pid):
            continue                   # 别的活进程的目录
        shutil.rmtree(p, ignore_errors=True)
        if not p.exists():             # 删成功了才计数(ignore_errors 吞掉的失败不虚报)
            removed += 1
    return removed
