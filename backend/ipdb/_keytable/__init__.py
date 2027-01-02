"""键表建表(键摘要小文件归并去重 → ``keys.bin`` + 例外表 + 键布隆;
#2279 / T23,父票 #2221「提速 100 倍」;设计 `design-scale-1000.md`
§3.2 / §5.2 / §5.3 / §5.4 / §6,实现 = ``scripts/proto_keytable.py``
(T14 / T15 / H1)建表部分整体移植,格式与原型逐字节相同,T15 的
``verify`` 能直接对拍本模块建的表)。

地图(#2388 波 4,包化):
- 职责:键表查询层与建表 / 重建 / 预热编排(正文是原 ``_keytable.py`` 原文)。
- 入口:组合根(生产代码)只用 ``__all__`` 里的名字;tests 与 scripts 照旧
  直连;CLI 走 ``python -m ipdb._keytable``
  (建表子进程车道 ``_spawn_build`` 也走这条)。
- 改它先读:文档仓 docs/reports/2027-01-02-restructure/design-revised.md
  §2.1、backend/tests/lookup/test_keytable_wiring.py。
- 不要放:键编码格式(归 ``_strkeys``)、段表存储(归 ``_segtable``)、
  哈希留存(归 ``_hashretention``)。

一张表装全部键源(目录名 ``keytable.keys.*``):摘要边车按源建、不分
键型,源可混三型(任务书 §8 R1:分三表要重写已合入的
``_strkeys_negidx.build``,不值;键型过滤在读侧按 meta 的每源
``key_types`` 做,布隆只多报不漏报)。

两段提交照 ``_segtable.build_family`` 的顺序(§5.3):新纪元目录 →
逐数据文件 fsync → ``meta.json`` → fsync 目录 → ``.ptr`` 最后写 →
删旧纪元目录;ptr 没换之前任何失败 = 旧表原样。

本票(2279/T23)只交建表:读侧 / 视图缓存 / 对账在 T25,终态钩子 /
计时线程 / 子进程派发在 T26,Registry 接线在 T27——合入后模块没有
生产调用方,开关 ``IP_RADAR_KEYTABLE`` 缺省关,唯一入口是
``python -m ipdb._keytable build``。
"""

from __future__ import annotations

import argparse
import array
import hashlib
import mmap
import json
import logging
import os
import re
import shutil
import struct
import subprocess
import sys
import threading
import time
from dataclasses import dataclass
from pathlib import Path

import numpy as np

# 调度半边(终态钩子 / 计时线程 / 阀门)与段表共用节拍常量(任务书 T26
# §3,所有者裁决 R2=a 的 10 分钟去抖 / 30 分钟上限不再另裁);_segtable
# 顶部不回 import 本模块(其 _registry 引用都在函数内惰性),此处顶层
# import 安全。
from ipdb import _segtable

# 环境开关名:值恰好 "1" 才启用(读侧 T25 消费);缺省关。
ENV_VAR = "IP_RADAR_KEYTABLE"
# 表根目录环境变量(读侧 T25):冒烟 / 门用它把表指到 /tmp/<票号>/root,
# 不动源库;量具要翻臂只能换子进程(单例 registry)。load 期读。
DIR_VAR = "IP_RADAR_KEYTABLE_DIR"

# pages_read() 计逻辑页(原型 T14 规格);物理 4 KiB 触盘另见 ru_majflt。
PAGE_SIZE = 4096

logger = logging.getLogger(__name__)

SPARSE_EVERY = 400          # 稀疏索引每 400 条一项(原型 T14 规格)
KEYS_FORMAT = 1             # 表格式版本(meta.json 的 format)
RECORD_FMT = ">QH"          # keys.bin / extra.bin 记录:摘要 + 源号
RECORD_SIZE = struct.calcsize(RECORD_FMT)   # 10
IDX_FMT = ">QI"             # eidx / sparse.idx 项:摘要 + 记录号
IDX_SIZE = struct.calcsize(IDX_FMT)         # 12
# IDX_FMT 的命名字段视图(P3-7:同布局只此一处定义,frombuffer 取列用)
_IDX_DTYPE = np.dtype([("d", ">u8"), ("r", ">u4")])
_DATA_FILES = ("keys.bin", "extra.bin", "eidx", "sparse.idx",
               "kbloom.bin", "ebloom.bin")
_REC_DTYPE = np.dtype([("d", ">u8"), ("s", ">u2")])

# 留档虚拟源名(设计稿 D2,#2261):留档摘要合成一路源参与归并,不按源
# 切——读侧只要「留档里有没有」,具体哪些源由 _hashretention 给全。
RETENTION_SOURCE = "retention"

# 纪元目录命名:本模块只清理自己认得出的 ``keytable.keys.<数字>``。
_EPOCH_DIR_RE = re.compile(r"^keytable\.keys\.\d+$")
# 建表期暂存纪元目录(P1-1):`keytable.keys.<epoch>.new.<pid>`。
_STAGED_DIR_RE = re.compile(r"^keytable\.keys\.\d+\.new\.(\d+)$")


def keytable_enabled() -> bool:
    """开关是否打开(缺省关)。"""
    return os.environ.get(ENV_VAR) == "1"


def table_base(root: Path | None = None) -> Path:
    """键表基名 ``<root>/keytable.keys``;纪元目录 = ``.<epoch>`` 后缀,
    ptr = 同名 ``.ptr``(同 LMDB 源库 / 段表口径)。"""
    if root is None:
        from ipdb import _paths
        root = _paths.data_dir()
    return Path(root) / "keytable.keys"


def current_epoch(root: Path | None = None) -> int | None:
    """.ptr 当前纪元(读不出 → None)。批池指纹用(T28),同段表口径。"""
    from ipdb._sources._lmdb import read_ptr
    return read_ptr(table_base(_resolve_root(root)))


@dataclass(frozen=True, slots=True)
class KeySource:
    """一个键库:名字(数据文件名)与 base 路径。"""

    name: str
    base: Path


def collect_key_sources(data_dir: Path) -> list[KeySource]:
    """按现役指针 ``*.strkeys.lmdb.ptr`` 发现键库(键库 base 本体不是
    落盘路径,纪元目录 ``<base>.<epoch>`` 与 ``.ptr`` 才是;同
    ``_strkeys_negidx`` CLI 以 read_ptr 现役指针为准的口径),按文件名字
    母序;源号 = 下标,不剔任何源。"""
    ptrs = sorted(Path(data_dir).glob("*.strkeys.lmdb.ptr"), key=lambda p: p.name)
    return [KeySource(name=p.name.removesuffix(".strkeys.lmdb.ptr"),
                      base=p.with_name(p.name[:-4]))
            for p in ptrs]


def ensure_sidecars(sources: list[KeySource],
                    sidecar_dir: Path) -> tuple[list[Path], list[int], float]:
    """每个键库取现役纪元边车(load 非 None 复用,None 就 build);边车
    目录经 ``_strkeys_negidx.DIR_VAR`` 指过去。第三返回值 = 各源边车耗时
    之和(meta 的 ``sidecar_seconds``)。"""
    from ipdb._strkeys import _strkeys_negidx
    from ipdb._sources import _lmdb
    sidecar_dir = Path(sidecar_dir)
    sidecar_dir.mkdir(parents=True, exist_ok=True)
    prev_dir = os.environ.get(_strkeys_negidx.DIR_VAR)
    os.environ[_strkeys_negidx.DIR_VAR] = str(sidecar_dir)
    try:
        paths, epochs, total_seconds = _ensure_sidecars_locked(
            sources, sidecar_dir)
    finally:
        # 还原调用方环境(#2280 评审 P3):DIR_VAR 是进程级全局,建完
        # 不还原会串到同进程后续别的边车路径。
        if prev_dir is None:
            os.environ.pop(_strkeys_negidx.DIR_VAR, None)
        else:
            os.environ[_strkeys_negidx.DIR_VAR] = prev_dir
    return paths, epochs, total_seconds


def _sidecar_n(p: Path, header_len: int) -> int:
    """复用分支的条数从边车头/长度推,不硬编码 16(#2213 一并改):
    #2284 把 _strkeys_negidx 边车头从 16 字节 ``<qq`` 扩到 40 字节
    ``<qqqqq``(锚 + scanned, n, entries),旧 ``(st_size-16)//8`` 硬算
    会把尾部三个头字段当 3 条摘要、n 读错(只影响日志与 ensure 分支)。
    头长取 ``_negidx_header_len()``(即 _strkeys_negidx._HEADER_LEN2,
    #2284 的 40 字节头;头里的 n 字段读出与 load() 暴露的条数一致;
    #2284 合入前的 16 字节旧头退回按文件长算,#2284 合入后旧头边车
    会被 load() 拒用重建,走不到复用分支)。"""
    size = p.stat().st_size
    if header_len >= 40:
        with open(p, "rb") as f:
            hdr = f.read(40)
        return struct.unpack_from("<qqqqq", hdr)[3]     # n = 第 4 项
    return (size - header_len) // 8


def _negidx_header_len() -> int:
    """键库边车头长(#2284 起为 40 字节 ``<qqqqq``)= 锚 + (scanned, n,
    entries),常量 _strkeys_negidx._HEADER_LEN2;#2284 合入前回落
    _HEADER_LEN(16,与键表其余部分同兑现顺序无关)。"""
    from ipdb._strkeys import _strkeys_negidx
    return getattr(_strkeys_negidx, "_HEADER_LEN2",
                   _strkeys_negidx._HEADER_LEN)


def _probe_zero_sidecar(base: Path, epoch: int, side: Path) -> None:
    """边车 0 条时核键库真身(#2280 评审 P1-2;现做与复用两支都走,
    r2 P1-1):iter_canonical_keys 开库失败静默 yield 空,把「打不开」
    当「0 条源」照建会得到一张空表还 verify 绿;键库真有条目或只读
    打不开 → 删掉这份空边车并拒建(源真 0 条不算,entries 取主库
    统计)。删边车是防下一轮:留着它,load() 复用分支会绕过本探针,
    静默建出缺源表、needs_rebuild False。删前先弹 load 缓存
    (OCR-2280-r3-1):不弹的话同进程下一轮 load() 命中缓存、复用
    分支 stat 已删边车报 FileNotFoundError,而不是把本拒绝重报。"""
    from ipdb._strkeys import _strkeys_negidx
    from ipdb._sources import _lmdb
    try:
        env = _lmdb.open_env_read(_lmdb.env_dir(base, epoch))
        entries = env.stat()["entries"]
    except Exception as exc:
        _strkeys_negidx._CACHE.pop(str(base), None)
        side.unlink(missing_ok=True)
        raise RuntimeError(
            f"{base.name}: sidecar is empty and key store unreadable "
            f"({exc!r})") from exc
    if entries > 0:
        _strkeys_negidx._CACHE.pop(str(base), None)
        side.unlink(missing_ok=True)
        raise RuntimeError(
            f"{base.name}: sidecar is empty but key store has "
            f"{entries} entries")


def _ensure_sidecars_locked(sources: list[KeySource],
                           sidecar_dir: Path) -> tuple[list[Path],
                                                       list[int], float]:
    """ensure_sidecars 的实体(DIR_VAR 已由调用方设好;还原在外层)。"""
    from ipdb._strkeys import _strkeys_negidx
    from ipdb._sources import _lmdb
    paths: list[Path] = []
    epochs: list[int] = []
    total_seconds = 0.0
    for src in sources:
        t0 = time.monotonic()
        view = _strkeys_negidx.load(src.base)
        if view is None:
            info = _strkeys_negidx.build(src.base, sidecar_dir)
            if "skipped" in info:
                raise RuntimeError(
                    f"{src.base.name}: sidecar skipped ({info['skipped']})")
            n = info["n"]
            if n == 0:
                _probe_zero_sidecar(
                    src.base, info["epoch"],
                    _strkeys_negidx.side_path(src.base, info["epoch"]))
            epochs.append(info["epoch"])
            paths.append(_strkeys_negidx.side_path(src.base, info["epoch"]))
        else:
            epoch = _lmdb.read_ptr(src.base)
            p = _strkeys_negidx.side_path(src.base, epoch)
            n = _sidecar_n(p, _negidx_header_len())
            if n == 0:
                # 复用的边车 0 条走同一个探针(#2280 评审 r2 P1-1):
                # 上一轮被拒的空边车若留在盘上(或 H1 时段留下的),
                # load() 复用分支不经过现做分支的探针,静默建出缺源表。
                _probe_zero_sidecar(src.base, epoch, p)
            epochs.append(epoch)
            paths.append(p)
        total_seconds += time.monotonic() - t0
        logger.info("keytable: sidecar %s n=%s seconds=%.1f reused=%d",
                    src.base.name, n, time.monotonic() - t0,
                    0 if view is None else 1)
    return paths, epochs, total_seconds


def ensure_retention_sidecar(root: Path,
                             sidecar_dir: Path) -> tuple[Path | None,
                                                          int | None, float]:
    """留档摘要边车(H1,#2261,设计稿 D1/D2):只读扫留档统计表,把每个
    (算法号, 摘要字节) 还原成规范写法后走 ``_strkeys._digest`` 前 8 字节,
    攒进 array('Q') 再 np.unique(统计表按 (算法号, 摘要字节) 排、不按摘要
    整数排,所以要先攒后排)。文件与现役边车同摘要空间:16 字节头
    ``<qq`` = 留档 data.mdb 的 (st_mtime_ns, st_size),其后升序去重裸字节;
    旧纪元只删严格同名。留档根目录或 .ptr 缺 → (None, None, 0.0),表照建。
    只读打开用 lock=False(扫描不走读者登记,统计表只读不写)。撕页与读
    多久无关:lock=False 下写者原地提交可能复用读者还在读的页,所以扫完
    关环境后复核 data.mdb 的头锚,锚变了就抛错让 build 重跑(见
    _hashretention._index.open_env_read docstring 的撕页警告)。"""
    import lmdb
    from ipdb import _keys, _strkeys
    from ipdb._hashretention import _layout as _ret_layout
    from ipdb._sources import _lmdb
    t0 = time.monotonic()
    root = Path(root)
    base = root / "index.lmdb"
    epoch = _lmdb.read_ptr(base)
    if epoch is None:
        return None, None, 0.0
    epoch_dir = _lmdb.env_dir(base, epoch)
    try:
        st = (epoch_dir / "data.mdb").stat()
    except OSError:
        return None, None, 0.0
    anchor = struct.pack("<qq", st.st_mtime_ns, st.st_size)
    p = _retention_side_path(Path(sidecar_dir), epoch)
    # 复用:头锚相等即当新鲜(与 _strkeys_negidx.load 同口径)
    try:
        if p.stat().st_size >= 16:
            with open(p, "rb") as f:
                fresh = f.read(16) == anchor   # 只读头 16 字节
        else:
            fresh = False
    except OSError:
        fresh = False
    if fresh:
        return p, epoch, time.monotonic() - t0
    env = lmdb.open(str(epoch_dir), subdir=True, max_dbs=2,
                    readonly=True, lock=False, readahead=False)
    try:
        with env.begin() as txn:
            arr = array.array("Q")
            try:
                # 命名 DB 的句柄要在只读事务里开(open_db 不带 txn 会内部
                # 开写事务,只读环境直接 Permission denied);create=False
                # 且库里没有这个命名表时是 lmdb.NotFoundError(2027-01-01
                # 实测;镜像上那次 ReadonlyError 是缺省 create=True 在只读
                # 环境的表现)——只认 NotFoundError 才回落未命名主库
                # (.eval-prod-data 12-28 快照的纪元数据就长在主库里,
                # 34 条断言,2027-01-01 实测);别的 lmdb.Error(坏库 /
                # 撕页)向上抛,不许静默回落
                sdb = env.open_db(b"stats", txn=txn, create=False)
            except lmdb.NotFoundError:
                sdb = None
            for key, _ in txn.cursor(db=sdb):
                # 键尾 2 字节是源号,留档边车丢源号(D2,多源重复只留一条)
                canonical = _keys.normalize_hash(
                    _ret_layout.decode_hash_key(key)[0])
                if canonical is None:
                    raise ValueError(
                        f"hash-retention: key bytes not a canonical hash: "
                        f"{key!r}")
                arr.append(int.from_bytes(_strkeys._digest(canonical)[:8],
                                          "big"))
        # 回落扫到空 = 不知道有没有留档,不当「已覆盖 0 条」:走今天的
        # 无留档路径(covered=false),别落一个只有头锚的空边车
        if sdb is None and not len(arr):
            return None, None, time.monotonic() - t0
    finally:
        env.close()
    # 扫后复核头锚:lock=False 下写者可能在扫描期间原地提交(撕页,
    # 与读多久无关),锚变了这份快照不可信
    try:
        st2 = (epoch_dir / "data.mdb").stat()
    except OSError:
        st2 = None
    if st2 is None or (st2.st_mtime_ns, st2.st_size) != (st.st_mtime_ns,
                                                         st.st_size):
        raise RuntimeError("hash-retention: data.mdb 在扫描期间被改写,"
                           "请重跑 build")
    uniq = np.unique(np.frombuffer(arr, dtype=np.uint64))
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.parent / f"{p.name}.new.{os.getpid()}"
    with open(tmp, "wb") as f:
        f.write(anchor)
        f.write(uniq.astype("<u8").tobytes())
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, p)
    # 删旧纪元边车:只删严格同名(_strkeys_negidx.build 同法)
    for e in range(epoch):
        _retention_side_path(sidecar_dir, e).unlink(missing_ok=True)
    return p, epoch, time.monotonic() - t0


def _retention_side_path(sidecar_dir: Path, epoch: int) -> Path:
    return Path(sidecar_dir) / f"hash-retention.{epoch}.retidx.u64"


def load_sidecar(path: Path, header_len: int = 16) -> np.ndarray:
    """头长按来源给:键库边车自 #2284 起是 40 字节头 ``<qqqqq``(锚 +
    scanned, n, entries),传 ``_negidx_header_len()``;留档边车
    仍 16 字节 ``<qq`` 锚(缺省 16,OCR-2280-r3-2:硬编码 16 会把
    scanned / n / entries 三个头字段当三条摘要读进表)。锚比对在
    ``_strkeys_negidx.load`` 已管,这里复用其产物;头之后是本机序
    ``array('Q')`` 裸字节,按小端 u64 读出,升序去重由建边车的
    ``build`` 保证。"""
    raw = Path(path).read_bytes()
    if len(raw) < header_len or (len(raw) - header_len) % 8 != 0:
        raise ValueError(f"{Path(path).name}: sidecar 长度不对 {len(raw)}")
    return np.frombuffer(raw, dtype="<u8", offset=header_len)


def _flush(buf: list[bytes], f) -> None:
    if buf:
        f.write(b"".join(buf))
        buf.clear()


def _write_sparse_index(out_dir: Path, name: str, n: int,
                        data_path: Path) -> None:
    """每 400 条一项的稀疏索引 + 末项哨兵(记录号 = n,摘要 0);
    摘要从 data_path 逐条 seek 读,整个索引只开一次文件。"""
    items = bytearray()
    with open(data_path, "rb") as f:
        for i in range(0, n, SPARSE_EVERY):
            f.seek(i * RECORD_SIZE)
            digest = struct.unpack(">Q", f.read(8))[0]
            items += struct.pack(IDX_FMT, digest, i)
    items += struct.pack(IDX_FMT, 0, n)
    (Path(out_dir) / name).write_bytes(bytes(items))


def _iter_record_digests(path: Path):
    """流式产出 10 字节记录文件里的摘要(按落盘序;extra.bin 按 (摘要,
    源号) 升序,keys.bin 按摘要升序)。文件长是 RECORD_SIZE 的整倍数,
    末段短读也是整倍数,记录不会跨块裂开。"""
    with open(path, "rb") as f:
        while chunk := f.read(RECORD_SIZE * 65536):
            for d in np.frombuffer(chunk, dtype=_REC_DTYPE)["d"]:
                yield int(d)


def _count_unique_digests(path: Path) -> int:
    """数升序记录文件里的不同摘要个数(流式,不攒集合)。"""
    n = 0
    prev = -1
    for d in _iter_record_digests(path):
        if d != prev:
            n += 1
            prev = d
    return n


def _make_bloom(n: int, bits_per_key: float):
    from ipdb import _bloom
    return _bloom.Bloom.sized(max(n, 1), bits_per_key, 5)


def merge_sidecars(sidecars: list[Path], names: list[str], out_dir: Path,
                   bits_per_key: float = 10.0,
                   header_lens: list[int] | None = None) -> dict:
    """归并去重(设计稿 §5.2):每源一个升序数组 + 游标,循环取当前最小
    摘要,``np.searchsorted`` 一次切出该源的整个同摘要游程;同摘要取最小
    源号为首源号,其余进例外表。逐条流式写 keys.bin / extra.bin,不攒
    整表;两个布隆都在落盘后按条数定尺、流式重读记录文件逐键 add(布隆
    尺寸要去重后条数;例外摘要不攒集合——例外比例没读数,集合是外推
    内存里最没底的一项,评审 #2249 r1 P2-2)。``header_lens`` 逐源给
    各边车头长(OCR-2280-r3-2:同一列表里键库边车 40 字节头与留档
    边车 16 字节头并存,见 ``load_sidecar``;None = 全 16,旧调用方
    兼容)。返回里带逐源条数/例外数
    与两个布隆的 (bits_per_key, k, nbits),供 build_table 写进 meta
    (布隆文件头只存 k / nbits,bits_per_key 建完复原不了)。"""
    lens = header_lens if header_lens is not None else [16] * len(sidecars)
    # zip 对长度不符静默截断(#2280 r4 P3-1):多出的边车会被整份丢掉
    # 而不报错,表少一个源——宁可炸,不许少算(「宁少算,勿多算」反面)。
    if len(lens) != len(sidecars) or len(names) != len(sidecars):
        raise ValueError(
            f"merge_sidecars length mismatch: sidecars={len(sidecars)} "
            f"header_lens={len(lens)} names={len(names)}")
    arrays = [load_sidecar(p, h) for p, h in zip(sidecars, lens)]
    cursors = [0] * len(arrays)
    # 留档源的下标(H1,#2261,设计稿 D2):同一摘要游程里已有非 retention
    # 源 → retention 只进布隆不写表;整段全是 retention 才写 keys.bin,
    # 源号 = retention 下标(这些是孤儿,现役键库都不含)
    r_idx = (names.index(RETENTION_SOURCE)
             if RETENTION_SOURCE in names else None)
    n_orphan = 0
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    kb_buf: list[bytes] = []
    eb_buf: list[bytes] = []
    extra_by_source = [0] * len(arrays)
    n_keys = 0
    n_extra = 0
    with open(out_dir / "keys.bin", "wb") as kf, \
            open(out_dir / "extra.bin", "wb") as ef:
        while True:
            heads = [(arrays[s][cursors[s]], s)
                     for s in range(len(arrays)) if cursors[s] < len(arrays[s])]
            if not heads:
                break
            digest = min(d for d, _ in heads)
            first = min(s for d, s in heads if d == digest)
            kb_buf.append(struct.pack(RECORD_FMT, digest, first))
            n_keys += 1
            for s, arr in enumerate(arrays):
                c = cursors[s]
                if c >= len(arr) or arr[c] != digest:
                    continue
                end = int(np.searchsorted(arr[c:], digest, side="right")) + c
                if s != first and s != r_idx:
                    # retention 不进例外表:例外是「现役源之间谁漏了」的
                    # 修正,留档不是现役源,写成例外会让读侧把留档命中
                    # 当现役冲突
                    eb_buf.append(struct.pack(RECORD_FMT, digest, s))
                    extra_by_source[s] += 1
                    n_extra += 1
                cursors[s] = end
            if first == r_idx:
                n_orphan += 1
            if len(kb_buf) >= 65536:
                _flush(kb_buf, kf)
            if len(eb_buf) >= 65536:
                _flush(eb_buf, ef)
        _flush(kb_buf, kf)
        _flush(eb_buf, ef)
    kbloom = _make_bloom(n_keys, bits_per_key)
    for d in _iter_record_digests(out_dir / "keys.bin"):
        kbloom.add(d)
    # 例外布隆固定 10.0 位/键:原型任务书 §4.2 的规格本身,不是归并参数
    n_extra_digests = _count_unique_digests(out_dir / "extra.bin")
    ebloom = _make_bloom(max(n_extra_digests, 1), 10.0)
    for d in _iter_record_digests(out_dir / "extra.bin"):
        ebloom.add(d)
    (out_dir / "kbloom.bin").write_bytes(kbloom.to_bytes())
    (out_dir / "ebloom.bin").write_bytes(ebloom.to_bytes())
    _write_sparse_index(out_dir, "sparse.idx", n_keys,
                        out_dir / "keys.bin")
    _write_sparse_index(out_dir, "eidx", n_extra,
                        out_dir / "extra.bin")
    return {"n_keys": n_keys, "n_extra": n_extra,
            "n_extra_digests": n_extra_digests,
            "n_orphan": n_orphan,
            "n_by_source": [int(a.size) for a in arrays],
            "extra_by_source": extra_by_source,
            "kbloom": {"bits_per_key": bits_per_key,
                       "k": kbloom.k, "nbits": kbloom.nbits},
            "ebloom": {"bits_per_key": 10.0,
                       "k": ebloom.k, "nbits": ebloom.nbits}}


def content_digest(table_dir: Path) -> str:
    """沿用 T10 口径:各数据文件各算 sha256,按文件名排序拼
    ``"<文件名>:<hex>\\n"`` 再 sha256;meta.json 不算(建表秒数等运行
    参数不进摘要,同输入重建摘要相等)。"""
    table_dir = Path(table_dir)
    h = hashlib.sha256()
    for name in sorted(_DATA_FILES):
        # 分块读(1 MB),不整文件进内存——外推 1.11 亿键时 keys.bin
        # 约 1 GB;分块喂 sha256 输出不变(评审 #2249 r1 P2-2)
        fh = hashlib.sha256()
        with open(table_dir / name, "rb") as f:
            while chunk := f.read(1 << 20):
                fh.update(chunk)
        h.update(f"{name}:{fh.hexdigest()}\n".encode("utf-8"))
    return h.hexdigest()


def _peak_rss_mb() -> float:
    import resource
    return resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024


def _fsync_dir(p: Path) -> None:
    fd = os.open(str(p), os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _write_fsync(path: Path, data: bytes) -> None:
    with open(path, "wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())


def _key_types_for(names: list[str]) -> dict[str, list[str]]:
    """每源声明的键型(取 Registry 源对象的 ``key_types``;任务书 §4.2)。
    键表源名 = 数据文件名,与注册表源名不同名,按 ``source.filename``
    对回;取不到(未启用 / 未加载 / 异常)记 ``[]``——键型过滤在读侧
    (T25),缺声明 = 不过滤 = 宁多问,不静默裁源(宁少算)。"""
    out = {n: [] for n in names}
    try:
        from ipdb import _registry
        for s in _registry.enabled_sources():
            fn = getattr(s, "filename", None)
            if fn in out:
                kt = getattr(s, "key_types", ()) or ()
                out[fn] = list(kt)
    except Exception:
        logger.debug("keytable: key_types lookup failed; meta records []",
                     exc_info=True)
    return out


def _pid_dead(pid: int) -> bool:
    """os.kill(pid, 0) 只探活不投递信号(_lmdb.cleanup_stale,#2001):
    ProcessLookupError = 死;PermissionError = 活(属主不同,宁少删)。"""
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return True
    except PermissionError:
        return False
    return False


def cleanup_stale(base: Path) -> None:
    """只删本模块命名认得出的残留(逐个删;segtable.build_family 同口径):
    ``keytable.keys.<数字>`` 纪元目录里不是 ptr 现役的删——ptr 文件
    **不存在**(从未建表 / 抹盘后首启)才当「无现役」全删;文件在但
    瞬时读不出(_read_ptr_from_disk 把 EIO / EMFILE / 内容坏吞成 None,
    OCR-2280-1 / #2280 评审 r2 P2-1)时现役表还在,一支不删、只清暂存
    残留,WARNING 留证据(同 _lmdb.cleanup_stale「无 ptr 不动纪元
    目录」先例的细分)。``keytable.keys.<数字>.new.<pid>`` 暂存目录与
    ``keytable.keys.ptr.new.<pid>`` 暂存文件先探活(_pid_dead),活 pid
    属在途 builder,不删。"""
    from ipdb._sources import _lmdb
    base = Path(base)
    cur = _lmdb.read_ptr(base)
    if cur is not None:
        keep = f"{base.name}.{cur}"
    elif _lmdb.ptr_path(base).exists():
        # ptr 文件在、读不出:现役纪元不明,宁少删(评审 r2 P2-1)
        keep = "*"
        logger.warning("cleanup_stale %s: ptr file present but unreadable; "
                       "epoch dirs left untouched", base.name)
    else:
        keep = None
    if not base.parent.exists():
        return
    ptr_file_re = re.compile(re.escape(str(base.name) + ".ptr")
                             + r"\.new\.(\d+)")
    for child in base.parent.iterdir():
        if _EPOCH_DIR_RE.match(child.name) and child.is_dir():
            if child.name == keep or keep == "*":
                continue
            shutil.rmtree(child, ignore_errors=True)
            continue
        m = _STAGED_DIR_RE.match(child.name)
        if m and child.is_dir():
            pid = int(m.group(1))
            if _pid_dead(pid):
                shutil.rmtree(child, ignore_errors=True)
                logger.info("cleanup_stale %s: removed stale staging dir %s "
                            "(pid %d dead)", base.name, child.name, pid)
            continue
        m = ptr_file_re.fullmatch(child.name)
        if m and child.is_file():
            pid = int(m.group(1))
            if _pid_dead(pid):
                child.unlink(missing_ok=True)
                logger.info("cleanup_stale %s: removed stale staged ptr file "
                            "%s (pid %d dead)", base.name, child.name, pid)
            continue


def build_table(data_dir: Path, out_root: Path, *,
                bits_per_key: float = 10.0,
                _fsync=None) -> dict:
    """建一张键表并提交(仿源库两段提交:数据 fsync → meta → ptr 最后)。
    返回 meta dict(同时写进 ``meta.json``,多带 sources / build_seconds /
    peak_rss_mb 运行读数)。

    ``_fsync`` 只给测试用(#557 私名 patch 基线口径):换掉目录 fsync 实现
    (缺省生产 ``_fsync_dir``),两段提交测试用它注入失败。"""
    if sys.byteorder != "little":
        # 边车是本机序 array('Q'),不做字节序转换(原型同款断言)
        raise RuntimeError("keytable: 只在小端机上跑")
    from ipdb import _strkeys
    from ipdb._sources import _lmdb
    t0 = time.monotonic()
    data_dir = Path(data_dir)
    out_root = Path(out_root)
    base = table_base(out_root)
    cleanup_stale(base)
    sources = collect_key_sources(data_dir)
    if not sources:
        raise RuntimeError(f"{data_dir}: 没有键库(*.strkeys.lmdb)")
    names = [s.name for s in sources]
    if RETENTION_SOURCE in names:
        raise RuntimeError(f"keytable: 键库源名 {RETENTION_SOURCE!r} "
                           "与留档虚拟源撞车,请重命名该键库")
    epoch = _lmdb.next_epoch(base)
    # 整个建表期用暂存名(P1-1,#2280 评审:正式名目录在 ptr 换指前会被
    # 对手进程的 cleanup_stale 当「非现役纪元」删掉,几分钟的建表期全暴
    # 露在这个窗口里;暂存名先例 _segtable/.cmp 探活同款)。next_epoch
    # 取名字首段数字、暂存目录也算进 max(#2280 评审 r2 P3-2 订正:实
    # 跑留 2.new.<pid> 后建出纪元 3)——跳号无害,还保证
    # mkdir(exist_ok=False) 不撞名。
    target = base.parent / f"{base.name}.{epoch}.new.{os.getpid()}"
    target.mkdir(parents=True, exist_ok=False)
    committed = False
    try:
        sidecar_dir = out_root / "keytable-sidecars"
        sidecars, epochs, sidecar_seconds = ensure_sidecars(sources,
                                                            sidecar_dir)
        # 留档边车一路(H1,#2261,设计稿 D1/D2):root 缺 / .ptr 缺 /
        # data.mdb 不可读时回 (None, None, 0.0),表照建(covered=false);
        # 不接进 ensure_sidecars 是因为 meta.retention 要单记留档自己的
        # 秒数,而 ensure_sidecars 的三返回值契约(T15 已冻)装不下它
        ret_path, ret_epoch, ret_seconds = ensure_retention_sidecar(
            data_dir / "hash-retention", sidecar_dir)
        ret_info = {"covered": ret_path is not None, "epoch": ret_epoch,
                    "n_orphan": 0,
                    "sidecar_seconds": round(ret_seconds, 3)}
        if ret_path is not None:
            names.append(RETENTION_SOURCE)
            sidecars.append(ret_path)
            epochs.append(ret_epoch)
            sidecar_seconds += ret_seconds
        t_merge = time.monotonic()
        # 头长逐源随边车种类(OCR-2280-r3-2 / review-2284-r1):键库边车
        # 随 _strkeys_negidx(_HEADER_LEN2,#2284 起 40),留档边车恒 16
        header_lens = ([_negidx_header_len()] * len(sources)
                       + ([16] if ret_path is not None else []))
        stats = merge_sidecars(sidecars, names, target, bits_per_key,
                               header_lens=header_lens)
        build_seconds = time.monotonic() - t_merge
        # n_orphan 在 meta 落盘前写(#2280 评审 P2-1 / OCR-2280-1):晚赋值
        # 会让盘上 meta.json 恒 0、返回值与盘上不同源。
        ret_info["n_orphan"] = stats["n_orphan"]
        digest = content_digest(target)
        # 两段提交 F2 同款:写 .ptr 前对数据文件逐一 fsync
        for name in _DATA_FILES:
            with open(target / name, "rb") as f:
                os.fsync(f.fileno())
        meta = {
            "format": KEYS_FORMAT,
            "names": names,
            "epochs": epochs,
            "KEYS_FORMAT_REV": _strkeys.KEYS_FORMAT_REV,
            "key_types": _key_types_for(names),
            "n_keys": stats["n_keys"],
            "n_extra": stats["n_extra"],
            "n_extra_digests": stats["n_extra_digests"],
            "n_by_source": dict(zip(names, stats["n_by_source"])),
            "extra_by_source": dict(zip(names, stats["extra_by_source"])),
            "bloom": stats["kbloom"],
            "ebloom": stats["ebloom"],
            "sparse_every": SPARSE_EVERY,
            "byte_order": sys.byteorder,
            "sidecar_bytes": sum(p.stat().st_size for p in sidecars),
            "sidecar_seconds": round(sidecar_seconds, 3),
            "build_seconds": round(build_seconds, 3),
            "retention": ret_info,
            "content_digest": digest,
        }
        _write_fsync(target / "meta.json",
                     (json.dumps(meta, ensure_ascii=False, indent=2)
                      + "\n").encode("utf-8"))
        (_fsync or _fsync_dir)(target)
        # 暂存名 → 正式名再写 ptr(P1-1,#2280 评审):ptr 换指时目录
        # 已在正式名下;对手 cleanup_stale 落在 fsync 目录与写 ptr 之间
        # 时目录还在暂存名下,探活放过(见 cleanup_stale)。
        target.rename(_lmdb.env_dir(base, epoch))
        _lmdb._write_staged(_lmdb.ptr_path(base), str(epoch))
        committed = True
        # 提交完成,裁掉旧纪元目录(仿 segtable.build_family 提交尾清理;
        # 容错,不因清旧目录失败毁掉已提交的表)
        cleanup_stale(base)
        total = time.monotonic() - t0
        out = dict(meta)
        out.update({"sources": len(sources), "build_seconds_total": total,
                    "peak_rss_mb": _peak_rss_mb(), "epoch": epoch})
        return out
    except BaseException:
        # ptr 从未指向新纪元,删它安全(segtable.build_family P1-1 同款:
        # 只对提交之前生效;rename 之后出错 target 已不在暂存名,残留的
        # 正式名目录交给下一轮 cleanup_stale 裁)
        if not committed:
            shutil.rmtree(target, ignore_errors=True)
        raise


def needs_rebuild(root: Path | None = None) -> bool:
    """ptr 缺、或现役 meta 的 format / KEYS_FORMAT_REV 与现码不符 →
    True(写法规则一变旧表自动作废;meta 读不出也当要重建,宁重建不
    用旧表,§5.3 纪元与 ptr 口径)。"""
    from ipdb._sources import _lmdb
    base = table_base(root)
    epoch = _lmdb.read_ptr(base)
    if epoch is None:
        return True
    try:
        meta = json.loads(
            (_lmdb.env_dir(base, epoch) / "meta.json").read_text())
    except (OSError, ValueError):
        return True
    if not isinstance(meta, dict):
        return True
    # 版本谓词与读侧 KeyTable.__init__ 共用(P1-1,review-T25-r1),防漂移
    return not _meta_version_ok(meta)


def _meta_version_ok(meta: dict) -> bool:
    """表版本谓词(review-T25-r1 P1-1):meta 的 format 与
    KEYS_FORMAT_REV 同现码相符才算现役;``needs_rebuild``(写侧作废)
    与 ``KeyTable.__init__``(读侧拒装)共用。KEYS_FORMAT_REV 与
    ``_strkeys`` 的规范化规则配对,升版即摘要口径变,旧表必须拒装
    (新口径摘要全不在旧布隆 → 会误判「可跳」,静默丢证据)。"""
    from ipdb import _strkeys
    return (meta.get("format") == KEYS_FORMAT
            and meta.get("KEYS_FORMAT_REV") == _strkeys.KEYS_FORMAT_REV)


# ---------------------------------------------------------------------------
# 读侧(T25,#2221;设计稿 §4.2 第 ② ③ 点 / §5.3 / §9,R11 裁决甲):
# 键表 = 未命中过滤器 + 该问谁。KeyTable 整体移植自
# scripts/proto_keytable.py(T15,格式与原型逐字节相同);视图缓存 /
# 对账 / 降级记账仿 _segtable.py 的守卫三件,照抄不抽公共函数(任务书
# §8 R2:并行期 _segtable.py 是热点冲突,等键表三票合入后另开重构票)。


class KeyTable:
    """键表只读句柄(设计稿 §4.2 读顺序):键布隆说否 → 回 (),0 页;
    说是 → sparse.idx 定页 → keys.bin 取首源号;例外小布隆说有
    → eidx 定页 → extra.bin 逐页取其余来源号。布隆与稀疏索引在打开时
    常驻(mmap + 小数组),keys.bin / extra.bin 按 pages_read() 的逻辑页计读数。
    移植自 scripts/proto_keytable.py(T15),含 OCR-2256-1 的回探修复。"""

    def __init__(self, table_dir: Path, family=None):
        from ipdb import _bloom
        table_dir = Path(table_dir)
        # family 参数是任务书契约(一张表装全部键源,不分族);不存属性
        self.meta = json.loads((table_dir / "meta.json").read_text())
        if not _meta_version_ok(self.meta):
            # P1-1(review-T25-r1):升版后旧表照装会静默丢证据,宁拒装
            # 走降级(调用方全源直问),与 needs_rebuild 同一谓词。
            from ipdb import _strkeys
            raise ValueError(
                "keytable: meta version mismatch (format="
                f"{self.meta.get('format')!r}, KEYS_FORMAT_REV="
                f"{self.meta.get('KEYS_FORMAT_REV')!r}; expected "
                f"{KEYS_FORMAT}/{_strkeys.KEYS_FORMAT_REV})")
        self.n_keys = int(self.meta["n_keys"])
        self.n_extra = int(self.meta["n_extra"])
        self.names: list[str] = self.meta["names"]
        # 每源键型(T23 记的;缺 → 空):键型过滤在读侧按它做,布隆只多报
        self.key_types: dict[str, tuple[str, ...]] = {
            k: tuple(v)
            for k, v in (self.meta.get("key_types") or {}).items()}
        self._pages = 0
        self._files: dict[str, object] = {}
        self._maps: dict[str, object] = {}
        try:
            for name in _DATA_FILES:
                p = table_dir / name
                f = open(p, "rb")
                self._files[name] = f
                self._maps[name] = None if f.seek(0, 2) == 0 else mmap.mmap(
                    f.fileno(), 0, prot=mmap.PROT_READ)
            self.kbloom = _bloom.Bloom.from_bytes(
                self._maps["kbloom.bin"].read(
                    self._files["kbloom.bin"].seek(0, 2)))
            self.ebloom = _bloom.Bloom.from_bytes(
                self._maps["ebloom.bin"].read(
                    self._files["ebloom.bin"].seek(0, 2)))
            self._sparse_d, self._sparse_r = self._read_index(
                "sparse.idx", self.n_keys)
            self._eidx_d, self._eidx_r = self._read_index("eidx",
                                                          self.n_extra)
        except BaseException:
            self.close()             # P3-6:半开句柄不靠引用计数回收
            raise

    @property
    def retention_covered(self) -> bool:
        """留档摘要是否参与本表(H1 的 meta.retention.covered 只读法;
        跳留档逻辑 = retention_skip,H3;头锚失效窗口归 H5,按裁决
        2026-12-31-1502 第 3 条宽松口径,读侧不在此核)。"""
        ret = self.meta.get("retention") or {}
        return bool(ret.get("covered"))

    def _read_index(self, name: str, n: int) -> tuple[np.ndarray, np.ndarray]:
        """稀疏索引 → (摘要数组, 记录号数组):打开时一次性转原生序
        numpy 数组挂实例,每查用 ``np.searchsorted``(OCR-2256-3:不每查
        重建 Python list);哨兵 (0, n) 只做边界校验,不进数组。"""
        mm = self._maps[name]
        if mm is None or not len(mm):
            raise ValueError(f"{name}: 空索引")
        items = np.frombuffer(mm, dtype=_IDX_DTYPE)
        if (int(items[-1]["d"]), int(items[-1]["r"])) != (0, n):
            raise ValueError(f"{name}: 末项不是哨兵 (0, {n})")
        return (items["d"].astype(np.uint64)[:-1],
                items["r"].astype(np.int64)[:-1])

    @staticmethod
    def digest(key: str) -> int:
        """规范键 → 摘要 u64:sha256 前 8 字节大端,key 须已是规范键
        (``_keys.recognize`` 的 ``key_info.value``),与建表同口径;
        实现共同引用 ``_strkeys._digest``(同 _strkeys_negidx.build)。"""
        from ipdb import _strkeys
        return int.from_bytes(_strkeys._digest(key)[:8], "big")

    def pages_read(self) -> int:
        """稀疏索引页读数(逻辑页,每页 ≤400 条),不是物理 4 KiB 页。"""
        return self._pages

    def _locate(self, idx_d: np.ndarray, name: str, idx_r: np.ndarray,
                digest: int) -> int | None:
        """定位游程起始页:先取「最后一个摘要 <= digest」的索引项
        (side="right" - 1);若该页首摘要 == digest,游程可能从前一页
        中段开始(索引项记的是页首记录摘要),回探上一页末条记录,
        是同一摘要再退一页,直到不是或退到首页(OCR-2256-1:不回探
        会落到跨页游程的尾页,头部页漏读少返回源号)。回探单条记录
        从 mmap 读,不计入 pages_read。"""
        j = int(np.searchsorted(idx_d, digest, side="right")) - 1
        while j > 0 and int(idx_d[j]) == digest:
            rec = int(idx_r[j])          # 上一页末条 = 记录 idx_r[j] - 1
            d_prev = int(np.frombuffer(
                self._maps[name], dtype=_REC_DTYPE, count=1,
                offset=(rec - 1) * RECORD_SIZE)["d"][0])
            if d_prev != digest:
                break
            j -= 1
        return j if j >= 0 else None

    def _read_page(self, name: str, idx_r: np.ndarray, n: int,
                   j: int):
        """第 j 页的记录数组(记录号 [idx_r[j], idx_r[j+1]) 末页到 n);
        返回 (起始记录号, 数组),空页回 (start, None)。"""
        start = int(idx_r[j])
        end = int(idx_r[j + 1]) if j + 1 < len(idx_r) else n
        if start >= end:
            return start, None
        mm = self._maps[name]
        length = (end - start) * RECORD_SIZE
        self._pages += (length + PAGE_SIZE - 1) // PAGE_SIZE
        arr = np.frombuffer(mm, dtype=_REC_DTYPE, count=end - start,
                            offset=start * RECORD_SIZE)
        return start, arr

    def sources(self, digest: int) -> tuple[int, ...]:
        """摘要 → 升序去重源号元组;未收录回 ()(布隆假阳性回 ())。"""
        if digest not in self.kbloom:
            return ()
        j = self._locate(self._sparse_d, "keys.bin", self._sparse_r, digest)
        first: int | None = None
        while j is not None and j < len(self._sparse_d):
            _, arr = self._read_page("keys.bin", self._sparse_r,
                                     self.n_keys, j)
            j += 1                       # OCR-2256-1:游程没到底显式向后翻
            if arr is None or not len(arr):
                continue
            if int(arr["d"][-1]) < digest:
                continue                 # 游程还在后面的页
            hit = int(np.searchsorted(arr["d"], digest))
            if hit >= len(arr) or int(arr["d"][hit]) != digest:
                return ()                # 布隆假阳性或游程已被越过
            first = int(arr["s"][hit])
            break                        # keys.bin 每摘要恰一条
        if first is None:
            return ()
        out = [first]
        if self.n_extra and digest in self.ebloom:
            je = self._locate(self._eidx_d, "extra.bin", self._eidx_r, digest)
            while je is not None and je < len(self._eidx_d):
                start_e, arr_e = self._read_page("extra.bin", self._eidx_r,
                                                 self.n_extra, je)
                je += 1
                if arr_e is None or not len(arr_e):
                    break
                if int(arr_e["d"][-1]) < digest:
                    continue             # 游程还在后面的页
                h = int(np.searchsorted(arr_e["d"], digest))
                while h < len(arr_e) and int(arr_e["d"][h]) == digest:
                    out.append(int(arr_e["s"][h]))
                    h += 1
                if h < len(arr_e) or start_e + len(arr_e) >= self.n_extra:
                    break                # 页内出现非 digest 记录,或到末页
                # 页以 digest 结尾且后面还有记录 → 游程跨页,继续翻
        return tuple(sorted(set(out)))

    def close(self) -> None:
        for mm in self._maps.values():
            if mm is not None:
                mm.close()
        for f in self._files.values():
            f.close()


def _resolve_root(root: Path | None) -> Path:
    """表根:显式参数 > ``IP_RADAR_KEYTABLE_DIR`` > 缺省数据目录
    (两把环境变量都在 load 期读,任务书 §4.2;与
    ``_strkeys_negidx.DIR_VAR`` 同精神)。"""
    if root is not None:
        return Path(root)
    env = os.environ.get(DIR_VAR)
    if env:
        return Path(env)
    from ipdb import _paths
    return _paths.data_dir()


def load(root: Path | None = None) -> KeyTable | None:
    """装一张现役键表:开关关 / ptr 缺 → None;坏文件按异常往外抛
    (OSError / ValueError / KeyError / TypeError / IndexError),调用方
    (get_view / skip_sources)按表降级。环境变量 ``IP_RADAR_KEYTABLE_DIR``
    把表指到别处(冒烟 / 门用),不动源库。"""
    if not keytable_enabled():
        return None
    from ipdb._sources import _lmdb
    base = table_base(_resolve_root(root))
    epoch = _lmdb.read_ptr(base)
    if epoch is None:
        return None
    return KeyTable(_lmdb.env_dir(base, epoch))


# 视图缓存(仿 _segtable._views 同一理由):键 = 表根字符串(测试用 tmp
# 根互不串)。旧视图不 close() ——并发读会炸;旧纪元目录已被 build_table
# 提交尾清掉,Linux 上删文件不影响已开 mmap(inode 活到最后一关),留几
# 个旧 mmap 的代价可忽略。
_view_lock = threading.Lock()
_views: dict[str, tuple] = {}


# 新鲜度守卫(仿段表裁决 1a/1b/1c;一张表,元素 = 源名 = 数据文件名):
# 源重建后到键表跟上之前(去抖 + 建表时长),新纪元的键不在旧表布隆里,
# 按键表说「没有」跳过该源会丢证据(R11 简报 §5 末条)——过期源必须
# 永远直问。查询路径只做集合成员判断,零 IO;读不出 / 落后一律留在
# 集里(宁少算)。
_stale_lock = threading.Lock()
_stale: set[str] = set()

# 降级记账(仿段表裁决 2):load / 读失败退回全源直问,warning 每进程
# 一次、恢复 info 一次;只读计数供 T24 的 status() 读(本票不进 /api)。
_degrade_lock = threading.Lock()
_degraded = False
_degrade_count = 0


def mark_source_stale(name: str) -> None:
    """源重建终态入集(T26 接终态钩子用;现在先交出读面)。

    ``name`` 是**数据文件名** ``source.filename``(= meta.names 元素,
    与过期集 / ``skip_sources`` 返回集合同口径)——不是
    ``source.name`` / ``task["source"]``;钩子接线先按源名找到源再取
    ``.filename``(review-T25-r1 P2-2;段表同名钩子收 source.name,
    勿照抄,否则过期集永远对不上、静默丢证据)。"""
    with _stale_lock:
        _stale.add(name)


def reconcile_view(view: KeyTable) -> None:
    """视图换新(含进程首取)后对账(仿段表裁决 1b/1c):表内名字逐一
    比表侧纪元(meta["epochs"])与源键库当前纪元(read_ptr),追平的出集、
    落后 / 读不出 / 源找不到的进集(宁少算)。meta["epochs"] 不是列表或
    长度与 view.names 不齐 → ValueError(get_view 先对账后发布,坏 meta
    不入缓存)。逐源兜异常,读不出的入集。只在换视图时跑一次,查询
    热路径零 IO。"""
    from ipdb import _registry, _strkeys
    from ipdb._sources import _lmdb

    # 文件名 → 源 映射一次建好(P3-5:逐表名线性扫全源在千源下是
    # 百万次比较;不在查询热路径,但换视图对账没必要付)
    src_by_file = {getattr(s, "filename", None): s
                   for s in _registry.default.sources()}
    epochs = view.meta.get("epochs")
    if not isinstance(epochs, list) or len(epochs) != len(view.names):
        raise ValueError(
            f"keytable: meta['epochs'] shape mismatch "
            f"({type(epochs).__name__}, "
            f"len={len(epochs) if hasattr(epochs, '__len__') else '?'} "
            f"vs {len(view.names)})")
    with _stale_lock:
        for name, label in zip(view.names, epochs):
            try:
                src = src_by_file.get(name)
                cur = (_lmdb.read_ptr(_strkeys.keys_base(src))
                       if src is not None else None)
                if cur is not None and str(cur) == str(label):
                    _stale.discard(name)
                else:
                    _stale.add(name)
            except Exception:
                _stale.add(name)         # 读不出 = 落后,宁少算


def reconcile_all_sources() -> None:
    """全源对账一次(批池 worker 用,T28 接线):worker spawn 不跑
    UpdateManager、终态钩子不触发——换数据后由批池在指纹变化分支调
    这里,重建过的源留在集里直问。开关关 / 无表跳过(无表本就全源
    直问);异常只日志,不拖累调用方。"""
    try:
        view = get_view()
        if view is not None:
            reconcile_view(view)
    except Exception:
        logger.exception("keytable: worker-side reconcile failed")


def get_view(root: Path | None = None) -> KeyTable | None:
    """进程内缓存视图:开关关 / 无表 → None;ptr 换纪元后首次访问换新。

    同一纪元反复取不重复 mmap;先对账后发布(仿段表,review-2192-r1 ③):
    对账抛错时视图不入缓存,每次查询重新 load + 对账,不会停在坏视图上。
    """
    if not keytable_enabled():
        return None
    from ipdb._sources import _lmdb
    root = _resolve_root(root)
    epoch = _lmdb.read_ptr(table_base(root))
    if epoch is None:
        return None
    with _view_lock:
        hit = _views.get(str(root))
        if hit is not None and hit[0] == epoch:
            return hit[1]
    view = load(root)
    if view is None:
        return None
    reconcile_view(view)
    with _view_lock:
        _views[str(root)] = (epoch, view)
    _note_recovered()
    return view


def _note_degrade(err: Exception) -> None:
    """降级记账:warning 每进程一次,计数供运营轮 / T24 status() 读。"""
    global _degraded, _degrade_count
    with _degrade_lock:
        _degrade_count += 1
        first = not _degraded
        _degraded = True
    if first:
        # 栈只随首条 warning 打一次(P2-1,review-T25-r1;照抄源
        # _segtable 对 members() 抛错的「留 bug 证据」口径;不每次
        # exception,坏表缓存命中会刷日志)
        logger.warning("keytable: load/read failed (%s: %s); falls back "
                       "to direct key queries", type(err).__name__, err,
                       exc_info=err)


def _note_recovered() -> None:
    """恢复记账:info 一次(只在真正载入新视图的 get_view 里清降级;
    缓存命中不算恢复,与段表同口径)。"""
    global _degraded
    with _degrade_lock:
        if not _degraded:
            return
        _degraded = False
    logger.info("keytable: view recovered; key-skip path resumed")


def skip_sources(key_info) -> frozenset[str] | None:
    """唯一读面(T27 接线用):key_info = ``_keys.recognize`` 的 Key
    (只用 ``.value`` 规范键)。回可跳过的源名集合(= 数据文件名,
    ``source.filename``),None = 不跳任何源(开关关 / 无表 / 降级 /
    key_info 为 None)。

    顺序(R11 甲的收窄版):布隆说「不在」→ 表里有且没过期的源全部
    可跳(表里没有的源不在返回集合里,调用方自然直问);布隆说「在」
    → 表里的源 − 命中源 − 过期源,命中源照旧各走一次 read_rows
    (sources() 不替代它)。布隆只多报:多报 = 多探一页,不漏问。
    未命中路径不碰 keys.bin / extra.bin(布隆常驻;get_view 每查一读
    纪元 ptr,是缓存命中检查,不是数据文件 IO)。
    """
    if not keytable_enabled():
        return None
    if key_info is None:
        return None
    try:
        view = get_view()
        if view is None:
            return None
        names = view.names
        digest = view.digest(key_info.value)
        with _stale_lock:            # P3-4:读 _stale 与段表同款持锁
            stale = frozenset(_stale)
        if digest not in view.kbloom:
            # 未命中:表里有、且没过期的源全部可跳
            return frozenset(n for n in names if n not in stale)
        hits = set(view.sources(digest))
        return frozenset(names[i] for i in range(len(names))
                         if i not in hits and names[i] not in stale)
    except Exception as err:
        _note_degrade(err)
        return None


def retention_skip(key_info) -> bool:
    """哈希键的留档跳过判法(scale-1000 H3,#2221):开关开、表带留档
    摘要(``retention_covered``)且布隆说该键的摘要不在表里 → 按所有者
    裁决 3(宽松,rulings-2026-12-31-1502 第 3 条)视为留档也没有:
    建表后新归档的哈希视为已覆盖,窗口持续到下一次键表重建;所有者
    裁决 3 把上限定为去抖上限,由 H5 落实(实界含掉键那次重建自己的
    归档轮与阀门等待,H5 定参按实界)。依据:留档边车是建表时按留档库自己的头锚扫统计
    表得来的,归档行都来自现役证据索引的某个纪元(设计稿
    hashret-keytable D3;裁决 2026-12-31-1502 第 2 条「先证明新路径 =
    旧路径」、2027-01-01-0150 Q1「命中照旧走原键库」),查询可整段跳过
    ``_hashretention.lookup_all``。布隆只多报:说「有」→ False,今天
    路径原样(裁决 Q1)。开关关 / 无表 / 表没带留档 / key_info 为 None /
    键型非 "hash" / 表读坏(降级记账与 skip_sources 同款)→ False,
    今天路径。"""
    if not keytable_enabled() or key_info is None:
        return False
    if key_info.type != "hash":
        return False
    try:
        view = get_view()
        if view is None or not view.retention_covered:
            return False
        return view.digest(key_info.value) not in view.kbloom
    except Exception as err:
        _note_degrade(err)
        return False


# ---------------------------------------------------------------------------
# 只读读数(T24):开关、ptr 纪元、meta 计数、降级计数与过期源数;供运营
# 轮与 CLI `status` 子命令读,不进 /api/db-status。不新建任何状态,目录缺 /
# ptr 缺 / meta 坏 → 对应键 None,不记 warning(同 _segtable.ptrs 精神)。
# ---------------------------------------------------------------------------

def status(root: Path | None = None) -> dict:
    """键表只读读数:``{"enabled", "epoch", "n_keys", "n_extra",
    "build_seconds", "content_digest", "retention_covered", "degraded",
    "degrade_count", "stale_sources", "format_rev"}``;表缺 / meta 坏时
    对应键为 None。根经 _resolve_root 解析(P2-2,review-T24-r1),与
    load / get_view 同口径,不绕开 IP_RADAR_KEYTABLE_DIR。"""
    from ipdb._sources import _lmdb

    with _stale_lock:
        stale_n = len(_stale)
    with _degrade_lock:   # P3-2:与 _note_degrade 的先计数后置位配对,防撕裂读
        degraded, degrade_count = _degraded, _degrade_count
    out = {"enabled": keytable_enabled(), "epoch": None, "n_keys": None,
           "n_extra": None, "build_seconds": None, "content_digest": None,
           "retention_covered": None, "degraded": bool(degraded),
           "degrade_count": degrade_count, "stale_sources": stale_n,
           "format_rev": None}
    base = table_base(_resolve_root(root))
    epoch = _lmdb.read_ptr(base)
    if epoch is None:
        return out
    out["epoch"] = epoch
    try:
        meta = json.loads(
            (_lmdb.env_dir(base, epoch) / "meta.json").read_text("utf-8"))
    except (OSError, ValueError):   # 目录缺 / JSON 坏:宁缺不炸
        return out
    if not isinstance(meta, dict):  # P3-1:合法 JSON 但非对象(如 "[]")同样宁缺
        return out
    out["n_keys"] = meta.get("n_keys")
    out["n_extra"] = meta.get("n_extra")
    out["build_seconds"] = meta.get("build_seconds")
    out["content_digest"] = meta.get("content_digest")
    out["retention_covered"] = bool((meta.get("retention") or {}).get("covered"))
    out["format_rev"] = meta.get("KEYS_FORMAT_REV")
    return out


def _status_word(v) -> str:
    """读数行里的一个值:None → ``none``,bool → true/false,其余原样。"""
    if v is None:
        return "none"
    if isinstance(v, bool):
        return "true" if v else "false"
    return str(v)


def status_line(root: Path | None = None, *, seg_root: Path | None = None) -> str:
    """一行读数:键表段 + 段表段(`_segtable.status` 只读拼进同一行)。
    root 与 :func:`status` 同口径(经 _resolve_root);seg_root 只给段表段
    (P2-1,review-T24-r1:段表永远住在数据目录,没有自己的 DIR 变量,
    缺省走数据目录,不再把键表根转手给段表)。"""
    s = status(root)
    line = (f"keytable: status enabled={_status_word(s['enabled'])}"
            f" epoch={_status_word(s['epoch'])}"
            f" n_keys={_status_word(s['n_keys'])}"
            f" n_extra={_status_word(s['n_extra'])}"
            f" covered={_status_word(s['retention_covered'])}"
            f" degraded={_status_word(s['degraded'])}"
            f" degrade_count={_status_word(s['degrade_count'])}"
            f" stale={_status_word(s['stale_sources'])}")
    seg = _segtable.status(seg_root)
    epochs = seg["epochs"]
    line += (f" segtable: enabled={_status_word(seg['enabled'])}"
             f" v4={_status_word(epochs.get('v4'))}"
             f" v6={_status_word(epochs.get('v6'))}"
             f" degraded={','.join(seg['degraded']) or 'none'}"
             f" stale={_status_word(seg['stale'])}")
    return line


# --- 调度半边(终态钩子 → 去抖计时 → 等内存阀门 → 子进程建表 → 换视图)
# ---
# 链路纪律与 _segtable 模块注释「终态触发重建」整段同款(评审 F1–F8 定下
# 的链,设计稿 §5.4 / §7;差异:一张表不是两族;过期处理是「该源直问」
# (T25 的 _stale 直问),不需要补丁布隆;换视图 = get_view())。独立计时
# 线程不并进段表(任务书 §8 R1:并行期不碰 _segtable.py 热点文件;两把
# try_acquire 抢同一只内存阀门天然串行)。

# 调度节拍(与段表同一组常量,不另设开关;任务书 §6):
TUNING = {"debounce_s": _segtable._REBUILD_DEBOUNCE_S,
          "max_wait_s": _segtable._REBUILD_MAX_WAIT_S,
          "poll_s": _segtable._POLL_S}

# 待刷新登记(钩子写、计时线程读;单进程内并发由 _pending_lock 保护):
# 登记名集合(源名或 __retry__)+ 本窗首个待刷新的 monotonic 时刻 +
# 当前去抖截止时刻。计时全在内存:进程重启丢,重启前完成、未建进表的
# 源要等下一次终态重新计时——段表接受,键表同理;键表另有 needs_rebuild
# (ptr 缺 / 格式不符)→ 启动即排一次(startup._ensure_keytable)。
_pending_lock = threading.Lock()
_pending: set[str] = set()
_pending_since: float | None = None
_debounce_deadline: float = 0.0
_timer_wake = threading.Event()
_timer_stop = threading.Event()
_timer_thread: threading.Thread | None = None


def request_build(reason: str) -> None:
    """公开排建入口(任务书 §8 R2 推荐):登记一个待建名 + 起/顺延去抖
    计时,不 mark_source_stale(启动排建用 "__startup__" 这种假名,不拿
    假任务字典骗钩子)。终态钩子内部也调它,传源名。"""
    now = time.monotonic()
    global _pending_since, _debounce_deadline
    with _pending_lock:
        if _pending_since is None:
            _pending_since = now
        _debounce_deadline = now + TUNING["debounce_s"]
        _pending.add(reason)
        _ensure_timer_locked()
    _timer_wake.set()


def on_task_terminal(task: dict) -> None:
    """终态钩子(吃 Task.to_dict() 快照,形状同 _segtable.on_task_terminal):
    源任务 done 只 mark_source_stale + 登记进待刷新集合 + 起/顺延去抖计时
    (评审 F1:钩子不取阀门、不起子进程;阀门在计时线程到点建表时等)。
    failed / cancelled / queued 不登记;ops 轮任务(段表 F8 同款守卫)与
    无名任务不登记;开关关时整个不做事(钩子根本不注册,这里再判一道防
    直调)。任何有键库的源 done 都登记——新源也要进表(collect_key_sources
    每次全量扫),has_keys 判定不在钩子里做(钩子拿不到源对象,任务书
    §8 R3:宁多建不漏建)。异常不出钩子(终态钩子契约:单钩异常被 _settle
    隔离)。"""
    try:
        if not keytable_enabled():
            return
        source = task.get("source")
        if task.get("state") != "done" or not source:
            return
        from ipdb._task_state import OPS_ROUND_SOURCE
        if source == OPS_ROUND_SOURCE:
            return
        # P1-1(review-T26-r1 / OCR-2299-1):task["source"] 是源名
        # (Task.to_dict 给 source_name),而 _stale / meta.names 用数据
        # 文件名 source.filename —— 先按源名找源再取 .filename;找不到
        # 源不标陈旧(拿不到文件名,宁少算)+ debug,建表登记照旧
        # (R3:宁多建不漏建)。
        from ipdb import _registry
        src = _registry.find_source(source)
        if src is None or not getattr(src, "filename", None):
            logger.debug("keytable: done source %r not in registry; "
                         "stale mark skipped", source)
        else:
            mark_source_stale(src.filename)
        request_build(source)
    except Exception:
        logger.exception("keytable terminal hook error")


def _requeue_retry() -> None:
    """失败 / 被打断的建表放回待刷新(照 _segtable._requeue_retry):
    重试限到去抖节奏(通常持续失败最多每 10 分钟一次);_pending_since
    已在则不动,30 分钟上限照旧(窗口不因失败重置)。"""
    now = time.monotonic()
    global _pending_since, _debounce_deadline
    with _pending_lock:
        _pending.add("__retry__")
        _debounce_deadline = now + TUNING["debounce_s"]
        if _pending_since is None:
            _pending_since = now
    _timer_wake.set()


def _build_now(stop_ev: threading.Event, *, _spawn=None, _valve=None,
               manager=None) -> bool:
    """到点建键表(照 _segtable._build_family_now,一张表):先等内存阀门
    (容量不足就 stop_ev 轮询等待,不丢弃——生产机阀门容量 1,钩子时点
    本任务还占着槽,等必须发生在这里而不是登记时点),再起子进程并轮询
    (循环用 communicate(timeout=步长) 持续排空管道,评审 R2 / OCR-2177-1:
    只 poll 不读会撞满 64 KiB 管道缓冲)。rc = 0 → get_view() 换视图 +
    清重试标记;rc ≠ 0 / 被停 / 超时 → terminate、旧表原样(ptr 未动,
    T23 两段提交兑住)、按去抖节奏重试。finally 里 on_finish 之后
    notify_valve_changed(F6:释放的槽要让被压住的源 worker 重新评估)。
    与段表建表子进程互斥:两把 try_acquire 抢同一只阀门,天然串行,不另
    加锁(任务书 §4.3)。返回是否成功。_spawn / _valve / manager 仅供
    测试注入(缺省走生产路径)。"""
    if manager is None:
        manager = _segtable._get_manager()
    from ipdb import _paths
    root = _paths.data_dir()
    acquired = False
    valve = None
    proc = None
    try:
        valve = _valve if _valve is not None else GET_VALVE()
        step_s = _segtable._SHUTDOWN_STEP_S
        max_wait_s = TUNING["max_wait_s"]
        if valve is not None:
            waited = False
            while not valve.try_acquire():
                if not waited:
                    logger.info("keytable: waiting for memory valve")
                    waited = True
                if stop_ev.wait(step_s):
                    logger.info("keytable: build cancelled at shutdown (valve wait)")
                    return False
            acquired = True
        proc = (_spawn or SPAWN_BUILD)(root)
        deadline = time.monotonic() + max_wait_s
        interrupted = False
        timed_out = False
        out = b""
        while True:
            try:
                # communicate 持续排空管道(评审 R2);步长用关停感知步长。
                res = proc.communicate(timeout=step_s)
                out = (res[0] if isinstance(res, tuple) else res) or b""
                break
            except subprocess.TimeoutExpired:
                pass
            if stop_ev.is_set():
                interrupted = True
                logger.info("keytable: build interrupted at shutdown")
                break
            if time.monotonic() > deadline:
                interrupted = True
                timed_out = True
                break
        if interrupted:
            proc.terminate()
            try:
                proc.wait(10)
            except Exception:
                proc.kill()
            try:
                # 补一次 communicate 取日志尾(评审 R2:超时 / 打断也要有尾)。
                res = proc.communicate(timeout=10)
                extra = (res[0] if isinstance(res, tuple) else res) or b""
                if extra:
                    out = extra
            except Exception:
                pass
            tail = (out or b"")[-400:].decode(errors="replace").strip()
            if timed_out:
                logger.warning("keytable: build timed out after %.0f s; old table kept: %s",
                               max_wait_s, tail)
            _requeue_retry()
            return False
        if proc.returncode == 0:
            try:
                # P3-5(review-T26-r1):视图拿不到(降级回 None)不能
                # 照打 rebuilt and committed —— 按失败重排,下次窗口再试。
                view = get_view()   # 原子换视图
            except Exception:
                logger.exception("keytable: view swap after build failed")
                view = None
            if view is None:
                logger.warning("keytable: view unavailable after build; "
                               "build requeued")
                _requeue_retry()
                return False
            # 保温收尾(同 _segtable._build_family_now,设计 §7「建表读库
            # 后表的页在 10 秒内重新读热」):建表成功后同步整读一次必驻
            # 三文件(保温总开关开着才做);失败只记 debug 不挡建表。
            try:
                from ipdb import _warm
                if _warm.enabled():
                    _warm.warm_files(_warm.keytable_files())
            except Exception:
                logger.debug("keytable: post-build warm skipped",
                             exc_info=True)
            with _pending_lock:
                _pending.discard("__retry__")
            logger.info("keytable: rebuilt and committed")
            return True
        tail = (out or b"")[-400:].decode(errors="replace")
        # build_table 两段提交:ptr 只在成功后写,失败即旧表原样(T23)。
        logger.warning("keytable: build failed rc=%s; old table kept: %s",
                       proc.returncode, tail.strip())
        _requeue_retry()
        return False
    except Exception:
        logger.exception("keytable: rebuild error; old table kept")
        # P3-1(review-T26-r1):异常路径也要收掉已起的子进程,不能放任
        # 它继续建表换 ptr 而槽已放。
        if proc is not None and proc.poll() is None:
            try:
                proc.terminate()
                proc.wait(10)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass
        _requeue_retry()
        return False
    finally:
        if acquired and valve is not None:
            valve.on_finish()
        if acquired and manager is not None:
            try:
                manager.notify_valve_changed()
            except Exception:
                logger.debug("keytable: notify_valve_changed failed",
                             exc_info=True)


def _ensure_timer_locked() -> None:
    """保证计时线程在跑(调用方持 _pending_lock;照 _segtable._ensure_timer_locked):
    先建线程对象、登记(stop = 置 _timer_stop、wait = join 该线程对象)再
    start;start 抛异常就注销登记并上抛(评审 F5:不泄名字;不泄登记)。
    关停总时限 5 秒按条均分,步长必须用 _SHUTDOWN_STEP_S。"""
    global _timer_thread
    from ipdb import _background
    t = _timer_thread
    if t is not None and t.is_alive():
        return
    _timer_stop.clear()
    name = _background.unique_name("keytable-timer")
    t = threading.Thread(target=_timer_loop, args=(_timer_stop, name),
                         name="keytable-timer", daemon=True)
    _timer_thread = t
    _background.register(name, _timer_stop.set,
                         lambda limit: _background.join_thread(t, limit))
    try:
        t.start()
    except BaseException:
        _background.unregister(name)
        _timer_thread = None
        logger.exception("keytable: timer thread failed to start")
        raise


def _timer_loop(stop_ev: threading.Event,
                reg_name: str | None = None) -> None:
    """计时线程(照 _segtable._timer_loop):每 _POLL_S 醒一次,待刷新窗到点
    (min(去抖截止, 首个待刷新 + 最长等待))就串行建一张表。到点先锁内
    快照并清空集合;此后新登记重开一窗,不丢。清旗放在读截止之后:期间的
    登记会重新 set,最多多等一个 _POLL_S。"""
    try:
        global _pending_since, _debounce_deadline
        while not stop_ev.is_set():
            max_wait_s = TUNING["max_wait_s"]
            poll_s = TUNING["poll_s"]
            with _pending_lock:
                has = bool(_pending) and _pending_since is not None
                fire_at = (min(_debounce_deadline,
                               _pending_since + max_wait_s)
                           if has else None)
            if not has:
                _timer_wake.wait(poll_s)
                continue
            _timer_wake.clear()
            wait_s = fire_at - time.monotonic()
            if wait_s > 0:
                _timer_wake.wait(min(wait_s, poll_s))
                continue
            with _pending_lock:
                _pending.clear()
                _pending_since = None
                _debounce_deadline = 0.0
            if stop_ev.is_set():
                return
            try:
                _build_now(stop_ev)
            except Exception:
                logger.exception("keytable: build attempt error")
    finally:
        global _timer_thread
        _timer_thread = None
        # 注销登记(评审 R4,照 _segtable._timer_loop 的 finally 写法):
        # 不注销的话再起时 unique_name 给新名,旧条留着到关停才清。
        if reg_name is not None:
            try:
                from ipdb import _background
                _background.unregister(reg_name)
            except Exception:
                pass


def _spawn_build(root: Path):
    """起建表子进程:现成 CLI ``python -m ipdb._keytable build``(T23 交付,
    本票不重写建表)。不带 preexec_fn(评审 F3:后端是多线程进程,fork 后
    exec 前跑 Python 代码要真 import + 加载 ctypes,撞 import / dlopen 锁
    会死锁在子进程里,握着 stdout 管道写端把 communicate 永等;优先级改在
    子进程入口 _keytable.main 设,T23 已接)。stdout/stderr 收进来,失败时
    取尾部入日志。"""
    # P2-1(review-T26-r1 / OCR-2299-2):--out 走 _resolve_root(优先级
    # 显式 > IP_RADAR_KEYTABLE_DIR > data_dir),与读侧 get_view 同根,
    # 否则 DIR_VAR 设着时建出的表读侧永远看不到。
    return subprocess.Popen(
        [sys.executable, "-m", "ipdb._keytable", "build",
         "--data", str(root), "--out", str(_resolve_root(None))],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT)


# 公开测试缝(同 _segtable 口径:私名补丁基线闸禁 monkeypatch 私名,测试
# 换阀门获取器 / 建表桩一律 setattr 到这几个公开名;生产路径只读)。
GET_VALVE = _segtable.GET_VALVE            # 同一只内存阀门
SPAWN_BUILD = _spawn_build


def needs_startup_build(root: Path | None = None) -> bool:
    """启动是否要排一次建表:开关开且 ptr 缺 / 格式不符(needs_rebuild)。
    根经 _resolve_root 解析(P2-1),与 _spawn_build 的 --out 同根。"""
    return keytable_enabled() and needs_rebuild(_resolve_root(root))


def _log_build_tail(stats: dict) -> None:
    """尾行(logging.INFO,一条;父进程以后取尾用,任务书 §4.2):"""
    ret = stats.get("retention") or {}
    logger.info(
        "keytable: build sources=%s n_keys=%s n_extra=%s "
        "n_extra_digests=%s build_s=%.1f peak_rss_mb=%.0f digest=%s "
        "retention covered=%s n_orphan=%s",
        stats.get("sources"), stats.get("n_keys"), stats.get("n_extra"),
        stats.get("n_extra_digests"), stats.get("build_seconds_total", 0.0),
        stats.get("peak_rss_mb", 0.0), stats.get("content_digest"),
        str(bool(ret.get("covered"))).lower(), ret.get("n_orphan"))


def main(argv: list[str] | None = None, *, _set_io_priority=None,
         _set_cpu_priority=None) -> int:
    """CLI:``python -m ipdb._keytable build --data <数据目录> --out <输出根>``。

    独立子进程跑(T26 起由终态钩子派发;py-lmdb 同路径同进程单句柄,
    同 segtable 纪律)。IO / CPU 优先级在子进程入口设,与
    ``_segtable.main`` 的参数缝同形(评审 F3:不用 preexec_fn)。"""
    p = argparse.ArgumentParser(
        prog="python -m ipdb._keytable",
        description="键表建表(键摘要小文件归并去重,#2221 T23)")
    sub = p.add_subparsers(dest="cmd", required=True)
    ps = sub.add_parser("build", help="建表(边车归并去重)")
    ps.add_argument("--data", required=True, help="数据目录(含各键库)")
    ps.add_argument("--out", required=True,
                    help="输出根(keytable.keys.* 纪元与 keytable-sidecars/ "
                         "都放这下面)")
    ps = sub.add_parser("status", help="一行只读读数(键表 + 段表;无表也能出)")
    ps.add_argument("--out", default=None,
                    help="表根目录(缺省走 IP_RADAR_KEYTABLE_DIR > 数据目录)")
    args = p.parse_args(argv)
    if args.cmd == "status":
        print(status_line(args.out))  # 根解析在 status() 内(P2-1/P2-2),外层不再 _resolve_root
        return 0
    logging.basicConfig(level=logging.INFO)  # 尾行进管道,父进程取尾用
    if _set_io_priority is None or _set_cpu_priority is None:
        from ipdb._rebuild_child import (
            _maybe_set_cpu_low_priority,
            _maybe_set_io_low_priority,
        )
        _set_io_priority = (_set_io_priority or _maybe_set_io_low_priority)
        _set_cpu_priority = (_set_cpu_priority or _maybe_set_cpu_low_priority)
    _set_io_priority()
    _set_cpu_priority()
    stats = BUILD_TABLE(args.data, args.out)
    _log_build_tail(stats)
    return 0


# 公开测试缝(§4.6 私名补丁基线口径:测试换建表实现 setattr 到这里,
# 不 monkeypatch 私名);main 经它调建表,测试传桩验优先级顺序。
BUILD_TABLE = build_table


def bloom_miss(key_info) -> bool | None:
    """键布隆对本键说「不在」→ True,说「在」→ False;开关关 / 无表 /
    降级 / key_info 为 None → None(调用方不可断言,宁少算)。T27 留档
    补调消费(D3,design-hashret-keytable):``retention_covered`` 且
    布隆说「不在」= 留档也没有,Registry 免补调;布隆只多报,多报 =
    补调多开一次 reader,不丢证据。不核留档头锚——建表后新归档的哈希
    视为已覆盖,宽松口径见 docs/reports/2026-12-29-scale-1000/
    rulings-2026-12-31-1502.md 第 3 条(归档窗口归 H5)。"""
    if not keytable_enabled() or key_info is None:
        return None
    try:
        view = get_view()
        if view is None:
            return None
        return view.digest(key_info.value) not in view.kbloom
    except Exception as err:
        _note_degrade(err)
        return None


# ── 包出口(#2388 波 4:单文件包,包外只用 __all__ 里的名字)──
__all__ = [
    "keytable_enabled",        # 开关读数(startup._ensure_keytable / _registry / _batch_pool / _warm,#2388 波 4)
    "needs_startup_build",     # 启动是否要排一次建表(startup._ensure_keytable,#2388 波 4)
    "on_task_terminal",        # 任务终态钩子(startup._ensure_keytable 挂 manager.register_terminal_hook,#2388 波 4)
    "request_build",           # 排一次建表(startup._ensure_keytable 的 __startup__ 排程,#2388 波 4)
    "retention_skip",          # 留档跳过判定(_registry T27 读侧,#2388 波 4)
    "skip_sources",            # 源跳过判定(_registry T27 读侧,#2388 波 4)
    "get_view",                # 读侧视图(_registry T27 读侧,#2388 波 4)
    "bloom_miss",              # 键布隆判定(_registry T27 留档补调,#2388 波 4)
    "current_epoch",           # 当前纪元(_batch_pool 指纹掺 epoch,#2388 波 4)
    "reconcile_all_sources",   # 全源对账(_batch_pool 重建后,#2388 波 4)
    "table_base",              # 表根目录解析(_warm 预热,#2388 波 4)
    "_note_degrade",           # 私名:降级记账(_registry T27 except 路径,#2388 波 4)
    "_resolve_root",           # 私名:根解析(_warm 预热取表根,#2388 波 4)
]
