#!/usr/bin/env python3
"""键表原型(只量不改,#2221,父票 #2195「提速 100 倍」;设计稿 §3.2 / §5.2 / §5.3)。

build:对本地每个键库(``*.strkeys.lmdb``)先做(或复用)摘要边车
(``ipdb._strkeys_negidx``,只调用不修改),多路归并去重(§5.2),写:
- ``keys.bin``,10 字节定宽记录 ``>QH`` = (键摘要 u64 大端, 首源号 u16 大端),
  按摘要升序、严格无重复;首源号 = 同摘要出现过的源中编号最小者(§5.2,
  其余来源进例外表);
- ``extra.bin``:例外表,同款 10 字节记录 (摘要, 其余来源号之一),按
  (摘要, 源号) 升序;一个摘要落在 N 个源就有 N-1 条。设计稿 §3.2 原写
  ``extra.u16`` + 稀疏索引,按字面读不出「这个摘要带几条」,本票订正成
  10 字节记录(任务书 §8 待裁点①);
- ``eidx`` / ``sparse.idx``:例外表 / keys.bin 的稀疏索引,每 400 条一项,
  ``>QI`` = (该项对应记录的摘要, 记录号),末项哨兵(记录号 = 条数,
  摘要 0),页数 = 项数 - 1;
- ``kbloom.bin``:全部出现过的摘要的布隆(``ipdb._bloom.Bloom``,逐键 add;
  T10 的 numpy 批量加法不借用——文件不相交是本批硬要求,任务书 §3);
- ``ebloom.bin``:例外表里出现过的摘要的小布隆;
- ``meta.json``:口径与读数(源名、纪元、逐源条数与例外数、布隆参数、
  耗时、摘要)。

只读数据目录;边车写进 ``--out`` 下的 ``negidx/``,不碰 ``backend/data``。
内存口径(实测,非设计稿 §5.2 的「mmap 级」):全部边车整份进内存
(``load_sidecar`` 用 ``read_bytes``),峰值 ≈ Σ 边车字节 + 流式重读缓冲
+ 两个布隆;1000 源外推要压进 J6 预算得分块读边车 + fadvise,归 T23
(评审 2026-12-31,#2249 r1)。耗时两个口径:``sidecar_seconds`` = 各源
边车现做/复用耗时之和;``build_seconds`` = ``ensure_sidecars`` 之后到
归并 + 索引 + 布隆的耗时(content_digest 摘要在取时点之后,不计入)。
本文件独立,不 import ``scripts/proto_merged.py``(并行票 T08–T12 在改它;
``_bounded_int`` 系照抄其同名助手)。

读侧(T15):``KeyTable.sources`` 键布隆说否即回空、不碰稀疏索引与数据
页;说是则 sparse.idx 定页、keys.bin 取首源号,例外小布隆说有才走
eidx → extra.bin 取其余来源号;``verify`` / ``bench`` 子命令做四项
自证与热查 / 首触 / 缺页读数(任务书 §4.2)。
"""

from __future__ import annotations

import argparse
import array
import hashlib
import json
import mmap
import os
import random
import re
import resource
import struct
import sys
import time
from dataclasses import dataclass
from pathlib import Path

import numpy as np

_BACKEND_DIR = Path(__file__).resolve().parent.parent / "backend"
sys.path.insert(0, str(_BACKEND_DIR))

SPARSE_EVERY = 400          # 稀疏索引每 400 条一项(任务书 §4.2)
KEYS_FORMAT = 1             # 表格式版本(meta.json 的 format)
RECORD_FMT = ">QH"          # keys.bin / extra.bin 记录:摘要 + 源号
RECORD_SIZE = struct.calcsize(RECORD_FMT)   # 10
IDX_FMT = ">QI"             # eidx / sparse.idx 项:摘要 + 记录号
IDX_SIZE = struct.calcsize(IDX_FMT)         # 12
_DATA_FILES = ("keys.bin", "extra.bin", "eidx", "sparse.idx",
               "kbloom.bin", "ebloom.bin")
PAGE_SIZE = 4096            # pages_read() 计逻辑页;物理 4 KiB 触盘另见 ru_majflt(设计稿 §4.2 / 任务书 §4.2)
_FP_PROBES = 100_000        # verify 误判率探针数(任务书 §4.2 ④)
_REC_DTYPE = np.dtype([("d", ">u8"), ("s", ">u2")])
_IDX_DTYPE = np.dtype([("d", ">u8"), ("r", ">u4")])

# 源名 → 键族归属:手工表(T14 §8 口径,归错族只影响分族读数);
# 新键库上线时在此补一行,事实包里列「源名 → 族」让所有者能核。
_FAMILY_BY_SOURCE = {
    "netapi_domains.jsonl": "域名",
    "retention": "哈希",
}

# 留档虚拟源名(设计稿 D2,#2261):留档摘要合成一路源参与归并,不按源切——
# 读侧只要「留档里有没有」,具体哪些源由 _hashretention.lookup_all 给全。
RETENTION_SOURCE = "retention"
_RETENTION_ANCHOR_FMT = "<qq"   # 头锚同 _strkeys_negidx._HEADER_FMT:(mtime_ns, size)


def _retention_side_path(sidecar_dir: Path, epoch: int) -> Path:
    return sidecar_dir / f"hash-retention.{epoch}.retidx.u64"


def load_retention_sidecar(root: Path, sidecar_dir: Path) -> Path | None:
    """现役纪元的留档边车路径;头锚比对沿用 _strkeys_negidx.load 的口径
    (设计稿 D2):不等 → None,当没有边车。"""
    from ipdb._sources import _lmdb
    root = Path(root)
    base = root / "index.lmdb"
    epoch = _lmdb.read_ptr(base)
    if epoch is None:
        return None
    p = _retention_side_path(Path(sidecar_dir), epoch)
    try:
        st = (_lmdb.env_dir(base, epoch) / "data.mdb").stat()
    except OSError:
        return None
    anchor = struct.pack(_RETENTION_ANCHOR_FMT, st.st_mtime_ns, st.st_size)
    try:
        if p.stat().st_size < 16:
            return None
        with open(p, "rb") as f:
            if f.read(16) != anchor:   # 只读头 16 字节,别整文件进内存
                return None
    except OSError:
        return None
    return p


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
    from ipdb._sources import _lmdb
    from ipdb._hashretention import _layout as _ret_layout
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
    anchor = struct.pack(_RETENTION_ANCHOR_FMT, st.st_mtime_ns, st.st_size)
    p = _retention_side_path(sidecar_dir, epoch)
    # 复用:头锚相等即当新鲜(load_retention_sidecar 同口径)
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
                # 命名 DB 的句柄要在只读事务里开(open_db 不带 txn 会内部开写事务,
                # 只读环境直接 Permission denied);create=False 且库里没有这个
                # 命名表时是 lmdb.NotFoundError(2027-01-01 实测;镜像上那次
                # ReadonlyError 是缺省 create=True 在只读环境的表现)——只认
                # NotFoundError 才回落未命名主库(.eval-prod-data 12-28 快照的
                # 纪元数据就长在主库里,34 条断言,2027-01-01 实测);别的
                # lmdb.Error(坏库 / 撕页)向上抛,不许静默回落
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


def _sidecar_source_name(p: Path) -> str | None:
    """边车文件名 → 源名:``<源名>.strkeys.lmdb.negidx.<纪元>.u64``
    (``_strkeys_negidx.side_path`` 的落盘形态);不匹配回 None。"""
    m = re.match(r"^(.*)\.strkeys\.lmdb\.negidx\.\d+\.u64$", p.name)
    if m:
        return m.group(1)
    # 留档边车(H1,#2261):固定虚拟源名
    if re.match(r"^hash-retention\.\d+\.retidx\.u64$", p.name):
        return RETENTION_SOURCE
    return None


def _family_of(name: str) -> str:
    if name in _FAMILY_BY_SOURCE:
        return _FAMILY_BY_SOURCE[name]
    n = name.lower()
    if "hash" in n or "digest" in n:
        return "哈希"
    if "url" in n or "http" in n:
        return "网址"
    return "域名"


def _percentile(sorted_us: list[float], q: float) -> float:
    """最近邻分位:sorted_us 已升序,q ∈ (0, 1]。"""
    if not sorted_us:
        return 0.0
    return sorted_us[min(len(sorted_us) - 1, int(len(sorted_us) * q))]


def _majflt() -> int:
    return resource.getrusage(resource.RUSAGE_SELF).ru_majflt


def _fadvise_evict(table_dir: Path) -> None:
    """把表的数据页从页缓存逐出(布隆必驻,不在逐出名单;设计稿 §10
    首触档 = 查前清页缓存)。对 keys.bin / extra.bin / 两个稀疏索引
    fadvise DONTNEED;调用方应先 close 掉映射,否则已映射页不会被逐出。"""
    for name in ("keys.bin", "extra.bin", "eidx", "sparse.idx"):
        p = table_dir / name
        if p.exists() and p.stat().st_size > 0:
            fd = os.open(p, os.O_RDONLY)
            try:
                os.posix_fadvise(fd, 0, 0, os.POSIX_FADV_DONTNEED)
            finally:
                os.close(fd)


@dataclass(frozen=True, slots=True)
class KeySource:
    """一个键库:名字(数据文件名)与 base 路径。"""

    name: str
    base: Path


def collect_key_sources(data_dir: Path) -> list[KeySource]:
    """按现役指针 `*.strkeys.lmdb.ptr` 发现键库(键库 base 本体不是落盘
    路径,纪元目录 `<base>.<epoch>` 与 `.ptr` 才是;同 `_strkeys_negidx`
    CLI 以 `read_ptr` 现役指针为准的口径),按文件名字母序;源号 = 下标,
    不剔任何源。"""
    ptrs = sorted(data_dir.glob("*.strkeys.lmdb.ptr"), key=lambda p: p.name)
    return [KeySource(name=p.name.removesuffix(".strkeys.lmdb.ptr"),
                      base=p.with_name(p.name[:-4]))
            for p in ptrs]


def ensure_sidecars(sources: list[KeySource],
                    sidecar_dir: Path) -> tuple[list[Path], list[int], float]:
    """每个键库取现役纪元边车(任务书 §4.2:load 非 None 复用,None 就
    build);边车目录由 ``_strkeys_negidx.DIR_VAR`` 指到表目录下。
    第三返回值 = 各源边车耗时之和(meta 的 ``sidecar_seconds``)。"""
    from ipdb import _strkeys_negidx
    from ipdb._sources import _lmdb
    sidecar_dir.mkdir(parents=True, exist_ok=True)
    os.environ[_strkeys_negidx.DIR_VAR] = str(sidecar_dir)
    paths: list[Path] = []
    epochs: list[int] = []
    total_seconds = 0.0
    for src in sources:
        t0 = time.monotonic()
        reused = _strkeys_negidx.load(src.base) is not None
        n = None
        if not reused:
            info = _strkeys_negidx.build(src.base, sidecar_dir)
            if "skipped" in info:
                raise RuntimeError(
                    f"{src.base.name}: sidecar skipped ({info['skipped']})")
            n = info.get("n")
            epochs.append(info["epoch"])
            paths.append(_strkeys_negidx.side_path(src.base, info["epoch"]))
        else:
            epoch = _lmdb.read_ptr(src.base)
            p = _strkeys_negidx.side_path(src.base, epoch)
            # 复用分支的条数不硬编码 16:#2284 起 40 字节头,旧算式会把
            # 尾部 scanned / n / entries 当 3 条摘要、n 读错(#2309)
            n = _sidecar_n(p, _negidx_header_len())
            epochs.append(epoch)
            paths.append(p)
        total_seconds += time.monotonic() - t0
        print(f"proto-keytable: sidecar {src.base.name} n={n} "
              f"seconds={time.monotonic() - t0:.1f} reused={1 if reused else 0}",
              flush=True)
    return paths, epochs, total_seconds


def load_sidecar(path: Path, header_len: int = 16) -> np.ndarray:
    """头长按来源给(与 ``ipdb._keytable.load_sidecar`` 同口径):键库
    边车自 #2284 起是 40 字节头 ``<qqqqq``(锚 + scanned, n, entries),
    传 ``_sidecar_header_len(path)``;留档边车仍 16 字节 ``<qq`` 锚
    (缺省 16:硬编码 16 会把 scanned / n / entries 三个头字段当三条
    摘要读进表,#2309;硬编码 40 会把留档头三条摘要丢掉)。锚比对在
    ``_strkeys_negidx.load`` 已管,本票复用其产物;头之后是本机序
    ``array('Q')`` 裸字节;按小端 u64 读出,升序去重。"""
    raw = path.read_bytes()
    if len(raw) < header_len or (len(raw) - header_len) % 8 != 0:
        raise ValueError(f"{path.name}: sidecar 长度不对 {len(raw)}")
    return np.frombuffer(raw, dtype="<u8", offset=header_len)


def _negidx_header_len() -> int:
    """键库边车头长(#2284 起为 40 字节 ``<qqqqq``)= 锚 + (scanned,
    n, entries),常量 ``_strkeys_negidx._HEADER_LEN2``(同
    ``ipdb._keytable._negidx_header_len``);旧版本无该常量时回落
    16 字节 ``_HEADER_LEN``。"""
    from ipdb import _strkeys_negidx
    return getattr(_strkeys_negidx, "_HEADER_LEN2",
                   _strkeys_negidx._HEADER_LEN)


def _sidecar_header_len(path: Path) -> int:
    """按边车类型选头长:留档边车 16 字节锚;键库边车跟
    ``_strkeys_negidx`` 现行头长(``_negidx_header_len()``)。不按
    magic / 版本自适应是因为两种头都没有 magic / 版本字段——头两字段
    同为 (st_mtime_ns, st_size) 锚,40 字节头只是锚后多 3 个出处整数,
    长度也判不了(16 字节头 + 3 条摘要的文件总长恰好也是 40 的倍数),
    只能按来源类型选;类型判别复用 ``_sidecar_source_name`` 的同一
    文件名口径。"""
    if _sidecar_source_name(path) == RETENTION_SOURCE:
        return 16
    return _negidx_header_len()


def _sidecar_n(p: Path, header_len: int) -> int:
    """复用分支的条数从边车头/长度推(同 ``ipdb._keytable._sidecar_n``):
    40 字节头读头里第 4 项 n(与 ``load()`` 核对的字段一致);旧 16 字
    节头按文件长算。"""
    size = p.stat().st_size
    if header_len >= 40:
        with open(p, "rb") as f:
            hdr = f.read(40)
        return struct.unpack_from("<qqqqq", hdr)[3]     # n = 第 4 项
    return (size - header_len) // 8


def _flush(buf: list[bytes], f) -> None:
    if buf:
        f.write(b"".join(buf))
        buf.clear()


def _write_sparse_index(out_dir: Path, name: str, n: int,
                        data_path: Path) -> None:
    """每 400 条一项的稀疏索引 + 末项哨兵(记录号 = n,摘要 0);
    摘要从 ``data_path`` 逐条 seek 读,整个索引只开一次文件。"""
    items = bytearray()
    with open(data_path, "rb") as f:
        for i in range(0, n, SPARSE_EVERY):
            f.seek(i * RECORD_SIZE)
            digest = struct.unpack(">Q", f.read(8))[0]
            items += struct.pack(IDX_FMT, digest, i)
    items += struct.pack(IDX_FMT, 0, n)
    (out_dir / name).write_bytes(bytes(items))


def _iter_record_digests(path: Path):
    """流式产出 10 字节记录文件里的摘要(按落盘序;extra.bin 按 (摘要,
    源号) 升序,keys.bin 按摘要升序)。文件长是 RECORD_SIZE 的整倍数,
    末段短读也是整倍数,记录不会跨块裂开。"""
    rec = np.dtype([("d", ">u8"), ("s", ">u2")])
    with open(path, "rb") as f:
        while chunk := f.read(RECORD_SIZE * 65536):
            for d in np.frombuffer(chunk, dtype=rec)["d"]:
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


def merge_sidecars(sidecars: list[Path], names: list[str], out_dir: Path,
                   bits_per_key: float = 10.0,
                   header_lens: list[int] | None = None) -> dict:
    """归并去重(设计稿 §5.2):每源一个升序数组 + 游标,循环取当前最小
    摘要,``np.searchsorted`` 一次切出该源的整个同摘要游程(任务书 §4.2,
    不逐键进 Python 堆);同摘要取最小源号为首源号,其余进例外表。
    逐条流式写 keys.bin / extra.bin,不攒整表;两个布隆都在落盘后按条数
    定尺、流式重读记录文件逐键 add(布隆尺寸要去重后条数;例外摘要
    不攒集合——例外比例没读数,集合是外推内存里最没底的一项,
    评审 #2249 r1 P2-2)。返回里带逐源条数/例外数与两个布隆的
    (bits_per_key, k, nbits),供 build_table 写进 meta(布隆文件头
    只存 k / nbits,bits_per_key 建完复原不了)。"""
    # header_lens 缺省逐文件按类型自动选(_sidecar_header_len):调用方
    # 都不知道边车来自哪个版本,统一走同一口径(#2309);显式传入时
    # 长度必须对齐(zip 静默截断会丢源,同 ipdb._keytable 的防呆)
    lens = (header_lens if header_lens is not None
            else [_sidecar_header_len(p) for p in sidecars])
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
                    # retention 不进例外表:例外是「现役源之间谁漏了」的修正,
                    # 留档不是现役源,写成例外会让读侧把留档命中当现役冲突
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
    # 例外布隆固定 10.0 位/键:任务书 §4.2 的规格本身,不是归并参数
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


def _make_bloom(n: int, bits_per_key: float):
    from ipdb import _bloom
    return _bloom.Bloom.sized(max(n, 1), bits_per_key, 5)


def _peak_rss_mb() -> float:
    return resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024


def content_digest(out_dir: Path) -> str:
    """沿用 T10 口径:各数据文件各算 sha256,按文件名排序拼
    ``"<文件名>:<hex>\\n"`` 再 sha256;meta.json 不算。"""
    h = hashlib.sha256()
    for name in sorted(_DATA_FILES):
        # 分块读(1 MB),不整文件进内存——外推 1.11 亿键时 keys.bin
        # 约 1 GB;分块喂 sha256 输出不变(评审 #2249 r1 P2-2)
        fh = hashlib.sha256()
        with open(out_dir / name, "rb") as f:
            while chunk := f.read(1 << 20):
                fh.update(chunk)
        h.update(f"{name}:{fh.hexdigest()}\n".encode("utf-8"))
    return h.hexdigest()


def build_table(data_dir: Path, out_dir: Path, limit_sources: int | None = None,
                bits_per_key: float = 10.0) -> dict:
    if sys.byteorder != "little":
        raise RuntimeError("proto-keytable: 本原型只在小端机上跑"
                           "(边车是本机序 array('Q'),不做字节序转换)")
    sources = collect_key_sources(data_dir)
    if limit_sources is not None:
        sources = sources[:limit_sources]
    if not sources:
        raise RuntimeError(f"{data_dir}: 没有键库(*.strkeys.lmdb)")
    names = [s.name for s in sources]
    if RETENTION_SOURCE in names:
        raise RuntimeError(f"proto-keytable: 键库源名 {RETENTION_SOURCE!r} "
                           "与留档虚拟源撞车,请重命名该键库")
    sidecars, epochs, sidecar_seconds = ensure_sidecars(
        sources, out_dir / "negidx")
    # 留档边车一路(H1,#2261,设计稿 D1/D2):root 缺 / .ptr 缺 /
    # data.mdb 不可读时回 (None, None, 0.0),表照建(covered=false);
    # 这里不接进 ensure_sidecars 是因为 meta.retention 要单记留档自己的
    # 秒数,而 ensure_sidecars 的三返回值契约(T15 已冻)装不下它
    retention_root = data_dir / "hash-retention"
    ret_path, ret_epoch, ret_seconds = ensure_retention_sidecar(
        retention_root, out_dir / "negidx")
    ret_info = {"covered": ret_path is not None, "epoch": ret_epoch,
                "n_orphan": 0, "sidecar_seconds": round(ret_seconds, 3)}
    if ret_path is not None:
        names.append(RETENTION_SOURCE)
        sidecars.append(ret_path)
        epochs.append(ret_epoch)
        sidecar_seconds += ret_seconds
    t0 = time.monotonic()
    stats = merge_sidecars(sidecars, names, out_dir, bits_per_key)
    seconds = time.monotonic() - t0
    digest = content_digest(out_dir)
    sidecar_bytes = sum(p.stat().st_size for p in sidecars)
    ret_info["n_orphan"] = stats["n_orphan"]
    from ipdb import _strkeys
    meta = {
        "format": KEYS_FORMAT,
        "names": names,
        "epochs": epochs,
        "KEYS_FORMAT_REV": _strkeys.KEYS_FORMAT_REV,
        "n_keys": stats["n_keys"],
        "n_extra": stats["n_extra"],
        "n_extra_digests": stats["n_extra_digests"],
        "n_by_source": dict(zip(names, stats["n_by_source"])),
        "extra_by_source": dict(zip(names, stats["extra_by_source"])),
        "bloom": stats["kbloom"],
        "ebloom": stats["ebloom"],
        "sparse_every": SPARSE_EVERY,
        "byte_order": sys.byteorder,
        "sidecar_bytes": sidecar_bytes,
        "sidecar_seconds": round(sidecar_seconds, 3),
        "build_seconds": round(seconds, 3),
        "retention": ret_info,
        "content_digest": digest,
    }
    (out_dir / "meta.json").write_text(
        json.dumps(meta, ensure_ascii=False, indent=2) + "\n")
    stats.update({"sources": len(sources), "seconds": seconds,
                  "peak_rss_mb": _peak_rss_mb(), "content_digest": digest,
                  "retention": ret_info,
                  "kbloom_mb": (out_dir / "kbloom.bin").stat().st_size / 1e6})
    return stats


class KeyTable:
    """键表只读句柄(设计稿 §4.2 读顺序):键布隆说否 → 回 (),0 页;
    说是 → sparse.idx 定页 → keys.bin 取首源号;例外小布隆说有
    → eidx 定页 → extra.bin 逐页取其余来源号。布隆与稀疏索引在打开时
    常驻(mmap + 小数组),keys.bin / extra.bin 按 pages_read() 的逻辑页计读数。"""

    def __init__(self, table_dir, family=None):
        from ipdb import _bloom
        table_dir = Path(table_dir)
        # family 参数是任务书契约,留给 T16 Registry 接线;不存属性
        self.meta = json.loads((table_dir / "meta.json").read_text())
        self.n_keys = int(self.meta["n_keys"])
        self.n_extra = int(self.meta["n_extra"])
        self._pages = 0
        self._files: dict[str, object] = {}
        self._maps: dict[str, object] = {}
        for name in _DATA_FILES:
            p = table_dir / name
            f = open(p, "rb")
            self._files[name] = f
            self._maps[name] = None if f.seek(0, 2) == 0 else mmap.mmap(
                f.fileno(), 0, prot=mmap.PROT_READ)
        self.kbloom = _bloom.Bloom.from_bytes(
            self._maps["kbloom.bin"].read(self._files["kbloom.bin"].seek(0, 2)))
        self.ebloom = _bloom.Bloom.from_bytes(
            self._maps["ebloom.bin"].read(self._files["ebloom.bin"].seek(0, 2)))
        self._sparse_d, self._sparse_r = self._read_index("sparse.idx",
                                                          self.n_keys)
        self._eidx_d, self._eidx_r = self._read_index("eidx", self.n_extra)

    def _read_index(self, name: str, n: int) -> tuple[np.ndarray, np.ndarray]:
        """稀疏索引 → (摘要数组, 记录号数组):打开时一次性转原生序
        numpy 数组挂实例,每查用 `np.searchsorted`(OCR-2256-3:不每查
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
        """规范键 → 摘要 u64:与 `_strkeys_negidx.build` 同口径
        (sha256 前 8 字节大端,key 须已是规范键)。bench / verify 只走
        边车摘要,本方法留给 T16 Registry 接线(无调用方,评审 #2256 r1
        P3:口径与 `_strkeys_negidx.build` 同,由其实现共同引用 `_strkeys._digest`)。"""
        from ipdb import _strkeys
        return int.from_bytes(_strkeys._digest(key)[:8], "big")

    def pages_read(self) -> int:
        """稀疏索引页读数(逻辑页,每页 ≤400 条),不是物理 4 KiB 页:
        一个小稀疏页可跨两个物理页,回探上一页末条的真实触盘也不计;
        物理 4 KiB 页触盘数另见 bench 的 `ru_majflt`。"""
        return self._pages

    def _locate(self, idx_d: np.ndarray, name: str, idx_r: np.ndarray,
                digest: int) -> int | None:
        """定位游程起始页:先取「最后一个摘要 <= digest」的索引项
        (side="right" - 1);若该页首摘要 == digest,游程可能从前一页
        中段开始(索引项记的是页首记录摘要),回探上一页末条记录,
        是同一摘要再退一页,直到不是或退到首页(OCR-2256-1:不回探
        会落到跨页游程的尾页,头部页漏读少返回源号)。回探单条记录
        从 mmap 读,不计入 pages_read(整页读数只算 _read_page)。"""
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
        if digest not in self.kbloom:
            return ()
        j = self._locate(self._sparse_d, "keys.bin", self._sparse_r, digest)
        first: int | None = None
        while j is not None and j < len(self._sparse_d):
            _, arr = self._read_page("keys.bin", self._sparse_r,
                                     self.n_keys, j)
            j += 1                          # OCR-2256-1:游程没到底显式向后翻
            if arr is None or not len(arr):
                continue
            if int(arr["d"][-1]) < digest:
                continue                    # 游程还在后面的页
            hit = int(np.searchsorted(arr["d"], digest))
            if hit >= len(arr) or int(arr["d"][hit]) != digest:
                return ()                   # 布隆假阳性或游程已被越过
            first = int(arr["s"][hit])
            break                           # keys.bin 每摘要恰一条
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
                    continue                # 游程还在后面的页
                h = int(np.searchsorted(arr_e["d"], digest))
                while h < len(arr_e) and int(arr_e["d"][h]) == digest:
                    out.append(int(arr_e["s"][h]))
                    h += 1
                if h < len(arr_e) or start_e + len(arr_e) >= self.n_extra:
                    break                   # 页内出现非 digest 记录,或到末页
                # 页以 digest 结尾且后面还有记录 → 游程跨页,继续翻
        return tuple(sorted(set(out)))

    def close(self) -> None:
        for mm in self._maps.values():
            if mm is not None:
                mm.close()
        for f in self._files.values():
            f.close()


def verify(table_dir, sidecar_dir, seed: int = 2221) -> dict:
    """四项(任务书 §4.2):① 摘要重算;② 结构(尺寸、严格升序、哨兵);
    ③ 对边车全量对拍无假阴性;④ 布隆误判率实测 vs 理论并排。
    任一不过 ok=False;打印哪一项。"""
    from ipdb import _bloom
    table_dir, sidecar_dir = Path(table_dir), Path(sidecar_dir)
    meta = json.loads((table_dir / "meta.json").read_text())
    problems: list[str] = []

    digest = content_digest(table_dir)
    digest_ok = digest == meta["content_digest"]
    if not digest_ok:
        problems.append(f"digest: 重算 {digest[:12]} != meta "
                        f"{meta['content_digest'][:12]}")

    structure_ok = True
    kb = (table_dir / "keys.bin").stat().st_size
    eb = (table_dir / "extra.bin").stat().st_size
    if kb != 10 * int(meta["n_keys"]):
        structure_ok = False
        problems.append(f"structure: keys.bin {kb} != 10×{meta['n_keys']}")
    if eb != 10 * int(meta["n_extra"]):
        structure_ok = False
        problems.append(f"structure: extra.bin {eb} != 10×{meta['n_extra']}")
    prev_d = None
    with open(table_dir / "keys.bin", "rb") as f:
        while chunk := f.read(RECORD_SIZE * 65536):
            a = np.frombuffer(chunk, dtype=_REC_DTYPE)
            ds = a["d"].astype(np.uint64).tolist()
            if any(b <= a_ for a_, b in zip(ds, ds[1:])):
                structure_ok = False
                problems.append("structure: keys.bin 有非严格升序/重复")
                break
            if prev_d is not None and ds[0] <= prev_d:
                structure_ok = False
                problems.append("structure: keys.bin 跨块非严格升序")
                break
            prev_d = ds[-1] if ds else prev_d
    # OCR-2256-2:extra.bin 严格升序要块内相邻记录也比,不只块首对上一块末
    prev_pair = None
    with open(table_dir / "extra.bin", "rb") as f:
        while chunk := f.read(RECORD_SIZE * 65536):
            a = np.frombuffer(chunk, dtype=_REC_DTYPE)
            pairs = list(zip(a["d"].astype(np.uint64).tolist(),
                             a["s"].astype(np.int64).tolist()))
            if any(b <= a_ for a_, b in zip(pairs, pairs[1:])) or (
                    prev_pair is not None and pairs and pairs[0] <= prev_pair):
                structure_ok = False
                problems.append("structure: extra.bin 非 (摘要,源号) 严格升序")
                break
            prev_pair = pairs[-1] if pairs else prev_pair
    for name, n in (("sparse.idx", int(meta["n_keys"])),
                    ("eidx", int(meta["n_extra"]))):
        raw = (table_dir / name).read_bytes()
        last = struct.unpack_from(IDX_FMT, raw, len(raw) - IDX_SIZE) \
            if len(raw) >= IDX_SIZE else None
        if last != (0, n):
            structure_ok = False
            problems.append(f"structure: {name} 末项哨兵 {last} != (0, {n})")

    kt = KeyTable(table_dir)
    checked = 0
    miss = 0
    found: set[str] = set()
    try:
        found = {n for p in sidecar_dir.glob("*.u64")
                 if (n := _sidecar_source_name(p))}
        # 评审 #2256 r1 P2:meta.names 有、目录没有的源不再静默
        for n in meta["names"]:
            if n not in found:
                problems.append(f"sidecar: 缺源 {n} 的边车")
        for p in sorted(sidecar_dir.glob("*.u64")):
            name = _sidecar_source_name(p)
            if name not in meta["names"]:
                problems.append(f"sidecar {p.stem}: 不在 meta.names")
                continue
            src = meta["names"].index(name)
            is_ret = name == RETENTION_SOURCE
            for d in load_sidecar(p, _sidecar_header_len(p))\
                    .astype(np.uint64).tolist():
                checked += 1
                hit = kt.sources(int(d))
                # 留档边车不含源号,对拍只看「在不在表」(D2):
                # 现役源才验首源号与例外表
                missed = (not hit) if is_ret else (src not in hit)
                if missed:
                    miss += 1
                    if miss <= 3:
                        problems.append(f"miss: {name}[{src}] 摘要 {d:x} 不在表"
                                        "或不含该源")
        fp = 0
        rng = random.Random(seed)
        for _ in range(_FP_PROBES):
            if rng.getrandbits(64) in kt.kbloom:
                fp += 1
        # 评审 #2256 r1 P2:理论值从布隆文件头 nbits / n_keys 算(文件头恒在,
        # T14 修复前建的旧表 meta 无 bloom 键也能给对);meta 声明值并排记录
        n_keys = max(int(meta["n_keys"]), 1)
        fp_bits_per_key = kt.kbloom.nbits / n_keys
        expected = _bloom.theoretical_fp_rate(fp_bits_per_key, kt.kbloom.k)
    finally:
        kt.close()
    fp_rate = fp / _FP_PROBES
    # 闭式是渐近值:实测偏高可能来自 splitmix64 双哈希等差数列非独立哈希,
    # 未验证,不下结论(评审 #2256 r1 P2)
    n_by = meta.get("n_by_source") or {}
    checked_ok = not n_by or checked == sum(n_by.values())
    if n_by and not checked_ok:
        problems.append(f"sidecar: 对拍 {checked} 条 != n_by_source 合计 "
                        f"{sum(n_by.values())}")
    ok = digest_ok and structure_ok and miss == 0 and checked_ok \
        and not any(p.startswith("sidecar") for p in problems)
    res = {"ok": ok, "digest_ok": digest_ok, "structure_ok": structure_ok,
           "n_keys": int(meta["n_keys"]), "checked": checked, "miss": miss,
           "fp_rate": fp_rate, "fp_expected": expected,
           "fp_bits_per_key": fp_bits_per_key,
           "fp_meta_bloom": meta.get("bloom"), "problems": problems}
    return res


def _load_family_hits(table_dir: Path, sidecar_dir: Path
                      ) -> dict[str, list[int]]:
    """各族的命中样本 = 该族各源边车摘要的并集(边车只有摘要没有原文,
    任务书 §4.2);族归属按 `_family_by_source` 手工表。"""
    meta = json.loads((table_dir / "meta.json").read_text())
    out: dict[str, list[int]] = {}
    for p in sorted(sidecar_dir.glob("*.u64")):
        name = _sidecar_source_name(p)
        if name not in meta["names"]:
            continue
        out.setdefault(_family_of(name), []).extend(
            int(d) for d in load_sidecar(p, _sidecar_header_len(p))
            .astype(np.uint64).tolist())
    return out


def bench(table, samples_by_family: dict[str, list[int]], n: int,
          rounds: int, seed: int, miss_ratio: float = 0.5,
          only_family: str | None = None) -> dict:
    """热查 p50/p95(单条 perf_counter_ns,先 rounds 轮热身)、首次触盘
    p50(fadvise DONTNEED 后重开表)、命中 / 未命中每查 ru_majflt。
    未命中样本 = 随机 64 位数且布隆说否(任务书 §4.2;假阳性另算,
    不掺进「未收录」档)。"""
    rng = random.Random(seed)
    out = {"n": n, "miss_ratio": miss_ratio, "rounds": rounds, "seed": seed,
           "families": {}}
    probe = KeyTable(table)
    probe_bloom = probe.kbloom
    miss_pools: dict[str, list[int]] = {}
    for fam, hits in sorted(samples_by_family.items()):
        if only_family and fam != only_family:
            continue
        n_miss = int(n * miss_ratio)
        miss_samples: list[int] = []
        while len(miss_samples) < n_miss:
            d = rng.getrandbits(64)
            if d not in probe_bloom:
                miss_samples.append(d)
        miss_pools[fam] = miss_samples
    probe.close()
    for fam, hits in sorted(samples_by_family.items()):
        if only_family and fam != only_family:
            continue
        n_miss = len(miss_pools[fam])
        n_hit = n - n_miss
        if n_hit > len(hits):
            raise RuntimeError(f"{fam}: 命中样本只有 {len(hits)} < {n_hit}")
        hit_samples = rng.sample(hits, n_hit)
        miss_samples = miss_pools[fam]
        kt = KeyTable(table)
        try:
            for _ in range(rounds):
                for d in hit_samples:
                    kt.sources(d)
            t_hot = [_time_one(kt, d) for d in hit_samples]
            t_miss = [_time_one(kt, d) for d in miss_samples]
            f0 = _majflt()
            for d in miss_samples:
                kt.sources(d)
            miss_majflt = (_majflt() - f0) / max(len(miss_samples), 1)
        finally:
            kt.close()
        # 首触:逐出数据页 → 重开表(布隆重读也要页,先热两下布隆)
        _fadvise_evict(Path(table))
        kt = KeyTable(table)
        cold_samples = hit_samples[:min(len(hit_samples), 1000)]
        try:
            kt.sources(hit_samples[0])    # 布隆页进缓存,不计冷
            kt._pages = 0
            f0 = _majflt()
            t_cold = [_time_one(kt, d) for d in cold_samples]
            hit_majflt = (_majflt() - f0) / max(len(cold_samples), 1)
        finally:
            kt.close()
        t_hot.sort()
        t_miss.sort()
        t_cold.sort()
        out["families"][fam] = {
            "n_hit": n_hit, "n_miss": n_miss,
            "hit_p50_us": _percentile(t_hot, 0.50),
            "hit_p95_us": _percentile(t_hot, 0.95),
            "miss_p50_us": _percentile(t_miss, 0.50),
            "miss_p95_us": _percentile(t_miss, 0.95),
            "cold_p50_us": _percentile(t_cold, 0.50),
            "cold_n": len(t_cold),
            "hit_majflt_per_query": hit_majflt,
            "miss_majflt_per_query": miss_majflt,
        }
    return out


def _time_one(kt: KeyTable, digest: int) -> float:
    t0 = time.perf_counter_ns()
    kt.sources(digest)
    return (time.perf_counter_ns() - t0) / 1000.0


def cmd_build(args) -> None:
    stats = build_table(Path(args.data_dir), Path(args.out),
                        args.limit_sources, args.bits_per_key)
    print(f"proto-keytable: build sources={stats['sources']} "
          f"n_keys={stats['n_keys']} n_extra={stats['n_extra']} "
          f"n_extra_digests={stats['n_extra_digests']} "
          f"kbloom_mb={stats['kbloom_mb']:.1f} seconds={stats['seconds']:.1f} "
          f"peak_rss_mb={stats['peak_rss_mb']:.0f} "
          f"retention covered={str(stats['retention']['covered']).lower()} "
          f"epoch={stats['retention']['epoch']} "
          f"n_orphan={stats['retention']['n_orphan']} "
          f"sidecar_s={stats['retention']['sidecar_seconds']} "
          f"content_digest={stats['content_digest'][:12]}")


def cmd_inspect(args) -> None:
    table = Path(args.table)
    meta = json.loads((table / "meta.json").read_text())
    for k, v in meta.items():
        print(f"{k}: {v}")
    n_by = meta.get("n_by_source", {})
    e_by = meta.get("extra_by_source", {})
    for name in meta.get("names", []):
        print(f"source {name}: n={n_by.get(name)} extra={e_by.get(name)}")
    for name in _DATA_FILES:
        p = table / name
        print(f"{name}: {p.stat().st_size if p.exists() else 'missing'}")


def cmd_verify(args) -> int:
    table = Path(args.table)
    sidecars = Path(args.sidecars) if args.sidecars else table / "negidx"
    res = verify(table, sidecars, args.seed)
    tag = "ok" if res["ok"] else "FAIL"
    print(f"proto-keytable: verify {tag} n_keys={res.get('n_keys', '')}"
          f" checked={res['checked']} miss={res['miss']}")
    for p in res["problems"]:
        print(f"proto-keytable: verify problem: {p}")
    print(f"proto-keytable: verify bloom_fp={res['fp_rate']:.5f} "
          f"expected={res['fp_expected']:.5f}(理论,文件头 "
          f"{res['fp_bits_per_key']:.3f} bit/键;meta 声明 "
          f"{(res.get('fp_meta_bloom') or {}).get('bits_per_key', '?')})")
    if args.json:
        Path(args.json).write_text(
            json.dumps(res, ensure_ascii=False, indent=2) + "\n")
    return 0 if res["ok"] else 1


def cmd_bench(args) -> int:
    table = Path(args.table)
    sidecars = Path(args.sidecars) if args.sidecars else table / "negidx"
    hits = _load_family_hits(table, sidecars)
    res = bench(str(table), hits, n=args.n, rounds=args.rounds,
                seed=args.seed, miss_ratio=args.miss_ratio,
                only_family=args.family)
    if args.json:
        Path(args.json).write_text(
            json.dumps(res, ensure_ascii=False, indent=2) + "\n")
    for fam, f in res["families"].items():
        print(f"proto-keytable: bench done family={fam} n={res['n']} "
              f"hit_p50_us={f['hit_p50_us']:.2f} "
              f"hit_p95_us={f['hit_p95_us']:.2f} "
              f"miss_p50_us={f['miss_p50_us']:.2f} "
              f"miss_p95_us={f['miss_p95_us']:.2f} "
              f"cold_p50_us={f['cold_p50_us']:.2f} "
              f"hit_majflt_per_query={f['hit_majflt_per_query']:.3f} "
              f"miss_majflt_per_query={f['miss_majflt_per_query']:.3f}")
    return 0


def _bounded_int(lo: int):
    """argparse type:拒绝小于 lo 的整数(照抄 proto_merged 同名助手,
    本文件不 import 它)。"""
    def parse(v: str) -> int:
        n = int(v)
        if n < lo:
            raise argparse.ArgumentTypeError(f"must be >= {lo}")
        return n
    return parse


def _positive_float(v: str) -> float:
    f = float(v)
    if not (0 < f < float("inf")):
        raise argparse.ArgumentTypeError("must be > 0 and finite")
    return f


def _ratio_float(v: str) -> float:
    # --miss-ratio 是比例,合法域 (0, 1) 开区间;--bits-per-key 的
    # _positive_float 允许 > 1,不共用(review-2256-r2 P3 结转)。
    f = float(v)
    if not (0 < f < 1):
        raise argparse.ArgumentTypeError("must be > 0 and < 1")
    return f


def main(argv=None) -> None:
    ap = argparse.ArgumentParser(prog="proto_keytable")
    sub = ap.add_subparsers(dest="cmd", required=True)
    ps = sub.add_parser("build", help="键表建表(边车归并去重,只量不改)")
    ps.add_argument("--data-dir", required=True, help="数据目录(含各键库)")
    ps.add_argument("--out", required=True, help="表目录(边车写其下 negidx/)")
    ps.add_argument("--limit-sources", type=_bounded_int(1), default=None)
    ps.add_argument("--bits-per-key", type=_positive_float, default=10.0)
    ps.set_defaults(fn=cmd_build)
    pi = sub.add_parser("inspect", help="打印表目录 meta 与各数据文件字节数")
    pi.add_argument("--table", required=True)
    pi.set_defaults(fn=cmd_inspect)
    pv = sub.add_parser("verify", help="四项自证:摘要 / 结构 / 对边车全量对拍 / 误判率")
    pv.add_argument("--table", required=True)
    pv.add_argument("--sidecars", default=None,
                    help="边车目录(缺省 = <table>/negidx)")
    pv.add_argument("--seed", type=int, default=2221)
    pv.add_argument("--json", default=None, help="机读件落盘路径")
    pv.set_defaults(fn=cmd_verify)
    pb = sub.add_parser("bench", help="热查 / 首触 / 缺页量法(任务书 T15 §4.2)")
    pb.add_argument("--table", required=True)
    pb.add_argument("--sidecars", default=None,
                    help="边车目录(缺省 = <table>/negidx,取命中样本)")
    pb.add_argument("--n", type=_bounded_int(1), default=20000)
    pb.add_argument("--miss-ratio", type=_ratio_float, default=0.5)
    pb.add_argument("--rounds", type=_bounded_int(1), default=2)
    pb.add_argument("--seed", type=int, default=2221)
    pb.add_argument("--json", default=None)
    pb.add_argument("--family", default=None, help="只跑一族;缺省全部")
    pb.set_defaults(fn=cmd_bench)
    args = ap.parse_args(argv)
    rc = args.fn(args)
    if rc:
        sys.exit(rc)


if __name__ == "__main__":
    main()
