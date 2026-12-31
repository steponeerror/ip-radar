#!/usr/bin/env python3
"""合并表原型(只量不改,#2221,父票 #2195「提速 100 倍」;设计稿 §5.1 / §8 / §11)。

本文件是合并建表原型的子命令入口;T09–T12(建表、读侧、bench)继续往
同一个文件追加子命令。现有 ``synth``(T07)、``bucket``(T08 第 1 遍)与
``build``(T09 第 2 遍上半 + T10 第 2 遍下半:段轴 / 稀疏索引 / 富化位图 /
成员表 / 段号布隆 / meta 摘要)。

build:顺序读 ``bucket`` 落好的桶目录,逐桶按(起点, 终点, 来源号)排序,
用「全部起点 ∪ (终点 + 1)」去重得到该桶的段起点,追加写 ``starts.u32``
(格式 1 同款:小端 u32,段 = [starts[i], starts[i+1]),末段到 2^32 − 1);
``sparse.idx`` 每 1024 段一项(起点 u32 + 段号 u32,小端,共 8 字节);
``enrich.u8`` 给密集源按段涂位图(每段 ``nb_dense`` 字节,字节内低位在前,
同 ``SegTable.members`` 的读法)。密集源 = ``names.json`` 的 ``base`` 或
``name`` 任一命中 ``--dense-names`` 名单的来源(后者让副本后缀名也能点名,
T12 的 copy1000-b 只传 ≤16 个后缀名即可);超过 ``--max-dense`` 位宽不报错
退出、打 ``fallback=1`` 整体回退全稀疏(生产报错口径归 T18)。终点 + 1 ==
本桶终点 + 1 的裁剪伪边界丢弃(与 T07 丢弃回绕边界同理);若确有记录结束
在桶尾,下一桶读不到以该点开头的记录时补回这个轴点 + 一行全零 enrich
(该段无成员),末桶的 2^32 照旧丢弃。桶位宽 ``--bucket-bits`` 须与
``bucket --buckets`` 一致:桶文件号超出位宽退 2;位宽给大(桶比声称的
少)由桶内记录归属校验拦下,按坏输入退 1。

成员表三件(设计稿 §3.1 后四行;#2259 / R10-① 改事件归并):把非密集源
每条记录拆成加 / 删事件流(加事件在段起点 ``lo``、删事件在段终点 + 1
``hi + 1``),按段位置逐位置归并,维护每来源的活跃覆盖计数;计数 > 0 的
来源按来源号升序追加写 ``members.u16``(小端 u2;来源号是 u16,来源数超过
65,536 退 1——原型硬界,生产处置归 T18);有成员的段号升序追加写
``tseg.u32``(段不跨桶,桶与桶之间全局单调,整文件升序);``toff.u32`` 写前缀和 + 哨兵,共
``n_tseg + 1`` 项,第 i 项 = 第 i 个 tseg 段在 members 里的起始下标,末项
= ``n_members``(读侧 ``members[toff[i]:toff[i+1]]`` 不特判最后一段);
同一来源的重复记录在同段只计一次。段号布隆 ``sbloom.bin`` 用 T06 的
``ipdb._bloom``(``Bloom.sized`` 建好后在建表侧从 ``tseg.u32`` 分块 mmap
读回、numpy uint64 批量置位——``_bloom._bit_positions`` 的 splitmix64 /
(h + i·delta) mod nbits / 位序公式原样照抄成 uint64 运算,自然回卷,与
逐键 ``add`` 同一份位,测试钉等价;纯 Python add 实测约 48 万键/秒,千万
级段号要几分钟,批量版几秒,见 ``_bloom`` docstring 性能段),``_bloom.py``
格式与接口一行不改。最后写 ``meta.json``(format 2,字段清单见设计稿
§3.1 表末行)并按 §5.3 算 ``content_digest`` = 七个数据文件各流式 sha256,
``"<文件名>:<hex>\n"`` 按文件名排序拼起来再 sha256(meta 自身不计);落盘
顺序照 §5.3:七个数据文件各 fsync → meta.json + fsync → fsync 目录,不再
产出过渡件。设计稿 design-scale-1000.md §3.1 / §5.1 / §5.3。

bucket:把记录流按地址前 n_buckets_bits 位(生产 8 位 = 256 个桶)切桶落盘,
写 ``<out>/names.json`` 与 ``<out>/buckets/b0000.u32 …``。桶文件是裸定宽
记录,每条 12 字节、三组小端 ``<u4``(起点、终点、来源号);跨桶的记录
在每个桶里裁成桶内区间 ``[max(st, 桶起点), min(en, 桶终点)]``;来源号 =
建表时的源顺序(在 ``sources`` 序列里的下标,从 0 起);桶号 =
``st >> (32 − n_buckets_bits)``。字节序写死小端,T10 的 content_digest
才与平台无关(设计稿 §5.1 第 1 遍口径)。

synth:读本地现有 v4 源的区间记录,按合成口径(solution-brief「现有 97 源
复制改名到 1,000 份」、design-scale-1000-task Q20「按现有源的占比和大小
分布放大」、Q24「同一 IP 平均落多个源,按最坏算」)复制改名成 N 个源,
两套副本集对应 solution-brief 的 H3:
- copy:原样复制(边界重合的极端);
- jitter:边界扰动副本,每份副本的起点左移、终点右移(只放宽不收窄),
  幅度在一个 /24 内(--jitter-hosts,缺省 256;T12 若发现段数涨幅对幅度
  敏感,再回头加敏感性扫描),副本内按起点升序重排(真实源的前提)。
只打统计,不写任何文件(后面建表的票自己边生成边用),只读数据目录。

读记录与基线段轴复用 backend/ipdb/_segtable.py 现成的 collect_sources() /
_read_records() / _merge_v4_starts()(readonly + lock=False 打开),不重写;
置位数点用 numpy 的 np.bitwise_or.at 位图法。ipdb 的 import 放在函数里,
模块顶层不 import,测试才能替换 load_base_sources。
"""

from __future__ import annotations

import argparse
import hashlib
import json
import mmap
import os
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator

import lmdb
import numpy as np

_BACKEND_DIR = Path(__file__).resolve().parent.parent / "backend"
sys.path.insert(0, str(_BACKEND_DIR))

_POPCOUNT = bytes(bin(x).count("1") for x in range(256))


@dataclass(frozen=True, slots=True)
class SourceRecords:
    """一个源的区间记录(st 升序,en 闭区间终点)。"""

    name: str
    st: np.ndarray  # uint32
    en: np.ndarray  # uint32
    category: str | None
    is_threat: bool
    is_private: bool
    epoch_label: str


def load_base_sources(data_dir, family: str = "v4") -> list[SourceRecords]:
    """读出参与建表的基源的区间记录(只读,不写数据目录)。"""
    if family != "v4":
        raise ValueError(f"proto_merged: family={family!r} 不支持,本票只做 v4(T13 做 v6)")
    os.environ["IP_RADAR_DATA_DIR"] = str(data_dir)
    from ipdb import _segtable

    out: list[SourceRecords] = []
    for spec in _segtable.collect_sources(family):
        st_arr, en_arr, _bad = _segtable._read_records(spec.epoch_dir, 4)
        if not len(st_arr):
            continue
        out.append(SourceRecords(
            name=spec.name,
            st=np.frombuffer(st_arr, dtype=np.uint32),
            en=np.frombuffer(en_arr, dtype=np.uint32),
            category=spec.category,
            is_threat=spec.is_threat,
            is_private=spec.is_private,
            epoch_label=spec.epoch_label,
        ))
    return out


def replicate(
    base: list[SourceRecords], n_sources: int, mode: str, seed: int,
    jitter_hosts: int = 256,
) -> Iterator[SourceRecords]:
    """把基源放大成 n_sources 个副本流(copy 原样共享数组;jitter 边界扰动)。"""
    if not base:
        return
    k, r = divmod(n_sources, len(base))
    for i, s in enumerate(base):
        copies = k + (1 if i < r else 0)
        for j in range(copies):
            name = f"{s.name}__c{j:02d}"
            if mode == "copy":
                yield SourceRecords(
                    name=name, st=s.st, en=s.en, category=s.category,
                    is_threat=s.is_threat, is_private=s.is_private,
                    epoch_label=s.epoch_label,
                )
            else:  # jitter:只放宽不收窄,副本内按起点升序重排
                n = len(s.st)
                rng = np.random.default_rng([seed, i, j])
                u = rng.integers(0, jitter_hosts + 1, size=n).astype(np.int64)
                v = rng.integers(0, jitter_hosts + 1, size=n).astype(np.int64)
                # int64 里做平移,避免无符号下溢/上溢后再 clamp 失效
                st2 = np.maximum(s.st.astype(np.int64) - u, 0).astype(np.uint32)
                en2 = np.minimum(s.en.astype(np.int64) + v, 2**32 - 1).astype(np.uint32)
                order = np.argsort(st2, kind="stable")
                yield SourceRecords(
                    name=name, st=st2[order], en=en2[order],
                    category=s.category, is_threat=s.is_threat,
                    is_private=s.is_private, epoch_label=s.epoch_label,
                )


def count_axis_points(sources, width_bits: int = 32) -> int:
    """位图数段轴点数:全部起点 ∪ (终点+1,回绕丢弃),去重计数。"""
    bitmap = np.zeros(1 << (width_bits - 3), dtype=np.uint8)
    for s in sources:
        idx = [s.st.astype(np.uint64)]
        en1 = s.en.astype(np.uint64) + 1
        idx.append(en1[en1 != (1 << width_bits)])
        for arr in idx:
            shift = (7 - (arr & 7)).astype(np.int64)
            np.bitwise_or.at(
                bitmap, (arr >> 3).astype(np.int64),
                np.left_shift(np.int64(1), shift).astype(np.uint8))
    tbl = np.frombuffer(_POPCOUNT, dtype=np.uint8)
    # 分片累加:整张 tbl[bitmap] 会再物化一份同尺寸临时数组,把峰值 RSS 抬高
    # 一倍(copy 冒烟实测 peak_rss_mb=1197),而本命令打印的 peak_rss_mb 正是后续建表票的预算输入
    step = 1 << 26  # 64 MiB 一片
    return sum(int(tbl[bitmap[i:i + step]].sum()) for i in range(0, len(bitmap), step))


def _merge_axis_base(base: list[SourceRecords]) -> int:
    from ipdb import _segtable

    return len(_segtable._merge_v4_starts(
        [s.st for s in base], [s.en for s in base], np))


@dataclass(frozen=True, slots=True)
class BucketStats:
    sources: int
    records: int  # 切分前的区间条数
    split_records: int  # 切分后写进桶里的三元组个数
    nonempty: int  # 有文件的桶数
    bytes_: int  # = split_records * 12


def write_buckets(sources, out_dir, n_buckets_bits: int = 8, chunk: int = 1 << 21) -> BucketStats:
    """逐源切桶追加写(names.json + buckets/b*.u32),返回统计。

    跨桶记录在每个桶里裁成桶内区间后再写(设计稿 §5.1):每条记录按
    ``st >> (32 − n_buckets_bits)`` 到 ``en >> …`` 展开成逐桶段,裁边后按
    (桶号, 桶内起点) 排序追加。源内 st 升序 + 分片按 st 顺序处理,桶内
    起点自然升序。句柄惰性打开、建表期间常开;写完 flush + fsync 文件
    再 fsync 目录(设计稿 §5.3 落盘顺序)。同一种子同一输入写两次,桶
    文件逐字节相同(T10 摘要可复现的前提)。names.json 最后写:sources
    是生成器,名单要流完才有;最后写也是完成标记——names.json 在就代表
    这轮切桶完整落盘(设计稿 §5.3 里 meta.json 的同款语义)。
    """
    out = Path(out_dir)
    bucket_dir = out / "buckets"
    bucket_dir.mkdir(parents=True, exist_ok=True)
    shift = 32 - n_buckets_bits
    n_buckets = 1 << n_buckets_bits
    span = 1 << shift
    # 分片缺省 2^21 条:每片临时数组约 10 × 8 字节 × chunk ≈ 170 MB,控制峰值 RSS
    stats = {"records": 0, "split_records": 0, "nonempty": 0}
    names: list[dict] = []
    handles: dict[int, object] = {}

    def emit(src_id: int, st: np.ndarray, en: np.ndarray) -> None:
        # 桶号+桶内起点排序不是恒等置换:同一桶会收到后面源的更小起点
        # (源内/分片内升序只是段内保证),所以必须显式排
        # u32 值在 int64 里做桶号与裁边运算,避开 uint64/int64 混算落 float64
        st = st.astype(np.int64)
        en = en.astype(np.int64)
        b0 = st >> shift
        b1 = en >> shift
        lengths = b1 - b0 + 1
        rec = np.repeat(np.arange(len(st), dtype=np.int64), lengths)
        cum = np.concatenate(([0], np.cumsum(lengths[:-1])))
        pos = np.arange(len(rec), dtype=np.int64) - np.repeat(cum, lengths)
        bk = b0[rec] + pos
        bs = bk << shift
        st2 = np.maximum(st[rec], bs)
        en2 = np.minimum(en[rec], bs + span - 1)
        order = np.lexsort((st2, bk))
        bk_s = bk[order]
        edges = np.searchsorted(bk_s, np.arange(n_buckets + 1))
        st2s = st2[order]
        en2s = en2[order]
        for b in np.nonzero(np.diff(edges) > 0)[0]:
            lo, hi = int(edges[b]), int(edges[b + 1])
            tri = np.stack([
                st2s[lo:hi], en2s[lo:hi],
                np.full(hi - lo, src_id, dtype=np.uint32),
            ], axis=1).astype("<u4")
            f = handles.get(int(b))
            if f is None:
                f = open(bucket_dir / f"b{int(b):04d}.u32", "wb")
                handles[int(b)] = f
                stats["nonempty"] += 1
            tri.tofile(f)
            stats["split_records"] += hi - lo

    try:
        for src_id, s in enumerate(sources):
            names.append({
                "name": s.name, "category": s.category,
                "is_threat": s.is_threat, "is_private": s.is_private,
                "epoch_label": s.epoch_label,
                "base": s.name.split("__")[0],
            })
            stats["records"] += len(s.st)
            for i in range(0, len(s.st), chunk):
                emit(src_id, s.st[i:i + chunk], s.en[i:i + chunk])
    finally:
        for f in handles.values():
            f.flush()
            os.fsync(f.fileno())
            f.close()
        if handles:
            dfd = os.open(bucket_dir, os.O_RDONLY)
            try:
                os.fsync(dfd)
            finally:
                os.close(dfd)
    with open(out / "names.json", "w", encoding="utf-8") as f:
        json.dump(names, f, ensure_ascii=False)
        f.flush()
        os.fsync(f.fileno())
    dfd = os.open(out, os.O_RDONLY)
    try:
        os.fsync(dfd)
    finally:
        os.close(dfd)
    return BucketStats(
        sources=len(names), records=stats["records"],
        split_records=stats["split_records"], nonempty=stats["nonempty"],
        bytes_=stats["split_records"] * 12)


def cmd_synth(args) -> int:
    t0 = time.monotonic()
    try:
        base = load_base_sources(args.data, args.family)
    except (OSError, ValueError, lmdb.Error) as e:
        # lmdb.Error 不是 OSError 子类(_base/_hashretention 同款口径),坏数据目录
        # 走 rc=2 而不是 traceback
        print(f"proto-merged: cannot read data dir {args.data}: {e}", file=sys.stderr)
        return 2
    if not base:
        print("proto-merged: no enabled v4 source has records", file=sys.stderr)
        return 2
    base_records = sum(len(s.st) for s in base)
    k, extra = divmod(args.n_sources, len(base))
    head = (f"proto-merged: synth {args.family} mode={args.mode}"
            + (f" jitter_hosts={args.jitter_hosts}" if args.mode == "jitter" else "")
            + f" base_sources={len(base)} base_records={base_records}"
              f" k={k} extra={extra} sources={args.n_sources}")
    print(head)
    base_axis = _merge_axis_base(base)
    check_axis = count_axis_points(base)
    if base_axis != check_axis:
        print(f"proto-merged: self-check mismatch axis_points_base={base_axis}"
              f" axis_points_check={check_axis}", file=sys.stderr)
        return 1
    if args.mode == "copy":
        synth_axis = base_axis  # 副本共用基源数组,边界与基线完全重合
    else:
        synth_axis = count_axis_points(
            replicate(base, args.n_sources, "jitter", args.seed, args.jitter_hosts))
    print(
        f"proto-merged: synth {args.family} axis_points_base={base_axis}"
        f" axis_points_check={check_axis} axis_points_synth={synth_axis}"
        f" peak_rss_mb={_peak_rss_mb():.0f} secs={time.monotonic() - t0:.1f}")
    return 0


def _peak_rss_mb() -> float:
    from ipdb import _segtable

    return _segtable.peak_rss_mb()


def cmd_bucket(args) -> int:
    t0 = time.monotonic()
    out_dir = Path(args.out)
    if out_dir.exists() and any(out_dir.iterdir()):
        print(f"proto-merged: out dir not empty: {out_dir}", file=sys.stderr)
        return 2
    try:
        base = load_base_sources(args.data, args.family)
    except (OSError, ValueError, lmdb.Error) as e:
        print(f"proto-merged: cannot read data dir {args.data}: {e}", file=sys.stderr)
        return 2
    if not base:
        print("proto-merged: no enabled v4 source has records", file=sys.stderr)
        return 2
    if args.n_sources:
        sources = replicate(
            base, args.n_sources, args.mode, args.seed, args.jitter_hosts)
        head = (f"proto-merged: bucket {args.family} mode={args.mode}"
                + (f" jitter_hosts={args.jitter_hosts}" if args.mode == "jitter" else "")
                + f" sources={args.n_sources}")
    else:
        sources = base
        head = f"proto-merged: bucket {args.family} mode=copy base_sources={len(base)}"
    stats = write_buckets(sources, out_dir, n_buckets_bits=args.buckets.bit_length() - 1)
    print(head)
    print(
        f"proto-merged: bucket records={stats.records}"
        f" split_records={stats.split_records} nonempty={stats.nonempty}"
        f" bytes={stats.bytes_} peak_rss_mb={_peak_rss_mb():.0f}"
        f" secs={time.monotonic() - t0:.1f}")
    print(f"proto-merged: bucket out={out_dir.resolve()}")
    return 0


# 设计稿 §3.1 的富源封闭集合(进位图的来源;原型只按名单认,不做覆盖率分类)
_DENSE_DEFAULT_NAMES = (
    "dbip_city", "geolite_city", "ipinfo_lite", "sapics_origin_asn",
    "rir_delegated", "rir_org", "rir_abuse", "sapics_user_country")
_SPARSE_EVERY = 1024


@dataclass(frozen=True, slots=True)
class BuildStats:
    sources: int
    nseg: int  # 段数(= starts.u32 的项数)
    dense: int  # 进位图的来源数
    nb_dense: int  # 每段字节数 = ceil(dense / 8);全稀疏时 0
    fallback: int  # 1 = 密集源超位宽上限,整体回退全稀疏
    files_bytes: int  # 七个数据文件字节和
    n_tseg: int  # 有稀疏成员的段数(= tseg.u32 的项数)
    n_members: int  # members.u16 的项数
    bloom_bytes: int  # sbloom.bin 的字节数(= 14 + nbits / 8)
    max_bucket_records: int  # 最大单桶的记录数(T12 内存预算的输入)


def load_names(bucket_dir) -> list[dict]:
    """读桶目录的来源名单并核对必需键(缺键 = 坏输入,退 1)。"""
    names = json.loads((Path(bucket_dir) / "names.json").read_text(encoding="utf-8"))
    for i, n in enumerate(names):
        # epoch_label 也在必需键里:meta.json 的 epochs 段逐源读它,缺键要在
        # 这里走 ValueError(退 1)而不是后面 KeyError traceback
        for key in ("name", "base", "epoch_label"):
            if key not in n:
                raise ValueError(
                    f"proto-merged: names.json item {i} missing key {key!r}")
    return names


def write_sparse_idx(starts_path, sparse_path, every: int) -> int:
    """给 starts.u32 写稀疏索引(每 every 段一项:起点 u32 + 段号 u32,小端);
    返回项数。第 j 项 = (starts[j*every], j*every)。1024 段 × 4 字节 = 4096,
    一项恰对齐 starts.u32 的第 j 页,段不跨桶,无需过渡页(设计稿 §5.1)。
    空文件(0 段)返回 0 并写空 sparse.idx。
    """
    # fromfile 而不是 mmap:mmap 空文件先抛 ValueError,死分支顶掉真报错;
    # 且异常路径上 frombuffer 持有 mmap 导出指针,finally close 会抛 BufferError
    starts = np.fromfile(starts_path, dtype="<u4")
    nseg = len(starts)
    n_items = (nseg - 1) // every + 1
    if n_items:
        seg = np.arange(n_items, dtype=np.int64) * every
        out = np.empty((n_items, 2), dtype="<u4")
        out[:, 0] = starts[seg]
        out[:, 1] = seg
        out.tofile(sparse_path)
    else:
        Path(sparse_path).write_bytes(b"")
    return n_items


_DATA_FILES = ("starts.u32", "sparse.idx", "enrich.u8", "members.u16",
               "tseg.u32", "toff.u32", "sbloom.bin")


def _bloom_add_many(bloom, keys) -> None:
    """numpy uint64 批量置位,结果与逐键 ``Bloom.add`` 相同:``_bloom
    ._bit_positions`` 的公式原样照抄成 uint64 数组运算——splitmix64 混响、
    delta = h 循环右移 47、(h + i·delta) mod nbits、位序 1 << (7 − (b & 7));
    uint64 加 / 乘 / 移位都按 2^64 自然回卷,接近 2^64 − 1 的键与纯 Python
    整数先 & 2^64−1 再取模同式(测试钉逐字节等价)。``bloom.bits`` 是
    bytearray,``np.frombuffer`` 拿共享视图,``np.bitwise_or.at`` 置位。"""
    h = np.asarray(keys, dtype=np.uint64).copy()
    h += np.uint64(0x9E3779B97F4A7C15)          # splitmix64,与 _bloom._mix64 同
    h ^= h >> np.uint64(30)
    h *= np.uint64(0xBF58476D1CE4E5B9)
    h ^= h >> np.uint64(27)
    h *= np.uint64(0x94D049BB133111EB)
    h ^= h >> np.uint64(31)
    delta = (h >> np.uint64(47)) | (h << np.uint64(17))  # 循环右移 47(LevelDB bloom.cc)
    bits = np.frombuffer(bloom.bits, dtype=np.uint8)
    nbits = np.uint64(bloom.nbits)
    for i in range(bloom.k):
        b = (h + np.uint64(i) * delta) % nbits
        byte = (b >> np.uint64(3)).astype(np.int64)
        mask = np.right_shift(np.uint8(128), (b & np.uint64(7)).astype(np.uint8))
        np.bitwise_or.at(bits, byte, mask)


def write_seg_bloom(tseg_path, out_path, bits_per_key: float = 10.0,
                    k: int = 5) -> dict:
    """从 tseg.u32 灌段号布隆写 sbloom.bin(T06 的 ``ipdb._bloom``,本函数
    只在建表侧加批量灌入,读侧格式不变)。``Bloom.sized`` 要预知键数,段号
    总数先由文件字节数得出;mmap 分块(每块 100 万项)读回转 uint64 批量
    置位。返回 {"bits_per_key", "k", "nbits"}(meta.json 的 bloom 段)。"""
    from ipdb import _bloom

    n = Path(tseg_path).stat().st_size // 4
    bloom = _bloom.Bloom.sized(n, bits_per_key, k)
    if n:
        with open(tseg_path, "rb") as f:
            mm = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
        try:
            step = 1 << 20
            for off in range(0, n, step):
                cnt = min(step, n - off)
                keys = np.frombuffer(mm, dtype="<u4", count=cnt, offset=off * 4)
                _bloom_add_many(bloom, keys.astype(np.uint64))
        finally:
            # frombuffer 持有 mmap 导出指针,先解除再 close;放 finally 是
            # 为了异常路径也解除,否则 mm.close() 自己抛 BufferError 顶掉原
            # 异常(同 write_sparse_idx 注释避开的坑)
            keys = None
            mm.close()
    with open(out_path, "wb") as f:
        f.write(bloom.to_bytes())
        f.flush()
        os.fsync(f.fileno())
    return {"bits_per_key": bits_per_key, "k": k, "nbits": bloom.nbits}


def content_digest(dir_, filenames) -> str:
    """content_digest(设计稿 §5.3):各数据文件流式 sha256,按文件名排序拼
    ``"<文件名>:<hex>\n"`` 再 sha256;meta.json 自身不在名单里。文件名字节
    序排序,摘要与平台字节序无关。"""
    top = hashlib.sha256()
    for name in sorted(filenames):
        h = hashlib.sha256()
        with open(Path(dir_) / name, "rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                h.update(chunk)
        top.update(f"{name}:{h.hexdigest()}\n".encode("ascii"))
    return top.hexdigest()


def _check_toff_u32(n_members: int) -> None:
    """toff.u32 是 u32 前缀和:去重后的成员对总数超 2^32 − 1 时 astype 会
    静默回卷、读侧 members[toff[i]:toff[i+1]] 切错段。抽成小函数是为了
    能直接钉 2^32 这个值域——夹具造不出这么多成员对(与 u16 来源数硬界
    同款,cmd_build 的 except (OSError, ValueError) 接住退 1)。"""
    if n_members > 0xFFFFFFFF:
        raise ValueError(
            f"proto-merged: {n_members} member pairs exceed u32 toff offsets"
            f" (4294967295)")


def build_table(bucket_dir, out_dir, dense_base_names, max_dense: int = 16,
                n_buckets_bits: int = 8) -> tuple[BuildStats, int]:
    """第 2 遍(设计稿 §5.1 + §3.1 后四行):逐桶排序、事件去重算段轴,
    顺序追加写 starts.u32 与 enrich.u8(密集源位图),再写 sparse.idx;
    同循环用「加事件(段起点)/ 删事件(段终点 + 1)」事件归并维护逐源覆盖
    计数(T19 扫段式,不物化 (段号, 来源号) 对),把计数 > 0 的来源号升序
    追加进 members.u16(去重:同一来源的重复记录在同段只计一次),去重后的段号
    写 tseg.u32,members 内偏移写 toff.u32(前缀和 + 哨兵,n_tseg + 1 项);
    循环结束后从 tseg 灌段号布隆 sbloom.bin,最后写 meta.json(含
    content_digest)。来源号是 u16:来源数超过 65,536 抛 ValueError(退 1,
    生产处置归 T18);toff 是 u32:去重后的成员对总数超过 2^32 − 1 同样
    抛 ValueError(原型硬界,位宽本身归 R10)。返回 (统计, 稀疏索引项数)。"""
    t0 = time.monotonic()
    names = load_names(bucket_dir)
    if len(names) > 65536:
        raise ValueError(
            f"proto-merged: {len(names)} sources exceed u16 source ids (65536)")
    dense_want = set(dense_base_names)
    # base 或 name 二者匹配其一:副本按 name 点名(T12 copy1000-b 传 ≤16 个
    # 后缀名),基源按 base 点名;回退判定只数进位图的来源数
    dense_idx = sorted(
        i for i, n in enumerate(names)
        if n["base"] in dense_want or n["name"] in dense_want)
    fallback = 0
    if len(dense_idx) > max_dense:
        # 原型不报错退出,拿全稀疏的读数;生产口径(报错 / 阈值)归 T18
        fallback, dense_idx = 1, []
    dense = len(dense_idx)
    nb_dense = (dense + 7) // 8
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    nseg = 0
    n_tseg = 0
    n_members = 0
    dense_ids = np.array(dense_idx, dtype=np.int64)
    max_bucket_records = 0
    bdir = Path(bucket_dir) / "buckets"
    shift = 32 - n_buckets_bits
    n_buckets = 1 << n_buckets_bits
    pending = None  # 上一桶挂起的桶尾真终点(= 本桶起点);末桶不会挂起
    with open(out / "starts.u32", "wb") as f_starts, \
            open(out / "enrich.u8", "wb") as f_enrich, \
            open(out / "members.u16", "wb") as f_members, \
            open(out / "tseg.u32", "wb") as f_tseg, \
            open(out / "toff.u32", "wb") as f_toff:
        for b in range(n_buckets):
            p = bdir / f"b{b:04d}.u32"
            rec = None
            if p.exists():
                flat = np.fromfile(p, dtype="<u4")
                if flat.size % 3:
                    raise ValueError(f"proto-merged: bucket file not a multiple of 12 bytes: {p}")
                if flat.size:
                    rec = flat.reshape(-1, 3)
                    # 桶内记录必须真的属于桶 b:位宽与 bucket --buckets 不一致
                    # 时(桶比声称的少)静默写坏段轴,这里按坏输入拦下(int64
                    # 里右移,shift=32(bits=0)时得 0 == b,不误报)
                    if ((rec[:, 0].astype(np.int64) >> shift) != b).any() or \
                            ((rec[:, 1].astype(np.int64) >> shift) != b).any():
                        raise ValueError(
                            f"proto-merged: {p.name} holds records outside bucket"
                            f" {b}; --bucket-bits does not match bucket --buckets")
            # 桶尾真终点延续(P1-1,评审 review-2248-r1):en+1 == 桶终点 + 1
            # 一律当裁剪伪边界丢弃,但确有记录结束在桶尾时它是真轴点;本桶
            # 挂起 pending,下一桶没有记录以该点开头(或桶文件缺失)时补回
            prepend = None
            if pending is not None:
                if rec is None or int(rec[:, 0].min()) != pending:
                    prepend = pending
                pending = None
            if rec is None:
                if prepend is None:
                    continue
                # 空桶只补一个轴点 + 全零 enrich 行(该段无任何成员)
                bs = np.array([prepend], dtype="<u4")
                st = en = src = np.empty(0, dtype=np.uint64)
                en1 = np.empty(0, dtype=np.uint64)
            else:
                max_bucket_records = max(max_bucket_records, len(rec))
                order = np.lexsort((rec[:, 2], rec[:, 1], rec[:, 0]))
                st = rec[order, 0]
                en = rec[order, 1]
                src = rec[order, 2]
                # u64 里做终点 + 1,避开 2^32 - 1 的回绕;终点 + 1 == 本桶终点 + 1
                # 的丢弃(T08 裁剪出的桶尾伪边界,延续记录的 st 或上面的补点
                # 会补上;与 T07 丢弃回绕边界同理)
                en1 = en.astype(np.uint64) + 1
                b_end1 = (b + 1) << shift
                if b + 1 < n_buckets and (en1 == b_end1).any():
                    pending = b_end1
                events = np.unique(np.concatenate(
                    [st.astype(np.uint64), en1[en1 != b_end1]]))
                if prepend is not None:
                    events = np.unique(np.concatenate(
                        [events, np.array([prepend], dtype=np.uint64)]))
                bs = events.astype(np.uint32)  # 本桶的段起点,升序去重
            bs.tofile(f_starts)
            nseg_before = nseg
            nseg += len(bs)
            lo = np.searchsorted(bs, st, side="right") - 1
            hi = np.searchsorted(bs, en, side="right") - 1
            span = hi - lo + 1
            total = int(span.sum())
            if not total:
                # 空桶(只补轴点)也要写全零 enrich 行,行数与段数一致
                if nb_dense:
                    np.zeros((len(bs), nb_dense), dtype=np.uint8).tofile(f_enrich)
                continue
            # 密集源位图:只为 dense 源逐源展开覆盖段(T19 扫段式改造的一部分,
            # 不再为成员表物化全量 (段, 源) 对);bitwise_or.at 按 d_pos 升序
            # 逐源置位,与旧算法同序同结果
            if nb_dense:
                buf = np.zeros((len(bs), nb_dense), dtype=np.uint8)
                flatbuf = buf.ravel()
                for d_pos, si in enumerate(dense_idx):
                    m = src == si
                    if not m.any():
                        continue
                    lo_d = lo[m]
                    hi_d = hi[m]
                    span_d = hi_d - lo_d + 1
                    tot_d = int(span_d.sum())
                    cum_d = np.concatenate(([0], np.cumsum(span_d[:-1])))
                    segd = np.repeat(lo_d, span_d) + (
                        np.arange(tot_d, dtype=np.int64) - np.repeat(cum_d, span_d))
                    np.bitwise_or.at(
                        flatbuf, segd * nb_dense + (d_pos >> 3),
                        np.uint8(1 << (d_pos & 7)))
                buf.tofile(f_enrich)
            # 成员表(扫段式,T19 #2259,所有者裁决 R10-①):不再把 (段, 源)
            # 对物化出来 lexsort——jitter1000 最大单桶 27 亿对 ≈ 44 GB 必 OOM
            # (T10 work-log 实测)。改事件归并:每条稀疏记录两枚事件——加事件
            # 在段 lo(覆盖计数 +1)、删事件在段 hi+1(−1);段 [s_k, s_{k+1})
            # 的成员 = 计数 > 0 的来源号(集合语义,同一来源的重复记录同段只
            # 计一次),升序 = flatnonzero 的自然序。rec 已按 (st, en, src) 升序
            # → 加事件流天然有序(lo 单调于 st);删事件流无序(en 只在同 st
            # 内有序,hi+1 不单调),显式稳定排序(位置即段号,searchsorted
            # 一次切批);只在事件位置推进(位置之间
            # 活动集不变),同一 stretch 的段重复同一份成员行。桶内记录已按桶
            # 裁边,活动集每桶独立重建不跨桶;prepend 段无记录覆盖 → 计数恒 0
            # → 自然无成员。段号用全局编号 = 本桶局部号 + nseg_before
            if len(dense_idx):
                m = ~np.isin(src, dense_ids)
                ev_src = src[m]
                ev_add = lo[m].astype(np.int32)
                ev_del = (hi[m] + 1).astype(np.int32)
            else:
                ev_src = src
                ev_add = lo.astype(np.int32)
                ev_del = (hi + 1).astype(np.int32)
            # 删事件落在段号 local_n(桶尾伪终点后)的丢弃:没有段可出。
            # 加事件流天然有序(lo 单调于 st),但 en 只在同 st 内有序 →
            # hi+1 不单调,删事件流必须显式排序(stable 保同位置顺序确定)
            local_n = len(bs)
            dsel = np.flatnonzero(ev_del < local_n)
            dord = np.argsort(ev_del[dsel], kind="stable")
            ev_del = ev_del[dsel][dord]
            ev_src_del = ev_src[dsel][dord]
            change = np.unique(np.concatenate([ev_add, ev_del]))
            # 逐事件位置推进:游标 + 逐位置标量 searchsorted,不把下标数组
            # tolist——jitter1000 大桶事件位置千万级,Python int 列表把常驻
            # 内存顶到 5.1 GB(2026-12-31 实测被 memlock 看门狗杀);改后
            # 常驻 = 事件数组 + change 本体,无 per-位置副本
            if len(change):
                counts = np.zeros(len(names), dtype=np.int32)
                n_src = len(names)
                ai = 0  # 加事件游标:ev_add[ai:] 尚未消费(两流都有序)
                di = 0  # 删事件游标:同上
                for ci in range(len(change)):
                    p = int(change[ci])
                    p_next = int(change[ci + 1]) if ci + 1 < len(change) else local_n
                    a1 = int(np.searchsorted(ev_add, p, side="right"))
                    if a1 > ai:
                        counts += np.bincount(ev_src[ai:a1], minlength=n_src)
                        ai = a1
                    d1 = int(np.searchsorted(ev_del, p, side="right"))
                    if d1 > di:
                        counts -= np.bincount(ev_src_del[di:d1], minlength=n_src)
                        di = d1
                    members = np.flatnonzero(counts)
                    if not members.size:
                        continue
                    row = members.astype("<u2")
                    run = p_next - p
                    # members.u16:stretch 内每段重复同一份成员;分块 tile 控制
                    # 临时数组(每块 ≤ 2^22 项 = 8 MB)
                    w = 0
                    while w < run:
                        c = min(run - w, max(1, (1 << 22) // row.size))
                        np.tile(row, c).tofile(f_members)
                        w += c
                    # tseg:stretch 内每段一项(都有成员);toff:各段成员起始
                    # 下标 = n_members + k×行宽;末哨兵循环外统一写
                    np.arange(nseg_before + p, nseg_before + p_next,
                              dtype="<u4").tofile(f_tseg)
                    (np.arange(run, dtype=np.int64) * row.size
                     + n_members).astype("<u4").tofile(f_toff)
                    n_tseg += run
                    n_members += run * row.size
                # 本桶记录侧临时全放开,下一桶重读:峰值常驻只留事件数组与
                # change(任务书 J6 ≤ 300 MB;不放开则跨桶累计 GB 级)
                del rec, flat, order, st, en, src, en1, lo, hi, span, total
                del ev_src, ev_add, ev_del, ev_src_del, dsel, dord, change
                if members.size:
                    del row
                del counts, members
        _check_toff_u32(n_members)
        np.array([n_members], dtype="<u4").tofile(f_toff)
        for f in (f_starts, f_enrich, f_members, f_tseg, f_toff):
            f.flush()
            os.fsync(f.fileno())
    n_items = write_sparse_idx(out / "starts.u32", out / "sparse.idx", _SPARSE_EVERY)
    with open(out / "sparse.idx", "rb") as f_sparse:
        # write_sparse_idx 用 tofile / write_bytes 写出,自己不 fsync;docstring
        # 「七个数据文件各 fsync」的口径在这里补齐(先例 _segtable._write_fsync)
        os.fsync(f_sparse.fileno())
    if (out / "tseg.u32").stat().st_size // 4 != n_tseg:
        raise ValueError("proto-merged: tseg.u32 item count self-check mismatch")
    bloom = write_seg_bloom(out / "tseg.u32", out / "sbloom.bin")
    files_bytes = sum((out / n).stat().st_size for n in _DATA_FILES)
    dense_set = set(dense_idx)
    meta = {
        "format": 2,
        "family": "v4",
        "names": [n["name"] for n in names],
        "epochs": [n["epoch_label"] for n in names],
        "dense_names": [names[i]["name"] for i in dense_idx],
        "sparse_names": [n["name"] for i, n in enumerate(names)
                         if i not in dense_set],
        "nseg": nseg,
        "nb_dense": nb_dense,
        "n_tseg": n_tseg,
        "n_members": n_members,
        "bloom": bloom,
        "max_dense": max_dense,
        "fallback": fallback,
        "sparse_every": _SPARSE_EVERY,
        "build_seconds": round(time.monotonic() - t0, 2),
        "content_digest": content_digest(out, _DATA_FILES),
    }
    with open(out / "meta.json", "w", encoding="utf-8") as f:
        json.dump(meta, f, ensure_ascii=False)
        f.flush()
        os.fsync(f.fileno())
    dfd = os.open(out, os.O_RDONLY)
    try:
        os.fsync(dfd)
    finally:
        os.close(dfd)
    return BuildStats(
        sources=len(names), nseg=nseg, dense=dense, nb_dense=nb_dense,
        fallback=fallback, files_bytes=files_bytes, n_tseg=n_tseg,
        n_members=n_members,
        bloom_bytes=(out / "sbloom.bin").stat().st_size,
        max_bucket_records=max_bucket_records), n_items


def cmd_build(args) -> int:
    t0 = time.monotonic()
    out_dir = Path(args.out)
    if out_dir.exists() and any(out_dir.iterdir()):
        print(f"proto-merged: out dir not empty: {out_dir}", file=sys.stderr)
        return 2
    bdir = Path(args.buckets)
    if not (bdir / "names.json").is_file():
        print(f"proto-merged: cannot read bucket dir {bdir}: names.json missing",
              file=sys.stderr)
        return 2
    dense_names = [s for s in args.dense_names.split(",") if s]
    bsub = bdir / "buckets"
    if not bsub.is_dir():
        print(f"proto-merged: cannot read bucket dir {bdir}: buckets/ missing",
              file=sys.stderr)
        return 2
    n_buckets = 1 << args.bucket_bits
    overflow = sorted(
        q.name for q in bsub.glob("b*.u32")
        if q.stem[1:].isdigit() and int(q.stem[1:]) >= n_buckets)
    if overflow:
        print(f"proto-merged: bucket file(s) {','.join(overflow[:3])} … exceed"
              f" --bucket-bits {args.bucket_bits} ({n_buckets} buckets);"
              f" pass the --bucket-bits used by bucket",
              file=sys.stderr)
        return 2
    try:
        stats, _n_items = build_table(bdir, out_dir, dense_names, args.max_dense,
                                      n_buckets_bits=args.bucket_bits)
    except (OSError, ValueError) as e:
        # 缺键 / 桶文件长度不是 12 的倍数 / 桶内记录越界 / 来源数超 u16 硬界
        # = 坏输入退 1;目录读不到走上面的 2。中途失败清掉本次新建的输出件,
        # 免得重跑撞「out dir not empty」(进 out 时已确保为空,删这几个名字安全)
        print(f"proto-merged: {e}", file=sys.stderr)
        for name in ("starts.u32", "sparse.idx", "enrich.u8",
                     "members.u16", "tseg.u32", "toff.u32", "sbloom.bin",
                     "meta.json"):
            q = out_dir / name
            if q.exists():
                q.unlink()
        return 1
    print(
        f"proto-merged: build v4 sources={stats.sources} nseg={stats.nseg}"
        f" nb_dense={stats.nb_dense} dense={stats.dense}"
        f" fallback={stats.fallback} sparse={stats.sources - stats.dense}"
        f" n_tseg={stats.n_tseg} n_members={stats.n_members}"
        f" bloom_mib={stats.bloom_bytes / (1 << 20):.1f}"
        f" files_bytes={stats.files_bytes}"
        f" max_bucket_records={stats.max_bucket_records}"
        f" peak_rss_mb={_peak_rss_mb():.0f} secs={time.monotonic() - t0:.1f}")
    digest = json.loads(
        (out_dir / "meta.json").read_text(encoding="utf-8"))["content_digest"]
    print(f"proto-merged: build out={out_dir.resolve()}"
          f" content_digest={digest} sparse_items={_n_items}")
    return 0


def _bounded_int(lo: int, hi: int | None = None):
    """argparse type:[lo, hi] 内的整数(上界可选,由调用点给)。"""
    def parse(v: str) -> int:
        n = int(v)
        if n < lo or (hi is not None and n > hi):
            raise argparse.ArgumentTypeError(
                f"must be in [{lo}, {hi}]" if hi is not None else f"must be >= {lo}")
        return n
    return parse


def _power_of_two(lo: int, hi: int):
    """argparse type:[lo, hi] 内的 2 的幂;上限封住 np.arange(n_buckets+1) 的
    临时数组申请(4294967296 档 = 34 GB),也把打开文件句柄数限制在软限内。"""
    def parse(v: str) -> int:
        n = int(v)
        if n < lo or n > hi or n & (n - 1):
            raise argparse.ArgumentTypeError(f"must be a power of two in [{lo}, {hi}]")
        return n
    return parse


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="proto_merged", description=__doc__.splitlines()[0])
    sub = p.add_subparsers(dest="cmd", required=True)

    ps = sub.add_parser("synth", help="合成 N 源记录流并数合并后段轴点数(只打统计)")
    ps.add_argument("--data", required=True, help="数据目录(含各源 LMDB)")
    ps.add_argument("--family", default="v4", choices=["v4"])
    ps.add_argument("--n-sources", type=_bounded_int(1), default=1000)
    ps.add_argument("--mode", default="copy", choices=["copy", "jitter"])
    # jitter-hosts 允许 0(等价 copy),只禁负数
    ps.add_argument("--jitter-hosts", type=_bounded_int(0), default=256)
    ps.add_argument("--seed", type=_bounded_int(0), default=2221)  # 负数会在 default_rng 里 traceback
    ps.set_defaults(fn=cmd_synth)

    pb = sub.add_parser("bucket", help="第 1 遍:逐源切桶落盘(u32 三元组 + 来源名单)")
    pb.add_argument("--data", required=True, help="数据目录(含各源 LMDB)")
    pb.add_argument("--out", required=True, help="输出目录(已存在且非空则拒绝)")
    pb.add_argument("--family", default="v4", choices=["v4"])
    # 0 = 不复制,直接用基源原名
    pb.add_argument("--n-sources", type=_bounded_int(0), default=1000)
    pb.add_argument("--mode", default="copy", choices=["copy", "jitter"])
    pb.add_argument("--jitter-hosts", type=_bounded_int(0), default=256)
    pb.add_argument("--seed", type=_bounded_int(0), default=2221)
    pb.add_argument("--buckets", type=_power_of_two(1, 1024), default=256)
    pb.set_defaults(fn=cmd_bucket)

    pd = sub.add_parser(
        "build", help="第 2 遍:逐桶排序算段轴,写段轴 / 稀疏索引 / 富化位图 / "
                      "成员表 / 段号布隆 / meta 摘要")
    pd.add_argument("--buckets", required=True, help="bucket 子命令的输出目录(只读)")
    pd.add_argument("--out", required=True, help="输出目录(已存在且非空则拒绝)")
    pd.add_argument("--dense-names", default=",".join(_DENSE_DEFAULT_NAMES),
                    help="逗号分隔的密集源名单(匹配 names.json 的 base 或 name;"
                         "缺省 = 设计稿 §3.1 的八个)")
    pd.add_argument("--max-dense", type=_bounded_int(1), default=16,
                    help="位宽上限;超过打 fallback=1 回退全稀疏")
    pd.add_argument("--bucket-bits", type=_bounded_int(0, 10), default=8,
                    help="桶目录的桶位宽(0–10 对应 1–1024 个桶,须与 "
                         "bucket --buckets 一致;桶文件号超出位宽退 2,位宽给大"
                         "由桶内记录归属校验拦下退 1)")
    pd.set_defaults(fn=cmd_build)

    args = p.parse_args(argv)
    if getattr(args, "fn", None) is cmd_bucket:
        n = args.buckets
        if n & (n - 1):
            p.error(f"--buckets must be a power of two, got {n}")
        args.bucket_bits = n.bit_length() - 1
    return args.fn(args)


if __name__ == "__main__":
    raise SystemExit(main())
