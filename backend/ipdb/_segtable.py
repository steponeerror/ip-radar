"""合并段表(合并段表,#2156 / 父票 #2150;设计 `docs/reports/2026-12-28-arch-review/design-storage.md` §4.1)。

把全部启用源的区间叠成一条段轴:每段记起点(4 / 16 字节)与成员位图(每源 1 位)。
查一次 = 一次二分定位 + 解位图得到「哪些源对这个地址有话可说」;证据行照旧由各源
自己的 LMDB lookup 取,本表只回答「该问谁」,不复制任何证据(哲学 1:证据永不灭失)。

设计附录 C 记下的三件探针教训,落地为纪律:

1. 源库键有两代格式:旧 = 键宽恰为地址宽(4 / 16 字节,end 存在值首段,经
   ``_lmdb._end_int`` 解析);新 = 键尾多 1 字节存前缀长,end = 起点 + 块大小 − 1。
   建表两种都要认(2026-12-28 探针 #2150:旧格式 1,063 条新格式 1,268 万条)。
2. py-lmdb 同路径同进程只允许一个句柄:建表必须走独立子进程
   (``python -m ipdb._segtable --family v4 --out <data_dir>``),不能在注册表
   已开句柄的进程里再 open。
3. 保留地址在 Registry 侧走短路线(``lookup_with_input`` 返回 ``inp=None``,
   不进 collect),本表不特判保留地址——``members()`` 对任意整数地址都按段轴回答。

开关 ``IP_RADAR_SEGTABLE=1`` 才允许 ``load()`` 返回表,缺省关闭(compose 生效行缺省开,#2221 T24);关闭时返回
``None``,开关关的执行路径与接线前逐字相同;开关开时的查询接线见
``query_skip_names``(a2 / 工单 #2188)。

建表路径用 numpy(``backend/requirements.txt`` 钉版);格式 1 加载路径 stdlib-only
(mmap + bisect + memoryview cast);格式 2 读侧(#2221,父票 #2195 scale-1000,
原型 scripts/proto_merged.py 的 MergedTable 移植)与原型同款引入 numpy:段轴页
与稀疏索引用 ndarray 切片视图。理由有记录支撑(work-log-2221-T11.md 隔离实验:
memoryview.cast 与 np.frombuffer 两版 RSS 同样涨)——涨的是随机访问经预读带进的
映射文件页,不是对象泄漏,靠 drop_pages 的 madvise 归还。
读侧引入 numpy 偏离了本模块原「加载路径 stdlib-only」的纪律,2027-01-01 主会话
裁定与原型同款保留,所有者可推翻(任务书 task-T16.md §4.1 有裁决行)。
"""

from __future__ import annotations

import argparse
import bisect
import json
import logging
import mmap
import os
import shutil
import subprocess
import sys
import threading
import time
from array import array
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from zoneinfo import ZoneInfo

from ipdb._bloom import Bloom  # 公开名缝:测试 monkeypatch st.Bloom 注入第 2 遍失败

# 环境开关名(设计 §7):值 = "1" 才启用;代码缺省关(compose 生效行缺省开,#2221 T24)。
ENV_VAR = "IP_RADAR_SEGTABLE"

# 写侧建表开关(review-T16-writer-r1 P1-2,主会话裁):值 = "1" 才允许
# schedule_upgrade_rebuild / on_task_terminal 排建表,缺省关。它只控制
# 「排建表」;终态钩子的 mark_source_stale 在建表门之前,不受它控制
# (r2 修 review-T16-writer-r2 P0:过期集是读侧守卫裁决 1a)。读侧不受
# 影响(表不存在 = 开关关,T24 R3 口径);但已有格式 1 表的部署开关关
# 后表不再随源刷新重建,跳过收益随源刷新衰减到零(结果仍对:刷新过的
# 源进过期集直问)。缺省关的理由:开发机(与 T19 build 并行)建一次
# v4 实测 1086 s,占 _build_family_now 的 max_wait_s = 1800 s 的 60%;
# 生产(2 核 / 机械盘)时长未量,可能越线——上线前先拿限核读数再由
# 所有者裁开。
BUILD_ENV_VAR = "IP_RADAR_SEGTABLE_BUILD"

_FAMILIES = ("v4", "v6")

# 缺省建表格式(T40 起 = 3,#2221;格式 3 = 成员面四件取代成员表三件,
# 热路径 CPU 4.67 → 3.16 µs,design-members-compress.md §5):CLI 没有
# --format 旗子,缺省即全部新表生效;格式 2 旧表读侧仍认(T41 才删,
# R3),needs_rebuild 据此排升级重建。
FORMAT = 3

# 格式 2 段轴页宽的兑底值:正常路径读 meta["sparse_every"],只在 meta
# 缺键时用(与写侧 T08 的 _SPARSE_EVERY 同值;OCR-2277-1:读侧不写死
# 页宽,缺键兑底只为旧 meta 不炸)。
_SPARSE_EVERY_DEFAULT = 1024

# 密集源封闭名单(#2221 设计稿 §3.1,R1 裁「≤ 10 个」;生产口径 R9 =
# 封闭名单制, rulings-2026-12-31-1433.md 2026-12-31 裁):进 enrich.u8
# 位图的源名白名单,名单外全走稀疏成员表。不认「同名前缀副本」(生产
# 源名单没有 __ 后缀副本);扩名单要过「同数据重跑比对」(哲学 6);
# 「覆盖 ≥ 25% 自动升格」做成 dense_min_coverage 可配、缺省不开,开不
# 开等所有者另裁(T18 任务书 §8 R9)。
DENSE_SOURCE_NAMES = (
    "dbip_city",
    "geolite_city",
    "ipinfo_lite",
    "sapics_origin_asn",
    "rir_delegated",
    "rir_org",
    "rir_abuse",
    "sapics_user_country",
)

# 桶位宽兑底:2^8 = 256 桶。位数与跨桶裁边在 _write_buckets /
# _build_format2 两侧必须一致,meta 落盘 bucket_bits 防读侧误配。
BUCKET_BITS_DEFAULT = 8

# 格式 2 数据文件(content_digest 与逐文件 fsync 的名单;meta.json 不在
# 名单——摘要排除自身,断电口径「数据 fsync → meta → ptr 最后」)
_FORMAT2_FILES = (
    "starts.u32",
    "sparse.idx",
    "enrich.u8",
    "members.u16",
    "tseg.u32",
    "toff.u32",
    "sbloom.bin",
)

# v6 格式 2:段轴拆两列 u64(starts.hi.u64 + starts.lo.u64),其余五件与
# v4 同格式(设计稿 §3.1;digest / fsync 名单照 v4 口径分族)
_FORMAT2_FILES_V6 = (
    "starts.hi.u64",
    "starts.lo.u64",
    "sparse.idx",
    "enrich.u8",
    "members.u16",
    "tseg.u32",
    "toff.u32",
    "sbloom.bin",
)

# 格式 3:成员面四文件(strec.bin / rows.bin / rows.off / blk.off,行字典 +
# 存在位图,ipdb._memberface 的产物)替换成员表三件 members.u16 / tseg.u32 /
# toff.u32;段布隆也由存在位图取代(设计稿 §3 表 F),sbloom.bin 过渡期在
# 目录里暂留、T41 删,所以不进本清单(T39 一审 P2-A)。
# 本清单是 digest 名单(cmd_verify 的仓内唯一消费方,scripts/proto_merged.py);
# fsync 与预热清单由 T38 接线时从登记处取用,不在别处另抄一份(T39 一审 P1-A ④)。
_FORMAT3_FILES = (
    "starts.u32",
    "sparse.idx",
    "enrich.u8",
    "strec.bin",
    "rows.bin",
    "rows.off",
    "blk.off",
)
_FORMAT3_FILES_V6 = (
    "starts.hi.u64",
    "starts.lo.u64",
    "sparse.idx",
    "enrich.u8",
    "strec.bin",
    "rows.bin",
    "rows.off",
    "blk.off",
)

# 成员面四件(T38 写入器产物;设计稿 §3 表 F,布局见 _memberface 模块
# docstring)= 上面登记处清单的后缀段,face 写 / fsync / 读侧分开取用,
# 别和登记处撞名(T39 一审 P1-A 裁决)。格式 3 目录成员表三件暂留
# (格式 3 读者不读它们,T41 删)。
_FORMAT3_FACE_FILES = ("strec.bin", "rows.bin", "rows.off", "blk.off")

# 读侧认识的格式号:字面 (2, 3),不跟 FORMAT 走(T40 把 FORMAT 切 3 后
# 缺省仍要读格式 2 旧表——重建完成前拒读会把全部查询退回逐源直问;
# R3:格式 2 读路径留到 T41 删,那时本常量收成 (3,))。meta.format 高于
# 这里最大值 → ValueError,调用方按族降级(设计稿 §7)。
_FORMATS_READ = (2, 3)
_MASK64 = (1 << 64) - 1

# v6 桶记录与稀疏索引项的 dtype(T13 的 _DT_REC_V6 / _DT_SPARSE_V6;
# numpy 本模块惰性 import,dtype 在用到处构造):
# 桶记录 = 起点 hi/lo、终点 hi/lo、来源号 u16,34 字节一条,桶文件
# b%04d.v6;稀疏索引项 = 起点 hi、起点 lo、段号、保留 0,24 字节一项,
# 末项哨兵 (0, 0, nseg, 0)。

def _dt_rec_v6():
    import numpy as np
    return np.dtype([("sh", "<u8"), ("sl", "<u8"), ("eh", "<u8"),
                     ("el", "<u8"), ("src", "<u2")])


def _dt_sparse_v6():
    import numpy as np
    return np.dtype([("hi", "<u8"), ("lo", "<u8"), ("seg", "<u4"),
                     ("rsvd", "<u4")])


def segtable_enabled() -> bool:
    """开关是否打开(缺省关)。"""
    return os.environ.get(ENV_VAR) == "1"


def segtable_build_enabled() -> bool:
    """写侧建表开关是否打开(缺省关;口径见 BUILD_ENV_VAR)。"""
    return os.environ.get(BUILD_ENV_VAR) == "1"


def table_base(family: str, root: Path) -> Path:
    """某族的段表基名 ``<root>/segtable.<family>``(纪元目录 = ``.<epoch>`` 后缀,仿 LMDB 源库)。"""
    if family not in _FAMILIES:
        raise ValueError(f"unknown family: {family!r}")
    return Path(root) / f"segtable.{family}"


# ---------------------------------------------------------------------------
# 建表
# ---------------------------------------------------------------------------


@dataclass
class SourceSpec:
    """一个参与建表的源(快照,建表子进程内不再碰注册表)。"""

    name: str
    epoch_dir: Path
    epoch_label: str
    disjoint: bool
    category: str | None
    is_threat: bool
    is_private: bool


def collect_sources(family: str) -> list[SourceSpec]:
    """从注册表现算参与建表的启用源:按源名字母排序、剔 0 记录前的候选。

    v4 取 ``_lmdb_base``、v6 取 ``_lmdb6_base``;无该族库的源跳过。
    顺序决定位图位号,必须稳定(字母序),重建才逐字节可复现。
    """
    from ipdb import _registry
    from ipdb import _scan
    from ipdb._sources import _lmdb

    attr = "_lmdb_base" if family == "v4" else "_lmdb6_base"
    out: list[SourceSpec] = []
    for s in sorted(_registry.enabled_sources(), key=lambda s: s.name):
        if family == "v6" and getattr(s, "category", None) == "geo_asn":
            # v6 只建非地理源表(supervisor 裁定 2026-12-28,R1=a:地理/ASN 源体量大、
            # 段表裁「该问谁」的价值在威胁面;全源表是探针对照产物,不进生产开关)。
            continue
        base = getattr(s, attr, None)
        if not base:
            continue
        epoch = _lmdb.read_ptr(Path(base))
        if epoch is None:
            continue
        out.append(
            SourceSpec(
                name=s.name,
                epoch_dir=_lmdb.env_dir(Path(base), epoch),
                epoch_label=str(epoch),
                disjoint=_lmdb.read_disjoint_flag(Path(base), epoch),
                category=getattr(s, "category", None),
                is_threat=_scan._is_threat_source(s),
                is_private=s.name in _registry.private_source_names(),
            )
        )
    return out


def _read_records(epoch_dir: Path, width: int) -> tuple:
    """读一个纪元目录的键 → (起点/终点数组…, 异常条数)。

    两代键格式都认(纪律 1);旧格式 end 解析失败(未知首字节)计异常跳过,
    不中断整表(与探针 extract.py 同口径:anomalous 条数打日志)。
    v4 返回 (起点 array, 终点 array, bad);v6 返回 (起点 hi/lo, 终点 hi/lo, bad)。
    终点存**闭区间原值**(拆回绕在 _build_format2_v6 内做,F1:终点 = 2^128−1
    的记录保留起点、盖到轴尾,与 v4 语义一致,不再整条丢)。
    """
    import lmdb
    from ipdb._sources import _lmdb

    env = lmdb.open(str(epoch_dir), readonly=True, lock=False, subdir=True, max_dbs=2)
    mask = (1 << 64) - 1
    bad = 0
    if width == 4:
        st_arr, en_arr = array("I"), array("I")
        assert st_arr.itemsize == 4, "array('I') 必须是 4 字节"
    else:
        st_lo, en_lo = array("Q"), array("Q")
        st_hi, en_hi = array("Q"), array("Q")
        assert st_lo.itemsize == 8
    try:
        with env.begin() as txn:
            for k, v in txn.cursor():
                if len(k) == width + 1:  # 新格式:start(4/16B) + 前缀长(1B)
                    start = int.from_bytes(k[:width], "big")
                    plen = k[width]
                    end = start + (1 << ((width * 8) - plen)) - 1
                elif len(k) == width:  # 旧格式:end 在值里
                    start = int.from_bytes(k, "big")
                    try:
                        end = _lmdb._end_int(v)
                    except ValueError:
                        bad += 1
                        continue
                else:  # payloads 描述符等非数据键
                    continue
                if width == 4:
                    st_arr.append(start)
                    en_arr.append(end)
                else:
                    st_hi.append(start >> 64)
                    st_lo.append(start & mask)
                    en_hi.append(end >> 64)
                    en_lo.append(end & mask)
    finally:
        env.close()
    if width == 4:
        return st_arr, en_arr, bad
    return st_hi, st_lo, en_hi, en_lo, bad


def _dense_of(names: list[str]) -> list[int]:
    """名字序号 → 密集来源号升序表(进 enrich.u8 位图的源,序 = 来源号序)。"""
    return [i for i, n in enumerate(names) if n in DENSE_SOURCE_NAMES]


def _dense_set_with_fallback(names: list[str]) -> tuple[list[int], bool, int]:
    """密集集生产口径(R8 回退 + R9 封闭名单,rulings-2026-12-31-1433.md;
    v4 / v6 两遍式共用,#2308 修复轮把 T18 口径带到 v6 写侧)。封闭名单
    ∩ 源名单定密集集;位宽超 ``TUNING["max_dense"]`` 整体回退全稀疏
    (全稀疏 = T09 已证逐地址等价路线,读侧零改动;位图加宽只经 TUNING
    显式调,不自动加宽)。返回 ``(dense_idx, fallback, max_dense)``。"""
    dense_idx = _dense_of(names)
    fallback = False
    max_dense = TUNING["max_dense"]
    if len(dense_idx) > max_dense:
        logger.warning(
            "segtable: dense width %d exceeds max_dense %d; "
            "falling back to all-sparse",
            len(dense_idx), max_dense)
        fallback = True
        dense_idx = []
    return dense_idx, fallback, max_dense


def _fadvise_dontneed(epoch_dir: Path) -> None:
    """整源读完即弃页缓存(两遍顺序读的代价控制,§5.1)。data.mdb 缺失
    或 fadvise 不支持都不拦建表(证据已在读出的数组里)。"""
    try:
        fd = os.open(str(epoch_dir / "data.mdb"), os.O_RDONLY)
    except OSError:
        return
    try:
        os.posix_fadvise(fd, 0, 0, os.POSIX_FADV_DONTNEED)
    except OSError:
        pass
    finally:
        os.close(fd)


def _write_buckets(specs: list[SourceSpec], tmp_dir: Path, width: int = 4,
                   n_buckets_bits: int = BUCKET_BITS_DEFAULT) -> dict:
    """第 1 遍(scripts/proto_merged.py 的 write_buckets 移植,§5.1):
    逐源顺序读键库,跨桶记录在每个桶里裁成桶内区间,按 (桶号, 桶内起点)
    排序追加写 ``<tmp_dir>/buckets/b*.u32`` 三元组 (起点, 终点, 来源号)
    或 v6 的 ``b*.v6`` 五元组 (T13 的 _DT_REC_V6,34 字节)。句柄惰性打开、
    建表期间常开;写完 flush + fsync 文件再 fsync 目录
    (§5.3 落盘顺序)。0 记录源剔除后的顺序即来源号(= names 顺序),
    ``_build_format2`` 必须用本函数返回的 kept 列表。分桶键:width=4 取
    起点 >> (32 − bits);width=16 取起点 hi >> (64 − bits)(§5.1:v6 桶
    只切高 64 位,lo 全域)。返回 dict 另带 ``buckets`` = 实际写过记录的
    桶号集合(review-T16-writer-r1 P2-3):第 2 遍对「应有而没有」的桶
    文件报错,并发建表互删桶时不再静默提交缺记录的表。"""
    if width not in (4, 16):
        raise ValueError(f"segtable buckets: width {width} not supported")
    v6 = width == 16
    if v6 and n_buckets_bits == 0:
        # shift_hi = 64:u64 越界移位无定义(T13 评审 r1 P2-1 同款护住直调方)
        raise ValueError("segtable buckets: family v6 needs n_buckets_bits >= 1")
    import numpy as np

    dt_rec_v6 = _dt_rec_v6()
    bucket_dir = Path(tmp_dir) / "buckets"
    bucket_dir.mkdir(parents=True, exist_ok=True)
    shift = (64 if v6 else 32) - n_buckets_bits
    n_buckets = 1 << n_buckets_bits
    span = 1 << (32 - n_buckets_bits)  # 仅 v4 emit 的桶内裁边用(v6 不切 lo)
    ext = "v6" if v6 else "u32"
    # 分片 2^21 条:每片临时数组约 10 × 8 字节 × chunk ≈ 170 MB,控制峰值 RSS
    chunk = 1 << 21
    kept: list[SourceSpec] = []
    bad_total = 0
    n_records = 0
    written_buckets: set[int] = set()
    handles: dict[int, object] = {}

    def emit(src_id: int, st, en) -> None:
        # 桶号+桶内起点排序不是恒等置换:同一桶会收到后面源的更小起点
        # (源内/分片内升序只是段内保证),所以必须显式排;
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
            written_buckets.add(int(b))
            tri = np.stack([
                st2s[lo:hi], en2s[lo:hi],
                np.full(hi - lo, src_id, dtype=np.uint32),
            ], axis=1).astype("<u4")
            f = handles.get(int(b))
            if f is None:
                f = open(bucket_dir / f"b{int(b):04d}.u32", "wb")
                handles[int(b)] = f
            tri.tofile(f)

    def emit_v6(src_id: int, sh, sl, eh, el) -> None:
        # v6 128 位裁边(proto_merged.emit_v6 移植):桶 b 覆盖 hi ∈
        # [b<<shift_hi, (b+1)<<shift_hi − 1]、lo 全域;中间桶整覆盖,边界
        # 桶保留原起点 / 原终点。全 uint64 运算(bits=0 会让移位数 = 位宽,
        # numpy 越界移位无定义,上面已拦)
        b0 = sh >> np.uint64(shift)
        b1 = eh >> np.uint64(shift)
        lengths = (b1 - b0 + 1).astype(np.int64)  # np.repeat 要 int repeats
        rec = np.repeat(np.arange(len(sh), dtype=np.int64), lengths)
        cum = np.concatenate(([0], np.cumsum(lengths[:-1])))
        pos = np.arange(len(rec), dtype=np.int64) - np.repeat(cum, lengths)
        bk = (b0[rec].astype(np.int64) + pos).astype(np.uint64)
        keep_st = bk == b0[rec]
        keep_en = bk == b1[rec]
        st2h = np.where(keep_st, sh[rec], bk << np.uint64(shift))
        st2l = np.where(keep_st, sl[rec], np.uint64(0))
        en2h = np.where(keep_en, eh[rec],
                        ((bk + np.uint64(1)) << np.uint64(shift)) - np.uint64(1))
        en2l = np.where(keep_en, el[rec], np.uint64(_MASK64))
        order = np.lexsort((st2l, st2h, bk))
        bk_s = bk[order]
        edges = np.searchsorted(bk_s, np.arange(n_buckets + 1, dtype=np.uint64))
        st2hs = st2h[order]
        st2ls = st2l[order]
        en2hs = en2h[order]
        en2ls = en2l[order]
        for b in np.nonzero(np.diff(edges) > 0)[0]:
            lo_, hi_ = int(edges[b]), int(edges[b + 1])
            written_buckets.add(int(b))
            rec6 = np.empty(hi_ - lo_, dtype=dt_rec_v6)
            rec6["sh"] = st2hs[lo_:hi_]
            rec6["sl"] = st2ls[lo_:hi_]
            rec6["eh"] = en2hs[lo_:hi_]
            rec6["el"] = en2ls[lo_:hi_]
            rec6["src"] = src_id
            f = handles.get(int(b))
            if f is None:
                f = open(bucket_dir / f"b{int(b):04d}.{ext}", "wb")
                handles[int(b)] = f
            rec6.tofile(f)

    try:
        for spec in specs:
            if v6:
                shi, slo, ehi, elo, bad = _read_records(spec.epoch_dir, 16)
                bad_total += bad
                _fadvise_dontneed(spec.epoch_dir)
                if not len(shi):
                    continue
                src_id = len(kept)
                kept.append(spec)
                n_records += len(shi)
                sh = np.frombuffer(shi, dtype=np.uint64)
                sl = np.frombuffer(slo, dtype=np.uint64)
                eh = np.frombuffer(ehi, dtype=np.uint64)
                el = np.frombuffer(elo, dtype=np.uint64)
                for i in range(0, len(sh), chunk):
                    emit_v6(src_id, sh[i:i + chunk], sl[i:i + chunk],
                            eh[i:i + chunk], el[i:i + chunk])
                continue
            st_arr, en_arr, bad = _read_records(spec.epoch_dir, 4)
            bad_total += bad
            _fadvise_dontneed(spec.epoch_dir)
            if not len(st_arr):
                continue
            src_id = len(kept)
            kept.append(spec)
            st = np.frombuffer(st_arr, dtype=np.uint32)
            en = np.frombuffer(en_arr, dtype=np.uint32)
            n_records += len(st)
            for i in range(0, len(st), chunk):
                emit(src_id, st[i:i + chunk], en[i:i + chunk])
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
    return {"kept": kept, "records": n_records, "bad": bad_total,
            "buckets": written_buckets}


def _bloom_add_many(bloom, keys) -> None:
    """numpy uint64 批量置位,结果与逐键 ``Bloom.add`` 相同:``_bloom
    ._bit_positions`` 的公式原样照抄成 uint64 数组运算——splitmix64 混响、
    delta = h 循环右移 47、(h + i·delta) mod nbits、位序 1 << (7 − (b & 7));
    uint64 加 / 乘 / 移位都按 2^64 自然回卷(测试钉逐字节等价)。
    ``bloom.bits`` 是 bytearray,``np.frombuffer`` 拿共享视图,
    ``np.bitwise_or.at`` 置位。"""
    import numpy as np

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


def _write_sparse_idx(starts_path: Path, sparse_path: Path, every: int) -> int:
    """给 starts.u32 写稀疏索引(每 every 段一项:起点 u32 + 段号 u32,
    小端);返回项数。第 j 项 = (starts[j*every], j*every);读侧 _locate
    一项恰对齐 starts.u32 的第 j 页。空文件(0 段)返回 0 并写空文件。"""
    import numpy as np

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


def _v6_segidx(bs_hi, bs_lo, q_hi, q_lo, side="right") -> "np.ndarray":
    """128 位 searchsorted(T13 的 _v6_segidx 移植,扩 side 参数):对每个
    查询 (hi, lo) 返回「≤(right)/ <(left) 查询的键个数」,**按入参顺序**
    返回——段号 = 个数 − 1。纯 numpy:u64 对没有现成多关键字
    searchsorted,合并后 lexsort((lo, hi)) 稳定排序;键先入队(side=
    right)则同键键在前、计数含相等,查询先入队(left)则不含。"""
    import numpy as np

    n_s, n_q = len(bs_hi), len(q_hi)
    if not n_q:
        return np.zeros(0, dtype=np.int64)
    # 键恒在前、查询恒在后拼接;同键先后用第三排序分量 tie 控制——
    # right = 键先(计数含相等),left = 查询先(不含相等)。前版把 is_q
    # 打在拼接顺序前段,left 分支键/查询身份互换, ranks 全错(equiv
    # 真值 88 万假阳,2027-01-01 T17 自查)。
    ch = np.concatenate([bs_hi, q_hi])
    cl = np.concatenate([bs_lo, q_lo])
    is_q = np.zeros(n_s + n_q, dtype=bool)
    is_q[n_s:] = True
    tie = np.zeros(n_s + n_q, dtype=np.uint8)
    if side != "left":
        tie[n_s:] = 1  # right:同键时键在前
    else:
        tie[:n_s] = 1  # left:同键时查询在前
    order = np.lexsort((tie, cl, ch))
    keys_before = np.cumsum(~is_q[order])
    res = np.empty(n_q, dtype=np.int64)
    res[order[is_q[order]] - n_s] = keys_before[np.flatnonzero(is_q[order])]
    return res


def _write_sparse_idx_v6(starts_hi_path: Path, starts_lo_path: Path,
                         sparse_path: Path, every: int) -> int:
    """v6 稀疏索引(T13 的 write_sparse_idx_v6 移植):每 every 段一项 24 B
    _DT_SPARSE_V6(起点 hi、起点 lo、段号、保留 0),末尾补哨兵
    (0, 0, nseg, 0) 保证读侧二分永远命中一项——(0, 0) 恒 ≤ 任何地址,
    哨兵不进二分名单。返回项数含哨兵(= 页数 + 1)。空文件(0 段)只写哨兵。"""
    import numpy as np

    hi = np.fromfile(starts_hi_path, dtype="<u8")
    lo = np.fromfile(starts_lo_path, dtype="<u8")
    if len(hi) != len(lo):
        raise ValueError("segtable: starts.hi.u64 / starts.lo.u64 length mismatch")
    nseg = len(hi)
    n_pages = (nseg - 1) // every + 1
    seg = np.arange(n_pages, dtype=np.int64) * every
    out = np.zeros(n_pages + 1, dtype=_dt_sparse_v6())
    out["hi"][:n_pages] = hi[seg]
    out["lo"][:n_pages] = lo[seg]
    out["seg"][:n_pages] = seg
    out["seg"][n_pages] = nseg
    out.tofile(sparse_path)
    return n_pages + 1


def _write_seg_bloom(tseg_path: Path, out_path: Path, bits_per_key: float = 10.0,
                     k: int = 5) -> dict:
    """从 tseg.u32 灌段号布隆写 sbloom.bin(T06 的 ``ipdb._bloom``,本函数
    只在建表侧加批量灌入,读侧格式不变)。``Bloom.sized`` 要预知键数,段号
    总数先由文件字节数得出;mmap 分块读回转 uint64 批量置位。返回
    {"bits_per_key", "k", "nbits"}(meta 的 bloom 段)。"""
    # Bloom 用模块级公开名 st.Bloom:测试经它注入第 2 遍失败,验证旧表不损
    import mmap

    import numpy as np

    n = Path(tseg_path).stat().st_size // 4
    bloom = Bloom.sized(n, bits_per_key, k)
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
            # 异常(原型 write_seg_bloom 同款注释避开的坑)
            keys = None
            mm.close()
    with open(out_path, "wb") as f:
        f.write(bloom.to_bytes())
        f.flush()
        os.fsync(f.fileno())
    return {"bits_per_key": bits_per_key, "k": k, "nbits": bloom.nbits}


def _seg_content_digest(dir_, filenames) -> str:
    """content_digest(§5.3):各数据文件流式 sha256,按文件名排序拼
    ``"<文件名>:<hex>\n"`` 再 sha256;meta.json 自身不在名单里。文件名字节
    序排序,摘要与平台字节序无关。"""
    import hashlib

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
    静默回卷、读侧 members[toff[i]:toff[i+1]] 切错段(原型硬界;位宽本身
    归 R10)。"""
    if n_members > 0xFFFFFFFF:
        raise ValueError(
            f"segtable: {n_members} member pairs exceed u32 toff offsets"
            f" (4294967295)")


def _write_face3_and_fsync(out: Path, nseg: int, fsync_names: tuple[str, ...]) -> dict:
    """v4 / v6 共用的 face 格式 3 写入 + 逐件 fsync(review-T38-r1 P3-F
    抽取;成员三件布局同族无关,fsync 名单取各登记处)。fsync 落在
    meta.json 之前(「数据 fsync → meta → ptr」断电口径)。"""
    import numpy as _np

    from ipdb import _memberface
    face = _memberface.write_member_face(
        _np.fromfile(out / "tseg.u32", dtype="<u4"),
        _np.fromfile(out / "toff.u32", dtype="<u4"),
        _np.fromfile(out / "members.u16", dtype="<u2"),
        nseg, out)
    for n in fsync_names:
        with open(out / n, "rb") as f:
            os.fsync(f.fileno())
    return face


def _build_format2(family: str, target: Path, specs: list[SourceSpec],
                   tmp_dir: Path,
                   n_buckets_bits: int = BUCKET_BITS_DEFAULT,
                   written_buckets: set[int] | None = None,
                   face_format: int = FORMAT,
                   t_start: float | None = None) -> dict:
    """第 2 遍 v4(scripts/proto_merged.py 的 build_table 移植,§5.1 + §3.1):
    逐桶排序、事件去重算段轴,顺序追加写 starts.u32 与 enrich.u8(密集源
    位图,每段 ceil(密集数/8) 字节、位序低位在前 ``1 << (d & 7)``),再写
    sparse.idx;同循环用「加事件(段起点)/ 删事件(段终点 + 1)」事件归并
    维护逐源覆盖计数(T19 扫段式,不物化 (段号, 来源号) 对),把计数 > 0
    的来源号升序追加进 members.u16(去重:同一来源的重复记录在同段只计
    一次),去重后的段号写 tseg.u32,members 内偏移写 toff.u32(前缀和 +
    哨兵,n_tseg + 1 项);循环结束后从 tseg 灌段号布隆 sbloom.bin,最后写
    meta.json(含 content_digest)。来源号是 u16:来源数超过 65,536 抛
    ValueError(toff 的 u32 硬界见 _check_toff_u32)。原型不搬的分支:
    names.json(名单由 specs 快照给定);--max-dense / fallback 回退按
    生产口径(R8, rulings-2026-12-31-1433.md)搬进本函数:密集集宽度超
    TUNING["max_dense"] 时整体回退全稀疏,meta 写 fallback 与
    dense_rule(原型阶段的 fallback=1 不退出口径已被它取代)。
    返回 meta dict(已写盘)。"""
    # 字面 (2, 3):FORMAT 已是 3(T40),格式 2 夹具与回滚路径在 T41 之前
    # 还要能显式建格式 2 表
    if face_format not in (2, 3):
        raise ValueError(f"segtable: unsupported face_format {face_format}")
    if family != "v4":
        # v6 不共循环(T13 的 build_table / build_table_v6 同裁:事件归并
        # 热循环里插族分支会把已验证的 v4 路径搅进回归面,两份各自钉测试)
        return _build_format2_v6(family, target, specs, tmp_dir,
                                 n_buckets_bits, written_buckets,
                                 face_format=face_format, t_start=t_start)
    import numpy as np

    t0 = time.monotonic()
    names = [s.name for s in specs]
    if len(names) > 65536:
        raise ValueError(
            f"segtable: {len(names)} sources exceed u16 source ids (65536)")
    dense_idx, fallback, max_dense = _dense_set_with_fallback(names)
    dense = len(dense_idx)
    nb_dense = (dense + 7) // 8
    out = Path(target)
    out.mkdir(parents=True, exist_ok=True)
    nseg = 0
    n_tseg = 0
    n_members = 0
    dense_ids = np.array(dense_idx, dtype=np.int64)
    bdir = Path(tmp_dir) / "buckets"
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
            # P2-3(review-T16-writer-r1):第 1 遍写过的桶文件第 2 遍必须还在;
            # 缺 = 并发建表互删 / 外部干扰,静默当空桶会提交缺记录的表,报错
            if written_buckets is not None and b in written_buckets and not p.exists():
                raise ValueError(
                    f"segtable: bucket file written by pass 1 is missing: {p}")
            rec = None
            if p.exists():
                flat = np.fromfile(p, dtype="<u4")
                if flat.size % 3:
                    raise ValueError(f"segtable: bucket file not a multiple of 12 bytes: {p}")
                if flat.size:
                    rec = flat.reshape(-1, 3)
                    # 桶内记录必须真的属于桶 b:位数与切桶侧不一致时
                    # 静默写坏段轴,这里按坏输入拦下(int64 里右移,
                    # shift=32(bits=0)时得 0 == b,不误报)
                    if ((rec[:, 0].astype(np.int64) >> shift) != b).any() or \
                            ((rec[:, 1].astype(np.int64) >> shift) != b).any():
                        raise ValueError(
                            f"segtable: {p.name} holds records outside bucket {b}")
            # 桶尾真终点延续(P1-1):en+1 == 桶终点 + 1 一律当裁剪伪边界
            # 丢弃,但确有记录结束在桶尾时它是真轴点;本桶挂起 pending,
            # 下一桶没有记录以该点开头(或桶文件缺失)时补回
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
                order = np.lexsort((rec[:, 2], rec[:, 1], rec[:, 0]))
                st = rec[order, 0]
                en = rec[order, 1]
                src = rec[order, 2]
                # u64 里做终点 + 1,避开 2^32 - 1 的回绕;终点 + 1 == 本桶
                # 终点 + 1 的丢弃(T08 裁剪出的桶尾伪边界,延续记录的 st 或
                # 上面的补点会补上;与 T07 丢弃回绕边界同理)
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
            # 密集源位图:只为 dense 源逐源展开覆盖段(不物化全量 (段, 源)
            # 对);bitwise_or.at 按 d_pos 升序逐源置位,与旧算法同序同结果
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
            # 成员表(扫段式,T19 #2259):每条稀疏记录两枚事件——加事件在段
            # lo(覆盖计数 +1)、删事件在段 hi+1(−1);段 [s_k, s_{k+1}) 的
            # 成员 = 计数 > 0 的来源号(集合语义),升序 = flatnonzero 的自然
            # 序。rec 已按 (st, en, src) 升序 → 加事件流天然有序;删事件流
            # (hi+1 不单调)显式稳定排序;只在事件位置推进(位置之间活动集
            # 不变),同一 stretch 的段重复同一份成员行。桶内记录已按桶裁边,
            # 活动集每桶独立重建不跨桶;prepend 段无记录覆盖 → 计数恒 0 →
            # 自然无成员。段号用全局编号 = 本桶局部号 + nseg_before
            if len(dense_idx):
                m = ~np.isin(src, dense_ids)
                ev_src = src[m]
                ev_add = lo[m].astype(np.int32)
                ev_del = (hi[m] + 1).astype(np.int32)
            else:
                ev_src = src
                ev_add = lo.astype(np.int32)
                ev_del = (hi + 1).astype(np.int32)
            # 删事件落在段号 local_n(桶尾伪终点后)的丢弃:没有段可出
            local_n = len(bs)
            dsel = np.flatnonzero(ev_del < local_n)
            dord = np.argsort(ev_del[dsel], kind="stable")
            ev_del = ev_del[dsel][dord]
            ev_src_del = ev_src[dsel][dord]
            change = np.unique(np.concatenate([ev_add, ev_del]))
            # 逐事件位置推进:游标 + 逐位置标量 searchsorted,不把下标数组
            # tolist——大桶事件位置千万级,Python int 列表把常驻内存顶到
            # GB 级(2026-12-31 实测被 memlock 看门狗杀,原型 J6 口径)
            members = np.empty(0, dtype=np.int64)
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
                # change(原型 J6 ≤ 300 MB;不放开则跨桶累计 GB 级)
                del rec, flat, order, st, en, src, en1, lo, hi, span, total
                del ev_src, ev_add, ev_del, ev_src_del, dsel, dord, change
                del counts, members
            else:
                del rec, flat, order, st, en, src, en1, lo, hi, span, total
                del ev_src, ev_add, ev_del, ev_src_del, dsel, dord, change
        _check_toff_u32(n_members)
        np.array([n_members], dtype="<u4").tofile(f_toff)
        for f in (f_starts, f_enrich, f_members, f_tseg, f_toff):
            f.flush()
            os.fsync(f.fileno())
    _write_sparse_idx(out / "starts.u32", out / "sparse.idx", _SPARSE_EVERY_DEFAULT)
    with open(out / "sparse.idx", "rb") as f_sparse:
        # _write_sparse_idx 用 tofile / write_bytes 写出,自己不 fsync;
        # 「七个数据文件各 fsync」的口径在这里补齐
        os.fsync(f_sparse.fileno())
    if (out / "tseg.u32").stat().st_size // 4 != n_tseg:
        raise ValueError("segtable: tseg.u32 item count self-check mismatch")
    bloom = _write_seg_bloom(out / "tseg.u32", out / "sbloom.bin")
    # 成员面格式 3(T38):从刚落盘的格式 2 成员三件读回数组,交
    # T37 的写入器写 4 个 face 文件(转码路径同款;峰值内存 = 三件
    # 文件大小,与 _memberface.transcode 同口径)。写完逐件 fsync,
    # 落在 meta.json 之前(「数据 fsync → meta → ptr」断电口径)。
    face: dict = {}
    if face_format == 3:
        face = _write_face3_and_fsync(out, nseg, _FORMAT3_FILES)
    dense_set = set(dense_idx)
    meta = {
        "format": face_format,
        "family": family,
        "names": names,
        "epochs": [s.epoch_label for s in specs],
        "dense_names": [names[i] for i in dense_idx],
        "sparse_names": [n for i, n in enumerate(names) if i not in dense_set],
        # 密集分类规则如实落盘(R9 = 封闭名单制):读侧与 T19 摘要门按
        # 这个键核对用的是哪条规则,不靠约定。
        "dense_rule": "name-list",
        **({"fallback": True,
            "fallback_reason": (
                f"dense width exceeds TUNING max_dense {max_dense}")}
           if fallback else {}),
        "nseg": nseg,
        "nb_dense": nb_dense,
        "n_dense": dense,
        "n_tseg": n_tseg,
        "n_members": n_members,
        **({"n_rows": face["n_rows"],
            "n_face_pages": face["n_pages"],
            "member_face_bytes": face["bytes"]} if face else {}),
        "bloom": bloom,
        "sparse_every": _SPARSE_EVERY_DEFAULT,
        "bucket_bits": n_buckets_bits,
        "build_seconds": round(time.monotonic() - t0, 2),
        # 整表用时(与 _keytable.build_seconds_total 同名):含第 1 遍
        # 读源切桶与第 2 遍合并,不含提交尾写 ptr(毫秒级)。t_start 由
        # build_family 传(它开头那个 t0);直调本函数时退回本遍 t0,
        # 等于 build_seconds(旧 meta 没这个键 = 短表口径)。
        "build_seconds_total": round(
            time.monotonic() - (t0 if t_start is None else t_start), 2),
        "content_digest": _seg_content_digest(
            out, _FORMAT3_FILES if face_format == 3 else _FORMAT2_FILES),
        "disjoint": [bool(s.disjoint) for s in specs],
        "category": [s.category for s in specs],
        "is_threat": [bool(s.is_threat) for s in specs],
        "is_private": [bool(s.is_private) for s in specs],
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
    return meta


def _build_format2_v6(family: str, target: Path, specs: list[SourceSpec],
                      tmp_dir: Path, n_buckets_bits: int,
                      written_buckets: set[int] | None = None,
                      face_format: int = FORMAT,
                      t_start: float | None = None) -> dict:
    """第 2 遍 v6(scripts/proto_merged.py 的 build_table_v6 移植,T13):
    与 v4 同一套事件归并(T19 扫段式),差异全在 128 位——桶文件 b%04d.v6
    每条 34 B 五元组、段轴拆 starts.hi.u64 + starts.lo.u64、段定位走
    _v6_segidx(128 位 searchsorted)、终点 + 1 带进位;回绕到 (0, 0) 的
    en1(终点 = 2^128−1,F1 轴尾闭区间不造合成轴尾点)与桶尾伪边界
    ((b+1)<<shift_hi, 0) 同 v4 口径丢弃 / 挂起补回;sparse.idx 每项
    24 B 带哨兵。单独立函数不与 v4 共循环(理由见 _build_format2 内的
    分派注释)。meta 比 v4 多 axis_format / sparse_entry_bytes /
    bucket_record 三键。face_format = 3 时 face 写侧与 v4 同段(v6 成员
    三件布局同族无关;T38 一并实现,登记处用 _FORMAT3_FILES_V6)。返回 meta dict(已写盘)。"""
    import numpy as np

    if n_buckets_bits == 0:
        raise ValueError("segtable: family v6 needs n_buckets_bits >= 1")
    # 字面 (2, 3),理由同 _build_format2(T40)
    if face_format not in (2, 3):
        raise ValueError(f"segtable: unsupported face_format {face_format}")
    t0 = time.monotonic()
    names = [s.name for s in specs]
    if len(names) > 65536:
        raise ValueError(
            f"segtable: {len(names)} sources exceed u16 source ids (65536)")
    # R8/R9 生产口径与 v4 同一助手(#2308 修复轮)。回退时 dense_idx 为空,
    # nb_dense = 0、enrich.u8 空文件(不滤空);若密集源占满整桶,桶内
    # 全部成员都属密集位图,稀疏事件流对它们自然全滤空。
    dense_idx, fallback, max_dense = _dense_set_with_fallback(names)
    dense = len(dense_idx)
    nb_dense = (dense + 7) // 8
    out = Path(target)
    out.mkdir(parents=True, exist_ok=True)
    nseg = 0
    n_tseg = 0
    n_members = 0
    dense_ids = np.array(dense_idx, dtype=np.int64)
    dt_rec = _dt_rec_v6()
    dt_sparse = _dt_sparse_v6()
    bdir = Path(tmp_dir) / "buckets"
    shift_hi = 64 - n_buckets_bits
    n_buckets = 1 << n_buckets_bits
    pending = None  # 上一桶挂起的桶尾真终点 (hi, lo);末桶不会挂起
    with open(out / "starts.hi.u64", "wb") as f_hi, \
            open(out / "starts.lo.u64", "wb") as f_lo, \
            open(out / "enrich.u8", "wb") as f_enrich, \
            open(out / "members.u16", "wb") as f_members, \
            open(out / "tseg.u32", "wb") as f_tseg, \
            open(out / "toff.u32", "wb") as f_toff:
        for b in range(n_buckets):
            p = bdir / f"b{b:04d}.v6"
            # P2-3(review-T16-writer-r1)同 v4:第 1 遍写过的桶文件第 2 遍必须还在
            if written_buckets is not None and b in written_buckets \
                    and not p.exists():
                raise ValueError(
                    f"segtable: bucket file written by pass 1 is missing: {p}")
            rec = None
            if p.exists():
                sz = p.stat().st_size
                if sz % dt_rec.itemsize:
                    raise ValueError(
                        f"segtable: bucket file not a multiple of"
                        f" {dt_rec.itemsize} bytes: {p}")
                if sz:
                    rec = np.fromfile(p, dtype=dt_rec)
                    # 桶内记录必须真的属于桶 b(v4 同款防呆:bits 与切桶
                    # 侧不一致时静默写坏段轴)
                    if ((rec["sh"] >> np.uint64(shift_hi)) != b).any() or \
                            ((rec["eh"] >> np.uint64(shift_hi)) != b).any():
                        raise ValueError(
                            f"segtable: {p.name} holds records outside bucket {b}")
            prepend = None
            if pending is not None:
                # 「有记录以 pending 为起点」要逐行比对,不能 hi / lo 各自
                # 取最小再拼对——两最小可能来自不同记录,误判会丢桶尾真
                # 终点的轴点(OCR 2292 第一轮评论 3 同坑;v4 单字段无此问题)
                if rec is None or not ((rec["sh"] == pending[0])
                                       & (rec["sl"] == pending[1])).any():
                    prepend = pending
                pending = None
            if rec is None:
                if prepend is None:
                    continue
                # 空桶只补一个轴点 + 全零 enrich 行(该段无任何成员)
                bs = np.empty(1, dtype=dt_sparse)
                bs["hi"][0], bs["lo"][0] = prepend
                st_h = st_l = en_h = en_l = np.empty(0, dtype=np.uint64)
            else:
                order = np.lexsort((rec["src"], rec["el"], rec["eh"],
                                    rec["sl"], rec["sh"]))
                st_h, st_l = rec["sh"][order], rec["sl"][order]
                en_h, en_l = rec["eh"][order], rec["el"][order]
                src = rec["src"][order]
                # u64 终点 + 1 带进位;en1 回绕到 (0, 0)(终点 = 2^128−1)与
                # 桶尾伪边界 ((b+1)<<shift_hi, 0) 都不进事件(F1 轴尾闭区间;
                # T08 裁剪出的桶尾伪边界由挂起 / 补回机制管,同 v4)。整尾
                # 段本身仍盖到轴尾:hi 按闭终点查,必中末段
                en1l = en_l + np.uint64(1)
                carry = en1l == 0
                en1h = en_h + carry.astype(np.uint64)
                b_end1 = np.uint64(((b + 1) << shift_hi) & _MASK64)
                drop = (en1h == b_end1) & (en1l == 0)
                if b + 1 < n_buckets and drop.any():
                    pending = (int(b_end1), 0)
                ev_h = np.concatenate([st_h, en1h[~drop]])
                ev_l = np.concatenate([st_l, en1l[~drop]])
                if prepend is not None:
                    # dtype 必须显式 u64:Python int 列表会被拼成 int64,
                    # u64 ∪ int64 提升成 float64,真数据 hi≈2^61 会被舍到
                    # 2^9 粒度、段边界静默漂移(T13 评审 r1 P1-1,已复现)
                    ev_h = np.concatenate(
                        [ev_h, np.array([prepend[0]], dtype=np.uint64)])
                    ev_l = np.concatenate(
                        [ev_l, np.array([prepend[1]], dtype=np.uint64)])
                # 128 位排序去重:显式 lexsort((lo, hi)) + 相邻比较,不靠
                # structured 数组的排序语义(与段轴全程只走两个 u64 平行
                # 数组同口径)
                ord2 = np.lexsort((ev_l, ev_h))
                ev_h, ev_l = ev_h[ord2], ev_l[ord2]
                if len(ev_h):
                    keep = np.empty(len(ev_h), dtype=bool)
                    keep[0] = True
                    keep[1:] = ((ev_h[1:] != ev_h[:-1])
                                | (ev_l[1:] != ev_l[:-1]))
                    ev_h, ev_l = ev_h[keep], ev_l[keep]
                bs = np.empty(len(ev_h), dtype=dt_sparse)
                bs["hi"], bs["lo"] = ev_h, ev_l
            bs["hi"].tofile(f_hi)
            bs["lo"].tofile(f_lo)
            nseg_before = nseg
            nseg += len(bs)
            bs_hi, bs_lo = bs["hi"], bs["lo"]
            lo = _v6_segidx(bs_hi, bs_lo, st_h, st_l) - 1
            hi = _v6_segidx(bs_hi, bs_lo, en_h, en_l) - 1
            span = hi - lo + 1
            total = int(span.sum())
            if not total:
                # 空桶(只补轴点)也要写全零 enrich 行,行数与段数一致
                if nb_dense:
                    np.zeros((len(bs), nb_dense), dtype=np.uint8).tofile(f_enrich)
                continue
            # 密集源位图:与 v4 逐行同款算法,只换 128 位的段定位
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
            # 成员表(扫段式,T19 #2259):与 v4 逐行同款;段号是一维 int,
            # 128 位只影响上面 lo / hi 怎么算出来
            if len(dense_idx):
                m = ~np.isin(src, dense_ids)
                ev_src = src[m]
                ev_add = lo[m].astype(np.int32)
                ev_del = (hi[m] + 1).astype(np.int32)
            else:
                ev_src = src
                ev_add = lo.astype(np.int32)
                ev_del = (hi + 1).astype(np.int32)
            # 删事件流不单调(同一起点的多条记录 hi 乱序),显式稳定排序
            local_n = len(bs)
            dsel = np.flatnonzero(ev_del < local_n)
            dord = np.argsort(ev_del[dsel], kind="stable")
            ev_del = ev_del[dsel][dord]
            ev_src_del = ev_src[dsel][dord]
            change = np.unique(np.concatenate([ev_add, ev_del]))
            members = np.empty(0, dtype=np.int64)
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
                    np.arange(nseg_before + p, nseg_before + p_next,
                              dtype="<u4").tofile(f_tseg)
                    (np.arange(run, dtype=np.int64) * row.size
                     + n_members).astype("<u4").tofile(f_toff)
                    n_tseg += run
                    n_members += run * row.size
            # 本桶记录侧临时全放开,下一桶重读(v4 同款;峰值常驻只留
            # 事件数组与 change)
            del rec, order, st_h, st_l, en_h, en_l, src, en1h, en1l
            del lo, hi, span, total
            del ev_src, ev_add, ev_del, ev_src_del, dsel, dord
            # members 在 if len(change) 外有绑定;counts 只在块内建过——
            # 密集源全滤空(change 为空)时无条件 del counts 会
            # UnboundLocalError(OCR-2308-1);change 还要拿来判空,最后删
            del members
            if len(change):
                del counts
            del change
        _check_toff_u32(n_members)
        np.array([n_members], dtype="<u4").tofile(f_toff)
        for f in (f_hi, f_lo, f_enrich, f_members, f_tseg, f_toff):
            f.flush()
            os.fsync(f.fileno())
    _write_sparse_idx_v6(out / "starts.hi.u64", out / "starts.lo.u64",
                         out / "sparse.idx", _SPARSE_EVERY_DEFAULT)
    with open(out / "sparse.idx", "rb") as f_sparse:
        # _write_sparse_idx_v6 用 tofile 写出,自己不 fsync;「各数据文件
        # 各 fsync」的口径在这里补齐(v4 同款注释)
        os.fsync(f_sparse.fileno())
    if (out / "tseg.u32").stat().st_size // 4 != n_tseg:
        raise ValueError("segtable: tseg.u32 item count self-check mismatch")
    bloom = _write_seg_bloom(out / "tseg.u32", out / "sbloom.bin")
    # 成员面格式 3(T38):v6 与 v4 同款(成员三件布局同族无关,face 写
    # 法见 _build_format2 内同段注释;fsync 名单用登记处 _FORMAT3_FILES_V6)
    face: dict = {}
    if face_format == 3:
        face = _write_face3_and_fsync(out, nseg, _FORMAT3_FILES_V6)
    dense_set = set(dense_idx)
    meta = {
        "format": face_format,
        "family": family,
        "axis_format": "hi-lo-u64",
        "sparse_entry_bytes": dt_sparse.itemsize,
        "bucket_record": "<QQQQH",
        "names": names,
        "epochs": [s.epoch_label for s in specs],
        "dense_names": [names[i] for i in dense_idx],
        "sparse_names": [n for i, n in enumerate(names) if i not in dense_set],
        # 密集分类规则如实落盘(R9 = 封闭名单制,与 v4 同键)
        "dense_rule": "name-list",
        **({"fallback": True,
            "fallback_reason": (
                f"dense width exceeds TUNING max_dense {max_dense}")}
           if fallback else {}),
        "nseg": nseg,
        "nb_dense": nb_dense,
        "n_dense": dense,
        "n_tseg": n_tseg,
        "n_members": n_members,
        **({"n_rows": face["n_rows"],
            "n_face_pages": face["n_pages"],
            "member_face_bytes": face["bytes"]} if face else {}),
        "bloom": bloom,
        "sparse_every": _SPARSE_EVERY_DEFAULT,
        "bucket_bits": n_buckets_bits,
        "build_seconds": round(time.monotonic() - t0, 2),
        # 整表用时(同 v4,与 _keytable.build_seconds_total 同名;口径见
        # v4 处注释):meta.json 在本函数落盘。
        "build_seconds_total": round(
            time.monotonic() - (t0 if t_start is None else t_start), 2),
        "content_digest": _seg_content_digest(
            out, _FORMAT3_FILES_V6 if face_format == 3 else _FORMAT2_FILES_V6),
        "disjoint": [bool(s.disjoint) for s in specs],
        "category": [s.category for s in specs],
        "is_threat": [bool(s.is_threat) for s in specs],
        "is_private": [bool(s.is_private) for s in specs],
    }
    with open(out / "meta.json", "w", encoding="utf-8") as f:
        json.dump(meta, f, ensure_ascii=False)
        f.flush()
        os.fsync(f.fileno())
    _fsync_dir(out)
    return meta


def _fsync_dir(p: Path) -> None:
    fd = os.open(str(p), os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def build_family(family: str, out_root: Path, sources: list[SourceSpec] | None = None) -> dict:
    """为一个族建段表并提交(仿源库两段提交:数据落盘 fsync → .ptr 最后)。

    ``sources`` 仅供测试注入;生产走 ``collect_sources``。
    返回 meta dict(同时写进 ``meta.json``)。
    """
    from ipdb._sources import _lmdb

    t0 = time.monotonic()
    specs = sources if sources is not None else collect_sources(family)
    base = table_base(family, out_root)
    epoch = _lmdb.next_epoch(base)
    target = _lmdb.env_dir(base, epoch)
    target.mkdir(parents=True, exist_ok=False)
    committed = False
    try:
        if family == "v4":
            # 格式 2 两遍(#2221 §5.1;scripts/proto_merged.py 的
            # write_buckets / build_table 移植;--max-dense 回退不搬,T18):
            # 先逐源顺序读切桶再逐桶建表;桶目录开头清掉、finally 再删,
            # 失败不留半写产物。桶目录名同 base 前缀,提交尾的旧纪元清理
            # glob 会把它当旧纪元一并删(ignore_errors,与这里 finally
            # 的兜底删除互为冗余,留双保险)。
            tmp_dir = out_root / f"{base.name}.buckets-tmp"
            if tmp_dir.exists():
                shutil.rmtree(tmp_dir)
            try:
                t_read = time.monotonic()
                bstats = _write_buckets(specs, tmp_dir, 4)
                kept = bstats["kept"]
                n_records = bstats["records"]
                bad_total = bstats["bad"]
                t_read = time.monotonic() - t_read
                if bad_total:
                    print(f"# segtable {family}: skipped {bad_total} unparseable old-format rows")
                if not kept:
                    # F3 同口径:没有任何有记录的源在切桶后明确报错,不崩在
                    # IndexError;空纪元目录由 except 分支拆掉。
                    raise ValueError(
                        f"segtable {family}: no enabled source has records; nothing to build"
                    )
                t_build = time.monotonic()
                meta = _build_format2(family, target, kept, tmp_dir,
                                      written_buckets=bstats["buckets"],
                                      t_start=t0)
                t_build = time.monotonic() - t_build
                nseg = int(meta["nseg"])
            finally:
                shutil.rmtree(tmp_dir, ignore_errors=True)
        else:
            # v6 格式 2 两遍,同 v4 口径(注释见上分支):先切桶再逐桶建表。
            # 桶宽 16(高 64 位 >> (64-bits) 切桶,T13 原型同参)
            tmp_dir = out_root / f"{base.name}.buckets-tmp"
            if tmp_dir.exists():
                shutil.rmtree(tmp_dir)
            try:
                t_read = time.monotonic()
                bstats = _write_buckets(specs, tmp_dir, 16)
                kept = bstats["kept"]
                n_records = bstats["records"]
                bad_total = bstats["bad"]
                t_read = time.monotonic() - t_read
                if bad_total:
                    print(f"# segtable {family}: skipped {bad_total} unparseable old-format rows")
                if not kept:
                    # F3 同口径(注释见 v4 分支)。
                    raise ValueError(
                        f"segtable {family}: no enabled source has records; nothing to build"
                    )
                t_build = time.monotonic()
                meta = _build_format2(family, target, kept, tmp_dir,
                                      written_buckets=bstats["buckets"],
                                      t_start=t0)
                t_build = time.monotonic() - t_build
                nseg = int(meta["nseg"])
            finally:
                shutil.rmtree(tmp_dir, ignore_errors=True)
        _lmdb._write_staged(_lmdb.ptr_path(base), str(epoch))
        committed = True
        # 提交完成,裁掉旧纪元目录(仿 _hashretention/_index 切换后清理;只删本表自己的;
        # 容错清理,不因清旧目录失败毁掉已提交的表)
        for d in base.parent.glob(f"{base.name}.*"):
            if d.name != target.name and d.is_dir():
                shutil.rmtree(d, ignore_errors=True)

        total = time.monotonic() - t0
        rss = peak_rss_mb()
        print(
            f"# segtable {family}: format={meta['format']} sources={len(kept)}"
            f" records={n_records} segments={nseg} n_dense={meta['n_dense']}"
            f" n_tseg={meta['n_tseg']} n_members={meta['n_members']}"
            f" read={t_read:.1f}s buckets+build={t_build:.1f}s total={total:.1f}s"
            f" peak_rss={rss:.0f}MB"
        )
        print(f"# committed epoch {epoch} -> {target}")
        return meta
    except BaseException:
        # F3:任何失败(含上句「无记录」守卫)都不留空纪元目录 —— ptr 从未指向它,
        # 同 base 建表被外部串行化,删它安全(仿 _lmdb._commit_lane 的弃提交自删)。
        # 只对提交之前生效(P1-1):_write_staged 返回即已提交,之后出错不清 ——
        # 此时 ptr 已指向新纪元,再删就是悬空指针,load() 会 FileNotFoundError。
        if not committed:
            shutil.rmtree(target, ignore_errors=True)
        raise


def peak_rss_mb() -> float:
    """当前进程峰值常驻内存(MB),读 /proc/self/status(VmHWM)。"""
    try:
        with open("/proc/self/status") as f:
            for line in f:
                if line.startswith("VmHWM:"):
                    return int(line.split()[1]) / 1024.0
    except OSError:
        pass
    return 0.0


# ---------------------------------------------------------------------------
# 加载 + 成员查询(格式 1 stdlib-only;格式 2 用 ndarray,见模块 docstring)
# ---------------------------------------------------------------------------


class SegTable:
    """已加载的段表:``members(ip_int)`` 返回对该地址有区间的源名列表(排序同位图位序)。

    注意:成员 ≠ 判有,证据仍由各源 lookup 给;本表只裁「该问谁」。
    """

    def __init__(self, family: str, meta: dict, dir_: Path):
        self.family = family
        self.names: list[str] = meta["names"]
        self.nseg: int = meta["nseg"]
        self.meta = meta
        self._mmaps: list[mmap.mmap] = []
        self._close_needed = True
        # 格式号:缺键 = 1(全源位图);格式 2 读面见 _init_format2。
        self.format: int = int(meta.get("format", 1))
        # 记录位宽:v4 = 4(IPv4 单 u32),v6 = 16(128 位拆 hi/lo 两列);
        # members(ip_int) 等接口按它分派(v6 收 128 位整数)
        self.width: int = 16 if family == "v6" else 4
        # 页计数自检(格式 2;格式 1 恒 0):定位每进一页段轴 +1,
        # 每次真读成员表(tseg / toff / members)+1;格式 3 的成员面
        # 计数走 _row_pages(row_pages_read,与 member_pages 对口径)。
        self._axis_pages = 0
        self._member_pages = 0
        self._row_pages = 0
        if self.format >= 2:
            if self.format == 3:
                self._init_format3(family, dir_)
            else:
                self._init_format2(family, dir_)
            return
        self.nb: int = meta["nb"]
        if family == "v4":
            f = open(dir_ / "starts.u32", "rb")
            self._mmaps.append(f_holder := mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ))
            f.close()
            self._starts = memoryview(f_holder).cast("I")
            if len(self._starts) != self.nseg:
                raise ValueError(
                    f"starts count mismatch: {len(self._starts)} != nseg {self.nseg}"
                )
        else:
            fh = open(dir_ / "starts.hi.u64", "rb")
            mh = mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ)
            fh.close()
            fl = open(dir_ / "starts.lo.u64", "rb")
            ml = mmap.mmap(fl.fileno(), 0, access=mmap.ACCESS_READ)
            fl.close()
            self._mmaps += [mh, ml]
            self._hi = memoryview(mh).cast("Q")
            self._lo = memoryview(ml).cast("Q")
            if len(self._hi) != self.nseg or len(self._lo) != self.nseg:
                raise ValueError(
                    f"starts count mismatch: hi={len(self._hi)} lo={len(self._lo)}"
                    f" != nseg {self.nseg}"
                )
        fb = open(dir_ / "bitmap.u8", "rb")
        mb = mmap.mmap(fb.fileno(), 0, access=mmap.ACCESS_READ)
        fb.close()
        self._mmaps.append(mb)
        self._bm = mb
        if len(self._bm) != self.nseg * self.nb:
            raise ValueError(f"bitmap size mismatch: {len(self._bm)} != {self.nseg}*{self.nb}")

    def _init_common(self, family: str, dir_: Path) -> None:
        """格式 2 / 3 共用的读面前置(格式号守卫由各 _init_formatX 自己做):
        密集源名册、来源号、页宽,以及 _mm / _arr 两个映射小工具。
        数据面用 ndarray 视图与原型同款——T11 隔离实验
        (work-log-2221-T11.md)memoryview.cast 与 np.frombuffer 两版 RSS
        同样涨,涨的是映射文件页,靠 drop_pages 归还(取舍见模块 docstring)。
        """
        import numpy as np

        self.nb_dense: int = int(self.meta["nb_dense"])
        self.dense_names: list[str] = list(self.meta.get("dense_names", []))
        self.sparse_names: list[str] = list(self.meta.get("sparse_names", []))
        # 密集源的来源号 = 名字在 names 里的位置;__init__ 预算,查询不查
        self._dense_ids = [self.names.index(n) for n in self.dense_names]
        # 页宽与写侧 _SPARSE_EVERY 同源:meta 落盘 sparse_every,读侧读它,
        # 不写死(OCR-2277-1:改写侧常量时读侧静默定位到错页)
        self._every = int(self.meta.get("sparse_every", _SPARSE_EVERY_DEFAULT))

        def _mm(name: str, allow_empty: bool = False):
            # allow_empty:0 字节文件合法(全密集源时 members.u16 /
            # tseg.u32 为空;OCR-2290-2):mmap 不了 0 字节文件,回 None
            # 由调用方给空 ndarray;非空路径注册进 _mmaps 统一关
            f = open(dir_ / name, "rb")
            try:
                if allow_empty and f.seek(0, 2) == 0:
                    return None
                m = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
            finally:
                f.close()
            self._mmaps.append(m)
            return m

        def _arr(name: str, dtype: str):
            m = _mm(name, allow_empty=True)
            if m is None:
                return np.frombuffer(b"", dtype=dtype)
            return np.frombuffer(m, dtype=dtype)

        self._mm = _mm
        self._arr = _arr

    def _init_axis_sparse(self, family: str) -> None:
        """段轴 + 富化位图 + sparse.idx 的读面(格式 2 / 3 两格式、v4 /
        v6 两族共用;T38 从 _init_format2 抽出,格式 3 不重复一份族分支)。
        长度自检口径同 _init_format2 的注释(F2 / review-2290-r2 P2-1)。"""
        import numpy as np

        if family == "v4":
            self._starts = self._arr("starts.u32", "<u4")
            if len(self._starts) != self.nseg:
                raise ValueError(
                    f"starts count mismatch: {len(self._starts)} != nseg {self.nseg}"
                )
        else:
            self._starts_hi = self._arr("starts.hi.u64", "<u8")
            self._starts_lo = self._arr("starts.lo.u64", "<u8")
            if len(self._starts_hi) != self.nseg or len(self._starts_lo) != self.nseg:
                raise ValueError(
                    f"starts count mismatch: hi={len(self._starts_hi)}"
                    f" lo={len(self._starts_lo)} != nseg {self.nseg}"
                )
        # nb_dense == 0 时 enrich.u8 不存在,置 None;nseg == 0(nseg *
        # nb_dense = 0)时它是合法的 0 字节文件,mmap 不了,置 None
        # (review-T38-r1 P3-E 对齐)。allow_empty 放行的「恰 0 字节」
        # 也要过同一条长度自检(review-T38-r2 P2-A:nb_dense > 0 且
        # nseg > 0 而 enrich.u8 为 0 字节是半写产物,不能挪到查询路径)
        self._enrich = self._mm("enrich.u8", allow_empty=True) if self.nb_dense else None
        enrich_size = 0 if self._enrich is None else self._enrich.size()
        if self.nb_dense and enrich_size != self.nseg * self.nb_dense:
            raise ValueError(
                f"enrich size mismatch: {enrich_size}"
                f" != nseg {self.nseg} * nb_dense {self.nb_dense}"
            )
        # sparse.idx 读侧按族分派:v4 每项 8 B(起点 u32 + 段号 u32),
        # 拆两个 Python 列表预算好,查询只做 bisect;v6 每项 24 B,键是
        # (hi, lo) 二元组,尾项是段号 = nseg 的哨兵(v4 无哨兵)
        if family == "v4":
            # nseg = 0 时 sparse.idx 是合法 0 字节文件(n_expect = 0;
            # review-T38-r1 P3-E 对齐:与 members / strec 同语义)
            sparse = self._arr("sparse.idx", "<u4")
            n_expect = (self.nseg + self._every - 1) // self._every
            if len(sparse) % 2 or len(sparse) // 2 != n_expect:
                raise ValueError(
                    f"sparse.idx entries mismatch: {len(sparse) // 2}"
                    f" != ceil(nseg {self.nseg} / every {self._every}) = {n_expect}"
                )
            self._sparse_starts = sparse[0::2].tolist()
            self._sparse_segnos = sparse[1::2].tolist()
        else:
            sparse = self._arr("sparse.idx", _dt_sparse_v6())
            n_expect = (self.nseg + self._every - 1) // self._every
            if len(sparse) != n_expect + 1 or int(sparse[-1]["seg"]) != self.nseg:
                raise ValueError(
                    f"sparse.idx entries mismatch: {len(sparse)}"
                    f" != ceil(nseg {self.nseg} / every {self._every}) + 1"
                    f" = {n_expect + 1} (or bad sentinel)"
                )
            body = sparse[:-1]
            self._sparse_keys: list[tuple[int, int]] = list(
                zip(body["hi"].tolist(), body["lo"].tolist()))
            self._sparse_segnos = body["seg"].tolist()

    def _init_format2(self, family: str, dir_: Path) -> None:
        """格式 2 读面(#2221 设计稿 §4.1;原型 MergedTable.__init__ 移植)。

        读侧按族分派(T17):v4 段轴单列 starts.u32、sparse.idx 项 8 B;
v6 段轴两列 starts.hi.u64 + starts.lo.u64、sparse.idx 项 24 B(hi u64
+ lo u64 + 段号 u32 + 保留 u32,尾项为段号 = nseg 的哨兵)。
        """
        # 只认格式 2,不认假想的更高格式(self.format >= 2 会拿格式 2 的代码
        # 去读没定义的布局;needs_rebuild 的口径见 needs_rebuild)。字面比 2
        # 不比 FORMAT(T40 起 FORMAT = 3,比 FORMAT 会把格式 2 旧表全拒掉)
        if self.format != 2:
            raise ValueError(
                f"segtable format {self.format} not supported "
                f"(format-2 reader, read side knows {list(_FORMATS_READ)})")
        self._init_common(family, dir_)
        from ipdb import _bloom

        # 段轴 + 富化 + sparse.idx:格式 2 / 3 共用(T38 抽出)
        self._init_axis_sparse(family)
        self._members = self._arr("members.u16", "<u2")
        if len(self._members) != int(self.meta["n_members"]):
            raise ValueError(
                f"members count mismatch: {len(self._members)}"
                f" != n_members {self.meta['n_members']}"
            )
        self._tseg = self._arr("tseg.u32", "<u4")
        if len(self._tseg) != int(self.meta["n_tseg"]):
            raise ValueError(
                f"tseg count mismatch: {len(self._tseg)} != n_tseg {self.meta['n_tseg']}"
            )
        self._toff = self._arr("toff.u32", "<u4")
        if len(self._toff) != int(self.meta["n_tseg"]) + 1:
            raise ValueError(
                f"toff count mismatch: {len(self._toff)}"
                f" != n_tseg {self.meta['n_tseg']} + 1"
            )
        self._bloom = _bloom.Bloom.from_bytes(self._mm("sbloom.bin"))

    def _init_format3(self, family: str, dir_: Path) -> None:
        """格式 3 读面(T38;布局 = 设计稿 §3 表 F,读法 = §6):段轴 /
        富化 / 稀疏索引照格式 2(_init_common + 同款读法);成员面换
        _memberface 四件——块存在位图精确判未命中(不进布隆、不碰行
        字典),命中只读块首 128 B 位图 + 记录行号 u32 + 行差分序列。
        成员四件(members / tseg / toff)格式 3 不读(目录里暂留,
        T41 删);sbloom.bin 同理不读(close() 的 _bloom 置 None)。
        v6 同支持(T38 一审合并裁决:两族同一格式参数建表与读取,
        段轴 / 稀疏索引读法与格式 2 共用 _init_axis_sparse)。"""
        if self.format != 3:
            raise ValueError(
                f"segtable format {self.format} not supported "
                f"(read side knows {list(_FORMATS_READ)})")
        self._init_common(family, dir_)
        import numpy as np
        from ipdb import _memberface

        self._init_axis_sparse(family)
        # 成员面页宽接线核(候选清单第 1 条):_memberface 写侧页宽写死
        # PAGE_SEGS=1024 不收参数,轴页宽(_every)不一致时位图会错位——
        # 拒载 + 记日志,不静默答错
        if self._every != _memberface.PAGE_SEGS:
            logger.warning(
                "segtable: sparse_every %d != member-face page %d, "
                "format 3 refused",
                self._every, _memberface.PAGE_SEGS)
            raise ValueError(
                f"segtable: sparse_every {self._every} != member-face page"
                f" {_memberface.PAGE_SEGS}")
        # 成员面四件(T37 写入器的布局;读法见 _member_ids_at3)
        # strec.bin 0 字节合法(全密集族没有任何稀疏段,与格式 2 的
        # members.u16 / tseg.u32 同语义):mmap 不了 0 字节文件,给空
        # bytes,位图判读 int.from_bytes(b"") == 0 天然全未命中
        strec_m = self._mm("strec.bin", allow_empty=True)
        self._strec = b"" if strec_m is None else strec_m
        self._rows = self._mm("rows.bin", allow_empty=True)
        # rows.bin 0 字节合法(全密集族 n_tseg = 0,行字典空;review-T38-r1 P1-A):
        # 校验与错误消息都用 rows_len,不直接 len(None)
        rows_len = 0 if self._rows is None else len(self._rows)
        self._rows_off = np.frombuffer(self._mm("rows.off"), dtype="<u4")
        self._blk_off = np.frombuffer(self._mm("blk.off"), dtype="<u4")
        if len(self._rows_off) < 1 or int(self._rows_off[-1]) != rows_len:
            raise ValueError(
                f"segtable: rows.bin size {rows_len}"
                f" != rows.off tail "
                f"{int(self._rows_off[-1]) if len(self._rows_off) else 'none'}")
        n_pages = (self.nseg + _memberface.PAGE_SEGS - 1) // _memberface.PAGE_SEGS
        if (len(self._blk_off) != n_pages + 1
                or int(self._blk_off[0]) != 0
                or int(self._blk_off[-1]) != len(self._strec)):
            raise ValueError(
                f"segtable: blk.off entries {len(self._blk_off)}"
                f" != pages {n_pages} + 1 (or head/tail != strec size"
                f" {len(self._strec)})")
        self._bloom = None

    def axis_pages_read(self) -> int:
        """本进程 _locate 累计读的段轴页数(每次进页 +1,自检用)。"""
        return self._axis_pages

    def member_pages_read(self) -> int:
        """本进程累计真读成员表(tseg / toff / members)的次数(自检用)。"""
        return self._member_pages

    def row_pages_read(self) -> int:
        """格式 3:本进程累计走成员面的次数(命中或未命中都 +1,与格式 2
        的 member_pages 对口径;未命中只碰 strec.bin 一页,不碰行字典)。"""
        return self._row_pages

    def drop_pages(self) -> None:
        """把映射文件的驻留页还给 OS(madvise MADV_DONTNEED;文件只读、
        页干净,再访问自动从 page cache 重缺页,数据不丢)。

        批量随机访问会连带预读把成员表映射顶进 RSS(copy1000-a 映射总量
        ≈ 3.33 GB,其中 members.u16 ≈ 3.08 GB;原型 copy1000 实测 20 万次
        members RSS 线性涨到 3.3 GB,RSS 计入映射文件页),批量消费方
        (对拍 / verify)定期调一次归还。设计节拍每 2000 段(原型
        _DROP_EVERY = 2000);本票读数:每 10 万探针 drop 一次 Max RSS
        1.93 GiB,每 2000 探针重跑读数见工作日志(work-log-2221-T16-reader.md
        r1 修复节)。ACCESS_READ 打开只清本进程页表项,不伤其他读方
        (#2277 评审核过)。
        """
        for m in self._mmaps:
            try:
                m.madvise(mmap.MADV_DONTNEED)
            except (OSError, ValueError):
                pass

    def _locate(self, ip_int: int) -> int | None:
        """格式 2 段轴定位(#2221 设计稿 §4.1;原型 MergedTable.locate 移植):
        稀疏索引找最后一个起点 ≤ 地址的项,它的段号所在页就是答案页——
        稀疏项起点 ≤ 地址,页内二分必中;恒读一页段轴(axis_pages_read
        每次 +1);地址在首段之前只看稀疏索引第 0 项,不碰段轴。

        v6 走 _locate_v6(128 位键,T17):读侧按族分派,不共享循环。
        """
        if self.width == 16:
            return self._locate_v6(ip_int)
        if ip_int > 0xFFFFFFFF:
            raise ValueError("v4 table queried with >32-bit address")
        if not self._sparse_starts or ip_int < self._sparse_starts[0]:
            return None
        j = bisect.bisect_right(self._sparse_starts, ip_int) - 1
        page = self._sparse_segnos[j] // self._every
        base = page * self._every
        page_mv = self._starts[base:base + self._every]  # 末页不完整,切片照常
        idx = bisect.bisect_right(page_mv, ip_int) - 1
        self._axis_pages += 1
        return base + idx

    def _locate_v6(self, ip_int: int) -> int | None:
        """v6 段轴定位(scripts/proto_merged.py 的 MergedTableV6.locate 移植,
        T13):稀疏索引键 = (hi, lo) 二元组,128 位字典序二分;页内二分
        同键序。members(ip_int) 收 128 位整数,越界位宽拒。"""
        if ip_int < 0 or ip_int >> 128:
            raise ValueError(
                f"v6 table queried with out-of-range address: {ip_int}")
        if not self._sparse_keys:
            return None
        qh = ip_int >> 64
        ql = ip_int & _MASK64
        key = (qh, ql)
        if key < self._sparse_keys[0]:
            return None
        j = bisect.bisect_right(self._sparse_keys, key) - 1
        base = self._sparse_segnos[j]
        end = min(base + self._every, self.nseg)
        his = self._starts_hi[base:end]
        los = self._starts_lo[base:end]
        # 手写二分:段轴是两个平行 u64 数组(非 structured),键是
        # (hi, lo) 二元组;bisect 模块不支持复合键。int() 转元素,
        # 不把 np.uint64 漏进比较(T13 同款;uint64 与 Python int 比较
        # 在 ≥ 2^63 处会溢出误判)
        lo_b, hi_b = 0, end - base
        while lo_b < hi_b:
            mid = (lo_b + hi_b) // 2
            if (int(his[mid]), int(los[mid])) <= key:
                lo_b = mid + 1
            else:
                hi_b = mid
        idx = base + lo_b - 1
        if idx < base:
            return None
        self._axis_pages += 1
        return idx

    def _member_ids_at(self, idx: int) -> list[int]:
        """已知段号的成员来源号升序去重(原型 _members_at 移植):富化位图
        行 ∪ 成员表;布隆说有才走成员表,且 tseg 二分必须真命中——布隆
        假阳性只多一次二分,不多回成员。格式 3 走 _member_ids_at3(成
        员面布局不同)。"""
        if self.format == 3:
            return self._member_ids_at3(idx)
        out: set[int] = set()
        if self.nb_dense:
            row = self._enrich[idx * self.nb_dense:(idx + 1) * self.nb_dense]
            for pos, did in enumerate(self._dense_ids):
                if row[pos >> 3] >> (pos & 7) & 1:
                    out.add(did)
        if idx in self._bloom:
            self._member_pages += 1
            i = bisect.bisect_left(self._tseg, idx)
            if i < len(self._tseg) and self._tseg[i] == idx:
                # 元素转 int,不把 np.uint16 漏给调用方(1 << np.uint16 会截断)
                out.update(map(int, self._members[self._toff[i]:self._toff[i + 1]]))
        return sorted(out)

    def _member_ids_at3(self, idx: int) -> list[int]:
        """格式 3 成员面读法(T38;设计稿 §6 读法逐步):富化位图行同
        格式 2;块位图精确判未命中——第 loc 位为 0 直接回空,不碰行字典;
        命中则 j = 位图里 loc 之前的 1 计数,记录行号 = u32@(块首 + 128
        + 4j),行字典解出差分序列得来源号集(页宽 1024 / 存在位图 128 B
        固定见 _memberface;成员轴页宽 _every 是段轴的,两者无关)。"""
        from ipdb import _memberface

        out: set[int] = set()
        if self.nb_dense:
            row = self._enrich[idx * self.nb_dense:(idx + 1) * self.nb_dense]
            for pos, did in enumerate(self._dense_ids):
                if row[pos >> 3] >> (pos & 7) & 1:
                    out.add(did)
        self._row_pages += 1
        page, loc = divmod(idx, _memberface.PAGE_SEGS)
        a = int(self._blk_off[page])
        # 存在位图整页 128 B 当一个小端序整数判(写侧 pres 为 <u8 字、
        # verify 同口径 bitorder="little"):j = 整页里 loc 之前的
        # 1 计数(不是当前 u64 字内的——记录是页全局按段号升序,首版只
        # 数本字内的前缀,位图跨字时行号错位、静默答错别的行,#2221 T38
        # 自测 v6 小表 66/130 两段踩实;T37 verify 页内 unpackbits 同口径)
        full = int.from_bytes(self._strec[a:a + _memberface.PRES_BYTES],
                              "little")
        if not (full >> loc) & 1:
            return sorted(out)
        j = (full & ((1 << loc) - 1)).bit_count()
        rpos = a + _memberface.PRES_BYTES + 4 * j
        rid = int.from_bytes(self._strec[rpos:rpos + 4], "little")
        # 行号越界 = 产物损坏(_init_format3 只验了表级长度);漏过去
        # 会 IndexError 在查询路径上炸,这里给同款 ValueError 语义
        if rid >= len(self._rows_off) - 1:
            raise ValueError(
                f"segtable: member-face row id {rid} out of range"
                f" (rows.off has {len(self._rows_off)} offsets)")
        out.update(_memberface._decode_row(
            self._rows, int(self._rows_off[rid]), int(self._rows_off[rid + 1])))
        return sorted(out)

    def members(self, ip_int: int) -> list[str]:
        """返回对该地址有区间的源名(按建表时的字母序);负数地址抛 ValueError。"""
        if ip_int < 0:
            raise ValueError(f"negative address: {ip_int}")
        if self.format >= 2:
            idx = self._locate(ip_int)
            if idx is None:
                return []
            return [self.names[i] for i in self._member_ids_at(idx)]
        idx = self._find(ip_int)
        if idx is None:
            return []
        row = self._bm[idx * self.nb : (idx + 1) * self.nb]
        return [n for s, n in enumerate(self.names) if row[s >> 3] >> (s & 7) & 1]

    def _find(self, ip_int: int) -> int | None:
        """段轴定位:最后一个起点 ≤ ip 的段号;ip 在首段之前 → None。

        v4 用 bisect(终点+1 即下一段起点,故右端开区间天然成立);
        v6 手写二分(structured 键拆 hi/lo 两个数组)。
        """
        if self.family == "v4":
            if ip_int > 0xFFFFFFFF:
                raise ValueError("v4 table queried with >32-bit address")
            starts = self._starts
            if not len(starts) or ip_int < starts[0]:
                return None
            return bisect.bisect_right(starts, ip_int) - 1
        hi, lo = ip_int >> 64, ip_int & ((1 << 64) - 1)
        his, los = self._hi, self._lo
        n = len(his)
        if not n or (hi, lo) < (his[0], los[0]):
            return None
        lo_b, hi_b = 0, n  # bisect_right on (hi, lo) pairs
        while lo_b < hi_b:
            mid = (lo_b + hi_b) // 2
            if (his[mid], los[mid]) <= (hi, lo):
                lo_b = mid + 1
            else:
                hi_b = mid
        return lo_b - 1

    def close(self) -> None:
        if self._close_needed:
            # 先放掉导出引用,否则 mmap.close() 抛 BufferError;格式 2 的
            # ndarray 视图只需解引用(delattr),格式 1 的 memoryview 要 release
            for attr in ("_starts", "_starts_hi", "_starts_lo", "_hi", "_lo",
                         "_members", "_tseg", "_toff",
                         "_strec", "_rows", "_rows_off", "_blk_off"):
                v = getattr(self, attr, None)
                if v is not None:
                    if isinstance(v, memoryview):
                        v.release()
                    delattr(self, attr)
            # 循环变量 v 本身持最后一个非空属性的引用(格式 2 下是 _toff 的
            # ndarray,np.frombuffer 持 mmap 的 buffer export),循环后也要删
            # (原型 close 同款;OCR-2290-1:少这行首次 close 必关不掉 toff)
            del v
            self._bloom = None   # Bloom 持有 mmap 的 memoryview,先放
            self._enrich = None
            still: list[mmap.mmap] = []
            for m in self._mmaps:
                try:
                    m.close()
                except BufferError:
                    # 外部还持有切片视图(如 pytest 异常 traceback 帧攒着
                    # _locate 的页视图):不炸 close,留到重试或对象析构再收
                    still.append(m)
            self._mmaps = still
            self._close_needed = bool(still)


def load(family: str, root: Path | None = None) -> SegTable | None:
    """加载已建好的段表;开关关 / 读不到 ptr → ``None``(调用方走原路径)。

    ptr 指到的纪元目录缺失 → FileNotFoundError;meta 坏 JSON → JSONDecodeError;
    starts 长度与 meta.nseg 不符 → ValueError(半写产物防线上,F2)。
    """
    if not segtable_enabled():
        return None
    from ipdb import _paths
    from ipdb._sources import _lmdb

    root = Path(root) if root else _paths.data_dir()
    base = table_base(family, root)
    epoch = _lmdb.read_ptr(base)
    if epoch is None:
        return None
    d = _lmdb.env_dir(base, epoch)
    meta = json.loads((d / "meta.json").read_text())
    return SegTable(family, meta, d)


def needs_rebuild(family: str, root: Path | None = None) -> bool:
    """该族是否需要(重)建:ptr 没指到表,或指到的 meta 不是缺省格式
    (字面比 != FORMAT,T40 起 FORMAT = 3:格式 2 旧表虽然读侧还认
    (_FORMATS_READ),但要排一次重建升级到格式 3;格式 3 表不触发;更高的
    格式号照旧触发,调用方降级口径见设计稿 §7)。不比 `not in
    _FORMATS_READ`:读者认 2 之后那样写格式 2 表永远不会被判要升级。

    升级钩子用(#2221 设计稿 §9,R6):master 上已有的格式 1 / 2 表
    照常服务,启动侧据此排一次重建;重建仍走去抖与阀门,不抢查询。
    调用方 = schedule_upgrade_rebuild(启动侧升级钩子,P2-4 订正)。
    """
    from ipdb import _paths
    from ipdb._sources import _lmdb

    root = Path(root) if root else _paths.data_dir()
    base = table_base(family, root)
    epoch = _lmdb.read_ptr(base)
    if epoch is None:
        return True
    meta = json.loads((_lmdb.env_dir(base, epoch) / "meta.json").read_text())
    # 字面比 != FORMAT(T40 起 FORMAT = 3):格式 2 旧表读侧虽还认
    # (_FORMATS_READ),但要排一次重建升级到格式 3;不比 not in
    # _FORMATS_READ,那样写格式 2 表永远不会被判要升级
    return int(meta.get("format", 1)) != FORMAT


# ---------------------------------------------------------------------------
# 终态触发重建(#2175 / 父票 #2150 a1b;设计 §5/§7 步 1 的触发半边;
# 第二轮按评审 F1–F8 重排:钩子只登记 → 计时线程 → 到点串行建表 →
# 等阀门 → 起子进程)
#
# 链路:源任务终态 done(startup._ensure_segtable 注册的终态钩子)→ 登记
# 进待刷新集合并起/顺延去抖计时(10 分钟去抖、自首个待刷新起最长 30 分钟,
# 所有者裁决 R2=a,见 checkpoint-2150.md)→ 计时线程到点串行建两族
# (建表走现成 CLI python -m ipdb._segtable 子进程,纪律 2:独立进程才开
# 得了 LMDB 句柄;起跑前过内存阀门,容量不足就等,不丢弃)→
# build_family 两段提交(.ptr 最后写 = 原子换表;失败时 ptr 从未动,旧表
# 原样)→ 进程内视图原子换新 → 保温收尾 → 释放阀门槽并唤醒源 worker。
# 查询读面已由 a2(#2188)的 query_skip_names 接上;批池经 _epoch_fingerprint
# 纳入本表 .ptr 感知换表,_ensure_fresh_registry 在指纹变化分支里调
# reconcile_all_sources 全源对账(r2 修,review-2192-r1 ②)。
# ---------------------------------------------------------------------------

logger = logging.getLogger(__name__)

# 去抖与最长等待(秒),所有者裁决 R2=a(checkpoint-2150.md): 10 分钟内
# 又有源完成就顺延,自首个待刷新起最长不超过 30 分钟。失败重试也限到这个
# 节奏(通常持续失败最多每 10 分钟一次;若单次建表超过 20 分钟且期间又有
# 新终态把窗口起点定得更早,重试间隔会被压到 10 分钟以内,最坏约 1 分钟
# ——OCR-2177-2,不动语义只如实措辞)。进程重启计时全丢(集合与计时都在
# 内存):重启前完成、未建进表的源要等下一次终态重新计时,可接受。
_REBUILD_DEBOUNCE_S = 600.0
_REBUILD_MAX_WAIT_S = 1800.0
# 轮询步长(计时等待、阀门等待、子进程轮询共用)。
_POLL_S = 1.0
# 关停感知步长(等阀门 + 建表子进程轮询):startup.lifespan 的关停总时限
# 5 秒按条均分给 _background 每一条,检测延迟必须远小于单条预算,1 秒的
# _POLL_S 会让建表中关停大概率报「没停下」(评审 R5),收窄到 0.1 秒。
_SHUTDOWN_STEP_S = 0.1

# 公开测试缝(#2131 同口径:私名补丁基线闸禁 monkeypatch 私名,测试换
# 计时参数 / 建表桩 / 阀门一律 setattr 到这几个公开名;生产路径只读,
# 模块加载后不再写,零额外开销)。max_dense = 密集位图位宽上限(格式 2,
# R8 裁:超限整体回退全稀疏;16 与 R1「≤ 10 个」名单同量级留余量)。
# 过期源布隆三上限(§8 R13;TUNING 在下面引用,须先定义):
_STALE_BLOOM_MAX_BLOCKS = 1 << 20
_STALE_BLOOM_BUDGET_BYTES = 32 << 20
_STALE_BLOOM_MAX_RECORDS = 500_000   # 单源读键上限(§8 R13:实测纯 Python
# 游标 ~6µs/键,3 秒 ≈ 50 万;2027-01-01 主检出真数据 96.2 万键 5.9s、
# 49.6 万键 3.0s 回填。TUNING 可覆盖)
# 长表让路(#2221 T21,设计 §7 规则 2 / §13):上次整表用时超过
# _LONG_BUILD_S 的表,只在「过期源 ≥ 64 / 过期布隆合计 ≥ 32 MiB /
# 夜间低谷窗口」三者之一时整表重建,其余时候按去抖节奏复查(复用
# _requeue_retry,不新增计时状态)。三阈值、窗口、时区与墙钟帽倍数
# 都进 TUNING,读法一律 .get(既有测试整字典替换 TUNING 也不炸)。
_LONG_BUILD_S = 600.0                     # 短表 ≤ 600 秒
_LONG_REBUILD_STALE_MIN = 64              # 「过期源 ≥ 64」也整表重建
_LONG_REBUILD_BLOOM_MIN_BYTES = 32 << 20  # 「过期布隆 ≥ 32 MB」也整表重建
_NIGHT_START = "02:00"                    # 夜间低谷窗口,服务器时区
_NIGHT_END = "06:00"
_NIGHT_TZ = "Europe/Berlin"
# 夜间长表的墙钟帽倍数(§8 R15,推测值):帽 = max(max_wait_s, 倍数 ×
# 上次总用时);防挂死的帽要留,但帽要随表长,生产第一个月的
# build_seconds_total 是校准依据。
_LONG_BUILD_WALL_MULT = 3.0
TUNING = {"debounce_s": _REBUILD_DEBOUNCE_S,
          "max_wait_s": _REBUILD_MAX_WAIT_S,
          "poll_s": _POLL_S,
          "max_dense": 16,
          "stale_bloom_max_blocks": _STALE_BLOOM_MAX_BLOCKS,
          "stale_bloom_max_records": _STALE_BLOOM_MAX_RECORDS,
          "stale_bloom_budget_bytes": _STALE_BLOOM_BUDGET_BYTES,
          "long_build_s": _LONG_BUILD_S,
          "long_rebuild_stale_min": _LONG_REBUILD_STALE_MIN,
          "long_rebuild_bloom_min_bytes": _LONG_REBUILD_BLOOM_MIN_BYTES,
          "night_start": _NIGHT_START,
          "night_end": _NIGHT_END,
          "night_tz": _NIGHT_TZ,
          "long_build_wall_mult": _LONG_BUILD_WALL_MULT}

# 全跳探针阈值(#2337 r2,所有者裁决 2027-01-02):同一族连续这么多条
# 查询全跳(可跳集盖住表内全部源)才做一次全源直问探针。先拍 256,
# 出处 #2337(评审 P0:逐条「全跳 = 表不可用」判据会把合法无覆盖地址
# 误降级);后续按运营轮读数校准。公开测试缝:测试从这里换小值
# (同 GET_VALVE / SPAWN_BUILD 的缝口径,少记私有 patch)。
FULLSKIP_PROBE_STREAK = 256

# 待刷新登记(钩子写、计时线程读;单进程内并发由 _pending_lock 保护):
# 源名集合 + 本窗首个待刷新的 monotonic 时刻 + 当前去抖截止时刻。
_pending_lock = threading.Lock()
_pending: set[str] = set()
_pending_since: float | None = None
_debounce_deadline: float = 0.0
_timer_wake = threading.Event()
_timer_stop = threading.Event()
_timer_thread: threading.Thread | None = None

# family -> 视图缓存 (epoch, SegTable);换表 = 换字典槽(原子),读方拿到的
# 旧表继续可用。旧表不 close:close 会 release memoryview / mmap,并发
# members() 会炸;旧纪元目录已被 build_family 提交尾清掉,Linux 上删文件
# 不影响已开 mmap(inode 活到最后一关),重建频率低(去抖 10 分钟 + 源批
# 间隔),留几个旧 mmap 的代价可忽略。
_view_lock = threading.Lock()
_views: dict[str, tuple] = {}

def ptrs(root: Path | None = None) -> dict:
    """两族段表当前 .ptr 纪元(没建过 → None);批池指纹与保温用。"""
    from ipdb import _paths
    from ipdb._sources import _lmdb

    root = Path(root) if root else _paths.data_dir()
    return {fam: _lmdb.read_ptr(table_base(fam, root)) for fam in _FAMILIES}


def get_view(family: str, root: Path | None = None) -> "SegTable | None":
    """进程内缓存视图:开关关 / 无表 → None;.ptr 换纪元后首次访问原子换新。

    同一纪元反复取不重复 mmap;换表把新表换进缓存槽(旧表见 _views 注释:
    不 close,交由读方自然放手)。查询读面(#2188 a2)与批池对账都经这里
    取表,保证全进程同一纪元只有一份视图。对账先于发布(r2 修,
    review-2192-r1 ③):坏 meta 的视图不进缓存,每次查询重新 load + 对账,
    不会停在坏视图上。
    """
    if not segtable_enabled():
        return None
    from ipdb import _paths
    from ipdb._sources import _lmdb

    root = Path(root) if root else _paths.data_dir()
    epoch = _lmdb.read_ptr(table_base(family, root))
    if epoch is None:
        return None
    with _view_lock:
        hit = _views.get(family)
        if hit is not None and hit[0] == epoch:
            return hit[1]
    t = load(family, root)
    if t is None:
        return None
    # a2(#2188 裁决 1b/1c):换表/进程首取视图后对账一次;先对账后发布
    # (r2 修,review-2192-r1 ③)——对账抛错时视图不入缓存,不会滞留。
    reconcile_view(t)
    # #2337 加固:载入成功留一条 INFO,让 on 臂日志能证明「表加载过」
    # (03:39 bench 全空时 on 臂日志无加载行,加载与否无法取证);
    # r2 修(review-2337-harden P2):挪到对账之后——对账抛错时视图没
    # 入缓存,不能先写「loaded」。
    logger.info("segtable %s: view loaded (format=%d, nseg=%d, names=%d, "
                "face_pages=%s, face_rows=%s)", family, t.format, t.nseg,
                len(t.names), t.meta.get("n_face_pages"), t.meta.get("n_rows"))
    with _view_lock:
        _views[family] = (epoch, t)
    # 恢复记账(OCR-2192-3):只在真正载入新视图的这里清降级;缓存命中
    # 不算恢复——否则 members() 抛错路径每次查询先清再告警,warning 失守。
    _note_recovered(family)
    return t


# --- 查询接线的守卫状态(a2 / 工单 #2188)-------------------------------
#
# 新鲜度守卫(主会话裁决 2026-12-29 05:05,B 案):#2177 的 _pending 在建表
# 开跑前就清空,建表窗口里旧段无标记;守卫 = 进程内「过期源」集合:
# 源重建终态入集(1a)、视图换新/进程首取后全源对账(1b/1c)。查询路径
# 只做集合成员判断,零额外 IO;集合读不出/落后一律留在集里(宁少算)。
# r2 修(review-2192-r1 ①):集合元素 = (族, 源名)——扁平名集会被 v4
# 对账追平洗掉 v6 还落后的同名源(双族洗白)。mark_source_stale 两族各记
# 一条,reconcile_view 只动本族键。
_stale_lock = threading.Lock()
_stale: set[tuple[str, str]] = set()

# 过期源布隆(#2221 T20,设计 §3.3/§5.4):出集前的降级读——计时线程建,
# query_skip_names 先问布隆(说「不在」才跳,说「在」照直问,宁少算);
# 读方换环境即作废(reconcile_view 追平即释放)。记录 = (源, 建时读方
# 环境, Bloom);有效判据 = 环境 is 源当前读方环境(R12);建侧入表用
# build_stale_bloom 实际扫的那把环境(OCR-2320-2:建完重读槽是
# TOCTOU,换源窗口里会拿 A 的布隆配 B 的环境,新块被静默漏查)。
# 上限三把键都可经 TUNING 覆盖(bench/运营轮用;测试整换 TUNING 字典,
# 所以读法一律 .get 带模块常量兜底)。2^20 块是布隆键域硬顶,先数块
# 再灌,不整库展开进内存;v6 /48 块号是 80 位,超 uint64 键域,经
# _fold_block 折进 64 位(布隆是概率结构,折叠只增假阳不生假阴)。
_stale_blooms: dict[tuple[str, str], tuple] = {}


def _interval_of(key, value, width: int):
    """单条记录键 → (起点, 终点) 闭区间;非数据键 / 坏值 → None。
    规则与 ``_read_records`` 逐条同型(两代键格式都认,纪律 1):
    新格式 len == width+1,起点 = 前 width 字节大端、终点按前缀长展开;
    旧格式 len == width,终点 = ``_lmdb._end_int(值)``,解析失败跳。
    T20 用它把源库展开成 /24(v4)或 /48(v6)块号;表建侧仍走
    ``_read_records``,这里只服务布隆建侧,不改表建路径。"""
    if len(key) == width + 1:
        start = int.from_bytes(key[:width], "big")
        plen = key[width]
        return start, start + (1 << ((width * 8) - plen)) - 1
    if len(key) == width:
        from ipdb._sources import _lmdb

        try:
            return int.from_bytes(key, "big"), _lmdb._end_int(value)
        except ValueError:
            return None
    return None


def _block_of(addr_int: int, family: str) -> int:
    """地址整数 → 块号:v4 /24 块 = ip >> 8;v6 /48 块 = addr >> 48
    (80 位)。块粒度 = 设计 §3.3;布隆键域 uint64,入布隆前经
    _fold_block 折进 64 位(见其注释)。"""
    return addr_int >> (8 if family == "v4" else 48)


def _fold_block(block: int) -> int:
    """80 位 v6 /48 块号 → 布隆 uint64 键:``(block & _MASK64) ^ (block >> 64)``。
    折叠只发生在「加进布隆」与「问布隆」两处,两侧同一函数 ⇒ 覆盖块必同键
    (布隆无假阴);不同块折撞概率 n/2^64 量级,只多假阳(说「在」照直问,
    宁少算方向安全)。修 2027-01-01 一审 P0:宽度传 6 使所有 v6 源建成
    空布隆、普通 v6 地址问布隆越 uint64 键域抛 ValueError。"""
    return (block & _MASK64) ^ (block >> 64)


def _blocks_of_env(env, width: int, *, max_records: int,
                   max_blocks: int):
    """读方环境 → 覆盖块号 uint64 数组;任一上限超 → None(不建):
    记录数 > max_records、累计块数 > max_blocks(整段空间不先展开,
    先按区间数块,宁少算)。经 ``env.begin()`` 游标读——环境是源
    _set_reader4/_set_reader6 已开的那把,py-lmdb 3.0.0 禁同进程再
    lmdb.open 同一环境(事实包 §1)。v6(width=16)块号 80 位超 uint64
    键域:逐块经 _fold_block 折进 64 位再灌(修一审 P0);折叠不保序,
    跨块展开走 Python range 逐块折(块区间已被 max_blocks 封顶,≤ 2^20);
    建读两侧同走 _fold_block ⇒ 换折叠函数两侧一起变(钉子
    test_build_and_read_share_fold_function)。"""
    import numpy as np

    shift = 8 if width == 4 else 48
    chunks: list = []
    total = 0
    records = 0
    try:
        with env.begin() as txn:
            for k, v in txn.cursor():
                iv = _interval_of(k, v, width)
                if iv is None:
                    continue
                records += 1
                if records > max_records:
                    return None
                b0, b1 = iv[0] >> shift, iv[1] >> shift
                if b1 - b0 + 1 > max_blocks:
                    return None
                total += b1 - b0 + 1
                if total > max_blocks:
                    return None
                if b1 <= _MASK64:
                    chunks.append(np.arange(b0, b1 + 1, dtype=np.uint64))
                else:
                    # 80 位块号:逐块经 _fold_block 折叠成 uint64(区间长已被上面
                    # max_blocks 拦住,Python 循环代价有界;与读侧同一函数)
                    chunks.append(np.fromiter(
                        (_fold_block(b) for b in range(b0, b1 + 1)),
                        dtype=np.uint64, count=(b1 - b0 + 1)))
    except Exception:
        logger.exception("segtable: stale bloom block scan failed")
        return None
    if not chunks:
        return np.empty(0, dtype=np.uint64)
    return np.concatenate(chunks)


def _reader_env_of(src, family: str):
    """源当前读方环境(_pair4/_pair6[0],_set_readerX 唯一写点);
    形状不对 → None(不建,宁少算)。"""
    pair = getattr(src, "_pair4" if family == "v4" else "_pair6", None)
    if not pair:
        return None
    return pair[0]


def build_stale_bloom(family: str, name: str):
    """给一个过期源建布隆;任一前置不满足回 None(不建,宁少算):
    源不在注册表、无 LMDB 库、读方环境没开、读方开的纪元 ≠ ptr、
    记录数 / 块数超上限。读经源已开的读方环境;Bloom 与表建侧同一
    把(_bloom_add_many 批量灌,bits_per_key=10、k=5 同 _write_seg_bloom)。
    建成打 info 一条(块数 / 字节 / 耗时,运营轮对账用)。
    返回 ``(env, bloom)`` = 实际扫的那把读方环境 + 布隆(OCR-2320-2:
    入表环境不许建完重读槽拿,否则换源窗口里 A 的布隆配 B 的环境、
    新块被静默漏查);扫后复核读方环境与 ptr 未变,变了回 None。"""
    from ipdb import _registry
    from ipdb._sources import _lmdb

    t0 = time.monotonic()
    src = _registry.default.find_source(name)
    if src is None:
        return None
    base = getattr(src, "_lmdb_base" if family == "v4" else "_lmdb6_base",
                   None)
    if not base:
        return None
    env = _reader_env_of(src, family)
    if env is None:
        return None
    cur = _lmdb.read_ptr(Path(base))
    # env 目录名 = "<base 名>.<纪元>"(_lmdb.env_dir);取末段比纪元
    env_epoch = Path(env.path()).name.rsplit(".", 1)[-1]
    if cur is None or env_epoch != str(cur):
        return None   # 读方开的纪元 ≠ ptr:建出来也对不上当前数据
    max_records = TUNING.get("stale_bloom_max_records",
                             _STALE_BLOOM_MAX_RECORDS)
    if env.stat()["entries"] > max_records:
        return None   # 粗筛:entries 含非数据键,exact 数在 _blocks_of_env
    blocks = _blocks_of_env(env, 4 if family == "v4" else 16,
                            max_records=max_records,
                            max_blocks=TUNING.get("stale_bloom_max_blocks",
                                                  _STALE_BLOOM_MAX_BLOCKS))
    if blocks is None:
        return None
    bloom = Bloom.sized(len(blocks), 10.0, 5)
    step = 1 << 20
    for off in range(0, len(blocks), step):
        _bloom_add_many(bloom, blocks[off:off + step])
    # OCR-2320-2 扫后复核:扫描窗口内读方换了环境或 ptr 前进了 →
    # 这把布隆对不上当前读方,不建(宁少算)。
    if _reader_env_of(src, family) is not env:
        return None
    if _lmdb.read_ptr(Path(base)) != cur:
        return None
    logger.info(
        "segtable %s: stale bloom built for %s blocks=%d "
        "bytes=%d read=%.0fms", family, name, len(blocks),
        len(bloom.bits), (time.monotonic() - t0) * 1000.0)
    return (env, bloom)


def _bloom_bytes_locked(family: str | None = None) -> int:
    """_stale_blooms 位字节合计;调用方必须已持 ``_stale_lock``(不可重入,
    stale_bloom_bytes / status 各自锁外进入)。"""
    return sum(len(rec[2].bits) for (f, _n), rec in _stale_blooms.items()
               if family is None or f == family)


def stale_bloom_bytes(family: str | None = None) -> int:
    """过期源布隆占用的位字节数(status 只读数;budget 判据同式)。"""
    with _stale_lock:
        return _bloom_bytes_locked(family)


def ensure_stale_blooms(family: str, root: Path | None = None) -> dict:
    """把该族仍在过期集、且在当前视图里的源批量建布隆(计时线程钩子,
    §2 第 4 条契约;无视图直接空手而回)。已建且仍有效的跳过;预算
    见底剩余源全记 ``"budget"``;建不了的记 ``"build_refused"``。
    单源异常只记账不拖累其余(与 reconcile_view 逐源兜异常同精神)。"""
    view = None
    try:
        view = get_view(family, root)   # 无缓存视图时先取 + 对账
    except Exception:
        logger.exception("segtable %s: stale bloom get_view failed", family)
    if view is None:
        return {"built": [], "skipped": {}, "bytes": 0}
    names = set(view.names)
    with _stale_lock:
        candidates = sorted(n for (f, n) in _stale
                            if f == family and n in names)
    built: list[str] = []
    skipped: dict[str, str] = {}
    for name in candidates:
        src = None
        try:
            from ipdb import _registry
            src = _registry.default.find_source(name)
        except Exception:
            logger.exception("segtable %s: find_source(%s) failed", family,
                             name)
        valid = False
        if src is not None:
            # OCR-2320-3:记录读在锁内(拿快照判有效);失效记录先释放,
            # 重建再被拒也不占预算(P3)。
            with _stale_lock:
                rec = _stale_blooms.get((family, name))
                valid = (rec is not None and rec[0] is src
                         and _reader_env_of(src, family) is rec[1])
                if rec is not None and not valid:
                    _stale_blooms.pop((family, name), None)
        if valid:
            continue   # 已建且读方没换,不重建
        if stale_bloom_bytes() >= TUNING.get("stale_bloom_budget_bytes",
                                             _STALE_BLOOM_BUDGET_BYTES):
            skipped[name] = "budget"
            continue
        try:
            built_pair = build_stale_bloom(family, name)
        except Exception:
            logger.warning("segtable %s: stale bloom build failed for %s",
                           family, name, exc_info=True)
            built_pair = None
        if built_pair is None:
            skipped[name] = "build_refused"
            continue
        env, bloom = built_pair   # 实际扫的那把(OCR-2320-2)
        with _stale_lock:
            _stale_blooms[(family, name)] = (src, env, bloom)
        built.append(name)
    return {"built": built, "skipped": skipped,
            "bytes": stale_bloom_bytes(family)}


def _bloom_says_absent(family: str, name: str, block: int) -> bool:
    """布隆说该块不在(才可跳);记录缺失 / 读方已换环境(环境 is
    判据,R12)→ False = 照直问。锁内调用,零额外 IO。
    问键经 _fold_block 折进 uint64 键域(修一审 P0 / OCR-2320-1:
    v6 /48 块号 80 位,直问 Bloom.__contains__ 越界抛 ValueError;
    与建侧同一折叠 ⇒ 覆盖块必同键,无假阴)。"""
    rec = _stale_blooms.get((family, name))
    if rec is None:
        return False
    src, env, bloom = rec
    return (_reader_env_of(src, family) is env
            and _fold_block(block) not in bloom)

# 按族降级状态(裁决 2):load 抛错退回全源直问,warning 每族每进程一次、
# 恢复 info 一次;只读计数供运营轮与 bench 读(本票不进 /api/db-status)。
_degrade_lock = threading.Lock()
_degraded: set[str] = set()
_degrade_counts: dict[str, int] = {}
# 全跳连续计数(#2337 r2,所有者裁决 2027-01-02:逐条「全跳 = 表不可
# 用」判据作废——地址本就可以无任何源覆盖,8.8.8.8 既有断言即钉此;
# 改成「连续全跳 → 探一次 → 真有源才降级」)。streak = 当前连续全跳数
# (任一查询有成员或有可问源即清零);streak_max = 本进程最大连续值
# (bench 摘要取证用);info_done = 探针无命中(合法无覆盖)的 INFO
# 每进程每族一次。与 _degrade_* 同锁(_degrade_lock)。查询行为在探针
# 之外与改动前完全一致:全跳照跳,零直问。
_fullskip_streak: dict[str, int] = {}
_fullskip_streak_max: dict[str, int] = {}
_fullskip_info_done: set[str] = set()
_fullskip_probe_inflight: set[str] = set()   # 已有线程在探针(OCR-2336-2 三跑:达阈值不 N 探)


def mark_source_stale(name: str) -> None:
    """源重建终态入集(裁决 1a;r2 修:按 (族, 源名) 两族各记一条——
    v4 对账追平不得洗白 v6 还落后的同名源)。"""
    with _stale_lock:
        _stale.add(("v4", name))
        _stale.add(("v6", name))


def reconcile_view(view: "SegTable") -> None:
    """视图换新(含进程首取)后对账(裁决 1b/1c;r2 修:只动本族键,
    元素 = (view.family, 源名)):表内名字逐一比表侧纪元(meta["epochs"])
    与源当前纪元(read_ptr),追平的出集、落后或读不出的进集(宁少算)。
    meta["epochs"] 不是列表或长度与 view.names 不齐 → ValueError(query
    侧按族降级;get_view 先对账后发布,坏 meta 不入缓存)。逐源兜异常,
    读不出的入集。只在换视图时跑一次,查询热路径零 IO。"""
    from ipdb import _registry
    from ipdb._sources import _lmdb

    epochs = view.meta["epochs"]
    if not isinstance(epochs, list) or len(epochs) != len(view.names):
        raise ValueError(
            f"segtable {view.family}: meta['epochs'] shape mismatch "
            f"({type(epochs).__name__}, "
            f"len={len(epochs) if hasattr(epochs, '__len__') else '?'} "
            f"vs {len(view.names)})")
    attr = "_lmdb_base" if view.family == "v4" else "_lmdb6_base"
    family = view.family
    with _stale_lock:
        for name, label in zip(view.names, epochs):
            try:
                src = _registry.default.find_source(name)
                base = getattr(src, attr, None) if src is not None else None
                cur = _lmdb.read_ptr(Path(base)) if base else None
                if cur is not None and str(cur) == str(label):
                    _stale.discard((family, name))
                    # T20:出集同时释放布隆记录(读方追平,布隆作废)
                    _stale_blooms.pop((family, name), None)
                else:
                    _stale.add((family, name))
            except Exception:
                _stale.add((family, name))   # 读不出 = 落后,宁少算
        # T20:名字已不在视图里的残留布隆记录一并释放(换表缩编等)
        names = set(view.names)
        for key in [k for k in _stale_blooms
                    if k[0] == family and k[1] not in names]:
            _stale_blooms.pop(key, None)


def reconcile_all_sources() -> None:
    """全源对账,两族各一次(r2 修,review-2192-r1 ②;批池 worker 用):
    worker spawn 不跑 UpdateManager、终态钩子不触发,load_db 也不碰本表
    的视图/stale 集——换数据后由 _ensure_fresh_registry 在指纹变化分支里
    调这里,重建过的源按 (族, 源名) 留在集里直问。无表族跳过(无表本就
    全源直问);单族失败只记账不拖累另一族,下一指纹变化再对账。"""
    for family in _FAMILIES:
        try:
            view = get_view(family)
            if view is not None:
                reconcile_view(view)
        except Exception:
            logger.exception("segtable %s: worker-side reconcile failed",
                             family)


def _note_degrade(family: str, err: Exception, *,
                  reason: str = "load failed") -> None:
    """降级记账:warning 每族每进程一次(裁决 2),计数供运营轮读;
    reason = 日志里的原因短语(load 失败缺省 / #2337 r2 探针命中)。"""
    with _degrade_lock:
        _degrade_counts[family] = _degrade_counts.get(family, 0) + 1
        first = family not in _degraded
        _degraded.add(family)
    if first:
        logger.warning("segtable %s: %s (%s: %s); family falls "
                       "back to direct queries", family, reason,
                       type(err).__name__, err)


def _note_recovered(family: str) -> None:
    """恢复记账:info 一次(裁决 2)。"""
    with _degrade_lock:
        if family not in _degraded:
            return
        _degraded.discard(family)
    logger.info("segtable %s: view recovered; member-skip path resumed",
                family)


def _note_fullskip(family: str) -> int:
    """全跳连续计数(#2337 r2):本查询照旧全跳(零直问,行为与哨兵
    引入前一致),只记账——streak 累一并返回新值、max 刷新;不清零、
    不告警(告警在探针命中后的 _note_degrade / 无命中后的 INFO)。"""
    with _degrade_lock:
        n = _fullskip_streak.get(family, 0) + 1
        _fullskip_streak[family] = n
        if n > _fullskip_streak_max.get(family, 0):
            _fullskip_streak_max[family] = n
        return n


def _note_fullskip_clear(family: str) -> None:
    """任一查询有成员或有可问源 → 连续计数清零(#2337 r2 裁决 ①)。"""
    with _degrade_lock:
        _fullskip_streak.pop(family, None)


def _try_begin_fullskip_probe(family: str) -> bool:
    """探针在飞标记:占到了才探(OCR-2336-2 三跑)——并发下阈值跨越
    一次只发一个探针,其余请求照旧全跳,不各自同步直问一遍。"""
    with _degrade_lock:
        if family in _fullskip_probe_inflight:
            return False
        _fullskip_probe_inflight.add(family)
        return True


def _end_fullskip_probe(family: str) -> None:
    with _degrade_lock:
        _fullskip_probe_inflight.discard(family)


def _note_fullskip_legit(family: str) -> None:
    """探针无命中 = 合法无覆盖:INFO 每进程每族一次、连续计数清零,
    不改行为(#2337 r2 裁决 ②)。"""
    with _degrade_lock:
        _fullskip_streak.pop(family, None)
        first = family not in _fullskip_info_done
        _fullskip_info_done.add(family)
    if first:
        logger.info("segtable %s: fullskip streak reached probe threshold "
                    "but direct ask of table sources had no hits — "
                    "addresses likely uncovered, skip path unchanged "
                    "(#2337)", family)


def _fullskip_probe(family: str, view: "SegTable", addr,
                    skip: "frozenset[str]",
                    allowed_sources: "frozenset[str] | None" = None) -> "frozenset[str] | None":
    """全跳探针(#2337 r2,所有者裁决):连续 FULLSKIP_PROBE_STREAK 条
    全跳后对该地址真问一次表内非 stale 源——有命中 = 成员面静默回空
    (正是 #2337 bench 形态)→ 走既有降级(_note_degrade,本查询返回
    None、之后全源直问);无命中 = 合法无覆盖 → INFO 一次、连续计数
    清零、行为不变(本查询照旧全跳)。探针只判命中、不留结果:探针问
    过的源本次 collect 会再问一遍,数据仍由 collect 独占 ingest
    (宁少算:同一源问两遍不算证据两份,只多花一次查询)。探针单源抛错
    = 证据不足,按无命中继续(宁少算,不降级);一次都没问成(setup
    失败 / askable 空 / 单源全抛错)= 零证据:不消耗每族一次的 INFO
    (「无证据即无话」——零直问不许被记成「直问无命中」,OCR-2336-1
    三/四/五跑),计数退回阈值以下按阈值节拍重试(五跑)。探针源集再与本次请求
    的 allowed_sources 求交(OCR-2336-2):未授权请求不以它的名义对
    名单外/私源发起真问,命中判据 = 「本次请求本可问的源有数据而表
    说没有」,证据同样成立且不越界。askable 为空的零证据口径见尾部
    asked == 0 分支。"""
    hits = False
    asked = 0
    try:
        from ipdb import _registry
        enabled = {s.name: s for s in _registry.default.enabled_sources()}
        with _stale_lock:
            askable = [n for n in view.names
                       if (family, n) not in _stale and n in enabled
                       and (allowed_sources is None
                            or n in allowed_sources)]
        for name in askable:   # askable 空 → asked 0,走尾部零证据支
            try:
                result = enabled[name].query(str(addr))
            except Exception:
                # 抛错 = 没问成,不计 asked(OCR-2336-1 五跑:全抛错也
                # 走零证据支,不许被记成「直问无命中」)
                logger.exception("segtable %s: fullskip probe query failed "
                                 "for %s; not counted as asked", family, name)
                continue
            asked += 1
            if result:
                hits = True
                break
    except Exception:
        logger.exception("segtable %s: fullskip probe setup failed; "
                         "counted as zero evidence (nothing asked), "
                         "streak reset", family)
    if hits:
        _note_fullskip_clear(family)
        _note_degrade(family,
                      ValueError("direct ask hit after fullskip streak"),
                      reason="member face fullskip streak probed, direct "
                             "ask has hits (#2337)")
        return None
    if asked == 0:
        # 一次都没问成(setup 失败 / askable 空 / 单源全抛错)= 零证据:
        # 不消耗每族一次的 INFO(OCR-2336-1 四跑);计数退回阈值以下,
        # 重试按阈值节拍而非逐条跑探针装配(热路径,OCR-2336-3 五跑)
        with _degrade_lock:
            _fullskip_streak[family] = 0
        return skip
    _note_fullskip_legit(family)
    return skip


def scan_view(family: str) -> "SegTable | None":
    """扫描接线的取视图(#2193 a3):开关关 / 无表 → None;load 抛错按族
    降级(_note_degrade,warning 每族每进程一次)返回 None。与 query_skip_names
    的取视图同一套守卫,含降级门(OCR-2336-1 六跑:探针命中是第一个
    「视图仍在缓存、members() 又不抛错」的降级原因,已降级族把缓存视图
    交给扫描器会让扫描按空成员集静默变少 → 返 None 全问,宁多问);
    视图由进程缓存(_views)整场持有,扫描期中途换表
    不换视图(裁决 1:无终态钩子、无周期对账)。开关由调用方(UnitScanner
    .__init__)先判,get_view 第一行也判,这里不再重复。"""
    try:
        view = get_view(family)
    except (OSError, ValueError, KeyError, TypeError, IndexError) as e:
        _note_degrade(family, e)
        return None
    if view is None:
        return None
    with _degrade_lock:
        if family in _degraded:   # 降级门(与 query_skip_names 同款)
            return None
    return view


def view_epoch_of(view: "SegTable", name: str) -> "str | None":
    """表侧某源的建表纪元(meta["epochs"] 按 names 对位);读不出 → None
    (宁少算:该源不进可跳集合,照直问)。形状已由 reconcile_view 先验
    (get_view 先对账后发布,坏 meta 到不了这里)。"""
    epochs = view.meta.get("epochs")
    try:
        return str(epochs[view.names.index(name)])
    except ValueError:
        return None


def scan_degrade(family: str, err: Exception) -> None:
    """members() 抛错的降级(任务书要点 3:留 bug 证据,不许吞)。"""
    logger.exception("segtable %s: members() raised on scan path; bug",
                     family)
    _note_degrade(family, err,
                  reason="members() raised on scan path")  # OCR-2336-3


def query_skip_names(addr, allowed_sources: "frozenset[str] | None" = None) -> "frozenset[str] | None":
    """collect 接线(#2188):开关开且该族表可用时,返回本地址可跳过的
    源名集合(表收录 − 成员 − 过期源);None = 全源直问(开关关 /
    无表 / 该族已降级 / #2337 r2 探针命中)。allowed_sources 从
    collect 原样透传,仅供探针收敛直问源集(OCR-2336-2;跳过集本身
    无需此参——collect 循环另行过滤,跳错只会多问不会泄)。

    每一条跳过都必须等价于「问了也空」(设计 §4.1 第 5 点,验收 =
    逐字节门);不在表里的源、stale 集里的源、无表 / 降级 / 开关关,
    一律不跳。可跳集盖住表内全部源(地址无任何源覆盖的合法全跳)不再
    退全源直问:只记连续计数,达 FULLSKIP_PROBE_STREAK 才真问一次表内
    源,有命中才降级(#2337 r2,出处 review-2337-harden P0)。"""
    if not segtable_enabled():
        return None
    family = "v4" if addr.version == 4 else "v6"
    try:
        view = get_view(family)
    except (OSError, ValueError, KeyError, TypeError, IndexError) as e:
        # load() 的抛错:FileNotFoundError / JSONDecodeError / ValueError,
        # 外加合法 JSON 缺键 / 结构坏(KeyError / TypeError / IndexError,
        # OCR-2192-1:SegTable.__init__ 直取 meta["names"]/"nseg"/"nb",
        # reconcile_view 读 meta["epochs"]);按族降级,坏 v4 不影响 v6。
        _note_degrade(family, e)
        return None
    if view is None:
        return None
    with _degrade_lock:
        if family in _degraded:
            # 已降级(load 失败未恢复 / #2337 r2 探针命中成员面回空):
            # 跳过门关闭,全源直问;恢复 = 载入新视图时的 _note_recovered。
            return None
    try:
        member = frozenset(view.members(int(addr)))
    except (ValueError, KeyError, TypeError, IndexError):
        # 保留地址早被 lookup_with_input 守卫拦走,不该到这里;按族降级
        # 并留 bug 证据(任务书要点 3:不许吞)。
        logger.exception("segtable %s: members() raised for %s; bug", family, addr)
        _note_degrade(family, ValueError("members() on collect path"),
                      reason="members() raised on collect path")
        return None
    block = _block_of(int(addr), family)
    with _stale_lock:
        # r2 修:按 (族, 源名) 查集合;仍只做成员判断,零额外 IO。
        # T20:过期源先问布隆(_bloom_says_absent 锁内查,说「不在」
        # 才并入可跳集;说「在」/记录失效照直问,宁少算)。布隆一侧
        # 兜异常(二审 P3):视为「在」照直问,异常不上抛炸整次查询
        # (Registry.collect 无 try,同一审 P0 的上抛路径)。
        def _absent(n: str) -> bool:
            try:
                return ((family, n) not in _stale
                        or _bloom_says_absent(family, n, block))
            except Exception:
                logger.exception("segtable %s: bloom consult raised for %s", family, n)
                return False
        skip = frozenset(n for n in view.names if n not in member and _absent(n))
    if len(skip) == len(view.names):
        # 全跳(可跳集盖住表内全部源,含 stale 里布隆说「不在」的)
        # = 本次查询对源零敏感。#2337 r2 裁决:不再按「表不可用」退
        # 全源直问——地址本就可以无任何源覆盖,逐条误降级(P0 已证);
        # 本查询照旧全跳(零直问),只记连续计数,达阈值才探针一次
        # (见 _fullskip_probe)。探针之外的查询行为与哨兵引入前一致。
        if _note_fullskip(family) >= FULLSKIP_PROBE_STREAK:
            if not _try_begin_fullskip_probe(family):
                return skip   # 已有线程在探:本条照旧全跳(OCR-2336-2 三跑)
            try:
                return _fullskip_probe(family, view, addr, skip, allowed_sources)
            finally:
                _end_fullskip_probe(family)
        return skip
    _note_fullskip_clear(family)   # 有成员或有可问源 → 连续计数清零
    return skip


def _get_valve():
    """内存阀门(与源重建同一套读数,设计 §8「建表走内存阀门的同一套读数」):
    取注册表的全局 valve;取不到(异常)返回 None = 不设防,建表照起
    (阀门故障不该把派生件更新挂死,与重建侧「阀门只压并发不判死」同精神)。"""
    try:
        from ipdb import _registry
        return _registry.valve
    except Exception:
        return None


def _get_manager():
    """任务登记处的 manager(F6:释放阀门槽后唤醒源 worker 用);
    取不到(异常)返回 None = 不唤醒(与 _get_valve 同精神)。"""
    try:
        from ipdb import _registry
        return _registry.manager
    except Exception:
        return None


# 公开测试缝:阀门获取器从这里换(见 TUNING 注释)。
GET_VALVE = _get_valve


def _spawn_build(family: str, root: Path):
    """起建表子进程:现成 CLI ``python -m ipdb._segtable``(#2156 交付,本票
    不重写建表)。不带 preexec_fn(评审 F3:后端是多线程进程,fork 后 exec
    前跑 Python 代码要真 import + 加载 ctypes,撞 import / dlopen 锁会死锁
    在子进程里,握着 stdout 管道写端把 communicate 永等;优先级改在子进程
    入口 _segtable.main 设,与源重建 _rebuild_child 同口径)。
    stdout/stderr 收进来,失败时取尾部入日志。"""
    return subprocess.Popen(
        [sys.executable, "-m", "ipdb._segtable",
         "--family", family, "--out", str(root)],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT)


# 公开测试缝:建表桩从这个名字换(见 TUNING 注释)。
SPAWN_BUILD = _spawn_build


# 正连着让路的族(只为「一族连着让路只记第一条 info」):让路本身
# 不另设状态,复查登记复用 _requeue_retry 的 "__retry__:<族>" 标记。
_long_deferred: set[str] = set()


def _last_build_total(family: str) -> float:
    """视图 meta 的 build_seconds_total;没有视图 / 旧 meta 没这个键 →
    0.0(= 短表):首建与格式升级重建不会被让路。没有缓存视图时退回
    读盘上 meta.json(review-T21-r1 P2-a:进程重启后该族还没被查询过,
    _views 是惰性的——不退回会把盘上长表当短表无条件整表重建一次;
    读失败(无表 / 半写)照旧 0.0,首建语义不变)。"""
    hit = _views.get(family)
    if hit is not None:
        return float(hit[1].meta.get("build_seconds_total", 0.0))
    try:
        from ipdb import _paths
        from ipdb._sources import _lmdb
        base = table_base(family, _paths.data_dir())
        epoch = _lmdb.read_ptr(base)
        if epoch:
            meta = json.loads(
                (_lmdb.env_dir(base, epoch) / "meta.json").read_text())
            return float(meta.get("build_seconds_total", 0.0))
    except Exception:
        logger.debug("segtable %s: on-disk meta read failed", family,
                     exc_info=True)
    return 0.0


def _stale_in_view(family: str) -> int:
    """视图 names 里过期的源数(review-T21-r1 P3:让路判定与让路日志
    两处共用;口径同 ensure_stale_blooms——不在视图 names 里的源不计)。"""
    with _stale_lock:
        hit = _views.get(family)
        names = set(hit[1].names) if hit is not None else set()
        return sum(1 for (f, n) in _stale if f == family and n in names)


def _in_night_window(now: float | None = None) -> bool:
    """夜间低谷窗口(支持跨午夜,如 23:00–02:00)。now 是 epoch 秒
    (与调度器 on_scan 的 now 同口径)。时区名取 TUNING(容器里系统
    时区是 UTC,不能靠系统时区,#1688 同款 ZoneInfo 先例)。"""
    tz = ZoneInfo(TUNING.get("night_tz", _NIGHT_TZ))
    start = datetime.strptime(TUNING.get("night_start", _NIGHT_START),
                              "%H:%M").time()
    end = datetime.strptime(TUNING.get("night_end", _NIGHT_END),
                            "%H:%M").time()
    t = (datetime.fromtimestamp(now, tz) if now is not None
         else datetime.now(tz)).time()
    if start <= end:
        return start <= t < end
    return t >= start or t < end


def _long_rebuild_reason(family: str, *, now: float | None = None
                         ) -> str | None:
    """本族这次要整表重建的原因(设计 §7 规则 2);None = 应让路。
    短表 → "short";长表放行按序判:过期源 ≥ 阈值 → "stale",
    过期布隆 ≥ 阈值 → "bloom",夜间窗口 → "night"。过期源只数
    「在这个视图 names 里」的(口径同 ensure_stale_blooms)。"""
    total = _last_build_total(family)
    if total <= TUNING.get("long_build_s", _LONG_BUILD_S):
        return "short"
    stale_n = _stale_in_view(family)
    if stale_n >= TUNING.get("long_rebuild_stale_min",
                             _LONG_REBUILD_STALE_MIN):
        return "stale"
    if stale_bloom_bytes(family) >= TUNING.get(
            "long_rebuild_bloom_min_bytes", _LONG_REBUILD_BLOOM_MIN_BYTES):
        return "bloom"
    if _in_night_window(now):
        return "night"
    return None


def _wall_clock_cap(family: str, base_s: float) -> float:
    """建表墙钟帽(§8 R15):短表沿用 base_s;长表取
    max(base_s, long_build_wall_mult × 上次总用时)——帽要随表长,
    否则长表反复超时等于永远建不成。超时行为不变(terminate +
    旧表保留 + 重试)。"""
    total = _last_build_total(family)
    if total <= TUNING.get("long_build_s", _LONG_BUILD_S):
        return base_s
    return max(base_s, TUNING.get("long_build_wall_mult",
                                  _LONG_BUILD_WALL_MULT) * total)


def _defer_long_rebuild(family: str) -> None:
    """让路 = _requeue_retry(family)(10 分钟后按去抖节奏复查,
    不新增「等到窗口再建」的定时器)+ 连着让路只记第一条 info。"""
    total = _last_build_total(family)
    stale_n = _stale_in_view(family)
    bloom_mib = stale_bloom_bytes(family) / (1024.0 * 1024.0)
    if family not in _long_deferred:
        logger.info(
            "segtable %s: long table rebuild deferred "
            "(last build %.0f s, stale=%d, bloom=%.1f MiB); "
            "retry on debounce rhythm", family, total, stale_n, bloom_mib)
        _long_deferred.add(family)
    _requeue_retry(family)


def _requeue_retry(family: str) -> None:
    """失败 / 被打断的族放回待刷新(评审 F1 改法 6):重试限到去抖节奏
    (通常持续失败最多每 10 分钟一次;建表超 20 分钟且期间有新终态时可被
    压到 10 分钟以内,最坏约 1 分钟——OCR-2177-2,如实措辞不改语义);
    _pending_since 已在则不动,30 分钟上限照旧(窗口不因失败重置)。"""
    now = time.monotonic()
    global _pending_since, _debounce_deadline
    with _pending_lock:
        _pending.add("__retry__:" + family)
        _debounce_deadline = now + TUNING["debounce_s"]
        if _pending_since is None:
            _pending_since = now
    _timer_wake.set()


def _build_family_now(family: str, root: Path, stop_ev: threading.Event,
                      *, _spawn=None, _valve=None, manager=None) -> bool:
    """到点建一个族(评审 F1 改法 6 / F2 / F4):先等内存阀门(容量不足就
    stop_ev 轮询等待,不丢弃——生产机阀门容量 1,钩子时点本任务还占着槽,
    永远不放行,所以等必须发生在这里而不是登记时点),再起子进程并轮询
    (可中断、有墙钟上限;循环用 communicate(timeout=步长) 持续排空管道,
    评审 R2 / OCR-2177-1:只 poll 不读会让子进程撞满 64 KiB 管道缓冲后卡
    在 write,被超时 terminate 再 requeue 再撞)。rc = 0 → 换视图、保温
    收尾、清重试标记;rc ≠ 0 / 被停 / 超时 → 旧表原样(ptr 未动),族放回
    待刷新按去抖节奏重试。finally 里 on_finish 之后 notify_valve_changed
    (F6:释放的槽要让被压住的源 worker 重新评估,不等下一次入队或
    30 分钟扫描)。返回是否成功。_spawn / _valve / manager 仅供测试注入
    (缺省走生产路径)。"""
    if manager is None:
        manager = _get_manager()
    acquired = False
    try:
        valve = _valve if _valve is not None else GET_VALVE()
        step_s = _SHUTDOWN_STEP_S
        # 墙钟帽随表长(§8 R15):短表仍是 max_wait_s;其余(等阀门、
        # 轮询、超时 terminate、重试)不动。
        max_wait_s = _wall_clock_cap(family, TUNING["max_wait_s"])
        if valve is not None:
            waited = False
            while not valve.try_acquire():
                if not waited:
                    logger.info("segtable %s: waiting for memory valve", family)
                    waited = True
                if stop_ev.wait(step_s):
                    logger.info("segtable %s: build cancelled at shutdown (valve wait)",
                                family)
                    return False
            acquired = True
        proc = (_spawn or SPAWN_BUILD)(family, root)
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
                logger.info("segtable %s: build interrupted at shutdown", family)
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
            # #2329:SIGTERM / SIGKILL 不经过子进程 build_family 的 except
            # 兜底,暂存纪元目录(segtable.<族>.<纪元>/、buckets-tmp)由
            # 父进程回收——确认到就等到死;等不到也清,残缺由下一次
            # 成功提交的尾清与启动清扫兜底。ptr 仍指旧纪元,清理不动
            # 现役目录。
            removed = _cleanup_stale_family(family, root)
            if removed:
                logger.info("segtable %s: cleaned up interrupted build "
                            "staging: %s", family, ", ".join(removed))
            tail = (out or b"")[-400:].decode(errors="replace").strip()
            if timed_out:
                logger.warning("segtable %s: build timed out after %.0f s; old table kept: %s",
                               family, max_wait_s, tail)
            _requeue_retry(family)
            return False
        if proc.returncode == 0:
            try:
                get_view(family, root)   # 原子换视图;开关关 / 读失败只日志
            except Exception:
                logger.exception("segtable %s: view swap after build failed", family)
            # 保温收尾(设计 §7 步 1 判据「建表读库后表的页在 10 秒内重新读热」):
            # 建表后同步整读一次新表文件(保温总开关开着才做);失败只记
            # debug 不挡建表。
            try:
                from ipdb import _warm
                if _warm.enabled():
                    _warm.warm_files(_warm.segtable_files())
            except Exception:
                logger.debug("segtable %s: post-build warm skipped", family,
                             exc_info=True)
            with _pending_lock:
                _pending.discard("__retry__:" + family)
            logger.info("segtable %s: rebuilt and committed", family)
            return True
        tail = (out or b"")[-400:].decode(errors="replace")
        # build_family 两段提交:ptr 只在成功后写,失败即旧表原样(门 4)。
        logger.warning("segtable %s: build failed rc=%s; old table kept: %s",
                       family, proc.returncode, tail.strip())
        _requeue_retry(family)
        return False
    except Exception:
        logger.exception("segtable %s: rebuild error; old table kept", family)
        _requeue_retry(family)
        return False
    finally:
        if acquired and valve is not None:
            valve.on_finish()
        if acquired and manager is not None:
            try:
                manager.notify_valve_changed()
            except Exception:
                logger.debug("segtable %s: notify_valve_changed failed", family,
                             exc_info=True)


def _ensure_timer_locked() -> None:
    """保证计时线程在跑(调用方持 _pending_lock;评审 F1 改法 5):先建线程
    对象、登记(stop = 置 _timer_stop、wait = join 该线程对象)再 start;
    start 抛异常就注销登记并上抛(评审 F5:不泄名字;不泄登记)。"""
    global _timer_thread
    from ipdb import _background
    t = _timer_thread
    if t is not None and t.is_alive():
        return
    _timer_stop.clear()
    name = _background.unique_name("segtable-timer")
    t = threading.Thread(target=_timer_loop, args=(_timer_stop, name),
                         name="segtable-timer", daemon=True)
    _timer_thread = t
    _background.register(name, _timer_stop.set,
                         lambda limit: _background.join_thread(t, limit))
    try:
        t.start()
    except BaseException:
        _background.unregister(name)
        _timer_thread = None
        logger.exception("segtable: timer thread failed to start")
        raise


def _timer_loop(stop_ev: threading.Event,
                reg_name: str | None = None) -> None:
    """计时线程(评审 F1 改法 4):每 _POLL_S 醒一次,待刷新窗到点
    (min(去抖截止, 首个待刷新 + 最长等待))就串行建两族。到点先锁内
    快照并清空集合;此后新登记重开一窗,不丢。清旗放在读截止之后:期间的
    登记会重新 set,最多多等一个 _POLL_S。"""
    try:
        from ipdb import _paths
        root = _paths.data_dir()
        manager = _get_manager()
        global _pending_since, _debounce_deadline
        while not stop_ev.is_set():
            debounce_s = TUNING["debounce_s"]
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
                fired = set(_pending)
                _pending.clear()
                _pending_since = None
                _debounce_deadline = 0.0
            # P1(review-T21-r1 / OCR-2323-1):只因失败 / 让路复查的
            # __retry__ 标记而醒的那一轮,只处理自带标记的族——否则长表
            # 让路自成稳态(复查每到点又让路又登记),兄弟短表每个去抖
            # 周期被整表重建一次。真有源终态登记的那一轮 fired 里有源名
            # (非 __retry__ 前缀),两族照旧都过判定,既有口径不变。
            pure_retry = bool(fired) and all(
                k.startswith("__retry__:") for k in fired)
            for family in _FAMILIES:
                if stop_ev.is_set():
                    return
                # T21(设计 §7 规则 2):长表白天让路,复查登记复用
                # _requeue_retry;放行时打一行 info 说明是哪个条件
                # (短表 / 三条件之一)。
                reason = _long_rebuild_reason(family)
                if reason is None:
                    _defer_long_rebuild(family)
                elif pure_retry and "__retry__:" + family not in fired:
                    continue
                else:
                    _long_deferred.discard(family)
                    if reason != "short":
                        logger.info(
                            "segtable %s: long table rebuild proceeds "
                            "(reason=%s)", family, reason)
                    try:
                        _build_family_now(family, root, stop_ev,
                                          manager=manager)
                    except Exception:
                        logger.exception(
                            "segtable %s: build attempt error", family)
                # T20(设计 §2 第 4 条):建表后仍过期的源建布隆;建表
                # 成功时对账已把追平的出集,这里只处理仍过期的,两态都
                # 幂等。不抛:布隆失败不影响建表主链路。让路时也照建:
                # 过期源多到布隆满预算或 ≥ 阈值时自然触发整表重建。
                try:
                    ensure_stale_blooms(family, root)
                except Exception:
                    logger.exception("segtable %s: stale bloom build error",
                                     family)
    finally:
        global _timer_thread
        _timer_thread = None
        # 注销登记(评审 R4,照 MemoryValve.start_sampler 的 finally 写法):
        # 不注销的话再起时 unique_name 给新名,旧条留着到关停才清。
        if reg_name is not None:
            try:
                from ipdb import _background
                _background.unregister(reg_name)
            except Exception:
                pass


def schedule_upgrade_rebuild(family: str, root: Path | None = None) -> bool:
    """启动侧格式升级重建入口(#2221 §4.2):格式不符的族登记进待刷新集合
    并起去抖计时,走与终态钩子同一条 _timer_loop 路(到点串行建两族;
    _pending 装的是登记标记,建表本身不看内容)。写侧建表开关关
    (IP_RADAR_SEGTABLE_BUILD != "1",缺省关)或 ptr 缺(表从未建过;
    首建留给终态钩子,同样受开关门控)→ False,不排(review-T16-writer-r1
    P1-2 / P2-5)。格式已是当前 → False;已登记只顺延去抖截止,二次调用
    回 False 不重复排(P2-2)。异常不出本函数(启动装配不该被段表拖死),
    打日志吞掉;计时线程起不来同样吞(P2-1,登记留在 _pending 里无害,
    与 on_task_terminal 同口径)。"""
    if family not in _FAMILIES:
        raise ValueError(f"unknown family: {family!r}")
    if not segtable_build_enabled():
        return False
    try:
        from ipdb import _paths
        from ipdb._sources import _lmdb

        root = Path(root) if root else _paths.data_dir()
        if _lmdb.read_ptr(table_base(family, root)) is None:
            return False
        if not needs_rebuild(family, root):
            return False
    except Exception:
        logger.exception("segtable %s: needs_rebuild check failed", family)
        return False
    global _pending_since, _debounce_deadline
    now = time.monotonic()
    with _pending_lock:
        if _pending_since is None:
            _pending_since = now
        _debounce_deadline = now + TUNING["debounce_s"]
        already = family in _pending
        _pending.add(family)
        try:
            _ensure_timer_locked()
        except Exception:
            logger.exception("segtable %s: timer start failed; rebuild not scheduled", family)
            return False
    _timer_wake.set()
    return not already


def on_task_terminal(task: dict) -> None:
    """终态钩子(吃 Task.to_dict() 快照,形状同 _warm.on_task_terminal):
    源任务 done 只登记进待刷新集合并起/顺延去抖计时(评审 F1:钩子不取
    阀门、不起子进程;阀门在计时线程到点建表时等)。failed / cancelled /
    queued 不登记;ops 轮任务(F8,守卫实写)与无名任务不登记;读面总门
    IP_RADAR_SEGTABLE 关时整个不做事(钩子根本不注册,这里再判一道防直
    调);写侧建表开关 IP_RADAR_SEGTABLE_BUILD 缺省关(review-T16-writer-r1
    P1-2)只挡「登记建表」——mark_source_stale 在建表门**之前**(r2 修,
    review-T16-writer-r2 P0:过期集是读侧守卫裁决 1a,不依赖写侧开关,
    否则生产 SEGTABLE=1 + BUILD 缺省关时刷新过的源不进过期集,主进程
    单凭旧表把它跳过)。异常不出钩子
    (终态钩子契约:单钩异常被 _settle 隔离,这里自己的错自己吞)。进程
    重启计时全丢(集合与计时都在内存):重启前完成、未建进表的源要等
    下一次终态重新计时,可接受(见模块头注释)。"""
    try:
        if not segtable_enabled():
            # 读面总门关:读面钩子不做事。这里再判一道防直调。
            return
        source = task.get("source")
        if task.get("state") != "done" or not source:
            return
        from ipdb._task_state import OPS_ROUND_SOURCE
        if source == OPS_ROUND_SOURCE:
            return
        mark_source_stale(source)   # a2 裁决 1a:终态入集,建表窗口直问(r2 修:在建表门之前)
        if not segtable_build_enabled():
            # 写侧建表开关缺省关(review-T16-writer-r1 P1-2):登记了也建
            # 不出表,过期标记已记,不排建表。
            return
        now = time.monotonic()
        global _pending_since, _debounce_deadline
        with _pending_lock:
            if _pending_since is None:
                _pending_since = now
            _debounce_deadline = now + TUNING["debounce_s"]
            _pending.add(source)
            _ensure_timer_locked()
        _timer_wake.set()
    except Exception:
        logger.exception("segtable terminal hook error")


def _cmd_equiv(argv: list[str]) -> int:
    """equiv 子命令(#2221 §4.2):真数据表对拍,只读不写。暴力真值 =
    ``_read_records`` 现读各源库当前纪元(不是 meta.json 的旧读数);
    抽样法(§4.4 第 2 条):段轴边界 ±1 按步长抽到一半,其余随机地址
    补到 --n;v4 与 v6 都支持(T17,真值同口径,128 位用 _v6_segidx)。
    尾行 ``segtable-format2: equiv rows=<N> diff=<n>``,
    diff=0 才退 0。源纪元在建表后漂移过会先打一行提示再继续(开放
    风险 ④:对拍的是表,不是源的现在)。"""
    import random

    import numpy as np
    from ipdb import _registry
    from ipdb._sources import _lmdb

    p = argparse.ArgumentParser(
        prog="python -m ipdb._segtable equiv",
        description="segtable format-2 equivalence check against source LMDBs (read-only)")
    p.add_argument("--table", required=True, help="纪元目录(内含 meta.json)")
    p.add_argument("--n", type=int, default=1_000_000, help="抽测地址数")
    p.add_argument("--seed", type=int, default=2216)
    args = p.parse_args(argv)
    tdir = Path(args.table)
    meta = json.loads((tdir / "meta.json").read_text(encoding="utf-8"))
    family = meta.get("family", "v4")
    if family not in ("v4", "v6"):
        raise ValueError(f"segtable equiv: unknown family {family!r}")
    names = list(meta["names"])
    # 源库属性名按族分派(v6 源在 _lmdb6;读侧口径同源)
    attr = "_lmdb6_base" if family == "v6" else "_lmdb_base"

    def _epoch_dir(name: str) -> Path:
        src = _registry.default.find_source(name)
        base = getattr(src, attr, None)
        if not base:
            raise ValueError(f"segtable equiv: source {name!r} has no {family} store")
        epoch = _lmdb.read_ptr(Path(base))
        if epoch is None:
            raise ValueError(f"segtable equiv: source {name!r} has no committed epoch")
        return _lmdb.env_dir(Path(base), epoch)

    for name, label in zip(names, meta["epochs"]):
        try:
            src = _registry.default.find_source(name)
            base = getattr(src, attr, None)
            cur = _lmdb.read_ptr(Path(base)) if base else None
            if cur is not None and str(cur) != str(label):
                print(f"# segtable equiv: {name} epoch {label} -> {cur} drifted; diff may be nonzero")
        except Exception:
            pass

    probes: set[int] = set()
    rng = random.Random(args.seed)
    half = max(1, args.n // 2)
    if family == "v4":
        starts = np.fromfile(tdir / "starts.u32", dtype="<u4")
        nseg = len(starts)
        stride = max(1, (2 * nseg) // half)
        for i in range(0, nseg, stride):
            a = int(starts[i])
            if a:
                probes.add(a - 1)
            probes.add(min(a + 1, 0xFFFFFFFF))
        while len(probes) < args.n:
            probes.add(rng.getrandbits(32))
        probe_list = sorted(probes)
        # 暴力真值:逐源独立排序的起点/终点做覆盖计数(starts ≤ a 的条数
        # − ends < a 的条数 > 0),与段表 members 逐地址比
        pa = np.asarray(probe_list, dtype=np.uint64)
        truth = np.zeros((len(names), len(probe_list)), dtype=bool)
        for j, name in enumerate(names):
            st_arr, en_arr, _bad = _read_records(_epoch_dir(name), 4)
            sts = np.sort(np.frombuffer(st_arr, dtype=np.uint32).astype(np.uint64))
            ens = np.sort(np.frombuffer(en_arr, dtype=np.uint32).astype(np.uint64))
            cnt = np.searchsorted(sts, pa, side="right") - np.searchsorted(ens, pa, side="left")
            truth[j] = cnt > 0
    else:
        # v6 同口径,128 位:轴边界抽 starts.hi/lo,真值覆盖数 =
        # #{st ≤ a} − #{en < a},rank 走 _v6_segidx(right 对起点、
        # left 对终点;闭区间)
        starts_hi = np.fromfile(tdir / "starts.hi.u64", dtype="<u8")
        starts_lo = np.fromfile(tdir / "starts.lo.u64", dtype="<u8")
        if len(starts_hi) != len(starts_lo):
            raise ValueError("segtable equiv: starts hi/lo length mismatch")
        nseg = len(starts_hi)
        stride = max(1, (2 * nseg) // half)
        axis_max = (1 << 128) - 1
        for i in range(0, nseg, stride):
            a = (int(starts_hi[i]) << 64) | int(starts_lo[i])
            if a:
                probes.add(a - 1)
            probes.add(min(a + 1, axis_max))
        while len(probes) < args.n:
            probes.add(rng.getrandbits(128))
        probe_list = sorted(probes)
        pqh = np.asarray([a >> 64 for a in probe_list], dtype=np.uint64)
        pql = np.asarray([a & _MASK64 for a in probe_list], dtype=np.uint64)
        truth = np.zeros((len(names), len(probe_list)), dtype=bool)
        for j, name in enumerate(names):
            shi, slo, ehi, elo, _bad = _read_records(_epoch_dir(name), 16)
            st_r = _v6_segidx(np.frombuffer(shi, dtype=np.uint64),
                              np.frombuffer(slo, dtype=np.uint64),
                              pqh, pql)
            en_l = _v6_segidx(np.frombuffer(ehi, dtype=np.uint64),
                              np.frombuffer(elo, dtype=np.uint64),
                              pqh, pql, side="left")
            truth[j] = (st_r - en_l) > 0
    t = SegTable(family, meta, tdir)
    try:
        diff = 0
        for k in range(len(probe_list)):
            a = int(probe_list[k])
            got = set(t.members(a))
            want = {names[j] for j in range(len(names)) if truth[j, k]}
            if got != want:
                diff += 1
                if diff <= 5:
                    print(f"# segtable equiv: {a} table={sorted(got)} truth={sorted(want)}")
    finally:
        t.close()
    print(f"segtable-format2: equiv rows={len(probe_list)} diff={diff}")
    return 0 if diff == 0 else 1

def main(argv: list[str] | None = None, *, _set_io_priority=None,
         _set_cpu_priority=None) -> int:
    """CLI:``python -m ipdb._segtable --family v4 --out <data_dir>``建表;
    ``equiv --table <纪元目录> [--n N] [--seed S]`` 真数据对拍(只读)。

    独立子进程跑(纪律 2:py-lmdb 同路径同进程单句柄)。IO / CPU 优先级
    在这里(子进程入口)设,与源重建 _rebuild_child 同口径(评审 F3:
    不用 preexec_fn,多线程父进程 fork 后跑 Python 代码不安全;两项都受
    IP_RADAR_REBUILD_NICE / IP_RADAR_REBUILD_IONICE 门控)。"""
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] == "equiv":
        return _cmd_equiv(argv[1:])
    # 门形式 ``--family v6 --equiv --table …``(#2221 任务书 §1):
    # --family / --out 对 equiv 只是合法前缀、直接剥掉,family 从表 meta 自取
    if "--equiv" in argv:
        rest: list[str] = []
        skip = False
        for a in argv:
            if skip:
                skip = False
                continue
            if a in ("--family", "--out"):
                skip = True  # 连同它的值一起剥
                continue
            if a != "--equiv":
                rest.append(a)
        return _cmd_equiv(rest)
    p = argparse.ArgumentParser(prog="python -m ipdb._segtable", description=__doc__.splitlines()[0])
    p.add_argument("--family", choices=_FAMILIES, required=True)
    p.add_argument("--out", required=True, help="数据根目录(与 IP_RADAR_DATA_DIR 同义)")
    args = p.parse_args(argv)
    logging.basicConfig(level=logging.INFO)  # 失败日志进管道尾,父进程取尾 400 字节
    # 公开参数缝(#2131 同口径):测试传桩验顺序;生产缺省从 _rebuild_child
    # 取真函数(IO → CPU,与源重建同口径)。
    if _set_io_priority is None or _set_cpu_priority is None:
        from ipdb._rebuild_child import (
            _maybe_set_cpu_low_priority,
            _maybe_set_io_low_priority,
        )
        _set_io_priority = (_set_io_priority or _maybe_set_io_low_priority)
        _set_cpu_priority = (_set_cpu_priority or _maybe_set_cpu_low_priority)
    _set_io_priority()
    _set_cpu_priority()
    build_family(args.family, Path(args.out))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())


# ---------------------------------------------------------------------------
# 只读读数(T24):开关、两族纪元、降级族与计数、过期源数;供运营轮与
# `python -m ipdb._keytable status` 一行读数拼段,不进 /api/db-status
# (模块头既有口径)。不新建任何状态,只把上面的只读计数读出来。
# ---------------------------------------------------------------------------

def status(root: Path | None = None) -> dict:
    """段表只读读数:``{"enabled", "epochs": {族: 纪元|None}, "degraded":
    [族], "degrade_count": {族: n}, "fullskip_streak": {族: n},
    "fullskip_streak_max": {族: n}, "stale": n, "stale_bloom_n": n,
    "stale_bloom_bytes": n}``;不抛(ptr 缺 → None,同 ``ptrs`` 精神)。
    fullskip_streak = 当前连续全跳数、fullskip_streak_max = 本进程最大
    连续值(#2337 r2;探针见 _fullskip_probe)。"""
    with _degrade_lock:
        degraded = sorted(_degraded)
        counts = dict(_degrade_counts)
        streak = dict(_fullskip_streak)
        streak_max = dict(_fullskip_streak_max)
    with _stale_lock:
        stale_n = len(_stale)
        bloom_n = len(_stale_blooms)
        bloom_bytes = _bloom_bytes_locked()
    return {"enabled": segtable_enabled(), "epochs": ptrs(root),
            "degraded": degraded, "degrade_count": counts,
            "fullskip_streak": streak, "fullskip_streak_max": streak_max,
            "stale": stale_n,
            "stale_bloom_n": bloom_n, "stale_bloom_bytes": bloom_bytes}


def _pid_dead(pid: int) -> bool:
    """os.kill(pid, 0) 探活:ProcessLookupError = 死;PermissionError = 活
    (属主不同,宁少删)。同 _keytable._pid_dead / _lmdb.cleanup_stale
    (#2001 先例;_keytable import 本模块,不能反向借)。"""
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return True
    except PermissionError:
        return False
    return False


def _rmtree_gone(child: Path) -> bool:
    """rmtree(ignore_errors=True) 后复查:半删或整删失败时名字还在盘上,
    必须如实 WARNING、不入 removed(原语 2/6「无证据即无话」;OCR-2319-1
    / review-T22-r1 P2-1)。"""
    shutil.rmtree(child, ignore_errors=True)
    return not (child.exists() or child.is_symlink())


def cleanup_stale(root: Path | None = None) -> list[str]:
    """进程启动时的孤儿清理(设计 §5.4):只认本模块命名规则能认出的三类
    名字,别的一概不碰(宁少删)。
      segtable.<族>.<纯数字>        纪元目录:ptr 指的那个留,其余删
      segtable.<族>.buckets-tmp     桶临时目录:删(只在建表期间该存在)
      segtable.<族>.ptr.new.<pid>   暂存 ptr:pid 死了才删
    ptr 文件不存在 = 没有现役表,纪元目录全删(同 _keytable.cleanup_stale:
    合并表是派生件,没有 ptr 就没有在用的表);ptr 在但读不出 = 一支不删、
    只清暂存 + WARNING;ptr 读取本身抛 OSError = 整族跳过(P2-2:不能让
    启动挂掉)。只在进程启动、建表链路装起来之前调(startup.
    _ensure_segtable);pool 子进程豁免(同 _lmdb.cleanup_stale:启动清理
    只由主进程做)。返回删掉的名字(相对数据目录,升序),没删回 []。
    单个项删不掉只 WARNING,不进返回名单;清扫器自己不抛。
    已知窗口(review-T22-r1 P2-3,记候选):build_family 从建目录起就用
    正式名(不像键表那样整段建表期用 .<纪元>.new.<pid> 暂存名),所以
    本函数若在别的进程建表途中跑,会把在途建表当孤儿删掉。这只在开
    IP_RADAR_SEGTABLE_BUILD 或多 worker 后才可能发生——补暂存名 + 探活
    之前不许开那两个开关(键表先例 _keytable.build_table +
    test_opponent_cleanup_during_build_spares_inflight)。
    单族规则本体在 _cleanup_stale_family(#2329 打断路径同规则复用:
    父进程 terminate 后子进程的 except 兜底不跑,由父进程回收)。"""
    if os.environ.get("IP_RADAR_POOL_CHILD"):
        return []
    if root is None:
        from ipdb import _paths
        root = _paths.data_dir()

    removed: list[str] = []
    for family in _FAMILIES:
        removed.extend(_cleanup_stale_family(family, root))
    return removed


def _cleanup_stale_family(family: str, root: Path) -> list[str]:
    """cleanup_stale 的单族本体(#2329 从中提出,打断路径复用):规则与
    「宁少删」口径见 cleanup_stale docstring。返回删掉的名字(升序)。"""
    from ipdb._sources import _lmdb

    base = table_base(family, root)
    removed: list[str] = []
    if not base.parent.is_dir():
        return removed
    try:
        cur = _lmdb.read_ptr(base)
        ptr_present = _lmdb.ptr_path(base).exists()
    except OSError as exc:
        # ptr 读不出(EACCES / EIO 等):现役纪元不明,整族跳过,
        # 不许把启动拖死(P2-2;任务书 §3.2「含 OSError」)
        logger.warning("cleanup_stale %s: ptr read failed (%s); "
                       "family skipped", base.name, exc)
        return removed
    if cur is not None:
        keep = f"{base.name}.{cur}"
    elif ptr_present:
        # ptr 文件在、读不出:现役纪元不明,宁少删(_keytable 同款)
        keep = "*"
        logger.warning("cleanup_stale %s: ptr file present but unreadable; "
                       "epoch dirs left untouched", base.name)
    else:
        keep = None
    for child in sorted(base.parent.iterdir()):
        name = child.name
        if not name.startswith(base.name + "."):
            continue
        suffix = name[len(base.name) + 1:]
        try:
            if suffix == "buckets-tmp":
                # 形状闸(P2-1):普通文件 / 符号链接交给不了 rmtree,
                # 静默空操作再报 removed 就是说谎
                if not (child.is_dir() and not child.is_symlink()):
                    continue
                if not _rmtree_gone(child):
                    logger.warning(
                        "cleanup_stale %s: failed to remove %s "
                        "completely; left on disk", base.name, name)
                    continue
            elif suffix.isdigit() and suffix.isascii() and child.is_dir():
                # isascii 闸(P3-1):isdigit 对 "²" 也 True,int() 却抛
                # ValueError(非 OSError)会穿透;_lmdb.cleanup_stale 用 [0-9]+
                if keep is None or (keep != "*" and name != keep):
                    if not _rmtree_gone(child):
                        logger.warning(
                            "cleanup_stale %s: failed to remove %s "
                            "completely; left on disk", base.name, name)
                        continue
                else:
                    continue
            elif (suffix.startswith("ptr.new.")
                  and suffix[len("ptr.new."):].isascii()
                  and suffix[len("ptr.new."):].isdigit()
                  and child.is_file()):
                pid = int(suffix[len("ptr.new."):])
                if _pid_dead(pid):
                    child.unlink(missing_ok=True)
                else:
                    logger.warning("cleanup_stale %s: staged ptr %s owned "
                                   "by live pid %d, skipping",
                                   base.name, name, pid)
                    continue
            else:
                continue
        except OSError as exc:
            logger.warning("cleanup_stale %s: failed to remove %s: %s",
                           base.name, name, exc)
            continue
        removed.append(name)
        logger.info("cleanup_stale %s: removed %s", base.name, name)
    return removed
