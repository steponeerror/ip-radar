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
from pathlib import Path

# 环境开关名(设计 §7):值 = "1" 才启用;代码缺省关(compose 生效行缺省开,#2221 T24)。
ENV_VAR = "IP_RADAR_SEGTABLE"

_FAMILIES = ("v4", "v6")

FORMAT = 2

# 格式 2 段轴页宽的兑底值:正常路径读 meta["sparse_every"],只在 meta
# 缺键时用(与写侧 T08 的 _SPARSE_EVERY 同值;OCR-2277-1:读侧不写死
# 页宽,缺键兑底只为旧 meta 不炸)。
_SPARSE_EVERY_DEFAULT = 1024


def segtable_enabled() -> bool:
    """开关是否打开(缺省关)。"""
    return os.environ.get(ENV_VAR) == "1"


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
    终点存**闭区间原值**(拆回绕在 _v6_pos_and_ranges 做,F1:终点 = 2^128−1
    的记录保留起点、涂到轴尾,与 v4 语义一致,不再整条丢)。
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


def _merge_v4_starts(st_arrays, en_arrays, np):
    """全部起点 ∪ (终点+1,回绕成 0 的丢弃) → 排序去重 → 段起点 u32 数组。"""
    n = sum(len(a) for a in st_arrays)
    en1 = np.empty(sum(len(a) for a in en_arrays), dtype=np.uint32)
    off = 0
    for a in en_arrays:
        src = np.frombuffer(a, dtype=np.uint32)
        en1[off : off + len(src)] = src
        off += len(src)
    en1 += np.uint32(1)  # 终点 = 2^32−1 时回绕成 0,下一行丢弃
    en1 = en1[en1 != 0]
    ev = np.empty(n + len(en1), dtype=np.uint32)
    off = 0
    for a in st_arrays:
        ev[off : off + len(a)] = np.frombuffer(a, dtype=np.uint32)
        off += len(a)
    ev[off:] = en1
    ev.sort()
    return ev[np.concatenate(([True], ev[1:] != ev[:-1]))]


def _merge_v6_starts(st_arrays, en1_arrays, np):
    """v6 同 v4(入参 = 逐源的 structured array 列表;en1 已是终点+1 且回绕已由调用方拆走),
    128 位用 structured dtype 排序/去重。"""
    dt = np.dtype([("hi", "<u8"), ("lo", "<u8")])
    ev = np.empty(sum(len(a) for a in st_arrays) + sum(len(a) for a in en1_arrays), dtype=dt)
    off = 0
    for a in st_arrays + en1_arrays:
        ev[off : off + len(a)] = a
        off += len(a)
    ev.sort()
    keep = np.concatenate(([True], ev[1:] != ev[:-1]))
    return ev[keep]


def _v6_pos_and_ranges(v6_shi, v6_slo, v6_ehi, v6_elo, np):
    """v6 逐源的闭区间终点 → (轴起点 merged, 逐源涂色区间)。

    闭终点 = 2^128−1 的整尾段(F1)拆出来按闭区间涂到轴尾(与 v4 的
    回绕语义一致);其余闭终点 +1 成开区间边界(+1 回绕不会出现,已拆走)。
    返回 (pos, per_src, wrapped_total)。"""
    dt = np.dtype([("hi", "<u8"), ("lo", "<u8")])
    mask64 = (1 << 64) - 1

    def _struct(his, los):
        a = np.empty(len(his), dtype=dt)
        a["hi"] = np.frombuffer(his, dtype="<u8")
        a["lo"] = np.frombuffer(los, dtype="<u8")
        return a

    st_list: list = []
    wrap_st_list: list = []
    en1_list: list = []
    per_src: list = []
    wrapped_total = 0
    for s, (shi, slo, ehi, elo) in enumerate(zip(v6_shi, v6_slo, v6_ehi, v6_elo)):
        st_a = _struct(shi, slo)
        en_a = _struct(ehi, elo)
        wrap = (en_a["hi"] == mask64) & (en_a["lo"] == mask64)
        if wrap.any():
            wrapped_total += int(wrap.sum())
            full = np.empty(int(wrap.sum()), dtype=dt)
            full["hi"] = mask64
            full["lo"] = mask64
            per_src.append((st_a[wrap], full, True, s))  # 闭区间 → 涂到轴尾
            wrap_st_list.append(st_a[wrap])          # 整尾段起点仍是段轴边界(F1)
            st_a, en_a = st_a[~wrap], en_a[~wrap]
        en1 = en_a.copy()
        en1["lo"] += np.uint64(1)
        carry = en1["lo"] == 0
        en1["hi"][carry] += np.uint64(1)
        per_src.append((st_a, en1, False, s))  # 开区间(终点已 +1)
        st_list.append(st_a)
        en1_list.append(en1)
    pos = _merge_v6_starts(st_list + wrap_st_list, en1_list, np)
    return pos, per_src, wrapped_total


def _paint(pos, per_src_ranges, bitmap_path, np):
    """逐源涂位图(探针 probe_build_lowmem V3 同法,产物与第一版逐字节一致)。

    ``per_src_ranges`` = [(起点数组, 终点数组, 终点是否含右端, 源位号 s), ...];
    v4 终点含右端(闭区间)→ 右端 searchsorted 用 right,v6 终点已 +1(开区间)→ left;
    同一源的整尾段拆出的第二条区间复用同一源位号(F1)。差分数组 + cumsum 求每段成员,
    ``np.add.at`` 处理同点重叠;位图落盘为 memmap,峰值内存不随位图大小涨。
    """
    B = len(pos)
    nsrc = max(s for _, _, _, s in per_src_ranges) + 1
    nb = (nsrc + 7) // 8
    bm = np.memmap(bitmap_path, mode="w+", dtype=np.uint8, shape=(B, nb))
    bm[:] = 0
    d = np.zeros(B + 1, dtype=np.int32)
    side_right = {True: "right", False: "left"}
    for st, en, closed_end, s in per_src_ranges:
        d[:] = 0
        i0 = np.searchsorted(pos, st, side="left")
        i1 = np.searchsorted(pos, en, side=side_right[bool(closed_end)])
        np.add.at(d, i0, 1)
        np.add.at(d, i1, -1)
        np.cumsum(d, out=d)
        on = d[:B] > 0
        bm[on, s >> 3] |= np.uint8(1 << (s & 7))
        del on
    bm.flush()
    return B, nb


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


def build_family(family: str, out_root: Path, sources: list[SourceSpec] | None = None) -> dict:
    """为一个族建段表并提交(仿源库两段提交:数据落盘 fsync → .ptr 最后)。

    ``sources`` 仅供测试注入;生产走 ``collect_sources``。
    返回 meta dict(同时写进 ``meta.json``)。
    """
    import numpy as np
    from ipdb._sources import _lmdb

    t0 = time.monotonic()
    specs = sources if sources is not None else collect_sources(family)
    base = table_base(family, out_root)
    epoch = _lmdb.next_epoch(base)
    target = _lmdb.env_dir(base, epoch)
    target.mkdir(parents=True, exist_ok=False)
    committed = False
    try:
        t_read = time.monotonic()
        bad_total = 0
        kept: list[SourceSpec] = []
        v4_st: list = []
        v4_en: list = []
        v6_shi: list = []
        v6_slo: list = []
        v6_ehi: list = []
        v6_elo: list = []
        n_records = 0
        for spec in specs:
            if family == "v4":
                st_arr, en_arr, bad = _read_records(spec.epoch_dir, 4)
                bad_total += bad
                if not len(st_arr):
                    continue
                v4_st.append(st_arr)
                v4_en.append(en_arr)
                n_records += len(st_arr)
            else:
                shi, slo, ehi, elo, bad = _read_records(spec.epoch_dir, 16)
                bad_total += bad
                if not len(shi):
                    continue
                v6_shi.append(shi)
                v6_slo.append(slo)
                v6_ehi.append(ehi)
                v6_elo.append(elo)
                n_records += len(shi)
            kept.append(spec)
        t_read = time.monotonic() - t_read
        if bad_total:
            print(f"# segtable {family}: skipped {bad_total} unparseable old-format rows")

        if not kept:
            # F3:没有任何有记录的源(空数据目录 / 纪元被重建)在合并前明确报错,
            # 不崩在 IndexError;空纪元目录由 except 分支拆掉。
            raise ValueError(
                f"segtable {family}: no enabled source has records; nothing to build"
            )

        if family == "v4":
            pos = _merge_v4_starts(v4_st, v4_en, np)
            per_src = [
                (np.frombuffer(st_arr, dtype=np.uint32), np.frombuffer(en_arr, dtype=np.uint32), True, s)
                for s, (st_arr, en_arr) in enumerate(zip(v4_st, v4_en))
            ]
        else:
            pos, per_src, wrapped = _v6_pos_and_ranges(v6_shi, v6_slo, v6_ehi, v6_elo, np)
            if wrapped:
                print(
                    f"# segtable {family}: {wrapped} full-tail rows (end = 2^128-1)"
                    " painted to axis end"
                )

        t_paint = time.monotonic()
        if family == "v4":
            starts_path = target / "starts.u32"
            np.ascontiguousarray(pos, dtype="<u4").tofile(starts_path)
            data_files = [starts_path]
        else:
            # v6:hi / lo 两个 u8 数组,加载器 bisect 用
            hi_path = target / "starts.hi.u64"
            lo_path = target / "starts.lo.u64"
            np.ascontiguousarray(pos["hi"], dtype="<u8").tofile(hi_path)
            np.ascontiguousarray(pos["lo"], dtype="<u8").tofile(lo_path)
            data_files = [hi_path, lo_path]
        bitmap_path = target / "bitmap.u8"
        nseg, nb = _paint(pos, per_src, bitmap_path, np)
        t_paint = time.monotonic() - t_paint

        meta = {
            "family": family,
            "names": [s.name for s in kept],
            "epochs": [s.epoch_label for s in kept],
            "nseg": int(nseg),
            "nb": int(nb),
            "disjoint": [bool(s.disjoint) for s in kept],
            "category": [s.category for s in kept],
            "is_threat": [bool(s.is_threat) for s in kept],
            "is_private": [bool(s.is_private) for s in kept],
        }
        # F2:写 .ptr 前对数据文件逐一 fsync(ndarray.tofile / memmap.flush 都不保证
        # inode 落盘,断电可能留下零长或全零 starts;§4.1「数据 fsync → .ptr 最后」)
        for p in (*data_files, bitmap_path):
            with open(p, "rb") as f:
                os.fsync(f.fileno())
        _write_fsync(target / "meta.json", (json.dumps(meta, ensure_ascii=False) + "\n").encode())
        _fsync_dir(target)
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
            f"# segtable {family}: sources={len(kept)} records={n_records} segments={nseg}"
            f" read={t_read:.1f}s merge+paint={t_paint:.1f}s total={total:.1f}s peak_rss={rss:.0f}MB"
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
        # 页计数自检(格式 2;格式 1 恒 0):定位每进一页段轴 +1,
        # 每次真读成员表(tseg / toff / members)+1。
        self._axis_pages = 0
        self._member_pages = 0
        if self.format >= 2:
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

    def _init_format2(self, family: str, dir_: Path) -> None:
        """格式 2 读面(#2221 设计稿 §4.1;原型 MergedTable.__init__ 移植)。

        v6 的格式 2 归 T17,这里先拒;数据面用 ndarray 视图与原型同款——
        T11 隔离实验(work-log-2221-T11.md)memoryview.cast 与 np.frombuffer
        两版 RSS 同样涨,涨的是映射文件页,靠 drop_pages 归还(取舍见模块
        docstring)。
        """
        if family != "v4":
            raise ValueError(f"segtable format 2 not supported for {family} (v6 is T17)")
        # 只认格式 2,不认假想的更高格式(self.format >= 2 会拿格式 2 的代码
        # 去读没定义的布局;needs_rebuild 的 != FORMAT 口径与此对齐)
        if self.format != FORMAT:
            raise ValueError(f"segtable format {self.format} not supported (read side knows {FORMAT})")
        import numpy as np
        from ipdb import _bloom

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

        self._starts = _arr("starts.u32", "<u4")
        # 长度自检对格式 1 同款(load docstring 的 F2 口径;半写产物会让
        # 定位静默偏移、members 静默漏源,最不该静默)
        if len(self._starts) != self.nseg:
            raise ValueError(
                f"starts count mismatch: {len(self._starts)} != nseg {self.nseg}"
            )
        # nb_dense == 0 时 enrich.u8 是合法的 0 字节文件,mmap 不了,置 None
        self._enrich = _mm("enrich.u8") if self.nb_dense else None
        # 长度自检同款(review-2290-r2 P2-1):截短的富化位图会在查询路径
        # 上 IndexError,防线要立在加载时
        if self._enrich is not None and self._enrich.size() != self.nseg * self.nb_dense:
            raise ValueError(
                f"enrich size mismatch: {self._enrich.size()}"
                f" != nseg {self.nseg} * nb_dense {self.nb_dense}"
            )
        self._members = _arr("members.u16", "<u2")
        if len(self._members) != int(self.meta["n_members"]):
            raise ValueError(
                f"members count mismatch: {len(self._members)}"
                f" != n_members {self.meta['n_members']}"
            )
        self._tseg = _arr("tseg.u32", "<u4")
        if len(self._tseg) != int(self.meta["n_tseg"]):
            raise ValueError(
                f"tseg count mismatch: {len(self._tseg)} != n_tseg {self.meta['n_tseg']}"
            )
        self._toff = _arr("toff.u32", "<u4")
        if len(self._toff) != int(self.meta["n_tseg"]) + 1:
            raise ValueError(
                f"toff count mismatch: {len(self._toff)}"
                f" != n_tseg {self.meta['n_tseg']} + 1"
            )
        self._bloom = _bloom.Bloom.from_bytes(_mm("sbloom.bin"))
        # sparse.idx 每项 8 字节(起点 u32 + 段号 u32);拆成两个 Python 列表
        # 预算好,查询只做 bisect
        sparse = np.frombuffer(_mm("sparse.idx"), dtype="<u4")
        # 长度自检同款(review-2290-r2 P2-1):项数 = ceil(nseg / every)
        # (写侧 write_sparse_idx),奇数项或项数不符会让 _locate 静默
        # 定位到更早的页 → members 静默答错,加载时就拒
        n_expect = (self.nseg + self._every - 1) // self._every
        if len(sparse) % 2 or len(sparse) // 2 != n_expect:
            raise ValueError(
                f"sparse.idx entries mismatch: {len(sparse) // 2}"
                f" != ceil(nseg {self.nseg} / every {self._every}) = {n_expect}"
            )
        self._sparse_starts = sparse[0::2].tolist()
        self._sparse_segnos = sparse[1::2].tolist()

    def axis_pages_read(self) -> int:
        """本进程 _locate 累计读的段轴页数(每次进页 +1,自检用)。"""
        return self._axis_pages

    def member_pages_read(self) -> int:
        """本进程累计真读成员表(tseg / toff / members)的次数(自检用)。"""
        return self._member_pages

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
        每次 +1);地址在首段之前只看稀疏索引第 0 项,不碰段轴。"""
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

    def _member_ids_at(self, idx: int) -> list[int]:
        """已知段号的成员来源号升序去重(原型 _members_at 移植):富化位图
        行 ∪ 成员表;布隆说有才走成员表,且 tseg 二分必须真命中——布隆
        假阳性只多一次二分,不多回成员。"""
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
            for attr in ("_starts", "_hi", "_lo", "_members", "_tseg", "_toff"):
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
    """该族是否需要(重)建:ptr 没指到表,或指到的 meta 不是格式 2。

    升级钩子用(#2221 设计稿 §9,R6):master 上已有的格式 1 表
    照常服务,启动侧据此排一次重建;重建仍走去抖与阀门,不抢查询。
    接线随写侧 PR(本票无调用方;写侧未换格式前接上等于每次启动
    白建一次格式 1 → 格式 1 的重建)。
    """
    from ipdb import _paths
    from ipdb._sources import _lmdb

    root = Path(root) if root else _paths.data_dir()
    base = table_base(family, root)
    epoch = _lmdb.read_ptr(base)
    if epoch is None:
        return True
    meta = json.loads((_lmdb.env_dir(base, epoch) / "meta.json").read_text())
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
# 模块加载后不再写,零额外开销)。
TUNING = {"debounce_s": _REBUILD_DEBOUNCE_S,
          "max_wait_s": _REBUILD_MAX_WAIT_S,
          "poll_s": _POLL_S}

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

# 按族降级状态(裁决 2):load 抛错退回全源直问,warning 每族每进程一次、
# 恢复 info 一次;只读计数供运营轮与 bench 读(本票不进 /api/db-status)。
_degrade_lock = threading.Lock()
_degraded: set[str] = set()
_degrade_counts: dict[str, int] = {}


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
                else:
                    _stale.add((family, name))
            except Exception:
                _stale.add((family, name))   # 读不出 = 落后,宁少算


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


def _note_degrade(family: str, err: Exception) -> None:
    """降级记账:warning 每族每进程一次(裁决 2),计数供运营轮读。"""
    with _degrade_lock:
        _degrade_counts[family] = _degrade_counts.get(family, 0) + 1
        first = family not in _degraded
        _degraded.add(family)
    if first:
        logger.warning("segtable %s: load failed (%s: %s); family falls "
                       "back to direct queries", family,
                       type(err).__name__, err)


def _note_recovered(family: str) -> None:
    """恢复记账:info 一次(裁决 2)。"""
    with _degrade_lock:
        if family not in _degraded:
            return
        _degraded.discard(family)
    logger.info("segtable %s: view recovered; member-skip path resumed",
                family)


def scan_view(family: str) -> "SegTable | None":
    """扫描接线的取视图(#2193 a3):开关关 / 无表 → None;load 抛错按族
    降级(_note_degrade,warning 每族每进程一次)返回 None。与 query_skip_names
    的取视图同一套守卫;视图由进程缓存(_views)整场持有,扫描期中途换表
    不换视图(裁决 1:无终态钩子、无周期对账)。开关由调用方(UnitScanner
    .__init__)先判,get_view 第一行也判,这里不再重复。"""
    try:
        return get_view(family)
    except (OSError, ValueError, KeyError, TypeError, IndexError) as e:
        _note_degrade(family, e)
        return None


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
    _note_degrade(family, err)


def query_skip_names(addr) -> "frozenset[str] | None":
    """collect 接线(#2188):开关开且该族表可用时,返回本地址可跳过的
    源名集合(表收录 − 成员 − 过期源);None = 全源直问。

    每一条跳过都必须等价于「问了也空」(设计 §4.1 第 5 点,验收 =
    逐字节门);不在表里的源、stale 集里的源、无表 / 降级 / 开关关,
    一律不跳。"""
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
    try:
        member = frozenset(view.members(int(addr)))
    except (ValueError, KeyError, TypeError, IndexError):
        # 保留地址早被 lookup_with_input 守卫拦走,不该到这里;按族降级
        # 并留 bug 证据(任务书要点 3:不许吞)。
        logger.exception("segtable %s: members() raised for %s; bug", family, addr)
        _note_degrade(family, ValueError("members() on collect path"))
        return None
    with _stale_lock:
        # r2 修:按 (族, 源名) 查集合;仍只做成员判断,零额外 IO。
        return frozenset(n for n in view.names
                         if n not in member and (family, n) not in _stale)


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
        max_wait_s = TUNING["max_wait_s"]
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
                _pending.clear()
                _pending_since = None
                _debounce_deadline = 0.0
            for family in _FAMILIES:
                if stop_ev.is_set():
                    return
                try:
                    _build_family_now(family, root, stop_ev, manager=manager)
                except Exception:
                    logger.exception("segtable %s: build attempt error", family)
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


def on_task_terminal(task: dict) -> None:
    """终态钩子(吃 Task.to_dict() 快照,形状同 _warm.on_task_terminal):
    源任务 done 只登记进待刷新集合并起/顺延去抖计时(评审 F1:钩子不取
    阀门、不起子进程;阀门在计时线程到点建表时等)。failed / cancelled /
    queued 不登记;ops 轮任务(F8,守卫实写)与无名任务不登记;开关关时
    整个不做事(钩子根本不注册,这里再判一道防直调)。异常不出钩子
    (终态钩子契约:单钩异常被 _settle 隔离,这里自己的错自己吞)。进程
    重启计时全丢(集合与计时都在内存):重启前完成、未建进表的源要等
    下一次终态重新计时,可接受(见模块头注释)。"""
    try:
        if not segtable_enabled():
            return
        source = task.get("source")
        if task.get("state") != "done" or not source:
            return
        from ipdb._task_state import OPS_ROUND_SOURCE
        if source == OPS_ROUND_SOURCE:
            return
        now = time.monotonic()
        global _pending_since, _debounce_deadline
        with _pending_lock:
            if _pending_since is None:
                _pending_since = now
            _debounce_deadline = now + TUNING["debounce_s"]
            _pending.add(source)
            mark_source_stale(source)   # a2 裁决 1a:终态入集,建表窗口直问
            _ensure_timer_locked()
        _timer_wake.set()
    except Exception:
        logger.exception("segtable terminal hook error")


def main(argv: list[str] | None = None, *, _set_io_priority=None,
         _set_cpu_priority=None) -> int:
    """CLI:``python -m ipdb._segtable --family v4 --out <data_dir>``。

    独立子进程跑(纪律 2:py-lmdb 同路径同进程单句柄)。IO / CPU 优先级
    在这里(子进程入口)设,与源重建 _rebuild_child 同口径(评审 F3:
    不用 preexec_fn,多线程父进程 fork 后跑 Python 代码不安全;两项都受
    IP_RADAR_REBUILD_NICE / IP_RADAR_REBUILD_IONICE 门控)。"""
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
    [族], "degrade_count": {族: n}, "stale": n}``;不抛(ptr 缺 → None,
    同 ``ptrs`` 精神)。"""
    with _degrade_lock:
        degraded = sorted(_degraded)
        counts = dict(_degrade_counts)
    with _stale_lock:
        stale_n = len(_stale)
    return {"enabled": segtable_enabled(), "epochs": ptrs(root),
            "degraded": degraded, "degrade_count": counts, "stale": stale_n}
