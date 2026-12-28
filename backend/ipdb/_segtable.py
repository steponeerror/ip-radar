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

开关 ``IP_RADAR_SEGTABLE=1`` 才允许 ``load()`` 返回表,缺省关闭;关闭时返回
``None``,现存查询路径逐字不变(本票不接线,接线属 1b 票)。

建表路径用 numpy(``backend/requirements.txt`` 钉版);加载路径 stdlib-only
(mmap + bisect + memoryview cast),查询热路径不引入 numpy。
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

# 环境开关名(设计 §7):值 = "1" 才启用;缺省关。
ENV_VAR = "IP_RADAR_SEGTABLE"

_FAMILIES = ("v4", "v6")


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
# 加载 + 成员查询(stdlib-only)
# ---------------------------------------------------------------------------


class SegTable:
    """已加载的段表:``members(ip_int)`` 返回对该地址有区间的源名列表(排序同位图位序)。

    注意:成员 ≠ 判有,证据仍由各源 lookup 给;本表只裁「该问谁」。
    """

    def __init__(self, family: str, meta: dict, dir_: Path):
        self.family = family
        self.names: list[str] = meta["names"]
        self.nseg: int = meta["nseg"]
        self.nb: int = meta["nb"]
        self.meta = meta
        self._mmaps: list[mmap.mmap] = []
        self._close_needed = True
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

    def members(self, ip_int: int) -> list[str]:
        """返回对该地址有区间的源名(按建表时的字母序);负数地址抛 ValueError。"""
        if ip_int < 0:
            raise ValueError(f"negative address: {ip_int}")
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
            # 先放掉 memoryview 导出,否则 mmap.close() 抛 BufferError
            for attr in ("_starts", "_hi", "_lo"):
                v = getattr(self, attr, None)
                if v is not None:
                    v.release()
                    delattr(self, attr)
            for m in self._mmaps:
                m.close()
            self._mmaps = []
            self._close_needed = False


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


# ---------------------------------------------------------------------------
# 终态触发重建(#2175 / 父票 #2150 a1b;设计 §5/§7 步 1 的触发半边)
#
# 链路:源任务终态 done(startup._ensure_segtable 注册的终态钩子)→ 去抖 →
# 内存阀门 → 子进程建表(现成 CLI python -m ipdb._segtable,纪律 2:独立
# 进程才开得了 LMDB 句柄)→ build_family 两段提交(.ptr 最后写 = 原子换表;
# 失败时 ptr 从未动,旧表原样)→ 进程内视图原子换新 → 保温收尾。
# 本票不接查询读面(接线属 a2 票);批池经 _epoch_fingerprint 纳入本表
# .ptr 感知换表。
# ---------------------------------------------------------------------------

logger = logging.getLogger(__name__)

# 同族两次成功建表的最小间隔(秒):启动保温期成批源接连终态,一风暴只付
# 一次整表重建;窗内的后续终态由「下一次终态触发」兜底,不丢更新(批间
# 间隔通常 ≥ 12h,60 秒窗足够)。只记成功:失败不推进去抖,下一次触发照常。
_REBUILD_DEBOUNCE_S = 60.0

# family -> 视图缓存 (epoch, SegTable);换表 = 换字典槽(原子),读方拿到的
# 旧表继续可用。旧表不 close:close 会 release memoryview / mmap,并发
# members() 会炸;旧纪元目录已被 build_family 提交尾清掉,Linux 上删文件
# 不影响已开 mmap(inode 活到最后一关),重建频率低(去抖 60s + 源批间隔),
# 留几个旧 mmap 的代价可忽略。
_view_lock = threading.Lock()
_views: dict[str, tuple] = {}

# 重建串行化:锁保护「去抖判 + 阀门判 + 起线程」决策段;state/last 只在锁内写。
_rebuild_lock = threading.Lock()
_rebuild_state: dict[str, threading.Thread | None] = {f: None for f in _FAMILIES}
_last_built: dict[str, float] = {f: 0.0 for f in _FAMILIES}
# family -> 本轮触发的 monotonic 时刻(成功日志算耗时用);与决策段同锁写。
_TRIGGER_TS: dict[str, float] = {f: 0.0 for f in _FAMILIES}


def ptrs(root: Path | None = None) -> dict:
    """两族段表当前 .ptr 纪元(没建过 → None);批池指纹与保温用。"""
    from ipdb import _paths
    from ipdb._sources import _lmdb

    root = Path(root) if root else _paths.data_dir()
    return {fam: _lmdb.read_ptr(table_base(fam, root)) for fam in _FAMILIES}


def get_view(family: str, root: Path | None = None) -> "SegTable | None":
    """进程内缓存视图:开关关 / 无表 → None;.ptr 换纪元后首次访问原子换新。

    同一纪元反复取不重复 mmap;换表把新表换进缓存槽(旧表见 _views 注释:
    不 close,交由读方自然放手)。本票只供装配与保温收尾,查询读面 a2 票
    接线时经这里取表,保证全进程同一纪元只有一份视图。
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
    with _view_lock:
        _views[family] = (epoch, t)
    return t


def _get_valve():
    """内存阀门(与源重建同一套读数,设计 §8「建表走内存阀门的同一套读数」):
    取注册表的全局 valve;取不到(异常)返回 None = 不设防,建表照起
    (阀门故障不该把派生件更新挂死,与重建侧「阀门只压并发不判死」同精神)。"""
    try:
        from ipdb import _registry
        return _registry.valve
    except Exception:
        return None


def _spawn_build(family: str, root: Path):
    """起建表子进程:现成 CLI ``python -m ipdb._segtable``(#2156 交付,本票
    不重写建表);fork 后 exec 前设 BE7 IO 优先级——照 _rebuild_child 的
    ioprio 写法(公开名 set_io_low_priority 作用于调用进程,pid 0 在
    preexec_fn 里 = fork 出的子进程),失败不挡建表(与重建子进程同契约)。
    stdout/stderr 收进来,失败时取尾部入日志。"""

    def _preexec():
        try:
            from ipdb._rebuild_child import set_io_low_priority
            set_io_low_priority()
        except Exception:
            pass

    return subprocess.Popen(
        [sys.executable, "-m", "ipdb._segtable",
         "--family", family, "--out", str(root)],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, preexec_fn=_preexec)


def _rebuild_worker(family: str, root: Path, valve, _spawn=None) -> None:
    from ipdb import _background

    name = _background.unique_name(f"segtable-rebuild-{family}")
    stop_ev = threading.Event()
    # 先登记再 start 的次序由调用方保证(maybe_rebuild 里线程已起,这里
    # 是线程体第一件事,同 _memory_valve.start_sampler 的 U4 口径)。
    _background.register(name, stop_ev.set,
                         lambda limit: _background.join_thread(
                             threading.current_thread(), limit))
    try:
        proc = (_spawn or _spawn_build)(family, root)
        out, _ = proc.communicate()
        if proc.returncode == 0:
            _last_built[family] = time.monotonic()
            try:
                get_view(family, root)   # 原子换视图;开关关 / 读失败只日志
            except Exception:
                logger.exception("segtable %s: view swap after build failed", family)
            # 保温收尾(设计 §7 步 1 判据「建表读库后表的页在 10 秒内重新读热」):
            # 只在保温总开关开着时把新表文件投进顺序读;保温线程自己不在这
            # 里等(投请求即返回),文件清单按缺省数据目录收(保温模块的口径)。
            try:
                from ipdb import _warm
                if _warm.enabled():
                    _warm.warm_files(_warm.segtable_files())
            except Exception:
                logger.debug("segtable %s: post-build warm skipped", family,
                             exc_info=True)
            logger.info("segtable %s: rebuilt and committed (%.1f s since trigger)",
                        family, _last_built[family] - _TRIGGER_TS[family])
        else:
            tail = (out or b"")[-400:].decode(errors="replace")
            # build_family 两段提交:ptr 只在成功后写,失败即旧表原样(门 4)。
            logger.warning("segtable %s: build failed rc=%s; old table kept: %s",
                           family, proc.returncode, tail.strip())
    except Exception:
        logger.exception("segtable %s: rebuild worker error; old table kept", family)
    finally:
        if valve is not None:
            valve.on_finish()
        _background.unregister(name)


def maybe_rebuild(family: str, root: Path | None = None, *, _spawn=None,
                  _valve=None, _debounce_s: float | None = None) -> bool:
    """终态触发入口:开关关 / 同族重建在跑 / 去抖窗内 / 阀门不放行 → 跳过
    (返回 False);否则起后台建表线程(返回 True)。

    跳过都不丢更新:同族在跑与去抖窗由「下一次终态触发」兜底;阀门不放行
    同样等下一次终态。失败不推进去抖(_last_built 只记成功),下一次触发
    照常重试。_spawn / _valve / _debounce_s 仅供测试注入(缺省 None =
    生产行为:Popen 子进程 / _registry.valve / 60 秒)。"""
    if not segtable_enabled():
        return False
    from ipdb import _paths

    root = Path(root) if root else _paths.data_dir()
    valve = _valve if _valve is not None else _get_valve()
    debounce_s = (_REBUILD_DEBOUNCE_S if _debounce_s is None
                  else _debounce_s)
    with _rebuild_lock:
        running = _rebuild_state[family]
        if running is not None and running.is_alive():
            return False
        now = time.monotonic()
        if now - _last_built[family] < debounce_s:
            return False
        if valve is not None and not valve.can_run():
            return False
        if valve is not None:
            valve.on_start()
        _TRIGGER_TS[family] = now
        t = threading.Thread(target=_rebuild_worker,
                             args=(family, root, valve, _spawn),
                             name=f"segtable-rebuild-{family}", daemon=True)
        _rebuild_state[family] = t
        t.start()
    return True


def on_task_terminal(task: dict, *, _spawn=None) -> None:
    """终态钩子(吃 Task.to_dict() 快照,形状同 _warm.on_task_terminal):
    源任务 done → 两族各试一次去抖重建。failed / cancelled 不触发;
    ops 轮任务与无名任务不触发;开关关时整个不做事(钩子根本不注册,
    这里再判一道防直调)。异常不出钩子(终态钩子契约:单钩异常被
    _settle 隔离,这里自己的错自己吞,不烦后续钩子)。"""
    try:
        if not segtable_enabled():
            return
        if task.get("state") != "done" or not task.get("source"):
            return
        for family in _FAMILIES:
            maybe_rebuild(family, _spawn=_spawn)
    except Exception:
        logger.exception("segtable terminal hook error")


def main(argv: list[str] | None = None) -> int:
    """CLI:``python -m ipdb._segtable --family v4 --out <data_dir>``。

    独立子进程跑(纪律 2:py-lmdb 同路径同进程单句柄)。
    """
    p = argparse.ArgumentParser(prog="python -m ipdb._segtable", description=__doc__.splitlines()[0])
    p.add_argument("--family", choices=_FAMILIES, required=True)
    p.add_argument("--out", required=True, help="数据根目录(与 IP_RADAR_DATA_DIR 同义)")
    args = p.parse_args(argv)
    build_family(args.family, Path(args.out))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
