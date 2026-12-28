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
import mmap
import os
import shutil
import time
from array import array
from dataclasses import dataclass
from pathlib import Path

# 环境开关名(设计 §7):值 = "1" 才启用;缺省关。
ENV_VAR = "IP_RADAR_SEGTABLE"

_FAMILIES = ("v4", "v6")
_BITS = {"v4": 32, "v6": 128}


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


def _read_v4_records(epoch_dir: Path) -> tuple[array, array, int]:
    """读一个 v4 纪元目录的键 → (起点 array, 终点 array, 异常条数)。

    两代键格式都认(纪律 1);旧格式 end 解析失败(未知首字节)计异常跳过,
    不中断整表(与探针 extract.py 同口径:anomalous 条数打日志)。
    """
    import lmdb
    from ipdb._sources import _lmdb

    env = lmdb.open(
        str(epoch_dir), readonly=True, lock=False, subdir=True, max_dbs=2, readahead=False
    )
    starts, ends = array("I"), array("I")
    assert starts.itemsize == 4, "array('I') 必须是 4 字节"
    bad = 0
    try:
        with env.begin() as txn:
            for k, v in txn.cursor():
                if len(k) == 5:  # 新格式:start(4B) + 前缀长(1B)
                    start = int.from_bytes(k[:4], "big")
                    plen = k[4]
                    end = start + (1 << (32 - plen)) - 1
                elif len(k) == 4:  # 旧格式:end 在值里
                    start = int.from_bytes(k, "big")
                    try:
                        end = _lmdb._end_int(v)
                    except ValueError:
                        bad += 1
                        continue
                else:  # payloads 描述符等非数据键
                    continue
                starts.append(start)
                ends.append(end)
    finally:
        env.close()
    return starts, ends, bad


def _read_v6_records(epoch_dir: Path) -> tuple[array, array, array, array, int]:
    """读一个 v6 纪元目录的键 → (起点 hi/lo, 终点 hi/lo, 异常条数)。

    返回的终点已是 end+1(128 位加一,lo 进位到 hi);(hi,lo) 回绕成 (0,0)
    即终点为 2^128−1 的整空间段,丢弃(段轴上没有「2^128」这个边界可放)。
    """
    import lmdb
    from ipdb._sources import _lmdb

    env = lmdb.open(
        str(epoch_dir), readonly=True, lock=False, subdir=True, max_dbs=2, readahead=False
    )
    shi, slo, ehi, elo = array("Q"), array("Q"), array("Q"), array("Q")
    assert shi.itemsize == 8
    mask = (1 << 64) - 1
    bad = 0
    try:
        with env.begin() as txn:
            for k, v in txn.cursor():
                if len(k) == 17:  # 新格式:start(16B) + 前缀长(1B)
                    start = int.from_bytes(k[:16], "big")
                    plen = k[16]
                    end = start + (1 << (128 - plen)) - 1
                elif len(k) == 16:  # 旧格式
                    start = int.from_bytes(k, "big")
                    try:
                        end = _lmdb._end_int(v)
                    except ValueError:
                        bad += 1
                        continue
                else:
                    continue
                end1 = end + 1
                if end1 >= 1 << 128:  # 整空间段,段轴放不下,丢弃
                    continue
                shi.append(start >> 64)
                slo.append(start & mask)
                ehi.append(end1 >> 64)
                elo.append(end1 & mask)
    finally:
        env.close()
    return shi, slo, ehi, elo, bad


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


def _merge_v6_starts(shi, slo, ehi, elo, np):
    """v6 同 v4(入参 = 逐源的 array('Q') 列表),128 位用 structured dtype 排序/去重。"""
    dt = np.dtype([("hi", "<u8"), ("lo", "<u8")])
    n = sum(len(a) for a in shi)
    ev = np.empty(n + sum(len(a) for a in ehi), dtype=dt)
    off = 0
    for hi_a, lo_a in zip(shi, slo):
        m = len(hi_a)
        ev["hi"][off : off + m] = np.frombuffer(hi_a, dtype="<u8")
        ev["lo"][off : off + m] = np.frombuffer(lo_a, dtype="<u8")
        off += m
    for hi_a, lo_a in zip(ehi, elo):  # 终点已 +1,且 (0,0) 已在读层丢弃
        m = len(hi_a)
        ev["hi"][off : off + m] = np.frombuffer(hi_a, dtype="<u8")
        ev["lo"][off : off + m] = np.frombuffer(lo_a, dtype="<u8")
        off += m
    ev.sort()
    keep = np.concatenate(([True], ev[1:] != ev[:-1]))
    return ev[keep]


def _paint(pos, per_src_ranges, bitmap_path, np):
    """逐源涂位图(探针 probe_build_lowmem V3 同法,产物与第一版逐字节一致)。

    ``per_src_ranges`` = [(起点数组, 终点数组, 终点是否含右端), ...];
    v4 终点含右端(闭区间)→ 右端 searchsorted 用 right,v6 终点已 +1(开区间)→ left。
    差分数组 + cumsum 求每段成员,``np.add.at`` 处理同点重叠;
    位图落盘为 memmap,峰值内存不随位图大小涨。
    """
    B = len(pos)
    nsrc = len(per_src_ranges)
    nb = (nsrc + 7) // 8
    bm = np.memmap(bitmap_path, mode="w+", dtype=np.uint8, shape=(B, nb))
    bm[:] = 0
    d = np.zeros(B + 1, dtype=np.int32)
    side_right = {True: "right", False: "left"}
    for s, (st, en, closed_end) in enumerate(per_src_ranges):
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
            st, en, bad = _read_v4_records(spec.epoch_dir)
            bad_total += bad
            if not len(st):
                continue
            v4_st.append(st)
            v4_en.append(en)
        else:
            shi, slo, ehi, elo, bad = _read_v6_records(spec.epoch_dir)
            bad_total += bad
            if not len(shi):
                continue
            v6_shi.append(shi)
            v6_slo.append(slo)
            v6_ehi.append(ehi)
            v6_elo.append(elo)
        kept.append(spec)
        n_records += len(st) if family == "v4" else len(shi)
    t_read = time.monotonic() - t_read
    if bad_total:
        print(f"# segtable {family}: skipped {bad_total} unparseable old-format rows")

    if family == "v4":
        pos = _merge_v4_starts(v4_st, v4_en, np)
        per_src = [
            (np.frombuffer(st, dtype=np.uint32), np.frombuffer(en, dtype=np.uint32), True)
            for st, en in zip(v4_st, v4_en)
        ]
    else:
        pos = _merge_v6_starts(v6_shi, v6_slo, v6_ehi, v6_elo, np)
        dt = np.dtype([("hi", "<u8"), ("lo", "<u8")])

        def _struct(his, los):
            a = np.empty(len(his), dtype=dt)
            a["hi"] = np.frombuffer(his, dtype="<u8")
            a["lo"] = np.frombuffer(los, dtype="<u8")
            return a

        per_src = [
            (_struct(shi, slo), _struct(ehi, elo), False)  # 终点已 +1 = 开区间
            for shi, slo, ehi, elo in zip(v6_shi, v6_slo, v6_ehi, v6_elo)
        ]

    t_paint = time.monotonic()
    starts_path = target / "starts.u32"
    if family == "v4":
        np.ascontiguousarray(pos, dtype="<u4").tofile(starts_path)
    else:
        # v6:hi / lo 两个 u8 数组,加载器 bisect 用
        np.ascontiguousarray(pos["hi"], dtype="<u8").tofile(target / "starts.hi.u64")
        np.ascontiguousarray(pos["lo"], dtype="<u8").tofile(target / "starts.lo.u64")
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
    _write_fsync(target / "meta.json", (json.dumps(meta, ensure_ascii=False) + "\n").encode())
    _fsync_dir(target)
    _lmdb._write_staged(_lmdb.ptr_path(base), str(epoch))
    # 提交完成,裁掉旧纪元目录(仿 _hashretention/_index 切换后清理;只删本表自己的)
    for d in base.parent.glob(f"{base.name}.*"):
        if d.name != target.name and d.is_dir():
            shutil.rmtree(d)

    total = time.monotonic() - t0
    rss = peak_rss_mb()
    print(
        f"# segtable {family}: sources={len(kept)} records={n_records} segments={nseg}"
        f" read={t_read:.1f}s merge+paint={t_paint:.1f}s total={total:.1f}s peak_rss={rss:.0f}MB"
    )
    print(f"# committed epoch {epoch} -> {target}")
    return meta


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

    def __init__(self, family: str, root: Path, epoch: str, meta: dict, dir_: Path):
        self.family = family
        self.root = Path(root)
        self.epoch = epoch
        self.names: list[str] = meta["names"]
        self.nseg: int = meta["nseg"]
        self.nb: int = meta["nb"]
        self.meta = meta
        self._dir = dir_
        self._mmaps: list[mmap.mmap] = []
        self._close_needed = True
        if family == "v4":
            f = open(dir_ / "starts.u32", "rb")
            self._mmaps.append(f_holder := mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ))
            f.close()
            self._starts = memoryview(f_holder).cast("I")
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
        fb = open(dir_ / "bitmap.u8", "rb")
        mb = mmap.mmap(fb.fileno(), 0, access=mmap.ACCESS_READ)
        fb.close()
        self._mmaps.append(mb)
        self._bm = mb
        if len(self._bm) != self.nseg * self.nb:
            raise ValueError(f"bitmap size mismatch: {len(self._bm)} != {self.nseg}*{self.nb}")

    def members(self, ip_int: int) -> list[str]:
        """返回对该地址有区间的源名(按建表时的字母序)。"""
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
    """加载已建好的段表;开关关 / 未建表 / 读不到 ptr → ``None``(调用方走原路径)。"""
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
    return SegTable(family, root, str(epoch), meta, d)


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
