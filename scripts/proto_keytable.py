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
- ``meta.json``:口径与读数(源名、纪元、条数、布隆参数、耗时、摘要)。

只读数据目录;边车写进 ``--out`` 下的 ``negidx/``,不碰 ``backend/data``。
内存 = 边车 mmap 级读取 + 小输出缓冲,不整表进内存(J6,任务书 §5)。
本文件独立,不 import ``scripts/proto_merged.py``(并行票 T08–T12 在改它)。
"""

from __future__ import annotations

import argparse
import bisect
import hashlib
import json
import mmap
import os
import random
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
PAGE_SIZE = 4096            # 缺页计数按 4 KiB 页(设计稿 §4.2 / 任务书 §4.2)
_FP_PROBES = 100_000        # verify 误判率探针数(任务书 §4.2 ④)
_REC_DTYPE = np.dtype([("d", ">u8"), ("s", ">u2")])

# 源名 → 键族归属:手工表(T14 §8 口径,归错族只影响分族读数);
# 新键库上线时在此补一行,事实包里列「源名 → 族」让所有者能核。
_FAMILY_BY_SOURCE = {
    "netapi_domains.jsonl": "域名",
}


def _sidecar_source_name(p: Path) -> str | None:
    """边车文件名 → 源名:``<源名>.strkeys.lmdb.negidx.<纪元>.u64``
    (``_strkeys_negidx.side_path`` 的落盘形态);不匹配回 None。"""
    import re
    m = re.match(r"^(.*)\.strkeys\.lmdb\.negidx\.\d+\.u64$", p.name)
    return m.group(1) if m else None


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
                    sidecar_dir: Path) -> tuple[list[Path], list[int]]:
    """每个键库取现役纪元边车(任务书 §4.2:load 非 None 复用,None 就
    build);边车目录由 ``_strkeys_negidx.DIR_VAR`` 指到表目录下。"""
    from ipdb import _strkeys_negidx
    from ipdb._sources import _lmdb
    sidecar_dir.mkdir(parents=True, exist_ok=True)
    os.environ[_strkeys_negidx.DIR_VAR] = str(sidecar_dir)
    paths: list[Path] = []
    epochs: list[int] = []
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
            n = (p.stat().st_size - 16) // 8
            epochs.append(epoch)
            paths.append(p)
        print(f"proto-keytable: sidecar {src.base.name} n={n} "
              f"seconds={time.monotonic() - t0:.1f} reused={1 if reused else 0}",
              flush=True)
    return paths, epochs


def load_sidecar(path: Path) -> np.ndarray:
    """16 字节头(锚比对在 ``_strkeys_negidx.load`` 已管,本票复用其产物)
    之后是本机序 ``array('Q')`` 裸字节;按小端 u64 读出,升序去重。"""
    raw = path.read_bytes()
    if len(raw) < 16 or (len(raw) - 16) % 8 != 0:
        raise ValueError(f"{path.name}: sidecar 长度不对 {len(raw)}")
    return np.frombuffer(raw, dtype="<u8", offset=16)


def _flush(buf: list[bytes], f) -> None:
    if buf:
        f.write(b"".join(buf))
        buf.clear()


def _write_sparse_index(out_dir: Path, name: str, n: int, digest_at) -> None:
    """每 400 条一项的稀疏索引 + 末项哨兵(记录号 = n,摘要 0)。"""
    items = bytearray()
    for i in range(0, n, SPARSE_EVERY):
        items += struct.pack(IDX_FMT, digest_at(i), i)
    items += struct.pack(IDX_FMT, 0, n)
    (out_dir / name).write_bytes(bytes(items))


def _sidecar_path_at(path: Path, rec: int) -> int:
    """第 rec 条 10 字节记录的摘要(大端 u64)。"""
    with open(path, "rb") as f:
        f.seek(rec * RECORD_SIZE)
        return struct.unpack(">Q", f.read(8))[0]


def merge_sidecars(sidecars: list[Path], names: list[str], out_dir: Path,
                   bits_per_key: float = 10.0) -> dict:
    """归并去重(设计稿 §5.2):每源一个升序数组 + 游标,循环取当前最小
    摘要,``np.searchsorted`` 一次切出该源的整个同摘要游程(任务书 §4.2,
    不逐键进 Python 堆);同摘要取最小源号为首源号,其余进例外表。
    逐条流式写 keys.bin / extra.bin,不攒整表;键布隆在落盘后按
    n_keys 定尺、从 keys.bin 重读摘要逐键 add(布隆尺寸要去重后条数)。"""
    arrays = [load_sidecar(p) for p in sidecars]
    cursors = [0] * len(arrays)
    out_dir.mkdir(parents=True, exist_ok=True)
    kb_buf: list[bytes] = []
    eb_buf: list[bytes] = []
    extra_digests: set[int] = set()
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
                if s != first:
                    eb_buf.append(struct.pack(RECORD_FMT, digest, s))
                    extra_digests.add(digest)
                    n_extra += 1
                cursors[s] = end
            if len(kb_buf) >= 65536:
                _flush(kb_buf, kf)
            if len(eb_buf) >= 65536:
                _flush(eb_buf, ef)
        _flush(kb_buf, kf)
        _flush(eb_buf, ef)
    kbloom = _make_bloom(n_keys, bits_per_key)
    rec = np.dtype([("d", ">u8"), ("s", ">u2")])
    with open(out_dir / "keys.bin", "rb") as f:
        while chunk := f.read(RECORD_SIZE * 65536):
            for d in np.frombuffer(chunk, dtype=rec)["d"]:
                kbloom.add(int(d))
    ebloom = _make_bloom(max(len(extra_digests), 1), 10.0)
    for d in extra_digests:
        ebloom.add(d)
    (out_dir / "kbloom.bin").write_bytes(kbloom.to_bytes())
    (out_dir / "ebloom.bin").write_bytes(ebloom.to_bytes())
    _write_sparse_index(out_dir, "sparse.idx", n_keys,
                        lambda i: _sidecar_path_at(out_dir / "keys.bin", i))
    _write_sparse_index(out_dir, "eidx", n_extra,
                        lambda i: _sidecar_path_at(out_dir / "extra.bin", i))
    return {"n_keys": n_keys, "n_extra": n_extra,
            "n_extra_digests": len(extra_digests)}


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
        fh = hashlib.sha256((out_dir / name).read_bytes()).hexdigest()
        h.update(f"{name}:{fh}\n".encode("utf-8"))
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
    sidecars, epochs = ensure_sidecars(sources, out_dir / "negidx")
    t0 = time.monotonic()
    stats = merge_sidecars(sidecars, names, out_dir, bits_per_key)
    seconds = time.monotonic() - t0
    digest = content_digest(out_dir)
    sidecar_bytes = sum(p.stat().st_size for p in sidecars)
    from ipdb import _strkeys
    meta = {
        "format": KEYS_FORMAT,
        "names": names,
        "epochs": epochs,
        "KEYS_FORMAT_REV": _strkeys.KEYS_FORMAT_REV,
        "n_keys": stats["n_keys"],
        "n_extra": stats["n_extra"],
        "n_extra_digests": stats["n_extra_digests"],
        "sparse_every": SPARSE_EVERY,
        "byte_order": sys.byteorder,
        "sidecar_bytes": sidecar_bytes,
        "build_seconds": round(seconds, 3),
        "content_digest": digest,
    }
    (out_dir / "meta.json").write_text(
        json.dumps(meta, ensure_ascii=False, indent=2) + "\n")
    stats.update({"sources": len(sources), "seconds": seconds,
                  "peak_rss_mb": _peak_rss_mb(), "content_digest": digest,
                  "kbloom_mb": (out_dir / "kbloom.bin").stat().st_size / 1e6})
    return stats


class KeyTable:
    """键表只读句柄(设计稿 §4.2 读顺序):键布隆说否 → 回 (),0 页;
    说是 → sparse.idx 定页 → keys.bin 一页二分取首源号;例外小布隆说有
    → eidx 定页 → extra.bin 逐页取其余来源号。布隆与稀疏索引在打开时
    常驻(mmap + 小数组),keys.bin / extra.bin 按 4 KiB 页计读数。"""

    def __init__(self, table_dir, family=None):
        from ipdb import _bloom
        table_dir = Path(table_dir)
        self.dir = table_dir
        self.family = family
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
        self._sparse = self._read_index("sparse.idx", self.n_keys)
        self._eidx = self._read_index("eidx", self.n_extra)

    def _read_index(self, name: str, n: int) -> list[tuple[int, int]]:
        """稀疏索引项(不含哨兵);哨兵 (0, n) 只做边界,不进列表。"""
        mm = self._maps[name]
        items = [struct.unpack_from(IDX_FMT, mm, off)
                 for off in range(0, len(mm), IDX_SIZE)]
        if not items or items[-1] != (0, n):
            raise ValueError(f"{name}: 末项不是哨兵 (0, {n})")
        return items[:-1]

    @staticmethod
    def digest(key: str) -> int:
        """规范键 → 摘要 u64:与 `_strkeys_negidx.build` 同口径
        (sha256 前 8 字节大端,key 须已是规范键)。"""
        from ipdb import _strkeys
        return int.from_bytes(_strkeys._digest(key)[:8], "big")

    def pages_read(self) -> int:
        return self._pages

    def _page(self, name: str, idx: list[tuple[int, int]], n: int,
              digest: int) -> tuple[int, int] | None:
        """稀疏索引定位页并取整页记录,返回页内 (起始记录号, 记录数组)。"""
        j = bisect.bisect_right([d for d, _ in idx], digest) - 1
        if j < 0:
            return None
        start = idx[j][1]
        end = idx[j + 1][1] if j + 1 < len(idx) else n
        mm = self._maps[name]
        off = start * RECORD_SIZE
        length = (end - start) * RECORD_SIZE
        self._pages += (length + PAGE_SIZE - 1) // PAGE_SIZE
        arr = np.frombuffer(mm, dtype=_REC_DTYPE, count=end - start, offset=off)
        return start, arr

    def sources(self, digest: int) -> tuple[int, ...]:
        if digest not in self.kbloom:
            return ()
        page = self._page("keys.bin", self._sparse, self.n_keys, digest)
        if page is None:
            return ()                      # 布隆假阳性:页里没有
        arr = page[1]
        hit = np.searchsorted(arr["d"], digest)
        if hit >= len(arr) or int(arr["d"][hit]) != digest:
            return ()
        out = [int(arr["s"][hit])]
        if self.n_extra and digest in self.ebloom:
            k = 0
            while True:
                page_e = self._page("extra.bin", self._eidx, self.n_extra,
                                    digest)
                if page_e is None:
                    break
                arr_e = page_e[1]
                h = int(np.searchsorted(arr_e["d"], digest))
                while h < len(arr_e) and int(arr_e["d"][h]) == digest:
                    out.append(int(arr_e["s"][h]))
                    h += 1
                # 游程跨页:下一页首条仍是同一摘要才续读
                if h < len(arr_e) or (page_e[0] + len(arr_e) >= self.n_extra):
                    break
                if int(np.frombuffer(
                        self._maps["extra.bin"], dtype=_REC_DTYPE, count=1,
                        offset=(page_e[0] + len(arr_e)) * RECORD_SIZE)["d"][0]) \
                        != digest:
                    break
                k += 1
                if k > self.n_extra:
                    break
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

    rec = np.dtype([("d", ">u8"), ("s", ">u2")])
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
            a = np.frombuffer(chunk, dtype=rec)
            ds = a["d"].tolist()
            if any(b <= a_ for a_, b in zip(ds, ds[1:])):
                structure_ok = False
                problems.append("structure: keys.bin 有非严格升序/重复")
                break
            if prev_d is not None and ds[0] <= prev_d:
                structure_ok = False
                problems.append("structure: keys.bin 跨块非严格升序")
                break
            prev_d = ds[-1] if ds else prev_d
    prev_pair = None
    with open(table_dir / "extra.bin", "rb") as f:
        while chunk := f.read(RECORD_SIZE * 65536):
            a = np.frombuffer(chunk, dtype=rec)
            pairs = list(zip(a["d"].tolist(), a["s"].tolist()))
            if any(prev_pair is not None and p <= prev_pair
                   for p in pairs):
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
    try:
        for p in sorted(sidecar_dir.glob("*.u64")):
            name = _sidecar_source_name(p)
            if name not in meta["names"]:
                problems.append(f"sidecar {p.stem}: 不在 meta.names")
                continue
            src = meta["names"].index(name)
            for d in load_sidecar(p).tolist():
                checked += 1
                if src not in kt.sources(int(d)):
                    miss += 1
                    if miss <= 3:
                        problems.append(f"miss: {name}[{src}] 摘要 {d:x} 不在表"
                                        "或不含该源")
        fp = 0
        rng = random.Random(seed)
        for _ in range(_FP_PROBES):
            if rng.getrandbits(64) in kt.kbloom:
                fp += 1
    finally:
        kt.close()
    fp_rate = fp / _FP_PROBES
    expected = _bloom.theoretical_fp_rate(10.0, 5)
    ok = digest_ok and structure_ok and miss == 0 \
        and not any(p.startswith("sidecar") for p in problems)
    res = {"ok": ok, "digest_ok": digest_ok, "structure_ok": structure_ok,
           "n_keys": int(meta["n_keys"]), "checked": checked, "miss": miss,
           "fp_rate": fp_rate, "fp_expected": expected, "problems": problems}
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
            int(d) for d in load_sidecar(p).tolist())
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
          f"content_digest={stats['content_digest'][:12]}")


def cmd_inspect(args) -> None:
    table = Path(args.table)
    meta = json.loads((table / "meta.json").read_text())
    for k, v in meta.items():
        print(f"{k}: {v}")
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
          f"expected={res['fp_expected']:.5f}(理论)")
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


def main(argv=None) -> None:
    ap = argparse.ArgumentParser(prog="proto_keytable")
    sub = ap.add_subparsers(dest="cmd", required=True)
    ps = sub.add_parser("build", help="键表建表(边车归并去重,只量不改)")
    ps.add_argument("--data-dir", required=True, help="数据目录(含各键库)")
    ps.add_argument("--out", required=True, help="表目录(边车写其下 negidx/)")
    ps.add_argument("--limit-sources", type=int, default=None)
    ps.add_argument("--bits-per-key", type=float, default=10.0)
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
    pb.add_argument("--n", type=int, default=20000)
    pb.add_argument("--miss-ratio", type=float, default=0.5)
    pb.add_argument("--rounds", type=int, default=2)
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
