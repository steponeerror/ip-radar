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
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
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
            n = (p.stat().st_size - 16) // 8
            epochs.append(epoch)
            paths.append(p)
        total_seconds += time.monotonic() - t0
        print(f"proto-keytable: sidecar {src.base.name} n={n} "
              f"seconds={time.monotonic() - t0:.1f} reused={1 if reused else 0}",
              flush=True)
    return paths, epochs, total_seconds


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
                   bits_per_key: float = 10.0) -> dict:
    """归并去重(设计稿 §5.2):每源一个升序数组 + 游标,循环取当前最小
    摘要,``np.searchsorted`` 一次切出该源的整个同摘要游程(任务书 §4.2,
    不逐键进 Python 堆);同摘要取最小源号为首源号,其余进例外表。
    逐条流式写 keys.bin / extra.bin,不攒整表;两个布隆都在落盘后按条数
    定尺、流式重读记录文件逐键 add(布隆尺寸要去重后条数;例外摘要
    不攒集合——例外比例没读数,集合是外推内存里最没底的一项,
    评审 #2249 r1 P2-2)。返回里带逐源条数/例外数与两个布隆的
    (bits_per_key, k, nbits),供 build_table 写进 meta(布隆文件头
    只存 k / nbits,bits_per_key 建完复原不了)。"""
    arrays = [load_sidecar(p) for p in sidecars]
    cursors = [0] * len(arrays)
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
                if s != first:
                    eb_buf.append(struct.pack(RECORD_FMT, digest, s))
                    extra_by_source[s] += 1
                    n_extra += 1
                cursors[s] = end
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
    sidecars, epochs, sidecar_seconds = ensure_sidecars(
        sources, out_dir / "negidx")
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
        "n_by_source": dict(zip(names, stats["n_by_source"])),
        "extra_by_source": dict(zip(names, stats["extra_by_source"])),
        "bloom": stats["kbloom"],
        "ebloom": stats["ebloom"],
        "sparse_every": SPARSE_EVERY,
        "byte_order": sys.byteorder,
        "sidecar_bytes": sidecar_bytes,
        "sidecar_seconds": round(sidecar_seconds, 3),
        "build_seconds": round(seconds, 3),
        "content_digest": digest,
    }
    (out_dir / "meta.json").write_text(
        json.dumps(meta, ensure_ascii=False, indent=2) + "\n")
    stats.update({"sources": len(sources), "seconds": seconds,
                  "peak_rss_mb": _peak_rss_mb(), "content_digest": digest,
                  "kbloom_mb": (out_dir / "kbloom.bin").stat().st_size / 1e6})
    return stats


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
    n_by = meta.get("n_by_source", {})
    e_by = meta.get("extra_by_source", {})
    for name in meta.get("names", []):
        print(f"source {name}: n={n_by.get(name)} extra={e_by.get(name)}")
    for name in _DATA_FILES:
        p = table / name
        print(f"{name}: {p.stat().st_size if p.exists() else 'missing'}")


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
    args = ap.parse_args(argv)
    args.fn(args)


if __name__ == "__main__":
    main()
