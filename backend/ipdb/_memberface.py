"""成员面格式 3「成员面」写入器 + 转码 + 自检(#2221 T37,设计票 #2322)。

格式 F(设计出处:docs/reports/2026-12-29-scale-1000/design-members-compress.md §3;
原型读数同文附录 A.3):
- ``strec.bin``:按 1024 段的轴页顺序,每页一块 = 128 B 存在位图(低位在前)
  + 本页每个有成员段一个 u32 行号(按段号升序);
- ``rows.bin``:行字典,首次出现顺序;每行 = LEB128(k) + k 个升序来源号的 LEB128 差分;
- ``rows.off``:u32 × (D + 1),每行起点,末项 = 文件长度(无哨兵,与格式 2 的 toff 不同);
- ``blk.off``:u32 × (页数 + 1),每页块起点,末项 = 文件长度。

页号口径 = ``segno >> 10``,与 _segtable.py 的 ``_SPARSE_EVERY_DEFAULT = 1024`` 轴页一致。
本模块只被测试与开发子命令调用,生产读侧(T38 接线前)不经过这里。
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import numpy as np

PAGE_SEGS = 1024  # 轴页大小,与 _segtable 的 _SPARSE_EVERY 同口径
PRES_BYTES = PAGE_SEGS // 8  # 128 B 存在位图
WORDS = PRES_BYTES // 8  # 每页 16 个 u64 字

# 指纹 / 精确比对的段块大小(T38 分块流式):块内成员临时 ≈ 块段数 ×
# 均宽 × 24 B,262,144 段 × 均宽 10 ≈ 60 MB 量级,足够向量化又不随全表涨
_CHUNK_SEGS = 1 << 18

def _leb128(x: int) -> bytes:
    if x < 0:
        raise ValueError("LEB128 差分编码要求升序行,遇到负值")
    out = bytearray()
    while True:
        b = x & 0x7F
        x >>= 7
        if x:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def _encode_row(srcs) -> bytes:
    """LEB128(k) + k 个升序来源号的 LEB128 差分(首个存原值)。"""
    out = bytearray(_leb128(len(srcs)))
    prev = 0
    for v in srcs:
        out += _leb128(int(v) - prev)
        prev = int(v)
    return bytes(out)


def _decode_row(buf: bytes, a: int, b: int) -> list[int]:
    pos, k, s = a, 0, 0
    while True:
        c = buf[pos]
        pos += 1
        k |= (c & 0x7F) << s
        if not c & 0x80:
            break
        s += 7
    out: list[int] = []
    cur = 0
    for _ in range(k):
        v, s = 0, 0
        while True:
            c = buf[pos]
            pos += 1
            v |= (c & 0x7F) << s
            if not c & 0x80:
                break
            s += 7
        cur += v
        out.append(cur)
    return out


def _fingerprints(members: np.ndarray, st: np.ndarray, w: np.ndarray) -> tuple[np.ndarray, np.ndarray]:
    """每段双 64 位多项式指纹,分块流式(T38,review-T37-r1 P2-B):
    旧实现一条式建 q / pos / cs 全表临时数组(≈ 40 B/成员,2 亿成员
    = 8 GB 级),改成按段块流式——成员侧临时数组只活一块,峰值 =
    2 × 8 B/段(输出指纹)+ 单块成员临时(块内成员数 × ≈ 24 B;
    _CHUNK_SEGS 段/块,成员侧 ≈ _CHUNK_SEGS × 均宽 × 24 B)。
    公式与旧实现逐项同(cs0 领零前缀代替 where 哨兵,u64 溢出回绕同)。"""
    n = len(st)
    out = np.empty((2, n), dtype=np.uint64)
    bases = (np.uint64(1099511628211), np.uint64(1469598103934665603))
    for c0 in range(0, n, _CHUNK_SEGS):
        c1 = min(c0 + _CHUNK_SEGS, n)
        s = st[c0:c1]
        ww = w[c0:c1]
        a0 = int(s[0])
        a1 = int(s[-1] + ww[-1])
        m = members[a0:a1]
        sl0 = s - a0
        pos = np.arange(len(m), dtype=np.int64) - np.repeat(sl0, ww)
        for bi, base in enumerate(bases):
            pw = np.ones(int(ww.max()) + 1, dtype=np.uint64)
            with np.errstate(over="ignore"):
                for j in range(1, len(pw)):
                    pw[j] = pw[j - 1] * base
                cs0 = np.zeros(len(m) + 1, dtype=np.uint64)
                np.cumsum(m.astype(np.uint64) * pw[pos], out=cs0[1:])
                out[bi, c0:c1] = cs0[sl0 + ww] - cs0[sl0]
    return out[0], out[1]


def _group_rows(members: np.ndarray, st: np.ndarray, w: np.ndarray, n: int) -> np.ndarray:
    """每段的行组号(0..G-1),按**内容**判等。

    主路径:双 64 位多项式指纹分桶(np.unique,向量化;指纹按段块流式算,
    见 _fingerprints);分桶后对每段与组代表做逐成员精确比对(宽度 +
    全部成员,同样按段块流式),出处同原型 proto_f.py 的
    segment_vs_class_rep_mismatch 核对。指纹只在桶间起速作用,最终判等
    一律是内容——所以多项式对「尾零」之类的结构性碰撞(如行 [x] vs
    [x,0])不会漏成一行。比对发现不合组时退回逐行 bytes 键的精确路径
    (慢,且键字典驻全表行,只在指纹真撞上时走到)。
    """
    if n == 0:
        return np.empty(0, dtype=np.int64)
    h0, h1 = _fingerprints(members, st, w)
    rec = np.empty(n, dtype=[("a", "<u8"), ("b", "<u8")])
    rec["a"], rec["b"] = h0, h1
    _, inv = np.unique(rec, return_inverse=True)
    inv = inv.ravel().astype(np.int64)
    # 精确内容比对:每段 vs 其组代表(宽度 + 逐成员),按段块流式
    first = np.empty(int(inv.max()) + 1, dtype=np.int64)
    first[inv[::-1]] = np.arange(n)[::-1]  # 每组首次出现的段下标
    rep = first[inv]
    bad = 0
    for c0 in range(0, n, _CHUNK_SEGS):
        c1 = min(c0 + _CHUNK_SEGS, n)
        s = st[c0:c1]
        ww = w[c0:c1]
        a0 = int(s[0])
        a1 = int(s[-1] + ww[-1])
        m = members[a0:a1]
        sl0 = s - a0
        same_w = ww == w[rep[c0:c1]]
        q = np.arange(len(m), dtype=np.int64)
        # 索引目标是全表 members(输入本身,不算临时);临时数组只按块内成员建
        expected = members[
            np.repeat(st[rep[c0:c1]], ww)
            + ((a0 + q) - np.repeat(s, ww))
        ]
        bad += int((~same_w).sum() + (expected != m).sum())
    if bad == 0:
        return inv
    # 退路:逐行 bytes 键,首现序直接成组(指纹撞车才会走到)
    keys: dict[bytes, int] = {}
    inv2 = np.empty(n, dtype=np.int64)
    for i in range(n):
        k = members[int(st[i]):int(st[i]) + int(w[i])].tobytes()
        inv2[i] = keys.setdefault(k, len(keys))
    return inv2


def write_member_face(
    tseg: np.ndarray,
    toff: np.ndarray,
    members: np.ndarray,
    nseg: int,
    out_dir: Path,
) -> dict:
    """从格式 2 的 (tseg, toff, members, nseg) 写出格式 3 的 4 个文件。

    tseg 必须按段号严格升序(格式 2 的写侧口径)。返回字节数与计数。

    峰值内存(T38 分块流式改后,review-T37-r1 P2-B;旧实现 ≈ 100 B/成
    员、2 亿成员 20 GB 级,不可用于建表接线):输入三件(members 2 B/成
    员 + tseg/toff 8 B/段)+ 指纹与分组 16 B/段 + 单块成员临时
    (≤ _CHUNK_SEGS × 均宽 × ≈ 24 B)+ 行字典编码缓冲(rows.bin 大小
    量级)。写侧页宽写死 PAGE_SEGS=1024 不收参数;接线方(建表 / 转码)
    核对轴页宽与它一致,_segtable 读侧已核(meta.sparse_every != 1024
    拒载)。
    """
    tseg = np.asarray(tseg, dtype="<u4")
    toff = np.asarray(toff, dtype="<u4")
    members = np.asarray(members, dtype="<u2")
    n = len(tseg)
    st = toff[:-1].astype(np.int64)
    w = np.diff(toff.astype(np.int64))
    assert int((w <= 0).sum()) == 0, "toff 必须严格递增(每段至少一个成员)"
    n_pages = (int(nseg) + PAGE_SEGS - 1) // PAGE_SEGS
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    inv = _group_rows(members, st, w, n)
    D = int(inv.max()) + 1 if n else 0
    first = np.empty(D, dtype=np.int64)
    first[inv[::-1]] = np.arange(n)[::-1]
    order = np.argsort(first, kind="stable")  # 行号按首次出现序
    rank = np.empty(D, dtype=np.int64)
    rank[order] = np.arange(D)
    rid = rank[inv]  # 每段的行号

    # rows.bin / rows.off(行字典,按 rank 顺序写首现行)
    rows_parts: list[bytes] = []
    rows_off = np.empty(D + 1, dtype="<u4")
    off = 0
    for r in range(D):
        rows_off[r] = off
        i = int(first[int(order[r])])
        p = _encode_row(np.sort(members[int(st[i]):int(st[i] + w[i])]))  # 差分要升序;格式 2 本已升序,这里兜住未排序输入
        rows_parts.append(p)
        off += len(p)
    rows_off[D] = off
    rows_bin = b"".join(rows_parts)

    # strec.bin:位图按 u64 字归并(逐段写单字节会覆盖同字节里邻段的位,原型踩过)
    pg = tseg.astype(np.int64) >> 10
    loc = tseg.astype(np.int64) & (PAGE_SEGS - 1)
    wid = pg * WORDS + (loc >> 6)
    bits = np.uint64(1) << (loc & 63).astype(np.uint64)
    if n:
        wst = np.concatenate(([0], np.flatnonzero(np.diff(wid)) + 1))
        pres = np.zeros(n_pages * WORDS, dtype=np.uint64)
        pres[wid[wst]] = np.bitwise_or.reduceat(bits, wst)
    else:
        pres = np.zeros(n_pages * WORDS, dtype=np.uint64)
    # 页内记录按段号升序(tseg 全局升序 ⇒ 直接按页切)
    per_page = np.bincount(pg, minlength=n_pages)
    page_start = np.concatenate(([0], np.cumsum(per_page))).astype(np.int64)
    blk_off = np.zeros(n_pages + 1, dtype="<u4")
    sizes = per_page * 4 + PRES_BYTES
    blk_off[1:] = np.cumsum(sizes).astype("<u4")
    with open(out_dir / "strec.bin", "wb") as f:
        for p in range(n_pages):
            f.write(pres[p * WORDS:(p + 1) * WORDS].tobytes())
            f.write(rid[page_start[p]:page_start[p + 1]].astype("<u4").tobytes())
    (out_dir / "rows.bin").write_bytes(rows_bin)
    rows_off.tofile(out_dir / "rows.off")
    blk_off.tofile(out_dir / "blk.off")

    sizes_b = {
        "strec.bin": int(blk_off[-1]),
        "rows.bin": len(rows_bin),
        "rows.off": 4 * (D + 1),
        "blk.off": 4 * (n_pages + 1),
    }
    return {
        "n_tseg": n,
        "n_members": int(len(members)),
        "n_rows": D,
        "n_pages": n_pages,
        "bytes": sizes_b,
    }


def verify(face_dir: Path, tseg, toff, members) -> dict:
    """自检:解 face_dir 的 4 个文件,与格式 2 输入逐段比对。

    比对口径与读侧 ``_member_ids_at`` 的 ``sorted(out)`` 一致:两边都按
    排序后的成员列表比(写入器不排序,行按存入顺序判等;自检比的是排序后)。返回 ``{"mismatch", "n_rows", "n_members"}``。
    """
    face_dir = Path(face_dir)
    tseg = np.asarray(tseg, dtype="<u4")
    toff = np.asarray(toff, dtype="<u4")
    members = np.asarray(members, dtype="<u2")
    st = toff[:-1].astype(np.int64)
    w = np.diff(toff.astype(np.int64))
    n = len(tseg)
    rows_bin = (face_dir / "rows.bin").read_bytes()
    rows_off = np.fromfile(face_dir / "rows.off", dtype="<u4")
    blk_off = np.fromfile(face_dir / "blk.off", dtype="<u4")
    strec = (face_dir / "strec.bin").read_bytes()
    D = len(rows_off) - 1
    n_pages = len(blk_off) - 1

    # 解行字典:每行一次(D 次,不是 n_tseg 次),装进 D×maxw 的垫平矩阵
    dec = [_decode_row(rows_bin, int(rows_off[r]), int(rows_off[r + 1])) for r in range(D)]
    lens = np.array([len(r) for r in dec], dtype=np.int64)
    maxw = int(lens.max()) if D else 0
    padded = np.zeros((D, maxw), dtype="<u2")
    for r, row in enumerate(dec):
        padded[r, : len(row)] = row

    # 从 strec 还原每段的 (loc, rid):位图数位定位 → 块内第 j 个 u32
    locs: list[np.ndarray] = []
    rids: list[np.ndarray] = []
    for p in range(n_pages):
        a, b = int(blk_off[p]), int(blk_off[p + 1])
        block = strec[a:b]
        bitarr = np.unpackbits(np.frombuffer(block[:PRES_BYTES], dtype=np.uint8), bitorder="little")
        set_loc = np.flatnonzero(bitarr).astype(np.int64)
        rec = np.frombuffer(block[PRES_BYTES:], dtype="<u4")
        assert len(set_loc) == len(rec), f"页 {p} 位图数 {len(set_loc)} ≠ 记录数 {len(rec)}"
        locs.append(set_loc + p * PAGE_SEGS)
        rids.append(rec.astype(np.int64))
    seg_segno = np.concatenate(locs) if locs else np.empty(0, dtype=np.int64)
    seg_rid = np.concatenate(rids) if rids else np.empty(0, dtype=np.int64)

    mismatch = 0
    if n:
        # 覆盖核对:文件的段集合与输入一致
        if not np.array_equal(seg_segno, tseg.astype(np.int64)):
            mismatch += int(len(set(seg_segno.tolist()) ^ set(tseg.tolist())))
        else:
            exp = padded[seg_rid]  # n × maxw(每段一段垫平行)
            mismatch += int((lens[seg_rid] != w).sum())
            if w.sum():
                seg_idx = np.repeat(np.arange(n), w)
                ok = np.arange(maxw) < w[:, None]
                exp_vals = exp[ok]
                in_vals = members  # 段主序连续,已是逐段展开序
                # 两边各按 (段序, 值) 排序后比 = 比排序后的成员列表
                eo = np.lexsort((exp_vals, seg_idx))
                io = np.lexsort((in_vals, seg_idx))
                mismatch += int((exp_vals[eo] != in_vals[io]).sum())
    else:
        mismatch += int(len(seg_segno))
    return {
        "mismatch": mismatch,
        "n_rows": D,
        "n_members": int(len(members)),
    }


def transcode(src_dir: Path, out_dir: Path) -> dict:
    """格式 2 表目录 → 格式 3 的 4 个新文件,写完自动跑一遍 verify。"""
    src_dir, out_dir = Path(src_dir), Path(out_dir)
    tseg = np.fromfile(src_dir / "tseg.u32", dtype="<u4")
    toff = np.fromfile(src_dir / "toff.u32", dtype="<u4")
    members = np.fromfile(src_dir / "members.u16", dtype="<u2")
    nseg = int(json.loads((src_dir / "meta.json").read_text())["nseg"])
    out = write_member_face(tseg, toff, members, nseg, out_dir)
    out["verify"] = verify(out_dir, tseg, toff, members)
    return out


if __name__ == "__main__":
    if len(sys.argv) >= 4 and sys.argv[1] == "transcode":
        print(json.dumps(transcode(Path(sys.argv[2]), Path(sys.argv[3])), ensure_ascii=False))
    elif len(sys.argv) >= 5 and sys.argv[1] == "verify" and sys.argv[3] == "--against":
        tseg = np.fromfile(Path(sys.argv[4]) / "tseg.u32", dtype="<u4")
        toff = np.fromfile(Path(sys.argv[4]) / "toff.u32", dtype="<u4")
        members = np.fromfile(Path(sys.argv[4]) / "members.u16", dtype="<u2")
        print(json.dumps(verify(Path(sys.argv[2]), tseg, toff, members), ensure_ascii=False))
    else:
        print("usage: python -m ipdb._memberface transcode <src> <dst>\n"
              "       python -m ipdb._memberface verify <face_dir> --against <format2 dir>",
              file=sys.stderr)
        sys.exit(2)
