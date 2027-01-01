"""成员面格式 3「成员面」写入器 + 转码 + 自检(#2221 T37,设计票 #2322)。

格式 F(设计出处:docs/reports/2026-12-29-scale-1000/design-members-compress.md §3;
原型读数同文附录 A.3):
- ``strec.bin``:按 1024 段的轴页顺序,每页一块 = 128 B 存在位图(低位在前)
  + 本页每个有成员段一个 u32 行号(按段号升序);
- ``rows.bin``:行字典,首次出现顺序;每行 = LEB128(k) + k 个升序来源号的 LEB128 差分;
- ``rows.off``:u32 × (D + 1),每行起点,末项 = 文件长度(无哨兵,与格式 2 的 toff 不同);
- ``blk.off``:u32 × (页数 + 1),每页块起点,末项 = 文件长度。

页号口径 = ``segno >> 10``,与 _segtable.py 的 ``_SPARSE_EVERY_DEFAULT = 1024`` 轴页一致。
写侧页宽写死 PAGE_SEGS 不收参数,读侧 _init_format3 核 meta.sparse_every == 1024。

生产现状(review-T38-r1 P2-D):生产读侧 ``_member_ids_at3``(_segtable.py,格式 3)
调本模块 ``_decode_row`` 解行字典;建表写侧(v4/v6 ``face_format=3``)经
``_segtable._write_face3_and_fsync`` 调 ``write_member_face``;transcode / verify
仍是转码与自检入口(开发子命令,见 ``__main__``)。

内存预算(实测 base67 7,609,473 段 / 13,798,987 成员,dev/2221-T38-bench/
bench_write_face.py → bench_face_write.json,每相独立子进程取 VmHWM):
- 分项读数用「相邻相减法」(各相 VmHWM 相减,load 相含 np.fromfile 瞬时峰),
  只定上界,不是该相的真实占用(review-T38-r2 P3-A);指纹输出理论值
  16 B/段 ≈ 122 MB(7,609,473 段)。311,832 KB 按二进制 = 304 MiB
  (千进制写法 312 MB,两者勿混);
- 输入三件 ≈ 304 MiB(基线);指纹相 ≈ +87 MiB(上界,含单块成员临时);
- 分组相 ≈ +676 MiB(np.unique 结构化键 + inverse/rep 全表一次,峰值大头——
  分块流式后仍随全表线性涨的是这一项);
- face 写 ≈ +117 MiB(位图 reduceat + 行字典编码缓冲;rows.bin 实测 202,473 B)。
全程峰值 ≈ 1.21 GB(写入器 + verify 合计的旧读数 1,469,124 KB,T37 门 2)。
该读数是子进程实测,可用;分项相减只当上界读,分组相是大头这个结论成立。
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import numpy as np

PAGE_SEGS = 1024  # 轴页大小,与 _segtable 的 _SPARSE_EVERY_DEFAULT 同口径
PRES_BYTES = PAGE_SEGS // 8  # 128 B 存在位图
WORDS = PRES_BYTES // 8  # 每页 16 个 u64 字
# 双多项式指纹的基底(公开名,测试可注入缩小基底构造真撞车,r2 P2-B)
HASH_BASES = (np.uint64(1099511628211), np.uint64(1469598103934665603))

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
    # b = 本行终点(rows_off[r+1]);解码完必须正好落在终点上,否则 rows.off
    # 损坏或 rows.bin 尾部多字节——静默读进行外字节是自检盲区(评审 P2-A)。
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
    if pos != b:
        raise ValueError(f"行解码终点不符:期望 {b},实际 {pos}(rows.off 损坏或 rows.bin 尾部多字节)")
    return out


def _fingerprints(members: np.ndarray, st: np.ndarray, w: np.ndarray) -> tuple[np.ndarray, np.ndarray]:
    """每段双 64 位多项式指纹,分块流式(T38,review-T37-r1 P2-B):
    旧实现一条式建 q / pos / cs 全表临时数组(≈ 40 B/成员,2 亿成员
    = 8 GB 级),改成按段块流式——成员侧临时数组只活一块,峰值 =
    2 × 8 B/段(输出指纹)+ 单块成员临时(块内成员数 × ≈ 24 B;
    _CHUNK_SEGS 段/块,成员侧 ≈ _CHUNK_SEGS × 均宽 × 24 B)。
    公式与旧实现逐项同(cs0 领零前缀代替 where 哨兵,u64 溢出回绕同);
    基底用模块常量 HASH_BASES(并 T37 终头后单一来源,测试同缝注入)。"""
    n = len(st)
    out = np.empty((2, n), dtype=np.uint64)
    # 幂表只依赖 base 与最大位宽,与段块内容无关:提到块循环外按全表
    # wmax 一次算好(OCR-2334-1 r3:块内重算每块 × 每基底一轮标量循环,
    # 宽段多时累计到秒级;pos 上界 < w.max(),全表长度索引必安全)
    wmax = int(w.max()) + 1 if n else 1
    pws = []
    for base in HASH_BASES:
        pw = np.ones(wmax, dtype=np.uint64)
        with np.errstate(over="ignore"):
            for j in range(1, wmax):
                pw[j] = pw[j - 1] * base
        pws.append(pw)
    for c0 in range(0, n, _CHUNK_SEGS):
        c1 = min(c0 + _CHUNK_SEGS, n)
        s = st[c0:c1]
        ww = w[c0:c1]
        a0 = int(s[0])
        a1 = int(s[-1] + ww[-1])
        m = members[a0:a1]
        sl0 = s - a0
        pos = np.arange(len(m), dtype=np.int64) - np.repeat(sl0, ww)
        for bi, pw in enumerate(pws):
            with np.errstate(over="ignore"):
                cs0 = np.zeros(len(m) + 1, dtype=np.uint64)
                np.cumsum(m.astype(np.uint64) * pw[pos], out=cs0[1:])
                out[bi, c0:c1] = cs0[sl0 + ww] - cs0[sl0]
    return out[0], out[1]


def _group_rows(
    members: np.ndarray, st: np.ndarray, w: np.ndarray, n: int
) -> tuple[np.ndarray, np.ndarray]:
    """每段的行组号(0..G-1)及每组首次出现的段下标,按**内容**判等。

    返回 ``(inv, first)``:inv = 每段行组号;first = 每组首次出现的段下标。

    主路径:双 64 位多项式指纹分桶(np.unique,向量化;指纹按段块流式算,
    见 _fingerprints);分桶后对每段与组代表做逐成员精确比对(宽度 +
    全部成员,同样按段块流式),出处同原型 proto_f.py 的
    segment_vs_class_rep_mismatch 核对。指纹只在桶间起速作用,最终判等
    一律是内容;结构化键带宽度,尾零类结构性碰撞([x] vs [x,0])在键层
    即分开(T37 评审 P3-D)。指纹真撞车(不同内容同键)时精确比对不过,
    响亮 raise,不退路不写错表(T37-r2 评审 P2-B,主会话裁选修法 1)。
    """
    if n == 0:
        e = np.empty(0, dtype=np.int64)
        return e, e
    h0, h1 = _fingerprints(members, st, w)
    # 结构化键带宽度:尾零类结构性碰撞([x] vs [x,0])在键层即分开
    rec = np.empty(n, dtype=[("a", "<u8"), ("b", "<u8"), ("w", "<u8")])
    rec["a"], rec["b"], rec["w"] = h0, h1, w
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
        same_w = ww == w[rep[c0:c1]]
        q = np.arange(len(m), dtype=np.int64)
        # 索引目标是全表 members(输入本身,不算临时);临时数组只按块内成员建
        expected = members[
            np.repeat(st[rep[c0:c1]], ww)
            + ((a0 + q) - np.repeat(s, ww))
        ]
        bad += int((~same_w).sum() + (expected != m).sum())
    if bad:
        raise ValueError("指纹撞车:不同内容同键,精确比对不过(键应分开它们)")
    return inv, first


def write_member_face(
    tseg: np.ndarray,
    toff: np.ndarray,
    members: np.ndarray,
    nseg: int,
    out_dir: Path,
) -> dict:
    """从格式 2 的 (tseg, toff, members, nseg) 写出格式 3 的 4 个文件。

    tseg 必须按段号严格升序(格式 2 的写侧口径)。返回字节数与计数。

    峰值内存:分项实测读数见模块 docstring(base67 全程 ≈ 1.21 GB,
    峰值大头是 _group_rows 的 np.unique,不是本函数的 face 写相);
    分块流式消的是指纹与单块成员临时,分组全表线性项仍在。写侧页宽
    写死 PAGE_SEGS=1024 不收参数;接线方(建表 / 转码)核对轴页宽与
    它一致,_segtable 读侧已核(meta.sparse_every != 1024 拒载)。
    """
    tseg = np.asarray(tseg, dtype="<u4")
    toff = np.asarray(toff, dtype="<u4")
    members = np.asarray(members, dtype="<u2")
    n = len(tseg)
    st = toff[:-1].astype(np.int64)
    w = np.diff(toff.astype(np.int64))
    if int((w <= 0).sum()):
        raise ValueError("toff 必须严格递增(每段至少一个成员)")
    n_pages = (int(nseg) + PAGE_SEGS - 1) // PAGE_SEGS
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    inv, first = _group_rows(members, st, w, n)
    D = int(inv.max()) + 1 if n else 0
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
    pg = tseg.astype(np.int64) // PAGE_SEGS
    loc = tseg.astype(np.int64) & (PAGE_SEGS - 1)
    wid = pg * WORDS + (loc >> 6)
    bits = np.uint64(1) << (loc & 63).astype(np.uint64)
    if n:
        wst = np.concatenate(([0], np.flatnonzero(np.diff(wid)) + 1))
        pres = np.zeros(n_pages * WORDS, dtype="<u8")  # 显式小端,与平台无关
        pres[wid[wst]] = np.bitwise_or.reduceat(bits, wst)
    else:
        pres = np.zeros(n_pages * WORDS, dtype="<u8")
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

    比对口径与读侧 ``_member_ids_at`` 的 ``sorted(out)`` 一致:两边各按
    (段序, 值) lexsort 后逐成员比。另核文件长度契约(rows.off / blk.off
    末项 = 文件长度)。返回 ``{"mismatch", "n_rows", "n_members"}``。

    内存预算:gather 结果 n_members × 2 B,另有约 6 个 n_members × 8 B 的索引
    临时,合计约 50 B/成员(评审 r2 P2-A);解码侧 padded D×maxw 矩阵另计,
    D ≪ n_tseg;base67 实测转码 + verify 合计峰值 1,469,124 KB(门 2)/
    1,536,076 KB(门 2′),出处 work-log-2221-T37.md。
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
        if len(set_loc) != len(rec):
            raise ValueError(f"页 {p} 位图数 {len(set_loc)} ≠ 记录数 {len(rec)}")
        locs.append(set_loc + p * PAGE_SEGS)
        rids.append(rec.astype(np.int64))
    seg_segno = np.concatenate(locs) if locs else np.empty(0, dtype=np.int64)
    seg_rid = np.concatenate(rids) if rids else np.empty(0, dtype=np.int64)

    mismatch = 0
    # 文件长度契约:末项 = 文件长度,不核则尾部多字节 / 末项损坏是静默盲区(评审 P2-A)
    mismatch += int(int(rows_off[-1]) != len(rows_bin))
    mismatch += int(int(blk_off[-1]) != len(strec))
    if n:
        # 覆盖核对:文件的段集合与输入一致
        if not np.array_equal(seg_segno, tseg.astype(np.int64)):
            mismatch += int(len(set(seg_segno.tolist()) ^ set(tseg.tolist())))
        else:
            mismatch += int((lens[seg_rid] != w).sum())
            if w.sum():
                seg_idx = np.repeat(np.arange(n), w)
                # 平铺 gather:每输入成员取其行在段内偏移处的值,只建
                # n_members × 2 B 临时,不再复制 n × maxw 展开行(评审 P2-B)
                in_col = np.arange(len(members), dtype=np.int64) - np.repeat(st, w)
                exp_vals = padded[np.repeat(seg_rid, w), in_col]
                # 两边各按 (段序, 值) 排序后比 = 比排序后的成员列表
                eo = np.lexsort((exp_vals, seg_idx))
                io = np.lexsort((members, seg_idx))
                mismatch += int((exp_vals[eo] != members[io]).sum())
    else:
        mismatch += int(len(seg_segno))
    return {
        "mismatch": mismatch,
        "n_rows": D,
        "n_members": int(len(members)),
    }


def transcode(src_dir: Path, out_dir: Path) -> dict:
    """格式 2 表目录 → 格式 3 的 4 个新文件,写完自动跑一遍 verify。

    内存预算:分项实测见模块 docstring(写入器 ≈ 1.21 GB,verify 另计);
    当前上限 ≈ 2.5 GB(ulimit -v 2500000)。真千源 2 亿成员约 16 GB 量级,
    超限——分组相随全表线性是剩余大头(T41/后续票再拆)。
    """
    src_dir, out_dir = Path(src_dir), Path(out_dir)
    tseg = np.fromfile(src_dir / "tseg.u32", dtype="<u4")
    toff = np.fromfile(src_dir / "toff.u32", dtype="<u4")
    members = np.fromfile(src_dir / "members.u16", dtype="<u2")
    nseg = int(json.loads((src_dir / "meta.json").read_text())["nseg"])
    out = write_member_face(tseg, toff, members, nseg, out_dir)
    out["verify"] = verify(out_dir, tseg, toff, members)
    return out


if __name__ == "__main__":
    try:  # 子命令读整表,自加与门同口径的地址空间帽(评审 P3-F)
        import resource

        cap = 2_500_000 * 1024  # = ulimit -v 2500000(work-log 门 2/3 口径)
        resource.setrlimit(resource.RLIMIT_AS, (cap, cap))
    except (ImportError, OSError):
        pass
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
