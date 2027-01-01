"""T37(#2221 / #2322):成员面格式 3「成员面」写入侧单元测试。

只测写入器 / 自检的纯函数行为,不碰 dev/ 大表(base67 字节门是 §0 的手工门,
不在单测里跑)。布局出处:design-members-compress.md §3 表 F。
"""
import numpy as np
import pytest

import ipdb._memberface as mf
from ipdb._memberface import PAGE_SEGS, PRES_BYTES, verify, write_member_face


def _write(tseg, toff, members, nseg, tmp_path):
    return write_member_face(
        np.array(tseg, dtype="<u4"),
        np.array(toff, dtype="<u4"),
        np.array(members, dtype="<u2"),
        nseg,
        tmp_path,
    )


def _read(tmp_path, name):
    return (tmp_path / name).read_bytes()


def test_single_segment_single_source_bytes(tmp_path):
    """测试 1:跨页边界,四文件逐字节断言。"""
    out = _write([5], [0, 1], [7], 2000, tmp_path)
    strec = _read(tmp_path, "strec.bin")
    # 页数 = ceil(2000/1024) = 2;第 0 页块 = 128 B 位图 + 1 个 u32
    assert len(strec) == 132 + 128
    # 位图低位在前:第 5 位置 1 → 字节 0 = 0x20
    assert strec[0] == 0x20
    assert strec[1:PRES_BYTES] == b"\x00" * (PRES_BYTES - 1)
    assert int.from_bytes(strec[PRES_BYTES:PRES_BYTES + 4], "little") == 0  # 行号 0
    assert strec[132:] == b"\x00" * 128  # 第 1 页只有全零位图
    assert _read(tmp_path, "rows.bin") == b"\x01\x07"
    assert np.frombuffer(_read(tmp_path, "rows.off"), "<u4").tolist() == [0, 2]
    assert np.frombuffer(_read(tmp_path, "blk.off"), "<u4").tolist() == [0, 132, 260]
    assert out["bytes"] == {
        "strec.bin": 260,
        "rows.bin": 2,
        "rows.off": 8,
        "blk.off": 12,
    }
    assert out["n_tseg"] == 1 and out["n_rows"] == 1 and out["n_pages"] == 2


def test_source_zero_rows_distinct_by_content(tmp_path):
    """测试 2:来源号 0 真实存在,行按内容判等——[0] 与 [0,3] 是两行;
    [5] 与 [5,0] 也是两行(多项式哈希对尾零碰撞的陷阱对)。"""
    _write([0, 1], [0, 1, 3], [0, 0, 3], 1024, tmp_path)
    roff = np.frombuffer(_read(tmp_path, "rows.off"), "<u4")
    assert len(roff) == 2 + 1  # D = 2
    _write([0, 1], [0, 1, 3], [5, 5, 0], 1024, tmp_path)
    assert len(np.frombuffer(_read(tmp_path, "rows.off"), "<u4")) == 3
    # P3-B:未排序输入 [5, 0] 的自检口径也是「比排序后的成员列表」→ mismatch 0
    assert verify(
        tmp_path, np.array([0, 1], "<u4"), np.array([0, 1, 3], "<u4"), np.array([5, 5, 0], "<u2")
    )["mismatch"] == 0


def test_full_page_bitmap_and_records(tmp_path):
    """测试 3:同页 1024 段全有成员:位图全 1,1024 条记录,块长 128+4096。"""
    n = PAGE_SEGS
    segs = np.arange(n, dtype="<u4")
    _write(segs, np.arange(n + 1, dtype="<u4"), segs.astype("<u2"), n, tmp_path)
    blk = np.frombuffer(_read(tmp_path, "blk.off"), "<u4").tolist()
    assert blk == [0, PRES_BYTES + 4 * n]
    strec = _read(tmp_path, "strec.bin")
    assert strec[:PRES_BYTES] == b"\xff" * PRES_BYTES
    rids = np.frombuffer(strec[PRES_BYTES:], "<u4").tolist()
    assert rids == sorted(rids) and len(rids) == n


def test_row_ids_beyond_u16(tmp_path):
    """测试 4:D = 70,000 > 65,535,行号仍是 u32 单宽度记录(无 64 位分叉)。
    夹具刻意小(成员 2×70,000):本测试要在 pytest 1.5 G VA 帽下跑
    (门口径 prlimit --as=1500000000);旧行宽递增夹具 ≈ 1,000 万成员,
    帽下 MemoryError(T39 车道实踪)。
    行 (i) = [i % 256, 1000 + i // 256],宽度 2,两两不同。"""
    n = 70_000
    w = np.full(n, 2, dtype=np.int64)
    cum = (np.arange(n + 1, dtype=np.int64) * 2).astype("<u4")
    i = np.arange(n, dtype=np.int64)
    mem = np.stack([i % 256, 1000 + i // 256], axis=1).astype("<u2").ravel()
    segs = np.arange(n, dtype="<u4")  # 段号 0..69999,跨 69 页
    out = _write(segs.tolist(), cum.tolist(), mem.tolist(), PAGE_SEGS * 69, tmp_path)
    assert out["n_rows"] == n
    assert len(np.frombuffer(_read(tmp_path, "rows.off"), "<u4")) == n + 1
    # 最后一段(段号 69999)的行号 = 69999 > 65535:第 68 页块内第 69999-68*1024 条
    strec = _read(tmp_path, "strec.bin")
    blk = np.frombuffer(_read(tmp_path, "blk.off"), "<u4")
    a = int(blk[68]) + PRES_BYTES
    b = int(blk[69])
    rids = np.frombuffer(strec[a:b], "<u4")
    assert len(rids) == n - 68 * PAGE_SEGS
    assert int(rids[-1]) == n - 1  # > 65,535,单条 u32 记录
    # 记录总宽:每段恒 4 B(strec = 128*页数 + 4*n)
    assert out["bytes"]["strec.bin"] == PRES_BYTES * 69 + 4 * n


def test_bitmap_bit_positions_within_page(tmp_path):
    """测试 5:位图数位 = 段号低 10 位(design §3 读路径:loc 位;task §3
    写入规则 pres[loc >> 3] |= 1 << (loc & 7) 同口径)。"""
    segs = [0, 3, 7, 8, 1023]
    toff = list(range(len(segs) + 1))
    _write(segs, toff, [1] * len(segs), PAGE_SEGS * 2, tmp_path)
    strec = _read(tmp_path, "strec.bin")
    assert strec[0] == (1 << 0) | (1 << 3) | (1 << 7)  # 段号 0、3、7
    assert strec[1] == 1 << 0  # 段号 8
    assert strec[2:PRES_BYTES - 1] == b"\x00" * (PRES_BYTES - 3)
    assert strec[PRES_BYTES - 1] == 1 << 7  # 段号 1023 = 第 127 字节第 7 位


def test_lossless_roundtrip_random(tmp_path):
    """测试 6:随机小表无损往返,mismatch == 0 且解出行数 > 0。"""
    rng = np.random.default_rng(2322)
    n = 200
    w = rng.integers(0, 6, size=n)
    has = w > 0
    segs = np.flatnonzero(has).astype("<u4") * 7  # 有空隙、跨页
    rows = [np.unique(rng.integers(0, 20, size=int(k))) for k in w[has]]  # 每段升序去重(格式 2 口径)
    cum = np.concatenate(([0], np.cumsum([len(r) for r in rows]))).astype("<u4")
    mem2 = np.concatenate(rows) if rows else np.array([], "<u2")
    out = _write(segs.tolist(), cum.tolist(), mem2.tolist(), 2000, tmp_path)
    assert out["n_members"] > 0
    res = verify(tmp_path, segs, cum, mem2)
    assert res["mismatch"] == 0
    assert res["n_rows"] > 0 and res["n_members"] == out["n_members"]


def test_deterministic_bytes(tmp_path):
    """测试 7:同一输入写两次,四文件字节相同。"""
    tseg, toff, mem = [3, 2000], [0, 2, 3], [9, 4, 7]
    d1, d2 = tmp_path / "a", tmp_path / "b"
    _write(tseg, toff, mem, 3000, d1)
    _write(tseg, toff, mem, 3000, d2)
    for name in ("strec.bin", "rows.bin", "rows.off", "blk.off"):
        assert _read(d1, name) == _read(d2, name)
    # P3-A:首现序对内容序也钉死——段 3 行 members[9,4]→排序写 [4,9]
    # 先写(首现),段 2000 行 [7] 后写
    assert _read(d1, "rows.bin") == b"\x02\x04\x05\x01\x07"
    assert np.frombuffer(_read(d1, "rows.off"), "<u4").tolist() == [0, 3, 5]


def test_offsets_are_lengths_not_sentinels(tmp_path):
    """测试 8:rows.off / blk.off 末项 = 文件长度(无哨兵),长度 D+1 / 页数+1。"""
    out = _write([1, 2], [0, 1, 1 + 2], [5, 6, 7], PAGE_SEGS * 3, tmp_path)
    roff = np.frombuffer(_read(tmp_path, "rows.off"), "<u4")
    blk = np.frombuffer(_read(tmp_path, "blk.off"), "<u4")
    assert len(roff) == out["n_rows"] + 1
    assert int(roff[-1]) == out["bytes"]["rows.bin"]
    assert len(blk) == out["n_pages"] + 1
    assert int(blk[-1]) == out["bytes"]["strec.bin"]


def test_verify_detects_corruption(tmp_path):
    """自检不是摆设:错开一个成员必须报 mismatch。"""
    tseg, toff, mem = [4], [0, 2], [3, 9]
    _write(tseg, toff, mem, 1024, tmp_path)
    bad = np.array([3, 8], "<u2")
    assert verify(tmp_path, np.array(tseg, "<u4"), np.array(toff, "<u4"), bad)["mismatch"] == 1


def test_leb128_multibyte(tmp_path):
    """P2-C:来源号超单字节 LEB128(130 → 2 字节,40000 → 3 字节)。
    变异(解码 s += 7 → s += 6)在此红。"""
    _write([1], [0, 2], [130, 40000], PAGE_SEGS, tmp_path)
    assert _read(tmp_path, "rows.bin") == b"\x02\x82\x01\xbe\xb7\x02"
    res = verify(
        tmp_path, np.array([1], "<u4"), np.array([0, 2], "<u4"), np.array([130, 40000], "<u2")
    )
    assert res["mismatch"] == 0 and res["n_rows"] == 1


def test_verify_detects_offset_corruption(tmp_path):
    """P2-A:rows.off 末项损坏 / rows.bin、strec.bin 尾部多字节不能静默。
    文件长度契约(末项 = 文件长度)必须计 mismatch。"""
    tseg, toff, mem = [4], [0, 2], [3, 9]
    _write(tseg, toff, mem, PAGE_SEGS, tmp_path)
    # 手工改成损坏态:rows.bin 追加 1 字节,rows.off 末项原样写回(不变)
    (tmp_path / "rows.bin").write_bytes(_read(tmp_path, "rows.bin") + b"\xff")
    roff = np.frombuffer(_read(tmp_path, "rows.off"), "<u4").copy()
    roff0 = _read(tmp_path, "rows.off")
    # 长度契约破坏:末项(2)≠ 文件长度(3)
    roff.tofile(tmp_path / "rows.off")
    assert verify(
        tmp_path, np.array(tseg, "<u4"), np.array(toff, "<u4"), np.array(mem, "<u2")
    )["mismatch"] >= 1
    # 解码终点校验:末项指向行外 → ValueError
    roff[-1] = 1
    roff.tofile(tmp_path / "rows.off")
    with pytest.raises(ValueError):
        verify(tmp_path, np.array(tseg, "<u4"), np.array(toff, "<u4"), np.array(mem, "<u2"))
    # strec.bin 尾部多字节:blk.off 末项 ≠ 文件长度也必须计 mismatch(rows.off 复原)
    (tmp_path / "rows.bin").write_bytes(_read(tmp_path, "rows.bin")[:-1])
    (tmp_path / "rows.off").write_bytes(roff0)
    (tmp_path / "strec.bin").write_bytes(_read(tmp_path, "strec.bin") + b"\xff")
    assert verify(
        tmp_path, np.array(tseg, "<u4"), np.array(toff, "<u4"), np.array(mem, "<u2")
    )["mismatch"] >= 1


def test_fingerprint_collision_raises(tmp_path, monkeypatch):
    """r2 P2-B(选法 1):指纹真撞车(不同内容同键)必须响亮 raise,不退路。
    真基底的多项式撞车构造不出来,把基底缩到 1(哈希 = 成员求和)造真撞车:
    [1,1] 与 [2,0] 同宽同哈希不同内容 → 精确比对不过 → ValueError。"""
    monkeypatch.setattr(mf, "HASH_BASES", (np.uint64(1), np.uint64(1)))
    with pytest.raises(ValueError, match="指纹撞车"):
        _write([0, 1], [0, 2, 4], [1, 1, 2, 0], PAGE_SEGS, tmp_path)


def test_no_membered_segments(tmp_path):
    nseg = 2048
    out = _write([], [0], [], nseg, tmp_path)
    assert out["n_rows"] == 0 and out["n_pages"] == 2
    blk = np.frombuffer(_read(tmp_path, "blk.off"), "<u4").tolist()
    assert blk == [0, PRES_BYTES, 2 * PRES_BYTES]
    roff = np.frombuffer(_read(tmp_path, "rows.off"), "<u4").tolist()
    assert roff == [0]
