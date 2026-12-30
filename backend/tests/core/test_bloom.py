"""_bloom.py 的行为钉子(票 #2221)。

九条测试,每条对应的坏法:
1 sized 舍入/头部字段错 → 红;
2/3 误判率超界(哈希分布差、位算术错)→ 红;
4 往返不等(字节序/头格式错)→ 红;
5 mmap 只读查询或 add 未拒 → 红;
6 坏文件未拒 → 红;
7 空表查到东西或尺寸错 → 红;
8 越界键未拒 → 红;
9 有人顺手 import 非标准库 → 红(纪律守卫)。
"""

import ast
import hashlib
import mmap
import random
import struct

import pytest

from ipdb import _bloom
from ipdb._bloom import Bloom

HEADER = struct.Struct(">4sBBQ")


def test_sized_rounds_up_to_bytes_and_stores_k():
    assert Bloom.sized(0).nbits == 8
    assert Bloom.sized(1000, 10).nbits == 10_000
    assert Bloom.sized(1001, 10).nbits == 10_016
    b = Bloom.sized(1001, 10)
    assert HEADER.unpack(b.to_bytes()[:14]) == (b"BLM1", 5, 0, 10_016)


def test_no_false_negatives_and_empirical_fp_near_theory():
    b = Bloom.sized(20_000, 10, 5)
    keys = range(20_000)
    for k in keys:
        b.add(k)
    assert all(k in b for k in keys)
    rng = random.Random(2221)
    probes = [rng.randrange(10**9, 10**9 + 10**8) for _ in range(100_000)]
    fp = sum(1 for p in probes if p in b) / len(probes)
    # 理论 0.00943,界 0.4–2.5 倍
    assert 0.00377 <= fp <= 0.02358, fp


def test_eight_bits_per_key_fp_near_theory():
    b = Bloom.sized(20_000, 8, 5)
    for k in range(20_000):
        b.add(k)
    rng = random.Random(2221)
    probes = [rng.randrange(10**9, 10**9 + 10**8) for _ in range(100_000)]
    fp = sum(1 for p in probes if p in b) / len(probes)
    # 理论 0.02168,界 0.4–2.5 倍
    assert 0.00867 <= fp <= 0.0542, fp


def test_roundtrip_bytes_identical_and_deterministic():
    def build():
        b = Bloom.sized(500, 10, 5)
        for k in range(0, 50_000, 100):
            b.add(k)
        return b

    b1, b2 = build(), build()
    assert hashlib.sha256(b1.to_bytes()).digest() == hashlib.sha256(b2.to_bytes()).digest()
    rb = Bloom.from_bytes(b1.to_bytes())
    for k in range(0, 50_000, 100):
        assert k in rb


def test_mmap_readonly_view_queries_and_rejects_add(tmp_path):
    b = Bloom.sized(100, 10, 5)
    b.add(42)
    path = tmp_path / "kbloom.bin"
    path.write_bytes(b.to_bytes())
    with open(path, "rb") as f:
        mm = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
    try:
        rb = Bloom.from_bytes(memoryview(mm))
        assert 42 in rb
        assert 43 not in rb
        with pytest.raises(TypeError):
            rb.add(43)
    finally:
        rb.bits.release()   # from_bytes 留下的 memoryview 先放手,再关 mmap
        mm.close()


def test_from_bytes_rejects_bad_magic_and_length():
    good = Bloom.sized(10).to_bytes()

    bad_magic = bytearray(good)
    bad_magic[0:4] = b"XXXX"
    with pytest.raises(ValueError):
        Bloom.from_bytes(bytes(bad_magic))

    with pytest.raises(ValueError):
        Bloom.from_bytes(good[:10])  # 截断

    wrong_len = bytearray(good) + b"\x00"  # 长度和 nbits 对不上
    with pytest.raises(ValueError):
        Bloom.from_bytes(bytes(wrong_len))

    bad_reserved = bytearray(good)
    bad_reserved[5] = 1
    with pytest.raises(ValueError):
        Bloom.from_bytes(bytes(bad_reserved))


def test_empty_bloom_contains_nothing():
    b = Bloom.sized(0)
    rng = random.Random(0)
    assert all(rng.randrange(2**64) not in b for _ in range(100))
    assert len(b.to_bytes()) == 15


def test_key_out_of_range_rejected():
    b = Bloom.sized(10)
    with pytest.raises(ValueError):
        b.add(-1)
    with pytest.raises(ValueError):
        b.add(2**64)
    with pytest.raises(ValueError):
        -1 in b
    with pytest.raises(ValueError):
        2**64 in b
    b.add(0)
    b.add(2**64 - 1)
    assert 0 in b and (2**64 - 1) in b


def test_module_imports_only_struct():
    with open(_bloom.__file__, encoding="utf-8") as f:
        tree = ast.parse(f.read())
    names = {a.name for n in tree.body if isinstance(n, ast.Import) for a in n.names}
    names |= {n.module for n in tree.body if isinstance(n, ast.ImportFrom)}
    assert names == {"struct"}
