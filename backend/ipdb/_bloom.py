"""整数键布隆过滤器(票 #2221,设计稿 docs/reports/2026-12-29-scale-1000/design-scale-1000.md §2/§3.1/§3.2/§3.3)。

为什么自写:现成包没有一个同时做到「整数键、定长、存成裸字节、mmap
直读」——pyroaring 回答「在不在」不是「可能在」;rocksdict 是整套 LSM
引擎;bitarray / pybloomlive 没查到当前运行时的成熟版本读数(推测多年无大版本,未核;任务书 §3,2026-12-30 查)。核心约 60 行,误判率可用测试量出来。

参数与出处:
- 10 bit/键、k=5 → 误判率约 0.94%;8 bit/键、k=5 → 约 2.2%
  (公式 (1 − e^(−k·n/m))^k,函数 theoretical_fp_rate)。k 存在文件
  头里,以后要换不用改格式(设计稿 §3.2 定 k=5,k=7 略好但照稿取 5)。
- 位号 = (h + i·delta) mod 2^64 mod nbits:先 & 2^64−1 回卷再 mod nbits ——
  纯 Python 整数不回卷,不先回卷的话 i ≥ 1 时结果与规格式不一致,以后 numpy
  uint64(加法天然回卷)批量建表会同键产不出同一份位。双散列等价 k 个独立哈希,
  Kirsch–Mitzenmacher 2008;delta 是 h 循环右移 47 位,LevelDB
  bloom.cc 的写法。
- 混响是 splitmix64(Steele / Lea / Flood 2014;Vigna 的公有领域实现)。
- 位序:位号 b 落在字节 b>>3、掩码 1 << (7 − (b & 7)),字节内高位在
  前,与平台字节序无关,存盘和 mmap 直读看到同一份位。
- 文件头:struct.Struct(">4sBBQ"),14 字节 = 魔数 b"BLM1"、k、保留
  字节(恒 0)、位数 nbits(大端)。

性能:建表侧要灌上千万键,纯 Python 实测约 48 万键/秒、查询约 64 万次/秒
(工作日志 work-log-2221-T06.md,20,000 键建表 0.042 秒、100,000 次查询 0.157 秒);
以后要快在建表侧加 numpy 批量接口,读侧格式不变。
"""

import struct

MAGIC = b"BLM1"
HEADER = struct.Struct(">4sBBQ")   # 魔数、k、保留(恒 0)、位数 nbits;14 字节
_HEADER_LEN = HEADER.size          # 14

_MASK64 = (1 << 64) - 1


def _mix64(x: int) -> int:
    """splitmix64 的混响函数。"""
    z = (x + 0x9E3779B97F4A7C15) & _MASK64
    z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & _MASK64
    z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & _MASK64
    return z ^ (z >> 31)


def theoretical_fp_rate(bits_per_key: float, k: int) -> float:
    """理论误判率 (1 − e^(−k / bits_per_key)) ** k。"""
    return (1.0 - pow(2.718281828459045, -k / bits_per_key)) ** k


def _bit_positions(key: int, nbits: int, k: int):
    h = _mix64(key)
    delta = ((h >> 47) | (h << 17)) & _MASK64   # 循环右移 47(LevelDB bloom.cc)
    return [((h + i * delta) & _MASK64) % nbits for i in range(k)]


class Bloom:
    __slots__ = ("bits", "k", "nbits")

    def __init__(self, bits, k: int, nbits: int):
        self.bits = bits
        self.k = k
        self.nbits = nbits

    @classmethod
    def sized(cls, n_keys: int, bits_per_key: float = 10.0, k: int = 5) -> "Bloom":
        if not (1 <= k <= 32):   # 写侧与 from_bytes 同界,不建出读侧拒收的文件
            raise ValueError(f"bloom: k 超界 {k}")
        x = n_keys * bits_per_key
        nbits = max(8, int(-(-x // 8)) * 8)   # ceil(x/8)*8,整字节向上取整
        return cls(bytearray(nbits // 8), k, nbits)

    @classmethod
    def from_bytes(cls, data) -> "Bloom":
        mv = memoryview(data)
        raw = bytes(mv[:_HEADER_LEN])
        if len(raw) < _HEADER_LEN:
            raise ValueError(f"bloom: 文件过短({len(mv)} < {_HEADER_LEN} 字节)")
        magic, k, reserved, nbits = HEADER.unpack(raw)
        if magic != MAGIC:
            raise ValueError(f"bloom: 魔数不符 {magic!r} != {MAGIC!r}")
        if reserved != 0:
            raise ValueError("bloom: 保留字节非 0")
        if not (1 <= k <= 32):
            raise ValueError(f"bloom: k 超界 {k}")
        if nbits < 8 or nbits % 8 != 0:
            raise ValueError(f"bloom: nbits 越界(须 ≥ 8 且整字节){nbits}")
        if len(mv) != _HEADER_LEN + nbits // 8:
            raise ValueError(f"bloom: 长度 {len(mv)} != 头 14 + 位图 {nbits // 8}")
        return cls(mv[_HEADER_LEN:].cast("B"), k, nbits)

    def to_bytes(self) -> bytes:
        return HEADER.pack(MAGIC, self.k, 0, self.nbits) + bytes(self.bits)

    def add(self, key: int) -> None:
        if not (0 <= key <= _MASK64):
            raise ValueError(f"bloom: 键超界 {key}")
        bits = self.bits
        for b in _bit_positions(key, self.nbits, self.k):
            bits[b >> 3] |= 1 << (7 - (b & 7))

    def __contains__(self, key: int) -> bool:
        if not (0 <= key <= _MASK64):
            raise ValueError(f"bloom: 键超界 {key}")
        bits = self.bits
        for b in _bit_positions(key, self.nbits, self.k):
            if not bits[b >> 3] & (1 << (7 - (b & 7))):
                return False
        return True
