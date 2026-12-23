"""``ipdb._sources._textlines`` 的性质测试(#1865 第③步 A3,F3):
分块 + 增量解码切行与一次性 ``decode("utf-8", "replace").splitlines()``
逐行相同;``FileLines`` 的 size / head / 可重复迭代契约。"""
import random

import pytest

from ipdb._sources._textlines import FileLines, iter_file_lines

_CHUNK_SIZES = [1, 2, 3, 7, 64, 1 << 20]

# 全部 11 种 splitlines 边界 + 多字节字符 + 无效字节
_ALPHABET = (
    "abcXYZ019 \t"
    "\n\r\v\f\x1c\x1d\x1e\x85\u2028\u2029"
    "é漢\U0001f600"          # 2/3/4 字节 UTF-8
)


def _reference(data: bytes) -> list[str]:
    return data.decode("utf-8", "replace").splitlines()


@pytest.mark.parametrize("chunk_size", _CHUNK_SIZES)
def test_lines_equal_splitlines(tmp_path, chunk_size):
    """F3 性质:随机字节串 × 块大小下 iter_file_lines == 一次性解码
    splitlines(任务书 §5 T1:种子固定、200 组、三种收尾)。"""
    rng = random.Random(20261222)
    p = tmp_path / "body.bin"
    for _ in range(200):
        n = rng.randrange(0, 5001)
        body = "".join(rng.choice(_ALPHABET) for _ in range(n)).encode(
            "utf-8", "surrogatepass")
        body += bytes(rng.randrange(0, 256) for _ in range(rng.randrange(4)))
        tail_kind = rng.randrange(3)
        if tail_kind == 0:                       # 末尾无分隔符
            pass
        elif tail_kind == 1:                     # 末尾有分隔符
            body += b"\n"
        else:                                    # 末尾裸 \r
            body += b"\r"
        p.write_bytes(body)
        got = list(iter_file_lines(p, chunk_size=chunk_size))
        assert got == _reference(body)


def test_filelines_size_head_reiterable(tmp_path):
    p = tmp_path / "f.txt"
    p.write_bytes("héader line\nsecond é line\n".encode("utf-8"))
    lines = FileLines(p)
    assert lines.size == p.stat().st_size
    assert lines.head(80) == p.read_bytes().decode(
        "utf-8", "replace")[:80]
    first = list(lines)
    assert first == list(lines)                  # 可重复迭代(从头重读)
    assert first == _reference(p.read_bytes())


def test_filelines_empty_file(tmp_path):
    p = tmp_path / "empty.bin"
    p.write_bytes(b"")
    lines = FileLines(p)
    assert list(lines) == []
    assert lines.size == 0


def test_multibyte_and_cr_lf_across_chunk_boundary(tmp_path):
    """跨块边界特例:多字节字符与 \r\n 恰好骑在块边界上(块大小 1、2
    是任务书点名的最易漏面)。"""
    p = tmp_path / "edge.bin"
    p.write_bytes("aé\r\nb\r\n".encode("utf-8"))
    for size in (1, 2, 3, 4, 5):
        assert list(iter_file_lines(p, chunk_size=size)) == \
            _reference(p.read_bytes())
