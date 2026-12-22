"""validate_content 的行序列(#1865 第③步 A3):分块读、增量解码、按
str.splitlines 的边界切行。产出的行 == ``read_bytes().decode("utf-8",
"replace").splitlines()``(不含行尾),等价性由
``tests/source_infra/test_textlines.py`` 的性质测试钉住。"""
import codecs
import re
from pathlib import Path
from typing import Iterator

_SPLIT_RE = re.compile(r"\r\n|[\n\r\v\f\x1c\x1d\x1e\x85\u2028\u2029]")
_SINGLE = {"\n", "\r", "\v", "\f", "\x1c", "\x1d", "\x1e",
           "\x85", "\u2028", "\u2029"}


def _ends_with_separator(text: str) -> bool:
    return text.endswith("\r\n") or (text[-1:] in _SINGLE)


def iter_file_lines(path, chunk_size: int = 1 << 20) -> Iterator[str]:
    """分块读 + 增量解码 + splitlines 边界切行(惰性产出,不物化全量行
    列表;块尾落在一个多字节字符或 ``\\r`` 中间时由 tail / 增量解码器
    兜住,``\\r\\n`` 跨块由 hold 位兜住)。"""
    decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
    tail = ""
    with open(path, "rb") as f:
        while True:
            chunk = f.read(chunk_size)
            final = not chunk
            text = tail + decoder.decode(chunk, final=final)
            if final:
                if text:
                    parts = _SPLIT_RE.split(text)
                    if _ends_with_separator(text):
                        parts.pop()          # 末尾分隔符后面没有行(str.splitlines 同)
                    yield from parts
                return
            hold = "\r" if text.endswith("\r") else ""   # 可能和下一块开头的 \n 组成 \r\n
            if hold:
                text = text[:-1]
            parts = _SPLIT_RE.split(text)
            tail = parts.pop() + hold   # 未决行在前,可能成 \r\n 的 \r 在后
            yield from parts


class FileLines:
    """给 validate_content 的行序列:可重复迭代(每次 ``__iter__`` 从文件
    头重读,#1865 A3——super() 与覆写各读各的,顺序约定不变),
    ``size`` = 文件字节数;``head(n)`` = 正文前 n 个字符(只读前 8 KiB)。"""
    __slots__ = ("path", "size")

    def __init__(self, path) -> None:
        self.path = Path(path)
        self.size = self.path.stat().st_size

    def __iter__(self) -> Iterator[str]:
        return iter_file_lines(self.path)

    def head(self, n_chars: int = 80) -> str:
        with open(self.path, "rb") as f:
            return f.read(8192).decode("utf-8", errors="replace")[:n_chars]
