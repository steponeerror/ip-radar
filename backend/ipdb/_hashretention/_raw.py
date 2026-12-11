"""留档存储层:原始证据行文件(H1,任务书 §5;设计稿 §1.2)。

一个源一天一个文件 raw/<源名>/<UTC 日期>.jsonl.gz;一轮追加一个完整 gzip
成员(multi-member:旧内容不重写)。写侧每行一条标准 JSON
{"k": 标准写法, "e": 证据行原样, "round": 本轮 UTC 时间};一行对应源的
一行证据。读侧逐成员解,尾部解不完的半段报出来不丢前面的行;追加前先把
半段截掉——不截的话坏成员夹在中间,标准库 gzip 读到坏成员就停,后面的
好成员全被挡住(任务书 §15.5 探针实测)。

顺序的道理:原始文件先落盘、索引后提交——崩了只会出现「原始文件里有行、
索引里还没有」(校验能报出来、重建能补上),不会反过来(任务书 §7)。
"""
import gzip
import json
import os
import zlib
from pathlib import Path
from typing import NamedTuple

from ipdb._hashretention._layout import canonical_json


class RawRead(NamedTuple):
    rows: list                    # 解出的行(dict)
    tail: tuple | None            # (起始字节偏移, 字节数) 解不开的尾段;None = 干净
    bad_lines: int                # 完整成员里 JSON 解不开(或非对象)的行数


def raw_line(k: str, e: dict, round_s: str) -> bytes:
    """一行原始记录:标准 JSON + 换行符,UTF-8。"""
    return canonical_json({"k": k, "e": e, "round": round_s}) + b"\n"


def _parse_lines(chunk: bytes) -> tuple[list, int]:
    """成员明文 → (行 dict 列表, 坏行数)。完整成员恒以换行结尾(写侧保证);
    万一尾行无换行符(损坏),丢弃并计坏行,不静默当完整行。"""
    rows = []
    bad = 0
    parts = chunk.split(b"\n")
    for i, part in enumerate(parts):
        if not part:
            if i != len(parts) - 1:
                bad += 1          # 空行:计入坏行,不吞
            continue
        if i == len(parts) - 1:
            bad += 1              # 末段无换行 = 未写完的行
            continue
        try:
            row = json.loads(part)
        except ValueError:
            bad += 1
            continue
        if not isinstance(row, dict):
            bad += 1
            continue
        rows.append(row)
    return rows, bad


def read_raw(path: Path) -> RawRead:
    """逐成员解全部行;返回 (行, 尾段, 坏行数)。尾段 = 最后一个成员数据喂完
    还没到 gzip 结尾(进程追加途中被杀留下的半段),前面的行照常给出。"""
    path = Path(path)
    if not path.exists():
        return RawRead([], None, 0)
    data = path.read_bytes()
    rows: list = []
    bad = 0
    tail = None
    pos = 0
    while pos < len(data):
        d = zlib.decompressobj(16 + zlib.MAX_WBITS)
        try:
            chunk = d.decompress(data[pos:])
        except zlib.error:
            tail = (pos, len(data) - pos)     # 连 gzip 头都解不开的残段
            break
        if not d.eof:
            tail = (pos, len(data) - pos)     # 成员未写完 = 半段
            break
        more, nbad = _parse_lines(chunk)
        rows.extend(more)
        bad += nbad
        pos = len(data) - len(d.unused_data)  # unused_data = 本成员之后的剩余输入
    return RawRead(rows, tail, bad)


def truncate_partial_tail(path: Path) -> int:
    """追加之前把尾部半段截掉;返回截掉的字节数(0 = 干净)。

    半段只可能是上一轮没写完的那几行:那一轮的索引事务也没提交,截掉不丢
    已生效的东西(任务书 §5)。"""
    path = Path(path)
    if not path.exists():
        return 0
    read = read_raw(path)
    if read.tail is None:
        return 0
    off, _n = read.tail
    old_size = path.stat().st_size
    with open(path, "r+b") as f:
        f.truncate(off)
        os.fsync(f.fileno())
    return old_size - off


def count_lines(path: Path) -> int:
    """现有文件里的行数(read_raw 的行口径,raw_line 定位与它一致)。"""
    if not Path(path).exists():
        return 0
    return len(read_raw(path).rows)


class RawWriter:
    """一轮一个 gzip 成员:打开(追加方式)→ 写行 → 批界 flush → 收尾关闭。

    flush 只把已缓冲数据压出去,不结束成员;close 才写 gzip 结尾并 fsync。
    追加途中被杀 → 尾部半段,下一轮 truncate_partial_tail 截掉(§5)。"""

    def __init__(self, path: Path, start_line: int = 0):
        self._path = Path(path)
        self._path.parent.mkdir(parents=True, exist_ok=True)
        self._gz = gzip.GzipFile(str(self._path), mode="ab")
        self.line_no = start_line    # 下一次写入在该文件里的行号(从 0 数)
        self.lines = 0               # 本 writer 已追加的行数

    def write(self, k: str, e: dict, round_s: str) -> int:
        """追加一行;返回该行在文件里的行号(统计表 raw_line 用)。"""
        self._gz.write(raw_line(k, e, round_s))
        n = self.line_no
        self.line_no += 1
        self.lines += 1
        return n

    def flush(self) -> None:
        self._gz.flush()

    def close(self) -> None:
        """写 gzip 结尾、关成员、fsync 落盘。"""
        self._gz.close()
        fd = os.open(self._path, os.O_RDONLY)   # fsync 只读 fd 合法(Linux)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
