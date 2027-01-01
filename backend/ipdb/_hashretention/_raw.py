"""哈希留存存储层:原始证据行文件(H1,任务书 §5;设计稿 §1.2)。

一个源一天一个文件 raw/<源名>/<UTC 日期>.jsonl.gz;一批追加一个完整 gzip
成员(multi-member:旧内容不重写;两批之间 flush 结束当前成员,修批 P1-1——
「成员没写完 = 文件末尾没写完的那一段」恰好是还没提交的那一批)。写侧每行一条标准 JSON
{"k": 标准写法, "e": 证据行原样, "round": 本轮 UTC 时间};一行对应源的
一行证据。读侧逐成员解,文件末尾解不完的那一段报出来不丢前面的行;追加前先把
没写完的那一段截掉——不截的话坏成员夹在中间,标准库 gzip 读到坏成员就停,后面的
好成员全被挡住(任务书 §15.5 探针实测)。中间真损坏(zlib.error)不截:
合法前缀解压不会报错,报错 = 真损坏,只报不截(修批 P2-5)。

顺序的道理:原始文件先落盘、索引后提交——崩了只会出现「原始文件里有行、
索引里还没有」(校验能报出来、重建能补上),不会反过来(任务书 §7)。
"""
import gzip
import json
import os
import zlib
from pathlib import Path
from typing import NamedTuple

from ipdb._hashretention._layout import RetentionError, canonical_json


class RawRead(NamedTuple):
    rows: list                    # 解出的行(dict)
    tail: tuple | None            # (起始字节偏移, 字节数) 解不开的没写完的那一段;None = 干净
    bad_lines: int                # 完整成员里 JSON 解不开(或非对象)的行数
    tail_corrupt: bool = False    # 没写完的那一段是「中间真损坏」(zlib.error)而非「没写完」
    tail_member: int = -1         # 没写完的那一段是第几个成员(从 0 数;报错消息用)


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


class RawStream:
    """read_raw 的流式版(#2060):逐个交出 gzip 成员解出的明文,rows() 拆成一行一个 dict。

    为什么按成员攒而不逐块交:口径照 read_raw——成员没写完(文件末尾)或真坏,
    这个成员的行一概不算,后面成员不再读;逐行交出去就收不回了,所以先攒整个
    成员的明文再拆行。一个成员 = 写入时的一批(缺省两千行),内存里瞬时只有
    一两千行,不随文件涨(#2060 的病根就是全量行留在内存)。
    为什么不用 gzip 模块:它不告诉你成员边界,坏点直接抛异常,拿不到「坏在哪个
    成员、从哪个字节起」——所以用 zlib.decompressobj(16 + MAX_WBITS) 自己分成员,
    1 MiB 一块喂。坏行数、尾巴位置在迭代过程中记到属性上。

    属性:tail(没有 = None;元组 = 成员起点字节偏移, 字节数)、tail_corrupt
    (True = zlib.error 真损坏;False = 没写完的尾巴)、tail_member(成员序号,
    从 0 数)、bad_lines(完整成员里解不开的行数,随迭代累加)。文件不存在:
    没有行、tail 是 None、bad_lines 是 0(同 read_raw 口径)。"""

    __slots__ = ("_path", "tail", "bad_lines", "tail_corrupt", "tail_member")
    CHUNK = 1 << 20

    def __init__(self, path):
        self._path = Path(path)
        self.tail = None
        self.bad_lines = 0
        self.tail_corrupt = False
        self.tail_member = -1

    def members(self):
        path = self._path
        if not path.is_file():
            return
        d = None
        mi = -1
        member_start = 0
        pos = 0
        buf = []
        with open(path, "rb") as f:
            while True:
                data = f.read(self.CHUNK)
                if not data:
                    break
                pos = f.tell() - len(data)
                while data:
                    if d is None:
                        d = zlib.decompressobj(16 + zlib.MAX_WBITS)
                        mi += 1
                        member_start = pos
                    try:
                        out = d.decompress(data)
                    except zlib.error:
                        # 中间真损坏:合法前缀解压不会报错,报错 = 不是任何
                        # 合法成员的前缀。这个成员攒到的明文整段丢(同 read_raw
                        # 的口径:坏成员整成员不计),后面的成员也不再读。
                        # 尾巴长度当场重 stat:迭代途中可能有归档轮在追加,开头
                        # 那次 stat 的 st_size 到这一刻已经过时(设计 §2.8 场景 B)。
                        self.tail = (member_start, path.stat().st_size - member_start)
                        self.tail_corrupt = True
                        self.tail_member = mi
                        return
                    pos += len(data) - len(d.unused_data)
                    data = d.unused_data
                    if out:
                        buf.append(out)
                    if d.eof:
                        yield b"".join(buf)
                        buf = []
                        d = None
            if d is not None:
                # 文件读完成员还没结束 = 没写完的那一段(合法前缀;它的行属于
                # 截掉的区域,不计)。长度用已消费字节数 pos,不能用开头那次
                # stat 的 st_size:迭代途中文件被追加时后者会偏小甚至为负
                # (设计 §2.8 场景 B),pos 就是这个流真正读到的 EOF。
                self.tail = (member_start, pos - member_start)
                self.tail_member = mi

    def rows(self):
        for blob in self.members():
            more, nbad = _parse_lines(blob)
            self.bad_lines += nbad
            yield from more


def read_raw(path: Path) -> RawRead:
    """逐成员解全部行;返回 (行, 没写完的那一段, 坏行数)。没写完的那一段 = 最后一个成员数据喂完
    还没到 gzip 结尾(进程追加途中被杀留下的没写完的那一段),前面的行照常给出。"""
    path = Path(path)
    if not path.exists():
        return RawRead([], None, 0)
    data = path.read_bytes()
    rows: list = []
    bad = 0
    tail = None
    tail_corrupt = False
    tail_member = -1
    pos = 0
    mi = -1
    while pos < len(data):
        mi += 1
        d = zlib.decompressobj(16 + zlib.MAX_WBITS)
        try:
            chunk = d.decompress(data[pos:])
        except zlib.error:
            # 中间真损坏(P2-5):合法前缀解压不会报错,报错 = 不是任何合法
            # 成员的前缀。报给调用方,不在这里自动截。
            tail = (pos, len(data) - pos)
            tail_corrupt = True
            tail_member = mi
            break
        if not d.eof:
            tail = (pos, len(data) - pos)     # 成员未写完 = 没写完的那一段(合法前缀)
            tail_member = mi
            break
        more, nbad = _parse_lines(chunk)
        rows.extend(more)
        bad += nbad
        pos = len(data) - len(d.unused_data)  # unused_data = 本成员之后的剩余输入
    return RawRead(rows, tail, bad, tail_corrupt, tail_member)


class RawScan(NamedTuple):
    lines: int                    # 完整成员里的完整行数
    tail: tuple | None            # 同 read_raw.tail
    tail_corrupt: bool = False
    tail_member: int = -1


def scan_raw(path: Path) -> RawScan:
    """流式扫描:逐成员、逐块解压,数行不 json.loads、不把行收进列表
    (修批 P2-4:一轮开头的「找没写完的那一段 + 数行」一遍过,内存不随当天文件涨)。

    行数口径 = 完整成员里换行符的个数:写侧保证一行一条标准 JSON + 一个
    换行(raw_line),本模块自己写出的文件两者相等;坏行文件不在这个前提里。
    没写完的那一段(含损坏与否、成员序号)与 read_raw 同口径。"""
    path = Path(path)
    if not path.exists():
        return RawScan(0, None)
    CHUNK = 1 << 20
    size = path.stat().st_size
    lines = 0
    pending = 0               # 当前成员累计换行数。out 只是本次 decompress 的输出,
                              # 成员压缩后跨过 CHUNK 边界时 eof 那次的 out 不含前面
                              # 块的行——不累计就漏数(修批 2 P0:1.9 MB 文件实测
                              # lines 2492 < rows 2500,第二轮起 raw_line 错位)
    d = None                  # 当前成员的 decompressobj;None = 没有未完成成员
    mi = -1                   # 当前成员序号(从 0 数)
    pos = 0                   # buf 在文件里的绝对偏移
    member_start = 0          # 当前未完成成员的起始偏移
    with open(path, "rb") as f:
        while True:
            buf = f.read(CHUNK)
            if not buf:
                break
            pos = f.tell() - len(buf)
            while buf:
                if d is None:
                    d = zlib.decompressobj(16 + zlib.MAX_WBITS)
                    mi += 1
                    member_start = pos
                try:
                    out = d.decompress(buf)
                except zlib.error:
                    # 中间真损坏(P2-5):合法前缀解压不会报错,报错 = 不是
                    # 任何合法成员的前缀。报给调用方,不在这里自动截。
                    return RawScan(lines, (member_start, size - member_start),
                                   True, mi)
                consumed = len(buf) - len(d.unused_data)
                pos += consumed
                buf = d.unused_data
                pending += out.count(b"\n")
                if d.eof:
                    lines += pending
                    pending = 0
                    d = None
        if d is not None:
            # 文件读完成员还没结束 = 没写完的那一段(合法前缀;它的行属于截掉的区域,不计)
            return RawScan(lines, (member_start, size - member_start), False, mi)
    return RawScan(lines, None)


def truncate_partial_tail(path: Path, scan: "RawScan | None" = None) -> int:
    """追加之前把文件末尾没写完的那一段截掉;返回截掉的字节数(0 = 干净)。

    P1-1 之后「一批一段」:没写完的那一段只可能是上次两批之间 flush(已提交)之后没写完的
    那几行,那一批的索引事务也没提交,截掉不丢已生效的东西(任务书 §5;
    read_raw 里「中间真损坏不截」的原注释从此重新成立;备注 3 修批 3:
    旧写法自引用行号早已过时)。
    中间真损坏(zlib.error)不截——截了会连带删掉后面的好成员——抛
    RetentionError,消息带文件名与成员序号(修批 P2-5)。"""
    path = Path(path)
    if not path.exists():
        return 0
    read = scan_raw(path) if scan is None else scan
    if read.tail is None:
        return 0
    if read.tail_corrupt:
        raise RetentionError(
            f"{path.name}: corrupt gzip member #{read.tail_member} at byte "
            f"{read.tail[0]} ({read.tail[1]}B) — not truncating "
            "(mid-member corruption, not an unfinished write)")
    off, _n = read.tail
    old_size = path.stat().st_size
    with open(path, "r+b") as f:
        f.truncate(off)
        os.fsync(f.fileno())
    return old_size - off


def count_lines(path: Path) -> int:
    """现有文件里的行数(流式口径,见 scan_raw;raw_line 定位与它一致)。"""
    return scan_raw(path).lines


def open_member(path: str) -> gzip.GzipFile:
    """开一个原始成员(gzip 追加模式)。

    公开测试缝(#2344):archive 子进程的 SIGTERM 毒化回归测试要在
    GzipFile 写临界区里注入信号,而私名 patch 基线只降不升(#557),
    故走这个公开名字换实例。生产语义 = gzip.GzipFile(path, "ab", mtime=0)。
    """
    return gzip.GzipFile(path, mode="ab", mtime=0)


class RawWriter:
    """一批一个 gzip 成员:首行打开(追加方式)→ 写行 → 两批之间 flush 结束成员
    并 fsync → 下一行惰性开新成员;close 同 flush(重复 fsync 幂等)。

    flush 结束当前成员(P1-1,修批):「成员没写完 = 文件末尾没写完的那一段」恰好是「上次 flush
    之后 = 还没提交的那一批」——硬杀后下一轮截掉的只有没提交的行,两批之间
    同时变成真 fsync 边界,先于索引提交(P2-6 的掉电窗口一并堵上)。"""

    def __init__(self, path: Path, start_line: int = 0):
        self._path = Path(path)
        self._path.parent.mkdir(parents=True, exist_ok=True)
        self._gz: gzip.GzipFile | None = None   # 惰性:首行才开成员
        self.line_no = start_line    # 下一次写入在该文件里的行号(从 0 数)
        self.lines = 0               # 本 writer 已追加的行数

    def _member(self) -> gzip.GzipFile:
        if self._gz is None:
            fresh = not self._path.exists()   # 判断要在 open 之前:open 才创建文件
            # mtime=0:gzip 头里的修改时刻字段钉成 0——#1989 字节级对照
            # 要求「整轮」与「中断续做」产出的原始文件逐字节相同,而续做
            # 轮必然晚于整轮,头部不钉死就永远比不上(值内容不受影响,
            # 解压读回逐行一致)。
            self._gz = open_member(str(self._path))
            if fresh:
                # 首次建文件后 fsync 父目录(修批 2):目录项不落盘,掉电后
                # 文件数据在而名字不在,整份原始证据失联;只建一次,后续成员
                # 追加不重复做
                fd = os.open(self._path.parent, os.O_RDONLY)
                try:
                    os.fsync(fd)
                finally:
                    os.close(fd)
        return self._gz

    def write(self, k: str, e: dict, round_s: str) -> int:
        """追加一行;返回该行在文件里的行号(统计表 raw_line 用)。"""
        self._member().write(raw_line(k, e, round_s))
        n = self.line_no
        self.line_no += 1
        self.lines += 1
        return n

    def _fsync_file(self) -> None:
        fd = os.open(self._path, os.O_RDONLY)   # fsync 只读 fd 合法(Linux)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)

    def flush(self) -> None:
        """结束当前成员(写 gzip 结尾)+ fsync:两批之间 = 已提交数据的边界。"""
        if self._gz is not None:
            self._gz.close()
            self._gz = None
        self._fsync_file()

    def close(self) -> None:
        """收尾:成员还开着就结束它(异常收尾的已写行落成完整成员,用例 20),
        再 fsync。flush 之后没有新行时只重复 fsync(幂等)。"""
        if self._gz is not None:
            self._gz.close()
            self._gz = None
        self._fsync_file()
