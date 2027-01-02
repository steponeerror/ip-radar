#!/usr/bin/env python3
"""确定性修复 #2344 类「带完整 trailer 的毒化 gzip 成员」(哈希留存原始证据)。

病(#2344):archive 子进程的旧 SIGTERM 处理器当场抛 SystemExit,恰好落在
GzipFile._write_raw 的 compress 之后、crc/size 更新之前——清理路径
writer.close() 经 self._buffer.flush() 把挂起缓冲 B 重放进压缩器第二遍,
写出「带完整 trailer 的毒化成员」:deflate 流解出来是 C+B,而 trailer 的
crc32/isize 记的是前缀 C(现场 dev/2340-sigterm/bt/failed-r{17,19})。该源
此后每次 apply_round 在严格读原始文件时 RetentionError corrupt gzip
member(#2244 CI 间歇红的根因)。写侧修法见 _store.py 的 #2344 停止旗标;
本脚本是给已毒化文件的确定性修复工具。

修法(宁少算,CRC 对不上拒绝修):逐成员解出内容 D 与 trailer 的
crc_t / isize_t;在 D 里找唯一前缀长度 p,满足 p ≡ isize_t (mod 2**32) 且
crc32(D[:p]) == crc_t,且重放性质 D[p:] == D[p-|D[p:|:p](B 是挂起缓冲的
原样重放,必是 C 的尾段)。p 唯一才修:把该成员的 deflate 段重压为
deflate(D[:p])(zlib.compressobj(9, DEFLATED, -MAX_WBITS, DEF_MEM_LEVEL, 0)
= gzip.GzipFile 缺省参数,与干净写逐字节同),trailer 不动。候选零个或
多个、非末尾成员坏、截断尾巴(那是 truncate_partial_tail 的领域)一律
拒绝,原字节一个不动。

退出码:0 = 已修复;1 = 本来就干净,无事可做;2 = 拒绝(找不到唯一确定
性证明,或超内存上限);3 = 结构解析失败(截断/损坏/非 gzip)。写盘:
原子替换(os.replace),原字节留 <path>.before 副本(已存在且内容不同时
另存 <path>.before-<sha256 前 8 位>,不覆盖旧副本);--dry-run 只算不写。

内存:整文件进内存(读入 + 逐成员解出内容 + 重建字节,峰值约 3×文件
大小),输入超过 _MAX_INPUT_BYTES(1 GiB)直接拒绝退 2——raw 桶单文件
以 raw 上限为界不会到,更大的先分桶再修;不要对着大文件赌 OOM(review-
2349 P3-4)。

用法:python scripts/fix_hashretention_gzip_replay.py <raw.jsonl.gz> [--dry-run]
"""
import argparse
import hashlib
import json
import os
import struct
import sys
import zlib
from pathlib import Path

_GZIP_HEADER_BAD = "not a gzip member"

# 输入内存上限:整文件进内存(P3-4,review-2349),超限拒绝退 2
_MAX_INPUT_BYTES = 1 << 30


class _ParseError(Exception):
    pass


def _header_len(data: bytes, pos: int) -> int:
    """RFC1952 头长度(magic/CM/FLG/mtime/XFL/OS + FEXTRA/FNAME/FCOMMENT/FHCRC)。"""
    if data[pos:pos + 2] != b"\x1f\x8b" or len(data) - pos < 10:
        raise _ParseError(_GZIP_HEADER_BAD)
    if data[pos + 2] != 8:
        raise _ParseError(f"unsupported compression method {data[pos + 2]}")
    flg = data[pos + 3]
    off = pos + 10
    try:
        if flg & 4:      # FEXTRA
            off += 2 + int.from_bytes(data[off:off + 2], "little")
        if flg & 8:      # FNAME
            off = data.index(b"\x00", off) + 1
        if flg & 16:     # FCOMMENT
            off = data.index(b"\x00", off) + 1
        if flg & 2:      # FHCRC
            off += 2
    except ValueError:
        raise _ParseError("truncated gzip header") from None
    return off


def _members(data: bytes):
    """逐成员解析:给出 (start, deflate_start, deflate_end, end, 内容, crc_t, isize_t)。

    用裸 deflate(-MAX_WBITS)解,不碰 zlib 的 gzip 校验——毒化成员靠手工
    对 trailer 才判得出。"""
    pos, n = 0, len(data)
    out = []
    while pos < n:
        hdr_end = _header_len(data, pos)
        d = zlib.decompressobj(-zlib.MAX_WBITS)
        try:
            content = d.decompress(data[hdr_end:])
        except zlib.error as exc:
            # OCR-2349-1(review-2349 P2-1):损坏 deflate 是「解析失败」,
            # 不许穿出去退 1 冒充「本来就干净」(退出码被调用方当判据)
            raise _ParseError(
                f"corrupt deflate stream at offset {pos}: {exc}") from exc
        rest = d.unused_data
        consumed = (n - hdr_end) - len(rest)
        trailer_off = hdr_end + consumed
        if d.eof is not True or len(rest) < 8:
            raise _ParseError(
                f"truncated member at offset {pos}: deflate not self-terminated")
        crc_t, isize_t = struct.unpack("<II", rest[:8])
        out.append((pos, hdr_end, trailer_off, trailer_off + 8,
                    content, crc_t, isize_t))
        pos = trailer_off + 8
    return out


def _member_clean(content: bytes, crc_t: int, isize_t: int) -> bool:
    return zlib.crc32(content) == crc_t and len(content) % 2**32 == isize_t


def _deflate(raw: bytes) -> bytes:
    co = zlib.compressobj(9, zlib.DEFLATED, -zlib.MAX_WBITS,
                          zlib.DEF_MEM_LEVEL, 0)
    return co.compress(raw) + co.flush()


def _plan_repair(data: bytes):
    """返回 (idx, p, new_data) 或抛 _ParseError / ValueError(拒绝理由)。"""
    ms = _members(data)
    if not ms:
        raise _ParseError("empty file")
    for m in ms[:-1]:
        if not _member_clean(m[4], m[5], m[6]):
            raise ValueError(
                f"non-tail member at offset {m[0]} fails crc/isize; "
                "not the #2344 replay shape, refusing")
    last = ms[-1]
    if _member_clean(last[4], last[5], last[6]):
        return None            # 已经干净
    content, crc_t, isize_t = last[4], last[5], last[6]
    cands = [p for p in range(isize_t % 2**32, len(content) + 1, 2**32)
             if zlib.crc32(content[:p]) == crc_t]
    if len(cands) != 1:
        raise ValueError(
            f"prefix candidates matching trailer crc: {len(cands)} (need 1)")
    p = cands[0]
    tail = content[p:]
    if p == len(content) or content[p:] != content[p - len(tail):p]:
        raise ValueError(
            f"replay property D[{p}:]==D[{p - len(tail)}:{p}] does not hold; "
            "refusing")
    new_data = (data[:last[1]] + _deflate(content[:p])
                + data[last[2]:last[3]])
    # 只严格读重建后的末成员:前置成员原样保留,整文件读会把多成员内容
    # 串起来对不上末成员前缀(OCR-2349-1;RawWriter 跨轮以 "ab" 追加,
    # 多成员是常态,末成员 start 偏移在重建里不动)
    try:
        roundtrip = gzip_read_all(new_data[last[0]:])
    except (OSError, EOFError, zlib.error) as exc:
        # P2-1 同类出口:BadGzipFile(OSError)/EOFError 也是解析失败(退 3),
        # 不许退 1 冒充「已干净」
        raise _ParseError(
            f"rebuilt member does not parse ({exc}); refusing") from exc
    if roundtrip != content[:p]:
        raise ValueError("rebuilt member does not strictly round-trip; refusing")
    return (len(ms) - 1, p, len(content) - p, new_data)


def gzip_read_all(data: bytes) -> bytes:
    """严格多成员读(gzip 读尾校验 crc32/isize,毒化即抛 BadGzipFile)。"""
    import gzip
    return gzip.decompress(data)


def repair_file(path: Path, dry_run: bool = False):
    """返回 (退出码, 摘要 dict)。"""
    name = path.name
    if name.endswith(".before") or ".fix-" in name or name.endswith(".tmp"):
        return (2, {"file": str(path), "status": "refused",
                    "reason": "refusing to operate on a derived/backup file"})
    data = path.read_bytes()
    if len(data) > _MAX_INPUT_BYTES:
        return (2, {"file": str(path), "status": "refused",
                    "reason": f"file is {len(data)} bytes, over the in-memory "
                             f"cap {_MAX_INPUT_BYTES}; refusing (P3-4)"})
    sha_before = hashlib.sha256(data).hexdigest()
    try:
        plan = _plan_repair(data)
    except _ParseError as exc:
        return (3, {"file": str(path), "status": "parse-error",
                    "reason": str(exc), "sha256_before": sha_before})
    except ValueError as exc:
        return (2, {"file": str(path), "status": "refused",
                    "reason": str(exc), "sha256_before": sha_before})
    if plan is None:
        return (1, {"file": str(path), "status": "already-clean",
                    "sha256_before": sha_before})
    _member_idx, prefix_bytes, replay_bytes, new_data = plan
    summary = {
        "file": str(path), "status": "repaired",
        "members": _member_idx + 1, "prefix_bytes": prefix_bytes,
        "replay_bytes": replay_bytes,
        "sha256_before": sha_before,
        "sha256_after": hashlib.sha256(new_data).hexdigest(),
    }
    if dry_run:
        summary["dry_run"] = True
        return (0, summary)
    # 证据永不灭失(P2-4):.before 已存在但内容不同 = 上一次修复的副本,
    # 不许覆盖——另存带 sha 前 8 位的副本;已存在且内容相同则不重复写
    before = path.with_name(path.name + ".before")
    if not before.exists():
        _atomic_write(before, data)
    elif before.read_bytes() != data:
        before = path.with_name(f"{path.name}.before-{sha_before[:8]}")
        _atomic_write(before, data)
    _atomic_write(path, new_data)
    summary["before"] = str(before)
    return (0, summary)


def _atomic_write(path: Path, data: bytes) -> None:
    tmp = path.with_name(f"{path.name}.fix-{os.getpid()}.tmp")
    with open(tmp, "wb") as fh:
        fh.write(data)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, path)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        description="修 #2344 类毒化 gzip 成员(哈希留存原始证据;详见 docstring)")
    ap.add_argument("path", type=Path, help="毒化的 raw *.jsonl.gz")
    ap.add_argument("--dry-run", action="store_true",
                    help="只算不写(不落 .before,不替换)")
    args = ap.parse_args(argv)
    if not args.path.is_file():
        print(f"no such file: {args.path}", file=sys.stderr)
        return 3
    code, summary = repair_file(args.path, dry_run=args.dry_run)
    print(json.dumps(summary, ensure_ascii=False))
    return code


if __name__ == "__main__":
    sys.exit(main())
