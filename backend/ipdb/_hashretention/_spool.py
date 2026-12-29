"""#2195 原型 P1:归档轮外部排序(按留档键,两遍分桶落盘)。

为什么:#2195 设计稿 Q1 / 事实包 A2——证据索引的扫描序相对留档键序
是伪随机的(20 万组样本名次跳跃均值 0.3334,随机期望 0.3333),
apply_round 每组一次随机冷页读;按留档键排序喂入后索引访问落在相邻页。
分桶参数照 _strkeys._spill_buckets 先例(256 桶、按摘要首字节)。

排序层不丢行、不改行:非 dict 或 hash_prefix 抛异常的行排最后、
相对顺序不变、原样透传(apply_round 的 skipped 语义处理;P2 流式
重建喂的是原始文件行,键可能是坏的)。

桶文件记录:struct.pack("<II", key 长度, payload 长度) + key + payload,
payload = orjson。第二遍按桶序整读、桶内稳定排序,再对 256 路已排序
桶流做 k 路归并(heapq.merge):桶按摘要首字节切,桶号序 ≠
hash_prefix 全序(算法字节在前),归并补回全序;等键只落在同一桶
(同键同摘要同桶),桶内稳定 → 整体稳定。峰值内存仍是单桶级
(codelake 一天 344 万行时单桶约 1.4 万行 / 3 MB,附录 B)。
"""
import gzip
import heapq
import shutil
import struct
from pathlib import Path

import orjson

from ipdb._hashretention import _layout

_REC_HEAD = struct.Struct("<II")
_SPOOL_HEARTBEAT_ROWS = 10_000


def spool_dir(root, source: str) -> Path:
    """暂存目录:<root>/spool/<源名>;轮末由 sorted_rows 的 finally 删除。"""
    return Path(root) / "spool" / source


def _read_bucket(path: Path) -> list[tuple[bytes, bytes]]:
    """整读一个桶文件,拆记录、按留档键稳定排序后返回。"""
    data = gzip.open(path, "rb").read()
    keyed: list[tuple[bytes, bytes]] = []
    pos = 0
    while pos < len(data):
        klen, plen = _REC_HEAD.unpack_from(data, pos)
        pos += _REC_HEAD.size
        key = data[pos:pos + klen]
        payload = data[pos + klen:pos + klen + plen]
        pos += klen + plen
        keyed.append((key, payload))
    keyed.sort(key=lambda item: item[0])       # 稳定:同键保持落桶序
    return keyed


def sorted_rows(rows, spool_root, *, buckets: int = 256,
                heartbeat_interval_s=None):
    """按留档键排序的外部排序生成器;消费完(正常或异常)删暂存目录。

    第一遍(落桶):按 key[1](摘要首字节)选桶,gzip 追加写;
    第二遍(读回):按桶序整读、桶内稳定排序、k 路归并逐条产出。
    非哈希行(非 dict / hash_prefix 抛任何异常)原样透传到末尾、
    相对顺序不变。
    """
    from ipdb._sources import _lmdb

    spool_root = Path(spool_root)
    if spool_root.exists():
        shutil.rmtree(spool_root)          # 上一轮残目录,下一轮开头清
    spool_root.mkdir(parents=True)
    bucket_paths = [spool_root / f"{i:02x}.jsonl.gz" for i in range(buckets)]
    handles = []
    try:
        # ── 第一遍:落桶 ──────────────────────────────────────
        tail = []                          # 非哈希行:最后原样透传
        n = 0
        try:
            handles = [gzip.open(p, "ab", compresslevel=1)
                       for p in bucket_paths]
            for row in rows:
                key = None
                if isinstance(row, dict):
                    k = row.get("k")
                    if isinstance(k, str):
                        try:
                            key = _layout.hash_prefix(k)
                        except Exception:  # noqa: BLE001 — 坏键透传
                            key = None
                if key is None:
                    tail.append(row)
                    continue
                payload = orjson.dumps(row)
                handles[key[1]].write(
                    _REC_HEAD.pack(len(key), len(payload)) + key + payload)
                n += 1
                if n % _SPOOL_HEARTBEAT_ROWS == 0:
                    _lmdb.heartbeat_stage("spill", n,
                                          interval_s=heartbeat_interval_s)
        finally:
            for h in handles:
                h.close()
            handles = []
        # ── 第二遍:按桶序读回、k 路归并 ────────────────────
        done = 0

        def bucket_stream(keyed, bucket_no: int):
            nonlocal done
            for item in keyed:
                done += 1
                yield item
            _lmdb.heartbeat_stage("sort-read", done,
                                  interval_s=heartbeat_interval_s)

        streams = []
        for i, path in enumerate(bucket_paths):
            if not path.exists():
                continue
            streams.append(bucket_stream(_read_bucket(path), i))
        for _key, payload in heapq.merge(*streams):
            yield orjson.loads(payload)
        yield from tail
    finally:
        for h in handles:
            h.close()
        shutil.rmtree(spool_root, ignore_errors=True)
