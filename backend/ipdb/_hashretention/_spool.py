"""#2195 原型 P1:归档轮外部排序(按留档键,两遍分桶落盘)。

为什么:#2195 设计稿 Q1 / 事实包 A2——证据索引的扫描序相对留档键序
是伪随机的(20 万组样本名次跳跃均值 0.3334,随机期望 0.3333 = 扫描序
相对键序伪随机),apply_round 每组一次随机冷页读;按留档键排序喂入后
索引访问落在相邻页。分桶参数照 _strkeys._spill_buckets 先例(256 桶)。

排序层不丢行、不改行:非 dict 或 hash_prefix 抛异常的行排最后、
相对顺序不变、原样透传(apply_round 的 skipped 语义处理;P2 流式
重建喂的是原始文件行,键可能是坏的)。

桶文件记录:struct.pack("<II", key 长度, payload 长度) + key + payload,
payload = orjson。桶号对 hash_prefix 单调不减:(算法号 − 1) × 每算法
桶数 + 摘要首字节 // 步长(算法号来自 _layout._ALGO_NUM,md5=1 …
sha512=4),所以同键必同桶、桶号序 = hash_prefix 全序;第二遍按桶号
顺序逐桶整读、桶内稳定排序、读完即产出并释放——不能做 k 路归并:
归并要求全部路同时常驻,256 个桶先解压排序再 merge 会把整轮的行
(3,436,108 行 ≈ 1.1–1.6 GB,review-2202 R1-1)全部留在内存里。
单桶级峰值成立:codelake 一天 344 万行、256 桶时最大桶 13,807 行 /
约 3 MB(任务书附录 B);单算法源最坏偏斜到一个算法段,仍约 6.5 万行 /
20 MB,在裁定 A 的 96 MB 内。
"""
import gzip
import shutil
import struct
from pathlib import Path

import orjson

from ipdb._hashretention import _layout

_REC_HEAD = struct.Struct("<II")
_SPOOL_HEARTBEAT_ROWS = 10_000
_ALGOS = 4                     # _layout._ALGO_NUM:md5/sha1/sha256/sha512


def spool_dir(root, source: str) -> Path:
    """暂存目录:<root>/spool/<源名>;轮末由 sorted_rows 的 finally 删除。"""
    return Path(root) / "spool" / source


def _read_bucket(path: Path) -> list[tuple[bytes, bytes]]:
    """整读一个桶文件,拆记录、按留档键稳定排序后返回。"""
    with gzip.open(path, "rb") as fh:      # review-2202 R1-4:句柄显式关
        data = fh.read()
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


def _clear_spool_siblings(spool_root: Path) -> None:
    """清 <留档根>/spool/ 下别的源留下的暂存目录(review-2202 R1-7)。

    进程被硬杀后 spool/<源名>/ 留在盘上,那个源以后不再归档就永远
    留着(codelake 一次约 340 MB)。归档轮串行在同一把排他锁里
    (apply_round 在 with exclusive 内消费喂入生成器,残目录清理、
    建目录、落桶全在锁内),开头顺手清兄弟目录没有并发窗口。只在
    父目录名恰好是 spool 时才动手,别的调用形状不动。
    """
    parent = spool_root.parent
    if parent.name != "spool" or not parent.exists():
        return
    for entry in parent.iterdir():
        if entry.name == spool_root.name:
            continue
        if entry.is_dir():
            shutil.rmtree(entry, ignore_errors=True)
        else:
            entry.unlink(missing_ok=True)


def sorted_rows(rows, spool_root, *, buckets: int = 256,
                heartbeat_interval_s=None):
    """按留档键排序的外部排序生成器;消费完(正常或异常)删暂存目录。

    第一遍(落桶):桶号 = (算法号 − 1) × 每算法桶数 + 摘要首字节 //
    步长,gzip 追加写;第二遍:按桶号顺序逐桶整读、桶内稳定排序、
    逐条产出,读完即释放。buckets 必须是 4 的倍数(每算法
    buckets // 4 个桶);桶数给了非 4 倍数直接 ValueError——桶号映射
    依赖它(review-2202 R1-2:buckets 真参与映射,不再是不生效的形参)。
    非哈希行(非 dict / hash_prefix 抛任何异常)原样透传到末尾、
    相对顺序不变。
    """
    from ipdb._sources import _lmdb

    if buckets % _ALGOS or buckets // _ALGOS > 256:
        raise ValueError(f"buckets must be a multiple of {_ALGOS}"
                         f" with at most 256 per algo: {buckets}")
    per_algo = buckets // _ALGOS
    step = 256 // per_algo

    spool_root = Path(spool_root)
    _clear_spool_siblings(spool_root)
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
                bucket_no = (key[0] - 1) * per_algo + key[1] // step
                handles[bucket_no].write(
                    _REC_HEAD.pack(len(key), len(payload)) + key + payload)
                n += 1
                if n % _SPOOL_HEARTBEAT_ROWS == 0:
                    _lmdb.heartbeat_stage("spill", n,
                                          interval_s=heartbeat_interval_s)
        finally:
            for h in handles:
                h.close()
            handles = []
        # ── 第二遍:按桶号顺序逐桶读回(单调映射,不再归并)────
        done = 0
        for path in bucket_paths:
            keyed = _read_bucket(path)
            done += len(keyed)
            for _key, payload in keyed:
                yield orjson.loads(payload)
            _lmdb.heartbeat_stage("sort-read", done,
                                  interval_s=heartbeat_interval_s)
        yield from tail
    finally:
        for h in handles:
            h.close()
        shutil.rmtree(spool_root, ignore_errors=True)
