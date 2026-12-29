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
import tempfile
from pathlib import Path

import orjson

from ipdb._hashretention import _layout

_REC_HEAD = struct.Struct("<II")
_SPOOL_HEARTBEAT_ROWS = 10_000


_ROUND_SEP = "~"                       # 轮分量分隔符;mkdtemp 后缀不含它


def spool_dir(root, source: str) -> Path:
    """源在 spool 下的定位路径:<root>/spool/<源名>(review-2202 R3-1
    起只作 sorted_rows 的定位入参——真正的暂存目录由 sorted_rows 每轮
    用 tempfile.mkdtemp 独有创建,名字是 <源名>~<token>,轮末由它的
    finally 删除)。"""
    return Path(root) / "spool" / source


def _entry_source(name: str) -> str:
    """spool 目录项的源名部分:<源名>~<token> 按最后一个分隔符拆
    (mkdtemp 的随机后缀不含 ~,源名即便本身含 ~ 也能拆对;
    review-2202 R3-1)。"""
    return name.rsplit(_ROUND_SEP, 1)[0]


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


def _clear_spool_siblings(own_dir: Path) -> None:
    """清 <留档根>/spool/ 下没有活属主在途轮的目录(review-2202 R1-7/R2-1/R3-1)。

    进程被硬杀后 spool/<源名>~<token>/ 留在盘上,那个源以后不再归档
    就永远留着(codelake 一次约 340 MB)。归档轮之间隔着 apply_round
    的批间让渡窗口(#2170 lock.yield_lock),别的进程可能在窗口里开
    新轮,所以只清「没有活着的在途轮」的:按目录名的源名部分查
    meta.in_progress——登记在且 _layout.round_owner_alive(rec) is
    True → 跳过(在途;同源前后两轮重叠时旧轮目录查到的是新轮覆盖
    后的活登记,也在这类,R3-1);没登记、或属主已死 → 照删(崩溃
    残留、下线源都在这一类)。本轮自己的目录按名字跳过。读 meta 抛
    异常这一轮什么都不清,留给下一轮——宁可留目录,不能让清目录
    毁掉本轮。只在父目录名恰好是 spool 时才动手,别的调用形状不动。
    """
    parent = own_dir.parent
    if parent.name != "spool":
        return
    try:
        ip = _layout.read_meta(parent.parent).get("in_progress")
    except Exception:                      # noqa: BLE001 — meta 读不了不清
        return
    in_progress = ip if isinstance(ip, dict) else {}   # OCR-2202-2 顺手对齐
    for entry in parent.iterdir():
        if entry.name == own_dir.name:
            continue
        rec = in_progress.get(_entry_source(entry.name))
        if isinstance(rec, dict) \
                and _layout.round_owner_alive(rec) is True:
            continue
        if entry.is_dir():
            shutil.rmtree(entry, ignore_errors=True)
        else:
            entry.unlink(missing_ok=True)


def sorted_rows(rows, spool_root, *, buckets: int = 256,
                heartbeat_interval_s=None):
    """按留档键排序的外部排序生成器;消费完(正常或异常)删本轮暂存目录。

    暂存目录按轮独有(tempfile.mkdtemp,<源名>~<token>,review-2202
    R3-1):同源前后两轮重叠互不删除;轮首清兄弟按源名部分查
    in_progress,活属主的源跳过。第一遍(落桶):桶号 = (算法号 − 1)
    × 每算法桶数 + 摘要首字节 //
    步长,gzip 追加写;第二遍:按桶号顺序逐桶整读、桶内稳定排序、
    逐条产出,读完即释放。buckets 必须是正的 4 的倍数且每算法桶数
    整除 256(1/2/4/…/256),否则 ValueError——桶号映射依赖它
    (review-2202 R1-2/R2-2:旧校验放过 0 → ZeroDivisionError、12/20 →
    sha512 段 IndexError、负 4 倍数 → 负步长回绕落错桶)。每算法桶数
    取 len(_layout._ALGO_NUM),不再手抄算法个数(算法表加项时不同步
    会悄悄错位)。非哈希行(非 dict / hash_prefix 抛任何异常)原样
    透传到末尾、相对顺序不变。
    """
    from ipdb._sources import _lmdb

    per_algo, rem = divmod(buckets, len(_layout._ALGO_NUM))
    if buckets <= 0 or rem or per_algo > 256 or 256 % per_algo:
        raise ValueError(
            "buckets must be a positive multiple of"
            f" {len(_layout._ALGO_NUM)} whose per-algo share divides 256:"
            f" {buckets}")
    step = 256 // per_algo

    spool_root = Path(spool_root)
    parent = spool_root.parent
    parent.mkdir(parents=True, exist_ok=True)
    # 暂存目录按轮独有(review-2202 R3-1,采 OCR-2202-1 的修法):旧写法
    # 固定 <源名>/ 且开头无条件 rmtree——同源前后两轮重叠(旧轮批间
    # 让渡、新轮拿到锁)时新轮删掉旧轮的桶、旧轮收工 finally 又删掉
    # 新轮的,新轮第二遍 FileNotFoundError 整轮白跑。tempfile.mkdtemp
    # (标准库)建 <源名>~<token>,名字带轮分量,互不相撞。
    spool_root = Path(tempfile.mkdtemp(
        prefix=f"{spool_root.name}{_ROUND_SEP}", dir=parent))
    bucket_paths = [spool_root / f"{i:02x}.jsonl.gz" for i in range(buckets)]
    try:
        # 清兄弟挪进 try 首行(review-2202-r4 N2):它抛 OSError 时 finally
        # 兜住自己刚建的目录,不留空目录。
        _clear_spool_siblings(spool_root)
        # ── 第一遍:落桶 ──────────────────────────────────────
        tail = []                          # 非哈希行:最后原样透传
        n = 0
        handles = [gzip.open(p, "ab", compresslevel=1)
                   for p in bucket_paths]   # 列表推导在 try 外:失败时无句柄要关
        try:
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
            # 关过的 GzipFile 仍被 handles 列表引用会留任缓冲(replay 实测:
            # 不置空第二遍常驻 +15 MB,VmHWM 回放 88 → 103 MB 超 96 门),
            # 第二遍开始前释放(review-2202 R2-3:外层 finally 的关句柄
            # 循环是死代码已删,句柄开关只在内层 try/finally)。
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
        shutil.rmtree(spool_root, ignore_errors=True)   # 只删本轮独有目录
