"""哈希留存存储层:每轮更新、读面、状态、校验、从原始文件重建(H1,任务书 §7/§8)。

一轮 = 一个源的一次重建提交成功之后,把它的哈希行交给哈希留存的那一次处理
(apply_round)。原始文件先落盘、索引后提交:崩了只会出现「原始文件里有行、
索引里还没有」(verify 报得出、rebuild 补得上),不会反过来。H2 负责接入
rebuild_with_keys 与失败登记(_lag.json);本模块不读证据索引、不接查询。

跨票约束(评审 P2-3,#1042):py-lmdb 一个路径一个进程只许一个句柄
(lmdb/cffi.py:757-762)。H3 的长期读者与本模块的写者(apply_round /
needs_compaction / compact)在同一进程里开同一个纪元目录会撞「already
open in this process」——本包的读写两面没有给进程内双开留缝。带证据索引的源的
哈希留存一步要么走子进程车道,要么 H3 设计进程内放手缝(读者登记表 + 写前
让读者放手);进程内调 verify() / status() 同理会撞。

给 H3 的两条(修批 2):RetentionReader 不是线程安全的(实例内 _env /
_epoch / meta 缓存无锁);写者撞 MapFull 翻倍映射后,长期存活的读者可能
抛 MapResizedError(LMDB 文档:写进程重定映射大小,别的进程里已开的
读事务作废)——H3 接到它要整个重开读者,不是重试单次查询。lookup 已在
读者内部消化一次(P2-3 修批 3):关环境重开再查,再失败才原样抛。
"""
import hashlib
import json
import logging
import os
import shutil
import struct
import time
from collections import deque
from collections.abc import Callable

import psutil
from dataclasses import dataclass
from datetime import date, datetime, timezone
from pathlib import Path
from typing import NamedTuple

import lmdb

from ipdb import _keys
# 同包私名走相对 import(Slim gates import-contract 棘轮:绝对私名
# import 顶破基线;#2396 一审 P1 红检查处置)。
from . import _delta, _list
from ipdb._hashretention._index import (
    COMPACT_READ_FACTOR,
    COMPACTION_FACTOR,
    LOCK_WAIT_S,
    compact,
    exclusive,
    needs_compaction,
    read_bytes_over_factor,
    open_env_read,
    open_env_write,
    switch_ptr,
)
from ipdb._hashretention._layout import (
    FORMAT_VERSION,
    LAG_GRACE_S,
    MAP_SIZE_MAX,
    MAP_SIZE_START,
    ROUNDS_CAP,
    RetentionError,
    RetentionUnavailable,
    StatsValue,
    canonical_json,
    day_from_number,
    day_number,
    decode_hash_key,
    decode_stats,
    default_root,
    encode_stats,
    first_last_days,
    fmt_round,
    hash_key,
    hash_prefix,
    index_base,
    clear_progress,
    lag_kind,
    lag_path,
    progress_suffix,
    round_age_s,
    write_progress,
    merge_max_day,
    merge_min_day,
    raw_dir,
    raw_path,
    read_meta,
    read_sources,
    round_owner_alive,
    source_id_for,
    ts_number,
    write_meta,
    write_sources,
)
from ipdb._hashretention import _spool
from ipdb._hashretention._raw import (
    RawStream,
    RawWriter,
    scan_raw,
    truncate_partial_tail,
)
from ipdb._logodds import parse_ts
from ipdb._sources import _lmdb

_log = logging.getLogger(__name__)

BATCH_ROWS = 2000    # 每批行数:两批之间落盘,事务里最多攒两千条写入,内存不随整轮涨

# #2344 SIGTERM 停止旗标:archive 子进程的信号处理器(__main__
# ._signal_to_stop_flag)只置位、不抛异常——旧口径当场抛 SystemExit 会落
# 在 GzipFile._write_raw 的 compress 之后、crc/size 更新之前,清理路径
# writer.close() 把挂起缓冲重放进压缩器第二遍,写出「带完整 trailer 的毒
# 化文件」,该源永久 RetentionError corrupt gzip member。置位后由
# apply_round 的归档循环在两次写入之间的安全点(每组循环体开头,跳过分
# 支也覆盖)检查、从安全点抛 SystemExit 交既有 BaseException 清理路径。
# 进程内归档路径从不置位,行为不变。
_stop_requested = False


def request_stop() -> None:
    """置 SIGTERM 停止旗标(只许信号处理器与测试调;进程内路径不调)。"""
    global _stop_requested
    _stop_requested = True


def stop_requested() -> bool:
    return _stop_requested


def clear_stop() -> None:
    """旗标复位(测试用;archive 子进程一轮一命,生产不判复位)。"""
    global _stop_requested
    _stop_requested = False

# #2170 批间让渡兜底:没有等锁方登记时,连续独占超过这个时长也让一次——
# 等锁方可能在持锁方开轮之后才来(登记只在它轮询时写),满时钟轮不该
# 一辈子不让。30 分钟 ≈ 单源归档轮的正常时长上限(ROUND_TOO_LONG_S 同量级)。
YIELD_IDLE_MAX_S = 1800.0
_YIELD_ENV = "IP_RADAR_RETENTION_YIELD"


def yield_enabled() -> bool:
    """#2170 锁让渡开关。缺省开;`IP_RADAR_RETENTION_YIELD` 恰好 `0` 关
    回全程独占(回退开关,与 _hook._CATCHUP_ENV 同形制)。"""
    return os.environ.get(_YIELD_ENV, "") != "0"

# #2163:进度文件写节流(与 _lmdb._STAGE_HEARTBEAT_INTERVAL_S 同一 30 秒档)；
# review-2168 r3 Finding 2:每轮第一次(prev 未采样)必写，之后才节流。
# 进程级单写者(apply_round 持锁)。
_LAST_PROGRESS_WRITE = 0.0

# ---- verify 流式改写(#2060)的三个常量 ----
_REC = struct.Struct("<IBII")   # 每条待核记录 13 字节:(键长组内名次, 键长, 原始起始行号, 条数)
_DIGEST = 16                     # evidence 内容的 blake2b 摘要字节数(比摘要不比原值,原值不驻留)
INDEX_PROGRESS_EVERY = 500_000   # 索引顺扫每这么多条发一行进度


class _KeyTable:
    """装下全部索引键(#2060):按键长分组,每组一段定长 bytearray,保持游标给的字节序(已排好)。

    键长只有 19 / 23 / 35 / 67 四种(md5/sha1/sha256 × 源号 2 字节),同长键在
    各自的 bytearray 里天然有序,find 用二分。每条另有一个「原始段见过」的
    单字节标记——取代旧实现里随原始行数涨
    的两个全量 set,内存随索引条数 ×(键长 + 1 + 16 摘要)走(实测每条约 87 字节)。
    """

    __slots__ = ("buf", "count", "seen")

    def __init__(self):
        self.buf = {}
        self.count = {}
        self.seen = {}

    def add(self, key: bytes) -> tuple[int, int]:
        """追加一条键(游标序,组内天然有序);返回 (键长, 组内名次)。"""
        n = len(key)
        b = self.buf.get(n)
        if b is None:
            b = self.buf[n] = bytearray()
            self.count[n] = 0
            self.seen[n] = bytearray()
        rank = self.count[n]
        self.count[n] = rank + 1
        b += key
        self.seen[n].append(0)
        return n, rank

    def find(self, key: bytes):
        """二分找键;找到返回 (键长, 名次),没有返回 None。"""
        n = len(key)
        b = self.buf.get(n)
        if b is None:
            return None
        lo, hi = 0, self.count[n]
        while lo < hi:
            mid = (lo + hi) // 2
            off = mid * n
            k = bytes(b[off:off + n])
            if k == key:
                return n, mid
            if k < key:
                lo = mid + 1
            else:
                hi = mid
        return None

    def mark_seen(self, n: int, rank: int) -> bool:
        """标「原始段见过」,返回是不是第一次(第一次才计数——只用来数不同的
        「(哈希, 源) 对」,计数在 verify 的 check_file 里靠这个返回值累加)。"""
        s = self.seen[n]
        if s[rank]:
            return False
        s[rank] = 1
        return True

    def key_at(self, n: int, rank: int) -> bytes:
        return bytes(self.buf[n][rank * n:(rank + 1) * n])


def _ev_digest(blob: bytes) -> bytes:
    return hashlib.blake2b(blob, digest_size=_DIGEST).digest()


def _rss_mib() -> int:
    # 常驻内存含文件映射页,不是匿名内存(设计 §2.7)
    return psutil.Process().memory_info().rss >> 20


_READ_BYTES_PROBE_WARNED = False   # 探针不可用只 WARNING 一次,不逐轮刷屏


def read_bytes_probe() -> int:
    """读盘字节探针(#2347):本进程累计读盘字节。模块级函数 = 公开测试缝
    (测试替换 store_mod.read_bytes_probe——公开名(无下划线),
    needs_compaction 的 monkeypatch 口径)。平台没有 io_counters、读
    /proc/<pid>/io 被拒(psutil.AccessDenied 是 psutil.Error 子类)或
    其它 OSError 一律回 0 = 读盘判据永不触发(宁少算;fail-open,先例
    _hook._rebuild_in_flight「探针绝不挡播种」。review-2350 P1-1:旧实现
    只兜 AttributeError,受影响主机上「永不触发」会变「永不归档」)。
    不可用第一次打一行 WARNING(读盘半边静默失效不静默,review-2350 P3)。"""
    global _READ_BYTES_PROBE_WARNED
    try:
        return psutil.Process().io_counters().read_bytes
    except (AttributeError, OSError, psutil.Error):
        if not _READ_BYTES_PROBE_WARNED:
            _READ_BYTES_PROBE_WARNED = True
            _log.warning("hash-retention read_bytes_probe unavailable "
                         "(no io_counters / io read denied / OSError): "
                         "read-bytes half of compaction never triggers")
        return 0


def read_bytes_probe_reset_warning() -> None:
    """公开测试缝(review-2350 P1-1 配套;仿 #2323 _raw.open_member):
    重置探针 WARNING 的一次性旗标,让测试能重新钉到那行 WARNING,
    免 patch 私名(私名 patch 基线 #557 只降不升)。生产不调。"""
    global _READ_BYTES_PROBE_WARNED
    _READ_BYTES_PROBE_WARNED = False


@dataclass
class RoundReport:
    """一轮的账(apply_round 返回;字段清单见任务书 §7)。"""

    source: str
    round_at: datetime
    new: int = 0
    changed: int = 0
    unchanged: int = 0
    rows: int = 0
    raw_lines: int = 0
    raw_bytes: int = 0
    truncated_tail_bytes: int = 0
    skipped: int = 0
    compacted: bool = False
    elapsed_s: float = 0.0
    # P2-5(修批 3):True = 轮已提交(.count 已落盘)但索引文件没压实——
    # 不算这一轮失败,H2 别把它当「这轮没做」记 _lag.json
    compaction_failed: bool = False
    # #2347:本轮落库段读盘字节(起止各采一次 read_bytes_probe 的差值)——
    # 自动压实双条件的读盘半边(#2164 R1(c));yield_stopped 早退轮保持 0。
    apply_read_bytes: int = 0
    # #1989:持锁复核发现 meta 里该源已是同纪元 → 什么都不写直接返回
    skipped_same_epoch: bool = False
    # #1989 续做:同纪元中断后接着做时,上一轮已计过的组数(跳过不重复计轮)
    already_applied: int = 0
    # #2170:让渡拿回后守卫发现不能继续(键库纪元推进 / 登记没了 /
    # 别的轮已把本源归档)→ 本轮收工不写「已归档」;已提交的批靠同纪元
    # 复核与跳过集接上,不算失败。
    yield_stopped: bool = False
    # S3(#2359)四字段:带 plan 的正常轮由轮末三步填;让渡早退 /
    # 同纪元早退保持 None(设计稿 §4.3,任务书报表表);不带 plan 的轮
    # 也全 None——清单 / last_delta 是带 plan 轮才有的东西。
    untouched: int | None = None
    gone: int | None = None
    list_seq: int | None = None
    baseline: str | None = None


def _hash_value(k) -> str | None:
    """k 认不出是哈希 → None;是 → 标准写法(共用 _keys.recognize,不另写判定)。"""
    if not isinstance(k, str):
        return None
    rec = _keys.recognize(k)
    if rec is None or rec.type != "hash":
        return None
    return rec.value


def _valid_row(row) -> tuple[str, dict] | tuple[None, None]:
    """一行输入 → (标准写法, 证据行);k 不是哈希或 e 不是字典 → 跳过(任务书 §7)。"""
    if not isinstance(row, dict):
        return None, None
    k = _hash_value(row.get("k"))
    e = row.get("e")
    if k is None or not isinstance(e, dict):
        return None, None
    return k, e


class _Grouper:
    """把输入行按「连着的同一个哈希」分组(证据索引按键的摘要排序,天然连着)。

    组已结束又来同一哈希 = 第二次遇到:照常处理(同一哈希在行源里天然
    相邻;不再记账,#1865 L2)。坏行跳过并计入 skipped,不打断组。

    旧实现为 non_contiguous 计数攒了本轮见过的全部规范键(_seen,330 万
    键 ≈ 128 MB 常驻);该计数全仓无人读,已整块删。"""

    def __init__(self, rows):
        self._rows = rows
        self.skipped = 0

    def groups(self):
        cur_k = None
        cur: list = []
        for row in self._rows:
            k, e = _valid_row(row)
            if k is None:
                self.skipped += 1
                continue
            if cur and k == cur_k:
                cur.append((k, e))
                continue
            if cur:
                yield cur_k, cur
                cur = []
            cur_k = k
            cur = [(k, e)]
        if cur:
            yield cur_k, cur


class _Writer:
    """写事务包装:两批之间提交 + 映射写满(MapFull)关环境、大小翻倍记 meta、
    重开、重放本批(任务书 §6「内存映射大小」;起始大小经构造参数传)。

    get 看得到本事务之前已 put 的内容:同一轮里同一(哈希, 源)第二次出现
    (组已结束又来同一哈希)读到的是本轮刚写的值,按「变了/没变」处理(任务书 §14)。"""

    def __init__(self, root: Path, epoch_dir: Path, map_size: int, meta: dict,
                 *, batch_rows: int = BATCH_ROWS, persist_meta: bool = True):
        self.root = Path(root)
        self.epoch_dir = epoch_dir
        self.meta = meta
        self.persist_meta = persist_meta
        self.batch_rows = batch_rows
        self.pending = 0
        self.map_size = min(max(int(map_size), 1), MAP_SIZE_MAX)
        self._ops: list = []
        self.env, self.sdb, self.edb = open_env_write(epoch_dir, self.map_size)
        self.txn = self.env.begin(write=True)

    def _reopen(self) -> None:
        try:
            self.txn.abort()
        except Exception:
            pass
        self.env.close()
        if self.map_size >= MAP_SIZE_MAX:
            raise RetentionError(
                f"retention map size cap {MAP_SIZE_MAX} reached at {self.epoch_dir}")
        self.map_size = min(self.map_size * 2, MAP_SIZE_MAX)
        self.meta["map_size"] = self.map_size
        if self.persist_meta:
            write_meta(self.root, self.meta)
        self.env, self.sdb, self.edb = open_env_write(self.epoch_dir, self.map_size)
        self.txn = self.env.begin(write=True)
        for role, k, v in self._ops:
            self.txn.put(k, v, db=self.sdb if role == "s" else self.edb)

    def put(self, role: str, key: bytes, val: bytes) -> None:
        """role = "s"(统计表)/ "e"(证据表)。经属性现取 db 句柄:重开后旧句柄
        属旧环境(py-lmdb 不许跨环境用),所以不把句柄存进 _ops。"""
        self._ops.append((role, key, val))
        while True:
            try:
                self.txn.put(key, val, db=self.sdb if role == "s" else self.edb)
                return
            except lmdb.MapFullError:
                self._reopen()

    def commit(self) -> None:
        while True:
            try:
                self.txn.commit()
                break
            except lmdb.MapFullError:
                self._reopen()
        self.txn = self.env.begin(write=True)
        self._ops = []
        self.pending = 0

    def entries(self, db) -> int:
        # lmdb 2.3.0:env.stat() 只报主库,per-db 统计走 txn.stat(db)
        return self.txn.stat(db)["entries"]

    def close(self) -> None:
        # #2170:幂等——批间让渡会先主动 close 写环境再放锁,收尾 finally
        # 再 close 一次;env.close() 对已关环境不保证无害,自己记旗标。
        if getattr(self, "_closed", False):
            return
        self._closed = True
        try:
            self.txn.abort()
        except Exception:
            pass
        self.env.close()


def _decide(w: _Writer, sid: int, k: str, group: list) -> tuple[str, bytes]:
    """判类(只读):新哈希 / 内容变了 / 内容没变。比较对象 = 这一组的标准
    JSON 字节(组内按每行标准 JSON 排序,行序打乱算「没变」,任务书 §4)。"""
    skey = hash_key(k, sid)
    ordered = sorted(group, key=lambda pair: canonical_json(pair[1]))
    ev_bytes = canonical_json([e for _, e in ordered])
    if w.txn.get(skey, db=w.sdb) is None:
        return "new", ev_bytes
    old_ev = w.txn.get(skey, db=w.edb)
    return ("changed" if old_ev != ev_bytes else "unchanged"), ev_bytes


def _apply_group(w: _Writer, sid: int, k: str, group: list, round_ts: int,
                 round_day: int, first_line: int | None,
                 kind: str, ev_bytes: bytes) -> None:
    """一组的落库(apply_round 与 rebuild 共用;任务书 §7 的三行表)。

    last_listed_ts 恒写本轮/本组时间——所有者 2026-12-11 11:07 裁:它决定
    「超过 5 年」,漏更 = 还列着的哈希会被误判过期(用例 3/4 守,M15 应红)。

    带 plan 的轮(S3,#2359)untouched / gone 组在 filter 里就已分流,不经
    这里——消失键与 untouched 的锚时间由轮末 `plan.rewrite_gone` 冻回
    上一轮 round_at(R1 重开 2027-01-03);不带 plan(空基线 / 全量路径)
    照旧每组恒写。"""
    skey = hash_key(k, sid)
    if kind == "new":
        fs, ls = first_last_days(group)
        sv = StatsValue(fs, ls, round_ts, 1, len(group), round_day, first_line)
    elif kind == "changed":
        old = decode_stats(w.txn.get(skey, db=w.sdb))
        fs, ls = first_last_days(group)
        sv = StatsValue(
            merge_min_day(old.first_seen_day, fs),
            merge_max_day(old.last_seen_day, ls),
            round_ts, min(old.rounds + 1, ROUNDS_CAP),
            len(group), round_day, first_line)
    else:
        old = decode_stats(w.txn.get(skey, db=w.sdb))
        # 内容没变:只推 last_listed 与轮数;首见、末见、原始位置不动(§7 表)
        sv = StatsValue(old.first_seen_day, old.last_seen_day, round_ts,
                        min(old.rounds + 1, ROUNDS_CAP), len(group),
                        old.raw_day, old.raw_line)
    w.put("s", skey, encode_stats(sv))
    if kind != "unchanged":
        w.put("e", skey, ev_bytes)


def _is_raw_name(name: str) -> bool:
    """文件名是 YYYY-MM-DD.jsonl.gz 形制(修批 2:杂文件不算,否则会把
    同目录里的别的文件当「前一天的原始文件」拿去截尾/数行)。"""
    if len(name) != 19 or not name.endswith(".jsonl.gz"):
        return False
    try:
        date.fromisoformat(name[:10])
    except ValueError:
        return False
    return True


def _reconcile_count_sidecar(base: Path) -> None:
    """#1930:.count 旁证自愈(只在持锁入口调用,只读路径绝不写)。

    apply_round 的「提交 → meta → .count」三步非原子:进程在窗口内被杀
    (2026-12-23 codelake_hashes 52 分钟大轮),.count 停在旧值,月轮
    rehearsal 的 DQ-2 对账从此红。stats 子库是唯一真源,.count 本就是
    按实数回写的派生旁证(DQ-2),这里发现可读 .count ≠ stats 实数时
    按实数重写并打一行 WARNING(带 prev/actual),同式不新增口径。
    旁证缺席 / 不可解析不动(另一类故障,verify / 重建兜底)。"""
    epoch = _lmdb.read_ptr(base)
    if epoch is None:
        return
    cp = _lmdb.count_path(base)
    try:
        prev = int(cp.read_text().strip())
    except (OSError, ValueError):
        return
    try:
        env, sdb, _edb = open_env_read(_lmdb.env_dir(base, epoch))
    except (lmdb.Error, OSError):
        # 崩溃窗(apply_round「目录 mkdir → 新纪元指针先落 → 库文件落」非
        # 原子):目录在、库文件或 stats 子库还没落,open_env_read 打不开——
        # 本轮马上会写入,不在这里猜,原样退出。
        return
    try:
        with env.begin() as txn:                # lmdb 2.3.0:per-db 统计走 txn.stat
            actual = txn.stat(sdb)["entries"]
    finally:
        env.close()
    if actual == prev:
        return
    _lmdb._write_staged(cp, str(actual))
    _log.warning("hash-retention: .count sidecar stale (prev=%d, actual=%d "
                 "stats entries) at %s — reconciled to actual",
                 prev, actual, cp)


def _latest_prior_raw(root: Path, source: str, day) -> Path | None:
    """日期小于当天的最新一个原始文件(只认 YYYY-MM-DD.jsonl.gz 形制的
    文件名,修批 2;ISO 字典序即时间序)。跨日的没写完的那一段用(崩溃矩阵①'',修批
    P2-5);没有则 None。"""
    sdir = raw_dir(root) / source
    if not sdir.is_dir():
        return None
    today = f"{day.isoformat()}.jsonl.gz"
    priors = sorted(p for p in sdir.iterdir()
                    if p.is_file() and _is_raw_name(p.name) and p.name < today)
    return priors[-1] if priors else None


def _progress_checkpoint(root, source, round_s, report, prev, *,
                         interval_s=None):
    """#2163:归档循环的进度旁证——进度文件 30 秒至多一次原子写(间隔
    常量与 _lmdb.heartbeat_stage 同源;interval_s 只给测试的缝)。写失败
    只记 debug,不影响归档;返回本次采样作为下一次写的 prev(读方按
    最近两次采样现算速率,见 _layout.progress_suffix)。"""
    global _LAST_PROGRESS_WRITE
    now = time.monotonic()
    limit = _lmdb._STAGE_HEARTBEAT_INTERVAL_S \
        if interval_s is None else interval_s
    # review-2168 P1-1:每轮第一次(prev 还没采样)一定写;之后才节流。
    # 旧判断「now - 0.0 < limit」依赖 time.monotonic() 的绝对值,CI 新
    # 机器开机不足一个间隔时整轮一次都不写(测试红、生产行为随开机时长漂)。
    if prev is not None and now - _LAST_PROGRESS_WRITE < limit:
        return prev
    _LAST_PROGRESS_WRITE = now
    updated = fmt_round(datetime.now(timezone.utc))
    try:
        write_progress(root, {
            "source": source, "round_at": round_s,
            "archived_rows": report.rows,
            "skipped_rows": report.already_applied,
            "updated": updated,
            "prev": prev,
        })
    except Exception as exc:         # noqa: BLE001 — 旁证坏不拦归档
        _log.debug("hash-retention progress write failed: %s", exc)
    # review-2168 r3 Finding 1:返回值与落盘记录同形(prev 由本返回值充当),
    # 缺 skipped_rows 会让读方把整轮累计跳过数每个间隔多算一遍(速率编数)。
    return {"archived_rows": report.rows, "skipped_rows": report.already_applied,
            "updated": updated}


def _mark_dead_sentinel_if_unlocked(root, source: str, round_s: int) -> bool:
    """review-2173 R3-P2-1:不持锁分支的死哨兵补写抽出来单测。锁空且登记
    是本轮的 → 改成死哨兵(pid=0)并回写,返回 True;登记是别轮的或锁被
    别人持有 → 原样不动,返回 False(OCR-2173-1:wait_s=0 拿回锁也可能是
    持锁方正处在让渡窗口,只碰本轮的登记)。"""
    try:
        with exclusive(root, wait_s=0,
                       owner=f"yield-fail-sentinel={source}"):
            meta2 = read_meta(root)
            # review-2173 R2-P3-2:登记已被 pop 时直接过,不落误导的 ERROR。
            rec2 = meta2.get("in_progress", {}).get(source)
            # OCR-2173-1(与 review-2173 R2-P3-1 同口径):wait_s=0 能拿回
            # 锁,也可能是持锁方正处在让渡窗口(登记 yielding、属主活着)
            # ——只碰本轮的登记,别轮活登记与它的进度文件不许动。
            if not (isinstance(rec2, dict) and rec2.get("round_at") == round_s):
                return False
            rec2["pid"] = 0
            rec2["pid_created"] = 0.0
            write_meta(root, meta2)
            # review-2173 R2-P2-2:进度文件只在持锁时碰(与 #2168 同口径);
            # 这里真持着锁,补清自己这轮留下的文件。
            try:
                clear_progress(root)
            except OSError:
                pass
            return True
    except Exception:        # noqa: BLE001 — 不持锁,尽力而为
        _log.error(
            "hash-retention yield re-acquire failed for %s: "
            "could not re-take lock to mark dead sentinel; "
            "in_progress registration left as-is; it "
            "self-heals via its yield_until deadline", source)
        return False


class RetentionStore:
    """写面:每轮更新(拿锁 → 截掉文件末尾没写完的那一段 → 追加原始 → 更新索引 → 记账 → 压缩)。

    实例不是线程安全的(备注 4,修批 3):一次只许一个线程调;写面抛
    RetentionError(RetentionBusy / RetentionUnavailable 都是它的子类,
    接住基类等于全接)。"""

    def __init__(self, root: Path | str | None = None, *,
                 wait_s: float = LOCK_WAIT_S,
                 map_size_start: int = MAP_SIZE_START,
                 compaction_factor: float = COMPACTION_FACTOR,
                 compact_read_factor: float = COMPACT_READ_FACTOR,
                 compaction_min_bytes: int = 64 * 1024 * 1024,
                 batch_rows: int = BATCH_ROWS):
        self._root = Path(root) if root is not None else None
        self.wait_s = wait_s
        self.map_size_start = map_size_start
        # #2347(#2164 R1(c)):比例判据缺省 2.0 → 1.5。生产散布局实测读盘
        # 比值 1.261(design-2164 §3.1),2.0 下比例半边够不着;1.5 管的是
        # §3.3 的压实后回涨(设计稿标「推测,未生产验证」)。读盘判据阈值
        # 系数与之同值(公式 read_bytes > k × (文件字节 + 在用字节))。
        self.compaction_factor = compaction_factor
        self.compact_read_factor = compact_read_factor
        self.compaction_min_bytes = compaction_min_bytes
        self.batch_rows = batch_rows

    @property
    def root(self) -> Path:
        return self._root if self._root is not None else default_root()

    def apply_round(self, source: str, round_at: datetime, rows,
                    *, epoch: int | None = None,
                    epoch_probe: Callable[[], int | None] | None = None,
                    progress_interval_s: float | None = None,
                    plan: _delta.Plan | None = None) -> RoundReport:
        """一轮:一个源刚提交的哈希行进哈希留存。rows 每项是 {"k": 标准写法, "e": 证据行}。

        rows 是迭代器,不先变成列表;round_at 不带时区当 UTC。异常一路抛出去
        (H2 接住记 _lag.json);锁放在 finally 释放,原始文件半途已写的行也会
        落盘(用例 20)。

        epoch(#1043 H2,#1042 修批裁定):该源证据索引当前已提交的纪元号,
        由调用方从 <源>.strkeys.lmdb.ptr 读取传入(原样存进 index.lmdb.meta
        的 sources[source]["epoch"])。语义是「源证据索引的纪元」,不是留档
        索引自身的纪元——H2 拿它做同纪元去重(同一纪元重复归档跳过)与
        跨纪元告警(隔了多个纪元才补上归档打 WARNING)。None = 调用方没给
        (老调用方),meta 里照旧存 None。

        epoch_probe(#2170):键库纪元探针,让渡拿回后重探一次——让渡窗口
        里调用方可能又提交了新纪元(补播轮的真实动因),旧轮拿回后不许
        覆盖新轮的记录,收工不写「已归档」(yield_stopped=True)。None =
        不探(老调用方,让渡照做,只少这一道守卫)。

        progress_interval_s(#2163,只给测试):进度文件写节流间隔秒数;
        None = 模块常量(与 _lmdb.heartbeat_stage 同一 30 秒常量)。

        plan(#2359,S3):调用方自己建好并 bind 过的差异计划(`_delta.Plan`
        经 `open()` 建,生产由 _hook 持有)。给了它,rows 应是
        `plan.filter(...)` 的输出——主循环照旧逐组落库(untouched 组已被
        filter 扣下,自然不经 `_apply_group`);轮末多做三步:消失键回写
        (`plan.rewrite_gone`,与主循环同一写事务)→ 清单落位
        (`plan.publish`,在 `write_meta` 之前)→ meta 同一次写
        `list` / `last_delta` / `stats_count`,再删 ≤ N−2 旧版。轮末崩溃
        (回写 / 落位 / meta)按设计稿 §3.2 崩溃表:索引事务与原始文件已
        落在无害一侧,未发布的临时清单留给下一轮 `Plan.open` 的
        `clear_orphan_tmp` 清——所以这里不收摊 plan(主循环异常路由
        filter 生成器自己的 `except BaseException → close()` 覆盖)。
        不带 plan 的轮与今天逐字节一致(全量路径 = 空基线的同一条
        流水线,设计稿 §4.1 甲案)。"""
        t0 = time.monotonic()
        # #2170 评审 P2-1:兜底判据的基准不是开轮时刻 t0,而是「上一次让渡
        # 的时刻」——拿回后刷新。不然满 1800 秒后每个批提交点都白让一次
        # (关/开环境 + 两次 meta 写),没人等也做。初始 = t0。
        # review-2173 R2-P2-1(即 OCR-2173-2):naive round_at 按 UTC
        # 解释(docstring 承诺);直接 astimezone 会按本机时区解释,非 UTC
        # 主机上日期整体漂移。
        if round_at.tzinfo is None:
            round_at = round_at.replace(tzinfo=timezone.utc)
        last_yield = t0
        round_at = round_at.astimezone(timezone.utc)
        day = round_at.date()
        round_ts = ts_number(round_at)
        round_s = fmt_round(round_at)
        report = RoundReport(source=source, round_at=round_at)
        root = self.root
        # P2-2(评审 1898):登记带上调用方可识别身份——源名,运维读锁文件 /
        # 超时文本能直接认出是哪个源在归档
        with exclusive(root, wait_s=self.wait_s, owner=f"source={source}") as lock:
            base = index_base(root)
            _lmdb.cleanup_stale(base)
            # #1930:先平上一轮崩溃窗留下的旧旁证,再开本轮——写面持锁入口
            # 的唯一自愈点;只读路径(status/verify/查询)不调它,不写盘。
            _reconcile_count_sidecar(base)
            # review-2168 r3 Finding 3:拿到排他锁时盘上若有进度文件必是上一
            # 手留下的(硬杀时 clear_progress 跑不到)，在这里清一并覆盖同纪元
            # 早退那一轮；review-2168 P2-2:不清则新一轮第一次心跳之前状态行
            # 会拿旧文件拼进度段。
            try:
                clear_progress(root)
            except OSError:
                pass
            raw_file = raw_path(root, source, day)
            # 一遍流式扫描(修批 P2-4):找没写完的那一段 + 数行不 json.loads、不攒行
            scan = scan_raw(raw_file)
            report.truncated_tail_bytes = truncate_partial_tail(raw_file, scan)
            raw_lines_before = scan.lines       # 截掉没写完的那一段后的完整行数(writer 起始行号)
            prev_raw = _latest_prior_raw(root, source, day)
            if prev_raw is not None:
                # 跨日的没写完的那一段(崩溃矩阵①'',修批 P2-5):只查当天会把它永远留着,
                # verify 长期假红;P1-1 成立后没写完的那一段只含没提交的行,截掉不丢证据
                report.truncated_tail_bytes += truncate_partial_tail(prev_raw)
            meta = read_meta(root)             # 版本不认 → RetentionUnavailable,不猜着写
            # #1989 持锁复核(取代 _hook 锁外同纪元门,修批 P2-4 那笔账
            # 在这里还):同 (源, 纪元) 后到者什么都不写直接返回,不再多算
            # 一轮。epoch=None(老调用方)保持旧语义不复核。
            prev_rec = meta["sources"].get(source)
            if isinstance(prev_rec, dict):
                prev_epoch_in_lock = prev_rec.get("epoch")
                if epoch is not None \
                        and isinstance(prev_epoch_in_lock, int) \
                        and not isinstance(prev_epoch_in_lock, bool) \
                        and prev_epoch_in_lock == epoch:
                    report.skipped_same_epoch = True
                    report.elapsed_s = time.monotonic() - t0
                    return report
            # #1989 进行中登记:拿到锁、read_meta 之后、第一批之前先写
            # in_progress 并立即落盘。轮被杀(进程死)登记留下,下一轮同
            # 纪元按它续做;轮正常结束与 meta["sources"] 同一次原子写清除。
            journal = meta.get("in_progress")
            applied_ts: set[int] = set()
            applied_rounds: list[str] = []
            if isinstance(journal, dict):
                rec = journal.get(source)
                if isinstance(rec, dict) and rec.get("epoch") == epoch:
                    # review-1995 P1-1:同纪元中断两次时,只记「上一轮」时间
                    # 会把第一轮已计的组再算一轮(违反宁少算)——登记带本轮
                    # 之前已计过的时间列表,跳过判据改为成员判断。
                    applied_rounds = [t for t in (rec.get("applied_rounds")
                                                  or []) if isinstance(t, str)]
                    if isinstance(rec.get("round_at"), str):
                        applied_rounds = applied_rounds + [rec["round_at"]]
                    for t in applied_rounds:
                        try:
                            applied_ts.add(ts_number(parse_ts(t)))
                        except Exception:    # noqa: BLE001 — 坏登记不拦整轮
                            pass
            meta.setdefault("in_progress", {})[source] = {
                "epoch": epoch, "round_at": round_s,
                "applied_rounds": applied_rounds,
                "pid": os.getpid(),
                "pid_created": psutil.Process().create_time(),
            }
            write_meta(root, meta)
            sources = read_sources(root)
            sid, allocated = source_id_for(sources, source)
            if allocated:
                write_sources(root, sources)
            epoch_no = _lmdb.read_ptr(base)
            if epoch_no is None:
                epoch_no = _lmdb.next_epoch(base)
                _lmdb.env_dir(base, epoch_no).mkdir(parents=True)
                # 新纪元指针先落:崩了 = 半更新的索引,与原地写的崩溃同形,
                # verify/rebuild 兜底;不为它再发明一套暂存态。
                ptr = _lmdb.ptr_path(base)
                _lmdb._write_staged(ptr, str(epoch_no))
            epoch_dir = _lmdb.env_dir(base, epoch_no)
            raw_start = raw_file.stat().st_size if raw_file.exists() else 0
            writer: RawWriter | None = None
            writer_closed = False
            # P1-4(修批):撞过 MapFull 翻倍记进 meta 之后,下一轮要认账——
            # 拿起始大小硬开一个已经更大的库,不是打不开就是每轮白撞一次 MapFull
            read_bytes_start = read_bytes_probe()   # #2347:落库段读盘起点
            w = _Writer(root, epoch_dir,
                        max(self.map_size_start, int(meta.get("map_size") or 0)),
                        meta, batch_rows=self.batch_rows)
            if plan is not None:
                # S3(#2359):守卫探针接进本轮写事务(未提交也能读到自己
                # 轮的行)。lambda 捕获 w;让渡分支重开新 _Writer 后 w 指
                # 新环境——rows 惰性,首拉行时才取值,取到的是当时的 writer。
                plan.bind(read_stats=lambda skey: w.txn.get(skey, db=w.sdb),
                          read_evidence=lambda skey: w.txn.get(skey, db=w.edb))
            grouper = _Grouper(rows)
            # #2163:进度旁证——每轮第一次(prev 未采样)必写，之后才
            # 节流(review-2168 r3 Finding 2)；prev = 上一次采样，读方按
            # 最近两次现算速率。
            progress_prev: dict | None = None
            try:
                for gk, group in grouper.groups():
                    # #2344(review-2349 P2-2):停止旗标只在安全点检查,安全点
                    # = 每组循环体最前——从这里抛 SystemExit,既有 BaseException
                    # 清理路径接手(登记死哨兵、writer.close() 把已写行落成完
                    # 整 gzip 成员,用例 20 语义),SIGTERM / SIGINT 打不进
                    # GzipFile 写入临界区。摆在循环体头而非尾:跳过分支(continue)也过安全点,
                    # stop 后不再多算一组。宽限期后被 SIGKILL 留下的截断尾巴交
                    # truncate_partial_tail(_raw.py)处理。
                    if stop_requested():
                        raise SystemExit(1)
                    old0 = w.txn.get(hash_key(gk, sid), db=w.sdb)
                    if applied_ts and old0 is not None \
                            and decode_stats(old0).last_listed_ts in applied_ts:
                        # #1989 续做(review-1995 P1-1 改成员判断):本轮
                        # 之前任何已计轮的组都跳过——不加轮、不写原始行
                        # (设计稿 §3.1(4));跳过分支也计心跳(大源续做
                        # 前几百万组不能静默)。
                        report.already_applied += len(group)
                        # review-2168 P2-2:先写进度再发心跳——心跳出口读
                        # 进度文件,顺序反了第一次心跳读到的是上个源 / 上
                        # 轮崩过留下的旧记录。
                        progress_prev = _progress_checkpoint(
                            root, source, round_s, report, progress_prev,
                            interval_s=progress_interval_s)
                        _lmdb.heartbeat_stage(
                            "archive", report.rows + report.already_applied)
                        continue
                    kind, ev_bytes = _decide(w, sid, gk, group)
                    first_line = None
                    if kind != "unchanged":
                        if writer is None:
                            writer = RawWriter(raw_file, raw_lines_before)
                        first_line = writer.line_no   # 本组第一行的文件内行号(从 0 数)
                        for k_, e_ in group:
                            writer.write(k_, e_, round_s)
                    _apply_group(w, sid, gk, group, round_ts, day_number(day),
                                 first_line, kind, ev_bytes)
                    report.rows += len(group)
                    progress_prev = _progress_checkpoint(
                        root, source, round_s, report, progress_prev,
                        interval_s=progress_interval_s)
                    # #1987:归档段心跳(生产 codelake_hashes 372 万键归档
                    # 实测 >60min 零输出被静默线杀 ×3;节流在
                    # heartbeat_stage 内部,父进程车道无 sink 时 no-op)。
                    # review-2168 P2-2:先写进度再发心跳,出口读到的是本源
                    # 刚写的记录。
                    _lmdb.heartbeat_stage("archive", report.rows)
                    if kind == "new":
                        report.new += 1
                    elif kind == "changed":
                        report.changed += 1
                    else:
                        report.unchanged += 1
                    w.pending += len(group)
                    if w.pending >= self.batch_rows:
                        if writer is not None:
                            writer.flush()        # 原始文件先落(§7 步 4)
                        w.commit()                # 索引后提交(M20 反过来应红)
                        # ── #2170 批间让渡(设计 §4 四步):这一批已照今天
                        # 的顺序落盘(上面两行);有人等(或独占满
                        # YIELD_IDLE_MAX_S 兜底)就——②先关写环境再放锁
                        # (别人拿锁后可能压实,压实切新纪元目录并删旧目录,
                        # 抱着旧目录句柄会指向被删文件);③放锁,先不带等待
                        # 试拿回,被抢走按 exclusive 的规则等(最多 wait_s);
                        # ④拿回后重读元数据、按当前指针重开环境。键库纪元
                        # 推进 / 登记没了 / 别的轮已归档本源 → 收工不写
                        # 「已归档」(yield_stopped),已提交的批靠同纪元复核
                        # 与跳过集接上。开关 IP_RADAR_RETENTION_YIELD=0 关回
                        # 全程独占,行为与不让渡逐字节相同。
                        if yield_enabled() and (lock.waiter_waiting()
                                                or time.monotonic() - last_yield >= YIELD_IDLE_MAX_S):
                            w.close()
                            j = meta.get("in_progress")
                            if isinstance(j, dict) and isinstance(j.get(source), dict):
                                j[source]["yielding"] = True
                                # #2170 评审 R2-P1:让渡登记带截止时刻(拿回
                                # 等待上界 + 余量)——不持锁时拿回失败、死哨
                                # 兵补写也失败的登记靠它自愈(读方
                                # round_owner_alive 过期判死)。
                                j[source]["yield_until"] = time.time() \
                                    + self.wait_s + 60.0
                                write_meta(root, meta)
                            with lock.yield_lock():
                                meta = read_meta(root)
                                j = meta.get("in_progress")
                                rec = j.get(source) if isinstance(j, dict) else None
                                probe_ok = epoch_probe is None or epoch_probe() == epoch
                                journal_ok = (isinstance(rec, dict)
                                              and rec.get("round_at") == round_s)
                                # #2170 评审 P1-1:别轮已归档要按「当前键库纪元」
                                # 比,不能只看有没有归档记录——增量归档(上一
                                # 次归档的是旧纪元)时记录一直在,只判 isinstance
                                # 会让第一次让渡必收工。epoch=None(老调用方)
                                # 不比,保守继续(同纪元复核在轮入口兜)。
                                src_rec = meta["sources"].get(source)
                                done_elsewhere = (isinstance(src_rec, dict)
                                                  and epoch is not None
                                                  and src_rec.get("epoch") == epoch)
                                if not probe_ok or not journal_ok or done_elsewhere:
                                    # 守卫拦住:本轮收工,不写「已归档」。登记
                                    # 改死哨兵 + 跳过集接上,续做轮照用。
                                    # review-2173 R2-P3-1:登记是别轮的
                                    # (not journal_ok)时不碰——可能是同源新
                                    # 一轮的活登记,改它的 pid / 跳过集是越权。
                                    if journal_ok and isinstance(rec, dict):
                                        rec["yielding"] = False
                                        rec["pid"] = 0
                                        rec["pid_created"] = 0.0
                                        rec["applied_rounds"] = applied_rounds + [round_s]
                                        write_meta(root, meta)
                                    if writer is not None and not writer_closed:
                                        writer.close()
                                        writer_closed = True
                                        report.raw_lines = writer.lines
                                        report.raw_bytes = raw_file.stat().st_size - raw_start
                                    report.skipped = grouper.skipped
                                    report.yield_stopped = True
                                    report.elapsed_s = time.monotonic() - t0
                                    return report
                                if isinstance(rec, dict):
                                    rec["yielding"] = False
                                    rec.pop("yield_until", None)
                                write_meta(root, meta)
                                # ④按当前指针重开环境(可能被压实切到新纪元目录)
                                epoch_no = _lmdb.read_ptr(base)
                                if epoch_no is None:
                                    raise RetentionError(
                                        "retention index has no epoch pointer "
                                        "after yield; refusing to recreate mid-round")
                                epoch_dir = _lmdb.env_dir(base, epoch_no)
                                w = _Writer(root, epoch_dir,
                                            max(self.map_size_start,
                                                int(meta.get("map_size") or 0)),
                                            meta, batch_rows=self.batch_rows)
                            # #2170 评审 P2-1:拿回成功,兜底时钟重置——下一个
                            # 1800 秒从现在起算。收工分支在 with 内 return,
                            # 走不到这里。
                            last_yield = time.monotonic()
                if writer is not None:
                    writer.close()                # flush + gzip 结尾 + fsync(§7 步 5)
                    writer_closed = True
                if plan is not None:
                    # S3(#2359)轮末三步之一(设计稿 §4.2 第 4 步):消失键
                    # 回写,与主循环同一个写事务——崩了这里索引事务一起回滚、
                    # 原始文件已写行照旧落盘(§3.2 崩溃表第四行)。锚时间冻
                    # 在上一轮 round_at、rounds 不动(R1 重开 2027-01-03)。
                    report.gone = plan.rewrite_gone(
                        read_stats=lambda skey: w.txn.get(skey, db=w.sdb),
                        put_stats=lambda skey, val: w.put("s", skey, val))[0]
                w.commit()
                n_stats = w.entries(w.sdb)
                report.apply_read_bytes = max(   # #2347:落库段读盘差值
                    0, read_bytes_probe() - read_bytes_start)
            except BaseException:
                # 崩在半路(用例 20):已写的原始行落盘保留(那一轮索引事务回滚),
                # 异常一路抛,锁与环境在 finally 收尾。review-1995 P1-2:进程内
                # 报错(非被杀)时登记的 pid 还活着,该源永不再补播、且 2 小时
                # 后误报「进行过久」——尽力把属主改成死哨兵(epoch / round_at
                # 保留,续做照用);改写失败不影响原异常上抛。
                if writer is not None and not writer_closed:
                    try:
                        writer.close()
                    except OSError:
                        pass
                try:
                    j = meta.get("in_progress")
                    if isinstance(j, dict) and isinstance(j.get(source), dict):
                        j[source]["pid"] = 0
                        j[source]["pid_created"] = 0.0
                        # #2170 评审 P1-2:只有还持着锁才许回写元数据。
                        # 让渡拿回失败(RetentionBusy,lock.held=False)时
                        # 锁在插队方手里:这里拿的是让渡前的旧 meta,无锁
                        # 写回会抹掉插队方正在写的登记与已完成记录。想做
                        # 死哨兵就持锁再试一次(wait_s=0,不排队),试不到
                        # 只打 ERROR——异常照旧上抛;不持锁时登记属主是
                        # 活的(pid = 本进程),靠让渡登记的 yield_until
                        # 截止时刻自愈(round_owner_alive 过期判死,
                        # review-2173 R2-P1)。
                        if lock.held:
                            write_meta(root, meta)
                        else:
                            _mark_dead_sentinel_if_unlocked(root, source,
                                                            round_s)
                except Exception:            # noqa: BLE001 — 死哨兵尽力而为
                    pass
                # #2163:异常退出也清进度文件(清不掉不拦原异常上抛)。
                # review-2173 R2-P2-2:只在持锁时清——不持锁时锁在插队方
                # 手里,它已写自己的进度文件,这里删的是它的;不持锁分支
                # 在上面真拿到锁时已补清。
                if lock.held:
                    try:
                        clear_progress(root)
                    except OSError:
                        pass
                raise
            finally:
                w.close()
            # #2163:轮正常结束清进度文件(清不掉不影响归档)。
            try:
                clear_progress(root)
            except OSError:
                pass
            if writer is not None:
                report.raw_lines = writer.lines
                report.raw_bytes = raw_file.stat().st_size - raw_start
            report.skipped = grouper.skipped
            # #2347 R5(a):键库纪元比上次记录跳着推进(差 > 1)→ 记
            # skipped_epochs = 差值(与 _hook 跨纪元 WARNING 同一口径);
            # 健康轮(差 1 / 首轮)不记键,meta 形状与旧库存逐字一致。
            prev_rec = meta["sources"].get(source, {})
            prev_ep = prev_rec.get("epoch")
            rec = {"epoch": epoch, "round_at": round_s}
            # review-2350 P3:bool 是 int 子类,与 _hook 跨纪元 WARNING 同款
            # 判据(排 bool)对齐。
            if isinstance(epoch, int) and not isinstance(epoch, bool) \
                    and isinstance(prev_ep, int) \
                    and not isinstance(prev_ep, bool) \
                    and epoch - prev_ep > 1:
                rec["skipped_epochs"] = epoch - prev_ep
            meta["sources"][source] = rec
            # S3(#2359)轮末三步之二(设计稿 §4.2 第 4 步):清单落位在
            # meta 之前;list / last_delta / stats_count 永远同一次
            # write_meta(S6 建 list 后的第二道守卫要有 stats_count 可比)。
            # fell_back / 没拉过 filter 的轮 publish 返回 None → 不记这三样,
            # 下一轮 Plan.open 按现存目录 / 空基线自愈。
            seq = plan.publish() if plan is not None else None
            if seq is not None:
                rec["list"] = seq
                rec["last_delta"] = {"baseline": plan.baseline,
                                     "untouched": plan.untouched,
                                     "gone": report.gone}
                meta["stats_count"] = n_stats
            # review-2350 P3:rows= 易读成「本轮写入行数」,实际是统计表
            # 总条数,改名 stats_rows=。
            _log.info("hash-retention %s: round committed stats_rows=%d "
                      "apply_read_bytes=%d%s",
                      source, n_stats, report.apply_read_bytes,
                      f" skipped_epochs={rec['skipped_epochs']}"
                      if "skipped_epochs" in rec else "")
            # #1989:轮结束与写 meta 同一次原子写清登记;异常路径登记保留,
            # 属主改死哨兵(见下方 except BaseException 块),下一轮同纪元接着做。
            meta.get("in_progress", {}).pop(source, None)
            write_meta(root, meta)
            if plan is not None and seq is not None:
                # S3(#2359)轮末三步之三:删 ≤ N−2 的旧版,保当版与上一版
                # (所有者 R6)。崩在 meta 之后、删之前 = 多一版旧目录,
                # 下一轮轮末顺手删(§3.2 崩溃表第三行)。
                _list.prune(root, source, keep_latest=seq)
            # .count 每轮重写:本轮原地写,条数会变(H1 任务书 §4 我定的第 6 条)
            cp = _lmdb.count_path(base)
            _lmdb._write_staged(cp, str(n_stats))
            # 要索引压实就顺手做(§6):环境已关才能对同路径开新环境。
            # P2-5(修批 3):这一步在轮已提交(meta、.count 都落盘)之后,
            # 失败说明数据没问题、只是索引文件没压实——打 ERROR、报告记
            # compaction_failed,不连累整轮(H2 接到也按已提交算,_lag.json
            # 语义不变)
            try:
                renv, rstats, rev = open_env_read(epoch_dir)
                try:
                    # #2347(#2164 R1(c)):双条件 —— 比例半边(页数散)or
                    # 读盘半边(本轮读盘 > k ×(文件 + 在用)字节,#2341
                    # 独立同结论)。任一成立即压实。
                    want = needs_compaction(renv, rstats, rev,
                                            factor=self.compaction_factor,
                                            min_file_bytes=self.compaction_min_bytes) \
                        or read_bytes_over_factor(
                            renv, rstats, rev,
                            read_bytes=report.apply_read_bytes,
                            factor=self.compact_read_factor)
                finally:
                    renv.close()
                if want:
                    compact(root, map_size=max(meta.get("map_size") or MAP_SIZE_START,
                                               self.map_size_start))
                    report.compacted = True
            except Exception as exc:
                report.compaction_failed = True
                _log.error("hash-retention %s: compaction failed after the "
                           "round was already committed (%s) — data kept, "
                           "index file left un-compacted", source, exc)
        report.elapsed_s = time.monotonic() - t0
        if plan is not None:
            # S3(#2359):带 plan 的正常轮补四字段。fell_back 轮 plan 的
            # untouched / gone 已被回退归零、baseline 仍是决定时那侧
            # (回退不改写);让渡早退 / 同纪元早退从早退 return 直接走,
            # 到不了这里(四字段保持 None,任务书报表表)。
            report.untouched = plan.untouched
            report.list_seq = seq
            report.baseline = plan.baseline
        return report


class RetentionReader:
    """读的一方(H3 用,本票只做不用):一次前缀范围扫描取一个哈希的所有源
    (设计稿 §2.2/§4.2)。目录缺、.ptr 缺、版本不认 → RetentionUnavailable
    (H3 接住:打一行 WARNING,查询照常,只少哈希留存行)。

    非线程安全(备注 4,修批 3:实例内 _env / _epoch / meta 缓存无锁);
    读不到哈希留存抛 RetentionUnavailable、库字节坏抛 RetentionError(P2-3
    修批 3)——查询侧接住 RetentionError 即两类全接;[] 只许表示「这个
    哈希没有任何源的记录」。

    修批 P2-2,跟纪元:索引压实/重建会切 .ptr、删旧纪元目录。照
    backend/ipdb/_strkeys.py:244-275(read_rows)的写法——每次公开方法
    调用先读指针,变了就重开环境,上限 2 次;sources.json 与 meta 两个
    小文件每次调用重读(不缓存),新源首次归档后的行不再被跳掉。"""

    def __init__(self, root: Path | str):
        root = Path(root)
        self._root = root
        self._base = index_base(root)
        self._env = None
        self._stats_db = None
        self._ev_db = None
        self._epoch = None
        self._meta: dict = {}
        self._names: dict = {}
        self._open_epoch()           # 打开即校验可用性(指针缺/版本不认在此抛)

    def _open_epoch(self) -> None:
        epoch = _lmdb.read_ptr(self._base)
        if epoch is None:
            raise RetentionUnavailable(
                f"no hash-retention index pointer under {self._root}")
        self._meta = read_meta(self._root)      # 版本不认在此抛
        epoch_dir = _lmdb.env_dir(self._base, epoch)
        if not epoch_dir.exists():
            raise RetentionUnavailable(f"retention epoch dir missing: {epoch_dir}")
        try:
            env, self._stats_db, self._ev_db = open_env_read(epoch_dir)
        except lmdb.Error as exc:
            raise RetentionUnavailable(f"retention index unreadable: {exc}") from None
        self._env = env
        self._epoch = epoch

    def _close_env(self) -> None:
        if self._env is not None:
            self._env.close()
            self._env = None

    def close(self) -> None:
        self._close_env()

    def _refresh(self) -> None:
        """公开方法调用前对齐当前纪元(P2-2):指针变了重开环境(上限 2 次);
        meta 与 sources.json 每次重读(两个小文件,不缓存)。追不上两次 →
        抛 RetentionUnavailable(P2-3,修批 3):「读不到」必须和「查无此键」
        分开——静默回 [] 会让查询路径少证据还以为没有(哲学 2)。纪元目录
        开不了时旧文案「ptr kept changing」措辞不对(指针可能没变,只是
        目录缺/库坏),一并改准。"""
        last_err: Exception | None = None
        for _ in range(2):
            epoch = _lmdb.read_ptr(self._base)
            if epoch is None:
                raise RetentionUnavailable(
                    f"no hash-retention index pointer under {self._root}")
            if epoch != self._epoch:
                self._close_env()
                try:
                    self._open_epoch()
                except RetentionUnavailable as exc:
                    # 旧纪元目录刚被切走:按新指针再来一次
                    last_err = exc
                    _log.warning("retention reader %s: opening epoch %s "
                                 "failed (%s) — retrying", self._base.name,
                                 epoch, exc)
                    continue
            self._meta = read_meta(self._root)
            self._names = {sid: name
                           for name, sid in read_sources(self._root)["ids"].items()}
            if _lmdb.read_ptr(self._base) == self._epoch:
                return      # 开到的是活纪元(开事务前再核一次指针)
        raise RetentionUnavailable(
            f"hash-retention index under {self._root} not readable after "
            f"retries (epoch={self._epoch}, last error: {last_err})") from last_err

    @classmethod
    def open(cls, root: Path | str) -> "RetentionReader":
        return cls(root)

    def sources(self) -> dict:
        """已归档的源 → {"epoch":…, "round_at":…}(meta 的 sources 块)。"""
        self._refresh()
        return dict(self._meta["sources"])

    def lookup(self, key: str) -> list:
        """标准写法哈希 → [(源名, StatsValue, 证据行列表), …]。不是哈希键 → []
        (查询侧只对哈希键调;防御:不让 ValueError 冒进 H3 的查询路径)。
        读不到哈希留存抛 RetentionUnavailable、库字节坏抛 RetentionError(P2-3,
        修批 3):[] 只表示「这个哈希没有任何源的记录」。MapResizedError
        (写进程翻倍映射后本进程读环境作废,LMDB 文档)在本方法内消化
        一次:关环境重开再查,再失败原样抛(模块注释、类 docstring)。"""
        if not isinstance(key, str):
            return []
        try:
            prefix = hash_prefix(key)
        except ValueError:
            return []
        self._refresh()
        try:
            return self._scan(prefix, key)
        except lmdb.MapResizedError:
            self.close()
            self._open_epoch()
            self._refresh()
            return self._scan(prefix, key)

    def _scan(self, prefix: bytes, key: str) -> list:
        out: list = []
        with self._env.begin() as txn:
            cur = txn.cursor(db=self._ev_db)
            if not cur.set_range(prefix):
                return out
            for k, v in cur:
                if not k.startswith(prefix):
                    break
                sid = int.from_bytes(k[-2:], "big")
                name = self._names.get(sid)
                if name is None:
                    continue    # 编号不在 sources.json(不应发生):跳过,不炸查询
                sv_bytes = txn.get(k, db=self._stats_db)
                if sv_bytes is None:
                    # P2-3(修批 3):证据行在、统计行缺——旧写法
                    # decode_stats(None) 裸冒 TypeError,except struct.error
                    # 接不住(修批 1 P2-2 只修了坏字节那一半)
                    raise RetentionError(
                        f"retention stats entry missing for {key} [{name}]")
                try:
                    sv = decode_stats(sv_bytes)
                except struct.error as exc:
                    # 库字节坏了解不出(修批 P2-2):转 RetentionError 带
                    # __cause__,不让 struct.error 裸冒进 H3 的查询路径
                    raise RetentionError(
                        f"retention stats value corrupt for {key} "
                        f"[{name}]") from exc
                try:
                    ev = json.loads(v)
                except (ValueError, UnicodeDecodeError) as exc:
                    raise RetentionError(
                        f"retention evidence bytes unparsable for {key} "
                        f"[{name}]") from exc
                out.append((name, sv, ev))
        return out

    def __enter__(self) -> "RetentionReader":
        return self

    def __exit__(self, *exc) -> None:
        self.close()


class StatusReport(NamedTuple):
    """status 的结构化读面(#2000):文本行与命令行 --json 是同一次计算的结果。"""
    code: int
    lines: list[str]
    unavailable: str | None     # 不可用原因行(退出码 2 时非空);可用 = None
    ptr_epoch: int | None       # 指针纪元;指针都读不到 = None
    sources: list[dict]         # 逐源一行,键固定 8 个(name/state/keys_epoch/
    #                             archived_epoch/lag_age_s/round_at/round_age_s/owner_alive)
    lag_file: bool              # _lag.json 在
    stats_match: bool | None    # 条数核对;没走到那一步 = None


# 文本行标签按细分状态查表(#2000);对照修前:在途且活 → IN-FLIGHT,
# 未过宽限 → GRACE,过宽限 → BEHIND;只有中断 / 过久 / 纪元异常三种情形
# 的文本变了(修前分别落 GRACE/BEHIND、IN-FLIGHT、无标签)。
_LAG_TAG = {"synced": "", "in_flight": " IN-FLIGHT", "grace": " GRACE",
            # #2170 让渡状态:状态行尾标「让人,等锁」(MANUAL 双语运维段同词)
            "yielding": " 让人,等锁",
            "behind": " BEHIND", "interrupted": " INTERRUPTED",
            "long_running": " TOO-LONG", "anomaly": " ANOMALY"}


def status_report(root: Path | str) -> StatusReport:
    """status 读数面(#2000):一次算出结构化 StatusReport,
    status() 从它出文本。退出码:0 正常;1 任一源落后 / 中断 / 进行过久
    (与 db-status warnings 同一个判据函数 lag_kind,#2000),或条数对不上,
    或 _lag.json 在;2 哈希留存不可用。"""
    root = Path(root)
    base = index_base(root)
    lines: list[str] = []
    rows: list[dict] = []
    now_dt = datetime.now(timezone.utc)
    if not root.exists():
        msg = f"unavailable: no retention dir {root}"
        return StatusReport(code=2, lines=[msg], unavailable=msg,
                            ptr_epoch=None, sources=[], lag_file=False,
                            stats_match=None)
    # P2-6(修批 3):纪元目录清单先算——.ptr 缺失时也要列出（设计稿 §2.5:
    # 「指针坏了但纪元目录还在」正是要看目录的时候），两条早退的返回都带上
    dirs = sorted(p.name for p in base.parent.iterdir()
                  if p.is_dir() and p.name.startswith(base.name + "."))
    dirs_line = "epoch dirs: " + (", ".join(dirs) or "(none)")
    ptr = _lmdb.read_ptr(base)
    if ptr is None:
        msg = f"unavailable: no index pointer {_lmdb.ptr_path(base)}"
        return StatusReport(code=2, lines=[msg, dirs_line], unavailable=msg,
                            ptr_epoch=None, sources=[], lag_file=False,
                            stats_match=None)
    try:
        meta = read_meta(root)
    except RetentionUnavailable as exc:
        msg = f"unavailable: {exc}"
        return StatusReport(code=2, lines=[msg], unavailable=msg,
                            ptr_epoch=None, sources=[], lag_file=False,
                            stats_match=None)
    epoch_dir = _lmdb.env_dir(base, ptr)
    lines.append(f"root: {root}")
    lines.append(f"format: {meta['format']}  rebuilt: {meta['rebuilt']}  "
                 f"map_size: {meta['map_size']}")
    lines.append(f"ptr epoch: {ptr}")
    for name in sorted(meta["sources"]):
        s = meta["sources"][name]
        skip = s.get('skipped_epochs')
        skip_txt = f" 跳过 {skip} 纪元" if isinstance(skip, int) else ""
        lines.append(f"source {name}: epoch={s.get('epoch')} round_at={s.get('round_at')}" + skip_txt)
    lines.append(dirs_line)
    # #1989 R4:每源「键库纪元 / 留档纪元 / 落后小时」;真落后(宽限期外、
    # 无活着的在途登记)退 1。键库定位走注册表 name→filename 权威映射
    # (词干启发式已否决——源名与文件词干生产上不恒等;匹配不到只打
    # unknown,不判落后——不猜)。review-1995 P2-4:活着的在途登记打
    # IN-FLIGHT、.ptr 未过宽限期打 GRACE,都不计退码——codelake 正常归档
    # 要一小时,期间不该常红。
    keys_epochs = {}
    lag_age_by = {}
    # name→键库 的权威映射只有注册表(源名与键库文件词干生产上不恒等,
    # 词干启发式会误配——不猜)。只对齐键库就落在本留档数据目录里的源
    # (kb.parent == root.parent);注册表拿不到 / 键库在别处 → 该源打
    # keys_epoch=unknown,不判落后。
    try:
        from ipdb import _registry as _reg
        from ipdb import _strkeys as _sk
        # P0-1(review-1995):不声明 hash 键型的源不进留档,也不进落后比对
        # (谓词与 archive_source_keys 的 A5 豁免共用,惰性导入避免模块级环)。
        from ipdb._hashretention._hook import _skips_hash_archive
        for name in _reg.known_source_names():
            s = _reg.find_source(name)
            if s is None or not getattr(s, "has_keys", False):
                continue
            if _skips_hash_archive(s):
                continue
            kb = _sk.keys_base(s)
            if kb.parent != root.parent:
                continue
            ep = _lmdb.read_ptr(kb)
            if ep is not None:
                keys_epochs[name] = ep
                # #2000:同一时刻算「距今」——用开头取一次的 now_dt,
                # 与 lag_kind 的 now 同源
                lag_age_by[name] = max(
                    0.0, now_dt.timestamp() - _lmdb.ptr_path(kb).stat().st_mtime)
    except Exception:                # noqa: BLE001 — 注册表不可用只少比,不炸
        pass
    lagged_any = False
    # 名册 = meta 已归档源 ∪ 数据目录里发现的键库(留档没记录但键库在的
    # 源正是要报的落后面;#1989 R4)
    roster = sorted(set(meta["sources"]) | set(keys_epochs))
    in_progress = meta.get("in_progress")
    for name in roster:
        rec = meta["sources"].get(name)
        arch = rec.get("epoch") if isinstance(rec, dict) else None
        keys_ep = keys_epochs.get(name)
        if keys_ep is None:
            lines.append(f"retention lag {name}: 键库纪元=unknown "
                         f"留档纪元={arch}")
            rows.append({"name": name, "state": "unknown", "keys_epoch": None,
                         "archived_epoch": arch, "lag_age_s": None,
                         "round_at": None, "round_age_s": None,
                         "owner_alive": None})
            continue
        age_h = lag_age_by.get(name)
        age_txt = f"{age_h / 3600.0:.1f}" if age_h is not None else "unknown"
        # #2000:每个定位得到键库的源都调 lag_kind(与 db-status warnings、
        # /api/sources 同一个判据函数),不再只在纪元落后时判在途 / 宽限
        journal_rec = in_progress.get(name) \
            if isinstance(in_progress, dict) else None
        owner = round_owner_alive(journal_rec) \
            if journal_rec is not None else None
        kind = lag_kind(keys_epoch=keys_ep, archived_epoch=arch,
                        lag_age_s=age_h, in_progress=journal_rec,
                        owner_alive=owner, now=now_dt)
        tag = _LAG_TAG.get(kind, "")
        if kind in ("in_flight", "long_running"):
            # #2163:状态行的进度段(与 db-status warnings 共用
            # progress_suffix;无进度文件时这段是空串,行保持原样)。
            tag += progress_suffix(root, name)
        if kind in ("behind", "interrupted", "long_running"):
            lagged_any = True            # 三种要报的状态才计退码
        lines.append(f"retention lag {name}: 键库纪元={keys_ep} "
                     f"留档纪元={arch} 落后={age_txt}小时" + tag)
        rows.append({"name": name, "state": kind, "keys_epoch": keys_ep,
                     "archived_epoch": arch, "lag_age_s": age_h,
                     "round_at": journal_rec.get("round_at")
                     if isinstance(journal_rec, dict) else None,
                     "round_age_s": round_age_s(journal_rec, now_dt),
                     "owner_alive": owner})
    try:
        env, sdb, _edb = open_env_read(epoch_dir)
    except lmdb.Error as exc:
        msg = f"unavailable: index unreadable: {exc}"
        lines.append(msg)
        return StatusReport(code=2, lines=lines, unavailable=msg,
                            ptr_epoch=ptr, sources=rows,
                            lag_file=lag_path(root).exists(), stats_match=None)
    try:
        with env.begin() as txn:
            entries = txn.stat(sdb)["entries"]
    finally:
        env.close()
    cp = _lmdb.count_path(base)
    try:
        disk = int(cp.read_text().strip())
    except (OSError, ValueError):
        disk = None
    match = disk is not None and disk == entries
    lines.append(f"stats entries: {entries}  .count: "
                 f"{disk if disk is not None else 'missing'}  match: {match}")
    code = 0 if match else 1
    lp = lag_path(root)
    if lp.exists():
        try:
            lag = json.loads(lp.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            lag = {"unreadable": True}
        lines.append("lag: " + canonical_json(lag).decode("utf-8"))
        code = 1
    # #1989 R4 / #2000:任一源 behind / interrupted / long_running 退 1——
    # 排在条数核对与 _lag.json 之后,不被前面的 code 赋值盖掉。
    if lagged_any:
        code = 1
    return StatusReport(code=code, lines=lines, unavailable=None,
                        ptr_epoch=ptr, sources=rows,
                        lag_file=lp.exists(), stats_match=match)


def status(root: Path | str) -> tuple[int, list[str]]:
    """status 读数面:(退出码, 逐行输出)。0 正常;1 任一源落后 / 中断 /
    进行过久(与 db-status warnings 同一个判据函数,#2000),或条数对不上,
    或 _lag.json 在;2 哈希留存不可用。"""
    rep = status_report(root)
    return rep.code, rep.lines


def status_payload(rep: StatusReport, root) -> dict:
    """命令行 --json 的一行输出(#2000)。schema 从 1 起;ops 侧只认 schema===1。"""
    return {"schema": 1, "rc": rep.code, "unavailable": rep.unavailable,
            "root": str(root), "ptr_epoch": rep.ptr_epoch,
            "sources": rep.sources, "lag_file": rep.lag_file,
            "stats_match": rep.stats_match}


def _raw_dir_names(root: Path) -> list[str]:
    """raw/ 下的源目录名(只认目录:普通文件不算源,#2060 等价用例 v17 抓的差别)。"""
    rd = raw_dir(root)
    return sorted(p.name for p in rd.iterdir() if p.is_dir()) if rd.is_dir() else []


def _raw_files(root: Path, sname: str) -> list[Path] | None:
    """一个源的原始文件清单(名字与 rebuild 同一把尺 _is_raw_name);目录不在返回 None。"""
    sdir = raw_dir(root) / sname
    if not sdir.is_dir():
        return None
    return [f for f in sorted(sdir.iterdir())
            if f.is_file() and _is_raw_name(f.name)]


def _tail_problems(out: list, sname: str, f: Path, st: RawStream, nonhash: int) -> None:
    """原始段每个文件的三类问题行,顺序照旧:坏尾巴 → 坏行数 → k 不是哈希(#2060 等价口径)。"""
    if st.tail is not None:
        kind = "corrupt member" if st.tail_corrupt else "unfinished write"
        out.append(f"{sname}/{f.name}: undecodable tail from byte {st.tail[0]} "
                   f"({st.tail[1]}B, {kind} #{st.tail_member})")
    if st.bad_lines:
        out.append(f"{sname}/{f.name}: {st.bad_lines} unparsable line(s)")
    if nonhash:
        out.append(f"{sname}/{f.name}: {nonhash} row(s) with k not a hash")


def verify(root: Path | str, source: str | None = None,
           *, progress=None) -> tuple[int, list[str]]:
    """verify 只读校验:(退出码, 逐行输出)。0 全过;1 有不一致(含文件末尾没写完的那一段);
    2 不可用(用法错由 argparse 退出 2)(任务书 §8)。

    核的口径与改写前完全一致(#2060):①原始文件每行能解、行数、文件末尾没写完的那一段;
    ②统计表条数 = .count;③索引每条在原始文件里找得到出处(raw_day/raw_line 那几行的
    标准 JSON 与证据表逐字节相同,组内行序不计);④「原始文件里有、索引里没有的
    (哈希 × 源)」计数。输出每一行和退出码都不变。

    #2060 流式改写(2 GB 生产机全量跑不完、还把站点拖慢):内存不再随原始行数涨——
    原始文件经 RawStream 按 gzip 成员逐段读、读完就丢;索引只顺扫一遍,键装进按键长
    分组的定长 _KeyTable、每条留 16 字节 evidence 摘要和一条 13 字节记录(实测每条
    约 87 字节,内存随索引条数走),扫完立刻关索引,第二遍不再碰 LMDB。改前实现把
    全部原始行 dict 和两个全量 set 留在内存:40 万条样本匿名内存峰值 722 MiB(S2
    单文件 20 万行 372 MiB),改后 53 MiB;生产 395 万条的全量跑 76 分钟无出结果、
    RssAnon 1,111 MB + VmSwap 1,429 MB。

    收尾回索引复查一次:跑的过程中归档轮可能追加条目(并发探针实测,不补这一步会把
    快照之后追加的行误报成 not in index)——重新只读打开当前纪元,核对 .count 与
    此刻条数、并把快照里没有的键回查一次;打不开就按快照的数出结论。

    progress:可选回调,每条进度一行字符串(索引段每 50 万条一行与小结、每个原始
    文件一行、每个源一行、结束一行,带耗时与常驻内存)。库代码自己不打印;命令行
    接线把回调打到 stderr(R1:stdout 只有结果行),不传就一声不响。

    运维命令,不进查询链。分源跑(verify --source <源>)只深查这个源的条目与原始
    文件,键表里也只装这个源的键(条数仍全量数,与 .count 的核对保持全库口径)。
    """
    root = Path(root)
    base = index_base(root)
    if not root.exists():
        return 2, [f"unavailable: no retention dir {root}"]
    ptr = _lmdb.read_ptr(base)
    if ptr is None:
        return 2, [f"unavailable: no index pointer {_lmdb.ptr_path(base)}"]
    try:
        read_meta(root)
        sources = read_sources(root)
    except RetentionUnavailable as exc:
        return 2, [f"unavailable: {exc}"]
    names = sources["ids"]
    if source is not None and source not in names:
        # 备注 2(修批 3):不存在的源是用法错,退出 2
        return 2, [f"unavailable: source {source!r} not in sources.json"]
    sid_names = {v: k for k, v in names.items()}
    target_sid = names.get(source) if source is not None else None
    check_names = [source] if source is not None else _raw_dir_names(root)
    t0 = time.monotonic()

    def say(msg: str) -> None:
        if progress is not None:
            progress(f"verify: {msg} ({time.monotonic() - t0:.0f}s, rss {_rss_mib()} MiB)")

    raw_probs: list[str] = []
    index_probs: list = []   # (键, 问题行):收尾按键排序,与旧行出顺序一致
    orphans: set = set()     # 原始行里有、快照索引里没有的「(哈希, 源)」;正常为空
    n_raw_lines = 0
    n_pairs_in_index = 0
    table = _KeyTable()
    recs: dict = {}          # (源编号, 原始日) -> _REC 串:落在这个文件上要核对的条目
    ev_dig: dict = {}        # 键长 -> 每条 _DIGEST 字节的 evidence 内容摘要

    # ---- 第一遍:索引(顺扫一遍,扫完立刻关;第二遍不再碰 LMDB) ----
    try:
        env, sdb, edb = open_env_read(_lmdb.env_dir(base, ptr))
    except lmdb.Error as exc:
        # 现行代码开索引之前已经扫过原始文件,问题行里带着那一段;保持同样输出
        for sname in check_names:
            sid = names.get(sname)
            if sid is None:
                raw_probs.append(f"raw source {sname!r} not in sources.json")
                continue
            files = _raw_files(root, sname)
            if files is None:
                raw_probs.append(f"no raw files for {sname!r}")
                continue
            for f in files:
                st = RawStream(f)
                nonhash = 0
                for row in st.rows():
                    if _hash_value(row.get("k")) is None:
                        nonhash += 1
                _tail_problems(raw_probs, sname, f, st, nonhash)
        return 2, raw_probs + [f"unavailable: index unreadable: {exc}"]

    n_index = 0
    try:
        with env.begin() as txn:
            for key, val in txn.cursor(db=sdb):
                n_index += 1
                if n_index % INDEX_PROGRESS_EVERY == 0:
                    say(f"index {n_index} entries")
                # 分源:键尾 2 字节 = 源编号,不解码就能滤;键表里只装这个源的键,
                # 内存随这个源的条数走,条数仍全量数(与 .count 核对保持全库口径)
                if source is not None and int.from_bytes(key[-2:], "big") != target_sid:
                    continue
                klen, rank = table.add(key)
                digs = ev_dig.get(klen)
                if digs is None:
                    digs = ev_dig[klen] = bytearray()
                digs += bytes(_DIGEST)
                try:
                    k, sid = decode_hash_key(key)
                    sv = decode_stats(val)
                except (ValueError, struct.error):   # 17 字节值坏是 struct.error(P2-9)
                    index_probs.append((key, f"stats key {key.hex()} undecodable"))
                    continue
                ev = txn.get(key, db=edb)
                if ev is None:
                    index_probs.append((key, f"stats {k} [{sid}] has no evidence entry"))
                    continue
                name = sid_names.get(sid)
                if name is None:
                    index_probs.append((key, f"stats {k} has unknown source id {sid}"))
                    continue
                try:
                    ev_list = json.loads(ev)
                except ValueError:
                    index_probs.append((key, f"stats {k} [{name}]: evidence bytes unparsable"))
                    continue
                f = raw_path(root, name, day_from_number(sv.raw_day))
                if not f.exists():
                    index_probs.append((key, f"stats {k} [{name}]: raw file missing {f.name}"))
                    continue
                digs[rank * _DIGEST:(rank + 1) * _DIGEST] = _ev_digest(ev)
                recs.setdefault((sid, sv.raw_day), bytearray()).extend(
                    _REC.pack(rank, klen, sv.raw_line, len(ev_list)))
    finally:
        env.close()          # 扫完立刻关;进度小结也因此在这一步之后才发——
                             # 并发用例在小结到达时开写环境,同进程读写环境不能同时开
    n_tracked = sum(len(v) for v in recs.values()) // _REC.size
    say(f"index: {n_index} entries, {n_tracked} to compare in {len(recs)} files")

    # ---- 第二遍:原始文件(按源、按文件、按 gzip 成员读;读完就丢) ----
    def check_file(rows_iter, sid: int, name: str, fname: str, packed, *,
                   member: bool) -> tuple[int, int]:
        """走一遍文件:核对落在它身上的条目(packed);member=True 时顺带数行、
        记「见过」。返回 (实际核过的条数(进度里的 compared), k 不是哈希的行数)。"""
        nonlocal n_raw_lines, n_pairs_in_index, orphans
        # 按原始行号排好再走:只排下标(整数),不把每条记录拆成元组——
        # 一个大文件几十万条时元组列表本身就要几十 MB
        nrec = len(packed) // _REC.size if packed else 0
        order = sorted(range(nrec),
                       key=lambda i: _REC.unpack_from(packed, i * _REC.size)[2]) \
            if packed else []
        n = len(order)
        p = 0
        compared = 0
        # active 项:[结束行号, 只留最近 cnt 行 evidence 的缓冲, 名次, 键长, 行号, 条数]
        active: list = []

        def mismatch_if(rank: int, klen: int, line: int, cnt: int, sl: list) -> None:
            nonlocal compared
            compared += 1
            ok = len(sl) == cnt
            if ok:
                blob = canonical_json(sorted(sl, key=canonical_json))
                ok = _ev_digest(blob) == bytes(
                    ev_dig[klen][rank * _DIGEST:(rank + 1) * _DIGEST])
            if not ok:
                key = table.key_at(klen, rank)
                k, _sid = decode_hash_key(key)
                index_probs.append(
                    (key, f"stats {k} [{name}]: raw {fname}:{line}..{line + cnt} "
                          "!= evidence content"))

        nonhash = 0
        for i, row in enumerate(rows_iter):
            while p < n and _REC.unpack_from(packed, order[p] * _REC.size)[2] == i:
                rank, klen, line, cnt = _REC.unpack_from(packed, order[p] * _REC.size)
                p += 1
                if cnt == 0:
                    mismatch_if(rank, klen, line, cnt, [])
                else:
                    active.append([line + cnt, deque(maxlen=cnt), rank, klen, line, cnt])
            if member:
                n_raw_lines += 1
                hk = _hash_value(row.get("k"))
                if hk is None:
                    nonhash += 1
                else:
                    skey = hash_key(hk, sid)
                    hit = table.find(skey)
                    if hit is None:
                        # 快照里没有:先攒着,收尾回索引复查(可能是快照之后追加的)
                        orphans.add(skey)
                    elif table.mark_seen(*hit):
                        n_pairs_in_index += 1
            if active:
                e = row.get("e") if isinstance(row, dict) else None
                still = []
                for a in active:
                    a[1].append(e)
                    if a[0] == i + 1:
                        mismatch_if(a[2], a[3], a[4], a[5], list(a[1]))
                    else:
                        still.append(a)
                active = still
        # 文件先结束:起过头的缓冲不够长、没起头的条目切片为空——两种都按现行
        # 口径核(「切出来是几行」;没起头的切出来是空的,不补核会漏 v16 那类行号
        # 指到文件外的坏条目,#2060 证红 M3)
        for a in active:
            mismatch_if(a[2], a[3], a[4], a[5], list(a[1]))
        while p < n:
            rank, klen, line, cnt = _REC.unpack_from(packed, order[p] * _REC.size)
            p += 1
            mismatch_if(rank, klen, line, cnt, [])
        return compared, nonhash

    for sname in check_names:
        sid = names.get(sname)
        if sid is None:
            raw_probs.append(f"raw source {sname!r} not in sources.json")
            continue
        files = _raw_files(root, sname)
        if files is None:
            raw_probs.append(f"no raw files for {sname!r}")
            continue
        s_lines0 = n_raw_lines
        for f in files:
            st = RawStream(f)
            packed = recs.pop((sid, day_number(date.fromisoformat(f.name[:10]))), None)
            before = n_raw_lines
            compared, nonhash = check_file(st.rows(), sid, sname, f.name, packed, member=True)
            _tail_problems(raw_probs, sname, f, st, nonhash)
            say(f"{sname}/{f.name}: {n_raw_lines - before} rows, {compared} compared")
        say(f"source {sname}: {len(files)} files, {n_raw_lines - s_lines0} raw lines")

    # 索引里有条目指着、该源目录清单里却没有的文件(奇形布局,比如源目录的位置上是
    # 个普通文件):按路径再读一遍去比(现行代码在这种情况下就是直接按路径读的)
    for (sid, day) in sorted(recs):
        name = sid_names[sid]
        f = raw_path(root, name, day_from_number(day))
        st = RawStream(f)
        compared, _nonhash = check_file(st.rows() if f.is_file() else (), sid, name,
                                        f.name, recs[(sid, day)], member=False)
        say(f"leftover {name}/{f.name}: {compared} compared")

    # ---- 收尾 ----
    # 索引是第一遍读的快照;跑的过程中归档轮可能追加条目(并发探针实测:不补这一步
    # 会把快照之后追加的行误报成 not in index,#2060 设计报告 §2.8)。重新只读打开
    # 当前纪元:① .count 和「此刻」的条数比(现行代码也是收尾时才读这两样);② 原始
    # 段里没在快照键表里找到的键,回索引各 get 一次,查得到 = 快照之后追加的,算在
    # 索引里、不算缺失。没人并发写时两个数都不变,多付的只是一次只读开库;打不开
    # 就按快照的数出结论。
    n_live = None
    try:
        ptr2 = _lmdb.read_ptr(base)
        if ptr2 is not None:
            env2, sdb2, _edb2 = open_env_read(_lmdb.env_dir(base, ptr2))
            try:
                with env2.begin() as txn2:
                    n_live = txn2.stat(sdb2)["entries"]
                    if orphans:
                        still = {k for k in orphans if txn2.get(k, db=sdb2) is None}
                        n_pairs_in_index += len(orphans) - len(still)
                        orphans = still
            finally:
                env2.close()
    except lmdb.Error:
        n_live = None
    n_total_index = n_index if n_live is None else n_live
    cp = _lmdb.count_path(base)
    try:
        disk = int(cp.read_text().strip())
    except (OSError, ValueError):
        disk = None
    problems = raw_probs + [msg for _, msg in sorted(index_probs, key=lambda t: t[0])]
    if disk != n_total_index:
        problems.append(f"stats entries {n_total_index} != .count {disk}")
    if orphans:
        problems.append(f"{len(orphans)} raw (hash, source) pair(s) not in index")
    summary = (f"checked: {n_index} index entries, {n_raw_lines} raw lines, "
               f"{n_pairs_in_index + len(orphans)} raw pairs, {len(orphans)} missing")
    say(f"done: {summary}")
    if problems:
        return 1, problems + [summary]
    return 0, [summary]


def _count_stats_by_source_env(env, sdb) -> dict[int, int]:
    """统计表按源编号计条数(键尾 2 字节 = 源编号)。"""
    counts: dict[int, int] = {}
    with env.begin() as txn:
        for key, _ in txn.cursor(db=sdb):
            sid = int.from_bytes(key[-2:], "big")
            counts[sid] = counts.get(sid, 0) + 1
    return counts


def _stats_counts_by_source(base: Path) -> dict[int, int]:
    """当前纪元统计表每源条数(重建输出「旧 → 新」用);无指针 → {}。"""
    epoch = _lmdb.read_ptr(base)
    if epoch is None:
        return {}
    env, sdb, _edb = open_env_read(_lmdb.env_dir(base, epoch))
    try:
        return _count_stats_by_source_env(env, sdb)
    finally:
        env.close()


def check_rebuilt(stats_entries: int, raw_pairs: int) -> bool:
    """重建核对:原始文件里出现过的不同(哈希, 源)数 == 统计表条数。

    公开名(不带下划线):用例 12 要 monkeypatch 它让核对回假(M11/M21 应红)。"""
    return stats_entries == raw_pairs


def rebuild_from_raw(root: Path | str, *, dry_run: bool = False,
                     wait_s: float = LOCK_WAIT_S, progress=None) -> list[str]:
    """从原始文件重建索引(任务书 §8;旧索引不参与重建——它可能就是坏的)。

    重建按「源编号、日期、行号」顺序;同一行上的 round 当这一轮的时间,连续的
    同一个(轮, 哈希)归成一组,走 _decide + _apply_group 同一份决策。重建过程里
    每一组都是「新」或「变了」(原始文件只存新哈希与内容变了的哈希),所以
    重建出来的 rounds / last_listed 是下界(设计稿 §1.3);meta.rebuilt 记真。
    核对不过:不切指针、删新纪元目录、抛 RetentionError(命令 error: 退 3,
    P2-2 修批 3)。重建前先对每个原始文件跑一遍 scan_raw(P2-2 修批 3):
    中间真损坏(zlib.error)的文件不重建——read_raw 遇 zlib.error 即停,
    后面成员的行进不了重建,核对的两个数又同源恒过,指针会切到一份静默
    缺条的索引;真损坏 → 抛 RetentionError(消息带文件名、成员序号、字节
    偏移),指针不切、旧纪元不删;dry-run 不抛,列出 corrupt member 行后
    直接返回(命令层回 1)。文件末尾没写完的那一段维持原处理:照常重建
    完整成员、打一行 note。

    #2195 P2:流式读 + 分桶排序回放;所有者经 R1(#2195 原型顺序)放行。
    逐成员流式读(内存不随原始总量涨,改动前整文件解进内存、开发机全量
    匿名峰值 3.93 GB),有效行带 (_d, _n, _g) 三个内部字段进 _spool.sorted_rows
    (按留档键稳定外部排序,键内保持落桶序),第二遍按 _g 成组回放。_g 是
    源流里「连续同 (轮, 哈希)」的全局组号(文件边界强制新组,同改动前逐
    文件分组),所以每组的成员、顺序、轮次与改动前逐组相同,产物逐键逐值
    不变;组与组之间的先后变成留档键序(索引物理页布局变,按 ADR 0031
    整文件字节本就不是判据)。去重对数不再攒集合:哈希换人时计一次。
    progress 回调(可缺省)每源每回放 20 万行、及该源结束时收到一行
    "replay <源名> rows=… pairs=…"(命令行走 stderr)。开始时删别的 pid
    留下的 *.rebuild.* 与 *.spool.* 目录:只清临时目录,不算写盘,dry-run
    同(修批 2 注)。"""
    root = Path(root)
    lines: list[str] = []
    try:
        meta = read_meta(root)
    except RetentionUnavailable as exc:
        # 修批 P2-7④:重建不依赖 meta(统计值从原始行重算)——读不出来就用
        # 缺省值重建,不拒绝;WARNING 留痕
        _log.warning("rebuild %s: meta unreadable (%s) — rebuilding with "
                     "defaults", root, exc)
        meta = {"format": FORMAT_VERSION, "rebuilt": False,
                "map_size": MAP_SIZE_START, "sources": {}}
    sources = read_sources(root)
    raw_root = raw_dir(root)
    if not raw_root.is_dir():
        raise RetentionUnavailable(f"no raw dir {raw_root}")
    t0 = time.monotonic()
    with exclusive(root, wait_s=wait_s, owner="rebuild_from_raw"):
        base = index_base(root)
        _lmdb.cleanup_stale(base)
        # 修批 P2-7①:原始目录不在 sources.json → 拒绝重建。旧行为只打一行
        # skip、核对照过、指针照切、退出 0——索引里从此没有这个源(原始行还在)
        unknown = sorted(p.name for p in raw_root.iterdir()
                         if p.is_dir() and p.name not in sources["ids"])
        if unknown:
            raise RetentionError(
                f"raw dir(s) not in sources.json: {', '.join(unknown)}; "
                "pointer not switched")
        # 修批 P2-7③:别的 pid 留下的重建临时目录也清掉(cleanup_stale 只认数字
        # 后缀,"rebuild.<pid>" 不在册),不让它们混进 status 的 epoch dirs
        stale = sorted(base.parent.glob(base.name + ".rebuild.*"))
        for d in stale:
            shutil.rmtree(d, ignore_errors=True)
        if stale:
            lines.append("cleaned stale rebuild dirs: "
                         + ", ".join(p.name for p in stale))
        # #2195 P2:别的 pid 留下的分桶暂存目录一并清(输出行不提它,stdout 口径不变)
        for d in base.parent.glob(base.name + ".spool.*"):
            shutil.rmtree(d, ignore_errors=True)
        # P2-2(修批 3):重建前先把每个原始文件扫一遍(scan_raw 流式,不攒
        # 行)。中间真损坏的文件拒绝重建(理由见 docstring);dry-run 列出
        # 问题行后直接返回,不抛。
        corrupt: list[str] = []
        for sdir_scan in sorted(raw_root.iterdir()):
            if not sdir_scan.is_dir() or sdir_scan.name not in sources["ids"]:
                continue
            for f_scan in sorted(sdir_scan.iterdir()):
                if not f_scan.is_file() or not _is_raw_name(f_scan.name):
                    continue
                sc = scan_raw(f_scan)
                if sc.tail_corrupt:
                    corrupt.append(f"{sdir_scan.name}/{f_scan.name}: corrupt "
                                   f"member #{sc.tail_member} at byte "
                                   f"{sc.tail[0]} ({sc.tail[1]}B)")
        if corrupt:
            if dry_run:
                lines.extend(corrupt)
                return lines
            raise RetentionError(
                "raw file(s) with mid-member corruption — refusing to "
                "replay, pointer not switched: " + "; ".join(corrupt))
        # 修批 2 P1:「索引读不出」正是要重建的场景(status/verify 都认的
        # 状态),不能让旧索引打不开就拦住重建——lmdb.Error 接住回 {},输出
        # 加一行说明(修批前重建不碰旧索引,这一步是修批 1 带进来的回归)
        try:
            old_counts = _stats_counts_by_source(base)
        except lmdb.Error as exc:
            old_counts = {}
            lines.append(f"old index unreadable: {exc}; entry counts before "
                         "rebuild unavailable")
        # 重建临时目录名的后缀 "rebuild.<pid>" 非数字:next_epoch / cleanup_stale 都
        # 不把它当纪元目录;用完即删,崩了留下也无害(下次重建先 rmtree,P2-7③)。
        replay_dir = base.parent / (base.name + f".rebuild.{os.getpid()}")
        if replay_dir.exists():
            shutil.rmtree(replay_dir)
        # #2195 P2:分桶暂存的父目录(每个源一个子目录,由 sorted_rows 在
        # 里面 mkdtemp 独有建轮目录);收尾(正常或异常)整棵删。
        spool_base = base.parent / (base.name + f".spool.{os.getpid()}")
        # 修批 P2-7②:dry-run 连 MapFull 翻倍都不写 meta(persist_meta=False)
        w = _Writer(root, replay_dir, meta.get("map_size") or MAP_SIZE_START,
                    meta, persist_meta=not dry_run)
        # #2195 P2:去重对数不攒集合——只记当前哈希换人时计一次
        # (valid_distinct);坏行才有集合(invalid_pairs,正常是空集)。
        invalid_pairs: set = set()
        bad_rows = 0
        last_round: dict = {}
        # 去重计数(替代 valid_pairs 集合):全局累计(raw pairs 口径同改动
        # 前全源集合长度);哈希换人的判定按源重置——同一哈希在两个源各计一次
        valid_distinct = 0
        try:
            # 源按编号排序(任务书 §8);不在 sources.json 的目录已在上面拒绝
            dirs = [p for p in raw_root.iterdir() if p.is_dir()]
            dirs.sort(key=lambda p: (sources["ids"][p.name], p.name))
            for sdir in dirs:
                sname = sdir.name
                sid = sources["ids"][sname]

                def _stream_rows():
                    """第一遍:逐文件流式读,有效行带 (_d, _n, _g) 交给排序层。

                    _d = 文件日期的 day_number、_n = 文件内行号(同改动前
                    first_line 同源)、_g = 源流里「连续同 (轮, 哈希)」的
                    全局组号(跨文件不归零、文件边界强制新组,同改动前
                    逐文件分组的口径)。"""
                    nonlocal bad_rows
                    g = 0
                    gk = None
                    for f in sorted(sdir.iterdir()):
                        # P2-1(修批 3):与 verify、_latest_prior_raw 同一把尺
                        # (_is_raw_name)——旧写法 f.name.split(".")[0] 能解析成
                        # 日期就当原始文件,2026-12-10.jsonl.gz.part 会被拿去重建,
                        # 索引从此指向不存在的文件
                        if not f.is_file() or not _is_raw_name(f.name):
                            lines.append(f"skip unexpected file {sname}/{f.name}")
                            continue
                        fday = date.fromisoformat(f.name[:10])
                        daynum = day_number(fday)
                        rs = RawStream(f)
                        for idx, row in enumerate(rs.rows()):
                            k = row.get("k")
                            if not isinstance(k, str):
                                bad_rows += 1
                                continue
                            hv = _hash_value(k)
                            if hv is None or not isinstance(row.get("e"), dict) \
                                    or parse_ts(row.get("round")) is None:
                                invalid_pairs.add((k, sname))
                                continue
                            this_gk = (row["round"], hv)
                            if gk is None or this_gk != gk:
                                g += 1
                                gk = this_gk
                            row["_d"] = daynum
                            row["_n"] = idx
                            row["_g"] = g
                            # P0-1(review-2210):k 归一为校验后的标准写法 hv。
                            # _hash_value 宽(剥 algo:/algo=、strip、按长度定算法),
                            # _spool 分桶用的 _layout.hash_prefix 严(算法名必须
                            # 小写键,否则 ValueError 掉 tail)——不归一,同一哈希
                            # 的非标准写法行排到 tail 与标准行不相邻:valid_distinct
                            # 多计(raw pairs 虚高 → RetentionError)、组被拆成两段
                            # (rounds 虚高、证据被后段覆盖)。改动前全内存路径按
                            # 标准 hv 分组/去重,这里归一后同口径。组键 this_gk 与
                            # invalid_pairs 已按原值算完,不受影响。
                            row["k"] = hv
                            yield row
                        if rs.tail is not None:
                            lines.append(f"note: {sname}/{f.name} tail {rs.tail} "
                                         "(not replayed)")
                        bad_rows += rs.bad_lines
                        gk = None        # 文件边界:强制新组(改动前逐文件分组的口径)

                # 第二遍:消费排序后的行(同哈希相邻、组内保持第一遍顺序),
                # 按 _g 成组回放。暂存目录在相邻 progress 调用之间可以存在,
                # 整个 rebuild_from_raw 的 finally 里删(spool_base)。
                replayed = 0
                cur_g = None
                cur_hv = None
                cur_round = None
                g_daynum = 0
                g_first = 0
                group: list = []
                for row in _spool.sorted_rows(_stream_rows(), spool_base / sname):
                    gnum = row.pop("_g")
                    daynum = row.pop("_d")
                    first_line = row.pop("_n")
                    hv = _hash_value(row["k"])
                    if cur_g is None or gnum != cur_g:
                        if group:
                            _replay_group(w, sid, cur_hv, group, cur_round,
                                          g_daynum, g_first, last_round, sname)
                            w.pending += len(group)
                            if w.pending >= w.batch_rows:
                                w.commit()
                        cur_g = gnum
                        cur_round = row["round"]
                        g_daynum = daynum
                        g_first = first_line
                        group = [(hv, row["e"])]
                        # 排序后同哈希相邻:哈希换人时计一次,每个有有效
                        # 行的(源, 哈希)恰好计一次(同改动前 len(valid_pairs))
                        if hv != cur_hv:
                            valid_distinct += 1
                        cur_hv = hv
                        _lmdb.heartbeat_stage("rebuild-replay", replayed)
                    else:
                        group.append((hv, row["e"]))
                    replayed += 1
                    if progress is not None and replayed % 200_000 == 0:
                        # P2-6(review-2210):rows 按本源计、pairs 全源累计,同行里
                        # 标明口径,免得两个数字当成同一口径误读
                        progress(f"replay {sname} rows={replayed}(本源) "
                                 f"pairs={valid_distinct}(全源累计)")
                if group:
                    _replay_group(w, sid, cur_hv, group, cur_round,
                                  g_daynum, g_first, last_round, sname)
                    w.pending += len(group)
                    if w.pending >= w.batch_rows:
                        w.commit()
                if progress is not None:
                    progress(f"replay {sname} rows={replayed}(本源) "
                             f"pairs={valid_distinct}(全源累计)")
            # OCR-2210-2(review-2210):收尾三行出循环——原来缩进在 for sdir
            # 体内,每源做一次全表 cursor 扫描;两行只在循环后使用,语义不变
            w.commit()
            n_stats = w.entries(w.sdb)
            new_counts = _count_stats_by_source_env(w.env, w.sdb)
        except BaseException:
            # 回放中途炸(progress 回调、坏数据等):新纪元目录作废,当场
            # 删(同核对不过的口径),不留给下一次重建的「清残留」去静默吞
            shutil.rmtree(replay_dir, ignore_errors=True)
            raise
        finally:
            w.close()
            shutil.rmtree(spool_base, ignore_errors=True)

        def _entry_lines() -> list[str]:
            """每源与合计的「旧索引条数 → 新索引条数」(P2-7⑤)。"""
            sid_names = {v: k for k, v in sources["ids"].items()}
            out = []
            for sid in sorted(set(old_counts) | set(new_counts)):
                name = sid_names.get(sid, f"id{sid}")
                out.append(f"entries {name}: {old_counts.get(sid, 0)} -> "
                           f"{new_counts.get(sid, 0)}")
            out.append(f"entries total: {sum(old_counts.values())} -> "
                       f"{sum(new_counts.values())}")
            return out
        raw_count = valid_distinct + len(invalid_pairs)
        if not check_rebuilt(n_stats, raw_count):
            shutil.rmtree(replay_dir, ignore_errors=True)
            raise RetentionError(
                f"rebuild check failed: raw pairs={raw_count} "
                f"(invalid={len(invalid_pairs)}, bad rows={bad_rows}) vs index "
                f"entries={n_stats}; pointer not switched")
        took = time.monotonic() - t0
        if dry_run:
            shutil.rmtree(replay_dir, ignore_errors=True)
            lines.append(f"dry-run ok: raw pairs={raw_count} "
                         f"(invalid={len(invalid_pairs)}, bad rows={bad_rows}) == "
                         f"index entries={n_stats}; replay {took:.1f}s")
            lines.extend(_entry_lines())
            return lines
        new_epoch = _lmdb.next_epoch(base)
        target = _lmdb.env_dir(base, new_epoch)
        if target.exists():
            shutil.rmtree(target)
        os.rename(replay_dir, target)
        switch_ptr(base, new_epoch, n_stats)
        meta["rebuilt"] = True
        for sname, rs in last_round.items():
            prev = meta["sources"].get(sname, {})
            rec = {"epoch": prev.get("epoch"), "round_at": rs}
            # #2347 R5(a):重建重写记录时保留 skipped_epochs(证据永不灭失;
            # 原记录没有就不加键,meta 形状不变)
            if "skipped_epochs" in prev:
                rec["skipped_epochs"] = prev["skipped_epochs"]
            meta["sources"][sname] = rec
        # #1989:重建收尾与写 meta 同一次原子写清全部进行中登记(索引已
        # 从原始文件重算,旧登记没有任何续做意义)
        meta.pop("in_progress", None)
        write_meta(root, meta)
        lines.append(f"rebuild ok: epoch={new_epoch} entries={n_stats} "
                     f"raw pairs={raw_count} (invalid={len(invalid_pairs)}, "
                     f"bad rows={bad_rows}); {took:.1f}s")
        lines.extend(_entry_lines())
        return lines


def _replay_group(w: _Writer, sid: int, k: str, group: list, round_s: str,
                  daynum: int, first_line: int, last_round: dict,
                  sname: str) -> None:
    """rebuild 的一组:与 apply_round 同一份决策(§8)。last_round 取该源
    各回放组里最大的轮(#2195 P2:排序后组序是留档键序不再早于时间序,
    按字符串比会漏更新,按 ts_number 比较)。"""
    prev = last_round.get(sname)
    if prev is None or ts_number(parse_ts(round_s)) > ts_number(parse_ts(prev)):
        last_round[sname] = round_s
    kind, ev_bytes = _decide(w, sid, k, group)
    ts = ts_number(parse_ts(round_s))
    _apply_group(w, sid, k, group, ts, daynum, first_line, kind, ev_bytes)
