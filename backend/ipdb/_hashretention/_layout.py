"""哈希留存存储层:路径与字节格式(H1,工单 #1042)。

「哈希留存」= 文件哈希被情报源列过的记录,源以后不再列出、我们自己继续保留的
那份(只给文件哈希做;代码一律用 retention,避开仓里已指「存档证据」的
archive / has_archive,设计稿 §2.6)。本模块只管三件事:目录布局、键与
定长值的字节格式、sources.json / index.lmdb.meta 两个旁证文件的读写。

设计依据:docs/reports/2026-12-07-day-batch/678-nonip-keys/hash-retention-2026-12-11/
design.md §1(存什么、放哪)、§2.2/§2.4(两张表与体积);任务书 §4。
"""
import json
import logging
import os
import struct
import time
from contextlib import contextmanager
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from typing import NamedTuple

import psutil

from ipdb._logodds import parse_ts
from ipdb._paths import data_dir
from ipdb._sources import _lmdb

FORMAT_VERSION = 1

# 日子纪元 2020-01-01(u16 天数够用到 2195 年);秒数纪元同日零点(u32 够
# 用到 2148 年)。证据行可能给 2020 以前的 first_seen(上游脏数据):宁少算,
# 钳到纪元,不炸整轮。
DAY_EPOCH = date(2020, 1, 1)
TS_EPOCH = datetime(2020, 1, 1, tzinfo=timezone.utc)
UNKNOWN_DAY = 0xFFFF          # 统计值里「源没给过 / 解析不了」的日期哨兵

MAP_SIZE_START = 256 * 1024 * 1024      # 起始映射(文件稀疏,但月轮镜像按实际大小占盘)
# 32 GiB = 所有者裁决 Q8(2026-12-29 23:50,docs/reports/2026-12-29-hash-
# retention-scale/rulings-2026-12-29-2350.md;原 8 GiB 出自 #2158 设计稿):
# 不改会在约 3-6 个月后 apply_round 翻倍到顶抛 RetentionError 整轮失败;
# 稀疏文件上限,不占真实盘。设计稿早稿写的 64 GiB 作废。
MAP_SIZE_MAX = 32 * 1024 * 1024 * 1024  # 写满翻倍的上限;到顶还满 = RetentionError

# R4 阈值(裁决 docs/reports/2026-12-20-batch-1200/rulings-20261223-
# delegated.md 2026-12-25 04:45 条):按时间不按纪元数——纪元数不是时间
# 单位(codelake 一天可出两个纪元,一周也可能只出一个)。落后宽限 30
# 分钟(覆盖提交到开始归档之间最多 LOCK_WAIT_S = 600 秒的锁等待);
# 归档进行超过 2 小时算过久(一轮 52–75 分钟的经验上限);中断立即报。
# 放在本模块:接入层(_hook)与 status() 读数面(_store)共用,
# review-1995 P2-4 的「宽限期内不计退码」也要用同一把尺。
LAG_GRACE_S = 30 * 60
ROUND_TOO_LONG_S = 2 * 60 * 60

# 键 = 算法 1 字节 + 原始摘要 + 源编号 2 字节(大端)。同一哈希的所有源在
# 库里按键序挨着,查询一次前缀范围扫描取全(设计稿 §2.2)。
_ALGO_NUM = {"md5": 1, "sha1": 2, "sha256": 3, "sha512": 4}
_NUM_ALGO = {v: k for k, v in _ALGO_NUM.items()}
_DIGEST_LEN = {1: 16, 2: 20, 3: 32, 4: 64}

# 统计表值:定长 17 字节,大端,字段序 = struct 串序
# (first_seen_day, last_seen_day, last_listed_ts, rounds, row_count,
#  raw_day, raw_line)。last_listed_ts 必填每轮都写:所有者 2026-12-11 11:07
# 裁「超过 5 年」按末见与 last_listed 较晚者算,还列着的永不过期(设计稿 §6)。
_STATS_STRUCT = struct.Struct(">HHIHBHI")
ROUNDS_CAP = 0xFFFF
ROW_COUNT_CAP = 255           # 封顶;255 = 255 或更多


_log = logging.getLogger(__name__)


class RetentionError(Exception):
    """哈希留存操作失败(校验不过、映射到顶等);H2 接住记 _lag.json。"""


class RetentionBusy(RetentionError):
    """文件锁等不到(缺省 600 秒,#1891 起)。"""


class RetentionUnavailable(RetentionError):
    """哈希留存不可用:目录缺、.ptr 缺、格式版本不认(H3 接住:查询照常少哈希留存行)。"""


class StatsValue(NamedTuple):
    """统计表一条的解码视图;未知日期以 None 表示(编码为 UNKNOWN_DAY)。"""

    first_seen_day: int | None
    last_seen_day: int | None
    last_listed_ts: int
    rounds: int
    row_count: int
    raw_day: int
    raw_line: int


def default_root() -> Path:
    """缺省哈希留存根目录:<data_dir>/hash-retention(设计稿 §1.1)。"""
    return data_dir() / "hash-retention"


def raw_dir(root: Path) -> Path:
    return Path(root) / "raw"


def check_source_name(source: str) -> str:
    """源名当路径分量校验(修批 P2-9):空名会把原始文件写到 raw/ 根下
    (verify 和 rebuild 都不认),含 / 或 NUL 会逃出 raw/<源名>/ 目录,
    '.' / '..' 是目录项特殊名。过不了 → RetentionError。"""
    if (not source or source in (".", "..")
            or "/" in source or "\x00" in source):
        raise RetentionError(f"bad retention source name: {source!r}")
    return source


def raw_path(root: Path, source: str, day: date) -> Path:
    """原始证据行文件:raw/<源名>/<UTC 日期>.jsonl.gz,一天一个。"""
    check_source_name(source)
    return raw_dir(root) / source / f"{day.isoformat()}.jsonl.gz"


def index_base(root: Path) -> Path:
    """索引库基名:index.lmdb(ptr/.count/meta 挂在 root 下同名后缀)。"""
    return Path(root) / "index.lmdb"


def sources_path(root: Path) -> Path:
    return Path(root) / "sources.json"


def meta_path(root: Path) -> Path:
    return Path(root) / "index.lmdb.meta"


def lag_path(root: Path) -> Path:
    return Path(root) / "_lag.json"      # 失败登记,H2 写;status 只读


def progress_path(root: Path) -> Path:
    """归档进度旁证文件(#2163):apply_round 循环 30 秒至多写一次;
    轮结束 / 异常退出清掉。只是旁观的记录,坏 / 缺不影响归档。"""
    return Path(root) / "progress.json"


def write_progress(root: Path, rec: dict) -> None:
    """进度文件原子写(经 _lmdb._write_staged,同 write_meta,#1939)。"""
    Path(root).mkdir(parents=True, exist_ok=True)
    _lmdb._write_staged(progress_path(root), canonical_json(rec).decode("utf-8"))


def read_progress(root: Path | str | None = None) -> dict | None:
    """读进度文件;缺 / 坏 / 非对象 → None(读方照「无进度」处理,不猜)。"""
    p = progress_path(Path(root) if root is not None else default_root())
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def clear_progress(root: Path | str) -> None:
    """摘掉进度文件(轮正常结束 / 异常退出;清不掉由调用方兜,不拦归档)。"""
    progress_path(Path(root)).unlink(missing_ok=True)


def progress_suffix(root: Path | str | None, source: str) -> str:
    """#2163:告警 / 状态行尾的进度段——「,已归档 X 行,最近每分钟约 Y 行」
    (review-2168 P2-3:有跳过时再多一段「,跳过 Z 行」,速率按「已归档 +
    跳过」合计算,否则重启后大量走跳过分支的轮会一直显示 0 行像卡住)。
    速率由读的一方按进度文件最近两次采样(当前 + prev)的「行数差 / 时间差」
    现算成每分钟行数;算不出(无 prev、时间差 ≤ 0、行数差 < 0、时刻读不出)
    写「速率未知」,不编数。无进度文件 / 源名对不上 → 空串,行保持改动前逐字
    (#2163 门 2)。生产消费方:_hook._lag_warning_line_impl(long_running)
    与 _store.status_report(in_flight / long_running)。"""
    rec = read_progress(root)
    if rec is None or rec.get("source") != source:
        return ""
    rate = None
    prev = rec.get("prev")
    cur_rows = rec.get("archived_rows")
    cur_skipped = rec.get("skipped_rows")
    cur_t = parse_ts(rec.get("updated"))
    if isinstance(prev, dict) and cur_t is not None \
            and isinstance(cur_rows, int) and not isinstance(cur_rows, bool):
        prev_rows = prev.get("archived_rows")
        prev_skipped = prev.get("skipped_rows")
        prev_t = parse_ts(prev.get("updated"))
        if isinstance(prev_rows, int) and not isinstance(prev_rows, bool) \
                and prev_t is not None:
            dt_s = (cur_t - prev_t).total_seconds()
            # P2-3:速率按「已归档 + 跳过」合计(跳过分支不涨 archived_rows);
            # 旧记录没有 skipped_rows 字段或类型不对,按 0 计。
            cur_total = cur_rows + (cur_skipped if isinstance(cur_skipped, int)
                                    and not isinstance(cur_skipped, bool) else 0)
            prev_total = prev_rows + (prev_skipped if isinstance(prev_skipped, int)
                                      and not isinstance(prev_skipped, bool) else 0)
            d_rows = cur_total - prev_total
            if dt_s > 0 and d_rows >= 0:    # 宁少算:负速率不编数
                rate = round(d_rows / dt_s * 60)
    rate_txt = str(rate) if rate is not None else "速率未知"
    suffix = f",已归档 {cur_rows} 行,最近每分钟约 {rate_txt} 行"
    if isinstance(cur_skipped, int) and not isinstance(cur_skipped, bool) \
            and cur_skipped > 0:
        suffix += f",跳过 {cur_skipped} 行"
    return suffix


def canonical_json(obj) -> bytes:
    """标准 JSON 字节:键排序、不转义非 ASCII、紧凑分隔符(全模块统一)。"""
    return json.dumps(obj, sort_keys=True, ensure_ascii=False,
                      separators=(",", ":")).encode("utf-8")


def day_number(d: date) -> int:
    """日期 → 距 DAY_EPOCH 的天数;越界钳到 [0, UNKNOWN_DAY-1](脏数据钳纪元)。"""
    n = (d - DAY_EPOCH).days
    return max(0, min(n, UNKNOWN_DAY - 1))


def day_from_number(n: int) -> date:
    return DAY_EPOCH + timedelta(days=n)


def ts_number(dt: datetime) -> int:
    """时刻 → 距 TS_EPOCH 的秒数(naive 当 UTC,同 _logodds.parse_ts 口径)。"""
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return int((dt.astimezone(timezone.utc) - TS_EPOCH).total_seconds())


def fmt_round(dt: datetime) -> str:
    """轮时间的标准字符串:UTC、秒级、Z 结尾(原始文件 round 字段与 meta.round_at)。"""
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).replace(microsecond=0).strftime("%Y-%m-%dT%H:%M:%SZ")


def round_age_s(journal, now) -> float | None:
    """这一轮归档开始至今的秒数(#1999 单元 A);journal 缺字段或
    round_at 读不出回 None。算法与原 _lag_warning_line_impl 内联那段
    逐字同源:parse_ts → ts_number(自 TS_EPOCH 起的整秒,同 parse_ts
    坏值回 None)→ now 换算。"""
    if not isinstance(journal, dict):
        return None
    ts = parse_ts(journal.get("round_at"))
    if ts is None:
        return None
    return now.timestamp() - (TS_EPOCH.timestamp() + ts_number(ts))


def lag_kind(*, keys_epoch, archived_epoch, lag_age_s, in_progress,
             owner_alive, now=None) -> str:
    """逐源留档状态(#1999 单元 A),八种细分状态之一:
    "synced" | "grace" | "in_flight" | "behind" | "interrupted" |
    "long_running" | "yielding" | "anomaly"(yielding = #2170 让渡:属主
    活着、登记 yielding = 在等锁拿回)。
    口径出处:#1995 的 db-status warnings(_hook._lag_warning_line_impl,
    本票抽出不改语义),给 _hook 的 warnings 与 /api/sources、_store 的
    命令行 status(#2000)共用。放在本模块:两个消费方都已在模块级
    import 这个叶子模块,放这里不需要惰性 import。阈值 LAG_GRACE_S
    (30 分钟)/ ROUND_TOO_LONG_S(2 小时)也在同一模块。判定次序:
    ① 在途且属主死 → interrupted;② 在途且属主活 → 超 2 小时
    long_running、否则(含 round_at 读不出,不猜)in_flight;③ 其余
    (无在途,或 owner_alive 判不了)落到纪元比较:留档新于键库
    anomaly、落后超 30 分钟宽限 behind、纪元不等 grace、否则 synced。
    正在归档时不报落后——设计稿 §3.3 的落后句要求「没有活着的在途
    归档」(why,评审 P3-2)。keys_epoch 必须是已提交纪元(int);
    keys_epoch is None 的分支由调用方(lag_state / status)先挡,
    本函数不挡(None 会在纪元比较处抛 TypeError)(评审 P3-4)。"""
    if now is None:
        now = datetime.now(timezone.utc)
    if in_progress is not None:
        if owner_alive is False:
            return "interrupted"
        if owner_alive is True:
            # #2170:属主在批间让渡窗口(登记 yielding = 在锁等待里)——
            # 不算 long_running(归档没卡,是在让人)也不算落后,单列。
            if isinstance(in_progress, dict) and in_progress.get("yielding"):
                return "yielding"
            age = round_age_s(in_progress, now)
            if age is not None and age > ROUND_TOO_LONG_S:
                return "long_running"
            return "in_flight"
    if archived_epoch is not None and archived_epoch > keys_epoch:
        return "anomaly"
    if archived_epoch != keys_epoch and lag_age_s is not None \
            and lag_age_s > LAG_GRACE_S:
        return "behind"
    if archived_epoch != keys_epoch:
        return "grace"
    return "synced"


def parse_hash_key(k: str) -> tuple[int, bytes]:
    """标准写法哈希 → (算法编号, 原始摘要字节);不是四种哈希之一 → ValueError。"""
    algo, _, hexpart = k.partition(":")
    num = _ALGO_NUM.get(algo)
    if num is None:
        raise ValueError(f"not a hash key: {k!r}")
    raw = bytes.fromhex(hexpart)
    if len(raw) != _DIGEST_LEN[num]:
        raise ValueError(f"bad digest length for {k!r}")
    return num, raw


def hash_prefix(k: str) -> bytes:
    """前缀扫描键:算法 + 摘要(不含源编号),一次范围扫描取全同哈希各源。"""
    num, raw = parse_hash_key(k)
    return bytes((num,)) + raw


def hash_key(k: str, source_id: int) -> bytes:
    return hash_prefix(k) + source_id.to_bytes(2, "big")


def decode_hash_key(raw: bytes) -> tuple[str, int]:
    """键字节 → (标准写法, 源编号);长度不对 → ValueError。"""
    if len(raw) < 3:
        raise ValueError(f"bad key bytes: {raw!r}")
    algo = _NUM_ALGO.get(raw[0])
    if algo is None:
        raise ValueError(f"bad algo byte: {raw[0]!r}")
    digest = raw[1:-2]
    if len(digest) != _DIGEST_LEN[raw[0]]:
        raise ValueError(f"bad key length: {len(raw)}")
    return f"{algo}:{digest.hex()}", int.from_bytes(raw[-2:], "big")


def _enc_day(v: int | None) -> int:
    """天数字段编码:None(或哨兵 0xFFFF 原样)→ UNKNOWN_DAY,其余钳到合法区间。"""
    if v is None or v == UNKNOWN_DAY:
        return UNKNOWN_DAY
    return max(0, min(v, UNKNOWN_DAY - 1))


def encode_stats(sv: StatsValue) -> bytes:
    return _STATS_STRUCT.pack(
        _enc_day(sv.first_seen_day), _enc_day(sv.last_seen_day),
        max(0, sv.last_listed_ts), min(sv.rounds, ROUNDS_CAP),
        min(sv.row_count, ROW_COUNT_CAP), _enc_day(sv.raw_day),
        max(0, sv.raw_line))


def decode_stats(buf: bytes) -> StatsValue:
    fs, ls, ts, rounds, rows, rday, rline = _STATS_STRUCT.unpack(buf)
    return StatsValue(
        None if fs == UNKNOWN_DAY else fs,
        None if ls == UNKNOWN_DAY else ls,
        ts, rounds, rows, rday, rline)


def merge_min_day(old: int | None, new: int | None) -> int | None:
    """首见合并:取更早(数值更小);未知让位给已知(双方都未知 → None)。"""
    if old is None:
        return new
    if new is None:
        return old
    return min(old, new)


def merge_max_day(old: int | None, new: int | None) -> int | None:
    """末见合并:取更晚;未知让位给已知。"""
    if old is None:
        return new
    if new is None:
        return old
    return max(old, new)


def first_last_days(rows: list) -> tuple[int | None, int | None]:
    """一组证据行 → (首见天, 末见天)。时间解析一律走 _logodds.parse_ts
    (两种写法都认,解析不了回 None;不许另写一套,任务书 §4)。"""
    fs = ls = None
    for _, e in rows:
        ts = parse_ts(e.get("first_seen"))
        if ts is not None:
            d = day_number(ts.date())
            fs = d if fs is None else min(fs, d)
        ts = parse_ts(e.get("last_seen"))
        if ts is not None:
            d = day_number(ts.date())
            ls = d if ls is None else max(ls, d)
    return fs, ls


def read_sources(root: Path) -> dict:
    """sources.json → {"format":1,"next_id":N,"ids":{源名:编号}};缺文件给空态。
    编号稳定不重用:删源后名字从文件里消失,编号与 next_id 留着(任务书 §4)。
    P2-4(修批 3):解不出、不是对象、ids 不是字典、编号越界、format 不认
    → RetentionUnavailable(旧写法裸冒 ValueError/TypeError/OverflowError,
    命令行上是 traceback 而不是 unavailable + 退出 2;meta 早已同口径)。"""
    p = sources_path(root)
    if not p.exists():
        return {"format": FORMAT_VERSION, "next_id": 1, "ids": {}}
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise RetentionUnavailable(f"unreadable sources {p}: {exc}") from None
    if not isinstance(data, dict):
        raise RetentionUnavailable(f"sources {p}: not a JSON object")
    if data.setdefault("format", FORMAT_VERSION) != FORMAT_VERSION:
        raise RetentionUnavailable(
            f"unsupported sources format {data.get('format')!r} in {p}")
    ids = data.setdefault("ids", {})
    if not isinstance(ids, dict):
        raise RetentionUnavailable(f"sources {p}: 'ids' is not an object")
    for name, sid in ids.items():
        # 键里源编号只有 2 字节:越界或不是整数都当文件坏,不猜着读
        if not isinstance(sid, int) or isinstance(sid, bool) \
                or not (0 < sid <= 0xFFFF):
            raise RetentionUnavailable(
                f"sources {p}: source id out of range for {name!r}: {sid!r}")
    nid = data.setdefault("next_id", 1)
    if not isinstance(nid, int) or isinstance(nid, bool) \
            or not (0 < nid <= 0x10000):
        raise RetentionUnavailable(f"sources {p}: bad next_id {nid!r}")
    return data


def write_sources(root: Path, sources: dict) -> None:
    """原子写(经 _lmdb._write_staged:staged+fsync+自换名,#1939)。"""
    Path(root).mkdir(parents=True, exist_ok=True)
    p = sources_path(root)
    _lmdb._write_staged(p, canonical_json(sources).decode("utf-8"))


def source_id_for(sources: dict, name: str) -> tuple[int, bool]:
    """取源编号;没有就分配下一个(稳定不重用)。返回 (编号, 是否新分配)。"""
    ids = sources["ids"]
    if name in ids:
        return ids[name], False
    sid = sources["next_id"]
    if sid > 0xFFFF:
        # 键里源编号只有 2 字节(修批 P2-9):到顶在分配前拒绝——不然编号先
        # 落盘,轮里深处 put 时才 OverflowError(_layout 编码处的封顶)
        raise RetentionError(
            f"retention source id exhausted at {sid}: 2-byte key field full")
    ids[name] = sid
    sources["next_id"] = sid + 1
    return sid, True


def read_meta(root: Path) -> dict:
    """index.lmdb.meta → dict;缺文件给新态;版本不认 → RetentionUnavailable
    (不猜着读,H3 打 WARNING 后查询照常,设计稿 §2.4)。"""
    p = meta_path(root)
    if not p.exists():
        return {"format": FORMAT_VERSION, "rebuilt": False,
                "map_size": MAP_SIZE_START, "sources": {}}
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise RetentionUnavailable(f"unreadable meta {p}: {exc}") from None
    if not isinstance(data, dict):
        # 合法 JSON 但顶层不是对象([]/null/字符串):同坏处理,不猜着读
        # (修批 P1-4;与 read_sources 同口径)
        raise RetentionUnavailable(
            f"retention meta top level is not an object in {p}")
    if data.get("format") != FORMAT_VERSION:
        raise RetentionUnavailable(
            f"unsupported retention format {data.get('format')!r} in {p}")
    data.setdefault("rebuilt", False)
    data.setdefault("map_size", MAP_SIZE_START)
    data.setdefault("sources", {})
    return data


def write_meta(root: Path, meta: dict) -> None:
    Path(root).mkdir(parents=True, exist_ok=True)
    p = meta_path(root)
    _lmdb._write_staged(p, canonical_json(meta).decode("utf-8"))


def round_owner_alive(rec) -> bool | None:
    """#1989 进行中登记的属主进程还活着吗(播种在途跳过 / warnings 中断句
    共用):pid 存在且 psutil 启动时刻与登记一致 → True;pid ≤ 0(运维
    手工补登记的哨兵)或查无此进程 → False;登记缺字段 / 不是 dict →
    None(判不了,调用方按「不是活的在途」处理)。pid 复用由启动时刻兜
    底(设计稿 §3.1(5));psutil 是后端现有依赖(requirements.txt)。让渡
    登记过了 yield_until 截止时刻判死;没有 yield_until 的旧登记按活
    (向后兼容)。"""
    if not isinstance(rec, dict):
        return None
    # #2170 评审 R2-P1:让渡登记带截止时刻——不持锁时拿回失败、死哨兵
    # 补写也失败的登记属主是活的(pid = 后端进程),靠截止时刻自愈:
    # 过期按死处理 → interrupted 告警 + 补播重排。没有 yield_until 的
    # 旧登记按活着处理,向后兼容。
    if rec.get("yielding"):
        yield_until = rec.get("yield_until")
        if isinstance(yield_until, (int, float)) \
                and not isinstance(yield_until, bool) \
                and time.time() > yield_until:
            return False
    pid = rec.get("pid")
    created = rec.get("pid_created")
    if not isinstance(pid, int) or isinstance(pid, bool) \
            or not isinstance(created, (int, float)) or isinstance(created, bool):
        return None
    if pid <= 0:
        return False
    try:
        return psutil.Process(pid).create_time() == created
    except psutil.NoSuchProcess:
        return False
    except Exception:                # noqa: BLE001 — 权限 / 系统面查不了 = 判不了
        return None


# ── _lag.json:失败登记(H2,#1043)───────────────────────────

@contextmanager
def _lag_lock(root: Path):
    """<root>/_lag.lock 独立短锁(毫秒级)。绝不能复用 hash-retention/lock:
    apply_round 若因等主锁超时(RetentionBusy)失败,记 _lag.json 再等
    主锁就是二次卡死——失败登记必须永远走得通。形制照 _index.exclusive
    (flock 挂 open file description,进程死即释放;锁文件常驻不删)。"""
    import fcntl

    root.mkdir(parents=True, exist_ok=True)
    fd = os.open(root / "_lag.lock", os.O_CREAT | os.O_RDWR, 0o644)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        except OSError:
            pass
        os.close(fd)


def _read_lag_unlocked(lp: Path) -> dict:
    """持锁 / 单线程读 _lag.json 的共用体:文件缺 = {};解不了或顶层不是
    dict = 打 WARNING 返回 {}(绝不上抛,/api/db-status 不许 500);
    值不是 dict 的项滤掉,返回浅拷贝。"""
    if not lp.exists():
        return {}
    try:
        data = json.loads(lp.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        _log.warning("_lag.json unreadable, treating as empty (%s: %s)",
                     type(exc).__name__, str(exc)[-200:])
        return {}
    if not isinstance(data, dict):
        _log.warning("_lag.json top level is not an object, treating as empty")
        return {}
    return {k: v for k, v in data.items() if isinstance(v, dict)}


def read_lag(root: Path | str | None = None) -> dict[str, dict]:
    """读失败登记 _lag.json(源名 → {epoch, at, error})。文件缺直接
    {}:绝大多数正常请求只付一次 exists(),零开销。只读,不拿锁——
    写侧原子替换(os.replace),读者最多读到旧整份或新整份。"""
    lp = lag_path(Path(root) if root is not None else default_root())
    return _read_lag_unlocked(lp)


def record_lag(root: Path | str, source: str, epoch: int | None, error: str,
               *, at: datetime | None = None) -> None:
    """登记一个落后源(留档失败三痕迹之二,设计稿 §3.4)。error 只留尾
    300 字符(与日志尾摘同口径);原子写(_write_staged 自换名,#1939)。
    #1141:加 since(首次失败时刻,已有则不覆盖;旧格式只有 at 时迁移
    since = 旧 at,不虚构首败时刻)与 fails(连续失败次数,成功清零由
    clear_lag 删整项承载,_hook.py 两处调用,无需新代码);封顶 9999。
    同一日不重复计数(P1 裁决 2026-12-16):归档失败不更新 meta 纪元,
    同一纪元当天可能被多次触发走到这里,fails 数的是失败天数不是次数,
    只有旧项 at 与本次不在同一个 UTC 日期才 +1。"""
    lp = lag_path(Path(root))
    with _lag_lock(lp.parent):
        data = _read_lag_unlocked(lp)
        now_dt = at if at is not None else datetime.now(timezone.utc)
        now = fmt_round(now_dt)
        old = data.get(source) if isinstance(data.get(source), dict) else {}
        since = old.get("since")
        if not (isinstance(since, str) and since):
            since = old.get("at") if isinstance(old.get("at"), str) else now
        old_fails = old.get("fails")
        base = old_fails if isinstance(old_fails, int) and not isinstance(old_fails, bool) and old_fails >= 0 else 0
        old_at = old.get("at")
        same_day = False
        if isinstance(old_at, str) and old_at:
            try:
                same_day = datetime.fromisoformat(old_at.replace("Z", "+00:00")).date() == now_dt.date()
            except ValueError:
                same_day = False
        fails = base + 1 if not same_day else max(base, 1)
        data[source] = {
            "epoch": epoch,
            "at": now,
            "since": since,
            "fails": min(fails, 9999),
            "error": str(error)[-300:],
        }
        lp.parent.mkdir(parents=True, exist_ok=True)
        _lmdb._write_staged(lp, canonical_json(data).decode("utf-8"))


def clear_lag(root: Path | str, source: str) -> None:
    """一个落后源恢复后摘掉它的登记。最后一个落后源摘完直接删文件:
    H1 的 status() 按 lag_path.exists() 定退出码 1,留一个空 {} 文件会让
    退出码永远 1。快速路径(文件不在)免建目录免拿锁。"""
    lp = lag_path(Path(root))
    if not lp.exists():
        return
    with _lag_lock(lp.parent):
        data = _read_lag_unlocked(lp)
        if not data:
            # 盘上残留空 {} 或坏 _lag.json(异常/人工改坏才会出现):顺手
            # 删掉,免得 status(root) 因 lp.exists() 永远退出码 1(修批 P2-3)
            lp.unlink(missing_ok=True)
            return
        if source not in data:
            return
        del data[source]
        if not data:
            lp.unlink(missing_ok=True)
        else:
            _lmdb._write_staged(lp, canonical_json(data).decode("utf-8"))
