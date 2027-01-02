"""ipdb._dns — 解析观测与折索引包(#678 切法二 D2,#1048;#2388 波 2 搬家)。

职责:原始解析记录行的校验/序列化与按天多段 gzip 落盘、明文临时文件
与崩溃(孤儿临时文件)回收;名单文件(names-<round_id>.txt.gz)与记账
文件(rounds.ndjson);滚动窗口内存索引 DnsObsIndex 与后台守护线程
``dns-index``。解析轮状态机在 ``_round``,递归解析在 ``_resolve``。
入口:包外只用 __all__ 里的名字(get_default_index /
current_status_snapshot / start_index_background /
start_probe_background / start_scheduler_background)。
改它先读:design-revised.md §2.1 与 tests/core/test_dns_obs.py。
不要放:解析轮状态机(归 _round)、递归解析(归 _resolve)。
线程纪律(踩坑 3):线程体最外层 try/except Exception,绝不往
threading.excepthook 漏未捕获异常(conftest autouse
no_thread_exception_leaks 会把无关用例打红)。
词汇守卫(test_vocab_contract):backend/ipdb/*.py 任何函数里禁止
``<obj>.state = ...`` 属性赋值——索引态一律叫 ``self._index_state``。
"""
from __future__ import annotations

import bisect
import gzip
import ipaddress
import json
import logging
import math
import os
import re
import threading
import zlib
from collections.abc import Callable, Iterable, Iterator, Mapping
from dataclasses import dataclass
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from ipdb import _background, _keys, _paths

logger = logging.getLogger(__name__)

# ── A. 路径与常量 ──────────────────────────────────────────────

OBS_DIR_NAME = "dns-obs"
ROUNDS_FILENAME = "rounds.ndjson"
DAILY_FILE_RE = re.compile(r"^dns-(\d{8})\.ndjson\.gz$")
TMP_FILE_RE = re.compile(r"^dns-(\d{8})\.ndjson\.([0-9]{8}-[0-9]{6})\.tmp$")
NAMES_FILE_RE = re.compile(r"^names-([0-9]{8}-[0-9]{6})\.txt\.gz$")
ROUND_ID_RE = re.compile(r"^\d{8}-\d{6}$")
ISO_UTC_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")

VALID_RTYPES = frozenset({"A", "AAAA", "CNAME"})
VALID_RCODES = frozenset({0, 3})
ROUND_STATES = frozenset({"done", "partial", "cancelled", "failed", "skipped"})
FINISHED_ROUND_STATES = frozenset({"done", "partial"})
ROW_FIELDS = frozenset({"ts", "name", "rtype", "value", "ttl", "rcode", "resolver"})
ROW_KEY_ORDER = ("ts", "name", "rtype", "value", "ttl", "rcode", "resolver")

# 打包整数时间基准:2020-01-01T00:00:00Z(Unix 1577836800)。
# 任何 2020-01-01T00:00:01Z 及之后时刻的偏移 >= 1,因此 0 永无歧义地
# 表示「无/未标记」。32 位无符号秒偏移覆盖 136 年(至 2156 年)。
OBS_EPOCH_BASE = 1577836800

DEFAULT_WINDOW_DAYS = 30
DEFAULT_FLUSH_EVERY = 5000
DEFAULT_HISTORY_LIMIT = 50
DEFAULT_REVERSE_LIMIT = 50
EVICT_INTERVAL_S = 3600.0
ENV_WINDOW_DAYS = "IP_RADAR_RESOLVE_WINDOW_DAYS"

# 反向表(#678 R1b,relations/design.md §2.2):内存「地址 → 名字」与
# 「被指向名字 → 指向它的名字」,随正向索引一起折盘/提交/驱逐。
# 估算字节口径 = 设计稿探针 probe_reverse_dns_index.py 的 SI 字节:
# 摆法 A(地址 → [(名字, 打包整数)])实测每对 170 字节;摆法 B
# (地址 → [名字],读页时从正向表补查打包整数)每对 114 字节;
# 别名反向表恒为 [名字],同摆法 B 口径。反向表估算占用超过
# DEFAULT_REV_COMPACT_THRESHOLD_BYTES(100 MB)即切摆法 B,只在
# load_window 折盘末尾判一次并打一行日志,不在请求期判。
DEFAULT_REV_COMPACT_THRESHOLD_BYTES = 100_000_000
REV_ADDR_BYTES_PER_PAIR_FULL = 170
REV_ADDR_BYTES_PER_PAIR_COMPACT = 114
REV_CNAME_BYTES_PER_PAIR = 114

# 六态排序键(design.md §4.1):当前记录 CNAME 在 A/AAAA 前。
RTYPE_ORDER = {"CNAME": 0, "A": 1, "AAAA": 2}

_CHUNK = 1024 * 1024

# 144 位打包整数位布局(低→高,写死;任务书 §3 C 的表是唯一出处):
#   0..31   ttl_field(0=None,否则 ttl+1)
#   32..47  observations(1..65535,饱和)
#   48..79  done_round_key(最近完成轮 started_at 秒偏移;0=未见完成轮)
#   80..111 last_ts 秒偏移
#   112..143 first_ts 秒偏移
_OBS_MAX_TS = 0xFFFFFFFF
_OBS_MAX_OBS = 0xFFFF


# ── 路径函数(调用时现算,不缓存模块级路径;踩坑 4)─────────────

def obs_dir(data_dir: Path | None = None) -> Path:
    base = data_dir if data_dir is not None else _paths.data_dir()
    return base / OBS_DIR_NAME


def daily_file_path(day_ymd: str, data_dir: Path | None = None) -> Path:
    return obs_dir(data_dir) / f"dns-{day_ymd}.ndjson.gz"


def rounds_file_path(data_dir: Path | None = None) -> Path:
    return obs_dir(data_dir) / ROUNDS_FILENAME


def names_file_path(round_id: str, data_dir: Path | None = None) -> Path:
    return obs_dir(data_dir) / f"names-{round_id}.txt.gz"


def window_days_from_env(env: Mapping[str, str] | None = None) -> int:
    """IP_RADAR_RESOLVE_WINDOW_DAYS:未设/空串 → 30;合法 1..3650;
    写错打 WARNING 回落 30。"""
    raw = (os.environ if env is None else env).get(ENV_WINDOW_DAYS)
    if raw is None or raw.strip() == "":
        return DEFAULT_WINDOW_DAYS
    try:
        n = int(raw.strip())
    except ValueError:
        logger.warning("%s=%r is not an integer; using default %s",
                       ENV_WINDOW_DAYS, raw, DEFAULT_WINDOW_DAYS)
        return DEFAULT_WINDOW_DAYS
    if not (1 <= n <= 3650):
        logger.warning("%s=%r out of range 1..3650; using default %s",
                       ENV_WINDOW_DAYS, raw, DEFAULT_WINDOW_DAYS)
        return DEFAULT_WINDOW_DAYS
    return n


# ── B. 单行解析记录:校验与序列化 ──────────────────────────────

def parse_utc_ts(ts: str) -> int:
    """校验 YYYY-MM-DDTHH:MM:SSZ 并返回相对 OBS_EPOCH_BASE 的正整数
    秒偏移(>= 1)。非法格式、非法日期(如 2026-02-30)或
    <= OBS_EPOCH_BASE 抛 ValueError。"""
    if not isinstance(ts, str) or ISO_UTC_RE.fullmatch(ts) is None:
        raise ValueError(f"ts must be YYYY-MM-DDTHH:MM:SSZ, got {ts!r}")
    dt = datetime.strptime(ts, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    off = int(dt.timestamp()) - OBS_EPOCH_BASE
    if off < 1:
        raise ValueError(f"ts {ts!r} is not after the observation epoch "
                         f"(2020-01-01T00:00:00Z)")
    if off > _OBS_MAX_TS:
        # 32 位偏移上限(2156-02-07):再往后 pack_entry 会静默回绕
        raise ValueError(f"ts {ts!r} exceeds the 32-bit offset cap "
                         f"(2156-02-07T06:28:15Z)")
    return off


def format_utc_ts(offset_s: int) -> str:
    """正整数秒偏移 → YYYY-MM-DDTHH:MM:SSZ。"""
    if not isinstance(offset_s, int) or isinstance(offset_s, bool) or offset_s < 1:
        raise ValueError(f"offset must be a positive int, got {offset_s!r}")
    dt = datetime.fromtimestamp(OBS_EPOCH_BASE + offset_s, tz=timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def _norm_answer_value(rtype: str, value: str) -> str:
    """答案值规范化(A/AAAA → 规范 IP 形;CNAME → 规范域名)。
    键空间唯一性要求同一答案只有一种写法。"""
    if rtype == "A":
        try:
            return str(ipaddress.IPv4Address(value))
        except ValueError:
            raise ValueError(f"rtype A requires a valid IPv4 address, "
                             f"got {value!r}") from None
    if rtype == "AAAA":
        try:
            return ipaddress.IPv6Address(value).compressed
        except ValueError:
            raise ValueError(f"rtype AAAA requires a valid IPv6 address, "
                             f"got {value!r}") from None
    norm = _keys.normalize_domain(value)
    if norm is None:
        raise ValueError(f"rtype CNAME requires a valid domain, got {value!r}")
    return norm


def validate_row(row: Mapping[str, Any]) -> dict[str, Any]:
    """校验并规范化一行解析记录;任一项不合规定抛 ValueError。

    一行恰有且只有七个键 ts/name/rtype/value/ttl/rcode/resolver
    (多了 trigger 或任何额外键一律拒——证据只来自解析轮本身)。
    """
    if not isinstance(row, Mapping) or set(row.keys()) != ROW_FIELDS:
        raise ValueError(
            f"row must have exactly {sorted(ROW_FIELDS)}, got "
            f"{sorted(row.keys()) if isinstance(row, Mapping) else row!r}")
    ts = row["ts"]
    parse_utc_ts(ts)  # 非法直接抛
    name = row["name"]
    if not isinstance(name, str) or _keys.normalize_domain(name) != name:
        raise ValueError(f"name must be a normalized domain, got {name!r}")
    rtype = row["rtype"]
    if not isinstance(rtype, str) or rtype not in VALID_RTYPES:
        raise ValueError(f"rtype must be one of {sorted(VALID_RTYPES)}, "
                         f"got {rtype!r}")
    rcode = row["rcode"]
    if not isinstance(rcode, int) or isinstance(rcode, bool) \
            or rcode not in VALID_RCODES:
        raise ValueError(f"rcode must be 0 (answer/nodata) or 3 (nxdomain), "
                         f"got {rcode!r}")
    value = row["value"]
    ttl = row["ttl"]
    if rcode == 3:
        # NXDOMAIN:名字不存在,既无答案也无 TTL 可言
        if value is not None or ttl is not None:
            raise ValueError("rcode 3 (nxdomain) requires value=None and ttl=None")
    elif value is None:
        # NODATA:有这个名字但无此类记录
        if ttl is not None:
            raise ValueError("rcode 0 with value=None (nodata) requires ttl=None")
    else:
        if not isinstance(value, str):
            raise ValueError(f"value must be a str, got {type(value).__name__}")
        value = _norm_answer_value(rtype, value)
        if ttl is not None:
            if not isinstance(ttl, int) or isinstance(ttl, bool) \
                    or not (0 <= ttl <= 0xFFFFFFFE):
                raise ValueError(
                    f"ttl must be None or int in 0..4294967294, got {ttl!r}")
    resolver = row["resolver"]
    if not isinstance(resolver, str) or resolver.strip() == "" \
            or "\n" in resolver:
        raise ValueError(f"resolver must be a non-empty single-line str, "
                         f"got {resolver!r}")
    return {"ts": ts, "name": name, "rtype": rtype, "value": value,
            "ttl": ttl, "rcode": rcode, "resolver": resolver}


def serialize_row(row: Mapping[str, Any]) -> bytes:
    """validate_row 后按 ROW_KEY_ORDER 序列化成紧凑 UTF-8 JSON 字节
    (不含末尾换行)。"""
    norm = validate_row(row)
    ordered = {k: norm[k] for k in ROW_KEY_ORDER}
    return json.dumps(ordered, ensure_ascii=False,
                      separators=(",", ":")).encode("utf-8")


def parse_row_line(line: bytes | str) -> dict[str, Any]:
    """解析并校验单行 JSON;失败抛 ValueError。"""
    try:
        obj = json.loads(line.decode("utf-8") if isinstance(line, bytes) else line)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"not a JSON line: {exc}") from None
    return validate_row(obj)


# ── C. 打包整数键与值 ─────────────────────────────────────────

def make_entry_key(rtype: str, rcode: int, value: str | None) -> str:
    """内层字典键 ``f"{rtype}:{rcode}:{value or ''}"``。"""
    return f"{rtype}:{rcode}:{value or ''}"


def parse_entry_key(entry_key: str) -> tuple[str, int, str | None]:
    """拆 ``(rtype, rcode, value)``;``maxsplit=2`` 是必须的——IPv6 的
    value 含冒号;空串第三段还原成 None。"""
    rtype, rcode_s, value_s = entry_key.split(":", 2)
    return rtype, int(rcode_s), value_s if value_s else None


def pack_entry(
    first_ts: int,
    last_ts: int,
    done_round_key: int,
    observations: int,
    ttl: int | None,
) -> int:
    """144 位无符号整数:五段位布局见模块头注释。"""
    ttl_field = 0 if ttl is None else ttl + 1
    return (ttl_field & _OBS_MAX_TS) \
        | ((observations & _OBS_MAX_OBS) << 32) \
        | ((done_round_key & _OBS_MAX_TS) << 48) \
        | ((last_ts & _OBS_MAX_TS) << 80) \
        | ((first_ts & _OBS_MAX_TS) << 112)


def unpack_entry(packed: int) -> tuple[int, int, int, int, int | None]:
    """返回 ``(first_ts, last_ts, done_round_key, observations, ttl)``。"""
    ttl_field = packed & _OBS_MAX_TS
    observations = (packed >> 32) & _OBS_MAX_OBS
    done_round_key = (packed >> 48) & _OBS_MAX_TS
    last_ts = (packed >> 80) & _OBS_MAX_TS
    first_ts = (packed >> 112) & _OBS_MAX_TS
    return first_ts, last_ts, done_round_key, observations, \
        None if ttl_field == 0 else ttl_field - 1


def merge_packed_entry(
    old_packed: int,
    ts_off: int,
    ttl: int | None,
    row_done_rk: int,
) -> int:
    """同键合并(冷折与在线提交共用):
    - first 取 min;last/ttl 仅当 ts_off >= old_last 才推进;
    - observations 饱和累加;
    - done_round_key 取 max——半截轮(cancelled/failed/崩溃回收,
      row_done_rk=0)既不把已有「当前」打成历史,也不能让新答案冒充
      当前(见任务书 §3 C 的三轮推导)。
    """
    first, last, done_rk, obs, old_ttl = unpack_entry(old_packed)
    new_first = min(first, ts_off)
    if ts_off >= last:
        new_last, new_ttl = ts_off, ttl
    else:
        new_last, new_ttl = last, old_ttl
    new_obs = min(obs + 1, _OBS_MAX_OBS)
    new_done = max(done_rk, row_done_rk)
    return pack_entry(new_first, new_last, new_done, new_obs, new_ttl)


# ── D. 按天多段 gzip、明文临时文件写入与崩溃回收 ──────────────


@dataclass(frozen=True)
class RecoveredTmp:
    tmp_name: str
    day_ymd: str
    round_id: str
    rows: int
    dropped_tail_bytes: int
    gzip_bytes: int


class _CorruptGzipTail(Exception):
    """多段 gzip 扫描遇到末尾残缺成员;good_end = 最后一个完整成员的
    结束偏移(即残缺成员的起点)。"""

    def __init__(self, good_end: int) -> None:
        super().__init__(f"corrupt gzip tail after offset {good_end}")
        self.good_end = good_end


def _iter_gzip_chunks(path: Path) -> Iterator[bytes]:
    """逐 gzip 成员解压,**按成员暂存、校验通过才对外吐**:一个成员没
    走到 d.eof(即通过 gzip 尾部的 CRC32 与 ISIZE 校验)之前,它的任何
    明文都不出本函数——评审 P1-4 实测边解压边 yield 会把拦腰截断的
    残缺末尾成员的 76 行明文吐进索引。选按成员暂存而非「先扫出
    good_end 再二次流式读」,是因为一个成员 = 一轮解析记录的整份压缩
    段、体量有界,单次线性扫描即可,免重开文件。末尾成员残缺(上次
    追加途中掉电)或尾随垃圾时抛 _CorruptGzipTail(good_end)。纯标准
    库 zlib(16+MAX_WBITS 自动识别 gzip 成员边界),不跨包导入
    _hashretention(任务书 §8.3)。"""
    d = zlib.decompressobj(16 + zlib.MAX_WBITS)
    buf = b""
    member_start = 0   # 当前成员在文件里的起始偏移
    fed_cur = 0        # 已喂入当前成员解压器的字节数
    total_read = 0
    member_out: list[bytes] = []   # 当前成员的明文暂存
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(_CHUNK)
            if not chunk:
                break
            total_read += len(chunk)
            buf += chunk
            while buf:
                try:
                    out = d.decompress(buf)
                except zlib.error:
                    raise _CorruptGzipTail(member_start) from None
                fed_cur += len(buf) - len(d.unused_data)
                buf = d.unused_data
                if out:
                    member_out.append(out)
                if d.eof:
                    # 成员完整结束(尾部 CRC32 与 ISIZE 校验已过):此刻才
                    # 对外吐,member_start 推到下一成员起点。交换后逐段
                    # yield(修批 2 P1-1):b"".join 会把整成员明文再拷
                    # 一遍,峰值内存翻倍,且下游线性拆行要的是分段
                    chunks, member_out = member_out, []
                    yield from chunks
                    member_start += fed_cur
                    fed_cur = 0
                    d = zlib.decompressobj(16 + zlib.MAX_WBITS)
    if total_read == 0:
        # 0 字节文件(例如全坏单成员被截到 0):无内容,不算损坏
        return
    if member_out or fed_cur:
        # 末尾成员没走到 eof:整段作废,一行明文都不吐。fed_cur > 0 也算
        # ——新成员的头只写了几字节时 zlib 既不报错也不出明文,光看
        # member_out 会把这段残缺头当成完好文件放过;留着它,下一轮
        # 追加在它后面,再读时 zlib 报错,截尾会把后面的完好成员截掉
        raise _CorruptGzipTail(member_start)


def iter_daily_gzip_lines(path: Path) -> Iterator[bytes]:
    """逐完整行(不含 ``\\n``)产出;末尾成员残缺记 WARNING 后停止本
    文件后续,前面已完整成员的行全部产出。"""
    buf = b""
    try:
        for chunk in _iter_gzip_chunks(path):
            buf += chunk
            # 线性拆行(修批 2 P1-1):修前 `line, buf = buf[:nl],
            # buf[nl + 1:]` 逐行切片,每次把剩余整块拷一遍,平方级
            # (评审实测 6 万行 18.25 秒,线性 0.02 秒)。split 一次
            # 切完,末段(无换行的尾行)留回 buf——语义同修前:末行
            # 无换行符就忽略,跨块拼出完整行,空行照产 b""
            if b"\n" not in buf:
                continue
            parts = buf.split(b"\n")
            buf = parts.pop()
            yield from parts
    except _CorruptGzipTail as exc:
        logger.warning("dns-obs: %s has a corrupt gzip tail after byte %d; "
                       "ignoring the incomplete member", path, exc.good_end)


def truncate_corrupt_gzip_tail(path: Path) -> int:
    """逐成员扫描;末尾有不完整残缺成员就 os.truncate 截掉并返回截去
    的字节数(截掉残缺尾后,后续追加的新 gzip 成员才能被 gzip.open
    读到)。文件不存在或完整无损返回 0。"""
    try:
        size = path.stat().st_size
    except FileNotFoundError:
        return 0
    good_end = size
    try:
        for _ in _iter_gzip_chunks(path):
            pass
        return 0  # 完整无损
    except _CorruptGzipTail as exc:
        good_end = exc.good_end
    if good_end >= size:
        return 0
    os.truncate(path, good_end)
    return size - good_end


def _fsync_dir(path: Path) -> None:
    """目录 fsync(建新文件后的落盘保险;失败不致命)。"""
    try:
        fd = os.open(path, os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        os.close(fd)


def _append_gzip_member(daily_path: Path, payload: bytes) -> int:
    """先截 daily_path 可能残缺的末尾段,再把 payload 压成一个独立
    gzip 成员追加并 fsync(首次建文件连带 fsync 父目录)。
    返回写入的 gzip 成员字节数。"""
    truncate_corrupt_gzip_tail(daily_path)
    existed = daily_path.exists()
    before = daily_path.stat().st_size if existed else 0
    with open(daily_path, "ab") as fh:
        with gzip.GzipFile(fileobj=fh, mode="wb") as gz:
            gz.write(payload)
        fh.flush()
        os.fsync(fh.fileno())
        after = fh.tell()
    if not existed:
        _fsync_dir(daily_path.parent)
    return after - before


class RoundRowWriter:
    """一轮解析记录的明文临时文件写手。

    临时文件 ``dns-<day_ymd>.ndjson.<round_id>.tmp``(obs_root 下);
    每写满 flush_every 行自动 flush + fsync;commit() 把整份明文压成
    一个独立 gzip 成员追加到当天按天文件并删临时文件——多段 gzip
    设计让每轮追加互不重写历史字节(证据永不灭失)。"""

    def __init__(
        self,
        obs_root: Path,
        day_ymd: str,
        round_id: str,
        *,
        flush_every: int = DEFAULT_FLUSH_EVERY,
    ) -> None:
        if not re.fullmatch(r"\d{8}", day_ymd):
            raise ValueError(f"day_ymd must be YYYYMMDD, got {day_ymd!r}")
        if ROUND_ID_RE.fullmatch(round_id) is None:
            raise ValueError(f"round_id must be YYYYMMDD-HHMMSS, got {round_id!r}")
        self._obs_root = obs_root
        self._day_ymd = day_ymd
        self._round_id = round_id
        self._flush_every = max(1, flush_every)
        self._tmp_path = obs_root / f"dns-{day_ymd}.ndjson.{round_id}.tmp"
        self._daily_path = obs_root / f"dns-{day_ymd}.ndjson.gz"
        self._fh = None
        self._rows = 0
        self._since_flush = 0
        self._committed = False

    @property
    def tmp_path(self) -> Path:
        return self._tmp_path

    @property
    def daily_path(self) -> Path:
        return self._daily_path

    @property
    def row_count(self) -> int:
        return self._rows

    def write_row(self, row: Mapping[str, Any]) -> None:
        if self._committed:
            raise RuntimeError("commit() already called on this writer")
        if self._fh is None:
            self._obs_root.mkdir(parents=True, exist_ok=True)
            self._fh = open(self._tmp_path, "ab")
        self._fh.write(serialize_row(row) + b"\n")
        self._rows += 1
        self._since_flush += 1
        if self._since_flush >= self._flush_every:
            self.flush()

    def flush(self) -> None:
        if self._fh is not None:
            self._fh.flush()
            os.fsync(self._fh.fileno())
            self._since_flush = 0

    def commit(self) -> tuple[Path, int]:
        """收口:flush+fsync;0 行删临时文件返回 (daily_path, 0);
        否则压成一个独立 gzip 成员追加(见 _append_gzip_member),确认
        落盘后删临时文件。幂等防二次 commit。"""
        if self._committed:
            raise RuntimeError("commit() already called on this writer")
        self._committed = True
        self.flush()
        if self._fh is not None:
            self._fh.close()
            self._fh = None
        if self._rows == 0:
            self._tmp_path.unlink(missing_ok=True)
            return self._daily_path, 0
        payload = self._tmp_path.read_bytes()
        gzip_bytes = _append_gzip_member(self._daily_path, payload)
        self._tmp_path.unlink(missing_ok=True)
        return self._daily_path, gzip_bytes

    def close_without_commit(self) -> None:
        """仅关句柄不删临时文件(模拟崩溃场景测试用)。"""
        self.flush()
        if self._fh is not None:
            self._fh.close()
            self._fh = None


def recover_orphan_tmps(obs_root: Path) -> list[RecoveredTmp]:
    """启动崩溃回收:扫全部 ``dns-*.ndjson.*.tmp`` 临时文件,按文件名
    排序逐个把「最后一条完整换行之前」的行接回当天按天文件,残段
    丢弃并计数,临时文件删除。只做文件回收,**不伪造记账行**(崩溃轮
    没写记账行,它的行折进索引时 done_round_key=0,不换「当前」)。
    obs_root 不存在直接返回 [](不主动建目录)。"""
    if not obs_root.is_dir():
        return []
    recovered: list[RecoveredTmp] = []
    matches: list[tuple[re.Match[str], Path]] = []
    for name in sorted(os.listdir(obs_root)):
        m = TMP_FILE_RE.fullmatch(name)
        if m is not None:
            matches.append((m, obs_root / name))
    for m, tmp_path in matches:
        day_ymd, round_id = m.group(1), m.group(2)
        data = tmp_path.read_bytes()
        last_nl = data.rfind(b"\n")
        if last_nl < 0:
            # 连一行都没写完:整文件皆残段
            rows = 0
            dropped = len(data)
            payload = b""
        else:
            keep = data[:last_nl + 1]
            dropped = len(data) - (last_nl + 1)
            payload = keep
            rows = sum(1 for ln in keep.split(b"\n") if ln.strip())
        daily_path = obs_root / f"dns-{day_ymd}.ndjson.gz"
        if rows == 0:
            # 连一行完整行都没有:直接删临时文件、不碰按天文件——凭空
            # 写出 40 字节空 .gz 会破坏「目录无按天文件 = 首次部署」的
            # D3 判据(评审 P1-2)
            tmp_path.unlink(missing_ok=True)
            logger.warning(
                "dns-obs: recovered orphan tmp %s (0 complete rows, "
                "%d trailing bytes dropped, daily file untouched)",
                tmp_path.name, dropped)
            recovered.append(RecoveredTmp(
                tmp_name=tmp_path.name, day_ymd=day_ymd, round_id=round_id,
                rows=0, dropped_tail_bytes=dropped, gzip_bytes=0))
            continue
        try:
            gzip_bytes = _append_gzip_member(daily_path, payload)
            tmp_path.unlink(missing_ok=True)
        except OSError as exc:
            logger.warning("dns-obs: failed to recover orphan tmp %s: %s",
                           tmp_path, exc)
            continue
        logger.warning(
            "dns-obs: recovered orphan tmp %s (%d rows into %s, "
            "%d trailing bytes dropped)", tmp_path.name, rows,
            daily_path.name, dropped)
        recovered.append(RecoveredTmp(
            tmp_name=tmp_path.name, day_ymd=day_ymd, round_id=round_id,
            rows=rows, dropped_tail_bytes=dropped, gzip_bytes=gzip_bytes))
    return recovered


# ── E. 名单文件与记账文件 ─────────────────────────────────────


def write_names_file(obs_root: Path, round_id: str,
                     names: Iterable[str]) -> Path:
    """规范化、去重、字典序排序后写入 names-<round_id>.txt.gz。
    先写同目录 .tmp + fsync,再 os.replace 原子换名。"""
    if ROUND_ID_RE.fullmatch(round_id) is None:
        raise ValueError(f"round_id must be YYYYMMDD-HHMMSS, got {round_id!r}")
    unique = sorted({n for n in (_keys.normalize_domain(x) for x in names)
                     if n is not None})
    obs_root.mkdir(parents=True, exist_ok=True)
    final = obs_root / f"names-{round_id}.txt.gz"
    tmp = obs_root / f"names-{round_id}.txt.gz.tmp"
    payload = b"".join((n + "\n").encode("utf-8") for n in unique)
    with open(tmp, "wb") as fh:
        with gzip.GzipFile(fileobj=fh, mode="wb") as gz:
            gz.write(payload)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, final)
    _fsync_dir(obs_root)
    return final


def read_names_file(path: Path) -> list[str]:
    """读取 names-*.txt.gz,返回去空行后的名字列表。"""
    with gzip.open(path, "rb") as gz:
        data = gz.read()
    return [ln.decode("utf-8") for ln in data.split(b"\n") if ln.strip()]


def latest_names_file(obs_root: Path) -> Path | None:
    """按文件名中的 round_id 字典序返回最新一份 names-*.txt.gz;
    无则 None。"""
    best: tuple[str, Path] | None = None
    if not obs_root.is_dir():
        return None
    for name in os.listdir(obs_root):
        m = NAMES_FILE_RE.fullmatch(name)
        if m is None:
            continue
        rid = m.group(1)
        if best is None or rid > best[0]:
            best = (rid, obs_root / name)
    return None if best is None else best[1]


_ROUND_RECORD_FIELDS = (
    "round_id", "started_at", "finished_at", "state", "duration_s",
    "skip_reason", "attempts", "resolver_name", "resolver_version",
    "config_summary", "names_total", "names_reached", "names_unreached",
    "answered", "nxdomain", "nodata", "servfail", "timeout", "rows",
    "file", "file_bytes",
)


def make_round_record(
    *,
    round_id: str,
    started_at: str,
    finished_at: str,
    state: str,
    duration_s: int | float,
    skip_reason: str | None = None,
    attempts: list[dict[str, Any]] | None = None,
    resolver_name: str | None = None,
    resolver_version: str | None = None,
    config_summary: dict[str, Any] | None = None,
    names_total: int = 0,
    names_reached: int = 0,
    names_unreached: int = 0,
    answered: int = 0,
    nxdomain: int = 0,
    nodata: int = 0,
    servfail: int = 0,
    timeout: int = 0,
    rows: int = 0,
    file: str | None = None,
    file_bytes: int = 0,
) -> dict[str, Any]:
    """构造并校验一条记账记录,补齐全部 21 个字段。"""
    if ROUND_ID_RE.fullmatch(round_id) is None:
        raise ValueError(f"round_id must be YYYYMMDD-HHMMSS, got {round_id!r}")
    if state not in ROUND_STATES:
        raise ValueError(f"state must be one of {sorted(ROUND_STATES)}, "
                         f"got {state!r}")
    parse_utc_ts(started_at)
    parse_utc_ts(finished_at)
    if isinstance(duration_s, bool) or not isinstance(duration_s, (int, float)) \
            or not math.isfinite(duration_s):
        # bool 是 int 子类、NaN/Inf 写进 JSON 行就是非法 JSON,都拒
        raise ValueError(f"duration_s must be a finite int/float, "
                         f"got {duration_s!r}")
    if duration_s < 0:
        raise ValueError(f"duration_s must be >= 0, got {duration_s!r}")
    if state == "skipped" and (
            not isinstance(skip_reason, str) or skip_reason.strip() == ""):
        raise ValueError("state 'skipped' requires a non-empty skip_reason")
    record = {
        "round_id": round_id,
        "started_at": started_at,
        "finished_at": finished_at,
        "state": state,
        "duration_s": duration_s,
        "skip_reason": skip_reason,
        "attempts": list(attempts) if attempts else [],
        "resolver_name": resolver_name,
        "resolver_version": resolver_version,
        "config_summary": dict(config_summary) if config_summary else {},
        "names_total": names_total,
        "names_reached": names_reached,
        "names_unreached": names_unreached,
        "answered": answered,
        "nxdomain": nxdomain,
        "nodata": nodata,
        "servfail": servfail,
        "timeout": timeout,
        "rows": rows,
        "file": file,
        "file_bytes": file_bytes,
    }
    assert set(record) == set(_ROUND_RECORD_FIELDS)
    return record


def append_round_record(obs_root: Path,
                        record: Mapping[str, Any]) -> dict[str, Any]:
    """校验并只追加一行到 obs_root/rounds.ndjson(flush + fsync)。"""
    norm = make_round_record(**dict(record))
    obs_root.mkdir(parents=True, exist_ok=True)
    line = json.dumps(norm, ensure_ascii=False, allow_nan=False,
                      separators=(",", ":")).encode("utf-8") + b"\n"
    path = obs_root / ROUNDS_FILENAME
    existed = path.exists()
    with open(path, "ab") as fh:
        fh.write(line)
        fh.flush()
        os.fsync(fh.fileno())
    if not existed:
        _fsync_dir(obs_root)
    return norm


def read_rounds(obs_root: Path) -> tuple[list[dict[str, Any]], int]:
    """读取全部合法记账行;损坏行记 WARNING 跳过并计数,返回
    (records, corrupt_count)。文件不存在返回 ([], 0)。"""
    path = obs_root / ROUNDS_FILENAME
    if not path.is_file():
        return [], 0
    records: list[dict[str, Any]] = []
    corrupt = 0
    with open(path, "rb") as fh:
        for raw in fh:
            line = raw.strip()
            if not line:
                continue
            try:
                obj = json.loads(line.decode("utf-8"))
                records.append(make_round_record(**obj))
            except (ValueError, TypeError, KeyError,
                    json.JSONDecodeError, UnicodeDecodeError) as exc:
                corrupt += 1
                logger.warning("dns-obs: corrupt round record skipped "
                               "in %s: %s", path, exc)
    return records, corrupt


def round_to_status_summary(record: Mapping[str, Any]) -> dict[str, Any]:
    """投影成 /api/db-status 的 resolver.last_round 12 键字典。"""
    return {
        "round_id": record["round_id"],
        "state": record["state"],
        "finished_at": record["finished_at"],
        "names_total": record["names_total"],
        "names_reached": record["names_reached"],
        "answered": record["answered"],
        "nxdomain": record["nxdomain"],
        "nodata": record["nodata"],
        "servfail": record["servfail"],
        "timeout": record["timeout"],
        "rows": record["rows"],
        "duration_s": record["duration_s"],
    }


# ── F. 内存索引 DnsObsIndex 与 dns-index 守护线程 ─────────────


def _cutoff_for(now_utc: datetime, window_days: int) -> tuple[str, int]:
    """窗口边界(统一写死,避免差 1 天):含今天共 window_days 个自然日;
    返回 (cutoff_day 的 YYYYMMDD, cutoff_ts_off)。"""
    if now_utc.tzinfo is None:
        now_utc = now_utc.replace(tzinfo=timezone.utc)
    else:
        now_utc = now_utc.astimezone(timezone.utc)
    cutoff_day = now_utc.date() - timedelta(days=window_days - 1)
    if cutoff_day <= date(2020, 1, 1):
        # 窗口起点早于打包基准 2020-01-01 的(合法窗口上限 3650 天
        # 时会发生):钳到基准日(offset 1),所有合法记录都落在窗口
        # 内;否则 parse_utc_ts 对基准前时刻抛 ValueError,把折盘线
        # 程永久打成 error 态(评审 P1-3)
        return "20200101", 1
    cutoff_ts_off = parse_utc_ts(
        cutoff_day.isoformat() + "T00:00:00Z")
    return cutoff_day.strftime("%Y%m%d"), cutoff_ts_off


def _done_rk_for_ts(done_starts: list[int],
                    done_intervals: list[tuple[int, int, int, str]],
                    ts_off: int) -> int:
    """bisect 查 ts_off 落在哪个完成轮区间 [start, end];相接时选后一轮;
    无命中返回 0。"""
    idx = bisect.bisect_right(done_starts, ts_off) - 1
    if idx < 0:
        return 0
    start, end, rk, _finished_at = done_intervals[idx]
    if start <= ts_off <= end:
        return rk
    return 0


class DnsObsIndex:
    """滚动窗口内存索引与 ``dns-index`` 后台守护线程。

    内部状态字段全部下划线开头(词汇守卫:禁 ``self.state = ...``);
    "state" 只出现在返回给调用方 / API 的字典键里。
    折盘在本地临时字典上做,折完拿锁一次性换引用——查询线程随时可读
    旧态或 "loading",折盘期间不长占锁。"""

    def __init__(
        self,
        *,
        data_dir: Path | None = None,
        window_days: int | None = None,
        now_fn: Callable[[], datetime] | None = None,
        evict_interval_s: float = EVICT_INTERVAL_S,
        on_load_hook: Callable[[], None] | None = None,  # 仅测试同步用
        rev_compact_threshold_bytes: int = DEFAULT_REV_COMPACT_THRESHOLD_BYTES,
    ) -> None:
        if isinstance(rev_compact_threshold_bytes, bool) \
                or not isinstance(rev_compact_threshold_bytes, int) \
                or rev_compact_threshold_bytes < 0:
            raise ValueError(
                f"rev_compact_threshold_bytes must be a non-negative int, "
                f"got {rev_compact_threshold_bytes!r}")
        self._data_dir = data_dir
        self._window_days = window_days if window_days is not None \
            else window_days_from_env()
        self._now_fn = now_fn if now_fn is not None \
            else (lambda: datetime.now(timezone.utc))
        self._evict_interval_s = evict_interval_s
        self._on_load_hook = on_load_hook
        self._lock = threading.RLock()
        # 孤儿回收完成事件(#1049 D3 写手次序,D2 评审备忘 2):dns-round
        # 调度线程起跑前必须等它,防止启动回收把正在写的 .tmp 当孤儿
        # 临时文件收走。load_window 的 finally 里也补一次 set——折盘异常
        # 时等待方不能永久阻塞。
        self._orphan_recovery_done = threading.Event()
        # 折盘/提交互斥锁(评审 P2-9):load_window 折盘全程持有,
        # commit_round 也拿它再拿 _lock;锁序固定 互斥锁 → _lock,
        # 其余方法只拿 _lock,不会死锁
        self._fold_lock = threading.Lock()
        self._index_state: str = "loading"
        self._by_name: dict[str, dict[str, int]] = {}
        # 行级解析器按名快照(#1051 D5):每个域名记最新一行
        # (ts_off, resolver),供 query_name 顶层带出、STIX 导出写
        # x_ipradar_resolver;不动打包整数格式与反向表。驱逐按
        # last_ts 切,只要该名还有任一条目留在 _by_name,最大 ts_off
        # 必属于存活条目,不会留过期解析器名
        self._resolver_by_name: dict[str, tuple[int, str]] = {}
        self._entry_count: int = 0   # 增量维护,stats() O(1)
        # 反向表(R1b):地址反向拆 IPv4 / IPv6 两张,严格「IPv4 与 IPv6
        # 分开」——连 ::ffff:x.x.x.x(AAAA)与 x.x.x.x(A)也在存储与查
        # 询两头隔离;紧凑摆法补查时 IPv4 固定查 make_entry_key("A", 0,
        # addr)、IPv6 固定查 make_entry_key("AAAA", 0, addr),每个
        # (地址, 名字)与正向条目一一对应。完整摆法存
        # list[tuple[str, int]](按名字升序),紧凑摆法与别名表存
        # list[str](恒不存打包整数)。
        self._by_ipv4: dict[str, list[Any]] = {}
        self._by_ipv6: dict[str, list[Any]] = {}
        self._by_cname: dict[str, list[str]] = {}
        self._rev_addr_pairs: int = 0    # _by_ipv4 + _by_ipv6 对数,增量维护
        self._rev_cname_pairs: int = 0   # _by_cname 对数,增量维护
        self._rev_compact: bool = False  # 地址反向表是否处于紧凑摆法
        self._rev_compact_threshold_bytes = rev_compact_threshold_bytes
        self._current_round_key: int = 0
        self._last_round_at: str | None = None
        self._last_round_summary: dict[str, Any] | None = None
        self._last_names_set: frozenset[str] = frozenset()
        self._thread: threading.Thread | None = None
        self._stop_event: threading.Event | None = None

    # ── 折盘 ──

    def load_window(self, *, now_utc: datetime | None = None) -> None:
        """把最近窗口的按天文件折进内存(可在后台线程调,也可单测同步
        调)。第 1 步先回收孤儿临时文件;第 2 步读记账文件;第 3 步逐
        行折窗口内按天文件;第 4 步读最新名单;第 5 步拿锁原子换引用。
        全程持有折盘/提交互斥锁(评审 P2-9):on_load_hook 也是折盘的
        一部分,在锁内调,保住「折盘期间 commit_round 被挡住」的语义。"""
        if now_utc is None:
            now_utc = self._now_fn()
        root = obs_dir(self._data_dir)
        with self._fold_lock:
            # try/except 整段在互斥锁内(修批 2 P2-2):修前异常切
            # "error" 落在锁外,并发 commit_round 可在释放互斥锁到写
            # "error" 之间把状态改成 "ready" 又被盖回 "error"。锁序
            # 仍严格 互斥锁 → _lock,无死锁
            try:
                if self._on_load_hook is not None:
                    self._on_load_hook()
                self._load_window_inner(root, now_utc)
            except Exception:
                logger.exception("dns-index: failed to load window from %s",
                                 root)
                with self._lock:
                    self._index_state = "error"
            finally:
                # 孤儿回收已完成(成功或折盘异常都不该让 dns-round 永等)
                self._orphan_recovery_done.set()

    def _load_window_inner(self, root: Path, now_utc: datetime) -> None:
        cutoff_ymd, cutoff_ts_off = _cutoff_for(now_utc, self._window_days)
        # 第 1 步:崩溃遗留的临时文件先接回当天文件
        recover_orphan_tmps(root)
        # 孤儿回收完成(D3 写手次序:dns-round 等这一刻过后才建写手)
        self._orphan_recovery_done.set()
        # 第 2 步:记账文件 → 完成轮区间表与末轮摘要
        rounds, _corrupt = read_rounds(root)
        last_summary = round_to_status_summary(rounds[-1]) if rounds else None
        # finished_at 进元组:排序后 current_rk 与 last_round_at 同取
        # 末项,不再被记账行写入顺序错配(评审 P2-5)
        done_intervals: list[tuple[int, int, int, str]] = []
        for r in rounds:
            if r["state"] not in FINISHED_ROUND_STATES:
                continue
            start_off = parse_utc_ts(r["started_at"])
            end_off = max(start_off, parse_utc_ts(r["finished_at"]))
            done_intervals.append(
                (start_off, end_off, start_off, r["finished_at"]))
        done_intervals.sort(key=lambda t: (t[0], t[1]))
        done_starts = [t[0] for t in done_intervals]
        current_rk = done_intervals[-1][2] if done_intervals else 0
        last_round_at = done_intervals[-1][3] if done_intervals else None
        # 第 3 步:折窗口内按天文件(日期升序)
        new_by_name: dict[str, dict[str, int]] = {}
        new_resolver_by_name: dict[str, tuple[int, str]] = {}
        new_by_ipv4: dict[str, list[Any]] = {}
        new_by_ipv6: dict[str, list[Any]] = {}
        new_by_cname: dict[str, list[str]] = {}
        new_entry_count = 0
        new_rev_addr_pairs = 0
        new_rev_cname_pairs = 0
        # 字符串对象复用(R1b,对齐设计稿探针口径):同一域名串在 30 天
        # 文件里重复出现几百次,经 name_pool 归一成同一 str 对象供四张
        # 表与第 4 步 last_names 共用,省掉约 12–15 MB 重复域名串;折完
        # 随局部变量自然释放
        name_pool: dict[str, str] = {}
        # 解析器名串池(#1051 D5):"unbound" 等重复串折盘期间只存一份
        resolver_pool: dict[str, str] = {}
        if root.is_dir():
            daily_names = sorted(
                n for n in os.listdir(root)
                if (m := DAILY_FILE_RE.fullmatch(n)) is not None
                and m.group(1) >= cutoff_ymd)
            for name in daily_names:
                path = root / name
                bad = 0
                for raw_line in iter_daily_gzip_lines(path):
                    if not raw_line.strip():
                        continue
                    try:
                        row = parse_row_line(raw_line)
                    except ValueError as exc:
                        bad += 1
                        logger.warning("dns-obs: bad row skipped in %s: %s",
                                       path, exc)
                        continue
                    ts_off = parse_utc_ts(row["ts"])
                    if ts_off < cutoff_ts_off:
                        continue  # 滑出窗口的行不进索引
                    done_rk = _done_rk_for_ts(done_starts, done_intervals,
                                              ts_off)
                    row["name"] = name_pool.setdefault(row["name"],
                                                       row["name"])
                    # 地址串不进池(评审 P2-1):ipaddress 规范化出的压缩
                    # 形每次都是新串,池化了也没有第二个使用者,折盘期间
                    # 白占约 25–30 MB;只有 CNAME 目标域名会同时进正向表
                    # 与别名反向表,值得复用
                    if row["rtype"] == "CNAME" and row["value"] is not None:
                        row["value"] = name_pool.setdefault(row["value"],
                                                            row["value"])
                    row["resolver"] = resolver_pool.setdefault(
                        row["resolver"], row["resolver"])
                    a_fwd, a_addr, a_cname = self._merge_row_into(
                        new_by_name, new_by_ipv4, new_by_ipv6, new_by_cname,
                        row, ts_off, done_rk,
                        resolver_by_name=new_resolver_by_name)
                    new_entry_count += a_fwd
                    new_rev_addr_pairs += a_addr
                    new_rev_cname_pairs += a_cname
                if bad:
                    logger.warning("dns-obs: %d bad row(s) skipped in %s",
                                   bad, path)
        # 第 4 步:最新名单文件 → 名字集合(复用已折名字的字符串对象)
        last_names: frozenset[str] = frozenset()
        names_path = latest_names_file(root)
        if names_path is not None:
            last_names = frozenset(
                name_pool.get(n, n) for n in read_names_file(names_path))
        # 第 4.5 步(R1b):反向表内存估算与摆法切换——在拿 _lock 之前
        # 在本地字典上做,锁内只做 O(1) 换引用。估算公式与切法二稿正向
        # 表同款:对数 × 实测每对字节(design.md §2.2 探针口径)。
        est_full = new_rev_addr_pairs * REV_ADDR_BYTES_PER_PAIR_FULL \
            + new_rev_cname_pairs * REV_CNAME_BYTES_PER_PAIR
        if est_full > self._rev_compact_threshold_bytes:
            # 就地降级:每个地址桶替换为 [名字](原序保持、逐桶释放旧
            # 元组列表);对数不变,只是表示变紧凑
            for rev_map in (new_by_ipv4, new_by_ipv6):
                for addr, lst in rev_map.items():
                    rev_map[addr] = [n for n, _ in lst]
            new_compact = True
            # 与 reverse_stats() 同口径:地址对、别名对分开相乘,免得日
            # 后单改一个每对字节常量时两处估算漂移(评审 P2-5)
            est_after = new_rev_addr_pairs * REV_ADDR_BYTES_PER_PAIR_COMPACT \
                + new_rev_cname_pairs * REV_CNAME_BYTES_PER_PAIR
            logger.warning(
                "dns-obs: reverse addr table switched to compact layout "
                "(estimated %d bytes > threshold %d; compact estimate "
                "%d bytes; %d addr pairs, %d alias pairs)",
                est_full, self._rev_compact_threshold_bytes, est_after,
                new_rev_addr_pairs, new_rev_cname_pairs)
        else:
            new_compact = False
            logger.info(
                "dns-obs: reverse tables loaded (layout=full, estimated "
                "%d bytes, threshold %d; %d addr pairs, %d alias pairs)",
                est_full, self._rev_compact_threshold_bytes,
                new_rev_addr_pairs, new_rev_cname_pairs)
        # 第 5 步:原子换引用(O(1) 引用与计数替换,不再在锁内跑
        # sum(len(v) ...)——计数在折盘循环里增量累加)
        with self._lock:
            self._by_name = new_by_name
            self._resolver_by_name = new_resolver_by_name
            self._entry_count = new_entry_count
            self._by_ipv4 = new_by_ipv4
            self._by_ipv6 = new_by_ipv6
            self._by_cname = new_by_cname
            self._rev_addr_pairs = new_rev_addr_pairs
            self._rev_cname_pairs = new_rev_cname_pairs
            self._rev_compact = new_compact
            self._current_round_key = current_rk
            self._last_round_at = last_round_at
            self._last_round_summary = last_summary
            self._last_names_set = last_names
            self._index_state = "ready"

    @staticmethod
    def _merge_row_into(
        by_name: dict[str, dict[str, int]],
        by_ipv4: dict[str, list[Any]],
        by_ipv6: dict[str, list[Any]],
        by_cname: dict[str, list[str]],
        row: Mapping[str, Any],
        ts_off: int,
        done_rk: int,
        *,
        rev_compact: bool = False,
        resolver_by_name: dict[str, tuple[int, str]] | None = None,
    ) -> tuple[int, int, int]:
        """合并一行进正向表与反向表(R1b);返回 ``(added_fwd,
        added_addr, added_cname)``,各项为 0 或 1,供冷折与在线提交
        O(1) 累加 ``_entry_count`` / ``_rev_addr_pairs`` /
        ``_rev_cname_pairs``。

        反向过滤口径(design.md §5.2):仅 ``rcode == 0`` 且 ``value``
        非空的 A / AAAA 行进地址反向表,仅同类 CNAME 行进别名反向表;
        NXDOMAIN 与 nodata 绝不进反向表。地址反向表按名字升序存储,
        完整摆法原地覆写打包整数(同 (名字, 地址) 跨 30 天会折进几十
        次,绝不做无去重 append);紧凑摆法与别名表仅在新增正向条目时
        有序去重插入。
        """
        name = row["name"]
        bucket = by_name.get(name)
        if bucket is None:
            bucket = {}
            by_name[name] = bucket
        entry_key = make_entry_key(row["rtype"], row["rcode"], row["value"])
        old = bucket.get(entry_key)
        if old is None:
            packed = pack_entry(
                first_ts=ts_off, last_ts=ts_off, done_round_key=done_rk,
                observations=1, ttl=row["ttl"])
            bucket[entry_key] = packed
            added_fwd = 1
        else:
            packed = merge_packed_entry(old, ts_off, row["ttl"], done_rk)
            bucket[entry_key] = packed
            added_fwd = 0
        # 行级解析器按名快照(#1051 D5):在反向过滤之前记,任何
        # rtype/rcode 的行都可能带 resolver。>= 保证乱序旧行绝不覆盖
        # 新行;同秒行冷折与 commit_round 按同一文件顺序得到同结果
        if resolver_by_name is not None:
            res_name = row.get("resolver")
            if res_name:
                prev = resolver_by_name.get(name)
                if prev is None or ts_off >= prev[0]:
                    resolver_by_name[name] = (ts_off, res_name)
        # R1b hook: reverse index (ip -> name) inserts here
        rcode = row["rcode"]
        value = row["value"]
        if rcode != 0 or not value:
            return (added_fwd, 0, 0)
        rtype = row["rtype"]
        if rtype in ("A", "AAAA"):
            # 紧凑摆法只在新增正向条目时插反向(任务书 §8 第 7 条);
            # 重复观测无新增时提前返回,省一次地址规范化与查表,也不
            # 会塞进空列表(评审 P2-3)。完整摆法不能提前返回:还要
            # 原地覆写打包整数刷新 last_seen / observations / ttl
            if rev_compact and not added_fwd:
                return (added_fwd, 0, 0)
            # 写入口规范化一次(读入口 names_for_address 也做):免得手
            # 写或旧文件里的地址写法不统一时两头对不上;规范化失败的行
            # 照旧进正向表、不进反向表
            try:
                norm_addr = ipaddress.ip_address(value).compressed
            except ValueError:
                logger.warning("dns-obs: reverse index skipped row with "
                               "unparseable %s value %r", rtype, value)
                return (added_fwd, 0, 0)
            rev_map = by_ipv4 if rtype == "A" else by_ipv6
            lst = rev_map.get(norm_addr)
            if lst is None:
                lst = []
                rev_map[norm_addr] = lst
            if rev_compact:
                # 紧凑摆法不存打包整数,只在新增正向条目时有序去重插入
                if added_fwd:
                    i = bisect.bisect_left(lst, name)
                    if i >= len(lst) or lst[i] != name:
                        lst.insert(i, name)
                        return (added_fwd, 1, 0)
                return (added_fwd, 0, 0)
            # 完整摆法有序 upsert (名字, 打包整数)
            if len(lst) == 1 and lst[0][0] == name:
                # 单元素快路:覆盖约 95% 独享地址
                lst[0] = (name, packed)
                return (added_fwd, 0, 0)
            i = bisect.bisect_left(lst, (name, -1))
            # 合法打包整数恒 > 0,哨兵 -1 保证精确命中或落到插入点
            if i < len(lst) and lst[i][0] == name:
                lst[i] = (name, packed)
                return (added_fwd, 0, 0)
            lst.insert(i, (name, packed))
            return (added_fwd, 1, 0)
        if rtype == "CNAME":
            # 别名反向表只在新增正向条目时插(同上,评审 P2-3);重复
            # 观测提前返回,不做查表也不建空桶
            if not added_fwd:
                return (added_fwd, 0, 0)
            # 别名反向表恒为 [名字](不存打包整数,读页时从正向表补查);
            # row["value"] 已经 validate_row 规范化(小写去尾点)
            lst = by_cname.get(value)
            if lst is None:
                lst = []
                by_cname[value] = lst
            if added_fwd:
                i = bisect.bisect_left(lst, name)
                if i >= len(lst) or lst[i] != name:
                    lst.insert(i, name)
                    return (added_fwd, 0, 1)
            return (added_fwd, 0, 0)
        return (added_fwd, 0, 0)

    # ── 在线提交(供未来 D3 每轮收口及 D2 单测)──

    def commit_round(
        self,
        rows: Iterable[Mapping[str, Any]],
        *,
        round_record: Mapping[str, Any],
        names_in_round: Iterable[str] | None = None,
        now_utc: datetime | None = None,
    ) -> None:
        """把一轮的行合并进索引(语义与冷折完全一致):完成轮
        (done/partial)按 started_at 写 done_round_key 并推进
        current;半截轮(cancelled/failed)按 0 合并、绝不推进 current;
        五种状态都刷新 last_round 摘要。行逐条过 validate_row、窗口外
        跳过,names_in_round 过域名规范化(评审 P2-9);与折盘互斥
        (_fold_lock 全程持有),折盘期间提交的轮不会被折盘末尾的
        整体换引用冲掉。"""
        state = round_record["state"]
        if state not in ROUND_STATES:
            raise ValueError(f"unknown round state {state!r}")
        if state in FINISHED_ROUND_STATES:
            rk = parse_utc_ts(round_record["started_at"])
        else:
            rk = 0
        if now_utc is None:
            now_utc = self._now_fn()
        _, cutoff_ts_off = _cutoff_for(now_utc, self._window_days)
        norm_names: frozenset[str] | None = None
        if names_in_round is not None:
            norm_names = frozenset(
                n for n in (_keys.normalize_domain(x) for x in names_in_round)
                if n is not None)
        skipped = 0
        # 校验阶段轻量字符串池(R1b):同一域名串在本轮/跨轮重复出现,
        # 归一成同一 str 对象再入表,免得索引里存同一域名的几百个副本
        name_pool: dict[str, str] = {}
        # 解析器名串池(#1051 D5,同 _load_window_inner 口径)
        resolver_pool: dict[str, str] = {}
        with self._fold_lock:   # 锁序固定:互斥锁 → _lock
            # 校验与窗口过滤在拿 _lock 之前做(修批 2 P2-1):评审实测
            # 15 万行纯校验 3.36 秒、合并只 0.21 秒,持读锁校验会把
            # D3 每天提交变成堵死全部读接口的几秒~十几秒;校验好一批
            # 再短持 _lock 合并
            validated: list[tuple[dict[str, Any], int]] = []
            for row in rows:
                try:
                    vrow = validate_row(row)
                except ValueError:
                    skipped += 1
                    continue
                ts_off = parse_utc_ts(vrow["ts"])
                if ts_off < cutoff_ts_off:
                    skipped += 1
                    continue
                vrow["name"] = name_pool.setdefault(vrow["name"],
                                                    vrow["name"])
                # 地址串不进池(评审 P2-1,同 _load_window_inner 口径):
                # ipaddress 规范化串无第二使用者,池化白占内存
                if vrow["rtype"] == "CNAME" and vrow["value"] is not None:
                    vrow["value"] = name_pool.setdefault(vrow["value"],
                                                         vrow["value"])
                vrow["resolver"] = resolver_pool.setdefault(
                    vrow["resolver"], vrow["resolver"])
                validated.append((vrow, ts_off))
            with self._lock:
                added = 0
                addr_added = 0
                cname_added = 0
                for vrow, ts_off in validated:
                    a_fwd, a_addr, a_cname = self._merge_row_into(
                        self._by_name, self._by_ipv4, self._by_ipv6,
                        self._by_cname, vrow, ts_off, rk,
                        rev_compact=self._rev_compact,
                        resolver_by_name=self._resolver_by_name)
                    added += a_fwd
                    addr_added += a_addr
                    cname_added += a_cname
                self._entry_count += added
                self._rev_addr_pairs += addr_added
                self._rev_cname_pairs += cname_added
                if state in FINISHED_ROUND_STATES:
                    self._current_round_key = rk
                    self._last_round_at = round_record["finished_at"]
                self._last_round_summary = round_to_status_summary(round_record)
                if norm_names is not None:
                    self._last_names_set = norm_names
                if self._index_state == "loading":
                    self._index_state = "ready"
        if skipped:
            logger.warning("dns-obs: commit_round skipped %d row(s) "
                           "(invalid or out of window)", skipped)
        self.evict_older_than(now_utc=now_utc)

    # ── 驱逐 ──

    def evict_older_than(self, *, now_utc: datetime | None = None) -> int:
        """驱逐所有 last_ts < 窗口驱逐线的条目,清空变空的名字桶,
        返回驱逐条数。反向表(R1b)由正向驱逐循环驱动精确删除:删除
        正向条目那一刻,地址/CNAME 目标在 entry_key 里(parse_entry_key
        一次),不重算整表、不独立扫反向表、绝不二次解包打包整数。
        多元素共享地址桶把待删名字按地址收进 dead_* 集合,循环结束后
        每个受影响桶只做一次列表推导过滤(自动保持字典序);单元素桶
        直接在循环里 O(1) 删键。全程同一 _lock 临界区,三表时刻一致。
        """
        if now_utc is None:
            now_utc = self._now_fn()
        _, cutoff_ts_off = _cutoff_for(now_utc, self._window_days)
        evicted = 0
        with self._lock:
            dead_v4: dict[str, set[str]] = {}
            dead_v6: dict[str, set[str]] = {}
            dead_cname: dict[str, set[str]] = {}
            for name in list(self._by_name):
                bucket = self._by_name[name]
                for ek in list(bucket):
                    packed = bucket[ek]
                    _, last_ts, _rk, _obs, _ttl = unpack_entry(packed)
                    if last_ts < cutoff_ts_off:
                        del bucket[ek]
                        evicted += 1
                        rtype, rcode, value = parse_entry_key(ek)
                        # NXDOMAIN / nodata 本就不在反向表,跳过
                        if rcode != 0 or value is None:
                            continue
                        if rtype == "A" or rtype == "AAAA":
                            rev_map = self._by_ipv4 if rtype == "A" \
                                else self._by_ipv6
                            lst = rev_map.get(value)
                            if lst is None:
                                continue
                            if self._rev_compact:
                                single = len(lst) == 1 and lst[0] == name
                            else:
                                single = len(lst) == 1 \
                                    and lst[0][0] == name
                            if single:
                                del rev_map[value]
                                self._rev_addr_pairs -= 1
                            else:
                                dead = dead_v4 if rtype == "A" else dead_v6
                                dead.setdefault(value, set()).add(name)
                        elif rtype == "CNAME":
                            lst = self._by_cname.get(value)
                            if lst is None:
                                continue
                            if len(lst) == 1 and lst[0] == name:
                                del self._by_cname[value]
                                self._rev_cname_pairs -= 1
                            else:
                                dead_cname.setdefault(value, set()).add(name)
                if not bucket:
                    del self._by_name[name]
                    # 行级解析器快照同步删键(#1051 D5):防已驱逐域名
                    # 残留内存
                    self._resolver_by_name.pop(name, None)
            # 多元素桶一次性过滤(受影响桶才碰,热点共享地址删 500 条
            # 也只做一次列表推导,不是 500 次 del 搬移)
            for rev_map, dead in ((self._by_ipv4, dead_v4),
                                  (self._by_ipv6, dead_v6)):
                for value, names in dead.items():
                    lst = rev_map.get(value)
                    if lst is None:
                        continue
                    if self._rev_compact:
                        kept = [n for n in lst if n not in names]
                    else:
                        kept = [p for p in lst if p[0] not in names]
                    removed = len(lst) - len(kept)
                    if removed:
                        self._rev_addr_pairs -= removed
                        if kept:
                            lst[:] = kept
                        else:
                            del rev_map[value]
            for value, names in dead_cname.items():
                lst = self._by_cname.get(value)
                if lst is None:
                    continue
                kept = [n for n in lst if n not in names]
                removed = len(lst) - len(kept)
                if removed:
                    self._rev_cname_pairs -= removed
                    if kept:
                        lst[:] = kept
                    else:
                        del self._by_cname[value]
            self._entry_count -= evicted
        return evicted

    # ── 只读查询接口(供未来 D4 / D5 / R1b 与单测)──

    def query_name(
        self,
        name: str,
        *,
        in_evidence_store: bool = False,
        not_applicable: bool = False,
        history_limit: int | None = DEFAULT_HISTORY_LIMIT,
    ) -> dict[str, Any]:
        """七态判定(design.md §4.1 六态 + 第七态 error):
        not_applicable > loading > current/history > pending/not_in_scope;
        error = 折盘失败,如实暴露给 D4(界面)承接,不冒充
        not_in_scope / pending(评审 P2-3)。history_limit 传 None =
        历史不截断(评审 P2-7)。"""
        empty = {
            "name": name, "state": "", "last_round_at": None,
            "window_days": self._window_days, "total": 0,
            "history_total": 0, "records": [], "resolver": None,
        }
        if not_applicable:
            empty["state"] = "not_applicable"
            return empty
        with self._lock:
            if self._index_state == "loading":
                empty["state"] = "loading"
                return empty
            if self._index_state == "error":
                empty["state"] = "error"
                return empty
            norm = _keys.normalize_domain(name)
            bucket = self._by_name.get(norm) if norm is not None else None
            if bucket:
                current_rows: list[dict[str, Any]] = []
                # (last_ts_off, rec) 对:历史排序用解包出的整数,不把刚
                # 转好的字符串再 parse 回去(评审 P2-7)
                history_rows: list[tuple[int, dict[str, Any]]] = []
                cur_rk = self._current_round_key
                for ek, packed in bucket.items():
                    rtype, rcode, value = parse_entry_key(ek)
                    first, last, done_rk, obs, ttl = unpack_entry(packed)
                    rec = {
                        "rtype": rtype,
                        "value": value,
                        "rcode": rcode,
                        "ttl": ttl,
                        "first_seen": format_utc_ts(first),
                        "last_seen": format_utc_ts(last),
                        "observations": obs,
                        "current": bool(cur_rk != 0 and done_rk == cur_rk),
                    }
                    if rec["current"]:
                        current_rows.append(rec)
                    else:
                        history_rows.append((last, rec))
                current_rows.sort(
                    key=lambda r: (RTYPE_ORDER[r["rtype"]], r["value"] or "",
                                   r["rcode"]))
                history_rows.sort(
                    key=lambda t: (-t[0], RTYPE_ORDER[t[1]["rtype"]],
                                   t[1]["value"] or "", t[1]["rcode"]))
                total = len(current_rows) + len(history_rows)
                history_recs = [rec for _, rec in history_rows]
                out = {
                    "name": norm,
                    "state": "current" if current_rows else "history",
                    "last_round_at": self._last_round_at,
                    "window_days": self._window_days,
                    "total": total,
                    "history_total": len(history_recs),
                    "records": current_rows
                    + (history_recs if history_limit is None
                       else history_recs[:history_limit]),
                    # 最新一行行级解析器(#1051 D5);无记录名不会到这
                    "resolver": res_pair[1] if (res_pair :=
                                                self._resolver_by_name.get(norm))
                    is not None else None,
                }
                return out
            pending = (norm is not None and norm in self._last_names_set) \
                or in_evidence_store
            empty["name"] = norm if norm is not None else name
            empty["state"] = "pending" if pending else "not_in_scope"
            empty["last_round_at"] = self._last_round_at
            return empty

    def records_for_name(
        self, name: str,
    ) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        """返回 (current_rows, all_history_rows),不截历史(供未来 D5
        STIX 导出直接消费);索引未就绪或无记录返回 ([], [])。
        需要顶层 ``resolver`` 时请调 ``query_name(name,
        history_limit=None)``(#1051 D5)。"""
        full = self.query_name(name, history_limit=None)
        if full["state"] not in ("current", "history"):
            return [], []
        current = [r for r in full["records"] if r["current"]]
        history = [r for r in full["records"] if not r["current"]]
        return current, history

    def in_last_round_names(self, name: str) -> bool:
        """查规范化名字是否在最新一份名单文件的名字集合里。"""
        norm = _keys.normalize_domain(name)
        with self._lock:
            return norm is not None and norm in self._last_names_set

    def stats(self) -> dict[str, Any]:
        """O(1) 快照,不扫盘。"""
        with self._lock:
            return {
                "state": self._index_state,
                "window_days": self._window_days,
                "names": len(self._by_name),
                "entries": self._entry_count,
            }

    # ── 反向表读接口(R1b,供未来 R1c 端点与单测)──

    def _reverse_page(
        self,
        rev_map: dict[str, list[Any]],
        norm_key: str,
        rtype: str,
        *,
        offset: int,
        limit: int,
    ) -> tuple[int, list[tuple[str, int]], int]:
        """锁内切页(须已持 _lock 且 _index_state == "ready");返回
        ``(total, pairs, current_round_key)``。地址表完整摆法直接拷页;
        紧凑摆法与别名表(恒不存打包整数)用单次构造的 entry_key 从
        正向表补查(每页最多 limit 次内存字典查找,不读盘)。"""
        lst = rev_map.get(norm_key)
        if not lst:
            return 0, [], self._current_round_key
        total = len(lst)
        if offset >= total:
            return total, [], self._current_round_key
        page = lst[offset:offset + limit]
        cur_rk = self._current_round_key
        pairs: list[tuple[str, int]] = []
        if not self._rev_compact and rtype != "CNAME":
            pairs = list(page)   # 完整摆法:页内就是 (名字, 打包整数)
        else:
            ek = make_entry_key(rtype, 0, norm_key)
            # 紧凑摆法与别名表逐名补查正向表;正常路径下正向与反向同锁
            # 同步写驱,理论上必命中——万一将来改动把三表改得不同步,
            # 这里不能静默少返回(评审 P2-4):聚合计数,一次调用最多
            # 打一条 WARNING,照旧不抛异常不让查询崩
            missing = 0
            for n in page:
                bucket = self._by_name.get(n)
                packed = bucket.get(ek) if bucket is not None else None
                if packed is not None:
                    pairs.append((n, packed))
                else:
                    missing += 1
            if missing:
                logger.warning(
                    "dns-obs: reverse page for %s %r dropped %d of %d "
                    "name(s) whose forward entry is missing (forward and "
                    "reverse tables out of sync?)",
                    rtype, norm_key, missing, len(page))
        return total, pairs, cur_rk

    @staticmethod
    def _reverse_items(
        pairs: list[tuple[str, int]], cur_rk: int,
    ) -> list[dict[str, Any]]:
        """锁外解包组装(每条命中只解包一次),六键字典与 query_name
        的记录字段口径对齐——完整摆法与紧凑摆法返回逐字段完全相同,
        对 R1c 透明。"""
        items: list[dict[str, Any]] = []
        for n, packed in pairs:
            first, last, done_rk, o, ttl = unpack_entry(packed)
            items.append({
                "name": n,
                "first_seen": format_utc_ts(first),
                "last_seen": format_utc_ts(last),
                "observations": o,
                "ttl": ttl,
                "current": bool(cur_rk != 0 and done_rk == cur_rk),
            })
        return items

    def names_for_address(
        self, addr: str, *, offset: int = 0,
        limit: int = DEFAULT_REVERSE_LIMIT,
    ) -> tuple[str, int, list[dict[str, Any]]]:
        """「地址 → 名字」反向读:返回 ``(status, total, items)``。
        地址经 ipaddress 规范化成压缩小写,IPv4 与 IPv6 分开查;总数直
        接取列表长度、不读盘;装载中回 ("loading", 0, []),折盘失败回
        ("not_built", 0, []);按名字字典序稳定排序,翻页不重不漏。
        抛错约定(评审 P2-2):合法地址但没有记录回 ("ok", 0, []);
        非法地址或非字符串、带网卡区域后缀(scope_id)的 IPv6、越界的
        分页参数,在拿锁之前直接抛 ValueError,不返回状态元组。
        不设 5,000 条总数上限(design.md §9 第 5 条),每页 limit 由
        调用方定(路由夹法在端点层)。"""
        # 入参校验在拿 _lock 之前(bool 是 int 子类、
        # ipaddress.ip_address(12345) 会静默成功,都要显式拦)
        if isinstance(offset, bool) or not isinstance(offset, int) \
                or offset < 0:
            raise ValueError(f"offset must be a non-negative int, got {offset!r}")
        if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1:
            raise ValueError(f"limit must be a positive int, got {limit!r}")
        if not isinstance(addr, str):
            raise ValueError(f"addr must be a str, got {type(addr).__name__}")
        try:
            ip_obj = ipaddress.ip_address(addr)
        except ValueError:
            raise ValueError(
                f"addr must be a valid IP address, got {addr!r}") from None
        scope_id = getattr(ip_obj, "scope_id", None)
        if scope_id:
            raise ValueError(
                f"addr with scope_id is not supported, got {addr!r}")
        norm_addr = ip_obj.compressed
        rtype = "A" if ip_obj.version == 4 else "AAAA"
        with self._lock:
            if self._index_state == "loading":
                return ("loading", 0, [])
            if self._index_state != "ready":
                return ("not_built", 0, [])
            total, pairs, cur_rk = self._reverse_page(
                self._by_ipv4 if rtype == "A" else self._by_ipv6,
                norm_addr, rtype, offset=offset, limit=limit)
        return ("ok", total, self._reverse_items(pairs, cur_rk))

    def aliases_for_name(
        self, name: str, *, offset: int = 0,
        limit: int = DEFAULT_REVERSE_LIMIT,
    ) -> tuple[str, int, list[dict[str, Any]]]:
        """「被 CNAME 指向的名字 → 指向它的名字」反向读:返回
        ``(status, total, items)``。名字经 normalize_domain 规范化
        (非法键抛 ValueError,与 names_for_address 对称;合法但无记录
        的域名回 ("ok", 0, []))。状态语义同 names_for_address。"""
        if isinstance(offset, bool) or not isinstance(offset, int) \
                or offset < 0:
            raise ValueError(f"offset must be a non-negative int, got {offset!r}")
        if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1:
            raise ValueError(f"limit must be a positive int, got {limit!r}")
        norm = _keys.normalize_domain(name) if isinstance(name, str) else None
        if norm is None:
            raise ValueError(f"name must be a valid domain, got {name!r}")
        with self._lock:
            if self._index_state == "loading":
                return ("loading", 0, [])
            if self._index_state != "ready":
                return ("not_built", 0, [])
            total, pairs, cur_rk = self._reverse_page(
                self._by_cname, norm, "CNAME", offset=offset, limit=limit)
        return ("ok", total, self._reverse_items(pairs, cur_rk))

    def reverse_stats(self) -> dict[str, Any]:
        """反向表 O(1) 快照(既有 stats() 保持四键不变,/api/db-status
        依赖它);estimated_bytes 与折盘时同一套对数 × 每对字节口径。"""
        with self._lock:
            per_pair = REV_ADDR_BYTES_PER_PAIR_COMPACT if self._rev_compact \
                else REV_ADDR_BYTES_PER_PAIR_FULL
            return {
                "state": self._index_state,
                "layout": "compact" if self._rev_compact else "full",
                "ipv4_keys": len(self._by_ipv4),
                "ipv6_keys": len(self._by_ipv6),
                "addr_pairs": self._rev_addr_pairs,
                "alias_keys": len(self._by_cname),
                "alias_pairs": self._rev_cname_pairs,
                "estimated_bytes": self._rev_addr_pairs * per_pair
                + self._rev_cname_pairs * REV_CNAME_BYTES_PER_PAIR,
                "compact_threshold_bytes": self._rev_compact_threshold_bytes,
            }

    def last_round_summary(self) -> dict[str, Any] | None:
        """最近一条记账(不论状态)的 12 键摘要;无则 None。O(1)。"""
        with self._lock:
            if self._last_round_summary is None:
                return None
            return dict(self._last_round_summary)

    # ── D3 解析轮的三个公有同步/只读口(#1049)──────────────────

    def wait_orphan_recovery_done(self, timeout: float | None = None) -> bool:
        """等启动孤儿回收完成(dns-round 线程起跑前必等,防它建写手时
        被启动回收把 .tmp 当孤儿收走,D2 评审备忘 2);折盘异常也会置位
        (load_window 的 finally)。返回是否已置位。"""
        return self._orphan_recovery_done.wait(timeout)

    def orphan_recovery_done(self) -> bool:
        """非阻塞查孤儿回收完成事件是否已置位。"""
        return self._orphan_recovery_done.is_set()

    def known_names(self) -> frozenset[str]:
        """已见名字集合只读快照(D3 四段排序判「是否曾查过」用,避免
        跨模块碰私有 _by_name)。"""
        with self._lock:
            return frozenset(self._by_name.keys())

    # ── 后台守护线程生命周期(惯例出处 _warm.py 的 flat_files / 读块函数一段;#2388 波 2 搬家去行号指位)──

    def start_background(self) -> bool:
        """幂等起 dns-index 守护线程。"""
        if self._thread is not None and self._thread.is_alive():
            return True
        stop_event = threading.Event()
        self._stop_event = stop_event
        name = _background.unique_name("dns-index")
        t = threading.Thread(
            target=self._run_registered, args=(stop_event, name),
            daemon=True, name="dns-index")
        # 先登记再 start(U4 §11-1):线程体退出即注销,dns-index 与
        # stop_event 等身(条目释出即守护线程已死)。
        _background.register(
            name, lambda: stop_event.set(),
            lambda limit: _background.join_thread(t, limit))
        self._thread = t
        t.start()
        return True

    def _run_registered(self, stop_event: threading.Event,
                        registry_name: str) -> None:
        """线程体小包装(U4):三种退出(异常/正常/被叫停)都注销。"""
        try:
            self._worker_loop(stop_event)
        finally:
            _background.unregister(registry_name)

    def _worker_loop(self, stop_event: threading.Event) -> None:
        # 线程体全兜异常:conftest 的 no_thread_exception_leaks 会让任何
        # 漏出的未捕获异常打红无关用例
        try:
            self.load_window()
        except Exception:
            logger.exception("dns-index: initial window load failed")
        while not stop_event.wait(self._evict_interval_s):
            try:
                self.evict_older_than()
            except Exception:
                logger.exception("dns-index: eviction failed")

    def stop(self) -> None:
        """只 set 不 join(_warm.py 惯例)。"""
        if self._stop_event is not None:
            self._stop_event.set()

    def join(self, timeout: float = 5.0) -> bool:
        """测试优雅等线程退出,回「已不在跑」(U4 改正式名字)。"""
        return _background.join_thread(self._thread, timeout)


# ── 模块级默认单例(公有函数名,测试免私名 patch)──────────────

_default_lock = threading.Lock()
_default_index: DnsObsIndex | None = None


def get_default_index() -> DnsObsIndex:
    global _default_index
    with _default_lock:
        if _default_index is None:
            _default_index = DnsObsIndex()
        return _default_index


def start_background(*, data_dir: Path | None = None,
                     window_days: int | None = None) -> DnsObsIndex:
    """先停旧实例,再按当前 data_dir / env 建新实例并起线程
    (防跨测试污染)。"""
    global _default_index
    with _default_lock:
        if _default_index is not None:
            _default_index.stop()
            # 生产首次启动旧实例为 None 不触发;只在同一进程反复起停
            # (测试反复起 lifespan)时等到旧线程退出,防线程累积
            _default_index.join(1.0)
        idx = DnsObsIndex(data_dir=data_dir, window_days=window_days)
        idx.start_background()
        _default_index = idx
        return idx


def stop() -> None:
    global _default_index
    with _default_lock:
        if _default_index is not None:
            _default_index.stop()


def reset_default() -> None:
    """停线程并清空默认单例(测试清理用)。"""
    global _default_index
    with _default_lock:
        if _default_index is not None:
            _default_index.stop()
            _default_index.join(1.0)
        _default_index = None


def names_for_address(
    addr: str, *, offset: int = 0,
    limit: int = DEFAULT_REVERSE_LIMIT,
) -> tuple[str, int, list[dict[str, Any]]]:
    """模块级薄转发(调默认单例;R1c 端点直接 import 这个名字)。
    抛错约定(评审 P2-2):合法地址但没有记录回 ("ok", 0, []);
    非法地址或非字符串、带网卡区域后缀的 IPv6、越界的分页参数直接抛
    ValueError,不返回状态元组。"""
    return get_default_index().names_for_address(addr, offset=offset,
                                                 limit=limit)


def aliases_for_name(
    name: str, *, offset: int = 0,
    limit: int = DEFAULT_REVERSE_LIMIT,
) -> tuple[str, int, list[dict[str, Any]]]:
    """模块级薄转发(调默认单例;R1c 端点直接 import 这个名字)。
    抛错约定(评审 P2-2):合法域名但没有记录回 ("ok", 0, []);
    非法域名或非字符串、越界的分页参数直接抛 ValueError,不返回
    状态元组。"""
    return get_default_index().aliases_for_name(name, offset=offset,
                                                limit=limit)


# ── 包面再导出(design-revised §2.3 种子表 = 包外生产代码今天实际用的 5 个名字;
#    逐名注释 = 用途 + 出处,任务书 task-wave2.md §4;#2388 波 2;两个别名 =
#    R3 裁 (a),rulings-2027-01-03-restructure-round2.md Q10)──

# 用途:解析轮状态快照,状态页与就绪态的唯一读入口(main.py、routers/query.py)。
# 出处:task-wave2.md §4、design-revised §2.3 种子表。
from ._round import current_status_snapshot  # noqa: E402

# 用途:解析轮调度线程入口,configured 才真起线程(off/invalid 零线程;startup.py)。
# 出处:task-wave2.md §4、design-revised §2.3 种子表。
from ._round import start_scheduler_background  # noqa: E402

# 用途:探活线程入口的包面别名 = _round.start_background(startup.py)。
# 出处:task-wave2.md §4、design-revised §2.3 种子表。
from ._round import start_background as start_probe_background  # noqa: E402

# 用途:折索引线程入口的包面别名 = 本模块 start_background(原 _dns_obs.start_background;
# startup.py)。
# 出处:task-wave2.md §4、design-revised §2.3 种子表。
start_index_background = start_background

__all__ = ["get_default_index", "current_status_snapshot", "start_scheduler_background",
           "start_probe_background", "start_index_background"]
