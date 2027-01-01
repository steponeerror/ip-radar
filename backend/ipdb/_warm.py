"""SSD 缓存盘保温(#620,2026-11-29)。

新机数据盘 = 机械盘 + 服务商 SSD 缓存层:冷块随机读 25 IOPS,读过的块
再读 0.27–0.35 ms;缓存留不全,要常访问才留得住(工单实测:70 个 v4 活动库
1.88GB,16 线程 O_DIRECT 整读 25 s;保温后 20 个冷地址 0.4–1.2 s/个 →
0.2–0.35 s/个)。本模块在启动后(先等启动刷新停下,#1130)、源重建后、
定期整读 v4 活动库,把热数据压在缓存层里。

设计要点(任务书 brief-620.md §2,2026-11-29 主会话修订):这是给
「机械盘 + SSD 缓存层」这类特殊机器用的,普通机器用不上。
- O_DIRECT 整读,不吃页缓存——2GB 内存机器读 1.88GB 进页缓存会把别的挤掉;
  文件系统不支持(如 tmpfs)时退回普通读 + POSIX_FADV_DONTNEED(读完即弃)。
- 默认关:总开关 IP_RADAR_DISK_CACHE_TIER 恰好 =1 才开(读它的函数
  ipdb._disk_tier.enabled(env) 归并行工单 #619,本模块只调用;开关关着时
  不起线程、不读任何文件,与未装本功能完全一样)。模块未合入前
  (ImportError)也判关——保温是可选增强,不因依赖缺席碰启动。
- 两个旋钮每次用到时读环境变量,不 import 期读死(便于测试)。
- 所有轮次串行跑在一个后台守护线程里——「上一轮没跑完不叠加」由单线程
  结构保证,触发方只投请求、不等结果。
"""

import json
import logging
import mmap
import os
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from ipdb._task_state import OPS_ROUND_SOURCE
from ipdb import _background

logger = logging.getLogger(__name__)

# 读块大小 1MiB(512 的倍数;O_DIRECT 常要求缓冲/偏移/长度按逻辑块对齐,
# mmap 匿名映射天然页对齐)。
_CHUNK = 1024 * 1024
_ALIGN = 512

DEFAULT_INTERVAL_H = 2.0
# OPS_ROUND_SOURCE 从 ipdb._task_state 来(返工评审建议 8):ops 轮判定与
# 任务状态机共用常量,一个拼写出处;漂移的后果是 ops 轮结束多投一个空
# 请求(无害但没必要留口子)。


# ── 旋钮(每次用到时读环境变量)────────────────────────────────

def enabled() -> bool:
    """总开关:IP_RADAR_DISK_CACHE_TIER 恰好 =1 才开(brief §2.4 2026-11-29 修订,
    取代初版 IP_RADAR_WARM_SSD_CACHE)。读它的函数 ipdb._disk_tier.enabled(env)
    由并行工单 #619 写,本模块只调用;每次用到时现读(不 import 期读死)。
    _disk_tier 未合入(ImportError)= 关。"""
    try:
        from ipdb._disk_tier import enabled as _tier_enabled
    except ImportError:
        return False
    return _tier_enabled(os.environ)


def interval_hours() -> float:
    """IP_RADAR_WARM_INTERVAL_H,正数,默认 2;写错(非数/非正)用默认并 warning。"""
    raw = os.environ.get("IP_RADAR_WARM_INTERVAL_H")
    if raw is None:
        return DEFAULT_INTERVAL_H
    try:
        v = float(raw)          # 允许小数(0.0005 小时 = 1.8 秒,测试用)
    except ValueError:
        logger.warning(
            "IP_RADAR_WARM_INTERVAL_H=%r is not a number; using default %s h",
            raw, DEFAULT_INTERVAL_H)
        return DEFAULT_INTERVAL_H
    if v <= 0:
        logger.warning(
            "IP_RADAR_WARM_INTERVAL_H=%r is not positive; using default %s h",
            raw, DEFAULT_INTERVAL_H)
        return DEFAULT_INTERVAL_H
    return v


# 保温轮逐文件让路(#2221 T31,设计稿 §7 第 3 条):读每个文件前看查询在飞
# 计数(_registry.queries_in_flight(),T30),有查询就等、每文件最多
# YIELD_MAX_S 秒(等满了照样读,不能把一轮拖死);单轮墙钟帽 ROUND_CAP_S,
# 过线的文件这一轮不读、留到下一轮(不算失败,与 skipped 分开记)。常数先
# 做模块常量不进环境变量——T33 读数回来大概率要调,届时再决定要不要暴露
# (任务书 §8 R2)。
YIELD_MAX_S = 2.0
ROUND_CAP_S = 1800.0
_YIELD_POLL_S = 0.02          # 轮询间隔:等一小会儿再看一眼
_last_round: dict = {}
_last_round_lock = threading.Lock()

DEFAULT_STARTUP_WAIT_MAX_S = 180.0
# 等启动刷新停下时多久看一眼(#1130):1 秒。
_STARTUP_POLL_S = 1.0
# 启动整读实际用的等待上限:start_background() 解析一次存这里(评审 P2:
# 环境变量写错的 warning 只打一遍,启动行与 _startup_round 复用同一份)。
_startup_wait_s = DEFAULT_STARTUP_WAIT_MAX_S


def startup_wait_max_s() -> float:
    """IP_RADAR_WARM_STARTUP_WAIT_MAX_S(#1130):启动后第一轮整读最多等启动刷新
    多少秒,缺省 180;0 = 不等(#1130 之前的行为);非数或负数用缺省并 warning。"""
    raw = os.environ.get("IP_RADAR_WARM_STARTUP_WAIT_MAX_S")
    if raw is None:
        return DEFAULT_STARTUP_WAIT_MAX_S
    try:
        v = float(raw)
    except ValueError:
        logger.warning(
            "IP_RADAR_WARM_STARTUP_WAIT_MAX_S=%r is not a number; "
            "using default %s s", raw, DEFAULT_STARTUP_WAIT_MAX_S)
        return DEFAULT_STARTUP_WAIT_MAX_S
    if v < 0:
        logger.warning(
            "IP_RADAR_WARM_STARTUP_WAIT_MAX_S=%r is negative; "
            "using default %s s", raw, DEFAULT_STARTUP_WAIT_MAX_S)
        return DEFAULT_STARTUP_WAIT_MAX_S
    return v


def refresh_busy() -> bool:
    """启动刷新(任何源任务)还在不在跑。排队、下载、构建、被内存阀门压住
    四种状态都算在跑,运营轮不算(_tasks.has_active_offline_tasks 现成判断)。"""
    from ipdb._registry import manager
    return manager.has_active_offline_tasks()


# ── 找文件(任务书 §2.1)────────────────────────────────────────

def v4_data_files(sources=None) -> list:
    """启用源的 v4 活动库 data.mdb 路径。取不到的(ptr 缺失/文件不存在/
    非 LMDB 源)都跳过,不抛。网页查询不碰 v6 库(实测),只保温 v4。
    找文件逻辑收口在 _lmdb.active_v4_data_files(#631),此处只做启用
    过滤(缺省 enabled_sources)与形状(只回路径)转换。"""
    if sources is None:
        from ipdb._registry import enabled_sources
        sources = enabled_sources()
    from ipdb._sources._lmdb import active_v4_data_files
    return [p for p, _size in active_v4_data_files(sources)]


def retention_index_files() -> list:
    """哈希留档索引的 data.mdb 路径(#1046 H5):查哈希每次都读它,
    不保温的话机械盘上头几次查询会慢(设计稿 §3.5)。目录/ptr 缺 =
    留档还没启用,返回空列表不打日志(对「还没建过库」同精神,不刷屏);
    stat 失败记 warning 跳过(warm_files 对 stat 失败同款)。不归启用源
    过滤管——留档不属于任何源,套 enabled_sources 会把整个留档索引误删。
    重 import 都在函数体内惰性做(模块顶层不新增 import 的既定纪律)。"""
    try:
        from ipdb._hashretention._layout import default_root
        from ipdb._sources._lmdb import read_ptr
    except ImportError:
        # #1192(终审 P2-7):两个被导入的都是本包模块,正常不会 ImportError;
        # 真缺了(如 lmdb 依赖没装)会永远不保温,静默返回 = 吞故障,记一行。
        logger.warning("retention warm: lazy import failed, skipping")
        return []
    root = default_root()
    epoch = read_ptr(root / "index.lmdb")
    if epoch is None:
        return []
    data = root / f"index.lmdb.{epoch}" / "data.mdb"
    try:
        data.stat()
    except OSError:
        logger.warning("retention warm: %s stat failed, skipping", data)  # 无 exc_info(#1046 评审 P2-6:docstring 说只打一行 warning,不带 traceback)
        return []
    return [data]


# ── 读文件(任务书 §2.2)────────────────────────────────────────

def segtable_files() -> list:
    """段表数据文件(#2175 a1b):两族已提交纪元的 starts + bitmap。

    查询接线(a2 票)后表的页是查询热路径,机械盘上不保温首查就慢;
    还没建过(ptr 缺失)返回空列表不打日志,stat 失败 warning 跳过
    (retention_index_files 同款)。不归启用源过滤管——表不属于任何源,
    套 enabled_sources 会把它误删;建表提交尾已删旧纪元目录,这里读的
    永远是 .ptr 当前指的那份。重 import 都在函数体内惰性做(既定纪律)。"""
    try:
        from ipdb import _paths
        from ipdb import _segtable
        from ipdb._sources import _lmdb
    except ImportError:
        logger.warning("segtable warm: lazy import failed, skipping")
        return []
    root = _paths.data_dir()
    if not _segtable.segtable_enabled():
        # 开关门(评审 F7):开关关零副作用——建过表再关开关的话,不关这里
        # 每 2 小时保温轮仍整读数百 MB(IP_RADAR_DISK_CACHE_TIER=1 时)。
        return []
    out: list = []
    # 文件名按族 × 格式(#2221):格式号读 ptr 指到纪元的 meta(缺键 /
    # 读不出按格式 1)。格式 2 目录里没有 bitmap.u8;保温清单只列热路径
    # 四件(段轴页 + 稀疏索引 + 富化位图 + 段号布隆),成员面三件由 T22
    # 的读盘 fadvise 口径接。v6 格式 2(T17):段轴两列 starts.hi/lo.u64,
    # 无 bitmap.u8,清单同四件式
    _FILE_NAMES_FMT1 = {"v4": ("starts.u32", "bitmap.u8"),
                        "v6": ("starts.hi.u64", "starts.lo.u64", "bitmap.u8")}
    _FILE_NAMES_FMT2 = {"v4": ("starts.u32", "sparse.idx", "enrich.u8",
                               "sbloom.bin"),
                        "v6": ("starts.hi.u64", "starts.lo.u64", "sparse.idx",
                               "enrich.u8", "sbloom.bin")}
    # 格式 3(T38):格式 2 清单去掉 sbloom.bin(格式 3 读者不读布隆,
    # 命中判由块存在位图精确做),加成员面四件(strec / rows / rows.off
    # / blk.off;设计稿 §7 保温口径)。格式 3 目录里暂留的成员四件与
    # sbloom 不保温。v6 的格式 3 清单由 T39 落,这里 v6 无条目,防御式
    # 按空清单(v6 格式 3 读者还没落,不会出现这种目录)
    _FILE_NAMES_FMT3 = {"v4": ("starts.u32", "sparse.idx", "enrich.u8",
                               "strec.bin", "rows.bin", "rows.off", "blk.off")}
    for fam in _segtable._FAMILIES:
        base = _segtable.table_base(fam, root)
        epoch = _lmdb.read_ptr(base)
        if epoch is None:
            continue
        d = _lmdb.env_dir(base, epoch)
        try:
            meta = json.loads((d / "meta.json").read_text(encoding="utf-8"))
            # meta 是 JSON 但不是对象(如 [])时 .get 会抛 AttributeError,
            # 先 isinstance 拦下按格式 1(内容性异常一并接,别让一个坏 meta
            # 拖垮整轮保温的所有文件)
            fmt = int(meta.get("format", 1)) if isinstance(meta, dict) else 1
        except (OSError, ValueError, TypeError):
            fmt = 1
        if fmt >= 3:
            names = _FILE_NAMES_FMT3.get(fam, ())
        elif fmt == 2:
            names = _FILE_NAMES_FMT2.get(fam, ())
        else:
            names = _FILE_NAMES_FMT1.get(fam, ())
        for n in names:
            p = d / n
            try:
                p.stat()
            except OSError:
                logger.warning("segtable warm: %s stat failed, skipping", p)
                continue
            out.append(p)
    return out


def keytable_files() -> list:
    """键表必驻三件(#2221 T28):键布隆 / 稀疏索引 / 例外小布隆。

    查询接键表(T27)后布隆与索引页是查询热路径,机械盘上不保温首查
    就慢(segtable_files 同精神);还没建过(ptr 缺失)返回空列表不打
    日志,stat 失败 warning 跳过。不归启用源过滤管——表不属于任何源。
    keys.bin / extra.bin / eidx 是按需 mmap(设计 §3.2「按需」),不进
    清单。重 import 都在函数体内惰性做(既定纪律)。"""
    try:
        from ipdb import _keytable
        from ipdb._sources import _lmdb
    except ImportError:
        logger.warning("keytable warm: lazy import failed, skipping")
        return []
    if not _keytable.keytable_enabled():
        # 开关门(同 segtable_files):开关关零副作用。
        return []
    # 根走 _resolve_root(review-T28-r1 P1):DIR_VAR 指表时清单跟过去,
    # 与 load / get_view / _build_now 同根,不写死缺省数据目录。
    base = _keytable.table_base(_keytable._resolve_root(None))
    epoch = _lmdb.read_ptr(base)
    if epoch is None:
        return []
    d = _lmdb.env_dir(base, epoch)
    out: list = []
    for n in ("kbloom.bin", "sparse.idx", "ebloom.bin"):
        p = d / n
        try:
            p.stat()
        except OSError:
            logger.warning("keytable warm: %s stat failed, skipping", p)
            continue
        out.append(p)
    return out


def flat_files(sources=None) -> list:
    """扁平读派生件四件(#2195 N2):勾选 flat_array 的源、.flat.ptr 与
    主 ptr 同纪元时,其 records.bin / sparse.idx / payloads.bin /
    payloads.idx 路径。这些文件吃页缓存(FlatReader 是 mmap),保温轮
    要普通读且读完不 DONTNEED——与 LMDB 的 O_DIRECT 口径相反,消费方
    (warm_files 的 keep 参)按这个清单区分。ptr/文件缺 = 没派生过,
    空列表不打日志(「还没建过」同精神)。"""
    if sources is None:
        from ipdb._registry import enabled_sources
        sources = enabled_sources()
    from ipdb._sources import _flatarray
    out: list = []
    for s in sources:
        if "v4" not in getattr(s, "flat_array", ()):
            continue
        d = _flatarray.ptr_matches(Path(s._lmdb_base))
        if d is None:
            continue
        for n in _flatarray._FILES:
            p = d / n
            try:
                p.stat()
            except OSError:
                logger.warning("flat warm: %s stat failed, skipping", p)
                continue
            out.append(p)
    return out


def _align512(n: int) -> int:
    return (n + _ALIGN - 1) // _ALIGN * _ALIGN


def _read_chunk(fd: int, view, offset: int, want: int) -> int:
    """单块读。独立成模块级函数:测试包一层记录每块字节数(变异证据用)。"""
    return os.preadv(fd, [view[:want]], offset)


def _read_file(path: Path) -> int:
    """整读一个文件,返回读到的字节数(尾部多读的对齐字节不计入)。

    O_DIRECT 打不开(OSError,如 tmpfs)= 退回普通读,读完
    POSIX_FADV_DONTNEED(不占页缓存)。"""
    size = path.stat().st_size
    try:
        fd = os.open(path, os.O_RDONLY | os.O_DIRECT)
        direct = True
    except OSError:
        fd = os.open(path, os.O_RDONLY)
        direct = False
    try:
        buf = mmap.mmap(-1, _CHUNK)   # 匿名 mmap:页对齐,满足 O_DIRECT
        view = memoryview(buf)
        try:
            total = 0
            off = 0
            while off < size:
                want = min(_CHUNK, size - off)
                if direct:
                    # O_DIRECT 常要求长度按逻辑块对齐:尾部不足 512 的部分
                    # 向上取整(多读的只进缓冲,统计按实际落在文件内的字节计)。
                    want = min(_CHUNK, _align512(want))
                got = _read_chunk(fd, view, off, want)
                if got <= 0:
                    break
                total += min(got, size - off)
                off += got
            return total
        finally:
            view.release()
            buf.close()
    finally:
        if not direct:
            try:
                os.posix_fadvise(fd, 0, 0, os.POSIX_FADV_DONTNEED)
            except OSError:
                pass
        os.close(fd)


def _read_file_keep(path: Path) -> int:
    """整读一个文件且把页留在页缓存里(扁平件保温,#2195 N2):普通
    缓冲读,不 O_DIRECT、不 DONTNEED——FlatReader 靠 mmap 吃页缓存,
    读完即弃等于白读。返回读到的字节数。"""
    total = 0
    with open(path, "rb") as f:
        while True:
            b = f.read(_CHUNK)
            if not b:
                break
            total += len(b)
    return total


def _yield_for_queries() -> float:
    """本文件读之前让路:查询在飞就 20 ms 轮询等下去,最多 YIELD_MAX_S 秒。
    返回这次等了多少秒(在飞为 0 直接回 0)。计数读数惰性 import
    (_registry,本模块顶层不 import 的既定纪律;T30 交来的函数)。"""
    from ipdb._registry import queries_in_flight
    waited = 0.0
    deadline = time.monotonic() + YIELD_MAX_S
    while queries_in_flight() > 0:
        if time.monotonic() >= deadline:
            break
        time.sleep(_YIELD_POLL_S)
        waited += _YIELD_POLL_S
    return waited


def warm_files(paths, threads: int = 16, keep: "set | tuple" = (), *,
               deadline: "float | None" = None, stats: "dict | None" = None):
    """16 线程并行整读(每线程一个文件,按大小从大到小排队)。

    返回 (读到的文件数, 字节数, 秒数);单个文件读出错记 warning 跳过。
    顺手打一行 INFO:文件数 / MB / 秒 / 速度。keep 里的路径走
    _read_file_keep(普通读且留页缓存,#2195 N2 扁平件口径),其余照旧
    O_DIRECT+DONTNEED;keep 由调用方每轮算好传入(评审 P2-4:原来经
    模块级 _KEEP 全局传递,测试替身换入时读不到)。

    让路(#2221 T31):run(item) 开头调 _yield_for_queries(),等到就计入
    yield_files / yield_s;deadline(time.monotonic() 口径)过线后剩下的
    文件这一轮不读、不计失败,单独记 not_read(任务书 §4:不是失败,
    下一轮从头读)。stats 给了就往里累加各计数(轮入口据此留轮尾读数)。"""
    keep = set(keep)
    entries = []
    for p in paths:
        try:
            entries.append((Path(p), Path(p).stat().st_size))
        except OSError:
            # 返工评审建议 9:stat 失败(旧纪元刚好被 prune 等)不再静默——
            # 记一条 warning,计入 skipped。
            logger.warning("ssd-cache warm: %s stat failed, skipping",
                           p, exc_info=True)
    entries.sort(key=lambda e: e[1], reverse=True)

    def run(item):
        if deadline is not None and time.monotonic() > deadline:
            return False               # 过线:这一轮不读(≠ 失败)
        try:
            waited = _yield_for_queries()
            if waited > 0:
                # 最多 16 个池线程并发跑 run,对共享列表的 += 是「读—改—写」
                # 多条字节码,GIL 只保证单条原子,线程切换落在中间就丢计数
                # (各线程 20 ms 轮询近乎同步醒来,丢并不罕见;OCR-2317-1)。
                # 锁内累加;锁是本次调用的私有对象,别处无竞争。
                with yield_stat_lock:
                    yield_stat[0] += 1
                    yield_stat[1] += waited
            return (_read_file_keep(item[0]) if item[0] in keep
                    else _read_file(item[0]))
        except Exception:
            logger.warning("ssd-cache warm: %s read failed, skipping",
                           item[0], exc_info=True)
            return None

    yield_stat = [0, 0.0]              # [让路的文件数, 让路总秒数];池线程并发
    # += 非原子,累加走上面的 yield_stat_lock(OCR-2317-1),别处只读
    yield_stat_lock = threading.Lock()
    t0 = time.monotonic()
    files = nbytes = not_read = 0
    if entries:
        with ThreadPoolExecutor(max_workers=max(1, threads)) as ex:
            for got in ex.map(run, entries):
                if got is False:
                    not_read += 1      # 过线未读,与失败分开(任务书 §4)
                    continue
                if got is None:
                    continue
                files += 1
                nbytes += got
    dt = time.monotonic() - t0
    skipped = len(paths) - files - not_read   # stat 失败 + 读失败
    if stats is not None:
        stats["files"] = stats.get("files", 0) + files
        stats["nbytes"] = stats.get("nbytes", 0) + nbytes
        stats["dt"] = stats.get("dt", 0.0) + dt
        stats["skipped"] = stats.get("skipped", 0) + skipped
        stats["yield_files"] = stats.get("yield_files", 0) + yield_stat[0]
        stats["yield_s"] = stats.get("yield_s", 0.0) + yield_stat[1]
        stats["not_read"] = stats.get("not_read", 0) + not_read
    if not_read > 0:
        # 过线未读:每次调用一行 WARNING(不是失败,下一轮从头读,任务书 §4)。
        logger.warning("ssd-cache warm: deadline passed, %d files not read",
                       not_read)
    if not entries:
        # 0 个文件不打 INFO(返工评审建议 9):冷启动首轮必空,别刷行。
        return files, nbytes, dt
    mib = nbytes / (1024 * 1024)      # 单位就是 MiB(1024²),按实写
    speed = mib / dt if dt > 0 else 0.0
    fmt = "ssd-cache warm: %d files, %d MiB in %.1f s (%.0f MiB/s)"
    args = [files, int(mib), dt, speed]
    if yield_stat[0] > 0:
        fmt += ", yielded=%d files in %.1f s"
        args += [yield_stat[0], yield_stat[1]]
    if skipped > 0:
        fmt += ", skipped=%d"
        args.append(skipped)
    if not_read > 0:
        fmt += ", not_read=%d"
        args.append(not_read)
    logger.info(fmt, *args)
    return files, nbytes, dt


# ── 什么时候读(任务书 §2.3):单守护线程串行跑所有轮 ────────────

_stop_ev: threading.Event | None = None
_wake: threading.Event | None = None
# 启动轮首读完成信号(#2002):start_background() 造、_startup_round() 的
# _round_all() 返回(或抛错)后置位;测试用它等真实完成,不再盯固定 5 秒
# 的日志轮询(CI 慢机下 1 s 轮询 + 调度延迟会顶穿 5 s)。等待中途被叫停
# 走提前 return、refresh_busy() 在 _round_all() 之前抛错,这两种情况不
# 置位;无生产消费方。生产行为不变。
_startup_round_done: threading.Event | None = None
_thread: threading.Thread | None = None
_pending_lock = threading.Lock()
_pending_full = False
_pending_names: set = set()


def request_round(*, full: bool = False, names=()) -> None:
    """投一轮请求(full = 整读全部;names = 只读这些源)。立即返回,
    实际读由后台线程串行消化——不叠加由单线程结构保证。"""
    if not enabled():
        return
    global _pending_full
    with _pending_lock:
        if full:
            _pending_full = True
        _pending_names.update(n for n in names if n)
    if _wake is not None:
        _wake.set()


def _record_round(acc: dict) -> None:
    """轮尾读数(#2221 T31):锁内写 _last_round,T33 量具靠 ended_at 变化
    判断轮结束;capped 为真再打一条 WARNING(帽只属于 API 进程里的轮,
    建表子进程里的 warm_files 调用不传 deadline、让路空转,任务书 §4)。"""
    capped = acc.get("not_read", 0) > 0
    with _last_round_lock:
        _last_round.clear()
        _last_round.update(ended_at=time.time(), files=acc.get("files", 0),
                           nbytes=acc.get("nbytes", 0), dt=acc.get("dt", 0.0),
                           skipped=acc.get("skipped", 0),
                           yield_files=acc.get("yield_files", 0),
                           yield_s=acc.get("yield_s", 0.0),
                           not_read=acc.get("not_read", 0), capped=capped)
    if capped:
        logger.warning("ssd-cache warm: round hit the %.0f s cap, %d files "
                       "not read this round", ROUND_CAP_S, acc["not_read"])


def last_round() -> dict:
    """上一轮的收尾读数(轮进行中还是上一轮的值);没跑过 → {}。返回副本,
    调用方改动不影响下一次读数。"""
    with _last_round_lock:
        return dict(_last_round)


def _round_all(deadline: "float | None" = None) -> None:
    # 留档索引与段表只入整读轮(冷启 + 定期):单源增量轮不带它们,
    # 与设计稿「每 2 小时整读一遍」的口径一致。扁平件(#2195 N2)同入
    # 整读轮,keep 传参留页(评审 P2-4)。
    if deadline is None:
        deadline = time.monotonic() + ROUND_CAP_S   # 单轮墙钟帽(§4)
    acc: dict = {}
    flat = flat_files()
    warm_files(v4_data_files() + retention_index_files() + segtable_files()
               + keytable_files() + flat, keep=set(flat),
               deadline=deadline, stats=acc)
    _record_round(acc)


def _round_names(names, deadline: "float | None" = None) -> None:
    from ipdb._registry import enabled_sources
    by_name = {s.name: s for s in enabled_sources()}
    paths = []
    keep = set()
    for n in names:
        s = by_name.get(n)
        if s is not None:
            paths.extend(v4_data_files([s]))
            flat = flat_files([s])
            paths.extend(flat)
            keep.update(flat)
    if paths:
        if deadline is None:
            deadline = time.monotonic() + ROUND_CAP_S
        acc: dict = {}
        warm_files(paths, keep=keep, deadline=deadline, stats=acc)
        _record_round(acc)


def _drain_pending() -> None:
    global _pending_full
    while not (_stop_ev is not None and _stop_ev.is_set()):
        with _pending_lock:
            full = _pending_full
            names = sorted(_pending_names)
            _pending_full = False
            _pending_names.clear()
        if not full and not names:
            return
        try:
            if full:
                _round_all()
            else:
                _round_names(names)
        except Exception:            # 线程不能死:轮次失败只留日志
            logger.exception("ssd-cache warm round failed")


def _startup_round(*, stop_event: threading.Event | None = None) -> None:
    """启动后第一轮整读(#1130):启动刷新在跑就先等它停下,最多等
    startup_wait_max_s() 秒;等到了或到点了再整读一遍。
    等的原因:启动流程里 _startup_warm() 排刷新和保温线程起跑在同一秒
    (backend/startup.py lifespan),两边抢同一块机械盘时整读从 25 秒拖到
    69–78 秒,期间的查询也慢(11-29 实测 301 个地址 11.8 秒,读完 1.05 秒)。
    stop_event:显式传入叫停事件(测试直接调用时注入,免私有名 patch);
    缺省用线程的 _stop_ev,生产行为不变。"""
    global _pending_full
    stop = _stop_ev if stop_event is None else stop_event
    t0 = time.monotonic()
    max_s = _startup_wait_s
    if max_s > 0 and refresh_busy():
        logger.info("ssd-cache warm: startup round waiting for startup "
                    "refresh (max %s s)", max_s)
        deadline = t0 + max_s
        while stop is not None and not stop.is_set():
            left = deadline - time.monotonic()
            if left <= 0 or not refresh_busy():
                break
            stop.wait(min(_STARTUP_POLL_S, left))
    if stop is not None and stop.is_set():
        return                      # 叫停:不读
    busy_now = refresh_busy()
    # busy=True(到上限刷新还没停)提到 WARNING:整读与刷新抢盘,查询可能
    # 变慢;部署后按这行收几次读数再定缺省值(评审 P1)。
    logger.log(logging.WARNING if busy_now else logging.INFO,
               "ssd-cache warm: startup round starting after %.0f s "
               "(refresh busy=%s)%s", time.monotonic() - t0, busy_now,
               "; still refreshing at cap, full read contends with refresh "
               "for disk; collect readings from this line after deploy to "
               "tune the default" if busy_now else "")
    try:
        _round_all()
    finally:
        # 抛错也置位(#2002):测试等的是「首读已结束」这个事实,失败时
        # 日志里有 exception 行可断言,不该挂在事件等待上。
        if _startup_round_done is not None:
            _startup_round_done.set()
    # 等的这阵子里投来的请求(整批结束的整读、单源完成的小读)指的都是
    # 此刻已经生效的库文件,这一遍整读全覆盖;清掉,免得紧接着再读一遍。
    # 放在整读正常返回之后(评审 P2):_round_all() 抛错时不丢请求,
    # 它们由后面的 _drain_pending() 消化。
    with _pending_lock:
        _pending_full = False
        _pending_names.clear()


def _worker_loop() -> None:
    # 触发点 1(暖启动):线程起来先等启动刷新停下(#1130),再整读一遍
    # (调用点在 load_db() 之后)。
    try:
        _startup_round()
    except Exception:
        logger.exception("ssd-cache warm startup round failed")
    # 定期点不随唤醒重置(返工评审必须改 1):旧写法 wait 每次醒来重新计时,
    # 任何一次 request_round(每源 done / 每批 done 各一次)都会把定期整读
    # 概率很低,被饿死的恰是不更新的源。现在:记住下一个定期点 next_full,
    # 被唤醒只处理增量请求,没到定期点带着剩余时长回去等,到点才整读并重设。
    # 无限推迟——自动刷新调度器 30 分钟扫一次,全池 2 小时内一个不更新
    # interval 每次醒来现读(旋钮不 import 期读死的既定纪律)。
    next_full = time.monotonic() + interval_hours() * 3600
    while _stop_ev is not None and not _stop_ev.is_set():
        fired = _wake.wait(max(0.0, next_full - time.monotonic()))
        if _stop_ev is not None and _stop_ev.is_set():
            break
        if fired:
            _wake.clear()
            _drain_pending()      # 触发点 1 冷启(整批 done)/ 2(单源 done)
            if time.monotonic() < next_full:
                continue          # 没到定期点:带着剩余时长回去等
        try:                      # 触发点 3:定期整读
            _round_all()
        except Exception:
            logger.exception("ssd-cache warm periodic round failed")
        next_full = time.monotonic() + interval_hours() * 3600


def start_background() -> bool:
    """开关未开 = False,不起线程;已起 = True(幂等)。"""
    global _stop_ev, _wake, _thread, _pending_full, _startup_wait_s
    global _startup_round_done
    if not enabled():
        return False
    if _thread is not None and _thread.is_alive():
        return True
    _stop_ev = threading.Event()
    _wake = threading.Event()
    _startup_round_done = threading.Event()
    with _pending_lock:
        _pending_full = False
        _pending_names.clear()
    # 解析一次存全局(评审 P2):写错时的 warning 只打一遍,
    # 启动行与 _startup_round 复用同一份结果。
    _startup_wait_s = startup_wait_max_s()
    name = _background.unique_name("ssd-cache-warm")
    t = threading.Thread(target=_run_worker, args=(name,), name="ssd-cache-warm",
                         daemon=True)
    # 先登记再 start(U4 §11-1,同采样器):start() 抛异常留下的登记
    # 无害,等待动作对没起过的线程直接回「已结束」。
    _background.register(name, stop, lambda limit: _background.join_thread(t, limit))
    _thread = t
    t.start()
    logger.info("ssd-cache warm thread started (interval=%s h, "
                "startup wait max=%s s)", interval_hours(), _startup_wait_s)
    return True


def _run_worker(name) -> None:
    """线程体小包装(卡 4 U4):三种退出(正常/异常/被叫停)都注销。"""
    try:
        _worker_loop()
    finally:
        _background.unregister(name)


def join(timeout: float = 5.0) -> bool:
    """等后台线程退出,回「已不在跑」(卡 4 U4 改正式名字)。"""
    return _background.join_thread(_thread, timeout)


def stop() -> None:
    """叫停后台线程(测试与进程关停用)。"""
    if _stop_ev is not None:
        _stop_ev.set()
    if _wake is not None:
        _wake.set()


# ── 任务系统钩子(触发点 1 冷启 / 2 单源)───────────────────────

def on_task_terminal(task: dict) -> None:
    """触发点 2:源任务终态 done(下载/加载成功)→ 保温该源活动库。
    failed/cancelled 不触发;ops 轮任务不是源,不触发。
    键名是 Task.to_dict() 的 "source"(#746):钩子吃的是 to_dict 快照
    (_tasks._settle → 注册的终态钩子,#2014 注册制),旧读 "source_name" 恒取到
    None,单源保温自上线起从未跑过;取不到时 warning 带任务号,不静默
    ——静默的代价是该源新库整段冷页没人知道。"""
    if not enabled():
        return
    if task.get("state") != "done":
        return
    name = task.get("source")
    if not name:
        logger.warning(
            "ssd-cache warm: task %s reached state done without a "
            "'source' key; skipping source warm (hook dict must come "
            "from Task.to_dict())", task.get("id"))
        return
    if name == OPS_ROUND_SOURCE:
        return
    request_round(names=[name])


def on_batch_done(batch: dict) -> None:
    """触发点 1(冷启动):整批翻 done → 整读一遍(此时所有源都已加载)。"""
    if not enabled():
        return
    request_round(full=True)
