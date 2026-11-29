"""SSD 缓存盘保温(#620,2026-11-29)。

新机数据盘 = 机械盘 + 服务商 SSD 缓存层:冷块随机读 25 IOPS,读过的块
再读 0.27–0.35 ms;缓存留不全,要常访问才留得住(工单实测:70 个 v4 活动库
1.88GB,16 线程 O_DIRECT 整读 25 s;保温后 20 个冷地址 0.4–1.2 s/个 →
0.2–0.35 s/个)。本模块在启动后、源重建后、定期整读 v4 活动库,把热数据
压在缓存层里。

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

import logging
import mmap
import os
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

logger = logging.getLogger(__name__)

# 读块大小 1MiB(512 的倍数;O_DIRECT 常要求缓冲/偏移/长度按逻辑块对齐,
# mmap 匿名映射天然页对齐)。
_CHUNK = 1024 * 1024
_ALIGN = 512

DEFAULT_INTERVAL_H = 2.0
OPS_ROUND_SOURCE = "ops"  # 与 ipdb._task_state.OPS_ROUND_SOURCE 同值;不 import(轻依赖)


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


# ── 找文件(任务书 §2.1)────────────────────────────────────────

def v4_data_files(sources=None) -> list:
    """启用源的 v4 活动库 data.mdb 路径。取不到的(ptr 缺失/文件不存在/
    非 LMDB 源)都跳过,不抛。网页查询不碰 v6 库(实测),只保温 v4。"""
    if sources is None:
        from ipdb._registry import enabled_sources
        sources = enabled_sources()
    from ipdb._sources._lmdb import read_ptr, env_dir
    out = []
    for s in sources:
        base = getattr(s, "_lmdb_base", None)
        if base is None:
            continue
        base = Path(base)
        epoch = read_ptr(base)
        if epoch is None:          # 还没建过库
            continue
        f = env_dir(base, epoch) / "data.mdb"
        if f.exists():
            out.append(f)
    return out


# ── 读文件(任务书 §2.2)────────────────────────────────────────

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


def warm_files(paths, threads: int = 16):
    """16 线程并行整读(每线程一个文件,按大小从大到小排队)。

    返回 (读到的文件数, 字节数, 秒数);单个文件读出错记 warning 跳过。
    顺手打一行 INFO:文件数 / MB / 秒 / 速度。"""
    entries = []
    for p in paths:
        try:
            entries.append((Path(p), Path(p).stat().st_size))
        except OSError:
            continue
    entries.sort(key=lambda e: e[1], reverse=True)

    def run(item):
        try:
            return _read_file(item[0])
        except Exception:
            logger.warning("ssd-cache warm: %s read failed, skipping",
                           item[0], exc_info=True)
            return None

    t0 = time.monotonic()
    files = nbytes = 0
    if entries:
        with ThreadPoolExecutor(max_workers=max(1, threads)) as ex:
            for got in ex.map(run, entries):
                if got is None:
                    continue
                files += 1
                nbytes += got
    dt = time.monotonic() - t0
    mb = nbytes / (1024 * 1024)
    speed = mb / dt if dt > 0 else 0.0
    logger.info("ssd-cache warm: %d files, %d MB in %.1f s (%.0f MB/s)",
                files, int(mb), dt, speed)
    return files, nbytes, dt


# ── 什么时候读(任务书 §2.3):单守护线程串行跑所有轮 ────────────

_stop_ev: threading.Event | None = None
_wake: threading.Event | None = None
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


def _round_all() -> None:
    warm_files(v4_data_files())


def _round_names(names) -> None:
    from ipdb._registry import enabled_sources
    by_name = {s.name: s for s in enabled_sources()}
    paths = []
    for n in names:
        s = by_name.get(n)
        if s is not None:
            paths.extend(v4_data_files([s]))
    if paths:
        warm_files(paths)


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


def _worker_loop() -> None:
    # 触发点 1(暖启动):线程一起跑先整读一遍(调用点在 load_db() 之后)。
    try:
        _round_all()
    except Exception:
        logger.exception("ssd-cache warm startup round failed")
    while _stop_ev is not None and not _stop_ev.is_set():
        fired = _wake.wait(interval_hours() * 3600)
        if _stop_ev is not None and _stop_ev.is_set():
            break
        if fired:
            _wake.clear()
            _drain_pending()      # 触发点 1 冷启(整批 done)/ 2(单源 done)
        else:
            try:                  # 触发点 3:定期整读
                _round_all()
            except Exception:
                logger.exception("ssd-cache warm periodic round failed")


def start_background() -> bool:
    """开关未开 = False,不起线程;已起 = True(幂等)。"""
    global _stop_ev, _wake, _thread, _pending_full
    if not enabled():
        return False
    if _thread is not None and _thread.is_alive():
        return True
    _stop_ev = threading.Event()
    _wake = threading.Event()
    with _pending_lock:
        _pending_full = False
        _pending_names.clear()
    _thread = threading.Thread(target=_worker_loop, name="ssd-cache-warm",
                               daemon=True)
    _thread.start()
    logger.info("ssd-cache warm thread started (interval=%s h)",
                interval_hours())
    return True


def stop() -> None:
    """叫停后台线程(测试与进程关停用)。"""
    if _stop_ev is not None:
        _stop_ev.set()
    if _wake is not None:
        _wake.set()


# ── 任务系统钩子(触发点 1 冷启 / 2 单源)───────────────────────

def on_task_terminal(task: dict) -> None:
    """触发点 2:源任务终态 done(下载/加载成功)→ 保温该源活动库。
    failed/cancelled 不触发;ops 轮任务不是源,不触发。"""
    if not enabled():
        return
    if task.get("state") != "done":
        return
    name = task.get("source_name")
    if not name or name == OPS_ROUND_SOURCE:
        return
    request_round(names=[name])


def on_batch_done(batch: dict) -> None:
    """触发点 1(冷启动):整批翻 done → 整读一遍(此时所有源都已加载)。"""
    if not enabled():
        return
    request_round(full=True)
