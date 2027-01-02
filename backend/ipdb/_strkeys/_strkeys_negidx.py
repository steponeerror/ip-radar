# 键库负查找边车文件(P3 原型,伞票 #2195;开关缺省关)。
#
# 问题:一个非 IP 键要探全部 23 个键库,大多数没有这个键(生产键库
# 1.5 GB,常驻页缓存不到 5%),冷态每次「没有」也要摸一个冷页(约
# 31 ms/次主缺页,facts-server-cold-probe)。本模块给每个键库配一份
# 「库里有哪些键」的排序数组边车文件,查询时先二分问它,「确定没有」
# 就不开 LMDB;「不知道」(文件缺 / 纪元不对 / 长度不对 / 头锚不等)
# 照旧问 LMDB,不丢证据。
#
# 实现:每键取 SHA-256 前 8 字节转 int(大端,与 bytes 序一致),键库
# 本身按键序迭代,去重后天然升序,写成 array('Q') 裸文件(本机字节序,
# x86-64 小端;本原型只在本机 / 同架构容器里用)。运行入口统一走包壳
# `python -m ipdb._strkeys`(见 `__main__.py`)。8 字节截断在 595 万
# 键里期望约 1 次碰撞(推算),碰上只是多探一次 LMDB,结果不变。
# 不是改键库格式,不动 KEYS_FORMAT_REV,不动留档读取。
from array import array
from bisect import bisect_left
import logging
import mmap
import os
import struct
import time
from pathlib import Path

from .. import _strkeys
from .._sources import _lmdb

ENV_VAR = "IP_RADAR_KEY_NEGIDX"          # 原型开关,值恰好 "1" 才开
DIR_VAR = "IP_RADAR_KEY_NEGIDX_DIR"      # 边车文件放哪;缺省放键库旁边


def enabled() -> bool:
    return os.environ.get(ENV_VAR) == "1"


def side_path(base: Path, epoch: int) -> Path:
    d = os.environ.get(DIR_VAR)
    parent = Path(d) if d else base.parent
    return parent / f"{base.name}.negidx.{epoch}.u64"


# 边车文件头(review-old-protos-r3 #2200 P1):长度 = struct.calcsize(
# "<qq") 字节 = (st_mtime_ns,
# st_size) 两个 8 字节有符号整数,struct 标准尺寸、小端("<qq"),与库
# 无关的固定字节序,跨架构读不歧义。load() 拿它和现役 data.mdb 的
# 同名属性比对,不等即作废——内容绑定锚,防「保留 mtime 的还原」
# (库换回旧内容、纪元号没变、mtime 比较法失效)静默丢证据。
_HEADER_FMT = "<qq"
_HEADER_LEN = struct.calcsize(_HEADER_FMT)   # 16
# #2213 在头里追加三个出处字段(前 16 字节锚不动,旧 16 字节头边车按
# 「无出处」拒用并告警一次):<qqqqq = 锚(st_mtime_ns, st_size) +
# (scanned, n, entries)——扫描了几条、命中几条(= 数组长度,load 核
# 对)、键库真身条目数(env.stat()["entries"],与 #2279/#2280 在
# _keytable/__init__.py 的空边车探键库同一口径,两处写法互相指路)。数组为空
# 而 entries > 0 的边车在 load() 拒用:扫描失败静默落「可信空边车」
# 曾让 contains() 全 False 丢证据(哲学 2「无证据即无话」)。
_HEADER_FMT2 = "<qqqqq"                      # 锚 + (scanned, n, entries)
_HEADER_LEN2 = struct.calcsize(_HEADER_FMT2)  # 40


# 强引用缓存(和 _strkeys._KEY_ENVS 一个做法):不显式 close,纪元变了
# 换新条目,旧 mmap 随引用计数回收。
_CACHE: dict = {}

logger = logging.getLogger(__name__)

# 告警一次(#2213):按路径去重(OCR-2284 review-2284-r1 P3-3 同名订正),
# 长进程不刷屏。
_WARNED: set = set()


def _warn_once(key: str, msg: str) -> None:
    if key not in _WARNED:
        _WARNED.add(key)
        logger.warning(msg)


def build(base: Path, out_dir: Path | None = None) -> dict:
    """给一个键库建边车文件。返回 {epoch, n, bytes, seconds};库没有
    活跃纪元 ptr → {"skipped": "no ptr"},纪元目录 data.mdb 读不到 →
    {"skipped": "no data.mdb"}。文件头写建表时 data.mdb 的
    (st_mtime_ns, st_size)(见 _HEADER_FMT 注),供 load() 做内容绑定。"""
    if out_dir is not None:
        os.environ[DIR_VAR] = str(out_dir)
    t0 = time.monotonic()
    base = Path(base)
    epoch = _lmdb.read_ptr(base)
    if epoch is None:
        return {"skipped": "no ptr"}
    try:
        st = (_lmdb.env_dir(base, epoch) / "data.mdb").stat()
    except OSError:
        return {"skipped": "no data.mdb"}
    # 键库真身条目数(#2213,与 #2279/_keytable/__init__.py 同口径):空扫描结果
    # 要拿它对质——键库有条目而边车 0 条 = 扫描失败,拒建不落盘。
    entries = _lib_entries(base, epoch)
    arr = array("Q")
    prev = None
    scanned = 0
    p = side_path(base, epoch)
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.parent / f"{p.name}.new.{os.getpid()}"
    try:
        for canonical in _strkeys.iter_canonical_keys(base):
            scanned += 1
            d = int.from_bytes(_strkeys._digest(canonical)[:8], "big")
            if prev is not None:
                if d == prev:
                    continue                  # 同一键多行,去重
                if d < prev:
                    # 键库不是升序,不该发生(iter_canonical_keys 按键序
                    # 迭代);宁炸不写错索引。
                    raise ValueError(f"{base.name}: key digest out of order")
            arr.append(d)
            prev = d
        if not arr and entries != 0:
            # #2213:iter_canonical_keys 开库失败静默 yield 空(#2280
            # 同病),把「打不开 / 有条目」当「0 条源」照建会让 contains()
            # 全 False 静默丢证据;键库真 0 条(entries == 0)才允许空
            # 边车。抛出,半成品与指针都不切。
            raise RuntimeError(
                f"{base.name}: negidx sidecar build got 0 keys but key "
                f"store has {entries!r} entries (unreadable = None)")
        with open(tmp, "wb") as f:
            f.write(struct.pack(_HEADER_FMT2, st.st_mtime_ns, st.st_size,
                                scanned, len(arr),
                                -1 if entries is None else entries))
            arr.tofile(f)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, p)
    except BaseException:
        # 扫描/写盘任何失败:删半成品、不切指针、原样抛出(#2213;
        # 与留档 check_rebuilt「校验失败指针不切」同口径)。旧纪元边车
        # 删除在成功落盘之后,不在本 except 回滚面里。
        tmp.unlink(missing_ok=True)
        raise
    # 删旧纪元边车:只删严格同名的,先列候选再逐个删,不用通配。
    for n in range(epoch):
        cand = side_path(base, n)
        if cand != p:
            cand.unlink(missing_ok=True)
    return {"epoch": epoch, "n": len(arr), "bytes": p.stat().st_size,
            "seconds": round(time.monotonic() - t0, 3)}


def _lib_entries(base: Path, epoch: int) -> int | None:
    """键库真身条目数(env.stat()["entries"]);打不开 → None。与
    #2279/#2280 在 _keytable/__init__.py 的空边车探键库同一口径,两处写法互相
    指路。只读 open_env_read 幂等缓存,不 close(close 后同路径不能
    重开,会挡住后续 load/回放)。"""
    try:
        env = _lmdb.open_env_read(_lmdb.env_dir(base, epoch))
        return env.stat()["entries"]
    except Exception:
        return None


def _lib_anchor(base: Path, epoch: int) -> tuple | None:
    """纪元目录 data.mdb 的 (st_mtime_ns, st_size) 内容绑定锚;读不到
    → None。与边车文件头(_HEADER_FMT,小端)同形比对。"""
    try:
        st = (_lmdb.env_dir(base, epoch) / "data.mdb").stat()
        return (st.st_mtime_ns, st.st_size)
    except OSError:
        return None


def load(base: Path) -> memoryview | None:
    """现役纪元的边车数组;不知道(没 ptr / 库读不到 / 文件缺 / 长度
    不对 / 头锚不等)→ None。以 (st_mtime_ns, st_size) 为代理的内容绑定
    (review-old-protos-r4 #2200 P2:LMDB data.mdb 按 map_size 定长,
    st_size 基本恒定,实际区分靠 st_mtime_ns;与建表时恰好相同的同刻
    还原仍挡不住,面极窄,开关缺省关。)(review-old-protos-r3 #2200
    P1):边车只按 (库名, 纪元号) 绑不够,纪元号可回卷(卷重灌 / 备份
    还原,包括保留 mtime 的还原),mtime 比较法也挡不住后者;边车文件
    头记建表时 data.mdb 的 (st_mtime_ns, st_size),与现役库不等即作
    废,照旧问 LMDB,不静默丢证据。头后是 array('Q') 键数组(本机字
    节序,同 build)。(review-2213 #2213):头追加出处字段 (scanned, n,
    entries)(见 _HEADER_FMT2 注);旧 16 字节头按无出处拒用告警一次,
    空边车 + 键库非空拒用告警一次,照旧问 LMDB 不静默丢证据。"""
    base = Path(base)
    epoch = _lmdb.read_ptr(base)
    if epoch is None:
        return None
    anchor = _lib_anchor(base, epoch)
    if anchor is None:
        return None                       # 库读不到 → 照旧问 LMDB
    entry = _CACHE.get(str(base))
    if entry is not None and entry[0] == epoch and entry[1] == anchor:
        return entry[3]
    p = side_path(base, epoch)
    # OCR-2200-1:stat/open/mmap 的 I/O 失败(os.replace 竞态、无权限、
    # mmap 失败)一律回 None——基础设施故障不炸查询链,照旧问 LMDB,
    # 不让上层 except Exception 把整个源跳过。
    try:
        size = p.stat().st_size           # 不先 exists():少一次 stat,也堵住 exists→stat 竞态
        if size < _HEADER_LEN2 or (size - _HEADER_LEN2) % 8 != 0:
            # 16 字节旧头(#2213 之前)= 无出处,拒用,告警一次。
            if _HEADER_LEN <= size < _HEADER_LEN2:
                _warn_once(str(p), f"negidx {p}: sidecar lacks provenance "
                            "header (pre-#2213 format) — rejected, rebuild "
                            "needed")
            return None
        with open(p, "rb") as f:
            head = f.read(_HEADER_LEN2)
            if head[:_HEADER_LEN] != struct.pack(_HEADER_FMT, *anchor):
                return None               # 头锚不等:库被换过(含保留 mtime 的还原)
            mm = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
    except (OSError, ValueError):
        return None
    if len(head) != _HEADER_LEN2:
        # OCR-2284-2(review-2284-r1 P3-2):stat 之后文件被换短(滚动
        # 升级期间旧版本进程重建),短读穿出 struct.error 会炸查询链;
        # 按「头不对」拒用告警,照旧问 LMDB。
        mm.close()
        _warn_once(str(p), f"negidx {p}: short header ({len(head)} bytes)"
                    " — rejected, rebuild needed")
        return None
    n_hdr, entries = struct.unpack(_HEADER_FMT2, head)[3:]
    view = memoryview(mm)[_HEADER_LEN2:].cast("Q")   # 本机字节序(同 build)
    if n_hdr != len(view):
        # OCR-2284-1(review-2284-r1 P2-1):锚 16 字节相同而 n 不符,只
        # 可能是旧头 + ≥3 条摘要混过尺寸门或文件残缺——此前静默回 None,
        # 真实尺寸的旧边车全部无声失效。拒用 + 告警一次,照旧问 LMDB。
        # (mm 不显式 close:view 还握着导出缓冲,close 会 BufferError;
        # 随引用计数回收,同 _CACHE 缺席条目的既有处理。)
        _warn_once(str(p), f"negidx {p}: header n={n_hdr} vs array "
                    f"len={len(view)} (pre-#2213 format or truncated) — "
                    "rejected, rebuild needed")
        return None
    if not view and entries > 0:
        # #2213:空边车要有出处——键库真有条目(entries > 0)而边车
        # 空 = 扫描失败的产物,拒用并告警一次;entries == 0(键库真空)
        # 照用(真 0 条源)。拒用走 None,调用方照旧问 LMDB。
        _warn_once(str(p), f"negidx {p}: empty sidecar but key store has "
                    f"{entries} entries — rejected (scan failure suspected), "
                    "falling back to LMDB")
        # #2213(评审通报,同 review-2280-r2 P1-1):拒用的空边车当场删掉,
        # 不留一份「下次还撞」的坏文件;文件已删,后续 load 在 p.stat()
        # 即回 None、不再告警(拒用结果不入 _CACHE,坏 view 无缓存面)。
        try:
            p.unlink()
        except OSError:
            pass
        return None
    if len(_CACHE) > 64:                      # 防长进程无界增长
        _CACHE.clear()
    _CACHE[str(base)] = (epoch, anchor, mm, view)
    return view


def contains(base: Path, key: str) -> bool | None:
    """键库有没有这个键。None = 不知道(边车不可用,调用方照旧问
    LMDB);False = 边车说没有(可信,零误判──同 digest 才可能误判,
    概率见模块头注)。"""
    arr = load(base)
    if arr is None:
        return None
    d = int.from_bytes(_strkeys._digest(key)[:8], "big")
    i = bisect_left(arr, d)
    return i < len(arr) and arr[i] == d


def main(argv=None) -> None:
    import argparse
    ap = argparse.ArgumentParser(
        # prog 钉死:入口搬到 __main__.py 壳后(#2388 波5)缺省 prog 会从
        # _strkeys_negidx.py 变成 __main__.py,help/报错文案要原样。
        prog="_strkeys_negidx.py",
        description="为键库建负查找边车文件(P3 原型)")
    ap.add_argument("--data", required=True, help="数据目录(设 IP_RADAR_DATA_DIR)")
    ap.add_argument("--out", default=None, help="边车文件目录(缺省放键库旁边)")
    args = ap.parse_args(argv)
    os.environ["IP_RADAR_DATA_DIR"] = args.data
    from .. import _paths, _registry
    # 不用 _registry.default:它是包 import 期按当时的 data_dir 建的
    # (python -m 先 import ipdb 再进 main,env 已晚),这里按 --data
    # 现发现一次;CLI 建边车不区分禁用态(库在就建,无副作用)。
    sources = _registry._discover_sources(_paths.data_dir())
    total_n = total_b = 0
    t0 = time.monotonic()
    for s in sources:
        if not getattr(s, "has_keys", False):
            continue
        base = _strkeys.keys_base(s)
        if _lmdb.read_ptr(base) is None:
            continue
        r = build(base, Path(args.out) if args.out else None)
        if "skipped" in r:
            print(f"negidx {base.name}: skipped ({r['skipped']})")
            continue
        total_n += r["n"]
        total_b += r["bytes"]
        print(f"negidx {base.name}: epoch={r['epoch']} n={r['n']} "
              f"bytes={r['bytes']} secs={r['seconds']}")
    print(f"negidx total: keys={total_n} bytes={total_b} "
          f"secs={round(time.monotonic() - t0, 3)}")
