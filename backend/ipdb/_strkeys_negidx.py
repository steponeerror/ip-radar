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
# x86-64 小端;本原型只在本机 / 同架构容器里用)。8 字节截断在 595 万
# 键里期望约 1 次碰撞(推算),碰上只是多探一次 LMDB,结果不变。
# 不是改键库格式,不动 KEYS_FORMAT_REV,不动留档读取。
from array import array
from bisect import bisect_left
import mmap
import os
import struct
import time
from pathlib import Path

from . import _strkeys
from ._sources import _lmdb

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


# 强引用缓存(和 _strkeys._KEY_ENVS 一个做法):不显式 close,纪元变了
# 换新条目,旧 mmap 随引用计数回收。
_CACHE: dict = {}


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
    anchor = struct.pack(_HEADER_FMT, st.st_mtime_ns, st.st_size)
    arr = array("Q")
    prev = None
    for canonical in _strkeys.iter_canonical_keys(base):
        d = int.from_bytes(_strkeys._digest(canonical)[:8], "big")
        if prev is not None:
            if d == prev:
                continue                      # 同一键多行,去重
            if d < prev:
                # 键库不是升序,不该发生(iter_canonical_keys 按键序
                # 迭代);宁炸不写错索引。
                raise ValueError(f"{base.name}: key digest out of order")
        arr.append(d)
        prev = d
    p = side_path(base, epoch)
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.parent / f"{p.name}.new.{os.getpid()}"
    with open(tmp, "wb") as f:
        f.write(anchor)
        arr.tofile(f)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, p)
    # 删旧纪元边车:只删严格同名的,先列候选再逐个删,不用通配。
    for n in range(epoch):
        cand = side_path(base, n)
        if cand != p:
            cand.unlink(missing_ok=True)
    return {"epoch": epoch, "n": len(arr), "bytes": p.stat().st_size,
            "seconds": round(time.monotonic() - t0, 3)}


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
    节序,同 build)。"""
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
        if size < _HEADER_LEN or (size - _HEADER_LEN) % 8 != 0:
            return None
        with open(p, "rb") as f:
            if f.read(_HEADER_LEN) != struct.pack(_HEADER_FMT, *anchor):
                return None               # 头锚不等:库被换过(含保留 mtime 的还原)
            mm = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
    except (OSError, ValueError):
        return None
    view = memoryview(mm)[_HEADER_LEN:].cast("Q")   # 本机字节序(同 build)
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
        description="为键库建负查找边车文件(P3 原型)")
    ap.add_argument("--data", required=True, help="数据目录(设 IP_RADAR_DATA_DIR)")
    ap.add_argument("--out", default=None, help="边车文件目录(缺省放键库旁边)")
    args = ap.parse_args(argv)
    os.environ["IP_RADAR_DATA_DIR"] = args.data
    from . import _paths, _registry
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


if __name__ == "__main__":
    main()
