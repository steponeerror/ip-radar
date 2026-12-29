"""富化 v4 库的扁平有序数组派生件(#2195 N2 原型;设计稿 §4.2 画法一)。

LMDB 纪元不动:本模块从已提交的 LMDB 纪元「派生」一份只读扁平文件
(`<base>.flat.<纪元>/`),读侧经 FlatReader(mmap + 稀疏索引二分)替换
富化查询的取数路径。两个 ptr(`<base>.lmdb.ptr` 与 `<base>.lmdb.flat.ptr`)
指同一纪元才用扁平读,否则退回 LMDB——FlatReader 是纯优化件,删
`.flat.ptr` 即回滚,查询行为不变。

文件格式照 N1 原型 scripts/proto_flatarray.py(v4 族):
- records.bin 每记录 12 B = 起点 u32 BE + 终点 u32 BE + 载荷号 u32 BE
  (起点/终点按大端,字节序即整数序);行按键序追加(LMDB 纪元天然有序)。
- sparse.idx 每 SPARSE_STRIDE=256 条记录一项(起点 u32 BE + 记录号 u32 BE)。
- payloads.idx 每载荷 (偏移 u64 LE, 长度 u32 LE) 12 B,载荷号隐含 = 行号。
- payloads.bin 载荷字节顺序追加,按字节去重发号。
- meta.json 行数/载荷数/纪元号等。

载荷 = `_lmdb._read_hit` 的最终证据 dict 的 orjson 字节(与 _lmdb.lookup
逐字节同源:JSON 行惰性解引用、二进制行按 derivable_fields 还原),读侧
不再做任何还原。disjoint 标志非 1(嵌套库)不构建——嵌套语义(前缀
探测、同起点多条)本原型不做。

生命周期:
- 构建:commit_dual_family 提交尾(LMDB 纪元换 ptr 之后)对勾选
  `flat_array` 的源各跑一次 build;失败只告警不抛,LMDB 路不受影响。
- 清理:cleanup_stale / drop_staging 顺带清旧纪元扁平目录与 `.new.<pid>`
  暂存(探活规则与主库同式,照 #2001)。
- 保温:ipdb._warm.flat_files 把四件文件整读进页缓存且读完不 DONTNEED
  (扁平读吃页缓存,与 LMDB 的 O_DIRECT 口径相反)。
"""

from __future__ import annotations

import json
import logging
import mmap
import os
import shutil
import struct
import sys
from pathlib import Path

import orjson

logger = logging.getLogger(__name__)

SPARSE_STRIDE = 256
_RECORDS = "records.bin"
_SPARSE = "sparse.idx"
_PAYLOADS = "payloads.bin"
_PAYLOAD_IDX = "payloads.idx"
_FILES = (_RECORDS, _SPARSE, _PAYLOADS, _PAYLOAD_IDX)
META = "meta.json"

# 字节预算(ruling R3,2026-12-30:新增索引上限 200 MB,97 源 ≤ 250 MB;
# 250 MiB = 262144000 字节)。stat 尾行的 ok 位按它判。
BUDGET_BYTES = 262144000


def flat_base(base: Path) -> Path:
    """扁平件命名根:`<base>.lmdb` → `<base>.lmdb.flat`;ptr 文件再拼
    `.ptr`,纪元目录再拼 `.<纪元>`(与 _lmdb.env_dir 同构)。"""
    return base.with_name(base.name + ".flat")


def flat_ptr(base: Path) -> Path:
    return Path(str(flat_base(base)) + ".ptr")


def flat_epoch_dir(base: Path, epoch: int) -> Path:
    return base.parent / f"{flat_base(base).name}.{epoch}"


def read_flat_ptr(base: Path) -> int | None:
    p = flat_ptr(base)
    if not p.exists():
        return None
    try:
        return int(p.read_text().strip())
    except (ValueError, OSError):
        return None


def ptr_matches(base: Path) -> Path | None:
    """扁平 ptr 存在且与主 ptr 同纪元、目录四件齐全 → 返回扁平目录;
    否则 None(读侧一律退 LMDB)。"""
    epoch = _lmdb().read_ptr(base)
    if epoch is None:
        return None
    if read_flat_ptr(base) != epoch:
        return None
    d = flat_epoch_dir(base, epoch)
    if all((d / n).exists() for n in _FILES):
        return d
    return None


def open_reader(base: Path, *, source_name: str | None = None):
    """ptr_matches 过了就给 FlatReader,否则 None(纯优化件,永不抛)。"""
    d = ptr_matches(base)
    if d is None:
        return None
    try:
        return FlatReader(d)
    except (OSError, ValueError):
        logger.warning("flat open %s failed for %s; LMDB fallback",
                       d, source_name, exc_info=True)
        return None


def _lmdb():
    from ipdb._sources import _lmdb
    return _lmdb


# ---------------------------------------------------------------------------
# build(提交尾派生;流式,内存里只有载荷去重表)


def build(base: Path, *, source_name: str | None = None,
          derivable_fields: tuple = (), out: Path | None = None) -> Path | None:
    """从 base 当前 LMDB 纪元流式派生扁平目录,成功换名 + 写 `.flat.ptr`。

    返回扁平目录路径;没建过库 / 嵌套库(disjoint 非 1)→ None(不抛);
    其余 IO 错误照抛(调用方 commit_dual_family 自己 try/except 告警)。
    记录数与 `.count` sidecar 不一致 → raise(写侧丢行是红线,宁停不静)。
    """
    lm = _lmdb()
    epoch = lm.read_ptr(base)
    if epoch is None:
        return None
    if not lm.read_disjoint_flag(base, epoch):
        logger.warning("flat build %s: 嵌套库不构建(disjoint 标志非 1)",
                       source_name or base.name)
        return None
    env_dir = lm.env_dir(base, epoch)
    env = lm.open_env_read(env_dir)
    final = out if out is not None else flat_epoch_dir(base, epoch)
    staging = final.with_name(final.name + f".new.{os.getpid()}")
    pay_db = lm._payloads_db(env)
    dedup: dict[bytes, int] = {}
    n_rows = n_payloads = 0
    pay_off = 0
    f_rec = f_sparse = f_pay = f_pidx = None
    try:
        staging.mkdir(parents=True, exist_ok=True)
        f_rec = open(staging / _RECORDS, "wb")
        f_sparse = open(staging / _SPARSE, "wb")
        f_pay = open(staging / _PAYLOADS, "wb")
        f_pidx = open(staging / _PAYLOAD_IDX, "wb")
        with env.begin() as txn:
            for k, v in txn.cursor():
                if len(k) not in (4, 5):     # v4 证据行键(4B 起点,尾部 plen 行 5B)
                    continue
                start = int.from_bytes(k[:4], "big")
                end = lm._end_int(v)
                # 载荷与 _lmdb.lookup 的返回逐字节同源:_read_hit 里 JSON 行
                # 惰性解引用、二进制行按 derivable_fields 还原,读侧零还原。
                ev = lm._read_hit(txn, env, k, v, derivable_fields)
                payload = orjson.dumps(ev)
                pid = dedup.get(payload)
                if pid is None:
                    pid = n_payloads
                    n_payloads += 1
                    dedup[payload] = pid
                    f_pay.write(payload)
                    f_pidx.write(struct.pack("<QI", pay_off, len(payload)))
                    pay_off += len(payload)
                f_rec.write(k[:4] + end.to_bytes(4, "big")
                            + struct.pack(">I", pid))
                if n_rows % SPARSE_STRIDE == 0:
                    f_sparse.write(k[:4] + struct.pack(">I", n_rows))
                n_rows += 1
        for f in (f_rec, f_sparse, f_pay, f_pidx):
            f.flush()
            os.fsync(f.fileno())
            f.close()
        f_rec = f_sparse = f_pay = f_pidx = None
        dedup.clear()
        # .count 断言(rebuild_lmdb 提交序保证它先于 ptr 落盘,这里必已存在;
        # 真缺 = 数据目录被外力动过,宁停不静)
        count = int(lm.count_path(base).read_text().strip())
        if n_rows != count:
            raise AssertionError(
                f"flat build {source_name or base.name}: rows={n_rows} "
                f"!= .count={count}")
        meta = {"base": base.name, "rows": n_rows, "payloads": n_payloads,
                "epoch": epoch,
                "bytes": {n: (staging / n).stat().st_size for n in _FILES}}
        (staging / META).write_text(json.dumps(meta, ensure_ascii=False))
        _fsync_dir(staging)
        if final.exists():
            # 同纪元重建(前次 build 中断在换名后、写 ptr 前):逐文件换名,
            # 目录级 os.replace 要求目标为空目录,走不了。
            for p in staging.iterdir():
                os.replace(p, final / p.name)
            staging.rmdir()
        else:
            os.replace(staging, final)
        _fsync_dir(final.parent)
        flat_ptr(base).write_text(str(epoch))
        logger.info("flat build %s: rows=%d payloads=%d bytes=%d",
                    source_name or base.name, n_rows, n_payloads,
                    sum(meta["bytes"].values()))
        return final
    finally:
        for f in (f_rec, f_sparse, f_pay, f_pidx):
            if f is not None:
                f.close()
        if staging.exists():
            shutil.rmtree(staging, ignore_errors=True)
        # env 不 close:open_env_read 是按路径幂等缓存的共享句柄,同一对象
        # 多半就是源刚 set 进 _pair4 的读槽,close 会把源的 reader 一起关掉
        # (test_ipinfo_lite_rebuild 踩过);引用随帧出栈,由缓存/源持有。


def _fsync_dir(d: Path) -> None:
    fd = os.open(d, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


# ---------------------------------------------------------------------------
# 清理(cleanup_stale / drop_staging 的扁平件一份)


def prune_stale(base: Path, keep_epoch: int | None) -> None:
    """清旧纪元扁平目录与崩溃残留暂存(探活规则照 cleanup_stale #2001:
    os.kill(pid, 0) 只探活,活 pid 跳过并 WARNING,宁少删)。主 ptr 缺
    (keep_epoch=None)时不动纪元目录,只清探活判死的暂存——与主库
    「无 ptr 留纪元给下轮重建」同口径。只认自己的 `<base>.lmdb.flat.` 前缀。"""
    prefix = flat_base(base).name + "."
    parent = base.parent
    if not parent.exists():
        return
    for child in parent.iterdir():
        name = child.name
        if not (child.is_dir() and name.startswith(prefix)):
            continue
        tail = name[len(prefix):]
        parts = tail.split(".")
        if parts[-1].isdigit() and len(parts) >= 3 and parts[-2] == "new":
            pid = int(parts[-1])
            dead = False
            try:
                os.kill(pid, 0)
            except ProcessLookupError:
                dead = True
            except PermissionError:
                pass                          # 进程存在,属主不同:归活
            if dead:
                shutil.rmtree(child, ignore_errors=True)
                logger.info("flat prune %s: removed stale staging %s (pid %d dead)",
                            base.name, name, pid)
            else:
                logger.warning(
                    "flat prune %s: staging %s owned by live pid %d, skipping",
                    base.name, name, pid)
            continue
        if keep_epoch is not None and len(parts) == 1 and parts[0].isdigit():
            epoch = int(parts[0])
            if epoch != keep_epoch:
                shutil.rmtree(child, ignore_errors=True)


def drop_staging(base: Path) -> int:
    """定点暂存清扫(不探活,与 _lmdb.drop_staging 同前提:调用方已确认
    属主结束)。返回删除的目录数。"""
    prefix = flat_base(base).name + "."
    parent = base.parent
    if not parent.exists():
        return 0
    n = 0
    for child in parent.iterdir():
        name = child.name
        if not (child.is_dir() and name.startswith(prefix)):
            continue
        tail = name[len(prefix):]
        parts = tail.split(".")
        if parts[-1].isdigit() and len(parts) >= 3 and parts[-2] == "new":
            shutil.rmtree(child, ignore_errors=True)
            if not child.exists():
                n += 1
    return n


# ---------------------------------------------------------------------------
# 扁平读侧


class FlatReader:
    """扁平目录只读句柄(mmap + 稀疏索引二分;v4 族,12 B 定宽记录)。"""

    def __init__(self, d: Path):
        self.d = d
        self._fh = {}
        self.m_rec = self._map(_RECORDS)
        self.m_pay = self._map(_PAYLOADS)
        self.m_pidx = self._map(_PAYLOAD_IDX)
        self.m_sparse = self._map(_SPARSE)
        meta = json.loads((d / META).read_text())
        self.n = meta["rows"]

    def _map(self, name: str) -> mmap.mmap:
        f = open(self.d / name, "rb")
        self._fh[name] = f
        return mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)

    def _find_le(self, key: int) -> int:
        """最后一个起点 ≤ key 的记录号;key 在首记录之前 → -1。
        先在 sparse.idx 定 256 条窗,再窗内二分。"""
        n = self.n
        n_s = (n + SPARSE_STRIDE - 1) // SPARSE_STRIDE
        slo, shi = 0, n_s
        while slo < shi:
            mid = (slo + shi) // 2
            o = mid * (4 + 4)
            if int.from_bytes(self.m_sparse[o:o + 4], "big") <= key:
                slo = mid + 1
            else:
                shi = mid
        e = slo - 1
        if e < 0:
            return -1
        lo = int.from_bytes(self.m_sparse[e * 8 + 4:e * 8 + 8], "big")
        hi = min(lo + SPARSE_STRIDE, n)
        while lo < hi:
            mid = (lo + hi) // 2
            o = mid * 12
            if int.from_bytes(self.m_rec[o:o + 4], "big") <= key:
                lo = mid + 1
            else:
                hi = mid
        return lo - 1

    def lookup(self, ip_int: int) -> "tuple[int, dict] | None":
        """覆盖该地址 → (end, 证据 dict);不覆盖 → None。返回值与
        _lmdb.lookup(disjoint=True) 同源(build 存的就是 _read_hit 结果)。"""
        i = self._find_le(ip_int)
        if i < 0:
            return None
        o = i * 12
        end = int.from_bytes(self.m_rec[o + 4:o + 8], "big")
        if ip_int > end:
            return None
        pid = int.from_bytes(self.m_rec[o + 8:o + 12], "big")
        off, ln = struct.unpack_from("<QI", self.m_pidx, pid * 12)
        return end, orjson.loads(self.m_pay[off:off + ln])

    def files(self) -> list[Path]:
        return [self.d / n for n in _FILES]

    def close(self) -> None:
        # 先 release 不了(memoryview 未持有),mmap.close 后关文件句柄
        for m in (self.m_rec, self.m_pay, self.m_pidx, self.m_sparse):
            m.close()
        for f in self._fh.values():
            f.close()
        self._fh.clear()


# ---------------------------------------------------------------------------
# __main__:build --source / stat(服务器段与验收用)


def _iter_flat_sources(data_dir_arg: str | None = None):
    # import 期单例的源对象是按导入时的 data_dir 建的(#555 生产只在
    # import 期调一次);CLI 用 --data 时必须重跑 discover_sources,
    # 否则 python -m 先导入 ipdb 包就把单例钉在错误目录上(--data 形同
    # 虚设,踩过:CLI 恒 BUILD -> None)。
    from ipdb import _registry
    if data_dir_arg:
        sources = _registry.discover_sources(Path(data_dir_arg))
        disabled = _registry.disabled_names()
    else:
        sources = _registry.enabled_sources()
        disabled = ()
    for s in sources:
        if s.name in disabled:
            continue
        if "v4" in getattr(s, "flat_array", ()):
            yield s


def main(argv=None) -> int:
    import argparse
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("build", help="手动派生一个源的扁平件")
    p.add_argument("--source", required=True)
    p.add_argument("--data", default=None)
    p.add_argument("--out", default=None)
    p = sub.add_parser("stat", help="逐源字节与预算读数")
    p.add_argument("--data", default=None)
    args = ap.parse_args(argv)
    # --data 时源对象必须按给定目录新建(见 _iter_flat_sources 注释);
    # 环境变量仍一并设好,供源对象内部读 _paths 的次级路径。
    if args.data:
        os.environ["IP_RADAR_DATA_DIR"] = str(args.data)
    if args.cmd == "build":
        for s in _iter_flat_sources(args.data):
            if s.name == args.source:
                d = build(s._lmdb_base, source_name=s.name,
                          derivable_fields=tuple(
                              getattr(s, "derivable_fields", ()) or ()),
                          out=Path(args.out) if args.out else None)
                print(f"BUILD {s.name} -> {d}")
                return 0 if d is not None else 3
        print(f"BUILD {args.source}: no such flat-enabled source",
              file=sys.stderr)
        return 2
    total = 0
    n = 0
    resident = 0
    resident_n = 0
    for s in _iter_flat_sources(args.data):
        d = ptr_matches(s._lmdb_base)
        if d is None:
            print(f"STAT {s.name}: no flat dir matching ptr")
            continue
        fb = sum((d / x).stat().st_size for x in _FILES)
        lm = _lmdb()
        epoch = lm.read_ptr(s._lmdb_base)
        lb = (lm.env_dir(s._lmdb_base, epoch) / "data.mdb").stat().st_size
        total += fb
        n += 1
        resident += min(fb, lb)
        resident_n += 1
        if lb:
            print(f"STAT {s.name}: flat={fb} lmdb={lb} ratio={fb / lb:.3f}x"
                  f" resident={min(fb, lb)}")
        else:
            print(f"STAT {s.name}: flat={fb} lmdb=0 resident={fb}")
    ok = 1 if total <= BUDGET_BYTES else 0
    # 两个合计(裁决 2026-12-30):①扁平勾选集合计(对预算线);②常驻
    # 合计 = 勾选集逐源 min(flat, lmdb) ——「每源取更小的形态」才是
    # Q13「八源全驻」要对的数(字典化源留 LMDB 形态算进常驻预算)。
    print(f"FLAT sources={n} bytes={total} budget={BUDGET_BYTES} ok={ok}"
          f" resident_sources={resident_n} resident_bytes={resident}")
    return 0


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO,
                        format="%(levelname)s %(name)s %(message)s")
    sys.exit(main())
