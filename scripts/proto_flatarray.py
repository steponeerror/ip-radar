#!/usr/bin/env python3
"""扁平有序数组原型测量(只量不改,#2195 N1;设计稿 5.1 第 1 步)。

从现有 LMDB 纪元派生「定宽记录 + 稀疏索引 + 载荷文件」,逐键对回 LMDB
证明两份一样,再量四样数:文件字节、建表时长与峰值 RSS、冷查主缺页张数、
热查 p50。用来证伪设计稿主张「扁平比 LMDB 小 ≥ 2 倍,且冷查缺页不多于
LMDB」。只读:LMDB 侧只经 open_env_read(readonly + lock=False + 关预读),
不写 --data 下任何路径;产出全在 --out。

读数口径:
- 热 p50 = 预跑 5 次后逐次计时 200 次(单查,perf_counter_ns),单位 µs。
- 冷查 = 每次查前关句柄(env.close / mmap.close)→ fadvise DONTNEED 逐页
  → 重开 → mincore 核常驻比例 < 0.5 → 单查计时并取 _io_snapshot 前后
  主缺页差(须 > 0);两条硬检查任一不满足该轮 invalid,不丢轮。60 轮。
- 冷 p50 单位 ms,是开发机这块盘的口径;缺页「时间」不能当生产用,
  只看「张数」(report 表下有同文备注)。
- 三种读法:LMDB 现状(_lmdb.lookup / _strkeys.read_rows)、扁平纯二分、
  扁平加稀疏索引;同一批样本地址/键。每轮每种读法前各 drop 一次页缓存,
  避免前一种读法触页把后一种焐热。

现成实现:标准库 mmap/struct/hashlib;定宽混合记录(起点 + 终点/载荷号)
上 bisect 没有现成键序列,定位照 backend/ipdb/_segtable.py 的 _find 手写
二分循环;缺页与 mincore 助手
从 scripts/bench_query_speed.py 导入(照 tests/lookup/test_scan_units.py
的 spec_from_file_location 写法)。PyPI 候选(duckdb/pyarrow/polars/
redb/rocksdict/tantivy/pyroaring)不用,理由见设计稿附录 B。

文件格式(--out/<基名>.<族>/):
- IP 族 v4:records.bin 每记录 12 B = 起点 u32 BE + 终点 u32 BE + 载荷号
  u32 BE;v6:36 B = 起点 16 B + 终点 16 B + 载荷号 4 B(起点/终点按
  大端字节序,字节序即整数序)。
- 键库:records.bin 每记录 12 B = 规范键 SHA-256 前 8 字节(BE u64,字节
  序即整数序)+ 载荷号 u32;载荷 = LMDB 行原始值字节(不解模板)。同
  8 字节前缀的摘要行按键序自然相邻,读侧扫描整段前缀串并按行内规范键
  核对(与 _strkeys.read_rows 的 row["k"]==key 核对同构,防摘要碰撞)。
- payloads.idx:每载荷 (偏移 u64 LE, 长度 u32 LE) 12 B,载荷号隐含 = 行号。
- payloads.bin:载荷字节顺序追加,按字节去重发号。
- sparse.idx:每 256 条记录一项(起点定宽 BE + 记录号 u32 BE),按键序。
- meta.json:行数、载荷数、LMDB 纪元号、LMDB data.mdb 字节(表观
  st_size 与真实 st_blocks×512)、扁平各文件字节、建表秒数、峰值 RSS
  MB(ru_maxrss)、disjoint 标志。
"""

from __future__ import annotations

import argparse
import hashlib
import json
import logging
import mmap
import os
import random
import resource
import statistics
import struct
import sys
import time
from pathlib import Path

import orjson

logger = logging.getLogger("proto_flatarray")

SPARSE_STRIDE = 256
FAMILIES = ("v4", "v6", "keys")
_MODES = ("lmdb", "flat_bisect", "flat_sparse")
# 扁平目录的四个数据文件,模块级只留这一份(_RecordWriter 与
# FlatReader.files 都引用它;#2207 评审 R2-4:两份清单迟早漂)。
_FLAT_FILES = ("records.bin", "sparse.idx", "payloads.bin", "payloads.idx")

_SCRIPTS_DIR = Path(__file__).resolve().parent
_BACKEND_DIR = _SCRIPTS_DIR.parent / "backend"
sys.path.insert(0, str(_BACKEND_DIR))   # ipdb 一律用本仓 backend/ 的包


def _load_bench_helpers():
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "proto_bench_query_speed", _SCRIPTS_DIR / "bench_query_speed.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _lmdb():
    from ipdb._sources import _lmdb
    return _lmdb


# ---------------------------------------------------------------------------
# build(流式;内存里只有载荷去重表)


class _RecordWriter:
    """流式写一个扁平目录:records.bin + sparse.idx + payloads.bin +
    payloads.idx;close 时 fsync 全部。"""

    def __init__(self, d: Path, family: str):
        self.family = family
        self.fw = {"v4": 4, "v6": 16, "keys": 8}[family]
        self.recw = 36 if family == "v6" else 12
        d.mkdir(parents=True, exist_ok=True)
        self.d = d
        self.f_rec = open(d / "records.bin", "wb")
        self.f_sparse = open(d / "sparse.idx", "wb")
        self.f_pay = open(d / "payloads.bin", "wb")
        self.f_pidx = open(d / "payloads.idx", "wb")
        self.n_rows = 0
        self.n_payloads = 0
        self._dedup: dict[bytes, int] = {}
        self._pay_off = 0

    def payload_id(self, payload: bytes) -> int:
        pid = self._dedup.get(payload)
        if pid is None:
            pid = self.n_payloads
            self.n_payloads += 1
            self._dedup[payload] = pid
            self.f_pay.write(payload)
            self.f_pidx.write(struct.pack("<QI", self._pay_off, len(payload)))
            self._pay_off += len(payload)
        return pid

    def add(self, start_key: bytes, end_key: bytes, payload: bytes) -> None:
        pid = self.payload_id(payload)
        self.f_rec.write(start_key + end_key + struct.pack(">I", pid))
        if self.n_rows % SPARSE_STRIDE == 0:
            self.f_sparse.write(start_key + struct.pack(">I", self.n_rows))
        self.n_rows += 1

    def close(self) -> None:
        for f in (self.f_rec, self.f_sparse, self.f_pay, self.f_pidx):
            f.flush()
            os.fsync(f.fileno())
            f.close()
        self._dedup.clear()

    _FILES = _FLAT_FILES

    def file_bytes(self) -> dict[str, int]:
        # 只收四个固定文件名:目录 exist_ok 复用时上轮遗留 meta.json 等杂项
        # 不得计入 flat_bytes(会抬高「扁平合计字节」核心读数,#2207 评审)。
        return {n: (self.d / n).stat().st_size for n in self._FILES}


def cmd_build(args) -> int | None:
    lm = _lmdb()
    base = Path(args.data) / args.base
    epoch = lm.read_ptr(base)
    if epoch is None:
        logger.error("build %s: no active epoch ptr", base.name)
        return 1
    if args.family in ("v4", "v6"):
        if not lm.read_disjoint_flag(base, epoch):
            logger.warning(
                "build %s family=%s: 嵌套库本原型不做(disjoint 标志非 1)",
                base.name, args.family)
            return None
    env_dir = lm.env_dir(base, epoch)
    env = lm.open_env_read(env_dir)
    st = (env_dir / "data.mdb").stat()
    out_d = Path(args.out) / f"{args.base}.{args.family}"
    t0 = time.monotonic()
    pay_db = lm._payloads_db(env)
    w = _RecordWriter(out_d, args.family)
    try:
        with env.begin() as txn:
            key_w = {"v4": 4, "v6": 16}.get(args.family)
            for k, v in txn.cursor():
                if args.family == "keys":
                    if len(k) != 37 or k[32:33] != b"\x00":
                        continue  # 反查子库登记项等非证据行键
                    w.add(k[:8], b"", v)
                else:
                    if len(k) not in (key_w, key_w + 1):
                        continue
                    end, ev = lm.read_row(txn, k, v, pay_db=pay_db)
                    w.add(k[:key_w], end.to_bytes(key_w, "big"),
                          orjson.dumps(ev))
    finally:
        w.close()
    build_s = round(time.monotonic() - t0, 2)
    rss_mb = round(
        resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024, 1)
    meta = {
        "base": args.base,
        "family": args.family,
        "rows": w.n_rows,
        "payloads": w.n_payloads,
        "lmdb_epoch": epoch,
        "lmdb_apparent_bytes": st.st_size,
        "lmdb_real_bytes": st.st_blocks * 512,
        "flat_bytes": w.file_bytes(),
        "build_seconds": build_s,
        "peak_rss_mb": rss_mb,
        "disjoint": True,
    }
    (out_d / "meta.json").write_text(
        json.dumps(meta, ensure_ascii=False, indent=1))
    logger.info("build %s: rows=%d payloads=%d %.2fs rss=%sMB",
                out_d.name, w.n_rows, w.n_payloads, build_s, rss_mb)
    env.close()
    return 0


# ---------------------------------------------------------------------------
# 扁平读侧


class FlatReader:
    """扁平目录只读句柄。「扁平」两种读法都在这:lookup(..., sparse=False)
    纯二分,sparse=True 先稀疏索引定窗再窗内二分。v4/keys 起点按 int 比,
    v6 按 16 字节 bytes 比(大端字节序即整数序)。"""

    def __init__(self, d: Path, family: str):
        self.d = d
        self.family = family
        self.fw = {"v4": 4, "v6": 16, "keys": 8}[family]
        self.recw = 36 if family == "v6" else 12
        self.sparse_entry = self.fw + 4
        meta = json.loads((d / "meta.json").read_text())
        self.n = meta["rows"]
        self.m_rec, self.f_rec = self._map("records.bin")
        self.m_pay, self.f_pay = self._map("payloads.bin")
        self.m_pidx, self.f_pidx = self._map("payloads.idx")
        self.m_sparse, self.f_sparse = self._map("sparse.idx")

    def _map(self, name):
        f = open(self.d / name, "rb")
        return mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ), f

    # -- 记录字段 --

    def _start(self, i: int):
        o = i * self.recw
        raw = self.m_rec[o:o + self.fw]
        return raw if self.family == "v6" else int.from_bytes(raw, "big")

    def _end_int(self, i: int) -> int:
        o = i * self.recw + self.fw
        return int.from_bytes(self.m_rec[o:o + self.fw], "big")

    def _pid(self, i: int) -> int:
        o = i * self.recw + self.recw - 4   # 载荷号恒在记录末 4 字节
        return int.from_bytes(self.m_rec[o:o + 4], "big")

    def record(self, i: int):
        """第 i 条记录的 (start, end, pid),一律 int;keys 族 end 为 None。"""
        if self.family == "keys":
            return self._start(i), None, self._pid(i)
        if self.family == "v6":
            o = i * self.recw
            start = int.from_bytes(self.m_rec[o:o + 16], "big")
            end = int.from_bytes(self.m_rec[o + 16:o + 32], "big")
            return start, end, self._pid(i)
        return self._start(i), self._end_int(i), self._pid(i)

    def _sparse_start(self, e: int):
        o = e * self.sparse_entry
        raw = self.m_sparse[o:o + self.fw]
        return raw if self.family == "v6" else int.from_bytes(raw, "big")

    def _sparse_rid(self, e: int) -> int:
        o = e * self.sparse_entry + self.fw
        return int.from_bytes(self.m_sparse[o:o + 4], "big")

    # -- 定位(手写二分,v4/keys 比整数、v6 比字节)--

    def _find_le(self, key, sparse: bool) -> int:
        """最后一个起点 ≤ key 的记录号;key 在首记录之前 → -1。
        sparse=True 先在 sparse.idx(每 SPARSE_STRIDE 条一项)定位窗口
        起点,再窗内二分。"""
        n = self.n
        lo, hi = 0, n
        if sparse:
            n_s = (n + SPARSE_STRIDE - 1) // SPARSE_STRIDE
            slo, shi = 0, n_s
            while slo < shi:
                mid = (slo + shi) // 2
                if self._sparse_start(mid) <= key:
                    slo = mid + 1
                else:
                    shi = mid
            e = slo - 1
            if e < 0:
                return -1
            lo = self._sparse_rid(e)
            hi = min(lo + SPARSE_STRIDE, n)
        while lo < hi:
            mid = (lo + hi) // 2
            if self._start(mid) <= key:
                lo = mid + 1
            else:
                hi = mid
        return lo - 1

    def _payload(self, pid: int):
        off, ln = struct.unpack_from("<QI", self.m_pidx, pid * 12)
        return orjson.loads(self.m_pay[off:off + ln])

    def lookup(self, ip: int, sparse: bool = False):
        """IP 族:返回 (end:int, evidence) 或 None(不覆盖)。"""
        key = ip.to_bytes(self.fw, "big") if self.family == "v6" else ip
        i = self._find_le(key, sparse)
        if i < 0 or ip > self._end_int(i):
            return None
        return self._end_int(i), self._payload(self._pid(i))

    def lookup_key(self, canonical: str, sparse: bool = False):
        """键库:返回该摘要前缀串内全部行的 LMDB 原始值字节列表(行键序
        = _strkeys.read_rows 的行序);前缀无命中 → []。防摘要碰撞的
        规范键核对由调用方经 _decode_key_rows 做(本方法只交原始行字节,
        不解模板,同文件格式注释)。"""
        pfx = int.from_bytes(
            hashlib.sha256(canonical.encode("utf-8")).digest()[:8], "big")
        i = self._find_le(pfx, sparse)
        if i < 0 or self._start(i) != pfx:
            return []
        # 同一前缀多行时 _find_le 落在最后一行:先退回该前缀的第一条
        # 再往后扫(#2207 评审 R1-1:不退会漏整行,不是「宁少算」)。
        while i > 0 and self._start(i - 1) == pfx:
            i -= 1
        out = []
        while i < self.n and self._start(i) == pfx:
            pid = self._pid(i)
            off, ln = struct.unpack_from("<QI", self.m_pidx, pid * 12)
            out.append(self.m_pay[off:off + ln])
            i += 1
        return out

    def close(self):
        for m in (self.m_rec, self.m_pay, self.m_pidx, self.m_sparse):
            m.close()
        for f in (self.f_rec, self.f_pay, self.f_pidx, self.f_sparse):
            f.close()

    def files(self):
        return [self.d / n for n in _FLAT_FILES]


def _decode_key_rows(env_dir: Path, key: str, raws: list[bytes]) -> list:
    """键库原始值字节列表 → 证据 dict 列表,经 _strkeys.decode_row
    (格式 1/2 都认;格式 2 的证据在 templates 子库,只读 txn 取)。
    规范键不等于查询键的行跳过(宁少算,同 read_rows 口径)。"""
    from ipdb import _strkeys
    env = _strkeys._key_env(env_dir)
    out = []
    with env.begin() as txn:
        tpl_db = _strkeys._templates_db(env, txn)
        for raw in raws:
            canonical, ev = _strkeys.decode_row(env, txn, key, raw, tpl_db)
            if canonical == key:
                out.append(ev)
    return out


# ---------------------------------------------------------------------------
# verify(全量逐键,不抽样)


def cmd_verify(args) -> int:
    lm = _lmdb()
    base = Path(args.data) / args.base
    epoch = lm.read_ptr(base)
    env_dir = lm.env_dir(base, epoch)
    reader = FlatReader(Path(args.out) / f"{args.base}.{args.family}",
                        args.family)
    diff_count = 0
    heads: list[str] = []
    n = 0

    def _diff(msg):
        nonlocal diff_count
        diff_count += 1
        if len(heads) < 10:
            heads.append(msg)

    if args.family == "keys":
        from ipdb import _strkeys
        for key in _strkeys.iter_canonical_keys(base):
            n += 1
            expect = _strkeys.read_rows(base, key)
            for sparse in (False, True):
                got = _decode_key_rows(
                    env_dir, key, reader.lookup_key(key, sparse=sparse))
                if got != expect:
                    _diff(f"key={key!r} sparse={sparse} "
                          f"lmdb_rows={len(expect)} flat_rows={len(got)}")
    else:
        env = lm.open_env_read(env_dir)
        pay_db = lm._payloads_db(env)
        key_w = 4 if args.family == "v4" else 16
        with env.begin() as txn:
            for k, v in txn.cursor():
                if len(k) not in (key_w, key_w + 1):
                    continue
                n += 1
                start = int.from_bytes(k[:key_w], "big")
                end = lm._end_int(v)
                ev = lm.read_row(txn, k, v, pay_db=pay_db)[1]
                for sparse in (False, True):
                    got = reader.lookup(start, sparse=sparse)
                    if got is None:
                        _diff(f"row{n} start={start} sparse={sparse} "
                              "flat=None")
                    elif got[0] != end or got[1] != ev:
                        _diff(f"row{n} start={start} sparse={sparse} "
                              "end/evidence mismatch")
        env.close()
    reader.close()
    print(f"VERIFY base={args.base} family={args.family} rows={n} "
          f"diff={diff_count}")
    if diff_count:
        for h in heads:
            print(f"  DIFF {h}")
        return 2
    return 0


# ---------------------------------------------------------------------------
# bench


def _close_all_handles(lm, reader):
    """冷查前关全部句柄:LMDB env(IP 侧注册表 + 键库强引用表)与扁平
    mmap,让 fadvise DONTNEED 真能逐页(有 MAP_SHARED 映射挂着时页逐
    不掉,冷态读数会整轮 invalid)。"""
    for e in list(lm._OPEN_ENVS.values()):
        try:
            e.close()
        except Exception:
            pass
    lm._OPEN_ENVS.clear()
    from ipdb import _strkeys
    with _strkeys._KEY_ENVS_LOCK:
        for e in list(_strkeys._KEY_ENVS.values()):
            try:
                e.close()
            except Exception:
                pass
        _strkeys._KEY_ENVS.clear()
    if reader is not None:
        reader.close()




def _resident_ratio(paths, helpers) -> float | None:
    total = 0
    resident = 0
    ok = False
    page = mmap.PAGESIZE
    for p in paths:
        m = helpers._mincore_resident_map(p)
        if m is None:
            continue
        ok = True
        total += p.stat().st_size
        resident += sum(m) * page
    if not ok or total == 0:
        return None
    return resident / total


def cmd_bench(args) -> int:
    lm = _lmdb()
    helpers = _load_bench_helpers()
    base = Path(args.data) / args.base
    epoch = lm.read_ptr(base)
    env_dir = lm.env_dir(base, epoch)
    data_mdb = env_dir / "data.mdb"
    flat_d = Path(args.out) / f"{args.base}.{args.family}"
    reader = FlatReader(flat_d, args.family)
    rng = random.Random(args.seed)
    from ipdb import _strkeys

    # ---- 抽样本(成员地址/键从库自己的行里抽)----
    if args.family == "keys":
        pool = list(_strkeys.iter_canonical_keys(base))
        samples = rng.sample(pool, min(args.n + 205, len(pool)))
    else:
        samples = []
        for _ in range(args.n + 205):
            start, end, _pid = reader.record(rng.randrange(reader.n))
            samples.append(rng.randint(start, end))

    env = lm.open_env_read(env_dir)

    def do_lmdb(s):
        if args.family == "keys":
            return _strkeys.read_rows(base, s)
        return lm.lookup(env, s, disjoint=True,
                         ip_version=4 if args.family == "v4" else 6)

    def do_flat(s, sparse):
        if args.family == "keys":
            return _decode_key_rows(
                env_dir, s, reader.lookup_key(s, sparse=sparse))
        return reader.lookup(s, sparse=sparse)

    # ---- 热:预跑 5 次后逐次计时 200 次 ----
    hot_n = min(200, len(samples) - 5)
    if hot_n <= 0:
        logger.error("bench: need at least 6 samples for hot rounds, got %d",
                     len(samples))
        return 1
    hot = {}
    for mode, fn in (("lmdb", do_lmdb),
                     ("flat_bisect", lambda s: do_flat(s, False)),
                     ("flat_sparse", lambda s: do_flat(s, True))):
        for s in samples[:5]:
            fn(s)
        ns = []
        for s in samples[5:5 + hot_n]:
            t0 = time.perf_counter_ns()
            fn(s)
            ns.append(time.perf_counter_ns() - t0)
        ns.sort()
        hot[mode] = round(ns[len(ns) // 2] / 1000, 1)  # p50 µs

    # ---- 冷:每轮每读法各 drop 一次,单查计时 + 主缺页差 ----
    cold = {m: {"ms": [], "majflt": [], "invalid": 0, "reasons": []}
            for m in _MODES}
    # 键库族 flat 读法经 _decode_key_rows 也要重开 LMDB 键库 env(读 data.mdb
    # 元页/模板子库),同轮一并逐出:不然 lmdb 模式焐热的 data.mdb 白给 flat 侧
    # 用,flat 的主缺页读数偏乐观(#2207 评审,与文件头「前一种读法不焐热后
    # 一种」的口径一致)。
    flat_files = reader.files()
    if args.family == "keys":
        flat_files = flat_files + [data_mdb]
    files_by_mode = {
        "lmdb": [data_mdb],
        "flat_bisect": flat_files,
        "flat_sparse": flat_files,
    }
    cold_samples = samples[205:205 + args.n]
    if len(cold_samples) < args.n:
        logger.error("bench: need %d samples for cold rounds, got %d "
                     "(canonical keys or rows insufficient)",
                     args.n, len(cold_samples))
        return 1
    for rnd, s in enumerate(cold_samples):
        for mode in _MODES:
            _close_all_handles(lm, reader)
            helpers._drop_page_cache(files_by_mode[mode])
            if mode == "lmdb":
                if args.family == "keys":
                    pass          # read_rows 自己重开(_key_env)
                else:
                    env = lm.open_env_read(env_dir)
            else:
                reader = FlatReader(flat_d, args.family)
            ratio = _resident_ratio(files_by_mode[mode], helpers)
            invalid = None
            if ratio is None or ratio >= 0.5:
                invalid = f"resident={ratio}"
            io0 = helpers._io_snapshot()
            t0 = time.perf_counter_ns()
            if mode == "lmdb":
                do_lmdb(s)
            else:
                do_flat(s, mode == "flat_sparse")
            dt = (time.perf_counter_ns() - t0) / 1e6
            io1 = helpers._io_snapshot()
            majflt = io1["majflt"] - io0["majflt"]
            if majflt <= 0:
                invalid = (f"{invalid} " if invalid else "") + \
                    f"majflt={majflt}"
            c = cold[mode]
            if invalid:
                c["invalid"] += 1
                if len(c["reasons"]) < 3:
                    c["reasons"].append(invalid)
            else:
                c["ms"].append(round(dt, 3))
                c["majflt"].append(majflt)

    def _cold_stat(c):
        ms = sorted(c["ms"])
        return {
            "cold_p50_ms": round(ms[len(ms) // 2], 3) if ms else None,
            "cold_majflt_per_lookup": (round(statistics.mean(c["majflt"]), 2)
                                       if c["majflt"] else None),
            "invalid_rounds": c["invalid"],
            "invalid_reason_head": c["reasons"],
        }

    result = {
        "base": args.base, "family": args.family,
        "samples": len(samples), "cold_rounds": args.n,
        "rows": reader.n,
        "hot_p50_us": hot,
        "cold": {m: _cold_stat(c) for m, c in cold.items()},
        # 逐出/计数的文件集合单源在 bench 侧落 JSON([OCR-2207-2]):report 只渲染,
        # 不再按 family/mode 手写复述同一集合。
        "cold_files": {m: _cold_files_desc(args.family, m) for m in _MODES},
    }
    reader.close()
    out_json = Path(args.out) / f"{args.base}.{args.family}.bench.json"
    out_json.write_text(json.dumps(result, ensure_ascii=False, indent=1))
    for mode in _MODES:
        c = _cold_stat(cold[mode])
        valid = 0 if c["invalid_rounds"] else 1
        print(f"BENCH {args.base} {args.family} {mode} "
              f"hot_p50_us={hot[mode]} "
              f"cold_majflt_per_lookup={c['cold_majflt_per_lookup']} "
              f"cold_p50_ms={c['cold_p50_ms']} valid={valid}")
    return 0


# ---------------------------------------------------------------------------
# report


def _cold_files_desc(family: str, mode: str) -> str:
    """冷查每轮被 fadvise 逐出、也被 mincore 计数的文件集合(R2-1)。"""
    if mode == "lmdb":
        return "LMDB data.mdb"
    files = "+".join(_FLAT_FILES)
    if family == "keys":
        files += "+data.mdb(键库 flat 借 LMDB env 解模板)"
    return files


def cmd_report(args) -> int:
    out = Path(args.out)
    metas = [d / "meta.json" for d in sorted(out.iterdir())
             if d.is_dir() and (d / "meta.json").exists()]
    benches = [json.loads(p.read_text())
               for p in sorted(out.glob("*.bench.json"))]
    # 标题写实际产物目录名(N3:写死旧路径会让 report 复现不出文档仓的表头)。
    lines = [f"# 扁平有序数组原型读数({out.name})\n",
             "来源:scripts/proto_flatarray.py(build/verify/bench);"
             "数据 = 开发机副本,LMDB 纪元号在各 meta.json。"]
    lines += ["", "## 字节", "",
              "| 数据 | LMDB 表观字节 | LMDB 真实字节 | 扁平合计 | records | sparse | payloads | payloads.idx | 比(扁平/表观)|",
              "|---|---|---|---|---|---|---|---|---|"]
    for m in metas:
        meta = json.loads(m.read_text())
        fb = meta["flat_bytes"]
        flat = sum(fb.values())
        lines.append(
            f"| {meta['base']} {meta['family']} "
            f"| {meta['lmdb_apparent_bytes']:,} "
            f"| {meta['lmdb_real_bytes']:,} | {flat:,} "
            f"| {fb['records.bin']:,} | {fb['sparse.idx']:,} "
            f"| {fb['payloads.bin']:,} | {fb['payloads.idx']:,} "
            f"| {flat / meta['lmdb_apparent_bytes']:.3f}x |")
    lines += ["", "## 建表", "",
              "| 数据 | 行数 | 载荷数 | 秒 | 峰值 RSS MB |",
              "|---|---|---|---|---|"]
    for m in metas:
        meta = json.loads(m.read_text())
        lines.append(
            f"| {meta['base']} {meta['family']} | {meta['rows']:,} "
            f"| {meta['payloads']:,} | {meta['build_seconds']} "
            f"| {meta['peak_rss_mb']} |")
    lines += ["", "## 冷查", "",
              "| 数据 | 读法 | 轮数 n | 主缺页/次 | 冷 p50 ms | invalid 轮数 | 逐出/计数的文件 |",
              "|---|---|---|---|---|---|---|"]
    for b in benches:
        for mode in _MODES:
            c = b["cold"][mode]
            lines.append(
                f"| {b['base']} {b['family']} | {mode} "
                f"| {b['cold_rounds']} "
                f"| {c['cold_majflt_per_lookup']} | {c['cold_p50_ms']} "
                f"| {c['invalid_rounds']} "
                # 旧 bench.json 无 cold_files 键时回退同一函数(兼容旧产物,不重跑 bench)。
                f"| {b.get('cold_files', {}).get(mode) or _cold_files_desc(b['family'], mode)} |")
    lines += ["", "## 热查", "",
              "| 数据 | LMDB p50 µs | 扁平二分 p50 µs | 扁平稀疏 p50 µs |",
              "|---|---|---|---|"]
    for b in benches:
        h = b["hot_p50_us"]
        lines.append(
            f"| {b['base']} {b['family']} | {h['lmdb']} "
            f"| {h['flat_bisect']} | {h['flat_sparse']} |")
    lines += ["", "> 这是开发机的盘,每次缺页的时间不能当生产用,只看张数。", "",
              "冷查口径:#2196 的「Cached 下降 ≥ 一半」未核,冷态只核两条"
              "(fadvise 逐出后 mincore 常驻 < 0.5、主缺页 > 0)。IP 族 LMDB"
              " 的数不含每轮重开 env 的元页与句柄预热(发生在计时和缺页快照"
              "之前,扁平 mmap 重开不触页),IP 族 LMDB 偏少记,对扁平结论是"
              "保守方向;键库族两边都把开 env 算在里面,两个族的 LMDB 口径"
              "不同,不能横着比。键库扁平读法借 _decode_key_rows 重开 LMDB"
              " env 解模板,其缺页有一部分来自这里,不是扁平格式自身的成本。", "",
              "本批读数只量格式 1 库;格式 2(templates 子库)未量。热查的"
              "扁平二分是 Python 手写循环(_find_le),不是 C 层 bisect,"
              "拿这张表做架构决策时对扁平要按低估方向读。", ""]
    (out / "table.md").write_text("\n".join(lines))
    print(f"report -> {out / 'table.md'}")
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="cmd", required=True)

    def common(p):
        p.add_argument("--data", required=True)
        p.add_argument("--base", required=True)
        p.add_argument("--family", required=True, choices=FAMILIES)
        p.add_argument("--out", required=True)

    p = sub.add_parser("build")
    common(p)
    p.set_defaults(fn=cmd_build)
    p = sub.add_parser("verify")
    common(p)
    p.set_defaults(fn=cmd_verify)
    p = sub.add_parser("bench")
    common(p)
    p.add_argument("--n", type=int, default=60)
    p.add_argument("--seed", type=int, default=2196)
    p.set_defaults(fn=cmd_bench)
    p = sub.add_parser("report")
    p.add_argument("--out", required=True)
    p.set_defaults(fn=cmd_report)

    args = ap.parse_args(argv)
    logging.basicConfig(level=logging.INFO,
                        format="%(levelname)s %(name)s %(message)s")
    rc = args.fn(args)
    if rc is None:
        return 3
    return rc


if __name__ == "__main__":
    sys.exit(main())
