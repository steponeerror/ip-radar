#!/usr/bin/env python3
"""合并表原型(只量不改,#2221,父票 #2195「提速 100 倍」;设计稿 §5.1 / §8 / §11)。

本文件是合并建表原型的子命令入口;T09–T13(建表、读侧、bench)继续往
同一个文件追加子命令。现有 ``synth``(T07)、``bucket``(T08 第 1 遍)、
``build``(T09 第 2 遍上半 + T10 第 2 遍下半:段轴 / 稀疏索引 / 富化位图 /
成员表 / 段号布隆 / meta 摘要)与读侧 ``query`` / ``verify`` / ``equiv``
(T11:``MergedTable`` 类,设计稿 §4.1 读侧五步——① 稀疏索引找最后一个
起点 ≤ 地址的项;② 段轴只读对应那一页、页内二分,恒 1 页;③ 富化位图
那一行;④ 段号布隆,否 → 结束;⑤ 位图 ∪ 成员表。``axis_pages_read``
是本次进程 ``locate`` 累计读的段轴页数,自证「查段轴只读 1 页」用)。
``bench``(T12,量法出处 = 设计稿 §10):样本取自段轴(``--n`` 一半段内
随机、一半段起点,种子 ``--seed``),三格按非密集成员数分(miss = 0、
few = 1–2、many = ≥ 3);热查先整批预热再计 ``--rounds`` 轮,单地址
``time.perf_counter_ns`` 包住 ``members(addr)``,取中位数那一轮,进程级
``ru_majflt`` 差 ÷ 地址数随轮报;首次触盘 = close 退映射 → 六个数据文件
``posix_fadvise DONTNEED`` 整文件逐出(段号布隆不逐,重开重读常驻;P1-1
评审修复:逐出名单曾错含 ``sbloom.bin``,与这里写的口径相反,量出来的
冷读数被布隆缺页污染)→ 重开整批计时 + 缺页。冷查按格顺序 miss → few
→ many 跑,后面格吃前面格缺进来的页:对 miss 线(第一个跑)是保守
方向,对 few / many 是乐观方向。冷热两套口径的分界:热查的页在缓存、
``ru_majflt`` 近 0;冷查的 ``ru_majflt`` 含真触盘。

build:顺序读 ``bucket`` 落好的桶目录,逐桶按(起点, 终点, 来源号)排序,
用「全部起点 ∪ (终点 + 1)」去重得到该桶的段起点,追加写 ``starts.u32``
(格式 1 同款:小端 u32,段 = [starts[i], starts[i+1]),末段到 2^32 − 1);
``sparse.idx`` 每 1024 段一项(起点 u32 + 段号 u32,小端,共 8 字节);
``enrich.u8`` 给密集源按段涂位图(每段 ``nb_dense`` 字节,字节内低位在前,
同 ``SegTable.members`` 的读法)。密集源 = ``names.json`` 的 ``base`` 或
``name`` 任一命中 ``--dense-names`` 名单的来源(后者让副本后缀名也能点名,
T12 的 copy1000-b 只传 ≤16 个后缀名即可);超过 ``--max-dense`` 位宽不报错
退出、打 ``fallback=1`` 整体回退全稀疏(生产报错口径归 T18)。终点 + 1 ==
本桶终点 + 1 的裁剪伪边界丢弃(与 T07 丢弃回绕边界同理);若确有记录结束
在桶尾,下一桶读不到以该点开头的记录时补回这个轴点 + 一行全零 enrich
(该段无成员),末桶的 2^32 照旧丢弃。桶位宽 ``--bucket-bits`` 须与
``bucket --buckets`` 一致:桶文件号超出位宽退 2;位宽给大(桶比声称的
少)由桶内记录归属校验拦下,按坏输入退 1。

成员表三件(设计稿 §3.1 后四行;#2259 / R10-① 改事件归并):把非密集源
每条记录拆成加 / 删事件流(加事件在段起点 ``lo``、删事件在段终点 + 1
``hi + 1``),按段位置逐位置归并,维护每来源的活跃覆盖计数;计数 > 0 的
来源按来源号升序追加写 ``members.u16``(小端 u2;来源号是 u16,来源数超过
65,536 退 1——原型硬界,生产处置归 T18);有成员的段号升序追加写
``tseg.u32``(段不跨桶,桶与桶之间全局单调,整文件升序);``toff.u32`` 写前缀和 + 哨兵,共
``n_tseg + 1`` 项,第 i 项 = 第 i 个 tseg 段在 members 里的起始下标,末项
= ``n_members``(读侧 ``members[toff[i]:toff[i+1]]`` 不特判最后一段);
同一来源的重复记录在同段只计一次。段号布隆 ``sbloom.bin`` 用 T06 的
``ipdb._bloom``(``Bloom.sized`` 建好后在建表侧从 ``tseg.u32`` 分块 mmap
读回、numpy uint64 批量置位——``_bloom._bit_positions`` 的 splitmix64 /
(h + i·delta) mod nbits / 位序公式原样照抄成 uint64 运算,自然回卷,与
逐键 ``add`` 同一份位,测试钉等价;纯 Python add 实测约 48 万键/秒,千万
级段号要几分钟,批量版几秒,见 ``_bloom`` docstring 性能段),``_bloom.py``
格式与接口一行不改。最后写 ``meta.json``(format 2,字段清单见设计稿
§3.1 表末行)并按 §5.3 算 ``content_digest`` = 七个数据文件各流式 sha256,
``"<文件名>:<hex>\n"`` 按文件名排序拼起来再 sha256(meta 自身不计);落盘
顺序照 §5.3:七个数据文件各 fsync → meta.json + fsync → fsync 目录,不再
产出过渡件。设计稿 design-scale-1000.md §3.1 / §5.1 / §5.3。

bucket:把记录流按地址前 n_buckets_bits 位(生产 8 位 = 256 个桶)切桶落盘,
写 ``<out>/names.json`` 与 ``<out>/buckets/b0000.u32 …``。桶文件是裸定宽
记录,每条 12 字节、三组小端 ``<u4``(起点、终点、来源号);跨桶的记录
在每个桶里裁成桶内区间 ``[max(st, 桶起点), min(en, 桶终点)]``;来源号 =
建表时的源顺序(在 ``sources`` 序列里的下标,从 0 起);桶号 =
``st >> (32 − n_buckets_bits)``。字节序写死小端,T10 的 content_digest
才与平台无关(设计稿 §5.1 第 1 遍口径)。

synth:读本地现有 v4 源的区间记录,按合成口径(solution-brief「现有 97 源
复制改名到 1,000 份」、design-scale-1000-task Q20「按现有源的占比和大小
分布放大」、Q24「同一 IP 平均落多个源,按最坏算」)复制改名成 N 个源,
两套副本集对应 solution-brief 的 H3:
- copy:原样复制(边界重合的极端);
- jitter:边界扰动副本,每份副本的起点左移、终点右移(只放宽不收窄),
  幅度在一个 /24 内(--jitter-hosts,缺省 256;T12 若发现段数涨幅对幅度
  敏感,再回头加敏感性扫描),副本内按起点升序重排(真实源的前提)。
只打统计,不写任何文件(后面建表的票自己边生成边用),只读数据目录。
``--coverage``(#2276,R10-②)让每个副本只保留基源记录的一个随机子集,
选记录独立掷骰、可复现;缺省 1.0 = 旧口径全覆盖,产物逐字节一致。

读记录与基线段轴复用 backend/ipdb/_segtable.py 现成的 collect_sources() /
_read_records()(readonly + lock=False 打开),不重写;
置位数点用 numpy 的 np.bitwise_or.at 位图法。ipdb 的 import 放在函数里,
模块顶层不 import,测试才能替换 load_base_sources。
"""

from __future__ import annotations

import argparse
import bisect
import collections
import concurrent.futures
import concurrent.futures.process  # BrokenProcessPool 在懒加载属性里,except 子句现取会 AttributeError
import hashlib
import ipaddress
import json
import mmap
import os
import random
import resource
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator

import lmdb
import numpy as np

_BACKEND_DIR = Path(__file__).resolve().parent.parent / "backend"
sys.path.insert(0, str(_BACKEND_DIR))

_POPCOUNT = bytes(bin(x).count("1") for x in range(256))


@dataclass(frozen=True, slots=True)
class SourceRecords:
    """一个源的区间记录(st 升序,en 闭区间终点)。

    v4 只用 st/en(u32);v6 另带 st_lo/en_lo(u64),st/en 装起点/终点的
    高 64 位(hi)——字段名沿用 v4 的以复用下游管道,hi/lo 对由调用方成对
    使用。闭终点原值(2^128−1 不拆,拆回绕归 build_table,与生产
    _v6_pos_and_ranges 的 F1 同口径;该函数已随 #2308 删除,见 T17 工作日志)。
    """

    name: str
    st: np.ndarray  # uint32(v4) / uint64(v6 hi)
    en: np.ndarray  # uint32(v4) / uint64(v6 hi)
    category: str | None
    is_threat: bool
    is_private: bool
    epoch_label: str
    st_lo: np.ndarray | None = None  # v6 低 64 位,缺省 None(v4)
    en_lo: np.ndarray | None = None


def load_base_sources(data_dir, family: str = "v4") -> list[SourceRecords]:
    """读出参与建表的基源的区间记录(只读,不写数据目录)。

    v4/v6 都走 _segtable.collect_sources/_read_records 现成实现不重写;v6
    按 collect_sources("v6") 口径剔 geo_asn(生产同款)。"""
    if family not in ("v4", "v6"):
        raise ValueError(f"proto_merged: family={family!r} 不支持")
    os.environ["IP_RADAR_DATA_DIR"] = str(data_dir)
    from ipdb import _segtable

    out: list[SourceRecords] = []
    for spec in _segtable.collect_sources(family):
        if family == "v4":
            st_arr, en_arr, _bad = _segtable._read_records(spec.epoch_dir, 4)
            if not len(st_arr):
                continue
            out.append(SourceRecords(
                name=spec.name,
                st=np.frombuffer(st_arr, dtype=np.uint32),
                en=np.frombuffer(en_arr, dtype=np.uint32),
                category=spec.category,
                is_threat=spec.is_threat,
                is_private=spec.is_private,
                epoch_label=spec.epoch_label,
            ))
        else:
            s_hi, s_lo, e_hi, e_lo, _bad = _segtable._read_records(spec.epoch_dir, 16)
            if not len(s_hi):
                continue
            out.append(SourceRecords(
                name=spec.name,
                st=np.frombuffer(s_hi, dtype=np.uint64),
                en=np.frombuffer(e_hi, dtype=np.uint64),
                st_lo=np.frombuffer(s_lo, dtype=np.uint64),
                en_lo=np.frombuffer(e_lo, dtype=np.uint64),
                category=spec.category,
                is_threat=spec.is_threat,
                is_private=spec.is_private,
                epoch_label=spec.epoch_label,
            ))
    return out


def replicate(
    base: list[SourceRecords], n_sources: int, mode: str, seed: int,
    jitter_hosts: int = 256, coverage: float = 1.0,
) -> Iterator[SourceRecords]:
    """把基源放大成 n_sources 个副本流(copy 原样共享数组;jitter 边界扰动)。

    coverage ∈ (0, 1] 让每个副本只保留基源记录的一个随机子集(R10-②,
    #2276:让副本只覆盖基源一部分)。coverage 的数值是车道自取、待所有者
    裁:按 facts-unit-costs §4.2 的「占 A」口径,coverage 0.04 时副本两两
    记录重叠 ≈ 4%,是 §4.2 两两键交集真实上锚 0.16% 的 25 倍(保守侧)。
    选记录用独立 rng(第 4 个种子分量),coverage=1.0 时完全不掷骰,
    copy 口径产物与旧口径逐字节一致。选完再 jitter,保证同一副本号的
    可复现性。逐记录伯努利下副本可能为空(概率 (1−c)^n,小基源概率不小),
    空副本照常进源名单。

    v6 副本只平移 lo 不带进位(hi 不动,jitter 幅度 ≤ /64 段内;任务书
    task-T13 §2),副本内按 (hi, lo) 稳定重排(真实源前提 = 起点升序)。
    """
    if not base:
        return
    k, r = divmod(n_sources, len(base))
    for i, s in enumerate(base):
        copies = k + (1 if i < r else 0)
        for j in range(copies):
            name = f"{s.name}__c{j:02d}"
            st, en = s.st, s.en
            st_lo, en_lo = s.st_lo, s.en_lo
            if coverage < 1.0:
                rng_sel = np.random.default_rng([seed, i, j, 0x63A0])
                keep = rng_sel.random(len(st)) < coverage
                st, en = st[keep], en[keep]
                if st_lo is not None:
                    st_lo, en_lo = st_lo[keep], en_lo[keep]
            if mode == "copy":
                yield SourceRecords(
                    name=name, st=st, en=en, st_lo=st_lo, en_lo=en_lo,
                    category=s.category,
                    is_threat=s.is_threat, is_private=s.is_private,
                    epoch_label=s.epoch_label,
                )
            else:  # jitter:只放宽不收窄,副本内按起点升序重排
                n = len(st)
                rng = np.random.default_rng([seed, i, j])
                if st_lo is None:  # v4:起点平移 u、终点平移 v,独立扰动
                    u = rng.integers(0, jitter_hosts + 1, size=n).astype(np.int64)
                    v = rng.integers(0, jitter_hosts + 1, size=n).astype(np.int64)
                    # int64 里做平移,避免无符号下溢/上溢后再 clamp 失效
                    st2 = np.maximum(st.astype(np.int64) - u, 0).astype(np.uint32)
                    en2 = np.minimum(en.astype(np.int64) + v, 2**32 - 1).astype(np.uint32)
                    order = np.argsort(st2, kind="stable")
                    yield SourceRecords(
                        name=name, st=st2[order], en=en2[order],
                        category=s.category, is_threat=s.is_threat,
                        is_private=s.is_private, epoch_label=s.epoch_label,
                    )
                else:  # v6:只平移 lo(u64 里做,clamp 到 [0, 2^64−1]),hi 不动
                    # u 不抽(抽了不用是死变量;T13 评审 r1 P3-1):v6 起终点
                    # 共用同一 v 同幅平移 = 副本长度恒变 2v,不独立扰动(与
                    # v4 口径不同,登记:scale-1000 设计稿 §8 jitter 含义的
                    # v6 注记);2^64−1 塞不进 int64,平移与 clamp 都在 u64 域
                    # 用 where 判,不走 astype(np.int64)(高位 lo 会变负数再
                    # 静默写坏)
                    v = rng.integers(0, jitter_hosts + 1, size=n).astype(np.int64)
                    v_u = v.astype(np.uint64)
                    st_lo2 = np.where(st_lo >= v_u, st_lo - v_u,
                                      np.uint64(0))
                    en_lo2 = np.where(_MASK64 - en_lo < v_u,
                                      np.uint64(_MASK64), en_lo + v_u)
                    order = np.lexsort((st_lo2, st))
                    yield SourceRecords(
                        name=name, st=st[order], en=en[order],
                        st_lo=st_lo2[order], en_lo=en_lo2[order],
                        category=s.category, is_threat=s.is_threat,
                        is_private=s.is_private, epoch_label=s.epoch_label,
                    )


# v6 structured dtype(hi, lo 各 <u8,16 字节;同 T17 前生产
# _segtable._merge_v6_starts 的旧款,该函数已随格式 1 写侧删除)
_V6_DT = np.dtype([("hi", "<u8"), ("lo", "<u8")])
_MASK64 = (1 << 64) - 1


def _v6_struct(hi, lo) -> np.ndarray:
    """hi/lo 两组 u64 拼 structured [(hi),(lo)] 数组。"""
    a = np.empty(len(hi), dtype=_V6_DT)
    a["hi"] = np.asarray(hi, dtype="<u8")
    a["lo"] = np.asarray(lo, dtype="<u8")
    return a


def _v6_en1(eh, el):
    """128 位闭终点 + 1(开区间边界):(hi, lo) 两组 u64;wrap(终点 =
    2^128−1,en1 = 2^128 不可表示)由调用方先拆走,这里只处理普通进位。"""
    en1_lo = el + np.uint64(1)
    carry = en1_lo == 0
    en1_hi = eh + carry.astype(np.uint64)
    return en1_hi, en1_lo


def _v6_segidx(bs_hi, bs_lo, q_hi, q_lo) -> np.ndarray:
    """128 位 searchsorted(side='right'):每个查询点 q,返回 ≤ q 的段起
    点个数(段号 = 个数 − 1),**按入参顺序**返回——与 np.searchsorted 契约
    一致(merge 后 lexsort 的查询位次 ≠ 入参次,终点序可逆于起
    点序,必须散回原下标)。

    合并 starts 与查询后 lexsort((lo, hi)) 稳定排序:starts 先拼接,同键时
    start 稳定排在 query 前,query 位置的 start 前缀计数 = 段起点 ≤ q 的个
    数(side='right' 语义)。纯 numpy,u64 对没有现成多关键字 searchsorted。
    """
    n_s, n_q = len(bs_hi), len(q_hi)
    if n_q == 0:
        return np.zeros(0, dtype=np.int64)
    ch = np.concatenate([bs_hi, q_hi])
    cl = np.concatenate([bs_lo, q_lo])
    is_q = np.zeros(n_s + n_q, dtype=bool)
    is_q[n_s:] = True
    order = np.lexsort((cl, ch))
    starts_before = np.cumsum(~is_q[order])
    res = np.empty(n_q, dtype=np.int64)
    # 排序后第 j 个查询位置对应原查询下标 order[pos] − n_s,散回原位
    res[order[is_q[order]] - n_s] = starts_before[np.flatnonzero(is_q[order])]
    return res


def count_axis_points(sources, width_bits: int = 32) -> int:
    """数段轴点数:全部起点 ∪ (终点+1,回绕丢弃),去重计数。

    v4(width_bits=32)走位图法;v6(128)位图放不下(2^125 字节),用
    自己的 lexsort + 相邻比较去重(与 _merge_axis_base 的生产去重不同源,
    自检才有效;task-T13 §2 口径)。"""
    if width_bits == 128:
        # 自检的参照必须与生产路径不同源:_merge_axis_base 走
        # _v6_merge_base_starts(structured 排序去重,原
        # _segtable._merge_v6_starts 同款、已随格式 1 删除),这里用同收
        # 点、不同去重的独立算法(lexsort + 相邻比较),两数相等才有信息量(T13 评审 r1
        # P2-2:两边同式 = 同义反复,自检失效)。内存口径登记(OCR 2292
        # 第二轮评论 2):v6 自检全量物化,每点 ≈ 60–70 B(含 structured
        # 拷贝 + lexsort 副本)× 总轴点数,随副本数线性放大——与 v4 位图法
        # 固定 512 MiB 不同量级;scale-1000 量级下走大 tmp 路径时先看本注记
        pts: list = []
        for s in sources:
            pts.append(_v6_struct(s.st, s.st_lo))
            eh, el = s.en, s.en_lo
            wrap = (eh == np.uint64(_MASK64)) & (el == np.uint64(_MASK64))
            # F1(生产已删的 _v6_pos_and_ranges 同口径,#2308 删,见 T17 工作日志):终点 = 2^128−1 的记录
            # 保留起点(已在 pts 里)、涂到轴尾闭区间,轴上不造 2^128−1
            # 合成点;en1 只收未回绕的(+1 后不回绕)
            e1h, e1l = _v6_en1(eh[~wrap], el[~wrap])
            pts.append(_v6_struct(e1h, e1l))
        h = np.concatenate([p["hi"] for p in pts])
        l = np.concatenate([p["lo"] for p in pts])
        if not len(h):
            return 0
        o = np.lexsort((l, h))
        h, l = h[o], l[o]
        dupes = np.count_nonzero((h[1:] == h[:-1]) & (l[1:] == l[:-1]))
        return int(len(h) - dupes)
    bitmap = np.zeros(1 << (width_bits - 3), dtype=np.uint8)
    for s in sources:
        idx = [s.st.astype(np.uint64)]
        en1 = s.en.astype(np.uint64) + 1
        idx.append(en1[en1 != (1 << width_bits)])
        for arr in idx:
            shift = (7 - (arr & 7)).astype(np.int64)
            np.bitwise_or.at(
                bitmap, (arr >> 3).astype(np.int64),
                np.left_shift(np.int64(1), shift).astype(np.uint8))
    tbl = np.frombuffer(_POPCOUNT, dtype=np.uint8)
    # 分片累加:整张 tbl[bitmap] 会再物化一份同尺寸临时数组,把峰值 RSS 抬高
    # 一倍(copy 冒烟实测 peak_rss_mb=1197),而本命令打印的 peak_rss_mb 正是后续建表票的预算输入
    step = 1 << 26  # 64 MiB 一片
    return sum(int(tbl[bitmap[i:i + step]].sum()) for i in range(0, len(bitmap), step))


def _v6_merge_base_starts(st_pts: list, en_pts: list) -> int:
    """基源段起点数:起点 ∪ 非回绕终点+1,structured 排序去重计数。

    与生产 _segtable 已删的 _merge_v6_starts 同款(T17 把格式 1 写侧拆
    了,调用方就地内联);入参 = 逐源 structured array 列表,en1 已是终
    点+1 且回绕已由调用方拆走。与 count_axis_points(128) 的 lexsort +
    相邻比较不同源,自检(T13 评审 r1 P2-2)才有效。"""
    ev = np.empty(
        sum(len(a) for a in st_pts) + sum(len(a) for a in en_pts), dtype=_V6_DT)
    off = 0
    for a in st_pts + en_pts:
        ev[off: off + len(a)] = a
        off += len(a)
    ev.sort()
    keep = np.concatenate(([True], ev[1:] != ev[:-1]))
    return int(keep.sum())


def _merge_axis_base(base: list[SourceRecords]) -> int:
    if base and base[0].st_lo is not None:  # v6:128 位 structured 去重(F1 回绕同上)
        st_pts: list = []
        en_pts: list = []
        for s in base:
            st_pts.append(_v6_struct(s.st, s.st_lo))
            wrap = (s.en == np.uint64(_MASK64)) & (s.en_lo == np.uint64(_MASK64))
            e1h, e1l = _v6_en1(s.en[~wrap], s.en_lo[~wrap])
            en_pts.append(_v6_struct(e1h, e1l))
        return _v6_merge_base_starts(st_pts, en_pts)
    # v4 合并内联(review-T16-writer-r1 P1-1 删了 _segtable._merge_v4_starts;
    # 逻辑与其原实现逐值等价——u64 加一再转回 u32,2^32−1 同样回绕,
    # 返回 ndarray 而非 list,与原逐行写法已有出入):全部起点 ∪ (终点+1,回绕成 0 的丢弃) →
    # 排序去重 → 段起点数
    en1 = (np.concatenate([s.en for s in base]).astype(np.uint64) + 1).astype(np.uint32)
    en1 = en1[en1 != 0]   # 终点 = 2^32−1 时回绕成 0,丢弃
    ev = np.concatenate([np.concatenate([s.st for s in base]), en1])
    ev.sort()
    return int((np.concatenate(([True], ev[1:] != ev[:-1]))).sum())


@dataclass(frozen=True, slots=True)
class BucketStats:
    sources: int
    records: int  # 切分前的区间条数
    split_records: int  # 切分后写进桶里的三元组个数
    nonempty: int  # 有文件的桶数
    bytes_: int  # = split_records * 12


# v6 桶记录 34 字节小端 <QQQQH(起点 hi/lo、终点 hi/lo、来源号;task-T13 §2)
_DT_REC_V6 = np.dtype([("sh", "<u8"), ("sl", "<u8"), ("eh", "<u8"),
                       ("el", "<u8"), ("src", "<u2")])
_REC_BYTES = {"v4": 12, "v6": _DT_REC_V6.itemsize}
# v6 稀疏索引项 24 字节小端 <QQII(起点 hi、起点 lo、段号、保留 0;task-T13 §2)
_DT_SPARSE_V6 = np.dtype([("hi", "<u8"), ("lo", "<u8"), ("seg", "<u4"),
                          ("rsv", "<u4")])


def _files_for(family: str) -> tuple:
    """数据文件名单(v4 七个;v6 段轴拆两文件 starts.hi/lo.u64 共八个)。
    digest、files_bytes、失败清理同用这份名单。"""
    if family == "v6":
        return ("starts.hi.u64", "starts.lo.u64", "sparse.idx", "enrich.u8",
                "members.u16", "tseg.u32", "toff.u32", "sbloom.bin")
    return ("starts.u32", "sparse.idx", "enrich.u8", "members.u16",
            "tseg.u32", "toff.u32", "sbloom.bin")


def write_buckets(sources, out_dir, n_buckets_bits: int = 8,
                  chunk: int = 1 << 21, family: str = "v4") -> BucketStats:
    """逐源切桶追加写(names.json + buckets/b*.u32 / b*.v6),返回统计。

    v6:桶号 = 起点 hi 的高 n_buckets_bits 位(8 位 = 256 桶,2000::/3 →
    hi>>56 = 0x20–0x3f);桶 b 覆盖 hi ∈ [b<<(64−bits), (b+1)<<(64−bits)−1]、
    lo 全域;跨桶记录逐桶裁边(中间桶整覆盖)。每条 34 字节 _DT_REC_V6。
    其余口径(裁边、排序、fsync、names.json 末写)与 v4 相同。

    跨桶记录在每个桶里裁成桶内区间后再写(设计稿 §5.1):每条记录按
    ``st >> (32 − n_buckets_bits)`` 到 ``en >> …`` 展开成逐桶段,裁边后按
    (桶号, 桶内起点) 排序追加。源内 st 升序 + 分片按 st 顺序处理,桶内
    起点自然升序。句柄惰性打开、建表期间常开;写完 flush + fsync 文件
    再 fsync 目录(设计稿 §5.3 落盘顺序)。同一种子同一输入写两次,桶
    文件逐字节相同(T10 摘要可复现的前提)。names.json 最后写:sources
    是生成器,名单要流完才有;最后写也是完成标记——names.json 在就代表
    这轮切桶完整落盘(设计稿 §5.3 里 meta.json 的同款语义)。
    """
    out = Path(out_dir)
    bucket_dir = out / "buckets"
    bucket_dir.mkdir(parents=True, exist_ok=True)
    if family == "v6" and n_buckets_bits == 0:
        # shift_hi = 64:u64 越界移位无定义(CLI 层也拦,这里护住直调方;
        # T13 评审 r1 P2-1)
        raise ValueError("proto_merged: family v6 needs n_buckets_bits >= 1")
    shift = 32 - n_buckets_bits
    shift_hi = 64 - n_buckets_bits  # v6:桶号 = hi 右移位数
    n_buckets = 1 << n_buckets_bits
    span = 1 << shift
    v6 = family == "v6"
    ext = "v6" if v6 else "u32"
    # 分片缺省 2^21 条:每片临时数组约 10 × 8 字节 × chunk ≈ 170 MB,控制峰值 RSS
    stats = {"records": 0, "split_records": 0, "nonempty": 0}
    names: list[dict] = []
    handles: dict[int, object] = {}

    def emit(src_id: int, st: np.ndarray, en: np.ndarray) -> None:
        # 桶号+桶内起点排序不是恒等置换:同一桶会收到后面源的更小起点
        # (源内/分片内升序只是段内保证),所以必须显式排
        # u32 值在 int64 里做桶号与裁边运算,避开 uint64/int64 混算落 float64
        st = st.astype(np.int64)
        en = en.astype(np.int64)
        b0 = st >> shift
        b1 = en >> shift
        lengths = b1 - b0 + 1
        rec = np.repeat(np.arange(len(st), dtype=np.int64), lengths)
        cum = np.concatenate(([0], np.cumsum(lengths[:-1])))
        pos = np.arange(len(rec), dtype=np.int64) - np.repeat(cum, lengths)
        bk = b0[rec] + pos
        bs = bk << shift
        st2 = np.maximum(st[rec], bs)
        en2 = np.minimum(en[rec], bs + span - 1)
        order = np.lexsort((st2, bk))
        bk_s = bk[order]
        edges = np.searchsorted(bk_s, np.arange(n_buckets + 1))
        st2s = st2[order]
        en2s = en2[order]
        for b in np.nonzero(np.diff(edges) > 0)[0]:
            lo, hi = int(edges[b]), int(edges[b + 1])
            tri = np.stack([
                st2s[lo:hi], en2s[lo:hi],
                np.full(hi - lo, src_id, dtype=np.uint32),
            ], axis=1).astype("<u4")
            f = handles.get(int(b))
            if f is None:
                f = open(bucket_dir / f"b{int(b):04d}.{ext}", "wb")
                handles[int(b)] = f
                stats["nonempty"] += 1
            tri.tofile(f)
            stats["split_records"] += hi - lo

    def emit_v6(src_id: int, sh: np.ndarray, sl: np.ndarray,
                eh: np.ndarray, el: np.ndarray) -> None:
        # 128 位裁边:桶 b 覆盖 hi ∈ [b<<shift_hi, (b+1)<<shift_hi − 1]、lo
        # 全域;中间桶整覆盖,边界桶保留原起点/原终点。全 uint64 运算
        # (bits=0 会让移位数 = 位宽,numpy 越界移位无定义——CLI 层在
        # cmd_bucket / cmd_build 拒绝 family=v6 配 buckets=1,不走到这)
        b0 = sh >> np.uint64(shift_hi)
        b1 = eh >> np.uint64(shift_hi)
        lengths = (b1 - b0 + 1).astype(np.int64)  # np.repeat 要 int repeats
        rec = np.repeat(np.arange(len(sh), dtype=np.int64), lengths)
        cum = np.concatenate(([0], np.cumsum(lengths[:-1])))
        pos = np.arange(len(rec), dtype=np.int64) - np.repeat(cum, lengths)
        bk = (b0[rec].astype(np.int64) + pos).astype(np.uint64)
        keep_st = bk == b0[rec]
        keep_en = bk == b1[rec]
        st2h = np.where(keep_st, sh[rec], bk << np.uint64(shift_hi))
        st2l = np.where(keep_st, sl[rec], np.uint64(0))
        en2h = np.where(keep_en, eh[rec],
                        ((bk + np.uint64(1)) << np.uint64(shift_hi)) - np.uint64(1))
        en2l = np.where(keep_en, el[rec], np.uint64(_MASK64))
        order = np.lexsort((st2l, st2h, bk))
        bk_s = bk[order]
        edges = np.searchsorted(bk_s, np.arange(n_buckets + 1, dtype=np.uint64))
        st2hs = st2h[order]
        st2ls = st2l[order]
        en2hs = en2h[order]
        en2ls = en2l[order]
        for b in np.nonzero(np.diff(edges) > 0)[0]:
            lo, hi = int(edges[b]), int(edges[b + 1])
            tri = np.empty(hi - lo, dtype=_DT_REC_V6)
            tri["sh"] = st2hs[lo:hi]
            tri["sl"] = st2ls[lo:hi]
            tri["eh"] = en2hs[lo:hi]
            tri["el"] = en2ls[lo:hi]
            tri["src"] = src_id
            f = handles.get(int(b))
            if f is None:
                f = open(bucket_dir / f"b{int(b):04d}.{ext}", "wb")
                handles[int(b)] = f
                stats["nonempty"] += 1
            tri.tofile(f)
            stats["split_records"] += hi - lo

    try:
        for src_id, s in enumerate(sources):
            names.append({
                "name": s.name, "category": s.category,
                "is_threat": s.is_threat, "is_private": s.is_private,
                "epoch_label": s.epoch_label,
                "base": s.name.split("__")[0],
            })
            stats["records"] += len(s.st)
            for i in range(0, len(s.st), chunk):
                if v6:
                    emit_v6(src_id, s.st[i:i + chunk], s.st_lo[i:i + chunk],
                            s.en[i:i + chunk], s.en_lo[i:i + chunk])
                else:
                    emit(src_id, s.st[i:i + chunk], s.en[i:i + chunk])
    finally:
        for f in handles.values():
            f.flush()
            os.fsync(f.fileno())
            f.close()
        if handles:
            dfd = os.open(bucket_dir, os.O_RDONLY)
            try:
                os.fsync(dfd)
            finally:
                os.close(dfd)
    with open(out / "names.json", "w", encoding="utf-8") as f:
        json.dump(names, f, ensure_ascii=False)
        f.flush()
        os.fsync(f.fileno())
    dfd = os.open(out, os.O_RDONLY)
    try:
        os.fsync(dfd)
    finally:
        os.close(dfd)
    return BucketStats(
        sources=len(names), records=stats["records"],
        split_records=stats["split_records"], nonempty=stats["nonempty"],
        bytes_=stats["split_records"] * _REC_BYTES[family])


def cmd_synth(args) -> int:
    t0 = time.monotonic()
    try:
        base = load_base_sources(args.data, args.family)
    except (OSError, ValueError, lmdb.Error) as e:
        # lmdb.Error 不是 OSError 子类(_base/_hashretention 同款口径),坏数据目录
        # 走 rc=2 而不是 traceback
        print(f"proto-merged: cannot read data dir {args.data}: {e}", file=sys.stderr)
        return 2
    if not base:
        print(f"proto-merged: no enabled {args.family} source has records",
              file=sys.stderr)
        return 2
    base_records = sum(len(s.st) for s in base)
    k, extra = divmod(args.n_sources, len(base))
    head = (f"proto-merged: synth {args.family} mode={args.mode}"
            + (f" jitter_hosts={args.jitter_hosts}" if args.mode == "jitter" else "")
            + (f" coverage={args.coverage:g}" if args.coverage < 1.0 else "")
            + f" base_sources={len(base)} base_records={base_records}"
              f" k={k} extra={extra} sources={args.n_sources}")
    print(head)
    # 自检位宽按 family 取:v6 必须传 128,缺省 32 会把 hi 当 u32 用
    # (真实数据 hi ≥ 2^32 位图越界;OCR 2292 第一轮评论 2,f0ae5cde 修)
    width = 128 if args.family == "v6" else 32
    base_axis = _merge_axis_base(base)
    check_axis = count_axis_points(base, width)
    if base_axis != check_axis:
        print(f"proto-merged: self-check mismatch axis_points_base={base_axis}"
              f" axis_points_check={check_axis}", file=sys.stderr)
        return 1
    if args.mode == "copy":
        synth_axis = base_axis  # 副本共用基源数组,边界与基线完全重合(coverage < 1 时仍要数)
        if args.coverage < 1.0:
            synth_axis = count_axis_points(
                replicate(base, args.n_sources, "copy", args.seed,
                          coverage=args.coverage), width)  # v6 必传 128(OCR 2292 第二轮评论 1)
    else:
        synth_axis = count_axis_points(
            replicate(base, args.n_sources, "jitter", args.seed,
                      args.jitter_hosts, args.coverage), width)
    print(
        f"proto-merged: synth family={args.family} axis_points_base={base_axis}"
        f" axis_points_check={check_axis} axis_points_synth={synth_axis}"
        f" peak_rss_mb={_peak_rss_mb():.0f} secs={time.monotonic() - t0:.1f}")
    return 0


def _coverage(text: str) -> float:
    """--coverage 的 argparse type:(0, 1] 之外的值算用法错(退 2)。"""
    v = float(text)
    if not 0.0 < v <= 1.0:
        raise argparse.ArgumentTypeError(f"must be in (0, 1], got {text}")
    return v


def _peak_rss_mb() -> float:
    from ipdb import _segtable

    return _segtable.peak_rss_mb()


def cmd_bucket(args) -> int:
    t0 = time.monotonic()
    out_dir = Path(args.out)
    if out_dir.exists() and any(out_dir.iterdir()):
        print(f"proto-merged: out dir not empty: {out_dir}", file=sys.stderr)
        return 2
    try:
        base = load_base_sources(args.data, args.family)
    except (OSError, ValueError, lmdb.Error) as e:
        print(f"proto-merged: cannot read data dir {args.data}: {e}", file=sys.stderr)
        return 2
    if not base:
        print(f"proto-merged: no enabled {args.family} source has records",
              file=sys.stderr)
        return 2
    if not args.n_sources and args.coverage < 1.0:
        # --n-sources 0 走基源直通,不进 replicate,coverage 会被静默忽略
        # (评审 P3-2):直接拒绝,不让「设了参数但没生效」装成成功。
        print("proto-merged: --coverage only applies with --n-sources >= 1"
              " (0 means base sources only, nothing to subsample)",
              file=sys.stderr)
        return 2
    if args.n_sources:
        sources = replicate(
            base, args.n_sources, args.mode, args.seed, args.jitter_hosts,
            args.coverage)
        head = (f"proto-merged: bucket {args.family} mode={args.mode}"
                + (f" jitter_hosts={args.jitter_hosts}" if args.mode == "jitter" else "")
                + (f" coverage={args.coverage:g}" if args.coverage < 1.0 else "")
                + f" sources={args.n_sources}")
    else:
        sources = base
        head = f"proto-merged: bucket {args.family} mode=copy base_sources={len(base)}"
    stats = write_buckets(sources, out_dir,
                          n_buckets_bits=args.buckets.bit_length() - 1,
                          family=args.family)
    print(head)
    print(
        f"proto-merged: bucket records={stats.records}"
        f" family={args.family}"
        f" split_records={stats.split_records} nonempty={stats.nonempty}"
        f" bytes={stats.bytes_} peak_rss_mb={_peak_rss_mb():.0f}"
        f" secs={time.monotonic() - t0:.1f}")
    print(f"proto-merged: bucket out={out_dir.resolve()}")
    return 0


# 设计稿 §3.1 的富源封闭集合(进位图的来源;原型只按名单认,不做覆盖率分类)
_DENSE_DEFAULT_NAMES = (
    "dbip_city", "geolite_city", "ipinfo_lite", "sapics_origin_asn",
    "rir_delegated", "rir_org", "rir_abuse", "sapics_user_country")
_SPARSE_EVERY = 1024
# verify 对拍每这么多段归还一次映射驻留页(见 MergedTable.drop_pages;
# 2000 段 ≈ 320 KB 成员数据,归还成本可忽略)
_DROP_EVERY = 2000


@dataclass(frozen=True, slots=True)
class BuildStats:
    sources: int
    nseg: int  # 段数(= starts.u32 的项数)
    dense: int  # 进位图的来源数
    nb_dense: int  # 每段字节数 = ceil(dense / 8);全稀疏时 0
    fallback: int  # 1 = 密集源超位宽上限,整体回退全稀疏
    files_bytes: int  # 七个数据文件字节和
    n_tseg: int  # 有稀疏成员的段数(= tseg.u32 的项数)
    n_members: int  # members.u16 的项数
    bloom_bytes: int  # sbloom.bin 的字节数(= 14 + nbits / 8)
    max_bucket_records: int  # 最大单桶的记录数(T12 内存预算的输入)


def load_names(bucket_dir) -> list[dict]:
    """读桶目录的来源名单并核对必需键(缺键 = 坏输入,退 1)。"""
    names = json.loads((Path(bucket_dir) / "names.json").read_text(encoding="utf-8"))
    for i, n in enumerate(names):
        # epoch_label 也在必需键里:meta.json 的 epochs 段逐源读它,缺键要在
        # 这里走 ValueError(退 1)而不是后面 KeyError traceback
        for key in ("name", "base", "epoch_label"):
            if key not in n:
                raise ValueError(
                    f"proto-merged: names.json item {i} missing key {key!r}")
    return names


def write_sparse_idx(starts_path, sparse_path, every: int) -> int:
    """给 starts.u32 写稀疏索引(每 every 段一项:起点 u32 + 段号 u32,小端);
    返回项数。第 j 项 = (starts[j*every], j*every)。1024 段 × 4 字节 = 4096,
    一项恰对齐 starts.u32 的第 j 页,段不跨桶,无需过渡页(设计稿 §5.1)。
    空文件(0 段)返回 0 并写空 sparse.idx。
    """
    # fromfile 而不是 mmap:mmap 空文件先抛 ValueError,死分支顶掉真报错;
    # 且异常路径上 frombuffer 持有 mmap 导出指针,finally close 会抛 BufferError
    starts = np.fromfile(starts_path, dtype="<u4")
    nseg = len(starts)
    n_items = (nseg - 1) // every + 1
    if n_items:
        seg = np.arange(n_items, dtype=np.int64) * every
        out = np.empty((n_items, 2), dtype="<u4")
        out[:, 0] = starts[seg]
        out[:, 1] = seg
        out.tofile(sparse_path)
    else:
        Path(sparse_path).write_bytes(b"")
    return n_items



def write_sparse_idx_v6(starts_hi_path, starts_lo_path, sparse_path, every: int) -> int:
    """v6 稀疏索引:每 every 段一项 24 B _DT_SPARSE_V6(起点 hi、起点 lo、
    段号、保留 0),末尾补哨兵 (0, 0, nseg, 0) 保证读侧二分永远命中一项;
    返回项数含哨兵(= 页数 + 1,测试钉字节数 == 24×(页数+1))。1024 段 ×
    24 B = 24 KiB,一项对齐 starts.hi/lo.u64 的第 j 页,段不跨桶,无需过渡页
    (设计稿 §5.1)。空文件(0 段)只写哨兵。"""
    hi = np.fromfile(starts_hi_path, dtype="<u8")
    lo = np.fromfile(starts_lo_path, dtype="<u8")
    if len(hi) != len(lo):
        raise ValueError("proto-merged: starts.hi.u64 / starts.lo.u64 length mismatch")
    nseg = len(hi)
    n_pages = (nseg - 1) // every + 1
    seg = np.arange(n_pages, dtype=np.int64) * every
    out = np.zeros(n_pages + 1, dtype=_DT_SPARSE_V6)
    out["hi"][:n_pages] = hi[seg]
    out["lo"][:n_pages] = lo[seg]
    out["seg"][:n_pages] = seg
    out["seg"][n_pages] = nseg  # 哨兵:起点 (0, 0) 恒 ≤ 任何地址,二分必中
    out.tofile(sparse_path)
    return n_pages + 1


_DATA_FILES = _files_for("v4")  # v4 七件套(T13 评审 r1 P3-2:与 _files_for("v4") 同内容,别名消重)


def _bloom_add_many(bloom, keys) -> None:
    """numpy uint64 批量置位,结果与逐键 ``Bloom.add`` 相同:``_bloom
    ._bit_positions`` 的公式原样照抄成 uint64 数组运算——splitmix64 混响、
    delta = h 循环右移 47、(h + i·delta) mod nbits、位序 1 << (7 − (b & 7));
    uint64 加 / 乘 / 移位都按 2^64 自然回卷,接近 2^64 − 1 的键与纯 Python
    整数先 & 2^64−1 再取模同式(测试钉逐字节等价)。``bloom.bits`` 是
    bytearray,``np.frombuffer`` 拿共享视图,``np.bitwise_or.at`` 置位。"""
    h = np.asarray(keys, dtype=np.uint64).copy()
    h += np.uint64(0x9E3779B97F4A7C15)          # splitmix64,与 _bloom._mix64 同
    h ^= h >> np.uint64(30)
    h *= np.uint64(0xBF58476D1CE4E5B9)
    h ^= h >> np.uint64(27)
    h *= np.uint64(0x94D049BB133111EB)
    h ^= h >> np.uint64(31)
    delta = (h >> np.uint64(47)) | (h << np.uint64(17))  # 循环右移 47(LevelDB bloom.cc)
    bits = np.frombuffer(bloom.bits, dtype=np.uint8)
    nbits = np.uint64(bloom.nbits)
    for i in range(bloom.k):
        b = (h + np.uint64(i) * delta) % nbits
        byte = (b >> np.uint64(3)).astype(np.int64)
        mask = np.right_shift(np.uint8(128), (b & np.uint64(7)).astype(np.uint8))
        np.bitwise_or.at(bits, byte, mask)


def write_seg_bloom(tseg_path, out_path, bits_per_key: float = 10.0,
                    k: int = 5) -> dict:
    """从 tseg.u32 灌段号布隆写 sbloom.bin(T06 的 ``ipdb._bloom``,本函数
    只在建表侧加批量灌入,读侧格式不变)。``Bloom.sized`` 要预知键数,段号
    总数先由文件字节数得出;mmap 分块(每块 100 万项)读回转 uint64 批量
    置位。返回 {"bits_per_key", "k", "nbits"}(meta.json 的 bloom 段)。"""
    from ipdb import _bloom

    n = Path(tseg_path).stat().st_size // 4
    bloom = _bloom.Bloom.sized(n, bits_per_key, k)
    if n:
        with open(tseg_path, "rb") as f:
            mm = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
        try:
            step = 1 << 20
            for off in range(0, n, step):
                cnt = min(step, n - off)
                keys = np.frombuffer(mm, dtype="<u4", count=cnt, offset=off * 4)
                _bloom_add_many(bloom, keys.astype(np.uint64))
        finally:
            # frombuffer 持有 mmap 导出指针,先解除再 close;放 finally 是
            # 为了异常路径也解除,否则 mm.close() 自己抛 BufferError 顶掉原
            # 异常(同 write_sparse_idx 注释避开的坑)
            keys = None
            mm.close()
    with open(out_path, "wb") as f:
        f.write(bloom.to_bytes())
        f.flush()
        os.fsync(f.fileno())
    return {"bits_per_key": bits_per_key, "k": k, "nbits": bloom.nbits}


def content_digest(dir_, filenames) -> str:
    """content_digest(设计稿 §5.3):各数据文件流式 sha256,按文件名排序拼
    ``"<文件名>:<hex>\n"`` 再 sha256;meta.json 自身不在名单里。文件名字节
    序排序,摘要与平台字节序无关。"""
    top = hashlib.sha256()
    for name in sorted(filenames):
        h = hashlib.sha256()
        with open(Path(dir_) / name, "rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                h.update(chunk)
        top.update(f"{name}:{h.hexdigest()}\n".encode("ascii"))
    return top.hexdigest()


def _check_toff_u32(n_members: int) -> None:
    """toff.u32 是 u32 前缀和:去重后的成员对总数超 2^32 − 1 时 astype 会
    静默回卷、读侧 members[toff[i]:toff[i+1]] 切错段。抽成小函数是为了
    能直接钉 2^32 这个值域——夹具造不出这么多成员对(与 u16 来源数硬界
    同款,cmd_build 的 except (OSError, ValueError) 接住退 1)。"""
    if n_members > 0xFFFFFFFF:
        raise ValueError(
            f"proto-merged: {n_members} member pairs exceed u32 toff offsets"
            f" (4294967295)")


def _bucket_prepass(bdir, n_buckets, shift):
    """2286 按桶并行的顺序依赖前置:逐桶只读一遍,取 (有无记录, 最小起点,
    桶尾真终点 pending)。pending = 末记录恰在本桶边界结束(en + 1 == 桶
    终点 + 1,T08 裁边伪边界)时由下一桶补轴点;最小起点用于判定下一桶
    是否本来就从该点开始(是则不补,P1-1)。有了它,桶片段可以乱序算——
    worker 不再依赖前一桶的执行结果,prepend 链在父进程一次展开。"""
    info = []
    for b in range(n_buckets):
        path = bdir / f"b{b:04d}.u32"
        has_rec = False
        min_st = None
        pending_end = None
        if path.exists():
            flat = np.fromfile(path, dtype="<u4")
            if flat.size % 3:
                raise ValueError(
                    f"proto-merged: bucket file not a multiple of 12 bytes: {path}")
            if flat.size:
                rec = flat.reshape(-1, 3)
                has_rec = True
                min_st = int(rec[:, 0].min())
                if ((rec[:, 0].astype(np.int64) >> shift) != b).any() or \
                        ((rec[:, 1].astype(np.int64) >> shift) != b).any():
                    # 记录落在声称的桶外 = 桶位宽与 bucket 不一致:在开池前
                    # 拦下(review-2286-r1 P2-2),否则坏桶要等在途窗口算完
                    # 才在 worker 里冒错。int64 里右移,shift=32(bits=0)时
                    # 得 0 == b,不误报(review-2286-r2 Finding 5)
                    raise ValueError(
                        f"proto-merged: {path.name} holds records outside bucket"
                        f" {b}; --bucket-bits does not match bucket --buckets")
                if b + 1 < n_buckets:
                    b_end1 = (b + 1) << shift
                    if ((rec[:, 1].astype(np.uint64) + 1) == b_end1).any():
                        pending_end = b_end1
        info.append((has_rec, min_st, pending_end))
    return info


# n_buckets 不进签名(OCR-2293-1):挂起判定已随 prepass 前置,片段只取决于
# 本桶输入与 prepend,不依赖桶总数
def _bucket_job(b, bdir, shift, prepend, dense_idx, nb_dense, n_src):
    """单桶成员表片段(2286):读本桶文件、排序、事件去重算段轴、密集位图、
    扫段式成员表,返回五个流的片段与计数。片段只取决于本桶输入与 prepend。
    tseg 用本桶局部段号、toff 用桶内累计偏移(int64 承载)——父进程按桶序
    拼接时补全局 nseg_before / n_members 前缀再 astype("<u4"),与单线程
    流式版逐字节相同(arange(dtype="<u4") 与 int64 加前缀后截断的模 2^32
    行为一致)。jobs=1 也走同一条路,保证缺省与并行只有一个实现。"""
    p = bdir / f"b{b:04d}.u32"
    rec = None
    if p.exists():
        # 输入已由 _bucket_prepass 校验(review-2286-r2 Finding 1:非 12 字节
        # 整除与桶归属都在开池前拦下),这里不再重复校验
        flat = np.fromfile(p, dtype="<u4")
        if flat.size:
            rec = flat.reshape(-1, 3)
    frag = {"nseg": 0, "n_tseg": 0, "n_members": 0, "max_rec": 0,
            "starts": None, "enrich": b"", "members": b"",
            "tseg": np.empty(0, dtype=np.int64),
            "toff": np.empty(0, dtype=np.int64)}
    if rec is None:
        if prepend is None:
            return frag
        # 空桶只补一个轴点 + 全零 enrich 行(该段无任何成员)
        bs = np.array([prepend], dtype="<u4")
        st = en = src = np.empty(0, dtype=np.uint64)
    else:
        frag["max_rec"] = len(rec)
        order = np.lexsort((rec[:, 2], rec[:, 1], rec[:, 0]))
        st = rec[order, 0]
        en = rec[order, 1]
        src = rec[order, 2]
        # u64 里做终点 + 1,避开 2^32 − 1 的回绕;终点 + 1 == 本桶终点 + 1
        # 的丢弃(T08 裁剪出的桶尾伪边界;pending 的回补归 prepass + prepend)
        en1 = en.astype(np.uint64) + 1
        b_end1 = (b + 1) << shift
        events = np.unique(np.concatenate(
            [st.astype(np.uint64), en1[en1 != b_end1]]))
        if prepend is not None:
            events = np.unique(np.concatenate(
                [events, np.array([prepend], dtype=np.uint64)]))
        bs = events.astype(np.uint32)  # 本桶的段起点,升序去重
    nseg_local = len(bs)
    frag["nseg"] = nseg_local
    frag["starts"] = bs
    lo = np.searchsorted(bs, st, side="right") - 1
    hi = np.searchsorted(bs, en, side="right") - 1
    span = hi - lo + 1
    total = int(span.sum())
    if not total:
        # 空桶(只补轴点)也要写全零 enrich 行,行数与段数一致
        if nb_dense:
            frag["enrich"] = np.zeros(
                (nseg_local, nb_dense), dtype=np.uint8).tobytes()
        return frag
    # 密集源位图:只为 dense 源逐源展开覆盖段(T19 扫段式改造的一部分,
    # 不再为成员表物化全量 (段, 源) 对);bitwise_or.at 按 d_pos 升序
    # 逐源置位,与旧算法同序同结果
    if nb_dense:
        buf = np.zeros((nseg_local, nb_dense), dtype=np.uint8)
        flatbuf = buf.ravel()
        for d_pos, si in enumerate(dense_idx):
            m = src == si
            if not m.any():
                continue
            lo_d = lo[m]
            hi_d = hi[m]
            span_d = hi_d - lo_d + 1
            tot_d = int(span_d.sum())
            cum_d = np.concatenate(([0], np.cumsum(span_d[:-1])))
            segd = np.repeat(lo_d, span_d) + (
                np.arange(tot_d, dtype=np.int64) - np.repeat(cum_d, span_d))
            np.bitwise_or.at(
                flatbuf, segd * nb_dense + (d_pos >> 3),
                np.uint8(1 << (d_pos & 7)))
        frag["enrich"] = buf.tobytes()
    # 成员表(扫段式,T19 #2259):事件归并,加事件在段 lo(覆盖计数 +1)、
    # 删事件在段 hi+1(−1);段 [s_k, s_{k+1}) 的成员 = 计数 > 0 的来源号
    # (集合语义),升序 = flatnonzero 的自然序。加事件流天然有序,删事件流
    # 显式稳定排序;桶内记录已按桶裁边,活动集每桶独立重建不跨桶。
    # tseg / toff 先记局部值(int64),前缀归父进程
    dense_ids = np.array(dense_idx, dtype=np.int64)
    if len(dense_idx):
        m = ~np.isin(src, dense_ids)
        ev_src = src[m]
        ev_add = lo[m].astype(np.int32)
        ev_del = (hi[m] + 1).astype(np.int32)
    else:
        ev_src = src
        ev_add = lo.astype(np.int32)
        ev_del = (hi + 1).astype(np.int32)
    local_n = nseg_local
    dsel = np.flatnonzero(ev_del < local_n)
    dord = np.argsort(ev_del[dsel], kind="stable")
    ev_del = ev_del[dsel][dord]
    ev_src_del = ev_src[dsel][dord]
    change = np.unique(np.concatenate([ev_add, ev_del]))
    if not len(change):
        return frag
    counts = np.zeros(n_src, dtype=np.int32)
    ai = 0  # 加事件游标:ev_add[ai:] 尚未消费(两流都有序)
    di = 0  # 删事件游标:同上
    members_buf = bytearray()
    tseg_parts: list[np.ndarray] = []
    toff_parts: list[np.ndarray] = []
    cum = 0  # 桶内 toff 累计;桶前的 n_members 前缀由父进程补
    for ci in range(len(change)):
        pos = int(change[ci])
        pos_next = int(change[ci + 1]) if ci + 1 < len(change) else local_n
        a1 = int(np.searchsorted(ev_add, pos, side="right"))
        if a1 > ai:
            counts += np.bincount(ev_src[ai:a1], minlength=n_src)
            ai = a1
        d1 = int(np.searchsorted(ev_del, pos, side="right"))
        if d1 > di:
            counts -= np.bincount(ev_src_del[di:d1], minlength=n_src)
            di = d1
        members = np.flatnonzero(counts)
        if not members.size:
            continue
        row = members.astype("<u2")
        run = pos_next - pos
        # members.u16:stretch 内每段重复同一份成员;分块 tile 控制
        # 临时数组(每块 ≤ 2^22 项 = 8 MB)
        w = 0
        while w < run:
            c = min(run - w, max(1, (1 << 22) // row.size))
            members_buf += np.tile(row, c).tobytes()
            w += c
        # tseg:stretch 内每段一项(都有成员,局部号);toff:各段成员起始
        # 下标 = 桶内累计 + k×行宽
        tseg_parts.append(np.arange(pos, pos_next, dtype=np.int64))
        toff_parts.append(
            np.arange(run, dtype=np.int64) * row.size + cum)
        cum += run * row.size
        frag["n_tseg"] += run
        frag["n_members"] += run * row.size
    # bytearray 原样返回(OCR-2293-4):write 与 pickle 都收,免一次整块拷贝
    frag["members"] = members_buf
    frag["tseg"] = np.concatenate(tseg_parts)
    frag["toff"] = np.concatenate(toff_parts)
    return frag


def build_table(bucket_dir, out_dir, dense_base_names, max_dense: int = 16,
                n_buckets_bits: int = 8, jobs: int = 1,
                family: str = "v4") -> tuple[BuildStats, int]:
    """第 2 遍(task-T13 §4.2 签名契约:一个函数带 family 参数,v6 委托给
    build_table_v6;v4 路径本函数直做):逐桶排序、事件去重算段轴,
    顺序追加写 starts.u32 与 enrich.u8(密集源位图),再写 sparse.idx;
    同循环用「加事件(段起点)/ 删事件(段终点 + 1)」事件归并维护逐源覆盖
    计数(T19 扫段式,不物化 (段号, 来源号) 对),把计数 > 0 的来源号升序
    追加进 members.u16(去重:同一来源的重复记录在同段只计一次),去重后的段号
    写 tseg.u32,members 内偏移写 toff.u32(前缀和 + 哨兵,n_tseg + 1 项);
    循环结束后从 tseg 灌段号布隆 sbloom.bin,最后写 meta.json(含
    content_digest)。来源号是 u16:来源数超过 65,536 抛 ValueError(退 1,
    生产处置归 T18);toff 是 u32:去重后的成员对总数超过 2^32 − 1 同样
    抛 ValueError(原型硬界,位宽本身归 R10)。返回 (统计, 稀疏索引项数)。

    按桶并行(2286):桶间唯一的顺序依赖是桶尾真终点(pending)→ prepend
    判定与 tseg / toff 的全局前缀。prepass 先把 pending 与最小起点一次读出,
    prepend 链在父进程展开;每桶片段由 _bucket_job 独立算(jobs > 1 时走
    ProcessPoolExecutor,在途窗口 = 2×jobs 片段控峰值内存),父进程按桶序
    补前缀拼接。jobs 缺省 1 = 同一条实现顺序跑,产物与历史流式版逐字节
    相同(base67 / copy1000-a 实测七文件 cmp 全同,除 meta.json 耗时字段)。
    jobs 只作用于 v4 路径;v6 是独立实现(T13 裁:不与 v4 共循环),本票
    不接 --jobs,传了也不生效。"""
    if family == "v6":  # §4.2 签名契约:v6 全部委托,本函数不再走 v6 分支
        return build_table_v6(bucket_dir, out_dir, dense_base_names,
                              max_dense, n_buckets_bits=n_buckets_bits)
    t0 = time.monotonic()
    names = load_names(bucket_dir)
    if len(names) > 65536:
        raise ValueError(
            f"proto-merged: {len(names)} sources exceed u16 source ids (65536)")
    dense_want = set(dense_base_names)
    # base 或 name 二者匹配其一:副本按 name 点名(T12 copy1000-b 传 ≤16 个
    # 后缀名),基源按 base 点名;回退判定只数进位图的来源数
    dense_idx = sorted(
        i for i, n in enumerate(names)
        if n["base"] in dense_want or n["name"] in dense_want)
    fallback = 0
    if len(dense_idx) > max_dense:
        # 原型不报错退出,拿全稀疏的读数;生产口径(报错 / 阈值)归 T18
        fallback, dense_idx = 1, []
    dense = len(dense_idx)
    nb_dense = (dense + 7) // 8
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    max_bucket_records = 0
    bdir = Path(bucket_dir) / "buckets"
    shift = 32 - n_buckets_bits
    n_buckets = 1 << n_buckets_bits
    info = _bucket_prepass(bdir, n_buckets, shift)
    # prepend 链在父进程展开:上一桶挂起的桶尾真终点(= 本桶起点),
    # 本桶没有记录(或最小起点不等于它)时补轴点(P1-1)
    prepends = []
    prev_pending = None
    for has_rec, min_st, pending_end in info:
        prepends.append(
            prev_pending if prev_pending is not None
            and (not has_rec or min_st != prev_pending) else None)
        prev_pending = pending_end
    job_args = [(b, bdir, shift, prepends[b], dense_idx,
                 nb_dense, len(names)) for b in range(n_buckets)]
    with open(out / "starts.u32", "wb") as f_starts, \
            open(out / "enrich.u8", "wb") as f_enrich, \
            open(out / "members.u16", "wb") as f_members, \
            open(out / "tseg.u32", "wb") as f_tseg, \
            open(out / "toff.u32", "wb") as f_toff:
        nseg_before = 0
        nseg = 0
        n_tseg = 0
        n_members = 0
        args_iter = iter(job_args)
        ex = None
        futs = collections.deque()
        if jobs > 1:
            # 在途窗口 = 2×jobs 个桶片段:并行度给足,又不把全部桶的片段
            # 同时留在内存(jobs 由 --jobs 传,峰值内存 = 窗口 × 单桶片段)
            ex = concurrent.futures.ProcessPoolExecutor(max_workers=jobs)
        try:
            # 预提交在 try 内(OCR-2293-2):submit 抛 OSError / BrokenProcessPool
            # 时 finally 的 shutdown 也要跑到,库调用方不漏 worker
            if ex is not None:
                for _ in range(jobs * 2):
                    try:
                        futs.append(ex.submit(_bucket_job, *next(args_iter)))
                    except StopIteration:
                        break
            while True:
                if ex is not None:
                    if not futs:
                        break
                    frag = futs.popleft().result()
                    try:
                        futs.append(ex.submit(_bucket_job, *next(args_iter)))
                    except StopIteration:
                        pass
                else:
                    try:
                        frag = _bucket_job(*next(args_iter))
                    except StopIteration:
                        break
                # 按桶序拼接:tseg 补全局段号前缀、toff 补全局成员数前缀,
                # int64 加前缀后 astype("<u4")与单线程版模 2^32 行为一致
                if frag["starts"] is not None:
                    frag["starts"].tofile(f_starts)
                nseg += frag["nseg"]
                if frag["enrich"]:
                    f_enrich.write(frag["enrich"])
                if frag["members"]:
                    f_members.write(frag["members"])
                if frag["tseg"].size:
                    (frag["tseg"] + nseg_before).astype("<u4").tofile(f_tseg)
                if frag["toff"].size:
                    (frag["toff"] + n_members).astype("<u4").tofile(f_toff)
                nseg_before += frag["nseg"]
                n_tseg += frag["n_tseg"]
                n_members += frag["n_members"]
                max_bucket_records = max(max_bucket_records, frag["max_rec"])
                # 释放本桶片段再取下一桶,jobs=1 时不让上一桶的 members 跨轮
                # 存活叠加峰值(review-2286-r1 P2-3)
                frag = None
        finally:
            if ex is not None:
                # cancel_futures=True(OCR-2293-2):worker 报错时不等在途窗口
                # 里未开跑的桶任务算完才把错冒出来
                ex.shutdown(cancel_futures=True)
        _check_toff_u32(n_members)
        np.array([n_members], dtype="<u4").tofile(f_toff)
        for f in (f_starts, f_enrich, f_members, f_tseg, f_toff):
            f.flush()
            os.fsync(f.fileno())
    n_items = write_sparse_idx(out / "starts.u32", out / "sparse.idx", _SPARSE_EVERY)
    with open(out / "sparse.idx", "rb") as f_sparse:
        # write_sparse_idx 用 tofile / write_bytes 写出,自己不 fsync;docstring
        # 「七个数据文件各 fsync」的口径在这里补齐(先例 _segtable._write_fsync,
        # #2308 已删,见 T17 工作日志)
        os.fsync(f_sparse.fileno())
    if (out / "tseg.u32").stat().st_size // 4 != n_tseg:
        raise ValueError("proto-merged: tseg.u32 item count self-check mismatch")
    bloom = write_seg_bloom(out / "tseg.u32", out / "sbloom.bin")
    files_bytes = sum((out / n).stat().st_size for n in _DATA_FILES)
    dense_set = set(dense_idx)
    meta = {
        "format": 2,
        "family": "v4",
        "names": [n["name"] for n in names],
        "epochs": [n["epoch_label"] for n in names],
        "dense_names": [names[i]["name"] for i in dense_idx],
        "sparse_names": [n["name"] for i, n in enumerate(names)
                         if i not in dense_set],
        "nseg": nseg,
        "nb_dense": nb_dense,
        "n_tseg": n_tseg,
        "n_members": n_members,
        "bloom": bloom,
        "max_dense": max_dense,
        "fallback": fallback,
        "sparse_every": _SPARSE_EVERY,
        "build_seconds": round(time.monotonic() - t0, 2),
        "content_digest": content_digest(out, _DATA_FILES),
    }
    with open(out / "meta.json", "w", encoding="utf-8") as f:
        json.dump(meta, f, ensure_ascii=False)
        f.flush()
        os.fsync(f.fileno())
    dfd = os.open(out, os.O_RDONLY)
    try:
        os.fsync(dfd)
    finally:
        os.close(dfd)
    return BuildStats(
        sources=len(names), nseg=nseg, dense=dense, nb_dense=nb_dense,
        fallback=fallback, files_bytes=files_bytes, n_tseg=n_tseg,
        n_members=n_members,
        bloom_bytes=(out / "sbloom.bin").stat().st_size,
        max_bucket_records=max_bucket_records), n_items



def build_table_v6(bucket_dir, out_dir, dense_base_names, max_dense: int = 16,
                   n_buckets_bits: int = 8) -> tuple[BuildStats, int]:
    """第 2 遍 v6(格式 2;task-T13 §2):与 build_table 同一套事件归并(T19
    扫段式),差异全在 128 位——桶文件 b%04d.v6 每条 34 B _DT_REC_V6、段轴拆
    starts.hi.u64 + starts.lo.u64 两文件、段定位走 _v6_segidx(128 位
    side='right')、终点 + 1 带进位(_v6_en1);回绕到 (0, 0) 的 en1(终点 =
    2^128−1,F1 轴尾闭区间不造合成轴尾点)与桶尾伪边界 ((b+1)<<shift_hi, 0)
    同 v4 口径丢弃 / 挂起补回;sparse.idx 每项 24 B 带哨兵。单独成函数不与
    v4 共循环:事件归并热循环里插 family 分支会把已验证的 v4 路径搅进回归
    面,两份各自钉测试。meta 比 v4 多 axis_format / sparse_entry_bytes /
    bucket_record 三键。返回 (统计, sparse 项数含哨兵)。"""
    t0 = time.monotonic()
    if n_buckets_bits == 0:
        raise ValueError("proto_merged: family v6 needs n_buckets_bits >= 1")
    names = load_names(bucket_dir)
    if len(names) > 65536:
        raise ValueError(
            f"proto-merged: {len(names)} sources exceed u16 source ids (65536)")
    dense_want = set(dense_base_names)
    # base 或 name 二者匹配其一(与 v4 同口径:副本按 name 点名,基源按 base)
    dense_idx = sorted(
        i for i, n in enumerate(names)
        if n["base"] in dense_want or n["name"] in dense_want)
    fallback = 0
    if len(dense_idx) > max_dense:
        # 原型不报错退出,拿全稀疏的读数;生产口径(报错 / 阈值)归 T18
        fallback, dense_idx = 1, []
    dense = len(dense_idx)
    nb_dense = (dense + 7) // 8
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    nseg = 0
    n_tseg = 0
    n_members = 0
    dense_ids = np.array(dense_idx, dtype=np.int64)
    max_bucket_records = 0
    bdir = Path(bucket_dir) / "buckets"
    shift_hi = 64 - n_buckets_bits
    n_buckets = 1 << n_buckets_bits
    pending = None  # 上一桶挂起的桶尾真终点 (hi, lo);末桶不会挂起
    with open(out / "starts.hi.u64", "wb") as f_hi, \
            open(out / "starts.lo.u64", "wb") as f_lo, \
            open(out / "enrich.u8", "wb") as f_enrich, \
            open(out / "members.u16", "wb") as f_members, \
            open(out / "tseg.u32", "wb") as f_tseg, \
            open(out / "toff.u32", "wb") as f_toff:
        for b in range(n_buckets):
            p = bdir / f"b{b:04d}.v6"
            rec = None
            if p.exists():
                sz = p.stat().st_size
                if sz % _REC_BYTES["v6"]:
                    raise ValueError(
                        f"proto-merged: bucket file not a multiple of"
                        f" {_REC_BYTES['v6']} bytes: {p}")
                if sz:
                    rec = np.fromfile(p, dtype=_DT_REC_V6)
                    # 桶内记录必须真的属于桶 b(v4 同款防呆:bits 与 bucket
                    # --buckets 不一致时静默写坏段轴)
                    if ((rec["sh"] >> np.uint64(shift_hi)) != b).any() or \
                            ((rec["eh"] >> np.uint64(shift_hi)) != b).any():
                        raise ValueError(
                            f"proto-merged: {p.name} holds records outside bucket"
                            f" {b}; --bucket-bits does not match bucket --buckets")
            prepend = None
            if pending is not None:
                # 「有记录以 pending 为起点」要逐行比对,不能 (min_hi, min_lo)
                # 各自取最小再拼对——两最小可能来自不同记录,误判会丢桶尾
                # 真终点的轴点(OCR 2292 第一轮评论 3,f0ae5cde 修;v4 单字段 min 无此问题)
                if rec is None or not ((rec["sh"] == pending[0])
                                       & (rec["sl"] == pending[1])).any():
                    prepend = pending
                pending = None
            if rec is None:
                if prepend is None:
                    continue
                # 空桶只补一个轴点 + 全零 enrich 行(该段无任何成员)
                bs = np.empty(1, dtype=_V6_DT)
                bs["hi"][0], bs["lo"][0] = prepend
                st_h = st_l = en_h = en_l = src = np.empty(0, dtype=np.uint64)
                en1h = en1l = np.empty(0, dtype=np.uint64)
            else:
                max_bucket_records = max(max_bucket_records, len(rec))
                order = np.lexsort((rec["src"], rec["el"], rec["eh"],
                                    rec["sl"], rec["sh"]))
                st_h, st_l = rec["sh"][order], rec["sl"][order]
                en_h, en_l = rec["eh"][order], rec["el"][order]
                src = rec["src"][order]
                # u64 终点 + 1 带进位;en1 回绕到 (0, 0)(终点 = 2^128−1)与
                # 桶尾伪边界 ((b+1)<<shift_hi, 0) 都不进事件(F1 轴尾闭区间;
                # T08 裁剪出的桶尾伪边界由挂起 / 补回机制管,同 v4)
                en1h, en1l = _v6_en1(en_h, en_l)
                b_end1 = np.uint64(((b + 1) << shift_hi) & _MASK64)
                drop = (en1h == b_end1) & (en1l == 0)
                if b + 1 < n_buckets and drop.any():
                    pending = (int(b_end1), 0)
                ev_h = np.concatenate([st_h, en1h[~drop]])
                ev_l = np.concatenate([st_l, en1l[~drop]])
                if prepend is not None:
                    # dtype 必须显式 u64:Python int 列表会被拼成 int64,
                    # u64 ∪ int64 提升成 float64,真数据 hi≈2^61 会被舍到
                    # 2^9 粒度、段边界静默漂移(v4 同位处用 np.array(dtype)
                    # 就是这个原因;T13 评审 r1 P1-1,已复现)
                    ev_h = np.concatenate(
                        [ev_h, np.array([prepend[0]], dtype=np.uint64)])
                    ev_l = np.concatenate(
                        [ev_l, np.array([prepend[1]], dtype=np.uint64)])
                # 128 位排序去重:显式 lexsort((lo, hi)) + 相邻比较,不靠
                # structured 数组的 np.unique 排序语义(与段轴全程只走两个
                # u64 平行数组同口径)
                ord2 = np.lexsort((ev_l, ev_h))
                ev_h, ev_l = ev_h[ord2], ev_l[ord2]
                if len(ev_h):
                    keep = np.empty(len(ev_h), dtype=bool)
                    keep[0] = True
                    keep[1:] = ((ev_h[1:] != ev_h[:-1])
                                | (ev_l[1:] != ev_l[:-1]))
                    ev_h, ev_l = ev_h[keep], ev_l[keep]
                bs = np.empty(len(ev_h), dtype=_V6_DT)
                bs["hi"], bs["lo"] = ev_h, ev_l
            bs["hi"].tofile(f_hi)
            bs["lo"].tofile(f_lo)
            nseg_before = nseg
            nseg += len(bs)
            bs_hi, bs_lo = bs["hi"], bs["lo"]
            lo = _v6_segidx(bs_hi, bs_lo, st_h, st_l) - 1
            hi = _v6_segidx(bs_hi, bs_lo, en_h, en_l) - 1
            span = hi - lo + 1
            total = int(span.sum())
            if not total:
                # 空桶(只补轴点)也要写全零 enrich 行,行数与段数一致
                if nb_dense:
                    np.zeros((len(bs), nb_dense), dtype=np.uint8).tofile(f_enrich)
                continue
            # 密集源位图(T19 扫段式,与 v4 同一套算法,只换 128 位的段定位)
            if nb_dense:
                buf = np.zeros((len(bs), nb_dense), dtype=np.uint8)
                flatbuf = buf.ravel()
                for d_pos, si in enumerate(dense_idx):
                    m = src == si
                    if not m.any():
                        continue
                    lo_d = lo[m]
                    hi_d = hi[m]
                    span_d = hi_d - lo_d + 1
                    tot_d = int(span_d.sum())
                    cum_d = np.concatenate(([0], np.cumsum(span_d[:-1])))
                    segd = np.repeat(lo_d, span_d) + (
                        np.arange(tot_d, dtype=np.int64) - np.repeat(cum_d, span_d))
                    np.bitwise_or.at(
                        flatbuf, segd * nb_dense + (d_pos >> 3),
                        np.uint8(1 << (d_pos & 7)))
                buf.tofile(f_enrich)
            # 成员表(扫段式,T19 #2259):事件归并,与 v4 逐行同款;段号是
            # 一维 int,128 位只影响上面 lo/hi 怎么算出来
            if len(dense_idx):
                m = ~np.isin(src, dense_ids)
                ev_src = src[m]
                ev_add = lo[m].astype(np.int32)
                ev_del = (hi[m] + 1).astype(np.int32)
            else:
                ev_src = src
                ev_add = lo.astype(np.int32)
                ev_del = (hi + 1).astype(np.int32)
            # 删事件流不单调(hi+1 只在同 st 内有序),显式稳定排序
            local_n = len(bs)
            dsel = np.flatnonzero(ev_del < local_n)
            dord = np.argsort(ev_del[dsel], kind="stable")
            ev_del = ev_del[dsel][dord]
            ev_src_del = ev_src[dsel][dord]
            change = np.unique(np.concatenate([ev_add, ev_del]))
            if len(change):
                counts = np.zeros(len(names), dtype=np.int32)
                n_src = len(names)
                ai = 0  # 加事件游标
                di = 0  # 删事件游标
                for ci in range(len(change)):
                    p = int(change[ci])
                    p_next = int(change[ci + 1]) if ci + 1 < len(change) else local_n
                    a1 = int(np.searchsorted(ev_add, p, side="right"))
                    if a1 > ai:
                        counts += np.bincount(ev_src[ai:a1], minlength=n_src)
                        ai = a1
                    d1 = int(np.searchsorted(ev_del, p, side="right"))
                    if d1 > di:
                        counts -= np.bincount(ev_src_del[di:d1], minlength=n_src)
                        di = d1
                    members = np.flatnonzero(counts)
                    if not members.size:
                        continue
                    row = members.astype("<u2")
                    run = p_next - p
                    w = 0
                    while w < run:
                        c = min(run - w, max(1, (1 << 22) // row.size))
                        np.tile(row, c).tofile(f_members)
                        w += c
                    np.arange(nseg_before + p, nseg_before + p_next,
                              dtype="<u4").tofile(f_tseg)
                    (np.arange(run, dtype=np.int64) * row.size
                     + n_members).astype("<u4").tofile(f_toff)
                    n_tseg += run
                    n_members += run * row.size
                # 本桶记录侧临时全放开(同 v4:峰值常驻只留事件数组与 change)
                del rec, order, st_h, st_l, en_h, en_l, src, en1h, en1l
                del lo, hi, span, total
                del ev_src, ev_add, ev_del, ev_src_del, dsel, dord, change
                if members.size:
                    del row
                del counts, members
        _check_toff_u32(n_members)
        np.array([n_members], dtype="<u4").tofile(f_toff)
        for f in (f_hi, f_lo, f_enrich, f_members, f_tseg, f_toff):
            f.flush()
            os.fsync(f.fileno())
    n_items = write_sparse_idx_v6(
        out / "starts.hi.u64", out / "starts.lo.u64", out / "sparse.idx",
        _SPARSE_EVERY)
    with open(out / "sparse.idx", "rb") as f_sparse:
        os.fsync(f_sparse.fileno())
    if (out / "tseg.u32").stat().st_size // 4 != n_tseg:
        raise ValueError("proto-merged: tseg.u32 item count self-check mismatch")
    bloom = write_seg_bloom(out / "tseg.u32", out / "sbloom.bin")
    files_bytes = sum((out / n).stat().st_size for n in _files_for("v6"))
    dense_set = set(dense_idx)
    meta = {
        "format": 2,
        "family": "v6",
        "axis_format": "hi-lo-u64",
        "sparse_entry_bytes": _DT_SPARSE_V6.itemsize,
        "bucket_record": "<QQQQH",
        "names": [n["name"] for n in names],
        "epochs": [n["epoch_label"] for n in names],
        "dense_names": [names[i]["name"] for i in dense_idx],
        "sparse_names": [n["name"] for i, n in enumerate(names)
                         if i not in dense_set],
        "nseg": nseg,
        "nb_dense": nb_dense,
        "n_tseg": n_tseg,
        "n_members": n_members,
        "bloom": bloom,
        "max_dense": max_dense,
        "fallback": fallback,
        "sparse_every": _SPARSE_EVERY,
        "build_seconds": round(time.monotonic() - t0, 2),
        "content_digest": content_digest(out, _files_for("v6")),
    }
    with open(out / "meta.json", "w", encoding="utf-8") as f:
        json.dump(meta, f, ensure_ascii=False)
        f.flush()
        os.fsync(f.fileno())
    dfd = os.open(out, os.O_RDONLY)
    try:
        os.fsync(dfd)
    finally:
        os.close(dfd)
    return BuildStats(
        sources=len(names), nseg=nseg, dense=dense, nb_dense=nb_dense,
        fallback=fallback, files_bytes=files_bytes, n_tseg=n_tseg,
        n_members=n_members,
        bloom_bytes=(out / "sbloom.bin").stat().st_size,
        max_bucket_records=max_bucket_records), n_items


def cmd_build(args) -> int:
    t0 = time.monotonic()
    out_dir = Path(args.out)
    if out_dir.exists() and any(out_dir.iterdir()):
        print(f"proto-merged: out dir not empty: {out_dir}", file=sys.stderr)
        return 2
    bdir = Path(args.buckets)
    if not (bdir / "names.json").is_file():
        print(f"proto-merged: cannot read bucket dir {bdir}: names.json missing",
              file=sys.stderr)
        return 2
    dense_names = [s for s in args.dense_names.split(",") if s]
    family = args.family
    ext = "u32" if family == "v4" else "v6"
    bsub = bdir / "buckets"
    if not bsub.is_dir():
        print(f"proto-merged: cannot read bucket dir {bdir}: buckets/ missing",
              file=sys.stderr)
        return 2
    # family 交叉校验(OCR 2292 第一轮评论 5,f0ae5cde 修):对 v4 桶目录跑 v6 build 会 glob 到零个
    # 桶文件、把所有桶当空桶,静默写出 nseg=0 的表;发现另一族后缀的桶文件
    # 就报错退 2
    other_ext = "v6" if family == "v4" else "u32"
    if not any(bsub.glob(f"b*.{ext}")) and any(bsub.glob(f"b*.{other_ext}")):
        print(f"proto-merged: no b*.{ext} bucket files in {bsub} but"
              f" b*.{other_ext} found; --family does not match the bucket dir",
              file=sys.stderr)
        return 2
    n_buckets = 1 << args.bucket_bits
    overflow = sorted(
        q.name for q in bsub.glob(f"b*.{ext}")
        if q.stem[1:].isdigit() and int(q.stem[1:]) >= n_buckets)
    if overflow:
        print(f"proto-merged: bucket file(s) {','.join(overflow[:3])} … exceed"
              f" --bucket-bits {args.bucket_bits} ({n_buckets} buckets);"
              f" pass the --bucket-bits used by bucket",
              file=sys.stderr)
        return 2
    try:
        try:
            # family 参数单一入口(task-T13 §4.2):v4/v6 的分派收在
            # build_table 里,调用方不自己选函数
            stats, _n_items = build_table(bdir, out_dir, dense_names,
                                          args.max_dense,
                                          n_buckets_bits=args.bucket_bits,
                                          jobs=args.jobs, family=family)
        except concurrent.futures.process.BrokenProcessPool as e:
            # OCR 二轮评论 1:--jobs > 1 时 worker 被看门狗杀
            # (BrokenProcessPool,RuntimeError 子类)不在下面的
            # (OSError, ValueError) 里,会把半成品留在 --out 里让重跑撞
            # 「out dir not empty」;转 OSError 走下面同一套清理契约,
            # 文案带上原始异常
            raise OSError(
                f"build worker pool broken: {e}") from e
    except (OSError, ValueError) as e:
        # 缺键 / 桶文件长度不是记录宽的倍数 / 桶内记录越界 / 来源数超 u16 硬界
        # = 坏输入退 1;目录读不到走上面的 2。中途失败清掉本次新建的输出件,
        # 免得重跑撞「out dir not empty」(进 out 时已确保为空,删这几个名字安全)
        print(f"proto-merged: {e}", file=sys.stderr)
        for name in (*_files_for(family), "meta.json"):
            q = out_dir / name
            if q.exists():
                q.unlink()
        return 1
    print(
        f"proto-merged: build family={family} sources={stats.sources} nseg={stats.nseg}"
        f" nb_dense={stats.nb_dense} dense={stats.dense}"
        f" fallback={stats.fallback} sparse={stats.sources - stats.dense}"
        f" n_tseg={stats.n_tseg} n_members={stats.n_members}"
        f" bloom_mib={stats.bloom_bytes / (1 << 20):.1f}"
        f" files_bytes={stats.files_bytes}"
        f" max_bucket_records={stats.max_bucket_records}"
        f" peak_rss_mb={_peak_rss_mb():.0f} secs={time.monotonic() - t0:.1f}")
    digest = json.loads(
        (out_dir / "meta.json").read_text(encoding="utf-8"))["content_digest"]
    print(f"proto-merged: build out={out_dir.resolve()}"
          f" content_digest={digest} sparse_items={_n_items}")
    return 0


class MergedTable:
    """合并表读侧(只读;mmap 六个数据文件 + 布隆常驻,设计稿 §4.1)。

    ``locate(addr)`` 恒读一页段轴:稀疏索引(每 sparse_every 段一项,写侧
    meta 落盘,读侧不自写页宽)找最后一个
    起点 ≤ 地址的项,它的段号所在页就是答案页——稀疏项起点 ≤ 地址,页内
    二分必中;``members(addr)`` = 富化位图行 ∪ 成员表(成员表前先问段号
    布隆,真也不直读,``tseg`` 二分确认段号在表里才读,假阳性不多回)。
    成员 ≠ 判有,证据仍在各源自己的库里。
    """

    def __init__(self, dir_):
        d = Path(dir_)
        self.meta = json.loads((d / "meta.json").read_text(encoding="utf-8"))
        self.names: list[str] = self.meta["names"]
        self.nseg: int = self.meta["nseg"]
        self.nb_dense: int = self.meta["nb_dense"]
        # 密集源的来源号 = 名字在 names 里的位置;__init__ 预算,查询不查
        self._dense_ids = [self.names.index(n)
                           for n in self.meta.get("dense_names", [])]
        # 页宽与写侧 _SPARSE_EVERY 同源:meta 落盘了 sparse_every,读侧读它,
        # 不写死 1024(OCR-2277-1:改写侧常量时读侧静默定位到错页)
        self._every = int(self.meta.get("sparse_every", _SPARSE_EVERY))
        self._mmaps: list[mmap.mmap] = []

        def _mm(name: str) -> mmap.mmap:
            f = open(d / name, "rb")
            m = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
            f.close()
            self._mmaps.append(m)
            return m

        # 数据面用 ndarray 视图不用 memoryview 切片:CPython 3.12 对 cast 后
        # 的 memoryview 每次切片都留一个不释放的 buffer export(copy1000
        # 实测:locate/members 循环 RSS 线性涨到 3.3 GB,close 报
        # BufferError: cannot close exported pointers exist);frombuffer 只
        # 建一个常驻 export,切片是普通 ndarray 视图,不泄
        self._starts = np.frombuffer(_mm("starts.u32"), dtype="<u4")
        # nb_dense == 0 时 enrich.u8 是合法的 0 字节文件,mmap 不了,置 None
        self._enrich = _mm("enrich.u8") if self.nb_dense else None

        def _arr(name: str, dt) -> np.ndarray:
            # 全密集表 members.u16 是合法的 0 字节文件,mmap 不了,给空视图
            p = d / name
            if p.stat().st_size == 0:
                return np.empty(0, dtype=dt)
            return np.frombuffer(_mm(name), dtype=dt)

        self._members = _arr("members.u16", "<u2")
        self._tseg = _arr("tseg.u32", "<u4")
        self._toff = _arr("toff.u32", "<u4")
        from ipdb import _bloom
        self._bloom = _bloom.Bloom.from_bytes(_mm("sbloom.bin"))
        # sparse.idx 每项 8 字节(起点 + 段号);拆成两个 Python 列表预算好,
        # 查询只做 bisect
        sparse = np.frombuffer(_mm("sparse.idx"), dtype="<u4")
        self._sparse_starts = sparse[0::2].tolist()
        self._sparse_segnos = sparse[1::2].tolist()
        self._axis_pages = 0
        self._closed = False

    @property
    def axis_pages_read(self) -> int:
        """本次进程 locate 累计读的段轴页数(去重前,每次进页 +1)。"""
        return self._axis_pages

    def drop_pages(self) -> None:
        """把映射文件的驻留页还给 OS(madvise MADV_DONTNEED;文件只读、
        页干净,再访问自动从 page cache 重缺页,数据不丢)。

        批量随机访问会连带预读把整个 members.u16 的映射顶进 RSS(copy1000
        实测:20 万次 members RSS 线性涨到 3.3 GB,RSS 计入映射文件页,
        与对象泄漏无关),不归还则 verify 峰值随表线性长。
        """
        if self._closed:
            return
        for m in self._mmaps:
            try:
                m.madvise(mmap.MADV_DONTNEED)
            except (OSError, ValueError):
                pass

    def locate(self, addr: int) -> int | None:
        """段号 = 最后一个起点 ≤ addr 的段;addr 在首段之前 → None。

        首段之前只读稀疏索引第 0 项的起点判掉,不碰段轴(不计页数)。
        """
        if self._closed:
            raise ValueError("MergedTable is closed")
        if addr < 0:
            raise ValueError(f"negative address: {addr}")
        if not self._sparse_starts or addr < self._sparse_starts[0]:
            return None
        j = bisect.bisect_right(self._sparse_starts, addr) - 1
        page = self._sparse_segnos[j] // self._every
        base = page * self._every
        page_mv = self._starts[base:base + self._every]  # 末页不完整,切片照常
        idx = bisect.bisect_right(page_mv, addr) - 1
        self._axis_pages += 1
        return base + idx

    def _members_at(self, idx: int) -> list[int]:
        """已知段号的成员来源号(locate 之外的部分);cmd_query 用它避免
        对同一地址 locate 两次、把 axis_pages_read 多计一页。"""
        if self._closed:
            raise ValueError("MergedTable is closed")
        out: set[int] = set()
        if self.nb_dense:
            row = self._enrich[idx * self.nb_dense:(idx + 1) * self.nb_dense]
            for pos, did in enumerate(self._dense_ids):
                if row[pos >> 3] >> (pos & 7) & 1:
                    out.add(did)
        if idx in self._bloom:
            i = bisect.bisect_left(self._tseg, idx)
            if i < len(self._tseg) and self._tseg[i] == idx:
                # 不直 update 视图切片:切片若走 memoryview 会留 buffer export
                # (见 __init__ 注释);ndarray 视图不泄;元素转 int,不把
                # np.uint16 漏给调用方(1 << np.uint16 会截断;集合比较靠
                # 数值相等,掩不显问题)
                out.update(map(int,
                    self._members[self._toff[i]:self._toff[i + 1]]))
        return sorted(out)

    def members(self, addr: int) -> list[int]:
        """来源号升序去重:位图行 ∪ 成员表(布隆说有才走成员表,且 tseg
        二分必须真命中——布隆假阳性只多一次二分,不多回成员)。"""
        idx = self.locate(addr)
        return [] if idx is None else self._members_at(idx)

    def member_names(self, addr: int) -> list[str]:
        return [self.names[i] for i in self.members(addr)]

    def close(self) -> None:
        if self._closed:
            return
        # 先放掉引用(memoryview release / ndarray 解引用),否则 mmap.close()
        # 抛 BufferError: cannot close exported pointers exist(先例
        # _segtable.SegTable.close);循环变量 v 本身持最后一个引用,循环后
        # 也要删,否则最后一个文件的导出不释放
        for attr in ("_starts", "_members", "_tseg", "_toff"):
            v = getattr(self, attr, None)
            if v is not None:
                if isinstance(v, memoryview):
                    v.release()
                delattr(self, attr)
        del v
        self._bloom = None
        self._enrich = None
        for m in self._mmaps:
            m.close()
        self._mmaps = []
        self._closed = True


class MergedTableV6(MergedTable):
    """v6(格式 2)读侧:文件面与 v4 差异全在段轴——starts 拆 hi / lo 两个
    u64 文件、sparse.idx 24 B 一项(末项是哨兵 (0, 0, nseg, 0),不进二分名
    单:(0, 0) 恒 ≤ 任何地址,进了会恒中最后一项)、页内二分改手写
    ((hi, lo) 字典序,u64 对没有现成 bisect);enrich / members / tseg /
    toff / sbloom 五件与 v4 同格式同算法,直接复用父类。地址是 128 位
    int(调用方把 IPv6Address 转好)。"""

    def __init__(self, dir_):
        d = Path(dir_)
        self.meta = json.loads((d / "meta.json").read_text(encoding="utf-8"))
        if self.meta.get("family") != "v6":
            raise ValueError(f"not a v6 table (meta.family): {d}")
        self.names: list[str] = self.meta["names"]
        self.nseg: int = self.meta["nseg"]
        self.nb_dense: int = self.meta["nb_dense"]
        self._dense_ids = [self.names.index(n)
                           for n in self.meta.get("dense_names", [])]
        self._every = int(self.meta.get("sparse_every", _SPARSE_EVERY))
        self._mmaps: list[mmap.mmap] = []

        def _mm(name: str) -> mmap.mmap:
            f = open(d / name, "rb")
            m = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
            f.close()
            self._mmaps.append(m)
            return m

        # ndarray 视图不用 memoryview 切片(同父类,Copy 1000 教训)
        self._starts_hi = np.frombuffer(_mm("starts.hi.u64"), dtype="<u8")
        self._starts_lo = np.frombuffer(_mm("starts.lo.u64"), dtype="<u8")
        self._enrich = _mm("enrich.u8") if self.nb_dense else None

        def _arr(name: str, dt) -> np.ndarray:
            # 全密集表 members.u16 是合法的 0 字节文件,mmap 不了,给空视图
            p = d / name
            if p.stat().st_size == 0:
                return np.empty(0, dtype=dt)
            return np.frombuffer(_mm(name), dtype=dt)

        self._members = _arr("members.u16", "<u2")
        self._tseg = _arr("tseg.u32", "<u4")
        self._toff = _arr("toff.u32", "<u4")
        from ipdb import _bloom
        self._bloom = _bloom.Bloom.from_bytes(_mm("sbloom.bin"))
        sparse = np.frombuffer(_mm("sparse.idx"), dtype=_DT_SPARSE_V6)
        # 末项哨兵不进二分名单(见类 docstring);段号 == nseg 钉哨兵身份
        if len(sparse) == 0 or int(sparse[-1]["seg"]) != self.nseg:
            raise ValueError(f"sparse.idx missing sentinel: {d}")
        body = sparse[:-1]
        self._sparse_keys = list(zip(body["hi"].tolist(), body["lo"].tolist()))
        self._sparse_segnos = body["seg"].tolist()
        self._axis_pages = 0
        self._closed = False

    def locate(self, addr: int) -> int | None:
        """段号 = 最后一个起点 ≤ addr 的段(v6 语义同 v4);addr 在首段
        之前 → None。addr 是 128 位 int。"""
        if self._closed:
            raise ValueError("MergedTableV6 is closed")
        if addr < 0 or addr >> 128:
            raise ValueError(f"not a 128-bit address: {addr}")
        if not self._sparse_keys:
            return None
        qh, ql = addr >> 64, addr & _MASK64
        if (qh, ql) < self._sparse_keys[0]:
            return None
        j = bisect.bisect_right(self._sparse_keys, (qh, ql)) - 1
        base = self._sparse_segnos[j]
        end = min(base + self._every, self.nseg)
        his, los = self._starts_hi, self._starts_lo
        lo_b, hi_b = base, end  # 手写 bisect_right on (hi, lo) 字典序
        while lo_b < hi_b:
            mid = (lo_b + hi_b) // 2
            if (int(his[mid]), int(los[mid])) <= (qh, ql):
                lo_b = mid + 1
            else:
                hi_b = mid
        self._axis_pages += 1
        seg = lo_b - 1
        # 稀疏项起点 ≤ addr 保证 seg 不越出本页往前
        return seg if seg >= base else None

    def close(self) -> None:
        if self._closed:
            return
        for attr in ("_starts_hi", "_starts_lo"):
            v = getattr(self, attr, None)
            if v is not None:
                delattr(self, attr)
        del v  # 循环变量本身持最后一个视图引用(父类同款教训)
        super().close()


def cmd_query(args) -> int:
    if args.family == "v6":
        mt = MergedTableV6(args.table)
        conv = lambda a: int(ipaddress.IPv6Address(a))
    else:
        mt = MergedTable(args.table)
        conv = lambda a: int(ipaddress.IPv4Address(a))
    try:
        for a in args.addr:
            ip = conv(a)
            seg = mt.locate(ip)
            names = [] if seg is None else [
                mt.names[i] for i in mt._members_at(seg)]
            seg_s = "none" if seg is None else str(seg)
            print(f"proto-merged: query addr={a} seg={seg_s}"
                  f" members={len(names)} names={",".join(names)}")
        if args.count_pages:
            print(f"axis_pages_read={mt.axis_pages_read}")
    finally:
        mt.close()
    return 0


def _verify_axis(d: Path, meta: dict, v6: bool) -> list[str]:
    """轴侧结构与计数自证(格式 2 / 3 共用,T39 一审 P2-C):段数、稀疏
    索引、富化位图、段布隆。成员三件的核对归各格式的 _verify_structure*;
    格式 3 的 face 路径也先过这里(轴侧文件仍在目录与 digest 名单里)。
    只点数、不读内容:条数由 os.stat 的字节数折算,内容完整性由 digest
    (sha256 全文件)先行把关;只 stat 本函数用到的文件,格式 3 过渡期
    目录里成员三件可能已被删。"""
    errs: list[str] = []
    if v6:
        names = ("starts.hi.u64", "starts.lo.u64", "sparse.idx",
                 "enrich.u8", "sbloom.bin")
        n = {name: (d / name).stat().st_size for name in names}
        nseg_items = n["starts.hi.u64"] // 8
        if (meta["nseg"] != nseg_items
                or meta["nseg"] != n["starts.lo.u64"] // 8):
            errs.append(f"nseg {meta['nseg']} != starts.hi/lo items"
                        f" {nseg_items} / {n['starts.lo.u64'] // 8}")
        n_sparse = n["sparse.idx"] // 24
        if n["sparse.idx"] % 24 or n_sparse < 1:
            errs.append(f"sparse.idx {n['sparse.idx']} bytes not 24B items")
    else:
        names = ("starts.u32", "enrich.u8", "sbloom.bin")
        n = {name: (d / name).stat().st_size for name in names}
        if meta["nseg"] != n["starts.u32"] // 4:
            errs.append(f"nseg {meta['nseg']} != starts items {n['starts.u32'] // 4}")
    want = meta["nseg"] * meta["nb_dense"]
    if n["enrich.u8"] != want:
        errs.append(f"enrich.u8 {n['enrich.u8']} bytes != nseg*nb_dense {want}")
    bloom_len = n["sbloom.bin"]
    if bloom_len != 14 + meta["bloom"]["nbits"] // 8:
        errs.append(f"sbloom.bin {bloom_len} bytes != 14+nbits/8"
                    f" {14 + meta['bloom']['nbits'] // 8}")
    return errs


def _verify_structure(d: Path, meta: dict) -> list[str]:
    """格式 2(v4)结构与计数自证:轴侧经 _verify_axis,这里只核成员
    三件(条数由 os.stat 的字节数折算;members.u16 在 copy1000 上 3 GB,
    fromfile 整读会把 verify 峰值顶到 4.4 GB,评审 P2-1)。"""
    errs = _verify_axis(d, meta, v6=False)
    n = {name: (d / name).stat().st_size
         for name in ("tseg.u32", "toff.u32", "members.u16")}
    if meta["n_tseg"] != n["tseg.u32"] // 4 or n["toff.u32"] // 4 != meta["n_tseg"] + 1:
        errs.append(f"n_tseg {meta['n_tseg']} != tseg {n['tseg.u32'] // 4}"
                    f" or toff {n['toff.u32'] // 4} != tseg+1")
    if meta["n_members"] != n["members.u16"] // 2:
        errs.append(f"n_members {meta['n_members']} != members items {n['members.u16'] // 2}")
    return errs


def _brute_pairs_by_seg(bdir: Path, starts: np.ndarray,
                        seg_filter: np.ndarray):
    """暴力算法:流式读桶文件,每条记录用 searchsorted 在段轴上算 lo..hi
    (不走 T09 的桶内算法;lo/hi 公式与建表侧相同——两条路对照的是成员
    表 / 位图的写入,段号映射本身两边同式,不互为独立验证),落在
    seg_filter(升序去重的抽样段号数组)里的 (段号, 来源号) 收成
    {段号: 来源位掩码}(来源号进位不进集合:20 万抽样段 × 千源级集合的
    Python set 每项几百字节,位掩码一个 int 搞定;位序 = 来源号)。逐桶
    yield(段不跨桶,各桶字典独立,调用方边收边对拍、不留全表字典);
    只对「与抽样段有交集的记录」展开交集本身:
    lo..hi 与 seg_filter 的交集由 searchsorted 的左右界 [a, b) 给出,
    不再整桶展开 span(copy1000 密集副本单条横跨整桶,全展开峰值 4.3 GB,
    评审 P2-1;交集上界 = 抽样段数,内存不随表增长)。"""
    # 每次读这么多行(× 12 字节)再 searchsorted:整桶 fromfile 的大桶
    # (copy1000 最大 63 MB)加上 lo/hi/a/b 的 int64 中间数组会顶几百 MB;
    # 分块后中间数组随块长走,语义不变(逐块收进同一字典,并集)
    _CHUNK_ROWS = 1 << 20
    seg_filter = np.asarray(seg_filter, dtype=np.int64)
    for p in sorted((Path(bdir) / "buckets").glob("b*.u32")):
        out: dict[int, int] = {}
        n_rows = p.stat().st_size // 12
        for row0 in range(0, n_rows, _CHUNK_ROWS):
            rows = min(_CHUNK_ROWS, n_rows - row0)
            flat = np.fromfile(p, dtype="<u4", count=rows * 3,
                               offset=row0 * 12)
            rec = flat.reshape(-1, 3)
            st, en, src = rec[:, 0], rec[:, 1], rec[:, 2]
            lo = np.searchsorted(starts, st, side="right") - 1
            hi = np.searchsorted(starts, en, side="right") - 1
            a = np.searchsorted(seg_filter, lo, side="left")
            b = np.searchsorted(seg_filter, hi, side="right")
            hit = b > a
            if not hit.any():
                continue
            aa = a[hit]
            cnt = (b - a)[hit]
            cum = np.concatenate(([0], np.cumsum(cnt[:-1])))
            total = int(cnt.sum())
            segp = seg_filter[np.repeat(aa, cnt) + (
                np.arange(total, dtype=np.int64) - np.repeat(cum, cnt))]
            srcp = np.repeat(src[hit].astype(np.int64), cnt)
            for seg, sid in zip(segp.tolist(), srcp.tolist()):
                out[int(seg)] = out.get(int(seg), 0) | (1 << int(sid))
        if out:
            yield out


def _verify_structure_v6(d: Path, meta: dict) -> list[str]:
    """格式 2(v6)结构与计数自证:轴侧经 _verify_axis,这里只核成员
    三件(条数由字节数折算)。starts 拆 hi / lo 两个 u64 文件、稀疏索引
    24 B 一项的核对在 _verify_axis。"""
    errs = _verify_axis(d, meta, v6=True)
    n = {name: (d / name).stat().st_size
         for name in ("tseg.u32", "toff.u32", "members.u16")}
    if meta["n_tseg"] != n["tseg.u32"] // 4 or n["toff.u32"] // 4 != meta["n_tseg"] + 1:
        errs.append(f"n_tseg {meta['n_tseg']} != tseg {n['tseg.u32'] // 4}"
                    f" or toff {n['toff.u32'] // 4} != tseg+1")
    if meta["n_members"] != n["members.u16"] // 2:
        errs.append(f"n_members {meta['n_members']} != members items"
                    f" {n['members.u16'] // 2}")
    return errs


def _brute_pairs_by_seg_v6(bdir: Path, bs_hi: np.ndarray, bs_lo: np.ndarray,
                           seg_filter: np.ndarray):
    """v6 暴力算法(同 v4 版口径,块式流桶):每条 34 B 记录用 _v6_segidx
    算 lo..hi 段号(与建表侧同式),落 seg_filter 的 (段号, 来源位掩码)
    逐桶 yield。终点 = 2^128−1 的 F1 回绕记录 en1 = (0, 0) 会定位到 −1,
    归末段(nseg−1)——轴尾闭区间。"""
    _CHUNK_ROWS = 1 << 20
    seg_filter = np.asarray(seg_filter, dtype=np.int64)
    n_axis = len(bs_hi)
    for p in sorted((Path(bdir) / "buckets").glob("b*.v6")):
        out: dict[int, int] = {}
        n_rows = p.stat().st_size // 34
        for row0 in range(0, n_rows, _CHUNK_ROWS):
            rows = min(_CHUNK_ROWS, n_rows - row0)
            rec = np.fromfile(p, dtype=_DT_REC_V6, count=rows,
                              offset=row0 * 34)
            lo = _v6_segidx(bs_hi, bs_lo, rec["sh"], rec["sl"]) - 1
            en1h, en1l = _v6_en1(rec["eh"], rec["el"])
            hi = _v6_segidx(bs_hi, bs_lo, en1h, en1l) - 1
            # 覆盖到 en1−1 为止:恰好有轴点 == en1 时(某源起点压在另一源
            # 排他终点上),末段从 en1 起、不在覆盖内,回退一段
            hcl = np.maximum(hi, 0)
            adj = (bs_hi[hcl] == en1h) & (bs_lo[hcl] == en1l)
            hi = np.where(adj, hi - 1, hi)
            wrapped = (rec["eh"] == _MASK64) & (rec["el"] == _MASK64)
            hi = np.where(wrapped, n_axis - 1, hi)
            a = np.searchsorted(seg_filter, lo, side="left")
            b = np.searchsorted(seg_filter, hi, side="right")
            hit = b > a
            if not hit.any():
                continue
            aa = a[hit]
            cnt = (b - a)[hit]
            cum = np.concatenate(([0], np.cumsum(cnt[:-1])))
            total = int(cnt.sum())
            segp = seg_filter[np.repeat(aa, cnt) + (
                np.arange(total, dtype=np.int64) - np.repeat(cum, cnt))]
            srcp = np.repeat(rec["src"][hit].astype(np.int64), cnt)
            for seg, sid in zip(segp.tolist(), srcp.tolist()):
                out[int(seg)] = out.get(int(seg), 0) | (1 << int(sid))
        if out:
            yield out


def _face_members_by_seg(d: Path) -> dict:
    """格式 3(T39)成员面解出「段号 → 来源号列表」,verify 门专用:
    逐页解存在位图与记录号、行字典逐行一次;夹具量级(万段)全装内存,
    千源生产表不走这条路(读路径归 T38 的 _segtable 分派)。"""
    from ipdb import _memberface
    rows_bin = (d / "rows.bin").read_bytes()
    roff = np.fromfile(d / "rows.off", dtype="<u4")
    blk_off = np.fromfile(d / "blk.off", dtype="<u4")
    strec = (d / "strec.bin").read_bytes()
    rows = [_memberface._decode_row(rows_bin, int(roff[r]), int(roff[r + 1]))
            for r in range(len(roff) - 1)]
    out = {}
    pres = _memberface.PRES_BYTES
    segs_per_page = _memberface.PAGE_SEGS
    for p in range(len(blk_off) - 1):
        block = strec[int(blk_off[p]):int(blk_off[p + 1])]
        bits = np.unpackbits(np.frombuffer(block[:pres], dtype=np.uint8),
                             bitorder="little")
        recs = np.frombuffer(block[pres:], dtype="<u4")
        for loc, rid in zip(np.flatnonzero(bits), recs):
            out[p * segs_per_page + int(loc)] = rows[int(rid)]
    return out


def _verify_structure_face(d: Path, meta: dict) -> list[str]:
    """格式 3 结构自证(T39):rows.off / blk.off 首项为 0、末项哨兵 =
    文件长度,逐页块长 = 128 B 位图 + 4 B × 置位数(记录区短字节会在
    这里红,不让 _face_members_by_seg 的 zip 静默截断,T39 一审 P3-B),
    存在位图置位总数 = meta 的 n_tseg;只点数、不解行(整读 strec.bin
    但不碰行内容;成员总数 = meta n_members 由 cmd_verify 在解出
    seg_members 后核对,一审 P2-C)。轴侧四项由 _verify_axis 先行。"""
    from ipdb import _memberface
    errs: list[str] = []
    roff = np.fromfile(d / "rows.off", dtype="<u4")
    blk_off = np.fromfile(d / "blk.off", dtype="<u4")
    if len(roff) < 1 or len(blk_off) < 1:
        errs.append("rows.off / blk.off 为空(缺哨兵)")
        return errs
    if int(roff[0]) != 0 or int(blk_off[0]) != 0:
        errs.append("rows.off / blk.off 首项非 0")
    if int(roff[-1]) != (d / "rows.bin").stat().st_size:
        errs.append("rows.off tail != rows.bin size")
    if int(blk_off[-1]) != (d / "strec.bin").stat().st_size:
        errs.append("blk.off tail != strec.bin size")
    total_bits = 0
    pres = _memberface.PRES_BYTES
    strec_all = (d / "strec.bin").read_bytes()
    for p in range(len(blk_off) - 1):
        block = strec_all[int(blk_off[p]):int(blk_off[p + 1])]
        bits = np.unpackbits(np.frombuffer(block[:pres], dtype=np.uint8),
                             bitorder="little")
        pb = int(bits.sum())
        if len(block) != pres + 4 * pb:
            errs.append(f"page {p}: block {len(block)} bytes != {pres}+4*{pb}")
        total_bits += pb
    if meta["n_tseg"] != total_bits:
        errs.append(f"n_tseg {meta['n_tseg']} != face bitmap popcount {total_bits}")
    return errs


def cmd_verify(args) -> int:
    """峰值随内核预读窗口(read_ahead_kb)变:换机器复测先看这个值,
    300 MB 内存线只对本机读数成立(评审 P3;见 MergedTable.drop_pages)。
    格式 3(T39):表目录带成员面四文件时,成员侧改从行字典 + 存在位图
    解出(登记处 _segtable._FORMAT3_FILES*;暴力侧口径不变)。
    分派按 meta.format == 3(一审 P3-A;与读侧同一套信号,过渡期格式 2
    七件与成员面并存时文件嗅探会误报 digest mismatch)。"""
    t0 = time.monotonic()
    d = Path(args.table)
    meta = json.loads((d / "meta.json").read_text(encoding="utf-8"))
    v6 = args.family == "v6"
    face = meta.get("format") == 3
    if face:
        from ipdb._segtable import _FORMAT3_FILES, _FORMAT3_FILES_V6
        files = _FORMAT3_FILES_V6 if v6 else _FORMAT3_FILES
        # 缺件守卫按登记处名单逐件嗅探(二审 P3-A / OCR-2330-2):
        # 只查两件会让 rows.off / blk.off 缺失时裸 FileNotFoundError 回溯
        if missing := [f for f in files if not (d / f).exists()]:
            print("proto-merged: verify structure:\n"
                  f"meta.format=3 但缺文件: {', '.join(missing)}",
                  file=sys.stderr)
            return 1
    else:
        files = _files_for("v6") if v6 else _DATA_FILES
    dig = content_digest(d, files)
    if dig != meta["content_digest"]:
        print(f"proto-merged: verify digest mismatch: computed {dig} != meta"
              f" {meta['content_digest']}", file=sys.stderr)
        return 1
    if errs := ((_verify_axis(d, meta, v6) + _verify_structure_face(d, meta))
                if face else
                (_verify_structure_v6(d, meta) if v6
                 else _verify_structure(d, meta))):
        print("proto-merged: verify structure:\n" + "\n".join(errs),
              file=sys.stderr)
        return 1
    nseg = meta["nseg"]
    rng = random.Random(args.seed)
    segs = list(range(nseg)) if nseg <= args.sample \
        else rng.sample(range(nseg), args.sample)
    if v6:
        sh = np.fromfile(d / "starts.hi.u64", dtype="<u8")
        sl = np.fromfile(d / "starts.lo.u64", dtype="<u8")
        seg_addr = lambda seg: (int(sh[seg]) << 64) | int(sl[seg])
    else:
        starts = np.fromfile(d / "starts.u32", dtype="<u4")
        seg_addr = lambda seg: int(starts[seg])
    segs_set = set(segs)
    seg_members = None
    mt = None
    dense_names = meta.get("dense_names", [])
    nb_dense = int(meta.get("nb_dense", 0))
    if face:
        # 密集源位图(三审 OCR-2334-1):写侧把密集源滤出成员表
        # (~np.isin,build _bucket_job),暴力侧读桶文件不过滤 → 对拍前
        # table_mask 要并上 enrich.u8 里密集源按段涂的位;位序 = 来源号
        # (d_pos 第 p 位 ↔ meta.names.index(dense_names[p]),dense_idx
        # 建表时升序)。与 v6 格式 2 的 MergedTableV6.members 同款。
        dense_bits = {p: meta["names"].index(n)
                      for p, n in enumerate(dense_names)}
        enrich = (np.fromfile(d / "enrich.u8", dtype=np.uint8)
                  .reshape(nseg, nb_dense) if nb_dense else None)
        seg_members = _face_members_by_seg(d)
        # 成员总数核对(一审 P2-C):_face_members_by_seg 本来就全解了,
        # 零成本;放在逐段对拍之前,对拍只管内容对不对
        total = sum(len(v) for v in seg_members.values())
        if total != meta["n_members"]:
            print("proto-merged: verify structure:\n"
                  f"n_members {meta['n_members']} != face 解出成员总数 {total}",
                  file=sys.stderr)
            return 1
    else:
        mt = MergedTableV6(d) if v6 else MergedTable(d)
    try:
        mismatches = 0

        # 逐桶对拍:段不跨桶,收到哪桶比哪桶,不积全表字典(P2-1);
        # _check 内每 _DROP_EVERY 段把映射驻留页还给 OS,随机访问的
        # 预读不积到整表(见 MergedTable.drop_pages);格式 3 成员侧
        # 从预解的行字典取,无映射页驻留问题
        dropped = 0

        def _check(seg, brute_mask):
            nonlocal mismatches, dropped
            table_mask = 0
            ids = seg_members.get(seg, ()) if face else mt.members(seg_addr(seg))
            for i in ids:
                table_mask |= 1 << i
            if face and enrich is not None:
                row = enrich[seg]
                for p, si in dense_bits.items():
                    if row[p >> 3] >> (p & 7) & 1:
                        table_mask |= 1 << si
            if not face:
                dropped += 1
                if dropped >= _DROP_EVERY:
                    mt.drop_pages()
                    dropped = 0
            if table_mask != brute_mask:
                mismatches += 1
                if mismatches <= 10:
                    print(f"seg={seg} table={table_mask:#x}"
                          f" brute={brute_mask:#x}", file=sys.stderr)

        pairs = (_brute_pairs_by_seg_v6(Path(args.buckets), sh, sl,
                                       np.array(sorted(segs), dtype=np.int64))
                 if v6 else
                 _brute_pairs_by_seg(Path(args.buckets), starts,
                                     np.array(sorted(segs), dtype=np.int64)))
        for local in pairs:
            for seg, brute_ids in local.items():
                segs_set.discard(seg)
                _check(seg, brute_ids)
        for seg in segs_set:  # 没被任何桶命中的抽样段:暴力侧为空
            _check(seg, 0)
    finally:
        if mt is not None:
            mt.close()
    if mismatches:
        print(f"proto-merged: verify seg_mismatch={mismatches}", file=sys.stderr)
        return 1
    print(f"proto-merged: verify ok digest=ok sampled={len(segs)}"
          f" family={args.family} face={int(face)}"
          f" seg_mismatch=0 secs={time.monotonic() - t0:.1f}"
          f" peak_rss_mb={_peak_rss_mb():.0f}")
    return 0


def cmd_equiv(args) -> int:
    t0 = time.monotonic()
    os.environ["IP_RADAR_SEGTABLE"] = "1"
    from ipdb import _segtable
    v6 = args.family == "v6"
    view = _segtable.load(args.family, root=Path(args.data))
    if view is None:
        print("proto-merged: 现有段表没建,对拍无从做起", file=sys.stderr)
        return 2
    mt = MergedTableV6(args.table) if v6 else MergedTable(args.table)
    try:
        rng = random.Random(args.seed)
        addrs: set[int] = set()
        if v6:
            # task-T13 §4.2 样本组成:随机点取 2000::/3(全域均匀随机大多
            # 落在未分配空间,碰不到段);v4 维持全域随机(存量口径,
            # T13 评审 r1 P2-3)
            top = 1 << 125  # 2000::/3 = [2^125, 2^126),跨度 2^125
            while len(addrs) < args.n_random:
                # randrange(1 << 125) 才盖满 /3;1 << 124 只抽到下半区
                # 2000::/4(OCR 2292 第二轮评论 1)
                addrs.add(top + rng.randrange(1 << 125))
        else:
            while len(addrs) < args.n_random:
                addrs.add(rng.randrange(1, 2**32 - 1))
        # 桶记录抽样:总条数先由文件大小得出,随机抽全局行号再流式提取
        bsub = Path(args.buckets) / "buckets"
        ext, row_bytes = ("v6", _REC_BYTES["v6"]) if v6 else ("u32", 12)
        files = sorted(bsub.glob(f"b*.{ext}"))
        total = sum(p.stat().st_size // row_bytes for p in files)
        picks = sorted(rng.randrange(total) for _ in range(args.n_random))
        cursor, off = 0, 0
        for p in files:
            n = p.stat().st_size // row_bytes
            end = off + n
            while cursor < len(picks) and picks[cursor] < end:
                row = picks[cursor] - off
                if v6:
                    r = np.fromfile(p, dtype=_DT_REC_V6, count=1,
                                    offset=row * _REC_BYTES["v6"])[0]
                    st = (int(r["sh"]) << 64) | int(r["sl"])
                    en = (int(r["eh"]) << 64) | int(r["el"])
                    # task-T13 §4.2:起点与终点也进样本(中点摸不到段边界
                    # 与终点 + 1 的 off-by-one)
                    addrs.add(st)
                    addrs.add(en)
                    addrs.add((st + en) // 2)
                else:
                    flat = np.fromfile(p, dtype="<u4", count=3, offset=row * 12)
                    addrs.add(int((int(flat[0]) + int(flat[1])) // 2))
                cursor += 1
            off = end
            if cursor >= len(picks):
                break
        # 每个源的第一条记录起点(最多几百个),保证每源至少被问到一次;
        # lexsort 按 (来源号, 起点) 排后每源首条一次取齐,不逐源全量掩码
        # (OCR-2277-2:O(来源数 × 记录数))
        first: dict[int, int] = {}
        for p in files:
            if v6:
                rec = np.fromfile(p, dtype=_DT_REC_V6)
                if not rec.size:
                    continue
                order = np.lexsort((rec["sl"], rec["sh"], rec["src"]))
                ro = rec[order]
                src_s = ro["src"].tolist()
                st_s = [(int(r["sh"]) << 64) | int(r["sl"]) for r in ro]
                first_in_file = np.flatnonzero(np.r_[
                    True, np.array(src_s[1:]) != np.array(src_s[:-1])])
                for src, v in zip(np.array(src_s)[first_in_file].tolist(),
                                  np.array(st_s, dtype=object)[first_in_file].tolist()):
                    first[src] = min(first.get(src, v), v)
                continue
            rec = np.fromfile(p, dtype="<u4")
            if not rec.size:
                continue
            rec = rec.reshape(-1, 3)
            order = np.lexsort((rec[:, 0], rec[:, 2]))
            src_s, st_s = rec[order, 2], rec[order, 0]
            first_in_file = np.flatnonzero(np.r_[
                True, src_s[1:] != src_s[:-1]])
            for src, v in zip(src_s[first_in_file].tolist(),
                              st_s[first_in_file].tolist()):
                first[src] = min(first.get(src, v), v)
        addrs.update(first.values())
        proto_names = set(mt.names)
        view_names = set(view.names)
        stale = proto_names ^ view_names
        if stale:
            print(f"names_diff={sorted(stale)}")
        diff = 0
        for addr in sorted(addrs):
            a = sorted(set(mt.member_names(addr)) - stale)
            b = sorted(set(view.members(addr)) - stale)
            if a != b:
                diff += 1
                if diff <= 10:
                    ip = (str(ipaddress.IPv6Address(addr)) if v6
                          else str(ipaddress.IPv4Address(addr)))
                    print(f"addr={ip} proto={a} view={b}", file=sys.stderr)
        print(f"proto-merged: equiv rows={len(addrs)} diff={diff}"
              f" family={args.family}"
              f" stale={len(stale)} secs={time.monotonic() - t0:.1f}")
        return 0 if diff == 0 else 1
    finally:
        mt.close()


# ── bench(T12,设计稿 §10 量法;计时 time.perf_counter_ns、缺页
# resource.getrusage().ru_majflt、丢页 os.posix_fadvise DONTNEED)───────

# 三格按非密集成员数分(miss = 0、few = 1–2、many = ≥ 3;与设计稿 §10 一致)
_BENCH_CELLS = ("miss", "few", "many")


def _bench_cell(non_dense: int) -> str:
    if non_dense == 0:
        return "miss"
    return "few" if non_dense <= 2 else "many"


def _bench_percentile(sorted_us: list[float], q: float) -> float | None:
    """最近邻分位:sorted_us 已升序,q ∈ (0, 1];空列回 None(n=0 格,
    机读件写 null,0.0 会被下游读成「最好」——review-2289-r2 P1-1)。"""
    if not sorted_us:
        return None
    return sorted_us[min(len(sorted_us) - 1, int(len(sorted_us) * q))]


def _bench_majflt() -> int:
    return resource.getrusage(resource.RUSAGE_SELF).ru_majflt


def bench_one(mt, addrs) -> dict:
    """一轮:逐地址 perf_counter_ns 包住 ``members(addr)``,前后 ru_majflt
    差随轮带回(缺页计数是进程级的,只能在整批前后各取一次)。"""
    f0 = _bench_majflt()
    times: list[float] = []
    for a in addrs:
        s = time.perf_counter_ns()
        mt.members(a)
        times.append((time.perf_counter_ns() - s) / 1000.0)
    return {"times_us": times, "majflt": _bench_majflt() - f0}


def _bench_evict_files(family: str = "v4") -> tuple:
    return tuple(n for n in _files_for(family)
                 if n != "sbloom.bin")  # 布隆必驻,不逐(review-2289-r1 P1-1)


def _bench_fadvise(d: Path, family: str = "v4") -> None:
    """把六个数据文件的页从页缓存逐出(段号布隆不逐:重开表时 ``Bloom
    .from_bytes`` 的 bits 是 mmap 上的 memoryview,逐了它冷查批的每次
    ``in`` 判断都会缺布隆页)。调用方应先 close 掉映射:
    fadvise DONTNEED 只丢 page cache,不动已映射页(T11 读侧教训)。"""
    for name in _bench_evict_files(family):
        p = d / name
        if p.exists() and p.stat().st_size > 0:
            fd = os.open(p, os.O_RDONLY)
            try:
                os.posix_fadvise(fd, 0, 0, os.POSIX_FADV_DONTNEED)
            finally:
                os.close(fd)


def cmd_bench(args) -> int:
    t0 = time.monotonic()
    d = Path(args.table)
    meta = json.loads((d / "meta.json").read_text(encoding="utf-8"))
    v6 = args.family == "v6"
    files_bytes = sum((d / n).stat().st_size
                      for n in _files_for("v6" if v6 else "v4"))
    print(f"proto-merged: bench table={d.name} files_bytes={files_bytes}"
          f" dense={meta.get('nb_dense', 0)} fallback={meta.get('fallback', 0)}"
          f" nseg={meta['nseg']} n_members={meta['n_members']}")
    if v6:
        shi = np.fromfile(d / "starts.hi.u64", dtype="<u8")
        slo = np.fromfile(d / "starts.lo.u64", dtype="<u8")
        starts = None
        nseg = len(shi)

        def seg_start(i: int) -> int:
            return (int(shi[i]) << 64) | int(slo[i])
    else:
        starts = np.fromfile(d / "starts.u32", dtype="<u4")
        shi = slo = None
        nseg = len(starts)

        def seg_start(i: int) -> int:
            return int(starts[i])
    if nseg == 0:
        print("proto-merged: bench empty table (nseg=0)", file=sys.stderr)
        return 2
    rng = random.Random(args.seed)
    addrs: list[int] = []
    n_mid = args.n // 2
    for _ in range(n_mid):  # 一半随机落在段内,末段到全 1(地址域顶端)
        i = rng.randrange(nseg)
        lo = seg_start(i)
        # v4 末段到 2^32 − 2(T12 口径不动);v6 到 2^128 − 1
        hi = (seg_start(i + 1) - 1 if i + 1 < nseg
              else ((1 << 128) - 1 if v6 else (1 << 32) - 2))
        addrs.append(rng.randint(lo, max(hi, lo)))
    for _ in range(args.n - n_mid):  # 一半是段起点
        addrs.append(seg_start(rng.randrange(nseg)))
    mt = MergedTableV6(d) if v6 else MergedTable(d)
    try:
        dense_ids = set(mt._dense_ids)
        # 预热整批(页进缓存)顺带算每地址的非密集成员数(格标签;
        # 放在计时前,成员查询本身不计进热查时间轴)
        cell_of: list[str] = []
        for a in addrs:
            cell_of.append(_bench_cell(
                len(set(mt.members(a)) - dense_ids)))
        by_cell = {c: [] for c in _BENCH_CELLS}
        for a, c in zip(addrs, cell_of):
            by_cell[c].append(a)
        rounds = [bench_one(mt, addrs) for _ in range(args.rounds)]
        # 三轮取中位数那一轮:按该轮全样本中位数排序取中间那轮
        med_of = [sorted(r["times_us"])[len(addrs) // 2] for r in rounds]
        pick = sorted(range(len(rounds)), key=lambda i: med_of[i])[len(rounds) // 2]
        hot = rounds[pick]
        hot_majflt = hot["majflt"] / len(addrs)
        # 首次触盘:close(退映射)→ fadvise 逐六个数据文件 → 重开(布隆常驻)
        mt.close()
        _bench_fadvise(d, "v6" if v6 else "v4")
        mt = MergedTableV6(d) if v6 else MergedTable(d)
        # 只暖布隆(已常驻)与一个地址的段轴页 / 位图行 / 成员行及其预读窗
        # (1/整批,可忽略),不计进冷查
        mt.members(addrs[0])
        axis_before = mt.axis_pages_read
        cold_cells: dict[str, list[float]] = {}
        cold_majflt: dict[str, float] = {}
        for c in _BENCH_CELLS:
            cas = by_cell[c]
            if not cas:
                cold_cells[c] = []
                continue
            r = bench_one(mt, cas)
            cold_cells[c] = r["times_us"]
            cold_majflt[c] = r["majflt"] / len(cas)
        axis_pages = (mt.axis_pages_read - axis_before) / len(addrs)
        json_out = {"table": d.name, "n": len(addrs), "rounds": args.rounds,
                    "seed": args.seed, "hot_round": pick,
                    "axis_pages_per_query": axis_pages,
                    "cells": {}, "samples": [
                        {"addr": a, "cell": c} for a, c in zip(addrs, cell_of)]}
        def fmt(v) -> str:
            return "nan" if v is None else f"{v:.2f}"

        def fmt4(v) -> str:
            return "nan" if v is None else f"{v:.4f}"

        for c in _BENCH_CELLS:
            h_sorted = sorted(t for t, cc in zip(hot["times_us"], cell_of) if cc == c)
            c_sorted = sorted(cold_cells[c])
            n_c = sum(1 for cc in cell_of if cc == c)
            # n=0 的格没有样本:机读件写 null(0.0 会被下游读成「最好」),
            # stdout 打 nan(review-2289-r1 P2-2;死码守卫已删——review-2289-r2 P1-1)
            stats = {
                "n": n_c,
                "hot_p50_us": _bench_percentile(h_sorted, 0.50),
                "hot_p95_us": _bench_percentile(h_sorted, 0.95),
                "hot_mean_us": (sum(h_sorted) / len(h_sorted)) if h_sorted else None,
                "cold_p50_us": _bench_percentile(c_sorted, 0.50),
                "cold_p95_us": _bench_percentile(c_sorted, 0.95),
                # 热查缺页是进程级整批计数,不按格拆:各格报同一个每查值
                "hot_majflt_per_query": hot_majflt,
                "cold_majflt_per_query": cold_majflt.get(c),
            }
            json_out["cells"][c] = stats
            print(f"proto-merged: bench table={d.name} cell={c} n={n_c}"
                  f" hot_p50_us={fmt(stats['hot_p50_us'])}"
                  f" hot_p95_us={fmt(stats['hot_p95_us'])}"
                  f" cold_p50_us={fmt(stats['cold_p50_us'])}"
                  f" cold_p95_us={fmt(stats['cold_p95_us'])}"
                  f" hot_majflt_per_query={fmt4(stats['hot_majflt_per_query'])}"
                  f" cold_majflt_per_query={fmt4(stats['cold_majflt_per_query'])}"
                  f" axis_pages={axis_pages:.6f}")
        if args.json:
            Path(args.json).parent.mkdir(parents=True, exist_ok=True)
            Path(args.json).write_text(
                json.dumps(json_out, ensure_ascii=False, indent=1) + "\n")
        print(f"proto-merged: bench done table={d.name} rounds={args.rounds}"
              f" family={args.family}"
              f" secs={time.monotonic() - t0:.1f}"
              f" peak_rss_mb={_peak_rss_mb():.0f}")
        return 0
    finally:
        mt.close()


def _bounded_int(lo: int, hi: int | None = None):
    """argparse type:[lo, hi] 内的整数(上界可选,由调用点给)。"""
    def parse(v: str) -> int:
        n = int(v)
        if n < lo or (hi is not None and n > hi):
            raise argparse.ArgumentTypeError(
                f"must be in [{lo}, {hi}]" if hi is not None else f"must be >= {lo}")
        return n
    return parse


def _power_of_two(lo: int, hi: int):
    """argparse type:[lo, hi] 内的 2 的幂;上限封住 np.arange(n_buckets+1) 的
    临时数组申请(4294967296 档 = 34 GB),也把打开文件句柄数限制在软限内。"""
    def parse(v: str) -> int:
        n = int(v)
        if n < lo or n > hi or n & (n - 1):
            raise argparse.ArgumentTypeError(f"must be a power of two in [{lo}, {hi}]")
        return n
    return parse


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="proto_merged", description=__doc__.splitlines()[0])
    sub = p.add_subparsers(dest="cmd", required=True)

    ps = sub.add_parser("synth", help="合成 N 源记录流并数合并后段轴点数(只打统计)")
    ps.add_argument("--data", required=True, help="数据目录(含各源 LMDB)")
    ps.add_argument("--family", default="v4", choices=["v4", "v6"])
    ps.add_argument("--n-sources", type=_bounded_int(1), default=1000)
    ps.add_argument("--mode", default="copy", choices=["copy", "jitter"])
    # jitter-hosts 允许 0(等价 copy),只禁负数
    ps.add_argument("--jitter-hosts", type=_bounded_int(0), default=256)
    # 副本覆盖率(R10-②):缺省 1.0 = 旧口径全覆盖,产物逐字节一致
    ps.add_argument("--coverage", type=_coverage, default=1.0)
    ps.add_argument("--seed", type=_bounded_int(0), default=2221)  # 负数会在 default_rng 里 traceback
    ps.set_defaults(fn=cmd_synth)

    pb = sub.add_parser("bucket", help="第 1 遍:逐源切桶落盘(每桶按 family 定宽的定长记录 + 来源名单)")
    pb.add_argument("--data", required=True, help="数据目录(含各源 LMDB)")
    pb.add_argument("--out", required=True, help="输出目录(已存在且非空则拒绝)")
    pb.add_argument("--family", default="v4", choices=["v4", "v6"])
    # 0 = 不复制,直接用基源原名
    pb.add_argument("--n-sources", type=_bounded_int(0), default=1000)
    pb.add_argument("--mode", default="copy", choices=["copy", "jitter"])
    pb.add_argument("--jitter-hosts", type=_bounded_int(0), default=256)
    pb.add_argument("--coverage", type=_coverage, default=1.0)
    pb.add_argument("--seed", type=_bounded_int(0), default=2221)
    pb.add_argument("--buckets", type=_power_of_two(1, 1024), default=256)
    pb.set_defaults(fn=cmd_bucket)

    pd = sub.add_parser(
        "build", help="第 2 遍:逐桶排序算段轴,写段轴 / 稀疏索引 / 富化位图 / "
                      "成员表 / 段号布隆 / meta 摘要")
    pd.add_argument("--buckets", required=True, help="bucket 子命令的输出目录(只读)")
    pd.add_argument("--out", required=True, help="输出目录(已存在且非空则拒绝)")
    pd.add_argument("--family", default="v4", choices=["v4", "v6"],
                    help="地址族(决定桶文件后缀与段轴文件名)")
    pd.add_argument("--dense-names", default=",".join(_DENSE_DEFAULT_NAMES),
                    help="逗号分隔的密集源名单(匹配 names.json 的 base 或 name;"
                         "缺省 = 设计稿 §3.1 的八个)")
    pd.add_argument("--max-dense", type=_bounded_int(1), default=16,
                    help="位宽上限;超过打 fallback=1 回退全稀疏")
    pd.add_argument("--bucket-bits", type=_bounded_int(0, 10), default=8,
                    help="桶目录的桶位宽(0–10 对应 1–1024 个桶,须与 "
                         "bucket --buckets 一致;桶文件号超出位宽退 2,位宽给大"
                         "由桶内记录归属校验拦下退 1)")
    pd.add_argument("--jobs", type=_bounded_int(1), default=1,
                    help="桶级并行度(2286):每桶片段各自算、按桶序拼接,"
                         "产物与 --jobs 1 逐字节相同;并行度上限按本机内存锁"
                         "口径定(单路峰值 × jobs 不得超过锁配额);仅 v4 生效,"
                         "--family v6 时忽略;缺省 jobs=1 时 prepass 会先整读"
                         "一遍桶文件,多一整遍 I/O(review-2286-r1 P2-9)")
    pd.set_defaults(fn=cmd_build)

    pq = sub.add_parser("query", help="读侧:打一个地址该问哪些源(段号 + 成员名单)")
    pq.add_argument("--table", required=True, help="build 的输出表目录(只读)")
    pq.add_argument("--family", default="v4", choices=["v4", "v6"])
    pq.add_argument("--addr", action="append", required=True,
                    help="地址(v4 点分十进制 / v6 IPv6 字面量),可重复")
    pq.add_argument("--count-pages", action="store_true",
                    help="末行加 axis_pages_read(查段轴累计读的页数)")
    pq.set_defaults(fn=cmd_query)

    pv = sub.add_parser(
        "verify", help="读侧自证:摘要 + 结构计数 + 成员表对暴力算法逐段核对")
    pv.add_argument("--table", required=True, help="build 的输出表目录(只读)")
    pv.add_argument("--buckets", required=True, help="bucket 子命令的输出目录(只读)")
    pv.add_argument("--family", default="v4", choices=["v4", "v6"])
    pv.add_argument("--sample", type=_bounded_int(1), default=200000,
                    help="抽样的段数;不足 nseg 就全取")
    pv.add_argument("--seed", type=_bounded_int(0), default=2221)
    pv.set_defaults(fn=cmd_verify)

    pe = sub.add_parser(
        "equiv", help="读侧对拍:基源表与现有生产段表逐地址比成员源名集合")
    pe.add_argument("--table", required=True, help="基源表目录(build --n-sources 0 产物)")
    pe.add_argument("--buckets", required=True, help="对应的桶目录(只读)")
    pe.add_argument("--data", required=True,
                    help="数据目录(含 segtable.<family>.ptr)")
    pe.add_argument("--family", default="v4", choices=["v4", "v6"])
    pe.add_argument("--n-random", type=_bounded_int(1), default=1000,
                    help="随机地址数(再抽同数的桶记录命中地址)")
    pe.add_argument("--seed", type=_bounded_int(0), default=2221)
    pe.set_defaults(fn=cmd_equiv)

    pn = sub.add_parser(
        "bench", help="查询量法(设计稿 §10):热查 p50/p95、首次触盘、每查缺页、"
                      "段轴读页;三格按非密集成员数分")
    pn.add_argument("--table", required=True, help="build 的输出表目录(只读)")
    pn.add_argument("--family", default="v4", choices=["v4", "v6"])
    pn.add_argument("--n", type=_bounded_int(1), default=20000,
                    help="样本地址数(一半段内随机、一半段起点)")
    pn.add_argument("--rounds", type=_bounded_int(1), default=3,
                    help="热查计时轮数(先整批预热,取中位数那一轮)")
    pn.add_argument("--seed", type=_bounded_int(0), default=2221)
    pn.add_argument("--json", default=None, help="机读件落盘路径")
    pn.set_defaults(fn=cmd_bench)

    args = p.parse_args(argv)
    if getattr(args, "fn", None) is cmd_bucket:
        n = args.buckets
        if n & (n - 1):
            p.error(f"--buckets must be a power of two, got {n}")
        args.bucket_bits = n.bit_length() - 1
    if getattr(args, "family", None) == "v6" and \
            getattr(args, "bucket_bits", 8) == 0:
        # bits=0 → shift_hi = 64,uint64 越界移位在 numpy 里无定义
        # (T13 评审 r1 P2-1):v6 直接拒绝,不进写盘。v4 不拦——单桶
        # v4 是存量行为,本票不动(candidate list)
        p.error("--buckets/--bucket-bits 1 (bits=0) is not supported for"
                " family v6: uint64 shift by 64 is undefined")
    return args.fn(args)


if __name__ == "__main__":
    raise SystemExit(main())
