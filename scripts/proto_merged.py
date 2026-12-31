#!/usr/bin/env python3
"""合并表原型(只量不改,#2221,父票 #2195「提速 100 倍」;设计稿 §5.1 / §8 / §11)。

本文件是合并建表原型的第一个子命令入口;T08–T12(建表、分桶、读侧、bench)
往同一个文件追加子命令,本票只做 ``synth``。

synth:读本地现有 v4 源的区间记录,按合成口径(solution-brief「现有 97 源
复制改名到 1,000 份」、design-scale-1000-task Q20「按现有源的占比和大小
分布放大」、Q24「同一 IP 平均落多个源,按最坏算」)复制改名成 N 个源,
两套副本集对应 solution-brief 的 H3:
- copy:原样复制(边界重合的极端);
- jitter:边界扰动副本,每份副本的起点左移、终点右移(只放宽不收窄),
  幅度在一个 /24 内(--jitter-hosts,缺省 256;T12 若发现段数涨幅对幅度
  敏感,再回头加敏感性扫描),副本内按起点升序重排(真实源的前提)。
只打统计,不写任何文件(后面建表的票自己边生成边用),只读数据目录。

读记录与基线段轴复用 backend/ipdb/_segtable.py 现成的 collect_sources() /
_read_records() / _merge_v4_starts()(readonly + lock=False 打开),不重写;
置位数点用 numpy 的 np.bitwise_or.at 位图法。ipdb 的 import 放在函数里,
模块顶层不 import,测试才能替换 load_base_sources。
"""

from __future__ import annotations

import argparse
import os
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator

import numpy as np

_BACKEND_DIR = Path(__file__).resolve().parent.parent / "backend"
sys.path.insert(0, str(_BACKEND_DIR))

_POPCOUNT = bytes(bin(x).count("1") for x in range(256))


@dataclass(frozen=True, slots=True)
class SourceRecords:
    """一个源的区间记录(st 升序,en 闭区间终点)。"""

    name: str
    st: np.ndarray  # uint32
    en: np.ndarray  # uint32
    category: str | None
    is_threat: bool
    is_private: bool
    epoch_label: str


def load_base_sources(data_dir, family: str = "v4") -> list[SourceRecords]:
    """读出参与建表的基源的区间记录(只读,不写数据目录)。"""
    if family != "v4":
        raise ValueError(f"proto_merged: family={family!r} 不支持,本票只做 v4(T13 做 v6)")
    os.environ["IP_RADAR_DATA_DIR"] = str(data_dir)
    from ipdb import _segtable

    out: list[SourceRecords] = []
    for spec in _segtable.collect_sources(family):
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
    return out


def replicate(
    base: list[SourceRecords], n_sources: int, mode: str, seed: int,
    jitter_hosts: int = 256,
) -> Iterator[SourceRecords]:
    """把基源放大成 n_sources 个副本流(copy 原样共享数组;jitter 边界扰动)。"""
    if not base:
        return
    k, r = divmod(n_sources, len(base))
    for i, s in enumerate(base):
        copies = k + (1 if i < r else 0)
        for j in range(copies):
            name = f"{s.name}__c{j:02d}"
            if mode == "copy":
                yield SourceRecords(
                    name=name, st=s.st, en=s.en, category=s.category,
                    is_threat=s.is_threat, is_private=s.is_private,
                    epoch_label=s.epoch_label,
                )
            else:  # jitter:只放宽不收窄,副本内按起点升序重排
                n = len(s.st)
                rng = np.random.default_rng([seed, i, j])
                u = rng.integers(0, jitter_hosts + 1, size=n).astype(np.int64)
                v = rng.integers(0, jitter_hosts + 1, size=n).astype(np.int64)
                # int64 里做平移,避免无符号下溢/上溢后再 clamp 失效
                st2 = np.maximum(s.st.astype(np.int64) - u, 0).astype(np.uint32)
                en2 = np.minimum(s.en.astype(np.int64) + v, 2**32 - 1).astype(np.uint32)
                order = np.argsort(st2, kind="stable")
                yield SourceRecords(
                    name=name, st=st2[order], en=en2[order],
                    category=s.category, is_threat=s.is_threat,
                    is_private=s.is_private, epoch_label=s.epoch_label,
                )


def count_axis_points(sources, width_bits: int = 32) -> int:
    """位图数段轴点数:全部起点 ∪ (终点+1,回绕丢弃),去重计数。"""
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


def _merge_axis_base(base: list[SourceRecords]) -> int:
    from ipdb import _segtable

    return len(_segtable._merge_v4_starts(
        [s.st for s in base], [s.en for s in base], np))


def cmd_synth(args) -> int:
    t0 = time.monotonic()
    try:
        import lmdb
        base = load_base_sources(args.data, args.family)
    except (OSError, ValueError, lmdb.Error) as e:
        # lmdb.Error 不是 OSError 子类(_base/_hashretention 同款口径),坏数据目录
        # 走 rc=2 而不是 traceback
        print(f"proto-merged: cannot read data dir {args.data}: {e}", file=sys.stderr)
        return 2
    if not base:
        print("proto-merged: no enabled v4 source has records", file=sys.stderr)
        return 2
    base_records = sum(len(s.st) for s in base)
    k, extra = divmod(args.n_sources, len(base))
    head = (f"proto-merged: synth {args.family} mode={args.mode}"
            + (f" jitter_hosts={args.jitter_hosts}" if args.mode == "jitter" else "")
            + f" base_sources={len(base)} base_records={base_records}"
              f" k={k} extra={extra} sources={args.n_sources}")
    print(head)
    base_axis = _merge_axis_base(base)
    check_axis = count_axis_points(base)
    if base_axis != check_axis:
        print(f"proto-merged: self-check mismatch axis_points_base={base_axis}"
              f" axis_points_check={check_axis}", file=sys.stderr)
        return 1
    if args.mode == "copy":
        synth_axis = base_axis  # 副本共用基源数组,边界与基线完全重合
    else:
        synth_axis = count_axis_points(
            replicate(base, args.n_sources, "jitter", args.seed, args.jitter_hosts))
    print(
        f"proto-merged: synth {args.family} axis_points_base={base_axis}"
        f" axis_points_check={check_axis} axis_points_synth={synth_axis}"
        f" peak_rss_mb={_peak_rss_mb():.0f} secs={time.monotonic() - t0:.1f}")
    return 0


def _peak_rss_mb() -> float:
    from ipdb import _segtable

    return _segtable.peak_rss_mb()


def _bounded_int(lo: int):
    """argparse type:拒绝小于 lo 的整数(下界由调用点给)。"""
    def parse(v: str) -> int:
        n = int(v)
        if n < lo:
            raise argparse.ArgumentTypeError(f"must be >= {lo}")
        return n
    return parse


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="proto_merged", description=__doc__.splitlines()[0])
    sub = p.add_subparsers(dest="cmd", required=True)

    ps = sub.add_parser("synth", help="合成 N 源记录流并数合并后段轴点数(只打统计)")
    ps.add_argument("--data", required=True, help="数据目录(含各源 LMDB)")
    ps.add_argument("--family", default="v4", choices=["v4"])
    ps.add_argument("--n-sources", type=_bounded_int(1), default=1000)
    ps.add_argument("--mode", default="copy", choices=["copy", "jitter"])
    # jitter-hosts 允许 0(等价 copy),只禁负数
    ps.add_argument("--jitter-hosts", type=_bounded_int(0), default=256)
    ps.add_argument("--seed", type=_bounded_int(0), default=2221)  # 负数会在 default_rng 里 traceback
    ps.set_defaults(fn=cmd_synth)

    args = p.parse_args(argv)
    return args.fn(args)


if __name__ == "__main__":
    raise SystemExit(main())
