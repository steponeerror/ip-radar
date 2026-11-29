"""「机械盘 + 服务商 SSD 缓存层」档位:开关 + 量盘命令(#619/#620 共用)。

总开关 IP_RADAR_DISK_CACHE_TIER 只有值恰好是 "1" 才打开——这类并行/保温
机制只对「冷块极慢、并发能力在」的盘有意义,普通 SSD/内存缓存的机器开了
白付线程与预取成本,缺省必须走原路径。#619 查询路径并行、#620 缓存盘保温
都看这一个开关。

量盘命令(python -m ipdb._disk_tier [--json],只读)回答「这台机器要不要
开」:对最大的 v4 活动库 data.mdb 用 O_DIRECT 读 32 个随机 4K 块两遍,
第一次读慢、紧接着再读快 = 机械盘 + 缓存层的指纹,建议开。
"""
import argparse
import json
import mmap
import os
import random
import sys
import time
from pathlib import Path
from typing import Mapping

SWITCH_ENV = "IP_RADAR_DISK_CACHE_TIER"

# ── 判定门槛(出处:任务书 docs/reports/2026-11-29-lookup-parallel/
#    brief-619.md §3.5 的实测数,2026-11-29:新机第一次读 p50 约 40 毫秒、
#    再读约 0.3 毫秒;旧机 SSD 全在宿主缓存,两次都约 0.2 毫秒)──────────
COLD_READ_P50_MIN_MS = 10.0   # 第一次读中位数下限:低于此没有「冷块慢」证据
WARM_SPEEDUP_MIN = 5.0        # 再读中位数须 ≤ 第一次的 1/5 才算缓存层指纹

RECOMMEND_ON = "像机械盘 + 缓存层:建议设 IP_RADAR_DISK_CACHE_TIER=1"
RECOMMEND_OFF = "不像机械盘 + 缓存层:不用开"

BLOCK = 4096                  # 量盘块大小(O_DIRECT 读 4K)
BLOCKS = 32                   # 随机块数(两遍读同一批位置)

# 非 Linux 平台没有 os.O_DIRECT:getattr 兑 None 时 main() 打印原因退出码 2
# (S9-①,#619 评审;原来直接 os.O_RDONLY | os.O_DIRECT 会 AttributeError
# 带 traceback 退出 1,违背「不猜、退出码 2」)。
_O_DIRECT = getattr(os, "O_DIRECT", None)


def enabled(env: Mapping[str, str]) -> bool:
    """总开关:值恰好 "1" 才开;未设或其他值 = 关 = 顺序做法。"""
    return env.get(SWITCH_ENV) == "1"


# ── 量盘命令的构件(全部只读)────────────────────────────────────────

def _biggest_v4_db_file() -> Path | None:
    """最大的 v4 活动库 data.mdb(找法同 #620:source._lmdb_base →
    read_ptr → env_dir → data.mdb)。取不到返回 None。"""
    from . import _registry
    from ._sources import _lmdb
    best: tuple[int, Path] | None = None
    for s in _registry.enabled_sources():
        base = getattr(s, "_lmdb_base", None)   # v4 族;v6 在 _lmdb6_base
        if not base:
            continue
        try:
            epoch = _lmdb.read_ptr(base)
            if epoch is None:
                continue
            p = _lmdb.env_dir(base, epoch) / "data.mdb"
            size = p.stat().st_size
        except OSError:
            continue
        if best is None or size > best[0]:
            best = (size, p)
    return best[1] if best else None


def _pick_offsets(file_size: int, count: int = BLOCKS) -> list[int]:
    """count 个不重复的随机 4K 块起点(块为单位采样,4K 对齐天然互不重叠;
    S9-②,#619 评审:原来 512 对齐采样两个 4K 窗口可能重叠,首遍会读到
    前面刚暖过的页,把「第一次读」中位数拉低 → 误判「不用开」)。"""
    max_start = file_size - BLOCK
    if max_start < 0:
        raise ValueError(f"文件太小({file_size}B < 一个 4K 块)")
    slots = range(0, max_start // BLOCK + 1)
    if len(slots) < count:
        raise ValueError(f"文件太小({file_size}B 放不下 {count} 个不重复的 4K 块)")
    return sorted(s * BLOCK for s in random.sample(slots, count))


def _read_block(path: Path, offset: int, buf) -> float:
    """读一块 4K,O_DIRECT 绕页缓存(首读 = 真盘速;第二遍同位置对比)。
    返回耗时秒。打不开/不支持 O_DIRECT 时 OSError 原样上抛(命令退出码 2,
    不猜)。每次自开 fd:量盘是诊断命令,64 次 open 的开销可忽略,换来
    测试可直接替换本函数。"""
    fd = os.open(path, os.O_RDONLY | _O_DIRECT)
    try:
        t0 = time.perf_counter()
        os.preadv(fd, [buf], offset)
        return time.perf_counter() - t0
    finally:
        os.close(fd)


def _measure(path: Path, offsets: list[int],
             read_one=None) -> tuple[list[float], list[float]]:
    """两遍读同一批位置。返回 (first, second),元素为耗时秒。
    read_one 可注入(测试假读;缺省 = 真 O_DIRECT 读)。"""
    read_one = read_one or _read_block
    buf = mmap.mmap(-1, BLOCK)   # 匿名 mmap 页对齐,满足 O_DIRECT 缓冲对齐
    try:
        first = [read_one(path, off, buf) for off in offsets]
        second = [read_one(path, off, buf) for off in offsets]
    finally:
        buf.close()
    return first, second


def _verdict(first_ms: list[float], second_ms: list[float]) -> str:
    """两档判定,门槛见模块常量(出处注释)。取中位数用与打印同一个 _pct
    (S9-③,#619 评审:statistics.median 与 _pct 32 样本可取到不同元素,
    门槛附近会出现 JSON 数字与判定打架)。输入不要求有序,函数内排序。"""
    p50_first = _pct(sorted(first_ms), 0.5)
    p50_second = _pct(sorted(second_ms), 0.5)
    if (p50_first >= COLD_READ_P50_MIN_MS
            and p50_second <= p50_first / WARM_SPEEDUP_MIN):
        return RECOMMEND_ON
    return RECOMMEND_OFF


def _pct(sorted_ms: list[float], q: float) -> float:
    """经验百分位(输入须已升序):q=0.5 即中位数同款取法。"""
    return sorted_ms[int(round(q * (len(sorted_ms) - 1)))]


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="量盘:这台机器要不要开 IP_RADAR_DISK_CACHE_TIER(只读)")
    ap.add_argument("--json", action="store_true", help="输出 JSON")
    args = ap.parse_args(argv)
    path = _biggest_v4_db_file()
    if path is None:
        print("找不到库文件:没有带活动 epoch 的 v4 库"
              "(source._lmdb_base → read_ptr → env_dir → data.mdb)")
        return 2
    if _O_DIRECT is None:
        print("此平台没有 os.O_DIRECT(非 Linux?):量不了")
        return 2
    try:
        st = path.stat()
        offsets = _pick_offsets(st.st_size)
        first, second = _measure(path, offsets)
    except OSError as e:
        print(f"O_DIRECT 打不开:{e}")
        return 2
    except ValueError as e:
        print(f"量不了:{e}")
        return 2
    # 文件实际占用块字节(st_blocks*512)与文件大小一并输出:LMDB compact
    # 失败直接 rename 时 data.mdb 大部分是空洞,随机采样多半落洞里两遍都快,
    # 操作者凭这两列一眼看出稀疏文件、避免误信「不用开」(S9-④,#619 评审)。
    blocks_bytes = getattr(st, "st_blocks", 0) * 512
    first_ms = sorted(t * 1000 for t in first)
    second_ms = sorted(t * 1000 for t in second)
    v = _verdict(first_ms, second_ms)
    if args.json:
        print(json.dumps({
            "file": str(path),
            "file_size_bytes": st.st_size,
            "file_used_bytes": blocks_bytes,
            "first_p50_ms": round(_pct(first_ms, 0.5), 3),
            "first_p90_ms": round(_pct(first_ms, 0.9), 3),
            "second_p50_ms": round(_pct(second_ms, 0.5), 3),
            "second_p90_ms": round(_pct(second_ms, 0.9), 3),
            "recommend": v == RECOMMEND_ON,
            "verdict": v,
            "thresholds": {"cold_read_p50_min_ms": COLD_READ_P50_MIN_MS,
                           "warm_speedup_min": WARM_SPEEDUP_MIN},
        }, ensure_ascii=False))
    else:
        print(f"文件:{path}({BLOCKS} 个随机 4K 块,O_DIRECT,同位置读两遍)")
        print(f"占用块字节:{blocks_bytes} / 文件大小:{st.st_size}"
              f"(两列差得多 = 稀疏文件,采样多落空洞,结论偏「不用开」慎信)")
        print(f"第一次读:p50={_pct(first_ms, 0.5):.3f}ms "
              f"p90={_pct(first_ms, 0.9):.3f}ms")
        print(f"再读一次:p50={_pct(second_ms, 0.5):.3f}ms "
              f"p90={_pct(second_ms, 0.9):.3f}ms")
        print(v)
    return 0


if __name__ == "__main__":
    sys.exit(main())
