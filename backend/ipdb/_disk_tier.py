"""「机械盘 + 服务商 SSD 缓存层」档位:开关 + 量盘命令(#619/#620/#623 共用)。

总开关 IP_RADAR_DISK_CACHE_TIER 只有值恰好是 "1" 才打开——这类并行/保温
机制只对「冷块极慢、并发能力在」的盘有意义,普通 SSD/内存缓存的机器开了
白付线程与预取成本,缺省必须走原路径。#619 查询路径并行、#620 缓存盘保温
都看这一个开关。

量盘命令(python -m ipdb._disk_tier [--json],只读)回答「这台机器要不要
开」(#623 第二版:多文件采样 + 三档结论)。第一版只量最大的一个库,在
新机上判错过两回:①那个库昨天被整读过,抽到的块全在缓存里 → 误答
「不用开」;②手册写的容器命令缺 PYTHONPATH,在容器任意目录跑不起来。
现在按文件大小降序量前 FILES=8 个 v4 活动库 data.mdb,每个文件抽
BLOCKS=32 个随机 4K 块用 O_DIRECT 读两遍;按块判「冷」(首读中位门槛
COLD_READ_P50_MIN_MS),冷块总数够 COLD_MIN=4 且再读明显快才算指纹;
冷块抽得太少(缓存太热)时答「判断不了」,建议开机后、第一次整读之前再量。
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
COLD_READ_P50_MIN_MS = 10.0   # 单块「冷」判定:首读 ≥ 此值算冷块(#623 从中位数改按块)
WARM_SPEEDUP_MIN = 5.0        # 冷块再读中位数须 ≤ 首读中位数的 1/5 才算缓存层指纹

RECOMMEND_ON = "像机械盘 + 缓存层:建议设 IP_RADAR_DISK_CACHE_TIER=1"
RECOMMEND_OFF = "不像机械盘 + 缓存层:不用开"
RECOMMEND_OFF_COLD_SLOW = "冷块读得慢但再读不快:不像有缓存层,不用开"

BLOCK = 4096                  # 量盘块大小(O_DIRECT 读 4K)
BLOCKS = 32                   # 每个文件抽的随机块数(两遍读同一批位置;--blocks N 可改)
FILES = 8                     # 按大小降序量前 N 个 v4 活动库(#623;--files N 可改)
COLD_MIN = 4                  # 冷块总数门槛:低于此不下「开/不开」结论,答「判断不了」(#623)

# 非 Linux 平台没有 os.O_DIRECT:getattr 兑 None 时 main() 打印原因退出码 2
# (S9-①,#619 评审;原来直接 os.O_RDONLY | os.O_DIRECT 会 AttributeError
# 带 traceback 退出 1,违背「不猜、退出码 2」)。
_O_DIRECT = getattr(os, "O_DIRECT", None)


def enabled(env: Mapping[str, str]) -> bool:
    """总开关:值恰好 "1" 才开;未设或其他值 = 关 = 顺序做法。"""
    return env.get(SWITCH_ENV) == "1"


# ── 量盘命令的构件(全部只读)────────────────────────────────────────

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


def _measurable(cands: list[tuple[int, Path]], limit: int,
                blocks: int = BLOCKS) -> list[Path]:
    """候选按大小降序取前 limit 个「量得了」的:放不下 blocks 个不重复
    4K 块的文件(太小)跳过,不算进 limit、逐文件输出也不列(#623)。"""
    out: list[Path] = []
    for size, p in sorted(cands, key=lambda t: (-t[0], str(t[1]))):
        if len(out) >= limit:
            break
        try:
            _pick_offsets(size, blocks)
        except ValueError:
            continue   # 太小:跳过,不占 limit 名额
        out.append(p)
    return out


def _v4_db_files(limit: int = FILES, blocks: int = BLOCKS) -> list[Path]:
    """按文件大小降序取前 limit 个可量的 v4 活动库 data.mdb(找法同 #620:
    source._lmdb_base → read_ptr → env_dir → data.mdb;#623 从「最大一个」
    改「前 N 个」:单文件会被「昨天整读过、块全在缓存」骗成「不用开」)。"""
    from . import _registry
    from ._sources import _lmdb
    cands: list[tuple[int, Path]] = []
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
        cands.append((size, p))
    return _measurable(cands, limit, blocks)


def _read_block(path: Path, offset: int, buf) -> float:
    """读一块 4K,O_DIRECT 绕页缓存(首读 = 真盘速;第二遍同位置对比)。
    返回耗时秒。打不开/不支持 O_DIRECT 时 OSError 原样上抛(命令退出码 2,
    不猜)。每次自开 fd:量盘是诊断命令,256 次 open 的开销可忽略,换来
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
    """两遍读同一批位置。返回 (first, second),元素为耗时秒,与 offsets
    同序(逐块配对,判定要用配对关系)。read_one 可注入(测试假读;
    缺省 = 真 O_DIRECT 读)。"""
    read_one = read_one or _read_block
    buf = mmap.mmap(-1, BLOCK)   # 匿名 mmap 页对齐,满足 O_DIRECT 缓冲对齐
    try:
        first = [read_one(path, off, buf) for off in offsets]
        second = [read_one(path, off, buf) for off in offsets]
    finally:
        buf.close()
    return first, second


def _measure_files(files: list[Path], read_one=None,
                   blocks: int = BLOCKS) -> list[tuple[dict, list[float], list[float]]]:
    """逐文件量盘(#623 采样面):每个文件抽 blocks 个随机 4K 块读两遍。
    返回 [(公开结果 dict, first_ms, second_ms), …]:后两个是逐块耗时毫秒,
    未排序、与采样顺序同序、逐块配对;公开 dict 键与 --json 的 files 字段
    同款:path / file_size_bytes / file_used_bytes / sparse / cold_blocks /
    first_p50_ms / second_p50_ms。read_one 可注入(测试假读)。"""
    read_one = read_one or _read_block
    out: list[tuple[dict, list[float], list[float]]] = []
    for path in files:
        st = path.stat()
        offsets = _pick_offsets(st.st_size, blocks)
        first, second = _measure(path, offsets, read_one)
        first_ms = [t * 1000 for t in first]
        second_ms = [t * 1000 for t in second]
        # 文件实际占用块字节(st_blocks*512)与文件大小一并输出:LMDB compact
        # 失败直接 rename 时 data.mdb 大部分是空洞,随机采样多半落洞里两遍都快
        # (S9-④,#619 评审);#623 起逐文件标 sparse(占用 < 大小一半)。
        used = getattr(st, "st_blocks", 0) * 512
        out.append(({
            "path": str(path),
            "file_size_bytes": st.st_size,
            "file_used_bytes": used,
            "sparse": used * 2 < st.st_size,
            "cold_blocks": sum(1 for t in first_ms if t >= COLD_READ_P50_MIN_MS),
            "first_p50_ms": round(_pct(sorted(first_ms), 0.5), 3),
            "second_p50_ms": round(_pct(sorted(second_ms), 0.5), 3),
        }, first_ms, second_ms))
    return out


def _verdict(first_ms: list[float],
             second_ms: list[float]) -> tuple[bool | None, str]:
    """三档判定(#623):两列逐块配对(同一位置的两遍读,不要求有序);
    「冷块」= 首读 ≥ COLD_READ_P50_MIN_MS。冷块总数 ≥ COLD_MIN 才下
    「开/不开」结论,再看冷块再读中位数是否 ≤ 首读中位数的 1/WARM_SPEEDUP_MIN;
    冷块 1~3 个 = 缓存太热抽不够证据,答「判断不了」。取中位数用与打印
    同一个 _pct(S9-③,#619 评审:statistics.median 与 _pct 32 样本可取到
    不同元素,门槛附近会出现 JSON 数字与判定打架)。返回 (recommend,
    message):True=开 / False=不用开 / None=判断不了。"""
    cold = [(f, s) for f, s in zip(first_ms, second_ms)
            if f >= COLD_READ_P50_MIN_MS]
    if len(cold) == 0:
        return False, (RECOMMEND_OFF
                       + "。抽到的块都很快(都在缓存里或盘本身快);"
                         "想确认请在开机后、第一次整读之前量")
    if len(cold) < COLD_MIN:
        return None, (f"判断不了:只抽到 {len(cold)} 个冷块"
                      "(其余块都在缓存里或本来就快)。"
                      "想确认请在机器开机后、第一次整读之前量")
    p50_first = _pct(sorted(f for f, _ in cold), 0.5)
    p50_second = _pct(sorted(s for _, s in cold), 0.5)
    if p50_second <= p50_first / WARM_SPEEDUP_MIN:
        return True, RECOMMEND_ON
    return False, RECOMMEND_OFF_COLD_SLOW


def _pct(sorted_ms: list[float], q: float) -> float:
    """经验百分位(输入须已升序):q=0.5 即中位数同款取法。"""
    return sorted_ms[int(round(q * (len(sorted_ms) - 1)))]


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="量盘:这台机器要不要开 IP_RADAR_DISK_CACHE_TIER(只读)")
    ap.add_argument("--json", action="store_true", help="输出 JSON")
    ap.add_argument("--files", type=int, default=FILES,
                    help=f"按大小降序量前 N 个 v4 库(缺省 {FILES})")
    ap.add_argument("--blocks", type=int, default=BLOCKS,
                    help=f"每个文件抽多少个随机 4K 块(缺省 {BLOCKS})")
    args = ap.parse_args(argv)
    if _O_DIRECT is None:
        print("此平台没有 os.O_DIRECT(非 Linux?):量不了")
        return 2
    files = _v4_db_files(args.files, args.blocks)
    if not files:
        print("找不到库文件:没有带活动 epoch 的、放得下"
              f"{args.blocks} 个 4K 块的 v4 库"
              "(source._lmdb_base → read_ptr → env_dir → data.mdb)")
        return 2
    try:
        rows = _measure_files(files, blocks=args.blocks)
    except OSError as e:
        print(f"O_DIRECT 打不开:{e}")
        return 2
    except ValueError as e:
        print(f"量不了:{e}")
        return 2
    # 三档判定把所有文件的两遍读数合在一起(#623):单文件被整读后缓存
    # 全命中时,多量几个大文件才能抽到冷块。
    all_first = [t for _, first, _ in rows for t in first]
    all_second = [t for _, _, second in rows for t in second]
    recommend, message = _verdict(all_first, all_second)
    samples = args.blocks * len(rows)
    cold_total = sum(r["cold_blocks"] for r, _, _ in rows)
    sparse_n = sum(1 for r, _, _ in rows if r["sparse"])
    sparse_note = (f"有 {sparse_n} 个文件是稀疏的,采样多半落空洞"
                   if sparse_n else "")
    if args.json:
        print(json.dumps({
            "files": [r for r, _, _ in rows],
            "cold_blocks": cold_total,
            "recommend": recommend,
            "verdict": message,
            "thresholds": {"cold_read_p50_min_ms": COLD_READ_P50_MIN_MS,
                           "warm_speedup_min": WARM_SPEEDUP_MIN,
                           "cold_min": COLD_MIN,
                           "files": args.files,
                           "blocks": args.blocks},
        }, ensure_ascii=False))
    else:
        print(f"量盘:{len(rows)} 个文件 × {args.blocks} 个随机 4K 块"
              "(O_DIRECT,同位置读两遍)")
        for r, _, _ in rows:
            mark = " 稀疏" if r["sparse"] else ""
            print(f"{r['path']} 大小{r['file_size_bytes']}B "
                  f"占用{r['file_used_bytes']}B "
                  f"冷块{r['cold_blocks']}/{args.blocks} "
                  f"首读p50={r['first_p50_ms']:.3f}ms "
                  f"再读p50={r['second_p50_ms']:.3f}ms{mark}")
        print(f"冷块合计:{cold_total}/{samples}")
        if sparse_note:
            print(sparse_note)
        print(message)
    return 0


if __name__ == "__main__":
    sys.exit(main())
