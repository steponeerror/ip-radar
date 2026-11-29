"""「机械盘 + 服务商 SSD 缓存层」档位:开关 + 量盘命令(#619/#620/#623 共用)。

总开关 IP_RADAR_DISK_CACHE_TIER 只有值恰好是 "1" 才打开——这类并行/保温
机制只对「冷块极慢、并发能力在」的盘有意义,普通 SSD/内存缓存的机器开了
白付线程与预取成本,缺省必须走原路径。#619 查询路径并行、#620 缓存盘保温
都看这一个开关。

量盘命令(python -m ipdb._disk_tier [--json],只读)回答「这台机器要不要
开」(#623 第二版:多文件采样 + 三档结论)。第一版只量最大的一个库,在
新机上判错过两回:①那个库昨天被整读过,抽到的块全在缓存里 → 误答
「不用开」;②手册写的容器命令缺 PYTHONPATH,在容器任意目录跑不起来。
现在按实际占用降序量前 FILES=8 个 v4 活动库 data.mdb(#623 返工:名义大小
会被稀疏文件虚高,排序键改 st_blocks×512 实际占用),每个文件抽
BLOCKS=32 个随机 4K 块用 O_DIRECT 读两遍;按块判「冷」(首读门槛
COLD_READ_P50_MIN_MS),首读慢且再读 ≤ 首读 1/5 的「指纹块」逐块计数,
够 COLD_MIN=4 个才建议开(#623 返工:从「冷块两列各取中位数」改逐块配对——
盘忙时缓存里的块首读也会被排队拖慢,和真冷块混在一起会把中位数带偏);
指纹块不够(缓存太热抽不够证据)时答「判断不了」,建议开机后、第一次整读
之前再量。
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
WARM_SPEEDUP_MIN = 5.0        # 冷块再读须 ≤ 该块首读的 1/5 才算缓存层指纹(#623 返工:配对到块)

RECOMMEND_ON = "像机械盘 + 缓存层:建议设 IP_RADAR_DISK_CACHE_TIER=1"
RECOMMEND_OFF = "不像机械盘 + 缓存层:不用开"
RECOMMEND_OFF_COLD_SLOW = "冷块读得慢但再读不快:不像有缓存层,不用开"

BLOCK = 4096                  # 量盘块大小(O_DIRECT 读 4K)
# FILES/BLOCKS/COLD_MIN 出处(#623,brief-623 的量数):新机按文件抽 20 块
# 命中率 75%~95%,即每文件 5%~25% 是冷块;BLOCKS=32 对应每文件 1.6~8 个冷块,
# 要凑够 COLD_MIN=4 个指纹块,单文件不够稳(真跑 256 块抽到 55 冷),
# 所以 FILES=8 个文件合起来判。
BLOCKS = 32                   # 每个文件抽的随机块数(两遍读同一批位置;--blocks N 可改)
FILES = 8                     # 按实际占用降序量前 N 个 v4 活动库(#623;--files N 可改)
COLD_MIN = 4                  # 指纹块(首读慢且再读快)门槛:低于此不下「开/不开」结论,答「判断不了」(#623)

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


def _measurable(cands: list[tuple[int, int, Path]], limit: int,
                blocks: int = BLOCKS) -> list[Path]:
    """候选按实际占用降序取前 limit 个「量得了」的(#623 返工:名义大小会被
    LMDB 预分配/稀疏文件虚高,排序键改 (占用, 大小, 路径);小文件判断仍看
    名义大小):放不下 blocks 个不重复 4K 块的文件(太小)跳过,不算进
    limit、逐文件输出也不列(#623)。"""
    out: list[Path] = []
    for _size, _used, p in sorted(cands, key=lambda t: (-t[1], -t[0], str(t[2]))):
        if len(out) >= limit:
            break
        try:
            _pick_offsets(_size, blocks)
        except ValueError:
            continue   # 太小:跳过,不占 limit 名额
        out.append(p)
    return out


def _v4_db_files(limit: int = FILES, blocks: int = BLOCKS) -> list[Path]:
    """按实际占用降序取前 limit 个可量的 v4 活动库 data.mdb(找法同 #620:
    source._lmdb_base → read_ptr → env_dir → data.mdb;#623 从「最大一个」
    改「前 N 个」:单文件会被「昨天整读过、块全在缓存」骗成「不用开」;
    返工:排序键改实际占用,名义大小会被稀疏文件虚高)。"""
    from . import _registry
    from ._sources import _lmdb
    cands: list[tuple[int, int, Path]] = []
    for s in _registry.enabled_sources():
        base = getattr(s, "_lmdb_base", None)   # v4 族;v6 在 _lmdb6_base
        if not base:
            continue
        try:
            epoch = _lmdb.read_ptr(base)
            if epoch is None:
                continue
            p = _lmdb.env_dir(base, epoch) / "data.mdb"
            st = p.stat()
        except OSError:
            continue
        cands.append((st.st_size, getattr(st, "st_blocks", 0) * 512, p))
    return _measurable(cands, limit, blocks)


def _read_block(path: Path, offset: int, buf) -> float:
    """读一块 4K,O_DIRECT 绕页缓存(首读 = 真盘速;第二遍同位置对比)。
    返回耗时秒。打不开/不支持 O_DIRECT 时 OSError 原样上抛(命令退出码 2,
    不猜)。每次自开 fd:量盘是诊断命令,256 次 open 的开销可忽略,换来
    测试可直接替换本函数。缺省 8×32 块两遍 = 512 次 open(#623 返工改准,
    原注释误写 256),诊断命令开销可忽略。"""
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
                   blocks: int = BLOCKS,
                   on_file=None) -> list[tuple[dict, list[float], list[float]]]:
    """逐文件量盘(#623 采样面):每个文件抽 blocks 个随机 4K 块读两遍。
    返回 [(公开结果 dict, first_ms, second_ms), …]:后两个是逐块耗时毫秒,
    未排序、与采样顺序同序、逐块配对;公开 dict 键与 --json 的 files 字段
    同款:path / file_size_bytes / file_used_bytes / sparse / cold_blocks /
    first_p50_ms / second_p50_ms。read_one 可注入(测试假读);on_file
    在每个文件量完后以公开 dict 回调一次(#623 返工:盘忙时全程可能超一分
    钟,逐文件往 stderr 报进度,免得像卡死)。"""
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
        if on_file is not None:
            on_file(out[-1][0])
    return out


def _verdict(first_ms: list[float],
             second_ms: list[float]) -> tuple[bool | None, str]:
    """三档判定(#623,返工按块配对):两列逐块配对(同一位置的两遍读,
    不要求有序)。「冷块」= 首读 ≥ COLD_READ_P50_MIN_MS;「指纹块」= 冷块
    里再读 ≤ 该块首读的 1/WARM_SPEEDUP_MIN 的。指纹块 ≥ COLD_MIN → 开;
    冷块 ≥ COLD_MIN 但指纹块不够 → 不用开,附「盘忙时再读也会慢」提示
    (#623 返工:原来冷块两列各取中位数,盘忙时缓存里排队慢的块和真冷块
    混在一起,中位数各落一群会误答「不用开」;逐块判对单块抖动更严,但落
    到的也是带提示的「不用开」,比不带提示强);冷块 1~3 个 = 缓存太热抽
    不够证据,答「判断不了」。返回 (recommend, message):True=开 /
    False=不用开 / None=判断不了。"""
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
    fingerprints = sum(1 for f, s in cold if s <= f / WARM_SPEEDUP_MIN)
    if fingerprints >= COLD_MIN:
        return True, RECOMMEND_ON
    return False, (RECOMMEND_OFF_COLD_SLOW
                   + "。量的时候盘上若有重建、备份或保温在跑,再读也会慢,"
                     "等机器安静再量")


def _pct(sorted_ms: list[float], q: float) -> float:
    """经验百分位(输入须已升序):q=0.5 即中位数同款取法。"""
    return sorted_ms[int(round(q * (len(sorted_ms) - 1)))]


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="量盘:这台机器要不要开 IP_RADAR_DISK_CACHE_TIER(只读)",
        epilog="退出码:0 = 量成功(建议开 / 不用开 / 判断不了都算,"\
               "看最后一行或 --json 的 recommend);2 = 量不了")
    ap.add_argument("--json", action="store_true", help="输出 JSON")
    ap.add_argument("--files", type=int, default=FILES,
                    help=f"按实际占用降序量前 N 个 v4 库(缺省 {FILES})")
    ap.add_argument("--blocks", type=int, default=BLOCKS,
                    help=f"每个文件抽多少个随机 4K 块(缺省 {BLOCKS})")
    ap.add_argument("--seed", type=int, default=None,
                    help="随机采样种子(给了则两次量抽同一批块,方便前后对比;"
                         "不给照旧)#623 返工")
    try:
        args = ap.parse_args(argv)
        if args.files < 1 or args.blocks < 1:
            ap.error("--files/--blocks 必须 ≥ 1")
    except SystemExit as e:
        # argparse 的 error/--help 本就退 2/0(#623 返工:--blocks 0 原来
        # 会走完采样到 _pct 空列表 IndexError 带 traceback 退 1);这里把
        # 退出码原样返回,保持 main() 恒返 int 的契约。
        return e.code if isinstance(e.code, int) else 0
    if args.seed is not None:
        random.seed(args.seed)
    if _O_DIRECT is None:
        print("此平台没有 os.O_DIRECT(非 Linux?):量不了")
        return 2
    files = _v4_db_files(args.files, args.blocks)
    if not files:
        print("找不到库文件:没有带活动 epoch 的、放得下"
              f"{args.blocks} 个 4K 块的 v4 库"
              "(source._lmdb_base → read_ptr → env_dir → data.mdb)")
        return 2
    # 逐文件往 stderr 报进度(#623 返工):盘忙时单次读无超时、全程可能超一
    # 分钟,没输出像卡死;stderr 不污染 --json 的 stdout。
    done = 0

    def _progress(r: dict) -> None:
        nonlocal done
        done += 1
        print(f"({done}/{len(files)}) 已量 {r['path']} "
              f"冷块 {r['cold_blocks']}/{args.blocks}", file=sys.stderr)

    try:
        rows = _measure_files(files, blocks=args.blocks, on_file=_progress)
    except OSError as e:
        # 不再把一切 OSError 都说成「O_DIRECT 打不开」(#623 返工):文件在
        # 选择和测量之间被清掉时同样抛 OSError,按异常原文报。
        print(f"量不了(文件在读的过程中被清掉或 O_DIRECT 不可用):{e}")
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
        # 文字模式表头先打出来再量(#623 返工):量之前就知道要量几个文件,
        # 逐文件进度在 stderr,别让人在静默里等。
        print(f"量盘:{len(files)} 个文件 × {args.blocks} 个随机 4K 块"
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
