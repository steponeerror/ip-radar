"""全量键集快照的读取与逐对归并(#569)。

快照由 backend/scripts/keyset_snapshot.py 落(PR-1):逐源
<源>.txt.gz(行 = <单元>|<分类类型>,码位排序,gzip filename="" mtime=0)
+ meta.json(含 counts:每源行数)。这里只做纯读取/纯归并,不碰库、
不开 LMDB(一个进程一种打开方式)。

PR-2 起审计消费面(#569 第二张,设计稿 §3.2):主读数按「单元」算
(同场单元,任一类型两边都在即可),不按(单元, 类型);逐对流式
归并内存 O(1)——设计稿实测全库 1,275 对一遍 171 秒、峰值 12.4 MiB,
装集合版(firehol 一源 3,001,011 行 ≈ 310 MiB 字节串集)超 200 MiB
预算,且哈希压缩会改读数(设计稿实测 7,015,527 行撞 268 行),不可用。

本模块原在 backend/scripts/keyset_reader.py(PR-1);PR-2 搬进包内
(audit.py 在 ipdb 包里,包内往 sys.path 塞 scripts 目录不好看),
旧路径留转发壳,PR-1 的两个消费方(keyset_snapshot.py、reader 测试)
零改动。
"""
import gzip
import json
from pathlib import Path
from typing import Iterator

__all__ = ["unit_class", "load_meta", "list_sources", "load_keyset",
           "load_keyset_pairs", "iter_units", "iter_shared_units",
           "merge_keysets", "pair_prefilter_ok"]

UNIT_CLASSES = ("v4_single", "v4_cidr", "v6_single", "v6_cidr")


def unit_class(ip_text: str) -> str:
    """单元四栏(v4/v6 × 单地址/网段),从单元文本判:#524 同款分栏
    (524_pairs13.py class_of),网段与单地址不互比。v4 网段文本带
    「/」,v6 任何形都带「:」。"""
    fam = "v6" if ":" in ip_text else "v4"
    kind = "cidr" if "/" in ip_text else "single"
    return f"{fam}_{kind}"


def load_meta(run_dir) -> dict:
    """读一轮快照的 meta.json(坏 json → 直接炸,不静默缩水;
    keysets.long_memory_ips 同款纪律)。审计调用方自行接异常转成
    keyset.reason(#569 设计稿 §3.1:写进报告,不算静默)。"""
    return json.loads((Path(run_dir) / "meta.json").read_text(
        encoding="utf-8"))


def list_sources(run_dir) -> list[str]:
    """本轮有快照件的源(meta.json counts 的键,已排序;快照只落
    非空源,缺源 = 该源本轮零指控条目)。"""
    return sorted(load_meta(run_dir).get("counts", {}))


def load_keyset(run_dir, source: str, ctype: str | None = None) -> set[str]:
    """(源[,分类类型])的单元集;ctype=None → 该源全部类型。
    缺文件 = 空集。"""
    path = Path(run_dir) / f"{source}.txt.gz"
    if not path.exists():
        return set()
    out: set[str] = set()
    with gzip.open(path, "rt", encoding="utf-8") as gz:
        for line in gz:
            line = line.rstrip("\n")
            if not line:
                continue
            unit, ct = line.split("|", 1)
            if ctype is None or ct == ctype:
                out.add(unit)
    return out


def load_keyset_pairs(run_dir, source: str) -> set[tuple[str, str]]:
    """源的 (单元, 分类类型) 对集——audit 的 source_pair_sets
    (_eval/pairwise.py:11)同形状。缺文件 = 空集。"""
    path = Path(run_dir) / f"{source}.txt.gz"
    if not path.exists():
        return set()
    out: set[tuple[str, str]] = set()
    with gzip.open(path, "rt", encoding="utf-8") as gz:
        for line in gz:
            line = line.rstrip("\n")
            if not line:
                continue
            unit, ct = line.split("|", 1)
            out.add((unit, ct))
    return out


# ── PR-2 新增:逐对流式归并与预筛(#569 设计稿 §3.2/§3.3)──────────

def _iter_groups(run_dir, source: str) -> Iterator[tuple[bytes, list[bytes]]]:
    """按单元分组产出 (单元字节串, [分类类型…]),升序。同一单元多
    类型时行相邻(快照行已排序),就地收拢。缺文件 = 不产出。"""
    path = Path(run_dir) / f"{source}.txt.gz"
    if not path.exists():
        return
    with gzip.open(path, "rb") as gz:
        cur: bytes | None = None
        cts: list[bytes] = []
        for line in gz:
            line = line.rstrip(b"\n")
            if not line:
                continue
            u, ct = line.split(b"|", 1)
            if u != cur:
                if cur is not None:
                    yield cur, cts
                cur = u
                cts = [ct]
            else:
                cts.append(ct)
        if cur is not None:
            yield cur, cts


def iter_units(run_dir, source: str) -> Iterator[bytes]:
    """逐单元去重地按升序产出该源的单元(字节串;同一单元多类型只产
    一次)。流式:gzip 逐行读,内存 O(1)。缺文件 = 不产出(= 空键集,
    与 load_keyset 同语义)。"""
    for u, _cts in _iter_groups(run_dir, source):
        yield u


def _merge_group_streams(ga, gb):
    """两条升序单元组流的两指针归并,产出
    (kind, unit, ctypes_a, ctypes_b);kind ∈ "shared"/"only_a"/"only_b",
    仅一侧存在时对应 ctypes 为 None。

    单元比较必须带「|」终结符:快照按整行(单元|类型)排序,当两个
    单元互为前缀时行序 ≠ 字节序判例(「1.2.3.4|…」排在
    「1.2.3.40|…」之后——「|」0x7C >「0」0x30),组流顺序是行序,
    归并键要用 u+b"|" 才与它一致(2026-11-29 实测:裸单元比较把
    firehol↕greensnow 同场 100 少数成 97)。"""
    ita, itb = iter(ga), iter(gb)
    ua, ca = next(ita, (None, None))
    ub, cb = next(itb, (None, None))
    ka = ua + b"|" if ua is not None else None
    kb = ub + b"|" if ub is not None else None
    while ua is not None and ub is not None:
        if ka < kb:
            yield "only_a", ua, ca, None
            ua, ca = next(ita, (None, None))
            ka = ua + b"|" if ua is not None else None
        elif ka > kb:
            yield "only_b", ub, None, cb
            ub, cb = next(itb, (None, None))
            kb = ub + b"|" if ub is not None else None
        else:
            yield "shared", ua, ca, cb
            ua, ca = next(ita, (None, None))
            ub, cb = next(itb, (None, None))
            ka = ua + b"|" if ua is not None else None
            kb = ub + b"|" if ub is not None else None
    while ua is not None:
        yield "only_a", ua, ca, None
        ua, ca = next(ita, (None, None))
    while ub is not None:
        yield "only_b", ub, None, cb
        ub, cb = next(itb, (None, None))


def iter_shared_units(run_dir, src_a: str, src_b: str) -> Iterator[bytes]:
    """两源的同场单元(升序,字节串)。流式一遍归并。内存 O(1),不把
    整源装集合(firehol 一侧装集合 ≈310 MiB 超预算)。注:审计前向流
    自 2026-11-29 评审改版起不再经本函数(audit._full_forward_flow
    直接把 T 轮两个文件做 2T 路归并,不再要「历轮同场」候选——
    候选剪法会整条漏掉上游先下架、聚合器下一轮才捡起的流);本函数
    保留为纯读取面,供对拍/消费方用。"""
    for kind, unit, _ca, _cb in _merge_group_streams(
            _iter_groups(run_dir, src_a), _iter_groups(run_dir, src_b)):
        if kind == "shared":
            yield unit


def merge_keysets(run_dir, src_a: str, src_b: str) -> dict:
    """两源逐对流式归并(#569 主读数,按「单元」算),一遍得到:
    - shared:同场单元数(任一类型两边都在,不管类型是否同);
    - shared_pairs:按 (单元, 分类类型) 算的交(展示列;2026-11-29
      实测新快照 893 / 1,275 对与按单元算不等,最大 94,757 对差 75,
      旧快照 897 / 1,275——设计稿「仅 2 对」是错数;同一单元多类型
      相邻多行,按单元口径要跳过同单元后续行——本函数按组收拢,
      天然不重复计);
    - shared_by_class:四栏展示列(unit_class 按单元文本定栏,每共享
      单元恰入一栏,合计 == shared;判式用四栏合计,不逐栏判);
    - only_a / only_b:仅一侧有的单元数(⇒ |A| = only_a + shared,
      contain_a = shared / |A|)。
    内存 O(1):不把整源装集合。缺任一文件 = 对方全算 only_*。"""
    out = {"shared": 0, "shared_pairs": 0,
           "shared_by_class": {k: 0 for k in UNIT_CLASSES},
           "only_a": 0, "only_b": 0}
    for kind, unit, ca, cb in _merge_group_streams(
            _iter_groups(run_dir, src_a), _iter_groups(run_dir, src_b)):
        if kind == "shared":
            out["shared"] += 1
            out["shared_by_class"][unit_class(unit.decode("utf-8"))] += 1
            out["shared_pairs"] += len(set(ca) & set(cb))
        elif kind == "only_a":
            out["only_a"] += 1
        else:
            out["only_b"] += 1
    return out


def pair_prefilter_ok(meta_counts: dict, src_a: str, src_b: str,
                      min_shared: int) -> bool:
    """按 meta.json 的 counts 预筛(#569 设计稿 §3.2,免费一行):
    counts 是「单元|类型」行数,单元数 ≤ 行数,故 min(行数) < 下限
    ⇒ 同场单元 < 下限,不必读文件。"""
    return min(meta_counts.get(src_a, 0),
               meta_counts.get(src_b, 0)) >= min_shared
