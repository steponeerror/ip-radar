"""数据目录盘账本(只量):按类别统计已分配字节,列临时残留,对 60 GB 线报余量。

设计出处:scale-1000 design §8 Q10 的 60 GB 上限;票 #2221 T34(任务书
task-T34 §3.2 定死了 classify 顺序 / CATEGORIES / 返回键名,运营轮探测器
T35 与镜像副本清单 T36 要 import)。

量法口径抄 `scripts/dev_scratch.py::measure()`(backend 不 import scripts,
量法搬进来):一次 `os.scandir` 递归,字节 = `st_blocks × 512`(已分配,
LMDB 稀疏文件的名义大小会虚高,不用 st_size),按 `(st_dev, st_ino)` 去重
(硬链接只算一次),不跟符号链接(dev_scratch 头注记的 du 三坑之一:清单外
符号链接握住的字节看不见,这里同样不计——目标不在数据卷的账上)。

只读:不删、不改名、不调任何清扫器、不直接 import _registry、不建 Registry、
不打开 LMDB。量不到的路径(scandir / stat 的 OSError)不静默:记进
unmeasured(相对路径 + 错误原文),有缺口时 complete=false、main 退 2。
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import stat
import sys
from datetime import datetime, timezone
from pathlib import Path

from ipdb import _paths

# 设计 §8 Q10:「约 60 GB」的数据目录上限;ratio 分母固定 60 GiB。
DATA_LIMIT_BYTES = 60 << 30

# 闭集:新形态先落 raw,要单列时改 classify 并补表驱动测试(不许调用点散写字面)。
CATEGORIES = ("source_v4", "source_v6", "flat", "strkeys", "segtable",
              "keytable", "hash_retention", "eval", "ops", "raw")

_RESIDUE_TOP_MAX = 10

# 暂存名 `...new.<pid>`:pid 是纯数字(`a.newest` 不算)
_NEW_PID_RE = re.compile(r"\.new\.\d+$")


def classify(name: str) -> str:
    """数据目录顶层名 → 类别(闭集 CATEGORIES 之一)。按顺序判,先中先得。

    顺序是接缝(flat 必须先于 v6,否则 `foo.v6.lmdb.flat.1` 归错):
    segtable. → segtable;keytable. → keytable;名字恰为 hash-retention /
    eval / ops → 同名类别;含 .lmdb.flat. → flat;含 .strkeys.lmdb → strkeys;
    含 .v6.lmdb → source_v6;含 .lmdb. → source_v4(纪元目录与边车 .ptr /
    .count / .cov 等都算);其余 → raw(原始文件、目录形源、散件)。
    """
    if name.startswith("segtable."):
        return "segtable"
    if name.startswith("keytable."):
        return "keytable"
    if name in ("hash-retention", "eval", "ops"):
        return {"hash-retention": "hash_retention", "eval": "eval", "ops": "ops"}[name]
    if ".lmdb.flat." in name:
        return "flat"
    if ".strkeys.lmdb" in name:
        return "strkeys"
    if ".v6.lmdb" in name:
        return "source_v6"
    if ".lmdb." in name:
        return "source_v4"
    return "raw"


def is_residue(name: str) -> bool:
    """路径里任一段是临时残留形态(只报不删):以 .new.<纯数字> 结尾、
    以 .cmp 结尾、以 .tmp 结尾、或以 buckets-tmp 结尾(段表桶临时目录
    `segtable.<族>.buckets-tmp`)。各清扫器认的名单见各写面模块。
    """
    for seg in name.split("/"):
        if seg.endswith("buckets-tmp") or seg.endswith(".cmp") or seg.endswith(".tmp"):
            return True
        if _NEW_PID_RE.search(seg):
            return True
    return False


def measure_dir(root: Path) -> dict:
    """一次递归 scandir 量完(只读)。字节 = st_blocks × 512,按 (st_dev, st_ino)
    去重(硬链接只算一次,被多于一个路径引用的 inode 数单列 hardlinked_inodes),
    不跟符号链接(链接本身只计一项,不计字节)。

    顶层名归行:一个顶层项(目录连带其下所有文件)整项归一类,因为段表、
    键表、扁平库的名字都带自己的标记,不需要下钻。残留同时算进它顶层名
    对应的类别(残留不是第十一类)。目录的 inode 本身也占盘(目录项已分配
    块),与文件同口径计入(bytes / 去重 / 硬链接计数都含目录)。
    """
    root = Path(root)
    categories: dict[str, dict[str, int]] = {c: {"bytes": 0, "entries": 0} for c in CATEGORIES}
    total_bytes = 0
    total_entries = 0
    seen_inodes: set[tuple[int, int]] = set()
    inode_path_count: dict[tuple[int, int], int] = {}
    residue_bytes = 0
    residue_entries = 0
    residue_top: list[tuple[int, str]] = []
    unmeasured: list[dict[str, str]] = []

    stack: list[tuple[Path, str]] = [(root, "")]
    while stack:
        d, prefix = stack.pop()
        try:
            it = os.scandir(d)
        except OSError as e:
            # 量不到就不许报成功(原例 dev_scratch.measure 的 errors 清单;
            # 生产里 rmtree 旧纪元 / 目录换名都会在这里触发 FileNotFoundError)
            unmeasured.append({"path": prefix.rstrip("/") or ".", "error": str(e)})
            continue
        with it:
            for entry in it:
                rel = prefix + entry.name
                try:
                    st = entry.stat(follow_symlinks=False)
                except OSError as e:
                    unmeasured.append({"path": rel, "error": str(e)})
                    continue
                total_entries += 1
                top_name = rel.split("/", 1)[0]
                cat = categories[classify(top_name)]
                cat["entries"] += 1
                if stat.S_ISLNK(st.st_mode) or not (stat.S_ISREG(st.st_mode) or stat.S_ISDIR(st.st_mode)):
                    # 符号链接目标在账外,不计字节;链接本身和特殊文件只计一项
                    continue
                key = (st.st_dev, st.st_ino)
                inode_path_count[key] = inode_path_count.get(key, 0) + 1
                if stat.S_ISDIR(st.st_mode):
                    stack.append((Path(entry.path), rel + "/"))
                if key in seen_inodes:
                    continue
                seen_inodes.add(key)
                nbytes = st.st_blocks * 512
                total_bytes += nbytes
                cat["bytes"] += nbytes
                if stat.S_ISREG(st.st_mode) and is_residue(rel):
                    residue_bytes += nbytes
                    residue_entries += 1
                    residue_top.append((nbytes, rel))

    residue_top.sort(key=lambda x: (-x[0], x[1]))
    return {
        "bytes": total_bytes,
        "entries": total_entries,
        "hardlinked_inodes": sum(1 for n in inode_path_count.values() if n > 1),
        "categories": categories,
        "residue": {
            "bytes": residue_bytes,
            "entries": residue_entries,
            "top": [{"path": rel, "bytes": nb} for nb, rel in residue_top[:_RESIDUE_TOP_MAX]],
        },
        "unmeasured": unmeasured,
    }


def ledger(root: Path | None = None, *, limit_bytes: int = DATA_LIMIT_BYTES) -> dict:
    """measure_dir + 对上限线与所在文件系统的三数。只读;目录不存在抛 FileNotFoundError。"""
    root = Path(root) if root is not None else _paths.data_dir()
    if not root.is_dir():
        raise FileNotFoundError(f"数据目录不存在:{root}")
    m = measure_dir(root)
    fs = shutil.disk_usage(root)
    return {
        "root": str(root),
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "limit_bytes": limit_bytes,
        **m,
        "complete": not m["unmeasured"],
        "ratio": m["bytes"] / limit_bytes,
        "headroom_bytes": limit_bytes - m["bytes"],
        "fs_total_bytes": fs.total,
        "fs_used_bytes": fs.used,
        "fs_free_bytes": fs.free,
    }


def _gib(nbytes: int) -> str:
    return f"{nbytes / (1 << 30):.2f}"


def _print_human(r: dict) -> None:
    """人读输出:总计一行 → 类别逐行 → 临时残留一行 + 最多 10 行明细。"""
    print(f"data={_gib(r['bytes'])}GiB limit={r['limit_bytes'] / (1 << 30):.0f}GiB "
          f"ratio={r['ratio'] * 100:.1f}% headroom={_gib(r['headroom_bytes'])}GiB "
          f"fs_used={_gib(r['fs_used_bytes'])}/{_gib(r['fs_total_bytes'])}GiB")
    for cat in CATEGORIES:
        row = r["categories"][cat]
        print(f"{cat}  {row['bytes']}({_gib(row['bytes'])}GiB)  {row['entries']}")
    res = r["residue"]
    if res["entries"] == 0:
        print("residue: none")
    else:
        print(f"residue: {res['entries']} 项 {res['bytes']} 字节")
        for t in res["top"]:
            print(f"  {t['path']}  {t['bytes']}")
    if r["unmeasured"]:
        print(f"unmeasured: {len(r['unmeasured'])} 项(量不到,账本有缺口)")
        for u in r["unmeasured"]:
            print(f"  {u['path']}  {u['error']}")


def main(argv: list[str] | None = None) -> int:
    """退出码:0 = 量完整;2 = 数据目录不存在或量不到部分路径(与 _disk_tier
    的 2 = 量失败约定对齐);argparse 用法错也退 2。"""
    ap = argparse.ArgumentParser(
        description="数据目录盘账本(只量):按类别统计已分配字节,"
                    "列临时残留,对 60 GB 线报余量;不删不改",
        epilog="退出码:0 = 量完整;2 = 数据目录不存在 / 量不到部分路径")
    ap.add_argument("--json", action="store_true", help="输出 JSON(ledger() 的字典)")
    ap.add_argument("--data-dir", type=str, default=None,
                    help="数据目录(缺省 _paths.data_dir())")
    ap.add_argument("--limit-gib", type=int, default=DATA_LIMIT_BYTES >> 30,
                    help="上限线的 GiB 数(缺省 60,设计 §8 Q10)")
    try:
        args = ap.parse_args(argv)
        if args.limit_gib < 1:
            ap.error("--limit-gib 必须 ≥ 1")
    except SystemExit as e:
        # argparse 的 --help / error 本就退 0 / 2;原样返回,保持 main 恒返 int
        # (#623 同款:--limit-gib 0 原会走到 ratio 除零 traceback 退 1)
        return e.code if isinstance(e.code, int) else 0
    try:
        r = ledger(args.data_dir, limit_bytes=args.limit_gib << 30)
    except FileNotFoundError as e:
        print(f"量不了:{e}")
        return 2
    if args.json:
        print(json.dumps(r, ensure_ascii=False))
    else:
        _print_human(r)
    # 有量不到的路径 = 账本带缺口,不许报成功(0 只留给量完整)
    return 2 if r["unmeasured"] else 0


if __name__ == "__main__":
    sys.exit(main())
