"""撤源清盘:删除已下线源在数据卷上的全部残留文件(工单 #1326)。

撤源动作只删代码不删数据(先例 #402/#404 撤 sblam):源不在注册表后
``cleanup_stale`` 永远不会再被调到,且 ptr 与纪元目录互相引用,按
「只删 ptr 未引用纪元」的规则一个字节都清不掉——残留是永久的。
本模块给 ops / 手工调用一条幂等清盘路径:

    python -m ipdb._purge_removed_source <name>            # dry-run(缺省)
    python -m ipdb._purge_removed_source <name> --apply    # 真删

只删「该源名前缀」的目标:raw 文件、v4/v6 两族 base 的 sidecar
(.ptr/.count/.cov/.disjoint/.rev/.plens)与纪元目录(含 staging
``.new.*``)。绝不遍历别的源;源名先过白名单字符校验
``[A-Za-z0-9_]+``,防路径穿越。不做启动时全卷扫描(误删
.eval-prod-data 等非源目录的风险,任务书 §4 明令不做)。
"""
import argparse
import logging
import re
import shutil
import sys
from pathlib import Path

logger = logging.getLogger(__name__)

# 源名字符白名单:现存源名全落此集(含 otx、ipinfo_lite 这类下划线名)。
# 全串匹配(非搜索),``../`` 或绝对路径直接拒绝。
SOURCE_NAME_RE = re.compile(r"[A-Za-z0-9_]+\Z")

# base 名后缀 sidecar(与 _lmdb.ptr_path/count_path/cov_path/
# disjoint_path/rev_path/plens_path 的 STRING-concat 布局一致)。
_SIDECAR_SUFFIXES = (".ptr", ".count", ".cov", ".disjoint", ".rev", ".plens")

# v4/v6 两个族 base:构造契约见 SourceBase.__init__(<filename>.lmdb /
# <filename>.v6.lmdb)。
_FAMILY_BASE_SUFFIXES = (".lmdb", ".v6.lmdb")


def purge_targets(name: str, root: Path) -> list[Path]:
    """列出一个源的清盘目标(存在的才列);不做任何删除。

    目标面:raw 文件 ``<root>/<name>``、两个族 base 的六个 sidecar
    文件、以及 base 名前缀的全部子目录(纪元目录 + staging)。"""
    targets: list[Path] = []
    raw = root / name
    if raw.is_file():
        targets.append(raw)
    for suffix in _FAMILY_BASE_SUFFIXES:
        base_name = name + suffix
        for s in _SIDECAR_SUFFIXES:
            p = root / (base_name + s)
            if p.is_file():
                targets.append(p)
        prefix = base_name + "."
        if root.is_dir():
            for child in root.iterdir():
                if child.name.startswith(prefix) and child.is_dir():
                    targets.append(child)
    return targets


def purge_removed_source(name: str, root: Path, apply: bool = False) -> list[Path]:
    """清盘一个已撤源的数据残留;返回(真删或拟删)的目标清单。

    幂等:目标一个都不存在时静默返回空清单(重复跑第二次 = 空转)。
    缺省 dry-run(apply=False)只列不删;apply=True 删前逐条打日志
    (路径、合计条目数、合计字节数),删后再列一次确认不存在。"""
    if not SOURCE_NAME_RE.fullmatch(name):
        raise ValueError(
            f"source name {name!r} fails whitelist [A-Za-z0-9_]+ — refusing")
    targets = purge_targets(name, root)
    if not targets:
        return []
    if not apply:
        return targets
    total_bytes = 0
    for t in targets:
        if t.is_file():
            size = t.stat().st_size
        else:
            size = sum(f.stat().st_size for f in t.rglob("*") if f.is_file())
        total_bytes += size
        logger.warning("purge %s (%d bytes)", t, size)
    for t in targets:
        if t.is_dir():
            shutil.rmtree(t)
        else:
            t.unlink()
    logger.warning("purged source %r: %d entries, %d bytes total",
                   name, len(targets), total_bytes)
    leftovers = [t for t in purge_targets(name, root) if t.exists()]
    if leftovers:
        logger.error("purge of %r left behind: %s", name, leftovers)
    else:
        logger.warning("confirmed: no %r-prefixed entries remain under %s",
                       name, root)
    return targets


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Purge a removed source's data-dir residue (dry-run by default)")
    parser.add_argument("name", help="source filename (whitelist [A-Za-z0-9_]+)")
    parser.add_argument("--apply", action="store_true",
                        help="actually delete (default: dry-run, list only)")
    parser.add_argument("--root", default=None,
                        help="data dir override (default: ipdb _paths.data_dir)")
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO,
                        format="%(levelname)s %(name)s %(message)s")
    if not SOURCE_NAME_RE.fullmatch(args.name):
        print(f"refusing: source name {args.name!r} fails whitelist "
              "[A-Za-z0-9_]+", file=sys.stderr)
        return 2
    if args.root is None:
        from ._paths import data_dir
        root = data_dir()
    else:
        root = Path(args.root)
    try:
        if args.apply:
            targets = purge_removed_source(args.name, root, apply=True)
            print(f"purged {len(targets)} entries for {args.name!r}")
        else:
            targets = purge_targets(args.name, root)
            if not targets:
                print(f"no residue found for {args.name!r} under {root}")
                return 0
            print(f"DRY-RUN {len(targets)} entries for {args.name!r} "
                  f"under {root} (rerun with --apply to delete):")
            for t in targets:
                print(f"  {t}")
        return 0
    except ValueError as e:
        print(f"refusing: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
