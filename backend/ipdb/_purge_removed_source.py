"""撤源清盘:删除已下线源在数据卷上的全部残留文件(工单 #1326)。

撤源动作只删代码不删数据(先例 #402/#404 撤 sblam):源不在注册表后
``cleanup_stale`` 永远不会再被调到,且 ptr 与纪元目录互相引用,按
「只删 ptr 未引用纪元」的规则一个字节都清不掉——残留是永久的。
本模块给 ops / 手工调用一条幂等清盘路径:

    python -m ipdb._purge_removed_source <name>            # dry-run(缺省)
    python -m ipdb._purge_removed_source <name> --apply    # 真删

<name> 是该源的原始文件名(如 ``tweetfeed.csv``、``tor-exit-addresses.txt``,
目录型源传目录名)。删除范围是**精确名加固定后缀**,不是名字前缀通配:
raw 文件/目录 ``<root>/<name>``、三族 base(IP 库 ``.lmdb``、v6 族
``.v6.lmdb``、键库 ``.strkeys.lmdb``,布局见 SourceBase.__init__ 与
_strkeys.keys_base)的六个 sidecar(.ptr/.count/.cov/.disjoint/.rev/
.plens)、各 base 名下精确后缀的纪元/staging 目录,以及崩溃遗留的
``<sidecar>.new.<纯数字>`` 暂存件。``sblamx``、``sblam_v6`` 这类邻居源
不匹配任何一个目标。名字先过字符白名单并拒危险形态(见
``validate_source_name``),且拒绝以族/sidecar 后缀结尾的输入——防手滑
只清掉一个活源的一半。目录型 raw 按目录删(rmtree,不跟符号链接);
顶层目标是符号链接时只断链接本身。不做启动时全卷扫描(误删
.eval-prod-data 等非源目录的风险,任务书 §4 明令不做)。
"""
import argparse
import logging
import os
import re
import sys
from pathlib import Path
from shutil import rmtree

logger = logging.getLogger(__name__)

# 名字字符白名单:许点与横线(源文件名如 tweetfeed.csv / ip-to-asn.tsv),
# 危险形态在 validate_source_name 里逐条显式拒。
SOURCE_NAME_RE = re.compile(r"[A-Za-z0-9_.-]+\Z")

# base 名后缀 sidecar(与 _lmdb.ptr_path/count_path/cov_path/
# disjoint_path/rev_path/plens_path 的 STRING-concat 布局一致)。
_SIDECAR_SUFFIXES = (".ptr", ".count", ".cov", ".disjoint", ".rev", ".plens")

# 三个族 base:IP 库与 v6 族的构造契约见 SourceBase.__init__
# (<filename>.lmdb / <filename>.v6.lmdb);键库族见 _strkeys.keys_base
# (<filename>.strkeys.lmdb,与 IP 库同一套布局)。
_FAMILY_BASE_SUFFIXES = (".lmdb", ".v6.lmdb", ".strkeys.lmdb")

def _new_staging_re(name: str):
    """崩溃遗留暂存件:<name><族后缀>[<sidecar 后缀>].new.<pid>
    (_write_staged 的落盘形态);名字逐字拼入并转义,只认该源自己的。"""
    return re.compile(
        re.escape(name)
        + r"(?:" + "|".join(re.escape(s) for s in _FAMILY_BASE_SUFFIXES) + r")"
        + r"(?:" + "|".join(re.escape(s) for s in _SIDECAR_SUFFIXES) + r")?"
        + r"\.new\.\d+\Z")


def validate_source_name(name: str) -> str:
    """校验源名,不合格直接 ValueError(消息写明拒因)。

    拒:空串、前后空白、路径分隔符(字符白名单已挡)、以 ``..`` 开头
    或含 ``../`` 段、纯点段(``.``,``..``)、以族 base 或 sidecar 后缀
    结尾(防对活源半清盘)。返回 strip 后的名字。"""
    if not name:
        raise ValueError("source name is empty")
    if name != name.strip():
        raise ValueError(f"source name {name!r} has leading/trailing whitespace")
    if not SOURCE_NAME_RE.fullmatch(name):
        raise ValueError(
            f"source name {name!r} fails whitelist [A-Za-z0-9_.-] "
            "(path separators and spaces are refused)")
    for seg in name.split("/"):
        if seg == "." or seg == ".." or ".." in seg:
            raise ValueError(
                f"source name {name!r} contains a '.'/'..' segment")
    for suffix in _FAMILY_BASE_SUFFIXES + _SIDECAR_SUFFIXES:
        if name.endswith(suffix):
            raise ValueError(
                f"source name {name!r} ends with family/sidecar suffix "
                f"{suffix!r} — pass the source's raw filename instead "
                "(refusing to half-purge a live source)")
    return name


def purge_targets(name: str, root: Path) -> list[Path]:
    """列出一个源的清盘目标(存在的才列);不做任何删除。

    目标面 = 精确名加固定后缀:raw 文件/目录 ``<root>/<name>``、三个族
    base 的六个 sidecar 文件与其 ``.new.<pid>`` 暂存件、以及 base 名精
    确前缀下的纪元/staging 子目录。顶层目录符号链接只按链接收(删时
    unlink,不跟链接进目录树)。"""
    targets: list[Path] = []
    staging_re = _new_staging_re(name)
    raw = root / name
    if raw.is_symlink() or raw.is_file() or raw.is_dir():
        targets.append(raw)
    for suffix in _FAMILY_BASE_SUFFIXES:
        base_name = name + suffix
        for s in _SIDECAR_SUFFIXES:
            p = root / (base_name + s)
            if p.is_file() or p.is_symlink():
                targets.append(p)
        prefix = base_name + "."
        if root.is_dir():
            for child in root.iterdir():
                if not child.name.startswith(prefix):
                    continue
                if child.is_symlink():
                    targets.append(child)          # 只断链接本身
                elif child.is_dir():
                    targets.append(child)          # 纪元 / staging 目录
                elif staging_re.fullmatch(child.name):
                    targets.append(child)          # 崩溃遗留暂存件
    return targets


class PurgeLeftoverError(RuntimeError):
    """--apply 删除后复查仍有残留(不做半途收尾,交人裁)。"""


def purge_removed_source(name: str, root: Path, apply: bool = False) -> list[Path]:
    """清盘一个已撤源的数据残留;返回(真删或拟删)的目标清单。

    幂等:目标一个都不存在时静默返回空清单(重复跑第二次 = 空转)。
    缺省 dry-run(apply=False)只列不删;apply=True 删前逐条打日志
    (路径、合计条目数、合计字节数,目录字节数不跟符号链接),删后再
    列一次确认不存在——仍有残留抛 PurgeLeftoverError(CLI 转非零退出)。"""
    validate_source_name(name)
    targets = purge_targets(name, root)
    if not targets:
        return []
    if not apply:
        return targets
    total_bytes = 0
    for t in targets:
        if t.is_symlink() or t.is_file():
            size = t.lstat().st_size
        else:
            size = 0
            for dirpath, _dirs, files in os.walk(t):   # 缺省不跟目录链接
                for fn in files:
                    p = os.path.join(dirpath, fn)
                    if not os.path.islink(p):
                        size += os.lstat(p).st_size
        total_bytes += size
        kind = "link" if t.is_symlink() else ("dir" if t.is_dir() else "file")
        logger.warning("purge %s (%s, %d bytes)", t, kind, size)
    for t in targets:
        if t.is_symlink() or t.is_file():
            t.unlink()
        else:
            rmtree(t)            # rmtree 不跟目录树内的符号链接走
    logger.warning("purged source %r: %d entries, %d bytes total",
                   name, len(targets), total_bytes)
    leftovers = [t for t in purge_targets(name, root) if t.exists()
                 or t.is_symlink()]
    if leftovers:
        logger.error("purge of %r left behind: %s", name, leftovers)
        raise PurgeLeftoverError(
            f"purge of {name!r} left {len(leftovers)} entries behind: {leftovers}")
    logger.warning("confirmed: no %r-family entries remain under %s",
                   name, root)
    return targets


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Purge a removed source's data-dir residue (dry-run by default)")
    parser.add_argument("name",
                        help="source raw filename (see module docstring rules)")
    parser.add_argument("--apply", action="store_true",
                        help="actually delete (default: dry-run, list only)")
    parser.add_argument("--root", default=None,
                        help="data dir override (default: ipdb _paths.data_dir)")
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO,
                        format="%(levelname)s %(name)s %(message)s")
    try:
        validate_source_name(args.name)
    except ValueError as e:
        print(f"refusing: {e}", file=sys.stderr)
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
    except PurgeLeftoverError as e:
        print(f"FAILED: {e}", file=sys.stderr)
        return 1
    except ValueError as e:
        print(f"refusing: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
