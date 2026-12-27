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
只清掉一个活源的一半。目录型 raw 只有在旁有本源族件时才算残留,裸
目录(如数据卷上的 ``ops/``)抛 ValueError 拒删;点开头的名字一律拒。
裸文件(旁无任何族件的 raw 文件)不加同一道闸——三个无 LMDB 的源
撤源后只剩 raw 文件,没有族件不是证据不足;但 dry-run 会在「目标只有
这一个文件」时多打一行 note 提人确认。
顶层目标是符号链接时只断链接本身。不做启动时全卷扫描(误删
.eval-prod-data 等非源目录的风险,任务书 §4 明令不做)。日志与
dry-run 的字节数只算文件,不含目录项与链接,会小于 ``du`` 口径。
按设计保留的证据归档
``hash-retention/raw/<源名>/``(见 _hashretention/_layout.py 的
raw_path,不随撤源清)和旧 MMDB 布局残留
(``<name>.mmdb``/``.count``/``.cov``)都不在目标面,后者只有「迁移后
从未加载过就被撤」的源才会有。
"""
import argparse
import ast
import logging
import os
import re
import sys
import threading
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

# 目录型源自管 download 的三族回滚/暂存件(#1823 评审 P2-9):unit42_
# timely_iocs.download() 用 <name>.old / <name>.staging / <name>.tar.gz.dl
# (目录/目录/文件);不认的话撤源后是永久残留(#1326 同一理由)。仍是
# 精确名加固定后缀,不做前缀通配。
_SIBLING_SUFFIXES = (".old", ".staging", ".tar.gz.dl")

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

    拒:空串、前后空白、路径分隔符(字符白名单已挡)、点开头的名字、
    名字任何位置出现 ``..``、以族 base 或 sidecar 后缀结尾(防对活源
    半清盘)。返回 strip 后的名字。"""
    if not name:
        raise ValueError("source name is empty")
    if name != name.strip():
        raise ValueError(f"source name {name!r} has leading/trailing whitespace")
    if not SOURCE_NAME_RE.fullmatch(name):
        raise ValueError(
            f"source name {name!r} fails whitelist [A-Za-z0-9_.-] "
            "(path separators and spaces are refused)")
    if name.startswith("."):
        raise ValueError(
            f"source name {name!r} starts with a dot — not the shape of "
            "any source filename")
    if ".." in name:
        raise ValueError(
            f"source name {name!r} contains '..' at some position")
    for suffix in _FAMILY_BASE_SUFFIXES + _SIDECAR_SUFFIXES:
        if name.endswith(suffix):
            raise ValueError(
                f"source name {name!r} ends with family/sidecar suffix "
                f"{suffix!r} — pass the source's raw filename instead "
                "(refusing to half-purge a live source)")
    return name


def _has_family_entries(name: str, root: Path) -> bool:
    """同名字下是否至少有一个族件(任一 sidecar,或任一
    ``<name><族后缀>.`` 前缀条目)——目录型 raw 算不算残留的证据。"""
    for suffix in _FAMILY_BASE_SUFFIXES:
        base_name = name + suffix
        for s in _SIDECAR_SUFFIXES:
            if (root / (base_name + s)).exists():
                return True
        prefix = base_name + "."
        if root.is_dir():
            for child in root.iterdir():
                if child.name.startswith(prefix):
                    return True
    return False


def purge_targets(name: str, root: Path) -> list[Path]:
    """列出一个源的清盘目标(存在的才列);不做任何删除。

    目标面 = 精确名加固定后缀:raw 文件/目录 ``<root>/<name>``(目录只
    有在旁有本源族件时才算——裸目录不是撤源残留的证据)、三个族 base
    的六个 sidecar 文件与其 ``.new.<pid>`` 暂存件、以及 base 名精
    确前缀下的纪元/staging 子目录。顶层目录符号链接只按链接收(删时
    unlink,不跟链接进目录树)。"""
    targets: list[Path] = []
    staging_re = _new_staging_re(name)
    raw = root / name
    if raw.is_symlink() or raw.is_file():
        targets.append(raw)
    elif raw.is_dir() and _has_family_entries(name, root):
        targets.append(raw)
    for s in _SIBLING_SUFFIXES:
        p = root / (name + s)
        if p.is_file() or p.is_dir() or p.is_symlink():
            targets.append(p)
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


def _entry_kind_and_bytes(t: Path) -> tuple[str, int]:
    """条目的类型(dir/file/link)与字节数。字节数只算文件,不含目录
    项与链接本身,会小于 ``du`` 口径;目录字节数不跟符号链接走。"""
    if t.is_symlink() or t.is_file():
        return ("link" if t.is_symlink() else "file"), t.lstat().st_size
    size = 0
    for dirpath, _dirs, files in os.walk(t):   # 缺省不跟目录链接
        for fn in files:
            p = os.path.join(dirpath, fn)
            if not os.path.islink(p):
                size += os.lstat(p).st_size
    return "dir", size


class PurgeLeftoverError(RuntimeError):
    """--apply 删除后复查仍有残留(不做半途收尾,交人裁)。"""


def purge_removed_source(name: str, root: Path, apply: bool = False) -> list[Path]:
    """清盘一个已撤源的数据残留;返回(真删或拟删)的目标清单。

    幂等:目标一个都不存在时静默返回空清单(重复跑第二次 = 空转)。
    缺省 dry-run(apply=False)只列不删;apply=True 删前逐条打日志
    (路径、合计条目数、合计字节数;字节数只算文件,不含目录项),删后
    再列一次确认不存在——仍有残留抛 PurgeLeftoverError(CLI 转非零退
    出)。数据根不存在抛 ValueError(「不存在」不是「无残留」)。"""
    validate_source_name(name)
    if not root.is_dir():
        raise ValueError(
            f"data root {root} does not exist or is not a directory — "
            "a missing root is not 'no residue'; refusing to report success")
    targets = purge_targets(name, root)
    raw = root / name
    if raw.is_dir() and not raw.is_symlink() and raw not in targets:
        raise ValueError(
            f"directory {raw} has no source-family entries beside it — "
            "目录旁没有任何源族文件,不当残留处理")
    if not targets:
        return []
    if not apply:
        return targets
    total_bytes = 0
    for t in targets:
        kind, size = _entry_kind_and_bytes(t)
        total_bytes += size
        logger.warning("purge %s (%s, %d bytes)", t, kind, size)
    try:
        for t in targets:
            if t.is_symlink() or t.is_file():
                t.unlink()
            else:
                rmtree(t)            # rmtree 不跟目录树内的符号链接走
    except OSError as e:
        remaining = [x for x in purge_targets(name, root)
                     if x.exists() or x.is_symlink()]
        logger.error("purge of %r aborted by %r; %d entries remain: %s",
                     name, e, len(remaining), remaining)
        raise PurgeLeftoverError(
            f"purge of {name!r} aborted ({e!r}); {len(remaining)} entries "
            f"remain: {remaining}") from e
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


def _registered_filenames(sources_dir: Path) -> set[str]:
    """静态解析登记表源类类体的 ``filename`` 字面量赋值(与
    scripts/check_source_counts.py 的 derive_counts 同路:跳过
    ``_`` 前缀模块、只认类体直接赋值、非字面量按未知丢弃)。
    不 import ``_registry``——发现逻辑会碰数据目录,清盘工具不该触发它。"""
    names: set[str] = set()
    for mod_path in sorted(sources_dir.glob("*.py")):
        if mod_path.stem.startswith("_"):
            continue
        tree = ast.parse(mod_path.read_text(encoding="utf-8"))
        for node in tree.body:
            if not isinstance(node, ast.ClassDef):
                continue
            for stmt in node.body:
                targets: list[ast.expr] = []
                if isinstance(stmt, ast.Assign):
                    targets = stmt.targets
                elif isinstance(stmt, ast.AnnAssign) and stmt.value is not None:
                    targets = [stmt.target]
                for tgt in targets:
                    if not isinstance(tgt, ast.Name) or tgt.id != "filename":
                        continue
                    try:
                        value = ast.literal_eval(stmt.value)
                    except ValueError:
                        continue
                    if isinstance(value, str):
                        names.add(value)
    return names


def live_source_filenames(sources_dir: Path) -> set[str]:
    """活源文件名集合(清盘 CLI 的活源保护入口)。公开名包一层是给
    测试替换用的:monkeypatch 私名会涨 #557 patch 计数基线(只能降)。"""
    return _registered_filenames(sources_dir)


# ── 进程内入口与残留清单(#1799 T5;目标集合规则全在上面的现有函数,
#    清单和清盘必须与命令行用同一套,后缀表不另抄一份)──


class LiveSetEmpty(ValueError):
    """保护集合解析出空集:清点出了问题,「不在集合里」不再证明
    「已撤源」,宁拒勿删(与命令行 main() 同一拒因)。"""


class LiveSource(ValueError):
    """清盘对象还在注册表或仓内源表里,拒绝清盘活源。"""


class NotResidue(ValueError):
    """对象旁没有任何库族文件:不是撤源残留(裸文件留给命令行,R3)。"""


# 逆推的切分规则(#1799 B 节):后缀表长的排前面(优先匹配更长的族
# base,否则 .lmdb 会把 .v6.lmdb / .strkeys.lmdb 截成 x.v6 / x.strkeys);
# 同一后缀取最右出现 = 名字段最长(foo.lmdb.lmdb.3 → foo.lmdb)。尾巴
# 只许空(sidecar/new 形态都以点开头,归并进前缀形态)。
_FAMILY_BASE_SUFFIXES_LONGEST = tuple(
    sorted(_FAMILY_BASE_SUFFIXES, key=len, reverse=True))


def _reverse_residue_entry(entry: str) -> str | None:
    """单个数据目录条目 → 源文件名;不是任何族件形态返回 None。"""
    for sfx in _FAMILY_BASE_SUFFIXES_LONGEST:
        idx = entry.rfind(sfx)
        while idx > 0:
            tail = entry[idx + len(sfx):]
            if tail == "" or tail.startswith("."):
                return entry[:idx]
            idx = entry.rfind(sfx, 0, idx)
    return None


def registered_filenames() -> frozenset[str]:
    """注册表里每个源的 filename(#1799):数据目录声明源与 .py 源不
    在 _sources/ 目录里,静态解析判不了,清盘保护集合必须并入注册表。
    import 写在函数体内:命令行 main() 照旧不碰注册表(发现逻辑会碰
    数据目录)。"""
    from . import _registry
    return frozenset(
        fn for s in _registry.default.sources()
        for fn in (getattr(s, "filename", "") or (),) if fn)


# 源声明文件的体积上限(review-1799-u1-r2 P2:挡 FIFO/巨文件把
# read_text 卡死在 _purge_residue_lock 或线程池里;仓内最大的源模块
# 远小于此,几百 KB 足够)。
_DATA_DECL_MAX_FILE_BYTES = 512 * 1024


def _strict_decl_filenames(mod_path: Path) -> set[str]:
    """严格解析单个数据目录声明 .py(review-1799-u1-r2 P1:复用
    _registered_filenames 会在拿不准的形状上静默丢弃,而开关关时这
    份解析是 .py 源的唯一保护,丢弃 = 活源被当残留删)。口径:
    - 不跳 ``_`` 前缀 stem(数据目录加载器只查标识符,_x.py 照常
      加载成源,解析必须同等口径);
    - 遍历所有 ast.ClassDef 含嵌套(加载器按 dir(mod) 收类);
    - 凡带 name、fields 赋值的类(源类形状),filename 不是 str
      字面量(或全 str 元组字面量)就抛 LiveSetEmpty——拼接、环境
      变量、继承来的 filename 加载器都认,解析认不出就宁拒勿删;
    - 没有源类形状的文件才静默放过。
    ast.parse 的 SyntaxError 由调用方接。"""
    names: set[str] = set()
    tree = ast.parse(mod_path.read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if not isinstance(node, ast.ClassDef):
            continue
        assigns: dict[str, ast.expr] = {}
        for stmt in node.body:
            targets: list[ast.expr] = []
            if isinstance(stmt, ast.Assign):
                targets = stmt.targets
            elif isinstance(stmt, ast.AnnAssign) and stmt.value is not None:
                targets = [stmt.target]
            for tgt in targets:
                if isinstance(tgt, ast.Name) and tgt.id not in assigns:
                    assigns[tgt.id] = stmt.value
        if "name" not in assigns or "fields" not in assigns:
            continue   # 不是源类形状(普通辅助类),放过
        refuse = (
            f"data-dir declaration {mod_path.name}::{node.name} has a "
            "filename the purge guard cannot read statically; refusing "
            "(the guard would miss this source's family)")
        if "filename" not in assigns:
            raise LiveSetEmpty(refuse + " — no filename assignment")
        try:
            value = ast.literal_eval(assigns["filename"])
        except (ValueError, SyntaxError) as e:
            raise LiveSetEmpty(f"{refuse} ({e!r})") from e
        if isinstance(value, str):
            names.add(value)
        elif (isinstance(value, tuple) and value
              and all(isinstance(v, str) for v in value)):
            names.update(value)
        else:
            raise LiveSetEmpty(
                f"{refuse} — filename is {ast.dump(assigns['filename'])}")
    return names


def _data_decl_filenames() -> frozenset[str]:
    """数据目录声明目录 sources.d/*.py 的静态解析(review-1799-u1
    P1:IP_RADAR_DATA_PY_SOURCES=0 / 公开演示模式跳过、执行或实例化
    失败被跳过的 .py 源不在注册表里,但库族已在盘上,只有纯 AST 解析
    能护住它们;不执行代码)。解析失败当场抛 LiveSetEmpty——名单拿
    不齐就宁拒勿删,与声明错误闸同一立场。进解析前逐文件查形态与
    体积(review-1799-u1-r2 P2:FIFO 会把 read_text 永久阻塞、指向
    /dev/zero 的符号链会读到内存耗尽,而 apply=True 时这一读在
    _purge_residue_lock 内)。"""
    from ._declarations import data_decl_dir
    from ._paths import data_dir
    d = data_decl_dir(data_dir())
    if not d.is_dir():
        return frozenset()
    names: set[str] = set()
    try:
        for p in sorted(d.glob("*.py")):
            if not p.is_file() or p.is_symlink():
                raise LiveSetEmpty(
                    f"data-dir declaration entry {p.name} under {d} is "
                    "not a regular file; refusing to parse it and "
                    "refusing to purge without a complete guard set")
            if p.stat().st_size > _DATA_DECL_MAX_FILE_BYTES:
                raise LiveSetEmpty(
                    f"data-dir declaration {p.name} under {d} is larger "
                    f"than {_DATA_DECL_MAX_FILE_BYTES} bytes; refusing to "
                    "parse it and refusing to purge without a complete "
                    "guard set")
            names |= _strict_decl_filenames(p)
    except LiveSetEmpty:
        raise
    except (OSError, ValueError, SyntaxError) as e:   # 坏语法/坏编码
        raise LiveSetEmpty(
            f"data-dir declarations under {d} cannot be statically "
            f"parsed ({e!r}); the purge guard would miss sources — "
            "refusing") from e
    return frozenset(names)


def guard_filenames() -> frozenset[str]:
    """清盘的保护集合 = 注册表文件名 ∪ 仓内源静态解析 ∪ 数据目录
    sources.d/*.py 静态解析(#1799 A 节;review-1799-u1 P1 加第三路)。
    并上静态解析是为挡「实例化失败被跳过、代码还在」的源;空集原样
    返回,由调用方拒(LiveSetEmpty)。"""
    static = live_source_filenames(
        Path(__file__).resolve().parent / "_sources")
    return frozenset(static) | registered_filenames() | _data_decl_filenames()


def residue_names(root: Path) -> set[str]:
    """数据目录顶层条目逆推成源文件名(#1799 B 节):条目形如
    <源文件名><族 base 后缀>、再挂可选 sidecar/.new.<pid>,或以
    <源文件名><族 base 后缀>. 开头(纪元/staging 目录)。名字段取最长
    匹配(foo.lmdb.lmdb.3 → foo.lmdb)。裸文件/无族目录(alerts.db、
    ops/、hash-retention/ 等)不产出名字。"""
    names: set[str] = set()
    if not root.is_dir():
        return names
    for child in root.iterdir():
        name = _reverse_residue_entry(child.name)
        if name:
            names.add(name)
    return names


def _entry_dicts(targets: list[Path], root: Path) -> tuple[list[dict], int]:
    """给定目标清单(调用方先用 purge_targets 现列)的条目清单与合计
    字节(path 相对数据目录;total 只累加文件,口径同
    _entry_kind_and_bytes 的注释)。"""
    entries = []
    total = 0
    for t in sorted(targets, key=lambda p: p.name):
        kind, size = _entry_kind_and_bytes(t)
        entries.append({"path": str(t.relative_to(root)),
                        "kind": kind, "bytes": size})
        total += size
    return entries, total


def _entry_belongs_to(entry: str, live) -> bool:
    """一个数据目录条目能否**整段**归到保护集合里某个活源名(名字
    + 族后缀 + 可选尾巴):能归到活源的条目不算残留(review-1799-u1
    P2「活源名优先」;原语「宁少算,勿多算」——活源 foo.v6 的族件被
    逆推成 foo 时,不该当 foo 的残留)。"""
    for name in live:
        for sfx in _FAMILY_BASE_SUFFIXES:
            base = name + sfx
            if entry.startswith(base):
                tail = entry[len(base):]
                if tail == "" or tail.startswith("."):
                    return True
    return False


def residue_items(root: Path, live) -> list[dict]:
    """残留清单(#1799 B 节):逆推出的名字减去保护集合,逐个用现有
    purge_targets 列目标;目标里只要有任何一条能整段归到保护集合里
    的活源(review-1799-u1 P2)或目标为空(纯裸文件不是残留,R3),
    整个名字丢掉。返回按源文件名排序的 [{name, entries, total_bytes}]。"""
    items = []
    for name in sorted(residue_names(root) - set(live)):
        targets = purge_targets(name, root)
        if not targets or any(_entry_belongs_to(t.name, live)
                              for t in targets):
            continue
        entries, total = _entry_dicts(targets, root)
        items.append({"name": name, "entries": entries,
                      "total_bytes": total})
    return items


# 两次清盘不交错的模块级锁(写法照 backend/routers/sources.py 的 _RESCAN_LOCK / T4a 的
# 重扫锁):apply=True 的删除与复查不是原子的,并发清盘同一名字会互踩。
_purge_residue_lock = threading.Lock()


def data_decl_errors_for(root: Path) -> list[dict]:
    """本数据目录的声明错误子集(review-1799-u1-r2 P2 抽出两处共用:
    GET 清单与 POST 清盘必须同一判法,否则坏声明下清单照列、点清盘
    永远 500)。别的目录的错误不殃及;file == "?" 的错误一律算本目录
    (旧 `str(root) in file` 子串判法对 "?" 恒假,是碰巧成立)。"""
    from ._declarations import data_decl_dir, declaration_errors
    prefix = str(data_decl_dir(root))
    errs = []
    for e in declaration_errors():
        f = str(e.get("file", ""))
        if f == "?" or f.startswith(prefix):
            errs.append(e)
    return errs


def purge_residue(name: str, root: Path, apply: bool = False) -> dict:
    """进程内清盘入口(#1799 A 节;review-1799-u1 回修后):四道闸
    依次是名字形状(validate_source_name)→ 保护集合空集或数据目录
    声明有错(LiveSetEmpty)→ 名字在保护集合里(LiveSource)→ 旁无
    库族文件(NotResidue)→ 目标能归到活源(review P2,LiveSource);
    都过了才调现有的 purge_removed_source。数据目录不存在抛 ValueError
    (「不存在」不是「无残留」,review P2)。保护集合在这里现算,不
    接受调用方传入;apply=True 整段持模块级锁、闸与清单全在锁内现算
    (review P2:防过闸到删除之间名单变、两次清盘交错);缺省 dry-run
    只列不删。返回 {name, applied, entries, total_bytes},形状与
    residue_items 的单项一致。"""
    validate_source_name(name)
    if not root.is_dir():
        raise ValueError(
            f"data root {root} does not exist or is not a directory — "
            "a missing root is not 'no residue'")
    if apply:
        with _purge_residue_lock:
            return _purge_residue_gated(name, root, apply=True)
    return _purge_residue_gated(name, root, apply=False)


def _purge_residue_gated(name: str, root: Path, apply: bool) -> dict:
    """四道闸 + 清单 + (调用方决定的)删除;purge_residue 的锁内体。"""
    guard = guard_filenames()
    if not guard:
        raise LiveSetEmpty(
            "live source set is empty — the guard parse produced no "
            "filenames; refusing to purge anything")
    # 数据目录声明错误(坏 YAML、加载/实例化失败的 .py)非空时宁拒勿删
    # (review-1799-u1 P1):这些源不在注册表,「不在集合里」不再证明
    # 「已撤源」。只看本数据目录的错误,别的目录的错误不殃及;判法与
    # GET 清单共用(见 data_decl_errors_for)。
    errs = data_decl_errors_for(root)
    if errs:
        raise LiveSetEmpty(
            f"data-dir declarations under {root} have "
            f"{len(errs)} error(s); sources may be missing from the "
            "guard set — refusing to purge anything")
    if name in guard:
        raise LiveSource(
            f"{name!r} is a live registered source filename — purge "
            "only removed sources")
    if not _has_family_entries(name, root):
        raw = root / name
        if raw.exists() or raw.is_symlink():
            raise NotResidue(
                f"{name!r} has no source-family entries beside it — not a "
                "removed-source residue (bare files are the CLI's business)")
        # 盘上同名条目一个都不在:与 purge_removed_source 的幂等语义一致
        # (目标全空 = 静默空清单),不算「没有这样的残留」。
        return {"name": name, "applied": False, "entries": [],
                "total_bytes": 0}
    # 第五道(review P2「活源名优先」):目标里有任何一条能整段归到活源
    # 就拒——逆推会把 foo.v6 的族件还原成 foo,宁拒勿删活源的一半。
    targets = purge_targets(name, root)
    if any(_entry_belongs_to(t.name, guard) for t in targets):
        raise LiveSource(
            f"{name!r}'s family entries belong to a live source in the "
            "guard set — refusing to purge")
    # 条目清单从删前现列的 purge_targets 算(apply=True 时文件已不在,
    # 事后重列只会得到 0 字节;冒烟实测钉住)。实际删除集合仍由
    # purge_removed_source 在执行时自己重列,这里的清单只进回应。
    entries, total = _entry_dicts(targets, root)
    purge_removed_source(name, root, apply=apply)
    return {"name": name, "applied": bool(apply) and bool(entries),
            "entries": entries, "total_bytes": total}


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
    live = live_source_filenames(Path(__file__).resolve().parent / "_sources")
    if not live:
        # 活源保护是销毁性工具唯一的闸(三审 P2-1):登记表解析出空集
        # 说明 _sources/ 目录形态变了(改名、filename 改 f-string 等),
        # 「不在集合里」此时不再证明「已撤源」,宁拒勿删。
        print("refusing: live source set is empty — the registry parse "
              "produced no filenames; refusing to purge anything",
              file=sys.stderr)
        return 2
    if args.name in live:
        print(f"refusing: {args.name!r} is a live registered source filename "
              "— purge only removed sources", file=sys.stderr)
        return 2
    try:
        if args.apply:
            targets = purge_removed_source(args.name, root, apply=True)
            print(f"purged {len(targets)} entries for {args.name!r}")
        else:
            targets = purge_removed_source(args.name, root, apply=False)
            if not targets:
                print(f"no residue found for {args.name!r} under {root} "
                      "(pass the source's original filename, e.g. tweetfeed.csv)")
                return 0
            print(f"DRY-RUN {len(targets)} entries for {args.name!r} "
                  f"under {root} (rerun with --apply to delete):")
            for t in targets:
                kind, size = _entry_kind_and_bytes(t)
                print(f"  {t} ({kind}, {size} bytes)")
            # 三审 P2-2 选①:旁无任何族件的裸文件不加目录型那道「旁有
            # 族件才算残留」闸(无 LMDB 的源撤源后只剩 raw),但唯一目标
            # 就是这样一个文件时,提人确认它确属撤源残留而非同名状态件。
            if (len(targets) == 1 and targets[0] == root / args.name
                    and (root / args.name).is_file()
                    and not _has_family_entries(args.name, root)):
                print("note: no source-family entries beside this file — "
                      "confirm it is a removed source's raw file")
        return 0
    except PurgeLeftoverError as e:
        print(f"FAILED: {e}", file=sys.stderr)
        return 1
    except ValueError as e:
        print(f"refusing: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
