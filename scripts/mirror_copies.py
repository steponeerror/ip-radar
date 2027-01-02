#!/usr/bin/env python3
"""镜像与转载副本清单(只报,#2221 T36,父票 #2195):给所有者裁「删哪些镜像副本」出字节账。

两张表:
  表 1 卷内转载副本 —— 数据目录里「声明了 republishes 的源」(源类 class attr,
      _registry 导入期校验并灌 _logodds.LINEAGE_ANCHORS)与聚合器标记为转载的源
      (_logodds.DERIVED_SOURCES),按源归行:原始文件、现役纪元、旧纪元、边车、
      扁平、键库各占多少已分配字节;
  表 2 卷外整卷镜像 —— 本机数据卷之外:<repo>/.eval-prod-data(mirror_sync.sh
      缺省 target)、dev/ 下名字含 mirror 的目录与 .eval-prod-data、
      dev/*mirror*.manifest.* 清单文件、月轮 mirror-manifest.json(只读它的
      files/bytes,不算第二遍)。月轮 manifest 优先找 <data-dir>/eval/monthly/
      下的同名文件(生产容器补跑 --data-dir /app/data 时仓路径不存在),
      找不到再退回 <repo>/backend/data/eval/monthly/。

口径(一审 P2-1,P2-1/#2318):目录行 = st_blocks × 512(已分配字节);清单
文件行与月轮 manifest 行是表观大小 / 清单记录值(st_size 口径),不计入
「合计(卷外)」,单独一行「清单记录值」报出——三种口径不混加(宁少算)。

只读纪律:不删任何东西(无 unlink / rmtree / rename);import ipdb 前硬设
IP_RADAR_POOL_CHILD=1 —— 预置 setdefault 会被预置空串静默失效,该开关挡
cleanup_stale / drop_staging(scripts/backup_rehearsal.py 先例);不给
--sources-json 就不 import 注册表。脚本不打开任何 LMDB 环境,只 stat。

口径:字节 = st_blocks * 512(已分配字节,与 scripts/dev_scratch.py 的
measure() 与 backend/ipdb/_disk_ledger.py 同口径;与 du --apparent-size
对不上是口径不同,与 du 缺省含多路径共享块也不同),按 (st_dev, st_ino)
去重(硬链接只算一次;去重范围 = 同一次汇总调用:表内逐源共享一个集合,
表 2 逐目录共享一个集合——跨汇总的硬链接计入先遇到的那一侧,不重复累加,
宁少算;一审 P2-2/#2318)。与 dev_scratch.py 的分工:那边量 dev/ 目录树做回收
预算,这边按源名归行;与 _disk_ledger 的分工:那边按类别汇总全目录总量,
这边回答「转载副本具体是谁、占多少」。

限制(写进清单脚注):STIX 构建的源运行时才灌 republishes
(backend/ipdb/_stix_model/_stix_build.py),import 期读不到,清单以 import 期为准。
_entry_bytes 不计目录自身占的块(只计文件);子项不跟符号链接,但根路径若
本身是指向目录的符号链接,scandir 会跟进(与头注「不跟符号链接」的差异
只在这一个入口,一审 P3-6/#2318)。

用法:
  backend/.venv/bin/python scripts/mirror_copies.py \
      [--data-dir <目录>] [--dev-root <目录>] [--sources-json <文件>] \
      [--json | --out <markdown 路径>]
数据目录不存在退 2。
"""

from __future__ import annotations

import argparse
import datetime
import json
import os
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent


def _main_repo() -> Path:  # 惰性调用(main 里),不在 import 期起子进程(一审 P3-7/#2318)
    """主检出的仓根:工作树里跑时经 git common dir 找回主检出(镜像目录与月轮 manifest 都住在主检出的 untracked 区)。"""
    import subprocess
    try:
        common = subprocess.run(
            ["git", "rev-parse", "--path-format=absolute", "--git-common-dir"],
            cwd=REPO, capture_output=True, text=True, timeout=10).stdout.strip()
        if common:
            main = Path(common).parent
            if main != REPO and (main / "scripts").is_dir():
                return main
    except (OSError, subprocess.SubprocessError):
        pass
    return REPO


KINDS = ("raw", "epoch_current", "epoch_old", "sidecar", "flat", "strkeys", "residue", "other")
SIDECAR_SUFFIXES = (".ptr", ".count", ".cov", ".disjoint", ".plens", ".rev")


def collect_sources(data_dir: Path) -> list[dict]:
    """注册表事实(只读属性):[{name, filename, republishes, derived, disabled}]。

    先设 IP_RADAR_POOL_CHILD=1(硬设,挡清扫器)与 IP_RADAR_DATA_DIR,再
    sys.path.insert 后 import ipdb._registry;不建表、不下载。
    遍历 registry.sources()(不是 enabled_sources())——禁用源也要照列并标
    disabled(任务书 §6 第 5 条;enabled_sources() 会把禁用源滤掉,列里恒
    False,一审 P2-4/#2318)。data_files 字段已删:无消费方,任务书 §3.2
    契约的多余项(一审 P2-8/#2318)。
    """
    os.environ["IP_RADAR_POOL_CHILD"] = "1"
    os.environ["IP_RADAR_DATA_DIR"] = str(data_dir)
    sys.path.insert(0, str(REPO / "backend"))
    import ipdb._registry as registry
    from ipdb import _logodds

    derived = _logodds.DERIVED_SOURCES
    out = []
    for source in registry.sources():
        out.append({
            "name": source.name,
            "filename": source.filename,
            "republishes": list(getattr(source, "republishes", ()) or ()),
            "derived": source.name in derived,
            "disabled": not registry.is_enabled(source.name),
        })
    return out


def owner_of(entry_name: str, filenames: list[str]) -> str | None:
    """顶层条目归哪个源:条目名 == 文件名,或以 `<文件名>.` 开头;多个命中取最长文件名。"""
    hits = [f for f in filenames if entry_name == f or entry_name.startswith(f + ".")]
    if not hits:
        return None
    return max(hits, key=len)


def classify(entry_name: str, filename: str, ptr_epoch: str | None) -> str:
    """KINDS 之一。旧纪元 = .lmdb.<n> / .v6.lmdb.<n> 且 n != ptr;ptr 缺 → 全 epoch_old。"""
    if entry_name == filename:
        return "raw"
    rest = entry_name[len(filename):] if entry_name.startswith(filename + ".") else None
    if rest is not None:
        # 残留判定先行:扁平暂存 <base>.flat.<n>.new.<pid> 与 v6 暂存
        # <base>.v6.lmdb.<纪元>.new.<pid> 也以 .new.<纯数字> 结尾,先归
        # residue 才不会被下面 flat / epoch 分支吃掉(spec §3.2;一审
        # P3-3/#2318,二审 P3-新1 补 .v6.lmdb. 前缀)
        if rest.startswith((".lmdb.", ".v6.lmdb.")) and ".new." in rest:
            tail = rest.rsplit(".new.", 1)[1]
            if tail.isdigit():
                return "residue"
        if rest.startswith(".lmdb.flat."):
            return "flat"
        if rest.startswith(".strkeys.lmdb."):
            return "strkeys"
        for prefix in (".lmdb.", ".v6.lmdb."):
            if rest.startswith(prefix):
                tail = rest[len(prefix):]
                if tail.isdigit():
                    return "epoch_current" if (ptr_epoch is not None and tail == ptr_epoch) else "epoch_old"
        if rest in SIDECAR_SUFFIXES:
            return "sidecar"
        for suffix in SIDECAR_SUFFIXES:
            if rest.endswith(suffix):
                return "sidecar"
    # 残留:.cmp / .tmp / buckets-tmp(.new.<纯数字> 已在前面判定)
    for marker in (".cmp", ".tmp", "buckets-tmp"):
        if entry_name.endswith(marker):
            return "residue"
    return "other"


def _entry_bytes(path: Path, seen: set[tuple[int, int]] | None = None) -> tuple[int, int]:
    """(已分配字节, 文件项数):递归 scandir,st_blocks*512,(st_dev, st_ino) 去重;不跟符号链接。

    seen 跨多次调用共享(同一次汇总传同一个集合,硬链接只计一次;调用方不传
    则本次调用内去重)。目录自身占的块不计,只计文件项(一审 P3-6/#2318)。
    """
    total = 0
    files = 0
    seen = set() if seen is None else seen
    stack = [path]
    while stack:
        p = stack.pop()
        try:
            it = os.scandir(p)
        except NotADirectoryError:
            pass
        except OSError:
            continue
        else:
            with it:
                for entry in it:
                    try:
                        st = entry.stat(follow_symlinks=False)
                    except OSError:
                        continue
                    if entry.is_dir(follow_symlinks=False):
                        stack.append(Path(entry.path))
                        continue  # 目录本身不计文件项数,只递归
                    files += 1
                    key = (st.st_dev, st.st_ino)
                    if key not in seen:
                        seen.add(key)
                        total += st.st_blocks * 512
            continue
        # scandir 抛 NotADirectoryError → 普通文件 / 符号链接,stat 一次
        try:
            st = os.stat(p, follow_symlinks=False)
            if not os.path.isdir(p) or os.path.islink(p):
                files += 1
                key = (st.st_dev, st.st_ino)
                if key not in seen:
                    seen.add(key)
                    total += st.st_blocks * 512
        except OSError:
            continue
    return total, files


def read_ptr(data_dir: Path, filename: str) -> str | None:
    """<filename>.lmdb.ptr 内容 strip;缺 → None。"""
    p = data_dir / f"{filename}.lmdb.ptr"
    try:
        return p.read_text().strip() or None
    except OSError:
        return None


def volume_rows(sources: list[dict], entries: list[str], data_dir: Path) -> list[dict]:
    """只给 republishes 非空或 derived 的源出一行;按 total_bytes 降序。"""
    by_owner: dict[str, list[str]] = {}
    filenames = [s["filename"] for s in sources]
    for entry in entries:
        owner = owner_of(entry, filenames)
        if owner is not None:
            by_owner.setdefault(owner, []).append(entry)
    seen: set[tuple[int, int]] = set()  # 整表共享,跨条目硬链接不重复累加(一审 P2-2/#2318)
    rows = []
    for s in sources:
        if not s["republishes"] and not s.get("derived"):
            continue
        filename = s["filename"]
        ptr = read_ptr(data_dir, filename)
        kinds = {k: 0 for k in KINDS}
        for entry in by_owner.get(filename, []):
            kinds[classify(entry, filename, ptr)] += _entry_bytes(data_dir / entry, seen)[0]
        total = sum(kinds.values())
        if total == 0:
            continue
        rows.append({
            "name": s["name"],
            "filename": filename,
            "republishes": s["republishes"],
            "derived": bool(s.get("derived")),
            "disabled": bool(s.get("disabled")),
            "ptr_epoch": ptr,
            "raw_mtime": (datetime.datetime.fromtimestamp(
                (data_dir / filename).stat(follow_symlinks=False).st_mtime,
                datetime.timezone.utc).isoformat(timespec="seconds")
                if (data_dir / filename).exists() else None),
            "kinds": kinds,
            "total_bytes": total,
        })
    rows.sort(key=lambda r: -r["total_bytes"])
    return rows


def _dir_mtime(path: Path) -> float:
    """目录取顶层最新 mtime(不递归,量「这份镜像多老」用)。"""
    newest = 0.0
    try:
        candidates = [path] + [Path(e.path) for e in os.scandir(path)]
    except OSError:
        return newest
    for p in candidates:
        try:
            newest = max(newest, p.stat(follow_symlinks=False).st_mtime)
        except OSError:
            continue
    return newest


def offvolume_mirrors(dev_root: Path, repo: Path, data_dir: Path | None = None) -> list[dict]:
    """卷外整卷镜像:目录与清单文件各一行,按 mtime 从旧到新排。

    data_dir 供月轮 manifest 优先找 <data-dir>/eval/monthly/(一审 P2-5/#2318)。
    整次汇总共享一个 inode 去重集合,跨目录硬链接只计一次(宁少算,一审 P2-2/#2318)。
    """
    seen: set[tuple[int, int]] = set()
    targets: list[Path] = []
    eval_prod = repo / ".eval-prod-data"
    if eval_prod.is_dir():
        targets.append(eval_prod)
    if dev_root.is_dir():
        for e in os.scandir(dev_root):
            p = Path(e.path)
            if p.is_dir():
                if "mirror" in p.name or p.name == ".eval-prod-data":
                    targets.append(p)
                else:  # dev/<票>/mirror 这类嵌套镜像目录,往下探一层
                    try:
                        for sub in os.scandir(p):
                            sp = Path(sub.path)
                            if sp.is_dir() and ("mirror" in sp.name or sp.name == ".eval-prod-data"):
                                targets.append(sp)
                    except OSError:
                        pass
            elif p.is_file() and "mirror" in p.name and ".manifest." in p.name:
                targets.append(p)
    monthly_candidates = []
    if data_dir is not None:
        monthly_candidates.append(data_dir / "eval" / "monthly" / "mirror-manifest.json")
    monthly_candidates.append(repo / "backend" / "data" / "eval" / "monthly" / "mirror-manifest.json")
    monthly = next((p for p in monthly_candidates if p.is_file()), monthly_candidates[-1])
    rows = []
    for t in targets:
        if t.is_file():
            try:
                st = t.stat()
            except OSError:
                continue
            rows.append({
                "path": str(t), "bytes": st.st_size, "entries": 1,
                "ptr_count": 0, "keep": False, "manifest": None,
                "note": "清单文件(表观大小 st_size,不计入合计)", "mtime": st.st_mtime,
                "apparent": True,
            })
            continue
        total, files = _entry_bytes(t, seen)
        ptr_count = 0
        try:
            ptr_count = sum(1 for e in os.scandir(t)
                            if e.name.endswith(".ptr") and e.is_file(follow_symlinks=False))
        except OSError:
            pass
        manifest_note = None
        if t == repo / ".eval-prod-data":  # 仓级路径才标缺省 target,dev/ 下同名目录不标(一审 P3-5)
            manifest_note = "生产卷 rsync 镜像(mirror_sync.sh 缺省 target,主面带 --delete-after)"
        elif "mirror" in t.name:
            manifest_note = "dev/ 下的整卷镜像目录"
        rows.append({
            "path": str(t), "bytes": total, "entries": files,
            "ptr_count": ptr_count, "keep": (t / "KEEP").exists() or (t.parent / "KEEP").exists(),
            "manifest": str(t) + ".manifest.txt" if (t.parent / (t.name + ".manifest.txt")).exists() else None,
            "note": manifest_note or "", "mtime": _dir_mtime(t),
            "apparent": False,  # 目录行 = 已分配字节,计入卷外合计(二审 P3-新2/#2318)
        })
    if monthly.is_file():
        try:
            info = json.loads(monthly.read_text())
            st = monthly.stat()
            rows.append({
                "path": str(monthly),
                "bytes": int(info.get("bytes", 0)),
                "entries": int(info.get("files", 0)),
                "ptr_count": 0, "keep": False,
                "manifest": str(monthly),
                "note": f"月轮清单记录值,非本机副本占用(files={info.get('files')}, epoch={info.get('epoch')})",
                "mtime": st.st_mtime,
                "apparent": True,
            })
        except (OSError, ValueError):
            pass
    rows.sort(key=lambda r: r["mtime"])
    return rows


def report(vol: list[dict], mirrors: list[dict], *, data_dir: Path) -> dict:
    # 卷外合计只加目录行(已分配字节);apparent 行是清单记录值,另列一行,
    # 三种口径不混加(一审 P2-1/#2318,宁少算)
    return {
        "generated_at": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
        "data_dir": str(data_dir),
        "volume_rows": vol,
        "volume_total_bytes": sum(r["total_bytes"] for r in vol),
        "offvolume_mirrors": mirrors,
        "offvolume_total_bytes": sum(m["bytes"] for m in mirrors if not m.get("apparent")),
        "offvolume_manifest_bytes": sum(m["bytes"] for m in mirrors if m.get("apparent")),
        "sources_scanned": len(vol),
        "entries_scanned": None,  # main 里填主实扫值(纯函数不扫目录)
    }


def render_markdown(rep: dict) -> str:
    lines: list[str] = []
    lines.append(f"# 镜像与转载副本清单(只报){os.linesep}")
    lines.append(f"生成于 {rep['generated_at']};数据目录 `{rep['data_dir']}`。{os.linesep}")
    lines.append(f"口径:已分配字节(st_blocks × 512),按 (st_dev, st_ino) 去重——与 `du --apparent-size` 对不上是口径不同。{os.linesep}")
    lines.append(f"{os.linesep}## 卷内转载副本{os.linesep}")
    lines.append(f"{os.linesep}| 源 | 文件 | republishes | derived | disabled | 现役 ptr | 原始文件 mtime | 原始文件 | 现役纪元 | 旧纪元 | 边车 | 扁平 | 键库 | 残留 | 合计 |{os.linesep}|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|{os.linesep}")
    for r in rep["volume_rows"]:
        k = r["kinds"]
        ptr_note = r["ptr_epoch"] if r["ptr_epoch"] is not None else "ptr 缺(全部记旧纪元)"
        lines.append(
            f"| {r['name']} | {r['filename']} | {','.join(r['republishes']) or '—'} "
            f"| {'是' if r['derived'] else '—'} | {'是' if r['disabled'] else '—'} | {ptr_note} "
            f"| {r['raw_mtime'] or '—'} "
            f"| {k['raw']} | {k['epoch_current']} | {k['epoch_old']} | {k['sidecar']} "
            f"| {k['flat']} | {k['strkeys']} | {k['residue']} | {r['total_bytes']} |{os.linesep}")
    other_bytes = sum(r["kinds"]["other"] for r in rep["volume_rows"])  # 从数据取值,不写死(二审 P2-新1/#2318)
    lines.append(f"{os.linesep}合计(卷内):{rep['volume_total_bytes']} 字节;`other` 类(无法归类)计入各行的合计,当前为 {other_bytes} 字节,不单列(一审 P3-4/#2318)。{os.linesep}")
    lines.append(f"{os.linesep}## 卷外整卷镜像{os.linesep}")
    lines.append(f"{os.linesep}按顶层 mtime 从旧到新排(「最老的镜像副本」这一维)。{os.linesep}")
    lines.append(f"{os.linesep}| 路径 | 已分配字节 | 文件项数 | ptr 数 | KEEP | 备注 |{os.linesep}|---|---|---|---|---|---|{os.linesep}")
    for m in rep["offvolume_mirrors"]:
        bytes_cell = m["bytes"] if not m.get("apparent") else f"{m['bytes']}(记录值)"  # 清单记录值行标注,防误读本机占用(二审 P3-新2/#2318)
        lines.append(
            f"| {m['path']} | {bytes_cell} | {m['entries']} | {m['ptr_count']} "
            f"| {'有' if m['keep'] else '—'} | {m['note']} |{os.linesep}")
    lines.append(f"{os.linesep}合计(卷外):{rep['offvolume_total_bytes']} 字节(只加目录行的已分配字节;备注带「清单」的行是表观大小 / 清单记录值,另计如下,不混入合计——宁少算,一审 P2-1/#2318){os.linesep}")
    lines.append(f"清单记录值(不计入合计):{rep['offvolume_manifest_bytes']} 字节{os.linesep}")
    return "".join(lines)


def main(argv=None, repo=None) -> int:
    # repo 参数给测试用:缺省惰性取主检出仓根(一审 P2-6/P3-7/#2318)
    repo = Path(repo) if repo is not None else _main_repo()
    parser = argparse.ArgumentParser(description="镜像与转载副本清单(只报)")
    parser.add_argument("--data-dir", default=os.environ.get("IP_RADAR_DATA_DIR") or str(REPO / "backend" / "data"))
    parser.add_argument("--dev-root", default=None, help="缺省 <主检出仓根>/dev(工作树里跑不再静默漏表 2,一审 P2-3/#2318)")
    parser.add_argument("--sources-json", default=None, help="collect_sources 形状的事实来源;给了就不 import 注册表")
    parser.add_argument("--json", action="store_true", help="stdout 出 JSON")
    parser.add_argument("--out", default=None, help="markdown 写到该路径")
    args = parser.parse_args(argv)

    data_dir = Path(args.data_dir)
    if not data_dir.is_dir():
        print(f"数据目录不存在:{data_dir}", file=sys.stderr)
        return 2
    if args.sources_json:
        sources = json.loads(Path(args.sources_json).read_text())
    else:
        sources = collect_sources(data_dir)

    entries = sorted(e.name for e in os.scandir(data_dir))
    vol = volume_rows(sources, entries, data_dir)
    dev_root = Path(args.dev_root) if args.dev_root else repo / "dev"
    mirrors = offvolume_mirrors(dev_root, repo, data_dir)
    rep = report(vol, mirrors, data_dir=data_dir)
    rep["entries_scanned"] = len(entries)
    if args.json:
        print(json.dumps(rep, ensure_ascii=False))
    if args.out:
        Path(args.out).write_text(render_markdown(rep))
    return 0


if __name__ == "__main__":
    sys.exit(main())
