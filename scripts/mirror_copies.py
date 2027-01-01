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
      files/bytes,不算第二遍)。

只读纪律:不删任何东西(无 unlink / rmtree / rename);import ipdb 前硬设
IP_RADAR_POOL_CHILD=1 —— 预置 setdefault 会被预置空串静默失效,该开关挡
cleanup_stale / drop_staging(scripts/backup_rehearsal.py 先例);不给
--sources-json 就不 import 注册表。脚本不打开任何 LMDB 环境,只 stat。

口径:字节 = st_blocks * 512(已分配字节,与 scripts/dev_scratch.py 的
measure() 与 backend/ipdb/_disk_ledger.py 同口径;与 du --apparent-size
对不上是口径不同,与 du 缺省含多路径共享块也不同),按 (st_dev, st_ino)
去重(硬链接只算一次)。与 dev_scratch.py 的分工:那边量 dev/ 目录树做回收
预算,这边按源名归行;与 _disk_ledger 的分工:那边按类别汇总全目录总量,
这边回答「转载副本具体是谁、占多少」。

限制(写进清单脚注):STIX 构建的源运行时才灌 republishes
(backend/ipdb/_stix_build.py),import 期读不到,清单以 import 期为准。
目录型源的「原始文件」字节按顶层条目整目录算,可能与 _data_files() 的子文件
清单口径有差(目录里若有非数据文件),差异不调。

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


def _main_repo() -> Path:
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


MAIN_REPO = _main_repo()
KINDS = ("raw", "epoch_current", "epoch_old", "sidecar", "flat", "strkeys", "residue", "other")
SIDECAR_SUFFIXES = (".ptr", ".count", ".cov", ".disjoint", ".plens", ".rev")


def collect_sources(data_dir: Path) -> list[dict]:
    """注册表事实(只读属性):[{name, filename, republishes, derived, disabled, data_files}]。

    先设 IP_RADAR_POOL_CHILD=1(硬设,挡清扫器)与 IP_RADAR_DATA_DIR,再
    sys.path.insert 后 import ipdb._registry;不建表、不下载。
    """
    os.environ["IP_RADAR_POOL_CHILD"] = "1"
    os.environ["IP_RADAR_DATA_DIR"] = str(data_dir)
    sys.path.insert(0, str(REPO / "backend"))
    import ipdb._registry as registry
    from ipdb import _logodds

    disabled = registry.disabled_names()
    derived = _logodds.DERIVED_SOURCES
    out = []
    for source in registry.enabled_sources():
        out.append({
            "name": source.name,
            "filename": source.filename,
            "republishes": list(getattr(source, "republishes", ()) or ()),
            "derived": source.name in derived,
            "disabled": source.name in disabled,
            "data_files": [str(p) for p in source._data_files()],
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
    # 残留:.new.<纯数字> 段结尾、.cmp / .tmp / buckets-tmp
    if rest is not None and rest.startswith(".lmdb.") and ".new." in rest:
        tail = rest.rsplit(".new.", 1)[1]
        if tail.isdigit():
            return "residue"
    for marker in (".cmp", ".tmp", "buckets-tmp"):
        if entry_name.endswith(marker):
            return "residue"
    return "other"


def _entry_bytes(path: Path) -> tuple[int, int]:
    """(已分配字节, 文件项数):递归 scandir,st_blocks*512,(st_dev, st_ino) 去重;不跟符号链接。"""
    total = 0
    files = 0
    seen: set[tuple[int, int]] = set()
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
    rows = []
    for s in sources:
        if not s["republishes"] and not s.get("derived"):
            continue
        filename = s["filename"]
        ptr = read_ptr(data_dir, filename)
        kinds = {k: 0 for k in KINDS}
        for entry in by_owner.get(filename, []):
            kinds[classify(entry, filename, ptr)] += _entry_bytes(data_dir / entry)[0]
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


def offvolume_mirrors(dev_root: Path, repo: Path) -> list[dict]:
    """卷外整卷镜像:目录与清单文件各一行,按 mtime 从旧到新排。"""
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
    monthly = repo / "backend" / "data" / "eval" / "monthly" / "mirror-manifest.json"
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
                "note": "清单文件", "mtime": st.st_mtime,
            })
            continue
        total, files = _entry_bytes(t)
        ptr_count = 0
        try:
            ptr_count = sum(1 for e in os.scandir(t)
                            if e.name.endswith(".ptr") and e.is_file(follow_symlinks=False))
        except OSError:
            pass
        manifest_note = None
        if t.name == ".eval-prod-data":
            manifest_note = "生产卷 rsync 镜像(mirror_sync.sh 缺省 target,主面带 --delete-after)"
        elif "mirror" in t.name:
            manifest_note = "dev/ 下的整卷镜像目录"
        rows.append({
            "path": str(t), "bytes": total, "entries": files,
            "ptr_count": ptr_count, "keep": (t / "KEEP").exists() or (t.parent / "KEEP").exists(),
            "manifest": str(t) + ".manifest.txt" if (t.parent / (t.name + ".manifest.txt")).exists() else None,
            "note": manifest_note or "", "mtime": _dir_mtime(t),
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
                "note": f"月轮清单只读(files={info.get('files')}, epoch={info.get('epoch')})",
                "mtime": st.st_mtime,
            })
        except (OSError, ValueError):
            pass
    rows.sort(key=lambda r: r["mtime"])
    return rows


def report(vol: list[dict], mirrors: list[dict], *, data_dir: Path) -> dict:
    return {
        "generated_at": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
        "data_dir": str(data_dir),
        "volume_rows": vol,
        "volume_total_bytes": sum(r["total_bytes"] for r in vol),
        "offvolume_mirrors": mirrors,
        "offvolume_total_bytes": sum(m["bytes"] for m in mirrors),
        "sources_scanned": len(vol),
        "entries_scanned": sum(len(r["kinds"]) and 0 for r in vol) or None,
    }


def render_markdown(rep: dict) -> str:
    lines: list[str] = []
    lines.append(f"# 镜像与转载副本清单(只报){os.linesep}")
    lines.append(f"生成于 {rep['generated_at']};数据目录 `{rep['data_dir']}`。{os.linesep}")
    lines.append(f"口径:已分配字节(st_blocks × 512),按 (st_dev, st_ino) 去重——与 `du --apparent-size` 对不上是口径不同。{os.linesep}")
    lines.append(f"{os.linesep}## 卷内转载副本{os.linesep}")
    lines.append(f"{os.linesep}| 源 | 文件 | republishes | derived | disabled | 现役 ptr | 原始文件 mtime | 现役纪元 | 旧纪元 | 边车 | 扁平 | 键库 | 残留 | 合计 |{os.linesep}|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|{os.linesep}")
    for r in rep["volume_rows"]:
        k = r["kinds"]
        ptr_note = r["ptr_epoch"] if r["ptr_epoch"] is not None else "ptr 缺(全部记旧纪元)"
        lines.append(
            f"| {r['name']} | {r['filename']} | {','.join(r['republishes']) or '—'} "
            f"| {'是' if r['derived'] else '—'} | {'是' if r['disabled'] else '—'} | {ptr_note} "
            f"| {r['raw_mtime'] or '—'} "
            f"| {k['raw']} | {k['epoch_current']} | {k['epoch_old']} | {k['sidecar']} "
            f"| {k['flat']} | {k['strkeys']} | {k['residue']} | {r['total_bytes']} |{os.linesep}")
    lines.append(f"{os.linesep}合计(卷内):{rep['volume_total_bytes']} 字节{os.linesep}")
    lines.append(f"{os.linesep}## 卷外整卷镜像{os.linesep}")
    lines.append(f"{os.linesep}按顶层 mtime 从旧到新排(「最老的镜像副本」这一维)。{os.linesep}")
    lines.append(f"{os.linesep}| 路径 | 已分配字节 | 文件项数 | ptr 数 | KEEP | 备注 |{os.linesep}|---|---|---|---|---|---|{os.linesep}")
    for m in rep["offvolume_mirrors"]:
        lines.append(
            f"| {m['path']} | {m['bytes']} | {m['entries']} | {m['ptr_count']} "
            f"| {'有' if m['keep'] else '—'} | {m['note']} |{os.linesep}")
    lines.append(f"{os.linesep}合计(卷外):{rep['offvolume_total_bytes']} 字节{os.linesep}")
    return "".join(lines)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="镜像与转载副本清单(只报)")
    parser.add_argument("--data-dir", default=os.environ.get("IP_RADAR_DATA_DIR") or str(REPO / "backend" / "data"))
    parser.add_argument("--dev-root", default=str(REPO / "dev"))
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
    mirrors = offvolume_mirrors(Path(args.dev_root), MAIN_REPO)
    rep = report(vol, mirrors, data_dir=data_dir)
    rep["entries_scanned"] = len(entries)
    if args.json:
        print(json.dumps(rep, ensure_ascii=False))
    if args.out:
        Path(args.out).write_text(render_markdown(rep))
    return 0


if __name__ == "__main__":
    sys.exit(main())
