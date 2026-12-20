#!/usr/bin/env python3
"""字节级一致门:#1670(#1506 T2)member_networks() 抽面,28 源零漂移。

行路径(IpListSource.rebuild)与 CSV 行路径(CsvSource.rebuild)的读循环
抽成 member_networks() 生成器(#1670,design-1506.md §5.2/§6)——底座动了,
凡 rebuild 仍落在两个基类上的登记源都要过「旧代码重建 vs 新代码重建」
对拍。对拍物 = 提交期 spy(audit_same_start.py 同款思路:拦
commit_dual_family,不建 staging、不写 ptr/sidecar,零写)截获的 records
序列 + cov4/cov6,sha256 摘要比对;过不了门的源不许收(#1506 §9)。

用法:
    python scripts/check_member_networks_bytes.py --data DIR \
        --old-backend /path/master/backend [--new-backend 本树backend]
父进程跑在新树(枚举登记源、派子进程),子进程 --child 在指定树内
重建单源并吐一行 JSON。退出码:0 = 全源一致;1 = 有源不一致/抛错;
2 = 配置错误(数据目录不存在/两树同路径)。

(主仓 venv:/home/huxiao/dev/pi-ip-lookup-tool/backend/.venv/bin/python;
数据目录只读,env 同 audit_same_start:IP_RADAR_POOL_CHILD=1。)
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]


def _default_new_backend() -> Path:
    return REPO_ROOT / "backend"


def _child(backend: Path, data_dir: Path, name: str) -> int:
    """在指定树内重建单源,stdout 吐一行 JSON(供父进程比对)。

    #1672 起摘要比对流式递增(T4 抽面含 firehol 3.2M / ipinfo_lite
    1.5M 级记录流,逐条 hash,不攒全量 records 在内存)。"""
    os.environ["IP_RADAR_DATA_DIR"] = str(data_dir)
    os.environ["IP_RADAR_POOL_CHILD"] = "1"
    os.environ.setdefault("PYTHONHASHSEED", "0")
    sys.path.insert(0, str(backend))
    import ipdb._sources._lmdb as _lmdb_mod

    digest = hashlib.sha256()
    count = 0

    def _spy(source, records, cov4=0, cov6=0, progress=None, raw_sig0=None,
             **_kw):
        nonlocal count
        recs = records() if callable(records) else records
        for net, ev in recs:
            digest.update(json.dumps(
                [str(net), ev], sort_keys=True, ensure_ascii=False,
                default=str).encode())
            count += 1
        # cov 可能是 Auto 哨兵(非 int)——repr 带内存地址,摘要必须
        # 折叠成稳定名,否则逐轮不一致(infra_services 实测假红)
        def _cov(v):
            return v if isinstance(v, int) else "Auto"
        digest.update(f"|cov={_cov(cov4)}/{_cov(cov6)}".encode())
        return count

    _lmdb_mod.commit_dual_family = _spy   # rebuild 函数体内延迟 import,拦得到
    import ipdb._registry as reg

    by_name = {s.name: s for s in reg.sources()}
    src = by_name.get(name)
    if src is None:
        print(json.dumps({"source": name, "error": "not-registered"}))
        return 2
    try:
        n = src.rebuild()
    except Exception as e:   # noqa: BLE001 — 抛错本身是要比对的事实
        print(json.dumps({"source": name, "error": f"{type(e).__name__}: {e}"}))
        return 2
    print(json.dumps({"source": name, "n": n, "records": count,
                      "digest": digest.hexdigest()}))
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--data", required=True)
    ap.add_argument("--old-backend", type=Path, default=None)
    ap.add_argument("--new-backend", type=Path, default=_default_new_backend())
    ap.add_argument("--child", action="store_true")
    ap.add_argument("--source")
    args = ap.parse_args(argv)

    if args.child:
        return _child(args.new_backend, Path(args.data), args.source or "")

    if args.old_backend is None:
        ap.error("--old-backend is required (parent mode)")
    data_dir = Path(args.data)
    if not data_dir.is_dir():
        print(f"error: data dir not found: {data_dir}", file=sys.stderr)
        return 2
    if args.old_backend.resolve() == args.new_backend.resolve():
        print("error: --old-backend 与 --new-backend 是同一棵树,对拍无意义",
              file=sys.stderr)
        return 2
    py = sys.executable
    # 28 源清点(#1670 票面):在新树枚举「rebuild 仍落在两个基类上」的
    # 启用源——子类覆写 rebuild 的(自写 rebuild 13 源等)不在本票底座
    # 影响面,由 T4(#1672)逐个抽。
    os.environ["IP_RADAR_DATA_DIR"] = str(data_dir)
    os.environ["IP_RADAR_POOL_CHILD"] = "1"
    sys.path.insert(0, str(args.new_backend))
    from ipdb._sources._base import CsvSource, IpListSource
    import ipdb._registry as reg

    base_rebuilds = {IpListSource.rebuild, CsvSource.rebuild}
    names = [s.name for s in reg.sources()
             if reg.is_enabled(s.name)
             and type(s).rebuild in base_rebuilds]
    print(f"gate scope: {len(names)} base-rebuild sources: "
          f"{','.join(names)}")

    bad = 0
    for name in names:
        results = {}
        for label, tree in (("old", args.old_backend),
                            ("new", args.new_backend)):
            proc = subprocess.run(
                [py, str(Path(__file__).resolve()), "--child",
                 "--new-backend", str(tree), "--data", str(data_dir),
                 "--source", name],
                capture_output=True, text=True, env=dict(os.environ))
            line = (proc.stdout.strip().splitlines() or ["{}"])[-1]
            try:
                results[label] = json.loads(line)
            except json.JSONDecodeError:
                results[label] = {"error": f"no-json rc={proc.returncode} "
                                           f"{proc.stderr.strip()[:200]}"}
        old, new = results["old"], results["new"]
        if old == new and "digest" in old:
            print(f"OK   {name}: records={old['records']} "
                  f"digest={old['digest'][:12]}")
        else:
            bad += 1
            print(f"FAIL {name}:\n  old={json.dumps(old, ensure_ascii=False)}"
                  f"\n  new={json.dumps(new, ensure_ascii=False)}")
    if bad:
        print(f"{bad} source(s) NOT byte-identical — 过不了门的源不许收"
              "(#1506 §9)")
        return 1
    print(f"all {len(names)} sources byte-identical (records + cov digest)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
