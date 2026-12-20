#!/usr/bin/env python3
"""字节级一致门:#1670(#1506 T2)member_networks() 抽面,28 源零漂移。

行路径(IpListSource.rebuild)与 CSV 行路径(CsvSource.rebuild)的读循环
抽成 member_networks() 生成器(#1670,design-1506.md §5.2/§6)——底座动了,
凡 rebuild 仍落在两个基类上的登记源都要过「旧代码重建 vs 新代码重建」
对拍。对拍物 = 提交期 spy(audit_same_start.py 同款思路:拦
commit_dual_family,不建 staging、不写 ptr/sidecar,零写)截获的 records
序列与返回值 n(cov 折叠进摘要——Auto 哨兵 repr 带地址,折叠成稳定名
「Auto」后写入 sha256,#1672 起),sha256 摘要比对;过不了门的源不许收
(#1506 §9)。

门范围(缺省 =「28 源」,review-1708 P2-1):登记且启用的源里
`type(s).rebuild` 仍是 `IpListSource.rebuild` / `CsvSource.rebuild`
两者的全部(20 行路径 + 8 CSV 行路径,名单见运行时 scope 行)。
`--scope t4` 显式指定 #1672 的 13 源清单(8 个自写 rebuild 源 +
honyport / infra_services 两个转调基类的源 + 3 个无提交面源
caida_asorg / insightflare_asn_blocklist / vps_providers——后三者
rebuild 不经 commit,spy 不触发,只比 n);`--sources a,b,c` 逐名字
指定。运行时也会打印「因覆写被排除」的启用源清单。

用法:
    python scripts/check_member_networks_bytes.py --data DIR \
        --old-backend /path/master/backend [--new-backend 本树backend] \
        [--scope t4 | --sources a,b,c]
父进程跑在新树(枚举登记源、派子进程),子进程 --child 在指定树内
重建单源并吐一行 JSON。退出码:0 = 全源一致;1 = 有源不一致/抛错;
2 = 配置错误(数据目录不存在/两树同路径/子进程 import 到的 ipdb 不在
指定树内——门自证,防两树错成同一棵时恒绿)。

(解释器用主检出的 backend/.venv/bin/python;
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
    4.6M 级记录流,逐条 hash,不攒全量 records 在内存)。"""
    os.environ["IP_RADAR_DATA_DIR"] = str(data_dir)
    os.environ["IP_RADAR_POOL_CHILD"] = "1"
    os.environ.setdefault("PYTHONHASHSEED", "0")
    sys.path.insert(0, str(backend))
    import ipdb._sources._lmdb as _lmdb_mod
    import ipdb as _ipdb
    ipdb_file = Path(_ipdb.__file__).resolve()  # review-1708 P2-3 自证

    digest = hashlib.sha256()
    count = 0
    raw_sig0_seen: list = []  # review-1708 P2-4:输入件指纹钉住读数

    def _spy(source, records, cov4=0, cov6=0, progress=None, raw_sig0=None,
             **_kw):
        nonlocal count
        recs = records() if callable(records) else records
        # #1672 起摘要流式递增(firehol 3.2M / ipinfo_lite 4.6M 条,
        # 攒全量 records 会爆内存)
        for net, ev in recs:
            digest.update(json.dumps(
                [str(net), ev], sort_keys=True, ensure_ascii=False,
                default=str).encode())
            count += 1
        if raw_sig0 is not None:
            raw_sig0_seen.append(raw_sig0)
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
                      "digest": digest.hexdigest(),
                      "ipdb_file": str(ipdb_file),
                      "raw_sig0": raw_sig0_seen[0] if raw_sig0_seen else None}))
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--data", required=True)
    ap.add_argument("--old-backend", type=Path, default=None)
    ap.add_argument("--new-backend", type=Path, default=_default_new_backend())
    ap.add_argument("--child", action="store_true")
    ap.add_argument("--source")
    ap.add_argument("--scope", choices=["t4"],
                    help="显式源清单:t4 = #1672 的 13 个自写 rebuild 源")
    ap.add_argument("--sources",
                    help="逗号分隔的显式源名清单(与 --scope 互斥)")
    args = ap.parse_args(argv)

    if args.scope and args.sources:
        ap.error("--scope 与 --sources 互斥")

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
    registered = {s.name: s for s in reg.sources()
                  if reg.is_enabled(s.name)}
    if args.scope == "t4":
        # #1672 回修 P1-2:13 源对拍由本脚本自己跑(8 自写 rebuild +
        # 2 转调基类 + 3 无提交面),不再依赖未入库的手工 --child 循环
        names = ["abuseipdb", "blocklist_de", "caida_asorg", "cn_isp",
                 "echelon", "firehol", "honyport",
                 "infra_services", "insightflare_asn_blocklist",
                 "ipinfo_lite", "spamhaus", "tor_exits", "vps_providers"]
        missing = [n for n in names if n not in registered]
        if missing:
            print(f"error: t4 scope 源未登记/未启用: {','.join(missing)}",
                  file=sys.stderr)
            return 2
        print(f"gate scope: t4 (13 hand-written-rebuild sources)")
    elif args.sources:
        names = [n.strip() for n in args.sources.split(",") if n.strip()]
        missing = [n for n in names if n not in registered]
        if missing:
            print(f"error: 显式源未登记/未启用: {','.join(missing)}",
                  file=sys.stderr)
            return 2
        print(f"gate scope: explicit --sources ({len(names)}): "
              f"{','.join(names)}")
    else:
        names = [n for n, s in registered.items()
                 if type(s).rebuild in base_rebuilds]
        print(f"gate scope: {len(names)} base-rebuild sources: "
              f"{','.join(names)}")
    excluded = [s.name for s in reg.sources()
                if reg.is_enabled(s.name)
                and type(s).rebuild not in base_rebuilds]
    # review-1721-r2 N1:显式范围(t4 / --sources)下这份名单是「范围外、
    # 本次不对拍」的源,不是正在对拍的源,别和被排除的口径混在一行里
    if args.scope or args.sources:
        print(f"out of scope (not compared in this run): {len(excluded)} "
              f"source(s)")
    else:
        print(f"excluded (own rebuild override → T3 #1671 harvest 源 / "
              f"T4 #1672 自写 rebuild 源;honyport / infra_services "
              f"super()-delegate to base): {','.join(excluded)}")

    bad = 0
    commit_faces = 0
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
        # review-1708 P2-3:子进程自证 import 解析落在指定树下,否则
        # 两树可能错成同一棵,门恒绿假象——直接退 2。
        for label_, tree in (("old", args.old_backend), ("new", args.new_backend)):
            f = results[label_].get("ipdb_file")
            if f and not Path(f).is_relative_to(tree.resolve()):
                print(f"error: {name} [{label_}] import 解析不在目标树: "
                      f"{f} 不在 {tree.resolve()} 下", file=sys.stderr)
                return 2
        # ipdb_file 是自证字段(P2-3),两树必然不同,不参与一致性比对
        core = lambda d: {k: v for k, v in d.items() if k != "ipdb_file"}
        if core(old) == core(new) and "digest" in old:
            commit_faces += 1 if old["records"] else 0
            print(f"OK   {name}: n={old['n']} records={old['records']} "
                  f"digest={old['digest'][:12]} "
                  f"raw_sig0={old.get('raw_sig0')}")
        else:
            bad += 1
            print(f"FAIL {name}:\n  old={json.dumps(old, ensure_ascii=False)}"
                  f"\n  new={json.dumps(new, ensure_ascii=False)}")
    if bad:
        print(f"{bad} source(s) NOT byte-identical — 过不了门的源不许收"
              "(#1506 §9)")
        return 1
    # review-1721-r2 N1:records=0 的源没有提交面,只比了 n;尾句按实况说
    if commit_faces == len(names):
        print(f"all {len(names)} sources byte-identical (n + records + digest "
              f"+ raw_sig0)")
    else:
        print(f"all {len(names)} sources identical: {commit_faces} with a "
              f"commit face (n + records + digest + raw_sig0), "
              f"{len(names) - commit_faces} records=0 (n only)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
