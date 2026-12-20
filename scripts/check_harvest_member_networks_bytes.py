#!/usr/bin/env python3
"""字节级一致门:#1671(#1506 T3)Source.member_networks() 接线,harvest
家族零漂移。

``Source.rebuild`` 的 ``_harvest_checked()`` 提成方法并供
``member_networks()`` 使用(#1671,design-1506.md §5.2)——底座动了,凡
rebuild 仍落在 ``Source.rebuild`` 上的启用源(harvest 家族;票面 50,
实测 54,口径 = 注册表启用且 rebuild 未被子类覆写)都要过:
  1. 旧树 rebuild vs 新树 rebuild:提交期 spy 拦 commit_dual_family
     (不建 staging、不写 ptr/sidecar,零写)截 records 流,sha256 摘要
     + 返回 n 比对(与 #1670 check_member_networks_bytes.py 同款);
  2. 新树 member_networks() 键集合 == 新树 rebuild 提交键集合
     (single_evidence 车道提交序列含重复,集合口径比对)。
过不了门的源不许收(#1506 §9);任何源对不上即停,写进工作日志与 PR。

用法:
    python scripts/check_harvest_member_networks_bytes.py --data DIR \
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


def _digest(payload) -> str:
    return hashlib.sha256(
        json.dumps(payload, sort_keys=True, ensure_ascii=False,
                   default=str).encode()).hexdigest()


def _child(backend: Path, data_dir: Path, name: str) -> int:
    """在指定树内重建单源,stdout 吐一行 JSON(供父进程比对)。"""
    os.environ["IP_RADAR_DATA_DIR"] = str(data_dir)
    os.environ["IP_RADAR_POOL_CHILD"] = "1"
    os.environ.setdefault("PYTHONHASHSEED", "0")
    sys.path.insert(0, str(backend))
    import ipdb._sources._lmdb as _lmdb_mod

    captured: list = []

    def _spy(source, records, cov4=0, cov6=0, progress=None, raw_sig0=None,
             **_kw):
        stream = records() if callable(records) else records
        captured.extend((net, list(ev)) for net, ev in stream)
        return len(captured)

    _lmdb_mod.commit_dual_family = _spy   # rebuild 函数体内延迟 import,拦得到
    import ipdb._registry as reg

    by_name = {s.name: s for s in reg.sources()}
    src = by_name.get(name)
    if src is None:
        print(json.dumps({"source": name, "error": "not-registered"}))
        return 2
    try:
        n = src.rebuild()
        committed = [net for net, _ev in captured]
        members = list(src.member_networks())   # 独立二次解析,同一 _harvest_checked
        members_ok = sorted(set(members)) == sorted(set(committed))
        payload = {"source": name, "n": n, "records": len(captured),
                   "digest": _digest([[net, ev] for net, ev in captured]),
                   "members": len(members),
                   "members_digest": _digest(members),
                   "members_ok": members_ok}
    except Exception as e:   # noqa: BLE001 — 抛错本身是要比对的事实
        print(json.dumps({"source": name, "error": f"{type(e).__name__}: {e}"}))
        return 2
    print(json.dumps(payload))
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
    # harvest 家族清点(#1671 票面 50,实测 54):启用源中 rebuild 仍落在
    # Source.rebuild 上的——子类覆写 rebuild 的(自写 13 源)在 T4(#1672)。
    os.environ["IP_RADAR_DATA_DIR"] = str(data_dir)
    os.environ["IP_RADAR_POOL_CHILD"] = "1"
    sys.path.insert(0, str(args.new_backend))
    from ipdb._source_base import Source
    import ipdb._registry as reg

    names = [s.name for s in reg.sources()
             if reg.is_enabled(s.name)
             and type(s).rebuild is Source.rebuild]
    print(f"gate scope: {len(names)} harvest-rebuild sources: "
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
        if (old == new and "digest" in old
                and old.get("members_ok") is True):
            print(f"OK   {name}: records={old['records']} "
                  f"members={old['members']} digest={old['digest'][:12]}")
        else:
            bad += 1
            print(f"FAIL {name}:\n  old={json.dumps(old, ensure_ascii=False)}"
                  f"\n  new={json.dumps(new, ensure_ascii=False)}")
    if bad:
        print(f"{bad} source(s) NOT byte-identical — 过不了门的源不许收"
              "(#1506 §9)")
        return 1
    print(f"all {len(names)} sources byte-identical "
          "(records digest + member keys)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
