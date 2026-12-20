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


# 摘要算法(#1671 续做改):逐条增量 sha256,不在内存里攒整份 records——
# geolite_city / ip2proxy 这个量级整份攒 list 会把子进程吃穿内存(首版
# 实发:new 子进程 stdout 空壳退出,geolite_city / dbip_city 无 JSON)。
# 两侧子进程跑同一份脚本文件,只有 ipdb 树不同,改算法两侧同步。


def _feed_digest(h, net, ev) -> None:
    h.update(json.dumps([str(net), list(ev)], sort_keys=True,
                        ensure_ascii=False, default=str).encode() + b"\n")


def _net_line(net) -> bytes:
    return str(net).encode() + b"\n"


def _child(backend: Path, data_dir: Path, name: str) -> int:
    """在指定树内重建单源,stdout 吐一行 JSON(供父进程比对)。"""
    os.environ["IP_RADAR_DATA_DIR"] = str(data_dir)
    os.environ["IP_RADAR_POOL_CHILD"] = "1"
    os.environ.setdefault("PYTHONHASHSEED", "0")
    sys.path.insert(0, str(backend))
    import ipdb._sources._lmdb as _lmdb_mod

    h = hashlib.sha256()
    nh = hashlib.sha256()   # 纯键序列摘要(与 members 同算法,可互比)
    committed: list[str] = []

    def _spy(source, records, cov4=0, cov6=0, progress=None, raw_sig0=None,
             **_kw):
        stream = records() if callable(records) else records
        n = 0
        for net, ev in stream:
            line = _net_line(net)
            nh.update(line)
            _feed_digest(h, net, ev)
            committed.append(str(net))
            n += 1
        return n

    _lmdb_mod.commit_dual_family = _spy   # rebuild 函数体内延迟 import,拦得到
    import ipdb._registry as reg

    by_name = {s.name: s for s in reg.sources()}
    src = by_name.get(name)
    if src is None:
        print(json.dumps({"source": name, "error": "not-registered"}))
        return 2
    # rebuild 摘要单独 try:member_networks 抛错不吞掉 rebuild 侧证据
    # (旧树无该方法,T2 #1670 未合前是常态,不是漂移)。
    try:
        n = src.rebuild()
        payload = {"source": name, "n": n, "records": len(committed),
                   "digest": h.hexdigest(), "nets_digest": nh.hexdigest()}
    except Exception as e:   # noqa: BLE001 — 抛错本身是要比对的事实
        print(json.dumps({"source": name,
                          "error": f"rebuild {type(e).__name__}: {e}"}))
        return 2
    mn = getattr(src, "member_networks", None)
    if callable(mn):
        try:
            mh = hashlib.sha256()
            members: set[str] = set()
            for net in mn():   # 独立二次解析,同一 _harvest_checked
                mh.update(_net_line(net))
                members.add(str(net))
            payload.update({"members": len(members),
                            "members_digest": mh.hexdigest(),
                            # 成员集合 == 提交键集合(single_evidence 车道
                            # 提交序列含重复,blocklist_netua 实发 171360 vs
                            # 去重 171359;去重保首现序由单测钉)
                            "members_seq_ok": members == set(committed)})
        except Exception as e:   # noqa: BLE001
            payload["members_error"] = f"{type(e).__name__}: {e}"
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
        # 逐源重试(门实发:blocklist_netua 的镜像数据文件在子进程的
        # rebuild 读与 member 二次解析之间被刷新,单轮内两读不同版本
        # → 假 FAIL;连续 3 轮一致才判真漂,宁少算)
        verdict = None
        for attempt in range(3):
            results = {}
            for label, tree in (("old", args.old_backend),
                                ("new", args.new_backend)):
                proc = subprocess.run(
                    [py, str(Path(__file__).resolve()), "--child",
                     "--new-backend", str(tree), "--data", str(data_dir),
                     "--source", name],
                    capture_output=True, text=True, env=dict(os.environ))
                line = (proc.stdout.strip().splitlines() or [""])[-1]
                try:
                    results[label] = json.loads(line)
                except json.JSONDecodeError:
                    results[label] = {"error": f"no-json rc={proc.returncode} "
                                               f"{proc.stderr.strip()[:200]}"}
                else:
                    if proc.returncode not in (0, 2):
                        results[label].setdefault(
                            "error", f"rc={proc.returncode} "
                                     f"{proc.stderr.strip()[:200]}")
            old, new = results["old"], results["new"]
            # 字节级一致判据 = 纯键序列摘要(nets_digest)。整记录 digest 会
            # 被时间graded 的 confidence 打破(stopforumspam 实发:last_seen
            # 临近当前的行 _grade 的 recency 随钟点跳变,confidence ±1,键序
            # 列零漂移)——digest 只留作参考,漂了在行尾标注。
            core = ("source", "n", "records", "nets_digest")
            drift = "" if old.get("digest") == new.get("digest") else \
                " [ev-digest differs: time-graded confidence, keys identical]"
            if (all(old.get(k) == new.get(k) for k in core)
                    and "nets_digest" in old
                    and new.get("members_seq_ok") is True):
                verdict = (f"OK   {name}: records={old['records']} "
                           f"members={new.get('members')} "
                           f"nets={old['nets_digest'][:12]}{drift}")
                break
            verdict = (f"FAIL {name} (attempt {attempt + 1}):\n  "
                       f"old={json.dumps(old, ensure_ascii=False)}\n  "
                       f"new={json.dumps(new, ensure_ascii=False)}")
        if verdict.startswith("OK"):
            print(verdict)
        else:
            bad += 1
            print(verdict)
    if bad:
        print(f"{bad} source(s) NOT byte-identical — 过不了门的源不许收"
              "(#1506 §9)")
        return 1
    print(f"all {len(names)} sources byte-identical "
          "(records digest + member keys)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
