"""keyed_control.json 生成器(#1504;原 dev/e0e1/gen_control.py 未入仓
已丢,本模块按 keyed_control.json 的 _about 与 E0E1 实现报告重写)。

算法(修批 P1-3 裁决 3,2026-12-12;与 _about 逐句对应):各类型在池内
所有有该型指控对象的活跃源里按源轮流取首见最早的被指控条目——每源
候选内按 (first_seen, key) 升序(无首见的排最后,同首见按键名序),
轮询每轮各取 1 条,跳过跨源重复,满 20 或耗尽止。池 = pool_sources
(注册表启用 ∧ 带证据索引);指控口径 = 累计聚合的 accused
(scan_keyset 的 is_accusation,同一套真源,不另写判定)。

用法:
  python -m ipdb._eval.gen_keyed_control [--mirror DIR] [--out FILE]
  python -m ipdb._eval.gen_keyed_control --check [--against FILE] \
      [--mirror DIR]

--check 只比各类型清单(_about 每次生成都变,不参与比较);一致退 0,
不一致退 1 并逐型列新增 / 缺失条目。生成不落仓里控制件路径:重生成
后由主会话统一覆盖 keyed_control.json(合并计划 2026-12-19)。

放 backend/ipdb/_eval 而非 scripts/:直接复用 keyed_evidence 的
scan_keyset / pool_sources / KIND_ORDER,不需要 sys.path 垫片;消费方
load_keyed_control 也在本包。镜像定位走 IP_RADAR_DATA_DIR(_paths
唯一真源,--mirror 先落 env 再导注册表,keyset_snapshot.collect 同款
顺序)。
"""
import argparse
import json
import shlex
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

from .exclusive import CONTROL_N
from .keyed_evidence import CONTROL_PATH, KIND_ORDER, NoKeyStore, collect_pool, pool_sources

_PKG_DIR = Path(__file__).resolve().parent              # backend/ipdb/_eval
_REPO_ROOT = _PKG_DIR.parents[2]                        # → 仓根


def _default_mirror() -> Path:
    """镜像缺省定位:.eval-gate-mirror 不入 git,只存在于主检出;
    工作树里跑时本仓根没有 → 经 git common dir 找主检出根(#1504)。"""
    local = _REPO_ROOT / ".eval-gate-mirror"
    if local.exists():
        return local
    try:
        common = subprocess.run(
            ["git", "rev-parse", "--path-format=absolute",
             "--git-common-dir"],
            cwd=str(_REPO_ROOT), capture_output=True, text=True,
            check=True).stdout.strip()
        cand = Path(common).resolve().parent / ".eval-gate-mirror"
        if cand.exists():
            return cand
    except Exception:
        pass
    return local


DEFAULT_MIRROR = _default_mirror()

_ALGO_TEXT = (
    "各类型在池内所有有该型指控对象的活跃源里按源轮流取首见最早的被指控"
    "条目(每源内按 (first_seen, key) 升序,无首见的排最后;轮询每轮各取"
    " 1 条,跳过跨源重复,满 20 或耗尽止;修批 P1-3 裁决 3,2026-12-12)")


def _candidate_order(kinds_agg: dict, kind: str) -> list[str]:
    """一个源对一个类型的被指控候选,按 (first_seen, key) 升序;
    无首见(ts None)的排最后,同首见按键名字典序。"""
    accused = [(a["ts"], k) for k, a in kinds_agg.get(kind, {}).items()
               if a.get("accused")]
    accused.sort(key=lambda pair: (pair[0] is None, pair[0] or 0.0, pair[1]))
    return [k for _ts, k in accused]


def _round_robin(per_source: list[list[str]], limit: int = CONTROL_N) -> list[str]:
    """按源轮流各取 1 条,跳过跨源重复(跳过 = 该源顺位前移,不占轮),
    满 limit 或全部耗尽止。"""
    taken: list[str] = []
    seen: set = set()
    pos = [0] * len(per_source)
    while len(taken) < limit:
        progressed = False
        for i, cands in enumerate(per_source):
            if len(taken) >= limit:
                break
            while pos[i] < len(cands) and cands[pos[i]] in seen:
                pos[i] += 1
            if pos[i] < len(cands):
                taken.append(cands[pos[i]])
                seen.add(cands[pos[i]])
                pos[i] += 1
                progressed = True
        if not progressed:
            break
    return taken


def build_control(states: list[dict], *, about: str) -> dict:
    """collect_pool 的 states → 控制件 dict(_about + KIND_ORDER 各型)。
    索引不可读的源(no_index / unreadable)kinds 为空,自然不入候选;
    全池没有任何可读证据索引时抛 NoKeyStore(不拿空表冒充控制件,
    run_scorecard 同款口径)。"""
    if not any(s["reconcile"] in ("complete", "incomplete", "raw_missing")
               for s in states):
        raise NoKeyStore(
            "镜像里没有找到任何能读的证据索引(*.strkeys.lmdb.ptr);"
            "不出控制件")
    kinds: dict = {}
    for kind in KIND_ORDER:
        per_source = [_candidate_order(s["kinds"], kind) for s in states
                      if s["reconcile"] in ("complete", "incomplete",
                                            "raw_missing")]
        kinds[kind] = _round_robin(per_source)
    out = {"_about": about}
    out.update(kinds)
    return out


def diff_control(generated: dict, against: dict) -> list[str]:
    """逐型比清单(_about 不比),返回人读差异行;空列表 = 一致。"""
    lines: list[str] = []
    for kind in KIND_ORDER:
        old = list(against.get(kind) or [])
        new = list(generated.get(kind) or [])
        added = [k for k in new if k not in old]
        removed = [k for k in old if k not in new]
        if added or removed:
            lines.append(f"{kind}: 仓里 {len(old)} 条,重算 {len(new)} 条"
                         f"(新增 {len(added)} / 缺失 {len(removed)})")
        for k in added:
            lines.append(f"  + {kind}: {k}")
        for k in removed:
            lines.append(f"  - {kind}: {k}")
    return lines


def _about_text(mirror: Path, pool_n: int, readable_n: int,
                command: str) -> str:
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return (f"{_ALGO_TEXT};生成用镜像 = {mirror}(池 {pool_n} 源,"
            f"索引可读 {readable_n});生成时间 {now};生成命令 {command}"
            "(#1504,scripts 收编:python -m ipdb._eval.gen_keyed_control)")


def main(argv=None, registry=None) -> int:
    """CLI 入口。registry 参数供测试注入桩(真跑传 None:--mirror 先落
    IP_RADAR_DATA_DIR 再现建注册表,data_dir() 是 call-time 解析,#406)。"""
    ap = argparse.ArgumentParser(
        description="重生成 keyed_control.json(#1504;--check 只读比对)")
    ap.add_argument("--mirror", default=str(DEFAULT_MIRROR),
                    help=f"生成用镜像目录(缺省 {DEFAULT_MIRROR})")
    ap.add_argument("--out", default="-",
                    help="输出 JSON 文件(缺省 - = stdout;不写仓里控制件)")
    ap.add_argument("--check", action="store_true",
                    help="只读比对模式:与 --against 比,一致退 0 不一致退 1")
    ap.add_argument("--against", default=str(CONTROL_PATH),
                    help=f"--check 的比对对象(缺省仓里 {CONTROL_PATH.name})")
    args = ap.parse_args(argv)
    command = f"python -m ipdb._eval.gen_keyed_control {shlex.join(sys.argv[1:])}"
    mirror = Path(args.mirror)
    if registry is None:
        # ipdb/__init__ 在包导入期已把缺省注册表建在缺省数据目录上;
        # --mirror 指别的目录时 data_dir() 是 call-time 解析(#406),
        # 落完 env 重新走一次工厂即可(进程一次性 CLI,共享表原地灌
        # 装无二次副作用)。
        import os
        os.environ["IP_RADAR_DATA_DIR"] = str(mirror)
        import ipdb._registry as _reg
        registry = _reg.build_default_registry()
    sources = pool_sources(registry)
    # 控制件只吃证据索引,不重算原始文件(E0 探针同口径,recount_raw=False)
    states = collect_pool(sources, recount_raw=False)
    readable_n = sum(1 for s in states
                     if s["reconcile"] in ("complete", "incomplete",
                                           "raw_missing"))
    generated = build_control(
        states, about=_about_text(mirror, len(sources), readable_n, command))
    if args.check:
        against = json.loads(Path(args.against).read_text(encoding="utf-8"))
        lines = diff_control(generated, against)
        if lines:
            print("\n".join(["keyed_control.json 与重算结果不一致:",
                             *lines]), file=sys.stderr)
            return 1
        print(f"keyed_control.json 与镜像 {mirror} 重算结果一致")
        return 0
    text = json.dumps(generated, ensure_ascii=False, indent=1) + "\n"
    if args.out == "-":
        sys.stdout.write(text)
    else:
        Path(args.out).write_text(text, encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
