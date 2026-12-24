#!/usr/bin/env python3
"""mem_pool_survey.py — 全池物化内存峰值普查(#1864,设计稿 §6 第 0 步)。

逐源串行跑一轮 `scripts/materialize_source.sh`,读脚本自己产出的量具小票
(驱动段 / 哨兵段各一张)汇总;#1868 第五轮起不在外层给整个脚本再套一层
量具——外层树会把脚本的预算预读进程当证据(首轮 17 源假读数的源头)。单源一个独立
物化进程(IP_RADAR_DATA_DIR 指到隔离副本目录,绝不写主检出数据);每源
物化命令过 memlock.sh(机器级重命令闸)。

口径(写进台账时的判读规则,勿凭 rc 判成败):
  - 全路径 = materialize_source.sh 全程(下载 + 重建 + 哨兵)。隔离目录里
    哨兵对 IP 源几乎必红(他源回声、本源缺席),脚本 rc 不可用作成败信号;
    驱动段成败看小票 child_rc == 0 或日志 `rebuild returned:`。
  - 驱动段失败(下载要出网 / 缺凭据 / 网络抖动)→ rebuild-only 兜底:拷贝
    原始件(backend/data ∪ .eval-gate-mirror,派生产物跳过)进隔离副本,
    单量 `python -m ipdb._rebuild_child <源>` 重建段峰值。缺 key 的源没有
    全路径读数,台账里口径如实标 rebuild-only,不冒充全路径;两处都拿不到
    原始件的源记 SKIP(写明原因)。网络抖动时可用 --rebuild-only 直接走
    兜底车道,不在下载重试上耗时间。
  - 台账数:判线数 = K3'(匿名页与私有脏页取大 + 共享脏页,不可回收
    内存;2026-12-24 所有者裁判线改 K3',rulings 2026-12-24 条目
    Q3/#1973);VmHWM(内核常驻峰值,文件映射页算在内)、
    RSS(1975 硬线口径)、耗时照量照记只进台账(表格排序仍按 VmHWM,
    展示口径,不判线);三峰都来自 mem_ticket 小票。
  - 预算闸在本普查里关掉(IP_RADAR_MEM_BUDGET_MB=0):普查的任务是把存量
    越线源量出来,不是拒绝它们生效。

用法(backend/.venv/bin/python 或 IP_RADAR_PYTHON 指到主检出 venv,仓根):
  python3 scripts/mem_pool_survey.py --top 25 --all-keyed
  python3 scripts/mem_pool_survey.py --only ipinfo_lite,urlhaus --force
  python3 scripts/mem_pool_survey.py --only phishdestroy --rebuild-only

输出(缺省 dev/mem-budget-pool/,可用 --work-dir/--jsonl/--md 改):
  survey.jsonl  逐条记录(追加)  ·  survey.md  汇总表(K3' 降序)
"""
from __future__ import annotations

import argparse
import datetime as _dt
import json
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
# 解释器:backend/.venv/bin/python;worktree 里跑时无自己的 venv(untracked
# 件只在主检出),用 IP_RADAR_PYTHON 覆盖(worktree-prep / impl-common 同口径)。
VENV_PY = Path(os.environ.get("IP_RADAR_PYTHON")
               or (REPO / "backend/.venv/bin/python"))
MAIN_DATA = Path(os.environ.get("IP_RADAR_SURVEY_MAIN_DATA")
                 or (REPO / "backend/data"))
MIRROR = Path(os.environ.get("IP_RADAR_SURVEY_MIRROR")
              or (REPO / ".eval-gate-mirror"))
MEMLOCK = Path.home() / ".pi/agent/scripts/memlock.sh"
MAT_TIMEOUT_S = 2700
REB_TIMEOUT_S = 1800
# 拷贝目录型原始件时跳过派生产物(lmdb 纪元/指针/暂存)
_IGNORE = re.compile(r"(\.lmdb|\.strkeys|\.ptr$|\.count$|\.new\.|\.cmp$|\.tmp$|\.dl$)")

_R_REBUILT = re.compile(r"^rebuild returned:", re.M)
# 重建行数(#1868 第四轮 P1-D):优先取重建日志尾部的 `OK <n>` 行;全路径
# 物化日志驱动段没有 OK 行,取 `rebuild returned: N`(P2-2:全路径行的
# 重建行列因此不再恒为 -)。0 行(如数据面守卫拒)的记录按「未量」处理,
# 不冒充读数。
_R_OK_ROWS = re.compile(r"^OK (\d+)\s*$", re.M)
_R_REB_RETURN_N = re.compile(r"^rebuild returned: (\d+)", re.M)


def rebuild_rows_of(log_path) -> int | None:
    if not log_path or not Path(log_path).exists():
        return None
    text = Path(log_path).read_text(errors="replace")
    hits = _R_OK_ROWS.findall(text)
    if hits:
        return int(hits[-1])
    hits = _R_REB_RETURN_N.findall(text)
    return int(hits[-1]) if hits else None


def sampled_ok(r: dict) -> bool:
    """有效读数判据(#1868 第五轮判据 + 第四轮 P1-D + 第六轮 P2-3):重建
    进程(非 shell,comm 属 shell 的不算)被读到 ≥1 次(旧记录退回
    elapsed ≥1s)、重建行数 > 0、且重建命令自身成功(child_rc 不是 0 也
    不是 None 的 = 守卫拒 / 命令失败,读到的内存只是失败进程的,不进
    覆盖数);0 行 = 数据面没建任何键,量到也只是空进程的内存——但重建
    命令自身成功(child_rc == 0)时的 0 行不算空转:带键源的家族库本来
    就是 0 行、键落在 strkeys 键库(实测 phishdestroy 重建 OK 0 但
    keys=1231006 committed,#1868 第七轮),这种记录是真读数。"""
    child_rc = r.get("child_rc")
    rebuilt_ok = child_rc == 0  # 旧记录无 child_rc 键时不算重建成功
    if r.get("rebuild_rows") == 0 and not rebuilt_ok:
        return False
    if child_rc is not None and child_rc != 0:
        return False
    if r.get("proc_samples") is not None:
        return r["proc_samples"] >= 1
    return float(r.get("elapsed_s") or 0) >= 1.0


def now() -> str:
    return _dt.datetime.now().strftime("%Y-%m-%dT%H:%M:%S")


def roster() -> dict:
    """注册表名册(name → filename/has_keys/url)。只读 import,数据目录指
    向临时目录,绝不 download/rebuild/load。"""
    import tempfile
    with tempfile.TemporaryDirectory() as td:
        env = dict(os.environ, IP_RADAR_DATA_DIR=td)
        code = (
            "from ipdb import _registry as reg\n"
            "for s in reg.sources():\n"
            "    print('\\t'.join([s.name, str(getattr(s,'filename','')),"
            " str(bool(getattr(s,'has_keys',False))), str(getattr(s,'url','') or '')]))\n"
        )
        r = subprocess.run([str(VENV_PY), "-c", code], cwd=REPO / "backend",
                           capture_output=True, text=True, timeout=300, env=env)
        if r.returncode != 0:
            raise SystemExit(f"roster dump failed: {r.stderr[-500:]}")
    rows = {}
    for ln in r.stdout.splitlines():
        p = ln.split("\t")
        if len(p) == 4:
            rows[p[0]] = {"filename": p[1], "has_keys": p[2] == "True",
                          "url": p[3]}
    return rows


def find_raw(filename: str):
    for root in (MIRROR, MAIN_DATA):     # 生产镜像优先(与站点数据对齐)
        p = root / filename
        if p.is_file() or p.is_dir():
            return p
    return None


def copy_raw(src: Path, dst_dir: Path) -> int:
    """原始件拷进隔离副本;目录型跳过派生产物。返回拷贝字节数。

    目录型源必须拷到 `dst_dir / src.name / rel`(保留目录名一层):
    摊平到数据目录根会让 `Source.rebuild()` 看到 `self._path` 不存在
    直接返回 0 行(rir_org / jp_mobile_carriers 兜底段两次「OK 0」的
    真因,#1868 第五轮 P1-E)——不是数据面守卫。"""
    if src.is_file():
        shutil.copy2(src, dst_dir / src.name)
        return src.stat().st_size
    total = 0
    for f in sorted(src.rglob("*")):
        if f.is_dir() or _IGNORE.search(f.name):
            continue
        rel = f.relative_to(src)
        t = dst_dir / src.name / rel
        t.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(f, t)
        total += f.stat().st_size
    return total


def run_ticket(cmd: list[str], log_path: Path, timeout: int,
               env_extra: dict, source: str = "",
               cwd: Path = REPO) -> tuple[int, dict, dict]:
    """memlock 内跑 mem_ticket 包好的命令;返回 (rc, ticket, peaks)。"""
    env = dict(os.environ, **env_extra)
    ticket_path = log_path.with_suffix(".ticket.json")
    wrapped = ["bash", str(MEMLOCK), "--", sys.executable,
               str(REPO / "scripts/mem_ticket.py"),
               "--source", source,
               "--budget-mb", "0",          # 普查关闸:量读数,不拒生效
               "--out", str(ticket_path),
               "--stdout-file", str(log_path),
               "--timeout", str(timeout),
               "--"] + cmd
    r = subprocess.run(wrapped, cwd=cwd, env=env, timeout=timeout + 300,
                       capture_output=True, text=True)
    ticket = {}
    if ticket_path.exists():
        ticket = json.loads(ticket_path.read_text())
    peaks = ticket.get("peaks", {})
    return r.returncode, ticket, peaks


def run_script_logged(cmd: list[str], log_path: Path, timeout: int,
                      env_extra: dict) -> int:
    """memlock 内跑命令,stdout+stderr 落 log_path;返回 rc(#1868 第五轮:
    全路径车道不再在外层套量具,脚本内部驱动段/哨兵段各有一张量具票)。"""
    env = dict(os.environ, **env_extra)
    r = subprocess.run(["bash", str(MEMLOCK), "--"] + cmd, cwd=REPO, env=env,
                       timeout=timeout + 300, capture_output=True, text=True)
    log_path.write_text(r.stdout + r.stderr)
    return r.returncode


def _peaks_of_ticket(path: Path) -> tuple[dict, dict]:
    """读一张量具小票;不存在返回空。"""
    if not path.exists():
        return {}, {}
    try:
        t = json.loads(path.read_text())
    except (OSError, ValueError):
        return {}, {}
    return t, t.get("peaks", {})


def _rebuild_only_leg(name: str, info: dict, raw, raw_bytes: int,
                      data_dir: Path, work_root: Path) -> dict:
    """拷好的隔离副本上单量重建段(python -m ipdb._rebuild_child)。"""
    t1 = time.time()
    rc2, ticket2, peaks2 = run_ticket(
        ["bash", "-c",
         f'cd "{REPO}/backend" && "{VENV_PY}" -m ipdb._rebuild_child '
         f'"{name}"'],
        work_root / f"{name}.rebuild.log", REB_TIMEOUT_S,
        {"IP_RADAR_DATA_DIR": str(data_dir),
         "IP_RADAR_MEM_TICKET_DIR": str(work_root / f"tickets-{name}-reb"),
         "IP_RADAR_MEM_BUDGET_MB": "0"}, source=name)
    return {
        "source": name,
        "scope": "rebuild-only fallback (_rebuild_child; 缺 key/下载失败, 口径=只量重建段)",
        "k3p_kb": peaks2.get("k3p_kb"), "anon_kb": peaks2.get("anon_kb"),
        "dirty_kb": peaks2.get("dirty_kb"),
        "rss_kb": peaks2.get("rss_kb"), "hwm_kb": peaks2.get("hwm_kb"),
        "elapsed_s": ticket2.get("elapsed_s"),
        "samples": peaks2.get("samples"),
        "proc_samples": peaks2.get("proc_samples"),
        "measured_pid": peaks2.get("measured_pid"),
        "measured_hwm_kb": peaks2.get("measured_hwm_kb"),
        "wall_s": round(time.time() - t1, 1),
        "rebuild_rows": rebuild_rows_of(work_root / f"{name}.rebuild.log"),
        "rc": rc2, "child_rc": ticket2.get("child_rc"),
        "driver_ok": ticket2.get("child_rc") == 0,
        "has_keys": info["has_keys"], "url_present": bool(info["url"]),
        "raw_found": str(raw) if raw else None,
        "raw_bytes_copied": raw_bytes,
        "ts": now(),
        "log": str(work_root / f"{name}.rebuild.log"),
    }


def measure(name: str, info: dict, work_root: Path,
            rebuild_only: bool = False) -> list:
    """单源测量;全路径 + 驱动段失败时的 rebuild-only 兜底,各一条记录。"""
    recs: list = []
    data_dir = work_root / f"data-{name}"
    if data_dir.exists():
        shutil.rmtree(data_dir)
    data_dir.mkdir(parents=True)
    raw = find_raw(info["filename"])
    raw_bytes = copy_raw(raw, data_dir) if raw else 0
    t0 = time.time()

    if rebuild_only:
        if raw is None:
            recs.append({"source": name,
                         "scope": "SKIP(--rebuild-only 且无原始件)",
                         "k3p_kb": None, "rc": "skipped", "driver_ok": False,
                         "has_keys": info["has_keys"],
                         "url_present": bool(info["url"]),
                         "raw_found": None, "raw_bytes_copied": 0,
                         "ts": now()})
            return recs
        return [_rebuild_only_leg(name, info, raw, raw_bytes, data_dir,
                                  work_root)]

    # ── 全路径 materialize_source.sh(预算闸关;不在外层套量具,#1868 第五轮:
    #    外层树会把脚本自己的预算预读进程当证据(首轮 17 源假读数的源头),
    #    脚本内部驱动段/哨兵段各有一张量具票,直接引用驱动段票的读数)──
    ticket_dir = work_root / f"tickets-{name}"
    rc = run_script_logged(
        ["bash", str(REPO / "scripts/materialize_source.sh"), name],
        work_root / f"{name}.materialize.log", MAT_TIMEOUT_S,
        {"IP_RADAR_DATA_DIR": str(data_dir),
         "IP_RADAR_PYTHON": str(VENV_PY),
         "IP_RADAR_MEM_TICKET_DIR": str(ticket_dir),
         "IP_RADAR_MEM_BUDGET_MB": "0"})
    log_path = work_root / f"{name}.materialize.log"
    log_text = log_path.read_text(errors="replace") if log_path.exists() else ""
    driver_ok = bool(_R_REBUILT.search(log_text))
    ticket, peaks = _peaks_of_ticket(ticket_dir / "driver.json")
    recs.append({
        "source": name, "scope": "full-path materialize_source.sh",
        "k3p_kb": peaks.get("k3p_kb"), "anon_kb": peaks.get("anon_kb"),
        "dirty_kb": peaks.get("dirty_kb"),
        "rss_kb": peaks.get("rss_kb"), "hwm_kb": peaks.get("hwm_kb"),
        "elapsed_s": ticket.get("elapsed_s"),
        "samples": peaks.get("samples"),
        "proc_samples": peaks.get("proc_samples"),
        "measured_pid": peaks.get("measured_pid"),
        "measured_hwm_kb": peaks.get("measured_hwm_kb"),
        "wall_s": round(time.time() - t0, 1),
        "rebuild_rows": rebuild_rows_of(log_path),
        "rc": rc, "child_rc": ticket.get("child_rc"),
        "driver_ok": driver_ok,
        "has_keys": info["has_keys"], "url_present": bool(info["url"]),
        "raw_found": str(raw) if raw else None,
        "raw_bytes_copied": raw_bytes,
        "ts": now(),
        "log": str(log_path),
    })

    # ── 兜底:驱动段失败(下载挂/缺 key/无网)→ rebuild-only ──
    if not driver_ok and raw is not None:
        recs.append(_rebuild_only_leg(name, info, raw, raw_bytes,
                                      data_dir, work_root))
    return recs


def load_jsonl(path: Path) -> list:
    if not path.exists():
        return []
    return [json.loads(ln) for ln in path.read_text().splitlines() if ln.strip()]


def append_jsonl(path: Path, recs: list) -> None:
    with open(path, "a") as f:
        for r in recs:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")


def write_md(path: Path, recs: list) -> None:
    measured = [r for r in recs if r.get("k3p_kb") and sampled_ok(r)]
    unmeasured = [r for r in recs
                  if not (r.get("k3p_kb") and sampled_ok(r))]
    # 排序键 VmHWM(hwm_kb,#1868 第六轮 P2-3;台账展示口径,不判线——
    # 判线数 2026-12-24 起是 K3',rulings Q3/#1973):旧记录无此列时退回 K3′ 排序。
    measured.sort(key=lambda r: -(r.get("hwm_kb") or r["k3p_kb"]))
    lines = [
        "# 全池物化内存峰值普查(mem_pool_survey,#1864)",
        "",
        f"生成:{now()} · 判线数 K3′ = 匿名内存(2026-12-24 起,rulings 2026-12-24 条目 Q3/#1973;表格排序仍按 VmHWM = 内核常驻峰值,两列照记) · 预算线 500 MB · 原始日志与逐条记录同目录",
        # 外壳读数注(#1868 第四轮 P2-5;第五轮判据下 shell 采样不再进
        # 峰值与证据,新跑的记录不会再有这种行,旧记录仍见):全路径段的
        # 21/34 MB、rc=1 行是 materialize_source.sh 外壳 bash 的预算预读
        # 进程被量到,非重建段读数;真值看兜底列。
        "「全路径 K3' ≈21 / RSS ≈34、rc=1」的行(仅旧记录)= materialize_source.sh 外壳 bash 的预算预读进程读数,非重建段;真值看兜底列(#1868 P2-5;第五轮判据下 shell 采样不算,新记录无此行)。",
        "",
        "| 源 | VmHWM MB | K3' MB | anon MB | 私有+共享脏页 MB | RSS MB | 口径 | 重建行 | 耗时 s | rc | 带键 | 时间 |",
        "|---|---:|---:|---:|---:|---:|---|---:|---:|---:|---|---|",
    ]
    # dirty_kb:列名与量法一致(#1868 P1-4,= Private_Dirty + Shared_Dirty;
    # 内核把匿名页计入 Private_Dirty,不是纯文件页分量)。旧记录用
    # dirty_file_kb 键,读时兼容,口径不变只是改名。
    def _dirty(r: dict) -> int:
        return r.get("dirty_kb") or r.get("dirty_file_kb") or 0
    for r in measured:
        # 旧记录无 hwm_kb 时该格记「-」(#1868 第六轮 P2-3)。
        hwm_cell = (f"{r['hwm_kb'] / 1024:.0f}" if r.get("hwm_kb") else "-")
        lines.append(
            f"| {r['source']} | {hwm_cell} | {r['k3p_kb'] / 1024:.0f} |"
            f" {r.get('anon_kb', 0) / 1024:.0f} |"
            f" {_dirty(r) / 1024:.0f} |"
            f" {r.get('rss_kb', 0) / 1024:.0f} | {r['scope']} |"
            f" {r.get('rebuild_rows') if r.get('rebuild_rows') is not None else '-'} |"
            f" {r.get('elapsed_s') or '-'} | {r['rc']} |"
            f" {'是' if r['has_keys'] else '否'} | {r['ts'][:16]} |")
    for r in unmeasured:
        note = ""
        child_rc = r.get("child_rc")
        if child_rc is not None and child_rc != 0:
            note = f"(未量:被测命令自身失败 child_rc={child_rc},#1868 第六轮 P2-3)"
        elif r.get("k3p_kb") and r.get("rebuild_rows") == 0:
            note = "(重建 0 行,数据面守卫拒/空数据,量到也不计读数,#1868 第四轮 P1-D)"
        elif r.get("k3p_kb"):
            note = "(未量:非 shell 重建进程未被读到(comm 属 shell 的不算)或旧记录 elapsed<1s,#1868 第五/六轮判据/P1-A)"
        lines.append(
            f"| {r['source']} | 未量{note} | - | - | - | - | {r['scope']} |"
            f" - | {r['rc']} | {'是' if r['has_keys'] else '否'} | {r['ts'][:16]} |")
    lines += ["", f"已量 {len(measured)} 条 / 未量 {len(unmeasured)} 条记录。"]
    path.write_text("\n".join(lines) + "\n")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--top", type=int, default=0, help="按原始件大小前 N 源")
    ap.add_argument("--all-keyed", action="store_true", help="加全部带键源")
    ap.add_argument("--only", type=str, default="", help="逗号分隔,只跑这些")
    ap.add_argument("--force", action="store_true", help="已有读数也重跑")
    ap.add_argument("--rebuild-only", action="store_true",
                    help="跳过全路径(网络抖动时下载重试拖死一轮),直接拷原始件量重建段;台账口径如实标 rebuild-only")
    ap.add_argument("--work-dir", type=str, default="",
                    help="隔离副本与日志目录(缺省 dev/mem-budget-pool/)")
    ap.add_argument("--jsonl", type=str, default="",
                    help="逐条记录 JSONL 追加路径")
    ap.add_argument("--md", type=str, default="", help="汇总表路径")
    args = ap.parse_args()

    work = Path(args.work_dir) if args.work_dir else REPO / "dev/mem-budget-pool"
    work.mkdir(parents=True, exist_ok=True)
    jsonl = Path(args.jsonl) if args.jsonl else work / "survey.jsonl"
    md = Path(args.md) if args.md else work / "survey.md"

    reg = roster()
    print(f"[survey] roster {len(reg)} 源", flush=True)

    # 「已有读数」判据复用 sampled_ok(#1868 第四轮 P2-6:原条件只要带
    # proc_samples 字段就算已有,采样欠证 / 0 行的记录会被误跳过)。
    done = {r["source"] for r in load_jsonl(jsonl)
            if r.get("k3p_kb") and sampled_ok(r) and not args.force}

    if args.only:
        targets = [s.strip() for s in args.only.split(",") if s.strip()]
        for s in targets:
            if s not in reg:
                raise SystemExit(f"未知源: {s}")
    else:
        sized = []
        for name, info in reg.items():
            raw = find_raw(info["filename"])
            if raw is None:
                continue
            sz = raw.stat().st_size if raw.is_file() else sum(
                f.stat().st_size for f in raw.rglob("*") if f.is_file())
            sized.append((sz, name))
        sized.sort(reverse=True)
        targets = [n for _, n in sized[: args.top]] if args.top else []
        if args.all_keyed:
            keyed = sorted(n for n, i in reg.items() if i["has_keys"])
            targets += [n for n in keyed if n not in targets]
        targets = [t for t in targets if t not in done]
        print(f"[survey] 目标 {len(targets)} 条(已有读数跳过)"
              f" scope=top{args.top}+all-keyed={args.all_keyed}", flush=True)

    for i, name in enumerate(targets, 1):
        info = reg[name]
        print(f"[survey] ({i}/{len(targets)}) {name} 起跑 "
              f"(keys={info['has_keys']})", flush=True)
        try:
            recs = measure(name, info, work,
                           rebuild_only=args.rebuild_only)
        except Exception as e:   # noqa: BLE001 — 单源失败不拖垮普查
            print(f"[survey] {name} 异常: {type(e).__name__}: {e}", flush=True)
            append_jsonl(jsonl, [{"source": name, "scope": "error",
                                  "k3p_kb": None, "rc": "error",
                                  "error": f"{type(e).__name__}: {e}",
                                  "has_keys": info["has_keys"],
                                  "url_present": bool(info["url"]),
                                  "raw_found": None, "ts": now()}])
            continue
        for r in recs:
            k3p = (f"{r['k3p_kb'] / 1024:.0f}MB" if r.get("k3p_kb") else "未量")
            rss = r.get("rss_kb")
            rss_s = f"{rss / 1024:.0f}MB" if rss else "-"
            print(f"[survey] {name} [{r['scope'][:30]}] k3p={k3p} "
                  f"rss={rss_s} rc={r['rc']} "
                  f"elapsed={r.get('elapsed_s')}s", flush=True)
        append_jsonl(jsonl, recs)
        write_md(md, load_jsonl(jsonl))
    print("[survey] 完成", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
