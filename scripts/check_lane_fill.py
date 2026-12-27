#!/usr/bin/env python3
"""派发空位检查门(#2109,只读)。

规则出处:AGENTS.md「并行派发纪律」条的「缺省拉满:空着的通道不许闲着」
(2026-12-12 用户令,2026-12-27 18:03 所有者令「根除,并发利用不充分」要求配执行器)。

读两样东西(全部只读):
1. 在途车道 = --runs-dir 下每个 <runId>/events.jsonl,第一行
   {"type":"subagent.run.started",...,"cwd":...,"pid":...};
   pid 活着(os.kill(pid,0) 不抛)才算在途;没有 pid 或进程已死不算。
   只统计 cwd 等于本仓根、或在仓根之下的运行(如 .worktrees/*、docs/)。代理名取
   第一条 subagent.step.started 的 "agent"。
2. 派发台账 = --scratchpad 里带方括号状态标签的未勾行
   ([ready] / [ready:glm54] / [running:<id8> <车道>] / [blocked:<等什么>]);
   没标签的旧行与已勾行一律忽略。
3. 票 = --issues-file(gh issue list --label ready-for-agent --state open --json
   number,title,body 的输出);没给就现跑 gh,gh 失败退 2。

三项检查:V1 空位没派、V2 台账写了在跑实际没在跑、V3 ready-for-agent 票没入队。
命中任意一项退 1;读不到输入退 2;全部干净退 0。
由叫醒日程 lane-tick(每 10 分钟)跑,红了把输出当叫醒消息发给主会话。
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from pathlib import Path

TOTAL_CAP_DEFAULT = 12   # AGENTS.md「路数硬帽 12」(2026-12-20 用户令)
GLM54_CAP_DEFAULT = 2    # AGENTS.md「glm-5.4 子代理同时最多两路」(2026-12-26 用户令)
FLASH_AGENTS = {"impl", "arch-explorer"}
GLM54_AGENTS = {"reviewer", "arch-designer"}

# 台账行:`- [ ] [标签] 活 · 依据 · 任务书路径`。标签只有三种写法,见模块 docstring。
RE_READY = re.compile(r"^- \[ \] \[ready:glm54\]\s*(.*)$")
RE_READY_PLAIN = re.compile(r"^- \[ \] \[ready\]\s*(.*)$")
GH_TIMEOUT_S = 60   # gh issue list 的超时(秒);测试把它调小
RE_RUNNING = re.compile(r"^- \[ \] \[running:([0-9a-fA-F]{1,8})\s+([^\]]+)\]\s*(.*)$")
RE_BLOCKED = re.compile(r"^- \[ \] \[blocked:([^\]]*)\]\s*(.*)$")


class Lane:
    def __init__(self, run_id: str, agent: str | None, klass: str):
        self.run_id = run_id
        self.agent = agent
        self.klass = klass  # flash / glm54 / other
        self.id8 = run_id[:8]


def pid_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True  # 进程在,只是没权限发信号
    return True


def default_project_root(script_root: Path) -> str:
    """主检出的根目录。在途运行的 events.jsonl 里 cwd 记的是主检出
    (/home/huxiao/dev/<仓>);本脚本若从某个工作树里跑,脚本所在的仓根是
    工作树路径,按它过滤会把所有在途运行都数成 0(实现轮真跑时踩过:
    5 路在途、读数 0 路,三条 running 行全被误报 V2)。所以取 git 公共目录
    (.git)的上一级;拿不到(不在 git 仓里)再退回脚本所在仓根。"""
    try:
        common = subprocess.run(
            ["git", "-C", str(script_root), "rev-parse", "--git-common-dir"],
            capture_output=True, text=True, timeout=10, check=True,
        ).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return str(script_root)
    if not common:
        return str(script_root)
    return str((script_root / common).resolve().parent)


def read_lanes(runs_dir: Path, project_root: str) -> list[Lane]:
    """runs 目录由 main() 先验过存在(缺失走 InputError 退 2,评审必改 1);
    这里不再静默返回空。cwd 与仓根都 resolve 后比:cwd 等于仓根、或在仓根
    之下(如 <仓根>/docs、.worktrees/*)都算在途(评审 Spec P3,主会话裁定
    改口径);仓根之外的目录不算。"""
    lanes: list[Lane] = []
    root = Path(project_root).resolve()
    for run_dir in sorted(runs_dir.iterdir()):
        events = run_dir / "events.jsonl"
        if not events.is_file():
            continue
        try:
            # errors="replace":文件是边跑边写的,行尾截断的多字节序列换成
            # U+FFFD,那一行 JSON 解析失败就跳过,这个运行本身照常计数
            # (严格解码会抛 UnicodeDecodeError,把活着的车道整条丢掉;
            # OCR-2110-1)。
            with events.open(encoding="utf-8", errors="replace") as fh:
                first_line = fh.readline()
                if not first_line.strip():
                    continue
                first = json.loads(first_line)
                if first.get("type") != "subagent.run.started":
                    continue
                cwd = first.get("cwd")
                if not isinstance(cwd, str):
                    continue
                cwd_p = Path(cwd).resolve()
                if cwd_p != root and root not in cwd_p.parents:
                    continue
                pid = first.get("pid")
                if pid is None or not isinstance(pid, int) or not pid_alive(pid):
                    continue
                run_id = first.get("runId") or run_dir.name
                agent = None
                for line in fh:
                    try:
                        obj = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    if obj.get("type") == "subagent.step.started" and "agent" in obj:
                        agent = obj["agent"]
                        break
                if agent in FLASH_AGENTS:
                    klass = "flash"
                elif agent in GLM54_AGENTS:
                    klass = "glm54"
                else:
                    klass = "other"
                lanes.append(Lane(run_id, agent, klass))
        except (ValueError, OSError):
            # 半截写入的运行记录不当中断整个检查:文件按 errors="replace"
            # 解码,解码错不可达,这里接的是 json.JSONDecodeError(首行不是
            # 合法 JSON 的运行不算在途)和 OSError。
            continue
    return lanes


def parse_scratchpad(path: Path) -> dict:
    """返回 {"ready": [...], "ready_glm54": [...], "running": [...], "blocked": [...]}。

    每项是 {"raw": 原行, "item": 活名, "path": 任务书路径}。活名 = 第一个 `·` 前的文本,
    任务书路径 = 最后一个 `·` 后的文本(「无任务书」时不给 path)。
    """
    out = {"ready": [], "ready_glm54": [], "running": [], "blocked": []}
    # 文件存在性由 main() 先验(缺失走 InputError 退 2,评审必改 1);这里
    # 读得到目录项却读不了内容也如实退 2,不静默当空台账。
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise InputError(f"台账读不了: {path}: {exc}")
    for raw in text.splitlines():
        m = RE_READY.match(raw) or RE_READY_PLAIN.match(raw)
        if m:
            key = "ready_glm54" if RE_READY.match(raw) else "ready"
            out[key].append(_entry(raw, m.group(1)))
            continue
        m = RE_RUNNING.match(raw)
        if m:
            e = _entry(raw, m.group(3))
            e["id8"] = m.group(1).lower()
            e["lane_label"] = m.group(2)
            out["running"].append(e)
            continue
        m = RE_BLOCKED.match(raw)
        if m:
            out["blocked"].append(_entry(raw, m.group(2)))
    return out


def _entry(raw: str, tail: str) -> dict:
    parts = [p.strip() for p in tail.split("·")]
    e = {"raw": raw, "item": parts[0] if parts else tail.strip()}
    if len(parts) >= 3 and parts[-1] != "无任务书":
        e["path"] = parts[-1]
    return e


def own_ancestors() -> set[int]:
    """自己这条进程链上的 pid(自己、父、祖父……到 1)。"""
    chain, pid = set(), os.getpid()
    while pid > 1 and pid not in chain:
        chain.add(pid)
        try:
            out = subprocess.run(["ps", "-o", "ppid=", "-p", str(pid)],
                                 capture_output=True, text=True, timeout=5).stdout.strip()
        except (OSError, subprocess.SubprocessError):
            break
        if not out.isdigit():
            break
        pid = int(out)
    return chain


def _pgrep_ocr() -> str:
    """取 pgrep 的 stdout;进程探测拆成可注入的函数,测试喂假输出
    (评审必改 3:真实计数分支要有确定性的测试,不看机器现状)。"""
    cp = subprocess.run(
        ["pgrep", "-f", "ocr_review_pr.py --pr"],
        capture_output=True, text=True, timeout=15)
    return cp.stdout


def count_ocr_procs(override: int | None, prober=None) -> int:
    """在跑的机器评审进程数。pgrep -f 按整条命令行匹配,会把「命令行里恰好
    带这几个字」的祖先进程也数进来(主会话包着脚本的那层 bash 就撞过:命令
    正文里引用了这段文字,读数多 1),所以剔除自己这条进程链。prober 返回
    pgrep 形状的 stdout(每行一个 pid),测试注入假输出。"""
    if override is not None:
        return override
    mine = own_ancestors()
    try:
        out = (prober or _pgrep_ocr)()
    except (OSError, subprocess.SubprocessError):
        return 0
    return len([ln for ln in out.splitlines()
                if ln.strip().isdigit() and int(ln) not in mine])


def load_issues(issues_file: str | None) -> list[dict]:
    if issues_file:
        try:
            data = json.loads(Path(issues_file).read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise InputError(f"读不到 --issues-file {issues_file}: {exc}")
        return checked_issues(data, f"--issues-file {issues_file}")
    try:
        cp = subprocess.run(
            ["gh", "issue", "list", "--label", "ready-for-agent", "--state", "open",
             "--json", "number,title,body"],
            capture_output=True, text=True, timeout=GH_TIMEOUT_S)
    except subprocess.TimeoutExpired as exc:
        # 超时抛的是 TimeoutExpired(SubprocessError 的子类,不是 OSError):也算
        # 输入读不到,退 2,不许 traceback(OCR-2110-1)。
        raise InputError(f"gh issue list 超过 {GH_TIMEOUT_S} 秒没回: {exc}")
    except OSError as exc:
        raise InputError(f"gh 跑不起来: {exc}")
    if cp.returncode != 0:
        raise InputError(f"gh issue list 失败(rc={cp.returncode}): {cp.stderr.strip()}")
    try:
        return checked_issues(json.loads(cp.stdout), "gh issue list 的输出")
    except json.JSONDecodeError as exc:
        raise InputError(f"gh issue list 的输出不是 JSON: {exc}")


class InputError(Exception):
    pass


def checked_issues(data: object, source: str) -> list[dict]:
    """票清单每条都得是带整数 number 的对象,否则算输入读不到,退 2(review-2110 建议 6)。"""
    if not isinstance(data, list):
        raise InputError(f"{source} 不是 JSON 数组")
    for i, item in enumerate(data):
        number = item.get("number") if isinstance(item, dict) else None
        if isinstance(number, bool) or not isinstance(number, int):
            raise InputError(f"{source} 第 {i + 1} 条不是带整数 number 的对象")
    return data


def issue_in_ledger(number: int, ledger_lines: list[str]) -> bool:
    pat = re.compile(rf"(?<!\d){number}(?!\d)")
    return any(pat.search(ln) for ln in ledger_lines)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="派发空位检查门(#2109,只读)")
    ap.add_argument("--runs-dir", default="/tmp/pi-subagents-uid-1000/async-subagent-runs")
    ap.add_argument("--scratchpad", default="~/.pi/agent/memory/SCRATCHPAD.md")
    ap.add_argument("--project-root", default=None,
                    help="缺省取主检出的根目录(从工作树里跑也算主检出)")
    ap.add_argument("--total-cap", type=int, default=TOTAL_CAP_DEFAULT)
    ap.add_argument("--glm54-cap", type=int, default=GLM54_CAP_DEFAULT)
    ap.add_argument("--ocr-procs", type=int, default=None,
                    help="覆盖机器评审进程数(缺省 pgrep -f \"ocr_review_pr.py --pr\")")
    ap.add_argument("--issues-file", default=None)
    ap.add_argument("--json", action="store_true", dest="json_mode")
    args = ap.parse_args(argv)

    if args.project_root is None:
        args.project_root = default_project_root(Path(__file__).resolve().parent.parent)
    scratchpad = Path(os.path.expanduser(args.scratchpad))

    try:
        # 读不到输入退 2(评审必改 1):runs 目录、台账文件缺失不再静默当空。
        runs_dir = Path(args.runs_dir)
        if not runs_dir.is_dir():
            raise InputError(f"读不到 runs 目录(不存在): {args.runs_dir}")
        if not scratchpad.is_file():
            raise InputError(f"读不到台账(不是文件): {scratchpad}")
        lanes = read_lanes(runs_dir, args.project_root)
        ledger = parse_scratchpad(scratchpad)
        ocr = count_ocr_procs(args.ocr_procs)
        issues = load_issues(args.issues_file)
    except InputError as exc:
        print(f"check_lane_fill: {exc}", file=sys.stderr)
        return 2

    total = len(lanes)
    flash = sum(1 for l in lanes if l.klass == "flash")
    glm54 = sum(1 for l in lanes if l.klass == "glm54")
    other = total - flash - glm54
    glm54_inflight = glm54 + ocr
    flash_free = max(0, args.total_cap - total)
    glm54_free = max(0, args.glm54_cap - glm54_inflight)
    if total >= args.total_cap:
        flash_free = 0
        glm54_free = 0

    v1: list[dict] = []
    n_ready = len(ledger["ready"])
    n_ready54 = len(ledger["ready_glm54"])
    if n_ready > 0 and flash_free > 0:
        v1.append({"kind": "flash", "items": ledger["ready"]})
    if n_ready54 > 0 and glm54_free > 0:
        v1.append({"kind": "glm54", "items": ledger["ready_glm54"]})

    # 两侧都小写,并按前缀比:台账里可以只记 runId 的前几位(OCR-2110-2)。
    inflight_ids = {l.id8.lower() for l in lanes}
    v2 = [e for e in ledger["running"]
          if not any(i.startswith(e["id8"]) for i in inflight_ids)]

    ledger_lines = [e["raw"] for key in ("ready", "ready_glm54", "running", "blocked")
                    for e in ledger[key]]
    v3 = [i for i in issues
          if not issue_in_ledger(int(i["number"]), ledger_lines)]

    counts = {
        "inflight": total, "flash": flash, "glm54": glm54, "other": other,
        "ocrProcs": ocr,
        "flashFree": flash_free, "glm54Free": glm54_free,
        "ready": n_ready, "readyGlm54": n_ready54,
        "running": len(ledger["running"]), "blocked": len(ledger["blocked"]),
    }

    if args.json_mode:
        print(json.dumps({
            "v1": [{"kind": g["kind"], "items": [i["item"] for i in g["items"]]}
                   for g in v1],
            "v2": [{"id8": e["id8"], "item": e["item"]} for e in v2],
            "v3": [{"number": int(i["number"]), "title": i.get("title", "")} for i in v3],
            "counts": counts,
        }, ensure_ascii=False))
        return 1 if (v1 or v2 or v3) else 0

    print(f"在途 {total} 路(flash {flash} / glm54 {glm54} / other {other}"
          f"{f';机器评审 {ocr}' if ocr else ''});"
          f"空位 flash {flash_free} / glm54 {glm54_free};"
          f"台账 ready {n_ready} / running {len(ledger['running'])}"
          f" / blocked {len(ledger['blocked'])}")

    for g in v1:
        print(f"[V1] 空位没派({g['kind']}):")
        for e in g["items"]:
            loc = f",任务书 {e['path']}" if "path" in e else ""
            print(f"  {e['item']}{loc}")
    if v2:
        print("[V2] 台账写了在跑、实际没在跑(回执没处理或台账没更新):")
        for e in v2:
            print(f"  {e['id8']} {e['item']}")
    if v3:
        print("[V3] ready-for-agent 票没入队(缺 [ready] 或 [blocked:…] 行):")
        for i in v3:
            print(f"  #{i['number']} {i.get('title', '')}")

    exit_code = 1 if (v1 or v2 or v3) else 0
    if not v1:
        if flash_free > 0:
            print(f"没有登记的 ready 活;blocked 里有 {len(ledger['blocked'])} 条在等,"
                  f"等裁的可以先备事实或任务书草稿")
        elif total >= args.total_cap:
            print("车道已满")
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
