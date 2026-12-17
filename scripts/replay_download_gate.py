#!/usr/bin/env python3
"""字节级一致门:#1281 源 download() 守卫收口(改前/改后落盘字节对拍)。

背景:#1281 把 maltrail_mass_scanner / voipbl / netapi / netapi_domains 四份
手写 download() 收进基类默认下载(validate_content 覆写),threatbook_aiagent
的裸 os.replace 换 atomic_write_bytes。下载走网络,网络抖动不能当回归信号
(#693),所以门的做法是:同一份真实的原始下载文件喂给改前、改后两套代码
(假 urlopen 回放,零外网),比较落进数据目录的字节。解析与入库代码本票
不动,不需要重建 LMDB 比库内字节。

原始文件默认取 <tree>/.eval-prod-data/(未入库,gitignore);worktree 里没有
时用 --raw-dir 指到主检出的 .eval-prod-data。五源六文件:

    netapi                  netapi.jsonl
    netapi_domains          netapi_domains.jsonl
    voipbl                  voipbl.txt(上游无 Content-Length,表里单独标出)
    maltrail_mass_scanner   maltrail_mass_scanner.txt
    threatbook_aiagent      threatbook_aiagent/ARTEX.txt + CSAI.txt

跑法(仓根):
    python3 scripts/replay_download_gate.py run --tree . [--raw-dir DIR] \
        [--out FILE] [--self-check]
    python3 scripts/replay_download_gate.py compare BEFORE.jsonl AFTER.jsonl

run:另起子进程(cwd = <tree>/backend,PYTHONPATH 同目录,解释器 = 主检出
venv),把 urllib.request.urlopen 换成假响应,按请求 URL 查表返回对应原始
文件;URL 写错或查不到就抛错,不静默放过。每源一行 JSONL(每个落盘文件
的字节数、sha256、是否等于原始文件,目录文件清单,tracemalloc 峰值、耗时;
异常记类型和文案),最后一条总结行:绿 = `GATE: OK (6 files)`,
红 = `GATE: FAIL (<n> of 6 files differ)`,退出码 1;用法错或原始文件缺失
退出码 2。
--self-check:证明门真能判红——maltrail 正文去掉最后一行再喂(条数仍远
高于 MIN_ENTRIES,守卫放行),落盘字节与原始不同 → FAIL,退出码 1。
compare:逐文件比字节数与 sha256,每文件一行 SAME / DIFF;全同退出 0,
有不同退出 1。
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
# 子进程解释器:优先本仓 backend venv;worktree 里没有 venv(#1281 门
# 在 .worktrees/ 下跑),经 git 公共目录落到主检出的 venv;再没有才
# 回落当前解释器(纯脚本一次性场景,要求当前解释器能 import ipdb 的
# 依赖,如 dotenv)。
def _find_backend_python() -> Path:
    candidates = [REPO / "backend" / ".venv" / "bin" / "python"]
    git_dir = subprocess.run(
        ["git", "rev-parse", "--git-common-dir"], cwd=REPO,
        capture_output=True, text=True)
    if git_dir.returncode == 0:
        main = Path(git_dir.stdout.strip()).resolve().parent
        candidates.append(main / "backend" / ".venv" / "bin" / "python")
    for cand in candidates:
        if cand.exists():
            return cand
    return Path(sys.executable)


VENV_PYTHON = _find_backend_python()

# URL → (相对原始文件目录的路径, 是否带 Content-Length)。
# URL 必须与各源类里声明的 url 逐字一致;voipbl 上游不发 Content-Length。
_RAW_FILES: dict[str, tuple[str, bool]] = {
    "https://netapi.com/api2/?method=compromised&dataset_type=ip&format=jsonl":
        ("netapi.jsonl", True),
    "https://netapi.com/api2/?method=compromised&dataset_type=url&format=jsonl":
        ("netapi_domains.jsonl", True),
    "https://www.voipbl.org/update/":
        ("voipbl.txt", False),
    "https://raw.githubusercontent.com/stamparm/maltrail/master/data/mass_scanner.txt":
        ("maltrail_mass_scanner.txt", True),
    "https://threatbook.cn/hubfs/Feeds/ARTEX.txt":
        ("threatbook_aiagent/ARTEX.txt", True),
    "https://threatbook.cn/hubfs/Feeds/CSAI.txt":
        ("threatbook_aiagent/CSAI.txt", True),
}

# 源名 → (模块, 类名, 期望落盘文件相对 data_dir 清单)
_SOURCES: dict[str, tuple[str, str, list[str]]] = {
    "netapi": ("ipdb._sources.netapi", "NetapiSource", ["netapi.jsonl"]),
    "netapi_domains": ("ipdb._sources.netapi_domains", "NetapiDomainsSource",
                       ["netapi_domains.jsonl"]),
    "voipbl": ("ipdb._sources.voipbl", "VoipblSource", ["voipbl.txt"]),
    "maltrail_mass_scanner": ("ipdb._sources.maltrail_mass_scanner",
                              "MaltrailMassScannerSource",
                              ["maltrail_mass_scanner.txt"]),
    "threatbook_aiagent": ("ipdb._sources.threatbook_aiagent",
                           "ThreatbookAiAgentSource",
                           ["threatbook_aiagent/ARTEX.txt",
                            "threatbook_aiagent/CSAI.txt"]),
}

# 子进程体内跑的五源下载与读数(不 import 项目模块,纯 stdlib 字符串模板)
_CHILD = r'''
import hashlib, json, shutil, sys, tempfile, time, tracemalloc
import urllib.request
from pathlib import Path

raw_dir, self_check, backend = sys.argv[1], sys.argv[2] == "1", sys.argv[3]
sys.path.insert(0, backend)

RAW_FILES = json.loads(sys.argv[4])
SPECS = json.loads(sys.argv[5])


class _FakeResp:
    """urlopen 假响应:headers.get / read(n) / geturl / with。"""

    def __init__(self, url, body, with_cl):
        self._body, self._pos = body, 0
        self.url = url
        self.headers = {"Content-Length": str(len(body))} if with_cl else {}

    def read(self, n=-1):
        if n is None or n < 0:
            chunk, self._pos = self._body[self._pos:], len(self._body)
        else:
            end = min(self._pos + n, len(self._body))
            chunk, self._pos = self._body[self._pos:end], end
        return chunk

    def geturl(self):
        return self.url

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def _fake_urlopen(req, timeout=30):
    url = req.full_url
    if url not in RAW_FILES:
        raise RuntimeError(f"replay table has no entry for {url!r}")
    rel, with_cl = RAW_FILES[url]
    body = (Path(raw_dir) / rel).read_bytes()
    if self_check and rel == "maltrail_mass_scanner.txt":
        # 判红自证:去掉最后一行(守卫仍放行),落盘字节必与原始不同
        body = b"\n".join(body.split(b"\n")[:-2]) + b"\n"
    return _FakeResp(url, body, with_cl)


urllib.request.urlopen = _fake_urlopen


def _sha256(data):
    return hashlib.sha256(data).hexdigest()


results = []
for name, mod_path, cls_name, expect in SPECS:
    tmp = Path(tempfile.mkdtemp(prefix="gate-"))
    try:
        mod = __import__(mod_path, fromlist=[cls_name])
        src = getattr(mod, cls_name)(data_dir=tmp)
        tracemalloc.start()
        t0 = time.monotonic()
        err = None
        try:
            src.download()
        except BaseException as e:  # noqa: BLE001 — 记录,不当崩溃
            err = f"{type(e).__name__}: {e}"
        seconds = round(time.monotonic() - t0, 3)
        _cur, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        files = []
        for rel in expect:
            path = tmp / rel
            if path.is_file():
                data = path.read_bytes()
                files.append({"path": rel, "bytes": len(data),
                              "sha256": _sha256(data)})
            else:
                files.append({"path": rel, "bytes": None, "sha256": None})
        entries = sorted(str(p.relative_to(tmp)) for p in tmp.rglob("*")
                         if p.is_file())
        results.append({"source": name, "files": files,
                        "dir_entries": entries, "peak_bytes": peak,
                        "seconds": seconds, "error": err})
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

print("\n".join(json.dumps(r) for r in results))
'''


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _load_raw(raw_dir: Path) -> dict[str, bytes]:
    raws: dict[str, bytes] = {}
    for url, (rel, _cl) in _RAW_FILES.items():
        path = raw_dir / rel
        if not path.is_file():
            print(f"missing raw file: {path}", file=sys.stderr)
            sys.exit(2)
        raws[url] = path.read_bytes()
    return raws


def main() -> None:
    ap = argparse.ArgumentParser(
        description="replay raw downloads through Source.download and "
                    "compare landed bytes (#1281 byte-identity gate)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    run = sub.add_parser("run")
    run.add_argument("--tree", default=".")
    run.add_argument("--raw-dir", default=None,
                     help="原始下载文件目录(缺省 <tree>/.eval-prod-data)")
    run.add_argument("--out", default=None)
    run.add_argument("--self-check", action="store_true")
    cmpr = sub.add_parser("compare")
    cmpr.add_argument("before")
    cmpr.add_argument("after")
    args = ap.parse_args()

    if args.cmd == "compare":
        before = {j["source"]: j for j in _read_jsonl(args.before)}
        after = {j["source"]: j for j in _read_jsonl(args.after)}
        if set(before) != set(after):
            print("compare: source sets differ", file=sys.stderr)
            sys.exit(1)
        differ = 0
        total = 0
        for name in sorted(before):
            for b, a in zip(before[name]["files"], after[name]["files"]):
                total += 1
                same = (b["bytes"] == a["bytes"]
                        and b["sha256"] == a["sha256"]
                        and b["sha256"] is not None)
                if not same:
                    differ += 1
                print(f"{name}/{b['path']}: {'SAME' if same else 'DIFF'}")
        if differ:
            print(f"GATE: FAIL ({differ} of {total} files differ)")
            sys.exit(1)
        sys.exit(0)

    tree = Path(args.tree).resolve()
    raw_dir = Path(args.raw_dir) if args.raw_dir else tree / ".eval-prod-data"
    raws = _load_raw(raw_dir)

    proc = subprocess.run(
        [str(VENV_PYTHON), "-c", _CHILD, str(raw_dir),
         "1" if args.self_check else "0", str(tree / "backend"),
         json.dumps({url: [rel, cl] for url, (rel, cl) in _RAW_FILES.items()}),
         json.dumps([[name, mod, cls, files]
                     for name, (mod, cls, files) in _SOURCES.items()])],
        capture_output=True, text=True)
    if proc.returncode != 0:
        sys.stderr.write(proc.stderr)
        print("replay subprocess failed", file=sys.stderr)
        sys.exit(2)

    lines = [json.loads(l) for l in proc.stdout.splitlines() if l.strip()]
    url_by_rel = {rel: url for url, (rel, _cl) in _RAW_FILES.items()}
    differ = 0
    total = 0
    for j in lines:
        for f in j["files"]:
            raw = raws[url_by_rel[f["path"]]]
            total += 1
            same = (f["sha256"] is not None and f["bytes"] == len(raw)
                    and f["sha256"] == _sha256(raw))
            f["equals_raw"] = same
            if not same:
                differ += 1
            extra = [e for e in j["dir_entries"]
                     if e not in [x["path"] for x in j["files"]]]
            print(f"{j['source']}/{f['path']}: bytes={f['bytes']} "
                  f"sha256={(f['sha256'] or '')[:16]} equals_raw={same} "
                  f"peak={j['peak_bytes'] / 1048576:.1f}MiB "
                  f"secs={j['seconds']} extra={extra}"
                  + (f" error={j['error']}" if j["error"] else ""))

    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(
            "\n".join(json.dumps(j) for j in lines) + "\n", encoding="utf-8")
    if differ:
        print(f"GATE: FAIL ({differ} of {total} files differ)")
        sys.exit(1)
    print(f"GATE: OK ({total} files)")


def _read_jsonl(path):
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                yield json.loads(line)


if __name__ == "__main__":
    main()
