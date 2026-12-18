#!/usr/bin/env python3
"""sync_github_about.py — 同步 GitHub 仓库简介(About)里的源数字(#1378)。

问题:加源、撤源后,README 等仓内文档由 check_source_counts.py 闸管住,
但 GitHub 仓库页 About 是仓外对象(ADR 0018:不做机器闸),数字会漂。
本脚本只做一件事:按登记好的句式,把 About 里的数字替换成现读数。

用法(仓根):
- python3 scripts/sync_github_about.py            # 只打印,不写
- python3 scripts/sync_github_about.py --apply    # 真改(gh repo edit)

退出码:0 = 已一致或已改好;1 = 子进程失败(读数 / gh);3 = 现文案一句
句式都没命中(文案被改过),提示手工改。合并收尾由 scripts/merge_pr.py
的 _merged_pull 以 --apply 调用(失败只跳过,不影响合并退出码)。

仓内文档数字闸仍归 check_source_counts.py;本脚本不碰仓内文件。
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent

# 句式登记(一处登记,#1378):每条 = (正则, 数字键说明)。只替换数字,
# 不改其他文字——About 文案本身归所有者,数字归读数脚本。
_PATTERNS: list[tuple[str, tuple[str, ...]]] = [
    (r"from (\d+) public intel sources", ("public_total",)),
    (r"(\d+)/(\d+) need no API key", ("keyless_public", "public_total")),
]


def _run(cmd: list[str], cwd: Path | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, cwd=cwd, capture_output=True, text=True)


def repo_slug() -> str:
    """从 origin remote 推 owner/name;失败或解析不出回空串(调用方退 1)。"""
    r = _run(["git", "remote", "get-url", "origin"], cwd=REPO)
    if r.returncode != 0:
        return ""
    url = r.stdout.strip()
    m = re.search(r"[:/]([^/:]+/[^/]+?)(?:\.git)?$", url)
    return m.group(1) if m else ""


def rewrite(description: str, counts: dict) -> tuple[str | None, list[str]]:
    """纯函数:按登记句式替换数字。

    返回(新文案, 逐条改动说明);一句都没命中返回 (None, [])。
    数字已一致时新文案 == 原文案,改动说明为空(调用方据此报「已一致」)。
    """
    new = description
    changes: list[str] = []
    matched = False

    def sub(m: re.Match, keys: tuple[str, ...]) -> str:
        parts: list[str] = []
        changed: list[str] = []
        for g, key in zip(m.groups(), keys):
            want = counts.get(key)
            if want is None:
                # 一审 P3-2:读数缺键不得静默算「已一致」(无证据即无话)
                raise KeyError(f"读数缺键:{key}")
            if str(want) == g:
                parts.append(g)
            else:
                parts.append(str(want))
                changed.append(f"{g}→{want}({key})")
        nonlocal matched
        matched = True
        if not changed:
            return m.group(0)
        # 一句一条改动说明,不改其他文字
        changes.append(" ".join(changed))
        # 保留句式骨架:一审 P3-2 改按 m.start(i)/m.end(i) 切片重建,
        # 不再靠「匹配串内 replace 第一次出现」的数据约束。
        text = m.group(0)
        out_parts: list[str] = []
        last = 0
        for i, (g, p) in enumerate(zip(m.groups(), parts), start=1):
            if g == p:
                continue
            out_parts.append(text[last:m.start(i) - m.start(0)])
            out_parts.append(p)
            last = m.end(i) - m.start(0)
        out_parts.append(text[last:])
        out = "".join(out_parts)
        return out

    for pattern, keys in _PATTERNS:
        new = re.sub(pattern, lambda m: sub(m, keys), new)
    if not matched:
        return None, []
    return new, changes


def main() -> int:
    ap = argparse.ArgumentParser(description="同步 GitHub About 里的源数字(#1378)")
    ap.add_argument("--apply", action="store_true", help="真改(缺省只打印)")
    ap.add_argument("--repo", default="", help="owner/name(缺省从 origin 推)")
    args = ap.parse_args()

    # 读数(check_source_counts.py --json)
    r = _run(["python3", str(REPO / "scripts" / "check_source_counts.py"), "--json"], cwd=REPO)
    if r.returncode != 0:
        print(f"读数失败(check_source_counts.py):{(r.stderr or r.stdout or '').strip()[:300]}")
        return 1
    counts = json.loads(r.stdout)
    print(f"现读数:公开源 {counts['public_total']} / 免钥 {counts['keyless_public']}")

    slug = args.repo or repo_slug()
    if not slug:
        print("推不出仓名(git remote get-url origin 失败或格式不认识),用 --repo owner/name 指定。")
        return 1

    v = _run(["gh", "repo", "view", slug, "--json", "description"], cwd=REPO)
    if v.returncode != 0:
        print(f"读简介失败(gh repo view):{(v.stderr or '').strip()[:300]}")
        return 1
    desc = json.loads(v.stdout).get("description") or ""
    print(f"当前简介:{desc}")

    new, changes = rewrite(desc, counts)
    if new is None:
        print("现文案里没有登记句式(可能被改过)。现读数和当前简介都在上面,请手工改 About。")
        return 3
    if not changes:
        print("已一致(About 数字与现读数相同)。")
        return 0

    print(f"将改成:{new}")
    for c in changes:
        print(f"  {c}")
    if not args.apply:
        print("缺省只打印。要真改加 --apply。")
        return 0
    e = _run(["gh", "repo", "edit", slug, "--description", new], cwd=REPO)
    if e.returncode != 0:
        print(f"gh repo edit 失败:{(e.stderr or '').strip()[:300]}")
        return 1
    print("About 已更新。")
    return 0


if __name__ == "__main__":
    sys.exit(main())
