#!/usr/bin/env python3
"""改 PR 正文的唯一入口:REST PATCH,整份替换,写完回读核对。

用法:
  pr_body_set.py <PR 号> <正文文件> [--repo <主仓根>] [--dry-run]

为什么有它(2026-12-25 correct 技能,错类「`gh pr edit` 静默失败」):`gh pr edit` 在本仓撞
GitHub classic Projects 的 GraphQL 弃用 bug,exit 1 且正文不动——2026-11-01 首踩,到 12-21
至少 18 次(docs/agents/tool-pitfalls.md 同名行)。每次都是代理照抄 gh 的惯用命令,撞墙后
再翻踩坑表抄 REST 写法。这里把 REST 写法做成一条有名字的命令,代理不再需要记 curl 细节。

- 整份替换,不是追加:调用方先 `gh pr view N --json body --jq .body` 取旧正文,在它上面改,
  再整份交给本脚本(2026-12-21 实现者给 #1693 改正文时把整份覆盖掉,靠 /tmp 备份才找回)。
- 正文走 `--input` JSON(不依赖 gh 的 `-F body=@文件` 读文件语义,老版本 gh 也一样)。
- 写完回读:PATCH 的响应里带新正文,与文件逐字比对(只归一化换行),不一致退 1——不让
  「以为改了、其实没改」再发生。
- 空正文文件退 2:没有正文可交,多半是文件路径写错。

只读 git / gh,只写 stdout / stderr 和一个用完即删的临时文件。与 cwd 无关(--repo 缺省 = 本文件上两级)。
"""
import argparse
import json
import pathlib
import subprocess
import sys
import tempfile

DEFAULT_REPO = pathlib.Path(__file__).resolve().parent.parent


def gh(repo, *args):
    return subprocess.run(["gh", *args], capture_output=True, text=True, cwd=str(repo))


def _norm(s: str) -> str:
    return s.replace("\r\n", "\n").rstrip()


def build_patch(owner_repo: str, pr: int, body: str, tmpdir) -> str:
    """把正文包成 {"body": 全文} 的 JSON 文件,返回路径(调用方负责删)。"""
    f = pathlib.Path(tmpdir) / f"pr-{pr}-body.json"
    f.write_text(json.dumps({"body": body}, ensure_ascii=False), encoding="utf-8")
    return str(f)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("pr", type=int)
    ap.add_argument("body_file")
    ap.add_argument("--repo", default=str(DEFAULT_REPO), help="主仓根(缺省 = 本文件上两级)")
    ap.add_argument("--dry-run", action="store_true", help="只打印将执行的 gh 命令,不发请求")
    a = ap.parse_args()
    repo = pathlib.Path(a.repo)

    body = pathlib.Path(a.body_file).read_text(encoding="utf-8")
    if not body.strip():
        print(f"正文文件为空:{a.body_file}(路径写错,或还没写内容)", file=sys.stderr)
        sys.exit(2)

    r = gh(repo, "repo", "view", "--json", "nameWithOwner", "--jq", ".nameWithOwner")
    if r.returncode != 0 or not r.stdout.strip():
        print(f"gh repo view 失败(要在主仓根跑,不要在 docs/ 里):{r.stderr.strip()}", file=sys.stderr)
        sys.exit(2)
    owner_repo = r.stdout.strip()
    endpoint = f"repos/{owner_repo}/pulls/{a.pr}"

    with tempfile.TemporaryDirectory(prefix="pr-body-") as tmp:
        payload = build_patch(owner_repo, a.pr, body, tmp)
        cmd = ["gh", "api", "-X", "PATCH", endpoint, "--input", payload]
        if a.dry_run:
            print(" ".join(cmd), f"(正文 {len(body)} 字符,未发送)")
            return
        r = gh(repo, *cmd[1:])
    if r.returncode != 0:
        print(f"PATCH {endpoint} 失败:{r.stderr.strip()}", file=sys.stderr)
        sys.exit(1)
    try:
        got = json.loads(r.stdout).get("body", "")
    except json.JSONDecodeError:
        print(f"PATCH {endpoint} 的响应不是 JSON,无法回读核对:{r.stdout[:200]}", file=sys.stderr)
        sys.exit(1)
    if _norm(got) != _norm(body):
        print(f"PATCH {endpoint} 成功但回读正文与文件不一致(响应 {len(got)} 字符 / 文件 {len(body)} 字符),"
              f"请 gh pr view {a.pr} 看一眼", file=sys.stderr)
        sys.exit(1)
    print(f"ok: PR #{a.pr} 正文已更新并回读核对({len(body)} 字符)")


if __name__ == "__main__":
    main()
