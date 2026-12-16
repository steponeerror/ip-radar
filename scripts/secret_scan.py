#!/usr/bin/env python3
"""密钥扫描(#1185):防密钥入库,本机钩子(--staged)与 CI(--tracked)共用。

只用标准库。命中退出 1,输出不含值的任何字符;用法/git 失败退出 2。
行内豁免:该行含「密钥扫描豁免」即放行(仅该行),照禁词闸「禁词引用」(#308)的用法。
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys

EXEMPT_MARK = "密钥扫描豁免"
MAX_BINARY_PEEK = 8000
MAX_FILE_BYTES = 5 * 1024 * 1024

# 规则表(任务书 §4 起点,原样采用)
RULES: list[tuple[str, re.Pattern[str]]] = [
    ("aws_access_key_id", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("github_token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36}\b")),
    ("github_fine_grained_pat", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{22,}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b")),
    ("private_key_block", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY( BLOCK)?-----")),
    ("sk_prefix_key", re.compile(r"\bsk-[A-Za-z0-9_-]{20,}")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    (
        "jwt",
        re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,}"),
    ),
    ("webhook_url", re.compile(r"https://hooks\.slack\.com/services/T[A-Za-z0-9_/]+")),
    (
        "webhook_url",
        re.compile(r"https://discord(?:app)?\.com/api/webhooks/[0-9]+/[A-Za-z0-9_-]+"),
    ),
    ("telegram_bot_token", re.compile(r"\b[0-9]{8,10}:[A-Za-z0-9_-]{35}\b")),
    ("zhipu_style_key", re.compile(r"\b[0-9a-f]{32}\.[A-Za-z0-9]{16}\b")),
]

ENV_SECRET_RE = re.compile(
    r"^\s*(?:export\s+)?"
    r"[A-Za-z0-9_]*(?:KEY|TOKEN|SECRET|PASSWORD|PASSWD|WEBHOOK)[A-Za-z0-9_]*"
    r"\s*[:=]\s*(\S+)",
    re.IGNORECASE,
)


def _git(*args: str) -> str:
    proc = subprocess.run(
        ["git", "-c", "core.quotePath=false", *args],
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        sys.stderr.write(proc.stderr)
        sys.exit(2)
    return proc.stdout


def _is_env_path(path: str) -> bool:
    name = path.rsplit("/", 1)[-1]
    return name.startswith(".env") or name.endswith(".env")


def _is_env_secret(line: str) -> bool:
    m = ENV_SECRET_RE.match(line)
    if not m:
        return False
    value = m.group(1).strip()
    # 空引号不算(模板行 KEY= / KEY="" / KEY='' 放行)
    if value in ('""', "''"):
        return False
    return bool(value.strip("\"'"))


def scan_line(path: str, lineno: int, line: str) -> list[tuple[str, int]]:
    """返回 [(规则名, 命中值长度)],不含值本身。"""
    if EXEMPT_MARK in line:
        return []
    found = []
    for name, rx in RULES:
        m = rx.search(line)
        if m:
            found.append((name, len(m.group(0))))
    if _is_env_path(path) and _is_env_secret(line):
        found.append(("env_secret_assignment", 0))
    return found


def _iter_staged_lines():
    diff = _git("diff", "--cached", "-U0", "--no-color")
    path = ""
    new_ln = 0
    for raw in diff.splitlines():
        if raw.startswith("+++ b/"):
            path = raw[6:]
        elif raw.startswith("@@"):
            m = re.match(r"@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@", raw)
            if m:
                new_ln = int(m.group(1))
        elif raw.startswith("+") and not raw.startswith("+++"):
            yield path, new_ln, raw[1:]
            new_ln += 1


def _iter_tracked_files():
    out = _git("ls-files", "-z")
    for name in out.split("\0"):
        if name:
            yield name


def _read_text(path: str) -> str | None:
    try:
        with open(path, "rb") as fh:
            head = fh.read(MAX_BINARY_PEEK)
        if b"\0" in head:
            return None
        if len(head) >= MAX_FILE_BYTES:
            return None
        with open(path, "rb") as fh:
            data = fh.read(MAX_FILE_BYTES + 1)
        if b"\0" in head or len(data) > MAX_FILE_BYTES:
            return None
        return data.decode("utf-8", errors="replace")
    except OSError:
        return None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="secret scan (#1185)")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--staged", action="store_true", help="scan staged added lines")
    mode.add_argument("--tracked", action="store_true", help="scan all tracked files")
    args = parser.parse_args(argv)

    hits: list[tuple[str, int, str, int]] = []
    skipped = 0

    if args.staged:
        for path, lineno, line in _iter_staged_lines():
            for name, n in scan_line(path, lineno, line):
                hits.append((path, lineno, name, n))
    else:
        for path in _iter_tracked_files():
            text = _read_text(path)
            if text is None:
                # 评审 P2-1:被跳过的文件(二进制头或超过 5 MB)只报个数,没人知道漏了哪些;
                # 逐个往 stderr 报一行路径(stderr 不参与命中退出码,也不含值本身)。
                print(f"跳过(二进制头/超过上限): {path}", file=sys.stderr)
                skipped += 1
                continue
            for i, line in enumerate(text.splitlines(), start=1):
                for name, n in scan_line(path, i, line):
                    hits.append((path, i, name, n))

    for path, lineno, name, n in hits:
        print(f"{path}:{lineno} [{name}] 长度 {n}")
    print(f"扫描完成:命中 {len(hits)} 处,跳过(二进制/超限)文件 {skipped} 个")
    if hits:
        print("处理办法:真密钥请从提交里拿掉,并到服务商后台作废;")
        print("测试里的假值请在该行加注释「密钥扫描豁免: 理由」放行。")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
