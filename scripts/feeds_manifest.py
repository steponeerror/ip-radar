#!/usr/bin/env python3
"""ops/pipeline-core/feeds.txt 清单行格式的唯一解析模块。

行格式(亦见清单头注释):每行 `<URL> # <注解>`;`#` 分隔符两侧空白可有可无;
空行与 `#` 开头的行是注释;注解首词 = 标源名(`[a-z0-9_]{1,32}`,异形/超长
→ "-");注解里 `+` 后跟合法源名 = 共用同一地址的附加源名;`@` 开头的词 =
声明文件路径。本文件是这份格式的唯一主人——lib.sh::extract_feed_urls、
add-lift.mjs、同步门测试都只做包装,不要再各写一份解析规则。四个调用方:
lib.sh extract_feed_urls(U2a 起)、ops/agent-v2/add-lift.mjs countManifestRows、
backend tests/source_infra/test_feeds_manifest_sync.py、本模块测试。
历史缘由(为什么事实层从扫描退役为清单)见
docs/reports/2026-12-25-batch-day2/design-card3-feeds-parser.md 第 2 节。

命令行:feeds_manifest.py [--manifest <路径>] {urls|tsv|count}
  urls   地址去重排序(= 旧 extract_feed_urls 缺省模式)
  tsv    「地址\t首源名」去重排序(= 旧 extract_feed_urls -t)
  count  数据行条数,不去重
输出逐行带换行,空结果不输出任何字节;按 UTF-8 写,不经 locale(排序是
Python 字符串排序,与 shell locale 无关)。清单读不到 → stderr 一行 + 退 2。

刻意不用 csv / configparser / tomllib:分隔符不固定,且行格式要原样保留。
"""

from __future__ import annotations

import re
import sys
from pathlib import Path
from typing import NamedTuple

REPO_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_MANIFEST = REPO_ROOT / "ops" / "pipeline-core" / "feeds.txt"

_SEP_RE = re.compile(r" *# *")  # 与 lib.sh 旧 awk 的 -F' *# *' 同形
_HEAD_RE = re.compile(r"[a-z0-9_]*")  # 注解开头连续的合法字符
_NAME_RE = re.compile(r"[a-z0-9_]{1,32}")
NAME_MAX = 32


class Row(NamedTuple):
    lineno: int
    url: str  # 探测地址
    name: str  # 首源名;解析不出就是 "-"
    names: tuple[str, ...]  # 全部合法源名 = 首名(合法时)+ "+" 后面的名
    declared: str | None  # 注解里以 @ 开头的那一段去掉 @;没有就是 None


def _annotation_words(annotation: str) -> list[str]:
    """注解里第一个左括号之前的部分,按空白切词(括号之后只给人看)。"""
    head = annotation.split("(", 1)[0]
    return head.split()


def parse(text: str) -> list[Row]:
    rows: list[Row] = []
    for lineno, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = _SEP_RE.split(line, maxsplit=1)
        url = parts[0].split()[0] if parts[0].split() else ""
        annotation = parts[1] if len(parts) > 1 else ""

        head = _HEAD_RE.match(annotation).group(0)  # type: ignore[union-attr]
        name = head if 1 <= len(head) <= NAME_MAX else "-"

        names: list[str] = []
        declared: str | None = None
        words = _annotation_words(annotation)
        for i, word in enumerate(words):
            if word == "+" and i + 1 < len(words) and _NAME_RE.fullmatch(words[i + 1]):
                names.append(words[i + 1])
            elif word.startswith("+") and _NAME_RE.fullmatch(word[1:]):
                names.append(word[1:])
            elif word.startswith("@") and declared is None:
                declared = word[1:]
        if name != "-":
            names.insert(0, name)
        rows.append(Row(lineno=lineno, url=url, name=name, names=tuple(names), declared=declared))
    return rows


def urls(rows: list[Row]) -> list[str]:
    return sorted({row.url for row in rows if row.url})


def tsv(rows: list[Row]) -> list[str]:
    return sorted({f"{row.url}\t{row.name}" for row in rows if row.url})


def count(rows: list[Row]) -> int:
    return len(rows)


def main(argv: list[str]) -> int:
    manifest = DEFAULT_MANIFEST
    mode: str | None = None
    args = list(argv)
    rest: list[str] = []
    while args:
        arg = args.pop(0)
        if arg == "--manifest":
            if not args:
                print("feeds_manifest.py: --manifest 需要一个路径", file=sys.stderr)
                return 2
            manifest = Path(args.pop(0))
        elif mode is None:
            mode = arg
        else:
            rest.append(arg)
    if mode not in ("urls", "tsv", "count") or rest:
        print("用法: feeds_manifest.py [--manifest <路径>] {urls|tsv|count}", file=sys.stderr)
        return 2
    try:
        text = manifest.read_text(encoding="utf-8")
    except OSError as exc:
        print(f"feeds_manifest.py: 清单读不到: {exc}", file=sys.stderr)
        return 2
    rows = parse(text)
    if mode == "urls":
        out = "".join(line + "\n" for line in urls(rows))
    elif mode == "tsv":
        out = "".join(line + "\n" for line in tsv(rows))
    else:
        out = f"{count(rows)}\n"
    sys.stdout.buffer.write(out.encode("utf-8"))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
