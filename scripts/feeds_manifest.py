#!/usr/bin/env python3
"""ops/pipeline-core/feeds.txt 清单行格式的唯一解析模块。

行格式(亦见清单头注释):每行 `<URL> # <注解>`;`#` 分隔符两侧空白可有可无;
空行与 `#` 开头的行是注释;注解先截到首个异形字符,再按 `[a-z0-9_]{1,32}` 判首词
= 标源名(超长 / 为空 → "-",如 `name-extra` → `name`、`Cloud_Ranges` → "-");注解里 `+` 后跟合法源名 = 共用同一地址的附加源名;`@` 开头的词 = 声明文件里写的下载地址
(`@<声明地址>`;清单地址与它不同时才写,即 301 之后的落点)。本文件是这份
格式的唯一主人——lib.sh::extract_feed_urls、add-lift.mjs、同步门测试都只做
包装,不要再各写一份解析规则。四个调用方:lib.sh extract_feed_urls(U2a 起)、
ops/agent-v2/add-lift.mjs countManifestRows、backend
tests/source_infra/test_feeds_manifest_sync.py(直接调本模块的 `parse` 和
`problems`)、本模块测试。
历史缘由(为什么事实层从扫描退役为清单)见
docs/reports/2026-12-25-batch-day2/design-card3-feeds-parser.md 第 2 节。

校验规则(load_declared / problems,卡 3 U3 起):七种 kind——
  shape-name(行解析不出源名)/ shape-blank(纯空白行)/ unlisted(登记源
  不在清单也不在豁免表)/ exempt-unknown(豁免表幽灵)/ unregistered(清单
  源名不是登记源)/ declared-missing(声明源缺行)/ declared-url-mismatch
  (清单地址与声明不符,可用 @ 段写明)。规则只在同步门 pytest
  (backend/tests/source_infra/test_feeds_manifest_sync.py)里跑,命令行没有
  入口(裁决 Q14);登记表由调用方传入,本模块不 import ipdb。

命令行:feeds_manifest.py {urls|tsv|count} [--manifest <路径>]
  (子命令在前,`--manifest` 在后;放在子命令之前会退 2)
  urls   地址去重排序(= 旧 extract_feed_urls 缺省模式)
  tsv    「地址\t首源名」去重排序(= 旧 extract_feed_urls -t)
  count  数据行条数,不去重
`--manifest` 要写在子命令之后(三个调用方都这么放:lib.sh 的 `tsv --manifest`、
add-lift 的 `count --manifest`、测试的 `urls --manifest`);放在子命令之前
argparse 直接报用法并退 2(#2025 评审 P1-1 钉死这一契约,有测试)。
输出逐行带换行,空结果不输出任何字节;按 UTF-8 写,不经 locale(排序是
Python 字符串排序,与 shell locale 无关)。清单读不到 → stderr 一行 + 退 2。

刻意不用 csv / configparser / tomllib:分隔符不固定,且行格式要原样保留。
CLI 参数解析用标准库 argparse(#2025 评审 P1-1,现成实现闸门)。
"""

from __future__ import annotations

import argparse
import dataclasses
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

# 校验规则的种类与出报顺序(见模块 docstring「校验规则」段)。
KIND_ORDER = (
    "shape-name", "shape-blank", "unlisted", "exempt-unknown",
    "unregistered", "declared-missing", "declared-url-mismatch",
)


@dataclasses.dataclass(frozen=True)
class Declared:
    name: str
    url: str
    path: str  # 声明文件路径,报错时指路用


@dataclasses.dataclass(frozen=True)
class Problem:
    kind: str
    lineno: int | None  # 和某一行有关的规则填行号,其余 None
    message: str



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


def load_declared(declarations_dir: Path) -> list[Declared]:
    """声明目录 → 带 url 的声明源清单,按 name 排序(读法从原声明源补行
    工具搬来,2026-12-26 卡 3 U3 删该工具;出错改抛 ValueError 不再是
    SystemExit:本函数是被 pytest 调的库函数)。"""
    import yaml  # 函数体内 import:模块命令行入口保持只依赖标准库(D4)

    if not declarations_dir.is_dir():
        return []
    out: list[Declared] = []
    for path in sorted(declarations_dir.glob("*.yaml")):  # 只认 .yaml,同 REPO_DECL_SUFFIXES
        try:
            doc = yaml.safe_load(path.read_text(encoding="utf-8"))
        except yaml.YAMLError as e:
            raise ValueError(f"{path.name}: YAML 语法错误: {e}")
        if not isinstance(doc, dict):
            raise ValueError(f"{path.name}: 顶层不是映射")
        name = doc.get("name")
        url = doc.get("url")
        if not isinstance(name, str) or not name:
            raise ValueError(f"{path.name}: 缺 name 或非字符串")
        if not isinstance(url, str) or not url:
            continue   # 不带 url 的声明不进探测清单(清单只收数据端点)
        out.append(Declared(name=name, url=url, path=str(path)))
    out.sort(key=lambda d: d.name)
    return out


def problems(
    text: str,
    *,
    declared=(),
    registered=None,
    exempt=None,
) -> list[Problem]:
    """七条校验规则对清单全文跑一遍,按 KIND_ORDER 返回问题。

    registered / exempt 不传(None)= 调用方没给登记表 / 豁免表,对应的
    unlisted / unregistered / exempt-unknown 规则直接跳过(单测只测某一条
    规则时不被别的表缺省误报);给了空集合 = 表就是空的,规则照跑。

    三个口径(卡 3 U3 自定 D1–D3):
    - 「在清单里」只看首源名 row.name;+ 后面的名字只参加 unregistered。
    - 一个根因只报一条:已被 declared-missing 报的源名不再报 unlisted。
    - 豁免表对声明源同样生效(豁免 = 登记了但不进清单)。
    """
    rows = parse(text)
    declared = list(declared)
    registered = None if registered is None else set(registered)
    exempt = None if exempt is None else set(exempt)
    lines = text.splitlines()

    # 首源名 → 行号列表(declared-missing / url-mismatch 的比对基准)。
    by_name: dict[str, list] = {}
    for row in rows:
        if row.name != "-":
            by_name.setdefault(row.name, []).append(row)

    found: list[Problem] = []
    for row in rows:
        if row.name == "-":
            found.append(Problem(
                "shape-name", row.lineno,
                f"这一行解析不出源名:{lines[row.lineno - 1]!r};"
                "补法:在行内 # 后写源名([a-z0-9_],1 到 32 个字符,# 与源名之间用空格)"))
    for lineno, raw in enumerate(lines, start=1):
        if raw != "" and raw.strip() == "":
            found.append(Problem(
                "shape-blank", lineno,
                f"纯空白行:{raw!r};删掉它"))

    # D2(一个根因只报一条)只压「整份清单里彻底不出现」的名字:那类名
    # declared-missing 的报错带可粘贴的行,unlisted 的泛泛补法是同一问题说
    # 两遍。只出现在 + 里的名字(D1:探不到)仍要报 unlisted。
    absent_missing = {d.name for d in declared if not any(d.name in row.names for row in rows)}
    if registered is not None:
        exempt_set = exempt if exempt is not None else set()
        for name in sorted(registered - exempt_set - set(by_name) - absent_missing):
            found.append(Problem(
                "unlisted", None,
                f"登记源 {name} 不在探测清单,也不在豁免表;补法:在清单加一行"
                f"「<URL> # {name}」(匿名探不到就在 EXEMPT 表登记并写原因)"))
    # exempt-unknown 相对登记表定义;调用方没给 registered 时该规则无基准,
    # 与 unlisted / unregistered 同口径跳过(None = 跳过)。
    if exempt is not None and registered is not None:
        for name in sorted(exempt - registered):
            found.append(Problem(
                "exempt-unknown", None,
                f"豁免表里的 {name} 不是登记源(源已改名或撤掉?);从 EXEMPT 删掉这一条"))
    if registered is not None:
        for row in rows:
            for name in sorted(set(row.names) - registered):
                found.append(Problem(
                    "unregistered", row.lineno,
                    f"第 {row.lineno} 行的源名 {name} 不是登记源:{lines[row.lineno - 1]!r};"
                    "补法:撤源后删掉这一行,或改成现在的源名"))
    for d in sorted(declared, key=lambda d: d.name):
        if exempt is not None and d.name in exempt:
            continue  # D3:豁免表里的声明源不要求在清单
        if d.name not in by_name:
            found.append(Problem(
                "declared-missing", None,
                f"缺行:{d.name}(声明文件 {d.path});在清单加这一行:\n{d.url} # {d.name}"))
        else:
            for row in by_name[d.name]:
                if row.url != d.url and row.declared != d.url:
                    found.append(Problem(
                        "declared-url-mismatch", row.lineno,
                        f"第 {row.lineno} 行地址与声明不符:{d.name} 的声明文件 {d.path}"
                        f" 写的是 {d.url},清单写的是 {row.url}。清单地址就是探测落点时,"
                        f"在注解里加「@{d.url}」:\n{row.url} # {d.name} @{d.url}"))

    rank = {kind: i for i, kind in enumerate(KIND_ORDER)}
    found.sort(key=lambda p: (rank[p.kind],
                              p.lineno if p.lineno is not None else 0))
    return found


def _build_parser() -> argparse.ArgumentParser:
    # 现成实现闸门(#2025 评审 P1-1):CLI 解析交给标准库 argparse,不再手写循环。
    # 公共 parent parser 挂 --manifest,三个子命令共用。
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST,
                        metavar="<路径>", help="清单路径(缺省 ops/pipeline-core/feeds.txt)")
    parser = argparse.ArgumentParser(
        prog="feeds_manifest.py",
        description="ops/pipeline-core/feeds.txt 清单行格式的唯一解析模块",
    )
    sub = parser.add_subparsers(dest="mode", required=True, metavar="{urls|tsv|count}")
    sub.add_parser("urls", parents=[common], help="地址去重排序(= 旧 extract_feed_urls 缺省模式)")
    sub.add_parser("tsv", parents=[common], help="「地址\\t首源名」去重排序(= 旧 extract_feed_urls -t)")
    sub.add_parser("count", parents=[common], help="数据行条数,不去重")
    return parser


def main(argv: list[str]) -> int:
    ns = _build_parser().parse_args(argv)  # 用法错:argparse 自己 stderr 报用法并退 2
    manifest: Path = ns.manifest
    mode: str = ns.mode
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
