#!/usr/bin/env python3
"""公共后缀表(PSL)更新检查(#994)。

把 https://publicsuffix.org/list/public_suffix_list.dat 的新版下载到
临时位置,与仓内 backend/ipdb/_data/public_suffix_list.dat 对比,打印
新旧版本行、ICANN/PRIVATE 规则数差、新增/删除规则的可审摘要。
**只打印,不覆盖仓内文件**——是否换文件由人手工决定;换文件必须是有意
的一次提交,并同步改 backend/tests/core/test_psl.py 的两处钉子
(`_EXPECTED_VERSION` 版本钉与 `test_rule_counts_pinned` 规则数钉)。

用法:
    python scripts/psl_update_check.py            # 下载新版到临时文件再对比(需外网)
    python scripts/psl_update_check.py --new PATH # 对比已在本地的新文件(离线)
    python scripts/psl_update_check.py --help

计数数法与 backend/tests/core/test_psl.py `test_rule_counts_pinned` 一致:
段标记(BEGIN/END ICANN/PRIVATE DOMAINS)之间的非注释非空行,取行首 token。
许可:PSL 文件为 Mozilla Public License 2.0(文件头自带声明),逐字节
原样分发;只从 publicsuffix.org 取原文件。
"""
from __future__ import annotations

import argparse
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

PSL_URL = "https://publicsuffix.org/list/public_suffix_list.dat"
REPO_PSL = Path(__file__).resolve().parent.parent / "backend" / "ipdb" / "_data" / "public_suffix_list.dat"
SECTIONS = ("ICANN", "PRIVATE")


@dataclass
class Parsed:
    """一段 PSL 文件的解析结果:版本行 + 各段规则集合。"""

    version: str = ""
    rules: dict[str, set[str]] = field(default_factory=lambda: {s: set() for s in SECTIONS})

    @property
    def counts(self) -> dict[str, int]:
        return {s: len(self.rules[s]) for s in SECTIONS}


@dataclass
class Diff:
    """新旧两份 PSL 的差值。"""

    old_version: str
    new_version: str
    old_counts: dict[str, int]
    new_counts: dict[str, int]
    added: dict[str, set[str]]
    removed: dict[str, set[str]]

    @property
    def delta(self) -> dict[str, int]:
        return {s: self.new_counts[s] - self.old_counts[s] for s in SECTIONS}


def parse_psl(lines) -> Parsed:
    """按 test_psl.py 同数法数规则:段标记间非注释非空行的行首 token。"""
    parsed = Parsed()
    section = None
    for line in lines:
        line = line.strip()
        if not line:
            continue
        if line.startswith("//"):
            if "VERSION:" in line:
                parsed.version = line.split("VERSION:", 1)[1].strip()
            elif "BEGIN ICANN DOMAINS" in line:
                section = "ICANN"
            elif "BEGIN PRIVATE DOMAINS" in line:
                section = "PRIVATE"
            elif "END ICANN DOMAINS" in line or "END PRIVATE DOMAINS" in line:
                section = None
            continue
        if section is not None:
            parsed.rules[section].add(line.split()[0])
    return parsed


def diff_psl(old: Parsed, new: Parsed) -> Diff:
    return Diff(
        old_version=old.version,
        new_version=new.version,
        old_counts=old.counts,
        new_counts=new.counts,
        added={s: new.rules[s] - old.rules[s] for s in SECTIONS},
        removed={s: old.rules[s] - new.rules[s] for s in SECTIONS},
    )


def download(url: str) -> tuple[Path, Path]:
    """下载新版到临时目录,返回 (临时目录, 文件路径);调用方用完后删目录。

    curl 带 --max-time 与 --connect-timeout(#1193 终审 P2:无超时会挂死定时调用);
    绝不写仓内路径。
    """
    tmp_dir = Path(tempfile.mkdtemp(prefix="psl-update-"))
    tmp = tmp_dir / "public_suffix_list.dat"
    try:
        subprocess.run(
            ["curl", "-fsSL", "--connect-timeout", "15", "--max-time", "60",
             url, "-o", str(tmp)],
            check=True,
        )
    except BaseException:
        # 出错时调用方拿不到 tmp_dir(main 里还是 None),这里先删再抛,
        # 否则断网/超时这条最常见失败路径上临时目录留着(#1193 修批 P2-1)。
        shutil.rmtree(tmp_dir, ignore_errors=True)
        raise
    return tmp_dir, tmp


def print_report(d: Diff, sample_limit: int = 20) -> None:
    print(f"old version: {d.old_version}")
    print(f"new version: {d.new_version}")
    for s in SECTIONS:
        print(f"{s}: {d.old_counts[s]} -> {d.new_counts[s]} (delta {d.delta[s]:+d})")
        if d.added[s]:
            shown = sorted(d.added[s])[:sample_limit]
            print(f"  + {len(d.added[s])} added: {', '.join(shown)}"
                  + (" ..." if len(d.added[s]) > sample_limit else ""))
        if d.removed[s]:
            shown = sorted(d.removed[s])[:sample_limit]
            print(f"  - {len(d.removed[s])} removed: {', '.join(shown)}"
                  + (" ..." if len(d.removed[s]) > sample_limit else ""))
    if d.old_version != d.new_version or d.delta != {"ICANN": 0, "PRIVATE": 0}:
        # 钉子指名不指行号(#1193 终审 P2:test_psl.py 一改行号就漂)
        print("NOTE: 换仓内文件必须是有意的一次提交,并同步改 "
              "backend/tests/core/test_psl.py 的 `_EXPECTED_VERSION` 版本钉与 "
              "`test_rule_counts_pinned` 规则数钉。")
    print("仓内文件未被改动;是否更新由人决定。")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--new", metavar="PATH", help="本地已有新版文件(离线);缺省则联网下载")
    ap.add_argument("--url", default=PSL_URL, help=f"下载地址(缺省 {PSL_URL})")
    ap.add_argument("--old", metavar="PATH", default=str(REPO_PSL), help="仓内现行文件")
    args = ap.parse_args(argv)

    with open(args.old, encoding="utf-8") as fh:
        old = parse_psl(fh)
    tmp_dir = None
    try:
        if args.new:
            new_path = Path(args.new)
        else:
            tmp_dir, new_path = download(args.url)
        with open(new_path, encoding="utf-8") as fh:
            new = parse_psl(fh)
        print_report(diff_psl(old, new))
        return 0
    except Exception as exc:  # 下载/解析失败给非 0 退出码,不朝调用方抛栈(#1198 B)
        print(f"error: {exc}", file=sys.stderr)
        return 1
    finally:
        if tmp_dir is not None:  # 用完即删(注释说的就是这个,#1193 终审 P2)
            shutil.rmtree(tmp_dir, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
