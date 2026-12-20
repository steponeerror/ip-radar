#!/usr/bin/env python3
"""cdn_edge_share.py — 候选情报源文件里落在 CDN 边缘网段的 IPv4 地址占比(#1491)。

用法:
    python3 scripts/cdn_edge_share.py <候选文件> [--edges <路径>] [--column ip]

候选文件两种格式,按第一行自动判:
  - CSV(首行含逗号且含列名子串):取 --column 指定的列(缺省 ``ip``);
    表头子串含列名但 DictReader 实无该字段时报错退 1(错误串在 stderr),表头不含列名子串时按纯文本
    解析(整份解析不出地址 → 「没量到」退 1,#1534 评审 P1-1);
  - 纯文本:每行一个 IP,# 开头为注释。
地址按行计、不去重(P3-1,判例 182 个命中行地址互不重复,判例数不受影响)。
文件里 IPv6 行不计入分母也不计入分子,单独报一条条数(占比按 IPv4 单独地址算,
#1491 工单口径);解析不出地址的行(CIDR 行、域名、空壳列值等)计入跳过数并打印,
CIDR 行不展开、单独点名条数(#1534 评审 P1-1:静默归零违反「无证据即无话」)。

网段数据只读 cdn_edges 源下载的中间文件(Cloudflare / CloudFront / Fastly 三家,
缺省 <仓库根>/backend/data/cdn_edges.csv,--edges 可指别的路径;工作树里缺省路径
没有这份文件,用 --edges 指向主检出)。文件不存在、候选文件不存在或读不出、候选
文件里没解析出 IPv4 地址,都打「没量到」并以退出码 1 结束——不猜、不用别的源的
数据库顶替(#1491 工单规定)。

这是加源技能的知情项体检,不是收录门槛:占比高本身不挡收录,超 1% 在工单里写明
占比、来源与量测日期即可(所有者 2026-12-19 裁决,判例 #1483 webattack 6.4%;
出处 docs/reports/2026-12-19-1433-second-edge-intel/rulings-2026-12-19.md)。

输出:三家各多少、合计多少、占比;退出码 0,「没量到」或候选文件读不出时退 1。
"""
from __future__ import annotations

import argparse
import csv
import ipaddress
import sys
from typing import Iterator
from collections import Counter
from datetime import datetime
from pathlib import Path

DEFAULT_EDGES = Path(__file__).resolve().parent.parent / "backend" / "data" / "cdn_edges.csv"


def load_edges(path: Path) -> list[tuple[ipaddress.IPv4Network, str]]:
    """读 cdn_edges.csv → [(v4 网段, 厂商名)];文件缺失/无 v4 行由调用方报「没量到」。"""
    rows: list[tuple[ipaddress.IPv4Network, str]] = []
    with path.open(newline="") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            cidr, _, name = line.partition(",")
            net = ipaddress.ip_network(cidr)
            if net.version == 4:
                rows.append((net, name.strip()))
    return rows


def candidate_ips(
    path: Path, column: str
) -> tuple[list[ipaddress.IPv4Address], int, int, int]:
    """读候选文件 → ([v4 地址], v6 行数, 跳过行数, 其中 CIDR 行数)。CSV 判据:首行含逗号且像表头。"""
    path = Path(path)
    first = path.open().readline().strip()
    use_csv = "," in first and column in first
    v4: list[ipaddress.IPv4Address] = []
    v6 = 0
    skipped = 0
    cidr = 0
    rows: Iterator[dict] | Iterator[str]
    if use_csv:
        fh = path.open(newline="")
        reader = csv.DictReader(fh)
        if reader.fieldnames is None or column not in reader.fieldnames:
            fh.close()
            raise SystemExit(f"错误:候选文件没有列 {column!r}(--column 可改列名)")
        rows = ({"raw": row[column]} for row in reader)
    else:
        fh = path.open()
        rows = ({"raw": line} for line in fh)
    with fh:
        for row in rows:
            line = row["raw"].strip()
            if not line or line.startswith("#"):
                continue
            try:
                ip = ipaddress.ip_address(line.strip('"'))
            except ValueError:
                skipped += 1
                try:
                    ipaddress.ip_network(line.strip('"'), strict=False)
                    cidr += 1  # CIDR 行按 Phase 2 Plain IP/CIDR list 口径不展开(#1534 P1-1)
                except ValueError:
                    pass
                continue
            if ip.version == 4:
                v4.append(ip)
            else:
                v6 += 1
    return v4, v6, skipped, cidr


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("candidate", help="候选文件(IPv4 每行一个,或 CSV 指定列)")
    ap.add_argument("--edges", type=Path, default=DEFAULT_EDGES, help="cdn_edges.csv 路径")
    ap.add_argument("--column", default="ip", help="CSV 模式取哪一列(缺省 ip)")
    args = ap.parse_args(argv)

    if not args.edges.is_file():
        print(f"没量到:CDN 网段文件不存在 {args.edges}(用 --edges 指向主检出的 backend/data/cdn_edges.csv)")
        return 1
    edges = load_edges(args.edges)
    if not edges:
        print(f"没量到:{args.edges} 里没有 IPv4 网段")
        return 1
    mtime = datetime.fromtimestamp(args.edges.stat().st_mtime).strftime("%Y-%m-%d %H:%M")
    print(f"网段表:{args.edges}({len(edges)} 条 IPv4 网段,文件时间 {mtime})")

    try:
        v4, v6, skipped, cidr = candidate_ips(args.candidate, args.column)
    except OSError as exc:
        print(f"没量到:候选文件读不出 {args.candidate}({exc})")
        return 1
    if skipped and cidr:
        print(f"跳过 {skipped} 行(解析失败;其中 CIDR 行 {cidr} 条未展开)")
    elif skipped:
        print(f"跳过 {skipped} 行(解析失败)")
    total = len(v4)
    if total == 0:
        print(f"没量到:候选文件里没解析出 IPv4 地址(跳过 {skipped} 行)")
        return 1

    hits: Counter[str] = Counter()
    for ip in v4:
        for net, name in edges:
            if ip in net:
                hits[name] += 1
                break

    matched = sum(hits.values())
    share = matched / total if total else 0.0
    print(f"候选 IPv4 地址:{total}(另 {v6} 条 IPv6 不计)")
    for name in sorted(hits):
        print(f"  {name}: {hits[name]}")
    print(f"合计:{matched} / {total} = {share:.1%}")
    if matched and share > 0.01:
        print("占比超过 1%:属知情项不是门槛,在工单里写明占比、来源与量测日期(#1491)。")
    return 0


if __name__ == "__main__":
    sys.exit(main())
