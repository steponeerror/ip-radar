# backend/ipdb/_eval/sampling_compare.py
"""#1673(design-1506 §5.2/§9 T5)逐源「正则面 vs 解析器面」比对工具。

前身(#1500/#1515)是逐文件「旧面 vs 新面」比对;T5 把采样面切换改到
member_networks() 解析器面后,本工具改为逐源口径(设计 §9:在镜像上
跑全源出表,预期差 = §4 踩空数):

- 正则面:源原始文本全文 `_IP_RE` 抽 token → 剥掩码 → 校验(corpus.
  `_ips_from_tokens` 同款,只含 IPv4);
- 解析器面:`source.member_networks()` 每网段一个探测地址(corpus.
  `member_probe_ips`)。

逐源行分三档(design §10 T5 前提:T3 #1671 / T4 #1672 并行未合):
- 行路径 / CSV 行路径源(IpListSource/CsvSource 直系,member_networks
  非空)→ 实测数;
- member_networks 为空或缺原始件 → 标「待 T3/T4 接线」或 SKIP,不冒充实测;
- harvest 源标「待 T3 合入后补测」。

放在 `ipdb/_eval/` 而非 `scripts/`:直接 import 同包 corpus 内部件,出包
就要 import-path hack;scripts/ 留给跨面工具。

用法(解释器任一,cwd 任意;只读,建议 IP_RADAR_POOL_CHILD=1):
    python -m ipdb._eval.sampling_compare --data <镜像数据目录> [--out t.md]
    python -m ipdb._eval.sampling_compare --data <dir> --sources 名1,名2
"""
from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from .corpus import (
    _IP_RE,
    _ips_from_tokens,
    _source_raw_text,
    member_probe_ips,
)


def regex_face(source) -> set[str] | None:
    """正则面(全文 _IP_RE):原始件缺失(None)与空面(空集)分开返,
    「没证据」不冒充「空证据」。只含 IPv4(正则只匹配点分 v4)。"""
    text = _source_raw_text(source)
    if text is None:
        return None
    return set(_ips_from_tokens(_IP_RE.findall(text), None))


def compare_source(source) -> dict:
    """单源比对行:family(行路径/CSV 行路径/harvest-待T3/其他)、正则面
    数、解析器面数(v4)、踩空数(正则−解析器)、解析器独有数、状态。
    member_networks 抛 OSError(原始件缺失/目录源,T2 契约)记 SKIP。"""
    from ipdb._sources._base import CsvSource, IpListSource
    rface = regex_face(source)
    row = {
        "source": source.name,
        "regex": None if rface is None else len(rface),
        "parser": 0, "missing": None, "extra": 0, "status": "",
    }
    if isinstance(source, CsvSource):
        row["family"] = "csv-row"
    elif isinstance(source, IpListSource):
        row["family"] = "row"
    else:
        row["family"] = "harvest"
        row["status"] = "待T3"
        return row
    try:
        pface = set(member_probe_ips(source))
    except OSError as e:
        row["status"] = f"SKIP(OSError: {e})"
        return row
    if not pface:
        row["status"] = "待T4"
        return row
    pface4 = {ip for ip in pface if ip.count(".") == 3}
    row["parser"] = len(pface4)
    row["extra"] = len(pface4 - (rface or set()))
    if rface is None:
        row["status"] = "SKIP(正则面无原始件)"
        return row
    row["missing"] = len(rface - pface4)
    return row


def render(rows: list[dict], data_dir: Path) -> str:
    measured = [r for r in rows if r["family"] in ("row", "csv-row")
                and r["missing"] is not None]
    lines = [
        "# #1673 逐源正则面 vs 解析器面比对表",
        "",
        f"- 数据目录:`{data_dir}`(只读;`ipdb._eval.sampling_compare` 实算,"
        "机器可复核)",
        "- 正则面 = 全文 `_IP_RE` 抽 token 剥掩码校验(只含 IPv4);解析器面"
        " = `member_networks()` 每网段一个探测地址(取 v4 参与比对)",
        f"- 实测行(member_networks 已接线且非空):**{len(measured)}**;"
        f"待 T3(harvest)/ 待 T4(自写 rebuild):"
        f"{sum(1 for r in rows if r['status'] in ('待T3', '待T4'))} 行,"
        "补测要等 T3 #1671 / T4 #1672 合入",
        "",
        "| 源 | 家族 | 正则面 | 解析器面 | 踩空(正则−解析器) | 解析器独有 | 状态 |",
        "|---|---|---|---|---|---|---|",
    ]
    for r in sorted(rows, key=lambda r: (r["family"], r["source"])):
        lines.append(
            f"| {r['source']} | {r['family']} | {r['regex']} | "
            f"{r['parser']} | {r['missing']} | {r['extra']} | {r['status']} |")
    return "\n".join(lines) + "\n"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--data", type=Path, required=True,
                    help="镜像数据目录(只读;注册表按它实例化)")
    ap.add_argument("--sources", default="",
                    help="逗号分隔源名清单;缺省全部启用源")
    ap.add_argument("--out", type=Path, default=None,
                    help="markdown 表输出路径(缺省打印 stdout)")
    args = ap.parse_args()
    data_dir = args.data.resolve()
    if not data_dir.is_dir():
        print(f"error: data dir not found: {data_dir}", file=sys.stderr)
        return 2
    os.environ.setdefault("IP_RADAR_POOL_CHILD", "1")
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    import ipdb._registry as reg
    requested = [s.strip() for s in args.sources.split(",") if s.strip()]
    # 按指定数据目录重新发现源实例(注册表缺省实例在 import 期绑了缺省
    # data_dir,不能直接用;禁用态仍查注册表共享 disabled 集)。
    picked_all = reg.discover_sources(data_dir)
    if requested:
        bad = [n for n in requested
               if n not in {s.name for s in picked_all}]
        if bad:
            print(f"ERROR: source not registered: {', '.join(bad)}",
                  file=sys.stderr)
            return 2
        picked = [s for s in picked_all if s.name in set(requested)]
    else:
        picked = [s for s in picked_all if reg.is_enabled(s.name)]
    rows = [compare_source(s) for s in picked]
    table = render(rows, data_dir)
    if args.out:
        args.out.write_text(table)
    else:
        print(table)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
