# backend/ipdb/_eval/sampling_compare.py
"""#1673(design-1506 §5.2/§9 T5)逐源「正则面 vs 解析器面」比对工具。

前身(#1500/#1515)是逐文件「旧面 vs 新面」比对;T5 把采样面切换改到
member_networks() 解析器面后,本工具改为逐源口径(设计 §9:在镜像上
跑全源出表,预期差 = §4 踩空数):

- 正则面:现行 `sample_source_ips` 旧面(parser_face=False)的全量
  读法(CSV 列面 / exclude_rows / cidr_rows 分流都在内)取地址全集,
  单一实现点直接复用旧面(design §4 的 S 面同口径);缺原始件单独标
  SKIP;
- 解析器面:`source.member_networks()` 每网段一个探测地址(缺省只
  取 v4,corpus.member_probe_ips family="4",与旧面同口径)。

与 T0 工具 `scripts/audit_sample_vs_ingest.py` 的分工(review-1715
P2-e,两者同名「面」异义,别混用):T0 按网段覆盖判定 —— 真调各源
解析器(含 harvest,子进程),踩空 = 正则面地址不被解析器面任一网段
覆盖;本工具按地址集差 —— 只走 member_networks,有宽网段的源会把
「在成员网段内但不是网络地址」的地址算成踩空(harvest 源 T3 #1671
接线后同走此口径,读踩空列先记这一点)。

逐源行两档(#1921:T3 #1671 / T4 #1672 均已合入,「待T3/待T4」占位
行废止):
- member_networks 产出网段且正则面有原始件 → 实测数(行路径 /
  CSV 行路径 / harvest / 已接线自写 rebuild 同一实测路);
- 量不了 → SKIP 带原因(原始件缺失 / ASN join 源无 IP 成员面 /
  车道空:未接线 member_networks 的自写 rebuild、过闸后无网段的
  harvest),不冒充实测、不留「待」字。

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
    FACE_UNAVAILABLE_EXC,
    _source_raw_text,
    member_probe_ips,
    sample_source_ips,
)


def regex_face(source) -> set[str] | None:
    """正则面 = 现行 sample_source_ips 旧面(parser_face=False)全量
    地址集(review-1715 P2-e:单一实现点,CSV 列面 / exclude_rows /
    cidr_rows 分流同旧面,即 design §4 的 S 面口径;此前手拼全文
    _IP_RE 不看列声明,artex 会得约 2,800 而不是 ≈554)。原始件缺失
    (None)与空面(空集)分开返,「没证据」不冒充「空证据」。"""
    import random
    if _source_raw_text(source) is None:
        return None
    return set(sample_source_ips(source, 2**31 - 1,
                                 rng=random.Random(0), parser_face=False))


def compare_source(source) -> dict:
    """单源比对行:family(行路径/CSV 行路径/harvest/自写 rebuild)、
    正则面数、解析器面数(v4)、踩空数(正则−解析器)、解析器独有数、
    状态。#1921:T3/T4 已合入,harvest 与自写 rebuild 同走实测路
    (member_probe_ips;harvest 车道包 quiet_harvest_logs 静音摘要,与
    T5 采样调用方同款)。量不了记 SKIP 带原因:T2 契约的 OSError
    (原始件缺失/目录源)、ASN join 源 harvest 未覆写抛 NotImplementedError
    (caida_asorg / insightflare_asn_blocklist / vps_providers,见
    audit-1674-flip §8.1)、车道空 —— 自写 rebuild 用「member_networks
    是否仍是 SourceBase 缺省实现」分辨未接线与接线后为空(结构判据同
    audit §8.1 的 export 摘出口径),键源按 `ip_rows = False` 声明判
    (review-1932 P2-3:has_keys 不作判据,防产出变空被写成结构归因),
    harvest 空则记过闸后无网段。
    家族判定同 T0 工具口径(review-1715 P2-e):rebuild 定义在基类
    模块 = 基类车道;Source 直系 = harvest;其余为自写 rebuild。
    rface is None(正则面无原始件)的行先判,解析器独有列不给数
    (review-1715 P2-e:否则该列会显示解析器面大小,冒充有比对)。"""
    from ipdb._classification import quiet_harvest_logs
    from ipdb._source_base import Source as HarvestSource
    from ipdb._sources._base import CsvSource, IpListSource, SourceBase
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
    elif isinstance(source, HarvestSource):
        # Source 直系二分(review-1715 P2-e):rebuild 定义仍在基类
        # 模块(ipdb._source_base)= 真 harvest 家族,走基类车道;
        # 覆写了 rebuild 的自写源走各自车道,其中经 super().rebuild()
        # 复用基类实现的(如 infra_services)与基类共用同一条
        # harvest 车道 —— 不分的话会把 harvest 缺省产出当入库面来量,
        # 出假实测。「待T3/待T4」占位口径已废止(#1921:T3 #1671 /
        # T4 #1672 均已合入)。
        if type(source).rebuild.__module__ == "ipdb._source_base":
            row["family"] = "harvest"
        else:
            row["family"] = "rebuild"
    else:
        row["family"] = "rebuild"
    if rface is None:
        row["status"] = "SKIP(正则面无原始件)"
        return row
    try:
        with quiet_harvest_logs():
            pface = set(member_probe_ips(source))
    except FACE_UNAVAILABLE_EXC as e:
        # 捕获集与消费方同一对象(#1974 review P2-3);三类各留专名文案。
        if isinstance(e, NotImplementedError):
            # ASN join 源(audit-1674-flip §8.1):member_networks 与
            # harvest 均未覆写,无 IP 成员面,经查询期 join 钩子供数。
            # 结构核对(review-1932 P2-4):只凭异常类型下结论会把覆写了
            # harvest 仍抛 NotImplementedError 的写成「均未覆写」,不成立
            # 时退回通用文案。
            if type(source).harvest is HarvestSource.harvest:
                row["status"] = ("SKIP(无 IP 成员面:member_networks/harvest 均"
                                 "未覆写,ASN join 源)")
            else:
                row["status"] = "SKIP(member_networks 抛 NotImplementedError)"
            return row
        if isinstance(e, FileNotFoundError):
            row["status"] = f"SKIP(原始件缺失: {e})"
            return row
        row["status"] = f"SKIP(OSError: {e})"
        return row
    if not pface:
        # 键源(#1859 票 A:malwarebazaar / phishing_database /
        # netapi_domains 等)harvest/member_networks 产出键(域名/哈希)
        # 非 IP 网段,解析器面结构性为空 —— 先于车道归因判。判据用
        # ip_rows = False(_base 的 __init_subclass__ 声明:键源必须
        # 伴随 ip_rows=False;review-1932 P2-3:has_keys 不作判据,
        # 防 has_keys=True 且有 IP 行的源哪天产出变空时,回归被写成
        # 「键源,解析器面为空」的结构归因)。
        if getattr(source, "ip_rows", True) is False:
            reason = "键源(harvest 产出键非 IP 网段)"
        elif (row["family"] == "rebuild" and type(source).member_networks
                is SourceBase.member_networks):
            reason = "自写 rebuild 未接线 member_networks"
        elif row["family"] == "harvest":
            reason = "harvest 车道过闸后无网段"
        else:
            reason = "已接线但产出为空"
        row["status"] = f"SKIP({reason},解析器面为空)"
        return row
    row["parser"] = len(pface)
    row["extra"] = len(pface - rface)
    row["missing"] = len(rface - pface)
    return row


def render(rows: list[dict], data_dir: Path) -> str:
    measured = [r for r in rows if r["missing"] is not None]
    lines = [
        "# #1673 逐源正则面 vs 解析器面比对表",
        "",
        f"- 数据目录:`{data_dir}`(只读;`ipdb._eval.sampling_compare` 实算,"
        "机器可复核)",
        "- 正则面 = 现行 sample_source_ips 旧面全量读法(parser_face=False;"
        "CSV 列面 / exclude_rows 同旧面);解析器面"
        " = `member_networks()` 每网段一个探测地址(缺省只取 v4,与旧面同口径)",
        f"- 实测行(member_networks 已接线且非空):**{len(measured)}**;"
        f"SKIP(量不了,原因见状态列):"
        f"{sum(1 for r in rows if r['status'].startswith('SKIP'))} 行"
        "(#1921:T3 #1671 / T4 #1672 已合入,「待」占位行废止)",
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
