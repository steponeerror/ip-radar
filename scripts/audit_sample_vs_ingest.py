#!/usr/bin/env python3
"""audit_sample_vs_ingest.py — 逐源审计「正则采样面 vs 解析器(入库)面」踩空。

#1506 拆票 T0(issue #1569)。量法出自设计草案 §4 + 附录 B
(docs/reports/2026-12-20-batch-1200/design-1506.md):
- 正则面 S = `ipdb._eval.corpus.sample_source_ips` 的现行读法(逐文件
  CSV 指示符列、认不出回退全文 `_IP_RE`、按 `cidr_rows` 分流网段 token),
  这里取**全量地址集**而非抽 n;
- 解析器面 I = **真调各源解析器**(子进程 + scratch 数据目录,不碰生产
  库、不发网络请求):harvest 家族直接迭代 `source.harvest()`,CSV 家族
  逐行调 `source.parse_row()`,行家族按 `IpListSource.rebuild` 的读循环,
  三条车道都过与入库同款 `InfraNoiseGate`;
- 踩空 = S 里的地址不被 I 的任一网段覆盖(区间二分,不展开 CIDR)。

13 个自写 `rebuild` 的源(harvest/基类车道之外)无法安全真调——标
「未对齐」并写原因,不硬凑(工单 #1569 验收);仅键源(has_keys 且
两面皆空)标「仅键源」;镜像里没有原始件的标「镜像缺」。

用法(主进程;子进程由本脚本自行派生,--worker 是内部接口):
    python3 scripts/audit_sample_vs_ingest.py --mirror <镜像目录> \
        --scratch <空目录> --json <out.json> [--out <table.md>] [--source N]...

只读:镜像原始件经符号链接进 scratch,解析器只读它们;所有写路径
(InfraNoiseGate 排除留痕等)都在 IP_RADAR_DATA_DIR=scratch 下。
"""
import argparse
import datetime
import ipaddress
import json
import os
import subprocess
import sys
from bisect import bisect_right
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
BACKEND = REPO / "backend"
sys.path.insert(0, str(BACKEND))   # 让 ipdb 可 import(scripts/ 跨包工具,先例 epoch_diff.py)

# 基类车道判定:rebuild 定义在这两个模块 = 基类读法,可安全真调;
# 其余(13 个自写 rebuild)标「未对齐」。
BASE_REBUILD_MODULES = frozenset({"ipdb._source_base", "ipdb._sources._base"})


# ── worker 侧(每源一个子进程,import ipdb 只发生在子进程)──────────


def regex_face(source) -> tuple[set[str], dict[str, int]]:
    """正则采样面全量地址集:与 corpus.sample_source_ips 同一份读法
    (corpus 内部件直接复用,不抄第二份 —— 哲学 4「融合而非权威」)。
    #1536 评审 P1-2:exclude_rows 声明同一口径传入(采样面与审计不再
    分叉,artex 不再报假「踩空」)。"""
    from ipdb._eval.corpus import (
        _INDICATOR_COLUMNS, _IP_RE, _csv_indicator_cells, _ips_from_tokens,
        _iter_source_texts)
    stats: dict[str, int] = {}
    tokens: list[str] = []
    for _p, text in _iter_source_texts(source, stats):
        cells = _csv_indicator_cells(
            text,
            indicator_columns=getattr(source, "indicator_columns",
                                      _INDICATOR_COLUMNS),
            exclude_rows=getattr(source, "exclude_rows", None) or None,
            stats=stats)
        if cells is not None:
            tokens.extend(cells)
        else:
            tokens.extend(_IP_RE.findall(text))
    valid = _ips_from_tokens(tokens, stats,
                             cidr_rows=getattr(source, "cidr_rows", True))
    return set(valid), stats


def parser_face(source) -> tuple[str, set[str], str | None, int]:
    """真调解析器,返回 (family, 入库面网段串集合, 未对齐原因,
    unparseable_cidr)。第四项 = harvest 车道解析产出里被 ip_network
    拒掉的 cidr 个数——跳过必须计数(仓约定),真实 rebuild 里这种
    cidr 会原样交给写库层,这里只量化不冒充。三条基类车道逐字对应
    入库读循环(_sources/_base.py 两车道 +
    _source_base._harvest_checked),含同款 InfraNoiseGate。"""
    import ipaddress as _ipa
    from ipdb._source_base import Source as HarvestSource
    from ipdb._sources._base import CsvSource, IpListSource
    from ipdb._sources._rebuild_tail import InfraNoiseGate

    gate = InfraNoiseGate(source.name, source.infra_noise_filter)
    nets: set[str] = set()
    family, reason = None, None
    unparseable = 0

    if isinstance(source, HarvestSource):
        family = "harvest"
        for cidr, _ev in source.harvest():
            try:
                net = _ipa.ip_network(str(cidr), strict=False)
            except (ValueError, _ipa.AddressValueError,
                    _ipa.NetmaskValueError):
                unparseable += 1
                continue
            if gate.blocks(net):
                continue
            nets.add(str(net))
    elif isinstance(source, CsvSource):
        family = "csv"
        import csv as _csv
        with open(source._path, "r", encoding="utf-8") as f:
            for _ in range(source.skip_lines):
                next(f, None)
            reader = _csv.reader(f, delimiter=source.delimiter)
            for row in reader:
                if not row:
                    continue
                parsed = source.parse_row(row)
                if parsed is None:
                    continue
                ip_str = parsed.pop("_ip", row[0].strip())
                cidr_str = parsed.pop("_cidr", None)
                try:
                    if cidr_str:
                        net = _ipa.ip_network(cidr_str, strict=False)
                    elif "/" in ip_str:
                        net = _ipa.ip_network(ip_str, strict=False)
                    else:
                        _ipa.ip_address(ip_str)
                        net = _ipa.ip_network(
                            f"{ip_str}/{'128' if ':' in ip_str else '32'}",
                            strict=False)
                except (ValueError, _ipa.AddressValueError,
                        _ipa.NetmaskValueError):
                    continue
                if gate.blocks(net):
                    continue
                nets.add(str(net))
    elif isinstance(source, IpListSource):
        family = "iplist"
        with open(source._path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                for sep in (";", "#"):
                    if sep in line:
                        line = line.split(sep, 1)[0].strip()
                if not line:
                    continue
                try:
                    net = _ipa.ip_network(line, strict=False)
                except (ValueError, _ipa.AddressValueError,
                        _ipa.NetmaskValueError):
                    continue
                if gate.blocks(net):
                    continue
                nets.add(str(net))
    else:
        reason = (f"{type(source).__name__} 自写 rebuild(模块 "
                  f"{type(source).rebuild.__module__}),无共享生成器可真调")
    gate.flush()
    return family or "custom-rebuild", nets, reason, unparseable


def coverage_index(nets: set[str]):
    """网段串集合 → 合并区间索引(按族分 v4/v6;不展开 CIDR,
    防大网段源爆炸)。返回 {4: (starts, ends), 6: (...)}。"""
    spans = {4: [], 6: []}
    for s in nets:
        try:
            net = ipaddress.ip_network(s, strict=False)
        except ValueError:
            continue
        spans[net.version].append(
            (int(net.network_address), int(net.broadcast_address)))
    out = {}
    for ver, lst in spans.items():
        lst.sort()
        starts, ends = [], []
        for a, b in lst:
            if starts and a <= ends[-1] + 1:
                if b > ends[-1]:
                    ends[-1] = b
            else:
                starts.append(a)
                ends.append(b)
        out[ver] = (starts, ends)
    return out


def miss_count(s_ips: set[str], cov) -> int:
    """S 地址不被 I 任一网段覆盖的个数(踩空)。"""
    miss = 0
    for ip in s_ips:
        try:
            v = ipaddress.ip_address(ip)
        except ValueError:
            continue
        starts, ends = cov.get(v.version, ((), ()))
        i = bisect_right(starts, int(v)) - 1
        if i < 0 or int(v) > ends[i]:
            miss += 1
    return miss


def audit_one(name: str, scratch: Path) -> dict:
    """单源审计(--worker 入口):返回该源的公开结果 dict。"""
    from ipdb._registry import _discover_sources
    src = next((s for s in _discover_sources(scratch) if s.name == name),
               None)
    if src is None:
        return {"source": name, "status": "not-registered"}
    data_files = [p for p in src._data_files()
                  if not any(x in str(p) for x in (".lmdb",))]
    if data_files and not any(p.exists() for p in data_files):
        return {"source": name, "status": "mirror-missing",
                "reason": f"镜像缺原始件 {data_files[0].name}"}
    rebuild_mod = type(src).rebuild.__module__
    if rebuild_mod not in BASE_REBUILD_MODULES:
        return {"source": name, "status": "unaligned",
                "reason": f"{type(src).__name__} 自写 rebuild({rebuild_mod}),"
                          "无共享生成器可真调"}
    s_ips, stats = regex_face(src)
    # 声明 ip_rows=False 的源(域名/哈希键源)本就没有 IP 入库面,正则面
    # 从键值里抓到的地址形 token 是「正则面误抓」,不算踩空,不进占比
    # 排序(#1577 评审 P2-1);s_count 保留作误抓数。老判据(has_keys 且
    # 两面皆空)保留兜底。
    if getattr(src, "ip_rows", True) is False:
        return {"source": name, "status": "key-only",
                "s_count": len(s_ips),
                "reason": "声明 ip_rows=False(仅键源,无 IP 入库面;"
                          "s_count = 正则面误抓数)"}
    family, nets, reason, unparseable = parser_face(src)
    if not nets and getattr(src, "has_keys", False) and not s_ips:
        return {"source": name, "status": "key-only",
                "reason": "has_keys 且解析器面无 IP 行"}
    cov = coverage_index(nets)
    miss = miss_count(s_ips, cov)
    res = {
        "source": name,
        "status": "ok",
        "family": family,
        "s_count": len(s_ips),
        "i_count": len(nets),
        "miss_count": miss,
        "miss_ratio": round(miss / len(s_ips), 4) if s_ips else None,
        "regex_stats": stats,
        "notes": reason,
    }
    if unparseable:
        res["unparseable_cidr"] = unparseable
    return res


# ── 布局(主进程把镜像原始件按各源期望路径符号链接进 scratch)────────


def build_scratch_layout(mirror: Path, scratch: Path) -> int:
    """按各源 `_data_files()` 期望路径把镜像原始件链进 scratch。
    只链原始件(绝不链 .lmdb 库);目录源整目录链。返回链上的源数。"""
    from ipdb._registry import _discover_sources
    linked_files: set[str] = set()
    linked_dirs: set[str] = set()
    n = 0
    for src in _discover_sources(scratch):
        touched = False
        for p in src._data_files():
            if ".lmdb" in str(p):
                continue
            m = mirror / p.name
            if m.exists() and not m.is_dir() and p.name not in linked_files:
                p.parent.mkdir(parents=True, exist_ok=True)
                if not p.exists():
                    p.symlink_to(m)
                linked_files.add(p.name)
                touched = True
            elif p.parent != scratch:
                mdir = mirror / p.parent.name
                if (mdir.is_dir() and p.parent.name not in linked_dirs
                        and not p.parent.exists()):
                    p.parent.parent.mkdir(parents=True, exist_ok=True)
                    p.parent.symlink_to(mdir)
                    linked_dirs.add(p.parent.name)
                    touched = True
        if touched:
            n += 1
    return n


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--mirror", type=Path, required=True,
                    help="原始件镜像目录(会被 resolve 成绝对路径再链接)")
    ap.add_argument("--scratch", type=Path, required=True)
    ap.add_argument("--json", type=Path, default=None, help="结果 JSON 输出")
    ap.add_argument("--out", type=Path, default=None, help="markdown 表输出")
    ap.add_argument("--source", action="append", default=[], metavar="NAME",
                    help="只审点名源(可重复;缺省全源)")
    ap.add_argument("--worker", action="store_true", help=argparse.SUPPRESS)
    ap.add_argument("--worker-timeout", type=int, default=900,
                    help="单源子进程秒数帽")
    args = ap.parse_args()

    if args.worker:
        name = args.source[0]
        print(json.dumps(audit_one(name, args.scratch), ensure_ascii=False))
        return 0

    scratch = args.scratch
    mirror = args.mirror.resolve()   # 符号链接目标必须是绝对路径(相对
    # 目标按链接所在目录解析,worker 侧会断链,首轮实测踩过)
    scratch.mkdir(parents=True, exist_ok=True)
    n_linked = build_scratch_layout(mirror, scratch)
    print(f"layout: {n_linked} 个源的原始件已链进 {scratch}", file=sys.stderr)

    from ipdb._registry import _discover_sources
    all_names = sorted({s.name for s in _discover_sources(scratch)})
    names = args.source or all_names

    results = []
    for i, name in enumerate(names, 1):
        env = dict(os.environ, IP_RADAR_DATA_DIR=str(scratch))
        try:
            proc = subprocess.run(
                [sys.executable, str(Path(__file__).resolve()), "--worker",
                 "--source", name, "--mirror", str(mirror),
                 "--scratch", str(scratch)],
                env=env, capture_output=True, text=True,
                timeout=args.worker_timeout)
            if proc.returncode != 0:
                results.append({"source": name, "status": "error",
                                "reason": proc.stderr.strip()[-400:]})
            else:
                results.append(json.loads(proc.stdout.strip().splitlines()[-1]))
        except subprocess.TimeoutExpired:
            results.append({"source": name, "status": "worker-timeout",
                            "reason": f">{args.worker_timeout}s"})
        print(f"[{i}/{len(names)}] {name}: "
              f"{results[-1].get('status')} "
              f"S={results[-1].get('s_count')} I={results[-1].get('i_count')} "
              f"miss={results[-1].get('miss_count')}", file=sys.stderr)

    if args.json:
        args.json.write_text(json.dumps(results, ensure_ascii=False, indent=1))

    if args.out:
        run_at = datetime.datetime.now(datetime.timezone.utc)\
            .isoformat(timespec="seconds")
        args.out.write_text(render(results, mirror, run_at=run_at))
    return 0


def render(results, mirror: Path, run_at: str | None = None) -> str:
    ok = sorted((r for r in results if r["status"] == "ok"),
                key=lambda r: -(r["miss_ratio"] or 0.0))
    bad = [r for r in results if r["status"] != "ok"]
    if run_at is None:
        run_at = datetime.datetime.now(
            datetime.timezone.utc).isoformat(timespec="seconds")
    lines = [
        "# 全源审计表:正则采样面 vs 解析器(入库)面(#1569,#1506 T0)",
        "",
        f"- 跑的时刻:{run_at}(UTC);harvest 车道里有按当前时间过滤行的源"
        "(如 blocklist_netua 的解封期),读数随跑的日期漂移,不保证可复现",
        f"- 镜像:`{mirror}`;量法:正则面 = corpus.sample_source_ips 现行"
        "读法全量地址;解析器面 = 真调各源解析器(子进程 + scratch 数据目录,"
        "含入库同款 infra 噪声闸);踩空 = 正则面地址不被解析器面任一网段覆盖",
        "- 可复算:`python3 scripts/audit_sample_vs_ingest.py --mirror <镜像> "
        "--scratch <空目录> --json <out.json> --source <源名>`,尾行见"
        " docs/reports/2026-12-20-batch-1200/work-log-1569.md",
        f"- ok 源 {len(ok)} 个,未对齐/镜像缺/仅键等 {len(bad)} 个",
        "",
        "| 源 | 车道 | 正则面 |S| | 解析器面 |I| | 踩空 | 占比 | 备注 |",
        "|---|---|---|---|---|---|---|",
    ]
    for r in ok:
        ratio = (f"{r['miss_ratio']*100:.2f}%" if r["miss_ratio"] is not None
                 else "—")
        lines.append(f"| {r['source']} | {r['family']} | {r['s_count']} "
                     f"| {r['i_count']} | {r['miss_count']} | {ratio} "
                     f"| {_face_notes(r)} |")
    lines += ["", "## 未真调的行", ""]
    for r in bad:
        sc = (f" s_count={r['s_count']}" if r.get("status") == "key-only"
              and "s_count" in r else "")
        lines.append(f"- **{r['source']}**({r['status']}){sc}"
                     f"{': ' + r['reason'] if r.get('reason') else ''}")
    return "\n".join(lines) + "\n"


def _face_notes(r: dict) -> str:
    """备注列:正则面读数的前提缺陷(gz 只读了前 64 MiB、跳过的二进制
    文件),非零才写——无证据即无话(#1577 评审 P1-2)。"""
    st = r.get("regex_stats") or {}
    notes = []
    if st.get("gz_truncated_files"):
        notes.append(f"gz 只读前 64 MiB(截断 "
                     f"{st['gz_truncated_files']} 件,占比只是头部窗口读数)")
    if st.get("skipped_binary_files"):
        notes.append(f"跳过二进制 {st['skipped_binary_files']} 件")
    if r.get("unparseable_cidr"):
        notes.append(f"harvest 里 {r['unparseable_cidr']} 条 cidr 解析失败被跳过")
    return ";".join(notes)


if __name__ == "__main__":
    raise SystemExit(main())
