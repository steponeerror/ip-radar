#!/usr/bin/env python3
"""same-start 同起点组全源盘点(grill Q5,2026-10-11 立;#575 步 2 降级为信息性)。

#575 步 2 起新键格式(键尾前缀长度字节)下同起点异长 CIDR 各占一键、
两条都存,同起点不再是违例 —— 原「每源必须 ZERO same-start 碰撞」红线
与写循环绊线一并退役(_lmdb.py docstring)。本脚本保留盘点价值:对注册
表启用源(或 --sources 点名的源)拦截 rebuild_dual_family 的 records 流
——每源真实 rebuild 前半程(parse/harvest 产物,零影子提取器,不随
harvester 漂移;自 #476 起是全仓唯一同起点盘点,替代已退役的逐文件嗅探
审计,退役记录见 CHANGELOG #476)——按 start 分组,组内 >1 种 prefixlen
即一个同起点组,逐组明细照列。退出码:0 = 盘点完成(信息性盘点,
不拦任何人);1 = 「审不了」数据面档(#479,2026-11-28 裁决·主次对调后
以甲为主):--sources 点名源的原始文件不在数据目录(接入关沙箱必须真
审,缺文件 = 实现提示词硬规定没执行,要让门红),或目录型源缺成员文件
(#986:点名模式下 _data_files() 清单里有成员不在盘上),或文件超过
--max-raw-bytes(审计在进程内 src.rebuild() 拦截 records 流,大文件会
撞门超时或被内存杀——「明确说没审到」比静默放行诚实;--skip-large
把它降级成 SKIP 行不计数,定时腿用,沙箱门不用)。修批澄清
(2026-12-01 评审记一笔):超阈计 rc 1 不分模式——全量模式手动跑超阈
同样 rc 1(原先全量只有 0/2);--skip-large 只在定时腿把它降级回去。
另:阈值按原始文件的落盘字节量(压缩包按压缩后大小,解压后内存代价
不在尺子上);大小对源的全部数据文件求和(目录型源逐子文件累加,
修批评审建议 5,不再对目录 stat 恒 4096);2 = 配置错误
(数据目录不存在 / --sources 空清单 / 点名没登记或禁用的名字)或某源
rebuild 抛错(审到一半不是信息,静默 0 会把半途而废的盘点当合格放行;
#575 步 2 返工落地)。

数据目录只读(fusion_replay_gate 同款保证):
  - IP_RADAR_POOL_CHILD=1:cleanup_stale 直返,不 rmtree 镜像(caida_asorg
    rebuild→load 会走到);
  - InfraServicesSource._sync_projection 置 no-op:投影自愈是写路径
    (Task 5,2026-10-11);
  - rebuild_dual_family 换 spy:不建 staging、不写 ptr/sidecar,零写调用。

用法:python scripts/audit_same_start.py [--data DIR] [--sources 名1,名2]
     [--max-raw-bytes N] [--skip-large]
(主仓 venv:/home/huxiao/dev/pi-ip-lookup-tool/backend/.venv/bin/python)
退出码:0 = 盘点完成(#575 步 2:信息性盘点,同起点组是常态不是违例)/
1 = 点名源缺原始文件或超 --max-raw-bytes(「审不了」数据面档,#479;
--skip-large 在场时超阈值降级不计)/
2 = 名字未登记/被禁用,或某源 rebuild 抛错。
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import os
import sys
from array import array
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]   # scripts/ -> 仓库根
BACKEND_DIR = REPO_ROOT / "backend"


class _Collector:
    """单源 records 流 → (start, prefixlen) 紧凑收集,后置分组判违例。

    v4 打包 array('Q')((start<<6)|plen,排序分组;ipinfo_lite 3.3M 行
    ~27MB,内存平坦);v6 的 128-bit start 装不进 Q,但 v6 源全是小表,
    用 dict 存原始 cidr 串直报。
    """

    def __init__(self):
        self.v4 = array("Q")
        self.v6: dict[int, dict[int, str]] = {}   # start → {plen: 原始 cidr}
        self.rows = 0

    def feed(self, cidr: str) -> None:
        try:
            net = ipaddress.ip_network(cidr, strict=False)
        except ValueError:
            return                    # 与写循环同宽容度:坏行不计
        self.rows += 1
        start = int(net.network_address)
        if isinstance(net, ipaddress.IPv6Network):
            self.v6.setdefault(start, {}).setdefault(net.prefixlen, cidr)
        else:
            self.v4.append((start << 6) | net.prefixlen)

    def analyze(self) -> tuple[list[str], int]:
        """→ (同起点组明细行, distinct start 键数 v4+v6)。每个同起点组
        一行,组内全部异长 CIDR 由短到长 '&' 连接。(#575 步 2 起这是
        信息性盘点,不是违例清单。)"""
        out: list[str] = []
        keys = len(self.v6)
        vals = sorted(self.v4)
        i = 0
        while i < len(vals):
            start = vals[i] >> 6
            plens: list[int] = []
            j = i
            while j < len(vals) and (vals[j] >> 6) == start:
                p = vals[j] & 63      # 排序后同 plen 相邻,顺带去重重复行
                if not plens or p != plens[-1]:
                    plens.append(p)
                j += 1
            keys += 1
            if len(plens) > 1:
                out.append(" & ".join(
                    str(ipaddress.IPv4Network((start, p))) for p in plens))
            i = j
        for start, by_plen in self.v6.items():
            if len(by_plen) > 1:
                out.append(" & ".join(
                    by_plen[p] for p in sorted(by_plen)))
        return out, keys


_last: _Collector | None = None        # spy 每次 rebuild 交出的收集器


def _install_spy() -> None:
    """rebuild_dual_family → 只读 spy。

    全部 rebuild 变体(三套基类 + firehol/ipinfo_lite 直调 +
    commit_dual_family 共同尾巴)都在方法体内延迟 `from ._lmdb import`,
    提交期取模块属性——patch 模块属性即全量截获。返回 (0, 0) 对齐调用方
    解包形状;owner 内存态不落任何 sidecar。
    """
    import ipdb._sources._lmdb as lmdb_mod

    def spy(records, v4_base, v6_base, **kwargs):
        global _last
        col = _Collector()
        stream = records() if callable(records) else records
        for cidr, _ev in stream:
            col.feed(cidr)
        _last = col
        return (0, 0)

    lmdb_mod.rebuild_dual_family = spy


def _raw_size(src) -> int:
    """源原始数据面总字节数(修批评审建议 5):优先对 _data_files() 求和——
    目录型源的 _path 是目录、stat().st_size 恒 4096,阈值会空转(再大也过);
    单文件源底座缺省返回 [_path],同旧值。无 _data_files 的接口同形源
    (faux 罐装 seam 源只有 name/_path/rebuild 最小面)回落 [_path] 单文件语义。
    提取成函数=变异/单测接缝。"""
    files = src._data_files() if hasattr(src, "_data_files") else [src._path]
    # #986:目录型源的 _data_files() 返回预期成员清单,缺员也在清单里。
    # 这个兜底在主通路上够不着:所有登记源都有 _data_files(),main 的成员
    # 检查(:253-264)在 stat 之前已把缺员源拦下;它只兜「成员检查过了、
    # stat 之前文件被删」的竞态。#1193 终审 P2:exists()+stat() 两步不原子,
    # exists() 过了 stat() 仍可能 FileNotFoundError——所以不用 exists() 过滤,
    # 直接 stat 并 try/except 跳过,窗口才算关上。方向上缺的算 0 让总大小
    # 变小、阈值更容易放过(审计多跑而非少跑),与「宁少算」不是一回事。
    total = 0
    for p in files:
        try:
            total += p.stat().st_size
        except FileNotFoundError:
            pass  # stat 前被删的成员算 0(见上)
    return total


def main() -> int:
    default_data = BACKEND_DIR / "data"
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--data", type=Path, default=default_data,
                    help=f"数据目录(默认 {default_data};worktree 跑时指主仓)")
    ap.add_argument("--sources", default="",
                    help="逗号分隔的源名清单:只审这些源(#476,接入关按候选源跑,"
                         "免得每接一个源全量重建一遍);名字没登记或登记了但禁用 → "
                         "ERROR + 退出码 2(配置错误档);#479 起点名源缺原始数据文件 "
                         "(#986 起含目录型源缺成员文件)→ ERROR + 退出码 1(门红,#479 裁决:"
                         "接入关必须真审,不再 "
                         "SKIPPED 放行——全量模式仍 SKIPPED,生产上有的源就是没文件,"
                         "不该红)。给了 --sources 但切出空清单(如 ,)→ "
                         "ERROR + 退出码 2,不回落全量;缺省 = 全部启用源")
    ap.add_argument("--max-raw-bytes", type=int, default=1 << 30,  # 1 GiB
                    help="单源原始数据文件总大小上限(目录型源逐子文件求和,修批),超过 → "
                         "ERROR not audited 行计「审不了」(退出码 1;全量模式同样计——"
                         "--skip-large 只在定时腿降级;#479:审计在进程内 rebuild,大文件会"
                         "撞门超时或被内存杀,明确说没审到比静默放行诚实;压缩包按压缩后"
                         "大小量;缺省 1 GiB)")
    ap.add_argument("--skip-large", action="store_true",
                    help="超 --max-raw-bytes 降级为 SKIP 行不计数(rc 仍 0):定时健康腿用"
                         "(超阈只落日志不开票,#479 乙);接入关门不用(超阈要红)")
    ap.add_argument("--json", type=Path, default=None,
                    help="机器可读工件落盘路径(月轮 same-start-audit 腿/#755 用;"
                         "缺省不落盘只 stdout)。形状:schema/utc/顶层计数行"
                         "(一键一行——月轮壳 sed 计数开票与月报渲染都吃它)"
                         "+ sources[] 逐源;盘点完成即落盘(含 rc 1/2 面,证据不灭)")
    args = ap.parse_args()
    data_dir: Path = args.data.resolve()
    if not data_dir.is_dir():
        print(f"error: data dir not found: {data_dir}", file=sys.stderr)
        return 2

    global _last
    # 导入 ipdb 前定环境(fusion_replay_gate 同款):DATA_DIR 决定注册表
    # 实例化到哪个库;POOL_CHILD 关掉 load 路径的启动清理写。
    os.environ["IP_RADAR_DATA_DIR"] = str(data_dir)
    os.environ["IP_RADAR_POOL_CHILD"] = "1"
    sys.path.insert(0, str(BACKEND_DIR))
    _install_spy()                    # 触发 ipdb 包导入(含 _registry)
    from ipdb._sources.infra_services import InfraServicesSource
    InfraServicesSource._sync_projection = lambda self: None  # 只读:写路径禁用
    import ipdb._registry as reg

    requested = ([s.strip() for s in args.sources.split(",") if s.strip()]
                 if args.sources else [])
    if args.sources and not requested:
        # #476 评审建议5:给了 --sources 但切出空清单(--sources , / 全空白)→
        # 显式报错退出码 2(配置错误档),不静默回落「全部启用源」——回落会让
        # 人以为在审点名源,实际跑了全量。接入关传的 stem 恒非空,踩不到。
        print("ERROR: --sources given but no usable names (empty list)")
        return 2
    disabled = [s.name for s in reg.sources() if not reg.is_enabled(s.name)]
    if requested:
        by_name = {s.name: s for s in reg.sources()}
        bad = False
        picked = []
        for name in requested:          # 重复点名去重保序:同源不审两遍
            if name not in by_name:
                print(f"ERROR: source not registered: {name}")
                bad = True
            elif not reg.is_enabled(name):
                print(f"ERROR: source not enabled: {name}")
                bad = True
            elif name not in {p.name for p in picked}:
                picked.append(by_name[name])
        if bad:
            return 2      # #575 步 2:名字层「审不了」归配置错误档(rc1 档随
                          # 违例语义一并退役;接入关门照常红,rc≠0 即红)
        audited = picked
        disabled = []                   # 点名模式没有「其余源」可汇报
    else:
        audited = [s for s in reg.sources() if reg.is_enabled(s.name)]
    print(f"auditing {len(audited)} enabled sources under {data_dir}"
          + (f" ({len(disabled)} disabled skipped: {','.join(disabled)})"
             if disabled else ""))
    errors = 0      # rebuild 抛错档(退出码 2)
    blocked = 0     # 「审不了」数据面档(退出码 1;#479):点名缺文件/超阈值
    # --json 工件面(#755 月轮腿消费):逐源行 + 顶层计数行(一键一行,
    # 月轮壳 sed 计数开票不引 python 解析)。盘点完成即落盘(含 rc 1/2 面)。
    rows: list[dict] = []
    groups_total = 0

    def _row(name: str, status: str, **extra) -> None:
        rows.append({"name": name, "status": status, **extra})
    for src in audited:
        _last = None
        if not src._path.exists():
            if requested:
                # #479(2026-11-28 裁决,主次对调后以甲为主):接入关点名审计必须
                # 真审——沙箱 backend/data 没有候选源原始文件 = 实现提示词硬规定
                # 没执行,门要红(rc 1),不能像全量模式那样 SKIPPED 放行(评审①:
                # 旧门历史六轮全空转就是这条 SKIPPED 放行造成的)。
                print(f"{src.name}: ERROR no raw file ({src._path.name})")
                blocked += 1
                _row(src.name, "error_no_raw", file=src._path.name)
                continue
            print(f"{src.name}: SKIPPED no raw file ({src._path.name})")
            _row(src.name, "no_raw", file=src._path.name)
            continue
        # #986:目录型源目录在但 _data_files() 预期成员缺员 → 旧代码落到
        # _raw_size 对缺员 stat,FileNotFoundError 整条审计炸掉、--json
        # 工件也落不了(证据不灭破)。成员级检查:全量模式逐缺员 SKIPPED
        # 行(no_member 工件行)整源跳过、其余源照审;点名模式(接入关)
        # 沿 #479 语义 ERROR + rc 1(接入关必须真审,缺数据 = 门红)。
        if hasattr(src, "_data_files"):
            missing = [p for p in src._data_files() if not p.exists()]
            if missing:
                names = ",".join(p.name for p in missing)
                if requested:
                    print(f"{src.name}: ERROR no member file ({names})")
                    blocked += 1
                    _row(src.name, "error_no_member", file=names)
                else:
                    print(f"{src.name}: SKIPPED missing member ({names})")
                    _row(src.name, "no_member", file=names)
                continue
        # 修批评审建议 5:目录型源 _path 是目录、st_size 恒 4096,阈值会空转——
        # 改对 _data_files()(底座新鲜度同一文件集,_base.py 钩子)求和。
        size = _raw_size(src)
        if size > args.max_raw_bytes:
            # #479:审计在进程内 src.rebuild() 拦 records 流,大文件会撞接入门
            # 超时(10 分钟)或被小机内存杀——「明确说没审到」比静默放行诚实。
            if args.skip_large:
                # #479 乙:定时健康腿——超阈降级 SKIP(只落日志不开票,rc 不红;
                # 接入门不带本旗,超阈仍 ERROR rc 1 门红)。
                print(f"{src.name}: SKIPPED not audited: {size} > {args.max_raw_bytes} bytes")
                _row(src.name, "oversize", bytes=size, max=args.max_raw_bytes)
                continue
            print(f"{src.name}: ERROR not audited: {size} > {args.max_raw_bytes} bytes")
            blocked += 1
            _row(src.name, "oversize_error", bytes=size, max=args.max_raw_bytes)
            continue
        try:
            src.rebuild()
        except Exception as e:        # noqa: BLE001 — 审计逐源活着,不整体死
            print(f"{src.name}: ERROR {type(e).__name__}: {e} FAIL")
            errors += 1
            _row(src.name, "error", detail=f"{type(e).__name__}: {e}")
            continue
        if _last is None:
            print(f"{src.name}: IMMUNE no records flow (no LMDB per-IP face)")
            _row(src.name, "immune")
            continue
        viols, keys = _last.analyze()
        if viols:
            # #575 步 2:同起点组是常态(8 个碰撞源预期共约 4,663 组),
            # 信息性照列,不再计数违例、不再影响退出码。
            print(f"{src.name}: rows={_last.rows} keys={keys} "
                  f"SAME_START_GROUPS={len(viols)}")
            for v in viols:
                print(f"    {v}")
            groups_total += len(viols)
            _row(src.name, "audited", rows=_last.rows, keys=keys,
                 same_start_groups=len(viols), groups=viols)
        else:
            print(f"{src.name}: rows={_last.rows} keys={keys} "
                  "NO_SAME_START_GROUPS")
            _row(src.name, "audited", rows=_last.rows, keys=keys,
                 same_start_groups=0)
    print(f"--- summary: {len(audited)} enabled sources, "
          f"informational census (#575 step 2): same-start groups listed "
          f"above, {errors} errored, {blocked} not audited")
    # --json 工件(#755):盘点完成即落盘(含 rc 1/2 面,证据不灭);
    # 写失败 = rc 2(工件缺席月轮侧是报告族缺员即死,不能静默 0)。
    if args.json is not None:
        import datetime as _dt
        doc = {
            "schema": "same-start-audit/1",
            "utc": _dt.datetime.now(_dt.timezone.utc).isoformat(
                timespec="seconds"),
            "data_dir": str(data_dir),
            "max_raw_bytes": args.max_raw_bytes,
            "skip_large": args.skip_large,
            "same_start_groups_total": groups_total,
            "skipped": sum(1 for r in rows
                           if r["status"] in ("no_raw", "oversize",
                                              "no_member")),
            "errored": errors,
            "not_audited": blocked,
            "audited": sum(1 for r in rows if r["status"] == "audited"),
            "immune": sum(1 for r in rows if r["status"] == "immune"),
            "sources": rows,
            "artifact": str(args.json),
        }
        try:
            args.json.parent.mkdir(parents=True, exist_ok=True)
            args.json.write_text(
                json.dumps(doc, ensure_ascii=False, indent=1) + "\n",
                encoding="utf-8")
        except OSError as e:
            print(f"ERROR: cannot write --json artifact: {e}", file=sys.stderr)
            return 2
    # 步 2 返工(评审必改 1):同起点组是信息性,不再影响退出码;但
    # 「审到一半 rebuild 抛错」不是信息——接入关(ops add-round)把任何
    # 非 0 当红,静默 0 会把半途而废的盘点当合格放行。报错 → rc 2,
    # 与「配置错误」同档(都是审不了,不是审出了碰撞)。
    # #479:「审不了」数据面档(点名缺文件/超阈值)→ rc 1,门同样红,
    # 但与 rc 2(配置错/抛错)分开,定时腿按档分票(碰撞/错才开票)。
    if errors:
        return 2
    return 1 if blocked else 0


if __name__ == "__main__":
    sys.exit(main())
