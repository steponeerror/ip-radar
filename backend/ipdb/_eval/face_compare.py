"""#1674(design §3 步 4 / §4 R3–R6)月轮双面对照腿。

所有者 2026-12-21 裁 design §6 问题 3(对照期怎么比):翻缺省前后
每月跑「other 分布 / 键集快照」双面对照——同一轮镜像数据、同一键集
口令下,每个启用源各出解析器面(member_networks())与正则面
(回退旧面,corpus.sample_source_ips parser_face=False 的全量读法)
一份读数,差异逐源落计数与集合差规模(不逐键列名;design §4 R3 只
要求逐源 count)到 eval_dir()/compare/face-compare/(不进 epoch 目录、不是 ptr;AGENTS「变起来不塌」自查)。
翻缺省当月长记忆列表的一次性变化(踩空地址按「缺席即断」出局、
解析器面新成员进场)以此件为识别依据;月报「采样面口径」节引用
(monthly.render_face_note)。

量法(design §9):
- other 分布:metrics.compute_other_distribution 每源 200 个样本,
  两面各跑一份(rng 固定种子,可复算);只在有原始件的源上跑。
- 键集快照:keysets._source_ips 两面各跑一份,给排序全集计数与
  集合差(解析器独有 / 正则独有)。
- 解析器面读不出(OSError 缺原始件,member_networks 契约;或
  NotImplementedError 无 harvest 面——caida_asorg 类无 CIDR 的 ASN
  源,2026-12-21 冒烟实测基类默认 member_networks 走 _harvest_checked
  抛 NotImplementedError)按 sample_source_ips 同款 fail-closed 口径记
  SKIP,不冒充空面(证据永不灭失;宁少算)。

只测量不持门(观测腿律):rc 恒 0 语义照旧,红 = 崩溃(进程非零退出,
月轮壳 LEG_RC 外显)。与 sampling_compare.py 的分工:那是「正则面 vs
解析器面」地址集差比对工具(行路径 / CSV 行路径源);本模块是月轮
节拍化的读数腿,读数面向所有者的首月对照结论。

用法(月轮壳 FACE_COMPARE=1 显式接线,缺省不触发月轮 cron):
    python -m ipdb._eval.face_compare --data <镜像数据目录> \
        --out <eval_dir>/compare/<run_id>/face-compare/face-compare-<run_id>.json \
        [--sources 名1,名2]
"""
from __future__ import annotations

import argparse
import json
import os
import random
import sys
from datetime import datetime, timezone
from pathlib import Path

from .corpus import _source_raw_text, FACE_UNAVAILABLE_EXC, member_probe_ips
from .keysets import _source_ips
from .metrics import compute_other_distribution

SCHEMA = "face-compare/1"
# 对照采样固定种子(design §9 可复算;两面同种子,成员集不同故样本
# 各自独立,种子只保证同一面重跑逐字相同)。
_COMPARE_SEED = 0


def compare_source(source, keyset_reader=None) -> dict:
    """单源对照行:other 分布两面计数 + 键集两面计数与集合差。
    正则面与解析器面都无原始件(None)→ status SKIP,不给数(没证据
    不冒充空证据);解析器面读不出(FACE_UNAVAILABLE_EXC = OSError 缺件,
    member_probe_ips 契约;NotImplementedError 无 harvest 面,caida_asorg
    冒烟判例;裸桩无 member_networks 由消费方前置 callable 判拦下,
    review-1758 P2-3)同口径 SKIP,不让单源读不出把整条对照腿崩掉。装载
    失败(main 逐源 load 的 load_error 留痕;评审-1761 P1-2:装载失败时
    query 回空载荷,读数会伪装成干净行)→ SKIP 不给数。
    keyset_reader(只给测试用的参数缝,#557 判例同 #1754 legacy_dir 写法):
    键集两面读法入口,缺省 None = keysets._source_ips(生产逐字不变);
    测试注入假读法以驱动键集层留痕路径,不再 monkeypatch 私名。"""
    if keyset_reader is None:
        keyset_reader = _source_ips
    row: dict = {"source": source.name, "status": ""}
    load_err = getattr(source, "load_error", None)
    if load_err:
        row["status"] = f"SKIP(load_error: {load_err})"
        return row
    raw = _source_raw_text(source)
    if raw is None:
        row["status"] = "SKIP(无原始件)"
        return row
    # 解析器面可读性探针(PR-B 起消费侧 _source_ips / sample_source_ips
    # 对 OSError 改返空留痕,本腿若放行会把「读不出」静默变成空面 ——
    # 违反本腿的 SKIP 口径,故探针先行:读不出不给数,不冒充空面)。
    # 裸桩前置拦截(#1974 review P2-1 同律:捕获集收窄成
    # FACE_UNAVAILABLE_EXC,真 member_networks 内部的 AttributeError
    # 是 bug 透传;裸桩在这里具名 SKIP)。
    if not callable(getattr(source, "member_networks", None)):
        row["status"] = "SKIP(no member_networks() (bare stub))"
        return row
    try:
        member_probe_ips(source)
    except FACE_UNAVAILABLE_EXC as e:   # 捕获集与消费方同一对象(#1974 review P2-3)
        row["status"] = f"SKIP({type(e).__name__}: {e})"
        return row
    rng_p = random.Random(_COMPARE_SEED)
    rng_r = random.Random(_COMPARE_SEED)
    try:
        # 两侧都成功才赋值(评审-1761 P2-2:抛错时行不得留半份数据)
        other_p = compute_other_distribution(source, rng_p, parser_face=True)
        other_r = compute_other_distribution(source, rng_r, parser_face=False)
    except (OSError, NotImplementedError) as e:
        row["status"] = f"SKIP({type(e).__name__}: {e})"
        return row
    row["other_parser"] = other_p
    row["other_regex"] = other_r
    # PR-B 契约:_source_ips 缺件返空 + errors 留痕;探针已过仍留痕 =
    # 面读出在键集层有异,同口径 SKIP 不给数(正则面同接 errors,
    # 两面留痕对称,评审-1761 P2-2)。
    errs_p: list[str] = []
    pset = set(keyset_reader(source, parser_face=True, errors=errs_p))
    if errs_p:
        row["status"] = f"SKIP({errs_p[0]})"
        return row
    errs_r: list[str] = []
    rset = set(keyset_reader(source, parser_face=False, errors=errs_r))
    if errs_r:
        row["status"] = f"SKIP({errs_r[0]})"
        return row
    row["keyset_parser"] = len(pset)
    row["keyset_regex"] = len(rset)
    row["keyset_parser_only"] = len(pset - rset)
    row["keyset_regex_only"] = len(rset - pset)
    if not pset and not rset:
        # EMPTY:原始件在场而两面键集皆 0 = 异常信号,不算正常读数;
        # 数据照带(证据永不灭失),状态行点名并带原始件字节数
        # (评审-1761 P2-3;design 把 ipsum 列为最大踩空源,本机两面
        # 抽不出键是异常信号)。计入 n_skip(run_face_compare 口径)。
        row["status"] = "EMPTY(两面 0 键)"
        row["raw_bytes"] = len(raw.encode("utf-8"))
    return row


def run_face_compare(sources, out_path: Path, now: float | None = None) -> Path:
    """逐源对照 → JSON 落盘(返回 out_path)。schema 版本化,新键只增
    不改义;键集计数是量,other 分布是分类桶计数 dict(含 _invalid_ips
    跳过计数键,metrics 同口径)。n_skip = 非空 status 行数(SKIP 与
    EMPTY 都计入;EMPTY 行数据照带,状态行点名异常)。"""
    rows = [compare_source(s) for s in sources]
    doc = {
        "schema": SCHEMA,
        "generated_utc": (datetime.fromtimestamp(now, tz=timezone.utc)
                          if now is not None
                          else datetime.now(timezone.utc)
                          ).isoformat(timespec="seconds"),
        "n_sources": len(rows),
        "n_skip": sum(1 for r in rows if r["status"]),
        "sources": {r["source"]: r for r in rows},
    }
    out_path = Path(out_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(doc, ensure_ascii=False, indent=1) + "\n",
                        encoding="utf-8")
    return out_path


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--data", type=Path, required=True,
                    help="镜像数据目录(只读;注册表按它实例化)")
    ap.add_argument("--sources", default="",
                    help="逗号分隔源名清单;缺省全部启用源")
    ap.add_argument("--out", type=Path, required=True,
                    help="JSON 输出路径(月轮报告根 face-compare/ 下)")
    args = ap.parse_args()
    data_dir = args.data.resolve()
    if not data_dir.is_dir():
        print(f"error: data dir not found: {data_dir}", file=sys.stderr)
        return 2
    os.environ.setdefault("IP_RADAR_POOL_CHILD", "1")
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    import ipdb._registry as reg
    requested = [s.strip() for s in args.sources.split(",") if s.strip()]
    picked_all = reg.discover_sources(data_dir)
    if requested:
        bad = [n for n in requested if n not in {s.name for s in picked_all}]
        if bad:
            print(f"ERROR: source not registered: {', '.join(bad)}",
                  file=sys.stderr)
            return 2
        picked = [s for s in picked_all if s.name in set(requested)]
    else:
        picked = [s for s in picked_all if reg.is_enabled(s.name)]
    # other 分布经 source.query 取 classification_type;库未加载时
    # query 对每个地址回空载荷,compute_other_distribution 会把全部
    # 样本记进缺省「blacklist」桶 —— 读数失真不冒充当真(无证据即无
    # 话),先逐源装载(OL-4 同款:装载失败记 load_error 不炸整腿,
    # 该源 query 回空即其真实读数态)。
    for s in picked:
        try:
            s.load()
        except Exception as e:  # noqa: BLE001 —— registry.load_db 同口径
            print(f"WARN: {s.name} load failed: {e}", file=sys.stderr)
            setattr(s, "load_error", str(e) or type(e).__name__)
    out = run_face_compare(picked, args.out)
    print(f'{{"schema": "{SCHEMA}", "n_sources": {len(picked)}, '
          f'"out": "{out}"}}')
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
