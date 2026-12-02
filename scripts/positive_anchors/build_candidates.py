#!/usr/bin/env python3
"""#350 第一步:阳性锚候选清单构建(只读;设计稿 2026-12 §1.3 逐字照做)。

入仓来历:原为 dev/arch-r4-scan/350/build_candidates.py(untracked),
#716 随修 load_honyport 一并按文件放置规范入仓(#716 前 events 跨日
文件累加、days 收日 CSV 份数——日 CSV 是累计快照,两者都虚高,
#713 评审必改 2 / 记一笔 9)。

口径(全部现成代码,零新机制):
- 指控源集 = ipdb._eval.layered._accusing_sources(组级 verdict ∈ 指控章
  单一口径,#529 裁决);
- 非蜜罐派生 = 指控源集 − 蜜罐方法学集(config.HONEYPOT_METHODOLOGY
  ∪ 源属性 honeypot_methodology;truth_v2_readout 同口径);
- 扫描 = ipdb._scan.open_unit_scanner(按键序,#444),eval 面
  (eval_excluded 源剥离,_eval.__main__._real_registry 同判),asof =
  truthv2-202611 created_at(2026-11-25T00:00:00Z,月轮读数同锚);
- 云/CDN/DNS 段 = scripts/fusion_replay_gate.py 的 BenignIndex +
  ipdb._eval.benign._default_loader/_provider(pymispwarninglists,
  与 2026-11-25 架构评审「真值集里 599 个在云段」同一份判法);
- 组件证据 = 镜像原始 CSV 直读(.eval-prod-data/truth-v2-honyport/、
  truth-v2-capture/snapshots/),表头探测同 truth_v2._parse_component_csv;
- 评测语料重合 = backend/ipdb/_eval/corpus.json 的 all_ips()(静态件;
  月轮运行时语料另有动态 candidate 层,重合数只对静态件,如实注记)。

两种口径实测(2026-11-29,详见 work-log):按键序扫描器把段级源
(firehol/spamhaus/x4bnet_vpn 等 CIDR 名单)作为 CIDR 单元在网络地址上
输出,逐 IP 归属会漏掉「只被段覆盖」的指控(实测 10/6,809 个地址差
1–5 个源);月轮 truth-v2 读数走 reg.lookup(解析覆盖段),其直方图与
月轮工件逐档全对上。故候选口径取 lookup_per_ip.json
(verify_lookup.py 产物);--from-lookup 载入它重建候选池,不再扫描。

输出:OUT_DIR/candidates.json(全部合格候选,按层)、scan_per_ip.json
(6,809 全量逐 IP 证据,证据不灭失)、stats.json(漏斗计数)。
纪律:镜像只读;统计先聚合再打印;扫描器与 lookup 两个口径不同进程跑
(同一进程一个库只能开一次)。

路径不写死:honyport 日 CSV 目录可用环境变量 IP_RADAR_HONYPORT_DIR
覆盖(默认 <repo>/.eval-prod-data/truth-v2-honyport);仓库根可用
IP_RADAR_REPO 覆盖(默认按本文件位置上推一级)。
"""
import argparse
import csv
import ipaddress
import json
import math
import os
import random
import sys
import time
from collections import Counter
from datetime import datetime
from pathlib import Path

REPO = Path(os.environ.get(
    "IP_RADAR_REPO", Path(__file__).resolve().parents[2]))  # scripts/positive_anchors/<本文件> → 仓根
MIRROR = REPO / ".eval-prod-data"


def monthly_root() -> Path:
    """月轮质量件根目录,worktree 优先(#752 ③修批评审建议6):月轮改在
    .worktrees/monthly-eval 独立 worktree 跑后,质量件(truth-v2-readout
    等)落 worktree,主检出副本不再增长;只读主检出会拿陈旧件对拍。候选
    在场优先 worktree,缺席(未建 worktree/旧环境)退主检出。"""
    wt = REPO / ".worktrees/monthly-eval/backend/data/eval/monthly"
    return wt if wt.is_dir() else REPO / "backend/data/eval/monthly"


TRUTH_DIR = monthly_root() / "truth-v2/truthv2-202611"
OUT_DIR = REPO / "dev/arch-r4-scan/350"
HP_DIR = Path(os.environ.get(
    "IP_RADAR_HONYPORT_DIR", MIRROR / "truth-v2-honyport"))
SB_DIR = MIRROR / "truth-v2-capture/snapshots"

# 与月轮 truth-v2-readout-20261125-125945.json 同锚(语料 created_at 派生)
ASOF = 1795564800.0

HP_HEADER = ["ip", "service", "protocol", "events", "first_seen", "last_seen"]


def log(msg):
    print(msg, flush=True)


def _hp_ts(s):
    # 行内时戳多为整秒,也有带毫秒的(如 2026-11-02T17:10:02.599Z),
    # fromisoformat 两吃
    return datetime.fromisoformat(s.replace("Z", "+00:00"))


def load_honyport(hp_dir=None):
    """honyport 日 CSV → {ip: {services, events_total, first, last,
    observation_span_days}} 与文件清单。

    日 CSV 是**累计快照**(#716,#713 评审必改 2):同一行(该 IP 截至
    当日的累计事件数与首末见)原样出现在其后每份日 CSV 里,跨文件累加
    会把同一份证据重复计入。故 events_total 取该 IP 出现过的**末份**
    (文件名日期最大)快照里的累计值;services/first/last 同取末份
    快照——IP 只在更早快照出现时,取它出现的最后一份。
    observation_span_days = 末份快照内首末见时距按天向上取整(ceil),
    首末同刻为 0;取代旧 `days` 字段(旧值 = 日 CSV 份数,不是观测
    天数,#713 评审必改 2;旧 events 同理虚高,例 84.54.75.116 旧
    316,003/20 天,真值 16,011 次/约 6 小时——16,011 为 2026-11-25
    末份快照累计值,首末见 2026-11-05T21:40:29Z~2026-11-06T03:39:43Z)。
    service 原样收集(蜜罐受控词表 beelzebub/<service>,报告侧再折叠)。
    """
    hp_dir = Path(hp_dir) if hp_dir is not None else HP_DIR
    out = {}
    files = sorted(hp_dir.glob("*.csv"))
    for p in files:
        with p.open(encoding="utf-8", newline="") as f:
            r = csv.reader(f)
            header = next(r, None)
            if header != HP_HEADER:
                raise ValueError(f"{p}: bad header {header!r}")
            # 逐文件先聚合成当日快照(同 IP 多行=多 service),再整份
            # 覆盖上一份快照——文件按名升序遍历,遍历完留下的就是末份
            snapshot = {}
            for row in r:
                if not row or all(not c.strip() for c in row):
                    continue
                if len(row) != 6:
                    raise ValueError(f"{p}: row has {len(row)} fields: {row!r}")
                ip, svc, _proto, ev, fs, ls = row
                rec = snapshot.setdefault(ip, {"services": set(),
                                               "events": 0,
                                               "first": None, "last": None})
                rec["services"].add(svc)
                rec["events"] += int(ev)
                # 比较用解析后的时间(评审建议 2:毫秒行「…02.599Z」与整秒行
                # 「…02Z」按字符串比大小会错 ≤1 秒);输出仍用原串
                if rec["first"] is None or _hp_ts(fs) < _hp_ts(rec["first"]):
                    rec["first"] = fs
                if rec["last"] is None or _hp_ts(ls) > _hp_ts(rec["last"]):
                    rec["last"] = ls
            for ip, rec in snapshot.items():
                span = (_hp_ts(rec["last"]) - _hp_ts(rec["first"]))
                assert span.total_seconds() >= 0, f"{p}: last_seen < first_seen for {ip}"
                out[ip] = {
                    "services": rec["services"],
                    "events_total": rec["events"],
                    "first": rec["first"],
                    "last": rec["last"],
                    "observation_span_days": (
                        math.ceil(span.total_seconds() / 86400)
                        if span.total_seconds() > 0 else 0),
                }
    return out, files


def load_smallbox():
    """小机周快照(ip,attempts)→ {ip: {snap_days:[...], per_day:{d:att},
    sum}}。周快照是全量重 dump,重叠期 attempts 重复计入(truth_v2 注释
    评审环条目 5b 同义)——sum 只作量级读数,如实注记。"""
    out = {}
    files = sorted(SB_DIR.glob("*.csv"))
    for p in files:
        day = p.stem
        rows = {}
        in_body = False
        for line in p.read_text(encoding="utf-8").splitlines():
            if line.startswith("#"):
                continue
            if not in_body:
                if line.strip() == "ip,attempts":
                    in_body = True
                continue
            if not line.strip():
                continue
            ip, _, att = line.partition(",")
            rows[ip.strip()] = int(att.strip())
        for ip, att in rows.items():
            rec = out.setdefault(ip, {"days": [], "per_day": {}, "sum": 0})
            rec["days"].append(day)
            rec["per_day"][day] = att
            rec["sum"] += att
    return out, files


def main():
    # 环境只在真正运行时设置(评审必改 1:模块级 setdefault 会在 pytest 收集期
    # 经 importlib 执行,把 IP_RADAR_DATA_DIR 指到真镜像、绕过 conftest 的 #606 兜底)
    os.environ.setdefault("IP_RADAR_DATA_DIR", str(MIRROR))
    os.environ.setdefault("PYTHONHASHSEED", "0")
    sys.path.insert(0, str(REPO / "backend"))
    ap = argparse.ArgumentParser()
    ap.add_argument("--from-lookup", action="store_true",
                    help="载入 lookup_per_ip.json(lookup 口径)重建候选池"
                         "(默认跑全库扫描器,扫描器口径会漏段级指控)")
    args = ap.parse_args()
    t0 = time.time()
    meta = json.loads((TRUTH_DIR / "meta.json").read_text())
    truth = sorted(set((TRUTH_DIR / "ips.txt").read_text().split()))
    log(f"[1] truth ips.txt = {len(truth)}  meta.member_count = "
        f"{meta['member_count']}")

    hp, hp_files = load_honyport()
    sb, sb_files = load_smallbox()
    log(f"[2] honyport {len(hp_files)} files -> {len(hp)} raw ips; "
        f"smallbox {len(sb_files)} files -> {len(sb)} raw ips")
    truth_set = set(truth)
    hp_set, sb_set = set(hp), set(sb)
    union, inter = hp_set | sb_set, hp_set & sb_set
    log(f"    raw union={len(union)} inter={len(inter)} "
        f"truth-not-in-raw={len(truth_set - union)} "
        f"raw-not-in-truth={len(union - truth_set)}")
    if union != truth_set:
        log(f"    NOTE: 差集 = {sorted(union ^ truth_set)}")

    # 评测语料(静态件 all_ips;动态 candidate 层不在盘上,如实注记)
    corpus = json.loads((REPO / "backend/ipdb/_eval/corpus.json").read_text())
    corpus_ips = set()
    for k in ("candidate_ips", "benign", "reserved", "neutral"):
        corpus_ips.update(corpus.get(k, []))
    for v in corpus.get("benchmark", {}).values():
        corpus_ips.update(v)
    log(f"[3] corpus.json all_ips={len(corpus_ips)} "
        f"truth∩corpus={len(truth_set & corpus_ips)}")

    # eval 面 + 蜜罐方法学集(动态派生,与 readout 同口径)
    from ipdb import _registry as reg
    from ipdb._eval import config
    from ipdb._eval.layered import _accusing_sources
    sources = [s for s in reg.enabled_sources()
               if not getattr(s, "eval_excluded", False)]
    excluded = {s.name for s in reg.enabled_sources()
                if getattr(s, "eval_excluded", False)}
    honeypot = set(config.HONEYPOT_METHODOLOGY)
    for s in sources:
        if getattr(s, "honeypot_methodology", False):
            honeypot.add(s.name)
    log(f"[4] eval-face sources={len(sources)} "
        f"(eval_excluded={sorted(excluded)}); "
        f"honeypot-set={sorted(honeypot)}")

    if args.from_lookup:
        # lookup 口径(verify_lookup.py 产物,与月轮读数同源);云段/语料
        # 标记与扫描器口径无关,从 scan_per_ip.json 复用
        luf = json.loads((OUT_DIR / "lookup_per_ip.json").read_text())
        per_ip = {ip: list(acc) for ip, acc in luf["per_ip"].items()}
        scan_meta = json.loads(
            (OUT_DIR / "scan_per_ip.json").read_text())["per_ip"]
        log(f"[5] from-lookup mode: {len(per_ip)} ips "
            f"(hist_check_vs_readout="
            f"{'对上' if not luf['hist_check_vs_readout']['k_all_diffs'] and not luf['hist_check_vs_readout']['k_nh_diffs'] else '有差!'}"
            f"; scanner 差异 {len(luf['scanner_vs_lookup_differences'])} ips)")
    else:
        # 云/CDN/DNS 段判定:回放门同一份 BenignIndex 口径
        import importlib.util
        spec = importlib.util.spec_from_file_location(
            "frg", REPO / "scripts/fusion_replay_gate.py")
        frg = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(frg)
        from ipdb._eval.benign import _default_loader
        bidx = frg.BenignIndex(_default_loader)
        log(f"[5] BenignIndex intervals={len(bidx._starts)}")

        # 全库按键序扫描,只留真值集成员(镜像只读;一次开库)
        from ipdb._scan import open_unit_scanner
        per_ip = {}
        n_units = 0
        t1 = time.time()
        with open_unit_scanner(sources=sources, asof=ASOF) as sc:
            for unit in sc:
                n_units += 1
                if unit.ip in truth_set and not unit.is_cidr:
                    acc = _accusing_sources(unit.result.to_dict())
                    per_ip[unit.ip] = sorted(acc)
                if n_units % 1_000_000 == 0:
                    log(f"    scanned {n_units} units "
                        f"({time.time()-t1:.0f}s, matched {len(per_ip)})")
        log(f"[6] scan done: {n_units} units in {time.time()-t1:.0f}s; "
            f"truth matched in library = {len(per_ip)}")
        scan_meta = None

    # 口径对拍:直方图对齐月轮 readout 工件
    k_all_hist, k_nh_hist = Counter(), Counter()
    for ip, acc in per_ip.items():
        k_all_hist[len(acc)] += 1
        k_nh_hist[len(set(acc) - honeypot)] += 1
    art_path = (monthly_root() / "model"
                / "truth-v2-readout-20261125-125945.json")
    art = json.loads(art_path.read_text())["readout"]
    ref_all = {int(k): v for k, v in art["k_all_hist"].items()}
    ref_nh = {int(k): v for k, v in art["k_nonhoneypot_hist"].items()}
    diff_all = {k: (k_all_hist.get(k, 0), ref_all.get(k, 0)) for k in
                sorted(set(k_all_hist) | set(ref_all))
                if k_all_hist.get(k, 0) != ref_all.get(k, 0)}
    diff_nh = {k: (k_nh_hist.get(k, 0), ref_nh.get(k, 0)) for k in
               sorted(set(k_nh_hist) | set(ref_nh))
               if k_nh_hist.get(k, 0) != ref_nh.get(k, 0)}
    log(f"[7] hist check vs {art_path.name}: k_all diffs={diff_all or '无(逐档全对上)'}; "
        f"k_nh diffs={diff_nh or '无(逐档全对上)'}")

    # 候选池:设计稿 §1.3 三条规则 + 分层
    def stratum_of(k):
        if k <= 3:
            return "2-3"
        if k <= 8:
            return "4-8"
        return "9+"

    funnel = {"truth": len(truth), "r1_pass": 0, "r2_corpus_removed": 0,
              "r3_cloudcdn_removed": 0}
    by_stratum = Counter()
    comp_in_pool = Counter()
    candidates = {}
    corpus_hits_in_r1 = 0
    cloud_hits_in_r1r2 = 0
    for ip in truth:
        acc = per_ip.get(ip, [])
        nh = sorted(set(acc) - honeypot)
        k_nh = len(nh)
        if k_nh < 2:
            continue
        funnel["r1_pass"] += 1
        if ip in corpus_ips:
            corpus_hits_in_r1 += 1
            funnel["r2_corpus_removed"] += 1
            continue
        if args.from_lookup:
            prov = (scan_meta.get(ip) or {}).get("cloud_provider")
        else:
            prov = bidx.provider(int(ipaddress.IPv4Address(ip)))
        if prov is not None:
            cloud_hits_in_r1r2 += 1
            funnel["r3_cloudcdn_removed"] += 1
            continue
        st = stratum_of(k_nh)
        by_stratum[st] += 1
        in_hp, in_sb = ip in hp_set, ip in sb_set
        comp_in_pool["both" if in_hp and in_sb else
                     ("honyport" if in_hp else "smallbox")] += 1
        h = hp.get(ip)
        s = sb.get(ip)
        candidates[ip] = {
            "ip": ip, "k_nonhoneypot": k_nh, "k_all": len(acc),
            "stratum": st,
            "sources_nonhoneypot": nh,
            "sources_all": acc,
            "components": {
                "honyport": None if h is None else {
                    "services": sorted(h["services"]),
                    "events_total": h["events_total"],
                    "first_seen": h["first"], "last_seen": h["last"],
                    "observation_span_days": h["observation_span_days"]},
                "smallbox": None if s is None else {
                    "snapshots": sorted(s["days"]),
                    "attempts_sum_note": ("周快照重叠期重复计入,只作量级"
                                          "读数;逐份见 snapshots"),
                    "attempts_sum": s["sum"],
                    "per_snapshot": s["per_day"]},
            },
            "both_components": bool(in_hp and in_sb),
            "cloud_provider": None,
        }
    log(f"[8] funnel: {funnel}; corpus overlap within r1="
        f"{corpus_hits_in_r1}; cloud/cdn/dns within r1r2={cloud_hits_in_r1r2}")
    log(f"    pool by stratum={dict(by_stratum)} (sum={sum(by_stratum.values())})")
    log(f"    pool component coverage={dict(comp_in_pool)}")

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    # 全量逐 IP 证据(含被剔的,证据不灭失);from-lookup 模式不覆写
    # scan_per_ip.json(那是扫描器口径的原始证据,保留)
    if not args.from_lookup:
        per_ip_full = {}
        for ip in truth:
            acc = per_ip.get(ip, [])
            per_ip_full[ip] = {
                "sources_all": acc,
                "k_nonhoneypot": len(set(acc) - honeypot),
                "cloud_provider": bidx.provider(
                    int(ipaddress.IPv4Address(ip))),
                "in_corpus": ip in corpus_ips,
            }
        (OUT_DIR / "scan_per_ip.json").write_text(
        json.dumps({"asof": ASOF, "honeypot_set": sorted(honeypot),
                    "eval_excluded": sorted(excluded),
                        "per_ip": per_ip_full}, ensure_ascii=False))
    by_layer = {}
    for ip, c in candidates.items():
        by_layer.setdefault(c["stratum"], []).append(c)
    (OUT_DIR / "candidates.json").write_text(json.dumps({
        "asof": ASOF,
        "rules": ["k_nonhoneypot>=2", "not in corpus.json all_ips",
                  "not in MISP cloud/CDN/DNS warninglists"],
        "funnel": funnel,
        "pool_by_stratum": dict(by_stratum),
        "component_coverage": dict(comp_in_pool),
        "hist_check": {"k_all_diffs": diff_all, "k_nh_diffs": diff_nh},
        "by_stratum": by_layer,
    }, ensure_ascii=False))
    (OUT_DIR / "stats.json").write_text(json.dumps({
        "funnel": funnel,
        "pool_by_stratum": dict(by_stratum),
        "component_coverage": dict(comp_in_pool),
        "corpus_overlap_in_r1": corpus_hits_in_r1,
        "cloudcdn_removed_in_r1r2": cloud_hits_in_r1r2,
        "hist_check": {"k_all_diffs": diff_all, "k_nh_diffs": diff_nh},
        "n_units_scanned": (n_units if not args.from_lookup else None),
        "wall_seconds": round(time.time() - t0, 1),
    }, ensure_ascii=False, indent=1))
    log(f"[9] written candidates.json / scan_per_ip.json / stats.json "
        f"-> {OUT_DIR}  total {time.time()-t0:.0f}s")
    return 0


if __name__ == "__main__":
    sys.exit(main())
