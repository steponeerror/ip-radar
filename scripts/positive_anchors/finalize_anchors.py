#!/usr/bin/env python3
"""#350 阳性锚清单定稿(brief-final.md 第 2/3 条的机械化;确定性,重跑逐字节一致)。

留档说明(#716 入仓):这是一次性换锚脚本,已按 2026-12-01 定稿跑完,
不再改成员集。它读 #716 **之前**形状的候选池(honyport `days` 是日
CSV 份数、`events` 跨日累加);#716 后 load_honyport 口径改为末份
快照累计值 + observation_span_days,若将来再换锚,先用新口径重建
候选池并对齐本脚本的 hp_days/hp_last 取数,再跑。
对齐时的具体坑(#716 评审必改 2):hp_days 第二键若直接换成
observation_span_days(按天 ceil),511 次平局的 102.68.84.104(约 2 小时)
与 169.58.196.50(12 分钟)会同分,顺位落到「最近仍活跃」会换成后者;
2026-12-01 的定稿以首末见原值定胜负,换锚结论以原值为准。

换人规则(任务书原文):
- 只换「现锚里 honyport 没看到、只有 smallbox 粗出处」的主锚;
- 同层换同层(保持三层各 10);
- 候选优先级 = ①honyport 事件数多 ②观测跨多天 ③最近仍活跃(末见晚)
  ④非蜜罐源里有非聚合簇的独立源 ⑤非云段;同分取 IP 字典序最小;
- 备选同步:被换出的主锚(本身是合格池成员)进备选,顶掉按同口径
  反序最弱的备选(事件少 > 天数少 > 末见早 > 无独立源 > 云段 >
  IP 字典序大)。

新锚 evidence = 候选池(candidates.json)条目原样嵌入,与草案同一条
抽取逻辑产出,不手填。
"""
import hashlib
import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]   # scripts/positive_anchors/<本文件> → 仓根
CAND = REPO / "dev/arch-r4-scan/350/candidates.json"
DRAFT = REPO / "backend/ipdb/_eval/positive_anchors.json"
STRATA = ["2-3", "4-8", "9+"]

sys.path.insert(0, str(REPO / "backend"))
from ipdb._eval.config import LINEAGE_CLUSTERS  # noqa: E402


def hp_days(e):
    """旧形状的 days = 日 CSV 份数(#716 前口径)。新形状没有 days → 直接炸,
    不静默归零(头注释「重跑前须对齐」的机器门;#716 评审建议 5)。"""
    hp = e["components"]["honyport"]
    if hp and "days" not in hp:
        raise ValueError(
            "候选池已是 #716 后形状(无 days):先对齐 hp_days/hp_last 取数再跑(见头注释)")
    return len(hp["days"]) if hp and hp.get("days") else 0


def hp_last(e):
    hp = e["components"]["honyport"]
    return (hp["last_seen"] or "")[:10] if hp else ""


def has_independent(e):
    """非蜜罐源里有非聚合簇(独立)源。"""
    return any(s not in LINEAGE_CLUSTERS for s in e["sources_nonhoneypot"])


def in_rank(e):
    """换入优先序:事件多 > 天数多 > 末见晚 > 有独立源 > 非云段 > IP 字典序小。"""
    return (
        -e["components"]["honyport"]["events_total"],
        -hp_days(e),
        tuple(-int(x) for x in hp_last(e).split("-")) if hp_last(e) else (),
        not has_independent(e),
        e.get("cloud_provider") is not None,
        e["ip"],
    )


def alt_weak_rank(a):
    """备选弱序(越弱越靠前):事件少 > 天数少 > 末见早 > 无独立源 > 云段 > IP 字典序大。"""
    e = a["evidence"]
    hp = e["components"]["honyport"]
    last = hp_last(e)
    return (
        hp["events_total"] if hp else 0,
        hp_days(e),
        tuple(int(x) for x in last.split("-")) if last else (0, 0, 0),
        has_independent(e),
        e.get("cloud_provider") is None,
        tuple(-int(x) for x in a["ip"].split(".")),
    )


def wrap(e):
    """候选池条目 → 锚条目(与草案→清单同一条转换逻辑)。"""
    return {
        "ip": e["ip"],
        "layer": e["stratum"],
        "components_seen": [c for c in ("honyport", "smallbox")
                            if e["components"].get(c)],
        "nonhoneypot_sources_at_sampling": e["sources_nonhoneypot"],
        "evidence": e,
    }


def main():
    pool = json.loads(CAND.read_text())["by_stratum"]
    doc = json.loads(DRAFT.read_text())
    used = {a["ip"] for a in doc["anchors"]} | {a["ip"] for a in doc["alternates"]}

    outs = [a for a in doc["anchors"] if not a["evidence"]["components"]["honyport"]]
    assert outs and all(a["layer"] == outs[0]["layer"] for a in outs), "预期同层"

    layer = outs[0]["layer"]
    avail = sorted(
        (e for e in pool[layer]
         if e["components"]["honyport"] and e["ip"] not in used),
        key=in_rank)
    assert len(avail) >= len(outs)

    swaps = []
    for out in outs:
        e = avail[len(swaps)]
        indep = [s for s in e['sources_nonhoneypot']
                 if s not in LINEAGE_CLUSTERS]
        indep_note = ("含独立源 " + "/".join(indep) if indep
                      else "全属聚合簇")
        why = (f"honyport {e['components']['honyport']['events_total']} 事件、"
               f"跨 {hp_days(e)} 天、末见 {hp_last(e)};非蜜罐源 "
               f"{'/'.join(e['sources_nonhoneypot'])}({indep_note})"
               f";{'非' if e.get('cloud_provider') is None else ''}云段")
        swaps.append({
            "out": {"ip": out["ip"], "layer": out["layer"],
                    "reason": "honyport 未见,仅 smallbox 周快照粗出处(主人指「出处粗」半边)"},
            "in": {"ip": e["ip"], "layer": layer, "why": why},
        })

    # 锚面替换
    by_ip = {s["out"]["ip"]: s for s in swaps}
    in_by_ip = {s["in"]["ip"]: wrap(e) for s, e in
                zip(swaps, avail[:len(swaps)])}
    new_anchors = []
    for a in doc["anchors"]:
        if a["ip"] in by_ip:
            s = by_ip[a["ip"]]
            new_anchors.append(in_by_ip[s["in"]["ip"]])
        else:
            new_anchors.append(a)

    # 备选同步:换出主锚进备选,顶掉同口径最弱
    n = len(swaps)
    kicked = sorted(doc["alternates"], key=alt_weak_rank)[:n]
    kicked_ips = {a["ip"] for a in kicked}
    alt_swaps = [{"out": {"ip": a["ip"], "layer": a["layer"],
                          "reason": "同口径最弱备选(蜜罐事件最少等,让位给换出的合格主锚)"}
                  for a in kicked}]
    alt_in = [wrap({**out["evidence"]}) for out in outs]
    new_alternates = [a for a in doc["alternates"] if a["ip"] not in kicked_ips]
    new_alternates += alt_in

    doc["anchors"] = sorted(new_anchors,
                            key=lambda a: (STRATA.index(a["layer"]), a["ip"]))
    doc["alternates"] = sorted(new_alternates,
                               key=lambda a: (STRATA.index(a["layer"]), a["ip"]))
    doc["status"] = "final"
    doc["owner_ruling"] = {
        "date": "2026-12-01",
        "delegated_selection": True,
        "ruling_quote": "§1.5-1 接受,看看三台蜜罐是否有更合适的情报。你看着选",
        "rule": ("只换蜜罐未见(仅 smallbox)的主锚;同层换同层(三层各 10 不变);"
                 "候选优先级 = honyport 事件数多 > 观测跨多天 > 最近仍活跃 > "
                 "非蜜罐源有非聚合簇独立源 > 非云段;同分取 IP 字典序最小;"
                 "换出主锚进备选顶掉同口径最弱备选"),
        "swaps": swaps,
        "alternates_swaps": alt_swaps,
        "unchanged": len(doc["anchors"]) - n,
    }

    ips = sorted(a["ip"] for a in doc["anchors"] + doc["alternates"])
    assert len(ips) == len(set(ips)) == 40
    sha = hashlib.sha256("\n".join(ips).encode()).hexdigest()[:16]

    DRAFT.write_text(json.dumps(doc, ensure_ascii=False, indent=1) + "\n",
                     encoding="utf-8")
    print(json.dumps({"swaps": swaps, "alternates_kicked": sorted(kicked_ips),
                      "new_member_sha16": sha, "unchanged": doc["owner_ruling"]["unchanged"],
                      "layers": {s: sum(1 for a in doc["anchors"] if a["layer"] == s)
                                 for s in STRATA}}, ensure_ascii=False, indent=1))


if __name__ == "__main__":
    main()
