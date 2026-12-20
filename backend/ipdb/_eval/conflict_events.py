# backend/ipdb/_eval/conflict_events.py
"""verdict_conflict 事件读数件(#1593,#744 探索 38 §4 票一)。

现状缺口:metrics.conflict 的 detail((ip, ctype) 对)在 write_report
落盘面被裁(_metric_to_json 只收 dict detail),月报通篇无冲突节——
冲突事件(良性断言 × 指控同场)不留痕,每次都要考古轮文件。哲学①
「证据永不灭失」:本模块把每次冲突事件落成 NDJSON 读数件(一轮一件,
命名随 {source}-{ts} 工件族),月报「冲突事件」节只读本件(数据单一
真源;无件 → 「本轮无读数件」哨兵,不把缺证据写成 0,哲学②)。

不改冲突判定与合并算法(_merge.verdict_conflict 语义不动,#1593 不做
面);只把已判出的冲突原样落盘。写盘失败不炸轮(警告后返回 None)。
"""
import datetime as _dt
import json
import re
from collections import Counter
from pathlib import Path

from .._types import _ACCUSING  # 指控章单一口径(anchors.py 同款借道)


def collect_conflict_events(snapshot: dict) -> list[dict]:
    """快照 → 冲突事件行(纯函数)。

    逐 (ip, ctype) 分组验 verdict_conflict;benign/指控证人从 details
    归因(details 缺证人的旧载荷 → 空名单不猜,无证据即无话)。
    证人去重按源名(宁少算:同源多条 detail 不双计)。"""
    events = []
    for ip, res in snapshot.items():
        for ctype, ca in (res.get("classifications") or {}).items():
            if not ca.get("verdict_conflict"):
                continue
            benign, accusing = set(), set()
            for d in (ca.get("details") or []):
                src, v = d.get("source"), d.get("verdict")
                if not src or not v:
                    continue
                if v == "benign":
                    benign.add(src)
                elif v in _ACCUSING:
                    accusing.add(src)
            events.append({
                "ip": ip,
                "ctype": ctype,
                "verdict": ca.get("verdict"),
                "confidence": ca.get("confidence"),
                "benign_sources": sorted(benign),
                "accusing_sources": sorted(accusing),
            })
    return events


def write_conflict_events(events: list[dict], model_dir: Path,
                          source_name: str) -> Path | None:
    """事件行 → NDJSON 读数件(model/conflict-events-<source>-<ts>.ndjson)。

    一轮(单源消融)一件;空事件也落件(0 例是有读数的结论,与
    「无读数件」三态分立,同 load_anchor_conflict 口径)。逐行 = 事件
    字段 + source/generated_at(消费方按行聚合起止)。写盘失败不炸轮
    (#1593 验收面:警告后 None,消融报告照常)。"""
    try:
        model_dir = Path(model_dir)
        model_dir.mkdir(parents=True, exist_ok=True)
        ts = _dt.datetime.now(_dt.timezone.utc).strftime("%Y%m%d-%H%M%S")
        today = _dt.datetime.now(_dt.timezone.utc).date().isoformat()
        out = model_dir / f"conflict-events-{source_name}-{ts}.ndjson"
        with out.open("w", encoding="utf-8") as f:
            for ev in events:
                row = {"source": source_name, "generated_at": today, **ev}
                f.write(json.dumps(row, ensure_ascii=False, default=str)
                        + "\n")
        return out
    except OSError as e:
        print(f"警告: 冲突事件读数件写盘失败({e});轮照常(#1593)")
        return None


def load_conflict_events(model_dir: Path, *,
                         not_before: float | None = None) -> list[dict] | None:
    """model/ 下 conflict-events-*.ndjson → 事件行(含 _artifact 名,
    供月报起止读数);无件 → None(「本轮无读数件」哨兵的判据)。坏行
    跳过不炸(宁少算)。

    not_before(评审 P1-1):报告目录跨月累积,不带时间门会把历史月
    旧件当「本轮」读数(哨兵也永远出不来);月轮传本轮起点(先例
    monthly.load_keyed_evidence 同律),只认 mtime 晚于起点的本轮新件;
    手工跑传 None 不设门。"""
    files = sorted(Path(model_dir).glob("conflict-events-*.ndjson")) \
        if Path(model_dir).is_dir() else []
    if not_before is not None:
        kept = []
        for p in files:
            try:
                if p.stat().st_mtime > not_before:
                    kept.append(p)
            except OSError:
                continue
        files = kept
    if not files:
        return None
    rows: list[dict] = []
    for p in files:
        try:
            lines = p.read_text(encoding="utf-8").splitlines()
        except OSError:
            continue
        for line in lines:
            try:
                d = json.loads(line)
            except ValueError:
                continue
            if isinstance(d, dict):
                rows.append({"_artifact": p.name, **d})
    return rows


def render_conflict_events_section(rows: list[dict] | None) -> list[str]:
    """月报「冲突事件」节(#1593;纯函数,工件消费方同真源)。

    数据只来自读数件(哲学②):rows None → 「本轮无读数件」哨兵;
    有件零行 → 0 例。节内容 = 次数、去重 IP 清单(附起止:首见/末见
    工件名内的时间戳)、最常打架的源对(benign × 指控 组合计数)。"""
    header = "## 冲突事件(#1593,verdict_conflict 读数件)"
    if not isinstance(rows, list):
        return [header, "",
                "- 本轮无读数件(月轮消融腿未产或写盘失败,见腿日志"
                "(评审 P2-1);缺读数不写成 0,哲学②)"]
    # 口径(评审 P1-1):只读本轮读数件(load 侧 not_before 门)、事件按
    # 键去重计数、源列为首见工件。跨源回声:静态层(benign/reserved 等
    # 共享层)上的冲突会进当月每个源的候选快照,逐源落件——不去重就把
    # 同一事件算 N 次,哲学③回声不是印证。
    ts_re = re.compile(r"(\d{8}-\d{6})\.ndjson$")

    def _ts(name: str) -> str:
        m = ts_re.search(name)
        return m.group(1) if m else ""
    keyed = sorted(rows, key=lambda r: (_ts(str(r.get("_artifact", ""))),
                                        str(r.get("_artifact", ""))))
    events: dict = {}
    for r in keyed:
        key = (str(r.get("ip")), str(r.get("ctype")), str(r.get("verdict")),
               str(r.get("confidence")),
               json.dumps(r.get("benign_sources"), sort_keys=True),
               json.dumps(r.get("accusing_sources"), sort_keys=True))
        ev = events.setdefault(key, {"row": r, "arts": []})
        ev["arts"].append(str(r.get("_artifact", "")))
    ips: dict = {}
    pair_counter: Counter = Counter()
    for ev in events.values():
        ip = str(ev["row"].get("ip"))
        ips.setdefault(ip, []).append(ev)
        for b in (ev["row"].get("benign_sources") or []):
            for a in (ev["row"].get("accusing_sources") or []):
                pair_counter[(b, a)] += 1  # 只按去重后事件计,不按行计
    lines = [header, "",
             "- 口径: 本轮读数件(月轮只认 not_before 之后新件),"
             "事件按 (ip, ctype, verdict, confidence, 证人) 去重,"
             "源列为首见工件",
             f"- 冲突事件 {len(events)} 例(去重前 {len(rows)} 行),"
             f"涉及 {len(ips)} 地址"
             f"({'、'.join(sorted(ips)) if ips else '无'})"]

    def _span(name: str) -> str:
        m = ts_re.search(name)
        return m.group(1) if m else name
    for ip in sorted(ips):
        evs = ips[ip]
        arts = [a for ev in evs for a in ev["arts"]]
        uniq_arts = sorted(set(arts), key=_span)  # 按件名内 ts 排序(评审 P1-1:不按件名字母序)
        first, last = _span(uniq_arts[0]), _span(uniq_arts[-1])
        first_last = (f"{first} → {last}" if len(uniq_arts) > 1 else first)
        n_seen_files = len({a for ev in evs for a in ev["arts"]})
        lines.append(f"  - {ip}: {len(evs)} 例,见于 {n_seen_files} 件读数件"
                     f"(起止 {first_last})")
    if pair_counter:
        tops = ", ".join(f"{b} × {a}({n})"
                         for (b, a), n in pair_counter.most_common(3))
        lines.append(f"- 最常打架的源对: {tops}")
    else:
        lines.append("- 最常打架的源对: 无(事件行缺证人归因,旧载荷)")
    lines.append(f"- 读数源 model/ 下 conflict-events-*.ndjson "
                 f"{len({r.get('_artifact') for r in rows})} 件")
    return lines


def replay_anchor_rounds(rounds_dir: Path, out_path: Path) -> list[dict]:
    """运营锚巡检工件 → 冲突事件行回放(#1593 验收:同数据重跑比对)。

    扫 <rounds_dir>/<round>-health*/08-anchor-sweep.json,conflict=True
    的锚逐行落 out_path(NDJSON,同读数件行形;round 代替 source)。
    旧工件无 benign_sources 字段 → null(诚实面:当时没记,不猜
    infra_services)。accusers 兼收旧形(纯源名字符串)与新形
    ({source, first_seen, ref},#1258)。"""
    rows = []
    seen_base: set[str] = set()
    for p in sorted(Path(rounds_dir).glob("*-health*/08-anchor-sweep.json")):
        # 回放轮去重(评审 P1-2,load_anchor_conflict 同律):-rN 目录是
        # 原轮审计复制,conflict 行原样同现——按去 -rN 尾的基轮去重,
        # 宁少算(哲学③),round 也写基轮名。
        base = re.sub(r"-r\d+$", "", p.parent.name)
        if base in seen_base:
            continue
        try:
            d = json.loads(p.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError, ValueError):
            continue
        seen_base.add(base)
        for r in (d.get("results") or []):
            if not (isinstance(r, dict) and r.get("conflict") is True):
                continue
            accusers = [a if isinstance(a, str) else str(a.get("source"))
                        for a in (r.get("accusers") or [])]
            rows.append({
                "source": base,
                "round": base,
                "ip": str(r.get("ip")),
                "ctype": None,
                "verdict": r.get("verdict"),
                "confidence": r.get("confidence"),
                "benign_sources": r.get("benign_sources"),
                "accusing_sources": sorted(a for a in accusers if a),
            })
    out_path = Path(out_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("w", encoding="utf-8") as f:
        for row in rows:
            f.write(json.dumps(row, ensure_ascii=False) + "\n")
    return rows


def main(argv: list[str] | None = None) -> int:
    """CLI:python -m ipdb._eval.conflict_events <rounds_dir> --out <ndjson>"""
    import sys
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv or argv[0].startswith("-"):
        print("用法: python -m ipdb._eval.conflict_events "
              "<ops rounds 目录> --out <ndjson 路径>", file=sys.stderr)
        return 2
    rounds_dir = Path(argv[0])
    out = Path(argv[argv.index("--out") + 1]) if "--out" in argv \
        else Path("conflict-events-replay.ndjson")
    rows = replay_anchor_rounds(rounds_dir, out)
    rounds = sorted({r["round"] for r in rows})
    print(f"DONE: {len(rows)} 行 / {len(rounds)} 轮"
          f"({'、'.join(rounds) if rounds else '无'}) → {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
