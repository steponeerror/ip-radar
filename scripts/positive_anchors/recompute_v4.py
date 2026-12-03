"""阳性锚清单 v3 → v4 重算(#798)。

只做一件事:按现行蜜罐派生声明(layered._honeypot_excluded,#796
折并后的单一真源)把蜜罐方法学源从每条主锚/备选的
``nonhoneypot_sources_at_sampling`` 与 ``evidence.sources_nonhoneypot``
剔掉,重算 ``evidence.k_nonhoneypot``。锚集合(IP)与证据其余字段
(components / sources_all / k_all / 蜜罐快照真值 / owner_ruling 换锚
账目)逐字节不动;不重跑 build_candidates 的选锚——那会按新快照
换人,#798 票面明确不做。

用法(仓根或工作树根):
  python3 scripts/positive_anchors/recompute_v4.py \
      [--in backend/ipdb/_eval/positive_anchors.json] [--out PATH]
缺省 --in = 仓内清单;--out 缺省 = 同目录 ``positive_anchors.v4.json``
(不覆盖原件,核对 diff 后再落位)。幂等:对 v4 输入重跑一遍 =
零剔除、逐字节不变。

核对纪律(#798):脚本断言被剔源集恰为 {honeypot_fyi, siberkapan}
(与 #796 三臂重算读数对账:4 条主锚 k 降 2→1 ×2、5→4、21→19);
投影自洽(nonhoneypot_sources_at_sampling == evidence.
sources_nonhoneypot,k_nonhoneypot == 长度)破坏即上抛。
"""
import argparse
import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]   # scripts/positive_anchors/<本文件> → 仓根
sys.path.insert(0, str(REPO / "backend"))

EXPECTED_REMOVED = {"honeypot_fyi", "siberkapan"}   # #796 补声明的两源
CHANGELOG_LINE = ("v4(2026-12-03,#798):按 #796 声明剔除 "
                  "honeypot_fyi / siberkapan 后重算非蜜罐源与 k;"
                  "锚集合与 v3 相同")


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--in", dest="inp", type=Path,
                    default=REPO / "backend/ipdb/_eval/positive_anchors.json")
    ap.add_argument("--out", dest="out", type=Path, default=None)
    args = ap.parse_args()
    out = args.out or args.inp.with_name("positive_anchors.v4.json")

    from ipdb import _registry
    from ipdb._eval.layered import _honeypot_excluded
    hp = _honeypot_excluded(_registry.sources())

    doc = json.loads(args.inp.read_text(encoding="utf-8"))
    removed_seen: set[str] = set()
    rows = []
    for grp in ("anchors", "alternates"):
        for a in doc[grp]:
            nh = a["nonhoneypot_sources_at_sampling"]
            new_nh = [s for s in nh if s not in hp]
            ev = a["evidence"]
            new_ev_nh = [s for s in ev["sources_nonhoneypot"] if s not in hp]
            removed = set(nh) - set(new_nh)
            assert removed == (set(ev["sources_nonhoneypot"])
                               - set(new_ev_nh)), \
                f"{a['ip']}: 锚面与 evidence 面被剔集不一致"
            if removed:
                removed_seen |= removed
                rows.append((grp, a["ip"], a["layer"],
                             ev["k_nonhoneypot"], len(new_nh),
                             removed))
            a["nonhoneypot_sources_at_sampling"] = new_nh
            ev["sources_nonhoneypot"] = new_ev_nh
            # 投影自洽(test_projection_matches_evidence_verbatim 同钉)
            ev["k_nonhoneypot"] = len(new_ev_nh)

    if doc.get("version") == 3:
        assert removed_seen == EXPECTED_REMOVED, \
            f"v3 → v4 被剔源集 = {sorted(removed_seen)}," \
            f" 预期恰为 {sorted(EXPECTED_REMOVED)}(#796 读数对账)"
        doc["version"] = 4
        doc.setdefault("changelog", []).append(CHANGELOG_LINE)
    else:
        # 幂等重跑:v4 上再跑零剔除、version 与 changelog 不动
        assert doc.get("version") == 4 and not removed_seen, \
            (doc.get("version"), sorted(removed_seen))

    text = json.dumps(doc, ensure_ascii=False, indent=1) + "\n"
    out.write_text(text, encoding="utf-8")

    print(f"剔除集(现行声明): {sorted(removed_seen) or '∅(幂等)'}")
    print(f"输出: {out}  ({len(text.encode())} bytes)")
    print(f"{'组':<10} {'IP':<16} {'层':<5} k_nh 旧→新  被剔源")
    for grp, ip, layer, old_k, new_k, removed in rows:
        print(f"{grp:<10} {ip:<16} {layer:<5} {old_k}→{new_k:<7} "
              f"{','.join(sorted(removed))}")


if __name__ == "__main__":
    main()
