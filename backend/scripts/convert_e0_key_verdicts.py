# backend/scripts/convert_e0_key_verdicts.py
"""E0 式试核样本件 → key-verdict/1 批次文件(#1423)。

输入是 E0 抽样核对的样本件(JSONL,一行一条,字段 key / key_type /
source / verdict(中文)/ verdict_reason / adjudicator / adjudicated_at /
sampling_batch / evidence_link / reference_link_opened / owner_reviewed /
ioc_id 等),输出是 `ipdb._eval.key_verdicts.append` 可直接吃的形状 1
批次(纯数组,条目即裁决行——键天然在批次里,「清单外键的试核批」
由此形状表达,不需要绕过校验)。

只做字段名与枚举值映射,不补任何样本件里没有的字段(证据永不灭失:
样本件原件留档不动,这里不改写事实):

- key_type → kind;source → source(必须落在读数网格封闭集里)
- sampling_batch → batch;frame 样本件没有 → None(不编)
- verdict:恶意→malicious、良性→benign、存疑→undetermined
- 存疑行按 verdict_reason 实际内容对 undetermined_reason:
  链接开了但内容与这条键无关(脱节/无关)→ reference_irrelevant;
  有出处但打不开(打不开/反爬/超时)→ link_dead;
  对不上的行直接报错退出,不硬塞(宁少算,勿多算)。
- evidence_link → references(仅收 http(s) 链接,没有就空列表)
- reference_link_opened → reference_opened
- ctype_ok / human_ctype / basis 样本件没有 → None/空(不编)
- pilot 缺省 True(试核批,不进主读数);--no-pilot 关掉

用法:
    python backend/scripts/convert_e0_key_verdicts.py <样本件.jsonl> <批次.json>
入仓(裁决 judge 取样本件 adjudicator,delegated=True 带授权依据):
    见 ipdb._eval.key_verdicts.append 的签名。
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from ipdb._eval.key_verdicts import _CELL_KINDS, _CELL_SOURCES  # noqa: E402

# 中文裁决词 → schema 封闭集
VERDICT_MAP = {"恶意": "malicious", "良性": "benign", "存疑": "undetermined"}

# verdict_reason 内容 → undetermined_reason 关键词(按实际措辞逐条核对过;
# 新样本出现别的措辞时先人工归好类再扩表,不许脚本硬塞)
IRRELEVANT_HINTS = ("脱节", "无关")
DEAD_HINTS = ("打不开", "反爬", "超时")
# 「同上」= 该行 verdict_reason 明写沿用上一行,继承上一行的归类
# (样本件原文本意,不是编);上一行不是存疑或没归类则报错。
SAME_AS_PREV_PREFIX = "同上"


def map_row(raw: dict, *, pilot: bool = True, prev: dict | None = None) -> dict:
    key = raw.get("key")
    if not key:
        raise ValueError("样本行缺 key")
    kind = raw.get("key_type")
    if kind not in _CELL_KINDS:
        raise ValueError(f"{key}: key_type {kind!r} 不在读数网格键型封闭集里")
    source = raw.get("source")
    if source not in _CELL_SOURCES:
        raise ValueError(f"{key}: source {source!r} 不在读数网格源封闭集里")
    zh_verdict = raw.get("verdict")
    if zh_verdict not in VERDICT_MAP:
        raise ValueError(f"{key}: verdict {zh_verdict!r} 无法映射")
    verdict = VERDICT_MAP[zh_verdict]
    reason = None
    if verdict == "undetermined":
        text = raw.get("verdict_reason") or ""
        if any(h in text for h in IRRELEVANT_HINTS):
            reason = "reference_irrelevant"
        elif any(h in text for h in DEAD_HINTS):
            reason = "link_dead"
        elif text.startswith(SAME_AS_PREV_PREFIX) and prev is not None \
                and prev.get("undetermined_reason"):
            reason = prev["undetermined_reason"]
        else:
            raise ValueError(
                f"{key}: verdict_reason 对不上任何 undetermined_reason, "
                f"停下回报,不硬塞: {text!r}")
    link = raw.get("evidence_link")
    references = [link] if isinstance(link, str) and link.startswith("http") else []
    return {
        "key": key,
        "kind": kind,
        "source": source,
        "batch": raw.get("sampling_batch"),
        "frame": None,
        "pilot": bool(pilot),
        "verdict": verdict,
        "ctype_ok": None,
        "human_ctype": "",
        "undetermined_reason": reason,
        "basis": None,
        "references": references,
        "reference_opened": bool(raw.get("reference_link_opened")),
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("sample", help="E0 样本件(JSONL,一行一条)")
    ap.add_argument("out", help="输出批次文件(纯数组,给 append 用)")
    ap.add_argument("--no-pilot", action="store_true",
                    help="不标试核批(缺省 pilot=true)")
    args = ap.parse_args(argv)
    rows = []
    for i, line in enumerate(
            Path(args.sample).read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        try:
            row = map_row(json.loads(line), pilot=not args.no_pilot,
                          prev=rows[-1] if rows else None)
            rows.append(row)
        except (ValueError, json.JSONDecodeError) as exc:
            print(f"样本件第 {i} 行: {exc}", file=sys.stderr)
            return 2
    Path(args.out).write_text(
        json.dumps(rows, ensure_ascii=False, indent=1) + "\n",
        encoding="utf-8")
    print(f"{len(rows)} 行 → {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
