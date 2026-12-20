"""E4 人工核对样本:裁决记录 + 追加入口 + 读数(#1030 E4a / #1403)。

设计稿 docs/reports/2026-12-18-678-eval-keyed-detailed/design.md §1.5;
任务书 docs/reports/2026-12-18-678-grill/brief-e4a.md。裁决文件路径定为
`backend/ipdb/_eval/key_verdicts.jsonl`(路径已定;首批行——E0 试运行批 10 条——
由 #1423 经转换脚本 backend/scripts/convert_e0_key_verdicts.py 入仓;
先例同目录 `positive_anchors.json`);只追加不改旧行,改判追加新行、
同键以最新一行为准(`read_latest`)。

并行写冲突策略(评审 P2-4):一批裁决只开一个 PR;git 合并冲突时两边都
保留,按 `judged_at` 排序恢复时间序,不改任何旧行;`supersedes` 指错了不
回改,追加一行新的纠正;`judged_at` 是秒级精度,同一批里同键重复行的
`supersedes` 只指向本批之前的那一行(批内互不指向)。

红线:本模块**永不抓任何链接**——核对人(所有者或授权代理,ADR 0017
修订 1)自己打开出处;这里只有文件读写与算术,没有网络调用(验收门 6)。
"""

import json
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

from .anchor_readouts import CP_LEVEL, _zero_event_upper, clopper_pearson

VERDICTS_FILE = Path(__file__).resolve().parent / "key_verdicts.jsonl"

SCHEMA = "key-verdict/1"          # 单行裁决的 schema
READOUT_SCHEMA = "keyed-verdict/1"  # 读数件的 schema

VERDICT_SET = ("malicious", "benign", "undetermined")
UNDET_REASONS = ("no_reference", "link_dead", "not_sure", "unsafe_to_open",
                 "reference_irrelevant")   # P2-8 订正:链接开了但内容与这条键无关
BASIS_SET = ("publisher_link", "source_fields", "own_lookup")

# 判「已判比例」的最小分母;不到它不出比例(宁少算,勿多算)
JUDGED_MIN_N = 10

# 设计稿 §1.5 的格 = 源 × 类型(#1556 起含第二波三哈希源)(够 30 条的 15 个 + ransomware_live
# 的 sha1/domain 两格按「全取」)。读数缺样本的格写「等人工核对」。
READOUT_GRID = tuple(sorted(
    (source, kind)
    for source, kinds in (
        ("threatfox", ("domain", "url", "md5", "sha1", "sha256")),
        ("tweetfeed", ("domain", "url", "md5", "sha256")),
        ("urlhaus", ("domain", "url")),
        ("ransomware_live", ("md5", "sha256", "url", "sha1", "domain")),
        ("netapi_domains", ("domain",)),
        # 第二波新哈希源(#1556;事实依据 docs 仓 facts-1531.md §1.4):
        # 三源 key_types = ("hash",),实际产键按各自数据形状开格——
        # loldrivers / aprensec_malware 带 sha256/sha1/md5 三列,
        # certsi_hashes 单列 sha256。开格 = #1531 试核入档的前置
        # (此前 _validate 对这些源名直接 VerdictError)。
        ("loldrivers", ("sha256", "md5", "sha1")),
        ("aprensec_malware", ("sha256", "md5", "sha1")),
        ("certsi_hashes", ("sha256",)),
    )
    for kind in kinds
))

# 读数格的封闭集(评审 P3-3/P3-5):source / kind 只许取网格里出现过的值
_CELL_SOURCES = tuple(sorted({s for s, _ in READOUT_GRID}))
_CELL_KINDS = tuple(sorted({k for _, k in READOUT_GRID}))
# 源 × 键型成对封闭(#1556):开什么格才收什么格,没开的键型同源也拒
_CELL_PAIRS = frozenset(READOUT_GRID)

# 抽样填的字段(核对人不可改):append 时以清单条目为准,verdicts 里
# 写同名键会被清单值盖回(评审 P2-3);references 同律——清单给的出处
# 不许被 verdicts 覆盖丢失。
# index_reconcile 取清单头部的 reconcile(E4b 清单头部记了对账状态,
# #1440 起落进裁决行;设计稿 §3.1「不完整……不进任何对照表」在这一环
# 有落点),形状 1 纯数组没有头部,写 None。
_SAMPLING_FIELDS = ("key", "kind", "source", "batch", "frame", "pilot",
                    "index_reconcile")
# 核对人填的字段
_HUMAN_FIELDS = ("verdict", "ctype_ok", "human_ctype", "undetermined_reason",
                 "basis", "references", "reference_opened")


class VerdictError(ValueError):
    """裁决行不合法(校验族;拒绝时文件一字不变)。"""


def _now_utc() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _load_batch(batch_file) -> tuple[list[dict], list[dict], dict | None]:
    """返回 (entries, verdicts, header)。header = dict 形状的整份文件
    (数组形状回 None),append 从 header["reconcile"] 取对账状态。

    1. 数组:条目即已填裁决的行(键天然在批次里;E0 试运行批这类
       不来自清单的批次);
    2. {"entries": [...]} 或 {"items": [...]}:条目即清单(E4b 的
       build_worklist 用 items,旧口径 entries,#1440 起追加入口两个
       键名都认,核对人拿命令产出的清单不用再手工改键名;两个键同时
       给 = 报错,不猜);
    3. dict 形状带 "verdicts" 时核对人只填 verdicts,append 校验每个
       verdict 键 ∈ entries 键(验收门 2 的「清单外的键」),并把
       kind/source/batch/frame/pilot/index_reconcile 从对应 entry
       (或头部)并进来。
    """
    doc = json.loads(Path(batch_file).read_text())
    header = None
    if isinstance(doc, dict):
        if "entries" in doc and "items" in doc:
            raise VerdictError(
                "批次文件同时有 entries 和 items,只能留一个")
        entries = doc.get("entries", doc.get("items"))
        verdicts = doc.get("verdicts", entries)
        header = doc
    else:
        entries = verdicts = doc
    if not isinstance(entries, list) or not isinstance(verdicts, list):
        raise VerdictError(
            "批次文件必须是数组,或 {\"entries\": [...], \"items\": [...], \"verdicts\": [...]}")
    return entries, verdicts, header


def _validate(verdict: dict, known_keys: set) -> dict:
    key = verdict.get("key")
    if not key:
        raise VerdictError("裁决行缺 key")
    if key not in known_keys:  # 空集 = 空清单,任何键都拒(评审 P2-3a)
        raise VerdictError(f"这条不在批次清单里: {key}")
    if verdict.get("source") not in _CELL_SOURCES:
        raise VerdictError(
            f"source 必须取 {' / '.join(_CELL_SOURCES)} 之一: {key}")
    if verdict.get("kind") not in _CELL_KINDS:
        raise VerdictError(
            f"kind 必须取 {' / '.join(_CELL_KINDS)} 之一: {key}")
    if (verdict.get("source"), verdict.get("kind")) not in _CELL_PAIRS:
        # #1556:该源没开这个键型的格,拒(宁少算,勿多算)
        raise VerdictError(
            f"source×kind 不在 READOUT_GRID 网格里: {key} "
            f"({verdict.get('source')}×{verdict.get('kind')})")
    verdict_in_set = verdict.get("verdict")
    if verdict_in_set not in VERDICT_SET:
        raise VerdictError(
            f"verdict 必须是 {' / '.join(VERDICT_SET)} 之一: "
            f"{key} -> {verdict_in_set!r}")
    reason = verdict.get("undetermined_reason")
    if verdict_in_set == "undetermined":
        if reason not in UNDET_REASONS:
            raise VerdictError(
                f"存疑必须给 undetermined_reason "
                f"({' / '.join(UNDET_REASONS)}): {key}")
    elif reason is not None:
        raise VerdictError(f"非存疑行 undetermined_reason 必须为 null: {key}")
    ctype_ok = verdict.get("ctype_ok")
    if ctype_ok is not None:
        if not isinstance(ctype_ok, bool):  # "yes" 之类不许混进分母(评审 P3-5)
            raise VerdictError(f"ctype_ok 必须是 true/false/null: {key}")
        if verdict_in_set != "malicious":
            raise VerdictError(
                f"只有判恶意才能填 ctype_ok(否则 null): {key}")
    basis = verdict.get("basis")
    if basis is not None:
        if (not isinstance(basis, list) or not basis
                or any(b not in BASIS_SET for b in basis)):
            raise VerdictError(
                f"basis 必须是非空列表,元素取 {' / '.join(BASIS_SET)}: {key}")
    judge = verdict.get("_judge")
    if not (isinstance(judge, str) and judge.strip()):
        raise VerdictError(f"judge 不能空: {key}")


def append(batch_file, *, judge: str, delegated: bool = False,
           mandate: str | None = None, out_path=VERDICTS_FILE) -> list[dict]:
    """追加入口:读填好裁决的批次文件 → 校验 → 算 supersedes → 追加落行。

    batch_file = 待核清单(核对人已在条目上填 verdict 等字段)。校验任一条
    不合法 → VerdictError,文件一字不变(先整批校验,再整批写)。
    返回写入的行列表。
    """
    if delegated and not (isinstance(mandate, str) and mandate.strip()):
        # ADR 0017 修订 1:授权代理代核必须有授权依据(评审 P3-5)
        raise VerdictError("delegated=True 必须给 mandate(授权依据)")
    entries, verdicts, header = _load_batch(batch_file)
    entry_by_key = {e.get("key"): e for e in entries
                    if isinstance(e, dict) and e.get("key")}
    merged: list[dict] = []
    for v in verdicts:
        if not isinstance(v, dict):
            raise VerdictError("裁决条目必须是对象")
        src = entry_by_key.get(v.get("key"), {})
        # 抽样字段 + references 以清单条目为准:清单有值就不许被 verdicts
        # 覆盖(评审 P2-3b;形状 2 里 verdicts 写 pilot=true/false 都被盖回)。
        row_in = dict(v)
        for f in (*_SAMPLING_FIELDS, "references"):
            if src.get(f) is not None:
                row_in[f] = src.get(f)
        # 对账状态取清单头部(条目不带这个键;没有头部时写 None,
        # 不冒充状态,#1440)。头部有 reconcile 时无条件以头部为准:
        # verdicts 自带的值不许压过(#1442 回修 P2-2)。
        if header and header.get("reconcile") is not None:
            row_in["index_reconcile"] = header["reconcile"]
        elif row_in.get("index_reconcile") is None:
            row_in["index_reconcile"] = (
                header.get("reconcile") if header else None)
        # 已知键集合一律传实集:形状 2 的空清单也传空集 = 任何键都拒
        # (评审 P2-3a;不再用 None 豁免)。
        _validate({**row_in, "_judge": judge}, set(entry_by_key))
        merged.append(row_in)

    latest = read_latest(out_path)
    now = _now_utc()
    rows: list[dict] = []
    for e in merged:
        prev = latest.get(e["key"])
        row = {"schema": SCHEMA,
               **{f: e.get(f) for f in _SAMPLING_FIELDS},
               **{f: e.get(f) for f in _HUMAN_FIELDS},
               "judge": judge, "delegated": bool(delegated),
               "mandate": mandate,
               "judged_at": now,
               "supersedes": prev["judged_at"] if prev else None}
        rows.append(row)
    with open(out_path, "a", encoding="utf-8") as fh:
        for row in rows:
            fh.write(json.dumps(row, ensure_ascii=False, sort_keys=True) + "\n")
    return rows


def read_latest(path=VERDICTS_FILE) -> dict:
    """每个键取最新一行(文件序即时间序:只追加,后行覆盖前行)。"""
    out: dict = {}
    p = Path(path)
    if not p.exists():
        return out
    with open(p, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            row = json.loads(line)
            out[row["key"]] = row
    return out


def _pct(k: int, n: int):
    return (k / n) if n else None


def _cell(rows: list[dict]) -> dict:
    n = len(rows)
    mal = sum(1 for r in rows if r["verdict"] == "malicious")
    ben = sum(1 for r in rows if r["verdict"] == "benign")
    und = n - mal - ben
    no_ref = sum(1 for r in rows
                 if r["verdict"] == "undetermined"
                 and r.get("undetermined_reason") == "no_reference")
    # 存疑按原因再分(任务书 brief-e4a.md「后者再分各 undetermined_reason
    # 几个」;评审 P2-5——设计稿只写 no_reference,按任务书);no_reference
    # 另保单列(可核率的分母用)。
    und_by_reason = {
        r: sum(1 for x in rows if x["verdict"] == "undetermined"
               and x.get("undetermined_reason") == r)
        for r in UNDET_REASONS}
    judged = mal + ben
    mal_lo, mal_hi = clopper_pearson(mal, n)
    j_lo, j_hi = clopper_pearson(mal, judged)
    ctype_rows = [r for r in rows if r.get("ctype_ok") is not None]
    ctype_ok = sum(1 for r in ctype_rows if r["ctype_ok"] is True)
    cell = {
        "n": n,
        "malicious": mal, "benign": ben, "undetermined": und,
        "undetermined_no_reference": no_ref,
        "undetermined_by_reason": und_by_reason,
        # 主读数 = 按抽样数的判恶意比例;核不了/拿不准都不算恶意 → 下界(宁少算)
        "malicious_rate_sampled": {
            "value": _pct(mal, n),
            "cp95": {"level": CP_LEVEL, "lo": mal_lo, "hi": mal_hi},
            "note": "下界(存疑不计入恶意)",
        },
        # 已判的:分母不到 10 不出比例,写「样本太少」
        "malicious_rate_judged": (
            {"value": _pct(mal, judged),
             "cp95": {"level": CP_LEVEL, "lo": j_lo, "hi": j_hi}}
            if judged >= JUDGED_MIN_N else "样本太少"),
        # 判良性比例;benign=0 只印零事件双侧上界(= cp(0,n) 上界,不并提单侧)
        "benign_rate": (
            {"value": _pct(ben, n),
             "cp95": {"level": CP_LEVEL,
                      "lo": clopper_pearson(ben, n)[0],
                      "hi": clopper_pearson(ben, n)[1]}}
            if ben > 0 else
            {"value": 0.0, "zero_event_upper_95": _zero_event_upper(ben, n)}),
        "verifiable_rate": _pct(n - no_ref, n),
        "ctype": {"ok": ctype_ok, "judged": len(ctype_rows)},
    }
    return cell


def readout(path=VERDICTS_FILE) -> dict:
    """读数 keyed-verdict/1:每个「源 × 类型」一格,只用每个键的最新一行。

    pilot=true 的行单列「试运行批(不入主读数)」;来自对账不完整批次的行
    单列 incomplete_cells(#1440,设计稿 §3.1:不完整的读数照常出数
    但不进任何对照表——声明 r 对照只读 cells,不完整的样本进不了表;
    读数件里单列留档,证据不灭失);文件不存在或为空 →
    全部格写「等人工核对」。
    """
    latest = read_latest(path)
    cells: dict = {}
    pilot_cells: dict = {}
    incomplete_cells: dict = {}
    for (source, kind), rows in sorted(
            _group_cells(latest).items()):
        # index_reconcile 缺席(旧行/形状 1 试运行批)当 complete 看,
        # 不把历史读数无声搬家(#1440;只有清单头部明确记 incomplete
        # 的批次才单列)。
        ok = [r for r in rows
              if (r.get("index_reconcile") or "complete") == "complete"]
        inc = [r for r in rows
               if (r.get("index_reconcile") or "complete") != "complete"]
        if ok:
            cells[f"{source}×{kind}"] = _cell(ok)
        if inc:
            incomplete_cells[f"{source}×{kind}"] = _cell(inc)
    for (source, kind), rows in sorted(
            _group_cells(latest, pilot_only=True).items()):
        pilot_cells[f"{source}×{kind}"] = _cell(rows)
    empty = not latest
    # index_reconcile 为 None 的非试核行(形状 1 纯数组、#1440 前的旧
    # 行)按完整计,但要给顶层计数(#1442 回修 P2-3),不许无声混进主格。
    default_complete_rows = sum(
        1 for row in latest.values()
        if not bool(row.get("pilot"))
        and row.get("index_reconcile") is None)
    # 缺样本的格点名(E3 渲染直接用;评审 P3-3)——按主格样本数算(#1425
    # P3-5):主格 n == 0 的格进名单,同名试核格不占名(仓里 threatfox×
    # domain 正是「试运行批 10 行在、主格零样本」,旧算法被试核格挤出名单)。
    # cells 只由 _group_cells 遇行建组,每格 n 必 ≥ 1,故 set(cells) 即
    # 「主格有样本」的格(评审 P3-1:显式 c["n"] > 0 过滤是空转)。
    grid_names = {f"{s}×{k}" for s, k in READOUT_GRID}
    # 只剩不完整批样本的格不算「等人工核对」(样本在,只是不进对照表)
    awaiting_cells = sorted(grid_names - set(cells) - set(incomplete_cells))
    return {
        "schema": READOUT_SCHEMA,
        "cells": {} if empty else cells,
        "pilot_cells": pilot_cells,
        "pilot_note": "试运行批(不入主读数)" if pilot_cells else None,
        "incomplete_cells": incomplete_cells,
        "incomplete_note": ("对账不完整批次的样本(设计稿 §3.1:不进对照表)"
                            if incomplete_cells else None),
        "default_complete_rows": default_complete_rows,
        "awaiting": ["等人工核对"] if empty else None,
        "awaiting_cells": awaiting_cells,
    }


def _group_cells(latest: dict, *, pilot_only: bool = False) -> dict:
    groups: dict = defaultdict(list)
    for row in latest.values():
        if bool(row.get("pilot")) != pilot_only:
            continue
        groups[(row["source"], row["kind"])].append(row)
    return groups


def readout_text(res: dict) -> str:
    """人读输出。缺样本的格写「等人工核对」。"""
    lines = [f"keyed-verdict/1 —— 人工核对读数"]
    if res["awaiting"]:
        lines.append("  文件为空或不存在:全部格等人工核对")
    for name, c in res["cells"].items():
        lines.append(f"  {name}: n={c['n']} 恶意={c['malicious']} "
                     f"良性={c['benign']} 存疑={c['undetermined']}"
                     f"(其中无出处={c['undetermined_no_reference']}) "
                     f"可核率={c['verifiable_rate']} "
                     f"分类对={c['ctype']['ok']}/{c['ctype']['judged']}")
    if res.get("default_complete_rows"):
        lines.append(f"  其中 {res['default_complete_rows']} 行"
                     "无对账状态,按完整计")
    for name, c in (res.get("pilot_cells") or {}).items():
        lines.append(f"  [试运行批(不入主读数)] {name}: n={c['n']}")
    for name, c in (res.get("incomplete_cells") or {}).items():
        lines.append(f"  [对账不完整批(不进对照表)] {name}: n={c['n']}")
    return "\n".join(lines)
