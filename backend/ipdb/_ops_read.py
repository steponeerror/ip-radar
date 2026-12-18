"""P3 ops 只读面(票 #135):包/台账/判例列表与详情、kws 检索、导出 zip。

- 全部只读零写入;ops 根唯一拼写 = _ops_store.ops_root(裁④);
- _schema.md 非判例:列表/详情排除(检索排除同口径),导出随库携带保持
  自描述(P1 import_seeds 口径);
- 导出 = precedents/ 全量 + ledger.md;固定 zip 时间戳(1980-01-01)+ 排序
  遍历 → 同树两次导出字节一致(无损回算,哲学 1);
- 列表/检索倒序(日期前缀文件名 = 新条目先见,与包列表同惯例);
- 读缺失树 = 先 init(幂等)再读:空是真实态,不是 404(P2 spawn 前置
  init 同判例——目录缺失会让 rg 伪装 rc=2 基础设施故障)。
"""

import copy
import io
import json
import logging
import re
import threading
import zipfile

from collections import OrderedDict
from datetime import datetime, timezone
from pathlib import Path
from typing import Sequence

from . import _ops_store

logger = logging.getLogger(__name__)

_ZIP_EPOCH = (1980, 1, 1, 0, 0, 0)  # 固定时间戳:导出确定性(可回算)


def parse_kws(kws: str) -> list[str]:
    """检索串 → 词表:逗号/空白分隔,去空(P4 搜索框单输入友好形)。"""
    return [p for p in kws.replace(",", " ").split() if p]


def _resolve(kind: str, name: str) -> Path:
    _ops_store.validate_ops_filename(name)
    return _ops_store.ops_root() / kind / name


# 正文第一个 `**结论:` 行(#961 跟进 2026-12-07:旧中间格式报告的结论在
# 正文不在标题,列表 API 标题不够用);去 `**` 标记后出海。惰性组匹配到第一个
# `**` 为止(S-3 修批:锚 `$` 会吃进 why 里后续 `**粗体**` 的尾部,两键出垃圾)。
_CONCL_RE = re.compile(r"^\*\*结论:\s*(.*?)\s*\*\*")
# 「## 分型读数」节里能当档位推导原料的行(幸存/抑制/假设/锚巡检/入队/排队;
# 发现轮旧格式入队计数行形「- 入队:enqueued=0 skipped=0 flagged=0」)。
_TIER_MATERIAL_RE = re.compile(r"幸存信号|抑制信号|假设[:：]|锚巡检|入队|enqueued|排队")


def _conclusion(text: str) -> str | None:
    """正文第一个 `**结论:` 行去标记(档案页存量报告状态翻译,#961 跟进:
    行内一句的显示原料);没有 = None(前端不编造,宁少算)。"""
    for line in text.splitlines():
        m = _CONCL_RE.match(line.strip())
        if m:
            return m.group(1).strip() or None
    return None


def _tier_hint(text: str, conclusion: str | None) -> str | None:
    """档位推导原料(后端不推档位,只给原料;推导统一在前端
    opsReport.legacyStatus 一处):结论行原文优先;结论缺(2026-11-22 前
    中间格式)取「## 分型读数」节幸存/抑制/假设/锚巡检/入队/排队行的原文
    分号拼接;都没有 = None(前端推不出 = unknown,不编)。"""
    if conclusion is not None:
        return conclusion
    material: list[str] = []
    in_sec = False
    for line in text.splitlines():
        if line.startswith("## "):
            in_sec = line.strip() == "## 分型读数"
            continue
        if in_sec and line.startswith("- ") and _TIER_MATERIAL_RE.search(line):
            material.append(line[2:].strip())
    return ";".join(material) or None


def _headline(text: str) -> str | None:
    """全文第一个 `# ` 行后的文本(档案页改造第 1 步:列表行显结论一句;
    #961 评审 S-11:docstring 对齐实现——非首行,是全文第一个 `# ` 行);
    无 `# ` 行(旧格式包,2026-10-23 前)= None(前端不编造,宁少算)。"""
    for line in text.splitlines():
        if line.startswith("# "):
            return line[2:].strip()
    return None


def list_packages() -> list[dict]:
    """包列表:仅 *.md,按名倒序(新包先见),带 size/modified(ISO-UTC)
    + headline(全文第一个 `# ` 行标题文本;旧格式包 = None)
    + conclusion(正文第一个 `**结论:` 行去标记)与 tier_hint(档位推导
    原料:结论行或分型读数原文;#961 跟进 2026-12-07——存量旧报告一个字
    不改,状态翻译只在页面解析层)。读败 = 三键全 None(宁少算)。"""
    _ops_store.init_ops_tree()
    out = []
    for p in sorted((_ops_store.ops_root() / "packages").glob("*.md"), reverse=True):
        st = p.stat()
        try:
            text = p.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            text = ""
        conclusion = _conclusion(text)
        out.append({
            "name": p.name, "size": st.st_size,
            "modified": datetime.fromtimestamp(
                st.st_mtime, tz=timezone.utc).isoformat(),
            "headline": _headline(text),
            "conclusion": conclusion,
            "tier_hint": _tier_hint(text, conclusion),
        })
    return out


def read_package(name: str) -> str:
    """包全文逐字;不存在/名字形状非法显式报错(不伪装空)。"""
    path = _resolve("packages", name)
    if not path.is_file():
        raise FileNotFoundError(f"裁决包不存在: {name}")
    return path.read_text(encoding="utf-8")


def read_ledger() -> str:
    """台账全文(表头自建,空树 = 仅表头)。"""
    _ops_store.init_ops_tree()
    return (_ops_store.ops_root() / "ledger.md").read_text(encoding="utf-8")


# ── 台账结构化解析(档案页第 2 步·历史执行 T1;设计 ledger-design.md §2.1)──
#
# 解析收到后端一处:前端两处切列(opsLedger.ts / 每日摘要 _render_digest)里,
# 摘要已改用本函数;旧 read_ledger() 全文接口原样保留(归档 zip 与「看原始
# 文件」仍走它,逐字契约测试不动)。写口转义(\|)见 _ops_store.append_ledger
# / lib.sh ledger_append 同批注释。

# 读侧去转义哨兵:先把 \\| 换成它再按 | 切列,切完换回,原文无损还原。
# 私用区码位 U+E000(修批评审 S-2:原生含 NUL 的台账在去转义时不会被误换回 |)。
_LEDGER_ESC = "\ue000"

_LEDGER_FROZEN_HEADER = "| 日期 | 轮次 | model | 用量 | 备注 |"
_LEDGER_SEP_RE = re.compile(r"^\|[-: |]+\|$")
_ROUND_ID_RE = re.compile(r"^\d{4}-\d{2}-\d{2}-\d{4}-[a-z]+(?:-r\d{1,3})?$")
# 修批评审 S-1(#969):放宽可选 -rN 重放后缀——运行器/报告轮号律允许
# (run-health.mjs:33 / run-discover.mjs:75 / run-add.mjs:82 / abort-round.mjs:48
# / round-report.mjs:41);仓内今天无生成方,正则先行对齐防误判 unknown。
_ROUND_HHMM_RE = re.compile(r"^\d{4}-\d{2}-\d{2}-(\d{4})-")
_ERROR_CODE_RE = re.compile(r"error_code=([A-Za-z_][A-Za-z0-9_]*)")
_USAGE_RE = re.compile(r"\b(in|out|total|cost)=([^\s|]+)")

# 行类固定名单(kind;设计 §2.1。轮型是自由字符串不当名单,health/discover
# 有人话,其余如 add 原样——add-round.mjs ADD_LEDGER_TAG 会写 add 行)。


def _ledger_unescape(s: str) -> str:
    return s.replace(_LEDGER_ESC, "|")


def _parse_ledger_line(line: str, line_no: int) -> dict:
    """单行 → 记录 dict(字段形状见 parse_ledger_records 文档)。"""
    rec = {
        "line_no": line_no, "raw": line, "date": "", "kind": "unknown",
        "event": "unknown", "round_type": "", "round_id": "", "start_hhmm": "",
        "model_label": "", "usage": None, "note_raw": "", "error_code": "",
        "channel": "", "breaker_code": "", "consec": None, "threshold": None,
        "malformed": True, "extra_note": "",
    }
    esc = line.replace("\\|", _LEDGER_ESC)
    s = esc.strip()
    if not (s.startswith("|") and s.endswith("|")):
        rec["note_raw"] = line  # 首尾竖线不齐的理论外形状:整行当 unknown 收
        return rec
    segments = s[1:-1].split("|")
    rec["malformed"] = len(segments) != 5  # 竖线数 ≠6 ⇔ 格数 ≠5(设计 §2.1)
    cells = [seg.strip() for seg in segments[:4]]
    while len(cells) < 4:
        cells.append("")
    date_s, round_cell, model_cell, usage_cell = cells
    rec["date"] = _ledger_unescape(date_s)
    rec["round_type"] = _ledger_unescape(round_cell)
    rec["model_label"] = _ledger_unescape(model_cell)
    # 备注列 = 第 5 格起的全部(断表行「剩下全部归备注」,设计 §2.1 修法);
    # 末尾连续空段(「…:  |  |  |」尾巴)切掉——raw 完整保留,证据不丢。
    note_segs = segments[4:]
    if len(note_segs) > 1:
        rec["extra_note"] = _ledger_unescape("|".join(note_segs[1:]).strip())
    while note_segs and not note_segs[-1].strip():
        note_segs.pop()
    note = _ledger_unescape("|".join(note_segs).strip())
    rec["note_raw"] = note
    if usage_cell and usage_cell != "—":
        parts = dict(_USAGE_RE.findall(_ledger_unescape(usage_cell)))
        rec["usage"] = {k: parts.get(k, "") for k in ("in", "out", "total", "cost")}

    kind, event, round_id, error_code = "unknown", "", "", ""
    channel = breaker_code = ""
    consec = threshold = None
    # 失败标签按轮型拼(steps.mjs appendFailureLedger 调用方):pipeline-failed /
    # pipeline-discover-failed(修批 P2-1;设计 §2.1 来源明写 pipeline(-discover)?)。
    m = re.match(r"^pipeline(?:-[a-z]+)*-failed:(\S+)", note)
    if m:
        if _ROUND_ID_RE.match(m.group(1)):  # 轮号形状校验(修批 P2-6):不过 = unknown,宁少算
            kind, round_id = "round_failed", m.group(1)
            em = _ERROR_CODE_RE.search(note)  # 错误码在同备注
            if em:
                error_code = em.group(1)
    else:
        m = re.match(r"^pipeline(?:-[a-z]+)*:(\S+)$", note)
        if m and _ROUND_ID_RE.match(m.group(1)):  # 成功轮:health/discover 走 LEDGER_TAGS,add 走 ADD_LEDGER_TAG;轮号形状校验同 P2-6
            kind, round_id = "round_ok", m.group(1)
        elif note.startswith("budget_monthly refused"):
            # 月帽拒跑留痕(budget.mjs appendRefusalTrace 写口,修批 P1-1;评审裁:
            # kind=spawn_failed / event=budget_refused,码=备注首词,不用猜)
            kind, event = "spawn_failed", "budget_refused"
            error_code = "budget_monthly"
        elif note.startswith("spawn"):
            # 桥侧启动失败(_ops_rounds._infra/db_locked/信封违背/线程兜底/车道保险丝)
            kind = "spawn_failed"
            em = _ERROR_CODE_RE.search(note)
            if em:
                error_code = em.group(1)
            event = "spawn_rejected" if note.startswith("spawn 拒跑") else "spawn_error"
        elif note.startswith("admin 取消"):
            kind = "cancelled"
            event = ("admin_cancel_pipe_stuck" if "管道未关" in note
                     else "admin_cancel")
            rm = re.search(r"round=(\d{4}-\d{2}-\d{2}-\d{4}-[a-z]+(?:-r\d{1,3})?)", note)
            if rm:
                round_id = rm.group(1)  # 取消目标轮号(备注 round= 词面)
        elif note.startswith("breaker_"):
            # 断路器三转移(breaker.mjs ledgerNote);第 2 格是轮次 ID 不是轮型
            kind = "breaker"
            event = note.split(" ", 1)[0]
            cm = re.search(r"\bchannel=([a-z_]+)", note)
            if cm:
                channel = cm.group(1)
            bm = re.search(r"\bcode=([a-z_]+)", note)
            if bm:
                breaker_code = bm.group(1)
            sm = re.search(r"\bconsec=(\d+)", note)
            if sm:
                consec = int(sm.group(1))
            tm = re.search(r"OPS_BREAKER_THRESHOLD=(\d+)", note)
            if tm:
                threshold = int(tm.group(1))
            if _ROUND_ID_RE.match(round_cell):
                round_id, rec["round_type"] = round_cell, ""
        elif note.startswith("memory_peak_bytes="):
            kind = "memory_peak"
            event = ("memory_peak_unchanged" if "轮内未破" in note
                     else "memory_peak")
        elif note.startswith("boot 扫描"):
            kind = "system_note"  # boot 孤儿扫描留痕(_ops_rounds.recover_inflight)
            event = "boot_scan"
        elif re.match(r"^tools=\d+ sdk=\S+$", note):
            kind = event = "legacy_direct"  # 旧 agent 直跑行(写口已退役,#559)
    if not event:
        event = kind
    if round_id:
        hm = _ROUND_HHMM_RE.match(round_id)
        if hm:
            rec["start_hhmm"] = hm.group(1)  # ID 里的 HHMM 原样,展示层再加冒号
    rec.update(kind=kind, event=event, round_id=round_id, error_code=error_code,
               channel=channel, breaker_code=breaker_code, consec=consec,
               threshold=threshold)
    return rec


def parse_ledger_records(text: str) -> list[dict]:
    """台账全文 → 结构化记录列表(档案页历史执行 T1;设计 §2.1 字段表)。

    - 纯函数:只吃字符串不碰文件(单测直接喂);line_no 从全文第 1 行数起;
    - 跳过标题/空行/冻结表头/分隔行;数据行逐行判 kind,先认备注词面再认
      model 列;认不出 = unknown(宁少算,不猜);
    - 备注里的写口转义 \\| 去转义还原(note_raw = 写入方原串);raw 一字不改
      (证据不灭失);竖线断表行 malformed=true,仍尽量判 kind;
    - 返回文件顺序 = 写入顺序(唯一全序);页面「新在前」由消费方排(设计 §2.2:
      轮 ID 的 HHMM 是开始时刻,补记行会跳位,不作排序键)。
    """
    records: list[dict] = []
    for line_no, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped or not stripped.startswith("|"):
            continue  # 标题行 / 空行
        if stripped == _LEDGER_FROZEN_HEADER or _LEDGER_SEP_RE.match(stripped):  # strip 后比对(修批评审 S-3:带尾空白的表头不判数据行)
            continue  # 冻结表头 / 分隔行
        records.append(_parse_ledger_line(line, line_no))
    return records


def list_precedents() -> list[str]:
    """判例文件名列表(_schema.md 排除,倒序 = 新判例先见)。"""
    _ops_store.init_ops_tree()
    names = (p.name for p in (_ops_store.ops_root() / "precedents").glob("*.md")
             if not p.name.startswith("_"))
    return sorted(names, reverse=True)


# ── 聚合 / 折叠 / 其他记录 / 轮次汇总(档案页历史执行 T2;设计
# ledger-design.md §2.2/§2.3,裁决 1/2/3/4)────────────────────────────

# 「其他记录」行类(裁决 3:内存峰值 + 早期直跑,表尾开关,缺省不进 records,
# 不进 N;system_note / unknown 不在此列——它们缺省视图仍显示,宁少算不藏证据)。
OTHER_RECORD_KINDS = frozenset({"memory_peak", "legacy_direct"})


def split_other_records(records: list[dict]) -> tuple[list[dict], list[dict]]:
    """记录 → (主表记录, 其他记录)(裁决 3;两表相加 = 全部记录,零丢弃)。"""
    main = [r for r in records if r["kind"] not in OTHER_RECORD_KINDS]
    other = [r for r in records if r["kind"] in OTHER_RECORD_KINDS]
    return main, other


def fold_spawn_failures(
    records: list[dict],
) -> tuple[list[dict], set[int]]:
    """启动失败行按「同日 + 同轮型」折叠,组内 ≥2 才折(裁决 2;设计 §2.2)。

    返回 (fold_groups, folded_line_nos):组元素 {date, round_type, count,
    line_nos, codes};codes = error_code 计数(无码行归 "" 键,不猜码)。
    键不放错误码:同日「基础设施 2 + 模型 1」折一行「失败 3 次」才贴所有者
    原话(设计 §2.2 反面已裁)。first/last 时间不出海:启动失败行只有日期列
    (天粒度,lib.sh date +%F),组内时刻不可得,给值即编造;前端点开逐条
    取 line_nos 对应原文。round_failed 永不进折叠(每条都是真轮次)。
    """
    buckets: dict[tuple[str, str], list[dict]] = {}
    for r in records:
        if r["kind"] == "spawn_failed":
            buckets.setdefault((r["date"], r["round_type"]), []).append(r)
    fold_groups: list[dict] = []
    folded: set[int] = set()
    for (day, round_type), rows in buckets.items():
        if len(rows) < 2:
            continue  # 单条不折,照旧单独一行
        codes: dict[str, int] = {}
        for r in rows:
            codes[r["error_code"]] = codes.get(r["error_code"], 0) + 1
        fold_groups.append({
            "date": day, "round_type": round_type, "count": len(rows),
            "line_nos": [r["line_no"] for r in rows], "codes": codes,
        })
        folded.update(r["line_no"] for r in rows)
    return fold_groups, folded


def _aggregate_scope(entries: list[dict]) -> dict:
    """一组记录 → 一个聚合块(按月 / 按天 / 总计同形;设计 §2.2 + 任务书
    「失败数按错误码」)。成本只加 cost= 有值且可解析的行,取不到不计也
    不当 0(无证据即无话);cost_missing_rows = 取不到 cost= 的行数
    (修批评审 P2-2(#969):用量格有字但无 cost= 也算——与 ops 月度准入
    monthSpendOfLedgerText 的 skipped 同口径(budget.mjs:103-104),不只
    用量整体为空;样本对账 118 两个口径相同:样本 141 条用量行全带 cost=)。
    usage_totals 同律:逐段(in/out/total)有值才加,非数字令牌跳过不 500
    (修批评审 S-2);全无 = None。取消行成本归 cost_failed(主会话裁,
    修批 P2-3:取消的是真轮次,按设计 §2.5 归失败筛选);cost_other =
    其余行(启动失败 / 其他记录行)的成本(样本 7 行早期直跑 0.01081001
    也在总账 0.23369700 里——设计稿「成功 + 失败 = 总计」只在无其他记录
    成本时成立,差额单独出海不混进两项)。"""
    ok_by_type: dict[str, int] = {}
    failed_by_code: dict[str, int] = {}
    spawn_by_code: dict[str, int] = {}
    cancelled = breaker_events = cost_missing = 0
    cost_ok = cost_failed = cost_other = None
    u_in: int | None = None
    u_out: int | None = None
    u_total: int | None = None
    for r in entries:
        kind = r["kind"]
        if kind == "round_ok":
            rt = r["round_type"]
            ok_by_type[rt] = ok_by_type.get(rt, 0) + 1
        elif kind == "round_failed":
            ec = r["error_code"]
            failed_by_code[ec] = failed_by_code.get(ec, 0) + 1
        elif kind == "spawn_failed":
            ec = r["error_code"]
            spawn_by_code[ec] = spawn_by_code.get(ec, 0) + 1
        elif kind == "cancelled":
            cancelled += 1
        elif kind == "breaker":
            breaker_events += 1
        usage = r["usage"]
        # cost 取不到(空 / 非数字,修批 P2-2/S-2)→ 计缺失;用量分段照加。
        cost_value = None
        cost = usage.get("cost") if usage else None
        if cost:
            try:
                cost_value = float(cost)
            except ValueError:
                cost_value = None
        if cost_value is not None:
            if kind == "round_ok":
                cost_ok = (cost_ok or 0.0) + cost_value
            elif kind in ("round_failed", "cancelled"):  # 取消行归失败(修批 P2-3 主会话裁)
                cost_failed = (cost_failed or 0.0) + cost_value
            else:
                cost_other = (cost_other or 0.0) + cost_value
        else:
            cost_missing += 1
        for seg in ("in", "out", "total"):
            token = usage.get(seg) if usage else None
            if not token:
                continue
            try:  # S-2(#969):非数字令牌跳过,不让整个接口 500
                n = int(token)
            except ValueError:
                continue
            if seg == "in":
                u_in = (u_in or 0) + n
            elif seg == "out":
                u_out = (u_out or 0) + n
            else:
                u_total = (u_total or 0) + n
    return {
        "ok_by_type": dict(sorted(ok_by_type.items())),
        "failed_by_code": dict(sorted(failed_by_code.items())),
        "spawn_failed_by_code": dict(sorted(spawn_by_code.items())),
        "cancelled": cancelled,
        "breaker_events": breaker_events,
        "cost_ok": round(cost_ok, 8) if cost_ok is not None else None,
        "cost_failed": round(cost_failed, 8) if cost_failed is not None else None,
        "cost_other": round(cost_other, 8) if cost_other is not None else None,
        "cost_total": round((cost_ok or 0.0) + (cost_failed or 0.0)
                            + (cost_other or 0.0), 8)
        if cost_ok is not None or cost_failed is not None or cost_other is not None
        else None,
        "cost_missing_rows": cost_missing,
        "usage_totals": {"in": u_in, "out": u_out, "total": u_total},
    }


def aggregate_ledger_records(records: list[dict]) -> dict:
    """全部记录 → {by_month, by_day, total}(设计 §2.2;范围 = 全部台账行,
    含其他记录的成本与缺失计数——和 monthSpendOfLedgerText 同一口径,
    测试用样本对账:total 成本 0.23369700 = 该函数样本读数)。月份/日期键
    排序出海(确定性)。"""
    by_month: dict[str, list[dict]] = {}
    by_day: dict[str, list[dict]] = {}
    for r in records:
        if not re.match(r"^\d{4}-\d{2}-\d{2}$", r["date"]):
            continue  # 修批评审 S-4(#969):日期格不是日期形状的行不进月/日键,不落垃圾键;总计照收
        by_month.setdefault(r["date"][:7], []).append(r)
        by_day.setdefault(r["date"], []).append(r)
    return {
        "by_month": {m: _aggregate_scope(rows)
                     for m, rows in sorted(by_month.items())},
        "by_day": {d: _aggregate_scope(rows)
                   for d, rows in sorted(by_day.items())},
        "total": _aggregate_scope(records),
    }


def ledger_overview(text: str) -> dict:
    """台账全文 → /api/ops/ledger/records 响应体(T2 填实;设计 §2.1/§2.2)。

    records = 主表记录(不含其他记录;被折明细仍在内——fold_groups.line_nos
    指进 records 取原文,前端收行/展开用);n = 缺省筛选行数(裁决 4:=
    主表行 − 被折明细 + 折叠行;样本 = 167 − 26 + 7 = 148)。
    """
    records = parse_ledger_records(text)
    main, other = split_other_records(records)
    fold_groups, folded = fold_spawn_failures(main)
    return {
        "records": main,
        "other_records": other,
        "fold_groups": fold_groups,
        "aggregates": aggregate_ledger_records(records),
        "n": len(main) - len(folded) + len(fold_groups),
    }


# ── 轮次汇总(设计 §2.3:按请求 ID 批读 rounds/<ID>/ 两文件 + mtime 缓存)──

_ROUND_SUMMARY_MAX_IDS = 100  # 一屏行数量级;批量按请求 ID 读,不一次读全部
_ROUND_SUMMARY_CACHE_CAP = 500  # 进程内 mtime 缓存 LRU 上限(设计 §2.3)
# 已收尾轮次两文件不再变:稳态每轮只读一次;在飞轮 mtime 变 → 换键重读。
_round_summary_cache: OrderedDict[tuple, dict] = OrderedDict()
# 修批评审 P2-1(#969):路由是同步 def,FastAPI 放线程池跑;并发请求会在
# 多个线程里同时改这个 OrderedDict(get→move_to_end 窗口内被淘汰 →
# KeyError → 整批 500)。全路径一把模块级锁,段短无 IO。
_round_summary_cache_lock = threading.Lock()


def parse_round_summary_ids(raw: str) -> list[str]:
    """ids 查询串 → 校验过的轮次 ID 列表(形状正则防路径穿越;设计 §2.3)。

    空 / 超 100 / 任一 ID 形状不符 = ValueError(路由转 422,不静默截断)。
    """
    ids = [s.strip() for s in raw.split(",") if s.strip()]
    if not ids or len(ids) > _ROUND_SUMMARY_MAX_IDS:
        raise ValueError(
            f"ids 数量须 1..{_ROUND_SUMMARY_MAX_IDS},得到 {len(ids)}")
    for rid in ids:
        if not _ROUND_ID_RE.match(rid):
            raise ValueError(f"轮次 ID 形状非法: {rid!r}")
    return ids


def _read_json_if_exists(path: Path):
    """JSON 文件读;缺文件 = None(缺席是真实态,不打);坏 JSON = 打一行
    warning 带路径再回 None(#1341:在场但坏不静默——OpsPage 台账耗时/成本列
    瞬空时人该知道是撕口件不是零)。返回结构不变,对应键仍 None。"""
    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        return None
    except UnicodeDecodeError:  # 返工 P1-1(#1341):非法 UTF-8 撕口件也走「在场但坏」,不许穿出变 500
        logger.warning("工件在场但坏:%s", path)
        return None
    try:
        return json.loads(text)
    except ValueError:
        logger.warning("工件在场但坏:%s", path)
        return None


def round_summary(round_id: str) -> dict:
    """单轮汇总(设计 §2.3 形):state.json 各步 dur_ms 之和 = steps_s
    (裁决 1,与报告 round-report.mjs 同口径),steps = 逐步 [{name, dur_ms}]
    (修批评审 S-9(#969),T4 详情用);monthly = {spend, cap} 取自
    state.json monthly_admission;09-budget.json readings 取 wall_s /
    model_calls / usage.cost。缺目录 / 缺文件 / 坏 JSON → 对应键
    None(has_budget 只看 budget 文件,修批评审 S-8:state 坏不改它;
    stages 不是列表 / 是名字串的轮(如 discover 镜像)无 dur_ms 证据,
    steps_s / steps = None 不编 0)。进程内 mtime 缓存:key 含文件路径
    (测试换数据根不串)+ 两文件 mtime_ns;命中即 LRU 提权,超帽淘汰最旧;
    全程持锁(P2-1),命中回 deepcopy 副本(S-5)。"""
    state_path = _ops_store.ops_root() / "rounds" / round_id / "state.json"
    budget_path = state_path.parent / "09-budget.json"
    mtimes = []
    for p in (state_path, budget_path):
        try:
            mtimes.append(p.stat().st_mtime_ns)
        except OSError:
            mtimes.append(None)
    key = (str(state_path), *mtimes)
    with _round_summary_cache_lock:
        hit = _round_summary_cache.get(key)
        if hit is not None:
            try:
                _round_summary_cache.move_to_end(key)
            except KeyError:  # 理论面:锁下不会发生,防御性保留
                pass
            return copy.deepcopy(hit)  # S-5(#969):回副本,调用方改字典不污染缓存
    summary: dict = {
        "steps_s": None, "steps": None, "monthly": None,
        "wall_s": None, "model_calls": None, "cost": None,
        "status": None, "stage": None, "error_code": None,
        "started_at": None, "updated_at": None, "has_budget": False,
    }
    state = _read_json_if_exists(state_path)
    if isinstance(state, dict):
        total_ms = 0
        has_dur = False
        stages = state.get("stages")
        if not isinstance(stages, list):  # S-2(#969):stages 非列表不 500,该轮无步时序证据
            stages = []
        steps: list[dict] = []
        for stage in stages:
            if not isinstance(stage, dict):
                continue
            dur = stage.get("dur_ms")
            if isinstance(dur, (int, float)):
                total_ms += dur
                has_dur = True
            steps.append({"name": stage.get("name"), "dur_ms": dur})  # S-9(#969):逐步时长出海给 T4 详情;无 dur 不编,原样 None
        if has_dur:
            summary["steps_s"] = round(total_ms / 1000, 3)
            summary["steps"] = steps
        monthly = state.get("monthly_admission")  # S-9(#969):本月花费/上限(真源 = state.json,round-report.mjs:475 同读;09-budget readings.monthly 是其镜像)
        if isinstance(monthly, dict):
            summary["monthly"] = {"spend": monthly.get("spend"),
                                  "cap": monthly.get("cap")}
        summary["status"] = state.get("status")
        summary["stage"] = state.get("stage")
        summary["error_code"] = state.get("error_code")
        summary["started_at"] = state.get("started_at")
        summary["updated_at"] = state.get("updated_at")
    budget = _read_json_if_exists(budget_path)
    if isinstance(budget, dict):
        summary["has_budget"] = True
        readings = budget.get("readings")
        if isinstance(readings, dict):
            summary["wall_s"] = readings.get("wall_s")
            summary["model_calls"] = readings.get("model_calls")
            usage = readings.get("usage")
            if isinstance(usage, dict):
                summary["cost"] = usage.get("cost")
    with _round_summary_cache_lock:
        # S-5(#969):在飞轮 mtime 变会留同路径旧键,插入前先清同路径旧项,不占配额。
        for stale in [k for k in _round_summary_cache if k[0] == key[0]]:
            del _round_summary_cache[stale]
        _round_summary_cache[key] = summary
        while len(_round_summary_cache) > _ROUND_SUMMARY_CACHE_CAP:
            _round_summary_cache.popitem(last=False)
    return summary


def rounds_summary(ids: list[str]) -> dict[str, dict]:
    """批量:逐 ID round_summary;目录不存在的 ID 回全 None 项(非 404,
    设计 §2.3);键 = 轮次 ID,前端按 ID 取数。"""
    return {rid: round_summary(rid) for rid in ids}


def read_precedent(name: str) -> str:
    """判例全文逐字;_schema.md 非判例 → 不存在(列表/检索同口径)。"""
    if name.startswith("_"):
        raise FileNotFoundError(f"判例不存在: {name}(_ 前缀为库内说明/索引件,非判例)")
    path = _resolve("precedents", name)
    if not path.is_file():
        raise FileNotFoundError(f"判例不存在: {name}")
    return path.read_text(encoding="utf-8")


def search_precedents(keywords: Sequence[str]) -> list[str]:
    """kws 检索:P1 rg_search_precedents(OR、大小写不敏感、_schema.md 排除),
    命中倒序;rc≥2 基础设施故障原样上抛(不伪装空,T2 Minor-3 判例)。"""
    return sorted(_ops_store.rg_search_precedents(keywords), reverse=True)


def export_zip_bytes() -> bytes:
    """全量判例(含 _schema.md)+ 台账 → 内存 zip 字节。

    precedents 空目录不产空目录项(zip 无目录项语义,判例缺失 = 仅
    ledger.md,形状在而非 404)。"""
    _ops_store.init_ops_tree()
    root = _ops_store.ops_root()
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for path in sorted((root / "precedents").glob("*.md")):
            _add(zf, f"precedents/{path.name}", path)
        _add(zf, "ledger.md", root / "ledger.md")
    return buf.getvalue()


def _add(zf: zipfile.ZipFile, arcname: str, path: Path) -> None:
    info = zipfile.ZipInfo(arcname, date_time=_ZIP_EPOCH)
    info.compress_type = zipfile.ZIP_DEFLATED
    info.external_attr = 0o644 << 16
    zf.writestr(info, path.read_bytes())
