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

import io
import re
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Sequence

from . import _ops_store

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
_ROUND_ID_RE = re.compile(r"^\d{4}-\d{2}-\d{2}-\d{4}-[a-z]+(?:-r\d{1,3})?$")  # 可选 -rN 重放后缀(#969 评审:运行器与报告都允许)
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
