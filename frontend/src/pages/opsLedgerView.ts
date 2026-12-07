// opsLedgerView.ts — 历史执行大表纯函数面(档案页第 2 步·历史执行 T4)。
// 数据真源 = GET /api/ops/ledger/records(后端 _ops_read.ledger_overview:
// 解析/折叠/聚合全在后端,设计 ledger-design.md §2.1/§2.2);本文件只做
// 展示层行装配:一轮一行(新在前)、折叠组收行、筛选闭集、报告包按轮次 ID
// 精确关联(设计 §1 第 4 条:新名逐字、旧名三段重排、早期只能同日同型)。
import type { OpsLedgerFoldGroup, OpsLedgerRecord, OpsRoundSummary } from "../api";
import { readOpsRoundsSummary } from "../api";

// 筛选闭集(裁决 3;真源 = useAdminRoute.LEDGER_FILTERS,地址栏 ?filter=)。
export type LedgerFilterId = "all" | "health" | "discover" | "failed" | "breaker";

// 一表行 = 单条记录,或一个折叠组(裁决 2:启动失败同日同型 ≥2 折一行;
// 被折明细仍指得到——members 按 fold.line_nos 从 records 取原文,点开逐条)。
export type LedgerDisplayRow =
  | { key: string; kind: "record"; rec: OpsLedgerRecord }
  | { key: string; kind: "fold"; fold: OpsLedgerFoldGroup; members: OpsLedgerRecord[] };

// 真轮次行类(裁决 6「只数真轮次」同口径):启动失败行没有轮次 ID/时刻,
// 轮次页(过去轮次)不收;历史执行页全收。
// 六列列键(两页共用;列头词条 = ops.col.*,列头逐字一致由共用行组件保证;
// 住数据模块——组件文件只出组件,react-refresh/only-export-components)。
export const LEDGER_TABLE_COLS = ["time", "type", "result", "duration", "cost", "report"] as const;

export const ROUND_KINDS = ["round_ok", "round_failed", "cancelled"] as const;

// 展示行装配:文件序 = 旧在前(lib.sh 追加写),渲染翻序新在前(先按日期倒序、
// 同日按行号倒序——行号 = 写入顺序,是对每行都存在的全序,设计 §2.2 排序);
// 被折行从主表收走,折叠组锚在其最新成员的位置(新在前时组出现在当天最新处)。
export function buildLedgerRows(
  records: OpsLedgerRecord[],
  foldGroups: OpsLedgerFoldGroup[],
): LedgerDisplayRow[] {
  const byLine = new Map(records.map((r) => [r.line_no, r]));
  const folded = new Set<number>();
  const groupAt = new Map<number, { fold: OpsLedgerFoldGroup; members: OpsLedgerRecord[] }>();
  for (const fold of foldGroups) {
    const members: OpsLedgerRecord[] = [];
    for (const ln of fold.line_nos) {
      folded.add(ln);
      const rec = byLine.get(ln);
      if (rec) members.push(rec);
    }
    if (members.length > 0) {
      groupAt.set(Math.max(...fold.line_nos), { fold, members });
    }
  }
  const rows: LedgerDisplayRow[] = [];
  for (let i = records.length - 1; i >= 0; i--) {
    const rec = records[i];
    const g = groupAt.get(rec.line_no);
    if (g) rows.push({ key: `fold:${g.fold.date}:${g.fold.round_type}`, kind: "fold", fold: g.fold, members: g.members });
    else if (!folded.has(rec.line_no)) rows.push({ key: `rec:${rec.line_no}`, kind: "record", rec });
  }
  return rows;
}

// 筛选(设计 §2.5):健康轮/发现轮 = 该轮型的所有轮次行(成败都算,含折叠);
// 失败 = round_failed + spawn_failed + cancelled(不分轮型,折叠行也在);
// 断路器 = breaker。其他记录不进任何 chips(表尾开关,裁决 3)。
export function applyLedgerFilter(rows: LedgerDisplayRow[], filter: LedgerFilterId): LedgerDisplayRow[] {
  if (filter === "all") return rows;
  return rows.filter((row) => {
    if (row.kind === "fold") {
      if (filter === "failed") return true;
      return (filter === "health" || filter === "discover") && row.fold.round_type === filter;
    }
    const k = row.rec.kind;
    if (filter === "failed") return k === "round_failed" || k === "spawn_failed" || k === "cancelled";
    if (filter === "breaker") return k === "breaker";
    return (
      (filter === "health" || filter === "discover") &&
      row.rec.round_type === filter &&
      (k === "round_ok" || k === "round_failed" || k === "spawn_failed" || k === "cancelled")
    );
  });
}

// 汇总接口分批拉(>100 个轮次 ID 拆多请求,后端 /api/ops/rounds/summary
// 单请求上限 100,422 保护);已收尾轮次后端有 mtime 缓存,稳态每轮只读一次盘。
export async function fetchSummaries(ids: string[]): Promise<Record<string, OpsRoundSummary>> {
  const out: Record<string, OpsRoundSummary> = {};
  for (let i = 0; i < ids.length; i += ROUND_FETCH_CHUNK) {
    Object.assign(out, await readOpsRoundsSummary(ids.slice(i, i + ROUND_FETCH_CHUNK)));
  }
  return out;
}
const ROUND_FETCH_CHUNK = 100; // 后端单请求上限

const escapeRe = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

// 行 ↔ 报告包关联(设计 §1 第 4 条三情形):
// ① 新名包(`<轮次ID>.md`,回放带 -rN 后缀)= 轮次 ID 逐字相等;
// ② 旧名包(`YYYY-MM-DD-<轮型>-HHMM.md`)= 日期、HHMM、轮型三段重排;
// ③ 早期直跑行(无轮次 ID)只能按「同日同型」挂 → possible,按钮写
//    「可能的报告」(同日多包分不清谁是谁,宁少算不并错行)。
export function pkgsForRecord(
  pkgNames: string[],
  rec: OpsLedgerRecord,
): { exact: string[]; possible: string[] } {
  if (rec.round_id) {
    const re = new RegExp(`^${escapeRe(rec.round_id)}(?:-r\\d+)?\\.md$`);
    const exact = pkgNames.filter((n) => re.test(n));
    if (exact.length > 0) return { exact, possible: [] };
    // 旧名:三段重排(设计 §1:38/38 全中)
    const oldName = `${rec.date}-${rec.round_type}-${rec.start_hhmm}.md`;
    return pkgNames.includes(oldName) ? { exact: [oldName], possible: [] } : { exact: [], possible: [] };
  }
  if (rec.kind === "legacy_direct") {
    const re = new RegExp(`^${escapeRe(rec.date)}-${escapeRe(rec.round_type)}-\\d{4}\\.md$`);
    return { exact: [], possible: pkgNames.filter((n) => re.test(n)) };
  }
  return { exact: [], possible: [] };
}

// 孤儿包 = 台账全量都挂不上的包(失败先于记账等)——关联对全量 records 算,
// 不只对可见窗口(票 #742 教训:窗口外行的包不是孤儿);possible(早期同日
// 同型)也算挂上(宁少算:不误判孤儿)。
export function orphanPkgs(pkgNames: string[], records: OpsLedgerRecord[]): string[] {
  const matched = new Set<string>();
  for (const rec of records) {
    const hits = pkgsForRecord(pkgNames, rec);
    for (const p of hits.exact) matched.add(p);
    for (const p of hits.possible) matched.add(p);
  }
  return pkgNames.filter((p) => !matched.has(p));
}

// 用量原文串(usage 对象 → 台账第 4 格原形状;title 证据不灭失,缺段如实 —)。
export function usageRaw(u: NonNullable<OpsLedgerRecord["usage"]>): string {
  return `in=${u.in ?? "—"} out=${u.out ?? "—"} total=${u.total ?? "—"} cost=${u.cost ?? "—"}`;
}
