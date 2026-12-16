// opsTable.ts — 运营面表格统一件(票 #148 首创,#149 档案面复用;spec #146
// 「表格统一」)。T4(档案页第 2 步)起台账旧切列退役:LEDGER_COL_KEYS /
// LEDGER_CELL / usageText / noteText 已删(历史执行大表六列走 OpsLedgerTable
// 共用件,解析归后端);本文件余相对时间/判例日期/表类小件,两页仍同源。
// 统一规则:数字列右对齐(硬规②,类名由组件面施加);时间统一相对时间 +
// title 完整戳。

// 相对时间(词条复用 sources.timeAgo.*——一个概念一个拼写)。dateLike =
// 台账日期(YYYY-MM-DD,精度即日)或包 modified(ISO);title = 证据串
// 原样(完整戳,证据不灭失);不可解析 → 未知(不猜)。
export function relTime(dateLike: string, now: number): {
  key: string;
  vars?: Record<string, string | number>;
  title: string;
} {
  const ms = now - Date.parse(dateLike);
  if (Number.isNaN(ms)) return { key: "sources.timeAgo.unknown", title: dateLike };
  const min = Math.floor(ms / 60000);
  if (min < 1) return { key: "sources.timeAgo.justNow", title: dateLike };
  if (min < 60) return { key: "sources.timeAgo.minutes", vars: { n: min }, title: dateLike };
  const hr = Math.floor(min / 60);
  if (hr < 24) return { key: "sources.timeAgo.hours", vars: { n: hr }, title: dateLike };
  return { key: "sources.timeAgo.days", vars: { n: Math.floor(hr / 24) }, title: dateLike };
}

// 判例文件名日期前缀(#149):判例命名约定 = YYYY-MM-DD-<slug>.md(注入判例
// 与人裁落判例同形,同 OpsPackagesSection.PRECEDENT_REF_RE / 后端 _ops_store
// 命名面)。判例列表 API 只返回文件名(string[],无 size/mtime)——相对时间
// 从文件名日期派生(day 精度,同台账行);无日期前缀名 → null,调用方不显
// 时间(宁少算不猜)。大小无源可得,零后端红线下降级不显(裁 A,2026-10-21)。
export function precDate(name: string): string | null {
  const m = name.match(/^(\d{4}-\d{2}-\d{2})-/);
  return m ? m[1] : null;
}

// 条目创建日(#1218 痛点4):条目 id 命名约定 = YYYY-MM-DD-item-<hash>(后端
// _ops_items.create_item 产),id 前缀才是「这张单什么时候开的」的正确时间源;
// 条目文件的 mtime 会被迁机/批量重写整体刷掉(_ops_items.py:443 的已知问题),
// 前端消费侧改从 id 派生。无日期前缀 → null,调用方回落 mtime(宁少算不猜)。
export function itemIdDate(id: string): string | null {
  const m = id.match(/^(\d{4}-\d{2}-\d{2})-item-/);
  return m ? m[1] : null;
}

// 条目时间显示(#1218 痛点4,Uptime Kuma Datetime.vue 借鉴:>1 天给绝对时间戳):
// 优先用 id 前缀派生的创建日;>30 天直接给绝对日期(「六周的事看着像 14 天」
// 的误判根除);≤30 天沿用 relTime。id 无日期前缀时回落 mtime(原口径)。
const ITEM_ABS_DAYS = 30;
export function itemCreatedTime(id: string, modified: string, now: number): {
  key: string;
  vars?: Record<string, string | number>;
  title: string;
} {
  const day = itemIdDate(id);
  // 日期取服务器本地日(_ops_items.py:223 date.today()),与 UTC 比较差一天内
  // ——精度本就是「天」,只影响 30 天线附近的条目(评审 P2-1)
  const src = day ? `${day}T00:00:00Z` : modified;
  const ms = now - Date.parse(src);
  if (!Number.isNaN(ms) && day && ms > ITEM_ABS_DAYS * 86400000) {
    // 绝对日期精度即日(id 前缀只有日期),title 留 mtime 完整戳作旁证
    return { key: "ops.pending.createdOn", vars: { date: day }, title: modified };
  }
  return relTime(src, now);
}

// 人话耗时(#961 修批第 6 条 + 评审 S-1 入 i18n):与生成器 humanDur 同一套——
// 「42 秒」/「1 分 01 秒」/「1 小时 03 分」(en: 42 s / 1 min 01 s / 1 h 03 min);
// 毫秒精确值进 title(G-04 证据不灭失)。T4 历史执行大表耗时列同用(裁决 1:
// 与报告同一套数字,两处不再各写一份);住 opsTable 纯函数模块(组件文件
// 只出组件,react-refresh/only-export-components)。
export const fmtDur = (ms: number, w: { s: string; m: string; h: string }) => {
  const totalS = Math.round(ms / 1000);
  if (totalS < 60) return `${totalS} ${w.s}`;
  if (totalS < 3600) return `${Math.floor(totalS / 60)} ${w.m} ${String(totalS % 60).padStart(2, "0")} ${w.s}`;
  return `${Math.floor(totalS / 3600)} ${w.h} ${String(Math.floor((totalS % 3600) / 60)).padStart(2, "0")} ${w.m}`;
};
