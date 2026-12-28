import { useCallback, useEffect, useState } from "react";

// #815 PR①:admin 壳地址栏同步(设计稿 docs/reports/2026-12-03-day-batch/
// 815-settings/design.md §A)。不加路由库:URLSearchParams 解析 +
// pushState/replaceState + popstate(公开壳的 hash 路由不适用——admin 是独立
// 文档,查询串与 #锚点 都是空闲的)。解析逻辑收在纯函数 parseAdminUrl 单独
// 可测;hook 职责六条见设计稿 §A。
export type AdminTabId = "sources" | "keys" | "tasks" | "ops" | "settings" | "export";

// 每页合法子页表(设计稿 §A 1)。真源唯此一份(S-4,#817 评审):两页从这里
// 派生,AdminPage 的 AdminTab 也指向 AdminTabId,tsc 在 goTo(id) 处抓漂移。
// 设置页 PR② 起三项,缺省 = 第一项 providers(§4 PR② 清单第 7 条)。
export const OPS_SUBS = ["rounds", "pending", "archive"] as const;
export const SETTINGS_SUBS = ["providers", "models", "notify"] as const;
// #1372:源管理页子页 = 三个类型页签(域名/URL/文件哈希)。IP 页签 = sub 为空:
// 地址栏不写 sub(canonicalUrl 既有机制),非法值 parseAdminUrl 归 null。
export const SOURCES_SUBS = ["domain", "url", "hash"] as const;
export type OpsSubTabId = (typeof OPS_SUBS)[number];
export type SettingsSubId = (typeof SETTINGS_SUBS)[number];
export type SourcesSubId = (typeof SOURCES_SUBS)[number];

const SUB_TABLE: Partial<Record<AdminTabId, readonly string[]>> = {
  ops: OPS_SUBS,
  settings: SETTINGS_SUBS,
  sources: SOURCES_SUBS,
};

const TAB_IDS: readonly AdminTabId[] = ["sources", "keys", "tasks", "ops", "settings", "export"];

// 锚点形状 = 后端 provider id 正则(backend/ipdb/_ops_config.py:66);
// 形状不过 = 当没写(设计稿 §A 1)。
const ANCHOR_RE = /^[a-z0-9][a-z0-9-]*$/;

// 档案报告深链(档案页改造第 1 步,brief §A.5):?report=<packages 文件名>。
// 形状 = ops 文件名宽口径(md 后缀 + 路径分号禁入);合法性由读取端点判(404 →
// 可读文案,同判例引用钮)。report 只对 tab=ops & sub=archive 有意义。
const REPORT_RE = /^[A-Za-z0-9._-]+\.md$/;

// 档案视图切换(#961 修批第 1 条,2026-12-07 所有者定稿):报告(缺省,无参数)/
// 历史执行(view=ledger)/ 判例(view=precedents);只对 tab=ops & sub=archive
// 有意义,缺省 reports 不写参数(规范形不带默许值)。
export const ARCHIVE_VIEWS = ["ledger", "precedents"] as const;
export type ArchiveView = (typeof ARCHIVE_VIEWS)[number];
const VIEW_LEGAL: readonly string[] = ARCHIVE_VIEWS;

// 历史执行筛选 chips(档案页第 2 步·T4,裁决 3:闭集五个;「其他记录」是
// 表尾开关不进地址栏)。all = 缺省不写参数(规范形不带默许值);只对
// tab=ops & sub=archive & view=ledger 有意义。
export const LEDGER_FILTERS = ["all", "health", "discover", "failed", "breaker"] as const;
export type LedgerFilter = (typeof LEDGER_FILTERS)[number];
const LEDGER_FILTER_LEGAL: readonly string[] = LEDGER_FILTERS;

export interface AdminRoute {
  tab: AdminTabId;
  /** 该页合法子页;null = 缺省(页面自取第一项)。 */
  sub: string | null;
  /** 锚点(只对 tab=settings & sub=providers 有意义;不含前导 #)。 */
  anchor: string | null;
  /** 档案报告深链(只对 tab=ops & sub=archive 有意义;packages 文件名)。 */
  report: string | null;
  /** 档案视图(只对 tab=ops & sub=archive 有意义;null = 报告,规范形不写参数)。 */
  view: ArchiveView | null;
  /** 历史执行筛选(只对 view=ledger 有意义;null = 全部,规范形不写参数)。 */
  filter: LedgerFilter | null;
}

export function parseAdminUrl(search: string, hash: string): AdminRoute {
  const params = new URLSearchParams(search);
  const rawTab = params.get("tab");
  const tab: AdminTabId =
    rawTab != null && TAB_IDS.includes(rawTab as AdminTabId) ? (rawTab as AdminTabId) : "sources";
  const legal = SUB_TABLE[tab];
  const rawSub = params.get("sub");
  const sub = legal != null && rawSub != null && legal.includes(rawSub) ? rawSub : null;
  const rawAnchor = hash.startsWith("#") ? hash.slice(1) : hash;
  // 锚点只在 tab=settings & sub=providers 有意义(评审 S-5 收窄,设计稿 §A 1
  // 本意;其他页的杂散 #x 规范形抹掉):goTo("settings","providers",pid) 是
  // 唯一合法写出方
  const anchor =
    tab === "settings" && sub === "providers" && rawAnchor !== "" && ANCHOR_RE.test(rawAnchor)
      ? rawAnchor
      : null;
  const rawReport = params.get("report");
  const report =
    tab === "ops" && sub === "archive" && rawReport != null && REPORT_RE.test(rawReport)
      ? rawReport
      : null;
  const rawView = params.get("view");
  const view: ArchiveView | null =
    tab === "ops" && sub === "archive" && rawView != null && (VIEW_LEGAL as readonly string[]).includes(rawView)
      ? (rawView as ArchiveView)
      : null;
  const rawFilter = params.get("filter");
  const filter: LedgerFilter | null =
    view === "ledger" && rawFilter != null && (LEDGER_FILTER_LEGAL as readonly string[]).includes(rawFilter) && rawFilter !== "all"
      ? (rawFilter as LedgerFilter)
      : null;
  return { tab, sub, anchor, report, view, filter };
}

// 规范形(设计稿 §A 3):sources 缺省不带 tab;合法 sub 原样保留;非法值
// 解析时已当没写,这里不会再出现。地址栏说的就是页面显示的,复制链接不带病。
function canonicalUrl(r: AdminRoute): string {
  const params = new URLSearchParams();
  if (r.tab !== "sources") params.set("tab", r.tab);
  if (r.sub != null) params.set("sub", r.sub);
  // 档案报告深链(?report=,档案页第 1 步):报告名也属规范形——不带就丢
  // 深链(刷新/复制链接回不到详情)
  if (r.report != null) params.set("report", r.report);
  // 档案视图(#961 第 1 条):缺省「报告」不写参数,历史执行/判例写 view=
  if (r.view != null) params.set("view", r.view);
  // 历史执行筛选(T4):缺省「全部」不写参数
  if (r.filter != null) params.set("filter", r.filter);
  const search = params.toString();
  return `${window.location.pathname}${search ? `?${search}` : ""}${r.anchor ? `#${r.anchor}` : ""}`;
}

function sameRoute(a: AdminRoute, b: AdminRoute): boolean {
  // report/view 入比较(popstate 后报告名或视图变了要真换内容,不能当同路由吞掉)
  return a.tab === b.tab && a.sub === b.sub && a.anchor === b.anchor && a.report === b.report && a.view === b.view && a.filter === b.filter;
}

export function useAdminRoute() {
  // 惰性初值(设计稿 §A 2):不走 effect 里 setState 初始化
  // (react-hooks/set-state-in-effect;现仓库靠注释豁免,这里初始化直接避开)。
  const [route, setRoute] = useState<AdminRoute>(() =>
    parseAdminUrl(window.location.search, window.location.hash),
  );

  useEffect(() => {
    // 规范形改写(设计稿 §A 3):挂载时与每次 popstate 后重 parse;地址栏
    // 带病(未知 tab / 无效 sub / 不该有的 hash)→ replaceState 改写成规范形。
    const sync = () => {
      const parsed = parseAdminUrl(window.location.search, window.location.hash);
      const url = canonicalUrl(parsed);
      if (window.location.pathname + window.location.search + window.location.hash !== url) {
        window.history.replaceState(null, "", url);
      }
      // 规范形分支的 setState:地址已规范时 updater 返回 prev,不重渲染
      // (初始化不经 effect;react-hooks/set-state-in-effect 只标直接 setState,
      // updater 形态本条豁免不适用 —— 实测 lint 无告警)
      setRoute((prev) => (sameRoute(prev, parsed) ? prev : parsed));
    };
    sync();
    window.addEventListener("popstate", sync);
    return () => window.removeEventListener("popstate", sync);
  }, []);

  // 点击导航(设计稿 §A 4):每次一条历史,浏览器后退一步步回。goTo 不校验
  // 合法集——合法集管的是「地址栏解析」(parseAdminUrl);写出超集(① 的
  // ops=settings 过渡子页)由挂载 / popstate 的规范形改写兜住。pushState 不
  // 自动滚,锚点滚动归供应商页自持(§A 6,PR② 落地)。
  const goTo = useCallback((tab: AdminTabId, sub?: string, anchor?: string, report?: string | null, view?: ArchiveView | null, filter?: LedgerFilter | null) => {
    const next: AdminRoute = { tab, sub: sub ?? null, anchor: anchor ?? null, report: report ?? null, view: view ?? null, filter: filter ?? null };
    const url = canonicalUrl(next);
    // 同地址不 pushState(评审 P2-2):重复点当前 tab / 当前子页不堆历史;
    // setRoute 照旧(updater 返回 prev 时不重渲染)
    if (window.location.pathname + window.location.search + window.location.hash !== url) {
      window.history.pushState(null, "", url);
    }
    setRoute(next);
  }, []);

  return { ...route, goTo };
}
