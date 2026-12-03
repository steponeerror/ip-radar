import { useCallback, useEffect, useState } from "react";

// #815 PR①:admin 壳地址栏同步(设计稿 docs/reports/2026-12-03-day-batch/
// 815-settings/design.md §A)。不加路由库:URLSearchParams 解析 +
// pushState/replaceState + popstate(公开壳的 hash 路由不适用——admin 是独立
// 文档,查询串与 #锚点 都是空闲的)。解析逻辑收在纯函数 parseAdminUrl 单独
// 可测;hook 职责六条见设计稿 §A。
export type AdminTabId = "sources" | "keys" | "tasks" | "ops" | "settings";

// 每页合法子页表(设计稿 §A 1)。设置页 PR① 只挂 notify——不留「施工中」
// 空页(设计稿 §F);PR② 改 ["providers","models","notify"] 并把缺省从
// notify 改 providers(§4 PR② 清单第 7 条,一处改)。
// 运营页表不含 "settings":设置子页是 ①→② 过渡态(旧 ConfigSection 暂留,
// ② 拆走),不进地址栏合法集;goTo 允许瞬时写出超集(见 goTo 注),刷新 /
// popstate 即被规范形改写回落轮次。
const SUB_TABLE: Partial<Record<AdminTabId, readonly string[]>> = {
  ops: ["rounds", "pending", "archive"],
  settings: ["notify"],
};

const TAB_IDS: readonly AdminTabId[] = ["sources", "keys", "tasks", "ops", "settings"];

// 锚点形状 = 后端 provider id 正则(backend/ipdb/_ops_config.py:66);
// 形状不过 = 当没写(设计稿 §A 1)。
const ANCHOR_RE = /^[a-z0-9][a-z0-9-]*$/;

export interface AdminRoute {
  tab: AdminTabId;
  /** 该页合法子页;null = 缺省(页面自取第一项)。 */
  sub: string | null;
  /** 锚点(只对 tab=settings 有意义;不含前导 #)。 */
  anchor: string | null;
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
  const anchor = tab === "settings" && rawAnchor !== "" && ANCHOR_RE.test(rawAnchor) ? rawAnchor : null;
  return { tab, sub, anchor };
}

// 规范形(设计稿 §A 3):sources 缺省不带 tab;合法 sub 原样保留;非法值
// 解析时已当没写,这里不会再出现。地址栏说的就是页面显示的,复制链接不带病。
function canonicalUrl(r: AdminRoute): string {
  const params = new URLSearchParams();
  if (r.tab !== "sources") params.set("tab", r.tab);
  if (r.sub != null) params.set("sub", r.sub);
  const search = params.toString();
  return `${window.location.pathname}${search ? `?${search}` : ""}${r.anchor ? `#${r.anchor}` : ""}`;
}

function sameRoute(a: AdminRoute, b: AdminRoute): boolean {
  return a.tab === b.tab && a.sub === b.sub && a.anchor === b.anchor;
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
  const goTo = useCallback((tab: AdminTabId, sub?: string, anchor?: string) => {
    const next: AdminRoute = { tab, sub: sub ?? null, anchor: anchor ?? null };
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
