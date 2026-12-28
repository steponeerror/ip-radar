import { describe, it, expect, vi, beforeEach } from "vitest";
import { render, screen, fireEvent, act } from "@testing-library/react";
import { parseAdminUrl, useAdminRoute } from "../useAdminRoute";

// #815 PR①:地址栏 hook(设计稿 §A)。jsdom 支持 pushState / replaceState 与
// PopStateEvent;「后退」用 dispatchEvent(new PopStateEvent("popstate")) 模拟
// (jsdom 的 history.back() 是异步的,不可控)。每条用例前把地址重置成
// /admin——上一个用例的地址会漏进来(setup.ts 的 cleanup 只卸载组件,不重置
// location)。

beforeEach(() => {
  window.history.replaceState(null, "", "/admin");
});

// parseAdminUrl 表驱动(设计稿 §0.1 地址栏规则一屏)
describe("parseAdminUrl", () => {
  const wantBase = { anchor: null, report: null, view: null, filter: null } as const;
  const cases: Array<{
    name: string;
    search: string;
    hash?: string;
    want: { tab: string; sub: string | null; anchor: string | null; report: string | null; view: string | null; filter: string | null };
  }> = [
    { name: "无参数 → sources(缺省)", search: "", want: { tab: "sources", sub: null, ...wantBase } },
    { name: "未知 tab → sources", search: "?tab=nope", want: { tab: "sources", sub: null, ...wantBase } },
    { name: "ops + 合法 sub", search: "?tab=ops&sub=archive", want: { tab: "ops", sub: "archive", ...wantBase } },
    { name: "ops + 非法 sub → 当没写(缺省轮次)", search: "?tab=ops&sub=models", want: { tab: "ops", sub: null, ...wantBase } },
    { name: "无子页 tab 的 sub 丢弃", search: "?tab=keys&sub=anything", want: { tab: "keys", sub: null, ...wantBase } },
    { name: "settings + notify(① 起合法)", search: "?tab=settings&sub=notify", want: { tab: "settings", sub: "notify", ...wantBase } },
    { name: "settings + providers(② 起合法)", search: "?tab=settings&sub=providers", want: { tab: "settings", sub: "providers", ...wantBase } },
    { name: "settings + models(② 起合法)", search: "?tab=settings&sub=models", want: { tab: "settings", sub: "models", ...wantBase } },
    { name: "settings + 非法 sub → 当没写", search: "?tab=settings&sub=nope", want: { tab: "settings", sub: null, ...wantBase } },
    { name: "锚点只对 tab=settings 有意义(ops 页忽略)", search: "?tab=ops&sub=archive", hash: "#zai-coding-cn", want: { tab: "ops", sub: "archive", anchor: null, report: null, view: null, filter: null } },
    { name: "锚点形状合法且 sub=providers → 在场(S-5 收窄:合法条件含 sub)", search: "?tab=settings&sub=providers", hash: "#zai-coding-cn", want: { tab: "settings", sub: "providers", anchor: "zai-coding-cn", report: null, view: null, filter: null } },
    { name: "锚点在 models 子页 → 当没写(S-5:只在 sub=providers)", search: "?tab=settings&sub=models", hash: "#zai-coding-cn", want: { tab: "settings", sub: "models", anchor: null, report: null, view: null, filter: null } },
    { name: "锚点形状不合法 → 当没写", search: "?tab=settings&sub=providers", hash: "#Bad_Anchor", want: { tab: "settings", sub: "providers", anchor: null, report: null, view: null, filter: null } },
    { name: "ops archive + report 参数(档案页真路由)", search: "?tab=ops&sub=archive&report=2026-12-06-1900-health.md", want: { tab: "ops", sub: "archive", anchor: null, report: "2026-12-06-1900-health.md", view: null, filter: null } },
    { name: "report 只在 ops/archive 有效(别页当没写)", search: "?tab=settings&report=x.md", want: { tab: "settings", sub: null, anchor: null, report: null, view: null, filter: null } },
    // #961 修批第 1 条:档案视图(?view=ledger / precedents;缺省「报告」不写参数)
    { name: "ops archive + view=ledger(历史执行)", search: "?tab=ops&sub=archive&view=ledger", want: { tab: "ops", sub: "archive", anchor: null, report: null, view: "ledger", filter: null } },
    { name: "ops archive + view=precedents(判例)", search: "?tab=ops&sub=archive&view=precedents", want: { tab: "ops", sub: "archive", anchor: null, report: null, view: "precedents", filter: null } },
    { name: "view 值不合法 → 当没写(缺省报告)", search: "?tab=ops&sub=archive&view=nope", want: { tab: "ops", sub: "archive", anchor: null, report: null, view: null, filter: null } },
    { name: "view 只在 ops/archive 有效(别页当没写)", search: "?tab=settings&sub=notify&view=ledger", want: { tab: "settings", sub: "notify", anchor: null, report: null, view: null, filter: null } },
    // T4:历史执行筛选(?filter=;只对 view=ledger 有意义;all = 缺省不写)
    { name: "ops archive + view=ledger + filter=failed", search: "?tab=ops&sub=archive&view=ledger&filter=failed", want: { tab: "ops", sub: "archive", anchor: null, report: null, view: "ledger", filter: "failed" } },
    { name: "filter 只在 view=ledger 有效", search: "?tab=ops&sub=archive&view=precedents&filter=failed", want: { tab: "ops", sub: "archive", anchor: null, report: null, view: "precedents", filter: null } },
    { name: "filter=all → 当没写(缺省全部)", search: "?tab=ops&sub=archive&view=ledger&filter=all", want: { tab: "ops", sub: "archive", anchor: null, report: null, view: "ledger", filter: null } },
    { name: "filter 值不合法 → 当没写", search: "?tab=ops&sub=archive&view=ledger&filter=nope", want: { tab: "ops", sub: "archive", anchor: null, report: null, view: "ledger", filter: null } },
    // #1372:源管理页三个类型子页(domain/url/hash);IP 页签 = sub 为空
    { name: "sources + 合法 sub(类型页签)", search: "?tab=sources&sub=url", want: { tab: "sources", sub: "url", ...wantBase } },
    { name: "sources + 非法 sub → 当没写(IP 页签)", search: "?tab=sources&sub=abc", want: { tab: "sources", sub: null, ...wantBase } },
    { name: "sources + sub=ip → 当没写(IP 页签无 sub 值)", search: "?tab=sources&sub=ip", want: { tab: "sources", sub: null, ...wantBase } },
    // #2135 U3:导出 tab(非缺省,规范形写 ?tab=export)
    { name: "export(第六 tab,非缺省)", search: "?tab=export", want: { tab: "export", sub: null, ...wantBase } },
  ];
  for (const c of cases) {
    it(c.name, () => {
      expect(parseAdminUrl(c.search, c.hash ?? "")).toEqual(c.want);
    });
  }
});

function RouteProbe() {
  const { tab, sub, report, view, filter, goTo } = useAdminRoute();
  return (
    <div>
      <span data-testid="route">{`${tab}/${sub ?? "-"}/${report ?? "-"}/${view ?? "-"}`}</span>
      {/* P2-6f:filter 单独展示(filter 掺进 route 串会弄歪既有断言) */}
      <span data-testid="route-filter">{filter ?? "-"}</span>
      <button type="button" onClick={() => goTo("settings", "notify")}>go-settings</button>
      <button type="button" onClick={() => goTo("ops", "archive")}>go-ops-archive</button>
      <button type="button" onClick={() => goTo("ops", "archive", undefined, "2026-12-06-1900-health.md")}>go-report</button>
      <button type="button" onClick={() => goTo("ops", "archive", undefined, "2026-12-06-1900-health.md", "ledger")}>go-report-keep-view</button>
      <button type="button" onClick={() => goTo("ops", "archive", undefined, undefined, "ledger")}>go-ledger</button>
      <button type="button" onClick={() => goTo("ops", "archive", undefined, null, "precedents")}>go-precedents</button>
      <button type="button" onClick={() => goTo("ops", "archive", undefined, null, "ledger", "failed")}>go-ledger-failed</button>
      {/* #1372:源管理页类型页签导航(IP 页签 = sub 空) */}
      <button type="button" onClick={() => goTo("sources", "url")}>go-sources-url</button>
      <button type="button" onClick={() => goTo("sources")}>go-sources-ip</button>
    </div>
  );
}

describe("useAdminRoute", () => {
  it("惰性初值:深链 ?tab=settings&sub=notify 直接解析进 state(不走 effect setState)", () => {
    window.history.replaceState(null, "", "/admin?tab=settings&sub=notify");
    render(<RouteProbe />);
    expect(screen.getByTestId("route").textContent).toBe("settings/notify/-/-");
  });

  it("goTo 走 pushState:地址变、history.length 加一(可后退)", () => {
    const before = window.history.length;
    render(<RouteProbe />);
    fireEvent.click(screen.getByRole("button", { name: "go-settings" }));
    expect(screen.getByTestId("route").textContent).toBe("settings/notify/-/-");
    expect(window.location.search).toBe("?tab=settings&sub=notify");
    expect(window.history.length).toBe(before + 1);
  });

  it("goTo 带报告名:地址写 ?report= 深链,route 携报告名(档案页第 1 步)", () => {
    render(<RouteProbe />);
    fireEvent.click(screen.getByRole("button", { name: "go-report" }));
    expect(screen.getByTestId("route").textContent).toBe("ops/archive/2026-12-06-1900-health.md/-");
    expect(window.location.search).toBe("?tab=ops&sub=archive&report=2026-12-06-1900-health.md");
    // 返回报告列表(null):地址清参数
    fireEvent.click(screen.getByRole("button", { name: "go-ops-archive" }));
    expect(screen.getByTestId("route").textContent).toBe("ops/archive/-/-");
    expect(window.location.search).toBe("?tab=ops&sub=archive");
  });

  it("goTo 档案视图(#961 修批第 1 条):地址写 ?view=;缺省报告不写参数;报告名与 view 同携", () => {
    render(<RouteProbe />);
    fireEvent.click(screen.getByRole("button", { name: "go-ledger" }));
    expect(screen.getByTestId("route").textContent).toBe("ops/archive/-/ledger");
    expect(window.location.search).toBe("?tab=ops&sub=archive&view=ledger");
    // 报告名与 view 同携(goTo 第五参;AdminPage goOpsReport「清 report 留 view」的写出面)
    fireEvent.click(screen.getByRole("button", { name: "go-report-keep-view" }));
    expect(screen.getByTestId("route").textContent).toBe("ops/archive/2026-12-06-1900-health.md/ledger");
    expect(window.location.search).toBe("?tab=ops&sub=archive&report=2026-12-06-1900-health.md&view=ledger");
    // 清 report 留 view
    fireEvent.click(screen.getByRole("button", { name: "go-precedents" }));
    expect(screen.getByTestId("route").textContent).toBe("ops/archive/-/precedents");
    expect(window.location.search).toBe("?tab=ops&sub=archive&view=precedents");
    // 切回缺省报告:地址清 view 参数
    fireEvent.click(screen.getByRole("button", { name: "go-ops-archive" }));
    expect(window.location.search).toBe("?tab=ops&sub=archive");
  });

  it("goTo 写出 &filter=(T4;修批 P2-6f):地址含 view=ledger&filter=failed,筛选可分享", () => {
    render(<RouteProbe />);
    fireEvent.click(screen.getByRole("button", { name: "go-ledger-failed" }));
    expect(screen.getByTestId("route").textContent).toBe("ops/archive/-/ledger");
    expect(screen.getByTestId("route-filter").textContent).toBe("failed");
    expect(window.location.search).toBe("?tab=ops&sub=archive&view=ledger&filter=failed");
  });

  it("sameRoute 往返保留 filter(P2-6f):带筛选地址 popstate 回来筛选不丢", () => {
    render(<RouteProbe />);
    fireEvent.click(screen.getByRole("button", { name: "go-ledger-failed" }));
    expect(window.location.search).toBe("?tab=ops&sub=archive&view=ledger&filter=failed");
    // 模拟后退:浏览器已恢复同一条规范地址(带 filter),popstate 重 parse 后筛选还在
    window.history.replaceState(null, "", "/admin?tab=ops&sub=archive&view=ledger&filter=failed");
    act(() => { window.dispatchEvent(new PopStateEvent("popstate")); });
    expect(screen.getByTestId("route-filter").textContent).toBe("failed");
  });

  it("popstate 后回到上一页内容(pushState 的历史可被后退撤销)", () => {
    render(<RouteProbe />);
    fireEvent.click(screen.getByRole("button", { name: "go-ops-archive" }));
    expect(screen.getByTestId("route").textContent).toBe("ops/archive/-/-");
    // 模拟浏览器后退:location 已被浏览器恢复为上一条(/admin),popstate 触发重 parse
    window.history.replaceState(null, "", "/admin");
    act(() => { window.dispatchEvent(new PopStateEvent("popstate")); });
    expect(screen.getByTestId("route").textContent).toBe("sources/-/-/-");
    expect(window.location.search).toBe("");
  });

  it("挂载时规范形改写:?tab=nope → sources 且 search 被改写为空", () => {
    window.history.replaceState(null, "", "/admin?tab=nope");
    render(<RouteProbe />);
    expect(screen.getByTestId("route").textContent).toBe("sources/-/-/-");
    expect(window.location.search).toBe("");
  });

  it("挂载时规范形改写:无效 sub 丢弃(?tab=ops&sub=models → ?tab=ops)", () => {
    window.history.replaceState(null, "", "/admin?tab=ops&sub=models");
    render(<RouteProbe />);
    expect(screen.getByTestId("route").textContent).toBe("ops/-/-/-");
    expect(window.location.search).toBe("?tab=ops");
  });

  it("挂载时规范形改写:非法 view 丢弃(?view=nope → 参数抹掉,#961 第 1 条)", () => {
    window.history.replaceState(null, "", "/admin?tab=ops&sub=archive&view=nope");
    render(<RouteProbe />);
    expect(screen.getByTestId("route").textContent).toBe("ops/archive/-/-");
    expect(window.location.search).toBe("?tab=ops&sub=archive");
  });

  // #1372:源管理页深链与规范形(tab=sources 是缺省 tab,规范形不写;sub 合法才写)
  it("goTo sources 类型页签:地址写 ?sub=url(tab=sources 缺省不写)", () => {
    render(<RouteProbe />);
    fireEvent.click(screen.getByRole("button", { name: "go-sources-url" }));
    expect(screen.getByTestId("route").textContent).toBe("sources/url/-/-");
    expect(window.location.search).toBe("?sub=url");
  });

  it("goTo 回 IP 页签:sub 清掉、地址无参数", () => {
    window.history.replaceState(null, "", "/admin?sub=url");
    render(<RouteProbe />);
    fireEvent.click(screen.getByRole("button", { name: "go-sources-ip" }));
    expect(screen.getByTestId("route").textContent).toBe("sources/-/-/-");
    expect(window.location.search).toBe("");
  });

  it("挂载时规范形改写:sources 深链保留 sub、去掉缺省 tab(#1372)", () => {
    window.history.replaceState(null, "", "/admin?tab=sources&sub=url");
    render(<RouteProbe />);
    expect(screen.getByTestId("route").textContent).toBe("sources/url/-/-");
    expect(window.location.search).toBe("?sub=url");
  });

  it("挂载时规范形改写:sources 非法 sub 丢弃(?tab=sources&sub=abc → 空)", () => {
    window.history.replaceState(null, "", "/admin?tab=sources&sub=abc");
    render(<RouteProbe />);
    expect(screen.getByTestId("route").textContent).toBe("sources/-/-/-");
    expect(window.location.search).toBe("");
  });

  // #2135 U3:导出深链解析进 state,规范形保留 ?tab=export(非缺省 tab 不抹)
  it("挂载时规范形:export 深链保留 ?tab=export", () => {
    window.history.replaceState(null, "", "/admin?tab=export");
    render(<RouteProbe />);
    expect(screen.getByTestId("route").textContent).toBe("export/-/-/-");
    expect(window.location.search).toBe("?tab=export");
  });

  it("popstate 后同样过规范形:带病地址被 replaceState 改写", () => {
    render(<RouteProbe />);
    fireEvent.click(screen.getByRole("button", { name: "go-ops-archive" }));
    // 模拟后退到一条带病历史(旧链接 / 手改):手动恢复地址 + 派 popstate
    window.history.replaceState(null, "", "/admin?tab=settings&sub=nope");
    act(() => { window.dispatchEvent(new PopStateEvent("popstate")); });
    expect(screen.getByTestId("route").textContent).toBe("settings/-/-/-");
    expect(window.location.search).toBe("?tab=settings");
  });

  it("地址已规范时 replaceState 不触发(链接可分享、无多余历史改写)", () => {
    window.history.replaceState(null, "", "/admin?tab=settings&sub=notify");
    const replaceSpy = vi.spyOn(window.history, "replaceState");
    render(<RouteProbe />);
    // 钉「没调」而非「地址相等」(评审 S-3):同 URL 调 replaceState 地址也相等
    expect(replaceSpy).not.toHaveBeenCalled();
    expect(screen.getByTestId("route").textContent).toBe("settings/notify/-/-");
    replaceSpy.mockRestore();
  });

  it("同一地址重复 goTo 不堆历史:连点两次 go-settings,history.length 只 +1", () => {
    const before = window.history.length;
    render(<RouteProbe />);
    fireEvent.click(screen.getByRole("button", { name: "go-settings" }));
    fireEvent.click(screen.getByRole("button", { name: "go-settings" }));
    expect(screen.getByTestId("route").textContent).toBe("settings/notify/-/-");
    // 评审 P2-2:重复点当前 tab 只留一条历史,后退不被同地址堆层吃掉
    expect(window.history.length).toBe(before + 1);
  });

  it("popstate 恢复带 view 的历史:视图跟着回(#961 第 1 条,刷新可回)", () => {
    render(<RouteProbe />);
    fireEvent.click(screen.getByRole("button", { name: "go-ledger" }));
    expect(screen.getByTestId("route").textContent).toBe("ops/archive/-/ledger");
    window.history.replaceState(null, "", "/admin?tab=ops&sub=archive");
    act(() => { window.dispatchEvent(new PopStateEvent("popstate")); });
    expect(screen.getByTestId("route").textContent).toBe("ops/archive/-/-");
  });
});
