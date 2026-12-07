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
  const cases: Array<{
    name: string;
    search: string;
    hash?: string;
    want: { tab: string; sub: string | null; anchor: string | null; report: string | null };
  }> = [
    { name: "无参数 → sources(缺省)", search: "", want: { tab: "sources", sub: null, anchor: null, report: null } },
    { name: "未知 tab → sources", search: "?tab=nope", want: { tab: "sources", sub: null, anchor: null, report: null } },
    { name: "ops + 合法 sub", search: "?tab=ops&sub=archive", want: { tab: "ops", sub: "archive", anchor: null, report: null } },
    { name: "ops + 非法 sub → 当没写(缺省轮次)", search: "?tab=ops&sub=models", want: { tab: "ops", sub: null, anchor: null, report: null } },
    { name: "无子页 tab 的 sub 丢弃", search: "?tab=keys&sub=anything", want: { tab: "keys", sub: null, anchor: null, report: null } },
    { name: "settings + notify(① 起合法)", search: "?tab=settings&sub=notify", want: { tab: "settings", sub: "notify", anchor: null, report: null } },
    { name: "settings + providers(② 起合法)", search: "?tab=settings&sub=providers", want: { tab: "settings", sub: "providers", anchor: null, report: null } },
    { name: "settings + models(② 起合法)", search: "?tab=settings&sub=models", want: { tab: "settings", sub: "models", anchor: null, report: null } },
    { name: "settings + 非法 sub → 当没写", search: "?tab=settings&sub=nope", want: { tab: "settings", sub: null, anchor: null, report: null } },
    { name: "锚点只对 tab=settings 有意义(ops 页忽略)", search: "?tab=ops&sub=archive", hash: "#zai-coding-cn", want: { tab: "ops", sub: "archive", anchor: null, report: null } },
    { name: "锚点形状合法且 sub=providers → 在场(S-5 收窄:合法条件含 sub)", search: "?tab=settings&sub=providers", hash: "#zai-coding-cn", want: { tab: "settings", sub: "providers", anchor: "zai-coding-cn", report: null } },
    { name: "锚点在 models 子页 → 当没写(S-5:只在 sub=providers)", search: "?tab=settings&sub=models", hash: "#zai-coding-cn", want: { tab: "settings", sub: "models", anchor: null, report: null } },
    { name: "锚点形状不合法 → 当没写", search: "?tab=settings&sub=providers", hash: "#Bad_Anchor", want: { tab: "settings", sub: "providers", anchor: null, report: null } },
    { name: "ops archive + report 参数(档案页真路由)", search: "?tab=ops&sub=archive&report=2026-12-06-1900-health.md", want: { tab: "ops", sub: "archive", anchor: null, report: "2026-12-06-1900-health.md" } },
    { name: "report 只在 ops/archive 有效(别页当没写)", search: "?tab=settings&report=x.md", want: { tab: "settings", sub: null, anchor: null, report: null } },
  ];
  for (const c of cases) {
    it(c.name, () => {
      expect(parseAdminUrl(c.search, c.hash ?? "")).toEqual(c.want);
    });
  }
});

function RouteProbe() {
  const { tab, sub, report, goTo } = useAdminRoute();
  return (
    <div>
      <span data-testid="route">{`${tab}/${sub ?? "-"}/${report ?? "-"}`}</span>
      <button type="button" onClick={() => goTo("settings", "notify")}>go-settings</button>
      <button type="button" onClick={() => goTo("ops", "archive")}>go-ops-archive</button>
      <button type="button" onClick={() => goTo("ops", "archive", undefined, "2026-12-06-1900-health.md")}>go-report</button>
    </div>
  );
}

describe("useAdminRoute", () => {
  it("惰性初值:深链 ?tab=settings&sub=notify 直接解析进 state(不走 effect setState)", () => {
    window.history.replaceState(null, "", "/admin?tab=settings&sub=notify");
    render(<RouteProbe />);
    expect(screen.getByTestId("route").textContent).toBe("settings/notify/-");
  });

  it("goTo 走 pushState:地址变、history.length 加一(可后退)", () => {
    const before = window.history.length;
    render(<RouteProbe />);
    fireEvent.click(screen.getByRole("button", { name: "go-settings" }));
    expect(screen.getByTestId("route").textContent).toBe("settings/notify/-");
    expect(window.location.search).toBe("?tab=settings&sub=notify");
    expect(window.history.length).toBe(before + 1);
  });

  it("goTo 带报告名:地址写 ?report= 深链,route 携报告名(档案页第 1 步)", () => {
    render(<RouteProbe />);
    fireEvent.click(screen.getByRole("button", { name: "go-report" }));
    expect(screen.getByTestId("route").textContent).toBe("ops/archive/2026-12-06-1900-health.md");
    expect(window.location.search).toBe("?tab=ops&sub=archive&report=2026-12-06-1900-health.md");
    // 返回报告列表(null):地址清参数
    fireEvent.click(screen.getByRole("button", { name: "go-ops-archive" }));
    expect(screen.getByTestId("route").textContent).toBe("ops/archive/-");
    expect(window.location.search).toBe("?tab=ops&sub=archive");
  });

  it("popstate 后回到上一页内容(pushState 的历史可被后退撤销)", () => {
    render(<RouteProbe />);
    fireEvent.click(screen.getByRole("button", { name: "go-ops-archive" }));
    expect(screen.getByTestId("route").textContent).toBe("ops/archive/-");
    // 模拟浏览器后退:location 已被浏览器恢复为上一条(/admin),popstate 触发重 parse
    window.history.replaceState(null, "", "/admin");
    act(() => { window.dispatchEvent(new PopStateEvent("popstate")); });
    expect(screen.getByTestId("route").textContent).toBe("sources/-/-");
    expect(window.location.search).toBe("");
  });

  it("挂载时规范形改写:?tab=nope → sources 且 search 被改写为空", () => {
    window.history.replaceState(null, "", "/admin?tab=nope");
    render(<RouteProbe />);
    expect(screen.getByTestId("route").textContent).toBe("sources/-/-");
    expect(window.location.search).toBe("");
  });

  it("挂载时规范形改写:无效 sub 丢弃(?tab=ops&sub=models → ?tab=ops)", () => {
    window.history.replaceState(null, "", "/admin?tab=ops&sub=models");
    render(<RouteProbe />);
    expect(screen.getByTestId("route").textContent).toBe("ops/-/-");
    expect(window.location.search).toBe("?tab=ops");
  });

  it("popstate 后同样过规范形:带病地址被 replaceState 改写", () => {
    render(<RouteProbe />);
    fireEvent.click(screen.getByRole("button", { name: "go-ops-archive" }));
    // 模拟后退到一条带病历史(旧链接 / 手改):手动恢复地址 + 派 popstate
    window.history.replaceState(null, "", "/admin?tab=settings&sub=nope");
    act(() => { window.dispatchEvent(new PopStateEvent("popstate")); });
    expect(screen.getByTestId("route").textContent).toBe("settings/-/-");
    expect(window.location.search).toBe("?tab=settings");
  });

  it("地址已规范时 replaceState 不触发(链接可分享、无多余历史改写)", () => {
    window.history.replaceState(null, "", "/admin?tab=settings&sub=notify");
    const replaceSpy = vi.spyOn(window.history, "replaceState");
    render(<RouteProbe />);
    // 钉「没调」而非「地址相等」(评审 S-3):同 URL 调 replaceState 地址也相等
    expect(replaceSpy).not.toHaveBeenCalled();
    expect(screen.getByTestId("route").textContent).toBe("settings/notify/-");
    replaceSpy.mockRestore();
  });

  it("同一地址重复 goTo 不堆历史:连点两次 go-settings,history.length 只 +1", () => {
    const before = window.history.length;
    render(<RouteProbe />);
    fireEvent.click(screen.getByRole("button", { name: "go-settings" }));
    fireEvent.click(screen.getByRole("button", { name: "go-settings" }));
    expect(screen.getByTestId("route").textContent).toBe("settings/notify/-");
    // 评审 P2-2:重复点当前 tab 只留一条历史,后退不被同地址堆层吃掉
    expect(window.history.length).toBe(before + 1);
  });
});
