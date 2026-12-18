import { describe, it, expect, vi } from "vitest";
import { render, screen, fireEvent, within } from "@testing-library/react";
import SubNav from "../SubNav";

// #815 PR①:子页导航(设计稿 §B)——真 href / aria-current=page / 点击
// preventDefault 不整页跳转(onSelect 接壳层 goTo)。

type Sub = "rounds" | "archive";
const items: Array<{ id: Sub; label: string; href: string }> = [
  { id: "rounds", label: "Rounds", href: "/admin?tab=ops&sub=rounds" },
  { id: "archive", label: "Archive", href: "/admin?tab=ops&sub=archive" },
];

function Nav({ current, onSelect }: { current: Sub; onSelect: (id: Sub) => void }) {
  return <SubNav ariaLabel="Operations sub-pages" items={items} current={current} onSelect={onSelect} />;
}

describe("SubNav", () => {
  it("真链接:href 在场;nav 带 aria-label;选中项 aria-current=page,其余无", () => {
    render(<Nav current="rounds" onSelect={vi.fn()} />);
    const rounds = screen.getByRole("link", { name: "Rounds" });
    expect(rounds).toHaveAttribute("href", "/admin?tab=ops&sub=rounds");
    expect(rounds).toHaveAttribute("aria-current", "page");
    expect(screen.getByRole("link", { name: "Archive" }).getAttribute("aria-current")).toBeNull();
    expect(screen.getByRole("navigation", { name: "Operations sub-pages" })).toBeTruthy();
  });

  it("点击 preventDefault 不整页跳转:dispatchEvent 返回 false,回调 onSelect(id)", () => {
    const onSelect = vi.fn();
    render(<Nav current="rounds" onSelect={onSelect} />);
    // fireEvent 返回 dispatchEvent 结果:被 preventDefault 时为 false。
    // jsdom 不实现非片段导航,单断言 location 不变恒真钉不住(评审 P2-3)
    expect(fireEvent.click(screen.getByRole("link", { name: "Archive" }))).toBe(false);
    expect(onSelect).toHaveBeenCalledTimes(1);
    expect(onSelect).toHaveBeenCalledWith("archive");
  });

  it("修饰键点击放行浏览器默认(不 preventDefault、不回调 onSelect)", () => {
    const onSelect = vi.fn();
    render(<Nav current="rounds" onSelect={onSelect} />);
    // Ctrl+点击 = 新开标签(评审 P2-1);返回 true = 浏览器默认未被取消
    expect(fireEvent.click(screen.getByRole("link", { name: "Archive" }), { ctrlKey: true })).toBe(true);
    expect(onSelect).not.toHaveBeenCalled();
  });
});

// #1372:源管理页四个类型页签用 count/state 两个可选字段;ops/settings 不传 → 零变化
describe("SubNav count/state slots (#1372)", () => {
  const typeItems = [
    { id: "ip", label: "IP 源", href: "/admin?tab=sources" },
    { id: "url", label: "URL", href: "/admin?tab=sources&sub=url", count: "12", state: [{ text: "· 2 异常", tone: "anomaly" as const }] },
    { id: "hash", label: "文件哈希", href: "/admin?tab=sources&sub=hash", count: "0", state: [{ text: "· 已关闭", tone: "closed" as const }] },
    { id: "domain", label: "域名", href: "/admin?tab=sources&sub=domain", count: "3", state: [{ text: "· 1 异常", tone: "error" as const }, { text: "· 已关闭", tone: "closed" as const }] },
  ];

  it("count 渲染在页签名后;不传的页签(IP)无数字", () => {
    render(<SubNav ariaLabel="Sources tabs" items={typeItems} current="ip" onSelect={vi.fn()} />);
    const ipLink = screen.getByRole("link", { name: "IP 源" });
    expect(ipLink.textContent).toBe("IP 源");
    const urlLink = screen.getByRole("link", { name: /URL/ });
    expect(within(urlLink).getByText("12")).toBeTruthy();
  });

  it("state 小字按 tone 着色:anomaly 琥珀 / error 红 / closed 中性;同页签可双标记", () => {
    render(<SubNav ariaLabel="Sources tabs" items={typeItems} current="ip" onSelect={vi.fn()} />);
    const urlLink = screen.getByRole("link", { name: /URL/ });
    expect(within(urlLink).getByText("· 2 异常")).toHaveClass("text-amber-400");
    const hashLink = screen.getByRole("link", { name: /文件哈希/ });
    expect(within(hashLink).getByText("· 已关闭")).toHaveClass("text-muted-foreground");
    const domainLink = screen.getByRole("link", { name: /域名/ });
    expect(within(domainLink).getByText("· 1 异常")).toHaveClass("text-red-400");
    expect(within(domainLink).getByText("· 已关闭")).toHaveClass("text-muted-foreground");
  });

  it("不传 count/state 的既有调用方(ops/settings)渲染零变化", () => {
    render(<Nav current="rounds" onSelect={vi.fn()} />);
    expect(screen.getByRole("link", { name: "Rounds" }).textContent).toBe("Rounds");
  });
});
