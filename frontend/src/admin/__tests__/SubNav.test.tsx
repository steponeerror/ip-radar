import { describe, it, expect, vi } from "vitest";
import { render, screen, fireEvent } from "@testing-library/react";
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
