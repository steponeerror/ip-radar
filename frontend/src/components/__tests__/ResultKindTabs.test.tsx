import { describe, it, expect, vi } from "vitest";
import { screen, fireEvent } from "@testing-library/react";
import { renderWithI18n } from "../../test/i18nTestUtils";
import { ResultKindTabs } from "../ResultKindTabs";
import type { ResultKind } from "../resultKinds";

// #1018(#678 刀 B)视图标签:多种类渲染带个数、单种类不渲染、点击与
// 左右方向键切换(交互照 LookupView.tsx:285-330 的 roving tabindex)。

const kinds: Array<{ kind: ResultKind; count: number }> = [
  { kind: "ip", count: 3 },
  { kind: "domainUrl", count: 5 },
  { kind: "hash", count: 2 },
];

describe("ResultKindTabs (#1018)", () => {
  it("两个以上种类:渲染标签且带个数;选中项 aria-selected + tabIndex=0,未选中 -1", () => {
    renderWithI18n(
      <ResultKindTabs kinds={kinds} value="ip" onChange={() => {}} panelId="p" />,
    );
    expect(screen.getByRole("tab", { name: "IP 3" })).toBeInTheDocument();
    expect(screen.getByRole("tab", { name: "Domain · URL 5" })).toBeInTheDocument();
    expect(screen.getByRole("tab", { name: "File hash 2" })).toBeInTheDocument();
    const selected = screen.getByRole("tab", { name: "IP 3" });
    expect(selected.getAttribute("aria-selected")).toBe("true");
    expect(selected.getAttribute("tabindex")).toBe("0");
    expect(screen.getByRole("tab", { name: "File hash 2" }).getAttribute("aria-selected")).toBe("false");
    expect(screen.getByRole("tab", { name: "File hash 2" }).getAttribute("tabindex")).toBe("-1");
  });

  it("只有一个种类:不渲染(返回 null)", () => {
    const { container } = renderWithI18n(
      <ResultKindTabs kinds={[{ kind: "ip", count: 3 }]} value="ip" onChange={() => {}} panelId="p" />,
    );
    expect(container.firstElementChild).toBeNull();
  });

  it("点击切换:onChange 收到对应种类", () => {
    const onChange = vi.fn();
    renderWithI18n(<ResultKindTabs kinds={kinds} value="ip" onChange={onChange} panelId="p" />);
    fireEvent.click(screen.getByRole("tab", { name: "File hash 2" }));
    expect(onChange).toHaveBeenCalledWith("hash");
  });

  it("ArrowRight / ArrowLeft:循环切换且焦点跟随(roving tabindex)", () => {
    const onChange = vi.fn();
    renderWithI18n(<ResultKindTabs kinds={kinds} value="ip" onChange={onChange} panelId="p" />);
    const ipTab = screen.getByRole("tab", { name: "IP 3" });
    fireEvent.keyDown(ipTab, { key: "ArrowRight" });
    expect(onChange).toHaveBeenLastCalledWith("domainUrl");
    expect(document.getElementById("result-kind-tab-domainUrl")).toHaveFocus();

    fireEvent.keyDown(screen.getByRole("tab", { name: "Domain · URL 5" }), { key: "ArrowLeft" });
    expect(onChange).toHaveBeenLastCalledWith("ip");
    expect(document.getElementById("result-kind-tab-ip")).toHaveFocus();

    // 循环:左边界再往左 → 最后一段
    fireEvent.keyDown(ipTab, { key: "ArrowLeft" });
    expect(onChange).toHaveBeenLastCalledWith("hash");
    expect(document.getElementById("result-kind-tab-hash")).toHaveFocus();
  });

  it("非方向键不触发切换;aria-controls 指向 panelId", () => {
    const onChange = vi.fn();
    renderWithI18n(<ResultKindTabs kinds={kinds} value="ip" onChange={onChange} panelId="p" />);
    fireEvent.keyDown(screen.getByRole("tab", { name: "IP 3" }), { key: "Enter" });
    expect(onChange).not.toHaveBeenCalled();
    expect(screen.getByRole("tab", { name: "IP 3" }).getAttribute("aria-controls")).toBe("p");
  });
});
