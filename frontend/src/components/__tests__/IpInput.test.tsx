import { describe, it, expect, vi } from "vitest";
import { fireEvent, screen } from "@testing-library/react";
import { IpInput } from "../IpInput";
import { renderWithI18n } from "../../test/i18nTestUtils";

// #2195 P0(前端):文本框不再跟着 loading 禁用。Chromium 给文本框内部每一行造节点,
// 查询结束把「禁用」解除时会对这一万个节点整场重算样式(演示站 10000 档实测一条
// 757 ms 的样式重算;本地真实构建复现 726–797 ms)。提交按钮照旧在 loading 时禁用,
// 查询中发不出第二次查询(文本框里按 Enter 只换行);handleSubmit 不加守卫——LookupView
// 的代次守卫测试(#827)靠程序化 submit 绕过禁用按钮来测,加了那条例就测不到。

describe("IpInput loading 态(#2195 P0)", () => {
  it("loading 时文本框不禁用,提交按钮禁用并显示进度", () => {
    const { container } = renderWithI18n(
      <IpInput onQuery={vi.fn()} loading progress={{ done: 3, total: 10 }} />,
      { locale: "en" },
    );
    expect((container.querySelector("textarea") as HTMLTextAreaElement).disabled).toBe(false);
    expect(screen.getByRole("button", { name: /3\s*\/\s*10/ })).toBeDisabled();
  });

  it("disabled(升温)时文本框与按钮都禁用(原行为不变)", () => {
    const { container } = renderWithI18n(<IpInput onQuery={vi.fn()} loading={false} disabled />, { locale: "en" });
    expect((container.querySelector("textarea") as HTMLTextAreaElement).disabled).toBe(true);
    expect(screen.getByRole("button", { name: "Query" })).toBeDisabled();
  });

  it("空闲时提交照常调 onQuery", () => {
    const onQuery = vi.fn();
    const { container } = renderWithI18n(<IpInput onQuery={onQuery} loading={false} />, { locale: "en" });
    (container.querySelector("textarea") as HTMLTextAreaElement).value = "1.1.1.1\n8.8.8.8";
    fireEvent.submit(container.querySelector("form") as HTMLFormElement);
    expect(onQuery).toHaveBeenCalledTimes(1);
    expect(onQuery).toHaveBeenCalledWith(["1.1.1.1", "8.8.8.8"]);
  });
});
