import { describe, it, expect, vi } from "vitest";
import { renderWithI18n } from "../test/i18nTestUtils";
import { IpInput } from "../components/IpInput";
import OpsChannelForm from "../pages/OpsChannelForm";

// #836 A2/A3 类名级断言(评审修批第 6 项:验收项「A2/A3 每处有断言或截图」
// 的自动化半;视觉焦点态另有截图 assets/verification/836-ui-floor/
// focus-{dark,light}.png,不入库):
// - A2 placeholder 对比度:输入框文本域一律 placeholder:text-muted-foreground;
// - A3 焦点环:弱焦点输入框统一 focus-visible:ring-2 ring-ring。
// IpInput 原是 focus:ring-2 硬环(#836 评审①判对当时未动),#843 统一焦点
// 词汇后收编进 D-13 词汇(focus-visible + ring-ring),这里钉新词汇不被回退。
describe("#836 A2/A3 数值底线:placeholder 与焦点环类名", () => {
  it("IpInput 文本域:placeholder 用 muted-foreground,焦点词汇硬环 focus-visible:ring-2 ring-ring 在场(#843 后)", () => {
    const { container } = renderWithI18n(<IpInput onQuery={vi.fn()} loading={false} />);
    const ta = container.querySelector("textarea") as HTMLTextAreaElement;
    expect(ta.className).toContain("placeholder:text-muted-foreground");
    expect(ta.className).toContain("focus-visible:ring-2");
    expect(ta.className).toContain("focus-visible:ring-ring");
  });

  it("OpsChannelForm 输入框:统一焦点环 focus-visible:ring-2 ring-ring", () => {
    const { container } = renderWithI18n(
      <OpsChannelForm
        mode="add"
        fixedType="lark"
        uiRows={[]}
        name=""
        onSaved={vi.fn()}
        onCancel={vi.fn()}
        onUnauthorized={vi.fn()}
      />,
    );
    const input = container.querySelector("input") as HTMLInputElement;
    expect(input.className).toContain("focus-visible:ring-2");
    expect(input.className).toContain("ring-ring");
  });
});
