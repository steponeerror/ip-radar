import { describe, it, expect } from "vitest";
import { render, screen } from "@testing-library/react";
import SettingsRow from "../SettingsRow";
import SettingsList from "../SettingsList";
import SaveReceipt from "../SaveReceipt";
import { renderWithI18n } from "../../../test/i18nTestUtils";

// #815 PR①:共用设置件(设计稿 §C)——PR① 只落地带单测,PR② 的供应商 /
// 模型页直接复用(避免 ② 的评审包混进组件基础设施)。

describe("SettingsRow", () => {
  it("行四件在场:标题 / 说明 / 控件(children)/ 状态槽(status)", () => {
    render(
      <SettingsRow
        title="zai-coding-cn"
        description="catalog row"
        status={<span data-testid="status-slot">saved</span>}
      >
        <button type="button">Replace</button>
      </SettingsRow>,
    );
    expect(screen.getByText("zai-coding-cn")).toBeTruthy();
    expect(screen.getByText("catalog row")).toBeTruthy();
    expect(screen.getByRole("button", { name: "Replace" })).toBeTruthy();
    expect(screen.getByTestId("status-slot")).toBeTruthy();
  });

  it("id(provider id)落在行元素上,带 scroll-mt(锚点定位防 sticky tab 遮挡)", () => {
    const { container } = render(
      <SettingsRow id="fake-prov" title="fake-prov"><span>ctrl</span></SettingsRow>,
    );
    const row = container.querySelector("#fake-prov");
    expect(row).toBeTruthy();
    expect(row?.className).toContain("scroll-mt-");
  });

  it("description / status 缺省时对应槽不渲染", () => {
    const { container } = render(
      <SettingsRow title="only-title"><span>ctrl</span></SettingsRow>,
    );
    // 左列只有一个子块(标题,无说明);右列只有一个子块(控件,无状态槽)
    const cols = container.firstElementChild!.children;
    expect(cols[0].children).toHaveLength(1);
    expect(cols[1].children).toHaveLength(1);
  });
});

describe("SettingsList", () => {
  it("variant=catalog 加行间分隔线(divide-y);缺省无", () => {
    const catalog = render(
      <SettingsList variant="catalog"><div>r1</div><div>r2</div></SettingsList>,
    );
    expect(catalog.container.firstElementChild?.className).toContain("divide-y");
    const plain = render(
      <SettingsList><div>r1</div><div>r2</div></SettingsList>,
    );
    expect(plain.container.firstElementChild?.className).not.toContain("divide-y");
  });
});

describe("SaveReceipt", () => {
  it("idle → 空;saving/saved → role=status;error → role=alert(文案透传)", () => {
    const { rerender } = renderWithI18n(<SaveReceipt state="idle" error={null} />);
    expect(screen.queryByRole("status")).toBeNull();
    expect(screen.queryByRole("alert")).toBeNull();
    rerender(<SaveReceipt state="saving" error={null} />);
    expect(screen.getByRole("status").textContent).toBe("Saving…");
    rerender(<SaveReceipt state="saved" error={null} />);
    expect(screen.getByRole("status").textContent).toBe("Saved");
    rerender(<SaveReceipt state="error" error="boom" />);
    expect(screen.getByRole("alert").textContent).toBe("boom");
  });
});
