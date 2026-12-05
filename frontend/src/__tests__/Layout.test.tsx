import { describe, it, expect, vi, afterEach } from "vitest";
import { screen, fireEvent } from "@testing-library/react";
import App from "../App";
import { renderWithI18n } from "../test/i18nTestUtils";
import { getDbStatus, getVersion, type DbStatus, type VersionInfo } from "../api";

// #845 公开页外壳:壳顶单 tab 导航退役(只剩一个「查询」、点了只回到
// 自己的 nav 没有信息量;App 的 hash 路由随消费方一起删);页脚去版权行。
// 「文本输入 / 文件上传」才是真正的分段控件,tab 语义钉在此处。
vi.mock("../api", async () => {
  const real = await vi.importActual<typeof import("../api")>("../api");
  return {
    ...real,
    // 挂载期网络面哑化:Layout(warmup 轮询/version)。工厂留裸 vi.fn,
    // 各用例自种实现(require-mock-reset:resetAllMocks 不剥桩)
    getDbStatus: vi.fn(),
    getVersion: vi.fn(),
  };
});

// #304-⑦:显式复位,断跨用例泄漏链
afterEach(() => { vi.resetAllMocks(); });

function renderShell() {
  vi.mocked(getDbStatus).mockResolvedValue({ warming_up: false, total_records: 0 } as DbStatus);
  vi.mocked(getVersion).mockResolvedValue({ self_update_enabled: false } as VersionInfo);
  return renderWithI18n(<App />);
}

describe("#845 公开页外壳:单 tab 退役与页脚", () => {
  it("壳顶没有单 tab 导航(旧「Lookup」钮与键一起退役),页脚无版权行、链接保留", () => {
    const { container } = renderShell();
    // 旧单 tab 文案(layout.nav.lookup="Lookup")不得再出现
    expect(screen.queryByRole("button", { name: "Lookup" })).toBeNull();
    expect(screen.queryByText("Lookup")).toBeNull();
    // 修批 S-2:按结构钉,不只按文案——header 里不得再有 nav 容器
    expect(container.querySelector("header nav")).toBeNull();
    // 页脚:去「© 2026 steponeerror」,Desktop 与 GitHub 链接保留
    expect(screen.queryByText(/©/)).toBeNull();
    expect(screen.getByRole("link", { name: "Desktop" })).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "GitHub" })).toBeInTheDocument();
  });
});

describe("#887 E6 page-body bottom padding ≥ fixed status bar height", () => {
  // E6 钉类名(jsdom 无几何):主体容器必须带 pb-14;实现侧不变式见 Layout.tsx 注释
  it("dot-grid shell keeps bottom padding (pb-14)", () => {
    const { container } = renderShell();
    const grid = container.querySelector(".dot-grid");
    expect(grid).not.toBeNull();
    expect(grid!.className).toContain("pb-14");
  });
});

describe("#845 输入方式分段控件", () => {
  it("tablist + 两个 tab,aria-selected 随点击切换,切换真换面板", () => {
    renderShell();
    const tablist = screen.getByRole("tablist", { name: "Input method" });
    expect(tablist).toBeInTheDocument();
    const textTab = screen.getByRole("tab", { name: "Text Input" });
    const fileTab = screen.getByRole("tab", { name: "File Upload" });
    expect(textTab).toHaveAttribute("aria-selected", "true");
    expect(fileTab).toHaveAttribute("aria-selected", "false");
    fireEvent.click(fileTab);
    expect(fileTab).toHaveAttribute("aria-selected", "true");
    expect(textTab).toHaveAttribute("aria-selected", "false");
    // 分段控件不只是换色:切到文件上传,文件选择面板真出现
    expect(screen.getByLabelText("Choose File")).toBeInTheDocument();
  });

  it("修批 P2-2 tab 语义补齐:aria-controls/tabindex 漫游,ArrowRight 切到文件 tab 且焦点跟随", () => {
    renderShell();
    const textTab = screen.getByRole("tab", { name: "Text Input" });
    const fileTab = screen.getByRole("tab", { name: "File Upload" });
    expect(textTab).toHaveAttribute("aria-controls", "lookup-tabpanel");
    expect(fileTab).toHaveAttribute("aria-controls", "lookup-tabpanel");
    const panel = screen.getByRole("tabpanel");
    expect(panel).toHaveAttribute("aria-labelledby", "lookup-tab-text");
    // roving tabindex:选中段可 Tab 到,未选中段跳过
    expect(textTab).toHaveAttribute("tabindex", "0");
    expect(fileTab).toHaveAttribute("tabindex", "-1");
    // 箭头切换且焦点跟随(变异:删 onTabKeyDown 的 ArrowRight 分支此条红)
    fireEvent.keyDown(textTab, { key: "ArrowRight" });
    expect(fileTab).toHaveAttribute("aria-selected", "true");
    expect(textTab).toHaveAttribute("aria-selected", "false");
    expect(document.activeElement).toBe(fileTab);
    expect(screen.getByRole("tabpanel")).toHaveAttribute("aria-labelledby", "lookup-tab-file");
  });
});
