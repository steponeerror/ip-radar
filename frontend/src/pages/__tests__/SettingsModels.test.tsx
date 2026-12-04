import { it, expect, vi, beforeEach, afterEach } from "vitest";
import { useCallback, useState } from "react";
import { screen, fireEvent, waitFor, within, act } from "@testing-library/react";
import SettingsPage from "../SettingsPage";
import { resetAgentConfigCacheForTests } from "../agentConfigCache";
import { renderWithI18n } from "../../test/i18nTestUtils";
import { getOpsAgentConfig, putOpsAgentConfig, clearOpsApiKey } from "../../api";
import type { OpsAgentConfig } from "../../api";
import type { SettingsSubId } from "../../admin/useAdminRoute";

// 设置 › 模型(#815 PR②,设计稿 §D 用例 17–23):两行(健康/发现)各自
// 只发改掉的字段、级联落首项、保存期间行内下拉禁用、失败回服务端值、
// 缺 key 跨页锚点、补项、序号守卫(先发的旧响应被丢,用例 23/变异③)。
// 渲染 SettingsPage(agents 状态归页级 useAgentConfig)。

vi.mock("../../api", async () => {
  const real = await vi.importActual<typeof import("../../api")>("../../api");
  return {
    ...real,
    getOpsAgentConfig: vi.fn(),
    putOpsAgentConfig: vi.fn(),
    clearOpsApiKey: vi.fn(),
    listAlertChannels: vi.fn().mockResolvedValue([]),
    getOpsItems: vi.fn().mockResolvedValue([]),
  };
});

const CFG_MOCK = {
  model_health: "zai-coding-cn/glm-5.3-flash",
  model_discover: "zai-coding-cn/glm-5.3",
  api_keys: {
    "zai-coding-cn": { configured: true, tail4: "9988" },
    "fake-prov": { configured: false, tail4: null },
  },
  tool_keys: {},
  catalog: {
    "zai-coding-cn": [
      { id: "glm-5.3-flash", name: "GLM-5.3-Flash", cost: null },
      { id: "glm-4.6v", name: "GLM-4.6V", cost: null },
    ],
    "fake-prov": [
      { id: "fake-7b", name: "Fake 7B", cost: { input: 0.1, output: 0.2, cacheRead: 0, cacheWrite: 0 } },
      { id: "glm-5.3", name: "同名家", cost: null },
    ],
  },
  catalog_source: "dynamic" as const,
} satisfies OpsAgentConfig;

// 跨页用例(21)的可切换宿主:goTo 把 sub/anchor 喂回 SettingsPage
// (AdminPage 真实接线行为的测试替身)。三回调 useCallback 钉稳:useAgentConfig
// 的 load 依赖 onUnauthorized,内联箭头每渲染换新会每渲染重拉 GET——既抬
// GET 计数,又会在窗口内意外换 cfg 引用(G21 靠清除流程的重拉换引用,
// 必须让它是唯一的窗口内换引通路)
function SwitchingHost() {
  const [sub, setSub] = useState<string | null>("models");
  const [anchor, setAnchor] = useState<string | null>(null);
  const onSubChange = useCallback((id: SettingsSubId) => { setSub(id); setAnchor(null); }, []);
  const onUnauthorized = useCallback(() => {}, []);
  const goTo = useCallback((_tab: "settings", s?: SettingsSubId, a?: string) => { setSub(s ?? null); setAnchor(a ?? null); }, []);
  return (
    <SettingsPage
      sub={sub}
      anchor={anchor}
      onSubChange={onSubChange}
      onUnauthorized={onUnauthorized}
      goTo={goTo}
    />
  );
}

// jsdom 弹层注记(同 OpsPage.test 旧 S 系):Base UI 开弹只响应
// keyDown ArrowDown;输入过滤/点选/空态真实走到(非打桩)
async function openCombobox(input: HTMLElement) {
  fireEvent.keyDown(input, { key: "ArrowDown" });
  await screen.findAllByRole("option");
}

// 行容器:SettingsRow 根 div(grid scroll-mt-24 …),按行标题定位
// (cfg 异步加载,行未挂前先等 —— 同 SettingsProviders.test 的 rowAsync 律)
const rowOf = async (title: string) => {
  const el = await screen.findByText(title);
  return el.closest("div.grid.scroll-mt-24") as HTMLElement;
};

const combo = (row: HTMLElement, name: string) =>
  within(row).getByRole("combobox", { name }) as HTMLInputElement;

beforeEach(() => {
  // 显式复位(require-mock-reset):clearAllMocks 只清调用史、不剥实现
  vi.mocked(getOpsAgentConfig).mockReset();
  vi.mocked(putOpsAgentConfig).mockReset();
  resetAgentConfigCacheForTests();
  vi.mocked(getOpsAgentConfig).mockResolvedValue(CFG_MOCK);
  vi.mocked(putOpsAgentConfig).mockResolvedValue(CFG_MOCK);
  // jsdom 没有 scrollIntoView(供应商页锚点 effect 调)
  window.HTMLElement.prototype.scrollIntoView = () => {};
});

afterEach(() => {
  vi.useRealTimers();
});

// 用例 17:切供应商级联落该家首项;载荷 toEqual 只带 model_health(变异①锚)
it("健康轮切供应商 → 级联落首项 fake-7b;载荷只带 model_health(toEqual)(§G17)", async () => {
  vi.mocked(putOpsAgentConfig).mockResolvedValue({ ...CFG_MOCK, model_health: "fake-prov/fake-7b" });
  renderWithI18n(<SwitchingHost />);
  const row = await rowOf("Health-round model");
  // 箭头钮可读名(triggerLabel;修批 S-5 可读名钉一行——showTrigger 缺省即必填,
  // 漏传编译红,这里再钉真渲染面。CI 首跑实测钮晚于行标题一拍上屏,waitFor 等齐)
  await waitFor(() =>
    expect(within(row).getAllByRole("button", { name: "Open options list" }).length).toBe(2)); // 供应商+模型两下拉各有可读名
  await openCombobox(combo(row, "Provider"));
  fireEvent.click(screen.getByRole("option", { name: /^fake-prov/ }));
  await waitFor(() => expect(vi.mocked(putOpsAgentConfig)).toHaveBeenCalledTimes(1));
  expect(vi.mocked(putOpsAgentConfig)).toHaveBeenCalledWith({
    model_health: "fake-prov/fake-7b",
  });
  expect(combo(row, "Model").value).toBe("fake-7b"); // 级联落首家首项
});

// 用例 18:改模型只发 model_health;成本提示随目录价现隐(有价才显)
it("改模型 → 载荷只带 model_health;costHint 有价显、无价隐(§G18)", async () => {
  vi.mocked(getOpsAgentConfig).mockResolvedValue({
    ...CFG_MOCK,
    model_health: "fake-prov/fake-7b",
  });
  renderWithI18n(<SwitchingHost />);
  const row = await rowOf("Health-round model");
  expect(await screen.findByText(/Reference cost: \$0.1\/1M in · \$0.2\/1M out/)).toBeTruthy();
  await openCombobox(combo(row, "Model"));
  fireEvent.click(screen.getByRole("option", { name: "glm-5.3" })); // 同名家,目录价 null
  await waitFor(() => expect(vi.mocked(putOpsAgentConfig)).toHaveBeenCalledWith({
    model_health: "fake-prov/glm-5.3",
  }));
  expect(screen.queryByText(/Reference cost/)).toBeNull(); // 无价即隐
});

// 用例 19:发现轮改模型 → 载荷只带 model_discover,不带 model_health
it("发现轮改模型 → 载荷只带 model_discover(§G19)", async () => {
  vi.mocked(putOpsAgentConfig).mockResolvedValue({ ...CFG_MOCK, model_discover: "zai-coding-cn/glm-4.6v" });
  renderWithI18n(<SwitchingHost />);
  const row = await rowOf("Discover-round model");
  await openCombobox(combo(row, "Model"));
  fireEvent.click(screen.getByRole("option", { name: "glm-4.6v" }));
  await waitFor(() => expect(vi.mocked(putOpsAgentConfig)).toHaveBeenCalledTimes(1));
  expect(vi.mocked(putOpsAgentConfig)).toHaveBeenCalledWith({
    model_discover: "zai-coding-cn/glm-4.6v",
  });
});

// 用例 20:保存期间该行两个下拉禁用(另一行不受影响);失败回服务端值 + 行内 alert
it("保存期间该行两下拉 disabled、他行不受限;失败回服务端值 + 行内 alert(§G20)", async () => {
  let rejectIt!: (e: unknown) => void;
  vi.mocked(putOpsAgentConfig).mockImplementation(
    () => new Promise<OpsAgentConfig>((_res, rej) => { rejectIt = rej; }));
  renderWithI18n(<SwitchingHost />);
  const health = await rowOf("Health-round model");
  const discover = await rowOf("Discover-round model");
  await openCombobox(combo(health, "Provider"));
  fireEvent.click(screen.getByRole("option", { name: /^fake-prov/ }));
  // 在飞:该行两个下拉禁用;发现轮下拉不受影响
  expect(combo(health, "Provider").disabled).toBe(true);
  expect(combo(health, "Model").disabled).toBe(true);
  expect(combo(discover, "Provider").disabled).toBe(false);
  // 失败:显示面回服务端值,行内 alert 人话化
  rejectIt(Object.assign(new Error("ignored"), { status: 500, code: "internal" }));
  await waitFor(() => expect(within(health).getByRole("alert")).toBeTruthy());
  expect(combo(health, "Provider").value).toBe("zai-coding-cn");
  expect(within(health).getByRole("alert").textContent).not.toContain("ignored");
});

// 用例 21:缺 key 家 → 行内「Go to providers」跨页;锚行高亮 2 秒后撤;
// 窗口内 cfg 换引用不卡高亮(P2-1 变异锚)
it("缺 key → 行内链接去供应商页;锚行 data-highlighted,2 秒后撤;2 秒内 applyIfCurrent 换 cfg 引用不卡高亮(§G21)", async () => {
  vi.mocked(getOpsAgentConfig).mockResolvedValue({
    ...CFG_MOCK,
    model_health: "fake-prov/fake-7b",
  });
  renderWithI18n(<SwitchingHost />);
  const row = await screen.findByText("Health-round model").then(() =>
    screen.getByText("Health-round model").closest("div.grid.scroll-mt-24") as HTMLElement);
  // 先上假钟再点,让高亮计时器挂假钟上;已切到供应商页,锚行高亮
  vi.useFakeTimers();
  // P2-1:2 秒窗口内 applyIfCurrent 换 cfg 引用不清掉计时器——走真实可达路径
  // (供应商行 PUT 不回写共享 cfg;清除流程 204 后重拉 GET 才 applyIfCurrent,
  // SettingsProviderRow.tsx:63-64——2 秒内清另一家是可达通路)
  vi.mocked(clearOpsApiKey).mockResolvedValueOnce();
  vi.mocked(getOpsAgentConfig).mockResolvedValueOnce({
    ...CFG_MOCK,
    model_health: "fake-prov/fake-7b",
    api_keys: { "fake-prov": { configured: false, tail4: null } }, // 新引用
  });
  fireEvent.click(within(row).getByRole("button", { name: "Go to providers" }));
  const anchorRow = document.getElementById("fake-prov") as HTMLElement;
  expect(anchorRow.getAttribute("data-highlighted")).toBe("true");
  // 2 秒内清除另一家(zai):确认框 → DELETE → 重拉 GET 回新引用 → applyIfCurrent
  // (同 anchor 的 cfg 重跑)
  fireEvent.click(within(document.getElementById("zai-coding-cn") as HTMLElement).getByRole("button", { name: "Clear" }));
  fireEvent.click(screen.getAllByRole("button", { name: "Clear" }).at(-1)!);
  await act(async () => {}); // 冲微任务:DELETE → GET → applyIfCurrent → setCfg
  // 2 秒后仍按时撤(设计稿 §E:高亮瞬态);hash 照抹
  act(() => { vi.advanceTimersByTime(2000); });
  expect(anchorRow.getAttribute("data-highlighted")).toBeNull();
  expect(window.location.hash).toBe("");
});

// 用例 22:现值不在目录 → 供应商/模型下拉都补「current, not in catalog」首项,可保存
it("现值不在目录 → 两侧补项首现,选中即存现值(§G22)", async () => {
  vi.mocked(getOpsAgentConfig).mockResolvedValue({
    ...CFG_MOCK,
    model_health: "legacy-llc/old-model",
    catalog: { "zai-coding-cn": CFG_MOCK.catalog["zai-coding-cn"] },
  });
  vi.mocked(putOpsAgentConfig).mockResolvedValue({
    ...CFG_MOCK,
    model_health: "legacy-llc/old-model",
    catalog: { "zai-coding-cn": CFG_MOCK.catalog["zai-coding-cn"] },
  });
  renderWithI18n(<SwitchingHost />);
  const row = await rowOf("Health-round model");
  expect(combo(row, "Provider").value).toContain("legacy-llc");
  await openCombobox(combo(row, "Provider"));
  const opts = screen.getAllByRole("option");
  expect(opts[0].textContent).toContain("legacy-llc");
  expect(opts[0].textContent).toMatch(/current, not in catalog/);
  fireEvent.click(opts[0]); // 补项可选中 → 级联无目录回落现值模型
  await waitFor(() => expect(vi.mocked(putOpsAgentConfig)).toHaveBeenCalledWith({
    model_health: "legacy-llc/old-model",
  }));
  // 模型侧同样补项
  await openCombobox(combo(row, "Model"));
  expect(screen.getAllByRole("option")[0].textContent).toMatch(/old-model.*current, not in catalog|current, not in catalog.*old-model/);
});

// 用例 23:两行连改、先发的响应后到 → 序号守卫丢旧整包(变异③锚)
it("两行连改:先发的旧响应后到,不把后改的值盖回去(§G23,变异③锚)", async () => {
  let resolve1!: (c: OpsAgentConfig) => void;
  let resolve2!: (c: OpsAgentConfig) => void;
  vi.mocked(putOpsAgentConfig)
    .mockImplementationOnce(() => new Promise<OpsAgentConfig>((r) => { resolve1 = r; }))
    .mockImplementationOnce(() => new Promise<OpsAgentConfig>((r) => { resolve2 = r; }));
  renderWithI18n(<SwitchingHost />);
  const health = await rowOf("Health-round model");
  const discover = await rowOf("Discover-round model");
  await openCombobox(combo(health, "Provider"));
  fireEvent.click(screen.getByRole("option", { name: /^fake-prov/ })); // PUT1:health→fake-7b
  await openCombobox(combo(discover, "Model"));
  fireEvent.click(screen.getByRole("option", { name: "glm-4.6v" })); // PUT2:discover→glm-4.6v
  expect(vi.mocked(putOpsAgentConfig)).toHaveBeenCalledTimes(2);
  // 后发的先回:服务端此刻两字段都是新值
  resolve2({
    ...CFG_MOCK,
    model_health: "fake-prov/fake-7b",
    model_discover: "zai-coding-cn/glm-4.6v",
  });
  await waitFor(() => expect(combo(discover, "Model").value).toBe("glm-4.6v"));
  // 先发的后回:旧整包(discover 是改前值)——守卫应丢弃,不回盖
  resolve1({
    ...CFG_MOCK,
    model_health: "fake-prov/fake-7b",
    model_discover: "zai-coding-cn/glm-5.3", // 改前旧值
  });
  await waitFor(() => expect(within(health).getByRole("status").textContent).toBe("Saved"));
  expect(combo(discover, "Model").value).toBe("glm-4.6v"); // 守卫:旧响应未盖回
  expect(combo(health, "Provider").value).toContain("fake-prov"); // 回显 = 选项文字(缺 key 带 needsKey 后缀)
});
