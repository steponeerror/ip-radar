import { it, expect, vi, beforeEach } from "vitest";
import { useState } from "react";
import { screen, fireEvent, waitFor, within } from "@testing-library/react";
import SettingsPage from "../SettingsPage";
import { resetAgentConfigCacheForTests } from "../agentConfigCache";
import { renderWithI18n } from "../../test/i18nTestUtils";
import {
  getOpsAgentConfig, putOpsAgentConfig, clearOpsApiKey,
} from "../../api";
import type { OpsAgentConfig } from "../../api";

// 设置 › 供应商(#815 PR②,设计稿 §G 用例 8–16):§E 状态表逐格钉住 ——
// 列表来源/顺序、env 只读行(Q18)、from 缺省兼容、保存载荷只带一家、更换/
// 取消、清除确认框 + 重拉、422 固定文案、保存失败人话化、两家回执互不串。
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

// 目录两家 + 只在 api_keys 出现的第三家(catalog ∪ api_keys,Q17)
const CFG_MOCK = {
  model_health: "zai-coding-cn/glm-5.3-flash",
  model_discover: "zai-coding-cn/glm-5.3",
  api_keys: {
    "zai-coding-cn": { configured: true, tail4: "9988" },
    "extra-prov": { configured: true, tail4: "abcd" },
  },
  tool_keys: { jina: { configured: true, tail4: "ee11" }, github: { configured: false, tail4: null } },
  catalog: {
    "zai-coding-cn": [{ id: "glm-5.3-flash", name: "GLM-5.3-Flash", cost: null }],
    "fake-prov": [{ id: "fake-7b", name: "Fake 7B", cost: null }],
  },
  catalog_source: "dynamic" as const,
} satisfies OpsAgentConfig;

function SettingsHost({ anchor = null }: { anchor?: string | null }) {
  const [sub] = useState<string | null>("providers");
  return (
    <SettingsPage
      sub={sub}
      anchor={anchor}
      onSubChange={() => {}}
      onUnauthorized={() => {}}
      goTo={() => {}}
    />
  );
}

const rowOf = (pid: string) => document.getElementById(pid) as HTMLElement;
// 行须等渲染后取(id 锚点 wrapper 在 cfg 就绪后才挂)
const rowAsync = async (pid: string) => {
  await screen.findByText(pid);
  return rowOf(pid);
};

beforeEach(() => {
  // 显式复位(require-mock-reset):clearAllMocks 只清调用史、不剥实现
  vi.mocked(getOpsAgentConfig).mockReset();
  vi.mocked(putOpsAgentConfig).mockReset();
  vi.mocked(clearOpsApiKey).mockReset();
  resetAgentConfigCacheForTests(); // 模块级缓存跨用例隔离
  vi.mocked(getOpsAgentConfig).mockResolvedValue(CFG_MOCK);
  vi.mocked(putOpsAgentConfig).mockResolvedValue(CFG_MOCK);
  vi.mocked(clearOpsApiKey).mockResolvedValue();
});

// 用例 8:列表 = 目录键 ∪ api_keys 键,目录序在前、仅因配 key 出现的家在后
it("目录两家 + 仅在 api_keys 出现的第三家 → 三行;顺序目录先(设计稿 §G8)", async () => {
  renderWithI18n(<SettingsHost />);
  await screen.findByText("zai-coding-cn");
  const ids = ["zai-coding-cn", "fake-prov", "extra-prov"].map((pid) => rowOf(pid));
  // 三行都在;目录序在前(extra-prov 排最后)——按 DOM 序断言
  const bodyOrder = ids.map((el) => Array.prototype.indexOf.call(document.body.querySelectorAll("[data-component=settings-page] *"), el));
  expect(bodyOrder[0]).toBeLessThan(bodyOrder[2]);
  expect(bodyOrder[1]).toBeLessThan(bodyOrder[2]);
  expect(screen.getByText("jina")).toBeTruthy(); // 其他凭据小节
});

// #958:工具密钥区两行(jina + github)+ 节头用途说明一次(D-08);github 行同型
// (未配置态=输入框 + 保存钮,write-only 面复用 jina 行组件,不新造交互)
it("#958 工具密钥区:jina+github 两行 + 用途说明句(发现轮入队后自动开票)", async () => {
  renderWithI18n(<SettingsHost />);
  await screen.findByText("jina");
  expect(screen.getByText("github")).toBeTruthy();
  const section = screen.getByRole("region", { name: "Other credentials" });
  expect(within(section).getByText(/automatically get an issue opened/)).toBeTruthy(); // 用途说明(去行话,#960 修批 S4):填令牌后自动开工单
  expect(within(section).getByText(/does not turn auto-issuing off/)).toBeTruthy(); // 清槽关不掉自动开票(P2-5)
  const ghInput = within(section).getByLabelText("github") as HTMLInputElement;
  expect(ghInput.type).toBe("password"); // write-only 密钥框(#399 new-password 面,同 jina)
  fireEvent.change(ghInput, { target: { value: "ghp-x" } });
  fireEvent.click(within(section).getByRole("button", { name: "Save" }));
  await waitFor(() => expect(vi.mocked(putOpsAgentConfig)).toHaveBeenCalledWith({
    tool_keys: { github: "ghp-x" }, // 载荷只带这一家、槽=tool_keys(同 api_keys 行为)
  }));
});

// 用例 9:env 行只读无按钮(Q18,变异②锚)
it("env 行(from:\"env\"):文案含「来自环境变量」,行内无 replace/clear 按钮(§G9)", async () => {
  vi.mocked(getOpsAgentConfig).mockResolvedValue({
    ...CFG_MOCK,
    api_keys: {
      "zai-coding-cn": { configured: true, tail4: "9988", from: "env" as const },
      "extra-prov": { configured: true, tail4: "abcd" },
    },
  });
  renderWithI18n(<SettingsHost />);
  const row = await rowAsync("zai-coding-cn");
  await waitFor(() => expect(row.textContent).toContain("From environment variable"));
  expect(within(row).queryByRole("button", { name: /replace|clear/i })).toBeNull();
});

// 用例 10:from 缺省(老后端)→ 按 config 行,更换/清除都在
it("from 缺省(老后端)→ 当 config 行,更换/清除都在(§G10)", async () => {
  renderWithI18n(<SettingsHost />);
  const row = await rowAsync("zai-coding-cn");
  await within(row).findByText(/Configured ·•••• 9988/);
  expect(within(row).getByRole("button", { name: "Replace" })).toBeTruthy();
  expect(within(row).getByRole("button", { name: "Clear" })).toBeTruthy();
});

// 用例 11:未配置行保存 —— 载荷 toEqual 只带一家、不带模型字段(变异①锚)
it("未配置行:填→保存,载荷只有 {api_keys:{…}}(toEqual);成功后框清空 + Saved(§G11)", async () => {
  renderWithI18n(<SettingsHost />);
  const input = await screen.findByLabelText("fake-prov");
  fireEvent.change(input, { target: { value: "sk-1" } });
  // #958 起 github 工具行未配置也带 Save → 行内取钮(不再全屏唯一)
  fireEvent.click(within(rowOf("fake-prov")).getByRole("button", { name: "Save" }));
  await waitFor(() => expect(vi.mocked(putOpsAgentConfig)).toHaveBeenCalledTimes(1));
  expect(vi.mocked(putOpsAgentConfig)).toHaveBeenCalledWith({
    api_keys: { "fake-prov": "sk-1" },
  });
  await waitFor(() => expect(screen.getByRole("status").textContent).toBe("Saved"));
  expect((screen.getByLabelText("fake-prov") as HTMLInputElement).value).toBe("");
});

// 用例 11b(#839 D1):保存成功后行状态立即变「已配置 ·•••• 尾4」——
// PUT 返回写后 cfg 直接落共享状态,不等整页刷新(变异锚:去掉
// applyIfCurrent → 行停在「未配置」,本用例红)
it("未配置行保存成功 → 行立即变「已配置 ·•••• 尾4」+ Saved(#839 D1)", async () => {
  vi.mocked(getOpsAgentConfig).mockResolvedValue({
    ...CFG_MOCK,
    api_keys: {
      "zai-coding-cn": { configured: true, tail4: "9988" },
      "fake-prov": { configured: false, tail4: null },
    },
  });
  vi.mocked(putOpsAgentConfig).mockResolvedValueOnce({
    ...CFG_MOCK,
    api_keys: {
      "zai-coding-cn": { configured: true, tail4: "9988" },
      "fake-prov": { configured: true, tail4: "f00d" },
    },
  });
  renderWithI18n(<SettingsHost />);
  const row = await rowAsync("fake-prov");
  await within(row).findByText("Not configured");
  fireEvent.change(within(row).getByLabelText("fake-prov"), { target: { value: "sk-new" } });
  fireEvent.click(within(row).getByRole("button", { name: "Save" }));
  await waitFor(() => expect(within(row).getByRole("status").textContent).toBe("Saved"));
  // 行状态立即变已配置 + 掩码尾4(回执文案不变,B1)
  expect(within(row).getByText(/Configured ·•••• f00d/)).toBeTruthy();
  // 输入框收起、按钮换「更换/清除」格
  expect(within(row).queryByLabelText("fake-prov")).toBeNull();
  expect(within(row).getByRole("button", { name: "Replace" })).toBeTruthy();
});

// 用例 12:更换 → 保存载荷同型;取消更换收起且不发请求
it("更换→保存载荷只带一家;取消更换收起输入框、不发请求(§G12)", async () => {
  renderWithI18n(<SettingsHost />);
  const row = await rowAsync("zai-coding-cn");
  fireEvent.click(await within(row).findByRole("button", { name: "Replace" }));
  const input = within(row).getByLabelText("zai-coding-cn");
  fireEvent.change(input, { target: { value: "sk-2" } });
  fireEvent.click(within(row).getByRole("button", { name: "Save" }));
  await waitFor(() => expect(vi.mocked(putOpsAgentConfig)).toHaveBeenCalledWith({
    api_keys: { "zai-coding-cn": "sk-2" },
  }));
  // 取消更换:另一家已配置行(extra-prov)撩开再取消,输入框收起、不发请求
  vi.mocked(putOpsAgentConfig).mockClear();
  const row2 = await rowAsync("extra-prov");
  fireEvent.click(within(row2).getByRole("button", { name: "Replace" }));
  expect(within(row2).getByLabelText("extra-prov")).toBeTruthy();
  fireEvent.click(within(row2).getByRole("button", { name: "Cancel" }));
  expect(within(row2).queryByLabelText("extra-prov")).toBeNull();
  expect(vi.mocked(putOpsAgentConfig)).not.toHaveBeenCalled();
  // S-2:取消更换后状态字回左列(已配置 ·•••• abcd)
  expect(within(row2).getByText(/Configured ·•••• abcd/)).toBeTruthy();
});

// 用例 13:清除先出确认框,未确认 DELETE 不发;确认后 DELETE + 重拉 GET
it("清除:先确认框(未确认不发);确认后调 clearOpsApiKey 并重拉 getOpsAgentConfig(§G13)", async () => {
  // S-2:第二次 GET 回包去掉 zai 的 key,钉「清除后行回未配置」
  vi.mocked(getOpsAgentConfig)
    .mockResolvedValueOnce(CFG_MOCK)
    .mockResolvedValueOnce({ ...CFG_MOCK, api_keys: { "extra-prov": { configured: true, tail4: "abcd" } } });
  renderWithI18n(<SettingsHost />);
  const row = await rowAsync("zai-coding-cn");
  fireEvent.click(await within(row).findByRole("button", { name: "Clear" }));
  // 确认框文案在场;未点确认前 DELETE 未发;P2-2:关闭钮是「Cancel」,不再是「取消更换」错位文案
  expect(screen.getByText(/can't recover this key/i)).toBeTruthy();
  expect(screen.getByRole("button", { name: "Cancel" })).toBeTruthy();
  // 修批 P1-1(#893 评审):SettingsProviderRow 调用点同钉——清除框焦点落标题
  await waitFor(() =>
    expect(document.activeElement).toBe(within(screen.getByRole("dialog")).getByRole("heading")));
  expect(vi.mocked(clearOpsApiKey)).not.toHaveBeenCalled();
  // 弹层最后渲染,确认钮 = 最后一个「Clear」
  fireEvent.click(screen.getAllByRole("button", { name: "Clear" }).at(-1)!);
  await waitFor(() => expect(vi.mocked(clearOpsApiKey)).toHaveBeenCalledWith("api_keys", "zai-coding-cn"));
  // 204 无 body → 重拉 GET 取写后状态;重拉后行回未配置(S-2:输入框回场)
  await waitFor(() => expect(vi.mocked(getOpsAgentConfig)).toHaveBeenCalledTimes(2));
  await within(row).findByLabelText("zai-coding-cn");
});

// 用例 14:422 → 行内 alert 固定文案(不甩后端中文原文);500 → 人话化
it("清除 422 → 行内 alert 固定文案;500 → 行内错误人话化(§G14)", async () => {
  renderWithI18n(<SettingsHost />);
  // 422(env 兜底键,盘上没有):固定文案
  vi.mocked(clearOpsApiKey).mockRejectedValueOnce(
    Object.assign(new Error("api_keys[zai-coding-cn] 不在配置里(未配置无删除面)"), { status: 422, code: "invalid_argument" }));
  fireEvent.click(await within(await rowAsync("zai-coding-cn")).findByRole("button", { name: "Clear" }));
  fireEvent.click(screen.getAllByRole("button", { name: "Clear" }).at(-1)!);
  const alert = await within(rowOf("zai-coding-cn")).findByRole("alert");
  expect(alert.textContent).toContain("isn't stored in the page config");
  expect(alert.textContent).not.toContain("不在配置里");
  // 500:人话化 —— code=internal 映射 ops.err.internal("Server error"),不裸甩信封 message
  vi.mocked(clearOpsApiKey).mockRejectedValueOnce(
    Object.assign(new Error("boom"), { status: 500, code: "internal" }));
  fireEvent.click(within(await rowAsync("extra-prov")).getByRole("button", { name: "Clear" }));
  fireEvent.click(screen.getAllByRole("button", { name: "Clear" }).at(-1)!);
  await waitFor(() => expect(within(rowOf("extra-prov")).getByRole("alert").textContent).toContain("Server error"));
  expect(within(rowOf("extra-prov")).getByRole("alert").textContent).not.toContain("boom");
});

// 用例 15:保存失败 → 行内 role=alert,不裸抛 code
it("保存失败 → 行内 alert 人话化,不裸抛 code(§G15)", async () => {
  vi.mocked(putOpsAgentConfig).mockRejectedValue(
    Object.assign(new Error("ignored"), { status: 422, code: "catalog_unknown_provider" }));
  renderWithI18n(<SettingsHost />);
  const input = await screen.findByLabelText("fake-prov");
  fireEvent.change(input, { target: { value: "sk-x" } });
  fireEvent.click(within(rowOf("fake-prov")).getByRole("button", { name: "Save" }));
  await waitFor(() => expect(screen.getByRole("alert")).toBeTruthy());
  expect(screen.getByRole("alert").textContent).not.toMatch(/catalog_unknown_provider/);
});

// 用例 16:两家同时保存,一家的回执不出现在另一家(within(row))
it("两家同时保存:一家的回执不出现在另一家(§G16)", async () => {
  // 两家都未配置(各有输入框可同时保存)
  vi.mocked(getOpsAgentConfig).mockResolvedValue({
    ...CFG_MOCK,
    api_keys: {
      "zai-coding-cn": { configured: false, tail4: null },
      "fake-prov": { configured: false, tail4: null },
    },
  });
  let resolveFirst!: () => void;
  vi.mocked(putOpsAgentConfig).mockImplementationOnce(
    () => new Promise<typeof CFG_MOCK>((res) => { resolveFirst = () => res(CFG_MOCK); }));
  vi.mocked(putOpsAgentConfig).mockResolvedValueOnce(CFG_MOCK);
  renderWithI18n(<SettingsHost />);
  fireEvent.change(await screen.findByLabelText("fake-prov"), { target: { value: "sk-a" } });
  fireEvent.click(within(rowOf("fake-prov")).getByRole("button", { name: "Save" }));
  // fake-prov 行在飞(Saving),zai 行无回执
  expect(within(await rowAsync("fake-prov")).getByRole("status").textContent).toBe("Saving…");
  expect(within(rowOf("zai-coding-cn")).queryByRole("status")).toBeNull();
  // zai 行独立保存:自己的 Saved 回执,fake-prov 仍 Saving
  fireEvent.change(screen.getByLabelText("zai-coding-cn"), { target: { value: "sk-b" } });
  fireEvent.click(within(rowOf("zai-coding-cn")).getByRole("button", { name: "Save" }));
  await waitFor(() => expect(within(rowOf("zai-coding-cn")).getByRole("status").textContent).toBe("Saved"));
  expect(within(rowOf("fake-prov")).getByRole("status").textContent).toBe("Saving…");
  resolveFirst();
  await waitFor(() => expect(within(rowOf("fake-prov")).getByRole("status").textContent).toBe("Saved"));
});
