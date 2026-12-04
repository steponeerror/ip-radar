import { it, expect, vi, beforeEach } from "vitest";
import { screen } from "@testing-library/react";
import SettingsPage from "../SettingsPage";
import { resetAgentConfigCacheForTests } from "../agentConfigCache";
import { renderWithI18n } from "../../test/i18nTestUtils";
import { getOpsAgentConfig } from "../../api";
import type { OpsAgentConfig } from "../../api";

// SettingsPage(#815 PR②):模块级 agent-config 缓存(#742 律,原 OpsPage
// 缓存 describe 随 ConfigSection 上提搬来)+ 子页缺省(§A:缺省 providers)。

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
  api_keys: { "zai-coding-cn": { configured: true, tail4: "9988" } },
  tool_keys: {},
  catalog: {
    "zai-coding-cn": [{ id: "glm-5.3-flash", name: "GLM-5.3-Flash", cost: null }],
  },
  catalog_source: "dynamic" as const,
} satisfies OpsAgentConfig;

function SettingsHost({ sub = null }: { sub?: string | null }) {
  return (
    <SettingsPage
      sub={sub}
      anchor={null}
      onSubChange={() => {}}
      onUnauthorized={() => {}}
      goTo={() => {}}
    />
  );
}

beforeEach(() => {
  // 显式复位(require-mock-reset):clearAllMocks 只清调用史、不剥实现
  vi.mocked(getOpsAgentConfig).mockReset();
  resetAgentConfigCacheForTests(); // 模块级缓存跨用例隔离
  vi.mocked(getOpsAgentConfig).mockResolvedValue(CFG_MOCK);
});

// 缓存(#742 律):第二次挂载 fetch 在飞也先显缓存,切子页零等待
it("模块级缓存:第二次挂载先显缓存再后台刷新(fetch 在飞也立即可见)", async () => {
  // 第一挂载正常加载 → 缓存落盘
  const first = renderWithI18n(<SettingsHost sub="providers" />);
  await screen.findByText(/Configured ·•••• 9988/);
  first.unmount();
  // 第二挂载:fetch 挂起(手动 Promise 不解),缓存即刻呈现(同步断言)
  let resolveSecond!: (c: OpsAgentConfig) => void;
  vi.mocked(getOpsAgentConfig).mockReturnValue(new Promise((res) => { resolveSecond = res; }));
  renderWithI18n(<SettingsHost sub="providers" />);
  expect(screen.getByText(/Configured ·•••• 9988/)).toBeTruthy(); // 缓存先行
  resolveSecond(CFG_MOCK);
});

// 缺省子页(§A):sub 缺省 → 供应商页
it("sub 缺省 → 供应商页(缺省 providers)", async () => {
  renderWithI18n(<SettingsHost />);
  await screen.findByText(/Configured ·•••• 9988/);
  expect(screen.getByText("zai-coding-cn")).toBeTruthy(); // 供应商行在场
  expect(screen.queryByText("Health-round model")).toBeNull(); // 不是模型页
  expect(screen.queryByText(/Alert channels/i)).toBeNull(); // 不是通知页
});

// 通知子页照常可达(回归哨:PR② 搬迁后子页路由仍通)
it("sub=notify → 通知子页渲染(回归哨)", async () => {
  renderWithI18n(<SettingsHost sub="notify" />);
  // 通知页挂载即拉渠道列表(与 agent config 并行)
  await screen.findByText(/Channels/i);
  expect(vi.mocked(getOpsAgentConfig)).toHaveBeenCalled();
});
