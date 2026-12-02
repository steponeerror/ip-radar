import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { screen, fireEvent, waitFor, within } from "@testing-library/react";
import OpsNotifySection from "../OpsNotifySection";
import { renderWithI18n } from "../../test/i18nTestUtils";
import {
  listAlertChannels, putAlertChannels, deleteAlertChannel, testAlertChannel,
  putLarkApp, clearLarkApp, testLarkApp,
} from "../../api";

// 通知渠道面重写(#768;#766 伞票,设计稿 §2/§3/§8.2 N1–N21):
// 添加 = 三张单选卡选类型 → 该类型表单(地址前端拼,纯函数另测
// notifyFormSchema.test.ts);逐表单保存(先保存再测);删除有确认;
// env 行只读无测试钮(后端必 422,分叉 C);飞书应用卡三组 + 九步折叠 +
// 独立路由保存 / 清除 / 测试卡片(分叉 B/I)。契约夹具照后端 status() 行。
vi.mock("../../api", async () => {
  const real = await vi.importActual<typeof import("../../api")>("../../api");
  return {
    ...real,
    listAlertChannels: vi.fn(),
    putAlertChannels: vi.fn(),
    deleteAlertChannel: vi.fn(),
    testAlertChannel: vi.fn(),
    putLarkApp: vi.fn(),
    clearLarkApp: vi.fn(),
    testLarkApp: vi.fn(),
  };
});

const CH1 = { id: "ch-1", kind: "lark", scheme: "lark://", tail4: "abcd", from: "ui" as const };
const ENV = { id: "env", kind: "email", scheme: "mailto:", tail4: "ef01", from: "env" as const };
const CHANNELS = [CH1, ENV];

const LARK_APP = {
  id: "lark_app", kind: "lark_app", scheme: "lark_app", tail4: null, from: "ui" as const,
  fields: {
    app_id: { configured: true, tail4: "cli_a1" },
    app_secret: { configured: true, tail4: "s3cr" },
    verification_token: { configured: false, tail4: null },
    encrypt_key: { configured: false, tail4: null },
    chat_id: { configured: true, tail4: "oc_9" },
  },
};

function renderSection() {
  return renderWithI18n(<OpsNotifySection onUnauthorized={vi.fn()} />);
}

// 渠道列表行:必须从 ul 取——页面下方九步说明的 <ol> 也是 listitem,
// 全页找会抢在 channels 载入前命中步骤行(race,曾连坑 N1/N10/N11/N13)
async function channelRows(container: HTMLElement): Promise<HTMLElement[]> {
  await waitFor(() => expect(container.querySelector("ul > li")).not.toBeNull());
  return Array.from(container.querySelectorAll("ul > li")) as HTMLElement[];
}

// 打开「添加渠道」表单并选中某张类型卡
async function openAddForm(typeName: string) {
  fireEvent.click(await screen.findByRole("button", { name: "Add channel" }));
  const form = screen.getByRole("region", { name: "Choose a channel type" });
  fireEvent.click(within(form).getByRole("radio", { name: typeName }));
  return form;
}

beforeEach(() => {
  vi.resetAllMocks();
  vi.mocked(listAlertChannels).mockResolvedValue({ channels: CHANNELS });
});

// S-13(PR #773 评审):N18 给 navigator 定义的 clipboard 桩用完删掉,
// 不泄漏到同文件后续用例(本文件内其他用例不碰 clipboard,删无副作用)
afterEach(() => {
  delete (navigator as { clipboard?: unknown }).clipboard;
});

describe("N1–N2 · 渠道列表与空态", () => {
  it("N1 列表行:类型中文名 + 尾 4(title 留原始 scheme 证据);ui 行有更换/删除/发条测试,env 行只有灰字提示", async () => {
    const { container } = renderSection();
    const rows = await channelRows(container);
    expect(rows).toHaveLength(2);
    const ui = within(rows[0]);
    expect(ui.getByText("Feishu bot")).toBeTruthy();
    expect(ui.getByText("•••• abcd")).toBeTruthy();
    expect(ui.getByText("Feishu bot").getAttribute("title")).toBe("lark:// •••• abcd");
    expect(ui.getByRole("button", { name: "Replace" })).toBeTruthy();
    expect(ui.getByRole("button", { name: "Remove" })).toBeTruthy();
    expect(ui.getByRole("button", { name: "Send test" })).toBeTruthy();
    const env = within(rows[1]);
    expect(env.getByText(/from the environment variable; to test it, add it above/i))
      .toBeTruthy();
    expect(env.queryByRole("button", { name: "Remove" })).toBeNull();
    expect(env.queryByRole("button", { name: "Replace" })).toBeNull();
    expect(env.queryByRole("button", { name: "Send test" })).toBeNull();
  });

  it("N2 空态:暂无渠道——点「添加渠道」加一条", async () => {
    vi.mocked(listAlertChannels).mockResolvedValue({ channels: [] });
    renderSection();
    expect(await screen.findByText(/No channels yet — click "Add channel"/i)).toBeTruthy();
  });
});

describe("N3–N6 · 添加流程:类型卡与飞书表单", () => {
  it("N3 点「添加渠道」→ 三张类型卡在场,默认未选,字段未出", async () => {
    renderSection();
    fireEvent.click(await screen.findByRole("button", { name: "Add channel" }));
    const form = screen.getByRole("region", { name: "Choose a channel type" });
    const radios = within(form).getAllByRole("radio");
    expect(radios).toHaveLength(3);
    for (const r of radios) expect(r).not.toBeChecked();
    expect(within(form).queryByLabelText("Webhook URL")).toBeNull();
  });

  it("N4 选飞书 → 只出 Webhook 地址一个字段 + 官方链接", async () => {
    renderSection();
    const form = await openAddForm("Feishu / Lark group bot");
    expect(within(form).getByLabelText("Webhook URL")).toBeTruthy();
    const link = within(form).getByRole("link");
    expect(link.getAttribute("href")).toBe("https://www.feishu.cn/hc/zh-CN/articles/360024984973");
  });

  it("N5 飞书地址转换:feishu.cn → feishu://;larksuite → lark://;直贴 lark:// 原样(裁决 A)", async () => {
    vi.mocked(putAlertChannels).mockResolvedValue({ channels: CHANNELS });
    renderSection();
    const cases: Array<[string, string]> = [
      ["https://open.feishu.cn/open-apis/bot/v2/hook/abc", "feishu://abc"],
      ["https://open.larksuite.com/open-apis/bot/v2/hook/abc", "lark://abc"],
      ["lark://raw-tok", "lark://raw-tok"],
    ];
    for (const [input, expected] of cases) {
      const form = await openAddForm("Feishu / Lark group bot");
      fireEvent.change(within(form).getByLabelText("Webhook URL"),
        { target: { value: input } });
      fireEvent.click(within(form).getByRole("button", { name: "Save" }));
      await waitFor(() => expect(vi.mocked(putAlertChannels)).toHaveBeenLastCalledWith({
        channels: [{ id: "ch-1" }, { value: expected }],
      }));
    }
  });

  it("N6 飞书地址不合形 → 字段下红字,不 PUT", async () => {
    renderSection();
    const form = await openAddForm("Feishu / Lark group bot");
    fireEvent.change(within(form).getByLabelText("Webhook URL"),
      { target: { value: "https://evil.example.com/hook/abc" } });
    fireEvent.click(within(form).getByRole("button", { name: "Save" }));
    expect(await screen.findByText(/group-bot webhook URL/i)).toBeTruthy();
    expect(vi.mocked(putAlertChannels)).not.toHaveBeenCalled();
  });
});

describe("N9–N12 · 保存 / 更换 / 删除 / 先保存再测", () => {
  beforeEach(() => {
    vi.mocked(putAlertChannels).mockResolvedValue({ channels: CHANNELS });
    vi.mocked(deleteAlertChannel).mockResolvedValue(undefined);
  });

  it("N9 新增保存 = PUT 带全现有 ui 行 {id} + 新 {value};env 行与 lark_app 行不入载荷", async () => {
    vi.mocked(listAlertChannels).mockResolvedValue({
      channels: [...CHANNELS, LARK_APP],
    });
    renderSection();
    const form = await openAddForm("Feishu / Lark group bot");
    fireEvent.change(within(form).getByLabelText("Webhook URL"),
      { target: { value: "https://open.feishu.cn/open-apis/bot/v2/hook/abc" } });
    fireEvent.click(within(form).getByRole("button", { name: "Save" }));
    await waitFor(() => expect(vi.mocked(putAlertChannels)).toHaveBeenLastCalledWith({
      channels: [{ id: "ch-1" }, { value: "feishu://abc" }],
    }));
    const payload = vi.mocked(putAlertChannels).mock.calls[0][0].channels;
    expect(payload?.some((c) => c.id === "env")).toBe(false);
    expect(payload?.some((c) => c.id === "lark_app")).toBe(false);
  });

  it("N10 更换 = 打开同类型表单(值框恒空),PUT [{id,value}, …{id}],保存后表单收起", async () => {
    const { container } = renderSection();
    const rows = await channelRows(container);
    fireEvent.click(within(rows[0]).getByRole("button", { name: "Replace" }));
    const form = screen.getByRole("region", { name: "Replace channel · Feishu / Lark group bot" });
    const box = within(form).getByLabelText("Webhook URL") as HTMLInputElement;
    expect(box.type).toBe("password");
    expect(box.value).toBe("");
    fireEvent.change(box, { target: { value: "https://open.larksuite.com/open-apis/bot/v2/hook/abc" } });
    fireEvent.click(within(form).getByRole("button", { name: "Save" }));
    await waitFor(() => expect(vi.mocked(putAlertChannels)).toHaveBeenLastCalledWith({
      channels: [{ id: "ch-1", value: "lark://abc" }],
    }));
    expect(screen.queryByRole("region", { name: /Replace channel/ })).toBeNull();
  });

  it("N11 删除 = 确认框 → deleteAlertChannel → 重拉;取消不调", async () => {
    const { container } = renderSection();
    const rows = await channelRows(container);
    fireEvent.click(within(rows[0]).getByRole("button", { name: "Remove" }));
    const dialog = screen.getByRole("dialog");
    expect(within(dialog).getByText(/Remove this channel\?/)).toBeTruthy();
    fireEvent.click(within(dialog).getByRole("button", { name: "Cancel" }));
    expect(vi.mocked(deleteAlertChannel)).not.toHaveBeenCalled();
    expect(screen.queryByRole("dialog")).toBeNull();   // 取消后确认框收起
    // 再开一次并确认(取消会卸载弹层,须重新点开再点确认)
    fireEvent.click(within(rows[0]).getByRole("button", { name: "Remove" }));
    fireEvent.click(
      within(screen.getByRole("dialog")).getByRole("button", { name: "Remove" }));
    await waitFor(() => expect(vi.mocked(deleteAlertChannel)).toHaveBeenCalledWith("ch-1"));
    await waitFor(() => expect(vi.mocked(listAlertChannels)).toHaveBeenCalledTimes(2));
  });

  it("N12 表单「发条测试」= 先 putAlertChannels 再 testAlertChannel(新 id);ok / fail(+detail)两态", async () => {
    const saved = [...CHANNELS,
      { id: "new-9", kind: "lark", scheme: "feishu://", tail4: "zzzz", from: "ui" as const }];
    vi.mocked(putAlertChannels).mockResolvedValue({ channels: saved });
    vi.mocked(testAlertChannel).mockResolvedValue({ ok: true, card_sent: null, detail: "" });
    renderSection();
    const form = await openAddForm("Feishu / Lark group bot");
    fireEvent.change(within(form).getByLabelText("Webhook URL"),
      { target: { value: "https://open.feishu.cn/open-apis/bot/v2/hook/abc" } });
    fireEvent.click(within(form).getByRole("button", { name: "Send test" }));
    expect(await screen.findByText("Saving and sending…")).toBeTruthy();
    await waitFor(() => expect(vi.mocked(testAlertChannel)).toHaveBeenCalledWith("new-9"));
    expect(await screen.findByText("Sent — check the channel")).toBeTruthy();
    // 表单保持打开(保存按钮才收起),列表已更新
    expect(screen.getByRole("region", { name: "Choose a channel type" })).toBeTruthy();
    // 失败分支:detail 人话透出
    vi.mocked(testAlertChannel).mockResolvedValue(
      { ok: false, card_sent: null, detail: "backend says no" });
    fireEvent.click(within(screen.getByRole("region", { name: "Choose a channel type" }))
      .getByRole("button", { name: "Send test" }));
    expect(await screen.findByText("Send failed: backend says no")).toBeTruthy();
    // P1-1(PR #773 评审):第二次点击是「重点」,不是再加一条——载荷必须
    // 把已保存行替换成 {id:"new-9", value},不含裸 {value}(否则后端无去重,
    // 每点一次多一条同值渠道)
    await waitFor(() => expect(vi.mocked(putAlertChannels)).toHaveBeenCalledTimes(2));
    expect(vi.mocked(putAlertChannels).mock.calls[1][0].channels).toEqual([
      { id: "ch-1" }, { id: "new-9", value: "feishu://abc" },
    ]);
  });
});

describe("N13 · 列表行发条测试", () => {
  it("N13 三态 idle→testing→已发 / 失败;env 行无测试钮(N1 已断)", async () => {
    vi.mocked(testAlertChannel).mockResolvedValue({ ok: true, card_sent: true, detail: "" });
    const { container } = renderSection();
    const rows = await channelRows(container);
    fireEvent.click(within(rows[0]).getByRole("button", { name: "Send test" }));
    expect(within(rows[0]).getByRole("button", { name: "Sending…" })).toBeTruthy();
    expect(await within(rows[0]).findByRole("button", { name: "Sent — go check" }))
      .toBeTruthy();
    vi.mocked(testAlertChannel).mockRejectedValue(new Error("boom"));
    fireEvent.click(within(rows[0]).getByRole("button", { name: /Sent — go check/i }));
    expect(await within(rows[0]).findByRole("button", { name: /Send failed/i })).toBeTruthy();
  });
});

describe("N14 · autoComplete 纪律", () => {
  it("N14 凭据框(webhook 地址 / Basic Auth 密码 / SMTP 密码)new-password;非凭据框 off", async () => {
    renderSection();
    let form = await openAddForm("Generic webhook");
    // S-9(PR #773 评审):三个凭据框除 autocomplete 外还要断 type=password
    expect(within(form).getByLabelText("Target URL")).toHaveAttribute("type", "password");
    expect(within(form).getByLabelText("Target URL")).toHaveAttribute("autocomplete", "new-password");
    expect(within(form).getByLabelText("Basic Auth username")).toHaveAttribute("autocomplete", "off");
    expect(within(form).getByLabelText("Basic Auth password")).toHaveAttribute("type", "password");
    expect(within(form).getByLabelText("Basic Auth password")).toHaveAttribute("autocomplete", "new-password");
    fireEvent.click(within(form).getByRole("button", { name: "Cancel" }));
    form = await openAddForm("Email");
    expect(within(form).getByLabelText("SMTP server")).toHaveAttribute("autocomplete", "off");
    expect(within(form).getByLabelText("Port")).toHaveAttribute("autocomplete", "off");
    expect(within(form).getByLabelText("Account (email address)")).toHaveAttribute("autocomplete", "off");
    expect(within(form).getByLabelText("Password or app password")).toHaveAttribute("type", "password");
    expect(within(form).getByLabelText("Password or app password")).toHaveAttribute("autocomplete", "new-password");
    expect(within(form).getByLabelText("Recipients (separate with commas)")).toHaveAttribute("autocomplete", "off");
    expect(within(form).getByLabelText("From address (blank = account)")).toHaveAttribute("autocomplete", "off");
  });
});

describe("N15–N21 · 飞书 / Lark 应用卡", () => {
  const CARD_NAME = "Feishu / Lark app (decide right on the card)";
  const FIVE = [
    ["Verification Token", "vtok_new"],
    ["Encrypt Key", "enc_new"],
    ["App ID (starts with cli_)", "cli_new"],
    ["App Secret", "sec_new"],
    ["Group chat_id (starts with oc_)", "oc_new"],
  ] as const;

  beforeEach(() => {
    vi.mocked(listAlertChannels).mockResolvedValue({ channels: [...CHANNELS, LARK_APP] });
    vi.mocked(putLarkApp).mockResolvedValue({ channels: [...CHANNELS, LARK_APP] });
    vi.mocked(clearLarkApp).mockResolvedValue(undefined);
  });

  function card() {
    return screen.getByRole("region", { name: CARD_NAME });
  }

  async function fillAllFive() {
    for (const [label, value] of FIVE) {
      fireEvent.change(await screen.findByLabelText(label), { target: { value } });
    }
  }

  it("N15 三组标题 + 五框 write-only 密码型;组序 = 回调两个 → 凭证两个 → chat_id", async () => {
    const { container } = renderSection();
    const c = card();
    await within(c).findByText("Configured (•••• cli_a1)");   // 等 channels 载入
    expect(within(c).getByText(/Group 1 · Callback/)).toBeTruthy();
    expect(within(c).getByText(/Group 2 · Credentials/)).toBeTruthy();
    expect(within(c).getByText(/Group 3 · Group/)).toBeTruthy();
    const labels = Array.from(container.querySelectorAll("input[aria-label]"))
      .map((el) => el.getAttribute("aria-label"));
    const fiveLabels = FIVE.map(([label]) => label);
    const first = labels.indexOf(fiveLabels[0]);
    expect(first).toBeGreaterThanOrEqual(0);
    expect(labels.slice(first, first + 5)).toEqual(fiveLabels);
    for (const [label] of FIVE) {
      const box = within(c).getByLabelText(label) as HTMLInputElement;
      expect(box.type).toBe("password");
      expect(box.value).toBe("");
    }
    // 已配置格显尾 4,未配置显「未配置」
    expect(within(c).getByText("Configured (•••• cli_a1)")).toBeTruthy();
    expect(within(c).getAllByText("No key configured").length).toBe(2);
  });

  it("N16/N21 五项全填保存 → putLarkApp(五字段,独立路由)且五框清空;半填保存禁用不发", async () => {
    renderSection();
    await fillAllFive();
    fireEvent.click(within(card()).getByRole("button", { name: "Save" }));
    await waitFor(() => expect(vi.mocked(putLarkApp)).toHaveBeenLastCalledWith({
      app_id: "cli_new", app_secret: "sec_new",
      verification_token: "vtok_new", encrypt_key: "enc_new", chat_id: "oc_new",
    }));
    expect(vi.mocked(putAlertChannels)).not.toHaveBeenCalled(); // 不走合并 PUT(分叉 I)
    expect((screen.getByLabelText("App ID (starts with cli_)") as HTMLInputElement).value).toBe("");
    // 半填 → 保存禁用
    fireEvent.change(screen.getByLabelText("App ID (starts with cli_)"),
      { target: { value: "cli_partial" } });
    expect((within(card()).getByRole("button", { name: "Save" }) as HTMLButtonElement).disabled)
      .toBe(true);
    expect(vi.mocked(putLarkApp)).toHaveBeenCalledTimes(1);
  });

  it("N17 清除 → 确认框 → clearLarkApp → 重拉;URL 行不受牵连", async () => {
    const { container } = renderSection();
    const clearBtn = await within(card()).findByRole("button", { name: "Clear" });
    fireEvent.click(clearBtn);
    const dialog = screen.getByRole("dialog");
    fireEvent.click(within(dialog).getByRole("button", { name: "Remove" }));
    await waitFor(() => expect(vi.mocked(clearLarkApp)).toHaveBeenCalledTimes(1));
    await waitFor(() => expect(vi.mocked(listAlertChannels)).toHaveBeenCalledTimes(2));
    expect(container.querySelectorAll("ul > li")).toHaveLength(2); // URL 行原样
    expect(vi.mocked(deleteAlertChannel)).not.toHaveBeenCalled();
  });

  it("N18 回调地址按 location.origin 算;复制钮写剪贴板", async () => {
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, "clipboard", { value: { writeText }, configurable: true });
    const url = `${window.location.origin}/api/ops/lark/callback`;
    renderSection();
    const c = card();
    expect(await within(c).findByText(url)).toBeTruthy();
    const copyBtns = within(c).getAllByRole("button", { name: "Copy" });
    fireEvent.click(copyBtns[0]);
    await waitFor(() => expect(writeText).toHaveBeenCalledWith(url));
    expect(await within(c).findByRole("button", { name: "Copied" })).toBeTruthy();
  });

  it("N19 折叠面板默认收起;展开后 9 步编号在;第 4/7/8 步含对应组指引", async () => {
    const { container } = renderSection();
    const details = container.querySelector("details");
    expect(details).not.toHaveAttribute("open");
    fireEvent.click(within(card()).getByText("Setup steps (9)"));
    expect(details).toHaveAttribute("open");
    const items = within(details as HTMLElement).getAllByRole("listitem");
    expect(items).toHaveLength(9);
    expect(items[3].textContent).toMatch(/Group 1/);
    expect(items[6].textContent).toMatch(/Group 2/);
    expect(items[7].textContent).toMatch(/Group 3/);
    expect(within(details as HTMLElement).getAllByRole("code").length).toBe(2);
  });

  it("N20 发张测试卡片 → testLarkApp;已发 / 没发出去两态(S-1:五项没填全按钮禁用)", async () => {
    vi.mocked(testLarkApp).mockResolvedValue({ sent: true });
    renderSection();
    const c = card();
    // S-1:五项没填全时测试必然 422,按钮禁用(点击无效)——先填全
    expect((within(c).getByRole("button", { name: "Send a test card" }) as HTMLButtonElement).disabled)
      .toBe(true);
    await fillAllFive();
    fireEvent.click(within(c).getByRole("button", { name: "Send a test card" }));
    expect(within(card()).getByRole("button", { name: "Sending…" })).toBeTruthy();
    expect(await within(card()).findByRole("button", { name: "Card sent — check the group" }))
      .toBeTruthy();
    vi.mocked(testLarkApp).mockResolvedValue({ sent: false });
    fireEvent.click(within(card()).getByRole("button", { name: /Card sent/ }));
    expect(await within(card()).findByRole("button", { name: /Card not sent/ })).toBeTruthy();
  });
});
