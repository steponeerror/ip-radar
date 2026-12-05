import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { screen, fireEvent, waitFor, within } from "@testing-library/react";
import OpsNotifySection from "../OpsNotifySection";
import { renderWithI18n } from "../../test/i18nTestUtils";
import {
  listAlertChannels, putAlertChannels, deleteAlertChannel, testAlertChannel,
  putLarkApp, clearLarkApp, testLarkApp,
} from "../../api";

// 通知渠道面(#814 重做,交互借鉴来源只记在文档仓设计稿里):一张「已配置」列表 + 一个
// 「添加通知」内联表单。列表行 = 类型 chip + 标题(有名显名,无名回落
// 「类型 ·•••• 尾4」)+ 来源(env 行只读,只给测试)+ 操作(测试/更换/删除);
// 飞书应用机器人已配置才算一行(测试卡片 / 更换 / 清除);添加 = 类型下拉
// (lark_app 已配置选项标「已配置,更换」)→ 显示名(≤40,lark_app 无)→
// 类型字段。载荷契约:PUT 整表替换带全【所有类型】ui 行 {id}(跨类型断言,
// PR #809 C6 同款),新行 {value, name};地址拼法纯函数另测
// notifyFormSchema.test.ts;OpsLarkAppCard 字段体行为(五凭据/复制/步骤)承
// 旧 N15–N21 改到表单体语境。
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

const LARK_ROW = { id: "ch-lark", kind: "lark", scheme: "feishu://", tail4: "abcd", from: "ui" as const, name: "Ops group" };
const WEBHOOK_ROW = { id: "ch-hook", kind: "generic", scheme: "jsons://", tail4: "ef12", from: "ui" as const };
const EMAIL_ROW = { id: "ch-mail", kind: "email", scheme: "mailto:", tail4: "gh34", from: "ui" as const };
const ENV_ROW = { id: "env", kind: "email", scheme: "mailto:", tail4: "zz99", from: "env" as const };
const APP_FIELDS = {
  app_id: { configured: true, tail4: "cli_a1" },
  app_secret: { configured: true, tail4: "s3cr" },
  verification_token: { configured: false, tail4: null },
  encrypt_key: { configured: false, tail4: null },
  chat_id: { configured: true, tail4: "oc_9" },
};
const LARK_APP_ROW = {
  id: "lark_app", kind: "lark_app", scheme: "lark_app", tail4: null, from: "ui" as const,
  fields: APP_FIELDS,
};
const CHANNELS = [LARK_ROW, WEBHOOK_ROW, EMAIL_ROW, ENV_ROW, LARK_APP_ROW];

function renderSection() {
  return renderWithI18n(<OpsNotifySection onUnauthorized={vi.fn()} />);
}

/** 列表行:本组件唯一的 <ul>(OpsLarkAppCard 的九步说明是 <ol>,不抢) */
async function listRows(container: HTMLElement): Promise<HTMLElement[]> {
  const rows = () => Array.from(container.querySelectorAll("ul > li")) as HTMLElement[];
  await waitFor(() => expect(rows().length).toBeGreaterThan(0));
  return rows();
}

beforeEach(() => {
  vi.resetAllMocks();
  vi.mocked(listAlertChannels).mockResolvedValue({ channels: CHANNELS });
});

// 剪贴板桩用完删掉(S-13,PR #773 评审:不泄漏到同文件后续用例)
afterEach(() => {
  delete (navigator as { clipboard?: unknown }).clipboard;
});

async function openAddForm() {
  const { container } = renderSection();
  // 等 channels 载入后再开表单(否则 uiRows 空,载荷丢 {id} 保现值行)
  await listRows(container);
  fireEvent.click(screen.getAllByRole("button", { name: "Add notification" })[0]);
  return screen.getByRole("region", { name: "Add notification" });
}

describe("L1 · 已配置列表", () => {
  it("有名显名;无名回落「类型 · •••• 尾4」;env 行标来源且无更换/删除;应用机器人行 = 测试卡片/更换/清除", async () => {
    const { container } = renderSection();
    const rows = await listRows(container);
    expect(rows).toHaveLength(5);
    // 有名:lark 行显 name
    expect(within(rows[0]).getByText("Ops group")).toBeTruthy();
    // 无名:webhook / email 回落「类型 ·•••• 尾4」
    expect(within(rows[1]).getByText("Webhook · •••• ef12")).toBeTruthy();
    expect(within(rows[2]).getByText("Email · •••• gh34")).toBeTruthy();
    // env 行:来源标「From environment variables」,只给测试(无更换/删除)
    expect(within(rows[3]).getByText("From environment variables")).toBeTruthy();
    expect(within(rows[3]).queryByRole("button", { name: "Replace" })).toBeNull();
    expect(within(rows[3]).queryByRole("button", { name: "Remove" })).toBeNull();
    expect(within(rows[3]).getByRole("button", { name: "Send test" })).toBeTruthy();
    // 应用机器人行(已配置):测试卡片 / 更换 / 清除,无「删除」;标题位
    // 显 app_id 尾 4(#816 评审 S-9:旧卡「已配置(•••• cli_a1)」的信息别丢)
    expect(within(rows[4]).getByText("Feishu app bot · •••• cli_a1")).toBeTruthy();
    expect(within(rows[4]).getByRole("button", { name: "Send a test card" })).toBeTruthy();
    expect(within(rows[4]).getByRole("button", { name: "Replace" })).toBeTruthy();
    expect(within(rows[4]).getByRole("button", { name: "Clear" })).toBeTruthy();
    expect(within(rows[4]).queryByRole("button", { name: "Remove" })).toBeNull();
  });

  it("应用机器人未配置不出行;env 行「发条测试」打 testAlertChannel(env)", async () => {
    vi.mocked(listAlertChannels).mockResolvedValue({
      channels: [WEBHOOK_ROW, ENV_ROW, { ...LARK_APP_ROW, fields: {
        app_id: { configured: false, tail4: null }, app_secret: { configured: false, tail4: null },
        verification_token: { configured: false, tail4: null }, encrypt_key: { configured: false, tail4: null },
        chat_id: { configured: false, tail4: null } } }],
    });
    vi.mocked(testAlertChannel).mockResolvedValue({ ok: true, card_sent: null, detail: "" });
    const { container } = renderSection();
    const rows = await listRows(container);
    expect(rows).toHaveLength(2);   // webhook + env;lark_app 未配置不列
    fireEvent.click(within(rows[1]).getByRole("button", { name: "Send test" }));
    await waitFor(() => expect(vi.mocked(testAlertChannel)).toHaveBeenCalledWith("env"));
  });
});

describe("L2–L3 · 添加:载荷整表替换 + 显示名(#814 变异核锚点)", () => {
  beforeEach(() => {
    vi.mocked(putAlertChannels).mockResolvedValue({ channels: CHANNELS });
  });

  it("L2 选飞书群机器人 + 裸 token + 名字「Ops group」→ PUT = 全类型 ui 行 {id} + {value, name}", async () => {
    const form = await openAddForm();
    // 默认类型即 lark;S-3(#813 评审):说明句(larkWantButtons)不在 URL 类表单里
    expect(within(form).queryByText(/send text only/i)).toBeNull();
    fireEvent.change(within(form).getByLabelText("Display name (optional)"),
      { target: { value: "  Ops group  " } });
    fireEvent.change(within(form).getByLabelText("Bot key or webhook URL"),
      { target: { value: "tok-Abcdefgh123456" } });
    fireEvent.click(within(form).getByRole("button", { name: "Save" }));
    // 跨类型整表断言:webhook / email 的 ui 行也必须带 {id}(只带本类型行
    // 会把别的类型清空,#808 踩过);名字 strip 后落载荷
    await waitFor(() => expect(vi.mocked(putAlertChannels)).toHaveBeenLastCalledWith({
      channels: [
        { id: "ch-lark" }, { id: "ch-hook" }, { id: "ch-mail" },
        { value: "feishu://tok-Abcdefgh123456", name: "Ops group" },
      ],
    }));
  });

  it("L3 已有 lark 行时添加 Webhook:载荷必须含 lark 行 id;名字留空新行不带 name 键", async () => {
    const form = await openAddForm();
    fireEvent.change(within(form).getByLabelText("Type"),
      { target: { value: "webhook" } });
    fireEvent.change(within(form).getByLabelText("Target URL"),
      { target: { value: "https://example.com/hook" } });
    fireEvent.click(within(form).getByRole("button", { name: "Save" }));
    await waitFor(() => expect(vi.mocked(putAlertChannels)).toHaveBeenLastCalledWith({
      channels: [
        { id: "ch-lark" }, { id: "ch-hook" }, { id: "ch-mail" },
        { value: "jsons://example.com/hook" },
      ],
    }));
  });

  it("L4 「发条测试」= 先保存再测(载荷带 name);结果两态;表单保持打开", async () => {
    const saved = [...CHANNELS,
      { id: "new-9", kind: "lark", scheme: "feishu://", tail4: "zzzz", from: "ui" as const }];
    vi.mocked(putAlertChannels).mockResolvedValue({ channels: saved });
    vi.mocked(testAlertChannel).mockResolvedValue({ ok: true, card_sent: null, detail: "" });
    const form = await openAddForm();
    fireEvent.change(within(form).getByLabelText("Bot key or webhook URL"),
      { target: { value: "https://open.feishu.cn/open-apis/bot/v2/hook/abc" } });
    fireEvent.click(within(form).getByRole("button", { name: "Send test" }));
    // 新增行名字留空 = 不带 name 键(空串不落载荷)
    await waitFor(() => expect(vi.mocked(putAlertChannels)).toHaveBeenLastCalledWith({
      channels: [
        { id: "ch-lark" }, { id: "ch-hook" }, { id: "ch-mail" },
        { value: "feishu://abc" },
      ],
    }));
    await waitFor(() => expect(vi.mocked(testAlertChannel)).toHaveBeenCalledWith("new-9"));
    expect(await screen.findByText("Sent — check the channel")).toBeTruthy();
    // keepOpen:表单保持打开
    expect(screen.getByRole("region", { name: "Add notification" })).toBeTruthy();
    // P1-2(PR #773 评审回归):第二次点「发条测试」是「重发」——载荷替换
    // new-9,不新增同值渠道
    fireEvent.click(within(form).getByRole("button", { name: "Send test" }));
    await waitFor(() => expect(vi.mocked(putAlertChannels)).toHaveBeenCalledTimes(2));
    expect(vi.mocked(putAlertChannels).mock.calls[1][0].channels).toEqual([
      { id: "ch-lark" }, { id: "ch-hook" }, { id: "ch-mail" },
      { id: "new-9", value: "feishu://abc", name: "" },
    ]);
  });

  it("L4b 发条测试后切类型再保存 = 新增一行,不覆盖刚存的行(P1-1:savedId 不跨类型泄漏)", async () => {
    const saved = [...CHANNELS, { id: "new-9", kind: "lark", scheme: "feishu://", tail4: "zzzz", from: "ui" as const }];
    vi.mocked(putAlertChannels).mockResolvedValue({ channels: saved });
    vi.mocked(testAlertChannel).mockResolvedValue({ ok: true, card_sent: null, detail: "" });
    const form = await openAddForm();
    fireEvent.change(within(form).getByLabelText("Bot key or webhook URL"), { target: { value: "lark://abc" } });
    fireEvent.click(within(form).getByRole("button", { name: "Send test" }));
    await waitFor(() => expect(vi.mocked(testAlertChannel)).toHaveBeenCalledWith("new-9"));
    // 切类型必须重挂表单(key):否则 savedId=new-9 泄漏到 webhook 保存,
    // 载荷把 new-9 改值 = 静默覆盖刚存的飞书渠道(#816 评审 P1-1)
    fireEvent.change(within(form).getByLabelText("Type"), { target: { value: "webhook" } });
    fireEvent.change(within(form).getByLabelText("Target URL"), { target: { value: "https://example.com/hook" } });
    fireEvent.click(within(form).getByRole("button", { name: "Save" }));
    await waitFor(() => expect(vi.mocked(putAlertChannels)).toHaveBeenLastCalledWith({
      channels: [
        { id: "ch-lark" }, { id: "ch-hook" }, { id: "ch-mail" },
        { id: "new-9" },   // 刚存的行只回 {id} 保现值
        { value: "jsons://example.com/hook" },   // webhook 是新增行
      ],
    }));
  });

  it("L5 更换 = 类型锁定 + 名字预填;清空名字保存 → 载荷 name 空串(后端清名)", async () => {
    const { container } = renderSection();
    const rows = await listRows(container);
    fireEvent.click(within(rows[0]).getByRole("button", { name: "Replace" }));
    const form = screen.getByRole("region", { name: "Replace" });   // 父层(内层 = Replace channel · X)
    const typeSel = within(form).getByLabelText("Type") as HTMLSelectElement;
    expect(typeSel.disabled).toBe(true);
    expect(typeSel.value).toBe("lark");
    // write-only(承旧 N10,#816 评审 S-7):更换值框恒空 + 密文
    const valBox = within(form).getByLabelText("Bot key or webhook URL") as HTMLInputElement;
    expect(valBox.value).toBe("");
    expect(valBox.type).toBe("password");
    const nameBox = within(form).getByLabelText("Display name (optional)") as HTMLInputElement;
    expect(nameBox.value).toBe("Ops group");   // 预填
    fireEvent.change(nameBox, { target: { value: "" } });
    fireEvent.change(within(form).getByLabelText("Bot key or webhook URL"),
      { target: { value: "lark://newtok" } });
    fireEvent.click(within(form).getByRole("button", { name: "Save" }));
    await waitFor(() => expect(vi.mocked(putAlertChannels)).toHaveBeenLastCalledWith({
      channels: [
        { id: "ch-lark", value: "lark://newtok", name: "" },
        { id: "ch-hook" }, { id: "ch-mail" },
      ],
    }));
  });
});

describe("L6 · 应用机器人行与表单", () => {
  beforeEach(() => {
    vi.mocked(putLarkApp).mockResolvedValue({ channels: CHANNELS });
  });

  it("下拉项标「已配置,更换」;选它进应用机器人表单体,五凭据保存走 putLarkApp", async () => {
    const form = await openAddForm();
    const options = Array.from(form.querySelectorAll("option")).map((o) => o.textContent);
    expect(options.some((s) => s === "Feishu app bot (configured — replace)")).toBe(true);
    fireEvent.change(within(form).getByLabelText("Type"), { target: { value: "lark_app" } });
    // lark_app 无显示名框;说明句(larkWantButtons 改口版)在表单体上方
    expect(within(form).queryByLabelText("Display name (optional)")).toBeNull();
    expect(within(form).getByText(/send text only/i)).toBeTruthy();
    const card = screen.getByRole("region", { name: "Feishu app bot" });
    for (const [label, value] of [
      ["Verification Token", "vtok_new"], ["Encrypt Key", "enc_new"],
      ["App ID (starts with cli_)", "cli_new"], ["App Secret", "sec_new"],
      ["Group chat_id (starts with oc_)", "oc_new"],
    ] as const) {
      fireEvent.change(within(card).getByLabelText(label), { target: { value } });
    }
    fireEvent.click(within(card).getByRole("button", { name: "Save" }));
    await waitFor(() => expect(vi.mocked(putLarkApp)).toHaveBeenLastCalledWith({
      app_id: "cli_new", app_secret: "sec_new",
      verification_token: "vtok_new", encrypt_key: "enc_new", chat_id: "oc_new",
    }));
    expect(vi.mocked(putAlertChannels)).not.toHaveBeenCalled();   // 独立路由(分叉 I)
    // 保存成功 → onLarkAppChanged 收起表单(卡卸载;节头留 saved 提示;
    // 别再抓卡内输入框断言——表单已卸,拿到的是 detached 旧树)
    await waitFor(() =>
      expect(screen.queryByRole("region", { name: "Add notification" })).toBeNull());
  });

  it("应用机器人行「测试卡片」打 testLarkApp;ok / fail 两态", async () => {
    vi.mocked(testLarkApp).mockResolvedValue({ sent: true });
    const { container } = renderSection();
    const rows = await listRows(container);
    fireEvent.click(within(rows[4]).getByRole("button", { name: "Send a test card" }));
    expect(within(rows[4]).getByRole("button", { name: "Sending…" })).toBeTruthy();
    expect(await within(rows[4]).findByRole("button", { name: "Sent — go check" })).toBeTruthy();
    vi.mocked(testLarkApp).mockResolvedValue({ sent: false });
    fireEvent.click(within(rows[4]).getByRole("button", { name: /Sent — go check/i }));
    expect(await within(rows[4]).findByRole("button", { name: /Send failed/i })).toBeTruthy();
  });

  it("行「清除」走确认框 → deleteAlertChannel(lark_app)(后端转清五凭据,P0-3c);取消不调", async () => {
    vi.mocked(deleteAlertChannel).mockResolvedValue(undefined);
    const { container } = renderSection();
    const rows = await listRows(container);
    fireEvent.click(within(rows[4]).getByRole("button", { name: "Clear" }));
    const dialog = screen.getByRole("dialog");
    expect(within(dialog).getByText(/Remove these five values/i)).toBeTruthy();
    fireEvent.click(within(dialog).getByRole("button", { name: "Cancel" }));
    expect(vi.mocked(deleteAlertChannel)).not.toHaveBeenCalled();
    fireEvent.click(within(rows[4]).getByRole("button", { name: "Clear" }));
    fireEvent.click(within(screen.getByRole("dialog")).getByRole("button", { name: "Clear" }));
    await waitFor(() => expect(vi.mocked(deleteAlertChannel)).toHaveBeenCalledWith("lark_app"));
    await waitFor(() => expect(vi.mocked(listAlertChannels)).toHaveBeenCalledTimes(2));
  });
});

describe("L7 · 空状态与删除", () => {
  it("空状态文案在场,「添加通知」按钮放近处", async () => {
    vi.mocked(listAlertChannels).mockResolvedValue({ channels: [] });
    renderSection();
    expect(await screen.findByText(/No notifications yet/i)).toBeTruthy();
    const empties = screen.getAllByRole("button", { name: "Add notification" });
    expect(empties.length).toBeGreaterThanOrEqual(2);   // 节头 + 空状态各一
  });

  it("channels 未载入(挂起)时不渲染空状态(无证据≠清白,P2-2)", async () => {
    vi.mocked(listAlertChannels).mockReturnValue(new Promise<never>(() => {}));
    renderSection();
    await waitFor(() => expect(vi.mocked(listAlertChannels)).toHaveBeenCalled());
    expect(screen.queryByText(/No notifications yet/i)).toBeNull();
  });

  it("URL 行删除仍走确认框;取消不调,确认后 deleteAlertChannel + 重拉", async () => {
    vi.mocked(deleteAlertChannel).mockResolvedValue(undefined);
    const { container } = renderSection();
    const rows = await listRows(container);
    fireEvent.click(within(rows[0]).getByRole("button", { name: "Remove" }));
    const dialog = screen.getByRole("dialog");
    expect(within(dialog).getByText(/Remove this channel\?/)).toBeTruthy();
    // #839 B2 + 修批 P1-1(#893 评审):改正向断言——焦点落标题,不落「Remove」。
    // 旧负向断言恒真:fireEvent 不移焦点,waitFor 首次同步检查时 activeElement
    // 还是 body,断言立即通过、从没等到授焦落定(Base UI 授焦异步)。
    const heading = within(dialog).getByRole("heading");
    await waitFor(() => expect(document.activeElement).toBe(heading));
    expect(document.activeElement).not.toBe(within(dialog).getByRole("button", { name: "Remove" }));
    fireEvent.click(within(dialog).getByRole("button", { name: "Cancel" }));
    expect(vi.mocked(deleteAlertChannel)).not.toHaveBeenCalled();
    fireEvent.click(within(rows[0]).getByRole("button", { name: "Remove" }));
    fireEvent.click(within(screen.getByRole("dialog")).getByRole("button", { name: "Remove" }));
    await waitFor(() => expect(vi.mocked(deleteAlertChannel)).toHaveBeenCalledWith("ch-lark"));
    await waitFor(() => expect(vi.mocked(listAlertChannels)).toHaveBeenCalledTimes(2));
  });
});

describe("L8 · autoComplete 纪律(#399 同律,承旧 N14)", () => {
  it("凭据框 new-password;非凭据框 off;显示名框 off", async () => {
    const form = await openAddForm();
    expect(within(form).getByLabelText("Display name (optional)")).toHaveAttribute("autocomplete", "off");
    fireEvent.change(within(form).getByLabelText("Type"), { target: { value: "webhook" } });
    expect(within(form).getByLabelText("Target URL")).toHaveAttribute("type", "password");
    expect(within(form).getByLabelText("Target URL")).toHaveAttribute("autocomplete", "new-password");
    expect(within(form).getByLabelText("Basic Auth username")).toHaveAttribute("autocomplete", "off");
    expect(within(form).getByLabelText("Basic Auth password")).toHaveAttribute("type", "password");
    expect(within(form).getByLabelText("Basic Auth password")).toHaveAttribute("autocomplete", "new-password");
    fireEvent.change(within(form).getByLabelText("Type"), { target: { value: "email" } });
    expect(within(form).getByLabelText("SMTP server")).toHaveAttribute("autocomplete", "off");
    expect(within(form).getByLabelText("Port")).toHaveAttribute("autocomplete", "off");
    expect(within(form).getByLabelText("Password or app password")).toHaveAttribute("type", "password");
    expect(within(form).getByLabelText("Password or app password")).toHaveAttribute("autocomplete", "new-password");
    expect(within(form).getByLabelText("Recipients (separate with commas)")).toHaveAttribute("autocomplete", "off");
    expect(within(form).getByLabelText("From address (blank = account)")).toHaveAttribute("autocomplete", "off");
  });
});

describe("L9 · 应用机器人字段体(承旧 N17–N20,改到表单体语境)", () => {
  beforeEach(() => {
    vi.mocked(putLarkApp).mockResolvedValue({ channels: CHANNELS });
    vi.mocked(clearLarkApp).mockResolvedValue(undefined);
  });

  async function openAppForm() {
    const form = await openAddForm();
    fireEvent.change(within(form).getByLabelText("Type"), { target: { value: "lark_app" } });
    return screen.getByRole("region", { name: "Feishu app bot" });
  }

  it("回调地址按 location.origin 算;复制钮写剪贴板;九步说明默认收起", async () => {
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, "clipboard", { value: { writeText }, configurable: true });
    const url = `${window.location.origin}/api/ops/lark/callback`;
    const { container } = renderSection();
    const card = await openAppForm();
    expect(within(card).getByText(url)).toBeTruthy();
    fireEvent.click(within(card).getAllByRole("button", { name: "Copy" })[0]);
    await waitFor(() => expect(writeText).toHaveBeenCalledWith(url));
    expect(await within(card).findByRole("button", { name: "Copied" })).toBeTruthy();
    // 九步说明默认收起;展开后 9 步在
    const details = container.querySelector("details");
    expect(details).not.toHaveAttribute("open");
    fireEvent.click(within(card).getByText("Setup steps (9)"));
    expect(details).toHaveAttribute("open");
    expect(within(details as HTMLElement).getAllByRole("listitem")).toHaveLength(9);
  });

  it("五项没填全:保存与测试卡片都禁用;半填不发;五凭据框 write-only 密文(承旧 N15,S-7)", async () => {
    const card = await openAppForm();
    for (const label of ["Verification Token", "Encrypt Key", "App ID (starts with cli_)", "App Secret", "Group chat_id (starts with oc_)"] as const) {
      expect(within(card).getByLabelText(label)).toHaveAttribute("type", "password");
      expect(within(card).getByLabelText(label)).toHaveAttribute("autocomplete", "new-password");
    }
    expect((within(card).getByRole("button", { name: "Save" }) as HTMLButtonElement).disabled).toBe(true);
    expect((within(card).getByRole("button", { name: "Send a test card" }) as HTMLButtonElement).disabled).toBe(true);
    fireEvent.change(within(card).getByLabelText("App ID (starts with cli_)"),
      { target: { value: "cli_partial" } });
    expect((within(card).getByRole("button", { name: "Save" }) as HTMLButtonElement).disabled).toBe(true);
    expect(vi.mocked(putLarkApp)).not.toHaveBeenCalled();
  });

  it("已配置态:卡片内「清除」走自己的确认框 → clearLarkApp → 重拉", async () => {
    const card = await openAppForm();
    fireEvent.click(within(card).getByRole("button", { name: "Clear" }));
    const dialog = screen.getByRole("dialog");
    // 修批 P1-1(#893 评审):OpsLarkAppCard 调用点同钉——清除框焦点落标题
    await waitFor(() => expect(document.activeElement).toBe(within(dialog).getByRole("heading")));
    fireEvent.click(within(dialog).getByRole("button", { name: "Clear" }));
    await waitFor(() => expect(vi.mocked(clearLarkApp)).toHaveBeenCalledTimes(1));
    await waitFor(() => expect(vi.mocked(listAlertChannels)).toHaveBeenCalledTimes(2));
    expect(vi.mocked(deleteAlertChannel)).not.toHaveBeenCalled();
  });

  it("发张测试卡片 → testLarkApp 两态(五项填全才可点)", async () => {
    vi.mocked(testLarkApp).mockResolvedValue({ sent: true });
    const card = await openAppForm();
    for (const [label, value] of [
      ["Verification Token", "vtok_new"], ["Encrypt Key", "enc_new"],
      ["App ID (starts with cli_)", "cli_new"], ["App Secret", "sec_new"],
      ["Group chat_id (starts with oc_)", "oc_new"],
    ] as const) {
      fireEvent.change(within(card).getByLabelText(label), { target: { value } });
    }
    fireEvent.click(within(card).getByRole("button", { name: "Send a test card" }));
    expect(await within(card).findByRole("button", { name: "Card sent — check the group" }))
      .toBeTruthy();
    vi.mocked(testLarkApp).mockResolvedValue({ sent: false });
    fireEvent.click(within(card).getByRole("button", { name: /Card sent/ }));
    expect(await within(card).findByRole("button", { name: /Card not sent/ })).toBeTruthy();
  });
});
