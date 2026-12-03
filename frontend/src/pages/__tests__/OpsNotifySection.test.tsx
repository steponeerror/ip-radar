import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { screen, fireEvent, waitFor, within } from "@testing-library/react";
import OpsNotifySection from "../OpsNotifySection";
import { renderWithI18n } from "../../test/i18nTestUtils";
import {
  listAlertChannels, putAlertChannels, deleteAlertChannel, testAlertChannel,
  putLarkApp, clearLarkApp, testLarkApp,
} from "../../api";

// 通知渠道面(#768 设计稿 §2/§3;#808 重做为每渠道一张可点开的卡):
// 三张卡(飞书 / Webhook / 邮件)默认全收起,卡头 = 渠道名 + 状态摘要 +
// 箭头(aria-expanded),展开状态记 localStorage(ipradar.notify.open);
// 卡内 = 该类型地址列表 + 「添加」内联表单(OpsChannelForm fixedType,
// 无三张单选卡入口);飞书卡(#812 起分两段):段①群机器人 = 列表 + 添加,
// border-t 分隔线下段②应用机器人 = 五凭据向导(OpsLarkAppCard);
// 保存(非「保存并测试」)收起该卡,保存并测试保持展开;删除有确认。
// 契约夹具照后端 status() 行;地址拼法纯函数另测 notifyFormSchema.test.ts。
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

// 渠道卡 region aria-label = 渠道类型名(与卡头按钮文案同源);
// 面板常挂用 hidden 收合(PR #809 评审 P2-2:收起不卸载,草稿不丢)
const LARK_CARD = "Feishu / Lark group bot";
const WEBHOOK_CARD = "Generic webhook";
const EMAIL_CARD = "Email";
const OPEN_KEY = "ipradar.notify.open";

function renderSection() {
  return renderWithI18n(<OpsNotifySection onUnauthorized={vi.fn()} />);
}

function cardRegion(name: string): HTMLElement {
  return screen.getByRole("region", { name });
}

// 展开某张渠道卡(点卡头)
function expandCard(name: string) {
  fireEvent.click(within(cardRegion(name)).getByRole("button", { name: new RegExp(name) }));
}

// 渠道行:必须从 ul 取——飞书卡内九步说明的 <ol> 也是 listitem,
// 全页找会抢命中步骤行(#768 时代连坑 N1/N10/N11/N13 的同款 race);
// P2-2 起面板常挂,还要滤掉 hidden 面板里的行(如 email 卡的 env 行)
async function channelRows(container: HTMLElement): Promise<HTMLElement[]> {
  const visibleRows = () => Array.from(container.querySelectorAll("ul > li"))
    .filter((li) => li.closest("[id^='notify-card-']")?.hasAttribute("hidden") !== true);
  await waitFor(() => expect(visibleRows().length).toBeGreaterThan(0));
  return visibleRows() as HTMLElement[];
}

// P2-2:三张面板 hidden 态收合——收起 = 面板带 hidden,不卸载
function panelsHidden(container: HTMLElement) {
  for (const id of ["notify-card-lark", "notify-card-webhook", "notify-card-email"]) {
    const panel = container.querySelector(`#${id}`);
    expect(panel).not.toBeNull();
    expect(panel?.hasAttribute("hidden")).toBe(true);
  }
}

function panelOpen(container: HTMLElement, id: string) {
  expect(container.querySelector(`#${id}`)?.hasAttribute("hidden")).toBe(false);
}

beforeEach(() => {
  vi.resetAllMocks();
  localStorage.clear();
  vi.mocked(listAlertChannels).mockResolvedValue({ channels: CHANNELS });
});

// S-13(PR #773 评审):N18 给 navigator 定义的 clipboard 桩用完删掉,
// 不泄漏到同文件后续用例(本文件内其他用例不碰 clipboard,删无副作用)
afterEach(() => {
  delete (navigator as { clipboard?: unknown }).clipboard;
});

describe("C1–C4 · 渠道卡结构(默认收起 / 展开 / 摘要 / localStorage)", () => {
  it("C1 默认三张卡全收起:卡头在场、aria-expanded=false,三张面板全带 hidden", async () => {
    const { container } = renderSection();
    await waitFor(() => expect(vi.mocked(listAlertChannels)).toHaveBeenCalled());
    for (const name of [LARK_CARD, WEBHOOK_CARD, EMAIL_CARD]) {
      expect(cardRegion(name)).toBeTruthy();
      expect(within(cardRegion(name)).getByRole("button", { expanded: false })).toBeTruthy();
    }
    // 收起 = 面板 hidden(P2-2 起面板常挂,不再是「不在 DOM」);hidden 使
    // 卡内地址行 / 五凭据向导不可达(queryByRole 找不到)
    panelsHidden(container);
    expect(screen.queryByRole("region", { name: /Lark app/i })).toBeNull();
    expect(screen.queryByRole("button", { name: "Replace" })).toBeNull();
  });

  it("C2 点飞书卡头展开:地址列表(ui 行可换/删/测)+ 五凭据向导在场;再点收起", async () => {
    const { container } = renderSection();
    expandCard(LARK_CARD);
    const header = within(cardRegion(LARK_CARD))
      .getByRole("button", { name: new RegExp(LARK_CARD) });
    expect(header.getAttribute("aria-expanded")).toBe("true");
    const rows = await channelRows(container);
    expect(rows).toHaveLength(1);
    const ui = within(rows[0]);
    expect(ui.getByText("Feishu bot")).toBeTruthy();
    expect(ui.getByText("•••• abcd")).toBeTruthy();
    expect(ui.getByText("Feishu bot").getAttribute("title")).toBe("lark:// •••• abcd");
    expect(ui.getByRole("button", { name: "Replace" })).toBeTruthy();
    expect(ui.getByRole("button", { name: "Remove" })).toBeTruthy();
    expect(ui.getByRole("button", { name: "Send test" })).toBeTruthy();
    // 五凭据向导整段搬进飞书卡内(不再作为页面底部独立卡)
    expect(screen.getByRole("region", { name: "Feishu / Lark app (decide right on the card)" })).toBeTruthy();
    // 飞书卡展开不影响别的卡:email 卡仍收起(hidden 面板内的 env 行不可达)
    expect(within(cardRegion(EMAIL_CARD)).getByRole("button", { expanded: false })).toBeTruthy();
    expect(container.querySelector("#notify-card-email")?.hasAttribute("hidden")).toBe(true);
    // 再点收起:面板只藏不卸载(P2-2)
    fireEvent.click(header);
    panelsHidden(container);
    expect(screen.queryByRole("region", { name: /Lark app/i })).toBeNull();
  });

  it("C3 卡头状态摘要:有 ui 行 = 已配置 N 条(env 行计入);只有 env 行 = 仅环境变量;没有 = 未配置", async () => {
    renderSection();
    await waitFor(() =>
      expect(within(cardRegion(LARK_CARD)).getByText("1 configured")).toBeTruthy());
    expect(within(cardRegion(EMAIL_CARD)).getByText("env only")).toBeTruthy();
    expect(within(cardRegion(WEBHOOK_CARD)).getByText("Not configured")).toBeTruthy();
  });

  it("P2-1 channels 未载入(挂起)时,三张卡头不渲染「未配置」摘要(无证据≠清白)", async () => {
    vi.mocked(listAlertChannels).mockReturnValue(new Promise(() => {})); // 永挂起
    renderSection();
    await waitFor(() => expect(vi.mocked(listAlertChannels)).toHaveBeenCalled());
    for (const name of [LARK_CARD, WEBHOOK_CARD, EMAIL_CARD]) {
      expect(within(cardRegion(name)).queryByText("Not configured")).toBeNull();
    }
  });

  it("S-2 localStorage 展开状态坏值({bad)回落全收起,不抛", async () => {
    localStorage.setItem(OPEN_KEY, "{bad");
    const { container } = renderSection();
    await waitFor(() => expect(vi.mocked(listAlertChannels)).toHaveBeenCalled());
    for (const name of [LARK_CARD, WEBHOOK_CARD, EMAIL_CARD]) {
      expect(within(cardRegion(name)).getByRole("button", { expanded: false })).toBeTruthy();
    }
    panelsHidden(container);
  });

  it("P2-2 收起不丢草稿:五凭据框填入 → 点卡头收起 → 再展开,输入还在", async () => {
    vi.mocked(listAlertChannels).mockResolvedValue({ channels: [...CHANNELS, LARK_APP] });
    const { container } = renderSection();
    expandCard(LARK_CARD);
    await screen.findByLabelText("Verification Token"); // 等 channels 载入
    fireEvent.change(screen.getByLabelText("Verification Token"), { target: { value: "vtok_draft" } });
    fireEvent.change(screen.getByLabelText("App Secret"), { target: { value: "sec_draft" } });
    // 点卡头收起:面板 hidden,组件不卸载(旧条件渲染这里会清掉草稿)
    fireEvent.click(within(cardRegion(LARK_CARD)).getByRole("button", { name: new RegExp(LARK_CARD) }));
    expect(container.querySelector("#notify-card-lark")?.hasAttribute("hidden")).toBe(true);
    // 再展开,草稿还在
    fireEvent.click(within(cardRegion(LARK_CARD)).getByRole("button", { name: new RegExp(LARK_CARD) }));
    panelOpen(container, "notify-card-lark");
    expect((screen.getByLabelText("Verification Token") as HTMLInputElement).value).toBe("vtok_draft");
    expect((screen.getByLabelText("App Secret") as HTMLInputElement).value).toBe("sec_draft");
  });

  it("C4 展开状态记 localStorage(ipradar.notify.open),重新挂载不丢;收起后清除", async () => {
    const first = renderSection();
    expandCard(LARK_CARD);
    await waitFor(() =>
      expect(JSON.parse(localStorage.getItem(OPEN_KEY) ?? "[]")).toEqual(["lark"]));
    first.unmount();
    const second = renderSection();
    expect(
      within(cardRegion(LARK_CARD)).getByRole("button", { expanded: true }),
    ).toBeTruthy();
    await waitFor(() => panelOpen(second.container, "notify-card-lark")); // 刷新不丢(等 channels 载入)
    fireEvent.click(within(cardRegion(LARK_CARD)).getByRole("button", { name: new RegExp(LARK_CARD) }));
    expect(JSON.parse(localStorage.getItem(OPEN_KEY) ?? "[]")).toEqual([]);
  });
});

describe("C5–C6 · 卡内添加(fixedType 直进字段,无单选卡)", () => {
  it("C5 Webhook 卡「Add address」直接出接收地址字段,不出三张单选卡", async () => {
    renderSection();
    expandCard(WEBHOOK_CARD);
    fireEvent.click(within(cardRegion(WEBHOOK_CARD)).getByRole("button", { name: "Add address" }));
    const form = screen.getByRole("region", { name: "Add channel · Generic webhook" });
    expect(within(form).getByLabelText("Target URL")).toBeTruthy();
    // 单选卡不再是入口(卡内只有编码方式的 radio,无三张类型卡)
    for (const typeName of [LARK_CARD, WEBHOOK_CARD, EMAIL_CARD]) {
      expect(within(form).queryByRole("radio", { name: typeName })).toBeNull();
    }
  });

  it("C6 保存(非保存并测试)→ 该卡收起 + saved 提示", async () => {
    vi.mocked(putAlertChannels).mockResolvedValue({ channels: CHANNELS });
    renderSection();
    // 等 channels 载入后再开表单(否则 uiRows 空,载荷丢 {id} 保现值行;
    // P1-1 断言抓的就是这个时序)
    await waitFor(() =>
      expect(within(cardRegion(LARK_CARD)).getByText("1 configured")).toBeTruthy());
    expandCard(WEBHOOK_CARD);
    fireEvent.click(within(cardRegion(WEBHOOK_CARD)).getByRole("button", { name: "Add address" }));
    const form = screen.getByRole("region", { name: "Add channel · Generic webhook" });
    fireEvent.change(within(form).getByLabelText("Target URL"),
      { target: { value: "https://example.com/hook" } });
    fireEvent.click(within(form).getByRole("button", { name: "Save" }));
    await waitFor(() => expect(vi.mocked(putAlertChannels)).toHaveBeenCalled());
    expect(await screen.findByText(/Saved — notifications use the new channels immediately/i))
      .toBeTruthy();
    // P1-1(PR #809 评审):跨类型载荷契约——Webhook 卡保存也必须带飞书 ui
    // 行 {id}(PUT 是整表替换;只传本卡类型的 uiRows 会清空飞书渠道,即
    // 工作日志里自查纠掉的那版。ch-1 是飞书行,只有全类型 uiRows 才带得上)
    const payload = vi.mocked(putAlertChannels).mock.calls[0][0].channels;
    expect(payload?.some((c) => c.id === "ch-1")).toBe(true);
    await waitFor(() =>
      expect(within(cardRegion(WEBHOOK_CARD)).getByRole("button", { expanded: false }))
        .toBeTruthy());
    expect(screen.queryByRole("region", { name: /Add channel/ })).toBeNull();
  });
});

describe("N5–N6 · 飞书表单(卡内):地址转换与校验", () => {
  async function openLarkAdd() {
    renderSection();
    expandCard(LARK_CARD);
    fireEvent.click(within(cardRegion(LARK_CARD)).getByRole("button", { name: "Add group bot" }));
    return screen.getByRole("region", { name: "Add channel · Feishu / Lark group bot" });
  }

  it("N5 飞书地址转换:feishu.cn → feishu://;larksuite → lark://;直贴 lark:// 原样(裁决 A)", async () => {
    vi.mocked(putAlertChannels).mockResolvedValue({ channels: CHANNELS });
    renderSection();
    // 等 channels 载入后再开表单(否则 uiRows 空,保存丢 {id} 保现值行)
    await waitFor(() =>
      expect(within(cardRegion(LARK_CARD)).getByText("1 configured")).toBeTruthy());
    const cases: Array<[string, string]> = [
      ["https://open.feishu.cn/open-apis/bot/v2/hook/abc", "feishu://abc"],
      ["https://open.larksuite.com/open-apis/bot/v2/hook/abc", "lark://abc"],
      ["lark://raw-tok", "lark://raw-tok"],
    ];
    for (const [input, expected] of cases) {
      expandCard(LARK_CARD);
      fireEvent.click(within(cardRegion(LARK_CARD)).getByRole("button", { name: "Add group bot" }));
      const form = screen.getByRole("region", { name: "Add channel · Feishu / Lark group bot" });
      // S-1(PR #809 评审):飞书官方帮助链接随表单在场(N4 删除时把断言带丢了)
      expect(within(form).getByRole("link")).toHaveAttribute(
        "href", "https://www.feishu.cn/hc/zh-CN/articles/360024984973");
      fireEvent.change(within(form).getByLabelText("Bot key or webhook URL"),
        { target: { value: input } });
      fireEvent.click(within(form).getByRole("button", { name: "Save" }));
      await waitFor(() => expect(vi.mocked(putAlertChannels)).toHaveBeenLastCalledWith({
        channels: [{ id: "ch-1" }, { value: expected }],
      }));
      // C6:保存后卡收起,下一轮重新撩开
      await waitFor(() =>
        expect(within(cardRegion(LARK_CARD)).getByRole("button", { expanded: false }))
          .toBeTruthy());
      vi.mocked(putAlertChannels).mockClear();
    }
  });

  it("N6 飞书地址不合形 → 字段下红字,不 PUT", async () => {
    const form = await openLarkAdd();
    fireEvent.change(within(form).getByLabelText("Bot key or webhook URL"),
      { target: { value: "https://evil.example.com/hook/abc" } });
    fireEvent.click(within(form).getByRole("button", { name: "Save" }));
    expect(await screen.findByText(/group bot key/i)).toBeTruthy();
    expect(vi.mocked(putAlertChannels)).not.toHaveBeenCalled();
  });
});

describe("#812 · 飞书卡分两段 + 直接填机器人 key", () => {
  it("展开后两段标题都在:段①「Group bot (custom bot)」在段②「App bot (optional)」之前;段②带一句说明", async () => {
    const { container } = renderSection();
    expandCard(LARK_CARD);
    expect(await within(cardRegion(LARK_CARD)).findByText("Group bot (custom bot)")).toBeTruthy();
    expect(within(cardRegion(LARK_CARD)).getByText("Just paste the bot key — text messages only")).toBeTruthy();
    expect(within(cardRegion(LARK_CARD)).getByText("App bot (optional)")).toBeTruthy();
    // 段序:段①小标题在段②小标题之前(同一张卡内按 DOM 位置)
    const panel = container.querySelector("#notify-card-lark") as HTMLElement;
    const headings = Array.from(panel.querySelectorAll("h4"))
      .map((h) => h.textContent);
    expect(headings).toEqual(["Group bot (custom bot)", "App bot (optional)"]);
    // 段②说明 = larkWantButtons 句(从表单搬到段②小标题下;别的措辞会撞
    // OpsLarkAppCard 自己的标题/说明,用独有片段定位)
    expect(within(panel).getByText(/set up the Feishu app below/i)).toBeTruthy();
  });

  it("添加表单只贴裸 token 保存 → PUT 载荷 value = feishu://<token>", async () => {
    vi.mocked(putAlertChannels).mockResolvedValue({ channels: CHANNELS });
    renderSection();
    await waitFor(() =>
      expect(within(cardRegion(LARK_CARD)).getByText("1 configured")).toBeTruthy());
    expandCard(LARK_CARD);
    fireEvent.click(within(cardRegion(LARK_CARD)).getByRole("button", { name: "Add group bot" }));
    const form = screen.getByRole("region", { name: "Add channel · Feishu / Lark group bot" });
    fireEvent.change(within(form).getByLabelText("Bot key or webhook URL"),
      { target: { value: "tok-812Abcdefghijk" } });
    fireEvent.click(within(form).getByRole("button", { name: "Save" }));
    await waitFor(() => expect(vi.mocked(putAlertChannels)).toHaveBeenLastCalledWith({
      channels: [{ id: "ch-1" }, { value: "feishu://tok-812Abcdefghijk" }],
    }));
  });
});

describe("N9–N12 · 保存 / 更换 / 删除 / 先保存再测", () => {
  beforeEach(() => {
    vi.mocked(putAlertChannels).mockResolvedValue({ channels: CHANNELS });
    vi.mocked(deleteAlertChannel).mockResolvedValue(undefined);
  });

  async function openLarkAdd() {
    expandCard(LARK_CARD);
    fireEvent.click(within(cardRegion(LARK_CARD)).getByRole("button", { name: "Add group bot" }));
    return screen.getByRole("region", { name: "Add channel · Feishu / Lark group bot" });
  }

  it("N9 新增保存 = PUT 带全现有 ui 行 {id} + 新 {value};env 行与 lark_app 行不入载荷", async () => {
    vi.mocked(listAlertChannels).mockResolvedValue({
      channels: [...CHANNELS, LARK_APP],
    });
    renderSection();
    const form = await openLarkAdd();
    fireEvent.change(within(form).getByLabelText("Bot key or webhook URL"),
      { target: { value: "https://open.feishu.cn/open-apis/bot/v2/hook/abc" } });
    fireEvent.click(within(form).getByRole("button", { name: "Save" }));
    await waitFor(() => expect(vi.mocked(putAlertChannels)).toHaveBeenLastCalledWith({
      channels: [{ id: "ch-1" }, { value: "feishu://abc" }],
    }));
    const payload = vi.mocked(putAlertChannels).mock.calls[0][0].channels;
    expect(payload?.some((c) => c.id === "env")).toBe(false);
    expect(payload?.some((c) => c.id === "lark_app")).toBe(false);
  });

  it("N10 更换 = 卡内打开同类型表单(值框恒空),PUT [{id,value}, …{id}],保存后卡收起", async () => {
    const { container } = renderSection();
    expandCard(LARK_CARD);
    const rows = await channelRows(container);
    fireEvent.click(within(rows[0]).getByRole("button", { name: "Replace" }));
    const form = screen.getByRole("region", { name: "Replace channel · Feishu / Lark group bot" });
    const box = within(form).getByLabelText("Bot key or webhook URL") as HTMLInputElement;
    expect(box.type).toBe("password");
    expect(box.value).toBe("");
    fireEvent.change(box, { target: { value: "https://open.larksuite.com/open-apis/bot/v2/hook/abc" } });
    fireEvent.click(within(form).getByRole("button", { name: "Save" }));
    await waitFor(() => expect(vi.mocked(putAlertChannels)).toHaveBeenLastCalledWith({
      channels: [{ id: "ch-1", value: "lark://abc" }],
    }));
    await waitFor(() =>
      expect(within(cardRegion(LARK_CARD)).getByRole("button", { expanded: false }))
        .toBeTruthy());
    expect(screen.queryByRole("region", { name: /Replace channel/ })).toBeNull();
  });

  it("N11 删除 = 确认框 → deleteAlertChannel → 重拉;取消不调", async () => {
    const { container } = renderSection();
    expandCard(LARK_CARD);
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

  it("N12 表单「发条测试」= 先 putAlertChannels 再 testAlertChannel(新 id);ok / fail(+detail)两态;卡保持展开", async () => {
    const saved = [...CHANNELS,
      { id: "new-9", kind: "lark", scheme: "feishu://", tail4: "zzzz", from: "ui" as const }];
    vi.mocked(putAlertChannels).mockResolvedValue({ channels: saved });
    vi.mocked(testAlertChannel).mockResolvedValue({ ok: true, card_sent: null, detail: "" });
    renderSection();
    const form = await openLarkAdd();
    fireEvent.change(within(form).getByLabelText("Bot key or webhook URL"),
      { target: { value: "https://open.feishu.cn/open-apis/bot/v2/hook/abc" } });
    fireEvent.click(within(form).getByRole("button", { name: "Send test" }));
    expect(await screen.findByText("Saving and sending…")).toBeTruthy();
    await waitFor(() => expect(vi.mocked(testAlertChannel)).toHaveBeenCalledWith("new-9"));
    expect(await screen.findByText("Sent — check the channel")).toBeTruthy();
    // keepOpen 语义:卡保持展开、表单保持打开(保存按钮才收起)
    expect(screen.getByRole("region", { name: "Add channel · Feishu / Lark group bot" })).toBeTruthy();
    expect(within(cardRegion(LARK_CARD)).getByRole("button", { expanded: true })).toBeTruthy();
    // 失败分支:detail 人话透出
    vi.mocked(testAlertChannel).mockResolvedValue(
      { ok: false, card_sent: null, detail: "backend says no" });
    fireEvent.click(within(screen.getByRole("region", { name: "Add channel · Feishu / Lark group bot" }))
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
  it("N13 三态 idle→testing→已发 / 失败;env 行无测试钮(C2 语境)", async () => {
    vi.mocked(testAlertChannel).mockResolvedValue({ ok: true, card_sent: true, detail: "" });
    const { container } = renderSection();
    expandCard(LARK_CARD);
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
    expandCard(WEBHOOK_CARD);
    fireEvent.click(within(cardRegion(WEBHOOK_CARD)).getByRole("button", { name: "Add address" }));
    let form = screen.getByRole("region", { name: "Add channel · Generic webhook" });
    // S-9(PR #773 评审):三个凭据框除 autocomplete 外还要断 type=password
    expect(within(form).getByLabelText("Target URL")).toHaveAttribute("type", "password");
    expect(within(form).getByLabelText("Target URL")).toHaveAttribute("autocomplete", "new-password");
    expect(within(form).getByLabelText("Basic Auth username")).toHaveAttribute("autocomplete", "off");
    expect(within(form).getByLabelText("Basic Auth password")).toHaveAttribute("type", "password");
    expect(within(form).getByLabelText("Basic Auth password")).toHaveAttribute("autocomplete", "new-password");
    fireEvent.click(within(form).getByRole("button", { name: "Cancel" }));
    expandCard(EMAIL_CARD);
    fireEvent.click(within(cardRegion(EMAIL_CARD)).getByRole("button", { name: "Add" }));
    form = screen.getByRole("region", { name: "Add channel · Email" });
    expect(within(form).getByLabelText("SMTP server")).toHaveAttribute("autocomplete", "off");
    expect(within(form).getByLabelText("Port")).toHaveAttribute("autocomplete", "off");
    expect(within(form).getByLabelText("Account (email address)")).toHaveAttribute("autocomplete", "off");
    expect(within(form).getByLabelText("Password or app password")).toHaveAttribute("type", "password");
    expect(within(form).getByLabelText("Password or app password")).toHaveAttribute("autocomplete", "new-password");
    expect(within(form).getByLabelText("Recipients (separate with commas)")).toHaveAttribute("autocomplete", "off");
    expect(within(form).getByLabelText("From address (blank = account)")).toHaveAttribute("autocomplete", "off");
  });
});

describe("N15–N21 · 飞书 / Lark 应用卡(飞书渠道卡展开后)", () => {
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

  /** 展开飞书渠道卡(向导驻卡内,#808) */
  function expandLark() {
    expandCard(LARK_CARD);
  }

  async function fillAllFive() {
    for (const [label, value] of FIVE) {
      fireEvent.change(await screen.findByLabelText(label), { target: { value } });
    }
  }

  it("N15 三组标题 + 五框 write-only 密码型;组序 = 回调两个 → 凭证两个 → chat_id", async () => {
    const { container } = renderSection();
    expandLark();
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
    expandLark();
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
    renderSection();
    expandLark();
    const clearBtn = await within(card()).findByRole("button", { name: "Clear" });
    fireEvent.click(clearBtn);
    const dialog = screen.getByRole("dialog");
    fireEvent.click(within(dialog).getByRole("button", { name: "Remove" }));
    await waitFor(() => expect(vi.mocked(clearLarkApp)).toHaveBeenCalledTimes(1));
    await waitFor(() => expect(vi.mocked(listAlertChannels)).toHaveBeenCalledTimes(2));
    // URL 行原样(P2-2 起面板常挂:只在展开的飞书卡内数 ul 行,别把
    // hidden 的 email 卡 env 行数进来)
    expect(cardRegion(LARK_CARD).querySelectorAll("ul > li")).toHaveLength(1);
    expect(vi.mocked(deleteAlertChannel)).not.toHaveBeenCalled();
  });

  it("N18 回调地址按 location.origin 算;复制钮写剪贴板", async () => {
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, "clipboard", { value: { writeText }, configurable: true });
    const url = `${window.location.origin}/api/ops/lark/callback`;
    renderSection();
    expandLark();
    const c = card();
    expect(await within(c).findByText(url)).toBeTruthy();
    const copyBtns = within(c).getAllByRole("button", { name: "Copy" });
    fireEvent.click(copyBtns[0]);
    await waitFor(() => expect(writeText).toHaveBeenCalledWith(url));
    expect(await within(c).findByRole("button", { name: "Copied" })).toBeTruthy();
  });

  it("N19 折叠面板默认收起;展开后 9 步编号在;第 4/7/8 步含对应组指引", async () => {
    const { container } = renderSection();
    expandLark();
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
    expandLark();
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
