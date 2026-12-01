import { describe, it, expect, vi, beforeEach } from "vitest";
import { screen, fireEvent, waitFor, within } from "@testing-library/react";
import OpsNotifySection from "../OpsNotifySection";
import { renderWithI18n } from "../../test/i18nTestUtils";
import {
  listAlertChannels, putAlertChannels, deleteAlertChannel, testAlertChannel,
} from "../../api";

// 通知渠道面(票 #742;#739 设计稿 §4/§10/§12):渠道列表增删改一次保存、
// 发条测试按钮态、lark_app 五凭据卡。后端 #741 并行开发——夹具形状照设计稿
// §10(URL 类 {id,kind,scheme,tail4,from})与 §12(lark_app 五字段
// configured+tail4),不从实现反推;契约变更时先改夹具再谈。
vi.mock("../../api", async () => {
  const real = await vi.importActual<typeof import("../../api")>("../../api");
  return {
    ...real,
    listAlertChannels: vi.fn(),
    putAlertChannels: vi.fn(),
    deleteAlertChannel: vi.fn(),
    testAlertChannel: vi.fn(),
  };
});

const CHANNELS = [
  { id: "ch-1", kind: "lark", scheme: "lark://", tail4: "abcd", from: "ui" as const },
  { id: "ch-2", kind: "email", scheme: "mailto:", tail4: "ef01", from: "env" as const },
];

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

beforeEach(() => {
  vi.resetAllMocks();
  vi.mocked(listAlertChannels).mockResolvedValue({ channels: CHANNELS });
});

describe("OpsNotifySection — URL 类渠道列表(票 #742)", () => {
  it("渠道行:scheme + 尾 4 + 来源(env 行不渲染 ui 动作,ui 行带更换/删除/发条测试)", async () => {
    renderSection();
    const rows = await screen.findAllByRole("listitem");
    expect(rows).toHaveLength(2);
    const ui = within(rows[0]);
    expect(ui.getByText("lark://")).toBeTruthy();
    expect(ui.getByText("•••• abcd")).toBeTruthy();
    expect(ui.getByRole("button", { name: "Replace" })).toBeTruthy();
    expect(ui.getByRole("button", { name: "Remove" })).toBeTruthy();
    expect(ui.getByRole("button", { name: "Send test" })).toBeTruthy();
    // env 兜底行只读(设计稿 §4:env 行不可删;清空 ui 列表 = 回落 env)
    const env = within(rows[1]);
    expect(env.getByText(/from environment variable/i)).toBeTruthy();
    expect(env.queryByRole("button", { name: "Remove" })).toBeNull();
    expect(env.queryByRole("button", { name: "Replace" })).toBeNull();
  });

  it("空态:基准「暂无」式提示,不留纯空白(硬规⑥ / G-06)", async () => {
    vi.mocked(listAlertChannels).mockResolvedValue({ channels: [] });
    renderSection();
    expect(await screen.findByText(/No channels yet/i)).toBeTruthy();
  });

  it("更换 = 行内密码框(new-password,write-only;视觉门 G-09);填写后保存走 PUT 对应行", async () => {
    vi.mocked(putAlertChannels).mockResolvedValue({ channels: CHANNELS });
    renderSection();
    const rows = await screen.findAllByRole("listitem");
    fireEvent.click(within(rows[0]).getByRole("button", { name: "Replace" }));
    const box = screen.getByLabelText(/Replacement address for channel ch-1/i);
    // 凭据框纪律(G-09 / D-06):密码型 + new-password,浏览器不灌已存凭据
    expect(box).toHaveAttribute("type", "password");
    expect(box).toHaveAttribute("autocomplete", "new-password");
    fireEvent.change(box, { target: { value: "lark://new-webhook-xyz" } });
    fireEvent.click(screen.getByRole("button", { name: "Save all" }));
    await waitFor(() => expect(vi.mocked(putAlertChannels)).toHaveBeenCalledWith({
      channels: [{ id: "ch-1", value: "lark://new-webhook-xyz" }],
    }));
  });

  it("删除行不在 PUT 载荷(整表替换语义 = 不带即删);env 行永不入载荷", async () => {
    vi.mocked(putAlertChannels).mockResolvedValue({ channels: CHANNELS });
    renderSection();
    const rows = await screen.findAllByRole("listitem");
    fireEvent.click(within(rows[0]).getByRole("button", { name: "Remove" }));
    fireEvent.click(screen.getByRole("button", { name: "Save all" }));
    await waitFor(() => expect(vi.mocked(putAlertChannels)).toHaveBeenCalledWith({
      channels: [],
    }));
  });

  it("添加:scheme 白名单外拒收(amber 提示,不进列表不 PUT);白名单内进「未保存」行随保存提交", async () => {
    vi.mocked(putAlertChannels).mockResolvedValue({ channels: CHANNELS });
    renderSection();
    const box = screen.getByLabelText(/add channel/i);
    // 白名单外:ftp:// → 拒收(提示,不进列表)
    fireEvent.change(box, { target: { value: "ftp://nope" } });
    fireEvent.click(screen.getByRole("button", { name: /add channel/i }));
    expect(await screen.findByText(/Only addresses starting with/i)).toBeTruthy();
    expect(screen.getAllByRole("listitem")).toHaveLength(2);
    // 白名单内:进未保存行,保存载荷带 value(无 id = 增)
    fireEvent.change(box, { target: { value: "https://example.com/hook" } });
    fireEvent.click(screen.getByRole("button", { name: /add channel/i }));
    expect(screen.queryByText(/Only addresses starting with/i)).toBeNull();
    expect(screen.getAllByRole("listitem")).toHaveLength(3);
    fireEvent.click(screen.getByRole("button", { name: "Save all" }));
    await waitFor(() => expect(vi.mocked(putAlertChannels)).toHaveBeenCalledWith({
      // 未重填行只回 {id}(value 缺省 = 保持现值,#739 §4 契约句,#743 评审必改①)
      channels: [{ id: "ch-1" }, { value: "https://example.com/hook" }],
    }));
    // 显式断言:未重填行不带 value(回填 scheme 串会覆盖真 webhook,写口无法找回)
    expect(vi.mocked(putAlertChannels).mock.calls[0][0].channels?.[0])
      .not.toHaveProperty("value");
  });

  it("发条测试:按钮态 idle→testing→已发;失败态红字可重点", async () => {
    vi.mocked(testAlertChannel).mockResolvedValue({ ok: true, card_sent: true });
    renderSection();
    const rows = await screen.findAllByRole("listitem");
    fireEvent.click(within(rows[0]).getByRole("button", { name: "Send test" }));
    expect(within(rows[0]).getByRole("button", { name: /Sending/i })).toBeTruthy();
    expect(await within(rows[0]).findByRole("button", { name: /Sent — go check/i }))
      .toBeTruthy();
    // 失败分支
    vi.mocked(testAlertChannel).mockRejectedValue(new Error("boom"));
    fireEvent.click(within(rows[0]).getByRole("button", { name: /Sent — go check/i }));
    expect(await within(rows[0]).findByRole("button", { name: /Send failed/i })).toBeTruthy();
  });
});

describe("OpsNotifySection — lark_app 卡(票 #742,#739 §12)", () => {
  beforeEach(() => {
    vi.mocked(listAlertChannels).mockResolvedValue({ channels: [...CHANNELS, LARK_APP] });
  });

  it("五凭据框全 write-only 密码型(new-password);已配置字段显尾 4,未配置显「未配置」", async () => {
    renderSection();
    for (const name of ["app_id", "app_secret", "verification_token", "encrypt_key", "chat_id"]) {
      const box = await screen.findByLabelText(name);
      expect(box).toHaveAttribute("type", "password");
      expect(box).toHaveAttribute("autocomplete", "new-password");
      expect((box as HTMLInputElement).value).toBe(""); // write-only 恒空
    }
    expect(screen.getByText(/Configured \(•••• cli_a1\)/)).toBeTruthy();
    expect(screen.getByText(/Configured \(•••• s3cr\)/)).toBeTruthy();
    expect(screen.getByText(/Configured \(•••• oc_9\)/)).toBeTruthy();
    expect(screen.getAllByText(/No key configured/i).length).toBe(2); // token + encrypt_key
  });

  it("五项全填保存 → PUT 带 lark_app 五凭据;保存后输入框清空(write-only)", async () => {
    vi.mocked(putAlertChannels).mockResolvedValue({ channels: [...CHANNELS, LARK_APP] });
    renderSection();
    fireEvent.change(await screen.findByLabelText("app_id"),
      { target: { value: "cli_new" } });
    fireEvent.change(screen.getByLabelText("app_secret"),
      { target: { value: "sec_new" } });
    fireEvent.change(screen.getByLabelText("verification_token"),
      { target: { value: "tok_new" } });
    fireEvent.change(screen.getByLabelText("encrypt_key"),
      { target: { value: "enc_new" } });
    fireEvent.change(screen.getByLabelText("chat_id"),
      { target: { value: "oc_new" } });
    fireEvent.click(screen.getByRole("button", { name: "Save all" }));
    await waitFor(() => expect(vi.mocked(putAlertChannels)).toHaveBeenCalledWith(
      expect.objectContaining({
        lark_app: {
          app_id: "cli_new", app_secret: "sec_new", verification_token: "tok_new",
          encrypt_key: "enc_new", chat_id: "oc_new",
        },
      })));
    // write-only:保存成功后即清,后端永不回填
    expect((screen.getByLabelText("app_id") as HTMLInputElement).value).toBe("");
  });

  it("半填不提交 lark_app(缺一不可;write-only 半填不半交)", async () => {
    vi.mocked(putAlertChannels).mockResolvedValue({ channels: [...CHANNELS, LARK_APP] });
    renderSection();
    fireEvent.change(await screen.findByLabelText("app_id"),
      { target: { value: "only_one" } });
    fireEvent.click(screen.getByRole("button", { name: "Save all" }));
    await waitFor(() => expect(vi.mocked(putAlertChannels)).toHaveBeenCalledTimes(1));
    const payload = vi.mocked(putAlertChannels).mock.calls[0][0];
    expect(payload.lark_app).toBeUndefined();
  });

  it("「清除」删整条 lark_app(deleteAlertChannel);URL 类行不受牵连", async () => {
    vi.mocked(deleteAlertChannel).mockResolvedValue(undefined);
    renderSection();
    fireEvent.click(await screen.findByRole("button", { name: /Clear Lark app credentials/i }));
    await waitFor(() => expect(vi.mocked(deleteAlertChannel)).toHaveBeenCalledWith("lark_app"));
    expect(screen.getAllByRole("button", { name: "Send test" })).toHaveLength(2);
  });
});
