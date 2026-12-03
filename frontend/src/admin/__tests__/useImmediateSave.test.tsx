import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { screen, fireEvent, act } from "@testing-library/react";
import { useImmediateSave } from "../useImmediateSave";
import SaveReceipt from "../../components/settings/SaveReceipt";
import { renderWithI18n } from "../../test/i18nTestUtils";

// #815 PR①:行内立即保存状态机(设计稿 §C)。假计时器钉「saved 2.5 秒回
// idle」;假钟下微任务照常冲刷(await act(async () => {})),setTimeout 靠
// advanceTimersByTime 推进。

beforeEach(() => {
  vi.useFakeTimers();
  vi.clearAllMocks();
});
afterEach(() => {
  vi.useRealTimers();
});

function Probe({ run, onApplied, onUnauthorized }: {
  run: () => Promise<string>;
  onApplied?: (v: string) => void;
  onUnauthorized?: () => void;
}) {
  const { save, state, error, reset } = useImmediateSave(run, { onApplied, onUnauthorized });
  return (
    <div>
      <button type="button" onClick={() => { void save(); }}>save</button>
      <button type="button" onClick={reset}>reset</button>
      <span data-testid="state">{state}</span>
      {/* 回执 = SettingsRow.status 槽的实装形态(SaveReceipt) */}
      <SaveReceipt state={state} error={error} />
    </div>
  );
}

async function clickSave() {
  fireEvent.click(screen.getByRole("button", { name: "save" }));
  await act(async () => {}); // 冲刷微任务(promise 落定 → setState)
}

describe("useImmediateSave", () => {
  it("idle 起步;成功 → saved 回执(role=status),2.5 秒后自动回 idle", async () => {
    const run = vi.fn(async () => "ok");
    renderWithI18n(<Probe run={run} />);
    expect(screen.getByTestId("state").textContent).toBe("idle");
    await clickSave();
    expect(screen.getByTestId("state").textContent).toBe("saved");
    expect(screen.getByRole("status").textContent).toBe("Saved");
    act(() => { vi.advanceTimersByTime(2500); });
    expect(screen.getByTestId("state").textContent).toBe("idle");
    expect(screen.queryByRole("status")).toBeNull();
  });

  it("saving 期间重复 save 忽略(run 只调一次;按钮禁用是双保险)", async () => {
    let resolve!: (v: string) => void;
    const run = vi.fn(() => new Promise<string>((res) => { resolve = res; }));
    renderWithI18n(<Probe run={run} />);
    fireEvent.click(screen.getByRole("button", { name: "save" }));
    expect(screen.getByTestId("state").textContent).toBe("saving");
    expect(screen.getByRole("status").textContent).toBe("Saving…");
    fireEvent.click(screen.getByRole("button", { name: "save" }));
    fireEvent.click(screen.getByRole("button", { name: "save" }));
    expect(run).toHaveBeenCalledTimes(1);
    await act(async () => { resolve("ok"); });
    expect(screen.getByTestId("state").textContent).toBe("saved");
  });

  it("失败 → role=alert 人话化文案;不自动清除,直到下次 save", async () => {
    const run = vi.fn(async (): Promise<string> => { throw { status: 500, code: "internal", message: "boom" }; });
    renderWithI18n(<Probe run={run} />);
    await clickSave();
    // ops.err.internal 有映射(en: "Server error"):错误码走 ops.err.* 人话化
    expect(screen.getByRole("alert").textContent).toBe("Server error");
    act(() => { vi.advanceTimersByTime(10_000); });
    expect(screen.getByRole("alert")).toBeTruthy(); // 错误不自动清除
    run.mockResolvedValueOnce("ok");
    await clickSave();
    expect(screen.queryByRole("alert")).toBeNull();
    expect(screen.getByTestId("state").textContent).toBe("saved");
  });

  it("成功后 onApplied 收到响应值(页面刷新共享状态用)", async () => {
    const onApplied = vi.fn();
    const run = vi.fn(async () => "cfg");
    renderWithI18n(<Probe run={run} onApplied={onApplied} />);
    await clickSave();
    expect(onApplied).toHaveBeenCalledTimes(1);
    expect(onApplied).toHaveBeenCalledWith("cfg");
  });

  it("卸载后到达的响应不 setState 不回调(回执不写已卸载的行)", async () => {
    let resolve!: (v: string) => void;
    const run = vi.fn(() => new Promise<string>((res) => { resolve = res; }));
    const onApplied = vi.fn();
    const { unmount } = renderWithI18n(<Probe run={run} onApplied={onApplied} />);
    fireEvent.click(screen.getByRole("button", { name: "save" }));
    unmount();
    await act(async () => { resolve("late"); });
    expect(onApplied).not.toHaveBeenCalled();
  });

  it("401 不进 error,交给页面 onUnauthorized 约定", async () => {
    const onUnauthorized = vi.fn();
    const run = vi.fn(async (): Promise<string> => { throw { status: 401 }; });
    renderWithI18n(<Probe run={run} onUnauthorized={onUnauthorized} />);
    await clickSave();
    expect(onUnauthorized).toHaveBeenCalledTimes(1);
    expect(screen.queryByRole("alert")).toBeNull();
    // 评审 S-1:401 分支先回 idle,回执不停在「保存中…」
    expect(screen.getByTestId("state").textContent).toBe("idle");
  });

  it("reset 清错误回 idle(用户改控件后页面调用)", async () => {
    const run = vi.fn(async () => { throw { status: 500, code: "internal", message: "boom" }; });
    renderWithI18n(<Probe run={run} />);
    await clickSave();
    expect(screen.getByRole("alert")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "reset" }));
    expect(screen.queryByRole("alert")).toBeNull();
    expect(screen.getByTestId("state").textContent).toBe("idle");
  });

  it("无映射且无 message 的错误 → 兜底固定文案(settings.row.saveFailed),不裸抛 code", async () => {
    const run = vi.fn(async (): Promise<string> => { throw { status: 500, code: "weird_code" }; });
    renderWithI18n(<Probe run={run} />);
    await clickSave();
    expect(screen.getByRole("alert").textContent).toBe("Save failed");
  });
});
