import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { screen, act } from "@testing-library/react";
import { DbStatusBar } from "../DbStatusBar";
import { renderWithI18n } from "../../test/i18nTestUtils";
import { getDbStatus, subscribeTasks } from "../../api";
import type { TaskState } from "../../api";

// #1327 底栏库状态条刷新:挂载一次、任务完成去抖重拉、5 分钟兜底定时
// (隐藏跳过、回可见立刻拉)、失败保留旧数据、卸载清理定时器/订阅。

vi.mock("../../api", async () => {
  const real = await vi.importActual<typeof import("../../api")>("../../api");
  return {
    ...real,
    getDbStatus: vi.fn(),
    subscribeTasks: vi.fn(() => () => {}),
  };
});

const okStatus = (total: number) => ({
  last_updated: "2026-12-18T00:00:00Z", total_records: total,
  scalar_records: total, threat_records: 0, asset_records: 0,
  is_stale: false, warming_up: false, warnings: [],
});

const taskDone = (id: string): { type: "task"; task: TaskState } => ({
  type: "task",
  task: {
    id, source: "x", host: null, state: "done", error: null, batch_id: null,
  },
});

/** 取 subscribeTasks 捕获到的 SSE onEvent 回调(每个用例只订阅一次)。 */
function sseHandler() {
  return vi.mocked(subscribeTasks).mock.calls[0][0];
}

beforeEach(() => {
  vi.useFakeTimers();
  vi.mocked(getDbStatus).mockReset();
  vi.mocked(subscribeTasks).mockClear();
  vi.mocked(subscribeTasks).mockImplementation(() => () => {});
});

afterEach(() => {
  vi.useRealTimers();
});

describe("DbStatusBar refresh (#1327)", () => {
  it("fetches db-status once on mount", async () => {
    vi.mocked(getDbStatus).mockResolvedValue(okStatus(100));
    renderWithI18n(<DbStatusBar />);
    await act(async () => { await Promise.resolve(); });
    expect(getDbStatus).toHaveBeenCalledTimes(1);
    // findByText 内部用真实定时器等待,与假定时器不相容 → 先冲账再同步断言
    expect(screen.getByText(/100 records/i)).toBeInTheDocument();
  });

  it("refetches once after terminal task events (debounced, batched)", async () => {
    vi.mocked(getDbStatus).mockResolvedValue(okStatus(100));
    renderWithI18n(<DbStatusBar />);
    await act(async () => { await Promise.resolve(); });
    expect(getDbStatus).toHaveBeenCalledTimes(1);

    const onEvent = sseHandler();
    act(() => {
      onEvent(taskDone("t1"));
      onEvent(taskDone("t2")); // 连发合并成一次
      onEvent({ type: "done" });
    });
    // 去抖窗内不拉
    act(() => { vi.advanceTimersByTime(499); });
    expect(getDbStatus).toHaveBeenCalledTimes(1);
    // 500ms 到点:一次重拉
    act(() => { vi.advanceTimersByTime(1); });
    expect(getDbStatus).toHaveBeenCalledTimes(2);

    // 进度类事件不触发
    act(() => { onEvent({ type: "task_progress", task_id: "t1", received: 1, total: 2 }); });
    act(() => { vi.advanceTimersByTime(1000); });
    expect(getDbStatus).toHaveBeenCalledTimes(2);
  });

  it("polls every 5 minutes, skips while hidden, refreshes on becoming visible", async () => {
    vi.mocked(getDbStatus).mockResolvedValue(okStatus(100));
    renderWithI18n(<DbStatusBar />);
    await act(async () => { await Promise.resolve(); });
    expect(getDbStatus).toHaveBeenCalledTimes(1);

    // 可见:5 分钟到点拉一次(冲账再断言:在途锁要等微任务收口)
    act(() => { vi.advanceTimersByTime(5 * 60 * 1000); });
    await act(async () => { await Promise.resolve(); });
    expect(getDbStatus).toHaveBeenCalledTimes(2);

    // 隐藏:到点跳过
    const desc = Object.getOwnPropertyDescriptor(document, "visibilityState");
    Object.defineProperty(document, "visibilityState", { configurable: true, get: () => "hidden" });
    act(() => { vi.advanceTimersByTime(5 * 60 * 1000); });
    expect(getDbStatus).toHaveBeenCalledTimes(2);

    // 回到可见:立刻拉一次
    Object.defineProperty(document, "visibilityState", { configurable: true, get: () => "visible" });
    act(() => { document.dispatchEvent(new Event("visibilitychange")); });
    expect(getDbStatus).toHaveBeenCalledTimes(3);
    if (desc) Object.defineProperty(document, "visibilityState", desc);
  });

  it("keeps old data on refresh failure; shows unknown badge after 3 consecutive failures", async () => {
    vi.mocked(getDbStatus).mockResolvedValue(okStatus(100));
    renderWithI18n(<DbStatusBar />);
    await act(async () => { await Promise.resolve(); });
    expect(screen.getByText(/100 records/i)).toBeInTheDocument();

    // 单次失败:保留旧数据,不出错误横幅
    vi.mocked(getDbStatus).mockRejectedValueOnce(new Error("boom"));
    act(() => { vi.advanceTimersByTime(5 * 60 * 1000); });
    await act(async () => { await Promise.resolve(); });
    expect(screen.getByText(/100 records/i)).toBeInTheDocument();
    expect(screen.queryByText(/status unavailable/i)).toBeNull();

    // 连续 3 次失败:旧数据仍在,追加「状态不可用」小标
    vi.mocked(getDbStatus).mockRejectedValue(new Error("boom"));
    for (let i = 0; i < 3; i++) {
      act(() => { vi.advanceTimersByTime(5 * 60 * 1000); });
      await act(async () => { await Promise.resolve(); });
    }
    expect(screen.getByText(/100 records/i)).toBeInTheDocument();
    expect(screen.getByText(/status unavailable/i)).toBeInTheDocument();

    // 恢复成功:小标消失
    vi.mocked(getDbStatus).mockResolvedValue(okStatus(200));
    act(() => { vi.advanceTimersByTime(5 * 60 * 1000); });
    await act(async () => { await Promise.resolve(); });
    expect(screen.getByText(/200 records/i)).toBeInTheDocument();
    expect(screen.queryByText(/status unavailable/i)).toBeNull();
  });

  it("unsubscribes SSE and clears timers on unmount", async () => {
    vi.mocked(getDbStatus).mockResolvedValue(okStatus(100));
    const unsub = vi.fn();
    vi.mocked(subscribeTasks).mockImplementation(() => unsub);
    const { unmount } = renderWithI18n(<DbStatusBar />);
    await act(async () => { await Promise.resolve(); });
    const callsAfterMount = vi.mocked(getDbStatus).mock.calls.length;
    unmount();
    expect(unsub).toHaveBeenCalledTimes(1);
    act(() => { vi.advanceTimersByTime(10 * 60 * 1000); });
    expect(getDbStatus).toHaveBeenCalledTimes(callsAfterMount);
  });
});

// ── 评审追加(2026-12-18):P2-2 换语言不重建订阅 / P2-4 在途锁 /
//    可见回切 60 秒最短间隔 / P2-3 去抖窗内卸载不拉 ──

import { useI18n } from "../../i18n";

function LocaleProbe() {
  const { setLocale } = useI18n();
  return <button onClick={() => setLocale("zh-CN")}>switch-locale</button>;
}

describe("DbStatusBar refresh review follow-ups (#1328)", () => {
  it("keeps the same SSE subscription when the locale changes (load has no t dep)", async () => {
    vi.mocked(getDbStatus).mockResolvedValue(okStatus(100));
    renderWithI18n(
      <>
        <DbStatusBar />
        <LocaleProbe />
      </>,
    );
    await act(async () => { await Promise.resolve(); });
    expect(subscribeTasks).toHaveBeenCalledTimes(1);
    act(() => { screen.getByRole("button", { name: "switch-locale" }).click(); });
    await act(async () => { await Promise.resolve(); });
    expect(subscribeTasks).toHaveBeenCalledTimes(1);
  });

  it("skips a load while one is already in flight (in-flight lock)", async () => {
    vi.mocked(getDbStatus).mockResolvedValue(okStatus(100));
    let resolveFirst!: (v: ReturnType<typeof okStatus>) => void;
    vi.mocked(getDbStatus).mockImplementationOnce(
      () => new Promise<ReturnType<typeof okStatus>>((res) => { resolveFirst = res; }),
    );
    renderWithI18n(<DbStatusBar />);
    expect(getDbStatus).toHaveBeenCalledTimes(1);
    // 在途期间定时到点:不叠加第二次拉取
    act(() => { vi.advanceTimersByTime(5 * 60 * 1000); });
    expect(getDbStatus).toHaveBeenCalledTimes(1);
    await act(async () => { resolveFirst(okStatus(100)); await Promise.resolve(); });
    // 收口后的下一轮照常拉
    act(() => { vi.advanceTimersByTime(5 * 60 * 1000); });
    expect(getDbStatus).toHaveBeenCalledTimes(2);
  });

  it("does not refetch on becoming visible within 60s of the last pull", async () => {
    vi.mocked(getDbStatus).mockResolvedValue(okStatus(100));
    renderWithI18n(<DbStatusBar />);
    await act(async () => { await Promise.resolve(); });
    expect(getDbStatus).toHaveBeenCalledTimes(1);
    // 刚拉完(间隔 0)回可见:不拉
    act(() => { document.dispatchEvent(new Event("visibilitychange")); });
    expect(getDbStatus).toHaveBeenCalledTimes(1);
    // 距上次拉取超过 60 秒回可见:立刻拉
    act(() => { vi.advanceTimersByTime(61 * 1000); });
    act(() => { document.dispatchEvent(new Event("visibilitychange")); });
    expect(getDbStatus).toHaveBeenCalledTimes(2);
  });

  it("does not refetch when unmounted within the 500ms debounce window", async () => {
    vi.mocked(getDbStatus).mockResolvedValue(okStatus(100));
    const { unmount } = renderWithI18n(<DbStatusBar />);
    await act(async () => { await Promise.resolve(); });
    expect(getDbStatus).toHaveBeenCalledTimes(1);
    act(() => { sseHandler()(taskDone("t1")); });
    unmount();
    act(() => { vi.advanceTimersByTime(1000); });
    expect(getDbStatus).toHaveBeenCalledTimes(1);
  });
});
