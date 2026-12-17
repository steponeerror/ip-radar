import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { screen, act } from "@testing-library/react";
import { DbStatusBar } from "../DbStatusBar";
import { renderWithI18n } from "../../test/i18nTestUtils";

// #1328 评审 P1:匿名路径的生命周期钉住 —— /api/events 失败 → onerror 里
// adminMe 探测 /api/users/me 非 200 → close 一次、不再重建 /api/events、
// 也不发「重拉以外」的请求;探测回 200 → 不关流。本文件不 mock subscribeTasks,
// 用全局 EventSource 哑桩 + fetch 桩走 api.ts 真路径。

const okStatus = {
  last_updated: "2026-12-18T00:00:00Z", total_records: 100,
  scalar_records: 100, threat_records: 0, asset_records: 0,
  is_stale: false, warming_up: false, warnings: [],
};

type EsStub = {
  url: string;
  close: ReturnType<typeof vi.fn>;
  fire: () => void;
};

function installEventSourceStub(): EsStub[] {
  const instances: EsStub[] = [];
  (globalThis as { EventSource?: unknown }).EventSource = vi.fn(function (this: unknown, url: string) {
    const es: EsStub = {
      url,
      close: vi.fn(),
      fire: () => { (es as unknown as { onerror?: () => void }).onerror?.(); },
    };
    instances.push(es);
    return es as unknown as EventSource;
  });
  return instances;
}

type FetchCall = { url: string; status: number };

function installFetchStub(meStatus: number): FetchCall[] {
  const calls: FetchCall[] = [];
  globalThis.fetch = vi.fn(async (input: RequestInfo | URL) => {
    const url = typeof input === "string" ? input : input instanceof URL ? input.pathname : input.url;
    if (url === "/api/users/me") {
      calls.push({ url, status: meStatus });
      return {
        ok: meStatus >= 200 && meStatus < 300,
        status: meStatus,
        json: async () => ({ email: "admin@ipradar.local" }),
      } as unknown as Response;
    }
    if (url === "/api/db-status") {
      calls.push({ url, status: 200 });
      return {
        ok: true, status: 200,
        json: async () => okStatus,
      } as unknown as Response;
    }
    calls.push({ url, status: 0 });
    throw new Error(`unexpected fetch: ${url}`);
  }) as unknown as typeof fetch;
  return calls;
}

beforeEach(() => {
  vi.useFakeTimers();
});

afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

describe("DbStatusBar SSE lifecycle (#1327 review P1)", () => {
  it("closes the stream once on a dead-session probe (users/me 404) and never re-opens /api/events", async () => {
    const instances = installEventSourceStub();
    const calls = installFetchStub(404);
    renderWithI18n(<DbStatusBar />);
    await act(async () => { await Promise.resolve(); await Promise.resolve(); });
    expect(instances).toHaveLength(1);
    expect(instances[0].url).toBe("/api/events");

    act(() => { instances[0].fire(); }); // onerror → adminMe 探测
    await act(async () => { await Promise.resolve(); await Promise.resolve(); });

    expect(instances[0].close).toHaveBeenCalledTimes(1);
    // 之后 10 分钟(含兜底定时与可能的可见回切)没有第二个 EventSource
    act(() => { document.dispatchEvent(new Event("visibilitychange")); });
    act(() => { vi.advanceTimersByTime(10 * 60 * 1000); });
    await act(async () => { await Promise.resolve(); });
    expect(instances).toHaveLength(1);
    // 也没有重拉以外的请求:只有 db-status 重拉与一次 users/me 探测
    const urls = new Set(calls.map((c) => c.url));
    expect(urls.has("/api/events")).toBe(false); // fetch 层不可能出现
    expect(calls.filter((c) => c.url === "/api/users/me")).toHaveLength(1);
    expect(calls.every((c) => c.url === "/api/db-status" || c.url === "/api/users/me")).toBe(true);
    expect(screen.getByText(/100 records/i)).toBeInTheDocument();
  });

  it("keeps the stream open when the session probe returns 200", async () => {
    const instances = installEventSourceStub();
    installFetchStub(200);
    renderWithI18n(<DbStatusBar />);
    await act(async () => { await Promise.resolve(); await Promise.resolve(); });
    expect(instances).toHaveLength(1);

    act(() => { instances[0].fire(); });
    await act(async () => { await Promise.resolve(); await Promise.resolve(); });

    expect(instances[0].close).not.toHaveBeenCalled();
  });
});
