import { fetchMock, installFetchMock } from "../test/fetchMock";
import { describe, it, expect, vi, beforeEach } from "vitest";
import { lookupByFamily, lookupByDomain, type ReverseLookupResponse } from "../api";

// #1033 K3:反查两个请求函数的契约钉子(端点形状照 backend/main.py:1303/1339)。
describe("reverse lookup api", () => {
  beforeEach(() => {
    installFetchMock();
  });

  const body: ReverseLookupResponse = {
    mode: "registrable_domain",
    group: { name: "example.com" },
    status: "ok",
    total: 2,
    offset: 0,
    limit: 50,
    returned: 1,
    items: [{ key_type: "url", key: "http://cdn.example.net/a.js", source: "threatfox", last_seen: "" }],
    sources: [{ source: "threatfox", indexed: true, count: 2 }],
  };

  it("lookupByFamily:URL、编码原串、offset 缺省 0、带演示守卫头", async () => {
    fetchMock().mockResolvedValue({ ok: true, json: async () => body });
    const r = await lookupByFamily("Akira");
    expect(r.status).toBe("ok");
    expect(fetchMock().mock.calls[0][0]).toBe("/api/lookup/by-family?name=Akira&offset=0");
    expect(fetchMock().mock.calls[0][1].headers["x-ipradar-client"]).toBe("web");

    await lookupByFamily("Gameover Zeus");
    expect(fetchMock().mock.calls[1][0]).toBe(
      "/api/lookup/by-family?name=" + encodeURIComponent("Gameover Zeus") + "&offset=0",
    );
  });

  it("lookupByDomain:exclude 有值才拼进查询串", async () => {
    fetchMock().mockResolvedValue({ ok: true, json: async () => body });
    await lookupByDomain("ransom.example.com", { exclude: "ransom.example.com" });
    expect(fetchMock().mock.calls[0][0]).toBe(
      "/api/lookup/by-domain?q=ransom.example.com&offset=0&exclude=ransom.example.com",
    );
    expect(fetchMock().mock.calls[0][1].headers["x-ipradar-client"]).toBe("web");
    // 没传 exclude 时不拼(后端 exclude 缺省 = 不排除任何键)
    await lookupByDomain("ransom.example.com", { offset: 50 });
    expect(fetchMock().mock.calls[1][0]).toBe("/api/lookup/by-domain?q=ransom.example.com&offset=50");
    expect(fetchMock().mock.calls[1][0]).not.toContain("exclude");
    vi.unstubAllGlobals();
  });

  it("429 信封 → 错误对象带 status + retry_after", async () => {
    fetchMock().mockResolvedValue(
      new Response(
        JSON.stringify({ error: { code: "rate_limited", message: "slow down", retry_after: 42 } }),
        { status: 429, headers: { "Content-Type": "application/json" } },
      ),
    );
    const err = await lookupByFamily("Akira").then(() => null, (e: unknown) => e as Error & { retry_after?: number });
    expect((err as unknown as { status: number }).status).toBe(429);
    expect(err?.retry_after).toBe(42);
    vi.unstubAllGlobals();
  });
});
