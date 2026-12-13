import { fetchMock, installFetchMock } from "../test/fetchMock";
import { describe, it, expect, beforeEach } from "vitest";
import { lookupRelated, type RelatedLookupResponse } from "../api";

// #1055 R3:关系端点请求函数的契约钉子(形状照 backend/ipdb/_api_models.py
// RelatedLookupOut)。概览禁带 offset/limit(后端 400);翻页显式 limit=20
// (不传时后端匿名默认回 50);编码口径 = encodeURIComponent 原串(空格
// 不变成 "+",与 lookupKey / reverseUrl 同一口径)。
describe("related lookup api", () => {
  beforeEach(() => {
    installFetchMock();
  });

  const body: RelatedLookupResponse = {
    key: { type: "ipv4", value: "1.2.3.4", raw: "1.2.3.4" },
    groups: [],
  };

  it("概览:URL 只带 q,不带 offset/limit,带演示守卫头;空格/特殊字符走 encodeURIComponent(不变成 +)", async () => {
    fetchMock().mockResolvedValue({ ok: true, json: async () => body });
    const r = await lookupRelated("1.2.3.4");
    expect(r.key.value).toBe("1.2.3.4");
    const url0 = String(fetchMock().mock.calls[0][0]);
    expect(url0).toBe("/api/lookup/related?q=1.2.3.4");
    expect(url0).not.toContain("offset");
    expect(url0).not.toContain("limit");
    expect(fetchMock().mock.calls[0][1].headers["x-ipradar-client"]).toBe("web");

    await lookupRelated("bad ip/x?y");
    const url1 = String(fetchMock().mock.calls[1][0]);
    expect(url1).toBe("/api/lookup/related?q=" + encodeURIComponent("bad ip/x?y"));
    expect(url1).not.toContain("+");
  });

  it("翻页:kind/offset/limit 定义了才拼;显式 limit=20", async () => {
    fetchMock().mockResolvedValue({ ok: true, json: async () => body });
    await lookupRelated("1.2.3.4", { kind: "urls-at", offset: 20, limit: 20 });
    expect(String(fetchMock().mock.calls[0][0])).toBe(
      "/api/lookup/related?q=1.2.3.4&kind=urls-at&offset=20&limit=20",
    );
    // 只带 kind:概览语义,不拼 offset/limit
    await lookupRelated("1.2.3.4", { kind: "resolved-by" });
    expect(String(fetchMock().mock.calls[1][0])).toBe(
      "/api/lookup/related?q=1.2.3.4&kind=resolved-by",
    );
  });

  it("无 kind 或空 kind:翻页参数不上 URL,只带 q(评审 R3 P2-1)", async () => {
    fetchMock().mockResolvedValue({ ok: true, json: async () => body });
    // 完全不传 kind
    await lookupRelated("1.2.3.4", { offset: 20, limit: 20 });
    expect(String(fetchMock().mock.calls[0][0])).toBe("/api/lookup/related?q=1.2.3.4");
    // 空 kind:同概览语义
    await lookupRelated("1.2.3.4", { kind: "", offset: 20, limit: 20 });
    const url = String(fetchMock().mock.calls[1][0]);
    expect(url).toBe("/api/lookup/related?q=1.2.3.4");
    expect(url).not.toContain("kind=");
    expect(url).not.toContain("offset=");
    expect(url).not.toContain("limit=");
  });

  it("429 信封 → 错误对象带 status + retry_after", async () => {
    fetchMock().mockResolvedValue(
      new Response(
        JSON.stringify({ error: { code: "rate_limited", message: "slow down", retry_after: 42 } }),
        { status: 429, headers: { "Content-Type": "application/json" } },
      ),
    );
    const err = await lookupRelated("1.2.3.4").then(
      () => null,
      (e: unknown) => e as Error & { retry_after?: number },
    );
    expect((err as unknown as { status: number }).status).toBe(429);
    expect(err?.retry_after).toBe(42);
  });
});
