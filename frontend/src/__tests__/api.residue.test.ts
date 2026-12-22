import { describe, it, expect, vi, beforeEach } from "vitest";

const fetchSpy = vi.fn();
vi.stubGlobal("fetch", fetchSpy);

import { getResidue, purgeResidue } from "../api";

// #1799 单元 2 评审 P1-3:fetch 级契约钉住残留两接口——apply:true 请求体、
// URL 编码(源名是文件名,可带空格等)、POST 方法与 getResidue 的 URL。
// 组件级测试经 vi.mock("../../api") 打桩,api.ts 内部写错不会红,由本文件钉。
describe("residue API fetch contract", () => {
  beforeEach(() => {
    fetchSpy.mockReset();
  });

  it("getResidue → GET /api/sources/residue", async () => {
    fetchSpy.mockResolvedValueOnce(
      new Response(JSON.stringify({ enabled: true, residue: [] }), { status: 200 }),
    );
    await expect(getResidue()).resolves.toEqual({ enabled: true, residue: [] });
    const [url, init] = fetchSpy.mock.calls[0] as [string, RequestInit | undefined];
    expect(url).toBe("/api/sources/residue");
    expect(init).toBeUndefined();
  });

  it("purgeResidue(name, true) → POST,请求体 {\"apply\":true},源名 URL 编码", async () => {
    fetchSpy.mockResolvedValueOnce(
      new Response(JSON.stringify({ name: "a b.csv", applied: true, entries: [], total_bytes: 0 }), { status: 200 }),
    );
    await purgeResidue("a b.csv", true);
    expect(fetchSpy).toHaveBeenCalledTimes(1);
    const [url, init] = fetchSpy.mock.calls[0] as [string, RequestInit];
    expect(url).toBe(`/api/sources/residue/${encodeURIComponent("a b.csv")}/purge`);
    expect(url).toBe("/api/sources/residue/a%20b.csv/purge");
    expect(init.method).toBe("POST");
    expect(init.body).toBe('{"apply":true}');
  });

  it("purgeResidue(name, false) → 请求体 {\"apply\":false}(dry-run 形态)", async () => {
    fetchSpy.mockResolvedValueOnce(
      new Response(JSON.stringify({ name: "x", applied: false, entries: [], total_bytes: 0 }), { status: 200 }),
    );
    await purgeResidue("x", false);
    const [, init] = fetchSpy.mock.calls[0] as [string, RequestInit];
    expect(init.body).toBe('{"apply":false}');
  });

  it("非 2xx → 抛错(不吞)", async () => {
    fetchSpy.mockResolvedValueOnce(
      new Response(JSON.stringify({ error: { code: "conflict", message: "still registered" } }), { status: 409 }),
    );
    await expect(purgeResidue("x", true)).rejects.toThrow("still registered");
  });
});
