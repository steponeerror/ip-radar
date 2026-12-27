import { describe, it, expect, vi, beforeEach } from "vitest";

const fetchSpy = vi.fn();
vi.stubGlobal("fetch", fetchSpy);

import { closeRecoveredOpsItems } from "../api";

// #1245 P2-4:fetch 级契约钉住 closeRecoveredOpsItems(URL/method/无 body),
// 真源 = backend/routers/ops.py `POST /api/ops/items/close-recovered` +
// _api_models.py OpsCloseRecoveredOut {checked, closed}。
describe("closeRecoveredOpsItems fetch contract", () => {
  beforeEach(() => {
    fetchSpy.mockReset();
  });

  it("POST /api/ops/items/close-recovered,无 body", async () => {
    fetchSpy.mockResolvedValueOnce(
      new Response(JSON.stringify({ checked: 1, closed: [{ item: "i", source: "s" }] }), { status: 200 }),
    );
    await expect(closeRecoveredOpsItems()).resolves.toEqual({
      checked: 1,
      closed: [{ item: "i", source: "s" }],
    });
    expect(fetchSpy).toHaveBeenCalledTimes(1);
    const [url, init] = fetchSpy.mock.calls[0] as [string, RequestInit];
    expect(url).toBe("/api/ops/items/close-recovered");
    expect(init.method).toBe("POST");
    expect(init.body).toBeUndefined();
  });

  it("非 2xx → 抛错(不吞)", async () => {
    fetchSpy.mockResolvedValueOnce(
      new Response(JSON.stringify({ error: { code: "internal", message: "x" } }), { status: 500 }),
    );
    // 非 2xx 走 throwApiError:信封里的服务器 message 优先于回退文案(不吞)
    await expect(closeRecoveredOpsItems()).rejects.toThrow("x");
  });
});
