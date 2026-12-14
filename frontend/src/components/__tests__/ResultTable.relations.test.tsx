import { describe, it, expect, vi, afterEach } from "vitest";
import { fireEvent, screen, waitFor } from "@testing-library/react";
import { renderWithI18n } from "../../test/i18nTestUtils";
import { ResultTable } from "../ResultTable";
import { resetRelatedCache } from "../relatedCache";
import { setReverseCooldown } from "../reverseLookup";
import type { LookupResult } from "../../api";

// #1055 R3:结果表 → IpDetailPanel → RelationsSection 端到端接线钉子。
// 另起文件,不往 ResultTable.test.tsx 里塞(旧「关联项」用例不动)。

const mf = <T,>(value: T, confidence = 95) => ({
  value, confidence, algorithm: "cascade" as const,
  sources: [{ source: "geo", value, reliability: 0.9, authoritative: true }],
});

const row: LookupResult = {
  ip: "203.0.113.10", country: mf("US"), city: mf("Anytown"), asn: mf(64500),
  as_name: mf("Example Net"), ip_range: mf("203.0.113.0/24"),
  is_isp: false, classifications: {},
};

afterEach(() => {
  vi.unstubAllGlobals();
  setReverseCooldown(0);
  resetRelatedCache();
  localStorage.clear();
});

describe("ResultTable relations wiring (#1055)", () => {
  it("展开 IP 行发出 /api/lookup/related?q=<ip>;点关系条目触发 onRelatedKeyQuery(target.value)", async () => {
    const onPick = vi.fn();
    const fetchMock = vi.fn((input: RequestInfo | URL) => {
      const url = String(input);
      if (url.startsWith("/api/lookup/related")) {
        return Promise.resolve({ ok: true, json: async () => ({
          key: { type: "ipv4", value: "203.0.113.10", raw: "203.0.113.10" },
          groups: [{
            kind: "urls-at", status: "ok", source_kind: "revindex",
            total: 1, offset: 0, limit: 20, returned: 1,
            items: [{
              direction: "in", relation: "hosted-on", source: "urlhaus",
              target: { type: "url", value: "http://x/stage2.bin" },
            }],
          }],
        }) });
      }
      return Promise.resolve({ ok: true, blob: async () => new Blob(["{}"], { type: "application/json" }) });
    });
    vi.stubGlobal("fetch", fetchMock);
    renderWithI18n(<ResultTable results={[row]} onRelatedKeyQuery={onPick} />);
    fireEvent.click(screen.getByText("203.0.113.10").closest("tr")!);
    expect(await screen.findByText("Relations")).toBeInTheDocument();
    await waitFor(() =>
      expect(fetchMock.mock.calls.some((c) => String(c[0]) === "/api/lookup/related?q=203.0.113.10")).toBe(true),
    );
    fireEvent.click(await screen.findByRole("button", { name: /http:\/\/x\/stage2\.bin/ }));
    expect(onPick).toHaveBeenCalledWith("http://x/stage2.bin");
  });
});
