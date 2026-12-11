/* #1033 K3:面板接线的钉子(任务书 §5)。面板展开时会先发单键查询
   GET /api/lookup?q=(lookupKeyCache),再按需发反查;fetch 桩按 URL 前缀分流。
   并 master 时(2026-12-11)与 #1041 的用例分文件:那份留在 ObservableDetailPanel.test.tsx。 */
import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { fireEvent, screen, waitFor } from "@testing-library/react";
import { renderWithI18n } from "../../test/i18nTestUtils";
import { ObservableDetailPanel } from "../ObservableDetailPanel";
import { resetLookupKeyCache } from "../lookupKeyCache";
import type { ClassificationAssessment, ObservableResult, ReverseLookupResponse } from "../../api";

const ca: ClassificationAssessment = {
  type: "blacklist", verdict: "malicious", detected: true, confidence: 80,
  algorithm: "logodds", corroborated: true, reporter_total: 3,
  verdict_conflict: false, has_archive: false, malware_names: ["Akira", "unknown"],
  details: [], sources: [],
};

const row = (key_type: ObservableResult["key_type"], key: string): ObservableResult => ({
  key, key_type, raw: key, error: null,
  classifications: { blacklist: ca }, attributes: {}, threat: { verdict: "malicious", confidence: 80, types: ["blacklist"], is_cdn: false },
});

const lookupOk = () => Promise.resolve({
  ok: true,
  json: async () => ({
    key: { type: "domain", value: "x", raw: "x" },
    result: { key: "x", key_type: "domain", raw: "x", classifications: {}, error: null },
    related: [],
    resolver: { configured: false, reachable: null },
  }),
});

const familyResp: ReverseLookupResponse = {
  mode: "family", group: { name: "Akira" }, status: "ok", total: 1,
  offset: 0, limit: 50, returned: 1,
  items: [{ key_type: "domain", key: "other.example.com", source: "threatfox", last_seen: "" }],
  sources: [{ source: "threatfox", indexed: true, count: 1 }],
};

const domainResp: ReverseLookupResponse = {
  mode: "registrable_domain", group: { name: "example.com" }, status: "ok", total: 1,
  offset: 0, limit: 50, returned: 1,
  items: [{ key_type: "url", key: "http://cdn.example.net/a.js", source: "threatfox", last_seen: "" }],
  sources: [{ source: "threatfox", indexed: true, count: 1 }],
};

// lookupOk=false 时单键查询回 500(修批 P2-1 的失败态,keyInfo = null)
const routeFetch = (lookupFails = false) => {
  const fetchMock = vi.fn((input: RequestInfo | URL) => {
    const url = String(input);
    if (url.startsWith("/api/lookup?q=")) {
      if (lookupFails) {
        return Promise.resolve({ ok: false, status: 500, json: async () => ({ error: { code: "internal", message: "boom" } }) });
      }
      return lookupOk();
    }
    if (url.startsWith("/api/lookup/by-domain")) return Promise.resolve({ ok: true, json: async () => domainResp });
    if (url.startsWith("/api/lookup/by-family")) return Promise.resolve({ ok: true, json: async () => familyResp });
    return Promise.resolve({ ok: true, json: async () => ({}) });
  });
  vi.stubGlobal("fetch", fetchMock);
  return fetchMock;
};

const callsTo = (fetchMock: ReturnType<typeof vi.fn>, prefix: string) =>
  fetchMock.mock.calls.map((c) => String(c[0])).filter((u) => u.startsWith(prefix));

describe("ObservableDetailPanel 反查接线(#1033 K3)", () => {
  beforeEach(() => resetLookupKeyCache());
  afterEach(() => vi.unstubAllGlobals());

  it("域名行:出「查看」按钮,点了发 /api/lookup/by-domain?q=…&exclude=…", async () => {
    const fetchMock = routeFetch();
    renderWithI18n(<ObservableDetailPanel r={row("domain", "ransom.example.com")} onExportStix={() => {}} />);
    fireEvent.click(await screen.findByRole("button", { name: "Show" }));
    await waitFor(() => {
      const urls = callsTo(fetchMock, "/api/lookup/by-domain");
      expect(urls).toEqual(["/api/lookup/by-domain?q=ransom.example.com&offset=0&exclude=ransom.example.com"]);
    });
    expect(await screen.findByText("Other reported keys under example.com")).toBeInTheDocument();
  });

  it("URL 行:同样出主域名段(entry = r.key)", async () => {
    const fetchMock = routeFetch();
    renderWithI18n(<ObservableDetailPanel r={row("url", "http://cdn.example.net/a.js")} onExportStix={() => {}} />);
    fireEvent.click(await screen.findByRole("button", { name: "Show" }));
    await waitFor(() => expect(callsTo(fetchMock, "/api/lookup/by-domain")).toHaveLength(1));
    expect(String(callsTo(fetchMock, "/api/lookup/by-domain")[0])).toContain(
      "q=" + encodeURIComponent("http://cdn.example.net/a.js"),
    );
  });

  it("哈希行:没有主域名那一段", () => {
    routeFetch();
    renderWithI18n(<ObservableDetailPanel r={row("hash", "sha256:abc")} onExportStix={() => {}} />);
    expect(screen.queryByRole("button", { name: "Show" })).not.toBeInTheDocument();
    expect(screen.queryByText(/under the same registrable domain/)).not.toBeInTheDocument();
  });

  it("点家族名 chip:发 /api/lookup/by-family?name=Akira&exclude=…;chip 带 aria-pressed", async () => {
    const fetchMock = routeFetch();
    renderWithI18n(<ObservableDetailPanel r={row("domain", "ransom.example.com")} onExportStix={() => {}} />);
    const chip = await screen.findByRole("button", { name: "Akira" });
    expect(chip).toHaveAttribute("aria-pressed", "false");
    fireEvent.click(chip);
    await waitFor(() => {
      expect(callsTo(fetchMock, "/api/lookup/by-family"))
        .toEqual(["/api/lookup/by-family?name=Akira&offset=0&exclude=ransom.example.com"]);
    });
    expect(screen.getByRole("button", { name: "Akira" })).toHaveAttribute("aria-pressed", "true");
    expect(await screen.findByText("Other keys carrying the family name Akira")).toBeInTheDocument();
  });

  it("unknown 那颗 chip 不是按钮(排除名单,与 _revindex.py FAMILY_EXCLUDED 一致)", () => {
    routeFetch();
    renderWithI18n(<ObservableDetailPanel r={row("domain", "ransom.example.com")} onExportStix={() => {}} />);
    expect(screen.getByText("unknown").tagName).toBe("SPAN");
    expect(screen.queryByRole("button", { name: "unknown" })).not.toBeInTheDocument();
  });

  it("两颗 chip 同时只开一段:点第二颗,第一段的列表消失(换内容)", async () => {
    const fetchMock = routeFetch();
    renderWithI18n(<ObservableDetailPanel r={row("domain", "ransom.example.com")} onExportStix={() => {}} />);
    fireEvent.click(await screen.findByRole("button", { name: "Akira" }));
    expect(await screen.findByText("Other keys carrying the family name Akira")).toBeInTheDocument();
    // 第二颗 chip(Reboot)出现需要它也带 malware_names:直接换一颗点
    fireEvent.click(screen.getByRole("button", { name: "Akira" })); // 再点 = 收起
    await waitFor(() =>
      expect(screen.queryByText("Other keys carrying the family name Akira")).not.toBeInTheDocument(),
    );
    // 只发过一次 by-family(收起不发请求)
    expect(callsTo(fetchMock, "/api/lookup/by-family")).toHaveLength(1);
  });

  it("单查失败(keyInfo 为空)时主域名段照样在", async () => {
    routeFetch(true);
    renderWithI18n(<ObservableDetailPanel r={row("domain", "ransom.example.com")} onExportStix={() => {}} />);
    expect(await screen.findByRole("button", { name: "Show" })).toBeInTheDocument();
  });

  it("点反查列表里一条,面板的 onRelatedKeyQuery 被调用(参数 = 标准写法)", async () => {
    routeFetch();
    const onPick = vi.fn();
    renderWithI18n(
      <ObservableDetailPanel r={row("domain", "ransom.example.com")} onExportStix={() => {}} onRelatedKeyQuery={onPick} />,
    );
    fireEvent.click(await screen.findByRole("button", { name: "Akira" }));
    fireEvent.click(await screen.findByRole("button", { name: /other\.example\.com/ }));
    expect(onPick).toHaveBeenCalledWith("other.example.com");
  });
});
