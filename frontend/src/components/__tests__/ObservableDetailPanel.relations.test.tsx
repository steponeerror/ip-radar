/* #1103 R4:非 IP 面板接入共用「关系」段的接线钉子。域名 / URL / 哈希行
   各一条:挂载发 GET /api/lookup/related?q=<r.key>(URL 行 encode 后出现在
   请求 URL 里)、段色条随 kind(detailBlockSection 产物)、点击条目透传
   onRelatedKeyQuery;哈希行按后端适用序只有 family 组,解析 / 主域类组不出现。
   不 patch 私有符号:全部经 fetch 桩 / props / DOM 断言(测接口面)。 */
import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { fireEvent, screen, waitFor } from "@testing-library/react";
import { renderWithI18n } from "../../test/i18nTestUtils";
import { ObservableDetailPanel } from "../ObservableDetailPanel";
import { resetLookupKeyCache } from "../lookupKeyCache";
import { resetRelatedCache } from "../relatedCache";
import type { ObservableResult, RelatedLookupResponse } from "../../api";

const domainRow: ObservableResult = {
  key: "ransom.example.com", key_type: "domain", raw: "Ransom.Example.COM.",
  classifications: {}, error: null,
};
const urlRow: ObservableResult = {
  key: "http://cdn.example.net/a.js", key_type: "url", raw: "http://cdn.example.net/a.js",
  classifications: {}, error: null,
};
const hashRow: ObservableResult = {
  key: "d41d8cd98f00b204e9800998ecf8427e", key_type: "hash", raw: "d41d8cd98f00b204e9800998ecf8427e",
  classifications: {}, error: null,
};

const subdomainOfRelated: RelatedLookupResponse = {
  key: { type: "domain", value: domainRow.key, raw: domainRow.raw },
  groups: [{
    kind: "subdomain-of", status: "ok", source_kind: "derived",
    total: 1, offset: 0, limit: 20, returned: 1,
    items: [{ direction: "out", relation: "subdomain-of", source: "psl",
      target: { type: "domain", value: "example.com" } }],
  }],
};

const familyRelated: RelatedLookupResponse = {
  key: { type: "hash", value: hashRow.key, raw: hashRow.raw },
  groups: [{
    kind: "family", status: "ok", source_kind: "revindex",
    total: 1, offset: 0, limit: 20, returned: 1,
    items: [{ direction: "in", relation: "same-family", source: "threatfox",
      target: { type: "domain", value: "win.vidar.sample" } }],
  }],
};

// 单键查询桩共用一份(接线用例只钉关系段;证据 / 解析记录另有专门用例)。
function stubPanelFetch(related: RelatedLookupResponse) {
  return vi.fn((input: RequestInfo | URL) => {
    const url = String(input);
    if (url.startsWith("/api/lookup?q=")) {
      return Promise.resolve({
        ok: true,
        json: async () => ({
          key: { type: "domain", value: "x", raw: "x" },
          result: { key: "x", key_type: "domain", raw: "x", classifications: {}, error: null },
          related: [],
          resolver: { configured: false, reachable: null },
        }),
      });
    }
    if (url.startsWith("/api/lookup/related")) {
      return Promise.resolve({ ok: true, json: async () => related });
    }
    return Promise.resolve({ ok: true, json: async () => ({}) });
  });
}

beforeEach(() => { resetLookupKeyCache(); resetRelatedCache(); });
afterEach(() => vi.unstubAllGlobals());

describe("ObservableDetailPanel relations wiring (#1103 R4)", () => {
  it("域名行:挂载发 /api/lookup/related?q=<规范键>;Relations 标题与 domainUrl 色条;点条目透传 onRelatedKeyQuery", async () => {
    const onPick = vi.fn();
    const fetchMock = stubPanelFetch(subdomainOfRelated);
    vi.stubGlobal("fetch", fetchMock);
    renderWithI18n(
      <ObservableDetailPanel r={domainRow} onExportStix={() => {}} onRelatedKeyQuery={onPick} />,
    );
    expect(await screen.findByText("Relations")).toBeInTheDocument();
    await waitFor(() =>
      expect(fetchMock.mock.calls.some((c) => String(c[0]) === "/api/lookup/related?q=ransom.example.com")).toBe(true),
    );
    // 色条 = domainUrl(detailBlockSection 产物;变异锚点:kind 恒 "ip" 本条红)
    const section = screen.getByText("Relations").closest("section")!;
    expect(section.className).toContain("from-(--kind-domain)");
    fireEvent.click(await screen.findByRole("button", { name: /example\.com/ }));
    expect(onPick).toHaveBeenCalledWith("example.com");
  });

  it("URL 行:queryKey = 完整 URL,encode 后出现在请求 URL 里;色条同 domainUrl", async () => {
    const fetchMock = stubPanelFetch(subdomainOfRelated);
    vi.stubGlobal("fetch", fetchMock);
    renderWithI18n(
      <ObservableDetailPanel r={urlRow} onExportStix={() => {}} />,
    );
    expect(await screen.findByText("Relations")).toBeInTheDocument();
    await waitFor(() =>
      expect(fetchMock.mock.calls.some(
        (c) => String(c[0]) === `/api/lookup/related?q=${encodeURIComponent(urlRow.key)}`,
      )).toBe(true),
    );
    expect(screen.getByText("Relations").closest("section")!.className).toContain("from-(--kind-domain)");
    // 无 handler:条目是纯文本,不是按钮(旧段 P2-4 语义由 RelationsSection 兑现)
    expect(await screen.findByText(/example\.com/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /example\.com/ })).not.toBeInTheDocument();
  });

  it("哈希行:桩回 family 单组;解析 / 主域类组不出现(后端适用序决定,前端照渲染);色条 = hash", async () => {
    const fetchMock = stubPanelFetch(familyRelated);
    vi.stubGlobal("fetch", fetchMock);
    renderWithI18n(
      <ObservableDetailPanel r={hashRow} onExportStix={() => {}} />,
    );
    expect(await screen.findByText("Relations")).toBeInTheDocument();
    await waitFor(() =>
      expect(fetchMock.mock.calls.some(
        (c) => String(c[0]) === `/api/lookup/related?q=${encodeURIComponent(hashRow.key)}`,
      )).toBe(true),
    );
    expect(screen.getByText(/Objects in the same family/)).toBeInTheDocument();
    // 适用序之外的组不出现:domain 才有的「所属主域名」组标题不出现在哈希面板
    expect(screen.queryByText("Registrable domain")).not.toBeInTheDocument();
    expect(screen.getByText("Relations").closest("section")!.className).toContain("from-(--kind-hash)");
  });
});
