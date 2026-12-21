/* #1041:文件哈希行的表格展示(新文件 —— 不往 ResultTable.test.tsx 里加,
   feat/1017-integration 和 feat/678-b1-views 都在那个文件里加了上百行):
   ①恶意哈希行显示结论词,旁边没有数字、页面里没有字符串 "null",标签列出分类芯片;
   ②未查出的哈希行显示「未查出」;
   ③汇总条:哈希行不打分,单列一项,不进低/中置信档;
   ④「展开低置信行」不展开哈希行。 */
import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { screen, within, fireEvent } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { renderWithI18n } from "../../test/i18nTestUtils";
import { ResultTable } from "../ResultTable";
import { SummaryBar } from "../ResultTable";
import { resetLookupKeyCache } from "../lookupKeyCache";
import type { ClassificationAssessment, LookupResult, ObservableResult } from "../../api";

const mf = <T,>(value: T, confidence = 95) => ({
  value, confidence, algorithm: "cascade" as const,
  sources: [{ source: "geo", value, reliability: 0.9, authoritative: true }],
});

const hashGroup: ClassificationAssessment = {
  type: "c2_server", verdict: "malicious", detected: true, confidence: null,
  algorithm: "none", corroborated: true, reporter_total: 1,
  verdict_conflict: false, has_archive: false, malware_names: ["win.vidar"],
  details: [{ source: "threatfox", verdict: "malicious", reliability: 0.8 }],
  sources: [{ source: "threatfox", value: true, reliability: 0.8, authoritative: false }],
};

const hashMalicious: ObservableResult = {
  key: "d41d8cd98f00b204e9800998ecf8427e",
  key_type: "hash",
  raw: "D41D8CD98F00B204E9800998ECF8427E",
  classifications: { c2_server: hashGroup },
  conclusion: "malicious",
  reporting_source_count: 1,
  error: null,
};

const hashNotFound: ObservableResult = {
  ...hashMalicious,
  classifications: {},
  conclusion: "not_found",
  reporting_source_count: 0,
};

// #1667:只有可疑行的哈希(conclusion=suspicious),组 verdict 同词
const hashSuspicious: ObservableResult = {
  ...hashMalicious,
  classifications: { c2_server: { ...hashGroup, verdict: "suspicious",
    corroborated: false } },
  conclusion: "suspicious",
};

const ipHighConf: LookupResult = {
  ip: "8.8.8.8", country: mf("US"), city: mf("Mountain View"), asn: mf(15169),
  as_name: mf("Google"), ip_range: mf("8.8.8.0/24"), is_isp: false,
  classifications: {},
};

const ipLowConf: LookupResult = {
  ...ipHighConf,
  ip: "9.9.9.9",
  country: mf("US", 20), city: mf("X", 20), asn: mf(1, 20),
  as_name: mf("Y", 20), ip_range: mf("9.0.0.0/8", 20),
};

afterEach(() => localStorage.clear());

// 照 ResultTable.test.tsx「keyboard tooltips」组的写法:徽章 tabIndex=0,
// tab 聚焦即开 tooltip;tab 上限同源放宽到 24(行内元素数随行型变)
async function focusBadgeByTab(badge: HTMLElement): Promise<HTMLElement> {
  for (let i = 0; i < 24 && document.activeElement !== badge; i += 1) {
    await userEvent.tab();
  }
  return badge;
}

describe("ResultTable hash conclusion rows (#1041)", () => {
  beforeEach(() => resetLookupKeyCache());

  it("①恶意哈希行:结论词、无数字、悬停说明不含 null、标签列出分类芯片", async () => {
    renderWithI18n(<ResultTable results={[hashMalicious]} />);
    const row = screen.getByText("d41d8cd98f00b204e9800998ecf8427e").closest("tr")!;
    expect(within(row).getByText("Malicious")).toBeInTheDocument();   // 结论词(hashConclusion.malicious)
    // 标签列出分类芯片(isThreatChip:检出就算,不看置信度)
    expect(within(row).getByText("C2")).toBeInTheDocument();
    // 悬停说明(评审 P2-5①:tab 聚焦开 tooltip 后断言原文 —— 含结论词、
    // 举报源数、corroborated,不含 confidence 数字也不含 "null" 字符串)
    const chip = await focusBadgeByTab(within(row).getByText("Malicious"));
    expect(chip).toHaveFocus();
    const popup = await screen.findByText(/^Malicious · 1src · Corroborated$/,
      { selector: "[data-slot='tooltip-content']" });
    expect(popup).toBeVisible();
    expect(popup).toHaveTextContent("Malicious");
    expect(popup).toHaveTextContent("1src");
    expect(popup).toHaveTextContent("Corroborated");
    expect(popup).not.toHaveTextContent("null");
  });

  it("①b只有可疑行的哈希(#1667):顶层「Suspicious」,无置信度数字,举报源数照出", async () => {
    renderWithI18n(<ResultTable results={[hashSuspicious]} />);
    const row = screen.getByText("d41d8cd98f00b204e9800998ecf8427e").closest("tr")!;
    expect(within(row).getByText("Suspicious")).toBeInTheDocument();  // hashConclusion.suspicious
    // 举报源数徽标照出(可疑源也算指控章举报)
    expect(within(row).getByText(/1src/)).toBeInTheDocument();
  });

  it("②未查出的哈希行:显示「Not found」,固定说明在悬停里", async () => {
    renderWithI18n(<ResultTable results={[hashNotFound]} />);
    const row = screen.getByText("d41d8cd98f00b204e9800998ecf8427e").closest("tr")!;
    expect(within(row).getByText("Not found")).toBeInTheDocument();
    // 判定格是可聚焦的 tooltip 触发器(结论牌,不是 '-')
    const chip = within(row).getByText("Not found").closest("span")!;
    expect(chip).toHaveAttribute("tabindex", "0");
    // 悬停说明(评审 P2-5②:tab 聚焦开 tooltip,断言 notFoundNote 原文)
    await focusBadgeByTab(chip);
    const popup = await screen.findByText("No intel source has listed it; that does not mean it is clean.",
      { selector: "[data-slot='tooltip-content']" });
    expect(popup).toBeVisible();
  });

  it("③汇总条:两行哈希 + 一行高置信 IP → 无低置信数,出现不打分一项", () => {
    renderWithI18n(<ResultTable results={[hashMalicious, hashNotFound, ipHighConf]} />);
    expect(screen.getByText(/2 file hash row\(s\) with a conclusion only, no score/)).toBeInTheDocument();
    expect(screen.getByText("1 high conf")).toBeInTheDocument();
    expect(screen.queryByText(/low conf/)).not.toBeInTheDocument();
  });

  it("④展开低置信行:只展开低置信 IP,不展开哈希行", async () => {
    const fetchMock = vi.fn((input: RequestInfo | URL) => {
      const url = String(input);
      if (url.startsWith("/api/lookup?q=")) {
        return Promise.resolve({
          ok: true,
          json: async () => ({
            key: { type: "hash", value: hashMalicious.key, raw: hashMalicious.raw },
            result: hashMalicious,
            related: [],
            resolver: { configured: false, reachable: null },
          }),
        });
      }
      return Promise.resolve({ ok: true, blob: async () => new Blob(["{}"], { type: "application/json" }) });
    });
    vi.stubGlobal("fetch", fetchMock);
    renderWithI18n(<ResultTable results={[ipLowConf, hashMalicious]} />);
    const expand = screen.getByRole("button", { name: /expand low-confidence rows/i });
    fireEvent.click(expand);
    // IP 行展开(IpDetailPanel 的「Threat details」);哈希行不展开(没有第二个详情面板)
    expect(await screen.findByText("Threat details")).toBeInTheDocument();
    expect(screen.queryByText("Intel evidence")).not.toBeInTheDocument();
    vi.unstubAllGlobals();
  });
});

// 修批 1:零证据的域名/URL 行(classifications 空、无 conclusion)不是哈希行 ——
// 照旧计入低置信(F1a 产品口径:零证据的非 IP 行计入低置信),汇总条文字、
// 「展开低置信行」都不把它当哈希行。lowestConfidence 只认 conclusion 键。
describe("修批 1:零证据的域名 / URL 行(#1041)", () => {
  const obsDomain: ObservableResult = {
    key: "evil.com", key_type: "domain", raw: "EVIL.com.",
    classifications: {}, error: null,
  };
  const obsUrl: ObservableResult = {
    key: "http://cdn.example.net/a.js", key_type: "url", raw: "HTTP://Cdn.Example.NET/a.js",
    classifications: {}, error: null,
  };

  it("汇总条:零证据域名 + 零证据 URL 计入低置信,哈希行单列不打分项", () => {
    renderWithI18n(<SummaryBar results={[obsDomain, obsUrl, hashNotFound]} />);
    expect(screen.getByText("2 low conf")).toBeInTheDocument();
    expect(screen.getByText(/1 file hash row\(s\) with a conclusion only, no score/)).toBeInTheDocument();
    expect(screen.queryByText(/high conf/)).not.toBeInTheDocument();
  });

  it("展开低置信行:零证据域名行被展开,哈希行不展开", async () => {
    const fetchMock = vi.fn((input: RequestInfo | URL) => {
      const url = String(input);
      if (url.startsWith("/api/lookup?q=")) {
        return Promise.resolve({
          ok: true,
          json: async () => ({
            key: { type: "domain", value: obsDomain.key, raw: obsDomain.raw },
            result: obsDomain,
            related: [],
            resolver: { configured: false, reachable: null },
          }),
        });
      }
      return Promise.resolve({ ok: true, blob: async () => new Blob(["{}"], { type: "application/json" }) });
    });
    vi.stubGlobal("fetch", fetchMock);
    renderWithI18n(<ResultTable results={[obsDomain, hashNotFound]} />);
    fireEvent.click(screen.getByRole("button", { name: /expand low-confidence rows/i }));
    // 域名行展开(详情面板出现);哈希行不展开(面板只有一个)
    expect(await screen.findByText("Intel evidence")).toBeInTheDocument();
    expect(screen.getAllByText("Intel evidence")).toHaveLength(1);
    vi.unstubAllGlobals();
  });
});

describe("SummaryBar hash rows (#1041)", () => {
  it("纯哈希批:只出不打分一项,不进任何置信档,不冒充 allHigh", () => {
    renderWithI18n(<SummaryBar results={[hashMalicious, hashMalicious]} />);
    expect(screen.getByText(/2 file hash row\(s\) with a conclusion only, no score/)).toBeInTheDocument();
    expect(screen.queryByText(/high conf/)).not.toBeInTheDocument();
    expect(screen.queryByText(/low conf/)).not.toBeInTheDocument();
  });
});

// ── 哈希留档(#1045 H4):表格侧(未展开)不显示留档;展开后详情面板显示 ──

describe("ResultTable hash retention (#1045)", () => {
  beforeEach(() => resetLookupKeyCache());

  it("带留档行的哈希结果:表格行不出现 Retained,展开后出现", async () => {
    const groupRetained: ClassificationAssessment = {
      ...hashGroup,
      details: [
        ...hashGroup.details,
        { source: "threatfox", verdict: "malicious", reliability: 0.8,
          extra: { retention: { retained: true, first_seen: null,
                                last_listed: "2026-12-11T04:10:00Z", rounds_listed: 1, over_5y: true } } },
      ],
    };
    const row: ObservableResult = { ...hashMalicious, classifications: { c2_server: groupRetained } };
    renderWithI18n(<ResultTable results={[row]} />);
    const tr = screen.getByText("d41d8cd98f00b204e9800998ecf8427e").closest("tr")!;
    expect(within(tr).queryByText("Retained")).not.toBeInTheDocument();
    fireEvent.click(screen.getByText("d41d8cd98f00b204e9800998ecf8427e"));
    expect(await screen.findByText("Retained")).toBeInTheDocument();
  });
});
