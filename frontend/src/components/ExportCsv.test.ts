import { describe, it, expect } from "vitest";
import type { LookupResult, ObservableResult } from "../api";
import { buildCsvContent, CSV_HEADER, CSV_HEADER_WITH_TYPE } from "./csvExport";

const sampleResult: LookupResult = {
  ip: "1.2.3.4",
  country: { value: "中国", confidence: 100, algorithm: "authority", sources: [] },
  city: { value: "北京", confidence: 100, algorithm: "authority", sources: [] },
  asn: { value: 12345, confidence: 100, algorithm: "authority", sources: [] },
  as_name: { value: "测试ISP", confidence: 100, algorithm: "authority", sources: [] },
  ip_range: { value: "1.2.3.0/24", confidence: 100, algorithm: "authority", sources: [] },
  is_isp: false,
  classifications: {},
};

describe("buildCsvContent", () => {
  it("begins with a UTF-8 BOM so Excel detects the encoding instead of garbling CJK", () => {
    const content = buildCsvContent([sampleResult]);
    expect(content.charCodeAt(0)).toBe(0xfeff);
  });

  it("escapes fields containing a comma or quote (RFC 4180 quoting)", () => {
    const r: LookupResult = {
      ...sampleResult,
      country: { value: "US, Test", confidence: 100, algorithm: "authority", sources: [] },
      as_name: { value: 'Acme "Q" Corp', confidence: 100, algorithm: "authority", sources: [] },
    };
    const content = buildCsvContent([r]);
    expect(content).toContain('"US, Test(100)"');
    expect(content).toContain('"Acme ""Q"" Corp(100)"');
  });
});

// ── #678 切法一 F1a:混合批 CSV(cut1/api-contract.md §2)──
const obsSample: ObservableResult = {
  key: "evil.com",
  key_type: "domain",
  raw: "evil.com",
  classifications: {},
  error: null,
};

describe("buildCsvContent (#678 切法一 F1a)", () => {
  it("纯 IP 批:头与 master 字节一致(无 type 列)", () => {
    const content = buildCsvContent([sampleResult]);
    expect(content.slice(1).startsWith(CSV_HEADER)).toBe(true);
    expect(content).not.toContain("ip,type,");
  });

  it("混合批:头带 type 列;IP 行 type 字段留空,非 IP 行第 2 列 key_type", () => {
    const content = buildCsvContent([sampleResult, obsSample]);
    expect(content.slice(1).startsWith(CSV_HEADER_WITH_TYPE)).toBe(true);
    expect(content).toContain("\n,1.2.3.4,");           // IP 行前导空 type 字段
    expect(content).toContain("\nevil.com,domain,,,,false,clean,");   // 规范键 + key_type + IP 专属列留空
  });
});
