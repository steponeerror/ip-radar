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

  // F1a 评审 P2③:带证据非 IP 行逐列对齐——头列数 = buildObservableCsvRow
  // 产出字段数,且语义位置抽查(verdict 列名对上行的 verdict 值)。旧用例只钉
  // 前 7 列字面量,第 8 列后的错位不红。
  it("混合批:带证据非 IP 行逐列对齐(头列数 = 行字段数;verdict 列名值对位)", () => {
    const evidenced: ObservableResult = {
      ...obsSample,
      classifications: {
        blacklist: {
          type: "blacklist", verdict: "malicious", detected: true, confidence: 80,
          algorithm: "logodds", corroborated: true, reporter_total: 3,
          verdict_conflict: false, has_archive: false, malware_names: ["Family.X"],
          detail_families: ["family.x"], detail_first_seen: "2026-01-01", detail_last_seen: "2026-02-02",
          details: [{ source: "spamhaus", verdict: "malicious", reliability: 0.9 }],
          sources: [{ source: "spamhaus", value: "evil.com", reliability: 0.9, authoritative: true }],
        },
      },
    };
    const lines = buildCsvContent([sampleResult, evidenced]).slice(1).split("\n");
    const headerCols = lines[0].split(",");
    const obsFields = lines.find((l) => l.startsWith("evil.com"))!.split(",");
    expect(obsFields.length).toBe(headerCols.length);
    const verdictIdx = headerCols.indexOf("verdict");
    expect(obsFields[verdictIdx]).toBe("malicious");
    const confIdx = headerCols.indexOf("verdict_confidence");
    expect(obsFields[confIdx]).toBe("80");
    const tagsIdx = headerCols.indexOf("threat_tags");
    expect(obsFields[tagsIdx]).toContain("Blacklist");
  });
});
