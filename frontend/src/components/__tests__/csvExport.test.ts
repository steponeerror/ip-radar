import { describe, it, expect } from "vitest";
import { aggregateThreatDepth, buildCsvContent, buildCsvRow, buildObservableCsvRow, CSV_HEADER, CSV_HEADER_WITH_TYPE } from "../csvExport";
import type { LookupResult, ObservableResult } from "../../api";

const mf = (value: string) => ({
  value, confidence: 95, algorithm: "cascade" as const,
  sources: [{ source: "geo", value, reliability: 0.9, authoritative: true }],
});

const r: LookupResult = {
  ip: "8.8.8.8", country: mf("US"), city: mf("Mountain View"), asn: mf("15169"), as_name: mf("Google"),
  ip_range: mf("8.8.8.0/24"), is_isp: true,
  classifications: {
    c2_server: {
      type: "c2_server", verdict: "malicious", detected: true, confidence: 92,
      algorithm: "corroboration", corroborated: true, reporter_total: 3,
      // spec 2026-09-06: conflict 只在 benign×指控真对立时为真 — benign 明细在场驱动
      verdict_conflict: true, has_archive: false, malware_names: ["win.vidar"],
      details: [
        { source: "otx", verdict: "malicious", reliability: 0.9 },
        { source: "threatfox", verdict: "suspicious", reliability: 0.73 },
        { source: "vouch", verdict: "benign", reliability: 0.6 },
      ],
      sources: [],
    },
  },
  attributes: { is_proxy: [{ source: "ip2proxy", value: true, native_type: "PUB" }] },
};

describe("aggregateThreatDepth", () => {
  it("sums reporter_total, flags conflict/corroborated, unions malware", () => {
    const a = aggregateThreatDepth(r);
    expect(a.reporter_total).toBe(3);
    expect(a.verdict_conflict).toBe(true);
    expect(a.corroborated).toBe(true);
    expect(a.malware_names).toEqual(["win.vidar"]);
  });
  it("top_reliability = max reliability among the dominant-verdict details", () => {
    expect(aggregateThreatDepth(r).top_reliability).toBe(0.9);
  });
  it("header has 29 columns ending with detail_families,org_name", () => {
    const cols = CSV_HEADER.trimEnd().split(",");
    expect(cols).toHaveLength(29);
    expect(cols.slice(-2)).toEqual(["detail_families", "org_name"]);
  });
  // #1652:混合批表头 = 纯 IP 表头 + type(第 2 列)+ popular_host(尾列);
  // 纯 IP 表头一字节不动(纯 IP 批字节不变契约)。
  it("CSV_HEADER_WITH_TYPE has 31 columns ending with org_name,popular_host (#1652)", () => {
    const cols = CSV_HEADER_WITH_TYPE.trimEnd().split(",");
    expect(cols).toHaveLength(31);
    expect(cols[1]).toBe("type");
    expect(cols.slice(-2)).toEqual(["org_name", "popular_host"]);
    // 去掉 type 与 popular_host 两列后逐列等于纯 IP 表头(单一来源派生)
    expect([cols[0], ...cols.slice(2, -1)]).toEqual(CSV_HEADER.trimEnd().split(","));
  });
  it("org_name column reads the merged registry name; absent (old payload) keeps the empty column (#949 票 3)", () => {
    // 胜出值 + 置信度合并一格(同 as_name/city 口径)
    const named: LookupResult = { ...r, org_name: mf("Example Telecom BV") };
    const cols = buildCsvRow(named).split(",");
    expect(cols).toHaveLength(29);
    expect(cols[28]).toBe("Example Telecom BV(95)");
    // 首行为空值时列仍在:旧载荷无 org_name → 空串占位,列数不变
    const legacy = buildCsvRow(r).split(",");
    expect(legacy).toHaveLength(29);
    expect(legacy[28]).toBe("");
  });
  it("org_name containing a comma survives a real CSV parse (S-7, ARIN-style names)", () => {
    // 现有用例用 split(","),对带引号的值不适用——本条用 RFC4180 解析器断言
    const parseCsvLine = (line: string): string[] => {
      const out: string[] = [];
      let cur = "";
      let inQ = false;
      for (let i = 0; i < line.length; i++) {
        const ch = line[i];
        if (inQ) {
          if (ch === '"') {
            if (line[i + 1] === '"') { cur += '"'; i++; } else inQ = false;
          } else cur += ch;
        } else if (ch === '"') inQ = true;
        else if (ch === ",") { out.push(cur); cur = ""; }
        else cur += ch;
      }
      out.push(cur);
      return out;
    };
    const named: LookupResult = { ...r, org_name: mf("Amazon.com, Inc.") };
    const cols = parseCsvLine(buildCsvRow(named));
    expect(cols).toHaveLength(29);
    expect(cols[28]).toBe("Amazon.com, Inc.(95)");
  });
  it("first_seen/last_seen read the backend summary keys, not per-source details (详情增量票 4)", () => {
    // 变异钉子:details 带旧字典序日期、汇总键在场 → 只认汇总键;
    // 汇总键被改成逐源字典序则本条红(CSV 仍读逐源)
    const timed: LookupResult = {
      ...r,
      classifications: {
        spam: {
          type: "spam", verdict: "informational", detected: true, confidence: 50,
          algorithm: "corroboration", corroborated: false, reporter_total: 3,
          verdict_conflict: false, has_archive: false, malware_names: [],
          detail_first_seen: "2025-12-01T00:00:00",
          detail_last_seen: "2026-03-01T00:00:00",
          details: [
            { source: "stopforumspam", verdict: "informational", reliability: 0.7, first_seen: "2026-01-01", last_seen: "2026-07-12" },
          ],
          sources: [],
        },
        c2_server: {
          ...r.classifications.c2_server,
          detail_first_seen: "2026-01-15T00:00:00",
          detail_last_seen: "2026-07-12T00:00:00",
          detail_families: ["vidar"],
        },
      },
      attributes: { as_domain: [{ source: "ipinfo_lite", value: "amazon.com" }] },
    };
    const cols = buildCsvRow(timed).split(",");
    expect(cols).toHaveLength(29);
    expect(cols[24]).toBe("2025-12-01T00:00:00");   // 跨组最早首见 = 汇总键 min
    expect(cols[25]).toBe("2026-07-12T00:00:00");   // 跨组最晚末见 = 汇总键 max
    expect(cols[26]).toBe("amazon.com");
    expect(cols[27]).toBe("vidar");                 // detail_families 新列
  });
  it("detail_families column unions tokens across groups with | separator", () => {
    const multi: LookupResult = {
      ...r,
      classifications: {
        c2_server: { ...r.classifications.c2_server, detail_families: ["vidar", "remcos"] },
        malware: {
          type: "malware", verdict: "malicious", detected: true, confidence: 80,
          algorithm: "corroboration", corroborated: false, reporter_total: 1,
          verdict_conflict: false, has_archive: false, malware_names: [],
          detail_families: ["remcos", "nymaim"],
          details: [], sources: [],
        },
      },
    };
    const cols = buildCsvRow(multi).split(",");
    expect(cols[27]).toBe("vidar|remcos|nymaim");   // 并集,重复词元只占一格,首次出现顺序
  });
  it("summary keys absent (old payload) → empty summary columns even when details carry dates", () => {
    const legacy: LookupResult = {
      ...r,
      classifications: {
        spam: {
          type: "spam", verdict: "informational", detected: true, confidence: 50,
          algorithm: "corroboration", corroborated: false, reporter_total: 3,
          verdict_conflict: false, has_archive: false, malware_names: [],
          details: [
            { source: "stopforumspam", verdict: "informational", reliability: 0.7, first_seen: "2026-01-01", last_seen: "2026-07-12" },
          ],
          sources: [],
        },
      },
    };
    const cols = buildCsvRow(legacy).split(",");
    expect(cols[24]).toBe("");
    expect(cols[25]).toBe("");
    expect(cols[27]).toBe("");
  });
  it("top_reliability rounds to 2 decimal places", () => {
    const rounded: LookupResult = {
      ...r,
      classifications: {
        c2_server: {
          type: "c2_server", verdict: "malicious", detected: true, confidence: 92,
          algorithm: "corroboration", corroborated: true, reporter_total: 0,
          verdict_conflict: false, has_archive: false, malware_names: [],
          details: [{ source: "otx", verdict: "malicious", reliability: 0.734 }],
          sources: [],
        },
      },
    };
    expect(aggregateThreatDepth(rounded).top_reliability).toBe(0.73);
  });
  it("clean IP yields zeros/empty", () => {
    const clean = { ...r, classifications: {} };
    const a = aggregateThreatDepth(clean);
    expect(a.reporter_total).toBe(0);
    expect(a.verdict_conflict).toBe(false);
    expect(a.corroborated).toBe(false);
    expect(a.malware_names).toEqual([]);
    expect(a.top_reliability).toBe(0);
  });
});

describe("buildCsvContent", () => {
  it("emits the header with the 5 new columns after threat_tags", () => {
    const csv = buildCsvContent([r]);
    const headerRow = csv.split("\n")[0];
    const tagsIdx = headerRow.split(",").indexOf("threat_tags");
    const afterTags = headerRow.split(",").slice(tagsIdx + 1, tagsIdx + 6);
    expect(afterTags).toEqual([
      "reporter_total", "verdict_conflict", "corroborated", "malware_names", "top_reliability",
    ]);
  });
  it("writes the aggregated values into the data row", () => {
    const row = buildCsvContent([r]).split("\n")[1];
    // reporter_total,verdict_conflict,corroborated sit right after threat_tags value
    expect(row).toContain(",3,true,true,win.vidar,0.9,");
  });
  it("writes 'reserved' verdict for reserved IPs", () => {
    const reserved = { ...r, is_reserved: true, classifications: {} };
    const row = buildCsvContent([reserved]).split("\n")[1];
    expect(row).toContain(",reserved,");   // verdict 单独列,后跟 verdict_confidence
  });
  it("pins threat_tags labels to English regardless of locale", () => {
    const scannerRow: LookupResult = {
      ...r,
      classifications: {
        scanner: {
          type: "scanner", verdict: "suspicious", detected: true, confidence: 60,
          algorithm: "corroboration", corroborated: false, reporter_total: 0,
          verdict_conflict: false, has_archive: false, malware_names: [],
          details: [], sources: [],
        },
      },
    };
    const row = buildCsvContent([scannerRow]).split("\n")[1];
    expect(row).toContain("Scanner"); // English label, never "扫描"
    expect(row).not.toContain("扫描");
  });
  it("includes service + service_provider columns for an infra asset", () => {
    const dnsRow: LookupResult = {
      ...r,
      classifications: {},
      attributes: { service: [{ source: "infra_services", value: "dns", native_type: "Google Public DNS" }] },
    };
    const lines = buildCsvContent([dnsRow]).split("\n");
    const header = lines[0].split(",");
    expect(header).toContain("service");
    expect(header).toContain("service_provider");
    const row = lines[1].split(",");
    expect(row[header.indexOf("service")]).toBe("dns");
    expect(row[header.indexOf("service_provider")]).toBe("Google Public DNS");
  });
});

describe("buildCsvRow", () => {
  it("produces the same row as buildCsvContent for a single result", () => {
    const fromContent = buildCsvContent([r]).split("\n")[1];
    const fromRow = buildCsvRow(r);
    expect(fromRow).toBe(fromContent);
  });

  it("is pure: same input → same output, no neighbor dependency", () => {
    const other: LookupResult = { ...r, ip: "9.9.9.9" };
    // buildCsvRow(r) must not change when a neighbor exists
    expect(buildCsvRow(r)).toBe(buildCsvRow(r));
    buildCsvRow(other); // call with different input in between
    expect(buildCsvRow(r)).toBe(buildCsvContent([r]).split("\n")[1]);
  });

  it("appends city merged column followed by the time/as_domain/detail_families/org_name tail", () => {
    expect(CSV_HEADER.trimEnd().endsWith("city,first_seen,last_seen,as_domain,detail_families,org_name")).toBe(true);
    const row = buildCsvRow(r);
    expect(row.trimEnd().endsWith(",Mountain View(95),,,,,")).toBe(true);
  });
  it("merges value with confidence as value(conf), empty value stays empty", () => {
    const row = buildCsvRow(r).split(",");
    expect(row[1]).toBe("15169(95)");   // asn
    expect(row[2]).toBe("US(95)");      // country
    expect(row[3]).toBe("Google(95)");  // as_name
    expect(row[5]).toBe("malicious");   // verdict 拆开:判定
    expect(row[6]).toBe("92");          // 恶意分数单独列
    const noCity = { ...r, city: { ...r.city, value: "" } };
    const cols = buildCsvRow(noCity).split(",");
    expect(cols[23]).toBe("");           // city 空 → 空单元格,不出 (0)
  });
});

describe("csvEscape formula-injection neutralization", () => {
  const hostile = (over: Partial<LookupResult>): LookupResult => ({ ...r, ...over });
  it("prefixes ' onto =-leading as_name (dshield-style hostile feed value)", () => {
    const row = buildCsvRow(hostile({ as_name: mf('=HYPERLINK("http://evil","x")') }));
    expect(row).toContain("'=HYPERLINK");
    expect(row).not.toMatch(/,"=HYPERLINK/);
  });
  it("prefixes ' onto + - @ and tab-leading values", () => {
    const attrs = {
      carrier: [{ source: "s", value: "+cmd|'/c calc'!A1", native_type: "" }],
      as_domain: [{ source: "s", value: "-1+1|evil", native_type: "" }],
      service: [{ source: "s", value: "@evil", native_type: "" }],
    } as LookupResult["attributes"];
    const row = buildCsvRow(hostile({ attributes: attrs }));
    expect(row).toContain("'+cmd|'/c calc'!A1");
    expect(row).toContain("'-1+1|evil");
    expect(row).toContain("'@evil");
  });
  it("leaves benign values (leading - only in numeric-ish ip/asn context stays intact, plain text untouched)", () => {
    const row = buildCsvRow(r);
    expect(row).toContain("Google");
    expect(row).toContain("8.8.8.8");
  });
});

// ── #1041:文件哈希行导出 ──
describe("buildCsvRow hash row (#1041)", () => {
  const hashObs = {
    key: "d41d8cd98f00b204e9800998ecf8427e",
    key_type: "hash",
    raw: "D41D8CD98F00B204E9800998ECF8427E",
    classifications: {
      c2_server: {
        type: "c2_server", verdict: "malicious", detected: true, confidence: null,
        algorithm: "none", corroborated: true, reporter_total: 1,
        verdict_conflict: false, has_archive: false, malware_names: ["win.vidar"],
        details: [],
        sources: [{ source: "threatfox", value: true, reliability: 0.8, authoritative: false }],
      },
    },
    conclusion: "malicious",
    reporting_source_count: 1,
    error: null,
  } as unknown as LookupResult;

  it("verdict 列 = 结论,verdict_confidence 列留空(不是字符串 null)", () => {
    const lines = buildCsvContent([hashObs]).split("\n");
    const header = lines[0].split(",");
    const row = lines[1].split(",");
    expect(row[header.indexOf("verdict")]).toBe("malicious");
    expect(row[header.indexOf("verdict_confidence")]).toBe("");
    expect(row.join(",")).not.toContain("null");
  });

  it("threat_tags 照 isThreatChip 口径:哈希组(confidence null)检出就算", () => {
    const row = buildCsvContent([hashObs]).split("\n")[1].split(",");
    const header = buildCsvContent([hashObs]).split("\n")[0].split(",");
    expect(row[header.indexOf("threat_tags")]).toBe("C2·vidar");
  });
});

describe("buildObservableCsvRow popular_host(#1652 独立列;#1511 T4 查询期打标)", () => {
  const base: ObservableResult = {
    key: "nike.com", key_type: "domain", raw: "nike.com",
    classifications: {}, error: null,
  };

  it("热门域原因串落独立 popular_host 末列,threat_tags 列不再混入", () => {
    const r: ObservableResult = {
      ...base,
      attributes: { popular_host: [{ source: "popular-host", value: "popular-host:nike.com" }] },
    };
    const header = CSV_HEADER_WITH_TYPE.trimEnd().split(",");
    const cols = buildObservableCsvRow(r).split(",");
    expect(cols).toHaveLength(header.length);
    expect(cols[header.indexOf("popular_host")]).toBe("popular-host:nike.com");
    expect(cols[header.indexOf("threat_tags")]).not.toContain("popular-host");
  });

  it("无陈述:popular_host 列留空", () => {
    const header = CSV_HEADER_WITH_TYPE.trimEnd().split(",");
    const cols = buildObservableCsvRow(base).split(",");
    expect(cols).toHaveLength(header.length);
    expect(cols[header.indexOf("popular_host")]).toBe("");
  });
});
