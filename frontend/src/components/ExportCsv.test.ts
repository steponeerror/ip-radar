import { describe, it, expect } from "vitest";
import type { LookupResult, ObservableResult } from "../api";
import { buildCsvContent, buildCsvRow, csvAttributionLine, csvColumnCount, csvIpRowWithEmptyType, csvIpRowWithoutEmptyType, CSV_ATTRIBUTION, CSV_HEADER, CSV_HEADER_WITH_TYPE } from "./csvExport";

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
    expect(content).toContain("\n1.2.3.4,,");           // #1488:IP 行 ip 列带值,type 列留空(不是前导逗号——那会把 IP 推进 type 列)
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

  // #1488:混合批 IP 行用真解析器(RFC 4180 带引号)逐列断言——不能用
  // split(","),buildCsvRow 的值可以含引号包裹的逗号。旧断言(split 与
  // 字面量)把错位写法钉成了预期,#1488 前门一直是绿的。
  it("#1488 混合批:IP 行第 1 列 = ip、第 2 列空;域名行第 1 列 = 键、第 2 列 domain;两行列数 = 表头列数", () => {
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
    const lines = buildCsvContent([sampleResult, obsSample]).slice(1).split("\n");
    const headerCols = parseCsvLine(lines[0]);
    const ipRow = parseCsvLine(lines[1]);
    const domRow = parseCsvLine(lines[2]);
    expect(headerCols[0]).toBe("ip");
    expect(headerCols[1]).toBe("type");
    expect(ipRow[0]).toBe("1.2.3.4");
    expect(ipRow[1]).toBe("");
    expect(domRow[0]).toBe("evil.com");
    expect(domRow[1]).toBe("domain");
    expect(ipRow.length).toBe(headerCols.length);
    expect(domRow.length).toBe(headerCols.length);
  });

  // #1488 硬约束:纯 IP 批导出逐字节不变(IP 行不插 type 格)。基线 sha
  // (改前 master 29c3aa210,样例 = 8.8.8.8 + 1.1.1.1,org_name 含逗号引号):
  // c70dbd3abf8c65479163d6a6425a90d2efbc8084ae2663ce457aa6df669c77d7,改后相同。
  // #1488 评审 P1-1:往返用例——插入与摘掉恰好互逆。夹具取 org_name /
  // as_name 含逗号与引号的行,证明插入点不受被引号包裹的逗号干扰(IP 值
  // 是后端解析后的地址,首个裸逗号即 ip 字段分隔符)。
  it("#1488 纯 IP 批:输出 = BOM + 纯 IP 表头 + buildCsvRow 逐行(不插 type 格,字节不变)", () => {
    const r2: LookupResult = { ...sampleResult, ip: "5.6.7.8" };
    expect(buildCsvContent([sampleResult, r2])).toBe(
      BOM + CSV_HEADER + [buildCsvRow(sampleResult), buildCsvRow(r2)].join("\n"));
  });

  // #1488 评审 P1-1:csvIpRowWithEmptyType / csvIpRowWithoutEmptyType 往返恰
  // 好互逆。夹具取 as_name / org_name 含逗号与引号的行——插入点定位只看
  // 行内首个裸逗号(ip 不会被 csvEscape 加引号),被引号包裹字段里的逗号
  // 不得干扰。再用 RFC 4180 带引号解析器逐列验:插入后第 2 列(type)为
  // 空、列数 = CSV_HEADER_WITH_TYPE 的列数(#1652 起 31:含尾列 popular_host)。
  it("#1488 评审 P1-1:csvIpRowWithEmptyType 往返互逆;插入后第 2 列空、列数 = 31", () => {
    const r: LookupResult = {
      ...sampleResult,
      as_name: { value: 'Acme, "Q" Corp', confidence: 66, algorithm: "authority", sources: [] },
      org_name: { value: 'Foo, Inc. "HQ"', confidence: 80, algorithm: "authority", sources: [] },
    };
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
    const row = buildCsvRow(r);
    const withType = csvIpRowWithEmptyType(row);
    expect(csvIpRowWithoutEmptyType(withType)).toBe(row);
    const fields = parseCsvLine(withType);
    expect(fields[0]).toBe(r.ip);
    expect(fields[1]).toBe("");
    expect(fields.length).toBe(csvColumnCount(CSV_HEADER_WITH_TYPE));
    expect(fields.length).toBe(31);
  });
});

// ── #1017 终审 P2-3:CSV 导出补源署名行(发布者条款要求,brief-design.md:28)──
const rwClassification = {
  type: "blacklist", verdict: "malicious", detected: true, confidence: 80,
  algorithm: "logodds", corroborated: false, reporter_total: 1,
  verdict_conflict: false, has_archive: false, malware_names: [],
  details: [{ source: "ransomware_live", verdict: "malicious", reliability: 0.9 }],
  sources: [{ source: "ransomware_live", value: "1.2.3.4", reliability: 0.9, authoritative: true }],
};
const BOM = String.fromCharCode(0xfeff);

describe("buildCsvContent (#1017 P2-3 source attribution)", () => {
  it("appends `Source: Ransomware.live,<url>` after the data rows when the export carries that source's evidence", () => {
    const r: LookupResult = {
      ...sampleResult,
      classifications: { blacklist: rwClassification },
    };
    const lines = buildCsvContent([r]).slice(1).split("\n");
    // 署名行补空单元格到表头列数(修批评审 B-e:pandas C 引擎这类按列数
    // 解析的工具才不报错;头尾各一份,再上传每源计 2 条无效行——已接受取舍)
    expect(lines[lines.length - 1]).toBe(
      `Source: Ransomware.live,https://www.ransomware.live${",".repeat(CSV_HEADER.trim().split(",").length - 2)}`);
    expect(lines[lines.length - 1].split(",").length).toBe(CSV_HEADER.trim().split(",").length);
    // 署名行前面那行仍是原来的最后一行数据(列对齐没被碰:纯 IP 行 29 列)
    expect(lines[lines.length - 2].split(",").length).toBe(CSV_HEADER.trim().split(",").length);
    expect(lines[lines.length - 2]).toBe(buildCsvRow(r));
  });

  // #1079:同一署名行同时写进文件头部(表头之后、数据行之前),行格式与表尾
  // 一致;表尾保留。
  it("writes the same attribution line at the head of the file (after the header, before data rows) (#1079)", () => {
    const r: LookupResult = {
      ...sampleResult,
      classifications: { blacklist: rwClassification },
    };
    const pad = ",".repeat(CSV_HEADER.trim().split(",").length - 2);
    const content = buildCsvContent([r]);
    expect(content.slice(1).startsWith(CSV_HEADER)).toBe(true); // 表头行原样在首
    const lines = content.slice(1).split("\n");
    expect(lines[1]).toBe(`Source: Ransomware.live,https://www.ransomware.live${pad}`);
    expect(lines[2]).toBe(buildCsvRow(r));
    expect(lines[lines.length - 1]).toBe(`Source: Ransomware.live,https://www.ransomware.live${pad}`);
    // 头尾各一份,共 2 行同名署名行
    expect(lines.filter((l) => l.startsWith("Source: Ransomware.live")).length).toBe(2);
  });

  // #1079:三个署名源全部命中时,头部三行各署一个,键序(字母序)排列。
  it("head carries one line per attribution-worthy source, in key order (#1079)", () => {
    const r: LookupResult = {
      ...sampleResult,
      classifications: {
        blacklist: {
          ...rwClassification,
          details: [
            { source: "ransomware_live", verdict: "malicious", reliability: 0.9 },
            { source: "netapi", verdict: "malicious", reliability: 0.9 },
            { source: "netapi_domains", verdict: "malicious", reliability: 0.9 },
          ],
        },
      },
    };
    const pad = ",".repeat(CSV_HEADER.trim().split(",").length - 2);
    const lines = buildCsvContent([r]).slice(1).split("\n");
    expect(lines[1]).toBe(`Source: NetAPI,https://netapi.com/compromised-ips/${pad}`);
    expect(lines[2]).toBe(`Source: NetAPI,https://netapi.com/compromised-urls/${pad}`);
    expect(lines[3]).toBe(`Source: Ransomware.live,https://www.ransomware.live${pad}`);
    expect(lines[4]).toBe(buildCsvRow(r));
  });

  it("no attribution-worthy source: output unchanged (no `Source:` line, byte-identical)", () => {
    const r: LookupResult = {
      ...sampleResult,
      classifications: {
        blacklist: {
          ...rwClassification,
          details: [{ source: "spamhaus_drop", verdict: "malicious", reliability: 0.9 }],
        },
      },
    };
    const content = buildCsvContent([r]);
    expect(content).not.toContain("Source:");
    expect(content).toBe(BOM + CSV_HEADER + buildCsvRow(r));
  });

  it("non-IP rows with the source's evidence get the attribution line too", () => {
    const obs: ObservableResult = {
      ...obsSample,
      classifications: { blacklist: { ...rwClassification, details: [{ source: "ransomware_live", verdict: "malicious", reliability: 0.9 }] } },
    };
    const lines = buildCsvContent([obs]).slice(1).split("\n");
    expect(lines[lines.length - 1]).toBe(
      `Source: Ransomware.live,https://www.ransomware.live${",".repeat(CSV_HEADER_WITH_TYPE.trim().split(",").length - 2)}`);
  });

  it("two attribution-worthy sources: two lines sorted by source name (table injectable — keeps the const table Readonly, no test-time mutation or casts, production call site unchanged)", () => {
    const table = {
      zeta_src: { name: "Zeta", url: "https://zeta.example" },
      ransomware_live: { name: "Ransomware.live", url: "https://www.ransomware.live" },
    };
    const detail = (src: string) => ({ source: src, verdict: "malicious", reliability: 0.9 });
    const r: LookupResult = {
      ...sampleResult,
      classifications: {
        blacklist: { ...rwClassification, details: [detail("zeta_src"), detail("ransomware_live")] },
      },
    };
    const lines = buildCsvContent([r], table).slice(1).split("\n");
    const pad = ",".repeat(CSV_HEADER.trim().split(",").length - 2);
    expect(lines.slice(-2)).toEqual([
      `Source: Ransomware.live,https://www.ransomware.live${pad}`,   // ransomware_live < zeta_src
      `Source: Zeta,https://zeta.example${pad}`,
    ]);
  });

  it("CSV_ATTRIBUTION ships with the ransomware_live entry (brief-design.md:28)", () => {
    expect(CSV_ATTRIBUTION.ransomware_live).toEqual({ name: "Ransomware.live", url: "https://www.ransomware.live" });
  });

  it("CSV_ATTRIBUTION ships with the netapi entry (#1079,netapi.py 头注释署名串)", () => {
    expect(CSV_ATTRIBUTION.netapi).toEqual({ name: "NetAPI", url: "https://netapi.com/compromised-ips/" });
  });

  it("CSV_ATTRIBUTION ships with the netapi_domains entry (#1069 评审 P1-6,照 ransomware_live 行键序)", () => {
    expect(CSV_ATTRIBUTION.netapi_domains).toEqual({ name: "NetAPI", url: "https://netapi.com/compromised-urls/" });
  });

  it("CSV_ATTRIBUTION ships with the offensive_agency entry (#1350,offensive_agency.py 头注释署名串)", () => {
    expect(CSV_ATTRIBUTION.offensive_agency).toEqual({ name: "offensive.agency (data by ONYPHE)", url: "https://www.offensive.agency" });
  });

  it("CSV_ATTRIBUTION ships with the sgitf_ai_agents entry (#1457,ONYPHE 署名 + licenseKey→ONYPHE 文案键)", () => {
    expect(CSV_ATTRIBUTION.sgitf_ai_agents).toEqual({
      name: "SGITF AI agents feed (data by ONYPHE)",
      url: "https://sgitf.org/agents/feeds/",
      licenseKey: "sources.detail.attributionLicenseOnyphe",
      // #1792 评审 P1-2(r3):licenseKey 机制化,许可格进导出署名行
      licenseNotice: "data by ONYPHE; credit ONYPHE when passing on",
    });
  });

  it("domain rows carrying sgitf_ai_agents evidence get the SGITF attribution line (#1457)", () => {
    const obs: ObservableResult = {
      ...obsSample,
      classifications: {
        blacklist: {
          ...rwClassification,
          details: [{ source: "sgitf_ai_agents", verdict: "suspicious", reliability: 0.5 }],
        },
      },
    };
    const lines = buildCsvContent([obs]).slice(1).split("\n");
    // #1792 评审 P1-2(r3):licenseNotice 机制化后 sgitf 也补一格许可串
    expect(lines[lines.length - 1]).toBe(
      `Source: SGITF AI agents feed (data by ONYPHE),https://sgitf.org/agents/feeds/,data by ONYPHE; credit ONYPHE when passing on${",".repeat(CSV_HEADER_WITH_TYPE.trim().split(",").length - 3)}`);
  });

  it("CSV_ATTRIBUTION ships with the artex_ioc_feed entry (#1458,licenseKey→BY-NC 文案键;artex_ioc_feed.py 头注释署名串)", () => {
    expect(CSV_ATTRIBUTION.artex_ioc_feed).toEqual({
      name: "Defensive Networks ARTEX IOC Feed",
      url: "https://github.com/Defensive-Networks/ARTEX_IOC_FEED",
      licenseKey: "sources.detail.attributionLicenseByNc",
      // #1792 评审 P1-2(r3):BY-NC 那格逐字保留(导出契约不漂)
      licenseNotice: "CC BY-NC 4.0 (non-commercial)",
    });
  });

  // #1458 评审 P2-4:BY-NC 源的导出署名行在链接后补一格非商用提示,
  // 下游拿到的不再是裸地址;列数仍与表头对齐(提示占 1 格,空补少 1)
  it("csvAttributionLine appends the BY-NC notice cell for by-nc sources (#1458 review P2-4)", () => {
    const cols = CSV_HEADER.trim().split(",").length;
    const line = csvAttributionLine("artex_ioc_feed", cols);
    expect(line).toBe(
      `Source: Defensive Networks ARTEX IOC Feed,https://github.com/Defensive-Networks/ARTEX_IOC_FEED,CC BY-NC 4.0 (non-commercial)${",".repeat(cols - 3)}`,
    );
    // 非 by-nc 源不变(CC BY 4.0 无需这格)
    expect(csvAttributionLine("ransomware_live", cols)).toBe(
      `Source: Ransomware.live,https://www.ransomware.live${",".repeat(cols - 2)}`,
    );
  });

  it("CSV_ATTRIBUTION ships with the threatcluster entry including licenseKey (#1459 评审 P2-6)", () => {
    expect(CSV_ATTRIBUTION.threatcluster).toEqual({
      name: "ThreatCluster",
      url: "https://threatcluster.io",
      licenseKey: "sources.detail.attributionLicenseThreatcluster",
      licenseNotice: ("free for your own environment and non-commercial "
                      + "community defense with attribution; commercial "
                      + "redistribution requires a license"),
    });
  });

  // #1792 评审 P1-2(r3):x4bnet_vpn 的导出署名行补含 IPLocate 与 CC
  // deed 两个 URL 的许可格(上游要求「where the data is used」处给链接);
  // 详情层另带 extraLinks(页面用例在 SourcesPage.test.tsx)。
  it("CSV_ATTRIBUTION ships with the x4bnet_vpn entry (#1791;P1-2 补许可格)", () => {
    expect(CSV_ATTRIBUTION.x4bnet_vpn).toEqual({
      name: "X4BNet/lists_vpn",
      url: "https://github.com/X4BNet/lists_vpn",
      licenseKey: "sources.detail.attributionLicenseX4bnet",
      licenseNotice: ("data derived from the IPLocate IP-to-ASN database "
                      + "(CC BY-SA 4.0): https://iplocate.io/ "
                      + "https://creativecommons.org/licenses/by-sa/4.0/"),
      extraLinks: [
        { label: "IPLocate.io", url: "https://iplocate.io/" },
        { label: "CC BY-SA 4.0",
          url: "https://creativecommons.org/licenses/by-sa/4.0/" },
      ],
    });
  });

  it("csvAttributionLine appends the IPLocate + CC deed license cell for x4bnet_vpn (#1792 review P1-2)", () => {
    const cols = CSV_HEADER.trim().split(",").length;
    const line = csvAttributionLine("x4bnet_vpn", cols);
    expect(line).toBe(
      `Source: X4BNet/lists_vpn,https://github.com/X4BNet/lists_vpn,data derived from the IPLocate IP-to-ASN database (CC BY-SA 4.0): https://iplocate.io/ https://creativecommons.org/licenses/by-sa/4.0/${",".repeat(cols - 3)}`);
  });

  it("CSV_ATTRIBUTION ships with the smet_nrd entry (#1460,smet_nrd.py 头注释署名串;详情层署名行渲染源)", () => {
    expect(CSV_ATTRIBUTION.smet_nrd).toEqual({ name: "smet.cz", url: "https://smet.cz/nrd/" });
  });

  it("domain rows carrying netapi_domains evidence get the NetAPI attribution line (#1069)", () => {
    const obs: ObservableResult = {
      ...obsSample,
      classifications: {
        blacklist: {
          ...rwClassification,
          details: [{ source: "netapi_domains", verdict: "malicious", reliability: 0.65 }],
        },
      },
    };
    const lines = buildCsvContent([obs]).slice(1).split("\n");
    expect(lines[lines.length - 1]).toBe(
      `Source: NetAPI,https://netapi.com/compromised-urls/${",".repeat(CSV_HEADER_WITH_TYPE.trim().split(",").length - 2)}`);
  });

  it("rows carrying netapi evidence get the NetAPI attribution line (#1079);no netapi detail, no line", () => {
    const r: LookupResult = {
      ...sampleResult,
      classifications: {
        blacklist: { ...rwClassification, details: [{ source: "netapi", verdict: "malicious", reliability: 0.9 }] },
      },
    };
    const lines = buildCsvContent([r]).slice(1).split("\n");
    expect(lines[lines.length - 1]).toBe(
      `Source: NetAPI,https://netapi.com/compromised-ips/${",".repeat(CSV_HEADER.trim().split(",").length - 2)}`);
    expect(buildCsvContent([sampleResult])).not.toContain("Source:");
  });
});
