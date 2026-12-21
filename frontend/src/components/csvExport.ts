import { isObservableResult } from "../api";
import type { LookupResult, ObservableResult, ResultEvidence, RowResult } from "../api";
import { threatSummary, classLabel, familyShort, isThreatChip } from "./threatDisplay";
import { translate } from "../i18n/translate";

export const CSV_HEADER =
  "ip,asn,country,as_name,is_isp,verdict,verdict_confidence,threat_tags," +
  "reporter_total,verdict_conflict,corroborated,malware_names,top_reliability," +
  "ip_range,error," +
  "is_proxy,proxy_subtype,is_hosting,is_tor,is_vpn,carrier,service,service_provider," +
  "city,first_seen,last_seen,as_domain,detail_families,org_name\n";

export function aggregateThreatDepth(r: ResultEvidence) {
  const cas = Object.values(r.classifications);
  const reporter_total = cas.reduce((s, c) => s + (c.reporter_total || 0), 0);
  const verdict_conflict = cas.some((c) => c.verdict_conflict);
  const corroborated = cas.some((c) => c.corroborated);
  const mw = new Set<string>();
  for (const c of cas) for (const m of c.malware_names) mw.add(m);
  const malware_names = [...mw].sort();
  const dominant = threatSummary(r).verdict;
  // Max source reliability among details of the dominant (worst) verdict — scans all
  // classifications with that verdict (non-detected groups typically have empty details).
  let top_reliability = 0;
  for (const c of cas) {
    if (c.verdict === dominant) {
      for (const d of c.details) {
        if ((d.reliability ?? 0) > top_reliability) top_reliability = d.reliability;
      }
    }
  }
  // first_seen/last_seen 改读后端汇总键(详情增量票 4,ADR 0027 决策 5):
  // detail_first_seen/detail_last_seen 由 _detail_summary 一处算(首见只在首见
  // 语义源里比、末见任意源),前端不再从逐源 details 字典序近似(旧法会把
  // 「单时间戳=末见」源的 first_seen 误当首见)。键缺(旧载荷)→ 空串。
  let first_seen = "";
  let last_seen = "";
  const families: string[] = [];
  for (const c of cas) {
    const fs = c.detail_first_seen ?? "";
    if (fs && (!first_seen || fs < first_seen)) first_seen = fs;
    const ls = c.detail_last_seen ?? "";
    if (ls && (!last_seen || ls > last_seen)) last_seen = ls;
    for (const f of c.detail_families ?? []) {
      if (!families.includes(f)) families.push(f);
    }
  }
  return {
    reporter_total,
    verdict_conflict,
    corroborated,
    malware_names,
    top_reliability: Math.round(top_reliability * 100) / 100,
    first_seen,
    last_seen,
    detail_families: families,
  };
}

// Excel/Sheets execute values starting with = + @ (and tab/CR) as formulas
// (CSV injection). Prefix a single quote so hostile feed data stays text.
const FORMULA_PREFIX = /^[=+\-@\t\r]/;
const csvEscape = (v: string) => {
  const s = FORMULA_PREFIX.test(v) ? `'${v}` : v;
  return /[","\n\r]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
};

function threatTags(r: ResultEvidence): string {
  const tags = Object.keys(r.classifications)
    .filter((t) => {
      const ca = r.classifications[t];
      return isThreatChip(ca);   // #1041:哈希组不打分,检出就算
    })
    .map((type) => {
      const ca = r.classifications[type];
      const label = classLabel(type, (k, v) => translate("en", k, v));
      const family = ca.malware_names.length > 0 ? familyShort(ca.malware_names[0]) : null;
      return family ? `${label}·${family}` : label;
    });
  // #1511 T4 的热门域陈述(#1652 起)不再混进 threat_tags——混合批表头
  // 尾部有独立 popular_host 列承接(见 CSV_HEADER_WITH_TYPE);IP 行永远
  // 不会带这条陈述(判定只对域名/网址键查询做)。
  return tags.join(" | ");
}

function assetVal(r: ResultEvidence, key: string): string {
  const stmts = r.attributes?.[key];
  return stmts && stmts.length ? String(stmts[0].value) : "";
}

function assetNative(r: ResultEvidence, key: string): string {
  const stmts = r.attributes?.[key];
  return stmts && stmts.length ? stmts[0].native_type ?? "" : "";
}

// 字段值与置信度合并为单列,如 `US(66)`(spec: 人看一眼懂,机器 /^(.*)\((\d+)\)$/ 可逆拆)
const confVal = (v: string | number, c: number): string =>
  String(v) === "" ? "" : `${v}(${c})`;

export function buildCsvRow(r: LookupResult): string {
  const summary = threatSummary(r);
  const depth = aggregateThreatDepth(r);
  return [
    csvEscape(r.ip),
    csvEscape(confVal(r.asn.value, r.asn.confidence)),
    csvEscape(confVal(r.country.value, r.country.confidence)),
    csvEscape(confVal(r.as_name.value, r.as_name.confidence)),
    String(r.is_isp),
    csvEscape(summary.verdict),   // 恶意分数单独一列:机器按列过滤/排序的最常用信号
    String(summary.confidence),
    csvEscape(threatTags(r)),
    String(depth.reporter_total),
    String(depth.verdict_conflict),
    String(depth.corroborated),
    csvEscape(depth.malware_names.join("|")),
    String(depth.top_reliability),
    csvEscape(confVal(r.ip_range.value, r.ip_range.confidence)),
    csvEscape(r.error ?? ""),
    csvEscape(assetVal(r, "is_proxy")),
    csvEscape(assetNative(r, "is_proxy")),
    csvEscape(assetVal(r, "is_hosting")),
    csvEscape(assetVal(r, "is_tor")),
    csvEscape(assetVal(r, "is_vpn")),
    csvEscape(assetVal(r, "carrier")),
    csvEscape(assetVal(r, "service")),
    csvEscape(assetNative(r, "service")),
    csvEscape(confVal(r.city?.value ?? "", r.city?.confidence ?? 0)),
    csvEscape(depth.first_seen),
    csvEscape(depth.last_seen),
    csvEscape(assetVal(r, "as_domain")),
    csvEscape(depth.detail_families.join("|")),   // 详情增量票 4 新列:归一词元,| 分隔
    // 注册组织名末列(#949 票 3,❓3):rir_abuse/rir_org 双证人融合后的胜出值
    csvEscape(confVal(r.org_name?.value ?? "", r.org_name?.confidence ?? 0)),
  ].join(",");
}

// #678 切法一 F1a(cut1/api-contract.md §2):非 IP 行的 CSV 行。第 1 列规范键、
// 第 2 列 key_type(与 CSV_HEADER_WITH_TYPE 对齐);IP 专属列(asn/country/
// as_name/ip_range/city/org_name)留空,威胁证据列(verdict/threat_tags/报告数/
// 资产/时间)与 LookupResult 的同形字段照常计算(复用同一套聚合函数)。
export function buildObservableCsvRow(r: ObservableResult): string {
  const summary = threatSummary(r);
  const depth = aggregateThreatDepth(r);
  return [
    csvEscape(r.key),
    csvEscape(r.key_type),
    "",                            // asn(非 IP 行无)
    "",                            // country
    "",                            // as_name
    "false",                       // is_isp(非 IP 行无 ISP 概念)
    csvEscape(summary.verdict),    // 以下威胁证据列与 buildCsvRow 同构
    summary.confidence === null ? "" : String(summary.confidence),   // #1041:哈希行不打分,留空(不出字符串 "null")
    csvEscape(threatTags(r)),
    String(depth.reporter_total),
    String(depth.verdict_conflict),
    String(depth.corroborated),
    csvEscape(depth.malware_names.join("|")),
    String(depth.top_reliability),
    "",                            // ip_range
    csvEscape(r.error ?? ""),
    csvEscape(assetVal(r, "is_proxy")),
    csvEscape(assetNative(r, "is_proxy")),
    csvEscape(assetVal(r, "is_hosting")),
    csvEscape(assetVal(r, "is_tor")),
    csvEscape(assetVal(r, "is_vpn")),
    csvEscape(assetVal(r, "carrier")),
    csvEscape(assetVal(r, "service")),
    csvEscape(assetNative(r, "service")),
    "",                            // city
    csvEscape(depth.first_seen),
    csvEscape(depth.last_seen),
    csvEscape(assetVal(r, "as_domain")),
    csvEscape(depth.detail_families.join("|")),
    "",                            // org_name
    // #1652:热门域原因串独立列(混合批表头尾部;无陈述/哈希行留空)
    csvEscape(assetVal(r, "popular_host")),
  ].join(",");
}

// #678 切法一 F1a:混合批(出现非 IP 行)的 CSV 头多一列 type(第 2 列,紧跟
// ip);派生自 CSV_HEADER 单一来源,纯 IP 批仍用 CSV_HEADER 原文(字节不变)。
// #1652:混合批表头在尾部再加一列 popular_host 承接热门域原因串(此前
// 混在 threat_tags 通道,review-1540 P2);纯 IP 批表头不动(字节不变契约,
// IP 行永远不会带这条陈述)。非 IP 行的值落 buildObservableCsvRow 末列,
// 混合批的 IP 行由 csvIpRowWithEmptyType 补一个空尾格对齐。
export const CSV_HEADER_WITH_TYPE = CSV_HEADER
  .replace("ip,", "ip,type,")
  .replace("org_name\n", "org_name,popular_host\n");

// #1488:混合批的 IP 行在 buildCsvRow 结果的 ip 字段之后插一个空 type 格,
// 与 CSV_HEADER_WITH_TYPE 对齐。错的做法是在行首拼逗号(#678 引入提交
// c74063942 的写法)——那会把 IP 推进 type 列、ip 列留空。ip 值是后端解
// 析后的地址,不含 `, " \n \r`,故不会被 csvEscape 加引号;首个裸逗号即
// ip 字段分隔符,据此定位插入点。
export function csvIpRowWithEmptyType(row: string): string {
  const c = row.indexOf(",");
  // 在 ip 与首个分隔逗号之间再插一个逗号(不是"、再拼分隔逗号"——那会多出一格);
  // #1652:尾部再补一个空 popular_host 格,与 CSV_HEADER_WITH_TYPE 的 31 列对齐。
  return row.slice(0, c) + "," + row.slice(c) + ",";
}

// #1488:纯 IP 批的逆操作(流式路径行在到达时就地插入、写盘前才知道批里
// 有无非 IP 行,故需可逆);#1652 后 csvIpRowWithEmptyType 恰好多出两个逗号
// (type 与 popular_host 两格),摘掉即还原。
export function csvIpRowWithoutEmptyType(row: string): string {
  const c = row.indexOf(",");
  const noType = row.slice(0, c) + row.slice(c + 1);
  // #1652:摘掉 csvIpRowWithEmptyType 尾部补的空 popular_host 格,恰回原行
  // (原行末格 org_name 可为空、自身以逗号结尾,此处只摘插入的那一个)。
  return noType.endsWith(",") ? noType.slice(0, -1) : noType;
}

// Build the full CSV document for a result set. A leading UTF-8 BOM (U+FEFF) is
// prepended so Excel detects UTF-8 instead of falling back to the system ANSI
// code page (e.g. GBK on Chinese Windows) and garbling CJK text.
// #678 切法一 F1a:批里出现非 IP 行 → 头与行都带 type 列(IP 行该字段留空);
// 纯 IP 批输出与 master 字节一致(契约:IP 行一个字节不变)。

// 需要在导出物上署名并链回的源(发布者条款要求;键 = 源名;#1017 终审 P2-3,
// brief-design.md:28「凡展示这一来源数据的界面和导出都写 Source 并链回」)。
// licenseKey(#1459):源许可文案各不相同时,详情层署名行的许可串按源取
// 专用 locale 键(缺省回落共享的 sources.detail.attributionLicense)。
// #1792 评审 P1-2(r3):licenseNotice = 导出署名行里跟在链接后的许可
// 格(英文——CSV 是机器读的数据行,同 BY-NC 先例);有 licenseKey 的
// 源都带一格,不再只限 BY-NC。extraLinks = 来源页详情层署名行里
// 追加的 <a>(label · url);x4bnet_vpn 用它带 IPLocate 与 CC deed 链接。
export type CsvAttribution = Readonly<Record<string, {
  name: string; url: string; licenseKey?: string; licenseNotice?: string;
  extraLinks?: ReadonlyArray<{ label: string; url: string }>;
}>>;
export const CSV_ATTRIBUTION: CsvAttribution = {
  ransomware_live: { name: "Ransomware.live", url: "https://www.ransomware.live" },
  netapi_domains: { name: "NetAPI", url: "https://netapi.com/compromised-urls/" },
  // #1460:smet.cz 新注册域名清单(backend/ipdb/_sources/smet_nrd.py 头注释
  // 署名串;许可 CC BY 4.0,manifest.json license 字段逐字)。只出属性的源
  // (无 classifications)不会触发 CSV 署名行,此条供 Sources 详情层
  // 「数据来源 + 许可」一行渲染。
  smet_nrd: { name: "smet.cz", url: "https://smet.cz/nrd/" },
  // #1079:compromised-ips 面(backend/ipdb/_sources/netapi.py 头注释署名串;
  // 页面条款已核:CC BY 4.0,需署名 + 有效链接)
  netapi: { name: "NetAPI", url: "https://netapi.com/compromised-ips/" },
  // #1350:offensive.agency 暴露实例清单(backend/ipdb/_sources/
  // offensive_agency.py 头注释署名串;许可 CC BY 4.0,出处是 2026-12-18 读
  // offensive.agency About 页的记录,数据由 ONYPHE 得出,两家都要署名
  // ——一格放不下两个链接,数据方进手册行)
  offensive_agency: { name: "offensive.agency (data by ONYPHE)", url: "https://www.offensive.agency" },
  // #1457:SGITF 攻击型 AI 智能体域名清单(数据 by ONYPHE,feeds 页原句
  // 「If you pass the data on, credit ONYPHE.」;站点无明示许可,署名
  // 即许可、书面确认中——详情层许可串走 ONYPHE 专属文案键(licenseKey 机制)
  sgitf_ai_agents: {
    name: "SGITF AI agents feed (data by ONYPHE)",
    url: "https://sgitf.org/agents/feeds/",
    licenseKey: "sources.detail.attributionLicenseOnyphe",
    licenseNotice: "data by ONYPHE; credit ONYPHE when passing on",
  },
  // #1458:ARTEX IOC Feed(backend/ipdb/_sources/artex_ioc_feed.py 头注释
  // 署名串;许可 CC BY-NC 4.0,LICENSE-DATA.md 逐字要求署名
  // "Defensive Networks ARTEX IOC Feed" 并链回仓库;BY-NC 不是 CC BY——
  // 详情层许可串走专属 BY-NC 文案键(licenseKey 机制,#1459 同款);
  // 有 IP 行,黑名单导出带它的数据,故必进)
  artex_ioc_feed: {
    name: "Defensive Networks ARTEX IOC Feed",
    url: "https://github.com/Defensive-Networks/ARTEX_IOC_FEED",
    licenseKey: "sources.detail.attributionLicenseByNc",
    // 逐字保留 #1458 评审 P2-4 起的那格(导出契约不漂)
    licenseNotice: "CC BY-NC 4.0 (non-commercial)",
  },
  // #1459:条款要求署名;非商用社区防御免费,商用转发需授权(原文见
  // backend/ipdb/_sources/threatcluster.py 头注释)
  threatcluster: {
    name: "ThreatCluster",
    url: "https://threatcluster.io",
    licenseKey: "sources.detail.attributionLicenseThreatcluster",
    licenseNotice: ("free for your own environment and non-commercial "
                    + "community defense with attribution; commercial "
                    + "redistribution requires a license"),
  },
  // #1791(draft 待人裁):VPN 网段清单;数据源自 IPLocate IP-to-ASN
  // 数据库(CC BY-SA 4.0,要求署名 + 许可链接,见
  // backend/ipdb/_sources/x4bnet_vpn.py attribution.license_note);
  // 详情层许可串走 CC BY-SA 专属文案键(licenseKey 机制,#1459 同款)。
  x4bnet_vpn: {
    name: "X4BNet/lists_vpn",
    url: "https://github.com/X4BNet/lists_vpn",
    licenseKey: "sources.detail.attributionLicenseX4bnet",
    // #1792 评审 P1-2:上游要求「where the data is used」处给 IPLocate
    // 链接 + CC deed 链接——许可格两个 URL 都带(无逗号,不引号)。
    licenseNotice: ("data derived from the IPLocate IP-to-ASN database "
                    + "(CC BY-SA 4.0): https://iplocate.io/ "
                    + "https://creativecommons.org/licenses/by-sa/4.0/"),
    // 来源页详情层署名行追加的两个 <a>(IPLocate 链接 + 许可 deed)
    extraLinks: [
      { label: "IPLocate.io", url: "https://iplocate.io/" },
      { label: "CC BY-SA 4.0",
        url: "https://creativecommons.org/licenses/by-sa/4.0/" },
    ],
  },
};

// 这一行的证据 detail 命中了署名表里的哪些源(键,表序)。表格模式
// (buildCsvContent)对所有行取并集;csv 模式(api.ts readStream,超过
// 5 万行的下载不走 buildCsvContent——修批评审 P1-1)按行收进 Set 再排序,
// 两条生产路径共用同一个判定。
export function rowAttributionKeys(r: RowResult, attribution: CsvAttribution = CSV_ATTRIBUTION): string[] {
  return Object.keys(attribution).filter((src) =>
    Object.values(r.classifications).some((ca) =>
      ca.details.some((d) => d.source === src)));
}

// 表头常量 → 列数(不写死 29/30,调用方拿自己实际用的那份头算)。
export function csvColumnCount(header: string): number {
  return header.trim().split(",").length;
}

// 署名行:`Source: <name>,<url>` 后补空单元格到表头列数——pandas C 引擎
// 这类按列数解析的工具才不会报错;再上传该文件时每个源计 2 条无效行
// (首列 `Source: …` 进 invalid_lines,多余列进 csv_truncated_lines),
// 已接受的取舍(修批评审 B-e,主会话裁定)。#1792 评审 P1-2(r3):有
// licenseNotice 的源(#1459 起全部 licenseKey 源)在链接后再补一格许可
// 串,BY-NC 那格逐字保留(导出契约不漂),下游拿到的不再是裸地址。
export function csvAttributionLine(src: string, columns: number, attribution: CsvAttribution = CSV_ATTRIBUTION): string {
  const entry = attribution[src];
  const cells = [`Source: ${entry.name}`, entry.url];
  if (entry.licenseNotice) cells.push(entry.licenseNotice);
  return [
    ...cells,
    ...Array<string>(Math.max(0, columns - cells.length)).fill(""),
  ].join(",");
}

// 这次导出里出现过(任一结果行——IP 行与非 IP 行同看)且在署名表里的源,
// 按源名(键)排序。没有这样的源时不追加任何行:纯 IP 批与 master 字节
// 一致的契约还在。
function attributionLines(results: RowResult[], attribution: CsvAttribution, columns: number): string[] {
  const hits = new Set<string>();
  for (const r of results) {
    for (const k of rowAttributionKeys(r, attribution)) hits.add(k);
  }
  return [...hits].sort().map((src) => csvAttributionLine(src, columns, attribution));
}

export function buildCsvContent(
  results: RowResult[],
  attribution: CsvAttribution = CSV_ATTRIBUTION,
): string {
  const hasObs = results.some(isObservableResult);
  const header = hasObs ? CSV_HEADER_WITH_TYPE : CSV_HEADER;
  const rows = results.map((r) =>
    isObservableResult(r)
      ? buildObservableCsvRow(r)
      // #1488:IP 行的空 type 格插在 ip 之后(不是行首逗号,见 csvIpRowWithEmptyType)
      : (hasObs ? csvIpRowWithEmptyType(buildCsvRow(r)) : buildCsvRow(r)),
  );
  const lines = attributionLines(results, attribution, csvColumnCount(header));
  // #1079:署名行同时写进文件头部(表头行之后、数据行之前)——导出文件一
  // 打开就能看到出处,不必翻到尾部。行格式与表尾行完全一致(署名行头尾各
  // 一份;再上传时每源计 2 条无效行——首列 `Source: …` 进 invalid_lines、
  // 多余列进 csv_truncated_lines,与表尾行同一取舍);
  // 表尾行保留(兼容已有消费方与下游解析)。
  const attributionText = lines.join("\n");
  const rowsText = rows.join("\n");
  const body = lines.length
    ? attributionText + "\n" + rowsText + "\n" + attributionText
    : rowsText;
  return String.fromCharCode(0xfeff) + header + body;
}

export function downloadCsv(parts: string[]): void {
  const blob = new Blob(
    [String.fromCharCode(0xfeff), ...parts],
    { type: "text/csv;charset=utf-8" },
  );
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = `ip-lookup-${Date.now()}.csv`;
  a.click();
  URL.revokeObjectURL(url);
}
