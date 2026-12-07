import type { LookupResult } from "../api";
import { threatSummary, classLabel, familyShort } from "./threatDisplay";
import { translate } from "../i18n/translate";

export const CSV_HEADER =
  "ip,asn,country,as_name,is_isp,verdict,verdict_confidence,threat_tags," +
  "reporter_total,verdict_conflict,corroborated,malware_names,top_reliability," +
  "ip_range,error," +
  "is_proxy,proxy_subtype,is_hosting,is_tor,is_vpn,carrier,service,service_provider," +
  "city,first_seen,last_seen,as_domain,detail_families,org_name\n";

export function aggregateThreatDepth(r: LookupResult) {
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

function threatTags(r: LookupResult): string {
  const tags = Object.keys(r.classifications)
    .filter((t) => {
      const ca = r.classifications[t];
      return ca.detected && ca.confidence > 0;
    })
    .map((type) => {
      const ca = r.classifications[type];
      const label = classLabel(type, (k, v) => translate("en", k, v));
      const family = ca.malware_names.length > 0 ? familyShort(ca.malware_names[0]) : null;
      return family ? `${label}·${family}` : label;
    });
  return tags.join(" | ");
}

function assetVal(r: LookupResult, key: string): string {
  const stmts = r.attributes?.[key];
  return stmts && stmts.length ? String(stmts[0].value) : "";
}

function assetNative(r: LookupResult, key: string): string {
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

// Build the full CSV document for a result set. A leading UTF-8 BOM (U+FEFF) is
// prepended so Excel detects UTF-8 instead of falling back to the system ANSI
// code page (e.g. GBK on Chinese Windows) and garbling CJK text.
export function buildCsvContent(results: LookupResult[]): string {
  return String.fromCharCode(0xfeff) + CSV_HEADER + results.map(buildCsvRow).join("\n");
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
