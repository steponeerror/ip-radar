import { isObservableResult, type ObservableResult, type RowResult } from "../api";

// #1018(#678 刀 B):结果表三个视图的种类判定与派生数据。
// 纯函数模块,不碰 React(react-refresh/only-export-components 同 keyTypes.ts 纪律);
// ResultTable 按种类分流,ResultKindTabs 出标签(交互照本页输入方式标签,
// frontend/src/LookupView.tsx:285-330)。

// 种类闭集:ip = LookupResult;域名与 URL 同视图(#1018 工单:先域名后 URL,不混排)。
export type ResultKind = "ip" | "domainUrl" | "hash";

// 行 → 种类。非 IP 行判据与批量流一致(isObservableResult,api.ts);
// domain / url 归同一个视图,hash 单独一个。
export function kindOf(r: RowResult): ResultKind {
  if (!isObservableResult(r)) return "ip";
  return obsKindOf(r);
}

// 非 IP 行的种类(修批 P2-2 起面板 / 徽章取色的入口):域名与 URL 同视图,
// 哈希单独;返回类型不含 "ip"——ObservableResult 不可能是 IP 行,取色侧
// (kindBadge / detailBlockSection 的徽章色)不需要处理到不了的分支。
export function obsKindOf(r: ObservableResult): Exclude<ResultKind, "ip"> {
  return r.key_type === "hash" ? "hash" : "domainUrl";
}

// 按种类分流,各类内部保持原顺序(宁少算:只分类,不重排)。
export function splitByKind(rows: RowResult[]): Record<ResultKind, RowResult[]> {
  const out: Record<ResultKind, RowResult[]> = { ip: [], domainUrl: [], hash: [] };
  for (const r of rows) out[kindOf(r)].push(r);
  return out;
}

// 域名 · URL 视图内部再分两组(先域名后 URL);入参应已是该视图的行。
export function groupDomainUrl(rows: ObservableResult[]): {
  domains: ObservableResult[];
  urls: ObservableResult[];
} {
  return {
    domains: rows.filter((r) => r.key_type === "domain"),
    urls: rows.filter((r) => r.key_type === "url"),
  };
}

// URL 行的主机 / 路径 / 查询串三列(URL 列不入排序,从规范键解析即得,
// 不另发请求)。解析不了(键不是合法绝对 URL)返回 null,调用方三格写 -。
// 路径空记 "/";查询串去掉开头的 "?",没有就是空串。
export function urlParts(key: string): { host: string; path: string; query: string } | null {
  let u: URL;
  try {
    u = new URL(key);
  } catch {
    return null;
  }
  return {
    host: u.host,
    path: u.pathname === "" ? "/" : u.pathname,
    query: u.search.startsWith("?") ? u.search.slice(1) : u.search,
  };
}

// 哈希行的算法列:规范键形如 `sha256:<十六进制>`,取算法名转大写;
// 对不上已知前缀返回空串(调用方写 -,不冒充算法)。
const HASH_ALGO_PREFIX = /^(md5|sha1|sha256|sha512):/;

export function hashAlgo(key: string): string {
  const m = HASH_ALGO_PREFIX.exec(key);
  return m ? m[1].toUpperCase() : "";
}

// 首见 / 末见列(非 IP 视图):在 r.classifications 各组的 detail_first_seen /
// detail_last_seen(api.ts:78-79,字符串或 null)里取最早 / 最晚;null 不参与。
// 只留日期部分(YYYY-MM-DD),对不上这个形状就原样返回;全 null → null。
function datePart(v: string): string {
  const m = /^(\d{4}-\d{2}-\d{2})/.exec(v);
  return m ? m[1] : v;
}

export function firstLastSeen(r: ObservableResult): { first: string | null; last: string | null } {
  let first: string | null = null;
  let last: string | null = null;
  for (const ca of Object.values(r.classifications)) {
    const f = ca.detail_first_seen;
    const l = ca.detail_last_seen;
    if (f != null && (first === null || f < first)) first = f;
    if (l != null && (last === null || l > last)) last = l;
  }
  // 字符串比较对 ISO 时间戳即时间序;只留日期在取完最值之后(证据不灭失:
  // 先按原值比较,展示时才截)。
  return { first: first !== null ? datePart(first) : null, last: last !== null ? datePart(last) : null };
}
