import {
  buildCsvRow,
  buildObservableCsvRow,
  CSV_HEADER,
  CSV_HEADER_WITH_TYPE,
  csvAttributionLine,
  csvColumnCount,
  csvIpRowWithEmptyType,
  csvIpRowWithoutEmptyType,
  downloadCsv,
  rowAttributionKeys,
} from "./components/csvExport";

// api 层非 2xx 抛错统一带 status + code(信封语义码"warming" / "no_sources" /
// "invalid_ip" / ...;见 throwApiError)。调用方按 status+code 分支,不靠文案猜。
export interface ApiError extends Error {
  status: number;
  code?: string;
  retry_after?: number;
  // #1372:#1371 的 403 key_type_disabled 信封带 key_type(domain|url|hash),
  // 视图层用它选对应文案(缺省 = 通用句「该类型的查询已关闭」)。
  key_type?: string;
  // #1797 评审 P1-1:信封 detail 原样带出(多数是对象;409 source_not_removable
  // 的原因是字符串,视图层直接显示)。
  detail?: unknown;
  // 过渡兼容:旧读方读 reason(曾是 X-IPRadar-Reason 头);信封化后 code 即唯一真相
  reason?: string | null;
}

// 「回 401 就踢回登录」的判定唯一入口(#486 收编:此前 13 处手抄
// `(e as ApiError).status === 401`,类型写法分两派、且只有 1 处有测试)。
// 给一个错误对象回答「是不是会话失效的 401」;类型窄化与非对象容错
// (null/字符串 → false 不炸)收进来,调用点只留行为分支(是 401 →
// onUnauthorized + return,否则落错误横幅)。adminMe() 的 401→null 是
// 登录探测,另一种语义,不收编。守卫:src/__tests__/conventions.test.ts
// 源码文本巡检 —— `status === 401` 全 src 只许出现在本函数(挡粗心,
// 不防恶意,做法同后端 backend/tests/core/test_conventions.py)。
export function isUnauthorized(e: unknown): boolean {
  return typeof e === "object" && e !== null && (e as { status?: number }).status === 401;
}

export interface SourceAttribution<T = unknown> {
  source: string;
  value: T;
  reliability: number;
  authoritative: boolean;
}

export interface AssetStatement {
  source: string;
  value: boolean | string;
  native_type?: string;
}

export interface MergedField<T = unknown> {
  value: T;
  confidence: number;           // 0-100 integer
  algorithm: string;            // live: "voting" | "logodds" | "authority" | "specificity"; legacy cascade/pcr6(旧导出)渲染时统一走 algorithm.legacy「旧算法」标记(#854 修批 P2-3b)
  sources: SourceAttribution<T>[];
  alternatives?: { value: T; probability: number }[];   // logodds 多类别后验(spec 2026-08-29 §6)
  context?: Record<string, string> | null;   // 登记声明上下文,单证人透传,非融合
}

export interface ClassificationDetail {
  source: string;
  verdict: string;             // spec 2026-09-06: 该源证词章
  reliability: number;
  malware_name?: string;
  native_confidence?: number;
  first_seen?: string;
  last_seen?: string;
  comment?: string;
  tags?: string[];
  native_categories?: string[];
  reporter_count?: number;
  extra?: Record<string, unknown>;
}

// 哈希留档(#1044 H3 / #1045 H4):后端 _hashretention/_query.py apply_retention。
// 只在留档行(源现在不列、留档里有)的 extra 里出这块;现在的行没有这个键。
export interface HashRetentionRow {
  retained: true;
  first_seen: string | null;   // 源给的字符串原样,格式随源
  last_listed: string;         // "%Y-%m-%dT%H:%M:%SZ",后端格式化
  rounds_listed: number;
  over_5y: boolean;
}

// 结果行顶层的块(_query.py retention_block):只在真有留档行时出键,
// 没有 = 这次查询没有留档行(H3 偏离 D1;H3 评审报告第 8 条要求本票写明)。
export interface HashRetentionBlock {
  retained_sources: string[];
  first_seen: string | null;
  last_listed: string;
  over_5y: boolean;
}

export interface ClassificationAssessment {
  type: string;
  verdict: string;             // "malicious" | "suspicious" | "benign" | "informational"
  detected: boolean;
  // 文件哈希不打分(#1041,后端 _hash_conclusion):哈希组恒 null、algorithm "none"
  confidence: number | null;
  algorithm: string;
  corroborated: boolean;
  reporter_total: number;
  verdict_conflict: boolean;   // 真对立(benign×指控同场);infra_services 良性断言源接入(#188)起真实产出
  has_archive: boolean;        // 存档章在场 → 黄色"含存档记录"
  malware_names: string[];
  // 详情增量汇总三键(ADR 0027 决策 2/5,后端 _merge._assess_classification →
  // _detail_summary.summarize_details 一处算;网页/CSV 只读不重算):
  // 归一家族词元并集(首次出现顺序)、最早首见、最晚末见(ISO 串或 null)。
  // 可选:旧载荷(汇总层上线前)无此三键,消费点一律 ?. 兜底。
  detail_families?: string[];
  detail_first_seen?: string | null;
  detail_last_seen?: string | null;
  details: ClassificationDetail[];
  sources: SourceAttribution[];
  // 同发布者归并(#1059):后端只在键侧、且真归并时带;IP 行不带。
  publishers?: string[];
  publisher_total?: number;
  same_publisher?: { publisher: string; sources: string[] }[];
}

export interface ThreatSummary {
  verdict: string;
  confidence: number;
  types: string[];
  is_cdn: boolean;
  // 第一手指控源数(#521 出海数字统一,裁决 2026-11-28;#576 返工起
  // 与后端印证旗同一条流水线):非派生、系数 > 0、转载链去重后的去重
  // 源数。字段保持可选但语义硬:
  // 字段不在 = 旧后端 → 前端当 0(ResultTable 对 0 不显示徽标),
  // 不再退回本地 sources.size(两个口径不能共用同一个「N源」标签)。
  first_hand_source_count?: number;
}

// ── #678 切法一:非 IP 键(域名 / URL / 文件哈希)─────────────────────
// 契约单一来源:docs/reports/2026-12-07-day-batch/678-nonip-keys/cut1/api-contract.md。
// ObservableResult 与 LookupResult 的证据字段(classifications/attributes/threat)
// 同形(契约 §2「后端用同一套序列化」),抽公共结构面 ResultEvidence:
// threatDisplay/assetChips/csvExport 等展示层按此取数,不关心行是 IP 还是规范键。
export interface ResultEvidence {
  is_reserved?: boolean;
  classifications: Record<string, ClassificationAssessment>;
  attributes?: Record<string, AssetStatement[]>;
  threat?: ThreatSummary;
  // 文件哈希行(#1041)才有:后端算好的结论与举报源数,前端不自己推。
  // #1667:哈希结论层保留指控档位,只有可疑行的哈希顶层是 suspicious
  conclusion?: "malicious" | "suspicious" | "not_found" | "benign";
  reporting_source_count?: number;
}

export interface LookupResult extends ResultEvidence {
  ip: string;
  country: MergedField<string>;
  city: MergedField<string>;
  city_zh?: string | null;
  asn: MergedField<number | string>;
  as_name: MergedField<string>;
  // ASN→组织级名称(查询期 join,caida_asorg;b/asorg-anycast 2026-10-10);
  // asn 无解或钩子源缺席时 null/undefined
  as_org?: MergedField<string> | null;
  // 滥用联系邮箱(RIPE/AFRINIC 注册库,rir_abuse 单证人;无证人时 N/A/null)
  abuse_contact?: MergedField<string> | null;
  // 注册组织名(RIPE/AFRINIC/APNIC/ARIN 注册库,rir_abuse + rir_org 双证人,
  // 平局 rir_abuse 胜;≠ as_org 路由层组织;无证人时 N/A/null)
  org_name?: MergedField<string> | null;
  ip_range: MergedField<string>;
  is_isp: boolean;
  // 单证人注册元数据块(信息维度批 2026-10-10);reg_country = 注册国≠地理国
  registration?: {
    registry: string;
    reg_country?: string;
    alloc_date?: string;
    status?: string;
  } | null;
  error?: string;
  location?: { lat: number; lon: number; accuracy_radius?: number; time_zone?: string } | null;
}

// 非 IP 行结果(契约 §2):key = 规范键(唯一写法),raw = 用户原串。
// key_type 只有非 IP 行才有 —— 批量流行类型判别字段(见 isObservableResult)。
export interface ObservableResult extends ResultEvidence {
  key: string;
  key_type: "domain" | "url" | "hash";
  raw: string;
  // 哈希留档(#1045 H4)顶层块;没有这个键 = 没有留档行。
  // 类型加上是与后端契约逐字对上;本票无渲染点读它(待裁 2)。
  retention?: HashRetentionBlock;
  error: null;
}

export type KeyType = "domain" | "url" | "hash" | "ipv4" | "ipv6";

// GET /api/lookup?q= 的键引用(契约 §3):IP 键 type 写 ipv4/ipv6。
export interface KeyRef {
  type: KeyType;
  value: string;   // 规范键
  raw: string;     // 用户原串
}

// 相关键(契约 §3):切法一只可能有 0/1 条 subdomain-of(注册域);
// 切法二加解析关系词时在此扩 relation 闭集。
export interface RelationRef {
  type: KeyType;
  value: string;
  relation: "subdomain-of";
  first_seen: string | null;
  last_seen: string | null;
  observations: number | null;
  trigger: string | null;
}

export interface LookupKeyResponse {
  key: KeyRef;
  result: LookupResult | ObservableResult;
  related: RelationRef[];
  // #1048 切法二 D4:真实解析器状态(与 /api/db-status 的 resolver 块
  // 同源,后端 ResolverStatusOut 五键 + lookup 侧保留的旧两键
  // configured / reachable);可选:老后端可能是旧两键形状或不给整键,
  // 缺 state 时按「解析器未配置」显示,缺键不白屏(守卫 #1019)。
  resolver?: ResolverStatus;
  // #1048 切法二 D4:解析记录(七态 + 记录,直接透传折索引 query_name);
  // 只有域名 / URL 键才有,IP / 哈希及老后端不给 —— 缺键时哈希行整段
  // 不渲染、域名 / URL 行按「解析器未配置」。
  resolutions?: ResolutionsInfo;
  // #1017 Ransomware.live:「关联对象」(design.md §5 + 主会话裁定):键 → 团伙
  // 关系词是 "indicates"(relationship_id = 发布者关系 id,非空)、团伙 → 技术/工具
  // 是 "uses"、团伙承继是 "derived-from"。可选:老后端不回这个键;批查行不带,
  // 详情面板展开时随单键查询返回。
  related_objects?: RelatedObjectRef[];
}

// ── 解析记录(#1048 切法二 D4;键名与后端 _api_models.ResolverStatusOut /
// ResolutionsOut / ResolutionRecordOut 一一对应,顺序不锁)────────────

// resolver.index:折索引 O(1) 快照。
export interface ResolverIndexInfo {
  state: string;
  window_days: number;
  names: number;
  entries: number;
}

// resolver.last_round:最近一轮解析轮的记账投影。
export interface ResolverLastRoundInfo {
  round_id: string;
  state: string;
  finished_at: string;
  names_total: number;
  names_reached: number;
  answered: number;
  nxdomain: number;
  nodata: number;
  servfail: number;
  timeout: number;
  rows: number;
  duration_s: number;
}

// 解析器状态七键:state ∈ off / invalid / unreachable / ok(探活线程);
// configured / reachable 只有 lookup 侧才有(db-status 不带),由 state
// 推出:configured = state 不属 off/invalid;reachable 仅 ok→true、
// unreachable→false。
export interface ResolverStatus {
  configured?: boolean;
  reachable?: boolean | null;
  state: string;
  checked_at: string | null;
  next_round_at: string | null;
  index: ResolverIndexInfo;
  last_round: ResolverLastRoundInfo | null;
}

// resolutions.records[]:一条解析记录;value / ttl 合法取值就是 null
// (rcode 3 = NXDOMAIN、rcode 0 且无值 = NODATA)。
export interface ResolutionRecord {
  rtype: string;
  value: string | null;
  rcode: number;
  ttl: number | null;
  first_seen: string;
  last_seen: string;
  observations: number;
  current: boolean;
}

// resolutions 块:state 七态(current / history / pending / not_in_scope /
// loading / not_applicable / error);next_round_at 由后端从解析器状态
// 快照补进;records 当前在前、历史在后,历史最多 50 条(以 history_total
// 为准,截断时 UI 出「还有更早的 N 条」)。
export interface ResolutionsInfo {
  name: string;
  state: string;
  last_round_at: string | null;
  next_round_at: string | null;
  window_days: number;
  total: number;
  history_total: number;
  records: ResolutionRecord[];
}

// 「关联对象」里的对象(#1017;形状 = design.md §5,后端 B2 冻结):
// 团伙(intrusion-set)/攻击技术(attack-pattern)/工具(tool)。这些对象不是
// 可查的键(不进 related),链接只指向发布者页面(ransomware.live / ATT&CK)。
export interface StixObjectRef {
  stix_type: "intrusion-set" | "attack-pattern" | "tool" | string;
  stix_id: string;
  name: string;
  description: string | null;
  first_seen: string | null;
  aliases: string[];
  tool_types: string[];
  external_references: { source_name: string; url?: string; external_id?: string }[];
}
export interface RelatedObjectRef {
  source: string;
  relationship_type: "indicates" | "uses" | "derived-from" | string;
  direction: "out" | "in";
  relationship_id: string | null;
  object: StixObjectRef;
}

// 批量流 row 事件的两种行(契约 §2):非 IP 行靠 key_type 字段判别。
export type RowResult = LookupResult | ObservableResult;

export function isObservableResult(r: RowResult): r is ObservableResult {
  return "key_type" in r;
}

export interface DbStatus {
  last_updated: string;
  total_records: number;
  scalar_records: number;
  threat_records: number;
  asset_records: number;
  is_stale: boolean;
  // #860:过期源名单(后端只回前 5 个)+ 总数;老后端缺省 → 回退「(stale)」
  stale_sources?: string[];
  stale_source_count?: number;
  // #1985:物化落后源数(= 后端 sources_needing_rebuild 长度;与
  // stale_source_count 不同谓词)。老后端缺省 → undefined,不显。
  // #1985:物化落后源数(按调用者 scope 收窄,私源不向未点名者泄露;
  // 后端读侧出错回 null → 不显;老后端缺省 → undefined,不显)。
  rebuild_pending_count?: number | null;
  // #1564:近 7 天失败面(硬失败;与后端同软收窄,名单前 20 条)。老后端
  // 缺省 → undefined,不显(状态条展示另票)。
  recent_failures?: Array<{
    source: string;
    stage: string;
    category: string;
    count_7d: number;
    first_failed_at: number;
    last_failed_at: number;
    last_error?: string;
  }>;
  failure_source_count_7d?: number;
  warnings?: string[];
  warming_up: boolean;
  // #478 auto_refresh 段(#890 前端接入):scheduler_age_s 与 last_scan_age_s
  // 联动判「重启后首扫未到」——last_scan null + scheduler_age 数值 = 重启后
  // 还没到首扫;老后端不回整段 → undefined,不显该句(维持现状)。
  auto_refresh?: {
    enabled: boolean;
    running: boolean;
    interval_s?: number | null;
    last_scan_age_s?: number | null;
    scheduler_age_s?: number | null;
  };
}

// Above this expanded-IP count the UI switches from table to CSV download.
// ResultTable paginates (renders only the current page slice), so DOM cost is
// constant regardless of total — the real ceiling is React state memory
// (results[] held in LookupView state, ~2KB/result → ~100MB at 50k).
export const TABLE_THRESHOLD = 50000;

export interface StreamOutcome {
  results: RowResult[];   // table mode: populated; csv mode: [](#678:含非 IP 行)
  csvDownloaded: boolean;
  invalidLines: number;
  error?: string | null;   // backend done.error (spec §4)
  error_code?: string | null;  // done.code(backend 语义码)或前端哨兵 "stream_truncated"(U1 视图层 i18n)
  total: number;
  // #678 切法一契约 §2:done.recognized = 非 IP 行数;只含 IP 的批次不带此键
  // (后端字节不变),前端缺省 undefined。
  recognized?: number;
  // #991 评审 P2-a:CSV 上传且首列之外有非空列被忽略的行数;
  // 纯单列批次不带此键,前端缺省 undefined。
  csvTruncatedLines?: number;
  // #1372(D8):被站点级类型开关拦下的行数;=0 时后端不带此键,前端缺省 undefined。
  keyTypeDisabledLines?: number;
}

/** demo 模式下后端要求查询接口带此 header(见 public-demo-mode spec;backend
 * main.py public_demo_guard 对 _DEMO_HEADER_PREFIXES 强校验,缺失 403)。 */
const DEMO_CLIENT_HEADER: Record<string, string> = { "x-ipradar-client": "web" };

export function apiFetch(url: string, init: RequestInit = {}): Promise<Response> {
  return fetch(url, {
    ...init,
    headers: { ...(init.headers as Record<string, string>), ...DEMO_CLIENT_HEADER },
  });
}


function apiError(
  res: Response,
  fallback: string,
  env: { code?: string; message?: string; retry_after?: number; detail?: { key_type?: string } | string | null } | null,
  cause?: unknown,
): ApiError {
  const err = new Error(env?.message || res.statusText || fallback) as ApiError;
  err.status = res.status;
  err.code = env?.code;
  // 429 限流的信封 retry_after 秒数(登录暴力破解守卫,Task 8 消费)
  err.retry_after = env?.retry_after;
  // 403 key_type_disabled 的类型名(#1372):信封形状 {"error":{code,message,detail?,retry_after?}},
  // key_type 在 detail 里(#1371 约定:detail={"key_type": "url"}),不在顶层。
  err.key_type = typeof env?.detail === "object" && env.detail != null ? env.detail.key_type : undefined;
  // #1797 评审 P1-1:detail 原样带出,409 source_not_removable 的原因在字符串 detail 里
  err.detail = env?.detail;
  err.reason = env?.code ?? res.headers.get("x-ipradar-reason");
  if (cause !== undefined) (err as { cause?: unknown }).cause = cause;
  return err;
}

async function throwApiError(res: Response, fallback: string): Promise<never> {
  try {
    const body = await res.json();
    throw apiError(res, fallback, body?.error ?? null);
  } catch (e) {
    if (e instanceof Error && (e as ApiError).status === res.status) throw e;
    // body 非 JSON:statusText/fallback 兑底
    throw apiError(res, fallback, null, e);
  }
}

// db-status 是演示守卫端点(backend _DEMO_HEADER_PREFIXES):#257 折并时因
// 头通道列「不收编」,#410(2026-11-22)改显式透传该头经 requestJson 收编
// (头缺失即 403,由 __tests__/api.demo.test.ts 钉住)。
export async function getDbStatus(): Promise<DbStatus> {
  return requestJson("/api/db-status", { headers: { ...DEMO_CLIENT_HEADER } }, "Failed to get database status");
}

export interface Progress {
  done: number;
  total: number;
}

// /api/query/stream 与 /api/upload/stream 的 NDJSON 事件面(backend 流式
// 查询协议;字段见 readStream 消费处)。键集与 backend/ipdb/_stream.py 的事件
// 构造函数(_row_event/_progress_event/_done_event,#495,#533 迁入)由机读契约
// 对拍:backend/tests/core/test_stream_contract.py。
// #678 切法一契约 §2:非 IP 行的 result 是 ObservableResult(靠 key_type 区分);
// IP 行的 result 一个字节不变。recognized = 非 IP 行数,只含 IP 的批次不带
// (契约 §2;与后端键序对拍:backend/tests/core/test_stream_contract.py,
// B3 落 recognized 后两侧对齐)。注释不得写进联合体内——机读对拍的小解析器
// 遇深度 0 的分号即停(评审 F1a P1-1)。
type StreamEvent =
  | { type: "start"; total: number }
  | { type: "row"; idx: number; result: RowResult }
  | { type: "progress"; done: number; total: number }
  | { type: "done"; invalid_lines?: number; ipv6_unsupported: number; recognized?: number; csv_truncated_lines?: number; key_type_disabled?: number; error?: string | null; code?: string | null };

// 表格/CSV 两种模式共用的按 idx 顺序取出(#495):流按各批完成先后吐 row,
// 每行带输入 idx;按 idx 逐个取出并从 Map 删掉(边取边删),同一查询两次
// 导出行序确定。idx ≥ total 的行取不到,与旧行为一致地丢弃。
// 边取边删是内存性质:消费方攒段时不会同时持有「全部散行 + 全部拼接段」
// (旧 reorderByIdx 会在写盘那一刻两份都在,约 2 倍行文本)。
function* drainByIdx<T>(byIdx: Map<number, T>, total: number): Generator<T> {
  for (let i = 0; i < total; i++) {
    const v = byIdx.get(i);
    if (v !== undefined) {
      byIdx.delete(i);
      yield v;
    }
  }
}

async function readStream(
  res: Response,
  onProgress: (p: Progress) => void,
  keepAlive?: () => void,
  // #827 流式上屏:table 模式下每收到一条 row 事件即回调(到达序,不重排);
  // csv 模式不回调(无表格可上屏)。返回值仍按 idx 重排,作一致性兜底。
  onRow?: (idx: number, result: RowResult) => void,
): Promise<StreamOutcome> {
  if (!res.body) throw new Error("Streaming not supported");
  const reader = res.body.getReader();
  const decoder = new TextDecoder();
  let buffer = "";
  let total = 0;
  let mode: "table" | "csv" | null = null;
  const resultsByIdx = new Map<number, RowResult>();
  const csvRowsByIdx = new Map<number, string>();
  const csvParts: string[] = [CSV_HEADER];
  // #1017 修批评审 P1-1:csv 模式也要署名(超过 5 万行的下载不走
  // buildCsvContent)。行到达时收本行命中的署名表源键,写盘前统一追加。
  const csvAttributionHits = new Set<string>();
  let invalidLines = 0;
  let error: string | null = null;
  let errorCode: string | null = null;
  let sawDone = false;
  // #678 切法一 F1a:csv 模式里是否出现过非 IP 行(决定导出头是否带 type 列)。
  let sawObservableCsv = false;
  let recognized: number | undefined;
  // #991 评审 P2-a:done.csv_truncated_lines 读入 outcome(纯单列批次 undefined)
  let csvTruncatedLines: number | undefined;
  // #1372:done.key_type_disabled 读入 outcome(>0 才有,缺省 undefined)
  let keyTypeDisabledLines: number | undefined;

  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    keepAlive?.();
    buffer += decoder.decode(value, { stream: true });
    const lines = buffer.split("\n");
    buffer = lines.pop()!;
    for (const line of lines) {
      if (!line.trim()) continue;
      let evt: StreamEvent;
      try { evt = JSON.parse(line) as StreamEvent; } catch { continue; }
      if (evt.type === "start") {
        total = evt.total;
        mode = total <= TABLE_THRESHOLD ? "table" : "csv";
      } else if (evt.type === "row") {
        const r = evt.result as RowResult;
        if (mode === "table") {
          resultsByIdx.set(evt.idx, r);
          onRow?.(evt.idx, r);
        } else {
          // CSV 模式同样按 idx 重排(#495):先按 idx 暂存,流结束后
          // (包括被截断的情况)统一排序写盘,导出行序不再取决于各批
          // 完成的先后(与手册一致)。
          // #678 切法一 F1a:行在到达时就地构建。#1488:混合批(出现非 IP
          // 行)的 IP 行在 ip 字段之后插空 type 字段,与非 IP 行列对齐;纯 IP
          // 批(全程无非 IP 行)在流结束后摘掉多余逗号,导出与 master 字节
          // 一致(见 csvIpRowWithEmptyType / csvIpRowWithoutEmptyType)。
          // #1652:混合批尾部还多一个空 popular_host 格,纯 IP 批一并摘掉。
          if (isObservableResult(r)) sawObservableCsv = true;
          for (const k of rowAttributionKeys(r)) csvAttributionHits.add(k);
          csvRowsByIdx.set(
            evt.idx,
            isObservableResult(r)
              ? buildObservableCsvRow(r)
              : csvIpRowWithEmptyType(buildCsvRow(r)),
          );
        }
      } else if (evt.type === "progress") {
        onProgress({ done: evt.done, total: evt.total });
      } else if (evt.type === "done") {
        sawDone = true;
        invalidLines = evt.invalid_lines ?? 0;
        error = evt.error ?? null;
        errorCode = evt.code ?? null;
        recognized = evt.recognized;
        csvTruncatedLines = evt.csv_truncated_lines;
        keyTypeDisabledLines = evt.key_type_disabled;
      }
    }
  }

  // done 未到即 EOF(代理截断/进程被杀的干净关闭): 不视为成功;挂前端
  // 哨兵 code "stream_truncated" 供视图层 i18n(U1)
  if (!sawDone && error == null) {
    error = "stream ended before done";
    errorCode = "stream_truncated";
  }

  if (mode === "csv") {
    // 流结束后按 idx 重排再写盘(包括被截断的情况,#495);逐段拼接、
    // 拼完即释放,沿用旧的 1000 行一段形状
    let batch: string[] = [];
    for (const row of drainByIdx(csvRowsByIdx, total)) {
      // #678 切法一 F1a:纯 IP 批摘掉 IP 行里多插的空 type 字段(导出与 master
      // 字节一致);混合批保留(IP 行 type 字段留空)。#1488:插入点在 ip 字段
      // 之后,不是行首逗号(行首逗号会把 IP 推进 type 列);可逆性依据见
      // csvIpRowWithoutEmptyType。
      batch.push(sawObservableCsv ? row : csvIpRowWithoutEmptyType(row));
      if (batch.length >= 1000) {
        csvParts.push(batch.join("\n") + "\n");
        batch = [];
      }
    }
    if (batch.length) csvParts.push(batch.join("\n") + "\n");
    if (csvParts.length > 1) {  // more than just the header → has rows
      // #678 切法一 F1a:混合批导出带 type 列头(契约 §2);纯 IP 批头不变。
      if (sawObservableCsv) csvParts[0] = CSV_HEADER_WITH_TYPE;
      // #1017 修批评审 P1-1:署名段接在数据行之后(前面的段都自带换行,
      // 署名行自身不带尾换行,与 buildCsvContent 的文件形状一致:末行不
      // 带换行);列数按这条路径实际用的那份表头算。流被截断的半份文件
      // 按已到达的行判,同一处代码。
      // #1079 评审批 P1:头部也写一份(表头行之后、数据行之前),与小批量
      // 导出 buildCsvContent 同形——表头段自带尾换行,插入段也补尾换行。
      if (csvAttributionHits.size > 0) {
        const columns = csvColumnCount(csvParts[0]);
        const attributionText = [...csvAttributionHits].sort()
          .map((src) => csvAttributionLine(src, columns)).join("\n");
        csvParts.splice(1, 0, attributionText + "\n");
        csvParts.push(attributionText);
      }
      downloadCsv(csvParts);
      return { results: [], csvDownloaded: true, invalidLines, error, error_code: errorCode, total, recognized, csvTruncatedLines, keyTypeDisabledLines };
    }
    return { results: [], csvDownloaded: false, invalidLines, error, error_code: errorCode, total, recognized, csvTruncatedLines, keyTypeDisabledLines };
  }

  // table mode — reassemble in idx order
  const results = [...drainByIdx(resultsByIdx, total)];
  return { results, csvDownloaded: false, invalidLines, error, error_code: errorCode, total, recognized, csvTruncatedLines, keyTypeDisabledLines };
}

function streamFetchTimeout(controller: AbortController, connectMs = 30_000, idleMs = 120_000) {
  let timer = setTimeout(() => controller.abort(), connectMs);
  return {
    resetIdle() {
      clearTimeout(timer);
      timer = setTimeout(() => controller.abort(), idleMs);
    },
    clear() {
      clearTimeout(timer);
    },
  };
}

// U1:流式守卫超时(30s 连接 / 120s 空闲)的 AbortError 转结构化
// code="timeout"(视图层据此 i18n);cause 保留原始 DOMException 供诊断。
function timeoutError(cause: unknown): ApiError {
  const err = new Error("Request timed out (120s idle)", { cause }) as ApiError;
  err.status = 0;
  err.code = "timeout";
  return err;
}

export async function queryIpsStream(
  ips: string[],
  onProgress: (p: Progress) => void,
  onRow?: (idx: number, result: RowResult) => void,
): Promise<StreamOutcome> {
  const controller = new AbortController();
  const { resetIdle, clear } = streamFetchTimeout(controller);
  try {
    const res = await apiFetch(`/api/query/stream`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ ips }),
      signal: controller.signal,
    });
    if (!res.ok) return throwApiError(res, "Query failed");
    resetIdle();
    return await readStream(res, onProgress, resetIdle, onRow);
  } catch (e) {
    if (e instanceof DOMException && e.name === "AbortError") {
      throw timeoutError(e);
    }
    throw e;
  } finally {
    clear();
  }
}

export async function uploadFileStream(
  file: File,
  onProgress: (p: Progress) => void,
  onRow?: (idx: number, result: RowResult) => void,
): Promise<StreamOutcome> {
  const form = new FormData();
  form.append("file", file);
  const controller = new AbortController();
  const { resetIdle, clear } = streamFetchTimeout(controller);
  try {
    const res = await apiFetch(`/api/upload/stream`, {
      method: "POST",
      body: form,
      signal: controller.signal,
    });
    if (!res.ok) return throwApiError(res, "Upload failed");
    resetIdle();
    return await readStream(res, onProgress, resetIdle, onRow);
  } catch (e) {
    if (e instanceof DOMException && e.name === "AbortError") {
      throw timeoutError(e);
    }
    throw e;
  } finally {
    clear();
  }
}

// #678 切法一 F1a(契约 §3):单键查询 GET /api/lookup?q=<键>。鉴权/限流与
// GET /api/lookup/{ip} 相同;演示站前缀 /api/lookup 已覆盖 → 照 getDbStatus
// 的做法显式透传演示守卫头(缺失 403)。400 invalid_key 时错误对象带 code
// (apiError 从信封 error.code 摘,与其它端点同一条路)。IP 键时 result
// 与 GET /api/lookup/{ip} 同形、related 为空。
export async function lookupKey(q: string): Promise<LookupKeyResponse> {
  return requestJson(`/api/lookup?q=${encodeURIComponent(q)}`, {
    headers: { ...DEMO_CLIENT_HEADER },
  }, "Failed to lookup key");
}

// ── 反查(#1033 K3,契约 = backend/ipdb/_api_models.py:170-183 ReverseLookupOut)──
// 网页恒匿名(请求不带 Authorization):每页最多 50 条、每分钟 6 次。
// 「值是 null 的键不出现在 JSON 里」(response_model_exclude_none)→ 可选字段
// 一律当作「可能没有」。name / q 原串一字不差(只编码,不去空白不改大小写)。
export interface ReverseItem {
  key_type: "domain" | "url" | "hash";
  key: string;      // 标准写法,原样放进 /api/lookup?q= 就能查
  source: string;
  last_seen: string; // 空串 = 没有
}

export interface ReverseSource {
  source: string;
  indexed: boolean;
  count?: number;       // indexed 为真才有
  reason?: string;      // indexed 为假才有:"not_built"
  psl_version?: string; // 主域名模式、已建且建时留了记录的源才有
}

export interface PslVersion {
  current: string;
  index_matches_current?: boolean; // false = 有的索引按另一版公共后缀列表建的
}

export interface ReverseLookupResponse {
  mode: "family" | "registrable_domain";
  group: { name?: string };
  status: "ok" | "partial" | "not_built" | "blocked" | "excluded" | "no_domain";
  total: number;  // 含被排除的当前查询对象自己
  offset: number;
  limit: number;
  returned: number;
  items: ReverseItem[];
  sources: ReverseSource[];
  psl_version?: PslVersion; // 只有主域名模式、而且不是 blocked 时才有
}

export interface ReversePagingOpts {
  offset?: number;
  exclude?: string;
}

// 下一页的 offset = 本页 offset + 本页 limit(不是 + returned):「排除自己」
// 在切页之后才做,某页可能少回一条,returned 比 limit 小不等于到底了。
// 任务书钉编码原串用 encodeURIComponent(不用 URLSearchParams:它把空格编
// 成 "+",与 lookupKey 的既有编码口径不一致)。
function reverseUrl(base: string, primary: string, opts?: ReversePagingOpts): string {
  const parts = [`${base}=${encodeURIComponent(primary)}`, `offset=${opts?.offset ?? 0}`];
  if (opts?.exclude !== undefined) parts.push(`exclude=${encodeURIComponent(opts.exclude)}`);
  return parts.join("&");
}

export async function lookupByFamily(
  name: string,
  opts?: ReversePagingOpts,
): Promise<ReverseLookupResponse> {
  return requestJson(`/api/lookup/by-family?${reverseUrl("name", name, opts)}`, {
    headers: { ...DEMO_CLIENT_HEADER },
  }, "Failed to reverse lookup by family");
}

export async function lookupByDomain(
  q: string,
  opts?: ReversePagingOpts,
): Promise<ReverseLookupResponse> {
  return requestJson(`/api/lookup/by-domain?${reverseUrl("q", q, opts)}`, {
    headers: { ...DEMO_CLIENT_HEADER },
  }, "Failed to reverse lookup by domain");
}

// ── 关系层(#1055 R3,契约 = backend/ipdb/_api_models.py:266-301 RelatedLookupOut)──
// 网页恒匿名,与两个反查端点共用后端匿名 6 次/分钟限流桶(_ratelimit.py
// REVERSE_ANON)。response_model_exclude_none:可选字段为 None 时整键省略
// (不是 null)→ 下面类型全按可选(?:)写。概览模式(不带 kind)后端禁止
// 传 offset/limit(backend/routers/query.py,带了直接 400);带 kind 翻页不传
// limit 时后端匿名默认回 50,前端翻页显式传 20。编码口径同 reverseUrl:
// encodeURIComponent 原串,不用 URLSearchParams(空格不编成 "+")。
export type RelatedKind =
  | "subdomain-of" | "hosted-on" | "resolves-to" | "alias" | "subdomains"
  | "resolved-by" | "aliased-by" | "urls-at" | "family";

// 九种组状态;loading = 该组索引正在后台重建(详情见 _related.py)。
export type RelatedStatus =
  | "ok" | "partial" | "not_built" | "blocked" | "off" | "invalid"
  | "loading" | "pending" | "not_applicable";

export type RelatedRelation = "resolves-to" | "hosted-on" | "subdomain-of" | "same-family";

export interface RelatedTarget {
  type: KeyType;
  value: string;
}

export interface RelatedItem {
  direction: "out" | "in";
  // 已知四种之外允许后端未来加新动词(前端未知动词回退原串)
  relation: RelatedRelation | string;
  target: RelatedTarget;
  source: string;
  first_seen?: string;
  last_seen?: string;
  observations?: number;
  current?: boolean;
}

export interface RelatedGroup {
  kind: RelatedKind | string;
  status: RelatedStatus | string;
  source_kind: "derived" | "revindex" | "dns" | string;
  total?: number;      // blocked 恒有;ok/partial 才保证有
  offset?: number;
  limit?: number;
  returned: number;
  window_days?: number;
  items: RelatedItem[];
}

export interface RelatedLookupResponse {
  key: KeyRef;
  groups: RelatedGroup[];
}

export interface RelatedLookupOpts {
  kind?: RelatedKind | string;
  offset?: number;
  limit?: number;
}

// 概览:只拼 q;仅 kind 非空才拼 kind/offset/limit(概览/空 kind 绝不带翻页
// 参数,后端 400;评审 R3 P2-1 / 任务书 §3.1)。
function relatedUrl(q: string, opts?: RelatedLookupOpts): string {
  const parts = [`q=${encodeURIComponent(q)}`];
  if (opts?.kind) {
    parts.push(`kind=${encodeURIComponent(opts.kind)}`);
    if (opts.offset !== undefined) parts.push(`offset=${opts.offset}`);
    if (opts.limit !== undefined) parts.push(`limit=${opts.limit}`);
  }
  return parts.join("&");
}

export async function lookupRelated(
  q: string,
  opts?: RelatedLookupOpts,
): Promise<RelatedLookupResponse> {
  return requestJson(`/api/lookup/related?${relatedUrl(q, opts)}`, {
    headers: { ...DEMO_CLIENT_HEADER },
  }, "Failed to lookup related");
}

/** 多 feed 源的每家出版方健康(T5 cloud_ranges:AWS/Google/Azure/Oracle
 *  Cloud/Alibaba)。backend _omit_null_feeds:单 feed 源响应中省略 feeds 键
 *  (响应形状零变化红线)→ 前端必须可选。 */
export interface FeedHealth {
  name: string;
  last_updated: string | null;
  is_stale: boolean;
}

export interface SourceHealth {
  name: string;
  loaded: boolean;
  record_count: number;
  covered_ips: number;
  last_updated: string | null;
  is_stale: boolean;
  error: string | null;
  // T6 告警诊断对(backend _registry source_info 合并,_alerts 近 90d 间隔
  // 中位数):content_age_h = now - 原始文件 mtime(小时);observed_interval_h
  // = 实测更新节奏(小时)。null = 无文件 / 事件 <5 条 / 读取失败(后端
  // 永不让 /api/sources 500)。content_age_h 可为负(时钟回拨/未来 mtime),
  // 展示层负责 clamp 0(见 SourcesPage fmtHours)。
  content_age_h: number | null;
  observed_interval_h: number | null;
  // #1677:内容未变三键(设计件 §4)。content_unchanged_h = now − 当前
  // 内容首见时刻(小时);content_same_fetches = 这份内容已连续拉到的
  // 次数;content_stalled = 是否过了内容停更线(含 ≥2 次前提)。
  // null/undefined = 旧 payload 或无状态行(展示层出 "—",同 content_age_h)。
  content_unchanged_h?: number | null;
  content_same_fetches?: number | null;
  content_stalled?: boolean;
  // 配置刷新周期(scheduler 档位:声明 refresh_period_h 的按声明周期排期;未声明的 stale_days<=1 → 12h,否则 stale_days×24h;
  // backend _registry source_info 经 _scheduler._period_of 换算)。更新列第二
  // 段渲染此值(2026-10-15 裁决:实测中位数退告警侧,observed_interval_h 仍随
  // payload 下发但仅诊断用)。可选键:旧 payload 无此键 → 展示层按 null 出 "—"。
  refresh_period_h?: number | null;
  feeds?: FeedHealth[] | null;
  // #1372:该源是否产出 IP 行(纯域名源为 false);旧 payload 无此键 → 视为 true。
  ip_rows?: boolean;
}

/** 每源最近考分徽章(/api/sources 聚合,backend _eval_reader.read_overview)。
 *  verdict 精确串集含 "NO-DATA"(feed empty / record-count 坍塌 —— W4
 *  verdict.py 钉死,reason ∈ empty/collapsed):源未在贡献,渲染灰底红字。 */
export interface EvalInfo { verdict: string; at: string }

export type SourceKeysStatus = "ok" | "lagging" | "unknown" | "not_built";

// 源键行类型(#1372,#1371 约定):源在代码里声明自己出哪几类,取值 ⊆ 三类,
// 顺序固定 domain → url → hash。与上方既有 KeyType(查询键空间,含 ipv4/ipv6)
// 是两个概念——名字不同,一个概念一个拼写。
export type SourceKeyType = "domain" | "url" | "hash";

export interface SourceKeyCounts {
  domain: number;
  url: number;
  hash: number;
}

// 证据索引状态块(#1002):仅带证据索引的源出现,其余源无 keys 键(回应字节不变)。
export interface SourceKeys {
  status: SourceKeysStatus;
  epoch: number | null;
  built_at: string | null;
  total: number | null;
  counts: SourceKeyCounts | null;
}

// #1999:哈希留档状态(后端 RetentionLagOut 同形;age_s 含义随 state:
// interrupted / longRunning = 本轮归档开始至今秒数,其余 = 键库纪元提交至今秒数)。
export interface RetentionLag {
  state: "ok" | "behind" | "interrupted" | "long_running" | "anomaly"; // #1999 R1 裁决通过(2026-12-26):anomaly 为第五种可见状态
  archived_epoch: number | null;
  keys_epoch: number;
  age_s: number | null;
}

export interface SourceInfo {
  name: string;
  enabled: boolean;
  category: "geo_asn" | "threat" | "asset" | "other";
  archetype: "offline";
  fields: string[];
  reliability: number;
  authoritative_for: string[];
  classification_type: string | null;
  url: string | null;
  stale_days: number | null;
  eval: EvalInfo | null;
  health: SourceHealth;
  keys?: SourceKeys;
  // #1372:带证据索引源的类型声明(= 后端 key_types 类属性);纯 IP 源无此键。
  key_types?: SourceKeyType[];
  // #1622:数据许可声明(闭集值;unknown ≠ 清白)+ 署名 {name,url[,text]}。
  data_license?: string | null;
  attribution?: { name: string; url: string; text?: string } | null;
  // #1747:停用原因(许可停用·代码钉死源才有;其余源无此键)。
  disabled_reason?: string | null;
  // #1797 T4:数据目录声明源才有(后端只对 declared_in == "data" 的源写这两键);
  // 仓内源无此键 = 没有移除入口。
  declared_in?: "data";
  declaration_path?: string;
  // #1857:私源标记(env 私源 ∪ 数据目录声明源,后端注册表 _PRIVATE 同集)。
  private: boolean;
  // #1999:哈希留档状态;没有留档关系的源为 null(后端写 null 不删键)。
  retention_lag?: RetentionLag | null;
}

// #1797 T4b:重新扫描 / 移除的返回(后端 RescanResultOut;两个接口共用形状)。
// 扫描即使有文件出错也回 200:错误是结果的一部分,不是请求失败。
export type RescanFileStatus =
  | "added" | "updated" | "unchanged" | "error"
  | "removed" | "superseded" | "skipped";

export interface ScannedFile {
  file: string;                 // 相对数据目录的路径(如 sources.d/foo.yaml)
  kind: "yaml" | "py";
  name: string | null;          // 编译出的源名;解析不了为 null
  status: RescanFileStatus;
  line: number | null;
  reason: string | null;        // 面板原样显示后端原因,前端不另写一套
}

export interface PoolRecycle {
  attempted: boolean;           // 名单变了才尝试换池
  rebuilt: boolean;
  mode: "shared" | "key" | "none";
  reason: string | null;
}

export interface RescanResult {
  applied: boolean;
  changed: string[];
  not_applied_reason: string | null;
  files: ScannedFile[];
  pool: PoolRecycle;
}

// ── 取数助手(票 #257 折并)──
// 同形取数样板「fetch → 非 ok 抛信封错 → 按形状取结果」曾逐字拷贝 34 处
// (dryer 0.82 阈值报 23 对,2026-10-31 普查,票 #257),收编为两个助手:
//   requestJson —— 返回 JSON body 的端点;
//   requestVoid —— 成功无 body 的控制端点(204)。void 端点不读 json():
//                  空 body 会抛 SyntaxError,故与 requestJson 分立。
// init 为 undefined 时保持单参 fetch(url)——既有测试按此调用形状断言
// (TaskProvider 重同步钉 /api/tasks 单参、ops 面钉 calls[0][1] undefined)。
// 语义不同不收编(见各自注释):apiFetch 演示头通道中需原始 Response 的
// 流式与 STIX blob 下载、202/409 同吃、adminMe 401→null 降级、adminLogout 静默容错。
// db-status 原列头通道不收编,#410 改显式透传头收编(见 getDbStatus 注释)。
async function requestJson<T>(
  url: string,
  init: RequestInit | undefined,
  fallback: string,
): Promise<T> {
  const res = init === undefined ? await fetch(url) : await fetch(url, init);
  if (!res.ok) return throwApiError(res, fallback);
  return res.json();
}

async function requestVoid(url: string, init: RequestInit, fallback: string): Promise<void> {
  const res = await fetch(url, init);
  if (!res.ok) return throwApiError(res, fallback);
}

export async function getSources(): Promise<SourceInfo[]> {
  return requestJson("/api/sources", undefined, "Failed to load sources");
}

// 按键类型站点级开关(#1372,D4/#1371 约定):状态存 source_state.json,
// 关掉 = 整站不查该类,数据与刷新不受影响。
export interface KeyTypesState {
  enabled: Record<SourceKeyType, boolean>;
}

export async function getKeyTypes(): Promise<KeyTypesState> {
  return requestJson("/api/sources/key-types", undefined, "Failed to load key-type switches");
}

export async function setKeyTypeEnabled(type: SourceKeyType, enabled: boolean): Promise<KeyTypesState> {
  return requestJson("/api/sources/key-types", {
    method: "PATCH",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ type, enabled }),
  }, "Failed to update key-type switch");
}

export async function setSourceEnabled(name: string, enabled: boolean): Promise<SourceInfo> {
  return requestJson(`/api/sources/${encodeURIComponent(name)}`, {
    method: "PATCH",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ enabled }),
  }, "Failed to update source");
}

// 运行期加减源(#1797 T4b):两个都走管理鉴权;失败 reject 信封错误,
// 照 cancelTask 旁边的统一处理(status+code+message)。
export async function rescanSources(): Promise<RescanResult> {
  return requestJson("/api/sources/rescan", { method: "POST" }, "Failed to rescan sources");
}

export async function removeSource(name: string): Promise<RescanResult> {
  return requestJson(`/api/sources/${encodeURIComponent(name)}`, { method: "DELETE" }, `Failed to remove ${name}`);
}

// 已移除源的残留清盘(#1799 单元 2,design-T5 B/C 节):GET 列清单、POST 两段式
// —— 只有 apply=true 才删,缺省只列不删;错误照信封(status+code)抛。
export interface ResidueEntry {
  path: string;
  kind: string; // "file" | "dir" | "link"
  bytes: number;
}
export interface ResidueItem {
  name: string;
  entries: ResidueEntry[];
  total_bytes: number;
}
export interface ResidueList {
  enabled: boolean;
  residue: ResidueItem[];
}
export interface PurgeResult {
  name: string;
  applied: boolean;
  entries: ResidueEntry[];
  total_bytes: number;
}

export async function getResidue(): Promise<ResidueList> {
  return requestJson("/api/sources/residue", undefined, "Failed to load residue list");
}

export async function purgeResidue(name: string, apply: boolean): Promise<PurgeResult> {
  return requestJson(`/api/sources/residue/${encodeURIComponent(name)}/purge`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ apply }),
  }, `Failed to purge ${name}`);
}

// A2 双轨展示:模型评估最新报告里的每源实测 θ(印证率,advisory)。
// theta/ci_* 对未入模源(monopoly-only / 无证据)为 null;API 层已剥离 pairs。
export interface EvalModelScore {
  source: string;
  theta: number | null;
  ci_lo: number | null;
  ci_hi: number | null;
  declared_r: number | null;
}

export interface EvalModel {
  scores?: EvalModelScore[];
}

// 无模型报告时返回 null(页面渲染 θ 列为 —);HTTP 错误照常抛出,由调用方降级。
export async function fetchEvalModel(): Promise<EvalModel | null> {
  const res = await requestJson<{ latest?: EvalModel }>("/api/eval/model", undefined, "Failed to load eval model");
  return res?.latest ?? null;
}

// --- Task client: enqueue / control / subscribe (SSE) ---

// /api/events SSE 消息负载(backend 任务流协议)。可选字段容缺:老事件/
// 边界事件可能缺 task/batch;消费方(taskEvents 的 applyEvent)自行窄化。
export type TaskEvent =
  | { type: "snapshot"; data?: { tasks: TaskState[]; batch: BatchState | null; logs?: Record<string, string[]> } }
  | { type: "task"; task?: TaskState }
  | { type: "task_progress"; task_id?: string; received?: number; total?: number }
  | { type: "task_log"; task_id?: string; line?: string } // ops 轮 stderr [turn]/[tool]/[tool-result] 行(P2;票 #142 修约后含参数摘要与完成行)
  | { type: "batch"; batch?: BatchState | null }
  | { type: "done"; batch?: BatchState | null };

export interface TaskState {
  id: string;
  source: string;
  host: string | null;
  // running = ops 轮相位(P2 票 #134,source="ops";源任务不用——不含
  // running → 轮次不阻查询门,冷启动验收 1)
  state: "queued" | "throttled" | "downloading" | "loading" | "running" | "done" | "failed" | "cancelled";
  error: string | null;
  error_code?: string | null; // failed 语义码;ops 轮 = 信封 error.code 九词闭集透传
  batch_id: string | null;
  received?: number;   // 阶段内进度(相位语义):downloading=字节,loading=记录数
  total?: number;      // 分母;0/缺失=未知(Content-Length 缺失或生成器路径)
  frozenFrac?: number; // 终态冻结分数(taskEvents 的 applyEvent 在 failed/cancelled 事件时拷贝落位)
}

export interface BatchState {
  id: string;
  state: "running" | "paused" | "done";
  done: number;
  total: number;
}

export interface TasksSnapshot {
  tasks: TaskState[];
  batch: BatchState | null;
  // ops 轮日志尾(2026-10-26 修,backend snapshot "logs" 面,键=task_id):
  // 中途开页/SSE 重连播种订阅前已发的 task_log 行;源任务无此面。
  logs?: Record<string, string[]>;
}

export async function getTasks(): Promise<TasksSnapshot> {
  return requestJson("/api/tasks", undefined, "Failed to load tasks");
}

export async function enqueueBatch(): Promise<{ batch_id: string | null; refreshed?: number }> {
  return requestJson("/api/update-db", { method: "POST" }, "Failed to start batch");
}

export async function enqueueSingle(name: string): Promise<{ task_id: string }> {
  return requestJson(
    `/api/sources/${encodeURIComponent(name)}/update`,
    { method: "POST" },
    `Failed to update ${name}`,
  );
}

// 控制类端点成功无业务 body;失败必须 reject(U7:此前非 ok 静默吞掉,
// 按钮点击零反馈)。reject 走统一信封 throwApiError(status+code+message)。
export async function cancelTask(id: string): Promise<void> {
  await requestVoid(`/api/tasks/${encodeURIComponent(id)}/cancel`, { method: "POST" }, "Failed to cancel task");
}

export async function cancelBatch(): Promise<void> {
  await requestVoid("/api/update-db/cancel", { method: "POST" }, "Failed to cancel batch");
}

export async function pauseBatch(): Promise<void> {
  await requestVoid("/api/update-db/pause", { method: "POST" }, "Failed to pause batch");
}

export async function resumeBatch(): Promise<void> {
  await requestVoid("/api/update-db/resume", { method: "POST" }, "Failed to resume batch");
}

/**
 * Subscribe to task updates via SSE. `onEvent` receives each parsed JSON
 * payload; `onReconnect` fires on each (re)connection so the caller can
 * re-fetch a snapshot via `getTasks`. Returns an unsubscribe that closes
 * the EventSource. The browser handles auto-reconnect natively.
 *
 * `onSessionDead` fires when an onerror probe finds the admin session gone
 * (`adminMe()` → null, i.e. 401/503): the stream is closed (stopping the
 * native reconnect loop against a dead session) right before the callback.
 * A failed probe (network error) counts as session-alive — no close, no kick.
 *
 * `onDisconnect` (U8) fires synchronously at the top of onerror, before the
 * probe resolves: the stream dropped and the browser is natively reconnecting
 * — callers surface a transient "reconnecting" hint; recovery is signalled by
 * `onReconnect` (onopen). Purely advisory: no new wire protocol or heartbeat.
 */
export function subscribeTasks(
  onEvent: (e: TaskEvent) => void,
  onReconnect?: () => void,
  onSessionDead?: () => void,
  onDisconnect?: () => void,
): () => void {
  const es = new EventSource("/api/events");
  es.onmessage = (m: MessageEvent) => {
    try {
      onEvent(JSON.parse(m.data));
    } catch {
      /* skip malformed payload */
    }
  };
  es.onopen = () => onReconnect?.();
  // 会话死自愈:一次 onerror 至多探测一次 adminMe;null(401/503)= 会话
  // 真死 → 关流断原生重连并踢出;会话仍在则不动,交浏览器原生重连;探测
  // 自身网络错按正常处理(catch 吞掉),绝不误杀活会话。
  es.onerror = () => {
    // U8:断线即置位(浏览器原生重连中);恢复由 onopen→onReconnect 清。
    // 先于探测发出:会话真死时调用方随即被 onSessionDead 卸载,横幅无关紧要。
    onDisconnect?.();
    adminMe()
      .then((me) => {
        if (me == null) {
          es.close();
          onSessionDead?.();
        }
      })
      .catch(() => { /* probe failed — assume alive, native reconnect continues */ });
  };
  return () => es.close();
}

// --- Version / self-update (in-app update spec) ---

export interface VersionInfo {
  current: string;
  latest: string | null;
  update_available: boolean;
  summary: string | null;
  release_url: string;
  self_update_enabled: boolean;
  public_demo: boolean;
}

export async function getVersion(refresh = false): Promise<VersionInfo> {
  return requestJson(`/api/version${refresh ? "?refresh=1" : ""}`, undefined, "Failed to check version");
}

let publicDemoCache: Promise<boolean> | null = null;

/** 探测公共 demo 模式(缓存;失败按非 demo=false,自部署安全默认)。 */
export function getPublicDemo(): Promise<boolean> {
  if (!publicDemoCache) {
    publicDemoCache = getVersion()
      .then((v) => v.public_demo)
      .catch(() => false);
  }
  return publicDemoCache;
}

export interface UpdateStatus {
  state: "idle" | "updating" | "failed";
  error?: string | null;
  at?: string | null;
}

// 不走 requestJson:202/409 都算"已接受",调用方按 status 分支;网络层错误才 reject
export async function postUpdate(token: string): Promise<{ ok: boolean; status: number; body: unknown }> {
  const res = await fetch("/api/update", {
    method: "POST",
    headers: { Authorization: `Bearer ${token}` },
  });
  return { ok: res.ok, status: res.status, body: await res.json().catch(() => null) };
}

export async function getUpdateStatus(): Promise<UpdateStatus> {
  return requestJson("/api/update/status", undefined, "Failed to get update status");
}

// --- Admin session (three-tier auth, spec 2026-09-21 §9) ---

// GET /api/users/me 的 UserRead(本前端只用 email;Task 9 按需扩字段)
export interface AdminUserRead {
  id: string;
  email: string;
}

// 登录成功是 204 无 body(CookieTransport 硬编码)——会话在 HttpOnly cookie
// ipradar_admin,勿解析 json;失败走统一信封 throwApiError(status/code/
// retry_after 随 Error 走)。表单编码 username/password 是 fastapi-users 约定。
export async function adminLogin(email: string, password: string): Promise<void> {
  await requestVoid("/api/auth/jwt/login", {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ username: email, password }),
  }, "Login failed");
}

export async function adminLogout(): Promise<void> {
  await fetch("/api/auth/jwt/logout", { method: "POST" });
}

// 未登录(401)/admin 未配置(503)都返回 null —— 调用方按未登录处理;
// 网络层错误 reject,由调用方降级。
export async function adminMe(): Promise<AdminUserRead | null> {
  const res = await fetch("/api/users/me");
  return res.ok ? res.json() : null;
}

// --- Admin API keys(Task 5 契约 FROZEN,snake_case 字段) ---

// 密钥元数据 —— 绝不含 JWT 本体(list 单项 / PATCH 返回形状)。
// sources: null = 全部公开源;web: demo 网页身份种子行(demoweb,只读)。
export interface ApiKeyMetaInfo {
  sub: string;
  name: string;
  created_at: string | null;
  last_used_at: string | null;
  disabled: boolean;
  sources: string[] | null;
  web: boolean;
}

// 列表按创建时间倒序(最新在前),从不返回 key 本体。
export async function listAdminKeys(): Promise<ApiKeyMetaInfo[]> {
  return requestJson("/api/admin/keys", undefined, "Failed to list keys");
}

// 201 返回 {key, meta}:完整 JWT 仅此一次,调用方必须当场展示给用户。
// sources 缺省/null = 全部公开源;显式列表 = 该键专属源集合。
export async function createAdminKey(
  name: string,
  expiresDays?: number,
  sources?: string[] | null,
): Promise<{ key: string; meta: ApiKeyMetaInfo }> {
  return requestJson("/api/admin/keys", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ name, expires_days: expiresDays, sources }),
  }, "Failed to create key");
}

// 编辑源集合 = PATCH {"sources": [...] | null};null = 重置为全部公开源。
export async function setAdminKeySources(
  sub: string,
  sources: string[] | null,
): Promise<ApiKeyMetaInfo> {
  return patchAdminKey(sub, { sources }, "Failed to update key sources");
}

// admin 密钥面共用同一 PATCH 端点(/api/admin/keys/:sub),载荷单键
// (sources / disabled);返回更新后的 meta。
function patchAdminKey(
  sub: string,
  payload: Record<string, unknown>,
  fallback: string,
): Promise<ApiKeyMetaInfo> {
  return requestJson(`/api/admin/keys/${encodeURIComponent(sub)}`, {
    method: "PATCH",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  }, fallback);
}

// 吊销 = PATCH {disabled:true};返回更新后的 meta。
export async function revokeAdminKey(sub: string): Promise<ApiKeyMetaInfo> {
  return patchAdminKey(sub, { disabled: true }, "Failed to revoke key");
}

// 启用 = PATCH {disabled:false}(revokeAdminKey 镜像,同一端点);返回更新后的 meta。
export async function enableAdminKey(sub: string): Promise<ApiKeyMetaInfo> {
  return patchAdminKey(sub, { disabled: false }, "Failed to enable key");
}

// DELETE 成功是 204 无 body。
export async function deleteAdminKey(sub: string): Promise<void> {
  await requestVoid(`/api/admin/keys/${encodeURIComponent(sub)}`, { method: "DELETE" }, "Failed to delete key");
}

// ── ops 运营面(P4,票 #136;契约真源 = backend/routers/ops.py ops 路由 +
// _api_models.py Ops* 模型,P2/P3 冻结面;票 #140 +2:agent 配置)── admin 鉴权
// 走同源 cookie 会话,与密钥/token 面同惯例;错误统一走
// throwApiError(status+code+message)。

export type OpsRoundType = "health" | "discover";

// 202 → {task_id};串行车道占用 → 409 eval_busy(拒绝不排队,admin 重试)。
export async function startOpsRound(
  type: OpsRoundType,
  input: string,
): Promise<{ task_id: string }> {
  return requestJson("/api/ops/rounds", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ type, input }),
  }, "Failed to start ops round");
}

export interface OpsPackageInfo {
  name: string;
  size: number;
  modified: string; // ISO-UTC
  /** 首行 `# ` 后文本(档案页第 1 步);旧格式包 = null(行里不显结论,不编) */
  headline?: string | null;
  /** 正文第一个 `**结论:` 行去标记(#961 跟进:存量旧报告状态翻译原料);没有 = null */
  conclusion?: string | null;
  /** 档位推导原料(结论行或分型读数原文;后端不推档位,推导统一在 opsReport.legacyStatus);没有 = null */
  tier_hint?: string | null;
}

export async function listOpsPackages(): Promise<OpsPackageInfo[]> {
  const r = await requestJson<{ packages: OpsPackageInfo[] }>("/api/ops/packages", undefined, "Failed to load packages");
  return r.packages;
}

// OpsFileTextOut 系全文端点(GET → 单字段 {text}):包/台账/判例/待审条目
// 四端点共用;渲染归本层。
async function requestText(url: string, fallback: string): Promise<string> {
  return (await requestJson<{ text: string }>(url, undefined, fallback)).text;
}

// 包/台账/判例全文逐字(OpsFileTextOut.text;渲染归本层)。
export async function readOpsPackage(name: string): Promise<string> {
  return requestText(`/api/ops/packages/${encodeURIComponent(name)}`, "Failed to load package");
}

// 台账结构化接口(档案页第 2 步·历史执行 T4;后端 _ops_read.ledger_overview,
// 响应模型 OpsLedgerRecordsOut)。旧全文接口 /api/ops/ledger 保留在后端,前端
// 不再消费(旧切列随本票退役,设计 ledger-design.md §2.1)。
export interface OpsLedgerUsage {
  in?: string;
  out?: string;
  total?: string;
  cost?: string;
}

export interface OpsLedgerRecord {
  line_no: number;
  raw: string;
  date: string;
  kind: string;
  event: string;
  round_type: string;
  round_id: string;
  start_hhmm: string;
  model_label: string;
  usage: OpsLedgerUsage | null;
  note_raw: string;
  error_code: string;
  channel: string;
  breaker_code: string;
  consec: number | null;
  threshold: number | null;
  malformed: boolean;
  extra_note: string;
}

// 折叠组(裁决 2:启动失败同日同型 ≥2 折一行;后端 fold_spawn_failures)。
// 无 first/last 时间:启动失败行只有日期列,组内时刻不可得(宁少算不编造);
// 被折明细仍留在 records,展开按 line_nos 取原文。
export interface OpsLedgerFoldGroup {
  date: string;
  round_type: string;
  count: number;
  line_nos: number[];
  codes: Record<string, number>;
}

export interface OpsLedgerAggScope {
  ok_by_type: Record<string, number>;
  failed_by_code: Record<string, number>;
  spawn_failed_by_code: Record<string, number>;
  cancelled: number;
  breaker_events: number;
  cost_ok: number | null;
  cost_failed: number | null;
  cost_other: number | null;
  cost_total: number | null;
  cost_missing_rows: number;
  usage_totals: { in: number | null; out: number | null; total: number | null };
}

export interface OpsLedgerOverview {
  records: OpsLedgerRecord[];
  other_records: OpsLedgerRecord[];
  fold_groups: OpsLedgerFoldGroup[];
  aggregates: { by_month: Record<string, OpsLedgerAggScope>; by_day: Record<string, OpsLedgerAggScope>; total: OpsLedgerAggScope };
  /** 缺省筛选行数(裁决 4,后端算好;样本 = 148)。 */
  n: number;
}

export async function readOpsLedgerRecords(): Promise<OpsLedgerOverview> {
  return requestJson("/api/ops/ledger/records", undefined, "Failed to load ledger");
}

// 轮次汇总(设计 §2.3:按请求 ID 批读 rounds/<ID>/,mtime 缓存在后端;
// 后端上限 100 个 ID,前端分批)。键 = 轮次 ID,缺目录/缺文件回空项非 404。
export interface OpsRoundSummary {
  steps_s: number | null;
  /** 逐步时序(修批 P2-1:后端 OpsRoundStepOut 形;无 dur_ms 证据 = 原 null 不编)。 */
  steps: Array<{ name: string | null; dur_ms: number | null }> | null;
  /** 本月花费 / 上限(后端取 state.json monthly_admission;缺 = null)。 */
  monthly: { spend: number | null; cap: number | null } | null;
  wall_s: number | null;
  model_calls: number | null;
  cost: number | null;
  status: string | null;
  stage: string | null;
  error_code: string | null;
  started_at: string | null;
  updated_at: string | null;
  has_budget: boolean;
}

export async function readOpsRoundsSummary(
  ids: string[],
): Promise<Record<string, OpsRoundSummary>> {
  const r = await requestJson<{ rounds: Record<string, OpsRoundSummary> }>(
    `/api/ops/rounds/summary?ids=${encodeURIComponent(ids.join(","))}`,
    undefined,
    "Failed to load round summaries",
  );
  return r.rounds;
}

// kws:空串 = 全量倒序;非空 = 词法检索(逗号/空白分隔多词,后端 rg OR)。
export async function listOpsPrecedents(kws = ""): Promise<string[]> {
  const url = kws
    ? `/api/ops/precedents?kws=${encodeURIComponent(kws)}`
    : "/api/ops/precedents";
  const r = await requestJson<{ precedents: string[] }>(url, undefined, "Failed to load precedents");
  return r.precedents;
}

export async function readOpsPrecedent(name: string): Promise<string> {
  return requestText(`/api/ops/precedents/${encodeURIComponent(name)}`, "Failed to load precedent");
}

export type OpsRulingVerdict = "agreed" | "overruled" | "amended";

export interface OpsRulingResult {
  created: boolean; // false = 幂等零副作用(重复同裁)
  precedent: string;
  superseded: string | null; // 被取代的旧条目(原条目永不删)
  queue_appended: boolean; // 裁⑦「已批准待集成」清单是否新入行
}

// 人裁三动作;suggestion = 包内建议原文逐字(后端幂等键入参)。
export async function postOpsRuling(
  pkg: string,
  suggestion: string,
  verdict: OpsRulingVerdict,
  amendment?: string,
): Promise<OpsRulingResult> {
  return requestJson("/api/ops/ruling", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      package: pkg, suggestion, verdict,
      ...(verdict === "amended" ? { amendment } : {}),
    }),
  }, "Failed to record ruling");
}

// 导出 = 全量判例 + 台账(确定性 zip);鉴权同 cookie,Blob 落地下载。
export async function exportOpsPrecedents(): Promise<Blob> {
  const res = await fetch("/api/ops/precedents/export.zip");
  if (!res.ok) return throwApiError(res, "Failed to export precedents");
  return res.blob();
}

// ── 管理后台按需导出(#2135 U3;契约真源 = 任务书 U2「端点与校验」/ U3「api.ts 加什么」)──
// #2135 U2 回报订正:ExportStatusOut 无 schema 字段,retained 恒在场;
// available:false 时 table 为 null。
export interface ExportStatus {
  available: boolean;
  error: string | null;
  last_attempt: { started_at: string; finished_at: string | null; ok: boolean; stage: string; error: string | null } | null;
  table: { date: string; bytes: number; geo: { state: "filled" | "partial" | "skipped"; reason: string | null } } | null;
  retained: string[];
  retained_bytes: number | null;
  keep_days: number | null;
  max_bytes: number | null;
  retention_over_cap: boolean;
  counts: { units: number; malicious: number } | null;
}

export interface ExportIpFilters {
  classes: string[];
  minConfidence: number;
  minSources: number;
  sources: string[];
  country: string[];
  asn: string[];
  family: "all" | "4" | "6";
  includeCidr: boolean;
}

// 筛选条件 → 查询串(ips 下载与数行数共用,两端不会漂)。多值参数一个值
// 一个键(classes=a&classes=b);等于缺省值的参数不写(min_confidence 0、
// min_sources 1、family all、include_cidr false、空列表);country 转大写再去空格。
function ipFilterQuery(f: ExportIpFilters): string {
  const params = new URLSearchParams();
  for (const c of f.classes) params.append("classes", c);
  if (f.minConfidence !== 0) params.set("min_confidence", String(f.minConfidence));
  if (f.minSources !== 1) params.set("min_sources", String(f.minSources));
  for (const s of f.sources) params.append("sources", s);
  for (const c of f.country) {
    const v = c.trim().toUpperCase();
    if (v !== "") params.append("country", v);
  }
  for (const a of f.asn) {
    const v = a.trim();
    if (v !== "") params.append("asn", v);
  }
  if (f.family !== "all") params.set("family", f.family);
  if (f.includeCidr) params.set("include_cidr", "true");
  return params.toString();
}

// 下载直链(浏览器原生 <a download>,照 NetBox 列表页导出的做法:
// netbox/object_actions.py BulkExport;地址可复制、可重开,不经 Blob)。
export function exportUrl(kind: "ips", filters: ExportIpFilters, format: "txt" | "csv"): string;
export function exportUrl(kind: "keys", keyType: "domain" | "url" | "hash", sources: string[]): string;
export function exportUrl(
  kind: "ips" | "keys",
  filtersOrType: ExportIpFilters | "domain" | "url" | "hash",
  formatOrSources?: "txt" | "csv" | string[],
): string {
  if (kind === "ips") {
    const query = ipFilterQuery(filtersOrType as ExportIpFilters);
    return `/api/admin/export/ips?${query}${query ? "&" : ""}format=${formatOrSources as string}`;
  }
  const params = new URLSearchParams();
  params.set("key_type", filtersOrType as string);
  for (const s of (formatOrSources ?? []) as string[]) params.append("sources", s);
  return `/api/admin/export/keys?${params.toString()}`;
}

export async function getExportStatus(): Promise<ExportStatus> {
  return requestJson("/api/admin/export/status", undefined, "Failed to load export status");
}

export async function countExportIps(filters: ExportIpFilters): Promise<{ table_date: string; rows: number }> {
  return requestJson(`/api/admin/export/ips/count?${ipFilterQuery(filters)}`, undefined, "Failed to count export rows");
}

// ── ops 待审条目面(P1 §1/§3,票 #153/#155;契约真源 = GET /api/ops/items +
// GET /api/ops/items/{id} + POST /api/ops/items/{id}/review + _api_models.py
// OpsItem* 模型)── 十字段冻结(spec #152);列表序 = 后端已排序
// (active 先见/severity 降序/cause_group 升序),前端不重排;四键 verdict
// 闭集 {agree, modify, ignore, snooze} 真源 = spec #152 §3(与后端
// _ops_review.REVIEW_VERDICTS 对拍,防第二拼写)。
export interface OpsItem {
  id: string;
  action: string;
  args: Record<string, unknown>;
  evidence: Record<string, unknown>;
  impact: string;
  rollback: string;
  dedup_key: Record<string, unknown>;
  severity: string;   // 闭集 high|medium|low(真源 = _ops_items.ITEM_SEVERITIES)
  cause_group: string;
  status: string;     // active|snoozed|done|dismissed(snoozed 到期由读面呈 active)
  supersedes?: string | null; // 复开链指的旧条目 id(仅复开条目携带)
  modified: string;   // ISO-UTC
}

export async function getOpsItems(): Promise<OpsItem[]> {
  const r = await requestJson<{ items: OpsItem[] }>("/api/ops/items", undefined, "Failed to load review items");
  return r.items;
}

// 条目全文逐字(OpsFileTextOut.text;渲染归本层)。
export async function readOpsItem(itemId: string): Promise<string> {
  return requestText(`/api/ops/items/${encodeURIComponent(itemId)}`, "Failed to load review item");
}

export type OpsReviewVerdict = "agree" | "modify" | "ignore" | "snooze";

export interface OpsItemReviewResult {
  item: string;
  verdict: OpsReviewVerdict;
  status: string;
  executed: boolean;          // 可逆闭集动作是否直接执行
  proposal_only: boolean;     // 集外动作「仅立项」恒标(渲染不重推导闭集)
  precedent?: string | null;  // snooze 不落判例 → 三判例字段 null
  created?: boolean | null;
  superseded?: string | null;
  queue_appended?: boolean | null;
  wake_at?: string | null;    // 归一 UTC 唤醒时刻(仅 snooze)
}

// 四键审阅;extra 分键互斥(modify 只 args / ignore 只 reason / snooze 只
// wakeAt / agree 零参数)由后端 422 校验,前端按键只带各键载荷。
export async function postOpsReview(
  itemId: string,
  verdict: OpsReviewVerdict,
  extra?: { args?: Record<string, unknown>; reason?: string; wakeAt?: string },
): Promise<OpsItemReviewResult> {
  return requestJson(`/api/ops/items/${encodeURIComponent(itemId)}/review`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      verdict,
      ...(extra?.args != null ? { args: extra.args } : {}),
      ...(extra?.reason != null ? { reason: extra.reason } : {}),
      ...(extra?.wakeAt != null ? { wake_at: extra.wakeAt } : {}),
    }),
  }, "Failed to submit review");
}

// ── ops agent 配置面(票 #140 立;票 #143 多供应商形状;契约真源 = backend
// GET/PUT /api/ops/agent-config + _api_models.py OpsAgentConfig*)── 双下拉由
// 后端 catalog 驱动(单一真相源:node 子调用 dump,失败兜底闭集,catalog_source
// 显式);模型值 = qualified "provider/model";key 硬约束同 token 面:write-only,
// 状态只 configured+tail4,完整值永不回显(前端无既有值可回填,输入框恒空)。
export interface OpsAgentKeyStatus {
  configured: boolean;
  tail4: string | null;
  /** #815 PR②(§E 选项 1):来源面 —— "env" = env 兜底兑入(页面只读不给
   * 清除),"config" = 盘上 agent-config.json(可更换/清除)。可缺省:老后端
   * 不发该字段 → 按 config 行处理(点清除 422 → 行内固定文案兜底)。 */
  from?: "config" | "env";
}

// pi-ai Model.cost 原样(单位 $/1M tokens;null = 目录无价 → UI 成本提示隐去)
export interface OpsModelCost {
  input: number | null;
  output: number | null;
  cacheRead: number | null;
  cacheWrite: number | null;
}

export interface OpsCatalogModel {
  id: string;
  name: string;
  cost: OpsModelCost | null;
}

export interface OpsAgentConfig {
  model_health: string; // 有效值:配置 > env > models.mjs 缺省(qualified)
  model_discover: string;
  api_keys: Record<string, OpsAgentKeyStatus>; // 逐 provider key 状态
  // 发现通道工具 key(#742 起入 UI;jina 格子):同型 configured+tail4
  // (真源 _ops_config.status(),槽闭集 {"jina"} 在后端)
  tool_keys: Record<string, OpsAgentKeyStatus>;
  catalog: Record<string, OpsCatalogModel[]>; // 后端驱动的双下拉目录
  catalog_source: "dynamic" | "fallback"; // 兜底闭集显式标注,不伪装动态
}

export async function getOpsAgentConfig(): Promise<OpsAgentConfig> {
  return requestJson("/api/ops/agent-config", undefined, "Failed to load agent config");
}

// PUT:字段缺省 = 保持不改(后端 _ops_config.update 本就支持,前端包装层
// 曾把契约收窄成「两个模型字段必传」,#815 PR② 拆草稿机制后放开:每行立即
// 保存只发改掉的字段,§D);api_keys/tool_keys 逐家 {id:key},未输入/空串家 =
// 该家保持不改(清除走下方专用 DELETE);tool_keys 槽闭集 {"jina"}、空串 422
// (真源 backend/ipdb/_ops_config.py update());目录外模型 422。成功返回写后
// 状态(与 GET 同形)。
export async function putOpsAgentConfig(
  payload: {
    model_health?: string;
    model_discover?: string;
    api_keys?: Record<string, string>;
    tool_keys?: Record<string, string>;
  },
): Promise<OpsAgentConfig> {
  return requestJson("/api/ops/agent-config", {
    method: "PUT",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      ...(payload.model_health != null ? { model_health: payload.model_health } : {}),
      ...(payload.model_discover != null ? { model_discover: payload.model_discover } : {}),
      ...(payload.api_keys && Object.keys(payload.api_keys).length
        ? { api_keys: payload.api_keys } : {}),
      ...(payload.tool_keys && Object.keys(payload.tool_keys).length
        ? { tool_keys: payload.tool_keys } : {}),
    }),
  }, "Failed to save agent config");
}

// 清除单家 key(#742;主会话裁 B 案,后端口已加进 #741 范围):
// DELETE /api/ops/agent-config/keys/{kind}/{id}(kind ∈ api_keys|tool_keys)。
// 语义 = 从 agent-config.json 删该键,回落 env / 未配置;204 = 已清除(无 body,
// 调用方随后重拉 GET 取写后状态);id 不在盘上 = 422(env 兑底键页面无可清除,
// 调用方映射固定文案 settings.providers.clearNothing,#815 PR② §E)。
export async function clearOpsApiKey(
  kind: "api_keys" | "tool_keys",
  id: string,
): Promise<void> {
  return requestVoid(
    `/api/ops/agent-config/keys/${encodeURIComponent(kind)}/${encodeURIComponent(id)}`,
    { method: "DELETE" },
    "Failed to clear key",
  );
}

// ── 通知渠道面(#742;契约真源 = #739 设计稿 §10/§12,后端 #741 并行开发
// 中,形状照设计稿先行)── URL 类渠道条目 {id,kind,scheme,tail4,from}:
// 完整值(write-only)永不回显,只出 scheme + 尾 4;from=env 的兜底行不可删
// (设计稿 §4:清空 ui 列表 = 回落 env)。lark_app 条目(#739 §12 补遗)=
// 五凭据逐字段 write-only(app_id/app_secret/verification_token/encrypt_key/
// chat_id),fields 只出 configured+tail4。
export interface AlertChannel {
  id: string;
  kind: string; // "lark" | "email" | "generic" | "lark_app"(scheme 推导真源在后端)
  scheme: string; // URL 类:lark:// https:// mailto: json:// form://;lark_app 恒 "lark_app"
  tail4: string | null; // URL 类:完整值尾 4;lark_app 恒 null
  from: "ui" | "env";
  name?: string; // 显示名(#814;无名不带此键)
  fields?: Record<string, { configured: boolean; tail4: string | null }>; // 仅 lark_app
}

export interface AlertChannels {
  channels: AlertChannel[];
}

// lark_app 五凭据(全部必填,后端 422 校验;write-only,GET 永不回显)
export interface LarkAppCredentials {
  app_id: string;
  app_secret: string;
  verification_token: string;
  encrypt_key: string;
  chat_id: string;
}

export async function listAlertChannels(): Promise<AlertChannels> {
  return requestJson("/api/admin/alert-channels", undefined, "Failed to load alert channels");
}

// 整表替换(单表单保存,#768 设计稿 §2.5):id 有且 value 缺省 = 保持现值
// (前端只回尾 4,不可能重填原值,#743 评审必改①补的契约句),
// id 有且 value 在 = 改,id 无 = 增(value 必填);载荷必须带全现有 ui 行的
// {id}(后端 channels 缺省 = [] = 清空 UI 列表回落 env,_api_models.py
// AlertChannelPutIn 契约)。lark_app 五凭据不走这里(#768 分叉 I 裁独立路由
// putLarkApp——合并 PUT 的 channels 缺省 [] 会顺手清空 URL 列表)。
// 返回写后列表(回显尾 4)。
export async function putAlertChannels(
  // #814:name = 显示名;未动行只回 {id}(name 键缺省 = 后端保持现名);
  // 目标行 name 空串 = 清名
  payload: { channels: Array<{ id?: string; value?: string; name?: string | null }> },
): Promise<AlertChannels> {
  return requestJson("/api/admin/alert-channels", {
    method: "PUT",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ channels: payload.channels }),
  }, "Failed to save alert channels");
}

// 飞书应用五凭据(#768 §3.4,独立路由不走合并 PUT:合并 PUT 的 channels
// 缺省 [] 会清空 URL 列表;五值全填才发,后端 422 挡半填)。write-only:
// 保存成功后调用方清草稿,后端永不回填。
export async function putLarkApp(creds: LarkAppCredentials): Promise<AlertChannels> {
  return requestJson("/api/admin/alert-channels/lark-app", {
    method: "PUT",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(creds),
  }, "Failed to save Lark app credentials");
}

// 清除飞书应用五凭据(#768 §3.4):静态段路由,204。
export async function clearLarkApp(): Promise<void> {
  return requestVoid("/api/admin/alert-channels/lark-app", {
    method: "DELETE",
  }, "Failed to clear Lark app credentials");
}

// 应用机器人「发张测试卡片」(#768 §4.2):sent = send_card 拿到 message_id;
// 五凭据未配置 → 422。
export interface LarkAppTestResult {
  sent: boolean;
}

export async function testLarkApp(): Promise<LarkAppTestResult> {
  return requestJson("/api/admin/alert-channels/lark-app/test", {
    method: "POST",
  }, "Failed to send test card");
}

export async function deleteAlertChannel(id: string): Promise<void> {
  return requestVoid(
    `/api/admin/alert-channels/${encodeURIComponent(id)}`,
    { method: "DELETE" },
    "Failed to delete alert channel",
  );
}

// 发条测试:只发该一条渠道;lark 类同时发测试卡片(#739 §4)。
export interface AlertChannelTestResult {
  ok: boolean;
  card_sent: boolean | null; // 非 lark 类恒 null(无卡片腿)
  detail: string; // 后端人话原因(#768 §2.5:失败时展示;恒带,缺省空串)
}

export async function testAlertChannel(id: string): Promise<AlertChannelTestResult> {
  return requestJson(
    `/api/admin/alert-channels/${encodeURIComponent(id)}/test`,
    { method: "POST" },
    "Failed to send test notification",
  );
}

// ── ops 待处理条目直裁(#742;契约真源 = #739 设计稿 §10:POST decide,
// 后端 _ops_review.decide 编排,两端同函数保证 Lark 卡片与页面同一份状态)──
export type OpsItemDecision = "disable" | "watch";

export interface OpsItemDecideResult {
  item: string;
  decision: OpsItemDecision;
  status: string; // "done" | "snoozed"
  executed: boolean;
  precedent: string | null;
  wake_at: string | null; // 仅 watch:归一 UTC 唤醒时刻
  already_done: boolean; // 幂等面:终态再 decide → true(渲染「已处理过」)
}

export async function decideOpsItem(
  itemId: string,
  decision: OpsItemDecision,
  extra?: { days?: number },
): Promise<OpsItemDecideResult> {
  return requestJson(`/api/ops/items/${encodeURIComponent(itemId)}/decide`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      decision,
      ...(extra?.days != null ? { days: extra.days } : {}),
    }),
  }, "Failed to submit decision");
}

// #1245 一键关已恢复项(#1218 ①后端动作的前端消费方;契约真源 =
// _api_models.py OpsCloseRecoveredOut: checked = 在飞 active 总数,
// closed = 实际关掉清单 [{item, source}])。哪些条目可关由后端判定
// (源不 stale + 无在飞坏键,digest_ignore 一律不碰)——前端不重推导,
// closed=0 时如实反馈「无可关条目」而非假装成功。
export interface OpsClosedItem {
  item: string;
  source: string;
}

export interface OpsCloseRecoveredResult {
  checked: number;
  closed: OpsClosedItem[];
}

export async function closeRecoveredOpsItems(): Promise<OpsCloseRecoveredResult> {
  return requestJson("/api/ops/items/close-recovered", {
    method: "POST",
  }, "Failed to close recovered items");
}

// ── token 界面配置(sources-redesign T3;契约见 backend/routers/admin.py admin_token_*
// 与 ipdb/_tokens.py 冻结映射:OTX_API_KEY 与 ABUSECH_AUTH_KEY 均一 key 多源(ABUSECH_AUTH_KEY 自 #1461 起盖 ThreatFox、URLhaus、MalwareBazaar 三源),
// 后者 2026-11-02 扩裁入表 #276)。硬约束:status 只出
// configured + tail4,完整值永不回显 —— 前端无既有值可回填,输入框恒空。
export interface TokenStatus {
  env_var: string;
  sources: string[];
  configured: boolean;
  tail4: string | null;
}

export async function getAdminTokens(): Promise<TokenStatus[]> {
  return requestJson("/api/admin/tokens", undefined, "Failed to list tokens");
}

// PUT 成功是 204 无 body;未知 var/空值 → 422(信封 validation_error)。
export async function putAdminToken(envVar: string, value: string): Promise<void> {
  await requestVoid(`/api/admin/tokens/${encodeURIComponent(envVar)}`, {
    method: "PUT",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ value }),
  }, "Failed to save token");
}

// 清除 = DELETE;回落启动快照语义见 _tokens.clear_token(204 无 body)。
export async function clearAdminToken(envVar: string): Promise<void> {
  await requestVoid(`/api/admin/tokens/${encodeURIComponent(envVar)}`, { method: "DELETE" }, "Failed to clear token");
}

