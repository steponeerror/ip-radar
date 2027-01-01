import type { ApiError } from "../api";

// U1:查询/上传错误横幅的数据形状 — 主行必为 i18n 键;detail 是信封 message
// 等有用细节(具体 IP / status),作为次要小字行渲染;retryAfter 来自 429
// 信封 retry_after(秒)。
export interface BannerError {
  key: string;
  detail?: string;
  retryAfter?: number;
  // #1372:key_type_disabled 主行的 {type} 占位用类型名词条(sources.keys.type*)。
  // 信封 detail.key_type 缺席时不进本字段,key 改指通用句 keyTypeDisabledGeneric。
  typeKey?: string;
}

// 信封 detail.key_type(domain|url|hash)→ 类型名词条(B1 全流程同词:
// 页签/开关名/横幅共用 sources.keys.type* 既有词条)。
const KEY_TYPE_LABEL_KEY: Record<string, string> = {
  domain: "sources.keys.typeDomain",
  url: "sources.keys.typeUrl",
  hash: "sources.keys.typeHash",
};

// 信封语义码 / 前端抛点 code → i18n 主行键。未列出的码(warming/internal/
// not_found/...)与无码 Error 走 fallbackKey(调用方传入的已本地化 failMsg
// 键),message 降级为次要行。
const CODE_KEYS: Record<string, string> = {
  rate_limited: "lookup.error.rate_limited",
  timeout: "lookup.error.timeout",
  stream_truncated: "lookup.error.stream_truncated",
  validation_error: "lookup.error.validation_error",
  bad_request: "lookup.error.bad_request",
  // #1769:全局上传体帽超限 413 → 复用 fileUpload.tooLarge 主行(与前端
  // 预检同文案;信封 message 与主行重复,进 REDUNDANT_DETAIL 不再次要行)
  payload_too_large: "fileUpload.tooLarge",
  // #2243:整条流总时长帽到点、服务端主动发 done-error 收尾(码只出现在
  // 流上 done 事件);信封 message 与主行重复,进 REDUNDANT_DETAIL 不再
  // 次要行。不复用 lookup.error.timeout——那描述的是前端 30s/120s 守卫。
  total_deadline: "lookup.error.total_deadline",
  invalid_ip: "lookup.error.invalid_ip",
  // #678 切法一(契约 §3):单键查询认不出来的键的新码;信封 message 带原串,
  // 不进 REDUNDANT_DETAIL(与 invalid_ip 同理,保留次要行)。
  invalid_key: "lookup.error.invalid_key",
  // #1372:查询类型被站点管理员关闭的 403(单查/STIX/反查/related)。信封
  // detail.key_type 写明哪一类(message 照 invalid_ip 保留作次要行);
  // key_type 缺席退通用句(见 errorToBanner)。
  key_type_disabled: "lookup.error.keyTypeDisabled",
};

// 这些码的信封 message 与主行文案语义重复(如 "rate limit exceeded" /
// "request validation failed"),不再作为次要行重复展示;其余码的 message
// 可含具体细节(如 invalid_ip 带出非法 IP 串),保留。
const REDUNDANT_DETAIL = new Set([
  "rate_limited",
  "timeout",
  "stream_truncated",
  "validation_error",
  "bad_request",
  "payload_too_large",
  "total_deadline",
]);

/** 抛出的 ApiError / 裸 Error → 横幅形状(主行 i18n 键)。 */
export function errorToBanner(e: unknown, fallbackKey: string): BannerError {
  const api = e as Partial<ApiError>;
  const banner: BannerError = {
    key: (api.code != null && CODE_KEYS[api.code]) || fallbackKey,
  };
  // #1372:key_type_disabled 主行带类型名——信封 detail.key_type 在且合法时
  // 用类型名词条填 {type} 占位;缺席/非法值退不带类型的通用句(不猜类型)。
  if (api.code === "key_type_disabled") {
    const labelKey = typeof api.key_type === "string" ? KEY_TYPE_LABEL_KEY[api.key_type] : undefined;
    if (labelKey != null) {
      banner.typeKey = labelKey;
    } else {
      banner.key = "lookup.error.keyTypeDisabledGeneric";
    }
  }
  if (api.code == null || !REDUNDANT_DETAIL.has(api.code)) {
    const msg = e instanceof Error ? e.message : undefined;
    if (msg) banner.detail = msg;
  }
  if (typeof api.retry_after === "number" && api.retry_after > 0) {
    banner.retryAfter = api.retry_after;
  }
  return banner;
}

/** 流式 outcome 的 done.error(backend 串 + 可选 done.code;EOF 截断为前端
 *  哨兵 error_code="stream_truncated")→ 横幅形状;无错误返回 null。 */
export function outcomeToBanner(
  r: { error?: string | null; error_code?: string | null },
  fallbackKey: string,
): BannerError | null {
  if (r.error == null) return null;
  const key = (r.error_code != null && CODE_KEYS[r.error_code]) || fallbackKey;
  // 与 errorToBanner 同口径:REDUNDANT_DETAIL 里的码主行即完整语义,
  // 信封串不上屏(#2243 total_deadline 加入;stream_truncated 的前端哨兵串
  // 同理 —— 原先的专用分支由这个 Set 统一接管,行为不变)。
  if (r.error_code != null && REDUNDANT_DETAIL.has(r.error_code)) {
    return { key };
  }
  return { key, detail: r.error };
}
