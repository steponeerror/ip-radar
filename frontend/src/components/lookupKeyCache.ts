import type { LookupKeyResponse } from "../api";

// #678 F1b 修批 P2-1:单键查询(GET /api/lookup?q=)结果按规范键缓存,
// 含失败态——失败也记账,限流帽下对同键的抖动重试不会连打。切法一的
// 关系与解析状态是静态的,成功缓存不过期;切法二接入解析记录后这里要
// 带时间(失效策略到时再裁)。背景数字:匿名单查桶 30 次/分钟且与 STIX
// 导出共用(backend/ipdb/_ratelimit.py:69-70)——演示站一分钟内展开超过
// 30 行就触发,同批多行展开 / 收起再展开不重发请求就是为绕开这个帽。
// 独立模块是 react-refresh/only-export-components 的要求(组件文件只导出
// 组件;keyTypes.ts 同一先例)。resetLookupKeyCache 只给测试用(模块级缓存
// 跨用例泄漏)。
export type CachedLookup = LookupKeyResponse | "failed";

export const lookupKeyCache = new Map<string, LookupKeyResponse>();

// 终审 P2-6(#678 切法一,2026-12-08):失败单独记账并带 10 秒过期——
// 429 / 5xx 是瞬时的,失败永久缓存会把「相关键暂时取不到」钉死到刷新
// 页面才解。10 秒内收起再展开不发请求(防抖动连打),过期后下一次展开
// 重发。成功条目走 lookupKeyCache,照旧不过期。
const FAILED_TTL_MS = 10_000;
const failedUntil = new Map<string, number>();

export function getCachedLookup(key: string): CachedLookup | undefined {
  const hit = lookupKeyCache.get(key);
  if (hit !== undefined) return hit;
  const until = failedUntil.get(key);
  if (until === undefined) return undefined;
  if (Date.now() < until) return "failed";
  failedUntil.delete(key);            // 过期即清,下一次展开重发请求
  return undefined;
}

export function cacheLookupFailed(key: string): void {
  failedUntil.set(key, Date.now() + FAILED_TTL_MS);
}

export function resetLookupKeyCache(): void {
  lookupKeyCache.clear();
  failedUntil.clear();
}
