// #1055 R3:关系段概览回应按查询目标(queryKey)缓存。背景:匿名反查桶
// 6 次/分钟(_ratelimit.py REVERSE_ANON),/api/lookup/related 与两个反查
// 端点共用——详情行反复展开收起会把额度打光,缓存避开重复消耗。
// 成功回应不过期(单检出的关系是静态事实,同 lookupKeyCache 的切法一口径);
// 失败(网络 / 服务端 / 429)单独记账带 10 秒过期:429 / 5xx 是瞬时的,
// 失败永久缓存会把「关系暂时取不到」钉死到刷新页面才解。
// 任一组 status=loading 时不写入(隔几秒重新展开可拿到折好的表)。
// 独立模块是 react-refresh/only-export-components 的要求(组件文件只导出
// 组件;lookupKeyCache.ts 同一先例)。resetRelatedCache 只给测试用(模块级
// 缓存跨用例泄漏)。429 冷却不在这里:直接复用 reverseLookup.ts 的
// getReverseCooldown / setReverseCooldown(共享同一个后端限流桶)。
import type { RelatedGroup, RelatedLookupResponse } from "../api";

export type CachedRelated = RelatedLookupResponse | "failed";

const successCache = new Map<string, RelatedLookupResponse>();

const FAILED_TTL_MS = 10_000;
const failedUntil = new Map<string, number>();

export function getRelatedCache(key: string): CachedRelated | undefined {
  const hit = successCache.get(key);
  if (hit !== undefined) return hit;
  const until = failedUntil.get(key);
  if (until === undefined) return undefined;
  if (Date.now() < until) return "failed";
  failedUntil.delete(key);            // 过期即清,下一次展开重发请求
  return undefined;
}

export function setRelatedCache(key: string, resp: RelatedLookupResponse): void {
  // 任一组还在 loading:回应是半成品,不缓存,收起再展开重新取
  if (resp.groups.some((g: RelatedGroup) => g.status === "loading")) return;
  successCache.set(key, resp);
  failedUntil.delete(key);
}

export function cacheRelatedFailed(key: string): void {
  failedUntil.set(key, Date.now() + FAILED_TTL_MS);
}

// 点「重试」前清该键的失败记账(否则 10 秒内重试会被缓存拦住不发网)。
export function clearRelatedFailed(key: string): void {
  failedUntil.delete(key);
}

export function resetRelatedCache(): void {
  successCache.clear();
  failedUntil.clear();
}
