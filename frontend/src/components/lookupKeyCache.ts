import type { LookupKeyResponse } from "../api";

// #678 F1b 修批 P2-1:单键查询(GET /api/lookup?q=)结果按规范键缓存,
// 含 "failed"——失败也缓存,限流帽下对同键重试只会连续 429。切法一的关系
// 与解析状态是静态的,缓存不过期;切法二接入解析记录后这里要带时间
// (失效策略到时再裁)。背景数字:匿名单查桶 30 次/分钟且与 STIX 导出共用
// (backend/ipdb/_ratelimit.py:69-70)——演示站一分钟内展开超过 30 行就触发,
// 同批多行展开 / 收起再展开不重发请求就是为绕开这个帽。
// 独立模块是 react-refresh/only-export-components 的要求(组件文件只导出
// 组件;keyTypes.ts 同一先例)。resetLookupKeyCache 只给测试用(模块级缓存
// 跨用例泄漏)。
export type CachedLookup = LookupKeyResponse | "failed";

export const lookupKeyCache = new Map<string, CachedLookup>();

export function resetLookupKeyCache(): void {
  lookupKeyCache.clear();
}
