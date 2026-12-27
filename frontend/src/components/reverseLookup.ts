// #1033 K3:反查段的纯函数与常量(无 React,方便单测)。
// 组件文件只导出组件(eslint react-refresh/only-export-components),
// 常量和纯函数都收在这一个非组件模块。

import type { ReverseLookupResponse } from "../api";

// 与后端 backend/ipdb/_revindex.py:41 FAMILY_EXCLUDED 完全一致:这两个名字
// 根本不进反查索引(excluded 状态),前端不让它们可点。
export const FAMILY_EXCLUDED = ["unknown", "unknown_loader"] as const;

export function isFamilyEntry(name: string): boolean {
  return !(FAMILY_EXCLUDED as readonly string[]).includes(name);
}

// 「排除自己」是后端在切出这一页之后才做的,某页可能少回一条——下一页的
// offset = 本页 offset + 本页 limit(不是 + returned);backend/routers/query.py
// _reverse_paging 同一口径。
export function nextOffset(resp: ReverseLookupResponse): number {
  return resp.offset + resp.limit;
}

// 「还有 N 条」;不为负(末页 limit 越过 total 时夹 0)。
export function remaining(resp: ReverseLookupResponse): number {
  return Math.max(0, resp.total - resp.offset - resp.limit);
}

// 429 冷却(模块级,所有反查段共用):限流桶按访问者 IP 算(后端
// _ratelimit.py REVERSE_ANON = 6/minute),同一页上两个段各算各的会连着撞。
let cooldownDeadline = 0;

/** 距冷却到期的秒数;已到期返回 0(调用方拿 0 当「没有冷却」)。 */
export function getReverseCooldown(): number {
  const left = cooldownDeadline - Date.now();
  if (left <= 0) {
    cooldownDeadline = 0;
    return 0;
  }
  return Math.ceil(left / 1000);
}

/** 记 seconds 秒的冷却(429 信封的 retry_after,缺省 60)。 */
export function setReverseCooldown(seconds: number): void {
  cooldownDeadline = Date.now() + seconds * 1000;
}
