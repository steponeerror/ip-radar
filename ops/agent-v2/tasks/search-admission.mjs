// tasks/search-admission.mjs — 发现轮搜索全败短路面(工单 #1632;票面选项 b 止损,纯代码)。
//
// Why:#1632 票面 30 天读数——web_search 通道 27 ok / 27 fail(50%,Exa 免费 MCP 配额耗尽,
// 路由 exa→duckduckgo→jina 三路全打空「Configured search routing exhausted」);dead-search
// 轮(ws ok=0)4/32,这些轮 SHORTLIST 模型调用照跑白烧(~0.02 元/30d 且候选质量无证据)。
//
// 机制(#1632 评审 P1-1 修后两路;搜索不是 SHORTLIST 前的独立步——web_search 是 SHORTLIST
// 模型会话内的工具,discovery-host.mjs 宿主直装,#217 T3.5):①breaker web_search block
// (open 未过冷却,或 half_open
// 探活在飞)=「上一轮已全败在案」的**加速路径**,相位头直接 skip(零模型调用);②冷却到点
// (verdict=probe,发现轮每日一跑必然走到这)不再盲放——shortlistPhase 先做一次零模型调用的
// 确定性探活(runSearchProbe:宿主 web_search 固定查询,探活消耗探活名额并由宿主 breaker.record
// 自然回写),classifySearchHealth= all_failed → 照样 skip(零模型调用)。这样每日节拍与 6h
// 内补跑两种情形下票面验收「全败轮不产生 shortlist 模型调用」都成立。SHORTLIST 相位头短路时
// 轮标记 search_unavailable(d2-search-health.json 工件 + d2-shortlist.json 降级空清单 + 账本
// NO-SEARCH 族行),相位按 degraded 前进(门旁路 = appendGateBypass,RETRO skip_retro 同款),
// MEASURE/ENQUEUE/RETRO/CLOSE 照走(零候选合法面,spec T1 明律)。breaker 冷却到点且探活有成
// → 照常提交模型会话(自愈,零人工)。ticket 验收四条:全败轮零 shortlist 模型调用 /
// 账本 NO-SEARCH 族 / 部分失败轮行为不变 / 现有 discover pipeline 测试不红(faux 轮 breaker
// 空=闭路,零变化)。
//
// 三态分类(classifySearchHealth,纯函数):对一批搜索调用结果
// {ok:boolean, n?:number} 分四档——all_failed(全部执行且全败)/ partial(有败有成)/
// zero_result(全成但 n 全 0——零结果是有效结论,照常走,不触发短路)/ ok(有成且有结果);
// 零执行 = no_calls(无证据即无话)。本轮内 CLOSE 读数与回放面可消费;短路判定用的是跨轮
// breaker 证据(本文件 searchSkipVerdict),两者互不冒充。
import fs from "node:fs";
import { parseBreakerState, emptyBreakerState, verdictFor, readBreakerKnobs } from "../../pipeline-core/tools/breaker.mjs";

// 三态+ok 分类(纯函数,测试直钉)。输入元素形状 = 宿主 structuredContent 的消费子集
// ({ok, n});非布尔 ok = 未执行/被拦,不计入(宁少算:被 dup/breaker/cap 拦的调用零证据)。
export function classifySearchHealth(calls) {
  const executed = (Array.isArray(calls) ? calls : []).filter((c) => typeof c?.ok === "boolean");
  if (executed.length === 0) return { state: "no_calls", executed: 0, ok: 0 };
  const okCalls = executed.filter((c) => c.ok === true);
  if (okCalls.length === 0) return { state: "all_failed", executed: executed.length, ok: 0 };
  if (okCalls.length < executed.length) return { state: "partial", executed: executed.length, ok: okCalls.length };
  const zero = okCalls.every((c) => (c?.n ?? 0) === 0);
  return zero
    ? { state: "zero_result", executed: executed.length, ok: okCalls.length }
    : { state: "ok", executed: executed.length, ok: okCalls.length };
}

// 跨轮全败判定(纯读 breaker.json,零写;shortlist 相位头消费)。verdict=block(open 未过
// 冷却,或 half_open 探活在飞且未过期)→ skip;probe(冷却到点,或 half_open 探活过期——
// #1632 评审 P2:进程死在探活调用中间的滞留态过期后重授探活)→ 不在此直接跳,调用方
// (shortlistPhase)先做确定性探活(runSearchProbe)再按本轮结果判;allow → 不跳(自愈面)。
// 读败/坏件 = 闭路放行(fail-closed 重置判例,breaker.mjs「证据坏=无证据,不开断」同律:
// 宁可白跑一轮,不因状态文件损坏停摆发现轮)。
export function searchSkipVerdict({ breakerFile, knobs = null, nowMs = Date.now(), stderr = process.stderr }) {
  let state = emptyBreakerState();
  try {
    state = parseBreakerState(fs.readFileSync(breakerFile, "utf8")) ?? emptyBreakerState();
  } catch (e) {
    if (e.code !== "ENOENT") stderr.write(`[search-admission] breaker.json 读不了(${e.code ?? e.message}),按闭路放行\n`);
  }
  const k = knobs ?? readBreakerKnobs();
  const v = verdictFor(state, "web_search", nowMs, k);
  if (v.action !== "block") return { skip: false, action: v.action };
  const ch = state.channels?.web_search ?? {};
  return {
    skip: true,
    action: v.action,
    retryAfterS: v.retryAfterS ?? null,
    breaker: { state: ch.state ?? "closed", consec: ch.consec ?? 0, last_code: ch.last_code ?? null, opened_at: ch.opened_at ?? null },
  };
}

// 确定性探活查询(固定串:dup 登记表键稳定;faux 面未罐装=io_error 诚实面,测试按需罐装)
export const SEARCH_PROBE_QUERY = "ip-radar search probe #1632";
