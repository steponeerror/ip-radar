// phase-log.mjs — 相位「开始/完成」一行人话(stderr;#1346)。stdout 是信封专线一个字节不动,
// 本模块只往 stderr 写。单一真源:blurb 表 + 数字抽取都只读既有工件(ARTIFACTS 名表,不手抄
// 文件名),期望工件缺席/读败显式报「工件缺席或读败」(评审 P2-4),没数字可抽才退化为只打时长
// ——宁少说,不编数。健康轮与发现轮共用(前缀由调用方给:
// [v2-health] / [v2-discover])。
import fs from "node:fs";
import path from "node:path";
import { ARTIFACTS as A } from "../artifacts.mjs";

// 相位名 → 一句话作用(健康轮 + 发现轮的非终态相位;键集由 agent-v2/tests/phase-roster.test.mjs
// 对拍定义表——新相位漏了这里 CI 红。FAILED 是终态,不打进入行,不在此表)
const BLURB = {
  PROBE: "探测全部情报源地址的新鲜度",
  VERIFY: "按抑制规则过滤探针结果",
  TRIAGE: "看异常,提假设",
  DISPATCH: "把需要深查的假设分捆",
  DEEP: "逐假设深查,落裁决",
  ITEMIZE: "把裁决写进条目库",
  SYNTH: "写总结报告",
  ANCHOR_SWEEP: "巡检生产查询路径锚",
  RETRO: "复盘本轮,写台账与候选",
  SAME_START_AUDIT: "生产数据目录同起点审计",
  CLOSE: "收口(预算快照与信封)", // #1346 评审 P3:原「收口:预算快照与信封」双冒号,改括号
  SCAN: "快照候选宇宙",
  SHORTLIST: "模型挑候选",
  MEASURE: "候选存在性测量",
  ENQUEUE: "候选入队(只写不动作)",
};

const j = (f) => { try { return JSON.parse(fs.readFileSync(f, "utf8")); } catch { return null; } };
const nOf = (x, k) => Array.isArray(x?.[k]) ? x[k].length : null;

// 相位完成数字:从轮目录既有工件回算(best-effort)。两族返回(#1346 评审 P2-4):
// ① 期望工件缺席或读败(文件缺/读错/JSON 坏)=显式「工件缺席或读败:<文件名>」——按哲学②
//    「无证据即无话」,「报完成但工件不在」是真异常,不得与「本来没数字」混成一句;
// ② 工件在但没数字可抽=返回 null,完成行退化为「工件见轮目录」——宁少说,不编数。
export function detailOf(name, dir) {
  const miss = (f) => `工件缺席或读败:${path.basename(f)}`;
  switch (name) {
    case "PROBE": {
      const f = path.join(dir, A.PROBE_SUMMARY);
      const d = j(f);
      if (!d) return miss(f);
      const b = d.buckets;
      if (!b) return null; // 工件在但无 buckets=没数字可抽(与缺席分族,P2-4)
      return ["fresh", "frozen", "unreachable"].filter((k) => b[k] != null).map((k) => `${k} ${b[k]}`).join(" / ") || null;
    }
    // #1370:副工件(抑制件/幸存件)缺席也显形——句尾注明「副工件缺席或读败:<文件名>」,
    // 与主工件缺席同族分立;不再裸「抑制 ?」把缺席与没数字混成一句(哲学②无证据即无话)
    case "VERIFY": {
      const f = path.join(dir, A.VERIFY_SURVIVORS);
      const sv = j(f);
      if (!sv) return miss(f);
      const sf = path.join(dir, A.VERIFY_SUPPRESSED);
      const s = nOf(sv, "survivors");
      const sdoc = j(sf);
      const p = nOf(sdoc, "suppressed");
      const sideMiss = sdoc ? "" : `(副工件缺席或读败:${A.VERIFY_SUPPRESSED})`;
      return s == null && p == null && !sideMiss ? null : `幸存 ${s ?? "?"} / 抑制 ${p ?? "?"}${sideMiss}`;
    }
    case "TRIAGE": {
      const f = path.join(dir, A.TRIAGE_HYPOTHESES);
      const h = j(f);
      if (!h) return miss(f);
      const vf = path.join(dir, A.VERIFY_SURVIVORS);
      const hyp = nOf(h, "hypotheses");
      const vdoc = j(vf);
      const sur = nOf(vdoc, "survivors");
      const sideMiss = vdoc ? "" : `(副工件缺席或读败:${A.VERIFY_SURVIVORS})`;
      return hyp == null && sur == null && !sideMiss ? null : `看了 ${sur ?? "?"} 条异常,提出 ${hyp ?? "?"} 条假设${sideMiss}`;
    }
    case "DISPATCH": {
      const f = path.join(dir, A.DISPATCH_BUNDLES);
      const d = j(f);
      if (!d) return miss(f);
      const trunc = Array.isArray(d.truncated) && d.truncated.length ? `,截尾 ${d.truncated.length}` : "";
      return `need_deep ${Array.isArray(d.bundles) ? d.bundles.length : "?"}${trunc}`;
    }
    case "DEEP": {
      const f = path.join(dir, A.DEEP_VERDICTS);
      const v = j(f);
      if (!v) return miss(f);
      const counts = {};
      for (const r of v.verdicts ?? []) counts[r.verdict] = (counts[r.verdict] ?? 0) + 1;
      const parts = Object.entries(counts).map(([k, n]) => `${k} ${n}`);
      const deg = Array.isArray(v.degraded) && v.degraded.length ? ` / unresolved ${v.degraded.length}` : "";
      return [...parts, deg.trim()].filter(Boolean).join(" / ") || null;
    }
    case "ITEMIZE": {
      const f = path.join(dir, A.ITEMIZE_MANIFEST);
      const m = j(f);
      if (!m) return miss(f);
      return `新建 ${m.created ?? "?"} / 重开 ${m.reopened ?? "?"} / 去重 ${m.deduped ?? "?"}`;
    }
    case "ANCHOR_SWEEP": {
      const f = path.join(dir, A.ANCHOR_SWEEP);
      const d = j(f);
      if (!d) return miss(f);
      const rs = Array.isArray(d?.results) ? d.results : null;
      if (!rs) return null; // 工件在但无 results 数组=没数字可抽(与缺席分族,P2-4)
      const bad = rs.filter((r) => !r?.ok).length;
      return `ok ${rs.length - bad} / finding ${bad}`;
    }
    case "RETRO": {
      // retro 件=opsRoot/retro/<round_id>.json,由轮目录(rounds/<id>)两级上跳同源派生
      const f = path.join(dir, "..", "..", "retro", `${path.basename(dir)}.json`);
      const r = j(f);
      if (!r) return miss(f);
      const cands = nOf(r, "candidates");
      return cands == null ? null : `候选 ${cands} 条`;
    }
    case "SAME_START_AUDIT": {
      const f = path.join(dir, A.SAME_START_AUDIT);
      const d = j(f);
      if (!d) return miss(f);
      // #1370:删 status=="skip" 分支——走不到。跳过态(开关未设)由步返回 {skipped}
      // → logPhaseDone outcome=skipped 在拼 detail 之前提前返回(health-round.mjs #1127 注),
      // detailOf 只在 done/gate_failed 面被调;skip 形工件按普通读面回算,不造「跳过」词
      return `碰撞源 ${d.n_collision_sources ?? 0} / 超限 ${d.n_oversize ?? 0}`;
    }
    case "SHORTLIST": {
      const f = path.join(dir, A.DISCOVER_SHORTLIST);
      const d = j(f);
      if (!d) return miss(f);
      const n = nOf(d, "candidates");
      return n == null ? null : `候选 ${n}`;
    }
    case "SCAN": {
      const f = path.join(dir, A.DISCOVER_SCAN);
      const d = j(f);
      if (!d) return miss(f);
      const n = nOf(d, "candidates");
      return n == null ? null : `候选 ${n}`;
    }
    case "MEASURE": {
      const f = path.join(dir, A.DISCOVER_MEASURE);
      const d = j(f);
      if (!d) return miss(f);
      const n = d.n ?? (Array.isArray(d.results) ? d.results.length : null);
      const hold = d.hold_n != null ? ` / 未定 ${d.hold_n}` : "";
      return n == null && !hold ? null : `测得 ${n ?? "?"}${hold}`;
    }
    case "ENQUEUE": {
      const f = path.join(dir, A.DISCOVER_ENQUEUE);
      const d = j(f);
      if (!d) return miss(f);
      return d?.n_enqueued != null ? `入队 ${d.n_enqueued} / 跳过 ${d.n_skipped ?? 0}` : null;
    }
    default:
      return null;
  }
}

// 相位进入时点(本进程内;模块级 best-effort——resume 重启后首见 enter 起算,只影响时长展示,
// 不入 checkpoint 不入 stdout,信封红线无涉)
const t0ByPhase = new Map();

export const phaseBlurb = (name) => BLURB[name] ?? "";

export function logPhaseEnter({ prefix, name, dir, write }) {
  t0ByPhase.set(name, Date.now());
  const blurb = phaseBlurb(name);
  write(`${prefix} ${name} 开始${blurb ? `:${blurb}` : ""}\n`);
  return { dir, prefix, name, write };
}

// outcome: {status:"done"} | {status:"degraded"|"skipped", reason} | {status:"gate_failed", gate, reason} | {status:"failed", reason}
export function logPhaseDone({ prefix, name, dir, durMs, outcome = { status: "done" }, write, extra }) {
  const t0 = t0ByPhase.get(name);
  const dur = durMs ?? (t0 != null ? Date.now() - t0 : null);
  // #1346 评审 P2-2:恢复重入/bench 越界等先于进入行的出口没有 t0,dur=null——旧码 null/1000
  // 落成假「0.0s」,违背头注「宁少说,不编数」;改显式「耗时未知」。
  const tail = dur == null ? ",耗时未知" : `,${(dur / 1000).toFixed(1)}s`;
  let head = `${prefix} ${name} 完成`;
  if (outcome.status === "degraded") head += `(降级:${outcome.reason ?? "原因未记"})`;
  else if (outcome.status === "skipped") head += `(跳过:${outcome.reason ?? "条件不满足"})`;
  else if (outcome.status === "gate_failed") head += `(门败 ${outcome.gate}:${outcome.reason ?? ""})`;
  else if (outcome.status === "failed") { write(`${prefix} ${name} 失败:${outcome.reason ?? "原因未记"}${tail}\n`); return; }
  // #1346:跳过/降级时原因已在 head 里,不再拼工件 detail(faux 手轮实锤:skip 双工件
  // 留痕自带的「跳过:…」会把同一句原因说两遍);failed 专行同律不拼 detail。
  if (outcome.status === "skipped" || outcome.status === "degraded") { write(`${head}${tail}\n`); return; }
  const detail = extra ?? detailOf(name, dir);
  write(`${head}:${detail ?? "工件见轮目录"}${tail}\n`);
}

// SYNTH 完成行专供(brief:出打「总结报告 → <工件路径>」);#1563 trimmed 在场时行尾出
// 「摘要被裁」降级注(重试尽仍超行;数字=trimSynthSummary 工件同一份,不手抄第二处)。
export function logSynthDone({ prefix, dir, durMs, write, trimmed }) {
  const t0 = t0ByPhase.get("SYNTH");
  const dur = durMs ?? (t0 != null ? Date.now() - t0 : null);
  const tail = dur == null ? "耗时未知" : `${(dur / 1000).toFixed(1)}s`; // P2-2 同律:无 t0 不打假 0.0s
  const cut = trimmed ? `,摘要被裁(原 ${trimmed.original_lines} 行,裁到 ${trimmed.kept_lines} 行,#1563)` : "";
  write(`${prefix} 总结报告 → ${path.join(dir, A.SYNTH_REPORT)},${tail}${cut}\n`); // #1346 评审 P3:名表单源 ARTIFACTS.SYNTH_REPORT,不手抄文件名
}

// DEEP 逐假设深查行(k/N 序号;spawn 批面调用)。spawn 时点记模块级 Map(键 prefix:hid;
// #1346 评审 P2-3:裁决行补 <耗时>s=回收相减,任务书做法第 2 条;恢复重入取不到=不拼,
// 与 logPhaseDone「耗时未知」同律——宁少说,不编数)
const deepSpawnAt = new Map();
export function logDeepSpawn({ prefix, write, k, n, hid }) {
  deepSpawnAt.set(`${prefix}:${hid}`, Date.now());
  write(`${prefix} 深查 ${k}/${n}:${hid}\n`);
}

// DEEP 收口裁决行(收口面按位对号后调用;verdict 取自逐假设工件 05-deep-<hid>.json;
// 耗时=logDeepSpawn 记下的 spawn→verdict 相减,同进程内取不到[恢复重入]不拼)
export function logDeepVerdict({ prefix, write, k, n, hid, verdict, durS }) {
  const key = `${prefix}:${hid}`;
  const spawnAt = deepSpawnAt.get(key);
  deepSpawnAt.delete(key);
  const dur = durS ?? (spawnAt != null ? (Date.now() - spawnAt) / 1000 : null);
  // #1370:k=null(位次找不到,如恢复面 items 对不上号)不带序号,不编「1」——宁少说不编数
  const seq = k != null ? ` ${k}/${n}` : "";
  write(`${prefix} 深查${seq}:${hid} → ${verdict ?? "unresolved"}${dur != null ? `,${dur.toFixed(1)}s` : ""}\n`);
}

// DEEP 子任务失败降级的回收行(#1370:修前只有放出行没有回收行,deepSpawnAt 键悬着;
// 与 logDeepVerdict 同源清键,k=null 同律不带序号)
export function logDeepFail({ prefix, write, k, n, hid }) {
  const key = `${prefix}:${hid}`;
  const spawnAt = deepSpawnAt.get(key);
  deepSpawnAt.delete(key);
  const dur = spawnAt != null ? (Date.now() - spawnAt) / 1000 : null;
  const seq = k != null ? ` ${k}/${n}` : "";
  write(`${prefix} 深查${seq}:${hid} → 失败${dur != null ? `,${dur.toFixed(1)}s` : ""}\n`);
}
