// phase-log.mjs — 相位「开始/完成」一行人话(stderr;#1346)。stdout 是信封专线一个字节不动,
// 本模块只往 stderr 写。单一真源:blurb 表 + 数字抽取都只读既有工件(ARTIFACTS 名表,不手抄
// 文件名),取不到工件就只打时长——宁少说,不编数。健康轮与发现轮共用(前缀由调用方给:
// [v2-health] / [v2-discover])。
import fs from "node:fs";
import path from "node:path";
import { ARTIFACTS as A } from "../artifacts.mjs";

// 相位名 → 一句话作用(健康轮 + 发现轮全表;新相位加状态须在此加一行,漏了 enter 行退化为只打相位名)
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
  CLOSE: "收口:预算快照与信封",
  FAILED: "终态:失败收口",
  SCAN: "快照候选宇宙",
  SHORTLIST: "模型挑候选",
  MEASURE: "候选存在性测量",
  ENQUEUE: "候选入队(只写不动作)",
};

const j = (f) => { try { return JSON.parse(fs.readFileSync(f, "utf8")); } catch { return null; } };
const nOf = (x, k) => Array.isArray(x?.[k]) ? x[k].length : null;

// 相位完成数字:从轮目录既有工件回算(全部 best-effort,读不到=返回 null,完成行只打时长)
function detailOf(name, dir) {
  switch (name) {
    case "PROBE": {
      const b = j(path.join(dir, A.PROBE_SUMMARY))?.buckets;
      if (!b) return null;
      return ["fresh", "frozen", "unreachable"].filter((k) => b[k] != null).map((k) => `${k} ${b[k]}`).join(" / ") || null;
    }
    case "VERIFY": {
      const s = nOf(j(path.join(dir, A.VERIFY_SURVIVORS)), "survivors");
      const p = nOf(j(path.join(dir, A.VERIFY_SUPPRESSED)), "suppressed");
      return s == null && p == null ? null : `幸存 ${s ?? "?"} / 抑制 ${p ?? "?"}`;
    }
    case "TRIAGE": {
      const hyp = nOf(j(path.join(dir, A.TRIAGE_HYPOTHESES)), "hypotheses");
      const sur = nOf(j(path.join(dir, A.VERIFY_SURVIVORS)), "survivors");
      return hyp == null && sur == null ? null : `看了 ${sur ?? "?"} 条异常,提出 ${hyp ?? "?"} 条假设`;
    }
    case "DISPATCH": {
      const d = j(path.join(dir, A.DISPATCH_BUNDLES));
      if (!d) return null;
      const trunc = Array.isArray(d.truncated) && d.truncated.length ? `,截尾 ${d.truncated.length}` : "";
      return `need_deep ${Array.isArray(d.bundles) ? d.bundles.length : "?"}${trunc}`;
    }
    case "DEEP": {
      const v = j(path.join(dir, A.DEEP_VERDICTS));
      if (!v) return null;
      const counts = {};
      for (const r of v.verdicts ?? []) counts[r.verdict] = (counts[r.verdict] ?? 0) + 1;
      const parts = Object.entries(counts).map(([k, n]) => `${k} ${n}`);
      const deg = Array.isArray(v.degraded) && v.degraded.length ? ` / unresolved ${v.degraded.length}` : "";
      return [...parts, deg.trim()].filter(Boolean).join(" / ") || null;
    }
    case "ITEMIZE": {
      const m = j(path.join(dir, A.ITEMIZE_MANIFEST));
      if (!m) return null;
      return `新建 ${m.created ?? "?"} / 重开 ${m.reopened ?? "?"} / 去重 ${m.deduped ?? "?"}`;
    }
    case "ANCHOR_SWEEP": {
      const d = j(path.join(dir, A.ANCHOR_SWEEP));
      const rs = Array.isArray(d?.results) ? d.results : null;
      if (!rs) return null;
      const bad = rs.filter((r) => !r?.ok).length;
      return `ok ${rs.length - bad} / finding ${bad}`;
    }
    case "RETRO": {
      // retro 件=opsRoot/retro/<round_id>.json,由轮目录(rounds/<id>)两级上跳同源派生
      const r = j(path.join(dir, "..", "..", "retro", `${path.basename(dir)}.json`));
      const cands = nOf(r, "candidates");
      return cands == null ? null : `候选 ${cands} 条`;
    }
    case "SAME_START_AUDIT": {
      const d = j(path.join(dir, A.SAME_START_AUDIT));
      if (!d) return null;
      if (d.status === "skip") return `跳过:${d.reason ?? "开关未设"}`;
      return `碰撞源 ${d.n_collision_sources ?? 0} / 超限 ${d.n_oversize ?? 0}`;
    }
    case "SHORTLIST": {
      const n = nOf(j(path.join(dir, A.DISCOVER_SHORTLIST)), "candidates");
      return n == null ? null : `候选 ${n}`;
    }
    case "SCAN": {
      const n = nOf(j(path.join(dir, A.DISCOVER_SCAN)), "candidates");
      return n == null ? null : `候选 ${n}`;
    }
    case "MEASURE": {
      const d = j(path.join(dir, A.DISCOVER_MEASURE));
      if (!d) return null;
      const n = d.n ?? (Array.isArray(d.results) ? d.results.length : null);
      const hold = d.hold_n != null ? ` / 未定 ${d.hold_n}` : "";
      return n == null && !hold ? null : `测得 ${n ?? "?"}${hold}`;
    }
    case "ENQUEUE": {
      const d = j(path.join(dir, A.DISCOVER_ENQUEUE));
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
  const tail = `,${(dur / 1000).toFixed(1)}s`;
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

// SYNTH 完成行专供(brief:出打「总结报告 → <工件路径>」)
export function logSynthDone({ prefix, dir, durMs, write }) {
  const t0 = t0ByPhase.get("SYNTH");
  const dur = durMs ?? (t0 != null ? Date.now() - t0 : null);
  write(`${prefix} 总结报告 → ${path.join(dir, "07-synth-report.md")},${(dur / 1000).toFixed(1)}s\n`);
}

// DEEP 逐假设深查行(k/N 序号;spawn 批面调用)
export function logDeepSpawn({ prefix, write, k, n, hid }) {
  write(`${prefix} 深查 ${k}/${n}:${hid}\n`);
}

// DEEP 收口裁决行(收口面按位对号后调用;verdict 取自逐假设工件 05-deep-<hid>.json)
export function logDeepVerdict({ prefix, write, k, n, hid, verdict, durS }) {
  write(`${prefix} 深查 ${k}/${n}:${hid} → ${verdict ?? "unresolved"}${durS != null ? `,${durS.toFixed(1)}s` : ""}\n`);
}
