// gate-fail-ledger.mjs — discover 轮 SHORTLIST 门评估同族累计回路(票 #1135;#1129 事实包 §三/§五)。
// Why:#1129 那波 7 连败只在日志/gates.json 各打一行,无同族累计、无升级出口,拖到普查才发现。
// 本回路:每次 SHORTLIST 门评估都在 ops 根账本文件记一行结构化记录(轮 id、候选、失败族)——
// 门过的轮记 family "pass",非 span 类门败记 family "other"(P1-1:这两类行让 tailStreak 自然
// 断开,「同族连续 3 轮」按轮序数,不再被旧轮远隔凑数);同族门败记三族之一,同族连续 ≥3 轮经
// ops 现有自动开票出口 ghIssueCreate(#184 出口件,#348 OPS_GH_REPO 仓址定向)开一张
// needs-triage 票(人裁终局)。出口只写不动作(finding-exit/same-start-exit 同结构性红线):
// 唯一外发面 = ghIssueCreate,失败永不抛(fail-soft,账本照记),无任何调权/停源/写数据面。
// 状态存储:照 breaker.json 惯例(breaker.mjs「状态面=跨轮持久、原子写 tmp+rename」)——
// 账本 = <opsRoot>/gate-fail-ledger.json,跨轮延续靠文件,不另起存储。原子写同款;任何
// 读/写/归类异常一律 fail-soft 不炸轮(门败轮本身已走 finishFailed 终态,记账是旁路观察面)。
// 并发(P2-6 记一笔,不改):读、改、写之间无锁,tmp 文件名固定——discover 轮一天一轮、单进程,
// 同一 opsRoot 下实际撞不上;bench 轮各有自己的沙箱 opsRoot,故不加互斥。
// 查重(P2-8 记一笔,不改):同族票还开着时不再查重、续满 3 轮会再开新票——重置后 streak 行列表
// 不同(票内轮证据不同),算新证据;P1-1 修完后误开频率极低,不值得引入开票面查重。
// 失败族归类(三族闭集,自 gates.mjs GATES.G_SHORTLIST 失败行语义归类,#1129 事实包 §三):
//   rewrite    = 改写(URL 全部逐字在证据面、或无 URL,而整段门败——坏在 URL 周围的文字;
//                含中段遗漏/拼接/真改写)
//   ghost-url  = 幽灵 URL(quote 里的 URL token 证据面完全没出现)
//   partial-url= 半真 URL(token 不在面,但面内某 URL 是它的前缀——quote 在真链后拼了尾巴)
import fs from "node:fs";
import path from "node:path";
import { ARTIFACTS as A, DISCOVER_SHORTLIST_TRANSCRIPT } from "../../pipeline-core/artifacts.mjs"; // 工件名单源
import { readJsonl } from "../../pipeline-core/pipeline/jsonl.mjs";
import { evidenceFace, spanFailKind } from "../../pipeline-core/pipeline/citation.mjs";
import { ghIssueCreate } from "../../pipeline-core/tools.mjs"; // #184 出口件 re-export 单点(tools.mjs:15)
import { writeJsonAtomic } from "../../pipeline-core/artifact-write.mjs"; // #1364:账本写收编共享原子写助手(tmp+fsync+rename;坏件在场改名 .corrupt.<UTC> 保留)

export const GATE_FAIL_FAMILIES = ["rewrite", "ghost-url", "partial-url"]; // 三族闭集(账本校验/门过=pass、非 span=other 在闭集外)
export const GATE_FAIL_STREAK_THRESHOLD = 3; // 同族连续 ≥3 轮 → 开票(#1129:7 连败无回路拖到普查)
const GATE_FAIL_LEDGER_CAP = 200; // 账本只留末尾 200 行(P2-5):tailStreak 只看尾部,截断不影响计数

// 失败族归类(纯函数)。#1129 起单源指向 citation.mjs spanFailKind(同语义闭集,彼处带逐条判据
// 注释);本函数保留导出名与形参不变(gate-fail-ledger.test.mjs 与既有调用方零改动)。
export function classifyQuoteFail(quote, faceText) {
  return spanFailKind(quote, faceText);
}

// 门评估行 → {candidate, family} | null(纯面:输入=gate 结果 + 三工件内容)。只认 G_SHORTLIST
// 逐字 span 失败行(gates.mjs G_SHORTLIST 的失败行,头段短语「quote 非证据面逐字 span」为归类锚);
// 门过/其他失败行/工件不可解析 → null(无证据即无话,不硬归类)。
export function classifyShortlistGateFail(gate, { shortlist, scan, transcriptRows } = {}) {
  if (!gate || gate.pass) return null;
  const m = /候选 (.+?):quote 非证据面逐字 span/.exec(String(gate.reason ?? ""));
  if (!m) return null;
  const cand = (shortlist?.candidates ?? []).find((c) => c?.name === m[1]);
  if (!cand) return null;
  const face = evidenceFace(scan, Array.isArray(transcriptRows) ? transcriptRows : [], cand.evidence_ptr);
  if (!face?.ok) return null;
  return { candidate: cand.name, family: classifyQuoteFail(cand.quote, face.text) };
}

// NO-SEARCH 轮家族记账(工单 #1632):搜索全败短路的轮在账本记 family="search_unavailable"
// 行(闭集外新族,只记账不升级——开票条件 hit!=null 只认三 span 族;tailStreak 语义下本族
// 与 pass/other 互斥自然断开)。同轮去重/账本帽/原子写/读败当空账本全同 recordShortlistGate;
// 写败 fail-soft 不炸轮(短路轮本身已按 degraded 前进,记账是旁路观察面)。
export function recordSearchUnavailable(ctx, { nowIso } = {}) {
  const file = path.join(ctx.opsRoot, "gate-fail-ledger.json");
  try {
    const ledger = readGateFailLedger(file, (m) => ctx.log?.(m));
    if (ledger.rows.some((r) => r?.round_id === ctx.roundId)) return { recorded: false, streak: 0 }; // 同轮去重(resume 重入不重记)
    const at = nowIso ?? new Date().toISOString();
    const rows = [...ledger.rows, { round_id: ctx.roundId, candidate: null, family: "search_unavailable", at }].slice(-GATE_FAIL_LEDGER_CAP);
    writeGateFailLedger(file, { rows, issued: ledger.issued });
    return { recorded: true, streak: tailStreak(rows, "search_unavailable") };
  } catch (e) {
    ctx.log?.(`gate-fail-ledger:NO-SEARCH 记账写败(不炸轮,宁少算):${e.message}`);
    return { recorded: false, streak: 0 };
  }
}

// 账本读(坏形/缺席 = 空账本,宁少算;坏 JSON 打一行日志,P2-4——无声清零排查不出来)。
export function readGateFailLedger(file, log) {
  try {
    const d = JSON.parse(fs.readFileSync(file, "utf8"));
    return { rows: Array.isArray(d.rows) ? d.rows : [], issued: d.issued && typeof d.issued === "object" ? d.issued : {} };
  } catch (e) {
    log?.(`gate-fail-ledger:账本读败当空账本(宁少算):${e.message} file=${file}`);
    return { rows: [], issued: {} };
  }
}

// 账本写(#1364 收编共享原子写助手 writeJsonAtomic:tmp+fsync+rename,序列化面与旧 tmp+rename 逐字节同
// ——JSON.stringify(ledger,null,2)+"\n";新增坏件在场先改名 .corrupt.<UTC> 保留,#1352 appendGate 同语义)。
// 目录建面保留(writeJsonAtomic 不建目录);写败抛给 recordShortlistGate 回路内吞(下方调用点)。
function writeGateFailLedger(file, ledger) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  writeJsonAtomic(file, ledger);
}

// 尾部同族连续计数(新行已入 rows)。pass/other 行 family 不同,自然断开(P1-1)。
function tailStreak(rows, family) {
  let n = 0;
  for (let i = rows.length - 1; i >= 0 && rows[i]?.family === family; i--) n++;
  return n;
}

// 记账 + 升级出口。ctx = v2 轮 ctx(buildCtx 形:dir/roundId/opsRoot/log/env/modelFace);
// gate = evalStageGate 结果(门过也记 family "pass" 行,P1-1)。返 {recorded, streak, issued, issue?};
// 写败时 recorded=false 且带 write_error(P2-2),其余字段照常。
// 开票节奏:同族(三族之一)连续 streak 达阈值(=3)开一张;之后每再续满 3 轮(6、9…)再开一张——
// 升级出口不哑掉也不每轮刷屏;每张票 streak 值入正文可回算。
export async function recordShortlistGate(ctx, gate, { exec, nowIso } = {}) {
  const file = path.join(ctx.opsRoot, "gate-fail-ledger.json");
  const ledger = readGateFailLedger(file, (m) => ctx.log?.(m));
  if (ledger.rows.some((r) => r?.round_id === ctx.roundId)) return { recorded: false, streak: 0, issued: false }; // P2-3:同轮去重(门评估可能重入),不重记不虚高
  const hit = classifyShortlistGateFail(gate, {
    shortlist: (() => { try { return JSON.parse(fs.readFileSync(path.join(ctx.dir, A.DISCOVER_SHORTLIST), "utf8")); } catch { return null; } })(),
    scan: (() => { try { return JSON.parse(fs.readFileSync(path.join(ctx.dir, A.DISCOVER_SCAN), "utf8")); } catch { return null; } })(),
    transcriptRows: readJsonl(path.join(ctx.dir, DISCOVER_SHORTLIST_TRANSCRIPT)),
  });
  // P1-1:门过记 "pass"、非 span 族门败记 "other",也入账本——tailStreak 靠这两类行断开,
  // 「连续 3 轮」按轮序数,不再被远隔旧轮凑数。pass/other 不参与开票(闭集外)。
  const family = hit?.family ?? (gate?.pass ? "pass" : "other");
  const at = nowIso ?? new Date().toISOString();
  const rows = [...ledger.rows, { round_id: ctx.roundId, candidate: hit?.candidate ?? null, family, at }].slice(-GATE_FAIL_LEDGER_CAP);
  const streak = tailStreak(rows, family);
  const out = { recorded: true, round_id: ctx.roundId, candidate: hit?.candidate ?? null, family, streak, issued: false };
  const shouldIssue = hit != null && streak >= GATE_FAIL_STREAK_THRESHOLD && streak % GATE_FAIL_STREAK_THRESHOLD === 0;
  if (shouldIssue) {
    const env = ctx.env ?? process.env;
    const ghRepo = String(env.OPS_GH_REPO ?? "").trim(); // #348 同面:仓址定向透传
    // P2-2:不预检 GH_TOKEN——ghIssueCreate 走 gh CLI 自己的登录态,与 enqueue-issues /
    // same-start-exit / evolution/exits 口径一致;缺凭据由 ghIssueCreate 的 channel_auth 信封报。
    const faux = ctx.modelFace === "faux";
    if (faux) ctx.log?.("gate-fail-ledger:faux_zero_emit(bench/faux 轮零外发,账本照记)");
    else {
      const recent = rows.filter((r) => r.family === family).slice(-streak);
      const draft = {
        title: `discover 轮 SHORTLIST 门败同族累计 ${streak} 轮:family=${family}(#1135 回路)`,
        body: [
          "## 同族门败累计(#1135 门败记账回路)",
          "",
          `- 失败族:${family}(三族闭集 rewrite=改写/ghost-url=幽灵 URL/partial-url=半真 URL;归类自 gates.mjs 逐字 span 失败行,#1129 事实包 §三)`,
          `- 连续轮数:${streak}(阈值 ${GATE_FAIL_STREAK_THRESHOLD};本次累计轮见下)`,
          `- 账本:${file}`,
          "",
          "| 轮 id | 候选 | 族 | 时间 |",
          "|---|---|---|---|",
          ...recent.map((r) => `| ${r.round_id} | ${r.candidate} | ${r.family} | ${r.at} |`),
          "",
          "处置:needs-triage 人裁终局。出口只写不动作:本票由记账回路自动开,无任何调权/停源/写数据面;",
          "逐轮证据指针 = 各轮目录 gates.json(失败行)+ d2-shortlist.json(quote)+ d2-shortlist-transcript.jsonl(证据面)。",
        ].join("\n"),
        labels: ["needs-triage"],
      };
      const r = await ghIssueCreate(draft, { exec, repo: ghRepo }); // 分类信封,永不抛(#184 律)
      out.issued = r?.ok === true;
      out.issue = r;
      ctx.log?.(`gate-fail-ledger:${out.issued ? "issue_opened" : `issue_failed(${r?.error?.reason ?? r?.reason ?? "?"})`} family=${family} streak=${streak}`); // P2-1:ghIssueCreate 信封错误在 r.error.reason
      ledger.issued = { ...ledger.issued, [family]: { at, streak, round_id: ctx.roundId, ok: out.issued } };
    }
  }
  // #1364:写败(tmp 被目录占等)在回路内吞掉 log 一行不炸轮——与 discover-round 外层 fail-soft
  // 同措辞(文件头注释「任何写异常 fail-soft」落到点);P2-2 返工:写败返回值如实记
  // recorded=false + write_error,不再谎报 recorded=true(调用方宁少算)。
  try { writeGateFailLedger(file, { rows, issued: ledger.issued }); } // 账本照记(含开票意图留痕;开票失败 streak 延续,续满 3 再试)
  catch (e) {
    ctx.log?.(`gate-fail-ledger:记账写败(不炸轮,宁少算):${e.message}`);
    return { ...out, recorded: false, write_error: e.message }; // P2-2:写败如实报,不含糊成「照常」
  }
  return out;
}
