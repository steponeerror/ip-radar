// gate-fail-ledger.mjs — discover 轮 SHORTLIST 门败同族累计回路(票 #1135;#1129 事实包 §三/§五)。
// Why:#1129 那波 7 连败只在日志/gates.json 各打一行,无同族累计、无升级出口,拖到普查才发现。
// 本回路:门败时在 ops 根账本文件记一行结构化记录(轮 id、候选、失败族),同族连续 ≥3 轮经
// ops 现有自动开票出口 ghIssueCreate(#184 出口件,#348 OPS_GH_REPO 仓址定向)开一张
// needs-triage 票(人裁终局)。出口只写不动作(finding-exit/same-start-exit 同结构性红线):
// 唯一外发面 = ghIssueCreate,失败永不抛(fail-soft,账本照记),无任何调权/停源/写数据面。
// 状态存储:照 breaker.json 惯例(breaker.mjs「状态面=跨轮持久、原子写 tmp+rename」)——
// 账本 = <opsRoot>/gate-fail-ledger.json,跨轮延续靠文件,不另起存储。原子写同款;任何
// 读/写/归类异常一律 fail-soft 不炸轮(门败轮本身已走 finishFailed 终态,记账是旁路观察面)。
// 失败族归类(三族闭集,自 gates.mjs:457 失败行语义归类,#1129 事实包 §三):
//   rewrite    = 改写(含 markdown 剥离 / 拼接;#1129 七条门败全落此族)
//   ghost-url  = 幽灵 URL(quote 里的 URL token 证据面完全没出现)
//   partial-url= 半真 URL(quote 里的 URL token 在证据面有子串在场但不逐字定界——前缀子串/超集/边界不符)
import fs from "node:fs";
import path from "node:path";
import { ARTIFACTS as A, DISCOVER_SHORTLIST_TRANSCRIPT } from "../../pipeline-core/artifacts.mjs"; // 工件名单源
import { readJsonl } from "../../pipeline-core/pipeline/jsonl.mjs";
import { evidenceFace } from "../../pipeline-core/pipeline/citation.mjs";
import { ghIssueCreate } from "../../pipeline-core/tools.mjs"; // #184 出口件 re-export 单点(tools.mjs:15)

const URL_TOKEN_RE = /https?:\/\/[^\s"'<>()[\]{},;]+/g; // citation.mjs URL_TOKEN_RE 同形(彼未导出;停集字节一致)

export const GATE_FAIL_FAMILIES = ["rewrite", "ghost-url", "partial-url"]; // 三族闭集(账本校验用)
export const GATE_FAIL_STREAK_THRESHOLD = 3; // 同族连续 ≥3 轮 → 开票(#1129:7 连败无回路拖到普查)

// 失败族归类(纯函数)。quote 里的 URL token 逐条判:完全不在面=幽灵;子串在场但不定界(前缀/
// 超集/边界不符)=半真;无 URL 或 URL 全过而整段不等=改写(span 门两律:citation.mjs:109-117)。
export function classifyQuoteFail(quote, faceText) {
  if (typeof quote !== "string" || typeof faceText !== "string") return "rewrite";
  const toks = quote.match(URL_TOKEN_RE) ?? [];
  const faceUrls = faceText.match(URL_TOKEN_RE) ?? [];
  let partial = false;
  for (const tok of toks) {
    if (!faceText.includes(tok)) {
      // 整串不在面:面内某 URL 是本 token 的前缀(半真·前缀子串)→ 半真;否则 = 幽灵
      if (faceUrls.some((fu) => tok.startsWith(fu))) partial = true;
      else return "ghost-url";
      continue;
    }
    partial = true; // 子串在场但 quote 仍门败=边界/超集不符(半真);faceText.includes(quote) 已由门判假
  }
  return partial ? "partial-url" : "rewrite";
}

// 门败行 → {candidate, family} | null(纯面:输入=gate 结果 + 三工件内容)。只认 G_SHORTLIST
// 逐字 span 失败行(gates.mjs:457);门过/其他失败行/工件不可解析 → null(无证据即无话,不硬归类)。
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

// 账本读(坏形/缺席 = 空账本,宁少算)。
export function readGateFailLedger(file) {
  try {
    const d = JSON.parse(fs.readFileSync(file, "utf8"));
    return { rows: Array.isArray(d.rows) ? d.rows : [], issued: d.issued && typeof d.issued === "object" ? d.issued : {} };
  } catch { return { rows: [], issued: {} }; }
}

// 账本写(breaker.mjs persist 同款:tmp+rename 原子写;写败抛给调用方 fail-soft 接)。
function writeGateFailLedger(file, ledger) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  const tmp = `${file}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(ledger, null, 2) + "\n");
  fs.renameSync(tmp, file);
}

// 尾部同族连续计数(新行已入 rows)。
function tailStreak(rows, family) {
  let n = 0;
  for (let i = rows.length - 1; i >= 0 && rows[i]?.family === family; i--) n++;
  return n;
}

// 记账 + 升级出口。ctx = v2 轮 ctx(buildCtx 形:dir/roundId/opsRoot/log/env/modelFace);
// gate = evalStageGate 结果。返 {recorded: bool, streak, issued: bool, issue?: 信封}。
// 开票节奏:同族连续 streak 达阈值(=3)开一张;之后每再续满 3 轮(6、9…)再开一张——
// 升级出口不哑掉也不每轮刷屏;每张票 streak 值入正文可回算。
export async function recordShortlistGateFail(ctx, gate, { exec, nowIso } = {}) {
  const file = path.join(ctx.opsRoot, "gate-fail-ledger.json");
  const ledger = readGateFailLedger(file);
  const hit = classifyShortlistGateFail(gate, {
    shortlist: (() => { try { return JSON.parse(fs.readFileSync(path.join(ctx.dir, A.DISCOVER_SHORTLIST), "utf8")); } catch { return null; } })(),
    scan: (() => { try { return JSON.parse(fs.readFileSync(path.join(ctx.dir, A.DISCOVER_SCAN), "utf8")); } catch { return null; } })(),
    transcriptRows: readJsonl(path.join(ctx.dir, DISCOVER_SHORTLIST_TRANSCRIPT)),
  });
  if (!hit) return { recorded: false, streak: 0, issued: false }; // 非 span 族门败行不记账(闭集外,宁少算)
  const at = nowIso ?? new Date().toISOString();
  const rows = [...ledger.rows, { round_id: ctx.roundId, candidate: hit.candidate, family: hit.family, at }];
  const streak = tailStreak(rows, hit.family);
  const out = { recorded: true, round_id: ctx.roundId, candidate: hit.candidate, family: hit.family, streak, issued: false };
  const shouldIssue = streak >= GATE_FAIL_STREAK_THRESHOLD && streak % GATE_FAIL_STREAK_THRESHOLD === 0;
  if (shouldIssue) {
    const env = ctx.env ?? process.env;
    const ghRepo = String(env.OPS_GH_REPO ?? "").trim(); // #348 同面:仓址定向透传
    const token = String(env.GH_TOKEN ?? env.GITHUB_TOKEN ?? "").trim();
    const faux = ctx.modelFace === "faux";
    if (faux) ctx.log?.("gate-fail-ledger:faux_zero_emit(bench/faux 轮零外发,账本照记)");
    else if (!token) ctx.log?.("gate-fail-ledger:no_token(同族门败 streak=" + streak + " 达阈值,GH_TOKEN 缺席不开票;票面条件已入账本)");
    else {
      const recent = rows.filter((r) => r.family === hit.family).slice(-streak);
      const draft = {
        title: `discover 轮 SHORTLIST 门败同族累计 ${streak} 轮:family=${hit.family}(#1135 回路)`,
        body: [
          "## 同族门败累计(#1135 门败记账回路)",
          "",
          `- 失败族:${hit.family}(三族闭集 rewrite=改写/ghost-url=幽灵 URL/partial-url=半真 URL;归类自 gates.mjs 逐字 span 失败行,#1129 事实包 §三)`,
          `- 连续轮数:${streak}(阈值 ${GATE_FAIL_STREAK_THRESHOLD};本次累计轮见下)`,
          `- 账本:${path.join(ctx.opsRoot, "gate-fail-ledger.json")}`,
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
      ctx.log?.(`gate-fail-ledger:${out.issued ? "issue_opened" : `issue_failed(${r?.reason ?? "?"})`} family=${hit.family} streak=${streak}`);
      ledger.issued = { ...ledger.issued, [hit.family]: { at, streak, round_id: ctx.roundId, ok: out.issued } };
    }
  }
  writeGateFailLedger(file, { rows, issued: ledger.issued }); // 账本照记(含开票意图留痕;开票失败 streak 延续,续满 3 再试)
  return out;
}
