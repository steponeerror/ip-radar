// tasks/discover-round.mjs — 发现轮 defineTask 化(票 #227 = T3;spec
// docs/superpowers/specs/2026-10-28-ops-agent-pidurable-migration-design.md;
// 旧发现六步管线化语义 = ADR 0010 / #207 T1)。
//
// ── 相位映射(旧步 → v2 相位;语义逐相位零复制驱动旧实现)──
//   SCAN→scan SHORTLIST→shortlist MEASURE→measure ENQUEUE→enqueue RETRO→retro CLOSE→close
//   脚本相位(scan/measure/enqueue/retro/close)直接 runStage 旧步(ops/pipeline-core/pipeline/steps.mjs
//   零 import 改动);SHORTLIST(唯一模型步)由本文件的会话提交驱动(见下)。
//   FAILED 旧终态书挡 → v2 terminal outcome {status:"failed"}(等价语义位)。
//
// ── 月轮↔conversation 粒度决策(T0 未决1;依 t1-notes 建议4)──
//   **每发现轮 = 自有 conversation**(harness.createConversation ownerless;轮任务
//   ownership={kind:"conversation"} 绑定该会话;root 会话只做骨架/引导,不承载轮)。
//   理由:①旧管线每模型步全新 Agent 上下文(faux.mjs runRealStep),跨轮零渗漏是旧律,
//     v2 一轮一会话同律保持;②轮的 transcript+UsageDoc(=spec 定案的台账真源)天然按轮
//     闭合:轮预算/轮恢复/轮审计各自完备,不掺宿主骨架噪声;③崩溃 resume 同会话继续,
//     requestId 幂等(见下)保证不双花;月度帽=跨轮共享(旧律,准入面 admitRound 已在
//     entry 执法,task 内不重复)——粒度选**轮**不选**月**,月粒度会把无关轮的失败恢复
//     耦合在同一会话里(一坏俱坏),违背 spec 定案 5「一轮=一次 submit/任务运行」。
//   T4(#228 健康轮)同法。
//
// ── requestId 纪律(幂等)──
//   attempt 1 = round-<roundId>-shortlist;attempt ≥2(上次已结算但答案坏:非 JSON 降级
//   不算坏,empty_text/infra 才重发)= round-<roundId>-shortlist-a<N>。崩溃发生在提交后、
//   结算前 → 同 key 重放 = pi-durable 恰好一次语义,恢复零新调用、零双花。
//
// ── 预算执法(T2 遗留1+2 收口)──
//   startedAtIso 在 initial() 一次性落 checkpoint,任何相位/恢复不改写 → 崩溃 resume
//   墙钟**续算**(遗留1);预算执法逐 attempt 双点(遗留2):
//     · 每相位头 stepBoundary(③墙钟)——脚本相位唯一执法点(旧律:脚本步无模型面);
//     · shortlist 相位内,每次 attempt 提交前 preModelCall(①调用数③墙钟)+ 提交结算后
//       postModelCall(②token[发现轮无 token 界=skip]④花费),usage 取会话 UsageDoc 活和
//       (sumUsageState;模型自报,与旧引擎同源)。
//   违约 → terminal failed outcome(旧 fatalBudget 不重试律;code=budget_exceeded|
//   wall_clock_exceeded,message 逐字 budget-guard 旧文案)。
//   checkpoint 在相位边界提交 modelCalls/usage;相位中途崩溃丢当次 attempt 计数
//   (requestId 重放恢复,不双花;少算 = 旧律宁少算)。
//
// ── 凭证红线 ── env 不入 checkpoint/input(过程 env 现读,同旧 runResume 现境面);
//   input 只带 roundId/knobs(轮始冻结)/budgetCny/modelFace/fixturesDir/admission/modelRef。
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { fileURLToPath } from "node:url";
import { defineTask, UsageDoc } from "@earendil-works/pi-durable";
import { ctxShape, DISCOVER_PIPELINE } from "../../pipeline-core/pipeline/definitions.mjs"; // 零复制:ctx 形状+步定义表(单一真源;#559 票 C 迁此)
import { runStage, modelIO } from "../../pipeline-core/pipeline/steps.mjs"; // 零复制:脚本步+模型 IO
import * as gates from "../../pipeline-core/pipeline/gates.mjs"; // 零复制:门评估+工件(gates.json)
import { readBreakerKnobs } from "../../pipeline-core/tools/breaker.mjs"; // 零复制(写侧经宿主适配器,见 tools/discovery-tools.mjs)
import { preModelCall, postModelCall, stepBoundary } from "./budget-guard.mjs"; // T2 执法面(文案/界值零漂移;token/cost 之和在本文件 roundUsage 逐字段展开)
import { ensureRoundHost, roundDupRegistries, executeDiscoveryTool } from "../tools/discovery-tools.mjs"; // 轮级发现宿主(工具面+熔断写侧随迁);#1632 评审 P1-1:探活直调核(测试同源)
import { breakerFileOf } from "../../pipeline-core/pipeline/discovery-host.mjs"; // #1632:breaker 文件名单源(与宿主写侧同件)
import { enqueueStageIssueExit } from "../tools/enqueue-issues.mjs"; // ENQUEUE 出口=清单件+自动开票(#958 起入队即开,OPS_DISCOVER_AUTO_ISSUE="0" 回清单件+点头;判据分类 v1 classifyEnqueue 单源)
import { benchScan } from "../bench/scan.mjs"; // bench SCAN 变体(票 #318:候选宇宙=仅 NEEDS 面;real 面走 runStage 旧步不受影响)
import { writeRoundReport } from "../../pipeline-core/pipeline/round-report.mjs"; // #403:轮报告件单源(v2 零复制 import v1;bench 轮照写=沙箱 opsRoot 天然隔离)
import { writeTerminalRoundState, writeOwnedRoundState, writeAbortRoundState } from "./round-state.mjs"; // #408:CLOSE 终态回写 state.json 镜像(与报告件同接线点);#415:失败/中止出口同写(属主校验/中止不掷错包装在内)
import { classifyModelError } from "./model-errors.mjs"; // #777:模型失败面限流分类(账户级 429 直落终态不重试;分类判定单源在彼)
import { recordShortlistGate, recordSearchUnavailable } from "./gate-fail-ledger.mjs"; // #1135:SHORTLIST 门评估同族累计记账+升级开票(每轮一行含 pass/other;旁路 fail-soft);#1632:NO-SEARCH 轮家族记账
import { searchSkipVerdict, classifySearchHealth, SEARCH_PROBE_QUERY } from "./search-admission.mjs"; // #1632:搜索全败短路面(判定真源=breaker block 加速路径 + 本轮探活相位结果;三态分类供 CLOSE/回放面)
import { shortlistBenchPromptPath } from "../discover-round-defs.mjs"; // bench SHORTLIST 基准提示词路径(票 #319;#1346 同源迁 defs,顺带断开 run-discover↔tasks 声明面环)
import { ARTIFACTS as A, DISCOVER_CANDIDATES_GATE_FAILED_JSON, DISCOVER_CANDIDATES_GATE_FAILED_MD, DISCOVER_SEARCH_HEALTH } from "../../pipeline-core/artifacts.mjs"; // #1309:门败候选清单件名单源(d2 读面沿工件名表 A 面,同 enqueue-issues 判例);#1632:搜索健康标记件名
import { logPhaseEnter, logPhaseDone } from "../../pipeline-core/pipeline/phase-log.mjs"; // #1346:相位进/出一行人话(stderr 专线)
import { readJsonLenient, writeJsonAtomic } from "../../pipeline-core/artifact-write.mjs"; // #1341:宽容读+原子写单源(坏 JSON 打一行 stderr 再回 null;轮工件 tmp+fsync+rename)

// #1346:相位人话行只走 stderr(stdout=信封专线);前缀与发现轮启动行同族
const DP = "[v2-discover]";
const dwerr = (s) => process.stderr.write(s);

const sha = (s) => crypto.createHash("sha256").update(s).digest("hex").slice(0, 16);
// 末条 pi.assistant 的 errorMessage(pi-ai formatProviderError 形 "<status>: <body>";#777 分类输入,
// model-round.mjs:49 lastErrorMessage 同形拷形;块级缺省 null=faux 面无此字段)。取不到(读败)=
// 分类缺席,宁少算。
const lastErrorMessageOf = (view) =>
  (view?.entries?.filter((e) => e.kind === "pi.assistant").at(-1)?.model ?? [])[0]?.errorMessage ?? null;

export const DISCOVER_TASK_NAME = "ops.discover-round";
// 相位名按定义表派生(卡 8 #2058;此前手抄 6 个小写名 + 6 行映射)。durable 相位键 = 大写相位名的小写。
export const DISCOVER_PHASES = Object.freeze(DISCOVER_PIPELINE.filter((d) => d.kind !== "terminal").map((d) => d.name.toLowerCase()));
const STAGE_OF_PHASE = Object.freeze(Object.fromEntries(DISCOVER_PHASES.map((p) => [p, p.toUpperCase()])));
const defOf = (stage) => DISCOVER_PIPELINE.find((d) => d.name === stage);
const nextPhase = (p) => DISCOVER_PHASES[DISCOVER_PHASES.indexOf(p) + 1] ?? null;

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../.."); // ops/agent-v2/tasks → 仓根(3 层;4 层会落到 .worktrees/ 份外——T2 F1 同类病,钉死)
function resolveOpsRoot(env = process.env) { // 旧 opsRootOf 同算式(未导出,本地同形;drift 由 golden 对拍钉)
  return path.join(env.DOCS_ROOT ?? path.join(REPO_ROOT, "docs"), "ops");
}

// 崩溃钩子(测试面;env 现读不入档):进入指定相位头即 SIGKILL 自杀——上一相位 checkpoint
// 已提交,等价「该相位头进程崩溃」。真崩溃恢复路径与测试同一代码路径,零 mock。
function crashHook(phase) {
  if (process.env.OPS_V2_CRASH_AFTER_PHASE === phase) process.kill(process.pid, "SIGKILL");
}

// 工件漂移注入缝(测试面;env 现读不入档,crashHook 同律;工单 #415 专项 E2E 的 G_CLOSE 红注入面)。
// Why 需要缝:G_CLOSE 是回声哨——环内已执法(相位头 stepBoundary/attempt 前 preModelCall
// 与本门读同一计数、同一轮始冻结旋钮对象 input.knobs),读数≤帽在健康轮恒成立,门无法
// 自然红;门存在的理由=09-budget.json 工件漂移/篡改。本缝在 close 步后、G_CLOSE 门前把
// 读数改成超帽(=造一次漂移),门评估/门红出口零绕行(生产 env 不设=零行为变化)。
// 只装 discover:两处 #408 评审 P2-2 出口(步抛/G_CLOSE 红)在本文件;health 的 close 相位
// 是单 catch 汇聚(runClose),报告写败 E2E 已覆盖同一出口。
function budgetDriftHook(phase, ctx) {
  if (phase !== "close" || process.env.OPS_V2_FAULT !== "budget_drift") return;
  try { // 评审 P3-5:缝在步的 try/catch 之外,自己出错裸抛=任务判 faulted;注入失败时用例自然红(门不会红)
    const file = path.join(ctx.dir, "09-budget.json");
    const b = JSON.parse(fs.readFileSync(file, "utf8"));
    b.readings.model_calls = b.env.OPS_DISCOVER_MAX_MODEL_CALLS + 1;
    writeJsonAtomic(file, b); // #1341:注入面也走原子写(轮工件写纪律单源)
  } catch (e) {
    ctx.log?.(`[fault] budget_drift 注入失败:${e?.message ?? e}`);
  }
}

// bench 模式开关(票 #318,spec §3.1):input.benchOpsRoot 在场即 bench 盲测轮——
// opsRoot=沙箱 dev/bench-rediscover/<roundId>/(随 opsRoot 派生的 breaker/工件树全落沙箱),
// 台账随沙箱派生(breaker 三转移留痕面 mkBreaker 经 ctx.ledgerFile);SCAN=bench 变体,
// 相位截断 SCAN→SHORTLIST→CLOSE。real 轮(benchOpsRoot 缺席)行为零变化(golden 对拍钉)。
const isBench = (input) => typeof input?.benchOpsRoot === "string";

// ── 旧 ctx 重建(checkpoint→ctxShape;每相位一次,环境现读)──
function buildCtx(input, checkpoint) {
  const env = process.env; // 旧律:env 现读不入档(凭证红线;DOCS_ROOT 等由启动进程环境携带)
  const ctx = ctxShape({
    type: "discover",
    roundId: input.roundId,
    opsRoot: isBench(input) ? input.benchOpsRoot : resolveOpsRoot(env), // bench:沙箱 opsRoot(轮始冻结,恢复不改址)
    env,
    log: (line) => process.stderr.write(`[discover:${checkpoint.phase}] ${line}\n`), // P2-⑦ stdout 只留末行信封(ENVELOPE.md 冻结面);进度行走 stderr(run-health/model-round 同律)
    fixturesDir: input.fixturesDir,
    modelFace: input.modelFace,
    budgetCny: input.budgetCny,
    budgetKnobs: input.knobs,
    breakerKnobs: readBreakerKnobs(env),
    state: { // 旧 state.json 面(CLOSE/RETRO 读字段同旧;checkpoint 为真源,本对象仅为旧步接口适配)
      schema: 1,
      round_id: input.roundId,
      type: "discover",
      pipeline_mode: "pipeline",
      status: "running",
      stages: checkpoint.stages.map((r) => r.name),
      budget_cny: input.budgetCny,
      budget_knobs: input.knobs,
      fixtures_dir: input.fixturesDir,
      model_face: input.modelFace,
      prompt_hashes: checkpoint.prompt_hashes,
      started_at: checkpoint.startedAtIso, // 墙钟续算真源(遗留1)
      updated_at: new Date().toISOString(),
      resume_count: 0,
      replay_of: null,
      monthly_admission: input.admission ?? null,
    },
  });
  ctx.modelCalls = checkpoint.modelCalls;
  ctx.usage = { ...checkpoint.usage };
  if (isBench(input)) { // bench 台账随沙箱派生(runner admitRound 同路径;防 env 兜底漏到真实 docs);
    ctx.ledgerFile = path.join(input.benchOpsRoot, "ledger.md");
    ctx.bench = true; // bench 旗标(保留=历史面,无门消费者:#319 建时曾作 G_SHORTLIST 第四证据面开关,#562 步 2 旗标门废除(gates.mjs 恒收转录指针,全仓无读者);删旗标须同改 bench-shortlist.test.mjs 十处 bench:true 实参,择机另票)
  }
  return ctx;
}

// ── 建轮(旧 runPipeline 建轮段同义:同 id 守卫+mkdir+state 骨架;pipeline.mjs:397-399)──
// v2 真源=checkpoint;state.json 降级为进度镜像(观察面/旧工具兼容):每相位 advance 后
// 尽力重写。守卫只在全新启动(checkpoint.stages 空)时判:state.json 同 round 且 stages
// 非空=旧律同 id 重跑(bad_round,走 replay);stages 空=自家崩溃在建轮窗口,续跑;
// round_id 不符=异物树,bad_round。resume(stages 非空)不判不重建,只镜像推进。
function bootstrapRoundDir(ctx, checkpoint) {
  const stateFile = path.join(ctx.dir, "state.json");
  if (checkpoint.stages.length === 0) {
    let prior = readJsonLenient(stateFile); // #1341 返工 P2-2:坏件不再静默当「全新」,stderr 一行留痕(返回值仍 null)
    if (prior && (prior.round_id !== ctx.roundId || (Array.isArray(prior.stages) && prior.stages.length > 0)))
      throw Object.assign(new Error(`rounds/${ctx.roundId} 已存在(同 id 重跑走 replay)`), { code: "bad_round" });
    fs.mkdirSync(ctx.dir, { recursive: true });
    writeJsonAtomic(stateFile, ctx.state); // #1341:骨架镜像原子写(崩溃可重写:stages 空判掎同轮自救)
    return;
  }
  fs.mkdirSync(ctx.dir, { recursive: true }); // resume:目录必在(防御);镜像在 advance 落
}
function mirrorState(ctx, checkpoint) { // 进度镜像(best-effort;真源=checkpoint,失败不炸轮)
  try {
    ctx.state.stages = checkpoint.stages.map((r) => r.name);
    ctx.state.updated_at = new Date().toISOString();
    writeJsonAtomic(path.join(ctx.dir, "state.json"), ctx.state); // #1341:进度镜像原子写(轮工件写纪律单源)
  } catch { /* 镜像失败不阻断相位推进(哲学①:证据在 checkpoint+工件) */ }
}

// 相位完成落账:提交 checkpoint(相位推进+step 记录+计数),恢复点=相位边界(旧律同粒度)。
async function advance(runtime, context, checkpoint, patch = {}, ctx = null) {
  await runtime.commit((tx, cur) => ({
    status: "running",
    checkpoint: { ...cur.checkpoint, ...checkpoint, ...patch },
  }), context);
  if (ctx) mirrorState(ctx, checkpoint); // 尽力镜像(真源=checkpoint;失败不炸轮)
}
// #445:第四类终态出口——框架判 faulted(pi-durable onReport task_faulted;接线位 entry.mjs
// openHarness)的镜像写。input=Journal 任务记录的轮参(终态记录只剩 input,checkpoint 已被
// 框架丢弃),ck=同源的最后 checkpoint(空=开库恢复面,调用方已滤,见 entry.mjs #445 盲区注)。
// 属主校验/ctx 重建与 #415 失败出口同口径(writeOwnedRoundState;buildCtx 同函数);词面:
// 状态=failed(不造新词,文件头注),错误码=框架自己的词 "faulted";stages=ck 已提交相位
// (faulted 相位未成不造名;本镜像无 stage 键,round-state.mjs 纪律;stages 传 ck 名单=镜像
// 不落后于真源,mirrorState 是 commit 后的尽力面)。覆写盘上残件=纠正(round-state.mjs
// 头注覆写律,论证在彼)。不掷错:写败只记 stderr——pi-durable 的 safeReport 用 contained
// 包住 onReport,抛出的错被静默丢弃(harness.js:292-296;types.d.ts:599),再抛=写败无声。
export function writeFaultedMirror(input, ck, reason) {
  try {
    if (!input?.roundId) return; // 无轮参(起步前 fault)无可写轮目录
    writeOwnedRoundState(buildCtx(input, ck), "failed", {
      stages: (ck.stages ?? []).map((r) => r.name),
      errorCode: "faulted",
    });
  } catch (e) {
    process.stderr.write(`[discover:${input?.roundId}] #445 faulted 镜像写败(${reason}):${e?.message ?? e}\n`);
  }
}
// #1309:门败候选清单原样转出(评审-1309 问题 1:只在 scan/shortlist 两个相位的门败转出——
// SHORTLIST 之后的门败时候选已测量,头注「未测量」会成假话;ENQUEUE 门红时 candidates.json
// 可能已在盘,「门败轮没有 candidates.json」也不成立)。门红=fail-closed 终态,但 d2-shortlist
// 里的模型候选从未进评审流(#744 第 29 轮实测:七门败轮合计 38 条)。在 finishFailed 之前把
// d2-shortlist.candidates **原样**(不测量、不判分类、不改字段)转出单独清单件
// candidates-gate-failed.json/.md,文件头标明门败未测量/quote 未过逐字校验/只能人工核原文后
// 点名;不写 candidates.json/.md(那两件只由 ENQUEUE 出口写,下游点扫/MEASURE 不认门败件——
// ADR 0010「未核实引用不流向下流」不越线)。d2-shortlist 缺席/零候选=不写件返 null(短表
// 都没成的轮无证据可转);写败 fail-soft 只记 stderr(d2-shortlist.json 本身在盘=证据不灭失,
// 不因清单件写败改写门败原因)。
export const GATE_FAILED_NOTE = "门败未测量;quote 未过逐字校验;只能人工核原文后点名"; // 文件头注(brief 原文)
const GATE_FAILED_PHASES = Object.freeze(new Set(["scan", "shortlist"])); // 转出触发相位闭集(评审-1309 问题 1:候选未测量的只有这两相位)
export function exportGateFailedCandidates(ctx, phase) {
  if (!GATE_FAILED_PHASES.has(phase)) return null; // 后续相位门败不转出(调用面只传 scan/shortlist;防御双保险)
  try {
    const sh = readJsonLenient(path.join(ctx.dir, A.DISCOVER_SHORTLIST)); // #1341 返工 P2-2:坏件打一行(#1309 链下游不再静默零候选)
    const candidates = Array.isArray(sh?.candidates) ? sh.candidates : [];
    if (!candidates.length) return null;
    const doc = { round_id: ctx.roundId, generated_at: new Date().toISOString(), gate_failed_note: GATE_FAILED_NOTE, n: candidates.length, candidates }; // 原样转出(不增不改字段)
    const jsonPath = path.join(ctx.dir, DISCOVER_CANDIDATES_GATE_FAILED_JSON);
    writeJsonAtomic(jsonPath, doc); // #1341:门败转出件原子写(直接受害方收口)
    const mdLines = [
      `# 发现轮门败候选清单(${ctx.roundId})`,
      "",
      `> ${GATE_FAILED_NOTE}。`,
      `> 本件只供人工核原文后点名;下游(selected.txt 点扫/MEASURE)不许消费它——门败轮没有 candidates.json。`,
      "",
      "| 名称 | 链接 | 渠道 | 独占率估值 | 逐字引用 | 证据指针 | 理由 |",
      "|---|---|---|---|---|---|---|",
    ];
    for (const c of candidates) {
      const cellOf = (v) => String(v ?? "").replace(/\r?\n/g, " ").replace(/\|/g, "\\|").trim() || "—"; // 消毒同 candidates.md cell 面
      mdLines.push(`| ${cellOf(c.name)} | ${cellOf(c.url)} | ${cellOf(c.source_channel)} | ${c.exclusivity_estimate ?? "—"} | ${cellOf(c.quote)} | ${cellOf(c.evidence_ptr)} | ${cellOf(c.notes)} |`);
    }
    mdLines.push("");
    fs.writeFileSync(path.join(ctx.dir, DISCOVER_CANDIDATES_GATE_FAILED_MD), mdLines.join("\n"));
    ctx.log?.(`门败候选清单:${DISCOVER_CANDIDATES_GATE_FAILED_JSON}(${doc.n} 条,原样转出自 ${A.DISCOVER_SHORTLIST};未测量,人工核原文后点名)`);
    return { file: DISCOVER_CANDIDATES_GATE_FAILED_JSON, md: DISCOVER_CANDIDATES_GATE_FAILED_MD, n: doc.n };
  } catch (e) {
    ctx.log?.(`门败候选清单转出失败(fail-soft,d2-shortlist 原件在盘=证据不灭失):${e?.message ?? e}`);
    return null;
  }
}
// #415:全部失败终态出口经此(与 outcome 终态同一出口);带 ctx=镜像同写 failed——属主校验在
// writeOwnedRoundState(未建轮/异物树/同 id 旧轮终态件不写=不把别轮终态改判)。
// statePatch(#1309)非空=经 writeOwnedRoundState 的 extra 落终态新字段(门败候选清单指针)。
async function finishFailed(runtime, context, error, ctx = null, statePatch = null) {
  if (ctx) writeOwnedRoundState(ctx, "failed", statePatch ? { extra: statePatch } : null);
  return runtime.commit(() => ({
    status: "terminal",
    outcome: { status: "failed", error },
  }), context);
}
async function finishOk(runtime, context, result) {
  return runtime.commit(() => ({
    status: "terminal",
    outcome: { status: "completed", result },
  }), context);
}

// 信封(旧引擎 composeEnvelope 发现轮分支同形;pkg=null 恒、queue_writes 恒空数组——回放
// 兼容不删字段;键序=旧 golden pipeline_ok 键序断言面,T5 冻结面唯一 sanctioned 增键=
// issues_opened(#384 票面明令:issue 出口读数,digest/复盘可读;ENVELOPE.md 同步)。
function composeEnvelope(checkpoint, ctx) {
  return {
    ok: true,
    round: "discover",
    pipeline: {
      round_id: checkpoint.roundId,
      resumed_from: null, // v2 恢复证据在 task record(resume 后 startedAtIso 续算)+gates.json 双录;本字段恒 null(T5 冻结面再议)
      replayed_of: null,
      stages: checkpoint.stages,
    },
    pkg: null,
    queue_writes: [],
    issues_opened: checkpoint.issuesOpened ?? 0, // #384:enqueue 相位出口读数;#958 起语义 = 本轮自动面开票数+点扫为旧轮开票数合计(开关关/faux/无 token 面只计点扫,开票记录在目标轮);重入防重开靠点扫 done 集(#960 修批 P2-1 后含本轮已开面)
    usage: { ...ctx.usage },
    verify: { ok: true, cited: 0 },
  };
}

// ── 脚本相位(通用:预算墙钟头执法 → runStage 旧步 → 门评估+落 gates.json → checkpoint)──
async function scriptPhase(task, runtime, context, phase) {
  const input = task.input;
  const cur = task.state.checkpoint;
  crashHook(phase);
  const ctx = buildCtx(input, cur); // 终审 P1:提前构造——预算墙出口需要 ctx 定位轮目录写终态镜像(#415:本函数每个失败出口都带 ctx)
  if (isBench(input) && phase !== "scan" && phase !== "close") { // fail-closed 防御:bench 轮相位截断后 measure/enqueue/retro 不可达,唯有 checkpoint 异物/篡改可至;真面 MEASURE=真网络探测,宁可终态不可误跑
    logPhaseDone({ prefix: DP, name: STAGE_OF_PHASE[phase], dir: ctx.dir, outcome: { status: "failed", reason: "bench 轮相位越界(SCAN→SHORTLIST→CLOSE 截断)" }, write: dwerr }); // #1346
    return finishFailed(runtime, context, { message: `BENCH:${STAGE_OF_PHASE[phase]} 相位越界(bench 轮=SCAN→SHORTLIST→CLOSE 截断)`, detail: { code: "infra", stage: STAGE_OF_PHASE[phase] } }, ctx);
  }
  const b = stepBoundary({ roundType: "discover", knobs: input.knobs, startedAtIso: cur.startedAtIso }); // ③(每相位头;遗留2 脚本面)
  if (!b.ok) { // #415:任意相位头预算墙=终态失败,镜像同写(属主校验在 finishFailed;修前仅 close 相位写)
    logPhaseDone({ prefix: DP, name: STAGE_OF_PHASE[phase], dir: ctx.dir, outcome: { status: "failed", reason: b.message }, write: dwerr }); // #1346
    return finishFailed(runtime, context, { message: b.message, detail: { code: b.code, stage: STAGE_OF_PHASE[phase] } }, ctx);
  }
  const def = defOf(STAGE_OF_PHASE[phase]);
  logPhaseEnter({ prefix: DP, name: def.name, dir: ctx.dir, write: dwerr }); // #1346:相位进入一行
  if (phase === "scan") {
    try { bootstrapRoundDir(ctx, cur); } // 建轮同义(bad_round 域错→终态,同下)
    catch (e) { // P0-① 实测面:原裸抛逃逸 handler → 框架 fault+重启循环,真码永不落 outcome、信封恒 infra——收进同款 finishFailed(detail.code)终态
      logPhaseDone({ prefix: DP, name: def.name, dir: ctx.dir, outcome: { status: "failed", reason: e?.message ?? String(e) }, write: dwerr }); // #1346 评审 P2-5:建轮败出口补相位失败行(进入行之后不留无行出口)
      return finishFailed(runtime, context, { message: `${def.name}:${e.message}`, detail: { code: e.code ?? "infra", stage: def.name } }, ctx);
    }
  }
  // dup 登记表跨相位同对象(CLOSE dup_top3 读数面;旧 ctx.dupRegistry 单例律)
  const dup = roundDupRegistries.get(runtime.conversationId);
  if (dup) ctx.dupRegistry = dup;
  else ensureRoundHost(ctx, runtime.conversationId); // 首相位(scan)亦预立:后续相位携带同表
  const stage = { name: def.name, status: "done", attempts: 1, dur_ms: 0, usage: null };
  const t0 = Date.now();
  let rec;
  try {
    // #563(#528 裁决)→ #958 改回:enqueue 相位走 v2 清单件出口变体:达标候选
    // (enqueued+flagged)写轮目录 candidates.json/candidates.md(四道门栏+证据指针)
    // **且入队即自动开 needs-triage 工单**(缺省开,OPS_DISCOVER_AUTO_ISSUE="0" 回
    // 点头清扫旧行为;旧轮 selected.txt 点扫补开保留,见工具面头注)。
    // d4-enqueue.json 与 v1 逐字段同形(判据分类 classifyEnqueue 单源),G_ENQUEUE 门面
    // 不变;出口 fail-soft 永不败轮(清单件写败除外=fail-closed,同 d4 证据不灭失律)。
    rec = isBench(input) && phase === "scan" ? benchScan(ctx)
      : phase === "enqueue" ? await enqueueStageIssueExit(ctx)
      : await runStage(def, ctx); // bench SCAN 变体(零复制旧步;RETRO 可能 {degraded}
  } catch (e) { // 域失败=终态(旧 fail 三元组;handler 不抛=pi-durable fault 不消耗 restart)
    logPhaseDone({ prefix: DP, name: def.name, dir: ctx.dir, outcome: { status: "failed", reason: e.message }, write: dwerr }); // #1346
    // #415:任意脚本相位步抛=轮终态失败,镜像同写(#408 评审 P2-2 的 close 相位出口 + mid-round 同形;
    // stages=checkpoint 已提交相位,未成相位不造名)
    return finishFailed(runtime, context, { message: `${def.name}:${e.message}`, detail: { code: e.code ?? "infra", stage: def.name } }, ctx);
  }
  stage.dur_ms = Date.now() - t0;
  if (rec?.degraded) { stage.status = "degraded"; stage.reason = rec.degraded; } // 旧 degrade 路径(RETRO skip_retro)
  const doneLine = () => logPhaseDone({ prefix: DP, name: def.name, dir: ctx.dir, durMs: stage.dur_ms, // #1346:相位完成一行(门红则由 gate_failed 行顶替)
    outcome: stage.status === "degraded" ? { status: "degraded", reason: stage.reason } : { status: "done" }, write: dwerr });
  // 脚本步恒零模型面:stage.usage=null(旧律;旧 golden pipeline_ok 断言=各步 usage 求和==信封 usage,
  // 轮累计回填每步会把 SHORTLIST 计数回声 6 次)
  const staged = [...cur.stages, stage];
  if (phase === "close") ctx.envelope = composeEnvelope({ ...cur, stages: staged }, ctx); // G_CLOSE 前置(旧引擎职责位;含 CLOSE 自身=旧门读 6 stages 序)
  budgetDriftHook(phase, ctx); // #415 测试面漂移注入(生产 env 不设=空操作)
  const gate = gates.evalStageGate(def, ctx);
  if (rec?.skipGate) gates.appendGateBypass(ctx.dir, ctx.roundId, def, String(rec.degraded));
  else gates.appendGate(ctx.dir, ctx.roundId, gate);
  if (!gate.pass) { // 门红=终态(旧 fail-closed);#415:镜像同写(含 G_CLOSE 红=#408 评审 P2-2 第二出口);#1309:门败轮先原样转出候选清单件(有 d2-shortlist 才写,fail-soft)
    logPhaseDone({ prefix: DP, name: def.name, dir: ctx.dir, durMs: stage.dur_ms, outcome: { status: "gate_failed", gate: def.gate, reason: gate.reason }, write: dwerr }); // #1346:门败一行(带原因)
    const gateFailed = exportGateFailedCandidates(ctx, phase);
    return finishFailed(runtime, context, { message: `GATE:${def.name}:${gate.reason}`, detail: { code: gate.code ?? "infra", stage: def.name } }, ctx,
      gateFailed ? { candidates_gate_failed: gateFailed.file, candidates_gate_failed_n: gateFailed.n } : null);
  }
  const next = nextPhase(phase);
  // #384:enqueue 相位把 issue 出口读数入 checkpoint(信封 issues_opened 真源;#958 起语义=自动面+点扫合计,开关关/faux 面仍只计点扫)
  const issuesPatch = phase === "enqueue" && typeof rec?.issues_opened === "number" ? { issuesOpened: rec.issues_opened } : {};
  const checkpoint = { ...cur, ...(next ? { phase: next } : {}), stages: [...cur.stages, stage], modelCalls: ctx.modelCalls, usage: { ...ctx.usage }, ...issuesPatch }; // 相位推进=phase 字段前移(缺它=同相位重跑死循环)
  if (!next) { // close 终态:#403 先落轮报告件(packages 断供修复;stages=staged 记录面,ctx.state.stages 是名字镜像),再 result=信封
    try {
      // 评审 P2-1:报告面 CLOSE 行 dur_ms 归零——实测值(Date.now()-t0)入文,则崩溃落在
      // 报告落盘与终态 commit 之间重入时幂等重写字节漂移;归零对齐 health/v1 的 0 值面
      // (round-report.mjs 头注「无时钟入文」不变量三面统一成立),checkpoint 侧实测值保留不动。
      const reportStages = staged.map((s) => (s.name === "CLOSE" ? { ...s, dur_ms: 0 } : s));
      writeRoundReport({ roundId: input.roundId, type: "discover", engine: "pipeline-v2", ctx, stages: reportStages, opsRoot: ctx.opsRoot });
      // #408:终态回写镜像(done;v1 finishClose 同序=报告→state;stages 名单推进到含
      // CLOSE;updated_at 由 writeTerminalRoundState 落终态钟=#1310 取代 #408 保盘值律)
      writeTerminalRoundState(ctx, { status: "done", stages: staged.map((s) => s.name) });
      doneLine(); // #1346 评审 P2-5:CLOSE 完成行挪到报告写成功之后(旧码先打完成再可能失败=假完成;与健康轮 runClose 同序)
    } catch (e) { // fail loud + v2 律(P0-①):handler 不裸抛(framework fault 重启循环)→ 终态失败留真码
      logPhaseDone({ prefix: DP, name: "CLOSE", dir: ctx.dir, durMs: stage.dur_ms, outcome: { status: "failed", reason: e?.message ?? String(e) }, write: dwerr }); // #1346 评审 P2-5:完成行未打,败行补位(末行不说谎)
      writeTerminalRoundState(ctx, { status: "failed" }); // #408:报告写败=轮失败,镜像终态 failed(v1 failStage 同语义;stages 止于 RETRO=close 未成不造 CLOSE 名)
      return finishFailed(runtime, context, { message: `CLOSE:轮报告件写败:${e.message}`, detail: { code: e.code ?? "infra", stage: "CLOSE" } });
    }
    return finishOk(runtime, context, composeEnvelope(checkpoint, ctx)); // close 终态=result=信封(旧信封同形)
  }
  doneLine(); // #1346:门过=完成一行(数字来自既有工件;close 例外=报告写成功后才打,见上)
  return advance(runtime, context, checkpoint, {}, ctx);
}

// ── SHORTLIST 相位(唯一模型步;自有会话提交)──
async function shortlistPhase(task, runtime, context) {
  const input = task.input;
  const cur = task.state.checkpoint;
  crashHook("shortlist");
  const ctx = buildCtx(input, cur); // #415:提前构造——相位头预算墙出口要 ctx 写终态镜像(scriptPhase 同形)
  const b = stepBoundary({ roundType: "discover", knobs: input.knobs, startedAtIso: cur.startedAtIso }); // ③
  if (!b.ok) {
    logPhaseDone({ prefix: DP, name: "SHORTLIST", dir: ctx.dir, outcome: { status: "failed", reason: b.message }, write: dwerr }); // #1346 评审 P2-5:步边界预算墙出口补失败行(与 scriptPhase 同形,不留无行出口)
    return finishFailed(runtime, context, { message: b.message, detail: { code: b.code, stage: "SHORTLIST" } }, ctx);
  }

  const def = defOf("SHORTLIST");
  // #1632 搜索全败短路(步前;先于提交腿,零模型调用零花费)——评审 P1-1 修后两路判定:
  // ①breaker web_search block = 上一轮全败在案的加速路径,直接 skip;②verdict=probe(冷却到点,
  // 发现轮每日一跑必然走到这)不盲放——先做一次零模型调用的确定性探活(宿主 web_search 固定
  // 查询;探活名额授予/结果回写全在宿主守卫链内 breaker.verdict/record),
  // classifySearchHealth= all_failed → 照样 skip。两路合计票面验收「全败轮不产生 shortlist
  // 模型调用」在每日节拍与 6h 内补跑下都成立。skip 时轮标记 search_unavailable(d2-search-health
  // .json + d2-shortlist 降级空清单 + 账本 NO-SEARCH 族行),门旁路(RETRO skip_retro 同款)
  // 按 degraded 前进到 MEASURE;探活有成/allow(闭路)= 放行自愈。读败按闭路放行(证据坏=
  // 无证据,不因状态件损坏停摆发现轮);探活调用本身抛错=同无证据,放行(宁少算,会话内
  // 宿主守卫链仍是行为真源)。
  const sv = searchSkipVerdict({ breakerFile: breakerFileOf(ctx), knobs: ctx.breakerKnobs ?? null, stderr: (m) => dwerr(m) });
  let skipReason = null; // 非空=短路;来源面见 d2-search-health.json source 键
  let probeSc = null; // 本轮探活结构化结果(仅 probe 路径;skip 工件 health 分类消费)
  if (sv.skip) {
    skipReason = `search_unavailable:web_search breaker ${sv.breaker.state}(consec=${sv.breaker.consec},last_code=${sv.breaker.last_code ?? "?"})——跨轮搜索全败在案,跳过 SHORTLIST 模型调用(#1632)`;
  } else if (sv.action === "probe") {
    // 确定性探活:宿主守卫链内走 breaker verdict(grantProbe 落盘探活名额)+record(结果回写;
    // 计数码失败=重开,后续会话内调用照旧被 channel_open 挡)。探活消耗 web_search 每轮帽 1 格
    // (OPS_DISCOVER_WEB_SEARCH_PER_ROUND 缺省 6,余量足);call_id 前缀=宿主 content 前缀同律。
    const probeConvId = runtime.conversationId;
    try {
      const host = ensureRoundHost(ctx, probeConvId); // 相位级宿主与提交腿同实例(roundHosts 缓存同键)
      const r = await executeDiscoveryTool(host, "web_search", `search-probe-${input.roundId}`, { query: SEARCH_PROBE_QUERY });
      probeSc = r?.structuredContent ?? null;
    } catch (e) {
      dwerr(`${DP} 搜索探活调用败(不炸轮,按无证据放行,会话内守卫链仍拦):${e?.message ?? e}\n`);
    }
    const probeHealth = classifySearchHealth(probeSc ? [probeSc] : []); // 探活抛错=零执行 no_calls,无证据不跳
    if (probeHealth.state === "all_failed")
      skipReason = `search_unavailable:本轮探活 web_search 全败(code=${probeSc?.code ?? "?"})——本轮搜索相位结果全败在案,跳过 SHORTLIST 模型调用(#1632)`;
  }
  if (skipReason) {
    logPhaseEnter({ prefix: DP, name: def.name, dir: ctx.dir, write: dwerr }); // 进/出行契约保持(恰一行进入+恰一行退出)
    const reason = skipReason;
    writeJsonAtomic(path.join(ctx.dir, DISCOVER_SEARCH_HEALTH), {
      round_id: input.roundId, state: "all_failed",
      source: sv.skip ? "breaker" : "round_probe", breaker: sv.skip ? sv.breaker : null, // block=跨轮证据;probe 路=本轮探活相位证据
      skipped_model_call: true, reason,
      search_health: sv.skip ? classifySearchHealth([]) : classifySearchHealth(probeSc ? [probeSc] : []), // block 路=零执行 no_calls(证据在跨轮 breaker,不冒充本轮读数);probe 路=探活真读数
    });
    // d2 降级空清单 = shortlistConsume 解析降级同形(round_id/candidates/degraded;零候选合法面,
    // 下游 MEASURE/ENQUEUE/CLOSE 与日报 discoverConversion 读同一形状,不另立第二套零候选面)
    writeJsonAtomic(path.join(ctx.dir, A.DISCOVER_SHORTLIST), { round_id: input.roundId, candidates: [], degraded: reason });
    gates.appendGateBypass(ctx.dir, input.roundId, def, reason); // 门旁路留痕(gates.json records 照记,pass=true 旁路面)
    try { recordSearchUnavailable(ctx); }
    catch (e) { ctx.log?.(`gate-fail-ledger:NO-SEARCH 记账写败(不炸轮,宁少算):${e.message}`); } // 双保险(函数内已 fail-soft;同措辞防签名漂移)
    ctx.log?.(`[search-admission] ${reason}`);
    logPhaseDone({ prefix: DP, name: def.name, dir: ctx.dir, outcome: { status: "degraded", reason }, write: dwerr }); // 退出行(degraded 人话面,scriptPhase rec.degraded 同款)
    const stage = { name: def.name, status: "degraded", attempts: 1, dur_ms: 0, usage: null, reason }; // usage=null=零模型花费(脚本步同律)
    const checkpoint = { ...cur, phase: isBench(input) ? "close" : "measure", attempt: 1, stages: [...cur.stages, stage], modelCalls: cur.modelCalls, usage: cur.usage };
    return advance(runtime, context, checkpoint, {}, ctx);
  }
  // #1370:重试重入(attempt≥2)改打「重试 k」一行,「开始」只打一次;失败的那次 attempt
  // 由 shortlistSubmit 的重发点留行——修前重试重入又打一次「开始」,失败的 attempt 零行
  if ((cur.attempt ?? 1) > 1) dwerr(`${DP} SHORTLIST 重试 ${cur.attempt}\n`);
  else logPhaseEnter({ prefix: DP, name: "SHORTLIST", dir: ctx.dir, write: dwerr }); // #1346:相位进入一行(attempt 循环不重复)
  const io = modelIO(def);
  const { systemPrompt, userMsg } = io.input(ctx); // 旧输入构造零复制(d1-scan.json 候选宇宙)
  // bench 轮会话 instructions=基准提示词 shortlist-bench.md(run-bench 创建会话时装,票 #319);
  // v1 步 readFileSync 面装的是真实提示词——transcript system_sha/prompt_hashes 须哈希实际
  // 指令面,bench 轮在此换面(真实轮零变化)。
  const sys = isBench(input) ? fs.readFileSync(shortlistBenchPromptPath(), "utf8") : systemPrompt;
  const convId = runtime.conversationId; // 绑定会话=轮会话(启动器创建;头注「轮会话来源」)
  return shortlistSubmit(task, runtime, context, { ctx, def, io, systemPrompt: sys, userMsg, convId });
}

// 提交腿(attempt 循环=旧 retry≤1 面;requestId 纪律见头注)
async function shortlistSubmit(task, runtime, context, s) {
  const input = task.input;
  const cur = task.state.checkpoint;
  const attempt = cur.attempt ?? 1;
  const requestId = attempt <= 1 ? `round-${input.roundId}-shortlist` : `round-${input.roundId}-shortlist-a${attempt}`; // 纪律形;同 attempt 崩溃重放同 key
  const failShort = (error, statePatch = null) => { // #1346:SHORTLIST 终态失败一行(带原因;门红走专用 gate_failed 行)
    logPhaseDone({ prefix: DP, name: "SHORTLIST", dir: s.ctx.dir, outcome: { status: "failed", reason: error.message }, write: dwerr });
    return finishFailed(runtime, context, error, s.ctx, statePatch);
  };

  const b = preModelCall({ roundType: "discover", knobs: input.knobs, modelCalls: cur.modelCalls, startedAtIso: cur.startedAtIso }); // ①③(每 attempt 提交前;遗留2)
  if (!b.ok) return failShort({ message: b.message, detail: { code: b.code, stage: "SHORTLIST" } });

  const conversation = await runtime.conversation(s.convId, context); // ConversationHandle(绑定会话;invocation 内有效)
  if (!conversation) return failShort({ message: "SHORTLIST:轮会话缺席", detail: { code: "infra", stage: "SHORTLIST" } });
  ensureRoundHost(s.ctx, s.convId); // 轮级发现宿主(模型面工具;faux=罐装方法零网络)

  const submission = await conversation.submit({ type: "input", content: s.userMsg, requestId }, context);
  const settled = await submission.wait(context); // 恰好一次;同 key 崩溃重放不双花
  if (settled.status !== "done") { // unanswered(中止/机故障)/会话层重试耗尽 → 旧 retry≤1 面(#777:先过失败分类,账户级直落终态不重试)
    // #777:失败先过模型失败面分类(分类件单源 model-errors.mjs;errorMessage 在末条助手消息
    // ——submission 层失败时 generation.js classify 的失败 commit 也已 appendAssistant,model-round.mjs
    // lastErrorMessage 同源取法,本文件拷形为 lastErrorMessageOf)。账户级 429(1302/1308/配额耗尽
    // 文案;2026-12-02 16:28 实测 1308「已达到 5 小时的使用上限」)=同账户时间窗配额尽,等待重试
    // 要到重置点,任务级再重试=白烧(AGENTS.md 并行派发纪律:账户级 429 判不可重试,停批不自行重试)
    // → 直落终态(终态名/出口同旧 failed 面),错误原因带分类名与上游文案摘要;读败/分类缺席=维持
    // 旧重试面(宁少算)。单请求 429 等其余失败照旧 attempt+1 重发新 requestId(失败回合同计入账,
    // P0-③ 旧律不变)。
    let errMsg = null;
    try { errMsg = lastErrorMessageOf(await runtime.context(s.convId, context)); } catch { errMsg = null; } // 读败=分类缺席,宁少算
    const cls = classifyModelError(errMsg);
    if (cls === "account_rate_limited" || attempt >= 2) {
      const account = cls === "account_rate_limited";
      return failShort({
        message: account
          ? `SHORTLIST:submission_${settled.status}:账户级限流(account_rate_limited)不重试:${errMsg ?? "上游文案不可读"}`
          : `SHORTLIST:submission_${settled.status}`,
        detail: { code: account ? "account_rate_limited" : "model_face", stage: "SHORTLIST" },
      });
    }
    // P0-③ attempt 即调用(旧律 budget.mjs:34「重试同计」):失败 attempt 同步入账 modelCalls,
    // 否则相位边界提交的 cur.modelCalls+1 会漏掉全部失败回合;usage 不补(UsageDoc 会话
    // 累计面,失败回合 usage 已自然含在下一次 usageNow 读数里);#1370:失败 attempt 留一行
    dwerr(`${DP} SHORTLIST 第 ${attempt} 次提交失败(${settled.status}),换新 requestId 重试\n`);
    return advance(runtime, context, cur, { attempt: attempt + 1, modelCalls: cur.modelCalls + 1 }, s.ctx);
  }

  // 答案提取:会话上下文=最后一条 assistant 文本(旧 runRealStep text 面)
  const view = await runtime.context(s.convId, context);
  const messages = view.entries.filter((e) => e.kind === "pi.assistant").flatMap((e) => e.model);
  const last = messages[messages.length - 1];
  const text = last?.content?.filter((c) => c.type === "text").map((c) => c.text).join("") ?? "";
  if (!text && attempt < 2) { // empty_text 面重发(新 requestId);P0-③ 同上:失败 attempt 同计;#1370:失败 attempt 留一行
    dwerr(`${DP} SHORTLIST 第 ${attempt} 次提交失败(empty_text),换新 requestId 重试\n`);
    return advance(runtime, context, cur, { attempt: attempt + 1, modelCalls: cur.modelCalls + 1 }, s.ctx);
  }
  if (!text) return failShort({ message: "SHORTLIST:empty_text", detail: { code: "empty_text", stage: "SHORTLIST" } });

  const usageNow = await roundUsage(runtime, s.convId, context);
  const post = postModelCall({ roundType: "discover", knobs: input.knobs, totalTokens: usageNow.totalTokens, costCny: usageNow.cost }); // ②(skip:无 token 界)④
  if (!post.ok) return failShort({ message: post.message, detail: { code: post.code, stage: "SHORTLIST" } });

  s.ctx.modelCalls = cur.modelCalls + 1;
  s.ctx.usage = usageNow;
  s.io.consume(s.ctx, null, { text }); // 旧消费零复制:JSON 解析失败=降级空清单(步 done,零候选合法,轮不炸)

  // transcript(旧 faux.mjs 行型逐字同构:input/registry_seed/message;prompt hash 同算法。
  // message 行仅取 role/content/stopReason——pi 会话 entry 的 model 消息带 provider 元数据
  // (api/provider/model/timestamp/usage/durationMs),旧事件流面无此字段,多写=对拍噪音)
  const host = s.ctx.discoverHost;
  // #1537:input 行带 model(与健康轮 model-round.mjs writeTranscript 同形「provider/modelId」)。
  // 真源=task input.modelRef(轮始冻结,run-discover-cli 用它建会话 agent——转录记的就是实际
  // 用的模型);缺=写 null 并带 model_reason 留痕,不编造。旧转录不回填(票面)。
  const modelField = input.modelRef
    ? { model: `${input.modelRef.provider}/${input.modelRef.modelId}` }
    : { model: null, model_reason: "model_ref_absent" };
  const lines = [
    JSON.stringify({ type: "input", stage: "SHORTLIST", ...modelField, system_sha: sha(s.systemPrompt), user_sha: sha(s.userMsg), meta: null }),
    // text=模型可见文本面(#562 步 2 修批,评审必改 1:宿主 seeds 带正文(discovery-host.mjs finish
    // 原样入行),转录行不得丢——丢行=quote 逐字门退 canonicalJson 转义形(#322 假红判例路:含
    // "/\\/换行的回引必红,发现轮整轮 finishFailed)。JSON.stringify 对 undefined 键整键省略,
    // 无 text 的种子行字节形不变(v1/v2 对拍不受扰)。
    ...(host?.seeds ?? []).map((sd) => JSON.stringify({ type: "registry_seed", call_id: sd.call_id, tool: sd.tool, sc: sd.sc, text: sd.text })),
    ...messages.map((m) => JSON.stringify({ type: "message", role: m.role, content: m.content, stopReason: m.stopReason ?? null })),
  ];
  fs.appendFileSync(path.join(s.ctx.dir, "d2-shortlist-transcript.jsonl"), lines.join("\n") + "\n");

  const gate = gates.evalStageGate(defOf("SHORTLIST"), s.ctx);
  gates.appendGate(s.ctx.dir, s.ctx.roundId, gate);
  // #1135 门评估记账回路(P1-1 评审修正):每次 SHORTLIST 门评估都记一行入 ops 根账本
  // (gate-fail-ledger.json)——门过记 family "pass"、非 span 门败记 "other",两类行让同族
  // 连击按轮序自然断开;同族连续 ≥3 轮经 #184 出口件 ghIssueCreate 开 needs-triage 票。
  // 旁路观察面:任何异常 fail-soft 不改门终态本身(门败轮照走 finishFailed)。
  try { await recordShortlistGate(s.ctx, gate); }
  catch (e) { s.ctx.log?.(`gate-fail-ledger:记账写败(不炸轮,宁少算):${e.message}`); }
  if (!gate.pass) {
    logPhaseDone({ prefix: DP, name: "SHORTLIST", dir: s.ctx.dir, outcome: { status: "gate_failed", gate: defOf("SHORTLIST").gate, reason: gate.reason }, write: dwerr }); // #1346:门败一行(带原因)
    // #1309:SHORTLIST 门红=候选从未过测量的典型面——先原样转出清单件再落终态(写败 fail-soft 不改门败面)。
    const gateFailed = exportGateFailedCandidates(s.ctx, "shortlist");
    return finishFailed(runtime, context, { message: `GATE:SHORTLIST:${gate.reason}`, detail: { code: gate.code ?? "infra", stage: "SHORTLIST" } }, s.ctx,
      gateFailed ? { candidates_gate_failed: gateFailed.file, candidates_gate_failed_n: gateFailed.n } : null);
  }
  logPhaseDone({ prefix: DP, name: "SHORTLIST", dir: s.ctx.dir, write: dwerr }); // #1346:成功完成一行(门红/失败各有专行,此处只走绿面)

  const checkpoint = {
    ...cur, phase: isBench(input) ? "close" : "measure", attempt: 1, // bench 相位截断(#318):SHORTLIST 后直达 CLOSE(MEASURE/ENQUEUE/RETRO 跳过)
    stages: [...cur.stages, { name: "SHORTLIST", status: "done", attempts: attempt, dur_ms: 0, usage: { ...usageNow } }],
    modelCalls: s.ctx.modelCalls,
    usage: { ...usageNow },
    prompt_hashes: { ...cur.prompt_hashes, SHORTLIST: sha(`${s.systemPrompt}\n${s.userMsg}`) },
  };
  return advance(runtime, context, checkpoint, {}, s.ctx);
}

// ── 轮会话来源(粒度决策的落地形态)──
// 会话由**轮启动器**(run-discover.mjs;golden/entry 同一程序面)在任务外创建:
// harness.createConversation 带 agent 面(model=轮始冻结 modelRef + instructions=
// discover/shortlist 提示词 + extensions=[ops-discover-tools]);任务经
// Conversation.commit(tx.createTask) 以 ownership={kind:"conversation"} 绑进该会话。
// 任务内不再自建会话:TaskRuntime 的 tx.createConversation 无 agent 面且
// ConversationHandle 无 configure,任务内造会话=无模型面死路(实测 API 面,1.4.0
// dist/types.d.ts Tx.createConversation 仅 ownership;harness/types.d.ts ConversationHandle)。
// 相位内会话操作全走 runtime.conversationId(=绑定会话):ConversationHandle submit /
// runtime.context 读面 / runtime.documentState(UsageDoc) 计量面。

// ── defineTask(initial 只定相;phases 按 checkpoint.phase 分发)──

// 会话 UsageDoc 活和(模型自报=旧引擎 usage 同源;字段面=旧 ctx.usage 形状
// {input,output,totalTokens,cost}——RETRO 台账行 toFixed(8) 等旧步消费面零改)。
// 注:TaskRuntime 只暴露 snapshot(值直读),无 Session 级 documentState(实测 1.4.0)。
async function roundUsage(runtime, convId, context) {
  const v = await runtime.snapshot(UsageDoc, convId, context) ?? {};
  let input = 0, output = 0, totalTokens = 0, cost = 0;
  for (const bucket of [v.models, v.tools])
    for (const u of Object.values(bucket ?? {})) {
      input += u?.input ?? 0; output += u?.output ?? 0;
      totalTokens += u?.totalTokens ?? 0; cost += u?.cost?.total ?? 0;
    }
  return { input, output, totalTokens, cost };
}

// ── defineTask(initial 只定相;phases 按 checkpoint.phase 分发)──
export const discoverRoundTask = defineTask({
  name: DISCOVER_TASK_NAME,
  version: 1,
  initial: (input) => ({
    phase: "scan",
    roundId: input.roundId,
    startedAtIso: new Date().toISOString(), // 墙钟真源:initial 一次,恢复不改写(遗留1)
    modelCalls: 0,
    usage: { input: 0, output: 0, totalTokens: 0, cost: 0 },
    stages: [],
    prompt_hashes: {},
    attempt: 1,
  }),
  phases: {
    scan: (task, runtime, context) => scriptPhase(task, runtime, context, "scan"),
    shortlist: (task, runtime, context) => shortlistPhase(task, runtime, context),
    measure: (task, runtime, context) => scriptPhase(task, runtime, context, "measure"),
    enqueue: (task, runtime, context) => scriptPhase(task, runtime, context, "enqueue"),
    retro: (task, runtime, context) => scriptPhase(task, runtime, context, "retro"),
    close: (task, runtime, context) => scriptPhase(task, runtime, context, "close"),
  },
  abort: async (task, runtime, context) => { // P2-⑧ 中止终态留痕(model-round/health-round mkAbort 同款;缺省=框架 fault 面无终态,信封永不落)
    // #1370/#1386:中止退出一行(SIGKILL 硬杀打不了,可接受;轮未起步也留一行不静默)。前缀同 #445 faulted 写败注记的 [discover:<轮号>](health/add 同型;本文件的相位进度行仍是 [v2-discover]),#1386 统一四轮。
    process.stderr.write(`[discover:${task.input?.roundId}] 中止于 ${task.state?.checkpoint?.phase ?? "起步前(相位未知)"}\n`);
    // #415:中止=任务终态,镜像同词 aborted(属主校验同失败出口;中止时所处相位未成=stages 不造名)。
    // 整体包进 writeAbortRoundState:abort handler 裸抛=任务判 faulted、aborted outcome 丢失
    if (task.state?.checkpoint) writeAbortRoundState(() => writeOwnedRoundState(buildCtx(task.input, task.state.checkpoint), "aborted"));
    await runtime.commit(() => ({ status: "terminal", outcome: { status: "aborted" } }), context);
  },
});
