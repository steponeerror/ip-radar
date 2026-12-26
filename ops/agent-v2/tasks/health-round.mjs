// tasks/health-round.mjs — 健康轮 v2 任务(票 #228 T4):pipeline/definitions.mjs HEALTH_PIPELINE 十态(原宿主 pipeline.mjs 随 #559 退役)
// → defineTask 相位机,每态一相位;脚本步零复制调旧 steps.runStage/gates.evalStageGate(旧实现
// 单源,本文件只造 ctx 喂它们);模型步=创建 ops-model-round 子任务(逐假设一实例,票 Q1),
// WAIT_MODEL join 相位收口 usage → deepFinalize(零复制)+G_DEEP 聚合门。
// 失败三元组语义保留:retry≤def.fail.retry(handler 内圈,checkpoint.attempt 计数)→
// perItem 降级(RETRO/ANCHOR_SWEEP degrade 面在脚本步内返回)→ 终态=commit FAILED 相位
// 书挡 + outcome.failed(错误码闭集 ERROR_CODES)。G_CLOSE 回声哨逐字保留=零复制
// gates.evalStageGate(CLOSE def)(信封单行/往返解析/预算读数≤帽对拍——spec 谱系原则:环内
// 已执法,门只防工件漂移,非二次执法);CLOSE 步自身零复制 steps.runStage(09-budget.json
// 快照逐字节同旧:breaker snapshot 经 ops/agent-v2/breaker.mjs seam 同源旧 tools/breaker.mjs)。
// 预算双点接线(票 #226):entry 层 admitRound 不在本任务(宿主职责,旧 runPipeline 同位);
// 相位 handler 消费 budget-guard:步边界 stepBoundary(旧 runStages 检查点③同构,相位级
// startedAt 入 checkpoint——resume 沿原起算点续算,不重置)。requestId 幂等=子任务首 attempt 键。
// 旧管线零改动红线;tasks/index.mjs 冲突(T3 同面)预期内留给 merger。
import fs from "node:fs";
import path from "node:path"; // MF1:rebuildRoundCtx 建轮目录用 path.join(漏 import 首相位即 ReferenceError;旧遗漏修复)
import { randomUUID } from "node:crypto";
import { defineTask, configure } from "@earendil-works/pi-durable";
import { HEALTH_PIPELINE } from "../../pipeline-core/pipeline/definitions.mjs"; // 零复制:定义表单源(#559 票 C 迁此)
import * as steps from "../../pipeline-core/pipeline/steps.mjs";
import { evalStageGate, appendGate, appendGateBypass } from "../../pipeline-core/pipeline/gates.mjs";
import { STEP_ROUND } from "../../pipeline-core/pipeline/definitions.mjs"; // 零复制:步→轮键映射(自旧 faux.mjs 迁 definitions,#559 票 C)
import { logPhaseEnter, logPhaseDone, logSynthDone, logDeepSpawn, logDeepVerdict, logDeepFail } from "../../pipeline-core/pipeline/phase-log.mjs"; // #1346:相位进/出一行人话(stderr 专线);#1370:logDeepFail=失败降级回收行
import { deepArtifactName } from "../../pipeline-core/artifacts.mjs"; // #1346:DEEP 逐假设裁决行读 05-deep-<hid>.json(名表单源)
import { hidSlug } from "../../pipeline-core/pipeline/steps.mjs"; // #1346:同上(deepArtifactName 配套)
import { readBreakerKnobs } from "../../pipeline-core/tools/breaker.mjs"; // 零复制读面(轮始校验同旧 mkCtx)
import { ERROR_CODES } from "../../pipeline-core/error-codes.mjs";
import { loadModels } from "../models.mjs"; // 零复制 seam(定案 7:装载器不动)
import { buildRoundCtx, opsRootOf, composeEnvelope, skipWhenNoNeedDeep, ROOT } from "../round-ctx.mjs";
import { roundKnobs, stepBoundary, postModelCall, knobNames } from "./budget-guard.mjs"; // P1-4:收口复查①②④ 面
import { maxModelInflight } from "./model-errors.mjs"; // #490:DEEP 子任务并发闸(读取面单源在彼)
import { OPS_MODEL_ROUND, conversationUsage, conversationModelCalls } from "./model-round.mjs"; // P1-4:failed 子任务留痕计量面
import { mkFauxFace, loadFauxFixture } from "../faux-face.mjs"; // 修复⑥:faux 面分派件(旧 faux.mjs 字节级一致副本)
import { writeRoundReport } from "../../pipeline-core/pipeline/round-report.mjs"; // #403:轮报告件单源(v2 零复制 import v1;bench 轮照写=沙箱 opsRoot 天然隔离)
import { writeJsonAtomic, readJsonLenient } from "../../pipeline-core/artifact-write.mjs"; // #1341:JSON 工件原子写单源(retro 件写纪律收编)+宽容读(retro 坏件不静默)
import { writeTerminalRoundState, writeAbortRoundState } from "./round-state.mjs"; // #408:CLOSE 终态回写 state.json 镜像(与报告件同接线点);#415:轮中失败/停笔/中止出口同写(中止经不掷错包装)
import { OPS_PROBE_TOOLS } from "../tools/probes.mjs"; // DEEP 真面探针闭集(AgentChange.modelTools 要 ToolRegistration 对象非名字串——applyChange names() 映射 .name)

const nowIso = () => new Date().toISOString();
const defOf = (n) => HEALTH_PIPELINE.find((d) => d.name === n);
export const RUNNABLE = HEALTH_PIPELINE.filter((d) => d.kind === "script" || d.kind === "model").map((d) => d.name); // PROBE…RETRO(旧 runnableOf 同推导)
const MODEL_PHASES = new Set(HEALTH_PIPELINE.filter((d) => d.kind === "model").map((d) => d.name)); // 按定义表派生(卡 8 #2058;此前手抄)
// #1346:相位人话行只走 stderr(stdout=信封专线);前缀与 cron 启动行同族
const HP = "[v2-health]";
const werr = (s) => process.stderr.write(s);

// ctx 重建:checkpoint.state 镜像旧 state.json 全字段(schema/round_id/stages/budget_knobs/
// fixtures_dir/model_face/prompt_hashes/started_at/replay_of/finding_exits/monthly_admission)。
export function rebuildRoundCtx(input, ck) {
  const env = process.env;
  const opsRoot = opsRootOf(env);
  fs.mkdirSync(path.join(opsRoot, "rounds", String(input.roundId)), { recursive: true }); // 旧 runPipeline 建轮目录对应位(工件面仍磁盘;state 面=SQLite checkpoint)
  // pi-durable 1.10.0 起(tx 读结果为冻结对象,CHANGELOG「Read results … are frozen objects」):
  // checkpoint 里数组/嵌套对象不得原样镜像——runClose 会 push stages、RETRO 会就地改
  // finding_exits.retrospective_summary,冻结面一改即掷;镜像处一律浅拷贝(副本面=可变工作面)。
  const state = {
    schema: 1, round_id: input.roundId, type: "health", pipeline_mode: "pidurable",
    status: ck.failed ? "failed" : "in_flight", stage: ck.phase, stages: [...(ck.state?.stages ?? [])],
    budget_cny: ck.budgetCny, budget_knobs: ck.budgetKnobs, fixtures_dir: input.fixturesDir ?? null,
    model_face: input.modelFace ?? "faux", prompt_hashes: ck.state?.prompt_hashes ?? {},
    started_at: ck.startedAtIso, updated_at: nowIso(), resume_count: 0, replay_of: null,
    ...(ck.state?.monthly_admission != null ? { monthly_admission: ck.state.monthly_admission } : {}),
    ...(ck.state?.finding_exits != null ? { finding_exits: { ...ck.state.finding_exits } } : {}),
    ...(ck.state?.same_start_audit_exits != null ? { same_start_audit_exits: { ...ck.state.same_start_audit_exits } } : {}), // 修批评审建议 4:finding_exits 同构镜像,否则 v2 路径下次 commit 即丢
  };
  return buildRoundCtx({
    type: "health", roundId: input.roundId, opsRoot, env, log: (l) => process.stderr.write(`${l}\n`),
    fixturesDir: input.fixturesDir ?? null, modelFace: input.modelFace ?? "faux",
    budgetCny: ck.budgetCny, budgetKnobs: ck.budgetKnobs, breakerKnobs: ck.breakerKnobs,
    state, usage: ck.usage, modelCalls: ck.modelCalls,
  });
}

// —— 阶段记录/终态面(旧 failStage/writeState 同语义,载体=checkpoint 而非 state.json)——
const stageDone = (ck, rec, phase) => ({ ...ck, phase: nextPhase(phase ?? ck.phase), attempt: 0, children: null, childConvs: null, spawnPhase: null,
  // #490 批间字段随相位推进复位(spawned/batchHids/degraded/failedN/failedAllAccount/stepUsage0)
  spawned: null, batchHids: null, degraded: null, failedN: null, failedAllAccount: null, stepUsage0: null,
  state: { ...ck.state, stages: [...(ck.state?.stages ?? []), rec], prompt_hashes: { ...(ck.state?.prompt_hashes ?? {}) }, stage: phase ?? ck.phase }, modelCalls: ck.modelCalls, usage: ck.usage });
function nextPhase(p) { const i = RUNNABLE.indexOf(p); return i >= 0 && i + 1 < RUNNABLE.length ? RUNNABLE[i + 1] : "CLOSE"; }
const failTerm = (ck, phase, code, message) => ({ ...ck, phase: "FAILED", failed: { code, message: `${phase}:${message}` } });

// 属主读面(#415 中止出口用;claimRoundDir 同键只读,不写不 mkdir):认领件 token=本任务
// checkpoint.claimToken 才属主。abort 不套 claimGuard,故中止镜像前自核——未认领(轮未
// 起步)/异主(跨库撞轮目录)不写(写了=把别轮终态改判)。
function claimOwnedByTask(input, ck) {
  const token = ck.claimToken ?? null;
  if (token == null) return false;
  try {
    return JSON.parse(fs.readFileSync(path.join(opsRootOf(process.env), "rounds", String(input.roundId), ".v2-claim.json"), "utf8"))?.token === token;
  } catch { return false; /* 无认领件/读败=不属主,宁少算 */}
}
// 中止=任务终态(#415):镜像同词 aborted(与 outcome 同词),stage=中止时所处相位;
// stages=checkpoint 已提交相位(中止相位未成不造记录)。轮未起步/异主=不写。
// #445:第四类终态出口——框架判 faulted(onReport task_faulted;接线位 entry.mjs openHarness)
// 同口径写 failed+error_code=faulted:input=Journal 任务记录的轮参,ck=同源最后 checkpoint
// (空=开库恢复面,调用方已滤,见 entry.mjs #445 盲区注)。属主用 claimOwnedByTask(与中止
// 出口同判据——faulted 相位未经 claimGuard 不能像 #415 失败出口那样靠 ctx.state 间接证据;
// 认领件是真源),ctx 重建 rebuildRoundCtx(health 的建轮律,首相位 fault 时它会补建目录——
// 认领件在场=轮已起步,建的是自己的轮目录)。stage=已提交最后相位的书挡名(health 一族
// stage 书挡本就写,round-state.mjs 纪律「health 面 stage 书挡 CLOSE/FAILED」,#415 stop/CLOSE
// 出口同传两键);零已提交相位回退 ck.phase=fault 时所处相位(#415 中止镜像 stage 同判例);
// stages=ck 已提交相位(#430 给 stop/CLOSE 补传的同理由:盘上旧终态件为底,不传会带回失败
// 那刻的旧名单)。覆写盘上残件=纠正(round-state.mjs 头注覆写律,论证在彼)。不掷错:写败
// 只记 stderr——pi-durable 的 safeReport 用 contained 包住 onReport,抛出的错被静默丢弃
// (harness.js:292-296;types.d.ts:599),再抛=写败无声。
export function writeFaultedMirror(input, ck, reason) {
  try {
    if (!input?.roundId || !claimOwnedByTask(input, ck)) return; // 无轮参/起步前 fault(无认领件)/异主认领件=不写
    writeTerminalRoundState(rebuildRoundCtx(input, ck), {
      status: "failed",
      stage: ck.state?.stages?.at(-1)?.name ?? ck.phase,
      stages: ck.state?.stages ?? [],
      errorCode: "faulted",
    });
  } catch (e) {
    process.stderr.write(`[health:${input?.roundId}] #445 faulted 镜像写败(${reason}):${e?.message ?? e}\n`);
  }
}
const mkAbort = () => async (task, runtime, context) => { // 终审小项:无参名(name 未用)
  const ck = task.state?.checkpoint;
  // #1370:中止退出一行(SIGKILL 硬杀打不了,可接受;轮未起步无 checkpoint 也留一行不静默)
  process.stderr.write(`[health:${task.input?.roundId}] 中止于 ${ck?.phase ?? "起步前(相位未知)"}\n`);
  // 整体包进 writeAbortRoundState(#415):rebuildRoundCtx 建 ctx 可抛(mkdirSync),而 abort handler
  // 裸抛=任务判 faulted、aborted outcome 丢失——镜像写不得反过来改判任务终态
  if (ck && claimOwnedByTask(task.input, ck))
    writeAbortRoundState(() => writeTerminalRoundState(rebuildRoundCtx(task.input, ck), { status: "aborted", stage: ck.phase }));
  await runtime.commit(() => ({ status: "terminal", outcome: { status: "aborted" } }), context);
};

// P0-④ 跨库撞轮目录守卫:v2 健康轮 state.json 仅终态回写(#408 CLOSE;#415 起轮中失败/
// 停笔/中止出口同写——健康轮无进度镜像,轮中成功推进仍无件;真源仍=SQLite checkpoint+工件,
// 对拍/shadow-diff 双侧排除),
// 跨库新任务撞已有轮目录无守卫(同库复用走 run-health HealthRoundsDoc 不触发;
// --from-phase TRIAGE 的前置工件 01-/02- 合法,故不能以「目录非空」判)。认领件
// .v2-claim.json{token,taskId} 落轮目录:每相位头核认领,异主 → bad_round 终态(旧
// discover bootstrapRoundDir 同义;该件已入 shadow-diff 白名单+RUNBOOK 差异表)。
// 认领键=checkpoint 携带的随机 token 而非裸 taskId——taskId 是 per-db 计数器,
// 两库各自新建任务会数值相撞(db1/task1 vs db2/task1),裸 id 判同主即失效;
// token 随 checkpoint 持久,同任务 resume 恒自识,异任务(任意库)恒异主。
async function claimRoundDir(task, runtime, context) {
  const input = task.input;
  const token = task.state.checkpoint?.claimToken ?? null;
  const dir = path.join(opsRootOf(process.env), "rounds", String(input.roundId));
  fs.mkdirSync(dir, { recursive: true });
  const claimFile = path.join(dir, ".v2-claim.json");
  let claim = null;
  try { claim = JSON.parse(fs.readFileSync(claimFile, "utf8")); } catch { /* 无=全新 */ }
  if (claim && claim.token !== token) {
    await runtime.commit(() => ({
      status: "terminal",
      outcome: { status: "failed", error: { code: "bad_round", message: `rounds/${input.roundId} 已被任务认领(跨库撞轮目录;同库重跑走 HealthRoundsDoc 复用;claim.taskId=${claim.taskId ?? "?"})` } },
    }), context);
    return false;
  }
  if (!claim) {
    // 复核 P2-1:排他写(flag wx)闭同相位头并发窗——两库同轮同时启动时,败者在此即拒,
    // 不再等下一相位头才识破(EEXIST=赢家已写,重读比对);胜者零感知。
    try {
      fs.writeFileSync(claimFile, JSON.stringify({ token, taskId: runtime.taskId }, null, 2) + "\n", { flag: "wx" });
    } catch (e) {
      if (e?.code !== "EEXIST") throw e;
      let winner = null;
      try { winner = JSON.parse(fs.readFileSync(claimFile, "utf8")); } catch { /* 竞读败则按异主拒,宁拒不跑 */ }
      if (!winner || winner.token !== token) {
        await runtime.commit(() => ({
          status: "terminal",
          outcome: { status: "failed", error: { code: "bad_round", message: `rounds/${input.roundId} 并发认领败(赢家 taskId=${winner?.taskId ?? "?"};claim 写排他 wx)` } },
        }), context);
        return false;
      }
    }
  }
  return true;
}
const claimGuard = (h) => async (task, runtime, context) => {
  if (!(await claimRoundDir(task, runtime, context))) return; // 异主 → 已落 bad_round 终态,本相位不执行
  return h(task, runtime, context);
};

// 起步相位缝(修复⑥ E2E 面;旧引擎 pipeline.mjs(#559 退役) replay --from STAGE 同义语义):生产 cron
// 不传(缺省 PROBE 全十态);测试/faux 审计用前置工件面从指定相位起步(零网络红线下
// PROBE 的真探测/矩阵面不可入测试)。闭集=RUNNABLE+CLOSE(WAIT_MODEL=join 态/FAILED=终态
// 书挡,不可起步);非法=bad_round(闭集成员)。
const startPhaseOf = (p, input) => {
  if (p == null) return "PROBE";
  if (![...RUNNABLE, "CLOSE"].includes(p))
    throw Object.assign(new Error(`fromPhase 须 ∈ {${[...RUNNABLE, "CLOSE"].join("|")}}:${p}`), { code: "bad_round" });
  // toPhase(旧引擎 pipeline.mjs(#559 退役) replay --to 镜像;shadow 载具用):停在 toPhase 完成后(含其门+台账),
  // 不入 CLOSE 书挡。默认 CLOSE=全链。合法性:toPhase 须晚于 fromPhase(否则零相位空转)。
  const tp = input?.toPhase ?? "CLOSE";
  if (![...RUNNABLE, "CLOSE"].includes(tp))
    throw Object.assign(new Error(`toPhase 须 ∈ {${[...RUNNABLE, "CLOSE"].join("|")}}:${tp}`), { code: "bad_round" });
  if (RUNNABLE.includes(tp) && RUNNABLE.indexOf(tp) <= RUNNABLE.indexOf(p))
    throw Object.assign(new Error(`toPhase(${tp}) 须晚于 fromPhase(${p})`), { code: "bad_round" });
  return p;
};
// 停笔点统一书挡(相位完成、门已过后):终态 completed + 信封(旧 replay --to 同义:
// 不落 09-budget/G_CLOSE,信封 stages 止于停笔相位)。P2-4:与 stageDone 同一 commit
// 原子落(两笔问隔窗崩溃会越 toPhase 直入 CLOSE,违冻结口径)——故本函数只出 commit
// 载荷,由调用方合入唯一一笔 commit。
function stopOutcome(input, ck, def) {
  const fin = rebuildRoundCtx(input, ck);
  fin.state.status = "done";
  fin.state.stage = def.name;
  fin.state.updated_at = nowIso();
  const envelope = composeEnvelope(fin, { ok: true });
  // #415:停笔=completed 终态出口,镜像同写 done/停笔相位(CLOSE 出口同形;不造 CLOSE 名;
  // 盘上无件=以 fin.state 全形起底;#1310 起终态写落写入时刻,重入时除 updated_at 外逐字节一致)
  // #430:补传 stages——崩溃恢复场景(前次失败镜像已落盘、终态 commit 前进程死)重入本出口
  // 时,盘上件为底会把失败那刻的 stages 原样带回;显式传=以本次运行的相位记录为准覆盖
  // (停笔相位自己的那条记录与终态同笔写入;底稿里的 prompt_hashes 等其他字段仍是首次写时的值,
  // 仓内没有读面)。重入不保证字节级一致:停笔在脚本相位时,该相位自己记录的 dur_ms 会重新
  // 测量(评审 P2-1;仓内没有读面消费 stages[].dur_ms)。
  // updated_at:#1310 起终态写落写入时刻,重入时除 updated_at 外逐字节一致(取代 #408
  // 「终态镜像写不读时钟」律,round-state.mjs 头注;陈旧时间戳只落重入这个罕见窗口,
  // 仓内没有读面消费健康轮镜像的 updated_at——后端开机扫描只看 in_flight,日报只读加源轮)。
  writeTerminalRoundState(fin, { status: "done", stage: def.name, stages: fin.state.stages });
  return {
    status: "terminal",
    outcome: { status: "completed", result: { round_id: input.roundId, envelope, dir: fin.dir, usage: fin.usage } },
  };
}

// —— 模型相位共通:创建子任务(逐假设一实例)后转 WAIT_MODEL ——
let MODELS_BUNDLE = null; // 轮内缓存(旧 providerBundle 同型:目录只装载一次)
async function stepModelRef(def, input) {
  if (input.modelRef) return input.modelRef; // 显式覆盖(测试 faux 注入面)
  MODELS_BUNDLE ??= await loadModels();
  const m = MODELS_BUNDLE.resolve(STEP_ROUND[def.name]); // 步→轮键→模型(models.mjs 单源;缺省 flash/glm-5.3)
  if (!m) throw Object.assign(new Error(`模型未装载:${STEP_ROUND[def.name]}`), { code: "infra" });
  return { provider: m.provider, modelId: m.id };
}
// #490 并发闸:模型子任务分批放出,同时在途 ≤ OPS_MODEL_MAX_INFLIGHT(缺省 2;轮内 2 路,
// 给同账户上别的工作留 1 路——2026-11-27 实测账户上限 3)。批大小在派发处读旋钮单源
// model-errors.maxModelInflight();单发步(TRIAGE/SYNTH)items=[null] 恰 1 个,闸不咬。
// ck=检查点基线(相位头=任务现值;WAIT_MODEL 批间=上批聚合后的 merged 基线——usage/modelCalls/
// degraded/failedN 已含已 settle 批),返回 checkpoint 全量从 ck 派生(同 waitModel 终局 commit
// 用捕获态的既有风格;相位串行,本任务 checkpoint 在 outcomes 读与本 commit 间无别写者)。
async function spawnModelChildren(def, input, ck, runtime, context) {
  const ctx = rebuildRoundCtx(input, ck);
  // #1631 空轮短路:skipWhen=no_survivors 的模型相位(TRIAGE/SYNTH)命中谓词时不开模
  // 型子任务——canned 工件直落(steps.triageCanned/synthCanned)+ 门照评照过 + 相位记录
  // done 带 canned 标记、usage=null(下游不判失败、不计模型钱);DEEP 无 skipWhen,
  // 金轨迹保活回路不动(#162 裁定①);幸存非空的轮谓词假 = 原路径逐字节不变。
  if (def.skipWhen === "no_survivors"
      && (def.name === "TRIAGE" ? steps.emptyRoundSurvivors(ctx) : def.name === "SYNTH" ? steps.synthCannedEligible(ctx) : false))
    return runCannedModelPhase(def, input, ck, runtime, context);
  const items = def.forEach ? steps.forEachItems(def, ctx) : [null]; // DEEP=bundles(零 bundle=保活回退,旧 deepItems)
  const start = ck.spawned ?? 0; // 已放出数(缺=改动前 checkpoint 恢复面,首批从 0 起)
  if (!start) logPhaseEnter({ prefix: HP, name: def.name, dir: ctx.dir, write: werr }); // #1346:相位进入一行(首批准;后续批不重复)
  const inflight = maxModelInflight();
  const batch = items.slice(start, start + inflight); // 本批=闸口径;放下一批由 WAIT_MODEL 收口接续
  if (def.forEach) // #1346:逐假设放出行(k=全程序,N=全假设数;含首批——放出一假设就看见一行)
    batch.forEach((item, i) => logDeepSpawn({ prefix: HP, write: werr, k: start + i + 1, n: items.length, hid: item?.hid ?? "?" }));
  const childIds = [];
  const childConvs = {}; // 本批 taskId → convId(P1-4:WAIT_MODEL 收口读 failed 子任务会话留痕计量;累计面并既有)
  // faux 面分派(修复⑥/审查 P2-4 最小接面,只接分派不动 T5 台账兼容面):显式 modelRef
  // (测试注入面)优先;否则 modelFace 缺省 faux(零网络安全缺省,rebuildCtx 同口径;生产
  // cron 须显式传 real)→ 逐子任务一 fauxProvider 罐装回合(旧 runFauxStep 每步 new
  // Agent 同义;provider 唯一名防并行串台,见 faux-face.mjs 头注),注册进 harness
  // Models(runtime.models 面);真面路径不变(loadModels 真装载)。进程内注册=崩溃重启
  // 后在飞子任务 provider 不可复现(faux 面限制:测试/审计面,生产不走;宁少算不静默切真面)。
  const explicitRef = input.modelRef ?? null;
  const fauxFace = !explicitRef && (input.modelFace ?? "faux") === "faux";
  const modelRef = explicitRef ?? (fauxFace ? null : await stepModelRef(def, input)); // 装载先于 commit(异步 IO 不入事务)
  const fauxRefs = new Map(); // 本批索引 → modelRef(faux 面逐子任务)
  if (fauxFace) {
    batch.forEach((item, i) => {
      const { faux, modelRef: ref } = mkFauxFace(def, { roundId: input.roundId, stage: def.name, hid: item?.hid });
      faux.setResponses(loadFauxFixture(def, input.fixturesDir, item).turns); // 缺 fixture=infra(旧 loadFixture 同判例,提交前抛)
      runtime.models.setProvider(faux.provider);
      fauxRefs.set(i, ref);
    });
  }
  // P1-4:轮级基数快照(spawn 时点轮累计)随 input 入子任务——子任务 pre①③/post②④
  // 以轮为基(旧 runModelStage 轮累计执法同口径;并行兄弟各自只见基数,全网收口在本轮
  // WAIT_MODEL ①②④复查)
  const roundBase = { modelCalls: ck.modelCalls ?? 0, usage: ck.usage ?? null, startedAtIso: ck.startedAtIso };
  await runtime.commit(async (tx, cur) => {
    for (let i = 0; i < batch.length; i++) {
      const item = batch[i];
      // 每子任务一自有 conversation(api-map §3「子代理=自有 conversation」;并行 submit 不撞 busy)
      const conv = await tx.createConversation({ ownership: { kind: "task", taskId: cur.id } });
      const io = steps.modelIO(def);
      const minput = await io.input(rebuildRoundCtx(cur.input, cur.state.checkpoint), item); // 装配单源(与子任务内同函数)
      await configure(tx, conv.id, {
        model: fauxRefs.get(i) ?? modelRef,
        extensions: [runtime.registry.extension("ops")].filter(Boolean), // AgentChange 要 Extension 对象(applyChange names();存态才是字符串)
        instructions: minput.systemPrompt, // 旧提示词文件全文=会话 instructions(单源 prompts/health/*.md)
        // 真 DEEP=微探针闭集三只(旧 runRealStep 同面;modelTools 传 ToolRegistration 对象,
        // 框架 applyChange 存名字串——旧代码传名字串会 map 出 undefined 存储炸 strict JSON,
        // 执行面暴露的第四处暗病,随 E2E 一并修复);faux 面恒 [](旧 runFauxStep tools=[] 同义:
        // 罐装回合无工具面,种子=fixture registry_seed 行由 model-round 落盘)
        ...(def.forEach && !fauxFace ? { modelTools: OPS_PROBE_TOOLS } : { modelTools: [] }),
      });
      const id = await tx.createTask(OPS_MODEL_ROUND, {
        roundId: input.roundId, stage: def.name, ...(item ? { hid: item.hid } : {}),
        fixturesDir: input.fixturesDir ?? null, modelFace: input.modelFace ?? "faux",
        roundBase,
      }, { ownership: { kind: "conversation" }, conversationId: conv.id });
      childIds.push(id);
      childConvs[String(id)] = conv.id;
    }
    // MF2:spawn 与 wait 同一 commit(框架 README §Child Tasks Canonical 模式;types.d.ts
    // outcomes「rejects when one is missing or not terminal. Used after a wait」)——提交
    // waiting+on+policy,本批全 settle 后才恢复 WAIT_MODEL 相位(「等全部子任务结束才恢复
    // 相位」的框架语义逐字保留,#490 只把「全部」分成批);逐假设败=降级面,故
    // allSettled 非 failFast(旧 runModelStage perItem 语义对应)。检查点=ck 全量基线+本批字段
    // (#490):spawned=累计放出数,batchHids=本批 hid 序(收口按位对号),childConvs 并既有。
    return { status: "waiting", checkpoint: {
      ...ck, phase: "WAIT_MODEL", children: childIds,
      childConvs: { ...(ck.childConvs ?? {}), ...childConvs },
      spawned: start + batch.length, spawnPhase: def.name,
      batchHids: batch.map((b) => b?.hid ?? null),
      degraded: ck.degraded ?? [], failedN: ck.failedN ?? 0, failedAllAccount: ck.failedAllAccount ?? true,
      // 步级 usage 快照(首落不再变):rec.usage=全步增量口径(旧 P0-⑤ 求和律),批间聚合不重置
      ...(ck.stepUsage0 == null ? { stepUsage0: ck.usage ?? { input: 0, output: 0, totalTokens: 0, cost: 0 } } : {}),
    }, on: childIds, policy: "allSettled" };
  }, context);
}

// #1631 空轮短路的 canned 模型相位:工件已直落,本函数只补门(gates.json 留痕,G_TRIAGE/
// G_SYNTH 在 canned 路径照过)+相位记录(done+canned 标记,usage=null 不计模型钱)+相位
// 人话行(进入/完成各恰一行,与 #1346 相位行纪律同面);门败=模型相位同款终态(failTerm
// 路由 FAILED 书挡,canned 内容确定性门败只可能是代码错,宁响不猜)。
async function runCannedModelPhase(def, input, ck, runtime, context) {
  const ctx = rebuildRoundCtx(input, ck);
  logPhaseEnter({ prefix: HP, name: def.name, dir: ctx.dir, write: werr });
  if (def.name === "TRIAGE") steps.triageCanned(ctx); else steps.synthCanned(ctx);
  const gateRec = evalStageGate(def, ctx);
  appendGate(ctx.dir, ctx.roundId, gateRec);
  if (!gateRec.pass) {
    const code = gateRec.code ?? def.fail.terminal;
    logPhaseDone({ prefix: HP, name: def.name, dir: ctx.dir, outcome: { status: "gate_failed", gate: def.gate, reason: gateRec.reason }, write: werr });
    return void await runtime.commit((tx, cur) => ({ status: "running", checkpoint: failTerm(cur.state.checkpoint, def.name, code, `门败 ${def.gate}:${gateRec.reason}`) }), context);
  }
  logPhaseDone({ prefix: HP, name: def.name, dir: ctx.dir, durMs: 0, outcome: { status: "done", reason: "canned(#1631 空轮短路,零模型调用)" }, write: werr });
  const rec = { name: def.name, status: "done", attempts: 1, dur_ms: 0, usage: null, canned: "empty_round" };
  const finCk = stageDone(ck, rec);
  // toPhase 停笔(canned 相位版;与脚本相位门后停笔同位,P2-4 同笔落)
  if (input.toPhase && input.toPhase === def.name)
    return void await runtime.commit(() => stopOutcome(input, finCk, def), context);
  await runtime.commit(() => ({ status: "running", checkpoint: finCk }), context);
}

// WAIT_MODEL:join 本批子任务(#490 分批:末批/截断后收口,中批放出下一批)→ usage/modelCalls/
// prompt_hashes 收编 → DEEP 收编尾 finalize+聚合门 G_DEEP
async function waitModel(input, ck, runtime, context) {
  const ids = ck.children ?? [];
  const outcomes = await runtime.outcomes(ids, context); // 本批全 terminal 才返回(failFast 不用:逐假设败=降级面)
  const def = defOf(ck.spawnPhase);
  const ctx = rebuildRoundCtx(input, ck);
  // #415:本相位五处直落终态出口统一经此——镜像与 outcome 同出口写 failed/FAILED(v1 failStage
  // 对;stages=checkpoint 已提交相位,未成的模型相位不造记录=宁少算)。修前这些出口零镜像:
  // 健康轮轮中失败=无 state.json,与 #408「轮已结束、状态件缺席」同病。
  const failNow = (error) => {
    logPhaseDone({ prefix: HP, name: def.name, dir: ctx.dir, outcome: { status: "failed", reason: error?.message ?? "?" }, write: werr }); // #1346:相位败因一行(这行就是那轮最想看的)
    writeTerminalRoundState(ctx, { status: "failed", stage: "FAILED" });
    return runtime.commit(() => ({ status: "terminal", outcome: { status: "failed", error } }), context);
  };
  // #490 批面:items=全假设;start=已放出数;batchHids=本批 hid 序(收口按位对号)。
  // 缺 spawned/batchHids(改动前 checkpoint 恢复面)=视为全部已放出、hids 全单——与改动前
  // 单批全量语义同形,部署窗口内在飞轮可续跑。
  const items = def.forEach ? steps.forEachItems(def, ctx) : [null];
  const start = ck.spawned ?? ids.length;
  const batchHids = ck.batchHids ?? items.map((b) => b?.hid ?? null);
  // P0-⑤:usage 从轮累计基线起步(终值=新轮累计;基线 null 按字段 0),本步增量=终值−步级快照
  // (stepUsage0=相位起步时点,#490:批间聚合 ck.usage 已含前批,增量分母不再随批重置;
  // 恢复旧「各步 usage 求和==信封 usage」律;旧 golden pipeline_ok 断言面)。
  const stepBase = ck.stepUsage0 ?? { input: ck.usage?.input ?? 0, output: ck.usage?.output ?? 0, totalTokens: ck.usage?.totalTokens ?? 0, cost: ck.usage?.cost ?? 0 };
  const usage = { input: ck.usage?.input ?? 0, output: ck.usage?.output ?? 0, totalTokens: ck.usage?.totalTokens ?? 0, cost: ck.usage?.cost ?? 0 };
  let modelCalls = ck.modelCalls ?? 0;
  const promptHashes = { ...(ck.state?.prompt_hashes ?? {}) };
  const degradedItems = [...(ck.degraded ?? [])]; // #490:批间累积
  let failedN = ck.failedN ?? 0; // #490:批间累积(全败终态判据的分母=全假设数)
  let failedAllAccount = ck.failedAllAccount ?? true; // #490:全败时错误码归因(全为账户级限流→account_rate_limited)
  let accountBlocked = false; // 本批出现账户级限流失败(#490:余下假设不再放出)
  for (let i = 0; i < outcomes.length; i++) {
    const o = outcomes[i];
    const hid = batchHids[i] ?? null; // #490:按本批位号对号(旧=全假设序号,恢复面由 batchHids 兜底同形)
    const key = `${def.name}${hid ? `:${hid}` : ""}`;
    if (o.status === "completed") { // TaskOutcome 面值即 {status,result|error,reason}(types.d.ts:510;无 .state 包裹)
      const r = o.result;
      for (const k of ["input", "output", "totalTokens", "cost"]) usage[k] += r.usage?.[k] ?? 0;
      modelCalls += r.modelCalls ?? 1;
      promptHashes[key] = r.prompt_sha; // replay 审计面(旧 runModelStage prompt_hashes 同位)
      if (def.forEach && hid != null) { // #1346:逐假设裁决行(verdict 取自逐假设工件;耗时由 phase-log 记 spawn 时点相减,P2-3);#1370:位次找不到传 null 不编「1」
        const v = (() => { try { return JSON.parse(fs.readFileSync(path.join(ctx.dir, deepArtifactName(hidSlug(hid))), "utf8")); } catch { return null; } })();
        const k = items.findIndex((b) => b?.hid === hid) + 1;
        logDeepVerdict({ prefix: HP, write: werr, k: k > 0 ? k : null, n: items.length, hid, verdict: v?.verdict });
      }
    } else if (o.status === "failed") {
      failedN += 1;
      if (o.error?.code === "account_rate_limited") accountBlocked = true; else failedAllAccount = false;
      // P1-4 failed 子任务花费留痕(哨面宁多算不漏记):result 缺席 → 从其会话 transcript
      // 实计(pi.assistant usage 求和/调用数=assistant 消息数;重试回合全计)——失败重试
      // 已花的钱不从轮账面消失(09-budget.json 读数与真实花费不背离)。读败只 stderr 注记
      // 不阻轮(缺口显式可见,不静默归零)。
      const convId = ck.childConvs?.[String(ids[i])];
      if (convId != null) {
        try {
          const view = await runtime.context(convId, context);
          const cu = conversationUsage(view);
          for (const k of ["input", "output", "totalTokens", "cost"]) usage[k] += cu[k];
          modelCalls += conversationModelCalls(view);
        } catch (e) { process.stderr.write(`[waitModel] failed 子任务留痕读败(conv=${convId}):${e?.message ?? e}\n`); }
      }
      // #1370:失败降级也补回收行并清 deepSpawnAt 键(修前只有放出行,失败假设在日志里悬着)
      if (def.forEach && hid != null) {
        const k = items.findIndex((b) => b?.hid === hid) + 1;
        logDeepFail({ prefix: HP, write: werr, k: k > 0 ? k : null, n: items.length, hid });
      }
      if (def.fail.perItem) degradedItems.push({ hid: hid ?? def.name, verdict: "unresolved", evidence: [], one_line: `模型子任务失败降级 unresolved(${o.error?.message ?? "?"})` });
      else {
        const code = o.error?.code ?? "model_face";
        // #355:失败轮台账补行(单发步终态;与旧 runPipeline 收尾处同源)。#490 评审必须改1:
        // 账户级限流同为模型面失败,与 model_face 同权写台账——深验全败路径无条件写,单发步
        // 只认 model_face 是同一码两种待遇。(runFailed 处不同步改:健康轮终态面 ck.failed
        // 现形只有 model_face 能到,account_rate_limited 在 waitModel 已被此分支收走)
        if (code === "model_face" || code === "account_rate_limited") await steps.appendFailureLedger(ctx, { code });
        return void await failNow({ code, message: `${def.name}:${o.error?.message ?? "?"}` }); // 终审修复:TaskOutcome 无 .state 包裹(类型面同注),原 o.state.outcome 会 TypeError→框架 fault
      }
    }
  }
  // —— #490 批间派发:账户级限流=兄弟假设不再放出(逐个记未解决,原因写明账户级限流;本轮按
  // 「部分假设未解决」正常收口=深验降级同一出口,不多花钱);否则还有余量就放下一批(本批聚合
  // 先并入 checkpoint 基线,下批 roundBase 取现值——并行兄弟只见基数的口径不变)——
  const remaining = items.slice(start);
  if (accountBlocked && remaining.length > 0) {
    for (const item of remaining)
      degradedItems.push({ hid: item?.hid ?? def.name, verdict: "unresolved", evidence: [],
        one_line: `账户级限流(429/1302,同账户并发上限):批内子任务撞限,余下假设未放出,记 unresolved` });
  } else if (remaining.length > 0) {
    return void await spawnModelChildren(def, input, { ...ck, usage, modelCalls,
      state: { ...ck.state, prompt_hashes: promptHashes }, degraded: degradedItems, failedN, failedAllAccount }, runtime, context);
  }
  // —— P1-4 WAIT_MODEL 收口复查①②④(轮级累计口径;并行子任务 pre/post 各自只见基数,
  // 收口补全网;违界即停不降级——旧 fatalBudget 同语义。①口径=已计>帽,不预支 +1
  // (overCallsCap 的 attempt-前查口径归子任务;帽内恰满的轮不误杀)——
  const knobs4 = ck.budgetKnobs ?? roundKnobs(process.env, "health");
  if (modelCalls > knobs4.maxModelCalls)
    return void await failNow({ code: "budget_exceeded", message: `预算四界①(收口):轮累计模型调用 ${modelCalls} > ${knobs4.maxModelCalls}(${knobNames("health").calls})` });
  const post = postModelCall({ roundType: "health", knobs: knobs4, totalTokens: usage.totalTokens, costCny: usage.cost });
  if (!post.ok)
    return void await failNow({ code: post.code, message: `${def.name}:${post.message}` });
  if (def.fail.perItem && failedN === items.length && failedN > 0) {
    // #490:全败错误码归因——全部败因都是账户级限流时用 account_rate_limited(诚实码),否则照旧 model_face
    const code = failedAllAccount ? "account_rate_limited" : "model_face";
    const msg = `全部 ${failedN} 假设失败(${code})`; // 旧 runModelStage 全败=终态(C稿 §2.2;4 起影子废轮即此形状)
    await steps.appendFailureLedger(ctx, { code }); // #355:失败轮台账补行(全败终态)
    return void await failNow({ code, message: msg });
  }
  // DEEP 收编尾(零复制 deepFinalize:逐假设工件→05-deep-verdicts)+聚合门(G_DEEP,收编尾后一次)
  if (def.forEach) {
    steps.modelIO(def).finalize(ctx, { degradedItems });
    const gateRec = evalStageGate(def, ctx);
    appendGate(ctx.dir, ctx.roundId, gateRec);
    if (!gateRec.pass) {
      const code = gateRec.code ?? def.fail.terminal;
      // #1346 评审 P2-1:不再显式打门败一行——failNow 的失败行已含「门败 G_DEEP:<原因>」
      // 同一事件两走(旧码同原因 stderr 两到三行);终态收口 FAILED 行由 runFailed 统一保。
      if (code === "model_face") await steps.appendFailureLedger(ctx, { code }); // #355:失败轮台账补行(G_DEEP 门败终态;旧 runPipeline 同源)
      return void await failNow({ code: gateRec.code ?? def.fail.terminal, message: `门败 ${def.gate}:${gateRec.reason}` });
    }
  }
  const stepUsage = { input: usage.input - stepBase.input, output: usage.output - stepBase.output, totalTokens: usage.totalTokens - stepBase.totalTokens, cost: usage.cost - stepBase.cost }; // 本步增量(P0-⑤;分母=相位起步快照,#490 批间不重置)
  // #1563:SYNTH 超行降级面——子任务 completed 结果带 synth_trimmed(重试尽仍超行裁剪降级);
  // 相位记录改判 degraded+带 synth_trimmed 字段(信封 JSON 机读面),退出行/轮报告人读面同批出声。
  const synthTrim = def.name === "SYNTH" ? (outcomes.find((o) => o.status === "completed")?.result?.synth_trimmed ?? null) : null;
  const rec = { name: def.name, status: (degradedItems.length || synthTrim) ? "degraded" : "done", attempts: 1, dur_ms: 0, usage: stepUsage, ...(synthTrim ? { synth_trimmed: synthTrim } : {}) };
  // #1346:相位完成一行(TRIAGE=看了 N 条异常,提出 M 条假设;DEEP=verdict 计数;SYNTH=总结报告路径)
  if (def.name === "SYNTH") logSynthDone({ prefix: HP, dir: ctx.dir, write: werr, ...(synthTrim ? { trimmed: synthTrim } : {}) });
  else logPhaseDone({ prefix: HP, name: def.name, dir: ctx.dir,
    outcome: degradedItems.length ? { status: "degraded", reason: `${def.name} 部分降级(${degradedItems.length} 项)` } : { status: "done" },
    write: werr });
  const finCk = stageDone({ ...ck, usage, modelCalls, state: { ...ck.state, prompt_hashes: promptHashes } }, rec, ck.spawnPhase);
  // toPhase 停笔(模型相位版;与 stageDone 同 commit 原子落——P2-4)
  if (input.toPhase && input.toPhase === def.name)
    return void await runtime.commit(() => stopOutcome(input, finCk, def), context);
  await runtime.commit(() => ({ status: "running", checkpoint: finCk }), context);
}

// —— #352 票尾(ADR 0021 决策2/6):变异自检月度到期提醒行(健康轮 RETRO 面)——
// 仿 RETRO 既有到期计算形状(rules_due_review:review_at=采纳日+90 天到点即入单,日差比对);月度窗=31 天。
// 上次运行时间取月轮报告根的已有产物:契约 runner 落 <报告根>/monthly/model/quality-report-<ts>.json
// (backend report_dir() 同源;IP_RADAR_EVAL_DIR 同名 env 覆盖,不造第二真源),取最新一份含
// mutation-selfcheck-baseline-gates 腿读数(status=ok 才算真跑过——崩腿不算验证)的件;取不到→
// 显形「未见上次运行」(首跑即到期)。只测量不持门:提醒缺席/读败不败轮;本字段为 v2 面新增,
// 旧管线零改动,不入 shadow 对拍闭集(retro 件不在 COMPARABLE 面,见 SHADOW-RUNBOOK 已知差异表)。
export const MUTATION_LEG_ID = "mutation-selfcheck-baseline-gates";
export const MUTATION_DUE_DAYS = 31;
const _day = (s) => String(s).slice(0, 10);
export function mutationCheckDue(env, now = new Date()) {
  // 缺省与后端同律随 IP_RADAR_DATA_DIR 派生(#1700,#1754 评审 P2-2):
  // <data_dir>/eval;只设 DATA_DIR 不设 EVAL_DIR 时不再与后端报告根分叉
  const base = env.IP_RADAR_EVAL_DIR
    ?? path.join(env.IP_RADAR_DATA_DIR ?? path.join(ROOT, "backend", "data"), "eval");
  const dir = path.join(base, "monthly", "model");
  let names = [];
  try { names = fs.readdirSync(dir).filter((n) => /^quality-report-.*\.json$/.test(n)).sort(); } catch { /* 目录缺席=未见上次运行 */ }
  for (let i = names.length - 1; i >= 0; i--) { // 新→旧:首份含变异自检腿 ok 读数的件即上次运行
    let rep = null;
    try { rep = JSON.parse(fs.readFileSync(path.join(dir, names[i]), "utf8")); } catch { continue; } // 坏件跳过,不炸
    const row = (rep.rows ?? []).find((r) => r.id === MUTATION_LEG_ID && r.status === "ok");
    if (!row || !rep.generated_at) continue;
    const age = Math.floor((now - new Date(rep.generated_at)) / 86400000);
    const due = age >= MUTATION_DUE_DAYS;
    return { due, last_run: _day(rep.generated_at), age_days: age, window_days: MUTATION_DUE_DAYS,
      note: due
        ? `变异自检月度到期:上次 ${_day(rep.generated_at)}(已 ${age} 天 ≥ ${MUTATION_DUE_DAYS} 天窗)——跑 python -m ipdb._eval --quality-contract(变异自检腿随质量报告跑)`
        : `变异自检月度未到期:上次 ${_day(rep.generated_at)}(${age}/${MUTATION_DUE_DAYS} 天窗)` };
  }
  return { due: true, last_run: null, age_days: null, window_days: MUTATION_DUE_DAYS,
    note: "变异自检月度到期:未见上次运行(monthly/model/ 无含变异自检腿读数的质量报告件)——首跑即到期,跑 python -m ipdb._eval --quality-contract" };
}
export function appendMutationCheckDue(ctx) { // RETRO 工件补提醒行;retro 件缺席(降级轮)静默不加,坏件打一行后不加,不败轮
  const r = readJsonLenient(ctx.retroFile); // #1341:坏件打一行 stderr 再回 null(缺席不打=降级轮诚实面)
  if (!r) return;
  try {
    r.mutation_check_due = mutationCheckDue(process.env);
    writeJsonAtomic(ctx.retroFile, r); // #1341:原子写单源(旧 writeJson 同格式内联直写收口)
  } catch { /* 提醒行写败不炸轮(fail-soft;retro 原件在盘=证据不灭失) */ }
}

// —— 脚本相位执行体(零复制 steps.runStage + 门 + retry/degrade/终态;旧 runStages 同语义)——
async function runScriptPhase(def, input, ck, runtime, context) {
  const ctx = rebuildRoundCtx(input, ck);
  logPhaseEnter({ prefix: HP, name: def.name, dir: ctx.dir, write: werr }); // #1346:相位进入一行
  // 步边界查③(旧 runStages 检查点同构;resume 沿原 started_at 续算)
  const knobs = ck.budgetKnobs ?? roundKnobs(process.env, "health");
  const sb = stepBoundary({ roundType: "health", knobs, startedAtIso: ck.startedAtIso });
  if (!sb.ok) { // #415:相位头墙钟=终态失败,镜像同写(claimGuard 已核属主)
    logPhaseDone({ prefix: HP, name: def.name, dir: ctx.dir, outcome: { status: "failed", reason: sb.message }, write: werr }); // #1346
    writeTerminalRoundState(ctx, { status: "failed", stage: "FAILED" });
    return void await runtime.commit(() => ({ status: "terminal", outcome: { status: "failed", error: { code: sb.code, message: `${def.name}:${sb.message}` } } }), context);
  }
  // DISPATCH skipWhen(SKIP_WHEN.no_need_deep 零谓词重写,round-ctx 逐字副本)
  if (def.skipWhen === "no_need_deep" && skipWhenNoNeedDeep(ctx)) {
    const rec = { name: def.name, status: "skipped", attempts: 0, dur_ms: 0, usage: null };
    logPhaseDone({ prefix: HP, name: def.name, dir: ctx.dir, durMs: 0, outcome: { status: "skipped", reason: "无需深查" }, write: werr }); // #1346
    return void await runtime.commit((tx, cur) => ({ status: "running", checkpoint: stageDone(cur.state.checkpoint, rec) }), context);
  }
  const t0 = performance.now();
  let attempt = ck.attempt ?? 0, degraded = null;
  for (;;) {
    try { degraded = (await steps.runStage(def, ctx)) ?? null; break; } // 零复制:脚本步单源
    catch (e) {
      if (attempt < (def.fail.retry ?? 0)) { attempt += 1; continue; }
      const code = ERROR_CODES.includes(e?.code) ? e.code : "infra";
      logPhaseDone({ prefix: HP, name: def.name, dir: ctx.dir, outcome: { status: "failed", reason: e?.message ?? String(e) }, write: werr }); // #1346
      return void await runtime.commit((tx, cur) => ({ status: "running", checkpoint: failTerm(cur.state.checkpoint, def.name, code, e?.message ?? String(e)) }), context);
    }
  }
  // #352 票尾:健康轮 RETRO 面补变异自检月度到期提醒行(门 G_RETRO 前写入,门见终态工件;
  // G_RETRO 不验未知字段,只测量不持门)
  if (def.name === "RETRO") appendMutationCheckDue(ctx);
  if (degraded?.skipGate) appendGateBypass(ctx.dir, ctx.roundId, def, degraded.skipped ?? degraded.degraded); // #1127:skipped 旁路留痕同 degraded
  else {
    const gateRec = evalStageGate(def, ctx); // 门单源(含 G_CLOSE 回声哨:信封单行/往返解析/预算读数≤帽)
    appendGate(ctx.dir, ctx.roundId, gateRec);
    if (!gateRec.pass) {
      const code = gateRec.code ?? def.fail.terminal;
      logPhaseDone({ prefix: HP, name: def.name, dir: ctx.dir, outcome: { status: "gate_failed", gate: def.gate, reason: gateRec.reason }, write: werr }); // #1346:门败一行(带原因)
      return void await runtime.commit((tx, cur) => ({ status: "running", checkpoint: failTerm(cur.state.checkpoint, def.name, code, `门败 ${def.gate}:${gateRec.reason}`) }), context);
    }
  }
  // #1127:步返回 {skipped}(开关未设=SAME_START_AUDIT)=中性 status "skipped"
  // (DISPATCH skipWhen 既有词;round-report skipped/degraded 两态都进「没做的检查」),
  // 其余 degraded 返回仍记 degraded。
  const rec = { name: def.name, status: degraded ? (degraded.skipped ? "skipped" : "degraded") : "done", attempts: attempt + 1, dur_ms: Math.round(performance.now() - t0), usage: null };
  // #1346:相位完成一行(数字来自既有工件;降级/跳过带原因)
  logPhaseDone({ prefix: HP, name: def.name, dir: ctx.dir, durMs: rec.dur_ms,
    outcome: rec.status === "skipped" ? { status: "skipped", reason: degraded.skipped } : rec.status === "degraded" ? { status: "degraded", reason: degraded.degraded } : { status: "done" },
    write: werr });
  // ANCHOR_SWEEP 写 finding_exits 入 state(旧步内 ctx.state 直写;v2 面同步回 checkpoint)
  const nextCk = stageDone(ck, rec);
  if (ctx.state.finding_exits != null) nextCk.state = { ...nextCk.state, finding_exits: ctx.state.finding_exits };
  if (ctx.state.same_start_audit_exits != null) nextCk.state = { ...nextCk.state, same_start_audit_exits: ctx.state.same_start_audit_exits }; // 修批评审建议 4:同上镜像回写
  // toPhase 停笔(脚本相位版;与 stageDone 同 commit 原子落——P2-4:停在门后,不丢台账/工件)
  if (input.toPhase && input.toPhase === def.name)
    return void await runtime.commit(() => stopOutcome(input, nextCk, def), context);
  await runtime.commit(() => ({ status: "running", checkpoint: nextCk }), context);
}

// —— CLOSE 书挡(旧 finishClose 同序:存在性校验→09-budget.json→信封→G_CLOSE→终态)——
async function runClose(input, ck, runtime, context) {
  const ctx = rebuildRoundCtx(input, ck);
  const def = defOf("CLOSE");
  logPhaseEnter({ prefix: HP, name: "CLOSE", dir: ctx.dir, write: werr }); // #1346
  const rec = { name: "CLOSE", status: "done", attempts: 1, dur_ms: 0, usage: null };
  try {
    await steps.runStage(def, ctx); // 零复制:09-budget.json(breaker 快照)+pkg 校验同字节
    ctx.state.stages.push(rec);
    ctx.state.status = "done"; ctx.state.stage = "CLOSE"; ctx.state.updated_at = nowIso();
    const envelope = composeEnvelope(ctx, { ok: true }); // round-ctx 逐字副本(旧 composeEnvelope 同形)
    ctx.envelope = envelope;
    const gr = evalStageGate(def, ctx); // G_CLOSE 回声哨:环内已执法,门只防工件漂移(spec 谱系原则)
    appendGate(ctx.dir, ctx.roundId, gr);
    if (!gr.pass) throw Object.assign(new Error(`门败 G_CLOSE:${gr.reason}`), { code: "infra" });
    writeRoundReport({ roundId: input.roundId, type: "health", engine: "pipeline-v2", ctx, opsRoot: ctx.opsRoot }); // #403:轮报告件(packages 断供修复);写败掷 infra 入本 catch(fail loud:静默=用户再次看不到报告)
    // #408:终态回写镜像(v1 finishClose 同序=报告→state;ctx.state 此刻已终态化 done/CLOSE;
    // #1310 起终态写落写入时刻,重入时除 updated_at 外逐字节一致)
    // #430:补传 stages(=ctx.state.stages,已 push CLOSE 记录)——理由同 stopOutcome 注:
    // 崩溃恢复重入成功出口时,盘上件为底会带回失败那刻的 stages;stage 恒量=幂等不破;补书挡
    // 防罕见序列(catch 写过 FAILED 后 commit 抛→重试成功 CLOSE)残留 status done+stage FAILED
    writeTerminalRoundState(ctx, { status: "done", stage: "CLOSE", stages: ctx.state.stages });
    logPhaseDone({ prefix: HP, name: "CLOSE", dir: ctx.dir, outcome: { status: "done" }, write: werr }); // #1346
    await runtime.commit(() => ({
      status: "terminal",
      outcome: { status: "completed", result: { round_id: input.roundId, envelope, dir: ctx.dir, usage: ctx.usage } },
    }), context);
  } catch (e) {
    // #408:close 相位任何终态出口(09-budget 步败/G_CLOSE 红/报告写败)镜像终态 failed
    // (v1 failStage 书挡对 failed/FAILED)。已入 ctx.state 的 CLOSE 记录就地改判 failed
    // (v1 failStage 同语义:步已过门但轮终态败,记录面不得留 done);步本身没跑到的
    // 出口(runStage 掷)无记录可改=不造(宁少算)。
    if (ctx.state.stages.at(-1) === rec) rec.status = "failed";
    logPhaseDone({ prefix: HP, name: "CLOSE", dir: ctx.dir, outcome: { status: "failed", reason: e?.message ?? String(e) }, write: werr }); // #1346
    writeTerminalRoundState(ctx, { status: "failed", stage: "FAILED" });
    const code = ERROR_CODES.includes(e?.code) ? e.code : "infra";
    await runtime.commit(() => ({
      status: "terminal",
      outcome: { status: "failed", error: { code, message: `CLOSE:${e?.message ?? String(e)}` } },
    }), context);
  }
}

// FAILED 书挡(旧终态:工件全保留,replay 可救——v2 面=checkpoint 留全量 stageRecs)
async function runFailed(input, ck, runtime, context) {
  const ctx = rebuildRoundCtx(input, ck);
  werr(`${HP} FAILED:终态收口,原因 ${ck.failed?.message ?? "未知"}\n`); // #1346
  if (ck.failed?.code === "model_face") // #355:失败轮台账补行(failTerm 路由面;script 相位门败/步败带 model_face 码时)
    await steps.appendFailureLedger(ctx, ck.failed);
  // #415:健康轮轮中脚本相位失败(步抛/门红,经 failTerm 路由到此)的单一汇聚出口——镜像与
  // outcome 同出口写 failed/FAILED(v1 failStage 对);stages=已提交相位,失败相位不造记录。
  writeTerminalRoundState(ctx, { status: "failed", stage: "FAILED" });
  await runtime.commit(() => ({
    status: "terminal",
    outcome: { status: "failed", error: { code: ck.failed?.code ?? "infra", message: ck.failed?.message ?? "FAILED" } },
  }), context);
}

// —— 相位表:十态 + WAIT_MODEL join + FAILED 书挡 ——
// 全部轮目录工作相位套 claimGuard(P0-④;FAILED 书挡不套——到它必已经本任务某工作相位的
// 认领核,#415 起它写终态镜像,属主由上游相位保证)。
const PHASES = {
  WAIT_MODEL: claimGuard((t, r, c) => waitModel(t.input, t.state.checkpoint, r, c)),
  FAILED: (t, r, c) => runFailed(t.input, t.state.checkpoint, r, c),
};
for (const name of RUNNABLE) {
  const def = defOf(name);
  PHASES[name] = claimGuard(MODEL_PHASES.has(name)
    ? (t, r, c) => spawnModelChildren(def, t.input, t.state.checkpoint, r, c)
    : (t, r, c) => runScriptPhase(def, t.input, t.state.checkpoint, r, c));
}
PHASES.CLOSE = claimGuard((t, r, c) => runClose(t.input, t.state.checkpoint, r, c));

// #445:任务名常量——faulted 镜像出口按名分派,先于 defineTask 声明(引用在下方 defineTask
// 之后紧邻;discover/add 既有常量同形)。
export const HEALTH_TASK_NAME = "ops-health-round";

export const OPS_HEALTH_ROUND = defineTask({
  name: HEALTH_TASK_NAME,
  version: 1,
  initial: (input) => ({
    phase: startPhaseOf(input.fromPhase, input), attempt: 0, children: null, childConvs: null, spawnPhase: null, failed: null,
    spawned: null, batchHids: null, degraded: null, failedN: null, failedAllAccount: null, stepUsage0: null, // #490 批间字段(形状稳定)
    claimToken: randomUUID(), // P0-④ 轮目录认领键(见 claimRoundDir;裸 taskId per-db 撞号,不可作键)
    startedAtIso: new Date().toISOString(),
    budgetCny: (() => { const raw = process.env.OPS_PIPELINE_BUDGET_CNY ?? "0.05"; const v = +raw; if (!Number.isFinite(v) || v < 0) throw Object.assign(new Error(`OPS_PIPELINE_BUDGET_CNY 须为非负数,得到:${raw}`), { usage: true }); return v; })(),
    budgetKnobs: roundKnobs(process.env, "health"), // 轮始校验(旧 mkCtx 同判例:非法 throw usage)
    breakerKnobs: readBreakerKnobs(process.env), // #199 B 同判例
    modelCalls: 0, usage: { input: 0, output: 0, totalTokens: 0, cost: 0 },
    // P1-5:admission 读数入链——submitter(Entry/T5)把 admitRound 的 admission 读数对象
    // 入任务 input.monthlyAdmission → initial → ck.state.monthly_admission(rebuildRoundCtx
    // 已透传)→ CLOSE 09-budget.json readings.monthly(旧轮=月度准入投影对象;缺席=null
    // =replay 面旧同形)。旧引擎 pipeline.mjs(#559 退役):396 ctx.state.monthly_admission 同位。
    state: { stages: [], prompt_hashes: {}, ...(input.monthlyAdmission != null ? { monthly_admission: input.monthlyAdmission } : {}) },
  }),
  phases: PHASES,
  abort: mkAbort(),
});
