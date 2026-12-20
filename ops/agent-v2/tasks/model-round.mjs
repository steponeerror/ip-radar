// tasks/model-round.mjs — 单个模型轮任务(票 #228 T4;主会话 Q1 裁决 A):
// 一个 defineTask(name="ops-model-round")覆盖健康轮全部模型步,input.stage∈{TRIAGE,DEEP,SYNTH};
// 实现零复制 import 旧 steps.modelIO(input/consume)/gates.evalStageGate——本文件不重写提示词装配、
// 不重写收编、不重写门,只造旧 ctx 形状(round-ctx.buildRoundCtx)喂它们。
// 实例粒度(票面):健康轮 TRIAGE/SYNTH 相位各建一实例;DEEP 逐假设一实例(input.hid)。
// requestId=round-<roundId>[-<stage>-<hidSlug>](entry.requestIdFor 同族;首 attempt 携带=
// 崩溃重启幂等:同键重放返回既有 submission 零新调用,T0 smoke 已证;门败重试 attempt+1 的
// 重发不带 requestId——旧语义「同提示词重发」要新调用,requestId 只保 attempt 0 的 exactly-once)。
// DEEP 的微探针:submit 前按 runtime.conversationId 绑定宿主(tools/probes.bindProbeHost;
// 预算 ≤3/假设+轮次级 dup registry,旧引擎 faux.mjs(#559 退役) runRealStep 同口径;TRIAGE/SYNTH 无探针面=
// 旧 tools=[] 同义,未绑定会话调用探针=拒绝信封)。G_DEEP 聚合门不在本任务:逐假设步门评收编尾
// 后一次(旧 runModelStage forEach 语义),归健康轮 DEEP 相位(deepFinalize+G_DEEP)。
// 预算执法(票 #226 双点之环内):每 attempt 前 preModelCall①③、结算后 postModelCall②④——
// 违界即停不重试(旧 fatalBudget 语义;宁少算)。相位级 startedAt 入 checkpoint(墙钟续算不重置)。
// 旧管线零改动红线:ops/pipeline-core/ 只 import 不改;本文件属 ops/agent-v2/(shadow 期共存)。
import fs from "node:fs";
import path from "node:path";
import { defineTask } from "@earendil-works/pi-durable";
import { HEALTH_PIPELINE } from "../../pipeline-core/pipeline/definitions.mjs"; // 零复制:定义表单源(#559 票 C 迁此)
import { modelIO, forEachItems, trimSynthSummary } from "../../pipeline-core/pipeline/steps.mjs"; // 零复制:模型步装配/收编/逐假设枚举;#1563 裁剪降级
import { evalStageGate, appendGate, SYNTH_OVERLINE_MARK } from "../../pipeline-core/pipeline/gates.mjs"; // 零复制:单发步门(G_TRIAGE/G_SYNTH);#1563 超行词面
import { hidSlug } from "../../pipeline-core/pipeline/steps.mjs";
import { loadFauxFixture, fauxFixtureSeeds, transcriptFile } from "../faux-face.mjs"; // MF3:faux 面分派件(fixture/seeds/transcript 名,旧引擎 faux.mjs(#559 退役) 字节级一致副本)
import { ERROR_CODES } from "../../pipeline-core/error-codes.mjs";
import { classifyModelError, retryBackoffS } from "./model-errors.mjs"; // #490:限流分类+退避旋钮(读取面单源在彼)
import { buildRoundCtx, opsRootOf, sha16 } from "../round-ctx.mjs";
import { roundKnobs, preModelCall, postModelCall } from "./budget-guard.mjs"; // 票 #226 环内执法面
import { bindProbeHost, unbindProbeHost, boundProbeHost } from "../tools/probes.mjs"; // +boundProbeHost:71 真面分支消费(漏 import=TRIAGE ReferenceError,faux 面不达故测试盲,2026-10-28 首次真面冒烟咬住)

export const MODEL_STAGES = ["TRIAGE", "DEEP", "SYNTH"]; // stage 闭集(票 #228 Q1)

// requestId 幂等键(entry.requestIdFor 同族扩展:DEEP 逐假设带 hid 后缀)。
export const modelRequestId = (roundId, stage, hid) =>
  hid != null ? `round-${roundId}-${stage}-${hidSlug(hid)}` : `round-${roundId}-${stage}`;

// 旧 def(HEALTH_PIPELINE 定义表项;fail 三元组 retry/terminal 语义单源)
const defOf = (stage) => HEALTH_PIPELINE.find((d) => d.name === stage);

const EMPTY_USAGE = { input: 0, output: 0, totalTokens: 0, cost: 0 };

// assistant 应答文本(entry.mjs lastAssistantText 同形:末条 pi.assistant 的首个 text 块)
const lastAssistantText = (view) => (view.entries.filter((e) => e.kind === "pi.assistant").at(-1)?.model ?? [])
  .flatMap((m) => m.content ?? []).find((b) => b.type === "text")?.text ?? "";
// 末条 pi.assistant 的 stopReason(旧 runModelStep 失败面判据;块级缺省 null=faux 面无此字段)
const lastStopReason = (view) => (view.entries.filter((e) => e.kind === "pi.assistant").at(-1)?.model ?? [])[0]?.stopReason ?? null;
// 末条 pi.assistant 的 errorMessage(pi-ai formatProviderError 形 "<status>: <body>";#490 分类输入。
// submission 层失败(unanswered)时 generation.js classify 的失败 commit 也已 appendAssistant,
// 会话里总有这条——取不到(读败)=分类缺席,宁少算)
const lastErrorMessage = (view) => (view.entries.filter((e) => e.kind === "pi.assistant").at(-1)?.model ?? [])[0]?.errorMessage ?? null;
// 本轮新增 assistant 条目的 usage 求和(pi-ai Usage:input/output/totalTokens/cost.total;旧 addUsage 同面)
const usageSince = (view, n0) => {
  const u = { ...EMPTY_USAGE };
  for (const e of view.entries.slice(n0)) {
    if (e.kind !== "pi.assistant") continue;
    for (const m of e.model ?? []) {
      const w = m.usage ?? {};
      u.input += w.input ?? 0; u.output += w.output ?? 0; u.totalTokens += w.totalTokens ?? 0; u.cost += w.cost?.total ?? 0;
    }
  }
  return u;
};

// transcript 工件留痕(MF3;旧引擎 faux.mjs(#559 退役) runFauxStep/runRealStep 的 transcript 写盘副作用面,
// 行型以旧源为准字节级一致:faux.mjs:87-94(faux 面)/faux.mjs:135-139(真面)——
//   input 行:{type:"input",stage,model(恒在场,#1656:真面=provider/modelId;faux 面/真面
//            agent 缺 = model:null + model_reason 留痕),system_sha,user_sha,meta}
//   registry_seed 行:faux 面=fixture seeds(call_id=sd.id);真面=微探针宿主登记行(call_id=sd.call_id)
//   message 行:逐 assistant 消息 {type:"message",role,content,stopReason}
// 留痕先于失败面判定与 io.consume(旧同序:faux.mjs「留痕先于失败面判定」)。DEEP 的
// deepConsume 宿主回填与 G_DEEP/G_SYNTH 门读面(deepSeeds/07 input 行 meta)都吃本工件——
// 零复制链条的 transcript 半在此接回。v2 偏差(注明):重试同会话→message 行含全部 attempt
// 回合(旧=每 attempt 新 Agent 重写单回合文件);门读面不读 message 行,证据不灭失优先。
async function writeTranscript(def, input, item, modelInput, view, ctx, runtime, context) {
  const face = input.modelFace ?? "faux";
  const seeds = face === "faux"
    ? fauxFixtureSeeds(loadFauxFixture(def, input.fixturesDir, item)) // 缺 fixture=infra(旧 loadFixture 同判例)
    : (boundProbeHost(runtime.conversationId)?.seeds ?? []); // 真面=宿主登记行(seeds 必从宿主内存取,t1-notes 结论)
  // #1656:input 行 model 字段统一「恒在场」形态(discover-round 同形):真面=会话 agent 面
  // 「provider/modelId」;faux 面 / 真面 agent 缺 = model:null + model_reason 留痕,不再整键省略
  // (旧三形:健康轮键省略 / 发现轮 null+model_reason / 旧轮键缺——缺与真无不可分;统一后
  // 旧转录不回填,证据不灭失;无生产代码读该字段,门只读 meta 面)。
  let modelField;
  if (face === "faux") modelField = { model: null, model_reason: "faux_face" };
  else {
    const am = (await runtime.agent(context))?.model ?? null; // 本会话 agent 面(configure 时模型真源)
    modelField = am ? { model: `${am.provider}/${am.modelId}` } : { model: null, model_reason: "agent_model_absent" };
  }
  const tf = transcriptFile(def, item);
  if (!tf) throw Object.assign(new Error(`transcript 名未装配:${def.name}`), { code: "infra" });
  const lines = [
    JSON.stringify({ type: "input", stage: input.stage, ...modelField,
      system_sha: sha16(modelInput.systemPrompt), user_sha: sha16(modelInput.userMsg), meta: modelInput.meta ?? null }),
    ...seeds.map((sd) => JSON.stringify({ type: "registry_seed", call_id: sd.call_id, tool: sd.tool, sc: sd.sc })),
    ...view.entries.filter((e) => e.kind === "pi.assistant").flatMap((e) => e.model ?? [])
      .map((m) => JSON.stringify({ type: "message", role: "assistant", content: m.content, stopReason: m.stopReason ?? null })),
  ];
  fs.writeFileSync(path.join(ctx.dir, tf), lines.join("\n") + "\n");
}

// ctx 重建(checkpoint 是唯一真源;旧 runResume ctxShape 同构面):modelFace 缺省 faux(零网络安全缺省,
// 旧 runModelStep 同缺省);工件面=opsRoot/rounds/<roundId>(旧同形)。
function rebuildCtx(input, ck) {
  const env = process.env;
  const opsRoot = opsRootOf(env);
  const state = {
    schema: 1, round_id: input.roundId, type: "health", status: "in_flight", stage: input.stage,
    stages: ck.stageRecs ?? [], budget_cny: ck.budgetCny ?? null,
    budget_knobs: ck.budgetKnobs ?? null, fixtures_dir: input.fixturesDir ?? null,
    model_face: input.modelFace ?? "faux", prompt_hashes: ck.promptHashes ?? {},
    started_at: ck.startedAtIso, updated_at: ck.startedAtIso, resume_count: 0, replay_of: null,
  };
  const roundDir = path.join(opsRoot, "rounds", String(input.roundId));
  fs.mkdirSync(roundDir, { recursive: true }); // v2 面:旧 runPipeline 建轮目录的对应位(checkpoint 在 SQLite,工件目录仍磁盘)
  return buildRoundCtx({
    type: "health", roundId: input.roundId, opsRoot, env, log: (l) => process.stderr.write(`${l}\n`),
    fixturesDir: input.fixturesDir ?? null, modelFace: input.modelFace ?? "faux",
    budgetKnobs: ck.budgetKnobs, breakerKnobs: ck.breakerKnobs, state,
    usage: ck.usage ?? { ...EMPTY_USAGE }, modelCalls: ck.modelCalls ?? 0,
  });
}

export const OPS_MODEL_ROUND = defineTask({
  name: "ops-model-round",
  version: 1,
  initial: (input) => ({
    phase: "run", stage: input.stage, hid: input.hid ?? null, attempt: 0,
    startedAtIso: new Date().toISOString(), modelCalls: 0, usage: { ...EMPTY_USAGE },
    promptHashes: {}, stageRecs: [], budgetKnobs: null, breakerKnobs: null, budgetCny: null,
    lastErrorClass: null, // #490:最近一次失败面的限流分类(null=未分类;测试/排查读)
  }),
  phases: {
    // 单相位状态机:重试圈在 handler 内(api-map §3:相位无内建 per-stage retry;checkpoint.attempt 持数)。
    run: async (task, runtime, context) => {
      const input = task.input;
      const ck = task.state.checkpoint;
      const def = defOf(input.stage);
      if (!def) throw Object.assign(new Error(`stage 须 ∈ {${MODEL_STAGES.join("|")}}:${input.stage}`), { code: "bad_round" });
      const ctx = rebuildCtx(input, ck);
      const knobs = ck.budgetKnobs ?? roundKnobs(process.env, "health"); // #199 A1 幂等:resume 重建面兜底同判例
      const io = modelIO(def);
      const item = def.forEach
        ? forEachItems(def, ctx).find((b) => b.hid === input.hid) ?? null
        : null;
      if (def.forEach && !item)
        return void await runtime.commit(() => ({ status: "terminal", outcome: { status: "failed", error: { code: "bad_round", message: `hid=${input.hid} 不在 04-dispatch-bundles(或保活任务回退)` } } }), context);
      const modelInput = await io.input(ctx, item); // 零复制:旧装配面(提示词/上下文判例注入单源)
      // #1563:SYNTH 超行重试稿=原输入+上一稿全文+「不超过 10 行」硬约束(不改提示词主体,
      // 约束随用户消息走;meta.overline_retry 入 transcript input 行=机读留痕,也供变异证红)。
      if (input.stage === "SYNTH" && ck.attempt > 0 && ck.overlineDraft) {
        const prevIdx = ck.overlineDraft.indexOf("## 摘要");
        const prevLines = prevIdx >= 0 ? ck.overlineDraft.slice(prevIdx).trim().split("\n").length - 1 : null; // 与 G_SYNTH 同一算式
        modelInput.userMsg += `\n\n# 重试约束(上一稿「## 摘要」超 10 行,门机检拦截)\n上一稿全文:\n${ck.overlineDraft}\n\n重写「## 摘要」一节:不超过 10 行,必含四计数行与深验计数行,其余照输出契约。`;
        modelInput.meta = { ...(modelInput.meta ?? {}), overline_retry: { attempt: ck.attempt, previous_lines: prevLines } };
      }
      // —— attempt 前查①③(budget-guard 环内;旧 runModelStage 检查点同构,违界即停不重试;
      // P1-4:①③以轮累计为基——roundBase=健康轮 spawn 时点快照(轮调用数/轮 usage/轮
      // started_at;直建子任务缺省=自身起点)。并行兄弟各自只见基数,全网约東在健康轮
      // WAIT_MODEL 收口 ①②④复查(宁多算不漏记口径)——
      let view = null; // 失败面分类要读会话(#490):成功路径下方赋值;submission 层失败时 catch 里兜底再读
      const base = input.roundBase ?? { modelCalls: 0, usage: null, startedAtIso: ck.startedAtIso };
      const pre = preModelCall({ roundType: "health", knobs, modelCalls: (base.modelCalls ?? 0) + ck.modelCalls, startedAtIso: base.startedAtIso ?? ck.startedAtIso });
      if (!pre.ok)
        return void await runtime.commit(() => ({ status: "terminal", outcome: { status: "failed", error: { code: pre.code, message: `${input.stage}:${pre.message}` } } }), context);
      // —— 微探针绑定(仅 DEEP;旧引擎 faux.mjs(#559 退役) runRealStep 同口径:≤3/假设+轮次级 dup registry)——
      const conv = await runtime.conversation(runtime.conversationId, context); // 本任务会话句柄(handle 需显式 id)
      if (!conv) throw Object.assign(new Error(`会话句柄缺失(conv=${runtime.conversationId})`), { code: "infra" });
      if (input.stage === "DEEP")
        bindProbeHost(runtime.conversationId, { dupRegistry: ctx.dupRegistry, budget: 3, dupLimit: knobs.dupCallLimit ?? 3 });
      let synthDraftText = null; // #1563:超行重试要带上上一稿全文(catch 分支用;try 内赋值)
      try {
        // requestId:仅 attempt 0 携带(崩溃幂等);重试重发不带(要新调用)
        const draft = { type: "input", content: modelInput.userMsg, ...(ck.attempt === 0 ? { requestId: modelRequestId(input.roundId, input.stage, input.hid) } : {}) };
        // 一次性会话前提(健康轮每模型步实例建新 conversation):usageSince 基线恒 0;复用会话须换 entry 游标(票面注记)。终审删除局部 base=0(遮蔽外层 roundBase 快照同名异义且无消费)
        const sub = await conv.submit(draft, context);
        const settled = await sub.wait(context);
        if (settled.status !== "done")
          throw Object.assign(new Error(`submission ${settled.status}`), { code: "model_face" });
        view = await runtime.context(runtime.conversationId, context); // ContextView.entries=已提交可见 transcript(旧 faux 读面同源)
        await writeTranscript(def, input, item, modelInput, view, ctx, runtime, context); // MF3:留痕先于失败面判定与 io.consume(旧同序)
        const stopReason = lastStopReason(view);
        if (stopReason === "error" || stopReason === "aborted")
          throw Object.assign(new Error(`模型失败面 stopReason=${stopReason}`), { code: "model_face" }); // 旧 runModelStep 同判据
        const text = lastAssistantText(view).trim();
        synthDraftText = text; // #1563:上一稿全文(超行重试喂回)
        const usage = usageSince(view, 0); // P2-⑬ 显式游标 0:一次性会话全量(上方前提);原传 base 对象是靠 slice(NaN) 兑回 0 的暗病,不留
        ctx.modelCalls = ck.modelCalls + 1;
        await io.consume(ctx, item, { text }); // 零复制:收编落盘(03-triage-hypotheses/05-deep-<hid>/07-synth)
        // —— 结算后查②④(旧检查点同构;P1-4:轮内累计=轮基数+本会话累计——会话含重试
        // 回合全计(宁多算不漏记);旧=ctx.usage(轮)+步内累计,同口径面)——
        const totalTokens = (base.usage?.totalTokens ?? 0) + usage.totalTokens;
        const costCny = (base.usage?.cost ?? 0) + usage.cost;
        const post = postModelCall({ roundType: "health", knobs, totalTokens, costCny });
        if (!post.ok)
          return void await runtime.commit(() => ({ status: "terminal", outcome: { status: "failed", error: { code: post.code, message: `${input.stage}:${post.message}` } } }), context);
        const promptSha = sha16(`${modelInput.systemPrompt}\n${modelInput.userMsg}`); // 旧 transcript prompt_sha 同源算法
        // —— 单发步门入重试圈(旧 runModelStage:G_TRIAGE/G_SYNTH;DEEP 聚合门归健康轮)——
        if (!def.forEach) {
          const gateRec = evalStageGate(def, ctx);
          appendGate(ctx.dir, ctx.roundId, gateRec);
          if (!gateRec.pass) throw Object.assign(new Error(`门败 ${def.gate}:${gateRec.reason}`), { code: gateRec.code ?? def.fail.terminal, gateRec }); // 终审修复:附 gateRec(旧引擎 pipeline.mjs(#559 退役):236 同律)——带闭集错误码的门败保留「与 schema 违例同面重试」语义
        }
        return void await runtime.commit(() => ({
          status: "terminal",
          outcome: {
            status: "completed",
            result: { stage: input.stage, hid: input.hid ?? null, round_id: input.roundId, usage, modelCalls: ctx.modelCalls, prompt_sha: promptSha },
          },
        }), context);
      } catch (e) {
        if (input.stage === "DEEP") unbindProbeHost(runtime.conversationId); // 失败重绑定=宿主计数清零(宁少算口径)
        // —— #1563 SYNTH 摘要超行专用旁路(先于限流分类/通用重试圈):超行重试一次时
        // 把上一稿与「不超过 10 行」约束一起喂回(重入本相位 attempt+1,overlineDraft
        // 随检查点);重试尽仍超行=降级裁剪(裁到前 10 行+07-synth-trim.json 标记),
        // 轮照常 completed 不失败——与原「超行=门败终态」的分界面。
        if (input.stage === "SYNTH" && e?.gateRec && !e.gateRec.pass && String(e.gateRec.reason).includes(SYNTH_OVERLINE_MARK)) {
          if (ck.attempt < def.fail.retry) {
            process.stderr.write(`[model:${input.roundId}] SYNTH 摘要超行(${e.gateRec.reason}),带「不超过 10 行」约束与上一稿重试(第 ${ck.attempt + 1} 次,#1563)\n`);
            return void await runtime.commit((_tx, cur) => ({ status: "running",
              // attempt 即调用(旧律 budget 检查点同款「重试同计」):失败 attempt 的调用数随重试检查点同步入账(通用重试圈同口径)
              checkpoint: { ...cur.state.checkpoint, attempt: cur.state.checkpoint.attempt + 1,
                modelCalls: cur.state.checkpoint.modelCalls + 1, lastErrorClass: null, overlineDraft: synthDraftText } }), context);
          }
          // #1573 评审 P2-1:留痕措辞按是否真走过带约束重试分两样——attempt 1 也可能是
          // 通用重试(attempt 0 模型面败)后首遇超行,此时没带过约束,不能说「重试仍超」。
          const constrained = ck.overlineDraft != null;
          const trimInfo = trimSynthSummary(ctx, constrained); // 裁剪+07-synth-trim.json 标记(steps.mjs 单源)
          process.stderr.write(`[model:${input.roundId}] SYNTH 摘要${constrained ? "带约束重试仍超" : "通用重试后仍超行,直接降级"},降级裁到前 ${trimInfo.kept_lines} 行(原 ${trimInfo.original_lines} 行),轮继续(#1563)\n`);
          // #1573 评审 P1-2:裁后门复核(steps.mjs 注释声称的 replay 在此落地)——裁后仍缺
          // 计数行等=显式败不吞,按原门败失败面终态(留痕先 append,证据不灭失)。
          const recheck = evalStageGate(def, ctx);
          appendGate(ctx.dir, ctx.roundId, { ...recheck, reason: `裁后复核:${recheck.reason}` });
          if (!recheck.pass)
            return void await runtime.commit(() => ({ status: "terminal", outcome: { status: "failed",
              error: { code: recheck.code ?? def.fail.terminal, message: `${input.stage}:门败 ${def.gate}:${recheck.reason}(裁后复核)` } } }), context);
          const trimUsage = usageSince(view, 0); // 结算面同 try 内口径(会话全量;预算 pre/post 已在门前过,不重查)
          return void await runtime.commit(() => ({ status: "terminal", outcome: { status: "completed",
            result: { stage: input.stage, hid: input.hid ?? null, round_id: input.roundId, usage: trimUsage,
              modelCalls: ctx.modelCalls, prompt_sha: sha16(`${modelInput.systemPrompt}\n${modelInput.userMsg}`),
              synth_trimmed: trimInfo } } }), context);
        }
        // —— 限流分类(#490):errorMessage 在末条助手消息上。view 缺席(submission 层失败先抛)
        // 时兜底再读,读败=分类缺席走原失败面(宁少算)——
        let errorMessage = null;
        try { errorMessage = lastErrorMessage(view ?? await runtime.context(runtime.conversationId, context)); } catch { errorMessage = null; }
        const cls = classifyModelError(errorMessage);
        const code = cls === "account_rate_limited" ? "account_rate_limited" : ERROR_CODES.includes(e?.code) ? e.code : "model_face";
        // 账户级限流(429/1302):同账户并发上限,等待重试无效——不重试直接终态,错误码用分类词;
        // 兄弟假设是否停放出由健康轮 WAIT_MODEL 收口裁(#490,health-round)。
        if (cls === "account_rate_limited")
          return void await runtime.commit(() => ({ status: "terminal", outcome: { status: "failed", error: { code, message: `${input.stage}:账户级限流(429/1302,同账户并发上限)不重试:${errorMessage}` } } }), context);
        // 旧 fail.retry≤1 同提示词重发;坏 fixture/缺轮目录等 infra 类不重试(旧 retry 圈同捕面,此处按 code 收窄)
        const retryable = code === "model_face" || code === "empty_text" || e?.gateRec;
        if (retryable && ck.attempt < def.fail.retry) {
          // 单请求限流:重试前退避 OPS_MODEL_RETRY_BACKOFF_S 秒(缺省 30)。等待用框架现成的
          // sleeping 原语(commit 返回 {status:"sleeping",checkpoint,until};types.d.ts:289),
          // 崩溃可恢复、中止标记不等它(pi-durable/dist/types.d.ts:568「An abort mark does not wait for it」)=
          // 任务取消/中止时立刻停——可取消等待不用自造(pi-durable 生成任务同款)。
          // 其他失败:照旧立刻重试(行为面与改动前逐字同)。
          if (cls === "rate_limited") {
            const until = runtime.now() + retryBackoffS() * 1000;
            return void await runtime.commit((_tx, cur) => ({
              status: "sleeping",
              // P0-③ attempt 即调用(旧律 budget.mjs:34「重试同计」):失败 attempt 的调用
              // 数随重试 checkpoint 同步入账,否则成功面 ck.modelCalls+1 会漏掉全部失败回合
              // (P1-4 收口/09-budget 轮累计随之少算);usage 不在此补——结算面
              // usageSince(view,0) 按会话全量计,失败回合 usage 已含。
              checkpoint: { ...cur.state.checkpoint, attempt: cur.state.checkpoint.attempt + 1, modelCalls: cur.state.checkpoint.modelCalls + 1, lastErrorClass: cls, backoffUntil: until },
              until,
            }), context);
          }
          return void await runtime.commit((_tx, cur) => ({
            status: "running",
            // P0-③ attempt 即调用(旧律 budget.mjs:34「重试同计」):失败 attempt 的调用
            // 数随重试 checkpoint 同步入账,否则成功面 ck.modelCalls+1 会漏掉全部失败回合
            // (P1-4 收口/09-budget 轮累计随之少算);usage 不在此补——结算面
            // usageSince(view,0) 按会话全量计,失败回合 usage 已含。
            checkpoint: { ...cur.state.checkpoint, attempt: cur.state.checkpoint.attempt + 1, modelCalls: cur.state.checkpoint.modelCalls + 1, lastErrorClass: cls ?? cur.state.checkpoint.lastErrorClass },
          }), context);
        }
        const message = cls === "rate_limited"
          ? `${input.stage}:${e?.message ?? String(e)}(单请求限流重试尽:${errorMessage})`
          : `${input.stage}:${e?.message ?? String(e)}`;
        return void await runtime.commit(() => ({ status: "terminal", outcome: { status: "failed", error: { code, message } } }), context);
      }
    },
  },
  abort: async (task, runtime, context) => {
    // #1386:中止退出一行,前缀对齐统一口径 [model:<轮号>](与 discover/health/add 三轮同型;修前静默中止零行)。模型轮单相位 run,轮未起步无 checkpoint 也留一行不静默。
    process.stderr.write(`[model:${task.input?.roundId}] 中止于 ${task.state?.checkpoint?.phase ?? "起步前(相位未知)"}\n`);
    await runtime.commit(() => ({ status: "terminal", outcome: { status: "aborted" } }), context);
  },
});

// 会话读面入口在相位 handler 内直用 runtime.context(convId, ctx)(ContextView.entries);
// 本文件不再另设包装(单一读面,与 entry.mjs lastAssistantText 同形工具函数在上)。

// 会话 transcript 计量面(健康轮 WAIT_MODEL 收口消费;P1-4 failed 子任务花费留痕——
// 宁多算不漏记:result 缺席时从会话实计,重试回合全计;completed 子任务走 result.usage
// 权威面不经此)。
export const conversationUsage = (view) => usageSince(view, 0);
export const conversationModelCalls = (view) =>
  view.entries.filter((e) => e.kind === "pi.assistant").reduce((n, e) => n + (e.model ?? []).length, 0);

