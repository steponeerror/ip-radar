#!/usr/bin/env node
import "./silence-experimental-sqlite.mjs"; // #1346:只为之后 spawn 的子进程铺 NODE_OPTIONS 旗标;本进程静态图里的提醒压不住,见 silence-experimental-sqlite 头注(评审 P1-2 如实措辞)
// entry.mjs — cron 式入口(票 #225;spec 定案 5:cron 起进程 → Harness.open(SQLite)
// → submit 轮次 → 跑完退出,无常驻进程;崩溃=下个 cron tick 起进程 resume 续跑)。
// 薄适配层(定案 6):框架面只在本文件 + registry.mjs + tasks/ 收口。
//
// 用法:node entry.mjs <roundId> [--content TEXT] [--db PATH] [--model provider/modelId]
//        [--round health|discover] [--stage NAME] [--crash-after-submit]
//   roundId    轮次标识(月轮日期等;进 requestId 幂等键)
//   --content  轮次输入(骨架期必填;真实轮次内容/任务由 T3/T4 的 defineTask 接管)
//   --db       SQLite 库路径(缺省见 resolveDbPath;测试/复跑同库同 requestId)
//   --crash-after-submit  submit 承认即 SIGKILL 自杀(resume 演示/测试面)
// 退出码:0=settled done;1=settled unanswered;2=用法错;16=库锁冲突拒跑(db-lock.mjs,
// #579;stdout 零信封,消息走 stderr)。
// 契约:stdout 末行单行 JSON 轮次信封(骨架形状,T5 冻结对齐旧契约);进度走 stderr。
import path from "node:path";
import { pathToFileURL } from "node:url";
import { BACKGROUND_CONTEXT } from "@earendil-works/chord/context";
import { Harness } from "@earendil-works/pi-durable";
import { openNodeSqliteStorage } from "@earendil-works/pi-durable/storage/sqlite/node";
import { loadModels, parseModelRef } from "./models.mjs";
import { withDbLock } from "./db-lock.mjs"; // #579:开库独占锁入口助手(CLI 面第一件事)
import { buildRegistry } from "./registry.mjs";
import { admitRound, postModelCall, preModelCall, stepBoundary, sumUsageState } from "./tasks/budget-guard.mjs"; // 票 #226 双点执法接线(定案 3:entry/tasks 层,不 hook 化)
import { writeFaultedMirror as discoverFaultedMirror, DISCOVER_TASK_NAME } from "./tasks/discover-round.mjs"; // #445:framework 判 faulted 的镜像出口(按任务名分派)
import { writeFaultedMirror as addFaultedMirror, ADD_TASK_NAME } from "./tasks/add-round.mjs";
import { writeFaultedMirror as healthFaultedMirror, HEALTH_TASK_NAME } from "./tasks/health-round.mjs";

// #445:框架判 faulted(pi-durable HarnessOptions.onReport 的 task_faulted;reason=threw|restart_limit)
// → 轮次任务终态镜像写 failed+error_code=faulted。三类任务各自 writeFaultedMirror(属主校验/
// ctx 重建是各任务自己的建轮律;非轮次任务——骨架/scaffold/model-round 子任务——不在表内,
// 上报照收不写)。同步时序:框架在 fault 终态 commit 落库后才同步触发上报(pi-durable
// 「Reported once the fault is durable」,dist/harness/scheduler.js);写入全同步(onReport 自身
// 错误框架吞——harness.js safeReport contained;写败不掷错,镜像尽力,见各 writer)。实测时序:
// 上报在 waitForTask 结算后的微任务链里同步完成(waiter 先于上报续)——启动器返回前必经
// await harness.close() 让出微任务,启动器读镜像时已落盘;但 waitForTask 之后同步读会读到
// 旧值,测试侧轮询(health-e2e #445 用例,认领件轮询先例)。
// 相位名单真源:终态任务记录被框架换 state(withState——memos/restarts 随终态丢弃,
// checkpoint 不在终态记录里,实测 fault 上报时 record.state.checkpoint 缺)→ 订阅 commit
// 出版物(Harness extends Session,observeCommits 观察;1.10.0 起 subscribeCommits 改名,
// 且观察回调在出版物内部分派后一个微任务才跑——dist/session/session.js advance,
// 不再是 1.4.0 的同步;fault 上报发生在终态 commit 落库后,同一存储调里的相邻出版物
// 隔一个宏任务,上报时 Journal 已含上一个带 checkpoint 的提交),任务记录每次提交留存最后
// checkpoint 与 input(#445 Journal;上报时取它=与 #415 各出口同源的面)。同步取用:不引入
// onReport 后的异步窗(异步读会把镜像再推迟一个微任务链)。已知盲区:任务记录来自上一个
// 进程或上一个 harness 实例时,它最后一次带 checkpoint 的提交(含开库时 running→pending
// 的改写,scheduler.js:193-198)早于订阅,Journal 空=不写(宁少算)。此后它若被判 faulted
// (带中止标记且撞重启上限,scheduler.js:1394-1400)→ 不写。1.10.0 已无 task_parked:
// 开库时撞重启上限的任务按 task_faulted、reason="restart_limit" 上报(scheduler.js),
// 行为结论不变——Journal 空,不写——镜像停在 running;硬杀对账已由主会话
// 2026-11-26 裁定不做(见工单补充说明)。条目不清理:进程生命周期=任务生命周期,entry CLI
// 短命(长命宿主另议)。
// 分派表即查即建:entry↔run-add↔tasks 是既有循环引用面(函数声明面运行时互引;出处:
// discover-round.mjs:56、add-round.mjs:64、tests/add-liveness.test.mjs:25)
// ——entry 模块体求值时 ADD_TASK_NAME 等 const 还在 TDZ(run-add→entry 中途),表不能在模块
// 体建;放到分派时(onReport 只在运行期触发,那时全图已求值完),名字仍以各任务模块常量单源。
function faultedMirrorFor(kind) {
  return new Map([
    [DISCOVER_TASK_NAME, discoverFaultedMirror],
    [ADD_TASK_NAME, addFaultedMirror],
    [HEALTH_TASK_NAME, healthFaultedMirror],
  ]).get(kind);
}

// 库落位单源(#583):ROOT/resolveDbPath 挪进 db-path.mjs(薄壳 lock-proxy.mjs 只 import
// 它与 db-lock.mjs,不背引擎)。本文件再导出 ROOT(budget-parity/scaffold 测试经 entry 取),
// resolveDbPath 不再导出——单一来源在 db-path.mjs,库落位三处推导(锁/业务/测试)同仓根。
export { ROOT } from "./db-path.mjs";
import { resolveDbPath } from "./db-path.mjs";

// requestId 纪律(t1-notes 风险12):`round-<roundId>[-<stage>]` 形,cron 重启幂等
// 靠它(同键重放返回既有 submission,零新模型调用;T0 smoke 已证)。
export function requestIdFor(roundId, stage) {
  return stage ? `round-${roundId}-${stage}` : `round-${roundId}`;
}

// t1-notes 风险5:DEFAULT_COMPACTION_POLICY 的自动 compaction 会摘要改写上下文,
// shadow 对拍期显式关(golden 稳定后另议);retry/restartLimit 用缺省。
export const HARNESS_SETTINGS = { compaction: { enabled: false } };

export async function openHarness(opts = {}) {
  const dbPath = opts.dbPath ?? resolveDbPath();
  const bundle = opts.models ?? (await loadModels()); // 旧管线装载器原样(定案 7;凭证零入日志);opts.models 注入缝=faux/保活任务面(同旧 agent.mjs opts.models 缝)
  const { models, resolve } = bundle;
  const storage = await openNodeSqliteStorage(dbPath);
  // #445 Journal:任务记录每次 commit 留存 {input, checkpoint}(终态记录被框架去 checkpoint,
  // 上报时从 Journal 拿最后真源;input 同存=轮参/轮地址,免上报后再读库)。条目不清理:进程
  // 生命周期=任务生命周期,entry CLI 短命。
  const faultedTasks = new Map();
  const harness = await Harness.open(storage, {
    models,
    registry: opts.registry ?? buildRegistry(),
    settings: HARNESS_SETTINGS,
    // #445:框架判 faulted → 轮目录终态镜像(failed/faulted)。真源取 Journal(终态记录被
    // 框架去 checkpoint);Journal 空=无已提交相位证据(open 恢复面),不写(宁少算)。
    // 1.10.0 起 onReport 单参:一个 Report 对象({kind, task, reason, error},harness.js safeReport
    // `onReport({...info, error})`;旧 1.4 双参 (error, info) + info.type 存形已废——不换形则
    // 守卫恒真 return,#445 faulted 镜像静默不写,门实测三用例红)。
    onReport: (report) => {
      if (report?.kind !== "task_faulted") return;
      const write = faultedMirrorFor(report.task?.kind);
      const journaled = faultedTasks.get(report.task?.id);
      if (!write || !journaled) return;
      write(journaled.input, journaled.checkpoint, report.reason ?? "faulted");
    },
  }, BACKGROUND_CONTEXT);
  harness.observeCommits({ advance: (publication) => { // #445 Journal(不阻塞不调 Session API;pi-durable 1.10.0 subscribeCommits→observeCommits,回调在出版物内部分派后一个微任务才跑)
      for (const change of publication.changes ?? [])
        if (change?.type === "task" && change.value?.state?.checkpoint)
          faultedTasks.set(change.value.id, { input: change.value.input, checkpoint: change.value.state.checkpoint });
    } });
  return { harness, models, resolve };
}

const lastAssistantText = (view) => (view.entries.filter((e) => e.kind === "pi.assistant").at(-1)?.model ?? [])
  .flatMap((m) => m.content ?? []).find((b) => b.type === "text")?.text ?? "";

// 一轮 = root conversation 一次 submit(spec 术语映射「轮次」;root 复用
// ROOT_CONVERSATION_ID,月轮→conversation 粒度是 T3/T4 决策,t1-notes 建议4)。
// 双点执法(票 #226;定案 3,旧 pipeline.mjs 检查点同构):步前准入(月度 kill switch,
// 拒跑零花费先于 harness 开启)+ 环内检查(步前①③、结算后②④;轮增量口径见
// budget-guard.sumUsageDoc 注)。违界即停不重试(宁少算),已花 token 证据照留信封(哲学①)。
export async function runRound(opts) {
  const env = opts.env ?? process.env;
  const roundType = opts.round ?? "health";
  const log = (l) => process.stderr.write(`${l}\n`);
  const requestId = opts.requestId ?? requestIdFor(opts.roundId, opts.stage);
  // —— 步前准入(月帽 ¥30 ∧ est;拒跑留痕在旧 admitOrRefuse 内,原样)——
  const admission = await admitRound({ env, log, roundType, ledgerFile: opts.ledgerFile });
  if (admission.refused)
    return { round: opts.roundId, requestId, status: "refused", code: admission.code, message: admission.message,
      budget: { admission: admission.admission } };
  // —— 环内·步前检查(相位边界③ + 首次 attempt ①③;轮始 elapsed≈0,零帽面拒)——
  const startedAtIso = new Date().toISOString(); // 墙钟起算点(旧 state.started_at 同位;相位级 startedAt 由 T3/T4 checkpoint 持有)
  const pre = [stepBoundary({ roundType, knobs: admission.knobs, startedAtIso }),
    preModelCall({ roundType, knobs: admission.knobs, modelCalls: 0, startedAtIso })].find((d) => !d.ok);
  if (pre)
    return { round: opts.roundId, requestId, status: "failed", code: pre.code, message: pre.message,
      budget: { knobs: admission.knobs } };
  const { harness, models, resolve } = await openHarness(opts);
  const context = BACKGROUND_CONTEXT;
  harness.resume(); // 幂等:崩溃遗留提交/任务续跑(submit/wait 亦自动使能调度)
  try {
    const model = opts.modelRef
      ? models.getModel(parseModelRef(opts.modelRef).provider, parseModelRef(opts.modelRef).model)
      : resolve(opts.round ?? "health"); // 缺省 flash 档(OPS_MODEL_HEALTH 可覆盖,同源)
    if (!model) throw new Error(`模型未装载:${opts.modelRef ?? opts.round ?? "health"}`);
    // root 会话显式零选装(agent.js selectExtensions:未存名单时缺省=全部已装;registry
    // 装发现轮工具扩展后不钉空=root 骨架面静默获得 web 三工具,违背「发现工具仅发现轮选装」)
    const root = await harness.root(context, { agent: { model: { provider: model.provider, modelId: model.id }, extensions: [] } });
    const usageBefore = sumUsageState(await harness.usage(context)); // 轮增量基线(环内口径,预算自算保留)
    process.stderr.write(`[v2] submit requestId=${requestId} model=${model.provider}/${model.id}\n`);
    const sub = await root.submit({ type: "input", content: opts.content, requestId }, context);
    if (opts.crashAfterSubmit) {
      process.stderr.write(`[v2] submit 承认(id=${sub.id})即 SIGKILL 自杀——resume 演示面\n`);
      process.kill(process.pid, "SIGKILL");
    }
    const settled = await sub.wait(context);
    const usageState = await harness.usage(context);
    const after = sumUsageState(usageState);
    const roundUsage = { totalTokens: after.totalTokens - usageBefore.totalTokens, costCny: after.costCny - usageBefore.costCny };
    // —— 环内·结算后查(②④;违界即停:status 翻 failed+code,证据照留)——
    const post = postModelCall({ roundType, knobs: admission.knobs, totalTokens: roundUsage.totalTokens, costCny: roundUsage.costCny });
    if (!post.ok) log(`[v2] budget ${post.code}: ${post.message}`);
    const view = await root.context(context);
    const envelope = {
      round: opts.roundId,
      requestId,
      status: post.ok ? settled.status : "failed",
      model: `${model.provider}/${model.id}`,
      answer: lastAssistantText(view),
      usage: usageState,
      ...(post.ok ? {} : { code: post.code, message: post.message }),
      budget: { round_usage: roundUsage, admission: admission.admission },
    };
    process.stderr.write(`[v2] settled status=${envelope.status}\n`);
    return envelope;
  } finally {
    await harness.close(context);
  }
}

// ---- CLI(cron 面)----
function parseArgs(argv) {
  const [roundId, ...rest] = argv;
  const opts = { roundId };
  for (let i = 0; i < rest.length; i++) {
    const a = rest[i];
    if (a === "--content") opts.content = rest[++i];
    else if (a === "--db") opts.dbPath = rest[++i];
    else if (a === "--model") opts.modelRef = rest[++i];
    else if (a === "--round") opts.round = rest[++i];
    else if (a === "--stage") opts.stage = rest[++i];
    else if (a === "--crash-after-submit") opts.crashAfterSubmit = true;
    else return { error: `未知参数:${a}` };
  }
  if (!roundId) return { error: "缺 roundId" };
  if (!opts.content) return { error: "缺 --content(骨架期必填;真实轮次内容由 T3/T4 任务面接管)" };
  return { opts };
}

async function main() {
  const parsed = parseArgs(process.argv.slice(2));
  if (parsed.error) {
    process.stderr.write(`用法错:${parsed.error}\nnode entry.mjs <roundId> --content TEXT [--db PATH] [--model provider/modelId] [--round health|discover] [--stage NAME] [--crash-after-submit]\n`);
    process.exitCode = 2; // exitCode 而非 exit:stdout 写入异步落管,process.exit 可截断单行信封(旧 pipeline.mjs:547 判例)
    return;
  }
  process.stderr.write(`[v2] harness open db=${parsed.opts.dbPath ?? resolveDbPath()}\n`);
  let envelope;
  try {
    envelope = await runRound(parsed.opts);
  } catch (e) {
    if (e?.usage) { process.stderr.write(`${e.message}\n`); process.exitCode = 2; return; } // 旋钮/est 非法=用法错 exit 2 不带病跑轮(旧 agent.mjs main 同判例);exitCode 判例同上
    throw e;
  }
  process.stdout.write(`${JSON.stringify(envelope)}\n`); // stdout 末行单行信封(T5 冻结形状)
  process.exitCode = envelope.status === "done" ? 0 : 1;
}

// 直接执行(非 import)才跑 CLI;测试 import runRound/openHarness 不触发。
// #579:入口第一件事=开库独占锁(withDbLock 代理/拒跑;锁内才跑原 CLI 体;退出码
// 三路自洽:held=业务体自置、proxied=透传、refused=16)。
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    await withDbLock(main);
  } catch (e) {
    process.stderr.write(`${e.stack ?? e}\n`);
    process.exitCode = 3; // 3=T5 冻结:launcher 自身异常(锁代理面:锁文件目录不可建等;ENVELOPE.md 码表)
  }
}
