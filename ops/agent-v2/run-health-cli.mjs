// run-health-cli.mjs — 健康轮启动器真身,入口 = 薄壳 run-health.mjs(#1346 评审 P3:头注原写薄壳名,名实不符;票 #229 T5,cron 面驱动器)。
// 与 run-discover.mjs 同律(spec 定案 5/6):开 harness → 准入(admitRound)→ root.commit
// 建 OPS_HEALTH_ROUND 任务(E2E 判例:ownership={kind:"conversation"} 挂 root 会话;
// 模型子会话由任务内 spawn 自建)→ waitForTask → stdout 末行=旧形轮次信封(ENVELOPE.md 冻结)。
// 模型面:--fixtures DIR=faux(零网络零花费;--model 缺省 faux-discover 同律不需);
// real 面=--model provider/modelId(子任务 spawn 内 loadModels)。
// 退出码(T5 冻结表,ENVELOPE.md):completed=0;failed/refused/parked=1;用法错=2;运行期异常=3;
// 16=库锁冲突拒跑(db-lock.mjs,#579;stdout 零信封,消息走 stderr)。
// 用法:node run-health.mjs <roundId> [--fixtures DIR] [--db PATH] [--model provider/modelId]
//        [--from-phase PHASE](默认全轮 PROBE 起;faux 测试用 TRIAGE 起零网络)
//        [--to-phase PHASE](默认 CLOSE 全链;旧 replay --to 镜像,shadow 载具停笔面)
import path from "node:path";
import { fileURLToPath } from "node:url";
import { OPS_HEALTH_ROUND, RUNNABLE as HEALTH_PHASES } from "./tasks/health-round.mjs"; // RUNNABLE=PROBE…RETRO(旧 runnableOf 同推导;fromPhase 闭集面)
import { openHarness } from "./entry.mjs";
import { withDbLock } from "./db-lock.mjs"; // #579:开库独占锁入口助手(CLI 面第一件事)
import { admitRound } from "./tasks/budget-guard.mjs";
import { slotTaken } from "./tasks/round-slot-guard.mjs"; // #1633:同槽重复轮守卫(先于月帽准入,拒跑零花费)
import { opsRootOf } from "./round-id.mjs";

// 轮→任务索引(session 单例 doc;run-discover.mjs RoundsDoc 同律)。创建与登记同一 commit。
import { HealthRoundsDoc } from "./health-round-defs.mjs"; // 单源迁轻面(#1346:薄壳静态转发给 abort-round;定义与 why 见 health-round-defs.mjs)
export { HealthRoundsDoc };

// 旧形失败信封(ENVELOPE.md 冻结;agent.mjs failureEnvelope 同形:{ok:false,round,error})
const failEnvelope = (code, message) => ({ ok: false, round: "health", error: { code, message } });

export async function runHealthRound(opts) {
  const env = opts.env ?? process.env;
  const roundId = opts.roundId;
  const log = (l) => (opts.stderr ?? process.stderr).write(`${l}\n`);
  // 轮 id 形状律(P2-5,旧 mkCtx 同律):YYYY-MM-DD-HHMM-health(-rN);note-9:用法/形状校验
  // 先于准入——非法轮次是调用方错(exit 1 bad_round),不被月帽拒跑掩蔽。
  if (!/^\d{4}-\d{2}-\d{2}-\d{4}-health(-r\d+)?$/.test(roundId ?? ""))
    return { status: "failed", envelope: failEnvelope("bad_round", `round_id 形状须 YYYY-MM-DD-HHMM-health:${roundId}`) };
  const fixturesDir = opts.fixturesDir ?? null;
  const fromPhase = opts.fromPhase ?? "PROBE";
  if (!HEALTH_PHASES.includes(fromPhase)) throw Object.assign(new Error(`--from-phase 须 ∈ {${HEALTH_PHASES.join("|")}},得到:${fromPhase}`), { usage: true });
  const toPhase = opts.toPhase ?? "CLOSE";
  if (![...HEALTH_PHASES, "CLOSE"].includes(toPhase)) throw Object.assign(new Error(`--to-phase 须 ∈ {${[...HEALTH_PHASES, "CLOSE"].join("|")}},得到:${toPhase}`), { usage: true });
  if (HEALTH_PHASES.includes(toPhase) && HEALTH_PHASES.indexOf(toPhase) <= HEALTH_PHASES.indexOf(fromPhase))
    throw Object.assign(new Error(`--to-phase(${toPhase}) 须晚于 --from-phase(${fromPhase})`), { usage: true }); // CLI 层早拒(exit 2);任务 initial 同闭集重复校验=深防御
  // --model(P1-3):provider/modelId → 任务 input.modelRef(real 面显式覆盖;faux 面被 spawn 内
  // faux 分派优先,同 E2E 注入面优先级)
  let modelRef = null;
  if (opts.model) {
    const i = opts.model.indexOf("/");
    if (i <= 0 || i >= opts.model.length - 1) throw Object.assign(new Error(`--model 须 provider/modelId,得到:${opts.model}`), { usage: true });
    modelRef = { provider: opts.model.slice(0, i), modelId: opts.model.slice(i + 1) };
  }
  // 同槽守卫(#1633;先于月帽准入——拒跑零花费零台账副作用;排在用法/形状校验之后:
  // note-9 律「非法轮次是调用方错」,不被守卫拒跑掩蔽):同调度窗同型已有整轮完成
  // 轮 → refused(slot_taken;判据兼容镜像两形状:健康轮=记录对象数组、discover=字符串数组,
  // 复审 r2 P0);failed/aborted 补跑与 --force 显式补跑放行,同 roundId 幂等重入不拦。
  // 页面触发桥不带 --force:同窗已整轮 done 再起 = 拒跑(设计内,补跑走 CLI --force)。
  const slot = slotTaken({ roundId, opsRoot: opsRootOf(env), force: opts.force === true, stderr: opts.stderr ?? process.stderr });
  if (slot.skip) {
    log(`[slot-skip] round=${roundId} ${slot.reason}`);
    return { status: "refused", envelope: failEnvelope("slot_taken", slot.reason) };
  }
  const admission = await admitRound({ env, log, roundType: "health", ledgerFile: opts.ledgerFile });
  if (admission.refused)
    return { status: "refused", envelope: failEnvelope(admission.code, admission.message) };
  const { harness } = await openHarness({ dbPath: opts.dbPath, env }); // 模型装载不在此分叉:faux 分派在任务 spawn 内(faux-face),real 走缺省 loadModels
  const context = (await import("@earendil-works/chord/context")).BACKGROUND_CONTEXT;
  try {
    harness.resume();
    const index = await harness.snapshot(HealthRoundsDoc, context);
    const prior = index?.rounds?.[roundId];
    let taskId;
    if (prior && typeof prior.taskId === "number") {
      taskId = prior.taskId; // 幂等:同库同轮复用任务(checkpoint 续跑/终态重放,零新建)
      log(`[v2-health] round=${roundId} 复用任务 ${taskId}`);
    } else {
      const root = await harness.root(context); // 任务挂 root 会话(E2E 判例:root.commit tx 的 conversationId 隐式;Session 级 commit 需显式——TaskOptions 文档律)
      taskId = await root.commit(async (tx) => {
        const id = await tx.createTask(OPS_HEALTH_ROUND, {
          roundId, fromPhase, ...(toPhase !== "CLOSE" ? { toPhase } : {}), ...(modelRef ? { modelRef } : {}),
          modelFace: fixturesDir ? "faux" : "real",
          fixturesDir,
          monthlyAdmission: admission.admission ?? null, // P1-5 读数链:submitter→input→initial→09-budget monthly
        }, { ownership: { kind: "conversation" } });
        const doc = await tx.doc(HealthRoundsDoc);
        doc.rounds[roundId] = { taskId: id };
        return id;
      }, context);
      log(`[v2-health] round=${roundId} task=${taskId} from=${fromPhase} face=${fixturesDir ? "faux" : "real"}`);
    }
    const settled = await harness.waitForTask(taskId, context);
    const outcome = settled.state.outcome;
    if (outcome?.status === "completed") return { status: "completed", envelope: outcome.result.envelope, taskId };
    if (outcome?.status === "failed") return { status: "failed", envelope: outcome.result?.envelope ?? failEnvelope(outcome.error?.code ?? "infra", outcome.error?.message ?? "健康轮失败"), taskId };
    return { status: "parked", envelope: failEnvelope("infra", `任务未终态:${JSON.stringify(settled.state.outcome?.error ?? settled.state.summary ?? {})}`), taskId }; // P2-⑫ 带真错:outcome.error 优先(纯 summary 面在 restartLimit 停摆时无错因可查),summary 兜底
  } finally {
    await harness.close(context);
  }
}

// ── CLI(cron 面;stdout 末行=旧形信封,wrapper 信息走 stderr——ENVELOPE.md 冻结)──
function usage() {
  process.stderr.write(`用法:node run-health.mjs <YYYY-MM-DD-HHMM-health> [--fixtures DIR] [--db PATH] [--model provider/modelId] [--from-phase PHASE] [--to-phase PHASE] [--force](--force=显式补跑,越过 #1633 同槽守卫)\n`);
}
async function cliMain() {
  const args = process.argv.slice(2);
  const roundId = args[0] && !args[0].startsWith("--") ? args[0] : undefined // 位置首参=roundId(终审修复:flag 先于位置参时原 find 会把 flag 值误当 id);
  const flag = (n) => { const i = args.indexOf(`--${n}`); return i >= 0 ? args[i + 1] : undefined; };
  if (!roundId) { usage(); process.exitCode = 2; } // exitCode 而非 exit:stdout 写入异步落管,process.exit 可截断单行信封(旧引擎 pipeline.mjs(#559 退役)的用法退出判例)
  else {
    try {
      const r = await runHealthRound({
        roundId,
        fixturesDir: flag("fixtures") ? path.resolve(flag("fixtures")) : null,
        dbPath: flag("db"),
        fromPhase: flag("from-phase"),
        toPhase: flag("to-phase"),
        model: flag("model"),
        force: args.includes("--force"),
      });
      process.stdout.write(`${JSON.stringify(r.envelope)}\n`); // stdout 末行单行旧形信封(唯一 stdout 内容)
      process.exitCode = r.status === "completed" ? 0 : 1;
    } catch (e) {
      if (e?.usage) usage(); // 用法错=纯 stderr+exit 2,不发 JSON
      else process.stderr.write(`${e.stack ?? e}\n`);
      process.exitCode = e?.usage ? 2 : 3; // 3=T5 冻结:运行期异常≠unanswered(旧 N1 缺口),cron 层可区分
    }
  }
}
// #579:入口第一件事=开库独占锁(withDbLock 代理/拒跑;锁内才跑原 CLI 体)。
// 主入口判定对齐薄壳 run-*.mjs(#1346:静音器须先于静态图求值,薄壳动态 import 本模块;
// 本模块被动态 import 时 argv[1] 仍指薄壳,故主入口比对薄壳路径)。直接跑真身
// (node run-health-cli.mjs)=打一行用法并 exit 2(#1346 评审 P2-6:旧码静默 exit 0 是无声陷阱)。
const invoked = process.argv[1] ? path.resolve(process.argv[1]) : null;
if (invoked === fileURLToPath(new URL("./run-health.mjs", import.meta.url))) {
  try {
    await withDbLock(cliMain);
  } catch (e) {
    process.stderr.write(`${e.stack ?? e}\n`);
    process.exitCode = 3; // 3=T5 冻结:launcher 自身异常(锁代理面:锁文件目录不可建等;ENVELOPE.md 码表)
  }
} else if (invoked === fileURLToPath(import.meta.url)) {
  usage(); // 真身不是入口:指回薄壳 run-health.mjs(P2-6)
  process.exitCode = 2;
}
