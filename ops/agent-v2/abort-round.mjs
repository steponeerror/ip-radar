#!/usr/bin/env node
import "./silence-experimental-sqlite.mjs"; // #1346:只为之后 spawn 的子进程铺 NODE_OPTIONS 旗标;本进程静态图里的提醒压不住,见 silence-experimental-sqlite 头注(评审 P1-2 如实措辞)
// abort-round.mjs — 轮中止标记入口(票 #558 返工组 3,主会话令「取消必须真的取消」;
// 评审记一笔 12:硬杀后任务停 running,pi-durable 框架在下次任意引擎 Harness.open 时
// 把 running 改回 pending 续跑(scheduler.js:190-198 崩溃恢复语义),被取消的轮可能
// 静默续跑花真钱而页面显示已取消)。
//
// 职责:开 harness(不 resume,见下)→ 找到该轮号的任务 → harness.abortTask(id)
// 下中止标记 → 退出。abort handler(各轮任务自己的 #415 出口)把
// rounds/<轮号>/state.json 镜像写成 aborted + 任务落 terminal aborted——这一步
// 发生在**下次引擎开库续跑面**(本进程不 resume:resume 会把库里全部可跑任务
// 调度起来,别的孤儿轮会跟着起跑、可能花真钱——宁少动)。中止标记的调度面:
// abort-marked 任务 blockedReason 恒 undefined(scheduler.js:252),下次引擎
// resume 时只跑 abort 相位、不重跑轮相位(health-e2e.test.mjs #415 用例同路径
// 实测:outcome aborted、镜像 aborted)。Harness.open 本身不调度(scheduler.js
// open 注释「Dispatches nothing」;调度由 resume() 门控),所以「先 abort 再被
// 调度」的竞态不存在——本进程从头到尾不 resume,标记必然先于任何调度落库
// (#558 任务书要求的开工前核查,此处留档)。但 open 并非零写:恢复语义会把
// 残留 running 改回 pending 且 restarts+1(scheduler.js open 恢复面),随后
// withAbortMark 又把 restarts 抹掉——结果不变(标记后 restarts 不落库),头注
// 如实写(#558 第二轮 S7a)。
//
// 用法:node abort-round.mjs <roundId> [--db PATH](经 lock-proxy.mjs 薄壳链跑 =
// 锁内;桥侧 _ops_rounds._abort_v2_round 与运维手跑同一条路)
//
// 本文件不是轮次启动器,不入 ENVELOPE.md 轮次结果单契约;自身契约:
// - stdout 末行 = 单行 JSON 结果:{ok:true, marked:[id…], terminal:[id…]}(标记
//   落库的任务)或 {ok:false, error:{code,message}};进度走 stderr([v2-abort] 行)。
// - 退出码:0=标记落库(含任务已终态的 no-op 面);17=没找到该轮号的任务/索引缺
//   (轮尚未落库=无可中止,良性——单列退出码防桥侧把它记成「落库失败」误触
//   部署核对,#558 第二轮 S3);2=用法错;3=运行期异常(launcher 族同律);
//   16=库锁冲突(withDbLock,与四入口同源)。
import path from "node:path";
import { fileURLToPath } from "node:url";
import { BACKGROUND_CONTEXT } from "@earendil-works/chord/context";
import { openHarness } from "./entry.mjs";
import { withDbLock } from "./db-lock.mjs"; // #579:入口第一件事=开库独占锁(锁内才跑原体)
import { HealthRoundsDoc } from "./run-health.mjs"; // 轮→任务索引(创建与登记同一 commit,run-health.mjs)
import { RoundsDoc as DiscoverRoundsDoc } from "./discover-round-defs.mjs"; // #1346:轻面单源迁 defs(原取 run-discover.mjs)

const usage = () => `用法:node abort-round.mjs <YYYY-MM-DD-HHMM-<type>> [--db PATH]`;

async function abortRound(opts) {
  const roundId = opts.roundId;
  const log = (l) => process.stderr.write(`${l}\n`);
  // 只认 health|discover(#558 第二轮 S7b):桥只起这两轮(backend main 路由);
  // 本文件只查这两轮的索引 doc,add 轮的 AddRoundsDoc(run-add.mjs)没查,收
  // add 只会得到 round_not_found 的假答案——不如不收。
  if (!/^\d{4}-\d{2}-\d{2}-\d{4}-(health|discover)(-r\d+)?$/.test(roundId ?? "")) {
    process.stderr.write(`${usage()}\n`);
    process.exitCode = 2;
    return;
  }
  const context = BACKGROUND_CONTEXT;
  // 不 resume 的开法(entry.openHarness 不带 resume;run-health/entry 的 resume 都
  // 是各自显式调的)——见文件头注「为什么本进程不 resume」。
  const { harness } = await openHarness({ dbPath: opts.dbPath, env: opts.env ?? process.env });
  try {
    const ids = [];
    for (const doc of [HealthRoundsDoc, DiscoverRoundsDoc]) {
      const index = await harness.snapshot(doc, context);
      const entry = index?.rounds?.[roundId];
      if (entry && typeof entry.taskId === "number") ids.push(entry.taskId);
    }
    const unique = [...new Set(ids)];
    if (unique.length === 0) {
      log(`[v2-abort] round=${roundId} 没找到任务(索引缺;轮从未经启动器落库=无可中止)`);
      process.stdout.write(`${JSON.stringify({ ok: false, error: { code: "round_not_found", message: `索引里没有轮 ${roundId} 的任务` } })}\n`);
      process.exitCode = 17; // 单列(头注码表):轮尚未落库=良性,非业务失败面(#558 第二轮 S3)
      return;
    }
    const marked = [];
    const terminal = [];
    for (const taskId of unique) {
      const result = await harness.abortTask(taskId, context); // "marked" | "terminal"(scheduler.abort 结果面)
      // 「marked」两义(#558 第二轮 S7c):任务定义在该进程注册表缺失时,abort
      // 直接按 orphaned 终结、同样返回 "marked"——中止处理器没跑、镜像不写;
      // 生产注册表齐全走不到,此处只留档不另辨。
      if (result === "terminal") terminal.push(taskId);
      else marked.push(taskId);
      log(`[v2-abort] round=${roundId} task=${taskId} abort=${result}`);
    }
    process.stdout.write(`${JSON.stringify({ ok: true, marked, terminal })}\n`);
    process.exitCode = 0;
  } finally {
    await harness.close(context); // close 的 join 面只收敛已起调用;本进程零调度,无在飞可等
  }
}

async function cliMain() {
  const args = process.argv.slice(2);
  const roundId = args[0] && !args[0].startsWith("--") ? args[0] : undefined;
  const flag = (n) => { const i = args.indexOf(`--${n}`); return i >= 0 ? args[i + 1] : undefined; };
  if (!roundId) { process.stderr.write(`${usage()}\n`); process.exitCode = 2; return; }
  await abortRound({ roundId, dbPath: flag("db") });
}

// #579 同律:入口第一件事=开库独占锁(held 分支直跑;经 lock-proxy 薄壳时 flock 在外层)。
if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    await withDbLock(cliMain);
  } catch (e) {
    process.stderr.write(`${e.stack ?? e}\n`);
    process.exitCode = 3; // 3=T5 冻结:launcher 自身异常(锁代理面;ENVELOPE.md 码表)
  }
}
