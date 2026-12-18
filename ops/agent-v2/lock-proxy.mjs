#!/usr/bin/env node
import "./silence-experimental-sqlite.mjs"; // #1346:只为之后 spawn 的子进程铺 NODE_OPTIONS 旗标;本进程静态图里的提醒压不住,见 silence-experimental-sqlite 头注(评审 P1-2 如实措辞)
// lock-proxy.mjs — 开库独占锁薄壳(票 #583):代理链的第一条进程只做「推导库路径 →
// 起 flock → 透传 stdio/退出码/信号」,不再 import 整个引擎(entry.mjs → pi-durable、
// 模型面、registry、tasks),常驻内存从 ≈141 MB 降到 ≈49 MB(空 node ≈44 MB,同机实测)
// (量法见
// docs/reports/2026-11-26-arch-r4-landing/583-锁代理薄壳/work-log.md)。
//
// 为什么必须是独立文件:ESM 静态 import 先于模块体求值,「入口文件里按 env 早退」
// 躲不开引擎的 import——cron 从本薄壳起(deploy/ops-cron-v2*.sh),flock 包装的业务
// 子进程才是引擎入口(env 打 OPS_V2_DB_LOCK_HELD=1,引擎的 withDbLock held 分支直跑)。
//
// 用法:node lock-proxy.mjs [--round-id-template health|discover] <引擎脚本路径> [参数…]
//   例:node lock-proxy.mjs ops/agent-v2/run-health.mjs 2026-11-28-2200-health
//   例:node lock-proxy.mjs --round-id-template health ops/agent-v2/run-health.mjs
// 行为全走 db-lock.mjs withDbLock 现有逻辑,不复制:锁冲突 = stderr 一句话 + 退出 16、
// stdout 零信封;flock 起不来/锁文件打不开 = 退出 3;业务退出码透传;信号死对本进程
// 重拉同信号(spawnFlock close 面)。薄壳自身不装信号处理器;不带模板时永远当代理
// (不读 HELD 标记——#583 判例:误在 HELD=1 环境里起也照走锁面,#601 返工 M1 把
// held 判别收回模板路径,钉住这条不变量);带模板时凭 spawnFlock 打的 HELD 标记判别
// held 再入。
//
// 锁内轮号生成(#601):带 --round-id-template 时,flock 包装的不是引擎而是本薄壳的
// held 再入(spawnFlock 给 flock 子进程打 HELD=1 标记,withDbLock held 分支调本文件的
// heldRoundId)——此时锁已在手,才调 round-id.nextFreeRoundId 生成轮号(只读查占用,
// 被占等下一分钟重试,3 次仍被占 exit 18 + stderr [round-id-busy],ENVELOPE.md 码表
// #601 行),再把轮号插到引擎 argv 首位(两入口的第一位置参数;run-discover 的 --model
// 保持在后)起引擎并等它退出透传退出码。cron 脚本从此不再提前算轮号——锁只挡「同时跑」
// 不挡「先后」,拿锁前算好的号会重放同分钟先跑完的手触轮(#601 票面)。轮号形状
// `YYYY-MM-DD-HHMM-<轮型>` 与报告件名换算律不变(round-id.mjs 形状律)。
//
// 依赖闭集(#583 新用例钉):只许 import db-path.mjs、db-lock.mjs、round-id.mjs(#601,
// 自身只 import db-path+node: 内置)与 node: 内置——裸包名/引擎面 import 一个都不许有,
// 否则薄壳链又把引擎背回内存。
import path from "node:path";
import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";
import { withDbLock, DB_LOCK_HELD_ENV } from "./db-lock.mjs";
import { resolveDbPath, ROOT } from "./db-path.mjs";
import { clockSeamFromEnv, nextFreeRoundId, opsRootOf, ROUND_ID_TYPES } from "./round-id.mjs";

// #601 专用退出码:锁内生成轮号连续 3 次被占(ENVELOPE.md 码表 #601 行;#601 首版取
// 17,返工 M2 改 18——17 已被 abort-round.mjs:68 占用(「没找到该轮号的任务」,#558
// 第二轮 S3),同一薄壳家族不许一个码两个意思,而码表是冻结面;16=锁冲突 #579,18
// 与业务码 0/1/2/3 零交集,flock -E 16 同款分离律)。
const EXIT_ROUND_ID_BUSY = 18;

const usage = () => `用法:node ${process.argv[1]} [--round-id-template health|discover] <引擎脚本路径> [参数…](例:node lock-proxy.mjs ops/agent-v2/run-health.mjs <roundId>)`;

// held 再入体(#601):锁已在手,生成未占用轮号后起引擎。引擎是本进程的子进程(锁由
// flock 进程持有到本进程退出,故必须等满引擎生命周期再退,不许 fire-and-forget 释锁);
// env 重新打 HELD=1 标记(与 spawnFlock 同律:标记只活一代,由直接持锁面各自打)。
async function heldRoundId({ template, engineScript, engineArgs, dbPath, env }) {
  // 撞号重试(裁决 2):被占等下一分钟,3 次仍占=exit 18 弃跑,stderr 留痕 cron 日志。
  // env 设了假钟文件(仅测试,#787 缝)时换假钟 now/wait,生产缺省路径零变化。
  const roundId = await nextFreeRoundId({ type: template, dbPath, opsRoot: opsRootOf(env), ...(clockSeamFromEnv(env) ?? {}) });
  if (roundId === null) {
    process.stderr.write(`[round-id-busy] 轮号连续 3 次被占(UTC 分钟戳撞号,type=${template}),弃跑下窗自愈\n`);
    process.exitCode = EXIT_ROUND_ID_BUSY;
    return;
  }
  await new Promise((resolve) => {
    // 引擎 argv:轮号插首位(位置首参=roundId,run-health/run-discover CLI 同约定),
    // execArgv 透传保 --max-old-space-size 面(spawnFlock 同律)。
    const child = spawn(process.execPath, [...process.execArgv, engineScript, roundId, ...engineArgs], {
      stdio: "inherit",
      env: { ...env, [DB_LOCK_HELD_ENV]: "1" }, // 引擎在 flock 包裹内,held 分支直跑(标记由本代重打)
    });
    child.on("error", (e) => { process.stderr.write(`${e.stack ?? e}\n`); process.exitCode = 3; resolve(); });
    child.on("close", (code, signal) => {
      if (signal) process.kill(process.pid, signal); // 信号死重拉同信号(spawnFlock close 面同律)
      process.exitCode = code ?? 3;
      resolve();
    });
  });
}

const argv = process.argv.slice(2);
let roundIdTemplate = null;
if (argv[0] === "--round-id-template") {
  roundIdTemplate = argv[1];
  argv.splice(0, 2);
  if (!ROUND_ID_TYPES.includes(roundIdTemplate)) {
    process.stderr.write(`${usage()}\n`);
    process.exitCode = 2; // 用法错不发 JSON(ENVELOPE 码表 2 行,launcher 层同族)
  }
}
const engineScript = argv[0];
const engineArgs = argv.slice(1);
if (!process.exitCode && !engineScript) {
  process.stderr.write(`${usage()}\n`);
  process.exitCode = 2; // 用法错不发 JSON(ENVELOPE 码表 2 行,launcher 层同族)
} else if (!process.exitCode) {
  // 锁目标库落位:引擎参数里首个 --db 优先,否则 resolveDbPath(env)——与业务开库同一条
  // 推导链(db-lock.mjs dbPathFromArgv 同语义;锁和库不许漂)。
  const i = engineArgs.indexOf("--db");
  const dbPath = (i >= 0 ? engineArgs[i + 1] : undefined) ?? resolveDbPath();
  // held 再入判别(#601,下标读法读点 2/2):**只在带模板路径**认 flock 子进程带来的
  // HELD=1(spawnFlock 打)=本进程是锁内生成代,env 直传(withDbLock held 分支先摘
  // process.env 上的标记再调 run(),runEngine 给引擎子进程重新打标记);否则链首代理面
  // (env 传副本摘标记,不触 process.env——误在 HELD=1 环境里起也照走锁面,#583 原判例;
  // #601 首版没限定模板路径,返工 M1 收回:不带模板 + 环境 Held=1 会静默 exit 0 不起引擎,
  // 是最坏的失败形态,测试⑥钉住)。
  const heldDirect = roundIdTemplate !== null && process.env[DB_LOCK_HELD_ENV] === "1";
  const env = heldDirect ? process.env : { ...process.env };
  if (!heldDirect) delete env[DB_LOCK_HELD_ENV];
  // flock 重放面(#601):带模板时包装本薄壳的 held 再入(--round-id-template 原样带上,
  // held 分支凭它走锁内生成),否则原样包装引擎argv(#583 形不变)。
  const flockArgv = roundIdTemplate
    ? [fileURLToPath(import.meta.url), "--round-id-template", roundIdTemplate, engineScript, ...engineArgs]
    : [engineScript, ...engineArgs];
  try {
    await withDbLock(roundIdTemplate && heldDirect
      ? () => heldRoundId({ template: roundIdTemplate, engineScript, engineArgs, dbPath, env })
      : async () => {}, { argv: flockArgv, dbPath, env });
  } catch (e) {
    process.stderr.write(`${e.stack ?? e}\n`);
    process.exitCode = 3; // 3=T5 冻结:launcher 自身异常(锁文件目录不可建等;ENVELOPE.md 码表,四入口 catch 同形)
  }
}
