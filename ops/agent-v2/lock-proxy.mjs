#!/usr/bin/env node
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
// 用法:node lock-proxy.mjs <引擎脚本路径> [参数…]
//   例:node lock-proxy.mjs ops/agent-v2/run-health.mjs 2026-11-28-2200-health
// 行为全走 db-lock.mjs withDbLock 现有逻辑,不复制:锁冲突 = stderr 一句话 + 退出 16、
// stdout 零信封;flock 起不来/锁文件打不开 = 退出 3;业务退出码透传;信号死对本进程
// 重拉同信号(spawnFlock close 面)。薄壳自身不装信号处理器、不读 HELD 标记——永远当代理。
//
// 依赖闭集(#583 新用例钉):只许 import db-path.mjs、db-lock.mjs 与 node: 内置——
// 裸包名/引擎面 import 一个都不许有,否则薄壳链又把引擎背回内存。
import { withDbLock, DB_LOCK_HELD_ENV } from "./db-lock.mjs";
import { resolveDbPath } from "./db-path.mjs";

const usage = () => `用法:node ${process.argv[1]} <引擎脚本路径> [参数…](例:node lock-proxy.mjs ops/agent-v2/run-health.mjs <roundId>)`;

// 锁目标库落位:引擎参数里首个 --db 优先,否则 resolveDbPath(env)——与业务开库同一条
// 推导链(db-lock.mjs dbPathFromArgv 同语义;锁和库不许漂)。
const engineScript = process.argv[2];
const engineArgs = process.argv.slice(3);
if (!engineScript) {
  process.stderr.write(`${usage()}\n`);
  process.exitCode = 2; // 用法错不发 JSON(ENVELOPE 码表 2 行,launcher 层同族)
} else {
  const i = engineArgs.indexOf("--db");
  const dbPath = (i >= 0 ? engineArgs[i + 1] : undefined) ?? resolveDbPath();
  // 薄壳永远当代理:误在 HELD=1 环境里起也照走锁面(env 传副本摘标记,不触 process.env;
  // spawnFlock 给引擎子进程重新打标记)。run() 恒空——代理路径不会调它。
  const env = { ...process.env };
  delete env[DB_LOCK_HELD_ENV];
  try {
    await withDbLock(async () => {}, { argv: [engineScript, ...engineArgs], dbPath, env });
  } catch (e) {
    process.stderr.write(`${e.stack ?? e}\n`);
    process.exitCode = 3; // 3=T5 冻结:launcher 自身异常(锁文件目录不可建等;ENVELOPE.md 码表,四入口 catch 同形)
  }
}
