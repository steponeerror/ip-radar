#!/usr/bin/env node
// run-health.mjs — 薄壳(#1346)。真身 = run-health-cli.mjs(原 run-health.mjs 全量)。
// 为什么拆:node:sqlite 的 ExperimentalWarning 在 ESM **静态 import 图编译期**发射
// (BuiltinModule.compileForInternalLoader),早于任何用户代码求值——入口静态图里只要
// 静态挂着会装载 node:sqlite 的模块(pi-durable/entry/db-lock 链),运行中任何手段都压不住
// (faux 手轮与最小复现双实锤,2026-12-18)。薄壳的静态图只有静音器(装 process.emitWarning
// 补丁 + NODE_OPTIONS 旗标,自身零静态 node:sqlite),求值完、且本壳是进程入口时才动态
// import 真身——内建模块编译发生在补丁就位后,提醒被吞。cron-launchers 测试、faux 手轮、
// cron、db-lock spawnFlock 都以 `node run-health.mjs` 直 spawn 本壳,统一受益。
// 轻件(HealthRoundsDoc)单源 = health-round-defs.mjs,本壳静态转发;消费方 abort-round.mjs
// 经本壳取(与 run-discover.mjs 转发 RoundsDoc 同律),不再需要直取重面。
// stdout 信封纪律不变:薄壳零输出,真身出口同旧(ENVELOPE.md 冻结表)。
import "./silence-experimental-sqlite.mjs";
export { HealthRoundsDoc } from "./health-round-defs.mjs";
import path from "node:path";
import { fileURLToPath } from "node:url";
if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url))
  await import("./run-health-cli.mjs");
