#!/usr/bin/env node
// run-discover.mjs — 薄壳(#1346)。真身 = run-discover-cli.mjs(原 run-discover.mjs 全量);
// 轻件(RoundsDoc/提示词路径/fauxBundle)单源 = discover-round-defs.mjs,本壳静态转发。
// 为什么拆:node:sqlite 的 ExperimentalWarning 在 ESM **静态 import 图编译期**发射
// (BuiltinModule.compileForInternalLoader),早于任何用户代码求值——入口静态图里只要静态
// 挂着会装载 node:sqlite 的模块(pi-durable/entry/db-lock 链),运行中任何手段都压不住。
// 薄壳的静态图只有静音器 + 轻件 defs(零 node:sqlite),求值期装好 process.emitWarning
// 补丁后,仅当本壳是进程入口时才动态 import 重面——内建模块编译发生在补丁就位后,提醒被吞。
// cron-launchers 测试、faux 手轮、cron、db-lock spawnFlock 都以 `node run-discover.mjs`
// 直 spawn 本壳,统一受益。stdout 信封纪律不变:薄壳零输出,真身出口同旧(ENVELOPE.md 冻结表)。
import "./silence-experimental-sqlite.mjs";
export { RoundsDoc, shortlistPromptPath, shortlistBenchPromptPath, fauxBundle } from "./discover-round-defs.mjs";
import path from "node:path";
import { fileURLToPath } from "node:url";
if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url))
  await import("./run-discover-cli.mjs");
