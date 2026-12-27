// health-round-defs.mjs — 健康轮轻面单源(#1346)。
// 为什么存在:run-health.mjs 是薄壳(node:sqlite 的 ExperimentalWarning 在 ESM 静态
// import 图编译期发射,薄壳静态图必须零 node:sqlite,同 run-discover.mjs /
// discover-round-defs.mjs 的拆法)。本票前 HealthRoundsDoc 定义在重面
// run-health-cli.mjs,薄壳对外无静态导出,abort-round.mjs 的
// `import { HealthRoundsDoc } from "./run-health.mjs"` 直接 SyntaxError
// (CI backend_toplevel tests/ops/test_ops_rounds.py 两条 abort 路径红,2026-12-18 实锤)。
// 本模块只装轻件(纯 defineDoc,零 node:sqlite,同 discover-round-defs 律),
// 供薄壳静态转发、run-health-cli.mjs 单源消费;abort-round.mjs 不动。
import { defineDoc } from "@earendil-works/pi-durable";

// 轮→任务索引(session 单例 doc;Harness 无 scanTasks 面,见 1.4.0 types):
// roundId → {taskId, conversationId}。创建与登记同一 commit(原子;崩溃要么都有要么都无)。
export const HealthRoundsDoc = defineDoc({ kind: "ops.health-rounds", scope: "session", version: 1, checkpointWhen: () => true, initial: () => ({ rounds: {} }) });
