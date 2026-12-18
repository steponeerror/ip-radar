// discover-round-defs.mjs — 发现轮轻面单源(#1346)。
// 为什么存在:node:sqlite 的 ExperimentalWarning 在 ESM 静态 import 图**编译期**发射
// (BuiltinModule.compileForInternalLoader),早于任何用户代码求值——run-discover.mjs 薄壳
// 要在求值期装好 process.emitWarning 补丁再动态 import 重面(run-discover-cli.mjs),薄壳的
// 静态图就必须零 node:sqlite。本模块只装轻件(纯数据/路径/fixture 读取),供薄壳静态转发、
// 重面与 tasks/discover-round.mjs 单源消费(tasks/discover-round 原经 ../run-discover.mjs
// 取 shortlistBenchPromptPath,同源迁此,顺带断开 run-discover↔tasks 声明面环)。
import fs from "node:fs";
import path from "node:path";
import { defineDoc } from "@earendil-works/pi-durable";
import { DISCOVER_PIPELINE } from "../pipeline-core/pipeline/definitions.mjs"; // 零复制:SHORTLIST def(提示词键单源;#559 票 C 定义表单源迁此)
import { DISCOVER_SHORTLIST_BENCH_PROMPT } from "../pipeline-core/artifacts.mjs"; // 基准提示词文件名单源(终审 P2-1;leak-check.mjs 缺省扫描面同源消费)

// 轮→任务索引(session 单例 doc;Harness 无 scanTasks 面,见 1.4.0 types):
// roundId → {taskId, conversationId}。创建与登记同一 commit(原子;崩溃要么都有要么都无)。
export const RoundsDoc = defineDoc({ kind: "ops.discover-rounds", scope: "session", version: 1, checkpointWhen: () => true, initial: () => ({ rounds: {} }) });

// prompts 根推导(两提示词路径函数共底座,终审 P2-5 提取;路径字节不变):
// ops/agent-v2 → 仓根 → ops/pipeline-core/prompts。
const promptsRoot = () => path.join(path.resolve(import.meta.dirname, "..", ".."), "ops", "pipeline-core", "prompts");

// SHORTLIST 提示词路径:与旧 steps.mjs promptFile 同式(<ops/pipeline-core>/prompts/<def.model>.md;
// def.model="discover/shortlist" 单源取自 DISCOVER_PIPELINE——drift 面由 golden 对拍 transcript system_sha 钉死)。
export function shortlistPromptPath() {
  const def = DISCOVER_PIPELINE.find((d) => d.name === "SHORTLIST");
  return path.join(promptsRoot(), `${def.model}.md`);
}

// SHORTLIST 基准提示词路径(票 #319,spec §3.2):shortlistPromptPath 同式,基准文件名
// 单源 DISCOVER_SHORTLIST_BENCH_PROMPT(artifacts.mjs;leak-check.mjs 缺省扫描面同源消费,
// 双处手抄漂移=漏题闸空集放行,终审 P2-1)。bench 轮双消费:run-bench 会话 instructions +
// tasks/discover-round transcript system_sha/prompt_hashes——drift 由 bench 接线测试钉。
export function shortlistBenchPromptPath() {
  return path.join(promptsRoot(), DISCOVER_SHORTLIST_BENCH_PROMPT);
}

// faux 模型面(旧引擎 faux.mjs(#559 退役) runFauxStep 同构:faux-discover-<键> + fixtures turns 罐装)
export async function fauxBundle(fixturesDir) {
  const { fauxProvider, createModels } = await import("@earendil-works/pi-ai");
  const fx = JSON.parse(fs.readFileSync(path.join(fixturesDir, "shortlist.json"), "utf8"));
  const faux = fauxProvider({ models: [{ id: "faux-discover-shortlist" }] });
  const models = createModels();
  models.setProvider(faux.provider);
  faux.setResponses(fx.turns);
  return { models, resolve: () => faux.getModel() };
}
